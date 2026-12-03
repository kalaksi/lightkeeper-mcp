/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use lightkeeper_mcp::connection::{ConnectionConfig, ConnectionMode};
use lightkeeper_mcp::server::LightkeeperMcp;
use lightkeeper_mcp::ssh::SshAuth;
use lightkeeper_mcp::wire::CoreClient;
use rmcp::{transport::io::stdio, ServiceExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConnectionConfig::from_env()?;
    let core = match config.mode {
        ConnectionMode::Local => CoreClient::connect(&config.socket_path)
            .map_err(|error| format!("failed to connect to lightkeeper-core at {}: {error}", config.socket_path.display()))?,
        ConnectionMode::Remote => {
            let host = config.ssh_host.as_deref().unwrap_or_default();
            let user = config.ssh_user.as_deref().unwrap_or("lightkeeper-mcp");
            let key_path = config.ssh_key_path.ok_or("remote mode missing LIGHTKEEPER_MCP_SSH_KEY")?;
            let auth = SshAuth {
                key_path,
                password_file: config.ssh_password_file.clone(),
            };
            CoreClient::connect_ssh(host, user, config.ssh_port, &config.socket_path, &auth).map_err(|error| {
                format!(
                    "failed to connect via ssh2 {user}@{host}:{} to {}: {error}",
                    config.ssh_port,
                    config.socket_path.display()
                )
            })?
        }
    };

    let service = LightkeeperMcp::new(core);
    let server = service.serve(stdio()).await?;
    server.waiting().await?;
    Ok(())
}
