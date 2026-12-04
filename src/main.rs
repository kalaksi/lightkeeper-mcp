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
    if std::env::args().skip(1).any(|argument| argument == "--version" || argument == "-V") {
        println!("lightkeeper-mcp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let config = ConnectionConfig::from_env()?;
    let core = match config.mode {
        ConnectionMode::Local => CoreClient::connect(&config.socket_path)
            .map_err(|error| format!("failed to connect to lightkeeper-core at {}: {error}", config.socket_path.display()))?,
        ConnectionMode::Remote => {
            let host = config.ssh_host.as_deref().unwrap_or_default();
            let user = config.ssh_user.as_deref().unwrap_or("lightkeeper-mcp");
            let key_path = config.ssh_key_path.ok_or("remote mode missing LIGHTKEEPER_MCP_SSH_KEY_FILE")?;
            let auth = SshAuth {
                key_path,
                password_file: config.ssh_password_file.clone(),
                key_passphrase_file: config.ssh_key_passphrase_file.clone(),
                key_passphrase: config.ssh_key_passphrase.clone(),
                host_key: config.ssh_host_key.clone(),
            };
            CoreClient::connect_ssh(host, user, config.ssh_port, &config.socket_path, &auth).map_err(|error| {
                format!(
                    "failed to connect via SSH {user}@{host}:{} to {}: {error}",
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
