/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use lightkeeper_mcp::connection::ConnectionConfig;
use lightkeeper_mcp::server::LightkeeperMcp;
use lightkeeper_mcp::wire::CoreClient;
use rmcp::{transport::io::stdio, ServiceExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConnectionConfig::from_env()?;
    let core = CoreClient::connect(&config.socket_path)
        .map_err(|error| format!("failed to connect to lightkeeper-core at {}: {error}", config.socket_path.display()))?;
    let service = LightkeeperMcp::new(core);
    let server = service.serve(stdio()).await?;
    server.waiting().await?;
    Ok(())
}
