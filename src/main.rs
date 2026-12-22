/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use lightkeeper_mcp::connection::ConnectionConfig;
use lightkeeper_mcp::server::LightkeeperMcp;
use rmcp::{transport::io::stdio, ServiceExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().skip(1).any(|argument| argument == "--version" || argument == "-V") {
        println!("lightkeeper-mcp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let config = ConnectionConfig::from_env()?;
    let service = LightkeeperMcp::start(config);
    let server = service.serve(stdio()).await?;
    server.waiting().await?;
    Ok(())
}
