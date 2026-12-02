/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use lightkeeper_mcp::connection::ConnectionConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConnectionConfig::from_env()?;
    eprintln!("lightkeeper-mcp local socket: {}", config.socket_path.display());
    Ok(())
}
