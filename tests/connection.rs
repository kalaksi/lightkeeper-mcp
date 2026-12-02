/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use std::path::PathBuf;

use lightkeeper_mcp::connection::{ConnectionConfig, ConnectionMode};

#[test]
fn default_is_local_under_xdg_data_home() {
    let config = ConnectionConfig::from_vars([("XDG_DATA_HOME", "/tmp/lk-xdg-data")]).unwrap();
    assert_eq!(config.mode, ConnectionMode::Local);
    assert_eq!(config.socket_path, PathBuf::from("/tmp/lk-xdg-data/lightkeeper/mcp/mcp.sock"));
}

#[test]
fn lightkeeper_data_dir_overrides_xdg() {
    let config =
        ConnectionConfig::from_vars([("LIGHTKEEPER_DATA_DIR", "/var/lib/lk-core"), ("XDG_DATA_HOME", "/tmp/ignored")]).unwrap();
    assert_eq!(config.socket_path, PathBuf::from("/var/lib/lk-core/mcp/mcp.sock"));
}

#[test]
fn missing_data_dir_env_is_an_error() {
    let error = ConnectionConfig::from_vars(Vec::<(String, String)>::new()).unwrap_err();
    assert!(error.contains("cannot resolve MCP socket path"), "{error}");
}
