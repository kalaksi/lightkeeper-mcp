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
    assert_eq!(config.socket_path, PathBuf::from("/tmp/lk-xdg-data/lightkeeper/mcp.sock"));
}

#[test]
fn lightkeeper_data_dir_overrides_xdg() {
    let config =
        ConnectionConfig::from_vars([("LIGHTKEEPER_DATA_DIR", "/var/lib/lk-core"), ("XDG_DATA_HOME", "/tmp/ignored")]).unwrap();
    assert_eq!(config.socket_path, PathBuf::from("/var/lib/lk-core/mcp.sock"));
}

#[test]
fn missing_data_dir_env_is_an_error() {
    let error = ConnectionConfig::from_vars(Vec::<(String, String)>::new()).unwrap_err();
    assert!(error.contains("cannot resolve MCP socket path"), "{error}");
}

#[test]
fn ssh_remote_requires_socket_and_key() {
    let config = ConnectionConfig::from_vars([
        ("LIGHTKEEPER_MCP_SSH_HOST", "core.example"),
        ("LIGHTKEEPER_MCP_SSH_USER", "lk-mcp"),
        ("LIGHTKEEPER_MCP_SOCKET", "/custom/mcp.sock"),
        ("LIGHTKEEPER_MCP_SSH_KEY_FILE", "/home/agent/.ssh/lk-mcp_ed25519"),
        ("LIGHTKEEPER_MCP_SSH_PASSWORD_FILE", "/run/secrets/lk-mcp-password"),
        ("LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE_FILE", "/run/secrets/lk-mcp-passphrase"),
        ("LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE", "secret"),
        ("LIGHTKEEPER_MCP_SSH_HOST_KEY", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ"),
    ])
    .unwrap();
    assert_eq!(config.mode, ConnectionMode::Remote);
    assert_eq!(config.ssh_host.as_deref(), Some("core.example"));
    assert_eq!(config.ssh_user.as_deref(), Some("lk-mcp"));
    assert_eq!(config.ssh_port, 22);
    assert_eq!(config.socket_path, PathBuf::from("/custom/mcp.sock"));
    assert_eq!(
        config.ssh_key_path.as_deref(),
        Some(PathBuf::from("/home/agent/.ssh/lk-mcp_ed25519").as_path())
    );
    assert_eq!(
        config.ssh_password_file.as_deref(),
        Some(PathBuf::from("/run/secrets/lk-mcp-password").as_path())
    );
    assert_eq!(
        config.ssh_key_passphrase_file.as_deref(),
        Some(PathBuf::from("/run/secrets/lk-mcp-passphrase").as_path())
    );
    assert_eq!(config.ssh_key_passphrase.as_deref(), Some("secret"));
    assert_eq!(
        config.ssh_host_key.as_deref(),
        Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ")
    );
}

#[test]
fn ssh_remote_without_socket_is_an_error() {
    let error = ConnectionConfig::from_vars([
        ("LIGHTKEEPER_MCP_SSH_HOST", "core.example"),
        ("LIGHTKEEPER_MCP_SSH_KEY_FILE", "/home/agent/.ssh/lk-mcp_ed25519"),
    ])
    .unwrap_err();
    assert!(error.contains("LIGHTKEEPER_MCP_SOCKET"), "{error}");
}

#[test]
fn ssh_remote_without_key_is_an_error() {
    let error = ConnectionConfig::from_vars([
        ("LIGHTKEEPER_MCP_SSH_HOST", "core.example"),
        ("LIGHTKEEPER_MCP_SOCKET", "/custom/mcp.sock"),
    ])
    .unwrap_err();
    assert!(error.contains("LIGHTKEEPER_MCP_SSH_KEY_FILE"), "{error}");
}
