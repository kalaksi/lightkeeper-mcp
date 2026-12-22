/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use std::env;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionMode {
    Local,
    Remote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionConfig {
    pub mode: ConnectionMode,
    pub socket_path: PathBuf,
    pub ssh_host: Option<String>,
    pub ssh_user: Option<String>,
    pub ssh_port: u16,
    /// Private key for remote mode (`LIGHTKEEPER_MCP_SSH_KEY_FILE`). Required when remote.
    pub ssh_key_path: Option<PathBuf>,
    /// Optional file whose contents are the SSH password (`LIGHTKEEPER_MCP_SSH_PASSWORD_FILE`).
    pub ssh_password_file: Option<PathBuf>,
    /// Optional file containing the private key passphrase (`LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE_FILE`).
    /// Anyone who can read the file can unlock the key, so prefer ssh-agent unless the file comes from a
    /// secret store (e.g. systemd credentials or container secrets).
    pub ssh_key_passphrase_file: Option<PathBuf>,
    /// Private key passphrase (`LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE`). Least secure option: it is usually stored in
    /// plain text in the MCP client's configuration and is visible to processes that can read this process's
    /// environment. Ignored if `ssh_key_passphrase_file` is set.
    pub ssh_key_passphrase: Option<String>,
    /// Expected SSH host key (`LIGHTKEEPER_MCP_SSH_HOST_KEY`): OpenSSH `.pub` / known_hosts line or raw base64.
    /// When set, the server key must match. `~/.ssh/known_hosts` is still checked when present.
    pub ssh_host_key: Option<String>,
}

impl ConnectionConfig {
    /// Remote if `LIGHTKEEPER_MCP_SSH_HOST` is set; otherwise local Unix socket.
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(env::vars())
    }

    pub fn connect_core(&self) -> Result<crate::wire::CoreClient, String> {
        match self.mode {
            ConnectionMode::Local => crate::wire::CoreClient::connect(&self.socket_path).map_err(|error| {
                format!(
                    "failed to connect to lightkeeper-core at {}: {error}",
                    self.socket_path.display()
                )
            }),
            ConnectionMode::Remote => {
                let host = self.ssh_host.as_deref().unwrap_or_default();
                let user = self.ssh_user.as_deref().unwrap_or("lightkeeper-mcp");
                let Some(key_path) = self.ssh_key_path.clone()
                else {
                    return Err("remote mode missing LIGHTKEEPER_MCP_SSH_KEY_FILE".to_string());
                };
                let auth = crate::ssh::SshAuth {
                    key_path,
                    password_file: self.ssh_password_file.clone(),
                    key_passphrase_file: self.ssh_key_passphrase_file.clone(),
                    key_passphrase: self.ssh_key_passphrase.clone(),
                    host_key: self.ssh_host_key.clone(),
                };
                crate::wire::CoreClient::connect_ssh(host, user, self.ssh_port, &self.socket_path, &auth).map_err(|error| {
                    format!(
                        "failed to connect via SSH {user}@{host}:{} to {}: {error}",
                        self.ssh_port,
                        self.socket_path.display()
                    )
                })
            }
        }
    }

    /// Resolves config only from `vars` (no ambient process env). Prefer `from_env` at startup.
    pub fn from_vars<I, K, V>(vars: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut map = std::collections::HashMap::new();
        for (key, value) in vars {
            map.insert(key.as_ref().to_string(), value.as_ref().to_string());
        }

        if let Some(host) = map.get("LIGHTKEEPER_MCP_SSH_HOST") {
            if !host.is_empty() {
                let ssh_user = map.get("LIGHTKEEPER_MCP_SSH_USER").cloned().unwrap_or_else(|| "lightkeeper-mcp".to_string());
                let ssh_port = map
                    .get("LIGHTKEEPER_MCP_SSH_PORT")
                    .map(|value| value.parse::<u16>())
                    .transpose()
                    .map_err(|error| format!("invalid LIGHTKEEPER_MCP_SSH_PORT: {error}"))?
                    .unwrap_or(22);
                let socket_path = match map.get("LIGHTKEEPER_MCP_SOCKET").filter(|path| !path.is_empty()) {
                    Some(path) => PathBuf::from(path),
                    None => {
                        return Err(
                            "remote mode requires LIGHTKEEPER_MCP_SOCKET (absolute path to mcp.sock on the core host)".to_string(),
                        );
                    }
                };
                let ssh_key_path = match map.get("LIGHTKEEPER_MCP_SSH_KEY_FILE").filter(|path| !path.is_empty()) {
                    Some(path) => PathBuf::from(path),
                    None => {
                        return Err("remote mode requires LIGHTKEEPER_MCP_SSH_KEY_FILE (path to the dedicated private key)".to_string());
                    }
                };
                let ssh_password_file = map
                    .get("LIGHTKEEPER_MCP_SSH_PASSWORD_FILE")
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from);
                let ssh_key_passphrase_file = map
                    .get("LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE_FILE")
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from);
                let ssh_key_passphrase = map.get("LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE").filter(|value| !value.is_empty()).cloned();
                let ssh_host_key = map.get("LIGHTKEEPER_MCP_SSH_HOST_KEY").filter(|value| !value.is_empty()).cloned();
                return Ok(Self {
                    mode: ConnectionMode::Remote,
                    socket_path,
                    ssh_host: Some(host.clone()),
                    ssh_user: Some(ssh_user),
                    ssh_port,
                    ssh_key_path: Some(ssh_key_path),
                    ssh_password_file,
                    ssh_key_passphrase_file,
                    ssh_key_passphrase,
                    ssh_host_key,
                });
            }
        }

        let socket_path = match map.get("LIGHTKEEPER_MCP_SOCKET") {
            Some(path) => PathBuf::from(path),
            None => default_local_socket_path(&map)?,
        };

        Ok(Self {
            mode: ConnectionMode::Local,
            socket_path,
            ssh_host: None,
            ssh_user: None,
            ssh_port: 22,
            ssh_key_path: None,
            ssh_password_file: None,
            ssh_key_passphrase_file: None,
            ssh_key_passphrase: None,
            ssh_host_key: None,
        })
    }
}

/// Same layout as `CoreRuntime::default_mcp_socket_path` (`{data_dir}/mcp.sock`).
fn default_local_socket_path(map: &std::collections::HashMap<String, String>) -> Result<PathBuf, String> {
    if let Some(data_dir) = map.get("LIGHTKEEPER_DATA_DIR") {
        return Ok(PathBuf::from(data_dir).join("mcp.sock"));
    }

    let data_home = map
        .get("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| map.get("HOME").map(|home| PathBuf::from(home).join(".local").join("share")));

    let Some(base) = data_home
    else {
        return Err("cannot resolve MCP socket path: set LIGHTKEEPER_MCP_SOCKET, LIGHTKEEPER_DATA_DIR, \
             XDG_DATA_HOME, or HOME"
            .to_string());
    };

    let data_dir = if map.contains_key("FLATPAK_ID") {
        base
    }
    else {
        base.join("lightkeeper")
    };
    Ok(data_dir.join("mcp.sock"))
}
