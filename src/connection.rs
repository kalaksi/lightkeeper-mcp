/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use std::env;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionMode {
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionConfig {
    pub mode: ConnectionMode,
    pub socket_path: PathBuf,
}

impl ConnectionConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(env::vars())
    }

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

        let socket_path = match map.get("LIGHTKEEPER_MCP_SOCKET") {
            Some(path) => PathBuf::from(path),
            None => default_local_socket_path(&map)?,
        };

        Ok(Self { mode: ConnectionMode::Local, socket_path })
    }
}

/// Same layout as `CoreRuntime::default_mcp_socket_path` (`{data_dir}/mcp/mcp.sock`).
fn default_local_socket_path(map: &std::collections::HashMap<String, String>) -> Result<PathBuf, String> {
    if let Some(data_dir) = map.get("LIGHTKEEPER_DATA_DIR") {
        return Ok(PathBuf::from(data_dir).join("mcp").join("mcp.sock"));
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
    Ok(data_dir.join("mcp").join("mcp.sock"))
}
