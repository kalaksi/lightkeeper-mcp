/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

//! Client for lightkeeper-core's Unix-socket protocol, using the core's own protocol types.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub use lightkeeper::frontend::InvocationEvent;
pub use lightkeeper::mcp_access::{
    McpAccessMode,
    McpCapabilities,
    McpHostCapability,
    McpHostStatus,
    McpModuleCapability,
    McpMonitorStatus,
};
pub use lightkeeper::metrics::lmserver::LMSResponse;
use lightkeeper::remote_core::protocol::{
    is_compatible_server,
    read_message,
    write_message,
    ClientMessage,
    RemoteErrorCode,
    ServerMessage,
    PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
    PROTOCOL_VERSION,
};

use crate::ssh::{SshAuth, SshStreamLocal};

const RPC_WAIT: Duration = Duration::from_secs(10);
const INVOCATION_WAIT: Duration = Duration::from_secs(120);
const RECONNECT_ATTEMPTS: u32 = 5;
const RECONNECT_BACKOFF: Duration = Duration::from_millis(400);

/// Tool/RPC failure: transport loss can reconnect; other errors are returned as-is.
#[derive(Debug)]
pub enum CoreError {
    Transport(io::Error),
    Other(String),
}

impl From<io::Error> for CoreError {
    fn from(error: io::Error) -> Self {
        if is_transport_lost(&error) {
            Self::Transport(error)
        }
        else {
            Self::Other(error.to_string())
        }
    }
}

impl From<String> for CoreError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for CoreError {
    fn from(message: &str) -> Self {
        Self::Other(message.to_string())
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(error: serde_json::Error) -> Self {
        Self::Other(error.to_string())
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(formatter, "{error}"),
            Self::Other(message) => write!(formatter, "{message}"),
        }
    }
}

/// True when `error` is a dead socket / SSH channel (safe to reconnect + retry).
pub fn is_transport_lost(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

enum Transport {
    #[cfg(unix)]
    Local(UnixStream),
    Remote(SshStreamLocal),
}

/// How to open a new transport after the current one dies. Missing for test-only `from_stream`.
enum ReconnectTarget {
    #[cfg(unix)]
    Local(PathBuf),
    Remote {
        host: String,
        user: String,
        port: u16,
        socket_path: PathBuf,
        auth: SshAuth,
    },
}

impl Read for Transport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Transport::Local(stream) => stream.read(buffer),
            Transport::Remote(ssh) => ssh.read(buffer),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Transport::Local(stream) => stream.write(buffer),
            Transport::Remote(ssh) => ssh.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Transport::Local(stream) => stream.flush(),
            Transport::Remote(ssh) => ssh.flush(),
        }
    }
}

pub struct CoreClient {
    stream: Transport,
    reconnect: Option<ReconnectTarget>,
    next_request_id: u64,
    /// Completions that arrived while waiting on another RPC reply.
    pending_finished: HashSet<u64>,
    /// Command results that arrived while waiting on another RPC/await.
    pending_command_results: HashMap<u64, InvocationEvent>,
    /// Executed invocations not yet awaited. Only their results are buffered.
    command_invocation_ids: HashSet<u64>,
}

impl CoreClient {
    #[cfg(unix)]
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let stream = open_local(socket_path)?;
        Self::with_transport(stream, Some(ReconnectTarget::Local(socket_path.to_path_buf())))
    }

    #[cfg(not(unix))]
    pub fn connect(_socket_path: &Path) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "local mode requires Unix sockets; use remote (SSH) mode"))
    }

    #[cfg(unix)]
    pub fn from_stream(stream: UnixStream) -> io::Result<Self> {
        stream.set_write_timeout(Some(RPC_WAIT))?;
        Self::with_transport(Transport::Local(stream), None)
    }

    pub fn connect_ssh(host: &str, user: &str, port: u16, remote_socket: &Path, auth: &SshAuth) -> io::Result<Self> {
        let stream = open_remote(host, user, port, remote_socket, auth)?;
        Self::with_transport(
            stream,
            Some(ReconnectTarget::Remote {
                host: host.to_string(),
                user: user.to_string(),
                port,
                socket_path: remote_socket.to_path_buf(),
                auth: auth.clone(),
            }),
        )
    }

    fn with_transport(stream: Transport, reconnect: Option<ReconnectTarget>) -> io::Result<Self> {
        let mut client = Self {
            stream,
            reconnect,
            next_request_id: 1,
            pending_finished: HashSet::new(),
            pending_command_results: HashMap::new(),
            command_invocation_ids: HashSet::new(),
        };
        client.handshake()?;
        Ok(client)
    }

    /// Re-open the transport and handshake. Clears buffered invocation state (lost with the session).
    pub fn reconnect(&mut self) -> io::Result<()> {
        let Some(target) = self.reconnect.as_ref()
        else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "no reconnect target for this client"));
        };
        let mut last_error = None;
        for attempt in 0..RECONNECT_ATTEMPTS {
            if attempt > 0 {
                thread::sleep(RECONNECT_BACKOFF.saturating_mul(attempt));
            }
            let opened = match target {
                #[cfg(unix)]
                ReconnectTarget::Local(path) => open_local(path),
                ReconnectTarget::Remote {
                    host,
                    user,
                    port,
                    socket_path,
                    auth,
                } => open_remote(host, user, *port, socket_path, auth),
            };
            match opened {
                Ok(stream) => {
                    self.stream = stream;
                    self.next_request_id = 1;
                    self.pending_finished.clear();
                    self.pending_command_results.clear();
                    self.command_invocation_ids.clear();
                    return self.handshake();
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("reconnect failed")))
    }

    fn handshake(&mut self) -> io::Result<()> {
        write_message(&mut self.stream, &ClientMessage::Connect { protocol_version: PROTOCOL_VERSION })?;
        match self.read_message_until(Instant::now() + RPC_WAIT) {
            // MCP needs the current protocol (GetMcpCapabilities); no downgrade like the desktop.
            Ok(ServerMessage::Connect { protocol_version, .. })
                if is_compatible_server(protocol_version, PROTOCOL_VERSION, PROTOCOL_MINOR) =>
            {
                Ok(())
            }
            Ok(ServerMessage::Connect { protocol_version, .. }) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "protocol mismatch: core={protocol_version}, mcp requires {PROTOCOL_VERSION}. \
                     Update lightkeeper-core or lightkeeper-mcp so they match."
                ),
            )),
            Ok(ServerMessage::Error { code: RemoteErrorCode::UnsupportedVersion, message, .. }) => Err(io::Error::other(format!(
                "{message} lightkeeper-mcp {} requires protocol {PROTOCOL_MAJOR}.{PROTOCOL_MINOR}. \
                 Update lightkeeper-core or lightkeeper-mcp so they match.",
                env!("CARGO_PKG_VERSION"),
            ))),
            Ok(ServerMessage::Error { code, message, .. }) => Err(io::Error::other(format!("core error [{code}]: {message}"))),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected Connect reply. Update lightkeeper-core or lightkeeper-mcp so they match.",
            )),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{error}. Update lightkeeper-core or lightkeeper-mcp so they match."),
            )),
            Err(error) => Err(error),
        }
    }

    fn send(&mut self, message: impl FnOnce(u64) -> ClientMessage) -> io::Result<u64> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        write_message(&mut self.stream, &message(request_id))?;
        Ok(request_id)
    }

    pub fn get_mcp_capabilities(&mut self) -> io::Result<McpCapabilities> {
        let request_id = self.send(|request_id| ClientMessage::GetMcpCapabilities { request_id })?;
        self.read_until(Instant::now() + RPC_WAIT, Some(request_id), |message| match message {
            ServerMessage::McpCapabilities { request_id: reply_id, capabilities } if reply_id == request_id => Ok(Some(capabilities)),
            other => Err(other),
        })
    }

    pub fn get_mcp_host_status(&mut self, host_id: &str) -> io::Result<McpHostStatus> {
        let host_id = host_id.to_string();
        let request_id = self.send(|request_id| ClientMessage::GetMcpHostStatus { request_id, host_id })?;
        self.read_until(Instant::now() + RPC_WAIT, Some(request_id), |message| match message {
            ServerMessage::McpHostStatus { request_id: reply_id, status } if reply_id == request_id => Ok(Some(status)),
            other => Err(other),
        })
    }

    /// Refresh all MCP-allowed monitors for a host. Returns core invocation ids.
    pub fn refresh_host_monitors(&mut self, host_id: &str) -> io::Result<Vec<u64>> {
        let host_id = host_id.to_string();
        let request_id = self.send(|request_id| ClientMessage::RefreshHostMonitors { request_id, host_id })?;
        self.await_invocation_ids(request_id)
    }

    /// Refresh MCP-allowed monitors in one category. Returns core invocation ids.
    pub fn refresh_monitors_of_category(&mut self, host_id: &str, category: &str) -> io::Result<Vec<u64>> {
        let (host_id, category) = (host_id.to_string(), category.to_string());
        let request_id = self.send(|request_id| ClientMessage::RefreshMonitorsOfCategory { request_id, host_id, category })?;
        self.await_invocation_ids(request_id)
    }

    fn await_invocation_ids(&mut self, request_id: u64) -> io::Result<Vec<u64>> {
        self.read_until(Instant::now() + RPC_WAIT, Some(request_id), |message| match message {
            ServerMessage::RefreshInvocationIds { request_id: reply_id, invocation_ids } if reply_id == request_id => {
                Ok(Some(invocation_ids))
            }
            other => Err(other),
        })
    }

    /// Execute a command on a host. Returns the core invocation id.
    pub fn execute_command(&mut self, host_id: &str, command_id: &str, parameters: &[String]) -> io::Result<u64> {
        let (host_id, command_id, parameters) = (host_id.to_string(), command_id.to_string(), parameters.to_vec());
        let request_id = self.send(|request_id| ClientMessage::ExecuteCommand {
            request_id,
            host_id,
            command_id,
            parameters,
        })?;
        let invocation_id = self.read_until(Instant::now() + RPC_WAIT, Some(request_id), |message| match message {
            ServerMessage::ExecuteCommand { request_id: reply_id, invocation_id } if reply_id == request_id => Ok(Some(invocation_id)),
            other => Err(other),
        })?;
        self.command_invocation_ids.insert(invocation_id);
        Ok(invocation_id)
    }

    /// Wait for one execute invocation. Returns its `Command` or `Finished` event.
    pub fn await_command_invocation(&mut self, invocation_id: u64) -> io::Result<InvocationEvent> {
        self.command_invocation_ids.remove(&invocation_id);
        if let Some(event) = self.pending_command_results.remove(&invocation_id) {
            return Ok(event);
        }
        self.read_until(Instant::now() + INVOCATION_WAIT, None, |message| match message {
            ServerMessage::InvocationEvent(event)
                if event.invocation_id() == invocation_id && !matches!(event, InvocationEvent::Monitor { .. }) =>
            {
                Ok(Some(event))
            }
            other => Err(other),
        })
    }

    /// Wait until each refresh invocation reports `InvocationEvent` (or timeout).
    pub fn await_invocations(&mut self, invocation_ids: &[u64]) -> io::Result<()> {
        let mut pending: HashSet<u64> = invocation_ids.iter().copied().collect();
        pending.retain(|id| !self.pending_finished.remove(id));
        if pending.is_empty() {
            return Ok(());
        }
        self.read_until(Instant::now() + INVOCATION_WAIT, None, |message| match message {
            ServerMessage::InvocationEvent(event) if pending.remove(&event.invocation_id()) => Ok(pending.is_empty().then_some(())),
            other => Err(other),
        })
    }

    pub fn get_metrics(&mut self, host_id: &str, monitor_id: &str, start_time: i64, end_time: i64) -> io::Result<LMSResponse> {
        let (host_id, monitor_id) = (host_id.to_string(), monitor_id.to_string());
        let request_id = self.send(|request_id| ClientMessage::GetMetrics {
            request_id,
            host_id,
            monitor_id,
            start_time,
            end_time,
        })?;
        self.await_chart(request_id)
    }

    pub fn get_alerts(
        &mut self,
        host_id: &str,
        monitor_id: &str,
        search_text: &str,
        start_time: i64,
        end_time: i64,
    ) -> io::Result<LMSResponse> {
        let (host_id, monitor_id, search_text) = (host_id.to_string(), monitor_id.to_string(), search_text.to_string());
        let request_id = self.send(|request_id| ClientMessage::GetAlerts {
            request_id,
            host_id,
            monitor_id,
            search_text,
            start_time,
            end_time,
        })?;
        self.await_chart(request_id)
    }

    /// lmserver queries can exceed the default RPC wait, so the chart itself gets the invocation wait.
    fn await_chart(&mut self, request_id: u64) -> io::Result<LMSResponse> {
        let invocation_id = self.read_until(Instant::now() + RPC_WAIT, Some(request_id), |message| match message {
            ServerMessage::MetricsQuery { request_id: reply_id, invocation_id } if reply_id == request_id => Ok(Some(invocation_id)),
            other => Err(other),
        })?;
        self.read_until(Instant::now() + INVOCATION_WAIT, Some(request_id), |message| match message {
            ServerMessage::Chart(response) if response.request_id == invocation_id => Ok(Some(response)),
            other => Err(other),
        })
    }

    /// Reads until `accept` returns `Ok(Some(_))`. `Ok(None)` consumes the message and keeps waiting.
    /// Messages returned as `Err` get default handling: invocation events are buffered for a later await,
    /// errors for this request (or unscoped) are returned, and anything else is skipped.
    fn read_until<T>(
        &mut self,
        deadline: Instant,
        request_id: Option<u64>,
        mut accept: impl FnMut(ServerMessage) -> Result<Option<T>, ServerMessage>,
    ) -> io::Result<T> {
        loop {
            let message = self.read_message_until(deadline)?;
            match accept(message) {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {}
                Err(ServerMessage::InvocationEvent(event)) => self.buffer_invocation_event(event),
                Err(ServerMessage::Error {
                    request_id: error_request_id,
                    code,
                    message,
                }) => {
                    if error_request_id.is_none() || error_request_id == request_id {
                        return Err(io::Error::other(format!("core error [{code}]: {message}")));
                    }
                }
                Err(_) => {}
            }
        }
    }

    fn buffer_invocation_event(&mut self, event: InvocationEvent) {
        let invocation_id = event.invocation_id();
        if self.command_invocation_ids.contains(&invocation_id) && !matches!(event, InvocationEvent::Monitor { .. }) {
            self.pending_command_results.insert(invocation_id, event);
            return;
        }
        const PENDING_FINISHED_CAP: usize = 1024;
        if self.pending_finished.len() >= PENDING_FINISHED_CAP {
            self.pending_finished.clear();
        }
        self.pending_finished.insert(invocation_id);
    }

    /// Per-read timeouts restart on every frame, so long waits also need a wall-clock deadline.
    fn read_message_until(&mut self, deadline: Instant) -> io::Result<ServerMessage> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for lightkeeper-core"));
        }
        match &mut self.stream {
            #[cfg(unix)]
            Transport::Local(stream) => stream.set_read_timeout(Some(remaining))?,
            Transport::Remote(ssh) => ssh.set_timeout_ms(remaining.as_millis().clamp(1, u32::MAX as u128) as u32),
        }
        read_message(&mut self.stream)
    }
}

impl Drop for CoreClient {
    fn drop(&mut self) {
        let _ = write_message(&mut self.stream, &ClientMessage::Disconnect);
    }
}

#[cfg(unix)]
fn open_local(socket_path: &Path) -> io::Result<Transport> {
    let stream = UnixStream::connect(socket_path)?;
    stream.set_write_timeout(Some(RPC_WAIT))?;
    Ok(Transport::Local(stream))
}

fn open_remote(host: &str, user: &str, port: u16, remote_socket: &Path, auth: &SshAuth) -> io::Result<Transport> {
    Ok(Transport::Remote(SshStreamLocal::connect(host, user, port, remote_socket, auth)?))
}
