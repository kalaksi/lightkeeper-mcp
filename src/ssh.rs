/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use std::borrow::Cow;

use russh::client::{self, Handle};
use russh::keys::{self, Algorithm, HashAlg, PrivateKeyWithHashAlg};
use russh::{Channel, ChannelMsg};
use tokio::sync::mpsc as async_mpsc;

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct SshAuth {
    pub key_path: PathBuf,
    pub password_file: Option<PathBuf>,
    pub key_passphrase_file: Option<PathBuf>,
    pub key_passphrase: Option<String>,
    /// Expected host key from `LIGHTKEEPER_MCP_SSH_HOST_KEY` (`.pub` / known_hosts line or raw base64).
    pub host_key: Option<String>,
}

/// The SSH session runs on its own thread and runtime so that sync `Read` / `Write` work from async callers too.
pub struct SshStreamLocal {
    incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: async_mpsc::UnboundedSender<Vec<u8>>,
    read_buffer: Vec<u8>,
    read_timeout: Option<Duration>,
}

impl SshStreamLocal {
    /// Connect as `user@host:port` and open direct-streamlocal to `remote_socket`.
    pub fn connect(host: &str, user: &str, port: u16, remote_socket: &Path, auth: &SshAuth) -> io::Result<Self> {
        let remote = remote_socket
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "remote socket path is not UTF-8"))?
            .to_string();
        let host = host.trim_matches(|character| character == '[' || character == ']').to_string();
        let user = user.to_string();
        let auth = auth.clone();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (result_sender, result_receiver) = mpsc::channel();
        let (incoming_sender, incoming) = mpsc::channel();
        let (outgoing, outgoing_receiver) = async_mpsc::unbounded_channel();

        std::thread::spawn(move || {
            runtime.block_on(async move {
                let opened = tokio::time::timeout(SSH_CONNECT_TIMEOUT, open_channel(&host, &user, port, &remote, &auth))
                    .await
                    .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "SSH connection timed out")));
                match opened {
                    Ok((session, channel)) => {
                        let _ = result_sender.send(Ok(()));
                        pump(channel, incoming_sender, outgoing_receiver).await;
                        let _ = session.disconnect(russh::Disconnect::ByApplication, "", "").await;
                    }
                    Err(error) => {
                        let _ = result_sender.send(Err(error));
                    }
                }
            })
        });

        result_receiver
            .recv()
            .map_err(|_| io::Error::other("SSH thread exited unexpectedly"))??;
        // Default timeout for RPC; CoreClient raises it for chart waits.
        Ok(Self { incoming, outgoing, read_buffer: Vec::new(), read_timeout: Some(Duration::from_secs(10)) })
    }

    /// Read timeout in milliseconds. 0 waits forever.
    pub fn set_timeout_ms(&mut self, timeout_ms: u32) {
        self.read_timeout = (timeout_ms > 0).then(|| Duration::from_millis(timeout_ms as u64));
    }
}

impl Read for SshStreamLocal {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.read_buffer.is_empty() {
            let received = match self.read_timeout {
                Some(timeout) => self.incoming.recv_timeout(timeout).map_err(|error| match error {
                    mpsc::RecvTimeoutError::Timeout => Some(io::Error::new(io::ErrorKind::TimedOut, "SSH read timed out")),
                    mpsc::RecvTimeoutError::Disconnected => None,
                }),
                None => self.incoming.recv().map_err(|_| None),
            };
            match received {
                Ok(data) => self.read_buffer = data,
                Err(Some(error)) => return Err(error),
                Err(None) => return Ok(0),
            }
        }
        let length = buffer.len().min(self.read_buffer.len());
        buffer[..length].copy_from_slice(&self.read_buffer[..length]);
        self.read_buffer.drain(..length);
        Ok(length)
    }
}

impl Write for SshStreamLocal {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.outgoing
            .send(buffer.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "SSH channel closed"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn pump(
    mut channel: Channel<client::Msg>,
    incoming: mpsc::Sender<Vec<u8>>,
    mut outgoing: async_mpsc::UnboundedReceiver<Vec<u8>>,
) {
    loop {
        tokio::select! {
            message = channel.wait() => match message {
                Some(ChannelMsg::Data { data }) => {
                    if incoming.send(data.to_vec()).is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            data = outgoing.recv() => match data {
                Some(data) => {
                    if channel.data_bytes(data).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
}

struct KnownHostsCheck {
    host: String,
    port: u16,
    expected_host_key: Option<keys::PublicKey>,
}

impl client::Handler for KnownHostsCheck {
    type Error = SshError;

    async fn check_server_key(&mut self, server_public_key: &keys::PublicKeyOrCertificate) -> Result<bool, SshError> {
        let keys::PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key
        else {
            return Err(SshError(io::Error::other("SSH host certificates are not supported")));
        };
        let (host, port) = (&self.host, self.port);
        if let Some(expected) = &self.expected_host_key {
            if key != expected {
                return Err(SshError(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("SSH host key for {host}:{port} does not match LIGHTKEEPER_MCP_SSH_HOST_KEY"),
                )));
            }
        }
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let known_hosts_path = home.as_ref().map(|home| home.join(".ssh").join("known_hosts"));
        let Some(known_hosts_path) = known_hosts_path.filter(|path| path.is_file())
        else {
            if self.expected_host_key.is_some() {
                return Ok(true);
            }
            if home.is_none() {
                return Err(SshError(io::Error::new(
                    io::ErrorKind::NotFound,
                    "HOME and USERPROFILE are unset; set LIGHTKEEPER_MCP_SSH_HOST_KEY or known_hosts home",
                )));
            }
            return Err(SshError(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "SSH host key for {host}:{port} not in known_hosts; set LIGHTKEEPER_MCP_SSH_HOST_KEY or add it with ssh"
                ),
            )));
        };
        match keys::check_known_hosts_path(host, port, key, known_hosts_path) {
            Ok(true) => Ok(true),
            Ok(false) if self.expected_host_key.is_some() => Ok(true),
            Ok(false) => Err(SshError(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "SSH host key for {host}:{port} not in known_hosts; set LIGHTKEEPER_MCP_SSH_HOST_KEY or add it with ssh"
                ),
            ))),
            Err(keys::Error::KeyChanged { .. }) => Err(SshError(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("SSH host key mismatch for {host}:{port}"),
            ))),
            Err(error) => Err(SshError(io::Error::other(format!("SSH known_hosts check failed for {host}:{port}: {error}")))),
        }
    }
}

#[derive(Debug)]
struct SshError(io::Error);

impl From<russh::Error> for SshError {
    fn from(error: russh::Error) -> Self {
        SshError(io::Error::other(error.to_string()))
    }
}

async fn open_channel(
    host: &str,
    user: &str,
    port: u16,
    remote: &str,
    auth: &SshAuth,
) -> io::Result<(Handle<KnownHostsCheck>, Channel<client::Msg>)> {
    let expected_host_key = auth.host_key.as_deref().map(parse_expected_host_key).transpose()?;
    let handler = KnownHostsCheck {
        host: host.to_string(),
        port,
        expected_host_key: expected_host_key.clone(),
    };
    // When a host key is pinned, negotiate only that algorithm so russh does not pick another
    // key type the server also offers (e.g. ed25519 while the pin is ecdsa).
    let mut config = client::Config::default();
    // Detect dead tunnels without waiting for the next tool call's read timeout.
    config.keepalive_interval = Some(Duration::from_secs(30));
    config.keepalive_max = 3;
    if let Some(expected) = &expected_host_key {
        config.preferred.key = preferred_host_key_algorithms(expected);
    }
    let mut session = client::connect(Arc::new(config), (host, port), handler)
        .await
        .map_err(|error| error.0)?;
    authenticate(&mut session, user, auth).await?;
    let channel = session
        .channel_open_direct_streamlocal(remote)
        .await
        .map_err(|error| io::Error::other(format!("direct-streamlocal to {remote} failed: {error}")))?;
    Ok((session, channel))
}

/// Host-key algorithms to advertise so negotiation selects the pinned key type.
fn preferred_host_key_algorithms(expected: &keys::PublicKey) -> Cow<'static, [Algorithm]> {
    let algorithm = expected.algorithm();
    if algorithm.clone().is_rsa() {
        // RSA host keys share one public key across ssh-rsa / rsa-sha2-* algorithm names.
        Cow::Borrowed(&[
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            Algorithm::Rsa { hash: None },
        ])
    }
    else {
        Cow::Owned(vec![algorithm])
    }
}

/// Accepts a `.pub` line, a known_hosts line, or raw OpenSSH public-key base64.
fn parse_expected_host_key(value: &str) -> io::Result<keys::PublicKey> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    for (index, part) in parts.iter().enumerate() {
        if is_openssh_key_type(part) {
            if let Some(base64) = parts.get(index + 1) {
                if let Ok(key) = keys::parse_public_key_base64(base64) {
                    return Ok(key);
                }
            }
        }
    }
    for part in &parts {
        if let Ok(key) = keys::parse_public_key_base64(part) {
            return Ok(key);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid LIGHTKEEPER_MCP_SSH_HOST_KEY (expected OpenSSH .pub / known_hosts line or key base64)",
    ))
}

fn is_openssh_key_type(value: &str) -> bool {
    value.starts_with("ssh-") || value.starts_with("ecdsa-") || value.starts_with("sk-")
}

async fn authenticate(session: &mut Handle<KnownHostsCheck>, user: &str, auth: &SshAuth) -> io::Result<()> {
    if !auth.key_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("SSH private key not found: {}", auth.key_path.display()),
        ));
    }
    let passphrase = match &auth.key_passphrase_file {
        Some(path) => Some(read_secret_file(path)?),
        None => auth.key_passphrase.clone(),
    };
    let rsa_hash = session.best_supported_rsa_hash().await.ok().flatten().flatten();
    // Dedicated key only (no default id_*). Unencrypted keys use passphrase None.
    if let Ok(key) = keys::load_secret_key(&auth.key_path, passphrase.as_deref()) {
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
        if session.authenticate_publickey(user, key).await.is_ok_and(|result| result.success()) {
            return Ok(());
        }
    }
    if authenticate_with_agent(session, user, &auth.key_path, rsa_hash).await {
        return Ok(());
    }
    if let Some(password_file) = &auth.password_file {
        let password = read_secret_file(password_file)?;
        if session.authenticate_password(user, password).await.is_ok_and(|result| result.success()) {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SSH auth failed for {user} (key {} and password file {})",
                auth.key_path.display(),
                password_file.display()
            ),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "SSH auth failed for {user} with key {} (tried the key file and ssh-agent). For a passphrase-protected key, \
             add it to ssh-agent or set LIGHTKEEPER_MCP_SSH_KEY_PASSPHRASE_FILE",
            auth.key_path.display()
        ),
    ))
}

/// Uses only the agent identity matching `<key_path>.pub`, not every key loaded in the agent.
async fn authenticate_with_agent(
    session: &mut Handle<KnownHostsCheck>,
    user: &str,
    key_path: &Path,
    rsa_hash: Option<keys::HashAlg>,
) -> bool {
    let mut public_key_path = key_path.as_os_str().to_owned();
    public_key_path.push(".pub");
    let Some(public_key) = fs::read_to_string(&public_key_path)
        .ok()
        .and_then(|contents| contents.split_whitespace().nth(1).and_then(|base64| keys::parse_public_key_base64(base64).ok()))
    else {
        return false;
    };
    #[cfg(unix)]
    let agent = keys::agent::client::AgentClient::connect_env().await.map(|agent| agent.dynamic());
    #[cfg(windows)]
    let agent = keys::agent::client::AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
        .await
        .map(|agent| agent.dynamic());
    let Ok(mut agent) = agent
    else {
        return false;
    };
    let has_identity = agent.request_identities().await.is_ok_and(|identities| {
        identities
            .iter()
            .any(|identity| matches!(identity, keys::agent::AgentIdentity::PublicKey { key, .. } if *key == public_key))
    });
    has_identity
        && session
            .authenticate_publickey_with(user, public_key, rsa_hash, &mut agent)
            .await
            .is_ok_and(|result| result.success())
}

fn read_secret_file(path: &Path) -> io::Result<String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| io::Error::new(error.kind(), format!("failed to read {}: {error}", path.display())))?;
    Ok(contents.trim_end_matches(['\r', '\n']).to_string())
}
