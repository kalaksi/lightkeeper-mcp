/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

//! Embedded ssh2 client for remote mcp.sock (direct-streamlocal).
//! Dedicated private key required; optional password from a file. No agent / default ids / prompts.

use std::fs;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ssh2::{KnownHostFileKind, Session};

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub struct SshAuth {
    pub key_path: PathBuf,
    pub password_file: Option<PathBuf>,
}

pub struct SshStreamLocal {
    session: Session,
    channel: ssh2::Channel,
}

impl SshStreamLocal {
    /// Connect as `user@host:port` and open direct-streamlocal to `remote_socket`.
    pub fn connect(host: &str, user: &str, port: u16, remote_socket: &Path, auth: &SshAuth) -> io::Result<Self> {
        let tcp = connect_tcp(host, port)?;
        tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(30)))?;

        let mut session = Session::new().map_err(ssh_io_error)?;
        session.set_tcp_stream(tcp);
        session.set_timeout(SSH_CONNECT_TIMEOUT.as_millis() as u32);
        session.handshake().map_err(ssh_io_error)?;
        verify_known_host(&session, host, port)?;
        authenticate(&session, user, auth)?;

        let remote = remote_socket
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "remote socket path is not UTF-8"))?;
        let channel = session
            .channel_direct_streamlocal(remote, None)
            .map_err(|error| io::Error::new(io::ErrorKind::Other, format!("direct-streamlocal to {remote} failed: {error}")))?;

        // Default session timeout for RPC; CoreClient raises it for chart waits.
        session.set_timeout(10_000);
        Ok(Self { session, channel })
    }

    pub fn channel_mut(&mut self) -> &mut ssh2::Channel {
        &mut self.channel
    }

    /// libssh2 session timeout in milliseconds. 0 waits forever.
    pub fn set_timeout_ms(&self, timeout_ms: u32) {
        self.session.set_timeout(timeout_ms);
    }
}

fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let address = format_host_port(host, port);
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {address}"));
    for socket_addr in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&socket_addr, SSH_CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn format_host_port(host: &str, port: u16) -> String {
    let host = host.trim_matches(|character| character == '[' || character == ']');
    if host.contains(':') {
        format!("[{host}]:{port}")
    }
    else {
        format!("{host}:{port}")
    }
}

fn authenticate(session: &Session, user: &str, auth: &SshAuth) -> io::Result<()> {
    if session.authenticated() {
        return Ok(());
    }
    if !auth.key_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("SSH private key not found: {}", auth.key_path.display()),
        ));
    }
    // Dedicated key only (no agent / default id_*). Unencrypted keys use passphrase None.
    if session.userauth_pubkey_file(user, None, &auth.key_path, None).is_ok() && session.authenticated() {
        return Ok(());
    }
    if let Some(password_file) = &auth.password_file {
        let password = read_secret_file(password_file)?;
        if session.userauth_password(user, &password).is_ok() && session.authenticated() {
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
            "SSH auth failed for {user} with key {} (set LIGHTKEEPER_MCP_SSH_PASSWORD_FILE for password auth)",
            auth.key_path.display()
        ),
    ))
}

fn read_secret_file(path: &Path) -> io::Result<String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| io::Error::new(error.kind(), format!("failed to read {}: {error}", path.display())))?;
    Ok(contents.trim_end_matches(['\r', '\n']).to_string())
}

fn verify_known_host(session: &Session, host: &str, port: u16) -> io::Result<()> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "HOME is unset; cannot verify SSH known_hosts",
        ));
    };
    let known_hosts_path = home.join(".ssh").join("known_hosts");
    let mut known_hosts = session.known_hosts().map_err(ssh_io_error)?;
    if known_hosts_path.is_file() {
        known_hosts
            .read_file(&known_hosts_path, KnownHostFileKind::OpenSSH)
            .map_err(ssh_io_error)?;
    }
    let (key, _key_type) = session
        .host_key()
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "SSH server offered no host key"))?;
    let host = host.trim_matches(|character| character == '[' || character == ']');
    match known_hosts.check_port(host, port, key) {
        ssh2::CheckResult::Match => Ok(()),
        ssh2::CheckResult::NotFound => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SSH host key for {host}:{port} not in known_hosts; add it with ssh first"),
        )),
        ssh2::CheckResult::Mismatch => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SSH host key mismatch for {host}:{port}"),
        )),
        ssh2::CheckResult::Failure => Err(io::Error::new(
            io::ErrorKind::Other,
            format!("SSH known_hosts check failed for {host}:{port}"),
        )),
    }
}

fn ssh_io_error(error: ssh2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, error.to_string())
}
