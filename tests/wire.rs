/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#![cfg(unix)]

use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use lightkeeper::enums::Criticality;
use lightkeeper::mcp_access::McpCapabilities;
use lightkeeper::module::command::CommandResult;
use lightkeeper::remote_core::protocol::{read_message, write_message, ClientMessage, ServerMessage, PROTOCOL_VERSION};
use lightkeeper::secrets_manager::SecretStoreStatus;
use lightkeeper::utils::ErrorMessage;
use lightkeeper_mcp::wire::{is_transport_lost, CoreClient, InvocationEvent};

fn serve_connect(server: &mut UnixStream) {
    read_message::<ClientMessage, _>(server).unwrap();
    let connect = ServerMessage::Connect {
        protocol_version: PROTOCOL_VERSION,
        secret_store_status: SecretStoreStatus::Unlocked,
        writable: false,
    };
    write_message(server, &connect).unwrap();
}

#[test]
fn transport_lost_matches_disconnect_kinds() {
    assert!(is_transport_lost(&io::Error::new(io::ErrorKind::BrokenPipe, "SSH channel closed")));
    assert!(is_transport_lost(&io::Error::new(io::ErrorKind::UnexpectedEof, "eof")));
    assert!(is_transport_lost(&io::Error::new(io::ErrorKind::ConnectionReset, "reset")));
    assert!(!is_transport_lost(&io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for lightkeeper-core")));
    assert!(!is_transport_lost(&io::Error::new(io::ErrorKind::InvalidData, "protocol mismatch")));
}

#[test]
fn reconnects_after_peer_closes() {
    // Filesystem socket under temp (abstract `\0…` paths are rejected by Path on newer Rust).
    let socket_path = std::env::temp_dir().join(format!("lk-mcp-reconnect-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).unwrap();
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _remove_socket = RemoveOnDrop(socket_path.clone());
    let server_thread = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        serve_connect(&mut first);
        read_message::<ClientMessage, _>(&mut first).unwrap();
        write_message(
            &mut first,
            &ServerMessage::McpCapabilities {
                request_id: 1,
                capabilities: McpCapabilities {
                    enabled: true,
                    hosts: Vec::new(),
                },
            },
        )
        .unwrap();
        drop(first);

        let (mut second, _) = listener.accept().unwrap();
        serve_connect(&mut second);
        read_message::<ClientMessage, _>(&mut second).unwrap();
        write_message(
            &mut second,
            &ServerMessage::McpCapabilities {
                request_id: 1,
                capabilities: McpCapabilities {
                    enabled: false,
                    hosts: Vec::new(),
                },
            },
        )
        .unwrap();
        second
    });

    let mut client = CoreClient::connect(&socket_path).unwrap();
    assert!(client.get_mcp_capabilities().unwrap().enabled);
    // Peer closed; next write/read fails, then reconnect restores the session.
    thread::sleep(Duration::from_millis(50));
    let error = match client.get_mcp_capabilities() {
        Ok(_) => panic!("expected transport error after peer closed"),
        Err(error) => error,
    };
    assert!(is_transport_lost(&error), "{error}");
    client.reconnect().unwrap();
    assert!(!client.get_mcp_capabilities().unwrap().enabled);
    drop(server_thread.join().unwrap());
}

#[test]
fn await_command_invocation_skips_updates_and_buffers_other_results() {
    let (client_stream, mut server) = UnixStream::pair().unwrap();
    let server_thread = std::thread::spawn(move || {
        serve_connect(&mut server);
        for (request_id, invocation_id) in [(1, 5), (2, 9)] {
            read_message::<ClientMessage, _>(&mut server).unwrap();
            write_message(&mut server, &ServerMessage::ExecuteCommand { request_id, invocation_id }).unwrap();
        }
        write_message(&mut server, &ServerMessage::Timers { hosts_secs_left: 1, certs_secs_left: 1 }).unwrap();
        let result = CommandResult {
            command_id: "cmd".into(),
            message: "done".into(),
            progress: 100,
            ..Default::default()
        };
        let command = InvocationEvent::Command {
            invocation_id: 5,
            host_id: "web1".into(),
            result,
        };
        write_message(&mut server, &ServerMessage::InvocationEvent(command)).unwrap();
        let errors = vec![ErrorMessage {
            message: "failed".into(),
            criticality: Criticality::Error,
        }];
        let finished = InvocationEvent::Finished {
            invocation_id: 9,
            host_id: "web1".into(),
            errors,
        };
        write_message(&mut server, &ServerMessage::InvocationEvent(finished)).unwrap();
        server
    });

    let mut client = CoreClient::from_stream(client_stream).unwrap();
    assert_eq!(client.execute_command("web1", "cmd", &[]).unwrap(), 5);
    assert_eq!(client.execute_command("web1", "failing", &[]).unwrap(), 9);

    let InvocationEvent::Finished { host_id, errors, .. } = client.await_command_invocation(9).unwrap()
    else {
        panic!("expected Finished");
    };
    assert_eq!(host_id, "web1");
    assert_eq!(errors[0].message, "failed");

    let InvocationEvent::Command { result, .. } = client.await_command_invocation(5).unwrap()
    else {
        panic!("expected Command");
    };
    assert_eq!(result.command_id, "cmd");
    assert_eq!(result.message, "done");
    drop(server_thread.join().unwrap());
}
