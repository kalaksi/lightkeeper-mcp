/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#![cfg(unix)]

use std::os::unix::net::UnixStream;

use lightkeeper::enums::Criticality;
use lightkeeper::module::command::CommandResult;
use lightkeeper::remote_core::protocol::{read_message, write_message, ClientMessage, ServerMessage, PROTOCOL_VERSION};
use lightkeeper::secrets_manager::SecretStoreStatus;
use lightkeeper::utils::ErrorMessage;
use lightkeeper_mcp::wire::{CoreClient, InvocationEvent};

#[test]
fn await_command_invocation_skips_updates_and_buffers_other_results() {
    let (client_stream, mut server) = UnixStream::pair().unwrap();
    let server_thread = std::thread::spawn(move || {
        read_message::<ClientMessage, _>(&mut server).unwrap();
        let connect = ServerMessage::Connect {
            protocol_version: PROTOCOL_VERSION,
            secret_store_status: SecretStoreStatus::Unlocked,
        };
        write_message(&mut server, &connect).unwrap();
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
