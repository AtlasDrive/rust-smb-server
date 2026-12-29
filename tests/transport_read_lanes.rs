//! A wait for another handle's lane covers every frame queued there except a
//! standalone READ: a CREATE and a lease break acknowledgment do not wait for
//! a download, and still wait for what is queued behind it that changes the
//! file. The backend parks writes to `slow*` files and reads of `*held*`
//! files until the test releases them; assertions are about order, not time.

mod common;

use std::time::Duration;

use common::client::{Create, FILE_GENERIC_READ, FILE_OPEN, split_compound};
use common::gated::{Gate, gated_share};
use common::lease::{RWH, lease_ack_body, lease_reply, leased, parse_break, rqls_v1};
use common::transport::{
    WAIT, anonymous_tree, close_body, compound, open_rw, read_body, read_response, settle,
    write_body,
};
use common::{build_header, framed, message, start_server};
use smb_server::wire::header::{Command, Smb2Header};
use smb_server::wire::messages::{CreateResponse, FileId, ReadResponse};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const STATUS_PENDING: u32 = 0x0000_0103;
const KEY_A: [u8; 16] = [0xA1; 16];
/// Parks both its writes and its reads.
const FILE: &str = "slow-held.bin";

fn msg(command: Command, mid: u64, sid: u64, tid: u32, body: &[u8]) -> Vec<u8> {
    message(&build_header(command, mid, sid, tid), body)
}

/// Writes the requests in one go, so the server reads them back to back.
async fn send(s: &mut TcpStream, messages: &[Vec<u8>]) {
    let bytes: Vec<u8> = messages.iter().flat_map(|m| framed(m)).collect();
    s.write_all(&bytes).await.expect("write");
}

async fn take_reply(
    s: &mut TcpStream,
    command: Command,
    mid: u64,
    status: u32,
) -> (Smb2Header, Vec<u8>) {
    let reply = read_response(s).await;
    assert_eq!(reply.0.command, command, "command of reply to {mid}");
    assert_eq!(reply.0.message_id, mid, "reply order");
    assert_eq!(reply.0.channel_sequence_status, status, "status of {mid}");
    reply
}

/// Takes the reply to the READ `mid` and checks that it returns `abc`.
async fn expect_abc(s: &mut TcpStream, mid: u64) {
    let reply = take_reply(s, Command::Read, mid, 0).await;
    let read = ReadResponse::parse(&reply.1[64..]).unwrap();
    assert_eq!(read.data, b"abc");
}

/// Polls until `done` holds or [`WAIT`] has passed.
async fn until(mut done: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + WAIT;
    while tokio::time::Instant::now() < end {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    done()
}

/// Sends a WRITE of `abc` (MessageId 5), a READ of it (6) and the frames of
/// `more` on handle `a` together, then lets the WRITE finish, which leaves
/// the READ parked on the lane. The ECHO (`echo`) is answered while the WRITE
/// is parked, so the reader has queued everything before it: the READ did not
/// run inline. The WRITE's arrival alone would not show that.
async fn park_read(
    s: &mut TcpStream,
    sid: u64,
    tid: u32,
    a: FileId,
    gate: &Gate,
    more: &[u8],
    echo: u64,
) {
    let mut bytes = framed(&msg(Command::Write, 5, sid, tid, &write_body(a, 0, b"abc")));
    bytes.extend(framed(&msg(Command::Read, 6, sid, tid, &read_body(a, 3))));
    bytes.extend_from_slice(more);
    s.write_all(&bytes).await.expect("write");
    assert!(settle(s, echo).await.is_empty(), "replied while parked");
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
    gate.release(1);
    take_reply(s, Command::Write, 5, 0).await;
    assert!(
        until(|| gate.reads_arrived() == 1).await,
        "read never arrived"
    );
}

fn open_again() -> Vec<u8> {
    Create {
        name: FILE,
        ..Create::default()
    }
    .body()
}

#[tokio::test]
async fn create_does_not_wait_for_a_read_on_another_handle() {
    let (builder, _dir, gate) = gated_share(&[(FILE, b"")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, FILE).await;
    park_read(&mut s, sid, tid, a, &gate, &[], 7).await;

    send(&mut s, &[msg(Command::Create, 8, sid, tid, &open_again())]).await;
    take_reply(&mut s, Command::Create, 8, 0).await;

    gate.release_reads(1);
    expect_abc(&mut s, 6).await;
}

#[tokio::test]
async fn create_still_waits_for_a_close_behind_a_read() {
    let (builder, _dir, gate) = gated_share(&[(FILE, b"")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, FILE).await;
    let close = framed(&msg(Command::Close, 7, sid, tid, &close_body(a)));
    park_read(&mut s, sid, tid, a, &gate, &close, 8).await;

    send(&mut s, &[msg(Command::Create, 9, sid, tid, &open_again())]).await;
    take_reply(&mut s, Command::Create, 9, STATUS_PENDING).await;

    gate.release_reads(1);
    expect_abc(&mut s, 6).await;
    take_reply(&mut s, Command::Close, 7, 0).await;
    take_reply(&mut s, Command::Create, 9, 0).await;
}

/// Only a READ on its own is left out: a compound that starts with one is
/// waited for.
#[tokio::test]
async fn create_still_waits_for_a_compound_that_starts_with_a_read() {
    let (builder, _dir, gate) = gated_share(&[(FILE, b"")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, FILE).await;
    let chain = compound(&[
        msg(Command::Read, 7, sid, tid, &read_body(a, 3)),
        msg(Command::Close, 8, sid, tid, &close_body(a)),
    ]);
    park_read(&mut s, sid, tid, a, &gate, &chain, 9).await;

    send(&mut s, &[msg(Command::Create, 10, sid, tid, &open_again())]).await;
    take_reply(&mut s, Command::Create, 10, STATUS_PENDING).await;

    // One permit for the READ on its own, one for the compound's.
    gate.release_reads(2);
    expect_abc(&mut s, 6).await;
    let (_, frame) = read_response(&mut s).await;
    let replies: Vec<_> = split_compound(&frame)
        .iter()
        .map(|(hdr, _)| (hdr.message_id, hdr.channel_sequence_status))
        .collect();
    assert_eq!(replies, [(7, 0), (8, 0)]);
    take_reply(&mut s, Command::Create, 10, 0).await;
}

#[tokio::test]
async fn lease_ack_does_not_wait_for_a_read() {
    let (builder, _dir, gate) = gated_share(&[(FILE, b"")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut c1, sid, tid) = anonymous_tree(addr).await;
    let body = Create {
        name: FILE,
        ..leased(FILE, rqls_v1(KEY_A, RWH))
    }
    .body();
    send(&mut c1, &[msg(Command::Create, 4, sid, tid, &body)]).await;
    let reply = take_reply(&mut c1, Command::Create, 4, 0).await;
    let resp = CreateResponse::parse(&reply.1[64..]).unwrap();
    assert_eq!(lease_reply(&resp).expect("lease granted").state, RWH);
    park_read(&mut c1, sid, tid, resp.file_id, &gate, &[], 7).await;

    // A second connection's open breaks the lease.
    let (mut c2, sid2, tid2) = anonymous_tree(addr).await;
    let open = Create {
        name: FILE,
        access: FILE_GENERIC_READ,
        disposition: FILE_OPEN,
        ..Create::default()
    }
    .body();
    send(&mut c2, &[msg(Command::Create, 4, sid2, tid2, &open)]).await;
    take_reply(&mut c2, Command::Create, 4, STATUS_PENDING).await;
    let (hdr, frame) = read_response(&mut c1).await;
    assert_eq!(hdr.command, Command::OplockBreak, "the break");
    let state = parse_break(&frame).1.new_lease_state;

    let ack = lease_ack_body(KEY_A, state);
    send(&mut c1, &[msg(Command::OplockBreak, 8, sid, tid, &ack)]).await;
    take_reply(&mut c1, Command::OplockBreak, 8, 0).await;
    take_reply(&mut c2, Command::Create, 4, 0).await;

    gate.release_reads(1);
    expect_abc(&mut c1, 6).await;
}
