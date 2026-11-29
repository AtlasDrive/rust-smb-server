//! A CREATE that resolves to a file with writes queued on another handle,
//! and a rename or delete of such a file, wait for those writes. The reader
//! stays free meanwhile, and a request on the same handle is not held up by
//! its own lane. The backend parks writes to `slow*` files until the test
//! releases them; assertions are about order, not time.

mod common;

use std::time::Duration;

use common::client::{Create, DELETE, FILE_OPEN, FILE_OVERWRITE, RW};
use common::gated::{Gate, gated_share};
use common::transport::{
    WAIT, anonymous_tree, open_rw, read_body, read_response, settle, write_body,
};
use common::{build_header, framed, message, start_server};
use smb_server::wire::header::{Command, Smb2Header};
use smb_server::wire::messages::{CreateResponse, FileId, ReadResponse, SetInfoRequest};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const STATUS_PENDING: u32 = 0x0000_0103;
const FILE_RENAME_INFORMATION: u8 = 0x0A;
const FILE_DISPOSITION_INFORMATION: u8 = 0x0D;

fn msg(command: Command, mid: u64, sid: u64, tid: u32, body: &[u8]) -> Vec<u8> {
    message(&build_header(command, mid, sid, tid), body)
}

/// Writes the requests in one go, so the server reads them back to back.
async fn send(s: &mut TcpStream, messages: &[Vec<u8>]) {
    let bytes: Vec<u8> = messages.iter().flat_map(|m| framed(m)).collect();
    s.write_all(&bytes).await.expect("write");
}

fn assert_reply(reply: &(Smb2Header, Vec<u8>), command: Command, mid: u64, status: u32) {
    assert_eq!(reply.0.command, command, "command of reply to {mid}");
    assert_eq!(reply.0.message_id, mid, "reply order");
    assert_eq!(reply.0.channel_sequence_status, status, "status of {mid}");
}

async fn expect_reply(s: &mut TcpStream, command: Command, mid: u64, status: u32) {
    let reply = read_response(s).await;
    assert_reply(&reply, command, mid, status);
}

/// Like [`expect_reply`], and returns the reply.
async fn take_reply(
    s: &mut TcpStream,
    command: Command,
    mid: u64,
    status: u32,
) -> (Smb2Header, Vec<u8>) {
    let reply = read_response(s).await;
    assert_reply(&reply, command, mid, status);
    reply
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

/// A connection on the gated share with `slow.bin` open as handle A; the
/// next free MessageId is 5.
async fn slow_open() -> (TcpStream, u64, u32, FileId, std::sync::Arc<Gate>, TempDir) {
    let (builder, dir, gate) = gated_share(&[("slow.bin", b""), ("fast.bin", b"x")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let slow = open_rw(&mut s, 4, sid, tid, "slow.bin").await;
    (s, sid, tid, slow, gate, dir)
}

fn create(name: &str, disposition: u32, access: u32) -> Vec<u8> {
    Create {
        name,
        disposition,
        access,
        ..Create::default()
    }
    .body()
}

/// Opens `slow.bin` again, as handle B, with the right to rename and delete.
async fn open_b(s: &mut TcpStream, mid: u64, sid: u64, tid: u32) -> FileId {
    send(
        s,
        &[msg(
            Command::Create,
            mid,
            sid,
            tid,
            &create("slow.bin", FILE_OPEN, RW | DELETE),
        )],
    )
    .await;
    let reply = take_reply(s, Command::Create, mid, 0).await;
    CreateResponse::parse(&reply.1[64..]).unwrap().file_id
}

fn set_info_body(file_id: FileId, class: u8, buffer: Vec<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    SetInfoRequest {
        structure_size: 33,
        info_type: 1,
        file_information_class: class,
        buffer_length: buffer.len() as u32,
        buffer_offset: 0x60,
        reserved: 0,
        additional_information: 0,
        file_id,
        buffer,
    }
    .write_to(&mut body)
    .unwrap();
    body
}

fn rename_body(file_id: FileId, to: &str) -> Vec<u8> {
    let name = common::utf16le(to);
    let mut buffer = vec![0u8];
    buffer.extend_from_slice(&[0; 15]);
    buffer.extend_from_slice(&(name.len() as u32).to_le_bytes());
    buffer.extend_from_slice(&name);
    set_info_body(file_id, FILE_RENAME_INFORMATION, buffer)
}

fn delete_body(file_id: FileId) -> Vec<u8> {
    set_info_body(file_id, FILE_DISPOSITION_INFORMATION, vec![1])
}

/// Sends a WRITE on A that parks in the backend, and waits until it has.
async fn park_write(s: &mut TcpStream, sid: u64, tid: u32, a: FileId, gate: &Gate) {
    send(
        s,
        &[msg(Command::Write, 5, sid, tid, &write_body(a, 0, b"abc"))],
    )
    .await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
}

#[tokio::test]
async fn overwrite_create_waits_for_writes_on_another_handle() {
    let (mut s, sid, tid, a, gate, dir) = slow_open().await;
    park_write(&mut s, sid, tid, a, &gate).await;
    send(
        &mut s,
        &[msg(
            Command::Create,
            6,
            sid,
            tid,
            &create("slow.bin", FILE_OVERWRITE, RW),
        )],
    )
    .await;
    expect_reply(&mut s, Command::Create, 6, STATUS_PENDING).await;
    // The reader is free while the CREATE waits.
    assert!(settle(&mut s, 7).await.is_empty(), "ECHO waited");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 5, 0).await;
    expect_reply(&mut s, Command::Create, 6, 0).await;
    // The overwrite came after the write, so it left the file empty.
    let len = std::fs::metadata(dir.path().join("slow.bin"))
        .unwrap()
        .len();
    assert_eq!(len, 0, "the overwrite ran before the write");
}

#[tokio::test]
async fn open_on_a_new_handle_reads_earlier_writes() {
    let (mut s, sid, tid, a, gate, _dir) = slow_open().await;
    park_write(&mut s, sid, tid, a, &gate).await;
    send(
        &mut s,
        &[msg(
            Command::Create,
            6,
            sid,
            tid,
            &create("slow.bin", FILE_OPEN, RW),
        )],
    )
    .await;
    expect_reply(&mut s, Command::Create, 6, STATUS_PENDING).await;
    assert!(settle(&mut s, 7).await.is_empty(), "ECHO waited");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 5, 0).await;
    let reply = take_reply(&mut s, Command::Create, 6, 0).await;
    let b = CreateResponse::parse(&reply.1[64..]).unwrap().file_id;

    send(&mut s, &[msg(Command::Read, 8, sid, tid, &read_body(b, 3))]).await;
    let (hdr, frame) = read_response(&mut s).await;
    assert_eq!(hdr.channel_sequence_status, 0, "READ status");
    let read = ReadResponse::parse(&frame[64..]).unwrap();
    assert_eq!(read.data, b"abc");
}

#[tokio::test]
async fn create_of_another_file_does_not_wait() {
    let (mut s, sid, tid, a, gate, _dir) = slow_open().await;
    park_write(&mut s, sid, tid, a, &gate).await;
    send(
        &mut s,
        &[msg(
            Command::Create,
            6,
            sid,
            tid,
            &create("fast.bin", FILE_OPEN, RW),
        )],
    )
    .await;
    expect_reply(&mut s, Command::Create, 6, 0).await;

    gate.release(1);
    expect_reply(&mut s, Command::Write, 5, 0).await;
}

#[tokio::test]
async fn rename_on_another_handle_waits_for_writes() {
    let (mut s, sid, tid, a, gate, _dir) = slow_open().await;
    let b = open_b(&mut s, 5, sid, tid).await;
    send(
        &mut s,
        &[msg(Command::Write, 6, sid, tid, &write_body(a, 0, b"abc"))],
    )
    .await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
    send(
        &mut s,
        &[msg(
            Command::SetInfo,
            7,
            sid,
            tid,
            &rename_body(b, "moved.bin"),
        )],
    )
    .await;
    expect_reply(&mut s, Command::SetInfo, 7, STATUS_PENDING).await;
    assert!(settle(&mut s, 8).await.is_empty(), "ECHO waited");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 6, 0).await;
    expect_reply(&mut s, Command::SetInfo, 7, 0).await;
}

#[tokio::test]
async fn delete_on_another_handle_waits_for_writes() {
    let (mut s, sid, tid, a, gate, _dir) = slow_open().await;
    let b = open_b(&mut s, 5, sid, tid).await;
    send(
        &mut s,
        &[msg(Command::Write, 6, sid, tid, &write_body(a, 0, b"abc"))],
    )
    .await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
    send(
        &mut s,
        &[msg(Command::SetInfo, 7, sid, tid, &delete_body(b))],
    )
    .await;
    expect_reply(&mut s, Command::SetInfo, 7, STATUS_PENDING).await;
    assert!(settle(&mut s, 8).await.is_empty(), "ECHO waited");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 6, 0).await;
    expect_reply(&mut s, Command::SetInfo, 7, 0).await;
}

/// A SET_INFO behind the writes of its own handle is ordered by its own
/// lane, so it must not also wait for that lane (it would wait for itself).
#[tokio::test]
async fn set_info_behind_its_own_writes_stays_sync() {
    let (mut s, sid, tid, _a, gate, _dir) = slow_open().await;
    let b = open_b(&mut s, 5, sid, tid).await;
    send(
        &mut s,
        &[
            msg(Command::Write, 6, sid, tid, &write_body(b, 0, b"abc")),
            msg(Command::SetInfo, 7, sid, tid, &delete_body(b)),
        ],
    )
    .await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 6, 0).await;
    expect_reply(&mut s, Command::SetInfo, 7, 0).await;
}

/// A write that never finishes does not hold the CREATE past the ceiling.
#[tokio::test]
async fn lane_wait_gives_up_at_its_ceiling() {
    let (mut s, sid, tid, a, gate, _dir) = slow_open().await;
    park_write(&mut s, sid, tid, a, &gate).await;
    send(
        &mut s,
        &[msg(
            Command::Create,
            6,
            sid,
            tid,
            &create("slow.bin", FILE_OPEN, RW),
        )],
    )
    .await;
    expect_reply(&mut s, Command::Create, 6, STATUS_PENDING).await;
    // No release: the CREATE ends on its own, before the WRITE's reply.
    let reply = tokio::time::timeout(Duration::from_secs(10), read_response(&mut s))
        .await
        .expect("the CREATE kept waiting");
    assert_reply(&reply, Command::Create, 6, 0);

    gate.release(1);
    expect_reply(&mut s, Command::Write, 5, 0).await;
}
