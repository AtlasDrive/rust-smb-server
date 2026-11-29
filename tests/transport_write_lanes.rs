//! WRITEs to one file run in order on their own lane, so a slow write does
//! not hold up the connection. The backend parks writes to `slow*` files
//! until the test releases them; assertions are about order, not time.

mod common;

use std::time::Duration;

use common::gated::{Gate, Rec, gated_share};
use common::transport::{
    WAIT, anonymous_tree, close_body, compound, flush_body, open_rw, read_body, read_response,
    settle, write_body,
};
use common::{build_header, framed, message, start_server};
use smb_server::wire::header::{Command, Smb2Header};
use smb_server::wire::messages::{FileId, ReadResponse};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const FILE_CLOSED: u32 = 0xC000_0128;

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

fn slow_writes(log: &[Rec]) -> usize {
    log.iter()
        .filter(|rec| matches!(rec, Rec::Write { name, .. } if name == "slow.bin"))
        .count()
}

/// A connection on the gated share with `slow.bin` open; the next free
/// MessageId is 5.
async fn slow_open() -> (TcpStream, u64, u32, FileId, std::sync::Arc<Gate>, TempDir) {
    let (builder, dir, gate) = gated_share(&[("slow.bin", b""), ("fast.bin", b"x")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let slow = open_rw(&mut s, 4, sid, tid, "slow.bin").await;
    (s, sid, tid, slow, gate, dir)
}

#[tokio::test]
async fn echo_is_answered_behind_slow_writes() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    let writes: Vec<_> = (0..8)
        .map(|i| {
            msg(
                Command::Write,
                5 + i,
                sid,
                tid,
                &write_body(slow, i * 4096, &[7; 4096]),
            )
        })
        .collect();
    send(&mut s, &writes).await;

    assert!(
        settle(&mut s, 13).await.is_empty(),
        "ECHO waited for a write"
    );
    assert_eq!(slow_writes(&gate.log()), 0, "a write ran while parked");

    gate.release(8);
    for i in 0..8 {
        expect_reply(&mut s, Command::Write, 5 + i, 0).await;
    }
}

#[tokio::test]
async fn writes_on_two_files_do_not_wait_on_each_other() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    let fast = open_rw(&mut s, 5, sid, tid, "fast.bin").await;
    let mut requests: Vec<_> = (0..4)
        .map(|i| {
            msg(
                Command::Write,
                6 + i,
                sid,
                tid,
                &write_body(slow, i * 8, &[1; 8]),
            )
        })
        .collect();
    requests.push(msg(
        Command::Write,
        10,
        sid,
        tid,
        &write_body(fast, 0, b"fast"),
    ));
    send(&mut s, &requests).await;

    expect_reply(&mut s, Command::Write, 10, 0).await;

    gate.release(4);
    for i in 0..4 {
        expect_reply(&mut s, Command::Write, 6 + i, 0).await;
    }
}

/// The write is running, parked in the backend, when the FLUSH arrives: the
/// lane must count it as busy until its reply is sent.
#[tokio::test]
async fn flush_waits_for_a_write_that_has_started() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    send(
        &mut s,
        &[msg(Command::Write, 5, sid, tid, &write_body(slow, 0, b"x"))],
    )
    .await;
    assert!(until(|| gate.arrived() >= 1).await, "no write started");
    send(
        &mut s,
        &[msg(Command::Flush, 6, sid, tid, &flush_body(slow))],
    )
    .await;

    assert!(settle(&mut s, 7).await.is_empty(), "FLUSH ran ahead");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 5, 0).await;
    expect_reply(&mut s, Command::Flush, 6, 0).await;
}

#[tokio::test]
async fn flush_waits_for_queued_writes() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    let mut requests: Vec<_> = (0..4)
        .map(|i| {
            msg(
                Command::Write,
                5 + i,
                sid,
                tid,
                &write_body(slow, i * 8, &[2; 8]),
            )
        })
        .collect();
    requests.push(msg(Command::Flush, 9, sid, tid, &flush_body(slow)));
    send(&mut s, &requests).await;

    assert!(settle(&mut s, 10).await.is_empty(), "FLUSH ran ahead");

    gate.release(4);
    for i in 0..4 {
        expect_reply(&mut s, Command::Write, 5 + i, 0).await;
    }
    expect_reply(&mut s, Command::Flush, 9, 0).await;

    let log = gate.log();
    let flush = log
        .iter()
        .position(|rec| matches!(rec, Rec::Flush(_)))
        .expect("flush reached the backend");
    assert_eq!(slow_writes(&log[..flush]), 4, "FLUSH before the writes");
}

#[tokio::test]
async fn read_sees_queued_write() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    send(
        &mut s,
        &[
            msg(
                Command::Write,
                5,
                sid,
                tid,
                &write_body(slow, 0, b"lane-bytes"),
            ),
            msg(Command::Read, 6, sid, tid, &read_body(slow, 10)),
        ],
    )
    .await;

    assert!(settle(&mut s, 7).await.is_empty(), "READ ran ahead");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 5, 0).await;
    let (hdr, frame) = read_response(&mut s).await;
    assert_eq!(hdr.command, Command::Read);
    assert_eq!(hdr.message_id, 6);
    assert_eq!(hdr.channel_sequence_status, 0);
    let read = ReadResponse::parse(&frame[64..]).expect("read response");
    assert_eq!(read.data, b"lane-bytes");
}

#[tokio::test]
async fn close_after_writes_is_ordered() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    let mut requests: Vec<_> = (0..3)
        .map(|i| {
            msg(
                Command::Write,
                5 + i,
                sid,
                tid,
                &write_body(slow, i * 8, &[3; 8]),
            )
        })
        .collect();
    requests.push(msg(Command::Close, 8, sid, tid, &close_body(slow)));
    requests.push(msg(
        Command::Write,
        9,
        sid,
        tid,
        &write_body(slow, 0, &[4; 8]),
    ));
    send(&mut s, &requests).await;

    assert!(settle(&mut s, 10).await.is_empty(), "CLOSE ran ahead");

    gate.release(3);
    for i in 0..3 {
        expect_reply(&mut s, Command::Write, 5 + i, 0).await;
    }
    expect_reply(&mut s, Command::Close, 8, 0).await;
    expect_reply(&mut s, Command::Write, 9, FILE_CLOSED).await;

    let log = gate.log();
    let closes: Vec<_> = log
        .iter()
        .enumerate()
        .filter(|(_, rec)| **rec == Rec::Close("slow.bin".into()))
        .collect();
    assert_eq!(closes.len(), 1, "one close of slow.bin: {log:?}");
    assert_eq!(
        slow_writes(&log[..closes[0].0]),
        3,
        "writes before the close"
    );
}

#[tokio::test]
async fn compound_on_a_busy_file_runs_after_its_writes() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    let fast = open_rw(&mut s, 5, sid, tid, "fast.bin").await;
    send(
        &mut s,
        &[msg(Command::Write, 6, sid, tid, &write_body(slow, 0, b"x"))],
    )
    .await;
    let chain = compound(&[
        msg(Command::Read, 7, sid, tid, &read_body(fast, 1)),
        msg(Command::Flush, 8, sid, tid, &flush_body(slow)),
    ]);
    s.write_all(&chain).await.expect("write");

    assert!(settle(&mut s, 9).await.is_empty(), "compound ran ahead");

    gate.release(1);
    expect_reply(&mut s, Command::Write, 6, 0).await;
    let (hdr, _) = read_response(&mut s).await;
    assert_eq!(hdr.command, Command::Read);
    assert_eq!(hdr.message_id, 7);
}

#[tokio::test]
async fn dropped_connection_with_queued_writes_closes_the_file_once() {
    let (mut s, sid, tid, slow, gate, _dir) = slow_open().await;
    let writes: Vec<_> = (0..4)
        .map(|i| {
            msg(
                Command::Write,
                5 + i,
                sid,
                tid,
                &write_body(slow, i * 8, &[5; 8]),
            )
        })
        .collect();
    send(&mut s, &writes).await;
    assert!(until(|| gate.arrived() >= 1).await, "no write started");
    drop(s);
    gate.release(4);

    let close = Rec::Close("slow.bin".into());
    assert!(
        until(|| gate.log().contains(&close)).await,
        "file never closed"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let log = gate.log();
    let closes = log.iter().filter(|rec| **rec == close).count();
    assert_eq!(closes, 1, "closed once: {log:?}");
    let at = log.iter().position(|rec| *rec == close).unwrap();
    assert!(
        log[at..].iter().all(|rec| *rec == close),
        "a call after the close: {log:?}"
    );
}
