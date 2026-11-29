//! A lease break acknowledgment waits for the WRITEs this connection has
//! queued on the opens under the lease key, so a CREATE that was blocked on
//! the break sees them. The wait goes off the reader (an interim reply) and
//! ends at the lane-wait ceiling. The teardown tests cover the shutdown
//! join: a lane frame running when the client goes away finishes if it
//! finishes within `io_timeout` (the grace), and the frames queued behind it
//! run too unless the writer has gone, in which case the lane exits before
//! starting them. Past the grace the running backend call is aborted (cut).
//! The backend parks writes to `slow*` files until the test releases them;
//! assertions are about order, not time.

mod common;

use std::time::Duration;

use common::client::{Create, FILE_GENERIC_READ, FILE_OPEN};
use common::gated::{Gate, Rec, gated_share};
use common::lease::{RWH, lease_ack_body, lease_reply, leased, parse_break, rqls_v1};
use common::transport::{
    ECHO_BODY, WAIT, anonymous_tree, open_rw, read_body, read_response, settle, write_body,
};
use common::{build_header, framed, message, start_server};
use smb_server::SmbServerBuilder;
use smb_server::wire::header::{Command, Smb2Header};
use smb_server::wire::messages::{CreateResponse, FileId, ReadResponse};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const STATUS_PENDING: u32 = 0x0000_0103;
const KEY_A: [u8; 16] = [0xA1; 16];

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

struct Leased {
    c1: TcpStream,
    sid: u64,
    tid: u32,
    /// `slow.bin`, open on `c1` under lease `KEY_A`.
    a: FileId,
    addr: std::net::SocketAddr,
    gate: std::sync::Arc<Gate>,
    _dir: TempDir,
    _handle: tokio::task::JoinHandle<()>,
}

/// A connection with `file` open under a lease on key `KEY_A`; the next
/// free MessageId is 5.
async fn leased_on(file: &str) -> Leased {
    let (builder, dir, gate) = gated_share(&[("slow.bin", b""), ("fast.bin", b"x")]);
    let (addr, handle) = start_server(builder).await;
    let (mut c1, sid, tid) = anonymous_tree(addr).await;
    let body = Create {
        name: file,
        ..leased(file, rqls_v1(KEY_A, RWH))
    }
    .body();
    send(&mut c1, &[msg(Command::Create, 4, sid, tid, &body)]).await;
    let reply = take_reply(&mut c1, Command::Create, 4, 0).await;
    let resp = CreateResponse::parse(&reply.1[64..]).unwrap();
    assert_eq!(lease_reply(&resp).expect("lease granted").state, RWH);
    Leased {
        c1,
        sid,
        tid,
        a: resp.file_id,
        addr,
        gate,
        _dir: dir,
        _handle: handle,
    }
}

fn open_read(name: &str) -> Vec<u8> {
    Create {
        name,
        access: FILE_GENERIC_READ,
        disposition: FILE_OPEN,
        ..Create::default()
    }
    .body()
}

/// c2 opens `name` (MessageId 4): it goes interim on the break, and c1 gets
/// the break. Returns c2 and the state the break allows.
async fn open_from_c2(l: &mut Leased, name: &str) -> (TcpStream, u64, u32, u32) {
    let (mut c2, sid2, tid2) = anonymous_tree(l.addr).await;
    send(
        &mut c2,
        &[msg(Command::Create, 4, sid2, tid2, &open_read(name))],
    )
    .await;
    expect_reply(&mut c2, Command::Create, 4, STATUS_PENDING).await;
    let (hdr, frame) = read_response(&mut l.c1).await;
    assert_eq!(hdr.command, Command::OplockBreak, "the break");
    let (_, notice) = parse_break(&frame);
    (c2, sid2, tid2, notice.new_lease_state)
}

async fn write_abc(l: &mut Leased) {
    send(
        &mut l.c1,
        &[msg(
            Command::Write,
            5,
            l.sid,
            l.tid,
            &write_body(l.a, 0, b"abc"),
        )],
    )
    .await;
    assert!(until(|| l.gate.arrived() == 1).await, "write never arrived");
}

async fn ack_and_echo(l: &mut Leased, state: u32) {
    send(
        &mut l.c1,
        &[
            msg(
                Command::OplockBreak,
                6,
                l.sid,
                l.tid,
                &lease_ack_body(KEY_A, state),
            ),
            msg(Command::Echo, 7, l.sid, l.tid, &ECHO_BODY),
        ],
    )
    .await;
}

#[tokio::test]
async fn break_ack_waits_for_the_holders_writes() {
    let mut l = leased_on("slow.bin").await;
    write_abc(&mut l).await;
    let (mut c2, sid2, tid2, state) = open_from_c2(&mut l, "slow.bin").await;
    ack_and_echo(&mut l, state).await;
    expect_reply(&mut l.c1, Command::OplockBreak, 6, STATUS_PENDING).await;
    expect_reply(&mut l.c1, Command::Echo, 7, 0).await;
    assert!(settle(&mut c2, 5).await.is_empty(), "CREATE ran early");

    l.gate.release(1);
    expect_reply(&mut l.c1, Command::Write, 5, 0).await;
    expect_reply(&mut l.c1, Command::OplockBreak, 6, 0).await;
    let reply = take_reply(&mut c2, Command::Create, 4, 0).await;
    let b = CreateResponse::parse(&reply.1[64..]).unwrap().file_id;
    // The open sees the write.
    let hdr = build_header(Command::Read, 6, sid2, tid2);
    c2.write_all(&framed(&message(&hdr, &read_body(b, 3))))
        .await
        .unwrap();
    let read = take_reply(&mut c2, Command::Read, 6, 0).await;
    let resp = ReadResponse::parse(&read.1[64..]).unwrap();
    assert_eq!(&resp.data[..], b"abc");
}

#[tokio::test]
async fn break_ack_with_no_writes_queued_stays_sync() {
    let mut l = leased_on("slow.bin").await;
    let (_c2, _, _, state) = open_from_c2(&mut l, "slow.bin").await;
    ack_and_echo(&mut l, state).await;
    expect_reply(&mut l.c1, Command::OplockBreak, 6, 0).await;
    expect_reply(&mut l.c1, Command::Echo, 7, 0).await;
}

#[tokio::test]
async fn break_ack_does_not_wait_for_another_files_writes() {
    let mut l = leased_on("fast.bin").await;
    // slow.bin, no lease, with a parked write.
    let slow = open_rw(&mut l.c1, 5, l.sid, l.tid, "slow.bin").await;
    send(
        &mut l.c1,
        &[msg(
            Command::Write,
            6,
            l.sid,
            l.tid,
            &write_body(slow, 0, b"abc"),
        )],
    )
    .await;
    assert!(until(|| l.gate.arrived() == 1).await, "write never arrived");
    let (_c2, _, _, state) = open_from_c2(&mut l, "fast.bin").await;
    send(
        &mut l.c1,
        &[msg(
            Command::OplockBreak,
            7,
            l.sid,
            l.tid,
            &lease_ack_body(KEY_A, state),
        )],
    )
    .await;
    expect_reply(&mut l.c1, Command::OplockBreak, 7, 0).await;
    l.gate.release(1);
    expect_reply(&mut l.c1, Command::Write, 6, 0).await;
}

#[tokio::test]
async fn break_ack_wait_gives_up_at_its_ceiling() {
    let mut l = leased_on("slow.bin").await;
    write_abc(&mut l).await;
    let (_c2, _, _, state) = open_from_c2(&mut l, "slow.bin").await;
    ack_and_echo(&mut l, state).await;
    expect_reply(&mut l.c1, Command::OplockBreak, 6, STATUS_PENDING).await;
    expect_reply(&mut l.c1, Command::Echo, 7, 0).await;
    // No release: the wait ends on its own, before the WRITE's reply.
    let reply = tokio::time::timeout(Duration::from_secs(10), read_response(&mut l.c1))
        .await
        .expect("the ack ends at the ceiling");
    assert_reply(&reply, Command::OplockBreak, 6, 0);
    l.gate.release(1);
    expect_reply(&mut l.c1, Command::Write, 5, 0).await;
}

/// `slow.bin` open plain, a WRITE of "abc"@0 parked, "def"@3 queued behind.
async fn parked_pair(
    builder: SmbServerBuilder,
    dir: &TempDir,
) -> (TcpStream, std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let _ = dir;
    let (addr, handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, "slow.bin").await;
    send(
        &mut s,
        &[
            msg(Command::Write, 5, sid, tid, &write_body(a, 0, b"abc")),
            msg(Command::Write, 6, sid, tid, &write_body(a, 3, b"def")),
        ],
    )
    .await;
    (s, addr, handle)
}

fn has(gate: &Gate, f: impl Fn(&Rec) -> bool) -> bool {
    gate.log().iter().any(f)
}

fn is_cut_or_close(r: &Rec) -> bool {
    matches!(r, Rec::Cut(_) | Rec::Close(_))
}

#[tokio::test]
async fn parked_write_at_half_close_is_applied() {
    let (builder, dir, gate) = gated_share(&[("slow.bin", b"")]);
    let (mut s, _addr, _h) = parked_pair(builder, &dir).await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
    s.shutdown().await.unwrap();
    // The lane is held by the parked write; nothing is cut or closed yet.
    let end = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < end {
        assert!(!has(&gate, is_cut_or_close), "{:?}", gate.log());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    gate.release(2);
    expect_reply(&mut s, Command::Write, 5, 0).await;
    expect_reply(&mut s, Command::Write, 6, 0).await;
    assert!(
        until(|| has(&gate, |r| matches!(r, Rec::Close(_)))).await,
        "never closed"
    );
    let log = gate.log();
    assert!(!log.iter().any(|r| matches!(r, Rec::Cut(_))), "{log:?}");
    assert_eq!(
        log,
        vec![
            Rec::Write {
                name: "slow.bin".into(),
                offset: 0
            },
            Rec::Write {
                name: "slow.bin".into(),
                offset: 3
            },
            Rec::Close("slow.bin".into()),
        ]
    );
    assert_eq!(
        std::fs::read(dir.path().join("slow.bin")).unwrap(),
        b"abcdef"
    );
}

#[tokio::test]
async fn parked_write_at_drop_is_applied_or_never_started() {
    let (builder, dir, gate) = gated_share(&[("slow.bin", b"")]);
    let (s, _addr, _h) = parked_pair(builder, &dir).await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
    drop(s);
    let end = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < end {
        assert!(!has(&gate, is_cut_or_close), "{:?}", gate.log());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    gate.release(2);
    assert!(
        until(|| has(&gate, |r| matches!(r, Rec::Close(_)))).await,
        "never closed"
    );
    let log = gate.log();
    assert!(!log.iter().any(|r| matches!(r, Rec::Cut(_))), "{log:?}");
    let w = |offset| Rec::Write {
        name: "slow.bin".into(),
        offset,
    };
    assert!(log.contains(&w(0)), "{log:?}");
    let content = std::fs::read(dir.path().join("slow.bin")).unwrap();
    if log.contains(&w(3)) {
        assert_eq!(content, b"abcdef");
    } else {
        assert_eq!(gate.arrived(), 1, "{log:?}");
        assert_eq!(content, b"abc");
    }
}

#[tokio::test]
async fn parked_write_past_the_grace_is_cut_and_the_rest_never_start() {
    let (builder, _dir, gate) = gated_share(&[("slow.bin", b"")]);
    let (mut s, _addr, _h) = parked_pair(builder.io_timeout(Duration::from_secs(1)), &_dir).await;
    assert!(until(|| gate.arrived() == 1).await, "write never arrived");
    s.shutdown().await.unwrap();
    assert!(
        until(|| has(&gate, |r| matches!(r, Rec::Cut(n) if n == "slow.bin"))).await,
        "no cut seen: {:?}",
        gate.log()
    );
    assert_eq!(gate.arrived(), 1);
    assert!(!has(&gate, |r| matches!(r, Rec::Write { .. })));
    gate.release(2);
}
