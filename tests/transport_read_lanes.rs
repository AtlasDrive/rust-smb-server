//! A standalone READ runs on its handle's lane: the connection's other
//! requests go on while it waits for the backend, the requests on its handle
//! wait for it, and only a limited number run at once. A wait for another
//! handle's lane covers every frame queued there except a standalone READ: a
//! CREATE and a lease break acknowledgment do not wait for a download, and
//! still wait for what is queued behind it that changes the file. The backend
//! parks writes to `slow*` files and reads of `*held*` files until the test
//! releases them; assertions are about order, not time.

mod common;

use std::time::Duration;

use common::client::{Create, FILE_GENERIC_READ, FILE_OPEN, split_compound};
use common::gated::{Gate, Rec, gated_share};
use common::lease::{RWH, lease_ack_body, lease_reply, leased, parse_break, rqls_v1};
use common::rpc::{PTYPE_BIND_ACK, assert_pdu, pipe_create, srvsvc_bind};
use common::transport::{
    ECHO_BODY, WAIT, anonymous_tree, assert_closed, assert_open, close_body, compound, flush_body,
    open_rw, read_body, read_response, settle, write_body,
};
use common::{build_header, framed, message, start_server, start_with_shutdown, tree_connect_body};
use smb_server::ntstatus::STATUS_CANCELLED;
use smb_server::wire::header::{Command, Smb2Header};
use smb_server::wire::messages::{CreateResponse, FileId, ReadResponse};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const STATUS_PENDING: u32 = 0x0000_0103;
const KEY_A: [u8; 16] = [0xA1; 16];
/// Parks both its writes and its reads.
const FILE: &str = "slow-held.bin";
/// Parks its reads only.
const HELD: &str = "held.bin";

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

/// Sends a READ of `a` (`mid`), whose lane is idle, and `more` behind it
/// together, and waits for the READ to park.
async fn park_idle_read(
    s: &mut TcpStream,
    mid: u64,
    sid: u64,
    tid: u32,
    a: FileId,
    gate: &Gate,
    more: &[Vec<u8>],
) {
    let mut messages = vec![msg(Command::Read, mid, sid, tid, &read_body(a, 3))];
    messages.extend_from_slice(more);
    send(s, &messages).await;
    assert!(
        until(|| gate.reads_arrived() == 1).await,
        "read never arrived"
    );
}

fn closes(gate: &Gate, name: &str) -> usize {
    let close = Rec::Close(name.to_string());
    gate.log().iter().filter(|rec| **rec == close).count()
}

#[tokio::test]
async fn echo_is_answered_while_a_read_is_parked() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &[]).await;

    send(&mut s, &[msg(Command::Echo, 6, sid, tid, &ECHO_BODY)]).await;
    take_reply(&mut s, Command::Echo, 6, 0).await;

    gate.release_reads(1);
    expect_abc(&mut s, 5).await;
}

#[tokio::test]
async fn a_save_on_another_file_finishes_while_a_read_is_parked() {
    let (builder, dir, gate) = gated_share(&[(HELD, b"abc"), ("fast.bin", b"")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &[]).await;

    let create = Create {
        name: "fast.bin",
        ..Create::default()
    }
    .body();
    send(&mut s, &[msg(Command::Create, 6, sid, tid, &create)]).await;
    let reply = take_reply(&mut s, Command::Create, 6, 0).await;
    let b = CreateResponse::parse(&reply.1[64..]).unwrap().file_id;
    send(
        &mut s,
        &[
            msg(Command::Write, 7, sid, tid, &write_body(b, 0, b"new")),
            msg(Command::Flush, 8, sid, tid, &flush_body(b)),
            msg(Command::Close, 9, sid, tid, &close_body(b)),
        ],
    )
    .await;
    take_reply(&mut s, Command::Write, 7, 0).await;
    take_reply(&mut s, Command::Flush, 8, 0).await;
    take_reply(&mut s, Command::Close, 9, 0).await;
    assert_eq!(std::fs::read(dir.path().join("fast.bin")).unwrap(), b"new");

    gate.release_reads(1);
    expect_abc(&mut s, 5).await;
}

#[tokio::test]
async fn requests_on_the_handle_wait_for_its_read() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    let more = [
        msg(Command::Write, 6, sid, tid, &write_body(a, 0, b"xyz")),
        msg(Command::Close, 7, sid, tid, &close_body(a)),
    ];
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &more).await;

    let early = settle(&mut s, 8).await;
    assert!(early.is_empty(), "answered beside the READ: {early:?}");

    gate.release_reads(1);
    expect_abc(&mut s, 5).await;
    take_reply(&mut s, Command::Write, 6, 0).await;
    take_reply(&mut s, Command::Close, 7, 0).await;
    let log = gate.log();
    assert_eq!(log.last(), Some(&Rec::Close(HELD.to_string())), "{log:?}");
}

#[tokio::test]
async fn at_most_the_limit_of_reads_run() {
    let names = ["held1.bin", "held2.bin", "held3.bin"];
    let (builder, _dir, gate) = gated_share(&names.map(|name| (name, &b"abc"[..])));
    let (addr, _handle) = start_server(builder.max_concurrent_reads(2)).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let mut reads = Vec::new();
    for (name, mid) in names.into_iter().zip(4..) {
        let file = open_rw(&mut s, mid, sid, tid, name).await;
        reads.push(msg(Command::Read, mid + 3, sid, tid, &read_body(file, 3)));
    }
    send(&mut s, &reads).await;
    assert!(
        until(|| gate.reads_arrived() >= 2).await,
        "reads never arrived"
    );
    assert!(settle(&mut s, 10).await.is_empty());
    assert_eq!(gate.reads_arrived(), 2);

    // One read ends, and the third takes its permit.
    gate.release_reads(1);
    let mut answered = vec![read_response(&mut s).await.0];
    assert!(
        until(|| gate.reads_arrived() == 3).await,
        "the third read never started"
    );
    gate.release_reads(2);
    for _ in 0..2 {
        answered.push(read_response(&mut s).await.0);
    }
    for hdr in &answered {
        assert_eq!(hdr.command, Command::Read);
        assert_eq!(hdr.channel_sequence_status, 0);
    }
    let mut mids: Vec<u64> = answered.iter().map(|hdr| hdr.message_id).collect();
    mids.sort_unstable();
    assert_eq!(mids, [7, 8, 9]);
}

#[tokio::test]
async fn cancel_of_a_running_read_is_ignored() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &[]).await;

    send(&mut s, &[msg(Command::Cancel, 5, sid, tid, &[4, 0, 0, 0])]).await;
    assert!(settle(&mut s, 6).await.is_empty());

    gate.release_reads(1);
    expect_abc(&mut s, 5).await;
    assert!(settle(&mut s, 7).await.is_empty(), "a second reply");
}

#[tokio::test]
async fn create_of_a_file_being_read_stays_sync() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &[]).await;

    let create = Create {
        name: HELD,
        ..Create::default()
    }
    .body();
    send(&mut s, &[msg(Command::Create, 6, sid, tid, &create)]).await;
    // The first reply is the final one, not STATUS_PENDING.
    take_reply(&mut s, Command::Create, 6, 0).await;

    gate.release_reads(1);
    expect_abc(&mut s, 5).await;
}

/// Half-closes `s`, gives the server time to see it, and checks that the
/// file is still open behind the parked READ.
async fn half_close(s: &mut TcpStream, gate: &Gate) {
    s.shutdown().await.expect("shutdown");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(closes(gate, HELD), 0, "closed under a running read");
}

#[tokio::test]
async fn teardown_drops_reads_that_have_not_started() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    let second = msg(Command::Read, 6, sid, tid, &read_body(a, 3));
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &[second]).await;
    half_close(&mut s, &gate).await;

    // Enough for the second READ too, were it started.
    gate.release_reads(2);
    expect_abc(&mut s, 5).await;
    assert_closed(&mut s, WAIT).await;
    assert!(until(|| closes(&gate, HELD) > 0).await, "never closed");
    assert_eq!(gate.reads_arrived(), 1);
    assert_eq!(closes(&gate, HELD), 1);
}

#[tokio::test]
async fn teardown_runs_a_write_behind_a_dropped_read() {
    let (builder, dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    let more = [
        msg(Command::Read, 6, sid, tid, &read_body(a, 3)),
        msg(Command::Write, 7, sid, tid, &write_body(a, 0, b"xyz")),
    ];
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &more).await;
    half_close(&mut s, &gate).await;

    gate.release_reads(2);
    expect_abc(&mut s, 5).await;
    take_reply(&mut s, Command::Write, 7, 0).await;
    assert_closed(&mut s, WAIT).await;
    assert!(until(|| closes(&gate, HELD) > 0).await, "never closed");
    assert_eq!(gate.reads_arrived(), 1);
    assert_eq!(closes(&gate, HELD), 1);
    assert_eq!(std::fs::read(dir.path().join(HELD)).unwrap(), b"xyz");
}

#[tokio::test]
async fn a_limit_of_zero_runs_one_read_at_a_time() {
    let names = ["held1.bin", "held2.bin"];
    let (builder, _dir, gate) = gated_share(&names.map(|name| (name, &b"abc"[..])));
    let (addr, _handle) = start_server(builder.max_concurrent_reads(0)).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let mut reads = Vec::new();
    for (name, mid) in names.into_iter().zip(4..) {
        let file = open_rw(&mut s, mid, sid, tid, name).await;
        reads.push(msg(Command::Read, mid + 2, sid, tid, &read_body(file, 3)));
    }
    send(&mut s, &reads).await;
    assert!(until(|| gate.reads_arrived() >= 1).await, "no read arrived");
    assert!(settle(&mut s, 8).await.is_empty());
    assert_eq!(gate.reads_arrived(), 1);

    gate.release_reads(1);
    assert_eq!(read_response(&mut s).await.0.command, Command::Read);
    assert!(
        until(|| gate.reads_arrived() == 2).await,
        "the second read never started"
    );
    gate.release_reads(1);
    assert_eq!(read_response(&mut s).await.0.command, Command::Read);
}

/// A pipe READ waits for the pipe off the lanes: a CANCEL sent with it ends
/// it. The one read permit is held by a file READ, so a pipe READ sent to a
/// lane would not be waiting yet when the CANCEL ran.
#[tokio::test]
async fn cancel_sent_with_a_pipe_read_ends_it() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder.max_concurrent_reads(1)).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let body = tree_connect_body(r"\\server\IPC$");
    send(&mut s, &[msg(Command::TreeConnect, 4, sid, 0, &body)]).await;
    let reply = take_reply(&mut s, Command::TreeConnect, 4, 0).await;
    let ipc = reply.0.tree_id().expect("tree id");
    let a = open_rw(&mut s, 5, sid, tid, HELD).await;
    let body = pipe_create("srvsvc").body();
    send(&mut s, &[msg(Command::Create, 6, sid, ipc, &body)]).await;
    let reply = take_reply(&mut s, Command::Create, 6, 0).await;
    let pipe = CreateResponse::parse(&reply.1[64..]).unwrap().file_id;
    park_idle_read(&mut s, 7, sid, tid, a, &gate, &[]).await;

    // Nothing was written to the pipe, so the READ has nothing to return.
    send(
        &mut s,
        &[
            msg(Command::Read, 8, sid, ipc, &read_body(pipe, 1024)),
            msg(Command::Cancel, 8, sid, ipc, &[4, 0, 0, 0]),
        ],
    )
    .await;
    take_reply(&mut s, Command::Read, 8, STATUS_PENDING).await;
    take_reply(&mut s, Command::Read, 8, STATUS_CANCELLED).await;

    gate.release_reads(1);
    expect_abc(&mut s, 7).await;
}

/// A pipe READ sent right behind a WRITE joins the pipe's busy lane, and
/// takes no permit there either: it is answered while a file READ holds the
/// only one.
#[tokio::test]
async fn a_pipe_read_on_a_busy_lane_takes_no_permit() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, _handle) = start_server(builder.max_concurrent_reads(1)).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let body = tree_connect_body(r"\\server\IPC$");
    send(&mut s, &[msg(Command::TreeConnect, 4, sid, 0, &body)]).await;
    let reply = take_reply(&mut s, Command::TreeConnect, 4, 0).await;
    let ipc = reply.0.tree_id().expect("tree id");
    let a = open_rw(&mut s, 5, sid, tid, HELD).await;
    let body = pipe_create("srvsvc").body();
    send(&mut s, &[msg(Command::Create, 6, sid, ipc, &body)]).await;
    let reply = take_reply(&mut s, Command::Create, 6, 0).await;
    let pipe = CreateResponse::parse(&reply.1[64..]).unwrap().file_id;
    park_idle_read(&mut s, 7, sid, tid, a, &gate, &[]).await;

    let bind = write_body(pipe, 0, &srvsvc_bind(1));
    send(
        &mut s,
        &[
            msg(Command::Write, 8, sid, ipc, &bind),
            msg(Command::Read, 9, sid, ipc, &read_body(pipe, 4280)),
        ],
    )
    .await;
    take_reply(&mut s, Command::Write, 8, 0).await;
    let reply = take_reply(&mut s, Command::Read, 9, 0).await;
    let read = ReadResponse::parse(&reply.1[64..]).unwrap();
    assert_pdu(&read.data, PTYPE_BIND_ACK);

    gate.release_reads(1);
    expect_abc(&mut s, 7).await;
}

#[tokio::test]
async fn shutdown_drops_unstarted_reads_while_a_tree_disconnect_waits() {
    let (builder, _dir, gate) = gated_share(&[(HELD, b"abc")]);
    let (addr, shutdown, serve) = start_with_shutdown(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, HELD).await;
    let more = [
        msg(Command::Read, 6, sid, tid, &read_body(a, 3)),
        msg(Command::TreeDisconnect, 7, sid, tid, &[4, 0, 0, 0]),
    ];
    park_idle_read(&mut s, 5, sid, tid, a, &gate, &more).await;
    // The reader has the time to reach its wait for the lane.
    assert_open(&mut s, Duration::from_millis(500)).await;
    shutdown.shutdown();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Enough for the second READ too, were it started.
    gate.release_reads(2);
    expect_abc(&mut s, 5).await;
    take_reply(&mut s, Command::TreeDisconnect, 7, 0).await;
    assert_closed(&mut s, WAIT).await;
    tokio::time::timeout(WAIT, serve)
        .await
        .expect("serve returns")
        .expect("join");
    assert_eq!(gate.reads_arrived(), 1);
    assert_eq!(closes(&gate, HELD), 1);
}
