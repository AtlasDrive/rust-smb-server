//! Session.SigningRequired: the client's SecurityMode bits and the server's
//! require-signing option.

#![cfg(feature = "localfs")]

mod common;

use common::auth::*;
use common::client::Create;
use common::gated::gated_share;
use common::transport::{ECHO_BODY, read_body};
use common::{
    anonymous_session_setup, build_header, framed, message, negotiate_body, read_frame,
    smb2_signature, start_server, tree_connect_body,
};
use smb_server::ntstatus::STATUS_ACCESS_DENIED;
use smb_server::wire::header::{Command, SMB2_FLAGS_SIGNED, Smb2Header};
use smb_server::wire::messages::{NegotiateResponse, ReadResponse};
use smb_server::{Access, LocalFsBackend, Share, SmbServer, SmbServerBuilder};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

fn builder(td: &tempfile::TempDir) -> SmbServerBuilder {
    let home = LocalFsBackend::new(td.path()).expect("open root");
    let public = LocalFsBackend::new(td.path()).expect("open root");
    SmbServer::builder()
        .user("alice", "password")
        .share(Share::new("home", home).user("alice", Access::ReadWrite))
        .share(Share::new("pub", public).public())
}

/// SMB 2.1 connection negotiated with `security_mode`.
async fn connect(builder: SmbServerBuilder, security_mode: u16) -> (TcpStream, NegotiateResponse) {
    let (addr, _handle) = start_server(builder).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let body = negotiate_body(&[0x0202, 0x0210], security_mode, 0);
    let frame = request(&mut s, Command::Negotiate, 0, 0, 0, &body).await;
    assert_eq!(status(&frame), 0);
    (s, NegotiateResponse::parse(&frame[64..]).unwrap())
}

async fn tree_connect_status(
    s: &mut TcpStream,
    mid: u64,
    sid: u64,
    share: &str,
    key: Option<&[u8; 16]>,
) -> u32 {
    let hdr = build_header(Command::TreeConnect, mid, sid, 0);
    let body = tree_connect_body(&format!(r"\\srv\{share}"));
    status(&send(s, hdr, &body, key).await)
}

async fn alice(s: &mut TcpStream, security_mode: u8) -> Login {
    let opts = LoginOptions {
        security_mode,
        ..LoginOptions::default()
    };
    let login = login_with(s, 1, 0, "alice", "password", opts).await;
    assert_eq!(login.status, 0);
    login
}

#[tokio::test]
async fn client_signing_required_bit_requires_signed_requests() {
    // SIGNING_REQUIRED in SESSION_SETUP, then in NEGOTIATE.
    for (negotiate_mode, session_mode) in [(0x0001, 0x03), (0x0003, 0x01)] {
        let td = tempfile::tempdir().unwrap();
        let (mut s, _) = connect(builder(&td), negotiate_mode).await;
        let login = alice(&mut s, session_mode).await;
        let sid = login.session_id;
        assert_eq!(
            tree_connect_status(&mut s, 3, sid, "home", None).await,
            STATUS_ACCESS_DENIED,
            "unsigned, modes {negotiate_mode:#x}/{session_mode:#x}"
        );
        assert_eq!(
            tree_connect_status(&mut s, 4, sid, "home", Some(&login.key)).await,
            0
        );
    }
}

#[tokio::test]
async fn signing_is_optional_when_nobody_requires_it() {
    let td = tempfile::tempdir().unwrap();
    let (mut s, neg) = connect(builder(&td), 0x0001).await;
    assert_eq!(neg.security_mode, 0x0001);
    let login = alice(&mut s, 0x01).await;
    assert_eq!(
        tree_connect_status(&mut s, 3, login.session_id, "home", None).await,
        0
    );
}

#[tokio::test]
async fn require_signing_option_requires_signed_requests() {
    let td = tempfile::tempdir().unwrap();
    let (mut s, neg) = connect(builder(&td).require_signing(true), 0x0001).await;
    assert_eq!(neg.security_mode, 0x0003);
    let login = alice(&mut s, 0x01).await;
    let sid = login.session_id;
    assert_eq!(
        tree_connect_status(&mut s, 3, sid, "home", None).await,
        STATUS_ACCESS_DENIED
    );
    assert_eq!(
        tree_connect_status(&mut s, 4, sid, "home", Some(&login.key)).await,
        0
    );
}

#[tokio::test]
async fn anonymous_sessions_stay_unsigned() {
    let td = tempfile::tempdir().unwrap();
    let (mut s, _) = connect(builder(&td).require_signing(true), 0x0003).await;
    let sid = anonymous_session_setup(&mut s).await;
    assert_eq!(tree_connect_status(&mut s, 3, sid, "pub", None).await, 0);
}

/// Sends `body` as `command`, signed, without reading the response.
async fn send_signed_no_wait(
    s: &mut TcpStream,
    command: Command,
    mid: u64,
    sid: u64,
    tid: u32,
    body: &[u8],
    key: &[u8; 16],
) {
    let mut hdr = build_header(command, mid, sid, tid);
    hdr.flags |= SMB2_FLAGS_SIGNED;
    let mut msg = message(&hdr, body);
    let sig = smb2_signature(&msg, key);
    msg[48..64].copy_from_slice(&sig);
    s.write_all(&framed(&msg)).await.expect("write");
}

/// Reads the next frame, checks that it is the signed, successful reply to
/// `mid`, and returns it.
async fn recv_signed(s: &mut TcpStream, mid: u64, key: &[u8; 16]) -> Vec<u8> {
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(s))
        .await
        .expect("response in time");
    let (hdr, _) = Smb2Header::parse(&frame).expect("header");
    assert_eq!(hdr.message_id, mid, "reply order");
    assert_eq!(hdr.channel_sequence_status, 0, "status of {mid}");
    assert_ne!(hdr.flags & SMB2_FLAGS_SIGNED, 0, "unsigned reply to {mid}");
    assert_eq!(hdr.signature, smb2_signature(&frame, key), "signature");
    frame
}

#[tokio::test]
async fn signed_replies_may_pass_a_read() {
    let (builder, _dir, gate) = gated_share(&[("held.bin", b"abc")]);
    let builder = builder.user("alice", "password").require_signing(true);
    let (mut s, _) = connect(builder, 0x0001).await;
    let login = alice(&mut s, 0x01).await;
    let (sid, key) = (login.session_id, login.key);
    let hdr = build_header(Command::TreeConnect, 3, sid, 0);
    let body = tree_connect_body(r"\\srv\share");
    let frame = send(&mut s, hdr, &body, Some(&key)).await;
    assert_eq!(status(&frame), 0, "TREE_CONNECT");
    let tid = Smb2Header::parse(&frame)
        .expect("header")
        .0
        .tree_id()
        .expect("tree id");
    let body = Create {
        name: "held.bin",
        ..Create::default()
    }
    .body();
    send_signed_no_wait(&mut s, Command::Create, 4, sid, tid, &body, &key).await;
    let file_id = created_file_id(&recv_signed(&mut s, 4, &key).await);

    let body = read_body(file_id, 3);
    send_signed_no_wait(&mut s, Command::Read, 5, sid, tid, &body, &key).await;
    send_signed_no_wait(&mut s, Command::Echo, 6, sid, tid, &ECHO_BODY, &key).await;
    // The ECHO is answered while the READ is parked: only the release below
    // lets the READ end.
    recv_signed(&mut s, 6, &key).await;

    gate.release_reads(1);
    let frame = recv_signed(&mut s, 5, &key).await;
    assert_eq!(
        ReadResponse::parse(&frame[64..]).expect("read").data,
        b"abc"
    );
}
