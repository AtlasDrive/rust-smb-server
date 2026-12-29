//! A request that runs on the reader for more than 500 ms is logged with its
//! commands. The backend parks reads of `*held*` files until the test
//! releases them; the request is a compound, which stays on the reader.

mod common;

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::client::split_compound;
use common::gated::gated_share;
use common::transport::{
    WAIT, anonymous_tree, close_body, compound, open_rw, read_body, read_response,
};
use common::{build_header, message, start_server};
use smb_server::wire::header::Command;
use tokio::io::AsyncWriteExt;

const LINE: &str = "inline request held the reader";

/// The captured log.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sends a READ and a CLOSE of `held.bin` as one compound, with the read
/// released before it is sent, or `hold` after it has parked. Returns the
/// lines of the log that report a slow inline request.
async fn read_and_close(hold: Option<Duration>) -> Vec<String> {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // The current-thread runtime runs the server on this thread too.
    let _guard = tracing::subscriber::set_default(subscriber);

    let (builder, _dir, gate) = gated_share(&[("held.bin", b"abc")]);
    let (addr, _handle) = start_server(builder).await;
    let (mut s, sid, tid) = anonymous_tree(addr).await;
    let a = open_rw(&mut s, 4, sid, tid, "held.bin").await;
    if hold.is_none() {
        gate.release_reads(1);
    }
    let chain = compound(&[
        message(&build_header(Command::Read, 5, sid, tid), &read_body(a, 3)),
        message(&build_header(Command::Close, 6, sid, tid), &close_body(a)),
    ]);
    s.write_all(&chain).await.expect("write");
    if let Some(hold) = hold {
        let end = tokio::time::Instant::now() + WAIT;
        while gate.reads_arrived() == 0 {
            assert!(tokio::time::Instant::now() < end, "read never arrived");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(hold).await;
        gate.release_reads(1);
    }

    let (_, frame) = read_response(&mut s).await;
    let replies: Vec<_> = split_compound(&frame)
        .iter()
        .map(|(hdr, _)| (hdr.command, hdr.channel_sequence_status))
        .collect();
    assert_eq!(replies, [(Command::Read, 0), (Command::Close, 0)]);

    let text = String::from_utf8(log.0.lock().unwrap().clone()).expect("utf-8 log");
    text.lines()
        .filter(|line| line.contains(LINE))
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn a_compound_with_a_read_that_holds_the_reader_is_logged() {
    let lines = read_and_close(Some(Duration::from_millis(700))).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert!(line.contains("commands=[Read, Close]"), "{line}");
    let elapsed: u64 = line
        .split("elapsed_ms=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|ms| ms.parse().ok())
        .expect("elapsed_ms");
    assert!(elapsed >= 500, "{line}");
}

#[tokio::test]
async fn a_quick_inline_request_is_not_logged() {
    let lines = read_and_close(None).await;
    assert!(lines.is_empty(), "{lines:?}");
}
