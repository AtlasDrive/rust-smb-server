//! Per-file lanes: a WRITE runs on a lane of its file, beside the reader,
//! so a slow backend write does not hold up the requests that follow it.
//!
//! A lane runs the frames queued on it one at a time, in arrival order. A
//! frame that touches a file with frames queued joins that file's lane, so
//! it cannot overtake them. Every other frame runs inline, as before. The
//! reader prepares each frame (consuming its MessageIds) before it routes
//! it, so MessageIds are used in arrival order whichever way it goes.
//!
//! The lane key is the raw FileId of the request. Two handles of one file
//! have different keys, so they do not order against each other.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinSet;
use tracing::debug;

use crate::conn::related::file_id_body_offset;
use crate::conn::state::Connection;
use crate::dispatch::{PreparedFrame, run_frame};
use crate::proto::header::{
    Command, SMB2_FLAGS_ASYNC_COMMAND, SMB2_FLAGS_RELATED_OPERATIONS, SMB2_HEADER_LEN,
};
use crate::server::ServerState;

type LaneKey = [u8; 16];

/// What the lane has queued and not yet answered.
#[derive(Default)]
pub(crate) struct LaneState {
    /// Frames queued or running.
    depth: AtomicUsize,
    /// Woken when `depth` reaches 0.
    idle: Notify,
}

struct Lane {
    tx: UnboundedSender<PreparedFrame<'static>>,
    state: Arc<LaneState>,
}

/// Where the reader sends a prepared frame.
pub(crate) enum Route {
    /// Run it now, in the reader.
    Inline,
    /// Queue it on the lane of this FileId.
    Queue(LaneKey),
    /// Run it in the reader once these lanes are idle.
    WaitThenInline(Vec<Arc<LaneState>>),
}

/// The lanes of one connection. Lives in its reader task, which joins them
/// before it returns.
#[derive(Default)]
pub(crate) struct Lanes {
    map: HashMap<LaneKey, Lane>,
    tasks: JoinSet<()>,
}

/// The FileId of request `i`, if its command carries one and it is not the
/// placeholder of a related request.
fn request_file_id(p: &PreparedFrame<'_>, i: usize) -> Option<LaneKey> {
    let offset = SMB2_HEADER_LEN + file_id_body_offset(p.requests()[i].header.command)?;
    let id: LaneKey = p
        .request_bytes(i)
        .get(offset..offset + 16)?
        .try_into()
        .ok()?;
    (id != [0xFF; 16]).then_some(id)
}

/// The FileIds the frame names itself. A related request uses the FileId of
/// the one before it, which is counted there.
fn file_ids(p: &PreparedFrame<'_>) -> Vec<LaneKey> {
    (0..p.requests().len())
        .filter(|&i| p.requests()[i].header.flags & SMB2_FLAGS_RELATED_OPERATIONS == 0)
        .filter_map(|i| request_file_id(p, i))
        .collect()
}

impl Lanes {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Decides where `p` runs. Lanes that have gone idle are dropped first.
    pub(crate) fn route(&mut self, p: &PreparedFrame<'_>) -> Route {
        self.map
            .retain(|_, lane| lane.state.depth.load(Ordering::SeqCst) != 0);
        while self.tasks.try_join_next().is_some() {}

        // These change the connection's session state or its preauth
        // hash, which no request may run beside.
        let ends_state = p.requests().iter().any(|request| {
            matches!(
                request.header.command,
                Command::Negotiate
                    | Command::SessionSetup
                    | Command::Logoff
                    | Command::TreeDisconnect
            )
        });
        if ends_state {
            return if self.map.is_empty() {
                Route::Inline
            } else {
                Route::WaitThenInline(self.map.values().map(|l| Arc::clone(&l.state)).collect())
            };
        }

        let first = &p.requests()[0].header;
        if p.requests().len() == 1
            && first.command == Command::Write
            && first.flags & (SMB2_FLAGS_RELATED_OPERATIONS | SMB2_FLAGS_ASYNC_COMMAND) == 0
            && let Some(id) = request_file_id(p, 0)
        {
            return Route::Queue(id);
        }

        let mut busy: Vec<LaneKey> = Vec::new();
        for id in file_ids(p) {
            if self.map.contains_key(&id) && !busy.contains(&id) {
                busy.push(id);
            }
        }
        match busy.len() {
            0 => Route::Inline,
            1 => Route::Queue(busy[0]),
            _ => Route::WaitThenInline(
                busy.iter()
                    .map(|id| Arc::clone(&self.map[id].state))
                    .collect(),
            ),
        }
    }

    /// Queues `p` on the lane of `key`, starting the lane if it is new. Fails
    /// when the lane's task has gone, which ends the connection.
    pub(crate) fn enqueue(
        &mut self,
        key: LaneKey,
        p: PreparedFrame<'static>,
        server: &Arc<ServerState>,
        conn: &Arc<Connection>,
    ) -> Result<(), ()> {
        let lane = self.map.entry(key).or_insert_with(|| {
            let (tx, rx) = unbounded_channel();
            let state = Arc::new(LaneState::default());
            self.tasks.spawn(lane_task(
                rx,
                Arc::clone(&state),
                Arc::clone(server),
                Arc::clone(conn),
            ));
            Lane { tx, state }
        });
        lane.state.depth.fetch_add(1, Ordering::SeqCst);
        lane.tx.send(p).map_err(|_| ())
    }

    /// Lets the queued frames finish, waiting up to `grace`, then aborts
    /// what is left.
    pub(crate) async fn shutdown(&mut self, grace: Duration) {
        self.map.clear();
        let tasks = &mut self.tasks;
        let drained =
            tokio::time::timeout(grace, async { while tasks.join_next().await.is_some() {} }).await;
        if drained.is_err() {
            self.tasks.abort_all();
            while self.tasks.join_next().await.is_some() {}
        }
    }
}

/// Waits until every lane of `states` has answered what it holds. Returns
/// false when the connection was killed meanwhile.
pub(crate) async fn wait_idle(states: &[Arc<LaneState>], conn: &Connection) -> bool {
    for state in states {
        loop {
            let idle = state.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if state.depth.load(Ordering::SeqCst) == 0 {
                break;
            }
            tokio::select! {
                _ = idle => {}
                _ = conn.outbound.killed() => return false,
            }
        }
    }
    true
}

/// Runs the frames queued on one lane, in order, and sends their replies.
async fn lane_task(
    mut rx: UnboundedReceiver<PreparedFrame<'static>>,
    state: Arc<LaneState>,
    server: Arc<ServerState>,
    conn: Arc<Connection>,
) {
    while let Some(p) = rx.recv().await {
        let out = run_frame(&server, &conn, p).await;
        if conn.disconnect_requested() {
            conn.outbound.kill();
            break;
        }
        if let Some(out) = out {
            if conn.outbound.send(out.bytes).await.is_err() {
                debug!("writer channel closed; lane exiting");
                break;
            }
            // Lease breaks held back for this response follow it.
            drop(out.after_send);
            if let Some(continuation) = out.continuation {
                conn.pending
                    .spawn(continuation.run(Arc::clone(&server), Arc::clone(&conn)));
            }
        }
        if state.depth.fetch_sub(1, Ordering::SeqCst) == 1 {
            state.idle.notify_waiters();
        }
    }
    // Whatever is still queued will not run: let waiters go.
    state.depth.store(0, Ordering::SeqCst);
    state.idle.notify_waiters();
}
