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
//! have different keys, so `route` does not order them. The handlers that
//! can see another handle's earlier WRITEs do it themselves: a CREATE that
//! resolves to a file with a busy lane, and a rename or delete SET_INFO,
//! take a [`Ticket`] on each such lane and wait for it ([`wait_turn`]) off
//! the reader. So does a lease break acknowledgment, for the lanes of the
//! opens under its lease key. A ticket covers the frames queued when it was
//! taken, so WRITEs that arrive later do not starve the wait. It ends at the
//! last of them that is not a standalone READ: a READ changes nothing, so no
//! other handle waits for it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{Notify, RwLock};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::conn::related::file_id_body_offset;
use crate::conn::state::{Connection, Open};
use crate::dispatch::{PreparedFrame, run_frame};
use crate::files::{FileRef, LeaseId};
use crate::path::{SmbPath, same_path};
use crate::proto::header::{
    Command, SMB2_FLAGS_ASYNC_COMMAND, SMB2_FLAGS_RELATED_OPERATIONS, SMB2_HEADER_LEN,
};
use crate::proto::messages::FileId;
use crate::server::{ServerState, ShareBindings};

pub(crate) type LaneKey = [u8; 16];

/// The longest a handler waits for another handle's lane. A lane holds at
/// most the credit cap of WRITEs, so this is only reached when the backend
/// is stuck; the request then goes on unordered, which is legal because
/// the earlier WRITEs are still unanswered.
pub(crate) const MAX_LANE_WAIT: Duration = Duration::from_secs(4);

tokio::task_local! {
    /// The lane the running frame was queued on.
    static CURRENT_LANE: LaneKey;
}

/// The lane key of a FileId: its raw wire bytes.
pub(crate) fn lane_key(id: FileId) -> LaneKey {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&id.persistent.to_le_bytes());
    key[8..].copy_from_slice(&id.volatile.to_le_bytes());
    key
}

/// What the lane has queued and not yet answered.
#[derive(Default)]
pub(crate) struct LaneState {
    /// Frames queued or running.
    depth: AtomicUsize,
    /// Frames ever queued.
    queued: AtomicU64,
    /// The `queued` count of the last frame that is not a standalone READ;
    /// 0 when there is none.
    ordered: AtomicU64,
    /// Frames ever answered. A lane answers its frames in the order they
    /// were queued.
    answered: AtomicU64,
    /// Woken when `depth` reaches 0.
    idle: Notify,
}

struct Lane {
    tx: UnboundedSender<PreparedFrame<'static>>,
    state: Arc<LaneState>,
}

/// The frames a lane had queued at some moment, up to the last one that is
/// not a standalone READ.
#[derive(Clone)]
pub(crate) struct Ticket {
    state: Arc<LaneState>,
    upto: u64,
}

impl Ticket {
    /// True once the lane has answered every frame the ticket covers.
    pub(crate) fn done(&self) -> bool {
        self.state.answered.load(Ordering::SeqCst) >= self.upto
            || self.state.depth.load(Ordering::SeqCst) == 0
    }
}

/// The busy lanes of a connection, readable from the handlers. [`Lanes`]
/// itself lives in the reader.
#[derive(Default)]
pub(crate) struct LaneRegistry {
    map: Mutex<HashMap<LaneKey, Arc<LaneState>>>,
}

impl LaneRegistry {
    fn insert(&self, key: LaneKey, state: Arc<LaneState>) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, s| s.depth.load(Ordering::SeqCst) != 0);
        map.insert(key, state);
    }

    /// Tickets on every busy lane but `own` and the lane the calling frame
    /// runs on, which orders the caller already (waiting for it would be
    /// waiting for itself). A lane with only standalone READs left to answer
    /// is not busy here.
    pub(crate) fn busy(&self, own: Option<LaneKey>) -> Vec<(LaneKey, Ticket)> {
        let current = CURRENT_LANE.try_with(|k| *k).ok();
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(key, _)| Some(**key) != own && Some(**key) != current)
            .filter(|(_, state)| state.depth.load(Ordering::SeqCst) != 0)
            .filter_map(|(key, state)| {
                let upto = state.ordered.load(Ordering::SeqCst);
                if state.answered.load(Ordering::SeqCst) >= upto {
                    return None;
                }
                let ticket = Ticket {
                    state: Arc::clone(state),
                    upto,
                };
                Some((*key, ticket))
            })
            .collect()
    }
}

/// The opens of this connection that have a lane in `busy`, each with its
/// ticket. Only the trees of `share` are walked when it is given. The
/// registry guards are dropped before the caller reads an open.
async fn busy_opens(
    conn: &Connection,
    share: Option<&Arc<ShareBindings>>,
    busy: Vec<(LaneKey, Ticket)>,
) -> Vec<(Arc<RwLock<Open>>, Ticket)> {
    let sessions: Vec<_> = conn.sessions.read().await.values().cloned().collect();
    let mut trees = Vec::new();
    for session in sessions {
        let session = session.read().await;
        trees.extend(session.trees.read().await.values().cloned());
    }
    let mut candidates = Vec::new();
    for tree in trees {
        let tree = tree.read().await;
        if share.is_some_and(|share| !Arc::ptr_eq(&tree.share, share)) {
            continue;
        }
        let opens = tree.opens.read().await;
        for (key, ticket) in &busy {
            let id = FileId::new(
                u64::from_le_bytes(key[..8].try_into().expect("8 bytes")),
                u64::from_le_bytes(key[8..].try_into().expect("8 bytes")),
            );
            if let Some(open) = opens.get(&id) {
                candidates.push((Arc::clone(open), ticket.clone()));
            }
        }
    }
    candidates
}

/// The tickets of `busy` whose lane belongs to an open of the file that
/// `names` name, among the opens of trees of `share`. Matches by name: an
/// open matches when one of the names its file is open under is one of
/// `names`.
pub(crate) async fn tickets_named(
    conn: &Connection,
    share: &Arc<ShareBindings>,
    names: &[SmbPath],
    busy: Vec<(LaneKey, Ticket)>,
) -> Vec<Ticket> {
    let case_sensitive = share.backend.capabilities().case_sensitive;
    let candidates = busy_opens(conn, Some(share), busy).await;
    let mut tickets = Vec::new();
    for (open, ticket) in candidates {
        let paths = match open.read().await.file.as_ref() {
            Some(file) => file.open_paths(),
            None => continue,
        };
        if paths.iter().any(|path| {
            names
                .iter()
                .any(|name| same_path(path, name, case_sensitive))
        }) {
            tickets.push(ticket);
        }
    }
    tickets
}

/// The tickets of `busy` whose lane belongs to an open of this connection
/// that holds `lease`, in any tree. A lane key that happens to equal a
/// LeaseKey is read as a FileId by `route`, which queues the ack behind that
/// lane: a stricter order, never a wrong one.
pub(crate) async fn tickets_leased(
    conn: &Connection,
    lease: LeaseId,
    busy: Vec<(LaneKey, Ticket)>,
) -> Vec<Ticket> {
    let mut tickets = Vec::new();
    for (open, ticket) in busy_opens(conn, None, busy).await {
        let held = open.read().await.file.as_ref().and_then(FileRef::lease_id);
        if held == Some(lease) {
            tickets.push(ticket);
        }
    }
    tickets
}

/// Waits until every ticket is done, for at most [`MAX_LANE_WAIT`]. False
/// when the wait gave up or the connection was killed.
pub(crate) async fn wait_turn(tickets: &[Ticket], conn: &Connection) -> bool {
    let all = async {
        for ticket in tickets {
            loop {
                let idle = ticket.state.idle.notified();
                tokio::pin!(idle);
                idle.as_mut().enable();
                if ticket.done() {
                    break;
                }
                tokio::select! {
                    _ = idle => {}
                    _ = conn.outbound.killed() => return false,
                }
            }
        }
        true
    };
    match tokio::time::timeout(MAX_LANE_WAIT, all).await {
        Ok(done) => done,
        Err(_) => {
            warn!("lane wait ran out; the request goes on unordered");
            false
        }
    }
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

/// True when `p` is one READ on its own: not compounded, related or async.
fn is_standalone_read(p: &PreparedFrame<'_>) -> bool {
    let first = &p.requests()[0].header;
    p.requests().len() == 1
        && first.command == Command::Read
        && first.flags & (SMB2_FLAGS_RELATED_OPERATIONS | SMB2_FLAGS_ASYNC_COMMAND) == 0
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
            conn.lanes.insert(key, Arc::clone(&state));
            self.tasks.spawn(lane_task(
                rx,
                key,
                Arc::clone(&state),
                Arc::clone(server),
                Arc::clone(conn),
            ));
            Lane { tx, state }
        });
        let number = lane.state.queued.fetch_add(1, Ordering::SeqCst) + 1;
        if !is_standalone_read(&p) {
            lane.state.ordered.store(number, Ordering::SeqCst);
        }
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
    key: LaneKey,
    state: Arc<LaneState>,
    server: Arc<ServerState>,
    conn: Arc<Connection>,
) {
    while let Some(p) = rx.recv().await {
        let out = CURRENT_LANE.scope(key, run_frame(&server, &conn, p)).await;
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
        state.answered.fetch_add(1, Ordering::SeqCst);
        state.depth.fetch_sub(1, Ordering::SeqCst);
        // A ticket can be done before the lane is idle.
        state.idle.notify_waiters();
    }
    // Whatever is still queued will not run: let waiters go.
    state.depth.store(0, Ordering::SeqCst);
    state.idle.notify_waiters();
}
