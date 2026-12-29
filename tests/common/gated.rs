//! A backend whose writes to files named `slow*` and reads of files whose
//! name contains `held` wait for a permit, each on permits of their own, so
//! a test decides when they finish and sees the order the handles were used.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use smb_server::{
    BackendCapabilities, Bytes, DirEntry, FileInfo, FileTimes, Handle, LocalFsBackend, OpenAction,
    OpenOptions, Share, ShareBackend, SmbPath, SmbResult, SmbServer, SmbServerBuilder,
};
use tempfile::TempDir;
use tokio::sync::Semaphore;

/// How long a parked write or read waits for a permit before the test fails.
const PARK_LIMIT: Duration = Duration::from_secs(30);

/// One backend call a test checks the order of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rec {
    Write {
        name: String,
        offset: u64,
    },
    Flush(String),
    Close(String),
    /// A write dropped before it returned (aborted while parked or running).
    Cut(String),
    Read(String),
}

/// Permits for the parked writes and reads, and the log of what the backend
/// saw.
pub struct Gate {
    permits: Semaphore,
    arrived: AtomicUsize,
    read_permits: Semaphore,
    reads_arrived: AtomicUsize,
    log: Mutex<Vec<Rec>>,
}

impl Gate {
    fn new() -> Self {
        Self {
            permits: Semaphore::new(0),
            arrived: AtomicUsize::new(0),
            read_permits: Semaphore::new(0),
            reads_arrived: AtomicUsize::new(0),
            log: Mutex::new(Vec::new()),
        }
    }

    /// Lets `n` parked writes finish.
    pub fn release(&self, n: usize) {
        self.permits.add_permits(n);
    }

    /// How many writes to `slow*` files have started, parked or not.
    pub fn arrived(&self) -> usize {
        self.arrived.load(Ordering::SeqCst)
    }

    /// Lets `n` parked reads finish.
    pub fn release_reads(&self, n: usize) {
        self.read_permits.add_permits(n);
    }

    /// How many reads of `*held*` files have started, parked or not.
    pub fn reads_arrived(&self) -> usize {
        self.reads_arrived.load(Ordering::SeqCst)
    }

    /// The calls seen so far, in order. A `Write` or `Read` is logged when it
    /// returns.
    pub fn log(&self) -> Vec<Rec> {
        self.log.lock().unwrap().clone()
    }

    fn record(&self, rec: Rec) {
        self.log.lock().unwrap().push(rec);
    }
}

pub struct GatedBackend {
    inner: LocalFsBackend,
    gate: Arc<Gate>,
}

#[async_trait]
impl ShareBackend for GatedBackend {
    async fn open(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        let (inner, action) = self.inner.open(path, opts).await?;
        let handle = GatedHandle {
            inner,
            name: path.file_name().unwrap_or_default().to_string(),
            gate: Arc::clone(&self.gate),
        };
        Ok((Box::new(handle), action))
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.inner.unlink(path).await
    }

    async fn rename(&self, from: &SmbPath, to: &SmbPath, replace_if_exists: bool) -> SmbResult<()> {
        self.inner.rename(from, to, replace_if_exists).await
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities()
    }
}

struct GatedHandle {
    inner: Box<dyn Handle>,
    name: String,
    gate: Arc<Gate>,
}

impl GatedHandle {
    /// Parks a write to a `slow*` file until the test releases a permit.
    async fn park(&self) {
        if !self.name.starts_with("slow") {
            return;
        }
        self.gate.arrived.fetch_add(1, Ordering::SeqCst);
        take(&self.gate.permits, "a parked write was never released").await;
    }

    /// Parks a read of a `*held*` file until the test releases a permit.
    async fn park_read(&self) {
        if !self.name.contains("held") {
            return;
        }
        self.gate.reads_arrived.fetch_add(1, Ordering::SeqCst);
        take(&self.gate.read_permits, "a parked read was never released").await;
    }

    /// Records a `Cut` if dropped before [`CutGuard::disarm`].
    fn guard(&self) -> CutGuard {
        CutGuard {
            gate: Arc::clone(&self.gate),
            name: self.name.clone(),
            armed: true,
        }
    }

    fn wrote(&self, offset: u64) {
        self.gate.record(Rec::Write {
            name: self.name.clone(),
            offset,
        });
    }
}

/// Uses up one permit of `permits`.
async fn take(permits: &Semaphore, never: &str) {
    let permit = tokio::time::timeout(PARK_LIMIT, permits.acquire())
        .await
        .expect(never)
        .expect("gate closed");
    permit.forget();
}

/// Notes a write that was dropped before it returned.
struct CutGuard {
    gate: Arc<Gate>,
    name: String,
    armed: bool,
}

impl CutGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CutGuard {
    fn drop(&mut self) {
        if self.armed {
            self.gate.record(Rec::Cut(std::mem::take(&mut self.name)));
        }
    }
}

#[async_trait]
impl Handle for GatedHandle {
    async fn read(&self, offset: u64, len: u32) -> SmbResult<Bytes> {
        self.park_read().await;
        let read = self.inner.read(offset, len).await;
        self.gate.record(Rec::Read(self.name.clone()));
        read
    }

    async fn write(&self, offset: u64, data: &[u8]) -> SmbResult<u32> {
        let mut guard = self.guard();
        self.park().await;
        let written = self.inner.write(offset, data).await;
        guard.disarm();
        self.wrote(offset);
        written
    }

    async fn write_owned(&self, offset: u64, data: Vec<u8>) -> SmbResult<u32> {
        let mut guard = self.guard();
        self.park().await;
        let written = self.inner.write_owned(offset, data).await;
        guard.disarm();
        self.wrote(offset);
        written
    }

    async fn flush(&self) -> SmbResult<()> {
        self.gate.record(Rec::Flush(self.name.clone()));
        self.inner.flush().await
    }

    async fn stat(&self) -> SmbResult<FileInfo> {
        self.inner.stat().await
    }

    async fn set_times(&self, times: FileTimes) -> SmbResult<()> {
        self.inner.set_times(times).await
    }

    async fn set_attributes(&self, attributes: u32) -> SmbResult<()> {
        self.inner.set_attributes(attributes).await
    }

    async fn truncate(&self, len: u64) -> SmbResult<()> {
        self.inner.truncate(len).await
    }

    async fn list_dir(&self, pattern: Option<&str>) -> SmbResult<Vec<DirEntry>> {
        self.inner.list_dir(pattern).await
    }

    async fn close(self: Box<Self>) -> SmbResult<()> {
        self.gate.record(Rec::Close(self.name.clone()));
        self.inner.close().await
    }

    fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        self.inner.as_any()
    }
}

/// Builder with a public share `share` on a new directory holding `files`,
/// whose backend is gated.
pub fn gated_share(files: &[(&str, &[u8])]) -> (SmbServerBuilder, TempDir, Arc<Gate>) {
    let td = tempfile::tempdir().expect("tempdir");
    for (name, data) in files {
        std::fs::write(td.path().join(name), data).expect("file");
    }
    let gate = Arc::new(Gate::new());
    let backend = GatedBackend {
        inner: LocalFsBackend::new(td.path()).expect("backend"),
        gate: Arc::clone(&gate),
    };
    let builder = SmbServer::builder().share(Share::new("share", backend).public());
    (builder, td, gate)
}
