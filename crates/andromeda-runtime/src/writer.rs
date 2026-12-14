//! The single storage writer (T03 §4.11).
//!
//! One operating-system thread owns every writable chained log: audit
//! segments, session logs and the usage ledger. It takes transactions from a
//! bounded queue, assigns every sequence number in queue order, and commits in
//! groups: a batch is synced when it contains a `Sync` transaction, when the
//! oldest unsynced `Batched` record has waited `max_delay`, or when
//! `max_records` records or `max_batch_bytes` bytes are unsynced. A `Sync`
//! transaction is acknowledged after the sync, a `Batched` one right after its
//! write.
//!
//! A failed write or sync puts the writer into the failed state (T03 §4.10).
//! Every transaction not yet acknowledged fails, and each log is cut back to
//! where the earliest of them began. A log whose write or sync failed is also
//! cut back to its last successful sync: after a failed `fdatasync` the bytes
//! past it cannot be trusted even if reading them back works. When the audit
//! log loses records this way, a record that followed one of them in its own
//! transaction goes too, acknowledged or not: no session record outlives the
//! audit record whose sequence number it carries. Healthy logs sync what they
//! keep at once. Every later write is refused until a probe,
//! at most once per `probe_every`, finds enough free space and reopens each
//! damaged log at its cut point. "Better unavailable than unaudited" (T04
//! §4.12).

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
#[cfg(feature = "fault-injection")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::chain::{ChainError, ChainHead, ChainedLog};

/// When an acknowledgement may be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// After `fdatasync` of every log the transaction touched.
    Sync,
    /// After the write; the group commit syncs it within `max_delay`.
    Batched,
}

/// Name of one log owned by the writer, such as `audit`, `session/<id>` or `ledger/<day>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogId(pub String);

impl LogId {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

impl std::fmt::Display for LogId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A record placed by this transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assigned {
    pub log: LogId,
    pub seq: u64,
    pub hash: String,
    /// Where its log ends after it (bytes): the audit log decides rotation
    /// from it without asking the writer (T03-18).
    pub offset: u64,
}

/// What a record builder sees: its own `seq` and `prev`, and the records
/// placed earlier in the same transaction (a session record can carry the
/// sequence number of the audit record written just before it).
pub struct AppendCtx<'a> {
    pub seq: u64,
    pub prev: &'a str,
    pub earlier: &'a [Assigned],
}

pub type Build = Box<dyn FnOnce(&AppendCtx<'_>) -> Result<Vec<u8>, String> + Send>;

pub struct Append {
    pub log: LogId,
    pub build: Build,
}

impl Append {
    pub fn new(
        log: LogId,
        build: impl FnOnce(&AppendCtx<'_>) -> Result<Vec<u8>, String> + Send + 'static,
    ) -> Self {
        Self {
            log,
            build: Box::new(build),
        }
    }
}

/// Records written together, in order, or not at all.
pub struct Txn {
    pub appends: Vec<Append>,
    pub durability: Durability,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub assigned: Vec<Assigned>,
    /// Synced before the acknowledgement.
    pub durable: bool,
}

/// Writer errors. `Failed`, `Backpressure` and `Stopped` map to HTTP 503
/// `storage_unavailable` (00 §4.4, T03 §4.7.3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriterError {
    #[error("storage writer has failed and is refusing writes: {0}")]
    Failed(String),
    #[error("writer queue full")]
    Backpressure,
    #[error("unknown log {0}")]
    UnknownLog(LogId),
    #[error("record rejected: {0}")]
    Rejected(String),
    #[error("the writer has stopped")]
    Stopped,
}

/// Group-commit and failure-probe settings (`[storage]`, T03 §5).
#[derive(Debug, Clone)]
pub struct WriterConfig {
    pub queue: usize,
    pub max_delay: Duration,
    /// Records per batch, and unsynced records that force a sync.
    pub max_records: usize,
    /// Bytes per batch, and unsynced bytes that force a sync.
    pub max_batch_bytes: usize,
    /// Records one transaction may append.
    pub max_txn_appends: usize,
    /// How long a submitter waits for queue space before `Backpressure`.
    pub enqueue_wait: Duration,
    pub probe_every: Duration,
    /// Free space a probe requires before writes resume.
    pub probe_min_free_bytes: u64,
    /// Directory whose file system the probe measures.
    pub probe_path: PathBuf,
}

impl WriterConfig {
    #[must_use]
    pub fn new(probe_path: PathBuf) -> Self {
        Self {
            queue: 1024,
            max_delay: Duration::from_millis(10),
            max_records: 64,
            max_batch_bytes: 256 * 1024,
            max_txn_appends: 256,
            enqueue_wait: Duration::from_secs(1),
            probe_every: Duration::from_secs(5),
            probe_min_free_bytes: 64 * 1024 * 1024,
            probe_path,
        }
    }
}

/// Fault injection points for crash and failure tests (`fault-injection`
/// only, T03 §6). Both write faults go through [`ChainedLog`]'s own hooks,
/// so the log is poisoned exactly as a real I/O error would leave it.
#[cfg(feature = "fault-injection")]
#[derive(Debug, Default)]
pub struct Faults {
    /// The n-th record write from now (1 = the next one) writes half its
    /// bytes and fails; 0 disables.
    pub fail_write_in: AtomicU64,
    /// The next sync of a log with unsynced records fails.
    pub fail_sync: AtomicBool,
    /// Report no free space to the probe.
    pub disk_full: AtomicBool,
    /// While held, the writer thread does not start its next batch.
    pub pause: Mutex<()>,
    /// The writer thread panics before its next command (the exit guard test).
    pub panic: AtomicBool,
    /// The n-th record write from now (1 = the next one) is the writer's
    /// last, as if the process were killed right after it (T03-12): nothing
    /// more is written, synced, cut back or acknowledged, and the thread
    /// ends. The files hold what a killed kernel leaves (writes are not
    /// buffered in the process); a new writer over them recovers as a
    /// restart would. 0 disables.
    pub kill_after_writes: AtomicU64,
}

/// Counters for tests and metrics.
#[derive(Debug, Default)]
pub struct Stats {
    pub batches: AtomicU64,
    pub syncs: AtomicU64,
    pub records: AtomicU64,
    /// `heads()` answered: the audit log asks only when an append crosses a
    /// threshold (T03-18).
    pub heads: AtomicU64,
}

type AckSender = oneshot::Sender<Result<Ack, WriterError>>;

/// Makes the next segment from the head of the current one.
pub type MakeLog = Box<dyn FnOnce(&ChainHead) -> Result<ChainedLog, ChainError> + Send>;

enum Command {
    Write(Txn, AckSender),
    Add(
        LogId,
        Box<ChainedLog>,
        oneshot::Sender<Result<(), WriterError>>,
    ),
    /// Sync the old log, then continue under the same id with the log the
    /// factory makes from the old log's head (segment rotation).
    Replace(
        LogId,
        MakeLog,
        oneshot::Sender<Result<ChainHead, WriterError>>,
    ),
    /// Sync and drop a log, returning its head.
    Remove(LogId, oneshot::Sender<Result<ChainHead, WriterError>>),
    Flush(oneshot::Sender<Result<(), WriterError>>),
    Heads(oneshot::Sender<BTreeMap<LogId, ChainHead>>),
    /// Sync and end the thread; commands queued behind it get `Stopped`.
    Stop,
}

type Failure = Arc<Mutex<Option<String>>>;

fn set_failed(failed: &Failure, epoch: &AtomicU64, reason: &str) {
    let mut failed = failed.lock().unwrap_or_else(PoisonError::into_inner);
    if failed.is_none() {
        tracing::error!(%reason, "storage writer failed; refusing writes until the probe succeeds");
        *failed = Some(reason.to_owned());
        epoch.fetch_add(1, Ordering::SeqCst);
    }
}

/// Marks the writer failed if its thread unwinds, so health checks see it.
struct ExitGuard {
    failed: Failure,
    epoch: Arc<AtomicU64>,
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            set_failed(
                &self.failed,
                &self.epoch,
                "the storage writer thread panicked",
            );
        }
    }
}

/// Handle to the writer thread. Cloning is cheap.
#[derive(Clone)]
pub struct Writer {
    tx: SyncSender<Command>,
    failed: Failure,
    epoch: Arc<AtomicU64>,
    #[cfg(feature = "fault-injection")]
    faults: Arc<Faults>,
    stats: Arc<Stats>,
    enqueue_wait: Duration,
    max_txn_appends: usize,
    thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// Counts the batches that wrote records ([`Writer::written`]).
    written: Arc<tokio::sync::watch::Sender<u64>>,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer").finish_non_exhaustive()
    }
}

impl Writer {
    /// Start the writer thread with the logs it owns. Each log is synced
    /// first, so its head is the point a later failure may cut back to.
    ///
    /// # Errors
    /// A log id is given twice, a log cannot be synced, or the thread cannot
    /// be spawned.
    pub fn start(cfg: WriterConfig, logs: Vec<(LogId, ChainedLog)>) -> std::io::Result<Self> {
        let mut owned = BTreeMap::new();
        let mut synced = BTreeMap::new();
        for (id, mut log) in logs {
            if owned.contains_key(&id) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("log {id} is given twice"),
                ));
            }
            log.sync().map_err(std::io::Error::other)?;
            synced.insert(id.clone(), log.head().clone());
            owned.insert(id, log);
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(cfg.queue.max(1));
        let failed: Failure = Arc::new(Mutex::new(None));
        let epoch = Arc::new(AtomicU64::new(0));
        #[cfg(feature = "fault-injection")]
        let faults = Arc::new(Faults::default());
        let stats = Arc::new(Stats::default());
        let enqueue_wait = cfg.enqueue_wait;
        let max_txn_appends = cfg.max_txn_appends;
        let guard = ExitGuard {
            failed: Arc::clone(&failed),
            epoch: Arc::clone(&epoch),
        };
        let written = Arc::new(tokio::sync::watch::channel(0_u64).0);
        let mut writer = State {
            written: Arc::clone(&written),
            logs: owned,
            synced,
            cut: BTreeMap::new(),
            cfg,
            failed: Arc::clone(&failed),
            epoch: Arc::clone(&epoch),
            #[cfg(feature = "fault-injection")]
            faults: Arc::clone(&faults),
            stats: Arc::clone(&stats),
            dirty: Vec::new(),
            #[cfg(feature = "fault-injection")]
            killed: false,
            journal: Vec::new(),
            txn_mark: 0,
            unsynced_records: 0,
            unsynced_bytes: 0,
            batch_records: 0,
            batch_bytes: 0,
            oldest_unsynced: None,
            waiting: Vec::new(),
            last_probe: None,
        };
        let thread = std::thread::Builder::new()
            .name("andromeda-writer".into())
            .spawn(move || {
                let _guard = guard;
                writer.run(&rx);
            })?;
        Ok(Self {
            tx,
            failed,
            epoch,
            #[cfg(feature = "fault-injection")]
            faults,
            stats,
            enqueue_wait,
            max_txn_appends,
            thread: Arc::new(Mutex::new(Some(thread))),
            written,
        })
    }

    /// Changes after every batch that wrote records to any log (not
    /// necessarily synced yet): a waiter re-reads [`Writer::heads`] then,
    /// instead of polling them. Records written inside another
    /// transaction (an audit record beside a session record) count too.
    #[must_use]
    pub fn written(&self) -> tokio::sync::watch::Receiver<u64> {
        self.written.subscribe()
    }

    /// The fault injection points (`fault-injection` only).
    #[cfg(feature = "fault-injection")]
    #[must_use]
    pub fn faults(&self) -> &Faults {
        &self.faults
    }

    #[must_use]
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The failure that stopped writes, if any.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many times the writer has entered the failed state. A failure can
    /// roll back `Batched` records that were already acknowledged (those after
    /// the cut point), so state derived from acknowledgements, such as the
    /// session cache of T03 §4.9.2 step ⑦, must be dropped when this changes.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Callers waiting for queue space retry every millisecond, so they are
    /// not served strictly in arrival order.
    async fn send<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<oneshot::Receiver<T>, WriterError> {
        let (reply, rx) = oneshot::channel();
        let mut command = make(reply);
        let deadline = Instant::now() + self.enqueue_wait;
        loop {
            match self.tx.try_send(command) {
                Ok(()) => return Ok(rx),
                Err(TrySendError::Disconnected(_)) => return Err(WriterError::Stopped),
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= deadline {
                        return Err(WriterError::Backpressure);
                    }
                    command = back;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
    }

    /// Write one transaction.
    ///
    /// # Errors
    /// The writer has failed or stopped, the queue stayed full, a log is
    /// unknown, the transaction has more than `max_txn_appends` records, or a
    /// builder rejected its record (nothing of the transaction is then kept).
    pub async fn write(&self, txn: Txn) -> Result<Ack, WriterError> {
        if let Some(reason) = self.failure() {
            return Err(WriterError::Failed(reason));
        }
        if txn.appends.len() > self.max_txn_appends {
            return Err(WriterError::Rejected(format!(
                "a transaction may append at most {} records",
                self.max_txn_appends
            )));
        }
        self.send(|r| Command::Write(txn, r))
            .await?
            .await
            .map_err(|_| WriterError::Stopped)?
    }

    /// Hand a new log to the writer; it is synced first.
    ///
    /// # Errors
    /// The writer stopped, the id is taken, or the log cannot be synced.
    pub async fn add_log(&self, id: LogId, log: ChainedLog) -> Result<(), WriterError> {
        self.send(|r| Command::Add(id, Box::new(log), r))
            .await?
            .await
            .map_err(|_| WriterError::Stopped)?
    }

    /// Rotate: sync the current log under `id`, then continue with the log
    /// `make` creates from its head. Both happen on the writer thread, so no
    /// append can slip in between. Returns the old head.
    ///
    /// # Errors
    /// The writer stopped or failed, the id is unknown, or `make` failed or
    /// panicked (the old log then stays in use).
    pub async fn replace_log(
        &self,
        id: LogId,
        make: impl FnOnce(&ChainHead) -> Result<ChainedLog, ChainError> + Send + 'static,
    ) -> Result<ChainHead, WriterError> {
        self.send(|r| Command::Replace(id, Box::new(make), r))
            .await?
            .await
            .map_err(|_| WriterError::Stopped)?
    }

    /// Sync and release a log.
    ///
    /// # Errors
    /// The writer stopped or failed, or the id is unknown.
    pub async fn remove_log(&self, id: LogId) -> Result<ChainHead, WriterError> {
        self.send(|r| Command::Remove(id, r))
            .await?
            .await
            .map_err(|_| WriterError::Stopped)?
    }

    /// Sync everything written so far.
    ///
    /// # Errors
    /// The writer stopped or failed.
    pub async fn flush(&self) -> Result<(), WriterError> {
        self.send(Command::Flush)
            .await?
            .await
            .map_err(|_| WriterError::Stopped)?
    }

    /// The last record of every log.
    ///
    /// # Errors
    /// The writer stopped.
    pub async fn heads(&self) -> Result<BTreeMap<LogId, ChainHead>, WriterError> {
        self.send(Command::Heads)
            .await?
            .await
            .map_err(|_| WriterError::Stopped)
    }

    /// Drain the queue, sync and stop the thread. Other handles then get
    /// `Stopped`. Blocks until the thread has ended.
    ///
    /// # Errors
    /// `Failed` when the writer ends in the failed state: the final sync
    /// failed, or an earlier failure was never recovered.
    pub fn shutdown(self) -> Result<(), WriterError> {
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let _ = self.tx.send(Command::Stop);
        if let Some(thread) = thread {
            let _ = thread.join();
        }
        self.failure()
            .map_or(Ok(()), |f| Err(WriterError::Failed(f)))
    }
}

/// A `Sync` transaction written and waiting for the next sync.
struct Waiting {
    reply: AckSender,
    assigned: Vec<Assigned>,
    /// The head of each log it touched before its first record.
    before: BTreeMap<LogId, ChainHead>,
}

/// Lower `cut[id]` to `head` if that is earlier.
fn lower(cut: &mut BTreeMap<LogId, ChainHead>, id: &LogId, head: &ChainHead) {
    if cut.get(id).is_none_or(|h| head.seq < h.seq) {
        cut.insert(id.clone(), head.clone());
    }
}

/// Whether an `n`-th-from-now fault fires on this call.
#[cfg(feature = "fault-injection")]
fn fires(counter: &AtomicU64) -> bool {
    match counter.load(Ordering::SeqCst) {
        0 => false,
        n => {
            counter.store(n - 1, Ordering::SeqCst);
            n == 1
        }
    }
}

struct State {
    /// Bumped after each batch that wrote records.
    written: Arc<tokio::sync::watch::Sender<u64>>,
    logs: BTreeMap<LogId, ChainedLog>,
    /// The last head of each log known to be on disk.
    synced: BTreeMap<LogId, ChainHead>,
    /// In the failed state: where each damaged log is reopened.
    cut: BTreeMap<LogId, ChainHead>,
    cfg: WriterConfig,
    failed: Failure,
    epoch: Arc<AtomicU64>,
    #[cfg(feature = "fault-injection")]
    faults: Arc<Faults>,
    stats: Arc<Stats>,
    /// Logs written since their last sync, in the order of their first write
    /// (the audit line comes first in a transaction, so it is synced first).
    dirty: Vec<LogId>,
    /// `kill_after_writes` fired: the thread ends without another step.
    #[cfg(feature = "fault-injection")]
    killed: bool,
    /// Every record written since the last complete sync, in write order,
    /// with its log's head just before it and whether an audit record
    /// precedes it in its own transaction (a session record names that
    /// record's sequence): a failure that loses an audit record also cuts
    /// the records that follow it (T03-12).
    journal: Vec<(LogId, ChainHead, bool)>,
    /// Where the transaction being written began in `journal`.
    txn_mark: usize,
    unsynced_records: usize,
    unsynced_bytes: usize,
    batch_records: usize,
    batch_bytes: usize,
    oldest_unsynced: Option<Instant>,
    waiting: Vec<Waiting>,
    last_probe: Option<Instant>,
}

impl State {
    /// `kill_after_writes` fired.
    #[cfg(feature = "fault-injection")]
    fn killed(&self) -> bool {
        self.killed
    }

    #[cfg(not(feature = "fault-injection"))]
    #[allow(clippy::unused_self)]
    const fn killed(&self) -> bool {
        false
    }

    fn is_failed(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn next_command(&self, rx: &Receiver<Command>) -> Result<Option<Command>, ()> {
        let timeout = match self.oldest_unsynced {
            Some(at) => Some(self.cfg.max_delay.saturating_sub(at.elapsed())),
            None if self.is_failed().is_some() => Some(self.cfg.probe_every),
            None => None,
        };
        match timeout {
            Some(wait) => match rx.recv_timeout(wait) {
                Ok(command) => Ok(Some(command)),
                Err(RecvTimeoutError::Timeout) => Ok(None),
                Err(RecvTimeoutError::Disconnected) => Err(()),
            },
            None => rx.recv().map(Some).map_err(|_| ()),
        }
    }

    fn run(&mut self, rx: &Receiver<Command>) {
        while let Ok(first) = self.next_command(rx) {
            #[cfg(feature = "fault-injection")]
            drop(
                self.faults
                    .pause
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
            );
            self.maybe_probe();
            self.batch_records = 0;
            self.batch_bytes = 0;
            let mut stop = first.is_some_and(|command| self.dispatch(command));
            while !stop
                && self.batch_records < self.cfg.max_records
                && self.batch_bytes < self.cfg.max_batch_bytes
            {
                match rx.try_recv() {
                    Ok(command) => stop = self.dispatch(command),
                    Err(_) => break,
                }
            }
            self.stats.batches.fetch_add(1, Ordering::Relaxed);
            if self.batch_records > 0 {
                self.written.send_modify(|n| *n = n.wrapping_add(1));
            }
            if self.killed() {
                return;
            }
            if stop {
                // Commands still queued get `Stopped` when the receiver drops.
                break;
            }
            let due = !self.waiting.is_empty()
                || self.unsynced_records >= self.cfg.max_records
                || self.unsynced_bytes >= self.cfg.max_batch_bytes
                || self
                    .oldest_unsynced
                    .is_some_and(|at| at.elapsed() >= self.cfg.max_delay);
            if due {
                self.sync_all();
            }
        }
        // Shutdown: everything written is synced before the thread ends.
        self.sync_all();
    }

    /// Handle one command; `true` for `Stop`.
    fn dispatch(&mut self, command: Command) -> bool {
        #[cfg(feature = "fault-injection")]
        assert!(
            !self.faults.panic.swap(false, Ordering::SeqCst),
            "injected writer panic"
        );
        match command {
            Command::Stop => return true,
            Command::Write(txn, reply) => {
                self.write(txn, reply);
                return self.killed();
            }
            Command::Add(id, log, reply) => {
                let _ = reply.send(self.add(id, *log));
            }
            Command::Replace(id, make, reply) => {
                let _ = reply.send(self.replace(&id, make));
            }
            Command::Remove(id, reply) => {
                let result = self.sync_one(&id).inspect(|_| {
                    self.logs.remove(&id);
                    self.synced.remove(&id);
                    self.dirty.retain(|d| d != &id);
                });
                let _ = reply.send(result);
            }
            Command::Flush(reply) => {
                self.sync_all();
                let result = self
                    .is_failed()
                    .map_or(Ok(()), |f| Err(WriterError::Failed(f)));
                let _ = reply.send(result);
            }
            Command::Heads(reply) => {
                self.stats.heads.fetch_add(1, Ordering::Relaxed);
                let _ = reply.send(
                    self.logs
                        .iter()
                        .map(|(id, log)| (id.clone(), log.head().clone()))
                        .collect(),
                );
            }
        }
        false
    }

    fn add(&mut self, id: LogId, mut log: ChainedLog) -> Result<(), WriterError> {
        if self.logs.contains_key(&id) {
            return Err(WriterError::Rejected(format!("log {id} already exists")));
        }
        log.sync()
            .map_err(|e| WriterError::Rejected(format!("cannot sync log {id}: {e}")))?;
        self.synced.insert(id.clone(), log.head().clone());
        self.logs.insert(id, log);
        Ok(())
    }

    fn replace(&mut self, id: &LogId, make: MakeLog) -> Result<ChainHead, WriterError> {
        let head = self.sync_one(id)?;
        crash_point!(A1);
        let mut log = match catch_unwind(AssertUnwindSafe(|| make(&head))) {
            Ok(Ok(log)) => log,
            Ok(Err(e)) => return Err(WriterError::Rejected(e.to_string())),
            Err(_) => return Err(WriterError::Rejected("the log factory panicked".into())),
        };
        log.sync()
            .map_err(|e| WriterError::Rejected(format!("cannot sync the new log: {e}")))?;
        self.synced.insert(id.clone(), log.head().clone());
        self.logs.insert(id.clone(), log);
        crash_point!(A2);
        Ok(head)
    }

    fn sync_one(&mut self, id: &LogId) -> Result<ChainHead, WriterError> {
        if let Some(f) = self.is_failed() {
            return Err(WriterError::Failed(f));
        }
        if !self.logs.contains_key(id) {
            return Err(WriterError::UnknownLog(id.clone()));
        }
        // Syncing everything keeps the "a sync covers all earlier writes" rule simple.
        self.sync_all();
        if let Some(f) = self.is_failed() {
            return Err(WriterError::Failed(f));
        }
        Ok(self.logs[id].head().clone())
    }

    // Its crash point peeks at the next record (`fault-injection`).
    #[cfg_attr(not(feature = "fault-injection"), allow(clippy::while_let_on_iterator))]
    fn write(&mut self, txn: Txn, reply: AckSender) {
        if let Some(f) = self.is_failed() {
            let _ = reply.send(Err(WriterError::Failed(f)));
            return;
        }
        if let Some(missing) = txn.appends.iter().find(|a| !self.logs.contains_key(&a.log)) {
            let _ = reply.send(Err(WriterError::UnknownLog(missing.log.clone())));
            return;
        }
        let mut before: BTreeMap<LogId, ChainHead> = BTreeMap::new();
        let mut touched: Vec<LogId> = Vec::new();
        self.txn_mark = self.journal.len();
        let audit = LogId::new(crate::audit::AUDIT_LOG);
        let mut after_audit = false;
        let mut assigned: Vec<Assigned> = Vec::with_capacity(txn.appends.len());
        let mut bytes = 0;
        let mut appends = txn.appends.into_iter().peekable();
        while let Some(append) = appends.next() {
            let log = self.logs.get_mut(&append.log).expect("checked above");
            if !before.contains_key(&append.log) {
                before.insert(append.log.clone(), log.head().clone());
                touched.push(append.log.clone());
            }
            let (seq, prev) = log.next();
            let prev = prev.to_owned();
            let ctx = AppendCtx {
                seq,
                prev: &prev,
                earlier: &assigned,
            };
            let line = match catch_unwind(AssertUnwindSafe(|| (append.build)(&ctx))) {
                Ok(Ok(line)) => line,
                Ok(Err(reason)) => return self.reject(&before, reply, reason),
                Err(_) => return self.reject(&before, reply, "the record builder panicked".into()),
            };
            #[cfg(feature = "fault-injection")]
            if fires(&self.faults.fail_write_in) {
                log.inject_partial_write();
            }
            let was = log.head().clone();
            match catch_unwind(AssertUnwindSafe(|| log.append(&line))) {
                Ok(Ok(head)) => {
                    let follows = after_audit && append.log != audit;
                    after_audit |= append.log == audit;
                    self.journal.push((append.log.clone(), was, follows));
                    bytes += line.len() + 1;
                    assigned.push(Assigned {
                        log: append.log.clone(),
                        seq: head.seq,
                        hash: head.hash,
                        offset: head.offset,
                    });
                    #[cfg(feature = "fault-injection")]
                    if fires(&self.faults.kill_after_writes) {
                        // Killed: the reply is dropped, nothing else runs.
                        self.killed = true;
                        return;
                    }
                    crash_point!(W1 if append.log == audit && appends.peek().is_some());
                }
                Ok(Err(ChainError::Rejected { reason, .. })) => {
                    return self.reject(&before, reply, reason);
                }
                // The owner's check runs before anything is written.
                Err(_) => return self.reject(&before, reply, "the record check panicked".into()),
                Ok(Err(e)) => {
                    let reason = e.to_string();
                    self.fail(&reason, Some(&before));
                    let _ = reply.send(Err(WriterError::Failed(reason)));
                    return;
                }
            }
        }
        #[cfg(feature = "fault-injection")]
        self.power_cut(crate::fault::CrashPoint::W2);
        crash_point!(W2);
        let records = assigned.len();
        self.stats
            .records
            .fetch_add(records as u64, Ordering::Relaxed);
        self.unsynced_records += records;
        self.unsynced_bytes += bytes;
        self.batch_records += records.max(1);
        self.batch_bytes += bytes;
        self.oldest_unsynced.get_or_insert_with(Instant::now);
        for id in touched {
            if !self.dirty.contains(&id) {
                self.dirty.push(id);
            }
        }
        match txn.durability {
            Durability::Sync => self.waiting.push(Waiting {
                reply,
                assigned,
                before,
            }),
            Durability::Batched => {
                let _ = reply.send(Ok(Ack {
                    assigned,
                    durable: false,
                }));
            }
        }
    }

    /// Armed for a power loss at `point` (`fault::arm_power_loss`): every
    /// log back to its last synced head, before the crash point aborts.
    #[cfg(feature = "fault-injection")]
    fn power_cut(&mut self, point: crate::fault::CrashPoint) {
        if !crate::fault::power_loss_at(point) {
            return;
        }
        for (id, log) in &mut self.logs {
            if let Some(head) = self.synced.get(id)
                && log.head() != head
            {
                let _ = log.truncate_to(head);
            }
        }
    }

    /// Refuse a transaction: cut the logs it touched back to where it began.
    fn reject(&mut self, before: &BTreeMap<LogId, ChainHead>, reply: AckSender, reason: String) {
        self.journal.truncate(self.txn_mark);
        let mut error = None;
        for (id, head) in before {
            if let Some(log) = self.logs.get_mut(id)
                && log.head() != head
                && let Err(e) = log.truncate_to(head)
            {
                error.get_or_insert(e.to_string());
            }
        }
        match error {
            None => {
                let _ = reply.send(Err(WriterError::Rejected(reason)));
            }
            Some(e) => {
                self.fail(&e, Some(before));
                let _ = reply.send(Err(WriterError::Failed(e)));
            }
        }
    }

    // Its crash point peeks at the next log (`fault-injection`).
    #[cfg_attr(not(feature = "fault-injection"), allow(clippy::while_let_on_iterator))]
    fn sync_all(&mut self) {
        if self.is_failed().is_some() {
            return;
        }
        let mut dirty = std::mem::take(&mut self.dirty).into_iter().peekable();
        while let Some(id) = dirty.next() {
            let Some(log) = self.logs.get_mut(&id) else {
                continue;
            };
            #[cfg(feature = "fault-injection")]
            if self.faults.fail_sync.swap(false, Ordering::SeqCst) {
                log.inject_sync_failure();
            }
            let result = log.sync();
            self.stats.syncs.fetch_add(1, Ordering::Relaxed);
            match result {
                Ok(()) => {
                    crash_point!(W3 if id.0 == crate::audit::AUDIT_LOG && dirty.peek().is_some());
                    self.synced.insert(id, log.head().clone());
                }
                Err(e) => {
                    self.fail(&e.to_string(), None);
                    return;
                }
            }
        }
        crash_point!(W4);
        self.journal.clear();
        for w in self.waiting.drain(..) {
            let _ = w.reply.send(Ok(Ack {
                assigned: w.assigned,
                durable: true,
            }));
        }
        self.unsynced_records = 0;
        self.unsynced_bytes = 0;
        self.oldest_unsynced = None;
    }

    /// Enter the failed state. `failing` is the transaction whose write
    /// failed; it and every waiting transaction are rolled back.
    fn fail(&mut self, reason: &str, failing: Option<&BTreeMap<LogId, ChainHead>>) {
        set_failed(&self.failed, &self.epoch, reason);
        // The first probe waits a full interval, so commands already queued fail.
        self.last_probe = Some(Instant::now());
        let mut cut = std::mem::take(&mut self.cut);
        let waiting = std::mem::take(&mut self.waiting);
        for before in waiting.iter().map(|w| &w.before).chain(failing) {
            for (id, head) in before {
                lower(&mut cut, id, head);
            }
        }
        // The audit log first: where it really stops (cut back, or to its
        // last sync when it is damaged, perhaps only now, by a sync that
        // fails here) decides which records that follow a lost audit
        // record go too (T03-12).
        let audit = LogId::new(crate::audit::AUDIT_LOG);
        let mut damaged = BTreeMap::new();
        if self.logs.contains_key(&audit) {
            let target = cut.remove(&audit);
            let kept = self.settle(&audit, target.as_ref(), &mut damaged);
            self.after_lost_audit(&kept, &mut cut);
        }
        let others: Vec<LogId> = self
            .logs
            .keys()
            .filter(|id| **id != audit)
            .cloned()
            .collect();
        for id in others {
            let target = cut.remove(&id);
            self.settle(&id, target.as_ref(), &mut damaged);
        }
        self.cut = damaged;
        self.journal.clear();
        self.dirty.clear();
        self.unsynced_records = 0;
        self.unsynced_bytes = 0;
        self.oldest_unsynced = None;
        // Cut the damaged logs on disk now, so a failed transaction is gone
        // even if the probe never succeeds; what cannot be cut yet waits.
        self.reopen_damaged();
        // Answer only once the logs are cut, so a caller that sees the
        // failure never finds its record still on disk.
        for w in waiting {
            let _ = w.reply.send(Err(WriterError::Failed(reason.to_owned())));
        }
    }

    /// One log in `fail`: a healthy log is cut to `target` (if any) and
    /// syncs what stays (acknowledged `Batched` records) without waiting
    /// for `max_delay`; a poisoned one, or one whose cut or sync fails, is
    /// damaged: reopened at its last sync, and before `target`. Where the
    /// log stops.
    fn settle(
        &mut self,
        id: &LogId,
        target: Option<&ChainHead>,
        damaged: &mut BTreeMap<LogId, ChainHead>,
    ) -> ChainHead {
        let log = self.logs.get_mut(id).expect("a log of the writer");
        let synced = self
            .synced
            .get(id)
            .cloned()
            .unwrap_or_else(|| log.head().clone());
        if log.poisoned().is_none() {
            let cut_ok = match target {
                Some(to) if log.head() != to => log.truncate_to(to).is_ok(),
                _ => true,
            };
            if cut_ok && !log.is_durable() {
                self.stats.syncs.fetch_add(1, Ordering::Relaxed);
                // `fail_sync` is the next sync of a log with unsynced
                // records, this one too.
                #[cfg(feature = "fault-injection")]
                if self.faults.fail_sync.swap(false, Ordering::SeqCst) {
                    log.inject_sync_failure();
                }
            }
            if cut_ok && log.sync().is_ok() {
                let head = log.head().clone();
                self.synced.insert(id.clone(), head.clone());
                return head;
            }
        }
        // Damaged: only what was synced, and nothing of a failed transaction.
        let mut to = BTreeMap::new();
        lower(&mut to, id, &synced);
        if let Some(target) = target {
            lower(&mut to, id, target);
        }
        let head = to.remove(id).expect("just set");
        damaged.insert(id.clone(), head.clone());
        head
    }

    /// No record outlives the audit record it follows (T03-12): where the
    /// audit log loses records (cut back for a failed transaction, or to
    /// its last sync when it is damaged), a record written after the first
    /// one lost that follows an audit record in its own transaction is cut
    /// too, with what its log holds after it; acknowledged `Batched`
    /// records included (their contract allows it; the session service
    /// reloads what it held from its log, §4.9.2). Otherwise a session
    /// record would name an audit sequence number the next audit record
    /// reuses. Records of transactions without an audit record stay.
    /// `keep` is where the audit log stops, already settled.
    fn after_lost_audit(&self, keep: &ChainHead, cut: &mut BTreeMap<LogId, ChainHead>) {
        let audit = LogId::new(crate::audit::AUDIT_LOG);
        let Some(first_lost) = self
            .journal
            .iter()
            .position(|(id, was, _)| *id == audit && was.seq >= keep.seq)
        else {
            return;
        };
        for (id, was, follows) in &self.journal[first_lost..] {
            if *follows {
                lower(cut, id, was);
            }
        }
    }

    /// Reopen every damaged log at its cut point; `true` when none is left.
    fn reopen_damaged(&mut self) -> bool {
        let cut = std::mem::take(&mut self.cut);
        for (id, to) in cut {
            let Some(log) = self.logs.get(&id) else {
                continue;
            };
            match ChainedLog::recover_to(log.path(), &to, log.accept()) {
                Ok(fresh) => {
                    self.synced.insert(id.clone(), fresh.head().clone());
                    self.logs.insert(id, fresh);
                }
                Err(e) => {
                    tracing::warn!(log = %id, error = %e, "storage writer cannot reopen a damaged log yet");
                    self.cut.insert(id, to);
                }
            }
        }
        self.cut.is_empty()
    }

    /// In the failed state: recover when there is room again and every
    /// damaged log reopens at its cut point. A log that cannot be reopened
    /// keeps the writer failed until the daemon restarts (fail closed).
    fn maybe_probe(&mut self) {
        if self.is_failed().is_none()
            || self
                .last_probe
                .is_some_and(|at| at.elapsed() < self.cfg.probe_every)
        {
            return;
        }
        self.last_probe = Some(Instant::now());
        #[cfg(feature = "fault-injection")]
        let full = self.faults.disk_full.load(Ordering::SeqCst);
        #[cfg(not(feature = "fault-injection"))]
        let full = false;
        let free = if full {
            0
        } else {
            fs4::available_space(&self.cfg.probe_path).unwrap_or(0)
        };
        if free < self.cfg.probe_min_free_bytes {
            return;
        }
        if !self.reopen_damaged() {
            return;
        }
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = None;
        tracing::info!("storage writer recovered");
    }
}
