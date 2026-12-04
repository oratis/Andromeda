//! The single storage writer (T03 §4.11).
//!
//! One operating-system thread owns every writable chained log: audit
//! segments, session logs and the usage ledger. It takes transactions from a
//! bounded queue, assigns every sequence number in queue order, and commits in
//! groups: a batch is synced when it contains a `Sync` transaction, when the
//! oldest unsynced `Batched` record has waited `max_delay`, or when
//! `max_records` records are unsynced. A `Sync` transaction is acknowledged
//! after the sync, a `Batched` one right after its write.
//!
//! A failed write or sync puts the writer into a failed state: every log is
//! cut back to its last complete record, the transactions not yet acknowledged
//! fail, and every later write is refused until a probe finds enough free
//! space and every log re-verifies from its last good record. "Better
//! unavailable than unaudited" (T04 §4.12).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::chain::{ChainError, ChainHead, ChainedLog, any_record};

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
    pub max_records: usize,
    pub max_batch_bytes: usize,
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
            enqueue_wait: Duration::from_secs(1),
            probe_every: Duration::from_secs(5),
            probe_min_free_bytes: 64 * 1024 * 1024,
            probe_path,
        }
    }
}

/// Fault injection points for crash and failure tests.
#[derive(Debug, Default)]
pub struct Faults {
    /// Fail the n-th record write from now (1 = the next one); 0 disables.
    pub fail_write_in: AtomicU64,
    /// Fail the next sync.
    pub fail_sync: AtomicBool,
    /// Report no free space to the probe.
    pub disk_full: AtomicBool,
    /// While held, the writer thread does not start its next batch.
    pub pause: Mutex<()>,
}

/// Counters for tests and metrics.
#[derive(Debug, Default)]
pub struct Stats {
    pub batches: AtomicU64,
    pub syncs: AtomicU64,
    pub records: AtomicU64,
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

/// Handle to the writer thread. Cloning is cheap.
#[derive(Clone)]
pub struct Writer {
    tx: SyncSender<Command>,
    failed: Arc<Mutex<Option<String>>>,
    faults: Arc<Faults>,
    stats: Arc<Stats>,
    enqueue_wait: Duration,
    thread: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer").finish_non_exhaustive()
    }
}

impl Writer {
    /// Start the writer thread with the logs it owns.
    ///
    /// # Errors
    /// The thread cannot be spawned.
    pub fn start(cfg: WriterConfig, logs: Vec<(LogId, ChainedLog)>) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel(cfg.queue.max(1));
        let failed = Arc::new(Mutex::new(None));
        let faults = Arc::new(Faults::default());
        let stats = Arc::new(Stats::default());
        let enqueue_wait = cfg.enqueue_wait;
        let mut writer = State {
            logs: logs.into_iter().collect(),
            cfg,
            failed: Arc::clone(&failed),
            faults: Arc::clone(&faults),
            stats: Arc::clone(&stats),
            dirty: BTreeSet::new(),
            unsynced: 0,
            oldest_unsynced: None,
            waiting: Vec::new(),
            last_probe: None,
        };
        let thread = std::thread::Builder::new()
            .name("andromeda-writer".into())
            .spawn(move || writer.run(&rx))?;
        Ok(Self {
            tx,
            failed,
            faults,
            stats,
            enqueue_wait,
            thread: Arc::new(Mutex::new(Some(thread))),
        })
    }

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
    /// unknown, or a builder rejected its record (nothing of the transaction
    /// is then kept).
    pub async fn write(&self, txn: Txn) -> Result<Ack, WriterError> {
        if let Some(reason) = self.failure() {
            return Err(WriterError::Failed(reason));
        }
        self.send(|r| Command::Write(txn, r))
            .await?
            .await
            .map_err(|_| WriterError::Stopped)?
    }

    /// Hand a new log to the writer.
    ///
    /// # Errors
    /// The writer stopped, or the id is taken.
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
    /// The writer stopped or failed, the id is unknown, or `make` failed
    /// (the old log then stays in use).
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

    /// Drain the queue, sync and stop the thread. Other handles then get `Stopped`.
    pub fn shutdown(self) {
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let _ = self.tx.send(Command::Stop);
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

struct State {
    logs: BTreeMap<LogId, ChainedLog>,
    cfg: WriterConfig,
    failed: Arc<Mutex<Option<String>>>,
    faults: Arc<Faults>,
    stats: Arc<Stats>,
    dirty: BTreeSet<LogId>,
    unsynced: usize,
    oldest_unsynced: Option<Instant>,
    /// `Sync` transactions written and waiting for the next sync.
    waiting: Vec<(AckSender, Vec<Assigned>)>,
    last_probe: Option<Instant>,
}

impl State {
    fn is_failed(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn run(&mut self, rx: &Receiver<Command>) {
        loop {
            let command = match self.oldest_unsynced {
                Some(at) => {
                    let wait = self.cfg.max_delay.saturating_sub(at.elapsed());
                    match rx.recv_timeout(wait) {
                        Ok(command) => Some(command),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                None if self.is_failed().is_some() => match rx.recv_timeout(self.cfg.probe_every) {
                    Ok(command) => Some(command),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                },
                None => match rx.recv() {
                    Ok(command) => Some(command),
                    Err(_) => break,
                },
            };
            drop(
                self.faults
                    .pause
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
            );
            self.maybe_probe();
            let mut batch: Vec<Command> = command.into_iter().collect();
            let mut bytes = 0;
            while batch.len() < self.cfg.max_records && bytes < self.cfg.max_batch_bytes {
                match rx.try_recv() {
                    Ok(command) => {
                        bytes += 256;
                        batch.push(command);
                    }
                    Err(_) => break,
                }
            }
            self.stats.batches.fetch_add(1, Ordering::Relaxed);
            let mut stop = false;
            for command in batch {
                if stop {
                    // Dropping the reply tells the caller the writer stopped.
                    continue;
                }
                if matches!(command, Command::Stop) {
                    stop = true;
                } else {
                    self.handle(command);
                }
            }
            if stop {
                break;
            }
            let due = !self.waiting.is_empty()
                || self.unsynced >= self.cfg.max_records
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

    fn handle(&mut self, command: Command) {
        match command {
            Command::Write(txn, reply) => self.write(txn, reply),
            Command::Add(id, log, reply) => {
                let result = match self.logs.entry(id) {
                    std::collections::btree_map::Entry::Occupied(e) => Err(WriterError::Rejected(
                        format!("log {} already exists", e.key()),
                    )),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(*log);
                        Ok(())
                    }
                };
                let _ = reply.send(result);
            }
            Command::Replace(id, make, reply) => {
                let result = self.sync_one(&id).and_then(|head| match make(&head) {
                    Ok(log) => {
                        self.logs.insert(id, log);
                        Ok(head)
                    }
                    Err(e) => Err(WriterError::Rejected(e.to_string())),
                });
                let _ = reply.send(result);
            }
            Command::Remove(id, reply) => {
                let result = self.sync_one(&id).inspect(|_| {
                    self.logs.remove(&id);
                    self.dirty.remove(&id);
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
            Command::Stop => {}
            Command::Heads(reply) => {
                let _ = reply.send(
                    self.logs
                        .iter()
                        .map(|(id, log)| (id.clone(), log.head().clone()))
                        .collect(),
                );
            }
        }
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
        let mut assigned: Vec<Assigned> = Vec::with_capacity(txn.appends.len());
        for append in txn.appends {
            let log = self.logs.get_mut(&append.log).expect("checked above");
            before
                .entry(append.log.clone())
                .or_insert_with(|| log.head().clone());
            let (seq, prev) = log.next();
            let prev = prev.to_owned();
            let line = match (append.build)(&AppendCtx {
                seq,
                prev: &prev,
                earlier: &assigned,
            }) {
                Ok(line) => line,
                Err(reason) => {
                    self.undo(&before);
                    let _ = reply.send(Err(WriterError::Rejected(reason)));
                    return;
                }
            };
            let injected = self.faults.fail_write_in.load(Ordering::SeqCst);
            let result = if injected == 1 {
                self.faults.fail_write_in.store(0, Ordering::SeqCst);
                Err(ChainError::Io {
                    path: log.path().to_owned(),
                    source: std::io::Error::other("injected write failure"),
                })
            } else {
                if injected > 1 {
                    self.faults.fail_write_in.fetch_sub(1, Ordering::SeqCst);
                }
                log.append(&line)
            };
            match result {
                Ok(head) => assigned.push(Assigned {
                    log: append.log.clone(),
                    seq: head.seq,
                    hash: head.hash,
                }),
                Err(ChainError::Rejected { reason, .. }) => {
                    self.undo(&before);
                    let _ = reply.send(Err(WriterError::Rejected(reason)));
                    return;
                }
                Err(e) => {
                    self.undo(&before);
                    self.fail(&e.to_string());
                    let _ = reply.send(Err(WriterError::Failed(e.to_string())));
                    return;
                }
            }
        }
        self.stats
            .records
            .fetch_add(assigned.len() as u64, Ordering::Relaxed);
        self.unsynced += assigned.len();
        self.oldest_unsynced.get_or_insert_with(Instant::now);
        self.dirty.extend(before.into_keys());
        match txn.durability {
            Durability::Sync => self.waiting.push((reply, assigned)),
            Durability::Batched => {
                let _ = reply.send(Ok(Ack {
                    assigned,
                    durable: false,
                }));
            }
        }
    }

    /// Cut the logs a half-written transaction touched back to where it began.
    fn undo(&mut self, before: &BTreeMap<LogId, ChainHead>) {
        for (id, head) in before {
            if let Some(log) = self.logs.get_mut(id)
                && log.head() != head
                && let Err(e) = log.truncate_to(head)
            {
                self.fail(&e.to_string());
            }
        }
    }

    fn sync_all(&mut self) {
        let mut error = None;
        if self.is_failed().is_none() {
            for id in std::mem::take(&mut self.dirty) {
                let Some(log) = self.logs.get_mut(&id) else {
                    continue;
                };
                let result = if self.faults.fail_sync.swap(false, Ordering::SeqCst) {
                    Err(ChainError::Io {
                        path: log.path().to_owned(),
                        source: std::io::Error::other("injected sync failure"),
                    })
                } else {
                    log.sync()
                };
                self.stats.syncs.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = result {
                    error = Some(e.to_string());
                    break;
                }
            }
        }
        if let Some(e) = error {
            self.fail(&e);
        }
        let failure = self.is_failed();
        for (reply, assigned) in self.waiting.drain(..) {
            let _ = reply.send(match &failure {
                None => Ok(Ack {
                    assigned,
                    durable: true,
                }),
                Some(f) => Err(WriterError::Failed(f.clone())),
            });
        }
        if failure.is_none() {
            self.unsynced = 0;
            self.oldest_unsynced = None;
        }
    }

    fn fail(&mut self, reason: &str) {
        let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        if failed.is_none() {
            tracing::error!(%reason, "storage writer failed; refusing writes until the probe succeeds");
            *failed = Some(reason.to_owned());
        }
        drop(failed);
        self.dirty.clear();
        self.unsynced = 0;
        self.oldest_unsynced = None;
    }

    /// In the failed state: recover when there is room again and every log
    /// re-verifies from its last good record (cutting any half line).
    fn maybe_probe(&mut self) {
        if self.is_failed().is_none()
            || self
                .last_probe
                .is_some_and(|at| at.elapsed() < self.cfg.probe_every)
        {
            return;
        }
        self.last_probe = Some(Instant::now());
        let free = if self.faults.disk_full.load(Ordering::SeqCst) {
            0
        } else {
            fs4::available_space(&self.cfg.probe_path).unwrap_or(0)
        };
        if free < self.cfg.probe_min_free_bytes {
            return;
        }
        let mut reopened = BTreeMap::new();
        for (id, log) in &self.logs {
            let head = log.head().clone();
            match ChainedLog::open_from(log.path(), &head, &any_record) {
                Ok((fresh, _)) if fresh.head() == &head => {
                    reopened.insert(id.clone(), fresh);
                }
                _ => return,
            }
        }
        self.logs = reopened;
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = None;
        tracing::info!("storage writer recovered");
    }
}
