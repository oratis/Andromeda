//! The usage ledger (T03 §4.5): resource usage from the gateway (T05) and
//! the executor (T06), reserved before the side effect and settled after.
//!
//! Never undercount: a reservation is synced before the request may go out
//! and counts at its reserved (upper bound) amount until settled; after a
//! crash every unsettled reservation is settled at that amount (`recovery`).
//! A settlement above the reservation is recorded as is and flagged.
//!
//! Records are chained JSON lines in `usage/ledger/<YYYY-MM-DD>.jsonl`, one
//! file per UTC day, chained across days. `aggregates.json` folds days whose
//! raw files retention removed.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use andromeda_core::audit::previous_line_hash;
use andromeda_core::{CapabilityId, Principal, ProviderId, SessionId, Usage};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use crate::chain::{self, ChainError, ChainStart, ChainedLog, Recovery};
use crate::writer::{Append, Durability, LogId, Txn, Writer, WriterError};

/// The writer's name for the current day's ledger file.
pub const LEDGER_LOG: &str = "ledger";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Model,
    Exec,
    Egress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettledBy {
    Gateway,
    Executor,
    Proxy,
    /// A crash left the reservation open; it is charged at the reserved amount.
    Recovery,
    /// The ticket was dropped without a settlement; charged at the reserved amount.
    Dropped,
}

/// What a reservation is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub session: Option<SessionId>,
    pub grant: Option<CapabilityId>,
    pub principal: Principal,
    pub source: Source,
    /// The session's origin kind, for F05's per-origin daily budgets.
    pub origin: Option<String>,
    pub provider: Option<ProviderId>,
    pub model: Option<String>,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum LedgerRec {
    Reserve {
        id: String,
        reservation: Reservation,
    },
    Settle {
        id: String,
        by: SettledBy,
        usage: Usage,
        exceeded_reservation: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    v: u8,
    seq: u64,
    ts: DateTime<Utc>,
    prev: String,
    rec: LedgerRec,
}

/// The owner check of a ledger line.
#[must_use]
pub fn valid_line(line: &[u8]) -> bool {
    serde_json::from_slice::<Line>(line).is_ok_and(|l| l.v == 1 && l.seq > 0)
}

#[derive(Debug, thiserror::Error)]
pub enum UsageError {
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    Writer(#[from] WriterError),
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("ledger is inconsistent: {0}")]
    Corrupt(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> UsageError + '_ {
    |source| UsageError::Io {
        path: path.to_owned(),
        source,
    }
}

fn add(a: &Usage, b: &Usage) -> Usage {
    a.saturating_add(b)
}

fn sub(a: &Usage, b: &Usage) -> Usage {
    Usage {
        uses: a.uses.saturating_sub(b.uses),
        requests: a.requests.saturating_sub(b.requests),
        tokens_in: a.tokens_in.saturating_sub(b.tokens_in),
        tokens_out: a.tokens_out.saturating_sub(b.tokens_out),
        cost_usd_micros: a.cost_usd_micros.saturating_sub(b.cost_usd_micros),
        wall_seconds: a.wall_seconds.saturating_sub(b.wall_seconds),
        cpu_seconds: a.cpu_seconds.saturating_sub(b.cpu_seconds),
        egress_bytes: a.egress_bytes.saturating_sub(b.egress_bytes),
    }
}

fn exceeds(actual: &Usage, reserved: &Usage) -> bool {
    actual.uses > reserved.uses
        || actual.requests > reserved.requests
        || actual.tokens_in > reserved.tokens_in
        || actual.tokens_out > reserved.tokens_out
        || actual.cost_usd_micros > reserved.cost_usd_micros
        || actual.wall_seconds > reserved.wall_seconds
        || actual.cpu_seconds > reserved.cpu_seconds
        || actual.egress_bytes > reserved.egress_bytes
}

/// One day's totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DayTotals {
    pub all: Usage,
    /// Key `provider/model`.
    pub by_model: BTreeMap<String, Usage>,
    pub by_origin: BTreeMap<String, Usage>,
    pub by_source: BTreeMap<String, Usage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    /// The last record folded and removed from the raw files.
    through_seq: u64,
    through_hash: String,
    days: BTreeMap<NaiveDate, DayTotals>,
}

#[derive(Debug, Clone)]
struct Open {
    what: Reservation,
    day: NaiveDate,
}

#[derive(Debug, Default)]
struct Totals {
    open: BTreeMap<String, Open>,
    sessions: BTreeMap<SessionId, Usage>,
    grants: BTreeMap<CapabilityId, Usage>,
    days: BTreeMap<NaiveDate, DayTotals>,
}

impl Totals {
    fn charge(&mut self, what: &Reservation, day: NaiveDate, usage: &Usage, sign: i8) {
        let apply = |slot: &mut Usage| {
            *slot = if sign > 0 {
                add(slot, usage)
            } else {
                sub(slot, usage)
            };
        };
        if let Some(s) = what.session {
            apply(self.sessions.entry(s).or_default());
        }
        if let Some(g) = what.grant {
            apply(self.grants.entry(g).or_default());
        }
        let totals = self.days.entry(day).or_default();
        apply(&mut totals.all);
        if let (Some(p), Some(m)) = (&what.provider, &what.model) {
            apply(totals.by_model.entry(format!("{p}/{m}")).or_default());
        }
        if let Some(o) = &what.origin {
            apply(totals.by_origin.entry(o.clone()).or_default());
        }
        let source = serde_json::to_value(what.source)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        apply(totals.by_source.entry(source).or_default());
    }

    fn apply(&mut self, rec: &LedgerRec, ts: DateTime<Utc>) -> Result<(), UsageError> {
        match rec {
            LedgerRec::Reserve {
                id,
                reservation: what,
            } => {
                let day = ts.date_naive();
                self.charge(what, day, &what.usage, 1);
                if self
                    .open
                    .insert(
                        id.clone(),
                        Open {
                            what: what.clone(),
                            day,
                        },
                    )
                    .is_some()
                {
                    return Err(UsageError::Corrupt(format!(
                        "reservation {id} appears twice"
                    )));
                }
            }
            LedgerRec::Settle { id, usage, .. } => {
                let Some(open) = self.open.remove(id) else {
                    return Err(UsageError::Corrupt(format!(
                        "settlement of unknown reservation {id}"
                    )));
                };
                // Replace the provisional reserved amount by the actual one.
                self.charge(&open.what, open.day, &open.what.usage, -1);
                self.charge(&open.what, open.day, usage, 1);
            }
        }
        Ok(())
    }
}

fn day_file(dir: &Path, day: NaiveDate) -> PathBuf {
    dir.join(format!("{day}.jsonl"))
}

fn ledger_files(dir: &Path) -> Result<Vec<(NaiveDate, PathBuf)>, UsageError> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        if let Some(day) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".jsonl"))
            .and_then(|d| d.parse::<NaiveDate>().ok())
        {
            files.push((day, path));
        }
    }
    files.sort();
    Ok(files)
}

fn read_lines(path: &Path) -> Result<Vec<(Line, String)>, UsageError> {
    let text = fs::read(path).map_err(io(path))?;
    text.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            serde_json::from_slice::<Line>(l)
                .map(|line| (line, previous_line_hash(l)))
                .map_err(|e| UsageError::Corrupt(format!("{}: {e}", path.display())))
        })
        .collect()
}

/// The ledger as found at start, before the writer takes the current file.
#[derive(Debug)]
pub struct OpenedLedger {
    pub log: ChainedLog,
    pub day: NaiveDate,
    pub recovery: Recovery,
    totals: Totals,
    snapshot_through: (u64, String),
}

/// The replayed totals, to hand to [`UsageStore::new`] once the writer owns the log.
#[derive(Debug)]
pub struct LedgerState {
    totals: Totals,
    day: NaiveDate,
    snapshot_through: (u64, String),
}

impl OpenedLedger {
    /// Reservations a crash left open, settled by [`UsageStore::recover`].
    #[must_use]
    pub fn open_reservations(&self) -> usize {
        self.totals.open.len()
    }

    /// The current day's log (for the writer, under [`LEDGER_LOG`]) and the replayed state.
    #[must_use]
    pub fn into_parts(self) -> (ChainedLog, LedgerState) {
        (
            self.log,
            LedgerState {
                totals: self.totals,
                day: self.day,
                snapshot_through: self.snapshot_through,
            },
        )
    }
}

/// Verify every retained day file (chained across days), repair the last
/// file's torn tail, and replay all records into the running totals.
///
/// # Errors
/// I/O errors, a broken chain, or records that do not add up.
pub fn open_ledger(dir: &Path, now: DateTime<Utc>) -> Result<OpenedLedger, UsageError> {
    fs::create_dir_all(dir).map_err(io(dir))?;
    let snapshot: Option<Snapshot> = match fs::read(dir.join("aggregates.json")) {
        Ok(bytes) => Some(
            serde_json::from_slice(&bytes)
                .map_err(|e| UsageError::Corrupt(format!("aggregates.json: {e}")))?,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(UsageError::Io {
                path: dir.join("aggregates.json"),
                source: e,
            });
        }
    };
    let mut totals = Totals::default();
    let mut start = ChainStart::genesis();
    if let Some(s) = &snapshot {
        totals.days = s.days.clone();
        start = ChainStart {
            first_seq: s.through_seq + 1,
            prev: s.through_hash.clone(),
        };
    }
    let snapshot_through = (start.first_seq - 1, start.prev.clone());
    let files = ledger_files(dir)?;
    let today = now.date_naive();
    let Some((last_day, last_path)) = files.last().cloned() else {
        let log = ChainedLog::create(&day_file(dir, today), &start, valid_line)?;
        return Ok(OpenedLedger {
            log,
            day: today,
            recovery: Recovery::Clean,
            totals,
            snapshot_through,
        });
    };
    for (_, path) in &files[..files.len() - 1] {
        let (head, recovery) = chain::verify(path, &start, valid_line)?;
        if recovery != Recovery::Clean {
            return Err(UsageError::Corrupt(format!(
                "{} ends in a torn record",
                path.display()
            )));
        }
        start = ChainStart {
            first_seq: head.seq + 1,
            prev: head.hash,
        };
    }
    let (log, recovery) = ChainedLog::open(&last_path, &start, valid_line)?;
    for (_, path) in &files {
        for (line, _) in read_lines(path)? {
            totals.apply(&line.rec, line.ts)?;
        }
    }
    Ok(OpenedLedger {
        log,
        day: last_day,
        recovery,
        totals,
        snapshot_through,
    })
}

struct Inner {
    totals: Totals,
    day: NaiveDate,
    snapshot_through: (u64, String),
}

/// Handle to the ledger, cheap to clone.
#[derive(Clone)]
pub struct UsageStore {
    writer: Writer,
    dir: PathBuf,
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for UsageStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn line_for(rec: LedgerRec, ts: DateTime<Utc>) -> Append {
    Append::new(LogId::new(LEDGER_LOG), move |ctx| {
        serde_json::to_vec(&Line {
            v: 1,
            seq: ctx.seq,
            ts,
            prev: ctx.prev.to_owned(),
            rec,
        })
        .map_err(|e| e.to_string())
    })
}

impl UsageStore {
    /// The store over a writer that owns the ledger log under [`LEDGER_LOG`].
    #[must_use]
    pub fn new(writer: Writer, dir: &Path, state: LedgerState) -> Self {
        let LedgerState {
            totals,
            day,
            snapshot_through,
        } = state;
        Self {
            writer,
            dir: dir.to_owned(),
            inner: Arc::new(Mutex::new(Inner {
                totals,
                day,
                snapshot_through,
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start a new day file (chained to the last one) when `now` is a later UTC day.
    async fn roll_day(&self, now: DateTime<Utc>) -> Result<(), UsageError> {
        let today = now.date_naive();
        if self.lock().day >= today {
            return Ok(());
        }
        let path = day_file(&self.dir, today);
        self.writer
            .replace_log(LogId::new(LEDGER_LOG), move |head| {
                ChainedLog::create(
                    &path,
                    &ChainStart {
                        first_seq: head.seq + 1,
                        prev: head.hash.clone(),
                    },
                    valid_line,
                )
            })
            .await?;
        self.lock().day = today;
        Ok(())
    }

    /// Reserve an upper bound before the side effect. Synced before return:
    /// if it cannot be written, the request must not go out.
    ///
    /// # Errors
    /// Writer failures.
    pub async fn reserve(
        &self,
        what: Reservation,
        now: DateTime<Utc>,
    ) -> Result<UsageTicket, UsageError> {
        self.roll_day(now).await?;
        let id = uuid::Uuid::new_v4().to_string();
        let rec = LedgerRec::Reserve {
            id: id.clone(),
            reservation: what.clone(),
        };
        self.writer
            .write(Txn {
                appends: vec![line_for(rec.clone(), now)],
                durability: Durability::Sync,
            })
            .await?;
        self.lock().totals.apply(&rec, now)?;
        Ok(UsageTicket {
            store: self.clone(),
            id,
            reserved: what.usage,
            settled: false,
        })
    }

    async fn settle_id(
        &self,
        id: &str,
        by: SettledBy,
        actual: &Usage,
        now: DateTime<Utc>,
    ) -> Result<(), UsageError> {
        let reserved = {
            let inner = self.lock();
            inner
                .totals
                .open
                .get(id)
                .map(|o| o.what.usage.clone())
                .ok_or_else(|| UsageError::Corrupt(format!("reservation {id} is not open")))?
        };
        let rec = LedgerRec::Settle {
            id: id.to_owned(),
            by,
            usage: actual.clone(),
            exceeded_reservation: exceeds(actual, &reserved),
        };
        self.roll_day(now).await?;
        self.writer
            .write(Txn {
                appends: vec![line_for(rec.clone(), now)],
                durability: Durability::Batched,
            })
            .await?;
        if let LedgerRec::Settle {
            exceeded_reservation: true,
            ..
        } = rec
        {
            tracing::warn!(
                reservation = id,
                "usage exceeded its reservation; the reserved bound was not an upper bound"
            );
        }
        self.lock().totals.apply(&rec, now)
    }

    /// Settle every reservation a crash left open, at its reserved amount.
    ///
    /// # Errors
    /// Writer failures.
    pub async fn recover(&self, now: DateTime<Utc>) -> Result<usize, UsageError> {
        let open: Vec<(String, Usage)> = self
            .lock()
            .totals
            .open
            .iter()
            .map(|(id, o)| (id.clone(), o.what.usage.clone()))
            .collect();
        for (id, reserved) in &open {
            self.settle_id(id, SettledBy::Recovery, reserved, now)
                .await?;
        }
        self.writer.flush().await?;
        Ok(open.len())
    }

    /// Resource usage of a session so far (reserved amounts count until settled).
    #[must_use]
    pub fn session(&self, session: SessionId) -> Usage {
        self.lock()
            .totals
            .sessions
            .get(&session)
            .cloned()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn grant(&self, grant: CapabilityId) -> Usage {
        self.lock()
            .totals
            .grants
            .get(&grant)
            .cloned()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn day(&self, day: NaiveDate) -> DayTotals {
        self.lock()
            .totals
            .days
            .get(&day)
            .cloned()
            .unwrap_or_default()
    }

    /// Sum of `all` over the days in `from..=to` (daily and monthly windows).
    #[must_use]
    pub fn between(&self, from: NaiveDate, to: NaiveDate) -> Usage {
        self.lock()
            .totals
            .days
            .range(from..=to)
            .fold(Usage::default(), |acc, (_, d)| add(&acc, &d.all))
    }

    /// Fold raw files older than `raw_retain_days` into `aggregates.json`
    /// and delete them; drop day totals older than `aggregate_retain_days`.
    /// Files still holding an open reservation are kept.
    ///
    /// # Errors
    /// I/O errors.
    pub fn compact(
        &self,
        now: DateTime<Utc>,
        raw_retain_days: u32,
        aggregate_retain_days: u32,
    ) -> Result<Vec<PathBuf>, UsageError> {
        let today = now.date_naive();
        let raw_cutoff = today - chrono::Days::new(u64::from(raw_retain_days));
        let agg_cutoff = today - chrono::Days::new(u64::from(aggregate_retain_days));
        let current = self.lock().day;
        let open_days: Vec<NaiveDate> = self.lock().totals.open.values().map(|o| o.day).collect();
        let mut removed = Vec::new();
        let mut through = self.lock().snapshot_through.clone();
        // Days before this one are folded; it and later days stay as raw files.
        let mut first_kept = current;
        for (day, path) in ledger_files(&self.dir)? {
            if day >= raw_cutoff || day >= current || open_days.iter().any(|d| *d <= day) {
                first_kept = day;
                break;
            }
            let lines = read_lines(&path)?;
            if let Some((last, hash)) = lines.last() {
                through = (last.seq, hash.clone());
            }
            removed.push(path);
        }
        if removed.is_empty() {
            return Ok(removed);
        }
        let days: BTreeMap<NaiveDate, DayTotals> = self
            .lock()
            .totals
            .days
            .iter()
            .filter(|(d, _)| **d >= agg_cutoff && **d < first_kept)
            .map(|(d, t)| (*d, t.clone()))
            .collect();
        let snapshot = Snapshot {
            through_seq: through.0,
            through_hash: through.1.clone(),
            days,
        };
        let tmp = self.dir.join(".aggregates.json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp).map_err(io(&tmp))?;
        let bytes =
            serde_json::to_vec(&snapshot).map_err(|e| UsageError::Corrupt(e.to_string()))?;
        file.write_all(&bytes).map_err(io(&tmp))?;
        file.sync_all().map_err(io(&tmp))?;
        let path = self.dir.join("aggregates.json");
        fs::rename(&tmp, &path).map_err(io(&path))?;
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(io(&self.dir))?;
        // The snapshot names the last folded record before any file goes.
        for file in &removed {
            fs::remove_file(file).map_err(io(file))?;
        }
        let mut inner = self.lock();
        inner.snapshot_through = through;
        inner.totals.days.retain(|d, _| *d >= agg_cutoff);
        Ok(removed)
    }
}

/// An open reservation. Settle it with the actual usage; dropping it
/// unsettled charges the reserved amount (`dropped`), so nothing is undercounted.
pub struct UsageTicket {
    store: UsageStore,
    id: String,
    reserved: Usage,
    settled: bool,
}

impl std::fmt::Debug for UsageTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageTicket")
            .field("id", &self.id)
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

impl UsageTicket {
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn reserved(&self) -> &Usage {
        &self.reserved
    }

    /// Record the actual usage.
    ///
    /// # Errors
    /// Writer failures; the reservation then stays open and counts at its
    /// reserved amount (and is settled by recovery at the next start).
    pub async fn settle(
        mut self,
        actual: Usage,
        by: SettledBy,
        now: DateTime<Utc>,
    ) -> Result<(), UsageError> {
        self.settled = true;
        self.store.settle_id(&self.id, by, &actual, now).await
    }
}

impl Drop for UsageTicket {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let store = self.store.clone();
        let id = std::mem::take(&mut self.id);
        let reserved = self.reserved.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = store
                    .settle_id(&id, SettledBy::Dropped, &reserved, Utc::now())
                    .await;
            });
        }
        // Without a runtime the reservation stays open: it keeps counting at
        // its reserved amount and recovery settles it at the next start.
    }
}
