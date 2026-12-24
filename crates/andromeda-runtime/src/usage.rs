//! The usage ledger (T03 §4.5): resource usage from the gateway (T05) and
//! the executor (T06), reserved before the side effect and settled after,
//! or recorded afterwards when no reservation is needed.
//!
//! Never undercount: a reservation counts in memory before it is written,
//! is synced before the request may go out, and counts at its reserved
//! (upper bound) amount until settled; after a crash every unsettled
//! reservation is settled at that amount (`recovery`). A settlement above
//! the reservation is recorded as is and flagged.
//!
//! Usage counts in the UTC hour and day of its completion (the settlement
//! or record time, T05 §4.8.4); an open reservation counts in the hour it
//! was made. Totals are kept in `u128`, so a huge reservation that is
//! settled lower never wipes other spending.
//!
//! A child session's share of its parent's budget (Q14 (b), T02 §4.5) is an
//! `allocate` record: it is held against the parent session or a parent
//! grant while the child is open and is not usage, so it never counts in the
//! day, origin or hourly totals. When the child closes it is settled at the
//! child's actual usage, so the unused part goes back to the parent. A crash
//! leaves it held; the session service releases the allocations of children
//! that are no longer open at start (`allocations`, `release`).
//!
//! Records are chained JSON lines in `usage/ledger/<YYYY-MM-DD>.jsonl`, one
//! file per UTC day, chained across days. `aggregates.json` folds the days
//! whose raw files compaction removed, built from those records alone.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use andromeda_core::audit::previous_line_hash;
use andromeda_core::{CapabilityId, Principal, ProviderId, SessionId, Usage};
use chrono::{DateTime, Datelike as _, NaiveDate, Timelike as _, Utc};
use serde::{Deserialize, Serialize};

use crate::chain::{self, ChainError, ChainStart, ChainedLog, Recovery};
use crate::writer::{Append, Durability, LogId, Txn, Writer, WriterError};

/// The writer's name for the current day's ledger file.
pub const LEDGER_LOG: &str = "ledger";
const AGGREGATES: &str = "aggregates.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    /// An allocation whose child session closed, settled at the child's actual usage.
    Released,
    /// An allocation found at start for a child that is no longer open.
    Reconciled,
}

/// What an [`Allocation`] is taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AllocatedFrom {
    /// The parent session's budget.
    Session(SessionId),
    /// A parent grant's budget, held for the child's copy of that grant.
    Grant {
        parent: CapabilityId,
        child: CapabilityId,
    },
}

/// Part of a parent's budget held for a child session while the child is
/// open (Q14 (b)). It counts for the parent session or grant it is taken
/// from and nowhere else; the child's own usage counts for the child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub child: SessionId,
    pub from: AllocatedFrom,
    pub usage: Usage,
}

/// What a usage is for and how much: the body of a reservation or a
/// record. No session means unattributed (F05's `unattributed_daily`).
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
    /// A model request booked without a price (no price row, or the price
    /// table off): its `cost_usd_micros` is 0 because no cost is known, not
    /// because it cost nothing. Counted per hourly bucket as
    /// `unpriced_requests` (T05 §4.11.4); absent when false, so earlier
    /// records read as priced (00 §8).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unpriced: bool,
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
    /// Usage metered after the fact, without a reservation (T05 §4.8.3).
    Record { charge: Reservation },
    /// A child's share of its parent's budget, settled by a `settle` record.
    Allocate { id: String, allocation: Allocation },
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
    #[error("reservation {0} is not open or is already being settled")]
    NotOpen(String),
    #[error("invalid ledger setting: {0}")]
    Config(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> UsageError + '_ {
    |source| UsageError::Io {
        path: path.to_owned(),
        source,
    }
}

fn sync_dir(dir: &Path) -> Result<(), UsageError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

fn sat(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

macro_rules! accumulator {
    ($($field:ident),+) => {
        /// A running total in `u128`: adding and then removing a reservation
        /// is exact even when the sum passes `u64::MAX`.
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Acc {
            $($field: u128),+
        }

        impl Acc {
            fn add(&mut self, u: &Usage) {
                $(self.$field = self.$field.saturating_add(u128::from(u.$field));)+
            }

            fn sub(&mut self, u: &Usage) {
                $(self.$field = self.$field.saturating_sub(u128::from(u.$field));)+
            }

            fn merge(&mut self, other: &Self) {
                $(self.$field = self.$field.saturating_add(other.$field);)+
            }

            fn usage(&self) -> Usage {
                Usage { $($field: sat(self.$field)),+ }
            }

            fn is_zero(&self) -> bool {
                *self == Self::default()
            }
        }

        fn exceeds(actual: &Usage, reserved: &Usage) -> bool {
            false $(|| actual.$field > reserved.$field)+
        }

        /// Over an allocation only in the dimensions it holds: a child's
        /// usage in a dimension its parent does not limit is not held, and
        /// spending there is not an overrun.
        fn exceeds_held(actual: &Usage, held: &Usage) -> bool {
            false $(|| (held.$field > 0 && actual.$field > held.$field))+
        }
    };
}

accumulator!(
    uses,
    requests,
    tokens_in,
    tokens_out,
    cost_usd_micros,
    wall_seconds,
    cpu_seconds,
    egress_bytes
);

/// One hourly bucket of `GET /v2/usage` (T05 §4.8.4): source, provider,
/// model and origin within a UTC hour.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketKey {
    pub hour: u8,
    pub source: Source,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub origin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bucket {
    key: BucketKey,
    usage: Acc,
}

mod buckets {
    use std::collections::BTreeMap;

    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};

    use super::{Acc, Bucket, BucketKey};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<BucketKey, Acc>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        map.iter()
            .map(|(key, usage)| Bucket {
                key: key.clone(),
                usage: *usage,
            })
            .collect::<Vec<_>>()
            .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<BucketKey, Acc>, D::Error> {
        Ok(Vec::<Bucket>::deserialize(d)?
            .into_iter()
            .map(|b| (b.key, b.usage))
            .collect())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DayAcc {
    all: Acc,
    unattributed: Acc,
    by_origin: BTreeMap<String, Acc>,
    #[serde(with = "buckets")]
    hours: BTreeMap<BucketKey, Acc>,
    /// The requests of each bucket booked without a price
    /// ([`Reservation::unpriced`]); only buckets that have some, and absent
    /// when none has, so an earlier `aggregates.json` reads as all priced.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", with = "counts")]
    unpriced: BTreeMap<BucketKey, u128>,
}

mod counts {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::BucketKey;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Count {
        key: BucketKey,
        requests: u128,
    }

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<BucketKey, u128>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        map.iter()
            .map(|(key, requests)| Count {
                key: key.clone(),
                requests: *requests,
            })
            .collect::<Vec<_>>()
            .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<BucketKey, u128>, D::Error> {
        Ok(Vec::<Count>::deserialize(d)?
            .into_iter()
            .map(|c| (c.key, c.requests))
            .collect())
    }
}

/// One day's totals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DayTotals {
    pub all: Usage,
    /// Usage without a session (F05 `unattributed_daily`).
    pub unattributed: Usage,
    /// Key `provider/model`.
    pub by_model: BTreeMap<String, Usage>,
    pub by_origin: BTreeMap<String, Usage>,
    pub by_source: BTreeMap<Source, Usage>,
    pub hours: BTreeMap<BucketKey, Usage>,
    /// Of each hourly bucket, the requests booked without a price (only
    /// buckets that have some; T05 §4.11.4's `unpriced_requests`).
    pub unpriced: BTreeMap<BucketKey, u64>,
}

impl DayAcc {
    fn view(&self) -> DayTotals {
        let mut by_model: BTreeMap<String, Acc> = BTreeMap::new();
        let mut by_source: BTreeMap<Source, Acc> = BTreeMap::new();
        for (key, acc) in &self.hours {
            if let (Some(p), Some(m)) = (&key.provider, &key.model) {
                by_model.entry(format!("{p}/{m}")).or_default().merge(acc);
            }
            by_source.entry(key.source).or_default().merge(acc);
        }
        DayTotals {
            all: self.all.usage(),
            unattributed: self.unattributed.usage(),
            by_model: by_model
                .iter()
                .map(|(k, a)| (k.clone(), a.usage()))
                .collect(),
            by_origin: self
                .by_origin
                .iter()
                .map(|(k, a)| (k.clone(), a.usage()))
                .collect(),
            by_source: by_source.iter().map(|(k, a)| (*k, a.usage())).collect(),
            hours: self
                .hours
                .iter()
                .map(|(k, a)| (k.clone(), a.usage()))
                .collect(),
            unpriced: self
                .unpriced
                .iter()
                .map(|(k, n)| (k.clone(), sat(*n)))
                .collect(),
        }
    }
}

/// A budget window (T05 §4.8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerKey {
    Day(NaiveDate),
    Month { year: i32, month: u32 },
    UnattributedDay(NaiveDate),
    OriginDay(String, NaiveDate),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenEntry {
    reservation: Reservation,
    at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    v: u8,
    /// The last record folded and removed from the raw files.
    through_seq: u64,
    through_hash: String,
    days: BTreeMap<NaiveDate, DayAcc>,
    /// Reservations made in folded records and not settled in them.
    open: BTreeMap<String, OpenEntry>,
    /// Allocations made in folded records and not settled in them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    held: BTreeMap<String, Allocation>,
}

#[derive(Debug, Default)]
struct Totals {
    open: BTreeMap<String, OpenEntry>,
    /// Allocations held for children that have not closed yet.
    held: BTreeMap<String, Allocation>,
    /// Settlements being written: a second settlement is refused.
    settling: BTreeSet<String>,
    sessions: BTreeMap<SessionId, Acc>,
    grants: BTreeMap<CapabilityId, Acc>,
    days: BTreeMap<NaiveDate, DayAcc>,
}

fn adjust(slot: &mut Acc, usage: &Usage, add: bool) {
    if add {
        slot.add(usage);
    } else {
        slot.sub(usage);
    }
}

impl Totals {
    fn charge_parties(&mut self, what: &Reservation, usage: &Usage, add: bool) {
        if let Some(s) = what.session {
            adjust(self.sessions.entry(s).or_default(), usage, add);
        }
        if let Some(g) = what.grant {
            adjust(self.grants.entry(g).or_default(), usage, add);
        }
    }

    fn charge_holder(&mut self, a: &Allocation, usage: &Usage, add: bool) {
        let slot = match a.from {
            AllocatedFrom::Session(s) => self.sessions.entry(s).or_default(),
            AllocatedFrom::Grant { parent, .. } => self.grants.entry(parent).or_default(),
        };
        adjust(slot, usage, add);
    }

    fn is_known(&self, id: &str) -> bool {
        self.open.contains_key(id) || self.held.contains_key(id)
    }

    fn charge_time(&mut self, what: &Reservation, at: DateTime<Utc>, usage: &Usage, add: bool) {
        let day = self.days.entry(at.date_naive()).or_default();
        adjust(&mut day.all, usage, add);
        if what.session.is_none() {
            adjust(&mut day.unattributed, usage, add);
        }
        if let Some(o) = &what.origin {
            adjust(day.by_origin.entry(o.clone()).or_default(), usage, add);
        }
        let key = BucketKey {
            hour: u8::try_from(at.hour()).unwrap_or(0),
            source: what.source,
            provider: what.provider.as_ref().map(ToString::to_string),
            model: what.model.clone(),
            origin: what.origin.clone(),
        };
        if what.unpriced {
            let count = day.unpriced.entry(key.clone()).or_default();
            let requests = u128::from(usage.requests);
            *count = if add {
                count.saturating_add(requests)
            } else {
                count.saturating_sub(requests)
            };
            if *count == 0 {
                day.unpriced.remove(&key);
            }
        }
        let bucket = day.hours.entry(key.clone()).or_default();
        adjust(bucket, usage, add);
        if bucket.is_zero() {
            day.hours.remove(&key);
        }
    }

    fn charge(&mut self, what: &Reservation, at: DateTime<Utc>, usage: &Usage, add: bool) {
        self.charge_parties(what, usage, add);
        self.charge_time(what, at, usage, add);
    }

    fn apply(&mut self, rec: &LedgerRec, ts: DateTime<Utc>) -> Result<(), UsageError> {
        match rec {
            LedgerRec::Reserve { id, reservation } => {
                if self.is_known(id) {
                    return Err(UsageError::Corrupt(format!(
                        "reservation {id} appears twice"
                    )));
                }
                self.charge(reservation, ts, &reservation.usage, true);
                self.open.insert(
                    id.clone(),
                    OpenEntry {
                        reservation: reservation.clone(),
                        at: ts,
                    },
                );
            }
            LedgerRec::Settle { id, usage, .. } => {
                if let Some(open) = self.open.remove(id) {
                    // The provisional amount leaves the reservation's hour;
                    // the actual one counts at completion.
                    let what = &open.reservation;
                    self.charge(what, open.at, &what.usage, false);
                    self.charge(what, ts, usage, true);
                } else if let Some(held) = self.held.remove(id) {
                    // The parent keeps paying for what the child used.
                    self.charge_holder(&held, &held.usage, false);
                    self.charge_holder(&held, usage, true);
                } else {
                    return Err(UsageError::Corrupt(format!(
                        "settlement of unknown reservation {id}"
                    )));
                }
            }
            LedgerRec::Record { charge } => self.charge(charge, ts, &charge.usage, true),
            LedgerRec::Allocate { id, allocation } => {
                if self.is_known(id) {
                    return Err(UsageError::Corrupt(format!(
                        "allocation {id} appears twice"
                    )));
                }
                self.charge_holder(allocation, &allocation.usage, true);
                self.held.insert(id.clone(), allocation.clone());
            }
        }
        Ok(())
    }

    /// Undo a reservation or allocation whose write failed.
    fn withdraw(&mut self, id: &str) {
        if let Some(open) = self.open.remove(id) {
            let what = open.reservation;
            self.charge(&what, open.at, &what.usage, false);
        } else if let Some(held) = self.held.remove(id) {
            self.charge_holder(&held, &held.usage, false);
        }
    }

    fn key_total(&self, key: &LedgerKey) -> Usage {
        let day = |d: &NaiveDate| self.days.get(d);
        match key {
            LedgerKey::Day(d) => day(d).map(|t| t.all.usage()).unwrap_or_default(),
            LedgerKey::UnattributedDay(d) => {
                day(d).map(|t| t.unattributed.usage()).unwrap_or_default()
            }
            LedgerKey::OriginDay(o, d) => day(d)
                .and_then(|t| t.by_origin.get(o))
                .map(Acc::usage)
                .unwrap_or_default(),
            LedgerKey::Month { year, month } => {
                let mut acc = Acc::default();
                for (_, t) in self
                    .days
                    .iter()
                    .filter(|(d, _)| d.year() == *year && d.month() == *month)
                {
                    acc.merge(&t.all);
                }
                acc.usage()
            }
        }
    }
}

/// Read-only totals for a [`UsageStore::reserve_if`] check.
pub struct LedgerView<'a>(&'a Totals);

impl LedgerView<'_> {
    #[must_use]
    pub fn session(&self, session: SessionId) -> Usage {
        self.0
            .sessions
            .get(&session)
            .map(Acc::usage)
            .unwrap_or_default()
    }

    #[must_use]
    pub fn grant(&self, grant: CapabilityId) -> Usage {
        self.0
            .grants
            .get(&grant)
            .map(Acc::usage)
            .unwrap_or_default()
    }

    #[must_use]
    pub fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage> {
        keys.iter().map(|k| self.0.key_total(k)).collect()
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

fn read_snapshot(dir: &Path) -> Result<Option<Snapshot>, UsageError> {
    let path = dir.join(AGGREGATES);
    match fs::read(&path) {
        Ok(bytes) => {
            let snapshot: Snapshot = serde_json::from_slice(&bytes)
                .map_err(|e| UsageError::Corrupt(format!("{AGGREGATES}: {e}")))?;
            if snapshot.v != 1 {
                return Err(UsageError::Corrupt(format!("{AGGREGATES}: version")));
            }
            Ok(Some(snapshot))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(UsageError::Io { path, source }),
    }
}

/// The totals a snapshot stands for, with its open reservations.
fn seeded(snapshot: Option<&Snapshot>) -> Totals {
    let mut totals = Totals::default();
    if let Some(s) = snapshot {
        totals.days.clone_from(&s.days);
        totals.open.clone_from(&s.open);
        totals.held.clone_from(&s.held);
    }
    totals
}

/// The ledger as found at start, before the writer takes the current file.
#[derive(Debug)]
pub struct OpenedLedger {
    pub log: ChainedLog,
    pub day: NaiveDate,
    pub recovery: Recovery,
    /// Folded files an interrupted compaction had not deleted yet.
    pub compaction_leftovers: usize,
    totals: Totals,
    snapshot_through: (u64, String),
}

/// The replayed totals, to hand to [`UsageStore::new`] once the writer owns the log.
#[derive(Debug)]
pub struct LedgerState {
    totals: Totals,
    day: NaiveDate,
    snapshot_through: (u64, String),
    orphans: Vec<String>,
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
        let orphans = self.totals.open.keys().cloned().collect();
        (
            self.log,
            LedgerState {
                totals: self.totals,
                day: self.day,
                snapshot_through: self.snapshot_through,
                orphans,
            },
        )
    }
}

/// Load `aggregates.json`, delete files an interrupted compaction already
/// folded, verify every retained day file (chained across days), repair the
/// last file's torn tail, and replay all records into the running totals.
///
/// # Errors
/// I/O errors, a broken chain, or records that do not add up.
pub fn open_ledger(dir: &Path, now: DateTime<Utc>) -> Result<OpenedLedger, UsageError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(io(dir))?;
    let snapshot = read_snapshot(dir)?;
    let mut totals = seeded(snapshot.as_ref());
    // Reservations carried by the snapshot count for their session and
    // grant again, so their settlement replays exactly.
    let carried: Vec<Reservation> = totals
        .open
        .values()
        .map(|o| o.reservation.clone())
        .collect();
    for what in &carried {
        totals.charge_parties(what, &what.usage, true);
    }
    let lent: Vec<Allocation> = totals.held.values().cloned().collect();
    for a in &lent {
        totals.charge_holder(a, &a.usage, true);
    }
    let mut start = snapshot
        .as_ref()
        .map_or_else(ChainStart::genesis, |s| ChainStart {
            first_seq: s.through_seq + 1,
            prev: s.through_hash.clone(),
        });
    let snapshot_through = (start.first_seq - 1, start.prev.clone());
    let mut files = ledger_files(dir)?;
    let mut compaction_leftovers = 0;
    if snapshot.is_some() {
        while files.len() > 1 {
            let last = read_lines(&files[0].1)?.last().map(|(l, _)| l.seq);
            if last.is_none_or(|seq| seq > snapshot_through.0) {
                break;
            }
            let (_, path) = files.remove(0);
            fs::remove_file(&path).map_err(io(&path))?;
            sync_dir(dir)?;
            compaction_leftovers += 1;
        }
    }
    let today = now.date_naive();
    let Some((last_day, last_path)) = files.last().cloned() else {
        let log = ChainedLog::create(&day_file(dir, today), &start, valid_line)?;
        return Ok(OpenedLedger {
            log,
            day: today,
            recovery: Recovery::Clean,
            compaction_leftovers,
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
        compaction_leftovers,
        totals,
        snapshot_through,
    })
}

/// What [`verify_ledger`] found: the files a copy of the ledger takes and
/// how much of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerCheck {
    /// `aggregates.json`, when there is one.
    pub snapshot: Option<PathBuf>,
    /// Each retained day file, oldest first, with its verified length: the
    /// last may end in a torn record, which that length leaves out.
    pub files: Vec<(PathBuf, u64)>,
    /// Records in the files, up to those lengths.
    pub records: u64,
    /// The last record's seq and hash (the snapshot's, or genesis, when no
    /// file has one).
    pub head: (u64, String),
    /// The last file ends in a torn record.
    pub torn_tail: bool,
}

/// Verify the ledger at `dir` without changing anything (`state export`
/// and `state import`, T10-18): the snapshot, every retained day file
/// chained across days (only the last may end in a torn record), and every
/// record read and replayed with this release's types, as [`open_ledger`]
/// does. Files an interrupted compaction already folded into the snapshot
/// are left out, as [`open_ledger`] deletes them. No directory is an empty
/// ledger.
///
/// # Errors
/// I/O errors, a broken chain, a torn record before the last file's end,
/// or records that do not parse or add up.
pub fn verify_ledger(dir: &Path) -> Result<LedgerCheck, UsageError> {
    if !dir.exists() {
        return Ok(LedgerCheck {
            head: (0, ChainStart::genesis().prev),
            ..LedgerCheck::default()
        });
    }
    let snapshot = read_snapshot(dir)?;
    let mut totals = seeded(snapshot.as_ref());
    let carried: Vec<Reservation> = totals
        .open
        .values()
        .map(|o| o.reservation.clone())
        .collect();
    for what in &carried {
        totals.charge_parties(what, &what.usage, true);
    }
    let lent: Vec<Allocation> = totals.held.values().cloned().collect();
    for a in &lent {
        totals.charge_holder(a, &a.usage, true);
    }
    let mut start = snapshot
        .as_ref()
        .map_or_else(ChainStart::genesis, |s| ChainStart {
            first_seq: s.through_seq + 1,
            prev: s.through_hash.clone(),
        });
    let through = start.first_seq - 1;
    let mut files = ledger_files(dir)?;
    if snapshot.is_some() {
        while files.len() > 1 {
            let last = read_lines(&files[0].1)?.last().map(|(l, _)| l.seq);
            if last.is_none_or(|seq| seq > through) {
                break;
            }
            files.remove(0);
        }
    }
    let mut check = LedgerCheck {
        snapshot: snapshot.as_ref().map(|_| dir.join(AGGREGATES)),
        head: (start.first_seq - 1, start.prev.clone()),
        ..LedgerCheck::default()
    };
    let count = files.len();
    for (i, (_, path)) in files.into_iter().enumerate() {
        let (head, recovery) = chain::verify(&path, &start, valid_line)?;
        if recovery != Recovery::Clean {
            if i + 1 < count {
                return Err(UsageError::Corrupt(format!(
                    "{} ends in a torn record",
                    path.display()
                )));
            }
            check.torn_tail = true;
        }
        let bytes = fs::read(&path).map_err(io(&path))?;
        let verified = usize::try_from(head.offset)
            .ok()
            .and_then(|end| bytes.get(..end))
            .ok_or_else(|| UsageError::Corrupt(format!("{} shrank", path.display())))?;
        for l in verified.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let line: Line = serde_json::from_slice(l)
                .map_err(|e| UsageError::Corrupt(format!("{}: {e}", path.display())))?;
            totals.apply(&line.rec, line.ts)?;
            check.records += 1;
        }
        check.files.push((path, head.offset));
        check.head = (head.seq, head.hash.clone());
        start = ChainStart {
            first_seq: head.seq + 1,
            prev: head.hash,
        };
    }
    Ok(check)
}

struct Inner {
    totals: Totals,
    day: NaiveDate,
    snapshot_through: (u64, String),
    /// Reservations open at start; only these are settled by `recover`.
    orphans: Vec<String>,
}

/// Handle to the ledger, cheap to clone.
#[derive(Clone)]
pub struct UsageStore {
    writer: Writer,
    dir: PathBuf,
    inner: Arc<Mutex<Inner>>,
    /// Serializes the change to a new day's file.
    roll: Arc<tokio::sync::Mutex<()>>,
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

fn joined<T>(
    result: Result<Result<T, UsageError>, tokio::task::JoinError>,
) -> Result<T, UsageError> {
    result.map_err(|e| UsageError::Corrupt(format!("ledger task failed: {e}")))?
}

impl UsageStore {
    /// The store over a writer that owns the ledger log under [`LEDGER_LOG`].
    #[must_use]
    pub fn new(writer: Writer, dir: &Path, state: LedgerState) -> Self {
        let LedgerState {
            totals,
            day,
            snapshot_through,
            orphans,
        } = state;
        Self {
            writer,
            dir: dir.to_owned(),
            inner: Arc::new(Mutex::new(Inner {
                totals,
                day,
                snapshot_through,
                orphans,
            })),
            roll: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start a new day file (chained to the last one) when `now` is a later
    /// UTC day. Concurrent callers wait for one change.
    async fn roll_day(&self, now: DateTime<Utc>) -> Result<(), UsageError> {
        let today = now.date_naive();
        if self.lock().day >= today {
            return Ok(());
        }
        let _guard = self.roll.lock().await;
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

    /// Reserve an upper bound before the side effect, if `check` allows it.
    /// The check runs under the ledger lock against totals that already
    /// include every earlier reservation, and a passing reservation counts at
    /// once, so two concurrent callers cannot both pass a limit only one of
    /// them fits. The reservation is synced before the ticket is returned
    /// (if it cannot be written, the request must not go out) and withdrawn
    /// if the write fails. Returns `None` when the check refuses.
    ///
    /// # Errors
    /// Writer failures.
    pub async fn reserve_if(
        &self,
        what: Reservation,
        now: DateTime<Utc>,
        check: impl FnOnce(&LedgerView<'_>) -> bool,
    ) -> Result<Option<UsageTicket>, UsageError> {
        self.roll_day(now).await?;
        let id = uuid::Uuid::new_v4().to_string();
        let rec = LedgerRec::Reserve {
            id: id.clone(),
            reservation: what.clone(),
        };
        {
            let mut inner = self.lock();
            if !check(&LedgerView(&inner.totals)) {
                return Ok(None);
            }
            inner.totals.apply(&rec, now)?;
        }
        // On its own task, so a caller that goes away cannot leave the
        // memory and the file disagreeing.
        let store = self.clone();
        let task_id = id.clone();
        joined(
            tokio::spawn(async move {
                let written = store
                    .writer
                    .write(Txn {
                        appends: vec![line_for(rec, now)],
                        durability: Durability::Sync,
                    })
                    .await;
                if written.is_err() {
                    store.lock().totals.withdraw(&task_id);
                }
                written.map(|_| ()).map_err(UsageError::from)
            })
            .await,
        )?;
        Ok(Some(UsageTicket {
            store: self.clone(),
            id,
            reserved: what.usage,
            settled: false,
        }))
    }

    /// [`UsageStore::reserve_if`] without a check.
    ///
    /// # Errors
    /// Writer failures.
    pub async fn reserve(
        &self,
        what: Reservation,
        now: DateTime<Utc>,
    ) -> Result<UsageTicket, UsageError> {
        self.reserve_if(what, now, |_| true)
            .await?
            .ok_or_else(|| UsageError::Corrupt("an unconditional reservation was refused".into()))
    }

    /// Record usage metered after the fact (T05 §4.8.4 `record_model`). It
    /// counts in memory at once and stays counted even if the write fails,
    /// because the usage already happened. No reservation stands behind it,
    /// so a lost line would leave the ledger under the real usage, which it
    /// must never be: the write is `Sync` (#363 review; such records are
    /// rare).
    ///
    /// # Errors
    /// Writer failures (the gateway then refuses new requests, T05 §4.8.4).
    pub async fn record(&self, charge: Reservation, at: DateTime<Utc>) -> Result<(), UsageError> {
        self.roll_day(at).await?;
        let rec = LedgerRec::Record { charge };
        self.lock().totals.apply(&rec, at)?;
        let store = self.clone();
        joined(
            tokio::spawn(async move {
                store
                    .writer
                    .write(Txn {
                        appends: vec![line_for(rec, at)],
                        durability: Durability::Sync,
                    })
                    .await
                    .map(|_| ())
                    .map_err(UsageError::from)
            })
            .await,
        )
    }

    async fn settle_id(
        &self,
        id: &str,
        by: SettledBy,
        actual: &Usage,
        now: DateTime<Utc>,
        allocation: bool,
    ) -> Result<(), UsageError> {
        let reserved = {
            let mut inner = self.lock();
            let totals = &inner.totals;
            let reserved = if allocation {
                totals.held.get(id).map(|a| a.usage.clone())
            } else {
                totals.open.get(id).map(|o| o.reservation.usage.clone())
            }
            .ok_or_else(|| UsageError::NotOpen(id.to_owned()))?;
            if !inner.totals.settling.insert(id.to_owned()) {
                return Err(UsageError::NotOpen(id.to_owned()));
            }
            reserved
        };
        let rec = LedgerRec::Settle {
            id: id.to_owned(),
            by,
            usage: actual.clone(),
            exceeded_reservation: if allocation {
                exceeds_held(actual, &reserved)
            } else {
                exceeds(actual, &reserved)
            },
        };
        crash_point!(U2 if !allocation);
        // A settlement within its bound may be lost to a power cut: recovery
        // then charges the whole bound, never less than was used. One past
        // its bound may not, or recovery would charge the bound, below the
        // real usage (#363 review): it is written `Sync`.
        let exceeded = matches!(
            rec,
            LedgerRec::Settle {
                exceeded_reservation: true,
                ..
            }
        );
        let written = match self.roll_day(now).await {
            Ok(()) => self
                .writer
                .write(Txn {
                    appends: vec![line_for(rec.clone(), now)],
                    durability: if exceeded {
                        Durability::Sync
                    } else {
                        Durability::Batched
                    },
                })
                .await
                .map(|_| ())
                .map_err(UsageError::from),
            Err(e) => Err(e),
        };
        let mut inner = self.lock();
        inner.totals.settling.remove(id);
        written?;
        if let LedgerRec::Settle {
            exceeded_reservation: true,
            ..
        } = rec
        {
            tracing::warn!(
                reservation = id,
                "usage exceeded its reservation or allocation; the bound was not an upper bound"
            );
        }
        inner.totals.apply(&rec, now)
    }

    /// Settle the reservations a crash left open (those open at start, not
    /// live tickets), at their reserved amount.
    ///
    /// # Errors
    /// Writer failures; the rest stay open and count at their reserved amount.
    pub async fn recover(&self, now: DateTime<Utc>) -> Result<usize, UsageError> {
        let orphans = std::mem::take(&mut self.lock().orphans);
        let mut settled = 0;
        for id in orphans {
            let reserved = self
                .lock()
                .totals
                .open
                .get(&id)
                .map(|o| o.reservation.usage.clone());
            if let Some(reserved) = reserved {
                self.settle_id(&id, SettledBy::Recovery, &reserved, now, false)
                    .await?;
                settled += 1;
            }
        }
        self.writer.flush().await?;
        Ok(settled)
    }

    /// Hold the parts of a parent's budget a new child takes (Q14 (b)), if
    /// `check` allows it. As with [`UsageStore::reserve_if`], the check runs
    /// under the ledger lock against totals that include every earlier
    /// reservation and allocation, and passing parts count at once, so two
    /// children cannot both take a share only one of them fits. All parts are
    /// written in one synced transaction and all withdrawn if it fails.
    /// Create the child only after this returns: a crash in between leaves
    /// allocations for a child that never existed, which the start
    /// reconciliation releases. Returns the ids in the order of
    /// `parts`, or `None` when the check refuses.
    ///
    /// # Errors
    /// Writer failures, including more parts than one transaction may hold.
    pub async fn allocate_if(
        &self,
        parts: Vec<Allocation>,
        now: DateTime<Utc>,
        check: impl FnOnce(&LedgerView<'_>) -> bool,
    ) -> Result<Option<Vec<String>>, UsageError> {
        self.roll_day(now).await?;
        let ids: Vec<String> = parts
            .iter()
            .map(|_| uuid::Uuid::new_v4().to_string())
            .collect();
        let recs: Vec<LedgerRec> = ids
            .iter()
            .cloned()
            .zip(parts)
            .map(|(id, allocation)| LedgerRec::Allocate { id, allocation })
            .collect();
        {
            let mut inner = self.lock();
            if !check(&LedgerView(&inner.totals)) {
                return Ok(None);
            }
            for rec in &recs {
                inner.totals.apply(rec, now)?;
            }
        }
        if recs.is_empty() {
            return Ok(Some(ids));
        }
        let store = self.clone();
        let task_ids = ids.clone();
        joined(
            tokio::spawn(async move {
                let written = store
                    .writer
                    .write(Txn {
                        appends: recs.into_iter().map(|rec| line_for(rec, now)).collect(),
                        durability: Durability::Sync,
                    })
                    .await;
                if written.is_err() {
                    let mut inner = store.lock();
                    for id in &task_ids {
                        inner.totals.withdraw(id);
                    }
                }
                written.map(|_| ()).map_err(UsageError::from)
            })
            .await,
        )?;
        Ok(Some(ids))
    }

    /// Settle an allocation at the child's actual usage of it, when the
    /// child closes (`Released`) or is found no longer open at start
    /// (`Reconciled`, after [`UsageStore::recover`]): the unused part goes
    /// back to the parent session or grant and the used part stays charged
    /// there. Above the allocation it is recorded as is and flagged.
    ///
    /// # Errors
    /// `NotOpen` for an id that is not a held allocation or is being settled;
    /// writer failures, after which the allocation stays held.
    pub async fn release(
        &self,
        id: &str,
        actual: &Usage,
        by: SettledBy,
        now: DateTime<Utc>,
    ) -> Result<(), UsageError> {
        self.settle_id(id, by, actual, now, true).await
    }

    /// Whether a reservation for this session is still open: a model
    /// request or an execution in flight.
    #[must_use]
    pub fn has_open_reservation(&self, session: SessionId) -> bool {
        self.lock()
            .totals
            .open
            .values()
            .any(|o| o.reservation.session == Some(session))
    }

    /// The allocations still held, by id.
    #[must_use]
    pub fn allocations(&self) -> Vec<(String, Allocation)> {
        self.lock()
            .totals
            .held
            .iter()
            .map(|(id, a)| (id.clone(), a.clone()))
            .collect()
    }

    /// Resource usage of a session so far (reserved amounts count until
    /// settled), with what its open children hold and what closed ones used.
    #[must_use]
    pub fn session(&self, session: SessionId) -> Usage {
        LedgerView(&self.lock().totals).session(session)
    }

    #[must_use]
    pub fn grant(&self, grant: CapabilityId) -> Usage {
        LedgerView(&self.lock().totals).grant(grant)
    }

    /// The totals of each budget window (T05 §4.8.4); memory only.
    #[must_use]
    pub fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage> {
        LedgerView(&self.lock().totals).totals(keys)
    }

    #[must_use]
    pub fn day(&self, day: NaiveDate) -> DayTotals {
        self.lock()
            .totals
            .days
            .get(&day)
            .map(DayAcc::view)
            .unwrap_or_default()
    }

    /// Sum of `all` over the days in `from..=to`.
    #[must_use]
    pub fn between(&self, from: NaiveDate, to: NaiveDate) -> Usage {
        let inner = self.lock();
        let mut acc = Acc::default();
        for (_, d) in inner.totals.days.range(from..=to) {
            acc.merge(&d.all);
        }
        acc.usage()
    }

    /// Fold raw files of days before `now - raw_retain_days` (and before the
    /// current file) into `aggregates.json`, then delete them; drop day
    /// totals older than `aggregate_retain_days`. The snapshot is built from
    /// the previous snapshot and the folded records alone, with the
    /// reservations still open at that point, so a reservation settled in a
    /// later file replays exactly. The snapshot is replaced atomically before
    /// any file goes, and [`open_ledger`] deletes files an interrupted
    /// compaction left. With no file due (every run but one a day) it only
    /// lists the directory: the snapshot, which holds months of totals, is
    /// neither read nor written. Blocking I/O: run it off the request path.
    ///
    /// # Errors
    /// `raw_retain_days < 2` or `aggregate_retain_days < raw_retain_days`;
    /// I/O errors and inconsistent records.
    pub fn compact(
        &self,
        now: DateTime<Utc>,
        raw_retain_days: u32,
        aggregate_retain_days: u32,
    ) -> Result<Vec<PathBuf>, UsageError> {
        if raw_retain_days < 2 || aggregate_retain_days < raw_retain_days {
            return Err(UsageError::Config(format!(
                "raw_retain_days {raw_retain_days} must be at least 2 and no more than aggregate_retain_days {aggregate_retain_days}"
            )));
        }
        let today = now.date_naive();
        let raw_cutoff = today - chrono::Days::new(u64::from(raw_retain_days));
        let agg_cutoff = today - chrono::Days::new(u64::from(aggregate_retain_days));
        let current = self.lock().day;
        let removed: Vec<PathBuf> = ledger_files(&self.dir)?
            .into_iter()
            .take_while(|(day, _)| *day < raw_cutoff && *day < current)
            .map(|(_, path)| path)
            .collect();
        if removed.is_empty() {
            return Ok(removed);
        }
        let last = read_snapshot(&self.dir)?;
        let mut folded = seeded(last.as_ref());
        let mut through = last.map_or_else(
            || self.lock().snapshot_through.clone(),
            |s| (s.through_seq, s.through_hash),
        );
        for path in &removed {
            for (line, hash) in read_lines(path)? {
                // In the snapshot already: a run that replaced it could not
                // delete this file, and counting it again would double it.
                if line.seq <= through.0 {
                    continue;
                }
                folded.apply(&line.rec, line.ts)?;
                through = (line.seq, hash);
            }
        }
        folded.days.retain(|d, _| *d >= agg_cutoff);
        let snapshot = Snapshot {
            v: 1,
            through_seq: through.0,
            through_hash: through.1.clone(),
            days: folded.days,
            open: folded.open,
            held: folded.held,
        };
        let tmp = self.dir.join(".aggregates.json.tmp");
        let _ = fs::remove_file(&tmp);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp).map_err(io(&tmp))?;
        let bytes =
            serde_json::to_vec(&snapshot).map_err(|e| UsageError::Corrupt(e.to_string()))?;
        file.write_all(&bytes).map_err(io(&tmp))?;
        file.sync_all().map_err(io(&tmp))?;
        let path = self.dir.join(AGGREGATES);
        fs::rename(&tmp, &path).map_err(io(&path))?;
        // The snapshot is in place: whatever becomes of the files, the
        // chain is read on from its end.
        {
            let mut inner = self.lock();
            inner.snapshot_through = through;
            inner.totals.days.retain(|d, _| *d >= agg_cutoff);
        }
        sync_dir(&self.dir)?;
        for file in &removed {
            fs::remove_file(file).map_err(io(file))?;
            sync_dir(&self.dir)?;
        }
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

    /// Record the actual usage. The settlement runs on its own task, so it
    /// completes even if this future is dropped.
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
        let store = self.store.clone();
        let id = self.id.clone();
        joined(
            tokio::spawn(async move { store.settle_id(&id, by, &actual, now, false).await }).await,
        )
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
                    .settle_id(&id, SettledBy::Dropped, &reserved, Utc::now(), false)
                    .await;
            });
        }
        // Without a runtime the reservation stays open: it keeps counting at
        // its reserved amount and recovery settles it at the next start.
    }
}
