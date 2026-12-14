//! The invariants that hold after any crash and recovery (T03 §6, I1–I7),
//! checked on a restarted kernel: the files on disk (read only, whole
//! records only) and what the recovered service and ledger report.
//!
//! `Expect` is what the workload saw before the crash: the `Sync`
//! decisions it was answered, the requests whose actual usage it knew, and
//! the `VERSION` values the crash may leave. A test child process writes it
//! to a file before arming its crash point, so the parent can check
//! against it.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::{AuditRecord, CallId, Decision, Effect, RiskLevel, SessionId, Usage};
use andromeda_runtime::audit::{ANCHORS, list_segments};
use andromeda_runtime::sessions::{CallRec, SessionLine, SessionRec};
use andromeda_runtime::volume::read_version;
use andromeda_runtime::{AllocatedFrom, verify_all};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use super::kernel::Kernel;

/// A `Sync` decision the workload was answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answered {
    pub session: SessionId,
    pub call: CallId,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Expect {
    /// The workload's sessions, a root first.
    pub sessions: Vec<SessionId>,
    /// I1, I4.
    pub answered: Vec<Answered>,
    /// I5: actual usage of requests that completed, by session.
    pub completed: Vec<(SessionId, Usage)>,
    /// I7: the values `VERSION` may hold.
    pub versions: Vec<u32>,
}

impl Expect {
    #[must_use]
    pub fn new(versions: &[u32]) -> Self {
        Self {
            versions: versions.to_vec(),
            ..Self::default()
        }
    }

    /// Keep `decision` if it was written synced before it was answered: a
    /// refusal or question, or an external side effect (T03 §4.11).
    pub fn answered(&mut self, session: SessionId, decision: &Decision) {
        if decision.effect != Effect::Allow
            || decision.risk >= Some(RiskLevel::L3ExternalSideEffect)
        {
            self.answered.push(Answered {
                session,
                call: decision.call,
                audit_seq: decision.audit_seq,
            });
        }
    }

    pub fn completed(&mut self, session: SessionId, usage: Usage) {
        self.completed.push((session, usage));
    }

    pub fn save(&self, path: &Path) {
        fs::write(path, serde_json::to_vec(self).unwrap()).unwrap();
    }

    #[must_use]
    pub fn load(path: &Path) -> Self {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }
}

/// Whole lines of a file (a torn last line is not a record yet).
fn lines(path: &Path) -> Vec<Vec<u8>> {
    let bytes = fs::read(path).unwrap_or_default();
    let mut lines: Vec<Vec<u8>> = bytes.split(|b| *b == b'\n').map(<[u8]>::to_vec).collect();
    lines.pop(); // after the last LF: empty, or a torn line
    lines
}

/// Every audit record on disk, by sequence number.
fn audit_records(dir: &Path) -> BTreeMap<u64, AuditRecord> {
    let mut records = BTreeMap::new();
    for (_, segment) in list_segments(dir).unwrap() {
        for line in lines(&segment) {
            let record: AuditRecord = serde_json::from_slice(&line)
                .unwrap_or_else(|e| panic!("{}: {e}", segment.display()));
            records.insert(record.seq, record);
        }
    }
    records
}

/// The newest `pruned_through_seq` of `anchors.jsonl`: retention removed
/// the audit records up to it.
fn pruned_through(dir: &Path) -> u64 {
    lines(&dir.join(ANCHORS))
        .iter()
        .filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok())
        .filter_map(|a| {
            a.get("pruned_through_seq")
                .and_then(serde_json::Value::as_u64)
        })
        .max()
        .unwrap_or(0)
}

/// Every session log on disk (open and closed), by session.
fn session_logs(k: &Kernel) -> BTreeMap<SessionId, (PathBuf, Vec<SessionLine>)> {
    let mut logs = BTreeMap::new();
    for dir in [k.paths.open_sessions(), k.paths.closed_sessions()] {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path().join("events.jsonl");
            let Some(id) = path
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .and_then(|n| n.parse::<SessionId>().ok())
            else {
                continue;
            };
            if !path.exists() {
                continue;
            }
            let records = lines(&path)
                .iter()
                .map(|l| {
                    serde_json::from_slice(l).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
                })
                .collect();
            assert!(
                logs.insert(id, (path, records)).is_none(),
                "{id} is both open and closed"
            );
        }
    }
    logs
}

/// The audit event written with a session record.
fn kind_of(rec: &SessionRec) -> &'static str {
    match rec {
        SessionRec::Opened(_) => "session.created",
        SessionRec::Call(_) => "call.authorized",
        SessionRec::Outcome(_) => "call.outcome",
        SessionRec::Tainted(_) => "session.tainted",
        SessionRec::Resigned(_) => "session.resigned",
        SessionRec::Closed(_) => "session.closed",
        SessionRec::Executed(_) => "",
    }
}

fn call_of(rec: &SessionRec) -> Option<CallId> {
    match rec {
        SessionRec::Call(c) => Some(c.decision.call),
        SessionRec::Outcome(o) => Some(o.call),
        _ => None,
    }
}

/// `have` is at least `want` in every dimension.
pub fn covers(have: &Usage, want: &Usage) -> bool {
    let (have, want) = (
        serde_json::to_value(have).unwrap(),
        serde_json::to_value(want).unwrap(),
    );
    want.as_object()
        .unwrap()
        .iter()
        .all(|(field, w)| have.get(field).and_then(serde_json::Value::as_u64) >= w.as_u64())
}

pub fn sum<'a>(usages: impl IntoIterator<Item = &'a Usage>) -> Usage {
    usages
        .into_iter()
        .fold(Usage::default(), |acc, u| acc.saturating_add(u))
}

/// I6: nothing under `kernel/` is wider than 0600 (files) or 0700
/// (directories).
fn too_wide(dir: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o7777;
        let allowed = if meta.is_dir() { 0o700 } else { 0o600 };
        if mode & !allowed != 0 {
            found.push(format!("I6: {} has mode {mode:o}", path.display()));
        }
        if meta.is_dir() {
            too_wide(&path, found);
        }
    }
}

/// What is on disk, read once for the checks.
struct Disk {
    audit: BTreeMap<u64, AuditRecord>,
    /// Retention removed the audit records up to this one.
    pruned: u64,
    logs: BTreeMap<SessionId, (PathBuf, Vec<SessionLine>)>,
}

impl Disk {
    fn read(k: &Kernel) -> Self {
        let dir = k.paths.audit_dir();
        Self {
            audit: audit_records(&dir),
            pruned: pruned_through(&dir),
            logs: session_logs(k),
        }
    }

    /// The `call` record of `call` in `session`'s log.
    fn call(&self, session: SessionId, call: CallId) -> Option<CallRec> {
        self.logs.get(&session).and_then(|(_, records)| {
            records.iter().find_map(|l| match &l.rec {
                SessionRec::Call(c) if c.decision.call == call => Some((**c).clone()),
                _ => None,
            })
        })
    }
}

/// I1: every answered `Sync` decision is in both logs (in the audit unless
/// retention removed it).
fn answered_in_both(disk: &Disk, expect: &Expect, found: &mut Vec<String>) {
    for a in &expect.answered {
        let in_audit = a.audit_seq <= disk.pruned
            || disk.audit.get(&a.audit_seq).is_some_and(|r| {
                r.kind == "call.authorized"
                    && r.session == Some(a.session)
                    && r.call == Some(a.call)
            });
        if !in_audit {
            found.push(format!("I1: {a:?} is not in the audit"));
        }
        if disk
            .call(a.session, a.call)
            .is_none_or(|c| c.decision.audit_seq != a.audit_seq)
        {
            found.push(format!("I1: {a:?} is not in its session log"));
        }
    }
}

/// I3: every session record's audit record exists and is about it (unless
/// retention removed it): same kind of event, same session, same call.
/// `executed` is the one record with no audit record of its own (its
/// `audit_seq` is 0); any other record at 0 names none, and is caught.
fn records_audited(disk: &Disk, found: &mut Vec<String>) {
    for (id, (path, records)) in &disk.logs {
        for line in records {
            if matches!(line.rec, SessionRec::Executed(_)) {
                continue;
            }
            let seq = line.rec.audit_seq();
            if seq == 0 {
                found.push(format!(
                    "I3: {} record {} has audit_seq 0, naming no audit record",
                    path.display(),
                    line.seq
                ));
                continue;
            }
            if seq <= disk.pruned {
                continue;
            }
            let matches = disk.audit.get(&seq).is_some_and(|r| {
                r.kind == kind_of(&line.rec)
                    && r.session == Some(*id)
                    && call_of(&line.rec).is_none_or(|c| r.call == Some(c))
            });
            if !matches {
                found.push(format!(
                    "I3: {} record {} names audit record {seq}, which is not its own",
                    path.display(),
                    line.seq
                ));
            }
        }
    }
}

/// I4: a session's usage covers the session charges of its answered `Sync`
/// decisions, and it counts each of them.
async fn answered_charged(k: &Kernel, disk: &Disk, expect: &Expect, found: &mut Vec<String>) {
    let mut by_session: BTreeMap<SessionId, Vec<&Answered>> = BTreeMap::new();
    for a in &expect.answered {
        by_session.entry(a.session).or_default().push(a);
    }
    for (id, answered) in by_session {
        let charges = sum(&answered
            .iter()
            .filter_map(|a| disk.call(id, a.call))
            .flat_map(|c| c.charges.into_iter().filter(|c| c.grant.is_none()))
            .map(|c| c.usage)
            .collect::<Vec<_>>());
        let view = k.view(id).await;
        if !covers(&view.usage, &charges) {
            found.push(format!(
                "I4: {id} has usage {:?}, less than its answered charges {charges:?}",
                view.usage
            ));
        }
        if view.calls_total < answered.len() as u64 {
            found.push(format!(
                "I4: {id} counts {} calls, fewer than the {} answered",
                view.calls_total,
                answered.len()
            ));
        }
    }
}

/// I5: the ledger covers the actual usage of completed requests, in its
/// day totals and for each session (beyond what the session holds for its
/// children, which is not usage).
fn usage_counted(k: &Kernel, expect: &Expect, found: &mut Vec<String>) {
    let mut completed: BTreeMap<SessionId, Vec<&Usage>> = BTreeMap::new();
    for (id, usage) in &expect.completed {
        completed.entry(*id).or_default().push(usage);
    }
    let allocations = k.usage.allocations();
    for (id, usages) in &completed {
        let held = sum(allocations
            .iter()
            .filter(|(_, a)| a.from == AllocatedFrom::Session(*id))
            .map(|(_, a)| &a.usage));
        let want = sum(usages.iter().copied()).saturating_add(&held);
        let have = k.usage.session(*id);
        if !covers(&have, &want) {
            found.push(format!(
                "I5: the ledger has {have:?} for {id}, less than {want:?} used and held"
            ));
        }
    }
    let all = sum(expect.completed.iter().map(|(_, u)| u));
    let days = k.usage.between(NaiveDate::MIN, NaiveDate::MAX);
    if !covers(&days, &all) {
        found.push(format!(
            "I5: the ledger's days hold {days:?}, less than {all:?} used"
        ));
    }
}

/// I1–I7 on a restarted kernel; every violation, described.
pub async fn violations(k: &Kernel, expect: &Expect) -> Vec<String> {
    k.writer.flush().await.unwrap();
    let mut found = Vec::new();
    let disk = Disk::read(k);
    answered_in_both(&disk, expect, &mut found);
    // I2: the audit chain verifies from its anchor to its tail.
    if let Err(e) = verify_all(&k.paths.audit_dir()) {
        found.push(format!("I2: {e}"));
    }
    records_audited(&disk, &mut found);
    answered_charged(k, &disk, expect, &mut found).await;
    usage_counted(k, expect, &mut found);
    // I6: modes under kernel/.
    too_wide(&k.paths.kernel_dir(), &mut found);
    // I7: `VERSION` is one the crash may leave (and the kernel started on
    // it, or there would be no `k`).
    match read_version(&k.paths) {
        Ok(Some(v)) if expect.versions.contains(&v) => {}
        other => found.push(format!(
            "I7: VERSION is {other:?}, not one of {:?}",
            expect.versions
        )),
    }
    found
}

/// Panic with every violation of I1–I7.
pub async fn check(k: &Kernel, expect: &Expect) {
    let found = violations(k, expect).await;
    assert!(found.is_empty(), "{}", found.join("\n"));
}
