#![cfg(unix)]
//! T04-12: safe mode (F07 §3.3, §4.3, §5.1).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::GenerationId;
use andromeda_daemon::safe_mode::{
    AtStart, Earlier, Generations, Marker, NoRollback, OnDisk, Outcome, Rollback, RollbackResult,
    SafeMode, load, rollback_target,
};
use andromeda_daemon::supervisor::{BoxFut, CriticalFailure, ServiceAudit};
use chrono::{DateTime, Utc};
use serde_json::Value;

fn now() -> DateTime<Utc> {
    "2026-12-06T12:00:00Z".parse().unwrap()
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

#[derive(Default)]
struct Audit(Mutex<Vec<(String, Value)>>);

impl Audit {
    fn kinds(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn last(&self, kind: &str) -> Value {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(k, _)| k == kind)
            .map(|(_, d)| d.clone())
            .unwrap()
    }
}

impl ServiceAudit for Audit {
    fn record(&self, kind: &'static str, _: &str, data: Value) -> BoxFut<'_, Result<(), String>> {
        self.0.lock().unwrap().push((kind.into(), data));
        Box::pin(async { Ok(()) })
    }
}

/// A rollback that counts its calls, keeps what the marker said while it
/// ran and what it was given, and answers as told. With `t08`, it first
/// applies T08-11's own once-only check (#244's `fallback_at_start`:
/// `AlreadyFellBack` after a failed fallback or one made for `current`).
struct Fake {
    calls: AtomicUsize,
    path: PathBuf,
    answer: Result<Outcome, String>,
    t08: Option<GenerationId>,
    on_disk: Mutex<Vec<Option<(u64, RollbackResult)>>>,
    given: Mutex<Vec<Earlier>>,
}

impl Fake {
    fn new(path: &Path, answer: Result<Outcome, String>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            path: path.to_owned(),
            answer,
            t08: None,
            on_disk: Mutex::new(Vec::new()),
            given: Mutex::new(Vec::new()),
        })
    }

    /// As T08-11 with `current` as the store's current generation.
    fn t08(path: &Path, current: GenerationId, answer: Outcome) -> Arc<Self> {
        let mut fake = Self::new(path, Ok(answer));
        Arc::get_mut(&mut fake).unwrap().t08 = Some(current);
        fake
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Rollback for Fake {
    fn roll_back(&self, to: GenerationId, earlier: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let attempt = match load(&self.path) {
            OnDisk::Present(m) => m.auto_rollback.map(|a| (a.attempted_for, a.result)),
            _ => None,
        };
        self.on_disk.lock().unwrap().push(attempt);
        self.given.lock().unwrap().push(earlier);
        assert_eq!(to, g(15));
        let answer = match self.t08 {
            Some(current) if earlier.failed || earlier.attempted_for == Some(current) => {
                Ok(Outcome::NotMade("AlreadyFellBack".into()))
            }
            _ => self.answer.clone(),
        };
        Box::pin(async move { answer })
    }
}

/// Verified while the kernel runs: `lisa.health` was among the checks.
fn verified() -> Outcome {
    Outcome::Verified {
        generation: g(18),
        lisa_health: true,
    }
}

fn unhealthy() -> Outcome {
    Outcome::Failed {
        generation: g(18),
        failed_checks: vec!["lisa.health".into()],
    }
}

fn failure_of(service: &str) -> CriticalFailure {
    CriticalFailure {
        service: service.into(),
        restarts: 5,
        window_seconds: 300,
        last_exit: Some((Some(1), None)),
        reason: "exited with code 1".into(),
    }
}

fn failure() -> CriticalFailure {
    failure_of("lisa")
}

fn setup() -> (tempfile::TempDir, PathBuf, Arc<Audit>, SafeMode) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("safe-mode");
    let audit = Arc::new(Audit::default());
    let safe = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    (dir, path, audit, safe)
}

fn reload(path: &Path, audit: &Arc<Audit>) -> SafeMode {
    SafeMode::load(path.to_owned(), Arc::clone(audit) as Arc<dyn ServiceAudit>)
}

fn gens(current: u64, good: Option<u64>, rolled_back_to: Option<u64>) -> Generations {
    Generations {
        current: g(current),
        good: good.map(g),
        rolled_back_to: rolled_back_to.map(g),
    }
}

/// Generation 17 is current, 15 is the known-good one.
fn ungood() -> Generations {
    gens(17, Some(15), None)
}

/// 15 is current and good.
fn good_current() -> Generations {
    gens(15, Some(15), None)
}

fn on_disk(path: &Path) -> Marker {
    match load(path) {
        OnDisk::Present(m) => *m,
        other => panic!("no marker: {other:?}"),
    }
}

/// F07 §4.3 step 2: roll back only from a generation that is not the
/// good one, nor itself the rollback to it, to a good one that exists,
/// and once per generation.
#[test]
fn a_rollback_is_tried_once_per_generation_and_only_to_another_good_one() {
    assert_eq!(rollback_target(None, ungood()), Some(g(15)));
    assert_eq!(
        rollback_target(None, good_current()),
        None,
        "current is good"
    );
    assert_eq!(
        rollback_target(None, gens(17, None, None)),
        None,
        "no good one"
    );
    // #311 review minor 2 (#244's `AlreadyFellBack`): 18 is the rollback
    // to 15, so it is not rolled back from again.
    assert_eq!(
        rollback_target(None, gens(18, Some(15), Some(15))),
        None,
        "18 is the rollback to good"
    );
    assert_eq!(
        rollback_target(None, gens(18, Some(15), Some(12))),
        Some(g(15)),
        "a rollback to another generation is not"
    );
    let mut marker: Marker = serde_json::from_value(serde_json::json!({
        "v":1,"entered_at":now(),"service":"lisa","reason":"crash_loop","restarts":5,
        "window_seconds":300,"last_exit":{"code":1,"signal":null},"generation":17,"good":15,
        "auto_rollback":{"attempted_for":17,"to":15,"generation":18,"result":"failed",
                         "failed_checks":["lisa.health"]}}))
    .unwrap();
    assert_eq!(
        rollback_target(Some(&marker), ungood()),
        None,
        "tried for 17"
    );
    assert_eq!(
        rollback_target(Some(&marker), gens(19, Some(15), None)),
        Some(g(15)),
        "19 is another"
    );
    marker.auto_rollback = None;
    assert_eq!(rollback_target(Some(&marker), ungood()), Some(g(15)));
}

/// #311 review minor 2: LISA crash-looping on the generation a verified
/// rollback made (for a reason the generation has nothing to do with)
/// does not roll back again, so no new generation is made each time.
/// Adversarial: without the check the fake is called twice.
#[tokio::test]
async fn a_crash_loop_on_the_rollback_does_not_roll_back_again() {
    let (_dir, path, audit, safe) = setup();
    let fake = Fake::new(&path, Ok(verified()));
    assert!(
        safe.enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap()
    );
    assert!(!path.exists());
    // 18 is the rollback to 15; LISA fails there too.
    let on_rollback = gens(18, Some(15), Some(15));
    assert!(
        !safe
            .enter(&failure(), on_rollback, &*fake, now())
            .await
            .unwrap()
    );
    assert_eq!(fake.calls(), 1);
    assert_eq!(audit.last("safe_mode.entered")["rollback"], Value::Null);
    let again = reload(&path, &audit);
    assert_eq!(
        again.at_start(on_rollback, &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    assert_eq!(fake.calls(), 1);
}

/// Entering writes the marker (0600, F07 §5.1's shape) and audits it; a
/// rollback whose verification included `lisa.health` ends safe mode (the
/// marker is deleted, `safe_mode.cleared` says how). The attempt is on
/// disk before it runs.
#[tokio::test]
async fn a_verified_rollback_ends_safe_mode() {
    let (_dir, path, audit, safe) = setup();
    let fake = Fake::new(&path, Ok(verified()));
    assert!(
        safe.enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap()
    );
    assert_eq!(fake.calls(), 1);
    assert_eq!(
        *fake.on_disk.lock().unwrap(),
        [Some((17, RollbackResult::Started))]
    );
    assert!(!path.exists());
    assert!(!safe.active());
    assert_eq!(audit.kinds(), ["safe_mode.entered", "safe_mode.cleared"]);
    assert_eq!(audit.last("safe_mode.entered")["rollback"], 15);
    assert_eq!(audit.last("safe_mode.cleared")["how"], "rolled_back");
}

/// #311 review minor 1: the attempt written before the rollback runs is
/// not what T08-11 is given, or its own once-only check would answer
/// `AlreadyFellBack` to it and no rollback would ever be made. A crash
/// during the rollback still counts as the attempt: the next start does
/// not try again, and records it as `failed` (`interrupted`).
/// Adversarial: passing the marker as written makes the fake refuse.
#[tokio::test]
async fn the_recorded_attempt_does_not_stop_t08s_own_check() {
    let (_dir, path, audit, safe) = setup();
    let fake = Fake::t08(&path, g(17), verified());
    assert!(
        safe.enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap(),
        "rolled back"
    );
    assert_eq!(*fake.given.lock().unwrap(), [Earlier::default()]);
    assert_eq!(
        *fake.on_disk.lock().unwrap(),
        [Some((17, RollbackResult::Started))]
    );

    // A failed rollback for 17 is passed on as T08-11 needs it.
    let (_dir, path, audit2, safe) = setup();
    let failed = Fake::new(&path, Ok(unhealthy()));
    safe.enter(&failure(), ungood(), &*failed, now())
        .await
        .unwrap();
    let t08 = Fake::t08(&path, g(19), verified());
    let later = reload(&path, &audit2);
    assert_eq!(
        later
            .at_start(gens(19, Some(15), None), &*t08)
            .await
            .unwrap(),
        AtStart::Held(Some(vec!["lisa".into()])),
        "T08-11 refused: after a failed fallback, not again"
    );
    assert_eq!(
        *t08.given.lock().unwrap(),
        [Earlier {
            attempted_for: Some(g(17)),
            failed: true
        }]
    );

    // The kernel stopped during the rollback: the marker says `started`.
    let (_dir, path, _audit, safe) = setup();
    safe.mark(&failure(), ungood(), &NoRollback, now())
        .await
        .unwrap();
    let mut marker = on_disk(&path);
    marker.auto_rollback = Some(
        serde_json::from_value(serde_json::json!({
            "attempted_for":17,"to":15,"generation":null,"result":"started","failed_checks":[]
        }))
        .unwrap(),
    );
    andromeda_daemon::safe_mode::write(&path, &marker).unwrap();
    let fake = Fake::new(&path, Ok(verified()));
    let restarted = reload(&path, &audit);
    assert_eq!(
        restarted.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    assert_eq!(fake.calls(), 0, "the interrupted attempt counts");
    let attempt = on_disk(&path).auto_rollback.unwrap();
    assert_eq!(
        (attempt.result, attempt.failed_checks),
        (RollbackResult::Failed, vec!["interrupted".to_owned()])
    );
}

/// A rollback that does not verify keeps safe mode; the marker records
/// the attempt, its generation and the failed checks, and is never tried
/// again for the same generation, even after a restart.
#[tokio::test]
async fn a_failed_rollback_stays_in_safe_mode_and_is_not_tried_again() {
    let (_dir, path, audit, safe) = setup();
    let fake = Fake::new(&path, Ok(unhealthy()));
    assert!(
        !safe
            .enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap()
    );
    let marker = on_disk(&path);
    assert_eq!(fs_mode(&path), 0o600);
    assert_eq!(
        (
            marker.service.as_str(),
            marker.restarts,
            marker.window_seconds
        ),
        ("lisa", 5, 300)
    );
    assert_eq!((marker.generation, marker.good), (Some(17), Some(15)));
    let attempt = marker.auto_rollback.unwrap();
    assert_eq!(
        (
            attempt.attempted_for,
            attempt.to,
            attempt.generation,
            attempt.result
        ),
        (17, 15, Some(18), RollbackResult::Failed)
    );
    assert_eq!(attempt.failed_checks, ["lisa.health"]);
    assert_eq!(safe.health().service.as_deref(), Some("lisa"));
    // Crash-looping again on 17: no second rollback.
    assert!(
        !safe
            .enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap()
    );
    // Nor at the next start.
    let again = reload(&path, &audit);
    assert_eq!(
        again.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    assert_eq!(fake.calls(), 1);
}

/// When the rollback cannot be made at all, safe mode stays and the error
/// is in the marker; when this build cannot roll back (`NoRollback`),
/// nothing is attempted or recorded, so a later build still may.
#[tokio::test]
async fn an_unavailable_rollback_is_not_counted_as_tried() {
    let (_dir, path, audit, safe) = setup();
    assert!(
        !safe
            .enter(&failure(), ungood(), &NoRollback, now())
            .await
            .unwrap()
    );
    assert_eq!(on_disk(&path).auto_rollback, None);
    assert_eq!(
        audit.last("safe_mode.entered")["rollback"],
        Value::Null,
        "none will be tried"
    );
    let fake = Fake::new(&path, Ok(verified()));
    assert_eq!(
        reload(&path, &audit)
            .at_start(ungood(), &*fake)
            .await
            .unwrap(),
        AtStart::Recovered
    );
    assert_eq!(fake.calls(), 1);

    let (_dir, path, _audit, safe) = setup();
    let broken = Fake::new(&path, Err("the store is locked".into()));
    assert!(
        !safe
            .enter(&failure(), ungood(), &*broken, now())
            .await
            .unwrap()
    );
    let attempt = on_disk(&path).auto_rollback.unwrap();
    assert_eq!(attempt.attempted_for, 17);
    assert_eq!(attempt.failed_checks, ["rollback: the store is locked"]);
}

/// #311 review minor 1: a rollback made at the start does not end safe
/// mode at step 8: `lisa.health` cannot have passed before step 13 has
/// started LISA. The marker stays (`rolled_back`, nothing held) until
/// step 13 reports LISA ready (`lisa_ready`), even when the rollback says
/// `lisa.health` passed. A restart before that lets LISA start again
/// without a second rollback; LISA failing first makes the attempt
/// `failed`, and then it is held. Adversarial: deleting the marker at the
/// start fails here.
#[tokio::test]
async fn a_rollback_at_the_start_ends_safe_mode_once_lisa_is_ready() {
    let (_dir, path, audit, safe) = setup();
    safe.mark(&failure(), ungood(), &NoRollback, now())
        .await
        .unwrap();
    let fake = Fake::new(&path, Ok(verified()));
    let start = reload(&path, &audit);
    assert_eq!(
        start.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Recovered
    );
    let attempt = on_disk(&path).auto_rollback.unwrap();
    assert_eq!(
        (attempt.result, attempt.generation),
        (RollbackResult::RolledBack, Some(18))
    );
    assert!(start.health().active, "until lisa.health passes");
    assert!(!audit.kinds().contains(&"safe_mode.cleared".to_owned()));

    // Restarted before LISA was ready: the new generation is current.
    let after = gens(18, Some(15), Some(15));
    let restarted = reload(&path, &audit);
    assert_eq!(
        restarted.at_start(after, &*fake).await.unwrap(),
        AtStart::Recovered
    );
    assert_eq!(fake.calls(), 1);
    assert!(restarted.lisa_ready().await.unwrap());
    assert!(!path.exists());
    assert!(!restarted.health().active);
    assert_eq!(audit.last("safe_mode.cleared")["how"], "rolled_back");
    assert!(!restarted.lisa_ready().await.unwrap(), "nothing waits");

    // LISA fails on 18 before it was ever ready.
    let (_dir, path, audit, safe) = setup();
    safe.mark(&failure(), ungood(), &NoRollback, now())
        .await
        .unwrap();
    let fake = Fake::new(&path, Ok(verified()));
    let start = reload(&path, &audit);
    start.at_start(ungood(), &*fake).await.unwrap();
    start
        .mark(&failure(), after, &NoRollback, now())
        .await
        .unwrap();
    let attempt = on_disk(&path).auto_rollback.unwrap();
    assert_eq!(
        (attempt.result, attempt.failed_checks),
        (RollbackResult::Failed, vec!["lisa.crash_loop".to_owned()])
    );
    assert!(!start.lisa_ready().await.unwrap());
    assert_eq!(
        reload(&path, &audit).at_start(after, &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
}

/// #311 review minor 1: T08-11 may answer that going back needs a person.
/// Nothing changes, the services stay held, and the marker keeps the
/// pending item (`to`, `why`) for the console and `doctor`; the next start
/// does not ask again.
#[tokio::test]
async fn a_rollback_that_needs_a_person_stays_and_says_why() {
    let (_dir, path, audit, safe) = setup();
    let why = "generation 16 was proposed by the operator, and only a person undoes that";
    let fake = Fake::new(
        &path,
        Ok(Outcome::NeedsPerson {
            good: g(15),
            why: why.into(),
        }),
    );
    assert!(
        !safe
            .enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap()
    );
    let pending = safe.marker().unwrap().auto_rollback.unwrap();
    assert_eq!(
        (pending.result, pending.to, pending.why.as_deref()),
        (RollbackResult::NeedsPerson, 15, Some(why))
    );
    assert_eq!(on_disk(&path).auto_rollback.unwrap(), pending);
    assert!(safe.health().active);
    // Once `to` is current (`rescue rollback` without `clear-safe-mode`),
    // health no longer asks for that rollback; safe mode stays (#336
    // re-review).
    let pending_now = safe.health().as_of(g(16));
    assert_eq!(pending_now.needs_person.map(|p| p.to), Some(15));
    let done = safe.health().as_of(g(15));
    assert!(done.active);
    assert_eq!(done.needs_person, None);
    assert_eq!(
        reload(&path, &audit)
            .at_start(ungood(), &*fake)
            .await
            .unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    assert_eq!(fake.calls(), 1);
}

/// #311 review minor 3: a second critical service that fails joins the
/// marker instead of replacing it. The start holds both; restarting one
/// releases only it (safe mode stays for the other, and health names it);
/// restarting the last deletes the marker. Adversarial: a marker that
/// keeps only the last service starts `lisa` again here.
#[tokio::test]
async fn the_marker_holds_every_failed_service() {
    let (_dir, path, audit, safe) = setup();
    safe.mark(&failure(), good_current(), &NoRollback, now())
        .await
        .unwrap();
    let later = "2026-12-06T12:05:00Z".parse().unwrap();
    safe.mark(&failure_of("indexer"), good_current(), &NoRollback, later)
        .await
        .unwrap();
    safe.mark(&failure(), good_current(), &NoRollback, later)
        .await
        .unwrap();
    let marker = on_disk(&path);
    assert_eq!(marker.held(), ["lisa", "indexer"]);
    assert_eq!(
        (marker.service.as_str(), marker.entered_at),
        ("lisa", now())
    );
    assert_eq!(audit.kinds(), ["safe_mode.entered"; 3]);
    assert_eq!(
        reload(&path, &audit)
            .at_start(good_current(), &NoRollback)
            .await
            .unwrap(),
        AtStart::Held(Some(vec!["lisa".into(), "indexer".into()]))
    );

    assert!(safe.clear("lisa", true).await.unwrap());
    assert!(path.exists(), "indexer is still held");
    assert_eq!(safe.health().service.as_deref(), Some("indexer"));
    assert_eq!(safe.health().since, Some(now()));
    assert!(!audit.kinds().contains(&"safe_mode.cleared".to_owned()));
    assert_eq!(
        reload(&path, &audit)
            .at_start(good_current(), &NoRollback)
            .await
            .unwrap(),
        AtStart::Held(Some(vec!["indexer".into()]))
    );
    assert!(!safe.clear("lisa", true).await.unwrap(), "released already");
    assert!(safe.clear("indexer", true).await.unwrap());
    assert!(!path.exists());
    assert!(!safe.active());
    assert_eq!(audit.last("safe_mode.cleared")["service"], "indexer");
}

/// At the start: no marker, nothing held; a marker holds its service; a
/// marker that cannot be read holds every critical service (fail closed).
/// The current generation being the good one means no rollback.
#[tokio::test]
async fn the_start_holds_the_marked_service() {
    let (_dir, path, audit, safe) = setup();
    assert_eq!(
        safe.at_start(ungood(), &NoRollback).await.unwrap(),
        AtStart::Normal
    );
    assert!(!safe.health().active);
    let fake = Fake::new(&path, Ok(verified()));
    safe.enter(&failure(), good_current(), &*fake, now())
        .await
        .unwrap();
    assert_eq!(fake.calls(), 0, "current is good");
    let reloaded = reload(&path, &audit);
    assert_eq!(
        reloaded.at_start(good_current(), &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    let view = reloaded.health();
    assert!(view.active);
    assert_eq!(view.since, Some(now()));

    std::fs::write(&path, b"{ not json").unwrap();
    let unreadable = reload(&path, &audit);
    assert_eq!(
        unreadable.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Held(None)
    );
    assert!(unreadable.health().active);
    assert_eq!(fake.calls(), 0, "no rollback on unread facts");
    // A failure meanwhile leaves it as it is: it holds everything already.
    unreadable
        .mark(&failure(), ungood(), &NoRollback, now())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");
}

/// An operator's restart of the marked service clears safe mode; another
/// service's does not. A marker that cannot be read is cleared only by a
/// critical service's restart (#311 review minor 6). Adversarial: letting
/// any restart clear it fails here.
#[tokio::test]
async fn restarting_the_marked_service_clears_it() {
    let (_dir, path, audit, safe) = setup();
    safe.enter(&failure(), good_current(), &NoRollback, now())
        .await
        .unwrap();
    assert!(!safe.clear("other", true).await.unwrap());
    assert!(path.exists());
    assert!(safe.clear("lisa", true).await.unwrap());
    assert!(!path.exists());
    assert!(!safe.health().active);
    assert_eq!(audit.last("safe_mode.cleared")["how"], "restarted");
    assert!(!safe.clear("lisa", true).await.unwrap(), "nothing left");

    std::fs::write(&path, b"garbage").unwrap();
    let unreadable = reload(&path, &audit);
    assert!(!unreadable.clear("plain", false).await.unwrap());
    assert!(path.exists(), "a non-critical restart leaves it");
    assert!(unreadable.health().active);
    assert!(unreadable.clear("anything_critical", true).await.unwrap());
    assert!(!path.exists());
}

/// An audit log that takes no record while `down`.
#[derive(Default)]
struct Failing {
    down: std::sync::atomic::AtomicBool,
    taken: Audit,
}

impl ServiceAudit for Failing {
    fn record(&self, kind: &'static str, s: &str, data: Value) -> BoxFut<'_, Result<(), String>> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err("the audit log is full".into()) });
        }
        self.taken.record(kind, s, data)
    }
}

/// A release that fails has not happened, in memory and in the file: the
/// next start still holds the service, and asking again does not say that
/// there was nothing to release. A marker that cannot be written keeps the
/// service (with another one held too, so it is written and not deleted);
/// one deleted without its record comes back, unreadable if it was.
#[tokio::test]
async fn a_release_that_fails_keeps_the_service_held() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("safe-mode");
    let audit = Arc::new(Failing::default());
    let load_it = || SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    let safe = load_it();
    for service in ["lisa", "indexer"] {
        safe.mark(&failure_of(service), good_current(), &NoRollback, now())
            .await
            .unwrap();
    }
    let both = on_disk(&path);
    let mode = |mode| {
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o500);
    let refused = safe.clear("lisa", true).await;
    mode(0o700);
    if refused.is_ok() {
        return; // running as root: nothing is unwritable
    }
    assert_eq!(safe.marker().as_ref(), Some(&both));
    assert_eq!(on_disk(&path), both);
    assert!(safe.clear("lisa", true).await.unwrap(), "still held");
    let indexer = on_disk(&path);
    assert_eq!(indexer.held(), ["indexer"]);

    audit.down.store(true, Ordering::SeqCst);
    safe.clear("indexer", true).await.unwrap_err();
    assert_eq!(safe.marker().as_ref(), Some(&indexer));
    assert_eq!(on_disk(&path), indexer);
    std::fs::write(&path, b"garbage").unwrap();
    let unreadable = load_it();
    unreadable.clear("indexer", true).await.unwrap_err();
    assert!(unreadable.active());
    assert!(matches!(load(&path), OnDisk::Unreadable(_)));

    audit.down.store(false, Ordering::SeqCst);
    assert!(unreadable.clear("indexer", true).await.unwrap());
    assert!(!unreadable.active() && !path.exists());
    let cleared = |kinds: Vec<String>| kinds.iter().filter(|k| *k == "safe_mode.cleared").count();
    assert_eq!(cleared(audit.taken.kinds()), 1);
}

/// #311 review minor 4: a marker that cannot be written still puts the
/// kernel in safe mode in memory, so `/v2/health` shows it. Adversarial:
/// setting the state only after a successful write fails here.
#[tokio::test]
async fn a_marker_that_cannot_be_written_still_shows_safe_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing/safe-mode");
    let audit = Arc::new(Audit::default());
    let safe = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    let err = safe
        .mark(&failure(), ungood(), &NoRollback, now())
        .await
        .unwrap_err();
    assert!(err.contains("cannot write"), "{err}");
    let view = safe.health();
    assert!(view.active);
    assert_eq!(view.service.as_deref(), Some("lisa"));
    assert_eq!(audit.kinds(), ["safe_mode.entered"]);
}

/// A rollback that blocks until `go` is notified.
struct Slow {
    started: tokio::sync::Notify,
    go: tokio::sync::Notify,
    answer: Outcome,
}

impl Rollback for Slow {
    fn roll_back(&self, _: GenerationId, _: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        Box::pin(async move {
            self.started.notify_one();
            self.go.notified().await;
            Ok(self.answer.clone())
        })
    }
}

/// #311 review minor 5: entering (with its rollback) and clearing are
/// serialized. A `services restart lisa` during a long rollback waits for
/// it, so the rollback's last write cannot bring the marker back while
/// LISA runs. Adversarial: a `clear` that does not wait finishes inside
/// the rollback here.
#[tokio::test]
async fn a_restart_during_a_rollback_waits_for_it() {
    let (_dir, path, _audit, safe) = setup();
    let slow = Arc::new(Slow {
        started: tokio::sync::Notify::new(),
        go: tokio::sync::Notify::new(),
        answer: unhealthy(),
    });
    let entering = {
        let (safe, slow) = (safe.clone(), Arc::clone(&slow));
        tokio::spawn(async move { safe.enter(&failure(), ungood(), &*slow, now()).await })
    };
    slow.started.notified().await;
    let clearing = {
        let safe = safe.clone();
        tokio::spawn(async move { safe.clear("lisa", true).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !clearing.is_finished(),
        "the restart waits for the rollback"
    );
    assert!(path.exists());
    slow.go.notify_one();
    assert!(!entering.await.unwrap().unwrap());
    assert!(clearing.await.unwrap().unwrap());
    assert!(!path.exists(), "the rollback's write did not bring it back");
    assert!(!safe.active());
}

/// #311 review NOTEs: the marker's format is locked by a golden (F07
/// §5.1, with the list of held services and the pending item); the first
/// shape F07 §5.1 shows still reads, holding its one service; an unknown
/// field makes the marker unreadable, which holds every critical service.
/// Adversarial: without `deny_unknown_fields` the last part fails.
#[tokio::test]
async fn the_marker_format_is_golden() {
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/safe_mode.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let marker: Marker = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(serde_json::to_value(&marker).unwrap(), golden);
    assert_eq!(marker.held(), ["lisa", "indexer"]);

    let (_dir, path, audit, safe) = setup();
    safe.mark(&failure(), ungood(), &NoRollback, now())
        .await
        .unwrap();
    safe.mark(&failure_of("indexer"), ungood(), &NoRollback, now())
        .await
        .unwrap();
    let mut written: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    written["auto_rollback"] = golden["auto_rollback"].clone();
    assert_eq!(written, golden, "what the kernel writes");

    let first_shape = r#"{"v":1,"entered_at":"2026-12-03T15:40:11Z","service":"lisa","reason":"crash_loop",
 "restarts":5,"window_seconds":300,"last_exit":{"code":1,"signal":null},
 "generation":17,"good":15,
 "auto_rollback":{"attempted_for":17,"to":15,"generation":18,"result":"failed","failed_checks":["lisa.health"]}}"#;
    std::fs::write(&path, first_shape).unwrap();
    assert_eq!(on_disk(&path).held(), ["lisa"]);

    let mut extra = golden.clone();
    extra["unknown"] = Value::Bool(true);
    std::fs::write(&path, extra.to_string()).unwrap();
    assert!(matches!(load(&path), OnDisk::Unreadable(_)));
    assert_eq!(
        reload(&path, &audit)
            .at_start(ungood(), &NoRollback)
            .await
            .unwrap(),
        AtStart::Held(None)
    );
}

fn fs_mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}
