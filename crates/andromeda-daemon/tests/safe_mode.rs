#![cfg(unix)]
//! T04-12: safe mode (F07 §3.3, §4.3, §5.1).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use andromeda_core::GenerationId;
use andromeda_daemon::safe_mode::{
    AtStart, Generations, Marker, NoRollback, OnDisk, Rollback, RollbackResult, RolledBack,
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

/// A rollback that counts its calls, checks what the marker says while it
/// runs, and answers as told.
struct Fake {
    calls: AtomicUsize,
    path: PathBuf,
    answer: Result<RolledBack, String>,
    seen: Mutex<Vec<Option<u64>>>,
}

impl Fake {
    fn new(path: &Path, answer: Result<RolledBack, String>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            path: path.to_owned(),
            answer,
            seen: Mutex::new(Vec::new()),
        })
    }
}

impl Rollback for Fake {
    fn roll_back(&self, to: GenerationId) -> BoxFut<'_, Result<RolledBack, String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // The attempt is on disk before the rollback runs.
        let attempted = match load(&self.path) {
            OnDisk::Present(m) => m.auto_rollback.map(|a| a.attempted_for),
            _ => None,
        };
        self.seen.lock().unwrap().push(attempted);
        assert_eq!(to, g(15));
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}

fn verified() -> RolledBack {
    RolledBack {
        generation: Some(g(18)),
        failed_checks: vec![],
    }
}

fn unhealthy() -> RolledBack {
    RolledBack {
        generation: Some(g(18)),
        failed_checks: vec!["lisa.health".into()],
    }
}

fn failure() -> CriticalFailure {
    CriticalFailure {
        service: "lisa".into(),
        restarts: 5,
        window_seconds: 300,
        last_exit: Some((Some(1), None)),
        reason: "exited with code 1".into(),
    }
}

fn setup() -> (tempfile::TempDir, PathBuf, Arc<Audit>, SafeMode) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("safe-mode");
    let audit = Arc::new(Audit::default());
    let safe = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    (dir, path, audit, safe)
}

/// Generation 17 is current, 15 is the known-good one.
fn ungood() -> Generations {
    Generations {
        current: g(17),
        good: Some(g(15)),
    }
}

/// F07 §4.3 step 2: roll back only from a generation that is not the
/// good one, to a good one that exists, and once per generation.
#[test]
fn a_rollback_is_tried_once_per_generation_and_only_to_another_good_one() {
    assert_eq!(rollback_target(None, g(17), Some(g(15))), Some(g(15)));
    assert_eq!(
        rollback_target(None, g(15), Some(g(15))),
        None,
        "current is good"
    );
    assert_eq!(rollback_target(None, g(17), None), None, "no good one");
    let mut marker: Marker = serde_json::from_value(serde_json::json!({
        "v":1,"entered_at":now(),"service":"lisa","reason":"crash_loop","restarts":5,
        "window_seconds":300,"last_exit":{"code":1,"signal":null},"generation":17,"good":15,
        "auto_rollback":{"attempted_for":17,"to":15,"generation":18,"result":"failed",
                         "failed_checks":["lisa.health"]}}))
    .unwrap();
    assert_eq!(
        rollback_target(Some(&marker), g(17), Some(g(15))),
        None,
        "tried for 17"
    );
    assert_eq!(
        rollback_target(Some(&marker), g(18), Some(g(15))),
        Some(g(15)),
        "18 is another"
    );
    marker.auto_rollback = None;
    assert_eq!(
        rollback_target(Some(&marker), g(17), Some(g(15))),
        Some(g(15))
    );
}

/// Entering writes the marker (0600, F07 §5.1's shape) and audits it; a
/// rollback that verifies ends safe mode (the marker is deleted,
/// `safe_mode.cleared` says how). The attempt is on disk before it runs.
#[tokio::test]
async fn a_verified_rollback_ends_safe_mode() {
    let (_dir, path, audit, safe) = setup();
    let fake = Fake::new(&path, Ok(verified()));
    assert!(
        safe.enter(&failure(), ungood(), &*fake, now())
            .await
            .unwrap()
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert_eq!(*fake.seen.lock().unwrap(), [Some(17)]);
    assert!(!path.exists());
    assert!(!safe.active());
    assert_eq!(audit.kinds(), ["safe_mode.entered", "safe_mode.cleared"]);
    assert_eq!(audit.last("safe_mode.entered")["rollback"], 15);
    assert_eq!(audit.last("safe_mode.cleared")["how"], "rolled_back");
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
    let OnDisk::Present(marker) = load(&path) else {
        panic!("no marker")
    };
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
    let again = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    assert_eq!(
        again.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

/// When the rollback cannot be made at all, safe mode stays and the error
/// is in the marker; when this build cannot roll back (`NoRollback`),
/// nothing is attempted or recorded, so a later build still may.
#[tokio::test]
async fn an_unavailable_rollback_is_not_counted_as_tried() {
    let (_dir, path, _audit, safe) = setup();
    assert!(
        !safe
            .enter(&failure(), ungood(), &NoRollback, now())
            .await
            .unwrap()
    );
    let OnDisk::Present(marker) = load(&path) else {
        panic!("no marker")
    };
    assert_eq!(marker.auto_rollback, None);
    let fake = Fake::new(&path, Ok(verified()));
    assert_eq!(
        safe.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Recovered
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);

    let (_dir, path, _audit, safe) = setup();
    let broken = Fake::new(&path, Err("the store is locked".into()));
    assert!(
        !safe
            .enter(&failure(), ungood(), &*broken, now())
            .await
            .unwrap()
    );
    let OnDisk::Present(marker) = load(&path) else {
        panic!("no marker")
    };
    let attempt = marker.auto_rollback.unwrap();
    assert_eq!(attempt.attempted_for, 17);
    assert_eq!(attempt.failed_checks, ["rollback: the store is locked"]);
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
    let good_current = Generations {
        current: g(15),
        good: Some(g(15)),
    };
    safe.enter(&failure(), good_current, &*fake, now())
        .await
        .unwrap();
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0, "current is good");
    let reloaded = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    assert_eq!(
        reloaded.at_start(good_current, &*fake).await.unwrap(),
        AtStart::Held(Some(vec!["lisa".into()]))
    );
    let view = reloaded.health();
    assert!(view.active);
    assert_eq!(view.since, Some(now()));

    std::fs::write(&path, b"{ not json").unwrap();
    let unreadable = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    assert_eq!(
        unreadable.at_start(ungood(), &*fake).await.unwrap(),
        AtStart::Held(None)
    );
    assert!(unreadable.health().active);
    assert_eq!(
        fake.calls.load(Ordering::SeqCst),
        0,
        "no rollback on unread facts"
    );
}

/// An operator's restart of the marked service clears safe mode (and of
/// any service when the marker cannot be read); another service's does
/// not.
#[tokio::test]
async fn restarting_the_marked_service_clears_it() {
    let (_dir, path, audit, safe) = setup();
    let good_current = Generations {
        current: g(15),
        good: Some(g(15)),
    };
    safe.enter(&failure(), good_current, &NoRollback, now())
        .await
        .unwrap();
    assert!(!safe.clear("other").await.unwrap());
    assert!(path.exists());
    assert!(safe.clear("lisa").await.unwrap());
    assert!(!path.exists());
    assert!(!safe.health().active);
    assert_eq!(audit.last("safe_mode.cleared")["how"], "restarted");
    assert!(!safe.clear("lisa").await.unwrap(), "nothing left");

    std::fs::write(&path, b"garbage").unwrap();
    let unreadable = SafeMode::load(path.clone(), Arc::clone(&audit) as Arc<dyn ServiceAudit>);
    assert!(unreadable.clear("anything").await.unwrap());
    assert!(!path.exists());
}

fn fs_mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}
