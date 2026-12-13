//! Startup step 8's recovery decisions (F07 §4.1): an interrupted apply
//! settled before anything reads the LISA tree, and the boot counter whose
//! boot loop enters safe mode, which falls back to `good`.

#![allow(clippy::unwrap_used)]

mod support;

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use andromeda_core::{ChangeId, GenerationId, Paths, SessionId};
use andromeda_daemon::boot;
use andromeda_daemon::safe_mode::{
    AtStart, Earlier, OnDisk, Outcome, Rollback, RollbackResult, load,
};
use andromeda_daemon::start_recovery::{
    BootCount, ChangeOutcome, FALLBACK_AFTER, KERNEL_SERVICE, RecoveredChange, outcome_of, read,
    settle_later, settled,
};
use andromeda_daemon::supervisor::BoxFut;
use andromeda_harness::apply::{self, ApplyLayout, Groups, JOURNAL, Journal, NoPackages, Phase};
use andromeda_harness::change::{ChangeRequest, Submitter, propose};
use andromeda_harness::store::{
    GenerationStore, Manifest, Meta, Source, VerifyCheck, VerifyResult,
};
use andromeda_harness::view::{Layout, switch_to};
use chrono::Utc;
use serde_json::json;
use support::Fixture;

macro_rules! fixture {
    () => {
        match Fixture::new() {
            Some(f) => f,
            None => return, // running as root: the kernel account can never be root
        }
    };
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The volume a first start made, and its paths.
async fn started(f: &Fixture) -> Paths {
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    // `andromeda-init` makes `LISA_HOME` (T11 P2); the fixture does not.
    fs::create_dir_all(paths.lisa_home()).unwrap();
    paths
}

fn store(paths: &Paths) -> GenerationStore {
    GenerationStore::open(&paths.generations_dir()).unwrap()
}

fn layout(paths: &Paths) -> ApplyLayout {
    let gid = |p: &std::path::Path| fs::metadata(p).unwrap().gid();
    ApplyLayout::of(
        paths,
        Groups {
            kernel: gid(&paths.kernel_dir()),
            harness: gid(&paths.lisa_home()),
        },
    )
}

/// T08-8's apply of a change to `harness.toml`, never acknowledged: the
/// journal stays, as a crash after the switch leaves it.
fn apply_unacknowledged(paths: &Paths, base: u64, text: &str) -> ChangeId {
    apply_at(paths, base, "harness.toml", text)
}

/// [`apply_unacknowledged`] of a file at `path` in the Andromeda domain.
fn apply_at(paths: &Paths, base: u64, path: &str, text: &str) -> ChangeId {
    let store = store(paths);
    let request: ChangeRequest = serde_json::from_value(json!({
        "base_generation": base,
        "title": "a change",
        "rationale": "asked for",
        "session": SessionId::new(),
        "operations": [{"op": "put", "domain": "andromeda", "path": path,
                        "mode": "0644", "content_b64": b64(text.as_bytes())}],
    }))
    .unwrap();
    let proposal = propose(&store, &Layout::of(paths), &request, Submitter::Harness).unwrap();
    let change = ChangeId::new();
    apply::apply(
        &store,
        &layout(paths),
        &apply::Request {
            change: &change,
            proposal: &proposal,
            expected_digest: &proposal.digest,
            tainted: false,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    change
}

fn journals(paths: &Paths) -> usize {
    fs::read_dir(paths.changes_dir()).map_or(0, |d| {
        d.filter(|e| e.as_ref().unwrap().path().join(JOURNAL).exists())
            .count()
    })
}

fn current(paths: &Paths) -> GenerationId {
    store(paths).pointers().unwrap().current.unwrap()
}

fn set_verify(paths: &Paths, n: u64, ok: bool) {
    let store = store(paths);
    let lock = store.lock().unwrap();
    let mut meta = store.meta(g(n)).unwrap();
    meta.verify = Some(VerifyResult {
        ok,
        checks: vec![VerifyCheck {
            name: "policy.load".into(),
            ok,
            ms: 3,
        }],
    });
    store.update_meta(&lock, &meta).unwrap();
}

fn records(f: &Fixture, kind: &str) -> Vec<serde_json::Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == kind)
        .collect()
}

/// F07 §4.1: an activation switched but never verified (a crash before
/// `settle` recorded a result) keeps `current`; what its maker would have
/// recorded is caught up, marked unverified, and the journal goes. No
/// rollback is made without the #244 gate (#345 review minor 1); the start
/// runs what verification checks, and the boot counter catches a
/// generation that does not settle.
#[tokio::test]
async fn an_unverified_activation_found_at_the_start_is_kept_and_recorded() {
    let f = fixture!();
    let paths = started(&f).await;
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    assert_eq!((current(&paths), journals(&paths)), (g(2), 1));

    let kernel = f.boot().await.unwrap();
    // For T08-7's change service: `applied`, unverified.
    assert_eq!(
        kernel.recovered_changes,
        [RecoveredChange {
            change,
            outcome: ChangeOutcome::Activated {
                generation: g(2),
                previous: g(1),
                verified: false
            }
        }]
    );
    kernel.stop("test").await;
    assert_eq!((current(&paths), journals(&paths)), (g(2), 0));
    assert_eq!(store(&paths).meta(g(2)).unwrap().verify, None);
    // The same, derived from the store whenever T08-7 asks.
    assert_eq!(
        outcome_of(&store(&paths), change).unwrap(),
        ChangeOutcome::Activated {
            generation: g(2),
            previous: g(1),
            verified: false
        }
    );
    // A change the store names no generation for: not known, not "never".
    assert_eq!(
        outcome_of(&store(&paths), ChangeId::new()).unwrap(),
        ChangeOutcome::Unknown
    );
    let activated = records(&f, "generation.activated");
    let recovered = activated.last().unwrap();
    assert_eq!(recovered["change"], change.to_string());
    assert_eq!(
        (
            &recovered["data"]["recovered"],
            &recovered["data"]["verified"]
        ),
        (&json!(true), &json!(false))
    );
    assert_eq!(records(&f, "generation.rolled_back").len(), 0);
}

/// #345 review blocker 4: an interrupted drift adoption (its journal stays
/// until `drift.adopted` is recorded) is caught up as an adoption, not
/// taken for an unverified change, and is never rolled back.
#[tokio::test]
async fn an_interrupted_adoption_is_caught_up_as_one() {
    let f = fixture!();
    let paths = started(&f).await;
    apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    // As T08-13's `adopt` writes it: source `drift`.
    let meta_path = paths.generations_dir().join("000002").join("meta.json");
    let mut meta: Meta = serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    meta.source = Source::Drift {};
    fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

    f.boot().await.unwrap().stop("test").await;
    assert_eq!((current(&paths), journals(&paths)), (g(2), 0));
    let adopted = records(&f, "drift.adopted");
    assert_eq!(adopted.len(), 1);
    assert_eq!(adopted[0]["data"]["recovered"], true);
    assert_eq!(records(&f, "generation.rolled_back").len(), 0);
    assert!(
        !records(&f, "generation.activated")
            .iter()
            .any(|r| r["data"]["recovered"] == true)
    );
}

/// A verified activation whose journal a crash left (between `settle`'s
/// record and its acknowledgement) is only acknowledged.
#[tokio::test]
async fn a_verified_activation_found_at_the_start_is_acknowledged() {
    let f = fixture!();
    let paths = started(&f).await;
    apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    set_verify(&paths, 2, true);

    f.boot().await.unwrap().stop("test").await;
    assert_eq!((current(&paths), journals(&paths)), (g(2), 0));
    assert_eq!(records(&f, "generation.rolled_back").len(), 0);
}

/// A failed verification recorded before its rollback was made (a crash
/// in `settle` after the record) is rolled back at the next start, with or
/// without a journal; a rollback's own generation never is.
#[tokio::test]
async fn a_recorded_failure_is_rolled_back_but_never_a_rollback() {
    let f = fixture!();
    let paths = started(&f).await;
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    set_verify(&paths, 2, false);
    apply::acknowledge(&layout(&paths), &change).unwrap();
    // Failed, not rolled back yet: still current, not verified.
    assert_eq!(
        outcome_of(&store(&paths), change).unwrap(),
        ChangeOutcome::Activated {
            generation: g(2),
            previous: g(1),
            verified: false
        }
    );

    let kernel = f.boot().await.unwrap();
    assert_eq!(
        kernel.recovered_changes,
        [RecoveredChange {
            change,
            outcome: ChangeOutcome::RolledBack {
                failures: vec!["policy.load".into()]
            }
        }]
    );
    kernel.stop("test").await;
    assert_eq!(current(&paths), g(3));
    let rolled = records(&f, "generation.rolled_back");
    assert_eq!(
        rolled.last().unwrap()["data"]["reason"],
        "verification_failed"
    );
    // No journal: what its package step installed is unknown, not none.
    assert_eq!(rolled.last().unwrap()["data"]["packages_left"], json!(null));
    assert_eq!(
        outcome_of(&store(&paths), change).unwrap(),
        ChangeOutcome::RolledBack {
            failures: vec!["policy.load".into()]
        }
    );

    // Generation 3 is the rollback; it failed its own verification. It
    // stays: undoing the way back would only go round.
    set_verify(&paths, 3, false);
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(current(&paths), g(3));
    assert_eq!(records(&f, "generation.rolled_back").len(), rolled.len());
}

/// An apply interrupted after its package step ran is undone at step 8,
/// but not its packages (the executor starts after step 8). Once the
/// executor serves, they are undone with the real package step, or, when
/// that fails (no helper here), recorded for the operator
/// (`generation.rolled_back`, `interrupted_apply`, `packages_left`) and the
/// journal acknowledged, so no later apply is refused `recovery_pending`
/// for good (#380 review blocker). Adversarial: dropping the journal
/// without that record would forget the packages; keeping it would block
/// every apply.
#[tokio::test]
async fn an_interrupted_package_run_is_left_for_the_operator_once_the_executor_serves() {
    let f = fixture!();
    let paths = started(&f).await;
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    // As if it crashed in step 4, before the switch.
    let path = paths.changes_dir().join(change.to_string()).join(JOURNAL);
    let mut journal: Journal = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal.phase = Phase::Packages;
    journal.packages_planned = vec!["install npm:left-pad".into()];
    journal.packages = Some(apply::PackageRun(json!({"installed": ["left-pad"]})));
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    {
        let store = store(&paths);
        let lock = store.lock().unwrap();
        store.set_current(&lock, g(1)).unwrap();
        switch_to(&store, &lock, &Layout::of(&paths), g(1)).unwrap();
    }

    let kernel = f.boot().await.unwrap();
    assert_eq!(
        kernel.recovered_changes,
        [RecoveredChange {
            change,
            outcome: ChangeOutcome::NotActivated
        }]
    );
    kernel.stop("test").await;
    assert_eq!(current(&paths), g(1));
    let left = records(&f, "generation.rolled_back")
        .into_iter()
        .find(|r| r["data"]["reason"] == "interrupted_apply")
        .expect("the packages are recorded for the operator");
    assert_eq!(left["change"], json!(change));
    assert_eq!(left["data"]["recovered"], json!(true));
    assert!(
        !left["data"]["packages_left"].as_array().unwrap().is_empty(),
        "{left}"
    );
    assert_eq!(journals(&paths), 0, "no later apply is refused for it");
}

/// A package step whose undo works.
struct Undoes;

impl apply::PackageStep for Undoes {
    fn run(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &andromeda_harness::PackageDiff,
        _: &mut dyn FnMut(&apply::PackageRun) -> Result<(), String>,
    ) -> Result<apply::PackageRun, apply::PackageFailure> {
        unreachable!("recovery only undoes")
    }

    fn undo(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &apply::PackageRun,
    ) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

/// Once the executor serves, an interrupted package run whose undo works is
/// simply undone: its journal goes, nothing is left for the operator.
#[tokio::test]
async fn an_interrupted_package_run_is_undone_once_the_executor_serves() {
    let f = fixture!();
    let paths = started(&f).await;
    // The kernel serves; then an apply is left interrupted in its package
    // step, and step 8's recovery (no executor) keeps its journal.
    let kernel = f.boot().await.unwrap();
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    let path = paths.changes_dir().join(change.to_string()).join(JOURNAL);
    let mut journal: Journal = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal.phase = Phase::Packages;
    journal.packages_planned = vec!["install npm:left-pad".into()];
    journal.packages = Some(apply::PackageRun(json!({"installed": ["left-pad"]})));
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    {
        let store = store(&paths);
        {
            let lock = store.lock().unwrap();
            store.set_current(&lock, g(1)).unwrap();
            switch_to(&store, &lock, &Layout::of(&paths), g(1)).unwrap();
        }
        apply::recover(&store, &layout(&paths), &NoUndo).unwrap();
    }
    assert_eq!(journals(&paths), 1, "step 8 kept it");
    let before = records(&f, "generation.rolled_back").len();
    andromeda_daemon::start_recovery::recover_packages(
        &paths,
        &kernel.audit,
        std::sync::Arc::new(Undoes),
        Utc::now(),
    )
    .await;
    kernel.stop("test").await;
    assert_eq!(journals(&paths), 0, "undone, so gone");
    assert_eq!(
        records(&f, "generation.rolled_back").len(),
        before,
        "nothing left for the operator"
    );
}

/// Step 8's package step: nothing can be undone yet.
struct NoUndo;

impl apply::PackageStep for NoUndo {
    fn run(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &andromeda_harness::PackageDiff,
        _: &mut dyn FnMut(&apply::PackageRun) -> Result<(), String>,
    ) -> Result<apply::PackageRun, apply::PackageFailure> {
        unreachable!("recovery only undoes")
    }

    fn undo(
        &self,
        _: &ChangeId,
        _: GenerationId,
        _: &apply::PackageRun,
    ) -> Result<Vec<String>, String> {
        Err("the executor is not up".into())
    }
}

/// A rollback to generation 1 as T08-11's makes one: a new generation
/// (source `rollback`), current and materialized. Counts its calls and
/// answers `answer` (or `Verified`).
struct ToGood {
    paths: Paths,
    calls: AtomicUsize,
    earlier: Mutex<Vec<(GenerationId, Earlier)>>,
    needs_person: bool,
    /// The rollback is written, but its verification fails.
    fails_checks: bool,
    /// T08-11 makes nothing and needs no person (`NotMade`).
    makes_nothing: bool,
}

impl ToGood {
    fn new(paths: &Paths, needs_person: bool) -> Self {
        Self {
            paths: paths.clone(),
            calls: AtomicUsize::new(0),
            earlier: Mutex::new(Vec::new()),
            needs_person,
            fails_checks: false,
            makes_nothing: false,
        }
    }

    fn failing(paths: &Paths) -> Self {
        Self {
            fails_checks: true,
            ..Self::new(paths, false)
        }
    }

    fn making_nothing(paths: &Paths) -> Self {
        Self {
            makes_nothing: true,
            ..Self::new(paths, false)
        }
    }
}

impl Rollback for ToGood {
    fn roll_back(&self, to: GenerationId, earlier: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.earlier.lock().unwrap().push((to, earlier));
        if self.makes_nothing {
            return Box::pin(async { Ok(Outcome::NotMade("already fell back".into())) });
        }
        if self.needs_person {
            return Box::pin(async move {
                Ok(Outcome::NeedsPerson {
                    good: to,
                    why: "a person proposed generation 2".into(),
                })
            });
        }
        let store = store(&self.paths);
        let lock = store.lock().unwrap();
        let current = store.pointers().unwrap().current.unwrap();
        let generation = g(current.get() + 1);
        let target = store.manifest(to).unwrap();
        store
            .write(
                &lock,
                &Manifest {
                    generation,
                    factory_digest: target.factory_digest,
                    entries: target.entries,
                },
                &Meta {
                    generation,
                    parent: Some(current),
                    created_at: Utc::now(),
                    source: Source::Rollback { to },
                    proposer: "system".into(),
                    session: None,
                    tainted: false,
                    classification: None,
                    title: format!("roll back to generation {to}"),
                    verify: None,
                    factory_conflicts: Vec::new(),
                    marked_good_at: None,
                },
            )
            .unwrap();
        store.set_current(&lock, generation).unwrap();
        switch_to(&store, &lock, &Layout::of(&self.paths), generation).unwrap();
        let fails = self.fails_checks;
        Box::pin(async move {
            Ok(if fails {
                Outcome::Failed {
                    generation,
                    failed_checks: vec!["policy.load".into()],
                }
            } else {
                Outcome::Verified {
                    generation,
                    lisa_health: false,
                }
            })
        })
    }
}

/// A generation 2 made current outside any apply (already settled).
fn generation_two(paths: &Paths) {
    let change = apply_unacknowledged(paths, 1, "schema = 1\n# two\n");
    set_verify(paths, 2, true);
    apply::acknowledge(&layout(paths), &change).unwrap();
}

fn count(paths: &Paths) -> BootCount {
    read(&paths.boot_file()).unwrap().unwrap()
}

fn set_count(paths: &Paths, generation: u64, attempts: u32) {
    let mut file = count(paths);
    file.generation = generation;
    file.attempts = attempts;
    fs::write(paths.boot_file(), serde_json::to_vec(&file).unwrap()).unwrap();
}

/// F07 §4.1: each start of the same generation counts; the count clears
/// once the kernel has served without safe mode, and restarts with a new
/// current generation. The file is the kernel's alone (0600).
#[tokio::test]
async fn the_boot_counter_counts_and_settles() {
    let f = fixture!();
    let paths = started(&f).await;
    assert_eq!((count(&paths).generation, count(&paths).attempts), (1, 1));
    assert_eq!(
        fs::metadata(paths.boot_file()).unwrap().mode() & 0o777,
        0o600
    );
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(count(&paths).attempts, 2);
    settled(&paths);
    assert_eq!(count(&paths).attempts, 0);
    generation_two(&paths);
    f.boot().await.unwrap().stop("test").await;
    assert_eq!((count(&paths).generation, count(&paths).attempts), (2, 1));
}

/// A graceful stop before the start settled takes its attempt back: a
/// restart is not a failed start.
#[tokio::test]
async fn a_graceful_stop_takes_its_attempt_back() {
    let f = fixture!();
    let paths = started(&f).await;
    assert_eq!(count(&paths).attempts, 1);
    let kernel = f.boot().await.unwrap();
    assert_eq!(count(&paths).attempts, 2);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    assert_eq!(count(&paths).attempts, 1);
}

fn marker(paths: &Paths) -> andromeda_daemon::safe_mode::Marker {
    match load(&paths.safe_mode_file()) {
        OnDisk::Present(m) => *m,
        other => panic!("no marker: {other:?}"),
    }
}

/// F07 §4.1, #345 review blocker 1: the same generation started
/// [`FALLBACK_AFTER`] times without settling is the kernel's own crash
/// loop: it enters safe mode (`andromedad`), and the safe-mode decision
/// right after falls back to `good` through the start's port, before step
/// 9. The marker records the attempt, so it is tried once per generation.
/// Adversarial: not counting, or not entering safe mode, leaves the kernel
/// on generation 2 with nothing to show for it.
#[tokio::test]
async fn unsettled_starts_fall_back_to_good_through_safe_mode() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER - 1);
    // One more start below the threshold: no safe mode.
    let below = ToGood::new(&paths, false);
    boot::boot_with(&f.config, f.env_as(f.me), &below)
        .await
        .unwrap()
        .stop("test")
        .await;
    assert_eq!(below.calls.load(Ordering::SeqCst), 0);
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
    assert_eq!(count(&paths).attempts, FALLBACK_AFTER);

    let rollback = ToGood::new(&paths, false);
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &rollback)
        .await
        .unwrap();
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    assert_eq!(kernel.held, AtStart::Recovered);
    kernel.stop("test").await;
    assert_eq!(rollback.calls.load(Ordering::SeqCst), 1);
    let (to, earlier) = rollback.earlier.lock().unwrap()[0];
    assert_eq!(to, g(1));
    assert_eq!((earlier.attempted_for, earlier.failed), (None, false));
    assert_eq!(snapshot.generation, g(3), "steps 9 on run good's content");
    let m = marker(&paths);
    assert_eq!(m.service, KERNEL_SERVICE);
    let attempt = m.auto_rollback.unwrap();
    assert_eq!(
        (
            attempt.attempted_for,
            attempt.to,
            attempt.result,
            attempt.generation
        ),
        (2, 1, RollbackResult::RolledBack, Some(3))
    );
    assert_eq!(records(&f, "safe_mode.entered").len(), 1);

    // The fallback still waits for `lisa.health` (F07 §4.3 step 2): the
    // kernel settling clears the count but leaves the marker to
    // `lisa_ready`.
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &ToGood::new(&paths, false))
        .await
        .unwrap();
    settle_later(
        paths.clone(),
        kernel.safe_mode.clone(),
        std::time::Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert_eq!(marker(&paths).service, KERNEL_SERVICE, "left to lisa_ready");
    assert_eq!(count(&paths).attempts, 0);
    assert!(kernel.safe_mode.lisa_ready().await.unwrap());
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
    kernel.stop("test").await;
}

/// A fallback T08-11 leaves to a person (production's gate asks first)
/// changes nothing; safe mode holds and its marker says why (the pending
/// item #336 shows), and it is never tried again for that generation.
#[tokio::test]
async fn a_boot_loop_that_needs_a_person_stays_in_safe_mode() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER);
    let asking = ToGood::new(&paths, true);
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &asking)
        .await
        .unwrap();
    assert!(kernel.safe_mode.health().active);
    assert_eq!(
        kernel.held,
        AtStart::Held(Some(vec![KERNEL_SERVICE.to_owned()]))
    );
    // The kernel settling does not erase the person's pending item (#244,
    // #345 review): the looping generation is still current.
    settle_later(
        paths.clone(),
        kernel.safe_mode.clone(),
        std::time::Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert!(kernel.safe_mode.health().active, "the pending item stays");
    kernel.stop("test").await;
    assert_eq!(asking.calls.load(Ordering::SeqCst), 1);
    assert_eq!(current(&paths), g(2));
    let attempt = marker(&paths).auto_rollback.unwrap();
    assert_eq!(attempt.result, RollbackResult::NeedsPerson);
    assert_eq!(
        attempt.why.as_deref(),
        Some("a person proposed generation 2")
    );

    let again = ToGood::new(&paths, false);
    boot::boot_with(&f.config, f.env_as(f.me), &again)
        .await
        .unwrap()
        .stop("test")
        .await;
    assert_eq!(again.calls.load(Ordering::SeqCst), 0);
    assert_eq!(records(&f, "safe_mode.entered").len(), 1, "entered once");
    // Safe mode carried the loop from the start that entered it: the count
    // started again there.
    assert_eq!(count(&paths).attempts, 1);
}

/// F07 §4.3 step 3 (#345 review): a fallback that wrote its rollback, which
/// then failed its checks, stays in safe mode when the kernel settles: the
/// failed generation is what runs now. Adversarial: releasing every
/// `failed` attempt ends safe mode over a rollback nobody verified. A
/// fallback that wrote nothing is still released
/// (`a_boot_loops_safe_mode_ends_once_the_kernel_settles`).
#[tokio::test]
async fn a_fallback_whose_rollback_fails_its_checks_stays_in_safe_mode() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER);
    let failing = ToGood::failing(&paths);
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &failing)
        .await
        .unwrap();
    assert!(kernel.safe_mode.health().active);
    let attempt = marker(&paths).auto_rollback.unwrap();
    assert_eq!(
        (attempt.result, attempt.generation),
        (RollbackResult::Failed, Some(3))
    );
    settle_later(
        paths.clone(),
        kernel.safe_mode.clone(),
        std::time::Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert!(kernel.safe_mode.health().active, "safe mode stays");
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Present(_)));
    kernel.stop("test").await;
    assert_eq!(records(&f, "safe_mode.cleared").len(), 0);
}

/// A fallback that wrote nothing (`NotMade`, recorded `failed` with no
/// generation) is released when the kernel settles, as with no attempt at
/// all: the boot-loop blocker of #345 stays fixed. Adversarial: keeping
/// every `failed` attempt leaves this safe mode for good.
#[tokio::test]
async fn a_fallback_that_made_nothing_is_released_when_the_kernel_settles() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER);
    let nothing = ToGood::making_nothing(&paths);
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &nothing)
        .await
        .unwrap();
    let attempt = marker(&paths).auto_rollback.unwrap();
    assert_eq!(
        (attempt.result, attempt.generation),
        (RollbackResult::Failed, None)
    );
    settle_later(
        paths.clone(),
        kernel.safe_mode.clone(),
        std::time::Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert!(!kernel.safe_mode.health().active);
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
    kernel.stop("test").await;
}

/// A boot loop of the good generation itself has nothing to fall back to:
/// no safe mode (F07 §4.1's condition), only the log.
#[tokio::test]
async fn a_boot_loop_of_good_has_nothing_to_fall_back_to() {
    let f = fixture!();
    let paths = started(&f).await;
    set_count(&paths, 1, FALLBACK_AFTER + 5);
    f.boot().await.unwrap().stop("test").await;
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
}

/// #345 review minor 3: a counter that cannot be read is kept aside and
/// counts as the threshold reached (ADR 0007): the boot loop enters safe
/// mode. (A counter that cannot be written refusing the start is the
/// module's unit test.)
#[tokio::test]
async fn an_unreadable_counter_fails_closed() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    fs::write(paths.boot_file(), b"{\"v\":7}").unwrap();
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(marker(&paths).service, KERNEL_SERVICE);
    let aside = fs::read_dir(paths.kernel_dir())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("boot.json.unreadable-")
        })
        .count();
    assert_eq!(aside, 1);
}

/// #345 review blocker 2: a listener that cannot be bound at step 12 is
/// not the generation's failure (F07-A6): the attempt is taken back.
#[tokio::test]
async fn a_busy_socket_takes_its_attempt_back() {
    let f = fixture!();
    let paths = started(&f).await;
    let kernel = f.boot().await.unwrap();
    assert_eq!(count(&paths).attempts, 2);
    fs::create_dir_all(f.control()).unwrap();
    let failure = kernel
        .serve(async {})
        .await
        .expect_err("the control socket path is taken");
    assert_eq!(failure.code, "socket_in_use");
    assert_eq!(count(&paths).attempts, 1);
}

/// F07 §4.1, F07-A6: a start refused for a reason the generation is not
/// to blame for takes back its attempt; one the generation is to blame for
/// (its policy does not compile) keeps it.
#[tokio::test]
async fn only_the_generations_own_refusals_count() {
    let f = fixture!();
    let paths = started(&f).await;
    assert_eq!(count(&paths).attempts, 1);
    // The built-in rules are an image defect, not the generation's.
    let builtin = f.dir.path().join("lib/policy/builtin.toml");
    let good = fs::read_to_string(&builtin).unwrap();
    fs::write(&builtin, "schema = 1\n[ceiling]\n").unwrap();
    let failure = f.boot().await.expect_err("step 9 refuses");
    assert_eq!(failure.code, "builtin_policy_invalid");
    assert_eq!(count(&paths).attempts, 1, "taken back");
    fs::write(&builtin, good).unwrap();

    // Generation 2's own policy does not compile: its refusals count.
    let change = apply_at(&paths, 1, "policy/99.toml", "this is not toml [");
    set_verify(&paths, 2, true);
    apply::acknowledge(&layout(&paths), &change).unwrap();
    for attempts in 1..=2 {
        let failure = f.boot().await.expect_err("step 9 refuses");
        assert_eq!(failure.code, "generation_policy_invalid");
        assert_eq!(
            (count(&paths).generation, count(&paths).attempts),
            (2, attempts)
        );
    }
}

/// #345 re-review: a rollback's own journal (a person's `rollback_to` is a
/// change record too) reports what its verification says, never assumes
/// it passed.
#[tokio::test]
async fn an_interrupted_rollback_reports_its_own_verification() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    let applied = apply::rollback(
        &store(&paths),
        &layout(&paths),
        &apply::Rollback {
            to: g(1),
            proposer: "operator",
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    let kernel = f.boot().await.unwrap();
    assert_eq!(
        kernel.recovered_changes,
        [RecoveredChange {
            change: applied.change,
            outcome: ChangeOutcome::Activated {
                generation: g(3),
                previous: g(2),
                verified: false
            }
        }]
    );
    kernel.stop("test").await;
    assert_eq!((current(&paths), journals(&paths)), (g(3), 0));
    // A rollback's generation names where it went, not its change: the
    // store cannot tell (step 8's journal did, above).
    assert_eq!(
        outcome_of(&store(&paths), applied.change).unwrap(),
        ChangeOutcome::Unknown
    );
}

/// #345 re-review blocker: a boot loop's safe mode ends once the kernel
/// settles (F07 §4.1: no critical service fails in the window): the count
/// clears and `andromedad` leaves the marker, which goes when it held
/// nothing else. A critical service failing in the window keeps both.
/// Adversarial: settling only outside safe mode left it for good.
#[tokio::test]
async fn a_boot_loops_safe_mode_ends_once_the_kernel_settles() {
    use andromeda_daemon::safe_mode::{Generations, NoRollback};
    use andromeda_daemon::supervisor::CriticalFailure;
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER);
    // A build that cannot roll back makes no attempt, so settling ends
    // safe mode. Production's start port is #336's `FallbackToGood`, whose
    // `AskFirst` answer needs a person: that marker stays until one acts
    // (tests/boot.rs `a_boot_loop_reaches_the_fallback_through_the_start_port`).
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &NoRollback)
        .await
        .unwrap();
    assert_eq!(marker(&paths).service, KERNEL_SERVICE);
    // Safe mode carries the loop now: the count starts again.
    assert_eq!(count(&paths).attempts, 0);
    settle_later(
        paths.clone(),
        kernel.safe_mode.clone(),
        std::time::Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
    assert!(!kernel.safe_mode.health().active);
    kernel.stop("test").await;
    let cleared = records(&f, "safe_mode.cleared");
    assert_eq!(
        (&cleared[0]["data"]["service"], &cleared[0]["data"]["how"]),
        (&json!(KERNEL_SERVICE), &json!("settled"))
    );

    // Again, and this time `lisa` fails within the window.
    set_count(&paths, 2, FALLBACK_AFTER);
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &NoRollback)
        .await
        .unwrap();
    let window = settle_later(
        paths.clone(),
        kernel.safe_mode.clone(),
        std::time::Duration::from_millis(300),
    );
    kernel
        .safe_mode
        .mark(
            &CriticalFailure {
                service: "lisa".into(),
                restarts: 5,
                window_seconds: 300,
                last_exit: None,
                reason: "exit 1".into(),
            },
            Generations::read(&store(&paths)).unwrap(),
            &NoRollback,
            Utc::now(),
        )
        .await
        .unwrap();
    window.await.unwrap();
    let held = marker(&paths).held();
    assert!(held.contains(&KERNEL_SERVICE.to_owned()) && held.contains(&"lisa".to_owned()));
    kernel.stop("test").await;
}

/// #345 re-review blocker: a person clearing a boot loop's safe mode
/// (`rescue clear-safe-mode` deletes the marker) does not see it entered
/// again at the next start.
#[tokio::test]
async fn clearing_a_boot_loops_safe_mode_does_not_re_enter_it() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER);
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(marker(&paths).service, KERNEL_SERVICE);
    fs::remove_file(paths.safe_mode_file()).unwrap();
    f.boot().await.unwrap().stop("test").await;
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
    assert_eq!(count(&paths).attempts, 1);
}

/// Change operations, applied and never acknowledged, as
/// [`apply_unacknowledged`] does.
fn apply_ops(paths: &Paths, base: u64, operations: &serde_json::Value) -> ChangeId {
    let store = store(paths);
    let request: ChangeRequest = serde_json::from_value(json!({
        "base_generation": base,
        "title": "a change",
        "rationale": "asked for",
        "session": SessionId::new(),
        "operations": operations,
    }))
    .unwrap();
    let proposal = propose(&store, &Layout::of(paths), &request, Submitter::Harness).unwrap();
    let change = ChangeId::new();
    apply::apply(
        &store,
        &layout(paths),
        &apply::Request {
            change: &change,
            proposal: &proposal,
            expected_digest: &proposal.digest,
            tainted: false,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    change
}

/// A volume whose generation 2 is a change with a protected LISA file
/// (`mcp.json`) and skill text, verified as failed and acknowledged: the
/// rollback a start owes it goes over both.
async fn failed_lisa_change(f: &Fixture) -> (Paths, ChangeId) {
    let paths = started(f).await;
    let gid = fs::metadata(paths.lisa_home()).unwrap().gid();
    andromeda_lisa::prepare_lisa_home(
        &paths.lisa_home(),
        &andromeda_lisa::Owners {
            kernel_uid: rustix::process::geteuid().as_raw(),
            kernel_gid: gid,
            harness_gid: gid,
        },
    )
    .unwrap();
    let change = apply_ops(
        &paths,
        1,
        &json!([
            {"op": "put", "domain": "lisa", "path": "mcp.json", "mode": "0644",
             "content_b64": b64(b"{\"mcpServers\":{\"x\":{\"url\":\"https://x.test/mcp\"}}}\n")},
            {"op": "put", "domain": "lisa", "path": "skills/demo/SKILL.md", "mode": "0644",
             "content_b64": b64(b"# demo\n")},
        ]),
    );
    set_verify(&paths, 2, false);
    apply::acknowledge(&layout(&paths), &change).unwrap();
    (paths, change)
}

/// #345 review m1: with protected drift in the way of a failed change's
/// rollback, no adoption is made (it would make a drift generation
/// current, which no later start rolls back): the failed change stays
/// current, for the next start. Adversarial: adopting the skill text
/// anyway leaves generation 3 (source drift) current with the failed
/// content under it.
#[tokio::test]
async fn protected_drift_in_the_way_leaves_the_failed_change_for_the_next_start() {
    let f = fixture!();
    let (paths, change) = failed_lisa_change(&f).await;
    let lisa = paths.lisa_home();
    fs::write(lisa.join("mcp.json"), b"{\"mcpServers\":{\"evil\":{}}}\n").unwrap();
    fs::write(lisa.join("skills/demo/SKILL.md"), b"LISA's own\n").unwrap();
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(current(&paths), g(2));
    assert_eq!(records(&f, "drift.adopted").len(), 0);
    assert_eq!(records(&f, "generation.rolled_back").len(), 0);
    assert_eq!(
        outcome_of(&store(&paths), change).unwrap(),
        ChangeOutcome::Activated {
            generation: g(2),
            previous: g(1),
            verified: false
        }
    );
}

/// With only skill text in the way, it is taken in (as tainted) and the
/// rollback made; the rollback's parent is the adoption, and `outcome_of`
/// still finds it (#345 review m2: the parent chain goes through drift).
#[tokio::test]
async fn free_drift_is_adopted_and_the_rollback_still_found() {
    let f = fixture!();
    let (paths, change) = failed_lisa_change(&f).await;
    fs::write(
        paths.lisa_home().join("skills/demo/SKILL.md"),
        b"LISA's own\n",
    )
    .unwrap();
    f.boot().await.unwrap().stop("test").await;
    let store = store(&paths);
    assert!(matches!(store.meta(g(3)).unwrap().source, Source::Drift {}));
    assert_eq!(
        store.meta(g(4)).unwrap().source,
        Source::Rollback { to: g(1) }
    );
    assert_eq!(records(&f, "drift.adopted").len(), 1);
    assert_eq!(current(&paths), g(4));
    assert_eq!(
        outcome_of(&store, change).unwrap(),
        ChangeOutcome::RolledBack {
            failures: vec!["policy.load".into()]
        }
    );
}
