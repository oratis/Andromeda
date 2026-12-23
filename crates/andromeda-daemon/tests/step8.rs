//! Startup step 8's recovery decisions (F07 §4.1): an interrupted apply
//! settled before anything reads the LISA tree, and the boot counter whose
//! boot loop enters safe mode, which falls back to `good`.

#![allow(clippy::unwrap_used)]

mod support;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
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
use chrono::{DateTime, Utc};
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
            skipped: None,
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

/// A stop that comes while the kernel is still starting (a restart right
/// after a restart) is not a failed start either: the start ends, its
/// attempt is taken back, `daemon.stopping` is written and the volume is
/// free for the next one. Before, three in a row were a boot loop.
#[tokio::test]
async fn a_stop_during_the_start_takes_its_attempt_back() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    for _ in 0..=FALLBACK_AFTER {
        let grace = std::time::Duration::from_secs(60);
        let stopped = boot::boot_unless_stopped(
            &f.config,
            f.env_as(f.me),
            boot::StartRollback::ask_first(),
            async {},
            grace,
        )
        .await
        .unwrap();
        assert!(stopped.is_none(), "nothing to serve");
        assert_eq!((count(&paths).generation, count(&paths).attempts), (2, 0));
    }
    assert!(matches!(load(&paths.safe_mode_file()), OnDisk::Absent));
    let stopping = records(&f, "daemon.stopping");
    assert_eq!(stopping.last().unwrap()["data"]["reason"], "signal");
    f.boot().await.unwrap().stop("test").await;
}

/// A rollback that does not return, for a start that hangs.
struct Hanging(tokio::sync::Notify);

impl Rollback for Hanging {
    fn roll_back(&self, _: GenerationId, _: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        self.0.notify_one();
        Box::pin(std::future::pending())
    }
}

/// A start that hangs when it is asked to stop is cut short after its
/// grace (init would kill it), its attempt taken back all the same. It
/// hangs in the fallback of a safe mode that `lisa` entered: the kernel's
/// own boot loop would have cleared the count before it.
#[tokio::test]
async fn a_start_that_does_not_end_when_stopped_is_cut_short() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    let held = json!({
        "v": 1, "entered_at": Utc::now(), "service": "lisa", "reason": "crash_loop",
        "restarts": 5, "window_seconds": 300, "last_exit": null,
        "generation": 2, "good": 1, "auto_rollback": null,
    });
    fs::write(paths.safe_mode_file(), held.to_string()).unwrap();
    set_count(&paths, 2, 1);
    let hanging = Hanging(tokio::sync::Notify::new());
    let began = std::time::Instant::now();
    let stopped = boot::boot_unless_stopped(
        &f.config,
        f.env_as(f.me),
        &hanging,
        hanging.0.notified(),
        std::time::Duration::from_millis(200),
    )
    .await
    .unwrap();
    assert!(stopped.is_none());
    assert!(began.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(count(&paths).attempts, 1, "taken back");
    // The volume's lock went with it.
    f.boot().await.unwrap().stop("test").await;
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

// --- T08 §4.8 step 9 at the start (the rest of step 8) ------------------------

use andromeda_daemon::activation::{
    AtStart as Verified, Parts, Ports, Settle, Settled, verify_at_start,
};
use andromeda_daemon::approvals::{ApprovalAudit, AuditEntry};
use andromeda_daemon::reload::{
    CheckPorts, GatewayReloaded, PolicyReloaded, PortFuture, ReloadPorts,
};
use andromeda_harness::reload::Check;

/// What the fake parts saw: reloads and checks per generation, and which
/// generations were settled.
#[derive(Default)]
struct Seen {
    reloads: Mutex<Vec<(GenerationId, String)>>,
    checks: Mutex<Vec<(GenerationId, String)>>,
    settled: Mutex<Vec<GenerationId>>,
}

/// Parts whose checks fail when named in `failing` (for any generation).
struct FakeParts {
    seen: std::sync::Arc<Seen>,
    failing: Vec<&'static str>,
    /// When set, the first check sets `current` back to generation 1 under
    /// the store's lock (free during the checks, item 45): a forced store
    /// move, which the applier's refusal otherwise keeps out (#467).
    moves: Option<Paths>,
}

struct FakePorts<'a> {
    parts: &'a FakeParts,
    generation: GenerationId,
}

fn ok<T: Send + 'static>(value: T) -> PortFuture<'static, Result<T, String>> {
    Box::pin(async move { Ok(value) })
}

impl FakePorts<'_> {
    fn reloaded(&self, what: &str) {
        self.parts
            .seen
            .reloads
            .lock()
            .unwrap()
            .push((self.generation, what.into()));
    }
}

impl ReloadPorts for FakePorts<'_> {
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>> {
        self.reloaded("policy");
        ok(PolicyReloaded::default())
    }
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>> {
        self.reloaded("gateway");
        ok(GatewayReloaded {
            lisa_args_changed: false,
        })
    }
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.reloaded(&format!("stop:{name}"));
        ok(())
    }
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.reloaded(&format!("restart:{name}"));
        ok(())
    }
    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.reloaded(&format!("start:{name}"));
        ok(())
    }
    fn schedules(&self) -> PortFuture<'_, Result<(), String>> {
        self.reloaded("schedules");
        ok(())
    }
    fn tools(&self) -> PortFuture<'_, Result<(), String>> {
        self.reloaded("tools");
        ok(())
    }
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>> {
        self.reloaded("ui_panels");
        ok(())
    }
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>> {
        self.reloaded("channels");
        ok(())
    }
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>> {
        self.reloaded("lisa");
        ok(())
    }
}

impl CheckPorts for FakePorts<'_> {
    fn route_key_stored(&self) -> bool {
        false
    }
    fn run(&self, check: Check, _: std::time::Duration) -> PortFuture<'_, Result<(), String>> {
        let name = check.name();
        let first = {
            let mut checks = self.parts.seen.checks.lock().unwrap();
            checks.push((self.generation, name.clone()));
            checks.len() == 1
        };
        if first && let Some(paths) = &self.parts.moves {
            let store = store(paths);
            let lock = store.lock().unwrap();
            store.set_current(&lock, g(1)).unwrap();
        }
        let fails = self.parts.failing.iter().any(|f| *f == name);
        Box::pin(async move {
            if fails {
                Err(format!("{name} failed"))
            } else {
                Ok(())
            }
        })
    }
}

impl Parts for FakeParts {
    fn ports(&self, generation: GenerationId) -> Box<dyn Ports + '_> {
        Box::new(FakePorts {
            parts: self,
            generation,
        })
    }
    fn settled(&self, generation: GenerationId) {
        self.seen.settled.lock().unwrap().push(generation);
    }
}

/// The audit records `settle` writes (`generation.rolled_back`).
#[derive(Default, Clone)]
struct Audit(std::sync::Arc<Mutex<Vec<AuditEntry>>>);

impl ApprovalAudit for Audit {
    fn record(&self, entry: AuditEntry) -> PortFuture<'_, Result<u64, String>> {
        self.0.lock().unwrap().push(entry);
        ok(1)
    }
}

fn settle_for(paths: &Paths, audit: &Audit) -> Settle {
    Settle {
        store: store(paths),
        layout: layout(paths),
        packages: std::sync::Arc::new(NoPackages),
        audit: std::sync::Arc::new(audit.clone()),
        apt_deferred: true,
    }
}

/// Rewrite generation `n`'s source on disk (the store refuses it: only
/// `verify`, `tainted` and `marked_good_at` change), as another maker
/// would have written it.
fn set_source(paths: &Paths, n: u64, source: Source, verify: Option<VerifyResult>) {
    let file = paths
        .generations_dir()
        .join(format!("{n:06}"))
        .join("meta.json");
    let mut meta: Meta = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    meta.source = source;
    meta.classification = None;
    meta.verify = verify;
    fs::write(&file, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
}

/// Generation 2, a change's, current with its journal acknowledged and no
/// verification result: what a recovered activation leaves.
async fn unverified_change(f: &Fixture) -> (Paths, ChangeId) {
    let paths = started(f).await;
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    apply::acknowledge(&layout(&paths), &change).unwrap();
    assert_eq!(store(&paths).meta(g(2)).unwrap().verify, None);
    (paths, change)
}

fn fake(failing: Vec<&'static str>) -> (FakeParts, std::sync::Arc<Seen>) {
    let seen = std::sync::Arc::new(Seen::default());
    (
        FakeParts {
            seen: std::sync::Arc::clone(&seen),
            failing,
            moves: None,
        },
        seen,
    )
}

/// [`fake`] whose first check moves the store ([`FakeParts::moves`]).
fn fake_moving(paths: &Paths) -> (FakeParts, std::sync::Arc<Seen>) {
    let (mut parts, seen) = fake(Vec::new());
    parts.moves = Some(paths.clone());
    (parts, seen)
}

/// The backstop (coordinator, 2026-12-14, #467): should the store move
/// while the start verifies a factory update anyway, nothing is recorded
/// and the run is superseded, not failed: the context is not settled on
/// it, nothing is rolled back, and no failure is left for a person.
#[tokio::test]
async fn a_factory_update_the_store_moved_under_at_the_start_is_superseded() {
    let f = fixture!();
    let (paths, _) = unverified_change(&f).await;
    set_source(&paths, 2, Source::FactoryUpdate {}, None);
    let audit = Audit::default();
    let (parts, seen) = fake_moving(&paths);
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    assert_eq!(
        done,
        Verified::FactoryUpdateSuperseded {
            generation: g(2),
            current: g(1),
        }
    );
    assert_eq!(store(&paths).meta(g(2)).unwrap().verify, None);
    assert_eq!(current(&paths), g(1));
    assert!(audit.0.lock().unwrap().is_empty(), "nothing rolled back");
    assert!(seen.settled.lock().unwrap().is_empty(), "not settled on it");
}

/// The same for a change's generation: superseded (`Settled::Superseded`,
/// naming the generation now current), not rolled back, nothing recorded.
#[tokio::test]
async fn a_change_the_store_moved_under_at_the_start_is_superseded_not_rolled_back() {
    let f = fixture!();
    let (paths, change) = unverified_change(&f).await;
    let audit = Audit::default();
    let (parts, seen) = fake_moving(&paths);
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    let Verified::Change {
        change: moved,
        settled: Settled::Superseded {
            failed,
            current: now,
        },
    } = done
    else {
        panic!("{done:?}");
    };
    assert_eq!(moved, change);
    assert_eq!(now, g(1));
    assert!(
        failed
            .failures
            .iter()
            .any(|(c, _)| c == "verify.superseded"),
        "{failed:?}"
    );
    assert_eq!(store(&paths).meta(g(2)).unwrap().verify, None);
    assert_eq!(current(&paths), g(1));
    assert!(audit.0.lock().unwrap().is_empty(), "nothing rolled back");
    assert!(seen.settled.lock().unwrap().is_empty());
}

/// ADR 0007 (#467 review): where the store stood when the verification
/// began cannot be read (here the generations directory cannot be listed,
/// though each file in it can be read), so whether it moved is unknown:
/// nothing is recorded (`verify.read`), and an unknown result rolls
/// nothing back.
#[tokio::test]
async fn an_unreadable_start_mark_records_nothing() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root lists any directory");
        return;
    }
    let f = fixture!();
    let (paths, change) = unverified_change(&f).await;
    let dir = paths.generations_dir();
    let mode = fs::metadata(&dir).unwrap().permissions();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
    let audit = Audit::default();
    let (parts, _) = fake(Vec::new());
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now()).await;
    fs::set_permissions(&dir, mode).unwrap();
    let Some(Verified::Change {
        change: unknown,
        settled: Settled::Unrecovered { failed, .. },
    }) = done
    else {
        panic!("{done:?}");
    };
    assert_eq!(unknown, change);
    assert!(
        failed.failures.iter().any(|(c, _)| c == "verify.read"),
        "{failed:?}"
    );
    assert_eq!(store(&paths).meta(g(2)).unwrap().verify, None);
    assert_eq!(current(&paths), g(2));
    assert!(audit.0.lock().unwrap().is_empty(), "nothing rolled back");
}

/// A change's generation without a verification result is verified once
/// the kernel serves: the checks run (LISA's health among them), nothing
/// reloads (every part just started on it), the result is recorded and the
/// generation settled.
#[tokio::test]
async fn an_unverified_change_is_verified_at_the_start() {
    let f = fixture!();
    let (paths, change) = unverified_change(&f).await;
    let audit = Audit::default();
    let (parts, seen) = fake(Vec::new());
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    let Verified::Change {
        change: verified,
        settled: Settled::Verified(_),
    } = done
    else {
        panic!("{done:?}");
    };
    assert_eq!(verified, change);
    assert!(store(&paths).meta(g(2)).unwrap().verify.unwrap().ok);
    assert_eq!(current(&paths), g(2));
    // Only the rules are read again (what `policy.load` checks): nothing
    // else reloads, every other part just started on it.
    let reloads: Vec<String> = seen
        .reloads
        .lock()
        .unwrap()
        .iter()
        .map(|(_, r)| r.clone())
        .collect();
    assert_eq!(reloads, ["policy"]);
    let checks: Vec<String> = seen
        .checks
        .lock()
        .unwrap()
        .iter()
        .map(|(_, c)| c.clone())
        .collect();
    assert!(checks.contains(&"lisa.health".to_owned()), "{checks:?}");
    assert!(checks.contains(&"policy.load".to_owned()), "{checks:?}");
    assert_eq!(*seen.settled.lock().unwrap(), [g(2)]);
    // Verified once: the next start has nothing to do.
    let (parts, _) = fake(Vec::new());
    assert_eq!(
        verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now()).await,
        None
    );
}

/// One that fails is rolled back to the generation it replaced while it is
/// still current (proposer `system`, `generation.rolled_back`), as `settle`
/// does; the rollback's own verification reloads (it changed what runs).
#[tokio::test]
async fn an_unverified_change_that_fails_at_the_start_is_rolled_back() {
    let f = fixture!();
    let (paths, change) = unverified_change(&f).await;
    let audit = Audit::default();
    let (parts, seen) = fake(vec!["lisa.health"]);
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    let Verified::Change {
        change: failed,
        settled:
            Settled::RolledBack {
                generation,
                failed: v,
                ..
            },
    } = done
    else {
        panic!("{done:?}");
    };
    assert_eq!(failed, change);
    assert_eq!(generation, g(3));
    assert!(v.failures.iter().any(|(c, _)| c == "lisa.health"));
    let store = store(&paths);
    assert!(!store.meta(g(2)).unwrap().verify.unwrap().ok);
    assert_eq!(
        store.meta(g(3)).unwrap().source,
        Source::Rollback { to: g(1) }
    );
    assert_eq!(store.meta(g(3)).unwrap().proposer, "system");
    assert_eq!(current(&paths), g(3));
    let entries = audit.0.lock().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind, "generation.rolled_back");
    assert_eq!(entries[0].change, Some(change));
    // The failed generation only read its rules again (`policy.load`);
    // the rollback's generation reloaded as any activation does.
    assert!(
        seen.reloads
            .lock()
            .unwrap()
            .iter()
            .all(|(n, what)| *n == g(3) || what == "policy")
    );
    assert_eq!(*seen.settled.lock().unwrap(), [g(3)]);
}

/// A factory update that fails is not rolled back: a rollback uses this
/// image's factory layer, so it would make the same content again. Its
/// failed verification is recorded (the person's item) and the context
/// names it.
#[tokio::test]
async fn a_factory_update_that_fails_at_the_start_stays_current() {
    let f = fixture!();
    let (paths, _) = unverified_change(&f).await;
    set_source(&paths, 2, Source::FactoryUpdate {}, None);
    let audit = Audit::default();
    let (parts, seen) = fake(vec!["lisa.health"]);
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    assert!(matches!(done, Verified::FactoryUpdateFailed(_)), "{done:?}");
    assert_eq!(current(&paths), g(2));
    assert!(!store(&paths).meta(g(2)).unwrap().verify.unwrap().ok);
    assert!(audit.0.lock().unwrap().is_empty(), "nothing rolled back");
    assert_eq!(*seen.settled.lock().unwrap(), [g(2)]);
    // Recorded, so not again at the next start.
    let (parts, _) = fake(Vec::new());
    assert_eq!(
        verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now()).await,
        None
    );
    // The person's way out when the overlay is what fails on the new
    // factory layer: `rescue factory-reset --level harness`, a rollback to
    // generation 1 (the factory layer alone). `rollback --last-good` would
    // make the same content again, the update having carried the overlay.
    let reset = andromeda_harness::apply::rollback_leaving_packages(
        &store(&paths),
        &layout(&paths),
        g(1),
        Utc::now(),
    )
    .unwrap();
    assert_eq!(current(&paths), reset.generation);
    assert_eq!(
        store(&paths).manifest(reset.generation).unwrap().entries,
        Vec::new()
    );
}

/// Nothing to verify: generation 1, a verified generation, a rollback's.
#[tokio::test]
async fn only_an_unverified_change_or_factory_update_is_verified_at_the_start() {
    let f = fixture!();
    let paths = started(&f).await;
    let audit = Audit::default();
    let none = |paths: Paths| {
        let audit = audit.clone();
        async move {
            let (parts, seen) = fake(Vec::new());
            let done =
                verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now()).await;
            assert!(seen.checks.lock().unwrap().is_empty());
            done
        }
    };
    assert_eq!(none(paths.clone()).await, None, "generation 1");
    generation_two(&paths);
    assert_eq!(none(paths.clone()).await, None, "verified");
    set_source(&paths, 2, Source::Rollback { to: g(1) }, None);
    assert_eq!(none(paths.clone()).await, None, "a rollback's");
}

// --- the current generation cannot be materialized (F07 §4.1, T08 §4.10) ----

/// F07 §4.1's "current cannot be materialized" (an object missing): the
/// start refuses with `no_usable_generation`, and its fix names the way
/// back, `rescue rollback --last-good`. That rollback (direct mode's
/// `rollback_leaving_packages`) works on the damaged current, and the next
/// start runs the good generation's content (coordinator 2026-12-13: the
/// hint's path proved on a damaged current).
#[tokio::test]
async fn a_current_generation_that_cannot_be_materialized_has_a_way_back() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    let store = store(&paths);
    assert_eq!(store.pointers().unwrap().good, Some(g(1)));
    // Damage generation 2: its harness.toml object, which nothing else has.
    let digest = store
        .manifest(g(2))
        .unwrap()
        .entries
        .iter()
        .find_map(|e| match &e.op {
            andromeda_harness::store::EntryOp::Put { sha256, .. } if e.path == "harness.toml" => {
                Some(sha256.clone())
            }
            _ => None,
        })
        .unwrap();
    fs::remove_file(store.objects().path(&digest)).unwrap();
    // The view the link names is rebuilt at the start: drop it, so the
    // start has to materialize generation 2 again.
    let view = fs::read_link(paths.harness_view()).unwrap();
    let view = if view.is_absolute() {
        view
    } else {
        paths.home().join(view)
    };
    // Views are sealed read-only.
    assert!(
        std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&view)
            .status()
            .unwrap()
            .success()
    );
    fs::remove_dir_all(&view).unwrap();

    let failure = f.boot().await.unwrap_err();
    assert_eq!(failure.code, "no_usable_generation", "{failure:?}");
    assert!(
        failure.fix.contains("rescue rollback --last-good"),
        "{}",
        failure.fix
    );

    // What `rescue rollback --last-good` runs, on the damaged current.
    let back = andromeda_harness::apply::rollback_leaving_packages(
        &store,
        &layout(&paths),
        g(1),
        Utc::now(),
    )
    .unwrap();
    assert_eq!(back.generation, g(3));
    let kernel = f.boot().await.unwrap();
    assert_eq!(current(&paths), g(3));
    assert_eq!(
        store.meta(g(3)).unwrap().source,
        Source::Rollback { to: g(1) }
    );
    kernel.stop("test").await;
}

/// #395 review blocker, with the kernel's real parts: the start's
/// verification of a factory update and of `rescue reset-routes`'s
/// generation (a change's, no classification) runs `policy.load` against
/// the rules really reloaded, and it passes. Adversarial: answering the
/// policy reload without doing it made `policy.load` fail every start,
/// rolling back every reset-routes generation and recording every factory
/// update failed. The other checks (LISA, the routes) are not running here
/// and may fail: only `policy.load` is asserted.
#[tokio::test]
async fn the_start_verifies_policy_load_with_the_real_parts() {
    let f = fixture!();
    let (paths, _) = unverified_change(&f).await;
    set_source(&paths, 2, Source::FactoryUpdate {}, None);
    let kernel = f.boot().await.unwrap();
    let audit = Audit::default();
    let parts = kernel.kernel_parts();
    verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    let policy_load = |n: u64| {
        store(&paths)
            .meta(g(n))
            .unwrap()
            .verify
            .unwrap()
            .checks
            .into_iter()
            .find(|c| c.name == "policy.load")
    };
    assert_eq!(policy_load(2).map(|c| c.ok), Some(true), "factory update");
    kernel.stop("test").await;

    // `rescue reset-routes`: overlaid routes reset, a change of no record.
    let routes = apply_at(
        &paths,
        current(&paths).get(),
        "models/routes.toml",
        "schema = 1\n",
    );
    apply::acknowledge(&layout(&paths), &routes).unwrap();
    set_verify(&paths, current(&paths).get(), true);
    let reset = andromeda_harness::apply::reset_routes(&store(&paths), &layout(&paths), Utc::now())
        .unwrap();
    apply::acknowledge(&layout(&paths), &reset.change).unwrap();
    let made = reset.generation.get();
    assert!(
        store(&paths)
            .meta(reset.generation)
            .unwrap()
            .needs_start_verify()
    );
    let kernel = f.boot().await.unwrap();
    let parts = kernel.kernel_parts();
    verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .unwrap();
    assert_eq!(policy_load(made).map(|c| c.ok), Some(true), "reset-routes");
    kernel.stop("test").await;
}

// --- Release item 17: drift adoption waits for the start's verification ------

/// What T12 installs and `andromeda-init` makes, as `tests/drift.rs` sets it
/// up: the plugin templates and system skills, and `LISA_HOME`.
fn lisa_installed(paths: &Paths) {
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    let factory = paths.defaults_lisa_plugin();
    copy_tree(
        std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../integrations/lisa/plugin"
        )),
        &factory,
    );
    for (name, text) in andromeda_lisa::SYSTEM_SKILLS {
        let dir = factory.join("system-skills").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), text).unwrap();
    }
    fs::create_dir_all(paths.lisa_home()).unwrap();
}

fn audit_data(f: &Fixture, kind: &str) -> Vec<serde_json::Value> {
    records(f, kind)
        .into_iter()
        .map(|r| r["data"].clone())
        .collect()
}

/// `GET /v2/health`'s `generation` (F06 §3.2, #385) and `status`, as an
/// operator sees them.
async fn health(f: &Fixture, router: &axum::Router) -> (serde_json::Value, serde_json::Value) {
    let (status, body) = support::call(router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(status, 200, "{body}");
    (body["generation"].clone(), body["status"].clone())
}

/// `GET /v2/health`'s `drift.adoption_held` and `drift.adoption_held_since`
/// (release item 37), as the viewer sees them: a code and a time, the same
/// for every principal, so the operator's are the same.
async fn hold(f: &Fixture, kernel: &boot::Booted) -> (serde_json::Value, Option<DateTime<Utc>>) {
    let mut seen = Vec::new();
    for router in [
        kernel.control_router(),
        kernel.router_on(andromeda_daemon::peer::ListenerKind::Viewer),
    ] {
        let (status, body) = support::call(&router, f.me + 3, "GET", "/v2/health", "").await;
        assert_eq!(status, 200, "{body}");
        seen.push(body["drift"].clone());
    }
    assert_eq!(seen[0], seen[1], "the viewer's drift is the operator's");
    let since = seen[0]["adoption_held_since"]
        .as_str()
        .map(|t| DateTime::parse_from_rfc3339(t).unwrap().with_timezone(&Utc));
    assert_eq!(
        seen[0]["adoption_held"].is_null(),
        since.is_none(),
        "{}",
        seen[0]
    );
    (seen[0]["adoption_held"].clone(), since)
}

/// Release item 17: P4 (step 13) runs before the start's verification
/// (after steps 13 and 14), which checks the current generation only. Over
/// an image update not verified yet (an unverified factory update), free
/// drift (skill text) is not adopted at P4: an adoption on top would leave
/// the update never verified. The hold is recorded (`verify_pending`).
/// `verify_at_start` then records the update's result, and adoption
/// resumes: the skill text becomes a drift generation on top of the
/// verified update. Health reflects the result both ways (#385): the
/// update's `current_verified` is `null` while it waits, `true` once the
/// start's verification passed; and the hold itself (release item 37):
/// `drift.adoption_held` is `verify_pending` from the round that held the
/// skill text until the round that adopts it, then `null`. These are the
/// kernel's own drift handling (`Booted::drift`), the one health reads.
#[tokio::test]
async fn drift_is_adopted_only_after_the_start_verifies_an_image_update() {
    use andromeda_daemon::health_generation::GENERATION_TTL;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let paths = kernel.paths.clone();
    lisa_installed(&paths);
    let guard = &kernel.drift;
    guard.before_lisa().await.unwrap();
    assert_eq!(hold(&f, &kernel).await, (serde_json::Value::Null, None));
    // An image update, not verified yet: generation 2, a factory update.
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    apply::acknowledge(&layout(&paths), &change).unwrap();
    set_source(&paths, 2, Source::FactoryUpdate {}, None);
    assert!(store(&paths).meta(g(2)).unwrap().needs_start_verify());
    // The kernel names the update throughout, as one started on it does:
    // a verification that passes names nothing new.
    kernel.context.set_generation(g(2), None);
    // Free drift: skill text.
    let skill = paths.lisa_home().join("skills/notes");
    fs::create_dir_all(&skill).unwrap();
    fs::write(skill.join("SKILL.md"), "# notes\n").unwrap();

    guard.before_lisa().await.unwrap();
    assert!(
        audit_data(&f, "drift.adopted").is_empty(),
        "not adopted at P4"
    );
    assert_eq!(current(&paths), g(2), "the update stays current");
    let held: Vec<_> = audit_data(&f, "drift.reverted")
        .into_iter()
        .filter(|r| r["held"] == "adoption")
        .collect();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0]["code"], "verify_pending");
    assert_eq!(held[0]["generation"], 2);
    let (generation, status) = health(&f, &router).await;
    assert_eq!(generation["current"], 2, "{generation}");
    assert_eq!(
        generation["current_verified"],
        serde_json::Value::Null,
        "not verified yet: {generation}"
    );
    assert_eq!(status, "ok", "a hold is not degraded");
    let (code, since) = hold(&f, &kernel).await;
    assert_eq!(code, "verify_pending");
    assert!(since.is_some());

    let audit = Audit::default();
    let (parts, _) = fake(Vec::new());
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .expect("the update is verified at the start");
    assert!(matches!(done, Verified::FactoryUpdate(_)), "{done:?}");
    assert!(
        store(&paths).meta(g(2)).unwrap().verify.unwrap().ok,
        "recorded"
    );
    // The health object is re-read once its TTL is over (#385): the pass
    // shows within it, with the kernel naming the same generation.
    let deadline = std::time::Instant::now() + GENERATION_TTL * 5;
    loop {
        let (generation, _) = health(&f, &router).await;
        assert_eq!(generation["current"], 2, "{generation}");
        if generation["current_verified"] == true {
            break;
        }
        assert_eq!(
            generation["current_verified"],
            serde_json::Value::Null,
            "{generation}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "health never showed the pass: {generation}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // What the drift handling last decided, not a new walk: still held
    // until a round decides again.
    assert_eq!(hold(&f, &kernel).await, (code, since));
    guard.before_lisa().await.unwrap();
    assert_eq!(hold(&f, &kernel).await, (serde_json::Value::Null, None));
    let adopted = audit_data(&f, "drift.adopted");
    assert_eq!(adopted.len(), 1, "adoption resumes: {adopted:?}");
    assert_eq!(adopted[0]["previous"], 2);
    let now = current(&paths);
    assert_eq!(now, g(3));
    assert!(matches!(
        store(&paths).meta(now).unwrap().source,
        Source::Drift {}
    ));
    kernel.stop("test").await;
}

/// Release item 17: the hold looks through drift adoptions already on top
/// (made before this build, or caught up by step 8): over generation 3, a
/// drift adoption on an image update (generation 2) not verified yet, drift
/// is held for generation 2; once 2's verification is recorded, it is not.
#[tokio::test]
async fn the_hold_looks_through_drift_adoptions_to_the_generation_in_force() {
    use andromeda_daemon::drift::{AdoptionHeld, VERIFY_PENDING, adoption_held};
    let f = fixture!();
    let paths = started(&f).await;
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    apply::acknowledge(&layout(&paths), &change).unwrap();
    set_source(&paths, 2, Source::FactoryUpdate {}, None);
    let change = apply_unacknowledged(&paths, 2, "schema = 1\n# three\n");
    apply::acknowledge(&layout(&paths), &change).unwrap();
    set_source(&paths, 3, Source::Drift {}, None);
    assert_eq!(current(&paths), g(3));
    assert_eq!(
        adoption_held(&store(&paths)).unwrap(),
        Some(AdoptionHeld {
            code: VERIFY_PENDING,
            generation: g(2),
        })
    );
    set_verify(&paths, 2, true);
    assert_eq!(adoption_held(&store(&paths)).unwrap(), None);
}

/// Release item 17 (fail closed): a factory update whose verification at
/// the start recorded a failure stays current, for a person; free drift is
/// not adopted on top of it (`current_unverified`: #385's `failed_in_force`
/// holds a failed generation of any source), scan after scan. The hold is
/// recorded once per reason: `verify_pending` while the update waits, then
/// `current_unverified` once its verification failed (#436 review).
/// Health shows the failure (#385): `current_verified: false`, `degraded`;
/// and the hold (release item 37): `drift.adoption_held` goes from
/// `verify_pending` to `current_unverified`, a new hold with a new
/// `adoption_held_since` that later rounds keep.
#[tokio::test]
async fn drift_is_never_adopted_over_a_factory_update_that_failed() {
    use andromeda_daemon::health_generation::GENERATION_TTL;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let paths = kernel.paths.clone();
    lisa_installed(&paths);
    let guard = &kernel.drift;
    guard.before_lisa().await.unwrap();
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    apply::acknowledge(&layout(&paths), &change).unwrap();
    set_source(&paths, 2, Source::FactoryUpdate {}, None);
    let skill = paths.lisa_home().join("skills/notes");
    fs::create_dir_all(&skill).unwrap();
    fs::write(skill.join("SKILL.md"), "# notes\n").unwrap();
    guard.before_lisa().await.unwrap();
    let (code, pending) = hold(&f, &kernel).await;
    assert_eq!(code, "verify_pending");
    let audit = Audit::default();
    let (parts, _) = fake(vec!["lisa.health"]);
    let done = verify_at_start(&settle_for(&paths, &audit), &parts, &paths, Utc::now())
        .await
        .expect("verified at the start");
    assert!(matches!(done, Verified::FactoryUpdateFailed(_)), "{done:?}");

    let mut failed_since = Vec::new();
    for _ in 0..2 {
        guard.before_lisa().await.unwrap();
        assert!(audit_data(&f, "drift.adopted").is_empty(), "never adopted");
        assert_eq!(current(&paths), g(2), "the failed update stays current");
        let (code, since) = hold(&f, &kernel).await;
        assert_eq!(code, "current_unverified");
        failed_since.push(since.unwrap());
    }
    assert!(failed_since[0] >= pending.unwrap(), "a new hold");
    assert_eq!(failed_since[0], failed_since[1], "the same hold");
    let held: Vec<_> = audit_data(&f, "drift.reverted")
        .into_iter()
        .filter(|r| r["held"] == "adoption")
        .collect();
    assert_eq!(held.len(), 2, "once per reason: {held:?}");
    assert_eq!(held[0]["code"], "verify_pending");
    assert_eq!(held[1]["code"], "current_unverified");
    assert!(held.iter().all(|h| h["generation"] == 2), "{held:?}");
    // The health object is re-read once its TTL is over (#385); the hold
    // checks above read health while the update still waited.
    let deadline = std::time::Instant::now() + GENERATION_TTL * 5;
    let (generation, status) = loop {
        let (generation, status) = health(&f, &router).await;
        assert_eq!(generation["current"], 2, "{generation}");
        if generation["current_verified"] == false {
            break (generation, status);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "health never showed the failure: {generation}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(generation["current_verified"], false, "{generation}");
    assert_eq!(status, "degraded");
    kernel.stop("test").await;
}

/// #436 review: a change's generation waiting for the start's verification
/// (a recovered activation) holds adoption as an image update does, until
/// its result is recorded.
#[tokio::test]
async fn a_change_waiting_for_the_starts_verification_holds_adoption() {
    use andromeda_daemon::drift::{AdoptionHeld, VERIFY_PENDING, adoption_held};
    let f = fixture!();
    let (paths, _) = unverified_change(&f).await;
    assert!(matches!(
        store(&paths).meta(g(2)).unwrap().source,
        Source::Change { .. }
    ));
    assert_eq!(
        adoption_held(&store(&paths)).unwrap(),
        Some(AdoptionHeld {
            code: VERIFY_PENDING,
            generation: g(2),
        })
    );
    set_verify(&paths, 2, true);
    assert_eq!(adoption_held(&store(&paths)).unwrap(), None);
}

/// #436 review (ADR 0007, fail closed): a chain of drift generations longer
/// than the walks read never reads as "nothing in force", which would
/// adopt: both walks fail, and a failure holds the adoption (`may_adopt`).
/// One generation shorter, the walk reaches the factory generation.
#[tokio::test]
async fn a_drift_chain_past_the_walk_bound_holds() {
    use andromeda_daemon::drift::{DRIFT_WALK_LIMIT, adoption_held, failed_in_force};
    let f = fixture!();
    let paths = started(&f).await;
    let dir = paths.generations_dir();
    let first: Meta =
        serde_json::from_slice(&fs::read(dir.join("000001/meta.json")).unwrap()).unwrap();
    let top = DRIFT_WALK_LIMIT as u64 + 1;
    for n in 2..=top {
        let mut meta = first.clone();
        meta.generation = g(n);
        meta.parent = Some(g(n - 1));
        meta.source = Source::Drift {};
        meta.classification = None;
        meta.verify = None;
        let at = dir.join(format!("{n:06}"));
        fs::create_dir(&at).unwrap();
        fs::write(at.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
    }
    fs::write(dir.join("current"), format!("{top}\n")).unwrap();
    let error = adoption_held(&store(&paths)).unwrap_err();
    assert!(
        error.contains("drift generations on top of each other"),
        "{error}"
    );
    assert!(failed_in_force(&store(&paths)).is_err());
    fs::write(dir.join("current"), format!("{}\n", top - 1)).unwrap();
    assert_eq!(adoption_held(&store(&paths)).unwrap(), None);
    assert_eq!(failed_in_force(&store(&paths)).unwrap(), None);
}

// --- egress: a generation tool's facts for its runs (T06 §4.9.3) --------------

/// `andromedad`'s tool lookup (egress wiring part 3): the link path of a
/// current generation's exposed command tool gives its manifest's hosts in
/// the allowlist's form, the entry inside the generation's sealed view, and
/// its argv; any other path is not a tool. Adversarial: a sealed path
/// outside `harness.d`, or hosts not the manifest's, would let a run reach
/// what no person approved.
#[tokio::test]
async fn the_kernel_looks_a_tool_up_by_its_entry() {
    use andromeda_executor::ToolLookup as _;
    let f = fixture!();
    let paths = started(&f).await;
    let tool = "schema = 1\nname = \"hello\"\ndescription = \"Say hello\"\nexpose_to_harness = true\n\n\
        [entry]\ntype = \"command\"\nargv = [\"run.sh\", \"--quiet\"]\n\n[input]\nschema = \"schema/input.json\"\n\n\
        [requires]\nprofile = \"workspace\"\nnetwork = [\"api.example.test\", \".cdn.example.test\"]\n\n\
        [limits]\nwall_seconds = 60\nmemory_bytes = 268435456\noutput_bytes = 1048576\n";
    let first = apply_ops(
        &paths,
        1,
        &json!([
            {"op": "put", "domain": "andromeda", "path": "tools/hello/tool.toml", "mode": "0644",
             "content_b64": b64(tool.as_bytes())},
            {"op": "put", "domain": "andromeda", "path": "tools/hello/run.sh", "mode": "0755",
             "content_b64": b64(b"#!/bin/sh\necho hello\n")},
            {"op": "put", "domain": "andromeda", "path": "tools/hello/schema/input.json", "mode": "0644",
             "content_b64": b64(b"{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}\n")},
        ]),
    );
    let lookup = andromeda_daemon::executor::KernelTools::new(paths.clone());
    let entry = paths.harness_view().join("tools/hello/run.sh");
    let found = lookup.tool(&entry, g(2)).unwrap().unwrap();
    assert_eq!(found.cwd, paths.workspace());
    let mut hosts = found.hosts.clone();
    hosts.sort();
    assert_eq!(hosts, [".cdn.example.test", "api.example.test"]);
    assert_eq!(found.argv, ["run.sh", "--quiet"]);
    assert!(
        found.sealed_program.starts_with(paths.harness_views_dir()),
        "{}",
        found.sealed_program.display()
    );
    assert!(found.sealed_program.ends_with("tools/hello/run.sh"));
    assert!(found.sealed_program.is_file());
    // Not a tool's entry: another file of it, a path elsewhere.
    for other in [
        paths.harness_view().join("tools/hello/schema/input.json"),
        paths.workspace().join("run.sh"),
    ] {
        assert_eq!(
            lookup.tool(&other, g(2)).unwrap(),
            None,
            "{}",
            other.display()
        );
    }
    apply::acknowledge(&layout(&paths), &first).unwrap();
    // The generation the execution was authorized in, not the store's
    // current one (#402 review): generation 3 drops the tool; looked up in
    // 2 it is still 2's, in 3 it is none.
    apply_ops(
        &paths,
        2,
        &json!([{"op": "delete", "domain": "andromeda", "path": "tools/hello/tool.toml"}]),
    );
    assert_eq!(lookup.tool(&entry, g(2)).unwrap(), Some(found));
    assert_eq!(lookup.tool(&entry, g(3)).unwrap(), None);
}
