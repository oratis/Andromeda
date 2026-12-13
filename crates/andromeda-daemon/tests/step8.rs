//! Startup step 8's recovery decisions (F07 §4.1): an interrupted apply
//! settled before anything reads the LISA tree, and the boot counter with
//! its fallback to `good`.

#![allow(clippy::unwrap_used)]

mod support;

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use andromeda_core::{ChangeId, GenerationId, Paths, SessionId};
use andromeda_daemon::boot;
use andromeda_daemon::safe_mode::{Earlier, Outcome, Rollback};
use andromeda_daemon::start_recovery::{
    BootCount, FALLBACK_AFTER, FallbackResult, INTERRUPTED, read, settled,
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

/// F07 §4.1, #340: an activation switched but never verified (a crash
/// before `settle` recorded a result) is recorded, its verification is
/// marked failed (`interrupted`), and the generation it replaced comes
/// back before step 9, proposed by `system`; no journal is left.
/// Adversarial: acknowledging it as it is would run an unverified
/// generation.
#[tokio::test]
async fn an_unverified_activation_found_at_the_start_is_rolled_back() {
    let f = fixture!();
    let paths = started(&f).await;
    let change = apply_unacknowledged(&paths, 1, "schema = 1\n# two\n");
    assert_eq!((current(&paths), journals(&paths)), (g(2), 1));

    let kernel = f.boot().await.unwrap();
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    kernel.stop("test").await;
    assert_eq!(current(&paths), g(3));
    assert_eq!(snapshot.generation, g(3), "steps 9 on run the rollback");
    assert_eq!(journals(&paths), 0);
    let store = store(&paths);
    let back = store.meta(g(3)).unwrap();
    assert_eq!(back.source, Source::Rollback { to: g(1) });
    assert_eq!(back.proposer, "system");
    let verify = store.meta(g(2)).unwrap().verify.unwrap();
    assert!(!verify.ok);
    assert_eq!(verify.checks[0].name, INTERRUPTED);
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
    let rolled = records(&f, "generation.rolled_back");
    assert_eq!(rolled.len(), 1);
    assert_eq!(rolled[0]["data"]["reason"], "unverified_at_start");
    assert_eq!(rolled[0]["data"]["to"], 1);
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

    f.boot().await.unwrap().stop("test").await;
    assert_eq!(current(&paths), g(3));
    let rolled = records(&f, "generation.rolled_back");
    assert_eq!(
        rolled.last().unwrap()["data"]["reason"],
        "verification_failed"
    );

    // Generation 3 is the rollback; it failed its own verification. It
    // stays: undoing the way back would only go round.
    set_verify(&paths, 3, false);
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(current(&paths), g(3));
    assert_eq!(records(&f, "generation.rolled_back").len(), rolled.len());
}

/// An apply interrupted after its package step ran is undone, but the
/// packages are not (the executor starts after step 8): its journal stays,
/// the only record of what may be installed, and the start goes on.
/// Adversarial: undoing nothing and dropping the journal would forget the
/// packages.
#[tokio::test]
async fn an_interrupted_package_run_keeps_its_journal() {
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

    f.boot().await.unwrap().stop("test").await;
    assert_eq!(current(&paths), g(1));
    assert_eq!(journals(&paths), 1, "the packages are still to undo");
}

/// A rollback to generation 1 as T08-11's makes one: a new generation
/// (source `rollback`), current and materialized. Counts its calls and
/// answers `answer` (or `Verified`).
struct ToGood {
    paths: Paths,
    calls: AtomicUsize,
    earlier: Mutex<Vec<(GenerationId, Earlier)>>,
    needs_person: bool,
}

impl ToGood {
    fn new(paths: &Paths, needs_person: bool) -> Self {
        Self {
            paths: paths.clone(),
            calls: AtomicUsize::new(0),
            earlier: Mutex::new(Vec::new()),
            needs_person,
        }
    }
}

impl Rollback for ToGood {
    fn roll_back(&self, to: GenerationId, earlier: Earlier) -> BoxFut<'_, Result<Outcome, String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.earlier.lock().unwrap().push((to, earlier));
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
        Box::pin(async move {
            Ok(Outcome::Verified {
                generation,
                lisa_health: false,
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

/// F07 §4.1: the same generation started [`FALLBACK_AFTER`] times without
/// settling falls back to `good` through the start's rollback port, before
/// step 9; the new current generation starts its own count, and the
/// attempt is recorded. Adversarial: not counting, or not asking the port,
/// leaves the kernel on generation 2.
#[tokio::test]
async fn unsettled_starts_fall_back_to_good() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER - 1);
    // One more start below the threshold does not fall back.
    let below = ToGood::new(&paths, false);
    boot::boot_with(&f.config, f.env_as(f.me), &below)
        .await
        .unwrap()
        .stop("test")
        .await;
    assert_eq!(below.calls.load(Ordering::SeqCst), 0);
    assert_eq!(count(&paths).attempts, FALLBACK_AFTER);

    let rollback = ToGood::new(&paths, false);
    let kernel = boot::boot_with(&f.config, f.env_as(f.me), &rollback)
        .await
        .unwrap();
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    kernel.stop("test").await;
    assert_eq!(rollback.calls.load(Ordering::SeqCst), 1);
    let (to, earlier) = rollback.earlier.lock().unwrap()[0];
    assert_eq!(to, g(1));
    assert_eq!((earlier.attempted_for, earlier.failed), (None, false));
    assert_eq!(snapshot.generation, g(3), "steps 9 on run good's content");
    let file = count(&paths);
    assert_eq!((file.generation, file.attempts), (3, 1));
    let attempt = file.fallback.unwrap();
    assert_eq!(
        (
            attempt.attempted_for,
            attempt.to,
            attempt.result,
            attempt.generation
        ),
        (2, 1, FallbackResult::RolledBack, Some(3))
    );
}

/// A fallback T08-11 leaves to a person (the production gate asks first)
/// changes nothing, is recorded with its reason, and is never tried again
/// for that generation; the starts go on counting.
#[tokio::test]
async fn a_fallback_that_needs_a_person_is_not_tried_again() {
    let f = fixture!();
    let paths = started(&f).await;
    generation_two(&paths);
    set_count(&paths, 2, FALLBACK_AFTER);
    let asking = ToGood::new(&paths, true);
    boot::boot_with(&f.config, f.env_as(f.me), &asking)
        .await
        .unwrap()
        .stop("test")
        .await;
    assert_eq!(asking.calls.load(Ordering::SeqCst), 1);
    assert_eq!(current(&paths), g(2));
    let file = count(&paths);
    assert_eq!((file.generation, file.attempts), (2, FALLBACK_AFTER + 1));
    let attempt = file.fallback.unwrap();
    assert_eq!(attempt.result, FallbackResult::NeedsPerson);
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
    assert_eq!(count(&paths).attempts, FALLBACK_AFTER + 2);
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
