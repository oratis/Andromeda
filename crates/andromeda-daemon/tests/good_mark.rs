//! Release item 50: the automatic "good" mark (T08 §4.10, F07 §3.2),
//! with a clock the tests pass.

#![cfg(unix)]

mod support;

use andromeda_core::GenerationId;
use andromeda_daemon::boot::Booted;
use andromeda_daemon::good_mark::{Facts, GoodMark, Observer, Tick};
use andromeda_harness::store::{GenerationStore, Source, VerifyCheck, VerifyResult};
use chrono::{DateTime, Duration, TimeZone as _, Utc};
use serde_json::Value;
use support::Fixture;
use tokio::time::Instant;

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 14, 9, 0, 0).unwrap()
}

fn minutes(n: i64) -> Duration {
    Duration::minutes(n)
}

/// The monotonic clock `n` minutes after a fixed start.
fn mono(n: i64) -> Instant {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(std::time::Instant::now);
    Instant::from_std(base) + minutes(n).to_std().unwrap()
}

/// Both clocks `n` minutes after `t0()`.
fn at(n: i64) -> (DateTime<Utc>, Instant) {
    (t0() + minutes(n), mono(n))
}

/// Every condition holds for generation 2.
fn healthy() -> Facts {
    Facts {
        current: g(2),
        marked_good: false,
        tainted: false,
        current_verified: Some(true),
        status: "ok",
        journal_pending: false,
        services_started: true,
        critical_failed: false,
        critical_ready: true,
        critical_starts: 1,
    }
}

// --- the decision -------------------------------------------------------

/// Healthy for the whole window (30 minutes here): due, counted from the
/// first healthy look; not a minute before.
#[test]
fn a_generation_healthy_for_the_window_is_due() {
    let mut o = Observer::default();
    let window = minutes(30);
    assert_eq!(
        o.tick(&healthy(), t0(), mono(0), window),
        Tick::Watching {
            generation: g(2),
            since: t0(),
            until: t0() + window,
        }
    );
    assert!(matches!(
        o.tick(&healthy(), t0() + minutes(29), mono(29), window),
        Tick::Watching { .. }
    ));
    assert_eq!(
        o.tick(&healthy(), t0() + minutes(30), mono(30), window),
        Tick::Due {
            generation: g(2),
            since: t0(),
        }
    );
}

/// Each condition that fails starts the window again: unverified
/// (`null` or `false`), any status but `ok` (degraded, safe mode, stopped,
/// the audit log unwritable), a pending journal, a critical service
/// `Failed` (a crash loop). Healthy again, the window counts from then.
#[test]
fn any_condition_failing_starts_the_window_again() {
    let window = minutes(30);
    let cases: Vec<(&str, Facts)> = vec![
        (
            "not_verified",
            Facts {
                current_verified: None,
                ..healthy()
            },
        ),
        (
            "not_verified",
            Facts {
                current_verified: Some(false),
                ..healthy()
            },
        ),
        (
            "degraded",
            Facts {
                status: "degraded",
                ..healthy()
            },
        ),
        (
            "safe_mode",
            Facts {
                status: "safe_mode",
                ..healthy()
            },
        ),
        (
            "stopped",
            Facts {
                status: "stopped",
                ..healthy()
            },
        ),
        (
            "audit_unwritable",
            Facts {
                status: "audit_unwritable",
                ..healthy()
            },
        ),
        (
            "journal_pending",
            Facts {
                journal_pending: true,
                ..healthy()
            },
        ),
        (
            "services_not_started",
            Facts {
                services_started: false,
                critical_ready: false,
                ..healthy()
            },
        ),
        (
            "critical_failed",
            Facts {
                critical_failed: true,
                critical_ready: false,
                ..healthy()
            },
        ),
        (
            "critical_not_ready",
            Facts {
                critical_ready: false,
                ..healthy()
            },
        ),
    ];
    for (why, broken) in cases {
        let mut o = Observer::default();
        o.tick(&healthy(), t0(), mono(0), window);
        assert_eq!(
            o.tick(&broken, t0() + minutes(20), mono(20), window),
            Tick::Interrupted(why),
            "{broken:?}"
        );
        assert_eq!(
            o.tick(&broken, t0() + minutes(40), mono(40), window),
            Tick::Interrupted(why),
            "never due while {why}"
        );
        assert_eq!(
            o.tick(&healthy(), t0() + minutes(41), mono(41), window),
            Tick::Watching {
                generation: g(2),
                since: t0() + minutes(41),
                until: t0() + minutes(71),
            },
            "after {why} the window starts again"
        );
    }
}

/// The window is measured on the monotonic clock: the wall clock jumping
/// an hour ahead (a suspend, an NTP step) is not healthy time, and the
/// record's dates still come from the wall clock. A window counted only
/// on the monotonic clock comes due on it.
#[test]
fn a_wall_clock_jump_is_not_healthy_time() {
    let window = minutes(30);
    let mut o = Observer::default();
    o.tick(&healthy(), t0(), mono(0), window);
    assert!(matches!(
        o.tick(&healthy(), t0() + minutes(60), mono(1), window),
        Tick::Watching { since, .. } if since == t0()
    ));
    assert_eq!(
        o.tick(&healthy(), t0() + minutes(61), mono(30), window),
        Tick::Due {
            generation: g(2),
            since: t0(),
        }
    );
}

/// #475 re-review: a critical service that started again between two
/// looks (its `ready_at` changed, so the digest did) interrupts the window,
/// however quickly it came back: `critical_restarted`. The window then
/// counts from the next look, so it is not due at the old `since + window`.
#[test]
fn a_critical_restart_between_looks_starts_the_window_again() {
    let window = minutes(30);
    let mut o = Observer::default();
    o.tick(&healthy(), t0(), mono(0), window);
    let restarted = Facts {
        critical_starts: 2,
        ..healthy()
    };
    assert_eq!(
        o.tick(&restarted, t0() + minutes(10), mono(10), window),
        Tick::Interrupted("critical_restarted")
    );
    assert_eq!(
        o.tick(&restarted, t0() + minutes(30), mono(30), window),
        Tick::Watching {
            generation: g(2),
            since: t0() + minutes(30),
            until: t0() + minutes(60),
        },
        "not due at the old since + window"
    );
    assert!(matches!(
        o.tick(&restarted, t0() + minutes(60), mono(60), window),
        Tick::Due { since, .. } if since == t0() + minutes(30)
    ));
}

/// The digest of the critical services' starts: the same set in any
/// order is the same; another `ready_at`, or a service added or removed,
/// is not.
#[test]
fn the_critical_starts_digest_changes_with_any_start_or_the_set() {
    use andromeda_daemon::good_mark::critical_starts;
    let (a, b) = (Some(t0()), Some(t0() + minutes(1)));
    let base = critical_starts([("lisa", a), ("web", b)]);
    assert_eq!(base, critical_starts([("web", b), ("lisa", a)]));
    assert_ne!(base, critical_starts([("lisa", b), ("web", b)]));
    assert_ne!(base, critical_starts([("lisa", a)]));
    assert_ne!(
        base,
        critical_starts([("lisa", a), ("web", b), ("db", None)])
    );
}

/// Another current generation starts its own window; one marked good
/// already is left as it is.
#[test]
fn another_current_or_a_mark_already_made_is_not_carried_over() {
    let window = minutes(30);
    let mut o = Observer::default();
    o.tick(&healthy(), t0(), mono(0), window);
    let three = Facts {
        current: g(3),
        ..healthy()
    };
    assert_eq!(
        o.tick(&three, t0() + minutes(31), mono(31), window),
        Tick::Watching {
            generation: g(3),
            since: t0() + minutes(31),
            until: t0() + minutes(61),
        }
    );
    let marked = Facts {
        marked_good: true,
        ..healthy()
    };
    assert_eq!(
        o.tick(&marked, t0() + minutes(90), mono(90), window),
        Tick::Good
    );
}

// --- through a booted kernel ----------------------------------------------

/// Generation `n`, current, its verification recorded as `verified`.
fn current(k: &Booted, n: u64, verified: Option<bool>) {
    use andromeda_harness::store::{Manifest, Meta};
    let store = store(k);
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(n),
        factory_digest: store.manifest(g(1)).unwrap().factory_digest,
        entries: Vec::new(),
    };
    let meta = Meta {
        generation: g(n),
        parent: Some(g(n - 1)),
        created_at: Utc::now(),
        source: Source::Change {
            change: andromeda_core::ChangeId::new(),
        },
        proposer: "operator".into(),
        session: None,
        tainted: true,
        classification: None,
        title: format!("generation {n}"),
        verify: verified.map(|ok| VerifyResult {
            ok,
            checks: vec![VerifyCheck {
                name: "policy.load".into(),
                ok,
                ms: 3,
                skipped: None,
            }],
        }),
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
    drop(lock);
    k.context.set_generation(g(n), None);
}

fn store(k: &Booted) -> GenerationStore {
    GenerationStore::open(&k.paths.generations_dir()).unwrap()
}

fn marks(f: &Fixture) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|e| e["kind"] == "generation.marked_good")
        .collect()
}

/// What the kernel finds is what `GET /v2/health` and the store say: the
/// current generation, its recorded verification and review flag, the
/// status health answers, and a pending journal once one is there. With no
/// services started (this fixture starts none) its looks never run the
/// window: `services_not_started`, however long. The kernel-level case
/// that marks after the window is in `tests/e2e_apply.rs`, where `lisa`
/// really reports `Ready`.
#[tokio::test]
async fn the_kernel_looks_where_health_and_the_store_look() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let facts = k.good_facts().await.unwrap();
    assert_eq!(facts.current, g(2));
    assert_eq!(facts.current_verified, Some(true));
    assert!(facts.tainted);
    assert!(!facts.marked_good);
    assert!(!facts.journal_pending);
    assert!(!facts.critical_failed);
    assert!(!facts.services_started);
    let router = k.control_router();
    let (_, health) = support::call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(facts.status, health["status"], "{health}");
    assert_eq!(facts.status, "ok");
    // A pending journal: seen, and the window does not run.
    let dir = k
        .paths
        .changes_dir()
        .join(andromeda_core::ChangeId::new().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(andromeda_harness::apply::JOURNAL), b"{}").unwrap();
    assert!(k.good_facts().await.unwrap().journal_pending);
    assert_eq!(
        k.observe_good(at(0)).await.unwrap(),
        Tick::Interrupted("journal_pending")
    );
    std::fs::remove_dir_all(&dir).unwrap();
    // No services started: never healthy, never marked.
    let facts = k.good_facts().await.unwrap();
    assert!(
        !facts.services_started && !facts.critical_ready,
        "{facts:?}"
    );
    for when in [at(0), at(30), at(90)] {
        assert_eq!(
            k.observe_good(when).await.unwrap(),
            Tick::Interrupted("services_not_started")
        );
    }
    assert_eq!(store(&k).pointers().unwrap().good, Some(g(1)));
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    k.stop("test").await;
}

/// Due: `generation.marked_good` is audited (`by: "system"`, not
/// reviewed, the observed window), then `good` moves to it with
/// `marked_good_at`, its review flag kept (only a person clears it). The
/// next look leaves it.
#[tokio::test]
async fn a_due_generation_is_audited_then_marked_good_keeping_its_review_flag() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let facts = Facts {
        status: "ok",
        // The fixture starts no services: these looks pass the
        // facts, so they stand in.
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    let window = minutes(30);
    let store = store(&k);
    assert!(matches!(
        k.good_mark
            .observe(facts, at(0), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Watching { .. }
    ));
    assert_eq!(store.pointers().unwrap().good, Some(g(1)));
    assert_eq!(
        k.good_mark
            .observe(facts, at(30), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Due {
            generation: g(2),
            since: t0(),
        }
    );
    assert_eq!(store.pointers().unwrap().good, Some(g(2)));
    let meta = store.meta(g(2)).unwrap();
    assert_eq!(meta.marked_good_at, Some(t0() + window));
    assert!(meta.tainted, "the review flag stays for a person");
    let marks = marks(&f);
    assert_eq!(marks.len(), 1, "{marks:?}");
    let data = &marks[0]["data"];
    assert_eq!(data["by"], "system", "{data}");
    assert_eq!(data["reviewed"], false);
    assert_eq!(data["was_tainted"], true);
    assert_eq!(data["verified"], true);
    assert_eq!(data["window_minutes"], 30);
    assert_eq!(
        data["observed_since"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        t0()
    );
    // Marked: the next look leaves it, and records nothing more.
    let facts = Facts {
        status: "ok",
        // The fixture starts no services: these looks pass the
        // facts, so they stand in.
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    assert!(facts.marked_good);
    assert_eq!(
        k.good_mark
            .observe(facts, at(90), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Good
    );
    assert_eq!(
        f.audit()
            .iter()
            .filter(|e| e["kind"] == "generation.marked_good")
            .count(),
        1
    );
    k.stop("test").await;
}

/// A restart of andromedad starts the window again: a new run's observer
/// has seen nothing, so half an hour before it does not count.
#[tokio::test]
async fn a_restart_starts_the_window_again() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let facts = Facts {
        status: "ok",
        // The fixture starts no services: these looks pass the
        // facts, so they stand in.
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    let window = minutes(30);
    let store = store(&k);
    k.good_mark
        .observe(facts, at(0), window, &store, &k.audit)
        .await
        .unwrap();
    let after_restart = GoodMark::default();
    assert!(matches!(
        after_restart
            .observe(facts, at(31), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Watching { since, .. } if since == t0() + minutes(31)
    ));
    assert_eq!(store.pointers().unwrap().good, Some(g(1)));
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    k.stop("test").await;
}

/// A person's mark still works and is never undone: a generation marked
/// by hand is left as it is, and an automatic mark of an older generation
/// does not move `good` back from a newer one.
#[tokio::test]
async fn a_manual_mark_stands_and_good_never_moves_back() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let store = store(&k);
    let window = minutes(30);
    // By hand first: nothing for the observer to do.
    andromeda_harness::apply::mark_good(&store, g(2), t0()).unwrap();
    let facts = Facts {
        status: "ok",
        // The fixture starts no services: these looks pass the
        // facts, so they stand in.
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    assert_eq!(
        k.good_mark
            .observe(facts, at(60), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Good
    );
    assert_eq!(store.meta(g(2)).unwrap().marked_good_at, Some(t0()));
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    // A newer generation marked good by hand, an older one current: its
    // automatic mark leaves `good` where the person put it.
    current(&k, 3, Some(true));
    current(&k, 4, Some(true));
    andromeda_harness::apply::mark_good(&store, g(4), t0()).unwrap();
    {
        let lock = store.lock().unwrap();
        store.set_current(&lock, g(3)).unwrap();
    }
    k.context.set_generation(g(3), None);
    let facts = Facts {
        status: "ok",
        // The fixture starts no services: these looks pass the
        // facts, so they stand in.
        services_started: true,
        critical_ready: true,
        current_verified: Some(true),
        ..k.good_facts().await.unwrap()
    };
    assert_eq!(facts.current, g(3));
    k.good_mark
        .observe(facts, at(0), window, &store, &k.audit)
        .await
        .unwrap();
    assert!(matches!(
        k.good_mark
            .observe(facts, at(30), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Due { .. }
    ));
    assert!(store.meta(g(3)).unwrap().marked_good_at.is_some());
    assert_eq!(store.pointers().unwrap().good, Some(g(4)), "not moved back");
    k.stop("test").await;
}

/// `lisa`'s preflight fails: it is `Failed` at once (T11 §4.2.4 P1).
struct FailingPreflight;

impl andromeda_daemon::start::LisaPreflight for FailingPreflight {
    fn check(
        &self,
        _: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Err("preflight P1: no LISA here".to_owned()) })
    }
}

/// Nothing is spawned in these tests.
struct NeverSpawns;

impl andromeda_daemon::supervisor::Launch for NeverSpawns {
    fn spawn(
        &self,
        _: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        Box::pin(async { Err("not spawned in this test".to_owned()) })
    }
}

/// A critical service `Failed` (here `lisa`, failed at its preflight, which
/// is not a crash loop, so not safe mode either): the kernel sees it and
/// its looks never mark, however long it waits.
#[tokio::test]
async fn a_failed_critical_service_keeps_the_window_from_running() {
    let Some(f) = Fixture::new() else { return };
    let mut k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    k.lisa_preflight = std::sync::Arc::new(FailingPreflight);
    k.start_services_with(Some(std::sync::Arc::new(NeverSpawns) as _));
    let supervisor = k.supervisor.clone().unwrap();
    for _ in 0..500 {
        let failed = supervisor.status().into_iter().any(|s| {
            s.name == "lisa" && s.state == andromeda_daemon::supervisor::ServiceState::Failed
        });
        if failed {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let facts = k.good_facts().await.unwrap();
    assert!(facts.critical_failed, "{facts:?}");
    for when in [at(0), at(30), at(90)] {
        assert_eq!(
            k.observe_good(when).await.unwrap(),
            Tick::Interrupted("critical_failed")
        );
    }
    assert_eq!(store(&k).pointers().unwrap().good, Some(g(1)));
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    k.stop("test").await;
}

/// Health `degraded` (here: the executor service not open, F06 §3.2): the
/// kernel's looks read the status health answers and never mark.
#[tokio::test]
async fn a_degraded_kernel_never_marks() {
    let Some(f) = Fixture::new() else { return };
    let mut k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    k.executor = None;
    let router = k.control_router();
    let (_, health) = support::call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "degraded", "{health}");
    assert_eq!(k.good_facts().await.unwrap().status, "degraded");
    for when in [at(0), at(30), at(90)] {
        assert_eq!(
            k.observe_good(when).await.unwrap(),
            Tick::Interrupted("degraded")
        );
    }
    assert_eq!(store(&k).pointers().unwrap().good, Some(g(1)));
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    k.stop("test").await;
}

/// Generation `n` written and made current in `store` (not the kernel's
/// context): what an activation's switch leaves.
fn switched(store: &GenerationStore, n: u64) {
    use andromeda_harness::store::{Manifest, Meta};
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(n),
        factory_digest: store.manifest(g(1)).unwrap().factory_digest,
        entries: Vec::new(),
    };
    let meta = Meta {
        generation: g(n),
        parent: Some(g(n - 1)),
        created_at: Utc::now(),
        source: Source::Change {
            change: andromeda_core::ChangeId::new(),
        },
        proposer: "operator".into(),
        session: None,
        tainted: false,
        classification: None,
        title: format!("generation {n}"),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
}

/// #475 review, B1: the look decided on generation 2, but 3 is current by
/// the time it is due. Read again before the record, so nothing is
/// recorded and nothing marked: `Skipped`, `good` unmoved, and the window
/// starts again.
#[tokio::test]
async fn a_generation_no_longer_current_when_due_is_skipped_unrecorded() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let facts = Facts {
        status: "ok",
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    assert_eq!(facts.current, g(2));
    let window = minutes(30);
    let store = store(&k);
    k.good_mark
        .observe(facts, at(0), window, &store, &k.audit)
        .await
        .unwrap();
    current(&k, 3, Some(true));
    assert_eq!(
        k.good_mark
            .observe(facts, at(30), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Skipped {
            generation: g(2),
            current: Some(g(3)),
            audited: false,
        }
    );
    assert_eq!(store.meta(g(2)).unwrap().marked_good_at, None);
    assert_eq!(store.pointers().unwrap().good, Some(g(1)), "good unmoved");
    assert_eq!(marks(&f).len(), 0, "nothing recorded");
    // The window starts again.
    assert!(matches!(
        k.good_mark
            .observe(facts, at(31), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Watching { since, .. } if since == t0() + minutes(31)
    ));
    k.stop("test").await;
}

/// #475 review, B1: the current generation moves between the record and
/// the mark (here an activation's switch to generation 3, made in the
/// seam). T08-11's `mark_observed_if_current` checks under the store's
/// lock, so 2 gets no `marked_good_at` and `good` stays; the record stands
/// for a mark that was not made (audit first), and the warning path is
/// taken: `Skipped` with `audited: true`.
#[tokio::test]
async fn a_generation_replaced_after_the_record_is_not_marked() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let facts = Facts {
        status: "ok",
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    let window = minutes(30);
    let store = store(&k);
    k.good_mark
        .observe(facts, at(0), window, &store, &k.audit)
        .await
        .unwrap();
    let moved = store.clone();
    assert_eq!(
        k.good_mark
            .observe_with(facts, at(30), window, &store, &k.audit, move || {
                switched(&moved, 3);
            })
            .await
            .unwrap(),
        Tick::Skipped {
            generation: g(2),
            current: Some(g(3)),
            audited: true,
        }
    );
    assert_eq!(store.meta(g(2)).unwrap().marked_good_at, None);
    assert_eq!(store.pointers().unwrap().good, Some(g(1)), "good unmoved");
    assert_eq!(marks(&f).len(), 1, "the record was written first");
    // The window starts again.
    assert!(matches!(
        k.good_mark
            .observe(facts, at(31), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Watching { since, .. } if since == t0() + minutes(31)
    ));
    k.stop("test").await;
}

/// #475 review, minor 1: a look that cannot be made (here the current
/// generation's `meta.json` unreadable) interrupts the window before its
/// error is returned: unknown is not healthy time, so once the store reads
/// again the window counts from then, not from before.
#[tokio::test]
async fn a_look_that_cannot_be_made_starts_the_window_again() {
    let Some(f) = Fixture::new() else { return };
    let k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    let facts = Facts {
        status: "ok",
        services_started: true,
        critical_ready: true,
        ..k.good_facts().await.unwrap()
    };
    let window = minutes(30);
    let store = store(&k);
    k.good_mark
        .observe(facts, at(0), window, &store, &k.audit)
        .await
        .unwrap();
    let meta = k.paths.generations_dir().join("000002").join("meta.json");
    let saved = std::fs::read(&meta).unwrap();
    std::fs::write(&meta, b"{not json").unwrap();
    assert!(k.observe_good(at(10)).await.is_err());
    std::fs::write(&meta, saved).unwrap();
    assert!(matches!(
        k.good_mark
            .observe(facts, at(31), window, &store, &k.audit)
            .await
            .unwrap(),
        Tick::Watching { since, .. } if since == t0() + minutes(31)
    ));
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    k.stop("test").await;
}

/// `lisa`'s preflight passes.
struct Passes;

impl andromeda_daemon::start::LisaPreflight for Passes {
    fn check(
        &self,
        _: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// A spawn that never comes back: `lisa` stays starting.
struct NeverStarts;

impl andromeda_daemon::supervisor::Launch for NeverStarts {
    fn spawn(
        &self,
        _: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        Box::pin(std::future::pending())
    }
}

/// The coordinator's ruling (2026-12-20): a critical service is healthy
/// only once it has reported `Ready`. `lisa` still starting (not
/// `Failed`) keeps the window from running: `critical_not_ready`.
#[tokio::test]
async fn a_critical_service_not_ready_keeps_the_window_from_running() {
    let Some(f) = Fixture::new() else { return };
    let mut k = f.boot().await.unwrap();
    current(&k, 2, Some(true));
    k.lisa_preflight = std::sync::Arc::new(Passes);
    k.start_services_with(Some(std::sync::Arc::new(NeverStarts) as _));
    let facts = k.good_facts().await.unwrap();
    assert!(facts.services_started, "{facts:?}");
    assert!(!facts.critical_failed && !facts.critical_ready, "{facts:?}");
    for when in [at(0), at(30), at(90)] {
        assert_eq!(
            k.observe_good(when).await.unwrap(),
            Tick::Interrupted("critical_not_ready")
        );
    }
    assert_eq!(marks(&f).len(), 0, "nothing marked");
    k.stop("test").await;
}
