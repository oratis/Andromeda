//! T04-11 with T08-9: steps 8 and 9 after an activation, through fake
//! ports.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::Duration;

use andromeda_core::HarnessKind;
use andromeda_daemon::reload::{
    CheckPorts, GatewayReloaded, Limits, PolicyReloaded, PortFuture, ReloadPorts, reload_and_verify,
};
use andromeda_harness::reload::{Activation, Check};

/// Records every call; fails or hangs the ones that start as named.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<String>>,
    fail: BTreeSet<String>,
    hang: BTreeSet<String>,
    lisa_args_changed: bool,
    /// The policy reload reports new launch arguments (`[loop]`).
    loop_changed: bool,
    key: bool,
    /// Why `model.route` does not apply, if it does not (release item 46:
    /// the generation routes no default model).
    route_skipped: Option<&'static str>,
}

impl Fake {
    fn answer<T: Send + 'static>(&self, call: String, ok: T) -> PortFuture<'_, Result<T, String>> {
        self.calls.lock().unwrap().push(call.clone());
        let named = |set: &BTreeSet<String>| set.iter().any(|n| call.starts_with(n.as_str()));
        let (fail, hang) = (named(&self.fail), named(&self.hang));
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            if fail {
                Err(format!("{call} failed"))
            } else {
                Ok(ok)
            }
        })
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl ReloadPorts for Fake {
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>> {
        self.answer(
            "policy".into(),
            PolicyReloaded {
                lisa_args_changed: self.loop_changed,
            },
        )
    }
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>> {
        self.answer(
            "gateway".into(),
            GatewayReloaded {
                lisa_args_changed: self.lisa_args_changed,
            },
        )
    }
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("stop:{name}"), ())
    }
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("restart:{name}"), ())
    }
    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        self.answer(format!("start:{name}"), ())
    }
    fn schedules(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("schedules".into(), ())
    }
    fn tools(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("tools".into(), ())
    }
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("ui_panels".into(), ())
    }
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("channels".into(), ())
    }
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>> {
        self.answer("lisa".into(), ())
    }
}

impl CheckPorts for Fake {
    fn route_key_stored(&self) -> bool {
        self.key
    }
    fn run(&self, check: Check, limit: Duration) -> PortFuture<'_, Result<(), String>> {
        self.answer(
            format!("check {} {}ms", check.name(), limit.as_millis()),
            (),
        )
    }
    fn skipped(&self, check: &Check) -> Option<String> {
        self.route_skipped
            .filter(|_| *check == Check::ModelRoute)
            .map(str::to_owned)
    }
}

/// The store's lock, which steps 8 and 9 are run under.
fn locked() -> (tempfile::TempDir, andromeda_harness::store::StoreLock) {
    let dir = tempfile::tempdir().unwrap();
    let store = andromeda_harness::store::GenerationStore::open(&dir.path().join("g")).unwrap();
    let lock = store.lock().unwrap();
    (dir, lock)
}

fn limits(total_ms: u64, lisa_ms: u64) -> Limits {
    Limits {
        total: Duration::from_millis(total_ms),
        lisa_health: Duration::from_millis(lisa_ms),
    }
}

fn kinds(list: &[HarnessKind]) -> BTreeSet<HarnessKind> {
    list.iter().copied().collect()
}

/// Every part is told in T04's order (lisa last), and then the checks
/// run; all passing is `ok`, and only the checks are recorded.
#[tokio::test]
async fn every_part_is_told_in_order_then_checked() {
    let (_store, lock) = locked();
    let fake = Fake {
        key: true,
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[
            HarnessKind::PolicyRule,
            HarnessKind::ModelRoute,
            HarnessKind::Service,
            HarnessKind::Schedule,
            HarnessKind::Tool,
            HarnessKind::UiPanel,
        ]),
        services_added: vec!["new".into()],
        services_removed: vec!["old".into()],
        services_changed: vec!["web".into()],
        restart_lisa: true,
        restart_channels: true,
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(5_000, 1_000),
    )
    .await;
    let calls = fake.calls();
    assert_eq!(
        calls[..10],
        [
            "policy",
            "gateway",
            "stop:old",
            "restart:web",
            "start:new",
            "schedules",
            "tools",
            "ui_panels",
            "channels",
            "lisa",
        ]
    );
    assert!(v.result.ok, "{v:?}");
    assert_eq!(v.failures, []);
    assert!(v.lisa_restarted);
    assert_eq!(
        v.result
            .checks
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        [
            "policy.load",
            "service.ready:new",
            "service.ready:web",
            "model.route",
            "lisa.health",
        ]
    );
    // lisa.health has its own, shorter limit.
    assert!(
        calls.iter().any(|c| c == "check lisa.health 1000ms"),
        "{calls:?}"
    );
}

/// Release item 46: a check that does not apply to the generation (here
/// `model.route` with no default route) is not run, and is recorded passed
/// with its reason, never left out; the other checks run as usual, and one
/// of them failing still fails the verification.
#[tokio::test]
async fn a_check_that_does_not_apply_is_recorded_not_run() {
    let (_store, lock) = locked();
    let a = Activation {
        kinds: kinds(&[HarnessKind::ModelRoute, HarnessKind::PolicyRule]),
        ..Activation::default()
    };
    let fake = Fake {
        key: true,
        route_skipped: Some("no_default_route"),
        ..Fake::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(5_000, 1_000),
    )
    .await;
    assert!(v.result.ok, "{v:?}");
    let route = v
        .result
        .checks
        .iter()
        .find(|c| c.name == "model.route")
        .expect("recorded");
    assert!(route.ok);
    assert_eq!(route.skipped.as_deref(), Some("no_default_route"));
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.starts_with("check model.route")),
        "{:?}",
        fake.calls()
    );
    let policy = v
        .result
        .checks
        .iter()
        .find(|c| c.name == "policy.load")
        .expect("ran");
    assert_eq!(policy.skipped, None);

    let failing = Fake {
        key: true,
        route_skipped: Some("no_default_route"),
        fail: ["check policy.load".to_owned()].into_iter().collect(),
        ..Fake::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &failing,
        &failing,
        limits(5_000, 1_000),
    )
    .await;
    assert!(!v.result.ok, "{v:?}");
}

/// #466 review: when `reload.gateway` failed (here, or never started), the
/// gateway still holds the previous generation's routes, so `model.route`
/// is neither probed nor skipped on them: it is recorded not run, saying
/// why, never `skipped: no_default_route` for routes that are not this
/// generation's.
#[tokio::test]
async fn model_route_is_not_run_when_the_gateway_did_not_reload() {
    let (_store, lock) = locked();
    let a = Activation {
        kinds: kinds(&[HarnessKind::ModelRoute]),
        ..Activation::default()
    };
    for route_skipped in [None, Some("no_default_route")] {
        let fake = Fake {
            key: true,
            route_skipped,
            fail: ["gateway".to_owned()].into_iter().collect(),
            ..Fake::default()
        };
        let v = reload_and_verify(
            &lock,
            &a,
            &BTreeSet::new(),
            &fake,
            &fake,
            limits(5_000, 1_000),
        )
        .await;
        assert!(!v.result.ok, "{v:?}");
        let route = v
            .result
            .checks
            .iter()
            .find(|c| c.name == "model.route")
            .expect("recorded");
        assert!(!route.ok);
        assert_eq!(route.skipped, None, "{route_skipped:?}");
        assert!(
            v.failures
                .iter()
                .any(|(name, why)| name == "model.route" && why.contains("reload.gateway")),
            "{:?}",
            v.failures
        );
        assert!(
            !fake
                .calls()
                .iter()
                .any(|c| c.starts_with("check model.route")),
            "{:?}",
            fake.calls()
        );
    }
}

/// A change nothing reloads or checks (skills): no call, nothing recorded,
/// and it passes.
#[tokio::test]
async fn a_change_of_skills_tells_nobody() {
    let (_store, lock) = locked();
    let fake = Fake::default();
    let a = Activation {
        kinds: kinds(&[HarnessKind::Skill]),
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(1_000, 100),
    )
    .await;
    assert_eq!(fake.calls(), Vec::<String>::new());
    assert!(v.result.ok && v.result.checks.is_empty());
}

/// A reload that fails is a failed `reload.<part>` in the result, so the
/// change rolls back; the other parts and the checks still run, but for
/// `model.route`, which reads the gateway and is recorded not run when its
/// reload failed (#466 review).
#[tokio::test]
async fn a_failed_reload_fails_the_verification() {
    let (_store, lock) = locked();
    let fake = Fake {
        fail: ["gateway".to_owned()].into(),
        key: true,
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[HarnessKind::ModelProvider, HarnessKind::PolicyRule]),
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(1_000, 100),
    )
    .await;
    assert!(!v.result.ok);
    let failed: Vec<_> = v.result.checks.iter().filter(|c| !c.ok).collect();
    assert_eq!(
        failed.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        ["reload.gateway", "model.route"]
    );
    assert_eq!(
        v.failures,
        [
            ("reload.gateway".to_owned(), "gateway failed".to_owned()),
            (
                "model.route".to_owned(),
                andromeda_daemon::reload::GATEWAY_NOT_RELOADED.to_owned()
            ),
        ]
    );
    let calls = fake.calls();
    assert!(calls.iter().any(|c| c.starts_with("check policy.load")));
    assert!(!calls.iter().any(|c| c.starts_with("check model.route")));
}

/// The gateway reports new launch arguments for LISA: `lisa` restarts
/// (once, last) and its health is checked, though T08-8 did not ask.
#[tokio::test]
async fn new_launch_arguments_restart_lisa() {
    let (_store, lock) = locked();
    let fake = Fake {
        lisa_args_changed: true,
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[HarnessKind::ModelRoute]),
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(1_000, 100),
    )
    .await;
    let calls = fake.calls();
    assert_eq!(calls.iter().filter(|c| *c == "lisa").count(), 1);
    assert!(v.lisa_restarted);
    assert!(calls.iter().any(|c| c.starts_with("check lisa.health")));
    // No key for the default route: no probe.
    assert!(!calls.iter().any(|c| c.starts_with("check model.route")));
}

/// Only a changed tool that declares a selftest gets one; a tool change
/// restarts `lisa` (T11 §12 #10), whose health is then checked.
#[tokio::test]
async fn a_changed_tool_with_a_selftest_is_run() {
    let (_store, lock) = locked();
    let fake = Fake::default();
    let a = Activation {
        kinds: kinds(&[HarnessKind::Tool]),
        tools_changed: ["fmt".to_owned(), "repo_digest".to_owned()].into(),
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &["repo_digest".to_owned()].into(),
        &fake,
        &fake,
        limits(1_000, 100),
    )
    .await;
    assert_eq!(
        v.result
            .checks
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["tool.selftest:repo_digest", "lisa.health"]
    );
    assert_eq!(fake.calls()[..2], ["tools", "lisa"]);
}

/// Steps 8 and 9 share one deadline: a reload that never answers is cut
/// off at it, and every check after it fails as not run, so the whole
/// never takes longer than `[verify] total_timeout_seconds`.
#[tokio::test]
async fn nothing_waits_past_the_total_limit() {
    let (_store, lock) = locked();
    let fake = Fake {
        hang: ["check policy.load".to_owned(), "schedules".to_owned()].into(),
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[HarnessKind::PolicyRule, HarnessKind::Schedule]),
        packages_added: vec![(
            andromeda_core::PackageManager::Apt,
            andromeda_harness::PackageEntry {
                name: "jq".into(),
                version: None,
                global: false,
            },
        )],
        ..Activation::default()
    };
    let start = std::time::Instant::now();
    let v = tokio::time::timeout(
        Duration::from_secs(5),
        reload_and_verify(&lock, &a, &BTreeSet::new(), &fake, &fake, limits(300, 100)),
    )
    .await
    .expect("the verification ends at its limit");
    let took = start.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert!(!v.result.ok);
    let names: Vec<_> = v
        .failures
        .iter()
        .map(|(n, m)| format!("{n}: {m}"))
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(
        names[0].starts_with("reload.schedules: timed out"),
        "{names:?}"
    );
    assert!(names[1].starts_with("policy.load: not run"), "{names:?}");
    assert!(
        names[2].starts_with("packages.present: not run"),
        "{names:?}"
    );
}

/// A reload the deadline left no time for is never started (#282 review):
/// a restart begun and then dropped could leave its part stopped. Each is
/// recorded as not run.
#[tokio::test]
async fn a_reload_past_the_deadline_is_not_started() {
    let (_store, lock) = locked();
    let fake = Fake {
        hang: ["policy".to_owned()].into(),
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[
            HarnessKind::PolicyRule,
            HarnessKind::ModelRoute,
            HarnessKind::Schedule,
        ]),
        services_changed: vec!["web".into()],
        ..Activation::default()
    };
    let v = reload_and_verify(&lock, &a, &BTreeSet::new(), &fake, &fake, limits(300, 100)).await;
    assert_eq!(fake.calls(), ["policy"]);
    let failures: Vec<_> = v
        .failures
        .iter()
        .map(|(n, m)| format!("{n}: {m}"))
        .collect();
    assert!(
        failures[0].starts_with("reload.policy: timed out"),
        "{failures:?}"
    );
    for (name, message) in &v.failures[1..] {
        assert!(message.starts_with("not run"), "{name}: {message}");
    }
    assert!(
        v.failures
            .iter()
            .any(|(n, _)| n == "reload.service.restart:web")
    );
}

/// `lisa`'s health is checked even when its restart failed: the failure
/// shows twice, never as a passed check.
#[tokio::test]
async fn a_failed_restart_of_lisa_is_still_checked() {
    let (_store, lock) = locked();
    let fake = Fake {
        fail: ["lisa".to_owned()].into(),
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[HarnessKind::LisaConfig]),
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(1_000, 100),
    )
    .await;
    assert!(!v.result.ok);
    assert!(
        fake.calls()
            .iter()
            .any(|c| c.starts_with("check lisa.health"))
    );
    assert_eq!(v.failures[0].0, "reload.lisa");
}

/// A budget change (`HarnessParam`) reaches the gateway, which is the only
/// way new budgets are metered (F05 §3.6), but probes no route; a change
/// of `[loop]` the policy reload reports restarts `lisa`.
#[tokio::test]
async fn parameters_reach_the_gateway_and_loop_restarts_lisa() {
    let (_store, lock) = locked();
    let fake = Fake {
        key: true,
        loop_changed: true,
        ..Fake::default()
    };
    let a = Activation {
        kinds: kinds(&[HarnessKind::HarnessParam]),
        ..Activation::default()
    };
    let v = reload_and_verify(
        &lock,
        &a,
        &BTreeSet::new(),
        &fake,
        &fake,
        limits(1_000, 100),
    )
    .await;
    let calls = fake.calls();
    assert_eq!(calls[..3], ["policy", "gateway", "lisa"]);
    assert!(!calls.iter().any(|c| c.starts_with("check model.route")));
    assert!(v.lisa_restarted);
}
