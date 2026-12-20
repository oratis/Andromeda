//! T08 §4.8 steps 8 and 9 (T08-9): the reload table and the choice of
//! verification checks.

use std::collections::BTreeSet;

use andromeda_core::{GenerationId, HarnessKind, PackageManager};
use andromeda_harness::PackageEntry;
use andromeda_harness::reload::{
    Activation, Check, Outcome, ReloadPlan, ServiceActions, changed_tools, checks, verify_result,
};
use andromeda_harness::store::{Digest, Domain, Entry, EntryOp, Manifest};

fn kinds(list: &[HarnessKind]) -> BTreeSet<HarnessKind> {
    list.iter().copied().collect()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// §4.8's reload table as T11 §12 #10 settled it, one kind at a time: each
/// kind tells exactly the parts its row names, and a kind without a row
/// tells nobody. Tools restart `lisa` (it ignores `tools/list_changed`
/// until L10), and so do hooks and LISA's configuration; channels restart
/// only their services; budgets (`HarnessParam`) reach the gateway (#282
/// review).
#[test]
fn each_kind_reloads_what_its_row_names() {
    let only = |f: fn(&mut ReloadPlan)| {
        let mut plan = ReloadPlan::default();
        f(&mut plan);
        plan
    };
    let rows: Vec<(HarnessKind, ReloadPlan)> = vec![
        (HarnessKind::PolicyRule, only(|p| p.policy = true)),
        (
            HarnessKind::HarnessParam,
            only(|p| {
                p.policy = true;
                p.gateway = true;
            }),
        ),
        (HarnessKind::ModelProvider, only(|p| p.gateway = true)),
        (HarnessKind::ModelRoute, only(|p| p.gateway = true)),
        (HarnessKind::Schedule, only(|p| p.schedules = true)),
        (
            HarnessKind::Tool,
            only(|p| {
                p.tools = true;
                p.restart_lisa = true;
            }),
        ),
        (HarnessKind::UiPanel, only(|p| p.ui_panels = true)),
        (HarnessKind::Skill, ReloadPlan::default()),
        (HarnessKind::Agent, ReloadPlan::default()),
        (HarnessKind::Memory, ReloadPlan::default()),
        (HarnessKind::Package, ReloadPlan::default()),
        (HarnessKind::Hook, only(|p| p.restart_lisa = true)),
        (HarnessKind::LisaConfig, only(|p| p.restart_lisa = true)),
        (HarnessKind::Channel, only(|p| p.restart_channels = true)),
        // Services act through the lists below, not the kind.
        (HarnessKind::Service, ReloadPlan::default()),
    ];
    for (kind, want) in rows {
        let a = Activation {
            kinds: kinds(&[kind]),
            ..Activation::default()
        };
        assert_eq!(ReloadPlan::of(&a), want, "{kind:?}");
    }
    assert!(
        ReloadPlan::of(&Activation {
            kinds: kinds(&[HarnessKind::Skill, HarnessKind::Memory]),
            ..Activation::default()
        })
        .is_empty()
    );
    // T08-8's flags add what its LISA paths need, whatever the kinds.
    let plan = ReloadPlan::of(&Activation {
        kinds: kinds(&[HarnessKind::Skill]),
        restart_lisa: true,
        restart_channels: true,
        ..Activation::default()
    });
    assert!(plan.restart_lisa && plan.restart_channels);
    // T04 §4.6: a new manifest starts, a removed one stops, a changed one
    // restarts.
    let plan = ReloadPlan::of(&Activation {
        kinds: kinds(&[HarnessKind::Service]),
        services_added: vec!["new".into()],
        services_removed: vec!["old".into()],
        services_changed: vec!["web".into()],
        ..Activation::default()
    });
    assert_eq!(
        plan.services,
        ServiceActions {
            start: vec!["new".into()],
            stop: vec!["old".into()],
            restart: vec!["web".into()],
        }
    );
}

/// Only the checks the change touches run, in the table's order, each
/// under the name `meta.json` records.
#[test]
fn only_the_checks_a_change_touches_run() {
    // Nothing that has a check: none.
    let skills = Activation {
        kinds: kinds(&[HarnessKind::Skill]),
        ..Activation::default()
    };
    let plan = ReloadPlan::of(&skills);
    assert_eq!(checks(&plan, &skills, &BTreeSet::new(), true, false), []);

    let a = Activation {
        kinds: kinds(&[
            HarnessKind::PolicyRule,
            HarnessKind::Tool,
            HarnessKind::Service,
            HarnessKind::ModelRoute,
            HarnessKind::Package,
        ]),
        services_added: vec!["web".into()],
        services_removed: vec!["gone".into()],
        services_changed: vec!["api".into(), "web".into()],
        tools_changed: names(&["fmt", "repo_digest"]),
        packages_added: vec![(PackageManager::Apt, jq())],
        ..Activation::default()
    };
    let plan = ReloadPlan::of(&a);
    let all = checks(&plan, &a, &names(&["repo_digest", "unchanged"]), true, true);
    assert_eq!(
        all.iter().map(Check::name).collect::<Vec<_>>(),
        [
            "policy.load",
            // Only a changed tool that declares a selftest.
            "tool.selftest:repo_digest",
            // Added or changed, once each; never a removed one.
            "service.ready:api",
            "service.ready:web",
            "model.route",
            "lisa.health",
            "packages.present",
        ]
    );
    assert_eq!(
        all[6],
        Check::PackagesPresent(vec![(PackageManager::Apt, jq())])
    );
    // No key for the default route: nothing to probe. LISA not restarted:
    // no health check.
    let fewer = checks(&plan, &a, &names(&["repo_digest"]), false, false);
    assert!(!fewer.contains(&Check::ModelRoute));
    assert!(!fewer.contains(&Check::LisaHealth));
    // A budget change reloads the gateway, but there is no route to probe.
    let budgets = Activation {
        kinds: kinds(&[HarnessKind::HarnessParam]),
        ..Activation::default()
    };
    let plan = ReloadPlan::of(&budgets);
    assert!(plan.gateway);
    assert_eq!(
        checks(&plan, &budgets, &BTreeSet::new(), true, false),
        [Check::PolicyLoad]
    );
}

fn jq() -> PackageEntry {
    PackageEntry {
        name: "jq".into(),
        version: Some("1.7.1-3".into()),
        global: false,
    }
}

/// `meta.json`'s `verify` with a failed reload among the checks, and a
/// check that does not apply (`skipped`, release item 46), as written
/// (00 §8: every wire format has its golden). It reads back as written,
/// and a record from before `skipped` (no such key) still reads.
#[test]
fn the_verify_record_is_golden() {
    let outcome = |name: &str, failure: Option<&str>, ms| Outcome {
        name: name.into(),
        failure: failure.map(str::to_owned),
        ms,
        skipped: None,
    };
    let result = verify_result(&[
        outcome("reload.gateway", Some("the gateway did not answer"), 30_000),
        outcome("policy.load", None, 3),
        outcome("tool.selftest:repo_digest", None, 412),
        Outcome {
            name: "model.route".into(),
            failure: None,
            ms: 0,
            skipped: Some("no_default_route".into()),
        },
        outcome("lisa.health", Some("timed out after 30s"), 30_000),
    ]);
    let back: andromeda_harness::store::VerifyResult =
        serde_json::from_value(serde_json::to_value(&result).unwrap()).unwrap();
    assert_eq!(back, result);
    let before: andromeda_harness::store::VerifyResult = serde_json::from_str(
        r#"{"ok": true, "checks": [{"name": "model.route", "ok": true, "ms": 410}]}"#,
    )
    .unwrap();
    assert_eq!(before.checks[0].skipped, None);
    let value = serde_json::to_value(&result).unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/verify_result.json"
    );
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&value).unwrap() + "\n").unwrap();
    }
    let golden: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(value, golden);
}

/// `meta.json`'s `verify`: every outcome with its time, and `ok` only when
/// all passed (a failed reload included).
#[test]
fn the_result_passes_only_when_every_outcome_did() {
    let pass = |name: &str, ms| Outcome {
        name: name.into(),
        failure: None,
        ms,
        skipped: None,
    };
    let outcomes = vec![pass("reload.policy", 1), pass("policy.load", 3)];
    let result = verify_result(&outcomes);
    assert!(result.ok);
    assert_eq!(result.checks.len(), 2);
    assert_eq!(
        (result.checks[1].name.as_str(), result.checks[1].ms),
        ("policy.load", 3)
    );
    let mut failed = outcomes;
    failed.push(Outcome {
        name: "reload.gateway".into(),
        failure: Some("the gateway did not answer".into()),
        ms: 7,
        skipped: None,
    });
    let result = verify_result(&failed);
    assert!(!result.ok);
    assert!(!result.checks[2].ok);
    assert!(verify_result(&[]).ok);
}

/// The tools whose directory differs between two overlays on the same
/// factory layer: added, removed or changed files count, other paths and
/// the LISA domain do not. A different factory layer: unknown.
#[test]
fn changed_tools_compares_the_overlays() {
    let put = |domain, path: &str, body: &[u8]| Entry {
        domain,
        path: path.into(),
        op: EntryOp::Put {
            sha256: Digest::of(body),
            mode: 0o644,
            size: body.len() as u64,
        },
    };
    let manifest = |n, factory: &[u8], entries: Vec<Entry>| Manifest {
        generation: GenerationId::new(n).unwrap(),
        factory_digest: Digest::of(factory),
        entries,
    };
    let old = manifest(
        1,
        b"factory",
        vec![
            put(Domain::Andromeda, "tools/fmt/tool.toml", b"a"),
            put(Domain::Andromeda, "tools/same/tool.toml", b"s"),
            put(Domain::Andromeda, "tools/gone/run.sh", b"g"),
            put(Domain::Andromeda, "skills/x/SKILL.md", b"x"),
        ],
    );
    let new = manifest(
        2,
        b"factory",
        vec![
            put(Domain::Andromeda, "tools/fmt/tool.toml", b"b"),
            put(Domain::Andromeda, "tools/same/tool.toml", b"s"),
            put(Domain::Andromeda, "tools/new/tool.toml", b"n"),
            Entry {
                domain: Domain::Andromeda,
                path: "tools/whited/run.sh".into(),
                op: EntryOp::Whiteout,
            },
            put(Domain::Andromeda, "skills/x/SKILL.md", b"y"),
            put(Domain::Lisa, "tools/lisa/tool.toml", b"l"),
        ],
    );
    assert_eq!(
        changed_tools(&old, &new),
        Some(names(&["fmt", "gone", "new", "whited"]))
    );
    assert_eq!(changed_tools(&old, &old), Some(BTreeSet::new()));
    // Only the mode changes (made executable): the tool changed.
    let executable = manifest(
        3,
        b"factory",
        vec![
            Entry {
                op: EntryOp::Put {
                    sha256: Digest::of(b"a"),
                    mode: 0o755,
                    size: 1,
                },
                ..put(Domain::Andromeda, "tools/fmt/tool.toml", b"a")
            },
            put(Domain::Andromeda, "tools/same/tool.toml", b"s"),
            put(Domain::Andromeda, "tools/gone/run.sh", b"g"),
            put(Domain::Andromeda, "skills/x/SKILL.md", b"x"),
        ],
    );
    assert_eq!(changed_tools(&old, &executable), Some(names(&["fmt"])));
    let other = manifest(2, b"another factory", new.entries.clone());
    assert_eq!(changed_tools(&old, &other), None);
}
