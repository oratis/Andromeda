//! Determining the posture again (T07 §4.8, T07-9) and `GET /v2/posture`
//! (§4.9, T07-10).

use std::path::{Path, PathBuf};

use andromeda_core::{PostureKind, Principal};
use andromeda_env::hostfs::FixtureFs;
use andromeda_env::overrides::{DeployPosture, PostureConfig};
use andromeda_env::report::{EnvReport, MountClass, MountFinding, Reliability};
use andromeda_env::{Evaluator, MountWatch, Outcome, PostureView, Trigger, view};
use chrono::{DateTime, Duration, Utc};

fn now() -> DateTime<Utc> {
    "2026-12-03T15:00:02Z".parse().unwrap()
}

/// A capable Docker container: the golden report.
fn capable() -> EnvReport {
    serde_json::from_str(include_str!("golden/env_report.json")).unwrap()
}

fn with_personal_mount(mut report: EnvReport, point: &str) -> EnvReport {
    report.mounts.as_mut().unwrap().push(MountFinding {
        mount_point: point.into(),
        fstype: "ext4".into(),
        root: "/srv/x".into(),
        class: MountClass::Personal,
        rule: "M6".into(),
        reliability: Some(Reliability::Medium),
    });
    report
}

/// Compare `body` with `tests/golden/<name>`, or write it there under
/// `UPDATE_GOLDEN`.
fn golden(name: &str, body: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, format!("{body}\n")).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{body}\n"),
        "{name}"
    );
}

fn determined(outcome: Outcome) -> andromeda_env::Determined {
    match outcome {
        Outcome::Determined(d) => *d,
        Outcome::Unchanged => panic!("expected a new posture"),
    }
}

/// Start records whatever it finds, with every field changed and no
/// previous digest; the same posture later records nothing and keeps its
/// `determined_at`, while the report kept is the newest.
#[test]
fn start_records_and_the_same_posture_does_not() {
    let cfg = PostureConfig::default();
    let mut evaluator = Evaluator::new();
    assert_eq!(evaluator.current(), None);
    let first = determined(
        evaluator
            .evaluate(Trigger::Startup, capable(), &cfg, now())
            .unwrap(),
    );
    let record = &first.record;
    assert_eq!(record.trigger, Trigger::Startup);
    assert_eq!(record.previous_digest, None);
    assert_eq!(record.digest, record.posture.digest().unwrap());
    assert_eq!(record.report_digest, capable().digest().unwrap());
    assert!(record.changed.contains(&"kind".to_owned()));
    assert!(!record.changed.contains(&"determined_at".to_owned()));
    assert!(record.changed.is_sorted(), "{:?}", record.changed);
    assert_eq!(first.summary, "disposable · container · full · enforced");
    assert_eq!(first.new_personal_mounts, Vec::<PathBuf>::new());

    let mut later = capable();
    later.collected_at = now() + Duration::seconds(300);
    later.notes.push("one more note".into());
    let outcome = evaluator
        .evaluate(
            Trigger::Periodic,
            later.clone(),
            &cfg,
            now() + Duration::seconds(300),
        )
        .unwrap();
    assert_eq!(outcome, Outcome::Unchanged);
    let current = evaluator.current().unwrap();
    assert_eq!(current.report, later);
    assert_eq!(current.decision.posture.determined_at, now());
    assert_eq!(current.digest, record.digest);

    // Start again (the daemon restarted): recorded even when equal.
    let again = determined(
        evaluator
            .evaluate(Trigger::Startup, capable(), &cfg, now())
            .unwrap(),
    );
    assert_eq!(
        again.record.previous_digest.as_deref(),
        Some(record.digest.as_str())
    );
}

/// The explanation is not in the digest: when it changes alone, the view
/// shows the new one next to the new report (#295 review). Forced
/// personal, then the mount table cannot be read: the same posture, now
/// also for `mounts_unknown`.
#[test]
fn the_same_posture_keeps_the_newest_explanation() {
    let cfg = PostureConfig {
        deploy: DeployPosture {
            force_personal: true,
            ..DeployPosture::default()
        },
        ..PostureConfig::default()
    };
    let mut evaluator = Evaluator::new();
    let first = determined(
        evaluator
            .evaluate(Trigger::Startup, capable(), &cfg, now())
            .unwrap(),
    );
    assert_eq!(first.record.kind_reasons, ["forced_personal"]);
    let mut unreadable = capable();
    unreadable.mounts = None;
    let later = now() + Duration::seconds(60);
    let outcome = evaluator
        .evaluate(Trigger::MountsChanged, unreadable.clone(), &cfg, later)
        .unwrap();
    assert_eq!(outcome, Outcome::Unchanged);
    let current = evaluator.current().unwrap();
    assert_eq!(current.report, unreadable);
    assert_eq!(current.decision.posture.determined_at, now());
    assert!(
        current
            .decision
            .explain
            .kind_reasons
            .contains(&"mounts_unknown".to_owned()),
        "{:?}",
        current.decision.explain.kind_reasons
    );
    let body = serde_json::to_value(view(current, Principal::Operator)).unwrap();
    assert_eq!(body["report"]["mounts"], serde_json::Value::Null);
    assert!(
        body["explain"]["kind_reasons"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("mounts_unknown"))
    );
}

/// A new personal mount: one record naming what changed and the previous
/// digest, and the mount for T06 to rebuild the sandboxes.
#[test]
fn a_new_personal_mount_is_recorded_and_named_for_the_sandboxes() {
    let cfg = PostureConfig::default();
    let mut evaluator = Evaluator::new();
    let first = determined(
        evaluator
            .evaluate(Trigger::Startup, capable(), &cfg, now())
            .unwrap(),
    );
    let report = with_personal_mount(capable(), "/home/alice");
    let second = determined(
        evaluator
            .evaluate(Trigger::MountsChanged, report.clone(), &cfg, now())
            .unwrap(),
    );
    let record = &second.record;
    assert_eq!(record.trigger, Trigger::MountsChanged);
    assert_eq!(
        record.previous_digest.as_deref(),
        Some(first.record.digest.as_str())
    );
    assert_ne!(record.digest, first.record.digest);
    assert_eq!(record.posture.kind, PostureKind::Personal);
    assert!(
        record.changed.contains(&"kind".to_owned()),
        "{:?}",
        record.changed
    );
    assert!(record.changed.contains(&"personal_mounts".to_owned()));
    assert!(!record.changed.contains(&"boundary".to_owned()));
    assert!(
        record
            .kind_reasons
            .contains(&"personal_mounts_present".to_owned())
    );
    assert_eq!(record.report_digest, report.digest().unwrap());
    assert!(second.summary.starts_with("personal · "));
    assert_eq!(second.new_personal_mounts, [PathBuf::from("/home/alice")]);
    // The data of `posture.determined`, `changed` sorted, pinned.
    golden(
        "posture_determined.json",
        &serde_json::to_string_pretty(record).unwrap(),
    );

    // Already personal: a second mount is named alone.
    let both = with_personal_mount(report, "/home/bob");
    let third = determined(
        evaluator
            .evaluate(Trigger::MountsChanged, both, &cfg, now())
            .unwrap(),
    );
    assert_eq!(third.new_personal_mounts, [PathBuf::from("/home/bob")]);
    assert!(!third.record.changed.contains(&"kind".to_owned()));
}

/// The audit record holds the signal ids and the overrides, never the
/// report, and reads back strictly.
#[test]
fn the_record_names_signals_and_overrides_and_not_the_report() {
    let cfg = PostureConfig {
        deploy: DeployPosture {
            force_personal: true,
            ..DeployPosture::default()
        },
        ..PostureConfig::default()
    };
    let mut evaluator = Evaluator::new();
    let first = determined(
        evaluator
            .evaluate(Trigger::Startup, capable(), &cfg, now())
            .unwrap(),
    );
    let record = serde_json::to_value(&first.record).unwrap();
    assert!(record.get("report").is_none());
    assert!(
        record["boundary_signals"]
            .as_array()
            .unwrap()
            .iter()
            .all(serde_json::Value::is_string)
    );
    assert_ne!(first.record.boundary_signals, Vec::<String>::new());
    assert!(
        first
            .record
            .kind_reasons
            .contains(&"forced_personal".to_owned())
    );
    let mut extra = record.clone();
    extra["surprise"] = serde_json::json!(1);
    assert!(serde_json::from_value::<andromeda_env::PostureDetermined>(extra).is_err());
    assert_eq!(
        serde_json::from_value::<andromeda_env::PostureDetermined>(record).unwrap(),
        first.record
    );
}

/// `GET /v2/posture`: everyone sees the posture, its digest and why; only
/// the operator and the host see the report. The exact JSON of every
/// principal's view is pinned.
#[test]
fn the_view_shows_the_report_only_to_the_operator_and_the_host() {
    let mut evaluator = Evaluator::new();
    evaluator
        .evaluate(
            Trigger::Startup,
            capable(),
            &PostureConfig::default(),
            now(),
        )
        .unwrap();
    let evaluated = evaluator.current().unwrap();
    // Each body as the daemon sends it (struct order), by principal.
    let mut views = std::collections::BTreeMap::new();
    for principal in [
        Principal::Operator,
        Principal::Host,
        Principal::Harness,
        Principal::Tool,
        Principal::Kernel,
        Principal::Viewer,
    ] {
        let shown = view(evaluated, principal);
        assert_eq!(shown.posture, evaluated.decision.posture);
        assert_eq!(shown.digest, evaluated.digest);
        let full = matches!(principal, Principal::Operator | Principal::Host);
        assert_eq!(shown.report.is_some(), full, "{principal:?}");
        let body = serde_json::to_value(&shown).unwrap();
        assert_eq!(body.get("report").is_some(), full, "{principal:?}");
        views.insert(format!("{principal:?}").to_lowercase(), shown);
    }
    golden(
        "posture_views.json",
        &serde_json::to_string_pretty(&views).unwrap(),
    );
    let body = serde_json::to_string(&view(evaluated, Principal::Operator)).unwrap();
    // `posture` is T01's `Posture` byte for byte.
    let back: PostureView = serde_json::from_str(&body).unwrap();
    assert_eq!(
        serde_json::to_string(&back.posture).unwrap(),
        serde_json::to_string(&evaluated.decision.posture).unwrap()
    );
}

/// The mount table: a change between two looks, once; unreadable counts
/// as a change when it starts and when it stops.
#[test]
fn the_mount_watch_sees_each_change_once() {
    let dir = std::env::temp_dir().join(format!("andromeda-mountwatch-{}", std::process::id()));
    let table = dir.join("proc/self/mountinfo");
    std::fs::create_dir_all(table.parent().unwrap()).unwrap();
    std::fs::write(&table, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
    let fs = FixtureFs::new(&dir);
    let mut watch = MountWatch::new(&fs);
    assert!(!watch.changed(&fs));
    std::fs::write(
        &table,
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:5 / /home rw - ext4 /dev/sdb1 rw\n",
    )
    .unwrap();
    assert!(watch.changed(&fs));
    assert!(!watch.changed(&fs));
    std::fs::remove_file(&table).unwrap();
    assert!(watch.changed(&fs));
    assert!(!watch.changed(&fs));
    std::fs::write(&table, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
    assert!(watch.changed(&fs));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// T07-8: the two `[posture]` tables become the overrides `determine`
/// takes; what T07 §4.7 refuses is an error, never a quiet default.
#[test]
fn the_posture_tables_become_overrides() {
    use andromeda_core::MachineBoundary;
    use andromeda_env::overrides::HarnessPosture;
    let deploy = DeployPosture::from_config(&[PathBuf::from("/home/me")], "personal").unwrap();
    assert_eq!(
        deploy,
        DeployPosture {
            personal_mounts: vec![PathBuf::from("/home/me")],
            force_personal: true,
        }
    );
    assert_eq!(
        DeployPosture::from_config(&[], "").unwrap(),
        DeployPosture::default()
    );
    for (mounts, kind, key) in [
        (vec![PathBuf::from("home")], "", "personal_mounts"),
        (vec![PathBuf::from("/srv/../home")], "", "personal_mounts"),
        (vec![PathBuf::from("/home/a\0b")], "", "personal_mounts"),
        (vec![], "disposable", "force_kind"),
    ] {
        assert_eq!(
            DeployPosture::from_config(&mounts, kind).unwrap_err().key,
            key
        );
    }
    let harness = HarnessPosture::from_manifest("", &[PathBuf::from("/srv/data")], "vm").unwrap();
    assert_eq!(
        harness,
        HarnessPosture {
            force_personal: false,
            not_personal: vec![PathBuf::from("/srv/data")],
            assume_boundary: Some(MachineBoundary::Vm),
        }
    );
    assert_eq!(
        HarnessPosture::from_manifest("", &[], "container")
            .unwrap()
            .assume_boundary,
        Some(MachineBoundary::Container)
    );
    assert!(
        HarnessPosture::from_manifest("personal", &[], "")
            .unwrap()
            .force_personal
    );
    for (kind, paths, boundary, key) in [
        ("disposable", vec![], "", "force_kind"),
        ("", vec![PathBuf::from("data")], "", "not_personal"),
        ("", vec![PathBuf::from("/srv/data/..")], "", "not_personal"),
        ("", vec![PathBuf::from("/srv/\0")], "", "not_personal"),
        ("", vec![], "none", "assume_boundary"),
        ("", vec![], "jail", "assume_boundary"),
    ] {
        assert_eq!(
            HarnessPosture::from_manifest(kind, &paths, boundary)
                .unwrap_err()
                .key,
            key
        );
    }
}
