//! Attestation computation, locked feature by feature (T06 §4.11, §6).

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{
    EgressControl, InstallLayout, IsolationLevel, MachineBoundary, Paths, Posture, PostureKind,
    PrincipalSeparation, SandboxFeature,
};
use andromeda_core::{IsolationAttestation, NetworkNeed};
use andromeda_executor::attest::{
    BACKEND_LANDLOCK, BACKEND_NONE, BACKEND_UID, covers, from_applied, handshake_facts,
    none_attestation, personal_data_hidden, predicted, predicted_for,
};
use andromeda_executor::profile::{PathContext, Profile, ProfileSet, builtin::FACTORY};
use andromeda_executor::proto::{
    Account, Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, HelperCapabilities,
    HelperMessage, InetRule, LandlockStatus, OnDisconnect, ProfileName, Requirements, SpawnId,
    SpawnKind, SpawnLimits, SpawnRequest, Started, StdioMode, StdioPlan,
};

const KERNEL_UID: u32 = 950;

fn posture(mounts: &[&str]) -> Posture {
    Posture {
        kind: if mounts.is_empty() {
            PostureKind::Disposable
        } else {
            PostureKind::Personal
        },
        boundary: MachineBoundary::Container,
        principal_separation: PrincipalSeparation::Full,
        egress_control: EgressControl::Enforced,
        sandbox_backend: BACKEND_LANDLOCK.into(),
        sandbox_features: BTreeSet::new(),
        personal_mounts: mounts.iter().map(PathBuf::from).collect(),
        cpu_limit_millis: Some(2000),
        memory_limit_bytes: Some(6 << 30),
        degraded: Vec::new(),
        determined_at: "2026-12-03T15:00:02Z".parse().unwrap(),
    }
}

fn full_applied() -> Applied {
    Applied {
        spawn_id: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".parse().unwrap(),
        launch_digest: "0".repeat(64),
        program_resolved: "/usr/bin/cargo".into(),
        uid: 1000,
        gid: 1000,
        groups: vec![953],
        no_new_privs: true,
        rlimits: AppliedRlimits {
            core: 0,
            nofile: 65536,
            cpu: None,
            nproc: None,
            address_space: None,
        },
        landlock: AppliedLandlock {
            status: LandlockStatus::FullyEnforced,
            abi: Some(6),
            rules: 183,
            net: false,
            scopes: vec!["signal".into(), "abstract_unix_socket".into()],
            skipped: Vec::new(),
        },
        seccomp: Some(AppliedSeccomp {
            policy: "standard".into(),
            inet: InetRule::Allow,
        }),
        cgroup: true,
        hidden_ok: true,
        caps: Vec::new(),
        mount_ns: None,
    }
}

fn request_for(id: SpawnId, hidden: &[&str]) -> SpawnRequest {
    SpawnRequest {
        spawn_id: id,
        kind: SpawnKind::Exec,
        account: Account::Tool,
        profile: ProfileName::new("workspace").unwrap(),
        program: "cargo".into(),
        args: vec!["build".into()],
        env: std::collections::BTreeMap::new(),
        cwd: "/workspace".into(),
        write_roots: Vec::new(),
        hidden_paths: hidden.iter().map(PathBuf::from).collect(),
        network: NetworkNeed::None,
        limits: SpawnLimits {
            wall_seconds: 60,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
        },
        stdio: StdioPlan {
            stdin: StdioMode::Null,
            stdout: StdioMode::Pipe,
            stderr: StdioMode::Pipe,
        },
        on_disconnect: OnDisconnect::Kill,
        require: Requirements {
            landlock: true,
            seccomp: true,
            cgroup: true,
        },
        label: "exec:test".into(),
    }
}

/// `applied` as the helper would report it for a request hiding `hidden`.
fn started(applied: &Applied, hidden: &[&str]) -> (Started, SpawnRequest) {
    let request = request_for(applied.spawn_id, hidden);
    let digest = request.launch_digest().unwrap();
    let mut applied = applied.clone();
    applied.launch_digest.clone_from(&digest);
    let started = Started {
        spawn_id: applied.spawn_id,
        program_resolved: applied.program_resolved.clone(),
        applied: Box::new(applied),
        launch_digest: digest,
    };
    (started, request)
}

fn attest(
    applied: &Applied,
    p: &Posture,
    hidden: &[&str],
    granted: &[&str],
) -> IsolationAttestation {
    let (started, request) = started(applied, hidden);
    let granted: Vec<PathBuf> = granted.iter().map(PathBuf::from).collect();
    from_applied(&started, &request, KERNEL_UID, p, &granted).unwrap()
}

fn all_features() -> BTreeSet<SandboxFeature> {
    BTreeSet::from([
        SandboxFeature::UidSeparation,
        SandboxFeature::NoNewPrivs,
        SandboxFeature::Rlimits,
        SandboxFeature::CgroupLimits,
        SandboxFeature::Landlock { abi: 6 },
        SandboxFeature::Seccomp,
        SandboxFeature::PersonalDataHidden,
    ])
}

fn without(features: &[SandboxFeature]) -> BTreeSet<SandboxFeature> {
    let mut all = all_features();
    for f in features {
        all.remove(f);
    }
    all
}

#[test]
fn a_fully_applied_spawn_attests_everything() {
    let a = attest(&full_applied(), &posture(&[]), &[], &[]);
    assert_eq!(a.level, IsolationLevel::Sandbox);
    assert_eq!(a.features, all_features());
    assert_eq!(a.boundary, MachineBoundary::Container);
    assert_eq!(a.backend, BACKEND_LANDLOCK);
}

#[test]
fn each_missing_mechanism_removes_exactly_its_feature() {
    use SandboxFeature::{
        CgroupLimits, Landlock, NoNewPrivs, PersonalDataHidden, Seccomp, UidSeparation,
    };
    type Edit = fn(&mut Applied);
    let cases: [(Edit, Vec<SandboxFeature>, IsolationLevel, &str); 8] = [
        (
            |a| a.uid = KERNEL_UID,
            vec![UidSeparation],
            IsolationLevel::None,
            BACKEND_LANDLOCK,
        ),
        (
            |a| a.uid = 0,
            vec![UidSeparation],
            IsolationLevel::None,
            BACKEND_LANDLOCK,
        ),
        (
            |a| a.no_new_privs = false,
            vec![NoNewPrivs],
            IsolationLevel::None,
            BACKEND_LANDLOCK,
        ),
        (
            |a| a.cgroup = false,
            vec![CgroupLimits],
            IsolationLevel::Sandbox,
            BACKEND_LANDLOCK,
        ),
        (
            |a| a.seccomp = None,
            vec![Seccomp],
            IsolationLevel::Sandbox,
            BACKEND_LANDLOCK,
        ),
        // Partial enforcement is not Landlock, and without Landlock nothing is hidden.
        (
            |a| a.landlock.status = LandlockStatus::PartiallyEnforced,
            vec![Landlock { abi: 6 }, PersonalDataHidden],
            IsolationLevel::Sandbox,
            BACKEND_UID,
        ),
        (
            |a| a.hidden_ok = false,
            vec![PersonalDataHidden],
            IsolationLevel::Sandbox,
            BACKEND_LANDLOCK,
        ),
        // Without a known ABI it is not Landlock either, and hides nothing.
        (
            |a| a.landlock.abi = None,
            vec![Landlock { abi: 6 }, PersonalDataHidden],
            IsolationLevel::Sandbox,
            BACKEND_UID,
        ),
    ];
    for (edit, missing, level, backend) in cases {
        let mut applied = full_applied();
        edit(&mut applied);
        let a = attest(&applied, &posture(&[]), &[], &[]);
        assert_eq!(a.features, without(&missing), "{missing:?}");
        assert_eq!(
            (a.level, a.backend.as_str()),
            (level, backend),
            "{missing:?}"
        );
    }
}

#[test]
fn personal_data_is_hidden_only_when_every_ungranted_mount_is() {
    let p = posture(&["/mnt/host/Projects", "/data"]);
    let hidden = |paths: &[&str]| paths.iter().map(PathBuf::from).collect::<Vec<_>>();
    assert!(personal_data_hidden(
        &p,
        &hidden(&["/mnt/host/Projects", "/data"]),
        &[]
    ));
    assert!(!personal_data_hidden(
        &p,
        &hidden(&["/mnt/host/Projects"]),
        &[]
    ));
    // A mount a human granted as a whole need not be hidden.
    assert!(personal_data_hidden(
        &p,
        &hidden(&["/mnt/host/Projects"]),
        &hidden(&["/data"])
    ));
    // A grant strictly inside a mount does not exempt the mount: it still
    // needs a hidden ancestor (fail closed).
    assert!(!personal_data_hidden(
        &p,
        &hidden(&["/mnt/host/Projects"]),
        &hidden(&["/data/sub"])
    ));
    // Empty or relative paths neither hide nor exempt anything.
    assert!(!personal_data_hidden(
        &p,
        &hidden(&["", "/mnt/host/Projects"]),
        &[]
    ));
    assert!(!personal_data_hidden(
        &p,
        &hidden(&["/mnt/host/Projects"]),
        &hidden(&[""])
    ));
    assert!(!personal_data_hidden(
        &p,
        &hidden(&["/mnt/host/Projects"]),
        &hidden(&["data"])
    ));
    // A hidden ancestor covers the mount.
    assert!(personal_data_hidden(
        &p,
        &hidden(&["/mnt/host", "/data"]),
        &[]
    ));
    assert!(personal_data_hidden(&posture(&[]), &[], &[]));
    // A personal posture without a mount list (unreadable mount table, or
    // forced) hides nothing that is known.
    let mut unknown = posture(&[]);
    unknown.kind = PostureKind::Personal;
    assert!(!personal_data_hidden(&unknown, &[], &[]));
    assert!(
        !attest(&full_applied(), &unknown, &[], &[])
            .features
            .contains(&SandboxFeature::PersonalDataHidden)
    );

    let applied = full_applied();
    let a = attest(&applied, &p, &["/mnt/host/Projects"], &[]);
    assert!(!a.features.contains(&SandboxFeature::PersonalDataHidden));
    let a = attest(&applied, &p, &["/mnt/host/Projects", "/data"], &[]);
    assert!(a.features.contains(&SandboxFeature::PersonalDataHidden));
}

/// A record only attests the spawn and launch it was produced for.
#[test]
fn records_of_another_spawn_or_launch_attest_nothing() {
    let p = posture(&[]);
    let (started, request) = started(&full_applied(), &[]);
    assert!(from_applied(&started, &request, KERNEL_UID, &p, &[]).is_some());

    let mut other = request.clone();
    other.spawn_id = SpawnId::new();
    assert_eq!(from_applied(&started, &other, KERNEL_UID, &p, &[]), None);

    let mut changed = request.clone();
    changed.args.push("--release".into());
    assert_eq!(from_applied(&started, &changed, KERNEL_UID, &p, &[]), None);

    let mut swapped = started.clone();
    swapped.applied.spawn_id = SpawnId::new();
    assert_eq!(from_applied(&swapped, &request, KERNEL_UID, &p, &[]), None);

    let mut forged = started;
    forged.applied.launch_digest = "0".repeat(64);
    assert_eq!(from_applied(&forged, &request, KERNEL_UID, &p, &[]), None);
}

#[test]
fn a_start_must_cover_its_prediction() {
    let caps = capabilities();
    let predicted = predicted(
        Some(&caps),
        &profile("workspace"),
        MachineBoundary::Container,
    );
    let p = posture(&[]);
    let actual = attest(&full_applied(), &p, &[], &[]);
    assert!(covers(&actual, &predicted));
    let mut weaker = full_applied();
    weaker.hidden_ok = false;
    assert!(!covers(&attest(&weaker, &p, &[], &[]), &predicted));
    let mut root = full_applied();
    root.uid = 0;
    assert!(!covers(&attest(&root, &p, &[], &[]), &predicted));
}

fn capabilities() -> HelperCapabilities {
    let text = std::fs::read_to_string(format!(
        "{}/tests/golden/hello_ok.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    match HelperMessage::decode(&text).unwrap() {
        HelperMessage::HelloOk(ok) => *ok.capabilities.unwrap(),
        other => panic!("{other:?}"),
    }
}

fn profile(name: &str) -> std::sync::Arc<Profile> {
    let ctx = PathContext {
        paths: Paths::for_layout(&InstallLayout::LinuxFhs).unwrap(),
        tool_uid: 1000,
    };
    ProfileSet::from_texts(FACTORY, &ctx)
        .get(&ProfileName::new(name).unwrap())
        .unwrap()
}

#[test]
fn predictions_follow_the_handshake() {
    let caps = capabilities();
    let workspace = profile("workspace");
    let a = predicted(Some(&caps), &workspace, MachineBoundary::Vm);
    assert_eq!(a.features, all_features());
    assert_eq!(
        (a.level, a.boundary, a.backend.as_str()),
        (
            IsolationLevel::Sandbox,
            MachineBoundary::Vm,
            BACKEND_LANDLOCK
        )
    );

    // service-lisa does not hide personal mounts.
    let lisa = predicted(Some(&caps), &profile("service-lisa"), MachineBoundary::Vm);
    assert_eq!(
        lisa.features,
        without(&[SandboxFeature::PersonalDataHidden])
    );

    let mut degraded = caps.clone();
    degraded.landlock.fs = false;
    degraded.seccomp.available = false;
    degraded.cgroup.delegated = false;
    let a = predicted(Some(&degraded), &workspace, MachineBoundary::Container);
    assert_eq!(
        a.features,
        BTreeSet::from([
            SandboxFeature::UidSeparation,
            SandboxFeature::NoNewPrivs,
            SandboxFeature::Rlimits
        ])
    );
    assert_eq!(
        (a.level, a.backend.as_str()),
        (IsolationLevel::Sandbox, BACKEND_UID)
    );

    let mut shared = caps;
    shared.uid_separation = false;
    assert_eq!(
        predicted(Some(&shared), &workspace, MachineBoundary::Container).level,
        IsolationLevel::None
    );

    let mut no_nnp = capabilities();
    no_nnp.no_new_privs = false;
    let a = predicted(Some(&no_nnp), &workspace, MachineBoundary::Container);
    assert!(!a.features.contains(&SandboxFeature::NoNewPrivs));
    assert_eq!(a.level, IsolationLevel::None);

    let none = predicted(None, &workspace, MachineBoundary::Container);
    assert_eq!(none, none_attestation(MachineBoundary::Container));
    assert_eq!(
        (none.level, none.backend.as_str()),
        (IsolationLevel::None, BACKEND_NONE)
    );
    assert!(none.features.is_empty());
}

/// A failed selftest of the identity a profile runs as removes what the
/// check disproved; the other identity's failures do not matter.
#[test]
fn selftest_failures_remove_what_they_disproved() {
    let workspace = profile("workspace");
    let lisa_profile = profile("service-lisa");
    for (tool, harness, workspace_missing, lisa_missing) in [
        (
            vec!["landlock_write"],
            vec![],
            vec![
                SandboxFeature::Landlock { abi: 6 },
                SandboxFeature::PersonalDataHidden,
            ],
            vec![],
        ),
        (
            vec!["seccomp"],
            vec![],
            vec![SandboxFeature::Seccomp],
            vec![],
        ),
        (
            vec![],
            vec!["uid"],
            vec![],
            vec![SandboxFeature::UidSeparation],
        ),
        // The launcher could not join the cgroup (#142 review).
        (
            vec!["cgroup"],
            vec![],
            vec![SandboxFeature::CgroupLimits],
            vec![],
        ),
        (
            vec!["not_run"],
            vec![],
            vec![
                SandboxFeature::UidSeparation,
                SandboxFeature::CgroupLimits,
                SandboxFeature::Landlock { abi: 6 },
                SandboxFeature::PersonalDataHidden,
                SandboxFeature::Seccomp,
            ],
            vec![],
        ),
    ] {
        let mut failed = capabilities();
        failed.selftest.tool.failed = tool.iter().map(|c| (*c).to_owned()).collect();
        failed.selftest.harness.failed = harness.iter().map(|c| (*c).to_owned()).collect();
        let w = predicted(Some(&failed), &workspace, MachineBoundary::Vm);
        assert_eq!(
            w.features,
            without(&workspace_missing),
            "{tool:?} {harness:?}"
        );
        let l = predicted(Some(&failed), &lisa_profile, MachineBoundary::Vm);
        let mut lisa_expected = without(&[SandboxFeature::PersonalDataHidden]);
        for f in &lisa_missing {
            lisa_expected.remove(f);
        }
        assert_eq!(l.features, lisa_expected, "{tool:?} {harness:?}");
    }
}

#[test]
fn handshake_facts_map_the_report_for_t07() {
    let mut caps = capabilities();
    caps.selftest.harness.failed = vec!["seccomp".into()];
    let facts = handshake_facts(&caps, &profile("workspace"));
    assert_eq!(facts.backend, BACKEND_LANDLOCK);
    assert!(facts.uid_separation && facts.cgroup_delegated && facts.egress_filter);
    assert_eq!(facts.landlock_abi, Some(6));
    assert_eq!(facts.features, all_features());
    assert_eq!(facts.caps, ["kill", "setgid", "setuid"]);
    assert_eq!(facts.selftest_failed, ["harness:seccomp"]);
    // An unverified filter is not an enforced one, nor an uninstalled one
    // with a stale verification time.
    let mut stale = caps.clone();
    stale.egress_filter.installed = false;
    assert!(!handshake_facts(&stale, &profile("workspace")).egress_filter);
    caps.egress_filter.verified_at = None;
    assert!(!handshake_facts(&caps, &profile("workspace")).egress_filter);
}

/// T02 decides on the prediction, so it must not promise more than the
/// posture lets a start be attested: T07 withholds `PersonalDataHidden`
/// when the mounts are unknown or one is named only lossily (M0), and a
/// personal posture without mounts hides nothing.
#[test]
fn the_prediction_follows_what_the_posture_allows() {
    let caps = capabilities();
    let workspace = profile("workspace");
    let hidden = SandboxFeature::PersonalDataHidden;
    let mut allowed = posture(&["/home/alice"]);
    allowed.sandbox_features.insert(hidden);
    assert!(
        predicted_for(Some(&caps), &workspace, &allowed)
            .features
            .contains(&hidden)
    );
    assert_eq!(
        predicted_for(Some(&caps), &workspace, &allowed),
        predicted(Some(&caps), &workspace, allowed.boundary)
    );

    // T07 withheld it: unknown mounts, or a mount point that is not UTF-8.
    let mut withheld = allowed.clone();
    withheld.sandbox_features.remove(&hidden);
    let p = predicted_for(Some(&caps), &workspace, &withheld);
    assert!(!p.features.contains(&hidden));
    assert_eq!(
        p.level,
        predicted(Some(&caps), &workspace, withheld.boundary).level
    );

    // A personal posture with no mounts to hide.
    let mut empty = allowed.clone();
    empty.personal_mounts.clear();
    assert!(
        !predicted_for(Some(&caps), &workspace, &empty)
            .features
            .contains(&hidden)
    );
    // A disposable one with none is fine.
    let mut disposable = posture(&[]);
    disposable.sandbox_features.insert(hidden);
    assert!(
        predicted_for(Some(&caps), &workspace, &disposable)
            .features
            .contains(&hidden)
    );

    // Whatever the posture, a start that is attested without hiding still
    // covers the bounded prediction, and T02 never saw the feature.
    let mut unhidden = full_applied();
    unhidden.hidden_ok = false;
    let actual = attest(&unhidden, &withheld, &[], &[]);
    assert!(covers(
        &actual,
        &predicted_for(Some(&caps), &workspace, &withheld)
    ));
    assert!(!covers(
        &actual,
        &predicted(Some(&caps), &workspace, withheld.boundary)
    ));
}
