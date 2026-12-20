//! The posture decision and the degraded-reason registry (T07 §4.5–§4.6).

mod support;

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{
    EgressControl, IsolationAttestation, IsolationLevel, MachineBoundary, Posture, PostureKind,
    PrincipalSeparation, SandboxFeature, isolation_satisfied,
};
use andromeda_env::hostfs::FixtureSys;
use andromeda_env::linux::mounts::{
    DECLARED_RULE, NOT_UTF8_RULE, SHARED_FS_RULE, UNKNOWN_BIND_RULE, WORKSPACE_HOME_RULE,
    declared_unhideable,
};
use andromeda_env::overrides::{DeployPosture, HarnessPosture, PostureConfig};
use andromeda_env::registry::{REGISTRY, Severity, reason};
use andromeda_env::report::{
    EnvReport, IdentityFinding, KernelFinding, LimitSource, MountClass, MountFinding, OsInfo,
    PackageChannelAnchors, PackageChannelFacts, PackageChannelMode, PackageChannelWithdrawn,
    Platform, Reliability, UsernsFinding,
};
use andromeda_env::{EnvProbe, LinuxProbe, ProbeContext, determine};
use chrono::{DateTime, Utc};
use support::Tree;

fn now() -> DateTime<Utc> {
    "2026-12-03T15:00:02Z".parse().unwrap()
}

/// A capable Docker container: the golden report.
fn capable() -> EnvReport {
    serde_json::from_str(include_str!("golden/env_report.json")).unwrap()
}

fn codes(report: &EnvReport, cfg: &PostureConfig) -> Vec<String> {
    determine(report, cfg, now())
        .posture
        .degraded
        .into_iter()
        .map(|r| r.code)
        .collect()
}

fn personal(point: &str, rule: &str) -> MountFinding {
    MountFinding {
        mount_point: point.into(),
        fstype: "ext4".into(),
        root: "/srv/x".into(),
        class: MountClass::Personal,
        rule: rule.into(),
        reliability: Some(Reliability::Medium),
    }
}

fn mounts(report: &mut EnvReport) -> &mut Vec<MountFinding> {
    report.mounts.as_mut().unwrap()
}

#[test]
fn the_registry_is_locked() {
    let locked = [
        ("boundary_unknown", Severity::Security),
        ("cgroup_not_delegated", Severity::Resource),
        ("egress_not_enforced", Severity::Security),
        ("egress_uncontrolled", Severity::Security),
        ("harness_unsandboxed", Severity::Security),
        ("landlock_abi_limited", Severity::Hint),
        ("landlock_unavailable", Severity::Security),
        ("lisa_web_loopback_trusted", Severity::Security),
        ("no_machine_boundary", Severity::Security),
        ("no_privileged_helper", Severity::Security),
        ("package_channel_detection_only", Severity::Security),
        ("package_channel_withdrawn", Severity::Security),
        ("personal_data_unhidden", Severity::Security),
        ("resources_below_minimum", Severity::Resource),
        ("sandbox_selftest_failed", Severity::Security),
        ("seccomp_unavailable", Severity::Security),
        ("single_uid_platform", Severity::Security),
        ("uid_separation_unavailable", Severity::Security),
        ("workspace_looks_like_home", Severity::Security),
    ];
    let actual: Vec<(&str, Severity)> = REGISTRY.iter().map(|(c, s, _)| (*c, *s)).collect();
    assert_eq!(actual, locked);
    assert_eq!(
        reason("egress_uncontrolled", Some("x")).message,
        "There is no egress control at all (x)"
    );
}

#[test]
fn a_capable_container_is_disposable_and_not_degraded() {
    let d = determine(&capable(), &PostureConfig::default(), now());
    let p = &d.posture;
    assert_eq!(
        (p.kind, p.boundary),
        (PostureKind::Disposable, MachineBoundary::Container)
    );
    assert_eq!(
        (p.principal_separation, p.egress_control),
        (PrincipalSeparation::Full, EgressControl::Enforced)
    );
    assert_eq!(p.sandbox_backend, "linux-landlock");
    assert_eq!(
        (p.cpu_limit_millis, p.memory_limit_bytes),
        (Some(2000), Some(6 << 30))
    );
    assert_eq!(p.degraded, Vec::new());
    assert_eq!(p.determined_at, now());
    let ids: Vec<&str> = d
        .explain
        .boundary_signals
        .iter()
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(ids, ["pid1_andromeda_init", "dockerenv", "overlay_root"]);
    assert_eq!(d.explain.kind_reasons, Vec::<String>::new());
}

type Edit = fn(&mut EnvReport);

/// `(edit, kind, separation, egress, degraded codes)`.
const CASES: &[(
    Edit,
    PostureKind,
    PrincipalSeparation,
    EgressControl,
    &[&str],
)] = &[
    // docker-default: no delegation, no packet filter, Landlock ABI 2.
    (
        |r| {
            let s = r.sandbox.as_mut().unwrap();
            s.cgroup_delegated = false;
            s.egress_filter = false;
            s.features.remove(&SandboxFeature::Landlock { abi: 6 });
            s.features.insert(SandboxFeature::Landlock { abi: 2 });
        },
        PostureKind::Disposable,
        PrincipalSeparation::Full,
        EgressControl::Cooperative,
        &[
            "cgroup_not_delegated",
            "egress_not_enforced",
            "landlock_abi_limited",
            "lisa_web_loopback_trusted",
        ],
    ),
    // No Landlock at all.
    (
        |r| {
            let s = r.sandbox.as_mut().unwrap();
            s.features.retain(|f| {
                !matches!(
                    f,
                    SandboxFeature::Landlock { .. } | SandboxFeature::PersonalDataHidden
                )
            });
        },
        PostureKind::Disposable,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &["landlock_unavailable"],
    ),
    // k8s non-root: no helper.
    (
        |r| r.sandbox = None,
        PostureKind::Disposable,
        PrincipalSeparation::Degraded,
        EgressControl::Cooperative,
        &[
            "egress_not_enforced",
            "lisa_web_loopback_trusted",
            "no_privileged_helper",
        ],
    ),
    // No helper and no proxy.
    (
        |r| {
            r.sandbox = None;
            r.egress_proxy_running = false;
        },
        PostureKind::Disposable,
        PrincipalSeparation::Degraded,
        EgressControl::None,
        &[
            "egress_uncontrolled",
            "lisa_web_loopback_trusted",
            "no_privileged_helper",
        ],
    ),
    // A personal mount that Landlock hides.
    (
        |r| {
            mounts(r).push(personal("/data", UNKNOWN_BIND_RULE));
        },
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &[],
    ),
    // A personal mount without hiding.
    (
        |r| {
            mounts(r).push(personal("/mnt/host/Projects", SHARED_FS_RULE));
            r.sandbox
                .as_mut()
                .unwrap()
                .features
                .remove(&SandboxFeature::PersonalDataHidden);
        },
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &["personal_data_unhidden"],
    ),
    // Bare metal and unknown boundaries: personal, and with no mount listed
    // nothing is known to be hidden.
    (
        |r| r.boundary.detected = MachineBoundary::None,
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &["no_machine_boundary", "personal_data_unhidden"],
    ),
    (
        |r| r.boundary.detected = MachineBoundary::Unknown,
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &["boundary_unknown", "personal_data_unhidden"],
    ),
    // Shared UIDs, selftest failures, missing seccomp.
    (
        |r| {
            r.identity.tool_uid = Some(951);
            let s = r.sandbox.as_mut().unwrap();
            s.selftest_failed = vec!["tool:landlock_write".into()];
            s.features.remove(&SandboxFeature::Seccomp);
        },
        PostureKind::Disposable,
        PrincipalSeparation::Degraded,
        EgressControl::Enforced,
        &[
            "sandbox_selftest_failed",
            "seccomp_unavailable",
            "uid_separation_unavailable",
        ],
    ),
    // The selftest's UID check did not run, so T06 dropped UidSeparation
    // although the handshake's uid_separation is still true.
    (
        |r| {
            let s = r.sandbox.as_mut().unwrap();
            s.selftest_failed = vec!["tool:not_run".into()];
            s.features.remove(&SandboxFeature::UidSeparation);
        },
        PostureKind::Disposable,
        PrincipalSeparation::Degraded,
        EgressControl::Enforced,
        &["sandbox_selftest_failed", "uid_separation_unavailable"],
    ),
    // An unsandboxed LISA, small resources, a single-UID platform: never
    // separated, even with three distinct UIDs.
    (
        |r| {
            r.harness_attestation.as_mut().unwrap().level = IsolationLevel::None;
            r.resources.memory_limit_bytes = Some(4 << 30);
            r.platform = Platform::Android;
        },
        PostureKind::Disposable,
        PrincipalSeparation::Degraded,
        EgressControl::Enforced,
        &[
            "harness_unsandboxed",
            "resources_below_minimum",
            "single_uid_platform",
        ],
    ),
];

#[test]
fn degradations_follow_the_registry_table() {
    for (i, (edit, kind, separation, egress, expected)) in CASES.iter().enumerate() {
        let mut report = capable();
        edit(&mut report);
        let p = determine(&report, &PostureConfig::default(), now()).posture;
        assert_eq!(
            (p.kind, p.principal_separation, p.egress_control),
            (*kind, *separation, *egress),
            "case {i}"
        );
        assert_eq!(
            codes(&report, &PostureConfig::default()),
            *expected,
            "case {i}"
        );
    }
}

#[test]
fn full_separation_needs_the_uid_feature_and_more_than_one_uid() {
    let separation = |report: &EnvReport| {
        let p = determine(report, &PostureConfig::default(), now()).posture;
        let codes: Vec<String> = p.degraded.into_iter().map(|r| r.code).collect();
        (p.principal_separation, codes)
    };
    assert_eq!(separation(&capable()).0, PrincipalSeparation::Full);

    // The helper still says uid_separation, but its selftest's UID check
    // failed or did not run and T06 removed the feature.
    for failed in [
        vec![],
        vec!["tool:uid".to_owned()],
        vec!["tool:not_run".to_owned()],
        vec!["tool:spawn".to_owned()],
    ] {
        let mut report = capable();
        let s = report.sandbox.as_mut().unwrap();
        assert!(s.uid_separation);
        s.features.remove(&SandboxFeature::UidSeparation);
        s.selftest_failed.clone_from(&failed);
        let (got, codes) = separation(&report);
        assert_eq!(got, PrincipalSeparation::Degraded, "{failed:?}");
        assert!(
            codes.contains(&"uid_separation_unavailable".to_owned()),
            "{codes:?}"
        );
    }

    // A single-UID platform is degraded with its own reason, not the UID
    // one: the helper and the three UIDs are fine.
    let mut report = capable();
    report.platform = Platform::Android;
    assert_eq!(
        separation(&report),
        (
            PrincipalSeparation::Degraded,
            vec!["single_uid_platform".to_owned()]
        )
    );
}

#[test]
fn overrides_change_inputs_not_the_verdict() {
    let mut report = capable();
    report.boundary.detected = MachineBoundary::Unknown;
    let assume = |b| PostureConfig {
        harness: HarnessPosture {
            assume_boundary: Some(b),
            ..HarnessPosture::default()
        },
        ..PostureConfig::default()
    };
    let d = determine(&report, &assume(MachineBoundary::Vm), now());
    assert_eq!(
        (d.posture.kind, d.posture.boundary),
        (PostureKind::Disposable, MachineBoundary::Vm)
    );
    assert_eq!(d.explain.overrides_applied, ["assume_boundary"]);
    // Only container or vm may be assumed, and only over `unknown`.
    assert_eq!(
        determine(&report, &assume(MachineBoundary::None), now())
            .posture
            .boundary,
        MachineBoundary::Unknown
    );
    report.boundary.detected = MachineBoundary::None;
    assert_eq!(
        determine(&report, &assume(MachineBoundary::Vm), now())
            .posture
            .boundary,
        MachineBoundary::None
    );

    let mut report = capable();
    mounts(&mut report).push(personal("/data", UNKNOWN_BIND_RULE));
    let waive = PostureConfig {
        harness: HarnessPosture {
            not_personal: vec!["/data".into()],
            ..HarnessPosture::default()
        },
        ..PostureConfig::default()
    };
    let d = determine(&report, &waive, now());
    assert_eq!(
        (d.posture.kind, d.explain.overrides_applied.clone()),
        (PostureKind::Disposable, vec!["not_personal".to_owned()])
    );

    let forced = PostureConfig {
        deploy: DeployPosture {
            force_personal: true,
            ..DeployPosture::default()
        },
        ..PostureConfig::default()
    };
    let d = determine(&capable(), &forced, now());
    assert_eq!(
        (d.posture.kind, d.explain.kind_reasons.clone()),
        (PostureKind::Personal, vec!["forced_personal".to_owned()])
    );
    let codes: Vec<&str> = d.posture.degraded.iter().map(|r| r.code.as_str()).collect();
    assert_eq!(codes, ["personal_data_unhidden"]);
}

#[test]
fn a_personal_posture_that_lists_no_mount_hides_nothing() {
    let attested = |p: &Posture| {
        let provided = IsolationAttestation {
            level: IsolationLevel::Sandbox,
            features: p.sandbox_features.clone(),
            boundary: p.boundary,
            backend: p.sandbox_backend.clone(),
        };
        isolation_satisfied(IsolationLevel::MicroVm, &provided, p)
    };
    let hidden = |p: &Posture| {
        p.sandbox_features
            .contains(&SandboxFeature::PersonalDataHidden)
    };
    let unhidden = |p: &Posture| {
        p.degraded
            .iter()
            .any(|r| r.code == "personal_data_unhidden")
    };
    // Forced personal by either ring, nothing declared: the personal data
    // is somewhere unlisted, so nothing is known to be hidden, as T06's
    // prediction says too.
    for (deploy, harness) in [(true, false), (false, true)] {
        let cfg = PostureConfig {
            deploy: DeployPosture {
                force_personal: deploy,
                ..DeployPosture::default()
            },
            harness: HarnessPosture {
                force_personal: harness,
                ..HarnessPosture::default()
            },
            ..PostureConfig::default()
        };
        let p = determine(&capable(), &cfg, now()).posture;
        assert_eq!(p.kind, PostureKind::Personal);
        assert_eq!(p.personal_mounts, Vec::<PathBuf>::new());
        assert!(!hidden(&p) && unhidden(&p));
        assert!(!attested(&p));
        // A declared path gives the posture something to hide.
        let mut declared = cfg.clone();
        declared.deploy.personal_mounts = vec!["/data/personal".into()];
        let p = determine(&capable(), &declared, now()).posture;
        assert!(hidden(&p) && !unhidden(&p));
        assert!(attested(&p));
    }
    // No provable boundary, no personal mount: the same.
    let mut report = capable();
    report.boundary.detected = MachineBoundary::None;
    let p = determine(&report, &PostureConfig::default(), now()).posture;
    assert!(!hidden(&p) && unhidden(&p));
    // A disposable posture keeps the helper's feature.
    let p = determine(&capable(), &PostureConfig::default(), now()).posture;
    assert_eq!(p.kind, PostureKind::Disposable);
    assert!(hidden(&p) && !unhidden(&p));
}

#[test]
fn nothing_widens_the_kind() {
    // Every combination of personal mounts, declarations, forcing, waivers
    // and assumed boundaries: adding a personal mount, a declaration or
    // forcing never makes the posture disposable, and a declared mount or
    // path is never waived.
    let candidates = [
        personal("/srv/photos", DECLARED_RULE),
        personal("/data", UNKNOWN_BIND_RULE),
    ];
    let boundaries = [
        MachineBoundary::Container,
        MachineBoundary::Vm,
        MachineBoundary::Unknown,
        MachineBoundary::None,
    ];
    for mask in 0..8_u8 {
        for forced in 0..4_u8 {
            for waive in [
                vec![],
                vec![PathBuf::from("/data")],
                vec![PathBuf::from("/srv"), "/data".into()],
            ] {
                for boundary in boundaries {
                    for assume in [None, Some(MachineBoundary::Vm)] {
                        let mut report = capable();
                        report.boundary.detected = boundary;
                        let cfg = |force: u8, declare: bool| PostureConfig {
                            deploy: DeployPosture {
                                force_personal: force & 1 != 0,
                                personal_mounts: if declare {
                                    vec!["/data/personal".into()]
                                } else {
                                    Vec::new()
                                },
                            },
                            harness: HarnessPosture {
                                force_personal: force & 2 != 0,
                                not_personal: waive.clone(),
                                assume_boundary: assume,
                            },
                            ..PostureConfig::default()
                        };
                        let base = determine(&report, &cfg(0, false), now()).posture.kind;
                        let added: Vec<MountFinding> = candidates
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, m)| m.clone())
                            .collect();
                        mounts(&mut report).extend(added);
                        let declare = mask & 4 != 0;
                        let p = determine(&report, &cfg(forced, declare), now()).posture;
                        if base == PostureKind::Personal || forced != 0 || declare {
                            assert_eq!(p.kind, PostureKind::Personal);
                        }
                        if declare {
                            assert!(p.personal_mounts.contains(&PathBuf::from("/data/personal")));
                        }
                        if mask & 1 != 0 {
                            assert!(p.personal_mounts.contains(&PathBuf::from("/srv/photos")));
                            assert_eq!(p.kind, PostureKind::Personal);
                        }
                        // The helper's features, less PersonalDataHidden for a
                        // personal posture that lists no mount.
                        let mut expected = report.sandbox.as_ref().unwrap().features.clone();
                        if p.kind == PostureKind::Personal && p.personal_mounts.is_empty() {
                            expected.remove(&SandboxFeature::PersonalDataHidden);
                        }
                        let features: BTreeSet<_> = p.sandbox_features.clone();
                        assert_eq!(features, expected);
                    }
                }
            }
        }
    }
}

fn declaring(paths: &[&str], not_personal: &[&str]) -> PostureConfig {
    PostureConfig {
        deploy: DeployPosture {
            personal_mounts: paths.iter().map(PathBuf::from).collect(),
            ..DeployPosture::default()
        },
        harness: HarnessPosture {
            not_personal: not_personal.iter().map(PathBuf::from).collect(),
            ..HarnessPosture::default()
        },
        ..PostureConfig::default()
    }
}

#[test]
fn a_declared_path_inside_a_waived_mount_stays_personal() {
    // The deployment declares /data/personal; /data is a bind of unknown
    // origin that Ring 1 waives. The mount goes, the declaration stays.
    let mut report = capable();
    mounts(&mut report).push(personal("/data", UNKNOWN_BIND_RULE));
    let d = determine(&report, &declaring(&["/data/personal"], &["/data"]), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/data/personal")]);
    assert_eq!(d.explain.kind_reasons, ["personal_mounts_present"]);
    assert_eq!(d.explain.overrides_applied, ["not_personal"]);
    // Waiving everything changes nothing for the declaration.
    let d = determine(&report, &declaring(&["/data/personal"], &["/"]), now());
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/data/personal")]);
    assert_eq!(d.posture.kind, PostureKind::Personal);

    // Collected: mounts() notes that the declared path is no mount point.
    let tree = container(Some(
        "36 35 0:30 / / rw - overlay overlay rw\n\
         30 36 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
         40 36 8:1 /srv/data /data rw - ext4 /dev/sda1 rw\n",
    ));
    let deploy = DeployPosture {
        personal_mounts: vec!["/data/personal".into()],
        ..DeployPosture::default()
    };
    let report = collect_declared(&tree, Some(950), &deploy);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("declared personal path /data/personal has no mount")),
        "{:?}",
        report.notes
    );
    let d = determine(&report, &declaring(&["/data/personal"], &["/data"]), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/data/personal")]);
}

#[test]
fn a_declared_path_counts_without_a_mount_or_a_mount_table() {
    // Inside the container's root filesystem, no waiver: the golden report
    // has only the overlay root and the state volume.
    let d = determine(&capable(), &declaring(&["/data/personal"], &[]), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/data/personal")]);
    assert_eq!(d.explain.kind_reasons, ["personal_mounts_present"]);
    // Hidden by the helper: no degradation.
    assert_eq!(d.posture.degraded, Vec::new());

    // The mount table unknown: the declaration is still known.
    let mut report = capable();
    report.mounts = None;
    let d = determine(&report, &declaring(&["/data/personal"], &["/"]), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/data/personal")]);
    assert_eq!(
        d.explain.kind_reasons,
        ["personal_mounts_present", "mounts_unknown"]
    );
    assert!(
        !d.posture
            .sandbox_features
            .contains(&SandboxFeature::PersonalDataHidden)
    );
}

const CONTAINER_MOUNTS: &str = "36 35 0:30 / / rw - overlay overlay rw\n\
     30 36 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
     40 36 8:1 /home/alice/code /workspace rw - ext4 /dev/sda1 rw\n";

/// A Docker container; without `mountinfo` its mount table is unreadable.
fn container(mountinfo: Option<&str>) -> Tree {
    let tree = Tree::new()
        .file("/proc/1/comm", "andromeda-init\n")
        .file("/.dockerenv", "")
        .file("/proc/self/cgroup", "0::/\n")
        .file("/proc/meminfo", "MemTotal:       16777216 kB\n")
        .file("/sys/devices/system/cpu/online", "0-3\n")
        .file("/sys/fs/cgroup/memory.max", "6442450944\n")
        .file("/sys/fs/cgroup/cpu.max", "200000 100000\n");
    match mountinfo {
        Some(text) => tree.file("/proc/self/mountinfo", text),
        None => tree,
    }
}

/// Collect with the kernel account resolved as 950 and the given
/// effective UID.
fn collect_on(tree: &Tree, euid: Option<u32>) -> EnvReport {
    collect_declared(tree, euid, &DeployPosture::default())
}

fn collect_declared(tree: &Tree, euid: Option<u32>, deploy: &DeployPosture) -> EnvReport {
    let fs = tree.fs();
    let sys = FixtureSys {
        landlock_abi: Some(6),
        euid,
        available_parallelism: Some(2),
    };
    let sandbox = capable().sandbox.unwrap();
    let ctx = ProbeContext {
        fs: &fs,
        sys: &sys,
        sandbox: Some(&sandbox),
        harness_attestation: None,
        egress_proxy_running: true,
        host_channel_vsock: false,
        deploy,
        identity: IdentityFinding {
            kernel_uid: Some(950),
            harness_uid: Some(951),
            tool_uid: Some(1000),
        },
        ours: vec!["/var/lib/andromeda".into(), "/workspace".into()],
        workspace: vec!["/workspace".into()],
        arch: "x86_64",
        now: now(),
    };
    LinuxProbe.collect(&ctx)
}

#[test]
fn collect_then_determine_on_a_fixture() {
    let report = collect_on(&container(Some(CONTAINER_MOUNTS)), Some(950));
    assert_eq!(report.boundary.detected, MachineBoundary::Container);
    assert_eq!(report.resources.memory_limit_bytes, Some(6 << 30));
    assert_eq!(report.identity.kernel_uid, Some(950));
    let d = determine(&report, &PostureConfig::default(), now());
    // The workspace is a bind of the host user's home: personal, but hidden.
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/workspace")]);
    assert_eq!(d.explain.kind_reasons, ["personal_mounts_present"]);
    assert_eq!(d.posture.principal_separation, PrincipalSeparation::Full);
    assert_eq!(d.posture.degraded, Vec::new());
    assert!(d.posture.digest().is_ok());
}

/// Rootless Podman: named volumes in the user's home, runtime files bound
/// from a tmpfs under `$XDG_RUNTIME_DIR`, `/dev/null` masks over `/proc`.
const PODMAN_ROOTLESS_MOUNTS: &str = "\
1000 900 0:80 / / rw,relatime - overlay overlay rw,lowerdir=/home/alice/.local/share/containers/storage/overlay/l/A,userxattr
1001 1000 0:82 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1002 1000 0:83 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,uid=1000,gid=1000
1003 1000 0:84 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs rw
1004 1003 0:30 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw
1005 1000 0:39 /containers/overlay-containers/abc/userdata/.containerenv /run/.containerenv rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=700,uid=1000
1006 1000 0:39 /containers/overlay-containers/abc/userdata/hosts /etc/hosts rw,nosuid,nodev,relatime - tmpfs tmpfs rw,mode=700,uid=1000
1007 1000 8:2 /home/alice/.local/share/containers/storage/volumes/andromeda-state/_data /var/lib/andromeda rw,relatime - ext4 /dev/sda2 rw
1008 1000 8:2 /home/alice/.local/share/containers/storage/volumes/andromeda-work/_data /workspace rw,relatime - ext4 /dev/sda2 rw
1009 1001 0:5 /null /proc/kcore ro,nosuid,noexec,relatime - devtmpfs devtmpfs rw
";

#[test]
fn a_rootless_podman_container_is_disposable_without_a_waiver() {
    // Its named volumes are volumes, not a bind of the user's home (the
    // podman-rootless row of T07 §6).
    let report = collect_on(&container(Some(PODMAN_ROOTLESS_MOUNTS)), Some(950));
    assert!(report.mounts.is_some(), "{:?}", report.notes);
    let d = determine(&report, &PostureConfig::default(), now());
    assert_eq!(d.posture.kind, PostureKind::Disposable);
    assert_eq!(d.posture.personal_mounts, Vec::<PathBuf>::new());
    assert_eq!(d.posture.degraded, Vec::new());
}

#[test]
fn an_unknown_uid_is_never_separated() {
    let clear: [fn(&mut IdentityFinding); 3] = [
        |id| id.kernel_uid = None,
        |id| id.harness_uid = None,
        |id| id.tool_uid = None,
    ];
    for (i, clear) in clear.iter().enumerate() {
        let mut report = capable();
        clear(&mut report.identity);
        let p = determine(&report, &PostureConfig::default(), now()).posture;
        assert_eq!(p.principal_separation, PrincipalSeparation::Degraded, "{i}");
        assert_eq!(
            codes(&report, &PostureConfig::default()),
            ["uid_separation_unavailable"],
            "{i}"
        );
    }
}

#[test]
fn collect_keeps_the_kernel_uid_only_when_the_euid_confirms_it() {
    let tree = container(Some(CONTAINER_MOUNTS));
    // Unreadable, root, another account, and the sentinel the effective
    // UID once fell back to: none of them confirms account 950.
    for euid in [None, Some(0), Some(951), Some(u32::MAX)] {
        let report = collect_on(&tree, euid);
        assert_eq!(report.identity.kernel_uid, None, "{euid:?}");
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("the kernel UID is unknown")),
            "{euid:?}"
        );
        let p = determine(&report, &PostureConfig::default(), now()).posture;
        assert_eq!(
            p.principal_separation,
            PrincipalSeparation::Degraded,
            "{euid:?}"
        );
        assert_eq!(
            codes(&report, &PostureConfig::default()),
            ["uid_separation_unavailable"],
            "{euid:?}"
        );
    }
}

#[test]
fn an_unknown_mount_table_is_personal_and_not_hidden() {
    let attested = |p: &Posture| {
        let provided = IsolationAttestation {
            level: IsolationLevel::Sandbox,
            features: p.sandbox_features.clone(),
            boundary: p.boundary,
            backend: p.sandbox_backend.clone(),
        };
        isolation_satisfied(IsolationLevel::MicroVm, &provided, p)
    };
    let known = determine(&capable(), &PostureConfig::default(), now()).posture;
    assert!(attested(&known));

    let mut report = capable();
    report.mounts = None;
    // No waiver or assumed boundary turns "unknown" into "none".
    for waive in [vec![], vec![PathBuf::from("/")]] {
        for assume in [None, Some(MachineBoundary::Vm)] {
            for boundary in [MachineBoundary::Container, MachineBoundary::Unknown] {
                report.boundary.detected = boundary;
                let cfg = PostureConfig {
                    harness: HarnessPosture {
                        not_personal: waive.clone(),
                        assume_boundary: assume,
                        ..HarnessPosture::default()
                    },
                    ..PostureConfig::default()
                };
                let d = determine(&report, &cfg, now());
                let p = &d.posture;
                assert_eq!(p.kind, PostureKind::Personal);
                assert!(
                    d.explain
                        .kind_reasons
                        .contains(&"mounts_unknown".to_owned())
                );
                assert_eq!(p.personal_mounts, Vec::<PathBuf>::new());
                assert!(
                    !p.sandbox_features
                        .contains(&SandboxFeature::PersonalDataHidden)
                );
                assert!(
                    p.degraded
                        .iter()
                        .any(|r| r.code == "personal_data_unhidden")
                );
                assert!(!attested(p));
            }
        }
    }

    // Collected: an unreadable mountinfo gives exactly this. Without it
    // the cgroup cannot be located either, so the limits are unknown too.
    let report = collect_on(&container(None), Some(950));
    assert_eq!(report.mounts, None);
    let d = determine(&report, &PostureConfig::default(), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.explain.kind_reasons, ["mounts_unknown"]);
    assert_eq!(
        codes(&report, &PostureConfig::default()),
        ["personal_data_unhidden", "resources_below_minimum"]
    );

    // An empty table, by contrast, is the claim "no personal data".
    let mut empty = capable();
    empty.mounts = Some(Vec::new());
    assert_eq!(
        determine(&empty, &PostureConfig::default(), now())
            .posture
            .kind,
        PostureKind::Disposable
    );
}

#[test]
fn unknown_limits_are_flagged() {
    let message = |report: &EnvReport| {
        determine(report, &PostureConfig::default(), now())
            .posture
            .degraded
            .into_iter()
            .find(|r| r.code == "resources_below_minimum")
            .map(|r| r.message)
    };
    assert_eq!(message(&capable()), None);
    let mut report = capable();
    report.resources.memory_limit_bytes = None;
    report.resources.memory_source = LimitSource::Unknown;
    assert!(
        message(&report)
            .unwrap()
            .ends_with("(the memory limit is unknown)")
    );
    report.resources.cpu_limit_millis = None;
    assert!(
        message(&report)
            .unwrap()
            .ends_with("(the CPU and memory limits are unknown)")
    );
    // Known and below: no detail.
    let mut small = capable();
    small.resources.cpu_limit_millis = Some(1500);
    assert_eq!(
        message(&small).unwrap(),
        "Fewer than 2 CPUs or less than 5.5 GiB of memory, or a limit is unknown"
    );

    // Collected: a cgroup v1 container whose memory controller has no mount
    // has an unknown memory limit, not the host's 16 GiB.
    let tree =
        container(Some(CONTAINER_MOUNTS)).file("/proc/self/cgroup", "4:memory:/docker/abc\n");
    let report = collect_on(&tree, Some(950));
    assert_eq!(report.resources.memory_limit_bytes, None);
    assert_eq!(report.resources.memory_total_bytes, Some(16 << 30));
    assert!(
        message(&report)
            .unwrap()
            .ends_with("(the memory limit is unknown)")
    );
}

/// Kernel facts at every extreme, for the lock test.
fn kernel_variants() -> Vec<KernelFinding> {
    let none = KernelFinding {
        landlock_abi: None,
        seccomp_mode: None,
        seccomp_filters: None,
        no_new_privs: None,
        yama_ptrace_scope: None,
        userns: UsernsFinding {
            max_user_namespaces: None,
            unprivileged_userns_clone: None,
            apparmor_restrict: None,
        },
        kvm_present: None,
    };
    let mut out = vec![none.clone()];
    for abi in 0..=7 {
        for seccomp in [0, 1, 2] {
            for flag in [false, true] {
                out.push(KernelFinding {
                    landlock_abi: Some(abi),
                    seccomp_mode: Some(seccomp),
                    seccomp_filters: Some(u32::from(seccomp)),
                    no_new_privs: Some(flag),
                    yama_ptrace_scope: Some(abi % 4),
                    userns: UsernsFinding {
                        max_user_namespaces: Some(if flag { 0 } else { 63359 }),
                        unprivileged_userns_clone: Some(flag),
                        apparmor_restrict: Some(!flag),
                    },
                    kvm_present: Some(flag),
                });
            }
        }
    }
    out
}

#[test]
fn kernel_facts_never_change_the_posture() {
    // T07 §4.3.3: sandbox features come only from the helper. An inferred
    // Landlock ABI never yields Landlock, and seccomp_mode = 0 neither
    // yields nor denies Seccomp: no kernel fact changes the posture.
    let bases: [fn(&mut EnvReport); 4] = [
        |_| {},
        |r| r.sandbox = None,
        |r| {
            r.sandbox.as_mut().unwrap().features.retain(|f| {
                !matches!(f, SandboxFeature::Landlock { .. } | SandboxFeature::Seccomp)
            });
        },
        |r| r.boundary.detected = MachineBoundary::Unknown,
    ];
    for (i, base) in bases.iter().enumerate() {
        let mut report = capable();
        base(&mut report);
        let expected = determine(&report, &PostureConfig::default(), now());
        for kernel in kernel_variants() {
            report.kernel = kernel;
            report.os = OsInfo {
                kernel_release: Some("7.0.0".into()),
                arch: "aarch64".into(),
                distro: None,
                pid1_comm: Some("systemd".into()),
            };
            let d = determine(&report, &PostureConfig::default(), now());
            assert_eq!(d, expected, "base {i}: {:?}", report.kernel);
            assert_eq!(
                d.posture.digest().unwrap(),
                expected.posture.digest().unwrap()
            );
        }
    }
}

#[test]
fn collect_never_opens_serials_or_machine_ids() {
    // T07 §4.12, §6: the whole collector, not only the boundary probe.
    let mut tree = container(Some(CONTAINER_MOUNTS))
        .file("/etc/os-release", "PRETTY_NAME=\"Debian\"\n")
        .file("/proc/self/status", "Uid:\t950\t950\t950\t950\n");
    for path in [
        "/sys/class/dmi/id/product_serial",
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_serial",
        "/sys/class/dmi/id/chassis_serial",
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
        "/etc/hostname",
        "/proc/sys/kernel/hostname",
    ] {
        tree = tree.file(path, "secret\n");
    }
    let fs = tree.fs();
    let sys = FixtureSys::default();
    let ctx = ProbeContext {
        fs: &fs,
        sys: &sys,
        sandbox: None,
        harness_attestation: None,
        egress_proxy_running: false,
        host_channel_vsock: true,
        deploy: &DeployPosture::default(),
        identity: IdentityFinding {
            kernel_uid: None,
            harness_uid: None,
            tool_uid: None,
        },
        ours: Vec::new(),
        workspace: Vec::new(),
        arch: "x86_64",
        now: now(),
    };
    let _ = LinuxProbe.collect(&ctx);
    let touched = fs.touched();
    assert!(touched.iter().any(|p| p.ends_with("os-release")));
    for path in &touched {
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(
            !name.ends_with("_serial")
                && !name.ends_with("_uuid")
                && !name.contains("machine-id")
                && name != "hostname",
            "{}",
            path.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn a_mount_point_that_is_not_utf8_is_never_hidden() {
    let attested = |p: &Posture| {
        let provided = IsolationAttestation {
            level: IsolationLevel::Sandbox,
            features: p.sandbox_features.clone(),
            boundary: p.boundary,
            backend: p.sandbox_backend.clone(),
        };
        isolation_satisfied(IsolationLevel::MicroVm, &provided, p)
    };
    // Collected: the table is known, the mount is noted and personal, and
    // the helper's PersonalDataHidden does not reach the posture.
    let tree = container(None).bytes(
        "/proc/self/mountinfo",
        b"36 35 0:30 / / rw - overlay overlay rw\n\
          30 36 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
          60 36 0:50 / /media/caf\xe9 rw - tmpfs tmpfs rw\n",
    );
    let report = collect_on(&tree, Some(950));
    let found = report.mounts.as_deref().expect("the table is known");
    let odd = found.iter().find(|m| m.rule == NOT_UTF8_RULE).unwrap();
    assert_eq!(
        (odd.mount_point.clone(), odd.class),
        (PathBuf::from("/media/caf\u{fffd}"), MountClass::Personal)
    );
    assert!(report.notes.iter().any(|n| n.contains("is not UTF-8")));
    assert!(
        report
            .sandbox
            .as_ref()
            .unwrap()
            .features
            .contains(&SandboxFeature::PersonalDataHidden)
    );
    // Collection does not fail: the report and the posture serialize.
    assert!(report.digest().is_ok());
    let d = determine(&report, &PostureConfig::default(), now());
    let p = &d.posture;
    assert!(p.digest().is_ok());
    assert_eq!(p.kind, PostureKind::Personal);
    assert_eq!(p.personal_mounts, [PathBuf::from("/media/caf\u{fffd}")]);
    assert!(
        !p.sandbox_features
            .contains(&SandboxFeature::PersonalDataHidden)
    );
    assert_eq!(
        codes(&report, &PostureConfig::default()),
        ["personal_data_unhidden"]
    );
    assert!(!attested(p));

    // No waiver removes it, and nothing brings PersonalDataHidden back.
    let waive = PostureConfig {
        harness: HarnessPosture {
            not_personal: vec!["/".into()],
            assume_boundary: Some(MachineBoundary::Vm),
            ..HarnessPosture::default()
        },
        ..PostureConfig::default()
    };
    let p = determine(&report, &waive, now()).posture;
    assert_eq!(p.kind, PostureKind::Personal);
    assert_eq!(p.personal_mounts, [PathBuf::from("/media/caf\u{fffd}")]);
    assert!(
        !p.sandbox_features
            .contains(&SandboxFeature::PersonalDataHidden)
    );
    assert!(!attested(&p));
}

/// The workspace on a disk of its own (root `/`).
const WORKSPACE_DISK_MOUNTS: &str = "36 35 0:30 / / rw - overlay overlay rw\n\
     30 36 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
     40 36 8:17 / /workspace rw - ext4 /dev/sdb1 rw\n";

/// `-v /home:/workspace` with `/home` on its own partition, or a homed
/// home at the workspace: the mount looks like ours (root `/`), but it
/// holds a home. Personal, said so, and the workspace still works: a grant
/// that covers it unhides it (T06 §4.11), so `PersonalDataHidden` stays.
#[test]
fn a_workspace_that_holds_a_home_is_personal_and_says_so() {
    let home = container(Some(WORKSPACE_DISK_MOUNTS)).file("/workspace/alice/.ssh/id_ed25519", "k");
    let report = collect_on(&home, Some(950));
    let found = report.mounts.as_deref().expect("the table is known");
    let ws = found
        .iter()
        .find(|m| m.mount_point == std::path::Path::new("/workspace"))
        .unwrap();
    assert_eq!(ws.rule, WORKSPACE_HOME_RULE);
    let d = determine(&report, &PostureConfig::default(), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.posture.personal_mounts, [PathBuf::from("/workspace")]);
    assert_eq!(d.explain.kind_reasons, ["personal_mounts_present"]);
    assert_eq!(
        codes(&report, &PostureConfig::default()),
        ["workspace_looks_like_home"]
    );
    let r = &d.posture.degraded[0];
    assert!(
        r.message.contains("mount a project directory") && r.message.ends_with("(/workspace)"),
        "{}",
        r.message
    );
    assert!(
        d.posture
            .sandbox_features
            .contains(&SandboxFeature::PersonalDataHidden)
    );

    // Waived by the operator (Ring 1): no longer personal, no reason.
    let waived = declaring(&[], &["/workspace"]);
    let d = determine(&report, &waived, now());
    assert_eq!(d.posture.kind, PostureKind::Disposable);
    assert_eq!(d.posture.degraded, Vec::new());
    assert_eq!(d.explain.overrides_applied, ["not_personal"]);

    // The same disk holding a project: ours, disposable, nothing to say.
    // The agent's own home in it (`/workspace/.home`, where tools leave
    // `.ssh` and `.gnupg`) changes nothing (#127 re-review); `collect`
    // passes it in every workspace spelling.
    let project = container(Some(WORKSPACE_DISK_MOUNTS))
        .file("/workspace/app/.docker/Dockerfile", "FROM x")
        .file("/workspace/app/src/main.rs", "x")
        .file("/workspace/.home/.ssh/known_hosts", "github.com x")
        .dir("/workspace/.home/.gnupg");
    let report = collect_on(&project, Some(950));
    let d = determine(&report, &PostureConfig::default(), now());
    assert_eq!(d.posture.kind, PostureKind::Disposable);
    assert_eq!(d.posture.degraded, Vec::new());
    assert!(
        !report.notes.iter().any(|n| n.contains("looks like a home")),
        "{:?}",
        report.notes
    );
}

/// T04 accepts `/srv/photos/` and `/./srv`; the executor accepts only the
/// normalized spelling, so the posture lists that one.
#[test]
fn declared_paths_are_listed_in_the_executor_spelling() {
    let cfg = declaring(&["/srv/photos/", "/./srv/x", "/srv//y", "/srv/photos"], &[]);
    let d = determine(&capable(), &cfg, now());
    assert_eq!(
        d.posture.personal_mounts,
        [
            PathBuf::from("/srv/photos"),
            PathBuf::from("/srv/x"),
            PathBuf::from("/srv/y")
        ]
    );
    for path in &d.posture.personal_mounts {
        let normalized = andromeda_core::normalized_absolute(path).unwrap();
        assert_eq!(normalized.as_os_str(), path.as_os_str());
    }
    // Spelled otherwise, a path cannot be checked or hidden.
    let tree = Tree::new().dir("/srv/photos");
    for odd in ["/srv/photos/", "/srv/./photos", "srv/photos"] {
        assert_eq!(
            declared_unhideable(&tree.fs(), std::path::Path::new(odd)),
            Some("is not a normalized absolute path"),
            "{odd}"
        );
    }
    assert_eq!(
        declared_unhideable(&tree.fs(), std::path::Path::new("/srv/photos")),
        None
    );
}

/// What T06 cannot open it cannot hide: the actual attestation would lack
/// `PersonalDataHidden`, so the posture must not claim it (T02 then refuses
/// L2 up front instead of the executor killing it with a mismatch).
#[test]
fn a_declared_path_that_cannot_be_hidden_withholds_personal_data_hidden() {
    let deploy = |path: &str| DeployPosture {
        personal_mounts: vec![path.into()],
        ..DeployPosture::default()
    };
    // Present and plain: hidden, nothing degraded.
    let tree = container(Some(CONTAINER_MOUNTS)).dir("/srv/photos/2024");
    let report = collect_declared(&tree, Some(950), &deploy("/srv/photos/"));
    assert_eq!(report.declared_unhideable, Vec::<PathBuf>::new());
    let d = determine(&report, &declaring(&["/srv/photos/"], &[]), now());
    assert!(
        d.posture
            .sandbox_features
            .contains(&SandboxFeature::PersonalDataHidden)
    );
    assert_eq!(d.posture.degraded, Vec::new());

    // Missing, and Fedora Silverblue's `/home -> var/home` on the way.
    let missing = container(Some(CONTAINER_MOUNTS));
    let silverblue = container(Some(CONTAINER_MOUNTS)).dir("/var/home/alice/Photos");
    #[cfg(unix)]
    std::os::unix::fs::symlink("var/home", silverblue.path().join("home")).unwrap();
    for (tree, path, why) in [
        (
            &missing,
            "/srv/photos",
            "does not exist or cannot be checked",
        ),
        (
            &silverblue,
            "/home/alice/Photos",
            "has a symlink on the way",
        ),
    ] {
        let report = collect_declared(tree, Some(950), &deploy(path));
        assert_eq!(report.declared_unhideable, [PathBuf::from(path)], "{path}");
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains(&format!("declared personal path {path} {why}"))),
            "{path}: {:?}",
            report.notes
        );
        assert!(report.digest().is_ok());
        let d = determine(&report, &declaring(&[path], &[]), now());
        assert_eq!(d.posture.kind, PostureKind::Personal, "{path}");
        assert!(
            !d.posture
                .sandbox_features
                .contains(&SandboxFeature::PersonalDataHidden),
            "{path}"
        );
        assert_eq!(
            codes(&report, &declaring(&[path], &[])),
            ["personal_data_unhidden"],
            "{path}"
        );
    }
}

/// `allow_root_package_manager = true` forces the root package channel on
/// even in a personal posture. Until T06-18, files like /etc/passwd are
/// then only detected and restored, so the posture says so (T06 §4.4.3).
/// `auto` is off in a personal posture, and a disposable one has nothing
/// personal to protect.
#[test]
fn a_package_channel_forced_on_in_a_personal_posture_is_detection_only() {
    let personal = PostureConfig {
        deploy: DeployPosture {
            force_personal: true,
            ..DeployPosture::default()
        },
        ..PostureConfig::default()
    };
    let with = |mode, available| {
        let mut report = capable();
        report.sandbox.as_mut().unwrap().package_channel = Some(PackageChannelFacts {
            mode,
            available,
            withdrawn: None,
            anchors: PackageChannelAnchors::Detection,
        });
        report
    };
    let flagged = |report: &EnvReport, cfg: &PostureConfig| {
        codes(report, cfg).contains(&"package_channel_detection_only".to_owned())
    };
    assert!(flagged(&with(PackageChannelMode::On, true), &personal));
    // Under T06-18's namespace the anchors are read-only: no reason.
    let mut read_only = with(PackageChannelMode::On, true);
    read_only
        .sandbox
        .as_mut()
        .unwrap()
        .package_channel
        .as_mut()
        .unwrap()
        .anchors = PackageChannelAnchors::ReadOnly;
    assert!(!flagged(&read_only, &personal));
    for (mode, available) in [
        (PackageChannelMode::On, false),
        (PackageChannelMode::Auto, true),
        (PackageChannelMode::Off, false),
    ] {
        assert!(
            !flagged(&with(mode, available), &personal),
            "{mode:?} {available}"
        );
    }
    assert!(!flagged(
        &with(PackageChannelMode::On, true),
        &PostureConfig::default()
    ));
    assert!(!flagged(&capable(), &personal));
    // The facts are optional on the wire: absent stays absent.
    let json = serde_json::to_value(&capable().sandbox).unwrap();
    assert!(json.get("package_channel").is_none());
    // Present, they have the shape of T06-17's `root_package_manager`
    // report (`PackageManagerReport`), both ways (#188 review).
    let on = with(PackageChannelMode::On, true);
    let json = serde_json::to_value(&on.sandbox).unwrap();
    assert_eq!(
        json["package_channel"],
        serde_json::json!({"mode": "on", "available": true, "anchors": "detection"})
    );
    for (wire, mode) in [
        ("off", PackageChannelMode::Off),
        ("auto", PackageChannelMode::Auto),
        ("on", PackageChannelMode::On),
    ] {
        // A helper before T06-18 reports no `anchors`: detection.
        let facts: PackageChannelFacts =
            serde_json::from_value(serde_json::json!({"mode": wire, "available": false})).unwrap();
        assert_eq!(
            facts,
            PackageChannelFacts {
                mode,
                available: false,
                withdrawn: None,
                anchors: PackageChannelAnchors::Detection,
            }
        );
    }
    let read_only: PackageChannelFacts = serde_json::from_value(
        serde_json::json!({"mode": "on", "available": true, "anchors": "read_only"}),
    )
    .unwrap();
    assert_eq!(read_only.anchors, PackageChannelAnchors::ReadOnly);
    assert!(
        serde_json::from_value::<PackageChannelFacts>(
            serde_json::json!({"mode": "on", "available": true, "extra": 1})
        )
        .is_err()
    );
}

/// #188 and #187 agree: a withdrawn channel reaches the facts, and the
/// posture names why in any posture, so `doctor` can show "integrity
/// unknown" (T06 §4.4.3).
#[test]
fn a_withdrawn_package_channel_is_a_reason_with_its_cause() {
    let with = |withdrawn| {
        let mut report = capable();
        report.sandbox.as_mut().unwrap().package_channel = Some(PackageChannelFacts {
            mode: PackageChannelMode::Auto,
            available: false,
            withdrawn,
            anchors: PackageChannelAnchors::Detection,
        });
        report
    };
    for (withdrawn, detail) in [
        (PackageChannelWithdrawn::Integrity, "integrity"),
        (
            PackageChannelWithdrawn::IntegrityUnknown,
            "integrity_unknown",
        ),
    ] {
        let decision = determine(&with(Some(withdrawn)), &PostureConfig::default(), now());
        let found = decision
            .posture
            .degraded
            .iter()
            .find(|r| r.code == "package_channel_withdrawn")
            .unwrap_or_else(|| panic!("{withdrawn:?}: {:?}", decision.posture.degraded));
        assert_eq!(found, &reason("package_channel_withdrawn", Some(detail)));
    }
    assert!(
        !codes(&with(None), &PostureConfig::default())
            .contains(&"package_channel_withdrawn".to_owned())
    );
    // The wire shape of T06's `root_package_manager`, both ways; absent
    // when not withdrawn.
    let json = serde_json::to_value(&with(Some(PackageChannelWithdrawn::IntegrityUnknown)).sandbox)
        .unwrap();
    assert_eq!(
        json["package_channel"],
        serde_json::json!({"mode": "auto", "available": false, "withdrawn": "integrity_unknown", "anchors": "detection"})
    );
    let json = serde_json::to_value(&with(None).sandbox).unwrap();
    assert_eq!(
        json["package_channel"],
        serde_json::json!({"mode": "auto", "available": false, "anchors": "detection"})
    );
    let facts: PackageChannelFacts = serde_json::from_value(
        serde_json::json!({"mode": "on", "available": false, "withdrawn": "integrity"}),
    )
    .unwrap();
    assert_eq!(facts.withdrawn, Some(PackageChannelWithdrawn::Integrity));
}

/// T11 §4.11, F02, Q3 (the user's decision 2026-12-13, release item 36):
/// LISA's loopback-trusting web server is kept from executor-started tools
/// by the packet filter (`nft`) or, without it, by Landlock's connect rule
/// (`landlock_port`, ABI ≥ 4); with neither (an older kernel and no
/// `NET_ADMIN`) it is reachable, and the posture says so.
#[test]
fn the_owner_port_is_isolated_by_the_filter_or_landlock_or_reported() {
    use andromeda_env::OwnerIsolation;
    let codes = |report: &EnvReport| {
        let decision = determine(report, &PostureConfig::default(), now());
        let codes: Vec<String> = decision
            .posture
            .degraded
            .iter()
            .map(|r| r.code.clone())
            .collect();
        (decision.explain.owner_isolation, codes)
    };
    let with_abi = |report: &mut EnvReport, abi: Option<u8>| {
        let sandbox = report.sandbox.as_mut().unwrap();
        sandbox
            .features
            .retain(|f| !matches!(f, SandboxFeature::Landlock { .. }));
        if let Some(abi) = abi {
            sandbox.features.insert(SandboxFeature::Landlock { abi });
        }
    };
    let (owner, found) = codes(&capable());
    assert_eq!(owner, OwnerIsolation::Nft);
    assert!(
        !found.contains(&"lisa_web_loopback_trusted".to_owned()),
        "{found:?}"
    );
    let mut cooperative = capable();
    cooperative.sandbox.as_mut().unwrap().egress_filter = false;
    cooperative.egress_proxy_running = true;
    with_abi(&mut cooperative, Some(4));
    let (owner, found) = codes(&cooperative);
    assert_eq!(owner, OwnerIsolation::LandlockPort);
    assert!(
        found.contains(&"egress_not_enforced".to_owned()),
        "{found:?}"
    );
    assert!(
        !found.contains(&"lisa_web_loopback_trusted".to_owned()),
        "{found:?}"
    );
    for abi in [Some(3), None] {
        let mut older = cooperative.clone();
        with_abi(&mut older, abi);
        let (owner, found) = codes(&older);
        assert_eq!(owner, OwnerIsolation::None, "{abi:?}");
        assert!(
            found.contains(&"lisa_web_loopback_trusted".to_owned()),
            "{abi:?}: {found:?}"
        );
    }
    // ABI 4 without seccomp: MPTCP or AF_SMC would go round the rule (#452
    // review), so it is no isolation.
    let mut no_seccomp = cooperative.clone();
    no_seccomp
        .sandbox
        .as_mut()
        .unwrap()
        .features
        .remove(&SandboxFeature::Seccomp);
    let (owner, found) = codes(&no_seccomp);
    assert_eq!(owner, OwnerIsolation::None);
    assert!(
        found.contains(&"lisa_web_loopback_trusted".to_owned()),
        "{found:?}"
    );
}

/// The constant follows the pinned LISA: v0.34.0 trusts the loopback (F15),
/// and a pin that passes LD1–LD3 (`desktop_view = true`) must not be
/// reported as trusting it. Moving the pin fails here until it is
/// revisited.
#[test]
fn loopback_trust_follows_the_pinned_lisa() {
    let lock: toml::Table = include_str!("../../../integrations/lisa/lisa.lock.toml")
        .parse()
        .unwrap();
    let version = lock["lisa"]["version"].as_str().unwrap();
    let desktop_view = lock["capabilities"]["desktop_view"].as_bool().unwrap();
    assert_eq!(
        version, "0.34.0",
        "the pinned LISA changed: check whether it still trusts the loopback (T11 §4.11, \
         §6.1) and update LISA_TRUSTS_LOOPBACK and this test"
    );
    // v0.34.0 fails LD1 (`desktop_view = false`) and trusts the loopback.
    assert_eq!(andromeda_env::decide::LISA_TRUSTS_LOOPBACK, !desktop_view);
}
