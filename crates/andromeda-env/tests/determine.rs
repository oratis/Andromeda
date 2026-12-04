//! The posture decision and the degraded-reason registry (T07 §4.5–§4.6).

mod support;

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{
    EgressControl, IsolationAttestation, IsolationLevel, MachineBoundary, Posture, PostureKind,
    PrincipalSeparation, SandboxFeature, isolation_satisfied,
};
use andromeda_env::hostfs::FixtureSys;
use andromeda_env::overrides::{DeployPosture, HarnessPosture, PostureConfig};
use andromeda_env::registry::{REGISTRY, Severity, reason};
use andromeda_env::report::{
    EnvReport, IdentityFinding, MountClass, MountFinding, Platform, Reliability,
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
        ("no_machine_boundary", Severity::Security),
        ("no_privileged_helper", Severity::Security),
        ("personal_data_unhidden", Severity::Security),
        ("resources_below_minimum", Severity::Resource),
        ("sandbox_selftest_failed", Severity::Security),
        ("seccomp_unavailable", Severity::Security),
        ("single_uid_platform", Severity::Security),
        ("uid_separation_unavailable", Severity::Security),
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
        &["egress_not_enforced", "no_privileged_helper"],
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
        &["egress_uncontrolled", "no_privileged_helper"],
    ),
    // A personal mount that Landlock hides.
    (
        |r| {
            mounts(r).push(personal("/data", "M6 bind of unknown origin"));
        },
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &[],
    ),
    // A personal mount without hiding.
    (
        |r| {
            mounts(r).push(personal(
                "/mnt/host/Projects",
                "M2 shared folder filesystem",
            ));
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
    // Bare metal and unknown boundaries.
    (
        |r| r.boundary.detected = MachineBoundary::None,
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &["no_machine_boundary"],
    ),
    (
        |r| r.boundary.detected = MachineBoundary::Unknown,
        PostureKind::Personal,
        PrincipalSeparation::Full,
        EgressControl::Enforced,
        &["boundary_unknown"],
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
    // An unsandboxed LISA, small resources, a single-UID platform.
    (
        |r| {
            r.harness_attestation.as_mut().unwrap().level = IsolationLevel::None;
            r.resources.memory_limit_bytes = Some(4 << 30);
            r.platform = Platform::Android;
        },
        PostureKind::Disposable,
        PrincipalSeparation::Full,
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
    mounts(&mut report).push(personal("/data", "M6 bind of unknown origin"));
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
    assert_eq!(d.posture.degraded, Vec::new());
}

#[test]
fn nothing_widens_the_kind() {
    // Every combination of personal mounts, forcing, waivers and assumed
    // boundaries: adding a personal mount or forcing never makes the
    // posture disposable, and a declared mount is never waived.
    let candidates = [
        personal("/srv/photos", "M1 declared personal"),
        personal("/data", "M6 bind of unknown origin"),
    ];
    let boundaries = [
        MachineBoundary::Container,
        MachineBoundary::Vm,
        MachineBoundary::Unknown,
        MachineBoundary::None,
    ];
    for mask in 0..4_u8 {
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
                        let cfg = |force: u8| PostureConfig {
                            deploy: DeployPosture {
                                force_personal: force & 1 != 0,
                                ..DeployPosture::default()
                            },
                            harness: HarnessPosture {
                                force_personal: force & 2 != 0,
                                not_personal: waive.clone(),
                                assume_boundary: assume,
                            },
                            ..PostureConfig::default()
                        };
                        let base = determine(&report, &cfg(0), now()).posture.kind;
                        let added: Vec<MountFinding> = candidates
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, m)| m.clone())
                            .collect();
                        mounts(&mut report).extend(added);
                        let p = determine(&report, &cfg(forced), now()).posture;
                        if base == PostureKind::Personal || forced != 0 {
                            assert_eq!(p.kind, PostureKind::Personal);
                        }
                        if mask & 1 != 0 {
                            assert!(p.personal_mounts.contains(&PathBuf::from("/srv/photos")));
                            assert_eq!(p.kind, PostureKind::Personal);
                        }
                        let features: BTreeSet<_> = p.sandbox_features.clone();
                        assert_eq!(features, report.sandbox.as_ref().unwrap().features);
                    }
                }
            }
        }
    }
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
        deploy: &DeployPosture::default(),
        identity: IdentityFinding {
            kernel_uid: Some(950),
            harness_uid: Some(951),
            tool_uid: Some(1000),
        },
        ours: vec!["/var/lib/andromeda".into(), "/workspace".into()],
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

    // Collected: an unreadable mountinfo gives exactly this.
    let report = collect_on(&container(None), Some(950));
    assert_eq!(report.mounts, None);
    let d = determine(&report, &PostureConfig::default(), now());
    assert_eq!(d.posture.kind, PostureKind::Personal);
    assert_eq!(d.explain.kind_reasons, ["mounts_unknown"]);
    assert_eq!(d.posture.degraded.len(), 1);
    assert_eq!(d.posture.degraded[0].code, "personal_data_unhidden");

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
