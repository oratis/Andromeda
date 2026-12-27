//! The fixture table of T07 §6. Each directory under `tests/fixtures/` is a
//! machine as the Linux collector sees it: its files, and in `fixture.toml`
//! its non-file facts and the expected posture. Every fixture is collected
//! and decided; every `[expect]` item is asserted, the §6 table must say the
//! same, no fixture opens a serial number or machine ID, and the report and
//! posture must equal the goldens in `tests/golden/fixtures/<name>/`. To
//! change the goldens deliberately, run with `UPDATE_GOLDEN=1` and review
//! the diff.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use andromeda_core::{
    IsolationAttestation, IsolationLevel, MachineBoundary, Posture, SandboxFeature,
};
use andromeda_env::hostfs::{FixtureFs, FixtureSys};
use andromeda_env::overrides::{DeployPosture, HarnessPosture, PostureConfig};
use andromeda_env::registry::REGISTRY;
use andromeda_env::report::{EnvReport, IdentityFinding, NamespaceFacts, SandboxFacts};
use andromeda_env::{EnvProbe, LinuxProbe, ProbeContext, determine};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use support::Tree;

/// The fixtures of the §6 expectation table, in its order.
const FIXTURES: &[&str] = &[
    "docker-capable",
    "docker-default",
    "docker-no-landlock",
    "k8s-nonroot",
    "podman-rootless",
    "docker-data-disk",
    "docker-bind-home",
    "docker-workspace-home",
    "docker-workspace-home-direct",
    "docker-bind-unknown",
    "docker-bind-unknown-waived",
    "kvm-vm",
    "macos-guest-share",
    "macos-guest-share-no-landlock",
    "container-on-vm",
    "bare-metal-x86",
    "unknown-arm64",
    "unknown-arm64-assumed",
    "forced-personal",
    "cgroup-v1",
    "meminfo-only",
    "harness-unsandboxed",
];

fn now() -> DateTime<Utc> {
    "2026-12-03T15:00:02Z".parse().unwrap()
}

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    /// Another fixture whose files this one starts from; its own files
    /// replace the base's. `fixture.toml` is never inherited.
    base: Option<String>,
    #[serde(default = "x86_64")]
    arch: String,
    /// What the kernel offers (`SysQuery::landlock_abi`).
    landlock_abi: Option<u8>,
    /// `None`: the effective UID cannot be read.
    euid: Option<u32>,
    available_parallelism: Option<u32>,
    #[serde(default)]
    char_devices: Vec<CharDevice>,
    #[serde(default)]
    egress_proxy_running: bool,
    /// `"sandbox"` or `"none"`; omitted when LISA is not running.
    harness_attestation_level: Option<String>,
    /// `"none"` or `"vsock"`.
    #[serde(default = "no_channel")]
    host_channel: String,
    #[serde(default)]
    identity: Identity,
    #[serde(default = "default_ours")]
    ours: Vec<PathBuf>,
    #[serde(default = "default_workspace")]
    workspace: Vec<PathBuf>,
    /// Omitted: the helper is not connected.
    helper: Option<Helper>,
    deploy: Deploy,
    harness: Harness,
    expect: Expect,
}

fn x86_64() -> String {
    "x86_64".to_owned()
}

fn no_channel() -> String {
    "none".to_owned()
}

fn default_ours() -> Vec<PathBuf> {
    vec!["/var/lib/andromeda".into(), "/workspace".into()]
}

fn default_workspace() -> Vec<PathBuf> {
    vec!["/workspace".into()]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CharDevice {
    path: PathBuf,
    major: u32,
    minor: u32,
}

/// The three account UIDs resolved at startup.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    kernel: Option<u32>,
    harness: Option<u32>,
    tool: Option<u32>,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            kernel: Some(950),
            harness: Some(951),
            tool: Some(1000),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Helper {
    backend: String,
    uid_separation: bool,
    /// Feature tags; Landlock as `landlock:<abi>`.
    features: Vec<String>,
    cgroup_delegated: bool,
    egress_filter: bool,
    selftest_failed: Vec<String>,
    #[serde(default = "default_caps")]
    caps: Vec<String>,
}

fn default_caps() -> Vec<String> {
    ["kill", "setgid", "setuid"].map(str::to_owned).to_vec()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deploy {
    personal_mounts: Vec<PathBuf>,
    /// `""` or `"personal"`.
    force_kind: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Harness {
    force_kind: String,
    not_personal: Vec<PathBuf>,
    /// `""`, `"container"` or `"vm"`.
    assume_boundary: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    boundary: String,
    kind: String,
    principal_separation: String,
    egress_control: String,
    sandbox_backend: String,
    degraded: Vec<String>,
    /// Omitted: unknown (`null`).
    cpu_limit_millis: Option<u32>,
    memory_limit_bytes: Option<u64>,
    #[serde(default)]
    personal_mounts: Vec<PathBuf>,
    memory_source: Option<String>,
    /// Substrings that some note of the report contains.
    #[serde(default)]
    notes: Vec<String>,
}

/// A wire string as the type it names.
fn wire<T: DeserializeOwned>(value: &str) -> T {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .unwrap_or_else(|err| panic!("{value:?}: {err}"))
}

/// The wire string of a value that serializes as one.
fn tag<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value).unwrap() {
        serde_json::Value::String(s) => s,
        other => panic!("not a string: {other}"),
    }
}

fn feature(name: &str) -> SandboxFeature {
    let value = match name.split_once(':') {
        Some(("landlock", abi)) => serde_json::json!({
            "feature": "landlock",
            "abi": abi.parse::<u8>().unwrap_or_else(|err| panic!("{name}: {err}")),
        }),
        _ => serde_json::json!({ "feature": name }),
    };
    serde_json::from_value(value).unwrap_or_else(|err| panic!("feature {name}: {err}"))
}

fn force(kind: &str) -> bool {
    match kind {
        "" => false,
        "personal" => true,
        other => panic!("force_kind {other:?}"),
    }
}

fn dir(name: &str) -> PathBuf {
    manifest().join("tests/fixtures").join(name)
}

fn load(name: &str) -> Fixture {
    let path = dir(name).join("fixture.toml");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    toml::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Copy the files below `from` into `to`; at the top, all but
/// `fixture.toml`.
fn copy_tree(from: &Path, to: &Path, top: bool) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_tree(&entry.path(), &target, false);
        } else if kind.is_file() {
            if !(top && entry.file_name() == "fixture.toml") {
                std::fs::copy(entry.path(), &target).unwrap();
            }
        } else {
            panic!(
                "{}: fixtures hold only files and directories",
                entry.path().display()
            );
        }
    }
}

/// The fixture's files, its bases' first, in a scratch tree.
fn materialize(name: &str, fixture: &Fixture, tree: &Tree) {
    if let Some(base) = &fixture.base {
        materialize(base, &load(base), tree);
    }
    copy_tree(&dir(name), tree.path(), true);
}

fn sandbox(helper: &Helper) -> SandboxFacts {
    let features: BTreeSet<SandboxFeature> = helper.features.iter().map(|f| feature(f)).collect();
    SandboxFacts {
        backend: helper.backend.clone(),
        uid_separation: helper.uid_separation,
        landlock_abi: features.iter().find_map(|f| match f {
            SandboxFeature::Landlock { abi } => Some(*abi),
            _ => None,
        }),
        features,
        cgroup_delegated: helper.cgroup_delegated,
        egress_filter: helper.egress_filter,
        caps: helper.caps.clone(),
        selftest_failed: helper.selftest_failed.clone(),
        namespaces: NamespaceFacts {
            user: false,
            mount: false,
            network: false,
        },
        package_channel: None,
    }
}

/// LISA's attestation. Its boundary is the one the executor was given,
/// the posture's; the expected boundary stands in for it.
fn harness_attestation(
    fixture: &Fixture,
    sandbox: Option<&SandboxFacts>,
) -> Option<IsolationAttestation> {
    let level = match fixture.harness_attestation_level.as_deref()? {
        "sandbox" => IsolationLevel::Sandbox,
        "none" => IsolationLevel::None,
        other => panic!("harness_attestation_level {other:?}"),
    };
    let features = match (level, sandbox) {
        (IsolationLevel::Sandbox, Some(s)) => s
            .features
            .iter()
            .filter(|f| **f != SandboxFeature::PersonalDataHidden)
            .copied()
            .collect(),
        _ => BTreeSet::new(),
    };
    Some(IsolationAttestation {
        level,
        features,
        boundary: wire(&fixture.expect.boundary),
        backend: sandbox.map_or_else(|| "none".to_owned(), |s| s.backend.clone()),
    })
}

fn config(fixture: &Fixture) -> PostureConfig {
    let assume = match fixture.harness.assume_boundary.as_str() {
        "" => None,
        other => Some(wire::<MachineBoundary>(other)),
    };
    PostureConfig {
        deploy: DeployPosture {
            personal_mounts: fixture.deploy.personal_mounts.clone(),
            force_personal: force(&fixture.deploy.force_kind),
        },
        harness: HarnessPosture {
            force_personal: force(&fixture.harness.force_kind),
            not_personal: fixture.harness.not_personal.clone(),
            assume_boundary: assume,
        },
        ..PostureConfig::default()
    }
}

/// What collecting and deciding one fixture gave.
struct Outcome {
    report: EnvReport,
    posture: Posture,
    touched: Vec<PathBuf>,
}

fn run(name: &str, fixture: &Fixture) -> Outcome {
    let tree = Tree::new();
    materialize(name, fixture, &tree);
    let fs = fixture.char_devices.iter().fold(tree.fs(), |fs, d| {
        fs.with_char_device(&d.path, d.major, d.minor)
    });
    let sys = FixtureSys {
        landlock_abi: fixture.landlock_abi,
        euid: fixture.euid,
        available_parallelism: fixture.available_parallelism,
    };
    let sandbox = fixture.helper.as_ref().map(sandbox);
    let attestation = harness_attestation(fixture, sandbox.as_ref());
    let deploy = config(fixture).deploy;
    let ctx = ProbeContext {
        fs: &fs as &FixtureFs,
        sys: &sys,
        sandbox: sandbox.as_ref(),
        harness_attestation: attestation.as_ref(),
        egress_proxy_running: fixture.egress_proxy_running,
        host_channel_vsock: match fixture.host_channel.as_str() {
            "none" => false,
            "vsock" => true,
            other => panic!("host_channel {other:?}"),
        },
        deploy: &deploy,
        identity: IdentityFinding {
            kernel_uid: fixture.identity.kernel,
            harness_uid: fixture.identity.harness,
            tool_uid: fixture.identity.tool,
        },
        ours: fixture.ours.clone(),
        workspace: fixture.workspace.clone(),
        arch: &fixture.arch,
        now: now(),
    };
    let report = LinuxProbe.collect(&ctx);
    let posture = determine(&report, &config(fixture), now()).posture;
    Outcome {
        report,
        posture,
        touched: fs.touched(),
    }
}

/// Every `[expect]` item that differs, as `item: expected != actual`.
fn mismatches(expect: &Expect, outcome: &Outcome) -> Vec<String> {
    let p = &outcome.posture;
    let r = &outcome.report;
    let codes: Vec<String> = p.degraded.iter().map(|d| d.code.clone()).collect();
    let mut out = Vec::new();
    let mut check = |item: &str, expected: String, actual: String| {
        if expected != actual {
            out.push(format!("{item}: expected {expected}, got {actual}"));
        }
    };
    check("boundary", expect.boundary.clone(), tag(&p.boundary));
    check("kind", expect.kind.clone(), tag(&p.kind));
    check(
        "principal_separation",
        expect.principal_separation.clone(),
        tag(&p.principal_separation),
    );
    check(
        "egress_control",
        expect.egress_control.clone(),
        tag(&p.egress_control),
    );
    check(
        "sandbox_backend",
        expect.sandbox_backend.clone(),
        p.sandbox_backend.clone(),
    );
    check(
        "degraded",
        format!("{:?}", expect.degraded),
        format!("{codes:?}"),
    );
    check(
        "cpu_limit_millis",
        format!("{:?}", expect.cpu_limit_millis),
        format!("{:?}", p.cpu_limit_millis),
    );
    check(
        "memory_limit_bytes",
        format!("{:?}", expect.memory_limit_bytes),
        format!("{:?}", p.memory_limit_bytes),
    );
    check(
        "personal_mounts",
        format!("{:?}", expect.personal_mounts),
        format!("{:?}", p.personal_mounts),
    );
    if let Some(source) = &expect.memory_source {
        check(
            "memory_source",
            source.clone(),
            tag(&r.resources.memory_source),
        );
    }
    for wanted in &expect.notes {
        if !r.notes.iter().any(|n| n.contains(wanted.as_str())) {
            out.push(format!("notes: none contains {wanted:?}: {:?}", r.notes));
        }
    }
    out
}

/// Compare `value` with `tests/golden/fixtures/<name>/<file>`, or write it
/// under `UPDATE_GOLDEN`. `Some` describes a difference.
fn golden<T: serde::Serialize>(name: &str, file: &str, value: &T) -> Option<String> {
    let mut rendered = serde_json::to_string_pretty(value).unwrap();
    rendered.push('\n');
    let path = manifest()
        .join("tests/golden/fixtures")
        .join(name)
        .join(file);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
        return None;
    }
    match std::fs::read_to_string(&path) {
        Ok(expected) if expected == rendered => None,
        Ok(expected) => Some(format!(
            "{} differs (run with UPDATE_GOLDEN=1 and review the diff)\n--- expected\n{expected}--- actual\n{rendered}",
            path.display()
        )),
        Err(err) => Some(format!(
            "{}: {err} (run with UPDATE_GOLDEN=1 and review it)",
            path.display()
        )),
    }
}

/// T07 §6, §4.12: the collector never opens a serial number, a DMI UUID,
/// a machine ID or the host name.
fn private(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    name.ends_with("_serial")
        || name.ends_with("_uuid")
        || name.contains("machine-id")
        || name == "hostname"
}

#[test]
fn every_fixture_matches_its_expectations_and_goldens() {
    let mut failures = BTreeMap::new();
    for name in FIXTURES {
        let fixture = load(name);
        let outcome = run(name, &fixture);
        let mut problems = mismatches(&fixture.expect, &outcome);
        problems.extend(
            outcome
                .touched
                .iter()
                .filter(|p| private(p))
                .map(|p| format!("opened {}", p.display())),
        );
        problems.extend(golden(name, "env_report.json", &outcome.report));
        problems.extend(golden(name, "posture.json", &outcome.posture));
        if !problems.is_empty() {
            failures.insert(*name, problems);
        }
    }
    assert!(
        failures.is_empty(),
        "{}",
        failures
            .iter()
            .map(|(name, problems)| format!("{name}:\n  {}", problems.join("\n  ")))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_fixture_directory_is_the_table() {
    let mut on_disk: Vec<String> = std::fs::read_dir(manifest().join("tests/fixtures"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = FIXTURES.iter().map(|s| (*s).to_owned()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
}

/// The rows of the §6 expectation table, the only 9-column rows of T07:
/// `name -> (boundary, kind, separation, egress, degraded codes)`. Every
/// row counts, whether a fixture exists for it or not (#174 review), and a
/// name listed twice fails. In the degraded column, a backticked fragment
/// is a registry code, or a comment: one with `=` or a space
/// (`memory_source = meminfo`), or a report field named in it (`notes`).
/// Anything else fails, so a code not yet registered cannot pass
/// unexpected.
fn doc_table() -> BTreeMap<String, (String, String, String, String, Vec<String>)> {
    const COMMENT_WORDS: &[&str] = &["notes"];
    let doc =
        std::fs::read_to_string(manifest().join("../../docs/v0.2/dev/T07-env-posture.md")).unwrap();
    let codes: BTreeSet<&str> = REGISTRY.iter().map(|(code, _, _)| *code).collect();
    let mut rows = BTreeMap::new();
    for line in doc.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // | `name` | inputs | boundary | kind | separation | egress | degraded |
        if cells.len() != 9 {
            continue;
        }
        let Some(name) = cells[1].strip_prefix('`').and_then(|c| c.strip_suffix('`')) else {
            continue;
        };
        let mut degraded = Vec::new();
        for fragment in cells[7].split('`').skip(1).step_by(2) {
            if codes.contains(fragment) {
                degraded.push(fragment.to_owned());
            } else {
                assert!(
                    fragment.contains(['=', ' ']) || COMMENT_WORDS.contains(&fragment),
                    "{name}: `{fragment}` in the degraded column is not a registry code"
                );
            }
        }
        let duplicate = rows.insert(
            name.to_owned(),
            (
                cells[3].to_owned(),
                cells[4].to_owned(),
                cells[5].to_owned(),
                cells[6].to_owned(),
                degraded,
            ),
        );
        assert!(duplicate.is_none(), "{name} has two rows in T07 §6");
    }
    rows
}

/// Every row has a fixture and every fixture a row (#174 review: a row
/// without a fixture used to pass).
#[test]
fn the_doc_table_lists_exactly_the_fixtures() {
    let documented: BTreeSet<String> = doc_table().into_keys().collect();
    let fixtures: BTreeSet<String> = FIXTURES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(documented, fixtures);
}

#[test]
fn the_doc_table_says_what_the_fixtures_expect() {
    let table = doc_table();
    for name in FIXTURES {
        let e = load(name).expect;
        let mut degraded = e.degraded.clone();
        degraded.sort();
        let row = table
            .get(*name)
            .unwrap_or_else(|| panic!("{name} has no row in T07 §6"));
        let mut documented = row.4.clone();
        documented.sort();
        assert_eq!(
            (
                row.0.as_str(),
                row.1.as_str(),
                row.2.as_str(),
                row.3.as_str(),
                documented
            ),
            (
                e.boundary.as_str(),
                e.kind.as_str(),
                e.principal_separation.as_str(),
                e.egress_control.as_str(),
                degraded
            ),
            "{name}"
        );
    }
}
