//! The root apt channel (T06 §4.4.3): what each phase runs and under which
//! Landlock plan, defined in code rather than in an editable profile.
//!
//! The worker writes one [`AptSpec`] per phase into the helper's private
//! directory; the launcher's root mode reads it, rechecks it and turns it
//! into the fixed command line, environment and plan through
//! [`launch_plan`]. Neither side ever takes a program or argv from a
//! request.

pub mod accounts;
pub mod blocked;
pub mod preflight;

#[cfg(unix)]
pub mod integrity;
#[cfg(unix)]
pub mod inventory;
#[cfg(target_os = "linux")]
pub mod journal;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use andromeda_core::normalized_absolute;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::launcher::spec::{CGROUP_ROOT, LandlockPlan};
use crate::proto::{AnchorMode, AptOperation, AptPhase, AptRequest, InetRule, ShapeError, SpawnId};

/// The system's integrity anchors bound read-only in an apt phase's mount
/// namespace (T06 §4.4.3, T06-18): policy files a maintainer script must
/// not change. The deployment's own (its configuration and library
/// directories, its executables) come from its `Paths`
/// ([`AptResolved::read_only`]). Those that do not exist are not bound (a
/// bind needs a mount point); they stay detection only. The account files
/// stay detection only too: `adduser` renames into them.
pub const READ_ONLY_ANCHORS: [&str; 6] = [
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/apt",
    "/etc/ld.so.preload",
    "/etc/pam.d",
    POLICY_RC_D,
];

/// The only program the channel runs for apt work.
pub const APT_GET: &str = "/usr/bin/apt-get";
/// The program preflight lists archives with.
pub const DPKG_DEB: &str = "/usr/bin/dpkg-deb";
/// Where apt keeps downloaded archives; preflight lists every one.
pub const ARCHIVES: &str = "/var/cache/apt/archives";
/// The `invoke-rc.d` policy hook the worker installs during dpkg phases.
pub const POLICY_RC_D: &str = "/usr/sbin/policy-rc.d";
/// The capabilities an apt phase keeps (bounding, permitted, effective,
/// inheritable), lowercase without `CAP_`.
pub const APT_CAPS: [&str; 5] = ["chown", "dac_override", "fowner", "fsetid", "setfcap"];
/// [`APT_CAPS`] as the kernel's capability bits (`CAP_CHOWN` 0,
/// `CAP_DAC_OVERRIDE` 1, `CAP_FOWNER` 3, `CAP_FSETID` 4, `CAP_SETFCAP` 31),
/// as `/proc/self/status` shows them.
pub const APT_CAP_BITS: u64 = 1 | 1 << 1 | 1 << 3 | 1 << 4 | 1 << 31;
/// `applied.seccomp.policy` of an apt phase: `standard` without `AF_UNIX`.
pub const SECCOMP_POLICY: &str = "package-manager";
/// `oom_score_adj` of an apt phase: dies before `andromedad`, after tools.
pub const OOM_SCORE_ADJ: i32 = 500;
/// The umask dpkg and maintainer scripts expect.
pub const UMASK: u32 = 0o022;

/// What the update and download phases may write besides the TMPDIR.
const STRICT_WRITES: [&str; 2] = ["/var/lib/apt", "/var/cache/apt"];
/// The dpkg locks `apt-get install --download-only` takes.
const DPKG_LOCKS: [&str; 2] = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"];
/// What the install and remove phases may write besides the TMPDIR.
/// `/var` is expanded around the state volume by the exclusions.
const DPKG_WRITES: [&str; 4] = ["/usr", "/etc", "/opt", "/var"];
/// Never granted in any phase: the shared temporary directories (a tool
/// can plant names there) are neither read nor written.
const ALWAYS_EXCLUDED: [&str; 2] = ["/tmp", "/var/tmp"];
/// Devices every phase may read and write.
const DEVICES: [&str; 5] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

/// What the worker resolved for one phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptResolved {
    /// Names the spec and status files; equals the launcher's argument.
    pub launch_id: SpawnId,
    /// The run's cgroup, joined like a spawn's (§4.5.2 P3).
    pub cgroup_dir: Option<PathBuf>,
    /// The run's private TMPDIR: root, 0700, outside `/tmp`.
    pub tmpdir: PathBuf,
    /// Excluded from every grant: the state volume, the workspace and its
    /// aliases, the kernel's runtime and private directories.
    pub exclude: Vec<PathBuf>,
    /// Excluded only from the strict plans: what lies inside a tree the
    /// install plan grants whole (the deployment configuration in `/etc`).
    pub exclude_strict: Vec<PathBuf>,
    /// The archive a preflight phase lists.
    pub archive: Option<PathBuf>,
    /// The selfcheck's arguments after `selfcheck`.
    pub selfcheck: Vec<String>,
    /// Whether the launcher sets up the mount and PID namespace (T06-18):
    /// the worker's mode, the same for every phase of its life.
    #[serde(default)]
    pub anchors: AnchorMode,
    /// The selfcheck's probe file inside the TMPDIR, bound read-only like
    /// an anchor: writing it must fail with `EROFS` (only a selfcheck
    /// under [`AnchorMode::ReadOnly`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ro_probe: Option<PathBuf>,
    /// The deployment's own anchors bound read-only besides
    /// [`READ_ONLY_ANCHORS`]: its configuration and library directories and
    /// its executables, from its `Paths` (only under
    /// [`AnchorMode::ReadOnly`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only: Vec<PathBuf>,
}

/// `<launch_id>.apt.json`: the run's request, the phase and what the worker
/// resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptSpec {
    pub request: AptRequest,
    pub phase: AptPhase,
    pub resolved: AptResolved,
}

/// A spec the launcher refuses.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AptSpecError {
    #[error("spec is for launch {found}, not {expected}")]
    WrongLaunch { expected: SpawnId, found: SpawnId },
    #[error("request violates {0}")]
    Shape(#[from] ShapeError),
    #[error("phase {phase} does not belong to operation {operation}")]
    Phase {
        phase: AptPhase,
        operation: AptOperation,
    },
    #[error("{0} must be a normalized absolute path")]
    Path(&'static str),
    #[error("archive must be a .deb directly in the archive directory")]
    Archive,
    #[error("only preflight lists an archive and only selfcheck takes arguments")]
    Extra,
}

/// The file name of a phase's spec.
#[must_use]
pub fn spec_file_name(id: &SpawnId) -> String {
    format!("{id}.apt.json")
}

fn normalized(path: &Path) -> bool {
    normalized_absolute(path).as_ref().map(|p| p.as_os_str()) == Some(path.as_os_str())
}

/// Whether `phase` is one of `operation`'s phases. `selfcheck` runs under
/// an `update` request, so it uses the network plan.
#[must_use]
pub const fn phase_of(operation: AptOperation, phase: AptPhase) -> bool {
    matches!(
        (operation, phase),
        (AptOperation::Update, AptPhase::Update | AptPhase::Selfcheck)
            | (
                AptOperation::Install,
                AptPhase::Download | AptPhase::Preflight | AptPhase::Install
            )
            | (AptOperation::Remove, AptPhase::Remove)
    )
}

/// A file name an archive may have: what apt writes (`name_version_arch.deb`
/// with `%3a` for an epoch colon).
#[must_use]
pub fn archive_name(name: &str) -> bool {
    name.len() > 4
        && Path::new(name).extension().is_some_and(|e| e == "deb")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-_~%".contains(&b))
}

impl AptSpec {
    /// Recheck what the launcher can check without the worker: the
    /// request's shape, the phase, and the resolved paths.
    ///
    /// # Errors
    /// The first violated rule.
    pub fn validate(&self, expected: &SpawnId) -> Result<(), AptSpecError> {
        let r = &self.resolved;
        if r.launch_id != *expected {
            return Err(AptSpecError::WrongLaunch {
                expected: *expected,
                found: r.launch_id,
            });
        }
        self.request.validate_shape()?;
        if !phase_of(self.request.operation, self.phase) {
            return Err(AptSpecError::Phase {
                phase: self.phase,
                operation: self.request.operation,
            });
        }
        if !normalized(&r.tmpdir) || r.tmpdir == Path::new("/") {
            return Err(AptSpecError::Path("tmpdir"));
        }
        if let Some(dir) = &r.cgroup_dir
            && (!normalized(dir) || !dir.starts_with(CGROUP_ROOT) || dir == Path::new(CGROUP_ROOT))
        {
            return Err(AptSpecError::Path("cgroup_dir"));
        }
        if !r
            .exclude
            .iter()
            .chain(&r.exclude_strict)
            .all(|p| normalized(p))
        {
            return Err(AptSpecError::Path("exclude"));
        }
        match (&r.archive, self.phase) {
            (Some(archive), AptPhase::Preflight) => {
                let name = archive.file_name().and_then(|n| n.to_str());
                if !normalized(archive)
                    || archive.parent() != Some(Path::new(ARCHIVES))
                    || !name.is_some_and(archive_name)
                {
                    return Err(AptSpecError::Archive);
                }
            }
            (None, AptPhase::Preflight) => return Err(AptSpecError::Archive),
            (Some(_), _) => return Err(AptSpecError::Extra),
            (None, _) => {}
        }
        if !r.selfcheck.is_empty() && self.phase != AptPhase::Selfcheck {
            return Err(AptSpecError::Extra);
        }
        if !r.read_only.is_empty()
            && (r.anchors != AnchorMode::ReadOnly
                || !r
                    .read_only
                    .iter()
                    .all(|p| normalized(p) && p != Path::new("/")))
        {
            return Err(AptSpecError::Path("read_only"));
        }
        if let Some(probe) = &r.ro_probe
            && (self.phase != AptPhase::Selfcheck
                || r.anchors != AnchorMode::ReadOnly
                || !normalized(probe)
                || probe.parent() != Some(r.tmpdir.as_path()))
        {
            return Err(AptSpecError::Path("ro_probe"));
        }
        Ok(())
    }
}

/// Whether a phase reaches the network (through the proxy).
#[must_use]
pub const fn networked(phase: AptPhase) -> bool {
    matches!(
        phase,
        AptPhase::Update | AptPhase::Download | AptPhase::Selfcheck
    )
}

/// What one phase runs, with which environment, under which plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptLaunch {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// The Landlock plan; the TMPDIR is a requested write root, opened
    /// without following symlinks.
    pub landlock: LandlockPlan,
    /// The TMPDIR, granted as a requested write root.
    pub write_roots: Vec<PathBuf>,
    /// TCP only (`deny_dgram_raw`) with the network, no IP socket without.
    pub inet: InetRule,
}

fn apt_args(phase: AptPhase, packages: &[String]) -> Vec<String> {
    // Pattern-Only: a name that is not a package is an error, never a
    // regular expression (#187 review: an approved `c++` would have been
    // the regex `c+`, matching most of the archive).
    let mut args: Vec<String> = vec![
        "-o".into(),
        "APT::Sandbox::User=root".into(),
        "-o".into(),
        "APT::Cmd::Pattern-Only=true".into(),
    ];
    if networked(phase) {
        args.extend(["-o".into(), "Acquire::http::Pipeline-Depth=0".into()]);
    } else {
        args.extend(["-o".into(), "Dpkg::Options::=--force-confold".into()]);
    }
    args.push("-y".into());
    match phase {
        AptPhase::Update | AptPhase::Selfcheck => args.push("update".into()),
        AptPhase::Download | AptPhase::Install => {
            args.push("--no-install-recommends".into());
            args.push(
                if phase == AptPhase::Download {
                    "--download-only"
                } else {
                    "--no-download"
                }
                .into(),
            );
            args.push("install".into());
        }
        // Nothing is fetched during a remove, so a replacement the solver
        // picks cannot come in without a preflight (#187 review).
        AptPhase::Remove => {
            args.push("--no-download".into());
            args.push("remove".into());
        }
        AptPhase::Preflight => {}
    }
    if matches!(
        phase,
        AptPhase::Download | AptPhase::Install | AptPhase::Remove
    ) {
        args.push("--".into());
        args.extend(packages.iter().cloned());
    }
    args
}

fn paths(items: &[&str]) -> Vec<PathBuf> {
    items.iter().map(PathBuf::from).collect()
}

/// The fixed command line, environment and Landlock plan of a phase.
#[must_use]
pub fn launch_plan(spec: &AptSpec) -> AptLaunch {
    let r = &spec.resolved;
    let phase = spec.phase;
    let (program, args) = match phase {
        AptPhase::Preflight => (
            PathBuf::from(DPKG_DEB),
            vec![
                "--contents".to_owned(),
                r.archive
                    .as_ref()
                    .map(|a| a.display().to_string())
                    .unwrap_or_default(),
            ],
        ),
        AptPhase::Selfcheck => {
            let mut args = vec!["selfcheck".to_owned()];
            args.extend(r.selfcheck.iter().cloned());
            (PathBuf::from("/proc/self/exe"), args)
        }
        _ => (
            PathBuf::from(APT_GET),
            apt_args(phase, &spec.request.packages),
        ),
    };
    let tmp = r.tmpdir.display().to_string();
    let mut env = BTreeMap::from([
        (
            "PATH".to_owned(),
            "/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        ),
        ("HOME".to_owned(), tmp.clone()),
        ("TMPDIR".to_owned(), tmp),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ("TERM".to_owned(), "dumb".to_owned()),
        ("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned()),
        ("APT_LISTCHANGES_FRONTEND".to_owned(), "none".to_owned()),
    ]);
    let network = networked(phase);
    if network && let Some(proxy) = &spec.request.proxy {
        env.insert("http_proxy".into(), proxy.clone());
        env.insert("https_proxy".into(), proxy.clone());
    }
    let write = match phase {
        AptPhase::Update | AptPhase::Selfcheck => paths(&STRICT_WRITES),
        AptPhase::Download => {
            let mut w = paths(&STRICT_WRITES);
            w.extend(paths(&DPKG_LOCKS));
            w
        }
        AptPhase::Preflight => Vec::new(),
        AptPhase::Install | AptPhase::Remove => paths(&DPKG_WRITES),
    };
    let strict = !matches!(phase, AptPhase::Install | AptPhase::Remove);
    let mut exclude = paths(&ALWAYS_EXCLUDED);
    exclude.extend(r.exclude.iter().cloned());
    if strict {
        exclude.extend(r.exclude_strict.iter().cloned());
    }
    let landlock = LandlockPlan {
        read: vec![PathBuf::from("/")],
        write,
        devices: paths(&DEVICES),
        exclude,
        scopes: vec!["signal".into(), "abstract_unix_socket".into()],
        // Handled in every phase: only the proxy's port with the network,
        // no TCP connect at all without.
        connect_ports: Some(
            spec.request
                .proxy_port()
                .filter(|_| network)
                .into_iter()
                .collect(),
        ),
    };
    AptLaunch {
        program,
        args,
        env,
        landlock,
        write_roots: vec![r.tmpdir.clone()],
        inet: if network {
            InetRule::DenyDgramRaw
        } else {
            InetRule::DenyAll
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::SpawnLimits;

    pub(crate) fn request(operation: AptOperation, packages: &[&str]) -> AptRequest {
        AptRequest {
            spawn_id: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".parse().unwrap(),
            operation,
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            proxy: (operation != AptOperation::Remove)
                .then(|| "http://apt-x:0123456789abcdef@127.0.0.1:7780".into()),
            hidden_paths: Vec::new(),
            limits: SpawnLimits {
                wall_seconds: 900,
                cpu_seconds: None,
                memory_bytes: None,
                max_processes: None,
            },
            label: "apt:3f0c9a1e".into(),
        }
    }

    fn spec(operation: AptOperation, phase: AptPhase, packages: &[&str]) -> AptSpec {
        AptSpec {
            request: request(operation, packages),
            phase,
            resolved: AptResolved {
                launch_id: "6c1f2b9e-0a3d-4e5f-8a7b-9c0d1e2f3a4b".parse().unwrap(),
                cgroup_dir: None,
                tmpdir: "/run/x-apt/tmp-1".into(),
                exclude: vec!["/var/lib/andromeda".into(), "/workspace".into()],
                exclude_strict: vec!["/etc/andromeda".into()],
                archive: (phase == AptPhase::Preflight)
                    .then(|| PathBuf::from("/var/cache/apt/archives/jq_1.7.1-6_arm64.deb")),
                selfcheck: Vec::new(),
                anchors: AnchorMode::Detection,
                ro_probe: None,
                read_only: Vec::new(),
            },
        }
    }

    /// The fixed command lines (§4.4.3): no name before `--`, and the
    /// proxy credential never in argv.
    #[test]
    fn every_phase_runs_its_fixed_command_line() {
        let cases = [
            (
                spec(AptOperation::Update, AptPhase::Update, &[]),
                "/usr/bin/apt-get -o APT::Sandbox::User=root -o APT::Cmd::Pattern-Only=true -o Acquire::http::Pipeline-Depth=0 -y update",
            ),
            (
                spec(AptOperation::Install, AptPhase::Download, &["jq", "g++"]),
                "/usr/bin/apt-get -o APT::Sandbox::User=root -o APT::Cmd::Pattern-Only=true -o Acquire::http::Pipeline-Depth=0 -y --no-install-recommends --download-only install -- jq g++",
            ),
            (
                spec(AptOperation::Install, AptPhase::Preflight, &["jq"]),
                "/usr/bin/dpkg-deb --contents /var/cache/apt/archives/jq_1.7.1-6_arm64.deb",
            ),
            (
                spec(AptOperation::Install, AptPhase::Install, &["jq"]),
                "/usr/bin/apt-get -o APT::Sandbox::User=root -o APT::Cmd::Pattern-Only=true -o Dpkg::Options::=--force-confold -y --no-install-recommends --no-download install -- jq",
            ),
            (
                spec(AptOperation::Remove, AptPhase::Remove, &["jq"]),
                "/usr/bin/apt-get -o APT::Sandbox::User=root -o APT::Cmd::Pattern-Only=true -o Dpkg::Options::=--force-confold -y --no-download remove -- jq",
            ),
        ];
        for (spec, line) in cases {
            spec.validate(&spec.resolved.launch_id).unwrap();
            let launch = launch_plan(&spec);
            let shown = std::iter::once(launch.program.display().to_string())
                .chain(launch.args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(shown, line);
            assert!(!shown.contains("0123456789abcdef"), "{shown}");
            let proxied = launch.env.contains_key("http_proxy");
            assert_eq!(proxied, networked(spec.phase), "{line}");
            if proxied {
                assert!(launch.env["https_proxy"].contains("0123456789abcdef"));
            }
            assert_eq!(launch.env["TMPDIR"], "/run/x-apt/tmp-1");
            assert_eq!(launch.env["HOME"], "/run/x-apt/tmp-1");
            assert_eq!(launch.write_roots, [PathBuf::from("/run/x-apt/tmp-1")]);
        }
    }

    /// Strict plans write only apt's lists and caches; the dpkg plans
    /// write the trees dpkg manages; /tmp and /var/tmp are never granted,
    /// and the network is the proxy's port or nothing.
    #[test]
    fn plans_are_allowlists_per_phase() {
        let strict = launch_plan(&spec(AptOperation::Update, AptPhase::Update, &[]));
        assert_eq!(strict.landlock.write, paths(&STRICT_WRITES));
        assert_eq!(strict.landlock.connect_ports, Some(vec![7780]));
        assert_eq!(strict.inet, InetRule::DenyDgramRaw);
        assert!(strict.landlock.exclude.contains(&"/etc/andromeda".into()));

        let download = launch_plan(&spec(AptOperation::Install, AptPhase::Download, &["jq"]));
        assert!(
            download
                .landlock
                .write
                .contains(&"/var/lib/dpkg/lock-frontend".into())
        );
        assert!(!download.landlock.write.contains(&"/usr".into()));

        let preflight = launch_plan(&spec(AptOperation::Install, AptPhase::Preflight, &["jq"]));
        assert_eq!(preflight.landlock.write, Vec::<PathBuf>::new());
        assert_eq!(preflight.landlock.connect_ports, Some(Vec::new()));
        assert_eq!(preflight.inet, InetRule::DenyAll);

        for phase in [AptPhase::Install, AptPhase::Remove] {
            let op = if phase == AptPhase::Install {
                AptOperation::Install
            } else {
                AptOperation::Remove
            };
            let dpkg = launch_plan(&spec(op, phase, &["jq"]));
            assert_eq!(dpkg.landlock.write, paths(&DPKG_WRITES));
            assert_eq!(dpkg.landlock.connect_ports, Some(Vec::new()));
            assert_eq!(dpkg.inet, InetRule::DenyAll);
            // /etc is granted whole, so /etc/andromeda is not carved out.
            assert!(!dpkg.landlock.exclude.contains(&"/etc/andromeda".into()));
            assert!(dpkg.landlock.exclude.contains(&"/var/lib/andromeda".into()));
        }
        for phase in [
            AptPhase::Update,
            AptPhase::Download,
            AptPhase::Preflight,
            AptPhase::Install,
        ] {
            let op = if phase == AptPhase::Update {
                AptOperation::Update
            } else {
                AptOperation::Install
            };
            let plan = launch_plan(&spec(op, phase, &["jq"])).landlock;
            assert_eq!(plan.read, [PathBuf::from("/")]);
            for never in ["/", "/proc", "/sys", "/dev", "/tmp", "/var/tmp", "/root"] {
                assert!(!plan.write.contains(&never.into()), "{never} in {phase}");
            }
            assert!(plan.exclude.contains(&"/tmp".into()));
            assert!(plan.exclude.contains(&"/var/tmp".into()));
            assert!(plan.devices.iter().all(|d| d.starts_with("/dev/")));
        }
    }

    #[test]
    fn the_launcher_rechecks_the_spec() {
        type Edit = fn(&mut AptSpec);
        let good = spec(AptOperation::Install, AptPhase::Preflight, &["jq"]);
        let id = good.resolved.launch_id;
        good.validate(&id).unwrap();
        assert!(matches!(
            good.validate(&SpawnId::new()),
            Err(AptSpecError::WrongLaunch { .. })
        ));
        let cases: [Edit; 10] = [
            |s| s.phase = AptPhase::Remove,
            |s| s.phase = AptPhase::Update,
            |s| s.resolved.archive = Some("/var/cache/apt/x.deb".into()),
            |s| s.resolved.archive = Some("/var/cache/apt/archives/../x.deb".into()),
            |s| s.resolved.archive = Some("/var/cache/apt/archives/x.tar".into()),
            |s| s.resolved.archive = None,
            |s| s.resolved.tmpdir = "relative".into(),
            |s| s.resolved.cgroup_dir = Some("/tmp/cg".into()),
            |s| s.resolved.selfcheck = vec!["--json".into()],
            |s| s.request.packages.push("jq-".into()),
        ];
        for (i, edit) in cases.iter().enumerate() {
            let mut s = good.clone();
            edit(&mut s);
            assert!(s.validate(&id).is_err(), "case {i}");
        }
        let mut update = spec(AptOperation::Update, AptPhase::Update, &[]);
        update.resolved.archive = Some("/var/cache/apt/archives/x.deb".into());
        assert_eq!(update.validate(&id), Err(AptSpecError::Extra));
        assert!(archive_name("libc6_2.41-12%3a1_arm64.deb"));
        assert!(!archive_name("../x.deb"));
        assert!(!archive_name(".deb"));
    }
}
