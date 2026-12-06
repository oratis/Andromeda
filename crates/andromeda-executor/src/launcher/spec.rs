//! The spec file the helper hands to the launcher and the status lines the
//! launcher writes back (T06 §4.5.1).
//!
//! Both files live in the helper's root-only private directory:
//! `<id>.spec.json` (written by the helper, read and unlinked by the
//! launcher) and `<id>.status` (a FIFO the helper reads).

use std::path::{Path, PathBuf};

use andromeda_core::normalized_absolute;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::proto::{Applied, InetRule, SpawnId, SpawnRequest};

/// Largest accepted spec file.
pub const MAX_SPEC_BYTES: u64 = 2 * 1024 * 1024;
/// Largest `RLIMIT_NOFILE` the helper may ask for.
pub const MAX_NOFILE: u64 = 1 << 20;
/// Where the cgroup v2 hierarchy is mounted; every `cgroup_dir` lies below.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Exit code when a launcher step fails before `execve`.
pub const EXIT_LAUNCH_FAILED: u8 = 125;
/// Exit code when the program exists but cannot be executed.
pub const EXIT_NOT_EXECUTABLE: u8 = 126;
/// Exit code when the program cannot be found.
pub const EXIT_NOT_FOUND: u8 = 127;

/// Spec file name for `id`.
#[must_use]
pub fn spec_file_name(id: &SpawnId) -> String {
    format!("{id}.spec.json")
}

/// Status FIFO name for `id`.
#[must_use]
pub fn status_file_name(id: &SpawnId) -> String {
    format!("{id}.status")
}

/// Limits the launcher sets with `setrlimit`, as resolved by the helper from
/// the request, the profile and whether a cgroup is available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedRlimits {
    /// `RLIMIT_NOFILE`, from the profile.
    pub nofile: u64,
    /// `RLIMIT_NPROC`, set only without a cgroup (account-wide).
    pub nproc: Option<u64>,
    /// `RLIMIT_AS`, set only for profiles with `memory_fallback = "rlimit_as"`.
    #[serde(rename = "as")]
    pub address_space: Option<u64>,
}

/// The Landlock grants of a spawn, expanded from its profile by the helper
/// (T06 §4.7). The launcher expands `read` and `write` around `exclude`
/// and the request's `hidden_paths` itself, as the target identity.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LandlockPlan {
    pub read: Vec<PathBuf>,
    /// The profile's write grants; the request's `write_roots` are added.
    pub write: Vec<PathBuf>,
    pub devices: Vec<PathBuf>,
    /// The profile's deny sets.
    pub exclude: Vec<PathBuf>,
    /// `signal`, `abstract_unix_socket` (ABI 6).
    pub scopes: Vec<String>,
    /// When set (ABI 4), TCP `connect` is allowed only to these ports.
    pub connect_ports: Option<Vec<u16>>,
}

/// What the helper resolved for one spawn. Requests never carry these: the
/// identity comes from the account database and the rest from the profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolved {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    /// The per-spawn cgroup the launcher joins before anything else.
    pub cgroup_dir: Option<PathBuf>,
    pub rlimits: ResolvedRlimits,
    /// Written to `/proc/self/oom_score_adj` while still root.
    pub oom_score_adj: i32,
    /// The extra seccomp rule on IP sockets for this spawn (T06 §4.9.2).
    pub egress_tier: InetRule,
    /// Applied when the request requires Landlock.
    pub landlock: Option<LandlockPlan>,
}

/// Contents of `<id>.spec.json`: the request exactly as the helper received
/// it, plus what the helper resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnSpec {
    pub request: SpawnRequest,
    pub resolved: Resolved,
}

/// A spec the launcher refuses to run.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpecError {
    #[error("spec is for spawn {found}, not {expected}")]
    WrongSpawn { expected: SpawnId, found: SpawnId },
    #[error("request violates {0}")]
    Shape(#[from] crate::proto::ShapeError),
    #[error("resolved identity is privileged (uid {uid}, gid {gid})")]
    PrivilegedIdentity { uid: u32, gid: u32 },
    #[error("resolved supplementary groups include GID 0")]
    PrivilegedGroup,
    #[error("cgroup_dir must be a normalized absolute path below /sys/fs/cgroup")]
    CgroupDir,
    #[error("oom_score_adj {0} is outside 0..=1000")]
    OomScore(i32),
    #[error("RLIMIT_NOFILE {0} is outside 1..={MAX_NOFILE}")]
    Nofile(u64),
}

impl SpawnSpec {
    /// Rerun every check that does not need the profile file or the account
    /// database. The helper ran the same checks; repeating them here means
    /// a spec swapped between helper and launcher is caught.
    ///
    /// # Errors
    /// Returns the first violated rule.
    pub fn validate(&self, expected: &SpawnId) -> Result<(), SpecError> {
        if self.request.spawn_id != *expected {
            return Err(SpecError::WrongSpawn {
                expected: *expected,
                found: self.request.spawn_id,
            });
        }
        self.request.validate_shape()?;
        let r = &self.resolved;
        // H3: never root. The kernel UID is excluded by the helper, which
        // owns the account database.
        if r.uid == 0 || r.gid == 0 {
            return Err(SpecError::PrivilegedIdentity {
                uid: r.uid,
                gid: r.gid,
            });
        }
        if r.groups.contains(&0) {
            return Err(SpecError::PrivilegedGroup);
        }
        if let Some(dir) = &r.cgroup_dir
            && (normalized_absolute(dir).as_ref().map(|p| p.as_os_str()) != Some(dir.as_os_str())
                || !dir.starts_with(CGROUP_ROOT)
                || dir == Path::new(CGROUP_ROOT))
        {
            return Err(SpecError::CgroupDir);
        }
        // Tools may only be made more likely OOM victims, never less.
        if !(0..=1000).contains(&r.oom_score_adj) {
            return Err(SpecError::OomScore(r.oom_score_adj));
        }
        if r.rlimits.nofile == 0 || r.rlimits.nofile > MAX_NOFILE {
            return Err(SpecError::Nofile(r.rlimits.nofile));
        }
        Ok(())
    }
}

/// A launcher step that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusFailure {
    pub step: String,
    pub errno: Option<i32>,
    pub message: String,
}

/// One line on the status FIFO. The last line decides: `applied` followed
/// by EOF means `execve` succeeded; `failed` means the target never ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum StatusLine {
    Applied(Box<Applied>),
    Failed(StatusFailure),
}

impl StatusLine {
    /// Serialize as one newline-terminated JSON line.
    ///
    /// # Errors
    /// Fails only when a path in the record is not UTF-8.
    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }
}

/// Where the spec and status files of `id` live inside `dir`.
#[must_use]
pub fn spec_paths(dir: &Path, id: &SpawnId) -> (PathBuf, PathBuf) {
    (dir.join(spec_file_name(id)), dir.join(status_file_name(id)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use andromeda_core::NetworkNeed;
    use serde_json::json;

    use super::*;
    use crate::proto::{
        Account, OnDisconnect, ProfileName, Requirements, SpawnKind, SpawnLimits, StdioMode,
        StdioPlan,
    };

    fn spec() -> SpawnSpec {
        SpawnSpec {
            request: SpawnRequest {
                spawn_id: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".parse().unwrap(),
                kind: SpawnKind::Exec,
                account: Account::Tool,
                profile: ProfileName::new("workspace").unwrap(),
                program: "true".into(),
                args: Vec::new(),
                env: BTreeMap::new(),
                cwd: "/workspace".into(),
                write_roots: Vec::new(),
                hidden_paths: Vec::new(),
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
                label: "exec:3f0c9a1e".into(),
            },
            resolved: Resolved {
                uid: 1000,
                gid: 1000,
                groups: vec![953],
                cgroup_dir: Some("/sys/fs/cgroup/andromeda/exec/3f0c9a1e".into()),
                rlimits: ResolvedRlimits {
                    nofile: 65536,
                    nproc: None,
                    address_space: None,
                },
                oom_score_adj: 1000,
                egress_tier: InetRule::DenyAll,
                landlock: None,
            },
        }
    }

    #[test]
    fn resolved_part_is_pinned() {
        assert_eq!(
            serde_json::to_value(&spec().resolved).unwrap(),
            json!({"uid":1000,"gid":1000,"groups":[953],
                   "cgroup_dir":"/sys/fs/cgroup/andromeda/exec/3f0c9a1e",
                   "rlimits":{"nofile":65536,"nproc":null,"as":null},
                   "oom_score_adj":1000,"egress_tier":"deny_all","landlock":null})
        );
        let text = serde_json::to_string(&spec()).unwrap();
        assert_eq!(serde_json::from_str::<SpawnSpec>(&text).unwrap(), spec());
    }

    type Edit = fn(&mut SpawnSpec);

    #[test]
    fn launcher_rechecks_the_spec() {
        let id = spec().request.spawn_id;
        spec().validate(&id).unwrap();
        assert!(matches!(
            spec().validate(&SpawnId::new()),
            Err(SpecError::WrongSpawn { .. })
        ));
        let cases: [(Edit, &str); 11] = [
            (|s| s.resolved.uid = 0, "privileged"),
            (|s| s.resolved.gid = 0, "privileged"),
            (|s| s.resolved.groups.push(0), "GID 0"),
            (|s| s.resolved.cgroup_dir = Some("cg".into()), "cgroup_dir"),
            (
                |s| s.resolved.cgroup_dir = Some("/sys/fs/cgroup/../x".into()),
                "cgroup_dir",
            ),
            (
                |s| s.resolved.cgroup_dir = Some("/tmp/notacgroup".into()),
                "cgroup_dir",
            ),
            (
                |s| s.resolved.cgroup_dir = Some("/sys/fs/cgroup".into()),
                "cgroup_dir",
            ),
            (|s| s.resolved.oom_score_adj = -1, "oom_score_adj"),
            (|s| s.resolved.rlimits.nofile = 0, "NOFILE"),
            (|s| s.resolved.rlimits.nofile = MAX_NOFILE + 1, "NOFILE"),
            (|s| s.request.cwd = "relative".into(), "H8"),
        ];
        for (edit, needle) in cases {
            let mut s = spec();
            edit(&mut s);
            let err = s.validate(&id).unwrap_err().to_string();
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn status_lines_are_tagged_by_stage() {
        let line = StatusLine::Failed(StatusFailure {
            step: "chdir".into(),
            errno: Some(2),
            message: "x".into(),
        });
        assert_eq!(
            line.to_line().unwrap(),
            "{\"stage\":\"failed\",\"step\":\"chdir\",\"errno\":2,\"message\":\"x\"}\n"
        );
        assert!(serde_json::from_str::<StatusLine>(r#"{"stage":"done"}"#).is_err());
        assert!(
            serde_json::from_str::<StatusLine>(
                r#"{"stage":"failed","step":"x","errno":null,"message":"m","extra":1}"#
            )
            .is_err()
        );
        assert_eq!(
            spec_file_name(&spec().request.spawn_id),
            "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10.spec.json"
        );
    }
}
