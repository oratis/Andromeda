//! `ExecService` (T06 §4.12, §4.13): turns an authorized `Execute` into a
//! sandboxed process and streams it back as NDJSON events.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::encoding::{canonical_json, hex};
use andromeda_core::{
    Action, CallId, EnvPolicy, ExecLimits, GenerationId, IsolationAttestation, NetworkNeed,
    Posture, PostureKind, Principal, SessionId,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::api::{
    DEFAULT_TTY_SIZE, ErrorBody, ExecEvent, ExecId, ExecRequest, ExecState, ExitError, ExitEvent,
    ExitReason, LimitMechanism, LimitsApplied, MAX_INPUT_BYTES, NetworkEnforcement, OutputEvent,
    SignalResponse,
};
use crate::attest;
use crate::backend::{BackendError, SandboxBackend};
use crate::egress::{CredentialKind, CredentialTable, EgressGrant, EgressStats};
use crate::envbuild::{self, EnvContext};
use crate::output::{Chunk, OutputBudget, Stream, Utf8Splitter};
use crate::profile::{MemoryFallback, Profile, ProfileSet, related, within};
use crate::proto::{
    Account, Applied, ErrorCode, HelperCapabilities, InetRule, KillAllOk, LandlockStatus,
    OnDisconnect, ProfileName, PtySize, Requirements, Signal, SignalTarget, SpawnKind, SpawnLimits,
    SpawnRequest, Started, StdioMode, StdioPlan,
};
use crate::spawner::{ProcessControl, ProcessEvent};
use crate::store::{
    AuditEvent, AuditSink, CallLookup, CallStore, ExecContext, PolicyLimits, StoreError,
};

mod apt;

pub use apt::{AptDiff, AptPurpose, AptRun, AptStream, PackageEgress, privileged_executor};

/// Domain separator of the action digest (T06 §4.12.3).
pub const ACTION_DIGEST_DOMAIN: &str = "andromeda.exec.v2";

/// `[executor]` of the deployment configuration and related settings (T06 §5).
#[derive(Debug, Clone)]
pub struct ExecConfig {
    /// T04 `[limits] max_concurrent_exec`.
    pub max_concurrent_exec: usize,
    pub max_concurrent_exec_per_session: usize,
    pub kill_grace: Duration,
    pub keepalive: Duration,
    pub authorization_ttl: chrono::Duration,
    pub spill_max_bytes: u64,
    /// Spill directories older than this are removed (24 hours).
    pub spill_retention: Duration,
    /// The group spill files get (`lisa`), so the harness can read them.
    pub spill_gid: Option<u32>,
    /// How long the client may leave an event unread before the execution
    /// is ended as `client_disconnected` (T10-2 gives up after 120 s).
    pub client_stall: Duration,
    /// How long the helper may take to answer a spawn.
    pub spawn_timeout: Duration,
    /// How long a finished execution answers `/signal`.
    pub retention: Duration,
    /// `<cache>/exec`.
    pub spill_dir: PathBuf,
    /// `kernel/exec/inflight.json`.
    pub inflight_path: PathBuf,
    pub control_socket: PathBuf,
    /// The `tool` account's name and home.
    pub tool_account: String,
    pub tool_home: PathBuf,
    /// The tool account's uid: `tool_home` must be its directory before a
    /// run that uses it starts ([`tool_home_check`], release item 57;
    /// another owner could have planted files tool runs read, such as
    /// `.npmrc` or shell rc files). `None` checks only that it is a
    /// directory (tests that run as one user).
    pub tool_uid: Option<u32>,
    pub kernel_uid: u32,
    /// The egress proxy's credentials and where it listens; `None` while
    /// no proxy runs (no proxy variables are injected then).
    pub egress: Option<EgressConfig>,
    /// Whether a program is a generation tool's entry, for that tool's own
    /// runs (T06 §4.9.3, T02-15); `None`: no execution is one.
    pub tools: Option<Arc<dyn ToolLookup>>,
    /// Where a tool's own run gets its private, empty `HOME` (`/tmp`): a
    /// directory the kernel creates for the run, read-only to the tool, and
    /// removes when the run ends (coordinator 2026-12-13, #402).
    pub tool_run_homes: PathBuf,
}

/// A generation tool's entry, as its execution needs it (T06 §4.9.3;
/// T02-15 grants the program, not the network): the file to run, the hosts
/// its manifest declares, and the arguments it is run with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExec {
    /// `requires.network`, in the egress allowlist's string form.
    pub hosts: Vec<String>,
    /// The same entry inside its generation's sealed view: what runs, so
    /// the hosts and the file come from the same generation whatever the
    /// `harness` link names by then.
    pub sealed_program: PathBuf,
    /// The manifest's `entry.argv` as written (`argv[0]` first).
    pub argv: Vec<String>,
    /// The working directory a tool's own run uses (the workspace, as T09's
    /// `tool_call` runs it).
    pub cwd: PathBuf,
}

/// Looks a program up among a generation's exposed command tools (the one
/// the execution was authorized in). `andromedad` implements it over T08's `tool_by_program`; the
/// program is the one the authorized action names, never a host from the
/// call.
pub trait ToolLookup: Send + Sync {
    /// `Ok(None)`: not a tool's entry.
    ///
    /// # Errors
    /// The manifest cannot be read: the run is refused (fail closed:
    /// neither the link path nor a credential).
    fn tool(&self, program: &Path, generation: GenerationId) -> Result<Option<ToolExec>, String>;
}

impl std::fmt::Debug for dyn ToolLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ToolLookup")
    }
}

/// A tool's own run (T09 §4.6, #392): its `argv[1..]`, then the input as
/// one last argument; the minimal environment and the workspace as its
/// working directory, as `tool_call` runs it (#402 review: otherwise any
/// call could borrow the tool's hosts through `PYTHONPATH` or
/// `NODE_OPTIONS`). Nothing else counts as the tool's run.
fn tool_run(tool: &ToolExec, given: &[String], env: &EnvPolicy, cwd: &Path) -> bool {
    let manifest = &tool.argv;
    !manifest.is_empty()
        && given.len() == manifest.len()
        && given[..manifest.len() - 1] == manifest[1..]
        && matches!(env, EnvPolicy::Minimal)
        && cwd == tool.cwd
}

/// Interpreter variables a tool's own run never gets (coordinator
/// 2026-12-13, #402): ways for same-account code to run inside it.
pub const TOOL_RUN_UNSET: [&str; 9] = [
    "PYTHONPATH",
    "NODE_PATH",
    "NODE_OPTIONS",
    "PERL5LIB",
    "RUBYLIB",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
];

/// The name of a tool run's private `HOME` under `ExecConfig::tool_run_homes`.
const RUN_HOME_PREFIX: &str = "andromeda-tool-home-";

/// The parent of the tool runs' HOMEs, held open from the service's
/// start (release item 44, #465 review): every HOME is made, opened, set
/// and removed relative to this handle, never by a path looked up again.
/// If root's tmpfiles removed the (usually empty) parent and another
/// account made one under the same name, a lookup by path would land in
/// that account's directory, where a symlink at the next HOME's name could
/// point the kernel's `fchmod` at any file of the kernel's.
struct HomesDir {
    path: PathBuf,
    fd: std::os::fd::OwnedFd,
}

/// Whether nobody but root and this process's account (`uid`) can rename
/// or replace what is in `dir`: a root-owned directory that is sticky
/// (`/tmp`) or closed to its group and others, or one of `uid`'s closed to
/// them (a private `TMPDIR`). The tool runs' HOME parent sits in the
/// system's temporary directory (T06 §4.12.11, #465 re-review): elsewhere
/// another account could swap the paths handed to a tool, or the parent
/// itself before it is opened.
///
/// # Errors
/// What fails, for the operator.
pub fn holds_entries_safely(dir: &Path, uid: u32) -> Result<(), String> {
    use rustix::fs::{FileType, Mode};
    let st = rustix::fs::stat(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mode = Mode::from_raw_mode(st.st_mode);
    let closed = !mode.intersects(Mode::WGRP | Mode::WOTH);
    let safe = FileType::from_raw_mode(st.st_mode) == FileType::Directory
        && ((st.st_uid == 0 && (closed || mode.contains(Mode::SVTX)))
            || (st.st_uid == uid && closed));
    if safe {
        Ok(())
    } else {
        Err(format!(
            "{} lets other accounts replace its entries (uid {}, mode {:o}): it must be root's and sticky, or closed to its group and others",
            dir.display(),
            st.st_uid,
            st.st_mode & 0o7777
        ))
    }
}

impl HomesDir {
    /// Opens `path` without following a symlink and checks it is a
    /// directory of the kernel's account (`uid`) that neither its group
    /// nor others can write, in a directory whose entries only root and
    /// `uid` can replace ([`holds_entries_safely`]). A shared `flock` asks
    /// tmpfiles to leave it.
    fn open(path: &Path, uid: u32) -> std::io::Result<Self> {
        use rustix::fs::{FileType, FlockOperation, Mode, OFlags};
        if let Some(container) = path.parent() {
            holds_entries_safely(container, uid)
                .map_err(|why| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why))?;
        }
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let st = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != uid
            || Mode::from_raw_mode(st.st_mode).intersects(Mode::WGRP | Mode::WOTH)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not a directory of uid {uid} closed to its group and others (uid {}, mode {:o})",
                    path.display(),
                    st.st_uid,
                    st.st_mode & 0o7777
                ),
            ));
        }
        // Advisory: systemd-tmpfiles skips a directory locked this way.
        let _ = rustix::fs::flock(&fd, FlockOperation::NonBlockingLockShared);
        Ok(Self {
            path: path.to_owned(),
            fd,
        })
    }

    /// The path still names the directory held open: the HOME is handed to
    /// the tool by path.
    fn still_linked(&self) -> std::io::Result<()> {
        use rustix::fs::{AtFlags, CWD};
        let named = rustix::fs::statat(CWD, &self.path, AtFlags::SYMLINK_NOFOLLOW)?;
        let held = rustix::fs::fstat(&self.fd)?;
        if (named.st_dev, named.st_ino, named.st_uid) == (held.st_dev, held.st_ino, held.st_uid) {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "{} is no longer the directory opened at the start",
                self.path.display()
            )))
        }
    }
}

/// A tool run's private `HOME`: created empty and read-only to the tool
/// (mode 0555, the kernel's), so nothing planted in the shared tool home
/// (a user site, `~/.local/bin`) is read; removed when the job ends or is
/// dropped, and any a killed kernel left behind when the service opens.
struct RunHome {
    path: PathBuf,
    name: String,
    parent: Arc<HomesDir>,
}

impl RunHome {
    fn create(parent: &Arc<HomesDir>, id: ExecId) -> std::io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        parent.still_linked()?;
        let name = format!("{RUN_HOME_PREFIX}{id}");
        // `mkdirat` fails if the name exists (a symlink included), so
        // nothing someone else made first is used. The mode is set after:
        // `mkdir`'s goes through the umask (andromedad's is 0077, which
        // would leave the tool unable to enter its HOME, #402 review).
        rustix::fs::mkdirat(&parent.fd, name.as_str(), Mode::RWXU)?;
        let home = Self {
            path: parent.path.join(&name),
            name,
            parent: Arc::clone(parent),
        };
        // Through a handle on the directory just made, opened relative to
        // the parent without following a symlink (`fchmod`, release item
        // 44: no step looks the name up again).
        let fd = rustix::fs::openat(
            &parent.fd,
            home.name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o555))?;
        Ok(home)
    }
}

/// Remove the empty private homes a killed kernel left behind (their
/// owner is the kernel's account, `uid`; nothing else under the directory
/// is touched), relative to the held parent.
fn sweep_run_homes(dir: &HomesDir, uid: u32) {
    use rustix::fs::{AtFlags, FileType};
    // Listed through the held handle too.
    let Ok(entries) = rustix::fs::Dir::read_from(&dir.fd) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_bytes().starts_with(RUN_HOME_PREFIX.as_bytes()) {
            continue;
        }
        let ours = rustix::fs::statat(&dir.fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| {
            FileType::from_raw_mode(st.st_mode) == FileType::Directory && st.st_uid == uid
        });
        if ours {
            // Only an empty directory goes (`rmdir`).
            let _ = rustix::fs::unlinkat(&dir.fd, name, AtFlags::REMOVEDIR);
        }
    }
}

impl Drop for RunHome {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(
            &self.parent.fd,
            self.name.as_str(),
            rustix::fs::AtFlags::REMOVEDIR,
        );
    }
}

/// Where executions with `allowlist` or `full` get their proxy credential.
#[derive(Debug, Clone)]
pub struct EgressConfig {
    pub credentials: Arc<CredentialTable>,
    /// `127.0.0.1:7780`, shared with the model gateway.
    pub listen: std::net::SocketAddr,
}

/// Who an execution is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecOrigin {
    /// A harness call T02 allowed.
    Authorized { session: SessionId, call: CallId },
    /// An operator's own command: no T02 decision, but profile, `[exec].max`
    /// and the ceiling still apply.
    Operator,
    /// The trust kernel itself (package installs, T08).
    Kernel,
    /// The trust kernel running a generation tool's own program, its
    /// selftest (T09, T04-11): as [`ExecOrigin::Kernel`], with a tool run's
    /// environment, so a tool that needs more than it gets fails at its
    /// Tool change, not later (coordinator 2026-12-13, #402): a private,
    /// empty, read-only HOME, no user site, none of [`TOOL_RUN_UNSET`].
    KernelTool,
}

/// A refusal before any process exists (T06 §4.12.2). Codes follow 00 §4.4.
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("emergency stop is in force")]
    Stopped,
    #[error("no sandbox is available for profile {profile}")]
    SandboxUnavailable { profile: String },
    #[error("{0}")]
    BadRequest(String),
    #[error("the call is not authorized for execution: {why}")]
    NotAuthorized { why: &'static str },
    #[error("the requested action differs from the authorized one")]
    ActionMismatch,
    #[error("the authorization is no longer valid: {why}")]
    AuthorizationStale { why: &'static str },
    #[error("this call has already been executed")]
    AlreadyExecuted,
    #[error("too many concurrent executions")]
    Concurrency,
    #[error("the posture does not allow this profile: {0}")]
    PostureViolation(String),
    #[error("{0}")]
    Storage(#[from] StoreError),
    #[error("no such execution")]
    NotFound,
    /// The root apt channel is off, not available, or has no proxy
    /// (T06 §4.4.3).
    #[error("the root apt channel is not available")]
    PackageManagerUnavailable,
    /// The kernel could not set up what the run needs (a tool run's HOME).
    #[error("{0}")]
    Internal(String),
    /// The tool account's home, where this run's `HOME` (and a package
    /// query's working directory) would be, is unusable (T06 §4.12.2 step 7,
    /// release item 57): `missing`, `not_a_directory`, `wrong_owner`,
    /// `insecure_mode` or `unreadable`.
    #[error("{}", tool_home_message(reason))]
    ToolHomeUnavailable { reason: &'static str },
}

/// The [`tool_home_check`] reason for a tool home its group or others may
/// write to (release item 57), defined once: init's refusal, the run's
/// `details.reason`, health's `executor.tool_home` and the tests all use it.
pub const TOOL_HOME_INSECURE_MODE: &str = "insecure_mode";

/// What an operator does about each [`ExecError::ToolHomeUnavailable`]
/// reason (coordinator, release item 57; the wording of `andromeda doctor`'s
/// `tool_home`, #494): "restart" means the container (or, in a VM,
/// `andromeda-prepare.service` or the machine), where andromeda-init runs;
/// restarting andromedad alone does nothing. Another owner's or a
/// group/other-writable home is moved aside, never chown-ed or chmod-ed,
/// which would keep what another account may have planted.
fn tool_home_message(reason: &str) -> String {
    const RESTART: &str = "restart the container (in a VM, `systemctl restart \
                           andromeda-prepare.service`, or reboot)";
    const ALONE: &str = "restarting andromedad alone does not";
    let what = match reason {
        "missing" => format!(
            "is missing: {RESTART}, and andromeda-init makes it, owned by agent, mode 0700, once \
             the workspace is mounted; {ALONE}. Where nothing runs andromeda-init, create it as \
             the tool account: `sudo -u agent mkdir -m 0700 <workspace>/.home`"
        ),
        "not_a_directory" => format!(
            "is not a directory: remove or rename what is at that path, then {RESTART}; {ALONE}"
        ),
        "wrong_owner" => format!(
            "belongs to another account: inspect it, move it aside or remove it, then {RESTART}: \
             andromeda-init makes a fresh one ({ALONE}). Do not chown it: that would keep any \
             files planted inside"
        ),
        TOOL_HOME_INSECURE_MODE => format!(
            "is writable by its group or others: inspect it, move it aside or remove it, then \
             {RESTART}: andromeda-init makes a fresh one, mode 0700 ({ALONE}). Do not chmod it: \
             that would keep any files planted inside"
        ),
        "unreadable" => "cannot be read: check the permissions and mounts of the workspace \
                         volume (a restart alone does not fix it)"
            .to_owned(),
        other => return format!("the tool account's home is unusable ({other})"),
    };
    format!("the tool account's home {what}")
}

/// Whether `home` can be the tool account's home for a run (T06 §4.12.2
/// step 7): a directory, not a link, owned by `uid` when one is given, and
/// not writable by its group or others. The reason otherwise: `missing`,
/// `not_a_directory` (a link counts), `wrong_owner`, `insecure_mode` (group
/// or other write: another principal could plant rc files there),
/// `unreadable`. Read with `lstat`, which needs only search permission on
/// the workspace (as an `O_PATH|O_NOFOLLOW` open of the 0700 home would:
/// the kernel account can do either). The check is cooperative
/// (§4.12.2): the tool account, which owns the workspace, can swap the
/// home for a link after it and before the launcher's `chdir`, a known
/// gap; the launcher opening it from the parent's descriptor and checking
/// that descriptor is recorded for v0.2.x (T06 §4.12.2 step 7).
///
/// # Errors
/// The reason it cannot.
pub fn tool_home_check(home: &std::path::Path, uid: Option<u32>) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(home) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err("missing"),
        Err(_) => Err("unreadable"),
        Ok(m) if !m.is_dir() => Err("not_a_directory"),
        Ok(m) if uid.is_some_and(|u| u != m.uid()) => Err("wrong_owner"),
        Ok(m) if m.mode() & 0o022 != 0 => Err(TOOL_HOME_INSECURE_MODE),
        Ok(_) => Ok(()),
    }
}

impl ExecError {
    /// The HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Stopped
            | Self::SandboxUnavailable { .. }
            | Self::Storage(_)
            | Self::PackageManagerUnavailable
            | Self::ToolHomeUnavailable { .. } => 503,
            Self::BadRequest(_) => 400,
            Self::NotAuthorized { .. } => 403,
            Self::NotFound => 404,
            Self::AlreadyExecuted => 409,
            Self::ActionMismatch | Self::AuthorizationStale { .. } | Self::PostureViolation(_) => {
                422
            }
            Self::Concurrency => 429,
            Self::Internal(_) => 500,
        }
    }

    /// The 00 §4.4 error body.
    #[must_use]
    pub fn body(&self) -> ErrorBody {
        let (code, details): (&str, Vec<(&str, serde_json::Value)>) = match self {
            Self::Stopped => ("stopped", vec![]),
            Self::SandboxUnavailable { profile } => (
                "sandbox_unavailable",
                vec![("profile", profile.clone().into())],
            ),
            Self::BadRequest(_) => ("bad_request", vec![]),
            Self::NotAuthorized { why } => ("exec_not_authorized", vec![("why", (*why).into())]),
            Self::ActionMismatch => ("action_mismatch", vec![]),
            Self::AuthorizationStale { why } => {
                ("authorization_stale", vec![("why", (*why).into())])
            }
            Self::AlreadyExecuted => ("already_exists", vec![]),
            Self::Concurrency => (
                "budget_exhausted",
                vec![("dimension", "concurrent_exec".into())],
            ),
            Self::PostureViolation(_) => ("posture_violation", vec![]),
            Self::Storage(_) => ("storage_unavailable", vec![]),
            Self::NotFound => ("not_found", vec![]),
            Self::PackageManagerUnavailable => ("package_manager_unavailable", vec![]),
            Self::Internal(_) => ("internal_error", vec![]),
            Self::ToolHomeUnavailable { reason } => {
                ("tool_home_unavailable", vec![("reason", (*reason).into())])
            }
        };
        ErrorBody {
            error: code.to_owned(),
            message: self.to_string(),
            details: details
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        }
    }
}

/// The response stream of one execution; the first event is `accepted`.
pub struct ExecStream {
    pub id: ExecId,
    pub events: mpsc::Receiver<ExecEvent>,
}

/// `sha256_hex("andromeda.exec.v2\n" + canonical_json(action))`.
///
/// # Errors
/// Fails only when a path in the action is not UTF-8.
pub fn action_digest(action: &Action) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(action)?;
    let mut hasher = Sha256::new();
    hasher.update(ACTION_DIGEST_DOMAIN.as_bytes());
    hasher.update(b"\n");
    hasher.update(canonical_json::to_string(&value).as_bytes());
    Ok(hex::encode(&hasher.finalize()))
}

/// The command line for audit summaries: control characters and
/// characters that hide or reorder text
/// ([`andromeda_core::text::is_invisible`]) escaped, at most `max`
/// characters.
#[must_use]
pub fn sanitize(program: &str, args: &[String], max: usize) -> String {
    let mut out = String::new();
    for c in std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
    {
        if c.is_control() || andromeda_core::text::is_invisible(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
        if out.chars().count() >= max {
            return out.chars().take(max).collect();
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InflightEntry {
    exec: ExecId,
    principal: Principal,
    session: Option<SessionId>,
    call: Option<CallId>,
    started_at: DateTime<Utc>,
    pid: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InflightFile {
    schema: u32,
    execs: Vec<InflightEntry>,
}

/// The answer a `/stdin` call waits for, and its turn: the driver holds
/// the turn until the helper answered the frame (or the execution ended),
/// not until the caller stops waiting. A call dropped while it waits
/// (the HTTP client went away, its request timed out) therefore does not
/// let the next frame go to the helper early: at most one frame is ever
/// unanswered there (T06 §4.3.6).
#[derive(Debug)]
struct Answer {
    caller: oneshot::Sender<()>,
    _turn: tokio::sync::OwnedMutexGuard<()>,
}

/// What `/signal`, `/stdin` and `/resize` hand to an execution's driver.
#[derive(Debug)]
enum Control {
    Signal(Signal, SignalTarget),
    /// Keyboard input for the terminal (T06-18), answered once the helper
    /// wrote it to the terminal in full (`pty_written`). Dropped
    /// unanswered when the execution ends first or its terminal was hung
    /// up.
    Input(Vec<u8>, Answer),
    /// A new terminal size.
    Resize(PtySize),
}

/// Input and resizes the driver takes in while its helper connection is
/// busy; more wait in the channel, and so the caller waits.
const CONTROL_BACKLOG: usize = 16;

/// How much output may wait for the client before the process connection is
/// no longer read. As much as the helper keeps of a finished process's
/// output (`spawner::tail`), so that an exit is seen when it happens and not
/// when a slow client has read what came before it.
const READ_AHEAD: usize = 256 * 1024;
/// The same for a frame that has waited `client_stall`, which the helper
/// gives up on after `tail::SEND_TIME`; and what a process that was sent
/// KILL, whose connection is read to the exit, may leave for its client.
const READ_MAX: usize = 2 * 1024 * 1024;
/// What one event costs beside its output, rounded up: a process that
/// prints single bytes must not turn [`READ_AHEAD`] into many times that.
const EVENT_COST: usize = 256;
/// How long the output of a finished process may take to reach its client,
/// in `client_stall`s. It holds a place ([`Running::delivering`]), and a
/// client that takes an event now and then never stalls.
const DELIVERY_STALLS: u32 = 5;

#[allow(clippy::struct_excessive_bools)] // independent flags of one execution's life
struct Running {
    principal: Principal,
    session: Option<SessionId>,
    /// For the driver, which forwards it once the process exists.
    control: Option<mpsc::Sender<Control>>,
    /// The process has ended and its record is written.
    exited: bool,
    /// What it printed last is still on its way to the client: no process,
    /// so no concurrency slot, but memory, and counted for that.
    delivering: bool,
    killed: bool,
    stopped: bool,
    /// Killed because a personal mount appeared that its sandbox was not
    /// decided against (T06 §4.14, [`ExecService::posture_changed`]).
    posture_changed: bool,
    /// The posture's personal mounts its sandbox was decided against: the
    /// ones it hides, or was granted (empty for an apt run).
    mounts: Vec<PathBuf>,
    /// A run of the root apt channel (`ExecService::apt`).
    apt: bool,
    /// The execution has a terminal (operator, `tty: true`).
    tty: bool,
    /// The turn of the one `/stdin` call in flight (T06-18): held by the
    /// call until its frame is handed to the driver, then by the driver
    /// until the helper answered it ([`Answer`]). The next call waits, so
    /// input reaches the helper in order and one frame at a time.
    input_turn: Arc<tokio::sync::Mutex<()>>,
}

struct Inner {
    /// Replaced when T04 reconnects to the helper.
    backend: std::sync::RwLock<Arc<dyn SandboxBackend>>,
    /// One writer of the in-flight file at a time.
    inflight_write: Mutex<()>,
    profiles: ProfileSet,
    ctx: Arc<dyn ExecContext>,
    calls: Arc<dyn CallStore>,
    audit: Arc<dyn AuditSink>,
    config: ExecConfig,
    /// The uid the tool account's home must belong to ([`ExecConfig::tool_uid`]
    /// at open; [`ExecService::set_tool_uid_for_tests`]).
    tool_uid: std::sync::RwLock<Option<u32>>,
    /// The tool runs' HOME parent, held open (release item 44), or why it
    /// is unusable.
    run_homes: Result<Arc<HomesDir>, String>,
    running: Mutex<HashMap<ExecId, Running>>,
    inflight: Mutex<Vec<InflightEntry>>,
    /// The running LISA's `started` and the request it answered.
    harness_started: Mutex<Option<(Started, SpawnRequest)>>,
}

/// The executor service `andromedad` holds (T06 §4.13).
#[derive(Clone)]
pub struct ExecService {
    inner: Arc<Inner>,
}

/// Everything decided before the process starts.
struct Job {
    id: ExecId,
    principal: Principal,
    session: Option<SessionId>,
    call: Option<CallId>,
    request: SpawnRequest,
    profile: Arc<Profile>,
    action_digest: String,
    limits: ExecLimits,
    env_policy: &'static str,
    requested_network: NetworkNeed,
    posture: Posture,
    granted: Vec<PathBuf>,
    caps: HelperCapabilities,
    /// The proxy credential, revoked when the execution ends (with its
    /// counters, in `record_exit`) and in any case when the job is dropped,
    /// even by a panic (#158 review).
    proxy: Option<Credential>,
    /// Hosts in the credential's snapshot for `exec.started`; `None` when
    /// it may reach any host (`full`) or is decided live.
    allow_hosts: Option<usize>,
    /// The terminal's first size, for an execution with one (T06-18).
    tty: Option<PtySize>,
    /// A tool's own run's private `HOME`, removed with the job.
    #[expect(dead_code, reason = "held for its Drop: the HOME goes with the job")]
    run_home: Option<RunHome>,
}

/// A proxy credential issued by `prepare`; revoked on drop, so a request
/// that fails after it was issued, or a job that is dropped, leaves no live
/// credential behind.
struct Credential {
    table: Arc<CredentialTable>,
    id: ExecId,
    url: crate::envbuild::ProxyUrl,
}

impl Credential {
    /// Revoke now and return the counters.
    fn revoke(&self) -> EgressStats {
        self.table.revoke(CredentialKind::Exec, self.id)
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.table.revoke(CredentialKind::Exec, self.id);
    }
}

/// A concurrency slot taken by `prepare`; released unless the execution
/// starts.
struct Reservation<'a> {
    inner: &'a Inner,
    id: ExecId,
    kept: bool,
}

impl Reservation<'_> {
    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.kept {
            lock(&self.inner.running).remove(&self.id);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn min_opt<T: Ord + Copy>(a: Option<T>, b: T) -> T {
    a.map_or(b, |a| a.min(b))
}

/// Canonicalize a path that may not exist yet: resolve its deepest
/// existing ancestor and append the rest.
fn canonical(path: &Path) -> std::io::Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut rest = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(real) => {
                return Ok(rest
                    .iter()
                    .rev()
                    .fold(real, |acc: PathBuf, part| acc.join(part)));
            }
            Err(err) => {
                let Some(name) = existing.file_name().map(ToOwned::to_owned) else {
                    return Err(err);
                };
                rest.push(name);
                if !existing.pop() {
                    return Err(err);
                }
            }
        }
    }
}

impl ExecService {
    /// Why the tool runs' HOME parent is unusable, when it is: the runs
    /// that need a private HOME are refused (release item 44). The caller
    /// says so at its start.
    #[must_use]
    pub fn tool_run_homes_unusable(&self) -> Option<&str> {
        self.inner.run_homes.as_ref().err().map(String::as_str)
    }

    /// Where `allowlist` and `full` executions get their proxy credential
    /// (`None`: no proxy, no proxy variables).
    #[must_use]
    pub fn egress(&self) -> Option<&EgressConfig> {
        self.inner.config.egress.as_ref()
    }

    /// Build the service and settle executions left in the in-flight table
    /// by a previous instance (`exec.finished` with `orphaned`).
    ///
    /// # Errors
    /// The audit log refused a record.
    pub async fn open(
        backend: Arc<dyn SandboxBackend>,
        profiles: ProfileSet,
        ctx: Arc<dyn ExecContext>,
        calls: Arc<dyn CallStore>,
        audit: Arc<dyn AuditSink>,
        config: ExecConfig,
    ) -> Result<Self, StoreError> {
        // A table that exists but cannot be read is kept aside and reported,
        // never silently replaced: the executions it listed are unknown.
        let (leftover, unreadable): (InflightFile, Option<String>) =
            match std::fs::read(&config.inflight_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    (InflightFile::default(), None)
                }
                Err(err) => (InflightFile::default(), Some(err.to_string())),
                Ok(bytes) => match serde_json::from_slice(&bytes) {
                    Ok(file) => (file, None),
                    Err(err) => (InflightFile::default(), Some(err.to_string())),
                },
            };
        let kept = unreadable.as_ref().map(|_| {
            let aside = config
                .inflight_path
                .with_extension(format!("json.unreadable-{}", Utc::now().timestamp()));
            let _ = std::fs::rename(&config.inflight_path, &aside);
            aside
        });
        sweep_spills(&config.spill_dir, config.spill_retention);
        // Unusable, the tool runs that need a private HOME are refused
        // with why; nothing else is.
        // The parent is this process's own: andromedad, as the kernel's
        // account, made it (in tests, the test's account).
        let run_homes = HomesDir::open(&config.tool_run_homes, rustix::process::geteuid().as_raw())
            .map(Arc::new)
            .map_err(|e| e.to_string());
        if let Ok(dir) = &run_homes {
            sweep_run_homes(dir, config.kernel_uid);
        }
        let service = Self {
            inner: Arc::new(Inner {
                backend: std::sync::RwLock::new(backend),
                tool_uid: std::sync::RwLock::new(config.tool_uid),
                inflight_write: Mutex::new(()),
                profiles,
                ctx,
                calls,
                audit,
                config,
                run_homes,
                running: Mutex::new(HashMap::new()),
                inflight: Mutex::new(Vec::new()),
                harness_started: Mutex::new(None),
            }),
        };
        if let (Some(why), Some(aside)) = (unreadable, kept) {
            service
                .inner
                .audit
                .append(AuditEvent {
                    kind: "exec.finished",
                    principal: Principal::Kernel,
                    session: None,
                    call: None,
                    summary: "in-flight table unreadable; its executions are unknown".into(),
                    data: serde_json::json!({"exec": null, "session": null, "call": null, "reason": "orphaned",
                                             "exit_code": null, "signal": null,
                                             "error": {"code": "inflight_unreadable", "message": why,
                                                       "kept_at": aside}}),
                })
                .await?;
        }
        for entry in leftover.execs {
            service
                .inner
                .audit
                .append(AuditEvent {
                    kind: "exec.finished",
                    principal: entry.principal,
                    session: entry.session,
                    call: entry.call,
                    summary: format!("exec {} orphaned", entry.exec),
                    data: serde_json::json!({"exec": entry.exec, "session": entry.session, "call": entry.call,
                                             "reason": "orphaned", "exit_code": null, "signal": null, "error": null}),
                })
                .await?;
        }
        service.inner.write_inflight();
        Ok(service)
    }

    /// T02's `ctx.isolation.executor` for `profile`.
    #[must_use]
    pub fn predicted_attestation(&self, profile: &ProfileName) -> IsolationAttestation {
        let posture = self.inner.ctx.posture();
        match self.inner.profiles.get(profile) {
            Ok(profile) => attest::predicted_for(
                self.inner.backend().capabilities().as_ref(),
                &profile,
                &posture,
            ),
            Err(_) => attest::none_attestation(posture.boundary),
        }
    }

    /// Record the running LISA (from the supervisor): its `started` and
    /// the request it answered when it starts, `None` when it exits, fails
    /// or its connection drops. A re-attached LISA has no `started`
    /// record; pass `None` for it.
    pub fn set_harness_started(&self, started: Option<(Started, SpawnRequest)>) {
        *lock(&self.inner.harness_started) = started;
    }

    /// T02's `ctx.isolation.harness`: the running LISA's actual
    /// attestation, or none when LISA is not running or its record does
    /// not belong to its request.
    #[must_use]
    pub fn harness_attestation(&self) -> IsolationAttestation {
        let posture = self.inner.ctx.posture();
        lock(&self.inner.harness_started)
            .as_ref()
            .and_then(|(started, request)| {
                attest::from_applied(
                    started,
                    request,
                    self.inner.config.kernel_uid,
                    &posture,
                    &[],
                )
            })
            .unwrap_or_else(|| attest::none_attestation(posture.boundary))
    }

    /// Start an execution (T06 §4.12.2).
    ///
    /// # Errors
    /// Every refusal of §4.12.2–§4.12.3; see [`ExecError::status`].
    pub async fn start(
        &self,
        origin: ExecOrigin,
        request: ExecRequest,
    ) -> Result<ExecStream, ExecError> {
        let job = self.prepare(&origin, request).await?;
        // Small: events wait in the execution's outbox, not here.
        let (tx, rx) = mpsc::channel(8);
        let (signal_tx, signal_rx) = mpsc::channel(8);
        let id = job.id;
        if let Some(entry) = lock(&self.inner.running).get_mut(&id) {
            // Killed by a posture change before it had a channel: the kill
            // waits in it for the process (the driver forwards it).
            if entry.posture_changed {
                let _ = signal_tx.try_send(Control::Signal(Signal::Kill, SignalTarget::Group));
            }
            entry.control = Some(signal_tx);
        }
        tokio::spawn(drive(Arc::clone(&self.inner), job, tx, signal_rx));
        Ok(ExecStream { id, events: rx })
    }

    /// Record a refused harness execution (`exec.rejected`). When the audit
    /// log refuses the record, the refusal becomes `storage_unavailable`.
    async fn reject(
        &self,
        principal: Principal,
        session: SessionId,
        call: CallId,
        err: ExecError,
    ) -> ExecError {
        let why = err
            .body()
            .details
            .get("why")
            .cloned()
            .unwrap_or_else(|| err.body().error.into());
        let recorded = self
            .inner
            .audit
            .append(AuditEvent {
                kind: "exec.rejected",
                principal,
                session: Some(session),
                call: Some(call),
                summary: format!("exec rejected: {}", err.body().error),
                data: serde_json::json!({"session": session, "call": call, "error": err.body().error, "why": why}),
            })
            .await;
        match recorded {
            Ok(_) => err,
            Err(storage) => ExecError::Storage(storage),
        }
    }

    /// Every refusal of a harness execution is audited, before and after
    /// the authorization check alike.
    async fn prepare(&self, origin: &ExecOrigin, request: ExecRequest) -> Result<Job, ExecError> {
        match (self.prepare_checked(origin, request).await, origin) {
            (Err(err), ExecOrigin::Authorized { session, call }) => {
                Err(self.reject(Principal::Harness, *session, *call, err).await)
            }
            (result, _) => result,
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn prepare_checked(
        &self,
        origin: &ExecOrigin,
        request: ExecRequest,
    ) -> Result<Job, ExecError> {
        let inner = &self.inner;
        // A terminal is the operator's (T06-18, D7): `exec -t` and the
        // LISA REPL. The harness and the kernel never get one.
        let tty = match (request.tty, request.tty_size, origin) {
            (false, None, _) => None,
            (false, Some(_), _) => {
                return Err(ExecError::BadRequest("tty_size requires tty".into()));
            }
            (true, size, ExecOrigin::Operator) => Some(size.unwrap_or(DEFAULT_TTY_SIZE)),
            (true, _, _) => {
                return Err(ExecError::BadRequest(
                    "only the operator may ask for a terminal".into(),
                ));
            }
        };
        if inner.ctx.stopped() {
            return Err(ExecError::Stopped);
        }
        // The request's own session and call must match where it came from.
        let named = (request.session, request.call);
        let consistent = match origin {
            ExecOrigin::Authorized { session, call } => {
                named.0.is_none_or(|s| s == *session) && named.1.is_none_or(|c| c == *call)
            }
            ExecOrigin::Operator | ExecOrigin::Kernel | ExecOrigin::KernelTool => {
                named == (None, None)
            }
        };
        if !consistent {
            return Err(ExecError::BadRequest(
                "session and call do not match the request's origin".into(),
            ));
        }
        let rules = inner.ctx.rules();
        // One posture snapshot, and its digest computed from it.
        let posture = inner.ctx.posture();
        let posture_digest = posture
            .digest()
            .map_err(|e| ExecError::BadRequest(e.to_string()))?;
        let (principal, session, call) = match origin {
            ExecOrigin::Authorized { session, call } => {
                (Principal::Harness, Some(*session), Some(*call))
            }
            ExecOrigin::Operator => (Principal::Operator, None, None),
            ExecOrigin::Kernel | ExecOrigin::KernelTool => (Principal::Kernel, None, None),
        };
        let Action::Execute { .. } = &request.action else {
            return Err(ExecError::BadRequest("action must be execute".into()));
        };

        // Authorization (§4.12.3) or operator limits (§4.12.2 step 5).
        let (action, profile_name, limits, network, write_roots, granted, hosts, generation) =
            match origin {
                ExecOrigin::Authorized { session, call } => {
                    if request.profile.is_some() {
                        return Err(ExecError::BadRequest(
                            "harness executions cannot name a profile".into(),
                        ));
                    }
                    let stored = match inner.calls.authorized_execute(*session, *call).await? {
                        CallLookup::Found(stored) => stored,
                        CallLookup::NotFound => {
                            return Err(ExecError::NotAuthorized {
                                why: "call_not_found",
                            });
                        }
                        CallLookup::NotAllowed => {
                            return Err(ExecError::NotAuthorized {
                                why: "call_not_allowed",
                            });
                        }
                        CallLookup::NoExecute => {
                            return Err(ExecError::NotAuthorized { why: "no_execute" });
                        }
                    };
                    let digest = |a: &Action| {
                        action_digest(a).map_err(|e| ExecError::BadRequest(e.to_string()))
                    };
                    if digest(&request.action)? != digest(&stored.action)? {
                        return Err(ExecError::ActionMismatch);
                    }
                    if inner.ctx.now() - stored.decided_at > inner.config.authorization_ttl {
                        return Err(ExecError::AuthorizationStale {
                            why: "authorization_stale",
                        });
                    }
                    if !stored.envelope_valid
                        || stored.generation != inner.ctx.generation()
                        || stored.posture_digest != posture_digest
                    {
                        return Err(ExecError::AuthorizationStale {
                            why: "envelope_stale",
                        });
                    }
                    if stored.consumed_by.is_some() {
                        return Err(ExecError::AlreadyExecuted);
                    }
                    let c = &stored.constraints;
                    let profile = ProfileName::new(c.profile.clone()).map_err(|_| {
                        ExecError::SandboxUnavailable {
                            profile: c.profile.clone(),
                        }
                    })?;
                    (
                        stored.action.clone(),
                        profile,
                        c.limits.clone(),
                        c.network,
                        c.write_roots.clone(),
                        stored.granted_personal.clone(),
                        Some(stored.egress_hosts.clone()),
                        Some(stored.generation),
                    )
                }
                ExecOrigin::Operator | ExecOrigin::Kernel | ExecOrigin::KernelTool => {
                    let Action::Execute {
                        limits,
                        network,
                        write_roots,
                        ..
                    } = &request.action
                    else {
                        unreachable!("checked above");
                    };
                    let cap = |p: &PolicyLimits, q: &PolicyLimits| PolicyLimits {
                        wall_seconds: p.wall_seconds.min(q.wall_seconds),
                        memory_bytes: p.memory_bytes.min(q.memory_bytes),
                        max_processes: p.max_processes.min(q.max_processes),
                        output_bytes: p.output_bytes.min(q.output_bytes),
                    };
                    let max = cap(&rules.max, &rules.ceiling);
                    let limits = ExecLimits {
                        wall_seconds: limits.wall_seconds.min(max.wall_seconds),
                        cpu_seconds: limits.cpu_seconds.map(|s| s.min(max.wall_seconds)),
                        memory_bytes: Some(min_opt(limits.memory_bytes, max.memory_bytes)),
                        max_processes: Some(min_opt(limits.max_processes, max.max_processes)),
                        output_bytes: limits.output_bytes.min(max.output_bytes),
                    };
                    let profile = request
                        .profile
                        .clone()
                        .unwrap_or_else(|| rules.default_profile.clone());
                    (
                        request.action.clone(),
                        profile,
                        limits,
                        network.narrower(rules.max_network),
                        write_roots.clone(),
                        Vec::new(),
                        None,
                        None,
                    )
                }
            };
        let Action::Execute {
            program,
            args,
            cwd,
            env,
            ..
        } = &action
        else {
            return Err(ExecError::BadRequest(
                "the authorized action is not execute".into(),
            ));
        };

        // A generation tool's entry (T06 §4.9.3, T02-15, #402 review): any
        // authorized run of it runs the sealed copy in the generation it
        // was authorized in, never the link path, so a generation switch
        // cannot swap the program under the authorization. Only the tool's
        // own run (its arguments, the minimal environment, the workspace)
        // gets the hosts its manifest declares, for `allowlist`, and a
        // private empty HOME without the interpreter variables. A manifest
        // that cannot be read refuses the run (fail closed): never the link
        // path, never a credential.
        let mut hosts = hosts;
        let mut run_program = program.clone();
        // A tool's selftest, run by the kernel, gets the same environment.
        let mut own_run = matches!(origin, ExecOrigin::KernelTool);
        if let (ExecOrigin::Authorized { .. }, Some(tools), Some(generation)) =
            (origin, &inner.config.tools, generation)
        {
            match tools.tool(Path::new(program), generation) {
                Ok(Some(tool)) => {
                    let Ok(sealed) = tool.sealed_program.clone().into_os_string().into_string()
                    else {
                        return Err(ExecError::NotAuthorized {
                            why: "tool_unreadable",
                        });
                    };
                    own_run = tool_run(&tool, args, env, cwd);
                    if own_run
                        && network == NetworkNeed::Allowlist
                        && let Some(hosts) = hosts.as_mut()
                    {
                        for host in tool.hosts {
                            if !hosts.contains(&host) {
                                hosts.push(host);
                            }
                        }
                    }
                    run_program = sealed;
                }
                Ok(None) => {}
                Err(_) => {
                    return Err(ExecError::NotAuthorized {
                        why: "tool_unreadable",
                    });
                }
            }
        }

        // Sandbox and profile (§4.12.2 step 2).
        let unavailable = || ExecError::SandboxUnavailable {
            profile: profile_name.to_string(),
        };
        let caps = inner.backend().capabilities().ok_or_else(unavailable)?;
        let profile = inner
            .profiles
            .get(&profile_name)
            .map_err(|_| unavailable())?;
        if !profile.accounts.contains(&Account::Tool) || !profile.kinds.contains(&SpawnKind::Exec) {
            return Err(ExecError::BadRequest(format!(
                "profile {profile_name} is not a tool exec profile"
            )));
        }
        if !within(network, profile.network_max) {
            return Err(ExecError::BadRequest(format!(
                "network exceeds profile {profile_name}"
            )));
        }
        // Q3 (the user's decision, 2026-12-13, release item 36): `full`
        // keeps every port, and Landlock can only allow listed ones, so
        // only the packet filter keeps LISA's owner port closed to the run.
        // Refused rather than run with it reachable (T06 §4.9.2).
        if network == NetworkNeed::Full && !caps.egress_filter.in_effect() {
            return Err(ExecError::PostureViolation(
                "network full needs the egress packet filter (NET_ADMIN): without it \
                 LISA's owner port would be open to the run"
                    .into(),
            ));
        }

        // Concurrency (§4.12.2 step 4): checked and reserved under one
        // lock, so requests arriving together cannot both take the last slot.
        let id = ExecId::new();
        let reservation = {
            let mut running = lock(&inner.running);
            // As many again may still deliver their output (T06 §4.12.7),
            // of all and of one session: one alone cannot take every place.
            let full = |max: usize, of: &dyn Fn(&Running) -> bool| {
                let live = running.values().filter(|r| of(r) && !r.exited).count();
                let delivering = running.values().filter(|r| of(r) && r.delivering).count();
                live >= max || live + delivering >= 2 * max
            };
            if full(inner.config.max_concurrent_exec, &|_| true)
                || (session.is_some()
                    && full(inner.config.max_concurrent_exec_per_session, &|r| {
                        r.session == session
                    }))
            {
                return Err(ExecError::Concurrency);
            }
            // A personal mount that appeared since the posture was read
            // (T06 §4.14): the posture service puts a new posture in the
            // context before it announces the change, so an execution
            // registered from here on is either refused now or found by
            // `posture_changed` under this lock.
            if inner
                .ctx
                .posture()
                .personal_mounts
                .iter()
                .any(|m| !posture.personal_mounts.contains(m))
            {
                return Err(ExecError::PostureViolation(
                    "a personal mount appeared while the request was checked".into(),
                ));
            }
            running.insert(
                id,
                Running {
                    principal,
                    session,
                    control: None,
                    exited: false,
                    delivering: false,
                    killed: false,
                    stopped: false,
                    posture_changed: false,
                    mounts: posture.personal_mounts.clone(),
                    apt: false,
                    tty: tty.is_some(),
                    input_turn: Arc::default(),
                },
            );
            Reservation {
                inner,
                id,
                kept: false,
            }
        };

        // Paths (§4.12.2 step 6): symlinks resolved here, before the helper.
        let cwd = canonical(cwd).map_err(|e| ExecError::BadRequest(format!("cwd: {e}")))?;
        // Only a grant that covers a whole mount unhides it (§4.11): a grant
        // strictly inside a mount leaves the mount hidden (fail closed).
        let hidden: Vec<PathBuf> = if profile.hide_personal_mounts {
            posture
                .personal_mounts
                .iter()
                .filter(|m| !granted.iter().any(|g| g.is_absolute() && m.starts_with(g)))
                .cloned()
                .collect()
        } else {
            if posture.kind == PostureKind::Personal && !posture.personal_mounts.is_empty() {
                return Err(ExecError::PostureViolation(format!(
                    "profile {profile_name} does not hide personal data"
                )));
            }
            Vec::new()
        };
        let readable = profile.read.iter().any(|r| cwd.starts_with(r))
            && !profile.deny.iter().any(|d| cwd.starts_with(&d.path));
        if !readable {
            return Err(ExecError::BadRequest(format!(
                "cwd {} is outside the profile",
                cwd.display()
            )));
        }
        // Inside the profile, but in a personal mount this run hides: say
        // which mount and why, or the refusal reads as a wrong path. The
        // posture lists its personal mounts to every principal (T07 §4.9),
        // so this tells the caller nothing new.
        if let Some(mount) = hidden.iter().find(|h| cwd.starts_with(h)) {
            return Err(ExecError::BadRequest(format!(
                "cwd {} is hidden from this command: the mount at {} counts as personal data \
                 (andromeda doctor lists it under Personal)",
                cwd.display(),
                mount.display()
            )));
        }
        let write_roots = write_roots
            .iter()
            .map(|r| canonical(r).map_err(|e| ExecError::BadRequest(format!("write root: {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        if write_roots
            .iter()
            .any(|w| hidden.iter().any(|h| related(w, h)))
        {
            return Err(ExecError::BadRequest(
                "a write root overlaps hidden personal data".into(),
            ));
        }

        // Proxy credential (§4.9.3) for `allowlist` and `full`: an
        // authorized `allowlist` gets the envelope's hosts at decision time,
        // an operator's is decided live from the current generation.
        let mut allow_hosts = Some(0);
        let proxy = match (&inner.config.egress, network) {
            (Some(egress), NetworkNeed::Allowlist | NetworkNeed::Full) => {
                let grant = match (network, hosts) {
                    (NetworkNeed::Full, _) => EgressGrant::Any,
                    (_, Some(hosts)) => EgressGrant::Hosts(hosts),
                    (_, None) => EgressGrant::Live,
                };
                allow_hosts = match &grant {
                    EgressGrant::Hosts(hosts) => Some(hosts.len()),
                    _ => None,
                };
                Some(Credential {
                    table: Arc::clone(&egress.credentials),
                    id,
                    url: egress
                        .credentials
                        .issue(CredentialKind::Exec, id, grant, egress.listen),
                })
            }
            _ => None,
        };

        // Environment (§4.12.2 step 7). A tool's own run: its private HOME,
        // no user site, none of the interpreter variables.
        let run_home = if own_run {
            let parent = inner.run_homes.as_ref().map_err(|why| {
                ExecError::Internal(format!(
                    "the tool run's home: the parent is unusable: {why}"
                ))
            })?;
            Some(
                RunHome::create(parent, id)
                    .map_err(|e| ExecError::Internal(format!("the tool run's home: {e}")))?,
            )
        } else {
            // Every other run's HOME is the tool account's own, and the
            // package step runs its commands there (release item 57):
            // refused with the reason when it is not the tool account's
            // directory, not left to fail at the launcher's `chdir` as an
            // opaque `spawn_failed`.
            let tool_uid = *inner
                .tool_uid
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            tool_home_check(&inner.config.tool_home, tool_uid)
                .map_err(|reason| ExecError::ToolHomeUnavailable { reason })?;
            None
        };
        let exec_text = id.to_string();
        let mut env_vars = envbuild::build(
            env,
            network,
            &EnvContext {
                account: &inner.config.tool_account,
                home: run_home
                    .as_ref()
                    .map_or(&inner.config.tool_home, |h| &h.path),
                exec_id: &exec_text,
                control_socket: &inner.config.control_socket,
                profile_env: &profile.env_set,
                proxy: proxy.as_ref().map(|c| &c.url),
            },
        )
        .map_err(|e| ExecError::BadRequest(e.to_string()))?;
        if own_run {
            for name in TOOL_RUN_UNSET {
                env_vars.remove(name);
            }
            env_vars.insert("PYTHONNOUSERSITE".into(), "1".into());
        }

        let request = SpawnRequest {
            spawn_id: id,
            kind: SpawnKind::Exec,
            account: Account::Tool,
            profile: profile_name.clone(),
            program: run_program.clone(),
            args: args.clone(),
            env: env_vars,
            cwd,
            write_roots,
            hidden_paths: hidden,
            network,
            limits: SpawnLimits {
                wall_seconds: limits.wall_seconds,
                cpu_seconds: limits.cpu_seconds,
                memory_bytes: limits.memory_bytes,
                max_processes: limits.max_processes,
            },
            stdio: tty.map_or(
                StdioPlan {
                    stdin: StdioMode::Null,
                    stdout: StdioMode::Pipe,
                    stderr: StdioMode::Pipe,
                },
                StdioPlan::pty,
            ),
            on_disconnect: OnDisconnect::Kill,
            require: Requirements {
                landlock: caps.landlock.fs && caps.landlock.abi.is_some(),
                seccomp: caps.seccomp.available,
                cgroup: caps.cgroup.delegated,
            },
            label: format!("exec:{}", &exec_text[..8]),
        };
        request
            .validate_shape()
            .map_err(|e| ExecError::BadRequest(e.to_string()))?;
        profile
            .check_request(&request)
            .map_err(|e| ExecError::BadRequest(e.to_string()))?;

        // Single use (§4.12.3, last step): only after every check passed.
        if let (Some(s), Some(c)) = (session, call)
            && !inner.calls.consume_execute(s, c, id).await?
        {
            return Err(ExecError::AlreadyExecuted);
        }
        reservation.keep();
        Ok(Job {
            proxy,
            allow_hosts,
            tty,
            run_home,
            id,
            principal,
            session,
            call,
            request,
            profile,
            action_digest: action_digest(&action)
                .map_err(|e| ExecError::BadRequest(e.to_string()))?,
            limits,
            env_policy: match env {
                EnvPolicy::Minimal => "minimal",
                EnvPolicy::Explicit { .. } => "explicit",
            },
            requested_network: network,
            posture,
            granted,
            caps,
        })
    }

    /// `POST /v2/exec/{id}/signal` (T06 §4.12.9). `harness` may only signal
    /// executions `harness` started; anything else is `not_found`.
    ///
    /// # Errors
    /// [`ExecError::NotFound`].
    pub async fn signal(
        &self,
        id: ExecId,
        by: Principal,
        signal: Signal,
        target: SignalTarget,
    ) -> Result<SignalResponse, ExecError> {
        let control = {
            let mut running = lock(&self.inner.running);
            let entry = running.get_mut(&id).ok_or(ExecError::NotFound)?;
            if by == Principal::Harness && entry.principal != Principal::Harness {
                return Err(ExecError::NotFound);
            }
            if entry.exited {
                return Ok(SignalResponse {
                    exec: id,
                    delivered: false,
                    state: ExecState::Exited,
                });
            }
            if signal == Signal::Kill {
                entry.killed = true;
            }
            entry.control.clone()
        };
        let delivered = match control {
            Some(control) => control.send(Control::Signal(signal, target)).await.is_ok(),
            None => false,
        };
        Ok(SignalResponse {
            exec: id,
            delivered,
            state: ExecState::Running,
        })
    }

    /// `POST /v2/exec/{id}/stdin` (T06-18): keyboard input for the
    /// terminal of an operator execution, at most [`MAX_INPUT_BYTES`]. Only
    /// the operator; anything else is `not_found`, as for `/signal`.
    ///
    /// Answers once the helper wrote all of `bytes` to the terminal
    /// (`delivered: true`), which waits while the program does not read
    /// its input; one call at a time per execution, in arrival order.
    /// `delivered: false` when the execution ended first, or its terminal
    /// was hung up for the output budget: the bytes may then be partly
    /// written, never reordered.
    ///
    /// # Errors
    /// [`ExecError::NotFound`]; [`ExecError::BadRequest`] when the
    /// execution has no terminal or `bytes` is too long.
    pub async fn input(
        &self,
        id: ExecId,
        by: Principal,
        bytes: Vec<u8>,
    ) -> Result<SignalResponse, ExecError> {
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(ExecError::BadRequest(format!(
                "at most {MAX_INPUT_BYTES} bytes of input per request"
            )));
        }
        let (control, turn) = match self.terminal(id, by)? {
            Ok(found) => found,
            Err(exited) => return Ok(exited),
        };
        let turn = turn.lock_owned().await;
        let (caller, answer) = oneshot::channel();
        let delivered = match control {
            Some(control) => {
                let input = Control::Input(
                    bytes,
                    Answer {
                        caller,
                        _turn: turn,
                    },
                );
                control.send(input).await.is_ok() && answer.await.is_ok()
            }
            None => false,
        };
        Ok(SignalResponse {
            exec: id,
            delivered,
            state: self.state(id),
        })
    }

    /// `POST /v2/exec/{id}/resize` (T06-18): a new size for the terminal of
    /// an operator execution; the program gets `SIGWINCH`.
    ///
    /// # Errors
    /// As for [`ExecService::input`].
    pub async fn resize(
        &self,
        id: ExecId,
        by: Principal,
        size: PtySize,
    ) -> Result<SignalResponse, ExecError> {
        PtySize::new(size.rows, size.cols).map_err(|e| ExecError::BadRequest(e.to_string()))?;
        let control = match self.terminal(id, by)? {
            Ok((control, _)) => control,
            Err(exited) => return Ok(exited),
        };
        let delivered = match control {
            Some(control) => control.send(Control::Resize(size)).await.is_ok(),
            None => false,
        };
        Ok(SignalResponse {
            exec: id,
            delivered,
            state: ExecState::Running,
        })
    }

    /// The driver and input turn of a running operator execution with a
    /// terminal; `Err` carries the answer for one that already exited.
    #[allow(clippy::type_complexity)]
    fn terminal(
        &self,
        id: ExecId,
        by: Principal,
    ) -> Result<
        Result<(Option<mpsc::Sender<Control>>, Arc<tokio::sync::Mutex<()>>), SignalResponse>,
        ExecError,
    > {
        let running = lock(&self.inner.running);
        let entry = running.get(&id).ok_or(ExecError::NotFound)?;
        if by != Principal::Operator || entry.principal != Principal::Operator {
            return Err(ExecError::NotFound);
        }
        if !entry.tty {
            return Err(ExecError::BadRequest(
                "the execution has no terminal".into(),
            ));
        }
        if entry.exited {
            return Ok(Err(SignalResponse {
                exec: id,
                delivered: false,
                state: ExecState::Exited,
            }));
        }
        Ok(Ok((entry.control.clone(), Arc::clone(&entry.input_turn))))
    }

    /// `exited` once the execution's record says so (or is gone).
    fn state(&self, id: ExecId) -> ExecState {
        match lock(&self.inner.running).get(&id) {
            Some(entry) if !entry.exited => ExecState::Running,
            _ => ExecState::Exited,
        }
    }

    /// Emergency stop (T06 §4.12.8): mark running executions `stopped`, then
    /// have the helper kill every process of `accounts`.
    ///
    /// # Errors
    /// The helper is unavailable or refused.
    pub async fn kill_all(
        &self,
        accounts: &[Account],
        block_new: bool,
    ) -> Result<KillAllOk, BackendError> {
        let mut controls = Vec::new();
        if accounts.contains(&Account::Tool) {
            for entry in lock(&self.inner.running).values_mut() {
                entry.stopped = true;
                controls.extend(entry.control.clone());
            }
        }
        let killed = self
            .inner
            .backend()
            .kill_all(accounts.to_vec(), block_new)
            .await;
        // Each driver hears of it too, and reads its process's connection
        // to the end whatever its client does (`Flow::ending`). Never
        // waited for: a stop does not depend on a driver.
        for control in controls {
            let _ = control.try_send(Control::Signal(Signal::Kill, SignalTarget::Group));
        }
        killed
    }

    /// A new posture with personal mounts (T06 §4.14): every running
    /// execution whose sandbox was decided against a posture without one of
    /// `mounts` is killed (its process group; the helper ends what is left
    /// when it exits) and ends `posture_changed`. Not `kill_all{tool}`: that
    /// would end the generation's tool services as well, which the
    /// supervisor restarts on its own terms (`restart_on_new_mounts`). An
    /// execution whose sandbox already covers every mount (a re-evaluation
    /// that lists every mount as new) and the apt channel (root, the
    /// kernel's package step) go on. Returns how many were killed.
    pub async fn posture_changed(&self, mounts: &[PathBuf]) -> usize {
        let controls: Vec<Option<mpsc::Sender<Control>>> = {
            let mut running = lock(&self.inner.running);
            running
                .values_mut()
                .filter(|r| !r.exited && !r.apt && !r.posture_changed)
                .filter(|r| mounts.iter().any(|m| !r.mounts.contains(m)))
                .map(|r| {
                    r.posture_changed = true;
                    r.control.clone()
                })
                .collect()
        };
        let killed = controls.len();
        for control in controls.into_iter().flatten() {
            let _ = control
                .send(Control::Signal(Signal::Kill, SignalTarget::Group))
                .await;
        }
        killed
    }

    /// Tests only: the uid the tool account's home must belong to from now
    /// on (release item 57), in place of [`ExecConfig::tool_uid`]. For a
    /// kernel whose tool account is not the owner it can create directories
    /// as: an unprivileged test, where only root could hand the home over.
    /// Production sets `tool_uid` once, at open, to the tool account's uid.
    #[doc(hidden)]
    pub fn set_tool_uid_for_tests(&self, uid: Option<u32>) {
        *self
            .inner
            .tool_uid
            .write()
            .unwrap_or_else(PoisonError::into_inner) = uid;
    }

    /// Use another backend from now on: T04 calls this after reconnecting
    /// to a restarted helper. Running executions keep their connections.
    pub fn replace_backend(&self, backend: Arc<dyn SandboxBackend>) {
        *self
            .inner
            .backend
            .write()
            .unwrap_or_else(PoisonError::into_inner) = backend;
    }

    /// Lift a freeze (`POST /v2/resume`).
    ///
    /// # Errors
    /// The helper is unavailable or refused.
    pub async fn unblock(&self, accounts: &[Account]) -> Result<(), BackendError> {
        self.inner.backend().unblock(accounts.to_vec()).await
    }
}

impl Inner {
    fn backend(&self) -> Arc<dyn SandboxBackend> {
        Arc::clone(&self.backend.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Rewrite the in-flight table crash-safely: one writer at a time, the
    /// snapshot taken under that writer's lock (so the newest state is
    /// written last), written to a temporary file, synced, renamed, and the
    /// directory synced.
    fn write_inflight(&self) {
        let _one = lock(&self.inflight_write);
        let file = InflightFile {
            schema: 1,
            execs: lock(&self.inflight).clone(),
        };
        let path = &self.config.inflight_path;
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            let bytes = serde_json::to_vec(&file).map_err(std::io::Error::other)?;
            let tmp = path.with_extension("json.tmp");
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)?;
            let mut out = std::fs::File::create(&tmp)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
            drop(out);
            std::fs::rename(&tmp, path)?;
            std::fs::File::open(parent)?.sync_all()
        };
        // A failure leaves the previous table, which at worst settles an
        // execution as orphaned twice.
        let _ = write();
    }
}

/// Remove spill directories older than `retention` (T06 §4.12.7).
fn sweep_spills(dir: &Path, retention: Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > retention);
        if old && entry.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

struct Outcome {
    reason: ExitReason,
    exit_code: Option<i32>,
    signal: Option<String>,
    usage: (Option<u64>, Option<u64>, Option<u64>),
    oom: bool,
    leftovers: u32,
    error: Option<ExitError>,
}

impl Outcome {
    fn failed(
        reason: ExitReason,
        exit_code: Option<i32>,
        code: &str,
        step: Option<String>,
        message: String,
    ) -> Self {
        Self {
            reason,
            exit_code,
            signal: None,
            usage: (None, None, None),
            oom: false,
            leftovers: 0,
            error: Some(ExitError {
                code: code.to_owned(),
                step,
                message,
            }),
        }
    }
}

/// The network enforcement of a started process (T06 §4.9.2), from what
/// the launcher applied rather than from what the handshake promised: the
/// seccomp tier it installed (`applied.seccomp.inet`) and whether Landlock
/// restricts TCP `connect` (`applied.landlock.net`). The packet filter is
/// host-wide; it counts under the predicate the helper also used to pick
/// the tier ([`EgressFilterReport::in_effect`]), and only if the tier shows
/// the helper saw it too: with the filter in effect the helper installs
/// `allow`, without it never `allow` for `none` or `gateway_only`.
///
/// [`EgressFilterReport::in_effect`]: crate::proto::EgressFilterReport::in_effect
fn network_enforcement(
    need: NetworkNeed,
    applied: &Applied,
    caps: &HelperCapabilities,
) -> NetworkEnforcement {
    let inet = applied.seccomp.as_ref().map(|s| s.inet);
    let pf = caps.egress_filter.in_effect() && inet.is_none_or(|i| i == InetRule::Allow);
    let landlock_net =
        applied.landlock.net && applied.landlock.status == LandlockStatus::FullyEnforced;
    match need {
        _ if pf => NetworkEnforcement::Kernel,
        NetworkNeed::None if inet == Some(InetRule::DenyAll) => NetworkEnforcement::Kernel,
        NetworkNeed::GatewayOnly | NetworkNeed::Allowlist if landlock_net => {
            NetworkEnforcement::Partial
        }
        NetworkNeed::GatewayOnly | NetworkNeed::Allowlist => NetworkEnforcement::Cooperative,
        NetworkNeed::None | NetworkNeed::Full => NetworkEnforcement::None,
    }
}

/// Events on their way to the client. Nothing in an execution's loop
/// awaits the client (T06 §4.12.7): an event is handed over only when the
/// response channel has room, and while [`READ_AHEAD`] bytes wait, the
/// process connection is not read, so output backs up into the helper and
/// finally the process. Signals, the wall clock, the grace timer and
/// keepalives keep running meanwhile.
struct Outbox {
    queue: VecDeque<ExecEvent>,
    /// What `queue` holds ([`cost`]).
    bytes: usize,
    /// When the client last took an event: keepalives are due after
    /// `keepalive` without one, whatever the process printed meanwhile.
    last_sent: Instant,
    /// Since when the oldest queued event has waited.
    waiting_since: Option<Instant>,
}

impl Outbox {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            bytes: 0,
            last_sent: Instant::now(),
            waiting_since: None,
        }
    }

    fn push(&mut self, event: ExecEvent) {
        if self.queue.is_empty() {
            self.waiting_since = Some(Instant::now());
        }
        self.bytes += cost(&event);
        self.queue.push_back(event);
    }

    fn sent(&mut self, permit: mpsc::Permit<'_, ExecEvent>) {
        if let Some(event) = self.queue.pop_front() {
            self.bytes -= cost(&event);
            permit.send(event);
        }
        self.last_sent = Instant::now();
        self.waiting_since = (!self.queue.is_empty()).then(Instant::now);
    }
}

/// What an event holds in memory: its output as sent, and [`EVENT_COST`].
fn cost(event: &ExecEvent) -> usize {
    let output = match event {
        ExecEvent::Stdout(o) | ExecEvent::Stderr(o) | ExecEvent::Pty(o) => o
            .data
            .as_ref()
            .or(o.data_b64.as_ref())
            .map_or(0, String::len),
        _ => 0,
    };
    output + EVENT_COST
}

/// The exit reason of a process that exited on its own terms.
fn exit_reason(inner: &Inner, id: ExecId, flow: &Flow, exit: &crate::proto::Exit) -> ExitReason {
    let (killed, stopped, posture_changed) = lock(&inner.running)
        .get(&id)
        .map(|r| (r.killed, r.stopped, r.posture_changed))
        .unwrap_or_default();
    if stopped {
        ExitReason::Stopped
    } else if posture_changed {
        ExitReason::PostureChanged
    } else if flow.timed_out || exit.backstop {
        ExitReason::Timeout
    } else if flow.hangup != Hangup::No {
        ExitReason::OutputLimit
    } else if exit.oom_kill {
        ExitReason::Oom
    } else if killed {
        ExitReason::Killed
    } else if exit.signal.as_deref() == Some("XCPU") {
        ExitReason::CpuLimit
    } else if exit.signal.is_some() {
        ExitReason::Signaled
    } else {
        ExitReason::Exited
    }
}

/// A terminal's hangup for the output budget (T06-18): an operator who
/// can no longer see the terminal must not go on typing into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hangup {
    No,
    /// The budget is used up; `hangup` goes to the helper next.
    Due,
    Sent,
}

/// Mutable state of one execution's loop.
struct Flow {
    outbox: Outbox,
    budget: OutputBudget,
    /// One per [`Stream`] (`Stream::index`).
    splitters: [Utf8Splitter; 3],
    seq: u64,
    pid: u32,
    timed_out: bool,
    /// The process was sent KILL: its connection is read to the exit,
    /// however little the client reads; past [`READ_MAX`] the rest of the
    /// output counts as over the response budget.
    ending: bool,
    /// When the process connection was last read.
    last_read: Instant,
    /// The callers of `/stdin` whose input went to the helper, oldest
    /// first, with their turns: each `pty_written` answers the oldest and
    /// lets the next call go on.
    written: VecDeque<Answer>,
    hangup: Hangup,
}

impl Flow {
    /// Route output through the budget and the splitter into the outbox.
    fn output(&mut self, stream: Stream, bytes: &[u8], exec: ExecId) {
        if self.ending && self.outbox.bytes >= READ_MAX {
            self.budget.close();
        }
        let routed = self.budget.route(stream, bytes);
        let splitter = &mut self.splitters[stream.index()];
        if !routed.stream.is_empty()
            && let Some(chunk) = splitter.push(&routed.stream)
        {
            self.seq += 1;
            self.outbox
                .push(output_line(stream, output_event(exec, self.seq, chunk)));
        }
        if routed.truncated_now {
            self.outbox.push(ExecEvent::Truncated {
                exec,
                streamed_bytes: self.budget.streamed(),
                spill: self.budget.spill_paths(),
            });
            // The rest of a terminal's output only goes to the spill
            // file: the operator types blind from here, so the terminal
            // is hung up (`output_limit`).
            if stream == Stream::Pty && self.hangup == Hangup::No && !self.ending {
                self.hangup = Hangup::Due;
            }
        }
    }

    /// The helper dropped the end of the output (T06 §4.3.6): the client
    /// must not take what it has for all of it.
    fn cut(&mut self, exec: ExecId) {
        if self.budget.cut() {
            self.outbox.push(ExecEvent::Truncated {
                exec,
                streamed_bytes: self.budget.streamed(),
                spill: self.budget.spill_paths(),
            });
        }
    }
}

fn output_line(stream: Stream, event: OutputEvent) -> ExecEvent {
    match stream {
        Stream::Stdout => ExecEvent::Stdout(event),
        Stream::Stderr => ExecEvent::Stderr(event),
        Stream::Pty => ExecEvent::Pty(event),
    }
}

/// `started`: check the digests and the attestation against the
/// prediction, record `exec.started`, then queue the event. `Some` ends
/// the execution.
async fn on_started(
    inner: &Inner,
    job: &Job,
    flow: &mut Flow,
    s: &Started,
    launch_digest: &str,
    spawn_started: Instant,
) -> Option<Outcome> {
    let id = job.id;
    let mismatch = Some(Outcome::failed(
        ExitReason::SpawnFailed,
        None,
        "launch_digest_mismatch",
        Some("launch_digest".into()),
        "the helper or launcher ran a different request".into(),
    ));
    if s.launch_digest != launch_digest || s.applied.launch_digest != launch_digest {
        return mismatch;
    }
    // T02 decided on the prediction: a start that gives less is
    // killed (dropping the connection kills the process group).
    let predicted = attest::predicted_for(Some(&job.caps), &job.profile, &job.posture);
    let attestation = attest::from_applied(
        s,
        &job.request,
        inner.config.kernel_uid,
        &job.posture,
        &job.granted,
    )
    .filter(|actual| attest::covers(actual, &predicted));
    let Some(attestation) = attestation else {
        return Some(Outcome::failed(
            ExitReason::SpawnFailed,
            None,
            "attestation_mismatch",
            Some("attestation".into()),
            "the started process has less isolation than predicted".into(),
        ));
    };
    let enforcement = network_enforcement(job.request.network, &s.applied, &job.caps);
    let limits_applied = LimitsApplied {
        memory: if s.applied.cgroup {
            LimitMechanism::Cgroup
        } else if job.profile.memory_fallback == MemoryFallback::RlimitAs {
            LimitMechanism::Rlimit
        } else {
            LimitMechanism::None
        },
        processes: if s.applied.cgroup {
            LimitMechanism::Cgroup
        } else {
            LimitMechanism::Rlimit
        },
        cpu_seconds: job.limits.cpu_seconds,
    };
    let data = started_data(
        job,
        flow.pid,
        &s.applied,
        &attestation,
        enforcement,
        &limits_applied,
        spawn_started.elapsed(),
    );
    // No process runs without its `exec.started` record.
    let start_seq = match inner
        .audit
        .append(AuditEvent {
            kind: "exec.started",
            principal: job.principal,
            session: job.session,
            call: job.call,
            summary: sanitize(&job.request.program, &job.request.args, 200),
            data,
        })
        .await
    {
        Ok(seq) => seq,
        Err(err) => {
            return Some(Outcome::failed(
                ExitReason::SpawnFailed,
                None,
                "storage_unavailable",
                Some("audit".into()),
                err.to_string(),
            ));
        }
    };
    lock(&inner.inflight).push(InflightEntry {
        exec: id,
        principal: job.principal,
        session: job.session,
        call: job.call,
        started_at: Utc::now(),
        pid: flow.pid,
    });
    inner.write_inflight();
    flow.outbox.push(ExecEvent::Started {
        exec: id,
        pid: flow.pid,
        program: s.program_resolved.clone(),
        started_at: Utc::now(),
        attestation,
        network_enforcement: enforcement,
        limits_applied,
        tty: job.tty,
        audit_seq: Some(start_seq),
    });
    None
}

/// Handle one event of the process connection. `Some` ends the execution.
async fn on_process_event(
    inner: &Inner,
    job: &Job,
    flow: &mut Flow,
    event: ProcessEvent,
    launch_digest: &str,
    spawn_started: Instant,
) -> Option<Outcome> {
    let id = job.id;
    let mismatch = || {
        Some(Outcome::failed(
            ExitReason::SpawnFailed,
            None,
            "launch_digest_mismatch",
            Some("launch_digest".into()),
            "the helper or launcher ran a different request".into(),
        ))
    };
    match event {
        ProcessEvent::Spawned(s) => {
            if s.launch_digest != launch_digest {
                return mismatch();
            }
            flow.pid = s.pid;
        }
        ProcessEvent::Attached(_) => {}
        ProcessEvent::Started(s) => {
            return on_started(inner, job, flow, &s, launch_digest, spawn_started).await;
        }
        ProcessEvent::Stdout(bytes) => flow.output(Stream::Stdout, &bytes, id),
        ProcessEvent::Stderr(bytes) => flow.output(Stream::Stderr, &bytes, id),
        // Only a connection with a terminal carries these (the codec
        // refuses them on any other).
        ProcessEvent::Pty(bytes) => flow.output(Stream::Pty, &bytes, id),
        // The oldest input sent was written in full: its caller hears so.
        ProcessEvent::PtyWritten(_) => {
            if let Some(answer) = flow.written.pop_front() {
                let _ = answer.caller.send(());
            }
        }
        ProcessEvent::Exit(exit) => {
            return Some(Outcome {
                reason: exit_reason(inner, id, flow, &exit),
                exit_code: exit.exit_code,
                signal: exit.signal.clone(),
                usage: (
                    exit.usage.cpu_user_ms,
                    exit.usage.cpu_sys_ms,
                    exit.usage.memory_peak_bytes,
                ),
                oom: exit.oom_kill,
                leftovers: exit.leftovers_killed,
                error: None,
            });
        }
        ProcessEvent::SpawnFailed(f) => {
            return Some(Outcome::failed(
                ExitReason::SpawnFailed,
                Some(i32::from(f.exit_code)),
                "spawn_failed",
                Some(f.step),
                f.message,
            ));
        }
        ProcessEvent::Rejected(e) if e.code == ErrorCode::OutputDropped => flow.cut(id),
        ProcessEvent::Rejected(e) => {
            return Some(Outcome::failed(
                ExitReason::SpawnFailed,
                None,
                e.code.as_str(),
                e.rule,
                e.message,
            ));
        }
        ProcessEvent::Lost(message) => {
            return Some(Outcome::failed(
                ExitReason::HelperLost,
                None,
                "helper_lost",
                None,
                message,
            ));
        }
        // An execution's connection never carries apt messages.
        ProcessEvent::AptPhase(_) | ProcessEvent::AptDone(_) => {
            return Some(Outcome::failed(
                ExitReason::SpawnFailed,
                None,
                "launch_digest_mismatch",
                None,
                "the helper answered a spawn with an apt message".into(),
            ));
        }
    }
    None
}

/// Spawn and supervise until the process ends, the client goes away or
/// stops reading for `client_stall`.
#[allow(clippy::too_many_lines)]
async fn supervise(
    inner: &Inner,
    job: &Job,
    flow: &mut Flow,
    tx: &mpsc::Sender<ExecEvent>,
    signals: &mut mpsc::Receiver<Control>,
) -> Outcome {
    let spawn_started = Instant::now();
    let launch_digest = match job.request.launch_digest() {
        Ok(digest) => digest,
        Err(err) => {
            return Outcome::failed(
                ExitReason::SpawnFailed,
                None,
                "spawn_failed",
                None,
                err.to_string(),
            );
        }
    };
    let backend = inner.backend();
    let spawned = tokio::time::timeout(
        inner.config.spawn_timeout,
        backend.spawn(job.request.clone()),
    )
    .await;
    let mut conn = match spawned {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            return Outcome::failed(
                if matches!(err, BackendError::Lost | BackendError::Unavailable) {
                    ExitReason::HelperLost
                } else {
                    ExitReason::SpawnFailed
                },
                None,
                match &err {
                    BackendError::Rejected(m) => m.code.as_str(),
                    BackendError::Blocked => "blocked",
                    _ => "helper_unavailable",
                },
                None,
                err.to_string(),
            );
        }
        Err(_) => {
            return Outcome::failed(
                ExitReason::HelperLost,
                None,
                "helper_unavailable",
                None,
                "the helper did not answer the spawn".into(),
            );
        }
    };
    let wall = tokio::time::sleep(Duration::from_secs(u64::from(job.limits.wall_seconds)));
    tokio::pin!(wall);
    let far = Duration::from_secs(365 * 24 * 3600);
    let grace = tokio::time::sleep(far);
    tokio::pin!(grace);
    let mut keepalive = tokio::time::interval(inner.config.keepalive);
    keepalive.tick().await;
    // Signals for the helper, sent when its connection has room.
    let mut control: VecDeque<ProcessControl> = VecDeque::new();
    loop {
        let stall_at = flow.outbox.waiting_since.map_or_else(
            || Instant::now() + far,
            |since| since + inner.config.client_stall,
        );
        // Looked at again at every keepalive tick at the latest.
        let ahead = if flow.ending {
            usize::MAX
        } else if flow.last_read.elapsed() >= inner.config.client_stall {
            READ_MAX
        } else {
            READ_AHEAD
        };
        tokio::select! {
            permit = tx.reserve(), if !flow.outbox.queue.is_empty() => match permit {
                Ok(permit) => flow.outbox.sent(permit),
                Err(_) => break client_gone(),
            },
            event = conn.events.recv(), if flow.outbox.bytes < ahead => {
                flow.last_read = Instant::now();
                let Some(event) = event else {
                    break Outcome::failed(ExitReason::HelperLost, None, "helper_lost", None, "connection closed".into());
                };
                if let Some(outcome) = on_process_event(inner, job, flow, event, &launch_digest, spawn_started).await {
                    break outcome;
                }
                // Ahead of anything queued: the operator no longer sees
                // what the input would do.
                if flow.hangup == Hangup::Due {
                    flow.hangup = Hangup::Sent;
                    control.push_front(ProcessControl::Hangup);
                }
            }
            permit = conn.control.reserve(), if !control.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(message) = control.pop_front() {
                        permit.send(message);
                    }
                }
                Err(_) => control.clear(),
            },
            // Bounded: input waits in the channel (and its sender with it)
            // while the helper connection is busy.
            Some(message) = signals.recv(), if control.len() < CONTROL_BACKLOG => match message {
                Control::Signal(signal, target) => {
                    flow.ending |= signal == Signal::Kill;
                    control.push_back(ProcessControl::Signal(signal, target));
                }
                // One `/stdin` at a time (`Running::input_turn`, held
                // here until the answer), so at most one frame is
                // unanswered, well within the helper's window. After the
                // hangup it is answered `false` here.
                Control::Input(bytes, answer) => {
                    if flow.hangup == Hangup::No {
                        flow.written.push_back(answer);
                        control.push_back(ProcessControl::Pty(bytes));
                    }
                }
                Control::Resize(size) => control.push_back(ProcessControl::Resize(size)),
            },
            () = &mut wall, if !flow.timed_out => {
                flow.timed_out = true;
                control.push_back(ProcessControl::Signal(Signal::Term, SignalTarget::Group));
                grace.as_mut().reset(Instant::now() + inner.config.kill_grace);
            }
            () = &mut grace => {
                flow.ending = true;
                control.push_back(ProcessControl::Signal(Signal::Kill, SignalTarget::Group));
                grace.as_mut().reset(Instant::now() + far);
            }
            _ = keepalive.tick() => {
                if flow.outbox.queue.is_empty() && flow.outbox.last_sent.elapsed() >= inner.config.keepalive {
                    let elapsed_ms = u64::try_from(spawn_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    flow.outbox.push(ExecEvent::Keepalive { exec: job.id, elapsed_ms });
                }
            }
            // A client that keeps the connection but stops reading is gone
            // for good after `client_stall` (T10-2 gives up after 120 s).
            () = tokio::time::sleep_until(stall_at), if flow.outbox.waiting_since.is_some() => break client_gone(),
            () = tx.closed() => break client_gone(),
        }
    }
    // Dropping `conn` closes the process connection: the helper kills the
    // process group (on_disconnect = kill) if it still runs.
}

fn client_gone() -> Outcome {
    Outcome::failed(
        ExitReason::ClientDisconnected,
        None,
        "client_disconnected",
        None,
        "the HTTP client went away or stopped reading".into(),
    )
}

/// Send what is left for the client of a finished process, waiting at most
/// `client_stall` for each event and [`DELIVERY_STALLS`] of them for all. A
/// client that does not take one in time gets no more.
async fn deliver(inner: &Inner, tx: &mpsc::Sender<ExecEvent>, events: VecDeque<ExecEvent>) {
    let stall = inner.config.client_stall;
    let _ = tokio::time::timeout(stall * DELIVERY_STALLS, async {
        for event in events {
            if !matches!(
                tokio::time::timeout(stall, tx.send(event)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    })
    .await;
}

/// The exit event, after `exec.finished` was recorded.
async fn record_exit(
    inner: &Inner,
    job: &Job,
    flow: &Flow,
    outcome: Outcome,
    started: Instant,
) -> ExitEvent {
    let id = job.id;
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut exit = ExitEvent {
        exec: id,
        reason: outcome.reason,
        exit_code: outcome.exit_code,
        signal: outcome.signal,
        wall_ms,
        cpu_user_ms: outcome.usage.0,
        cpu_sys_ms: outcome.usage.1,
        memory_peak_bytes: outcome.usage.2,
        oom_killed: outcome.oom,
        leftovers_killed: outcome.leftovers,
        stdout_bytes: flow.budget.stdout_bytes,
        stderr_bytes: flow.budget.stderr_bytes,
        pty_bytes: job.tty.map(|_| flow.budget.pty_bytes),
        truncated: flow.budget.truncated(),
        spill_bytes: flow.budget.spill_bytes,
        spill_dropped_bytes: flow.budget.spill_dropped_bytes,
        error: outcome.error,
        audit_seq: None,
    };
    let mut data = serde_json::to_value(&exit).unwrap_or_default();
    if let Some(map) = data.as_object_mut() {
        map.remove("audit_seq");
        // The audit's name for it (T03 §4.4.4: a viewer sees this one).
        map.insert("duration_ms".into(), wall_ms.into());
        map.insert("session".into(), serde_json::json!(job.session));
        map.insert("call".into(), serde_json::json!(job.call));
        // The credential dies with the process (§4.9.3).
        let stats = job
            .proxy
            .as_ref()
            .map_or_else(EgressStats::default, Credential::revoke);
        map.insert("egress".into(), serde_json::json!(stats));
    }
    let finished = inner
        .audit
        .append(AuditEvent {
            kind: "exec.finished",
            principal: job.principal,
            session: job.session,
            call: job.call,
            summary: format!(
                "{}: {:?}",
                sanitize(&job.request.program, &job.request.args, 120),
                exit.reason
            ),
            data,
        })
        .await;
    match finished {
        Ok(seq) => {
            exit.audit_seq = Some(seq);
            lock(&inner.inflight).retain(|e| e.exec != id);
            inner.write_inflight();
        }
        // The in-flight entry stays, so the next start settles it with an
        // `orphaned` record instead of losing the execution.
        Err(err) if exit.error.is_none() => {
            exit.error = Some(ExitError {
                code: "storage_unavailable".into(),
                step: Some("audit".into()),
                message: err.to_string(),
            });
        }
        Err(_) => {}
    }
    exit
}

async fn drive(
    inner: Arc<Inner>,
    job: Job,
    tx: mpsc::Sender<ExecEvent>,
    mut signals: mpsc::Receiver<Control>,
) {
    let id = job.id;
    let started = Instant::now();
    let mut flow = Flow {
        outbox: Outbox::new(),
        budget: OutputBudget::new(
            job.limits.output_bytes,
            inner.config.spill_max_bytes,
            inner.config.spill_dir.join(id.to_string()),
        )
        .with_group(inner.config.spill_gid)
        .with_terminal(job.tty.is_some()),
        splitters: Default::default(),
        seq: 0,
        pid: 0,
        timed_out: false,
        ending: false,
        last_read: Instant::now(),
        written: VecDeque::new(),
        hangup: Hangup::No,
    };
    flow.outbox.push(ExecEvent::Accepted {
        exec: id,
        profile: job.request.profile.clone(),
        account: Account::Tool,
        network: job.request.network,
    });
    let outcome = supervise(&inner, &job, &mut flow, &tx, &mut signals).await;
    let gone = outcome.reason == ExitReason::ClientDisconnected;
    for stream in [Stream::Stdout, Stream::Stderr, Stream::Pty] {
        if let Some(chunk) = flow.splitters[stream.index()].finish() {
            flow.seq += 1;
            flow.outbox
                .push(output_line(stream, output_event(id, flow.seq, chunk)));
        }
    }
    let exit = record_exit(&inner, &job, &flow, outcome, started).await;
    // What the process held goes now, not when the client has read its
    // output: the credential (revoked with the record), the slot, the
    // tool run's HOME, and the callers of `/stdin`, who are answered.
    drop(job);
    flow.written.clear();
    drop(signals);
    if let Some(entry) = lock(&inner.running).get_mut(&id) {
        entry.exited = true;
        entry.delivering = !gone;
        entry.control = None;
    }
    if !gone {
        flow.outbox.push(ExecEvent::Exit(Box::new(exit)));
        deliver(&inner, &tx, flow.outbox.queue).await;
        if let Some(entry) = lock(&inner.running).get_mut(&id) {
            entry.delivering = false;
        }
    }
    let retention = inner.config.retention;
    tokio::spawn(async move {
        tokio::time::sleep(retention).await;
        lock(&inner.running).remove(&id);
    });
}

fn output_event(exec: ExecId, seq: u64, chunk: Chunk) -> OutputEvent {
    match chunk {
        Chunk::Text(data) => OutputEvent {
            exec,
            seq,
            data: Some(data),
            data_b64: None,
        },
        Chunk::Binary(data_b64) => OutputEvent {
            exec,
            seq,
            data: None,
            data_b64: Some(data_b64),
        },
    }
}

fn started_data(
    job: &Job,
    pid: u32,
    applied: &Applied,
    attestation: &IsolationAttestation,
    enforcement: NetworkEnforcement,
    limits_applied: &LimitsApplied,
    spawn: Duration,
) -> serde_json::Value {
    let r = &job.request;
    let args_digest = {
        let value = serde_json::to_value(&r.args).unwrap_or_default();
        hex::encode(&Sha256::digest(
            canonical_json::to_string(&value).as_bytes(),
        ))
    };
    let preview: String = sanitize(&r.program, &r.args, 1024);
    serde_json::json!({
        "exec": r.spawn_id, "session": job.session, "call": job.call,
        "origin": match job.principal { Principal::Harness => "authorized", Principal::Kernel => "kernel", _ => "operator" },
        "account": "tool", "profile": r.profile, "program": r.program, "program_resolved": applied.program_resolved,
        "argv_preview": preview, "argc": r.args.len() + 1, "args_digest": args_digest,
        "cwd": r.cwd, "env_policy": job.env_policy, "env_names": r.env.keys().collect::<Vec<_>>(),
        "network": {"requested": job.requested_network, "applied": r.network, "enforcement": enforcement, "allow_hosts": job.allow_hosts},
        "write_roots": r.write_roots, "limits": job.limits, "limits_applied": limits_applied,
        "attestation": attestation, "action_digest": job.action_digest, "launch_digest": applied.launch_digest,
        "pid": pid, "spawn_ms": u64::try_from(spawn.as_millis()).unwrap_or(u64::MAX),
        "tty": job.tty.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::proto::{AppliedLandlock, AppliedRlimits, AppliedSeccomp, HelperMessage, SpawnId};

    /// The audit summary escapes a bidi override and a zero-width space as
    /// it does controls, and still stops at `max` characters.
    #[test]
    fn an_audit_summary_hides_and_reorders_nothing() {
        let args = ["a\u{202e}b".to_owned(), "c\u{200b}d\u{7}".to_owned()];
        assert_eq!(
            sanitize("echo", &args, 200),
            "echo a\\u{202e}b c\\u{200b}d\\u{7}"
        );
        assert_eq!(sanitize("echo", &args, 9).chars().count(), 9);
    }

    /// Small events are not free: a process that prints single bytes fills
    /// the read-ahead with about a thousand of them, not a quarter million.
    #[test]
    fn small_events_fill_the_outbox_too() {
        let id = ExecId::new();
        let mut outbox = Outbox::new();
        while outbox.bytes < READ_AHEAD {
            let byte = output_event(id, 1, Chunk::Text("x".into()));
            outbox.push(ExecEvent::Stdout(byte));
        }
        assert!(outbox.queue.len() <= READ_AHEAD / EVENT_COST);
        assert!(std::mem::size_of::<ExecEvent>() + 64 <= EVENT_COST);
    }

    /// A tool run's HOME is 0555 under andromedad's umask (0077), and the
    /// tool account can enter it (#402 review). The umask is the process's,
    /// so the check runs in a child process the shell gives umask 0077
    /// (`run_home_under_umask_0077`).
    #[test]
    fn a_run_home_is_0555_whatever_the_umask() {
        let dir = std::env::temp_dir().join(format!("andromeda-umask-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "umask 0077 && [ \"$(umask)\" = 0077 ] && exec \"$0\" \"$@\"",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "service::tests::run_home_under_umask_0077",
                "--exact",
                "--ignored",
                "--test-threads=1",
            ])
            .env("ANDROMEDA_RUN_HOME_DIR", &dir)
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success() && out.contains("1 passed"), "{out}");
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    #[ignore = "run by a_run_home_is_0555_whatever_the_umask, in a child process"]
    fn run_home_under_umask_0077() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = PathBuf::from(std::env::var_os("ANDROMEDA_RUN_HOME_DIR").unwrap());
        // Under this umask a plain mkdir gets no bits for group or others.
        let plain = dir.join("plain");
        std::fs::create_dir(&plain).unwrap();
        assert_eq!(
            std::fs::metadata(&plain).unwrap().permissions().mode() & 0o077,
            0
        );
        std::fs::remove_dir(&plain).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let parent = Arc::new(HomesDir::open(&dir, uid).unwrap());
        let home = RunHome::create(&parent, ExecId::new()).unwrap();
        let meta = std::fs::metadata(&home.path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o555);
        assert_eq!(meta.uid(), uid);
        let path = home.path.clone();
        drop(home);
        assert!(!path.exists(), "removed with the job");
        // A directory someone made first under the name is never used.
        let id = ExecId::new();
        let first = dir.join(format!("{RUN_HOME_PREFIX}{id}"));
        std::fs::create_dir(&first).unwrap();
        assert!(RunHome::create(&parent, id).is_err());
        std::fs::remove_dir(&first).unwrap();
    }

    /// A killed kernel's leftover homes go when the service opens; nothing
    /// else under the directory does, nor another account's.
    #[test]
    fn leftover_run_homes_are_swept() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!("andromeda-sweep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let parent = Arc::new(HomesDir::open(&dir, uid).unwrap());
        let left = RunHome::create(&parent, ExecId::new()).unwrap();
        let path = left.path.clone();
        std::mem::forget(left);
        let other = dir.join("andromeda-something-else");
        std::fs::create_dir_all(&other).unwrap();
        let full = dir.join(format!("{RUN_HOME_PREFIX}not-empty"));
        std::fs::create_dir_all(&full).unwrap();
        std::fs::write(full.join("x"), "").unwrap();
        sweep_run_homes(&parent, uid + 1);
        assert!(path.exists(), "not this kernel's");
        sweep_run_homes(&parent, uid);
        assert!(!path.exists());
        assert!(other.exists() && full.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #465 review: a parent that is not the kernel's own, closed to its
    /// group and others, is refused at open (a symlink to one included).
    #[test]
    fn a_run_home_parent_must_be_the_kernels_and_closed() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir =
            std::env::temp_dir().join(format!("andromeda-homes-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        assert!(HomesDir::open(&dir, uid).is_ok());
        assert!(HomesDir::open(&dir, uid + 1).is_err(), "another account's");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(HomesDir::open(&dir, uid).is_err(), "writable by others");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o771)).unwrap();
        assert!(HomesDir::open(&dir, uid).is_err(), "writable by its group");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(
            HomesDir::open(&link, uid).is_err(),
            "a symlink is not followed"
        );
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// #465 re-review: the HOME parent's directory must let nobody but root
    /// and the kernel's account replace its entries: root's and sticky
    /// (`/tmp`) or closed, or the account's own and closed. A directory
    /// others can write without the sticky bit is refused, and so is the
    /// HOME parent in it.
    #[test]
    fn the_home_parents_directory_must_hold_entries_safely() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let base = std::env::temp_dir().join(format!("andromeda-holds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut uid = std::fs::metadata(&base).unwrap().uid();
        // Under root (the root-only test jobs) a closed directory of root's
        // is safe by design: the account in question is another, `nobody`.
        let as_root = uid == 0;
        if as_root {
            uid = 65534;
            std::os::unix::fs::chown(&base, Some(uid), Some(uid)).unwrap();
        }
        assert!(
            holds_entries_safely(&base, uid).is_ok(),
            "the account's own, closed"
        );
        assert!(
            holds_entries_safely(Path::new("/"), uid).is_ok(),
            "root's, closed"
        );
        if std::fs::metadata("/tmp").is_ok_and(|m| m.uid() == 0 && m.mode() & 0o1000 != 0) {
            assert!(
                holds_entries_safely(Path::new("/tmp"), uid).is_ok(),
                "root's and sticky"
            );
        }
        assert!(
            holds_entries_safely(&base, uid + 1).is_err(),
            "another account's"
        );
        let homes = base.join("homes");
        std::fs::create_dir(&homes).unwrap();
        if as_root {
            std::os::unix::fs::chown(&homes, Some(uid), Some(uid)).unwrap();
        }
        std::fs::set_permissions(&homes, std::fs::Permissions::from_mode(0o711)).unwrap();
        assert!(HomesDir::open(&homes, uid).is_ok());
        for mode in [0o777, 0o770, 0o1777] {
            // Writable by others: only root's sticky directory protects
            // entries from them (a sticky one of the account's does not
            // keep root's tmpfiles semantics, so it is refused too).
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(mode)).unwrap();
            let why = holds_entries_safely(&base, uid).expect_err("refused");
            assert!(
                why.contains("lets other accounts replace its entries"),
                "{why}"
            );
            let err = HomesDir::open(&homes, uid).err().expect("refused");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{mode:o}: {err}"
            );
        }
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// #465 review, the blocker: the parent removed and another directory
    /// made under its name, with a symlink at the next HOME's name pointing
    /// at a file of the kernel's. The run is refused, and the file's mode
    /// is untouched; nothing is made in the replacement.
    #[test]
    fn a_replaced_run_home_parent_is_refused_and_nothing_is_chmodded() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let base =
            std::env::temp_dir().join(format!("andromeda-homes-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.join("homes");
        std::fs::create_dir(&dir).unwrap();
        let secret = base.join("secret");
        std::fs::write(&secret, "token").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let parent = Arc::new(HomesDir::open(&dir, uid).unwrap());
        // tmpfiles removes it; someone makes one under the same name.
        std::fs::remove_dir(&dir).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let id = ExecId::new();
        std::os::unix::fs::symlink(&secret, dir.join(format!("{RUN_HOME_PREFIX}{id}"))).unwrap();
        let err = RunHome::create(&parent, id).err().expect("refused");
        assert!(err.to_string().contains("no longer the directory"), "{err}");
        assert_eq!(std::fs::metadata(&secret).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "only the planted link"
        );
        // Even where the path still names the held directory, a symlink
        // at the HOME's name is not followed: mkdirat fails on it.
        let parent = Arc::new(HomesDir::open(&dir, uid).unwrap());
        let err = RunHome::create(&parent, id).err().expect("refused");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(std::fs::metadata(&secret).unwrap().mode() & 0o7777, 0o600);
        std::fs::remove_dir_all(&base).unwrap();
    }

    fn caps(installed: bool, verified: bool) -> HelperCapabilities {
        let text = include_str!("../tests/golden/hello_ok.json");
        let HelperMessage::HelloOk(ok) = HelperMessage::decode(text).unwrap() else {
            panic!("golden is not hello_ok");
        };
        let mut caps = *ok.capabilities.unwrap();
        caps.egress_filter.installed = installed;
        caps.egress_filter.verified_at = verified.then(Utc::now);
        caps
    }

    fn applied(inet: Option<InetRule>, landlock_net: bool) -> Applied {
        Applied {
            spawn_id: SpawnId::new(),
            launch_digest: String::new(),
            program_resolved: "/usr/bin/true".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![],
            no_new_privs: true,
            rlimits: AppliedRlimits {
                core: 0,
                nofile: 1024,
                cpu: None,
                nproc: None,
                address_space: None,
            },
            landlock: AppliedLandlock {
                status: LandlockStatus::FullyEnforced,
                abi: Some(4),
                rules: 1,
                net: landlock_net,
                scopes: vec![],
                skipped: vec![],
            },
            seccomp: inet.map(|inet| AppliedSeccomp {
                policy: "standard".into(),
                inet,
            }),
            cgroup: false,
            hidden_ok: true,
            caps: Vec::new(),
            mount_ns: None,
        }
    }

    /// The #138/#139 reviews: the claim follows what was applied, and an
    /// installed but unverified filter counts for neither side.
    #[test]
    fn network_enforcement_follows_what_was_applied() {
        use NetworkEnforcement as E;
        use NetworkNeed as N;
        let unverified = caps(true, false);
        let verified = caps(true, true);
        let none = caps(false, false);
        // Handshake promises (seccomp, Landlock TCP) are not enough.
        assert_eq!(
            network_enforcement(N::None, &applied(None, false), &none),
            E::None
        );
        assert_eq!(
            network_enforcement(N::GatewayOnly, &applied(None, false), &none),
            E::Cooperative
        );
        // An unverified filter is no filter.
        assert_eq!(
            network_enforcement(
                N::GatewayOnly,
                &applied(Some(InetRule::DenyDgramRaw), false),
                &unverified
            ),
            E::Cooperative
        );
        assert_eq!(
            network_enforcement(N::Full, &applied(Some(InetRule::Allow), false), &unverified),
            E::None
        );
        // What the launcher installed.
        assert_eq!(
            network_enforcement(N::None, &applied(Some(InetRule::DenyAll), false), &none),
            E::Kernel
        );
        assert_eq!(
            network_enforcement(
                N::GatewayOnly,
                &applied(Some(InetRule::DenyDgramRaw), true),
                &none
            ),
            E::Partial
        );
        // A verified filter, seen by the helper too (it installed `allow`).
        assert_eq!(
            network_enforcement(
                N::GatewayOnly,
                &applied(Some(InetRule::Allow), false),
                &verified
            ),
            E::Kernel
        );
        // A tier that shows the helper did not see the filter.
        assert_eq!(
            network_enforcement(
                N::GatewayOnly,
                &applied(Some(InetRule::DenyDgramRaw), true),
                &verified
            ),
            E::Partial
        );
        // Q3: `allowlist` under Landlock's port rule is kernel-enforced in
        // part (TCP to 7780 only); without the rule it stays cooperative.
        assert_eq!(
            network_enforcement(N::Allowlist, &applied(Some(InetRule::Allow), true), &none),
            E::Partial
        );
        assert_eq!(
            network_enforcement(N::Allowlist, &applied(Some(InetRule::Allow), false), &none),
            E::Cooperative
        );
        let mut partial = applied(Some(InetRule::DenyDgramRaw), true);
        partial.landlock.status = LandlockStatus::PartiallyEnforced;
        assert_eq!(
            network_enforcement(N::GatewayOnly, &partial, &none),
            E::Cooperative
        );
    }

    #[test]
    fn the_filter_is_in_effect_only_when_read_back() {
        assert!(!caps(true, false).egress_filter.in_effect());
        assert!(!caps(false, true).egress_filter.in_effect());
        assert!(caps(true, true).egress_filter.in_effect());
    }
}
