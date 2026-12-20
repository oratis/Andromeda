//! Running a change's package diff (T08 §4.8 step 4), the `packages.present`
//! check, and the best-effort uninstall when the change is rolled back
//! (T08-10).
//!
//! - [`PackagePlan::new`] checks a [`PackageDiff`] again and fixes the order
//!   of its [`Step`]s. An apt package is only ever removed if an earlier
//!   apply installed it (the caller's owned set, [`owned_after`]): never a
//!   package of the image or one that was there before (#225 review).
//! - [`apply_recorded`] first asks what each package to install was before
//!   (the probes), then runs the steps through a [`PackageRunner`] and
//!   stops at the first failure. Nothing is ever retried. It hands the
//!   report to the caller's recorder before the first step and after each
//!   one, so a crash leaves a journal that says what ran; a recorder that
//!   fails stops the apply. With the root apt channel closed (off, not
//!   available, or the personal posture under `auto`) the apt steps are
//!   deferred to the next start (`andromeda-init` installs `[[apt]]`, T06
//!   §4.4.3, the V11 decision) and the rest runs; a withdrawn channel fails
//!   the apply. [`apply`] is the same with the channel available and no
//!   recorder.
//! - [`undo`] removes only what that apply newly installed, in reverse
//!   order, and goes on past every failure.
//! - [`check_present`] is the `packages.present` verification.
//! - [`ExecRunner`] is the runner on the real executor; tests use a fake.
//!
//! Order: apt installs (`update`, then one `install` of every name), then
//! the user-level installs (npm, pip, cargo: the new manifest's order),
//! then the user-level removals (the old manifest's order), then one apt
//! `remove`. Installs come first so that a failing install has not removed
//! anything yet: removals cannot be undone, installs can. System packages
//! go in first and out last because npm, pip and cargo may come from them.

mod argv;
mod exec;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::future::Future;
use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId, PackageManager, PackageOp};
use andromeda_executor::api::{ExitError, ExitReason};
use andromeda_executor::proto::{AptOperation, AptOutcome, MAX_APT_PACKAGES, debian_package_name};
use andromeda_executor::service::{AptDiff, AptPurpose};
use serde::{Deserialize, Serialize};

use crate::manifest::packages::{PackageDiff, PackageEntry, check_entry, identity, manager_name};

pub use exec::{ExecRunner, PACKAGE_PROFILE, RunnerConfig};

/// The verification check this module provides (T08 §4.8).
pub const PRESENT_CHECK: &str = "packages.present";

/// Most bytes of each output stream an outcome keeps (the end).
pub const TAIL_BYTES: usize = 64 * 1024;

/// The executor's code when the root apt channel is off, not available,
/// or withdrawn after an integrity failure (T06 §4.4.3, H13).
const CHANNEL_UNAVAILABLE: &str = "package_manager_unavailable";
/// The executor's code for an apt run the posture forbids: the personal
/// posture with `allow_root_package_manager = "auto"` (the channel is off).
const POSTURE_VIOLATION: &str = "posture_violation";
/// A runner's code for an apt run the executor turned away because the
/// channel is withdrawn (T07's `package_channel_withdrawn`): the apply
/// fails rather than defers (#225 re-review NOTE: the executor's
/// `package_manager_unavailable` covers both).
pub const CHANNEL_WITHDRAWN: &str = "package_channel_withdrawn";

/// The root apt channel as the caller's capability report shows it
/// (`PackageManagerReport`, T06 §4.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AptChannel {
    /// The channel runs apt now.
    Available,
    /// Off, not available, or off in the personal posture under `auto`:
    /// apt steps are deferred to the next start, where `andromeda-init`
    /// installs `[[apt]]` (the V11 decision, coordinator 2026-12-06).
    Closed,
    /// Withdrawn after an integrity failure: only an operator brings it
    /// back, and the apply fails.
    Withdrawn,
}

/// The approved change an apply carries out, and the generation it
/// creates. Every root apt run records it (T06 §4.4.3, `AptDiff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub change: ChangeId,
    pub generation: GenerationId,
}

/// One package of a plan: its manager and its `packages.toml` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub manager: PackageManager,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub global: bool,
}

impl Package {
    fn new(manager: PackageManager, e: &PackageEntry) -> Self {
        Self {
            manager,
            name: e.name.clone(),
            version: e.version.clone(),
            global: e.global,
        }
    }

    fn apt(name: &str) -> Self {
        Self {
            manager: PackageManager::Apt,
            name: name.to_owned(),
            version: None,
            global: false,
        }
    }

    /// The installation's identity, as `packages.toml` compares it.
    fn key(&self) -> (u8, String, bool) {
        identity(
            self.manager,
            &PackageEntry {
                name: self.name.clone(),
                version: None,
                global: self.global,
            },
        )
    }

    fn is_apt(&self) -> bool {
        self.manager == PackageManager::Apt
    }
}

/// One step of an apply or an undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// One run of the root apt channel (T06 §4.4.3).
    Apt {
        operation: AptOperation,
        packages: Vec<String>,
    },
    /// One `package-install` execution for one package, as the tool account.
    Exec {
        operation: PackageOp,
        package: Package,
        argv: Vec<String>,
    },
}

impl Step {
    /// The packages the step installs or removes.
    #[must_use]
    pub fn packages(&self) -> Vec<Package> {
        match self {
            Self::Apt { packages, .. } => packages.iter().map(|n| Package::apt(n)).collect(),
            Self::Exec { package, .. } => vec![package.clone()],
        }
    }

    fn installs(&self) -> bool {
        matches!(
            self,
            Self::Apt {
                operation: AptOperation::Install,
                ..
            } | Self::Exec {
                operation: PackageOp::Install,
                ..
            }
        )
    }

    fn removes(&self) -> bool {
        matches!(
            self,
            Self::Apt {
                operation: AptOperation::Remove,
                ..
            } | Self::Exec {
                operation: PackageOp::Remove,
                ..
            }
        )
    }
}

/// A run of the root apt channel, as the runner receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptJob {
    pub operation: AptOperation,
    /// Empty for `update`; otherwise exactly `approved.install` or
    /// `approved.remove`, or, for an undo (`approved.purpose` is `undo`),
    /// some of `approved.install`.
    pub packages: Vec<String>,
    pub approved: AptDiff,
}

/// What an execution is for: the runner picks its network and limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// Needs the package registry.
    Install,
    /// Offline.
    Remove,
    /// Offline and read-only: whether a package is there.
    Query,
}

/// One execution of a command line, never through a shell: `argv[0]` is
/// the program, every other word one argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecJob {
    pub argv: Vec<String>,
    pub purpose: Purpose,
}

/// The end of one output stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tail {
    pub text: String,
    /// Output was dropped: from the front past [`TAIL_BYTES`], or by the
    /// executor's own output limit.
    pub truncated: bool,
}

impl Tail {
    /// Append, keeping the last [`TAIL_BYTES`].
    pub fn push(&mut self, text: &str) {
        self.text.push_str(text);
        if self.text.len() > TAIL_BYTES {
            let mut cut = self.text.len() - TAIL_BYTES;
            while !self.text.is_char_boundary(cut) {
                cut += 1;
            }
            self.text.drain(..cut);
            self.truncated = true;
        }
    }
}

impl From<&str> for Tail {
    fn from(text: &str) -> Self {
        let mut tail = Self::default();
        tail.push(text);
        tail
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RunStatus {
    /// The executor refused it before anything ran (00 §4.4 code).
    NotStarted { error: ExitError },
    /// The last line of an apt run (`AptExit`).
    Apt {
        outcome: AptOutcome,
        exit_code: Option<i32>,
        error: Option<ExitError>,
    },
    /// The last line of an execution (`ExitEvent`).
    Exec {
        reason: ExitReason,
        exit_code: Option<i32>,
        /// The signal that ended it (`SIGKILL`, …), when one did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<String>,
        error: Option<ExitError>,
    },
    /// The stream ended without its last line.
    Lost,
}

/// What a runner reports for one run: how it ended and its output's end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunOutcome {
    pub status: RunStatus,
    pub stdout: Tail,
    pub stderr: Tail,
    /// What the run reported beside its output, one line each: apt
    /// preflight refusals and integrity findings, for the operator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The executor's `exec.finished` record of the run, which has
    /// everything.
    pub audit_seq: Option<u64>,
}

impl RunOutcome {
    /// An outcome with no output.
    #[must_use]
    pub fn new(status: RunStatus) -> Self {
        Self {
            status,
            stdout: Tail::default(),
            stderr: Tail::default(),
            notes: Vec::new(),
            audit_seq: None,
        }
    }
}

/// Runs package steps (T06): the root apt channel, and command lines in the
/// `package-install` profile as the tool account.
pub trait PackageRunner: Sync {
    /// One run of the root apt channel.
    fn apt(&self, job: &AptJob) -> impl Future<Output = RunOutcome> + Send;
    /// One execution of `job.argv`, never through a shell.
    fn exec(&self, job: &ExecJob) -> impl Future<Output = RunOutcome> + Send;
    /// The tool account's home the runner runs in, when it knows it: an
    /// apply refuses a plan made for another (#225 review).
    fn home(&self) -> Option<&Path> {
        None
    }
}

/// Why a run did not succeed. None of them is retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    /// The apt channel is off, not available, or withdrawn after an
    /// integrity failure: only an operator brings it back.
    ChannelUnavailable,
    /// The executor refused the run for another reason (`code`).
    Rejected,
    /// The package manager failed: a non-zero exit, a signal, a program
    /// that could not start, or a success whose record was not written.
    Failed,
    /// apt preflight refused a package before anything was installed; it
    /// can only go in at the next start.
    PreflightRefused,
    /// A protected file changed during an apt run. dpkg may be half
    /// configured; the operator decides on a follow-up `remove`.
    Integrity,
    /// Whether protected files changed is not known; the channel is
    /// withdrawn until an operator clears it.
    IntegrityUnknown,
    /// Killed: on request, by an emergency stop, a posture change or a
    /// lost client.
    Killed,
    /// The wall-clock or CPU limit.
    Timeout,
    OutOfMemory,
    /// The executor lost the run or its stream.
    Lost,
    /// The runner runs in another home than the plan was made for.
    HomeMismatch,
    /// A query before the apply could not run or could not tell: not
    /// started, failed to start, killed, timed out, lost
    /// ([`query_not_run`]), or ran and failed, a non-zero exit that is not
    /// the manager's own "not installed" answer ([`query_failed`]). Whether
    /// the package was there is not known, so nothing was installed. The
    /// error always says why: the executor's, or one made up with a
    /// `query_*` code.
    QueryNotRun,
}

/// One failed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunFailure {
    pub reason: FailureReason,
    /// The executor's error, when it gave one.
    pub error: Option<ExitError>,
}

/// Whether a run succeeded: an apt run that `succeeded`, or an execution
/// that exited 0, in both cases without an error (an unwritten record is a
/// failure).
///
/// # Errors
/// The reason it did not.
pub fn classify(status: &RunStatus) -> Result<(), RunFailure> {
    let fail = |reason, error: &Option<ExitError>| {
        Err(RunFailure {
            reason,
            error: error.clone(),
        })
    };
    match status {
        RunStatus::NotStarted { error }
            if error.code == CHANNEL_UNAVAILABLE
                || error.code == POSTURE_VIOLATION
                || error.code == CHANNEL_WITHDRAWN =>
        {
            fail(FailureReason::ChannelUnavailable, &Some(error.clone()))
        }
        RunStatus::NotStarted { error } => fail(FailureReason::Rejected, &Some(error.clone())),
        RunStatus::Apt { outcome, error, .. } => match outcome {
            AptOutcome::Succeeded if error.is_none() => Ok(()),
            AptOutcome::Succeeded | AptOutcome::Failed => fail(FailureReason::Failed, error),
            AptOutcome::Refused => fail(FailureReason::PreflightRefused, error),
            AptOutcome::Integrity => fail(FailureReason::Integrity, error),
            AptOutcome::IntegrityUnknown => fail(FailureReason::IntegrityUnknown, error),
            AptOutcome::Killed => fail(FailureReason::Killed, error),
        },
        RunStatus::Exec {
            reason,
            exit_code,
            error,
            signal: _,
        } => match reason {
            ExitReason::Exited if *exit_code == Some(0) && error.is_none() => Ok(()),
            // `OutputLimit` ends only a terminal's session, and package
            // steps never ask for one.
            ExitReason::Exited
            | ExitReason::Signaled
            | ExitReason::SpawnFailed
            | ExitReason::OutputLimit => fail(FailureReason::Failed, error),
            ExitReason::Timeout | ExitReason::CpuLimit => fail(FailureReason::Timeout, error),
            ExitReason::Oom => fail(FailureReason::OutOfMemory, error),
            ExitReason::Killed
            | ExitReason::Stopped
            | ExitReason::PostureChanged
            | ExitReason::ClientDisconnected => fail(FailureReason::Killed, error),
            ExitReason::HelperLost | ExitReason::Orphaned => fail(FailureReason::Lost, error),
        },
        RunStatus::Lost => fail(FailureReason::Lost, &None),
    }
}

/// An error for a query failure the executor gave none for, so a
/// `query_not_run` failure always says why (#495 review).
fn made_up(code: &str, message: impl Into<String>) -> ExitError {
    ExitError {
        code: code.to_owned(),
        step: None,
        message: message.into(),
    }
}

/// Whether a query before the apply could not run at all, and why. Could
/// not run: not started, lost, an apt status (never a query's), and an
/// execution that carries an error, ended other than by exiting on its own
/// (killed, stopped, timed out, out of memory, failed to start, lost by the
/// helper), or exited without a code. The error is the executor's when it
/// gave one; otherwise made up: `query_<how it ended>` with the exit
/// reason's name (`query_killed`, `query_timeout`, `query_oom`, …), its
/// message naming the signal that ended it when there was one, as [`why`]
/// does (`(signaled, signal SIGKILL)`, #495 re-review),
/// `query_lost` for a stream that ended without its last line,
/// `query_no_exit_code`, or `query_apt`. A query that exited with a code
/// ran: [`query_failed`] says whether it failed, and otherwise
/// [`argv::presence`] reads its answer (an ambiguous one, `Unknown`, counts
/// as present before an apply).
#[must_use]
pub fn query_not_run(status: &RunStatus) -> Option<ExitError> {
    let ended = |how: &str, signal: Option<&str>| {
        let signal = signal.map_or_else(String::new, |s| {
            format!(", signal {}", one_line(s, 32, false))
        });
        made_up(
            &format!("query_{how}"),
            format!("the query ended without an answer ({how}{signal})"),
        )
    };
    match status {
        RunStatus::Exec {
            reason: ExitReason::Exited,
            exit_code: Some(_),
            error: None,
            signal: _,
        } => None,
        RunStatus::NotStarted { error }
        | RunStatus::Exec {
            error: Some(error), ..
        }
        | RunStatus::Apt {
            error: Some(error), ..
        } => Some(error.clone()),
        RunStatus::Exec {
            reason: ExitReason::Exited,
            ..
        } => Some(made_up(
            "query_no_exit_code",
            "the query exited without an exit code",
        )),
        RunStatus::Exec { reason, signal, .. } => Some(ended(
            serde_json::to_value(reason)
                .ok()
                .as_ref()
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ended"),
            signal.as_deref(),
        )),
        RunStatus::Apt { .. } => Some(made_up("query_apt", "an apt status for a query")),
        RunStatus::Lost => Some(ended("lost", None)),
    }
}

/// Whether a query that ran failed ([`argv::failed`]: a non-zero exit that
/// is not the manager's own "not installed" answer, such as dpkg-query's
/// exit 2 when `/var/lib/dpkg` cannot be read), as distinct from one that
/// answered ambiguously (dpkg `iU`, which counts as present). The error is
/// made up: `query_failed`, with the exit code and the first non-blank line
/// of the query's standard error, escaped and capped by [`one_line`] as
/// [`why`] shows output (#495 re-review: it goes into the change record and
/// the audit log). Counted as present, such a query would let the
/// apply install a package its undo then leaves (#495 review).
#[must_use]
pub fn query_failed(p: &Package, outcome: &RunOutcome) -> Option<ExitError> {
    if !argv::failed(p, outcome) {
        return None;
    }
    let code = match &outcome.status {
        RunStatus::Exec {
            exit_code: Some(code),
            ..
        } => code.to_string(),
        _ => "?".to_owned(),
    };
    let first = outcome
        .stderr
        .text
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    let said = one_line(first, WHY_CHARS, false);
    Some(made_up(
        "query_failed",
        format!("the query exited {code}: {said}"),
    ))
}

/// The executor refused an apt run because the channel is not open to it
/// (off, not available, or off in the personal posture): the apt steps are
/// deferred. A runner that knows the channel is withdrawn says so
/// ([`CHANNEL_WITHDRAWN`]), and that is a failure.
fn channel_closed(status: &RunStatus) -> bool {
    matches!(status, RunStatus::NotStarted { error }
        if error.code == CHANNEL_UNAVAILABLE || error.code == POSTURE_VIOLATION)
}

/// Whether a package is installed, from a query run through the executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Present,
    Absent,
    /// The query failed or its answer could not be read. Before an apply
    /// an ambiguous answer counts as present (the undo leaves the package
    /// alone), and a query that could not run or ran and failed fails the
    /// apply before any step ([`FailureReason::QueryNotRun`]); for
    /// `packages.present` either fails the check.
    Unknown,
}

/// A diff that cannot be run as written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// An entry breaks a `packages.toml` rule (T08-2), or names a package
    /// twice.
    #[error("[[{}]] {why}", manager_name(*manager))]
    Invalid {
        manager: PackageManager,
        why: String,
    },
    #[error("[[apt]] {0}: the root apt channel installs by name only, without a version")]
    AptVersion(String),
    #[error("[[{}]] cannot be applied while Andromeda runs: {why}", manager_name(*manager))]
    Unsupported {
        manager: PackageManager,
        why: &'static str,
    },
    #[error("more than {MAX_APT_PACKAGES} apt packages to {0} in one change")]
    TooManyApt(&'static str),
    #[error("the tool account's home must be an absolute UTF-8 path")]
    Home,
}

impl PlanError {
    /// The T08 §4.7 finding code: the manifest cannot be applied as written.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        "manifest_invalid"
    }
}

/// The ordered work of one package diff. Serializable: an apply's report
/// carries its plan, so the report alone is enough to undo it after a
/// crash (#225 re-review: the journal held neither the home nor the
/// owned set).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagePlan {
    approval: Approval,
    home: PathBuf,
    /// In execution order: apt, then npm, pip, cargo, each in the new
    /// manifest's order.
    installs: Vec<Package>,
    /// In execution order: npm, pip, cargo in the old manifest's order,
    /// then apt.
    removes: Vec<Package>,
    /// Declared before the change (only the version changes).
    replaced: Vec<Package>,
    /// apt packages the diff removes that no apply of Andromeda installed:
    /// the change takes them out of the manifest only, and they stay
    /// installed (#225 re-review).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    left_installed: Vec<Package>,
}

fn install_rank(m: PackageManager) -> u8 {
    match m {
        PackageManager::Apt => 0,
        PackageManager::Pkg => 1,
        PackageManager::Npm => 2,
        PackageManager::Pip => 3,
        PackageManager::Cargo => 4,
        PackageManager::Other => 5,
    }
}

fn remove_rank(m: PackageManager) -> u8 {
    match m {
        PackageManager::Npm => 0,
        PackageManager::Pip => 1,
        PackageManager::Cargo => 2,
        PackageManager::Pkg => 3,
        PackageManager::Apt => 4,
        PackageManager::Other => 5,
    }
}

fn check(manager: PackageManager, e: &PackageEntry, op: PackageOp) -> Result<(), PlanError> {
    match manager {
        PackageManager::Pkg => {
            return Err(PlanError::Unsupported {
                manager,
                why: "pkg needs root and v0.2 has no root pkg channel (T15)",
            });
        }
        PackageManager::Other => {
            return Err(PlanError::Unsupported {
                manager,
                why: "not a package manager Andromeda runs",
            });
        }
        _ => {}
    }
    check_entry(manager, e).map_err(|why| PlanError::Invalid { manager, why })?;
    if manager == PackageManager::Apt {
        if !debian_package_name(&e.name) {
            return Err(PlanError::Invalid {
                manager,
                why: format!("\"{}\" is not a Debian package name", e.name),
            });
        }
        if op == PackageOp::Install && e.version.is_some() {
            return Err(PlanError::AptVersion(e.name.clone()));
        }
    }
    Ok(())
}

impl PackagePlan {
    /// Check every entry again and fix the order. `home` is the tool
    /// account's home (`ExecConfig.tool_home`), where user-level packages
    /// go; the runner must run in the same one. `owned_apt` is the apt
    /// packages earlier applies installed ([`owned_after`]), which the
    /// caller keeps with its generations: an apt package to remove that is
    /// not among them (a package of the image, such as nftables, or one
    /// that was there before it was declared) is not removed but left
    /// installed ([`PackagePlan::left_installed`]): removing it would take
    /// what the system needs, and its reverse dependencies with it (#225
    /// review). Refusing it instead would make the line impossible to drop,
    /// by a change or a rollback (#225 re-review).
    ///
    /// # Errors
    /// An entry the T08-2 rules refuse (the diff may not come from
    /// validated manifests), a name twice, an apt install with a version
    /// (the channel installs by name), `pkg` or `other`, too many apt
    /// names for one run, or a relative home.
    pub fn new(
        diff: &PackageDiff,
        approval: Approval,
        home: &Path,
        owned_apt: &BTreeSet<String>,
    ) -> Result<Self, PlanError> {
        Self::validate(diff)?;
        if !home.is_absolute() || home.to_str().is_none() {
            return Err(PlanError::Home);
        }
        let list = |entries: &[(PackageManager, PackageEntry)], rank: fn(PackageManager) -> u8| {
            let mut out: Vec<Package> = entries.iter().map(|(m, e)| Package::new(*m, e)).collect();
            out.sort_by_key(|p| rank(p.manager));
            out
        };
        let (removes, left_installed): (Vec<Package>, Vec<Package>) =
            list(&diff.remove, remove_rank)
                .into_iter()
                .partition(|p| !p.is_apt() || owned_apt.contains(&p.name));
        Ok(Self {
            approval,
            home: home.to_owned(),
            installs: list(&diff.install, install_rank),
            removes,
            replaced: list(&diff.replaced, install_rank),
            left_installed,
        })
    }

    /// The checks of [`PackagePlan::new`] that depend on the diff alone,
    /// for T08-6 to refuse a change at proposal time (V11).
    ///
    /// # Errors
    /// As [`PackagePlan::new`].
    pub fn validate(diff: &PackageDiff) -> Result<(), PlanError> {
        let mut seen = std::collections::BTreeSet::new();
        for (op, entries) in [
            (PackageOp::Install, &diff.install),
            (PackageOp::Remove, &diff.remove),
        ] {
            for (manager, e) in entries {
                check(*manager, e, op)?;
                if !seen.insert(identity(*manager, e)) {
                    return Err(PlanError::Invalid {
                        manager: *manager,
                        why: format!("{} is named twice", e.name),
                    });
                }
            }
            let apt = entries
                .iter()
                .filter(|(m, _)| *m == PackageManager::Apt)
                .count();
            if apt > MAX_APT_PACKAGES {
                return Err(PlanError::TooManyApt(match op {
                    PackageOp::Install => "install",
                    _ => "remove",
                }));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.installs.is_empty() && self.removes.is_empty()
    }

    #[must_use]
    pub const fn approval(&self) -> Approval {
        self.approval
    }

    /// The packages to install, in execution order.
    #[must_use]
    pub fn installs(&self) -> &[Package] {
        &self.installs
    }

    /// The packages to remove, in execution order.
    #[must_use]
    pub fn removes(&self) -> &[Package] {
        &self.removes
    }

    /// The apt packages the diff removes that stay installed: Andromeda did
    /// not install them, so the change only drops their lines.
    #[must_use]
    pub fn left_installed(&self) -> &[Package] {
        &self.left_installed
    }

    fn apt_names(list: &[Package]) -> Vec<String> {
        list.iter()
            .filter(|p| p.is_apt())
            .map(|p| p.name.clone())
            .collect()
    }

    /// The approved `[[apt]]` change every apt run of the apply carries
    /// (T06 §4.4.3): its names are exactly the plan's.
    #[must_use]
    pub fn apt_diff(&self) -> AptDiff {
        AptDiff {
            install: Self::apt_names(&self.installs),
            remove: Self::apt_names(&self.removes),
            change: self.approval.change.to_string(),
            generation: self.approval.generation.get(),
            purpose: AptPurpose::Apply,
        }
    }

    /// The steps [`apply`] runs, in order. An apt `update` runs only
    /// before apt installs: the image empties the package lists, and lists
    /// from an earlier run may name archives the mirror no longer has.
    #[must_use]
    pub fn steps(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        let apt_in = Self::apt_names(&self.installs);
        if !apt_in.is_empty() {
            steps.push(Step::Apt {
                operation: AptOperation::Update,
                packages: Vec::new(),
            });
            steps.push(Step::Apt {
                operation: AptOperation::Install,
                packages: apt_in,
            });
        }
        for (op, list) in [
            (PackageOp::Install, &self.installs),
            (PackageOp::Remove, &self.removes),
        ] {
            for p in list.iter().filter(|p| !p.is_apt()) {
                let argv = match op {
                    PackageOp::Install => argv::install(p, &self.home),
                    _ => argv::remove(p, &self.home),
                };
                steps.push(Step::Exec {
                    operation: op,
                    package: p.clone(),
                    argv,
                });
            }
        }
        let apt_out = Self::apt_names(&self.removes);
        if !apt_out.is_empty() {
            steps.push(Step::Apt {
                operation: AptOperation::Remove,
                packages: apt_out,
            });
        }
        steps
    }

    fn planned_install(&self, p: &Package) -> Option<&Package> {
        self.installs.iter().find(|i| i.key() == p.key())
    }

    fn declared_before(&self, p: &Package) -> bool {
        self.replaced.iter().any(|r| r.key() == p.key())
    }

    /// One run of `p`'s query (both readers below share it).
    async fn query<R: PackageRunner>(&self, p: &Package, runner: &R) -> RunOutcome {
        runner
            .exec(&ExecJob {
                argv: argv::query(p, &self.home),
                purpose: Purpose::Query,
            })
            .await
    }

    /// Whether `p` is installed, from a query that ran and answered;
    /// `Err` with why when the query could not run ([`query_not_run`]) or
    /// ran and failed ([`query_failed`]). For the apply.
    async fn probe<R: PackageRunner>(
        &self,
        p: &Package,
        runner: &R,
    ) -> Result<Presence, ExitError> {
        let outcome = self.query(p, runner).await;
        match query_not_run(&outcome.status).or_else(|| query_failed(p, &outcome)) {
            Some(error) => Err(error),
            None => Ok(argv::presence(p, &outcome)),
        }
    }

    /// Whether `p` is installed, with [`why`] the query could not tell when
    /// it could not (release item 57). For `packages.present`, which fails
    /// on anything but present.
    async fn probe_why<R: PackageRunner>(
        &self,
        p: &Package,
        runner: &R,
    ) -> (Presence, Option<String>) {
        let outcome = self.query(p, runner).await;
        let presence = argv::presence(p, &outcome);
        let why = (presence == Presence::Unknown).then(|| why(&outcome));
        (presence, why)
    }
}

/// The most characters, as shown, [`why`] keeps of each output and of an
/// error message.
const WHY_CHARS: usize = 160;

/// One character as [`why`] shows it, as item 53's refused paths do
/// (`andromeda-daemon`'s `changes.rs`, `listed_char`): a backslash
/// doubled; a control character escaped (`\n`, `\u{1b}`, `\u{9b}`); a
/// character that hides or reorders text
/// ([`andromeda_core::text::is_invisible`], the CLI's set: bidi controls
/// and marks, zero-width characters, separators, variation selectors, tag
/// characters) as `\u{…}`: the raw `/v2/changes` body and the audit log
/// carry this text unescaped by any terminal-side filter.
fn shown_char(c: char) -> String {
    match c {
        '\\' => "\\\\".to_owned(),
        c if c.is_control() => c.escape_default().collect(),
        c if andromeda_core::text::is_invisible(c) => c.escape_unicode().collect(),
        c => c.to_string(),
    }
}

/// `text` on one line: its lines trimmed and joined with " / ", each
/// character as [`shown_char`] shows it. The cap counts what is shown, so
/// it holds after the joining and the escaping, and a cut falls between
/// escapes, never inside one or inside a character.
fn one_line(text: &str, cap: usize, keep_end: bool) -> String {
    let joined = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" / ");
    let units: Vec<String> = joined.chars().map(shown_char).collect();
    if units.iter().map(|u| u.chars().count()).sum::<usize>() <= cap {
        return units.concat();
    }
    let mut kept = Vec::new();
    let mut used = 1; // the "…"
    let ordered: Box<dyn Iterator<Item = &String>> = if keep_end {
        Box::new(units.iter().rev())
    } else {
        Box::new(units.iter())
    };
    for unit in ordered {
        let n = unit.chars().count();
        if used + n > cap {
            break;
        }
        used += n;
        kept.push(unit.as_str());
    }
    if keep_end {
        kept.reverse();
        format!("…{}", kept.concat())
    } else {
        format!("{}…", kept.concat())
    }
}

/// An executor error as `code (step: message)`: the step (`chdir`,
/// `landlock`, …) and message are what tells one failed spawn from another
/// (release item 57's `spawn_failed`). The message is shown by
/// [`one_line`], its start kept.
fn failed(error: &ExitError) -> String {
    let message = one_line(&error.message, WHY_CHARS, false);
    match (error.step.as_deref(), message.is_empty()) {
        (Some(step), false) => format!("{} ({step}: {message})", error.code),
        (Some(step), true) => format!("{} ({step})", error.code),
        (None, false) => format!("{} ({message})", error.code),
        (None, true) => error.code.clone(),
    }
}

/// How a query that could not tell ended, on one line (release item 57):
/// the executor's refusal, or the exit reason, code, signal and error;
/// then the end of stderr and of stdout, each escaped and capped (#493
/// review); which output was cut short (a cut answer is itself unknown
/// for npm and cargo); and the `exec.finished` record that has the rest.
fn why(outcome: &RunOutcome) -> String {
    let name = |value: serde_json::Value| value.as_str().map(str::to_owned).unwrap_or_default();
    let ended = |code: Option<i32>, signal: Option<&str>, error: &Option<ExitError>| {
        let mut said = String::new();
        if let Some(code) = code {
            let _ = write!(said, ", exit {code}");
        }
        if let Some(signal) = signal {
            let _ = write!(said, ", signal {}", one_line(signal, 32, false));
        }
        if let Some(error) = error {
            let _ = write!(said, ", error {}", failed(error));
        }
        said
    };
    let mut line = match &outcome.status {
        RunStatus::NotStarted { error } => format!("not started: {}", failed(error)),
        RunStatus::Exec {
            reason,
            exit_code,
            signal,
            error,
        } => format!(
            "{}{}",
            name(serde_json::to_value(reason).unwrap_or_default()),
            ended(*exit_code, signal.as_deref(), error)
        ),
        RunStatus::Apt {
            outcome: apt,
            exit_code,
            error,
        } => format!(
            "apt {}{}",
            name(serde_json::to_value(apt).unwrap_or_default()),
            ended(*exit_code, None, error)
        ),
        RunStatus::Lost => "the run ended without its last line".to_owned(),
    };
    for (label, tail) in [("stderr", &outcome.stderr), ("stdout", &outcome.stdout)] {
        let shown = one_line(&tail.text, WHY_CHARS, true);
        if !shown.is_empty() {
            let _ = write!(line, "; {label}: {shown}");
        }
    }
    let cut: Vec<&str> = [
        ("stdout", outcome.stdout.truncated),
        ("stderr", outcome.stderr.truncated),
    ]
    .into_iter()
    .filter_map(|(label, cut)| cut.then_some(label))
    .collect();
    if !cut.is_empty() {
        let _ = write!(line, "; {} cut short", cut.join(" and "));
    }
    if let Some(seq) = outcome.audit_seq {
        let _ = write!(line, "; exec.finished #{seq}");
    }
    line
}

/// What a package was before the apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    pub package: Package,
    pub presence: Presence,
    /// When `packages.present`'s query could not tell: how it ended and the
    /// end of its output, one line (release item 57).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// One step and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRecord {
    pub step: Step,
    pub outcome: RunOutcome,
}

/// What an apply did, for the audit record, the change's result and its
/// undo. Serializable, so T08-8 can journal it (strict, with a golden); with
/// its plan in it, it is all [`undo`] needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyReport {
    /// The plan the apply ran (absent only from a default report).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<PackagePlan>,
    /// What each package to install was before any step ran.
    pub found: Vec<Found>,
    /// Every step that ran, in order. All succeeded, except the last one
    /// when `failure` is set.
    pub ran: Vec<StepRecord>,
    /// Why the last step of `ran` failed. Nothing ran after it.
    pub failure: Option<RunFailure>,
    /// The steps the failure left out, in order.
    pub not_run: Vec<Step>,
    /// The packages this apply installed that were not there before, in
    /// install order: everything an undo may remove.
    pub new: Vec<Package>,
    /// The apt steps deferred to the next start because the channel was
    /// closed (off, not available, or off in the personal posture):
    /// `andromeda-init` installs the generation's `[[apt]]` then.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred: Vec<Step>,
    /// The recorder failed (the journal could not be written): the apply
    /// stopped before its next step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_recorded: Option<String>,
    /// The step that had started when the report was recorded and has not
    /// ended: in a journal after a crash, the step that was running (#225
    /// re-review). Its packages may be half installed; [`undo`] reports
    /// them as uncertain. `None` in a report [`apply_recorded`] returns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Step>,
}

impl ApplyReport {
    #[must_use]
    pub const fn ok(&self) -> bool {
        self.failure.is_none() && self.not_recorded.is_none()
    }

    /// The apt packages this apply installed that were not there before.
    #[must_use]
    pub fn installed_apt(&self) -> Vec<String> {
        self.new
            .iter()
            .filter(|p| p.is_apt())
            .map(|p| p.name.clone())
            .collect()
    }

    /// The steps that succeeded.
    #[must_use]
    pub fn succeeded(&self) -> &[StepRecord] {
        let n = self.ran.len() - usize::from(self.failure.is_some() && !self.ran.is_empty());
        &self.ran[..n]
    }

    /// The step that failed.
    #[must_use]
    pub fn failed(&self) -> Option<&StepRecord> {
        self.failure.as_ref().and(self.ran.last())
    }

    /// The apt packages the change dropped from the manifest but left
    /// installed ([`PackagePlan::left_installed`]).
    #[must_use]
    pub fn left_installed(&self) -> &[Package] {
        self.plan.as_ref().map_or(&[], PackagePlan::left_installed)
    }
}

async fn run<R: PackageRunner>(
    runner: &R,
    step: &Step,
    approved: impl FnOnce() -> AptDiff,
) -> RunOutcome {
    match step {
        Step::Apt {
            operation,
            packages,
        } => {
            runner
                .apt(&AptJob {
                    operation: *operation,
                    packages: packages.clone(),
                    approved: approved(),
                })
                .await
        }
        Step::Exec {
            operation, argv, ..
        } => {
            runner
                .exec(&ExecJob {
                    argv: argv.clone(),
                    purpose: if *operation == PackageOp::Install {
                        Purpose::Install
                    } else {
                        Purpose::Remove
                    },
                })
                .await
        }
    }
}

/// [`apply_recorded`] with the channel available and nothing recorded.
pub async fn apply<R: PackageRunner>(plan: &PackagePlan, runner: &R) -> ApplyReport {
    apply_recorded(plan, runner, AptChannel::Available, |_| Ok(())).await
}

/// Run a plan (T08 §4.8 step 4): probe each package to install, then run
/// the steps in order and stop at the first failure. An empty plan runs
/// nothing.
///
/// `record` gets the report after the probes, before any step, and around
/// each step: before it runs, with the step as `running`, and after it
/// ends (T08-8 journals it). A crash in the middle leaves the plan, what
/// ran, what was running and what was there before, so a recovery can undo
/// it (#225 review and re-review). A recorder that fails stops the apply
/// before its next step (`not_recorded`).
///
/// With `channel` closed the apt steps are not run but deferred to the
/// next start (`deferred`), and the npm, pip and cargo steps run; the same
/// happens when the executor turns an apt run away as closed. A withdrawn
/// channel fails the apply at its first apt step.
///
/// A query that could not run ([`query_not_run`]) or ran and failed
/// ([`query_failed`]) fails the apply before any step (`query_not_run`,
/// with an error that says why): counting it as
/// present would let the apply install a package its undo then leaves in
/// place and unrecorded. Probing stops there; `found` lists what was probed,
/// the failed one last as `Unknown`. As for a home mismatch, `record` is not
/// called: nothing ran, so there is nothing to undo. A query that ran and
/// answered ambiguously still counts as present.
///
/// With `channel` known closed, the apt packages are not probed at all:
/// their install is deferred to the next start and does not run in this
/// apply, so nothing it could leave behind needs a "before" record, and
/// `found` does not list them. (Neither `new` nor [`undo`] needs one: a
/// package without a `found` entry is never new and never removed.) A
/// query that cannot run still fails the apply for npm, pip and cargo, and
/// for apt when the channel is not known closed.
pub async fn apply_recorded<R: PackageRunner>(
    plan: &PackagePlan,
    runner: &R,
    channel: AptChannel,
    mut record: impl FnMut(&ApplyReport) -> Result<(), String>,
) -> ApplyReport {
    let mut report = ApplyReport {
        plan: Some(plan.clone()),
        ..ApplyReport::default()
    };
    if plan.is_empty() {
        return report;
    }
    if runner.home().is_some_and(|home| home != plan.home) {
        report.failure = Some(RunFailure {
            reason: FailureReason::HomeMismatch,
            error: None,
        });
        report.not_run = plan.steps();
        return report;
    }
    // Before any step: what an earlier step pulls in as a dependency was
    // not there before this apply either.
    let deferred = |p: &Package| channel == AptChannel::Closed && p.is_apt();
    for package in plan.installs.iter().filter(|p| !deferred(p)) {
        let probed = plan.probe(package, runner).await;
        report.found.push(Found {
            package: package.clone(),
            presence: *probed.as_ref().unwrap_or(&Presence::Unknown),
            // `why` is `packages.present`'s; an apply's failed query says
            // why in its `failure.error`.
            why: None,
        });
        if let Err(error) = probed {
            report.failure = Some(RunFailure {
                reason: FailureReason::QueryNotRun,
                error: Some(error),
            });
            report.not_run = plan.steps();
            return report;
        }
    }
    if let Err(why) = record(&report) {
        report.not_recorded = Some(why);
        report.not_run = plan.steps();
        return report;
    }
    let mut closed = channel == AptChannel::Closed;
    let mut steps = plan.steps().into_iter();
    while let Some(step) = steps.next() {
        if closed && matches!(step, Step::Apt { .. }) {
            report.deferred.push(step);
            continue;
        }
        // On disk before it runs: a crash during the step leaves it named.
        report.running = Some(step.clone());
        if let Err(why) = record(&report) {
            report.running = None;
            report.not_recorded = Some(why);
            report.not_run = std::iter::once(step).chain(steps).collect();
            break;
        }
        let outcome = run(runner, &step, || plan.apt_diff()).await;
        report.running = None;
        if matches!(step, Step::Apt { .. })
            && channel != AptChannel::Withdrawn
            && channel_closed(&outcome.status)
        {
            // The executor turned it away as closed: this and every later
            // apt step wait for the next start.
            closed = true;
            report.deferred.push(step);
            if let Err(why) = record(&report) {
                report.not_recorded = Some(why);
                report.not_run = steps.collect();
                break;
            }
            continue;
        }
        let result = classify(&outcome.status);
        let installed = if result.is_ok() && step.installs() {
            step.packages()
        } else {
            Vec::new()
        };
        report.ran.push(StepRecord { step, outcome });
        if let Err(failure) = result {
            report.failure = Some(failure);
            report.not_run = steps.collect();
            let _ = record(&report);
            break;
        }
        for p in installed {
            let absent = report
                .found
                .iter()
                .any(|f| f.package.key() == p.key() && f.presence == Presence::Absent);
            if absent
                && !plan.declared_before(&p)
                && let Some(planned) = plan.planned_install(&p)
            {
                report.new.push(planned.clone());
            }
        }
        if let Err(why) = record(&report) {
            report.not_recorded = Some(why);
            report.not_run = steps.collect();
            break;
        }
    }
    report
}

/// The apt packages Andromeda owns after an apply: `owned` (from the
/// earlier generations), with what the apply installed, without what it
/// removed. The caller keeps the result with the new generation and hands
/// it to the next [`PackagePlan::new`].
#[must_use]
pub fn owned_after(owned: &BTreeSet<String>, report: &ApplyReport) -> BTreeSet<String> {
    let mut out = owned.clone();
    out.extend(report.installed_apt());
    for r in report.succeeded() {
        if let Step::Apt {
            operation: AptOperation::Remove,
            packages,
        } = &r.step
        {
            for name in packages {
                out.remove(name);
            }
        }
    }
    out
}

/// One uninstall of an undo that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoFailure {
    pub package: Package,
    pub step: Step,
    pub failure: RunFailure,
    pub outcome: RunOutcome,
}

/// What an undo did, for the audit record and the operator prompt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoReport {
    /// Uninstalled, in the order the undo ran.
    pub removed: Vec<Package>,
    /// Each uninstall that failed; the undo went on past it.
    pub failed: Vec<UndoFailure>,
    /// Installed by the apply over a package that was already there (or
    /// might have been, or was declared before): left as it is now.
    pub kept: Vec<Package>,
    /// Removed by the apply: an undo does not reinstall them.
    pub not_restored: Vec<Package>,
    /// The packages of the step that failed: possibly half installed or
    /// half removed, and not touched.
    pub uncertain: Vec<Package>,
}

impl UndoReport {
    /// Every uninstall the undo tried succeeded.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.failed.is_empty()
    }
}

/// The best-effort uninstall when a change is rolled back (T08 §4.8): remove
/// the packages `report` newly installed, in reverse order, one run each,
/// and go on past every failure. Only packages of the plan's install list
/// (the plan in `report`) that the apply found absent, did not declare
/// before and installed are ever removed, whatever else `report` says. The
/// packages of the step that failed, or of the step a crash interrupted
/// (`running`), are not touched but reported as uncertain. A report
/// without a plan undoes nothing.
pub async fn undo<R: PackageRunner>(report: &ApplyReport, runner: &R) -> UndoReport {
    let mut out = UndoReport::default();
    let Some(plan) = &report.plan else {
        return out;
    };
    let installed: Vec<Package> = report
        .succeeded()
        .iter()
        .filter(|r| r.step.installs())
        .flat_map(|r| r.step.packages())
        .collect();
    let mut targets: Vec<Package> = Vec::new();
    for p in &report.new {
        let Some(planned) = plan.planned_install(p) else {
            continue;
        };
        let absent = report
            .found
            .iter()
            .any(|f| f.package.key() == p.key() && f.presence == Presence::Absent);
        let ran = installed.iter().any(|i| i.key() == p.key());
        if absent && ran && !plan.declared_before(p) && !targets.iter().any(|t| t.key() == p.key())
        {
            targets.push(planned.clone());
        }
    }
    for p in targets.iter().rev() {
        let (step, outcome) = if p.is_apt() {
            let names = vec![p.name.clone()];
            let job = AptJob {
                operation: AptOperation::Remove,
                packages: names.clone(),
                // The change as approved, marked as undone: the audit
                // record says so, and the executor allows only what the
                // change installed (#225 NOTE).
                approved: AptDiff {
                    purpose: AptPurpose::Undo,
                    ..plan.apt_diff()
                },
            };
            let outcome = runner.apt(&job).await;
            (
                Step::Apt {
                    operation: AptOperation::Remove,
                    packages: names,
                },
                outcome,
            )
        } else {
            let argv = argv::remove(p, &plan.home);
            let outcome = runner
                .exec(&ExecJob {
                    argv: argv.clone(),
                    purpose: Purpose::Remove,
                })
                .await;
            (
                Step::Exec {
                    operation: PackageOp::Remove,
                    package: p.clone(),
                    argv,
                },
                outcome,
            )
        };
        match classify(&outcome.status) {
            Ok(()) => out.removed.push(p.clone()),
            // `cargo uninstall` of a crate that is gone exits 101; apt,
            // npm and pip exit 0. An undo that runs again is not a failure
            // (#225 review).
            Err(_) if already_gone(p, &outcome) => out.removed.push(p.clone()),
            Err(failure) => out.failed.push(UndoFailure {
                package: p.clone(),
                step,
                failure,
                outcome,
            }),
        }
    }
    for p in installed {
        if !targets.iter().any(|t| t.key() == p.key()) {
            out.kept
                .push(plan.planned_install(&p).cloned().unwrap_or(p));
        }
    }
    out.not_restored = report
        .succeeded()
        .iter()
        .filter(|r| r.step.removes())
        .flat_map(|r| r.step.packages())
        .collect();
    out.uncertain = report
        .failed()
        .map(|r| &r.step)
        .into_iter()
        .chain(&report.running)
        .flat_map(Step::packages)
        .collect();
    out
}

/// A `cargo uninstall` that failed only because the crate is not installed:
/// cargo says "package ID specification `x` did not match any packages"
/// for a crate it has no record of (checked with cargo 1.100: #225
/// re-review), and "package `x` is not installed" for one whose binaries
/// are gone.
fn already_gone(p: &Package, outcome: &RunOutcome) -> bool {
    p.manager == PackageManager::Cargo
        && matches!(
            outcome.status,
            RunStatus::Exec {
                reason: ExitReason::Exited,
                exit_code: Some(101),
                ..
            }
        )
        && (outcome.stderr.text.contains("did not match any packages")
            || outcome.stderr.text.contains("is not installed"))
}

/// The result of `packages.present`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentCheck {
    /// Every package to install that the query did not find (or could not
    /// tell).
    pub missing: Vec<Found>,
}

impl PresentCheck {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.missing.is_empty()
    }
}

/// `packages.present` (T08 §4.8) after the apply `report` describes: each
/// package its plan installs can be queried, through the executor
/// (`dpkg-query`, `npm ls`, `pip show`, `cargo install --list`), except the
/// apt installs the apply deferred to the next start (#225 re-review: a
/// change made while the channel is closed would otherwise fail its check
/// and be rolled back before that start).
pub async fn check_present<R: PackageRunner>(report: &ApplyReport, runner: &R) -> PresentCheck {
    let mut check = PresentCheck::default();
    let Some(plan) = &report.plan else {
        return check;
    };
    let deferred: Vec<Package> = report
        .deferred
        .iter()
        .filter(|s| s.installs())
        .flat_map(Step::packages)
        .collect();
    for package in plan
        .installs
        .iter()
        .filter(|p| !deferred.iter().any(|d| d.key() == p.key()))
    {
        // A query that could not run, or ran and failed, is unknown here:
        // the check fails, with why.
        let (presence, why) = plan.probe_why(package, runner).await;
        if presence != Presence::Present {
            check.missing.push(Found {
                package: package.clone(),
                presence,
                why,
            });
        }
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `shown_char` escapes `andromeda_core`'s shared set, including what the
    /// CLI escaped and this list did not (a word joiner, a variation
    /// selector, a tag character, a soft hyphen), and leaves ordinary text.
    #[test]
    fn shown_char_escapes_the_shared_invisible_set() {
        for c in [
            '\u{2060}',
            '\u{fe0f}',
            '\u{e0041}',
            '\u{ad}',
            '\u{200e}',
            '\u{202e}',
        ] {
            assert_eq!(shown_char(c), c.escape_unicode().to_string());
        }
        for c in ['a', 'é', '中', '😀', ' '] {
            assert_eq!(shown_char(c), c.to_string());
        }
        assert_eq!(shown_char('\\'), "\\\\");
        assert_eq!(shown_char('\u{1b}'), "\\u{1b}");
    }

    fn outcome(status: RunStatus, stdout: &str, stderr: &str) -> RunOutcome {
        let mut outcome = RunOutcome::new(status);
        outcome.stdout = Tail::from(stdout);
        outcome.stderr = Tail::from(stderr);
        outcome
    }

    fn exec(code: Option<i32>, signal: Option<&str>, error: Option<ExitError>) -> RunStatus {
        RunStatus::Exec {
            reason: if signal.is_some() {
                ExitReason::Signaled
            } else {
                ExitReason::Exited
            },
            exit_code: code,
            signal: signal.map(str::to_owned),
            error,
        }
    }

    fn error(code: &str, step: Option<&str>, message: &str) -> ExitError {
        ExitError {
            code: code.to_owned(),
            step: step.map(str::to_owned),
            message: message.to_owned(),
        }
    }

    /// Release item 57: a query that could not tell says how it ended,
    /// whichever way: not started, an exit, a signal, a lost stream.
    #[test]
    fn why_names_how_the_query_ended() {
        assert_eq!(
            why(&outcome(
                RunStatus::NotStarted {
                    error: error("profile_unavailable", None, "")
                },
                "",
                ""
            )),
            "not started: profile_unavailable"
        );
        assert_eq!(
            why(&outcome(
                exec(Some(2), None, None),
                "",
                "dpkg-query: error: cannot open\n/var/lib/dpkg/status: Permission denied\n"
            )),
            "exited, exit 2; stderr: dpkg-query: error: cannot open / /var/lib/dpkg/status: \
             Permission denied"
        );
        // A killed query names its signal (#493 review).
        assert_eq!(
            why(&outcome(
                exec(None, Some("SIGKILL"), Some(error("cpu_limit", None, ""))),
                "",
                ""
            )),
            "signaled, signal SIGKILL, error cpu_limit"
        );
        assert_eq!(
            why(&outcome(RunStatus::Lost, "", "")),
            "the run ended without its last line"
        );
        let mut apt = outcome(
            RunStatus::Apt {
                outcome: AptOutcome::Failed,
                exit_code: Some(100),
                error: Some(error("apt_failed", Some("install"), "E: x")),
            },
            "",
            "",
        );
        apt.audit_seq = Some(42);
        let said = why(&apt);
        assert!(said.starts_with("apt "), "{said}");
        assert!(
            said.ends_with(", exit 100, error apt_failed (install: E: x); exec.finished #42"),
            "{said}"
        );
    }

    /// A spawn that failed says at which step and why (release item 57's
    /// `spawn_failed`, exit 125), as an exec error and as not started.
    #[test]
    fn a_failed_spawn_says_its_step_and_message() {
        let spawn = error(
            "spawn_failed",
            Some("chdir"),
            "/workspace/.home: No such file or directory\n",
        );
        assert_eq!(
            why(&outcome(exec(Some(125), None, Some(spawn.clone())), "", "")),
            "exited, exit 125, error spawn_failed (chdir: /workspace/.home: No such file or \
             directory)"
        );
        assert_eq!(
            why(&outcome(RunStatus::NotStarted { error: spawn }, "", "")),
            "not started: spawn_failed (chdir: /workspace/.home: No such file or directory)"
        );
        let long = failed(&error("c", None, &format!("{}\u{1b}", "y".repeat(400))));
        assert!(long.starts_with("c (yyy") && long.ends_with("…)"), "{long}");
        assert!(
            !long.contains('\u{1b}') && long.chars().count() <= WHY_CHARS + 4,
            "{long}"
        );
    }

    /// Both outputs, escaped as item 53 escapes (controls and bidi), capped
    /// after the joining, cut between characters; which was cut short; and
    /// the record that has the rest (#493 review).
    #[test]
    fn why_shows_both_outputs_escaped_capped_and_cut() {
        // stdout too, not only when stderr is empty.
        assert_eq!(
            why(&outcome(
                exec(Some(0), None, None),
                "??? hello\n",
                "warning: x\n"
            )),
            "exited, exit 0; stderr: warning: x; stdout: ??? hello"
        );
        // Escaped, never deleted: ESC, a bidi override, a backslash.
        assert_eq!(
            why(&outcome(
                exec(Some(1), None, None),
                "",
                "a\u{1b}[2Jb \u{202e}c \\d\n"
            )),
            "exited, exit 1; stderr: a\\u{1b}[2Jb \\u{202e}c \\\\d"
        );
        // Many short lines: the cap holds after " / " joins them.
        let lines = "ab\n".repeat(200);
        let said = why(&outcome(exec(Some(1), None, None), "", &lines));
        let shown = said.split("stderr: ").nth(1).unwrap();
        assert!(
            shown.starts_with('…') && shown.chars().count() <= WHY_CHARS,
            "{said}"
        );
        // A multi-byte cut stays whole.
        let said = why(&outcome(exec(Some(1), None, None), "", &"é".repeat(300)));
        let shown = said.split("stderr: ").nth(1).unwrap();
        assert!(
            shown.starts_with('…') && shown.chars().skip(1).all(|c| c == 'é'),
            "{said}"
        );
        assert_eq!(shown.chars().count(), WHY_CHARS);
        // A cut answer is said: for npm and cargo it is unknown by itself.
        let mut cut = outcome(exec(Some(0), None, None), "{\"dependencies\":", "");
        cut.stdout.truncated = true;
        cut.audit_seq = Some(7);
        assert_eq!(
            why(&cut),
            "exited, exit 0; stdout: {\"dependencies\":; stdout cut short; exec.finished #7"
        );
        // The marks and zero-width characters, and a C1 control, escaped too
        // (#493 re-review).
        assert_eq!(
            why(&outcome(
                exec(Some(1), None, None),
                "",
                "a\u{200e}b\u{200f}c\u{61c}d\u{200b}e\u{200c}f\u{200d}g\u{feff}h\u{9b}i\n"
            )),
            "exited, exit 1; stderr: a\\u{200e}b\\u{200f}c\\u{61c}d\\u{200b}e\\u{200c}f\\u{200d}g\\u{feff}h\\u{9b}i"
        );
        // A cut that lands on escapes: a run of ESC at the end is kept as
        // whole `\u{1b}` units, never half of one.
        let said = why(&outcome(
            exec(Some(1), None, None),
            "",
            &format!("{}{}", "z".repeat(100), "\u{1b}".repeat(60)),
        ));
        let shown = said.split("stderr: ").nth(1).unwrap();
        assert!(shown.starts_with('…'), "{said}");
        assert!(shown.chars().count() <= WHY_CHARS, "{said}");
        let body = shown.trim_start_matches(['…', 'z']);
        assert!(
            !body.is_empty() && body.len().is_multiple_of("\\u{1b}".len()),
            "{said}"
        );
        assert!(body.split("\\u{1b}").all(str::is_empty), "{said}");
    }

    #[test]
    fn a_tail_keeps_the_end_on_a_character_boundary() {
        let mut tail = Tail::from("start\n");
        assert!(!tail.truncated);
        tail.push(&"é".repeat(TAIL_BYTES));
        assert!(tail.truncated);
        assert!(tail.text.len() <= TAIL_BYTES);
        assert!(tail.text.chars().all(|c| c == 'é'));
        tail.push("end\n");
        assert!(tail.text.ends_with("éend\n"));
    }
}
