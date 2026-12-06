//! Running a change's package diff (T08 §4.8 step 4), the `packages.present`
//! check, and the best-effort uninstall when the change is rolled back
//! (T08-10).
//!
//! - [`PackagePlan::new`] checks a [`PackageDiff`] again and fixes the order
//!   of its [`Step`]s.
//! - [`apply`] first asks what each package to install was before (the
//!   probes), then runs the steps through a [`PackageRunner`] and stops at
//!   the first failure. Nothing is ever retried.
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

use std::future::Future;
use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId, PackageManager, PackageOp};
use andromeda_executor::api::{ExitError, ExitReason};
use andromeda_executor::proto::{AptOperation, AptOutcome, MAX_APT_PACKAGES, debian_package_name};
use andromeda_executor::service::AptDiff;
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

/// The approved change an apply carries out, and the generation it
/// creates. Every root apt run records it (T06 §4.4.3, `AptDiff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub change: ChangeId,
    pub generation: GenerationId,
}

/// One package of a plan: its manager and its `packages.toml` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[serde(tag = "kind", rename_all = "snake_case")]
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
    /// `approved.remove`.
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
#[serde(tag = "kind", rename_all = "snake_case")]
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
        error: Option<ExitError>,
    },
    /// The stream ended without its last line.
    Lost,
}

/// What a runner reports for one run: how it ended and its output's end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// One failed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        RunStatus::NotStarted { error } if error.code == CHANNEL_UNAVAILABLE => {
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
        } => match reason {
            ExitReason::Exited if *exit_code == Some(0) && error.is_none() => Ok(()),
            ExitReason::Exited | ExitReason::Signaled | ExitReason::SpawnFailed => {
                fail(FailureReason::Failed, error)
            }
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

/// Whether a package is installed, from a query run through the executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Present,
    Absent,
    /// The query failed or its answer could not be read. Before an apply
    /// this counts as present (the undo leaves the package alone); for
    /// `packages.present` it fails the check.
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

/// The ordered work of one package diff.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// go; the runner must run in the same one.
    ///
    /// # Errors
    /// An entry the T08-2 rules refuse (the diff may not come from
    /// validated manifests), a name twice, an apt install with a version
    /// (the channel installs by name), `pkg` or `other`, too many apt
    /// names for one run, or a relative home.
    pub fn new(diff: &PackageDiff, approval: Approval, home: &Path) -> Result<Self, PlanError> {
        Self::validate(diff)?;
        if !home.is_absolute() || home.to_str().is_none() {
            return Err(PlanError::Home);
        }
        let list = |entries: &[(PackageManager, PackageEntry)], rank: fn(PackageManager) -> u8| {
            let mut out: Vec<Package> = entries.iter().map(|(m, e)| Package::new(*m, e)).collect();
            out.sort_by_key(|p| rank(p.manager));
            out
        };
        Ok(Self {
            approval,
            home: home.to_owned(),
            installs: list(&diff.install, install_rank),
            removes: list(&diff.remove, remove_rank),
            replaced: list(&diff.replaced, install_rank),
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

    async fn probe<R: PackageRunner>(&self, p: &Package, runner: &R) -> Presence {
        let outcome = runner
            .exec(&ExecJob {
                argv: argv::query(p, &self.home),
                purpose: Purpose::Query,
            })
            .await;
        argv::presence(p, &outcome)
    }
}

/// What a package was before the apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    pub package: Package,
    pub presence: Presence,
}

/// One step and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    pub step: Step,
    pub outcome: RunOutcome,
}

/// What an apply did, for the audit record, the change's result and its
/// undo. Serializable, so T08-8 can journal it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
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
}

impl ApplyReport {
    #[must_use]
    pub const fn ok(&self) -> bool {
        self.failure.is_none()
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

/// Run a plan (T08 §4.8 step 4): probe each package to install, then run
/// the steps in order and stop at the first failure. An empty plan runs
/// nothing.
pub async fn apply<R: PackageRunner>(plan: &PackagePlan, runner: &R) -> ApplyReport {
    let mut report = ApplyReport::default();
    if plan.is_empty() {
        return report;
    }
    // Before any step: what an earlier step pulls in as a dependency was
    // not there before this apply either.
    for package in &plan.installs {
        let presence = plan.probe(package, runner).await;
        report.found.push(Found {
            package: package.clone(),
            presence,
        });
    }
    let mut steps = plan.steps().into_iter();
    while let Some(step) = steps.next() {
        let outcome = run(runner, &step, || plan.apt_diff()).await;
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
    }
    report
}

/// One uninstall of an undo that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoFailure {
    pub package: Package,
    pub step: Step,
    pub failure: RunFailure,
    pub outcome: RunOutcome,
}

/// What an undo did, for the audit record and the operator prompt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
/// and go on past every failure. Only packages of `plan`'s install list
/// that the apply found absent, did not declare before and installed are
/// ever removed, whatever else `report` says.
pub async fn undo<R: PackageRunner>(
    plan: &PackagePlan,
    report: &ApplyReport,
    runner: &R,
) -> UndoReport {
    let mut out = UndoReport::default();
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
                approved: AptDiff {
                    install: Vec::new(),
                    remove: names.clone(),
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
        .map(|r| r.step.packages())
        .unwrap_or_default();
    out
}

/// The result of `packages.present`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

/// `packages.present` (T08 §4.8): each package the plan installs can be
/// queried, through the executor (`dpkg-query`, `npm ls`, `pip show`,
/// `cargo install --list`).
pub async fn check_present<R: PackageRunner>(plan: &PackagePlan, runner: &R) -> PresentCheck {
    let mut check = PresentCheck::default();
    for package in &plan.installs {
        let presence = plan.probe(package, runner).await;
        if presence != Presence::Present {
            check.missing.push(Found {
                package: package.clone(),
                presence,
            });
        }
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;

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
