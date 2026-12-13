//! T08-10's package step in `andromedad` (T08 §4.8 step 4, T06 §4.4.3):
//! the [`PackageStep`] T08-8 runs when a change (or a rollback) changes
//! `packages.toml`, over the kernel's executor service.
//!
//! - **The run**: the plan ([`PackagePlan::new`]) from the diff, the
//!   tool account's home and the apt packages Andromeda owns in the
//!   generation current now; then T08-10's [`apply_recorded`] through
//!   [`ExecRunner`], every report recorded into the apply's journal as it
//!   goes. After a run that did not fail, the apt packages the new
//!   generation owns ([`owned_after`]) are kept with it ([`OWNED_FILE`]).
//! - **The apt channel** (T06 §4.4.3): when the root channel is closed or
//!   not available, apt steps are deferred to the next start, where
//!   `andromeda-init --apply-apt` installs them, and the npm, pip and cargo
//!   steps still run; a withdrawn channel fails the apply at its first apt
//!   step. Without the egress proxy (T06-11; `ExecConfig.egress` is `None`
//!   in this build) the executor turns an installing apt run away as
//!   closed, so it is deferred the same way.
//! - **npm, pip and cargo installs** need the allowlist network, which only
//!   the egress proxy gives. Until it runs, a plan that installs any of
//!   them fails before anything runs, saying so, rather than in the middle
//!   with a network error; removals and queries run offline.
//! - **The undo** reads the run back ([`ApplyReport`]), checks it names the
//!   same change and generation, and runs T08-10's [`undo`]: only packages
//!   the run newly installed are removed; the uncertain ones are returned
//!   for the operator.
//!
//! T08-8 calls the step from its blocking thread (`spawn_blocking`), so the
//! async runner is driven with the runtime's handle there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use andromeda_core::PackageManager;
use andromeda_core::{ChangeId, ExecLimits, GenerationId, Paths};
use andromeda_executor::ExecService;
use andromeda_executor::service::PackageEgress;
use andromeda_harness::PackageDiff;
use andromeda_harness::apply::{PackageFailure, PackageRun, PackageStep};
use andromeda_harness::package_apply::{
    ApplyReport, Approval, AptChannel, ExecRunner, PackagePlan, RunnerConfig, apply_recorded,
    owned_after, undo,
};
use andromeda_harness::store::GenerationStore;
use andromeda_runtime::sessions::KernelContext as _;
use serde::{Deserialize, Serialize};

use crate::kernel::BootContext;

/// Where the apt packages each generation owns are kept, under
/// `kernel/packages/` (T08 §4.8: "kept with the new generation").
pub const OWNED_FILE: &str = "owned-apt.json";

/// One install (npm, pip, cargo) or apt run, and the apt channel's.
pub const INSTALL_WALL_SECONDS: u32 = 900;
/// Uninstalls and queries (offline).
pub const QUICK_WALL_SECONDS: u32 = 60;
/// Output kept of one run.
pub const OUTPUT_BYTES: u64 = 1 << 20;

/// The apt packages Andromeda owns, by generation (T08-10 §"只卸 Andromeda
/// 装的 apt 包").
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owned {
    v: u8,
    generations: BTreeMap<u64, BTreeSet<String>>,
}

const OWNED_VERSION: u8 = 1;

/// The package step over the kernel's executor (see the module).
pub struct ExecPackages {
    exec: Arc<ExecService>,
    paths: Paths,
    context: Arc<BootContext>,
    /// Whether the egress proxy runs (T06-11): not in this build.
    proxy: bool,
    runtime: tokio::runtime::Handle,
}

impl ExecPackages {
    /// From an async context (startup): the runner is driven with its
    /// runtime.
    #[must_use]
    pub fn new(
        exec: Arc<ExecService>,
        paths: Paths,
        context: Arc<BootContext>,
        proxy: bool,
    ) -> Self {
        Self {
            exec,
            paths,
            context,
            proxy,
            runtime: tokio::runtime::Handle::current(),
        }
    }

    /// Whether the root apt channel runs apt now ([`AptChannel`]).
    #[must_use]
    pub fn channel(&self) -> AptChannel {
        let withdrawn = self
            .exec
            .package_channel()
            .is_some_and(|report| report.withdrawn.is_some());
        if self.exec.privileged_executor() && self.proxy && !withdrawn {
            AptChannel::Available
        } else {
            AptChannel::Closed
        }
    }

    fn home(&self) -> PathBuf {
        // `ExecConfig.tool_home` (crate::executor::open).
        self.paths.workspace().join(".home")
    }

    fn config(&self) -> RunnerConfig {
        let limits = |wall_seconds| ExecLimits {
            wall_seconds,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
            output_bytes: OUTPUT_BYTES,
        };
        RunnerConfig {
            home: self.home(),
            install_limits: limits(INSTALL_WALL_SECONDS),
            quick_limits: limits(QUICK_WALL_SECONDS),
            apt_wall_seconds: INSTALL_WALL_SECONDS,
            egress: self.os_packages(),
        }
    }

    /// T02's `os_packages` entry of the generation in force.
    fn os_packages(&self) -> PackageEgress {
        let snapshot = self.context.snapshot();
        snapshot
            .rules
            .compiled()
            .egress
            .iter()
            .find(|e| e.id == "os_packages")
            .map_or(
                PackageEgress {
                    hosts: Vec::new(),
                    ports: Vec::new(),
                },
                |e| PackageEgress {
                    hosts: e.hosts.clone(),
                    ports: e.ports.clone().unwrap_or_default(),
                },
            )
    }

    fn owned_path(&self) -> PathBuf {
        self.paths.kernel_dir().join("packages").join(OWNED_FILE)
    }

    /// The apt packages owned in `generation`; none recorded (a generation
    /// before this record, or one no package step ran for) is none owned:
    /// an apt removal is then left installed, the safe side.
    fn owned_in(&self, generation: GenerationId) -> Result<BTreeSet<String>, String> {
        let owned = read_owned(&self.owned_path())?;
        Ok(owned
            .generations
            .range(..=generation.get())
            .next_back()
            .map(|(_, names)| names.clone())
            .unwrap_or_default())
    }

    fn keep_owned(&self, generation: GenerationId, names: BTreeSet<String>) -> Result<(), String> {
        let path = self.owned_path();
        let mut owned = read_owned(&path)?;
        owned.v = OWNED_VERSION;
        owned.generations.insert(generation.get(), names);
        let bytes = serde_json::to_vec_pretty(&owned).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            crate::boot::create_dirs(dir, 0o700).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        crate::boot::write_private(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn current(&self) -> Result<GenerationId, String> {
        GenerationStore::open(&self.paths.generations_dir())
            .and_then(|store| store.pointers())
            .map_err(|e| e.to_string())?
            .current
            .ok_or_else(|| "no current generation".to_owned())
    }
}

fn read_owned(path: &Path) -> Result<Owned, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let owned: Owned =
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            if owned.v != OWNED_VERSION {
                return Err(format!(
                    "{}: version {} is not {OWNED_VERSION}",
                    path.display(),
                    owned.v
                ));
            }
            Ok(owned)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Owned {
            v: OWNED_VERSION,
            ..Owned::default()
        }),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn failed(why: impl Into<String>, partial: Option<PackageRun>) -> PackageFailure {
    PackageFailure {
        why: why.into(),
        partial,
    }
}

impl PackageStep for ExecPackages {
    fn run(
        &self,
        change: &ChangeId,
        generation: GenerationId,
        diff: &PackageDiff,
        record: &mut dyn FnMut(&PackageRun) -> Result<(), String>,
    ) -> Result<PackageRun, PackageFailure> {
        let current = self.current().map_err(|e| failed(e, None))?;
        let owned = self.owned_in(current).map_err(|e| failed(e, None))?;
        let home = self.home();
        let plan = PackagePlan::new(
            diff,
            Approval {
                change: *change,
                generation,
            },
            &home,
            &owned,
        )
        .map_err(|e| failed(e.to_string(), None))?;
        let installs_online = plan
            .installs()
            .iter()
            .any(|p| p.manager != PackageManager::Apt);
        if installs_online && !self.proxy {
            return Err(failed(
                "npm, pip and cargo installs need the egress proxy (T06-11), which does not \
                 run in this build: nothing was run",
                None,
            ));
        }
        let runner = ExecRunner::new(&self.exec, self.config());
        let channel = self.channel();
        let report = self
            .runtime
            .block_on(apply_recorded(&plan, &runner, channel, |report| {
                let value = serde_json::to_value(report).map_err(|e| e.to_string())?;
                record(&PackageRun(value))
            }));
        let run =
            PackageRun(serde_json::to_value(&report).map_err(|e| failed(e.to_string(), None))?);
        if let Some(failure) = &report.failure {
            let why = failure.error.as_ref().map_or_else(
                || format!("{:?}", failure.reason),
                |e| format!("{:?}: {}", failure.reason, e.message),
            );
            return Err(failed(why, Some(run)));
        }
        // Kept with the new generation; not kept, the run is undone: an
        // apt package nobody knows is ours would never be removed.
        self.keep_owned(generation, owned_after(&owned, &report))
            .map_err(|e| failed(format!("the owned apt packages: {e}"), Some(run.clone())))?;
        Ok(run)
    }

    fn undo(
        &self,
        change: &ChangeId,
        generation: GenerationId,
        run: &PackageRun,
    ) -> Result<Vec<String>, String> {
        let report: ApplyReport = serde_json::from_value(run.0.clone())
            .map_err(|e| format!("the package report: {e}"))?;
        if let Some(plan) = &report.plan {
            let approval = plan.approval();
            if approval.change != *change || approval.generation != generation {
                return Err(format!(
                    "the package report is change {}'s generation {}, not {change}'s {generation}",
                    approval.change, approval.generation
                ));
            }
        }
        let runner = ExecRunner::new(&self.exec, self.config());
        let undone = self.runtime.block_on(undo(&report, &runner));
        // Left for the operator: the uncertain ones, and those whose
        // uninstall failed.
        let mut left: Vec<String> = undone.uncertain.iter().map(|p| p.name.clone()).collect();
        left.extend(undone.failed.iter().map(|f| f.package.name.clone()));
        Ok(left)
    }
}
