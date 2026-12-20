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
//!   step. Without the egress proxy (T06-11; `ExecConfig.egress`, which
//!   boot sets from the model gateway's listener, #400) the executor turns
//!   an installing apt run away as closed, so it is deferred the same way.
//! - **npm, pip and cargo installs** need the allowlist network, which only
//!   the egress proxy gives. Without it a plan that installs any of them
//!   fails before anything runs, saying so, rather than in the middle with
//!   a network error (V11 refuses such a change at proposal already);
//!   removals and queries run offline.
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
    ApplyReport, Approval, AptChannel, ExecRunner, Found, PackagePlan, RunnerConfig,
    apply_recorded, check_present, owned_after, undo,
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
        channel_from(self.exec.privileged_executor(), self.proxy, withdrawn)
    }

    fn home(&self) -> PathBuf {
        crate::executor::tool_home(&self.paths)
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

    /// The store's oldest generation, if any.
    fn oldest(&self) -> Result<Option<u64>, String> {
        let store = andromeda_harness::store::GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| e.to_string())?;
        Ok(store
            .list()
            .map_err(|e| e.to_string())?
            .first()
            .map(|g| g.get()))
    }

    /// The apt packages owned in `generation`: the record of the nearest
    /// generation at or before it (a generation no package step ran for
    /// inherits its predecessor's; a discarded one's record was forgotten
    /// when its run was undone). None recorded is none owned: an apt
    /// removal is then left installed, the safe side.
    fn owned_in(&self, generation: GenerationId) -> Result<BTreeSet<String>, String> {
        let owned = read_owned(&self.owned_path())?;
        Ok(owned_at(&owned, generation.get()))
    }

    /// Forget `generation`'s record: its package run is being undone
    /// because T08-8 discards it (a failure in steps 5-7, or recovery of an
    /// interrupted apply), and generation numbers are never reused (#380
    /// review). Retention pruning (T08-15) never comes here, so a later
    /// generation's inherited set survives it.
    fn forget(&self, generation: GenerationId) -> Result<(), String> {
        let path = self.owned_path();
        let mut owned = read_owned(&path)?;
        if owned.generations.remove(&generation.get()).is_none() {
            return Ok(());
        }
        write_owned(&path, &owned)
    }

    fn keep_owned(&self, generation: GenerationId, names: BTreeSet<String>) -> Result<(), String> {
        let path = self.owned_path();
        let mut owned = read_owned(&path)?;
        owned.v = OWNED_VERSION;
        // Records older than the store's oldest generation go, except the
        // newest of them, which later generations may still inherit.
        if let Some(oldest) = self.oldest()? {
            prune(&mut owned, oldest);
        }
        owned.generations.insert(generation.get(), names);
        write_owned(&path, &owned)
    }

    fn current(&self) -> Result<GenerationId, String> {
        GenerationStore::open(&self.paths.generations_dir())
            .and_then(|store| store.pointers())
            .map_err(|e| e.to_string())?
            .current
            .ok_or_else(|| "no current generation".to_owned())
    }
}

/// The apt channel from what the executor reports: withdrawn after an
/// integrity failure is [`AptChannel::Withdrawn`] whatever else holds, so
/// the apply fails at its first apt step rather than deferring it to a
/// start that would not run it either (#380 review); otherwise available
/// only with the root executor and the egress proxy, closed (deferred to
/// the next start) without either.
const fn channel_from(privileged: bool, proxy: bool, withdrawn: bool) -> AptChannel {
    if withdrawn {
        AptChannel::Withdrawn
    } else if privileged && proxy {
        AptChannel::Available
    } else {
        AptChannel::Closed
    }
}

/// The owned set for `generation`: the record of the nearest generation at
/// or before it; none is none owned.
fn owned_at(owned: &Owned, generation: u64) -> BTreeSet<String> {
    owned
        .generations
        .range(..=generation)
        .next_back()
        .map(|(_, names)| names.clone())
        .unwrap_or_default()
}

/// Drop the records of generations older than `oldest` (pruned from the
/// store), except the newest of them: a generation from `oldest` on with no
/// record of its own inherits it.
fn prune(owned: &mut Owned, oldest: u64) {
    let below: Vec<u64> = owned.generations.range(..oldest).map(|(g, _)| *g).collect();
    if let Some((_, older)) = below.split_last() {
        for g in older {
            owned.generations.remove(g);
        }
    }
}

/// Write the record, 0600 in the kernel's 0700 directory.
fn write_owned(path: &Path, owned: &Owned) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(owned).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        crate::boot::create_dirs(dir, 0o700).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    crate::boot::write_private(path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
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
                "npm, pip and cargo installs need the egress proxy (T06-11), which is not \
                 running here: nothing was run",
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
        // The generation is being discarded: its record goes first, whatever
        // the undo leaves (#380 review).
        self.forget(generation)
            .map_err(|e| format!("the owned apt packages: {e}"))?;
        let runner = ExecRunner::new(&self.exec, self.config());
        let undone = self.runtime.block_on(undo(&report, &runner));
        // Left for the operator: the uncertain ones, and those whose
        // uninstall failed.
        let mut left: Vec<String> = undone.uncertain.iter().map(|p| p.name.clone()).collect();
        left.extend(undone.failed.iter().map(|f| f.package.name.clone()));
        Ok(left)
    }
}

impl crate::activation::PresentProbe for ExecPackages {
    /// T08-10's `check_present` over a plan of the added packages alone
    /// (the activation's list already leaves out apt deferred to the next
    /// start): each is queried through the executor (`dpkg-query`,
    /// `npm ls`, `pip show`, `cargo install --list`).
    fn present<'a>(
        &'a self,
        added: &'a [(PackageManager, andromeda_harness::PackageEntry)],
    ) -> crate::reload::PortFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let diff = PackageDiff {
                install: added.to_vec(),
                ..PackageDiff::default()
            };
            // Only queried: the approval and the owned set name nothing.
            let plan = PackagePlan::new(
                &diff,
                Approval {
                    change: ChangeId::new(),
                    generation: self.context.snapshot().generation,
                },
                &self.home(),
                &BTreeSet::new(),
            )
            .map_err(|e| e.to_string())?;
            let report = ApplyReport {
                plan: Some(plan),
                ..ApplyReport::default()
            };
            let runner = ExecRunner::new(&self.exec, self.config());
            let check = check_present(&report, &runner).await;
            if check.ok() {
                return Ok(());
            }
            let missing: Vec<String> = check.missing.iter().map(not_installed).collect();
            Err(format!("not installed: {}", missing.join(", ")))
        })
    }
}

/// One package `packages.present` did not find, as its failure lists it:
/// `manager:name (Presence)`, and how the query ended when it could not
/// tell (release item 57).
fn not_installed(f: &Found) -> String {
    format!(
        "{}:{} ({:?}{})",
        serde_json::to_value(f.package.manager)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
        f.package.name,
        f.presence,
        f.why
            .as_deref()
            .map(|why| format!(": {why}"))
            .unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use andromeda_harness::package_apply::Presence;

    /// The failure's wording for each package (#493 review): an absent one
    /// as before, one the query could not tell with how it ended.
    #[test]
    fn a_missing_package_is_listed_with_why() {
        let found = |presence, why: Option<&str>| Found {
            package: andromeda_harness::package_apply::Package {
                manager: PackageManager::Apt,
                name: "hello".to_owned(),
                version: None,
                global: false,
            },
            presence,
            why: why.map(str::to_owned),
        };
        assert_eq!(
            not_installed(&found(Presence::Absent, None)),
            "apt:hello (Absent)"
        );
        assert_eq!(
            not_installed(&found(
                Presence::Unknown,
                Some("exited, exit 125, error spawn_failed (chdir: x)")
            )),
            "apt:hello (Unknown: exited, exit 125, error spawn_failed (chdir: x))"
        );
    }

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|n| (*n).to_owned()).collect()
    }

    fn record(entries: &[(u64, &[&str])]) -> Owned {
        Owned {
            v: OWNED_VERSION,
            generations: entries.iter().map(|(g, n)| (*g, names(n))).collect(),
        }
    }

    /// A generation no package step ran for inherits the nearest earlier
    /// record; none is none owned.
    #[test]
    fn a_generation_inherits_the_nearest_earlier_record() {
        let owned = record(&[(1, &["a"]), (3, &["a", "x"])]);
        assert_eq!(owned_at(&owned, 2), names(&["a"]));
        assert_eq!(owned_at(&owned, 5), names(&["a", "x"]));
        assert!(owned_at(&record(&[(4, &["a"])]), 3).is_empty());
    }

    /// Retention pruning removes old generations from the store: records
    /// below the oldest go, but the newest of them stays, since a later
    /// generation without a record of its own inherits it (#380 review).
    #[test]
    fn pruning_keeps_what_later_generations_inherit() {
        let mut owned = record(&[(1, &["a"]), (2, &["b"]), (5, &["c"])]);
        prune(&mut owned, 4);
        assert_eq!(
            owned.generations.keys().copied().collect::<Vec<_>>(),
            [2, 5]
        );
        assert_eq!(owned_at(&owned, 4), names(&["b"]));
        let mut owned = record(&[(5, &["c"])]);
        prune(&mut owned, 4);
        assert_eq!(owned.generations.len(), 1);
    }

    /// A withdrawn channel is reported as withdrawn, never as closed (which
    /// would defer the apt steps and let the change apply): with or without
    /// the root executor and the proxy.
    #[test]
    fn a_withdrawn_channel_is_withdrawn() {
        for privileged in [false, true] {
            for proxy in [false, true] {
                assert_eq!(
                    channel_from(privileged, proxy, true),
                    AptChannel::Withdrawn,
                    "{privileged} {proxy}"
                );
            }
        }
        assert_eq!(channel_from(true, true, false), AptChannel::Available);
        assert_eq!(channel_from(true, false, false), AptChannel::Closed);
        assert_eq!(channel_from(false, true, false), AptChannel::Closed);
    }
}
