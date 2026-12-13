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
    check_present, owned_after, undo,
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

    /// Whether `generation` is still in the store: one whose apply failed
    /// after its package step is discarded, and its record with it (#380
    /// review: an apply's step 4 writes the record before the switch).
    /// Generation numbers are never reused.
    fn exists(&self, generation: u64) -> Result<bool, String> {
        let store = andromeda_harness::store::GenerationStore::open(&self.paths.generations_dir())
            .map_err(|e| e.to_string())?;
        let Ok(id) = GenerationId::new(generation) else {
            return Ok(false);
        };
        match store.meta(id) {
            Ok(_) => Ok(true),
            Err(andromeda_harness::store::StoreError::NotFound(_)) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The apt packages owned in `generation`: the record of the nearest
    /// generation at or before it that still exists (a generation no
    /// package step ran for inherits its predecessor's; a discarded one's
    /// record counts for nothing). None recorded is none owned: an apt
    /// removal is then left installed, the safe side.
    fn owned_in(&self, generation: GenerationId) -> Result<BTreeSet<String>, String> {
        let owned = read_owned(&self.owned_path())?;
        owned_at(&owned, generation.get(), &mut |g| self.exists(g))
    }

    fn keep_owned(&self, generation: GenerationId, names: BTreeSet<String>) -> Result<(), String> {
        let path = self.owned_path();
        let mut owned = read_owned(&path)?;
        owned.v = OWNED_VERSION;
        // Records of discarded generations go (never read again).
        prune(&mut owned, generation.get(), &mut |g| self.exists(g))?;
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
/// or before it that still `exists`; none is none owned.
fn owned_at(
    owned: &Owned,
    generation: u64,
    exists: &mut dyn FnMut(u64) -> Result<bool, String>,
) -> Result<BTreeSet<String>, String> {
    for (recorded, names) in owned.generations.range(..=generation).rev() {
        if exists(*recorded)? {
            return Ok(names.clone());
        }
    }
    Ok(BTreeSet::new())
}

/// Drop the records of generations that no longer exist, except `keep`'s.
fn prune(
    owned: &mut Owned,
    keep: u64,
    exists: &mut dyn FnMut(u64) -> Result<bool, String>,
) -> Result<(), String> {
    let mut gone = Vec::new();
    for recorded in owned.generations.keys() {
        if *recorded != keep && !exists(*recorded)? {
            gone.push(*recorded);
        }
    }
    for recorded in gone {
        owned.generations.remove(&recorded);
    }
    Ok(())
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
            let missing: Vec<String> = check
                .missing
                .iter()
                .map(|f| {
                    format!(
                        "{}:{} ({:?})",
                        serde_json::to_value(f.package.manager)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        f.package.name,
                        f.presence
                    )
                })
                .collect();
            Err(format!("not installed: {}", missing.join(", ")))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|n| (*n).to_owned()).collect()
    }

    fn record(entries: &[(u64, &[&str])]) -> Owned {
        Owned {
            v: OWNED_VERSION,
            generations: entries.iter().map(|(g, n)| (*g, names(n))).collect(),
        }
    }

    /// Generation 2's apply failed after its package step (its record was
    /// written at step 4, then 2 was discarded); generation 3 ran no
    /// package step. 3 inherits 1's record, not the discarded 2's (#380
    /// review): otherwise a later removal of `x` would uninstall a package
    /// Andromeda already removed and someone else provided since.
    #[test]
    fn a_discarded_generations_record_is_not_inherited() {
        let owned = record(&[(1, &["a"]), (2, &["a", "x"])]);
        let mut exists = |g: u64| Ok(g != 2);
        assert_eq!(owned_at(&owned, 3, &mut exists).unwrap(), names(&["a"]));
        assert_eq!(owned_at(&owned, 1, &mut exists).unwrap(), names(&["a"]));
        // A generation no package step ran for inherits its predecessor's.
        let mut all = |_: u64| Ok(true);
        assert_eq!(owned_at(&owned, 3, &mut all).unwrap(), names(&["a", "x"]));
        let mut none = |_: u64| Ok(false);
        assert!(owned_at(&owned, 3, &mut none).unwrap().is_empty());
    }

    /// `kernel/packages/owned-apt.json`'s format, locked: the record a
    /// later start reads to decide which apt removals are Andromeda's.
    #[test]
    fn the_owned_record_matches_its_golden() {
        let owned = record(&[(1, &[]), (3, &["jq", "ripgrep"])]);
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../tests/golden/owned_apt.json")).unwrap();
        assert_eq!(serde_json::to_value(&owned).unwrap(), golden);
        let back: Owned = serde_json::from_value(golden).unwrap();
        assert_eq!(back.generations.len(), 2);
        // Unknown fields are refused.
        assert!(serde_json::from_str::<Owned>(r#"{"v":1,"generations":{},"x":1}"#).is_err());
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

    /// Writing a record drops those of discarded generations, never the
    /// one being written; a store error is an error, not "gone".
    #[test]
    fn writing_a_record_drops_the_discarded_ones() {
        let mut owned = record(&[(1, &["a"]), (2, &["x"]), (3, &[])]);
        prune(&mut owned, 3, &mut |g| Ok(g == 1)).unwrap();
        assert_eq!(
            owned.generations.keys().copied().collect::<Vec<_>>(),
            [1, 3]
        );
        let mut owned = record(&[(1, &["a"])]);
        assert!(prune(&mut owned, 2, &mut |_| Err("unreadable".into())).is_err());
        assert_eq!(owned.generations.len(), 1);
    }
}
