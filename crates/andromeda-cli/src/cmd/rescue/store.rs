//! Rescue's steps on the capability store in direct mode (T10 §4.8; F07
//! §3.1, §3.8; T08 §4.10): `rollback (--last-good | --to <N>)`,
//! `reset-routes`, and `factory-reset --level harness` (a rollback to
//! generation 1) and `--level lisa`. They go through T08's offline entry
//! points (`andromeda_harness::apply::rescue`); no format is reimplemented.
//!
//! **As whom.** Under the volume lock, on a thread dropped to the kernel
//! account with the harness account's group as its one supplementary group
//! (`VolumeLock::as_owner_with_groups`): aligning and clearing the LISA tree
//! changes groups and removes `lisa`'s files. The entry points refuse to run
//! as root, and their checks against what `lisa` planted are never relaxed.
//! The group is the one `andromeda-init` gave `LISA_HOME`, read without
//! following a link.
//!
//! **In what order.** `rescue.invoked` first (T10 §4.8 rules; refused, or
//! `--without-audit`, as the other steps). Then the entry point. A rollback
//! over drifted LISA files (`drift_pending`) takes in the free skill text
//! (`adopt`, tainted: LISA wrote it) and puts protected content back
//! (`revert`), each recorded (`drift.adopted`, `drift.reverted`) and an
//! adoption acknowledged, then runs once more (T08 §4.10). A new generation
//! is recorded (`generation.rolled_back`, `generation.activated`) before its
//! journal is acknowledged: when the record cannot be written the journal
//! stays, the store takes no other activation, and the next start records
//! it (marked `recovered`).
//!
//! **What it leaves.** No package step runs, and nothing verifies the new
//! generation now or at the next start (T08 §4.10): both are said. An
//! interrupted apply (`recovery_pending`) is not recovered here: the next
//! start of andromedad recovers it. Run again after it completed, a rollback
//! or a reset has nothing to do and says so (F07 §6).

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId, Principal};
use andromeda_harness::apply::{self, Applied, ApplyError, ApplyLayout, Found, Groups};
use andromeda_harness::store::GenerationStore;
use andromeda_runtime::audit_offline::{OfflineAudit, VolumeLock};
use andromeda_runtime::{AuditEvent, AuditSettings, OnBrokenChain};
use chrono::Utc;
use serde_json::{Value, json};

use super::{direct, failed, reset};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// Where `rescue rollback` goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    /// `generations/good`.
    LastGood,
    To(GenerationId),
}

/// The store steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// `rescue rollback`.
    Rollback(Target),
    /// `factory-reset --level harness`: a rollback to generation 1.
    FactoryHarness,
    ResetRoutes,
    /// `factory-reset --level lisa`.
    ClearLisa,
}

impl Step {
    fn action(self) -> &'static str {
        match self {
            Self::Rollback(_) => "rollback",
            Self::FactoryHarness | Self::ClearLisa => "factory_reset",
            Self::ResetRoutes => "reset_routes",
        }
    }
}

/// What the step came to.
enum Outcome {
    RolledBack {
        generation: u64,
        to: u64,
    },
    RoutesReset {
        generation: u64,
    },
    Nothing,
    /// `--level lisa`: what T08 removed or moved aside, and the kernel
    /// account's directories it may have moved something aside in.
    Cleared {
        removed: Vec<String>,
        dirs: Vec<PathBuf>,
    },
}

fn store_failed(output: Output, error: &ApplyError) -> CliError {
    let message = match error.code() {
        "recovery_pending" => RescueMsg::StoreRecoveryPending,
        code => RescueMsg::StoreRefused {
            code: code.to_owned(),
            error: sanitize_line(&error.to_string()),
        },
    };
    failed(output, exit::RUNTIME, message)
}

fn io_failed(output: Output, error: &dyn std::fmt::Display) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::StoreRefused {
            code: "io".to_owned(),
            error: sanitize_line(&error.to_string()),
        },
    )
}

/// The groups the LISA domain's files get, as `andromeda-init` gave the
/// volume: `kernel/`'s and `LISA_HOME`'s, neither through a link.
fn groups(lock: &VolumeLock) -> std::io::Result<Groups> {
    let gid = |path: &std::path::Path| {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_dir() {
            Ok(meta.gid())
        } else {
            Err(std::io::Error::other(format!(
                "{} is not a directory",
                path.display()
            )))
        }
    };
    let paths = lock.paths();
    Ok(Groups {
        kernel: gid(&paths.kernel_dir())?,
        harness: gid(&paths.lisa_home())?,
    })
}

/// `f` as the kernel account with the harness group as its one
/// supplementary group (`VolumeLock::as_owner_with_groups`).
fn as_owner<T: Send>(
    output: Output,
    lock: &VolumeLock,
    groups: Groups,
    f: impl FnOnce() -> Result<T, CliError> + Send,
) -> Result<T, CliError> {
    lock.as_owner_with_groups(&[groups.harness], f)
        .map_err(|e| io_failed(output, &e))?
}

/// `rescue rollback`, `reset-routes`, `factory-reset --level harness|lisa`
/// in direct mode, under `lock`.
pub(super) fn run(
    output: Output,
    lock: &VolumeLock,
    step: Step,
    invoked: direct::Invoked,
    yes: bool,
) -> Result<(), CliError> {
    let groups = groups(lock).map_err(|e| io_failed(output, &e))?;
    // What will happen, then the question (F07 §3.8's confirmations); the
    // target is read once, here.
    let target = as_owner(output, lock, groups, || {
        let store = open(output, lock)?;
        let pointers = store.pointers().map_err(|e| io_failed(output, &e))?;
        let current = pointers.current.map(GenerationId::get);
        let (prompt, word, target) = match step {
            Step::Rollback(wanted) => {
                let to = match wanted {
                    Target::To(to) => to,
                    Target::LastGood => pointers
                        .good
                        .ok_or_else(|| failed(output, exit::CONFLICT, RescueMsg::NoGood))?,
                };
                // Before the question names it (#373 review).
                if !store
                    .list()
                    .map_err(|e| io_failed(output, &e))?
                    .contains(&to)
                {
                    return Err(failed(
                        output,
                        exit::NOT_FOUND,
                        RescueMsg::GenerationUnknown {
                            generation: to.get(),
                        },
                    ));
                }
                let prompt = RescueMsg::RollbackPrompt {
                    current,
                    to: to.get(),
                };
                (prompt, "y", Some(to))
            }
            Step::FactoryHarness => {
                let first = GenerationId::new(1).map_err(|e| io_failed(output, &e))?;
                (RescueMsg::ResetHarnessPrompt, "y", Some(first))
            }
            Step::ResetRoutes => (RescueMsg::ResetRoutesPrompt { current }, "y", None),
            Step::ClearLisa => {
                let layout = ApplyLayout::of(lock.paths(), groups);
                let kept = apply::tracked_lisa_paths(&store, &layout)
                    .map_err(|e| store_failed(output, &e))?;
                (RescueMsg::LisaPrompt { kept: kept.len() }, "lisa", None)
            }
        };
        if reset::confirmed(output, prompt, word, yes)? {
            Ok(target)
        } else {
            Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled))
        }
    })?;
    let (outcome, safe_mode) = as_owner(output, lock, groups, || {
        step_as_owner(output, lock, step, target, invoked, groups)
    })?;
    // `lisa`'s own directories T08 moved aside: removed here, as root by
    // descriptor (#373 review). Not on the kernel account's thread.
    let parked = match &outcome {
        Outcome::Cleared { dirs, .. } => {
            Some(reset::remove_parked(&lock.paths().lisa_home(), dirs))
        }
        _ => None,
    };
    tell(output, step, &outcome, parked.as_ref(), safe_mode)
}

fn open(output: Output, lock: &VolumeLock) -> Result<GenerationStore, CliError> {
    GenerationStore::open(&lock.paths().generations_dir()).map_err(|e| io_failed(output, &e))
}

/// The step itself, as the kernel account with the harness group; with
/// whether safe mode is still on (`kernel/safe-mode`).
fn step_as_owner(
    output: Output,
    lock: &VolumeLock,
    step: Step,
    target: Option<GenerationId>,
    invoked: direct::Invoked,
    groups: Groups,
) -> Result<(Outcome, bool), CliError> {
    let extra = match step {
        Step::Rollback(_) => json!({"to": target}),
        Step::FactoryHarness => json!({"level": "harness", "to": target}),
        Step::ClearLisa => json!({"level": "lisa"}),
        Step::ResetRoutes => json!({}),
    };
    direct::audited_with(output, lock, step.action(), invoked, &extra)?;
    let store = open(output, lock)?;
    let layout = ApplyLayout::of(lock.paths(), groups);
    let outcome = match (step, target) {
        (Step::Rollback(_) | Step::FactoryHarness, Some(to)) => {
            rollback(output, lock, &store, &layout, to)?
        }
        (Step::ResetRoutes, _) => match apply::reset_routes(&store, &layout, Utc::now()) {
            Ok(applied) => {
                let generation = applied.generation.get();
                activated(output, lock, &layout, &applied)?;
                Outcome::RoutesReset { generation }
            }
            Err(error) if error.code() == "nothing_to_reset" => Outcome::Nothing,
            Err(error) => return Err(store_failed(output, &error)),
        },
        (Step::ClearLisa, _) => {
            let removed = apply::clear_untracked_lisa(&store, &layout)
                .map_err(|e| store_failed(output, &e))?;
            let tracked =
                apply::tracked_lisa_paths(&store, &layout).map_err(|e| store_failed(output, &e))?;
            Outcome::Cleared {
                removed,
                dirs: ways_to(&tracked, &lock.paths().lisa_home()),
            }
        }
        // A rollback's target is read before it is confirmed.
        (Step::Rollback(_) | Step::FactoryHarness, None) => {
            return Err(failed(output, exit::RUNTIME, RescueMsg::NoGood));
        }
    };
    let safe_mode = std::fs::symlink_metadata(lock.paths().safe_mode_file()).is_ok();
    Ok((outcome, safe_mode))
}

/// The directories on the way to `tracked` (relative to `lisa_home`), and
/// `skills/` and `plugins/`, which `clear_untracked_lisa` keeps as
/// directories even when nothing in them is tracked: the kernel account's,
/// where T08 can have moved something aside.
fn ways_to(tracked: &[PathBuf], lisa_home: &Path) -> Vec<PathBuf> {
    let mut dirs: std::collections::BTreeSet<PathBuf> =
        ["skills", "plugins"].iter().map(PathBuf::from).collect();
    for path in tracked {
        let path = path.strip_prefix(lisa_home).unwrap_or(path);
        for dir in path.ancestors().skip(1) {
            if !dir.as_os_str().is_empty() {
                dirs.insert(dir.to_path_buf());
            }
        }
    }
    dirs.into_iter().collect()
}

/// A rollback; over drifted LISA files, the drift settled first and the
/// rollback asked once more (T08 §4.10).
fn rollback(
    output: Output,
    lock: &VolumeLock,
    store: &GenerationStore,
    layout: &ApplyLayout,
    to: GenerationId,
) -> Result<Outcome, CliError> {
    let mut settled = false;
    loop {
        match apply::rollback_leaving_packages(store, layout, to, Utc::now()) {
            Ok(applied) => {
                let generation = applied.generation.get();
                record_then_acknowledge(
                    output,
                    lock,
                    layout,
                    Record {
                        kind: "generation.rolled_back",
                        summary: format!(
                            "generation {generation} is generation {to} again (rescue)"
                        ),
                        generation: applied.generation,
                        change: Some(applied.change),
                        data: json!({
                            "generation": applied.generation,
                            "previous": applied.previous,
                            "to": to,
                            "proposer": "operator",
                            "reason": "rescue",
                            // What earlier package steps installed stays;
                            // direct mode cannot say what that is.
                            "packages_left": null,
                            "verified": false,
                            "warnings": applied.warnings,
                        }),
                    },
                    &applied.change,
                )?;
                return Ok(Outcome::RolledBack {
                    generation,
                    to: to.get(),
                });
            }
            Err(error) if error.code() == "nothing_to_roll_back" => return Ok(Outcome::Nothing),
            Err(error) if error.code() == "drift_pending" && !settled => {
                settle_drift(output, lock, store, layout)?;
                settled = true;
            }
            Err(error) => return Err(store_failed(output, &error)),
        }
    }
}

/// What LISA changed outside the pipeline, before a rollback can go over
/// it, in T08 §4.9's order: protected content put back first, each path
/// recorded as `drift.reverted`; only when nothing is left unreverted, the
/// free skill text taken in (tainted: LISA wrote it), recorded as
/// `drift.adopted` and its journal acknowledged (#373 review: adopting
/// first could leave a tainted drift generation current when a revert then
/// fails).
fn settle_drift(
    output: Output,
    lock: &VolumeLock,
    store: &GenerationStore,
    layout: &ApplyLayout,
) -> Result<(), CliError> {
    let drift = apply::scan(store, layout).map_err(|e| store_failed(output, &e))?;
    if !drift.protected.is_empty() {
        revert_protected(output, lock, store, layout, &drift)?;
    }
    if !drift.free.is_empty()
        && let Some(adopted) = apply::adopt(store, layout, &drift.free, true, Utc::now())
            .map_err(|e| store_failed(output, &e))?
    {
        let generation = adopted.applied.generation;
        record_then_acknowledge(
            output,
            lock,
            layout,
            Record {
                kind: "drift.adopted",
                summary: format!("generation {generation} takes in LISA's skill text (rescue)"),
                generation,
                change: None,
                data: json!({
                    "generation": generation,
                    "previous": adopted.applied.previous,
                    "paths": adopted.paths,
                    "tainted": true,
                }),
            },
            &adopted.applied.change,
        )?;
        output.line(&Msg::Rescue(RescueMsg::DriftAdopted {
            generation: generation.get(),
            count: adopted.paths.len(),
        }))?;
    }
    Ok(())
}

/// The protected half of [`settle_drift`]: every path put back or not is
/// recorded as `drift.reverted`; one not put back stops the rollback.
fn revert_protected(
    output: Output,
    lock: &VolumeLock,
    store: &GenerationStore,
    layout: &ApplyLayout,
    drift: &apply::Drift,
) -> Result<(), CliError> {
    let reverts =
        apply::revert(store, layout, &drift.protected).map_err(|e| store_failed(output, &e))?;
    let current = drift.generation;
    for reverted in &reverts.reverted {
        append(
            lock,
            Record {
                kind: "drift.reverted",
                summary: format!(
                    "{} put back to generation {current} (rescue)",
                    reverted.path
                ),
                generation: current,
                change: None,
                data: json!({
                    "generation": current,
                    "path": reverted.path,
                    "found": found(&reverted.found),
                    "restored": reverted.restored,
                    "metadata_only": reverted.metadata_only,
                    "reason": reverted.reason,
                }),
            },
        )
        .map_err(|error| {
            failed(
                output,
                exit::RUNTIME,
                RescueMsg::DriftNotRecorded {
                    error: sanitize_line(&error),
                },
            )
        })?;
    }
    // A path that could not be put back is recorded too (T08 §4.9,
    // #373 re-review): `restored: false` and why.
    for (path, error) in &reverts.failed {
        append(
            lock,
            Record {
                kind: "drift.reverted",
                summary: format!("{path} could not be put back to generation {current} (rescue)"),
                generation: current,
                change: None,
                data: json!({
                    "generation": current,
                    "path": path,
                    "restored": false,
                    "error": error.to_string(),
                    "code": error.code(),
                }),
            },
        )
        .map_err(|error| {
            failed(
                output,
                exit::RUNTIME,
                RescueMsg::DriftNotRecorded {
                    error: sanitize_line(&error),
                },
            )
        })?;
    }
    output.line(&Msg::Rescue(RescueMsg::DriftReverted {
        count: reverts.reverted.len(),
    }))?;
    if let Some((path, error)) = reverts.failed.first() {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::DriftUnreverted {
                path: sanitize_line(path),
                error: sanitize_line(&error.to_string()),
                more: reverts.failed.len() - 1,
            },
        ));
    }
    Ok(())
}

/// What sat on a reverted path, for its `drift.reverted` record: never the
/// content `lisa` planted, only its kind, mode, size and names (as T08's
/// own `Debug` shows it).
fn found(found: &Found) -> Value {
    match found {
        Found::Absent => json!({"kind": "absent"}),
        Found::File {
            mode, size, links, ..
        } => json!({"kind": "file", "mode": format!("{mode:o}"), "size": size, "links": links}),
        Found::Link { target } => json!({"kind": "link", "target": target}),
        Found::Directory => json!({"kind": "directory"}),
        Found::Other => json!({"kind": "other"}),
    }
}

/// A new generation that is not a rollback (`reset-routes`): recorded as
/// activated, then acknowledged.
fn activated(
    output: Output,
    lock: &VolumeLock,
    layout: &ApplyLayout,
    applied: &Applied,
) -> Result<(), CliError> {
    let generation = applied.generation;
    record_then_acknowledge(
        output,
        lock,
        layout,
        Record {
            kind: "generation.activated",
            summary: format!(
                "generation {generation}: the model routes back to the factory's (rescue)"
            ),
            generation,
            change: Some(applied.change),
            data: json!({
                "generation": generation,
                "previous": applied.previous,
                "proposer": "operator",
                "reason": "rescue_reset_routes",
                // Direct mode verifies nothing (T08 §4.10).
                "verified": false,
                "warnings": applied.warnings,
            }),
        },
        &applied.change,
    )
}

/// One record of the step.
struct Record {
    kind: &'static str,
    summary: String,
    generation: GenerationId,
    change: Option<ChangeId>,
    data: Value,
}

/// Appended and synced through T03-15's offline log, as the kernel account.
fn append(lock: &VolumeLock, record: Record) -> Result<(), String> {
    let now = Utc::now();
    let settings = AuditSettings {
        on_broken_chain: OnBrokenChain::Refuse,
        ..AuditSettings::default()
    };
    let mut audit = OfflineAudit::open(lock, &settings, now).map_err(|e| e.to_string())?;
    let mut event = AuditEvent::new(record.kind, Principal::Operator, record.summary);
    event.generation = Some(record.generation);
    event.change = record.change;
    event.data = record.data;
    audit
        .append(event, now)
        .map(drop)
        .map_err(|e| e.to_string())
}

/// The record first, then the journal acknowledged: when the record cannot
/// be written the journal stays, and the next start records it.
fn record_then_acknowledge(
    output: Output,
    lock: &VolumeLock,
    layout: &ApplyLayout,
    record: Record,
    change: &ChangeId,
) -> Result<(), CliError> {
    append(lock, record).map_err(|error| {
        failed(
            output,
            exit::RUNTIME,
            RescueMsg::NotRecorded {
                error: sanitize_line(&error),
            },
        )
    })?;
    apply::acknowledge(layout, change).map_err(|e| store_failed(output, &e))
}

fn tell(
    output: Output,
    step: Step,
    outcome: &Outcome,
    parked: Option<&reset::Parked>,
    safe_mode: bool,
) -> Result<(), CliError> {
    let line = |message: RescueMsg| output.line(&Msg::Rescue(message));
    let made = matches!(
        outcome,
        Outcome::RolledBack { .. } | Outcome::RoutesReset { .. }
    );
    match outcome {
        Outcome::RolledBack { generation, to } => {
            line(RescueMsg::RolledBack {
                generation: *generation,
                to: *to,
            })?;
            line(RescueMsg::StoreLeaves)?;
        }
        Outcome::RoutesReset { generation } => {
            line(RescueMsg::RoutesReset {
                generation: *generation,
            })?;
            line(RescueMsg::StoreLeaves)?;
        }
        Outcome::Nothing => line(match step {
            Step::ResetRoutes => RescueMsg::RoutesAlready,
            _ => RescueMsg::RollbackAlready,
        })?,
        Outcome::Cleared { removed, .. } => {
            let left = parked.map_or(&[][..], |p| p.left.as_slice());
            if !left.is_empty() {
                // Not "removed": what stays is said, and the exit is 1
                // (#373 review; ADR 0007).
                for (path, why) in left {
                    line(RescueMsg::LisaLeft {
                        path: sanitize_line(&path.display().to_string()),
                        why: sanitize_line(why),
                    })?;
                }
                return Err(failed(
                    output,
                    exit::RUNTIME,
                    RescueMsg::LisaNotCleared { left: left.len() },
                ));
            }
            for path in removed {
                line(RescueMsg::LisaRemoved {
                    path: sanitize_line(path),
                })?;
            }
            line(RescueMsg::LisaCleared {
                count: removed.len(),
            })?;
        }
    }
    // The rollback does not end safe mode (F07 §3.3): the next start would
    // hold the service again unless it is cleared (#373 review).
    if made && safe_mode {
        line(RescueMsg::SafeModeStays)?;
    }
    line(RescueMsg::NextStep)
}
