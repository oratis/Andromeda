//! `ExecService::apt`: the package-apply path of `andromedad` (T04, T08)
//! through the root apt channel (T06 §4.4.3).
//!
//! The caller passes the operation, the names and the approved
//! `packages.toml` change; the service applies the posture to `auto`,
//! refuses names that are not exactly the approved ones, issues the
//! `os_packages` proxy credential, audits like `exec.*` and streams the
//! run's output.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{PostureKind, Principal};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Control, ExecError, InflightEntry, Inner, Running, lock};
use crate::api::{AptEvent, AptExit, ExecId, ExitError, OutputEvent};
use crate::backend::BackendError;
use crate::egress::{CredentialKind, EgressGrant, EgressStats};
use crate::output::{Chunk, Utf8Splitter};
use crate::package::{APT_CAPS, SECCOMP_POLICY};
use crate::proto::{
    AptDone, AptOperation, AptOutcome, AptPhase, AptPhaseStarted, AptRequest, HelperCapabilities,
    LandlockStatus, PackageManagerMode, PackageManagerReport, Signal, SignalTarget, SpawnLimits,
};
use crate::spawner::{ProcessControl, ProcessEvent};
use crate::store::AuditEvent;

/// The approved change to `packages.toml`'s `[[apt]]` names (T08 §4.8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AptDiff {
    pub install: Vec<String>,
    pub remove: Vec<String>,
    /// The T08 change a human approved, and the generation it belongs to:
    /// recorded with the run, so every root install traces back to that
    /// approval (#187 review). Required for `install` and `remove`.
    pub change: String,
    pub generation: u64,
    /// Whether the run carries the change out or undoes it (#225 NOTE: an
    /// undo's removal was audited as an approved removal).
    pub purpose: AptPurpose,
}

/// What an apt run does with its approved change; in the audit record's
/// `approval.purpose`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AptPurpose {
    /// Carries the change out: the names are exactly its installs or its
    /// removals.
    #[default]
    Apply,
    /// Undoes an apply of the change: removes names listed among the
    /// change's installs (`AptDiff::install`), and installs nothing. The
    /// executor checks the names against that list only; what the apply
    /// actually installed is the caller's to know (T08-10's undo), and apt
    /// still takes the reverse dependencies of what it removes (#289
    /// review).
    Undo,
}

/// T02's `os_packages` entry of the current generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageEgress {
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
}

/// One run of the root apt channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AptRun {
    pub operation: AptOperation,
    /// Empty for `update`; for `install` and `remove`, exactly the
    /// approved names of that operation, in any order.
    pub packages: Vec<String>,
    pub approved: AptDiff,
    pub egress: PackageEgress,
    pub wall_seconds: u32,
}

/// The stream of one apt run; the first event is `accepted`.
#[derive(Debug)]
pub struct AptStream {
    pub id: ExecId,
    pub events: mpsc::Receiver<AptEvent>,
}

/// Memory and processes of one run (an apt run is not a tool execution:
/// these are the channel's own bounds, not T02's `[exec]` ones).
const MEMORY_BYTES: u64 = 2 << 30;
const MAX_PROCESSES: u32 = 1024;

/// T02's `BrokerFacts.privileged_executor`: the channel is available and
/// its mode allows it in this posture (`on`, or `auto` when disposable).
#[must_use]
pub fn privileged_executor(caps: Option<&HelperCapabilities>, posture: PostureKind) -> bool {
    caps.is_some_and(|c| {
        let report = c.root_package_manager;
        report.available
            && match report.mode {
                PackageManagerMode::On => true,
                PackageManagerMode::Auto => posture == PostureKind::Disposable,
                PackageManagerMode::Off => false,
            }
    })
}

fn names(list: &[String]) -> BTreeSet<&str> {
    list.iter().map(String::as_str).collect()
}

/// Every phase must have run as the channel promises: the request's
/// digest, root with the five capabilities, `no_new_privs`, Landlock fully
/// enforced with its network rule, the package-manager seccomp policy.
fn phase_ok(phase: &AptPhaseStarted, digest: &str, request: &AptRequest) -> bool {
    let a = &phase.applied;
    phase.spawn_id == request.spawn_id
        && a.spawn_id == request.spawn_id
        && a.launch_digest == digest
        && a.uid == 0
        && a.caps == APT_CAPS
        && a.no_new_privs
        && a.landlock.status == LandlockStatus::FullyEnforced
        && a.landlock.net
        && a.seccomp
            .as_ref()
            .is_some_and(|s| s.policy == SECCOMP_POLICY)
}

fn output(exec: ExecId, seq: u64, chunk: Chunk) -> OutputEvent {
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

impl super::ExecService {
    /// The helper's report on the root apt channel, while it is connected:
    /// a caller tells a withdrawn channel from a closed one by it (both are
    /// `PackageManagerUnavailable` to [`apt`](Self::apt)).
    #[must_use]
    pub fn package_channel(&self) -> Option<PackageManagerReport> {
        self.inner
            .backend()
            .capabilities()
            .map(|c| c.root_package_manager)
    }

    /// T02's `BrokerFacts.privileged_executor` (T06 §4.4.3).
    #[must_use]
    pub fn privileged_executor(&self) -> bool {
        privileged_executor(
            self.inner.backend().capabilities().as_ref(),
            self.inner.ctx.posture().kind,
        )
    }

    /// Run one operation of the root apt channel for an approved
    /// `packages.toml` change. Call it inside the runtime: the run is
    /// driven by a task of its own.
    ///
    /// # Errors
    /// `Stopped`; `PostureViolation` for `auto` in a personal posture;
    /// `PackageManagerUnavailable` when the channel or the proxy is not
    /// there; `BadRequest` when the names are not exactly the approved
    /// ones or the request is malformed; `Concurrency` while another apt
    /// run is going.
    pub fn apt(&self, run: &AptRun) -> Result<AptStream, ExecError> {
        let inner = &self.inner;
        if inner.ctx.stopped() {
            return Err(ExecError::Stopped);
        }
        let posture = inner.ctx.posture();
        let caps = inner.backend().capabilities();
        let report = caps.as_ref().map(|c| c.root_package_manager);
        if report.is_some_and(|r| r.mode == PackageManagerMode::Auto)
            && posture.kind == PostureKind::Personal
        {
            return Err(ExecError::PostureViolation(
                "the apt channel is off in a personal posture (allow_root_package_manager = \"auto\")"
                    .into(),
            ));
        }
        if !privileged_executor(caps.as_ref(), posture.kind) {
            return Err(ExecError::PackageManagerUnavailable);
        }
        check_approval(run)?;
        let network = run.operation != AptOperation::Remove;
        let egress = match (&inner.config.egress, network) {
            (Some(egress), true) => Some(egress),
            (None, true) => return Err(ExecError::PackageManagerUnavailable),
            (_, false) => None,
        };
        if network && (run.egress.hosts.is_empty() || run.egress.ports.is_empty()) {
            return Err(ExecError::BadRequest(
                "the os_packages egress entry is empty".into(),
            ));
        }
        let id = ExecId::new();
        {
            let mut running = lock(&inner.running);
            if running.values().any(|r| r.apt && !r.exited) {
                return Err(ExecError::Concurrency);
            }
            running.insert(
                id,
                Running {
                    principal: Principal::Kernel,
                    session: None,
                    control: None,
                    exited: false,
                    delivering: false,
                    killed: false,
                    stopped: false,
                    posture_changed: false,
                    mounts: Vec::new(),
                    apt: true,
                    input_turn: Arc::default(),
                    tty: false,
                },
            );
        }
        let proxy = egress.map(|egress| {
            egress
                .credentials
                .issue(
                    CredentialKind::Apt,
                    id,
                    EgressGrant::HostsOnPorts {
                        hosts: run.egress.hosts.clone(),
                        ports: run.egress.ports.clone(),
                    },
                    egress.listen,
                )
                .0
        });
        let text = id.to_string();
        let request = AptRequest {
            spawn_id: id,
            operation: run.operation,
            packages: run.packages.clone(),
            proxy,
            hidden_paths: posture.personal_mounts.clone(),
            limits: SpawnLimits {
                wall_seconds: run.wall_seconds,
                cpu_seconds: None,
                memory_bytes: Some(MEMORY_BYTES),
                max_processes: Some(MAX_PROCESSES),
            },
            label: format!("apt:{}", &text[..8]),
        };
        if let Err(err) = request.validate_shape() {
            self.release(id);
            return Err(ExecError::BadRequest(err.to_string()));
        }
        let (tx, rx) = mpsc::channel(8);
        let (signal_tx, signal_rx) = mpsc::channel(8);
        if let Some(entry) = lock(&inner.running).get_mut(&id) {
            entry.control = Some(signal_tx);
        }
        let approval = serde_json::json!({
            "change": run.approved.change, "generation": run.approved.generation,
            "purpose": run.approved.purpose,
        });
        tokio::spawn(drive(Arc::clone(inner), request, approval, tx, signal_rx));
        Ok(AptStream { id, events: rx })
    }

    fn release(&self, id: ExecId) {
        lock(&self.inner.running).remove(&id);
        if let Some(egress) = &self.inner.config.egress {
            egress.credentials.revoke(CredentialKind::Apt, id);
        }
    }
}

/// The names are exactly the approved change's, and an install or remove
/// names that change. An undo is a removal of some of the change's
/// installs, named once each.
fn check_approval(run: &AptRun) -> Result<(), ExecError> {
    if run.operation != AptOperation::Update && run.approved.change.is_empty() {
        return Err(ExecError::BadRequest(
            "an install or remove names the approved change it carries out".into(),
        ));
    }
    if run.approved.purpose == AptPurpose::Undo {
        let installed = names(&run.approved.install);
        let packages = names(&run.packages);
        if run.operation != AptOperation::Remove
            || packages.is_empty()
            || packages.len() != run.packages.len()
            || !packages.is_subset(&installed)
        {
            return Err(ExecError::BadRequest(
                "an undo removes only packages its approved change installed".into(),
            ));
        }
        return Ok(());
    }
    let wanted = match run.operation {
        AptOperation::Update => BTreeSet::new(),
        AptOperation::Install => names(&run.approved.install),
        AptOperation::Remove => names(&run.approved.remove),
    };
    if names(&run.packages) != wanted || run.packages.len() != wanted.len() {
        return Err(ExecError::BadRequest(
            "the package names are not exactly the approved packages.toml change".into(),
        ));
    }
    Ok(())
}

/// What ends a run before the helper's `apt_done`.
fn failed(request: &AptRequest, code: &str, message: &str) -> AptDone {
    AptDone {
        spawn_id: request.spawn_id,
        outcome: AptOutcome::Failed,
        phase: None,
        exit_code: None,
        signal: None,
        usage: crate::proto::ExitUsage {
            cpu_user_ms: None,
            cpu_sys_ms: None,
            memory_peak_bytes: None,
        },
        oom_kill: false,
        leftovers_killed: 0,
        backstop: false,
        refused: Vec::new(),
        integrity: Vec::new(),
        audited: Vec::new(),
        new_privileged: Vec::new(),
        inventory_truncated: false,
        read_only_anchor: Vec::new(),
        error: Some(format!("{code}: {message}")),
    }
}

/// Run one apt run: spawn, check every phase, audit, stream, finish.
#[allow(clippy::too_many_lines)] // one loop, as `drive` for executions
async fn drive(
    inner: Arc<Inner>,
    request: AptRequest,
    approval: serde_json::Value,
    tx: mpsc::Sender<AptEvent>,
    mut signals: mpsc::Receiver<Control>,
) {
    let id = request.spawn_id;
    let started = Instant::now();
    let send = |event| {
        let tx = tx.clone();
        let stall = inner.config.client_stall;
        async move {
            let _ = tokio::time::timeout(stall, tx.send(event)).await;
        }
    };
    send(AptEvent::Accepted {
        exec: id,
        operation: request.operation,
        packages: request.packages.clone(),
    })
    .await;
    let digest = request.launch_digest().unwrap_or_default();
    let mut credential_live = request.proxy.is_some();
    let revoke = |live: &mut bool| -> EgressStats {
        if std::mem::take(live) {
            inner
                .config
                .egress
                .as_ref()
                .map(|e| e.credentials.revoke(CredentialKind::Apt, id))
                .unwrap_or_default()
        } else {
            EgressStats::default()
        }
    };
    let mut stats = EgressStats::default();
    let mut start_seq = None;
    let mut seq = 0_u64;
    let mut splitters = [Utf8Splitter::default(), Utf8Splitter::default()];
    let backend = inner.backend();
    let conn = tokio::time::timeout(inner.config.spawn_timeout, backend.apt(request.clone())).await;
    let done: AptDone = match conn {
        Err(_) => failed(&request, "helper_unavailable", "the helper did not answer"),
        Ok(Err(BackendError::Rejected(e))) => failed(&request, e.code.as_str(), &e.message),
        Ok(Err(err)) => failed(&request, "helper_unavailable", &err.to_string()),
        Ok(Ok(mut conn)) => {
            let wall =
                tokio::time::sleep(Duration::from_secs(u64::from(request.limits.wall_seconds)));
            tokio::pin!(wall);
            let far = Duration::from_secs(365 * 24 * 3600);
            let grace = tokio::time::sleep(far);
            tokio::pin!(grace);
            let mut keepalive = tokio::time::interval(inner.config.keepalive);
            keepalive.tick().await;
            let mut timed_out = false;
            loop {
                tokio::select! {
                    event = conn.events.recv() => match event {
                        Some(ProcessEvent::AptPhase(phase)) => {
                            if !phase_ok(&phase, &digest, &request) {
                                break failed(&request, "attestation_mismatch",
                                    &format!("phase {} did not run as the channel promises", phase.phase));
                            }
                            // The credential dies before any offline phase.
                            if !matches!(phase.phase, AptPhase::Update | AptPhase::Download) {
                                let s = revoke(&mut credential_live);
                                stats.connections += s.connections;
                                stats.bytes += s.bytes;
                                stats.denied += s.denied;
                            }
                            let mut audit_seq = None;
                            if start_seq.is_none() {
                                let recorded = inner.audit.append(AuditEvent {
                                    kind: "exec.started",
                                    principal: Principal::Kernel,
                                    session: None,
                                    call: None,
                                    summary: format!("apt-get {} {}", request.operation, request.packages.join(" ")),
                                    data: serde_json::json!({
                                        "exec": id, "session": null, "call": null, "origin": "kernel",
                                        "kind": "apt", "account": "root", "operation": request.operation,
                                        "packages": request.packages, "program": crate::package::APT_GET,
                                        "phase": phase.phase, "pid": phase.pid, "launch_digest": digest,
                                        "caps": phase.applied.caps, "landlock_abi": phase.applied.landlock.abi,
                                        "seccomp": phase.applied.seccomp,
                                        "hidden_paths": request.hidden_paths,
                                        "approval": approval,
                                    }),
                                }).await;
                                match recorded {
                                    Ok(n) => {
                                        start_seq = Some(n);
                                        audit_seq = Some(n);
                                        lock(&inner.inflight).push(InflightEntry {
                                            exec: id,
                                            principal: Principal::Kernel,
                                            session: None,
                                            call: None,
                                            started_at: Utc::now(),
                                            pid: phase.pid,
                                        });
                                        inner.write_inflight();
                                    }
                                    // No run without its record: dropping
                                    // the connection kills it.
                                    Err(err) => break failed(&request, "storage_unavailable", &err.to_string()),
                                }
                            }
                            send(AptEvent::Phase {
                                exec: id,
                                phase: phase.phase,
                                pid: phase.pid,
                                started_at: Utc::now(),
                                audit_seq,
                            }).await;
                        }
                        Some(ProcessEvent::Stdout(bytes)) => {
                            if let Some(chunk) = splitters[0].push(&bytes) {
                                seq += 1;
                                send(AptEvent::Stdout(output(id, seq, chunk))).await;
                            }
                        }
                        Some(ProcessEvent::Stderr(bytes)) => {
                            if let Some(chunk) = splitters[1].push(&bytes) {
                                seq += 1;
                                send(AptEvent::Stderr(output(id, seq, chunk))).await;
                            }
                        }
                        Some(ProcessEvent::AptDone(done)) => break *done,
                        Some(ProcessEvent::Rejected(e)) => break failed(&request, e.code.as_str(), &e.message),
                        Some(ProcessEvent::Lost(message)) => break failed(&request, "helper_lost", &message),
                        Some(_) => break failed(&request, "launch_digest_mismatch", "the helper answered apt with a spawn message"),
                        None => break failed(&request, "helper_lost", "connection closed"),
                    },
                    // An apt run has no terminal: only signals reach it.
                    Some(Control::Signal(signal, target)) = signals.recv() => {
                        let _ = conn.control.send(ProcessControl::Signal(signal, target)).await;
                    }
                    () = &mut wall, if !timed_out => {
                        timed_out = true;
                        let _ = conn.control.send(ProcessControl::Signal(Signal::Term, SignalTarget::Group)).await;
                        grace.as_mut().reset(Instant::now() + inner.config.kill_grace);
                    }
                    () = &mut grace => {
                        let _ = conn.control.send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group)).await;
                        grace.as_mut().reset(Instant::now() + far);
                    }
                    _ = keepalive.tick() => {
                        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        send(AptEvent::Keepalive { exec: id, elapsed_ms }).await;
                    }
                    () = tx.closed() => break failed(&request, "client_disconnected", "the stream was dropped"),
                }
            }
            // Dropping `conn` here kills a run that is still going; the
            // helper's worker still finishes its check and restore.
        }
    };
    for (i, splitter) in splitters.iter_mut().enumerate() {
        if let Some(chunk) = splitter.finish() {
            seq += 1;
            let line = output(id, seq, chunk);
            send(if i == 0 {
                AptEvent::Stdout(line)
            } else {
                AptEvent::Stderr(line)
            })
            .await;
        }
    }
    let s = revoke(&mut credential_live);
    stats.connections += s.connections;
    stats.bytes += s.bytes;
    stats.denied += s.denied;
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let error = done.error.clone().map(|message| ExitError {
        code: message
            .split_once(':')
            .map_or("apt_failed", |(code, _)| code)
            .to_owned(),
        step: done.phase.map(|p| p.to_string()),
        message,
    });
    let mut exit = AptExit {
        exec: id,
        outcome: done.outcome,
        phase: done.phase,
        exit_code: done.exit_code,
        signal: done.signal.clone(),
        wall_ms,
        refused: done.refused.clone(),
        integrity: done.integrity.clone(),
        audited: done.audited.clone(),
        new_privileged: done.new_privileged.clone(),
        read_only_anchor: done.read_only_anchor.clone(),
        error,
        audit_seq: None,
    };
    let mut data = serde_json::to_value(&exit).unwrap_or_default();
    if let Some(map) = data.as_object_mut() {
        map.remove("audit_seq");
        // The audit's name for it (T03 §4.4.4: a viewer sees this one).
        map.insert("duration_ms".into(), wall_ms.into());
        map.insert("kind".into(), "apt".into());
        map.insert("origin".into(), "kernel".into());
        map.insert("approval".into(), approval.clone());
        map.insert("session".into(), serde_json::Value::Null);
        map.insert("call".into(), serde_json::Value::Null);
        map.insert("operation".into(), serde_json::json!(request.operation));
        map.insert("packages".into(), serde_json::json!(request.packages));
        map.insert("egress".into(), serde_json::json!(stats));
        map.insert("leftovers_killed".into(), done.leftovers_killed.into());
        map.insert("backstop".into(), done.backstop.into());
    }
    let finished = inner
        .audit
        .append(AuditEvent {
            kind: "exec.finished",
            principal: Principal::Kernel,
            session: None,
            call: None,
            summary: format!(
                "apt-get {} {}: {}",
                request.operation,
                request.packages.join(" "),
                done.outcome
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
        Err(err) if exit.error.is_none() => {
            exit.error = Some(ExitError {
                code: "storage_unavailable".into(),
                step: Some("audit".into()),
                message: err.to_string(),
            });
        }
        Err(_) => {}
    }
    let _ = start_seq;
    send(AptEvent::Exit(Box::new(exit))).await;
    if let Some(entry) = lock(&inner.running).get_mut(&id) {
        entry.exited = true;
        entry.control = None;
    }
    let retention = inner.config.retention;
    tokio::spawn(async move {
        tokio::time::sleep(retention).await;
        lock(&inner.running).remove(&id);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(mode: PackageManagerMode, available: bool) -> HelperCapabilities {
        let text = include_str!("../../tests/golden/hello_ok.json");
        let crate::proto::HelperMessage::HelloOk(ok) =
            crate::proto::HelperMessage::decode(text).unwrap()
        else {
            panic!("hello_ok");
        };
        let mut caps = *ok.capabilities.unwrap();
        caps.root_package_manager = crate::proto::PackageManagerReport {
            mode,
            available,
            anchors: crate::proto::AnchorMode::Detection,
            withdrawn: None,
        };
        caps
    }

    /// The gating rule table of T06 §4.4.3.
    #[test]
    fn the_privileged_executor_follows_mode_posture_and_availability() {
        use PackageManagerMode::{Auto, Off, On};
        use PostureKind::{Disposable, Personal};
        for (mode, available, posture, want) in [
            (Auto, true, Disposable, true),
            (Auto, true, Personal, false),
            (On, true, Disposable, true),
            (On, true, Personal, true),
            (Off, true, Disposable, false),
            (Off, false, Personal, false),
            (Auto, false, Disposable, false),
            (On, false, Personal, false),
        ] {
            assert_eq!(
                privileged_executor(Some(&caps(mode, available)), posture),
                want,
                "{mode} {available} {posture:?}"
            );
        }
        assert!(!privileged_executor(None, Disposable));
    }
}
