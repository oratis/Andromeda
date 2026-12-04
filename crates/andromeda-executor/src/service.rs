//! `ExecService` (T06 §4.12, §4.13): turns an authorized `Execute` into a
//! sandboxed process and streams it back as NDJSON events.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::encoding::{canonical_json, hex};
use andromeda_core::{
    Action, CallId, EnvPolicy, ExecLimits, IsolationAttestation, NetworkNeed, Posture, PostureKind,
    Principal, SessionId,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::api::{
    ErrorBody, ExecEvent, ExecId, ExecRequest, ExecState, ExitError, ExitEvent, ExitReason,
    LimitMechanism, LimitsApplied, NetworkEnforcement, OutputEvent, SignalResponse, SpillPaths,
};
use crate::attest;
use crate::backend::{BackendError, SandboxBackend};
use crate::envbuild::{self, EnvContext};
use crate::output::{Chunk, OutputBudget, Stream, Utf8Splitter};
use crate::profile::{MemoryFallback, Profile, ProfileSet, related, within};
use crate::proto::{
    Account, Applied, HelperCapabilities, KillAllOk, OnDisconnect, ProfileName, Requirements,
    Signal, SignalTarget, SpawnKind, SpawnLimits, SpawnRequest, Started, StdioMode, StdioPlan,
};
use crate::spawner::{ProcessControl, ProcessEvent};
use crate::store::{
    AuditEvent, AuditSink, CallLookup, CallStore, ExecContext, PolicyLimits, StoreError,
};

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
    pub kernel_uid: u32,
}

/// Who an execution is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecOrigin {
    /// A harness call T02 allowed.
    Authorized { session: SessionId, call: CallId },
    /// An operator's own command: no T02 decision, but profile, `[exec].max`
    /// and the ceiling still apply.
    Operator,
    /// The trust kernel itself (T08 selftests and package installs).
    Kernel,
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
}

impl ExecError {
    /// The HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Stopped | Self::SandboxUnavailable { .. } | Self::Storage(_) => 503,
            Self::BadRequest(_) => 400,
            Self::NotAuthorized { .. } => 403,
            Self::NotFound => 404,
            Self::AlreadyExecuted => 409,
            Self::ActionMismatch | Self::AuthorizationStale { .. } | Self::PostureViolation(_) => {
                422
            }
            Self::Concurrency => 429,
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

/// The command line for audit summaries: control characters escaped,
/// at most `max` characters.
#[must_use]
pub fn sanitize(program: &str, args: &[String], max: usize) -> String {
    let mut out = String::new();
    for c in std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
    {
        if c.is_control() {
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

struct Running {
    principal: Principal,
    session: Option<SessionId>,
    /// Signals for the driver, which forwards them once the process exists.
    control: Option<mpsc::Sender<(Signal, SignalTarget)>>,
    exited: bool,
    killed: bool,
    stopped: bool,
}

struct Inner {
    backend: Arc<dyn SandboxBackend>,
    profiles: ProfileSet,
    ctx: Arc<dyn ExecContext>,
    calls: Arc<dyn CallStore>,
    audit: Arc<dyn AuditSink>,
    config: ExecConfig,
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
        let leftover: InflightFile = std::fs::read(&config.inflight_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let service = Self {
            inner: Arc::new(Inner {
                backend,
                profiles,
                ctx,
                calls,
                audit,
                config,
                running: Mutex::new(HashMap::new()),
                inflight: Mutex::new(Vec::new()),
                harness_started: Mutex::new(None),
            }),
        };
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
        let boundary = self.inner.ctx.posture().boundary;
        match self.inner.profiles.get(profile) {
            Ok(profile) => attest::predicted(
                self.inner.backend.capabilities().as_ref(),
                &profile,
                boundary,
            ),
            Err(_) => attest::none_attestation(boundary),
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

    /// T02's `BrokerFacts.privileged_executor`.
    #[must_use]
    pub fn privileged_executor(&self) -> bool {
        self.inner
            .backend
            .capabilities()
            .is_some_and(|c| c.root_package_manager)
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
        let (tx, rx) = mpsc::channel(64);
        let (signal_tx, signal_rx) = mpsc::channel(8);
        let id = job.id;
        lock(&self.inner.running).insert(
            id,
            Running {
                principal: job.principal,
                session: job.session,
                control: Some(signal_tx),
                exited: false,
                killed: false,
                stopped: false,
            },
        );
        tokio::spawn(drive(Arc::clone(&self.inner), job, tx, signal_rx));
        Ok(ExecStream { id, events: rx })
    }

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
        let _ = self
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
        err
    }

    #[allow(clippy::too_many_lines)]
    async fn prepare(&self, origin: &ExecOrigin, request: ExecRequest) -> Result<Job, ExecError> {
        let inner = &self.inner;
        if request.tty {
            return Err(ExecError::BadRequest("tty is not supported".into()));
        }
        if inner.ctx.stopped() {
            return Err(ExecError::Stopped);
        }
        let rules = inner.ctx.rules();
        let posture = inner.ctx.posture();
        let (principal, session, call) = match origin {
            ExecOrigin::Authorized { session, call } => {
                (Principal::Harness, Some(*session), Some(*call))
            }
            ExecOrigin::Operator => (Principal::Operator, None, None),
            ExecOrigin::Kernel => (Principal::Kernel, None, None),
        };
        let Action::Execute { .. } = &request.action else {
            return Err(ExecError::BadRequest("action must be execute".into()));
        };

        // Authorization (§4.12.3) or operator limits (§4.12.2 step 5).
        let (action, profile_name, limits, network, write_roots, granted) = match origin {
            ExecOrigin::Authorized { session, call } => {
                if request.profile.is_some() {
                    return Err(ExecError::BadRequest(
                        "harness executions cannot name a profile".into(),
                    ));
                }
                let stored = match inner.calls.authorized_execute(*session, *call).await? {
                    CallLookup::Found(stored) => stored,
                    CallLookup::NotFound => {
                        return Err(self
                            .reject(
                                principal,
                                *session,
                                *call,
                                ExecError::NotAuthorized {
                                    why: "call_not_found",
                                },
                            )
                            .await);
                    }
                    CallLookup::NotAllowed => {
                        return Err(self
                            .reject(
                                principal,
                                *session,
                                *call,
                                ExecError::NotAuthorized {
                                    why: "call_not_allowed",
                                },
                            )
                            .await);
                    }
                    CallLookup::NoExecute => {
                        return Err(self
                            .reject(
                                principal,
                                *session,
                                *call,
                                ExecError::NotAuthorized { why: "no_execute" },
                            )
                            .await);
                    }
                };
                let digest =
                    |a: &Action| action_digest(a).map_err(|e| ExecError::BadRequest(e.to_string()));
                if digest(&request.action)? != digest(&stored.action)? {
                    return Err(self
                        .reject(principal, *session, *call, ExecError::ActionMismatch)
                        .await);
                }
                if inner.ctx.now() - stored.decided_at > inner.config.authorization_ttl {
                    return Err(self
                        .reject(
                            principal,
                            *session,
                            *call,
                            ExecError::AuthorizationStale {
                                why: "authorization_stale",
                            },
                        )
                        .await);
                }
                if !stored.envelope_valid
                    || stored.generation != inner.ctx.generation()
                    || stored.posture_digest != inner.ctx.posture_digest()
                {
                    return Err(self
                        .reject(
                            principal,
                            *session,
                            *call,
                            ExecError::AuthorizationStale {
                                why: "envelope_stale",
                            },
                        )
                        .await);
                }
                if stored.consumed_by.is_some() {
                    return Err(self
                        .reject(principal, *session, *call, ExecError::AlreadyExecuted)
                        .await);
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
                )
            }
            ExecOrigin::Operator | ExecOrigin::Kernel => {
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

        // Sandbox and profile (§4.12.2 step 2).
        let unavailable = || ExecError::SandboxUnavailable {
            profile: profile_name.to_string(),
        };
        let caps = inner.backend.capabilities().ok_or_else(unavailable)?;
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

        // Concurrency (§4.12.2 step 4).
        {
            let running = lock(&inner.running);
            let live: Vec<&Running> = running.values().filter(|r| !r.exited).collect();
            let per_session = live
                .iter()
                .filter(|r| session.is_some() && r.session == session)
                .count();
            if live.len() >= inner.config.max_concurrent_exec
                || (session.is_some()
                    && per_session >= inner.config.max_concurrent_exec_per_session)
            {
                return Err(ExecError::Concurrency);
            }
        }

        // Paths (§4.12.2 step 6): symlinks resolved here, before the helper.
        let cwd = canonical(cwd).map_err(|e| ExecError::BadRequest(format!("cwd: {e}")))?;
        let hidden: Vec<PathBuf> = if profile.hide_personal_mounts {
            posture
                .personal_mounts
                .iter()
                .filter(|m| !granted.iter().any(|g| m.starts_with(g) || g.starts_with(m)))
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
            && !profile.deny.iter().any(|d| cwd.starts_with(&d.path))
            && !hidden.iter().any(|h| cwd.starts_with(h));
        if !readable {
            return Err(ExecError::BadRequest(format!(
                "cwd {} is outside the profile",
                cwd.display()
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

        // Environment (§4.12.2 step 7).
        let id = ExecId::new();
        let exec_text = id.to_string();
        let env_vars = envbuild::build(
            env,
            network,
            &EnvContext {
                account: &inner.config.tool_account,
                home: &inner.config.tool_home,
                exec_id: &exec_text,
                control_socket: &inner.config.control_socket,
                profile_env: &profile.env_set,
                proxy: None,
            },
        )
        .map_err(|e| ExecError::BadRequest(e.to_string()))?;

        let request = SpawnRequest {
            spawn_id: id,
            kind: SpawnKind::Exec,
            account: Account::Tool,
            profile: profile_name.clone(),
            program: program.clone(),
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
            stdio: StdioPlan {
                stdin: StdioMode::Null,
                stdout: StdioMode::Pipe,
                stderr: StdioMode::Pipe,
            },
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
            return Err(self
                .reject(principal, s, c, ExecError::AlreadyExecuted)
                .await);
        }
        Ok(Job {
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
            Some(control) => control.send((signal, target)).await.is_ok(),
            None => false,
        };
        Ok(SignalResponse {
            exec: id,
            delivered,
            state: ExecState::Running,
        })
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
        if accounts.contains(&Account::Tool) {
            for entry in lock(&self.inner.running).values_mut() {
                entry.stopped = true;
            }
        }
        self.inner
            .backend
            .kill_all(accounts.to_vec(), block_new)
            .await
    }

    /// Lift a freeze (`POST /v2/resume`).
    ///
    /// # Errors
    /// The helper is unavailable or refused.
    pub async fn unblock(&self, accounts: &[Account]) -> Result<(), BackendError> {
        self.inner.backend.unblock(accounts.to_vec()).await
    }
}

impl Inner {
    fn write_inflight(&self) {
        let file = InflightFile {
            schema: 1,
            execs: lock(&self.inflight).clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&file) {
            let tmp = self.config.inflight_path.with_extension("json.tmp");
            if let Some(parent) = tmp.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.config.inflight_path);
            }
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

fn network_enforcement(
    need: NetworkNeed,
    caps: &HelperCapabilities,
    profile: &Profile,
) -> NetworkEnforcement {
    let pf = caps.egress_filter.installed && caps.egress_filter.verified_at.is_some();
    let seccomp = caps.seccomp.available;
    match need {
        _ if pf => NetworkEnforcement::Kernel,
        NetworkNeed::None if seccomp => NetworkEnforcement::Kernel,
        NetworkNeed::GatewayOnly if profile.landlock_net && caps.landlock.net => {
            NetworkEnforcement::Partial
        }
        NetworkNeed::GatewayOnly | NetworkNeed::Allowlist => NetworkEnforcement::Cooperative,
        NetworkNeed::None | NetworkNeed::Full => NetworkEnforcement::None,
    }
}

async fn send(tx: &mpsc::Sender<ExecEvent>, event: ExecEvent) -> bool {
    tx.send(event).await.is_ok()
}

#[allow(clippy::too_many_lines)]
async fn drive(
    inner: Arc<Inner>,
    job: Job,
    tx: mpsc::Sender<ExecEvent>,
    mut signals: mpsc::Receiver<(Signal, SignalTarget)>,
) {
    let id = job.id;
    let started = Instant::now();
    let _ = send(
        &tx,
        ExecEvent::Accepted {
            exec: id,
            profile: job.request.profile.clone(),
            account: Account::Tool,
            network: job.request.network,
        },
    )
    .await;
    let mut budget = OutputBudget::new(
        job.limits.output_bytes,
        inner.config.spill_max_bytes,
        inner.config.spill_dir.join(id.to_string()),
    );
    let mut splitters = [Utf8Splitter::default(), Utf8Splitter::default()];
    let mut seq = 0_u64;
    let mut timed_out = false;
    let mut client_gone = false;
    let mut pid = 0_u32;

    let outcome = match inner.backend.spawn(job.request.clone()).await {
        Err(err) => Outcome::failed(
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
        ),
        Ok(mut conn) => {
            let wall = tokio::time::sleep(Duration::from_secs(u64::from(job.limits.wall_seconds)));
            tokio::pin!(wall);
            let grace = tokio::time::sleep(Duration::MAX / 4);
            tokio::pin!(grace);
            let mut last_output = Instant::now();
            let mut keepalive = tokio::time::interval(inner.config.keepalive);
            keepalive.tick().await;
            loop {
                tokio::select! {
                    event = conn.events.recv() => {
                        let Some(event) = event else {
                            break Outcome::failed(ExitReason::HelperLost, None, "helper_lost", None, "connection closed".into());
                        };
                        match event {
                            ProcessEvent::Spawned(s) => pid = s.pid,
                            ProcessEvent::Attached(_) => {}
                            ProcessEvent::Started(s) => {
                                // T02 decided on the prediction: a start that gives less
                                // (or a record of another launch) is killed.
                                let predicted = attest::predicted(Some(&job.caps), &job.profile, job.posture.boundary);
                                let attestation = attest::from_applied(&s, &job.request, inner.config.kernel_uid, &job.posture, &job.granted)
                                    .filter(|actual| attest::covers(actual, &predicted));
                                let Some(attestation) = attestation else {
                                    let _ = conn.control.send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group)).await;
                                    break Outcome::failed(
                                        ExitReason::SpawnFailed, None, "attestation_mismatch", Some("attestation".into()),
                                        "the started process has less isolation than predicted".into(),
                                    );
                                };
                                let enforcement = network_enforcement(job.request.network, &job.caps, &job.profile);
                                let limits_applied = LimitsApplied {
                                    memory: if s.applied.cgroup { LimitMechanism::Cgroup } else if job.profile.memory_fallback == MemoryFallback::RlimitAs { LimitMechanism::Rlimit } else { LimitMechanism::None },
                                    processes: if s.applied.cgroup { LimitMechanism::Cgroup } else { LimitMechanism::Rlimit },
                                    cpu_seconds: job.limits.cpu_seconds,
                                };
                                let data = started_data(&job, pid, &s.applied, &attestation, enforcement, &limits_applied, started.elapsed());
                                let start_seq = inner.audit.append(AuditEvent {
                                    kind: "exec.started",
                                    principal: job.principal,
                                    session: job.session,
                                    call: job.call,
                                    summary: sanitize(&job.request.program, &job.request.args, 200),
                                    data,
                                }).await.ok();
                                lock(&inner.inflight).push(InflightEntry { exec: id, principal: job.principal, session: job.session, call: job.call, started_at: Utc::now(), pid });
                                inner.write_inflight();
                                client_gone |= !send(&tx, ExecEvent::Started {
                                    exec: id, pid, program: s.program_resolved.clone(),
                                    started_at: Utc::now(), attestation, network_enforcement: enforcement, limits_applied, audit_seq: start_seq,
                                }).await;
                            }
                            ProcessEvent::Stdout(bytes) | ProcessEvent::Stderr(bytes) if client_gone => { let _ = bytes; }
                            ProcessEvent::Stdout(bytes) => {
                                last_output = Instant::now();
                                client_gone |= !emit(&tx, &mut budget, &mut splitters[0], Stream::Stdout, &bytes, id, &mut seq).await;
                            }
                            ProcessEvent::Stderr(bytes) => {
                                last_output = Instant::now();
                                client_gone |= !emit(&tx, &mut budget, &mut splitters[1], Stream::Stderr, &bytes, id, &mut seq).await;
                            }
                            ProcessEvent::Exit(exit) => {
                                let flags = lock(&inner.running).get(&id).map(|r| (r.killed, r.stopped)).unwrap_or_default();
                                let reason = if flags.1 { ExitReason::Stopped }
                                    else if timed_out || exit.backstop { ExitReason::Timeout }
                                    else if exit.oom_kill { ExitReason::Oom }
                                    else if flags.0 { ExitReason::Killed }
                                    else if exit.signal.as_deref() == Some("XCPU") { ExitReason::CpuLimit }
                                    else if exit.signal.is_some() { ExitReason::Signaled }
                                    else { ExitReason::Exited };
                                break Outcome {
                                    reason, exit_code: exit.exit_code, signal: exit.signal.clone(),
                                    usage: (exit.usage.cpu_user_ms, exit.usage.cpu_sys_ms, exit.usage.memory_peak_bytes),
                                    oom: exit.oom_kill, leftovers: exit.leftovers_killed, error: None,
                                };
                            }
                            ProcessEvent::SpawnFailed(f) => {
                                break Outcome::failed(ExitReason::SpawnFailed, Some(i32::from(f.exit_code)), "spawn_failed", Some(f.step), f.message);
                            }
                            ProcessEvent::Rejected(e) => {
                                break Outcome::failed(ExitReason::SpawnFailed, None, e.code.as_str(), e.rule, e.message);
                            }
                            ProcessEvent::Lost(message) => {
                                break Outcome::failed(ExitReason::HelperLost, None, "helper_lost", None, message);
                            }
                        }
                    }
                    Some((signal, target)) = signals.recv() => {
                        let _ = conn.control.send(ProcessControl::Signal(signal, target)).await;
                    }
                    () = &mut wall, if !timed_out => {
                        timed_out = true;
                        let _ = conn.control.send(ProcessControl::Signal(Signal::Term, SignalTarget::Group)).await;
                        grace.as_mut().reset(Instant::now() + inner.config.kill_grace);
                    }
                    () = &mut grace => {
                        let _ = conn.control.send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group)).await;
                        grace.as_mut().reset(Instant::now() + Duration::from_secs(3600));
                    }
                    _ = keepalive.tick() => {
                        if last_output.elapsed() >= inner.config.keepalive {
                            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            client_gone |= !send(&tx, ExecEvent::Keepalive { exec: id, elapsed_ms }).await;
                        }
                    }
                    () = tx.closed(), if !client_gone => client_gone = true,
                }
                if client_gone {
                    // Closing the process connection kills the process group.
                    drop(conn);
                    break Outcome::failed(
                        ExitReason::ClientDisconnected,
                        None,
                        "client_disconnected",
                        None,
                        "the HTTP client went away".into(),
                    );
                }
            }
        }
    };
    for (i, stream) in [Stream::Stdout, Stream::Stderr].into_iter().enumerate() {
        if let Some(chunk) = splitters[i].finish() {
            seq += 1;
            let event = output_event(id, seq, chunk);
            let _ = send(
                &tx,
                if stream == Stream::Stdout {
                    ExecEvent::Stdout(event)
                } else {
                    ExecEvent::Stderr(event)
                },
            )
            .await;
        }
    }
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
        stdout_bytes: budget.stdout_bytes,
        stderr_bytes: budget.stderr_bytes,
        truncated: budget.truncated(),
        spill_bytes: budget.spill_bytes,
        spill_dropped_bytes: budget.spill_dropped_bytes,
        error: outcome.error,
        audit_seq: None,
    };
    let mut data = serde_json::to_value(&exit).unwrap_or_default();
    if let Some(map) = data.as_object_mut() {
        map.remove("audit_seq");
        map.insert("session".into(), serde_json::json!(job.session));
        map.insert("call".into(), serde_json::json!(job.call));
        map.insert(
            "egress".into(),
            serde_json::json!({"connections": 0, "bytes": 0, "denied": 0}),
        );
    }
    exit.audit_seq = inner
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
        .await
        .ok();
    lock(&inner.inflight).retain(|e| e.exec != id);
    inner.write_inflight();
    let _ = send(&tx, ExecEvent::Exit(Box::new(exit))).await;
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

/// Route output through the budget and splitter; `false` once the client is gone.
async fn emit(
    tx: &mpsc::Sender<ExecEvent>,
    budget: &mut OutputBudget,
    splitter: &mut Utf8Splitter,
    stream: Stream,
    bytes: &[u8],
    exec: ExecId,
    seq: &mut u64,
) -> bool {
    let routed = budget.route(stream, bytes);
    if !routed.stream.is_empty()
        && let Some(chunk) = splitter.push(&routed.stream)
    {
        *seq += 1;
        let event = output_event(exec, *seq, chunk);
        let event = if stream == Stream::Stdout {
            ExecEvent::Stdout(event)
        } else {
            ExecEvent::Stderr(event)
        };
        if !send(tx, event).await {
            return false;
        }
    }
    if routed.truncated_now {
        let spill = budget
            .spill_paths()
            .map(|(stdout, stderr)| SpillPaths { stdout, stderr });
        return send(
            tx,
            ExecEvent::Truncated {
                exec,
                streamed_bytes: budget.streamed(),
                spill,
            },
        )
        .await;
    }
    true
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
        "network": {"requested": job.requested_network, "applied": r.network, "enforcement": enforcement, "allow_hosts": 0},
        "write_roots": r.write_roots, "limits": job.limits, "limits_applied": limits_applied,
        "attestation": attestation, "action_digest": job.action_digest, "launch_digest": applied.launch_digest,
        "pid": pid, "spawn_ms": u64::try_from(spawn.as_millis()).unwrap_or(u64::MAX),
    })
}
