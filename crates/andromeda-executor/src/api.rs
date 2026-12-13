//! Wire DTOs of `POST /v2/exec` and `POST /v2/exec/{id}/signal`
//! (T06 §4.12). Handlers serialize only these types.

use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::{Action, CallId, IsolationAttestation, NetworkNeed, SessionId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::proto::{
    Account, AptOperation, AptOutcome, AptPhase, IntegrityFinding, PreflightFinding,
    PrivilegedFile, ProfileName, PtySize, Signal, SignalTarget, SpawnId,
};

/// A terminal's size when the request names none.
pub const DEFAULT_TTY_SIZE: PtySize = PtySize { rows: 24, cols: 80 };

/// Most keyboard input one `POST /v2/exec/{id}/stdin` carries: one frame.
pub const MAX_INPUT_BYTES: usize = crate::proto::MAX_DATA_PAYLOAD;

/// Execution ids share the spawn id: one execution is one spawn.
pub type ExecId = SpawnId;

/// `stdin`: v0.2 never forwards standard input (T10 §4.6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinMode {
    None,
}

/// `POST /v2/exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    /// Required for `harness`, absent for `operator`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<CallId>,
    /// Must be `Action::Execute`. For `harness`, it must equal the
    /// authorized action byte for byte after canonicalization.
    pub action: Action,
    /// Only `operator` may name a profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileName>,
    pub stdin: StdinMode,
    /// A terminal instead of pipes (T06-18): `operator` only. Output then
    /// arrives as `pty` events, input through `ExecService::input`.
    pub tty: bool,
    /// The terminal's first size; [`DEFAULT_TTY_SIZE`] when absent. Only
    /// with `tty`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty_size: Option<PtySize>,
}

/// How network access is enforced for one execution (T06 §4.9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEnforcement {
    Kernel,
    Partial,
    Cooperative,
    None,
}

/// How a limit is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitMechanism {
    Cgroup,
    Rlimit,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsApplied {
    pub memory: LimitMechanism,
    pub processes: LimitMechanism,
    pub cpu_seconds: Option<u32>,
}

/// Where output past the budget goes: `stdout` and `stderr`, or `pty`
/// for an execution with a terminal (one merged stream).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpillPaths {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<PathBuf>,
}

/// Why an execution ended (T06 §4.12.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    Exited,
    Signaled,
    Timeout,
    CpuLimit,
    Oom,
    Killed,
    Stopped,
    PostureChanged,
    ClientDisconnected,
    /// A terminal's output used up `limits.output_bytes`: the terminal was
    /// hung up (T06-18).
    OutputLimit,
    SpawnFailed,
    HelperLost,
    /// Only in `exec.finished` for executions recovered from the in-flight table.
    Orphaned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitError {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub message: String,
}

/// The final line of every execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitEvent {
    pub exec: ExecId,
    pub reason: ExitReason,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub wall_ms: u64,
    pub cpu_user_ms: Option<u64>,
    pub cpu_sys_ms: Option<u64>,
    pub memory_peak_bytes: Option<u64>,
    pub oom_killed: bool,
    pub leftovers_killed: u32,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    /// Terminal output, for an execution with a terminal (its stdout and
    /// stderr bytes are then 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty_bytes: Option<u64>,
    pub truncated: bool,
    pub spill_bytes: u64,
    pub spill_dropped_bytes: u64,
    pub error: Option<ExitError>,
    pub audit_seq: Option<u64>,
}

/// A chunk of output: `data` when it is valid UTF-8, `data_b64` otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputEvent {
    pub exec: ExecId,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
}

/// One NDJSON line of the `/v2/exec` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecEvent {
    Accepted {
        exec: ExecId,
        profile: ProfileName,
        account: Account,
        network: NetworkNeed,
    },
    Started {
        exec: ExecId,
        pid: u32,
        program: String,
        started_at: DateTime<Utc>,
        attestation: IsolationAttestation,
        network_enforcement: NetworkEnforcement,
        limits_applied: LimitsApplied,
        /// The terminal's size, for an execution with one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tty: Option<PtySize>,
        audit_seq: Option<u64>,
    },
    Stdout(OutputEvent),
    Stderr(OutputEvent),
    /// Terminal output (stdout and stderr merged by the terminal).
    Pty(OutputEvent),
    Keepalive {
        exec: ExecId,
        elapsed_ms: u64,
    },
    Truncated {
        exec: ExecId,
        streamed_bytes: u64,
        spill: Option<SpillPaths>,
    },
    Exit(Box<ExitEvent>),
}

impl ExecEvent {
    /// The NDJSON line, newline included.
    ///
    /// # Errors
    /// Fails only when a path is not UTF-8.
    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }
}

/// One line of an apt run's stream (T06 §4.4.3), from
/// `ExecService::apt`. Output lines are those of an execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum AptEvent {
    Accepted {
        exec: ExecId,
        operation: AptOperation,
        packages: Vec<String>,
    },
    /// A phase passed its checks and runs.
    Phase {
        exec: ExecId,
        phase: AptPhase,
        pid: u32,
        started_at: DateTime<Utc>,
        audit_seq: Option<u64>,
    },
    Stdout(OutputEvent),
    Stderr(OutputEvent),
    Keepalive {
        exec: ExecId,
        elapsed_ms: u64,
    },
    Exit(Box<AptExit>),
}

/// The last line of an apt run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptExit {
    pub exec: ExecId,
    pub outcome: AptOutcome,
    pub phase: Option<AptPhase>,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub wall_ms: u64,
    /// Preflight refusals: apply these through `packages.toml` at the next
    /// start.
    pub refused: Vec<PreflightFinding>,
    /// Protected paths that changed (restored where `restored`).
    pub integrity: Vec<IntegrityFinding>,
    pub audited: Vec<IntegrityFinding>,
    pub new_privileged: Vec<PrivilegedFile>,
    /// The read-only anchors the run's output shows were in the way
    /// (T06-18, D4): best effort, a hint rather than evidence.
    #[serde(default)]
    pub read_only_anchor: Vec<String>,
    pub error: Option<ExitError>,
    pub audit_seq: Option<u64>,
}

/// `POST /v2/exec/{id}/signal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBody {
    pub signal: Signal,
    #[serde(default)]
    pub target: SignalTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecState {
    Running,
    Exited,
}

/// The answer of `/signal`, `/stdin` and `/resize` (T06-18). For `/signal`
/// and `/resize`, `delivered` means handed to the execution's helper
/// connection; for `/stdin`, that the helper wrote every byte to the
/// terminal (`pty_written`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalResponse {
    pub exec: ExecId,
    pub delivered: bool,
    pub state: ExecState,
}

/// The 00 §4.4 error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub error: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, serde_json::Value>,
}

/// Standard base64 with padding, for non-UTF-8 output chunks.
#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}
