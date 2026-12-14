//! `andromeda gate`: LISA's hook entry point (T10 §4.6.8, T11 §4.5).
//!
//! The four subcommands run under `bash -lc "exec <andromeda binary> gate …"`
//! from the plugin's `hooks.json`. LISA blocks a tool call only when a
//! `PreToolUse` hook exits with 2, and lets it through on *every* other
//! outcome, including a hook killed by a signal (T11 F2). So `gate pre` is
//! built to exit 0 on exactly one path — an `allow` decision from the
//! kernel — and 2 on every other one: unreachable daemon, unparsable answer,
//! missing session, timeout, signal, panic.
//!
//! | subcommand | success | failure |
//! |---|---|---|
//! | `pre` | 0 (allow) | 2 (block; reason on stderr) |
//! | `post` | 0 | 1 (report failed); 2 with a redacted result on stdout |
//! | `prompt` | 0 | 2 (stopped, budget exhausted, unreachable) |
//! | `end` | 0 | 0 (closing is best effort) |

mod guard;
pub(crate) mod hook;
pub(crate) mod taint;
pub(crate) mod translate;
pub(crate) mod warden;

/// Writes a line to stderr and exits (shared with `lisa-shim`).
pub(crate) use guard::finish as fail;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use std::io::Write as _;

use andromeda_core::encoding::{canonical_json, hex};
use andromeda_core::{Budget, CallId, CallRequest, Decision, Effect, SessionId, Usage};
use andromeda_runtime::sessions::GRANTS_CHANGED;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::client::{Client, ClientError, Method};

use self::guard::{FailClosed, finish};
use self::hook::{HookEnv, SessionFailure, SessionLog, resolve_session};

#[derive(Debug, clap::Subcommand)]
pub(crate) enum GateCommand {
    /// `PreToolUse`: authorize the tool call; exit 0 only on allow.
    Pre {
        /// Andromeda session id (else `ANDROMEDA_SESSION`, else LISA's `SESSION_ID`).
        #[arg(long)]
        session: Option<String>,
        /// Longest wait for a human decision. Default: until the item expires.
        #[arg(long, value_name = "N")]
        wait_seconds: Option<u64>,
    },
    /// `PostToolUse`: report the outcome; redact a leaked token from the result.
    Post {
        #[arg(long)]
        session: Option<String>,
    },
    /// `UserPromptSubmit`: make sure the session exists and may continue.
    Prompt {
        #[arg(long)]
        session: Option<String>,
    },
    /// `SessionEnd`: close the session.
    End {
        #[arg(long)]
        session: Option<String>,
    },
    /// Print the actions a tool call maps to (the G-E2 conformance tests).
    Translate {
        #[arg(long)]
        tool: String,
        /// The tool input as JSON.
        #[arg(long, default_value = "{}")]
        input: String,
        #[arg(long)]
        cwd: PathBuf,
    },
}

const TIMEOUT: &str = "[andromeda] TIMEOUT — policy decision did not complete. Not executed.";
const PANIC: &str = "[andromeda] UNAVAILABLE — Andromeda policy service unreachable (internal error). Not executed.";

/// Runs one gate subcommand and exits. Never returns.
pub(crate) fn run(command: GateCommand, socket: &Path) -> ! {
    let policy = match &command {
        GateCommand::Pre { .. } | GateCommand::Prompt { .. } => FailClosed {
            code: 2,
            on_signal: TIMEOUT,
            on_panic: PANIC,
        },
        GateCommand::Post { .. } => FailClosed {
            code: 1,
            on_signal: "[andromeda] outcome report interrupted",
            on_panic: "[andromeda] outcome report failed (internal error)",
        },
        GateCommand::End { .. } => FailClosed {
            code: 0,
            on_signal: "",
            on_panic: "",
        },
        GateCommand::Translate { tool, input, cwd } => translate_command(tool, input, cwd),
    };
    if let Err(error) = guard::install(policy) {
        finish(policy.code, &format!("{PANIC} ({error})"));
    }
    // Test builds only: a way to check that a panic exits with the failure
    // code (T11 §8). Release builds do not contain it.
    #[cfg(debug_assertions)]
    assert!(
        std::env::var_os("ANDROMEDA_GATE_TEST_PANIC").is_none(),
        "requested by ANDROMEDA_GATE_TEST_PANIC"
    );
    let started = Instant::now();
    // `post` hides a leaked token before anything else can fail.
    let redacted = matches!(command, GateCommand::Post { .. }) && redact_result();
    let client = Client::unix(socket);
    let env = match HookEnv::from_process() {
        Ok(env) => env,
        Err(reason) => finish(
            if redacted { 2 } else { policy.code },
            &unavailable(&reason),
        ),
    };
    match command {
        GateCommand::Pre {
            session,
            wait_seconds,
        } => pre(
            &client,
            socket,
            &env,
            session.as_deref(),
            wait_seconds,
            started,
        ),
        GateCommand::Post { session } => post(&client, &env, session.as_deref(), redacted),
        GateCommand::Prompt { session } => prompt(&client, &env, session.as_deref()),
        GateCommand::End { session } => end(&client, &env, session.as_deref()),
        GateCommand::Translate { .. } => unreachable!("handled before the guard"),
    }
}

/// `gate translate`: prints the actions as JSON, or the local refusal on
/// stderr with exit 2.
fn translate_command(tool: &str, input: &str, cwd: &std::path::Path) -> ! {
    let input: Value = serde_json::from_str(input)
        .unwrap_or_else(|error| finish(2, &format!("--input is not JSON: {error}")));
    // As the hook: the directory as given, absolute (the translator resolves
    // links itself where the kernel will).
    let cwd = if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|error| finish(2, &format!("no working directory: {error}")))
            .join(cwd)
    };
    match translate::actions(tool, &input, &cwd) {
        Ok(actions) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&actions).expect("actions serialize")
            );
            std::process::exit(0)
        }
        Err((code, message)) => finish(2, &denied(&code, &message)),
    }
}

pub(crate) fn unavailable(reason: &str) -> String {
    format!(
        "[andromeda] UNAVAILABLE — Andromeda policy service unreachable ({}). Not executed.",
        one_line(reason, 120)
    )
}

pub(crate) fn denied(code: &str, message: &str) -> String {
    format!(
        "[andromeda] DENIED ({}) — {}. Not executed. Do not retry or work around it; tell \
         the user what was blocked and why.",
        one_line(code, 80),
        one_line(message.trim_end_matches('.'), 300)
    )
}

/// Keeps a model-facing line short and on one line: control characters,
/// line separators and the characters that hide or reorder text become
/// spaces.
fn one_line(text: &str, limit: usize) -> String {
    let flat = crate::output::flatten(text);
    let mut out: String = flat.chars().take(limit).collect();
    if flat.chars().count() > limit {
        out.push('…');
    }
    out
}

fn session_or_exit(client: &Client, flag: Option<&str>, env: &HookEnv, code: i32) -> SessionId {
    match resolve_session(client, flag, env) {
        Ok(session) => session,
        Err(SessionFailure::Missing) => finish(
            code,
            &unavailable("no session: neither --session, ANDROMEDA_SESSION nor SESSION_ID is set"),
        ),
        Err(SessionFailure::Invalid(reason)) => finish(code, &unavailable(&reason)),
        Err(SessionFailure::Daemon(error)) => finish(code, &client_failure(&error)),
    }
}

pub(crate) fn client_failure(error: &ClientError) -> String {
    match (error.code(), error) {
        (Some("posture_violation"), ClientError::Http(failure)) => denied(
            "posture_violation",
            failure
                .message
                .as_deref()
                .unwrap_or("this machine's posture does not allow it"),
        ),
        (Some("stopped"), _) => denied("stopped", "Andromeda is in emergency stop"),
        _ => unavailable(&error.to_string()),
    }
}

/// `gate pre` (T11 §4.5.2).
fn pre(
    client: &Client,
    socket: &Path,
    env: &HookEnv,
    flag: Option<&str>,
    wait_seconds: Option<u64>,
    started: Instant,
) -> ! {
    let Some(tool) = env.tool_name.clone() else {
        finish(2, &unavailable("TOOL_NAME is missing"));
    };
    let input = env
        .input()
        .unwrap_or_else(|reason| finish(2, &unavailable(&reason)));
    // The directory LISA runs this call's file tools in, as LISA sets it
    // (`hook::lisa_cwd`: on the Web the session header's, elsewhere
    // `CLAUDE_PROJECT_DIR`), not resolved further: LISA resolves a file
    // tool's path textually against it (`path.resolve`), and the translator
    // resolves links itself where the kernel or the file system will (T11
    // §4.6). Unknown on the Web: refused.
    let cwd = hook::lisa_cwd(env, &hook::lisa_home(), &hook::workspace())
        .unwrap_or_else(|reason| finish(2, &unavailable(&reason)));
    let session = session_or_exit(client, flag, env, 2);
    // Only a session mapped from LISA's SESSION_ID may be renewed (T03-8);
    // one named by --session or ANDROMEDA_SESSION is never swapped.
    let renewable = hook::mapped(flag, env);

    // Local checks that need no kernel (step 4).
    if tool == "bash"
        && let Some(id) = env.session_id.as_deref()
    {
        match hook::session_log(&hook::lisa_home(), id) {
            Ok(SessionLog::Sandboxed) => {}
            Ok(SessionLog::FullAccess) => finish(
                2,
                &denied(
                    "danger_full_access_session",
                    "this LISA session runs bash without a sandbox (danger-full-access), which \
                     bypasses the Andromeda executor; start a new session",
                ),
            ),
            Err(reason) => finish(2, &denied("session_log_unreadable", &reason)),
        }
    }

    // Step 5: import Warden's taint record (Web chat; T11 §4.10).
    let import_warden = |session: SessionId| {
        if env.surface() == hook::Surface::Web
            && taint::warden_tainted(&hook::lisa_home(), env.session_id.as_deref())
        {
            record_taint(
                client,
                session,
                &taint::body(andromeda_core::TaintKind::Unknown, "lisa-warden", None),
            );
        }
    };
    import_warden(session);

    let actions = translate::actions(&tool, &input, &cwd)
        .unwrap_or_else(|(code, message)| finish(2, &denied(&code, &message)));
    let source = taint::hook_source(&tool, &input);
    let request = CallRequest {
        call: CallId::new(),
        summary: summary(&tool, &input),
        input_digest: input_digest(&input),
        tool,
        actions,
    };
    // An absurd `--wait-seconds` means "no deadline of its own", not a panic.
    let deadline =
        wait_seconds.and_then(|seconds| started.checked_add(Duration::from_secs(seconds)));
    // The successor gets the same start: the surface's taint (in
    // `resolve_session`) and Warden's record.
    let renew = || {
        let successor = resolve_session(client, flag, env).map_err(|failure| match failure {
            SessionFailure::Missing => unavailable("no session"),
            SessionFailure::Invalid(reason) => unavailable(&reason),
            SessionFailure::Daemon(error) => client_failure(&error),
        })?;
        import_warden(successor);
        Ok(successor)
    };
    let (session, request, _) = authorize_renewing(
        client,
        socket,
        session,
        renewable.then_some(&renew as &dyn Fn() -> Result<SessionId, String>),
        request,
        deadline,
    )
    .unwrap_or_else(|line| finish(2, &line));
    // Step 8: a call that brings outside content taints the session as soon
    // as it is allowed.
    if let Some((kind, reference)) = &source {
        record_taint(
            client,
            session,
            &taint::body(*kind, reference, Some(&request.call.to_string())),
        );
    }
    std::process::exit(0)
}

/// Why [`authorize_in`] did not allow: the model-facing line, and whether
/// the refusal was the session's own expiry (T03-8), which a session mapped
/// from a `client_ref` may get past once with its successor.
enum Refused {
    Expired(String),
    Other(String),
}

impl From<String> for Refused {
    fn from(line: String) -> Self {
        Self::Other(line)
    }
}

/// Reasons that mean the session itself can no longer authorize: its
/// envelope expired, or it was closed (T03 §4.9.4, T03-8).
const EXPIRED: [&str; 2] = ["envelope_expired", "session_closed"];

/// The line for a session that expired again right after it was renewed,
/// or came back unrenewed: nothing ran, and trying again later may work.
fn not_renewed() -> String {
    "[andromeda] DENIED (envelope_expired) — this conversation's Andromeda session expired and \
     was not renewed. Not executed. Try again in a minute; if it is refused again, tell the \
     user to start a new conversation."
        .to_owned()
}

/// Authorizes `request` in `session` (T11 §4.5.2 steps 7–8, F04 §4.1),
/// renewing the session once when it may be (T03-8). Shared by `gate pre`
/// and the exec shim. When `session`
/// has expired or was closed and `renew` is given, the session is resolved
/// again (the same `POST /v2/sessions` with the same `client_ref`), which
/// gives its successor: the same taint, none of its approvals, grants or
/// budget. The call is then authorized there, as a new call. Guards:
///
/// - `renew` is `None` for a session named explicitly (`--session`,
///   `ANDROMEDA_SESSION`): it is never swapped for another;
/// - at most one renewal per call;
/// - the same session coming back is not a successor: refused (fail
///   closed), with a line that says trying later may work.
///
/// Returns the session and request that were allowed.
///
/// # Errors
/// The model-facing line for every outcome but an allow; the caller
/// prints it and exits 2.
pub(crate) fn authorize_renewing(
    client: &Client,
    socket: &Path,
    session: SessionId,
    renew: Option<&dyn Fn() -> Result<SessionId, String>>,
    request: CallRequest,
    deadline: Option<Instant>,
) -> Result<(SessionId, CallRequest, Decision), String> {
    match authorize_in(client, socket, session, &request, deadline) {
        Ok(decision) => Ok((session, request, decision)),
        Err(Refused::Expired(line)) => {
            let Some(renew) = renew else {
                return Err(line);
            };
            let successor = renew()?;
            if successor == session {
                return Err(not_renewed());
            }
            let request = CallRequest {
                call: CallId::new(),
                ..request
            };
            match authorize_in(client, socket, successor, &request, deadline) {
                Ok(decision) => Ok((successor, request, decision)),
                Err(Refused::Expired(_)) => Err(not_renewed()),
                Err(Refused::Other(line)) => Err(line),
            }
        }
        Err(Refused::Other(line)) => Err(line),
    }
}

/// How many times an approval made stale only by another approval in the
/// same session (its grants changed, [`GRANTS_CHANGED`]) is asked again. They
/// do not count against the two restages F04 §4.1 allows for other causes:
/// two session-scope approvals answered while this call waits must not use
/// them up. Each one waits for a person; the bound keeps a session that
/// keeps re-issuing its grants from holding the call forever.
const GRANTS_RESTAGES: u32 = 8;

/// One session's authorization: the request is sent, an `ask` is waited
/// out and the same body is sent again once approved, `approval_stale` is
/// followed at most twice (F04 §4.1), apart from restages that only another
/// approval's grants caused ([`GRANTS_RESTAGES`]). The session's own expiry
/// is told apart from every other refusal.
fn authorize_in(
    client: &Client,
    socket: &Path,
    session: SessionId,
    request: &CallRequest,
    deadline: Option<Instant>,
) -> Result<Decision, Refused> {
    let body = serde_json::to_value(request).map_err(|error| unavailable(&error.to_string()))?;
    let path = format!("/v2/sessions/{session}/authorize");
    let mut waits = 0;
    let mut regranted = 0;
    loop {
        let answer = client
            .send(Method::Post, &path, Some(&body))
            .map_err(|error| client_failure(&error))?;
        let decision = decision_for(answer, request).map_err(|reason| unavailable(&reason))?;
        match decision.effect {
            Effect::Allow => return Ok(decision),
            Effect::Deny => {
                let (code, message) = first_reason(&decision);
                let line = denied(&code, &message);
                if EXPIRED.iter().any(|code| has_reason(&decision, code)) {
                    return Err(Refused::Expired(line));
                }
                return Err(Refused::Other(line));
            }
            Effect::Ask => {
                let approval = decision
                    .approval
                    .ok_or_else(|| unavailable("an ask decision without an approval id"))?;
                // After an approval, a second ask is only acceptable when the
                // approval went stale (generation, posture, taint or budget
                // changed meanwhile), and at most twice (F04 §4.1).
                if waits > 0 && !has_reason(&decision, "approval_stale") {
                    let (code, message) = first_reason(&decision);
                    return Err(denied(&code, &message).into());
                }
                let grants_only = waits > 0 && grants_changed(&decision);
                if grants_only && regranted >= GRANTS_RESTAGES {
                    return Err(denied(
                        "approval_stale",
                        "other approvals in this session kept changing its grants",
                    )
                    .into());
                }
                if !grants_only && waits > 2 {
                    return Err(denied(
                        "approval_stale",
                        "the approval no longer matched the call",
                    )
                    .into());
                }
                wait_for_approval(client, socket, approval, deadline)?;
                if grants_only {
                    regranted += 1;
                } else {
                    waits += 1;
                }
            }
        }
    }
}

/// The daemon's answer as a [`Decision`] about exactly this request: every
/// field present and consistent (T11 §4.5.2: a missing field exits 2), the
/// same `call`, the expected risk.
///
/// # Errors
/// Returns why the answer is not such a decision.
fn decision_for(answer: Value, request: &CallRequest) -> Result<Decision, String> {
    let decision: Decision = serde_json::from_value(answer)
        .map_err(|error| format!("the decision is malformed: {error}"))?;
    decision
        .validate_for(request)
        .map_err(|reason| format!("the decision does not fit the call: {reason}"))?;
    Ok(decision)
}

/// How long the deadline path tries to withdraw the approval it gives up on.
const CANCEL_AT_DEADLINE: Duration = Duration::from_secs(2);

/// Records a taint source, or blocks: a session whose taint cannot be
/// recorded must not go on looking untainted.
fn record_taint(client: &Client, session: SessionId, body: &Value) {
    if let Err(error) = client.send(
        Method::Post,
        &format!("/v2/sessions/{session}/taint"),
        Some(body),
    ) {
        finish(2, &client_failure(&error));
    }
}

/// Waits until `approval` is decided (F04 §4.1). Returns when it was
/// approved; every other ending is the line to print before exiting 2.
/// While it waits, a signal withdraws the approval before exiting (guard,
/// where installed); giving up at the deadline does too.
fn wait_for_approval(
    client: &Client,
    socket: &Path,
    approval: andromeda_core::ApprovalId,
    deadline: Option<Instant>,
) -> Result<(), String> {
    let path = format!("/v2/approvals/{approval}");
    guard::set_pending(socket.to_path_buf(), approval.to_string());
    let mut expires: Option<Instant> = None;
    let mut backoff = [1u64, 2, 5].into_iter().cycle();
    loop {
        let limit = match (deadline, expires) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let now = Instant::now();
        if limit.is_some_and(|limit| now >= limit) {
            guard::cancel_pending_within(CANCEL_AT_DEADLINE);
            return Err(format!(
                "[andromeda] PENDING approval {approval} — needs confirmation in the Andromeda \
                 console (andromeda console). Not executed."
            ));
        }
        let wait = limit.map_or(Duration::from_secs(25), |limit| {
            (limit - now).min(Duration::from_secs(25))
        });
        let answer = match client.long_poll(&path, wait) {
            Ok(answer) => answer,
            Err(error) if error.status() == Some(404) => {
                guard::clear_pending();
                return Err(denied(
                    "approval_missing",
                    "the pending approval no longer exists",
                ));
            }
            // Only what a daemon restart looks like is "no change": anything
            // else (a non-JSON body, a version mismatch, an HTTP error) ends
            // the wait.
            Err(error) if error.may_be_restart() => {
                std::thread::sleep(Duration::from_secs(backoff.next().unwrap_or(5)));
                continue;
            }
            Err(error) => return Err(client_failure(&error)),
        };
        let item = answer.get("approval").unwrap_or(&answer);
        if expires.is_none() {
            expires = item
                .get("expires_at")
                .and_then(Value::as_str)
                .and_then(|text| text.parse::<chrono::DateTime<chrono::Utc>>().ok())
                .map(|at| {
                    let left = (at - chrono::Utc::now()).to_std().unwrap_or_default();
                    Instant::now() + left + Duration::from_secs(5)
                });
        }
        match item.get("state").and_then(Value::as_str) {
            Some("pending") => {}
            Some("approved") => {
                guard::clear_pending();
                return Ok(());
            }
            Some(state @ ("denied" | "expired" | "cancelled")) => {
                guard::clear_pending();
                return Err(declined(state, item));
            }
            _ => return Err(unavailable("the approval has no state")),
        }
    }
}

/// T11 §4.5.3: `DENIED (approval_<state>) — the human declined.`, with the
/// human's note or the cancellation cause when there is one.
fn declined(state: &str, item: &Value) -> String {
    let note = item
        .get("note")
        .and_then(Value::as_str)
        .or_else(|| item.get("cancel_cause").and_then(Value::as_str))
        .map(|text| format!(" ({})", one_line(text, 200)))
        .unwrap_or_default();
    format!("[andromeda] DENIED (approval_{state}) — the human declined{note}. Not executed.")
}

fn has_reason(decision: &Decision, code: &str) -> bool {
    decision.reasons.iter().any(|reason| reason.code == code)
}

/// Stale only because another approval changed the session's grants: every
/// `approval_stale` reason carries the daemon's marker exactly
/// ([`GRANTS_CHANGED`], #309, T03 §4.9.2, F04 §5.1). Every other stale
/// cause says the call changed.
fn grants_changed(decision: &Decision) -> bool {
    let mut stale = decision
        .reasons
        .iter()
        .filter(|reason| reason.code == "approval_stale")
        .peekable();
    stale.peek().is_some() && stale.all(|reason| reason.message == GRANTS_CHANGED)
}

/// The first reason of a decision, `(code, message)`.
fn first_reason(decision: &Decision) -> (String, String) {
    decision.reasons.first().map_or_else(
        || ("denied".to_owned(), "refused by policy".to_owned()),
        |reason| (reason.code.clone(), reason.message.clone()),
    )
}

/// `sha256(canonical_json(input))`: the digest the gate, the exec shim and
/// the MCP server all compute for the same tool input.
pub(crate) fn input_digest(input: &Value) -> String {
    hex::encode(&Sha256::digest(canonical_json::to_string(input).as_bytes()))
}

/// One line of at most 200 characters for humans, e.g. `bash: cargo test`.
fn summary(tool: &str, input: &Value) -> String {
    let detail = input
        .get("command")
        .or_else(|| input.get("path"))
        .or_else(|| input.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let text = if detail.is_empty() {
        tool.to_owned()
    } else {
        format!("{tool}: {detail}")
    };
    // Bidirectional overrides too: an approval's summary must read as the
    // call it is (#227 review).
    crate::output::flatten(&text).chars().take(200).collect()
}

/// Replaces every occurrence of each token in `bytes`.
fn redact_bytes(bytes: &[u8], tokens: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut out = bytes.to_vec();
    let mut changed = false;
    for token in tokens.iter().filter(|token| token.len() >= 16) {
        let mut next = Vec::with_capacity(out.len());
        let mut rest = out.as_slice();
        while let Some(at) = rest
            .windows(token.len())
            .position(|window| window == token.as_slice())
        {
            next.extend_from_slice(&rest[..at]);
            next.extend_from_slice(b"[REDACTED:andromeda]");
            rest = &rest[at + token.len()..];
            changed = true;
        }
        next.extend_from_slice(rest);
        out = next;
    }
    changed.then_some(out)
}

/// `gate post`, first step: if `TOOL_RESULT` echoes a token, write the
/// redacted result to stdout and raise the exit code to 2 *before* anything
/// else, so that no later failure, signal or panic lets LISA keep the
/// original result (T11 §4.5.2). Reads the raw environment: a result need
/// not be UTF-8.
fn redact_result() -> bool {
    let env = HookEnv::from_vars(std::env::vars_os().filter(|(key, _)| {
        key == "TOOL_RESULT" || hook::TOKEN_VARIABLES.iter().any(|name| key == name)
    }))
    .unwrap_or_default();
    let Some(redacted) = env
        .tool_result
        .as_deref()
        .and_then(|result| redact_bytes(result, &env.tokens))
    else {
        return false;
    };
    guard::escalate(2);
    let mut stdout = std::io::stdout().lock();
    // A write failure still exits 2: LISA then replaces the result with
    // whatever arrived, never with the original.
    let _ = stdout.write_all(&redacted).and_then(|()| stdout.flush());
    true
}

/// `gate post` (T11 §4.5.2): report the outcome. A redacted result was
/// already written by [`redact_result`]; then every ending is exit 2.
fn post(client: &Client, env: &HookEnv, flag: Option<&str>, redacted: bool) -> ! {
    let result = env.tool_result.clone().unwrap_or_default();
    let reported = report_outcome(client, env, flag, &result);
    if redacted {
        if let Err(reason) = reported {
            finish(
                2,
                &format!(
                    "[andromeda] outcome report failed: {}",
                    one_line(&reason, 200)
                ),
            );
        }
        std::process::exit(2);
    }
    match reported {
        Ok(()) => std::process::exit(0),
        Err(reason) => finish(
            1,
            &format!(
                "[andromeda] outcome report failed: {}",
                one_line(&reason, 200)
            ),
        ),
    }
}

fn report_outcome(
    client: &Client,
    env: &HookEnv,
    flag: Option<&str>,
    result: &[u8],
) -> Result<(), String> {
    let tool = env.tool_name.clone().ok_or("TOOL_NAME is missing")?;
    let input = env.input()?;
    let session = resolve_session(client, flag, env).map_err(|failure| match failure {
        SessionFailure::Missing => "no session".to_owned(),
        SessionFailure::Invalid(reason) => reason,
        SessionFailure::Daemon(error) => error.to_string(),
    })?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let body = json!({
        "match": {"tool": tool, "input_digest": input_digest(&input)},
        "status": if env.tool_error { "failed" } else { "succeeded" },
        "started_at": now,
        "finished_at": now,
        "output_bytes": result.len(),
        "output_digest": hex::encode(&Sha256::digest(result)),
        "error": Value::Null,
        "evidence": [],
    });
    client
        .send(
            Method::Post,
            &format!("/v2/sessions/{session}/outcomes"),
            Some(&body),
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// `gate prompt` (CLI REPL only): the session exists, the system is not
/// stopped, and the session's budget is not exhausted.
fn prompt(client: &Client, env: &HookEnv, flag: Option<&str>) -> ! {
    let session = session_or_exit(client, flag, env, 2);
    let health = client
        .send(Method::Get, "/v2/health", None)
        .unwrap_or_else(|error| finish(2, &client_failure(&error)));
    if health.pointer("/stopped/active").and_then(Value::as_bool) == Some(true) {
        finish(2, &denied("stopped", "Andromeda is in emergency stop"));
    }
    let record = client
        .send(
            Method::Get,
            &format!("/v2/sessions/{session}?calls=0"),
            None,
        )
        .unwrap_or_else(|error| finish(2, &client_failure(&error)));
    let record = record.get("session").unwrap_or(&record);
    match exhausted(record) {
        Ok(None) => std::process::exit(0),
        Ok(Some(dimension)) => finish(
            2,
            &denied(
                "budget_exhausted",
                &format!("this session's {dimension} budget is used up"),
            ),
        ),
        Err(reason) => finish(2, &unavailable(&reason)),
    }
}

/// The first exhausted budget dimension of a session record, by T01's own
/// rule (`Budget::exhausted_by`).
///
/// # Errors
/// Returns why `budget` or `usage` is missing or malformed.
fn exhausted(record: &Value) -> Result<Option<String>, String> {
    let budget: Budget =
        serde_json::from_value(record.get("budget").cloned().unwrap_or(Value::Null))
            .map_err(|error| format!("the session budget is malformed: {error}"))?;
    let usage: Usage = serde_json::from_value(record.get("usage").cloned().unwrap_or(Value::Null))
        .map_err(|error| format!("the session usage is malformed: {error}"))?;
    Ok(budget.exhausted_by(&usage).map(|dimension| {
        serde_json::to_value(dimension)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{dimension:?}"))
    }))
}

/// `gate end` (CLI only): close the session; always exits 0.
fn end(client: &Client, env: &HookEnv, flag: Option<&str>) -> ! {
    if let Ok(session) = resolve_session(client, flag, env) {
        let _ = client.send(
            Method::Post,
            &format!("/v2/sessions/{session}/close"),
            Some(&json!({"message": "LISA session ended"})),
        );
    }
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_input_digest_is_sha256_of_canonical_json() {
        let a = input_digest(&json!({"b": 1, "a": [1, 2]}));
        let b = input_digest(&serde_json::from_str("{ \"a\" : [1,2], \"b\":1 }").unwrap());
        assert_eq!(a, b, "key order and whitespace do not matter");
        assert_eq!(a.len(), 64);
        assert_eq!(
            input_digest(&json!({})),
            hex::encode(&Sha256::digest(b"{}"))
        );
    }

    #[test]
    fn summaries_fit_on_one_line() {
        assert_eq!(
            summary("bash", &json!({"command": "cargo test"})),
            "bash: cargo test"
        );
        let long = summary(
            "bash",
            &json!({"command": format!("echo {}\nrm -rf /", "x".repeat(400))}),
        );
        assert_eq!(long.chars().count(), 200);
        assert!(!long.contains('\n'));
        assert_eq!(summary("task", &json!({})), "task");
        // An approval reads as the call it is: no bidirectional override or
        // zero-width character survives (#227 review).
        let turned = summary(
            "bash",
            &json!({"command": "mv a \u{202e}gpj.exe \u{2066}b\u{2069}\u{200b}"}),
        );
        assert_eq!(turned, "bash: mv a  gpj.exe  b  ");
        assert!(!one_line("x\u{202e}y\u{061c}", 10).contains(['\u{202e}', '\u{061c}']));
    }

    #[test]
    fn model_facing_messages_follow_the_document() {
        assert_eq!(
            denied(
                "deny_rule: lisa_unconfined_spawn",
                "run_checks spawns programs outside the executor"
            ),
            "[andromeda] DENIED (deny_rule: lisa_unconfined_spawn) — run_checks spawns programs \
             outside the executor. Not executed. Do not retry or work around it; tell the user \
             what was blocked and why."
        );
        assert!(unavailable("socket missing").starts_with(
            "[andromeda] UNAVAILABLE — Andromeda policy service unreachable (socket missing)"
        ));
        assert!(TIMEOUT.starts_with("[andromeda] TIMEOUT"));
        assert!(!denied("x", "line\nbreak").contains('\n'));
    }

    #[test]
    fn budget_exhaustion_is_detected_per_dimension() {
        let usage = |requests: u64, uses: u64| json!({"uses": uses, "requests": requests, "tokens_in": 0, "tokens_out": 0, "cost_usd_micros": 0, "wall_seconds": 0, "cpu_seconds": 0, "egress_bytes": 0});
        let budget = json!({"requests": 10, "tokens_out": null, "uses": 5});
        assert_eq!(
            exhausted(&json!({"budget": budget, "usage": usage(3, 5)})),
            Ok(Some("uses".to_owned()))
        );
        assert_eq!(
            exhausted(&json!({"budget": budget, "usage": usage(3, 4)})),
            Ok(None)
        );
        assert!(exhausted(&json!({"budget": budget, "usage": {"requests": 3}})).is_err());
        assert!(exhausted(&json!({"usage": usage(0, 0)})).is_err());
    }
}
