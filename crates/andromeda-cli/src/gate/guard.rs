//! Fail-closed process guard for `andromeda gate` (T11 §4.5.2 step 0, §4.5.3).
//!
//! LISA v0.34.0 treats a hook that was killed by a signal as exit code 0 —
//! *allow* — and sends SIGTERM when its hook timeout fires (T11 F2). So the
//! gate catches every signal whose default action ends the process and that
//! can be caught (SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1/2, SIGALRM,
//! SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF) and exits with the subcommand's
//! failure code at once; a panic does the same. SIGKILL and the fault
//! signals cannot be caught: that residual risk is locked by a test and
//! closes with LISA's upstream change L9.
//!
//! The exit code can be raised while the command runs ([`escalate`]):
//! `gate post` raises it to 2 as soon as it has written a redacted result,
//! so an interruption after that point still makes LISA use the redacted
//! text.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use signal_hook::consts::{
    SIGALRM, SIGHUP, SIGINT, SIGPROF, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGVTALRM, SIGXCPU,
    SIGXFSZ,
};
use signal_hook::iterator::Signals;

use crate::client::{Client, Method};

/// Signals that would otherwise end the process.
const CAUGHT: [i32; 11] = [
    SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM, SIGXCPU, SIGXFSZ, SIGVTALRM,
    SIGPROF,
];

/// How long the signal path tries to withdraw a pending approval before it
/// exits. Short: until the process exits, a SIGKILL would still count as
/// allow (T11 F2).
const CANCEL_ON_SIGNAL: Duration = Duration::from_millis(300);

/// The exit code a signal or a panic leads to.
static CODE: AtomicI32 = AtomicI32::new(2);
/// An approval the gate is waiting for, withdrawn when a signal ends the
/// wait (`POST /v2/approvals/{id}/cancel`, T11 §12 item 17).
static PENDING: Mutex<Option<(PathBuf, String)>> = Mutex::new(None);

/// What a guarded subcommand does when it is interrupted.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FailClosed {
    /// Exit code on a signal or a panic: 2 (block) for `pre` and `prompt`.
    pub(crate) code: i32,
    /// Line written to stderr on a signal (shown to the model).
    pub(crate) on_signal: &'static str,
    /// Line written to stderr on a panic.
    pub(crate) on_panic: &'static str,
}

/// Installs the panic hook, then the signal thread.
///
/// # Errors
/// Returns the I/O error when the signal handlers cannot be registered or
/// the thread cannot be started; the caller must then fail closed itself.
pub(crate) fn install(policy: FailClosed) -> std::io::Result<()> {
    CODE.store(policy.code, Ordering::SeqCst);
    // The hook first: a failure below may panic, and the default hook would
    // exit 101, which LISA reads as allow.
    std::panic::set_hook(Box::new(move |_| {
        finish(CODE.load(Ordering::SeqCst), policy.on_panic)
    }));
    let mut signals = Signals::new(CAUGHT)?;
    std::thread::Builder::new()
        .name("gate-signals".to_owned())
        .spawn(move || {
            if signals.forever().next().is_some() {
                cancel_pending();
                finish(CODE.load(Ordering::SeqCst), policy.on_signal);
            }
        })?;
    Ok(())
}

/// Raises the exit code a signal or a panic leads to.
pub(crate) fn escalate(code: i32) {
    CODE.store(code, Ordering::SeqCst);
}

/// Records the approval the gate now waits for.
pub(crate) fn set_pending(socket: PathBuf, approval: String) {
    *PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((socket, approval));
}

/// Forgets the approval: it was decided.
pub(crate) fn clear_pending() {
    *PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Withdraws the pending approval, if any, within `limit`. Best effort: the
/// approval is bound to its call, so a leftover one only costs a human a
/// pointless decision.
pub(crate) fn cancel_pending_within(limit: Duration) {
    let pending = PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((socket, approval)) = pending {
        let _ = Client::unix(socket).exchange(
            Method::Post,
            &format!("/v2/approvals/{approval}/cancel"),
            Some(&serde_json::json!({})),
            limit,
        );
    }
}

fn cancel_pending() {
    cancel_pending_within(CANCEL_ON_SIGNAL);
}

/// Writes `line` to stderr and exits. `Stderr` is unbuffered; its lock is
/// only held by this process's own short writes.
pub(crate) fn finish(code: i32, line: &str) -> ! {
    let mut stderr = std::io::stderr();
    if !line.is_empty() {
        let _ = stderr.write_all(line.as_bytes());
        let _ = stderr.write_all(b"\n");
    }
    let _ = stderr.flush();
    std::process::exit(code)
}
