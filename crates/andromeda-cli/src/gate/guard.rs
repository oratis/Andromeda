//! Fail-closed process guard for `andromeda gate` (T11 §4.5.2 step 0, §4.5.3).
//!
//! LISA v0.34.0 treats a hook that was killed by a signal as exit code 0 —
//! *allow* — and sends SIGTERM when its hook timeout fires (T11 F2). So the
//! gate catches SIGTERM, SIGINT and SIGHUP itself and exits with the
//! subcommand's failure code at once, and a panic does the same. SIGKILL
//! cannot be caught: that residual risk is locked by a test and closes with
//! LISA's upstream change L9.

use std::io::Write as _;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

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

/// Installs the signal thread and the panic hook.
///
/// # Errors
/// Returns the I/O error when the signal handlers cannot be registered; the
/// caller must then fail closed itself.
pub(crate) fn install(policy: FailClosed) -> std::io::Result<()> {
    let mut signals = Signals::new([SIGTERM, SIGINT, SIGHUP])?;
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            finish(policy.code, policy.on_signal);
        }
    });
    std::panic::set_hook(Box::new(move |_| finish(policy.code, policy.on_panic)));
    Ok(())
}

/// Writes `line` to stderr without taking the shared lock and exits.
pub(crate) fn finish(code: i32, line: &str) -> ! {
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(line.as_bytes());
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
    std::process::exit(code)
}
