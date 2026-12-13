//! When `andromeda-init` starts `andromedad` again (T04 §4.11 step 7,
//! F07 §3.5): never after 65 (data) or 78 (configuration), where a retry
//! cannot help; otherwise with backoff, and not after five failures in a
//! row. In both cases the container stays up for the operator.

use std::time::Duration;

/// Exit status 65 and 78: a retry cannot help (F07 §3.5).
pub const PERMANENT: [i32; 2] = [65, 78];

/// Consecutive failures after which init stops restarting.
pub const MAX_FAILURES: u32 = 5;

/// A run this long resets the count: the failure before it was not part
/// of the same streak.
pub const STABLE_AFTER: Duration = Duration::from_secs(60);

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Code(i32),
    Signal(i32),
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Code(c) => write!(f, "status {c}"),
            Self::Signal(s) => write!(f, "signal {s}"),
        }
    }
}

/// What to do after an exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    Restart(Duration),
    /// Stop restarting; the reason is for the operator.
    Hold(String),
}

#[derive(Debug, Clone)]
pub struct RestartPolicy {
    failures: u32,
    unit: Duration,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self::with_unit(Duration::from_secs(1))
    }
}

impl RestartPolicy {
    /// Backoff `unit`, 2 × `unit`, 4 × …: one second in production.
    #[must_use]
    pub fn with_unit(unit: Duration) -> Self {
        Self { failures: 0, unit }
    }

    /// Backoff before restart number `n` (1-based): 1, 2, 4, 8 units.
    fn backoff(&self, n: u32) -> Duration {
        self.unit * (1 << n.saturating_sub(1).min(4))
    }

    /// An exit of `andromedad` after running for `ran`.
    pub fn after(&mut self, ended: Ended, ran: Duration) -> Next {
        if let Ended::Code(c) = ended
            && PERMANENT.contains(&c)
        {
            return Next::Hold(format!(
                "andromedad exited with {ended} (permanent); not restarting, the container stays up for rescue"
            ));
        }
        if ran >= STABLE_AFTER {
            self.failures = 0;
        }
        self.failures += 1;
        if self.failures >= MAX_FAILURES {
            return Next::Hold(format!(
                "andromedad failed {} times in a row (last: {ended}); not restarting, the container stays up for rescue",
                self.failures
            ));
        }
        Next::Restart(self.backoff(self.failures))
    }

    /// The privileged helper ended: both restart, with the same count.
    pub fn after_helper(&mut self, ended: Ended, ran: Duration) -> Next {
        if ran >= STABLE_AFTER {
            self.failures = 0;
        }
        self.failures += 1;
        if self.failures >= MAX_FAILURES {
            return Next::Hold(format!(
                "the privileged helper failed {} times in a row (last: {ended}); not restarting",
                self.failures
            ));
        }
        Next::Restart(self.backoff(self.failures))
    }
}
