//! Named crash points for the crash-injection suite (T03 §6, T03-12),
//! compiled only with the `fault-injection` feature.
//!
//! A test child process arms one point and runs a workload; when the code
//! reaches that point the process aborts, leaving the files exactly as a
//! killed kernel leaves them (records are written straight to their files,
//! nothing is buffered in the process). The parent restarts over them and
//! checks the invariants I1–I7. The migration points M1–M4 are the
//! volume's own crash points (`volume::Faults`), which stop the step in
//! place.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// The points of T03 §6 that are not the volume's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CrashPoint {
    /// W1: the audit record of a transaction is written, the record after
    /// it (the session record) is not.
    W1 = 1,
    /// W2: every record of a transaction is written, nothing synced. U1 is
    /// this point in the ledger's `reserve` transaction.
    W2,
    /// W3: the batch's audit records are synced, the next log's are not.
    W3,
    /// W4: every log of the batch is synced, nothing acknowledged.
    W4,
    /// C1: a checkpoint's temporary file is written and synced, not renamed.
    C1,
    /// C2: the checkpoint is renamed, its directory not synced.
    C2,
    /// S1: a session's `closed` record is written (and its checkpoint),
    /// its directory not moved to `closed/`.
    S1,
    /// A1: audit rotation: the old segment is synced, the new one not
    /// created.
    A1,
    /// A2: the new segment is created, its first record not written.
    A2,
    /// P1: audit retention: `audit.pruned` and its anchor are written, no
    /// segment deleted.
    P1,
    /// U2: a reservation's actual usage is known, its `settle` record not
    /// written.
    U2,
    /// G1: a re-issued envelope is signed, its `resigned` record not written.
    G1,
    /// H1: an append made `head.json` due (`head_every_records`); it is
    /// acknowledged, the head not saved.
    H1,
    /// H2: that `head.json` is saved; a rotation due with it not started.
    H2,
    /// R1: an append made the segment due for rotation (size or age); it
    /// is acknowledged, the rotation not started.
    R1,
    /// R2: the rotation is done (the new segment open), the audit log's own
    /// state not updated.
    R2,
}

static ARMED: AtomicU8 = AtomicU8::new(0);
static POWER_LOSS: AtomicBool = AtomicBool::new(false);

/// Abort the process when the code next reaches `point`. Only for a test
/// child process whose files the parent then recovers.
pub fn arm(point: CrashPoint) {
    ARMED.store(point as u8, Ordering::SeqCst);
}

/// [`arm`], as a power loss rather than a kill: at W2 the writer first cuts
/// every log back to its last synced head (what was written and not synced
/// is lost, as the page cache is after a power cut), then aborts. A kill
/// cannot tell synced writes from unsynced ones; this can (T03 §6).
pub fn arm_power_loss(point: CrashPoint) {
    POWER_LOSS.store(true, Ordering::SeqCst);
    arm(point);
}

/// Whether `point` is armed as a power loss.
pub(crate) fn power_loss_at(point: CrashPoint) -> bool {
    POWER_LOSS.load(Ordering::SeqCst) && ARMED.load(Ordering::SeqCst) == point as u8
}

/// Called at each point (through `crash_point!`).
pub(crate) fn reached(point: CrashPoint) {
    if ARMED.load(Ordering::SeqCst) == point as u8 {
        eprintln!("andromeda-runtime: crash point {point:?} reached, aborting");
        std::process::abort();
    }
}
