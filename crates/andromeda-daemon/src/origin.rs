//! The kernel's origin check (F04 §6.2.2): an `operator` deciding over the
//! control socket must not be a process the agent's desktop reaches. The
//! CLI checks this too, but a client can be bypassed; this runs on the
//! peer PID taken when the connection was accepted (T04 §4.4), and on that
//! process only: its start time, also taken at accept, must still match.
//!
//! The predicate over `/proc` lives in [`andromeda_executor::origin`],
//! beside the privileged helper whose spawns it recognizes, so the helper's
//! own test runs it against live spawns (#305); it is re-exported here, one
//! copy for both (#287 NOTE). What only `andromedad` adds is
//! [`agent_surface`]: the check on the real `/proc` on Linux, a refusal
//! elsewhere, and evidence an operator can act on.

pub use andromeda_executor::origin::{
    MAX_ANCESTORS, OriginFacts, Roots, agent_surface_in, pts_number, spawned_below, start_time,
};

/// Why a decision from `pid` (started at `start`, both taken at accept) is
/// refused, as `details.evidence`; `None` when none of the checks hit.
/// [`agent_surface_in`] over the real `/proc` on Linux; elsewhere the check
/// cannot be made, and so refuses.
#[must_use]
pub fn agent_surface(pid: Option<i32>, start: Option<u64>, facts: &OriginFacts) -> Option<String> {
    if pid.is_none_or(|p| p <= 0) {
        return Some("the peer's PID is unknown".into());
    }
    if cfg!(target_os = "linux") {
        agent_surface_in(&Roots::system(), pid, start, facts).map(explained)
    } else {
        Some("the origin check is not available on this platform".into())
    }
}

/// The predicate's `no_new_privs` evidence names the helper's spawns only.
/// An operator refused because their own environment sets the flag must
/// hear that too, or the CLI's advice ("a container exec") sends them back
/// to an exec that has it as well (#287 re-review).
fn explained(evidence: String) -> String {
    if evidence.contains(" runs with no_new_privs") {
        format!(
            "{evidence}, and as every process does where the operator's own environment \
             sets no-new-privileges (docker run --security-opt no-new-privileges, \
             Kubernetes allowPrivilegeEscalation: false, systemd NoNewPrivileges=): no \
             decision is taken from either"
        )
    } else {
        evidence
    }
}
