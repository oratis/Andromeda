//! Narrowing the helper's own capabilities (T06 §4.4.2).
//!
//! Capability sets are per thread; the helper narrows them on its main
//! thread before it starts the async runtime, so every later thread and
//! every launcher it executes inherits the narrowed sets.

use std::io;

use rustix::thread::{
    CapabilitySet, CapabilitySets, capabilities, capability_is_in_bounding_set,
    remove_capability_from_bounding_set, set_capabilities,
};

/// Kept for the helper's lifetime and inherited by the launcher.
pub const RESIDENT: CapabilitySet = CapabilitySet::SETUID
    .union(CapabilitySet::SETGID)
    .union(CapabilitySet::KILL);

/// Kept in the effective set only until step 8 has placed the socket:
/// `CHOWN` hands it to the kernel account, `DAC_OVERRIDE` renames it into
/// the socket directory, which the kernel account owns (0755 in the
/// image; #214). Neither is in the bounding or
/// inheritable set after step 7, so no launcher can inherit them.
pub const UNTIL_LISTEN: CapabilitySet = CapabilitySet::CHOWN.union(CapabilitySet::DAC_OVERRIDE);

/// Lowercase names without the `CAP_` prefix, sorted.
#[must_use]
pub fn names(set: CapabilitySet) -> Vec<String> {
    let mut out: Vec<String> = set
        .iter_names()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    out.sort();
    out
}

/// The capabilities this thread holds before narrowing.
///
/// # Errors
/// `capget` failed.
pub fn current() -> io::Result<CapabilitySets> {
    Ok(capabilities(None)?)
}

/// Step 7: drop everything except [`RESIDENT`] from the bounding and
/// inheritable sets (`SETPCAP` last), and everything except [`RESIDENT`]
/// and [`UNTIL_LISTEN`] from the effective and permitted sets.
///
/// # Errors
/// Any failing `prctl` or `capset`. The helper then refuses to start.
pub fn narrow_for_listen() -> io::Result<()> {
    for (_, cap) in CapabilitySet::all().iter_names() {
        if RESIDENT.contains(cap) || cap == CapabilitySet::SETPCAP {
            continue;
        }
        let context = |err: rustix::io::Errno| {
            io::Error::new(err.kind(), format!("bounding set {cap:?}: {err}"))
        };
        if capability_is_in_bounding_set(cap).map_err(context)? {
            remove_capability_from_bounding_set(cap).map_err(context)?;
        }
    }
    if capability_is_in_bounding_set(CapabilitySet::SETPCAP)? {
        remove_capability_from_bounding_set(CapabilitySet::SETPCAP)?;
    }
    let held = capabilities(None)?;
    let keep = held.permitted & (RESIDENT | UNTIL_LISTEN);
    set_capabilities(
        None,
        CapabilitySets {
            effective: keep,
            permitted: keep,
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(|err| io::Error::new(err.kind(), format!("capset: {err}")))?;
    Ok(())
}

/// What the apt worker (T06 §4.4.3) holds in its permitted and bounding
/// sets: the package-manager capabilities and `SETPCAP`, which the
/// launcher's root mode needs to narrow its bounding set and securebits.
pub const APT_WORKER: CapabilitySet = CapabilitySet::CHOWN
    .union(CapabilitySet::DAC_OVERRIDE)
    .union(CapabilitySet::FOWNER)
    .union(CapabilitySet::FSETID)
    .union(CapabilitySet::SETFCAP)
    .union(CapabilitySet::SETPCAP);

/// What the worker raises to effective for a snapshot, a check or a
/// restore: reading and writing what root does not own, and putting
/// owners and modes back.
pub const APT_WORKER_RAISED: CapabilitySet = CapabilitySet::CHOWN
    .union(CapabilitySet::DAC_OVERRIDE)
    .union(CapabilitySet::FOWNER);

/// The worker's narrowing, before anything else it does: the bounding set
/// to [`APT_WORKER`] (`SETPCAP` is kept, so it goes last only in the
/// launcher), permitted to [`APT_WORKER`], effective and inheritable empty,
/// ambient cleared.
///
/// # Errors
/// Any failing `prctl` or `capset`; the worker then exits.
pub fn narrow_apt_worker() -> io::Result<()> {
    for (_, cap) in CapabilitySet::all().iter_names() {
        if APT_WORKER.contains(cap) {
            continue;
        }
        if capability_is_in_bounding_set(cap)? {
            remove_capability_from_bounding_set(cap)?;
        }
    }
    rustix::thread::clear_ambient_capability_set()?;
    let held = capabilities(None)?;
    if !held.permitted.contains(APT_WORKER) {
        return Err(io::Error::other(
            "the apt worker started without the package-manager capabilities",
        ));
    }
    set_effective(CapabilitySet::empty())
}

/// Set the effective set (within [`APT_WORKER`]) of this thread.
///
/// # Errors
/// `capset` failed.
pub fn set_effective(effective: CapabilitySet) -> io::Result<()> {
    set_capabilities(
        None,
        CapabilitySets {
            effective: effective & APT_WORKER,
            permitted: APT_WORKER,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    Ok(())
}

/// After step 8: keep only [`RESIDENT`], dropping [`UNTIL_LISTEN`].
///
/// # Errors
/// `capset` failed.
pub fn drop_startup_only() -> io::Result<CapabilitySet> {
    let held = capabilities(None)?;
    let keep = held.permitted & RESIDENT;
    set_capabilities(
        None,
        CapabilitySets {
            effective: keep,
            permitted: keep,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    Ok(keep)
}
