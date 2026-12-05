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

/// Kept in the effective set only until the socket is bound and chowned.
pub const UNTIL_LISTEN: CapabilitySet = CapabilitySet::CHOWN;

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

/// After step 8: keep only [`RESIDENT`].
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
