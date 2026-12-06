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

/// What the worker also keeps when the environment grants it (T06-18 D1
/// (a)): `SYS_ADMIN`, in its permitted and bounding sets only, never
/// effective. The root-mode launcher it starts holds it effective just for
/// the mount namespace's setup; the narrowing to the five removes it there.
pub const APT_WORKER_NAMESPACE: CapabilitySet = CapabilitySet::SYS_ADMIN;

/// The helper's first act when the environment grants `CAP_SYS_ADMIN`: it
/// leaves the effective set at once. The helper never uses it; it keeps it
/// in its permitted and bounding sets only so that the apt worker it starts
/// before step 7 can (T06-18 D1 (a)), and step 7 removes it from those too
/// (#262 review: steps 1–6 ran with it effective).
///
/// # Errors
/// `capget` or `capset` failed.
pub fn lower_namespace() -> io::Result<()> {
    let held = capabilities(None)?;
    if !held.effective.contains(APT_WORKER_NAMESPACE) {
        return Ok(());
    }
    set_capabilities(
        None,
        CapabilitySets {
            effective: held.effective.difference(APT_WORKER_NAMESPACE),
            permitted: held.permitted,
            inheritable: held.inheritable,
        },
    )?;
    Ok(())
}

/// The worker's narrowing, before anything else it does: the bounding set
/// to [`APT_WORKER`] (`SETPCAP` is kept, so it goes last only in the
/// launcher) and, when held, [`APT_WORKER_NAMESPACE`]; permitted the same,
/// effective and inheritable empty, ambient cleared. Returns whether
/// `SYS_ADMIN` was held and kept.
///
/// # Errors
/// Any failing `prctl` or `capset`; the worker then exits.
pub fn narrow_apt_worker() -> io::Result<bool> {
    let held = capabilities(None)?;
    if !held.permitted.contains(APT_WORKER) {
        return Err(io::Error::other(
            "the apt worker started without the package-manager capabilities",
        ));
    }
    let namespace = held.permitted.contains(APT_WORKER_NAMESPACE);
    let keep = if namespace {
        APT_WORKER | APT_WORKER_NAMESPACE
    } else {
        APT_WORKER
    };
    for (_, cap) in CapabilitySet::all().iter_names() {
        if keep.contains(cap) {
            continue;
        }
        if capability_is_in_bounding_set(cap)? {
            remove_capability_from_bounding_set(cap)?;
        }
    }
    rustix::thread::clear_ambient_capability_set()?;
    set_effective(CapabilitySet::empty())?;
    Ok(namespace)
}

/// The worker drops `SYS_ADMIN` for good: the anchors stay detection only
/// (the namespace selfcheck failed, e.g. Docker's default `AppArmor` profile
/// denies `mount`), so nothing it starts may hold it.
///
/// `PR_CAPBSET_DROP` needs `SETPCAP` in the effective set, which the worker
/// keeps empty: it raises `SETPCAP` for the drop alone (#262 review), then
/// settles on effective empty and permitted [`APT_WORKER`], whatever
/// happened, and checks that `SYS_ADMIN` is in neither set.
///
/// # Errors
/// `prctl` or `capset` failed, or `SYS_ADMIN` is still held.
pub fn drop_namespace() -> io::Result<()> {
    let held = capabilities(None)?.permitted;
    let dropped = set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::SETPCAP,
            permitted: held,
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(io::Error::from)
    .and_then(|()| {
        if capability_is_in_bounding_set(APT_WORKER_NAMESPACE)? {
            remove_capability_from_bounding_set(APT_WORKER_NAMESPACE)?;
        }
        Ok(())
    });
    set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: APT_WORKER,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    dropped?;
    let now = capabilities(None)?;
    if capability_is_in_bounding_set(APT_WORKER_NAMESPACE)?
        || now.permitted.contains(APT_WORKER_NAMESPACE)
        || !now.effective.is_empty()
    {
        return Err(io::Error::other("CAP_SYS_ADMIN is still held"));
    }
    Ok(())
}

/// Set the effective set (within [`APT_WORKER`]) of this thread; the
/// permitted set keeps what the worker kept.
///
/// # Errors
/// `capset` failed.
pub fn set_effective(effective: CapabilitySet) -> io::Result<()> {
    let kept = capabilities(None)?.permitted & APT_WORKER_NAMESPACE;
    set_capabilities(
        None,
        CapabilitySets {
            effective: effective & APT_WORKER,
            permitted: APT_WORKER | kept,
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// The helper drops `SYS_ADMIN` from its effective set at once, and keeps
    /// it where the worker inherits it from (#262 review). Needs root with
    /// `SYS_ADMIN` effective; capability sets are per thread, so the test
    /// lowers a thread of its own.
    #[test]
    fn the_helper_lowers_sys_admin_at_once_and_keeps_it_for_the_worker() {
        let held = capabilities(None).unwrap();
        if !rustix::process::geteuid().is_root() || !held.effective.contains(APT_WORKER_NAMESPACE) {
            eprintln!("skipped: needs root with CAP_SYS_ADMIN effective");
            return;
        }
        std::thread::spawn(|| {
            lower_namespace().unwrap();
            let after = capabilities(None).unwrap();
            assert!(!after.effective.contains(CapabilitySet::SYS_ADMIN));
            assert!(after.permitted.contains(CapabilitySet::SYS_ADMIN));
            assert!(capability_is_in_bounding_set(CapabilitySet::SYS_ADMIN).unwrap());
            // Everything else stays effective; a second call changes nothing.
            assert!(after.effective.contains(CapabilitySet::SETPCAP));
            lower_namespace().unwrap();
            assert_eq!(capabilities(None).unwrap(), after);
        })
        .join()
        .unwrap();
    }

    /// The fallback of T06-18 (#262 review, blocker 1): a worker that kept
    /// `SYS_ADMIN` can drop it from its bounding and permitted sets after
    /// its own narrowing has emptied its effective set. Needs root with
    /// `SYS_ADMIN` (the CI jobs that grant it); capability sets are per
    /// thread, so the test narrows a thread of its own.
    #[test]
    fn a_narrowed_worker_drops_sys_admin_for_the_fallback() {
        let held = capabilities(None).unwrap();
        if !rustix::process::geteuid().is_root()
            || !held.permitted.contains(APT_WORKER | APT_WORKER_NAMESPACE)
        {
            eprintln!("skipped: needs root with CAP_SYS_ADMIN");
            return;
        }
        std::thread::spawn(|| {
            assert!(narrow_apt_worker().unwrap(), "SYS_ADMIN was kept");
            let narrowed = capabilities(None).unwrap();
            assert_eq!(narrowed.effective, CapabilitySet::empty());
            assert!(capability_is_in_bounding_set(CapabilitySet::SYS_ADMIN).unwrap());
            drop_namespace().unwrap();
            let after = capabilities(None).unwrap();
            assert_eq!(after.effective, CapabilitySet::empty());
            assert_eq!(after.permitted, APT_WORKER);
            assert!(!capability_is_in_bounding_set(CapabilitySet::SYS_ADMIN).unwrap());
            // The launcher still gets SETPCAP to narrow itself.
            assert!(capability_is_in_bounding_set(CapabilitySet::SETPCAP).unwrap());
            // And the worker still raises what a check needs.
            set_effective(APT_WORKER_RAISED).unwrap();
            set_effective(CapabilitySet::empty()).unwrap();
        })
        .join()
        .unwrap();
    }
}
