//! Applying the Landlock plan (T06 §4.5.2 step 6, §4.7). Runs after the
//! identity change, so the grants are resolved and opened as the target: a
//! path root could open but the target cannot is never granted by
//! accident.
//!
//! Every grant root and every exclusion is first resolved to its real path,
//! and the roots are expanded by descriptor ([`super::expand`]): what is
//! granted is exactly the object that was compared with the exclusions.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
};
use rustix::fd::OwnedFd;

use super::expand::{FdWalker, expand, open_no_symlinks, real_path};
use super::spec::LandlockPlan;
use crate::proto::{AppliedLandlock, LandlockStatus};

/// The highest ABI this build handles. ABI 9 adds `RESOLVE_UNIX`, which
/// would also govern connecting to `andromedad.sock`; T06 relies on that
/// connection staying outside Landlock, so higher kernels are used at 6.
pub const MAX_ABI: u8 = 6;

fn abi_of(n: u8) -> ABI {
    match n {
        1 => ABI::V1,
        2 => ABI::V2,
        3 => ABI::V3,
        4 => ABI::V4,
        5 => ABI::V5,
        _ => ABI::V6,
    }
}

/// The kernel's Landlock ABI (capped at [`MAX_ABI`]), found by creating
/// throwaway rulesets that require each ABI's full feature set. Creating a
/// ruleset restricts nothing.
#[must_use]
pub fn probe_abi() -> Option<u8> {
    (1..=MAX_ABI).rev().find(|&n| {
        let abi = abi_of(n);
        let attempt = || -> Result<RulesetCreated, RulesetError> {
            let mut ruleset = Ruleset::default()
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(AccessFs::from_all(abi))?;
            if n >= 4 {
                ruleset = ruleset.handle_access(AccessNet::from_all(abi))?;
            }
            if n >= 6 {
                ruleset = ruleset.scope(Scope::from_all(abi))?;
            }
            ruleset.create()
        };
        attempt().is_ok()
    })
}

fn read_rights(abi: ABI) -> BitFlags<AccessFs> {
    (AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute) & AccessFs::from_all(abi)
}

fn write_rights(abi: ABI) -> BitFlags<AccessFs> {
    (read_rights(abi)
        | AccessFs::WriteFile
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::MakeSym
        | AccessFs::MakeFifo
        | AccessFs::MakeSock
        | AccessFs::RemoveDir
        | AccessFs::RemoveFile
        | AccessFs::Refer
        | AccessFs::Truncate)
        & AccessFs::from_all(abi)
}

fn device_rights(abi: ABI, path: &Path) -> BitFlags<AccessFs> {
    let mut rights = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev;
    if path == Path::new("/dev/pts") {
        rights |= AccessFs::ReadDir;
    }
    if path == Path::new("/dev/shm") {
        return write_rights(abi);
    }
    rights & AccessFs::from_all(abi)
}

/// The rights a granted object gets: files only get file rights.
fn rights_for(fd: &OwnedFd, rights: BitFlags<AccessFs>, abi: ABI) -> BitFlags<AccessFs> {
    use rustix::fs::FileType;
    let is_dir = rustix::fs::fstat(fd)
        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory);
    if is_dir {
        rights
    } else {
        rights & AccessFs::from_file(abi)
    }
}

/// A profile grant root, opened at its real path. The profile's grants
/// are Ring 0 and checked on disk (P4), but a root may be an alias (the two
/// spellings of the workspace, T12 §4.5) or lie behind a symlinked
/// `$ANDROMEDA_HOME`. The exclusions are real paths, so the root must be
/// one too, or nothing below it would compare as related to them. The real
/// path is then opened without following any symlink, so the descriptor is
/// the object that path names. A root that names nothing grants nothing;
/// one that cannot be resolved or opened is listed in `skipped`.
fn open_profile_root(root: &Path, skipped: &mut Vec<PathBuf>) -> Option<(PathBuf, OwnedFd)> {
    let real = match std::fs::canonicalize(root) {
        Ok(real) => real,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return None;
        }
        Err(_) => {
            skipped.push(root.to_owned());
            return None;
        }
    };
    if let Ok(fd) = open_no_symlinks(&real) {
        Some((real, fd))
    } else {
        skipped.push(root.to_owned());
        None
    }
}

/// A requested write root, opened without following any symlink in any
/// component (`RESOLVE_NO_SYMLINKS`). `andromedad` resolved the root before
/// sending it, but the root may not have existed then: a symlink the tool
/// account planted since must not redirect the grant. Any failure (a
/// symlink, `ENOENT`, `EACCES`, `EPERM` from a runtime that filters
/// `openat2`) grants nothing and is listed in `skipped`.
fn open_requested_root(root: &Path, skipped: &mut Vec<PathBuf>) -> Option<(PathBuf, OwnedFd)> {
    if let Ok(fd) = open_no_symlinks(root) {
        Some((root.to_owned(), fd))
    } else {
        skipped.push(root.to_owned());
        None
    }
}

/// Open each root once, by real path.
fn open_roots(
    roots: &[PathBuf],
    requested: bool,
    seen: &mut BTreeSet<PathBuf>,
    skipped: &mut Vec<PathBuf>,
) -> Vec<(PathBuf, OwnedFd)> {
    roots
        .iter()
        .filter_map(|root| {
            if requested {
                open_requested_root(root, skipped)
            } else {
                open_profile_root(root, skipped)
            }
        })
        .filter(|(real, _)| seen.insert(real.clone()))
        .collect()
}

/// Expand opened roots around the exclusions, by descriptor.
fn expand_roots(
    roots: Vec<(PathBuf, OwnedFd)>,
    exclude: &[PathBuf],
    skipped: &mut Vec<PathBuf>,
) -> Vec<OwnedFd> {
    let mut grants = Vec::new();
    for (root, fd) in roots {
        expand(&mut FdWalker, &root, fd, exclude, &mut grants, skipped);
    }
    grants.into_iter().map(|(_, fd)| fd).collect()
}

/// The exclusions as real paths: the profile's deny sets and the request's
/// hidden paths, each resolved as the target ([`real_path`]: a path that
/// does not exist yet resolves through its deepest existing ancestor, so a
/// runtime directory created later stays carved out). A path that cannot be
/// resolved at all is kept as given. A hidden path that only resolves
/// through a symlink is carved out at its target, but still leaves
/// `hidden_ok` false ([`hidden_paths_resolve`]).
fn exclusions(deny: &[PathBuf], hidden: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = deny
        .iter()
        .chain(hidden)
        .map(|path| real_path(path).unwrap_or_else(|| path.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether every hidden path names an object under exactly that name,
/// opened `O_PATH` with `RESOLVE_NO_SYMLINKS` as the target before the
/// ruleset is enforced. Landlock carves hidden paths out of the grants by
/// name (§4.7), so a hidden path that names nothing (a mount point the
/// posture can only spell with U+FFFD, T07 rule M0; a mount that moved) or
/// that leads through a symlink hides nothing: the real object stays
/// readable under its own name. Any error, `EACCES` on a component
/// included, counts as unverified, and the spawn is not attested
/// `PersonalDataHidden` (`hidden_ok` is false).
#[must_use]
pub fn hidden_paths_resolve(hidden: &[PathBuf]) -> bool {
    hidden.iter().all(|path| open_no_symlinks(path).is_ok())
}

/// What [`apply`] did, or why it could not.
pub enum Outcome {
    Applied(AppliedLandlock),
    Failed(String),
}

/// Build and enforce the plan. With `abi == None` (no Landlock) nothing is
/// done and the status is `not_enforced`.
#[must_use]
pub fn apply(plan: &LandlockPlan, hidden: &[PathBuf], write_roots: &[PathBuf]) -> Outcome {
    let Some(n) = probe_abi() else {
        return Outcome::Applied(not_enforced());
    };
    let abi = abi_of(n);
    match build(plan, hidden, write_roots, abi, n) {
        Ok(applied) => Outcome::Applied(applied),
        Err(err) => Outcome::Failed(err.to_string()),
    }
}

fn not_enforced() -> AppliedLandlock {
    AppliedLandlock {
        status: LandlockStatus::NotEnforced,
        abi: None,
        rules: 0,
        net: false,
        scopes: Vec::new(),
        skipped: Vec::new(),
    }
}

fn build(
    plan: &LandlockPlan,
    hidden: &[PathBuf],
    write_roots: &[PathBuf],
    abi: ABI,
    n: u8,
) -> Result<AppliedLandlock, RulesetError> {
    let exclude = exclusions(&plan.exclude, hidden);
    let mut skipped = Vec::new();
    let mut grants: Vec<(BitFlags<AccessFs>, OwnedFd)> = Vec::new();
    let reads = open_roots(&plan.read, false, &mut BTreeSet::new(), &mut skipped);
    for fd in expand_roots(reads, &exclude, &mut skipped) {
        grants.push((read_rights(abi), fd));
    }
    let mut seen = BTreeSet::new();
    let mut writes = open_roots(&plan.write, false, &mut seen, &mut skipped);
    writes.extend(open_roots(write_roots, true, &mut seen, &mut skipped));
    for fd in expand_roots(writes, &exclude, &mut skipped) {
        grants.push((write_rights(abi), fd));
    }
    // A device keeps the rights of the name the profile gives it.
    for device in &plan.devices {
        let opened = open_roots(
            std::slice::from_ref(device),
            false,
            &mut BTreeSet::new(),
            &mut skipped,
        );
        for fd in expand_roots(opened, &exclude, &mut skipped) {
            grants.push((device_rights(abi, device), fd));
        }
    }

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))?;
    let net = n >= 4 && plan.connect_ports.is_some();
    if net {
        ruleset = ruleset.handle_access(AccessNet::ConnectTcp)?;
    }
    let mut scopes = Vec::new();
    if n >= 6 {
        let mut wanted = BitFlags::<Scope>::empty();
        for scope in &plan.scopes {
            match scope.as_str() {
                "signal" => wanted |= Scope::Signal,
                "abstract_unix_socket" => wanted |= Scope::AbstractUnixSocket,
                _ => continue,
            }
            scopes.push(scope.clone());
        }
        if !wanted.is_empty() {
            ruleset = ruleset.scope(wanted)?;
        }
    }
    let mut created = ruleset.create()?;
    let mut count = 0;
    for (rights, fd) in grants {
        let rights = rights_for(&fd, rights, abi);
        created = created.add_rule(PathBeneath::new(fd, rights))?;
        count += 1;
    }
    if net {
        for port in plan.connect_ports.iter().flatten() {
            created = created.add_rule(NetPort::new(*port, AccessNet::ConnectTcp))?;
            count += 1;
        }
    }
    let status = created.restrict_self()?;
    Ok(AppliedLandlock {
        status: match status.ruleset {
            RulesetStatus::FullyEnforced => LandlockStatus::FullyEnforced,
            RulesetStatus::PartiallyEnforced => LandlockStatus::PartiallyEnforced,
            RulesetStatus::NotEnforced => LandlockStatus::NotEnforced,
        },
        abi: Some(n),
        rules: count,
        net,
        scopes,
        skipped,
    })
}
