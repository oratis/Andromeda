//! Applying the Landlock plan (T06 §4.5.2 step 6, §4.7). Runs after the
//! identity change, so the grants are opened as the target: a path root
//! could open but the target cannot is never granted by accident.

use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
    PathFd, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus,
    Scope,
};

use super::expand::{expand, list_dir};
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

/// Add a rule; a path that does not exist (or cannot be opened as the
/// target) grants nothing. Files only get file rights.
fn grant(
    ruleset: RulesetCreated,
    path: &Path,
    rights: BitFlags<AccessFs>,
    abi: ABI,
    count: &mut u32,
) -> Result<RulesetCreated, RulesetError> {
    let Ok(fd) = PathFd::new(path) else {
        return Ok(ruleset);
    };
    let rights = if std::fs::metadata(path).is_ok_and(|m| m.is_dir()) {
        rights
    } else {
        rights & AccessFs::from_file(abi)
    };
    *count += 1;
    ruleset.add_rule(PathBeneath::new(fd, rights))
}

/// Add a write rule for a requested write root, opened without following
/// any symlink in any component (`RESOLVE_NO_SYMLINKS`). `andromedad`
/// resolved the root before sending it, but the root may not have existed
/// then: a symlink the tool account planted since must not redirect the
/// grant. A root that leads through a symlink grants nothing and is listed
/// in `skipped`.
fn grant_requested_write(
    ruleset: RulesetCreated,
    path: &Path,
    abi: ABI,
    count: &mut u32,
    skipped: &mut Vec<PathBuf>,
) -> Result<RulesetCreated, RulesetError> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags};
    let opened = rustix::fs::openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    );
    let fd = match opened {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP) => {
            skipped.push(path.to_owned());
            return Ok(ruleset);
        }
        Err(_) => return Ok(ruleset),
    };
    let is_dir = rustix::fs::fstat(&fd)
        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory);
    let rights = if is_dir {
        write_rights(abi)
    } else {
        write_rights(abi) & AccessFs::from_file(abi)
    };
    *count += 1;
    ruleset.add_rule(PathBeneath::new(fd, rights))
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
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags};
    hidden.iter().all(|path| {
        rustix::fs::openat2(
            CWD,
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .is_ok()
    })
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
    let mut exclude: Vec<PathBuf> = plan.exclude.clone();
    exclude.extend(hidden.iter().cloned());
    let (mut reads, mut writes, mut skipped) = (Vec::new(), Vec::new(), Vec::new());
    let mut requested = Vec::new();
    for root in &plan.read {
        expand(root, &exclude, &list_dir, &mut reads, &mut skipped);
    }
    // The profile's own grants are Ring 0 and checked on disk (P4); the
    // request's write roots are opened without following symlinks.
    for root in &plan.write {
        expand(root, &exclude, &list_dir, &mut writes, &mut skipped);
    }
    for root in write_roots {
        expand(root, &exclude, &list_dir, &mut requested, &mut skipped);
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
    for path in &reads {
        created = grant(created, path, read_rights(abi), abi, &mut count)?;
    }
    for path in &writes {
        created = grant(created, path, write_rights(abi), abi, &mut count)?;
    }
    for path in &requested {
        created = grant_requested_write(created, path, abi, &mut count, &mut skipped)?;
    }
    for path in &plan.devices {
        created = grant(created, path, device_rights(abi, path), abi, &mut count)?;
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
