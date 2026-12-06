//! The launcher's root mode for the apt channel (T06 §4.4.3):
//! `andromeda-sandbox run --apt <launch_id>`.
//!
//! The apt worker starts it with its permitted set (the five
//! package-manager capabilities and `SETPCAP`, and `SYS_ADMIN` when the
//! channel's anchors are read-only). Under [`AnchorMode::ReadOnly`] it
//! first sets up the mount and PID namespace ([`super::apt_ns`]); the
//! namespace's pid 1 then continues below. It keeps UID 0, narrows the
//! bounding set to the five, locks the ambient set, drops `SETPCAP` last,
//! and then applies the phase's plan from [`crate::package`]: cgroup,
//! rlimits, `no_new_privs`, Landlock (ABI 4 or later, with the network
//! rule), the package-manager seccomp policy, and the fixed command line.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use rustix::fs::Mode;
use rustix::process::Resource;
use rustix::thread::{CapabilitiesSecureBits, CapabilitySet, CapabilitySets};

use super::apt_ns::{self, InitInput, Link};
use super::linux::{
    Failure, Never, check_inherited_fds, join_cgroup, lower, open_status, raise_oom_score,
    read_spec, require_single_thread, required_landlock, status_field,
};
use super::spec::{EXIT_LAUNCH_FAILED, EXIT_NOT_EXECUTABLE, StatusFailure, StatusLine};
use crate::package::{self, APT_CAPS, AptSpec};
use crate::proto::{
    AnchorMode, Applied, AppliedMountNs, AppliedRlimits, AppliedSeccomp, AptPhase, LandlockStatus,
    SpawnId,
};

/// The capabilities an apt phase keeps.
pub const KEEP: CapabilitySet = CapabilitySet::CHOWN
    .union(CapabilitySet::DAC_OVERRIDE)
    .union(CapabilitySet::FOWNER)
    .union(CapabilitySet::FSETID)
    .union(CapabilitySet::SETFCAP);

/// The lowest Landlock ABI the channel runs on: 4 restricts TCP connect.
pub const MIN_ABI: u8 = 4;

/// Run `andromeda-sandbox run --apt <id>` with the spec in `dir`.
pub fn run(dir: &Path, id: &SpawnId) -> ExitCode {
    let inherited = check_inherited_fds();
    let spec_path = dir.join(package::spec_file_name(id));
    let status_path = dir.join(super::spec::status_file_name(id));
    let mut status = match open_status(&status_path) {
        Ok(file) => file,
        Err(failure) => {
            eprintln!("andromeda-sandbox: {}: {}", failure.step, failure.message);
            return ExitCode::from(failure.exit);
        }
    };
    let failure = match inherited.and_then(|()| launch(&spec_path, id, &mut status)) {
        Ok(never) => match never {},
        Err(failure) => failure,
    };
    let line = StatusLine::Failed(StatusFailure {
        step: failure.step.to_owned(),
        errno: failure.errno,
        message: failure.message,
    });
    if let Ok(text) = line.to_line() {
        let _ = status.write_all(text.as_bytes());
    }
    ExitCode::from(failure.exit)
}

/// The capability sets as `/proc/self/status` prints them.
fn caps_field(status: &str, name: &str) -> Option<u64> {
    u64::from_str_radix(status_field(status, name)?, 16).ok()
}

/// Narrow to [`KEEP`]: the bounding set first (that needs `SETPCAP`), then
/// the securebits (also `SETPCAP`), then `SETPCAP` itself, the ambient set
/// and finally permitted, effective and inheritable. Verified through
/// `/proc/self/status`; there is no degraded mode.
fn narrow() -> Result<(), Failure> {
    use rustix::thread::{
        capability_is_in_bounding_set, clear_ambient_capability_set,
        remove_capability_from_bounding_set, set_capabilities, set_capabilities_secure_bits,
    };
    let caps = |e| Failure::errno("caps", "capabilities", e);
    for (_, cap) in CapabilitySet::all().iter_names() {
        if KEEP.contains(cap) || cap == CapabilitySet::SETPCAP {
            continue;
        }
        if capability_is_in_bounding_set(cap).map_err(caps)? {
            remove_capability_from_bounding_set(cap).map_err(caps)?;
        }
    }
    // No ambient capabilities can ever be raised, and keep-caps is off
    // for good; locked so no later process can change either.
    set_capabilities_secure_bits(
        CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE
            | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE_LOCKED
            | CapabilitiesSecureBits::KEEP_CAPS_LOCKED,
    )
    .map_err(|e| Failure::errno("caps", "PR_SET_SECUREBITS", e))?;
    if capability_is_in_bounding_set(CapabilitySet::SETPCAP).map_err(caps)? {
        remove_capability_from_bounding_set(CapabilitySet::SETPCAP).map_err(caps)?;
    }
    clear_ambient_capability_set().map_err(caps)?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: KEEP,
            permitted: KEEP,
            inheritable: KEEP,
        },
    )
    .map_err(|e| Failure::errno("caps", "capset", e))?;
    verify()
}

fn verify() -> Result<(), Failure> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|err| Failure::io("verify_caps", "/proc/self/status", &err))?;
    let root = |name: &str| {
        status_field(&status, name).is_some_and(|v| {
            let ids: Vec<&str> = v.split_whitespace().collect();
            ids.len() == 4 && ids.iter().all(|id| *id == "0")
        })
    };
    if !root("Uid") || !root("Gid") {
        return Err(Failure::new("verify_caps", "UID or GID slots are not 0"));
    }
    for set in ["CapBnd", "CapPrm", "CapEff", "CapInh"] {
        if caps_field(&status, set) != Some(KEEP.bits()) {
            return Err(Failure::new(
                "verify_caps",
                format!("{set} is not the package-manager set"),
            ));
        }
    }
    if caps_field(&status, "CapAmb") != Some(0) {
        return Err(Failure::new("verify_caps", "CapAmb is not empty"));
    }
    Ok(())
}

/// The groups this process has (root keeps the helper's).
fn groups() -> Vec<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            status_field(&s, "Groups").map(|g| {
                g.split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// The program must be root-owned and writable by nobody else; `/proc/
/// self/exe` (the selfcheck) is this very launcher.
fn check_program(program: &Path) -> Result<(), Failure> {
    let meta = std::fs::metadata(program)
        .map_err(|err| Failure::io("program", &program.display().to_string(), &err))?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Failure {
            step: "program",
            errno: None,
            message: format!(
                "{} must be a root-owned file nobody else can write",
                program.display()
            ),
            exit: EXIT_NOT_EXECUTABLE,
        });
    }
    Ok(())
}

fn launch(spec_path: &Path, id: &SpawnId, status: &mut File) -> Result<Never, Failure> {
    let spec: AptSpec = read_spec(spec_path)?;
    spec.validate(id)
        .map_err(|err| Failure::new("spec", err.to_string()))?;
    require_single_thread()?;
    if !rustix::process::geteuid().is_root() {
        return Err(Failure::new("caps", "the apt launcher must run as root"));
    }

    rustix::process::setsid().map_err(|e| Failure::errno("setsid", "setsid", e))?;
    let cgroup = match &spec.resolved.cgroup_dir {
        Some(dir) => join_cgroup(dir, &spec.request.limits)?,
        None => false,
    };
    raise_oom_score(package::OOM_SCORE_ADJ)?;

    if spec.resolved.anchors == AnchorMode::ReadOnly {
        let anchors = apt_ns::enter(
            &spec.resolved.tmpdir,
            spec.resolved.ro_probe.as_deref(),
            &spec.resolved.read_only,
        )?;
        let input = InitInput {
            spec,
            cgroup,
            anchors,
        };
        return apt_ns::start_init(id, &input, status);
    }
    let command = confine(&spec, cgroup, None, &mut |line| {
        status
            .write_all(line.as_bytes())
            .map_err(|err| Failure::io("status", "status channel", &err))
    })?;
    let err = apt_ns::exec(command);
    Err(Failure {
        step: "exec",
        errno: err.raw_os_error(),
        message: format!("execve: {err}"),
        exit: EXIT_LAUNCH_FAILED,
    })
}

/// `andromeda-sandbox run --apt-init <id>`: the mount and PID namespace's
/// pid 1 (T06-18). The launcher hands it the spec on standard input.
///
/// The inherited-descriptor check runs first, before this process opens
/// anything (the link is a copy of standard input); a failure is reported
/// on the link like any other.
pub fn run_init(id: &SpawnId) -> ExitCode {
    let inherited = check_inherited_fds();
    apt_ns::run_init(id, inherited, init)
}

fn init(input: &InitInput, link: &mut Link) -> Result<Never, Failure> {
    require_single_thread()?;
    if !rustix::process::geteuid().is_root() {
        return Err(Failure::new("caps", "the apt launcher must run as root"));
    }
    apt_ns::own_proc(input)?;
    let command = confine(
        &input.spec,
        input.cgroup,
        Some(AppliedMountNs::read_only()),
        &mut |line| {
            link.status_text(line);
            Ok(())
        },
    )?;
    apt_ns::reap(command, link)
}

/// Narrow, confine and report `applied` (through `report`); returns the
/// command that runs the phase's program.
fn confine(
    spec: &AptSpec,
    cgroup: bool,
    mount_ns: Option<AppliedMountNs>,
    report: &mut dyn FnMut(&str) -> Result<(), Failure>,
) -> Result<Command, Failure> {
    let request = &spec.request;
    let launch_digest = request
        .launch_digest()
        .map_err(|err| Failure::new("spec", err.to_string()))?;
    narrow()?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| Failure::errno("dumpable", "PR_SET_DUMPABLE", e))?;

    let core = lower(Resource::Core, "RLIMIT_CORE", 0, 0)?;
    let nofile = lower(Resource::Nofile, "RLIMIT_NOFILE", 65_536, 65_536)?;
    let cpu = request
        .limits
        .cpu_seconds
        .map(|s| lower(Resource::Cpu, "RLIMIT_CPU", u64::from(s), u64::from(s) + 5))
        .transpose()?;
    rustix::thread::set_no_new_privs(true)
        .map_err(|e| Failure::errno("no_new_privs", "PR_SET_NO_NEW_PRIVS", e))?;
    // Checked as well, as the specification lists it (#187 review).
    let proc_status = std::fs::read_to_string("/proc/self/status")
        .map_err(|err| Failure::io("no_new_privs", "/proc/self/status", &err))?;
    if status_field(&proc_status, "NoNewPrivs") != Some("1") {
        return Err(Failure::new("no_new_privs", "NoNewPrivs is not set"));
    }

    let plan = package::launch_plan(spec);
    // Under the namespace, a hidden path below `/run` is not there at all.
    let hidden: Vec<_> = request
        .hidden_paths
        .iter()
        .filter(|p| mount_ns.is_none() || !p.starts_with("/run"))
        .cloned()
        .collect();
    let hidden_found = super::landlock::hidden_paths_resolve(&hidden);
    let landlock = required_landlock(super::landlock::apply(
        &plan.landlock,
        &hidden,
        &plan.write_roots,
    ))?;
    // ABI 4 or later, so the TCP connect rule is in force too.
    if landlock.abi.is_none_or(|abi| abi < MIN_ABI) || !landlock.net {
        return Err(Failure::new(
            "landlock",
            "the apt channel needs Landlock ABI 4 or later with the network rule",
        ));
    }
    let hidden_ok =
        hidden.is_empty() || (hidden_found && landlock.status == LandlockStatus::FullyEnforced);

    super::seccomp::apply_package_manager(plan.inet)
        .map_err(|message| Failure::new("seccomp", message))?;

    rustix::process::chdir("/").map_err(|e| Failure::errno("chdir", "/", e))?;
    rustix::process::umask(Mode::from_raw_mode(package::UMASK));
    if spec.phase != AptPhase::Selfcheck {
        check_program(&plan.program)?;
    }
    let applied = Applied {
        spawn_id: request.spawn_id,
        launch_digest,
        program_resolved: plan.program.display().to_string(),
        uid: 0,
        gid: 0,
        groups: groups(),
        no_new_privs: true,
        rlimits: AppliedRlimits {
            core,
            nofile,
            cpu,
            nproc: None,
            address_space: None,
        },
        landlock,
        seccomp: Some(AppliedSeccomp {
            policy: package::SECCOMP_POLICY.to_owned(),
            inet: plan.inet,
        }),
        cgroup,
        hidden_ok,
        caps: APT_CAPS.iter().map(|c| (*c).to_owned()).collect(),
        mount_ns,
    };
    let line = StatusLine::Applied(Box::new(applied))
        .to_line()
        .map_err(|err| Failure::new("status", err.to_string()))?;
    report(&line)?;
    let mut command = Command::new(&plan.program);
    command.args(&plan.args).env_clear().envs(&plan.env);
    Ok(command)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_kept_set_matches_the_published_bits() {
        assert_eq!(super::KEEP.bits(), crate::package::APT_CAP_BITS);
        let mut names: Vec<String> = super::KEEP
            .iter_names()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        names.sort();
        assert_eq!(names, crate::package::APT_CAPS);
    }
}
