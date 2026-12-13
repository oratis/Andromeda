//! Linux launcher: apply the sandbox to this process, then `execve` the
//! target (T06 §4.5.2). The launcher is single-threaded, so the thread-level
//! credential system calls rustix exposes act on the whole process.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{Resource, Rlimit};
use rustix::thread::{Gid, Uid};

use super::resolve::{Resolution, is_executable_file, resolve_program};
use super::spec::{
    EXIT_LAUNCH_FAILED, EXIT_NOT_EXECUTABLE, EXIT_NOT_FOUND, MAX_SPEC_BYTES, Resolved, SpawnSpec,
    StatusFailure, StatusLine, spec_paths,
};
use crate::proto::{
    Account, Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, LandlockStatus, SpawnId,
    SpawnRequest,
};

/// A step that failed before `execve`.
pub(super) struct Failure {
    pub(super) step: &'static str,
    pub(super) errno: Option<i32>,
    pub(super) message: String,
    pub(super) exit: u8,
}

impl Failure {
    pub(super) fn new(step: &'static str, message: impl Into<String>) -> Self {
        Self {
            step,
            errno: None,
            message: message.into(),
            exit: EXIT_LAUNCH_FAILED,
        }
    }

    pub(super) fn io(step: &'static str, context: &str, err: &io::Error) -> Self {
        Self {
            step,
            errno: err.raw_os_error(),
            message: format!("{context}: {err}"),
            exit: EXIT_LAUNCH_FAILED,
        }
    }

    pub(super) fn errno(step: &'static str, context: &str, err: Errno) -> Self {
        Self {
            step,
            errno: Some(err.raw_os_error()),
            message: format!("{context}: {}", io::Error::from(err)),
            exit: EXIT_LAUNCH_FAILED,
        }
    }
}

/// Run `andromeda-sandbox run --spawn <id>` with the spec in `dir`.
/// Returns only on failure; on success the process image is replaced.
pub fn run(dir: &Path, id: &SpawnId) -> ExitCode {
    // P1 (first part): only 0, 1 and 2 may be inherited. Check before this
    // process opens anything itself.
    let inherited = check_inherited_fds();
    let (spec_path, status_path) = spec_paths(dir, id);
    let mut status = match open_status(&status_path) {
        Ok(file) => file,
        Err(failure) => {
            // Without the status channel the helper only sees the exit code.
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

pub(super) enum Never {}

fn launch(spec_path: &Path, id: &SpawnId, status: &mut File) -> Result<Never, Failure> {
    // P1: read, validate and remove the spec.
    let spec: SpawnSpec = read_spec(spec_path)?;
    spec.validate(id)
        .map_err(|err| Failure::new("spec", err.to_string()))?;
    let request = &spec.request;
    let resolved = &spec.resolved;
    let launch_digest = request
        .launch_digest()
        .map_err(|err| Failure::new("spec", err.to_string()))?;
    require_single_thread()?;

    // P2: own session and process group; no controlling terminal.
    rustix::process::setsid().map_err(|e| Failure::errno("setsid", "setsid", e))?;

    // P2a (T06-18): a spawn with a terminal makes the slave the helper put
    // on 0, 1 and 2 its controlling terminal.
    if request.stdio.terminal().is_some() {
        take_terminal()?;
    }

    // P3: join the cgroup before any child can be forked. A spawn the
    // helper placed in a cgroup is limited, measured and killed through it
    // and has no RLIMIT_NPROC, so a failed join is fatal whether or not the
    // request requires a cgroup: outside its leaf it would run unlimited
    // and unkillable (#142 review). `applied.cgroup` is evidence for the
    // posture (`CgroupLimits`), so it is true only when the kernel confirms
    // the membership and both limits are numbers.
    let cgroup = match &resolved.cgroup_dir {
        Some(dir) => join_cgroup(dir, &request.limits)?,
        None if request.require.cgroup => {
            return Err(Failure::new(
                "cgroup",
                "a cgroup is required but none was resolved",
            ));
        }
        None => false,
    };

    // P4: make the target an early OOM victim. Raising needs no privilege;
    // lowering does (CAP_SYS_RESOURCE, which a container may lack), so a
    // higher inherited score is kept. `validate` lets only the kernel-daemon
    // spec go without a score or ask for a lower one.
    match (request.account, resolved.oom_score_adj) {
        (_, None) => {}
        (Account::Kernel, Some(score)) => protect_from_oom(score)?,
        (_, Some(score)) => raise_oom_score(score)?,
    }

    // Steps 1–3: identity. There is no degraded mode for these steps.
    drop_identity(resolved)?;
    // As the target, this process must not be ptrace-able by the target's
    // other processes while it still holds the root-owned status FIFO.
    // `execve` resets the flag for the target.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| Failure::errno("dumpable", "PR_SET_DUMPABLE", e))?;

    // Step 4: resource limits. Values are only ever lowered.
    let rlimits = apply_rlimits(&spec)?;

    // Step 5: no_new_privs.
    rustix::thread::set_no_new_privs(true)
        .map_err(|e| Failure::errno("no_new_privs", "PR_SET_NO_NEW_PRIVS", e))?;

    // Step 6: Landlock. Hidden paths are carved out by name, so each must
    // name a real object, reached without symlinks, as the target.
    let hidden_found = super::landlock::hidden_paths_resolve(&request.hidden_paths);
    let landlock = apply_landlock(&spec)?;
    let hidden_ok = request.hidden_paths.is_empty()
        || (hidden_found && landlock.status == LandlockStatus::FullyEnforced);

    // Step 7: seccomp, after Landlock so that a filter refusing the
    // landlock calls could never undo the ruleset. Required → must install.
    let seccomp = if request.require.seccomp {
        super::seccomp::apply(resolved.egress_tier)
            .map_err(|message| Failure::new("seccomp", message))?;
        Some(AppliedSeccomp {
            policy: super::seccomp::STANDARD.to_owned(),
            inet: resolved.egress_tier,
        })
    } else {
        None
    };

    // Step 8: working directory, and the target's umask: the workspace is
    // shared through its group, so group members keep access (T11 §4.6).
    rustix::process::chdir(&request.cwd)
        .map_err(|e| Failure::errno("chdir", &request.cwd.display().to_string(), e))?;
    rustix::process::umask(Mode::from_raw_mode(TARGET_UMASK));

    // Step 9: resolve as the target, record what was applied, exec.
    let program = match resolve_program(
        &request.program,
        request.env.get("PATH").map(String::as_str),
        is_executable_file,
    ) {
        Resolution::Found(path) => path,
        Resolution::NotFound => {
            return Err(Failure {
                step: "resolve",
                errno: None,
                message: format!("{} not found in PATH", request.program),
                exit: EXIT_NOT_FOUND,
            });
        }
    };
    let program_resolved = program
        .to_str()
        .ok_or_else(|| Failure::new("resolve", "resolved program path is not UTF-8"))?
        .to_owned();
    let applied = Applied {
        spawn_id: request.spawn_id,
        launch_digest,
        program_resolved,
        uid: resolved.uid,
        gid: resolved.gid,
        groups: resolved.groups.clone(),
        no_new_privs: true,
        rlimits,
        landlock,
        seccomp,
        cgroup,
        hidden_ok,
        caps: Vec::new(),
        mount_ns: None,
    };
    let line = StatusLine::Applied(Box::new(applied))
        .to_line()
        .map_err(|err| Failure::new("status", err.to_string()))?;
    status
        .write_all(line.as_bytes())
        .map_err(|err| Failure::io("status", "status channel", &err))?;
    Err(exec(request, &program))
}

/// The umask the target starts with.
pub const TARGET_UMASK: u32 = 0o007;

/// P2a: `ioctl(0, TIOCSCTTY, 0)`, then check that fd 0 is now the
/// controlling terminal of this session. Argument 0 never steals a
/// terminal that is another session's (stealing needs `CAP_SYS_ADMIN`
/// besides). Anything else than our own new session behind fd 0 fails
/// closed with 125: no target runs on a terminal that is not its own.
pub(super) fn take_terminal() -> Result<(), Failure> {
    let stdin = io::stdin();
    rustix::process::ioctl_tiocsctty(&stdin)
        .map_err(|e| Failure::errno("controlling_tty", "TIOCSCTTY", e))?;
    let session = rustix::termios::tcgetsid(&stdin)
        .map_err(|e| Failure::errno("controlling_tty", "tcgetsid", e))?;
    if session != rustix::process::getpid() {
        return Err(Failure::new(
            "controlling_tty",
            format!(
                "the terminal on fd 0 belongs to session {}, not this one",
                session.as_raw_nonzero()
            ),
        ));
    }
    Ok(())
}

/// The kernel's view of this process's cgroup, as a path under the
/// cgroup2 mount.
fn own_cgroup() -> Option<std::path::PathBuf> {
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let relative = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    Some(Path::new(super::spec::CGROUP_ROOT).join(relative.trim_start_matches('/')))
}

/// P3: write this PID into `dir/cgroup.procs` without ever creating the
/// file, confirm through `/proc/self/cgroup`, and check that `memory.max`
/// and `pids.max` hold what the helper writes for the request (memory
/// rounded down to pages as the kernel stores it, `max` when none; the
/// default `pids.max` when none). Returns whether both are limits.
pub(super) fn join_cgroup(dir: &Path, limits: &crate::proto::SpawnLimits) -> Result<bool, Failure> {
    let procs = dir.join("cgroup.procs");
    let shown = procs.display().to_string();
    let fd = rustix::fs::open(
        &procs,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| Failure::errno("cgroup", &shown, e))?;
    File::from(fd)
        .write_all(std::process::id().to_string().as_bytes())
        .map_err(|err| Failure::io("cgroup", &shown, &err))?;
    if own_cgroup().as_deref() != Some(dir) {
        return Err(Failure::new(
            "cgroup",
            format!("/proc/self/cgroup does not show {}", dir.display()),
        ));
    }
    let (memory, pids) = crate::spawner::cgroup::leaf_limits_for(limits);
    let limited = memory != "max" && pids != "max";
    for (knob, want) in [("memory.max", memory), ("pids.max", pids)] {
        let have = std::fs::read_to_string(dir.join(knob)).unwrap_or_default();
        if have.trim() != want {
            return Err(Failure::new(
                "cgroup",
                format!("{knob} is {:?}, not {want}", have.trim()),
            ));
        }
    }
    Ok(limited)
}

/// P4: write `max(requested, current)` to `/proc/self/oom_score_adj`.
pub(super) fn raise_oom_score(requested: i32) -> Result<(), Failure> {
    const PATH: &str = "/proc/self/oom_score_adj";
    let current = std::fs::read_to_string(PATH)
        .ok()
        .and_then(|t| t.trim().parse::<i32>().ok())
        .unwrap_or(i32::MIN);
    std::fs::write(PATH, requested.max(current).to_string())
        .map_err(|err| Failure::io("oom_score_adj", PATH, &err))
}

/// P4 for `andromedad` (kernel-daemon): write `score` as asked, best-effort
/// (T06 §4.10): without `CAP_SYS_RESOURCE` the kernel refuses a lower score
/// with EACCES, and the inherited score stays. Any other error fails.
fn protect_from_oom(score: i32) -> Result<(), Failure> {
    const PATH: &str = "/proc/self/oom_score_adj";
    std::fs::write(PATH, score.to_string()).or_else(|err| {
        let refused = Errno::from_io_error(&err);
        if refused == Some(Errno::ACCESS) || refused == Some(Errno::PERM) {
            Ok(())
        } else {
            Err(Failure::io("oom_score_adj", PATH, &err))
        }
    })
}

/// Step 6: applied only when required, and then it must be fully
/// enforced: a partial ruleset is not a filesystem boundary.
fn apply_landlock(spec: &SpawnSpec) -> Result<AppliedLandlock, Failure> {
    let request = &spec.request;
    if !request.require.landlock {
        return Ok(AppliedLandlock {
            status: LandlockStatus::NotEnforced,
            abi: None,
            rules: 0,
            net: false,
            scopes: Vec::new(),
            skipped: Vec::new(),
        });
    }
    let plan =
        spec.resolved.landlock.as_ref().ok_or_else(|| {
            Failure::new("landlock", "Landlock is required but the spec has no plan")
        })?;
    required_landlock(super::landlock::apply(
        plan,
        &request.hidden_paths,
        &request.write_roots,
    ))
}

/// A required Landlock counts only when fully enforced. `apply` reports
/// `not_enforced` when the kernel has no Landlock (`probe_abi() == None`);
/// that, a partial ruleset and a ruleset error all fail closed with 125.
pub(super) fn required_landlock(
    outcome: super::landlock::Outcome,
) -> Result<AppliedLandlock, Failure> {
    match outcome {
        super::landlock::Outcome::Applied(applied)
            if applied.status == LandlockStatus::FullyEnforced =>
        {
            Ok(applied)
        }
        super::landlock::Outcome::Applied(applied) => Err(Failure::new(
            "landlock",
            format!(
                "Landlock is required but the ruleset is {:?}",
                applied.status
            ),
        )),
        super::landlock::Outcome::Failed(message) => Err(Failure::new("landlock", message)),
    }
}

fn drop_identity(resolved: &Resolved) -> Result<(), Failure> {
    let groups: Vec<Gid> = resolved.groups.iter().map(|g| Gid::from_raw(*g)).collect();
    rustix::thread::set_thread_groups(&groups)
        .map_err(|e| Failure::errno("setgroups", "setgroups", e))?;
    let gid = Gid::from_raw(resolved.gid);
    rustix::thread::set_thread_res_gid(gid, gid, gid)
        .map_err(|e| Failure::errno("setgid", "setresgid", e))?;
    let uid = Uid::from_raw(resolved.uid);
    rustix::thread::set_thread_res_uid(uid, uid, uid)
        .map_err(|e| Failure::errno("setuid", "setresuid", e))?;
    verify_identity(resolved.uid, resolved.gid, &resolved.groups)
}

fn exec(request: &SpawnRequest, program: &Path) -> Failure {
    let err = Command::new(program)
        .arg0(&request.program)
        .args(&request.args)
        .env_clear()
        .envs(&request.env)
        .exec();
    let exit = match err.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::NOENT | Errno::NOTDIR) => EXIT_NOT_FOUND,
        Some(Errno::ACCESS | Errno::NOEXEC | Errno::PERM | Errno::ISDIR) => EXIT_NOT_EXECUTABLE,
        _ => EXIT_LAUNCH_FAILED,
    };
    Failure {
        step: "exec",
        errno: err.raw_os_error(),
        message: format!("execve {}: {err}", program.display()),
        exit,
    }
}

/// No descriptor beyond standard input, output and error was inherited.
///
/// The listing's own descriptor is recognized by the pid `/proc/self`
/// resolves to, not by `getpid`: in the apt namespace's pid 1 the `/proc`
/// is still the parent namespace's until it mounts its own, so `getpid` (1)
/// never matched and the check could only fail (#262 review).
pub(super) fn check_inherited_fds() -> Result<(), Failure> {
    let pid = std::fs::read_link("/proc/self")
        .map_err(|err| Failure::io("inherited_fds", "/proc/self", &err))?;
    let own = Path::new("/proc").join(pid).join("fd");
    let entries = std::fs::read_dir("/proc/self/fd")
        .map_err(|err| Failure::io("inherited_fds", "/proc/self/fd", &err))?;
    let mut extra = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| Failure::io("inherited_fds", "/proc/self/fd", &err))?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if fd <= 2 {
            continue;
        }
        // The directory being listed is itself an open descriptor.
        match std::fs::read_link(entry.path()) {
            Ok(target) if target == own => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            _ => extra.push(fd),
        }
    }
    if extra.is_empty() {
        Ok(())
    } else {
        Err(Failure::new(
            "inherited_fds",
            format!("unexpected inherited descriptors {extra:?}"),
        ))
    }
}

pub(super) fn open_status(path: &Path) -> Result<File, Failure> {
    // Non-blocking open fails with ENXIO when the helper is not reading,
    // instead of hanging.
    let fd = rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| Failure::errno("status", &path.display().to_string(), e))?;
    rustix::fs::fcntl_setfl(&fd, OFlags::empty())
        .map_err(|e| Failure::errno("status", "fcntl", e))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|err| Failure::io("status", "fstat", &err))?;
    if !meta.file_type().is_fifo() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(Failure::new(
            "status",
            "status channel must be a root-owned FIFO without group or other access",
        ));
    }
    Ok(file)
}

pub(super) fn read_spec<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, Failure> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| Failure::errno("spec", &path.display().to_string(), e))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|err| Failure::io("spec", "fstat", &err))?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() > MAX_SPEC_BYTES
    {
        return Err(Failure::new(
            "spec",
            "spec must be a root-owned regular file without group or other access, at most 2 MiB",
        ));
    }
    let mut text = String::new();
    file.take(MAX_SPEC_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| Failure::io("spec", "read", &err))?;
    rustix::fs::unlink(path).map_err(|e| Failure::errno("spec", "unlink", e))?;
    if text.len() as u64 > MAX_SPEC_BYTES {
        return Err(Failure::new("spec", "spec grew beyond 2 MiB while reading"));
    }
    serde_json::from_str(&text).map_err(|err| Failure::new("spec", err.to_string()))
}

pub(super) fn status_field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

pub(super) fn require_single_thread() -> Result<(), Failure> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|err| Failure::io("spec", "/proc/self/status", &err))?;
    if status_field(&status, "Threads") == Some("1") {
        Ok(())
    } else {
        Err(Failure::new(
            "threads",
            "the launcher must be single-threaded before changing identity",
        ))
    }
}

/// Step 3's verification: every UID and GID slot holds the target value,
/// the groups are exactly the resolved ones, no capability survived, and
/// regaining root is refused.
fn verify_identity(uid: u32, gid: u32, groups: &[u32]) -> Result<(), Failure> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|err| Failure::io("verify_uid", "/proc/self/status", &err))?;
    let all_equal = |name: &str, want: u32| {
        status_field(&status, name).is_some_and(|v| {
            let ids: Vec<&str> = v.split_whitespace().collect();
            ids.len() == 4 && ids.iter().all(|id| id.parse() == Ok(want))
        })
    };
    if !all_equal("Uid", uid) || !all_equal("Gid", gid) {
        return Err(Failure::new(
            "verify_uid",
            "UID or GID slots differ from the target",
        ));
    }
    let have: BTreeSet<u32> = status_field(&status, "Groups")
        .unwrap_or("")
        .split_whitespace()
        .filter_map(|g| g.parse().ok())
        .collect();
    if have != groups.iter().copied().collect() {
        return Err(Failure::new(
            "verify_uid",
            "supplementary groups differ from the target",
        ));
    }
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        if status_field(&status, set).is_none_or(|v| !v.trim_start_matches('0').is_empty()) {
            return Err(Failure::new("verify_uid", format!("{set} is not empty")));
        }
    }
    match rustix::thread::set_thread_uid(Uid::ROOT) {
        Err(Errno::PERM) => Ok(()),
        Ok(()) => Err(Failure::new(
            "verify_uid",
            "setuid(0) succeeded after dropping root",
        )),
        Err(e) => Err(Failure::errno("verify_uid", "setuid(0)", e)),
    }
}

pub(super) fn lower(
    resource: Resource,
    step: &'static str,
    soft: u64,
    hard: u64,
) -> Result<u64, Failure> {
    let current = rustix::process::getrlimit(resource);
    let clamp = |value: u64| current.maximum.map_or(value, |max| value.min(max));
    let hard = clamp(hard);
    let soft = clamp(soft).min(hard);
    rustix::process::setrlimit(
        resource,
        Rlimit {
            current: Some(soft),
            maximum: Some(hard),
        },
    )
    .map_err(|e| Failure::errno("rlimit", step, e))?;
    Ok(soft)
}

fn apply_rlimits(spec: &SpawnSpec) -> Result<AppliedRlimits, Failure> {
    let r = &spec.resolved.rlimits;
    let core = lower(Resource::Core, "RLIMIT_CORE", 0, 0)?;
    let nofile = lower(Resource::Nofile, "RLIMIT_NOFILE", r.nofile, r.nofile)?;
    let cpu = spec
        .request
        .limits
        .cpu_seconds
        .map(|s| lower(Resource::Cpu, "RLIMIT_CPU", u64::from(s), u64::from(s) + 5))
        .transpose()?;
    let nproc = r
        .nproc
        .map(|n| lower(Resource::Nproc, "RLIMIT_NPROC", n, n))
        .transpose()?;
    let address_space = r
        .address_space
        .map(|n| lower(Resource::As, "RLIMIT_AS", n, n))
        .transpose()?;
    Ok(AppliedRlimits {
        core,
        nofile,
        cpu,
        nproc,
        address_space,
    })
}

/// `andromeda-sandbox killall <uid> <gid>` (T06 §4.12.8 step ③): become
/// `uid`, then send `SIGKILL` to every process that identity may signal,
/// three times 50 ms apart. That reaches processes that left their process
/// group and cgroup, which nothing else can name.
pub fn killall(uid: u32, gid: u32) -> ExitCode {
    let resolved = Resolved {
        uid,
        gid,
        groups: Vec::new(),
        cgroup_dir: None,
        rlimits: super::spec::ResolvedRlimits {
            nofile: 64,
            nproc: None,
            address_space: None,
        },
        oom_score_adj: Some(1000),
        egress_tier: crate::proto::InetRule::Allow,
        landlock: None,
    };
    if uid == 0 || gid == 0 {
        eprintln!("andromeda-sandbox killall: refusing to act as root");
        return ExitCode::from(EXIT_LAUNCH_FAILED);
    }
    if let Err(failure) = require_single_thread().and_then(|()| drop_identity(&resolved)) {
        eprintln!(
            "andromeda-sandbox killall: {}: {}",
            failure.step, failure.message
        );
        return ExitCode::from(EXIT_LAUNCH_FAILED);
    }
    for round in 0..3 {
        if round > 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // kill(-1, SIGKILL): rustix sends to `-pid`, and -1 means "every
        // process this identity may signal, except the caller".
        if let Some(all) = rustix::process::Pid::from_raw(1) {
            let _ = rustix::process::kill_process_group(all, rustix::process::Signal::KILL);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::landlock::Outcome;

    fn landlock(status: LandlockStatus) -> AppliedLandlock {
        AppliedLandlock {
            status,
            abi: Some(4),
            rules: 3,
            net: false,
            scopes: Vec::new(),
            skipped: Vec::new(),
        }
    }

    /// The ruleset of `build` cannot come out partial on its own (rights
    /// follow the probed ABI and the object type), so the mapping is
    /// checked here; `not_enforced` is what `apply` returns without
    /// Landlock (the end-to-end case is
    /// `a_required_landlock_on_a_kernel_without_it_fails_closed`).
    #[test]
    fn a_required_landlock_that_is_not_fully_enforced_exits_125() {
        for status in [
            LandlockStatus::PartiallyEnforced,
            LandlockStatus::NotEnforced,
        ] {
            let Err(failure) = required_landlock(Outcome::Applied(landlock(status))) else {
                panic!("{status:?} accepted");
            };
            assert_eq!(failure.step, "landlock");
            assert_eq!(failure.exit, EXIT_LAUNCH_FAILED);
            assert_eq!(EXIT_LAUNCH_FAILED, 125);
        }
        let Err(failure) = required_landlock(Outcome::Failed("ruleset".into())) else {
            panic!("a ruleset error accepted");
        };
        assert_eq!((failure.step, failure.exit), ("landlock", 125));
        assert!(
            required_landlock(Outcome::Applied(landlock(LandlockStatus::FullyEnforced))).is_ok()
        );
    }
}
