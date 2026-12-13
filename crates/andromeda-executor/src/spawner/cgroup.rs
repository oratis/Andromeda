//! cgroup v2 delegation and per-spawn limits (T06 §4.10.1).
//!
//! ```text
//! <base>/                 cgroup.subtree_control = +cpu +memory +pids
//! ├── supervisor/         the helper itself            cpu.weight 1000
//! ├── lisa/<spawn_id>/    harness spawns               memory.high 768 MiB, memory.max 1 GiB, pids.max 512, cpu.weight 200
//! ├── services/<id>/      tool services
//! └── exec/<spawn_id>/    executions                   pool: memory.max, memory.high = 0.9 × pool, pids.max 4096, cpu.weight 100
//! ```

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::config::CgroupBase;
use crate::proto::{Account, CgroupReport, ExitUsage, SpawnKind, SpawnRequest};

/// `pids.max` of a spawn that asks for no process limit: the per-account
/// `RLIMIT_NPROC` of the fallback, here per spawn. A cgroup spawn has no
/// `RLIMIT_NPROC`, so it must never run with `pids.max = max`.
pub const DEFAULT_PIDS_MAX: u64 = super::process::FALLBACK_NPROC;

/// What the kernel stores for `memory.max = bytes`: it rounds down to the
/// page size. The helper writes this value and the launcher expects it.
#[must_use]
pub fn memory_max(bytes: u64) -> u64 {
    let page = u64::try_from(rustix::param::page_size()).unwrap_or(4096);
    bytes / page * page
}

/// The `memory.max` and `pids.max` a spawn's cgroup holds for `request`.
#[must_use]
pub fn leaf_limits(request: &SpawnRequest) -> (String, String) {
    leaf_limits_for(&request.limits)
}

/// [`leaf_limits`] from the limits alone (an apt run has no `SpawnRequest`).
#[must_use]
pub fn leaf_limits_for(limits: &crate::proto::SpawnLimits) -> (String, String) {
    (
        limits
            .memory_bytes
            .map_or_else(|| "max".to_owned(), |m| memory_max(m).to_string()),
        limits
            .max_processes
            .map_or(DEFAULT_PIDS_MAX, u64::from)
            .to_string(),
    )
}

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

/// A delegated cgroup subtree the helper owns.
#[derive(Debug, Clone)]
pub struct Cgroups {
    base: PathBuf,
    kill: bool,
    pool_bytes: u64,
}

fn write(path: &Path, value: &str) -> io::Result<()> {
    fs::write(path, value).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

/// Write a knob if the kernel offers it (for example `memory.swap.max`
/// without swap accounting).
fn write_if_present(dir: &Path, knob: &str, value: &str) -> io::Result<()> {
    let path = dir.join(knob);
    if path.exists() {
        write(&path, value)
    } else {
        Ok(())
    }
}

fn own_cgroup() -> Option<String> {
    fs::read_to_string("/proc/self/cgroup")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
}

/// The helper's own cgroup as a path under the cgroup2 mount, for the
/// report when it took over no subtree: where its spawns then stay, with
/// everything else started there (#305). In a default container, whose
/// cgroup namespace root it is, that is the mount itself, `/`. `None` off
/// a cgroup v2 hierarchy.
#[must_use]
pub fn own_base() -> Option<PathBuf> {
    let own = own_cgroup()?;
    Some(cgroup2_mount().join(own.trim_start_matches('/')))
}

fn cgroup2_mount() -> PathBuf {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                let dash = fields.iter().position(|f| *f == "-")?;
                (fields.get(dash + 1) == Some(&"cgroup2")).then(|| PathBuf::from(fields[4]))
            })
        })
        .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup"))
}

fn memory_total(base: &Path, mount: &Path) -> Option<u64> {
    let mut limit: Option<u64> = None;
    let mut dir = Some(base);
    while let Some(d) = dir.filter(|d| d.starts_with(mount)) {
        if let Ok(text) = fs::read_to_string(d.join("memory.max"))
            && let Ok(value) = text.trim().parse::<u64>()
        {
            limit = Some(limit.map_or(value, |l| l.min(value)));
        }
        dir = d.parent();
    }
    let meminfo = fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
        text.lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
            .map(|kib| kib * 1024)
    });
    match (limit, meminfo) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The execution pool (T06 §4.10.1, `cli`): `min(4.5 GiB, memory − 1.5 GiB)`.
#[must_use]
pub fn pool_bytes(total: u64) -> u64 {
    let pool = total.saturating_sub(3 * GIB / 2).min(9 * GIB / 2);
    if pool == 0 { total / 2 } else { pool }
}

/// The launcher joins a spawn's cgroup as root without `CAP_DAC_OVERRIDE`
/// (§4.4.2), and cgroup v2 lets a process move only if the writer may
/// write `cgroup.procs` of the common ancestor of both cgroups: `<base>`.
/// So `<base>`, its `cgroup.procs` and the helper's directories must be
/// root's (owner-writable, which root uses without the capability), and
/// nobody else may write them: a non-root owner of `<base>` could `mkdir`
/// beside the leaves and move their processes there. A tree that fails
/// this is not delegated (fail closed): a non-root-owned delegation, as
/// systemd gives an unprivileged user, cannot be used by this helper.
fn check_root_owned(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.mode() & 0o200 == 0 {
        return Err(format!(
            "{} must be owned and writable by root and not writable by group or others (uid {}, mode {:o})",
            path.display(),
            meta.uid(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Remove the leaves a previous helper left behind (it may have crashed
/// with spawns running): kill what is inside, then `rmdir`.
fn remove_stale_leaves(parent: &Path) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let leaf = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_dir())
            && let Err(why) = remove_blocking(&leaf)
        {
            eprintln!("andromeda-sandbox spawner: stale cgroup {why}");
        }
    }
}

impl Cgroups {
    /// Take over the subtree (startup step 5, while still fully privileged):
    /// move the helper into `supervisor/`, enable the controllers and create
    /// the three parents with their limits.
    ///
    /// # Errors
    /// Why the subtree is not delegated; the helper then falls back to rlimits.
    pub fn prepare(setting: &CgroupBase) -> Result<Self, String> {
        let mount = cgroup2_mount();
        let base = match setting {
            CgroupBase::Path(path) => path.clone(),
            CgroupBase::Auto => {
                let own = own_cgroup().ok_or("not on a cgroup v2 hierarchy")?;
                mount.join(own.trim_start_matches('/'))
            }
        };
        if !base.starts_with(&mount) {
            return Err(format!("{} is not under the cgroup2 mount", base.display()));
        }
        // The root cgroup is exempt from "no internal processes", so the
        // EBUSY check below would never fire there, and the helper would
        // build its tree beside every other process of the host.
        if base == mount {
            return Err(format!(
                "{} is the root of the cgroup2 hierarchy",
                base.display()
            ));
        }
        // The launcher accepts cgroup directories only below this root and
        // confirms membership through /proc/self/cgroup relative to it.
        if !base.starts_with(crate::launcher::spec::CGROUP_ROOT)
            || mount != Path::new(crate::launcher::spec::CGROUP_ROOT)
        {
            return Err(format!(
                "cgroup2 must be mounted at {} (found {})",
                crate::launcher::spec::CGROUP_ROOT,
                mount.display()
            ));
        }
        fs::create_dir_all(&base).map_err(|e| format!("{}: {e}", base.display()))?;
        check_root_owned(&base)?;
        check_root_owned(&base.join("cgroup.procs"))?;
        let available = fs::read_to_string(base.join("cgroup.controllers"))
            .map_err(|e| format!("{}: {e}", base.display()))?;
        if let Some(missing) = CONTROLLERS
            .iter()
            .find(|c| !available.split_whitespace().any(|a| a == **c))
        {
            return Err(format!(
                "controller {missing} is not available in {}",
                base.display()
            ));
        }
        let io = |e: io::Error| e.to_string();
        let supervisor = base.join("supervisor");
        fs::create_dir_all(&supervisor).map_err(io)?;
        check_root_owned(&supervisor)?;
        write(
            &supervisor.join("cgroup.procs"),
            &std::process::id().to_string(),
        )
        .map_err(io)?;
        // Fails with EBUSY if anything else still lives directly in <base>.
        write(&base.join("cgroup.subtree_control"), "+cpu +memory +pids").map_err(io)?;
        write_if_present(&supervisor, "cpu.weight", "1000").map_err(io)?;

        let pool = pool_bytes(memory_total(&base, &mount).unwrap_or(6 * GIB));
        let lisa = base.join("lisa");
        let exec = base.join("exec");
        let services = base.join("services");
        for dir in [&lisa, &exec, &services] {
            fs::create_dir_all(dir).map_err(io)?;
            check_root_owned(dir)?;
            remove_stale_leaves(dir);
            write(&dir.join("cgroup.subtree_control"), "+cpu +memory +pids").map_err(io)?;
        }
        write_if_present(&lisa, "memory.high", &(768 * MIB).to_string()).map_err(io)?;
        write_if_present(&lisa, "memory.max", &GIB.to_string()).map_err(io)?;
        write_if_present(&lisa, "pids.max", "512").map_err(io)?;
        write_if_present(&lisa, "cpu.weight", "200").map_err(io)?;
        write_if_present(&exec, "memory.max", &pool.to_string()).map_err(io)?;
        write_if_present(&exec, "memory.high", &(pool / 10 * 9).to_string()).map_err(io)?;
        write_if_present(&exec, "pids.max", "4096").map_err(io)?;
        write_if_present(&exec, "cpu.weight", "100").map_err(io)?;
        // Report what the kernel holds (rounded to pages), not the formula.
        let pool = fs::read_to_string(exec.join("memory.max"))
            .ok()
            .and_then(|t| t.trim().parse().ok())
            .unwrap_or_else(|| memory_max(pool));
        Ok(Self {
            kill: base.join("cgroup.kill").exists(),
            base,
            pool_bytes: pool,
        })
    }

    /// The `cgroup` part of the capability report.
    #[must_use]
    pub fn report(&self) -> CgroupReport {
        CgroupReport {
            version: Some(2),
            delegated: true,
            base: Some(self.base.clone()),
            controllers: CONTROLLERS.iter().map(|c| (*c).to_owned()).collect(),
            kill: self.kill,
            exec_pool_memory_max_bytes: Some(self.pool_bytes),
        }
    }

    /// Create the cgroup of one spawn with its limits. A directory whose
    /// limits cannot all be written is removed again.
    ///
    /// # Errors
    /// The directory or a limit could not be written.
    pub fn create(&self, request: &SpawnRequest) -> io::Result<PathBuf> {
        let parent = match (request.account, request.kind) {
            (Account::Harness, _) => "lisa",
            (Account::Tool, SpawnKind::Service) => "services",
            (Account::Tool, SpawnKind::Exec) => "exec",
            // Refused at H3; never a leaf of the spawn pools.
            (Account::Kernel, _) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the kernel account has no spawn cgroup",
                ));
            }
        };
        self.create_leaf(parent, request.spawn_id, &request.limits)
    }

    /// The cgroup of one apt run (T06 §4.4.3), in the execution pool.
    ///
    /// # Errors
    /// As for [`Self::create`].
    pub fn create_apt(
        &self,
        id: crate::proto::SpawnId,
        limits: &crate::proto::SpawnLimits,
    ) -> io::Result<PathBuf> {
        self.create_leaf("exec", id, limits)
    }

    fn create_leaf(
        &self,
        parent: &str,
        id: crate::proto::SpawnId,
        limits: &crate::proto::SpawnLimits,
    ) -> io::Result<PathBuf> {
        let dir = self.base.join(parent).join(id.to_string());
        fs::create_dir(&dir)?;
        let (memory, pids) = leaf_limits_for(limits);
        let limited = (|| {
            write_if_present(&dir, "memory.max", &memory)?;
            // Without swap accounting the file is missing and swap is not
            // limited (§4.10.1).
            write_if_present(&dir, "memory.swap.max", "0")?;
            write_if_present(&dir, "memory.oom.group", "1")?;
            write(&dir.join("pids.max"), &pids)?;
            write_if_present(&dir, "cpu.max", "max 100000")
        })();
        if let Err(err) = limited {
            // Nothing has joined yet: the directory is empty.
            let _ = fs::remove_dir(&dir);
            return Err(err);
        }
        Ok(dir)
    }
}

/// Processes currently in `dir`.
#[must_use]
pub fn members(dir: &Path) -> Vec<u32> {
    fs::read_to_string(dir.join("cgroup.procs"))
        .map(|text| text.lines().filter_map(|l| l.trim().parse().ok()).collect())
        .unwrap_or_default()
}

/// Kill everything in `dir`: `cgroup.kill` when available, otherwise
/// (Linux 5.2–5.13) freeze, wait until the kernel reports the cgroup
/// frozen (a fork in flight then completes inside it and is listed), kill
/// member by member and thaw. The wait is bounded (half a second).
pub fn kill(dir: &Path) {
    if write(&dir.join("cgroup.kill"), "1").is_ok() {
        return;
    }
    let _ = write(&dir.join("cgroup.freeze"), "1");
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline && events(dir, "frozen") != Some(1) {
        std::thread::sleep(Duration::from_millis(5));
    }
    for pid in members(dir) {
        if let Some(pid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
    let _ = write(&dir.join("cgroup.freeze"), "0");
}

fn stat(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let mut parts = l.split_whitespace();
        (parts.next() == Some(key)).then(|| parts.next()?.parse().ok())?
    })
}

/// Resource usage and whether the OOM killer struck (T06 §4.10.1).
#[must_use]
pub fn usage(dir: &Path) -> (ExitUsage, bool) {
    let cpu = fs::read_to_string(dir.join("cpu.stat")).unwrap_or_default();
    let events = fs::read_to_string(dir.join("memory.events")).unwrap_or_default();
    let usage = ExitUsage {
        cpu_user_ms: stat(&cpu, "user_usec").map(|u| u / 1000),
        cpu_sys_ms: stat(&cpu, "system_usec").map(|u| u / 1000),
        memory_peak_bytes: fs::read_to_string(dir.join("memory.peak"))
            .ok()
            .and_then(|t| t.trim().parse().ok()),
    };
    (usage, stat(&events, "oom_kill").is_some_and(|n| n > 0))
}

/// Whether any process is still in `dir`.
#[must_use]
pub fn populated(dir: &Path) -> bool {
    events(dir, "populated") == Some(1)
}

/// `populated` from `cgroup.events`, or `None` when it cannot be read:
/// where "empty" decides that a restore may run, unknown is not empty.
#[must_use]
pub fn populated_known(dir: &Path) -> Option<bool> {
    events(dir, "populated").map(|v| v != 0)
}

fn events(dir: &Path, key: &str) -> Option<u64> {
    fs::read_to_string(dir.join("cgroup.events"))
        .ok()
        .and_then(|t| stat(&t, key))
}

/// How many times [`remove`] kills and waits before it gives up.
const REMOVE_ROUNDS: u32 = 3;

/// Kill whatever is left, wait until the cgroup is empty and remove it;
/// kill again (up to three rounds of two seconds) while it stays
/// populated. A cgroup that still cannot be removed is logged with why.
pub async fn remove(dir: &Path) {
    for _ in 0..REMOVE_ROUNDS {
        kill(dir);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && events(dir, "populated") == Some(1) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if events(dir, "populated") != Some(1) {
            break;
        }
    }
    if let Err(why) = remove_dir(dir) {
        eprintln!("andromeda-sandbox spawner: cgroup {why}");
    }
}

/// [`remove`] for startup, before the runtime exists.
fn remove_blocking(dir: &Path) -> Result<(), String> {
    for _ in 0..REMOVE_ROUNDS {
        kill(dir);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && events(dir, "populated") == Some(1) {
            std::thread::sleep(Duration::from_millis(10));
        }
        if events(dir, "populated") != Some(1) {
            break;
        }
    }
    remove_dir(dir)
}

fn remove_dir(dir: &Path) -> Result<(), String> {
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "{} not removed: {err} (populated {:?}, {} processes left)",
            dir.display(),
            events(dir, "populated"),
            members(dir).len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The #142 review: a tree whose owner is not root (or that others
    /// can write) is not delegated: the launcher joins without
    /// `CAP_DAC_OVERRIDE`, and another owner could move processes.
    #[test]
    fn only_a_root_owned_tree_nobody_else_writes_is_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("andromeda-cg-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let root = rustix::process::geteuid().is_root();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_root_owned(&dir).is_ok(), root);
        for mode in [0o775, 0o757, 0o555] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            assert!(check_root_owned(&dir).is_err(), "{mode:o}");
        }
        if root {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            rustix::fs::chown(&dir, Some(rustix::fs::Uid::from_raw(65_534)), None).unwrap();
            assert!(check_root_owned(&dir).is_err());
        }
        let _ = fs::remove_dir(&dir);
    }

    /// The root cgroup is exempt from "no internal processes": it is never
    /// a base, configured or found.
    #[test]
    fn the_root_of_the_hierarchy_is_never_the_base() {
        let mount = cgroup2_mount();
        let err = Cgroups::prepare(&CgroupBase::Path(mount)).unwrap_err();
        assert!(err.contains("root of the cgroup2 hierarchy"), "{err}");
    }

    #[test]
    fn memory_limits_round_down_to_pages_and_pids_are_never_max() {
        let page = u64::try_from(rustix::param::page_size()).unwrap();
        assert_eq!(memory_max(1_000_000_000) % page, 0);
        assert!(1_000_000_000 - memory_max(1_000_000_000) < page);
        assert_eq!(memory_max(64 << 20), 64 << 20);
        let crate::proto::ClientMessage::Spawn(request) =
            crate::proto::ClientMessage::decode(include_str!("../../tests/golden/spawn.json"))
                .unwrap()
        else {
            panic!("not a spawn");
        };
        let mut unlimited = *request;
        unlimited.limits.max_processes = None;
        unlimited.limits.memory_bytes = None;
        assert_eq!(
            leaf_limits(&unlimited),
            ("max".to_owned(), DEFAULT_PIDS_MAX.to_string())
        );
    }

    #[test]
    fn the_pool_follows_the_cli_formula() {
        assert_eq!(pool_bytes(6 * GIB), 9 * GIB / 2);
        assert_eq!(pool_bytes(4 * GIB), 5 * GIB / 2);
        assert_eq!(pool_bytes(32 * GIB), 9 * GIB / 2);
        assert_eq!(pool_bytes(GIB), GIB / 2);
    }

    #[test]
    fn stat_files_are_parsed() {
        assert_eq!(
            stat(
                "usage_usec 10\nuser_usec 7000\nsystem_usec 3000\n",
                "user_usec"
            ),
            Some(7000)
        );
        assert_eq!(
            stat("low 0\nhigh 0\nmax 1\noom 1\noom_kill 2\n", "oom_kill"),
            Some(2)
        );
        assert_eq!(stat("populated 0\nfrozen 0\n", "populated"), Some(0));
        assert_eq!(stat("", "x"), None);
    }
}
