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
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::config::CgroupBase;
use crate::proto::{Account, CgroupReport, ExitUsage, SpawnKind, SpawnRequest};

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

    /// Create the cgroup of one spawn with its limits.
    ///
    /// # Errors
    /// The directory or a limit could not be written.
    pub fn create(&self, request: &SpawnRequest) -> io::Result<PathBuf> {
        let parent = match (request.account, request.kind) {
            (Account::Harness, _) => "lisa",
            (Account::Tool, SpawnKind::Service) => "services",
            (Account::Tool, SpawnKind::Exec) => "exec",
        };
        let dir = self.base.join(parent).join(request.spawn_id.to_string());
        fs::create_dir(&dir)?;
        let limits = &request.limits;
        let or_max = |v: Option<String>| v.unwrap_or_else(|| "max".to_owned());
        write_if_present(
            &dir,
            "memory.max",
            &or_max(limits.memory_bytes.map(|m| m.to_string())),
        )?;
        write_if_present(&dir, "memory.swap.max", "0")?;
        write_if_present(&dir, "memory.oom.group", "1")?;
        write_if_present(
            &dir,
            "pids.max",
            &or_max(limits.max_processes.map(|p| p.to_string())),
        )?;
        write_if_present(&dir, "cpu.max", "max 100000")?;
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
/// freeze and kill member by member.
pub fn kill(dir: &Path) {
    if write(&dir.join("cgroup.kill"), "1").is_ok() {
        return;
    }
    let _ = write(&dir.join("cgroup.freeze"), "1");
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

/// Kill whatever is left, wait until the cgroup is empty and remove it.
pub async fn remove(dir: &Path) {
    kill(dir);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let populated = fs::read_to_string(dir.join("cgroup.events"))
            .ok()
            .and_then(|t| stat(&t, "populated"));
        if populated != Some(1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = fs::remove_dir(dir);
}

#[cfg(test)]
mod tests {
    use super::*;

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
