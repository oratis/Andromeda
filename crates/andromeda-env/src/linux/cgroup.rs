//! CPU and memory limits (T07 §4.3.2). Inside a container `/proc/meminfo`
//! shows the host's memory, so the cgroup chain is read first and
//! `MemTotal` only bounds it.

use std::path::{Path, PathBuf};

use super::mountinfo;
use crate::hostfs::{HostFs, MAX_READ_BYTES, SysQuery, read_trimmed};
use crate::report::{CgroupFinding, CgroupLevel, CgroupVersion, LimitSource, ResourceFinding};

/// cgroup v1 writes "no limit" as a value near `i64::MAX` rounded to pages.
const V1_UNLIMITED: u64 = 1 << 62;

/// Count the CPUs in a list such as `0-3,6,8-9`.
#[must_use]
pub fn count_cpus(list: &str) -> Option<u32> {
    let mut total = 0_u32;
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (start, end) = if let Some((a, b)) = part.split_once('-') {
            (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?)
        } else {
            let n = part.trim().parse::<u32>().ok()?;
            (n, n)
        };
        total = total.checked_add(end.checked_sub(start)?.checked_add(1)?)?;
    }
    (total > 0).then_some(total)
}

/// A cgroup value that is neither a number nor `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unparsable;

/// Parse `memory.max`: `Ok(None)` for `max`.
///
/// # Errors
/// Anything that is not `max` or a decimal byte count.
pub fn parse_memory_max(text: &str) -> Result<Option<u64>, Unparsable> {
    match text.trim() {
        "max" => Ok(None),
        value => value.parse().map(Some).map_err(|_| Unparsable),
    }
}

/// Parse `cpu.max` (`<quota|max> [period]`) into millicores.
///
/// # Errors
/// A non-numeric quota or period, or a zero period.
pub fn parse_cpu_max(text: &str) -> Result<Option<u32>, Unparsable> {
    let mut parts = text.split_whitespace();
    let quota = parts.next().ok_or(Unparsable)?;
    let period: u64 = parts
        .next()
        .unwrap_or("100000")
        .parse()
        .map_err(|_| Unparsable)?;
    if quota == "max" {
        return Ok(None);
    }
    let quota: u64 = quota.parse().map_err(|_| Unparsable)?;
    if period == 0 {
        return Err(Unparsable);
    }
    Ok(Some(
        u32::try_from(quota.saturating_mul(1000) / period).unwrap_or(u32::MAX),
    ))
}

#[derive(Clone, Copy)]
struct Limit<T> {
    value: Option<T>,
    source: LimitSource,
}

/// The smaller of two limits, with the source of the smaller one.
fn min_limit<T: Ord + Copy>(a: Limit<T>, b: Limit<T>) -> Limit<T> {
    match (a.value, b.value) {
        (Some(x), Some(y)) if y < x => b,
        (Some(_), _) => a,
        (None, Some(_)) => b,
        (None, None) => Limit {
            value: None,
            source: LimitSource::Unknown,
        },
    }
}

/// `(unified path, legacy (controllers, path) lines)` of `/proc/self/cgroup`.
fn cgroup_lines(text: &str) -> (Option<String>, Vec<(String, String)>) {
    let mut unified = None;
    let mut legacy = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(id), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if id == "0" && controllers.is_empty() {
            unified = Some(path.to_owned());
        } else {
            legacy.push((controllers.to_owned(), path.to_owned()));
        }
    }
    (unified, legacy)
}

fn join(base: &Path, path: &str) -> PathBuf {
    base.join(path.trim_start_matches('/'))
}

struct CgroupLimits {
    finding: CgroupFinding,
    memory: Option<u64>,
    cpu_millis: Option<u32>,
    cpuset: Option<u32>,
}

fn cgroup2_mount(fs: &dyn HostFs) -> PathBuf {
    fs.read(Path::new("/proc/self/mountinfo"), MAX_READ_BYTES * 16)
        .ok()
        .and_then(|text| {
            mountinfo::parse(&text)
                .0
                .into_iter()
                .find(|e| e.fstype == "cgroup2")
                .map(|e| e.mount_point)
        })
        .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup"))
}

/// cgroup v2: walk from this process's cgroup up to the mount, taking the
/// smallest `memory.max` and `cpu.max`; `cpuset.cpus.effective` only at the
/// starting level (it already reflects the ancestors).
fn read_v2(fs: &dyn HostFs, path: &str, notes: &mut Vec<String>) -> CgroupLimits {
    let mount = cgroup2_mount(fs);
    let dir = join(&mount, path);
    let mut chain = Vec::new();
    let (mut memory, mut cpu) = (None::<u64>, None::<u32>);
    let mut level = Some(dir.as_path());
    while let Some(current) = level.filter(|l| l.starts_with(&mount)) {
        let memory_max = read_trimmed(fs, &current.join("memory.max"));
        let cpu_max = read_trimmed(fs, &current.join("cpu.max"));
        match memory_max.as_deref().map(parse_memory_max) {
            Some(Ok(Some(v))) => memory = Some(memory.map_or(v, |m| m.min(v))),
            Some(Err(Unparsable)) => notes.push(format!(
                "{}: unreadable memory.max, treated as unlimited",
                current.display()
            )),
            _ => {}
        }
        match cpu_max.as_deref().map(parse_cpu_max) {
            Some(Ok(Some(v))) => cpu = Some(cpu.map_or(v, |c| c.min(v))),
            Some(Err(Unparsable)) => notes.push(format!(
                "{}: unreadable cpu.max, treated as unlimited",
                current.display()
            )),
            _ => {}
        }
        let cpuset_cpus = if current == dir {
            read_trimmed(fs, &current.join("cpuset.cpus.effective"))
        } else {
            None
        };
        chain.push(CgroupLevel {
            path: current.display().to_string(),
            memory_max,
            cpu_max,
            cpuset_cpus,
        });
        level = current.parent();
    }
    let cpuset = chain
        .first()
        .and_then(|l| l.cpuset_cpus.as_deref())
        .and_then(count_cpus);
    CgroupLimits {
        finding: CgroupFinding {
            version: CgroupVersion::V2,
            path: Some(path.to_owned()),
            chain,
        },
        memory,
        cpu_millis: cpu,
        cpuset,
    }
}

/// cgroup v1 and hybrid layouts, at the conventional mount points. The
/// layouts vary, so this is reported with medium reliability (§4.3.2).
fn read_v1(
    fs: &dyn HostFs,
    version: CgroupVersion,
    legacy: &[(String, String)],
    notes: &mut Vec<String>,
) -> CgroupLimits {
    let path_for = |controller: &str| {
        legacy
            .iter()
            .find(|(c, _)| c.split(',').any(|x| x == controller))
            .map(|(_, p)| p.clone())
    };
    let mut chain = Vec::new();
    let mut memory = None;
    if let Some(p) = path_for("memory") {
        let dir = join(Path::new("/sys/fs/cgroup/memory"), &p);
        let raw = read_trimmed(fs, &dir.join("memory.limit_in_bytes"));
        match raw.as_deref().map(str::parse::<u64>) {
            Some(Ok(v)) if v < V1_UNLIMITED => memory = Some(v),
            Some(Ok(_)) | None => {}
            Some(Err(_)) => notes.push(format!(
                "{}: unreadable memory.limit_in_bytes, treated as unlimited",
                dir.display()
            )),
        }
        chain.push(CgroupLevel {
            path: dir.display().to_string(),
            memory_max: raw,
            cpu_max: None,
            cpuset_cpus: None,
        });
    }
    let mut cpu = None;
    if let Some(p) = path_for("cpu") {
        let candidates = ["/sys/fs/cgroup/cpu,cpuacct", "/sys/fs/cgroup/cpu"];
        let dir = candidates
            .iter()
            .map(|b| join(Path::new(b), &p))
            .find(|d| fs.exists(d))
            .unwrap_or_else(|| join(Path::new(candidates[1]), &p));
        let quota = read_trimmed(fs, &dir.join("cpu.cfs_quota_us"));
        let period = read_trimmed(fs, &dir.join("cpu.cfs_period_us"));
        if let (Some(q), Some(per)) = (quota.as_deref(), period.as_deref()) {
            match (q.parse::<i64>(), per.parse::<u64>()) {
                (Ok(q), Ok(per)) if q > 0 && per > 0 => {
                    cpu = Some(
                        u32::try_from(q.unsigned_abs().saturating_mul(1000) / per)
                            .unwrap_or(u32::MAX),
                    );
                }
                (Ok(_), Ok(_)) => {}
                _ => notes.push(format!(
                    "{}: unreadable CFS quota, treated as unlimited",
                    dir.display()
                )),
            }
        }
        chain.push(CgroupLevel {
            path: dir.display().to_string(),
            memory_max: None,
            cpu_max: quota.map(|q| format!("{q} {}", period.unwrap_or_default())),
            cpuset_cpus: None,
        });
    }
    CgroupLimits {
        finding: CgroupFinding {
            version,
            path: path_for("memory").or_else(|| path_for("cpu")),
            chain,
        },
        memory,
        cpu_millis: cpu,
        cpuset: None,
    }
}

fn mem_total(fs: &dyn HostFs) -> Option<u64> {
    let text = fs.read(Path::new("/proc/meminfo"), MAX_READ_BYTES).ok()?;
    let kib: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

fn cgroup_limits(fs: &dyn HostFs, notes: &mut Vec<String>) -> (Option<CgroupLimits>, LimitSource) {
    let Ok(text) = fs.read(Path::new("/proc/self/cgroup"), MAX_READ_BYTES) else {
        return (None, LimitSource::Unknown);
    };
    match cgroup_lines(&text) {
        (Some(path), legacy) if legacy.is_empty() => {
            (Some(read_v2(fs, &path, notes)), LimitSource::CgroupV2)
        }
        (Some(_), legacy) => (
            Some(read_v1(fs, CgroupVersion::Hybrid, &legacy, notes)),
            LimitSource::CgroupV1,
        ),
        (None, legacy) if !legacy.is_empty() => (
            Some(read_v1(fs, CgroupVersion::V1, &legacy, notes)),
            LimitSource::CgroupV1,
        ),
        (None, _) => (None, LimitSource::Unknown),
    }
}

/// Read CPU and memory limits (T07 §4.3.2). Never fails: unknown values
/// are `None` and the reason is appended to `notes`.
pub fn resources(fs: &dyn HostFs, sys: &dyn SysQuery, notes: &mut Vec<String>) -> ResourceFinding {
    let (limits, source) = cgroup_limits(fs, notes);
    let (finding, memory, cpu, cpuset) = match limits {
        Some(l) => (l.finding, l.memory, l.cpu_millis, l.cpuset),
        None => (
            CgroupFinding {
                version: CgroupVersion::None,
                path: None,
                chain: Vec::new(),
            },
            None,
            None,
            None,
        ),
    };
    let total = mem_total(fs);
    let memory = min_limit(
        Limit {
            value: memory,
            source,
        },
        Limit {
            value: total,
            source: LimitSource::Meminfo,
        },
    );
    if memory.source == LimitSource::Meminfo {
        notes.push(
            "the memory limit comes from MemTotal; inside a container that is the host's memory"
                .into(),
        );
    }
    let online =
        read_trimmed(fs, Path::new("/sys/devices/system/cpu/online")).and_then(|l| count_cpus(&l));
    let cpu_limit = min_limit(
        min_limit(
            Limit { value: cpu, source },
            Limit {
                value: cpuset.map(|n| n.saturating_mul(1000)),
                source: LimitSource::Cpuset,
            },
        ),
        Limit {
            value: online.map(|n| n.saturating_mul(1000)),
            source: LimitSource::OnlineCpus,
        },
    );
    if let (Some(millis), Some(parallel)) = (cpu_limit.value, sys.available_parallelism())
        && millis.div_ceil(1000) != parallel
    {
        notes.push(format!(
            "available_parallelism() reports {parallel} CPUs and the limit is {millis}m; the limit is used"
        ));
    }
    ResourceFinding {
        cpu_online: online,
        cpu_limit_millis: cpu_limit.value,
        cpu_source: cpu_limit.source,
        memory_total_bytes: total,
        memory_limit_bytes: memory.value,
        memory_source: memory.source,
        cgroup: finding,
    }
}
