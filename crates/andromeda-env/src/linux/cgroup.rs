//! CPU and memory limits (T07 §4.3.2). Inside a container `/proc/meminfo`
//! shows the host's memory, so the cgroup chain is read first and
//! `MemTotal` only bounds it.
//!
//! A cgroup's directory is the cgroup mount point plus the process's cgroup
//! path *relative to the mount's root*: a container's cgroup mount often
//! shows only the container's own subtree. Where that directory cannot be
//! located, or a limit cannot be read, the limit is unknown and noted,
//! never silently the host's.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use super::mountinfo::{self, MountEntry};
use super::{read_optional, unreadable};
use crate::hostfs::{FileKind, HostFs, MAX_READ_BYTES, SysQuery};
use crate::report::{CgroupFinding, CgroupLevel, CgroupVersion, LimitSource, ResourceFinding};

/// cgroup v1 writes "no limit" as a value near `i64::MAX` rounded to pages.
const V1_UNLIMITED: u64 = 1 << 62;

/// A non-empty run of ASCII digits: no sign, no spaces.
fn decimal<T: FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Count the CPUs in a list such as `0-3,6,8-9`.
#[must_use]
pub fn count_cpus(list: &str) -> Option<u32> {
    let mut total = 0_u32;
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (start, end) = if let Some((a, b)) = part.split_once('-') {
            (decimal::<u32>(a.trim())?, decimal::<u32>(b.trim())?)
        } else {
            let n = decimal::<u32>(part.trim())?;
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
/// Anything that is not `max` or a decimal byte count that fits a `u64`.
pub fn parse_memory_max(text: &str) -> Result<Option<u64>, Unparsable> {
    match text.trim() {
        "max" => Ok(None),
        value => decimal(value).map(Some).ok_or(Unparsable),
    }
}

/// `quota / period` in millicores, saturating at `u32::MAX`.
fn millicores(quota: u64, period: u64) -> u32 {
    u32::try_from(u128::from(quota) * 1000 / u128::from(period)).unwrap_or(u32::MAX)
}

/// Parse `cpu.max` (`<quota|max> [period]`) into millicores.
///
/// # Errors
/// A non-numeric quota or period, a zero period, or more than two fields.
pub fn parse_cpu_max(text: &str) -> Result<Option<u32>, Unparsable> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    let (quota, period) = match fields.as_slice() {
        [quota] => (*quota, 100_000),
        [quota, period] => (*quota, decimal::<u64>(period).ok_or(Unparsable)?),
        _ => return Err(Unparsable),
    };
    if period == 0 {
        return Err(Unparsable);
    }
    if quota == "max" {
        return Ok(None);
    }
    Ok(Some(millicores(decimal(quota).ok_or(Unparsable)?, period)))
}

/// Parse cgroup v1 `cpu.cfs_quota_us` with `cpu.cfs_period_us` (`None` when
/// that file is missing) into millicores: `Ok(None)` for `-1`, the only
/// value that means no limit.
///
/// # Errors
/// Anything but `-1` or a positive quota with a positive period: a zero
/// or other negative quota, a missing or zero period.
pub fn parse_cfs_quota(quota: &str, period: Option<&str>) -> Result<Option<u32>, Unparsable> {
    let quota = quota.trim();
    if quota == "-1" {
        return Ok(None);
    }
    let quota: u64 = decimal(quota).filter(|q| *q > 0).ok_or(Unparsable)?;
    let period: u64 = period
        .and_then(|p| decimal(p.trim()))
        .filter(|p| *p > 0)
        .ok_or(Unparsable)?;
    Ok(Some(millicores(quota, period)))
}

/// Parse cgroup v1 `memory.limit_in_bytes` (or `hierarchical_memory_limit`):
/// values from 2^62 up mean no limit.
///
/// # Errors
/// Anything that is not a decimal byte count that fits a `u64`.
pub fn parse_memory_limit_in_bytes(text: &str) -> Result<Option<u64>, Unparsable> {
    let value: u64 = decimal(text.trim()).ok_or(Unparsable)?;
    Ok((value < V1_UNLIMITED).then_some(value))
}

/// What one source says about a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound<T> {
    /// No limit from this source.
    Unlimited,
    At(T),
    /// The limit could not be determined; the reason is in the notes.
    Unknown,
}

impl<T: Ord + Copy> Bound<T> {
    /// Both bounds apply: the tighter one, unknown if either is.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::At(a), Self::At(b)) => Self::At(a.min(b)),
            (Self::At(a), Self::Unlimited) | (Self::Unlimited, Self::At(a)) => Self::At(a),
            (Self::Unlimited, Self::Unlimited) => Self::Unlimited,
        }
    }

    fn map<U>(self, f: impl FnOnce(T) -> U) -> Bound<U> {
        match self {
            Self::Unlimited => Bound::Unlimited,
            Self::At(v) => Bound::At(f(v)),
            Self::Unknown => Bound::Unknown,
        }
    }

    fn from_option(value: Option<T>) -> Self {
        value.map_or(Self::Unlimited, Self::At)
    }
}

/// The tightest of `bounds` with its source; ties go to the earlier one.
/// Any unknown source makes the result unknown: the true limit may be
/// below every known one.
fn tightest<T: Ord + Copy>(bounds: &[(Bound<T>, LimitSource)]) -> (Option<T>, LimitSource) {
    if bounds.iter().any(|(b, _)| *b == Bound::Unknown) {
        return (None, LimitSource::Unknown);
    }
    bounds
        .iter()
        .filter_map(|(b, source)| match b {
            Bound::At(v) => Some((*v, *source)),
            _ => None,
        })
        .min_by_key(|(v, _)| *v)
        .map_or((None, LimitSource::Unknown), |(v, source)| {
            (Some(v), source)
        })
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

/// The plain-name components of an absolute cgroup path or mount root, and
/// `None` for anything else. A process whose cgroup lies outside its cgroup
/// namespace's root sees paths such as `/../../x` (`cgroup_namespaces(7)`).
fn plain_components(path: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = path
        .strip_prefix('/')?
        .split('/')
        .filter(|p| !p.is_empty())
        .collect();
    parts
        .iter()
        .all(|p| !matches!(*p, "." | ".."))
        .then_some(parts)
}

/// The mounts a path lookup can reach: of several mounts on one mount
/// point only the last is visible, the earlier ones are covered by it.
fn visible(table: &[MountEntry]) -> Vec<&MountEntry> {
    let last: BTreeMap<&Path, usize> = table
        .iter()
        .enumerate()
        .map(|(i, m)| (m.mount_point.as_path(), i))
        .collect();
    table
        .iter()
        .enumerate()
        .filter(|(i, m)| last.get(m.mount_point.as_path()) == Some(i))
        .map(|(_, m)| m)
        .collect()
}

/// The cgroup directory of `path` and its ancestors up to the mount point,
/// deepest first. The directory is the mount point plus `path` relative to
/// the mount's root (mountinfo's `root` field). Of the mounts whose root
/// contains `path`, the one with the deepest root is used, a later mount
/// winning a tie. The directory itself must exist.
fn locate(fs: &dyn HostFs, mounts: &[&MountEntry], path: &str) -> Result<Vec<PathBuf>, String> {
    let parts = plain_components(path)
        .ok_or_else(|| format!("the cgroup path {path} leaves the cgroup namespace's root"))?;
    let (mount, depth) = mounts
        .iter()
        .filter(|m| {
            m.mount_point.is_absolute()
                && m.mount_point
                    .components()
                    .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        })
        .filter_map(|m| {
            let root = plain_components(&m.root)?;
            parts.starts_with(&root).then_some((m, root.len()))
        })
        .max_by_key(|(_, depth)| *depth)
        .ok_or_else(|| format!("no cgroup mount shows the cgroup path {path}"))?;
    let below = &parts[depth..];
    let levels: Vec<PathBuf> = (0..=below.len())
        .rev()
        .map(|n| {
            below[..n]
                .iter()
                .fold(mount.mount_point.clone(), |dir, name| dir.join(name))
        })
        .collect();
    if fs.kind(&levels[0]) == Some(FileKind::Dir) {
        Ok(levels)
    } else {
        Err(format!("{} is not a directory", levels[0].display()))
    }
}

/// One limit file at one level: the raw value and what it says. A missing
/// file sets no limit at this level; any other read failure, or a value
/// that does not parse, makes the limit unknown and is noted.
fn level_value<T>(
    fs: &dyn HostFs,
    path: &Path,
    parse: impl Fn(&str) -> Result<Option<T>, Unparsable>,
    notes: &mut Vec<String>,
) -> (Option<String>, Bound<T>) {
    match read_optional(fs, path, MAX_READ_BYTES) {
        Ok(None) => (None, Bound::Unlimited),
        Ok(Some(text)) => {
            let raw = text.trim().to_owned();
            let bound = match parse(&raw) {
                Ok(Some(v)) => Bound::At(v),
                Ok(None) => Bound::Unlimited,
                Err(Unparsable) => {
                    notes.push(format!(
                        "{}: unrecognized value; the limit is unknown",
                        path.display()
                    ));
                    Bound::Unknown
                }
            };
            (Some(raw), bound)
        }
        Err(err) => {
            notes.push(format!("{}; the limit is unknown", unreadable(path, &err)));
            (None, Bound::Unknown)
        }
    }
}

struct CgroupLimits {
    finding: CgroupFinding,
    memory: Bound<u64>,
    memory_source: LimitSource,
    cpu_millis: Bound<u32>,
    cpu_source: LimitSource,
    cpus: Bound<u32>,
}

impl CgroupLimits {
    fn new(version: CgroupVersion, path: Option<String>) -> Self {
        let source = match version {
            CgroupVersion::V2 => LimitSource::CgroupV2,
            CgroupVersion::V1 | CgroupVersion::Hybrid => LimitSource::CgroupV1,
            CgroupVersion::None => LimitSource::Unknown,
        };
        Self {
            finding: CgroupFinding {
                version,
                path,
                chain: Vec::new(),
            },
            memory: Bound::Unlimited,
            memory_source: source,
            cpu_millis: Bound::Unlimited,
            cpu_source: source,
            cpus: Bound::Unlimited,
        }
    }

    fn unknown(mut self) -> Self {
        self.memory = Bound::Unknown;
        self.cpu_millis = Bound::Unknown;
        self.cpus = Bound::Unknown;
        self
    }
}

/// The nearest level's `cpuset.cpus.effective`, or `None` to look further
/// up. It already reflects the ancestors; a level without the cpuset
/// controller lacks the file.
fn cpuset_level(
    fs: &dyn HostFs,
    dir: &Path,
    notes: &mut Vec<String>,
) -> Option<(Option<String>, Bound<u32>)> {
    let file = dir.join("cpuset.cpus.effective");
    match read_optional(fs, &file, MAX_READ_BYTES) {
        Ok(None) => None,
        Ok(Some(text)) => {
            let raw = text.trim().to_owned();
            let bound = count_cpus(&raw).map_or_else(
                || {
                    notes.push(format!(
                        "{}: unrecognized value; the CPU set is unknown",
                        file.display()
                    ));
                    Bound::Unknown
                },
                Bound::At,
            );
            Some((Some(raw), bound))
        }
        Err(err) => {
            notes.push(format!(
                "{}; the CPU set is unknown",
                unreadable(&file, &err)
            ));
            Some((None, Bound::Unknown))
        }
    }
}

/// cgroup v2: walk from this process's cgroup up to the mount, taking the
/// smallest `memory.max` and `cpu.max`, and the nearest
/// `cpuset.cpus.effective`. `unknown` names what a failure to locate the
/// cgroup leaves unknown, for the note.
fn read_v2(
    fs: &dyn HostFs,
    path: &str,
    table: &[MountEntry],
    unknown: &str,
    notes: &mut Vec<String>,
) -> CgroupLimits {
    let mut limits = CgroupLimits::new(CgroupVersion::V2, Some(path.to_owned()));
    let mounts: Vec<&MountEntry> = visible(table)
        .into_iter()
        .filter(|e| e.fstype == "cgroup2")
        .collect();
    let levels = match locate(fs, &mounts, path) {
        Ok(levels) => levels,
        Err(why) => {
            notes.push(format!("cgroup v2: {why}; {unknown}"));
            return limits.unknown();
        }
    };
    let mut cpus = None;
    for dir in levels {
        let (memory_max, memory) =
            level_value(fs, &dir.join("memory.max"), parse_memory_max, notes);
        let (cpu_max, cpu) = level_value(fs, &dir.join("cpu.max"), parse_cpu_max, notes);
        limits.memory = limits.memory.and(memory);
        limits.cpu_millis = limits.cpu_millis.and(cpu);
        let mut cpuset_cpus = None;
        if cpus.is_none()
            && let Some((raw, bound)) = cpuset_level(fs, &dir, notes)
        {
            cpuset_cpus = raw;
            cpus = Some(bound);
        }
        limits.finding.chain.push(CgroupLevel {
            path: dir.display().to_string(),
            memory_max,
            cpu_max,
            cpuset_cpus,
        });
    }
    limits.cpus = cpus.unwrap_or(Bound::Unlimited);
    limits
}

/// `hierarchical_memory_limit` of a v1 `memory.stat`: the tightest limit on
/// the whole chain, levels the container cannot see included.
fn hierarchical_memory_limit(fs: &dyn HostFs, path: &Path, notes: &mut Vec<String>) -> Bound<u64> {
    match read_optional(fs, path, MAX_READ_BYTES) {
        Ok(None) => Bound::Unlimited,
        Ok(Some(stat)) => match stat
            .lines()
            .find_map(|l| l.strip_prefix("hierarchical_memory_limit "))
            .map(parse_memory_limit_in_bytes)
        {
            None => Bound::Unlimited,
            Some(Ok(value)) => Bound::from_option(value),
            Some(Err(Unparsable)) => {
                notes.push(format!(
                    "{}: unrecognized hierarchical_memory_limit; the limit is unknown",
                    path.display()
                ));
                Bound::Unknown
            }
        },
        Err(err) => {
            notes.push(format!("{}; the limit is unknown", unreadable(path, &err)));
            Bound::Unknown
        }
    }
}

/// One level's CFS quota: the raw `"<quota> <period>"` and what it says.
fn cfs_level(fs: &dyn HostFs, dir: &Path, notes: &mut Vec<String>) -> (Option<String>, Bound<u32>) {
    let read = |name: &str, notes: &mut Vec<String>| {
        let path = dir.join(name);
        read_optional(fs, &path, MAX_READ_BYTES)
            .map(|text| text.map(|t| t.trim().to_owned()))
            .map_err(|err| {
                notes.push(format!("{}; the limit is unknown", unreadable(&path, &err)));
            })
    };
    let quota = read("cpu.cfs_quota_us", notes);
    let period = read("cpu.cfs_period_us", notes);
    let (Ok(quota), Ok(period)) = (quota, period) else {
        return (None, Bound::Unknown);
    };
    let Some(quota) = quota else {
        return (None, Bound::Unlimited);
    };
    let bound = if let Ok(value) = parse_cfs_quota(&quota, period.as_deref()) {
        Bound::from_option(value)
    } else {
        notes.push(format!(
            "{}: unrecognized CFS quota or period; the limit is unknown",
            dir.display()
        ));
        Bound::Unknown
    };
    let raw = match period {
        Some(period) => format!("{quota} {period}"),
        None => quota,
    };
    (Some(raw), bound)
}

/// cgroup v1 and hybrid layouts, located through mountinfo like v2. Memory
/// is the leaf's `memory.limit_in_bytes` bounded by `memory.stat`'s
/// `hierarchical_memory_limit`; the CFS quota is walked up to the mount.
/// The layouts vary, so this is reported with medium reliability (§4.3.2).
fn read_v1(
    fs: &dyn HostFs,
    version: CgroupVersion,
    legacy: &[(String, String)],
    table: &[MountEntry],
    notes: &mut Vec<String>,
) -> CgroupLimits {
    let path_for = |controller: &str| {
        legacy
            .iter()
            .find(|(c, _)| c.split(',').any(|x| x == controller))
            .map(|(_, p)| p.clone())
    };
    let mounts_for = |controller: &str| -> Vec<&MountEntry> {
        visible(table)
            .into_iter()
            .filter(|e| e.fstype == "cgroup" && e.super_options.split(',').any(|o| o == controller))
            .collect()
    };
    let mut limits = CgroupLimits::new(version, path_for("memory").or_else(|| path_for("cpu")));
    if let Some(path) = path_for("memory") {
        limits.memory = match locate(fs, &mounts_for("memory"), &path) {
            Ok(levels) => {
                let dir = &levels[0];
                let (raw, own) = level_value(
                    fs,
                    &dir.join("memory.limit_in_bytes"),
                    parse_memory_limit_in_bytes,
                    notes,
                );
                let hierarchical = hierarchical_memory_limit(fs, &dir.join("memory.stat"), notes);
                limits.finding.chain.push(CgroupLevel {
                    path: dir.display().to_string(),
                    memory_max: raw,
                    cpu_max: None,
                    cpuset_cpus: None,
                });
                own.and(hierarchical)
            }
            Err(why) => {
                notes.push(format!(
                    "cgroup v1 memory: {why}; the memory limit is unknown"
                ));
                Bound::Unknown
            }
        };
    }
    if let Some(path) = path_for("cpu") {
        limits.cpu_millis = match locate(fs, &mounts_for("cpu"), &path) {
            Ok(levels) => {
                let mut cpu = Bound::Unlimited;
                for dir in levels {
                    let (raw, bound) = cfs_level(fs, &dir, notes);
                    cpu = cpu.and(bound);
                    limits.finding.chain.push(CgroupLevel {
                        path: dir.display().to_string(),
                        memory_max: None,
                        cpu_max: raw,
                        cpuset_cpus: None,
                    });
                }
                cpu
            }
            Err(why) => {
                notes.push(format!("cgroup v1 cpu: {why}; the CPU limit is unknown"));
                Bound::Unknown
            }
        };
    }
    limits
}

fn cgroup_limits(fs: &dyn HostFs, notes: &mut Vec<String>) -> CgroupLimits {
    let path = Path::new("/proc/self/cgroup");
    let text = match read_optional(fs, path, MAX_READ_BYTES) {
        Ok(Some(text)) => text,
        Ok(None) => {
            notes.push("/proc/self/cgroup does not exist; no cgroup limits were read".to_owned());
            return CgroupLimits::new(CgroupVersion::None, None);
        }
        Err(err) => {
            notes.push(format!(
                "{}; the cgroup limits are unknown",
                unreadable(path, &err)
            ));
            return CgroupLimits::new(CgroupVersion::None, None).unknown();
        }
    };
    let (unified, legacy) = cgroup_lines(&text);
    let version = match (&unified, legacy.is_empty()) {
        (Some(_), true) => CgroupVersion::V2,
        (Some(_), false) => CgroupVersion::Hybrid,
        (None, false) => CgroupVersion::V1,
        (None, true) => {
            notes.push(
                "/proc/self/cgroup lists no hierarchy; no cgroup limits were read".to_owned(),
            );
            return CgroupLimits::new(CgroupVersion::None, None);
        }
    };
    let table = match mountinfo::read(fs) {
        Ok((entries, _)) => entries,
        Err(err) => {
            notes.push(format!(
                "{}; the cgroup mounts and limits are unknown",
                unreadable(Path::new(mountinfo::PATH), &err)
            ));
            let path = unified.or_else(|| legacy.first().map(|(_, p)| p.clone()));
            return CgroupLimits::new(version, path).unknown();
        }
    };
    match (version, unified) {
        (CgroupVersion::V2, Some(path)) => read_v2(
            fs,
            &path,
            &table,
            "the CPU and memory limits are unknown",
            notes,
        ),
        (CgroupVersion::Hybrid, Some(path)) => read_hybrid(fs, &path, &legacy, &table, notes),
        _ => read_v1(fs, version, &legacy, &table, notes),
    }
}

/// A hybrid layout: each controller is read from the v1 hierarchy that
/// lists it, and from the v2 path otherwise. `/proc/self/cgroup` lists every
/// v1 hierarchy mounted on the host, so a v2 container on a host that also
/// mounts `name=systemd` (for old containers) or `net_cls` (for a VPN) has
/// v1 lines, none of them for memory or CPU; its limits are in v2. Under
/// systemd's own hybrid mode every controller is listed in v1, and v2 is
/// not read.
fn read_hybrid(
    fs: &dyn HostFs,
    unified: &str,
    legacy: &[(String, String)],
    table: &[MountEntry],
    notes: &mut Vec<String>,
) -> CgroupLimits {
    let listed = |controller: &str| {
        legacy
            .iter()
            .any(|(c, _)| c.split(',').any(|x| x == controller))
    };
    let mut limits = read_v1(fs, CgroupVersion::Hybrid, legacy, table, notes);
    if listed("memory") && listed("cpu") && listed("cpuset") {
        return limits;
    }
    let v2 = read_v2(
        fs,
        unified,
        table,
        "the limits of the controllers no v1 hierarchy lists are unknown",
        notes,
    );
    if !listed("memory") {
        limits.memory = v2.memory;
        limits.memory_source = v2.memory_source;
    }
    if !listed("cpu") {
        limits.cpu_millis = v2.cpu_millis;
        limits.cpu_source = v2.cpu_source;
    }
    if !listed("cpuset") {
        limits.cpus = v2.cpus;
    }
    if limits.finding.path.is_none() {
        limits.finding.path = v2.finding.path;
    }
    limits.finding.chain.extend(v2.finding.chain);
    limits
}

/// `MemTotal` of `/proc/meminfo` in bytes; a failure is noted.
fn mem_total(fs: &dyn HostFs, notes: &mut Vec<String>) -> Option<u64> {
    let path = Path::new("/proc/meminfo");
    let text = match read_optional(fs, path, MAX_READ_BYTES) {
        Ok(Some(text)) => text,
        Ok(None) => {
            notes.push("/proc/meminfo does not exist; the memory size is unknown".to_owned());
            return None;
        }
        Err(err) => {
            notes.push(unreadable(path, &err));
            return None;
        }
    };
    let total = text
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().strip_suffix(" kB"))
        .and_then(|kib| decimal::<u64>(kib.trim()))
        .and_then(|kib| kib.checked_mul(1024));
    if total.is_none() {
        notes.push("/proc/meminfo: no MemTotal in kB; the memory size is unknown".to_owned());
    }
    total
}

/// The CPU count of `/sys/devices/system/cpu/online`; a failure is noted.
fn online_cpus(fs: &dyn HostFs, notes: &mut Vec<String>) -> Option<u32> {
    let path = Path::new("/sys/devices/system/cpu/online");
    match read_optional(fs, path, MAX_READ_BYTES) {
        Ok(Some(list)) => {
            let count = count_cpus(&list);
            if count.is_none() {
                notes.push(format!("{}: unrecognized CPU list", path.display()));
            }
            count
        }
        Ok(None) => {
            notes.push(format!("{} does not exist", path.display()));
            None
        }
        Err(err) => {
            notes.push(unreadable(path, &err));
            None
        }
    }
}

/// Read CPU and memory limits (T07 §4.3.2). Never fails: unknown values
/// are `None` and the reason is appended to `notes`.
pub fn resources(fs: &dyn HostFs, sys: &dyn SysQuery, notes: &mut Vec<String>) -> ResourceFinding {
    let cgroup = cgroup_limits(fs, notes);
    let total = mem_total(fs, notes);
    let (memory_limit, memory_source) = tightest(&[
        (cgroup.memory, cgroup.memory_source),
        (Bound::from_option(total), LimitSource::Meminfo),
    ]);
    if memory_source == LimitSource::Meminfo {
        notes.push(
            "the memory limit comes from MemTotal; inside a container that is the host's memory"
                .into(),
        );
    }
    let online = online_cpus(fs, notes);
    let (cpu_limit, cpu_source) = tightest(&[
        (cgroup.cpu_millis, cgroup.cpu_source),
        (
            cgroup.cpus.map(|n| n.saturating_mul(1000)),
            LimitSource::Cpuset,
        ),
        (
            Bound::from_option(online.map(|n| n.saturating_mul(1000))),
            LimitSource::OnlineCpus,
        ),
    ]);
    if cpu_source == LimitSource::OnlineCpus {
        notes.push(
            "the CPU limit comes from the online CPUs; no cgroup quota or CPU set is lower".into(),
        );
    }
    // `available_parallelism()` rounds a fractional quota down, to at least 1.
    if let (Some(millis), Some(parallel)) = (cpu_limit, sys.available_parallelism())
        && parallel != (millis / 1000).max(1)
    {
        notes.push(format!(
            "available_parallelism() reports {parallel} CPUs and the limit is {millis}m; the limit is used"
        ));
    }
    ResourceFinding {
        cpu_online: online,
        cpu_limit_millis: cpu_limit,
        cpu_source,
        memory_total_bytes: total,
        memory_limit_bytes: memory_limit,
        memory_source,
        cgroup: cgroup.finding,
    }
}
