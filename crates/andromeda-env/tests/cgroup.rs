//! CPU and memory limits (T07 §4.3.2).

mod support;

use andromeda_env::hostfs::FixtureSys;
use andromeda_env::linux::cgroup::{count_cpus, parse_cpu_max, parse_memory_max, resources};
use andromeda_env::report::{CgroupVersion, LimitSource, ResourceFinding};
use support::Tree;

const GIB: u64 = 1 << 30;
const MEMINFO_32G: &str = "MemTotal:       33554432 kB\nMemFree:        1 kB\n";
const CGROUP2_MOUNT: &str = "30 25 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";

fn probe(tree: &Tree, cpus: u32) -> (ResourceFinding, Vec<String>) {
    let sys = FixtureSys {
        available_parallelism: Some(cpus),
        ..FixtureSys::default()
    };
    let mut notes = Vec::new();
    let found = resources(&tree.fs(), &sys, &mut notes);
    (found, notes)
}

#[test]
fn parsers() {
    assert_eq!(count_cpus("0-3,6,8-9"), Some(7));
    assert_eq!(count_cpus("0"), Some(1));
    assert_eq!(count_cpus(""), None);
    assert_eq!(count_cpus("3-1"), None);
    assert_eq!(parse_memory_max("max"), Ok(None));
    assert_eq!(parse_memory_max("6442450944\n"), Ok(Some(6 * GIB)));
    assert!(parse_memory_max("lots").is_err());
    assert_eq!(parse_cpu_max("200000 100000"), Ok(Some(2000)));
    assert_eq!(parse_cpu_max("50000 100000"), Ok(Some(500)));
    assert_eq!(parse_cpu_max("max 100000"), Ok(None));
    assert!(parse_cpu_max("x 100000").is_err());
    assert!(parse_cpu_max("1 0").is_err());
}

#[test]
fn a_cgroup_v2_container_reports_its_own_limits() {
    let tree = Tree::new()
        .file("/proc/self/cgroup", "0::/\n")
        .file("/proc/self/mountinfo", CGROUP2_MOUNT)
        .file("/proc/meminfo", MEMINFO_32G)
        .file("/sys/devices/system/cpu/online", "0-7\n")
        .file("/sys/fs/cgroup/memory.max", "6442450944\n")
        .file("/sys/fs/cgroup/cpu.max", "200000 100000\n")
        .file("/sys/fs/cgroup/cpuset.cpus.effective", "0-7\n");
    let (r, notes) = probe(&tree, 2);
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (Some(6 * GIB), LimitSource::CgroupV2)
    );
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(2000), LimitSource::CgroupV2)
    );
    assert_eq!(
        (r.cpu_online, r.memory_total_bytes),
        (Some(8), Some(32 * GIB))
    );
    assert_eq!(r.cgroup.version, CgroupVersion::V2);
    assert_eq!(r.cgroup.chain.len(), 1);
    assert_eq!(r.cgroup.chain[0].cpuset_cpus.as_deref(), Some("0-7"));
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn the_smallest_limit_up_the_chain_wins() {
    let tree = Tree::new()
        .file("/proc/self/cgroup", "0::/a/b\n")
        .file("/proc/self/mountinfo", CGROUP2_MOUNT)
        .file("/proc/meminfo", MEMINFO_32G)
        .file("/sys/devices/system/cpu/online", "0-3\n")
        .file("/sys/fs/cgroup/a/b/memory.max", "max\n")
        .file("/sys/fs/cgroup/a/b/cpu.max", "max 100000\n")
        .file("/sys/fs/cgroup/a/b/cpuset.cpus.effective", "0-2\n")
        .file("/sys/fs/cgroup/a/memory.max", "4294967296\n")
        .file("/sys/fs/cgroup/a/cpu.max", "350000 100000\n")
        .file("/sys/fs/cgroup/memory.max", "8589934592\n");
    let (r, notes) = probe(&tree, 3);
    assert_eq!(r.memory_limit_bytes, Some(4 * GIB));
    // cpuset (3 CPUs) is tighter than 3.5 cores of quota.
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(3000), LimitSource::Cpuset)
    );
    let paths: Vec<&str> = r.cgroup.chain.iter().map(|l| l.path.as_str()).collect();
    assert_eq!(
        paths,
        ["/sys/fs/cgroup/a/b", "/sys/fs/cgroup/a", "/sys/fs/cgroup"]
    );
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn invalid_values_are_unlimited_with_a_note() {
    let tree = Tree::new()
        .file("/proc/self/cgroup", "0::/\n")
        .file("/proc/self/mountinfo", CGROUP2_MOUNT)
        .file("/proc/meminfo", MEMINFO_32G)
        .file("/sys/fs/cgroup/memory.max", "lots\n")
        .file("/sys/fs/cgroup/cpu.max", "0 0\n");
    let (r, notes) = probe(&tree, 1);
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (Some(32 * GIB), LimitSource::Meminfo)
    );
    assert_eq!(r.cpu_limit_millis, None);
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert!(notes.iter().any(|n| n.contains("MemTotal")));
}

#[test]
fn cgroup_v1_and_hybrid() {
    let v1 = Tree::new()
        .file(
            "/proc/self/cgroup",
            "12:memory:/docker/abc\n11:cpu,cpuacct:/docker/abc\n",
        )
        .file("/proc/meminfo", MEMINFO_32G)
        .file(
            "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes",
            "4294967296\n",
        )
        .file(
            "/sys/fs/cgroup/cpu,cpuacct/docker/abc/cpu.cfs_quota_us",
            "150000\n",
        )
        .file(
            "/sys/fs/cgroup/cpu,cpuacct/docker/abc/cpu.cfs_period_us",
            "100000\n",
        );
    let (r, _) = probe(&v1, 2);
    assert_eq!(r.cgroup.version, CgroupVersion::V1);
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (Some(4 * GIB), LimitSource::CgroupV1)
    );
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(1500), LimitSource::CgroupV1)
    );

    let unlimited = Tree::new()
        .file("/proc/self/cgroup", "12:memory:/\n0::/\n")
        .file("/proc/meminfo", MEMINFO_32G)
        .file(
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
            "9223372036854771712\n",
        );
    let (r, _) = probe(&unlimited, 8);
    assert_eq!(r.cgroup.version, CgroupVersion::Hybrid);
    assert_eq!(r.memory_source, LimitSource::Meminfo);
}

#[test]
fn without_cgroup_files_meminfo_and_online_cpus_remain() {
    let tree = Tree::new()
        .file("/proc/meminfo", "MemTotal:       67108864 kB\n")
        .file("/sys/devices/system/cpu/online", "0-15\n");
    let (r, notes) = probe(&tree, 16);
    assert_eq!(r.cgroup.version, CgroupVersion::None);
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (Some(64 * GIB), LimitSource::Meminfo)
    );
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(16_000), LimitSource::OnlineCpus)
    );
    assert_eq!(notes.len(), 1);
    // A disagreeing available_parallelism() is noted, not used.
    let (_, notes) = probe(&tree, 4);
    assert!(notes.iter().any(|n| n.contains("available_parallelism")));
}
