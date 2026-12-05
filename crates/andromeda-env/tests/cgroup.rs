//! CPU and memory limits (T07 §4.3.2).

mod support;

use andromeda_env::hostfs::FixtureSys;
use andromeda_env::linux::cgroup::{
    count_cpus, parse_cfs_quota, parse_cpu_max, parse_memory_limit_in_bytes, parse_memory_max,
    resources,
};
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

/// A host with 8 CPUs and 32 GiB.
fn host() -> Tree {
    Tree::new()
        .file("/proc/meminfo", MEMINFO_32G)
        .file("/sys/devices/system/cpu/online", "0-7\n")
}

fn unknown(r: &ResourceFinding) -> bool {
    (
        r.memory_limit_bytes,
        r.memory_source,
        r.cpu_limit_millis,
        r.cpu_source,
    ) == (None, LimitSource::Unknown, None, LimitSource::Unknown)
}

#[test]
fn parsers() {
    assert_eq!(count_cpus("0-3,6,8-9"), Some(7));
    assert_eq!(count_cpus("0"), Some(1));
    assert_eq!(count_cpus(""), None);
    assert_eq!(count_cpus("3-1"), None);
    assert_eq!(count_cpus("+1"), None);
    assert_eq!(parse_memory_max("max"), Ok(None));
    assert_eq!(parse_memory_max("6442450944\n"), Ok(Some(6 * GIB)));
    assert_eq!(parse_memory_max("18446744073709551615"), Ok(Some(u64::MAX)));
    for bad in [
        "lots",
        "",
        "+6442450944",
        "-1",
        "1 2",
        "18446744073709551616",
    ] {
        assert!(parse_memory_max(bad).is_err(), "{bad:?}");
    }
    assert_eq!(parse_cpu_max("200000 100000"), Ok(Some(2000)));
    assert_eq!(parse_cpu_max("50000 100000"), Ok(Some(500)));
    assert_eq!(parse_cpu_max("150000"), Ok(Some(1500)));
    assert_eq!(parse_cpu_max("max 100000"), Ok(None));
    // A quota that overflows `quota * 1000` in 64 bits still divides right.
    assert_eq!(
        parse_cpu_max("18446744073709551615 18446744073709551615"),
        Ok(Some(1000))
    );
    assert_eq!(
        parse_cpu_max("18446744073709551615 100000"),
        Ok(Some(u32::MAX))
    );
    for bad in [
        "x 100000",
        "1 0",
        "max 0",
        "1 2 3",
        "+200000 100000",
        "200000 +100000",
        "-1 100000",
        "",
    ] {
        assert!(parse_cpu_max(bad).is_err(), "{bad:?}");
    }
    assert_eq!(parse_cfs_quota("-1", None), Ok(None));
    assert_eq!(parse_cfs_quota("150000", Some("100000")), Ok(Some(1500)));
    for (quota, period) in [
        ("0", Some("100000")),
        ("-2", Some("100000")),
        ("150000", Some("0")),
        ("150000", None),
        ("+150000", Some("100000")),
        ("x", Some("100000")),
    ] {
        assert!(
            parse_cfs_quota(quota, period).is_err(),
            "{quota:?} {period:?}"
        );
    }
    assert_eq!(parse_memory_limit_in_bytes("4294967296"), Ok(Some(4 * GIB)));
    assert_eq!(parse_memory_limit_in_bytes("9223372036854771712"), Ok(None));
    assert!(parse_memory_limit_in_bytes("-1").is_err());
}

#[test]
fn a_cgroup_v2_container_reports_its_own_limits() {
    let tree = host()
        .file("/proc/self/cgroup", "0::/\n")
        .file("/proc/self/mountinfo", CGROUP2_MOUNT)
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
    // `0::/` is the mount point itself, without a trailing slash.
    assert_eq!(r.cgroup.chain[0].path, "/sys/fs/cgroup");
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
fn the_cpu_set_comes_from_the_nearest_level_that_has_it() {
    // systemd in a container: the daemon's own cgroup has no cpuset
    // controller, its ancestor does.
    let tree = host()
        .file("/proc/self/cgroup", "0::/system.slice/andromedad.service\n")
        .file("/proc/self/mountinfo", CGROUP2_MOUNT)
        .dir("/sys/fs/cgroup/system.slice/andromedad.service")
        .file("/sys/fs/cgroup/cpuset.cpus.effective", "0-1\n");
    let (r, notes) = probe(&tree, 2);
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(2000), LimitSource::Cpuset)
    );
    assert_eq!(r.cgroup.chain[2].cpuset_cpus.as_deref(), Some("0-1"));
    assert!(notes.iter().all(|n| !n.contains("CPU")), "{notes:?}");
}

#[test]
fn the_cgroup2_mount_comes_from_mountinfo() {
    // A non-default mount point; decoy limits at the usual place.
    let tree = host()
        .file("/proc/self/cgroup", "0::/\n")
        .file(
            "/proc/self/mountinfo",
            "30 25 0:26 / /cg rw,nosuid - cgroup2 cgroup2 rw\n",
        )
        .file("/cg/memory.max", "3221225472\n")
        .file("/sys/fs/cgroup/memory.max", "max\n");
    let (r, _) = probe(&tree, 8);
    assert_eq!(r.memory_limit_bytes, Some(3 * GIB));
    assert_eq!(r.cgroup.chain[0].path, "/cg");
}

#[test]
fn a_subtree_mount_maps_through_its_root() {
    // runc without a cgroup namespace bind-mounts the container's subtree:
    // the mount point already is the container's cgroup.
    let scope = "/user.slice/user-1000.slice/docker-abc.scope";
    let tree = host()
        .file("/proc/self/cgroup", &format!("0::{scope}\n"))
        .file(
            "/proc/self/mountinfo",
            &format!("30 25 0:26 {scope} /sys/fs/cgroup ro - cgroup2 cgroup2 rw\n"),
        )
        .file("/sys/fs/cgroup/memory.max", "2147483648\n")
        .file("/sys/fs/cgroup/cpu.max", "100000 100000\n")
        // Where "mount + path" would look; nothing is there in reality.
        .file(&format!("/sys/fs/cgroup{scope}/memory.max"), "max\n");
    let (r, notes) = probe(&tree, 1);
    assert_eq!(
        (r.memory_limit_bytes, r.cpu_limit_millis),
        (Some(2 * GIB), Some(1000))
    );
    let paths: Vec<&str> = r.cgroup.chain.iter().map(|l| l.path.as_str()).collect();
    assert_eq!(paths, ["/sys/fs/cgroup"]);
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn a_cgroup_v1_docker_container_as_it_sees_itself() {
    // Docker on a cgroup v1 host: /proc/self/cgroup names the host path,
    // and each controller is mounted with that path as its root.
    let tree = host()
        .file(
            "/proc/self/cgroup",
            "12:memory:/docker/abc\n11:cpu,cpuacct:/docker/abc\n1:name=systemd:/docker/abc\n",
        )
        .file(
            "/proc/self/mountinfo",
            "\
            36 35 0:30 / / rw - overlay overlay rw\n\
            44 43 0:36 /docker/abc /sys/fs/cgroup/memory ro,nosuid master:16 - cgroup cgroup rw,memory\n\
            45 43 0:37 /docker/abc /sys/fs/cgroup/cpu,cpuacct ro,nosuid master:17 - cgroup cgroup rw,cpu,cpuacct\n",
        )
        .file("/sys/fs/cgroup/memory/memory.limit_in_bytes", "4294967296\n")
        .file(
            "/sys/fs/cgroup/memory/memory.stat",
            "cache 0\nhierarchical_memory_limit 3221225472\nhierarchical_memsw_limit 9223372036854771712\n",
        )
        .file("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us", "150000\n")
        .file("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us", "100000\n");
    let (r, notes) = probe(&tree, 1);
    assert_eq!(r.cgroup.version, CgroupVersion::V1);
    // A parent's 3 GiB, seen through hierarchical_memory_limit.
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (Some(3 * GIB), LimitSource::CgroupV1)
    );
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(1500), LimitSource::CgroupV1)
    );
    let raw: Vec<(&str, Option<&str>, Option<&str>)> = r
        .cgroup
        .chain
        .iter()
        .map(|l| {
            (
                l.path.as_str(),
                l.memory_max.as_deref(),
                l.cpu_max.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        raw,
        [
            ("/sys/fs/cgroup/memory", Some("4294967296"), None),
            ("/sys/fs/cgroup/cpu,cpuacct", None, Some("150000 100000")),
        ]
    );
    // 1.5 cores: available_parallelism() rounds down to 1, no disagreement.
    assert_eq!(notes, Vec::<String>::new());
    let (_, notes) = probe(&tree, 2);
    assert!(notes.iter().any(|n| n.contains("available_parallelism")));
}

#[test]
fn cgroup_v1_quotas_apply_from_any_level_and_hybrid() {
    // The host's view (mount root /): a parent's quota limits the leaf.
    let v1 = host()
        .file("/proc/self/cgroup", "4:memory:/a/b\n3:cpu,cpuacct:/a/b\n")
        .file(
            "/proc/self/mountinfo",
            "\
            44 43 0:36 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n\
            45 43 0:37 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n",
        )
        .dir("/sys/fs/cgroup/memory/a/b")
        .file("/sys/fs/cgroup/cpu,cpuacct/a/b/cpu.cfs_quota_us", "-1\n")
        .file("/sys/fs/cgroup/cpu,cpuacct/a/cpu.cfs_quota_us", "100000\n")
        .file("/sys/fs/cgroup/cpu,cpuacct/a/cpu.cfs_period_us", "100000\n");
    let (r, _) = probe(&v1, 1);
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(1000), LimitSource::CgroupV1)
    );
    // Without a period file the raw value has no trailing space.
    assert_eq!(r.cgroup.chain[1].cpu_max.as_deref(), Some("-1"));
    assert_eq!(r.memory_source, LimitSource::Meminfo);

    let unlimited = host()
        .file("/proc/self/cgroup", "12:memory:/\n0::/\n")
        .file(
            "/proc/self/mountinfo",
            "44 43 0:36 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n",
        )
        .file(
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
            "9223372036854771712\n",
        );
    let (r, _) = probe(&unlimited, 8);
    assert_eq!(r.cgroup.version, CgroupVersion::Hybrid);
    assert_eq!(r.memory_source, LimitSource::Meminfo);
}

#[test]
fn hybrid_reads_each_controller_where_it_is_listed() {
    // A v2 container on a host that also mounts a v1 hierarchy for a VPN
    // (net_cls) or for old containers (name=systemd): the v1 line makes
    // the layout hybrid, but memory and CPU are limited in v2.
    for line in ["5:net_cls,net_prio:/", "1:name=systemd:/"] {
        let tree = host()
            .file("/proc/self/cgroup", &format!("{line}\n0::/\n"))
            .file("/proc/self/mountinfo", CGROUP2_MOUNT)
            .file("/sys/fs/cgroup/memory.max", "2147483648\n")
            .file("/sys/fs/cgroup/cpu.max", "150000 100000\n")
            .file("/sys/fs/cgroup/cpuset.cpus.effective", "0-3\n");
        let (r, notes) = probe(&tree, 1);
        assert_eq!(r.cgroup.version, CgroupVersion::Hybrid, "{line}");
        assert_eq!(
            (r.memory_limit_bytes, r.memory_source),
            (Some(2 * GIB), LimitSource::CgroupV2),
            "{line}"
        );
        assert_eq!(
            (r.cpu_limit_millis, r.cpu_source),
            (Some(1500), LimitSource::CgroupV2),
            "{line}"
        );
        assert_eq!(r.cgroup.path.as_deref(), Some("/"), "{line}");
        assert_eq!(notes, Vec::<String>::new(), "{line}");
    }

    // Memory in v1, CPU in v2: each from its own hierarchy.
    let mixed = host()
        .file("/proc/self/cgroup", "4:memory:/docker/abc\n0::/\n")
        .file(
            "/proc/self/mountinfo",
            "\
            44 43 0:36 /docker/abc /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n\
            45 43 0:26 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw\n",
        )
        .file(
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
            "1073741824\n",
        )
        .file("/sys/fs/cgroup/unified/cpu.max", "100000 100000\n");
    let (r, _) = probe(&mixed, 1);
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (Some(GIB), LimitSource::CgroupV1)
    );
    assert_eq!(
        (r.cpu_limit_millis, r.cpu_source),
        (Some(1000), LimitSource::CgroupV2)
    );

    // systemd's hybrid mode lists every controller in v1; the unified
    // hierarchy is not read, even where it holds a value.
    let systemd = host()
        .file(
            "/proc/self/cgroup",
            "12:cpuset:/\n11:memory:/\n10:cpu,cpuacct:/\n1:name=systemd:/\n0::/\n",
        )
        .file(
            "/proc/self/mountinfo",
            "\
            40 25 0:30 / /sys/fs/cgroup/cpuset rw - cgroup cgroup rw,cpuset\n\
            41 25 0:31 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n\
            42 25 0:32 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n\
            43 25 0:26 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw\n",
        )
        .dir("/sys/fs/cgroup/memory")
        .dir("/sys/fs/cgroup/cpu,cpuacct")
        .file("/sys/fs/cgroup/unified/memory.max", "1073741824\n")
        .file("/sys/fs/cgroup/unified/cpu.max", "100000 100000\n");
    let (r, _) = probe(&systemd, 8);
    assert_eq!(r.memory_source, LimitSource::Meminfo);
    assert_eq!(r.cpu_source, LimitSource::OnlineCpus);
    assert!(r.cgroup.chain.iter().all(|l| !l.path.contains("unified")));
}

#[test]
fn a_covered_mount_is_never_used() {
    // Two mounts on /sys/fs/cgroup: the earlier one, with the deeper root,
    // is covered by the later one, so a lookup cannot reach it.
    let tree = host()
        .file("/proc/self/cgroup", "0::/docker/abc\n")
        .file(
            "/proc/self/mountinfo",
            "\
            30 25 0:26 /docker /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
            31 25 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
        )
        .file("/sys/fs/cgroup/docker/abc/memory.max", "2147483648\n")
        // Where the covered mount would lead.
        .file("/sys/fs/cgroup/abc/memory.max", "1073741824\n");
    let (r, _) = probe(&tree, 8);
    assert_eq!(r.memory_limit_bytes, Some(2 * GIB));
    let paths: Vec<&str> = r.cgroup.chain.iter().map(|l| l.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/sys/fs/cgroup/docker/abc",
            "/sys/fs/cgroup/docker",
            "/sys/fs/cgroup"
        ]
    );
}

#[test]
fn invalid_cfs_values_are_unknown_with_a_note() {
    for (quota, period) in [
        ("150000", Some("0")),
        ("0", Some("100000")),
        ("-5", Some("100000")),
        ("150000", None),
    ] {
        let mut tree = host()
            .file("/proc/self/cgroup", "3:cpu:/\n")
            .file(
                "/proc/self/mountinfo",
                "45 43 0:37 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu\n",
            )
            .file("/sys/fs/cgroup/cpu/cpu.cfs_quota_us", quota);
        if let Some(period) = period {
            tree = tree.file("/sys/fs/cgroup/cpu/cpu.cfs_period_us", period);
        }
        let (r, notes) = probe(&tree, 8);
        assert_eq!(
            (r.cpu_limit_millis, r.cpu_source),
            (None, LimitSource::Unknown),
            "{quota} {period:?}"
        );
        assert!(
            notes.iter().any(|n| n.contains("unrecognized CFS quota")),
            "{quota} {period:?}: {notes:?}"
        );
    }
}

#[test]
fn paths_never_climb_out_of_the_cgroup_mount() {
    // A cgroup outside the namespace's root shows as /../..; the limits are
    // unknown instead of whatever lies above the mount.
    let v2 = host()
        .file("/proc/self/cgroup", "0::/../../x\n")
        .file("/proc/self/mountinfo", CGROUP2_MOUNT)
        .file("/sys/fs/cgroup/memory.max", "1073741824\n");
    let (r, notes) = probe(&v2, 8);
    assert!(unknown(&r), "{r:?}");
    assert!(notes.iter().any(|n| n.contains("/../../x")), "{notes:?}");
    assert_eq!(r.cgroup.chain, Vec::new());

    let v1 = host().file("/proc/self/cgroup", "4:memory:/../x\n").file(
        "/proc/self/mountinfo",
        "44 43 0:36 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n",
    );
    let (r, notes) = probe(&v1, 8);
    assert_eq!(
        (r.memory_limit_bytes, r.memory_source),
        (None, LimitSource::Unknown)
    );
    assert!(notes.iter().any(|n| n.contains("/../x")), "{notes:?}");

    // A mount root of /.. (a mount from outside the namespace) shows nothing.
    let root_outside = host()
        .file("/proc/self/cgroup", "0::/\n")
        .file(
            "/proc/self/mountinfo",
            "30 25 0:26 /.. /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
        )
        .file("/sys/fs/cgroup/memory.max", "1073741824\n");
    assert!(unknown(&probe(&root_outside, 8).0));
}

#[test]
fn an_unlocatable_cgroup_has_unknown_limits() {
    let cases = [
        // No mountinfo to locate the hierarchy in.
        host().file("/proc/self/cgroup", "0::/\n"),
        // No cgroup2 mount at all.
        host().file("/proc/self/cgroup", "0::/\n").file(
            "/proc/self/mountinfo",
            "36 35 0:30 / / rw - ext4 /dev/sda1 rw\n",
        ),
        // The path lies outside the mount's root.
        host().file("/proc/self/cgroup", "0::/other\n").file(
            "/proc/self/mountinfo",
            "30 25 0:26 /docker/abc /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
        ),
        // The directory does not exist.
        host()
            .file("/proc/self/cgroup", "0::/gone\n")
            .file("/proc/self/mountinfo", CGROUP2_MOUNT)
            .file("/sys/fs/cgroup/memory.max", "1073741824\n"),
        // v1: the controller has no mount.
        host()
            .file("/proc/self/cgroup", "4:memory:/docker/abc\n")
            .file("/proc/self/mountinfo", CGROUP2_MOUNT),
    ];
    for (i, tree) in cases.iter().enumerate() {
        let (r, notes) = probe(tree, 8);
        assert_eq!(
            (r.memory_limit_bytes, r.memory_source),
            (None, LimitSource::Unknown),
            "case {i}"
        );
        assert_eq!(r.memory_total_bytes, Some(32 * GIB), "case {i}");
        assert!(
            notes.iter().any(|n| n.contains("unknown")),
            "case {i}: {notes:?}"
        );
    }
}

#[test]
fn invalid_or_unreadable_values_are_unknown_with_a_note() {
    let base = || {
        host()
            .file("/proc/self/cgroup", "0::/\n")
            .file("/proc/self/mountinfo", CGROUP2_MOUNT)
    };
    let invalid = base()
        .file("/sys/fs/cgroup/memory.max", "18446744073709551616\n")
        .file("/sys/fs/cgroup/cpu.max", "0 0\n");
    let (r, notes) = probe(&invalid, 1);
    assert!(unknown(&r), "{r:?}");
    assert_eq!(r.memory_total_bytes, Some(32 * GIB));
    assert_eq!(
        notes
            .iter()
            .filter(|n| n.contains("unrecognized value"))
            .count(),
        2,
        "{notes:?}"
    );

    // Not "missing": a directory where the file belongs, an oversized file.
    let unreadable = base()
        .dir("/sys/fs/cgroup/memory.max")
        .file("/sys/fs/cgroup/cpu.max", &"9".repeat(70_000));
    let (r, notes) = probe(&unreadable, 1);
    assert!(unknown(&r), "{r:?}");
    assert_eq!(
        notes.iter().filter(|n| n.contains("unreadable")).count(),
        2,
        "{notes:?}"
    );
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
    // Every fallback is noted: no cgroup file, MemTotal, online CPUs.
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert!(notes.iter().any(|n| n.contains("/proc/self/cgroup")));
    assert!(notes.iter().any(|n| n.contains("MemTotal")));
    assert!(notes.iter().any(|n| n.contains("online CPUs")));
    // A disagreeing available_parallelism() is noted, not used.
    let (_, notes) = probe(&tree, 4);
    assert!(notes.iter().any(|n| n.contains("available_parallelism")));

    // Neither file: both unknown, each noted.
    let (r, notes) = probe(&Tree::new(), 4);
    assert_eq!((r.memory_limit_bytes, r.cpu_limit_millis), (None, None));
    assert!(notes.iter().any(|n| n.contains("/proc/meminfo")));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("/sys/devices/system/cpu/online"))
    );
}
