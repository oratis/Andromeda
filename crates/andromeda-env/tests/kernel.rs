//! Kernel features and OS identification (T07 §4.3.3).

mod support;

use andromeda_env::hostfs::FixtureSys;
use andromeda_env::linux::kernel::{kernel, os_info};
use andromeda_env::report::{KernelFinding, OsInfo, UsernsFinding};
use support::Tree;

#[test]
fn a_debian_container_with_a_runtime_filter() {
    let tree = Tree::new()
        .file(
            "/proc/self/status",
            "Name:\tandromedad\nNoNewPrivs:\t0\nSeccomp:\t2\nSeccomp_filters:\t1\n",
        )
        .file("/proc/sys/kernel/yama/ptrace_scope", "1\n")
        .file("/proc/sys/user/max_user_namespaces", "63359\n")
        .file("/proc/sys/kernel/unprivileged_userns_clone", "0\n")
        .file("/proc/sys/kernel/osrelease", "6.12.48-amd64\n")
        .file("/proc/1/comm", "andromeda-init\n")
        .file(
            "/etc/os-release",
            "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
        );
    let fs = tree.fs().with_char_device("/dev/kvm", 10, 232);
    let sys = FixtureSys {
        landlock_abi: Some(6),
        ..FixtureSys::default()
    };
    assert_eq!(
        kernel(&fs, &sys),
        KernelFinding {
            landlock_abi: Some(6),
            seccomp_mode: Some(2),
            seccomp_filters: Some(1),
            no_new_privs: Some(false),
            yama_ptrace_scope: Some(1),
            userns: UsernsFinding {
                max_user_namespaces: Some(63359),
                unprivileged_userns_clone: Some(false),
                apparmor_restrict: None,
            },
            kvm_present: Some(true),
        }
    );
    assert_eq!(
        os_info(&fs, "x86_64"),
        OsInfo {
            kernel_release: Some("6.12.48-amd64".into()),
            arch: "x86_64".into(),
            distro: Some("Debian GNU/Linux 13 (trixie)".into()),
            pid1_comm: Some("andromeda-init".into()),
        }
    );
}

#[test]
fn missing_files_are_unknown_not_false() {
    let tree = Tree::new().file("/dev/kvm", "not a device");
    let found = kernel(&tree.fs(), &FixtureSys::default());
    assert_eq!(found.seccomp_mode, None);
    assert_eq!(found.no_new_privs, None);
    assert_eq!(found.userns.max_user_namespaces, None);
    // A regular file named /dev/kvm is not KVM, and Linux always probes.
    assert_eq!(found.kvm_present, Some(false));
    let os = os_info(&tree.fs(), "aarch64");
    assert_eq!(
        (os.kernel_release, os.distro, os.pid1_comm),
        (None, None, None)
    );
}

#[test]
fn ubuntu_userns_restriction_and_odd_values() {
    let tree = Tree::new()
        .file(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "1\n",
        )
        .file("/proc/sys/kernel/unprivileged_userns_clone", "7\n")
        .file("/usr/lib/os-release", "PRETTY_NAME='Ubuntu 24.04.1 LTS'\n");
    let found = kernel(&tree.fs(), &FixtureSys::default());
    assert_eq!(found.userns.apparmor_restrict, Some(true));
    assert_eq!(found.userns.unprivileged_userns_clone, None);
    assert_eq!(
        os_info(&tree.fs(), "x86_64").distro.as_deref(),
        Some("Ubuntu 24.04.1 LTS")
    );
}
