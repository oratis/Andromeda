//! Kernel features and OS identification (T07 §4.3.3).

mod support;

use andromeda_env::hostfs::{FixtureFs, FixtureSys};
use andromeda_env::linux::kernel::{distro, kernel, os_info};
use andromeda_env::report::{KernelFinding, OsInfo, UsernsFinding};
use support::Tree;

fn probe(fs: &FixtureFs) -> (KernelFinding, Vec<String>) {
    let mut notes = Vec::new();
    let found = kernel(fs, &FixtureSys::default(), &mut notes);
    (found, notes)
}

fn pretty_name(tree: &Tree) -> (Option<String>, Vec<String>) {
    let mut notes = Vec::new();
    let found = distro(&tree.fs(), &mut notes);
    (found, notes)
}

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
    let mut notes = Vec::new();
    assert_eq!(
        kernel(&fs, &sys, &mut notes),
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
        os_info(&fs, "x86_64", &mut notes),
        OsInfo {
            kernel_release: Some("6.12.48-amd64".into()),
            arch: "x86_64".into(),
            distro: Some("Debian GNU/Linux 13 (trixie)".into()),
            pid1_comm: Some("andromeda-init".into()),
        }
    );
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn missing_files_are_unknown_not_false() {
    let tree = Tree::new().file("/dev/kvm", "not a device");
    let (found, notes) = probe(&tree.fs());
    assert_eq!(
        found,
        KernelFinding {
            landlock_abi: None,
            seccomp_mode: None,
            seccomp_filters: None,
            no_new_privs: None,
            yama_ptrace_scope: None,
            userns: UsernsFinding {
                max_user_namespaces: None,
                unprivileged_userns_clone: None,
                apparmor_restrict: None,
            },
            // A regular file named /dev/kvm is not KVM, and Linux always
            // probes.
            kvm_present: Some(false),
        }
    );
    // /proc/self/status always exists on Linux; the sysctls need not.
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].starts_with("/proc/self/status"), "{notes:?}");
    let mut notes = Vec::new();
    let os = os_info(&tree.fs(), "aarch64", &mut notes);
    assert_eq!(
        (os.kernel_release, os.distro, os.pid1_comm),
        (None, None, None)
    );
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn status_fields_are_checked_and_noted() {
    let tree = Tree::new().file(
        "/proc/self/status",
        "Seccomp_filters:\t3\nNoNewPrivs:\t1\nSeccomp:\t2\n",
    );
    let (found, notes) = probe(&tree.fs());
    // Seccomp_filters before Seccomp is not mistaken for it.
    assert_eq!(
        (
            found.seccomp_mode,
            found.seccomp_filters,
            found.no_new_privs
        ),
        (Some(2), Some(3), Some(true))
    );
    assert_eq!(notes, Vec::<String>::new());

    let garbage = Tree::new().file(
        "/proc/self/status",
        "NoNewPrivs:\t2\nSeccomp:\t7\nSeccomp_filters:\tmany\n",
    );
    let (found, notes) = probe(&garbage.fs());
    assert_eq!(
        (
            found.seccomp_mode,
            found.seccomp_filters,
            found.no_new_privs
        ),
        (None, None, None)
    );
    for name in ["NoNewPrivs", "Seccomp ", "Seccomp_filters"] {
        assert!(
            notes
                .iter()
                .any(|n| n.contains(&format!("unrecognized {name}"))),
            "{name}: {notes:?}"
        );
    }
    let unparsable = Tree::new().file("/proc/self/status", "Seccomp:\t+1\n");
    let (found, notes) = probe(&unparsable.fs());
    assert_eq!((found.seccomp_mode, notes.len()), (None, 1));
}

#[test]
fn sysctls_are_range_checked_and_noted() {
    let tree = Tree::new()
        .file("/proc/sys/kernel/yama/ptrace_scope", "4\n")
        .file("/proc/sys/kernel/unprivileged_userns_clone", "7\n")
        .file(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "2\n",
        )
        .file("/proc/sys/user/max_user_namespaces", "-1\n")
        .file("/proc/self/status", "Name:\tx\n");
    let (found, notes) = probe(&tree.fs());
    assert_eq!(found.yama_ptrace_scope, None);
    assert_eq!(
        found.userns,
        UsernsFinding {
            max_user_namespaces: None,
            unprivileged_userns_clone: None,
            apparmor_restrict: None,
        }
    );
    assert_eq!(notes.len(), 4, "{notes:?}");
    assert!(notes.iter().all(|n| n.contains("unrecognized value")));

    let ubuntu = Tree::new()
        .file(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "1\n",
        )
        .file("/proc/sys/kernel/yama/ptrace_scope", "3\n")
        // A directory where the value belongs cannot be read: noted.
        .dir("/proc/sys/user/max_user_namespaces")
        .file("/proc/self/status", "Name:\tx\n");
    let (found, notes) = probe(&ubuntu.fs());
    assert_eq!(found.userns.apparmor_restrict, Some(true));
    assert_eq!(found.yama_ptrace_scope, Some(3));
    assert_eq!(found.userns.max_user_namespaces, None);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("unreadable"), "{notes:?}");
}

#[test]
fn kvm_must_be_the_kvm_device() {
    let tree = Tree::new();
    for (major, minor, expected) in [(10, 232, true), (10, 231, false), (11, 232, false)] {
        let fs = tree.fs().with_char_device("/dev/kvm", major, minor);
        assert_eq!(probe(&fs).0.kvm_present, Some(expected), "{major}:{minor}");
    }
    assert_eq!(probe(&tree.fs()).0.kvm_present, Some(false));
}

#[test]
fn os_release_precedence() {
    // /etc wins over /usr/lib.
    let both = Tree::new()
        .file("/etc/os-release", "PRETTY_NAME=\"Etc\"\n")
        .file("/usr/lib/os-release", "PRETTY_NAME=\"Usr\"\n");
    assert_eq!(pretty_name(&both).0.as_deref(), Some("Etc"));
    // /usr/lib only when /etc/os-release does not exist.
    let usr = Tree::new().file("/usr/lib/os-release", "PRETTY_NAME='Ubuntu 24.04.1 LTS'\n");
    assert_eq!(pretty_name(&usr).0.as_deref(), Some("Ubuntu 24.04.1 LTS"));
    // No PRETTY_NAME in /etc/os-release: unknown, not the other file.
    let unnamed = Tree::new()
        .file("/etc/os-release", "NAME=Etc\n")
        .file("/usr/lib/os-release", "PRETTY_NAME=\"Usr\"\n");
    assert_eq!(pretty_name(&unnamed), (None, Vec::new()));
    // An unreadable /etc/os-release is noted, not replaced either.
    let unreadable = Tree::new()
        .dir("/etc/os-release")
        .file("/usr/lib/os-release", "PRETTY_NAME=\"Usr\"\n");
    let (name, notes) = pretty_name(&unreadable);
    assert_eq!(name, None);
    assert_eq!(notes.len(), 1, "{notes:?}");
    let fs = unreadable.fs();
    let _ = distro(&fs, &mut Vec::new());
    assert!(!fs.touched().iter().any(|p| p.starts_with("/usr")));
}

#[test]
fn pretty_name_is_parsed_like_a_shell() {
    for (text, expected) in [
        ("PRETTY_NAME=\"Acme \\\"Pro\\\"\"\n", Some("Acme \"Pro\"")),
        (
            "PRETTY_NAME=\"a \\\\ b \\$HOME \\`x\\`\"\n",
            Some("a \\ b $HOME `x`"),
        ),
        ("PRETTY_NAME='it \\\"s'\n", Some("it \\\"s")),
        ("PRETTY_NAME=Plain\n", Some("Plain")),
        // The last assignment wins.
        (
            "PRETTY_NAME=\"First\"\nPRETTY_NAME=\"Second\"\n",
            Some("Second"),
        ),
        ("PRETTY_NAME=\"\"\n", None),
        ("PRETTY_NAME=\n", None),
    ] {
        let tree = Tree::new().file("/etc/os-release", text);
        assert_eq!(
            pretty_name(&tree),
            (expected.map(str::to_owned), Vec::new()),
            "{text:?}"
        );
    }
    // Unmatched quotes and text after the closing quote are malformed.
    for text in [
        "PRETTY_NAME=\"Acme\n",
        "PRETTY_NAME=Acme\"\n",
        "PRETTY_NAME=\"Acme'\n",
        "PRETTY_NAME=\"Acme\" Linux\n",
        "PRETTY_NAME=\"Acme\\\"\n",
    ] {
        let tree = Tree::new().file("/etc/os-release", text);
        let (name, notes) = pretty_name(&tree);
        assert_eq!(name, None, "{text:?}");
        assert_eq!(notes.len(), 1, "{text:?}");
    }
}

#[test]
fn pretty_name_is_cleaned_and_bounded() {
    let tree = Tree::new().file(
        "/etc/os-release",
        "PRETTY_NAME=\"Acme\u{1b}[31m Linux\u{7}\"\n",
    );
    assert_eq!(pretty_name(&tree).0.as_deref(), Some("Acme[31m Linux"));
    let long = Tree::new().file(
        "/etc/os-release",
        &format!("PRETTY_NAME=\"{}\"\n", "é".repeat(1000)),
    );
    assert_eq!(pretty_name(&long).0.unwrap().chars().count(), 128);
}
