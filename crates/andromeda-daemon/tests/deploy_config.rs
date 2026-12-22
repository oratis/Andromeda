#![cfg(unix)]
//! T04-1: deployment configuration parsing, ownership checks and `--check`.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use andromeda_core::{InstallLayout, Paths};
use andromeda_daemon::check::{self, VolumeState};
use andromeda_daemon::config::{
    self, DeploymentConfig, HostChannelKind, OnBrokenChain, Profile, RootPackageManager,
    TrustedOwner,
};
use andromeda_daemon::startup::{StartupFailure, Step, exit, registered_codes};

const FIXTURE: &str = include_str!("fixtures/andromedad.toml");
const LINUX: InstallLayout = InstallLayout::LinuxFhs;

fn parse(text: &str) -> Result<DeploymentConfig, String> {
    config::parse(text, &LINUX).map(|(c, _)| c)
}

fn me(dir: &Path) -> TrustedOwner {
    TrustedOwner(fs::metadata(dir).unwrap().uid())
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A private directory with a config file owned by the test user.
fn config_dir(text: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    mode(dir.path(), 0o755);
    let file = dir.path().join("andromedad.toml");
    fs::write(&file, text).unwrap();
    mode(&file, 0o644);
    (dir, file)
}

#[test]
fn the_reference_file_spells_out_exactly_the_defaults() {
    let full = parse(FIXTURE).unwrap();
    let minimal = parse("schema = 1").unwrap();
    // The fixture names its paths and the executor key; the rest must equal the defaults.
    let mut without = full.clone();
    without.paths.home = None;
    without.paths.runtime_dir = None;
    without.listen.control = None;
    without.listen.viewer = None;
    without.spawner.socket = None;
    without.executor.clear();
    assert_eq!(without, minimal);

    let paths = Paths::for_layout(&LINUX).unwrap();
    assert_eq!(full.control_socket(&paths), paths.control_socket());
    assert_eq!(full.viewer_socket(&paths), None);
    assert_eq!(full.spawner_socket(&paths), paths.spawner_socket());
    assert_eq!(minimal.control_socket(&paths), paths.control_socket());
    assert_eq!(full.paths_config().home.as_deref(), Some(paths.home()));

    assert_eq!(minimal.profile, Profile::Cli);
    assert_eq!(minimal.accounts.kernel, "andromeda");
    assert_eq!(minimal.accounts.operators_group, "andromeda-operators");
    assert_eq!(
        minimal.gateway_addr().unwrap().to_string(),
        "127.0.0.1:7780"
    );
    assert_eq!(minimal.legacy_tasks_addr().unwrap(), None);
    assert_eq!(
        minimal.spawner.allow_root_package_manager,
        RootPackageManager::Auto
    );
    assert_eq!(minimal.host_channel.kind, HostChannelKind::None);
    assert_eq!(
        minimal.supervisor.restart_backoff_ms,
        [500, 1000, 2000, 5000, 15000, 60000]
    );
    assert_eq!(minimal.limits.max_pending_approvals, 256);
    assert_eq!(minimal.approvals.call_ttl_seconds, 600);
    assert_eq!(minimal.audit.on_broken_chain, OnBrokenChain::Refuse);
    assert_eq!(minimal.sessions.call_approval_ttl_seconds, 900);
    assert_eq!(minimal.sessions.subagent_idle_close_seconds, 900);
    // 0 is valid: it turns the idle close off.
    assert_eq!(
        parse("schema = 1\n[sessions]\nsubagent_idle_close_seconds = 0")
            .unwrap()
            .sessions
            .subagent_idle_close_seconds,
        0
    );
    assert_eq!(
        full.executor
            .get("max_concurrent_exec_per_session")
            .and_then(toml::Value::as_integer),
        Some(4)
    );
}

/// T12-3 review: the cli image's configuration opens no viewer socket. It is
/// unauthenticated and 0666, so the tool account would read there, as
/// viewer, what the control socket refuses it as tool.
#[test]
fn the_cli_image_opens_no_viewer_socket() {
    let paths = Paths::for_layout(&LINUX).unwrap();
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../images/linux/config/andromedad.cli.toml");
    let c = parse(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(c.viewer_socket(&paths), None);
    assert_eq!(c.control_socket(&paths), paths.control_socket());
    assert_eq!(c.legacy_tasks_addr().unwrap(), None);
}

/// v0.2.0 (coordinator, 2026-12-06): the read-only listener is off unless
/// the deployment names its socket. It is 0666 and unauthenticated.
#[test]
fn the_read_only_listener_is_off_unless_named() {
    let paths = Paths::for_layout(&LINUX).unwrap();
    let c = parse("schema = 1").unwrap();
    assert_eq!(c.viewer_socket(&paths), None);
    let c = parse("schema = 1\n[listen]\nviewer = \"\"").unwrap();
    assert_eq!(c.viewer_socket(&paths), None);
    let at = paths.viewer_socket();
    let c = parse(&format!(
        "schema = 1\n[listen]\nviewer = {:?}",
        at.display().to_string()
    ))
    .unwrap();
    assert_eq!(c.viewer_socket(&paths), Some(at));
    let c = parse("schema = 1\n[listen]\nlegacy_tasks_tcp = \"127.0.0.1:7777\"").unwrap();
    assert_eq!(c.legacy_tasks_addr().unwrap().map(|a| a.port()), Some(7777));
}

#[test]
fn unknown_keys_and_sections_are_refused_with_their_line() {
    let error =
        parse("schema = 1\n\n[listen]\ngateway = \"127.0.0.1:7780\"\nfoo = 1\n").unwrap_err();
    assert_eq!(error, "line 5: unknown field \"foo\" in [listen]");
    let error = parse("schema = 1\n[spawner]  # comment\nsocket = \"/x\"\nbar = 1").unwrap_err();
    assert_eq!(error, "line 4: unknown field \"bar\" in [spawner]");

    for text in [
        "schema = 1\n[desktop]\nx = 1",
        "schema = 1\nsurprise = true",
        "schema = 1\n[audit]\non_broken_chain = \"ignore\"",
        "schema = 1\n[spawner]\nallow_root_package_manager = \"yes\"",
        "schema = 1\nprofile = \"server\"",
        "schema = 1\n[host_channel]\nkind = \"tcp\"",
        "[listen]\ngateway = \"127.0.0.1:7780\"",
        "schema = 1\n[limits]\nmax_sessions = -1",
        "schema = 1 schema = 2",
    ] {
        assert!(parse(text).is_err(), "{text}");
    }
    assert_eq!(
        parse("schema = 1\n[spawner]\nallow_root_package_manager = false")
            .unwrap()
            .spawner
            .allow_root_package_manager,
        RootPackageManager::Disabled
    );
    assert_eq!(
        parse("schema = 1\n[spawner]\nallow_root_package_manager = true")
            .unwrap()
            .spawner
            .allow_root_package_manager,
        RootPackageManager::Enabled
    );
}

/// T03-17 (#398): the session window is a fixed internal cache
/// (`RECENT_CALLS`, T03 §4.7.2). The key that once named it was never read
/// and is gone, so a file that still sets it is refused, not silently
/// ignored, and the key cannot come back unread.
#[test]
fn the_removed_recent_calls_key_is_refused() {
    let error = parse("schema = 1\n[sessions]\nrecent_calls_in_memory = 1024\n").unwrap_err();
    assert_eq!(
        error,
        "line 3: unknown field \"recent_calls_in_memory\" in [sessions]"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one row per rule
fn semantic_rules_name_the_offending_key() {
    for (text, key) in [
        ("schema = 2", "schema 2"),
        ("schema = 1\n[paths]\nhome = \"var/lib\"", "home"),
        (
            "schema = 1\n[paths]\nruntime_dir = \"/run/../etc\"",
            "runtime_dir",
        ),
        ("schema = 1\n[accounts]\ntool = \"lisa\"", "accounts"),
        (
            "schema = 1\n[accounts]\nkernel = \"Root\"",
            "accounts.kernel",
        ),
        (
            "schema = 1\n[accounts]\nworkspace_group = \"andromeda-operators\"",
            "accounts",
        ),
        (
            "schema = 1\n[listen]\ncontrol = \"andromedad.sock\"",
            "listen.control",
        ),
        (
            "schema = 1\n[listen]\nviewer = \"/run/x.sock\"\ncontrol = \"/run/x.sock\"",
            "listen.viewer",
        ),
        (
            "schema = 1\n[listen]\ngateway = \"0.0.0.0:7780\"",
            "listen.gateway",
        ),
        (
            "schema = 1\n[listen]\ngateway = \"127.0.0.1:0\"",
            "listen.gateway",
        ),
        (
            "schema = 1\n[listen]\ngateway = \"localhost:7780\"",
            "listen.gateway",
        ),
        (
            "schema = 1\n[listen]\nlegacy_tasks_tcp = \"192.168.1.2:7777\"",
            "listen.legacy_tasks_tcp",
        ),
        (
            "schema = 1\n[listen]\nlegacy_tasks_tcp = \"127.0.0.1:7780\"",
            "listen.legacy_tasks_tcp",
        ),
        (
            "schema = 1\n[spawner]\nsocket = \"/run/andromeda/andromedad.sock\"",
            "spawner.socket",
        ),
        (
            "schema = 1\n[spawner]\negress_filter = \"on\"",
            "spawner.egress_filter",
        ),
        (
            "schema = 1\n[spawner]\ncgroup_base = \"sys/fs/cgroup\"",
            "spawner.cgroup_base",
        ),
        (
            "schema = 1\n[posture]\npersonal_mounts = [\"home\"]",
            "posture.personal_mounts",
        ),
        (
            "schema = 1\n[posture]\nforce_kind = \"disposable\"",
            "posture.force_kind",
        ),
        (
            "schema = 1\n[host_channel]\nkind = \"vsock\"",
            "host_channel.kind",
        ),
        (
            "schema = 1\n[host_channel]\nkind = \"token\"",
            "host_channel.kind",
        ),
        (
            "schema = 1\n[listen]\nviewer = \"/run/x.sock\"\n[spawner]\nsocket = \"/run/x.sock\"",
            "spawner.socket",
        ),
        (
            "schema = 1\n[listen]\ngateway = \"[::ffff:10.0.0.1]:7780\"",
            "listen.gateway",
        ),
        (
            "schema = 1\n[listen]\ngateway = \"[::]:7780\"",
            "listen.gateway",
        ),
        (
            "schema = 1\n[listen]\nlegacy_tasks_tcp = \"[::ffff:127.0.0.1]:7780\"",
            "listen.legacy_tasks_tcp",
        ),
        ("schema = 1\n[audit]\nretain_days = 0", "audit.retain_days"),
        (
            "schema = 1\n[sessions]\ncall_approval_ttl_seconds = 0",
            "sessions.call_approval_ttl_seconds",
        ),
        (
            "schema = 1\n[usage]\nraw_retain_days = 0",
            "usage.raw_retain_days",
        ),
        (
            "schema = 1\n[usage]\nraw_retain_days = 1",
            "usage.raw_retain_days",
        ),
        (
            "schema = 1\n[usage]\nraw_retain_days = 30\naggregate_retain_days = 20",
            "usage.aggregate_retain_days",
        ),
        (
            "schema = 1\n[supervisor]\nstop_grace_seconds = 0",
            "supervisor.stop_grace_seconds",
        ),
        (
            "schema = 1\n[supervisor]\nrestart_backoff_ms = []",
            "supervisor.restart_backoff_ms",
        ),
        (
            "schema = 1\n[supervisor]\nrestart_backoff_ms = [1000, 500]",
            "supervisor.restart_backoff_ms",
        ),
        (
            "schema = 1\n[supervisor]\ncrash_loop_max_restarts = 0",
            "supervisor.crash_loop_max_restarts",
        ),
        (
            "schema = 1\n[limits]\nmax_connections = 0",
            "limits.max_connections",
        ),
        (
            "schema = 1\n[approvals]\ncall_ttl_seconds = 0",
            "approvals.call_ttl_seconds",
        ),
        (
            "schema = 1\n[paths]\nworkspace = \"workspace\"",
            "workspace",
        ),
    ] {
        let error = parse(text).expect_err(text);
        assert!(error.contains(key), "{text}: {error}");
    }
    let c =
        parse("schema = 1\n[posture]\nforce_kind = \"personal\"\npersonal_mounts = [\"/home/me\"]")
            .unwrap();
    assert_eq!(c.posture.personal_mounts, [PathBuf::from("/home/me")]);
}

#[test]
fn ownership_and_mode_of_the_file_and_its_directory_are_enforced() {
    let (dir, file) = config_dir("schema = 1");
    let owner = me(dir.path());
    let loaded = config::load(&file, owner, &LINUX).unwrap();
    assert_eq!(loaded.path, file);

    let refuse = |owner, expect: &str| {
        let failure = config::load(&file, owner, &LINUX).unwrap_err();
        assert_eq!(
            (failure.step, failure.code, failure.exit_code),
            (Step::Config, "config_permissions", exit::CONFIG)
        );
        assert!(failure.message.contains(expect), "{}", failure.message);
    };
    // Owned by anyone else, including the daemon's own account, is refused.
    refuse(TrustedOwner(owner.0.wrapping_add(1)), "found 0644");
    mode(&file, 0o664);
    refuse(owner, "found 0664");
    mode(&file, 0o646);
    refuse(owner, "found 0646");
    mode(&file, 0o600);
    config::load(&file, owner, &LINUX).unwrap();
    // A writable directory lets anyone replace the file after the check.
    mode(dir.path(), 0o775);
    refuse(owner, "found 0775");
    mode(dir.path(), 0o755);

    let missing = config::load(&dir.path().join("absent.toml"), owner, &LINUX).unwrap_err();
    assert_eq!(missing.code, "config_unreadable");
    assert_eq!(missing.exit_code, exit::CONFIG);
    let not_file = config::load(dir.path(), owner, &LINUX).unwrap_err();
    assert_eq!(not_file.code, "config_unreadable");

    fs::write(&file, "schema = 1\n[listen]\nfoo = 1\n").unwrap();
    let invalid = config::load(&file, owner, &LINUX).unwrap_err();
    assert_eq!(
        (invalid.code, invalid.exit_code),
        ("config_invalid", exit::CONFIG)
    );
    assert_eq!(
        invalid.message,
        format!(
            "{} line 3: unknown field \"foo\" in [listen]",
            file.display()
        )
    );

    fs::write(&file, "#".repeat(300 * 1024)).unwrap();
    assert_eq!(
        config::load(&file, owner, &LINUX).unwrap_err().code,
        "config_invalid"
    );
}

/// The three step-1 failures, in the F07 §3.5 shape.
#[test]
fn step_one_failures_print_exactly() {
    let (dir, file) = config_dir("schema = 1\nsurprise = 1\n");
    let owner = me(dir.path());
    let shown = |f: StartupFailure| f.to_string();
    assert_eq!(
        shown(config::load(&file, owner, &LINUX).unwrap_err()),
        format!(
            "andromedad: startup failed at step 1 (deployment config): {} line 2: unknown field \"surprise\" at the top level\n  fix: correct the deployment configuration and run `andromedad --check`",
            file.display()
        )
    );
    fs::write(&file, "schema = 1\n").unwrap();
    mode(&file, 0o664);
    let meta = fs::metadata(&file).unwrap();
    let who = if owner == TrustedOwner::ROOT {
        "root".to_owned()
    } else {
        format!("uid {}", owner.0)
    };
    assert_eq!(
        shown(config::load(&file, owner, &LINUX).unwrap_err()),
        format!(
            "andromedad: startup failed at step 1 (deployment config): {0} must be owned by {who} and not writable by group or others (found 0664 uid {1} gid {2})\n  fix: chmod 0644 {0}",
            file.display(),
            meta.uid(),
            meta.gid()
        )
    );
    let absent = dir.path().join("absent.toml");
    assert_eq!(
        shown(config::load(&absent, owner, &LINUX).unwrap_err()),
        format!(
            "andromedad: startup failed at step 1 (deployment config): cannot read {}: No such file or directory (os error 2)\n  fix: check the file and ANDROMEDA_CONFIG",
            absent.display()
        )
    );
}

#[test]
fn a_relative_path_still_checks_its_directory() {
    let (dir, file) = config_dir("schema = 1");
    let owner = me(dir.path());
    // The same file through a path relative to the working directory.
    let cwd = std::env::current_dir().unwrap();
    let mut relative = PathBuf::new();
    for _ in cwd.components().skip(1) {
        relative.push("..");
    }
    relative.push(file.strip_prefix("/").unwrap());
    assert!(relative.is_relative());
    config::load(&relative, owner, &LINUX).unwrap();
    mode(dir.path(), 0o777);
    assert_eq!(
        config::load(&relative, owner, &LINUX).unwrap_err().code,
        "config_permissions"
    );
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("andromedad.toml");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let failure = config::load(&fifo, me(dir.path()), &LINUX).unwrap_err();
    assert_eq!(failure.code, "config_unreadable");
}

#[test]
fn a_symlinked_config_is_judged_by_its_target() {
    let (dir, file) = config_dir("schema = 1");
    let owner = me(dir.path());
    let link = dir.path().join("link.toml");
    symlink(&file, &link).unwrap();
    config::load(&link, owner, &LINUX).unwrap();
    mode(&file, 0o666);
    assert_eq!(
        config::load(&link, owner, &LINUX).unwrap_err().code,
        "config_permissions"
    );
    // A safe link pointing into a writable directory is refused too.
    mode(&file, 0o644);
    let (open_dir, target) = config_dir("schema = 1");
    mode(open_dir.path(), 0o777);
    let safe_link = dir.path().join("elsewhere.toml");
    symlink(&target, &safe_link).unwrap();
    let failure = config::load(&safe_link, owner, &LINUX).unwrap_err();
    assert_eq!(failure.code, "config_permissions");
    assert!(
        failure.message.starts_with("directory "),
        "{}",
        failure.message
    );
}

#[test]
fn ipv6_loopback_forms_are_accepted() {
    for gateway in ["[::1]:7780", "[::ffff:127.0.0.1]:7780", "127.0.0.2:7780"] {
        let text = format!("schema = 1\n[listen]\ngateway = \"{gateway}\"");
        assert!(parse(&text).is_ok(), "{gateway}");
    }
}

/// Account files with the default names; the kernel account is the test user.
/// The kernel account's uid: the test user, or a stand-in when running as
/// root because root can never be the kernel account.
fn kernel_uid(dir: &Path) -> u32 {
    match fs::metadata(dir).unwrap().uid() {
        0 => 4321,
        me => me,
    }
}

fn accounts_db(dir: &Path) -> Box<dyn andromeda_daemon::accounts::AccountDb> {
    let me = kernel_uid(dir);
    let passwd = dir.join("passwd");
    let group = dir.join("group");
    fs::write(
        &passwd,
        format!(
            "andromeda:x:{me}:{me}::/nonexistent:/usr/sbin/nologin\n\
             lisa:x:{}:951::/nonexistent:/usr/sbin/nologin\n\
             agent:x:{}:1000::/workspace/.home:/bin/bash\n",
            me.wrapping_add(1),
            me.wrapping_add(2)
        ),
    )
    .unwrap();
    fs::write(
        &group,
        "andromeda-operators:x:952:\nandromeda-ws:x:953:lisa,agent\n",
    )
    .unwrap();
    Box::new(andromeda_daemon::accounts::FileAccountDb { passwd, group })
}

fn volume() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let kernel = home.join("kernel");
    (dir, home, kernel)
}

#[test]
fn the_state_volume_check_accepts_absent_uninitialized_and_private_volumes() {
    let (_dir, home, kernel) = volume();
    assert_eq!(
        check::state_volume(&home, &kernel, None).unwrap(),
        VolumeState::Absent
    );
    fs::create_dir(&home).unwrap();
    assert_eq!(
        check::state_volume(&home, &kernel, None).unwrap(),
        VolumeState::Uninitialized
    );
    fs::create_dir_all(kernel.join("secrets")).unwrap();
    fs::create_dir_all(kernel.join("audit")).unwrap();
    fs::write(kernel.join("secrets/anthropic_api_key"), "x").unwrap();
    fs::write(kernel.join(".lock"), "").unwrap();
    for (path, m) in [
        (kernel.clone(), 0o700),
        (kernel.join("secrets"), 0o700),
        (kernel.join("audit"), 0o500),
        (kernel.join("secrets/anthropic_api_key"), 0o600),
        (kernel.join(".lock"), 0o400),
    ] {
        mode(&path, m);
    }
    assert_eq!(
        check::state_volume(&home, &kernel, None).unwrap(),
        VolumeState::Private { entries: 4 }
    );
}

#[test]
fn any_wider_kernel_entry_or_link_refuses_with_a_count() {
    let (_dir, home, kernel) = volume();
    fs::create_dir_all(kernel.join("secrets")).unwrap();
    let key = kernel.join("secrets/anthropic_api_key");
    fs::write(&key, "x").unwrap();
    mode(&kernel, 0o700);
    mode(&kernel.join("secrets"), 0o700);
    for wide in [0o644, 0o640, 0o604, 0o700, 0o4600, 0o610] {
        mode(&key, wide);
        let failure = check::state_volume(&home, &kernel, None).unwrap_err();
        assert_eq!(
            (failure.step, failure.code, failure.exit_code),
            (Step::StateVolume, "kernel_permissions", exit::DATA)
        );
        assert_eq!(
            failure.message,
            format!(
                "{} is mode {wide:04o}, must be 0600 or stricter",
                key.display()
            )
        );
    }
    mode(&key, 0o600);
    mode(&kernel.join("secrets"), 0o750);
    mode(&kernel, 0o711);
    fs::write(kernel.join("boot.json"), "{}").unwrap();
    mode(&kernel.join("boot.json"), 0o666);
    let failure = check::state_volume(&home, &kernel, None).unwrap_err();
    assert_eq!(
        failure.message,
        format!(
            "{} is mode 0711, must be 0700 or stricter (and 2 more)",
            kernel.display()
        )
    );
    mode(&kernel.join("boot.json"), 0o600);
    mode(&kernel.join("secrets"), 0o700);
    mode(&kernel, 0o700);
    // A link could redirect a private write anywhere.
    symlink("/tmp", kernel.join("secrets/escape")).unwrap();
    let failure = check::state_volume(&home, &kernel, None).unwrap_err();
    assert!(
        failure.message.ends_with("escape is a symbolic link"),
        "{}",
        failure.message
    );
    fs::remove_file(kernel.join("secrets/escape")).unwrap();
    let fifo = kernel.join("secrets/pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    mode(&fifo, 0o600);
    let failure = check::state_volume(&home, &kernel, None).unwrap_err();
    assert!(
        failure
            .message
            .ends_with("pipe is not a regular file or directory"),
        "{}",
        failure.message
    );
}

#[test]
fn kernel_must_be_a_directory() {
    let (_dir, home, kernel) = volume();
    fs::create_dir(&home).unwrap();
    fs::write(&kernel, "").unwrap();
    mode(&kernel, 0o600);
    let failure = check::state_volume(&home, &kernel, None).unwrap_err();
    assert_eq!(failure.code, "kernel_permissions");
    assert!(failure.message.ends_with("is not a directory"));
}

/// Keys the file changes and nothing reads are named, by the start's log
/// and by `--check`: they pass every check, and an operator would take
/// them for being in effect.
#[test]
fn settings_without_effect_are_named() {
    let unused = |text: &str| parse(text).unwrap().unused_settings();
    assert_eq!(unused("schema = 1"), Vec::<&str>::new());
    // Every key at its default; the executor's section is read by nobody.
    assert_eq!(unused(FIXTURE), ["executor"]);
    let changed = r#"schema = 1
[listen]
legacy_tasks_tcp = "127.0.0.1:7777"
[posture]
memory_limit_bytes = 8589934592
[host_channel]
vsock_port = 7791
[supervisor]
stop_grace_seconds = 20
[approvals]
change_ttl_seconds = 3600
[sessions]
checkpoint_every_records = 10
cache_bytes = 1024
idle_evict_seconds = 60
[usage]
egress_reserve_chunk_bytes = 4096
"#;
    let keys = [
        "listen.legacy_tasks_tcp",
        "posture.memory_limit_bytes",
        "host_channel.vsock_port",
        "sessions.checkpoint_every_records",
        "sessions.cache_bytes",
        "usage.egress_reserve_chunk_bytes",
    ];
    assert_eq!(unused(changed), keys);

    let (dir, file) = config_dir(changed);
    let report = check::run(&file, me(dir.path()), &LINUX, accounts_db(dir.path())).unwrap();
    assert_eq!(report.unused, keys);
    let shown = report.to_string();
    for key in keys {
        let line = format!("andromedad: warning: {key} is set, but has no effect in this version");
        assert!(shown.lines().any(|l| l == line), "{shown}");
    }
}

#[test]
fn check_runs_the_config_then_the_volume() {
    let (dir, file) = config_dir("schema = 1\n[paths]\nhome = \"/nonexistent/andromeda-check\"\n");
    let owner = me(dir.path());
    let report = check::run(&file, owner, &LINUX, accounts_db(dir.path())).unwrap();
    assert_eq!(report.volume, VolumeState::Absent);
    assert_eq!(
        report.to_string(),
        format!(
            "andromedad: deployment config {} is valid\nandromedad: state volume \
             /nonexistent/andromeda-check does not exist; the first start will initialize it",
            file.display()
        )
    );

    let home = dir.path().join("vol");
    fs::create_dir_all(home.join("kernel")).unwrap();
    mode(&home.join("kernel"), 0o755);
    if owner == TrustedOwner::ROOT {
        std::os::unix::fs::chown(home.join("kernel"), Some(kernel_uid(dir.path())), None).unwrap();
    }
    fs::write(
        &file,
        format!("schema = 1\n[paths]\nhome = \"{}\"\n", home.display()),
    )
    .unwrap();
    let failure = check::run(&file, owner, &LINUX, accounts_db(dir.path())).unwrap_err();
    assert_eq!(failure.code, "kernel_permissions");
    mode(&home.join("kernel"), 0o700);
    let report = check::run(&file, owner, &LINUX, accounts_db(dir.path())).unwrap();
    assert_eq!(report.volume, VolumeState::Private { entries: 0 });

    // Accounts are resolved too: a missing account fails at step 2.
    fs::write(&file, "schema = 1\n[accounts]\ntool = \"nobody-here\"\n").unwrap();
    let failure = check::run(&file, owner, &LINUX, accounts_db(dir.path())).unwrap_err();
    assert_eq!(
        (failure.step, failure.code),
        (Step::Accounts, "account_missing")
    );
    // `[secrets]` is checked as the start would (#200 review).
    fs::write(&file, "schema = 1\n[secrets]\nbackend = \"host\"\n").unwrap();
    let failure = check::run(&file, owner, &LINUX, accounts_db(dir.path())).unwrap_err();
    assert_eq!(
        (failure.step, failure.code, failure.exit_code),
        (Step::Gateway, "secrets_config_invalid", 78)
    );
    fs::write(
        &file,
        "schema = 1\n[secrets]\nbackend = \"file\"\nshell = 1\n",
    )
    .unwrap();
    let failure = check::run(&file, owner, &LINUX, accounts_db(dir.path())).unwrap_err();
    assert_eq!(failure.code, "secrets_config_invalid");
}

#[test]
fn every_kernel_entry_must_belong_to_the_kernel_account() {
    let (_dir, home, kernel) = volume();
    fs::create_dir_all(kernel.join("keys")).unwrap();
    mode(&kernel, 0o700);
    mode(&kernel.join("keys"), 0o700);
    let me = fs::metadata(&kernel).unwrap().uid();
    assert!(check::state_volume(&home, &kernel, Some(("andromeda", me))).is_ok());
    let other = me.wrapping_add(7);
    let failure = check::state_volume(&home, &kernel, Some(("andromeda", other))).unwrap_err();
    assert_eq!(
        (failure.step, failure.code, failure.exit_code),
        (Step::StateVolume, "volume_owner", exit::DATA)
    );
    assert_eq!(
        failure.message,
        format!(
            "{} is owned by uid {me}, expected \"andromeda\" (uid {other}) (and 1 more)",
            kernel.display()
        )
    );
}

#[test]
fn failures_print_in_the_documented_two_line_shape() {
    let failure = StartupFailure::new(
        Step::StateVolume,
        "kernel_permissions",
        "/var/lib/andromeda/kernel/secrets/anthropic_api_key is mode 0644, must be 0600 or stricter (and 2 more)",
        "sudo andromeda rescue fix-perms",
    );
    assert_eq!(
        failure.to_string(),
        "andromedad: startup failed at step 3 (state volume): \
         /var/lib/andromeda/kernel/secrets/anthropic_api_key is mode 0644, must be 0600 or \
         stricter (and 2 more)\n  fix: sudo andromeda rescue fix-perms"
    );
}

/// F07 §3.5: step, code and exit status, row by row.
#[test]
fn the_failure_code_table_is_pinned() {
    let expected: &[(&str, u8, u8)] = &[
        ("config_unreadable", 1, 78),
        ("config_permissions", 1, 78),
        ("config_invalid", 1, 78),
        ("core_dumps_on", 1, 78),
        ("account_missing", 2, 78),
        ("running_as_root", 2, 78),
        ("tool_is_operator", 2, 78),
        ("account_collision", 2, 78),
        ("wrong_account", 2, 78),
        ("instance_running", 3, 75),
        ("volume_owner", 3, 65),
        ("kernel_permissions", 3, 65),
        ("volume_version_invalid", 4, 65),
        ("volume_unversioned", 4, 65),
        ("volume_too_new", 4, 65),
        ("import_pending", 4, 65),
        ("insufficient_space", 4, 65),
        ("migration_failed", 4, 65),
        ("signing_key_invalid", 5, 65),
        ("audit_unwritable", 6, 65),
        ("audit_chain_broken", 6, 65),
        ("storage_unreadable", 6, 65),
        ("posture_config_invalid", 7, 78),
        ("posture_unrecordable", 7, 65),
        ("no_usable_generation", 8, 65),
        ("boot_count_unwritable", 8, 65),
        ("builtin_policy_invalid", 9, 65),
        ("generation_policy_invalid", 9, 65),
        ("gateway_bind", 10, 69),
        ("secrets_config_invalid", 10, 78),
        ("secrets_unavailable", 10, 65),
        ("builtin_providers_invalid", 10, 65),
        ("sessions_unavailable", 10, 65),
        ("socket_in_use", 12, 75),
    ];
    let actual: Vec<_> = registered_codes()
        .iter()
        .map(|(code, step, exit)| (*code, step.number(), *exit))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
#[should_panic(expected = "unregistered startup failure code")]
fn an_unregistered_code_cannot_be_reported() {
    let _ = StartupFailure::new(Step::Audit, "config_invalid", "x", "y");
}

#[test]
fn the_binary_checks_and_runs_the_v2_startup_sequence() {
    let (dir, file) = config_dir("schema = 1\n[paths]\nhome = \"/nonexistent/andromeda-check\"\n");
    let bin = env!("CARGO_BIN_EXE_andromedad");
    let output = Command::new(bin)
        .args(["--check", "--config"])
        .arg(&file)
        .env_remove("ANDROMEDA_CONFIG")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if me(dir.path()) == TrustedOwner::ROOT {
        // Root owns the file, so the check reaches the system account database.
        if output.status.success() {
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("first start will initialize")
            );
        } else {
            assert_eq!(output.status.code(), Some(78), "{stderr}");
            assert!(stderr.contains("step 2 (accounts)"), "{stderr}");
        }
    } else {
        // Not owned by root: the binary always requires a root-owned file.
        assert_eq!(output.status.code(), Some(78), "{stderr}");
        assert!(
            stderr.starts_with("andromedad: startup failed at step 1 (deployment config): "),
            "{stderr}"
        );
        assert!(stderr.contains("\n  fix: "), "{stderr}");
    }

    // Without `--check` the startup sequence runs. This user cannot pass
    // step 1 (the file is not root's) or step 2 (not the kernel account,
    // or root), so it refuses with a configuration error either way.
    let output = Command::new(bin)
        .arg("--config")
        .arg(&file)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(78), "{stderr}");
    assert!(
        stderr.contains("andromedad: startup failed at step 1 (deployment config): ")
            || stderr.contains("andromedad: startup failed at step 2 (accounts): "),
        "{stderr}"
    );
    assert!(stderr.contains("\n  fix: "), "{stderr}");
}
