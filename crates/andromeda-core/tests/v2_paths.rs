#![cfg(unix)]

use std::path::{Path, PathBuf};

use andromeda_core::{Executable, InstallLayout, Paths, PathsConfig, PathsError};

#[test]
fn linux_service_layout_and_single_volume_alias() {
    let p = Paths::for_layout(&InstallLayout::LinuxFhs).unwrap();
    assert_eq!(p.home(), Path::new("/var/lib/andromeda"));
    assert_eq!(
        p.control_socket(),
        Path::new("/run/andromeda/andromedad.sock")
    );
    assert_eq!(p.config_file(), Path::new("/etc/andromeda/andromedad.toml"));
    assert_eq!(
        p.spawner_private_dir(),
        Some(Path::new("/run/andromeda-sandbox"))
    );
    assert_eq!(
        p.bin(Executable::Init).as_deref(),
        Some(Path::new("/usr/bin/andromeda-init"))
    );
    assert_eq!(
        p.bin(Executable::Andromedad).as_deref(),
        Some(Path::new("/usr/bin/andromedad"))
    );
    assert_eq!(
        p.builtin_policy(),
        Path::new("/usr/lib/andromeda/policy/builtin.toml")
    );
    assert_eq!(p.workspace(), Path::new("/workspace"));
    assert_eq!(
        p.workspace_aliases(),
        vec![PathBuf::from("/var/lib/andromeda/workspace")]
    );
    assert_eq!(
        p.agent_runtime_dir(1000).as_deref(),
        Some(Path::new("/run/user/1000"))
    );

    let moved = p.with_home("/state/./disk").unwrap();
    assert_eq!(moved.lisa_home(), Path::new("/state/disk/lisa"));
    assert_eq!(moved.exec_cache(), Path::new("/state/disk/cache/exec"));
    assert_eq!(
        moved.audit_anchors(),
        Path::new("/state/disk/kernel/audit/anchors.jsonl")
    );
    assert_eq!(
        moved.inflight_file(),
        Path::new("/state/disk/kernel/exec/inflight.json")
    );
    assert_eq!(moved.workspace(), Path::new("/workspace"));
    assert_eq!(
        moved.workspace_aliases(),
        vec![PathBuf::from("/state/disk/workspace")]
    );
}

#[test]
fn freebsd_host_and_jail_paths_are_distinct() {
    let p = Paths::for_layout(&InstallLayout::FreeBsdLocal).unwrap();
    assert_eq!(
        p.config_file(),
        Path::new("/usr/local/etc/andromeda/andromedad.toml")
    );
    assert_eq!(p.lib_dir(), Path::new("/usr/local/lib/andromeda"));
    assert_eq!(p.pid_file(), Path::new("/var/run/andromeda/andromedad.pid"));
    assert_eq!(
        p.spawner_private_dir(),
        Some(Path::new("/var/run/andromeda-sandbox"))
    );
    assert_eq!(
        p.bin(Executable::Andromeda).as_deref(),
        Some(Path::new("/usr/local/bin/andromeda"))
    );
    assert_eq!(
        p.bin(Executable::Sandbox).as_deref(),
        Some(Path::new("/usr/local/sbin/andromeda-sandbox"))
    );
    assert_eq!(p.bin(Executable::Init), None);
    assert_eq!(p.workspace(), Path::new("/var/db/andromeda/workspace"));
    assert_eq!(p.workspace_aliases(), Vec::<PathBuf>::new());
    assert_eq!(
        p.with_home("/tank/state").unwrap().workspace(),
        Path::new("/tank/state/workspace")
    );

    let cfg = PathsConfig {
        home: Some("/tank/state".into()),
        runtime_dir: Some("/jail/run".into()),
        workspace: Some("/pool/work".into()),
        workspace_aliases: vec!["/workspace".into(), "/workspace".into()],
        ..Default::default()
    };
    let jail = Paths::resolve(&InstallLayout::FreeBsdLocal, &cfg).unwrap();
    assert_eq!(jail.spawner_socket(), Path::new("/jail/run/spawner.sock"));
    assert_eq!(jail.workspace_aliases(), vec![PathBuf::from("/workspace")]);
    assert_eq!(
        jail.with_home("/new-state").unwrap().workspace(),
        Path::new("/pool/work")
    );
}

#[test]
fn android_uses_the_app_directories_and_requires_host_selected_assets_and_cache() {
    let app = InstallLayout::AndroidApp {
        files_dir: "/app/files".into(),
        native_lib_dir: "/apk/native".into(),
    };
    assert_eq!(Paths::for_layout(&app), Err(PathsError::Missing("lib_dir")));
    let mut cfg = PathsConfig {
        lib_dir: Some("/app/files/opt/andromeda/v2".into()),
        ..Default::default()
    };
    assert_eq!(
        Paths::resolve(&app, &cfg),
        Err(PathsError::Missing("cache_dir"))
    );
    cfg.cache_dir = Some("/different-device/cache/andromeda".into());
    let p = Paths::resolve(&app, &cfg).unwrap();
    assert_eq!(
        p.bin(Executable::Sandbox).as_deref(),
        Some(Path::new("/apk/native/libandromeda_sandbox.so"))
    );
    assert_eq!(p.bin(Executable::Init), None);
    assert_eq!(p.spawner_private_dir(), None);
    assert_eq!(p.lib_dir(), Path::new("/app/files/opt/andromeda/v2"));
    assert_eq!(p.config_file(), Path::new("/app/files/etc/andromedad.toml"));
    assert_eq!(
        p.control_socket(),
        Path::new("/app/files/run/andromedad.sock")
    );
    assert_eq!(p.workspace(), Path::new("/app/files/andromeda/workspace"));
    assert_eq!(p.workspace_aliases(), Vec::<PathBuf>::new());
    assert_eq!(
        p.with_home("/moved").unwrap().cache_dir(),
        Path::new("/different-device/cache/andromeda")
    );
}

#[test]
fn malformed_config_never_falls_back_to_another_installation() {
    for path in [
        "relative",
        "/etc/../secret",
        "/../../above-root",
        "/nul\0byte",
    ] {
        let cfg = PathsConfig {
            runtime_dir: Some(path.into()),
            ..Default::default()
        };
        assert_eq!(
            Paths::resolve(&InstallLayout::LinuxFhs, &cfg),
            Err(PathsError::Invalid("runtime_dir"))
        );
        let cfg = PathsConfig {
            workspace_aliases: vec![path.into()],
            ..Default::default()
        };
        assert_eq!(
            Paths::resolve(&InstallLayout::FreeBsdLocal, &cfg),
            Err(PathsError::Invalid("workspace_aliases"))
        );
        let app = InstallLayout::AndroidApp {
            files_dir: path.into(),
            native_lib_dir: "/native".into(),
        };
        assert_eq!(
            Paths::for_layout(&app),
            Err(PathsError::Invalid("files_dir"))
        );
    }
}
