#![cfg(unix)]
//! T04-9 part 1: loading the generation's schedules (T04 §4.7).

use std::fs;

use andromeda_core::{InstallLayout, Paths, PathsConfig};
use andromeda_daemon::scheduler::load;

fn paths(home: &std::path::Path) -> Paths {
    let cfg = PathsConfig {
        home: Some(home.to_owned()),
        ..PathsConfig::default()
    };
    Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap()
}

/// Only a missing directory means no schedules (#316 review). One that
/// cannot be read (not a directory, no permission) or a `.toml` whose name
/// is not UTF-8 is a refusal, logged and kept, never silently nothing.
#[test]
fn what_cannot_be_read_is_refused_not_skipped() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().unwrap();
    let p = paths(home.path());
    let dir = p.harness_view().join("schedules");
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    let refused_dir = |loaded: andromeda_daemon::scheduler::Loaded, what: &str| {
        assert!(loaded.schedules.is_empty(), "{what}");
        assert_eq!(loaded.refused.len(), 1, "{what}: {:?}", loaded.refused);
        let (file, why) = &loaded.refused[0];
        assert_eq!(file, "harness/schedules", "{what}");
        assert!(why.contains("cannot read the directory"), "{what}: {why}");
    };

    // ENOTDIR: a file where the directory should be.
    fs::write(&dir, "not a directory").unwrap();
    refused_dir(load(&p), "a file");
    fs::remove_file(&dir).unwrap();

    // EACCES: a directory with mode 0000 (root reads it anyway).
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("beat.toml"),
        "schema = 1\nname = \"beat\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n",
    )
    .unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&dir).is_err() {
        refused_dir(load(&p), "mode 0000");
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(load(&p).schedules.len(), 1);

    // A `.toml` whose name is not UTF-8, where the file system allows one
    // (Linux; APFS refuses to create it).
    let bad = std::ffi::OsStr::from_bytes(b"\xffbeat.toml");
    if fs::write(dir.join(bad), "").is_ok() {
        let loaded = load(&p);
        assert_eq!(loaded.schedules.len(), 1);
        assert_eq!(loaded.refused.len(), 1, "{:?}", loaded.refused);
        let (file, why) = &loaded.refused[0];
        assert!(file.starts_with("harness/schedules/"), "{file}");
        assert!(why.contains("not UTF-8"), "{why}");
    }
}

/// Good manifests load; one refused by the manifest rules (an `origin`) or
/// by T11-12's checks (an empty prompt, a task starting with `-`) is
/// refused with its file, once, when loaded; other files are ignored.
#[test]
fn schedules_are_checked_when_loaded() {
    let home = tempfile::tempdir().unwrap();
    let p = paths(home.path());
    assert_eq!(
        load(&p),
        andromeda_daemon::scheduler::Loaded::default(),
        "none"
    );
    let dir = p.harness_view().join("schedules");
    fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: &str| {
        fs::write(
            dir.join(format!("{name}.toml")),
            format!("schema = 1\nname = \"{name}\"\nevery = \"1h\"\n{body}"),
        )
        .unwrap();
    };
    write("beat", "[action]\nkind = \"lisa_heartbeat\"\n");
    write(
        "ask",
        "[action]\nkind = \"lisa_prompt\"\nprompt = \"Check the inbox\"\n",
    );
    write(
        "empty",
        "[action]\nkind = \"lisa_prompt\"\nprompt = \"  \"\n",
    );
    write(
        "dash",
        "[action]\nkind = \"lisa_heartbeat\"\ntask = \"-rf\"\n",
    );
    write(
        "origin",
        "origin = \"task\"\n[action]\nkind = \"lisa_heartbeat\"\n",
    );
    fs::write(dir.join("README.md"), "not a schedule").unwrap();
    let loaded = load(&p);
    let names: Vec<&str> = loaded.schedules.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["ask", "beat"]);
    let refused: Vec<&str> = loaded.refused.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        refused,
        [
            "harness/schedules/dash.toml",
            "harness/schedules/empty.toml",
            "harness/schedules/origin.toml",
        ]
    );
    assert!(
        loaded.refused[0].1.contains("task name"),
        "{:?}",
        loaded.refused
    );
    assert!(
        loaded.refused[1].1.contains("prompt"),
        "{:?}",
        loaded.refused
    );
}
