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
