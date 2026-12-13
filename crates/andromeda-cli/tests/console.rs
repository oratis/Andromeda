//! `andromeda console` (T10 §4.7): what it refuses before it touches the
//! terminal. The screens are tested without a terminal in
//! `src/console/tests.rs`.
#![cfg(feature = "console")]

use std::process::{Command, Stdio};

fn console(envs: &[(&str, &str)]) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .arg("--socket")
        .arg(dir.path().join("none.sock"))
        .arg("console")
        .env_remove("ANDROMEDA_SESSION")
        .env_remove("LC_ALL")
        .env_remove("LANG")
        .stdin(Stdio::null());
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

/// The agent's working environment never gets the console (F04 §6.2),
/// before anything else is looked at (exit 4).
#[test]
fn the_agents_environment_is_refused() {
    let output = console(&[("ANDROMEDA_SESSION", "7979a783-3202-4c37-81e0-5504bb5f6049")]);
    assert_eq!(output.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("agent's working environment"), "{stderr}");
}

/// Without a terminal there is nothing to draw on (exit 2), and andromedad
/// is not even asked.
#[test]
fn without_a_terminal_it_does_not_start() {
    let output = console(&[]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("needs a terminal"), "{stderr}");
}
