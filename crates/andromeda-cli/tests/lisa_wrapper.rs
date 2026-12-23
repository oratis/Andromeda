//! `/usr/bin/lisa` (`images/linux/config/lisa.sh`, T12 §4.2): LISA's
//! version and help, nothing else. Run by hand it would start a second
//! LISA as the caller, outside the gateway, the policy gate and the
//! executor.
//!
//! The script runs here as it is, except that the library directory in its
//! absolute paths points at a stand-in whose `node` only says what it was
//! asked to run.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use andromeda_core::paths::{InstallLayout, Paths};
use andromeda_lisa::launch;

const SCRIPT: &str = include_str!("../../../images/linux/config/lisa.sh");

fn image_paths() -> Paths {
    Paths::for_layout(&InstallLayout::LinuxFhs).unwrap()
}

struct Wrapper {
    dir: tempfile::TempDir,
}

impl Wrapper {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let real = image_paths().lib_dir().to_str().unwrap().to_owned();
        let stand_in = dir.path().join("lib");
        let node = stand_in.join("node/bin/node");
        std::fs::create_dir_all(node.parent().unwrap()).unwrap();
        std::fs::write(
            &node,
            "#!/bin/sh\nfor arg in \"$@\"; do echo \"[$arg]\"; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            dir.path().join("lisa"),
            SCRIPT.replace(&real, stand_in.to_str().unwrap()),
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("home")).unwrap();
        Self { dir }
    }

    fn run(&self, args: &[&str], lang: Option<&str>) -> Output {
        let mut command = Command::new("sh");
        command
            .arg(self.dir.path().join("lisa"))
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home())
            .stdin(Stdio::null());
        if let Some(lang) = lang {
            command.env("LANG", lang);
        }
        command.output().unwrap()
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn cli_js(&self) -> String {
        let package = launch::lisa_package(&image_paths());
        let below = package.strip_prefix(image_paths().lib_dir()).unwrap();
        let path = self.dir.path().join("lib").join(below).join("dist/cli.js");
        path.to_str().unwrap().to_owned()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Nothing starts LISA: not the REPL (no argument), a prompt, a
/// subcommand, `serve`, nor any of them next to `--version` or `--help`,
/// which LISA's own parser may read in more than one way.
#[test]
fn nothing_but_version_and_help_starts_lisa() {
    let wrapper = Wrapper::new();
    let refused: [&[&str]; 14] = [
        &[],
        &[""],
        &["chat"],
        &["summarize this repository"],
        &["serve", "--web"],
        &["resume", "20261203-152044-ab12cd"],
        &["heartbeat", "run"],
        &["birth"],
        &["--approval", "auto", "hello"],
        &["--version", "serve"],
        &["serve", "--version"],
        &["--help", "chat"],
        &["--", "--version"],
        &["--versions"],
    ];
    for args in refused {
        let output = wrapper.run(args, None);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(text(&output.stdout), "", "{args:?}: node ran");
        let stderr = text(&output.stderr);
        for said in [
            "lisa: not started.",
            "outside\nAndromeda's model gateway, policy gate and executor",
            "real API key",
        ] {
            assert!(stderr.contains(said), "{args:?}: {said}: {stderr}");
        }
    }
    assert_eq!(
        std::fs::read_dir(wrapper.home()).unwrap().count(),
        0,
        "nothing is written to the caller's home"
    );
}

#[test]
fn version_and_help_reach_lisa_alone() {
    let wrapper = Wrapper::new();
    for flag in ["--version", "-v", "--help", "-h"] {
        let output = wrapper.run(&[flag], None);
        assert_eq!(output.status.code(), Some(0), "{flag}");
        assert_eq!(
            text(&output.stdout),
            format!("[{}]\n[{flag}]\n", wrapper.cli_js())
        );
        assert_eq!(text(&output.stderr), "", "{flag}");
    }
}

/// The script's paths are the ones andromedad starts LISA from.
#[test]
fn the_paths_are_the_supervisors() {
    let paths = image_paths();
    let cli_js = launch::lisa_package(&paths).join("dist/cli.js");
    for path in [launch::node_binary(&paths), cli_js] {
        let path = path.to_str().unwrap();
        assert_eq!(SCRIPT.matches(path).count(), 1, "{path}");
    }
}

/// The refusal speaks the CLI's language choice (T10 §4.4) and only names
/// commands this CLI has: each is run with `--help` added.
#[test]
fn the_refusal_names_commands_that_exist() {
    let wrapper = Wrapper::new();
    let mut named = Vec::new();
    for (lang, opening) in [
        (None, "lisa: not started."),
        (Some("en_US.UTF-8"), "lisa: not started."),
        (Some("zh_CN.UTF-8"), "lisa：没有启动。"),
    ] {
        let output = wrapper.run(&["chat"], lang);
        assert_eq!(output.status.code(), Some(2), "{lang:?}");
        let stderr = text(&output.stderr);
        assert!(stderr.starts_with(opening), "{lang:?}: {stderr}");
        let commands: Vec<String> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("  andromeda "))
            // What follows two spaces explains the command.
            .map(|line| line.split("  ").next().unwrap().trim().to_owned())
            .collect();
        assert!(
            commands.iter().any(|command| command == "chat"),
            "{lang:?}: {stderr}"
        );
        named.extend(commands);
    }
    for command in named {
        let words: Vec<&str> = command
            .split_whitespace()
            .take_while(|word| !word.starts_with('-'))
            .collect();
        let output = Command::new(Path::new(env!("CARGO_BIN_EXE_andromeda")))
            .args(&words)
            .arg("--help")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "andromeda {command}");
    }
}
