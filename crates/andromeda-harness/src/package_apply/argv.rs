//! Command lines per package manager, and how to read a query's answer
//! (T08-10).
//!
//! Every word is one argument and nothing goes through a shell. The
//! package is the last argument, after `--`, which npm (nopt), pip
//! (optparse), cargo (clap) and dpkg-query all read as the end of the
//! options. A version is either its own argument (`cargo install
//! --version`) or joined to the name only where the manager has no other
//! way to take it: `name@version` for npm, `name==version` for pip. Both
//! parts passed the T08-2 rules again in [`super::PackagePlan::new`], so
//! neither can turn the word into another package, a path or an option.
//!
//! npm, pip and cargo run as the tool account with its environment,
//! programs found on its `PATH` (rustup's cargo in `~/.cargo/bin` too):
//! whatever that account can change only changes its own home. The apt
//! query is different: its answer decides whether an undo asks the root
//! channel to remove a package, so it runs `/usr/bin/dpkg-query` by its
//! full path, never a program from a directory the tool account can
//! write. apt and pkg have no command line here: apt goes through the root
//! channel by name, and the plan refuses pkg.

use std::path::Path;

use andromeda_core::PackageManager;
use andromeda_executor::api::ExitReason;

use super::{Package, Presence, RunOutcome, RunStatus};

const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
/// Debian's status abbreviation: desired action, status, error flag.
const DPKG_FORMAT: &str = "--showformat=${db:Status-Abbrev}\\n";

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|w| (*w).to_owned()).collect()
}

fn path(p: &Path) -> String {
    // The plan only accepts a UTF-8 home.
    p.to_str().unwrap_or_default().to_owned()
}

/// npm's prefix: `~/.npm-global` for globals (the image's npmrc and the
/// executor's `PATH` use it), the home itself for local packages
/// (`~/node_modules`). Passed explicitly, so the install, the query and
/// the uninstall work on the same tree whatever `~/.npmrc` says.
fn npm(p: &Package, home: &Path, command: &str, flags: &[&str], last: String) -> Vec<String> {
    let mut argv = words(&["npm", command]);
    if p.global {
        argv.push("--global".into());
    }
    argv.push("--prefix".into());
    argv.push(path(&if p.global {
        home.join(".npm-global")
    } else {
        home.to_owned()
    }));
    argv.extend(words(flags));
    argv.push("--".into());
    argv.push(last);
    argv
}

/// `python3 -m pip`, never a `pip` script that may belong to another
/// Python. `--break-system-packages` only lifts Debian's PEP 668 marker,
/// which refuses `--user` installs and uninstalls too; as the tool account
/// pip can only write the user site in its home.
fn pip(command: &str, flags: &[&str], last: String) -> Vec<String> {
    let mut argv = words(&["python3", "-m", "pip", command]);
    argv.extend(words(flags));
    argv.extend(words(&["--no-input", "--disable-pip-version-check", "--"]));
    argv.push(last);
    argv
}

fn cargo_root(home: &Path) -> String {
    path(&home.join(".cargo"))
}

/// The command line that installs `p`.
pub(super) fn install(p: &Package, home: &Path) -> Vec<String> {
    match p.manager {
        PackageManager::Npm => {
            let spec = match &p.version {
                Some(v) => format!("{}@{v}", p.name),
                None => p.name.clone(),
            };
            npm(
                p,
                home,
                "install",
                &["--no-audit", "--no-fund", "--no-update-notifier"],
                spec,
            )
        }
        PackageManager::Pip => {
            let spec = match &p.version {
                Some(v) => format!("{}=={v}", p.name),
                None => p.name.clone(),
            };
            pip("install", &["--user", "--break-system-packages"], spec)
        }
        PackageManager::Cargo => {
            let mut argv = words(&["cargo", "install", "--locked", "--root"]);
            argv.push(cargo_root(home));
            if let Some(v) = &p.version {
                argv.push("--version".into());
                argv.push(v.clone());
            }
            argv.push("--".into());
            argv.push(p.name.clone());
            argv
        }
        // No command line: an empty one, which the executor refuses.
        PackageManager::Apt | PackageManager::Pkg | PackageManager::Other => Vec::new(),
    }
}

/// The command line that uninstalls `p` (by name: a version never matters).
pub(super) fn remove(p: &Package, home: &Path) -> Vec<String> {
    match p.manager {
        PackageManager::Npm => npm(
            p,
            home,
            "uninstall",
            &["--no-audit", "--no-fund", "--no-update-notifier"],
            p.name.clone(),
        ),
        PackageManager::Pip => pip(
            "uninstall",
            &["--yes", "--break-system-packages"],
            p.name.clone(),
        ),
        PackageManager::Cargo => {
            let mut argv = words(&["cargo", "uninstall", "--root"]);
            argv.push(cargo_root(home));
            argv.push("--".into());
            argv.push(p.name.clone());
            argv
        }
        PackageManager::Apt | PackageManager::Pkg | PackageManager::Other => Vec::new(),
    }
}

/// The read-only command line that tells whether `p` is installed.
pub(super) fn query(p: &Package, home: &Path) -> Vec<String> {
    match p.manager {
        PackageManager::Apt => {
            let mut argv = words(&[DPKG_QUERY, "--show", DPKG_FORMAT, "--"]);
            argv.push(p.name.clone());
            argv
        }
        PackageManager::Npm => npm(p, home, "ls", &["--depth=0", "--json"], p.name.clone()),
        PackageManager::Pip => pip("show", &[], p.name.clone()),
        PackageManager::Cargo => {
            let mut argv = words(&["cargo", "install", "--list", "--root"]);
            argv.push(cargo_root(home));
            argv
        }
        PackageManager::Pkg | PackageManager::Other => Vec::new(),
    }
}

/// Read a query's answer. Anything unexpected is [`Presence::Unknown`].
pub(super) fn presence(p: &Package, outcome: &RunOutcome) -> Presence {
    let &RunStatus::Exec {
        reason: ExitReason::Exited,
        exit_code: Some(code),
        error: None,
        signal: _,
    } = &outcome.status
    else {
        return Presence::Unknown;
    };
    match p.manager {
        PackageManager::Apt => dpkg(code, outcome),
        PackageManager::Npm => npm_ls(outcome, &p.name),
        PackageManager::Pip => pip_show(code, outcome),
        PackageManager::Cargo => cargo_list(code, outcome, &p.name),
        PackageManager::Pkg | PackageManager::Other => Presence::Unknown,
    }
}

/// Whether a query that ran (exited with a code, no error) failed rather
/// than answered (#495 review): a non-zero exit that is not the manager's
/// own "not installed" answer. dpkg-query: anything but 0 and exit 1 with
/// "no packages found"; pip: anything but 0 and exit 1 with "Package(s) not
/// found"; `cargo install --list`: anything but 0; npm (which exits 1 when
/// nothing matches too, with a JSON object): an `error` object, or a
/// non-zero exit without a JSON object. An answer that succeeded but is
/// ambiguous (dpkg `iU`) is not a failure: [`presence`] makes it `Unknown`.
pub(super) fn failed(p: &Package, outcome: &RunOutcome) -> bool {
    let &RunStatus::Exec {
        reason: ExitReason::Exited,
        exit_code: Some(code),
        error: None,
        signal: _,
    } = &outcome.status
    else {
        return false;
    };
    let says = |text: &str| outcome.stderr.text.contains(text);
    match p.manager {
        PackageManager::Apt => code != 0 && !(code == 1 && says("no packages found matching")),
        PackageManager::Pip => code != 0 && !(code == 1 && says("Package(s) not found")),
        PackageManager::Cargo => code != 0,
        PackageManager::Npm => {
            match serde_json::from_str::<serde_json::Value>(&outcome.stdout.text) {
                Ok(tree) if tree.is_object() => tree.get("error").is_some(),
                _ => code != 0,
            }
        }
        PackageManager::Pkg | PackageManager::Other => false,
    }
}

/// `ii ` is installed; `rc ` (configuration files only) and `un ` are
/// not; "no packages found" (exit 1) is not. One line per architecture.
fn dpkg(code: i32, outcome: &RunOutcome) -> Presence {
    if code == 1 && outcome.stderr.text.contains("no packages found matching") {
        return Presence::Absent;
    }
    if code != 0 {
        return Presence::Unknown;
    }
    let states: Vec<&[u8]> = outcome
        .stdout
        .text
        .lines()
        .map(str::as_bytes)
        .filter(|l| !l.is_empty())
        .collect();
    let installed = |l: &[u8]| l.get(1) == Some(&b'i') && l.get(2) != Some(&b'R');
    if states.iter().any(|l| installed(l)) {
        Presence::Present
    } else if !states.is_empty() && states.iter().all(|l| matches!(l.get(1), Some(b'n' | b'c'))) {
        Presence::Absent
    } else {
        Presence::Unknown
    }
}

/// `npm ls --json`: the package is under `dependencies` (and not
/// `missing`). npm exits 1 both when nothing matches and when the tree has
/// problems, so the exit code is not used; an `error` object is unknown.
fn npm_ls(outcome: &RunOutcome, name: &str) -> Presence {
    if outcome.stdout.truncated {
        return Presence::Unknown;
    }
    let Ok(tree) = serde_json::from_str::<serde_json::Value>(&outcome.stdout.text) else {
        return Presence::Unknown;
    };
    if !tree.is_object() || tree.get("error").is_some() {
        return Presence::Unknown;
    }
    match tree.get("dependencies").and_then(|d| d.get(name)) {
        None => Presence::Absent,
        Some(dep) if dep.get("missing") == Some(&serde_json::Value::Bool(true)) => Presence::Absent,
        Some(dep) if dep.get("version").is_some_and(serde_json::Value::is_string) => {
            Presence::Present
        }
        Some(_) => Presence::Unknown,
    }
}

/// `pip show`: exit 0 with a `Name:` line, or exit 1 with pip's "not
/// found" warning. A missing pip module is neither.
fn pip_show(code: i32, outcome: &RunOutcome) -> Presence {
    match code {
        0 if outcome.stdout.text.lines().any(|l| l.starts_with("Name:")) => Presence::Present,
        1 if outcome.stderr.text.contains("Package(s) not found") => Presence::Absent,
        _ => Presence::Unknown,
    }
}

/// `cargo install --list`: one unindented `name vX.Y.Z:` line per crate.
/// crates.io treats `-` and `_` and case as the same name.
fn cargo_list(code: i32, outcome: &RunOutcome, name: &str) -> Presence {
    if code != 0 {
        return Presence::Unknown;
    }
    let norm = |s: &str| s.to_ascii_lowercase().replace('_', "-");
    let wanted = norm(name);
    let found = outcome
        .stdout
        .text
        .lines()
        .filter(|l| !l.starts_with(char::is_whitespace))
        .filter_map(|l| l.split_whitespace().next())
        .any(|crate_name| norm(crate_name) == wanted);
    if found {
        Presence::Present
    } else if outcome.stdout.truncated {
        Presence::Unknown
    } else {
        Presence::Absent
    }
}

#[cfg(test)]
mod tests {
    use super::super::Tail;
    use super::*;

    fn pkg(manager: PackageManager, name: &str) -> Package {
        Package {
            manager,
            name: name.into(),
            version: None,
            global: false,
        }
    }

    fn exited(code: i32, stdout: &str, stderr: &str) -> RunOutcome {
        RunOutcome {
            stdout: Tail::from(stdout),
            stderr: Tail::from(stderr),
            ..RunOutcome::new(RunStatus::Exec {
                reason: ExitReason::Exited,
                exit_code: Some(code),
                error: None,
                signal: None,
            })
        }
    }

    #[test]
    fn dpkg_states() {
        let jq = pkg(PackageManager::Apt, "jq");
        for (code, stdout, stderr, want) in [
            (0, "ii \n", "", Presence::Present),
            // One line per architecture: any installed one counts.
            (0, "un \nii \n", "", Presence::Present),
            (0, "rc \n", "", Presence::Absent),
            (0, "un \n", "", Presence::Absent),
            (
                1,
                "",
                "dpkg-query: no packages found matching jq\n",
                Presence::Absent,
            ),
            // Half installed, unpacked, needing reinstallation: not known.
            (0, "iU \n", "", Presence::Unknown),
            (0, "iF \n", "", Presence::Unknown),
            (0, "iiR\n", "", Presence::Unknown),
            (0, "", "", Presence::Unknown),
            (2, "", "dpkg-query: error\n", Presence::Unknown),
            (1, "", "", Presence::Unknown),
        ] {
            assert_eq!(
                presence(&jq, &exited(code, stdout, stderr)),
                want,
                "{code} {stdout:?} {stderr:?}"
            );
        }
    }

    #[test]
    fn npm_ls_answers() {
        let p = pkg(PackageManager::Npm, "left-pad");
        for (code, stdout, want) in [
            (
                0,
                r#"{"dependencies":{"left-pad":{"version":"1.3.0"}}}"#,
                Presence::Present,
            ),
            // npm exits 1 when the tree has problems: the JSON decides.
            (
                1,
                r#"{"problems":["x"],"dependencies":{"left-pad":{"version":"1.3.0"}}}"#,
                Presence::Present,
            ),
            (1, "{}", Presence::Absent),
            (
                1,
                r#"{"dependencies":{"other":{"version":"1.0.0"}}}"#,
                Presence::Absent,
            ),
            (
                1,
                r#"{"dependencies":{"left-pad":{"required":"^1","missing":true}}}"#,
                Presence::Absent,
            ),
            (1, r#"{"error":{"code":"EJSONPARSE"}}"#, Presence::Unknown),
            (
                0,
                r#"{"dependencies":{"left-pad":{"invalid":true}}}"#,
                Presence::Unknown,
            ),
            (0, "not json", Presence::Unknown),
            (0, "[]", Presence::Unknown),
        ] {
            assert_eq!(presence(&p, &exited(code, stdout, "")), want, "{stdout}");
        }
        let mut cut = exited(0, "{}", "");
        cut.stdout.truncated = true;
        assert_eq!(presence(&p, &cut), Presence::Unknown);
    }

    #[test]
    fn pip_show_answers() {
        let p = pkg(PackageManager::Pip, "requests");
        assert_eq!(
            presence(&p, &exited(0, "Name: requests\nVersion: 2.32.3\n", "")),
            Presence::Present
        );
        assert_eq!(
            presence(
                &p,
                &exited(1, "", "WARNING: Package(s) not found: requests\n")
            ),
            Presence::Absent
        );
        assert_eq!(
            presence(
                &p,
                &exited(1, "", "/usr/bin/python3: No module named pip\n")
            ),
            Presence::Unknown
        );
        assert_eq!(presence(&p, &exited(0, "", "")), Presence::Unknown);
    }

    #[test]
    fn cargo_list_answers() {
        let p = pkg(PackageManager::Cargo, "fd_find");
        let list = "fd-find v10.2.0:\n    fd\nripgrep v14.1.0:\n    rg\n";
        assert_eq!(presence(&p, &exited(0, list, "")), Presence::Present);
        let rg = pkg(PackageManager::Cargo, "RipGrep");
        assert_eq!(presence(&rg, &exited(0, list, "")), Presence::Present);
        // A binary name is not a crate name.
        let fd = pkg(PackageManager::Cargo, "fd");
        assert_eq!(presence(&fd, &exited(0, list, "")), Presence::Absent);
        assert_eq!(presence(&fd, &exited(0, "", "")), Presence::Absent);
        let mut cut = exited(0, list, "");
        cut.stdout.truncated = true;
        assert_eq!(presence(&fd, &cut), Presence::Unknown);
        assert_eq!(presence(&p, &exited(101, "", "")), Presence::Unknown);
    }

    /// Only a clean exit is read at all.
    #[test]
    fn anything_but_a_clean_exit_is_unknown() {
        let jq = pkg(PackageManager::Apt, "jq");
        for status in [
            RunStatus::Lost,
            RunStatus::Exec {
                reason: ExitReason::Timeout,
                exit_code: None,
                error: None,
                signal: None,
            },
            RunStatus::Exec {
                reason: ExitReason::Exited,
                exit_code: Some(0),
                error: Some(andromeda_executor::api::ExitError {
                    code: "storage_unavailable".into(),
                    step: None,
                    message: String::new(),
                }),
                signal: None,
            },
        ] {
            let mut out = exited(0, "ii \n", "");
            out.status = status;
            assert_eq!(presence(&jq, &out), Presence::Unknown);
        }
        // pkg and other are never queried, apt never installed, here.
        let none = Vec::<String>::new();
        assert_eq!(
            query(&pkg(PackageManager::Pkg, "jq"), Path::new("/h")),
            none
        );
        assert_eq!(
            install(&pkg(PackageManager::Apt, "jq"), Path::new("/h")),
            none
        );
        assert_eq!(
            remove(&pkg(PackageManager::Other, "jq"), Path::new("/h")),
            none
        );
    }
}
