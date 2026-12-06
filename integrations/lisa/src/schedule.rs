//! The scheduler's actions (T11 §4.3, T04 §4.7): what `andromedad`'s
//! scheduler (T04-9) runs for `lisa_heartbeat` and `lisa_prompt`.
//!
//! Like [`crate::launch`] for the service, this module spawns nothing and
//! connects nowhere. The scheduler decides when to fire, creates the session
//! and its initial taint, issues the per-run gateway token, spawns through
//! the privileged helper as `harness`, enforces the wall-clock limit and
//! closes everything afterwards. This module gives it:
//!
//! - [`argv`] and [`cwd`]: `node … cli.js heartbeat run [task]`, or the
//!   one-shot prompt `node … cli.js --approval auto --no-idle --no-reflect
//!   "[Andromeda 日程 <name>]\n<prompt>"`. The fixed prefix keeps the first
//!   positional argument from being taken for a subcommand or an option
//!   (F23).
//! - [`environment`]: §4.2.3's fixed variables, the run's own model
//!   variables, `ANDROMEDA_SESSION` and `ANDROMEDA_LISA_SURFACE`. There is no
//!   web token and no port: these runs serve nothing.
//! - [`born`]: whether LISA has been born (`$LISA_HOME/soul/seed.json`,
//!   LISA `src/soul/store.ts:53`). If not, the scheduler skips the run and
//!   logs it, so that a timer never runs LISA's birth ritual (`src/cli.ts:601`).
//! - [`Action::origin`], [`Action::surface`], [`Action::taint_reference`]
//!   and [`TOKEN_LABEL`]: the session's origin (always `Heartbeat`: a
//!   scheduled run is autonomous, and its token is a heartbeat token, #216),
//!   and the names the scheduler writes into the session, its taint and the
//!   gateway token.
//! - [`validate`]: the checks [`argv`] makes, for whoever loads the
//!   manifest (T04-9, T08) to refuse a schedule there rather than skip it at
//!   every run.

use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::paths::Paths;
use andromeda_core::{SessionId, SessionOrigin};
use thiserror::Error;

use crate::launch::{self, LaunchError, NODE_HEAP_MIB};

/// The gateway token label of every scheduled run (T05 §4.8.2).
pub const TOKEN_LABEL: &str = "heartbeat";

/// Longest heartbeat task name accepted.
const MAX_TASK_CHARS: usize = 128;

/// Longest single argument Linux accepts (`MAX_ARG_STRLEN`, 32 pages of
/// 4 KiB), less its NUL. T11-1 measured it for an environment entry; an
/// argument has the same limit.
const MAX_ARGUMENT_BYTES: usize = 131_071;

/// One scheduled action, as the manifest gives it (T04 §4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    /// `lisa_heartbeat`; `task` = the manifest's optional task name.
    Heartbeat { task: Option<&'a str> },
    /// `lisa_prompt`: `schedule` = the manifest's `name`, `prompt` = its
    /// `prompt`.
    Prompt { schedule: &'a str, prompt: &'a str },
}

impl Action<'_> {
    /// The session's origin: `Heartbeat` for both kinds. A scheduled run
    /// is autonomous whatever the manifest's `origin` says (T11 §4.3; T02
    /// §4.5 gives it the autonomous template), and the run's gateway token
    /// is a heartbeat token, which binds only to a `Heartbeat` session
    /// (#216).
    #[must_use]
    pub fn origin(&self) -> SessionOrigin {
        SessionOrigin::Heartbeat
    }

    /// `ANDROMEDA_LISA_SURFACE` for this run, as `gate` reads it (T11 §4.5).
    #[must_use]
    pub fn surface(&self) -> &'static str {
        match self {
            Self::Heartbeat { .. } => "heartbeat",
            Self::Prompt { .. } => "prompt",
        }
    }

    /// The reference of the session's initial `unknown` taint (T11 §4.10):
    /// the run's input is not visible to the kernel.
    #[must_use]
    pub fn taint_reference(&self) -> String {
        format!("taint-untracked:{}", self.surface())
    }
}

/// Why a scheduled run cannot be built: it is skipped, and the reason
/// logged.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScheduleError {
    #[error(
        "the heartbeat task name must be 1-{MAX_TASK_CHARS} characters, not start with '-', \
         and have no control characters"
    )]
    BadTask,
    #[error("the schedule name must be 1-64 characters of letters, digits, '-', '_' and '.'")]
    BadSchedule,
    #[error("the prompt is empty or contains NUL")]
    BadPrompt,
    #[error("the prompt with its prefix is {0} bytes; one argument may have at most 131071")]
    PromptTooLong(usize),
}

/// The prompt's fixed first line: never a subcommand name, never an option.
#[must_use]
pub fn prompt_prefix(schedule: &str) -> String {
    format!("[Andromeda 日程 {schedule}]")
}

fn valid_task(task: &str) -> bool {
    !task.is_empty()
        && task.chars().count() <= MAX_TASK_CHARS
        && !task.starts_with('-')
        && !task.chars().any(char::is_control)
}

fn valid_schedule(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// The prompt argument: the fixed prefix, a newline, the prompt.
fn prompt_argument(schedule: &str, prompt: &str) -> String {
    format!("{}\n{prompt}", prompt_prefix(schedule))
}

/// Whether `action` can be run: the checks [`argv`] makes, for whoever
/// loads the manifest (T04-9, T08) to refuse it there, once, rather than
/// skip it at every run.
///
/// # Errors
/// The [`ScheduleError`] [`argv`] would give.
pub fn validate(action: &Action<'_>) -> Result<(), ScheduleError> {
    match action {
        Action::Heartbeat { task: Some(task) } if !valid_task(task) => Err(ScheduleError::BadTask),
        Action::Heartbeat { .. } => Ok(()),
        Action::Prompt { schedule, .. } if !valid_schedule(schedule) => {
            Err(ScheduleError::BadSchedule)
        }
        Action::Prompt { prompt, .. } if prompt.trim().is_empty() || prompt.contains('\0') => {
            Err(ScheduleError::BadPrompt)
        }
        Action::Prompt { schedule, prompt } => {
            let length = prompt_argument(schedule, prompt).len();
            if length > MAX_ARGUMENT_BYTES {
                Err(ScheduleError::PromptTooLong(length))
            } else {
                Ok(())
            }
        }
    }
}

/// T11 §4.3's command line for `action`.
///
/// # Errors
/// A [`ScheduleError`] ([`validate`]): the run is skipped.
pub fn argv(paths: &Paths, action: &Action<'_>) -> Result<Vec<String>, ScheduleError> {
    validate(action)?;
    let path = |path: PathBuf| path.to_string_lossy().into_owned();
    let mut out = vec![
        path(launch::node_binary(paths)),
        format!("--max-old-space-size={NODE_HEAP_MIB}"),
        path(launch::lisa_package(paths).join("dist/cli.js")),
    ];
    match action {
        Action::Heartbeat { task } => {
            out.extend(["heartbeat".to_owned(), "run".to_owned()]);
            if let Some(task) = task {
                out.push((*task).to_owned());
            }
        }
        Action::Prompt { schedule, prompt } => {
            let text = prompt_argument(schedule, prompt);
            out.extend([
                "--approval".to_owned(),
                "auto".to_owned(),
                "--no-idle".to_owned(),
                "--no-reflect".to_owned(),
                text,
            ]);
        }
    }
    Ok(out)
}

/// Scheduled runs start in the workspace, as the service does.
#[must_use]
pub fn cwd(paths: &Paths) -> PathBuf {
    launch::cwd(paths)
}

/// T11 §4.3's environment for one run: §4.2.3's fixed variables, the
/// session and surface, then the run's model variables (`LisaModelEnv`
/// resolved with the run's own token, T05 §4.8.2).
///
/// What the run may never get is the service's list ([`launch::NEVER`]),
/// less `ANDROMEDA_SESSION`, which a one-session process does need (it is
/// set here), plus the web server's variables, which are the service's
/// alone.
///
/// # Errors
/// A [`LaunchError`] as for the service: the run is skipped.
pub fn environment(
    paths: &Paths,
    model_set: &[(String, String)],
    model_unset: &[&str],
    session: &SessionId,
    action: &Action<'_>,
) -> Result<BTreeMap<String, String>, LaunchError> {
    let own = [
        ("ANDROMEDA_SESSION", session.to_string()),
        ("ANDROMEDA_LISA_SURFACE", action.surface().to_owned()),
    ];
    let never: Vec<&str> = launch::NEVER
        .iter()
        .copied()
        .filter(|name| *name != "ANDROMEDA_SESSION")
        .chain(["LISA_WEB_TOKEN", "LISA_PORT"])
        .collect();
    launch::assemble(paths, &own, model_set, model_unset, &never)
}

/// Whether LISA has been born: `$LISA_HOME/soul/seed.json` is a regular
/// file (a symlink does not count). `Ok(false)`: skip the run and log it.
///
/// # Errors
/// The file's state cannot be read (`soul/` not readable by `andromeda`).
/// The scheduler treats that as not born.
pub fn born(paths: &Paths) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(paths.lisa_home().join("soul/seed.json")) {
        Ok(meta) => Ok(meta.file_type().is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use andromeda_core::paths::InstallLayout;

    use super::*;

    fn paths() -> Paths {
        Paths::for_layout(&InstallLayout::LinuxFhs).unwrap()
    }

    const SESSION: &str = "7c3e0000-0000-4000-8000-000000000000";

    fn session() -> SessionId {
        SESSION.parse().unwrap()
    }

    fn model() -> Vec<(String, String)> {
        [
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:7780/anthropic"),
            ("ANTHROPIC_API_KEY", "agw_run_token"),
            ("LISA_MODEL", "claude-sonnet-4-5"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
    }

    #[test]
    fn a_heartbeat_runs_lisa_heartbeat_run() {
        let paths = paths();
        let argv = argv(&paths, &Action::Heartbeat { task: None }).unwrap();
        let node = launch::argv(&paths);
        assert_eq!(argv[..3], node[..3]);
        assert_eq!(argv[3..], ["heartbeat", "run"]);
        let with_task = super::argv(
            &paths,
            &Action::Heartbeat {
                task: Some("morning-review"),
            },
        )
        .unwrap();
        assert_eq!(with_task[3..], ["heartbeat", "run", "morning-review"]);
    }

    /// F23: the prompt's first line is fixed, so it is never a subcommand
    /// name and never an option, whatever the manifest's prompt says.
    #[test]
    fn a_prompt_is_one_argument_behind_a_fixed_prefix() {
        let paths = paths();
        for prompt in [
            "heartbeat",
            "--approval yolo",
            "serve --web",
            "整理今天的笔记",
        ] {
            let argv = argv(
                &paths,
                &Action::Prompt {
                    schedule: "daily",
                    prompt,
                },
            )
            .unwrap();
            assert_eq!(
                argv[3..7],
                ["--approval", "auto", "--no-idle", "--no-reflect"]
            );
            assert_eq!(argv.len(), 8);
            assert_eq!(argv[7], format!("[Andromeda 日程 daily]\n{prompt}"));
            assert!(!argv[7].starts_with('-'));
        }
    }

    #[test]
    fn what_cannot_be_passed_safely_is_refused() {
        let paths = paths();
        for task in [
            "",
            "-x",
            "--approval",
            "a\nb",
            "a\u{1b}[2J",
            &"t".repeat(129),
        ] {
            assert_eq!(
                argv(&paths, &Action::Heartbeat { task: Some(task) }),
                Err(ScheduleError::BadTask),
                "{task:?}"
            );
        }
        for schedule in ["", "a b", "a]b", "日程", &"s".repeat(65)] {
            assert_eq!(
                argv(
                    &paths,
                    &Action::Prompt {
                        schedule,
                        prompt: "x"
                    }
                ),
                Err(ScheduleError::BadSchedule),
                "{schedule:?}"
            );
        }
        for prompt in ["", "  \n", "a\0b"] {
            assert_eq!(
                argv(
                    &paths,
                    &Action::Prompt {
                        schedule: "daily",
                        prompt
                    }
                ),
                Err(ScheduleError::BadPrompt)
            );
        }
        // Exactly at Linux's per-argument limit with the prefix: accepted;
        // one byte more: refused.
        let room = MAX_ARGUMENT_BYTES - prompt_argument("daily", "").len();
        let fits = "x".repeat(room);
        let argv_fits = argv(
            &paths,
            &Action::Prompt {
                schedule: "daily",
                prompt: &fits,
            },
        )
        .unwrap();
        assert_eq!(argv_fits[7].len(), MAX_ARGUMENT_BYTES);
        let over = "x".repeat(room + 1);
        assert_eq!(
            argv(
                &paths,
                &Action::Prompt {
                    schedule: "daily",
                    prompt: &over
                }
            ),
            Err(ScheduleError::PromptTooLong(MAX_ARGUMENT_BYTES + 1))
        );
    }

    /// `validate` refuses what `argv` would, so a manifest can be refused
    /// when it is loaded rather than skipped at every run.
    #[test]
    fn validate_is_what_argv_checks() {
        let paths = paths();
        let long = "x".repeat(MAX_ARGUMENT_BYTES);
        for action in [
            Action::Heartbeat { task: None },
            Action::Heartbeat {
                task: Some("morning-review"),
            },
            Action::Heartbeat { task: Some("-x") },
            Action::Heartbeat { task: Some("") },
            Action::Prompt {
                schedule: "daily",
                prompt: "x",
            },
            Action::Prompt {
                schedule: "日程",
                prompt: "x",
            },
            Action::Prompt {
                schedule: "daily",
                prompt: " ",
            },
            Action::Prompt {
                schedule: "daily",
                prompt: &long,
            },
        ] {
            assert_eq!(
                validate(&action),
                argv(&paths, &action).map(|_| ()),
                "{action:?}"
            );
        }
    }

    /// #216: a heartbeat token binds only to a `Heartbeat` session, and a
    /// scheduled prompt is autonomous: both kinds are `Heartbeat`.
    #[test]
    fn every_scheduled_run_is_a_heartbeat_session() {
        for action in [
            Action::Heartbeat { task: None },
            Action::Prompt {
                schedule: "daily",
                prompt: "x",
            },
        ] {
            assert_eq!(action.origin(), SessionOrigin::Heartbeat);
        }
    }

    /// The run's never-list follows the service's: everything the service
    /// may never get, but `ANDROMEDA_SESSION` (set here).
    #[test]
    fn the_never_list_follows_the_services() {
        let paths = paths();
        let action = Action::Heartbeat { task: None };
        for name in launch::NEVER {
            let mut model = model();
            model.push((name.to_owned(), "x".to_owned()));
            let refused = environment(&paths, &model, &[], &session(), &action);
            assert!(refused.is_err(), "{name}");
        }
    }

    /// The service's fixed variables, the session and surface, the run's
    /// model variables; no web token or port, and nothing inherited.
    #[test]
    fn the_environment_names_the_session_and_surface() {
        let paths = paths();
        let action = Action::Heartbeat { task: None };
        let env = environment(&paths, &model(), &["OPENAI_API_KEY"], &session(), &action).unwrap();
        assert_eq!(env["ANDROMEDA_SESSION"], SESSION);
        assert_eq!(env["ANDROMEDA_LISA_SURFACE"], "heartbeat");
        assert_eq!(env["ANTHROPIC_API_KEY"], "agw_run_token");
        assert_eq!(env["LISA_APPROVAL"], "warden");
        assert!(!env.contains_key("LISA_WEB_TOKEN"));
        assert!(!env.contains_key("LISA_PORT"));
        let service = launch::environment(
            &paths,
            &model(),
            &["OPENAI_API_KEY"],
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        )
        .unwrap();
        for (key, value) in &service {
            if !["LISA_WEB_TOKEN", "LISA_PORT", "ANDROMEDA_LISA_SURFACE"].contains(&key.as_str()) {
                assert_eq!(env.get(key), Some(value), "{key}");
            }
        }
        let prompt = Action::Prompt {
            schedule: "daily",
            prompt: "x",
        };
        let env = environment(&paths, &model(), &[], &session(), &prompt).unwrap();
        assert_eq!(env["ANDROMEDA_LISA_SURFACE"], "prompt");
    }

    /// The model variables cannot set the session, the surface, a web
    /// token, or anything the service may never get.
    #[test]
    fn the_model_variables_cannot_reach_what_the_run_sets() {
        let paths = paths();
        let action = Action::Heartbeat { task: None };
        for (key, expected) in [
            (
                "ANDROMEDA_SESSION",
                LaunchError::Overrides("ANDROMEDA_SESSION".into()),
            ),
            (
                "ANDROMEDA_LISA_SURFACE",
                LaunchError::Overrides("ANDROMEDA_LISA_SURFACE".into()),
            ),
            (
                "LISA_WEB_TOKEN",
                LaunchError::Forbidden("LISA_WEB_TOKEN".into()),
            ),
            (
                "NODE_OPTIONS",
                LaunchError::Forbidden("NODE_OPTIONS".into()),
            ),
            ("LISA_HOME", LaunchError::Overrides("LISA_HOME".into())),
        ] {
            let mut model = model();
            model.push((key.to_owned(), "x".to_owned()));
            assert_eq!(
                environment(&paths, &model, &[], &session(), &action),
                Err(expected),
                "{key}"
            );
        }
    }

    #[test]
    fn names_for_the_session_taint_and_token() {
        assert_eq!(
            Action::Heartbeat { task: None }.taint_reference(),
            "taint-untracked:heartbeat"
        );
        assert_eq!(
            Action::Prompt {
                schedule: "d",
                prompt: "p"
            }
            .taint_reference(),
            "taint-untracked:prompt"
        );
        assert_eq!(TOKEN_LABEL, "heartbeat");
        assert_eq!(cwd(&paths()), paths().workspace());
    }

    /// Born only with a regular `soul/seed.json`: missing or a symlink is
    /// not born.
    #[test]
    fn born_needs_a_regular_seed_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let paths = paths().with_home(dir.path().join("home")).unwrap();
        let soul = paths.lisa_home().join("soul");
        std::fs::create_dir_all(&soul).unwrap();
        assert!(!born(&paths).unwrap());
        let elsewhere = dir.path().join("seed-elsewhere.json");
        std::fs::write(&elsewhere, "{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, soul.join("seed.json")).unwrap();
        assert!(!born(&paths).unwrap());
        std::fs::remove_file(soul.join("seed.json")).unwrap();
        std::fs::write(soul.join("seed.json"), "{}").unwrap();
        assert!(born(&paths).unwrap());
    }
}
