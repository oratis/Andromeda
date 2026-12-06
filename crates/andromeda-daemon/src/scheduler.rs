//! The scheduler (T04 §4.7; T04-9).
//!
//! Part 1: loading the current generation's `harness/schedules/*.toml`.
//! A manifest is refused when it is loaded, once, never skipped at each
//! trigger (#297 review): what [`ScheduleManifest::parse`] refuses (unknown
//! keys such as `origin`, the interval and jitter limits, a cron that never
//! runs, a name that is not the file's), and what T11-12's
//! `schedule::validate` refuses (the task name, the prompt). Each refusal
//! is logged with its file and kept for the status the scheduler reports.
//!
//! Running them (sessions, the `heartbeat` gateway token, the helper, the
//! state file, startup step 14) is part 2.

use andromeda_core::Paths;
use andromeda_harness::{ScheduleAction, ScheduleManifest};
use andromeda_lisa::schedule::{self, Action};

/// The current generation's schedules, and the files refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loaded {
    pub schedules: Vec<ScheduleManifest>,
    /// `(harness/schedules/<file>, why)`.
    pub refused: Vec<(String, String)>,
}

/// T11-12's view of a manifest's action.
#[must_use]
pub fn action(m: &ScheduleManifest) -> Action<'_> {
    match &m.action {
        ScheduleAction::Heartbeat { task } => Action::Heartbeat {
            task: task.as_deref(),
        },
        ScheduleAction::Prompt { prompt } => Action::Prompt {
            schedule: m.name.as_str(),
            prompt,
        },
    }
}

/// Load `harness/schedules/*.toml` from the current generation's view, by
/// file name. A directory that does not exist means no schedules.
#[must_use]
pub fn load(paths: &Paths) -> Loaded {
    let dir = paths.harness_view().join("schedules");
    let mut out = Loaded::default();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    for path in files {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let shown = format!("harness/schedules/{name}");
        let checked = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|text| ScheduleManifest::parse(&shown, &text).map_err(|e| e.to_string()))
            .and_then(|m| {
                schedule::validate(&action(&m))
                    .map(|()| m)
                    .map_err(|e| format!("{shown}: {e}"))
            });
        match checked {
            Ok(m) => out.schedules.push(m),
            Err(why) => {
                tracing::error!(schedule = %shown, error = %why, "schedule refused");
                out.refused.push((shown, why));
            }
        }
    }
    out
}
