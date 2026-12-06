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
    /// `(harness/schedules/<file>, why)`; `harness/schedules` itself when
    /// the directory, or one of its entries, cannot be read.
    pub refused: Vec<(String, String)>,
}

impl Loaded {
    fn refuse(&mut self, file: String, why: String) {
        tracing::error!(schedule = %file, error = %why, "schedule refused");
        self.refused.push((file, why));
    }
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
/// file name. A directory that does not exist means no schedules; one
/// that cannot be read, an entry that cannot be read, or a `.toml` whose
/// name is not UTF-8 is a refusal like any other (ADR 0007: a missing
/// observation is said, never taken for none).
#[must_use]
pub fn load(paths: &Paths) -> Loaded {
    const DIR: &str = "harness/schedules";
    let dir = paths.harness_view().join("schedules");
    let mut out = Loaded::default();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        Err(e) => {
            out.refuse(DIR.into(), format!("{DIR}: cannot read the directory: {e}"));
            return out;
        }
    };
    let mut files = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => files.push(entry.path()),
            Err(e) => out.refuse(DIR.into(), format!("{DIR}: cannot read an entry: {e}")),
        }
    }
    files.retain(|p| p.extension().is_some_and(|x| x == "toml"));
    files.sort();
    for path in files {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            let shown = format!(
                "{DIR}/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            let why = format!("{shown}: the file name is not UTF-8");
            out.refuse(shown, why);
            continue;
        };
        let shown = format!("{DIR}/{name}");
        let checked = std::fs::read_to_string(&path)
            .map_err(|e| format!("{shown}: {e}"))
            .and_then(|text| ScheduleManifest::parse(&shown, &text).map_err(|e| e.to_string()))
            .and_then(|m| {
                schedule::validate(&action(&m))
                    .map(|()| m)
                    .map_err(|e| format!("{shown}: {e}"))
            });
        match checked {
            Ok(m) => out.schedules.push(m),
            Err(why) => out.refuse(shown, why),
        }
    }
    out
}
