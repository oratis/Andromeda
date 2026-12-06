//! `harness/schedules/<name>.toml` (T04 §4.7; T04-9): what the scheduler
//! runs, and when.
//!
//! ```toml
//! schema = 1
//! name = "heartbeat"
//! enabled = true
//! cron = "*/30 * * * *"       # five fields, UTC; or `every = "30m"`
//! jitter_seconds = 60
//! skip_if_running = true
//!
//! [action]
//! kind = "lisa_heartbeat"     # lisa_heartbeat (optional `task`) | lisa_prompt (`prompt`)
//!
//! [budget]                    # optional, on top of the session's
//! requests = 20
//! ```
//!
//! Refused when loaded (#297 review), never skipped at each trigger:
//! unknown keys (an `origin` among them: runs are always `Heartbeat`),
//! both or neither of `cron` and `every`, an `every` below
//! [`MIN_INTERVAL_SECONDS`] (a cron cannot fire more often than once a
//! minute either), a jitter larger than the interval (for a cron, the
//! shortest gap between two of its runs), a cron that never runs (a 31
//! February), and a name that is not the file's.
//! T11-12's checks of the task name and the prompt (`schedule::validate`)
//! are the scheduler's, which knows the LISA crate.

use std::collections::BTreeSet;
use std::path::Path;

use andromeda_core::{Budget, ItemName};
use chrono::{DateTime, Datelike, NaiveDate, TimeDelta, Timelike, Utc};
use serde::Deserialize;

use super::{ManifestError, parse, schema_one};

/// The shortest interval a schedule may have: a cron's own resolution.
pub const MIN_INTERVAL_SECONDS: u64 = 60;
/// The longest `every`: a year.
pub const MAX_INTERVAL_SECONDS: u64 = 366 * 24 * 3600;

/// When a schedule fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum When {
    Cron(Cron),
    /// Every so many seconds, counted from the Unix epoch (so a restart
    /// does not shift it).
    Every(u64),
}

/// What a run does (T11 §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleAction {
    /// `lisa_heartbeat`, with the manifest's optional task name.
    Heartbeat { task: Option<String> },
    /// `lisa_prompt`: a fixed prompt.
    Prompt { prompt: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleManifest {
    pub name: ItemName,
    pub enabled: bool,
    pub when: When,
    pub jitter_seconds: u64,
    pub skip_if_running: bool,
    pub action: ScheduleAction,
    /// On top of the session's budget (T04 §4.7).
    pub budget: Option<Budget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSchedule {
    schema: u32,
    name: ItemName,
    #[serde(default = "yes")]
    enabled: bool,
    cron: Option<String>,
    every: Option<String>,
    #[serde(default)]
    jitter_seconds: u64,
    #[serde(default = "yes")]
    skip_if_running: bool,
    action: RawAction,
    budget: Option<Budget>,
}

const fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawAction {
    LisaHeartbeat { task: Option<String> },
    LisaPrompt { prompt: String },
}

impl ScheduleManifest {
    /// Parse `harness/schedules/<file>` as T04 §4.7 describes.
    ///
    /// # Errors
    /// [`ManifestError`]: `manifest_invalid`, or `reference_invalid` for a
    /// name that is not the file's.
    pub fn parse(file: &str, text: &str) -> Result<Self, ManifestError> {
        let raw: RawSchedule = parse(file, text)?;
        schema_one(file, raw.schema)?;
        let bad = |message: String| Err(ManifestError::new(file, message));
        let stem = Path::new(file).file_stem().and_then(|s| s.to_str());
        if stem != Some(raw.name.as_str()) {
            return Err(ManifestError::reference(
                file,
                format!(
                    "the schedule is named {:?} but its file is not",
                    raw.name.as_str()
                ),
            ));
        }
        let when = match (raw.cron, raw.every) {
            (Some(cron), None) => {
                let cron = Cron::parse(&cron)
                    .map_err(|e| ManifestError::new(file, format!("cron: {e}")))?;
                let reference = DateTime::from_timestamp(946_684_800, 0).unwrap_or_default();
                if cron.next_after(reference).is_none() {
                    return bad("cron: it never runs (no such day)".into());
                }
                When::Cron(cron)
            }
            (None, Some(every)) => {
                let seconds = interval(&every).ok_or_else(|| {
                    ManifestError::new(file, format!("every: {every:?} is not like \"30m\""))
                })?;
                if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&seconds) {
                    return bad(format!(
                        "every must be between {MIN_INTERVAL_SECONDS} seconds and a year"
                    ));
                }
                When::Every(seconds)
            }
            _ => return bad("exactly one of cron and every".into()),
        };
        let gap = match &when {
            When::Every(seconds) => *seconds,
            When::Cron(cron) => cron.shortest_gap(),
        };
        if raw.jitter_seconds > gap {
            return bad(format!(
                "jitter_seconds ({}) is larger than the interval ({gap} seconds)",
                raw.jitter_seconds
            ));
        }
        let action = match raw.action {
            RawAction::LisaHeartbeat { task } => ScheduleAction::Heartbeat { task },
            RawAction::LisaPrompt { prompt } => ScheduleAction::Prompt { prompt },
        };
        Ok(Self {
            name: raw.name,
            enabled: raw.enabled,
            when,
            jitter_seconds: raw.jitter_seconds,
            skip_if_running: raw.skip_if_running,
            action,
            budget: raw.budget,
        })
    }

    /// The first time it fires strictly after `after` (before jitter);
    /// `None` for a cron that never fires again.
    #[must_use]
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match &self.when {
            When::Cron(cron) => cron.next_after(after),
            When::Every(seconds) => {
                let step = i64::try_from(*seconds).ok()?;
                let now = after.timestamp();
                let next = (now.div_euclid(step) + 1).checked_mul(step)?;
                DateTime::from_timestamp(next, 0)
            }
        }
    }
}

/// `30s`, `45m`, `2h`, `1d`: one number and one unit.
fn interval(text: &str) -> Option<u64> {
    let unit = text.chars().last()?;
    let number: u64 = text[..text.len() - unit.len_utf8()].parse().ok()?;
    let scale = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return None,
    };
    number.checked_mul(scale)
}

/// A five-field cron (minute, hour, day of month, month, day of week),
/// in UTC: `*`, a number, a range `a-b`, a step `*/n` or `a-b/n`, and
/// lists of these. Days of week are 0–6 (Sunday 0; 7 also means Sunday).
/// No names. As in cron, when both day fields are restricted a day
/// matches either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    days: BTreeSet<u32>,
    months: BTreeSet<u32>,
    weekdays: BTreeSet<u32>,
    any_day: bool,
    any_weekday: bool,
}

impl Cron {
    /// # Errors
    /// What is wrong with the expression.
    pub fn parse(text: &str) -> Result<Self, String> {
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields[..] else {
            return Err(format!("{text:?} does not have five fields"));
        };
        let mut weekdays = field(weekday, 0, 7, "day of week")?;
        if weekdays.remove(&7) {
            weekdays.insert(0);
        }
        Ok(Self {
            minutes: field(minute, 0, 59, "minute")?,
            hours: field(hour, 0, 23, "hour")?,
            days: field(day, 1, 31, "day of month")?,
            months: field(month, 1, 12, "month")?,
            weekdays,
            any_day: day == "*",
            any_weekday: weekday == "*",
        })
    }

    fn day_matches(&self, date: NaiveDate) -> bool {
        let day = self.days.contains(&date.day());
        let weekday = self
            .weekdays
            .contains(&date.weekday().num_days_from_sunday());
        match (self.any_day, self.any_weekday) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        }
    }

    /// The first matching minute strictly after `after`, looking up to
    /// eight years ahead (a 29 February on a given weekday comes back
    /// within 28 years, but such a schedule is not worth running).
    #[must_use]
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let start = after.with_second(0)?.with_nanosecond(0)? + TimeDelta::minutes(1);
        let mut date = start.date_naive();
        for _ in 0..(8 * 366) {
            if self.months.contains(&date.month()) && self.day_matches(date) {
                let from = if date == start.date_naive() {
                    (start.hour(), start.minute())
                } else {
                    (0, 0)
                };
                for &hour in self.hours.range(from.0..) {
                    let first = if hour == from.0 { from.1 } else { 0 };
                    if let Some(&minute) = self.minutes.range(first..).next() {
                        return date.and_hms_opt(hour, minute, 0).map(|t| t.and_utc());
                    }
                }
            }
            date = date.succ_opt()?;
        }
        None
    }

    /// The shortest gap between two consecutive runs, over the runs of
    /// four years from 2000 (a bounded sample: enough for every pattern
    /// of minutes, hours, days and weekdays); a year if it fires once.
    #[must_use]
    pub fn shortest_gap(&self) -> u64 {
        let mut at = DateTime::from_timestamp(946_684_800, 0).unwrap_or_default();
        let end = at + TimeDelta::days(4 * 366);
        let mut shortest = MAX_INTERVAL_SECONDS;
        let mut previous: Option<DateTime<Utc>> = None;
        for _ in 0..200_000 {
            let Some(next) = self.next_after(at) else {
                break;
            };
            if next > end {
                break;
            }
            if let Some(p) = previous {
                let gap = u64::try_from((next - p).num_seconds()).unwrap_or(0);
                shortest = shortest.min(gap);
                if shortest == MIN_INTERVAL_SECONDS {
                    break;
                }
            }
            previous = Some(next);
            at = next;
        }
        shortest
    }
}

/// One cron field: `*`, numbers, ranges, steps, lists, within `lo..=hi`.
fn field(text: &str, lo: u32, hi: u32, what: &str) -> Result<BTreeSet<u32>, String> {
    let mut out = BTreeSet::new();
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (
                range,
                step.parse::<u32>()
                    .ok()
                    .filter(|s| *s > 0)
                    .ok_or_else(|| format!("{what}: bad step in {part:?}"))?,
            ),
            None => (part, 1),
        };
        let number = |s: &str| {
            s.parse::<u32>()
                .ok()
                .filter(|n| (lo..=hi).contains(n))
                .ok_or_else(|| format!("{what}: {s:?} is not in {lo}–{hi}"))
        };
        let (from, to) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (number(a)?, number(b)?);
            if a > b {
                return Err(format!("{what}: {range:?} runs backwards"));
            }
            (a, b)
        } else {
            let n = number(range)?;
            // `5/10` means from 5 to the end, every 10.
            (n, if part.contains('/') { hi } else { n })
        };
        out.extend((from..=to).step_by(step as usize));
    }
    if out.is_empty() {
        return Err(format!("{what}: {text:?} matches nothing"));
    }
    Ok(out)
}
