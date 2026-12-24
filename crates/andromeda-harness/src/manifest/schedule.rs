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
//! requests = 20               # requests, tokens_in, tokens_out, cost_usd_micros, wall_seconds
//! ```
//!
//! Refused when loaded (#297 review), never skipped at each trigger:
//! unknown keys, at the top or in `[action]` (an `origin` among them: runs
//! are always `Heartbeat`), a `[budget]` dimension nothing counts for a
//! run (`uses`, `cpu_seconds`, `egress_bytes`),
//! both or neither of `cron` and `every`, an `every` below
//! [`MIN_INTERVAL_SECONDS`] (a cron cannot fire more often than once a
//! minute either), a jitter larger than the interval (for a cron, the
//! shortest gap between two of its runs), a cron that never runs (a 31
//! February), and a name that is not the file's.
//! T11-12's checks of the task name and the prompt
//! (`andromeda_lisa::schedule::validate`, on
//! [`ScheduleManifest::lisa_action`]) come after, by whoever loads one: the
//! scheduler, and the validation of a change (T08 §4.7).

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
    /// On top of the session's budget (T04 §4.7): `requests`, `tokens_in`,
    /// `tokens_out` and `cost_usd_micros` (F05 §3.3), counted on the run's
    /// token, and `wall_seconds`, the run's wall time. No other dimension
    /// is set (see [`ScheduleManifest::parse`]).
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
        if let Some(budget) = &raw.budget {
            run_budget(file, budget)?;
        }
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

    /// T11-12's view of the action.
    #[must_use]
    pub fn lisa_action(&self) -> andromeda_lisa::schedule::Action<'_> {
        use andromeda_lisa::schedule::Action;
        match &self.action {
            ScheduleAction::Heartbeat { task } => Action::Heartbeat {
                task: task.as_deref(),
            },
            ScheduleAction::Prompt { prompt } => Action::Prompt {
                schedule: self.name.as_str(),
                prompt,
            },
        }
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

/// The longest a scheduled run's `[budget] wall_seconds` may be: the
/// privileged helper's limit for one process (T06 `ExecLimits`).
pub const MAX_RUN_WALL_SECONDS: u64 = 14_400;

/// A run's `[budget]` may limit what the gateway counts on its token
/// (F05 §3.3) and its wall time; `uses`, `cpu_seconds` and `egress_bytes`
/// are refused, so a limit is never accepted and then not applied.
fn run_budget(file: &str, budget: &Budget) -> Result<(), ManifestError> {
    // Every dimension named: one added to `Budget` is decided here first.
    let Budget {
        uses,
        cpu_seconds,
        egress_bytes,
        requests: _,
        tokens_in: _,
        tokens_out: _,
        cost_usd_micros: _,
        wall_seconds,
    } = budget;
    // The run's wall-time cap (F05 §3.3), within what the helper accepts
    // for one process; not a session total, and 0 is no cap at all.
    if let Some(w) = wall_seconds
        && !(1..=MAX_RUN_WALL_SECONDS).contains(w)
    {
        return Err(ManifestError::new(
            file,
            format!(
                "budget.wall_seconds: a run's wall time is 1 to {MAX_RUN_WALL_SECONDS} seconds, not {w}"
            ),
        ));
    }
    for (key, limit) in [
        ("uses", uses),
        ("cpu_seconds", cpu_seconds),
        ("egress_bytes", egress_bytes),
    ] {
        if limit.is_some() {
            return Err(ManifestError::new(
                file,
                format!(
                    "budget.{key}: nothing counts it for a scheduled run; [budget] takes \
                     requests, tokens_in, tokens_out, cost_usd_micros and wall_seconds"
                ),
            ));
        }
    }
    Ok(())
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
/// No names.
///
/// When both day fields are restricted a day matches either; when one is
/// not, the other alone decides. A day field is unrestricted only when it
/// is exactly `*`: `*/2` is restricted. Vixie cron differs here: it counts
/// any field starting with `*` as unrestricted, so `0 0 */2 * 1` there
/// runs on odd days that are Mondays, and here on odd days and on Mondays.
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

    /// The shortest gap between two consecutive runs, at most a year.
    ///
    /// The minutes and hours are the same on every matching day, so it is
    /// the smaller of the shortest gap within a day and the shortest from
    /// the last run of one matching day to the first of the next. Matching
    /// days repeat every 400 years (146,097 days, a whole number of
    /// weeks), so one cycle, scanned day by day, holds every gap between
    /// them; a shorter sample can miss one (`0 0 29 2 6` first runs a day
    /// apart on Saturday 28 and Sunday 29 February 2004).
    #[must_use]
    pub fn shortest_gap(&self) -> u64 {
        let times: Vec<u64> = self
            .hours
            .iter()
            .flat_map(|h| {
                self.minutes
                    .iter()
                    .map(move |m| u64::from(h * 3600 + m * 60))
            })
            .collect();
        let (Some(&first), Some(&last)) = (times.first(), times.last()) else {
            return MAX_INTERVAL_SECONDS;
        };
        let mut shortest = times
            .windows(2)
            .map(|w| w[1] - w[0])
            .min()
            .unwrap_or(MAX_INTERVAL_SECONDS);
        if shortest == MIN_INTERVAL_SECONDS {
            return shortest;
        }
        let mut date = NaiveDate::from_ymd_opt(2000, 1, 1).unwrap_or_default();
        let (mut first_day, mut previous_day, mut days_apart) = (None, None, u64::MAX);
        for day in 0..CYCLE_DAYS {
            if self.months.contains(&date.month()) && self.day_matches(date) {
                if let Some(previous) = previous_day {
                    days_apart = days_apart.min(day - previous);
                }
                first_day.get_or_insert(day);
                previous_day = Some(day);
                if days_apart == 1 {
                    break;
                }
            }
            let Some(next) = date.succ_opt() else { break };
            date = next;
        }
        if let (Some(first_day), Some(last_day)) = (first_day, previous_day) {
            if days_apart > 1 {
                // The whole cycle was scanned: from its last matching day
                // to the next cycle's first.
                days_apart = days_apart.min(first_day + CYCLE_DAYS - last_day);
            }
            let between = days_apart.saturating_mul(86_400) - (last - first);
            shortest = shortest.min(between);
        }
        shortest
    }
}

/// The Gregorian calendar repeats, weekdays included, every 400 years.
const CYCLE_DAYS: u64 = 146_097;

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
