//! `andromeda doctor --footprint` (F06 §3.10, T10-14): the CI footprint
//! gate's groups, measures and budgets (T17 §4.5), judged inside the
//! machine.
//!
//! - Budgets: `budgets.toml` as the image ships it (`Paths::
//!   footprint_budgets`), or `--budgets <PATH>`; `[idle.<profile>]`,
//!   `[limits]`, `[startup] <form>_<profile>_seconds` and, when present,
//!   `[latency] authorize_p99_ms` (02 §10's 5 ms; T17's file does not carry
//!   it yet, and without it the item is skipped).
//! - Idle first: up for at least `settle_seconds`, no `tool` process
//!   (`GET /v2/services`), no `model.request` in the last 60 s (`GET
//!   /v2/audit`). Not idle: one sample, its values for reference, the items
//!   that need idle skipped. Changes being applied are not visible to the
//!   CLI yet (T08).
//! - Sampling, every `interval_seconds` over `window_seconds`: as root in a
//!   container, `andromeda-env`'s shared `footprint::sample` of the
//!   container's cgroup (PSS by account, working set, CPU), the one the CI
//!   gate uses; otherwise `GET /v2/services` (its group memory is not PSS:
//!   the PSS items are skipped, "needs root"; the working set and CPU are
//!   judged). The VM form's PSS (`base` from `MemTotal − MemAvailable`) is
//!   not measured yet. PSS and working set take the window's maximum, CPU
//!   its average.
//! - Authorization p99: `latency.since_start.authorize`, skipped under 100
//!   samples. Startup: lisa's `ready_at` − andromedad's `started_at`,
//!   skipped when lisa started well after andromedad (it restarted, and its
//!   first `ready_at` is gone).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::doctor::Status;
use crate::client::http::with_query;
use crate::client::{Client, Method};
use crate::messages::{DoctorMsg, FootprintItem, FootprintNote, Msg, bytes};
use crate::output::{Output, sanitize_line};

/// As root, in a container: its cgroup (the cgroup namespace's root), the
/// processes, the accounts.
const CGROUP: &str = "/sys/fs/cgroup";
const PROCFS: &str = "/proc";
const PASSWD: &str = "/etc/passwd";
/// Fewer authorizations than this give no p99 worth judging.
const MIN_AUTHORIZE_SAMPLES: u64 = 100;
/// A model request this recent means not idle.
const QUIET_SECONDS: i64 = 60;

/// An integer or a float in TOML.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
enum Num {
    Int(u64),
    Float(f64),
}

impl Num {
    #[allow(clippy::cast_precision_loss)] // Budgets are small.
    fn get(self) -> f64 {
        match self {
            Self::Int(value) => value as f64,
            Self::Float(value) => value,
        }
    }
}

/// The parts of T17's `budgets.toml` this check reads.
#[derive(Debug, Deserialize)]
struct Budgets {
    schema: u64,
    #[serde(default)]
    calibrated: bool,
    limits: Limits,
    idle: BTreeMap<String, Idle>,
    #[serde(default)]
    startup: BTreeMap<String, Num>,
    #[serde(default)]
    latency: Latency,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    cpus: Num,
    memory_bytes: u64,
    /// The CI gate's; not judged here.
    #[serde(default, rename = "swap_bytes")]
    _swap_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Idle {
    settle_seconds: u64,
    window_seconds: u64,
    interval_seconds: u64,
    cpu_percent_of_one_core: Num,
    working_set_bytes: u64,
    groups: Vec<Group>,
    /// The CI job's warning-only thresholds (`[idle.<profile>.watch]`, T17
    /// #391, read by `measure-daemon.py`): never a failure, and not judged
    /// here.
    #[serde(default, rename = "watch")]
    _watch: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: String,
    pss_bytes: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Latency {
    authorize_p99_ms: Option<Num>,
}

impl Budgets {
    /// # Errors
    /// The file cannot be read or parsed.
    fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
        let budgets: Self = toml::from_str(&text).map_err(|error| error.message().to_owned())?;
        budgets.check()?;
        Ok(budgets)
    }

    /// Schema 1, and every budget a finite, non-negative number: `NaN`
    /// would make `measured > budget` always false (#285 review).
    fn check(&self) -> Result<(), String> {
        if self.schema != 1 {
            return Err(format!("schema {} is not 1", self.schema));
        }
        let mut numbers = vec![("limits.cpus", self.limits.cpus)];
        for (profile, idle) in &self.idle {
            numbers.push((profile.as_str(), idle.cpu_percent_of_one_core));
            // A window is several samples: one would judge a moment.
            if idle.window_seconds < idle.interval_seconds.max(1) * 2 {
                return Err(format!(
                    "idle.{profile}: window_seconds {} is shorter than two samples",
                    idle.window_seconds
                ));
            }
        }
        numbers.extend(
            self.startup
                .iter()
                .map(|(key, value)| (key.as_str(), *value)),
        );
        if let Some(p99) = self.latency.authorize_p99_ms {
            numbers.push(("latency.authorize_p99_ms", p99));
        }
        match numbers
            .iter()
            .find(|(_, value)| !value.get().is_finite() || value.get() < 0.0)
        {
            Some((name, value)) => Err(format!(
                "{name} = {} is not a finite, non-negative number",
                value.get()
            )),
            None => Ok(()),
        }
    }
}

/// One sample.
#[derive(Debug, Clone, Default)]
struct Point {
    /// Since the first sample.
    at: Duration,
    /// PSS by group, when measured (root, container).
    pss: Option<BTreeMap<String, u64>>,
    working_set: Option<u64>,
    /// CPU time used so far, all groups.
    cpu_usec: Option<u64>,
}

/// A window's result: the maximum PSS and working set, the average CPU.
#[derive(Debug, Clone, Default, PartialEq)]
struct Measured {
    pss: Option<BTreeMap<String, u64>>,
    working_set: Option<u64>,
    /// Percent of one core.
    cpu_percent: Option<f64>,
}

/// The window's maximum and average (T17 §4.5's way).
#[allow(clippy::cast_precision_loss)] // Display values.
fn summarize(points: &[Point]) -> Measured {
    let pss = if !points.is_empty() && points.iter().all(|point| point.pss.is_some()) {
        let mut max: BTreeMap<String, u64> = BTreeMap::new();
        for groups in points.iter().filter_map(|point| point.pss.as_ref()) {
            for (group, value) in groups {
                let entry = max.entry(group.clone()).or_default();
                *entry = (*entry).max(*value);
            }
        }
        Some(max)
    } else {
        None
    };
    let working_set = points.iter().filter_map(|point| point.working_set).max();
    let timed: Vec<(Duration, u64)> = points
        .iter()
        .filter_map(|point| point.cpu_usec.map(|usec| (point.at, usec)))
        .collect();
    let cpu_percent = match (timed.first(), timed.last()) {
        // A total that went down (a process of a per-process group
        // exited) is not a measurement, never 0 % (#285 review).
        (Some((first_at, first)), Some((last_at, last))) if last_at > first_at && last >= first => {
            let elapsed = last_at.saturating_sub(*first_at).as_micros() as f64;
            Some(last.saturating_sub(*first) as f64 / elapsed * 100.0)
        }
        _ => None,
    };
    Measured {
        pss,
        working_set,
        cpu_percent,
    }
}

/// Whether the machine is idle (F06 §3.10 step 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Idleness {
    Idle,
    /// Up for less than `settle_seconds`.
    Settling,
    /// A tool process, or a recent model request.
    Busy,
    /// Not every signal could be read.
    Unknown,
}

impl Idleness {
    /// Why the items that need idle are skipped: anything but a known
    /// idle (ADR 0007: unknown is never a pass, #285 review).
    fn waits(self) -> Option<FootprintNote> {
        match self {
            Self::Idle => None,
            Self::Unknown => Some(FootprintNote::IdleUnknown),
            Self::Settling => Some(FootprintNote::Settling),
            Self::Busy => Some(FootprintNote::NotIdle),
        }
    }

    fn json(self) -> Value {
        match self {
            Self::Idle => json!(true),
            Self::Settling | Self::Busy => json!(false),
            Self::Unknown => Value::Null,
        }
    }
}

/// What else the check knows, besides the samples.
#[derive(Debug, Clone)]
struct Facts {
    idle: Idleness,
    /// Why there is no PSS, when there is none.
    no_pss: Option<FootprintNote>,
    /// `latency.since_start.authorize`: count and p99.
    authorize: Option<(u64, f64)>,
    /// Startup in seconds, or why it is not known.
    startup: Result<f64, FootprintNote>,
    /// The machine's memory limit (`limits.memory_limit_bytes`), when told.
    machine_memory: Option<u64>,
}

/// One judged item.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Item {
    pub(crate) what: FootprintItem,
    pub(crate) measured: Option<f64>,
    pub(crate) budget: Option<f64>,
    /// The budget is an equality (`= 0`), not a ceiling.
    pub(crate) exact: bool,
    pub(crate) status: Status,
    pub(crate) note: Option<FootprintNote>,
}

impl Item {
    /// Judged against `budget`, unless `skip` says why not.
    fn judged(
        item: FootprintItem,
        measured: Option<f64>,
        budget: Option<f64>,
        skip: Option<FootprintNote>,
        note: Option<FootprintNote>,
    ) -> Self {
        let exact = budget == Some(0.0);
        let (status, note) = match (skip, measured, budget) {
            (Some(why), ..) => (Status::Skip, Some(why)),
            (None, None, _) => (Status::Skip, Some(FootprintNote::NotReported)),
            (None, _, None) => (Status::Skip, Some(FootprintNote::NoBudget)),
            (None, Some(measured), Some(budget)) => {
                let over = if exact {
                    measured > 0.0
                } else {
                    measured > budget
                };
                (if over { Status::Fail } else { Status::Pass }, note)
            }
        };
        Self {
            what: item,
            measured,
            budget,
            exact,
            status,
            note,
        }
    }

    /// How exactly the measured value and the budget are shown: as
    /// rounded as they can be while two values that differ also read
    /// differently, so a judgement never reads "1.00% ≤ 1.00% ✘" (#285
    /// review).
    fn precision(&self) -> Precision {
        let (Some(measured), Some(budget)) = (self.measured, self.budget) else {
            return Precision::Rounded(2);
        };
        if (measured - budget).abs() < f64::EPSILON {
            return Precision::Rounded(2);
        }
        let unit = self.what.unit();
        if unit == "bytes" {
            return if shown(unit, measured, Precision::Rounded(2))
                == shown(unit, budget, Precision::Rounded(2))
            {
                Precision::Exact
            } else {
                Precision::Rounded(2)
            };
        }
        (2..=9)
            .map(Precision::Rounded)
            .find(|precision| shown(unit, measured, *precision) != shown(unit, budget, *precision))
            .unwrap_or(Precision::Exact)
    }

    /// The measured value as shown.
    pub(crate) fn shown_measured(&self) -> String {
        let precision = self.precision();
        self.measured.map_or_else(
            || "—".to_owned(),
            |value| shown(self.what.unit(), value, precision),
        )
    }

    /// The budget as shown: `≤ 50.0 MiB`, `= 0`.
    pub(crate) fn shown_budget(&self) -> String {
        match self.budget {
            None => "—".to_owned(),
            Some(_) if self.exact => "= 0".to_owned(),
            Some(budget) => format!("≤ {}", shown(self.what.unit(), budget, self.precision())),
        }
    }

    /// The JSON values are the ones judged, not rounded.
    pub(crate) fn json(&self) -> Value {
        let number = |value: Option<f64>| match (self.what.unit(), value) {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            ("bytes", Some(value)) => json!(value as u64),
            (_, Some(value)) => json!(value),
            (_, None) => Value::Null,
        };
        json!({
            "name": self.what.name(),
            "measured": number(self.measured),
            "budget": number(self.budget),
            "unit": self.what.unit(),
            "status": self.status,
            "note": self.note.as_ref().map(FootprintNote::code),
        })
    }
}

/// How a value is shown: rounded to so many decimals (bytes: in their
/// unit), or exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Precision {
    Rounded(usize),
    Exact,
}

/// `value` in `unit`, for a person.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn shown(unit: &str, value: f64, precision: Precision) -> String {
    match (unit, precision) {
        ("bytes", _) if value == 0.0 => "0".to_owned(),
        ("bytes", Precision::Exact) => format!("{} B", value as u64),
        ("bytes", Precision::Rounded(_)) => bytes(value as u64),
        ("percent", Precision::Rounded(digits)) => format!("{value:.digits$}%"),
        ("percent", Precision::Exact) => format!("{value}%"),
        ("ms", Precision::Rounded(digits)) => format!("{value:.digits$} ms"),
        ("ms", Precision::Exact) => format!("{value} ms"),
        (_, Precision::Rounded(digits)) => format!("{value:.digits$} s"),
        (_, Precision::Exact) => format!("{value} s"),
    }
}

/// Every item, judged (F06 §3.10 step 3).
#[allow(clippy::cast_precision_loss)] // Byte counts as display values.
fn judge(
    budgets: &Budgets,
    idle: &Idle,
    form: &str,
    profile: &str,
    measured: &Measured,
    facts: &Facts,
) -> Vec<Item> {
    let waits = facts.idle.waits();
    let mut items = Vec::new();
    for group in &idle.groups {
        let value = measured
            .pss
            .as_ref()
            .and_then(|pss| pss.get(&group.name))
            .map(|value| *value as f64);
        items.push(Item::judged(
            FootprintItem::Pss(group.name.clone()),
            value,
            Some(group.pss_bytes as f64),
            facts.no_pss.clone().or_else(|| waits.clone()),
            None,
        ));
    }
    // The machine's own limit (F06 §3.10), not the budget's: a container
    // limited to 2 GiB must not show 5.7 GiB left (#285 review).
    let headroom = measured
        .working_set
        .zip(facts.machine_memory)
        .map(|(set, limit)| FootprintNote::Headroom {
            bytes: limit.saturating_sub(set),
        });
    items.push(Item::judged(
        FootprintItem::WorkingSet,
        measured.working_set.map(|set| set as f64),
        Some(idle.working_set_bytes as f64),
        waits.clone(),
        headroom,
    ));
    items.push(Item::judged(
        FootprintItem::IdleCpu,
        measured.cpu_percent,
        Some(idle.cpu_percent_of_one_core.get()),
        waits,
        None,
    ));
    let authorize_budget = budgets.latency.authorize_p99_ms.map(Num::get);
    items.push(match facts.authorize {
        Some((count, _)) if count < MIN_AUTHORIZE_SAMPLES => Item::judged(
            FootprintItem::AuthorizeP99,
            facts.authorize.map(|(_, p99)| p99),
            authorize_budget,
            Some(FootprintNote::FewSamples { count }),
            None,
        ),
        _ => Item::judged(
            FootprintItem::AuthorizeP99,
            facts.authorize.map(|(_, p99)| p99),
            authorize_budget,
            None,
            facts
                .authorize
                .map(|(count, _)| FootprintNote::Samples { count }),
        ),
    });
    let startup_budget = budgets
        .startup
        .get(&format!("{form}_{profile}_seconds"))
        .map(|budget| budget.get());
    items.push(match &facts.startup {
        Ok(seconds) => Item::judged(
            FootprintItem::Startup,
            Some(*seconds),
            startup_budget,
            None,
            Some(FootprintNote::ExcludesRuntime),
        ),
        Err(why) => Item::judged(
            FootprintItem::Startup,
            None,
            startup_budget,
            Some(why.clone()),
            None,
        ),
    });
    items
}

/// Startup from health and services: lisa's `ready_at` − andromedad's
/// `started_at`.
fn startup(health: &Value, services: Option<&Value>, budget: f64) -> Result<f64, FootprintNote> {
    let time = |value: &Value| {
        value
            .as_str()
            .and_then(|text| text.parse::<DateTime<Utc>>().ok())
    };
    let daemon = time(&health["started_at"]).ok_or(FootprintNote::NotReported)?;
    let lisa = services
        .and_then(|body| body["services"].as_array())
        .and_then(|list| list.iter().find(|service| service["name"] == "lisa"))
        .ok_or(FootprintNote::NotReported)?;
    let (Some(started), Some(ready)) = (time(&lisa["started_at"]), time(&lisa["ready_at"])) else {
        return Err(FootprintNote::NotReported);
    };
    // Started well after andromedad: a restart, whose `ready_at` is not
    // the first.
    #[allow(clippy::cast_precision_loss)]
    let late = (started - daemon).num_milliseconds() as f64 / 1000.0;
    if late > budget.max(1.0) {
        return Err(FootprintNote::Restarted);
    }
    #[allow(clippy::cast_precision_loss)]
    Ok((ready - daemon).num_milliseconds() as f64 / 1000.0)
}

/// One sample from `GET /v2/services`: the working set and CPU, no PSS.
fn services_point(services: &Value, at: Duration) -> Point {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    // Every group's, or none: a missing one would read as idle (#285).
    let cpu_usec = services["groups"]
        .as_array()
        .filter(|groups| !groups.is_empty())
        .and_then(|groups| {
            groups
                .iter()
                .map(|group| group["cpu_seconds"].as_f64())
                .collect::<Option<Vec<f64>>>()
        })
        .map(|seconds| {
            seconds
                .iter()
                .map(|seconds| (seconds * 1_000_000.0) as u64)
                .sum()
        });
    Point {
        at,
        pss: None,
        working_set: services["limits"]["working_set_bytes"].as_u64(),
        cpu_usec,
    }
}

/// The result of the whole check.
pub(crate) struct Footprint {
    pub(crate) profile: String,
    pub(crate) form: String,
    pub(crate) cpus: f64,
    pub(crate) memory_bytes: u64,
    /// The machine's own limit (`GET /v2/services`), when told.
    pub(crate) machine_memory: Option<u64>,
    idle: Idleness,
    pub(crate) window_seconds: u64,
    pub(crate) calibrated: bool,
    pub(crate) items: Vec<Item>,
}

impl Footprint {
    pub(crate) fn json(&self) -> Value {
        json!({
            "profile": self.profile,
            "form": self.form,
            "machine_memory_bytes": self.machine_memory,
            "idle": self.idle.json(),
            "window_seconds": self.window_seconds,
            "calibrated": self.calibrated,
            "items": self.items.iter().map(Item::json).collect::<Vec<_>>(),
        })
    }

    pub(crate) fn header(&self) -> DoctorMsg {
        DoctorMsg::FootprintHeader {
            profile: self.profile.clone(),
            form: self.form.clone(),
            cpus: self.cpus,
            memory: bytes(self.memory_bytes),
            machine: self.machine_memory.map(bytes),
            idle: match self.idle {
                Idleness::Idle => Some(true),
                Idleness::Settling | Idleness::Busy => Some(false),
                Idleness::Unknown => None,
            },
            window_seconds: self.window_seconds,
            calibrated: self.calibrated,
        }
    }
}

/// Whether the machine is idle, as far as andromedad tells.
/// Idle only when every signal says so: up for `settle` seconds, no `tool`
/// process, no model request in the last minute. One that cannot be read
/// makes it unknown, never idle (#285 review).
fn idleness(client: &Client, health: &Value, services: Option<&Value>, settle: u64) -> Idleness {
    let uptime = health["uptime_seconds"].as_u64();
    if uptime.is_some_and(|uptime| uptime < settle) {
        return Idleness::Settling;
    }
    let tools = services.and_then(tool_processes);
    let requests = model_requests_since(client, Utc::now());
    match (uptime, tools, requests) {
        (_, Some(tools), _) if tools > 0 => Idleness::Busy,
        (_, _, Some(requests)) if requests > 0 => Idleness::Busy,
        (Some(_), Some(_), Some(_)) => Idleness::Idle,
        _ => Idleness::Unknown,
    }
}

/// How many `model.request` records the audit log has from
/// [`QUIET_SECONDS`] before `from` on (at most 1); `None` when it cannot be
/// read.
fn model_requests_since(client: &Client, from: DateTime<Utc>) -> Option<usize> {
    let since = (from - chrono::TimeDelta::seconds(QUIET_SECONDS))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let path = with_query(
        "/v2/audit",
        &[
            ("kind", Some("model.request")),
            ("since", Some(since.as_str())),
            ("limit", Some("1")),
        ],
    );
    client
        .send(Method::Get, &path, None)
        .ok()
        .and_then(|answer| answer["records"].as_array().map(Vec::len))
}

/// The `tool` group's process count in a `GET /v2/services` answer.
fn tool_processes(services: &Value) -> Option<u64> {
    services["groups"]
        .as_array()?
        .iter()
        .find(|group| group["group"] == "tool")?["processes"]
        .as_u64()
}

/// What the window's samples said about `tool` processes.
#[derive(Debug, Default)]
struct Tools {
    /// A sample saw one.
    busy: bool,
    /// A sample could not tell.
    unknown: bool,
}

/// Samples every `interval` over `window` seconds (at least once): the
/// container's cgroup when `cgroup` (root, container form), otherwise
/// `GET /v2/services`; and why the cgroup could not be read, if so.
fn sample_window(
    client: &Client,
    cgroup: bool,
    window: u64,
    interval: Duration,
) -> (Vec<Point>, Option<FootprintNote>, Tools) {
    let started = Instant::now();
    let mut points = Vec::new();
    let mut unreadable = None;
    // A tool process during the window makes it busy; a sample that
    // cannot tell makes it unknown, never idle (#285 review).
    let mut tools = Tools::default();
    loop {
        let at = started.elapsed();
        let point = if cgroup {
            match andromeda_env::footprint::sample(
                Path::new(CGROUP),
                Path::new(PROCFS),
                Path::new(PASSWD),
            ) {
                Ok(sample) => Some(Point {
                    at,
                    pss: {
                        // The cgroup's processes, by account: no `tool`
                        // entry is no tool process.
                        tools.busy |= sample
                            .group_pss_bytes
                            .get("tool")
                            .is_some_and(|pss| *pss > 0);
                        Some(sample.group_pss_bytes)
                    },
                    working_set: Some(sample.working_set_bytes),
                    cpu_usec: Some(sample.usage_usec),
                }),
                Err(error) => {
                    unreadable = Some(FootprintNote::Unreadable {
                        error: sanitize_line(&error.to_string()),
                    });
                    None
                }
            }
        } else {
            None
        };
        let point = match point {
            Some(point) => point,
            None => {
                if let Ok(body) = client.send(Method::Get, "/v2/services", None) {
                    match tool_processes(&body) {
                        Some(count) => tools.busy |= count > 0,
                        None => tools.unknown = true,
                    }
                    services_point(&body, at)
                } else {
                    tools.unknown = true;
                    Point {
                        at,
                        ..Point::default()
                    }
                }
            }
        };
        points.push(point);
        if at + interval > Duration::from_secs(window) {
            break;
        }
        std::thread::sleep(interval.saturating_sub(started.elapsed().saturating_sub(at)));
    }
    (points, unreadable, tools)
}

/// Runs the check: budgets from `budgets_path`, facts from andromedad,
/// samples over the window. `Err` when the budgets cannot be read.
pub(crate) fn run(
    output: Output,
    client: &Client,
    health: &Value,
    services: Option<&Value>,
    budgets_path: &Path,
) -> Result<Footprint, String> {
    let budgets = Budgets::load(budgets_path)?;
    let profile = health["image"]["profile"]
        .as_str()
        .map_or_else(|| "cli".to_owned(), sanitize_line);
    let form = health["image"]["form"]
        .as_str()
        .map_or_else(|| "container".to_owned(), sanitize_line);
    let idle = budgets
        .idle
        .get(&profile)
        .ok_or_else(|| format!("no [idle.{profile}] in budgets.toml"))?;
    let idleness = idleness(client, health, services, idle.settle_seconds);
    let root = rustix::process::geteuid().is_root();
    let no_pss = if form != "container" {
        Some(FootprintNote::VmNotMeasured)
    } else if !root {
        Some(FootprintNote::NeedsRoot)
    } else {
        None
    };
    // Not idle: one sample, for reference.
    let window = if idleness.waits().is_some() {
        0
    } else {
        idle.window_seconds
    };
    let interval = Duration::from_secs(idle.interval_seconds.max(1));
    if window > 0 {
        output.note(&Msg::Doctor(DoctorMsg::FootprintSampling {
            seconds: window,
        }));
    }
    let window_started = Utc::now();
    let (points, unreadable, tools) = sample_window(client, no_pss.is_none(), window, interval);
    let idleness = match idleness {
        Idleness::Idle if tools.busy => Idleness::Busy,
        Idleness::Idle if tools.unknown => Idleness::Unknown,
        // A model request during the window (one before it was seen
        // already): asked again from a minute before the window began.
        Idleness::Idle if window > 0 => match model_requests_since(client, window_started) {
            Some(0) => Idleness::Idle,
            Some(_) => Idleness::Busy,
            None => Idleness::Unknown,
        },
        other => other,
    };
    let measured = summarize(&points);
    let authorize = services.and_then(|body| {
        let since_start = &body["latency"]["since_start"]["authorize"];
        Some((
            since_start["count"].as_u64()?,
            since_start["p99_ms"].as_f64()?,
        ))
    });
    let startup_budget = budgets
        .startup
        .get(&format!("{form}_{profile}_seconds"))
        .map_or(5.0, |budget| budget.get());
    let facts = Facts {
        idle: idleness,
        no_pss: no_pss.or(unreadable),
        authorize,
        startup: startup(health, services, startup_budget),
        machine_memory: services.and_then(|body| body["limits"]["memory_limit_bytes"].as_u64()),
    };
    let items = judge(&budgets, idle, &form, &profile, &measured, &facts);
    Ok(Footprint {
        profile,
        form,
        cpus: budgets.limits.cpus.get(),
        memory_bytes: budgets.limits.memory_bytes,
        machine_memory: facts.machine_memory,
        idle: idleness,
        window_seconds: window,
        calibrated: budgets.calibrated,
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGETS: &str = r#"
schema = 1
calibrated = false

[limits]
cpus = 2
memory_bytes = 6442450944

[idle.cli]
settle_seconds = 60
window_seconds = 120
interval_seconds = 5
cpu_percent_of_one_core = 1.0
working_set_bytes = 629145600
groups = [
  { name = "kernel", pss_bytes = 52428800 },
  { name = "tool", pss_bytes = 0 },
]

[startup]
container_cli_seconds = 5

[latency]
authorize_p99_ms = 5
"#;

    fn budgets() -> Budgets {
        toml::from_str(BUDGETS).unwrap()
    }

    fn point(seconds: u64, kernel: u64, set: u64, cpu: u64) -> Point {
        Point {
            at: Duration::from_secs(seconds),
            pss: Some(BTreeMap::from([
                ("kernel".to_owned(), kernel),
                ("tool".to_owned(), 0),
            ])),
            working_set: Some(set),
            cpu_usec: Some(cpu),
        }
    }

    /// T17's file, as shipped, parses (integers where floats could be).
    #[test]
    fn the_shipped_budgets_parse() {
        let text = include_str!("../../../../tests/footprint/budgets.toml");
        let budgets: Budgets = toml::from_str(text).unwrap();
        budgets.check().unwrap();
        assert!(budgets.idle.contains_key("cli"));
        assert!(budgets.startup.contains_key("container_cli_seconds"));
    }

    /// The window's maximum PSS and working set, its average CPU.
    #[test]
    fn a_window_is_its_maximum_and_average() {
        let measured = summarize(&[
            point(0, 30, 100, 0),
            point(5, 40, 300, 25_000),
            point(10, 35, 200, 50_000),
        ]);
        assert_eq!(measured.pss.unwrap()["kernel"], 40);
        assert_eq!(measured.working_set, Some(300));
        // 50 ms of CPU over 10 s: 0.5% of one core.
        assert!((measured.cpu_percent.unwrap() - 0.5).abs() < 1e-9);
        // One sample: no average; a sample without PSS: no PSS.
        let one = summarize(&[point(0, 1, 1, 1)]);
        assert_eq!(one.cpu_percent, None);
        let mut partial = point(5, 1, 1, 1);
        partial.pss = None;
        assert_eq!(summarize(&[point(0, 1, 1, 1), partial]).pss, None);
    }

    fn facts() -> Facts {
        Facts {
            idle: Idleness::Idle,
            no_pss: None,
            authorize: Some((9822, 3.1)),
            startup: Ok(3.4),
            machine_memory: Some(6_442_450_944),
        }
    }

    fn statuses(items: &[Item]) -> Vec<(String, Status)> {
        items
            .iter()
            .map(|item| (item.what.name(), item.status))
            .collect()
    }

    #[test]
    fn within_budget_passes_and_over_fails() {
        let budgets = budgets();
        let idle = &budgets.idle["cli"];
        let within = Measured {
            pss: Some(BTreeMap::from([
                ("kernel".to_owned(), 36 << 20),
                ("tool".to_owned(), 0),
            ])),
            working_set: Some(288 << 20),
            cpu_percent: Some(0.8),
        };
        let items = judge(&budgets, idle, "container", "cli", &within, &facts());
        assert!(
            items.iter().all(|item| item.status == Status::Pass),
            "{items:?}"
        );
        assert_eq!(items[1].shown_budget(), "= 0");
        assert_eq!(items[0].shown_budget(), "≤ 50.0 MiB");
        assert_eq!(
            items[2].note,
            Some(FootprintNote::Headroom {
                bytes: 6_442_450_944 - (288 << 20)
            })
        );

        let over = Measured {
            pss: Some(BTreeMap::from([
                ("kernel".to_owned(), 60 << 20),
                ("tool".to_owned(), 4096),
            ])),
            working_set: Some(700 << 20),
            cpu_percent: Some(1.5),
        };
        let facts = Facts {
            authorize: Some((9822, 7.0)),
            startup: Ok(6.0),
            ..facts()
        };
        let items = judge(&budgets, idle, "container", "cli", &over, &facts);
        assert!(
            items.iter().all(|item| item.status == Status::Fail),
            "{items:?}"
        );
    }

    /// What cannot be judged is skipped, with why; never a pass.
    #[test]
    fn what_cannot_be_judged_is_skipped() {
        let budgets = budgets();
        let idle = &budgets.idle["cli"];
        let services_only = Measured {
            pss: None,
            working_set: Some(288 << 20),
            cpu_percent: Some(0.2),
        };
        let limited = Facts {
            no_pss: Some(FootprintNote::NeedsRoot),
            authorize: Some((12, 1.0)),
            startup: Err(FootprintNote::Restarted),
            ..facts()
        };
        let items = judge(&budgets, idle, "container", "cli", &services_only, &limited);
        assert_eq!(
            statuses(&items),
            [
                ("kernel_pss".to_owned(), Status::Skip),
                ("tool_pss".to_owned(), Status::Skip),
                ("working_set".to_owned(), Status::Pass),
                ("idle_cpu".to_owned(), Status::Pass),
                ("authorize_p99".to_owned(), Status::Skip),
                ("startup".to_owned(), Status::Skip),
            ]
        );
        assert_eq!(items[4].note, Some(FootprintNote::FewSamples { count: 12 }));

        // Not idle: every item that needs idle is skipped, values kept.
        let busy = Facts {
            idle: Idleness::Busy,
            ..Facts {
                no_pss: None,
                ..limited.clone()
            }
        };
        let full = Measured {
            pss: Some(BTreeMap::from([("kernel".to_owned(), 99 << 20)])),
            ..services_only.clone()
        };
        let items = judge(&budgets, idle, "container", "cli", &full, &busy);
        assert_eq!(items[0].status, Status::Skip);
        assert_eq!(items[0].note, Some(FootprintNote::NotIdle));
        assert_eq!(items[0].shown_measured(), "99.0 MiB");
        assert_eq!(items[3].status, Status::Skip);

        // No budget for the authorization p99, or for this form's startup.
        let mut bare = budgets;
        bare.latency.authorize_p99_ms = None;
        let items = judge(
            &bare,
            &bare.idle["cli"],
            "vm",
            "cli",
            &services_only,
            &facts(),
        );
        assert_eq!(items[4].note, Some(FootprintNote::NoBudget));
        assert_eq!(items[5].note, Some(FootprintNote::NoBudget));
    }

    #[test]
    fn startup_is_lisas_first_ready_after_the_daemon() {
        let health = json!({"started_at": "2026-12-03T13:08:02Z"});
        let services = |started: &str, ready: &str| json!({"services": [{"name": "lisa", "started_at": started, "ready_at": ready}]});
        assert_eq!(
            startup(
                &health,
                Some(&services(
                    "2026-12-03T13:08:03Z",
                    "2026-12-03T13:08:05.400Z"
                )),
                5.0
            ),
            Ok(3.4)
        );
        assert_eq!(
            startup(
                &health,
                Some(&services("2026-12-03T14:00:00Z", "2026-12-03T14:00:02Z")),
                5.0
            ),
            Err(FootprintNote::Restarted)
        );
        assert_eq!(startup(&health, None, 5.0), Err(FootprintNote::NotReported));
        assert_eq!(
            startup(&json!({}), Some(&services("x", "y")), 5.0),
            Err(FootprintNote::NotReported)
        );
    }

    #[test]
    fn services_give_the_working_set_and_cpu_without_pss() {
        let body = json!({"groups": [{"group": "kernel", "cpu_seconds": 1.5}, {"group": "tool", "cpu_seconds": 0.5}],
            "limits": {"working_set_bytes": 301_989_888}});
        let point = services_point(&body, Duration::from_secs(5));
        assert_eq!(point.pss, None);
        assert_eq!(point.working_set, Some(301_989_888));
        assert_eq!(point.cpu_usec, Some(2_000_000));
    }

    /// #285 review: a budget file that would turn a check off is refused.
    #[test]
    fn budgets_that_would_turn_a_check_off_are_refused() {
        let with = |from: &str, to: &str| -> Result<Budgets, String> {
            let text = BUDGETS.replacen(from, to, 1);
            let budgets: Budgets =
                toml::from_str(&text).map_err(|error| error.message().to_owned())?;
            budgets.check()?;
            Ok(budgets)
        };
        assert!(with("", "").is_ok());
        for (from, to) in [
            ("schema = 1", "schema = 2"),
            (
                "cpu_percent_of_one_core = 1.0",
                "cpu_percent_of_one_core = nan",
            ),
            ("container_cli_seconds = 5", "container_cli_seconds = -1.0"),
            // One sample is a moment, not a window.
            ("window_seconds = 120", "window_seconds = 0"),
            ("window_seconds = 120", "window_seconds = 5"),
            ("authorize_p99_ms = 5", "authorize_p99_ms = inf"),
            ("settle_seconds = 60\n", ""),
            (
                "settle_seconds = 60",
                "settle_seconds = 60\nsettle_secs = 0",
            ),
            (
                "{ name = \"tool\", pss_bytes = 0 }",
                "{ name = \"tool\", pss_bytes = 0, extra = 1 }",
            ),
        ] {
            assert!(with(from, to).is_err(), "{to}");
        }
    }

    /// A group without its CPU time makes the sample's CPU unknown, never
    /// zero (#285 review).
    #[test]
    fn cpu_is_unknown_when_a_group_lacks_it() {
        let point = services_point(
            &json!({"groups": [{"group": "kernel", "cpu_seconds": 1.5}, {"group": "tool", "cpu_seconds": null}]}),
            Duration::from_secs(0),
        );
        assert_eq!(point.cpu_usec, None);
        let point = services_point(&json!({"groups": []}), Duration::from_secs(0));
        assert_eq!(point.cpu_usec, None);
    }

    /// #285 review: a value over its budget never reads as equal to it,
    /// in any unit; the JSON has the values judged, not rounded.
    #[test]
    fn rounding_never_contradicts_the_verdict() {
        let item = |what: FootprintItem, measured: f64, budget: f64| {
            Item::judged(what, Some(measured), Some(budget), None, None)
        };
        let cpu = item(FootprintItem::IdleCpu, 1.004, 1.0);
        assert_eq!(cpu.status, Status::Fail);
        assert_ne!(cpu.shown_measured(), cpu.shown_budget().replace("≤ ", ""));
        assert_eq!(cpu.shown_measured(), "1.004%");
        assert_eq!(cpu.json()["measured"], 1.004);
        let set = item(FootprintItem::WorkingSet, 629_145_601.0, 629_145_600.0);
        assert_eq!(set.shown_measured(), "629145601 B");
        assert_eq!(set.shown_budget(), "≤ 629145600 B");
        let fine = item(FootprintItem::IdleCpu, 0.5, 1.0);
        assert_eq!(fine.shown_measured(), "0.50%");
    }

    /// A CPU total that went down (a process of a per-process group
    /// exited) is no measurement, never 0 %.
    #[test]
    fn a_cpu_total_that_goes_down_is_unknown() {
        let measured = summarize(&[point(0, 30, 100, 50_000), point(5, 30, 100, 20_000)]);
        assert_eq!(measured.cpu_percent, None);
    }
}
