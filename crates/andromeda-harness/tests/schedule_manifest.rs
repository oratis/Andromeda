//! T04-9: schedule manifests (T04 §4.7) and their cron.

use andromeda_harness::{Cron, ScheduleAction, ScheduleManifest, When};
use chrono::{DateTime, Utc};

fn at(text: &str) -> DateTime<Utc> {
    text.parse().unwrap()
}

const EXAMPLE: &str = r#"schema = 1
name = "heartbeat"
enabled = true
cron = "*/30 * * * *"
jitter_seconds = 60
skip_if_running = true

[action]
kind = "lisa_heartbeat"

[budget]
requests = 20
"#;

fn parse(name: &str, text: &str) -> Result<ScheduleManifest, String> {
    ScheduleManifest::parse(&format!("harness/schedules/{name}.toml"), text)
        .map_err(|e| format!("{} {e}", e.code()))
}

/// T04 §4.7's example, and its `every` and `lisa_prompt` forms.
#[test]
fn the_documented_manifest_parses() {
    let m = parse("heartbeat", EXAMPLE).unwrap();
    assert!(m.enabled && m.skip_if_running);
    assert_eq!(m.jitter_seconds, 60);
    assert_eq!(m.action, ScheduleAction::Heartbeat { task: None });
    assert_eq!(m.budget.unwrap().requests, Some(20));
    assert!(matches!(m.when, When::Cron(_)));
    let m = parse(
        "digest",
        "schema = 1\nname = \"digest\"\nevery = \"6h\"\n[action]\nkind = \"lisa_prompt\"\nprompt = \"Summarize\"\n",
    )
    .unwrap();
    assert_eq!(m.when, When::Every(6 * 3600));
    assert_eq!(
        m.action,
        ScheduleAction::Prompt {
            prompt: "Summarize".into()
        }
    );
    assert!(m.enabled && m.skip_if_running && m.jitter_seconds == 0);
    let m = parse(
        "tasked",
        "schema = 1\nname = \"tasked\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\ntask = \"inbox\"\n",
    )
    .unwrap();
    assert_eq!(
        m.action,
        ScheduleAction::Heartbeat {
            task: Some("inbox".into())
        }
    );
}

/// Refused when loaded (#297 review), never skipped at each trigger.
#[test]
fn what_cannot_run_is_refused_when_loaded() {
    let head = "schema = 1\nname = \"s\"\n";
    let action = "[action]\nkind = \"lisa_heartbeat\"\n";
    let refused = |body: &str| parse("s", &format!("{head}{body}{action}")).unwrap_err();
    // An origin: runs are always Heartbeat (T11 §4.3).
    assert!(refused("every = \"1h\"\norigin = \"task\"\n").contains("manifest_invalid"));
    assert!(refused("cron = \"0 * * * *\"\nevery = \"1h\"\n").contains("exactly one"));
    assert!(refused("").contains("exactly one"));
    for every in ["0s", "59s", "0m", "367d"] {
        assert!(
            refused(&format!("every = \"{every}\"\n")).contains("between"),
            "{every}"
        );
    }
    for every in ["30x", "m", "1.5h", "-1m", "1h30m"] {
        assert!(
            refused(&format!("every = \"{every}\"\n")).contains("not like"),
            "{every}"
        );
    }
    assert!(refused("every = \"1m\"\njitter_seconds = 61\n").contains("jitter"));
    assert!(
        parse(
            "s",
            &format!("{head}every = \"1m\"\njitter_seconds = 60\n{action}")
        )
        .is_ok()
    );
    // A cron's interval is its shortest gap.
    assert!(refused("cron = \"*/5 * * * *\"\njitter_seconds = 301\n").contains("jitter"));
    assert!(
        parse(
            "s",
            &format!("{head}cron = \"*/5 * * * *\"\njitter_seconds = 300\n{action}")
        )
        .is_ok()
    );
    assert!(refused("cron = \"0,1 * * * *\"\njitter_seconds = 61\n").contains("jitter"));
    for cron in [
        "* * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "5-1 * * * *",
        "*/0 * * * *",
        "* * * * MON",
        "0 0 31 2 *",
    ] {
        assert!(
            refused(&format!("cron = \"{cron}\"\n")).contains("cron"),
            "{cron}"
        );
    }
    assert!(
        parse("t", &format!("{head}every = \"1h\"\n{action}"))
            .unwrap_err()
            .starts_with("reference_invalid")
    );
    assert!(
        parse(
            "s",
            "schema = 2\nname = \"s\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n"
        )
        .is_err()
    );
    assert!(refused("every = \"1h\"\n[x]\n").contains("manifest_invalid"));
    assert!(
        parse(
            "s",
            "schema = 1\nname = \"s\"\nevery = \"1h\"\n[action]\nkind = \"exec\"\n"
        )
        .is_err(),
        "no exec action (T04 §4.7)"
    );
}

/// The next run: strictly after the time given, in UTC; `every` counts
/// from the epoch, so a restart does not shift it.
#[test]
fn runs_come_at_the_right_minute() {
    let next = |cron: &str, after: &str| Cron::parse(cron).unwrap().next_after(at(after));
    assert_eq!(
        next("*/30 * * * *", "2026-12-06T10:07:30Z"),
        Some(at("2026-12-06T10:30:00Z"))
    );
    assert_eq!(
        next("*/30 * * * *", "2026-12-06T10:30:00Z"),
        Some(at("2026-12-06T11:00:00Z")),
        "strictly after"
    );
    assert_eq!(
        next("*/30 * * * *", "2026-12-31T23:59:00Z"),
        Some(at("2027-01-01T00:00:00Z"))
    );
    // 2026-12-06 is a Sunday: the next Monday at 09:00.
    assert_eq!(
        next("0 9 * * 1", "2026-12-06T12:00:00Z"),
        Some(at("2026-12-07T09:00:00Z"))
    );
    assert_eq!(
        next("0 9 * * 7", "2026-12-06T08:00:00Z"),
        Some(at("2026-12-06T09:00:00Z")),
        "7 is Sunday"
    );
    // Both day fields restricted: either matches (the 13th, or a Friday).
    assert_eq!(
        next("0 0 13 * 5", "2026-12-06T00:00:00Z"),
        Some(at("2026-12-11T00:00:00Z"))
    );
    assert_eq!(
        next("0 0 29 2 *", "2026-03-01T00:00:00Z"),
        Some(at("2028-02-29T00:00:00Z"))
    );
    assert_eq!(
        next("15 8-10/2 * * *", "2026-12-06T08:15:00Z"),
        Some(at("2026-12-06T10:15:00Z"))
    );
    let every = parse(
        "e",
        "schema = 1\nname = \"e\"\nevery = \"30m\"\n[action]\nkind = \"lisa_heartbeat\"\n",
    )
    .unwrap();
    assert_eq!(
        every.next_after(at("2026-12-06T10:07:30Z")),
        Some(at("2026-12-06T10:30:00Z"))
    );
    assert_eq!(
        every.next_after(at("2026-12-06T10:30:00Z")),
        Some(at("2026-12-06T11:00:00Z"))
    );
}

#[test]
fn a_crons_interval_is_its_shortest_gap() {
    let gap = |cron: &str| Cron::parse(cron).unwrap().shortest_gap();
    assert_eq!(gap("*/30 * * * *"), 1800);
    assert_eq!(gap("0 9 * * 1"), 7 * 86_400);
    assert_eq!(gap("0,1 * * * *"), 60);
    assert_eq!(gap("0 0 1 * *"), 28 * 86_400);
    assert_eq!(gap("0 23,1 * * *"), 2 * 3600);
}
