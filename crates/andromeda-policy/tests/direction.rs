//! T02-11: `rules_direction` (T02 §4.10) and property P9.

mod common;

use andromeda_core::{ChangeDirection, Effect};
use andromeda_policy::{PathVars, RuleSet, RuleSource, rules_direction};
use common::*;
use serde_json::Value;

const EGRESS: &str = include_str!("../builtin/defaults/10-egress.toml");
const PACKAGES: &str = include_str!("../builtin/defaults/20-packages.toml");
const EXEC: &str = include_str!("../builtin/defaults/30-exec.toml");
const TEMPLATES: &str = include_str!("../builtin/defaults/40-templates.toml");
const CONFIRM: &str = include_str!("../builtin/defaults/50-confirm.toml");

/// The factory rules with one file's text replaced (`from` → `to`) and
/// extra generation text.
fn variant(file: usize, from: &str, to: &str, extra: &str) -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![("/vol/workspace".into(), "/workspace".into())],
    };
    let mut texts: Vec<String> = [EGRESS, PACKAGES, EXEC, TEMPLATES, CONFIRM]
        .iter()
        .map(|t| (*t).to_owned())
        .collect();
    if !from.is_empty() {
        assert!(texts[file].contains(from), "{from} not in file {file}");
        texts[file] = texts[file].replacen(from, to, 1);
    }
    let names = ["10", "20", "30", "40", "50"];
    let mut sources: Vec<RuleSource<'_>> = names
        .iter()
        .zip(&texts)
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    if !extra.is_empty() {
        sources.push(RuleSource {
            name: "60",
            text: extra,
        });
    }
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &sources,
        &vars,
    )
    .unwrap()
}

fn base() -> RuleSet {
    variant(0, "", "", "")
}

const DENY_TMP: &str =
    "schema = 1\n[[deny_path]]\nid = 'x'\nroots = ['/workspace/secret']\naccess = 'write'\n";
const DENY_TMP_ANY: &str =
    "schema = 1\n[[deny_path]]\nid = 'x'\nroots = ['/workspace/secret']\naccess = 'any'\n";
const DENY_UP: &str =
    "schema = 1\n[[deny_path]]\nid = 'x'\nroots = ['/workspace']\naccess = 'write'\n";
const DENY_HOST: &str = "schema = 1\n[[deny_host]]\nid = 'h'\nhosts = ['tracker.example.com']\n";

/// P9, first half: the same rules are neutral, whatever they are.
#[test]
fn the_same_rules_are_neutral() {
    for rules in [
        base(),
        rules_with(DENY_TMP),
        rules_with(DENY_HOST),
        variant(2, "wall_seconds = 600", "wall_seconds = 300", ""),
    ] {
        let r = rules_direction(&rules, &rules);
        assert_eq!(r.direction, ChangeDirection::Neutral, "{r:?}");
        assert!(r.loosened.is_empty() && r.tightened.is_empty());
    }
}

/// The §4.10 table, one change per rule kind in each direction.
#[test]
#[allow(clippy::too_many_lines, reason = "one flat table of cases")]
fn each_kind_of_rule_moves_the_way_the_table_says() {
    use ChangeDirection::{Loosen, Tighten};
    let cases: Vec<(&str, RuleSet, RuleSet, ChangeDirection, &str)> = vec![
        // deny_path: added / removed / root moved up / write → any / any → write.
        (
            "deny_path added",
            base(),
            rules_with(DENY_TMP),
            Tighten,
            "deny_path",
        ),
        (
            "deny_path removed",
            rules_with(DENY_TMP),
            base(),
            Loosen,
            "deny_path",
        ),
        (
            "deny_path root up",
            rules_with(DENY_TMP),
            rules_with(DENY_UP),
            Tighten,
            "deny_path",
        ),
        (
            "deny_path root down",
            rules_with(DENY_UP),
            rules_with(DENY_TMP),
            Loosen,
            "deny_path",
        ),
        (
            "deny_path write → any",
            rules_with(DENY_TMP),
            rules_with(DENY_TMP_ANY),
            Tighten,
            "deny_path",
        ),
        (
            "deny_path any → write",
            rules_with(DENY_TMP_ANY),
            rules_with(DENY_TMP),
            Loosen,
            "deny_path",
        ),
        // deny_host.
        (
            "deny_host added",
            base(),
            rules_with(DENY_HOST),
            Tighten,
            "deny_host",
        ),
        (
            "deny_host removed",
            rules_with(DENY_HOST),
            base(),
            Loosen,
            "deny_host",
        ),
        // exec_rule: ask → deny, args shorter / their opposites.
        (
            "exec_rule ask → deny",
            base(),
            variant(2, "effect = \"ask\"", "effect = \"deny\"", ""),
            Tighten,
            "exec_rule",
        ),
        (
            "exec_rule deny → ask",
            variant(2, "effect = \"ask\"", "effect = \"deny\"", ""),
            base(),
            Loosen,
            "exec_rule",
        ),
        (
            "exec_rule removed",
            base(),
            variant(2, "{ id = \"git_push\"", "# { id = \"git_push\"", ""),
            Loosen,
            "exec_rule",
        ),
        // egress: a host removed / added; confirmation raised.
        (
            "egress host removed",
            base(),
            variant(0, "\"deb.debian.org\", ", "", ""),
            Tighten,
            "egress",
        ),
        (
            "egress host added",
            base(),
            variant(
                0,
                "\"deb.debian.org\", ",
                "\"deb.debian.org\", \"evil.example\", ",
                "",
            ),
            Loosen,
            "egress",
        ),
        (
            "egress port added",
            base(),
            variant(0, "ports = [443]", "ports = [443, 8443]", ""),
            Loosen,
            "egress",
        ),
        (
            "egress confirmation up",
            base(),
            variant(
                0,
                "confirmation = \"never\"",
                "confirmation = \"always\"",
                "",
            ),
            Tighten,
            "egress",
        ),
        // [exec] limits.
        (
            "exec default down",
            base(),
            variant(2, "wall_seconds = 600", "wall_seconds = 300", ""),
            Tighten,
            "exec",
        ),
        (
            "exec default up",
            base(),
            variant(2, "wall_seconds = 600", "wall_seconds = 900", ""),
            Loosen,
            "exec",
        ),
    ];
    for (name, old, new, want, kind) in cases {
        let r = rules_direction(&old, &new);
        assert_eq!(r.direction, want, "{name}: {r:?}");
        let list = if want == Loosen {
            &r.loosened
        } else {
            &r.tightened
        };
        assert!(list.contains(&kind), "{name}: {r:?}");
    }
}

/// When in doubt, loosen: a kind changed in a way that is not provably
/// narrower counts as loosening, even next to tightened kinds.
#[test]
fn anything_unproven_loosens_the_whole() {
    let old = base();
    let new = variant(0, "\"deb.debian.org\", ", "", DENY_TMP);
    assert_eq!(
        rules_direction(&old, &new).direction,
        ChangeDirection::Tighten
    );
    let wider = variant(2, "wall_seconds = 600", "wall_seconds = 900", DENY_TMP);
    let r = rules_direction(&old, &wider);
    assert_eq!(r.direction, ChangeDirection::Loosen);
    assert!(
        r.loosened.contains(&"exec") && r.tightened.contains(&"deny_path"),
        "{r:?}"
    );
}

/// A spread of requests: reads and writes in and around the workspace,
/// network targets, executions.
fn requests() -> Vec<Value> {
    let mut out = Vec::new();
    for path in [
        "/workspace/a",
        "/workspace/secret/k",
        "/workspace",
        "/tmp/x",
        "/etc/passwd",
        "/vol/kernel/keys/k",
    ] {
        out.push(read(path));
        out.push(write(path));
    }
    for (host, port) in [
        ("deb.debian.org", Some(443)),
        ("deb.debian.org", Some(80)),
        ("github.com", Some(443)),
        ("evil.example", Some(443)),
        ("tracker.example.com", Some(443)),
        ("pypi.org", Some(8443)),
    ] {
        out.push(net(host, port));
    }
    for (program, args) in [
        ("git", &["push", "origin"][..]),
        ("git", &["status"][..]),
        ("cargo", &["test"][..]),
    ] {
        out.push(exec(program, args, "/workspace"));
    }
    out
}

fn rank(e: Effect) -> u8 {
    match e {
        Effect::Deny => 0,
        Effect::Ask => 1,
        Effect::Allow => 2,
    }
}

/// P9, second half: whenever the direction is `tighten`, no request is
/// decided more widely under the new rules than under the old.
#[test]
fn tightened_rules_never_decide_more_widely() {
    let pairs = [
        (base(), rules_with(DENY_TMP)),
        (rules_with(DENY_TMP), rules_with(DENY_UP)),
        (rules_with(DENY_TMP), rules_with(DENY_TMP_ANY)),
        (base(), rules_with(DENY_HOST)),
        (
            base(),
            variant(2, "effect = \"ask\"", "effect = \"deny\"", ""),
        ),
        (base(), variant(0, "\"deb.debian.org\", ", "", "")),
        (
            base(),
            variant(
                0,
                "confirmation = \"never\"",
                "confirmation = \"always\"",
                "",
            ),
        ),
        (
            base(),
            variant(2, "wall_seconds = 600", "wall_seconds = 300", ""),
        ),
    ];
    for (i, (old, new)) in pairs.iter().enumerate() {
        assert_eq!(
            rules_direction(old, new).direction,
            ChangeDirection::Tighten,
            "pair {i}"
        );
        for action in requests() {
            let mut f = fixture();
            f.rules = old.clone();
            let was = f.one(action.clone());
            f.rules = new.clone();
            let now = f.one(action.clone());
            assert!(
                rank(now.effect) <= rank(was.effect),
                "pair {i}: {action} went from {:?} to {:?}",
                was.effect,
                now.effect
            );
        }
    }
}
