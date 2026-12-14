//! T02-11: `rules_direction` (T02 §4.10) and property P9.

mod common;

use andromeda_core::{
    ChangeDirection, Effect, Envelope, ExecConstraints, Grant, NetworkNeed, Posture, PostureKind,
    ProviderId, SessionOrigin,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, EnvelopeRequest, PathVars, RuleSet, RuleSource, Verdict,
    envelope_spec, rules_direction,
};
use common::*;
use serde_json::{Value, json};

const EGRESS: &str = include_str!("../builtin/defaults/10-egress.toml");
const PACKAGES: &str = include_str!("../builtin/defaults/20-packages.toml");
const EXEC: &str = include_str!("../builtin/defaults/30-exec.toml");
const TEMPLATES: &str = include_str!("../builtin/defaults/40-templates.toml");
const CONFIRM: &str = include_str!("../builtin/defaults/50-confirm.toml");

/// The factory rules with one file's text replaced (`from` → `to`) and
/// extra generation text.
fn variant(file: usize, from: &str, to: &str, extra: &str) -> RuleSet {
    if from.is_empty() {
        return edited(&[], extra).unwrap();
    }
    edited(&[(file, from, to)], extra).unwrap_or_else(|| panic!("{from} → {to} does not compile"))
}

/// The factory rules with each edit applied in turn (each must apply) and
/// extra generation text, or `None` when they do not compile.
fn edited(edits: &[(usize, &str, &str)], extra: &str) -> Option<RuleSet> {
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
    for (file, from, to) in edits {
        assert!(texts[*file].contains(from), "{from} not in file {file}");
        texts[*file] = texts[*file].replacen(from, to, 1);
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
    .ok()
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

fn set(name: &str, resources: &str, extra: &str) -> String {
    format!("schema = 1\n[grant_set.{name}]\nresources = [{resources}]\n{extra}")
}

const TEMPLATE_GRANTS: &str = r#"grants = ["workspace_rw", "system_read", "exec_workspace", "@egress", "@models", "@packages", "harness_all"]"#;

/// Review (#241): the cases the first table missed, one kind each.
#[test]
#[allow(clippy::too_many_lines, reason = "one flat table of cases")]
fn every_kind_moves_the_way_the_table_says_including_the_review_cases() {
    use ChangeDirection::{Loosen, Neutral, Tighten};
    let out = |access: &str| {
        set(
            "out",
            &format!(r#"{{type="files", root="${{workspace}}/out", access="{access}"}}"#),
            "",
        )
    };
    let budgeted = |resources: &str| set("b", resources, "budget = { uses = 10 }\n");
    let b = r#"{type="files", root="${workspace}/b", access="read_write"}"#;
    let bx = r#"{type="files", root="${workspace}/b/x", access="read_write"}"#;
    let by = r#"{type="files", root="${workspace}/b/y", access="read_write"}"#;
    let suffix = |hosts: &str| format!("schema = 1\n[[egress]]\nid = \"x\"\nhosts = [{hosts}]\n");
    let confirm_rule =
        "schema = 1\n[[confirm]]\nid = \"c\"\nactions = [\"write_file\"]\npolicy = \"always\"\n";
    let deny_host_ports =
        "schema = 1\n[[deny_host]]\nid = 'h'\nhosts = ['tracker.example.com']\nports = [443]\n";
    let deny_tool = "schema = 1\n[[deny_path]]\nid = 'x'\nroots = ['/workspace/secret']\naccess = 'write'\nprincipals = ['tool']\n";
    let asks_for_egress = format!("{TEMPLATE_GRANTS}\negress_confirmation = \"once_per_session\"");
    let asks_without_egress = asks_for_egress.replace(r#""@egress", "#, "");
    let cases: Vec<(&str, RuleSet, RuleSet, ChangeDirection, &str)> = vec![
        // grant_set: `write` does not include `read` (the blocker).
        (
            "write → read",
            rules_with(&out("write")),
            rules_with(&out("read")),
            Loosen,
            "grant_set",
        ),
        (
            "read_write → read",
            rules_with(&out("read_write")),
            rules_with(&out("read")),
            Tighten,
            "grant_set",
        ),
        (
            "read_write → write",
            rules_with(&out("read_write")),
            rules_with(&out("write")),
            Tighten,
            "grant_set",
        ),
        (
            "read → write",
            rules_with(&out("read")),
            rules_with(&out("write")),
            Loosen,
            "grant_set",
        ),
        // A budgeted set: no resource may stand for two.
        (
            "budget root down",
            rules_with(&budgeted(b)),
            rules_with(&budgeted(bx)),
            Tighten,
            "grant_set",
        ),
        (
            "budget duplicate",
            rules_with(&budgeted(b)),
            rules_with(&budgeted(&format!("{b}, {b}"))),
            Loosen,
            "grant_set",
        ),
        (
            "budget split",
            rules_with(&budgeted(b)),
            rules_with(&budgeted(&format!("{bx}, {by}"))),
            Loosen,
            "grant_set",
        ),
        // template: a set named twice is granted twice.
        (
            "template grant removed",
            base(),
            variant(
                3,
                TEMPLATE_GRANTS,
                &TEMPLATE_GRANTS.replace(r#""system_read", "#, ""),
                "",
            ),
            Tighten,
            "template",
        ),
        (
            "template grant twice",
            base(),
            variant(
                3,
                TEMPLATE_GRANTS,
                &TEMPLATE_GRANTS.replace(r#""harness_all""#, r#""harness_all", "workspace_rw""#),
                "",
            ),
            Loosen,
            "template",
        ),
        // Dropping `@egress` from the template that asks for it opens the
        // generation's hosts to LISA's own traffic.
        (
            "@egress dropped",
            variant(3, TEMPLATE_GRANTS, &asks_for_egress, ""),
            variant(3, TEMPLATE_GRANTS, &asks_without_egress, ""),
            Loosen,
            "harness_egress",
        ),
        // package.
        (
            "package name removed",
            base(),
            variant(1, r#""jq", "#, "", ""),
            Tighten,
            "package",
        ),
        (
            "package any name",
            base(),
            variant(
                1,
                r#"names = ["git", "ripgrep", "build-essential", "python3", "python3-venv", "curl", "jq", "unzip"]"#,
                r#"names = ["*"]"#,
                "",
            ),
            Loosen,
            "package",
        ),
        // confirm.
        (
            "confirm added",
            base(),
            rules_with(confirm_rule),
            Tighten,
            "confirm",
        ),
        (
            "confirm removed",
            rules_with(confirm_rule),
            base(),
            Loosen,
            "confirm",
        ),
        // deny_host ports, deny_path principals.
        (
            "deny_host ports narrowed",
            rules_with(DENY_HOST),
            rules_with(deny_host_ports),
            Loosen,
            "deny_host",
        ),
        (
            "deny_host ports dropped",
            rules_with(deny_host_ports),
            rules_with(DENY_HOST),
            Tighten,
            "deny_host",
        ),
        (
            "deny_path principals",
            rules_with(DENY_TMP),
            rules_with(deny_tool),
            Loosen,
            "deny_path",
        ),
        // egress suffix and bare domain.
        (
            "bare domain added",
            rules_with(&suffix(r#"".example.org""#)),
            rules_with(&suffix(r#"".example.org", "example.org""#)),
            Loosen,
            "egress",
        ),
        (
            "suffix to subdomain",
            rules_with(&suffix(r#"".example.org""#)),
            rules_with(&suffix(r#""a.example.org""#)),
            Tighten,
            "egress",
        ),
        // A renamed rule is neutral.
        (
            "renamed",
            rules_with(DENY_TMP),
            rules_with(&DENY_TMP.replace("id = 'x'", "id = 'y'")),
            Neutral,
            "",
        ),
    ];
    for (name, old, new, want, kind) in cases {
        let r = rules_direction(&old, &new);
        assert_eq!(r.direction, want, "{name}: {r:?}");
        let list = match want {
            Loosen => &r.loosened,
            Tighten => &r.tightened,
            Neutral => continue,
        };
        assert!(list.contains(&kind), "{name}: {r:?}");
    }
}

// --- P9 --------------------------------------------------------------------

/// Edits to the factory files a random change draws from: some narrow, some
/// widen, some do neither.
const EDITS: &[(usize, &str, &str)] = &[
    (0, r#""deb.debian.org", "#, ""),
    (
        0,
        r#""deb.debian.org", "#,
        r#""deb.debian.org", "evil.example", "#,
    ),
    (0, "ports = [443]", "ports = [443, 8443]"),
    (0, r#"confirmation = "never""#, r#"confirmation = "always""#),
    (1, r#""jq", "#, ""),
    (
        1,
        r#"names = ["git", "ripgrep", "build-essential", "python3", "python3-venv", "curl", "jq", "unzip"]"#,
        r#"names = ["*"]"#,
    ),
    (1, r#"confirmation = "always""#, r#"confirmation = "never""#),
    (2, "wall_seconds = 600", "wall_seconds = 300"),
    (2, "wall_seconds = 600", "wall_seconds = 900"),
    (2, r#"effect = "ask""#, r#"effect = "deny""#),
    (
        3,
        r#"root="${workspace}", access="read_write"}, {type="files", root="/tmp""#,
        r#"root="${workspace}/src", access="read_write"}, {type="files", root="/tmp""#,
    ),
    (
        3,
        r#"root="${workspace}", access="read_write"}, {type="files", root="/tmp""#,
        r#"root="${workspace}", access="read"}, {type="files", root="/tmp""#,
    ),
    (
        3,
        r#"[grant_set.system_read]
resources = [{type="files", root="/", access="read"}]"#,
        r#"[grant_set.system_read]
resources = [{type="files", root="/usr", access="read"}]"#,
    ),
    (3, r#"mode = "auto""#, r#"mode = "ask_mutating""#),
    (3, r#"mode = "ask_mutating""#, r#"mode = "auto""#),
    (3, r#"on_uncovered = "ask""#, r#"on_uncovered = "deny""#),
    (3, r#""@packages", "#, ""),
    (3, r#""exec_workspace", "#, ""),
    (3, "ttl_seconds = 43200", "ttl_seconds = 3600"),
    (3, "uses = 20000", "uses = 5"),
    (3, "uses = 20000", "uses = 90000"),
];

/// Generation files a random change may add.
const EXTRAS: &[&str] = &[
    "[[deny_path]]\nid = \"r1\"\nroots = [\"/workspace/secret\"]\naccess = \"any\"\n",
    "[[deny_path]]\nid = \"r2\"\nroots = [\"/workspace\"]\naccess = \"write\"\n",
    "[[deny_host]]\nid = \"r3\"\nhosts = [\"github.com\"]\n",
    "[[exec_rule]]\nid = \"r4\"\neffect = \"deny\"\nprograms = [\"cargo\"]\n",
    "[[confirm]]\nid = \"r5\"\nactions = [\"write_file\", \"execute\"]\npolicy = \"once_per_session\"\n",
    "[[confirm]]\nid = \"r6\"\nactions = [\"network_request\"]\npolicy = \"always\"\n",
    "[[egress]]\nid = \"r7\"\nhosts = [\".example.org\"]\nports = [443]\n",
];

/// xorshift64*: the same pairs on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// About one in `n`.
    fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }
}

/// A random change: some of the edits and extras.
#[derive(Debug, Clone, Default)]
struct Change {
    edits: Vec<usize>,
    extras: Vec<usize>,
}

impl Change {
    fn random(rng: &mut Rng) -> Self {
        let mut c = Self::default();
        for i in 0..EDITS.len() {
            if rng.one_in(6) {
                c.edits.push(i);
            }
        }
        for i in 0..EXTRAS.len() {
            if rng.one_in(4) {
                c.extras.push(i);
            }
        }
        c
    }

    /// This change and then `more`, as one change.
    fn then(&self, more: &Self) -> Self {
        let mut c = self.clone();
        for e in &more.edits {
            if !c.edits.contains(e) {
                c.edits.push(*e);
            }
        }
        for e in &more.extras {
            if !c.extras.contains(e) {
                c.extras.push(*e);
            }
        }
        c
    }

    fn rules(&self) -> Option<RuleSet> {
        let mut texts: Vec<String> = [EGRESS, PACKAGES, EXEC, TEMPLATES, CONFIRM]
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        let mut edits = Vec::new();
        for i in &self.edits {
            let (file, from, to) = EDITS[*i];
            // An edit that no longer applies (an earlier one took its text)
            // is skipped.
            if texts[file].contains(from) {
                texts[file] = texts[file].replacen(from, to, 1);
                edits.push(i);
            }
        }
        let extra: String = std::iter::once("schema = 1\n")
            .chain(self.extras.iter().map(|i| EXTRAS[*i]))
            .collect();
        let names = ["10", "20", "30", "40", "50", "60"];
        let sources: Vec<RuleSource<'_>> = names
            .iter()
            .zip(
                texts
                    .iter()
                    .map(String::as_str)
                    .chain(std::iter::once(extra.as_str())),
            )
            .map(|(name, text)| RuleSource { name, text })
            .collect();
        RuleSet::compile(
            RuleSource {
                name: "builtin",
                text: include_str!("../builtin/builtin.toml"),
            },
            &sources,
            &PathVars {
                andromeda_home: "/vol".into(),
                workspace: "/workspace".into(),
                lisa_home: "/vol/lisa".into(),
                aliases: vec![("/vol/workspace".into(), "/workspace".into())],
            },
        )
        .ok()
    }
}

/// The envelope the issuer signs from `rules` for this origin and
/// posture, or `None` without a template.
fn issued(rules: &RuleSet, origin: &SessionOrigin, posture: &Posture) -> Option<Envelope> {
    let routes: Vec<(ProviderId, Vec<String>)> =
        vec![("anthropic".parse().unwrap(), vec!["claude-x".into()])];
    let spec = envelope_spec(
        rules,
        &EnvelopeRequest {
            origin,
            requested_mode: None,
            posture,
            parent: None,
            model_routes: &routes,
            tools: &[],
            replaces: None,
            now: now(),
        },
    )
    .ok()?;
    let grants: Vec<Grant> = spec
        .grants
        .iter()
        .enumerate()
        .map(|(i, g)| {
            serde_json::from_value(json!({
                "id": format!("7979a783-3202-4c37-81e0-{:012x}", 0x500 + i),
                "resource": g.resource, "issued_to": "harness", "session": SESSION,
                "issued_at": "2026-12-03T00:00:00Z", "expires_at": null,
                "confirmation": g.confirmation, "budget": g.budget,
                "source": {"from":"generation","generation":1},
                "signature": {"key_id":"fixture","sig":"00".repeat(64)}}))
            .unwrap()
        })
        .collect();
    Some(
        serde_json::from_value(json!({
            "id": OTHER, "session": SESSION, "issued_to": "harness", "generation": 1,
            "mode": spec.mode, "origin": origin, "grants": grants, "budget": spec.budget,
            "posture_digest": posture.digest().unwrap(), "issued_at": "2026-12-03T00:00:00Z",
            "expires_at": spec.expires_at,
            "signature": {"key_id":"fixture","sig":"00".repeat(64)}}))
        .unwrap(),
    )
}

/// A spread of requests: reads and writes in and around the workspace,
/// network targets, executions, packages, models, side effects.
fn requests() -> Vec<Value> {
    let mut out = Vec::new();
    for path in [
        "/workspace/a",
        "/workspace/src/a",
        "/workspace/out/a",
        "/workspace/secret/k",
        "/tmp/x",
        "/usr/include/x.h",
        "/etc/passwd",
        "/vol/kernel/keys/k",
    ] {
        out.push(read(path));
        out.push(write(path));
    }
    for (host, port) in [
        ("deb.debian.org", Some(443)),
        ("github.com", Some(443)),
        ("evil.example", Some(443)),
        ("a.example.org", Some(443)),
        ("pypi.org", Some(8443)),
    ] {
        out.push(net(host, port));
    }
    for (program, args, network) in [
        ("git", &["push", "origin"][..], "none"),
        ("git", &["status"][..], "allowlist"),
        ("cargo", &["test"][..], "full"),
    ] {
        let mut e = exec(program, args, "/workspace");
        e["network"] = json!(network);
        e["limits"]["wall_seconds"] = json!(800);
        out.push(e);
    }
    for (op, name) in [("install", "jq"), ("install", "evil"), ("remove", "git")] {
        out.push(json!({"kind":"package_change","manager":"apt","operation":op,"packages":[name]}));
    }
    out.push(
        json!({"kind":"model_call","provider":"anthropic","model":"claude-x","purpose":"chat"}),
    );
    out.push(json!({"kind":"external_call","service":"mail","operation":"send"}));
    out
}

/// How widely a verdict decides this call: deny < ask every time < ask
/// once for the session < allow. Which ask it is shows by approving it and
/// making the same call again with what the approval recorded: allowed
/// then, it was asked once.
fn width(f: &Fixture, action: &Value, v: &Verdict) -> u8 {
    let again = |approval: Option<ApprovalFacts>, confirmed: &[andromeda_policy::ConfirmKey]| {
        let mut g = fixture().with_posture(f.posture.clone());
        g.rules = f.rules.clone();
        g.env = f.env.clone();
        g.principal = f.principal;
        g.approval = approval;
        g.confirmed.extend(confirmed.iter().cloned());
        g.one(action.clone())
    };
    match v.effect {
        Effect::Deny => 0,
        Effect::Allow => 3,
        Effect::Ask => {
            let after = again(
                Some(ApprovalFacts {
                    id: andromeda_core::ApprovalId::new(),
                    digest: v.approval.as_ref().unwrap().1.clone(),
                    status: ApprovalStatus::Approved,
                }),
                &[],
            );
            if again(None, &after.newly_confirmed).effect == Effect::Allow {
                2
            } else {
                1
            }
        }
    }
}

/// `new` constrains an execution no less than `old`.
fn constraints_within(new: &ExecConstraints, old: &ExecConstraints) -> bool {
    let rank = |n: NetworkNeed| match n {
        NetworkNeed::None => 0,
        NetworkNeed::GatewayOnly => 1,
        NetworkNeed::Allowlist => 2,
        NetworkNeed::Full => 3,
    };
    let limits = |l: &andromeda_core::ExecLimits| serde_json::to_value(l).unwrap();
    let (nl, ol) = (limits(&new.limits), limits(&old.limits));
    let limits_ok = ol.as_object().unwrap().iter().all(|(k, o)| {
        match (nl.get(k).and_then(Value::as_u64), o.as_u64()) {
            (_, None) => true,
            (Some(n), Some(o)) => n <= o,
            (None, Some(_)) => false,
        }
    });
    new.profile == old.profile
        && limits_ok
        && rank(new.network) <= rank(old.network)
        && new
            .write_roots
            .iter()
            .all(|r| old.write_roots.iter().any(|o| r.starts_with(o)))
}

/// P9 for one pair: whenever the direction is not `loosen`, no request is
/// decided more widely in any session the new rules issue (effect, the kind
/// of ask, execution constraints), and no session exists under the new
/// rules that the old would not issue.
fn check_p9(old: &RuleSet, new: &RuleSet, label: &str) -> usize {
    let report = rules_direction(old, new);
    if report.direction == ChangeDirection::Loosen {
        return 0;
    }
    let mut checked = 0;
    for posture_kind in [PostureKind::Disposable, PostureKind::Personal] {
        let posture = match posture_kind {
            PostureKind::Disposable => posture_json("disposable", "enforced", &[]),
            PostureKind::Personal => posture_json("personal", "enforced", &[]),
        };
        for origin in ["interactive", "task", "channel", "heartbeat"] {
            let origin: SessionOrigin = serde_json::from_value(match origin {
                "channel" => json!({"origin":"channel","name":"room"}),
                "task" => json!({"origin":"task","external_ref":"t-1"}),
                _ => json!({"origin": origin}),
            })
            .unwrap();
            let (before, after) = (
                issued(old, &origin, &posture),
                issued(new, &origin, &posture),
            );
            let (Some(old_env), Some(new_env)) = (before, after.clone()) else {
                assert!(
                    after.is_none(),
                    "{label}: a session only the new rules issue ({report:?})"
                );
                continue;
            };
            let at = |rules: &RuleSet, env: Envelope| {
                let mut f = fixture().with_posture(posture.clone());
                f.rules = rules.clone();
                f.env = env;
                f
            };
            let (fo, fnew) = (at(old, old_env), at(new, new_env));
            for action in requests() {
                let (vo, vn) = (fo.one(action.clone()), fnew.one(action.clone()));
                let (wo, wn) = (width(&fo, &action, &vo), width(&fnew, &action, &vn));
                assert!(
                    wn <= wo,
                    "{label} {origin:?} {posture_kind:?}: {action} went from {:?} {:?} to {:?} {:?} ({report:?})",
                    vo.effect,
                    vo.reasons,
                    vn.effect,
                    vn.reasons
                );
                if let (Some(n), Some(o)) = (&vn.constraints, &vo.constraints) {
                    assert!(
                        constraints_within(n, o),
                        "{label}: {action} constraints {n:?} wider than {o:?} ({report:?})"
                    );
                }
                checked += 1;
            }
        }
    }
    checked
}

/// P9, second half (T02 §6): whenever the direction is `tighten` (or
/// `neutral`), every request in every session the new rules issue is
/// decided no more widely than under the old: random changes drawn from
/// edits and extra rules, as a further change on a random base.
#[test]
fn tightened_rules_never_decide_more_widely() {
    let mut rng = Rng(0x5eed_d1ec_7105_0009);
    let (mut pairs, mut tightened, mut checked) = (0, 0, 0);
    for round in 0..120 {
        let first = Change::random(&mut rng);
        let more = Change::random(&mut rng);
        let (old, new) = if rng.one_in(2) {
            (first.clone(), first.then(&more))
        } else {
            (first.then(&more), first.clone())
        };
        let (Some(old_rules), Some(new_rules)) = (old.rules(), new.rules()) else {
            continue;
        };
        pairs += 1;
        let n = check_p9(
            &old_rules,
            &new_rules,
            &format!("round {round} {old:?} → {new:?}"),
        );
        if n > 0 {
            tightened += 1;
        }
        checked += n;
    }
    println!("{pairs} pairs, {tightened} not loosening, {checked} requests checked");
    // The draw must reach both sides: enough pairs judged not to loosen.
    assert!(pairs >= 90, "{pairs}");
    assert!(tightened >= 20, "{tightened} of {pairs}");
    assert!(checked > 5_000, "{checked}");
}
