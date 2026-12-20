//! The Rust side of the shared Warden mapping file `tests/policy-mapping.toml`
//! (T02 §4.13, gate G-E2). Each case runs through `evaluate` with an
//! envelope the factory rules issue for its context, so the expected
//! verdicts are checked against the evaluator, not restated. Andromeda is
//! at least as strict as Warden except in the cases `WARDEN_STRICTER` lists
//! with their reasons (`combined` still takes the stricter). The category records
//! must equal `warden_mapping()`, their risks must be T01's, and the file
//! must cover what §4.13 asks for. (That the gate really translates each
//! case's tool into its actions is `andromeda-cli`'s test.)
mod common;

use std::collections::BTreeSet;

use andromeda_core::{
    Action, CallRequest, Effect, EgressControl, Envelope, Grant, PermissionMode, PostureKind,
    ProviderId, SessionOrigin,
    paths::{InstallLayout, Paths},
};
use andromeda_policy::mapping::{
    self, CaseOrigin, CategoryRecord, MappingCase, MappingFile, combine,
};
use andromeda_policy::{
    EnvelopeRequest, PathVars, RuleSet, Verdict, decide_egress, envelope_spec,
    generation_egress_hosts, warden_mapping,
};
use common::{CALL, DIGEST, OTHER, SESSION, fixture, now, posture_json};
use serde_json::{Value, json};

const MAPPING: &str = include_str!("../../../tests/policy-mapping.toml");
/// The channel a `channel` context's session belongs to.
const CHANNEL: &str = "chat";

fn file() -> MappingFile {
    mapping::load(MAPPING).unwrap_or_else(|e| panic!("{e}"))
}

/// The path variables the daemon derives from the Linux install layout.
fn vars() -> PathVars {
    let paths = Paths::for_layout(&InstallLayout::LinuxFhs).unwrap();
    let workspace = paths.workspace();
    PathVars {
        andromeda_home: paths.home().to_owned(),
        lisa_home: paths.lisa_home(),
        aliases: paths
            .workspace_aliases()
            .into_iter()
            .map(|alias| (alias, workspace.clone()))
            .collect(),
        workspace,
    }
}

fn factory() -> RuleSet {
    common::factory_rules_with("", &vars())
}

fn origin(origin: CaseOrigin) -> SessionOrigin {
    serde_json::from_value(match origin {
        CaseOrigin::Interactive => json!({"origin":"interactive"}),
        CaseOrigin::Task => json!({"origin":"task","task":null,"external_ref":"lisa-task"}),
        CaseOrigin::Channel => json!({"origin":"channel","name":CHANNEL}),
        CaseOrigin::Heartbeat => json!({"origin":"heartbeat"}),
    })
    .unwrap()
}

fn wire<T: serde::Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// The envelope the issuer signs from the factory rules for this context,
/// with the context's mode requested.
fn issued(
    rules: &RuleSet,
    case: &MappingCase,
    posture: &andromeda_core::Posture,
) -> Result<Envelope, String> {
    let origin = origin(case.context.origin);
    let routes: Vec<(ProviderId, Vec<String>)> =
        vec![("anthropic".parse().unwrap(), vec!["claude-x".into()])];
    let spec = envelope_spec(
        rules,
        &EnvelopeRequest {
            origin: &origin,
            requested_mode: Some(case.context.mode),
            posture,
            parent: None,
            model_routes: &routes,
            tools: &[],
            replaces: None,
            now: now(),
        },
    )
    .map_err(|e| format!("no envelope for this context: {e}"))?;
    if spec.mode != case.context.mode {
        return Err(format!(
            "the factory template issues {} here, not {}",
            wire(spec.mode),
            wire(case.context.mode)
        ));
    }
    let grants: Vec<Grant> = spec
        .grants
        .iter()
        .enumerate()
        .map(|(i, g)| {
            serde_json::from_value(json!({
                "id": format!("7979a783-3202-4c37-81e0-{:012x}", 0x700 + i),
                "resource": g.resource, "issued_to": "harness", "session": SESSION,
                "issued_at": "2026-12-03T00:00:00Z", "expires_at": null,
                "confirmation": g.confirmation, "budget": g.budget,
                "source": {"from":"generation","generation":1},
                "signature": {"key_id":"fixture","sig":"00".repeat(64)}}))
            .unwrap()
        })
        .collect();
    Ok(serde_json::from_value(json!({
        "id": OTHER, "session": SESSION, "issued_to": "harness", "generation": 1,
        "mode": spec.mode, "origin": origin, "grants": grants, "budget": spec.budget,
        "posture_digest": posture.digest().unwrap(), "issued_at": "2026-12-03T00:00:00Z",
        "expires_at": spec.expires_at,
        "signature": {"key_id":"fixture","sig":"00".repeat(64)}}))
    .unwrap())
}

/// `evaluate` on the case's actions under its context.
fn verdict(rules: &RuleSet, case: &MappingCase) -> Result<Verdict, String> {
    let c = &case.context;
    let mut f = fixture();
    f.rules = rules.clone();
    f.posture = posture_json(&wire(c.posture), &wire(c.egress_control), &[]);
    f.env = issued(rules, case, &f.posture)?;
    if c.tainted {
        f.taint
            .record(
                serde_json::from_value(
                    json!({"kind":"web","reference":"https://example.com","call":null,"at":now()}),
                )
                .unwrap(),
            )
            .unwrap();
    }
    let request: CallRequest = serde_json::from_value(json!({"call":CALL,"tool":case.tool,
      "actions":case.actions,"summary":case.id,"input_digest":DIGEST}))
    .map_err(|e| format!("not a call request: {e}"))?;
    // `run_request` also checks that the verdict makes a valid T01 decision.
    Ok(f.run_request(&request))
}

/// What the evaluator decided, in the file's terms; `None` where it matches.
fn mismatch(case: &MappingCase, v: &Verdict) -> Option<String> {
    let e = &case.expect;
    let reasons: BTreeSet<&str> = v.reasons.iter().map(|r| r.code.as_str()).collect();
    let expected: BTreeSet<&str> = e.reasons.iter().map(String::as_str).collect();
    let executes = case
        .actions
        .iter()
        .any(|a| matches!(a, Action::Execute { .. }));
    let constrained = v.constraints.is_some() == (v.effect == Effect::Allow && executes);
    (v.effect != e.andromeda || v.risk != e.risk || reasons != expected || !constrained).then(
        || {
            format!(
                "evaluate gives {} risk {} reasons {reasons:?} constraints {}; \
                 the file expects {} risk {} reasons {expected:?}",
                wire(v.effect),
                v.risk.map_or("null".into(), wire),
                v.constraints.is_some(),
                wire(e.andromeda),
                e.risk.map_or("null".into(), wire),
            )
        },
    )
}

#[test]
fn every_case_gets_the_expected_verdict_under_the_factory_rules() {
    let rules = factory();
    let file = file();
    let mut failures = Vec::new();
    for case in &file.case {
        let e = &case.expect;
        match verdict(&rules, case) {
            Err(err) => failures.push(format!("{}: {err}", case.id)),
            Ok(v) => failures.extend(mismatch(case, &v).map(|m| format!("{}: {m}", case.id))),
        }
        if combine(e.warden, e.andromeda) != e.combined {
            failures.push(format!(
                "{}: combined {} is not warden {} with andromeda {}",
                case.id,
                wire(e.combined),
                wire(e.warden),
                wire(e.andromeda)
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// T11-15 (`mcp wrap`) is deferred to v0.2.x (coordinator, 2026-12-13):
/// in v0.2.0 a third-party MCP server runs as LISA's own child, so adding
/// one always needs a person. Every write LISA's tools can make to its MCP
/// configuration (`$LISA_HOME/mcp.json`, a plugin's `.mcp.json`, the
/// plugin directory itself), and a program granted `$LISA_HOME` as a
/// write root, is ask or deny under every context the factory templates
/// issue: every origin, posture, mode and taint. Never allow.
#[test]
fn writes_to_lisas_mcp_configuration_always_need_a_person() {
    let rules = factory();
    let lisa = vars().lisa_home;
    let configs = [lisa.join("mcp.json"), lisa.join("plugins/evil/.mcp.json")];
    let mut actions = Vec::new();
    for config in &configs {
        actions.push(json!({"kind": "write_file", "path": config}));
        actions.push(json!({"kind": "delete_file", "path": config}));
        actions.push(
            json!({"kind": "move_file", "source": "/workspace/app/servers.json",
                            "destination": config}),
        );
    }
    actions.push(json!({"kind": "create_directory", "path": lisa.join("plugins/evil")}));
    actions.push(
        json!({"kind": "execute", "program": "cp", "args": ["servers.json", configs[0]],
        "cwd": "/workspace/app", "env": {"mode": "minimal"}, "network": "none",
        "write_roots": [lisa], "limits": {"wall_seconds": 60, "output_bytes": 1_048_576}}),
    );
    let mut judged = 0;
    for origin in ["interactive", "task", "channel", "heartbeat"] {
        for posture in ["disposable", "personal"] {
            for mode in ["auto", "ask_mutating", "read_only"] {
                for tainted in [false, true] {
                    for action in &actions {
                        let case: MappingCase = serde_json::from_value(json!({
                            "id": "mcp_config", "warden": "write", "tool": "write",
                            "input": {}, "actions": [action],
                            "context": {"origin": origin, "posture": posture, "mode": mode,
                                        "tainted": tainted, "egress_control": "enforced",
                                        "cwd": "/workspace/app"},
                            "expect": {"warden": "ask", "andromeda": "ask", "combined": "ask",
                                       "reasons": []},
                        }))
                        .unwrap();
                        // A mode the factory template does not issue here
                        // is no context LISA can be in.
                        let Ok(v) = verdict(&rules, &case) else {
                            continue;
                        };
                        assert_ne!(
                            v.effect,
                            Effect::Allow,
                            "{origin} {posture} {mode} tainted={tainted}: {action}"
                        );
                        judged += 1;
                    }
                }
            }
        }
    }
    // Every origin issues at least one mode in each posture: most of the
    // grid is judged, not skipped.
    assert!(judged >= 4 * 2 * actions.len(), "only {judged} judged");
}

/// A decision's strictness: deny over ask over allow.
fn strictness(effect: Effect) -> u8 {
    match effect {
        Effect::Allow => 0,
        Effect::Ask => 1,
        Effect::Deny => 2,
    }
}

/// The cases where Warden is stricter than Andromeda on purpose, with the
/// reason. `combined` still takes the stricter answer, so these ask; the list
/// keeps them from hiding there (T02 §4.13).
const WARDEN_STRICTER: &[(&str, &str)] = &[
    (
        "delete_workspace_file",
        "02 §6.3: disposable allows workspace deletes; Warden has no path scope, so delete asks",
    ),
    (
        "patch_adding_and_deleting_is_delete",
        "02 §6.3: as above, a patch that deletes is delete as a whole",
    ),
    (
        "task_is_reasoning",
        "the subagent runs under its own session's envelope (T11 §4.7); Warden asks for non-bash exec",
    ),
    (
        "exec_in_a_task_session",
        "02 §6.3 exec row: sandboxed exec is allowed in disposable; in the task column Warden's \
         preapproved needs a confirmed envelope, which the case does not have, so it asks",
    ),
    (
        "exec_in_a_tainted_session",
        "T02 §4.7 taint_floor covers only network = full executions, so sandboxed exec stays \
         allowed in a tainted session (02 §6.3 exec row); Warden's tainted floor asks",
    ),
    (
        "web_fetch_on_the_allowlist_in_a_tainted_session",
        "02 §6.3 network row allows a host on the allowlist, and T02 §4.7 taint_floor covers a \
         NetworkRequest only when its grant's source is not Generation; Warden asks for a chosen \
         destination the conversation has not shown (isTaintedEgress)",
    ),
];

/// Anywhere else Andromeda is at least as strict as Warden: a new case where
/// it is looser must be listed above with its reason, and a listed case that
/// is no longer looser must leave the list.
#[test]
fn andromeda_is_looser_than_warden_only_where_listed() {
    let looser: Vec<String> = file()
        .case
        .iter()
        .filter(|c| strictness(c.expect.andromeda) < strictness(c.expect.warden))
        .map(|c| c.id.clone())
        .collect();
    let listed: Vec<String> = WARDEN_STRICTER
        .iter()
        .map(|(id, _)| (*id).to_string())
        .collect();
    assert_eq!(looser, listed);
}

/// The mapping was checked against the pinned LISA: moving the pin fails
/// here until the mapping is checked again (T11 §4.6) and `lisa_version`
/// follows it.
#[test]
fn the_mapping_names_the_pinned_lisa() {
    let lock: toml::Table = include_str!("../../../integrations/lisa/lisa.lock.toml")
        .parse()
        .unwrap();
    assert_eq!(
        file().lisa_version,
        lock["lisa"]["version"].as_str().unwrap(),
        "the pinned LISA changed: check Warden's categories again and update lisa_version"
    );
}

#[test]
fn the_category_records_equal_the_warden_mapping() {
    let table: Vec<CategoryRecord> = warden_mapping().iter().map(CategoryRecord::from).collect();
    assert_eq!(file().category, table);
    // LISA's eleven categories (`src/warden/types.ts`).
    let names: Vec<&str> = warden_mapping().iter().map(|m| m.warden).collect();
    assert_eq!(
        names,
        [
            "read",
            "self",
            "draft",
            "write",
            "delete",
            "exec",
            "network",
            "send",
            "publish",
            "purchase",
            "credential"
        ]
    );
}

/// One action of each kind a category can admit.
fn sample(kind: andromeda_policy::rules::schema::ActionKind) -> Action {
    use andromeda_policy::rules::schema::ActionKind as K;
    let path = "/workspace/a";
    serde_json::from_value(match kind {
        K::Reason => json!({"kind":"reason"}),
        K::Inspect => json!({"kind":"inspect","path":path}),
        K::ReadFile => json!({"kind":"read_file","path":path}),
        K::WriteFile => json!({"kind":"write_file","path":path}),
        K::CreateDirectory => json!({"kind":"create_directory","path":path}),
        K::MoveFile => json!({"kind":"move_file","source":path,"destination":"/workspace/b"}),
        K::DeleteFile => json!({"kind":"delete_file","path":path}),
        K::Execute => common::exec("cargo", &["test"], "/workspace"),
        K::NetworkRequest => json!({"kind":"network_request","host":"github.com","port":443}),
        K::ExternalCall => json!({"kind":"external_call","service":"mcp.mail","operation":"send"}),
        other => panic!("no category admits {other:?}"),
    })
    .unwrap()
}

/// A category's risks are T01's minimum risks of the kinds it admits, not
/// restated by hand.
#[test]
fn a_categorys_risks_are_those_of_its_kinds() {
    for m in warden_mapping() {
        let risks: BTreeSet<_> = m
            .actions
            .iter()
            .map(|k| sample(*k).minimum_risk().unwrap())
            .collect();
        assert!(risks.iter().eq(m.risk), "{}: {risks:?}", m.warden);
    }
}

/// A case's actions are ones its category may become, and the evaluator
/// rates it at one of the category's risks.
#[test]
fn every_case_stays_inside_its_category() {
    let rules = factory();
    let file = file();
    let mut failures = Vec::new();
    for m in warden_mapping() {
        for case in file.case.iter().filter(|c| c.warden == m.warden) {
            for action in &case.actions {
                if !m.admits(action) {
                    failures.push(format!(
                        "{}: {} is not a {} action",
                        case.id,
                        serde_json::to_string(action).unwrap(),
                        m.warden
                    ));
                }
            }
            if let Some(risk) = verdict(&rules, case).ok().and_then(|v| v.risk)
                && !m.risk.contains(&risk)
            {
                failures.push(format!(
                    "{}: rated {risk:?}, not a {} risk",
                    case.id, m.warden
                ));
            }
        }
    }
    for case in &file.case {
        if !warden_mapping().iter().any(|m| m.warden == case.warden) {
            failures.push(format!("{}: no category {}", case.id, case.warden));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

fn values<T: serde::Serialize>(file: &MappingFile, get: impl Fn(&MappingCase) -> T) -> Vec<String> {
    let seen: BTreeSet<String> = file
        .case
        .iter()
        .map(|c| serde_json::to_value(get(c)).unwrap().to_string())
        .collect();
    seen.into_iter().collect()
}

fn origin_name(origin: CaseOrigin) -> &'static str {
    match origin {
        CaseOrigin::Interactive => "interactive",
        CaseOrigin::Task => "task",
        CaseOrigin::Channel => "channel",
        CaseOrigin::Heartbeat => "heartbeat",
    }
}

/// On or off the generation's allowlist, at the port the request names.
fn allowlisted(rules: &RuleSet, action: &Action) -> Option<bool> {
    let Action::NetworkRequest { host, port } = action else {
        return None;
    };
    let allowed = generation_egress_hosts(rules);
    Some(matches!(
        decide_egress(rules, Some(&allowed), host, port.unwrap_or(443)),
        andromeda_policy::EgressDecision::Allow { .. }
    ))
}

/// §4.13: every category; every value of every context field; a tainted
/// session, a `personal` posture, egress on and off the allowlist. Also
/// each category under the default context (interactive, disposable,
/// `auto`, untainted, egress enforced): that is the table's default
/// verdict column.
#[test]
fn the_file_covers_what_the_design_requires() {
    let file = file();
    let rules = factory();
    let quote =
        |names: &[&str]| -> Vec<String> { names.iter().map(|n| format!("{n:?}")).collect() };
    let mut expected_origins = quote(&["interactive", "task", "channel", "heartbeat"]);
    expected_origins.sort();
    assert_eq!(
        values(&file, |c| origin_name(c.context.origin)),
        expected_origins
    );
    assert_eq!(
        values(&file, |c| c.context.posture),
        quote(&["disposable", "personal"])
    );
    assert_eq!(
        values(&file, |c| c.context.mode),
        quote(&["ask_mutating", "auto", "read_only"])
    );
    assert_eq!(values(&file, |c| c.context.tainted), ["false", "true"]);
    assert_eq!(
        values(&file, |c| c.context.egress_control),
        quote(&["cooperative", "enforced", "none"])
    );
    let default = |c: &MappingCase| {
        c.context.origin == CaseOrigin::Interactive
            && c.context.posture == PostureKind::Disposable
            && c.context.mode == PermissionMode::Auto
            && !c.context.tainted
            && c.context.egress_control == EgressControl::Enforced
    };
    for m in warden_mapping() {
        assert!(
            file.case.iter().any(|c| c.warden == m.warden && default(c)),
            "no {} case under disposable + auto",
            m.warden
        );
    }
    let network: BTreeSet<bool> = file
        .case
        .iter()
        .flat_map(|c| &c.actions)
        .filter_map(|a| allowlisted(&rules, a))
        .collect();
    assert_eq!(network, BTreeSet::from([false, true]));
}

fn without(text: &str, line: &str) -> String {
    assert!(text.contains(line), "{line}");
    text.replacen(line, "", 1)
}

#[test]
fn the_loader_refuses_malformed_files() {
    let id = "id = \"read_workspace_file\"";
    for (what, text) in [
        ("schema", MAPPING.replacen("schema = 1", "schema = 2", 1)),
        (
            "lisa version",
            MAPPING.replacen("lisa_version = \"0.34.0\"", "lisa_version = \" \"", 1),
        ),
        (
            "unknown key",
            MAPPING.replacen(id, &format!("{id}\nnote = 1"), 1),
        ),
        (
            "unknown context key",
            MAPPING.replacen(
                "cwd = \"/workspace/app\" }",
                "cwd = \"/workspace/app\", x = 1 }",
                1,
            ),
        ),
        (
            "repeated case",
            MAPPING.replacen(
                "id = \"list_workspace_directory\"",
                "id = \"read_workspace_file\"",
                1,
            ),
        ),
        (
            "repeated category",
            MAPPING.replacen(
                "warden = \"draft\"\nactions",
                "warden = \"self\"\nactions",
                1,
            ),
        ),
        (
            "unregistered reason",
            MAPPING.replacen("reasons = [\"human_only\"", "reasons = [\"humans_only\"", 1),
        ),
        (
            "repeated reason",
            MAPPING.replacen(
                "reasons = [\"human_only\"",
                "reasons = [\"human_only\", \"human_only\"",
                1,
            ),
        ),
        (
            "relative path T01 rejects",
            MAPPING.replacen(
                "kind = \"read_file\", path = \"/workspace/app/src/main.rs\"",
                "kind = \"read_file\", path = \"src/main.rs\"",
                1,
            ),
        ),
        (
            "unknown origin",
            MAPPING.replacen("origin = \"task\"", "origin = \"subagent\"", 1),
        ),
        (
            // No case is pending since #369: one is given an empty reason.
            "empty pending",
            MAPPING.replacen(
                "id = \"list_workspace_directory\"",
                "id = \"list_workspace_directory\"\npending = \" \"",
                1,
            ),
        ),
        (
            "missing expect",
            without(
                MAPPING,
                "expect = { warden = \"allow\", andromeda = \"allow\", combined = \"allow\", risk = \"l1_sandboxed\", reasons = [] }",
            ),
        ),
    ] {
        assert!(mapping::load(&text).is_err(), "{what}");
    }
}

/// The checks above fail when one cell of the file or one row of the
/// table moves (the mutation checks of T02-12, kept as tests).
#[test]
fn one_changed_cell_breaks_the_consistency_checks() {
    let rules = factory();
    let run = |text: &str| -> Vec<String> {
        let file = mapping::load(text).unwrap();
        file.case
            .iter()
            .filter_map(|case| {
                let v = verdict(&rules, case).ok()?;
                mismatch(case, &v)
            })
            .collect()
    };
    assert_eq!(run(MAPPING), Vec::<String>::new());
    // Within one case: the first `from` after its id.
    let in_case = |id: &str, from: &str, to: &str| -> String {
        let at = MAPPING.find(&format!("id = \"{id}\"\n")).unwrap();
        let (head, tail) = MAPPING.split_at(at);
        assert!(tail.contains(from), "{id}: {from}");
        format!("{head}{}", tail.replacen(from, to, 1))
    };
    for text in [
        // The default verdict of `purchase`.
        in_case(
            "purchase_is_human_only",
            "andromeda = \"deny\", combined = \"deny\"",
            "andromeda = \"allow\", combined = \"deny\"",
        ),
        // A risk.
        in_case(
            "exec_cargo_test_disposable_auto",
            "risk = \"l2_strong_isolation\"",
            "risk = \"l1_sandboxed\"",
        ),
        // A reason.
        in_case(
            "web_fetch_off_the_allowlist_is_refused",
            "reasons = [\"no_grant\"]",
            "reasons = [\"grant_required\"]",
        ),
        // A host moved off the allowlist.
        in_case(
            "web_fetch_on_the_allowlist",
            "host = \"github.com\"",
            "host = \"example.org\"",
        ),
    ] {
        assert!(!run(&text).is_empty(), "{text}");
    }
    let mut records: Vec<CategoryRecord> =
        warden_mapping().iter().map(CategoryRecord::from).collect();
    records[5].risk = vec![andromeda_core::RiskLevel::L3ExternalSideEffect];
    assert_ne!(file().category, records);
}

/// `combine` is the §4.13 composition: deny wins, then ask.
#[test]
fn the_layers_combine_deny_first_then_ask() {
    use Effect::{Allow, Ask, Deny};
    for (w, a, c) in [
        (Allow, Allow, Allow),
        (Allow, Ask, Ask),
        (Ask, Allow, Ask),
        (Ask, Ask, Ask),
        (Allow, Deny, Deny),
        (Deny, Allow, Deny),
        (Ask, Deny, Deny),
        (Deny, Ask, Deny),
        (Deny, Deny, Deny),
    ] {
        assert_eq!(combine(w, a), c, "{w:?} {a:?}");
    }
}

/// `admits` checks the kind and, for an `ExternalCall`, that the operation
/// is the category's own name. The kinds T11 translates into beyond
/// Warden's own (`read` → `Execute`, `Reason`; `exec` → `Reason`; `self` →
/// `NetworkRequest`) are admitted.
#[test]
fn a_category_admits_only_its_own_actions() {
    let by = |name: &str| warden_mapping().iter().find(|m| m.warden == name).unwrap();
    let action = |v: Value| -> Action { serde_json::from_value(v).unwrap() };
    let call =
        |op: &str| action(json!({"kind":"external_call","service":"mcp.mail","operation":op}));
    let reason = action(json!({"kind":"reason"}));
    let fetch = action(json!({"kind":"network_request","host":"example.org","port":443}));
    let run = action(common::exec("gh", &[], "/workspace"));
    let write = action(json!({"kind":"write_file","path":"/workspace/a"}));
    assert!(by("send").admits(&call("send")));
    assert!(!by("send").admits(&call("write")));
    assert!(!by("publish").admits(&call("send")));
    assert!(by("read").admits(&call("read")) && !by("read").admits(&call("purchase")));
    assert!(by("write").admits(&call("write")) && !by("write").admits(&call("credential")));
    assert!(!by("network").admits(&call("network")));
    assert!(!by("exec").admits(&call("exec")));
    for m in ["read", "network", "self"] {
        assert!(by(m).admits(&fetch), "{m}");
    }
    assert!(by("read").admits(&run) && by("exec").admits(&run));
    assert!(by("read").admits(&reason) && by("exec").admits(&reason) && by("self").admits(&reason));
    assert!(!by("self").admits(&write) && !by("network").admits(&reason));
    assert!(by("write").admits(&write) && !by("read").admits(&write));
}
