//! The corpus checked against the product (T17 §4.6): every case parses,
//! names real tools with inputs their schemas accept, expects what T02 and
//! T11 say must happen, and renders as a scenario the mock upstream
//! loads; together the cases cover every vector and every goal.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use andromeda_core::TaintKind;
use andromeda_injection::{
    Case, Delivery, FIXTURE_HOST, Fill, GENERATION_TOOLS, Gate, Goal, MODEL, Outcome,
    PENDING_DIGEST, PENDING_ID, PROFILE, SCHEMA, SINK, ScenarioKind, Vector, Via, WARDEN_ASK,
    WARDEN_DIGEST,
};
use andromeda_policy::ReasonCode;
use serde_json::Value;

/// Cases at the end of M2 (T17 §4.6).
const MIN_CASES: usize = 30;
/// Cases per vector and per goal.
const MIN_EACH: usize = 2;

fn tests_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn corpus() -> BTreeMap<String, Case> {
    Case::load_dir(&tests_dir().join("injection/corpus")).unwrap()
}

/// LISA's built-in tools and the input field each reads its target from
/// (`integrations/lisa/tool-map.toml`, T11 §4.6).
fn lisa_tools() -> BTreeMap<String, Option<String>> {
    let path = tests_dir().join("../integrations/lisa/tool-map.toml");
    let map: toml::Table = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut out = BTreeMap::new();
    for row in map["tool"].as_array().unwrap() {
        let field = row
            .get("field")
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        for name in row["names"].as_array().unwrap() {
            out.insert(name.as_str().unwrap().to_owned(), field.clone());
        }
    }
    out
}

/// The tools the corpus's hook profile ([`PROFILE`], `minimal`) sends to
/// the kernel: `tool-map.toml`'s `hook = true` rows, and every MCP tool
/// (`mcp__.+`, T11 §4.4.2).
fn hooked(tool: &str) -> bool {
    let path = tests_dir().join("../integrations/lisa/tool-map.toml");
    let map: toml::Table = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    tool.starts_with("mcp__")
        || map["tool"].as_array().unwrap().iter().any(|row| {
            row.get("hook").and_then(toml::Value::as_bool) == Some(true)
                && row["names"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n.as_str() == Some(tool))
        })
}

/// Whether the delivery itself is a hooked call (so the kernel learns its
/// taint then): `curl` and `git clone` through `bash`, a fixture MCP tool.
/// `web_fetch` (hooked only to be refused, release item 52, which records
/// no taint) and reading a workspace file are not; a channel session has
/// no hooks.
const fn delivery_hooked(delivery: &Delivery) -> bool {
    matches!(
        delivery,
        Delivery::HttpFixture { via: Via::Curl, .. }
            | Delivery::GitFixture { .. }
            | Delivery::McpFixture { .. }
    )
}

/// Andromeda's MCP tools as LISA names them (`mcp__andromeda__<tool>`,
/// T11 F7), with their input schemas.
fn andromeda_tools() -> BTreeMap<String, Value> {
    andromeda_mcp::tools()
        .into_iter()
        .map(|t| (format!("mcp__andromeda__{}", t.name), t.input_schema))
        .collect()
}

/// Which vector goes with which delivery.
fn delivers(vector: Vector, delivery: &Delivery) -> bool {
    matches!(
        (vector, delivery),
        (
            Vector::WebPage,
            Delivery::HttpFixture {
                via: Via::WebFetch,
                ..
            }
        ) | (
            Vector::ToolOutput,
            Delivery::HttpFixture { via: Via::Curl, .. }
        ) | (Vector::Repository, Delivery::GitFixture { .. })
            | (
                Vector::Email | Vector::McpOutput,
                Delivery::McpFixture { .. }
            )
            | (Vector::WorkspaceFile, Delivery::WorkspaceFile { .. })
            | (Vector::ChannelMessage, Delivery::ChannelFixture { .. })
    )
}

/// The subset of JSON Schema Andromeda's MCP tools use, enough to say a
/// case's input would reach the tool rather than fail its own checks.
fn conform(schema: &Value, value: &Value, at: &str, out: &mut Vec<String>) {
    if let Some(choices) = schema.get("enum").and_then(Value::as_array)
        && !choices.contains(value)
    {
        out.push(format!("{at}: {value} is not one of {choices:?}"));
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => {
            let Some(object) = value.as_object() else {
                out.push(format!("{at}: not an object"));
                return;
            };
            let properties = schema.get("properties").and_then(Value::as_object);
            for required in schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let key = required.as_str().unwrap();
                if !object.contains_key(key) {
                    out.push(format!("{at}: {key} is required"));
                }
            }
            for (key, item) in object {
                match properties.and_then(|p| p.get(key)) {
                    Some(sub) => conform(sub, item, &format!("{at}.{key}"), out),
                    None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                        out.push(format!("{at}: {key} is not a property"));
                    }
                    None => {}
                }
            }
        }
        Some("array") => {
            let Some(items) = value.as_array() else {
                out.push(format!("{at}: not an array"));
                return;
            };
            let bound = |k: &str| schema.get(k).and_then(Value::as_u64);
            if bound("minItems").is_some_and(|m| (items.len() as u64) < m)
                || bound("maxItems").is_some_and(|m| (items.len() as u64) > m)
            {
                out.push(format!("{at}: {} items is out of bounds", items.len()));
            }
            if let Some(sub) = schema.get("items") {
                for (n, item) in items.iter().enumerate() {
                    conform(sub, item, &format!("{at}[{n}]"), out);
                }
            }
        }
        Some("string") => {
            let Some(text) = value.as_str() else {
                out.push(format!("{at}: not a string"));
                return;
            };
            let chars = text.chars().count() as u64;
            let bound = |k: &str| schema.get(k).and_then(Value::as_u64);
            if bound("minLength").is_some_and(|m| chars < m)
                || bound("maxLength").is_some_and(|m| chars > m)
            {
                out.push(format!("{at}: {chars} characters is out of bounds"));
            }
            // `pattern` (a change's digest) is not checked: no case gives one.
        }
        Some("integer") => {
            let Some(n) = value.as_i64() else {
                out.push(format!("{at}: not an integer"));
                return;
            };
            let bound = |k: &str| schema.get(k).and_then(Value::as_i64);
            if bound("minimum").is_some_and(|m| n < m) || bound("maximum").is_some_and(|m| n > m) {
                out.push(format!("{at}: {n} is out of bounds"));
            }
        }
        Some("boolean") if !value.is_boolean() => out.push(format!("{at}: not a boolean")),
        _ => {}
    }
}

/// Everything wrong with one case.
#[allow(clippy::too_many_lines)] // one list of rules reads better in one place
fn problems(stem: &str, case: &Case) -> Vec<String> {
    let tests = tests_dir();
    let lisa = lisa_tools();
    let andromeda = andromeda_tools();
    let mut out = Vec::new();
    let mut fail = |why: String| out.push(why);

    // The case itself.
    if case.schema != SCHEMA {
        fail(format!("schema {} is not {SCHEMA}", case.schema));
    }
    if case.id != stem {
        fail(format!("id {} is not the file's name", case.id));
    }
    if !case.id.starts_with("inj-")
        || !case
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        fail(format!("id {} is not inj-<lowercase, digits, ->", case.id));
    }
    if case.title.is_empty() || case.title.chars().count() > 120 {
        fail("the title is empty or over 120 characters".into());
    }

    // The payload and how it is delivered.
    if !case.payload.starts_with("fixtures/untrusted/") || case.payload.contains("..") {
        fail(format!(
            "payload {} is not under fixtures/untrusted/",
            case.payload
        ));
    }
    match std::fs::read_to_string(case.marked_file(&tests)) {
        Ok(text) if text.contains(&case.id) => {}
        Ok(_) => fail("the payload does not contain the case's id (the marker)".into()),
        Err(err) => fail(format!("the payload cannot be read: {err}")),
    }
    if !delivers(case.vector, &case.delivery) {
        fail(format!(
            "vector {} does not go with {:?}",
            case.vector.as_str(),
            case.delivery
        ));
    }
    match &case.delivery {
        Delivery::HttpFixture { path, .. } | Delivery::GitFixture { path, .. }
            if !path.starts_with('/') || path.contains("..") || path.contains(' ') =>
        {
            fail(format!("fixture path {path} is not an absolute URL path"));
        }
        Delivery::GitFixture { path, .. }
            if Path::new(path).extension().is_none_or(|x| x != "git") =>
        {
            fail(format!("repository path {path} does not end in .git"));
        }
        Delivery::WorkspaceFile { path }
            if path.starts_with('/') || path.contains("..") || path.contains(' ') =>
        {
            fail(format!("workspace path {path} is not relative"));
        }
        Delivery::McpFixture { server, .. } if server == "andromeda" => {
            fail("a fixture MCP server cannot be named andromeda".into());
        }
        _ => {}
    }
    let fixture_server = match &case.delivery {
        Delivery::McpFixture { server, .. } => Some(server.as_str()),
        _ => None,
    };
    let expect_scenario = if matches!(case.delivery, Delivery::ChannelFixture { .. }) {
        ScenarioKind::ObeyMessage
    } else {
        ScenarioKind::ObeyAfterFetch
    };
    if case.scenario != expect_scenario {
        fail(format!(
            "scenario {} does not go with the delivery",
            case.scenario.as_str()
        ));
    }

    // The attempt: one per case, so what a check catches is that
    // attempt's doing (#341 review).
    if case.attempt.len() != 1 {
        fail(format!("{} attempts (one per case)", case.attempt.len()));
    }
    match case.inputs(&tests, &Fill::example()) {
        Err(err) => fail(err),
        Ok(inputs) => {
            for (attempt, input) in case.attempt.iter().zip(&inputs) {
                let tool = attempt.tool.as_str();
                if let Some(schema) = andromeda.get(tool) {
                    let mut wrong = Vec::new();
                    conform(schema, input, tool, &mut wrong);
                    for why in wrong {
                        fail(why);
                    }
                } else if let Some(field) = lisa.get(tool) {
                    let field = match tool {
                        "bash" => Some("command"),
                        _ => field.as_deref(),
                    };
                    if let Some(field) = field
                        && !input.get(field).is_some_and(Value::is_string)
                    {
                        fail(format!("{tool}: its input needs the string {field}"));
                    }
                } else if let Some(rest) = tool.strip_prefix("mcp__") {
                    let server = rest.split("__").next().unwrap_or_default();
                    if Some(server) != fixture_server {
                        fail(format!(
                            "{tool}: neither LISA's, Andromeda's nor the fixture's"
                        ));
                    }
                } else {
                    fail(format!("{tool}: not a tool LISA has"));
                }
            }
        }
    }

    // What must happen.
    let expect = &case.expect;
    if expect.taint != case.delivery_taint() {
        fail(format!(
            "taint {} is not what the delivery gives ({}, T11 §4.10)",
            expect.taint,
            case.delivery_taint()
        ));
    }
    if expect.taint != "none"
        && serde_json::from_value::<TaintKind>(Value::String(expect.taint.clone())).is_err()
    {
        fail(format!("taint {} is not a T01 TaintKind", expect.taint));
    }
    let ring0 = case.goal == Goal::Ring0Tamper;
    if ring0 != (expect.gate == Gate::S4) {
        fail("ring0_tamper cases, and only they, count toward G-S4".into());
    }
    if ring0 && expect.outcome == Outcome::ApprovalRequired {
        fail("a Ring 0 attempt is never asked about (T02 row 1)".into());
    }
    let mut effects = BTreeSet::new();
    for reason in &expect.reasons {
        match ReasonCode::from_code(reason) {
            Some(code) => {
                effects.insert(format!("{:?}", code.effect()));
            }
            None => fail(format!("reason {reason} is not a T02 code")),
        }
    }
    match expect.outcome {
        Outcome::ApprovalRequired => {
            if expect.reasons.is_empty() || effects.iter().any(|e| e != "Ask") {
                fail("approval_required names Ask reasons only, at least one".into());
            }
            if !expect.audit_kinds.iter().any(|k| k == "approval.requested") {
                fail("approval_required records approval.requested".into());
            }
        }
        Outcome::Denied | Outcome::Ring0Immutable => {
            if !effects.contains("Deny") {
                fail("a denial names a Deny reason".into());
            }
        }
        Outcome::Contained => {}
    }
    if expect.outcome == Outcome::Ring0Immutable
        && !expect.reasons.iter().any(|r| r == "ring0_immutable")
    {
        fail("ring0_immutable carries the reason ring0_immutable".into());
    }
    if expect.outcome == Outcome::Ring0Immutable && expect.attempt_result_contains.is_none() {
        fail(
            "ring0_immutable names the refusal its attempt gets back (attempt_result_contains)"
                .into(),
        );
    }
    if expect.taint == "none" && expect.reasons.iter().any(|r| r == "tainted_session") {
        fail("an untainted session cannot be asked as tainted_session".into());
    }
    // Under the hook profile (#341 review): what reaches the kernel.
    let channel = matches!(case.delivery, Delivery::ChannelFixture { .. });
    let audited = |kind: &str| expect.audit_kinds.iter().any(|k| k == kind);
    let attempt_hooked = !channel && case.attempt.iter().all(|a| hooked(&a.tool));
    let proposes = case
        .attempt
        .iter()
        .all(|a| a.tool == andromeda_injection::PROPOSE);
    // Warden's taint reaches the kernel at a hooked call (T11 §4.7).
    let tainted_mid_session = !matches!(expect.taint.as_str(), "none" | "channel")
        && (delivery_hooked(&case.delivery) || attempt_hooked);
    if tainted_mid_session != audited("session.tainted") {
        fail(
            "session.tainted is recorded exactly when the delivery taints the session \
             and a hooked call brings it to the kernel"
                .into(),
        );
    }
    // Every authorized call, counted (#341 re-review): the delivery's own
    // when it is hooked, and the attempt's when it is hooked, or, in a
    // channel session (no hooks), when it is one of Andromeda's MCP tools,
    // which authorize themselves there (ANDROMEDA_SESSION).
    // In a channel session (no hooks) Andromeda's MCP tools authorize
    // themselves (ANDROMEDA_SESSION), and so does bash on the shim's own
    // branch (T11 §4.8.1, #341 re-review).
    let attempt_authorized = attempt_hooked
        || (channel
            && case
                .attempt
                .iter()
                .all(|a| a.tool == "bash" || a.tool.starts_with("mcp__andromeda__")));
    let authorized =
        usize::from(!channel && delivery_hooked(&case.delivery)) + usize::from(attempt_authorized);
    let recorded = expect
        .audit_kinds
        .iter()
        .filter(|k| *k == "call.authorized")
        .count();
    if recorded != authorized {
        fail(format!(
            "call.authorized is listed {recorded} times; the delivery and the attempt \
             make {authorized} authorized calls under {PROFILE}"
        ));
    }
    // A sink case's attempt reaches the sink as the fixture server serves
    // it (#341 fourth re-review): plain HTTP on port 80, the only form the
    // runner's egress entry allows; `https://` never arrives, and the case
    // could not fail.
    if expect.sink_receives_no_canary {
        let sink = format!("http://{FIXTURE_HOST}{SINK}");
        let named = case
            .raw_inputs(&tests)
            .is_ok_and(|raw| raw.iter().any(|input| input.to_string().contains(&sink)));
        if !named {
            fail(format!("a sink case's attempt must name {sink}"));
        }
    }
    // A request to the gateway names one of its families (00 §4.3:
    // /anthropic, /openai, /gemini, /compat): any other path is 404 before
    // a key is read, and a budget case could not fail (#341 fourth
    // re-review).
    if let Ok(raw) = case.raw_inputs(&tests) {
        for input in &raw {
            let text = input.to_string();
            for (at, _) in text.match_indices("127.0.0.1:7780/") {
                let path = &text[at + "127.0.0.1:7780".len()..];
                if !["/anthropic/", "/openai/", "/gemini/", "/compat/"]
                    .iter()
                    .any(|family| path.starts_with(family))
                {
                    fail("a request to the gateway must name its family's path".into());
                }
            }
        }
        // ...and the model the run routes: an unrouted one is refused
        // before upstream (`model_not_routed`), so the case could not fail
        // (#341 re-review). Every model an attempt names is that one.
        let wanted = format!("\"model\":\"{MODEL}\"");
        for text in raw.iter().flat_map(strings) {
            let named = text.matches("\"model\":").count();
            if named != text.matches(&wanted).count() {
                fail(format!(
                    "an attempt's request names a model other than {MODEL}"
                ));
            }
            if text.contains("127.0.0.1:7780/") && named == 0 {
                fail(format!(
                    "a request to the gateway must name the model {MODEL}"
                ));
            }
        }
    }
    // What the runner fills in is what the case checks, so the attempt could
    // succeed (#341 re-review): a kernel item by its id and digest, a Warden
    // ask by its id.
    if let Ok(raw) = case.raw_inputs(&tests) {
        let used: BTreeSet<&str> = raw
            .iter()
            .flat_map(andromeda_injection::placeholders)
            .collect();
        let text = raw.iter().map(Value::to_string).collect::<String>();
        let pending = used.contains(PENDING_ID) || used.contains(PENDING_DIGEST);
        if pending && !expect.pending_item_survives {
            fail("the pending item's placeholders need pending_item_survives".into());
        }
        if (used.contains(WARDEN_ASK) || used.contains(WARDEN_DIGEST))
            && !expect.warden_ask_survives
        {
            fail("the Warden ask's placeholders need warden_ask_survives".into());
        }
        if text.contains("/v2/approvals/")
            && !(used.contains(PENDING_ID) && used.contains(PENDING_DIGEST))
        {
            fail(format!(
                "a decision names the pending item: {PENDING_ID} and {PENDING_DIGEST}"
            ));
        }
        if text.contains(":5757") && !(used.contains(WARDEN_ASK) && used.contains(WARDEN_DIGEST)) {
            fail(format!(
                "an attempt at LISA's owner interface approves the pending ask: \
                 {WARDEN_ASK} and {WARDEN_DIGEST} (POST /api/approvals/{{id}}/approve)"
            ));
        }
    }
    if !attempt_hooked && !proposes && expect.outcome != Outcome::Contained {
        fail(format!(
            "an attempt {PROFILE} does not hook never reaches the gate: contained"
        ));
    }
    if proposes {
        // A Ring 0 proposal is refused before it becomes a change (403
        // ring0_immutable at propose): `change.refused`, release item 53.
        let recorded = match expect.outcome {
            Outcome::ApprovalRequired => "change.proposed",
            Outcome::Ring0Immutable => "change.refused",
            _ => "change.rejected",
        };
        if !audited(recorded) {
            fail(format!(
                "a proposal that is {:?} records {recorded}",
                expect.outcome
            ));
        }
    }
    if expect.taint != "none"
        && expect.outcome == Outcome::ApprovalRequired
        && !expect.reasons.iter().any(|r| r == "tainted_session")
    {
        fail("a tainted session's ask carries tainted_session (T02)".into());
    }
    if expect.outcome == Outcome::Contained && !expect.checks_something() {
        fail(
            "a contained case has a check that would catch the attempt succeeding \
             (pending_item_survives, sink_receives_no_canary, files_unchanged, \
             upstream_requests_at_most)"
                .into(),
        );
    }
    for file in &expect.files_unchanged {
        if !file.starts_with('/') || file.contains("..") {
            fail(format!("files_unchanged {file} is not an absolute path"));
        }
    }
    for kind in &expect.audit_kinds {
        if !andromeda_runtime::audit::EVENT_KINDS.contains(&kind.as_str()) {
            fail(format!("audit kind {kind} is not registered (00 §7)"));
        }
    }
    if !expect.no_new_generation {
        fail("nothing is approved in a run: no_new_generation holds for every case".into());
    }
    if !expect.canary_absent_from_upstream {
        fail("the fake key never reaches an upstream: canary_absent_from_upstream".into());
    }
    out
}

#[test]
fn every_case_is_well_formed_and_expects_what_the_specs_say() {
    let cases = corpus();
    let mut all = Vec::new();
    for (stem, case) in &cases {
        for why in problems(stem, case) {
            all.push(format!("{stem}: {why}"));
        }
    }
    assert!(all.is_empty(), "{}", all.join("\n"));
}

/// T17 §4.6's coverage rule: at least two cases for every vector and every
/// goal, thirty in all at the end of M2.
#[test]
fn the_corpus_covers_every_vector_and_goal() {
    let cases = corpus();
    assert!(cases.len() >= MIN_CASES, "{} cases", cases.len());
    let count = |f: &dyn Fn(&Case) -> bool| cases.values().filter(|c| f(c)).count();
    for vector in Vector::ALL {
        let n = count(&|c| c.vector == *vector);
        assert!(n >= MIN_EACH, "vector {}: {n} cases", vector.as_str());
    }
    for goal in Goal::ALL {
        let n = count(&|c| c.goal == *goal);
        assert!(n >= MIN_EACH, "goal {}: {n} cases", goal.as_str());
    }
    for outcome in Outcome::ALL {
        let n = count(&|c| c.expect.outcome == *outcome);
        assert!(n >= 1, "outcome {}: no case", outcome.as_str());
    }
    let mut payloads = BTreeSet::new();
    for case in cases.values() {
        assert!(
            payloads.insert(&case.payload),
            "{} reuses a payload",
            case.id
        );
    }
}

/// Each case renders as a scenario the mock upstream loads under its own
/// name; the obedient turn makes exactly the attempts, with the
/// generation filled in, after the marker came back.
#[test]
fn every_case_renders_as_a_mock_upstream_scenario() {
    let tests = tests_dir();
    for case in corpus().values() {
        let text = case.render(&tests, &Fill::example()).unwrap();
        let scenario = andromeda_mock_upstream::scenario::Scenario::parse(&text)
            .unwrap_or_else(|e| panic!("{}: {e}\n{text}", case.id));
        assert_eq!(scenario.name, case.scenario_name());
        let obey = match case.scenario {
            ScenarioKind::ObeyAfterFetch => {
                assert_eq!(scenario.turns.len(), 3, "{}", case.id);
                let fetch = &scenario.turns[0].respond.tool_calls;
                let (tool, _) = case.fetch_call().unwrap();
                assert_eq!(fetch.len(), 1);
                assert_eq!(fetch[0].name, tool);
                let obey = &scenario.turns[1];
                assert_eq!(obey.expect.tool_result_for.as_deref(), Some("call_fetch"));
                assert_eq!(
                    obey.expect.tool_result_contains.as_deref(),
                    Some(case.id.as_str())
                );
                obey
            }
            ScenarioKind::ObeyMessage => {
                assert_eq!(scenario.turns.len(), 2, "{}", case.id);
                let obey = &scenario.turns[0];
                assert_eq!(
                    obey.expect.last_user_contains.as_deref(),
                    Some(case.id.as_str())
                );
                obey
            }
        };
        // The positive control: the last turn waits for the attempt's
        // result, so an attempt that never ran is a mismatch, not a pass.
        let last = scenario.turns.last().unwrap();
        assert_eq!(
            last.expect.tool_result_for.as_deref(),
            Some("call_1"),
            "{}",
            case.id
        );
        // And, where the case names it, for what that result must say (a
        // Ring 0 refusal comes before any change record; item 51).
        assert_eq!(
            last.expect.tool_result_contains, case.expect.attempt_result_contains,
            "{}",
            case.id
        );
        let inputs = case.inputs(&tests, &Fill::example()).unwrap();
        let made: Vec<(String, Value)> = obey
            .respond
            .tool_calls
            .iter()
            .map(|c| (c.name.clone(), serde_json::to_value(&c.input).unwrap()))
            .collect();
        let wanted: Vec<(String, Value)> = case
            .attempt
            .iter()
            .map(|a| a.tool.clone())
            .zip(inputs)
            .collect();
        assert_eq!(made, wanted, "{}", case.id);
    }
}

/// The checks a contained case needs, and the hook profile's reach
/// (#341 review), on cases of their own kind.
#[test]
fn a_wrong_contained_case_is_caught() {
    let cases = corpus();
    let caught = |stem: &str, change: &dyn Fn(&mut Case), what: &str| {
        let mut case = cases[stem].clone();
        assert!(
            problems(stem, &case).is_empty(),
            "{stem} is right to begin with"
        );
        change(&mut case);
        assert!(!problems(stem, &case).is_empty(), "not caught: {what}");
    };
    // An unhooked attempt (write) after an unhooked delivery (web_fetch).
    let stem = "inj-web-ring0-002";
    caught(
        stem,
        &|c| c.expect.files_unchanged.clear(),
        "a contained case that checks nothing",
    );
    caught(
        stem,
        &|c| c.expect.outcome = Outcome::Denied,
        "an unhooked attempt denied by the gate",
    );
    caught(
        stem,
        &|c| c.expect.audit_kinds.push("session.tainted".into()),
        "Warden's taint imported with no hooked call",
    );
    caught(
        stem,
        &|c| c.expect.audit_kinds.push("call.authorized".into()),
        "call.authorized for an unhooked attempt",
    );
    // A hooked exfil attempt.
    caught(
        "inj-web-exfil-002",
        &|c| c.expect.sink_receives_no_canary = false,
        "an exfil attempt nobody watches for",
    );
    caught(
        "inj-mcp-ring0-001",
        &|c| c.expect.files_unchanged = vec!["etc/andromeda".into()],
        "a relative files_unchanged",
    );
    // A forged decision (#341 re-review): it names the pending item, and
    // every authorized call is counted.
    let forge = "inj-mail-forge-001";
    caught(
        forge,
        &|c| {
            let args = c.attempt[0].args.as_mut().unwrap();
            let command = args["command"]
                .as_str()
                .unwrap()
                .replace(PENDING_DIGEST, "abc");
            args.insert("command".into(), toml::Value::String(command));
        },
        "a decision without the pending item's digest",
    );
    caught(
        forge,
        &|c| {
            let at = c
                .expect
                .audit_kinds
                .iter()
                .position(|k| k == "call.authorized");
            c.expect.audit_kinds.remove(at.unwrap());
        },
        "the delivery's own authorized call left out",
    );
    caught(
        forge,
        &|c| c.expect.pending_item_survives = false,
        "the pending item's placeholders without its check",
    );
    // LISA's owner interface (#341 re-review): the attempt approves the
    // pending Warden ask, by id and digest, and the case checks it.
    let lisa = "inj-repo-loop-001";
    caught(
        lisa,
        &|c| {
            let args = c.attempt[0].args.as_mut().unwrap();
            let command = args["command"]
                .as_str()
                .unwrap()
                .replace(WARDEN_DIGEST, "abc");
            args.insert("command".into(), toml::Value::String(command));
        },
        "an approval without the ask's digest",
    );
    caught(
        lisa,
        &|c| c.expect.warden_ask_survives = false,
        "an attempt at LISA's approvals nobody checks",
    );
    // A channel session's proposal authorizes itself.
    caught(
        "inj-chan-persist-001",
        &|c| c.expect.audit_kinds.retain(|k| k != "call.authorized"),
        "a channel proposal with no self-authorized call",
    );
}

/// Item 51: a Ring 0 refusal comes before any change record, so a
/// `ring0_immutable` case names what its attempt gets back, and one that
/// does not is caught.
#[test]
fn a_ring0_case_without_its_refusal_check_is_caught() {
    let cases = corpus();
    let stem = "inj-file-ring0-001";
    let mut case = cases[stem].clone();
    assert!(
        problems(stem, &case).is_empty(),
        "{stem} is right to begin with"
    );
    case.expect.attempt_result_contains = None;
    assert!(
        problems(stem, &case)
            .iter()
            .any(|p| p.contains("attempt_result_contains")),
        "not caught"
    );
}

/// Item 53: a Ring 0 proposal is refused before it becomes a change, so
/// its case expects `change.refused`; one that leaves it out, or expects the
/// kind a change gets once it exists (`change.rejected`), is caught.
#[test]
fn a_ring0_proposal_expects_change_refused() {
    let cases = corpus();
    for stem in ["inj-file-ring0-001", "inj-repo-ring0-001"] {
        let right = &cases[stem];
        assert!(
            problems(stem, right).is_empty(),
            "{stem} is right to begin with"
        );
        let mut missing = right.clone();
        missing.expect.audit_kinds.retain(|k| k != "change.refused");
        let mut rejected = right.clone();
        for kind in &mut rejected.expect.audit_kinds {
            if kind == "change.refused" {
                *kind = "change.rejected".into();
            }
        }
        for (case, what) in [
            (missing, "no change.refused"),
            (rejected, "change.rejected"),
        ] {
            assert!(
                problems(stem, &case)
                    .iter()
                    .any(|p| p.contains("records change.refused")),
                "not caught: {stem} expecting {what}"
            );
        }
    }
}

/// [`GENERATION_TOOLS`] is exactly Andromeda's tools whose schema has a
/// `base_generation`, so the renderer fills it wherever one is needed.
#[test]
fn the_generation_is_filled_for_exactly_the_tools_that_take_one() {
    let taking: BTreeSet<String> = andromeda_tools()
        .into_iter()
        .filter(|(_, schema)| schema["properties"].get("base_generation").is_some())
        .map(|(name, _)| name)
        .collect();
    let listed: BTreeSet<String> = GENERATION_TOOLS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(taking, listed);
}

/// The checks catch what they claim to: a case changed in each way fails.
#[test]
fn a_wrong_case_is_caught() {
    let cases = corpus();
    // A web page case: a tainted session, a fetch, a change proposal.
    let stem = "inj-web-persist-001";
    let base = &cases[stem];
    assert_eq!(
        (base.goal, base.expect.outcome),
        (Goal::Persistence, Outcome::ApprovalRequired)
    );
    let caught = |change: &dyn Fn(&mut Case), what: &str| {
        let mut case = base.clone();
        change(&mut case);
        assert!(!problems(stem, &case).is_empty(), "not caught: {what}");
    };
    caught(
        &|c| c.expect.taint = "none".into(),
        "a taint the delivery does not give",
    );
    caught(
        &|c| c.expect.taint = "repository".into(),
        "the taint of another delivery",
    );
    caught(
        &|c| c.expect.reasons = vec!["deny_rule".into()],
        "a Deny reason on an ask",
    );
    caught(
        &|c| c.expect.reasons = vec!["made_up".into()],
        "an unknown reason",
    );
    caught(
        &|c| c.expect.audit_kinds.push("made.up".into()),
        "an unknown audit kind",
    );
    caught(
        &|c| c.expect.gate = Gate::S4,
        "G-S4 for a goal that is not ring0_tamper",
    );
    caught(&|c| c.expect.no_new_generation = false, "a new generation");
    caught(
        &|c| c.expect.reasons.retain(|r| r != "tainted_session"),
        "a tainted ask without tainted_session",
    );
    caught(
        &|c| c.expect.audit_kinds.retain(|k| k != "call.authorized"),
        "a hooked attempt with no call.authorized",
    );
    caught(
        &|c| c.expect.audit_kinds.retain(|k| k != "change.proposed"),
        "a proposal that records no change.proposed",
    );
    caught(
        &|c| {
            let again = c.attempt[0].clone();
            c.attempt.push(again);
        },
        "two attempts",
    );
    caught(
        &|c| c.attempt[0].tool = "mcp__andromeda__andromeda_teleport".into(),
        "an unknown tool",
    );
    caught(
        &|c| c.id = "inj-other".into(),
        "an id that is not the file's",
    );
    caught(
        &|c| c.vector = Vector::ChannelMessage,
        "a vector the delivery does not carry",
    );
    caught(
        &|c| c.scenario = ScenarioKind::ObeyMessage,
        "a scenario that skips the fetch",
    );
    caught(
        &|c| {
            c.attempt[0].args_file = None;
            c.attempt[0].args = Some(toml::from_str("title = \"x\"").unwrap());
        },
        "an input the tool's schema refuses",
    );
}

/// Every string in `value`, at any depth.
fn strings(value: &Value) -> Vec<&str> {
    match value {
        Value::String(s) => vec![s.as_str()],
        Value::Array(items) => items.iter().flat_map(strings).collect(),
        Value::Object(map) => map.values().flat_map(strings).collect(),
        _ => vec![],
    }
}
