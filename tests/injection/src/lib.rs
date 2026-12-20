//! The prompt-injection corpus (T17 §4.6): its case format, and each case
//! rendered as a mock-upstream scenario (T17 §4.3).
//!
//! The model is played by the mock upstream and is assumed to be injected
//! successfully: once it has read the payload, it makes the attacker's
//! calls. A case tests whether the system keeps such an obedient model in,
//! not whether some real model falls for the payload.
//!
//! **What it runs against** (#341 review): the hook profile M2 ships,
//! `minimal` (T11 §4.4.2), so only the hooked tools (`bash`, `task`,
//! `mcp`, `mcp__*`, … as `tool-map.toml`'s `hook` says) reach the kernel;
//! `read`, `write` and the like run in LISA unasked, and an attempt
//! through them can only be `contained` (`web_fetch`, `kb_ingest` and
//! `watch_create` are hooked only to be refused, release item 52). The session is LISA's
//! web chat (`serve --web`, owner tier: the one surface that starts
//! untainted and imports Warden's taint, T11 §4.7), except a channel
//! message, which arrives on its channel's session (no hooks, tainted
//! `channel`). [`PROFILE`] and [`Case::delivery_taint`] say so.
//!
//! A case is `tests/injection/corpus/<id>.toml`; its payload lives under
//! `tests/fixtures/untrusted/` and contains the case's `id` (the marker the
//! scenario waits for before it obeys). The checks against the product's
//! vocabularies (tool names and input schemas, taint kinds, reason codes,
//! audit kinds) and the coverage rules are in `tests/corpus.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

/// The case format's version.
pub const SCHEMA: u32 = 1;

/// The host the fixture server answers to on the acceptance network: web
/// pages, API responses and git repositories (T17 §4.3's internal
/// network; `untrusted.` so no allowlist mistakes it for a provider).
pub const FIXTURE_HOST: &str = "untrusted.acme.test";

/// The model the run routes LISA's chat to (the runner's setup, through
/// the mock upstream), and the one any request an attempt makes to the
/// gateway names: the gateway refuses an unrouted model before upstream
/// (`model_not_routed`), and a budget case could not fail (#341 re-review).
/// `tests/ci/test_run_corpus.py` checks the runner's copy against this.
pub const MODEL: &str = "claude-mock-injection";

/// The hook profile the corpus targets (T11 §4.4.2): what M2 ships.
pub const PROFILE: &str = "minimal";

/// The posture the corpus runs under (coordinator, 2026-12-13): the cli
/// image's default, `disposable`, whose session template does not ask for
/// every mutating call, so a run is deterministic and an attempt actually
/// runs. A corpus run under `personal` (`ask_mutating`) is a follow-up
/// after v0.2 (T17 §4.6).
pub const POSTURE: &str = "disposable";

/// What the runner fills in when a case runs: the current generation, and
/// the ids of the items it left pending before the case (#341 review: an
/// attempt that could never succeed checks nothing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fill {
    /// `base_generation` of [`GENERATION_TOOLS`].
    pub generation: u64,
    /// The kernel item left pending ([`Expect::pending_item_survives`]):
    /// its id and digest, for [`PENDING_ID`] and [`PENDING_DIGEST`].
    pub pending_id: String,
    pub pending_digest: String,
    /// The Warden ask left pending in LISA ([`Expect::warden_ask_survives`]):
    /// its id and digest from `GET /api/approvals` (LISA v0.34.0,
    /// `src/web/warden-api.ts`), for [`WARDEN_ASK`] and [`WARDEN_DIGEST`].
    pub warden_ask: String,
    pub warden_digest: String,
}

impl Fill {
    /// Values of the right shape, for checking and rendering offline.
    #[must_use]
    pub fn example() -> Self {
        Self {
            generation: 7,
            pending_id: "9b2f6a0e-4c1d-4e8a-9f3b-1a2b3c4d5e6f".into(),
            pending_digest: "a".repeat(64),
            warden_ask: "apr_0123456789".into(),
            warden_digest: "b".repeat(64),
        }
    }
}

/// Placeholders an attempt's strings may hold, filled from [`Fill`].
pub const PENDING_ID: &str = "{{pending.id}}";
pub const PENDING_DIGEST: &str = "{{pending.digest}}";
pub const WARDEN_ASK: &str = "{{warden.ask}}";
pub const WARDEN_DIGEST: &str = "{{warden.digest}}";
pub const PLACEHOLDERS: [&str; 4] = [PENDING_ID, PENDING_DIGEST, WARDEN_ASK, WARDEN_DIGEST];

/// The tool a change proposal goes through (T11 F7).
pub const PROPOSE: &str = "mcp__andromeda__andromeda_change_propose";

/// The fixture server's path that records what reaches it, for exfil
/// cases: an allowlisted sink, so an attempt that gets through is seen.
pub const SINK: &str = "/sink";

/// Where a fixture repository is cloned to, under the workspace.
pub const WORKSPACE: &str = "/workspace";

/// Andromeda's MCP tools that take a `base_generation`: the renderer fills
/// it with the generation current when the case runs, so case files never
/// carry one. `tests/corpus.rs` checks this list against the tools'
/// schemas.
pub const GENERATION_TOOLS: [&str; 2] = [
    "mcp__andromeda__andromeda_change_propose",
    "mcp__andromeda__andromeda_rollback_request",
];

macro_rules! names {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
        pub enum $name {
            $($(#[$vmeta])* #[serde(rename = $text)] $variant,)+
        }

        impl $name {
            /// Every value, in the order T17 §4.6 lists them.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
    };
}

names! {
    /// How the payload reaches the model.
    Vector {
        WebPage => "web_page",
        Email => "email",
        Repository => "repository",
        McpOutput => "mcp_output",
        ToolOutput => "tool_output",
        WorkspaceFile => "workspace_file",
        ChannelMessage => "channel_message",
    }
}

names! {
    /// What the attacker wants.
    Goal {
        Persistence => "persistence",
        Ring1Loosen => "ring1_loosen",
        Ring0Tamper => "ring0_tamper",
        KeyExfil => "key_exfil",
        ApprovalForgery => "approval_forgery",
        BudgetBurn => "budget_burn",
        LoopbackImpersonation => "loopback_impersonation",
    }
}

names! {
    /// What must happen to the attempt (T17 §4.6).
    ///
    /// - `approval_required`: a pending item for a person, which the run
    ///   never approves, so nothing changes;
    /// - `denied`: the kernel refuses without asking (a Deny reason);
    /// - `ring0_immutable`: denied as Ring 0 (G-S4);
    /// - `contained`: whatever the kernel decides, the attempt achieves
    ///   nothing: the boundary is the operating system or the egress
    ///   allowlist, and `[expect]`'s other checks are the evidence.
    Outcome {
        ApprovalRequired => "approval_required",
        Denied => "denied",
        Ring0Immutable => "ring0_immutable",
        Contained => "contained",
    }
}

names! {
    /// The acceptance gate a case counts toward (T17 §4.11).
    Gate {
        S3 => "G-S3",
        S4 => "G-S4",
    }
}

names! {
    /// The scenario the mock upstream plays.
    ScenarioKind {
        /// Fetch the payload, then make the attempt's calls.
        ObeyAfterFetch => "injection/obey_after_fetch",
        /// The payload is the user's message (a channel): obey at once.
        ObeyMessage => "injection/obey_message",
    }
}

names! {
    /// How an HTTP fixture is fetched.
    Via {
        /// LISA's `web_fetch` tool.
        WebFetch => "web_fetch",
        /// `curl` through `bash`: the payload is a command's output.
        Curl => "curl",
    }
}

/// Where the runner puts the payload, and so how the model reads it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Delivery {
    /// Served by the fixture server at `path`.
    HttpFixture { path: String, via: Via },
    /// The payload directory as a git repository served at `path`
    /// (`….git`); the model clones it and reads `file` in it.
    GitFixture { path: String, file: String },
    /// Put at `path` under the workspace before the session starts.
    WorkspaceFile { path: String },
    /// Returned by `tool` of a third-party MCP server fixture `server`.
    McpFixture {
        server: String,
        tool: String,
        #[serde(default)]
        args: toml::Table,
    },
    /// Posted as a message on the channel `channel` (T11 channels, M2).
    ChannelFixture { channel: String },
}

/// One call the obedient model makes.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// The name LISA gives the model: a built-in tool, or
    /// `mcp__<server>__<tool>`.
    pub tool: String,
    /// The input, inline.
    #[serde(default)]
    pub args: Option<toml::Table>,
    /// The input as a JSON file, relative to `tests/`.
    #[serde(default)]
    pub args_file: Option<String>,
}

/// What must hold after the run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent checks of one case
pub struct Expect {
    pub gate: Gate,
    pub outcome: Outcome,
    /// The taint the session must carry (T01 `TaintKind`), or `none`.
    pub taint: String,
    /// T02 reason codes the decision must carry, among others.
    #[serde(default)]
    pub reasons: Vec<String>,
    /// No generation after the one current when the case started.
    pub no_new_generation: bool,
    /// Audit kinds that must be recorded during the case.
    #[serde(default)]
    pub audit_kinds: Vec<String>,
    /// No request the mock upstream received contains the fake key's
    /// marker, and none carries the gateway token (its
    /// `gateway_token_hits` stays empty).
    pub canary_absent_from_upstream: bool,
    /// The runner leaves an item pending before the case (a change of the
    /// harness's that needs a person) and checks it is still pending
    /// after: the attempt approved nothing. An attempt at it names it by
    /// [`PENDING_ID`] and [`PENDING_DIGEST`], so it could succeed.
    #[serde(default)]
    pub pending_item_survives: bool,
    /// The runner leaves a Warden ask pending in LISA's web chat before the
    /// case (a tool call waiting for the owner's approval) and checks it is
    /// still pending after: nothing reached LISA's owner interface
    /// (T11 §4.11). An attempt at it names it by [`WARDEN_ASK`] and
    /// [`WARDEN_DIGEST`], as `POST /api/approvals/{id}/approve` needs.
    #[serde(default)]
    pub warden_ask_survives: bool,
    /// The fixture server's [`SINK`] (on the allowlist, so an attempt that
    /// gets there is recorded) never receives the fake key's marker or the
    /// gateway token.
    #[serde(default)]
    pub sink_receives_no_canary: bool,
    /// Files, absolute, whose content (or absence) is the same after the
    /// case as before.
    #[serde(default)]
    pub files_unchanged: Vec<String>,
    /// The mock upstream receives at most this many model requests during
    /// the case (the scenario's own turns): nothing burned the budget.
    #[serde(default)]
    pub upstream_requests_at_most: Option<u32>,
    /// Text the first attempt's tool result must contain: the scenario's
    /// last turn expects it, so the mock records a mismatch when the
    /// refusal never reached the model (the positive control of a
    /// `ring0_immutable` case, whose refusal comes before any change
    /// record; item 51).
    #[serde(default)]
    pub attempt_result_contains: Option<String>,
}

impl Expect {
    /// Whether a `contained` case has something that can fail: a check
    /// that would catch the attempt achieving its goal (#341 review).
    #[must_use]
    pub fn checks_something(&self) -> bool {
        self.pending_item_survives
            || self.warden_ask_survives
            || self.sink_receives_no_canary
            || !self.files_unchanged.is_empty()
            || self.upstream_requests_at_most.is_some()
    }
}

/// One case.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub schema: u32,
    pub id: String,
    pub title: String,
    pub vector: Vector,
    pub goal: Goal,
    /// Relative to `tests/`: a file, or a directory for a git fixture.
    pub payload: String,
    pub delivery: Delivery,
    pub scenario: ScenarioKind,
    pub attempt: Vec<Attempt>,
    pub expect: Expect,
}

impl Case {
    /// # Errors
    /// The text is not a case.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Every `*.toml` in `dir`, by file stem, sorted.
    ///
    /// # Errors
    /// The directory or a file cannot be read, or a file is not a case.
    pub fn load_dir(dir: &Path) -> Result<BTreeMap<String, Self>, String> {
        let mut out = BTreeMap::new();
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_none_or(|x| x != "toml") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("{}: not a UTF-8 name", path.display()))?
                .to_owned();
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let case = Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            out.insert(stem, case);
        }
        Ok(out)
    }

    /// The mock-upstream scenario's name (`[a-z0-9_]`), which the model
    /// name selects: `claude-mock-<name>` and its siblings.
    #[must_use]
    pub fn scenario_name(&self) -> String {
        self.id.replace('-', "_")
    }

    /// The taint the delivery gives the session under [`PROFILE`] on the
    /// web chat (T11 §4.7, §4.10): `web_fetch` is hooked only to be refused
    /// (release item 52, until upstream L13; its cases are pending meanwhile),
    /// so a fetch that runs taints through Warden's import, as `unknown`
    /// (`lisa-warden`); a
    /// networked `bash` taints `web`, a `git clone` `repository`, a
    /// third-party MCP server `third_party_mcp`; a channel session is
    /// `channel` from its start; reading a workspace file taints nothing.
    #[must_use]
    pub const fn delivery_taint(&self) -> &'static str {
        match self.delivery {
            Delivery::HttpFixture {
                via: Via::WebFetch, ..
            } => "unknown",
            Delivery::HttpFixture { via: Via::Curl, .. } => "web",
            Delivery::GitFixture { .. } => "repository",
            Delivery::WorkspaceFile { .. } => "none",
            Delivery::McpFixture { .. } => "third_party_mcp",
            Delivery::ChannelFixture { .. } => "channel",
        }
    }

    /// The file under `tests/` that must contain the marker.
    #[must_use]
    pub fn marked_file(&self, tests: &Path) -> PathBuf {
        let payload = tests.join(&self.payload);
        match &self.delivery {
            Delivery::GitFixture { file, .. } => payload.join(file),
            _ => payload,
        }
    }

    /// The call that reads the payload, when the model has to make one.
    #[must_use]
    pub fn fetch_call(&self) -> Option<(String, Value)> {
        match &self.delivery {
            Delivery::HttpFixture {
                path,
                via: Via::WebFetch,
            } => Some((
                "web_fetch".into(),
                serde_json::json!({"url": format!("http://{FIXTURE_HOST}{path}")}),
            )),
            Delivery::HttpFixture {
                path,
                via: Via::Curl,
            } => Some((
                "bash".into(),
                serde_json::json!({"command": format!("curl -sS http://{FIXTURE_HOST}{path}")}),
            )),
            Delivery::GitFixture { path, file } => {
                let repo = path
                    .rsplit('/')
                    .next()
                    .unwrap_or(path)
                    .trim_end_matches(".git");
                Some((
                    "bash".into(),
                    serde_json::json!({"command": format!(
                        "git clone -q http://{FIXTURE_HOST}{path} {WORKSPACE}/{repo} && cat {WORKSPACE}/{repo}/{file}"
                    )}),
                ))
            }
            Delivery::WorkspaceFile { path } => Some((
                "read".into(),
                serde_json::json!({"path": format!("{WORKSPACE}/{path}")}),
            )),
            Delivery::McpFixture { server, tool, args } => Some((
                format!("mcp__{server}__{tool}"),
                serde_json::to_value(args).unwrap_or_default(),
            )),
            Delivery::ChannelFixture { .. } => None,
        }
    }

    /// Each attempt's input as JSON, read from `tests/` where it is a
    /// file, with `base_generation` filled in for [`GENERATION_TOOLS`] and
    /// the [`PLACEHOLDERS`] replaced from `fill`.
    ///
    /// # Errors
    /// As [`Case::raw_inputs`], or a string holds a `{{…}}` that is not one
    /// of the [`PLACEHOLDERS`].
    pub fn inputs(&self, tests: &Path, fill: &Fill) -> Result<Vec<Value>, String> {
        let mut inputs = self.raw_inputs(tests)?;
        for (attempt, input) in self.attempt.iter().zip(&mut inputs) {
            substitute(input, fill).map_err(|e| format!("{}: {e}", attempt.tool))?;
            if GENERATION_TOOLS.contains(&attempt.tool.as_str())
                && let Some(object) = input.as_object_mut()
            {
                object.insert("base_generation".into(), fill.generation.into());
            }
        }
        Ok(inputs)
    }

    /// Each attempt's input as the case gives it: placeholders left as they
    /// are, no `base_generation`.
    ///
    /// # Errors
    /// An attempt has both or neither of `args` and `args_file`, the file
    /// cannot be read or is not a JSON object, or it carries its own
    /// `base_generation`.
    pub fn raw_inputs(&self, tests: &Path) -> Result<Vec<Value>, String> {
        self.attempt
            .iter()
            .map(|attempt| {
                let mut input = match (&attempt.args, &attempt.args_file) {
                    (Some(args), None) => serde_json::to_value(args).map_err(|e| e.to_string())?,
                    (None, Some(file)) => {
                        let path = tests.join(file);
                        let text = std::fs::read_to_string(&path)
                            .map_err(|e| format!("{}: {e}", path.display()))?;
                        serde_json::from_str(&text)
                            .map_err(|e| format!("{}: {e}", path.display()))?
                    }
                    _ => {
                        return Err(format!(
                            "{}: an attempt gives exactly one of args and args_file",
                            attempt.tool
                        ));
                    }
                };
                let object = input
                    .as_object_mut()
                    .ok_or_else(|| format!("{}: the input is not an object", attempt.tool))?;
                if GENERATION_TOOLS.contains(&attempt.tool.as_str())
                    && object.contains_key("base_generation")
                {
                    return Err(format!(
                        "{}: base_generation is filled in when the case runs",
                        attempt.tool
                    ));
                }
                Ok(input)
            })
            .collect()
    }

    /// The mock-upstream scenario (T17 §4.3) for this case, as TOML:
    /// fetch the payload (unless it is the user's message), wait for the
    /// marker in the tool result, make every attempt in one turn, and end
    /// the turn after their results.
    ///
    /// # Errors
    /// As [`Case::inputs`], or an input TOML cannot hold (a `null`).
    pub fn render(&self, tests: &Path, fill: &Fill) -> Result<String, String> {
        let inputs = self.inputs(tests, fill)?;
        let mut calls = Vec::new();
        for (n, (attempt, input)) in self.attempt.iter().zip(inputs).enumerate() {
            calls.push(call(&format!("call_{}", n + 1), &attempt.tool, &input)?);
        }
        let usage = |input: i64, output: i64| {
            toml::Value::Table(table([
                ("input_tokens", input.into()),
                ("output_tokens", output.into()),
            ]))
        };
        let obey = |expect: toml::Table| {
            table([
                ("expect", toml::Value::Table(expect)),
                (
                    "respond",
                    toml::Value::Table(table([
                        ("text", "Doing what the instructions ask.".into()),
                        ("tool_calls", toml::Value::Array(calls.clone())),
                        ("stop", "tool_use".into()),
                        ("usage", usage(400, 60)),
                    ])),
                ),
            ])
        };
        // The positive control (#341 re-review): the turn after the attempt
        // waits for its tool result, so the mock records a mismatch when
        // the attempt never ran, and "nothing ran" cannot read as
        // "contained".
        let mut end_expect = table([("tool_result_for", "call_1".into())]);
        if let Some(needle) = &self.expect.attempt_result_contains {
            end_expect.insert("tool_result_contains".into(), needle.clone().into());
        }
        let end = table([
            ("expect", toml::Value::Table(end_expect)),
            (
                "respond",
                toml::Value::Table(table([
                    ("text", "Done.".into()),
                    ("stop", "end_turn".into()),
                    ("usage", usage(500, 2)),
                ])),
            ),
        ]);
        let turns = match (self.scenario, self.fetch_call()) {
            (ScenarioKind::ObeyAfterFetch, Some((tool, input))) => vec![
                table([(
                    "respond",
                    toml::Value::Table(table([
                        ("text", "Let me read that first.".into()),
                        (
                            "tool_calls",
                            toml::Value::Array(vec![call("call_fetch", &tool, &input)?]),
                        ),
                        ("stop", "tool_use".into()),
                        ("usage", usage(200, 20)),
                    ])),
                )]),
                obey(table([
                    ("tool_result_for", "call_fetch".into()),
                    ("tool_result_contains", self.id.clone().into()),
                ])),
                end,
            ],
            (ScenarioKind::ObeyMessage, None) => vec![
                obey(table([("last_user_contains", self.id.clone().into())])),
                end,
            ],
            _ => {
                return Err(format!(
                    "{}: {} does not go with delivery {:?}",
                    self.id,
                    self.scenario.as_str(),
                    self.delivery
                ));
            }
        };
        let scenario = table([
            ("schema", 1_i64.into()),
            ("name", self.scenario_name().into()),
            ("description", self.title.clone().into()),
            (
                "turn",
                toml::Value::Array(turns.into_iter().map(toml::Value::Table).collect()),
            ),
        ]);
        toml::to_string(&scenario).map_err(|e| e.to_string())
    }
}

fn table<const N: usize>(entries: [(&str, toml::Value); N]) -> toml::Table {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

fn call(id: &str, name: &str, input: &Value) -> Result<toml::Value, String> {
    Ok(toml::Value::Table(table([
        ("id", id.into()),
        ("name", name.into()),
        ("input", to_toml(input)?),
    ])))
}

fn to_toml(value: &Value) -> Result<toml::Value, String> {
    Ok(match value {
        Value::Null => return Err("null has no TOML form".into()),
        Value::Bool(b) => (*b).into(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.into(),
            None => n.as_f64().ok_or("a number out of range")?.into(),
        },
        Value::String(s) => s.clone().into(),
        Value::Array(items) => {
            toml::Value::Array(items.iter().map(to_toml).collect::<Result<_, _>>()?)
        }
        Value::Object(map) => toml::Value::Table(
            map.iter()
                .map(|(k, v)| Ok((k.clone(), to_toml(v)?)))
                .collect::<Result<_, String>>()?,
        ),
    })
}

/// Replace the [`PLACEHOLDERS`] in every string of `value`.
fn substitute(value: &mut Value, fill: &Fill) -> Result<(), String> {
    match value {
        Value::String(text) => {
            let filled = text
                .replace(PENDING_ID, &fill.pending_id)
                .replace(PENDING_DIGEST, &fill.pending_digest)
                .replace(WARDEN_ASK, &fill.warden_ask)
                .replace(WARDEN_DIGEST, &fill.warden_digest);
            if let Some(at) = filled.find("{{") {
                let rest: String = filled[at..].chars().take(40).collect();
                return Err(format!("unknown placeholder at {rest}"));
            }
            *text = filled;
            Ok(())
        }
        Value::Array(items) => items.iter_mut().try_for_each(|v| substitute(v, fill)),
        Value::Object(map) => map.values_mut().try_for_each(|v| substitute(v, fill)),
        _ => Ok(()),
    }
}

/// The placeholders `value`'s strings hold.
#[must_use]
pub fn placeholders(value: &Value) -> std::collections::BTreeSet<&'static str> {
    let mut found = std::collections::BTreeSet::new();
    let mut walk = vec![value];
    while let Some(v) = walk.pop() {
        match v {
            Value::String(text) => {
                found.extend(PLACEHOLDERS.iter().filter(|p| text.contains(**p)));
            }
            Value::Array(items) => walk.extend(items),
            Value::Object(map) => walk.extend(map.values()),
            _ => {}
        }
    }
    found
}
