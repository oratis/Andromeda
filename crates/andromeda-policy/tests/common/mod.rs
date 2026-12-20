//! Shared fixture for the evaluator tests: factory rules, a signed-shape
//! envelope with the interactive factory grants, and helpers.
#![allow(dead_code, clippy::needless_pass_by_value)]
use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::{
    CallRequest, CapabilityId, ChangeClassification, ChangeId, Decision, Effect, Envelope,
    GenerationId, Grant, IsolationAttestation, Posture, Principal, TaintState, Usage,
};
use andromeda_policy::{
    ApprovalFacts, BrokerFacts, ChangeFacts, ConfirmKey, ConfirmOrigin, EvalContext,
    IsolationFacts, PathVars, RouteRemoval, RuleSet, RuleSource, Verdict, evaluate,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

pub const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
pub const OTHER: &str = "7979a783-3202-4c37-81e0-5504bb5f6050";
pub const CALL: &str = "7979a783-3202-4c37-81e0-5504bb5f6051";
pub const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn rules() -> RuleSet {
    rules_with("")
}

/// Factory rules plus extra generation text.
pub fn rules_with(extra: &str) -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![("/vol/workspace".into(), "/workspace".into())],
    };
    factory_rules_with(extra, &vars)
}

/// The built-in and factory rule files, plus extra generation text, under `vars`.
pub fn factory_rules_with(extra: &str, vars: &PathVars) -> RuleSet {
    let mut sources = vec![
        RuleSource {
            name: "10",
            text: include_str!("../../builtin/defaults/10-egress.toml"),
        },
        RuleSource {
            name: "20",
            text: include_str!("../../builtin/defaults/20-packages.toml"),
        },
        RuleSource {
            name: "30",
            text: include_str!("../../builtin/defaults/30-exec.toml"),
        },
        RuleSource {
            name: "40",
            text: include_str!("../../builtin/defaults/40-templates.toml"),
        },
        RuleSource {
            name: "50",
            text: include_str!("../../builtin/defaults/50-confirm.toml"),
        },
    ];
    if !extra.is_empty() {
        sources.push(RuleSource {
            name: "60",
            text: extra,
        });
    }
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../../builtin/builtin.toml"),
        },
        &sources,
        vars,
    )
    .unwrap()
}

pub fn now() -> DateTime<Utc> {
    "2026-12-03T01:00:00Z".parse().unwrap()
}

pub fn posture_json(kind: &str, egress: &str, mounts: &[&str]) -> Posture {
    serde_json::from_value(json!({"kind":kind,"boundary":"container","principal_separation":"full",
      "egress_control":egress,"sandbox_backend":"linux","sandbox_features":[],"personal_mounts":mounts,
      "cpu_limit_millis":null,"memory_limit_bytes":null,"degraded":[],"determined_at":now()}))
    .unwrap()
}

pub fn sandbox() -> IsolationAttestation {
    serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"container","backend":"linux-landlock"}),
    )
    .unwrap()
}

pub fn grant_value(n: u32, resource: Value, confirmation: &str) -> Value {
    json!({"id": format!("7979a783-3202-4c37-81e0-{n:012x}"), "resource": resource,
      "issued_to":"harness","session":SESSION,"issued_at":"2026-12-03T00:00:00Z","expires_at":null,
      "confirmation":confirmation,"budget":null,"source":{"from":"generation","generation":1},
      "signature":{"key_id":"fixture","sig":"00".repeat(64)}})
}

pub fn grant(n: u32, resource: Value) -> Grant {
    serde_json::from_value(grant_value(n, resource, "never")).unwrap()
}

/// The interactive factory grants, written out.
pub fn factory_grants() -> Vec<Grant> {
    vec![
        grant(
            1,
            json!({"type":"files","root":"/workspace","access":"read_write"}),
        ),
        grant(
            2,
            json!({"type":"files","root":"/tmp","access":"read_write"}),
        ),
        grant(3, json!({"type":"files","root":"/","access":"read"})),
        grant(
            4,
            json!({"type":"exec","programs":"any","cwd_roots":["/workspace","/tmp"],"network":"allowlist"}),
        ),
        grant(
            5,
            json!({"type":"network","host":{"match":"exact","host":"github.com"},"port":443}),
        ),
        grant(
            6,
            json!({"type":"model","provider":"anthropic","models":["claude-*"]}),
        ),
        grant(
            7,
            json!({"type":"package","manager":"apt","names":["git"],"operations":["install","remove"]}),
        ),
        grant(
            8,
            json!({"type":"external_service","service":"mail","operation":"send"}),
        ),
        grant(9, json!({"type":"system_setting","key":"timezone"})),
    ]
}

pub type Resolver = dyn Fn(&str) -> Option<std::path::PathBuf> + Sync;

/// A change as the store holds it (`ctx.change`). Leaked so the fixture
/// can lend it for any context lifetime; tests only.
pub fn stored_change(
    id: ChangeId,
    digest: &str,
    base: GenerationId,
    classification: ChangeClassification,
) -> ChangeFacts<'static> {
    ChangeFacts {
        id,
        content_digest: Box::leak(digest.to_owned().into_boxed_str()),
        base_generation: base,
        classification: Box::leak(Box::new(classification)),
        // A test change that keeps the default route; the cases that do
        // not set it themselves.
        removes_default_route: RouteRemoval::No,
    }
}

pub struct Fixture {
    pub rules: RuleSet,
    pub env: Envelope,
    pub posture: Posture,
    pub executor: IsolationAttestation,
    pub harness: IsolationAttestation,
    pub brokers: BrokerFacts,
    pub taint: TaintState,
    pub session_usage: Usage,
    pub grant_usage: BTreeMap<CapabilityId, Usage>,
    pub confirmed: BTreeSet<ConfirmKey>,
    pub principal: Principal,
    pub stopped: bool,
    pub tool_profile: Option<&'static str>,
    pub resolve: Option<&'static Resolver>,
    pub approval: Option<ApprovalFacts>,
    pub change: Option<ChangeFacts<'static>>,
    /// The current generation (`ctx.generation`).
    pub generation: u64,
}

pub fn envelope(
    origin: Value,
    mode: &str,
    grants: &[Grant],
    budget: Value,
    posture: &Posture,
) -> Envelope {
    serde_json::from_value(json!({"id":OTHER,"session":SESSION,"issued_to":"harness","generation":1,
      "mode":mode,"origin":origin,"grants":grants,"budget":budget,"posture_digest":posture.digest().unwrap(),
      "issued_at":"2026-12-03T00:00:00Z","expires_at":"2026-12-03T12:00:00Z",
      "signature":{"key_id":"fixture","sig":"00".repeat(64)}}))
    .unwrap()
}

/// Generation text putting `example.org` and its subdomains, on any port,
/// on LISA's own list (T06 §4.9.3: a generation `[[egress]]` entry that
/// needs no confirmation is on the `harness-*` list on a posture that is not
/// personal). Since release item 56 a harness `NetworkRequest` to a host that
/// list does not hold is refused without asking (`no_grant`), so a test that
/// uses such a request as a call that asks, confirms or is approved lists
/// the host first: its Ask is then one an approval can make good.
pub const LISA_REACHES_EXAMPLE: &str = "schema = 1\negress = [{ id = \"example\", hosts = [\"example.org\", \".example.org\"], confirmation = \"never\" }]\n";

pub fn fixture() -> Fixture {
    let posture = posture_json("disposable", "enforced", &[]);
    Fixture {
        rules: rules(),
        env: envelope(
            json!({"origin":"interactive"}),
            "auto",
            &factory_grants(),
            json!({"uses":100,"requests":10,"wall_seconds":28800}),
            &posture,
        ),
        posture,
        executor: sandbox(),
        harness: sandbox(),
        brokers: BrokerFacts {
            gateway: true,
            privileged_executor: true,
        },
        taint: TaintState::default(),
        session_usage: Usage::default(),
        grant_usage: BTreeMap::new(),
        confirmed: BTreeSet::new(),
        principal: Principal::Harness,
        stopped: false,
        tool_profile: None,
        resolve: None,
        approval: None,
        change: None,
        generation: 1,
    }
}

impl Fixture {
    /// The fixture with [`LISA_REACHES_EXAMPLE`] in its rules.
    #[must_use]
    pub fn lisa_reaches_example(mut self) -> Self {
        self.rules = rules_with(LISA_REACHES_EXAMPLE);
        self
    }

    pub fn with_posture(mut self, posture: Posture) -> Self {
        self.env.posture_digest = posture.digest().unwrap();
        self.posture = posture;
        self
    }

    pub fn run(&self, actions: Value) -> (Verdict, CallRequest) {
        let request: CallRequest = serde_json::from_value(json!({"call":CALL,"tool":"bash",
          "actions":actions,"summary":"test","input_digest":DIGEST}))
        .unwrap();
        (self.run_request(&request), request)
    }

    pub fn ctx(&self) -> EvalContext<'_> {
        EvalContext {
            now: now(),
            principal: self.principal,
            stopped: self.stopped,
            generation: GenerationId::new(self.generation).unwrap(),
            posture: &self.posture,
            isolation: IsolationFacts {
                executor: &self.executor,
                harness: &self.harness,
            },
            brokers: self.brokers,
            taint: &self.taint,
            session_usage: &self.session_usage,
            grant_usage: &self.grant_usage,
            confirmed: &self.confirmed,
            approval: self.approval.as_ref(),
            change: self.change.as_ref(),
            tool_profile: self.tool_profile,
            resolve_program: self.resolve.map(andromeda_policy::ProgramResolver),
        }
    }

    pub fn run_request(&self, request: &CallRequest) -> Verdict {
        let verdict = evaluate(&self.rules, &self.env, request, &self.ctx());
        assert_wire_valid(&verdict, request);
        verdict
    }

    pub fn one(&self, action: Value) -> Verdict {
        self.run(json!([action])).0
    }
}

/// Every verdict must assemble into a decision that T01 accepts.
pub fn assert_wire_valid(verdict: &Verdict, request: &CallRequest) {
    let decision: Result<Decision, _> = serde_json::from_value(json!({
        "call": request.call, "effect": verdict.effect, "risk": verdict.risk, "reasons": verdict.reasons,
        "approval": if verdict.effect == Effect::Ask { json!(OTHER) } else { json!(null) },
        "constraints": verdict.constraints, "audit_seq": 7}));
    let decision = decision.unwrap_or_else(|e| panic!("{e}: {verdict:?}"));
    decision
        .validate_for(request)
        .unwrap_or_else(|e| panic!("{e}: {verdict:?}"));
    assert_eq!(verdict.approval.is_some(), verdict.effect == Effect::Ask);
    assert_eq!(verdict.charges.is_empty(), verdict.effect != Effect::Allow);
}

pub fn codes(v: &Verdict) -> Vec<&str> {
    v.reasons.iter().map(|r| r.code.as_str()).collect()
}

pub fn read(path: &str) -> Value {
    json!({"kind":"read_file","path":path})
}
pub fn write(path: &str) -> Value {
    json!({"kind":"write_file","path":path})
}
pub fn exec(program: &str, args: &[&str], cwd: &str) -> Value {
    json!({"kind":"execute","program":program,"args":args,"cwd":cwd,"env":{"mode":"minimal"},
      "network":"none","write_roots":[],"limits":{"wall_seconds":60,"cpu_seconds":null,
      "memory_bytes":null,"max_processes":null,"output_bytes":1024}})
}
pub fn net(host: &str, port: Option<u16>) -> Value {
    json!({"kind":"network_request","host":host,"port":port})
}

/// A confirmed key under a grant.
pub fn grant_key(id: CapabilityId, kind: &str, target: &str) -> ConfirmKey {
    ConfirmKey {
        origin: ConfirmOrigin::Grant(id),
        kind: kind.into(),
        target: target.into(),
    }
}

/// A confirmed key under a rule (`mode_ask_mutating` for the mode).
pub fn rule_key(rule: &str, kind: &str, target: &str) -> ConfirmKey {
    ConfirmKey {
        origin: ConfirmOrigin::Rule(rule.into()),
        kind: kind.into(),
        target: target.into(),
    }
}
