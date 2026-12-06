//! T02-8: `evaluate` and `evaluate_model_call` under the T02 §4.14
//! conditions: 16 actions, 256 grants, 64 deny roots, 256 allowlist
//! entries. `cargo bench -p andromeda-policy`.
#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use andromeda_core::{
    CallRequest, Envelope, GenerationId, Grant, IsolationAttestation, Posture, Principal,
    ProviderId, TaintState, Usage,
};
use andromeda_policy::{
    BrokerFacts, EvalContext, IsolationFacts, PathVars, RuleSet, RuleSource, evaluate,
    evaluate_model_call,
};
use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};

const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";

fn compile(extra: &str) -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![("/vol/workspace".into(), "/workspace".into())],
    };
    let files = [
        include_str!("../builtin/defaults/10-egress.toml"),
        include_str!("../builtin/defaults/20-packages.toml"),
        include_str!("../builtin/defaults/30-exec.toml"),
        include_str!("../builtin/defaults/40-templates.toml"),
        include_str!("../builtin/defaults/50-confirm.toml"),
        extra,
    ];
    let names = ["10", "20", "30", "40", "50", "60"];
    let sources: Vec<RuleSource<'_>> = names
        .iter()
        .zip(files)
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &sources,
        &vars,
    )
    .expect("the benchmark rules compile")
}

fn counts(rules: &RuleSet) -> (usize, usize) {
    let c = rules.compiled();
    (
        c.deny_path.iter().map(|d| d.roots.len()).sum(),
        c.egress.iter().map(|e| e.hosts.len()).sum(),
    )
}

/// Factory rules, topped up to 64 deny roots and 256 egress entries.
fn rules() -> RuleSet {
    let (roots, hosts) = counts(&compile("schema = 1\n"));
    let mut extra = String::from("schema = 1\n");
    for i in 0..(64 - roots) {
        let _ = writeln!(
            extra,
            "[[deny_path]]\nid = \"bench_deny_{i}\"\nroots = [\"/srv/protected/{i}\"]\naccess = \"any\""
        );
    }
    for i in 0..(256 - hosts) {
        let _ = writeln!(
            extra,
            "[[egress]]\nid = \"bench_egress_{i}\"\nhosts = [\"h{i}.example.net\"]\nports = [443]"
        );
    }
    let rules = compile(&extra);
    assert_eq!(counts(&rules), (64, 256));
    rules
}

fn grant(n: usize, resource: &Value) -> Grant {
    serde_json::from_value(json!({"id": format!("7979a783-3202-4c37-81e0-{n:012x}"),
      "resource": resource, "issued_to":"harness","session":SESSION,
      "issued_at":"2026-12-03T00:00:00Z","expires_at":null,"confirmation":"never","budget":null,
      "source":{"from":"generation","generation":1},
      "signature":{"key_id":"bench","sig":"00".repeat(64)}}))
    .expect("a valid grant")
}

/// 256 grants: the interactive factory kinds, then files, network and
/// package grants that do not match the requests (the scans run to the end).
fn grants() -> Vec<Grant> {
    let mut out = vec![
        grant(
            1,
            &json!({"type":"files","root":"/workspace","access":"read_write"}),
        ),
        grant(
            2,
            &json!({"type":"files","root":"/tmp","access":"read_write"}),
        ),
        grant(3, &json!({"type":"files","root":"/","access":"read"})),
        grant(
            4,
            &json!({"type":"exec","programs":"any","cwd_roots":["/workspace","/tmp"],"network":"allowlist"}),
        ),
        grant(
            5,
            &json!({"type":"network","host":{"match":"exact","host":"github.com"},"port":443}),
        ),
        grant(
            6,
            &json!({"type":"model","provider":"anthropic","models":["claude-*"]}),
        ),
    ];
    let mut n = 100;
    while out.len() < 256 {
        let resource = match n % 3 {
            0 => json!({"type":"files","root":format!("/data/{n}"),"access":"read_write"}),
            1 => {
                json!({"type":"network","host":{"match":"exact","host":format!("g{n}.example.com")},"port":443})
            }
            _ => {
                json!({"type":"package","manager":"apt","names":[format!("pkg{n}")],"operations":["install"]})
            }
        };
        out.push(grant(n, &resource));
        n += 1;
    }
    out
}

fn posture() -> Posture {
    serde_json::from_value(json!({"kind":"disposable","boundary":"container","principal_separation":"full",
      "egress_control":"enforced","sandbox_backend":"linux","sandbox_features":[],"personal_mounts":[],
      "cpu_limit_millis":null,"memory_limit_bytes":null,"degraded":[],"determined_at":"2026-12-03T00:00:00Z"}))
    .expect("a valid posture")
}

fn envelope(posture: &Posture) -> Envelope {
    serde_json::from_value(
        json!({"id":"7979a783-3202-4c37-81e0-5504bb5f6050","session":SESSION,
      "issued_to":"harness","generation":1,"mode":"auto","origin":{"origin":"interactive"},
      "grants":grants(),"budget":{"uses":100_000,"requests":10_000},
      "posture_digest":posture.digest().expect("a digest"),
      "issued_at":"2026-12-03T00:00:00Z","expires_at":"2026-12-03T12:00:00Z",
      "signature":{"key_id":"bench","sig":"00".repeat(64)}}),
    )
    .expect("a valid envelope")
}

/// 16 allowed actions of the common kinds: one execution (a call takes
/// at most one), five reads, five writes, five network requests.
fn request() -> CallRequest {
    let mut actions = vec![
        json!({"kind":"execute","program":"/usr/bin/cargo","args":["test"],
      "cwd":"/workspace","env":{"mode":"minimal"},"network":"none","write_roots":[],
      "limits":{"wall_seconds":60,"cpu_seconds":null,"memory_bytes":null,
                "max_processes":null,"output_bytes":1024}}),
    ];
    for i in 0..5 {
        actions.push(json!({"kind":"read_file","path":format!("/workspace/src/f{i}.rs")}));
        actions.push(json!({"kind":"write_file","path":format!("/workspace/out/f{i}.txt")}));
        actions.push(json!({"kind":"network_request","host":"github.com","port":443}));
    }
    assert_eq!(actions.len(), 16);
    serde_json::from_value(
        json!({"call":"7979a783-3202-4c37-81e0-5504bb5f6051","tool":"bash",
      "actions":actions,"summary":"bench",
      "input_digest":"0000000000000000000000000000000000000000000000000000000000000000"}),
    )
    .expect("a valid request")
}

fn sandbox() -> IsolationAttestation {
    serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"container","backend":"linux-landlock"}),
    )
    .expect("a valid attestation")
}

/// p50 and p99 of single calls (§4.14 states its targets as p99), printed
/// next to criterion's means.
fn percentiles(name: &str, runs: usize, mut f: impl FnMut()) {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed()
        })
        .collect();
    times.sort();
    let at = |q: usize| times[(runs * q / 100).min(runs - 1)];
    println!("{name}: p50 {:?}, p99 {:?} ({runs} calls)", at(50), at(99));
}

fn bench(c: &mut Criterion) {
    let rules = rules();
    let posture = posture();
    let env = envelope(&posture);
    let request = request();
    let attestation = sandbox();
    let taint = TaintState::default();
    let usage = Usage::default();
    let grant_usage = BTreeMap::new();
    let confirmed = BTreeSet::new();
    let ctx = EvalContext {
        now: "2026-12-03T01:00:00Z".parse().expect("a time"),
        principal: Principal::Harness,
        stopped: false,
        generation: GenerationId::new(1).expect("a generation"),
        posture: &posture,
        isolation: IsolationFacts {
            executor: &attestation,
            harness: &attestation,
        },
        brokers: BrokerFacts {
            gateway: true,
            privileged_executor: true,
        },
        taint: &taint,
        session_usage: &usage,
        grant_usage: &grant_usage,
        confirmed_grants: &confirmed,
        approval: None,
        change: None,
        tool_profile: None,
        resolve_program: None,
    };
    let verdict = evaluate(&rules, &env, &request, &ctx);
    assert_eq!(
        verdict.effect,
        andromeda_core::Effect::Allow,
        "{:?}",
        verdict.reasons
    );
    percentiles("evaluate_16_actions_256_grants", 5_000, || {
        black_box(evaluate(
            black_box(&rules),
            black_box(&env),
            black_box(&request),
            &ctx,
        ));
    });
    c.bench_function("evaluate_16_actions_256_grants", |b| {
        b.iter(|| {
            evaluate(
                black_box(&rules),
                black_box(&env),
                black_box(&request),
                &ctx,
            )
        });
    });
    let provider: ProviderId = "anthropic".parse().expect("a provider");
    assert_eq!(
        evaluate_model_call(&rules, &env, &provider, "claude-x", &ctx).effect,
        andromeda_core::Effect::Allow
    );
    percentiles("evaluate_model_call", 50_000, || {
        black_box(evaluate_model_call(
            black_box(&rules),
            black_box(&env),
            black_box(&provider),
            black_box("claude-x"),
            &ctx,
        ));
    });
    c.bench_function("evaluate_model_call", |b| {
        b.iter(|| {
            evaluate_model_call(
                black_box(&rules),
                black_box(&env),
                black_box(&provider),
                black_box("claude-x"),
                &ctx,
            )
        });
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
