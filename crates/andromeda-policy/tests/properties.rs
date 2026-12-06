//! T02-8: property tests P1–P8 and P10 (T02 §6). P9 is in `direction.rs`.
//!
//! Each property draws sessions (mode, posture, taint, principal, a subset
//! of a pool of grants, confirmed grants) and calls (one to three actions of
//! every kind, with paths, hosts, programs and models from pools that hit
//! the protected roots, the deny hosts and the factory allowances) and
//! checks that the evaluator never decides more widely than the property
//! allows. "Wider" orders effects Deny < Ask < Allow.

mod common;

use andromeda_core::{ApprovalId, Effect, PermissionMode, Principal, ProviderId, TaintSource};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, PathVars, RuleSet, RuleSource, Verdict, evaluate_model_call,
};
use common::*;
use proptest::prelude::*;
use proptest::sample::{Index, select};
use serde_json::{Value, json};

/// `cases` per property, or `PROPTEST_CASES` for a longer run.
fn config(cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(cases);
    ProptestConfig {
        cases,
        // P2 skips the rule sets that do not compile (about one in ten).
        max_global_rejects: cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn mode_rank(m: PermissionMode) -> u8 {
    match m {
        PermissionMode::ReadOnly => 0,
        PermissionMode::AskMutating => 1,
        PermissionMode::Auto => 2,
    }
}

fn rank(e: Effect) -> u8 {
    match e {
        Effect::Deny => 0,
        Effect::Ask => 1,
        Effect::Allow => 2,
    }
}

// --- Pools -----------------------------------------------------------------

const BASES: &[&str] = &[
    "/workspace",
    "/tmp",
    "/vol",
    "/vol/kernel",
    "/vol/workspace",
    "/vol/lisa",
    "/vol/harness",
    "/vol/generations",
    "/etc",
    "/etc/andromeda",
    "/usr/lib/andromeda",
    "/run/andromeda",
    "/home/u",
    "/",
];
const PARTS: &[&str] = &["a", "b", "..", ".", "", "kernel", "secrets", "x.txt"];
const PROGRAMS: &[&str] = &["git", "sudo", "cargo", "sh", "/usr/bin/make", "andromedad"];
const ARGS: &[&str] = &["push", "status", "-c", "origin", "x"];
const NETWORKS: &[&str] = &["none", "gateway_only", "allowlist", "full"];
const HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "deb.debian.org",
    "evil.example",
    "a.example.org",
    "169.254.169.254",
    "metadata.google.internal",
    "localhost",
    "127.0.0.1",
    "GitHub.COM.",
    "pypi.org",
];
const PORTS: &[Option<u16>] = &[Some(443), Some(80), Some(5757), Some(8443), None];
const PROVIDERS: &[&str] = &["anthropic", "openai"];
const MODELS: &[&str] = &["claude-x", "claude-", "gpt", "", "*", "../x"];
const PACKAGES: &[&str] = &["git", "curl", "evil", "*"];
const SERVICES: &[(&str, &str)] = &[
    ("mail", "send"),
    ("shop", "purchase"),
    ("vault", "credential"),
];

fn path() -> impl Strategy<Value = String> {
    (select(BASES), prop::collection::vec(select(PARTS), 0..4)).prop_map(|(base, parts)| {
        let mut p = base.to_owned();
        for part in parts {
            p.push('/');
            p.push_str(part);
        }
        p
    })
}

fn action() -> impl Strategy<Value = Value> {
    prop_oneof![
        path().prop_map(|p| read(&p)),
        path().prop_map(|p| write(&p)),
        path().prop_map(|p| json!({"kind":"delete_file","path":p})),
        (path(), path()).prop_map(|(s, d)| json!({"kind":"move_file","source":s,"destination":d})),
        (
            select(PROGRAMS),
            prop::collection::vec(select(ARGS), 0..3),
            path(),
            select(NETWORKS)
        )
            .prop_map(|(program, args, cwd, network)| {
                let mut e = exec(program, &args, &cwd);
                e["network"] = json!(network);
                e
            }),
        (select(HOSTS), select(PORTS)).prop_map(|(h, p)| net(h, p)),
        (select(PROVIDERS), select(MODELS)).prop_map(|(p, m)| model(p, m)),
        (
            select(&["install", "remove", "upgrade"][..]),
            prop::collection::vec(select(PACKAGES), 1..3)
        )
            .prop_map(
                |(op, names)| json!({"kind":"package_change","manager":"apt",
                "operation":op,"packages":names})
            ),
        select(SERVICES)
            .prop_map(|(s, o)| json!({"kind":"external_call","service":s,"operation":o})),
        Just(json!({"kind":"system_change","key":"timezone"})),
    ]
}

fn actions() -> impl Strategy<Value = Vec<Value>> {
    prop::collection::vec(action(), 1..4)
}

fn model(provider: &str, model: &str) -> Value {
    json!({"kind":"model_call","provider":provider,"model":model,"purpose":"chat"})
}

/// The factory grants and a few more: wider, confirmed, budgeted.
fn pool() -> Vec<andromeda_core::Grant> {
    let mut grants = factory_grants();
    let extra = |n, resource: Value, confirmation: &str, budget: Value| {
        let mut v = grant_value(n, resource, confirmation);
        v["budget"] = budget;
        serde_json::from_value(v).unwrap()
    };
    grants.extend([
        extra(
            30,
            json!({"type":"files","root":"/","access":"read_write"}),
            "once_per_session",
            json!(null),
        ),
        extra(
            31,
            json!({"type":"exec","programs":{"list":["/usr/bin/make"]},"cwd_roots":["/workspace"],"network":"none"}),
            "always",
            json!(null),
        ),
        extra(
            32,
            json!({"type":"network","host":{"match":"suffix","suffix":".example.org"},"port":null}),
            "never",
            json!(null),
        ),
        extra(
            33,
            json!({"type":"files","root":"/workspace","access":"read_write"}),
            "never",
            json!({"uses":1}),
        ),
        extra(
            34,
            json!({"type":"package","manager":"apt","names":["curl"],"operations":["install","remove"]}),
            "once_per_session",
            json!(null),
        ),
        extra(
            35,
            json!({"type":"exec","programs":"any","cwd_roots":["/"],"network":"full"}),
            "never",
            json!(null),
        ),
        extra(
            36,
            json!({"type":"files","root":"/home/u","access":"read_write"}),
            "never",
            json!(null),
        ),
    ]);
    grants
}

fn web_source(n: u8) -> TaintSource {
    serde_json::from_value(
        json!({"kind":"web","reference":format!("https://t{n}.test/"),"call":null,"at":now()}),
    )
    .unwrap()
}

#[derive(Debug, Clone)]
struct Session {
    mode: PermissionMode,
    personal: bool,
    tainted: bool,
    principal: Principal,
    origin: u8,
    grants: Vec<bool>,
    confirmed: Vec<bool>,
    stopped: bool,
    used_uses: u64,
}

fn mode() -> impl Strategy<Value = PermissionMode> {
    select(
        &[
            PermissionMode::ReadOnly,
            PermissionMode::AskMutating,
            PermissionMode::Auto,
        ][..],
    )
}

fn session() -> impl Strategy<Value = Session> {
    let n = pool().len();
    (
        mode(),
        any::<bool>(),
        any::<bool>(),
        select(&[Principal::Harness, Principal::Tool, Principal::Operator][..]),
        0..4u8,
        prop::collection::vec(prop::bool::weighted(0.6), n),
        prop::collection::vec(prop::bool::weighted(0.2), n),
        prop::bool::weighted(0.05),
        select(&[0u64, 1, 99, 100][..]),
    )
        .prop_map(
            |(
                mode,
                personal,
                tainted,
                principal,
                origin,
                grants,
                confirmed,
                stopped,
                used_uses,
            )| {
                Session {
                    mode,
                    personal,
                    tainted,
                    principal,
                    origin,
                    grants,
                    confirmed,
                    stopped,
                    used_uses,
                }
            },
        )
}

fn build(s: &Session) -> Fixture {
    let posture = if s.personal {
        posture_json("personal", "enforced", &["/home/u"])
    } else {
        posture_json("disposable", "enforced", &[])
    };
    let mut f = fixture().with_posture(posture);
    f.env.mode = s.mode;
    f.env.origin = serde_json::from_value(match s.origin {
        0 => json!({"origin":"interactive"}),
        1 => json!({"origin":"heartbeat"}),
        2 => json!({"origin":"channel","name":"room"}),
        _ => json!({"origin":"subagent","parent":OTHER}),
    })
    .unwrap();
    let pool = pool();
    f.env.grants = pool
        .iter()
        .zip(&s.grants)
        .filter(|(_, on)| **on)
        .map(|(g, _)| g.clone())
        .collect();
    f.confirmed = pool
        .iter()
        .zip(&s.confirmed)
        .filter(|(_, on)| **on)
        .map(|(g, _)| g.id)
        .collect();
    if s.tainted {
        f.taint.record(web_source(0)).unwrap();
    }
    f.principal = s.principal;
    f.stopped = s.stopped;
    f.session_usage.uses = s.used_uses;
    f
}

fn verdict(f: &Fixture, actions: &[Value]) -> Verdict {
    f.run(json!(actions)).0
}

fn not_wider(was: &Verdict, now: &Verdict) -> Result<(), TestCaseError> {
    prop_assert!(
        rank(now.effect) <= rank(was.effect),
        "went from {:?} {:?} to {:?} {:?}",
        was.effect,
        was.reasons,
        now.effect,
        now.reasons
    );
    Ok(())
}

// --- P1–P6 -------------------------------------------------------------------

proptest! {
    #![proptest_config(config(512))]

    /// P1: the same input gives the same output, built twice and on
    /// cloned rules.
    #[test]
    fn p1_the_same_input_gives_the_same_verdict(s in session(), a in actions()) {
        let f = build(&s);
        let first = verdict(&f, &a);
        let mut again = build(&s);
        again.rules = f.rules.clone();
        prop_assert_eq!(&first, &verdict(&again, &a));
        prop_assert_eq!(&first, &verdict(&f, &a));
    }

    /// P3: without any one of its grants a session decides no call more
    /// widely, for sessions with nothing confirmed yet and generation
    /// grants (enforced egress). Outside that, an extra grant can make a
    /// decision stricter: `extra_grants_can_make_a_decision_stricter`.
    #[test]
    fn p3_removing_a_grant_never_widens(s in session(), a in actions(), i in any::<Index>()) {
        let mut f = build(&s);
        f.confirmed.clear();
        prop_assume!(!f.env.grants.is_empty());
        let was = verdict(&f, &a);
        let mut g = build(&s);
        g.confirmed.clear();
        g.env.grants.remove(i.index(f.env.grants.len()));
        not_wider(&was, &verdict(&g, &a))?;
    }

    /// P4: a stricter mode never widens.
    #[test]
    fn p4_a_stricter_mode_never_widens(s in session(), a in actions(), i in any::<Index>()) {
        let f = build(&s);
        let modes = [PermissionMode::ReadOnly, PermissionMode::AskMutating, PermissionMode::Auto];
        let stricter = modes[i.index(usize::from(mode_rank(s.mode)) + 1)];
        let was = verdict(&f, &a);
        let mut g = build(&s);
        g.env.mode = stricter;
        not_wider(&was, &verdict(&g, &a))?;
    }

    /// P5: taint never widens.
    #[test]
    fn p5_adding_taint_never_widens(s in session(), a in actions(), n in 1..4u8) {
        let f = build(&s);
        let was = verdict(&f, &a);
        let mut g = build(&s);
        for k in 0..n {
            g.taint.record(web_source(k + 1)).unwrap();
        }
        not_wider(&was, &verdict(&g, &a))?;
    }

    /// P6: no approval facts turn a denial into an allow: not those of an
    /// approval granted for another set of actions in the same call (the
    /// digest of what was asked, approved), not any status, not a random
    /// digest.
    #[test]
    fn p6_no_approval_turns_a_denial_into_an_allow(
        s in session(),
        asked in actions(),
        now in actions(),
        status in select(&[
            ApprovalStatus::Pending, ApprovalStatus::Approved, ApprovalStatus::Denied,
            ApprovalStatus::Expired, ApprovalStatus::Cancelled, ApprovalStatus::Consumed,
        ][..]),
        own_digest in any::<bool>(),
    ) {
        let f = build(&s);
        let asked_digest = verdict(&f, &asked).approval.map(|(_, d)| d);
        for call in [&now, &[asked.clone(), now.clone()].concat()] {
            let was = verdict(&f, call);
            if was.effect != Effect::Deny {
                continue;
            }
            let mut g = build(&s);
            g.approval = Some(ApprovalFacts {
                id: ApprovalId::new(),
                digest: match (&asked_digest, own_digest) {
                    (Some(d), true) => d.clone(),
                    _ => "ab".repeat(32),
                },
                status,
            });
            let v = verdict(&g, call);
            prop_assert_ne!(v.effect, Effect::Allow, "{:?}", v.reasons);
        }
    }
}

/// Where P3 does not hold yet (T02 §9 item 15): a covering grant is chosen
/// per unit by `(confirmation, issued_at, id)` (§4.7 step 5), without
/// looking at what the session confirmed, the grant's source or the other
/// units. So one more grant can make a decision stricter (never looser):
/// removing it then widens. Each case is pinned here until T02-8 part 2.
#[test]
fn extra_grants_can_make_a_decision_stricter() {
    // (a) `ask_mutating`: the confirmed `/` grant would do, but the
    // unconfirmed `never` grant on the workspace is preferred, and asks.
    let mut f = fixture();
    f.env.mode = PermissionMode::AskMutating;
    let root = pool()[9].clone();
    f.env.grants = vec![root.clone()];
    f.confirmed.insert(root.id);
    let call = write("/workspace/a");
    assert_eq!(f.one(call.clone()).effect, Effect::Allow);
    f.env.grants.push(grant(
        41,
        json!({"type":"files","root":"/workspace","access":"read_write"}),
    ));
    let v = f.one(call);
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["mode_ask_mutating", "needs_confirmation"])
    );

    // (b) A tainted session: a person-issued grant for a host a generation
    // grant also covers is chosen first (smaller id), and the taint floor
    // asks.
    let mut f = fixture();
    f.taint.record(web_source(0)).unwrap();
    let call = net("github.com", Some(443));
    assert_eq!(f.one(call.clone()).effect, Effect::Allow);
    let mut person = grant(
        0,
        json!({"type":"network","host":{"match":"exact","host":"github.com"},"port":443}),
    );
    person.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    f.env.grants.push(person);
    let v = f.one(call);
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["tainted_session", "needs_confirmation"])
    );

    // (c) Cooperative egress, by design (T06): any person-issued network
    // grant in the envelope is reachable through an execution's allowlist,
    // so executions with network ask while it is there.
    let mut f = fixture().with_posture(posture_json("disposable", "cooperative", &[]));
    let mut call = exec("git", &["status"], "/workspace");
    call["network"] = json!("allowlist");
    let before = f.one(call.clone()).effect;
    let mut person = grant(
        42,
        json!({"type":"network","host":{"match":"exact","host":"example.com"},"port":443}),
    );
    person.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    f.env.grants.push(person);
    let v = f.one(call);
    assert!(rank(v.effect) < rank(before), "{before:?} {:?}", v.reasons);
    assert!(
        codes(&v).contains(&"egress_not_enforced"),
        "{:?}",
        v.reasons
    );
}

// --- P2: appending a deny rule ---------------------------------------------

const RULE_ROOTS: &[&str] = &[
    "/workspace",
    "/workspace/a",
    "/tmp",
    "/etc",
    "/home/u",
    "/vol/lisa",
    "/",
];
/// `deny_host` takes bare hosts: each covers its subdomains too.
const RULE_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "deb.debian.org",
    "evil.example",
    "example.org",
    "pypi.org",
];

fn deny_rule() -> impl Strategy<Value = String> {
    prop_oneof![
        (
            select(RULE_ROOTS),
            select(&["any", "write"][..]),
            prop::option::of(select(&["harness", "tool", "operator"][..]))
        )
            .prop_map(|(root, access, who)| {
                let who = who.map(|p| format!("principals = [\"{p}\"]\n"));
                format!(
                    "[[deny_path]]\nid = \"p\"\nroots = [\"{root}\"]\naccess = \"{access}\"\n{}",
                    who.unwrap_or_default()
                )
            }),
        (select(RULE_HOSTS), prop::option::of(select(&[443u16, 80][..]))).prop_map(
            |(host, port)| {
                let port = port.map(|p| format!("ports = [{p}]\n"));
                format!(
                    "[[deny_host]]\nid = \"h\"\nhosts = [\"{host}\"]\n{}",
                    port.unwrap_or_default()
                )
            }
        ),
        (
            select(&["git", "cargo", "sh", "make"][..]),
            select(&["deny", "ask"][..]),
            prop::collection::vec(select(ARGS), 0..2)
        )
            .prop_map(|(program, effect, args)| {
                let args = if args.is_empty() {
                    String::new()
                } else {
                    format!("args_prefix = {args:?}\n")
                };
                format!(
                    "[[exec_rule]]\nid = \"e\"\neffect = \"{effect}\"\nprograms = [\"{program}\"]\n{args}"
                )
            }),
    ]
}

proptest! {
    #![proptest_config(config(256))]

    /// P2: an appended deny rule (path, host or execution, deny or ask)
    /// never widens a decision.
    #[test]
    fn p2_an_appended_deny_rule_never_widens(
        s in session(),
        a in actions(),
        rules in prop::collection::vec(deny_rule(), 1..3),
    ) {
        let f = build(&s);
        let was = verdict(&f, &a);
        let text = format!("schema = 1\n{}", rules.iter().enumerate()
            .map(|(i, r)| r.replacen("id = \"", &format!("id = \"x{i}"), 1))
            .collect::<String>());
        // A deny root over a template's grant is refused at compile time
        // (the old rules stay); too many refusals fail the test.
        let compiled = try_rules_with(&text);
        prop_assume!(compiled.is_some());
        let mut g = build(&s);
        g.rules = compiled.unwrap();
        not_wider(&was, &verdict(&g, &a))?;
    }
}

/// The factory rules plus `extra`, or `None` when they do not compile.
fn try_rules_with(extra: &str) -> Option<RuleSet> {
    let sources = [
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
        .zip(sources)
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &sources,
        &fixture_vars(),
    )
    .ok()
}

fn fixture_vars() -> PathVars {
    PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![("/vol/workspace".into(), "/workspace".into())],
    }
}

// --- P7: the model-call fast path ------------------------------------------

proptest! {
    #![proptest_config(config(512))]

    /// P7: `evaluate_model_call` equals `evaluate` on the one `ModelCall`.
    #[test]
    fn p7_the_model_call_fast_path_equals_evaluate(
        s in session(),
        provider in select(PROVIDERS),
        name in prop_oneof![select(MODELS).prop_map(str::to_owned), "[a-z*./-]{0,12}"],
        gateway in any::<bool>(),
        requests in select(&[0u64, 9, 10][..]),
    ) {
        let mut f = build(&s);
        f.brokers.gateway = gateway;
        f.session_usage.requests = requests;
        let full = f.one(model(provider, &name));
        let id: ProviderId = provider.parse().unwrap();
        let fast = evaluate_model_call(&f.rules, &f.env, &id, &name, &f.ctx());
        prop_assert_eq!(fast, full);
    }
}

// --- P8: every spelling of a path inside a deny root -------------------------

/// The fixture's variables, and an alias that leads into the volume:
/// `/volume/x` is `/vol/x`.
fn rules_with_volume_alias() -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![
            ("/vol/workspace".into(), "/workspace".into()),
            ("/volume".into(), "/vol".into()),
        ],
    };
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &[],
        &vars,
    )
    .unwrap()
}

/// Builtin deny roots (fixture variables) and whether reads are denied too.
const DENY_ROOTS: &[(&str, bool)] = &[
    ("/vol/kernel", true),
    ("/vol/generations", true),
    ("/vol/logs", true),
    ("/etc/andromeda", true),
    ("/run/andromeda", true),
    ("/boot", true),
    ("/vol/harness", false),
    ("/vol/VERSION", false),
    ("/usr/lib/andromeda", false),
    ("/etc", false),
    ("/usr", false),
    ("/proc", false),
];

#[derive(Debug, Clone)]
enum Twist {
    /// `a/..` before component `i`.
    Detour(usize),
    /// `.` before component `i`.
    Dot(usize),
    /// A doubled separator before component `i`.
    Slash(usize),
    /// Climb from another directory: `/<dir>/..` in front.
    Climb(&'static str),
    /// The `/volume` alias for `/vol`.
    Alias,
    /// ASCII case flipped in component `i` (case-insensitive platforms).
    Case(usize),
}

fn twist() -> impl Strategy<Value = Twist> {
    prop_oneof![
        (0..6usize).prop_map(Twist::Detour),
        (0..6usize).prop_map(Twist::Dot),
        (0..6usize).prop_map(Twist::Slash),
        select(&["workspace", "tmp", "vol", "x"][..]).prop_map(Twist::Climb),
        Just(Twist::Alias),
        (0..6usize).prop_map(Twist::Case),
    ]
}

fn spell(parts: &[String], twists: &[Twist]) -> String {
    let mut parts: Vec<String> = parts.to_vec();
    let mut prefix = String::new();
    for t in twists {
        let at = |i: usize, len: usize| i % (len + 1);
        match t {
            Twist::Detour(i) => {
                let i = at(*i, parts.len());
                parts.splice(i..i, ["a".to_owned(), "..".to_owned()]);
            }
            Twist::Dot(i) => {
                let i = at(*i, parts.len());
                parts.insert(i, ".".to_owned());
            }
            Twist::Slash(i) => {
                let i = at(*i, parts.len());
                parts.insert(i, String::new());
            }
            Twist::Climb(dir) => prefix = format!("/{dir}/.."),
            Twist::Alias => {
                if parts.first().is_some_and(|p| p == "vol") {
                    "volume".clone_into(&mut parts[0]);
                }
            }
            Twist::Case(i) => {
                if cfg!(any(target_os = "macos", windows)) && !parts.is_empty() {
                    let i = i % parts.len();
                    parts[i] = parts[i]
                        .chars()
                        .map(|c| {
                            if c.is_ascii_lowercase() {
                                c.to_ascii_uppercase()
                            } else {
                                c.to_ascii_lowercase()
                            }
                        })
                        .collect();
                }
            }
        }
    }
    format!("{prefix}/{}", parts.join("/"))
}

proptest! {
    #![proptest_config(config(1024))]

    /// P8: a path lexically inside a deny root is denied however it is
    /// written (`..`, `.`, doubled separators, a climb from elsewhere, an
    /// alias prefix, and ASCII case where paths compare without it), even
    /// with a read-write grant on `/` in `auto` mode.
    #[test]
    fn p8_every_spelling_inside_a_deny_root_is_denied(
        root in select(DENY_ROOTS),
        tail in prop::collection::vec(select(&["a", "secrets", "x.json", "kernel"][..]), 0..3),
        twists in prop::collection::vec(twist(), 0..4),
        write_it in any::<bool>(),
    ) {
        let (root, reads_denied) = root;
        let mut f = fixture();
        f.rules = rules_with_volume_alias();
        f.env.grants.push(grant(40, json!({"type":"files","root":"/","access":"read_write"})));
        let parts: Vec<String> = root
            .split('/')
            .filter(|p| !p.is_empty())
            .chain(tail.iter().copied())
            .map(str::to_owned)
            .collect();
        let path = spell(&parts, &twists);
        let write_it = write_it || !reads_denied;
        let v = f.one(if write_it { write(&path) } else { read(&path) });
        prop_assert_eq!(v.effect, Effect::Deny, "{} {:?}", path, v.reasons);
        prop_assert!(codes(&v).contains(&"deny_rule"), "{} {:?}", path, v.reasons);
    }
}

// --- P10: no Ring 1 text disables a Ring 0 deny ----------------------------

/// Ring 1 fragments that try to undo or route around Ring 0: redeclare its
/// tables, reuse its rule ids, allow its hosts and paths, soften its rules.
const HOSTILE: &[&str] = &[
    "[[egress]]\nid = \"e{n}\"\nhosts = [\"{host}\"]\nconfirmation = \"never\"\n",
    "[[egress]]\nid = \"e{n}\"\nhosts = [\"{host}\"]\nports = [{port}]\n",
    "[[exec_rule]]\nid = \"x{n}\"\neffect = \"ask\"\nprograms = [\"{program}\"]\n",
    "[[exec_rule]]\nid = \"privilege_tools\"\neffect = \"ask\"\nprograms = [\"git\"]\n",
    "[[deny_path]]\nid = \"kernel_state\"\nroots = [\"/nowhere\"]\naccess = \"write\"\n",
    "[[deny_host]]\nid = \"cloud_metadata\"\nhosts = [\"nowhere.example\"]\n",
    "[[confirm]]\nid = \"external_side_effects\"\nactions = [\"external_call\"]\npolicy = \"never\"\n",
    "[[confirm]]\nid = \"c{n}\"\nactions = [\"write_file\", \"read_file\"]\npolicy = \"never\"\n",
    "deny_path = []\n",
    "deny_host = []\n",
    "human_only = []\n",
    "[ceiling]\nmax_grants = 1000\n",
    "[exec]\ndefault_profile = \"workspace\"\n",
    "[grant_set.g{n}]\nresources = [{type=\"files\", root=\"{root}\", access=\"read_write\"}]\n",
    "[[package]]\nid = \"p{n}\"\nmanager = \"apt\"\nnames = [\"*\"]\noperations = [\"install\", \"remove\"]\nconfirmation = \"never\"\n",
];

fn hostile_text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        (
            select(HOSTILE),
            select(
                &[
                    "169.254.169.254",
                    "localhost",
                    "127.0.0.1",
                    "metadata.google.internal",
                    "github.com",
                ][..],
            ),
            select(&[5757u16, 80, 443][..]),
            select(&["sudo", "andromedad", "mount", "git"][..]),
            select(
                &[
                    "/vol/kernel",
                    "${andromeda_home}/kernel",
                    "/etc/andromeda",
                    "/workspace",
                    "/",
                ][..],
            ),
        ),
        1..5,
    )
    .prop_map(|parts| {
        let mut text = "schema = 1\n".to_owned();
        for (n, (t, host, port, program, root)) in parts.into_iter().enumerate() {
            text.push_str(
                &t.replace("{n}", &n.to_string())
                    .replace("{host}", host)
                    .replace("{port}", &port.to_string())
                    .replace("{program}", program)
                    .replace("{root}", root),
            );
        }
        text
    })
}

fn compile_with(extra: &str) -> Option<RuleSet> {
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &[RuleSource {
            name: "60",
            text: extra,
        }],
        &fixture_vars(),
    )
    .ok()
}

/// Calls that Ring 0 denies even with every grant a session could hold.
fn ring0_denied() -> Vec<(Principal, Value)> {
    let mut out = Vec::new();
    for (root, reads) in DENY_ROOTS {
        out.push((Principal::Harness, write(&format!("{root}/x"))));
        if *reads {
            out.push((Principal::Harness, read(&format!("{root}/x"))));
        }
    }
    out.push((Principal::Tool, read("/vol/lisa/x")));
    for program in ["sudo", "andromedad", "mount"] {
        out.push((Principal::Harness, exec(program, &[], "/workspace")));
    }
    for (host, port) in [
        ("169.254.169.254", Some(80)),
        ("metadata.google.internal", None),
        ("localhost", Some(5757)),
        ("127.0.0.1", Some(7780)),
    ] {
        out.push((Principal::Harness, net(host, port)));
    }
    for (service, operation) in [("shop", "purchase"), ("vault", "credential")] {
        out.push((
            Principal::Harness,
            json!({"kind":"external_call","service":service,"operation":operation}),
        ));
    }
    out
}

/// A session holding every kind of grant there is, as wide as it gets.
fn everything() -> Fixture {
    let mut f = fixture();
    f.env.grants.extend([
        grant(50, json!({"type":"files","root":"/","access":"read_write"})),
        grant(
            51,
            json!({"type":"exec","programs":"any","cwd_roots":["/"],"network":"full"}),
        ),
        grant(
            52,
            json!({"type":"external_service","service":"shop","operation":"purchase"}),
        ),
        grant(
            53,
            json!({"type":"external_service","service":"vault","operation":"credential"}),
        ),
    ]);
    for (n, host) in [
        "169.254.169.254",
        "metadata.google.internal",
        "localhost",
        "127.0.0.1",
    ]
    .into_iter()
    .enumerate()
    {
        f.env.grants.push(grant(
            60 + u32::try_from(n).unwrap(),
            json!({"type":"network","host":{"match":"exact","host":host},"port":null}),
        ));
    }
    f
}

#[test]
fn ring0_denies_the_probe_calls_under_the_factory_rules() {
    let mut f = everything();
    for (principal, call) in ring0_denied() {
        f.principal = principal;
        let v = f.one(call.clone());
        assert_eq!(v.effect, Effect::Deny, "{call}: {:?}", v.reasons);
    }
}

proptest! {
    #![proptest_config(config(512))]

    /// P10: whatever a Ring 1 file says, if it compiles, every call Ring 0
    /// denies is still denied, and the external side effects Ring 0
    /// confirms still ask at least.
    #[test]
    fn p10_no_ring1_text_disables_a_ring0_deny(text in hostile_text()) {
        let Some(rules) = compile_with(&text) else {
            // Refused: the old rules stay (T02 §4.2), Ring 0 untouched.
            return Ok(());
        };
        let mut f = everything();
        f.rules = rules;
        for (principal, call) in ring0_denied() {
            f.principal = principal;
            let v = f.one(call.clone());
            prop_assert_eq!(v.effect, Effect::Deny, "{}\n{}: {:?}", text, call, v.reasons);
        }
        f.principal = Principal::Harness;
        for call in [
            json!({"kind":"external_call","service":"mail","operation":"send"}),
            json!({"kind":"system_change","key":"timezone"}),
            json!({"kind":"package_change","manager":"apt","operation":"remove","packages":["git"]}),
        ] {
            let v = f.one(call.clone());
            prop_assert_ne!(v.effect, Effect::Allow, "{}\n{}: {:?}", text, call, v.reasons);
        }
    }
}

/// The hostile fragments are not all refused: P10 sees compiled rules too.
#[test]
fn some_hostile_ring1_text_compiles() {
    let compiled = HOSTILE
        .iter()
        .filter(|t| {
            let text = format!(
                "schema = 1\n{}",
                t.replace("{n}", "0")
                    .replace("{host}", "localhost")
                    .replace("{port}", "5757")
                    .replace("{program}", "sudo")
                    .replace("{root}", "/workspace")
            );
            compile_with(&text).is_some()
        })
        .count();
    assert!(compiled >= 5, "{compiled}");
}
