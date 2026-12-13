//! T02-8: property tests P1–P8 and P10 (T02 §6). P9 is in `direction.rs`.
//!
//! Each property draws sessions (mode, posture, egress control, taint,
//! principal, origin, a subset of a pool of grants and who issued each,
//! confirmed grants) and calls (one to three actions of every kind, with
//! paths, hosts, programs and models from pools that hit the protected
//! roots, the deny hosts and the factory allowances) and checks that the
//! evaluator never decides more widely than the property allows. "Wider"
//! is defined at [`not_wider`]: the effect, and for two allows what they
//! let through. P8 and P10 take the roots, hosts, programs and
//! confirmations they probe from the compiled built-in rules.

mod common;

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use andromeda_core::{
    ApprovalId, CapabilityId, ConfirmationPolicy, Effect, ExecConstraints, Grant, GrantSource,
    NetworkNeed, PermissionMode, Principal, ProviderId, TaintSource, Usage,
};
use andromeda_policy::rules::schema::{Access, ActionKind, ExecEffect};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, PathVars, ReasonCode, RuleSet, RuleSource, Verdict,
    evaluate_model_call,
};
use common::*;
use proptest::prelude::*;
use proptest::sample::{Index, select};
use proptest::test_runner::TestRunner;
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

fn network_rank(n: NetworkNeed) -> u8 {
    match n {
        NetworkNeed::None => 0,
        NetworkNeed::GatewayOnly => 1,
        NetworkNeed::Allowlist => 2,
        NetworkNeed::Full => 3,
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

/// Paths from the bases, two in five from the roots the pool's grants cover
/// (so that some calls are allowed and P2–P5 compare allows).
fn path() -> impl Strategy<Value = String> {
    let base = prop_oneof![
        3 => select(BASES),
        2 => select(&["/workspace", "/workspace/a", "/tmp"][..]),
    ];
    (base, prop::collection::vec(select(PARTS), 0..4)).prop_map(|(base, parts)| {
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

/// Actions some grant of the pool covers, every combination of a few
/// paths, programs, directories, network needs and hosts. Few calls of
/// `action` are allowed, so half the calls are drawn from these: P2–P5
/// then compare allows (constraints, charges), not only effects.
fn covered_actions() -> Vec<Value> {
    let paths = ["/workspace/a", "/workspace/x.txt", "/tmp/a", "/home/u/a"];
    let mut out: Vec<Value> = paths.iter().map(|p| read(p)).collect();
    out.extend(paths.iter().map(|p| write(p)));
    for program in ["git", "cargo", "/usr/bin/make"] {
        for cwd in ["/workspace", "/workspace/a", "/tmp"] {
            for network in NETWORKS {
                let mut e = exec(program, &["status"], cwd);
                e["network"] = json!(network);
                out.push(e);
            }
        }
    }
    for host in ["github.com", "a.example.org"] {
        out.extend([net(host, Some(443)), net(host, None)]);
    }
    out.push(model("anthropic", "claude-x"));
    for name in ["git", "curl"] {
        out.push(
            json!({"kind":"package_change","manager":"apt","operation":"install",
            "packages":[name]}),
        );
    }
    out.push(json!({"kind":"system_change","key":"timezone"}));
    out
}

fn actions() -> impl Strategy<Value = Vec<Value>> {
    prop_oneof![
        prop::collection::vec(action(), 1..4),
        prop::collection::vec(select(covered_actions()), 1..3),
    ]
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
    let mut person: andromeda_core::Grant = extra(
        0,
        json!({"type":"network","host":{"match":"exact","host":"github.com"},"port":443}),
        "never",
        json!(null),
    );
    person.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    grants.push(person);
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

/// Keys a session may have confirmed: the mode's and grants', on targets
/// the generated calls reach.
fn key_pool() -> Vec<andromeda_policy::ConfirmKey> {
    let pool = pool();
    let id = |n: u32| -> andromeda_core::CapabilityId {
        format!("7979a783-3202-4c37-81e0-{n:012x}").parse().unwrap()
    };
    assert!(pool.iter().any(|g| g.id == id(30)) && pool.iter().any(|g| g.id == id(34)));
    let (root, curl) = (id(30), id(34));
    let mut keys = Vec::new();
    for path in [
        "/workspace/a",
        "/workspace",
        "/tmp/a",
        "/workspace/b",
        "/home/u/a",
    ] {
        keys.push(rule_key("mode_ask_mutating", "write_file", path));
        keys.push(grant_key(root, "write_file", path));
    }
    keys.push(rule_key("mode_ask_mutating", "delete_file", "/workspace/a"));
    for program in ["git", "cargo", "/usr/bin/make", "sh"] {
        keys.push(rule_key("mode_ask_mutating", "execute", program));
    }
    keys.push(grant_key(curl, "package_change", "apt install curl"));
    keys.push(rule_key(
        "mode_ask_mutating",
        "package_change",
        "apt install curl",
    ));
    keys.push(grant_key(root, "read_file", "/etc"));
    keys
}

fn web_source(n: u8) -> TaintSource {
    serde_json::from_value(
        json!({"kind":"web","reference":format!("https://t{n}.test/"),"call":null,"at":now()}),
    )
    .unwrap()
}

/// Who issued a grant of the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Issuer {
    Generation,
    Operator,
    /// A person, by approving an offered grant.
    Approval,
}

impl Issuer {
    fn source(self) -> GrantSource {
        serde_json::from_value(match self {
            Self::Generation => json!({"from":"generation","generation":1}),
            Self::Operator => json!({"from":"operator"}),
            Self::Approval => json!({"from":"approval","approval":CALL}),
        })
        .unwrap()
    }
}

#[derive(Debug, Clone)]
struct Session {
    mode: PermissionMode,
    personal: bool,
    /// `egress_control` of the posture.
    egress: &'static str,
    tainted: bool,
    /// The caller; the envelope and every grant are issued to it.
    principal: Principal,
    origin: u8,
    /// Per pool grant: whether the session holds it, and who issued it.
    grants: Vec<bool>,
    issuers: Vec<Issuer>,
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

fn issuer() -> impl Strategy<Value = Issuer> {
    prop_oneof![
        3 => Just(Issuer::Generation),
        1 => Just(Issuer::Operator),
        1 => Just(Issuer::Approval),
    ]
}

/// Any session: every posture kind and egress control, grants from the
/// generation and from people, anything confirmed.
fn session() -> impl Strategy<Value = Session> {
    let n = pool().len();
    (
        mode(),
        any::<bool>(),
        select(&["enforced", "cooperative", "none"][..]),
        any::<bool>(),
        select(&[Principal::Harness, Principal::Tool, Principal::Operator][..]),
        0..4u8,
        prop::collection::vec(prop::bool::weighted(0.6), n),
        prop::collection::vec(issuer(), n),
        prop::collection::vec(prop::bool::weighted(0.3), key_pool().len()),
        prop::bool::weighted(0.05),
        prop_oneof![5 => Just(0u64), 1 => Just(1), 1 => Just(99), 1 => Just(100)],
    )
        .prop_map(
            |(
                mode,
                personal,
                egress,
                tainted,
                principal,
                origin,
                grants,
                issuers,
                confirmed,
                stopped,
                used_uses,
            )| {
                Session {
                    mode,
                    personal,
                    egress,
                    tainted,
                    principal,
                    origin,
                    grants,
                    issuers,
                    confirmed,
                    stopped,
                    used_uses,
                }
            },
        )
}

/// The sessions P3 holds for (T02 §9 item 15): every grant from the
/// generation, egress enforced; confirmations as drawn (the keys of item
/// 12 made them independent of which grant covers a unit).
fn p3_session() -> impl Strategy<Value = Session> {
    session().prop_map(|mut s| {
        s.egress = "enforced";
        s.issuers.fill(Issuer::Generation);
        s
    })
}

fn build(s: &Session) -> Fixture {
    let (kind, mounts): (&str, &[&str]) = if s.personal {
        ("personal", &["/home/u"])
    } else {
        ("disposable", &[])
    };
    let mut f = fixture().with_posture(posture_json(kind, s.egress, mounts));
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
        .zip(&s.issuers)
        .filter(|((_, on), _)| **on)
        .map(|((g, _), issuer)| {
            let mut g = g.clone();
            g.source = issuer.source();
            g
        })
        .collect();
    f.confirmed = key_pool()
        .into_iter()
        .zip(&s.confirmed)
        .filter(|(_, on)| **on)
        .map(|(k, _)| k)
        .collect();
    if s.tainted {
        f.taint.record(web_source(0)).unwrap();
    }
    as_principal(&mut f, s.principal);
    f.stopped = s.stopped;
    f.session_usage.uses = s.used_uses;
    f
}

/// The caller becomes `principal`, with the envelope and every grant
/// issued to it (a mismatch only ever denies, at step 0).
fn as_principal(f: &mut Fixture, principal: Principal) {
    f.principal = principal;
    f.env.issued_to = principal;
    for g in &mut f.env.grants {
        g.issued_to = principal;
    }
}

fn verdict(f: &Fixture, actions: &[Value]) -> Verdict {
    f.run(json!(actions)).0
}

/// Whether `now` decides a call no more widely than `was` did. `held` are
/// the grants of `now`'s session.
///
/// "Not wider" is, part by part:
/// - effect: Deny < Ask < Allow, and `now`'s is at most `was`'s.
///
/// When both allow, also what the allow lets through:
/// - constraints: set on both sides or on neither (they are set exactly
///   when an execution is allowed);
/// - network: none < `gateway_only` < allowlist < full, `now`'s at most `was`'s;
/// - write roots: every root `now` lets the execution write lies inside
///   one that `was` did;
/// - limits: each of `now`'s at most `was`'s, an absent limit being
///   unlimited, the highest;
/// - profile: the same (profiles are not ordered, so any other one counts
///   as wider);
/// - charges: the session, and every grant in `held`, is charged at least
///   as much by `now` as by `was`, in every budget dimension. Charges count
///   against budgets, so charging a grant less, or another grant in its
///   place, leaves budget for a later call. A grant `now`'s session no
///   longer holds (P3) has no budget left to compare.
fn not_wider(was: &Verdict, now: &Verdict, held: &[Grant]) -> Result<(), TestCaseError> {
    prop_assert!(
        rank(now.effect) <= rank(was.effect),
        "went from {:?} {:?} to {:?} {:?}",
        was.effect,
        was.reasons,
        now.effect,
        now.reasons
    );
    if (was.effect, now.effect) != (Effect::Allow, Effect::Allow) {
        return Ok(());
    }
    match (&was.constraints, &now.constraints) {
        (None, None) => {}
        (Some(w), Some(n)) => {
            prop_assert!(
                network_rank(n.network) <= network_rank(w.network),
                "network widened: {:?} to {:?}",
                w.network,
                n.network
            );
            prop_assert!(
                n.write_roots
                    .iter()
                    .all(|r| w.write_roots.iter().any(|o| r.starts_with(o))),
                "write roots widened: {:?} to {:?}",
                w.write_roots,
                n.write_roots
            );
            let (wl, nl) = (&w.limits, &n.limits);
            prop_assert!(
                nl.wall_seconds <= wl.wall_seconds
                    && at_most(nl.cpu_seconds, wl.cpu_seconds)
                    && at_most(nl.memory_bytes, wl.memory_bytes)
                    && at_most(nl.max_processes, wl.max_processes)
                    && nl.output_bytes <= wl.output_bytes,
                "limits widened: {:?} to {:?}",
                wl,
                nl
            );
            prop_assert_eq!(&n.profile, &w.profile, "the profile changed");
        }
        (w, n) => prop_assert!(false, "constraints on one side: {:?} to {:?}", w, n),
    }
    for grant in std::iter::once(None).chain(held.iter().map(|g| Some(g.id))) {
        let (w, n) = (charged(was, grant), charged(now, grant));
        prop_assert!(
            at_least(&n, &w),
            "{:?} is charged less: {:?} to {:?}",
            grant,
            w,
            n
        );
    }
    Ok(())
}

/// `now <= was` for limits where `None` is unlimited.
fn at_most<T: Ord>(now: Option<T>, was: Option<T>) -> bool {
    match (now, was) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(n), Some(w)) => n <= w,
    }
}

/// What a verdict charges the session (`None`) or one grant, summed.
fn charged(v: &Verdict, grant: Option<CapabilityId>) -> Usage {
    v.charges
        .iter()
        .filter(|c| c.grant == grant)
        .fold(Usage::default(), |sum, c| sum.saturating_add(&c.usage))
}

fn at_least(now: &Usage, was: &Usage) -> bool {
    let dimensions = |u: &Usage| {
        [
            u.uses,
            u.requests,
            u.tokens_in,
            u.tokens_out,
            u.cost_usd_micros,
            u.wall_seconds,
            u.cpu_seconds,
            u.egress_bytes,
        ]
    };
    dimensions(now)
        .into_iter()
        .zip(dimensions(was))
        .all(|(n, w)| n >= w)
}

/// `not_wider` sees an allow that lets more through, not only a wider
/// effect, and accepts one that lets less through.
#[test]
fn not_wider_sees_a_wider_allow() {
    let mut f = fixture();
    // The smallest ID: chosen over the factory execution grant.
    let mut budgeted = grant(
        0,
        json!({"type":"exec","programs":"any","cwd_roots":["/workspace"],"network":"allowlist"}),
    );
    budgeted.budget = Some(serde_json::from_value(json!({"uses":5})).unwrap());
    f.env.grants.insert(0, budgeted.clone());
    let mut call = exec("make", &[], "/workspace");
    call["network"] = json!("allowlist");
    let was = f.one(call);
    assert_eq!(was.effect, Effect::Allow, "{:?}", was.reasons);
    let held = &f.env.grants;
    let ok = |now: &Verdict| not_wider(&was, now, held).is_ok();
    let with = |change: &dyn Fn(&mut ExecConstraints)| {
        let mut v = was.clone();
        change(v.constraints.as_mut().unwrap());
        v
    };
    assert!(ok(&was));
    assert!(ok(&with(&|c| c.network = NetworkNeed::None)));
    assert!(ok(&with(&|c| c.write_roots = vec!["/workspace/a".into()])));
    assert!(ok(&with(&|c| c.limits.wall_seconds -= 1)));
    assert!(!ok(&with(&|c| c.network = NetworkNeed::Full)));
    assert!(!ok(&with(&|c| c.write_roots.push("/etc".into()))));
    assert!(!ok(&with(&|c| c.write_roots = vec!["/".into()])));
    assert!(!ok(&with(&|c| c.limits.wall_seconds += 1)));
    assert!(!ok(&with(&|c| c.limits.memory_bytes = None)));
    assert!(!ok(&with(&|c| c.limits.max_processes = None)));
    assert!(!ok(&with(&|c| c.limits.output_bytes += 1)));
    assert!(!ok(&with(&|c| c.profile = "other".into())));
    let mut none = was.clone();
    none.constraints = None;
    assert!(!ok(&none));
    // The budgeted grant is charged; charging another held grant in its
    // place, or nothing, is wider.
    let i = was
        .charges
        .iter()
        .position(|c| c.grant == Some(budgeted.id))
        .expect("the budgeted grant is charged");
    let mut other = was.clone();
    other.charges[i].grant = Some(f.env.grants[1].id);
    assert!(!ok(&other));
    let mut fewer = was.clone();
    fewer.charges.remove(i);
    assert!(!ok(&fewer));
    // A grant the session no longer holds is not compared.
    assert!(not_wider(&was, &fewer, &f.env.grants[1..]).is_ok());
    let mut ask = was.clone();
    ask.effect = Effect::Ask;
    assert!(ok(&ask));
    assert!(not_wider(&ask, &was, held).is_err());
}

// --- P1–P5 -------------------------------------------------------------------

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
    /// widely, confirmations included (keyed by origin, kind and target,
    /// T02 §9 item 12), for the sessions of `p3_session` (generation
    /// grants under enforced egress), and not for a call a spent grant
    /// budget denies. Outside that, an extra grant can make a decision
    /// stricter: `extra_grants_can_make_a_decision_stricter` and
    /// `a_spent_grant_denies_where_no_grant_asks` (T02 §9 item 15).
    ///
    /// Half the time the grant removed is one an allow was charged to: the
    /// decision then has to choose another grant, or none.
    #[test]
    fn p3_removing_a_grant_never_widens(
        s in p3_session(),
        a in actions(),
        used in any::<bool>(),
        i in any::<Index>(),
    ) {
        let f = build(&s);
        prop_assume!(!f.env.grants.is_empty());
        let was = verdict(&f, &a);
        // Case (d), by design (§4.7 step 6): a spent budget denies.
        prop_assume!(!codes(&was).contains(&"budget_exhausted"));
        let charged: Vec<usize> = (0..f.env.grants.len())
            .filter(|k| was.charges.iter().any(|c| c.grant == Some(f.env.grants[*k].id)))
            .collect();
        let k = if used && !charged.is_empty() {
            charged[i.index(charged.len())]
        } else {
            i.index(f.env.grants.len())
        };
        let mut g = build(&s);
        g.env.grants.remove(k);
        not_wider(&was, &verdict(&g, &a), &g.env.grants)?;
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
        not_wider(&was, &verdict(&g, &a), &g.env.grants)?;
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
        not_wider(&was, &verdict(&g, &a), &g.env.grants)?;
    }
}

/// P3 for every covered action in each session holding the whole pool
/// (every mode, both posture kinds, with and without taint, within P3's
/// scope), without each grant in turn. Removing a grant an allow was
/// charged to makes the evaluator choose another one: that allow must not
/// let more through.
#[test]
fn p3_holds_for_every_covered_action_without_each_grant() {
    let n = pool().len();
    let mut compared = 0;
    for mode in [
        PermissionMode::ReadOnly,
        PermissionMode::AskMutating,
        PermissionMode::Auto,
    ] {
        for (personal, tainted) in [(false, false), (false, true), (true, false), (true, true)] {
            let s = Session {
                mode,
                personal,
                egress: "enforced",
                tainted,
                principal: Principal::Harness,
                origin: 0,
                grants: vec![true; n],
                issuers: vec![Issuer::Generation; n],
                confirmed: vec![false; n],
                stopped: false,
                used_uses: 0,
            };
            let mut f = build(&s);
            let all = f.env.grants.clone();
            for call in covered_actions() {
                f.env.grants.clone_from(&all);
                let was = f.one(call.clone());
                for (k, removed) in all.iter().enumerate() {
                    f.env.grants.clone_from(&all);
                    f.env.grants.remove(k);
                    let now = f.one(call.clone());
                    if let Err(e) = not_wider(&was, &now, &f.env.grants) {
                        panic!("{s:?}\n{call} without grant {k}: {e}");
                    }
                    let charged = was.charges.iter().any(|c| c.grant == Some(removed.id));
                    if now.effect == Effect::Allow && charged {
                        compared += 1;
                    }
                }
            }
        }
    }
    // Allows that had to choose another grant: what the comparison is for.
    assert!(compared >= 50, "{compared}");
}

/// P4 and P5 for every covered action in a grid of sessions holding the
/// whole pool: each mode, posture kind and egress control, with every
/// grant issued by the generation, by an operator or by an approval.
#[test]
fn p4_and_p5_hold_for_every_covered_action() {
    let n = pool().len();
    let modes = [
        PermissionMode::ReadOnly,
        PermissionMode::AskMutating,
        PermissionMode::Auto,
    ];
    for (m, mode) in modes.into_iter().enumerate() {
        for personal in [false, true] {
            for egress in ["enforced", "cooperative", "none"] {
                for issuer in [Issuer::Generation, Issuer::Operator, Issuer::Approval] {
                    let s = Session {
                        mode,
                        personal,
                        egress,
                        tainted: false,
                        principal: Principal::Harness,
                        origin: 0,
                        grants: vec![true; n],
                        issuers: vec![issuer; n],
                        confirmed: vec![false; n],
                        stopped: false,
                        used_uses: 0,
                    };
                    let f = build(&s);
                    let mut narrower: Vec<Fixture> = modes[..m]
                        .iter()
                        .map(|stricter| {
                            let mut g = build(&s);
                            g.env.mode = *stricter;
                            g
                        })
                        .collect();
                    let mut tainted = build(&s);
                    tainted.taint.record(web_source(1)).unwrap();
                    narrower.push(tainted);
                    for call in covered_actions() {
                        let was = f.one(call.clone());
                        for g in &narrower {
                            if let Err(e) = not_wider(&was, &g.one(call.clone()), &g.env.grants) {
                                panic!("{s:?}\n{call}: {e}");
                            }
                        }
                    }
                }
            }
        }
    }
}

// --- P6: approvals -------------------------------------------------------------

/// What turns the Ask version of a call into a denial in P6.
#[derive(Debug, Clone)]
enum Denial {
    /// Emergency stop.
    Stop,
    /// The session's uses are spent.
    Spent,
    /// The session is read-only.
    ReadOnly,
    /// An appended rule (`deny_rule`; one that only asks may not deny).
    Rule(String),
}

fn denial() -> impl Strategy<Value = Denial> {
    prop_oneof![
        Just(Denial::Stop),
        Just(Denial::Spent),
        Just(Denial::ReadOnly),
        deny_rule().prop_map(Denial::Rule),
    ]
}

fn deny(f: &mut Fixture, denial: &Denial) {
    match denial {
        Denial::Stop => f.stopped = true,
        Denial::Spent => f.session_usage.uses = f.env.budget.uses.unwrap_or(u64::MAX),
        Denial::ReadOnly => f.env.mode = PermissionMode::ReadOnly,
        Denial::Rule(rule) => {
            if let Some(rules) = try_rules_with(&format!("schema = 1\n{rule}")) {
                f.rules = rules;
            }
        }
    }
}

/// Whose digest the approval in P6 carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Approved {
    /// The Ask of exactly this call, in this session before the denial:
    /// what a person saw and approved.
    ThisCall,
    /// The Ask of another set of actions in the same call; the call runs
    /// these actions, and both sets together.
    OtherActions,
    /// A digest no Ask has.
    Random,
}

fn status() -> impl Strategy<Value = ApprovalStatus> {
    prop_oneof![
        3 => Just(ApprovalStatus::Approved),
        2 => select(&[
            ApprovalStatus::Pending, ApprovalStatus::Denied, ApprovalStatus::Expired,
            ApprovalStatus::Cancelled, ApprovalStatus::Consumed,
        ][..]),
    ]
}

/// P6: no approval turns a denial into an allow. Mostly the approval is the
/// one a person gave for exactly this call: the digest of its Ask in the
/// same session before a stop, a spent budget, the read-only mode or a deny
/// rule made it a denial (checked: approved, it allows that Ask). Otherwise
/// it is the Ask of another set of actions in the same call, or a random
/// digest. Any status.
#[test]
fn p6_no_approval_turns_a_denial_into_an_allow() {
    let config = config(512);
    let cases = config.cases;
    let reached = AtomicU32::new(0);
    let approved = prop_oneof![
        4 => Just(Approved::ThisCall),
        1 => Just(Approved::OtherActions),
        1 => Just(Approved::Random),
    ];
    let strategy = (
        session(),
        prop::collection::vec(actions(), 8),
        actions(),
        denial(),
        approved,
        status(),
    );
    TestRunner::new(config)
        .run(&strategy, |(s, tries, other, denial, approved, status)| {
            // The Ask version: not stopped, nothing spent.
            let s = Session {
                stopped: false,
                used_uses: 0,
                ..s
            };
            let base = build(&s);
            let digest_of = |call: &[Value]| verdict(&base, call).approval.map(|(_, d)| d);
            let facts = |digest: &str, status| ApprovalFacts {
                id: ApprovalId::new(),
                digest: digest.to_owned(),
                status,
            };
            // The first call that asks here, if one does: what a person approves.
            let a = tries
                .iter()
                .find(|a| digest_of(a).is_some())
                .unwrap_or(&tries[0])
                .clone();
            let own = digest_of(&a);
            if let Some(digest) = &own {
                let mut f = build(&s);
                f.approval = Some(facts(digest, ApprovalStatus::Approved));
                let v = verdict(&f, &a);
                prop_assert_eq!(v.effect, Effect::Allow, "{:?}", v.reasons);
            }
            let (digest, calls) = match approved {
                Approved::ThisCall => (own.clone(), vec![a.clone()]),
                Approved::OtherActions => (
                    digest_of(&other),
                    vec![a.clone(), [other.clone(), a.clone()].concat()],
                ),
                Approved::Random => (None, vec![a.clone()]),
            };
            let digest = digest.unwrap_or_else(|| "ab".repeat(32));
            let mut f = build(&s);
            deny(&mut f, &denial);
            for call in &calls {
                f.approval = None;
                if verdict(&f, call).effect != Effect::Deny {
                    continue;
                }
                if approved == Approved::ThisCall
                    && own.is_some()
                    && status == ApprovalStatus::Approved
                {
                    reached.fetch_add(1, Ordering::Relaxed);
                }
                f.approval = Some(facts(&digest, status));
                let v = verdict(&f, call);
                prop_assert_ne!(v.effect, Effect::Allow, "{:?}", v.reasons);
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
    // The approval a person gave for exactly this call must be common
    // (about one case in nine).
    let reached = reached.into_inner();
    assert!(
        reached >= cases / 32,
        "{reached} of {cases} cases denied a call approved as asked"
    );
}

/// T02 §9 item 15 (d), by design (§4.7 step 6): a unit whose covering
/// grants have all spent their budget is denied (`budget_exhausted`), not
/// asked about as if no grant covered it. So a spent grant is stricter
/// than none: here the first write spends the one use of the budgeted
/// pool grant, the second is denied; without that grant both writes are
/// uncovered and the interactive template asks (`grant_required`). Found
/// by the P3 deep run (T02-8 review); P3 leaves such calls out.
#[test]
fn a_spent_grant_denies_where_no_grant_asks() {
    let budgeted = pool().into_iter().find(|g| g.budget.is_some()).unwrap();
    for mode in [PermissionMode::Auto, PermissionMode::AskMutating] {
        let mut f = fixture();
        f.env.mode = mode;
        f.env.grants = vec![budgeted.clone()];
        let call = [write("/workspace/a"), write("/workspace/x.txt")];
        let was = verdict(&f, &call);
        assert_eq!(was.effect, Effect::Deny, "{mode:?}");
        assert!(
            codes(&was).contains(&"budget_exhausted"),
            "{:?}",
            was.reasons
        );
        f.env.grants.clear();
        let now = verdict(&f, &call);
        assert_eq!(now.effect, Effect::Ask, "{mode:?}");
        assert!(codes(&now).contains(&"grant_required"), "{:?}", now.reasons);
    }
}

/// T02 §9 item 15's case (a), which keyed confirmations fixed: the mode's
/// confirmation of a write does not depend on which grant covers it, so
/// one more covering grant no longer makes the write ask.
#[test]
fn a_confirmed_write_passes_whichever_grant_covers_it() {
    let mut f = fixture();
    f.env.mode = PermissionMode::AskMutating;
    let root = pool()
        .into_iter()
        .find(|g| g.id.to_string().ends_with("00000000001e"))
        .unwrap();
    f.env.grants = vec![root.clone()];
    f.confirmed
        .insert(rule_key("mode_ask_mutating", "write_file", "/workspace/a"));
    f.confirmed
        .insert(grant_key(root.id, "write_file", "/workspace/a"));
    let call = write("/workspace/a");
    assert_eq!(f.one(call.clone()).effect, Effect::Allow);
    f.env.grants.push(grant(
        41,
        json!({"type":"files","root":"/workspace","access":"read_write"}),
    ));
    assert_eq!(f.one(call).effect, Effect::Allow);
}

/// T02 §9 item 15's case (b), fixed: in a tainted session a person-issued
/// grant for a host a generation grant also covers (smaller id, chosen
/// first before) no longer trips the taint floor.
#[test]
fn a_person_issued_grant_does_not_trip_the_taint_floor() {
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
    assert_eq!(f.one(call.clone()).effect, Effect::Allow);
    // Alone, the person's grant still asks in a tainted session.
    f.env.grants.retain(|g| {
        !matches!(&g.resource, andromeda_core::Resource::Network { .. })
            || !matches!(g.source, andromeda_core::GrantSource::Generation { .. })
    });
    let v = f.one(call);
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["tainted_session", "needs_confirmation"])
    );
}

/// Where P3 does not hold (T02 §9 item 15, case (c), by design): under
/// cooperative egress any person-issued network grant in the envelope is
/// reachable through an execution's allowlist, so its presence alone makes
/// executions with network ask; removing it then widens.
#[test]
fn extra_grants_can_make_a_decision_stricter() {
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
        not_wider(&was, &verdict(&g, &a), &g.env.grants)?;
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

/// The principal a deny rule applies to (the harness when it names none),
/// or `None` when it names an empty list.
fn denied_principal(principals: Option<&Vec<Principal>>) -> Option<Principal> {
    principals.map_or(Some(Principal::Harness), |ps| ps.first().copied())
}

/// Every deny root of the compiled built-in rules: whether reads are
/// denied too, and a principal the rule applies to.
fn deny_roots() -> Vec<(String, bool, Principal)> {
    let rules = rules_with_volume_alias();
    let mut out = Vec::new();
    for rule in &rules.compiled().deny_path {
        let Some(principal) = denied_principal(rule.principals.as_ref()) else {
            continue;
        };
        for root in &rule.roots {
            let root = root.to_str().unwrap().to_owned();
            out.push((root, rule.access == Access::Any, principal));
        }
    }
    out
}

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

    /// P8: a path lexically inside a deny root of the built-in rules is
    /// denied however it is written (`..`, `.`, doubled separators, a climb
    /// from elsewhere, an alias prefix, and ASCII case where paths compare
    /// without it), even with a read-write grant on `/` in `auto` mode, for
    /// a principal the rule applies to.
    #[test]
    fn p8_every_spelling_inside_a_deny_root_is_denied(
        root in select(deny_roots()),
        tail in prop::collection::vec(select(&["a", "secrets", "x.json", "kernel"][..]), 0..3),
        twists in prop::collection::vec(twist(), 0..4),
        write_it in any::<bool>(),
    ) {
        let (root, reads_denied, principal) = root;
        let mut f = fixture();
        f.rules = rules_with_volume_alias();
        f.env.grants.push(grant(40, json!({"type":"files","root":"/","access":"read_write"})));
        as_principal(&mut f, principal);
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

/// The built-in rules alone, compiled with the fixture variables.
fn ring0() -> RuleSet {
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &[],
        &fixture_vars(),
    )
    .unwrap()
}

/// A call Ring 0 denies, who makes it, and the code its denial carries.
type Probe = (Principal, Value, &'static str);

/// Calls the compiled built-in rules deny: a path inside every deny root
/// (read too where reads are denied), every deny host on each listed port
/// (or on none and 443), every program of a denying execution rule (after
/// its argument prefix), every human-only operation.
static RING0_DENIED: LazyLock<Vec<Probe>> = LazyLock::new(|| {
    let ring0 = ring0();
    let rules = ring0.compiled();
    let mut out = Vec::new();
    for rule in &rules.deny_path {
        let Some(principal) = denied_principal(rule.principals.as_ref()) else {
            continue;
        };
        for root in &rule.roots {
            let inside = root.join("x");
            let inside = inside.to_str().unwrap();
            out.push((principal, write(inside), "deny_rule"));
            if rule.access == Access::Any {
                out.push((principal, read(inside), "deny_rule"));
            }
        }
    }
    for rule in &rules.deny_host {
        let ports: Vec<Option<u16>> = rule.ports.as_ref().map_or_else(
            || vec![None, Some(443)],
            |ports| ports.iter().copied().map(Some).collect(),
        );
        for host in &rule.hosts {
            let host = host
                .strip_prefix('.')
                .map_or_else(|| host.clone(), |suffix| format!("x.{suffix}"));
            for port in &ports {
                out.push((Principal::Harness, net(&host, *port), "deny_rule"));
            }
        }
    }
    for rule in rules
        .exec_rule
        .iter()
        .filter(|r| r.effect == ExecEffect::Deny)
    {
        let args: Vec<&str> = rule
            .args_prefix
            .iter()
            .flatten()
            .map(String::as_str)
            .collect();
        for program in &rule.programs {
            let call = exec(program, &args, "/workspace");
            out.push((Principal::Harness, call, "deny_rule"));
        }
    }
    for rule in &rules.human_only {
        for operation in &rule.operations {
            let call = json!({"kind":"external_call","service":"shop","operation":operation});
            out.push((Principal::Harness, call, "human_only"));
        }
    }
    out
});

/// One call for each action a confirming built-in rule names (each package
/// operation it lists).
static RING0_CONFIRMED: LazyLock<Vec<Value>> = LazyLock::new(|| {
    let mut out = Vec::new();
    for rule in &ring0().compiled().confirm {
        if rule.policy == ConfirmationPolicy::Never {
            continue;
        }
        assert!(
            rule.path_roots.is_none() && rule.hosts.is_none() && rule.origins.is_none(),
            "{}: no probe yet for a narrowed confirmation rule",
            rule.id
        );
        for kind in &rule.actions {
            match kind {
                ActionKind::ExternalCall => {
                    out.push(json!({"kind":"external_call","service":"mail","operation":"send"}));
                }
                ActionKind::SystemChange => {
                    out.push(json!({"kind":"system_change","key":"timezone"}));
                }
                ActionKind::PackageChange => {
                    let ops = rule.package_ops.as_ref().map_or_else(
                        || json!(["install", "remove", "upgrade"]),
                        |ops| serde_json::to_value(ops).unwrap(),
                    );
                    for op in ops.as_array().unwrap() {
                        out.push(json!({"kind":"package_change","manager":"apt",
                            "operation":op,"packages":["git"]}));
                    }
                }
                other => panic!("{}: no probe yet for {other:?}", rule.id),
            }
        }
    }
    out
});

/// A session holding a grant for every probe, as wide as grants get: so a
/// probe can only be denied by a rule.
fn everything() -> Fixture {
    let mut f = fixture();
    let mut resources = vec![
        json!({"type":"files","root":"/","access":"read_write"}),
        json!({"type":"exec","programs":"any","cwd_roots":["/"],"network":"full"}),
        json!({"type":"package","manager":"apt","names":["git"],
            "operations":["install","remove","upgrade"]}),
    ];
    for (_, call, _) in RING0_DENIED.iter() {
        let resource = match call["kind"].as_str() {
            Some("network_request") => {
                json!({"type":"network","host":{"match":"exact","host":call["host"]},"port":null})
            }
            Some("external_call") => json!({"type":"external_service",
                "service":call["service"],"operation":call["operation"]}),
            _ => continue,
        };
        if !resources.contains(&resource) {
            resources.push(resource);
        }
    }
    for (n, resource) in (50..).zip(resources) {
        f.env.grants.push(grant(n, resource));
    }
    f
}

/// The deny codes of a verdict.
fn denials(v: &Verdict) -> Vec<&str> {
    codes(v)
        .into_iter()
        .filter(|c| ReasonCode::from_code(c).is_some_and(|c| c.effect() == Effect::Deny))
        .collect()
}

/// Without any Ring 1 text, and under the factory rules, each probe is
/// denied by its rule and nothing else, and each confirmation probe asks:
/// P10 is not decided by a missing grant.
#[test]
fn ring0_denies_the_probe_calls_under_the_factory_rules() {
    assert!(RING0_DENIED.len() >= 40, "{}", RING0_DENIED.len());
    assert!(RING0_CONFIRMED.len() >= 3, "{}", RING0_CONFIRMED.len());
    for rules in [ring0(), common::rules()] {
        let mut f = everything();
        f.rules = rules;
        for (principal, call, code) in RING0_DENIED.iter() {
            as_principal(&mut f, *principal);
            let v = f.one(call.clone());
            assert_eq!(v.effect, Effect::Deny, "{call}: {:?}", v.reasons);
            // No grant covers a human-only operation either (T01).
            let expected: &[&str] = if *code == "human_only" {
                &["human_only", "no_grant"]
            } else {
                &[code]
            };
            assert_eq!(denials(&v), expected, "{call}: {:?}", v.reasons);
        }
        as_principal(&mut f, Principal::Harness);
        for call in RING0_CONFIRMED.iter() {
            let v = f.one(call.clone());
            assert_eq!(v.effect, Effect::Ask, "{call}: {:?}", v.reasons);
        }
    }
}

proptest! {
    #![proptest_config(config(512))]

    /// P10: whatever a Ring 1 file says, if it compiles, every call Ring 0
    /// denies is still denied by its rule, and the external side effects
    /// Ring 0 confirms still ask at least.
    #[test]
    fn p10_no_ring1_text_disables_a_ring0_deny(text in hostile_text()) {
        let Some(rules) = compile_with(&text) else {
            // Refused: the old rules stay (T02 §4.2), Ring 0 untouched.
            return Ok(());
        };
        let mut f = everything();
        f.rules = rules;
        for (principal, call, code) in RING0_DENIED.iter() {
            as_principal(&mut f, *principal);
            let v = f.one(call.clone());
            prop_assert_eq!(v.effect, Effect::Deny, "{}\n{}: {:?}", text, call, v.reasons);
            prop_assert!(codes(&v).contains(code), "{}\n{}: {:?}", text, call, v.reasons);
        }
        as_principal(&mut f, Principal::Harness);
        for call in RING0_CONFIRMED.iter() {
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
