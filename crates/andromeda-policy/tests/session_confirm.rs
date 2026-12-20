//! T02-8 part 2: what a `once_per_session` confirmation covers (T02 §9
//! item 12, decided 2026-12-06; F04 §3.3): keys of origin, action kind and
//! target.

mod common;

use andromeda_core::{Effect, PermissionMode};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, ConfirmKey, ConfirmOrigin, PathVars, RuleSet, RuleSource,
    Verdict, kept_confirm_rules,
};
use common::*;
use serde_json::{Value, json};

/// The shared fixture with `example.org` on LISA's list
/// ([`LISA_REACHES_EXAMPLE`]): the network requests here stand for calls
/// that ask (release item 56).
fn fixture() -> Fixture {
    common::fixture().lisa_reaches_example()
}

const GIT_HOOKS: &str = "schema = 1\n[[confirm]]\nid = \"git_hooks\"\nactions = [\"write_file\"]\npath_roots = [\"${workspace}/.git/hooks\"]\npolicy = \"once_per_session\"\n";

/// The trusted resolver of these tests.
static RESOLVE: &Resolver = &|name: &str| match name {
    "cargo" | "/usr/bin/cargo" => Some("/usr/bin/cargo".into()),
    "make" => Some("/usr/bin/make".into()),
    _ => None,
};

/// Approve `action` as asked, and record what the approval confirmed, as
/// T03 does.
fn approve(f: &mut Fixture, action: &Value) -> Verdict {
    let asked = f.one(action.clone());
    assert_eq!(asked.effect, Effect::Ask, "{asked:?}");
    f.approval = Some(ApprovalFacts {
        id: andromeda_core::ApprovalId::new(),
        digest: asked.approval.as_ref().unwrap().1.clone(),
        status: ApprovalStatus::Approved,
    });
    let approved = f.one(action.clone());
    assert_eq!(approved.effect, Effect::Allow, "{approved:?}");
    assert_eq!(approved.newly_confirmed, asked.confirms);
    f.confirmed.extend(approved.newly_confirmed.clone());
    f.approval = None;
    approved
}

/// The decision's regression: confirming one `git_hooks` write used to
/// put the chosen grant (`workspace_rw`) in the confirmed set, and in
/// `ask_mutating` mode every later write anywhere in the workspace then
/// passed. Now it confirms that write, under both rules, and nothing else.
#[test]
fn a_confirmed_hook_write_does_not_confirm_the_workspace() {
    let mut f = fixture();
    f.rules = rules_with(GIT_HOOKS);
    f.env.mode = PermissionMode::AskMutating;
    let hook = write("/workspace/.git/hooks/pre-commit");
    let approved = approve(&mut f, &hook);
    // Both rules made the need: both keys are recorded.
    assert_eq!(
        approved.newly_confirmed,
        vec![
            rule_key(
                "git_hooks",
                "write_file",
                "/workspace/.git/hooks/pre-commit"
            ),
            rule_key(
                "mode_ask_mutating",
                "write_file",
                "/workspace/.git/hooks/pre-commit"
            ),
        ]
    );
    // The same write passes now.
    let again = f.one(hook);
    assert_eq!(
        (again.effect, codes(&again)),
        (Effect::Allow, vec!["confirmed_this_session"])
    );
    // Any other write in the workspace, or another hook, still asks.
    for path in [
        "/workspace/src/main.rs",
        "/workspace/.git/hooks/post-commit",
    ] {
        assert_eq!(f.one(write(path)).effect, Effect::Ask, "{path}");
    }
    // Both keys are needed: the mode's alone does not do.
    f.confirmed
        .retain(|k| k.origin != ConfirmOrigin::Rule("git_hooks".into()));
    assert_eq!(
        f.one(write("/workspace/.git/hooks/pre-commit")).effect,
        Effect::Ask
    );
}

/// The target per kind: the program as resolved, the host with its port,
/// each package with its operation, the pair of a move.
#[test]
fn each_kind_confirms_its_own_target() {
    // A program: the resolved path, whatever spelling asked.
    let mut f = fixture();
    f.env.mode = PermissionMode::AskMutating;
    f.resolve = Some(RESOLVE);
    let approved = approve(&mut f, &exec("cargo", &["test"], "/workspace"));
    assert!(
        approved.newly_confirmed.contains(&rule_key(
            "mode_ask_mutating",
            "execute",
            "/usr/bin/cargo"
        )),
        "{:?}",
        approved.newly_confirmed
    );
    // Other arguments, the same program: confirmed. Another program: not.
    assert_eq!(
        f.one(exec("/usr/bin/cargo", &["build"], "/workspace"))
            .effect,
        Effect::Allow
    );
    assert_eq!(f.one(exec("make", &[], "/workspace")).effect, Effect::Ask);

    // A host: lowercase, with the port as requested.
    let mut f = fixture();
    f.env.grants.push(
        serde_json::from_value(grant_value(
            70,
            json!({"type":"network","host":{"match":"suffix","suffix":".example.org"},"port":null}),
            "once_per_session",
        ))
        .unwrap(),
    );
    let approved = approve(&mut f, &net("API.Example.org.", Some(443)));
    assert_eq!(
        approved
            .newly_confirmed
            .iter()
            .map(|k| k.target.as_str())
            .collect::<Vec<_>>(),
        ["api.example.org:443"]
    );
    assert_eq!(
        f.one(net("api.example.org", Some(443))).effect,
        Effect::Allow
    );
    for (host, port) in [
        ("api.example.org", Some(8443)),
        ("www.example.org", Some(443)),
    ] {
        assert_eq!(f.one(net(host, port)).effect, Effect::Ask, "{host}");
    }

    // Packages: each name with its operation.
    let mut f = fixture();
    f.env.grants.push(
        serde_json::from_value(grant_value(
            71,
            json!({"type":"package","manager":"apt","names":["jq","curl"],"operations":["install","upgrade"]}),
            "once_per_session",
        ))
        .unwrap(),
    );
    let pkg = |op: &str, names: &[&str]| json!({"kind":"package_change","manager":"apt","operation":op,"packages":names});
    let approved = approve(&mut f, &pkg("install", &["jq"]));
    assert_eq!(
        approved
            .newly_confirmed
            .iter()
            .map(|k| k.target.as_str())
            .collect::<Vec<_>>(),
        ["apt install jq"]
    );
    assert_eq!(f.one(pkg("install", &["jq"])).effect, Effect::Allow);
    // Another operation, or another name in the same call: asks.
    assert_eq!(f.one(pkg("upgrade", &["jq"])).effect, Effect::Ask);
    assert_eq!(f.one(pkg("install", &["jq", "curl"])).effect, Effect::Ask);

    // A move: the pair.
    let mut f = fixture();
    f.env.mode = PermissionMode::AskMutating;
    let mv = |from: &str, to: &str| json!({"kind":"move_file","source":from,"destination":to});
    approve(&mut f, &mv("/workspace/a", "/workspace/b"));
    assert_eq!(
        f.one(mv("/workspace/a", "/workspace/b")).effect,
        Effect::Allow
    );
    assert_eq!(
        f.one(mv("/workspace/a", "/workspace/c")).effect,
        Effect::Ask
    );
}

/// An `always` need still wins over any confirmation: the taint floor
/// (here on a package change), and a change.
#[test]
fn an_always_need_asks_whatever_was_confirmed() {
    let mut f = fixture();
    f.env.grants.push(
        serde_json::from_value(grant_value(
            72,
            json!({"type":"package","manager":"apt","names":["jq"],"operations":["install"]}),
            "once_per_session",
        ))
        .unwrap(),
    );
    let pkg =
        json!({"kind":"package_change","manager":"apt","operation":"install","packages":["jq"]});
    approve(&mut f, &pkg);
    assert_eq!(f.one(pkg.clone()).effect, Effect::Allow);
    f.taint
        .record(
            serde_json::from_value(
                json!({"kind":"web","reference":"https://x.test/","call":null,"at":now()}),
            )
            .unwrap(),
        )
        .unwrap();
    let v = f.one(pkg);
    assert_eq!(v.effect, Effect::Ask);
    assert!(codes(&v).contains(&"tainted_session"), "{v:?}");
    // An Ask that always asks offers nothing to confirm.
    assert!(v.confirms.is_empty(), "{v:?}");
}

/// The approval card's words (F04 §3.3).
#[test]
fn keys_read_as_what_will_not_be_asked_again() {
    let id: andromeda_core::CapabilityId = "7979a783-3202-4c37-81e0-000000000046".parse().unwrap();
    for (key, text) in [
        (
            rule_key("mode_ask_mutating", "execute", "/usr/bin/cargo"),
            "program /usr/bin/cargo (rule mode_ask_mutating)",
        ),
        (
            grant_key(id, "network_request", "api.github.com:443"),
            "host api.github.com:443 (grant 7979a783)",
        ),
        (
            rule_key(
                "git_hooks",
                "write_file",
                "/workspace/.git/hooks/pre-commit",
            ),
            "write file /workspace/.git/hooks/pre-commit (rule git_hooks)",
        ),
        (
            rule_key("m", "move_file", r#"["/a","/b"]"#),
            "move /a → /b (rule m)",
        ),
        (
            grant_key(id, "package_change", "apt install jq"),
            "package apt install jq (grant 7979a783)",
        ),
    ] {
        assert_eq!(key.describe(), text);
    }
    // The stored form.
    assert_eq!(
        serde_json::to_value(rule_key("git_hooks", "write_file", "/w/a")).unwrap(),
        json!({"origin":{"rule":"git_hooks"},"kind":"write_file","target":"/w/a"})
    );
    assert_eq!(
        serde_json::to_value(grant_key(id, "execute", "/usr/bin/git")).unwrap(),
        json!({"origin":{"grant":"7979a783-3202-4c37-81e0-000000000046"},"kind":"execute",
               "target":"/usr/bin/git"})
    );
    assert!(
        serde_json::from_value::<ConfirmKey>(json!({"origin":{"rule":"x"},"kind":"a",
        "target":"b","extra":1}))
        .is_err()
    );
}

/// On a new generation (a re-signed envelope, T03 §4.9.3) a rule's
/// confirmations stay only if the rule is unchanged; the mode's always do.
#[test]
fn a_changed_rule_loses_its_confirmations() {
    let compile = |extra: &str| {
        RuleSet::compile(
            RuleSource {
                name: "builtin",
                text: include_str!("../builtin/builtin.toml"),
            },
            &[RuleSource {
                name: "60",
                text: extra,
            }],
            &PathVars {
                andromeda_home: "/vol".into(),
                workspace: "/workspace".into(),
                lisa_home: "/vol/lisa".into(),
                aliases: vec![],
            },
        )
        .unwrap()
    };
    let two = format!(
        "{GIT_HOOKS}[[confirm]]\nid = \"env\"\nactions = [\"write_file\"]\npath_roots = [\"${{workspace}}/.env\"]\npolicy = \"once_per_session\"\n"
    );
    let old = compile(&two);
    assert_eq!(
        kept_confirm_rules(&old, &old),
        ["mode_ask_mutating", "git_hooks", "env"]
    );
    let changed = compile(&two.replace(".env\"]", ".env.local\"]"));
    assert_eq!(
        kept_confirm_rules(&old, &changed),
        ["mode_ask_mutating", "git_hooks"]
    );
    let gone = compile(GIT_HOOKS);
    assert_eq!(
        kept_confirm_rules(&old, &gone),
        ["mode_ask_mutating", "git_hooks"]
    );
}
