//! The console without a terminal: keys and answers in, commands and
//! drawn text out (ratatui's test backend).

use chrono::{Duration as Span, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};

use super::app::{App, Command, Polled, Prompt, View, change_digest};
use crate::cmd::approvals;
use crate::messages::{ConsoleMsg, ConsoleState, Lang};
use crate::output::Output;

const CALL: &str = "0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11";
const OTHER: &str = "a41c9f03-1d2e-4f50-8a6b-7c8d9e0f1a2b";
/// No command at all.
const NONE: Vec<Command> = Vec::new();
const CHANGE: &str = "5d21aa07-3b0e-4c11-9d22-0e1f2a3b4c5d";

fn output() -> Output {
    Output {
        lang: Lang::En,
        ..Output::default()
    }
}

/// A pending call in full (`GET /v2/approvals/{id}`): a long body and a
/// digest that verifies.
fn call(id: &str, scopes: &[&str]) -> Value {
    let actions: Vec<Value> = (0..40)
        .map(|i| {
            json!({"kind": "execute", "program": "/usr/bin/git",
                        "args": ["push", format!("origin-{i}")]})
        })
        .collect();
    let subject = json!({"tool": "bash", "actions": actions, "tainted": false});
    json!({
        "id": id, "kind": "call", "state": "pending", "risk": "l3_external_side_effect",
        "digest": approvals::call_digest(&subject), "digest_kind": "call_subject",
        "subject": subject, "scopes": scopes, "summary": "git push origin main",
        "session": "7979a783-3202-4c37-81e0-5504bb5f6049",
        "expires_at": (Utc::now() + Span::minutes(9)).to_rfc3339(),
        "details": {"confirms_for_session": []},
    })
}

/// As the list gives it (F04 §5.4): no subject, no details.
fn listed(item: &Value) -> Value {
    let mut item = item.clone();
    let object = item.as_object_mut().unwrap();
    object.remove("subject");
    object.remove("details");
    item
}

/// The details of a change as andromedad builds them from a proposal
/// (`changes.rs`, the approval request), with its files.
fn change_details(proposal: &andromeda_harness::change::Proposal) -> Value {
    use andromeda_harness::change::Operation;
    let operations: Vec<Value> = proposal
        .operations
        .iter()
        .map(|op| match op {
            Operation::Put {
                domain,
                path,
                mode,
                sha256,
                size,
            } => json!({"op": "put", "domain": domain, "path": path, "mode": mode,
                        "sha256": sha256, "size": size}),
            Operation::Delete { domain, path } => {
                json!({"op": "delete", "domain": domain, "path": path})
            }
        })
        .collect();
    let diff = (0..30)
        .map(|i| format!("+line {i}\n"))
        .collect::<Vec<_>>()
        .concat();
    json!({
        "proposer": proposal.proposer, "base_generation": proposal.base_generation,
        "title": proposal.title, "rationale": proposal.rationale,
        "classification": proposal.classification, "operations": operations,
        "files": [
            {"domain": "andromeda", "path": "tools/repo_digest/tool.toml", "op": "put",
             "is_text": true, "mode": "0644",
             "diff": format!("new file mode 0644\n--- /dev/null\n+++ b/tools/repo_digest/tool.toml\n{diff}")},
            {"domain": "andromeda", "path": "tools/repo_digest/repo-digest", "op": "put",
             "is_text": false, "size": 20480, "sha256": "77ab", "mode": "0755"},
        ],
    })
}

fn proposal() -> andromeda_harness::change::Proposal {
    use andromeda_core::{ChangeClassification, ChangeDirection, GenerationId, HarnessKind, Ring};
    use andromeda_harness::change::{Operation, Proposal, Submitter};
    use andromeda_harness::store::{Digest, Domain};
    let mut proposal = Proposal {
        base_generation: GenerationId::new(17).unwrap(),
        proposer: Submitter::Harness,
        title: "repo_digest".into(),
        rationale: "asked for".into(),
        session: None,
        rollback_to: None,
        operations: vec![
            Operation::Put {
                domain: Domain::Andromeda,
                path: "tools/repo_digest/repo-digest".into(),
                mode: "0755".into(),
                sha256: Digest::of(b"binary"),
                size: 20480,
            },
            Operation::Put {
                domain: Domain::Andromeda,
                path: "tools/repo_digest/tool.toml".into(),
                mode: "0644".into(),
                sha256: Digest::of(b"toml"),
                size: 612,
            },
            Operation::Delete {
                domain: Domain::Lisa,
                path: "skills/old/SKILL.md".into(),
            },
        ],
        classification: ChangeClassification {
            ring: Ring::Ring2,
            direction: ChangeDirection::Neutral,
            kinds: [HarnessKind::Tool].into(),
            executable: true,
            adds_egress: vec!["github.com:443".into()],
            adds_secret_refs: Vec::new(),
            packages: Vec::new(),
        },
        digest: Digest::of(b""),
    };
    proposal.seal();
    proposal
}

fn change() -> Value {
    let proposal = proposal();
    json!({
        "id": CHANGE, "kind": "change", "state": "pending", "risk": "l3_external_side_effect",
        "digest": proposal.digest.as_str(), "digest_kind": "change", "subject": null,
        "scopes": ["once"], "summary": "repo_digest", "session": null,
        "expires_at": (Utc::now() + Span::hours(23)).to_rfc3339(),
        "details": change_details(&proposal),
    })
}

fn app() -> App {
    let mut app = App::new(output(), "alice".into(), Box::new(|| "KQTW".to_owned()));
    app.on_polled(Polled::Pending(json!({
        "approvals": [listed(&call(CALL, &["once"])), listed(&call(OTHER, &["once", "session"])),
                      listed(&change())],
        "rev": 3,
    })));
    app
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn press(app: &mut App, keys: &[KeyCode]) -> Vec<Command> {
    keys.iter()
        .flat_map(|code| app.on_key(key(*code)))
        .collect()
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        app.on_key(key(KeyCode::Char(c)));
    }
}

/// Opens `item` as the loop does for [`Command::Open`], `height` lines tall.
fn open(app: &mut App, item: Value, height: usize) {
    app.opened(item, Utc::now());
    let View::Detail(detail) = &mut app.view else {
        panic!("opened");
    };
    detail.fit(height);
}

fn detail(app: &App) -> &super::app::Detail {
    let View::Detail(detail) = &app.view else {
        panic!("not in a detail")
    };
    detail
}

fn draw(app: &mut App) -> String {
    let mut screen = Terminal::new(TestBackend::new(120, 14)).unwrap();
    screen
        .draw(|frame| super::ui::draw(frame, app, Utc::now()))
        .unwrap();
    format!("{:?}", screen.backend().buffer())
}

/// A list item has no subject (F04 §5.4): Enter asks for the full item,
/// and nothing is decided from the list's copy.
#[test]
fn enter_fetches_the_full_item() {
    let mut app = app();
    assert_eq!(
        press(&mut app, &[KeyCode::Enter]),
        vec![Command::Open { id: CALL.into() }]
    );
    assert!(matches!(app.view, View::List));
    press(&mut app, &[KeyCode::Down]);
    assert_eq!(
        press(&mut app, &[KeyCode::Enter]),
        vec![Command::Open { id: OTHER.into() }]
    );
}

/// Approving needs the whole item on screen first, then the code typed;
/// a wrong code decides nothing (T10 §4.7, F04 §3.4).
#[test]
fn approval_only_after_reading_to_the_end_and_typing_the_code() {
    let mut app = app();
    open(&mut app, call(CALL, &["once"]), 10);
    assert_eq!(press(&mut app, &[KeyCode::Char('a')]), NONE);
    assert_eq!(app.status, Some(ConsoleMsg::ReadToTheEnd));
    // The raw JSON read to its end does not count.
    press(&mut app, &[KeyCode::Char('x'), KeyCode::Char('G')]);
    assert!(!detail(&app).seen_end);
    press(&mut app, &[KeyCode::Char('x'), KeyCode::Char('G')]);
    assert!(detail(&app).seen_end);
    press(&mut app, &[KeyCode::Char('a')]);
    assert!(matches!(&detail(&app).prompt, Some(Prompt::Approve { code, .. }) if code == "KQTW"));
    typed(&mut app, "KQTX");
    assert_eq!(press(&mut app, &[KeyCode::Enter]), NONE, "wrong code");
    assert!(matches!(app.status, Some(ConsoleMsg::Refused { .. })));
    press(&mut app, &[KeyCode::Char('a')]);
    typed(&mut app, "kqtw");
    let commands = press(&mut app, &[KeyCode::Enter]);
    let [Command::Decide { id, body }] = commands.as_slice() else {
        panic!("{commands:?}")
    };
    assert_eq!(id, CALL);
    assert_eq!(body["decision"], "approve");
    assert_eq!(body["scope"], "once");
    assert_eq!(body["surface"], "console");
    assert_eq!(body["digest"], call(CALL, &["once"])["digest"]);
}

/// `s` asks only for a scope the item offers; `d` then Enter denies; Esc
/// leaves a prompt and then the item.
#[test]
fn scopes_offered_deny_and_back() {
    let mut app = app();
    open(&mut app, call(CALL, &["once"]), 200);
    press(&mut app, &[KeyCode::Char('s')]);
    assert_eq!(
        app.status,
        Some(ConsoleMsg::ScopeNotOffered {
            scope: "session".into()
        })
    );
    press(&mut app, &[KeyCode::Char('d')]);
    let commands = press(&mut app, &[KeyCode::Enter]);
    assert!(
        matches!(commands.as_slice(), [Command::Decide { body, .. }] if body["decision"] == "deny"),
        "{commands:?}"
    );
    press(&mut app, &[KeyCode::Char('d'), KeyCode::Esc]);
    assert!(matches!(app.view, View::Detail(_)));
    press(&mut app, &[KeyCode::Esc]);
    assert!(matches!(app.view, View::List));
}

/// An item whose digest no longer matches its subject, or that is no
/// longer pending, is refused here before anything is sent.
#[test]
fn a_tampered_or_decided_item_is_not_sent() {
    let mut app = app();
    let mut tampered = call(CALL, &["once"]);
    tampered["subject"]["tool"] = json!("curl");
    open(&mut app, tampered, 200);
    press(&mut app, &[KeyCode::Char('a')]);
    typed(&mut app, "KQTW");
    assert_eq!(press(&mut app, &[KeyCode::Enter]), NONE);
    assert!(matches!(app.status, Some(ConsoleMsg::Refused { .. })));
    press(&mut app, &[KeyCode::Esc]);
    open(&mut app, call(CALL, &["once"]), 200);
    app.on_polled(Polled::Pending(json!({"approvals": [], "rev": 4})));
    assert_eq!(detail(&app).item["state"], "decided");
    press(&mut app, &[KeyCode::Char('d')]);
    assert_eq!(
        press(&mut app, &[KeyCode::Enter]),
        NONE,
        "no longer pending"
    );
}

/// The console's change digest is the harness's (T08 §4.5,
/// `Proposal::content_digest`), from the details andromedad sends; every
/// field it binds changes it, and the size it does not bind does not.
#[test]
fn a_changes_digest_is_the_harness_digest() {
    let proposal = proposal();
    let details = change_details(&proposal);
    assert_eq!(
        change_digest(&details).as_deref(),
        Some(proposal.digest.as_str())
    );
    let mut resized = details.clone();
    resized["operations"][0]["size"] = json!(1);
    assert_eq!(
        change_digest(&resized).as_deref(),
        Some(proposal.digest.as_str())
    );
    for (pointer, value) in [
        ("/base_generation", json!(16)),
        ("/proposer", json!("operator")),
        ("/classification/executable", json!(false)),
        ("/classification/adds_egress", json!([])),
        ("/operations/0/sha256", json!("00")),
        ("/operations/0/mode", json!("0644")),
        ("/operations/1/path", json!("tools/other/tool.toml")),
        ("/operations/2/domain", json!("andromeda")),
    ] {
        let mut tampered = details.clone();
        *tampered.pointer_mut(pointer).unwrap() = value;
        assert_ne!(
            change_digest(&tampered).as_deref(),
            Some(proposal.digest.as_str()),
            "{pointer}"
        );
    }
    let mut missing = details;
    missing.as_object_mut().unwrap().remove("classification");
    assert_eq!(change_digest(&missing), None);
}

/// A change shows its files (Tab moves between them) and is approved only
/// with a digest recomputed from what is shown; altered details are
/// refused (the CLI sends people here for changes).
#[test]
fn a_change_is_read_file_by_file_and_approved_on_its_digest() {
    let mut app = app();
    open(&mut app, change(), 8);
    assert_eq!(detail(&app).files.len(), 2);
    press(&mut app, &[KeyCode::Tab]);
    assert_eq!(detail(&app).top, detail(&app).files[0]);
    let text = draw(&mut app);
    assert!(
        text.contains("put andromeda:tools/repo_digest/tool.toml 0644"),
        "{text}"
    );
    assert!(text.contains("Tab next file"), "{text}");
    // The last file starts near the end: as far down as the body goes.
    press(&mut app, &[KeyCode::Tab]);
    let last = detail(&app).lines.len() - detail(&app).height;
    assert_eq!(detail(&app).top, detail(&app).files[1].min(last));
    assert!(draw(&mut app).contains("binary, 20480 bytes"));
    press(&mut app, &[KeyCode::Char('G'), KeyCode::Char('a')]);
    typed(&mut app, "KQTW");
    let commands = press(&mut app, &[KeyCode::Enter]);
    let [Command::Decide { id, body }] = commands.as_slice() else {
        panic!("{commands:?} {:?}", app.status)
    };
    assert_eq!(id, CHANGE);
    assert_eq!(body["digest"], change()["digest"]);
    assert_eq!(body["scope"], "once");

    let mut altered = change();
    altered["details"]["classification"]["adds_egress"] = json!([]);
    open(&mut app, altered, 500);
    press(&mut app, &[KeyCode::Char('a')]);
    typed(&mut app, "KQTW");
    assert_eq!(press(&mut app, &[KeyCode::Enter]), NONE);
    assert!(matches!(app.status, Some(ConsoleMsg::Refused { .. })));
}

/// Space marks, `D` denies the marked ones with the digests the list
/// shows; nothing in the list approves (F04 §3.4: no batch approval).
#[test]
fn only_denials_come_in_batches() {
    let mut app = app();
    assert_eq!(
        press(&mut app, &[KeyCode::Char('D')]),
        Vec::<Command>::new()
    );
    assert_eq!(app.status, Some(ConsoleMsg::NothingMarked));
    press(
        &mut app,
        &[
            KeyCode::Char(' '),
            KeyCode::Down,
            KeyCode::Down,
            KeyCode::Char(' '),
        ],
    );
    assert_eq!(app.marked.len(), 2);
    for approving in ['a', 's', 'A', 'S'] {
        assert_eq!(press(&mut app, &[KeyCode::Char(approving)]), NONE);
    }
    let commands = press(&mut app, &[KeyCode::Char('D'), KeyCode::Enter]);
    assert_eq!(commands.len(), 2, "{commands:?}");
    for command in &commands {
        let Command::Decide { id, body } = command else {
            panic!("{command:?}")
        };
        assert_eq!(body["decision"], "deny");
        assert!(id == CALL || id == CHANGE, "{id}");
        let expected = if id == CALL {
            call(CALL, &["once"])["digest"].clone()
        } else {
            change()["digest"].clone()
        };
        assert_eq!(body["digest"], expected);
    }
    app.decided(vec![
        ConsoleMsg::Denied { seq: Some(1) },
        ConsoleMsg::Refused {
            reason: "gone".into(),
        },
    ]);
    assert_eq!(
        app.status,
        Some(ConsoleMsg::BatchDenied {
            denied: 1,
            refused: 1
        })
    );
    assert!(app.marked.is_empty());
    // `d` on one item, then Esc: nothing.
    assert_eq!(press(&mut app, &[KeyCode::Char('d'), KeyCode::Esc]), NONE);
}

/// `/` filters what the list shows; Esc in the prompt clears it.
#[test]
fn the_filter_narrows_the_list() {
    let mut app = app();
    press(&mut app, &[KeyCode::Char('/')]);
    typed(&mut app, "REPO");
    press(&mut app, &[KeyCode::Enter]);
    assert_eq!(app.visible().len(), 1);
    assert_eq!(
        press(&mut app, &[KeyCode::Enter]),
        vec![Command::Open { id: CHANGE.into() }]
    );
    let text = draw(&mut app);
    assert!(text.contains("REPO") && text.contains(": 1 of 3"), "{text}");
    press(&mut app, &[KeyCode::Char('/'), KeyCode::Esc]);
    assert_eq!(app.visible().len(), 3);
}

/// The top bar follows what the threads report: stopped, the connection
/// lost; the tabs count what is pending; a 404 says the route is missing;
/// `h` shows what was handled.
#[test]
fn the_frame_shows_what_andromedad_says() {
    let mut app = app();
    app.on_polled(Polled::Health(json!({
        "stopped": {"active": false}, "generation": {"current": 17},
        "posture": {"kind": "disposable", "principal_separation": "full",
                    "egress_control": "enforced"}})));
    assert_eq!(app.state(), ConsoleState::Running);
    let text = draw(&mut app);
    for part in [
        "operator alice",
        "generation 17",
        "disposable/full/enforced",
        "running",
        "[1 Pending 3]",
        "0b6f2c1e",
        "git push origin main",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    assert_eq!(
        press(&mut app, &[KeyCode::Char('h')]),
        vec![Command::Handled]
    );
    let mut denied = listed(&call(OTHER, &["once"]));
    denied["state"] = json!("denied");
    app.on_handled(&json!({"approvals": [listed(&call(CALL, &["once"])), denied]}));
    let text = draw(&mut app);
    assert!(text.contains("Recently handled"), "{text}");
    assert!(text.contains("denied"), "{text}");
    app.on_polled(Polled::Health(json!({"stopped": {"active": true}})));
    assert_eq!(app.state(), ConsoleState::Stopped);
    app.on_polled(Polled::Lost);
    assert_eq!(app.state(), ConsoleState::Lost);
    app.on_polled(Polled::NotServed);
    assert!(draw(&mut app).contains("does not serve /v2/approvals"));
    press(&mut app, &[KeyCode::Char('3')]);
    assert_eq!(app.tab, 3);
    let text = draw(&mut app);
    assert!(text.contains("T10-16"), "{text}");
    assert!(text.contains("connection lost"), "{text}");
    press(&mut app, &[KeyCode::Char('?')]);
    assert!(draw(&mut app).contains("no batch approval"));
    press(&mut app, &[KeyCode::Char('z')]);
    assert!(!app.help);
}

/// `q` and Ctrl-C quit; `r` asks for the list now.
#[test]
fn quitting_and_refreshing() {
    let mut app = app();
    assert_eq!(
        press(&mut app, &[KeyCode::Char('r')]),
        vec![Command::Refresh]
    );
    assert_eq!(press(&mut app, &[KeyCode::Char('q')]), vec![Command::Quit]);
    open(&mut app, call(CALL, &["once"]), 5);
    assert_eq!(
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        vec![Command::Quit]
    );
}
