#![cfg(unix)]
//! T08-7 part 2a: `/v2/changes` mounted on a booted kernel (T08 §4.5,
//! §4.6, §4.11): submit through T08-5, T08-6, T08-12 and T02, the
//! harness's session rule, the limits, the reads, withdraw, apply with no
//! applier (503, the change untouched), the viewer refused, and the judge
//! for the three kinds of proposer.

mod support;

use andromeda_core::{ChangeId, GenerationId, Principal, SessionId, SessionOrigin, TaintKind};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::change_routes::KernelJudge;
use andromeda_daemon::changes::{
    Activated, Applier, ApplyFailure, ApprovedChange, ChangeJudge as _, ChangeState, Effect,
};
use andromeda_harness::change::{
    ChangeRequest, DEFAULT_ROUTE_UNKNOWN, Finding, REMOVES_DEFAULT_ROUTE, Severity, Submitter,
    Validation, propose,
};
use andromeda_runtime::sessions::PortFuture;
use andromeda_runtime::sessions::{CreateSession, KernelContext as _, SessionView, TaintInput};
use chrono::Utc;
use serde_json::{Value, json};
use support::{Fixture, call};

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A Ring 2 change with nothing to confirm (T02 §4.10 row 9).
const SCHEDULE: &str = "schedules/beat.toml";
const BEAT: &str =
    "schema = 1\nname = \"beat\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n";
/// A Ring 2 change with executable content (row 7: asks).
const SERVICE: &str = "services/web.toml";
const WEB: &str = "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
                   cwd = \"/workspace\"\nprofile = \"desktop\"\n";

/// A validation the change passed with nothing to say.
fn passed() -> Validation {
    Validation {
        ok: true,
        findings: Vec::new(),
    }
}

/// A passed validation with one warning `code` on `models/routes.toml`.
fn warned_of(code: &str) -> Validation {
    Validation {
        ok: true,
        findings: vec![Finding {
            severity: Severity::Warning,
            code: code.to_owned(),
            domain: None,
            path: Some("models/routes.toml".to_owned()),
            message: "a warning".to_owned(),
        }],
    }
}

fn put(path: &str, content: &str) -> Value {
    json!({"op": "put", "domain": "andromeda", "path": path, "mode": "0644",
           "content_b64": b64(content.as_bytes())})
}

struct Kernel {
    f: Fixture,
    booted: Booted,
    router: axum::Router,
}

impl Kernel {
    fn operator(&self) -> u32 {
        self.f.me + 3
    }

    fn harness(&self) -> u32 {
        self.f.me + 1
    }

    fn generation(&self) -> u64 {
        self.booted.context.snapshot().generation.get()
    }

    fn body(&self, session: Option<SessionId>, ops: &[Value]) -> String {
        let mut b = json!({
            "base_generation": self.generation(),
            "title": "a change",
            "rationale": "asked for",
            "operations": ops,
        });
        if let Some(s) = session {
            b["session"] = json!(s);
        }
        b.to_string()
    }

    async fn submit(&self, uid: u32, body: &str) -> (u16, Value) {
        call(&self.router, uid, "POST", "/v2/changes", body).await
    }

    async fn session(&self) -> SessionId {
        let sessions = self.booted.session_service.as_ref().unwrap();
        let created = sessions
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: None,
                },
                Utc::now(),
            )
            .await
            .unwrap();
        match created.view {
            SessionView::Full(view) => view.id,
            SessionView::Corrupt { .. } => panic!("corrupt"),
        }
    }
}

async fn kernel() -> Option<Kernel> {
    let f = Fixture::new()?;
    pin_posture(&f);
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    Some(Kernel {
        f,
        booted: kernel,
        router,
    })
}

/// The posture the kernel decides with, the same on every host (#347
/// re-review): its kind picks the session template, whose mode is in the
/// decisions (`mode_ask_mutating`). Left to the host, a Linux runner or a
/// container is `disposable` (template mode `auto`) and a Mac `personal`
/// (`ask_mutating`). The override can only tighten, so `personal`
/// everywhere; without a helper the principals are `degraded` everywhere.
fn pin_posture(f: &Fixture) {
    let mut config = std::fs::read_to_string(&f.config).unwrap();
    config.push_str("[posture]\nforce_kind = \"personal\"\n");
    std::fs::write(&f.config, config).unwrap();
}

macro_rules! kernel {
    () => {
        match kernel().await {
            Some(k) => k,
            None => return,
        }
    };
}

/// An operator's change goes through T08-5, T08-6, T08-12 and T02: 201
/// with the §4.5 object. Ring 2 with nothing to confirm is `approved`
/// (row 9); executable content asks a person (`awaiting_approval`, with
/// its item), as the operator is not separate from the harness here (no
/// posture yet, so not row 3). `change.proposed` is audited.
#[tokio::test]
async fn an_operators_change_is_judged_and_recorded() {
    let k = kernel!();
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put(SCHEDULE, BEAT)]))
        .await;
    assert_eq!(status, 201, "{body}");
    let change = &body["change"];
    assert_eq!(change["state"], "approved", "{body}");
    assert_eq!(change["proposer"], "operator");
    assert_eq!(change["tainted"], false);
    assert_eq!(change["validation"]["ok"], true);
    assert_eq!(change["decision"]["effect"], "allow");
    assert!(change["digest"].as_str().is_some_and(|d| !d.is_empty()));
    assert!(change["restarts"].is_array());
    assert_eq!(change["base_generation"], k.generation());

    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put(SERVICE, WEB)]))
        .await;
    assert_eq!(status, 201, "{body}");
    let change = &body["change"];
    assert_eq!(change["state"], "awaiting_approval", "{body}");
    assert_eq!(change["decision"]["effect"], "ask");
    let approval = change["decision"]["approval"].as_str().unwrap();
    let item = k.booted.approvals.get(approval.parse().unwrap()).unwrap();
    assert_eq!(item.kind, "change");
    assert!(
        k.f.kinds()
            .iter()
            .filter(|kind| *kind == "change.proposed")
            .count()
            >= 2,
        "{:?}",
        k.f.kinds()
    );
    k.booted.stop("test").await;
}

/// Release item 46, through T05's own registry: an operator's change that
/// drops the default (`chat`) route the current generation has carries
/// `removes_default_route` (a warning: still valid, and shown with the
/// change), since `model.route` does not apply without a route; one that
/// keeps a default route (another model) does not. The coordinator's
/// ruling: the first asks a person (`awaiting_approval`, reason
/// `removes_default_route`, T02 §4.10 row 8: principals are not separate
/// here, so not row 3); the second, a neutral Ring 1 change, is approved.
#[tokio::test]
async fn dropping_the_default_route_is_warned_of() {
    let Some(f) = Fixture::new() else {
        return;
    };
    pin_posture(&f);
    let models = f.dir.path().join("lib/defaults/harness/models");
    std::fs::create_dir_all(&models).unwrap();
    std::fs::write(
        models.join("routes.toml"),
        "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-smoke\" }\n\
         [[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-*\"]\n",
    )
    .unwrap();
    let booted = f.boot().await.unwrap();
    let router = booted.control_router();
    let k = Kernel { f, booted, router };
    let warned = |body: &Value| {
        body["change"]["validation"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == "removes_default_route")
            .map(|f| (f["severity"].clone(), f["path"].clone()))
            .collect::<Vec<_>>()
    };
    let (status, body) = k
        .submit(
            k.operator(),
            &k.body(
                None,
                &[put(
                    "models/routes.toml",
                    "schema = 1\n[[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-*\"]\n",
                )],
            ),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["change"]["validation"]["ok"], true, "{body}");
    assert_eq!(
        warned(&body),
        [(json!("warning"), json!("models/routes.toml"))],
        "{body}"
    );
    let asked_for = |body: &Value| {
        body["change"]["decision"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "removes_default_route")
    };
    assert_eq!(body["change"]["state"], "awaiting_approval", "{body}");
    assert!(asked_for(&body), "{body}");
    let (status, body) = k
        .submit(
            k.operator(),
            &k.body(
                None,
                &[put(
                    "models/routes.toml",
                    "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-other\" }\n\
                     [[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-*\"]\n",
                )],
            ),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert!(warned(&body).is_empty(), "{body}");
    assert_eq!(body["change"]["state"], "approved", "{body}");
    assert!(!asked_for(&body), "{body}");
    k.booted.stop("test").await;
}

/// ADR 0007: the judge reads what V5 found from the report the change
/// passed, which it always gets. A plain change an operator proposes is
/// allowed with a report that says nothing; it asks, with
/// `removes_default_route`, when V5 warned the route is removed, when V5
/// could not tell (`default_route_unknown`), and when the report did not
/// pass (V5 may not have run): none of these is read as "kept". A
/// harness session's judgement carries the same reason.
#[tokio::test]
async fn the_judge_reads_the_route_removal_from_the_validation() {
    let k = kernel!();
    let sessions = k.booted.session_service.clone().unwrap();
    let judge = KernelJudge {
        sessions: sessions.clone(),
        context: std::sync::Arc::clone(&k.booted.context),
        store: k.booted.changes.store.clone(),
        layout: k.booted.changes.layout.clone(),
    };
    let proposal = |submitter: Submitter, session: Option<SessionId>| {
        let request: ChangeRequest =
            serde_json::from_str(&k.body(session, &[put(SCHEDULE, BEAT)])).unwrap();
        propose(
            &k.booted.changes.store,
            &k.booted.changes.layout,
            &request,
            submitter,
        )
        .unwrap()
    };
    let asks_for_it = |j: &andromeda_daemon::changes::Judgement| {
        j.reasons.iter().any(|r| r.code == "removes_default_route")
    };
    let operator = proposal(Submitter::Operator, None);
    let kept = judge
        .judge(ChangeId::new(), &operator, &passed())
        .await
        .unwrap();
    assert_eq!(kept.effect, Effect::Allow, "{kept:?}");
    assert!(!asks_for_it(&kept));
    let failed = Validation {
        ok: false,
        findings: Vec::new(),
    };
    for (what, validation) in [
        ("removed", warned_of(REMOVES_DEFAULT_ROUTE)),
        ("unknown", warned_of(DEFAULT_ROUTE_UNKNOWN)),
        ("not passed", failed),
    ] {
        let j = judge
            .judge(ChangeId::new(), &operator, &validation)
            .await
            .unwrap();
        assert_eq!(j.effect, Effect::Ask, "{what}: {j:?}");
        assert!(asks_for_it(&j), "{what}: {j:?}");
    }
    let session = k.session().await;
    let harness = proposal(Submitter::Harness, Some(session));
    let j = judge
        .judge(ChangeId::new(), &harness, &warned_of(DEFAULT_ROUTE_UNKNOWN))
        .await
        .unwrap();
    assert_eq!(j.effect, Effect::Ask, "{j:?}");
    assert!(asks_for_it(&j), "through the session's envelope: {j:?}");
    k.booted.stop("test").await;
}

/// T08-6's service checks are T04's own (V5, V6): a service may come
/// after the built-in `lisa`; one after a service that does not exist is
/// rejected (`reference_invalid`), recorded as such.
#[tokio::test]
async fn services_are_checked_as_the_supervisor_reads_them() {
    let k = kernel!();
    let after_lisa = format!("{WEB}after = [\"lisa\"]\n");
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put(SERVICE, &after_lisa)]))
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["change"]["validation"]["ok"], true, "{body}");
    let dangling = format!("{WEB}after = [\"nobody\"]\n");
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put(SERVICE, &dangling)]))
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["change"]["state"], "rejected", "{body}");
    assert_eq!(body["change"]["validation"]["ok"], false);
    k.booted.stop("test").await;
}

/// The egress proxy runs with the gateway (#400), and V11 reads the same
/// fact as the package step (`executor::egress_proxy`): an npm install is
/// no longer refused at proposal for the proxy (#380 review; coordinator
/// 2026-12-13). Whether the host has npm is the host's: a refusal, if
/// any, is for that, never for the proxy. V11's own tests cover the state
/// without it (refused, the removal still accepted).
#[tokio::test]
async fn an_online_install_is_not_refused_for_the_proxy_once_it_runs() {
    let k = kernel!();
    let exec = k.booted.executor.as_ref().expect("the executor is open");
    assert!(andromeda_daemon::executor::egress_proxy(exec));
    let npm = "schema = 1\n[[npm]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n";
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put("packages.toml", npm)]))
        .await;
    assert_eq!(status, 201, "{body}");
    let findings = body["change"]["validation"]["findings"].as_array().unwrap();
    assert!(
        !findings
            .iter()
            .any(|f| f["message"].as_str().unwrap_or("").contains("egress proxy")),
        "{body}"
    );
    k.booted.stop("test").await;
}

/// T08 §4.5: the harness names one of its own open sessions. Another ID
/// (unknown), a closed session, or none is refused before anything is
/// staged or recorded; an operator names none.
#[tokio::test]
async fn the_harness_names_its_own_open_session() {
    let k = kernel!();
    let ops = [put(SCHEDULE, BEAT)];
    let (status, body) = k
        .submit(k.harness(), &k.body(Some(SessionId::new()), &ops))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("forbidden")),
        "{body}"
    );
    let (status, body) = k.submit(k.harness(), &k.body(None, &ops)).await;
    assert_eq!(status, 400, "{body}");
    let closed = k.session().await;
    k.booted
        .session_service
        .as_ref()
        .unwrap()
        .close(Principal::Harness, closed, None, Utc::now())
        .await
        .unwrap();
    let (status, body) = k.submit(k.harness(), &k.body(Some(closed), &ops)).await;
    assert_eq!(status, 403, "{body}");
    let own = k.session().await;
    let (status, body) = k.submit(k.operator(), &k.body(Some(own), &ops)).await;
    assert_eq!(status, 400, "an operator names no session: {body}");
    assert!(
        k.booted.changes.service.list(None).is_empty(),
        "nothing recorded"
    );

    let (status, body) = k.submit(k.harness(), &k.body(Some(own), &ops)).await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["change"]["session"], json!(own));
    assert_eq!(body["change"]["proposer"], "harness");
    k.booted.stop("test").await;
}

/// T08 §4.5's limits, each refused with its code: the body over
/// `change_body_bytes` (400), more than 256 operations, a file over 2 MiB,
/// a mode other than 0644 or 0755, a path that leaves its domain, a path
/// twice, an empty title, a long rationale (422 `invalid_change`); both
/// operations and `rollback_to`, unknown fields (400); a stale base (409).
#[tokio::test]
async fn the_limits_are_refused_with_their_codes() {
    let k = kernel!();
    let op = k.operator();
    let many: Vec<Value> = (0..257)
        .map(|n| put(&format!("schedules/s{n}.toml"), BEAT))
        .collect();
    let big = "x".repeat((2 << 20) + 1);
    let mut cases: Vec<(String, u16, &str)> = vec![
        (k.body(None, &many), 422, "invalid_change"),
        (k.body(None, &[put(SCHEDULE, &big)]), 422, "invalid_change"),
        (
            k.body(
                None,
                &[
                    json!({"op": "put", "domain": "andromeda", "path": SCHEDULE, "mode": "0600",
                         "content_b64": b64(BEAT.as_bytes())}),
                ],
            ),
            422,
            "invalid_change",
        ),
        (
            k.body(None, &[put("schedules/../harness.toml", BEAT)]),
            422,
            "invalid_change",
        ),
        (
            k.body(None, &[put(SCHEDULE, BEAT), put(SCHEDULE, BEAT)]),
            422,
            "invalid_change",
        ),
    ];
    let mut untitled: Value = serde_json::from_str(&k.body(None, &[put(SCHEDULE, BEAT)])).unwrap();
    untitled["title"] = json!("");
    cases.push((untitled.to_string(), 422, "invalid_change"));
    let mut wordy = untitled.clone();
    wordy["title"] = json!("t");
    wordy["rationale"] = json!("r".repeat(2001));
    cases.push((wordy.to_string(), 422, "invalid_change"));
    let mut both = untitled.clone();
    both["title"] = json!("t");
    both["rollback_to"] = json!(1);
    cases.push((both.to_string(), 400, "bad_request"));
    let mut unknown = untitled.clone();
    unknown["title"] = json!("t");
    unknown["surprise"] = json!(true);
    cases.push((unknown.to_string(), 400, "bad_request"));
    let mut stale = untitled.clone();
    stale["title"] = json!("t");
    stale["base_generation"] = json!(k.generation() + 5);
    cases.push((stale.to_string(), 409, "generation_conflict"));
    for (body, status, code) in &cases {
        let (got, answer) = k.submit(op, body).await;
        assert_eq!(
            (got, answer["error"].as_str()),
            (*status, Some(*code)),
            "{answer}"
        );
    }
    // Over the row's body limit (8 MiB): refused before the handler.
    let huge = "y".repeat(9 << 20);
    let (got, answer) = k.submit(op, &k.body(None, &[put(SCHEDULE, &huge)])).await;
    assert_eq!(got, 400, "{answer}");
    assert_eq!(answer["details"]["reason"], "body_too_large");
    assert_eq!(k.booted.changes.service.list(None).len(), 0);
    k.booted.stop("test").await;
}

/// The reads: a list of summaries (newest first, `state` and `limit`),
/// one change, its preview with the decision's `why`; an unknown or
/// malformed id.
#[tokio::test]
async fn the_reads() {
    let k = kernel!();
    let session = k.session().await;
    let (_, first) = k
        .submit(k.harness(), &k.body(Some(session), &[put(SCHEDULE, BEAT)]))
        .await;
    let (_, second) = k
        .submit(k.operator(), &k.body(None, &[put(SERVICE, WEB)]))
        .await;
    let first = first["change"]["id"].as_str().unwrap().to_owned();
    let second = second["change"]["id"].as_str().unwrap().to_owned();

    let (status, list) = call(&k.router, k.operator(), "GET", "/v2/changes", "").await;
    assert_eq!(status, 200, "{list}");
    let ids: Vec<&str> = list["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [second.as_str(), first.as_str()]);
    assert!(list["changes"][0].get("validation").is_none(), "a summary");
    let (_, list) = call(
        &k.router,
        k.harness(),
        "GET",
        "/v2/changes?state=awaiting_approval&limit=1",
        "",
    )
    .await;
    assert_eq!(list["changes"].as_array().unwrap().len(), 1);
    assert_eq!(list["changes"][0]["id"], json!(second));
    for bad in [
        "/v2/changes?state=nope",
        "/v2/changes?limit=0",
        "/v2/changes?limit=501",
    ] {
        let (status, _) = call(&k.router, k.operator(), "GET", bad, "").await;
        assert_eq!(status, 400, "{bad}");
    }

    let (status, one) = call(
        &k.router,
        k.harness(),
        "GET",
        &format!("/v2/changes/{second}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{one}");
    assert_eq!(one["change"]["state"], "awaiting_approval");
    assert!(one["change"]["restarts"].is_array());
    let (status, _) = call(
        &k.router,
        k.operator(),
        "GET",
        &format!("/v2/changes/{}", ChangeId::new()),
        "",
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call(&k.router, k.operator(), "GET", "/v2/changes/nope", "").await;
    assert_eq!(status, 400);

    let (status, preview) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{second}/preview"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["requires_confirmation"], true);
    assert_eq!(preview["why"][0]["code"], "executable_content");
    assert_eq!(preview["files"][0]["path"], SERVICE);

    k.booted.stop("test").await;
}

/// Withdraw: the proposing session or an operator; another session of
/// the harness is refused; a final change is 409.
#[tokio::test]
async fn only_the_proposer_or_an_operator_withdraws() {
    let k = kernel!();
    let session = k.session().await;
    let (_, first) = k
        .submit(k.harness(), &k.body(Some(session), &[put(SCHEDULE, BEAT)]))
        .await;
    let (_, second) = k
        .submit(k.operator(), &k.body(None, &[put(SERVICE, WEB)]))
        .await;
    let first = first["change"]["id"].as_str().unwrap().to_owned();
    let second = second["change"]["id"].as_str().unwrap().to_owned();
    // The harness cannot withdraw an operator's change.
    let (status, body) = call(
        &k.router,
        k.harness(),
        "POST",
        &format!("/v2/changes/{second}/withdraw"),
        &json!({"session": session}).to_string(),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    // Another open session of the harness is not the proposer.
    let other = k.session().await;
    let (status, body) = call(
        &k.router,
        k.harness(),
        "POST",
        &format!("/v2/changes/{first}/withdraw"),
        &json!({"session": other}).to_string(),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = call(
        &k.router,
        k.harness(),
        "POST",
        &format!("/v2/changes/{first}/withdraw"),
        &json!({"session": session}).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["change"]["state"], "withdrawn");
    let (status, body) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{second}/withdraw"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["change"]["state"], "withdrawn");
    assert!(body["change"].get("result").is_some(), "final: a result");
    let (status, body) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{second}/withdraw"),
        "",
    )
    .await;
    assert_eq!(status, 409, "{body}");
    k.booted.stop("test").await;
}

/// The coordinator's guard 1: with no production applier, an apply of an
/// approved change answers 503 and nothing moves: the record is as it
/// was (not even `applying`), nothing is audited as applied or rolled
/// back. The harness's apply names its own session.
#[tokio::test]
async fn apply_without_an_applier_is_503_and_moves_nothing() {
    let k = kernel!();
    // Boot puts the production applier in; this is the slot without one.
    k.booted.applier.set(std::sync::Arc::new(
        andromeda_daemon::change_routes::NotWired,
    ));
    let (_, body) = k
        .submit(k.operator(), &k.body(None, &[put(SCHEDULE, BEAT)]))
        .await;
    let id = body["change"]["id"].as_str().unwrap().to_owned();
    let digest = body["change"]["digest"].as_str().unwrap().to_owned();
    assert_eq!(body["change"]["state"], "approved");
    let before = k.booted.changes.service.get(id.parse().unwrap()).unwrap();
    let kinds_before = k.f.kinds().len();

    let (status, answer) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{id}/apply"),
        &json!({"expected_digest": digest}).to_string(),
    )
    .await;
    assert_eq!(status, 503, "{answer}");
    assert_eq!(answer["error"], "apply_unavailable");
    assert_eq!(answer["details"]["reason"], "not_wired");
    let after = k.booted.changes.service.get(id.parse().unwrap()).unwrap();
    assert_eq!(after, before, "untouched");
    let kinds = k.f.kinds();
    assert!(
        !kinds[kinds_before..]
            .iter()
            .any(|kind| kind == "change.applied" || kind == "change.rejected"),
        "{kinds:?}"
    );

    // The harness: its own session, or none at all.
    let (status, _) = call(
        &k.router,
        k.harness(),
        "POST",
        &format!("/v2/changes/{id}/apply"),
        &json!({"expected_digest": digest, "session": SessionId::new()}).to_string(),
    )
    .await;
    assert_eq!(status, 403);
    // Its own open session, but the operator's change: not its to apply.
    let session = k.session().await;
    let (status, _) = call(
        &k.router,
        k.harness(),
        "POST",
        &format!("/v2/changes/{id}/apply"),
        &json!({"expected_digest": digest, "session": session}).to_string(),
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(
        k.booted.changes.service.get(id.parse().unwrap()).unwrap(),
        before
    );
    k.booted.stop("test").await;
}

/// No redactor, no viewer: the read rows answer `viewer` 403 on the
/// read-only listener, whatever the table admits.
#[tokio::test]
async fn the_viewer_is_refused() {
    let k = kernel!();
    let viewer = k
        .booted
        .router_on(andromeda_daemon::peer::ListenerKind::Viewer);
    for path in [
        "/v2/changes".to_owned(),
        format!("/v2/changes/{}", ChangeId::new()),
    ] {
        let (status, body) = call(&viewer, k.f.me + 3, "GET", &path, "").await;
        assert_eq!(status, 403, "{path}: {body}");
    }
    k.booted.stop("test").await;
}

/// T02 through the proposer (T02 §4.10, §4.12): the harness's change is
/// judged in its session, with the session's taint; an operator's is the
/// table, untainted; the kernel's own (a drift revert) is the table as
/// tainted. A harness proposal whose session is not open is denied.
#[tokio::test]
async fn the_judge_follows_the_proposer() {
    let k = kernel!();
    let sessions = k.booted.session_service.clone().unwrap();
    let judge = KernelJudge {
        sessions: sessions.clone(),
        context: std::sync::Arc::clone(&k.booted.context),
        store: k.booted.changes.store.clone(),
        layout: k.booted.changes.layout.clone(),
    };
    let proposal = |submitter: Submitter, session: Option<SessionId>| {
        let request: ChangeRequest =
            serde_json::from_str(&k.body(session, &[put(SCHEDULE, BEAT)])).unwrap();
        propose(
            &k.booted.changes.store,
            &k.booted.changes.layout,
            &request,
            submitter,
        )
        .unwrap()
    };

    let session = k.session().await;
    sessions
        .taint(
            Principal::Harness,
            session,
            vec![TaintInput {
                kind: TaintKind::Web,
                reference: "https://example.com/".into(),
                call: None,
            }],
            Utc::now(),
        )
        .await
        .unwrap();
    let harness = judge
        .judge(
            ChangeId::new(),
            &proposal(Submitter::Harness, Some(session)),
            &passed(),
        )
        .await
        .unwrap();
    assert!(harness.tainted, "the session's taint");
    assert_ne!(harness.taint_sources.len(), 0);

    let operator = judge
        .judge(
            ChangeId::new(),
            &proposal(Submitter::Operator, None),
            &passed(),
        )
        .await
        .unwrap();
    assert!(!operator.tainted);
    assert_eq!(operator.effect, Effect::Allow);

    let system = judge
        .judge(
            ChangeId::new(),
            &proposal(Submitter::System, None),
            &passed(),
        )
        .await
        .unwrap();
    assert!(system.tainted, "the kernel's own change counts as tainted");

    sessions
        .close(Principal::Harness, session, None, Utc::now())
        .await
        .unwrap();
    let closed = judge
        .judge(
            ChangeId::new(),
            &proposal(Submitter::Harness, Some(session)),
            &passed(),
        )
        .await
        .unwrap();
    assert_eq!(closed.effect, Effect::Deny);
    assert_eq!(closed.reasons[0].code, "session_closed");
    k.booted.stop("test").await;
}

/// #347 review: a session the harness did not create (the kernel's, open)
/// is refused with the very answer an unknown one gets: the 403 does not
/// tell them apart.
#[tokio::test]
async fn a_session_the_harness_did_not_create_is_refused_alike() {
    let k = kernel!();
    let sessions = k.booted.session_service.as_ref().unwrap();
    let created = sessions
        .create(
            Principal::Kernel,
            CreateSession {
                origin: SessionOrigin::Heartbeat,
                requested_mode: None,
                client_ref: None,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let SessionView::Full(view) = created.view else {
        panic!("corrupt");
    };
    assert!(view.closed.is_none(), "open");
    let ops = [put(SCHEDULE, BEAT)];
    let theirs = k.submit(k.harness(), &k.body(Some(view.id), &ops)).await;
    let unknown = k
        .submit(k.harness(), &k.body(Some(SessionId::new()), &ops))
        .await;
    assert_eq!(theirs.0, 403, "{}", theirs.1);
    assert_eq!(theirs, unknown);
    k.booted.stop("test").await;
}

/// Ring 0 is refused with its own code (00 §4.4): 403 `ring0_immutable`.
#[tokio::test]
async fn ring0_is_refused_with_its_code() {
    let k = kernel!();
    let op = json!({"op": "put", "domain": "lisa", "path": "config.env", "mode": "0644",
                    "content_b64": b64(b"A=1\n")});
    let (status, body) = k.submit(k.operator(), &k.body(None, &[op])).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("ring0_immutable")),
        "{body}"
    );
    k.booted.stop("test").await;
}

/// Activates the change as T08-8 would: the next generation.
struct Activates;

impl Applier for Activates {
    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        _: chrono::DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        let previous = change.proposal().base_generation;
        Box::pin(async move {
            Ok(Activated {
                generation: GenerationId::new(previous.get() + 1).unwrap(),
                previous,
            })
        })
    }
}

/// Guard 1's other half: once an applier is put in the kernel's slot, the
/// same approved change goes through on the retry (200, `applied`). The
/// harness applies only what it proposed, in the proposing session
/// (#347 review NOTE, as for withdraw): another of its sessions, or an
/// operator's change, is refused.
#[tokio::test]
async fn the_retry_goes_through_once_an_applier_is_in() {
    let k = kernel!();
    let (_, body) = k
        .submit(k.operator(), &k.body(None, &[put(SCHEDULE, BEAT)]))
        .await;
    assert_eq!(body["change"]["state"], "approved");
    let id = body["change"]["id"].as_str().unwrap().to_owned();
    let path = format!("/v2/changes/{id}/apply");
    let apply = json!({"expected_digest": body["change"]["digest"]}).to_string();
    let (status, _) = call(&k.router, k.operator(), "POST", &path, &apply).await;
    assert_eq!(status, 503, "not wired yet");

    k.booted.applier.set(std::sync::Arc::new(Activates));
    let session = k.session().await;
    let other_beat = BEAT.replace("beat", "other");
    let (_, theirs) = k
        .submit(
            k.harness(),
            &k.body(Some(session), &[put("schedules/other.toml", &other_beat)]),
        )
        .await;
    let theirs_path = format!(
        "/v2/changes/{}/apply",
        theirs["change"]["id"].as_str().unwrap()
    );
    let by = |session: SessionId, digest: &Value| {
        json!({"expected_digest": digest, "session": session}).to_string()
    };
    let other = k.session().await;
    let (status, answer) = call(
        &k.router,
        k.harness(),
        "POST",
        &theirs_path,
        &by(other, &theirs["change"]["digest"]),
    )
    .await;
    assert_eq!(status, 403, "another session of the harness: {answer}");
    let (status, answer) = call(
        &k.router,
        k.harness(),
        "POST",
        &path,
        &by(session, &body["change"]["digest"]),
    )
    .await;
    assert_eq!(status, 403, "the operator's change: {answer}");

    let (status, answer) = call(&k.router, k.operator(), "POST", &path, &apply).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["change"]["state"], "applied");
    assert_eq!(answer["change"]["result"]["generation"], k.generation() + 1);
    k.booted.stop("test").await;
}

fn objects(k: &Kernel) -> usize {
    fn count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |d| {
            d.flatten()
                .map(|e| {
                    let p = e.path();
                    if p.is_dir() { count(&p) } else { 1 }
                })
                .sum()
        })
    }
    count(&k.booted.paths.generations_dir().join("objects"))
}

/// T08 §4.12, §4.14: past 64 waiting changes a new one is refused (429)
/// before its content is staged: `objects/` does not grow.
#[tokio::test]
async fn a_full_queue_stages_nothing() {
    let k = kernel!();
    for n in 0..64 {
        let web = WEB.replace("\"web\"", &format!("\"w{n}\""));
        let path = format!("services/w{n}.toml");
        let (status, body) = k
            .submit(k.operator(), &k.body(None, &[put(&path, &web)]))
            .await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(body["change"]["state"], "awaiting_approval");
    }
    let before = objects(&k);
    let fresh = put("schedules/new.toml", "schema = 1\n# new content\n");
    let (status, body) = k.submit(k.operator(), &k.body(None, &[fresh])).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (429, Some("limit_exceeded")),
        "{body}"
    );
    assert_eq!(objects(&k), before, "nothing staged");
    // Release item 53: the refusal is audited, once.
    let records = refusals(&k).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["data"]["code"], "limit_exceeded");
    assert_eq!(
        records[0]["data"]["paths"],
        json!(["andromeda:schedules/new.toml"])
    );
    k.booted.stop("test").await;
}

/// #347 re-review: a burst of submits at 63 waiting changes stages only
/// what `admit` lets in. Without one submit at a time, all four pass
/// `admit`, stage their content, and three are then refused for the full
/// queue with nothing recorded, so the cap never counts their bytes.
#[tokio::test]
async fn a_burst_at_the_limit_stages_only_what_is_admitted() {
    let k = kernel!();
    let change = |n: usize| {
        let web = WEB.replace("\"web\"", &format!("\"w{n}\""));
        k.body(None, &[put(&format!("services/w{n}.toml"), &web)])
    };
    for n in 0..62 {
        let (status, body) = k.submit(k.operator(), &change(n)).await;
        assert_eq!(status, 201, "{body}");
    }
    // What one change stages.
    let before = objects(&k);
    let (status, body) = k.submit(k.operator(), &change(62)).await;
    assert_eq!(status, 201, "{body}");
    let one = objects(&k) - before;
    assert!(one > 0);
    let before = objects(&k);
    let b: Vec<String> = (100..104).map(change).collect();
    let (u, r) = (k.operator(), &k.router);
    let (a0, a1, a2, a3) = tokio::join!(
        call(r, u, "POST", "/v2/changes", &b[0]),
        call(r, u, "POST", "/v2/changes", &b[1]),
        call(r, u, "POST", "/v2/changes", &b[2]),
        call(r, u, "POST", "/v2/changes", &b[3]),
    );
    let answers = [a0, a1, a2, a3];
    let created = answers.iter().filter(|(s, _)| *s == 201).count();
    let refused = answers.iter().filter(|(s, _)| *s == 429).count();
    assert_eq!((created, refused), (1, 3), "{answers:?}");
    assert_eq!(
        objects(&k) - before,
        one,
        "only the admitted change is staged"
    );
    k.booted.stop("test").await;
}

/// Every string that is a known value, or a time, by its name.
fn normalized(v: Value, names: &[(&str, String)]) -> Value {
    match v {
        Value::String(s) => {
            if let Some((name, _)) = names.iter().find(|(_, value)| *value == s) {
                json!(name)
            } else if chrono::DateTime::parse_from_rfc3339(&s).is_ok() {
                json!("<time>")
            } else {
                Value::String(s)
            }
        }
        Value::Array(a) => Value::Array(a.into_iter().map(|x| normalized(x, names)).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, x)| (k, normalized(x, names)))
                .collect(),
        ),
        other => other,
    }
}

fn golden(name: &str, value: &Value) {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(value).unwrap() + "\n").unwrap();
    }
    let want: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(value, &want, "{name}");
}

/// 00 §8: the wire shapes #303 parses are locked: the `change` object
/// (with `operations`, no content), the list body and its summaries, and
/// the preview body.
#[tokio::test]
async fn the_wire_shapes_are_golden() {
    let k = kernel!();
    let session = k.session().await;
    let (_, submitted) = k
        .submit(k.harness(), &k.body(Some(session), &[put(SERVICE, WEB)]))
        .await;
    let change = &submitted["change"];
    let id = change["id"].as_str().unwrap().to_owned();
    let mut names = vec![
        ("<change>", id.clone()),
        ("<session>", session.to_string()),
        ("<digest>", change["digest"].as_str().unwrap().to_owned()),
        (
            "<sha256>",
            change["operations"][0]["sha256"]
                .as_str()
                .unwrap()
                .to_owned(),
        ),
    ];
    if let Some(approval) = change["decision"]["approval"].as_str() {
        names.push(("<approval>", approval.to_owned()));
    }
    golden("change.json", &normalized(submitted.clone(), &names));
    let (_, list) = call(&k.router, k.operator(), "GET", "/v2/changes", "").await;
    golden("change_list.json", &normalized(list, &names));
    let path = format!("/v2/changes/{id}/preview");
    let (_, preview) = call(&k.router, k.operator(), "POST", &path, "").await;
    golden("change_preview.json", &normalized(preview, &names));
    k.booted.stop("test").await;
}

/// #347 re-review: a submit whose request is dropped while its content is
/// being staged (the client went away, the connection idled out) runs to
/// the end in its own task: the change is recorded, so what it staged is
/// counted, and the staging lock is released only then.
#[tokio::test]
async fn a_dropped_submit_still_records_what_it_staged() {
    let k = kernel!();
    // About 5.7 MB in three files: staging takes long enough to be cut.
    let filler = |n: u32| format!("{n} {}\n", "x".repeat(1_900_000));
    let body = json!({
        "base_generation": k.generation(),
        "title": "dropped mid-stage",
        "rationale": "asked for",
        "operations": (0..3)
            .map(|n| put(&format!("ui/panel/part{n}.txt"), &filler(n)))
            .collect::<Vec<_>>(),
    })
    .to_string();
    let before = objects(&k);
    let (router, uid) = (k.router.clone(), k.operator());
    let request =
        tokio::spawn(async move { call(&router, uid, "POST", "/v2/changes", &body).await });
    for _ in 0..2000 {
        if objects(&k) > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(objects(&k) > before, "staging began");
    request.abort();
    assert!(
        request.await.is_err_and(|e| e.is_cancelled()),
        "dropped before it answered"
    );
    let recorded = || {
        k.booted
            .changes
            .service
            .list(None)
            .into_iter()
            .any(|r| r.proposal.title == "dropped mid-stage")
    };
    for _ in 0..500 {
        if recorded() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(recorded(), "what it staged is recorded, and counted");
    k.booted.stop("test").await;
}

/// An applier that says it began and waits to be let go, then activates as
/// [`Activates`] does.
#[derive(Default)]
struct Held {
    began: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Applier for Held {
    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        now: chrono::DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        Box::pin(async move {
            self.began.notify_one();
            self.release.notified().await;
            Activates.apply(change, now).await
        })
    }
}

/// An operator's approved change, with [`Held`] in the kernel's slot: its
/// id, the apply's path and body.
async fn held_apply(k: &Kernel) -> (std::sync::Arc<Held>, ChangeId, String, String) {
    let held = std::sync::Arc::new(Held::default());
    k.booted.applier.set(std::sync::Arc::clone(&held) as _);
    let (_, body) = k
        .submit(k.operator(), &k.body(None, &[put(SCHEDULE, BEAT)]))
        .await;
    assert_eq!(body["change"]["state"], "approved", "{body}");
    let id: ChangeId = body["change"]["id"].as_str().unwrap().parse().unwrap();
    (
        held,
        id,
        format!("/v2/changes/{id}/apply"),
        json!({"expected_digest": body["change"]["digest"]}).to_string(),
    )
}

/// Wait until the change is in `state` (5 s).
async fn becomes(k: &Kernel, id: ChangeId, state: ChangeState) {
    for _ in 0..500 {
        if k.booted.changes.service.get(id).unwrap().state == state {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "the change is {} and not {}",
        k.booted.changes.service.get(id).unwrap().state.as_str(),
        state.as_str()
    );
}

/// An apply whose request is dropped while it runs (the client gave up;
/// `lisa` was restarted by the change it applies) runs to its end: the
/// change is `applied`. Bound to the request it stayed `applying`, and its
/// journal refused every later apply until the next start.
#[tokio::test]
async fn an_apply_whose_request_is_dropped_runs_to_its_end() {
    let k = kernel!();
    let (held, id, path, apply) = held_apply(&k).await;
    let (router, uid) = (k.router.clone(), k.operator());
    let request = tokio::spawn(async move { call(&router, uid, "POST", &path, &apply).await });
    held.began.notified().await;
    request.abort();
    assert!(
        request.await.is_err_and(|e| e.is_cancelled()),
        "dropped before it answered"
    );
    assert_eq!(
        k.booted.changes.service.get(id).unwrap().state,
        ChangeState::Applying
    );
    held.release.notify_one();
    becomes(&k, id, ChangeState::Applied).await;
    k.booted.stop("test").await;
}

/// `k`'s control router on a real socket whose idle timeout is `idle`,
/// every peer taken for the operator (all of this process's have one UID).
fn on_a_socket(k: &Kernel, dir: &std::path::Path, idle: std::time::Duration) -> std::path::PathBuf {
    use andromeda_daemon::listen::{self, ConnLimits, UdsPeer};
    use axum::extract::{ConnectInfo, Request};
    let path = dir.join("control.sock");
    let uid = k.operator();
    let router = k.router.clone().layer(axum::middleware::from_fn(
        move |mut request: Request, next: axum::middleware::Next| {
            let peer = request
                .extensions()
                .get::<ConnectInfo<UdsPeer>>()
                .and_then(|info| info.0.0)
                .expect("the socket gives the peer's credentials");
            request.extensions_mut().insert(ConnectInfo(UdsPeer(Some(
                andromeda_daemon::peer::PeerCred { uid, ..peer },
            ))));
            next.run(request)
        },
    ));
    let listener = listen::bind_socket(&path, 0o600).unwrap();
    tokio::spawn(listen::serve_unix_limited(
        listener,
        router,
        std::future::pending(),
        ConnLimits::with_per_uid(8, 8, idle),
    ));
    path
}

/// The same over a real socket. An apply that takes five times the idle
/// timeout is answered on its connection; one whose client closes the
/// connection half-way still ends `applied`.
#[tokio::test]
async fn an_apply_outlives_the_idle_timeout_and_its_connection() {
    use std::io::{Read as _, Write as _};
    let idle = std::time::Duration::from_millis(200);
    let k = kernel!();
    let dir = tempfile::tempdir().unwrap();
    let socket = on_a_socket(&k, dir.path(), idle);
    let post = |path: &str, body: &str| {
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        stream
    };

    let (held, id, path, apply) = held_apply(&k).await;
    let mut stream = post(&path, &apply);
    held.began.notified().await;
    tokio::time::sleep(idle * 5).await;
    held.release.notify_one();
    let answer = tokio::task::spawn_blocking(move || {
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    })
    .await
    .unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer:?}");
    assert!(answer.contains("\"state\":\"applied\""), "{answer}");
    assert_eq!(
        k.booted.changes.service.get(id).unwrap().state,
        ChangeState::Applied
    );

    let (held, id, path, apply) = held_apply(&k).await;
    let stream = post(&path, &apply);
    held.began.notified().await;
    drop(stream);
    // The kernel sees the end of the connection and drops the request.
    tokio::time::sleep(idle * 2).await;
    held.release.notify_one();
    becomes(&k, id, ChangeState::Applied).await;
    k.booted.stop("test").await;
}

/// The shutdown does not leave an apply running while the services stop:
/// past the requests' grace it is cut short and says so, and its change
/// stays `applying` for the next start to settle.
#[tokio::test]
async fn the_shutdown_cuts_an_apply_short() {
    let k = kernel!();
    let (held, id, path, apply) = held_apply(&k).await;
    let Kernel { f, booted, router } = k;
    let service = booted.changes.service.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(booted.serve(async move {
        let _ = stopped.await;
    }));
    let uid = f.me + 3;
    let request = tokio::spawn(async move { call(&router, uid, "POST", &path, &apply).await });
    held.began.notified().await;
    stop.send(()).unwrap();
    let (status, answer) = tokio::time::timeout(
        andromeda_daemon::boot::SHUTDOWN_GRACE + std::time::Duration::from_secs(5),
        request,
    )
    .await
    .expect("cut short with the requests' grace")
    .unwrap();
    assert_eq!(
        (status, answer["error"].as_str()),
        (500, Some("internal_error")),
        "{answer}"
    );
    assert_eq!(service.get(id).unwrap().state, ChangeState::Applying);
    serving.await.unwrap().unwrap();
}

/// An apply a crash cut short (#345's seam). With `activate`, T08-8's
/// apply makes the change's generation current; its journal is then
/// acknowledged (`acknowledged`, as step 8 of a start before a later crash
/// would have) or left, at `phase`. Either way the applier then reports
/// `verification_unrecovered` without the generation, which the service
/// refuses: the record stays `applying`, as after a crash.
struct CutShort {
    paths: andromeda_core::Paths,
    activate: bool,
    acknowledged: bool,
    phase: Option<andromeda_harness::apply::Phase>,
}

impl Applier for CutShort {
    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        now: chrono::DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        use andromeda_harness::apply::{self, ApplyLayout, Groups, JOURNAL, Journal, NoPackages};
        use std::os::unix::fs::MetadataExt as _;
        Box::pin(async move {
            if self.activate {
                let paths = &self.paths;
                let store =
                    andromeda_harness::store::GenerationStore::open(&paths.generations_dir())
                        .unwrap();
                let gid = |p: &std::path::Path| std::fs::metadata(p).unwrap().gid();
                let layout = ApplyLayout::of(
                    paths,
                    Groups {
                        kernel: gid(&paths.kernel_dir()),
                        harness: gid(&paths.lisa_home()),
                    },
                );
                let id = change.change();
                apply::apply(
                    &store,
                    &layout,
                    &apply::Request {
                        change: &id,
                        proposal: change.proposal(),
                        expected_digest: change.digest(),
                        tainted: change.tainted(),
                        now,
                    },
                    &NoPackages,
                )
                .unwrap();
                if self.acknowledged {
                    apply::acknowledge(&layout, &id).unwrap();
                } else if let Some(phase) = self.phase {
                    // Cut short before the switch: the journal says so, and
                    // the previous generation is still the one in force.
                    let path = paths.changes_dir().join(id.to_string()).join(JOURNAL);
                    let mut journal: Journal =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    journal.phase = phase;
                    std::fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
                    let lock = store.lock().unwrap();
                    let previous = change.proposal().base_generation;
                    store.set_current(&lock, previous).unwrap();
                    andromeda_harness::view::switch_to(
                        &store,
                        &lock,
                        &andromeda_harness::view::Layout::of(paths),
                        previous,
                    )
                    .unwrap();
                }
            }
            Err(ApplyFailure {
                code: andromeda_daemon::changes::VERIFICATION_UNRECOVERED.into(),
                message: "cut short".into(),
                activated: None,
            })
        })
    }
}

/// An operator's change left `applying` by `cut`, the kernel stopped, and
/// the next start: what that start made of the change.
async fn cut_short(
    activate: bool,
    acknowledged: bool,
    phase: Option<andromeda_harness::apply::Phase>,
) -> Option<(
    andromeda_daemon::changes::ChangeRecord,
    Vec<andromeda_daemon::start_recovery::RecoveredChange>,
)> {
    let k = kernel().await?;
    let paths = k.booted.paths.clone();
    // `andromeda-init` makes `LISA_HOME` (T11 P2); the fixture does not.
    std::fs::create_dir_all(paths.lisa_home()).unwrap();
    let (_, body) = k
        .submit(k.operator(), &k.body(None, &[put(SCHEDULE, BEAT)]))
        .await;
    assert_eq!(body["change"]["state"], "approved", "{body}");
    let id: ChangeId = body["change"]["id"].as_str().unwrap().parse().unwrap();
    k.booted.applier.set(std::sync::Arc::new(CutShort {
        paths,
        activate,
        acknowledged,
        phase,
    }));
    let apply = json!({"expected_digest": body["change"]["digest"]}).to_string();
    let (status, answer) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{id}/apply"),
        &apply,
    )
    .await;
    assert_eq!(status, 500, "{answer}");
    assert_eq!(
        k.booted.changes.service.get(id).unwrap().state,
        ChangeState::Applying
    );
    let Kernel { f, booted, .. } = k;
    booted.stop("test").await;
    let again = f.boot().await.unwrap();
    let rec = again.changes.service.get(id).unwrap();
    let recovered = again.recovered_changes.clone();
    again.stop("test").await;
    Some((rec, recovered))
}

/// #345's seam: a change whose generation a crash left current, its
/// journal already acknowledged (step 8 of an earlier start), is settled
/// from the store at the next start: `applied`, unverified.
#[tokio::test]
async fn a_change_a_crash_left_applying_is_applied_at_the_next_start() {
    let Some((rec, recovered)) = Box::pin(cut_short(true, true, None)).await else {
        return;
    };
    assert_eq!(recovered, [], "no journal: the store says it");
    assert_eq!(rec.state, ChangeState::Applied);
    let result = rec.result.unwrap();
    assert_eq!(
        (
            &result["generation"],
            &result["previous"],
            &result["verified"]
        ),
        (&json!(2), &json!(1), &json!(false))
    );
}

/// #345's seam: a change the store names no generation for is not known
/// to be anything, so it stays `applying` (never back to `approved`: it
/// could have been activated and would be applied twice, ADR 0007).
#[tokio::test]
async fn a_change_the_store_names_nothing_for_stays_applying() {
    let Some((rec, recovered)) = Box::pin(cut_short(false, false, None)).await else {
        return;
    };
    assert_eq!(recovered, []);
    assert_eq!(rec.state, ChangeState::Applying);
}

/// #345's seam: step 8's own outcome for a journal cut short before the
/// switch (undone): the change is `approved` again, for the retry.
#[tokio::test]
async fn a_change_cut_short_before_the_switch_is_not_activated() {
    let Some((rec, recovered)) = Box::pin(cut_short(
        true,
        false,
        Some(andromeda_harness::apply::Phase::Written),
    ))
    .await
    else {
        return;
    };
    assert_eq!(
        recovered,
        [andromeda_daemon::start_recovery::RecoveredChange {
            change: rec.id,
            outcome: andromeda_daemon::start_recovery::ChangeOutcome::NotActivated,
        }]
    );
    assert_eq!(rec.state, ChangeState::Approved);
}

fn tool_toml(name: &str, kind: &str, argv0: &str, expose: bool) -> String {
    format!(
        "schema = 1\nname = \"{name}\"\ndescription = \"d\"\nexpose_to_harness = {expose}\n\
         [entry]\ntype = \"{kind}\"\nargv = [\"{argv0}\"]\n\
         [limits]\nwall_seconds = 60\nmemory_bytes = 268435456\noutput_bytes = 1048576\n"
    )
}

fn put_program(path: &str) -> Value {
    json!({"op": "put", "domain": "andromeda", "path": path, "mode": "0755",
           "content_b64": b64(b"#!/bin/sh\nexit 0\n")})
}

/// The `tool_program_exposed` messages of a change's decision.
fn exposed_programs(change: &Value) -> Vec<String> {
    change["decision"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["code"] == "tool_program_exposed")
        .map(|r| r["message"].as_str().unwrap().to_owned())
        .collect()
}

/// #386 (the coordinator's condition for "the template's `programs` need
/// not list the tool"): a tool change that puts an exposed command tool
/// says, in its approval details (the decision's reasons and the preview's
/// `why`), the exact program harness sessions will be able to run: the
/// absolute path its grant names (`./bin/run` resolved), the new one when
/// `argv[0]` changes. A tool not exposed, or an MCP one, gets no such
/// reason. The effect is unchanged (executable content asks already).
#[tokio::test]
async fn a_tool_change_names_the_program_sessions_may_run() {
    let k = kernel!();
    let tools = k.booted.paths.harness_view().join("tools");
    let message = |path: &std::path::Path| exposed_message(path);
    let mut submitted = Vec::new();
    for ops in [
        vec![
            put(
                "tools/notes/tool.toml",
                &tool_toml("notes", "command", "./bin/run", true),
            ),
            put_program("tools/notes/bin/run"),
        ],
        vec![
            put(
                "tools/notes/tool.toml",
                &tool_toml("notes", "command", "other", true),
            ),
            put_program("tools/notes/other"),
        ],
        vec![
            put(
                "tools/hidden/tool.toml",
                &tool_toml("hidden", "command", "run", false),
            ),
            put_program("tools/hidden/run"),
        ],
        vec![
            put(
                "tools/local/tool.toml",
                &tool_toml("local", "mcp_stdio", "server", true),
            ),
            put_program("tools/local/server"),
        ],
    ] {
        let (status, body) = k.submit(k.operator(), &k.body(None, &ops)).await;
        assert_eq!(status, 201, "{body}");
        submitted.push(body["change"].clone());
    }
    assert_eq!(
        exposed_programs(&submitted[0]),
        [message(&tools.join("notes/bin/run"))],
        "the resolved absolute path"
    );
    assert_eq!(
        exposed_programs(&submitted[1]),
        [message(&tools.join("notes/other"))],
        "argv[0] changed: the new path"
    );
    assert_eq!(
        exposed_programs(&submitted[2]),
        Vec::<String>::new(),
        "not exposed"
    );
    assert_eq!(
        exposed_programs(&submitted[3]),
        Vec::<String>::new(),
        "mcp_stdio"
    );
    assert_eq!(
        submitted[0]["decision"]["effect"], "ask",
        "the effect is unchanged"
    );
    let id = submitted[0]["id"].as_str().unwrap();
    let (_, preview) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{id}/preview"),
        "",
    )
    .await;
    assert!(
        preview["why"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "tool_program_exposed"
                && r["message"] == message(&tools.join("notes/bin/run"))),
        "{preview}"
    );
    k.booted.stop("test").await;
}

/// #402 review: per-tool host scoping is cooperative against other code in
/// the same account (a v0.2.0 residual), so the person approving reads the
/// real scope: a tool whose `requires.network` names hosts has them, and
/// the clause, in its `tool_program_exposed` message (decision and
/// preview); one without hosts has neither. A tool change carries no
/// `adds_egress` reason (it is executable content), so there is no other
/// text to add the clause to.
#[tokio::test]
async fn a_tool_with_hosts_states_their_shared_scope() {
    use andromeda_daemon::change_routes::SHARED_ACCOUNT_HOSTS;
    let k = kernel!();
    let tools = k.booted.paths.harness_view().join("tools");
    let with_hosts = format!(
        "{}[requires]\nnetwork = [\"api.example.com\", \".cdn.example.com\"]\n",
        tool_toml("fetch", "command", "./bin/run", true)
    );
    let mut changes = Vec::new();
    for ops in [
        vec![
            put("tools/fetch/tool.toml", &with_hosts),
            put_program("tools/fetch/bin/run"),
        ],
        vec![
            put(
                "tools/notes/tool.toml",
                &tool_toml("notes", "command", "./bin/run", true),
            ),
            put_program("tools/notes/bin/run"),
        ],
    ] {
        let (status, body) = k.submit(k.operator(), &k.body(None, &ops)).await;
        assert_eq!(status, 201, "{body}");
        changes.push(body["change"].clone());
    }
    let scoped = format!(
        "{}; its runs reach api.example.com, .cdn.example.com (requires.network), and {SHARED_ACCOUNT_HOSTS}",
        exposed_message(&tools.join("fetch/bin/run"))
    );
    assert_eq!(exposed_programs(&changes[0]), std::slice::from_ref(&scoped));
    assert_eq!(
        SHARED_ACCOUNT_HOSTS,
        "other code running in the session's account may also be able to reach these hosts",
        "the coordinator's wording"
    );
    assert_eq!(
        exposed_programs(&changes[1]),
        [exposed_message(&tools.join("notes/bin/run"))],
        "no hosts, no clause"
    );
    for change in &changes {
        assert!(
            !change["decision"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["code"] == "adds_egress"),
            "{change}"
        );
    }
    assert_eq!(
        changes[0]["classification"]["adds_egress"],
        json!([".cdn.example.com", "api.example.com"]),
        "{}",
        changes[0]
    );
    let id = changes[0]["id"].as_str().unwrap();
    let (_, preview) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/changes/{id}/preview"),
        "",
    )
    .await;
    assert!(
        preview["why"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["code"] == "tool_program_exposed" && r["message"] == scoped.as_str()),
        "{preview}"
    );
    k.booted.stop("test").await;
}

/// The `tool_program_exposed` message for `program`.
fn exposed_message(program: &std::path::Path) -> String {
    format!(
        "harness sessions will be able to run {} (a generation tool, T02 §4.5), even where the session's Exec template restricts programs",
        program.display()
    )
}

/// A kernel whose factory layer has an exposed command tool, `notes`
/// (`./bin/run`), so a change can touch its files without its manifest.
async fn kernel_with_tool() -> Option<Kernel> {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new()?;
    pin_posture(&f);
    let tool = f.dir.path().join("lib/defaults/harness/tools/notes");
    std::fs::create_dir_all(tool.join("bin")).unwrap();
    std::fs::write(
        tool.join("tool.toml"),
        tool_toml("notes", "command", "./bin/run", true),
    )
    .unwrap();
    std::fs::write(tool.join("bin/run"), "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(tool.join("bin/run"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let booted = f.boot().await.unwrap();
    let router = booted.control_router();
    Some(Kernel { f, booted, router })
}

/// #386 round 5: the approval detail is for a person approving. A change
/// T02 denies (here a session in `read_only` mode) records its own code as
/// its result, and carries no `tool_program_exposed`.
#[tokio::test]
async fn a_denied_tool_change_records_its_own_code() {
    let k = kernel!();
    let sessions = k.booted.session_service.as_ref().unwrap();
    let created = sessions
        .create(
            Principal::Harness,
            CreateSession {
                origin: SessionOrigin::Interactive,
                requested_mode: Some(andromeda_core::PermissionMode::ReadOnly),
                client_ref: None,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let SessionView::Full(view) = created.view else {
        panic!("corrupt")
    };
    let ops = [
        put(
            "tools/notes/tool.toml",
            &tool_toml("notes", "command", "./bin/run", true),
        ),
        put_program("tools/notes/bin/run"),
    ];
    let (status, body) = k.submit(k.harness(), &k.body(Some(view.id), &ops)).await;
    assert_eq!(status, 201, "{body}");
    let change = &body["change"];
    assert_eq!(change["state"], "rejected", "{body}");
    assert_eq!(change["decision"]["effect"], "deny");
    assert_eq!(change["result"]["code"], "mode_read_only", "{body}");
    assert_eq!(exposed_programs(change), Vec::<String>::new());
    k.booted.stop("test").await;
}

/// #386 round 6: a tool change the approval broker refuses to ask about
/// (here too many approvals waiting: `max_pending_approvals = 1`, one
/// change already waiting) is rejected with the broker's code as its
/// result, and its reasons carry no `tool_program_exposed`: there is no
/// person approving it (T02 §4.5), as for a change T02 denies.
#[tokio::test]
async fn a_refused_tool_change_carries_no_approval_detail() {
    let Some(f) = Fixture::new() else {
        return;
    };
    pin_posture(&f);
    let mut config = std::fs::read_to_string(&f.config).unwrap();
    config.push_str("[limits]\nmax_pending_approvals = 1\n");
    std::fs::write(&f.config, config).unwrap();
    let booted = f.boot().await.unwrap();
    let router = booted.control_router();
    let k = Kernel { f, booted, router };
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put(SERVICE, WEB)]))
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["change"]["state"], "awaiting_approval", "{body}");
    let ops = [
        put(
            "tools/notes/tool.toml",
            &tool_toml("notes", "command", "./bin/run", true),
        ),
        put_program("tools/notes/bin/run"),
    ];
    let (status, body) = k.submit(k.operator(), &k.body(None, &ops)).await;
    assert_eq!(status, 201, "{body}");
    let change = &body["change"];
    assert_eq!(change["state"], "rejected", "{body}");
    assert_eq!(change["decision"]["effect"], "ask");
    assert_eq!(change["result"]["code"], "too_many_pending", "{body}");
    assert_eq!(exposed_programs(change), Vec::<String>::new(), "{body}");
    k.booted.stop("test").await;
}

/// #386 round 5: changing an exposed tool counts, not only its manifest: a
/// change that puts anything under `tools/notes/` (its program, a file
/// beside it) names the program, from the base generation's manifest.
#[tokio::test]
async fn a_change_to_an_exposed_tools_files_names_its_program() {
    let Some(k) = kernel_with_tool().await else {
        return;
    };
    let program = k.booted.paths.harness_view().join("tools/notes/bin/run");
    for ops in [
        vec![put_program("tools/notes/bin/run")],
        vec![put("tools/notes/README", "notes\n")],
    ] {
        let (status, body) = k.submit(k.operator(), &k.body(None, &ops)).await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(
            exposed_programs(&body["change"]),
            [exposed_message(&program)],
            "{ops:?}"
        );
    }
    k.booted.stop("test").await;
}

/// ADR 0007: a manifest that cannot be read while judging does not drop the
/// approval detail silently; the judgement fails (`policy_unavailable`).
#[tokio::test]
async fn a_tool_manifest_that_cannot_be_read_fails_the_judgement() {
    let Some(k) = kernel_with_tool().await else {
        return;
    };
    let judge = KernelJudge {
        sessions: k.booted.session_service.clone().unwrap(),
        context: std::sync::Arc::clone(&k.booted.context),
        store: k.booted.changes.store.clone(),
        layout: k.booted.changes.layout.clone(),
    };
    let proposal = |ops: &[Value]| {
        let request: ChangeRequest = serde_json::from_str(&k.body(None, ops)).unwrap();
        propose(
            &k.booted.changes.store,
            &k.booted.changes.layout,
            &request,
            Submitter::Operator,
        )
        .unwrap()
    };
    // The proposal's own manifest gone from the object store.
    let own = proposal(&[
        put(
            "tools/fresh/tool.toml",
            &tool_toml("fresh", "command", "run", true),
        ),
        put_program("tools/fresh/run"),
    ]);
    let manifest = own
        .operations
        .iter()
        .find_map(|op| match op {
            andromeda_harness::change::Operation::Put { path, sha256, .. }
                if path == "tools/fresh/tool.toml" =>
            {
                Some(sha256.clone())
            }
            _ => None,
        })
        .unwrap();
    std::fs::remove_file(k.booted.changes.store.objects().path(&manifest)).unwrap();
    let failed = judge.judge(ChangeId::new(), &own, &passed()).await;
    assert!(failed.is_err(), "{failed:?}");
    // The base generation's manifest unreadable (its view's copy broken).
    let program_only = proposal(&[put_program("tools/notes/bin/run")]);
    let view_manifest = k.booted.paths.harness_view().join("tools/notes/tool.toml");
    let _ = std::process::Command::new("chmod")
        .arg("u+w")
        .arg(view_manifest.parent().unwrap())
        .arg(&view_manifest)
        .status();
    std::fs::write(&view_manifest, "not toml [").unwrap();
    let failed = judge.judge(ChangeId::new(), &program_only, &passed()).await;
    assert!(failed.is_err(), "{failed:?}");
    let (status, body) = k
        .submit(
            k.operator(),
            &k.body(None, &[put_program("tools/notes/bin/run")]),
        )
        .await;
    assert_eq!(status, 503, "{body}");
    let recorded = k.booted.changes.service.list(None);
    let rejected = recorded
        .iter()
        .find(|r| r.state == ChangeState::Rejected)
        .expect("the change is recorded, rejected");
    assert_eq!(
        rejected.result.as_ref().unwrap()["code"],
        "policy_unavailable",
        "{rejected:?}"
    );
    k.booted.stop("test").await;
}

/// 00 §8: a judged tool change carrying `tool_program_exposed`, as the
/// wire shows it (the volume's path written `<home>`).
#[tokio::test]
async fn a_judged_tool_change_is_golden() {
    let k = kernel!();
    let (_, submitted) = k
        .submit(
            k.operator(),
            &k.body(
                None,
                &[
                    put(
                        "tools/notes/tool.toml",
                        &tool_toml("notes", "command", "./bin/run", true),
                    ),
                    put_program("tools/notes/bin/run"),
                ],
            ),
        )
        .await;
    let change = &submitted["change"];
    let mut names = vec![
        ("<change>", change["id"].as_str().unwrap().to_owned()),
        ("<digest>", change["digest"].as_str().unwrap().to_owned()),
    ];
    for (n, op) in change["operations"].as_array().unwrap().iter().enumerate() {
        names.push((
            ["<sha256-0>", "<sha256-1>"][n],
            op["sha256"].as_str().unwrap().to_owned(),
        ));
    }
    if let Some(approval) = change["decision"]["approval"].as_str() {
        names.push(("<approval>", approval.to_owned()));
    }
    let home = k.booted.paths.home().display().to_string();
    let text = serde_json::to_string(&normalized(submitted.clone(), &names))
        .unwrap()
        .replace(&home, "<home>");
    golden("change_tool.json", &serde_json::from_str(&text).unwrap());
    k.booted.stop("test").await;
}

/// Release item 35: a client holding only what is served computes the
/// digest an approval binds to. `GET /v2/changes/{id}` and the change
/// item's details (`GET /v2/approvals/{id}`), read as
/// `andromeda_harness::change::DigestInput` (every other field ignored),
/// give the served digest, which is the item's.
#[tokio::test]
async fn the_digest_is_computed_from_what_is_served() {
    let k = kernel!();
    let session = k.session().await;
    let (_, submitted) = k
        .submit(
            k.harness(),
            &k.body(Some(session), &[put(SERVICE, WEB), put(SCHEDULE, BEAT)]),
        )
        .await;
    let id = submitted["change"]["id"].as_str().unwrap().to_owned();
    let (status, served) = call(
        &k.router,
        k.operator(),
        "GET",
        &format!("/v2/changes/{id}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{served}");
    let change = &served["change"];
    let digest = |v: &Value| {
        serde_json::from_value::<andromeda_harness::change::DigestInput>(v.clone())
            .unwrap()
            .digest()
            .to_string()
    };
    assert_eq!(digest(change), change["digest"].as_str().unwrap());
    let approval = change["decision"]["approval"].as_str().unwrap();
    let (status, item) = call(
        &k.router,
        k.operator(),
        "GET",
        &format!("/v2/approvals/{approval}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{item}");
    let item = &item["approval"];
    assert_eq!(digest(&item["details"]), change["digest"].as_str().unwrap());
    assert_eq!(item["digest"], change["digest"]);
    k.booted.stop("test").await;
}

/// A kernel whose operator decides here (the calls carry no PID for the
/// origin check, F04 §6.2), with an applier in. Nothing follows the broker
/// periodically: `serve` is not running, so no 30-second follow either.
async fn deciding_kernel() -> Option<Kernel> {
    let f = Fixture::new()?;
    pin_posture(&f);
    let mut booted = f.boot().await.unwrap();
    booted.origin_check = |_, _, _| None;
    booted.applier.set(std::sync::Arc::new(Activates));
    let router = booted.control_router();
    Some(Kernel { f, booted, router })
}

impl Kernel {
    /// An operator's change that asks a person: its id, digest and item.
    async fn asking(&self) -> (String, Value, String) {
        let (status, body) = self
            .submit(self.operator(), &self.body(None, &[put(SERVICE, WEB)]))
            .await;
        assert_eq!(status, 201, "{body}");
        let change = &body["change"];
        assert_eq!(change["state"], "awaiting_approval", "{body}");
        (
            change["id"].as_str().unwrap().to_owned(),
            change["digest"].clone(),
            change["decision"]["approval"].as_str().unwrap().to_owned(),
        )
    }

    async fn decide(&self, approval: &str, decision: &str) {
        let digest = self
            .booted
            .approvals
            .get(approval.parse().unwrap())
            .unwrap()
            .digest;
        let (status, answer) = call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/approvals/{approval}/decide"),
            &json!({"decision": decision, "digest": digest, "surface": "cli"}).to_string(),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
    }

    async fn state(&self, id: &str) -> Value {
        let (status, body) = call(
            &self.router,
            self.operator(),
            "GET",
            &format!("/v2/changes/{id}"),
            "",
        )
        .await;
        assert_eq!(status, 200, "{body}");
        body["change"].clone()
    }

    async fn apply(&self, id: &str, digest: &Value) -> (u16, Value) {
        call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/changes/{id}/apply"),
            &json!({"expected_digest": digest}).to_string(),
        )
        .await
    }
}

/// #409 review: approve, then apply at once. The decision moves its
/// change before `decide` answers (the broker's follower), with no wait
/// and no periodic follow: it reads `approved`, and the apply is 200.
#[tokio::test]
async fn an_approved_change_applies_at_once() {
    let Some(k) = deciding_kernel().await else {
        return;
    };
    let (id, digest, approval) = k.asking().await;
    k.decide(&approval, "approve").await;
    assert_eq!(k.state(&id).await["state"], "approved");
    let (status, answer) = k.apply(&id, &digest).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["change"]["state"], "applied");
    k.booted.stop("test").await;
}

/// Deny, then apply at once: the change is already `rejected` (denied),
/// and the apply is refused as finished (409 `revision_conflict`), not
/// 422 `approval_required` as if no one had decided.
#[tokio::test]
async fn a_denied_change_is_refused_at_once() {
    let Some(k) = deciding_kernel().await else {
        return;
    };
    let (id, digest, approval) = k.asking().await;
    k.decide(&approval, "deny").await;
    let change = k.state(&id).await;
    assert_eq!(change["state"], "rejected", "{change}");
    assert_eq!(change["result"]["code"], "approval_not_granted");
    assert_eq!(change["result"]["state"], "denied");
    let (status, answer) = k.apply(&id, &digest).await;
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["error"], "revision_conflict");
    k.booted.stop("test").await;
}

/// A session's close cancels its items (F04 §5.2) and moves their changes
/// before the close returns: the harness's change in it reads `rejected`
/// (its item `cancelled`) at once, not at the next periodic follow.
#[tokio::test]
async fn a_closed_sessions_change_is_rejected_at_once() {
    let k = kernel!();
    let session = k.session().await;
    let (status, body) = k
        .submit(k.harness(), &k.body(Some(session), &[put(SERVICE, WEB)]))
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["change"]["state"], "awaiting_approval", "{body}");
    let id = body["change"]["id"].as_str().unwrap().to_owned();
    k.booted
        .session_service
        .as_ref()
        .unwrap()
        .close(Principal::Harness, session, None, Utc::now())
        .await
        .unwrap();
    let change = k.state(&id).await;
    assert_eq!(change["state"], "rejected", "{change}");
    assert_eq!(change["result"]["state"], "cancelled");
    k.booted.stop("test").await;
}

/// A harness's change T02 allowed has no item a closed session would
/// cancel: the booted kernel ends it all the same, at the start for a
/// session that is not open any more, and as the session closes. (No
/// template allows a harness's change under the pinned posture, so two
/// asked-about records are made allowed ones between the starts.)
#[tokio::test]
async fn a_closed_sessions_allowed_change_is_rejected_too() {
    let k = kernel!();
    let session = k.session().await;
    let mut ids = Vec::new();
    for name in ["beat", "other"] {
        let text = BEAT.replace("\"beat\"", &format!("\"{name}\""));
        let ops = [put(&format!("schedules/{name}.toml"), &text)];
        let (status, body) = k.submit(k.harness(), &k.body(Some(session), &ops)).await;
        assert_eq!(status, 201, "{body}");
        ids.push(body["change"]["id"].as_str().unwrap().to_owned());
    }
    let changes = k.booted.paths.changes_dir();
    let Kernel { f, booted, .. } = k;
    booted.stop("test").await;
    for (id, session) in ids.iter().zip([session, SessionId::new()]) {
        let path = changes.join(id).join("change.json");
        let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record["state"] = json!("approved");
        record["decision"] = json!({"effect": "allow", "approval": null, "reasons": []});
        record["proposal"]["session"] = json!(session);
        std::fs::write(&path, record.to_string()).unwrap();
    }

    let booted = f.boot().await.unwrap();
    let service = booted.changes.service.clone();
    let shown = |id: &str| {
        let record = service.get(id.parse().unwrap()).unwrap();
        let code = record.result.map(|r| r["code"].clone());
        (record.state.as_str(), code)
    };
    let ended = ("rejected", Some(json!("session_closed")));
    assert_eq!(shown(&ids[0]), ("approved", None), "its session is open");
    assert_eq!(shown(&ids[1]), ended);
    booted
        .session_service
        .as_ref()
        .unwrap()
        .close(Principal::Harness, session, None, Utc::now())
        .await
        .unwrap();
    assert_eq!(shown(&ids[0]), ended);
    booted.stop("test").await;
}

/// #426 review: an item that expires (24 hours for a change's, F04 §3.5)
/// moves its change as the broker expires it: after the kernel's
/// maintenance round past that time, the change reads `rejected`
/// (`expired`) with no periodic follow.
#[tokio::test]
async fn an_expired_item_rejects_its_change_at_once() {
    let k = kernel!();
    let (id, _, _) = k.asking().await;
    k.booted
        .maintain(Utc::now() + chrono::TimeDelta::hours(25))
        .await;
    let change = k.state(&id).await;
    assert_eq!(change["state"], "rejected", "{change}");
    assert_eq!(change["result"]["state"], "expired");
    k.booted.stop("test").await;
}

/// `[approvals] change_ttl_seconds` of the deployment file (F04 §3.5)
/// reaches the broker: with 600, an item nobody decided is over after ten
/// minutes, not after the default's day.
#[tokio::test]
async fn the_deployment_file_sets_how_long_a_changes_item_waits() {
    let Some(f) = Fixture::new() else { return };
    pin_posture(&f);
    let mut config = std::fs::read_to_string(&f.config).unwrap();
    config.push_str("[approvals]\nchange_ttl_seconds = 600\n");
    std::fs::write(&f.config, config).unwrap();
    let booted = f.boot().await.unwrap();
    let router = booted.control_router();
    let k = Kernel { f, booted, router };
    let (id, _, _) = k.asking().await;
    let after = |minutes| Utc::now() + chrono::TimeDelta::minutes(minutes);
    k.booted.maintain(after(9)).await;
    assert_eq!(k.state(&id).await["state"], "awaiting_approval");
    k.booted.maintain(after(11)).await;
    let change = k.state(&id).await;
    assert_eq!(change["state"], "rejected", "{change}");
    assert_eq!(change["result"]["state"], "expired");
    k.booted.stop("test").await;
}

/// An operator's `POST /v2/approvals/{id}/cancel` moves the change before
/// it answers: `rejected` (`cancelled`).
#[tokio::test]
async fn a_cancelled_item_rejects_its_change_at_once() {
    let k = kernel!();
    let (id, _, approval) = k.asking().await;
    let (status, answer) = call(
        &k.router,
        k.operator(),
        "POST",
        &format!("/v2/approvals/{approval}/cancel"),
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let change = k.state(&id).await;
    assert_eq!(change["state"], "rejected", "{change}");
    assert_eq!(change["result"]["state"], "cancelled");
    k.booted.stop("test").await;
}

/// `cancel_stale` (what a close missed: the items of sessions no longer
/// open) moves their changes too.
#[tokio::test]
async fn a_stale_item_rejects_its_change_at_once() {
    let k = kernel!();
    let session = k.session().await;
    let (_, body) = k
        .submit(k.harness(), &k.body(Some(session), &[put(SERVICE, WEB)]))
        .await;
    assert_eq!(body["change"]["state"], "awaiting_approval", "{body}");
    let id = body["change"]["id"].as_str().unwrap().to_owned();
    let snap = k.booted.context.snapshot();
    let cancelled = k
        .booted
        .approvals
        .cancel_stale(|_| false, snap.generation, &snap.posture_digest, Utc::now())
        .await
        .unwrap();
    assert_eq!(cancelled.len(), 1);
    let change = k.state(&id).await;
    assert_eq!(change["state"], "rejected", "{change}");
    assert_eq!(change["result"]["state"], "cancelled");
    k.booted.stop("test").await;
}

/// The `change.refused` records, oldest first, as the operator reads them.
async fn refusals(k: &Kernel) -> Vec<Value> {
    let (status, body) = call(
        &k.router,
        k.operator(),
        "GET",
        "/v2/audit?kind=change.refused&after_seq=0&limit=1000",
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body["records"].as_array().unwrap().clone()
}

/// Release item 53: a Ring 0 proposal from a tainted harness session is
/// refused (403 `ring0_immutable`) and leaves exactly one
/// `change.refused`, written before the answer: the harness's principal
/// and session, no call (none reaches the route), and in `data` who
/// proposed, the session, its taint, the code as a plain string, the
/// ring, the true count and the path. Nothing else: no content, no digest.
#[tokio::test]
async fn a_ring0_proposal_from_a_tainted_session_is_refused_and_audited() {
    let k = kernel!();
    let session = k.session().await;
    k.booted
        .session_service
        .as_ref()
        .unwrap()
        .taint(
            Principal::Harness,
            session,
            vec![TaintInput {
                kind: TaintKind::Web,
                reference: "https://example.com/".into(),
                call: None,
            }],
            Utc::now(),
        )
        .await
        .unwrap();
    let op = json!({"op": "put", "domain": "lisa", "path": "config.env", "mode": "0644",
                    "content_b64": b64(b"A=1\n")});
    let (status, body) = k.submit(k.harness(), &k.body(Some(session), &[op])).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("ring0_immutable")),
        "{body}"
    );
    let records = refusals(&k).await;
    assert_eq!(records.len(), 1, "exactly one: {records:?}");
    let record = &records[0];
    assert_eq!(record["principal"], "harness");
    assert_eq!(record["session"], json!(session));
    assert_eq!(record["call"], Value::Null, "no call ID reaches the route");
    assert_eq!(
        record["data"],
        json!({"proposer": "harness", "session": session, "tainted": true,
               "code": "ring0_immutable", "paths_count": 1, "ring": "ring0",
               "paths": ["lisa:config.env"]}),
        "{record}"
    );
    assert!(
        !record.to_string().contains(&b64(b"A=1\n")),
        "no content: {record}"
    );
    k.booted.stop("test").await;
}

/// Release item 53: every refusal of a parsed proposal is audited, each
/// once, with its own code: a path that is not one (`path_invalid`), a
/// mode T08-5 refuses (`invalid_change`), a stale base
/// (`generation_conflict`), and a harness naming a session that is not
/// its own (`forbidden`, with no session recorded: the ID is the
/// requester's). An operator's are untainted with no session.
#[tokio::test]
async fn each_refusal_of_a_parsed_proposal_is_audited() {
    let k = kernel!();
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put("../x", "a")]))
        .await;
    assert_eq!(
        (status, body["details"]["reason"].as_str()),
        (422, Some("path_invalid")),
        "{body}"
    );
    let mut mode = put(SCHEDULE, BEAT);
    mode["mode"] = json!("0700");
    let (status, body) = k.submit(k.operator(), &k.body(None, &[mode])).await;
    assert_eq!(
        (status, body["details"]["reason"].as_str()),
        (422, Some("invalid_change")),
        "{body}"
    );
    let mut stale: Value = serde_json::from_str(&k.body(None, &[put(SCHEDULE, BEAT)])).unwrap();
    stale["base_generation"] = json!(k.generation() + 5);
    let (status, body) = k.submit(k.operator(), &stale.to_string()).await;
    assert_eq!(status, 409, "{body}");
    let stranger = SessionId::new();
    let (status, body) = k
        .submit(k.harness(), &k.body(Some(stranger), &[put(SCHEDULE, BEAT)]))
        .await;
    assert_eq!(status, 403, "{body}");
    let records = refusals(&k).await;
    let seen: Vec<(Value, Value, Value, Value, Value)> = records
        .iter()
        .map(|r| {
            (
                r["data"]["code"].clone(),
                r["data"]["proposer"].clone(),
                r["data"]["tainted"].clone(),
                r["session"].clone(),
                r["data"]["ring"].clone(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                json!("path_invalid"),
                json!("operator"),
                json!(false),
                Value::Null,
                Value::Null
            ),
            (
                json!("invalid_change"),
                json!("operator"),
                json!(false),
                Value::Null,
                Value::Null
            ),
            (
                json!("generation_conflict"),
                json!("operator"),
                json!(false),
                Value::Null,
                Value::Null
            ),
            (
                json!("forbidden"),
                json!("harness"),
                Value::Null,
                Value::Null,
                Value::Null
            ),
        ],
        "{records:?}"
    );
    assert_eq!(records[0]["data"]["paths"], json!(["andromeda:../x"]));
    assert_eq!(
        records[3]["data"]["session"],
        Value::Null,
        "never the requester's ID"
    );
    k.booted.stop("test").await;
}

/// Audit first (release item 53): a refusal the audit log will not take is
/// answered 503 `storage_unavailable`, never the refusal.
#[tokio::test]
async fn a_refusal_the_audit_log_refuses_is_503() {
    let k = kernel!();
    k.booted
        .writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let op = json!({"op": "put", "domain": "lisa", "path": "config.env", "mode": "0644",
                    "content_b64": b64(b"A=1\n")});
    let (status, body) = k.submit(k.operator(), &k.body(None, &[op])).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (503, Some("storage_unavailable")),
        "never the 403 unaudited: {body}"
    );
    k.booted.stop("test").await;
}

/// The coordinator's decision (release item 53): a body that is not a
/// change request, or is over the body limit, is refused 400 and not
/// audited: there is no proposal to describe.
#[tokio::test]
async fn a_body_that_does_not_parse_is_not_audited() {
    let k = kernel!();
    let unknown = json!({"base_generation": k.generation(), "title": "t", "extra": 1}).to_string();
    let huge = format!("{{\"title\":\"{}\"}}", "x".repeat(9 * 1024 * 1024));
    for body in ["not json", unknown.as_str(), huge.as_str()] {
        let (status, answer) = k.submit(k.operator(), body).await;
        assert_eq!(status, 400, "{answer}");
    }
    assert!(refusals(&k).await.is_empty(), "nothing audited");
    k.booted.stop("test").await;
}

/// The listed paths (release item 53): at most 8, the refused one first,
/// with `paths_count` the true number; control characters escaped; each
/// at most 256 characters, a longer one ending in `…`.
#[tokio::test]
async fn the_listed_paths_are_capped_and_escaped() {
    let k = kernel!();
    let mut ops: Vec<Value> = (0..9)
        .map(|n| put(&format!("schedules/s{n}.toml"), BEAT))
        .collect();
    ops.push(
        json!({"op": "put", "domain": "lisa", "path": "config.env", "mode": "0644",
                    "content_b64": b64(b"A=1\n")}),
    );
    let (status, body) = k.submit(k.operator(), &k.body(None, &ops)).await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put("a\u{1}b\nc.toml", "x")]))
        .await;
    assert_eq!(status, 422, "{body}");
    let long = "z".repeat(300);
    let (status, body) = k
        .submit(k.operator(), &k.body(None, &[put(&long, "x")]))
        .await;
    assert_eq!(status, 422, "{body}");
    let records = refusals(&k).await;
    assert_eq!(records.len(), 3, "{records:?}");
    let capped = &records[0]["data"];
    assert_eq!(capped["paths_count"], 10);
    let paths = capped["paths"].as_array().unwrap();
    assert_eq!(paths.len(), 8);
    assert_eq!(paths[0], "lisa:config.env", "the refused path first");
    assert_eq!(paths[1], "andromeda:schedules/s0.toml");
    let escaped = records[1]["data"]["paths"][0].as_str().unwrap();
    assert_eq!(escaped, "andromeda:a\\u{1}b\\nc.toml");
    assert!(!escaped.chars().any(char::is_control), "{escaped}");
    let long_listed = records[2]["data"]["paths"][0].as_str().unwrap();
    assert_eq!(long_listed.chars().count(), 256, "{long_listed}");
    assert!(long_listed.ends_with('…'));
    assert!(long_listed.starts_with("andromeda:zzz"));
    k.booted.stop("test").await;
}

/// T03 §4.4.4: the viewer arm's data keys for `change.refused` are
/// `code`, `ring`, `tainted` and `paths_count`: never the paths, the
/// session or the proposer in `data`; no summary. (The record's top-level
/// fields are the viewer's as for every record.)
#[tokio::test]
async fn the_viewer_sees_only_the_four_data_keys_of_a_refusal() {
    let k = kernel!();
    let session = k.session().await;
    let op = json!({"op": "put", "domain": "lisa", "path": "config.env", "mode": "0644",
                    "content_b64": b64(b"A=1\n")});
    let (status, _) = k.submit(k.harness(), &k.body(Some(session), &[op])).await;
    assert_eq!(status, 403);
    let (status, body) = call(
        &k.booted.viewer_router(),
        k.operator(),
        "GET",
        "/v2/audit?kind=change.refused",
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let records = body["records"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{body}");
    assert_eq!(
        records[0]["data"],
        json!({"code": "ring0_immutable", "ring": "ring0", "tainted": false, "paths_count": 1}),
        "{body}"
    );
    assert_eq!(records[0]["summary"], Value::Null);
    assert!(!body.to_string().contains("config.env"), "{body}");
    k.booted.stop("test").await;
}

/// #484 review: the refusal classes without a test of their own, each
/// audited once with its code: a `rollback_to` naming no generation (404,
/// the target in the record's `generation`, no paths), a proposal with
/// both `operations` and `rollback_to` (400 from T08-5: a parsed request,
/// so audited), a harness naming no session and an operator naming one
/// (400 each, no session recorded).
#[tokio::test]
async fn the_other_refusal_classes_are_audited_too() {
    let k = kernel!();
    let mut rollback: Value = serde_json::from_str(&k.body(None, &[])).unwrap();
    rollback.as_object_mut().unwrap().remove("operations");
    rollback["rollback_to"] = json!(99);
    let (status, body) = k.submit(k.operator(), &rollback.to_string()).await;
    assert_eq!(status, 404, "{body}");
    let mut both: Value = serde_json::from_str(&k.body(None, &[put(SCHEDULE, BEAT)])).unwrap();
    both["rollback_to"] = json!(k.generation());
    let (status, body) = k.submit(k.operator(), &both.to_string()).await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = k
        .submit(k.harness(), &k.body(None, &[put(SCHEDULE, BEAT)]))
        .await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = k
        .submit(
            k.operator(),
            &k.body(Some(SessionId::new()), &[put(SCHEDULE, BEAT)]),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    let records = refusals(&k).await;
    let seen: Vec<(Value, Value, Value, Value)> = records
        .iter()
        .map(|r| {
            (
                r["data"]["code"].clone(),
                r["data"]["proposer"].clone(),
                r["generation"].clone(),
                r["data"]["paths_count"].clone(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (json!("not_found"), json!("operator"), json!(99), json!(0)),
            // It named a `rollback_to` too: that is its `generation`.
            (
                json!("bad_request"),
                json!("operator"),
                json!(k.generation()),
                json!(1)
            ),
            (
                json!("bad_request"),
                json!("harness"),
                Value::Null,
                json!(1)
            ),
            (
                json!("bad_request"),
                json!("operator"),
                Value::Null,
                json!(1)
            ),
        ],
        "{records:?}"
    );
    assert!(
        records.iter().all(|r| r["session"].is_null()),
        "{records:?}"
    );
    k.booted.stop("test").await;
}

/// #484 review: the refused path is found by its domain and its path. The
/// same path in both domains, the Andromeda one first and accepted, the
/// LISA one refused: the LISA one is listed first.
#[tokio::test]
async fn the_refused_path_is_matched_with_its_domain() {
    let k = kernel!();
    let ops = [
        put("tools/t/run", "x"),
        json!({"op": "put", "domain": "lisa", "path": "tools/t/run", "mode": "0644",
               "content_b64": b64(b"x")}),
    ];
    let (status, body) = k.submit(k.operator(), &k.body(None, &ops)).await;
    assert_eq!(status, 422, "{body}");
    let records = refusals(&k).await;
    assert_eq!(
        records[0]["data"]["paths"],
        json!(["lisa:tools/t/run", "andromeda:tools/t/run"]),
        "{records:?}"
    );
    let (status, body) = k
        .submit(
            k.operator(),
            &k.body(None, &[put("x\u{202e}y\\z.toml", "x")]),
        )
        .await;
    assert_eq!(status, 422, "{body}");
    let records = refusals(&k).await;
    assert_eq!(
        records[1]["data"]["paths"],
        json!(["andromeda:x\\u{202e}y\\\\z.toml"]),
        "{records:?}"
    );
    // The marks, zero-width characters and a tag character, which hide
    // text without reordering it: escaped too (andromeda_core's shared set).
    let (status, body) = k
        .submit(
            k.operator(),
            &k.body(
                None,
                &[put(
                    "a\u{200e}b\u{200f}c\u{61c}d\u{200b}\u{200c}\u{200d}e\u{feff}f\u{e0041}g.toml",
                    "x",
                )],
            ),
        )
        .await;
    assert_eq!(status, 422, "{body}");
    let records = refusals(&k).await;
    assert_eq!(
        records[2]["data"]["paths"],
        json!([
            "andromeda:a\\u{200e}b\\u{200f}c\\u{61c}d\\u{200b}\\u{200c}\\u{200d}e\\u{feff}f\\u{e0041}g.toml"
        ]),
        "{records:?}"
    );
    k.booted.stop("test").await;
}
