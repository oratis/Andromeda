#![cfg(unix)]
//! `GET /v2/models/providers`, `GET /v2/models/routes` and `POST
//! /v2/models/probe` (T05 §4.11.1–§4.11.3) as `andromedad` routes them:
//! through the booted kernel's control router (and the host and viewer
//! listeners' routers), so the endpoint table, the access layer and the
//! handlers are all in the path. The views and the prober themselves are
//! T05's, tested in `andromeda-gateway`; here: who gets an answer, its
//! shape, that it is this generation's, and the probe's answers.

#[macro_use]
mod support;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use andromeda_core::GenerationId;
use andromeda_daemon::peer::ListenerKind;
use serde_json::Value;
use support::{Fixture, call};

/// Generation 1's routes (the factory's `models/` layer): the default
/// model on anthropic, the mock's models allowed.
const ROUTES: &str = "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-smoke\" }\n\
                      [[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-*\"]\n";

/// The probe test's routes: the default model on openai (the mock lists
/// `GET /v1/models` as the `OpenAI` family on any host but the real ones).
const OPENAI_ROUTES: &str = "schema = 1\n[routes]\nchat = { provider = \"openai\", model = \"gpt-mock-smoke\" }\n\
                             [[allow]]\nprovider = \"openai\"\nmodels = [\"gpt-mock-*\"]\n";

fn factory_routes(f: &Fixture, routes: &str) {
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("routes.toml"), routes).unwrap();
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

fn set<'a>(names: &[&'a str]) -> BTreeSet<&'a str> {
    names.iter().copied().collect()
}

fn provider<'a>(view: &'a Value, id: &str) -> &'a Value {
    view["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .unwrap_or_else(|| panic!("no provider {id}: {view}"))
}

fn warned(routes: &Value, code: &str) -> bool {
    routes["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == code)
}

async fn put_key(router: &axum::Router, operator: u32, name: &str, value: &str) {
    let body = format!("{{\"value\":\"{value}\",\"source\":\"stdin\"}}");
    let (status, reply) = call(
        router,
        operator,
        "PUT",
        &format!("/v2/secrets/{name}"),
        &body,
    )
    .await;
    assert!(status == 200 || status == 201, "{status}: {reply}");
}

/// T05 §4.11.1–§4.11.2, 00 §4.3: both reads answer the harness, the
/// operator and the host with T05's shapes, for generation 1 and the keys
/// stored now (`secret_present`, and `secret_missing` among the routes'
/// warnings until the key is stored). The kernel account and the tool get
/// 403; so does the viewer, which the table lists but which has no
/// redactor for these rows (00 §4.3's viewer exception).
#[tokio::test]
async fn the_model_reads_answer_their_readers_with_t05s_shapes() {
    let f = fixture!();
    factory_routes(&f, ROUTES);
    let kernel = f.boot().await.unwrap();
    let control = kernel.control_router();
    let host = kernel.router_on(ListenerKind::Host);
    let (operator, harness, tool, account) = (f.me + 3, f.me + 1, f.me + 2, f.me);
    for path in ["/v2/models/providers", "/v2/models/routes"] {
        for (router, uid) in [(&control, operator), (&control, harness), (&host, operator)] {
            let (status, body) = call(router, uid, "GET", path, "").await;
            assert_eq!(status, 200, "{path} {uid}: {body}");
            assert_eq!(body["generation"], 1, "{body}");
        }
        for uid in [account, tool] {
            let (status, body) = call(&control, uid, "GET", path, "").await;
            assert_eq!(status, 403, "{path} {uid}: {body}");
            assert_eq!(body["error"], "forbidden");
        }
        let viewer = kernel.router_on(ListenerKind::Viewer);
        let (status, body) = call(&viewer, operator, "GET", path, "").await;
        assert_eq!(status, 403, "{path}: {body}");
        assert_eq!(
            body["message"],
            "this endpoint has no view for the viewer principal"
        );
    }
    let (_, providers) = call(&control, operator, "GET", "/v2/models/providers", "").await;
    assert_eq!(
        keys(&providers),
        set(&["generation", "pricing_enabled", "providers", "degraded"])
    );
    assert_eq!(providers["degraded"], Value::Null);
    let anthropic = provider(&providers, "anthropic");
    assert_eq!(
        keys(anthropic),
        set(&[
            "id",
            "display_name",
            "family",
            "source",
            "overridden",
            "enabled",
            "gateway_path",
            "base_url",
            "network",
            "secret",
            "secret_present",
            "models",
            "suggested",
            "last_probe",
        ])
    );
    assert_eq!(anthropic["secret"], "anthropic_api_key");
    assert_eq!(anthropic["secret_present"], false);
    assert_eq!(anthropic["last_probe"], Value::Null);
    let (_, routes) = call(&control, harness, "GET", "/v2/models/routes", "").await;
    assert_eq!(
        keys(&routes),
        set(&[
            "generation",
            "routes",
            "fallback",
            "allow",
            "model_grants",
            "lisa_env",
            "lisa_env_digest",
            "warnings",
        ])
    );
    let chat = routes["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["purpose"] == "chat")
        .unwrap();
    assert_eq!(
        (&chat["provider"], &chat["model"], &chat["inherited"]),
        (
            &Value::from("anthropic"),
            &Value::from("claude-mock-smoke"),
            &Value::from(false)
        )
    );
    assert!(warned(&routes, "secret_missing"), "{routes}");
    // The key stored now counts, not the one at step 10.
    let value = "sk-ant-models-api-test-key";
    put_key(&control, operator, "anthropic_api_key", value).await;
    let (_, providers) = call(&control, operator, "GET", "/v2/models/providers", "").await;
    assert_eq!(provider(&providers, "anthropic")["secret_present"], true);
    let (_, routes) = call(&control, operator, "GET", "/v2/models/routes", "").await;
    assert!(!warned(&routes, "secret_missing"), "{routes}");
    for view in [&providers, &routes] {
        assert!(!view.to_string().contains(value), "no key in {view}");
    }
}

/// T05 §4.11.1–§4.11.2: the reads show the models the gateway took last
/// (here a `reload.gateway` of routes with another default model) under
/// the generation the kernel context names, which moves on its own (#453
/// review: an activation that leaves the models alone still moves it;
/// `tests/applier.rs` drives that through a real activation).
#[tokio::test]
async fn the_model_reads_follow_a_reload_and_the_generation_in_force() {
    use andromeda_runtime::sessions::KernelContext as _;
    let f = fixture!();
    factory_routes(&f, ROUTES);
    let kernel = f.boot().await.unwrap();
    let control = kernel.control_router();
    let operator = f.me + 3;
    let view = f.home().join("harness/models/routes.toml");
    let _ = fs::set_permissions(&view, fs::Permissions::from_mode(0o600));
    fs::write(
        &view,
        ROUTES.replace("claude-mock-smoke", "claude-mock-other"),
    )
    .unwrap();
    kernel.model_gateway.ports().reload(&kernel.paths).unwrap();
    let (status, routes) = call(&control, operator, "GET", "/v2/models/routes", "").await;
    assert_eq!(status, 200, "{routes}");
    assert!(
        routes["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["purpose"] == "chat" && r["model"] == "claude-mock-other"),
        "{routes}"
    );
    assert_eq!(
        routes["generation"],
        kernel.context.snapshot().generation.get()
    );
    kernel
        .context
        .set_generation(GenerationId::new(2).unwrap(), None);
    for path in ["/v2/models/providers", "/v2/models/routes"] {
        let (_, view) = call(&control, operator, "GET", path, "").await;
        assert_eq!(view["generation"], 2, "{path}: {view}");
    }
}

/// The mock upstream (TLS, trusted through `[gateway] ca_bundle`) as
/// openai, on a local network; `key` is the one it accepts.
async fn mock_openai(f: &Fixture, key: &str) -> Arc<andromeda_mock_upstream::Mock> {
    use andromeda_mock_upstream::{Mock, scenario, serve, tls, upstream};
    let pki = tls::generate(&["localhost"]).unwrap();
    let ca = f.dir.path().join("ca.pem");
    fs::write(&ca, &pki.ca_pem).unwrap();
    let scenarios = scenario::load_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/mock-upstream/scenarios"),
    )
    .unwrap();
    let mock = Mock::new(
        scenarios,
        Mock::parse_keys(&format!("schema = 1\n[keys]\n\"localhost\" = \"{key}\"\n")).unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = upstream(Arc::clone(&mock));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&pki.server));
    tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    let providers = f.dir.path().join("lib/providers/builtin.toml");
    let shipped = fs::read_to_string(&providers).unwrap();
    let pointed = shipped.replacen(
        "base_url = \"https://api.openai.com/v1\"",
        &format!("base_url = \"https://localhost:{port}/v1\"\nnetwork = \"local\""),
        1,
    );
    assert_ne!(pointed, shipped);
    fs::write(&providers, pointed).unwrap();
    let good = fs::read_to_string(&f.config).unwrap();
    fs::write(
        &f.config,
        format!("{good}[gateway]\nca_bundle = \"{}\"\n", ca.display()),
    )
    .unwrap();
    mock
}

/// One probe through the control router as `uid`.
async fn probe(router: &axum::Router, uid: u32, body: &str) -> (u16, Value) {
    call(router, uid, "POST", "/v2/models/probe", body).await
}

/// T05 §4.11.3: the probe's result is data (200) whether it worked or
/// not: no key is `secret_missing` and a disabled provider `disabled`,
/// neither asking anyone; with the key, the provider's model list answers
/// `ok` with the model listed, and its sample only for the operator and
/// the host (the harness gets none); a model not on the list is
/// `model_listed: false`, from the list cached five seconds without asking
/// again. The key's `last_probe` then shows in the providers list. An unknown provider is 422, a body
/// that is not a probe request 400. The table admits the harness,
/// operator and host only, and refuses the probe during an emergency
/// stop (503) while the reads go on.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one provider: mock, refusals, results, access"
)]
async fn a_probe_answers_as_t05_says() {
    let f = fixture!();
    let key = "sk-openai-provider-key-for-the-probe";
    let mock = mock_openai(&f, key).await;
    factory_routes(&f, OPENAI_ROUTES);
    let kernel = f.boot().await.unwrap();
    let control = kernel.control_router();
    let host = kernel.router_on(ListenerKind::Host);
    let (operator, harness, tool, account) = (f.me + 3, f.me + 1, f.me + 2, f.me);
    let smoke = r#"{"provider":"openai","model":"gpt-mock-smoke"}"#;
    let (status, missing) = probe(&control, operator, smoke).await;
    assert_eq!(status, 200, "{missing}");
    assert_eq!(missing["ok"], false);
    assert_eq!(missing["error"]["kind"], "secret_missing", "{missing}");
    assert_eq!(missing["http_status"], Value::Null);
    let (status, disabled) = probe(&control, operator, r#"{"provider":"local"}"#).await;
    assert_eq!(status, 200, "{disabled}");
    assert_eq!(disabled["error"]["kind"], "disabled", "{disabled}");
    assert!(mock.requests().is_empty(), "nothing was sent");
    for (body, code) in [
        (r#"{"provider":"nobody"}"#, "provider_unknown"),
        (r#"{"model":"gpt-mock-smoke"}"#, "bad_request"),
        ("not json", "bad_request"),
    ] {
        let (status, refused) = probe(&control, operator, body).await;
        assert_eq!(refused["error"], code, "{body}: {refused}");
        assert_eq!(
            status,
            if code == "bad_request" { 400 } else { 422 },
            "{body}"
        );
    }
    let long = format!(r#"{{"provider":"openai","model":"{}"}}"#, "m".repeat(257));
    assert_eq!(probe(&control, operator, &long).await.0, 400);
    put_key(&control, operator, "openai_api_key", key).await;
    let (status, found) = probe(&control, operator, smoke).await;
    assert_eq!(status, 200, "{found}");
    assert_eq!(
        (&found["ok"], &found["http_status"], &found["model_listed"]),
        (&Value::from(true), &Value::from(200), &Value::from(true)),
        "{found}"
    );
    assert_eq!(
        keys(&found),
        set(&[
            "provider",
            "ok",
            "http_status",
            "latency_ms",
            "checked_at",
            "model",
            "model_listed",
            "models_sample",
            "error",
        ])
    );
    assert!(
        found["models_sample"]
            .as_array()
            .unwrap()
            .contains(&Value::from("gpt-mock-smoke")),
        "{found}"
    );
    let (status, by_host) = call(&host, operator, "POST", "/v2/models/probe", smoke).await;
    assert_eq!(status, 200, "{by_host}");
    assert!(by_host["models_sample"].is_array(), "{by_host}");
    let (status, by_harness) = probe(&control, harness, smoke).await;
    assert_eq!(status, 200, "{by_harness}");
    assert_eq!(by_harness["ok"], true, "{by_harness}");
    assert_eq!(by_harness["models_sample"], Value::Null, "{by_harness}");
    // A `models` probe's list serves every model of the provider for five
    // seconds (T05 §4.11.3) for callers that skip route admission: a model
    // not on it is not listed, and the provider is not asked again.
    let asked = mock.requests().len();
    let unlisted = r#"{"provider":"openai","model":"gpt-unlisted"}"#;
    let (status, absent) = probe(&control, operator, unlisted).await;
    assert_eq!(status, 200, "{absent}");
    assert_eq!(
        (&absent["ok"], &absent["model_listed"]),
        (&Value::from(true), &Value::from(false)),
        "{absent}"
    );
    assert!(absent["models_sample"].is_array(), "{absent}");
    assert_eq!(mock.requests().len(), asked, "the cached list answered");
    // The harness's list probe is route-admitted by its model (T05
    // §4.11.3, 4c8e873a): an unrouted model is refused before anything is
    // sent, with no `model_listed` to give away.
    let (status, refused) = probe(&control, harness, unlisted).await;
    assert_eq!(status, 200, "{refused}");
    assert_eq!(
        (
            &refused["ok"],
            &refused["http_status"],
            &refused["model_listed"]
        ),
        (&Value::from(false), &Value::from(403), &Value::Null),
        "{refused}"
    );
    assert_eq!(mock.requests().len(), asked, "nothing was sent");
    let (_, providers) = call(&control, operator, "GET", "/v2/models/providers", "").await;
    let last = &provider(&providers, "openai")["last_probe"];
    assert_eq!(
        (&last["ok"], &last["http_status"]),
        (&Value::from(true), &Value::from(200)),
        "{providers}"
    );
    assert!(!providers.to_string().contains(key));
    // The table: not the kernel account, the tool or the viewer.
    for uid in [account, tool] {
        let (status, body) = probe(&control, uid, smoke).await;
        assert_eq!(status, 403, "{uid}: {body}");
    }
    let viewer = kernel.router_on(ListenerKind::Viewer);
    assert_eq!(probe(&viewer, operator, smoke).await.0, 403);
    // An emergency stop refuses the probe, not the reads.
    kernel.stopped.store(true, Ordering::SeqCst);
    let (status, stopped) = probe(&control, operator, smoke).await;
    assert_eq!(status, 503, "{stopped}");
    let (status, _) = call(&control, operator, "GET", "/v2/models/providers", "").await;
    assert_eq!(status, 200);
}
