use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use andromeda_core::{Budget, ProviderId, SecretName, Usage};
use chrono::TimeZone as _;
use http::Response;
use tempfile::TempDir;

use super::*;
use crate::GatewayDeploy;
use crate::audit::{AuditEntry, AuditFuture, AuditPipe, GatewayAudit};
use crate::config::{GatewayConfig, SecretsConfig};
use crate::meter::{Budgets, LedgerError, LedgerFuture, LedgerKey, ModelUsageRecord, UsageLedger};
use crate::proxy::{Admitted, GatewayBody};
use crate::registry::{BUILTIN_PROVIDERS, compile_models};
use crate::secrets::{
    FileBackend, ProbeErrorKind, ProbeErrorRecord, ProbeRecord, SecretIndex, SecretSource,
    SecretValue,
};
use crate::upstream::{MakeTap, TappedForward};

const KEY: &str = "sk-ant-views-canary-0123456789";

fn store() -> (TempDir, SecretStore) {
    let temp = TempDir::new().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
    (temp, SecretStore::open(Box::new(backend)).unwrap())
}

fn models(routes: &str, overlay: Option<&str>) -> CompiledModels {
    compile_models(
        BUILTIN_PROVIDERS,
        overlay,
        Some(&format!("schema = 1\n{routes}")),
        &SecretIndex::default(),
    )
    .unwrap()
    .0
}

const ROUTES: &str = "[routes]\nchat = { provider = \"anthropic\", model = \"claude-a\" }\n\
                      triage = { provider = \"openai\", model = \"gpt-small\" }\n";

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 3, 15, 21, 44).unwrap()
}

/// §4.11.1: each provider, whether its key is stored, its last probe; no
/// key value anywhere.
#[test]
fn the_provider_view_says_what_is_stored_never_the_key() {
    let (_temp, secrets) = store();
    let name = SecretName::new("anthropic_api_key").unwrap();
    secrets
        .put(
            name.clone(),
            SecretValue::new(KEY.as_bytes().to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Tty,
            now(),
        )
        .unwrap();
    let updated = secrets.meta(&name).unwrap().updated_at;
    secrets
        .record_probe(
            &name,
            ProbeRecord {
                at: now(),
                provider: ProviderId::new("anthropic").unwrap(),
                ok: false,
                http_status: Some(401),
                latency_ms: Some(212),
                error: Some(ProbeErrorRecord {
                    kind: ProbeErrorKind::AuthFailed,
                    message: "the key was refused".to_owned(),
                }),
            },
            updated,
        )
        .unwrap();
    let view = providers(&models(ROUTES, None), &secrets, 17, None);
    assert_eq!(view["generation"], 17);
    assert_eq!(view["pricing_enabled"], false);
    assert_eq!(view["degraded"], Value::Null);
    let find = |id: &str| {
        view["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == id)
            .unwrap()
            .clone()
    };
    let anthropic = find("anthropic");
    assert_eq!(anthropic["secret_present"], true);
    assert_eq!(anthropic["gateway_path"], "/anthropic");
    assert_eq!(anthropic["base_url"], "https://api.anthropic.com");
    assert_eq!(anthropic["source"], "builtin");
    assert_eq!(anthropic["network"], "public");
    assert_eq!(anthropic["models"], json!(["claude-*"]));
    assert_eq!(anthropic["last_probe"]["http_status"], 401);
    assert_eq!(anthropic["last_probe"]["error"]["kind"], "auth_failed");
    assert_eq!(find("openai")["secret_present"], false);
    assert_eq!(find("openai")["last_probe"], Value::Null);
    assert!(!view.to_string().contains(KEY), "no key in the view");
    crate::golden::assert_golden("view_providers", &view);
    let degraded = providers(
        &models(ROUTES, None),
        &secrets,
        18,
        Some("overlay: bad toml"),
    );
    assert_eq!(degraded["degraded"], "overlay: bad toml");
}

/// §4.11.2: routes, whitelist, LISA's model variables (never the token),
/// and `secret_missing` as the keys stand now, not at compilation.
#[test]
fn the_route_view_checks_keys_now() {
    let (_temp, secrets) = store();
    let models = models(ROUTES, None);
    let deploy = GatewayDeploy::new(
        "127.0.0.1:7780",
        SecretsConfig::default(),
        GatewayConfig::default(),
    )
    .unwrap();
    let env = LisaModelEnv::build(&models, &deploy);
    // Compiled when anthropic had no key; it has one now.
    let findings = [
        Finding {
            code: "secret_missing".into(),
            message: "provider anthropic has no key; run \"andromeda keys add anthropic\"".into(),
        },
        Finding {
            code: "embed_not_routed".into(),
            message: "LISA's embedder only talks to a local Ollama".into(),
        },
    ];
    secrets
        .put(
            SecretName::new("anthropic_api_key").unwrap(),
            SecretValue::new(KEY.as_bytes().to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Tty,
            now(),
        )
        .unwrap();
    let view = routes(&models, &findings, &secrets, &env, 17);
    crate::golden::assert_golden("view_routes", &view);
    let codes: Vec<(String, String)> = view["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| {
            (
                warning["code"].as_str().unwrap().to_owned(),
                warning["message"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(codes.iter().any(|(code, _)| code == "embed_not_routed"));
    assert!(
        codes
            .iter()
            .any(|(code, message)| code == "secret_missing" && message.contains("openai")),
        "{codes:?}"
    );
    assert!(
        !codes
            .iter()
            .any(|(code, message)| code == "secret_missing" && message.contains("anthropic")),
        "stale: anthropic has its key now"
    );
    let chat = &view["routes"][0];
    assert_eq!(
        (&chat["purpose"], &chat["provider"], &chat["tier"]),
        (&json!("chat"), &json!("anthropic"), &json!("strong"))
    );
    assert_eq!(view["model_grants"][0]["provider"], "anthropic");
    assert_eq!(view["lisa_env_digest"], env.digest());
    assert!(
        view["lisa_env"]
            .as_object()
            .unwrap()
            .contains_key("LISA_MODEL")
    );
    let text = view.to_string();
    assert!(!text.contains("agw_") && !text.contains(KEY));
}

/// A forwarder the usage view never calls.
struct Unused;

impl TappedForward for Unused {
    fn forward_tapped(
        &self,
        _: Admitted,
        _: String,
        _: MakeTap,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        unreachable!("the usage view forwards nothing")
    }
}

struct NoAudit;

impl GatewayAudit for NoAudit {
    fn record(&self, _: AuditEntry) -> AuditFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

/// A ledger with fixed rows and a day's total.
#[allow(clippy::struct_excessive_bools)] // one flag per independent fault or gap
#[derive(Default)]
struct Rows {
    asked: Mutex<Vec<UsageQuery>>,
    broken: bool,
    /// Answer one total fewer than asked.
    short: bool,
    /// Rows from a ledger that does not record unpriced requests.
    no_unpriced: bool,
    /// Record no sessions ([`UsageLedger::records_sessions`]).
    no_sessions: bool,
}

impl UsageLedger for Rows {
    fn record_model(&self, _: ModelUsageRecord) -> LedgerFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage> {
        let keys = if self.short { &keys[1..] } else { keys };
        keys.iter()
            .map(|key| match key {
                LedgerKey::Day(_) => Usage {
                    requests: 212,
                    tokens_out: 96_000,
                    ..Usage::default()
                },
                _ => Usage::default(),
            })
            .collect()
    }

    fn records_sessions(&self) -> bool {
        !self.no_sessions
    }

    fn query(&self, query: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError> {
        if self.broken {
            return Err(LedgerError("the ledger file is unreadable".to_owned()));
        }
        self.asked.lock().unwrap().push(query.clone());
        Ok(vec![
            UsageRow {
                key: [("provider".to_owned(), "anthropic".to_owned())].into(),
                requests: 198,
                tokens_in: 1_800_000,
                tokens_out: 92_000,
                cost_usd_micros: 5,
                unpriced_requests: (!self.no_unpriced).then_some(0),
                ..UsageRow::default()
            },
            // Every request booked without a price.
            UsageRow {
                key: [("provider".to_owned(), "openai".to_owned())].into(),
                requests: 14,
                failed: Some(14),
                unpriced_requests: (!self.no_unpriced).then_some(14),
                ..UsageRow::default()
            },
        ])
    }
}

fn metering(ledger: Arc<Rows>) -> Metering {
    Metering::new(
        Arc::new(Unused),
        ledger as Arc<dyn UsageLedger>,
        AuditPipe::new(Arc::new(NoAudit)),
        Budgets {
            daily: Budget {
                requests: Some(2000),
                tokens_out: Some(1_000_000),
                ..Budget::default()
            },
            ..Budgets::default()
        },
        &GatewayConfig::default(),
    )
}

/// §4.11.4: rows and totals from the ledger, the window widened to whole
/// hours, the budgets with their use, cost `null` without a price table.
#[test]
fn the_usage_view_reports_rows_totals_and_budgets() {
    let ledger = Arc::new(Rows::default());
    let metering = metering(Arc::clone(&ledger));
    let models = models(ROUTES, None);
    let view = usage(&metering, &models, None, Principal::Operator, now()).unwrap();
    assert_eq!(view["generated_at"], "2026-12-03T15:21:44Z");
    assert_eq!(
        view["window"],
        json!({"since": "2026-12-03T00:00:00Z", "until": "2026-12-03T16:00:00Z"})
    );
    assert_eq!(view["by"], "provider");
    assert_eq!(view["attribution"], "unattributed");
    assert_eq!(view["rows"][0]["cost_usd_micros"], Value::Null);
    // What the ledger does not record is null, never 0 (#212 review).
    assert_eq!(view["rows"][0]["failed"], Value::Null);
    assert_eq!(view["rows"][0]["cache_read_tokens"], Value::Null);
    assert_eq!(view["rows"][1]["failed"], 14);
    crate::golden::assert_golden("view_usage", &view);
    // One row does not record `failed`: the total is unknown, not 14
    // (#212 re-review, ADR 0007).
    assert_eq!(
        view["totals"],
        json!({"requests": 212, "failed": null, "tokens_in": 1_800_000, "tokens_out": 92_000,
               "cost_usd_micros": null, "unpriced_requests": 14, "partial": true})
    );
    let day = &view["budgets"][0];
    assert_eq!(day["scope"], "day");
    assert_eq!(day["key"], "2026-12-03");
    assert_eq!(
        day["limit"],
        json!({"requests": 2000, "tokens_out": 1_000_000})
    );
    assert_eq!(day["used"]["requests"], 212);
    // Every dimension a limit may name is in `used` (#212 review).
    for dimension in ["uses", "wall_seconds", "cpu_seconds", "egress_bytes"] {
        assert_eq!(day["used"][dimension], 0, "{dimension}");
    }
    assert_eq!(day["exhausted"], Value::Null);
    assert_eq!(day["resets_at"], "2026-12-04T00:00:00Z");
    assert_eq!(
        view["budgets"].as_array().unwrap().len(),
        1,
        "only scopes with a limit"
    );
    let asked = usage(
        &metering,
        &models,
        Some("by=model&since=2026-12-02T10%3A30%3A00%2B01%3A00&until=2026-12-03T12:00:00Z"),
        Principal::Host,
        now(),
    )
    .unwrap();
    assert_eq!(asked["by"], "model");
    assert_eq!(
        asked["window"],
        json!({"since": "2026-12-02T09:00:00Z", "until": "2026-12-03T12:00:00Z"})
    );
    let last = ledger.asked.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.by, UsageBy::Model);
    let priced = compile_models(
        BUILTIN_PROVIDERS,
        Some("schema = 1\n[pricing]\nenabled = true\n"),
        Some(&format!("schema = 1\n{ROUTES}")),
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let view = usage(&metering, &priced, None, Principal::Operator, now()).unwrap();
    assert_eq!(view["rows"][0]["cost_usd_micros"], 5);
    assert_eq!(view["rows"][0]["partial"], false, "every request priced");
    // Every request unpriced: no cost known, never $0 (ADR 0007).
    assert_eq!(view["rows"][1]["cost_usd_micros"], Value::Null);
    assert_eq!(view["rows"][1]["unpriced_requests"], 14);
    assert_eq!(
        view["rows"][1]["partial"], true,
        "the cost covers none of them"
    );
    // The total leaves 14 requests out: a lower bound, said so.
    assert_eq!(view["totals"]["cost_usd_micros"], 5);
    assert_eq!(view["totals"]["unpriced_requests"], 14);
    assert_eq!(view["totals"]["partial"], true);

    // A ledger that does not record it: unknown, so the cost is not
    // confirmed complete.
    let unknown = self::metering(Arc::new(Rows {
        no_unpriced: true,
        ..Rows::default()
    }));
    let view = usage(&unknown, &priced, None, Principal::Operator, now()).unwrap();
    assert_eq!(view["rows"][0]["unpriced_requests"], Value::Null);
    assert_eq!(view["rows"][0]["cost_usd_micros"], 5);
    assert_eq!(view["rows"][0]["partial"], true);
    assert_eq!(view["totals"]["unpriced_requests"], Value::Null);
    assert_eq!(view["totals"]["partial"], true);
}

/// §4.11.4: bad parameters are 400; sessions are for the operator and
/// the host (a viewer never, the harness not before T05-16); an unreadable
/// ledger is 503.
#[test]
fn usage_questions_are_checked() {
    let rig = metering(Arc::new(Rows::default()));
    let models = models(ROUTES, None);
    for query in [
        "by=week",
        "since=yesterday",
        "until=2026-12-03",
        "session=nope",
        "by=day&by=model",
        "color=blue",
        "since=2026-12-03T16:00:00Z&until=2026-12-03T15:00:00Z",
        "by=%zz",
    ] {
        let error = usage(&rig, &models, Some(query), Principal::Operator, now()).unwrap_err();
        assert_eq!((error.status, error.code), (400, "bad_request"), "{query}");
    }
    let session = "session=7979a783-3202-4c37-81e0-5504bb5f6049";
    // An allowlist (#212 review): the tool and the kernel are refused too.
    for (caller, query) in [
        (Principal::Viewer, "by=session"),
        (Principal::Viewer, session),
        (Principal::Harness, "by=session"),
        (Principal::Harness, session),
        (Principal::Tool, "by=session"),
        (Principal::Tool, session),
        (Principal::Kernel, "by=session"),
        (Principal::Kernel, session),
    ] {
        let error = usage(&rig, &models, Some(query), caller, now()).unwrap_err();
        assert_eq!(
            (error.status, error.code),
            (403, "forbidden"),
            "{caller:?} {query}"
        );
    }
    assert!(
        usage(
            &rig,
            &models,
            Some("by=session"),
            Principal::Operator,
            now()
        )
        .is_ok()
    );
    assert!(usage(&rig, &models, Some("by=day"), Principal::Viewer, now()).is_ok());
    let broken = metering(Arc::new(Rows {
        broken: true,
        ..Rows::default()
    }));
    let error = usage(&broken, &models, None, Principal::Operator, now()).unwrap_err();
    assert_eq!((error.status, error.code), (503, "storage_unavailable"));
    // Fewer totals than asked: an error, never "nothing used" (#201's rule).
    let short = metering(Arc::new(Rows {
        short: true,
        ..Rows::default()
    }));
    let error = usage(&short, &models, None, Principal::Operator, now()).unwrap_err();
    assert_eq!((error.status, error.code), (500, "internal_error"));
    assert_eq!(error.details.unwrap()["reason"], "ledger_totals");
    // `until` alone: the window starts at that day's midnight.
    let earlier = usage(
        &rig,
        &models,
        Some("until=2026-12-01T12:00:00Z"),
        Principal::Operator,
        now(),
    )
    .unwrap();
    assert_eq!(
        earlier["window"],
        json!({"since": "2026-12-01T00:00:00Z", "until": "2026-12-01T12:00:00Z"})
    );
    // A literal `+` in an offset is read as it is.
    let plus = usage(
        &rig,
        &models,
        Some("since=2026-12-03T10:00:00+01:00"),
        Principal::Operator,
        now(),
    );
    assert!(plus.is_ok());
}

/// A ledger that records no sessions (v0.2.0's kernel ledger): the
/// operator's and the host's question by session is 400 with
/// `per_session_usage_not_recorded`, and the ledger is never asked; the
/// harness's is still 403 first; other questions are answered.
#[test]
fn a_ledger_without_sessions_is_not_asked_by_session() {
    let ledger = Arc::new(Rows {
        no_sessions: true,
        ..Rows::default()
    });
    let rig = metering(Arc::clone(&ledger));
    let models = models(ROUTES, None);
    let session = "session=7979a783-3202-4c37-81e0-5504bb5f6049";
    for caller in [Principal::Operator, Principal::Host] {
        for query in ["by=session", session] {
            let error = usage(&rig, &models, Some(query), caller, now()).unwrap_err();
            assert_eq!(
                (error.status, error.code, error.details),
                (
                    400,
                    "bad_request",
                    Some(json!({"reason": "per_session_usage_not_recorded"}))
                ),
                "{caller:?} {query}"
            );
        }
    }
    assert!(ledger.asked.lock().unwrap().is_empty(), "never asked");
    let error = usage(&rig, &models, Some("by=session"), Principal::Harness, now()).unwrap_err();
    assert_eq!(error.status, 403);
    assert!(usage(&rig, &models, Some("by=day"), Principal::Operator, now()).is_ok());
}

/// #212 review: a probe recorded under the secret by another provider (an
/// overlay provider sharing the name) is not this provider's; a provider
/// that needs no key has no `secret_present`.
#[test]
fn a_probe_is_shown_only_for_its_provider() {
    let (_temp, secrets) = store();
    let name = SecretName::new("anthropic_api_key").unwrap();
    secrets
        .put(
            name.clone(),
            SecretValue::new(KEY.as_bytes().to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Tty,
            now(),
        )
        .unwrap();
    let updated = secrets.meta(&name).unwrap().updated_at;
    secrets
        .record_probe(
            &name,
            ProbeRecord {
                at: now(),
                provider: ProviderId::new("other").unwrap(),
                ok: true,
                http_status: Some(200),
                latency_ms: Some(5),
                error: None,
            },
            updated,
        )
        .unwrap();
    let view = providers(&models(ROUTES, None), &secrets, 17, None);
    let find = |id: &str| {
        view["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|provider| provider["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(find("anthropic")["secret_present"], true);
    assert_eq!(find("anthropic")["last_probe"], Value::Null);
    assert_eq!(find("local")["secret_present"], Value::Null);
}

/// A total of an optional field: the sum when every row records it, `None`
/// as soon as one does not, and 0 for no rows.
#[test]
fn a_total_is_null_when_any_row_is() {
    assert_eq!(super::total([Some(3), Some(4)].into_iter()), Some(7));
    assert_eq!(super::total([Some(3), None, Some(4)].into_iter()), None);
    assert_eq!(super::total([None].into_iter()), None);
    assert_eq!(super::total(std::iter::empty()), Some(0));
}

/// §4.7 limitation 2 (#216 review): `attribution` says which mode is in
/// force, `session` once the gateway can attribute requests to sessions.
#[test]
fn the_usage_view_reports_the_attribution_mode() {
    struct NoSessions;
    impl crate::meter::SessionLookup for NoSessions {
        fn model_call(
            &self,
            _: andromeda_core::SessionId,
            _: crate::meter::NamedBy,
            _: &andromeda_core::ProviderId,
            _: Option<&str>,
            _: Option<andromeda_core::ModelPurpose>,
            _: chrono::DateTime<chrono::Utc>,
        ) -> Result<crate::meter::SessionVerdict, crate::meter::LookupError> {
            Err(crate::meter::LookupError::Refused("none".to_owned()))
        }
    }
    let models = models(ROUTES, None);
    let plain = metering(Arc::new(Rows::default()));
    let view = usage(&plain, &models, None, Principal::Operator, now()).unwrap();
    assert_eq!(view["attribution"], "unattributed");
    let sessions = metering(Arc::new(Rows::default())).with_sessions(Arc::new(NoSessions));
    let view = usage(&sessions, &models, None, Principal::Operator, now()).unwrap();
    assert_eq!(view["attribution"], "session");
}
