#![cfg(unix)]
//! Startup steps 10 and 11 (T04 §4.3, T04-4): the model gateway bound at
//! step 10 and served with the kernel, the egress proxy behind it, the
//! adapters over T03's ledger and audit log, the generation's budgets, and
//! LISA's gateway token, new for every start of `lisa`.

#[macro_use]
mod support;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use andromeda_core::{Principal, ProviderId, SecretName, Usage};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::gateway::KernelLedger;
use andromeda_daemon::gateway::LisaEnv;
use andromeda_daemon::gateway::LisaEnvError;
use andromeda_daemon::gateway::RulesEgress;
use andromeda_daemon::reload::{CheckPorts, ReloadPorts};
use andromeda_daemon::startup::StartupFailure;
use andromeda_executor::egress::{CredentialKind, Decision, EgressGrant, EgressPolicy, Holder};
use andromeda_executor::proto::SpawnId;
use andromeda_gateway::meter::{Attribution, ModelUsageRecord, UsageBy, UsageLedger, UsageQuery};
use andromeda_gateway::upstream::Outcome;
use andromeda_gateway::usage::{Source, Tokens};
use andromeda_gateway::{FileBackend, SecretSource, SecretStore, SecretValue, TokenLabel};
use andromeda_harness::reload::Check;
use andromeda_runtime::sessions::KernelContext;
use chrono::{DurationRound as _, Utc};
use support::Fixture;

fn refused(
    result: Result<Booted, StartupFailure>,
    step: u8,
    code: &str,
    exit: u8,
) -> StartupFailure {
    let failure = result.expect_err("startup must fail");
    assert_eq!(
        (failure.step.number(), failure.code, failure.exit_code),
        (step, code, exit),
        "{failure}"
    );
    failure
}

/// The `[listen] gateway` port the fixture chose.
fn gateway_port(f: &Fixture) -> u16 {
    let config = fs::read_to_string(&f.config).unwrap();
    let line = config
        .lines()
        .find_map(|l| l.strip_prefix("gateway = \"127.0.0.1:"))
        .unwrap();
    line.trim_end_matches('"').parse().unwrap()
}

fn env(e: &LisaEnv) -> BTreeMap<String, String> {
    e.set.iter().cloned().collect()
}

/// One request on its own connection; what came back until the server
/// closed it (or two seconds passed).
async fn exchange(addr: SocketAddr, request: String) -> String {
    tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        String::from_utf8_lossy(&reply).into_owned()
    })
    .await
    .unwrap()
}

/// `Proxy-Authorization: Basic` for `http://user:password@host`.
fn basic(url: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let auth = url
        .strip_prefix("http://")
        .and_then(|rest| rest.rsplit_once('@'))
        .unwrap()
        .0
        .as_bytes();
    let mut out = String::new();
    for chunk in auth.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

async fn wait_for(path: &Path) {
    for _ in 0..200 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} never appeared", path.display());
}

/// Step 10 binds `[listen] gateway` itself: an address in use refuses the
/// start as F07 §3.5 says (`gateway_bind`, 69, which the supervisor
/// retries), with the failure file and `daemon.stopping`; the kernel holds
/// the port while it runs and frees it when it stops.
#[tokio::test]
async fn step_10_refuses_a_gateway_address_in_use() {
    let f = fixture!();
    let port = gateway_port(&f);
    let held = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let failure = refused(f.boot().await, 10, "gateway_bind", 69);
    assert!(
        failure.message.contains(&format!("127.0.0.1:{port}")),
        "{failure}"
    );
    assert!(failure.fix.contains("[listen] gateway"), "{failure}");
    assert_eq!(f.failure_file().unwrap()["code"], "gateway_bind");
    let stopping = f.audit().pop().unwrap();
    assert_eq!(stopping["kind"], "daemon.stopping");
    assert_eq!(stopping["data"]["step"], 10);
    assert_eq!(stopping["data"]["code"], "gateway_bind");
    drop(held);

    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.model_gateway.addr.port(), port);
    assert!(
        std::net::TcpListener::bind(("127.0.0.1", port)).is_err(),
        "held by the kernel"
    );
    kernel.stop("test").await;
    std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
}

/// Step 11: every start of `lisa` gets a new gateway token and the
/// previous one stops working; the token is bound to the harness account
/// and never a provider key; LISA's environment points at this gateway;
/// `lisa_web_token` is created once (0600), kept across restarts, and a
/// damaged one is never replaced (that start is refused). Only hashes of
/// the tokens are on disk, and `LisaEnv`'s `Debug` shows neither secret.
#[tokio::test]
async fn step_11_issues_a_new_lisa_token_for_every_start() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    let key = "sk-ant-provider-key-that-lisa-must-never-see";
    {
        let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
        let store = SecretStore::open(Box::new(backend)).unwrap();
        store
            .put(
                SecretName::new("anthropic_api_key").unwrap(),
                SecretValue::new(key.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                Utc::now(),
            )
            .unwrap();
    }
    let kernel = f.boot().await.unwrap();
    let first = kernel.gateway_start.lisa.for_next_start().await.unwrap();
    let second = kernel.gateway_start.lisa.for_next_start().await.unwrap();
    let (a, b) = (env(&first), env(&second));
    let (token_a, token_b) = (&a["ANTHROPIC_API_KEY"], &b["ANTHROPIC_API_KEY"]);
    assert!(
        token_a.starts_with("agw_") && token_a.len() == 68,
        "{token_a}"
    );
    assert_ne!(token_a, token_b, "a new token for every start");
    assert_eq!(
        a["ANTHROPIC_BASE_URL"],
        format!("http://{}/anthropic", kernel.model_gateway.addr)
    );
    for (name, value) in first.set.iter().chain(&second.set) {
        assert!(!value.contains(key), "{name} carries the provider key");
        assert!(
            !value.starts_with("agw_") || value == token_a || value == token_b,
            "{name}"
        );
    }
    let shown = format!("{first:?}");
    assert!(!shown.contains(token_a.as_str()), "{shown}");
    assert!(!shown.contains(&first.web_token), "{shown}");

    let now = Utc::now();
    let tokens = &kernel.model_gateway.tokens;
    assert!(tokens.verify(token_a.as_bytes(), now).is_none(), "revoked");
    let current = tokens.verify(token_b.as_bytes(), now).unwrap();
    assert_eq!(current.label, TokenLabel::Lisa);
    assert_eq!(current.uid, Some(f.me + 1), "the harness account");
    assert!(current.budget.is_none());
    let stored = fs::read_to_string(f.kernel().join("secrets/gateway_tokens.json")).unwrap();
    assert!(!stored.contains(&token_b[4..]), "hashes only");

    let web = f.kernel().join("secrets/lisa_web_token");
    assert_eq!(first.web_token, second.web_token);
    assert_eq!(first.web_token.len(), 64);
    assert!(
        first
            .web_token
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    assert_eq!(
        fs::read_to_string(&web).unwrap(),
        format!("{}\n", first.web_token)
    );
    assert_eq!(
        fs::metadata(&web).unwrap().permissions().mode() & 0o777,
        0o600
    );
    kernel.stop("test").await;

    let kernel = f.boot().await.unwrap();
    let third = kernel.gateway_start.lisa.for_next_start().await.unwrap();
    assert_eq!(third.web_token, first.web_token, "kept across restarts");
    let tokens = &kernel.model_gateway.tokens;
    assert!(tokens.verify(token_b.as_bytes(), Utc::now()).is_none());
    kernel.stop("test").await;

    // Damaged while the kernel runs: LISA's next start is a counted
    // failure (it will not fix itself), the file left as it is.
    let kernel = f.boot().await.unwrap();
    fs::write(&web, "not a token\n").unwrap();
    let refusal = kernel
        .gateway_start
        .lisa
        .for_next_start()
        .await
        .unwrap_err();
    assert!(
        matches!(&refusal, LisaEnvError::Broken(why) if why.contains("lisa_web_token")),
        "{refusal:?}"
    );
    assert_eq!(fs::read_to_string(&web).unwrap(), "not a token\n");
    kernel.stop("test").await;
    // Damaged at the start: step 10 refuses it (T05 §9 item 8).
    let failure = refused(f.boot().await, 10, "secrets_unavailable", 65);
    assert!(failure.message.contains("lisa_web_token"), "{failure}");
    assert_eq!(fs::read_to_string(&web).unwrap(), "not a token\n");
}

/// During an emergency stop the gateway revokes every token at the start
/// and LISA gets none (T05 §4.9).
#[tokio::test]
async fn an_emergency_stop_revokes_lisas_token_and_issues_none() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let token =
        env(&kernel.gateway_start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"]
            .clone();
    kernel.stop("test").await;
    fs::write(f.kernel().join("stopped"), b"{}").unwrap();
    let kernel = f.boot().await.unwrap();
    let tokens = &kernel.model_gateway.tokens;
    assert!(tokens.verify(token.as_bytes(), Utc::now()).is_none());
    let refusal = kernel
        .gateway_start
        .lisa
        .for_next_start()
        .await
        .unwrap_err();
    // A wait, not a failure: the resume starts LISA.
    assert!(
        matches!(&refusal, LisaEnvError::Unavailable(why) if why.contains("emergency stop")),
        "{refusal:?}"
    );
    assert_eq!(tokens.live(Utc::now()), 0);
    kernel.stop("test").await;
}

/// `Booted::serve` serves step 10's listener: a model request without a
/// token is refused by the gateway (401), and `CONNECT` goes to the
/// egress proxy: 407 without a credential, 403 for a host LISA's `Live`
/// list does not hold (egress wiring part 2) and for an address a `deny_host` rule names
/// even when granted. The gateway stops accepting with the kernel, and the
/// refusals are audited before `daemon.stopping`.
#[tokio::test]
async fn the_kernel_serves_the_gateway_and_the_egress_proxy() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let addr = kernel.model_gateway.addr;
    let credentials = &kernel.model_gateway.egress_credentials;
    let live = credentials.issue(
        CredentialKind::Harness,
        SpawnId::new(),
        EgressGrant::Live,
        addr,
    );
    let metadata = credentials.issue(
        CredentialKind::Exec,
        SpawnId::new(),
        EgressGrant::Hosts(vec!["169.254.169.254".into()]),
        addr,
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    wait_for(&f.control()).await;

    let reply = exchange(
        addr,
        "GET /anthropic/v1/models HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".into(),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
    let reply = exchange(
        addr,
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".into(),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 407"), "{reply}");
    let reply = exchange(
        addr,
        format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            basic(&live.0)
        ),
    )
    .await;
    // LISA's list (egress wiring part 2): example.com is not on it.
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.contains("not_granted"), "{reply}");
    let reply = exchange(
        addr,
        format!(
            "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            basic(&metadata.0)
        ),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    assert!(
        std::net::TcpStream::connect(addr).is_err(),
        "no longer accepting"
    );
    let kinds = f.kinds();
    let request = kinds.iter().position(|k| k == "model.request");
    let stopping = kinds.iter().rposition(|k| k == "daemon.stopping");
    assert!(request.is_some() && request < stopping, "{kinds:?}");
}

/// A `deny_host` that a reload puts in force (T04-11) holds at the egress
/// proxy step 10 built, for the next connection: the proxy decides with
/// the kernel context's rules, not a copy taken at the start (#340
/// review: a tightening would go unenforced until a restart).
#[tokio::test]
async fn a_reloaded_deny_host_holds_at_the_egress_proxy() {
    use andromeda_daemon::reload::ReloadPorts as _;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let addr = kernel.model_gateway.addr;
    let granted = kernel.model_gateway.egress_credentials.issue(
        CredentialKind::Exec,
        SpawnId::new(),
        EgressGrant::Hosts(vec!["blocked.test".into()]),
        addr,
    );
    // The next generation's view: the current policy and one more file.
    let link = kernel.paths.harness_view();
    let next = f.dir.path().join("next-view");
    fs::create_dir_all(next.join("policy")).unwrap();
    for entry in fs::read_dir(link.join("policy")).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, next.join("policy").join(path.file_name().unwrap())).unwrap();
    }
    fs::write(
        next.join("policy/90-deny.toml"),
        "schema = 1\n\n[[deny_host]]\nid = \"t04_11_deny\"\nhosts = [\"blocked.test\"]\n",
    )
    .unwrap();
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&next, &link).unwrap();
    let parts = kernel.kernel_parts();
    let generation = andromeda_core::GenerationId::new(2).unwrap();
    parts.for_generation(generation).policy().await.unwrap();

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    wait_for(&f.control()).await;
    let reply = exchange(
        addr,
        format!(
            "CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            basic(&granted.0)
        ),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.contains("t04_11_deny"), "{reply}");
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
}

/// `[gateway]` is checked at step 1, so `--check` and the start refuse
/// what the gateway cannot run with (an unknown key, a zero limit).
#[tokio::test]
async fn step_1_checks_the_gateway_section() {
    let f = fixture!();
    let good = fs::read_to_string(&f.config).unwrap();
    for (bad, named) in [
        ("[gateway]\nmax_conections = 8\n", "max_conections"),
        ("[gateway]\nmax_connections = 0\n", "max_connections"),
    ] {
        fs::write(&f.config, format!("{good}{bad}")).unwrap();
        let failure = refused(f.boot().await, 1, "config_invalid", 78);
        assert!(failure.message.contains(named), "{failure}");
    }
    fs::write(&f.config, format!("{good}[gateway]\nmax_connections = 8\n")).unwrap();
    f.boot().await.unwrap().stop("test").await;
}

/// The current generation's `[budget]` reaches the gateway, whose use is
/// T03's ledger through `KernelLedger` (a recorded request counts, and
/// shows by model and by day for its hour); a `harness.toml` that does not
/// validate refuses the start at step 8 instead of running without budgets.
#[tokio::test]
async fn the_generations_budgets_and_t03s_ledger_meter_the_gateway() {
    let f = fixture!();
    let factory = f.dir.path().join("lib/defaults/harness/harness.toml");
    fs::write(&factory, "schema = 1\n[budget.daily]\nrequests = 1000\n").unwrap();
    let kernel = f.boot().await.unwrap();
    let now = Utc::now();
    let ledger = KernelLedger(kernel.usage.clone());
    ledger
        .record_model(ModelUsageRecord {
            at: now,
            request_id: uuid::Uuid::new_v4(),
            provider: ProviderId::new("anthropic").unwrap(),
            model: Some("claude-test".into()),
            attribution: Attribution::Unattributed {
                label: TokenLabel::Lisa,
            },
            origin: None,
            usage: Usage {
                requests: 1,
                tokens_in: 10,
                tokens_out: 5,
                cost_usd_micros: 7,
                ..Usage::default()
            },
            tokens: Tokens::default(),
            source: Source::Body,
            outcome: Outcome::Complete,
            unpriced: false,
        })
        .await
        .unwrap();
    // And one booked without a price (T05 §4.11.4's `unpriced_requests`).
    ledger
        .record_model(ModelUsageRecord {
            at: now,
            request_id: uuid::Uuid::new_v4(),
            provider: ProviderId::new("anthropic").unwrap(),
            model: Some("claude-test".into()),
            attribution: Attribution::Unattributed {
                label: TokenLabel::Lisa,
            },
            origin: None,
            usage: Usage {
                requests: 1,
                tokens_in: 1,
                ..Usage::default()
            },
            tokens: Tokens::default(),
            source: Source::Body,
            outcome: Outcome::Complete,
            unpriced: true,
        })
        .await
        .unwrap();
    let report = kernel.model_gateway.metering.budget_report(now).unwrap();
    let day = report.iter().find(|r| r.scope == "day").unwrap();
    assert_eq!(day.limit["requests"], 1000);
    assert_eq!(day.used["requests"], 2);
    assert_eq!(day.used["tokens_out"], 5);

    let hour = now.duration_trunc(chrono::Duration::hours(1)).unwrap();
    let ask = |by| UsageQuery {
        by,
        since: hour,
        until: hour + chrono::Duration::hours(1),
        session: None,
    };
    let rows = ledger.query(&ask(UsageBy::Model)).unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].key["provider"], "anthropic");
    assert_eq!(rows[0].key["model"], "claude-test");
    assert_eq!((rows[0].requests, rows[0].tokens_in), (2, 11));
    assert_eq!(rows[0].failed, None, "not kept by T03, never a made-up 0");
    // T03's buckets count the unpriced one: 1 of 2, the cost the priced one's.
    assert_eq!(rows[0].unpriced_requests, Some(1));
    assert_eq!(rows[0].cost_usd_micros, 7);
    let rows = ledger.query(&ask(UsageBy::Day)).unwrap();
    assert_eq!(rows[0].key["day"], hour.date_naive().to_string());
    let earlier = UsageQuery {
        until: hour,
        since: hour - chrono::Duration::hours(1),
        ..ask(UsageBy::Provider)
    };
    assert_eq!(ledger.query(&earlier).unwrap(), Vec::new());
    assert!(ledger.query(&ask(UsageBy::Session)).is_err());
    let years = UsageQuery {
        since: hour - chrono::Duration::days(800),
        ..ask(UsageBy::Day)
    };
    assert!(ledger.query(&years).is_err(), "the day walk is bounded");
    kernel.stop("test").await;

    let view = f.home().join("harness/harness.toml");
    let _ = fs::set_permissions(&view, fs::Permissions::from_mode(0o600));
    fs::write(&view, "schema = 1\n[budget.daily]\nuses = 1\n").unwrap();
    let failure = refused(f.boot().await, 8, "no_usable_generation", 65);
    assert!(failure.message.contains("harness.toml"), "{failure}");
}

/// A helper that records each spawn and keeps the process until signalled.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<andromeda_executor::proto::SpawnRequest>>);

impl andromeda_daemon::supervisor::Launch for Recorder {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        use andromeda_daemon::supervisor::{ExitInfo, ServiceEvent, ServiceProcess};
        self.0.lock().unwrap().push(request);
        Box::pin(async {
            let (events, rx) = tokio::sync::mpsc::channel(16);
            let (signals, mut signalled) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let _ = events.send(ServiceEvent::Started { pid: Some(7) }).await;
                let _ = signalled.recv().await;
                let _ = events
                    .send(ServiceEvent::Exited(ExitInfo {
                        code: Some(0),
                        signal: None,
                        oom_kill: false,
                    }))
                    .await;
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

/// T11 §4.2.4's P1 passes: no LISA is installed here.
struct Installed;

impl andromeda_daemon::start::LisaPreflight for Installed {
    fn check(
        &self,
        _paths: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// Steps 11 and 13 together: the supervisor starts `lisa` with the
/// environment step 11 built (T11's `launch::environment` accepts it), its
/// gateway token is the live LISA token of the harness account, and its
/// web token is the kernel secret.
#[tokio::test]
async fn step_13_starts_lisa_with_step_11s_environment() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = std::sync::Arc::new(Installed);
    let launch = std::sync::Arc::new(Recorder::default());
    kernel.start_services_with(Some(std::sync::Arc::clone(&launch) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    for _ in 0..400 {
        if !launch.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let spawn = launch.0.lock().unwrap()[0].clone();
    assert_eq!(spawn.label, "service:lisa");
    let token = &spawn.env["ANTHROPIC_API_KEY"];
    let current = kernel
        .model_gateway
        .tokens
        .verify(token.as_bytes(), Utc::now())
        .unwrap();
    assert_eq!(current.label, TokenLabel::Lisa);
    assert_eq!(current.uid, Some(f.me + 1));
    assert_eq!(
        spawn.env["ANTHROPIC_BASE_URL"],
        format!("http://{}/anthropic", kernel.model_gateway.addr)
    );
    let web = fs::read_to_string(f.kernel().join("secrets/lisa_web_token")).unwrap();
    assert_eq!(spawn.env["LISA_WEB_TOKEN"], web.trim_end());
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// Step 11 for step 14 (T04-9): each scheduled run gets a `heartbeat`
/// token of its own, bound to the harness account, carrying the run's
/// budget, recorded for its session and expiring after its wall time;
/// ending the run revokes it (twice is fine). LISA's token and a run's
/// never revoke each other. None is issued without a wall time or during
/// an emergency stop.
#[tokio::test]
async fn each_scheduled_run_gets_a_heartbeat_token_of_its_own() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let start = &kernel.gateway_start;
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let budget = andromeda_core::Budget {
        requests: Some(20),
        ..andromeda_core::Budget::default()
    };
    let lisa = env(&start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"].clone();
    let run = start
        .runs
        .for_run(session, Some(budget.clone()), Duration::from_secs(600))
        .await
        .unwrap();
    let vars: BTreeMap<String, String> = run.set.iter().cloned().collect();
    let token = vars["ANTHROPIC_API_KEY"].clone();
    assert_ne!(token, lisa);
    assert_eq!(
        vars["ANTHROPIC_BASE_URL"],
        format!("http://{}/anthropic", kernel.model_gateway.addr)
    );
    assert!(!format!("{run:?}").contains(&token), "{run:?}");
    let tokens = &kernel.model_gateway.tokens;
    let found = tokens.verify(token.as_bytes(), Utc::now()).unwrap();
    assert_eq!(found.id, run.token);
    assert_eq!(found.label, TokenLabel::Heartbeat);
    assert_eq!(found.uid, Some(f.me + 1));
    assert_eq!(found.budget, Some(budget));
    let later = Utc::now() + chrono::Duration::seconds(601);
    assert!(tokens.verify(token.as_bytes(), later).is_none(), "expires");
    assert_eq!(
        kernel.model_gateway.lisa.run_session(run.token),
        Some(session)
    );

    let lisa = env(&start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"].clone();
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_some(),
        "LISA's start leaves it"
    );
    start.runs.end_run(run.token).await.unwrap();
    start.runs.end_run(run.token).await.unwrap();
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_none(),
        "revoked"
    );
    assert!(
        tokens.verify(lisa.as_bytes(), Utc::now()).is_some(),
        "LISA's stays"
    );
    assert_eq!(kernel.model_gateway.lisa.run_session(run.token), None);
    assert!(
        start
            .runs
            .for_run(session, None, Duration::ZERO)
            .await
            .is_err()
    );
    kernel.stop("test").await;

    fs::write(f.kernel().join("stopped"), b"{}").unwrap();
    let kernel = f.boot().await.unwrap();
    let refusal = kernel
        .gateway_start
        .runs
        .for_run(session, None, Duration::from_secs(60))
        .await
        .unwrap_err();
    assert!(refusal.contains("emergency stop"), "{refusal}");
    kernel.stop("test").await;
}

/// A planned shutdown stops `lisa`, so LISA's token is revoked with it, on
/// disk before the next start (whose own revocation would hide it).
#[tokio::test]
async fn a_planned_shutdown_revokes_lisas_token() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let token =
        env(&kernel.gateway_start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"]
            .clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    wait_for(&f.control()).await;
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    // The token file as the shutdown left it, read without booting.
    let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
    let (tokens, _) = andromeda_gateway::TokenStore::open(&backend, Utc::now()).unwrap();
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_none(),
        "revoked on disk at shutdown"
    );
}

/// The emergency stop reaches the gateway through step 13's own hooks
/// (`KernelStopHooks::gateway`, #315 re-review): once the stop returns, no
/// token is live and LISA's next start is refused as a wait.
#[tokio::test]
async fn the_emergency_stop_reaches_the_gateway_through_the_kernels_hooks() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = std::sync::Arc::new(Installed);
    let launch = std::sync::Arc::new(Recorder::default());
    kernel.start_services_with(Some(std::sync::Arc::clone(&launch) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    for _ in 0..400 {
        if !launch.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let tokens = &kernel.model_gateway.tokens;
    assert!(tokens.live(Utc::now()) >= 1, "LISA got its token");
    // A run's token: stopping `lisa` revokes LISA's own (`revoke`), so only
    // the gateway hook can revoke this one.
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let run = kernel
        .gateway_start
        .runs
        .for_run(session, None, Duration::from_secs(600))
        .await
        .unwrap();
    let run_token: BTreeMap<String, String> = run.set.iter().cloned().collect();
    kernel.emergency.set_hook_timeout(Duration::from_secs(5));
    let _ = kernel
        .emergency
        .stop(Principal::Operator, Some("test".into()), Utc::now())
        .await;
    assert!(
        tokens
            .verify(run_token["ANTHROPIC_API_KEY"].as_bytes(), Utc::now())
            .is_none(),
        "the run's token went with the stop"
    );
    assert_eq!(tokens.live(Utc::now()), 0);
    assert!(matches!(
        kernel.gateway_start.lisa.for_next_start().await,
        Err(LisaEnvError::Unavailable(_))
    ));
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// T11 §4.2.2 (#314's supervisor calls it after every attempt of `lisa`):
/// `revoke` takes the token the last start got and only that one (a run's
/// stays); again, or with nothing issued, it does nothing and succeeds.
#[tokio::test]
async fn lisas_token_goes_when_lisa_ends() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let start = &kernel.gateway_start;
    start.lisa.revoke().await.unwrap();
    let token = env(&start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"].clone();
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let run = start
        .runs
        .for_run(session, None, Duration::from_secs(600))
        .await
        .unwrap();
    let tokens = &kernel.model_gateway.tokens;
    assert!(tokens.verify(token.as_bytes(), Utc::now()).is_some());
    start.lisa.revoke().await.unwrap();
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_none(),
        "revoked"
    );
    assert_eq!(tokens.live(Utc::now()), 1, "the run's token stays");
    start.lisa.revoke().await.unwrap();
    start.runs.end_run(run.token).await.unwrap();
    assert_eq!(tokens.live(Utc::now()), 0);
    kernel.stop("test").await;
}

/// The emergency stop's switch (`ModelGateway::stop_switch`, for the
/// stop's `gateway` hook): with the flag set it revokes LISA's and every
/// run's token, and none is issued until the resume clears both; then
/// LISA gets a new one.
#[tokio::test]
async fn the_stop_switch_revokes_every_token_until_the_resume() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let start = &kernel.gateway_start;
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let lisa = env(&start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"].clone();
    start
        .runs
        .for_run(session, None, Duration::from_secs(600))
        .await
        .unwrap();
    let switch = kernel.model_gateway.stop_switch();
    kernel
        .stopped
        .store(true, std::sync::atomic::Ordering::SeqCst);
    switch.set_stopped(true).await.unwrap();
    let tokens = &kernel.model_gateway.tokens;
    assert_eq!(tokens.live(Utc::now()), 0);
    assert!(tokens.verify(lisa.as_bytes(), Utc::now()).is_none());
    assert!(matches!(
        start.lisa.for_next_start().await,
        Err(LisaEnvError::Unavailable(_))
    ));
    assert!(
        start
            .runs
            .for_run(session, None, Duration::from_secs(600))
            .await
            .is_err()
    );
    start.lisa.revoke().await.unwrap();

    kernel
        .stopped
        .store(false, std::sync::atomic::Ordering::SeqCst);
    switch.set_stopped(false).await.unwrap();
    let again = env(&start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"].clone();
    assert!(tokens.verify(again.as_bytes(), Utc::now()).is_some());
    kernel.stop("test").await;
}

/// No token outlives a stop: whatever order a start's issue and the stop
/// take, once the stop's switch has returned, a token any start or run
/// got around it is revoked (the switch waits for an issue in progress,
/// and an issue re-checks the flag after it), and the ones refused were
/// refused as a wait.
#[tokio::test]
async fn no_token_issued_around_a_stop_outlives_it() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let start = &kernel.gateway_start;
    let switch = kernel.model_gateway.stop_switch();
    let tokens = &kernel.model_gateway.tokens;
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    for _ in 0..20 {
        let stop = async {
            kernel
                .stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            switch.set_stopped(true).await.unwrap();
        };
        let (lisa, run, ()) = tokio::join!(
            start.lisa.for_next_start(),
            start.runs.for_run(session, None, Duration::from_secs(600)),
            stop
        );
        match lisa {
            Ok(env) => {
                let token = &self::env(&env)["ANTHROPIC_API_KEY"];
                assert!(tokens.verify(token.as_bytes(), Utc::now()).is_none());
            }
            Err(refusal) => assert!(
                matches!(refusal, LisaEnvError::Unavailable(_)),
                "{refusal:?}"
            ),
        }
        if let Ok(run) = run {
            let vars: BTreeMap<String, String> = run.set.iter().cloned().collect();
            assert!(
                tokens
                    .verify(vars["ANTHROPIC_API_KEY"].as_bytes(), Utc::now())
                    .is_none()
            );
        }
        assert_eq!(tokens.live(Utc::now()), 0);
        kernel
            .stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        switch.set_stopped(false).await.unwrap();
    }
    kernel.stop("test").await;
}

/// A source that always refuses with `refusal`.
struct Refusing(LisaEnvError);

impl andromeda_daemon::gateway::LisaEnvSource for Refusing {
    fn for_next_start(
        &self,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<LisaEnv, LisaEnvError>> {
        let refusal = self.0.clone();
        Box::pin(async move { Err(refusal) })
    }
}

/// Step 13's requests tell a wait from a failure (#315, for #314): a
/// source that cannot issue now (`Unavailable`) makes the start wait
/// uncounted; one that never will (`Broken`, a damaged `lisa_web_token`)
/// is a refused attempt, counted toward the crash loop and safe mode.
#[tokio::test]
async fn a_broken_token_source_is_a_counted_failure_and_a_missing_one_a_wait() {
    use andromeda_daemon::supervisor::{RequestError, ServiceRequests as _};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let lisa = andromeda_daemon::start::lisa_manifest(&kernel.paths).unwrap();
    let requests = |refusal: LisaEnvError| andromeda_daemon::start::KernelRequests {
        basic: andromeda_daemon::supervisor::BasicRequests {
            path: "/usr/bin:/bin".into(),
            network: andromeda_core::NetworkNeed::None,
            require: andromeda_executor::proto::Requirements {
                landlock: false,
                seccomp: false,
                cgroup: false,
            },
        },
        paths: kernel.paths.clone(),
        lisa: std::sync::Arc::new(Refusing(refusal)),
        preflight: std::sync::Arc::new(Installed),
        stopped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        posture: std::sync::Arc::new(|| {
            std::sync::Arc::new(andromeda_daemon::kernel::pending_posture(chrono::Utc::now()))
        }),
        hidden: std::sync::Arc::default(),
        egress: None,
        issued: andromeda_daemon::start::HarnessIssued::default(),
    };
    let broken = requests(LisaEnvError::Broken("lisa_web_token is damaged".into()))
        .request(&lisa, SpawnId::new())
        .await;
    assert!(
        matches!(&broken, Err(RequestError::Refused(why)) if why.contains("damaged")),
        "{:?}",
        broken.err()
    );
    let waiting = requests(LisaEnvError::Unavailable("no gateway yet".into()))
        .request(&lisa, SpawnId::new())
        .await;
    assert!(
        matches!(&waiting, Err(RequestError::Unavailable(why)) if why.contains("no gateway")),
        "{:?}",
        waiting.err()
    );
    kernel.stop("test").await;
}

/// Standard base64 with padding (no crate for one test).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `lisa_web_token` lives outside the T05 store but is scanned like a
/// stored secret (T05 §9 item 8, condition 1): a session whose
/// `client_ref` carries it, literally or base64-encoded, is refused (400,
/// nothing written), both after LISA's first start created it and after
/// the next start loaded it at step 10.
#[tokio::test]
async fn the_web_token_is_scanned_like_a_stored_secret() {
    use andromeda_core::SessionOrigin;
    use andromeda_runtime::sessions::{CreateSession, SessionError};
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let web = kernel
        .gateway_start
        .lisa
        .for_next_start()
        .await
        .unwrap()
        .web_token;
    let create = |client_ref: String| CreateSession {
        origin: SessionOrigin::Interactive,
        requested_mode: None,
        client_ref: Some(client_ref),
    };
    let encoded = base64(web.as_bytes());
    for start in ["the start that created it", "the next start"] {
        let svc = kernel.session_service.clone().unwrap();
        for carried in [format!("ref:{web}"), format!("ref:{encoded}")] {
            let refused = svc
                .create(Principal::Harness, create(carried), Utc::now())
                .await
                .map(|c| c.new)
                .expect_err(start);
            assert!(
                matches!(&refused, SessionError::BadRequest(m) if m.contains("lisa_web_token")),
                "{start}: {refused}"
            );
        }
        drop(svc);
        kernel.stop("test").await;
        kernel = f.boot().await.unwrap();
    }
    kernel.stop("test").await;
}

/// Step 10 loads `lisa_web_token` only as the kernel's own file (T05 §9
/// item 8, condition 2): one with another name (a hard link) refuses the
/// start in F07's shape, as do a link and a looser mode (step 3 refuses
/// those first, as for every file under `kernel/`).
#[tokio::test]
async fn a_web_token_that_is_not_the_kernels_refuses_the_start() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    kernel.gateway_start.lisa.for_next_start().await.unwrap();
    kernel.stop("test").await;
    let web = f.kernel().join("secrets/lisa_web_token");
    let other = f.kernel().join("secrets/other_name");
    fs::hard_link(&web, &other).unwrap();
    let failure = refused(f.boot().await, 10, "secrets_unavailable", 65);
    assert!(failure.message.contains("hard links"), "{failure}");
    fs::remove_file(&other).unwrap();

    fs::set_permissions(&web, fs::Permissions::from_mode(0o644)).unwrap();
    let failure = refused(f.boot().await, 3, "kernel_permissions", 65);
    assert!(failure.message.contains("lisa_web_token"), "{failure}");
    fs::set_permissions(&web, fs::Permissions::from_mode(0o600)).unwrap();

    let real = f.dir.path().join("elsewhere");
    fs::rename(&web, &real).unwrap();
    std::os::unix::fs::symlink(&real, &web).unwrap();
    let failure = refused(f.boot().await, 3, "kernel_permissions", 65);
    assert!(failure.message.contains("symbolic link"), "{failure}");
    fs::remove_file(&web).unwrap();
    fs::rename(&real, &web).unwrap();
    f.boot().await.unwrap().stop("test").await;
}

/// Routes for the mock: the chat route, and the mock's models allowed.
const ROUTES: &str = "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-smoke\" }\n\
                      [[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-*\"]\n";

/// The generation's model layer reaches the gateway: without routes every
/// model request is refused (`no_routes`), with them LISA's environment
/// names the routed model; routes that do not compile refuse the start at
/// step 8, naming the file.
#[tokio::test]
async fn the_generations_routes_reach_the_gateway() {
    let f = fixture!();
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("routes.toml"), ROUTES).unwrap();
    let kernel = f.boot().await.unwrap();
    let lisa = env(&kernel.gateway_start.lisa.for_next_start().await.unwrap());
    assert!(
        lisa.values()
            .any(|value| value.contains("claude-mock-smoke")),
        "{:?}",
        lisa.keys().collect::<Vec<_>>()
    );
    kernel.stop("test").await;
    let view = f.home().join("harness/models/routes.toml");
    let _ = fs::set_permissions(&view, fs::Permissions::from_mode(0o600));
    fs::write(&view, "schema = 1\n[routes]\nchat = 7\n").unwrap();
    let failure = refused(f.boot().await, 8, "no_usable_generation", 65);
    assert!(failure.message.contains("models/"), "{failure}");
}

/// One model request that succeeds, through the gateway as boot wired it:
/// the token checked, the stored provider key put on the request to a TLS
/// upstream (the mock, trusted through `[gateway] ca_bundle`), the answer
/// relayed, the use in T03's ledger and a `model.request` in the audit log.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one request: mock, registry, key, kernel, checks"
)]
async fn a_model_request_reaches_the_provider_with_its_key() {
    use andromeda_mock_upstream::{Mock, scenario, serve, tls, upstream};
    let f = fixture!();
    let pki = tls::generate(&["localhost"]).unwrap();
    let ca = f.dir.path().join("ca.pem");
    fs::write(&ca, &pki.ca_pem).unwrap();
    let key = "sk-ant-provider-key-for-the-mock";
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
    let app = upstream(std::sync::Arc::clone(&mock));
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::clone(&pki.server));
    tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    // The registry's anthropic entry points at the mock (a local network).
    let providers = f.dir.path().join("lib/providers/builtin.toml");
    let shipped = fs::read_to_string(&providers).unwrap();
    let pointed = shipped.replacen(
        "base_url = \"https://api.anthropic.com\"",
        &format!("base_url = \"https://localhost:{port}\"\nnetwork = \"local\""),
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
    // Generation 1's routes (T08's models/ layer), from the factory layer.
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("routes.toml"), ROUTES).unwrap();
    f.boot().await.unwrap().stop("test").await;
    assert!(f.home().join("harness/models/routes.toml").exists());
    {
        let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
        let store = SecretStore::open(Box::new(backend)).unwrap();
        store
            .put(
                SecretName::new("anthropic_api_key").unwrap(),
                SecretValue::new(key.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                Utc::now(),
            )
            .unwrap();
    }
    let kernel = f.boot().await.unwrap();
    let addr = kernel.model_gateway.addr;
    let usage = kernel.usage.clone();
    // Bound to this test's own uid, so the peer check passes on Linux.
    let token = kernel
        .model_gateway
        .tokens
        .issue(TokenLabel::Lisa, Some(f.me), None, None, Utc::now())
        .unwrap()
        .value()
        .to_owned();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    wait_for(&f.control()).await;
    let body = r#"{"model":"claude-mock-smoke","max_tokens":16,"messages":[{"role":"user","content":"ping"}]}"#;
    let reply = exchange(
        addr,
        format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: localhost\r\nx-api-key: {token}\r\n\
             anthropic-version: 2023-06-01\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains("pong"), "{reply}");
    let requests = mock.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let auth = requests[0].auth.as_ref().unwrap();
    assert!(auth.ok, "the provider got its stored key: {auth:?}");
    assert!(
        requests[0].gateway_token_hits.is_empty(),
        "the gateway token stays home"
    );
    for _ in 0..200 {
        let day = usage.day(Utc::now().date_naive());
        if day
            .by_source
            .get(&andromeda_runtime::usage::Source::Model)
            .is_some_and(|u| u.requests >= 1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let day = usage.day(Utc::now().date_naive());
    let model = &day.by_source[&andromeda_runtime::usage::Source::Model];
    assert_eq!(
        (model.requests, model.tokens_in, model.tokens_out),
        (1, 5, 1)
    );
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    let request = f
        .audit()
        .into_iter()
        .find(|r| r["kind"] == "model.request" && r["data"]["provider"] == "anthropic")
        .expect("a model.request for the provider");
    assert_eq!(request["data"]["status"], 200, "{request}");
}

/// T05 §4.6.2: a revocation that cannot be written is retried, then
/// reported; the token is revoked in memory regardless.
#[tokio::test]
async fn an_unwritable_revocation_is_reported_and_holds_in_memory() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let run = kernel
        .gateway_start
        .runs
        .for_run(session, None, Duration::from_secs(60))
        .await
        .unwrap();
    let token = run
        .set
        .iter()
        .find(|(k, _)| k == "ANTHROPIC_API_KEY")
        .unwrap()
        .1
        .clone();
    let secrets = f.kernel().join("secrets");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o500)).unwrap();
    let ended = kernel.gateway_start.runs.end_run(run.token).await;
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
    if ended.is_ok() {
        eprintln!("skipped: this user writes into a read-only directory (root)");
        kernel.stop("test").await;
        return;
    }
    assert!(ended.unwrap_err().contains("cannot revoke"));
    let tokens = &kernel.model_gateway.tokens;
    assert!(
        tokens.verify(token.as_bytes(), Utc::now()).is_none(),
        "in memory"
    );
    kernel.stop("test").await;
    // The run's end, in the real audit log (#368 review 2): `heartbeat`,
    // with that token's id.
    let failed: Vec<serde_json::Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "token.revoke_failed")
        .collect();
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["principal"], "kernel", "{}", failed[0]);
    assert_eq!(failed[0]["data"]["what"], "heartbeat", "{}", failed[0]);
    assert_eq!(
        failed[0]["data"]["id"],
        serde_json::json!(run.token),
        "{}",
        failed[0]
    );
}

/// The emergency stop's revocation that cannot be written (#368 review
/// 2): the stop holds (no token live, LISA's next start refused) and the
/// real audit log has one `token.revoke_failed` with `what: "all"`, no id.
#[tokio::test]
async fn an_unwritable_stop_revocation_is_recorded_and_the_stop_holds() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    // The stop reaches the gateway through the kernel's hooks, which the
    // services' start wires (as in the emergency-stop test above).
    kernel.lisa_preflight = std::sync::Arc::new(Installed);
    let launch = std::sync::Arc::new(Recorder::default());
    kernel.start_services_with(Some(std::sync::Arc::clone(&launch) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    for _ in 0..400 {
        if !launch.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let run = kernel
        .gateway_start
        .runs
        .for_run(session, None, Duration::from_secs(600))
        .await
        .unwrap();
    let token = run
        .set
        .iter()
        .find(|(k, _)| k == "ANTHROPIC_API_KEY")
        .unwrap()
        .1
        .clone();
    let secrets = f.kernel().join("secrets");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o500)).unwrap();
    kernel.emergency.set_hook_timeout(Duration::from_secs(5));
    let _ = kernel
        .emergency
        .stop(Principal::Operator, Some("test".into()), Utc::now())
        .await;
    let tokens = &kernel.model_gateway.tokens;
    let held =
        tokens.verify(token.as_bytes(), Utc::now()).is_none() && tokens.live(Utc::now()) == 0;
    let refused = matches!(
        kernel.gateway_start.lisa.for_next_start().await,
        Err(LisaEnvError::Unavailable(_))
    );
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
    supervisor.stop_all().await;
    kernel.stop("test").await;
    assert!(held, "the stop revoked every token in memory");
    assert!(refused, "LISA's next start waits for the stop to clear");
    let failed: Vec<serde_json::Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "token.revoke_failed")
        .collect();
    if failed.is_empty() {
        eprintln!("skipped: this user writes into a read-only directory (root)");
        return;
    }
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["data"]["what"], "all", "{}", failed[0]);
    assert!(failed[0]["data"].get("id").is_none(), "{}", failed[0]);
}

/// A restart revokes every LISA and run token (nothing holding one survives
/// it), even without a planned shutdown: a revocation that was never
/// written cannot come back.
#[tokio::test]
async fn a_restart_revokes_every_lisa_and_run_token() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let lisa = env(&kernel.gateway_start.lisa.for_next_start().await.unwrap())["ANTHROPIC_API_KEY"]
        .clone();
    let session: andromeda_core::SessionId =
        "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap();
    let run = kernel
        .gateway_start
        .runs
        .for_run(session, None, Duration::from_secs(600))
        .await
        .unwrap();
    let ran = run
        .set
        .iter()
        .find(|(k, _)| k == "ANTHROPIC_API_KEY")
        .unwrap()
        .1
        .clone();
    // No serve, so no shutdown revocation: as after a crash.
    kernel.stop("test").await;
    let kernel = f.boot().await.unwrap();
    let tokens = &kernel.model_gateway.tokens;
    assert!(
        tokens.verify(lisa.as_bytes(), Utc::now()).is_none(),
        "LISA's"
    );
    assert!(
        tokens.verify(ran.as_bytes(), Utc::now()).is_none(),
        "the run's"
    );
    assert_eq!(tokens.live(Utc::now()), 0);
    kernel.stop("test").await;
}

// ── T04-11's ports into the gateway (T05-14): `reload.gateway`, `model.route` ──

/// Point the `harness` link at a view of the next generation whose
/// `models/routes.toml` is `routes` (and `harness.toml`, when given).
fn next_generation(f: &support::Fixture, home: &Path, routes: &str, harness: Option<&str>) {
    let link = home.join("harness");
    let next = f.dir.path().join(format!(
        "next-view-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(next.join("models")).unwrap();
    fs::write(next.join("models/routes.toml"), routes).unwrap();
    if let Some(harness) = harness {
        fs::write(next.join("harness.toml"), harness).unwrap();
    }
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&next, &link).unwrap();
}

/// Routes to another of the mock's models.
const OTHER_ROUTES: &str = "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-other\" }\n\
                            [[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-*\"]\n";

/// `reload.gateway` (T04-11, T05-14): the next generation's routes are
/// what the gateway serves and what LISA's next start is given, and the
/// change of LISA's model environment against the one it was last started
/// with restarts `lisa`. Before LISA's first start there is nothing to
/// restart. Routes that do not compile are refused, and the gateway keeps
/// serving the ones it had.
#[tokio::test]
async fn reload_gateway_installs_the_next_generations_models() {
    let f = fixture!();
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("routes.toml"), ROUTES).unwrap();
    let kernel = f.boot().await.unwrap();
    let served = || {
        kernel
            .model_gateway
            .gateway
            .models()
            .routes()
            .strong()
            .map(|r| r.model.clone())
    };
    assert_eq!(served().as_deref(), Some("claude-mock-smoke"));
    let generation = andromeda_core::GenerationId::new(2).unwrap();
    let parts = kernel.kernel_parts();

    // LISA never started: nothing to restart, the routes installed.
    next_generation(&f, &f.home(), OTHER_ROUTES, None);
    let reloaded = parts.for_generation(generation).gateway().await.unwrap();
    assert!(!reloaded.lisa_args_changed);
    assert_eq!(served().as_deref(), Some("claude-mock-other"));
    // New sessions are granted what the gateway now serves (#383 review).
    let granted = || {
        andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context)
            .model_routes
            .iter()
            .flat_map(|(_, models)| models.clone())
            .collect::<Vec<_>>()
    };
    assert!(
        granted().iter().any(|m| m.contains("claude-mock-other")),
        "{:?}",
        granted()
    );

    // LISA started with these routes; the next generation changes them:
    // `lisa` restarts, and its next start names the new model.
    let started = env(&kernel.gateway_start.lisa.for_next_start().await.unwrap());
    assert!(started.values().any(|v| v.contains("claude-mock-other")));
    next_generation(&f, &f.home(), ROUTES, None);
    let reloaded = parts.for_generation(generation).gateway().await.unwrap();
    assert!(reloaded.lisa_args_changed);
    let next = env(&kernel.gateway_start.lisa.for_next_start().await.unwrap());
    assert!(
        next.values().any(|v| v.contains("claude-mock-smoke")),
        "{next:?}"
    );
    // The same routes again: nothing for LISA to restart for.
    let reloaded = parts.for_generation(generation).gateway().await.unwrap();
    assert!(!reloaded.lisa_args_changed);

    // Routes that do not compile: refused, nothing installed.
    next_generation(&f, &f.home(), "schema = 1\n[routes]\nchat = 7\n", None);
    let refused = parts
        .for_generation(generation)
        .gateway()
        .await
        .unwrap_err();
    assert!(refused.contains("models/"), "{refused}");
    assert_eq!(served().as_deref(), Some("claude-mock-smoke"));
    // A `harness.toml` that does not validate refuses the budgets the same
    // way, before anything is installed.
    next_generation(
        &f,
        &f.home(),
        OTHER_ROUTES,
        Some("schema = 1\n[budget]\nnot_a_field = 1\n"),
    );
    let refused = parts
        .for_generation(generation)
        .gateway()
        .await
        .unwrap_err();
    assert!(refused.contains("harness.toml"), "{refused}");
    assert_eq!(served().as_deref(), Some("claude-mock-smoke"));
    kernel.stop("test").await;
}

/// `model.route` (T08 §4.8, T05 §4.11.3): the default route's provider is
/// probed as the kernel and must list the routed model; one it does not
/// list fails the check. Without the provider's key there is nothing to
/// probe (`route_key_stored`), so the check is not planned.
#[tokio::test]
async fn model_route_probes_the_default_route() {
    use andromeda_mock_upstream::{Mock, scenario, serve, tls, upstream};
    let f = fixture!();
    let pki = tls::generate(&["localhost"]).unwrap();
    let ca = f.dir.path().join("ca.pem");
    fs::write(&ca, &pki.ca_pem).unwrap();
    let key = "sk-openai-provider-key-for-the-mock";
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
    let app = upstream(std::sync::Arc::clone(&mock));
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::clone(&pki.server));
    tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    let providers = f.dir.path().join("lib/providers/builtin.toml");
    let shipped = fs::read_to_string(&providers).unwrap();
    fs::write(
        &providers,
        shipped.replacen(
            "base_url = \"https://api.openai.com/v1\"",
            &format!("base_url = \"https://localhost:{port}/v1\"\nnetwork = \"local\""),
            1,
        ),
    )
    .unwrap();
    let good = fs::read_to_string(&f.config).unwrap();
    fs::write(
        &f.config,
        format!("{good}[gateway]\nca_bundle = \"{}\"\n", ca.display()),
    )
    .unwrap();
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    // The OpenAI family: the mock tells it by its host, `localhost`.
    fs::write(
        models.join("routes.toml"),
        "schema = 1\n[routes]\nchat = { provider = \"openai\", model = \"gpt-mock-smoke\" }\n\
         [[allow]]\nprovider = \"openai\"\nmodels = [\"gpt-mock-*\"]\n",
    )
    .unwrap();
    // No key yet: nothing to probe.
    let kernel = f.boot().await.unwrap();
    let generation = andromeda_core::GenerationId::new(2).unwrap();
    assert!(
        !kernel
            .kernel_parts()
            .for_generation(generation)
            .route_key_stored()
    );
    kernel.stop("test").await;
    {
        let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
        let store = SecretStore::open(Box::new(backend)).unwrap();
        store
            .put(
                SecretName::new("openai_api_key").unwrap(),
                SecretValue::new(key.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                Utc::now(),
            )
            .unwrap();
    }
    let kernel = f.boot().await.unwrap();
    let kernel_parts = kernel.kernel_parts();
    let answers = kernel_parts.for_generation(generation);
    assert!(answers.route_key_stored());
    // A default route: model.route applies (release item 46).
    assert_eq!(answers.skipped(&Check::ModelRoute), None);
    let limit = Duration::from_secs(10);
    let listed = answers.run(Check::ModelRoute, limit).await;
    let unlisted = {
        next_generation(
            &f,
            &f.home(),
            "schema = 1\n[routes]\nchat = { provider = \"openai\", model = \"gpt-not-served\" }\n\
             [[allow]]\nprovider = \"openai\"\nmodels = [\"gpt-*\"]\n",
            None,
        );
        kernel_parts
            .for_generation(generation)
            .gateway()
            .await
            .unwrap();
        kernel_parts
            .for_generation(generation)
            .run(Check::ModelRoute, limit)
            .await
    };
    let still_applies = kernel_parts
        .for_generation(generation)
        .skipped(&Check::ModelRoute);
    kernel.stop("test").await;
    assert_eq!(listed, Ok(()), "the mock lists gpt-mock-smoke");
    // A default route that does not work still fails (release item 46).
    assert_eq!(still_applies, None);
    let refused = unlisted.unwrap_err();
    assert!(refused.contains("gpt-not-served"), "{refused}");
}

/// Release item 46: a generation that routes no default (`chat`) model,
/// as the factory state does until a route is set up (a rollback to it,
/// say), verifies through the kernel's own ports. `model.route` is still
/// planned, and recorded passed with `skipped: no_default_route` rather
/// than run or left out (ADR 0007); before, it failed, so such a state
/// could never verify and any first failed change stranded the system.
#[tokio::test]
async fn a_generation_without_a_default_route_verifies_with_model_route_skipped() {
    use andromeda_core::HarnessKind;
    use andromeda_harness::reload::Activation;
    let f = fixture!();
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("routes.toml"), ROUTES).unwrap();
    let kernel = f.boot().await.unwrap();
    let generation = andromeda_core::GenerationId::new(2).unwrap();
    let kernel_parts = kernel.kernel_parts();
    // The factory's routes: no route at all.
    let factory = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../andromeda-harness/defaults/models/routes.toml"),
    )
    .unwrap();
    next_generation(&f, &f.home(), &factory, None);
    let answers = kernel_parts.for_generation(generation);
    let activation = Activation {
        kinds: [HarnessKind::ModelRoute].into_iter().collect(),
        ..Activation::default()
    };
    let verified = andromeda_daemon::reload::reload_and_verify(
        &activation,
        &std::collections::BTreeSet::new(),
        &answers,
        &answers,
        andromeda_daemon::reload::Limits {
            total: Duration::from_secs(30),
            lisa_health: Duration::from_secs(10),
        },
    )
    .await;
    let planned = answers.route_key_stored();
    let skipped = answers.skipped(&Check::ModelRoute);
    kernel.stop("test").await;
    assert!(planned, "model.route is planned without a chat route");
    assert_eq!(skipped.as_deref(), Some("no_default_route"));
    assert!(verified.result.ok, "{:?}", verified.failures);
    let route = verified
        .result
        .checks
        .iter()
        .find(|c| c.name == "model.route")
        .expect("model.route is recorded, not left out");
    assert!(route.ok);
    assert_eq!(route.skipped.as_deref(), Some("no_default_route"));
}

/// A `harness.toml` and model change reloads and verifies through the
/// kernel's own ports, the way T08-7's applier settles an activation (steps
/// 8 and 9, `reload_and_verify`): the rules reload, the gateway takes the
/// new routes and budgets, `policy.load` passes, and the activation is
/// verified, where `reload.gateway` used to roll every such change back.
#[tokio::test]
async fn a_harness_and_model_change_reloads_and_verifies() {
    use andromeda_core::HarnessKind;
    use andromeda_harness::reload::Activation;
    let f = fixture!();
    let models = f.dir.path().join("lib/defaults/harness/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("routes.toml"), ROUTES).unwrap();
    let kernel = f.boot().await.unwrap();
    // The next generation: the current policy, other routes, a budget.
    let link = kernel.paths.harness_view();
    let next = f.dir.path().join("next-generation");
    fs::create_dir_all(next.join("policy")).unwrap();
    for entry in fs::read_dir(link.join("policy")).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, next.join("policy").join(path.file_name().unwrap())).unwrap();
    }
    fs::create_dir_all(next.join("models")).unwrap();
    fs::write(next.join("models/routes.toml"), OTHER_ROUTES).unwrap();
    fs::write(
        next.join("harness.toml"),
        "schema = 1\n[budget.daily]\nrequests = 1000\n",
    )
    .unwrap();
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&next, &link).unwrap();
    let activation = Activation {
        kinds: [HarnessKind::HarnessParam, HarnessKind::ModelRoute]
            .into_iter()
            .collect(),
        ..Activation::default()
    };
    let kernel_parts = kernel.kernel_parts();
    let answers = kernel_parts.for_generation(andromeda_core::GenerationId::new(2).unwrap());
    let verified = andromeda_daemon::reload::reload_and_verify(
        &activation,
        &std::collections::BTreeSet::new(),
        &answers,
        &answers,
        andromeda_daemon::reload::Limits {
            total: Duration::from_secs(30),
            lisa_health: Duration::from_secs(10),
        },
    )
    .await;
    assert!(verified.result.ok, "{:?}", verified.failures);
    assert!(verified.failures.is_empty(), "{:?}", verified.failures);
    assert!(
        verified
            .result
            .checks
            .iter()
            .any(|c| c.name == "policy.load" && c.ok)
    );
    assert_eq!(
        kernel
            .model_gateway
            .gateway
            .models()
            .routes()
            .strong()
            .map(|r| r.model.clone())
            .as_deref(),
        Some("claude-mock-other")
    );
    kernel.stop("test").await;
}

/// The egress wiring (T06 §4.9.3), part 1: the executor hands out its
/// `exec-*` credentials from the very table the proxy behind step 10's
/// listener authenticates against, and points them at that listener.
/// Adversarial: a table of its own (or none) would make every proxied
/// request of an execution a 407.
#[tokio::test]
async fn executions_get_their_credentials_from_the_proxys_table() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    if let Some(executor) = &kernel.executor {
        let egress = executor.egress().expect("the executor has the proxy");
        assert!(std::sync::Arc::ptr_eq(
            &egress.credentials,
            &kernel.model_gateway.egress_credentials
        ));
        assert_eq!(egress.listen, kernel.model_gateway.addr);
    }
    kernel.stop("test").await;
}

/// A `Live` grant (T06 §4.9.3's table): an operator's or the kernel's
/// execution (`exec-*`) and a tool service (`svc-*`) reach the current
/// generation's `[[egress]]` entries that need no confirmation, on their
/// ports; anything else is `not_granted`, and `deny_host` comes first.
/// LISA's (`harness-*`) waits for its own list (`live_grant_pending`); the
/// apt channel never holds a `Live` grant. Adversarial: treating `Live` as
/// `full` would let every operator execution reach any host.
#[tokio::test]
async fn a_live_grant_reaches_the_generations_egress_hosts() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let policy = RulesEgress::new(
        std::sync::Arc::clone(&kernel.context) as std::sync::Arc<dyn KernelContext>
    );
    let holder = |kind| Holder {
        user: "x".into(),
        kind,
        spawn_id: SpawnId::new(),
        grant: EgressGrant::Live,
    };
    let denied = |rule: &str| Decision::Deny { rule: rule.into() };
    let allowed = Decision::Allow { literal: None };
    for kind in [CredentialKind::Exec, CredentialKind::Service] {
        let h = holder(kind);
        assert_eq!(policy.decide(&h, "deb.debian.org", 80), allowed, "{kind:?}");
        assert_eq!(policy.decide(&h, "registry.npmjs.org", 443), allowed);
        assert_eq!(
            policy.decide(&h, "registry.npmjs.org", 80),
            denied("not_granted")
        );
        assert_eq!(policy.decide(&h, "example.com", 443), denied("not_granted"));
        assert_eq!(
            policy.decide(&h, "169.254.169.254", 80),
            denied("cloud_metadata")
        );
    }
    for kind in [CredentialKind::Harness, CredentialKind::Apt] {
        assert_eq!(
            policy.decide(&holder(kind), "deb.debian.org", 443),
            denied("live_grant_pending"),
            "{kind:?}"
        );
    }
    kernel.stop("test").await;
}

/// With the proxy behind step 10's listener and executions given its
/// credentials, the posture's `egress_control` is `cooperative` where no
/// packet filter forces traffic through it (T07 §4.2), not `none`: T02
/// then lets an `allowlist` execution run (through the proxy) instead of
/// refusing it as unconfined. Adversarial: reporting `none` keeps every
/// networked execution, a package install included, refused.
#[tokio::test]
async fn the_posture_knows_the_egress_proxy_runs() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let posture = kernel.context.snapshot().posture.clone();
    assert_ne!(
        posture.egress_control,
        andromeda_core::EgressControl::None,
        "{posture:?}"
    );
    kernel.stop("test").await;
}

// --- egress wiring part 2: LISA's harness-* credential (T06 §4.9.3) ----------

/// Step 13's requests over a booted kernel's real LISA source, with the
/// proxy's table.
fn harness_requests(kernel: &Booted) -> andromeda_daemon::start::KernelRequests {
    andromeda_daemon::start::KernelRequests {
        basic: andromeda_daemon::supervisor::BasicRequests {
            path: "/usr/bin:/bin".into(),
            network: andromeda_core::NetworkNeed::None,
            require: andromeda_executor::proto::Requirements {
                landlock: false,
                seccomp: false,
                cgroup: false,
            },
        },
        paths: kernel.paths.clone(),
        lisa: std::sync::Arc::clone(&kernel.gateway_start.lisa) as _,
        preflight: std::sync::Arc::new(Installed),
        stopped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        posture: std::sync::Arc::new(|| {
            std::sync::Arc::new(andromeda_daemon::kernel::pending_posture(chrono::Utc::now()))
        }),
        hidden: std::sync::Arc::default(),
        egress: Some(andromeda_executor::EgressConfig {
            credentials: std::sync::Arc::clone(&kernel.model_gateway.egress_credentials),
            listen: kernel.model_gateway.addr,
        }),
        issued: andromeda_daemon::start::HarnessIssued::default(),
    }
}

/// The user name and password in a proxy URL.
fn user_password(url: &str) -> (String, String) {
    let rest = url.strip_prefix("http://").unwrap();
    let (user, rest) = rest.split_once(':').unwrap();
    let (password, _) = rest.split_once('@').unwrap();
    (user.to_owned(), password.to_owned())
}

/// Coordinator 2026-12-13 (T11 §9 #13, option a): `lisa` gets a
/// `harness-*` credential of its own for each start, as `HTTPS_PROXY` and
/// `HTTP_PROXY` (no lowercase forms, no `ALL_PROXY`), with `NO_PROXY`
/// keeping the loopback direct. A restart's request revokes the previous
/// spawn's, and the end of the attempt revokes the live one (Track A's
/// rules: one per spawn, revoked on every end). A generation's service
/// gets none and keeps no network (v0.2.0: svc-* is a v0.3 gap).
#[tokio::test]
async fn lisa_gets_a_harness_credential_for_each_start_and_loses_it_at_the_end() {
    use andromeda_daemon::supervisor::ServiceRequests as _;
    use andromeda_executor::egress::{CredentialKind, EgressGrant};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let table = std::sync::Arc::clone(&kernel.model_gateway.egress_credentials);
    let requests = harness_requests(&kernel);
    let lisa = andromeda_daemon::start::lisa_manifest(&kernel.paths).unwrap();

    let first = SpawnId::new();
    let request = requests.request(&lisa, first).await.unwrap();
    let url = request.env["HTTPS_PROXY"].clone();
    assert_eq!(request.env["HTTP_PROXY"], url);
    for absent in ["https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"] {
        assert!(!request.env.contains_key(absent), "{absent}");
    }
    assert!(request.env["NO_PROXY"].split(',').any(|h| h == "127.0.0.1"));
    let (user, password) = user_password(&url);
    assert_eq!(user, format!("harness-{first}"));
    let holder = table.authenticate(&user, &password).unwrap();
    assert_eq!(
        (holder.kind, holder.grant),
        (CredentialKind::Harness, EgressGrant::Live)
    );

    // The next start: a fresh credential, the old one revoked first.
    let second = requests.request(&lisa, SpawnId::new()).await.unwrap();
    let (user2, password2) = user_password(&second.env["HTTPS_PROXY"]);
    assert!(
        table.authenticate(&user, &password).is_none(),
        "the old one goes"
    );
    assert!(table.authenticate(&user2, &password2).is_some());
    // The attempt ends (exit, crash, stop: `Service::after` calls this).
    requests.ended(&lisa).await;
    assert!(table.authenticate(&user2, &password2).is_none());
    assert_eq!(table.live_count(), 0);

    // A generation's service: no credential, no network.
    let web = andromeda_harness::ServiceManifest::parse(
        "harness/services/web.toml",
        "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\n",
        andromeda_harness::ServiceSource::Generation,
    )
    .unwrap();
    let request = requests.request(&web, SpawnId::new()).await.unwrap();
    assert!(
        !request
            .env
            .keys()
            .any(|k| k.to_ascii_uppercase().ends_with("_PROXY"))
    );
    assert_eq!(request.network, andromeda_core::NetworkNeed::None);
    assert_eq!(table.live_count(), 0);
    kernel.stop("test").await;
}

/// Through the real listener and proxy behind step 10: LISA's credential
/// reaches nothing on the loopback (CONNECT to `127.0.0.1:7780`,
/// `localhost:7780` and `[::1]:7780`, and an absolute URI to another
/// loopback service, are refused 403), and once its attempt ends the same
/// credential is a 407.
#[tokio::test]
async fn lisas_credential_reaches_no_loopback_and_is_void_after_its_end() {
    use andromeda_daemon::supervisor::ServiceRequests as _;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let addr = kernel.model_gateway.addr;
    let requests = harness_requests(&kernel);
    let lisa = andromeda_daemon::start::lisa_manifest(&kernel.paths).unwrap();
    let url = requests.request(&lisa, SpawnId::new()).await.unwrap().env["HTTPS_PROXY"].clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    wait_for(&f.control()).await;
    let auth = basic(&url);
    for (line, host) in [
        ("CONNECT 127.0.0.1:7780 HTTP/1.1", "127.0.0.1:7780"),
        ("CONNECT localhost:7780 HTTP/1.1", "localhost:7780"),
        ("CONNECT [::1]:7780 HTTP/1.1", "[::1]:7780"),
        // Another loopback service in absolute form (LISA's web, 5757).
        // The gateway's own origin in absolute form is not here: it is
        // served as a gateway request (#403), which is how LISA 016c44cf,
        // ignoring NO_PROXY, reaches its models.
        ("GET http://127.0.0.1:5757/ HTTP/1.1", "127.0.0.1:5757"),
    ] {
        let reply = exchange(
            addr,
            format!("{line}\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{line}: {reply}");
    }
    // Revoked: a destination the listener would otherwise judge (not
    // loopback, which #403 refuses before any credential is read) now
    // answers 407.
    requests.ended(&lisa).await;
    let reply = exchange(
        addr,
        format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        ),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 407"), "{reply}");
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
}

/// LISA's `Live` list (T06 §4.9.3): T02 `harness_egress_hosts` over the
/// current generation's manifest hosts (its provider upstreams among them)
/// and the posture, plus whatever its `ApprovedNetwork` source adds, on
/// those entries' ports; anything else is `not_granted`, `deny_host` first.
/// Production adds nothing (`NoApproved`, release item 56, ADR 0014); a fake
/// source here checks the plumbing. Adversarial: taking LISA's `Live` grant
/// as `full`, or dropping what the source adds, would be caught here.
#[tokio::test]
async fn lisas_live_list_is_the_generations_hosts_and_what_its_source_adds() {
    use andromeda_daemon::gateway::{ApprovedNetwork, HarnessEgress};
    struct Approved;
    impl ApprovedNetwork for Approved {
        fn approved_network(
            &self,
            _: chrono::DateTime<Utc>,
        ) -> std::sync::Arc<[(andromeda_core::HostPattern, Option<u16>)]> {
            std::sync::Arc::from(vec![(
                andromeda_core::HostPattern::exact("approved.example.test").unwrap(),
                Some(443),
            )])
        }
    }
    let f = fixture!();
    // The posture pinned personal, the same on every host (a Linux runner
    // or a container is otherwise `disposable`): the override only tightens.
    let mut config = fs::read_to_string(&f.config).unwrap();
    config.push_str("[posture]\nforce_kind = \"personal\"\n");
    fs::write(&f.config, config).unwrap();
    // Generation 2 declares a tool reaching `tool.example.test`; the kernel
    // then starts on it, so its context names it.
    let paths = {
        let kernel = f.boot().await.unwrap();
        let paths = kernel.paths.clone();
        kernel.stop("test").await;
        paths
    };
    fs::create_dir_all(paths.lisa_home()).unwrap();
    apply_tool(&paths, "tool.example.test");
    let kernel = f.boot().await.unwrap();
    let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
    let secrets = std::sync::Arc::new(SecretStore::open(Box::new(backend)).unwrap());
    let policy = RulesEgress::new(
        std::sync::Arc::clone(&kernel.context) as std::sync::Arc<dyn KernelContext>
    )
    .with_harness(HarnessEgress::new(
        kernel.paths.clone(),
        secrets,
        std::sync::Arc::new(Approved),
    ));
    let lisa = Holder {
        user: "harness-x".into(),
        kind: CredentialKind::Harness,
        spawn_id: SpawnId::new(),
        grant: EgressGrant::Live,
    };
    let allowed = Decision::Allow { literal: None };
    let denied = |rule: &str| Decision::Deny { rule: rule.into() };
    // A host the generation's manifests declare (its tool's).
    assert_eq!(policy.decide(&lisa, "tool.example.test", 443), allowed);
    assert_eq!(policy.decide(&lisa, "approved.example.test", 443), allowed);
    assert_eq!(
        policy.decide(&lisa, "approved.example.test", 80),
        denied("not_granted")
    );
    assert_eq!(
        policy.decide(&lisa, "example.com", 443),
        denied("not_granted")
    );
    assert_eq!(
        policy.decide(&lisa, "127.0.0.1", 7780),
        denied("local_control_surfaces")
    );
    // On a personal posture the generation's own `[[egress]]` hosts
    // (factory `os_packages`) are an execution's, never LISA's: T02 gives
    // LISA the manifest alone there.
    assert_eq!(
        kernel.context.snapshot().posture.kind,
        andromeda_core::PostureKind::Personal
    );
    assert_eq!(
        policy.decide(&lisa, "deb.debian.org", 80),
        denied("not_granted")
    );
    // The generation's hosts cannot be read (the provider registry gone):
    // refused, even the tool's host (fail closed).
    let registry = kernel.paths.builtin_providers();
    let aside = registry.with_extension("aside");
    fs::rename(&registry, &aside).unwrap();
    let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
    let blind = RulesEgress::new(
        std::sync::Arc::clone(&kernel.context) as std::sync::Arc<dyn KernelContext>
    )
    .with_harness(HarnessEgress::new(
        kernel.paths.clone(),
        std::sync::Arc::new(SecretStore::open(Box::new(backend)).unwrap()),
        std::sync::Arc::new(Approved),
    ));
    let unknown = denied(andromeda_daemon::gateway::HARNESS_HOSTS_UNKNOWN);
    assert_eq!(blind.decide(&lisa, "tool.example.test", 443), unknown);
    assert_eq!(blind.decide(&lisa, "approved.example.test", 443), unknown);
    fs::rename(&aside, &registry).unwrap();
    kernel.stop("test").await;
}

/// Apply, outside any kernel, a change adding tool `hello` whose manifest
/// declares `host` (`requires.network`).
fn apply_tool(paths: &andromeda_core::Paths, host: &str) {
    use andromeda_harness::apply::{self, ApplyLayout, Groups, NoPackages};
    use andromeda_harness::change::{ChangeRequest, Submitter, propose};
    use andromeda_harness::store::GenerationStore;
    use std::os::unix::fs::MetadataExt as _;
    let tool = format!(
        "schema = 1\nname = \"hello\"\ndescription = \"Say hello\"\nexpose_to_harness = true\n\n\
         [entry]\ntype = \"command\"\nargv = [\"run.sh\"]\n\n[input]\nschema = \"schema/input.json\"\n\n\
         [requires]\nprofile = \"workspace\"\nnetwork = [\"{host}\"]\n\n\
         [limits]\nwall_seconds = 60\nmemory_bytes = 268435456\noutput_bytes = 1048576\n"
    );
    let put = |path: &str, mode: &str, bytes: &[u8]| {
        serde_json::json!({"op": "put", "domain": "andromeda", "path": path, "mode": mode,
                           "content_b64": base64(bytes)})
    };
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let base = store.pointers().unwrap().current.unwrap().get();
    let request: ChangeRequest = serde_json::from_value(serde_json::json!({
        "base_generation": base,
        "title": "a tool",
        "rationale": "asked for",
        "session": andromeda_core::SessionId::new(),
        "operations": [
            put("tools/hello/tool.toml", "0644", tool.as_bytes()),
            put("tools/hello/run.sh", "0755", b"#!/bin/sh\necho hello\n"),
            put("tools/hello/schema/input.json", "0644",
                b"{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}\n"),
        ],
    }))
    .unwrap();
    let layout = andromeda_harness::view::Layout::of(paths);
    let proposal = propose(&store, &layout, &request, Submitter::Harness).unwrap();
    let gid = |p: &std::path::Path| fs::metadata(p).unwrap().gid();
    let apply_layout = ApplyLayout::of(
        paths,
        Groups {
            kernel: gid(&paths.kernel_dir()),
            harness: gid(&paths.lisa_home()),
        },
    );
    let change = andromeda_core::ChangeId::new();
    apply::apply(
        &store,
        &apply_layout,
        &apply::Request {
            change: &change,
            proposal: &proposal,
            expected_digest: &proposal.digest,
            tainted: false,
            now: Utc::now(),
        },
        &NoPackages,
    )
    .unwrap();
    apply::acknowledge(&apply_layout, &change).unwrap();
}

/// A helper whose first spawn crashes (exit 1) right after it started; the
/// later ones run until signalled.
#[derive(Default)]
struct CrashOnce(std::sync::Mutex<Vec<andromeda_executor::proto::SpawnRequest>>);

impl andromeda_daemon::supervisor::Launch for CrashOnce {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        use andromeda_daemon::supervisor::{ExitInfo, ServiceEvent, ServiceProcess};
        let first = {
            let mut seen = self.0.lock().unwrap();
            seen.push(request);
            seen.len() == 1
        };
        Box::pin(async move {
            let (events, rx) = tokio::sync::mpsc::channel(16);
            let (signals, mut signalled) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let _ = events.send(ServiceEvent::Started { pid: Some(7) }).await;
                let code = if first {
                    Some(1)
                } else {
                    let _ = signalled.recv().await;
                    Some(0)
                };
                let _ = events
                    .send(ServiceEvent::Exited(ExitInfo {
                        code,
                        signal: None,
                        oom_kill: false,
                    }))
                    .await;
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

/// Track A's rules for LISA's `harness-*` credential, through the real
/// supervisor: a crash revokes the spawn's credential and the restart gets
/// a fresh one; stopping every service leaves none live. Nothing survives
/// an andromedad restart either: the table lives in memory only and starts
/// empty.
#[tokio::test]
async fn lisas_credential_goes_with_each_attempt_through_the_supervisor() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let table = std::sync::Arc::clone(&kernel.model_gateway.egress_credentials);
    assert_eq!(table.live_count(), 0, "a new kernel's table is empty");
    kernel.lisa_preflight = std::sync::Arc::new(Installed);
    let launch = std::sync::Arc::new(CrashOnce::default());
    kernel.start_services_with(Some(std::sync::Arc::clone(&launch) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    // The crash, then the restart after its back-off.
    for _ in 0..1500 {
        if launch.0.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let spawns = launch.0.lock().unwrap().clone();
    assert!(spawns.len() >= 2, "LISA was not restarted after its crash");
    let (crashed_user, crashed_password) = user_password(&spawns[0].env["HTTPS_PROXY"]);
    let (user, password) = user_password(&spawns[1].env["HTTPS_PROXY"]);
    assert_ne!(crashed_user, user, "one credential per spawn");
    assert!(
        table
            .authenticate(&crashed_user, &crashed_password)
            .is_none(),
        "the crash revoked it"
    );
    assert!(table.authenticate(&user, &password).is_some());
    assert_eq!(table.live_count(), 1);
    supervisor.stop_all().await;
    assert!(
        table.authenticate(&user, &password).is_none(),
        "the stop revoked it"
    );
    assert_eq!(table.live_count(), 0);
    kernel.stop("test").await;
}
