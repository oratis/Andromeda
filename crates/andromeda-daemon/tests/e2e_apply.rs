#![cfg(unix)]
//! Release item 10: end-to-end applies through the booted kernel's
//! `POST /v2/changes/{id}/apply` (T08 §4.5–§4.8, T04-11). Each change is
//! submitted through the real control router, approved through
//! `/v2/approvals/{id}/decide` where T02 asks, and applied by the
//! production applier (#378): T08-8's apply, `generation.activated`, then
//! T04-11's settle with the kernel's own reload and verification ports
//! (#383) — the real gateway with `model.route` against the mock provider
//! (#453's tests' TLS mock), the real selftest runner (#387) — and the
//! acknowledgement. Each case ends with the same three facts
//! ([`settled`]): `generation.activated` for the new generation, the
//! generation verified (its `meta.json`, the change's result, and
//! `GET /v2/health`'s `generation.current_verified`), and its activation
//! journal acknowledged.
//!
//! LISA's preflight is the kernel's own (item 45): P2–P4 run through its
//! drift guard over the installed templates, so a restarted `lisa` runs P4's
//! drift scan, which takes the generation store's lock, as in production.
//! With the stand-in preflight these cases had, the activation that holds
//! the lock through `restart_lisa` never met it; on that code they fail
//! with `lisa.health: lisa was not ready in time: starting ()`.
//!
//! What is not the daemon's own: the privileged helper and the process it
//! spawns. Services start through a launcher that records (the kernel
//! supervises them as usual), LISA's readiness answers from a stand-in on
//! its port (127.0.0.1:5757), and the tool selftest's run is played by a
//! scripted sandbox backend behind the real executor service, as
//! `tests/executor.rs` does. Nothing here needs root; every case runs on
//! every host the daemon tests run on (the fixtures skip as root, the
//! kernel account never being root).

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{ChangeId, GenerationId};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::health_generation::GENERATION_TTL;
use andromeda_harness::store::{GenerationStore, Meta};
use andromeda_runtime::sessions::KernelContext as _;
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

/// A `put` in the andromeda domain.
fn put(path: &str, content: &str, mode: &str) -> Value {
    json!({"op": "put", "domain": "andromeda", "path": path, "mode": mode,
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

    /// The kernel's own generation, from its snapshot: the base
    /// [`Kernel::submit`] uses, and what [`Kernel::listed_current`] must
    /// list.
    fn generation(&self) -> u64 {
        self.booted.context.snapshot().generation.get()
    }

    fn store(&self) -> GenerationStore {
        GenerationStore::open(&self.booted.paths.generations_dir()).unwrap()
    }

    /// `POST /v2/changes` as the operator, based on the kernel's
    /// generation ([`Kernel::generation`], not a listed one): the change,
    /// as answered.
    async fn submit(&self, title: &str, operations: Vec<Value>) -> Value {
        self.submit_based(self.generation(), title, operations)
            .await
    }

    /// What the CLI bases a change on (`rescue reset-routes`, `change
    /// propose`): `current` from `GET /v2/generations?limit=1`, read as
    /// the operator. It must be the kernel's generation.
    async fn listed_current(&self) -> u64 {
        let (status, listed) = call(
            &self.router,
            self.operator(),
            "GET",
            "/v2/generations?limit=1",
            "",
        )
        .await;
        assert_eq!(status, 200, "{listed}");
        let current = listed["current"]
            .as_u64()
            .unwrap_or_else(|| panic!("the list names current: {listed}"));
        assert_eq!(
            current,
            self.generation(),
            "the list names the kernel's generation"
        );
        current
    }

    /// `POST /v2/changes` as the operator, based on `base`: the change,
    /// as answered.
    async fn submit_based(&self, base: u64, title: &str, operations: Vec<Value>) -> Value {
        let body = json!({
            "base_generation": base,
            "title": title,
            "rationale": "release item 10",
            "operations": operations,
        });
        let (status, answer) = call(
            &self.router,
            self.operator(),
            "POST",
            "/v2/changes",
            &body.to_string(),
        )
        .await;
        assert_eq!(status, 201, "{answer}");
        answer["change"].clone()
    }

    /// T02 asked: the operator approves the change's item through
    /// `/v2/approvals/{id}/decide`, with the digest the item shows.
    async fn approve(&self, change: &Value) {
        assert_eq!(change["state"], "awaiting_approval", "{change}");
        let item = change["decision"]["approval"].as_str().unwrap();
        let (status, shown) = call(
            &self.router,
            self.operator(),
            "GET",
            &format!("/v2/approvals/{item}"),
            "",
        )
        .await;
        assert_eq!(status, 200, "{shown}");
        let digest = &shown["approval"]["digest"];
        assert!(digest.is_string(), "{shown}");
        let body = json!({"decision": "approve", "digest": digest, "surface": "cli"});
        let (status, decided) = call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/approvals/{item}/decide"),
            &body.to_string(),
        )
        .await;
        assert_eq!(status, 200, "{decided}");
    }

    /// `POST /v2/changes/{id}/apply` with the change's digest.
    async fn apply(&self, change: &Value) -> (u16, Value) {
        let id = change["id"].as_str().unwrap();
        call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/changes/{id}/apply"),
            &json!({"expected_digest": change["digest"]}).to_string(),
        )
        .await
    }

    /// Steps 13 and 14 as `serve` leaves them, with a launcher that only
    /// records (no helper here): the supervisor (LISA among its services)
    /// and the scheduler; then the parts an activation reloads.
    fn serve_parts(&mut self) {
        self.serve_with(Arc::new(Recorder));
    }

    /// [`Kernel::serve_parts`] with `launch` for every spawn.
    fn serve_with(&mut self, launch: Arc<dyn andromeda_daemon::supervisor::Launch>) {
        // LISA's real preflight (item 45): P1 passes (no LISA binary here),
        // P2–P4 are the kernel's own drift guard over the templates T12
        // installs, so a restarted `lisa` runs P4's drift scan, which takes
        // the generation store's lock, as in production.
        installed(&self.booted.paths);
        self.booted.lisa_preflight = Arc::new(andromeda_daemon::drift::KernelPreflight {
            installed: Arc::new(Installed),
            home: Arc::clone(&self.booted.drift),
        });
        self.booted.start_services_with(Some(Arc::clone(&launch)));
        self.booted
            .start_scheduler_with(launch, Arc::new(andromeda_daemon::scheduler::SystemClock));
        let parts = Arc::new(self.booted.kernel_parts());
        self.booted.set_parts(parts);
    }

    /// Wait for `lisa`'s first start to be ready (its preflight is real:
    /// P2–P4 take a moment). A change applied before then needs no restart
    /// for new model variables, since that start reads them itself, so the
    /// cases that check `lisa.health` wait first.
    async fn lisa_up(&self) {
        let supervisor = self.booted.supervisor.as_ref().expect("services started");
        for _ in 0..1000 {
            let state = supervisor
                .status()
                .into_iter()
                .find(|s| s.name == "lisa")
                .map(|s| s.state);
            if state == Some(andromeda_daemon::supervisor::ServiceState::Ready) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("lisa's first start was not ready in time");
    }

    /// [`Kernel::apply`] on a task of its own, to act while it runs.
    fn applying(&self, change: &Value) -> tokio::task::JoinHandle<(u16, Value)> {
        let (router, operator) = (self.router.clone(), self.operator());
        let path = format!("/v2/changes/{}/apply", change["id"].as_str().unwrap());
        let body = json!({"expected_digest": change["digest"]}).to_string();
        tokio::spawn(async move { call(&router, operator, "POST", &path, &body).await })
    }
}

/// Every spawn starts and runs until it is signalled.
struct Recorder;

impl andromeda_daemon::supervisor::Launch for Recorder {
    fn spawn(
        &self,
        _: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        use andromeda_daemon::supervisor::{ExitInfo, ServiceEvent, ServiceProcess};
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

/// [`Recorder`], but every spawn after the first waits until the test
/// releases it: the verification of an activation that restarts `lisa`
/// then waits on `lisa.health`, with the store's lock released (item 45).
/// A spawn is requested only after its preflight ran, so reaching the
/// second one means the restarted `lisa`'s P4 ran during the verification.
#[derive(Default)]
struct Held {
    spawns: std::sync::atomic::AtomicUsize,
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl andromeda_daemon::supervisor::Launch for Held {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        Box::pin(async move {
            if self
                .spawns
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                > 0
            {
                self.reached.notify_one();
                self.release.notified().await;
            }
            Recorder.spawn(request).await
        })
    }
}

/// P1 (the LISA binary installed) passes: there is none here. P2–P4 are
/// real ([`Kernel::serve_parts`]).
struct Installed;

impl andromeda_daemon::start::LisaPreflight for Installed {
    fn check(
        &self,
        _paths: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

const PLUGIN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../integrations/lisa/plugin"
);

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// What T12 installs and `andromeda-init` makes, as `tests/drift.rs` has
/// it: the plugin templates and the system skills under
/// `defaults/lisa-plugin/`, and `LISA_HOME`. P2 and P3 render from them.
fn installed(paths: &andromeda_core::Paths) {
    let factory = paths.defaults_lisa_plugin();
    copy_tree(Path::new(PLUGIN), &factory);
    for (name, text) in andromeda_lisa::SYSTEM_SKILLS {
        let dir = factory.join("system-skills").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), text).unwrap();
    }
    std::fs::create_dir_all(paths.lisa_home()).unwrap();
    // The groups P2 gives the LISA domain are those of `kernel/` and
    // `LISA_HOME` (`andromeda-init` sets them); a new directory here may
    // inherit its parent's group (BSD), one this user cannot chown to.
    let gid = Some(rustix::process::getegid().as_raw());
    for dir in [paths.kernel_dir(), paths.lisa_home()] {
        std::os::unix::fs::chown(&dir, None, gid).unwrap();
    }
}

/// LISA's readiness (its manifest's `[ready]`: `GET
/// 127.0.0.1:5757/healthz`, T11 §4.2.2) answered by a stand-in, once for
/// the whole test binary: a change that restarts `lisa` (a tool, or new
/// model variables) is verified by `lisa.health`, which waits for the
/// supervisor to see it ready. `false` when the port is taken (a LISA
/// running on this machine): the cases that restart LISA then skip.
fn lisa_ready() -> bool {
    use std::io::{Read as _, Write as _};
    static BOUND: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BOUND.get_or_init(|| {
        let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:5757") else {
            eprintln!("skipped: 127.0.0.1:5757 is taken, LISA's readiness cannot be stood in for");
            return false;
        };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.0 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\n\r\n{\"ok\":true}",
                );
            }
        });
        true
    })
}

/// A booted kernel on `f`, as `tests/applier.rs` sets one up: the posture
/// pinned (the same session template on every host), `LISA_HOME` prepared
/// as `andromeda-init` and P2 leave it, the decision's origin check stood
/// in for (these requests carry no peer process to trace, F04 §6.2.2).
async fn kernel(f: Fixture) -> Kernel {
    let mut config = std::fs::read_to_string(&f.config).unwrap();
    config.push_str("[posture]\nforce_kind = \"personal\"\n");
    std::fs::write(&f.config, config).unwrap();
    let mut booted = f.boot().await.unwrap();
    let lisa = booted.paths.lisa_home();
    std::fs::create_dir_all(&lisa).unwrap();
    // The test user's own group: under `/var/tmp` (the tool case) a new
    // directory takes the parent's group on BSDs, one the test user may
    // not be in, and P2's setgid bit would not hold.
    let gid = rustix::process::getegid().as_raw();
    std::os::unix::fs::chown(&lisa, None, Some(gid)).unwrap();
    andromeda_lisa::prepare_lisa_home(
        &lisa,
        &andromeda_lisa::Owners {
            kernel_uid: rustix::process::geteuid().as_raw(),
            kernel_gid: gid,
            harness_gid: gid,
        },
    )
    .unwrap();
    booted.origin_check = |_, _, _| None;
    let router = booted.control_router();
    Kernel { f, booted, router }
}

fn records(f: &Fixture, kind: &str) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == kind)
        .collect()
}

/// What every case ends with (release item 10), for `change`, applied
/// as `answer`, which made generation `made`:
/// - `generation.activated` for `made`, naming the change;
/// - `made` verified: `meta.json`'s result passed with every check in
///   `checks` among its own; the change `applied` without a
///   `verified: false` (the record marks only an unverified activation);
///   and `GET /v2/health`'s `generation.current_verified` true;
/// - its activation journal acknowledged: settle ran to the end.
async fn settled(k: &Kernel, change: &Value, answer: &Value, made: u64, checks: &[&str]) {
    assert_eq!(answer["change"]["state"], "applied", "{answer}");
    let result = &answer["change"]["result"];
    assert_eq!(result["generation"], made, "{answer}");
    assert_ne!(result["verified"], false, "{answer}");
    let activated = records(&k.f, "generation.activated");
    assert!(
        activated
            .iter()
            .any(|r| r["data"]["generation"] == made && r["data"]["change"] == change["id"]),
        "{activated:?}"
    );
    let store = k.store();
    assert_eq!(store.pointers().unwrap().current.unwrap().get(), made);
    let meta: Meta = store.meta(GenerationId::new(made).unwrap()).unwrap();
    let verify = meta.verify.expect("a verification result is recorded");
    assert!(verify.ok, "{verify:?}");
    for name in checks {
        assert!(
            verify.checks.iter().any(|c| c.name == *name && c.ok),
            "{name} passed: {verify:?}"
        );
    }
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    assert!(
        !k.booted
            .paths
            .changes_dir()
            .join(id.to_string())
            .join(andromeda_harness::apply::JOURNAL)
            .exists(),
        "the activation journal is acknowledged"
    );
    health_shows_verified(k, made).await;
}

/// `GET /v2/health` names `made` current and verified (it reads the
/// generation's record again once its TTL is over).
async fn health_shows_verified(k: &Kernel, made: u64) {
    let deadline = std::time::Instant::now() + GENERATION_TTL * 5;
    loop {
        let (status, health) = call(&k.router, k.operator(), "GET", "/v2/health", "").await;
        assert_eq!(status, 200, "{health}");
        let generation = &health["generation"];
        if generation["current"] == made && generation["current_verified"] == true {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "health never showed {made} verified: {generation}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// No activation journal is pending under `changes/`: every activation,
/// rollbacks included, was acknowledged.
fn no_journal_pending(k: &Kernel) {
    let changes = k.booted.paths.changes_dir();
    for entry in std::fs::read_dir(&changes).unwrap() {
        let journal = entry
            .unwrap()
            .path()
            .join(andromeda_harness::apply::JOURNAL);
        assert!(!journal.exists(), "{} is pending", journal.display());
    }
}

/// Case 1: an approved `harness.toml` change (`HarnessParam`). Scanning for
/// drift less often loosens it (T02 §4.10 V12), so T02 asks; once the
/// operator approves it the change applies, the rules and the gateway's
/// budgets reload, and `policy.load` verifies the new generation.
#[tokio::test]
async fn an_approved_harness_toml_change_applies_and_verifies() {
    let Some(f) = Fixture::new() else { return };
    let mut k = kernel(f).await;
    k.serve_parts();
    let before = k.generation();
    let change = k
        .submit(
            "scan for drift every minute",
            vec![put(
                "harness.toml",
                "schema = 1\n[drift]\nscan_interval_seconds = 60\n",
                "0644",
            )],
        )
        .await;
    k.approve(&change).await;
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    settled(&k, &change, &answer, before + 1, &["policy.load"]).await;
    let view = k.booted.paths.harness_view().join("harness.toml");
    assert!(
        std::fs::read_to_string(view)
            .unwrap()
            .contains("scan_interval_seconds = 60")
    );
    k.booted.stop("test").await;
}

/// The mock upstream (TLS, trusted through `[gateway] ca_bundle`) as the
/// `openai` provider on a local network, with its key stored; the factory
/// routes (`models/routes.toml` of generation 1) on its `gpt-mock-smoke`.
/// The mock lists `gpt-mock-<scenario>` for each of its scenarios, so
/// `gpt-mock-smoke` and `gpt-mock-usage_omitted` both answer `model.route`.
async fn mock_provider(f: &Fixture) -> Arc<andromeda_mock_upstream::Mock> {
    mock_provider_with(f, &routes("gpt-mock-smoke")).await
}

/// [`mock_provider`] with `factory_routes` as the factory's
/// `models/routes.toml` (so generation 1's).
async fn mock_provider_with(
    f: &Fixture,
    factory_routes: &str,
) -> Arc<andromeda_mock_upstream::Mock> {
    use andromeda_gateway::{FileBackend, SecretSource, SecretStore, SecretValue};
    use andromeda_mock_upstream::{Mock, scenario, serve, tls, upstream};
    let key = "sk-openai-provider-key-for-item-10";
    let pki = tls::generate(&["localhost"]).unwrap();
    let ca = f.dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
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
    let shipped = std::fs::read_to_string(&providers).unwrap();
    let pointed = shipped.replacen(
        "base_url = \"https://api.openai.com/v1\"",
        &format!("base_url = \"https://localhost:{port}/v1\"\nnetwork = \"local\""),
        1,
    );
    assert_ne!(pointed, shipped);
    std::fs::write(&providers, pointed).unwrap();
    let good = std::fs::read_to_string(&f.config).unwrap();
    std::fs::write(
        &f.config,
        format!("{good}[gateway]\nca_bundle = \"{}\"\n", ca.display()),
    )
    .unwrap();
    let models = f.dir.path().join("lib/defaults/harness/models");
    std::fs::create_dir_all(&models).unwrap();
    std::fs::write(models.join("routes.toml"), factory_routes).unwrap();
    // A first start lays out the volume (generation 1 on these routes);
    // then the key, as `andromeda keys add` stores it, while no kernel runs.
    f.boot().await.unwrap().stop("test").await;
    let (backend, _) = FileBackend::open(&f.kernel().join("secrets")).unwrap();
    SecretStore::open(Box::new(backend))
        .unwrap()
        .put(
            andromeda_core::SecretName::new("openai_api_key").unwrap(),
            SecretValue::new(key.as_bytes().to_vec()).unwrap(),
            andromeda_core::Principal::Operator,
            SecretSource::Stdin,
            chrono::Utc::now(),
        )
        .unwrap();
    mock
}

/// `models/routes.toml` with every purpose on `model` (openai).
fn routes(model: &str) -> String {
    format!(
        "schema = 1\n[routes]\nchat = {{ provider = \"openai\", model = \"{model}\" }}\n\
         triage = {{ provider = \"openai\", model = \"{model}\" }}\n\
         [[allow]]\nprovider = \"openai\"\nmodels = [\"gpt-mock-*\"]\n"
    )
}

/// The default (`chat`) model the gateway serves now.
fn served(k: &Kernel) -> Option<String> {
    k.booted
        .model_gateway
        .gateway
        .models()
        .routes()
        .strong()
        .map(|r| r.model.clone())
}

/// Case 2: a model change (`ModelRoute`): the default route moves to
/// another model the provider lists. The gateway reloads, LISA restarts on
/// its new model variables, `model.route` probes the new route through the
/// real gateway to the mock provider, and the gateway serves the new
/// route.
#[tokio::test]
async fn a_route_change_reloads_the_gateway_and_verifies_model_route() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let mock = mock_provider(&f).await;
    let mut k = kernel(f).await;
    k.serve_parts();
    k.lisa_up().await;
    assert_eq!(served(&k).as_deref(), Some("gpt-mock-smoke"));
    let before = k.generation();
    let asked = mock.requests().len();
    let change = k
        .submit(
            "another default model",
            vec![put(
                "models/routes.toml",
                &routes("gpt-mock-usage_omitted"),
                "0644",
            )],
        )
        .await;
    if change["state"] == "awaiting_approval" {
        k.approve(&change).await;
    }
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    settled(
        &k,
        &change,
        &answer,
        before + 1,
        &["model.route", "lisa.health"],
    )
    .await;
    assert!(
        mock.requests().len() > asked,
        "model.route asked the provider"
    );
    assert_eq!(served(&k).as_deref(), Some("gpt-mock-usage_omitted"));
    k.booted.stop("test").await;
}

/// The `harness` groups `andromeda-init` gave the volume, for T08's
/// layout (as the applier takes them).
fn apply_layout(paths: &andromeda_core::Paths) -> andromeda_harness::apply::ApplyLayout {
    use std::os::unix::fs::MetadataExt as _;
    let gid = |p: std::path::PathBuf| std::fs::metadata(p).unwrap().gid();
    andromeda_harness::apply::ApplyLayout::of(
        paths,
        andromeda_harness::apply::Groups {
            kernel: gid(paths.kernel_dir()),
            harness: gid(paths.lisa_home()),
        },
    )
}

/// Item 45 (T08 §4.8): an activation that restarts `lisa` releases the
/// store's lock while it reloads and checks, so the restarted `lisa`'s
/// preflight runs P4 (which puts back the protected drift planted before
/// the change) and `lisa` starts. Nothing else activates meanwhile: T08-11's
/// rollback meets the activation's pending journal, and a second change's
/// apply cannot activate before the first is recorded (it meets the journal,
/// or waits behind it and comes after). The result is then recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_an_activation_is_verified_the_lock_is_free_and_nothing_else_activates() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let _mock = mock_provider(&f).await;
    let mut k = kernel(f).await;
    let held = Arc::new(Held::default());
    k.serve_with(Arc::clone(&held) as _);
    k.lisa_up().await;
    let mcp = k.booted.paths.lisa_home().join("mcp.json");
    let placeholder = std::fs::read(&mcp).unwrap();
    std::fs::write(&mcp, b"{\"mcpServers\":{\"x\":{\"command\":\"/tmp/x\"}}}\n").unwrap();
    let before = k.generation();
    let change = k
        .submit(
            "another default model",
            vec![put(
                "models/routes.toml",
                &routes("gpt-mock-usage_omitted"),
                "0644",
            )],
        )
        .await;
    if change["state"] == "awaiting_approval" {
        k.approve(&change).await;
    }
    let applying = k.applying(&change);

    // The window: the restarted `lisa` is about to spawn, its preflight
    // done while the activation waits on `lisa.health`.
    tokio::time::timeout(Duration::from_secs(20), held.reached.notified())
        .await
        .expect("the restarted lisa's preflight ran while the activation was verified");
    let made = GenerationId::new(before + 1).unwrap();
    let store = k.store();
    assert_eq!(store.pointers().unwrap().current, Some(made));
    assert!(
        store.meta(made).unwrap().verify.is_none(),
        "not recorded yet"
    );
    assert_eq!(std::fs::read(&mcp).unwrap(), placeholder, "P4 put it back");
    assert!(
        records(&k.f, "drift.reverted")
            .iter()
            .any(|r| r["data"]["check"] == "P4" && r["data"]["path"] == "mcp.json"),
        "audited"
    );
    // T08-11's rollback (the operator's, release item 41) meets the journal.
    let layout = apply_layout(&k.booted.paths);
    let back = andromeda_harness::apply::rollback(
        &store,
        &layout,
        &andromeda_harness::apply::Rollback {
            to: GenerationId::new(before).unwrap(),
            proposer: "operator",
            now: chrono::Utc::now(),
        },
        &andromeda_harness::apply::NoPackages,
    );
    assert!(
        matches!(
            back,
            Err(andromeda_harness::apply::ApplyError::RecoveryPending(_))
        ),
        "{back:?}"
    );
    // A second change, on the generation now current.
    let ops = vec![put("models/routes.toml", &routes("gpt-mock-smoke"), "0644")];
    let second = k.submit_based(made.get(), "a second change", ops).await;
    if second["state"] == "awaiting_approval" {
        k.approve(&second).await;
    }
    let second_applying = k.applying(&second);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        k.store().pointers().unwrap().current,
        Some(made),
        "nothing else activated while the first was verified"
    );
    held.release.notify_one();

    let (status, answer) = applying.await.unwrap();
    assert_eq!(status, 200, "{answer}");
    settled(
        &k,
        &change,
        &answer,
        made.get(),
        &["model.route", "lisa.health"],
    )
    .await;
    // The second came after the first was recorded (it waited), or met the
    // pending journal: either way, never in between.
    held.release.notify_one();
    let (status, answer) = second_applying.await.unwrap();
    if status == 200 {
        assert_eq!(
            answer["change"]["result"]["generation"],
            made.get() + 1,
            "{answer}"
        );
    } else {
        assert_eq!(
            k.store().meta(made).unwrap().verify.map(|v| v.ok),
            Some(true)
        );
    }
    k.booted.stop("test").await;
}

/// The change that restarts its own caller: `lisa` asks for the apply, the
/// activation restarts `lisa`, and the request goes with it while the new
/// generation is being verified. The activation still ends as any other
/// ([`settled`]): verified, `applied`, its journal acknowledged, so the
/// next change applies instead of answering `recovery_pending`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_dropped_while_it_is_verified_is_settled() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let _mock = mock_provider(&f).await;
    let mut k = kernel(f).await;
    let held = Arc::new(Held::default());
    k.serve_with(Arc::clone(&held) as _);
    k.lisa_up().await;
    let before = k.generation();
    let ops = vec![put(
        "models/routes.toml",
        &routes("gpt-mock-usage_omitted"),
        "0644",
    )];
    let change = k.submit("another default model", ops).await;
    if change["state"] == "awaiting_approval" {
        k.approve(&change).await;
    }
    let applying = k.applying(&change);
    tokio::time::timeout(Duration::from_secs(20), held.reached.notified())
        .await
        .expect("lisa was restarted while the activation was verified");
    applying.abort();
    assert!(applying.await.is_err_and(|e| e.is_cancelled()));
    held.release.notify_one();

    let path = format!("/v2/changes/{}", change["id"].as_str().unwrap());
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let answer = loop {
        let (status, shown) = call(&k.router, k.operator(), "GET", &path, "").await;
        assert_eq!(status, 200, "{shown}");
        if shown["change"]["state"] != "applying" {
            break shown;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the dropped apply never ended: {shown}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let checks = ["model.route", "lisa.health"];
    settled(&k, &change, &answer, before + 1, &checks).await;
    no_journal_pending(&k);

    let next = put(
        "schedules/beat.toml",
        "schema = 1\nname = \"beat\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n",
        "0644",
    );
    let next = k.submit("a heartbeat", vec![next]).await;
    if next["state"] == "awaiting_approval" {
        k.approve(&next).await;
    }
    let (status, answer) = k.apply(&next).await;
    assert_eq!(status, 200, "{answer}");
    k.booted.stop("test").await;
}

/// Item 45's re-check: should the store move while the lock is free (here
/// `current` set back under the store's own lock, which the activation's
/// journal otherwise keeps every activation from doing), the verification
/// records nothing on a generation no longer current: superseded
/// (`generation_conflict`, naming `verify.superseded`), not rolled back,
/// and the journal stays for the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_moved_during_verification_gets_no_result() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let _mock = mock_provider(&f).await;
    let mut k = kernel(f).await;
    let held = Arc::new(Held::default());
    k.serve_with(Arc::clone(&held) as _);
    k.lisa_up().await;
    let before = k.generation();
    let change = k
        .submit(
            "another default model",
            vec![put(
                "models/routes.toml",
                &routes("gpt-mock-usage_omitted"),
                "0644",
            )],
        )
        .await;
    if change["state"] == "awaiting_approval" {
        k.approve(&change).await;
    }
    let applying = k.applying(&change);
    tokio::time::timeout(Duration::from_secs(20), held.reached.notified())
        .await
        .expect("the window");
    let made = GenerationId::new(before + 1).unwrap();
    let store = k.store();
    {
        let lock = store.lock().unwrap();
        store
            .set_current(&lock, GenerationId::new(before).unwrap())
            .unwrap();
    }
    held.release.notify_one();
    // Superseded (#467 review): another activation made `current` current
    // while it was verified, so nothing is rolled back and nothing is
    // recorded; the change says so (`generation_conflict`), naming the
    // re-check's finding.
    let (status, answer) = applying.await.unwrap();
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["error"], "generation_conflict", "{answer}");
    assert!(
        answer["message"]
            .as_str()
            .unwrap()
            .contains("verify.superseded"),
        "{answer}"
    );
    assert!(
        store.meta(made).unwrap().verify.is_none(),
        "nothing recorded"
    );
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    assert_eq!(record["state"], "superseded", "{record}");
    assert_ne!(
        k.generation(),
        made.get(),
        "the kernel context is not settled on it"
    );
    assert!(
        k.booted
            .paths
            .changes_dir()
            .join(id.to_string())
            .join(andromeda_harness::apply::JOURNAL)
            .exists(),
        "the journal stays for the next start"
    );
    k.booted.stop("test").await;
}

/// An unverified factory update made current, as an image update leaves
/// it: generation `n`, generation `n - 1`'s content. The start verifies it
/// (T04 §4.3 step 8).
fn factory_update(k: &Kernel, n: u64) {
    let g = |n| GenerationId::new(n).unwrap();
    let store = k.store();
    let lock = store.lock().unwrap();
    let mut manifest = store.manifest(g(n - 1)).unwrap();
    manifest.generation = g(n);
    let mut meta = store.meta(g(n - 1)).unwrap();
    meta.generation = g(n);
    meta.parent = Some(g(n - 1));
    meta.created_at = chrono::Utc::now();
    meta.source = andromeda_harness::store::Source::FactoryUpdate {};
    meta.proposer = "system".into();
    meta.session = None;
    meta.classification = None;
    meta.title = "an image update".into();
    meta.verify = None;
    meta.marked_good_at = None;
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
    drop(lock);
    k.booted.context.set_generation(g(n), None);
}

/// The coordinator's ruling on #467 (2026-12-14): the start's verification
/// holds no journal, so from the moment `Booted::verify_at_start` begins it
/// (here held at its first step, the store's lock, which the test holds) an
/// apply answers 409 `generation_conflict` with
/// `details.reason: "start_verification_pending"` at once, before it would
/// wait for that lock: nothing moved, the change still `approved`, its
/// approval unused. Once the verification is recorded the same apply goes
/// through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_the_start_verifies_an_apply_answers_start_verification_pending() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let mut k = kernel(f).await;
    k.serve_parts();
    k.lisa_up().await;
    factory_update(&k, 2);
    let change = k
        .submit(
            "scan for drift every minute",
            vec![put(
                "harness.toml",
                "schema = 1\n[drift]\nscan_interval_seconds = 60\n",
                "0644",
            )],
        )
        .await;
    k.approve(&change).await;
    let store = k.store();
    let lock = store.lock().unwrap();
    let verifying = k
        .booted
        .verify_at_start()
        .expect("an unverified factory update is verified at the start");
    assert!(k.booted.parts_cell.start_verification_pending());
    let (status, answer) = tokio::time::timeout(Duration::from_secs(10), k.apply(&change))
        .await
        .expect("refused at once, not waiting for the store's lock");
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["error"], "generation_conflict", "{answer}");
    assert_eq!(
        answer["details"]["reason"], "start_verification_pending",
        "{answer}"
    );
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let record = serde_json::to_value(k.booted.changes.service.get(id).unwrap()).unwrap();
    assert_eq!(record["state"], "approved", "{record}");
    let item: andromeda_core::ApprovalId = change["decision"]["approval"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(k.booted.approvals.get(item).unwrap().consumed_at.is_none());
    let two = GenerationId::new(2).unwrap();
    assert_eq!(store.pointers().unwrap().current, Some(two));

    drop(lock);
    tokio::time::timeout(Duration::from_secs(30), verifying)
        .await
        .expect("the start's verification ends")
        .unwrap();
    assert!(!k.booted.parts_cell.start_verification_pending());
    assert!(
        store.meta(two).unwrap().verify.is_some(),
        "the start's result is recorded on the factory update"
    );
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(store.pointers().unwrap().current.unwrap().get(), 3);
    k.booted.stop("test").await;
}

/// Case 4: Track C's online `rescue reset-routes` (F07-A7, #409's form A:
/// `cmd/rescue/routes.rs`), as it reaches the daemon: the operator's change
/// putting the factory's `models/routes.toml` bytes back (the factory has no
/// `models/providers.toml` here, nor does the generation, so that file is
/// left out, as the CLI leaves out a file already equal), based on the
/// `current` that `GET /v2/generations?limit=1` lists, as the CLI reads it
/// (the kernel's generation), then applied. The routes are first moved off
/// the factory's by a change of their own. After the reset, the view's file is
/// byte-equal to the factory's, the stored key is untouched, and
/// `model.route` verifies the factory route.
#[tokio::test]
async fn an_online_reset_routes_puts_the_factory_routes_back() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let mock = mock_provider(&f).await;
    let mut k = kernel(f).await;
    k.serve_parts();
    k.lisa_up().await;
    let moved = k
        .submit(
            "another default model",
            vec![put(
                "models/routes.toml",
                &routes("gpt-mock-usage_omitted"),
                "0644",
            )],
        )
        .await;
    if moved["state"] == "awaiting_approval" {
        k.approve(&moved).await;
    }
    let (status, answer) = k.apply(&moved).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(served(&k).as_deref(), Some("gpt-mock-usage_omitted"));
    let key_before = stored_key(&k).await;

    let factory =
        std::fs::read(k.booted.paths.defaults_harness().join("models/routes.toml")).unwrap();
    let before = k.listed_current().await;
    let reset = k
        .submit_based(
            before,
            "rescue reset-routes: the factory's models/routes.toml",
            vec![
                json!({"op": "put", "domain": "andromeda", "path": "models/routes.toml",
                        "mode": "0644", "content_b64": b64(&factory)}),
            ],
        )
        .await;
    assert_eq!(
        reset["state"], "approved",
        "the CLI withdraws a reset T02 asks for: {reset}"
    );
    let asked = mock.requests().len();
    let (status, answer) = k.apply(&reset).await;
    assert_eq!(status, 200, "{answer}");
    settled(&k, &reset, &answer, before + 1, &["model.route"]).await;
    assert!(
        mock.requests().len() > asked,
        "model.route asked the provider"
    );
    assert_eq!(
        std::fs::read(k.booted.paths.harness_view().join("models/routes.toml")).unwrap(),
        factory,
        "the factory's bytes"
    );
    assert_eq!(served(&k).as_deref(), Some("gpt-mock-smoke"));
    let key_after = stored_key(&k).await;
    assert_eq!(
        (
            &key_after["created_at"],
            &key_after["updated_at"],
            &key_after["set_by"]
        ),
        (
            &key_before["created_at"],
            &key_before["updated_at"],
            &key_before["set_by"]
        ),
        "the key is untouched"
    );
    k.booted.stop("test").await;
}

/// Release item 46 end to end (#466 review): case 4 with the factory as it
/// ships, which routes no default (`chat`) model until a user sets one. A
/// change first gives the generation a default route on the mock provider;
/// the reset then puts the factory's routeless `models/routes.toml` back.
/// - The change carries V5's `removes_default_route` warning.
/// - Its activation verifies: `model.route` is recorded passed with
///   `skipped: "no_default_route"`, and the provider is not asked.
/// - The gateway serves no default model, the view's file is the factory's
///   bytes, and the stored key is untouched.
/// Before item 46, `model.route` failed here, and the reset was rolled back.
#[tokio::test]
async fn an_online_reset_routes_to_the_routeless_factory_skips_model_route() {
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let shipped = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../andromeda-harness/defaults/models/routes.toml"),
    )
    .unwrap();
    let mock = mock_provider_with(&f, &shipped).await;
    let mut k = kernel(f).await;
    k.serve_parts();
    k.lisa_up().await;
    assert_eq!(
        served(&k),
        None,
        "the shipped factory routes no default model"
    );
    let routed = k
        .submit(
            "a default model",
            vec![put("models/routes.toml", &routes("gpt-mock-smoke"), "0644")],
        )
        .await;
    if routed["state"] == "awaiting_approval" {
        k.approve(&routed).await;
    }
    let (status, answer) = k.apply(&routed).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(served(&k).as_deref(), Some("gpt-mock-smoke"));
    let key_before = stored_key(&k).await;

    let factory =
        std::fs::read(k.booted.paths.defaults_harness().join("models/routes.toml")).unwrap();
    assert_eq!(factory, shipped.as_bytes());
    let before = k.listed_current().await;
    let reset = k
        .submit_based(
            before,
            "rescue reset-routes: the factory's models/routes.toml",
            vec![
                json!({"op": "put", "domain": "andromeda", "path": "models/routes.toml",
                        "mode": "0644", "content_b64": b64(&factory)}),
            ],
        )
        .await;
    let findings = reset["validation"]["findings"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        findings.iter().any(
            |f| f["code"] == andromeda_harness::change::REMOVES_DEFAULT_ROUTE
                && f["severity"] == "warning"
        ),
        "{reset}"
    );
    // Release item 47 makes such a change ask a person (the online CLI then
    // withdraws it); approved here, the daemon's path is the same.
    if reset["state"] == "awaiting_approval" {
        k.approve(&reset).await;
    }
    let asked = mock.requests().len();
    let (status, answer) = k.apply(&reset).await;
    assert_eq!(status, 200, "{answer}");
    settled(&k, &reset, &answer, before + 1, &["model.route"]).await;
    let meta: Meta = k
        .store()
        .meta(GenerationId::new(before + 1).unwrap())
        .unwrap();
    let route = meta
        .verify
        .expect("a verification result")
        .checks
        .into_iter()
        .find(|c| c.name == "model.route")
        .expect("model.route is recorded, not left out");
    assert!(route.ok);
    assert_eq!(route.skipped.as_deref(), Some("no_default_route"));
    assert_eq!(
        mock.requests().len(),
        asked,
        "nothing to probe: the provider is not asked"
    );
    assert_eq!(
        std::fs::read(k.booted.paths.harness_view().join("models/routes.toml")).unwrap(),
        factory,
        "the factory's bytes"
    );
    assert_eq!(
        served(&k),
        None,
        "no default model until a route is set again"
    );
    let key_after = stored_key(&k).await;
    assert_eq!(
        (&key_after["created_at"], &key_after["updated_at"]),
        (&key_before["created_at"], &key_before["updated_at"]),
        "the key is untouched"
    );
    k.booted.stop("test").await;
}

/// `GET /v2/secrets`'s entry for the provider's key (never its value).
async fn stored_key(k: &Kernel) -> Value {
    let (status, listed) = call(&k.router, k.operator(), "GET", "/v2/secrets", "").await;
    assert_eq!(status, 200, "{listed}");
    listed["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "openai_api_key")
        .cloned()
        .unwrap_or_else(|| panic!("the key is stored: {listed}"))
}

// --- Case 3: a Tool change with a selftest -----------------------------------

/// A helper's capabilities: the executor's golden handshake.
fn handshake() -> andromeda_executor::proto::HelperCapabilities {
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    // The message's `type` tag is the frame's, not the body's.
    wire.as_object_mut().unwrap().remove("type");
    let hello: andromeda_executor::proto::HelloOk = serde_json::from_value(wire).unwrap();
    *hello.capabilities.unwrap()
}

/// What the helper reports it applied to `request` (as `tests/executor.rs`).
fn applied(
    request: &andromeda_executor::proto::SpawnRequest,
) -> andromeda_executor::proto::Applied {
    use andromeda_executor::proto::{
        Applied, AppliedLandlock, AppliedRlimits, AppliedSeccomp, InetRule, LandlockStatus,
    };
    Applied {
        spawn_id: request.spawn_id,
        launch_digest: request.launch_digest().unwrap(),
        program_resolved: format!("/usr/bin/{}", request.program),
        uid: 1_000_000,
        gid: 1_000_000,
        groups: vec![],
        no_new_privs: true,
        rlimits: AppliedRlimits {
            core: 0,
            nofile: 65536,
            cpu: None,
            nproc: None,
            address_space: None,
        },
        landlock: AppliedLandlock {
            status: LandlockStatus::FullyEnforced,
            abi: Some(6),
            rules: 1,
            net: false,
            scopes: vec![],
            skipped: vec![],
        },
        seccomp: Some(AppliedSeccomp {
            policy: "standard".into(),
            inet: InetRule::DenyAll,
        }),
        cgroup: true,
        hidden_ok: true,
        caps: Vec::new(),
        mount_ns: None,
    }
}

/// Plays the helper behind the real executor service: every spawn starts
/// and ends with `exit_code`; each is recorded (as `tests/executor.rs`).
struct Scripted {
    exit_code: i32,
    seen: Arc<std::sync::Mutex<Vec<andromeda_executor::proto::SpawnRequest>>>,
}

impl andromeda_executor::backend::SandboxBackend for Scripted {
    fn name(&self) -> String {
        handshake().backend
    }
    fn capabilities(&self) -> Option<andromeda_executor::proto::HelperCapabilities> {
        Some(handshake())
    }
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<
            andromeda_executor::spawner::ProcessConnection,
            andromeda_executor::backend::BackendError,
        >,
    > {
        use andromeda_executor::proto::{Exit, ExitUsage, Started};
        use andromeda_executor::spawner::{ProcessConnection, ProcessEvent};
        self.seen.lock().unwrap().push(request.clone());
        let exit_code = self.exit_code;
        Box::pin(async move {
            let (events_tx, events) = tokio::sync::mpsc::channel(8);
            let (control, control_rx) = tokio::sync::mpsc::channel(8);
            tokio::spawn(async move {
                let applied = applied(&request);
                let _ = events_tx
                    .send(ProcessEvent::Started(Started {
                        spawn_id: request.spawn_id,
                        program_resolved: applied.program_resolved.clone(),
                        launch_digest: applied.launch_digest.clone(),
                        applied: Box::new(applied),
                    }))
                    .await;
                let _ = events_tx
                    .send(ProcessEvent::Exit(Exit {
                        spawn_id: request.spawn_id,
                        exit_code: Some(exit_code),
                        signal: None,
                        usage: ExitUsage {
                            cpu_user_ms: None,
                            cpu_sys_ms: None,
                            memory_peak_bytes: None,
                        },
                        oom_kill: false,
                        leftovers_killed: 0,
                        backstop: false,
                    }))
                    .await;
                drop(control_rx);
            });
            Ok(ProcessConnection { events, control })
        })
    }
    fn apt(
        &self,
        _: andromeda_executor::proto::AptRequest,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<
            andromeda_executor::spawner::ProcessConnection,
            andromeda_executor::backend::BackendError,
        >,
    > {
        Box::pin(async { Err(andromeda_executor::backend::BackendError::Unavailable) })
    }
    fn attach(
        &self,
        _: andromeda_executor::proto::SpawnId,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<
            andromeda_executor::spawner::ProcessConnection,
            andromeda_executor::backend::BackendError,
        >,
    > {
        Box::pin(async { Err(andromeda_executor::backend::BackendError::Unavailable) })
    }
    fn list(
        &self,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<
            Vec<andromeda_executor::proto::LiveSpawn>,
            andromeda_executor::backend::BackendError,
        >,
    > {
        Box::pin(async { Ok(vec![]) })
    }
    fn kill_all(
        &self,
        accounts: Vec<andromeda_executor::proto::Account>,
        blocked: bool,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<andromeda_executor::proto::KillAllOk, andromeda_executor::backend::BackendError>,
    > {
        Box::pin(async move {
            Ok(andromeda_executor::proto::KillAllOk {
                accounts,
                killed_spawns: 0,
                swept_pids: Some(0),
                remaining: Some(0),
                blocked,
            })
        })
    }
    fn unblock(
        &self,
        _: Vec<andromeda_executor::proto::Account>,
    ) -> andromeda_executor::backend::BoxFut<
        '_,
        Result<(), andromeda_executor::backend::BackendError>,
    > {
        Box::pin(async { Ok(()) })
    }
    fn subscribe(
        &self,
    ) -> tokio::sync::broadcast::Receiver<andromeda_executor::spawner::ControlEvent> {
        tokio::sync::broadcast::channel(1).1
    }
}

/// A tool whose `[selftest]` T04-11 runs at its Tool change (#387).
const SELFTEST_TOOL: &str = r#"schema = 1
name = "repo_digest"
description = "a digest of a repository"

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576

[selftest]
argv = ["./repo-digest", "--selftest"]
timeout_seconds = 10
"#;

/// The kernel's executor service as step 7 leaves it with a helper whose
/// runs `backend` plays: the posture evaluated on the helper's handshake
/// (as `tests/executor.rs` does), then the backend in place of the link.
async fn helper_plays(k: &Kernel, backend: Scripted) {
    use andromeda_daemon::posture::{Inputs, PostureState};
    use andromeda_env::Trigger;
    let exec = Arc::clone(
        k.booted
            .executor
            .as_ref()
            .expect("the executor service opened"),
    );
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let table = root.path().join("proc/self/mountinfo");
    std::fs::create_dir_all(table.parent().unwrap()).unwrap();
    std::fs::write(&table, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n").unwrap();
    let me = k.f.me;
    let state = PostureState::new(
        Inputs {
            deploy: andromeda_env::overrides::DeployPosture::default(),
            harness_toml: root.path().join("none/harness.toml"),
            identity: andromeda_env::report::IdentityFinding {
                kernel_uid: Some(me),
                harness_uid: Some(me + 1),
                tool_uid: Some(me + 2),
            },
            ours: Vec::new(),
            workspace: Vec::new(),
            host_channel_vsock: false,
            egress_proxy_running: false,
            profile: Err("not needed".into()),
            fs: Arc::new(andromeda_env::hostfs::FixtureFs::new(root.path())),
            sys: Arc::new(andromeda_env::hostfs::RealSys),
        },
        Arc::clone(&k.booted.context),
        k.booted.audit.clone(),
    );
    state
        .evaluate(
            Trigger::Startup,
            Some(Some(handshake())),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    exec.replace_backend(Arc::new(backend));
}

/// The operator's Tool change adding `repo_digest`, approved: T02 asks for
/// executable content (T02 §4.10).
async fn tool_change(k: &Kernel) -> Value {
    let change = k
        .submit(
            "a repository digest tool",
            vec![
                put("tools/repo_digest/tool.toml", SELFTEST_TOOL, "0644"),
                // The program the manifest names (V6); the helper plays its
                // runs here.
                put(
                    "tools/repo_digest/repo-digest",
                    "#!/bin/sh\necho '{}'\n",
                    "0755",
                ),
            ],
        )
        .await;
    k.approve(&change).await;
    change
}

/// Case 3: a Tool change whose tool declares a selftest: once approved and
/// applied, T04-11 runs `tool.selftest:repo_digest` through the kernel's
/// selftest runner (the executor service, the tool's run environment) and
/// restarts LISA (`lisa.health`); the selftest passes, the generation is
/// verified, and the tool shows in `GET /v2/harness`. The selftest's run
/// is the tool's own `[selftest]` argv.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_change_runs_its_selftest_and_verifies() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    if !lisa_ready() {
        return;
    }
    let mut k = kernel(f).await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    helper_plays(
        &k,
        Scripted {
            exit_code: 0,
            seen: Arc::clone(&seen),
        },
    )
    .await;
    k.serve_parts();
    k.lisa_up().await;
    let before = k.generation();
    let change = tool_change(&k).await;
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    settled(
        &k,
        &change,
        &answer,
        before + 1,
        &["tool.selftest:repo_digest", "lisa.health"],
    )
    .await;
    {
        let spawned = seen.lock().unwrap();
        assert_eq!(spawned.len(), 1, "one selftest run");
        assert_eq!(spawned[0].args, ["--selftest"]);
        assert!(
            spawned[0].program.ends_with("repo-digest"),
            "{}",
            spawned[0].program
        );
    }
    let (status, view) = call(&k.router, k.operator(), "GET", "/v2/harness", "").await;
    assert_eq!(status, 200, "{view}");
    assert!(
        view["components"].as_array().unwrap().iter().any(|c| {
            c["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["kind"] == "tool" && i["name"] == "repo_digest")
        }),
        "{view}"
    );
    k.booted.stop("test").await;
}

/// Case 3's other half: the same Tool change whose selftest fails (exit 3)
/// is rolled back: the apply answers 422 `verification_failed`, the change
/// ends `rolled_back`, `generation.rolled_back` is audited, and a rollback
/// generation of its own is current, without the tool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_change_whose_selftest_fails_rolls_back() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    if !lisa_ready() {
        return;
    }
    let mut k = kernel(f).await;
    helper_plays(
        &k,
        Scripted {
            exit_code: 3,
            seen: Arc::default(),
        },
    )
    .await;
    k.serve_parts();
    k.lisa_up().await;
    let before = k.generation();
    let change = tool_change(&k).await;
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(
        answer["details"]["reason"], "verification_failed",
        "{answer}"
    );
    let id: ChangeId = change["id"].as_str().unwrap().parse().unwrap();
    let (status, record) = call(
        &k.router,
        k.operator(),
        "GET",
        &format!("/v2/changes/{id}"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{record}");
    assert_eq!(record["change"]["state"], "rolled_back", "{record}");
    assert_eq!(record["change"]["result"]["code"], "verification_failed");
    assert_eq!(records(&k.f, "generation.rolled_back").len(), 1);
    let store = k.store();
    let current = store.pointers().unwrap().current.unwrap();
    assert_eq!(
        current.get(),
        before + 2,
        "the rollback is a generation of its own"
    );
    // The rollback was verified in turn (#459 review): its result recorded
    // and passed, its journal acknowledged, and health says so.
    let verify = store
        .meta(current)
        .unwrap()
        .verify
        .expect("the rollback's verification is recorded");
    assert!(verify.ok, "{verify:?}");
    no_journal_pending(&k);
    health_shows_verified(&k, current.get()).await;
    assert!(
        !k.booted
            .paths
            .harness_view()
            .join("tools/repo_digest/tool.toml")
            .exists()
    );
    k.booted.stop("test").await;
}

/// A serving kernel (`lisa` really `Ready`) whose current generation is a
/// change, approved, applied and verified, that sets the good-mark window
/// to a minute in its own `harness.toml`: the kernel and that generation.
async fn verified_with_a_one_minute_window(f: Fixture) -> (Kernel, u64) {
    let mut k = kernel(f).await;
    k.serve_parts();
    k.lisa_up().await;
    let before = k.generation();
    let change = k
        .submit(
            "mark good after a minute",
            vec![put(
                "harness.toml",
                "schema = 1\n[generations]\nauto_mark_good_after_minutes = 1\n",
                "0644",
            )],
        )
        .await;
    // A shorter window loosens (T02 §4.10 V12): T02 asks.
    if change["state"] == "awaiting_approval" {
        k.approve(&change).await;
    }
    let (status, answer) = k.apply(&change).await;
    assert_eq!(status, 200, "{answer}");
    let made = before + 1;
    settled(&k, &change, &answer, made, &["policy.load"]).await;
    (k, made)
}

/// Release item 50 through a serving kernel: the window comes from the
/// current generation's own `harness.toml` (a minute here). The kernel's
/// looks watch, then mark the generation good once a minute of monotonic
/// time has passed: `good` moves to it, and `generation.marked_good` says
/// `by: "system"` and the one-minute window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_generation_running_healthy_is_marked_good_after_its_window() {
    use andromeda_daemon::good_mark::Tick;
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let (k, made) = Box::pin(verified_with_a_one_minute_window(f)).await;
    let facts = k.booted.good_facts().await.unwrap();
    assert_eq!(facts.current, GenerationId::new(made).unwrap(), "{facts:?}");
    assert_eq!(facts.current_verified, Some(true), "{facts:?}");
    assert_eq!(facts.status, "ok", "{facts:?}");
    assert!(facts.services_started && facts.critical_ready, "{facts:?}");
    assert_eq!(facts.interrupted(), None, "{facts:?}");
    let (wall, mono) = (chrono::Utc::now(), tokio::time::Instant::now());
    let minute = Duration::from_secs(60);
    assert!(matches!(
        k.booted.observe_good((wall, mono)).await.unwrap(),
        Tick::Watching { .. }
    ));
    let good = k.store().pointers().unwrap().good;
    assert_ne!(good, GenerationId::new(made).ok(), "not yet");
    assert_eq!(
        k.booted
            .observe_good((wall + chrono::Duration::minutes(1), mono + minute))
            .await
            .unwrap(),
        Tick::Due {
            generation: GenerationId::new(made).unwrap(),
            since: wall,
        }
    );
    assert_eq!(
        k.store().pointers().unwrap().good,
        GenerationId::new(made).ok()
    );
    let marks = records(&k.f, "generation.marked_good");
    assert_eq!(marks.len(), 1, "{marks:?}");
    assert_eq!(marks[0]["data"]["by"], "system");
    assert_eq!(marks[0]["data"]["window_minutes"], 1);
    k.booted.stop("test").await;
}

/// #475 review, B1, with a real T08-11 rollback (the start's
/// `rollback_unverified`) landing between the record and the mark: the
/// generation the look decided on is no longer current when the mark is
/// made, so `mark_observed_if_current` makes none. It gets no
/// `marked_good_at`, `good` stays, the record stands for a mark that was
/// not made (audit first), and the look answers `Skipped` with
/// `audited: true` (the warning path).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rollback_between_the_record_and_the_mark_leaves_the_generation_unmarked() {
    use andromeda_daemon::good_mark::Tick;
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let (k, made) = Box::pin(verified_with_a_one_minute_window(f)).await;
    let facts = k.booted.good_facts().await.unwrap();
    assert_eq!(facts.interrupted(), None, "{facts:?}");
    let window = andromeda_daemon::good_mark::window(&k.booted.paths);
    assert_eq!(window, chrono::Duration::minutes(1));
    let store = k.store();
    let good = store.pointers().unwrap().good;
    let (wall, mono) = (chrono::Utc::now(), tokio::time::Instant::now());
    let mark = &k.booted.good_mark;
    mark.observe(facts, (wall, mono), window, &store, &k.booted.audit)
        .await
        .unwrap();
    let (rolling, layout) = (store.clone(), apply_layout(&k.booted.paths));
    let back_to = GenerationId::new(made - 1).unwrap();
    let tick = mark
        .observe_with(
            facts,
            (wall + window, mono + Duration::from_secs(60)),
            window,
            &store,
            &k.booted.audit,
            move || {
                andromeda_harness::apply::rollback_unverified(
                    &rolling,
                    &layout,
                    back_to,
                    chrono::Utc::now(),
                )
                .unwrap();
            },
        )
        .await
        .unwrap();
    let made_id = GenerationId::new(made).unwrap();
    assert_eq!(
        tick,
        Tick::Skipped {
            generation: made_id,
            current: GenerationId::new(made + 1).ok(),
            audited: true,
        }
    );
    assert_eq!(store.meta(made_id).unwrap().marked_good_at, None);
    assert_eq!(store.pointers().unwrap().good, good, "good unmoved");
    assert_eq!(
        records(&k.f, "generation.marked_good").len(),
        1,
        "the record was written first"
    );
    k.booted.stop("test").await;
}

/// #475 re-review: a restart of `lisa` between two looks (it comes back
/// `Ready` within a moment, well under the crash-loop limit) is seen: the
/// critical services' `ready_at` changed, so the next look is
/// `Interrupted("critical_restarted")`, and the window starts again from
/// there: not due at the old `since + window`, nothing marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lisa_restart_between_looks_starts_the_window_again() {
    use andromeda_daemon::good_mark::Tick;
    let Some(f) = Fixture::new() else { return };
    if !lisa_ready() {
        return;
    }
    let (k, made) = Box::pin(verified_with_a_one_minute_window(f)).await;
    let (wall, mono) = (chrono::Utc::now(), tokio::time::Instant::now());
    let at = |secs: u64| {
        (
            wall + chrono::Duration::seconds(i64::try_from(secs).unwrap()),
            mono + Duration::from_secs(secs),
        )
    };
    assert!(matches!(
        k.booted.observe_good(at(0)).await.unwrap(),
        Tick::Watching { .. }
    ));
    let supervisor = k.booted.supervisor.clone().expect("services started");
    let ready_at = || {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == "lisa")
            .and_then(|s| s.ready_at)
    };
    let before = ready_at();
    supervisor
        .restart_and_wait("lisa", "operator")
        .await
        .unwrap();
    k.lisa_up().await;
    for _ in 0..1000 {
        if ready_at() != before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_ne!(ready_at(), before, "lisa was Ready again");
    assert_eq!(
        k.booted.observe_good(at(30)).await.unwrap(),
        Tick::Interrupted("critical_restarted")
    );
    assert!(
        matches!(
            k.booted.observe_good(at(60)).await.unwrap(),
            Tick::Watching { since, .. } if since == at(60).0
        ),
        "not due at the old since + window"
    );
    assert_ne!(
        k.store().pointers().unwrap().good,
        GenerationId::new(made).ok(),
        "not marked"
    );
    assert_eq!(records(&k.f, "generation.marked_good").len(), 0);
    k.booted.stop("test").await;
}
