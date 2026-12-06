//! `andromeda keys add|list|rm|test` (T10 §4.6.1, F01 §3.5), run as the real
//! binary against a fake andromedad on a real UNIX socket. The fake keeps
//! what the endpoints of T05 §4.3 keep and logs every request, so each test
//! can say what was sent, and that nothing was.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as UrlPath, State};
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde_json::{Value, json};

const KEY: &str = "sk-test-0123456789abcdef";

#[derive(Default)]
struct Daemon {
    /// `None`: andromedad does not serve the providers list (404).
    providers: Option<Value>,
    secrets: Vec<Value>,
    /// `None`: andromedad does not probe (404).
    probe: Option<Value>,
    /// Probe results by provider, before `probe`.
    probe_by: Vec<(&'static str, Value)>,
    /// Providers andromedad does not know: 422 `provider_unknown`.
    unknown: Vec<&'static str>,
    /// Probes andromedad refuses otherwise: provider, status, error code.
    refused_by: Vec<(&'static str, u16, &'static str)>,
    /// `None`: andromedad does not serve the routes (404).
    routes: Option<Value>,
    /// The secret store's backend (`file` unless set).
    backend: Option<&'static str>,
    /// A refusal for every `PUT` (status and error body).
    put: Option<(u16, Value)>,
    log: Vec<(String, Option<Value>)>,
}

type Shared = Arc<Mutex<Daemon>>;

fn v2(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(
            header::HeaderName::from_static("x-andromeda-api-version"),
            "2",
        )],
        axum::Json(body.clone()),
    )
        .into_response()
}

fn not_found() -> Response {
    v2(
        StatusCode::NOT_FOUND,
        &json!({"error": "not_found", "message": "no such endpoint"}),
    )
}

fn log(state: &Shared, method: &Method, uri: &Uri, body: Option<Value>) {
    state
        .lock()
        .unwrap()
        .log
        .push((format!("{method} {}", uri.path()), body));
}

fn anthropic() -> Value {
    json!({"id": "anthropic", "display_name": "Anthropic", "enabled": true, "secret": "anthropic_api_key"})
}

fn stored(name: &str, providers: &[&str]) -> Value {
    json!({"name": name, "providers": providers, "created_at": "2026-12-03T15:02:11Z",
        "updated_at": "2026-12-03T15:02:11Z", "set_by": "operator", "source": "tty", "last_probe": null})
}

fn passed() -> Value {
    json!({"provider": "anthropic", "ok": true, "http_status": 200, "latency_ms": 212,
        "checked_at": "2026-12-03T15:02:12Z", "model": null, "model_listed": null, "error": null})
}

struct Server {
    path: PathBuf,
    state: Shared,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Server {
    fn requests(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .log
            .iter()
            .map(|(line, _)| line.clone())
            .collect()
    }

    fn body(&self, request: &str) -> Option<Value> {
        self.state
            .lock()
            .unwrap()
            .log
            .iter()
            .find(|(line, _)| line == request)
            .and_then(|(_, body)| body.clone())
    }

    fn writes(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter(|line| line.starts_with("PUT") || line.starts_with("DELETE"))
            .collect()
    }
}

async fn providers(State(state): State<Shared>, method: Method, uri: Uri) -> Response {
    log(&state, &method, &uri, None);
    let providers = state.lock().unwrap().providers.clone();
    providers.map_or_else(not_found, |list| {
        v2(StatusCode::OK, &json!({"generation": 1, "providers": list}))
    })
}

async fn list(State(state): State<Shared>, method: Method, uri: Uri) -> Response {
    log(&state, &method, &uri, None);
    let daemon = state.lock().unwrap();
    v2(
        StatusCode::OK,
        &json!({"backend": daemon.backend.unwrap_or("file"), "secrets": daemon.secrets, "unreferenced": []}),
    )
}

async fn store(
    State(state): State<Shared>,
    UrlPath(name): UrlPath<String>,
    method: Method,
    uri: Uri,
    axum::Json(body): axum::Json<Value>,
) -> Response {
    log(&state, &method, &uri, Some(body));
    let mut daemon = state.lock().unwrap();
    if let Some((status, error)) = &daemon.put {
        return v2(StatusCode::from_u16(*status).unwrap(), error);
    }
    let created = !daemon.secrets.iter().any(|secret| secret["name"] == name);
    let secret = stored(&name, &["anthropic"]);
    if created {
        daemon.secrets.push(secret.clone());
    }
    v2(
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        &json!({"secret": secret, "created": created}),
    )
}

async fn delete(
    State(state): State<Shared>,
    UrlPath(name): UrlPath<String>,
    method: Method,
    uri: Uri,
) -> Response {
    log(&state, &method, &uri, None);
    let mut daemon = state.lock().unwrap();
    let before = daemon.secrets.len();
    daemon.secrets.retain(|secret| secret["name"] != name);
    if daemon.secrets.len() == before {
        return not_found();
    }
    v2(
        StatusCode::OK,
        &json!({"deleted": name, "providers_affected": ["anthropic"]}),
    )
}

async fn probe(
    State(state): State<Shared>,
    method: Method,
    uri: Uri,
    axum::Json(body): axum::Json<Value>,
) -> Response {
    log(&state, &method, &uri, Some(body.clone()));
    let daemon = state.lock().unwrap();
    let provider = body["provider"].as_str().unwrap_or_default();
    if daemon.unknown.contains(&provider) {
        return v2(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({"error": "provider_unknown", "message": "no such provider"}),
        );
    }
    if let Some((_, status, code)) = daemon.refused_by.iter().find(|(id, ..)| *id == provider) {
        return v2(
            StatusCode::from_u16(*status).unwrap(),
            &json!({"error": code, "message": "refused"}),
        );
    }
    let mine = daemon
        .probe_by
        .iter()
        .find(|(id, _)| *id == provider)
        .map(|(_, result)| result.clone());
    mine.or_else(|| daemon.probe.clone())
        .map_or_else(not_found, |result| v2(StatusCode::OK, &result))
}

async fn routes(State(state): State<Shared>, method: Method, uri: Uri) -> Response {
    log(&state, &method, &uri, None);
    let routes = state.lock().unwrap().routes.clone();
    routes.map_or_else(not_found, |routes| {
        v2(StatusCode::OK, &json!({"generation": 1, "routes": routes}))
    })
}

fn serve(daemon: Daemon) -> Server {
    let state: Shared = Arc::new(Mutex::new(daemon));
    let router = Router::new()
        .route("/v2/models/providers", get(providers))
        .route("/v2/secrets", get(list))
        .route("/v2/secrets/{name}", put(store).delete(delete))
        .route("/v2/models/probe", post(probe))
        .route("/v2/models/routes", get(routes))
        .fallback({
            let state = Arc::clone(&state);
            move |method: Method, uri: Uri| async move {
                log(&state, &method, &uri, None);
                not_found()
            }
        })
        .with_state(Arc::clone(&state));
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        path,
        state,
        _dir: dir,
        _runtime: runtime,
    }
}

fn registered() -> Daemon {
    Daemon {
        providers: Some(
            json!([anthropic(), {"id": "openai", "display_name": "OpenAI", "enabled": true, "secret": "openai_api_key"}]),
        ),
        probe: Some(passed()),
        ..Daemon::default()
    }
}

fn andromeda(socket: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command refused before it reads stdin (a usage error) may have
    // exited already: its closed stdin is not what the test is about.
    if let Err(error) = child.stdin.take().unwrap().write_all(stdin) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The key appears in neither output.
fn assert_unseen(output: &Output) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(!text(stream).contains(KEY), "{}", text(stream));
        assert!(!text(stream).contains("0123456789abcdef"));
    }
}

/// F01 §3.5: stored under the provider's name with source `stdin`, then
/// probed; the key shows nowhere.
#[test]
fn add_stores_the_key_and_probes_the_provider() {
    let server = serve(registered());
    let output = andromeda(
        &server.path,
        &["keys", "add", "anthropic", "--stdin"],
        format!("{KEY}\n").as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Stored as anthropic_api_key.\nProbing anthropic … passed (HTTP 200, 212 ms)\n"
    );
    assert_eq!(
        server.body("PUT /v2/secrets/anthropic_api_key"),
        Some(json!({"value": KEY, "source": "stdin"})),
        "one trailing newline removed"
    );
    assert_eq!(
        server.body("POST /v2/models/probe"),
        Some(json!({"provider": "anthropic"}))
    );
    assert_unseen(&output);

    let json = andromeda(
        &server.path,
        &[
            "--json",
            "keys",
            "add",
            "anthropic",
            "--stdin",
            "--yes",
            "--no-probe",
        ],
        KEY.as_bytes(),
    );
    assert_eq!(json.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(body["stored"]["created"], false);
    assert_eq!(body["probe"], Value::Null);
    assert_unseen(&json);
}

/// Adversarial (F01-A4): a key given as an argument is refused with exit 2,
/// repeated nowhere, and nothing is sent.
#[test]
fn a_key_on_the_command_line_is_refused_and_never_repeated() {
    let server = serve(registered());
    for args in [
        vec!["keys", "add", "anthropic", KEY],
        vec!["keys", "add", "anthropic", "--no-probe", KEY],
        vec!["keys", "add", "anthropic", KEY, "--no-probe"],
        vec!["keys", "add", "anthropic", "-sk-0123456789abcdef"],
        vec!["--json", "keys", "add", "anthropic", KEY],
    ] {
        let output = andromeda(&server.path, &args, b"");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_unseen(&output);
        assert!(
            text(&output.stderr).contains("not accepted on the command line"),
            "{}",
            text(&output.stderr)
        );
    }
    assert_eq!(server.requests(), Vec::<String>::new());
}

/// F01 §3.2: a bad key is reported by position only, and not stored.
#[test]
fn a_malformed_key_is_reported_by_position_only() {
    let server = serve(registered());
    for (input, position) in [("sk test-123\n", "byte 3"), ("sk-\u{200b}x\n", "byte 4")] {
        let output = andromeda(
            &server.path,
            &["keys", "add", "anthropic", "--stdin"],
            input.as_bytes(),
        );
        assert_eq!(output.status.code(), Some(2));
        let stderr = text(&output.stderr);
        assert!(stderr.contains(position), "{stderr}");
        assert!(!stderr.contains("test-123"), "{stderr}");
    }
    for input in ["", "\n", &"a".repeat(8193)] {
        let output = andromeda(
            &server.path,
            &["keys", "add", "anthropic", "--stdin"],
            input.as_bytes(),
        );
        assert_eq!(output.status.code(), Some(2));
    }
    assert_eq!(server.writes(), Vec::<String>::new());
}

/// F01 §3.5: an unregistered provider exits 7 and names the registered
/// ones; nothing is stored.
#[test]
fn an_unregistered_provider_exits_7() {
    let server = serve(registered());
    let output = andromeda(
        &server.path,
        &["keys", "add", "acme", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(7));
    assert!(
        text(&output.stderr)
            .contains("This provider is not registered. Registered: anthropic, openai."),
        "{}",
        text(&output.stderr)
    );
    assert!(
        !text(&output.stderr).contains("acme"),
        "the argument is not repeated"
    );
    assert_eq!(server.writes(), Vec::<String>::new());
}

/// Adversarial: a provider id or key name that is not one never reaches a
/// path, so `../` cannot redirect a request.
#[test]
fn names_are_checked_before_they_reach_a_path() {
    let server = serve(registered());
    for args in [
        vec!["keys", "add", "../whoami", "--stdin"],
        vec!["keys", "add", "anthropic", "--name", "../health", "--stdin"],
        vec![
            "keys",
            "add",
            "anthropic",
            "--name",
            "Anthropic_Key",
            "--stdin",
        ],
        vec!["keys", "rm", "../health", "--yes"],
        vec!["keys", "rm", "a/b", "--yes"],
    ] {
        let output = andromeda(&server.path, &args, KEY.as_bytes());
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&output.stderr)
        );
    }
    assert_eq!(server.requests(), Vec::<String>::new());
}

/// F01 §3.5: replacing a key without a terminal to confirm on takes
/// --yes; without it nothing is written (exit 6).
#[test]
fn replacing_a_key_needs_yes_without_a_terminal() {
    let server = serve(Daemon {
        secrets: vec![stored("anthropic_api_key", &["anthropic"])],
        ..registered()
    });
    let refused = andromeda(
        &server.path,
        &["keys", "add", "anthropic", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(refused.status.code(), Some(6));
    assert!(text(&refused.stderr).contains("pass --yes"));
    assert_eq!(server.writes(), Vec::<String>::new());
    let replaced = andromeda(
        &server.path,
        &["keys", "add", "anthropic", "--stdin", "--yes", "--no-probe"],
        KEY.as_bytes(),
    );
    assert_eq!(replaced.status.code(), Some(0));
    assert_eq!(text(&replaced.stdout), "Replaced anthropic_api_key.\n");
    assert_eq!(server.writes(), ["PUT /v2/secrets/anthropic_api_key"]);
}

/// T10 §4.6.1: `--from-file` refuses a file its group or others can read,
/// and says to delete the file once the key is stored.
#[test]
fn from_file_takes_only_a_private_file() {
    let server = serve(registered());
    let dir = tempfile::TempDir::new().unwrap();
    let file = dir.path().join("key");
    std::fs::write(&file, format!("{KEY}\n")).unwrap();
    let path = file.to_str().unwrap();
    for mode in [0o644, 0o640, 0o604] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        let output = andromeda(
            &server.path,
            &["keys", "add", "anthropic", "--from-file", path],
            b"",
        );
        assert_eq!(output.status.code(), Some(2), "{mode:o}");
        assert!(text(&output.stderr).contains("chmod 600"));
    }
    assert_eq!(server.writes(), Vec::<String>::new());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let output = andromeda(
        &server.path,
        &[
            "keys",
            "add",
            "anthropic",
            "--from-file",
            path,
            "--no-probe",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        server.body("PUT /v2/secrets/anthropic_api_key"),
        Some(json!({"value": KEY, "source": "file"}))
    );
    assert!(text(&output.stderr).contains("delete the key file now"));
    assert_unseen(&output);
}

/// F01 §3.5: a failed probe keeps the key and exits 8 with the reason.
#[test]
fn a_failed_probe_keeps_the_key_and_exits_8() {
    let server = serve(Daemon {
        probe: Some(
            json!({"provider": "anthropic", "ok": false, "http_status": 401, "latency_ms": 90,
            "checked_at": "2026-12-03T15:02:12Z", "model": null, "model_listed": null,
            "error": {"kind": "auth_failed", "message": "invalid x-api-key"}}),
        ),
        ..registered()
    });
    let output = andromeda(
        &server.path,
        &["keys", "add", "anthropic", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(8));
    assert_eq!(text(&output.stdout), "Stored as anthropic_api_key.\n");
    assert!(
        text(&output.stderr).contains(
            "anthropic ✘ authentication failed (HTTP 401): the key is invalid or revoked."
        ),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(server.writes(), ["PUT /v2/secrets/anthropic_api_key"]);
}

/// An andromedad that lists no providers and does not probe yet: the key
/// goes under T10's default name, and both gaps are noted, not failed.
#[test]
fn missing_providers_and_probe_endpoints_are_noted() {
    let server = serve(Daemon::default());
    let output = andromeda(
        &server.path,
        &["keys", "add", "openrouter", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(server.writes(), ["PUT /v2/secrets/openrouter_api_key"]);
    let stderr = text(&output.stderr);
    assert!(stderr.contains("was not checked"), "{stderr}");
    assert!(stderr.contains("stored but not checked"), "{stderr}");
    let quiet = andromeda(
        &server.path,
        &["--quiet", "--yes", "keys", "add", "openrouter", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(text(&quiet.stderr), "");
}

/// #235 review: without andromedad's list, an argument that is not a
/// shipped provider never becomes a secret's name; `--name` stores it
/// under the name given, and the probe (which tests the provider's own
/// key) is skipped.
#[test]
fn an_unverifiable_provider_needs_a_name() {
    let server = serve(Daemon::default());
    let refused = andromeda(
        &server.path,
        &["keys", "add", "open-router", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        text(&refused.stderr).contains("--name"),
        "{}",
        text(&refused.stderr)
    );
    assert!(!text(&refused.stderr).contains("open-router"));
    assert_eq!(server.writes(), Vec::<String>::new());
    let named = andromeda(
        &server.path,
        &[
            "keys",
            "add",
            "open-router",
            "--name",
            "router_key",
            "--stdin",
        ],
        KEY.as_bytes(),
    );
    assert_eq!(named.status.code(), Some(0), "{}", text(&named.stderr));
    assert_eq!(server.writes(), ["PUT /v2/secrets/router_key"]);
    assert!(
        text(&named.stderr).contains("Not probed"),
        "{}",
        text(&named.stderr)
    );
    assert!(
        !server
            .requests()
            .iter()
            .any(|line| line == "POST /v2/models/probe")
    );
}

/// `--name` stores under another name and says the provider does not use
/// it.
#[test]
fn a_name_the_provider_does_not_use_is_noted() {
    let server = serve(registered());
    let output = andromeda(
        &server.path,
        &[
            "keys",
            "add",
            "anthropic",
            "--name",
            "spare_key",
            "--stdin",
            "--no-probe",
        ],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(server.writes(), ["PUT /v2/secrets/spare_key"]);
    assert!(text(&output.stderr).contains("anthropic references anthropic_api_key"));
}

/// F01 §3.5: names, providers, when, last probe; unreferenced keys marked;
/// what the daemon sent is sanitized; `--json` is the body.
#[test]
fn list_shows_metadata_only() {
    let mut failed = stored("openrouter_api_key", &["openrouter"]);
    failed["last_probe"] = json!({"at": "2026-12-03T15:03:00Z", "provider": "openrouter",
        "ok": false, "http_status": 401, "latency_ms": 80, "error": {"kind": "auth_failed", "message": "x"}});
    let mut passed = stored("anthropic_api_key", &["anthropic"]);
    passed["last_probe"] = json!({"at": "2026-12-03T15:03:00Z", "provider": "anthropic",
        "ok": true, "http_status": 200, "latency_ms": 80, "error": null});
    let server = serve(Daemon {
        secrets: vec![
            passed,
            failed,
            stored("old_api_key", &[]),
            stored("evil", &["x\u{1b}[2Jy"]),
        ],
        ..Daemon::default()
    });
    let output = andromeda(&server.path, &["keys", "list"], b"");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        text(&output.stdout),
        "NAME                 PROVIDERS    UPDATED                LAST PROBE\n\
         anthropic_api_key    anthropic    2026-12-03 15:02 UTC   passed\n\
         openrouter_api_key   openrouter   2026-12-03 15:02 UTC   failed: HTTP 401\n\
         old_api_key          —            2026-12-03 15:02 UTC   — (unreferenced)\n\
         evil                 x\\x1b[2Jy    2026-12-03 15:02 UTC   not probed\n\
         4 keys. Key values are never shown anywhere.\n"
    );
    let json = andromeda(&server.path, &["--json", "keys", "list"], b"");
    let body: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(body["secrets"].as_array().unwrap().len(), 4);
}

/// F01 §3.5: deleting asks first; without a terminal it takes --yes
/// (exit 6); a key that is not there exits 7. Nothing is deleted before.
#[test]
fn rm_needs_a_confirmation_and_an_existing_key() {
    let server = serve(Daemon {
        secrets: vec![stored("anthropic_api_key", &["anthropic"])],
        ..Daemon::default()
    });
    let refused = andromeda(&server.path, &["keys", "rm", "anthropic_api_key"], b"y\n");
    assert_eq!(refused.status.code(), Some(6));
    let missing = andromeda(&server.path, &["keys", "rm", "old_api_key", "--yes"], b"");
    assert_eq!(missing.status.code(), Some(7));
    // The name asked for is not repeated (it may be a key); the stored
    // names are listed instead.
    assert!(
        text(&missing.stderr).contains("No key has that name. Stored: "),
        "{}",
        text(&missing.stderr)
    );
    assert!(!text(&missing.stderr).contains("old_api_key"));
    assert_eq!(server.writes(), Vec::<String>::new());
    let deleted = andromeda(
        &server.path,
        &["keys", "rm", "anthropic_api_key", "--yes"],
        b"",
    );
    assert_eq!(deleted.status.code(), Some(0));
    assert_eq!(text(&deleted.stdout), "Deleted anthropic_api_key.\n");
    assert_eq!(server.writes(), ["DELETE /v2/secrets/anthropic_api_key"]);
}

/// A pseudo-terminal: the child's stdin and stderr.
struct Pty {
    master: std::fs::File,
    slave: std::fs::File,
}

fn pty() -> Pty {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    Pty {
        master: std::fs::File::from(master),
        slave,
    }
}

/// Adversarial (T10 §4.6.1, F01 §3.2): typed on a terminal, the key is
/// never echoed; the terminal echoes again afterwards.
#[test]
fn a_typed_key_is_not_echoed() {
    let server = serve(registered());
    let Pty { mut master, slave } = pty();
    let child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(&server.path)
        .args(["keys", "add", "anthropic", "--no-probe"])
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The terminal as the child left it is read through this copy.
    let mut reader = master.try_clone().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut chunk = [0_u8; 1024];
        while let Ok(read) = reader.read(&mut chunk) {
            if read == 0 || sender.send(chunk[..read].to_vec()).is_err() {
                return;
            }
        }
    });
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !String::from_utf8_lossy(&seen).contains("(input is not echoed): ") {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        seen.extend(receiver.recv_timeout(left).expect("the prompt"));
    }
    master.write_all(format!("{KEY}\n").as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), "Stored as anthropic_api_key.\n");
    while let Ok(chunk) = receiver.recv_timeout(std::time::Duration::from_millis(300)) {
        seen.extend(chunk);
    }
    let terminal = String::from_utf8_lossy(&seen);
    assert!(
        terminal.contains("Anthropic API key (input is not echoed): "),
        "{terminal}"
    );
    assert!(
        !terminal.contains("0123456789abcdef"),
        "echoed: {terminal:?}"
    );
    assert_eq!(
        server.body("PUT /v2/secrets/anthropic_api_key"),
        Some(json!({"value": KEY, "source": "tty"}))
    );
    let modes = rustix::termios::tcgetattr(&slave).unwrap();
    assert!(
        modes
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO),
        "echo is back on"
    );
}

/// A short, lowercase key: it passes for a provider id or a key name.
const LOWKEY: &str = "abcdef0123456789abcdef0123456789";

fn assert_never_shown(output: &Output, value: &str) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(
            !text(stream).contains(value),
            "{value} shown: {}",
            text(stream)
        );
    }
}

/// Blocker of the #235 review: a key in any argument position is never
/// repeated, and a short lowercase one never becomes a secret's name.
#[test]
fn a_key_in_any_argument_is_never_repeated() {
    let server = serve(registered());
    let dir = tempfile::TempDir::new().unwrap();
    for (args, exit) in [
        // Shaped like a provider id: the list does not have it (exit 7).
        (vec!["keys", "add", KEY, "--stdin"], 7),
        (vec!["keys", "add", "--stdin", KEY], 7),
        (
            vec![
                "keys",
                "add",
                "sk-ant-api03-AbCdEf0123456789abcdef",
                "--stdin",
            ],
            2,
        ),
        (
            vec!["keys", "add", "anthropic", "--name", KEY, "--stdin"],
            2,
        ),
        (vec!["keys", "rm", KEY], 2),
        (vec!["keys", "add", "anthropic", "--from-file", KEY], 1),
    ] {
        let output = andromeda(&server.path, &args, b"");
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{args:?}: {}",
            text(&output.stderr)
        );
        assert_never_shown(&output, KEY);
        assert_never_shown(&output, "0123456789abcdef");
    }
    // A key that passes for a provider id: refused by the list (exit 7),
    // never shown, never stored.
    let output = andromeda(
        &server.path,
        &["keys", "add", LOWKEY, "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(7));
    assert_never_shown(&output, LOWKEY);
    // Without the list it is no shipped provider: refused before any write.
    let bare = serve(Daemon::default());
    let output = andromeda(
        &bare.path,
        &["keys", "add", LOWKEY, "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(2));
    assert_never_shown(&output, LOWKEY);
    assert_eq!(server.writes(), Vec::<String>::new());
    assert_eq!(bare.writes(), Vec::<String>::new());
    drop(dir);
}

/// #235 re-review: a short lowercase key passes for a key name and, with
/// --name, for a provider andromedad cannot confirm. In every position it
/// is used as asked but never shown: `rm` lists the stored names instead,
/// and notes say "this provider" and "the name given with --name".
#[test]
fn a_key_that_passes_for_a_name_is_never_shown() {
    let server = serve(Daemon {
        secrets: vec![stored("anthropic_api_key", &["anthropic"])],
        ..registered()
    });
    let output = andromeda(&server.path, &["keys", "rm", LOWKEY], b"");
    assert_eq!(output.status.code(), Some(7));
    assert_never_shown(&output, LOWKEY);
    assert_eq!(
        text(&output.stderr),
        "error: No key has that name. Stored: anthropic_api_key.\n"
    );

    let output = andromeda(
        &server.path,
        &["keys", "add", "anthropic", "--name", LOWKEY, "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_never_shown(&output, LOWKEY);
    assert_eq!(
        text(&output.stdout),
        "Stored under the name given with --name.\n"
    );

    // Without andromedad's list the provider position takes it with --name.
    let bare = serve(Daemon::default());
    let output = andromeda(
        &bare.path,
        &["keys", "add", LOWKEY, "--name", "my_key", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_never_shown(&output, LOWKEY);
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("whether this provider is registered was not checked"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Not probed: a probe of the provider"),
        "{stderr}"
    );
    assert_eq!(bare.writes(), ["PUT /v2/secrets/my_key"]);

    // And the terminal prompt does not name it.
    let mut typing = Typing::start(
        &bare.path,
        &["keys", "add", LOWKEY, "--name", "my_other_key"],
    );
    typing.wait_for("API key (input is not echoed): ");
    typing.type_line(KEY);
    assert_eq!(typing.child.wait().unwrap().code(), Some(0));
    assert!(!String::from_utf8_lossy(&typing.text).contains(LOWKEY));
}

/// #235 review: refusals of the PUT itself never carry the key; the host's
/// keys are refused before any key is read.
#[test]
fn refusals_never_carry_the_key() {
    for (status, error, exit) in [
        (
            403,
            json!({"error": "host_managed", "message": "the host app manages keys"}),
            4,
        ),
        (
            403,
            json!({"error": "forbidden", "message": "operators only"}),
            4,
        ),
        (
            400,
            json!({"error": "bad_request", "message": "value is too long", "details": {"field": "value"}}),
            1,
        ),
        (
            500,
            json!({"error": "internal_error", "message": "the request did not complete"}),
            1,
        ),
    ] {
        let server = serve(Daemon {
            put: Some((status, error.clone())),
            ..registered()
        });
        let output = andromeda(
            &server.path,
            &["keys", "add", "anthropic", "--stdin"],
            KEY.as_bytes(),
        );
        assert_eq!(output.status.code(), Some(exit), "{error}");
        assert_unseen(&output);
        let json = andromeda(
            &server.path,
            &["--json", "keys", "add", "anthropic", "--stdin"],
            KEY.as_bytes(),
        );
        assert_unseen(&json);
    }
    let host = serve(Daemon {
        backend: Some("host"),
        ..registered()
    });
    let output = andromeda(
        &host.path,
        &["keys", "add", "anthropic", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(4));
    assert!(
        text(&output.stderr).contains("host app manages the keys"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(host.writes(), Vec::<String>::new());
}

/// #235 review: `--from-file` on a FIFO is refused at once, not waited on.
#[test]
fn a_fifo_is_not_a_key_file() {
    let server = serve(registered());
    let dir = tempfile::TempDir::new().unwrap();
    let fifo = dir.path().join("key");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let started = std::time::Instant::now();
    let output = andromeda(
        &server.path,
        &[
            "keys",
            "add",
            "anthropic",
            "--from-file",
            fifo.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(
        text(&output.stderr).contains("not a regular file"),
        "{}",
        text(&output.stderr)
    );
}

/// #235 review: a probe after `--name` would test the provider's own key.
#[test]
fn a_key_stored_under_another_name_is_not_probed() {
    let server = serve(registered());
    let output = andromeda(
        &server.path,
        &["keys", "add", "anthropic", "--name", "spare_key", "--stdin"],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("Not probed"));
    assert!(
        !server
            .requests()
            .iter()
            .any(|line| line == "POST /v2/models/probe")
    );
}

/// Starts `andromeda` on a fresh pseudo-terminal and waits for `prompt`.
struct Typing {
    child: std::process::Child,
    master: std::fs::File,
    slave: std::fs::File,
    seen: std::sync::mpsc::Receiver<Vec<u8>>,
    text: Vec<u8>,
}

impl Typing {
    fn start(socket: &Path, args: &[&str]) -> Self {
        let Pty { master, slave } = pty();
        let child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
            .arg("--socket")
            .arg(socket)
            .args(args)
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .env_remove("LANG")
            .stdin(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = master.try_clone().unwrap();
        let (sender, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 1024];
            while let Ok(read) = reader.read(&mut chunk) {
                if read == 0 || sender.send(chunk[..read].to_vec()).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            master,
            slave,
            seen,
            text: Vec::new(),
        }
    }

    fn wait_for(&mut self, needle: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !String::from_utf8_lossy(&self.text).contains(needle) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let chunk = self.seen.recv_timeout(left).unwrap_or_else(|_| {
                panic!("no {needle:?} in {:?}", String::from_utf8_lossy(&self.text))
            });
            self.text.extend(chunk);
        }
    }

    fn type_line(&mut self, line: &str) {
        self.master
            .write_all(format!("{line}\n").as_bytes())
            .unwrap();
    }

    fn echo_is_on(&self) -> bool {
        rustix::termios::tcgetattr(&self.slave)
            .unwrap()
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO)
    }
}

/// #235 review: Ctrl-C (SIGINT) at the prompt puts echo back and exits 130.
#[test]
fn an_interrupted_prompt_restores_echo() {
    let server = serve(registered());
    let mut typing = Typing::start(&server.path, &["keys", "add", "anthropic", "--no-probe"]);
    typing.wait_for("(input is not echoed): ");
    assert!(!typing.echo_is_on(), "echo is off at the prompt");
    let pid = rustix::process::Pid::from_raw(i32::try_from(typing.child.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    let status = typing.child.wait().unwrap();
    assert_eq!(status.code(), Some(130));
    assert!(typing.echo_is_on(), "echo is back on");
    assert_eq!(server.writes(), Vec::<String>::new());
}

/// F01 §3.5: on a terminal, replacing asks; `n` changes nothing, `y`
/// replaces. `--stdin` on a terminal is refused (the key would show).
#[test]
fn replacing_on_a_terminal_asks_first() {
    let server = serve(Daemon {
        secrets: vec![stored("anthropic_api_key", &["anthropic"])],
        ..registered()
    });
    let mut declined = Typing::start(&server.path, &["keys", "add", "anthropic", "--no-probe"]);
    declined.wait_for("Replace it? [y/N] ");
    declined.type_line("n");
    assert_eq!(declined.child.wait().unwrap().code(), Some(1));
    assert_eq!(server.writes(), Vec::<String>::new());

    let mut accepted = Typing::start(&server.path, &["keys", "add", "anthropic", "--no-probe"]);
    accepted.wait_for("Replace it? [y/N] ");
    accepted.type_line("y");
    accepted.wait_for("(input is not echoed): ");
    accepted.type_line(KEY);
    assert_eq!(accepted.child.wait().unwrap().code(), Some(0));
    assert_eq!(server.writes(), ["PUT /v2/secrets/anthropic_api_key"]);
    assert!(!String::from_utf8_lossy(&accepted.text).contains(KEY));

    let mut piped = Typing::start(&server.path, &["keys", "add", "anthropic", "--stdin"]);
    assert_eq!(piped.child.wait().unwrap().code(), Some(2));
    piped.wait_for("--stdin reads a key that is piped");
}

/// A probe result for `provider`: passed, with `model` and whether it is
/// listed.
fn probed(provider: &str, model: Option<&str>, listed: Option<bool>) -> Value {
    json!({"provider": provider, "ok": true, "http_status": 200, "latency_ms": 201,
        "checked_at": "2026-12-03T15:02:12Z", "model": model, "model_listed": listed, "error": null})
}

fn rejected(provider: &str) -> Value {
    json!({"provider": provider, "ok": false, "http_status": 401, "latency_ms": 90,
        "checked_at": "2026-12-03T15:02:12Z", "model": null, "model_listed": null,
        "error": {"kind": "auth_failed", "message": "invalid key"}})
}

/// Two providers with stored keys, one unreferenced key, and routes that
/// use both providers.
fn two_providers() -> Daemon {
    Daemon {
        secrets: vec![
            stored("openrouter_api_key", &["openrouter"]),
            stored("anthropic_api_key", &["anthropic"]),
            stored("old_api_key", &[]),
        ],
        routes: Some(json!([
            {"purpose": "plan", "provider": "anthropic", "model": "claude-plan"},
            {"purpose": "chat", "provider": "anthropic", "model": "claude-sonnet-4-5"},
            {"purpose": "triage", "provider": "openrouter", "model": "vendor/small"},
        ])),
        probe_by: vec![
            (
                "anthropic",
                probed("anthropic", Some("claude-sonnet-4-5"), Some(true)),
            ),
            ("openrouter", rejected("openrouter")),
        ],
        ..registered()
    }
}

/// F01 §3.5: without a provider, every provider a stored key serves is
/// probed, in order, each with the model its routes use (chat first); a
/// failure exits 8 after all were tested. Nothing is written.
#[test]
fn test_probes_every_provider_with_a_stored_key() {
    let server = serve(two_providers());
    let output = andromeda(&server.path, &["keys", "test"], b"");
    assert_eq!(output.status.code(), Some(8));
    assert_eq!(
        text(&output.stdout),
        "anthropic ✔ passed (HTTP 200, 201 ms) · claude-sonnet-4-5 is in the model list\n\
         openrouter ✘ authentication failed (HTTP 401): the key is invalid or revoked. Enter it \
         again with `andromeda keys add openrouter`.\n"
    );
    assert!(
        text(&output.stderr).contains("1 of 2 providers did not pass."),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(
        server.requests(),
        [
            "GET /v2/secrets",
            "GET /v2/models/routes",
            "POST /v2/models/probe",
            "POST /v2/models/probe"
        ]
    );
    let bodies: Vec<Value> = server
        .state
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|(line, _)| line == "POST /v2/models/probe")
        .map(|(_, body)| body.clone().unwrap())
        .collect();
    assert_eq!(
        bodies,
        [
            json!({"provider": "anthropic", "model": "claude-sonnet-4-5"}),
            json!({"provider": "openrouter", "model": "vendor/small"}),
        ]
    );
    assert_eq!(server.writes(), Vec::<String>::new());
}

/// One provider given: only it is probed, and passing exits 0. Without
/// routes (andromedad does not serve them yet) no model is sent.
#[test]
fn test_of_one_provider_passes() {
    let server = serve(Daemon {
        probe_by: vec![("anthropic", probed("anthropic", None, None))],
        ..registered()
    });
    let output = andromeda(&server.path, &["keys", "test", "anthropic"], b"");
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "anthropic ✔ passed (HTTP 200, 201 ms)\n"
    );
    assert_eq!(
        server.requests(),
        [
            "GET /v2/models/providers",
            "GET /v2/models/routes",
            "POST /v2/models/probe"
        ]
    );
    assert_eq!(
        server.body("POST /v2/models/probe"),
        Some(json!({"provider": "anthropic"}))
    );
}

/// A key that works, but the model the routes use is not listed: the route
/// would fail T08's `model.route` check, so the test fails too.
#[test]
fn a_routed_model_the_provider_does_not_list_fails() {
    let server = serve(Daemon {
        probe_by: vec![(
            "anthropic",
            probed("anthropic", Some("claude-sonnet-4-5"), Some(false)),
        )],
        ..two_providers()
    });
    let output = andromeda(&server.path, &["keys", "test", "anthropic"], b"");
    assert_eq!(output.status.code(), Some(8));
    assert!(
        text(&output.stdout).starts_with(
            "anthropic ✘ the key works (HTTP 200, 201 ms), but claude-sonnet-4-5, which the \
             routes use, is not in the provider's model list."
        ),
        "{}",
        text(&output.stdout)
    );
    assert!(text(&output.stderr).contains("1 of 1 provider did not pass."));
}

/// A provider andromedad does not list exits 7 and names the registered
/// ones, without probing or repeating the argument; so does one the probe
/// does not know (removed meanwhile). Nothing to test, or no probe
/// endpoint yet, also exit 7, and nothing is probed.
#[test]
fn unknown_providers_and_nothing_to_test_exit_7() {
    let server = serve(Daemon {
        unknown: vec!["openai"],
        ..registered()
    });
    let output = andromeda(&server.path, &["keys", "test", "acme"], b"");
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(
        text(&output.stderr),
        "error: This provider is not registered. Registered: anthropic, openai.\n"
    );
    assert_never_shown(&output, "acme");
    assert_eq!(server.requests(), ["GET /v2/models/providers"]);
    let output = andromeda(&server.path, &["keys", "test", "openai"], b"");
    assert_eq!(output.status.code(), Some(7));
    assert!(
        text(&output.stderr).contains("This provider is not registered."),
        "{}",
        text(&output.stderr)
    );

    let empty = serve(registered());
    let output = andromeda(&empty.path, &["keys", "test"], b"");
    assert_eq!(output.status.code(), Some(7));
    assert!(text(&output.stderr).contains("No provider has a stored key."));
    assert_eq!(empty.requests(), ["GET /v2/secrets"]);

    let old = serve(Daemon {
        secrets: vec![stored("anthropic_api_key", &["anthropic"])],
        ..Daemon::default()
    });
    let output = andromeda(&old.path, &["keys", "test"], b"");
    assert_eq!(output.status.code(), Some(7));
    assert!(text(&output.stderr).contains("cannot probe providers yet; nothing was tested"));
    assert_eq!(output.stdout, b"");
}

/// `--json`: every probe result as andromedad gave it, then the same exit
/// code. A key-shaped argument is refused without being repeated, and
/// nothing is sent.
#[test]
fn test_json_keeps_the_results_and_refuses_key_shaped_arguments() {
    let server = serve(two_providers());
    let output = andromeda(&server.path, &["--json", "keys", "test"], b"");
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    let mut values = serde_json::Deserializer::from_str(&stdout).into_iter::<Value>();
    let data = values.next().unwrap().unwrap();
    assert_eq!(
        data,
        json!({"results": [
            probed("anthropic", Some("claude-sonnet-4-5"), Some(true)),
            rejected("openrouter"),
        ]})
    );

    // KEY is also a valid provider id: it is checked against the list
    // before anything else, and never probed or shown.
    let quiet = serve(registered());
    for (args, exit) in [
        (vec!["keys", "test", KEY], 7),
        (vec!["keys", "test", "sk-ant-api03_ABC"], 2),
    ] {
        let output = andromeda(&quiet.path, &args, b"");
        assert_eq!(output.status.code(), Some(exit), "{args:?}");
        assert_never_shown(&output, args[2]);
    }
    assert_eq!(quiet.requests(), ["GET /v2/models/providers"]);
    // Without andromedad's list, only a shipped provider id is used.
    let old = serve(Daemon {
        probe: Some(passed()),
        ..Daemon::default()
    });
    let output = andromeda(&old.path, &["keys", "test", KEY], b"");
    assert_eq!(output.status.code(), Some(2));
    assert_never_shown(&output, KEY);
    assert_eq!(old.requests(), ["GET /v2/models/providers"]);
}

fn disabled(provider: &str) -> Value {
    json!({"provider": provider, "ok": false, "http_status": null, "latency_ms": null,
        "checked_at": "2026-12-03T15:02:12Z", "model": null, "model_listed": null,
        "error": {"kind": "disabled", "message": "the provider is not enabled"}})
}

/// Four providers with keys: anthropic passes, local is not enabled,
/// mistral's probe is refused (andromedad no longer knows it), openrouter
/// passes.
fn four_providers() -> Daemon {
    Daemon {
        secrets: vec![
            stored("openrouter_api_key", &["openrouter"]),
            stored("mistral_api_key", &["mistral"]),
            stored("local_key", &["local"]),
            stored("anthropic_api_key", &["anthropic"]),
        ],
        unknown: vec!["mistral"],
        probe_by: vec![
            ("anthropic", probed("anthropic", None, None)),
            ("local", disabled("local")),
            ("openrouter", probed("openrouter", None, None)),
        ],
        ..registered()
    }
}

/// Testing every provider (#275 review): one that is not enabled is noted,
/// not failed or counted; one whose probe andromedad refuses is named and
/// failed, and the providers after it are still tested. `--json` keeps
/// every result, the refusal as `{provider, ok: false, error: {code,
/// message}}`.
#[test]
fn testing_every_provider_goes_past_a_refused_probe() {
    let server = serve(four_providers());
    let output = andromeda(&server.path, &["keys", "test"], b"");
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{stdout}");
    assert_eq!(lines[0], "anthropic ✔ passed (HTTP 200, 201 ms)");
    assert_eq!(lines[1], "local – not enabled; its key was not tested");
    assert!(
        lines[2].starts_with("mistral ✘ andromedad refused the probe: "),
        "{stdout}"
    );
    assert_eq!(lines[3], "openrouter ✔ passed (HTTP 200, 201 ms)");
    assert!(
        text(&output.stderr).contains("1 of 3 providers did not pass."),
        "{}",
        text(&output.stderr)
    );
    let probes = server
        .requests()
        .iter()
        .filter(|line| *line == "POST /v2/models/probe")
        .count();
    assert_eq!(probes, 4);

    let output = andromeda(&server.path, &["--json", "keys", "test"], b"");
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    let data = serde_json::Deserializer::from_str(&stdout)
        .into_iter::<Value>()
        .next()
        .unwrap()
        .unwrap();
    let results = data["results"].as_array().unwrap();
    assert_eq!(results.len(), 4, "{data}");
    assert_eq!(results[0], probed("anthropic", None, None));
    assert_eq!(results[1], disabled("local"));
    assert_eq!(results[2]["provider"], "mistral");
    assert_eq!(results[2]["ok"], false);
    assert_eq!(results[2]["error"]["code"], "provider_unknown");
    assert!(results[2]["error"]["message"].is_string(), "{data}");
    assert_eq!(results[3], probed("openrouter", None, None));

    // Only a provider that is not enabled, besides one that passes: exit 0.
    let quiet = serve(Daemon {
        unknown: Vec::new(),
        secrets: vec![
            stored("local_key", &["local"]),
            stored("anthropic_api_key", &["anthropic"]),
        ],
        ..four_providers()
    });
    let output = andromeda(&quiet.path, &["keys", "test"], b"");
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "anthropic ✔ passed (HTTP 200, 201 ms)\nlocal – not enabled; its key was not tested\n"
    );
}

/// Named, a provider that is not enabled fails as before (exit 8): it was
/// asked for. A refusal of the caller (403) ends a run of every provider
/// at once, without the providers after it.
#[test]
fn a_named_disabled_provider_fails_and_a_refused_caller_stops() {
    let server = serve(Daemon {
        providers: Some(
            json!([anthropic(), {"id": "local", "display_name": "Local", "enabled": false}]),
        ),
        ..four_providers()
    });
    let output = andromeda(&server.path, &["keys", "test", "local"], b"");
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).starts_with("local ✘ "),
        "{}",
        text(&output.stdout)
    );

    let forbidden = serve(Daemon {
        refused_by: vec![("anthropic", 403, "forbidden")],
        ..four_providers()
    });
    let output = andromeda(&forbidden.path, &["keys", "test"], b"");
    assert_ne!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert_ne!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"");
    let probes = forbidden
        .requests()
        .iter()
        .filter(|line| *line == "POST /v2/models/probe")
        .count();
    assert_eq!(probes, 1);
}
