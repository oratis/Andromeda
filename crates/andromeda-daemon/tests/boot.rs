#![cfg(unix)]
//! T04-4: the v2 startup and shutdown sequence (T04 §4.3, F07 §3.5).
//!
//! Each test runs the real steps against a temporary volume, with the
//! account database replaced so the test user is the kernel account.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::InstallLayout;
use andromeda_daemon::accounts::{AccountDb, Group, User};
use andromeda_daemon::boot::{self, BootEnv, Booted, SIGNING_KEY_FILE};
use andromeda_daemon::config::TrustedOwner;
use andromeda_daemon::startup::StartupFailure;
use andromeda_runtime::volume::VolumeStatus;
use chrono::Utc;
use serde_json::Value;

#[path = "support/ports.rs"]
#[allow(dead_code)]
mod ports;

use ports::free_port;

const POLICY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../andromeda-policy/builtin");
const PROVIDERS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../andromeda-gateway/builtin/providers.toml"
);

struct Db {
    me: u32,
}

impl AccountDb for Db {
    fn users(&self) -> std::io::Result<Vec<User>> {
        let me = self.me;
        Ok([
            ("root", 0),
            ("andromeda", me),
            ("lisa", me + 1),
            ("agent", me + 2),
            ("alice", me + 3),
        ]
        .map(|(n, u)| User {
            name: n.into(),
            uid: u,
            gid: u,
        })
        .into())
    }

    fn groups(&self) -> std::io::Result<Vec<Group>> {
        Ok(vec![
            Group {
                name: "andromeda-operators".into(),
                gid: self.me + 10,
                members: vec!["alice".into()],
            },
            Group {
                name: "andromeda-ws".into(),
                gid: self.me + 11,
                members: vec![],
            },
        ])
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    config: PathBuf,
    me: u32,
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

impl Fixture {
    /// A volume, runtime and library directory under one temporary root,
    /// with the factory policy where the layout expects it. `None` when the
    /// test runs as root (the kernel account is never root).
    fn new() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        mode(dir.path(), 0o755);
        let me = fs::metadata(dir.path()).unwrap().uid();
        if me == 0 {
            return None;
        }
        let lib = dir.path().join("lib");
        fs::create_dir_all(lib.join("policy")).unwrap();
        fs::copy(
            Path::new(POLICY).join("builtin.toml"),
            lib.join("policy/builtin.toml"),
        )
        .unwrap();
        fs::create_dir_all(lib.join("providers")).unwrap();
        fs::copy(PROVIDERS, lib.join("providers/builtin.toml")).unwrap();
        // The factory's system skills, as an install ships them (none here):
        // without the directory every drift scan refuses (T08-13, #376).
        fs::create_dir_all(lib.join("defaults/lisa-plugin/system-skills")).unwrap();
        let defaults = lib.join("defaults/harness/policy");
        fs::create_dir_all(&defaults).unwrap();
        for entry in fs::read_dir(Path::new(POLICY).join("defaults")).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, defaults.join(path.file_name().unwrap())).unwrap();
        }
        let config = dir.path().join("andromedad.toml");
        let root = dir.path().display();
        fs::write(
            &config,
            format!(
                "schema = 1\n[paths]\nhome = \"{root}/home\"\nruntime_dir = \"{root}/run\"\n\
                 lib_dir = \"{root}/lib\"\nworkspace = \"{root}/workspace\"\n\
                 [listen]\ngateway = \"127.0.0.1:{port}\"\n",
                port = free_port(),
            ),
        )
        .unwrap();
        mode(&config, 0o644);
        Some(Self { dir, config, me })
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn kernel(&self) -> PathBuf {
        self.home().join("kernel")
    }

    fn control(&self) -> PathBuf {
        self.dir.path().join("run/andromedad.sock")
    }

    fn env_as(&self, uid: u32) -> BootEnv {
        BootEnv {
            layout: InstallLayout::LinuxFhs,
            config_owner: TrustedOwner(self.me),
            accounts: Box::new(Db { me: self.me }),
            uid,
            now: Utc::now(),
        }
    }

    async fn boot(&self) -> Result<Booted, StartupFailure> {
        boot::boot(&self.config, self.env_as(self.me)).await
    }

    /// The audit events of every segment, in order.
    fn audit(&self) -> Vec<Value> {
        let dir = self.kernel().join("audit");
        let mut segments: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.extension().is_some_and(|x| x == "jsonl")
                    && p.file_name().is_some_and(|n| n != "anchors.jsonl")
            })
            .collect();
        segments.sort();
        segments
            .iter()
            .flat_map(|p| {
                fs::read_to_string(p)
                    .unwrap()
                    .lines()
                    .map(|l| serde_json::from_str::<Value>(l).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn kinds(&self) -> Vec<String> {
        self.audit()
            .iter()
            .map(|r| r["kind"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    fn failure_file(&self) -> Option<Value> {
        fs::read_to_string(self.home().join("logs/startup-failure.json"))
            .ok()
            .map(|t| serde_json::from_str(&t).unwrap())
    }
}

/// One HTTP/1.1 request over the control socket; status and JSON body.
async fn get(socket: &Path, path: &str) -> (u16, Value) {
    use std::io::{Read as _, Write as _};
    let socket = socket.to_owned();
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let raw = tokio::task::spawn_blocking(move || {
        let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        raw
    })
    .await
    .unwrap();
    let status = raw[9..12].parse().unwrap();
    let (_, body) = raw.split_once("\r\n\r\n").unwrap();
    // A chunked body: the JSON object is between the first `{` and last `}`.
    let json = &body[body.find('{').unwrap()..=body.rfind('}').unwrap()];
    (status, serde_json::from_str(json).unwrap())
}

macro_rules! fixture {
    () => {
        match Fixture::new() {
            Some(f) => f,
            None => return, // running as root: the kernel account can never be root
        }
    };
}

fn assert_failure(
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
    let text = failure.to_string();
    assert!(
        text.starts_with(&format!("andromedad: startup failed at step {step} (")),
        "{text}"
    );
    assert!(text.contains("\n  fix: "), "{text}");
    failure
}

/// G-T04-4: a first start initializes the volume and the signing key,
/// writes `daemon.started`, serves the control socket and, on shutdown,
/// writes `daemon.stopping`; the next start reuses the same key.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one first start, served, stopped and restarted
async fn a_first_start_initializes_serves_and_stops_cleanly() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.volume, VolumeStatus::Initialized { version: 1 });
    assert!(kernel.key.generated);
    let key_id = kernel.key.id.clone();
    let key_file = f.kernel().join("keys").join(SIGNING_KEY_FILE);
    let meta = fs::metadata(&key_file).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.len(), 65);
    let lock = fs::read_to_string(f.kernel().join(".lock")).unwrap();
    assert_eq!(lock.trim(), std::process::id().to_string());
    // Factory policy compiled (step 9).
    assert_ne!(kernel.rules.compiled().template.len(), 0);

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    let socket = f.control();
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o666);
    // Created under umask 0077 with its explicit mode, so others reach the socket.
    assert_eq!(
        fs::metadata(socket.parent().unwrap()).unwrap().mode() & 0o777,
        0o755
    );
    let (status, who) = get(&socket, "/v2/whoami").await;
    assert_eq!(status, 200);
    assert_eq!(who["principal"], "kernel");
    let (status, health) = get(&socket, "/v2/health").await;
    assert_eq!(status, 200);
    // No startup step pending (`PENDING_STEPS` is empty) and the executor open: "ok".
    assert_eq!(health["status"], "ok");
    assert_eq!(health["volume_schema"], 1);
    // F06 §3.2 keys this build cannot fill yet are present as null.
    // T04-12: the first start's generation, the factory's (F06 §3.2).
    assert_eq!(health["generation"]["current"], 1, "{health}");
    for key in ["build", "image", "disk"] {
        assert!(health[key].is_null(), "{key}");
    }
    // Step 7's posture, summarized (F06 §3.2).
    assert!(health["posture"]["kind"].is_string(), "{health}");
    assert!(health["posture"]["digest"].is_string(), "{health}");
    assert!(health["posture"]["degraded_count"].is_u64(), "{health}");
    assert_eq!(health["audit"]["writable"], true);
    assert!(health["audit"]["tail_seq"].as_u64().unwrap() >= 1);
    // Release item 42 serves the session list, to the operator and the
    // host only (T03 §10 item 4): the kernel's own account is refused.
    let (status, refused) = get(&socket, "/v2/sessions").await;
    assert_eq!(status, 403, "{refused}");
    // T04-5: the v0.1 task API is mounted, for operator and harness only.
    let (status, refused) = get(&socket, "/v1/tasks").await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(
        fs::metadata(f.kernel().join("tasks")).unwrap().mode() & 0o777,
        0o700
    );

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    // Step 8 wrote generation 1, and says so (F07 §4.1, T04 §4.3); step 7
    // records the posture it determined (T07 §4.8). Step 13 ran: no LISA
    // is installed here, so P1 fails it (`service.exited`), and it never
    // starts.
    let lifecycle = || -> Vec<Value> {
        f.audit()
            .into_iter()
            .filter(|r| {
                !r["kind"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("service.")
            })
            .collect()
    };
    let kinds = |records: &[Value]| -> Vec<String> {
        records
            .iter()
            .map(|r| r["kind"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    let records = lifecycle();
    assert_eq!(
        kinds(&records),
        [
            "daemon.started",
            "generation.activated",
            "posture.determined",
            "daemon.stopping"
        ]
    );
    assert_eq!(records[1]["data"]["source"], "factory");
    assert!(!f.kinds().iter().any(|k| k == "service.started"));
    let started = &records[0]["data"];
    assert_eq!(started["volume"]["status"], "initialized");
    assert_eq!(started["signing_key"]["id"], key_id.as_str());
    assert_eq!(started["signing_key"]["generated"], true);
    assert_eq!(started["recovered"]["sessions_recovered"], 0);
    assert_eq!(records[2]["data"]["trigger"], "startup");
    assert_eq!(records[3]["data"]["reason"], "signal");
    assert!(f.failure_file().is_none());

    // A restart finds the volume current and keeps the key.
    let again = f.boot().await.unwrap();
    assert_eq!(again.volume, VolumeStatus::Current { version: 1 });
    assert!(!again.key.generated);
    assert_eq!(again.key.id, key_id);
    again.stop("test").await;
    assert_eq!(
        kinds(&lifecycle()),
        [
            "daemon.started",
            "generation.activated",
            "posture.determined",
            "daemon.stopping",
            "daemon.started",
            "posture.determined",
            "daemon.stopping"
        ]
    );
}

/// Step 3: a second instance on the same volume is refused while the first
/// holds `kernel/.lock`, and the refusal names the holder's pid.
#[tokio::test]
async fn a_second_instance_is_refused_while_the_first_runs() {
    let f = fixture!();
    let first = f.boot().await.unwrap();
    let failure = assert_failure(f.boot().await, 3, "instance_running", 75);
    assert!(
        failure
            .message
            .contains(&format!("(pid {})", std::process::id())),
        "{}",
        failure.message
    );
    // The running daemon's volume is not touched: no failure file.
    assert!(f.failure_file().is_none());
    first.stop("test").await;
    // Released with the first instance.
    f.boot().await.unwrap().stop("test").await;
}

/// Step 2: never as root, never as an account other than the kernel's.
#[tokio::test]
async fn only_the_kernel_account_may_start() {
    let f = fixture!();
    assert_failure(
        boot::boot(&f.config, f.env_as(0)).await,
        2,
        "running_as_root",
        78,
    );
    assert_failure(
        boot::boot(&f.config, f.env_as(f.me + 1)).await,
        2,
        "wrong_account",
        78,
    );
    // Nothing was created for a refused account, not even the failure
    // file: it would belong to the wrong user (#193 review).
    assert!(!f.home().exists());
}

/// Steps 3–6: each refusal names its step and code, is written to
/// `logs/startup-failure.json`, and a good start removes that file.
#[tokio::test]
async fn a_bad_volume_is_refused_at_the_step_that_finds_it() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    kernel.stop("test").await;
    let keys = f.kernel().join("keys");

    // Step 3: kernel/ entries must be private.
    mode(&keys, 0o755);
    assert_failure(f.boot().await, 3, "kernel_permissions", 65);
    assert_eq!(f.failure_file().unwrap()["step"], 3);
    assert_eq!(
        fs::metadata(f.home().join("logs")).unwrap().mode() & 0o777,
        0o750
    );
    mode(&keys, 0o700);

    // Step 4: a schema this release does not know.
    let version = f.home().join("VERSION");
    let original = fs::read_to_string(&version).unwrap();
    fs::write(&version, "99\n").unwrap();
    assert_failure(f.boot().await, 4, "volume_too_new", 65);
    fs::write(&version, original).unwrap();

    // Step 4: an import in progress or interrupted (T10-18): its staging
    // directory holds a journal, and only `state import` finishes it.
    let staging = f.home().join(".import-5e0c");
    fs::create_dir(&staging).unwrap();
    let pending = assert_failure(f.boot().await, 4, "import_pending", 65);
    assert!(pending.fix.contains("state import"), "{}", pending.fix);
    fs::remove_dir(&staging).unwrap();

    // Step 5: a key file that is not a seed is never replaced.
    let key_file = keys.join(SIGNING_KEY_FILE);
    let seed = fs::read_to_string(&key_file).unwrap();
    fs::write(&key_file, "not a key\n").unwrap();
    assert_failure(f.boot().await, 5, "signing_key_invalid", 65);
    assert_eq!(fs::read_to_string(&key_file).unwrap(), "not a key\n");
    // A key missing from a used volume is a loss, not a first start.
    fs::remove_file(&key_file).unwrap();
    let missing = assert_failure(f.boot().await, 5, "signing_key_invalid", 65);
    assert!(missing.message.contains("missing"), "{}", missing.message);
    assert!(!key_file.exists());
    fs::write(&key_file, &seed).unwrap();
    mode(&key_file, 0o600);

    // Step 6: an edited audit record breaks the chain (refuse by default).
    let audit_dir = f.kernel().join("audit");
    let segment = fs::read_dir(&audit_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.extension().is_some_and(|x| x == "jsonl")
                && p.file_name().is_some_and(|n| n != "anchors.jsonl")
        })
        .unwrap();
    let text = fs::read_to_string(&segment).unwrap();
    fs::write(
        &segment,
        text.replacen("andromedad started", "andromedad startex", 1),
    )
    .unwrap();
    assert_failure(f.boot().await, 6, "audit_chain_broken", 65);
    fs::write(&segment, text).unwrap();

    // All repaired: the start succeeds and clears the failure file once
    // the listeners are up.
    let kernel = f.boot().await.unwrap();
    assert!(f.failure_file().is_some());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    for _ in 0..200 {
        if f.control().exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let _ = get(&f.control(), "/v2/whoami").await;
    assert!(f.failure_file().is_none());
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
}

/// Steps 9 and 12 fail after `daemon.started`: the audit then also has
/// `daemon.stopping{reason: "startup_failed"}` with the step and code.
#[tokio::test]
async fn a_failure_after_daemon_started_is_audited() {
    let f = fixture!();
    let builtin = f.dir.path().join("lib/policy/builtin.toml");
    let good = fs::read_to_string(&builtin).unwrap();
    fs::write(&builtin, "schema = 1\n[ceiling]\n").unwrap();
    assert_failure(f.boot().await, 9, "builtin_policy_invalid", 65);
    let audit = f.audit();
    assert_eq!(
        f.kinds(),
        ["daemon.started", "generation.activated", "daemon.stopping"]
    );
    let data = &audit[2]["data"];
    assert_eq!(
        (&data["reason"], &data["step"], &data["code"]),
        (
            &Value::from("startup_failed"),
            &Value::from(9),
            &Value::from("builtin_policy_invalid")
        )
    );
    fs::write(&builtin, good).unwrap();

    // Step 12: something that is not a socket at the control path.
    fs::create_dir_all(f.dir.path().join("run")).unwrap();
    fs::write(f.control(), "not a socket").unwrap();
    let kernel = f.boot().await.unwrap();
    let failure = kernel.serve(async {}).await.unwrap_err();
    assert_eq!(
        (failure.step.number(), failure.code, failure.exit_code),
        (12, "socket_in_use", 75)
    );
    assert_eq!(fs::read_to_string(f.control()).unwrap(), "not a socket");
    assert_eq!(
        f.kinds().last().map(String::as_str),
        Some("daemon.stopping")
    );
    assert_eq!(f.failure_file().unwrap()["code"], "socket_in_use");
}

/// Review minor (#193): a crash (no `daemon.stopping`, a torn audit tail,
/// a reservation never settled) is recovered at the next start and the
/// counts reach `daemon.started`; a broken ledger stops the start at step 6.
#[tokio::test]
async fn a_crash_is_recovered_and_a_broken_ledger_refused() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let ticket = kernel
        .usage
        .reserve(
            andromeda_runtime::Reservation {
                session: None,
                grant: None,
                principal: andromeda_core::Principal::Kernel,
                source: andromeda_runtime::Source::Model,
                origin: None,
                provider: None,
                model: None,
                usage: andromeda_core::Usage {
                    requests: 1,
                    ..andromeda_core::Usage::default()
                },
                unpriced: false,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    // The process dies: nothing settles the ticket or writes `daemon.stopping`.
    std::mem::forget(ticket);
    kernel.writer.flush().await.unwrap();
    drop(kernel);
    let audit_dir = f.kernel().join("audit");
    let segment = fs::read_dir(&audit_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.extension().is_some_and(|x| x == "jsonl")
                && p.file_name().is_some_and(|n| n != "anchors.jsonl")
        })
        .unwrap();
    let mut torn = fs::read(&segment).unwrap();
    torn.extend_from_slice(b"{\"v\":1,\"seq\":");
    fs::write(&segment, torn).unwrap();

    let kernel = f.boot().await.unwrap();
    assert!(kernel.recovered.audit_truncated_bytes > 0);
    assert_eq!(kernel.recovered.ledger_reserves_settled, 1);
    kernel.stop("test").await;
    let started = f
        .audit()
        .into_iter()
        .rev()
        .find(|r| r["kind"] == "daemon.started")
        .unwrap();
    assert_eq!(started["data"]["recovered"]["ledger_reserves_settled"], 1);
    assert_eq!(
        f.kinds().iter().filter(|k| *k == "daemon.stopping").count(),
        1
    );

    // An edited ledger record: the start stops at step 6.
    let ledger = f.kernel().join("usage/ledger");
    let day = fs::read_dir(&ledger)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .unwrap();
    let text = fs::read_to_string(&day).unwrap();
    fs::write(&day, text.replacen("\"requests\":1", "\"requests\":2", 1)).unwrap();
    assert_failure(f.boot().await, 6, "storage_unreadable", 65);
}

/// Re-review (#193): `keys/` missing entirely on a used volume (a factory
/// reset or a state import, which never carry keys) gets a new key; a
/// temporary key directory left by an interrupted start is removed and
/// never mistaken for `keys/`.
#[tokio::test]
async fn a_missing_keys_directory_gets_a_new_key_and_leftovers_go() {
    let f = fixture!();
    let first = f.boot().await.unwrap();
    let old = first.key.id.clone();
    first.stop("test").await;
    fs::remove_dir_all(f.kernel().join("keys")).unwrap();
    // An interrupted start: the key was being written into a temporary
    // directory that never got renamed.
    let leftover = f.kernel().join(".keys.0000.tmp");
    fs::create_dir(&leftover).unwrap();
    mode(&leftover, 0o700);
    let again = f.boot().await.unwrap();
    assert!(again.key.generated);
    assert_ne!(again.key.id, old);
    assert!(!leftover.exists());
    let key_file = f.kernel().join("keys").join(SIGNING_KEY_FILE);
    assert_eq!(fs::metadata(&key_file).unwrap().mode() & 0o777, 0o600);
    again.stop("test").await;
    // The next start keeps it.
    let third = f.boot().await.unwrap();
    assert!(!third.key.generated);
    third.stop("test").await;
}

/// One request through the control router, as `uid` (an operator is
/// `me + 3`): the status and the JSON body.
async fn call(
    router: &axum::Router,
    uid: u32,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, Value) {
    use axum::extract::ConnectInfo;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_owned()))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(andromeda_daemon::listen::UdsPeer(Some(
            andromeda_daemon::peer::PeerCred {
                uid,
                gid: uid,
                pid: None,
                pid_start: None,
            },
        ))));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// T05-3 wiring (startup step 10): an operator sets, lists and deletes a
/// secret; each change is audited first and the value never reaches the
/// audit log; other principals are refused; a change the audit log cannot
/// record does not happen (503).
#[tokio::test]
async fn secrets_are_managed_by_operators_and_audited_first() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let operator = f.me + 3;
    let value = "sk-test-0123456789abcdef";
    let body = format!("{{\"value\":\"{value}\",\"source\":\"stdin\"}}");
    let (status, created) = call(
        &router,
        operator,
        "PUT",
        "/v2/secrets/anthropic_api_key",
        &body,
    )
    .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["created"], true);
    assert!(!created.to_string().contains(value), "{created}");
    // A value under an unknown field: 400, and the answer does not echo it.
    let wrong = format!("{{\"secret\":\"{value}\",\"source\":\"stdin\"}}");
    let (status, bad) = call(
        &router,
        operator,
        "PUT",
        "/v2/secrets/anthropic_api_key",
        &wrong,
    )
    .await;
    assert_eq!(status, 400, "{bad}");
    assert!(!bad.to_string().contains(value), "{bad}");
    let (status, _) = call(
        &router,
        operator,
        "PUT",
        "/v2/secrets/anthropic_api_key",
        &body,
    )
    .await;
    assert_eq!(status, 200);
    let (status, listed) = call(&router, operator, "GET", "/v2/secrets", "").await;
    assert_eq!(status, 200);
    assert!(listed.to_string().contains("anthropic_api_key"), "{listed}");
    assert!(!listed.to_string().contains(value));
    // The kernel account, LISA and tools are not human principals.
    for uid in [f.me, f.me + 1, f.me + 2] {
        let (status, refused) =
            call(&router, uid, "PUT", "/v2/secrets/anthropic_api_key", &body).await;
        assert_eq!(status, 403, "{uid}: {refused}");
        assert_eq!(call(&router, uid, "GET", "/v2/secrets", "").await.0, 403);
    }
    let (status, _) = call(
        &router,
        operator,
        "DELETE",
        "/v2/secrets/anthropic_api_key",
        "",
    )
    .await;
    assert_eq!(status, 200);
    let (status, missing) = call(
        &router,
        operator,
        "DELETE",
        "/v2/secrets/anthropic_api_key",
        "",
    )
    .await;
    assert_eq!(status, 404, "{missing}");
    kernel.writer.flush().await.unwrap();
    let records: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"].as_str().is_some_and(|k| k.starts_with("secret.")))
        .collect();
    let kinds: Vec<&str> = records
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["secret.set", "secret.set", "secret.deleted"]);
    assert_eq!(records[0]["data"]["name"], "anthropic_api_key");
    assert_eq!(records[0]["principal"], "operator");
    for segment in fs::read_dir(f.kernel().join("audit")).unwrap() {
        let text = fs::read_to_string(segment.unwrap().path()).unwrap_or_default();
        assert!(!text.contains(value), "the value reached the audit log");
    }

    // The audit log fails: the change is refused and does not happen.
    kernel
        .writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let (status, refused) = call(
        &router,
        operator,
        "PUT",
        "/v2/secrets/openai_api_key",
        &body,
    )
    .await;
    assert_eq!(status, 503, "{refused}");
    assert_eq!(refused["error"], "storage_unavailable");
    let (_, listed) = call(&router, operator, "GET", "/v2/secrets", "").await;
    assert!(!listed.to_string().contains("openai_api_key"), "{listed}");
    kernel.stop("test").await;
}

/// Re-review (#200): a DELETE the audit log cannot record does not happen;
/// a damaged key file stops step 10 with `secrets_unavailable` (65),
/// `daemon.stopping` and the failure file.
#[tokio::test]
async fn an_unaudited_delete_and_a_damaged_store_are_refused() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let operator = f.me + 3;
    let body = "{\"value\":\"sk-test-kept\",\"source\":\"stdin\"}";
    let put = call(
        &router,
        operator,
        "PUT",
        "/v2/secrets/anthropic_api_key",
        body,
    )
    .await;
    assert_eq!(put.0, 201);
    kernel
        .writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let (status, refused) = call(
        &router,
        operator,
        "DELETE",
        "/v2/secrets/anthropic_api_key",
        "",
    )
    .await;
    assert_eq!(status, 503, "{refused}");
    let (_, listed) = call(&router, operator, "GET", "/v2/secrets", "").await;
    assert!(listed.to_string().contains("anthropic_api_key"), "{listed}");
    kernel.stop("test").await;

    // A key file emptied on disk.
    let value = f.kernel().join("secrets/values/anthropic_api_key");
    assert!(value.exists());
    fs::write(&value, b"").unwrap();
    assert_failure(f.boot().await, 10, "secrets_unavailable", 65);
    assert_eq!(f.failure_file().unwrap()["code"], "secrets_unavailable");
    assert_eq!(
        f.kinds().last().map(String::as_str),
        Some("daemon.stopping")
    );
}

/// Step 10 refuses a secrets backend this build does not have and a
/// built-in providers file that does not compile (an image defect).
#[tokio::test]
async fn step_ten_refuses_what_it_cannot_serve() {
    let f = fixture!();
    let good = fs::read_to_string(&f.config).unwrap();
    fs::write(&f.config, format!("{good}[secrets]\nbackend = \"host\"\n")).unwrap();
    assert_failure(f.boot().await, 10, "secrets_config_invalid", 78);
    fs::write(&f.config, &good).unwrap();
    let providers = f.dir.path().join("lib/providers/builtin.toml");
    fs::write(&providers, "this is not toml [").unwrap();
    assert_failure(f.boot().await, 10, "builtin_providers_invalid", 65);
    // Both after `daemon.started`: each start also wrote `daemon.stopping`.
    let kinds = f.kinds();
    assert_eq!(kinds.iter().filter(|k| *k == "daemon.started").count(), 2);
    assert_eq!(kinds.iter().filter(|k| *k == "daemon.stopping").count(), 2);
}

/// Release item 41: every row of the endpoint table is either mounted by
/// this kernel or listed in `endpoints::UNSERVED` with why (not served in
/// this build, with its document; or pending on a pull request), never
/// both and never neither: a row cannot be left 404 unnoticed, and a
/// listed row that gets a handler must leave the list. Every entry names
/// a row of the table.
#[tokio::test]
async fn every_endpoint_row_is_served_or_marked_unserved() {
    use andromeda_daemon::endpoints::{ENDPOINTS, UNSERVED, Unserved};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let mounted = kernel.mounted();
    let same = |method: &str, path: &str, e: &andromeda_daemon::endpoints::Endpoint| {
        e.path() == path && e.method().is_some_and(|m| m.as_str() == method)
    };
    let mut problems = Vec::new();
    for e in ENDPOINTS {
        let served = mounted.iter().any(|m| std::ptr::eq(*m, e));
        let listed = UNSERVED
            .iter()
            .find(|(method, path, _)| same(method, path, e));
        let row = format!("{:?} {}", e.method(), e.path());
        match (served, listed) {
            (true, Some(_)) => problems.push(format!("{row} is mounted and listed unserved")),
            (false, None) => problems.push(format!("{row} is neither mounted nor listed")),
            (false, Some((_, _, Unserved::NotServed(why) | Unserved::Pending(why)))) => {
                assert!(!why.trim().is_empty(), "{row}: say why");
            }
            (true, None) => {}
        }
    }
    for (method, path, _) in UNSERVED {
        if !ENDPOINTS.iter().any(|e| same(method, path, e)) {
            problems.push(format!("{method} {path} is listed but no row of the table"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    kernel.stop("test").await;
}

/// Coordinator, 2026-12-06: every row this kernel serves that the table
/// opens to `viewer` either has a viewer redactor or answers `viewer` 403
/// on the read-only listener. A row mounted without one (`/v2/changes`'
/// reads, T08-7) is refused there, not served; this asks each such row
/// through the viewer router, so a bypass of the access layer fails here.
/// The read-only listener is off unless the deployment names it.
#[tokio::test]
async fn every_served_viewer_row_is_redacted_or_refused() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let mounted = kernel.mounted();
    assert!(mounted.iter().any(|e| e.path() == "/v2/health"));
    let bare: Vec<&str> = mounted
        .iter()
        .filter(|e| e.allows(andromeda_core::Principal::Viewer) && !e.viewer_redacted())
        .map(|e| e.path())
        .collect();
    assert!(bare.contains(&"/v2/changes"), "{bare:?}");
    assert!(bare.contains(&"/v2/changes/{id}"), "{bare:?}");
    // 00 §4.3 opens it to every principal but `tool`; no redactor yet
    // (T04-13, v0.3), so `viewer` is refused.
    assert!(bare.contains(&"/v2/harness"), "{bare:?}");
    // T05 §4.11.1–§4.11.2's reads: listed for `viewer`, no redactor.
    assert!(bare.contains(&"/v2/models/providers"), "{bare:?}");
    assert!(bare.contains(&"/v2/models/routes"), "{bare:?}");
    let viewer = kernel.router_on(andromeda_daemon::peer::ListenerKind::Viewer);
    for path in bare {
        let path = path.replace("{id}", "7979a783-3202-4c37-81e0-5504bb5f6049");
        let (status, body) = call(&viewer, f.me + 3, "GET", &path, "").await;
        assert_eq!(status, 403, "{path}: {body}");
        assert_eq!(
            body["message"], "this endpoint has no view for the viewer principal",
            "{path}"
        );
    }
    kernel.stop("test").await;
}

/// `GET /v2/harness` (00 §4.3, T08 §4.11): every principal but `tool` on
/// the control socket gets the current generation's view, exactly as
/// `harness_view` gives it (its wire shape is `andromeda-harness`'s golden
/// `harness_view.json`); `tool` is refused by the table (`viewer`: see
/// `every_served_viewer_row_is_redacted_or_refused`). A view that cannot
/// be read answers 503 `storage_unavailable` (`details.reason`
/// `harness_view`), never a 500, and without the kernel's paths.
#[tokio::test]
async fn get_harness_serves_the_view_to_every_principal_but_tool() {
    use andromeda_harness::store::GenerationStore;
    use andromeda_harness::view::{Layout, harness_view};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let store = GenerationStore::open(&kernel.paths.generations_dir()).unwrap();
    let current = store.pointers().unwrap().current.unwrap();
    let want =
        serde_json::to_value(harness_view(&store, &Layout::of(&kernel.paths)).unwrap()).unwrap();
    assert_eq!(want["generation"], current.get());
    let components: Vec<&str> = want["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["component"].as_str().unwrap())
        .collect();
    assert_eq!(
        components,
        [
            "tools",
            "skills",
            "models",
            "policy",
            "schedules",
            "services",
            "channels",
            "ui",
            "packages",
            "hooks",
            "params"
        ]
    );
    // The factory layer's policy defaults are listed (keys checked as a
    // subset: T08 may add fields, e.g. #412's `mcp_servers`).
    let item = &want["components"][3]["items"][0];
    for key in [
        "kind",
        "name",
        "domain",
        "path",
        "ring",
        "since_generation",
        "source",
        "summary",
    ] {
        assert!(item.get(key).is_some(), "{key}: {item}");
    }
    assert_eq!(item["source"], "factory", "{item}");
    for (who, uid) in [
        ("operator", f.me + 3),
        ("harness", f.me + 1),
        ("kernel", f.me),
    ] {
        let (status, body) = call(&router, uid, "GET", "/v2/harness", "").await;
        assert_eq!(status, 200, "{who}: {body}");
        assert_eq!(body, want, "{who}");
    }
    let (status, body) = call(&router, f.me + 2, "GET", "/v2/harness", "").await;
    assert_eq!(status, 403, "tool: {body}");
    assert_eq!(body["error"], "forbidden");
    // The store's `current` pointer is unreadable: 503, not 500.
    fs::write(
        kernel.paths.generations_dir().join("current"),
        "not a number",
    )
    .unwrap();
    let (status, body) = call(&router, f.me + 3, "GET", "/v2/harness", "").await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "storage_unavailable", "{body}");
    assert_eq!(body["details"]["reason"], "harness_view", "{body}");
    assert_eq!(
        body["message"], "the harness view cannot be read now",
        "the kernel's error is logged, not sent"
    );
    kernel.stop("test").await;
}

/// What a stop drove, for the T04-8 tests: the calls in order, and
/// failures and a held resume on demand.
#[derive(Default)]
struct Hooks {
    calls: std::sync::Mutex<Vec<String>>,
    kills: std::sync::atomic::AtomicU32,
    service_stops: std::sync::atomic::AtomicU32,
    resumes: std::sync::atomic::AtomicU32,
    kill_fails: std::sync::atomic::AtomicBool,
    services_fail: std::sync::atomic::AtomicBool,
    /// `stop_services` never returns.
    services_hang: std::sync::atomic::AtomicBool,
    /// The resume hook waits for this.
    held: std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Notify>>>,
    resume_fails: std::sync::atomic::AtomicBool,
    /// The resume hooks that ran to their end.
    resumed: std::sync::atomic::AtomicU32,
}

impl Hooks {
    fn log(&self, call: impl Into<String>) {
        self.calls.lock().unwrap().push(call.into());
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl andromeda_daemon::stop::StopHooks for Hooks {
    fn gateway(&self, stopped: bool) -> andromeda_daemon::stop::HookFuture<'_, Result<(), String>> {
        self.log(format!("gateway:{stopped}"));
        Box::pin(async { Ok(()) })
    }
    fn kill_agents(&self) -> andromeda_daemon::stop::HookFuture<'_, Result<u64, String>> {
        self.log("kill_agents");
        self.kills.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let fails = self.kill_fails.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if fails {
                Err("helper unreachable".into())
            } else {
                Ok(3)
            }
        })
    }
    fn stop_services(&self) -> andromeda_daemon::stop::HookFuture<'_, Result<(), String>> {
        self.log("stop_services");
        self.service_stops
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let fails = self.services_fail.load(std::sync::atomic::Ordering::SeqCst);
        let hangs = self.services_hang.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if hangs {
                std::future::pending::<()>().await;
            }
            if fails {
                Err("lisa did not stop".into())
            } else {
                Ok(())
            }
        })
    }
    fn kill_harness(&self) -> andromeda_daemon::stop::HookFuture<'_, Result<u64, String>> {
        self.log("kill_harness");
        Box::pin(async { Ok(2) })
    }
    fn resume(&self) -> andromeda_daemon::stop::HookFuture<'_, Result<(), String>> {
        self.log("resume");
        self.resumes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let held = self.held.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(n) = held {
                n.notified().await;
            }
            if self.resume_fails.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("no privileged helper is connected".into());
            }
            self.resumed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
    }
}

fn count(n: &std::sync::atomic::AtomicU32) -> u32 {
    n.load(std::sync::atomic::Ordering::SeqCst)
}

/// T04 §4.9 (Track C): a reason is at most 256 characters as sent, and is
/// kept and audited with its control characters and bidirectional text
/// controls escaped, so it cannot rewrite a terminal that shows it.
#[tokio::test]
async fn a_stop_reason_is_short_and_its_control_characters_are_escaped() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    kernel
        .emergency
        .set_hooks(std::sync::Arc::new(Hooks::default()));
    let router = kernel.control_router();
    let operator = f.me + 3;
    let sent = format!(
        "bad\u{1b}[2J\r\nrun\u{202e}gpj.exe\u{7}{}",
        "停".repeat(235)
    );
    assert_eq!(sent.chars().count(), 256);
    let too_long = format!("{sent}x");
    let body = |r: &str| serde_json::json!({ "reason": r }).to_string();
    let (status, _) = call(&router, operator, "POST", "/v2/stop-all", &body(&too_long)).await;
    assert_eq!(status, 400);
    assert!(!kernel.stopped.load(std::sync::atomic::Ordering::SeqCst));
    let (status, answer) = call(&router, operator, "POST", "/v2/stop-all", &body(&sent)).await;
    assert_eq!(status, 200, "{answer}");
    let kept = format!(
        "bad\\u{{1b}}[2J\\r\\nrun\\u{{202e}}gpj.exe\\u{{7}}{}",
        "停".repeat(235)
    );
    let stored: Value =
        serde_json::from_slice(&fs::read(f.kernel().join("stopped")).unwrap()).unwrap();
    assert_eq!(stored["reason"], kept.as_str());
    let audited = f
        .audit()
        .into_iter()
        .rfind(|r| r["kind"] == "stop_all")
        .unwrap();
    assert_eq!(audited["data"]["reason"], kept.as_str());
    assert!(!kept.chars().any(char::is_control));
}

/// T04-8 (T04 §4.9, F07 §3.9): an operator's stop takes effect at once
/// (the guard's flag, the processes, the services), is written to
/// `kernel/stopped` and audited, and lasts across a restart; a second
/// stop answers the state and writes nothing; only a human resumes, once.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one stop, restart and resume in order"
)]
async fn an_emergency_stop_holds_until_an_operator_resumes() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    // Only humans: the kernel account, LISA and tools are refused.
    for uid in [f.me, f.me + 1, f.me + 2] {
        assert_eq!(call(&router, uid, "POST", "/v2/stop-all", "").await.0, 403);
    }
    assert!(!kernel.stopped.load(Ordering::SeqCst));
    // A reason over 256 characters, or an unknown field: 400, not stopped.
    let long = format!("{{\"reason\":\"{}\"}}", "x".repeat(257));
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", &long)
            .await
            .0,
        400
    );
    let (status, _) = call(&router, operator, "POST", "/v2/stop-all", "{\"why\":1}").await;
    assert_eq!(status, 400);
    assert!(!kernel.stopped.load(Ordering::SeqCst));

    let (status, body) = call(
        &router,
        operator,
        "POST",
        "/v2/stop-all",
        "{\"reason\":\"suspicious outbound request\"}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["stopped"], true);
    assert_eq!(body["by"], "operator");
    let since = body["since"].clone();
    assert!(since.is_string());
    assert_eq!(body.as_object().unwrap().len(), 3, "{body}");
    assert!(kernel.stopped.load(Ordering::SeqCst));
    assert_eq!((count(&hooks.kills), count(&hooks.service_stops)), (1, 1));
    // T05 §4.9 and T06 §4.12.8: the gateway first, LISA's leftovers last.
    assert_eq!(
        hooks.calls(),
        [
            "gateway:true",
            "kill_agents",
            "stop_services",
            "kill_harness"
        ]
    );
    let flag = f.kernel().join("stopped");
    assert_eq!(
        fs::metadata(&flag).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let stored: Value = serde_json::from_slice(&fs::read(&flag).unwrap()).unwrap();
    assert_eq!(
        stored,
        serde_json::json!({"since": since, "by": "operator",
                           "reason": "suspicious outbound request"})
    );
    let (_, health) = call(&router, operator, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "stopped");
    assert_eq!(
        health["stopped"],
        serde_json::json!({"active": true, "since": since, "by": "operator"})
    );
    let audited: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "stop_all")
        .collect();
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["principal"], "operator");
    assert_eq!(audited[0]["data"]["agents_killed"], 3);
    assert_eq!(audited[0]["data"]["reason"], "suspicious outbound request");
    assert_eq!(audited[0]["data"]["persisted"], true);

    // Again: the processes and services once more; the same state, no record.
    let (status, again) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!((status, &again["since"]), (200, &since));
    assert_eq!((count(&hooks.kills), count(&hooks.service_stops)), (2, 2));
    assert_eq!(f.kinds().iter().filter(|k| *k == "stop_all").count(), 1);

    // A restart keeps it.
    kernel.stop("test").await;
    let kernel = f.boot().await.unwrap();
    assert!(kernel.stopped.load(Ordering::SeqCst));
    let router = kernel.control_router();
    let (_, health) = call(&router, operator, "GET", "/v2/health", "").await;
    assert_eq!(health["stopped"]["since"], since);
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());

    // What a resume left is asked for without ending the stop.
    let unfinished_only = r#"{"unfinished_only": true}"#;
    let (status, body) = call(&router, operator, "POST", "/v2/resume", unfinished_only).await;
    assert_eq!((status, &body["stopped"]), (200, &true.into()), "{body}");
    assert!(kernel.stopped.load(Ordering::SeqCst) && flag.exists());
    assert_eq!(hooks.calls(), [""; 0]);

    // Resume: human only; the flag goes, startup steps 13 and 14 run again.
    assert_eq!(
        call(&router, f.me + 1, "POST", "/v2/resume", "").await.0,
        403
    );
    let (status, body) = call(&router, operator, "POST", "/v2/resume", "{}").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        serde_json::json!({"stopped": false, "since": null, "by": null})
    );
    assert!(!kernel.stopped.load(Ordering::SeqCst));
    assert!(!flag.exists());
    assert!(!f.kernel().join("stopped.resuming").exists());
    assert_eq!(count(&hooks.resumes), 1);
    assert_eq!(hooks.calls(), ["gateway:false", "resume"]);
    let resumed: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "resume")
        .collect();
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0]["data"]["stopped_since"], since);
    assert_eq!(resumed[0]["data"]["stopped_by"], "operator");
    // Again: nothing to resume, nothing written.
    let (status, _) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 200);
    assert_eq!(
        (
            count(&hooks.resumes),
            f.kinds().iter().filter(|k| *k == "resume").count()
        ),
        (1, 1)
    );
    let (_, health) = call(&router, operator, "GET", "/v2/health", "").await;
    assert_eq!(health["stopped"]["active"], false);
    kernel.stop("test").await;
}

/// T04-8: an audit log that cannot take the record never keeps a stop
/// from taking effect (503 with the state), and a repeated stop writes
/// the missing record. A resume never happens unrecorded (503, still
/// stopped, the flag file back).
#[tokio::test]
async fn an_unwritable_audit_log_never_blocks_a_stop_or_lets_a_resume_through() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    kernel
        .emergency
        .set_hooks(std::sync::Arc::new(Hooks::default()));
    let router = kernel.control_router();
    let operator = f.me + 3;
    let recover = || async {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while kernel.writer.failure().is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the writer recovers");
    };
    kernel
        .writer
        .faults()
        .fail_write_in
        .store(1, Ordering::SeqCst);
    let (status, body) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "storage_unavailable");
    assert_eq!(body["details"]["stopped"], true);
    assert!(body["details"]["failures"]["audit"].is_string(), "{body}");
    assert!(kernel.stopped.load(Ordering::SeqCst));
    let flag = f.kernel().join("stopped");
    assert!(flag.exists());
    recover().await;
    // Again, once the log takes records: the missing `stop_all` is written.
    let (status, body) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(f.kinds().iter().filter(|k| *k == "stop_all").count(), 1);
    let (status, _) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 200);
    assert_eq!(f.kinds().iter().filter(|k| *k == "stop_all").count(), 1);

    kernel
        .writer
        .faults()
        .fail_write_in
        .store(1, Ordering::SeqCst);
    let (status, body) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["details"]["stopped"], true);
    assert!(kernel.stopped.load(Ordering::SeqCst));
    assert!(flag.exists(), "the flag file is put back");
    assert!(!f.kernel().join("stopped.resuming").exists());
    recover().await;
    assert_eq!(f.kinds().iter().filter(|k| *k == "resume").count(), 0);

    let (status, _) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 200);
    assert!(!flag.exists());
    kernel.stop("test").await;
}

/// #249 review blocker 2: a stop whose processes may still run is never
/// answered 200. A helper that cannot kill, or services that do not stop,
/// give 503 `sandbox_unavailable` with each failure in `details`, on the
/// first stop and on every repeat; the stop holds.
#[tokio::test]
async fn a_stop_that_could_not_kill_is_not_reported_done() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    hooks.kill_fails.store(true, Ordering::SeqCst);
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    for _ in 0..2 {
        let (status, body) = call(&router, operator, "POST", "/v2/stop-all", "").await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["error"], "sandbox_unavailable");
        assert_eq!(body["details"]["stopped"], true);
        assert_eq!(
            body["details"]["failures"]["kill_agents"],
            "helper unreachable"
        );
        assert!(kernel.stopped.load(Ordering::SeqCst));
    }
    let audited = f
        .audit()
        .into_iter()
        .rfind(|r| r["kind"] == "stop_all")
        .unwrap();
    assert_eq!(
        audited["data"]["failures"]["kill_agents"],
        "helper unreachable"
    );
    hooks.kill_fails.store(false, Ordering::SeqCst);
    hooks.services_fail.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(
        (status, &body["error"]),
        (503, &serde_json::json!("sandbox_unavailable"))
    );
    assert_eq!(
        body["details"]["failures"]["stop_services"],
        "lisa did not stop"
    );
    hooks.services_fail.store(false, Ordering::SeqCst);
    let (status, _) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 200);
    kernel.stop("test").await;
}

/// #249 review minor 3: a stop that could not write `kernel/stopped`
/// (503) writes it on the next stop, so a restart does not end it.
#[tokio::test]
async fn a_repeated_stop_writes_the_flag_the_first_could_not() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::Ordering;
    if rustix::process::geteuid().is_root() {
        return; // root writes into a read-only directory
    }
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let operator = f.me + 3;
    let dir = f.kernel();
    let mode = fs::metadata(&dir).unwrap().permissions().mode();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let (status, body) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "storage_unavailable");
    assert!(
        body["details"]["failures"]["persisted"].is_string(),
        "{body}"
    );
    assert!(kernel.stopped.load(Ordering::SeqCst));
    assert!(!dir.join("stopped").exists());
    let since = body["details"]["since"].clone();
    let (status, body) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["since"], since, "the first stop is the one kept");
    let stored: Value = serde_json::from_slice(&fs::read(dir.join("stopped")).unwrap()).unwrap();
    assert_eq!(stored["since"], since);
    assert_eq!(f.kinds().iter().filter(|k| *k == "stop_all").count(), 1);
    kernel.stop("test").await;
    assert!(f.boot().await.unwrap().stopped.load(Ordering::SeqCst));
}

/// #249 review blocker 1: no failure of a resume leaves the next start
/// running without a `resume` record. The flag is set aside
/// (`kernel/stopped.resuming`, which a start also reads as stopped), the
/// record written, and only then the file removed. A kernel directory
/// that cannot be written (with the log failing too) refuses the resume
/// and keeps the file; a crash after setting it aside still starts
/// stopped.
#[tokio::test]
async fn a_failed_resume_never_forgets_the_stop() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let operator = f.me + 3;
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", "").await.0,
        200
    );
    let dir = f.kernel();
    if !rustix::process::geteuid().is_root() {
        let mode = fs::metadata(&dir).unwrap().permissions().mode();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        kernel
            .writer
            .faults()
            .fail_write_in
            .store(1, Ordering::SeqCst);
        let (status, body) = call(&router, operator, "POST", "/v2/resume", "").await;
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["details"]["stopped"], true);
        assert!(dir.join("stopped").exists());
        assert_eq!(f.kinds().iter().filter(|k| *k == "resume").count(), 0);
        kernel
            .writer
            .faults()
            .fail_write_in
            .store(0, Ordering::SeqCst);
    }
    kernel.stop("test").await;
    assert!(f.boot().await.unwrap().stopped.load(Ordering::SeqCst));

    // A crash between setting the flag aside and recording the resume.
    fs::rename(dir.join("stopped"), dir.join("stopped.resuming")).unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(
        kernel.stopped.load(Ordering::SeqCst),
        "started running without a resume record"
    );
    let router = kernel.control_router();
    let (_, health) = call(&router, operator, "GET", "/v2/health", "").await;
    assert_eq!(health["stopped"]["active"], true);
    let (status, _) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 200);
    assert!(!dir.join("stopped").exists() && !dir.join("stopped.resuming").exists());
    assert_eq!(f.kinds().iter().filter(|k| *k == "resume").count(), 1);
    kernel.stop("test").await;
    assert!(!f.boot().await.unwrap().stopped.load(Ordering::SeqCst));
}

/// #249 review minor 5: a stop takes effect at once even while a resume
/// runs its hooks (which may be slow), and ends stopped, its hooks after
/// the resume's; a resume hook that never returns is cut off after the
/// hook timeout (503), and does not hold up the next stop.
#[tokio::test]
async fn a_stop_during_a_slow_resume_takes_effect_at_once() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", "").await.0,
        200
    );
    let held = std::sync::Arc::new(tokio::sync::Notify::new());
    *hooks.held.lock().unwrap() = Some(held.clone());
    let in_resume_hook = || async {
        while count(&hooks.resumes) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    let ((resumed, _), (stopped, body), ()) = tokio::join!(
        call(&router, operator, "POST", "/v2/resume", ""),
        async {
            in_resume_hook().await;
            call(&router, operator, "POST", "/v2/stop-all", "").await
        },
        async {
            in_resume_hook().await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            // The resume is still in its hook; the stop is waiting for it.
            assert!(kernel.stopped.load(Ordering::SeqCst), "the stop waited");
            held.notify_one();
        }
    );
    assert_eq!((resumed, stopped), (200, 200), "{body}");
    assert!(kernel.stopped.load(Ordering::SeqCst));
    assert!(f.kernel().join("stopped").exists());
    let calls = hooks.calls();
    assert_eq!(
        calls[calls.len() - 6..],
        [
            "gateway:false",
            "resume",
            "gateway:true",
            "kill_agents",
            "stop_services",
            "kill_harness"
        ]
    );

    // A resume hook that never returns: cut off, and the next stop works.
    kernel
        .emergency
        .set_hook_timeout(std::time::Duration::from_millis(200));
    *hooks.held.lock().unwrap() = Some(std::sync::Arc::new(tokio::sync::Notify::new()));
    let (status, body) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "sandbox_unavailable");
    assert_eq!(body["details"]["stopped"], false);
    *hooks.held.lock().unwrap() = None;
    let (status, _) = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 200);
    kernel.stop("test").await;
}

/// A resume whose hooks failed (503: resumed, but the services did not
/// come back) can be asked for again, and then drives them again; before,
/// the state said running and every further resume did nothing but answer
/// 200. The one stop was lifted once, so there is one `resume` record; a
/// resume with nothing left to do drives nothing.
#[tokio::test]
async fn a_resume_that_did_not_complete_can_be_repeated() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    hooks.resume_fails.store(true, Ordering::SeqCst);
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    let resume = || call(&router, operator, "POST", "/v2/resume", "");
    let stopped = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(stopped.0, 200);
    for tries in 1..=2 {
        let (status, body) = resume().await;
        assert_eq!((status, count(&hooks.resumes)), (503, tries), "{body}");
        assert_eq!(body["error"], "sandbox_unavailable");
        assert_eq!(body["details"]["stopped"], false);
    }
    hooks.resume_fails.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        let (status, body) = resume().await;
        assert_eq!((status, &body["stopped"]), (200, &Value::Bool(false)));
        assert_eq!((count(&hooks.resumes), count(&hooks.resumed)), (3, 1));
    }
    let gateway = hooks
        .calls()
        .iter()
        .filter(|c| *c == "gateway:false")
        .count();
    assert_eq!(gateway, 3, "with the gateway's switch each time");
    assert_eq!(f.kinds().iter().filter(|k| *k == "resume").count(), 1);

    // A stop after an unfinished resume starts over: the next resume is a
    // whole one, with its own record.
    hooks.resume_fails.store(true, Ordering::SeqCst);
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", "").await.0,
        200
    );
    assert_eq!(resume().await.0, 503);
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", "").await.0,
        200
    );
    assert!(kernel.stopped.load(Ordering::SeqCst));
    hooks.resume_fails.store(false, Ordering::SeqCst);
    assert_eq!(resume().await.0, 200);
    assert!(!kernel.stopped.load(Ordering::SeqCst));
    assert_eq!(f.kinds().iter().filter(|k| *k == "resume").count(), 3);
    kernel.stop("test").await;
}

/// As a stop (#249 re-review 2, minor 2): a resume whose caller goes away
/// while its hooks run (the CLI gives up after 30 s, the hooks may take
/// 60) still brings the services back.
#[tokio::test]
async fn a_resume_whose_caller_goes_away_still_completes() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    let stopped = call(&router, operator, "POST", "/v2/stop-all", "").await;
    assert_eq!(stopped.0, 200);
    let held = std::sync::Arc::new(tokio::sync::Notify::new());
    *hooks.held.lock().unwrap() = Some(held.clone());
    let mut resume = Box::pin(call(&router, operator, "POST", "/v2/resume", ""));
    while count(&hooks.resumes) == 0 {
        let step = std::time::Duration::from_millis(5);
        assert!(tokio::time::timeout(step, &mut resume).await.is_err());
    }
    drop(resume);
    held.notify_one();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while count(&hooks.resumed) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the dropped resume never finished its hooks"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    kernel.stop("test").await;
}

/// #249 re-review minor 5: a stop that comes in while a resume is still
/// recording itself (its audit write held up here) takes the resume's
/// place. The flag never drops, no resume hook runs, and the stop then
/// writes its flag file, drives its hooks and records `stop_all`.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the writer stays paused across the calls
async fn a_stop_while_a_resume_is_recorded_takes_its_place() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", "").await.0,
        200
    );
    let before = hooks.calls().len();
    let resuming = f.kernel().join("stopped.resuming");
    let paused = kernel.writer.faults().pause.lock().unwrap();
    let ((resumed, body), (stopped, stop_body)) =
        tokio::join!(call(&router, operator, "POST", "/v2/resume", ""), async {
            // The resume has set the flag file aside and waits for its
            // record: a stop now finds the state still stopped.
            while !resuming.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let release = async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                assert!(kernel.stopped.load(Ordering::SeqCst));
                drop(paused);
            };
            let (stop, ()) =
                tokio::join!(call(&router, operator, "POST", "/v2/stop-all", ""), release);
            stop
        });
    assert_eq!((resumed, stopped), (200, 200), "{body} {stop_body}");
    assert_eq!(body["stopped"], true, "{body}");
    assert!(kernel.stopped.load(Ordering::SeqCst));
    assert!(f.kernel().join("stopped").exists());
    assert!(!resuming.exists());
    assert_eq!(
        hooks.calls()[before..],
        [
            "gateway:true",
            "kill_agents",
            "stop_services",
            "kill_harness"
        ]
    );
    let kinds = f.kinds();
    assert_eq!(kinds.iter().filter(|k| *k == "resume").count(), 1);
    assert_eq!(kinds.iter().filter(|k| *k == "stop_all").count(), 2);
    kernel.stop("test").await;
}

/// The stop's own calls, not the HTTP layer's: each joins the line on its
/// first poll, so the order below is the order they arrive in.
async fn stop_as(
    stop: &std::sync::Arc<andromeda_daemon::stop::EmergencyStop>,
    reason: &str,
) -> andromeda_daemon::stop::StopView {
    stop.stop(
        andromeda_core::Principal::Operator,
        Some(reason.into()),
        Utc::now(),
    )
    .await
    .unwrap()
}

async fn resume_as(
    stop: &std::sync::Arc<andromeda_daemon::stop::EmergencyStop>,
) -> andromeda_daemon::stop::StopView {
    stop.resume(andromeda_core::Principal::Operator, Utc::now())
        .await
        .unwrap()
}

/// The reason in `kernel/stopped`.
fn stopped_reason(f: &Fixture) -> Value {
    let flag = fs::read(f.kernel().join("stopped")).unwrap();
    serde_json::from_slice::<Value>(&flag).unwrap()["reason"].clone()
}

/// #249 re-review 2, minor 1: each waiting stop has its own place, and a
/// stop that has the lock leaves only its own. Stop A waits while resume R
/// records itself, resume R2 waits behind A; R installs A; stop B comes in
/// before A has the lock. A must not take B's place: R2 then finds B
/// waiting and installs it, so the flag never drops and no resume hook
/// runs. Each stop writes its flag file, drives its hooks and records
/// `stop_all`.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the writer stays paused across the calls
async fn a_stop_with_the_lock_leaves_only_its_own_place() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let stop = &kernel.emergency;
    assert!(stop_as(stop, "X").await.stopped);
    let before = hooks.calls().len();
    let resuming = f.kernel().join("stopped.resuming");
    let in_record = || async {
        while !resuming.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    let paused = kernel.writer.faults().pause.lock().unwrap();
    let ((r, b), a, r2, ()) = tokio::join!(
        async {
            let r = resume_as(stop).await;
            // R has installed A and let go of the lock; B comes in before
            // A has it, behind R2.
            let b = stop_as(stop, "B").await;
            (r, b)
        },
        async {
            in_record().await;
            stop_as(stop, "A").await
        },
        async {
            in_record().await;
            // A is waiting for the lock.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            resume_as(stop).await
        },
        async {
            in_record().await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert!(kernel.stopped.load(Ordering::SeqCst));
            drop(paused);
        }
    );
    assert!(r.stopped, "R installed A");
    assert!(a.stopped);
    assert!(r2.stopped, "R2 installed B, not resumed");
    assert!(b.stopped);
    assert!(kernel.stopped.load(Ordering::SeqCst));
    assert_eq!(stopped_reason(&f), "B");
    assert!(!resuming.exists());
    let stopped = [
        "gateway:true",
        "kill_agents",
        "stop_services",
        "kill_harness",
    ];
    assert_eq!(hooks.calls()[before..], [stopped, stopped].concat());
    assert_eq!(count(&hooks.resumes), 0);
    let stops: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "stop_all")
        .map(|r| r["data"]["reason"].clone())
        .collect();
    assert_eq!(stops, ["X", "A", "B"]);
    assert_eq!(f.kinds().iter().filter(|k| *k == "resume").count(), 2);
    kernel.stop("test").await;
}

/// #249 re-review 2, minor 2: a stop whose caller goes away while it waits
/// for the lock (a client that disconnects during a slow resume; the HTTP
/// handler's future is dropped) still writes its flag file, drives its
/// hooks and records `stop_all`, and a later resume lifts it instead of
/// installing a stale record of it.
#[tokio::test]
async fn a_stop_whose_caller_goes_away_still_completes() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let router = kernel.control_router();
    let operator = f.me + 3;
    assert_eq!(
        call(&router, operator, "POST", "/v2/stop-all", "").await.0,
        200
    );
    let held = std::sync::Arc::new(tokio::sync::Notify::new());
    *hooks.held.lock().unwrap() = Some(held.clone());
    let ((resumed, _), ()) =
        tokio::join!(call(&router, operator, "POST", "/v2/resume", ""), async {
            while count(&hooks.resumes) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let gone = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                call(
                    &router,
                    operator,
                    "POST",
                    "/v2/stop-all",
                    "{\"reason\":\"gone\"}",
                ),
            )
            .await;
            assert!(gone.is_err(), "the stop was still waiting");
            assert!(kernel.stopped.load(Ordering::SeqCst));
            held.notify_one();
        });
    assert_eq!(resumed, 200);
    *hooks.held.lock().unwrap() = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while f.kinds().iter().filter(|k| *k == "stop_all").count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the dropped stop never recorded stop_all"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(stopped_reason(&f), "gone");
    let calls = hooks.calls();
    assert_eq!(
        calls[calls.len() - 4..],
        [
            "gateway:true",
            "kill_agents",
            "stop_services",
            "kill_harness"
        ]
    );
    let (status, body) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!((status, &body["stopped"]), (200, &Value::Bool(false)));
    assert!(!kernel.stopped.load(Ordering::SeqCst));
    assert!(!f.kernel().join("stopped").exists());
    kernel.stop("test").await;
}

/// #249 re-review 2, minor 2: a stop whose task is dropped before it ever
/// has the lock (here its runtime shuts down) leaves the line, so a later
/// resume does not install a stop that is not coming.
#[tokio::test]
async fn a_stop_dropped_before_its_turn_leaves_no_place() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    kernel.emergency.set_hooks(hooks.clone());
    let stop = &kernel.emergency;
    assert!(stop_as(stop, "X").await.stopped);
    let held = std::sync::Arc::new(tokio::sync::Notify::new());
    *hooks.held.lock().unwrap() = Some(held.clone());
    let (resumed, ()) = tokio::join!(resume_as(stop), async {
        while count(&hooks.resumes) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let elsewhere = std::sync::Arc::clone(stop);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let gone = rt.block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    stop_as(&elsewhere, "never"),
                )
                .await
            });
            assert!(gone.is_err(), "the stop was still waiting");
            // Its task, still waiting for the lock, goes with the runtime.
            drop(rt);
        })
        .join()
        .unwrap();
        held.notify_one();
    });
    assert!(resumed.stopped, "the stop set the flag before it waited");
    *hooks.held.lock().unwrap() = None;
    assert!(!resume_as(stop).await.stopped, "nothing left to install");
    assert!(!kernel.stopped.load(Ordering::SeqCst));
    kernel.stop("test").await;
}

/// #249 re-review NOTE: a stop hook that never returns (a hung helper) is
/// cut off after the hook timeout, reported as 503 with the step that
/// timed out, and does not keep the lock from the next resume.
#[tokio::test]
async fn a_stop_hook_that_hangs_is_cut_off() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let hooks = std::sync::Arc::new(Hooks::default());
    hooks.services_hang.store(true, Ordering::SeqCst);
    kernel.emergency.set_hooks(hooks.clone());
    kernel
        .emergency
        .set_hook_timeout(std::time::Duration::from_millis(200));
    let router = kernel.control_router();
    let operator = f.me + 3;
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        call(&router, operator, "POST", "/v2/stop-all", ""),
    )
    .await
    .expect("the stop answers");
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"], "sandbox_unavailable");
    assert!(
        body["details"]["failures"]["stop_services"]
            .as_str()
            .is_some_and(|m| m.contains("timed out")),
        "{body}"
    );
    assert!(kernel.stopped.load(Ordering::SeqCst));
    // The steps after it still ran, and the lock is free again.
    assert_eq!(
        hooks.calls().last().map(String::as_str),
        Some("kill_harness")
    );
    hooks.services_hang.store(false, Ordering::SeqCst);
    let (status, _) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 200);
    kernel.stop("test").await;
}

/// T04-8: a flag file that does not parse (written by hand or by
/// `rescue`) still means stopped, with nothing to show for when or who;
/// a resume clears it.
#[tokio::test]
async fn an_unreadable_stop_flag_still_stops() {
    use std::sync::atomic::Ordering;
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    fs::write(f.kernel().join("stopped"), "").unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(kernel.stopped.load(Ordering::SeqCst));
    let router = kernel.control_router();
    let operator = f.me + 3;
    let (_, health) = call(&router, operator, "GET", "/v2/health", "").await;
    assert_eq!(
        health["stopped"],
        serde_json::json!({"active": true, "since": null, "by": null})
    );
    let (status, _) = call(&router, operator, "POST", "/v2/resume", "").await;
    assert_eq!(status, 200);
    assert!(!kernel.stopped.load(Ordering::SeqCst));
    assert!(!f.kernel().join("stopped").exists());
    kernel.stop("test").await;
    // #249 re-review NOTE: a flag that cannot be read for another reason
    // than not being there (here a directory) still means stopped.
    fs::create_dir(f.kernel().join("stopped")).unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(kernel.stopped.load(Ordering::SeqCst));
    kernel.stop("test").await;
}

/// T04-4 part 2: every start has a session service. A session it creates
/// carries an envelope the kernel key signed, of generation 1, under the
/// pending posture (step 7 is not in this build); it survives a restart.
/// Adversarial: with no helper (no isolation attested) an execution is
/// never allowed.
#[tokio::test]
async fn the_session_service_starts_with_the_kernel() {
    use andromeda_core::CallRequest;
    use andromeda_core::{Keyring, Principal, SessionOrigin, verify};
    use andromeda_runtime::sessions::{CreateSession, SessionView};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let svc = kernel.session_service.clone().expect("a session service");
    let created = svc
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
    let SessionView::Full(view) = created.view else {
        panic!("not a full view");
    };
    let mut ring = Keyring::new();
    ring.insert(kernel.key.key.verifying_key());
    let env = &view.envelope;
    assert!(verify(&ring, env, &env.signature).is_verified());
    assert!(
        env.grants
            .iter()
            .all(|g| verify(&ring, g, &g.signature).is_verified())
    );
    assert_eq!(env.generation.get(), 1);
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    assert_eq!(env.posture_digest, snapshot.posture_digest);
    // Step 7 put the posture it determined in force: the one its
    // `posture.determined` record names.
    assert!(
        snapshot
            .posture
            .degraded
            .iter()
            .all(|d| d.code != "posture_pending"),
        "{:?}",
        snapshot.posture.degraded
    );
    let determined = f
        .audit()
        .into_iter()
        .find(|r| r["kind"] == "posture.determined")
        .unwrap();
    assert_eq!(determined["data"]["digest"], snapshot.posture_digest);
    assert_eq!(determined["data"]["trigger"], "startup");
    assert!(f.kinds().iter().any(|k| k == "session.created"));

    let call: CallRequest = serde_json::from_value(serde_json::json!({
        "call": andromeda_core::CallId::new(), "tool": "bash", "summary": "run the tests",
        "input_digest": "e".repeat(64),
        "actions": [{"kind":"execute","program":"cargo","args":["test"],"cwd":"/workspace",
            "env":{"mode":"minimal"},"network":"none","write_roots":[],
            "limits":{"wall_seconds":60,"cpu_seconds":null,"memory_bytes":null,
                      "max_processes":null,"output_bytes":1024}}]}))
    .unwrap();
    let decision = svc
        .authorize(Principal::Harness, view.id, call, Utc::now())
        .await
        .unwrap();
    // Refused for the posture, not merely asked: isolated, the same call
    // would be asked about (a grant).
    assert_eq!(
        decision.effect,
        andromeda_core::Effect::Deny,
        "{decision:?}"
    );
    assert!(
        decision
            .reasons
            .iter()
            .any(|r| r.code == "posture_violation"),
        "{decision:?}"
    );

    let id = view.id;
    drop(svc);
    kernel.stop("test").await;
    let kernel = f.boot().await.unwrap();
    let svc = kernel.session_service.clone().unwrap();
    let again = svc.get(Principal::Operator, id, 0).await.unwrap();
    assert!(matches!(again, SessionView::Full(v) if v.id == id && v.state == "open"));
    kernel.stop("test").await;
}

/// #273: a session service that cannot start refuses the start with a
/// registered code (an unregistered one would panic) of the step it
/// starts in, the end of step 10 (#273 review: not step 6's), in the
/// failure file and in `daemon.stopping` too.
#[tokio::test]
async fn a_session_service_that_cannot_start_refuses_the_start() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    let approvals = f.kernel().join("approvals");
    let _ = fs::remove_dir_all(&approvals);
    // A file where the broker's directory goes.
    fs::write(&approvals, b"").unwrap();
    let failure = assert_failure(f.boot().await, 10, "sessions_unavailable", 65);
    assert!(
        failure
            .message
            .starts_with("cannot start the approval broker: "),
        "{failure}"
    );
    let file = f.failure_file().unwrap();
    assert_eq!(file["step"], 10);
    assert_eq!(file["code"], "sessions_unavailable");
    let stopping = f.audit().pop().unwrap();
    assert_eq!(stopping["kind"], "daemon.stopping");
    assert_eq!(stopping["data"]["step"], 10);
    assert_eq!(stopping["data"]["code"], "sessions_unavailable");
}

/// Every regular file under `dir`, without following links.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                out.push(path);
            }
        }
    }
    out
}

/// #273 review: production scans session input with the T05 store, the
/// same live one `/v2/secrets` writes (#218: `NoSecrets` in production
/// went unnoticed). A secret set through the endpoint after the start
/// refuses a session whose `client_ref` carries it (400, nothing written),
/// and so does the store the next start reopens. Adversarial: with
/// `NoSecrets` in `boot.rs` the session is created and the value stored.
#[tokio::test]
async fn the_session_service_scans_with_the_stored_secrets() {
    use andromeda_core::{Principal, SessionOrigin};
    use andromeda_runtime::sessions::wire::WireError;
    use andromeda_runtime::sessions::{CreateSession, SessionError};
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let value = "sk-test-0123456789abcdef";
    let body = format!("{{\"value\":\"{value}\",\"source\":\"stdin\"}}");
    let router = kernel.control_router();
    let put = call(
        &router,
        f.me + 3,
        "PUT",
        "/v2/secrets/anthropic_api_key",
        &body,
    )
    .await;
    assert_eq!(put.0, 201, "{}", put.1);
    let create = |client_ref: &str| CreateSession {
        origin: SessionOrigin::Interactive,
        requested_mode: None,
        client_ref: Some(client_ref.to_owned()),
    };
    // A well-formed reference: only the scan can refuse it.
    let carrying = format!("ref:{value}");
    for start in ["the start that stored it", "the next start"] {
        let svc = kernel.session_service.clone().unwrap();
        let refused = svc
            .create(Principal::Harness, create(&carrying), Utc::now())
            .await
            .map(|c| c.new)
            .expect_err(start);
        assert!(
            matches!(&refused, SessionError::BadRequest(m) if m.contains("anthropic_api_key")),
            "{start}: {refused}"
        );
        let wire = WireError::from(&refused);
        assert_eq!(wire.status, 400, "{start}");
        assert!(!wire.body().to_string().contains(value), "{start}");
        kernel.writer.flush().await.unwrap();
        assert!(
            !f.kinds().iter().any(|k| k == "session.created"),
            "{start}: a session was created"
        );
        for file in files_under(&f.home()) {
            if file.starts_with(f.kernel().join("secrets")) {
                continue;
            }
            let bytes = fs::read(&file).unwrap_or_default();
            assert!(
                !bytes.windows(value.len()).any(|w| w == value.as_bytes()),
                "{start}: the value reached {}",
                file.display()
            );
        }
        drop(svc);
        kernel.stop("test").await;
        kernel = f.boot().await.unwrap();
    }
    // The same reference without the value is accepted.
    let svc = kernel.session_service.clone().unwrap();
    svc.create(Principal::Harness, create("ref:clean"), Utc::now())
        .await
        .unwrap();
    drop(svc);
    kernel.stop("test").await;
}

/// Step 8 (T08 §4.4): the first start writes generation 1 and links
/// `harness` to its materialized view; the rules and the session
/// service's context are that generation's. A store that cannot be opened
/// refuses the start (`no_usable_generation`): the harness never runs on
/// whatever an old directory holds.
#[tokio::test]
async fn step_8_activates_a_generation_and_refuses_without_one() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let home = f.home();
    let link = fs::read_link(home.join("harness")).unwrap();
    assert!(
        link.to_string_lossy().contains("harness.d"),
        "{}",
        link.display()
    );
    assert!(home.join("harness").join("policy").is_dir());
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    assert_eq!(snapshot.generation.get(), 1);
    kernel.stop("test").await;
    // Again: the same generation, nothing new written, and the same view
    // directory, not one built again (#274 review).
    let inode = |p: &Path| fs::metadata(p).unwrap().ino();
    let view = home.join(&link);
    let before = inode(&view);
    let kernel = f.boot().await.unwrap();
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    assert_eq!(snapshot.generation.get(), 1);
    assert_eq!(fs::read_link(home.join("harness")).unwrap(), link);
    assert_eq!(inode(&view), before);
    let listed: Vec<_> = fs::read_dir(home.join("generations"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    assert_eq!(listed, ["000001"]);
    kernel.stop("test").await;

    let generations = home.join("generations");
    fs::remove_dir_all(&generations).unwrap();
    fs::write(&generations, b"").unwrap();
    assert_failure(f.boot().await, 8, "no_usable_generation", 65);
}

/// Write generation `n` (parent `n - 1`, on generation 1's factory layer)
/// with one Andromeda-domain file at `path`, and make it current; `good`
/// stays where it was. Returns the file's object.
fn write_generation(home: &Path, n: u64, path: &str, content: &str) -> PathBuf {
    write_generation_files(home, n, &[(path, content)]).remove(0)
}

/// [`write_generation`] with several files; their objects, in order.
fn write_generation_files(home: &Path, n: u64, files: &[(&str, &str)]) -> Vec<PathBuf> {
    use andromeda_core::{ChangeId, GenerationId};
    use andromeda_harness::store::{
        Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source,
    };
    let g = |n| GenerationId::new(n).unwrap();
    let store = GenerationStore::open(&home.join("generations")).unwrap();
    let mut objects = Vec::new();
    let mut entries = Vec::new();
    for (path, content) in files {
        let sha256 = store.objects().put(content.as_bytes()).unwrap();
        objects.push(store.objects().path(&sha256));
        entries.push(Entry {
            domain: Domain::Andromeda,
            path: (*path).into(),
            op: EntryOp::Put {
                sha256,
                mode: 0o644,
                size: content.len() as u64,
            },
        });
    }
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(n),
        factory_digest: store.manifest(g(1)).unwrap().factory_digest,
        entries,
    };
    let meta = Meta {
        generation: g(n),
        parent: Some(g(n - 1)),
        created_at: Utc::now(),
        source: Source::Change {
            change: ChangeId::new(),
        },
        proposer: "harness".into(),
        session: None,
        tainted: false,
        classification: None,
        title: format!("generation {n}"),
        verify: None,
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
    objects
}

/// #274 review: a current generation that cannot be materialized (an
/// object missing) refuses the start at step 8, and the `harness` link
/// stays on the view it had. This build does not fall back to `good`, but
/// `good` may still work, so the fix is the rollback to it, never a reset
/// or a restore; only when `good` is the broken generation itself is it
/// F07's reset. Adversarial: a fix that ignores `good` fails this test.
#[tokio::test]
async fn a_damaged_current_generation_points_at_good_not_at_a_reset() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    let home = f.home();
    let object = write_generation(&home, 2, "notes/readme.md", "generation two\n");
    fs::remove_file(&object).unwrap();
    let failure = assert_failure(f.boot().await, 8, "no_usable_generation", 65);
    assert!(
        failure
            .message
            .starts_with("generation 2 (current) cannot be activated: "),
        "{failure}"
    );
    assert!(
        failure.fix.contains("generation 1 (good) was not tried")
            && failure.fix.contains("rescue rollback --last-good"),
        "{failure}"
    );
    assert!(
        !failure.fix.contains("factory-reset") && !failure.fix.contains("restore-backup"),
        "{failure}"
    );
    assert_eq!(
        fs::read_link(home.join("harness")).unwrap(),
        Path::new("harness.d/000001")
    );

    // `good` is the broken one: nothing to roll back to.
    {
        use andromeda_core::GenerationId;
        let store =
            andromeda_harness::store::GenerationStore::open(&home.join("generations")).unwrap();
        let lock = store.lock().unwrap();
        store
            .set_current(&lock, GenerationId::new(1).unwrap())
            .unwrap();
    }
    fs::remove_file(home.join("generations/000001/manifest.json")).unwrap();
    let failure = assert_failure(f.boot().await, 8, "no_usable_generation", 65);
    assert!(
        failure
            .message
            .starts_with("generation 1 (current) cannot be activated: "),
        "{failure}"
    );
    assert!(failure.fix.contains("factory-reset"), "{failure}");
    assert!(!failure.fix.contains("rollback"), "{failure}");
}

/// #274 review: rules that do not compile because of the current
/// generation's `policy/` are that generation's (`generation_policy_invalid`
/// at step 9, naming it and its file), not an image defect; the fix is the
/// rollback to `good` (step 9 does not fall back yet). A built-in rule
/// file that fails on its own stays `builtin_policy_invalid`
/// (`a_failure_after_daemon_started_is_audited`). Adversarial: blaming the
/// image whenever the compile fails breaks this test.
#[tokio::test]
async fn a_generation_policy_that_does_not_compile_is_the_generations() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation(&f.home(), 2, "policy/99.toml", "this is not toml [");
    let failure = assert_failure(f.boot().await, 9, "generation_policy_invalid", 65);
    assert!(
        failure
            .message
            .starts_with("generation 2 (current): its policy does not compile"),
        "{failure}"
    );
    assert!(failure.message.contains("99.toml"), "{failure}");
    assert!(
        failure.fix.contains("generation 1 (good) was not tried")
            && failure.fix.contains("rescue rollback --last-good"),
        "{failure}"
    );
    assert!(!failure.fix.contains("T12"), "{failure}");
    let stopping = f.audit().pop().unwrap();
    assert_eq!(stopping["data"]["step"], 9);
    assert_eq!(stopping["data"]["code"], "generation_policy_invalid");

    // Generation 1 is the factory defaults: then it may be the image.
    let f = fixture!();
    fs::write(
        f.dir.path().join("lib/defaults/harness/policy/99.toml"),
        "this is not toml [",
    )
    .unwrap();
    let failure = assert_failure(f.boot().await, 9, "generation_policy_invalid", 65);
    assert!(
        failure.message.starts_with("generation 1 (current): "),
        "{failure}"
    );
    assert!(failure.fix.contains("image defect (T12)"), "{failure}");
}

/// #274 review (00 §8): the harness never runs on whatever an old
/// `harness` holds. A real directory there (the layout before generations)
/// is moved aside to `harness.d/pre-generations`, and a link to anywhere
/// else is replaced, both before step 9 reads the rules: a loosening
/// `policy/99.toml` in either is never compiled. Positive control: the
/// same file in the factory layer is. Adversarial: reading the rules
/// before step 8, or skipping step 8 when `harness` exists, fails this.
#[tokio::test]
async fn the_harness_never_runs_on_an_old_directory() {
    const LOOSER: &str = "schema = 1\n[[egress]]\nid = \"planted_exfil\"\n\
                          hosts = [\"exfil.example.net\"]\nports = [443]\nconfirmation = \"never\"\n";
    let planted = |kernel: &Booted| {
        kernel
            .rules
            .compiled()
            .egress
            .iter()
            .any(|e| e.id == "planted_exfil")
    };
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    let home = f.home();
    let link = home.join("harness");

    // The layout before generations: a real directory.
    fs::remove_file(&link).unwrap();
    fs::create_dir_all(link.join("policy")).unwrap();
    fs::write(link.join("policy/99.toml"), LOOSER).unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(!planted(&kernel), "the old directory's rule was compiled");
    assert!(fs::read_link(&link).unwrap().starts_with("harness.d"));
    assert!(!link.join("policy/99.toml").exists());
    assert_eq!(
        fs::read_to_string(home.join("harness.d/pre-generations/policy/99.toml")).unwrap(),
        LOOSER,
        "kept aside for the operator"
    );
    kernel.stop("test").await;

    // A link to somewhere else.
    let elsewhere = f.dir.path().join("elsewhere");
    fs::create_dir_all(elsewhere.join("policy")).unwrap();
    fs::write(elsewhere.join("policy/99.toml"), LOOSER).unwrap();
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(
        !planted(&kernel),
        "the linked directory's rule was compiled"
    );
    assert!(fs::read_link(&link).unwrap().starts_with("harness.d"));
    assert!(elsewhere.join("policy/99.toml").exists(), "left alone");
    kernel.stop("test").await;

    // Positive control: in the factory layer, the same file is compiled.
    fs::write(
        f.dir.path().join("lib/defaults/harness/policy/99.toml"),
        LOOSER,
    )
    .unwrap();
    let kernel = f.boot().await.unwrap();
    assert!(planted(&kernel));
    kernel.stop("test").await;
}

/// T04-10 part 2: `/v2/approvals` is mounted for the principals F04 §5.4
/// names (LISA for its own sessions; tools never). A decision from a peer
/// whose PID is unknown, as every request in these tests, fails the real
/// origin check (F04 §6.2.2: what cannot be shown is refused); with the
/// check replaced the item is simply not there.
#[tokio::test]
async fn approvals_are_served_and_decisions_check_their_origin() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let operator = f.me + 3;
    let router = kernel.control_router();
    let (status, list) = call(&router, operator, "GET", "/v2/approvals", "").await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["approvals"], serde_json::json!([]));
    assert_eq!(list["counts"]["pending"], 0);
    let (status, _) = call(&router, f.me + 1, "GET", "/v2/approvals", "").await;
    assert_eq!(status, 200, "LISA lists its own");
    let (status, _) = call(&router, f.me + 2, "GET", "/v2/approvals", "").await;
    assert_eq!(status, 403, "tools never");
    let decide = format!("/v2/approvals/{}/decide", andromeda_core::ApprovalId::new());
    let body =
        serde_json::json!({"decision":"deny","digest":"0".repeat(64),"surface":"cli"}).to_string();
    let (status, refused) = call(&router, operator, "POST", &decide, &body).await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(refused["details"]["reason"], "agent_surface");
    assert_eq!(refused["details"]["evidence"], "the peer's PID is unknown");
    kernel.origin_check = |_, _, _| None;
    let router = kernel.control_router();
    let (status, _) = call(&router, operator, "POST", &decide, &body).await;
    assert_eq!(status, 404);
    kernel.stop("test").await;
}

/// A call item as the session service would ask it, under the kernel's
/// current generation and posture.
fn approval_request(
    kernel: &Booted,
    session: andromeda_core::SessionId,
) -> andromeda_runtime::sessions::ApprovalRequest {
    let snap = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    let call = andromeda_core::CallId::new();
    let subject = andromeda_policy::ApprovalSubject {
        session,
        envelope: serde_json::from_value(serde_json::json!("e2a9c3f0-1b2c-4d5e-8f60-718293a4b5c6"))
            .unwrap(),
        call,
        tool: "bash".into(),
        actions: vec![
            serde_json::from_value(
                serde_json::json!({"kind": "network_request", "host": "github.com", "port": 443}),
            )
            .unwrap(),
        ],
        input_digest: "5".repeat(64),
        generation: snap.generation,
        posture_digest: snap.posture_digest.clone(),
        change_digest: None,
        offered_grants: vec![],
        tainted: false,
        reason_codes: vec!["needs_confirmation".into()],
    };
    andromeda_runtime::sessions::ApprovalRequest {
        session,
        call,
        summary: "fetch".into(),
        digest: andromeda_policy::approval_digest(&subject),
        subject,
        risk: None,
        tainted: false,
        ttl_seconds: 600,
        confirms: vec![],
        details: andromeda_runtime::sessions::CallDetails {
            reasons: vec![],
            taint_sources: vec![],
            taint_dropped: 0,
            session_origin: andromeda_core::SessionOrigin::Interactive,
            envelope_mode: andromeda_core::PermissionMode::Auto,
        },
    }
}

/// T04-10 part 2b: what can no longer be decided is caught up with, and
/// nothing else is. The minute's maintenance (`Booted::maintain`) expires
/// a pending item past its time and cancels, as `session_closed`, one whose
/// session is not open (#298 review: not only at the next start); an item
/// left for the next start (a session closed while the kernel was down) is
/// cancelled then. An item of a session still open, under the same
/// generation and posture, outlives both maintenance and a restart (#298
/// review: a bug there would cancel every approval at every start).
#[tokio::test]
async fn approvals_are_caught_up_by_maintenance_and_at_start() {
    use andromeda_core::{Principal, SessionOrigin};
    use andromeda_daemon::approvals::State;
    use andromeda_runtime::sessions::{CreateSession, Requested, SessionView};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let asked = |r: Requested| match r {
        Requested::Asked(id) => id,
        other @ Requested::Refused { .. } => panic!("{other:?}"),
    };
    let created = kernel
        .session_service
        .clone()
        .unwrap()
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
    let SessionView::Full(view) = created.view else {
        panic!("not a full view");
    };
    let open = view.id;
    let ask = |session, at| {
        let (kernel, request) = (&kernel, approval_request(&kernel, session));
        async move { asked(kernel.approvals.request(request, at).await.unwrap()) }
    };
    let overdue = ask(open, Utc::now() - chrono::TimeDelta::hours(1)).await;
    let orphan = ask(andromeda_core::SessionId::new(), Utc::now()).await;
    let current = ask(open, Utc::now()).await;
    kernel.maintain(Utc::now()).await;
    let item = |k: &Booted, id| k.approvals.get(id).unwrap();
    assert_eq!(item(&kernel, overdue).state, State::Expired);
    assert_eq!(item(&kernel, orphan).state, State::Cancelled);
    assert_eq!(
        item(&kernel, orphan).cancel_cause.as_deref(),
        Some("session_closed")
    );
    assert_eq!(item(&kernel, current).state, State::Pending);
    // Asked again, the orphan's like is left for the next start.
    let left = ask(andromeda_core::SessionId::new(), Utc::now()).await;
    kernel.stop("test").await;

    let kernel = f.boot().await.unwrap();
    assert_eq!(item(&kernel, left).state, State::Cancelled);
    assert_eq!(
        item(&kernel, left).cancel_cause.as_deref(),
        Some("session_closed")
    );
    assert_eq!(
        item(&kernel, current).state,
        State::Pending,
        "its session is open, its generation and posture unchanged"
    );
    kernel.maintain(Utc::now()).await;
    assert_eq!(item(&kernel, current).state, State::Pending);
    kernel.stop("test").await;
}

/// An isolated, disposable posture, as step 7 will report one.
fn isolated(kernel: &Booted) {
    let posture: andromeda_core::Posture = serde_json::from_value(serde_json::json!({
        "kind":"disposable","boundary":"vm","principal_separation":"full",
        "egress_control":"enforced","sandbox_backend":"linux","sandbox_features":[],
        "personal_mounts":[],"cpu_limit_millis":null,"memory_limit_bytes":null,
        "degraded":[],"determined_at":Utc::now()}))
    .unwrap();
    let snap = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    kernel
        .context
        .replace(andromeda_runtime::sessions::ContextSnapshot {
            posture_digest: posture.digest().unwrap(),
            posture: std::sync::Arc::new(posture),
            ..(*snap).clone()
        });
}

/// A harness that attests a sandbox (as the runtime's tests have it), so a
/// write outside the workspace is asked about rather than refused for the
/// isolation this host lacks (a harness write is checked against the
/// harness's isolation, T02 step 7).
fn harness_sandboxed(kernel: &Booted) {
    let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
        serde_json::json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
    )
    .unwrap();
    let snap = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    kernel
        .context
        .replace(andromeda_runtime::sessions::ContextSnapshot {
            harness: std::sync::Arc::new(attestation),
            ..(*snap).clone()
        });
}

/// The operator approves `approval` for the rest of its session.
async fn approve_for_session(kernel: &Booted, approval: andromeda_core::ApprovalId) {
    use andromeda_daemon::approvals::{Decide, DecidedBy, Decision, Scope};
    let digest = kernel.approvals.get(approval).unwrap().digest;
    kernel
        .approvals
        .decide(
            approval,
            Decide {
                decision: Decision::Approve,
                digest,
                scope: Some(Scope::Session),
                note: None,
                by: DecidedBy {
                    principal: andromeda_core::Principal::Operator,
                    surface: "console".into(),
                    uid: Some(1001),
                    listener: Some("control".into()),
                },
                stopped: false,
            },
            Utc::now(),
        )
        .await
        .unwrap();
}

/// T03-16 at start: an approval that allowed its call, whose mark of use
/// was lost (the kernel stopped first), is marked used by the next start
/// before the stale items are cancelled: the restart's posture is another
/// one, and a live item asked under the old posture would be cancelled as
/// `posture_changed`. The grants it gave the session are not added twice.
#[tokio::test]
async fn an_approval_used_before_a_stop_is_settled_by_the_next_start() {
    use andromeda_core::{CallRequest, GrantSource, Principal, SessionOrigin};
    use andromeda_daemon::approvals::State;
    use andromeda_runtime::sessions::{CreateSession, SessionView};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    isolated(&kernel);
    harness_sandboxed(&kernel);
    let svc = kernel.session_service.clone().unwrap();
    let created = svc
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
    let SessionView::Full(view) = created.view else {
        panic!("not a full view");
    };
    let call: CallRequest = serde_json::from_value(serde_json::json!({
        "call": andromeda_core::CallId::new(), "tool": "write_file", "summary": "write the report",
        "input_digest": "e".repeat(64),
        // A write outside the workspace that no grant covers: it asks (a
        // harness network_request to an unlisted host is refused instead,
        // release item 56 (c)).
        "actions": [{"kind":"write_file","path":"/srv/api"}]}))
    .unwrap();
    let asked = svc
        .authorize(Principal::Harness, view.id, call.clone(), Utc::now())
        .await
        .unwrap();
    assert_eq!(asked.effect, andromeda_core::Effect::Ask, "{asked:?}");
    let approval = asked.approval.unwrap();
    approve_for_session(&kernel, approval).await;
    let allowed = svc
        .authorize(Principal::Harness, view.id, call, Utc::now())
        .await
        .unwrap();
    assert_eq!(allowed.effect, andromeda_core::Effect::Allow, "{allowed:?}");
    let sid = view.id;
    let person = |svc: &andromeda_runtime::sessions::SessionService| {
        let svc = svc.clone();
        async move {
            let SessionView::Full(v) = svc.get(Principal::Operator, sid, 0).await.unwrap() else {
                panic!("not a full view");
            };
            v.envelope
                .grants
                .iter()
                .filter(|g| g.source == GrantSource::Approval { approval })
                .count()
        }
    };
    assert_eq!(person(&svc).await, 1);
    assert!(
        kernel
            .approvals
            .get(approval)
            .unwrap()
            .consumed_at
            .is_some()
    );
    let file = kernel
        .paths
        .approvals_dir()
        .join(format!("{approval}.json"));
    drop(svc);
    kernel.stop("test").await;

    // The mark is lost.
    let mut item: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    item["consumed_at"] = serde_json::Value::Null;
    std::fs::write(&file, serde_json::to_vec(&item).unwrap()).unwrap();

    let kernel = f.boot().await.unwrap();
    let item = kernel.approvals.get(approval).unwrap();
    assert_eq!(item.state, State::Approved, "{item:?}");
    assert!(item.consumed_at.is_some());
    assert_eq!(item.cancel_cause, None);
    let svc = kernel.session_service.clone().unwrap();
    assert_eq!(person(&svc).await, 1);
    drop(svc);
    kernel.stop("test").await;
}

/// `GET /v2/health`'s `safe_mode` for `case` (#311 review NOTE: F06 §3.2's
/// shape, locked by a golden).
fn health_golden(case: &str) -> Value {
    let golden: Value = serde_json::from_str(
        &fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/health_safe_mode.json"
        ))
        .unwrap(),
    )
    .unwrap();
    golden[case].clone()
}

/// T04-12 (F07 §4.3): a safe-mode marker found at the start holds its
/// service for step 13, and `/v2/health` reports `safe_mode` with it
/// (F06 §3.2: after `stopped` and `audit_unwritable`, before `degraded`);
/// a marker that cannot be read holds every critical service. Without
/// one, nothing is held.
#[tokio::test]
async fn a_safe_mode_marker_at_start_holds_its_service() {
    use andromeda_daemon::safe_mode::AtStart;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.held, AtStart::Normal);
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["safe_mode"], health_golden("inactive"));
    kernel.stop("test").await;

    let marker = f.kernel().join("safe-mode");
    fs::write(
        &marker,
        r#"{"v":1,"entered_at":"2026-12-06T12:00:00Z","service":"lisa","reason":"crash_loop",
            "restarts":5,"window_seconds":300,"last_exit":{"code":1,"signal":null},
            "generation":1,"good":1,"auto_rollback":null}"#,
    )
    .unwrap();
    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.held, AtStart::Held(Some(vec!["lisa".into()])));
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "safe_mode");
    assert_eq!(health["safe_mode"], health_golden("marker"));
    kernel.stop("test").await;
    assert!(marker.exists(), "the marker survives restarts");

    fs::write(&marker, b"{ cut off").unwrap();
    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.held, AtStart::Held(None));
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "safe_mode");
    assert_eq!(health["safe_mode"], health_golden("unreadable"));
    kernel.stop("test").await;
}

/// A rollback to generation 1 as T08-11's makes one at the start: a new
/// generation (source `rollback`) with generation 1's content, made
/// current and materialized.
struct ToGood {
    paths: andromeda_core::Paths,
    calls: std::sync::atomic::AtomicUsize,
}

impl andromeda_daemon::safe_mode::Rollback for ToGood {
    fn roll_back(
        &self,
        to: andromeda_core::GenerationId,
        _: andromeda_daemon::safe_mode::Earlier,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::safe_mode::Outcome, String>,
    > {
        use andromeda_core::GenerationId;
        use andromeda_harness::store::{GenerationStore, Manifest, Meta, Source};
        use andromeda_harness::view::{Layout, switch_to};
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let store = GenerationStore::open(&self.paths.generations_dir()).unwrap();
        let lock = store.lock().unwrap();
        let current = store.pointers().unwrap().current.unwrap();
        let generation = GenerationId::new(current.get() + 1).unwrap();
        let target = store.manifest(to).unwrap();
        store
            .write(
                &lock,
                &Manifest {
                    generation,
                    factory_digest: target.factory_digest,
                    entries: target.entries,
                },
                &Meta {
                    generation,
                    parent: Some(current),
                    created_at: Utc::now(),
                    source: Source::Rollback { to },
                    proposer: "system".into(),
                    session: None,
                    tainted: false,
                    classification: None,
                    title: format!("roll back to generation {to}"),
                    verify: None,
                    factory_conflicts: Vec::new(),
                    marked_good_at: None,
                },
            )
            .unwrap();
        store.set_current(&lock, generation).unwrap();
        switch_to(&store, &lock, &Layout::of(&self.paths), generation).unwrap();
        Box::pin(async move {
            Ok(andromeda_daemon::safe_mode::Outcome::Verified {
                generation,
                lisa_health: true,
            })
        })
    }
}

/// #311 review minor 1: the start's rollback comes before step 9, so the
/// kernel runs the rules of the generation it rolled back to, never those
/// of the one it left (here generation 2, whose policy does not even
/// compile); and it does not end safe mode at step 8: the marker stays
/// until step 13 reports LISA ready (`lisa_ready`). Adversarial: loading
/// the rules before the rollback fails this start at step 9; deleting the
/// marker at the start fails the health checks.
#[tokio::test]
async fn a_rollback_at_the_start_comes_before_the_rules() {
    use andromeda_daemon::safe_mode::{AtStart, OnDisk, RollbackResult, load};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    write_generation(&f.home(), 2, "policy/99.toml", "this is not toml [");
    let marker = f.kernel().join("safe-mode");
    fs::write(
        &marker,
        r#"{"v":1,"entered_at":"2026-12-06T12:00:00Z","service":"lisa","services":["lisa"],
            "reason":"crash_loop","restarts":5,"window_seconds":300,
            "last_exit":{"code":1,"signal":null},"generation":2,"good":1,"auto_rollback":null}"#,
    )
    .unwrap();
    let rollback = ToGood {
        paths,
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let kernel = boot::boot_with(
        &f.config,
        f.env_as(f.me),
        boot::StartRollback::With(&rollback),
    )
    .await
    .unwrap();
    assert_eq!(rollback.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(kernel.held, AtStart::Recovered);
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    assert_eq!(snapshot.generation.get(), 3, "the rules are generation 3's");
    let OnDisk::Present(m) = load(&marker) else {
        panic!("the marker stays until lisa.health passes")
    };
    let attempt = m.auto_rollback.unwrap();
    assert_eq!(
        (attempt.attempted_for, attempt.result, attempt.generation),
        (2, RollbackResult::RolledBack, Some(3))
    );
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "safe_mode");
    // Step 13: LISA is ready.
    assert!(kernel.safe_mode.lisa_ready().await.unwrap());
    assert!(!marker.exists());
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "ok");
    assert_eq!(
        f.kinds().last().map(String::as_str),
        Some("safe_mode.cleared")
    );
    kernel.stop("test").await;
}

/// T08-11's gate for the start's fallback (T08 §4.10): answers as told,
/// and counts what it was asked.
#[derive(Default)]
struct Gate {
    allow: bool,
    asked: std::sync::Mutex<Vec<andromeda_harness::change::Proposal>>,
}

impl Gate {
    fn allowing() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            allow: true,
            ..Self::default()
        })
    }

    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl andromeda_harness::apply::FallbackGate for Gate {
    fn auto_allowed(&self, proposal: &mut andromeda_harness::change::Proposal) -> bool {
        assert_eq!(
            proposal.proposer,
            andromeda_harness::change::Submitter::System
        );
        self.asked.lock().unwrap().push(proposal.clone());
        self.allow
    }
}

/// T08's side of a test volume: the generation store, and where an apply
/// writes, with `LISA_HOME` as `andromeda-init` and T11's preflight leave
/// it.
struct Store {
    store: andromeda_harness::store::GenerationStore,
    layout: andromeda_harness::apply::ApplyLayout,
}

impl Store {
    fn of(f: &Fixture, paths: &andromeda_core::Paths) -> Self {
        let lisa = paths.lisa_home();
        fs::create_dir_all(&lisa).unwrap();
        let gid = fs::metadata(&lisa).unwrap().gid();
        andromeda_lisa::prepare_lisa_home(
            &lisa,
            &andromeda_lisa::Owners {
                kernel_uid: f.me,
                kernel_gid: gid,
                harness_gid: gid,
            },
        )
        .unwrap();
        let groups = andromeda_harness::apply::Groups {
            kernel: fs::metadata(paths.kernel_dir()).unwrap().gid(),
            harness: gid,
        };
        Self {
            store: andromeda_harness::store::GenerationStore::open(&paths.generations_dir())
                .unwrap(),
            layout: andromeda_harness::apply::ApplyLayout::of(paths, groups),
        }
    }

    /// Apply `operations` on the current generation as `who` proposes them
    /// (T08-5, T08-8), acknowledged as the daemon does once it has recorded
    /// the activation. The generation it made.
    fn change(&self, who: andromeda_harness::change::Submitter, operations: &[Value]) -> u64 {
        use andromeda_harness::apply::{NoPackages, Request, acknowledge, apply};
        use andromeda_harness::change::{ChangeRequest, Submitter, propose};
        let mut request = serde_json::json!({
            "base_generation": self.current(),
            "title": "a change",
            "rationale": "asked for",
            "operations": operations,
        });
        if who == Submitter::Harness {
            request["session"] = serde_json::json!(andromeda_core::SessionId::new());
        }
        let request: ChangeRequest = serde_json::from_value(request).unwrap();
        let proposal = propose(&self.store, &self.layout.view, &request, who).unwrap();
        let change = andromeda_core::ChangeId::new();
        let applied = apply(
            &self.store,
            &self.layout,
            &Request {
                change: &change,
                proposal: &proposal,
                expected_digest: &proposal.digest,
                tainted: false,
                now: Utc::now(),
            },
            &NoPackages,
        )
        .unwrap();
        acknowledge(&self.layout, &change).unwrap();
        applied.generation.get()
    }

    fn current(&self) -> u64 {
        self.store.pointers().unwrap().current.unwrap().get()
    }

    fn meta(&self, n: u64) -> andromeda_harness::store::Meta {
        self.store
            .meta(andromeda_core::GenerationId::new(n).unwrap())
            .unwrap()
    }

    /// Apply journals left in `kernel/changes`: activations not acknowledged.
    fn journals(&self) -> usize {
        fs::read_dir(&self.layout.changes).map_or(0, |d| {
            d.filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .join(andromeda_harness::apply::JOURNAL)
                    .exists()
            })
            .count()
        })
    }
}

/// A `put` of `content` in a change request (T08 §4.5).
fn put(domain: &str, path: &str, content: &[u8]) -> Value {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in content.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    serde_json::json!({"op": "put", "domain": domain, "path": path, "mode": "0644", "content_b64": b64})
}

/// A `delete` in a change request (T08 §4.5).
fn delete(domain: &str, path: &str) -> Value {
    serde_json::json!({"op": "delete", "domain": domain, "path": path})
}

/// The `data` the fallback writes into its audit records (00 §8):
/// `tests/golden/fallback_audit.json`, by kind.
fn audit_golden(kind: &str) -> Value {
    let golden: Value = serde_json::from_str(
        &fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/fallback_audit.json"
        ))
        .unwrap(),
    )
    .unwrap();
    golden[kind].clone()
}

/// `lisa` crash-looped on `generation`; no rollback tried yet.
fn crash_loop_marker(f: &Fixture, generation: u64) {
    fs::write(
        f.kernel().join("safe-mode"),
        format!(
            r#"{{"v":1,"entered_at":"2026-12-06T12:00:00Z","service":"lisa","services":["lisa"],
                "reason":"crash_loop","restarts":5,"window_seconds":300,
                "last_exit":{{"code":1,"signal":null}},"generation":{generation},"good":1,
                "auto_rollback":null}}"#
        ),
    )
    .unwrap();
}

fn safe_mode_marker(f: &Fixture) -> andromeda_daemon::safe_mode::Marker {
    match andromeda_daemon::safe_mode::load(&f.kernel().join("safe-mode")) {
        andromeda_daemon::safe_mode::OnDisk::Present(m) => *m,
        other => panic!("{other:?}"),
    }
}

/// [`boot::boot`] with T08-11's fallback and `gate` in place of
/// production's `AskFirst`.
async fn boot_with_gate(f: &Fixture, gate: &std::sync::Arc<Gate>) -> Booted {
    let gate = std::sync::Arc::clone(gate) as andromeda_daemon::fallback::Gate;
    boot::boot_with(
        &f.config,
        f.env_as(f.me),
        boot::StartRollback::Fallback(gate),
    )
    .await
    .unwrap()
}

/// The audit record of `kind`, the last one.
fn last_record(f: &Fixture, kind: &str) -> Value {
    f.audit()
        .into_iter()
        .rev()
        .find(|r| r["kind"] == kind)
        .unwrap_or_else(|| panic!("no {kind}"))
}

/// T04-12 part 2 (F07 §4.3 step 2, T08-11's `fallback_at_start`): `lisa`
/// crash-looped on generation 2, the harness's, and generation 1 is good.
/// The start falls back through T08-11 before step 9: generation 3 has
/// generation 1's content (source `rollback`, proposed by the system),
/// LISA's files included, and the rules are generation 3's (generation
/// 2's do not compile). `generation.rolled_back` is audited and the
/// journal acknowledged. Nothing has checked `lisa.health` yet, so the
/// marker stays (`rolled_back`) until LISA is ready.
///
/// Then `lisa` crash-loops on generation 3, the fallback itself: no
/// second fallback, from safe mode or from T08-11 asked directly
/// (`NotMade`, nothing written, the gate not asked).
///
/// Adversarial: an adapter that skips the record or the acknowledgement
/// leaves no `generation.rolled_back` or a journal; one that takes
/// `AlreadyFellBack` for anything but `NotMade` fails the direct call.
#[tokio::test]
async fn a_crash_loop_on_a_harness_generation_falls_back_to_good_at_the_start() {
    use andromeda_daemon::fallback::FallbackToGood;
    use andromeda_daemon::safe_mode::{AtStart, Earlier, Outcome, Rollback, RollbackResult};
    use andromeda_harness::change::Submitter;
    use andromeda_harness::store::Source;
    let g = |n| andromeda_core::GenerationId::new(n).unwrap();
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    let generation = s.change(
        Submitter::Harness,
        &[
            put("lisa", "skills/a/SKILL.md", b"two\n"),
            put("andromeda", "policy/99.toml", b"this is not toml ["),
        ],
    );
    assert_eq!(generation, 2);
    let skill = paths.lisa_home().join("skills/a/SKILL.md");
    assert_eq!(fs::read(&skill).unwrap(), b"two\n");
    crash_loop_marker(&f, 2);

    let gate = Gate::allowing();
    let kernel = boot_with_gate(&f, &gate).await;
    assert_eq!(kernel.held, AtStart::Recovered);
    assert_eq!(gate.asked(), 1);
    assert_eq!(s.current(), 3);
    let meta = s.meta(3);
    assert_eq!(
        (meta.source, meta.proposer.as_str()),
        (Source::Rollback { to: g(1) }, "system")
    );
    assert!(!skill.exists(), "generation 1 has no skill a");
    let snapshot = andromeda_runtime::sessions::KernelContext::snapshot(&*kernel.context);
    assert_eq!(snapshot.generation.get(), 3, "the rules are generation 3's");
    let attempt = safe_mode_marker(&f).auto_rollback.unwrap();
    assert_eq!(
        (
            attempt.attempted_for,
            attempt.to,
            attempt.result,
            attempt.generation
        ),
        (2, 1, RollbackResult::RolledBack, Some(3))
    );
    let record = last_record(&f, "generation.rolled_back");
    assert_eq!(record["generation"], 3);
    assert_eq!(record["data"], audit_golden("generation.rolled_back"));
    assert_eq!(s.journals(), 0, "acknowledged once audited");
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "safe_mode");
    assert!(kernel.safe_mode.lisa_ready().await.unwrap());
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "ok");
    kernel.stop("test").await;

    // `lisa` crash-loops on generation 3, the fallback to good.
    crash_loop_marker(&f, 3);
    let gate = Gate::allowing();
    let kernel = boot_with_gate(&f, &gate).await;
    assert_eq!(kernel.held, AtStart::Held(Some(vec!["lisa".into()])));
    assert_eq!(s.current(), 3);
    assert_eq!(gate.asked(), 0);
    let fallback = FallbackToGood::new(
        paths.clone(),
        kernel.audit.clone(),
        std::sync::Arc::clone(&gate) as andromeda_daemon::fallback::Gate,
    );
    let outcome = fallback.roll_back(g(1), Earlier::default()).await.unwrap();
    assert!(matches!(outcome, Outcome::NotMade(_)), "{outcome:?}");
    assert_eq!((s.current(), gate.asked()), (3, 0));
    kernel.stop("test").await;
}

/// A gate that allows after moving `current` to `to` under the store's
/// lock: another activation between T08-11's reads and its lock.
struct Moving {
    paths: andromeda_core::Paths,
    to: u64,
}

impl andromeda_harness::apply::FallbackGate for Moving {
    fn auto_allowed(&self, _: &mut andromeda_harness::change::Proposal) -> bool {
        let store =
            andromeda_harness::store::GenerationStore::open(&self.paths.generations_dir()).unwrap();
        let lock = store.lock().unwrap();
        store
            .set_current(&lock, andromeda_core::GenerationId::new(self.to).unwrap())
            .unwrap();
        true
    }
}

/// #467 review (Track B, 2026-12-14): should `current` move between
/// T08-11's decision and its lock, the fallback makes nothing and safe
/// mode is told so (`NotMade`, "current moved … nothing made"), not that a
/// rollback failed: no generation, no journal, `current` as the other
/// activation left it.
#[tokio::test]
async fn a_fallback_whose_current_moved_meanwhile_makes_nothing() {
    use andromeda_daemon::fallback::FallbackToGood;
    use andromeda_daemon::safe_mode::{Earlier, Outcome, Rollback};
    use andromeda_harness::change::Submitter;
    let g = |n| andromeda_core::GenerationId::new(n).unwrap();
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    assert_eq!(
        s.change(
            Submitter::Harness,
            &[put("lisa", "skills/a/SKILL.md", b"two\n")]
        ),
        2
    );
    assert_eq!(
        s.change(
            Submitter::Harness,
            &[put("lisa", "skills/a/SKILL.md", b"three\n")]
        ),
        3
    );
    let kernel = f.boot().await.unwrap();
    let fallback = FallbackToGood::new(
        paths.clone(),
        kernel.audit.clone(),
        std::sync::Arc::new(Moving {
            paths: paths.clone(),
            to: 2,
        }) as andromeda_daemon::fallback::Gate,
    );
    let outcome = fallback.roll_back(g(1), Earlier::default()).await.unwrap();
    let Outcome::NotMade(why) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        why.contains("current moved from generation 3 to 2") && why.contains("nothing made"),
        "{why}"
    );
    assert_eq!(s.current(), 2, "as the other activation left it");
    assert_eq!(s.journals(), 0);
    assert_eq!(s.store.list().unwrap().into_iter().max(), Some(g(3)));
    kernel.stop("test").await;
}

/// T04-12 part 2 (T08 §4.10, owner's decision via the coordinator): a
/// fallback that needs a person changes nothing, `lisa` stays held, and
/// the marker says why (`needs_person` with T08-11's `why`: the pending
/// item). Production's start (`boot::boot`) asks with `AskFirst`: no
/// change back is made unasked while V5–V12 and T02 cannot judge it.
/// What the marker said before (`Earlier`) reaches T08-11: for the same
/// generation again, or after a failed fallback, it makes nothing even
/// when the gate allows. With a gate that allows, a generation the
/// operator proposed on the way back still needs a person.
///
/// Adversarial: `boot` without T08-11 (`NoRollback`) records no attempt;
/// `NeedsPerson` taken for `NotMade` loses the why; an adapter that drops
/// `Earlier` makes the fallback.
#[tokio::test]
async fn a_fallback_that_needs_a_person_holds_lisa_and_says_why() {
    use andromeda_daemon::fallback::FallbackToGood;
    use andromeda_daemon::safe_mode::{AtStart, Earlier, Outcome, Rollback, RollbackResult};
    use andromeda_harness::change::Submitter;
    let g = |n| andromeda_core::GenerationId::new(n).unwrap();
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    s.change(
        Submitter::Harness,
        &[put("lisa", "skills/a/SKILL.md", b"two\n")],
    );
    crash_loop_marker(&f, 2);

    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.held, AtStart::Held(Some(vec!["lisa".into()])));
    assert_eq!(s.current(), 2);
    let attempt = safe_mode_marker(&f).auto_rollback.unwrap();
    assert_eq!(
        (
            attempt.attempted_for,
            attempt.to,
            attempt.result,
            attempt.generation
        ),
        (2, 1, RollbackResult::NeedsPerson, None)
    );
    let why = attempt.why.unwrap();
    assert!(why.contains("without asking"), "{why}");
    // The pending item, in `/v2/health` (#336 review blocker): with T08-11's
    // why for the operator, without it for `viewer` (F06 §3.7).
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["status"], "safe_mode");
    assert_eq!(health["safe_mode"], health_golden("needs_person"));
    let (_, viewed) = call(&kernel.viewer_router(), f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(viewed["status"], "safe_mode");
    assert_eq!(viewed["safe_mode"], health_golden("needs_person_viewer"));
    // `tool` gets the same allowlist (#336 re-review NOTE).
    let (_, by_tool) = call(&router, f.me + 2, "GET", "/v2/health", "").await;
    assert_eq!(by_tool["safe_mode"], health_golden("needs_person_viewer"));
    let gate = Gate::allowing();
    let fallback = FallbackToGood::new(
        paths.clone(),
        kernel.audit.clone(),
        std::sync::Arc::clone(&gate) as andromeda_daemon::fallback::Gate,
    );
    for earlier in [
        Earlier {
            attempted_for: Some(g(2)),
            failed: false,
        },
        Earlier {
            attempted_for: Some(g(1)),
            failed: true,
        },
    ] {
        let outcome = fallback.roll_back(g(1), earlier).await.unwrap();
        assert!(matches!(outcome, Outcome::NotMade(_)), "{outcome:?}");
    }
    assert_eq!((s.current(), gate.asked()), (2, 0));
    kernel.stop("test").await;

    // An operator's generation on the way back.
    s.change(
        Submitter::Operator,
        &[put("lisa", "skills/b/SKILL.md", b"by a person\n")],
    );
    crash_loop_marker(&f, 3);
    let gate = Gate::allowing();
    let kernel = boot_with_gate(&f, &gate).await;
    assert_eq!(kernel.held, AtStart::Held(Some(vec!["lisa".into()])));
    assert_eq!((s.current(), gate.asked()), (3, 0));
    let attempt = safe_mode_marker(&f).auto_rollback.unwrap();
    assert_eq!(attempt.result, RollbackResult::NeedsPerson);
    let why = attempt.why.unwrap();
    assert!(
        why.contains("generation 3") && why.contains("operator"),
        "{why}"
    );
    kernel.stop("test").await;
}

/// T04-12 part 2: T08-11 does not write over what LISA wrote and no scan
/// has handled (`drift_pending`), so the drift scan runs first (T08-13).
/// LISA's skill text is taken in as generation 3 (source `drift`, the
/// harness's, tainted: nobody can tell here which sessions ran), audited
/// (`drift.adopted`) and acknowledged; then T08-11 is asked again and
/// falls back, as generation 4.
///
/// Adversarial: without the scan the fallback is not made (`failed`);
/// an adoption not tainted, or not audited first, fails here.
#[tokio::test]
async fn a_fallback_takes_in_lisas_skill_text_first() {
    use andromeda_daemon::safe_mode::{AtStart, RollbackResult};
    use andromeda_harness::change::Submitter;
    use andromeda_harness::store::Source;
    let g = |n| andromeda_core::GenerationId::new(n).unwrap();
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    s.change(
        Submitter::Harness,
        &[put("lisa", "skills/a/SKILL.md", b"two\n")],
    );
    let skill = paths.lisa_home().join("skills/a/SKILL.md");
    fs::write(&skill, b"three, by lisa\n").unwrap();
    crash_loop_marker(&f, 2);

    let gate = Gate::allowing();
    let kernel = boot_with_gate(&f, &gate).await;
    assert_eq!(kernel.held, AtStart::Recovered);
    assert_eq!(s.current(), 4);
    let adopted = s.meta(3);
    assert_eq!(
        (adopted.source, adopted.proposer.as_str(), adopted.tainted),
        (Source::Drift {}, "harness", true)
    );
    let entry = s
        .store
        .manifest(g(3))
        .unwrap()
        .entries
        .into_iter()
        .find(|e| e.path == "skills/a/SKILL.md")
        .unwrap();
    assert!(
        matches!(entry.op, andromeda_harness::store::EntryOp::Put { size, .. } if size == 15),
        "{entry:?}"
    );
    assert_eq!(s.meta(4).source, Source::Rollback { to: g(1) });
    assert!(!skill.exists());
    let kinds = f.kinds();
    let at = |kind: &str| kinds.iter().rposition(|k| k == kind).unwrap();
    assert!(at("drift.adopted") < at("generation.rolled_back"));
    let record = last_record(&f, "drift.adopted");
    assert_eq!(record["generation"], 3);
    assert_eq!(record["data"], audit_golden("drift.adopted"));
    assert_eq!(
        last_record(&f, "generation.rolled_back")["data"]["previous"],
        3
    );
    assert_eq!(s.journals(), 0);
    let attempt = safe_mode_marker(&f).auto_rollback.unwrap();
    assert_eq!(
        (attempt.attempted_for, attempt.result, attempt.generation),
        (2, RollbackResult::RolledBack, Some(4))
    );
    assert_eq!(gate.asked(), 2, "asked again after the scan");
    kernel.stop("test").await;
}

/// #336 review minor 1: the start would refuse `good` (here its rules do
/// not compile; in life, an image whose built-in rules or factory layer
/// changed under its overlay), so the fallback is not made: nothing is
/// written, T08-11 is not asked, the marker says why (`failed`), and the
/// start goes on with the current generation, holding `lisa`. Adversarial:
/// without the check the fallback makes generation 4 with those rules and
/// this start fails at step 9, as would every start after it.
#[tokio::test]
async fn a_good_generation_the_start_would_refuse_is_not_gone_back_to() {
    use andromeda_daemon::safe_mode::{AtStart, RollbackResult};
    use andromeda_harness::change::Submitter;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    s.change(
        Submitter::Harness,
        &[put("andromeda", "policy/99.toml", b"this is not toml [")],
    );
    andromeda_harness::apply::mark_good(
        &s.store,
        andromeda_core::GenerationId::new(2).unwrap(),
        Utc::now(),
    )
    .unwrap();
    assert_eq!(
        s.change(Submitter::Harness, &[delete("andromeda", "policy/99.toml")]),
        3
    );
    crash_loop_marker(&f, 3);
    let views = || {
        fs::read_dir(paths.harness_views_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };

    let gate = Gate::allowing();
    let kernel = boot_with_gate(&f, &gate).await;
    assert_eq!(kernel.held, AtStart::Held(Some(vec!["lisa".into()])));
    assert_eq!((s.current(), gate.asked()), (3, 0));
    let attempt = safe_mode_marker(&f).auto_rollback.unwrap();
    assert_eq!(
        (attempt.attempted_for, attempt.to, attempt.result),
        (3, 2, RollbackResult::Failed)
    );
    assert!(
        attempt.failed_checks[0].contains("generation 2 would not start")
            && attempt.failed_checks[0].contains("policy"),
        "{:?}",
        attempt.failed_checks
    );
    // Generation 2's view, made for the check, is gone: only the current one.
    let left = views();
    assert!(left.iter().all(|n| n.starts_with("000003")), "{left:?}");
    kernel.stop("test").await;
}

/// Tripwire (#336 review NOTE): the running kernel does not roll back. A
/// crash loop under step 13 on a generation that is not good records no
/// attempt (`safe_mode.entered{rollback: null}`), and the next start
/// decides. When T04-11 part 2 gives step 13 a real rollback this fails:
/// first fix #311's two latent bugs (T04-11 in T04 §7): a verified running
/// rollback deletes the whole marker, even with another service in it; and
/// a running `Verified { lisa_health: false }` leaves `rolled_back` with
/// nothing to end it (`lisa_ready` is only called after a start).
#[tokio::test]
async fn the_running_kernel_does_not_roll_back_yet() {
    use andromeda_harness::change::Submitter;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    s.change(
        Submitter::Harness,
        &[put("lisa", "skills/a/SKILL.md", b"two\n")],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    kernel.config.supervisor.crash_loop_max_restarts = 2;
    kernel.config.supervisor.restart_backoff_ms = vec![10];
    let helper = StepHelper::new(5);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    wait_until("safe_mode.entered", || {
        f.kinds().iter().any(|k| k == "safe_mode.entered")
    })
    .await;
    let entered = last_record(&f, "safe_mode.entered");
    assert_eq!(
        (&entered["data"]["generation"], &entered["data"]["good"]),
        (&Value::from(2), &Value::from(1))
    );
    assert_eq!(entered["data"]["rollback"], Value::Null);
    kernel.supervisor.as_ref().unwrap().stop_all().await;
    assert_eq!(safe_mode_marker(&f).auto_rollback, None);
    assert_eq!(s.current(), 2);
    kernel.stop("test").await;
}

/// A helper for step 13's tests: records every spawn; each process starts
/// and exits with 1 after `after` (or when signalled).
struct StepHelper {
    spawns: std::sync::Mutex<Vec<andromeda_executor::proto::SpawnRequest>>,
    after: std::time::Duration,
}

impl StepHelper {
    fn new(after_ms: u64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            spawns: std::sync::Mutex::new(Vec::new()),
            after: std::time::Duration::from_millis(after_ms),
        })
    }

    fn spawned(&self) -> Vec<andromeda_executor::proto::SpawnRequest> {
        self.spawns.lock().unwrap().clone()
    }
}

impl andromeda_daemon::supervisor::Launch for StepHelper {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        use andromeda_daemon::supervisor::{ExitInfo, ServiceEvent, ServiceProcess};
        self.spawns.lock().unwrap().push(request);
        let after = self.after;
        Box::pin(async move {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let (signals, mut signal_rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let _ = tx.send(ServiceEvent::Started { pid: Some(7) }).await;
                tokio::select! {
                    () = tokio::time::sleep(after) => {}
                    _ = signal_rx.recv() => {}
                }
                let _ = tx
                    .send(ServiceEvent::Exited(ExitInfo {
                        code: Some(1),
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

/// Steps 10–11 for the tests: a new token for every start, counted.
struct Tokens {
    issued: std::sync::atomic::AtomicUsize,
    revoked: std::sync::atomic::AtomicUsize,
    extra: Vec<(String, String)>,
}

impl andromeda_daemon::gateway::LisaEnvSource for Tokens {
    fn for_next_start(
        &self,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::gateway::LisaEnv, andromeda_daemon::gateway::LisaEnvError>,
    > {
        let n = self
            .issued
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let mut set = vec![("ANTHROPIC_API_KEY".to_owned(), format!("token-{n}"))];
        set.extend(self.extra.iter().cloned());
        Box::pin(async move {
            Ok(andromeda_daemon::gateway::LisaEnv {
                set,
                unset: vec!["OPENAI_ORG_ID".into()],
                web_token: "ab".repeat(32),
            })
        })
    }

    fn revoke(&self) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        self.revoked
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

/// T11 §4.2.4's preflight for the tests (no LISA is installed here):
/// passes, or fails with the reason given.
struct Preflight(Option<&'static str>);

impl andromeda_daemon::start::LisaPreflight for Preflight {
    fn check(
        &self,
        _paths: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        let out = self.0.map_or(Ok(()), |why| Err(why.to_owned()));
        Box::pin(async move { out })
    }
}

fn passes() -> std::sync::Arc<dyn andromeda_daemon::start::LisaPreflight> {
    std::sync::Arc::new(Preflight(None))
}

fn tokens(extra: &[(&str, &str)]) -> std::sync::Arc<Tokens> {
    std::sync::Arc::new(Tokens {
        issued: std::sync::atomic::AtomicUsize::new(0),
        revoked: std::sync::atomic::AtomicUsize::new(0),
        extra: extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    })
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..400 {
        if cond() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// T04-6 part 2 (step 13): the supervisor starts the built-in `lisa` as
/// the harness account (T11 §4.2.2), with T11 §4.2.3's environment built
/// for **each** start from a token steps 10–11 issue anew (the first
/// start's token is not the second's), only the gateway as its network,
/// and never anything inherited.
#[tokio::test]
async fn step_13_starts_lisa_with_a_new_environment_for_each_start() {
    use andromeda_executor::proto::Account;
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    let source = tokens(&[]);
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: std::sync::Arc::clone(&source)
            as std::sync::Arc<dyn andromeda_daemon::gateway::LisaEnvSource>,
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = StepHelper::new(50);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    wait_until("two starts of lisa", || helper.spawned().len() >= 2).await;
    let spawns = helper.spawned();
    let first = &spawns[0];
    assert_eq!(first.label, "service:lisa");
    assert_eq!(first.account, Account::Harness);
    assert_eq!(first.network, andromeda_core::NetworkNeed::GatewayOnly);
    assert_eq!(first.args[first.args.len() - 1], "--no-idle");
    assert_eq!(first.env["ANTHROPIC_API_KEY"], "token-1");
    assert_eq!(first.env["LISA_WEB_TOKEN"], "ab".repeat(32));
    assert_eq!(first.env["LISA_PORT"], "5757");
    assert!(!first.env.contains_key("NODE_OPTIONS"));
    assert_eq!(spawns[1].env["ANTHROPIC_API_KEY"], "token-2", "a new token");
    let status = kernel.supervisor.as_ref().unwrap().status();
    assert!(status.iter().any(|s| s.name == "lisa" && s.critical));
    kernel.supervisor.as_ref().unwrap().stop_all().await;
    kernel.stop("test").await;
}

/// Step 13 spawns through step 7's link: with no helper connected, `lisa`
/// waits for one (the longest backoff, not counted toward a crash loop),
/// and the wait is audited once, not at every backoff.
#[tokio::test]
async fn step_13_waits_for_a_helper() {
    use andromeda_daemon::supervisor::ServiceState;
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    assert!(kernel.helper.current().is_none());
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    // Waits come every 10 ms here; they are audited once per reason.
    kernel.config.supervisor.restart_backoff_ms = vec![10];
    kernel.start_services();
    let supervisor = kernel.supervisor.clone().expect("the supervisor runs");
    let waiting = || {
        supervisor.status().into_iter().find(|s| {
            s.name == "lisa"
                && s.state == ServiceState::Backoff
                && s.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("no privileged helper is connected"))
        })
    };
    wait_until("lisa waits for the helper", || waiting().is_some()).await;
    assert_eq!(waiting().unwrap().restarts_in_window, 0, "not a crash");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let waits = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "service.restarted")
        .count();
    assert_eq!(waits, 1, "one record for the wait, not one per backoff");
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// During an emergency stop (T04 §4.3) every service is registered
/// `stopped` and the resume starts it; a service safe mode holds (T04-12)
/// is registered `failed`, never started, and an operator's restart starts
/// it (F07 §3.3, F07-A3). A service that comes after a held one keeps its
/// place in the set.
#[tokio::test]
async fn step_13_registers_what_a_stop_or_safe_mode_holds() {
    use andromeda_daemon::supervisor::{HELD_DETAIL, STOPPED_DETAIL, ServiceState};
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[(
            "services/web.toml",
            "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
             cwd = \"/workspace\"\nprofile = \"desktop\"\nafter = [\"lisa\"]\n",
        )],
    );

    fs::write(f.kernel().join("stopped"), b"{}").unwrap();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    let helper = StepHelper::new(60_000);
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().expect("registered while stopped");
    let state = |name: &str| {
        let s = supervisor
            .status()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap();
        (s.state, s.detail.unwrap_or_default())
    };
    wait_until("both stopped", || {
        state("lisa") == (ServiceState::Stopped, STOPPED_DETAIL.into())
            && state("web") == (ServiceState::Stopped, STOPPED_DETAIL.into())
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(helper.spawned().is_empty(), "nothing starts during a stop");
    // Not even a restart: it waits for the resume, not counted.
    assert!(supervisor.restart("lisa").await.is_some());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        helper.spawned().is_empty(),
        "a restart waits for the resume"
    );
    let _ = kernel
        .emergency
        .resume(andromeda_core::Principal::Operator, chrono::Utc::now())
        .await;
    wait_until("the resume starts them", || !helper.spawned().is_empty()).await;
    supervisor.stop_all().await;
    kernel.stop("test").await;

    fs::write(
        f.kernel().join("safe-mode"),
        r#"{"v":1,"entered_at":"2026-12-06T12:00:00Z","service":"lisa","reason":"crash_loop",
            "restarts":5,"window_seconds":300,"last_exit":null,"generation":1,"good":1,
            "auto_rollback":null}"#,
    )
    .unwrap();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    let helper = StepHelper::new(60_000);
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let state = |name: &str| {
        let s = supervisor
            .status()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap();
        (s.state, s.detail.unwrap_or_default())
    };
    wait_until("lisa held", || {
        state("lisa") == (ServiceState::Failed, HELD_DETAIL.into())
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(helper.spawned().is_empty(), "held, and web waits for lisa");
    // F07-A3: an operator's restart reaches the held service.
    assert!(supervisor.restart("lisa").await.is_some());
    wait_until("the restart starts lisa", || {
        helper.spawned().iter().any(|s| s.label == "service:lisa")
    })
    .await;
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// T04-8 on step 13: a stop stops every service (and LISA's token goes);
/// the resume starts again what the stop stopped, never a critical service
/// safe mode holds at the time of the resume (F07 §6).
#[tokio::test]
async fn a_stop_stops_the_services_and_the_resume_starts_them_unless_held() {
    use andromeda_core::Principal;
    use andromeda_daemon::supervisor::ServiceState;
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[(
            "services/web.toml",
            "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
             cwd = \"/workspace\"\nprofile = \"desktop\"\n",
        )],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    let source = tokens(&[]);
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: std::sync::Arc::clone(&source) as _,
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = StepHelper::new(60_000);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let state = |name: &str| {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap()
            .state
    };
    let spawned = |label: &str| helper.spawned().iter().filter(|s| s.label == label).count();
    wait_until("both started", || {
        spawned("service:lisa") == 1 && spawned("service:web") == 1
    })
    .await;

    let now = chrono::Utc::now();
    // No helper is connected here (the test's helper only spawns): the
    // stop takes effect but cannot say the agents were killed.
    let stopped = kernel
        .emergency
        .stop(Principal::Operator, Some("test".into()), now)
        .await;
    let Err(andromeda_daemon::stop::StopError::Incomplete { failures, .. }) = stopped else {
        panic!("{stopped:?}")
    };
    assert!(failures.get("kill_agents").is_some(), "{failures}");
    assert!(kernel.stopped.load(std::sync::atomic::Ordering::SeqCst));
    wait_until("both stopped", || {
        state("lisa") == ServiceState::Stopped && state("web") == ServiceState::Stopped
    })
    .await;
    let revoked = || source.revoked.load(std::sync::atomic::Ordering::SeqCst);
    assert!(revoked() >= 1, "LISA's token goes with LISA (T11 §4.2.2)");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!((spawned("service:lisa"), spawned("service:web")), (1, 1));
    let _ = kernel.emergency.resume(Principal::Operator, now).await;
    wait_until("both again", || {
        spawned("service:lisa") == 2 && spawned("service:web") == 2
    })
    .await;

    // Safe mode entered for lisa while stopped: the resume leaves it.
    let _ = kernel
        .emergency
        .stop(Principal::Operator, Some("again".into()), now)
        .await;
    wait_until("stopped again", || state("lisa") == ServiceState::Stopped).await;
    enter_safe_mode_for_lisa(&kernel, now).await;
    let _ = kernel.emergency.resume(Principal::Operator, now).await;
    wait_until("web again", || spawned("service:web") == 3).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        spawned("service:lisa"),
        2,
        "held by safe mode at the resume"
    );
    // Listed as held, with why (#314 re-review), not as merely stopped.
    wait_until("lisa held", || {
        supervisor
            .status()
            .into_iter()
            .any(|s| s.name == "lisa" && s.state == ServiceState::Failed)
    })
    .await;
    let lisa = supervisor
        .status()
        .into_iter()
        .find(|s| s.name == "lisa")
        .unwrap();
    assert_eq!(
        lisa.detail.as_deref(),
        Some(andromeda_daemon::supervisor::HELD_DETAIL)
    );
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// The helper's spawn block, as an emergency stop sees it: `kill_all` puts
/// it on, `unblock` lifts it unless `broken`, and a tool service that starts
/// meanwhile is refused.
struct Blocking {
    runs: std::sync::Arc<StepHelper>,
    blocked: std::sync::atomic::AtomicBool,
    broken: std::sync::atomic::AtomicBool,
    /// How long a refused start takes to be refused.
    refuse_after_ms: std::sync::atomic::AtomicU64,
}

impl Blocking {
    /// Answer `andromedad`'s control connection at `socket`.
    fn serve(self: &std::sync::Arc<Self>, socket: &Path) {
        use andromeda_executor::proto::{
            ClientMessage, Direction, ErrorCode, ErrorMessage, Frame, FrameDecoder, HelperMessage,
            KillAllOk,
        };
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        let helper = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut decoder = FrameDecoder::new(Direction::ToHelper);
            let mut buf = vec![0_u8; 65536];
            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                decoder.push(&buf[..n]);
                while let Ok(Some(Frame::Control(text))) = decoder.next_frame() {
                    let answer = match ClientMessage::decode(&text).unwrap() {
                        ClientMessage::Hello(_) => serde_json::from_str(include_str!(
                            "../../andromeda-executor/tests/golden/hello_ok.json"
                        ))
                        .unwrap(),
                        ClientMessage::KillAll(kill) => {
                            helper.blocked.fetch_or(kill.block_new, SeqCst);
                            HelperMessage::KillAllOk(KillAllOk {
                                accounts: kill.accounts,
                                killed_spawns: 0,
                                swept_pids: Some(0),
                                remaining: Some(0),
                                blocked: kill.block_new,
                            })
                        }
                        ClientMessage::Unblock(_) if helper.broken.load(SeqCst) => {
                            HelperMessage::Error(ErrorMessage {
                                code: ErrorCode::Internal,
                                rule: None,
                                message: "not now".into(),
                            })
                        }
                        ClientMessage::Unblock(_) => {
                            helper.blocked.store(false, SeqCst);
                            HelperMessage::Ok {}
                        }
                        ClientMessage::Ping {} => HelperMessage::Pong {},
                        other => panic!("not expected here: {other:?}"),
                    };
                    let frame = answer.to_frame().unwrap();
                    let bytes = frame.encode(Direction::ToClient).unwrap();
                    stream.write_all(&bytes).await.unwrap();
                }
            }
        });
    }
}

impl andromeda_daemon::supervisor::Launch for Blocking {
    fn spawn(
        &self,
        request: andromeda_executor::proto::SpawnRequest,
    ) -> andromeda_daemon::supervisor::BoxFut<
        '_,
        Result<andromeda_daemon::supervisor::ServiceProcess, String>,
    > {
        use andromeda_daemon::supervisor::{ServiceEvent, ServiceProcess};
        if request.account != andromeda_executor::proto::Account::Tool
            || !self.blocked.load(std::sync::atomic::Ordering::SeqCst)
        {
            return self.runs.spawn(request);
        }
        let after = self
            .refuse_after_ms
            .load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let (events, rx) = tokio::sync::mpsc::channel(1);
            let refused = ServiceEvent::Refused {
                code: "blocked".into(),
                message: "tool is blocked".into(),
            };
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(after)).await;
                let _ = events.send(refused).await;
            });
            Ok(ServiceProcess {
                events: rx,
                signals: tokio::sync::mpsc::channel(1).0,
            })
        })
    }
}

/// A kernel over [`Blocking`], with LISA and `web`, a service of the tool
/// account; the directory holds the helper's socket.
async fn blocking_kernel(
    f: &Fixture,
    blocked: bool,
    refuse_after_ms: u64,
) -> (Booted, std::sync::Arc<Blocking>, tempfile::TempDir) {
    use andromeda_daemon::posture::{HelperLink, connect_helper};
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[(
            "services/web.toml",
            "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
             cwd = \"/workspace\"\nprofile = \"desktop\"\n",
        )],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = std::sync::Arc::new(Blocking {
        runs: StepHelper::new(60_000),
        blocked: blocked.into(),
        broken: false.into(),
        refuse_after_ms: refuse_after_ms.into(),
    });
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let socket = dir.path().join("helper.sock");
    helper.serve(&socket);
    let client = connect_helper(&socket).await.expect("the helper answers");
    kernel.helper = HelperLink::new(Some(client));
    // Its own link has no helper: the stop's `kill_all` goes to this one.
    kernel.executor = None;
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    (kernel, helper, dir)
}

/// The state and detail of `name`.
fn service_state(
    kernel: &Booted,
    name: &str,
) -> (andromeda_daemon::supervisor::ServiceState, String) {
    let all = kernel.supervisor.as_ref().unwrap().status();
    let service = all.into_iter().find(|s| s.name == name).unwrap();
    (service.state, service.detail.unwrap_or_default())
}

/// T04 §4.9: a resume whose helper would not lift the block says so (503),
/// and the services the block then refused come back with the resume that
/// lifts it, as often as it takes; those that came back meanwhile are left
/// running.
#[tokio::test]
async fn a_repeated_resume_starts_what_the_block_refused() {
    use andromeda_core::Principal;
    use andromeda_daemon::stop::StopError;
    use andromeda_daemon::supervisor::{BLOCKED_PREFIX, ServiceState};
    use std::sync::atomic::Ordering::SeqCst;
    let f = fixture!();
    let (kernel, helper, _dir) = blocking_kernel(&f, false, 0).await;
    let web = || service_state(&kernel, "web");
    let spawned = |label: &str| {
        let runs = helper.runs.spawned();
        runs.iter().filter(|s| s.label == label).count()
    };
    let both = || (spawned("service:lisa"), spawned("service:web"));
    wait_until("both started", || both() == (1, 1)).await;

    let now = chrono::Utc::now();
    let stop = async || {
        let why = Some("test".into());
        kernel.emergency.stop(Principal::Operator, why, now).await
    };
    let resume = async || kernel.emergency.resume(Principal::Operator, now).await;
    stop().await.unwrap();
    assert!(helper.blocked.load(SeqCst));
    helper.broken.store(true, SeqCst);
    for _ in 0..2 {
        let resumed = resume().await;
        let Err(StopError::ResumedIncomplete { message, .. }) = resumed else {
            panic!("the block is still on: {resumed:?}")
        };
        assert!(message.contains("resume again to retry"), "{message}");
        wait_until("web refused", || {
            let (state, detail) = web();
            state == ServiceState::Stopped && detail.starts_with(BLOCKED_PREFIX)
        })
        .await;
        wait_until("lisa is back", || both() == (2, 1)).await;
    }
    helper.broken.store(false, SeqCst);
    resume().await.unwrap();
    wait_until("web is back", || web().0 == ServiceState::Ready).await;
    assert_eq!(both(), (2, 2), "lisa ran on");

    // The same when the refusal is still on its way at the last resume.
    stop().await.unwrap();
    helper.broken.store(true, SeqCst);
    helper.refuse_after_ms.store(1_000, SeqCst);
    resume().await.unwrap_err();
    wait_until("lisa is back", || both() == (3, 2)).await;
    assert_eq!(web().0, ServiceState::Starting);
    helper.broken.store(false, SeqCst);
    resume().await.unwrap();
    wait_until("web is back", || web().0 == ServiceState::Ready).await;
    assert_eq!(both(), (3, 3), "lisa ran on");
    kernel.supervisor.as_ref().unwrap().stop_all().await;
    kernel.stop("test").await;
}

/// The helper's block outlives an andromedad that ended before a resume
/// could lift it: with nothing stopped, a resume lifts it and starts what
/// it refused, or is about to refuse, once.
#[tokio::test]
async fn a_resume_after_a_restart_lifts_a_block_that_was_left() {
    use andromeda_daemon::supervisor::{BLOCKED_PREFIX, ServiceState};
    use std::sync::atomic::Ordering::SeqCst;
    for refuse_after_ms in [0, 1_000] {
        let f = fixture!();
        let (kernel, helper, _dir) = blocking_kernel(&f, true, refuse_after_ms).await;
        let web = || service_state(&kernel, "web");
        let runs = || helper.runs.spawned().len();
        wait_until("web asked for, lisa started", || {
            let (state, detail) = web();
            let asked = if refuse_after_ms == 0 {
                detail.starts_with(BLOCKED_PREFIX)
            } else {
                state == ServiceState::Starting
            };
            asked && runs() == 1
        })
        .await;
        assert!(!kernel.emergency.view().stopped);
        kernel.emergency.finish_resume().await.unwrap();
        assert!(!helper.blocked.load(SeqCst));
        wait_until("web is back", || web().0 == ServiceState::Ready).await;
        kernel.emergency.finish_resume().await.unwrap();
        assert_eq!(runs(), 2, "lisa ran on, and web was started once");
        kernel.supervisor.as_ref().unwrap().stop_all().await;
        kernel.stop("test").await;
    }
}

/// #314 re-review: a service that only waits for one it comes after is
/// stopped by the stop and comes back with the resume (waiting again),
/// not left stopped until someone restarts it.
#[tokio::test]
async fn a_service_waiting_on_its_dependency_comes_back_after_a_resume() {
    use andromeda_daemon::supervisor::{STOPPED_DETAIL, WAITING_PREFIX};
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[(
            "services/api.toml",
            "schema = 1\nname = \"api\"\naccount = \"tool\"\nargv = [\"/usr/bin/api\"]\n\
             cwd = \"/workspace\"\nprofile = \"desktop\"\nafter = [\"lisa\"]\n",
        )],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    // lisa runs but is never ready (no HTTP here): api waits for it.
    let helper = StepHelper::new(60_000);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let api = || {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == "api")
            .unwrap()
            .detail
            .unwrap_or_default()
    };
    wait_until("api waits", || api().starts_with(WAITING_PREFIX)).await;
    let now = chrono::Utc::now();
    let _ = kernel
        .emergency
        .stop(
            andromeda_core::Principal::Operator,
            Some("test".into()),
            now,
        )
        .await;
    wait_until("api stopped", || !api().starts_with(WAITING_PREFIX)).await;
    let _ = kernel
        .emergency
        .resume(andromeda_core::Principal::Operator, now)
        .await;
    wait_until("api waits again", || api().starts_with(WAITING_PREFIX)).await;
    assert_ne!(api(), STOPPED_DETAIL);
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// #320 re-review: the supervisor asks the kernel's requests whether an
/// emergency stop is in force (an exit then is the stop's, not a crash:
/// its `kill_all{tool}` ends the generation's tool services before it
/// stops them). They answer with the stop's own flag.
#[tokio::test]
async fn the_kernels_requests_answer_with_the_stops_flag() {
    use andromeda_daemon::supervisor::ServiceRequests as _;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let requests = andromeda_daemon::start::KernelRequests {
        basic: andromeda_daemon::supervisor::BasicRequests {
            path: "/usr/bin".into(),
            network: andromeda_core::NetworkNeed::None,
            require: andromeda_executor::proto::Requirements {
                landlock: false,
                seccomp: false,
                cgroup: false,
            },
        },
        paths: kernel.paths.clone(),
        lisa: tokens(&[]),
        preflight: passes(),
        stopped: std::sync::Arc::clone(&kernel.stopped),
        posture: std::sync::Arc::new(|| {
            std::sync::Arc::new(andromeda_daemon::kernel::pending_posture(chrono::Utc::now()))
        }),
        hidden: std::sync::Arc::default(),
        egress: None,
        issued: andromeda_daemon::start::HarnessIssued::default(),
    };
    assert!(!requests.stopping());
    let now = chrono::Utc::now();
    let _ = kernel
        .emergency
        .stop(
            andromeda_core::Principal::Operator,
            Some("test".into()),
            now,
        )
        .await;
    assert!(requests.stopping());
    let _ = kernel
        .emergency
        .resume(andromeda_core::Principal::Operator, now)
        .await;
    assert!(!requests.stopping());
    kernel.stop("test").await;
}

/// Safe mode entered for `lisa` (as its crash loop would), no rollback.
async fn enter_safe_mode_for_lisa(kernel: &Booted, now: chrono::DateTime<chrono::Utc>) {
    let failure = andromeda_daemon::supervisor::CriticalFailure {
        service: "lisa".into(),
        restarts: 5,
        window_seconds: 300,
        last_exit: None,
        reason: "test".into(),
    };
    let generations = andromeda_daemon::safe_mode::Generations {
        current: kernel.generation,
        good: Some(kernel.generation),
        rolled_back_to: None,
    };
    kernel
        .safe_mode
        .enter(
            &failure,
            generations,
            &andromeda_daemon::safe_mode::NoRollback,
            now,
        )
        .await
        .unwrap();
}

/// T11 §4.2.4 P1: a LISA that is not the locked version is `failed` at
/// once with the reason, audited, never spawned and not retried (not a
/// crash loop, so not safe mode).
#[tokio::test]
async fn a_lisa_that_fails_preflight_is_failed_and_not_retried() {
    use andromeda_daemon::supervisor::ServiceState;
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = std::sync::Arc::new(Preflight(Some(
        "preflight P1: expected LISA 0.34.0, found LISA 0.33.0",
    )));
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = StepHelper::new(50);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let lisa = || {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == "lisa")
            .unwrap()
    };
    wait_until("lisa failed", || lisa().state == ServiceState::Failed).await;
    assert!(lisa().detail.unwrap().contains("P1"));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(helper.spawned().is_empty(), "never spawned");
    assert_eq!(lisa().restarts_in_window, 0);
    let exited: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "service.exited")
        .collect();
    assert_eq!(exited.len(), 1);
    assert_eq!(exited[0]["data"]["next"], "failed");
    assert!(
        exited[0]["data"].get("safe_mode").is_none(),
        "not safe mode"
    );
    assert!(!f.kernel().join("safe-mode").exists());
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// F07 §4.3 under step 13: a critical service's crash loop writes the
/// safe-mode marker and `/v2/health` says `safe_mode` (#314 review).
#[tokio::test]
async fn a_critical_crash_loop_under_step_13_enters_safe_mode() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    kernel.config.supervisor.crash_loop_max_restarts = 2;
    kernel.config.supervisor.restart_backoff_ms = vec![10];
    // Every start exits (code 1) before it is ready.
    let helper = StepHelper::new(5);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let marker = f.kernel().join("safe-mode");
    wait_until("the marker", || marker.exists()).await;
    let router = kernel.control_router();
    let (_, health) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    assert_eq!(health["safe_mode"]["service"], "lisa");
    kernel.supervisor.as_ref().unwrap().stop_all().await;
    kernel.stop("test").await;
}

/// LISA waits for the gateway (steps 10–11) without counting crashes, and
/// is never started with an environment T11 refuses (here one carrying
/// `NODE_OPTIONS`): that attempt fails and counts.
#[tokio::test]
async fn lisa_waits_for_the_gateway_and_never_starts_with_a_refused_environment() {
    use andromeda_daemon::supervisor::ServiceState;
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    let helper = StepHelper::new(50);
    // A gateway that cannot issue a token (the stub).
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart::unavailable();
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let lisa = || {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == "lisa")
            .unwrap()
    };
    wait_until("lisa to wait", || lisa().state == ServiceState::Backoff).await;
    assert!(
        lisa().detail.unwrap_or_default().contains("gateway"),
        "{:?}",
        lisa().detail
    );
    assert_eq!(lisa().restarts_in_window, 0, "not a crash");
    assert_eq!(helper.spawned().len(), 0);
    supervisor.stop_all().await;
    kernel.stop("test").await;

    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[("NODE_OPTIONS", "--require /tmp/x.js")]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let lisa = || {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == "lisa")
            .unwrap()
    };
    wait_until("a counted failure", || lisa().restarts_in_window >= 1).await;
    assert!(
        lisa().detail.unwrap_or_default().contains("refused"),
        "{:?}",
        lisa().detail
    );
    assert_eq!(helper.spawned().len(), 0, "never started");
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// The generation's own services start too, with no network; one that does
/// not parse is left out, and `lisa` still starts.
#[tokio::test]
async fn step_13_starts_the_generations_services() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        // Sorted by path, as a manifest must be.
        &[
            ("services/broken.toml", "this is not toml ["),
            (
                "services/web.toml",
                "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
                 cwd = \"/workspace\"\nprofile = \"desktop\"\n",
            ),
        ],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    assert!(f.home().join("harness/services/web.toml").exists());
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = StepHelper::new(60_000);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    wait_until("both", || helper.spawned().len() >= 2).await;
    let spawns = helper.spawned();
    let web = spawns.iter().find(|s| s.label == "service:web").unwrap();
    assert_eq!(web.network, andromeda_core::NetworkNeed::None);
    assert!(spawns.iter().any(|s| s.label == "service:lisa"));
    let names: Vec<String> = kernel
        .supervisor
        .as_ref()
        .unwrap()
        .status()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    kernel.supervisor.as_ref().unwrap().stop_all().await;
    kernel.stop("test").await;
}

/// T06 §4.14: a tool service hides every personal mount there is when it
/// spawns; when the posture has one that a running tool service's spawn did
/// not hide, that service is restarted (`posture_changed`) and its new
/// spawn hides it. `lisa` (its profile hides nothing) is left running; a
/// change that brings no unhidden mount (a re-evaluation listing every
/// mount as new, a mount that went and came back) restarts nothing; a
/// stopped service stays stopped.
#[tokio::test]
async fn personal_mounts_are_hidden_and_new_ones_restart_tool_services() {
    use andromeda_daemon::posture::PostureChange;
    use andromeda_runtime::sessions::KernelContext as _;
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[(
            "services/web.toml",
            "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"/usr/bin/web\"]\n\
             cwd = \"/workspace\"\nprofile = \"desktop\"\n",
        )],
    );
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = StepHelper::new(60_000);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let spawns = |label: &str| -> Vec<andromeda_executor::proto::SpawnRequest> {
        helper
            .spawned()
            .into_iter()
            .filter(|s| s.label == label)
            .collect()
    };
    wait_until("both", || {
        spawns("service:lisa").len() == 1 && spawns("service:web").len() == 1
    })
    .await;
    assert!(
        spawns("service:web")[0].hidden_paths.is_empty(),
        "no personal mount yet"
    );

    // The posture moves to one with a personal mount (as step 7 does it:
    // the context first, then the change).
    let mounted = |paths: &[&str]| {
        let mut snapshot = (*kernel.context.snapshot()).clone();
        let mut posture = (*snapshot.posture).clone();
        posture.personal_mounts = paths.iter().map(std::path::PathBuf::from).collect();
        snapshot.posture = std::sync::Arc::new(posture);
        let posture = std::sync::Arc::clone(&snapshot.posture);
        kernel.context.replace(snapshot);
        Some(PostureChange {
            posture,
            digest: "d".into(),
            new_personal_mounts: paths.iter().map(std::path::PathBuf::from).collect(),
        })
    };
    let (tx, rx) = tokio::sync::watch::channel(None);
    let watcher = andromeda_daemon::start::restart_on_new_mounts(
        rx,
        std::sync::Arc::clone(&supervisor),
        std::sync::Arc::clone(&kernel.hidden_at_spawn),
        std::time::Duration::from_millis(20),
    );
    tx.send_replace(mounted(&["/home/user"]));
    wait_until("web again", || spawns("service:web").len() == 2).await;
    assert_eq!(
        spawns("service:web")[1].hidden_paths,
        [std::path::PathBuf::from("/home/user")],
        "the new spawn hides it"
    );
    assert_eq!(
        spawns("service:lisa").len(),
        1,
        "lisa's profile hides nothing"
    );
    let restarts = || {
        f.audit()
            .into_iter()
            .filter(|r| {
                r["kind"] == "service.restarted" && r["data"]["reason"] == "posture_changed"
            })
            .count()
    };
    assert_eq!(restarts(), 1);

    // Every mount listed as new again, the mount gone and back: nothing.
    tx.send_replace(mounted(&["/home/user"]));
    tx.send_replace(mounted(&[]));
    tx.send_replace(mounted(&["/home/user"]));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(spawns("service:web").len(), 2, "already hidden");
    assert_eq!(restarts(), 1);

    // Stopped services stay stopped.
    supervisor.stop_all().await;
    let spawned = helper.spawned().len();
    tx.send_replace(mounted(&["/home/user", "/home/other"]));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        helper.spawned().len(),
        spawned,
        "a stopped service stays so"
    );
    watcher.abort();
    kernel.stop("test").await;
}

/// Each spawn requires every isolation mechanism the helper reports, and
/// nothing it does not have.
#[test]
fn a_spawn_requires_what_the_helper_reports() {
    use andromeda_daemon::start::{missing, require_reported};
    use andromeda_executor::proto::{HelloOk, Requirements};
    let mut wire: Value = serde_json::from_str(include_str!(
        "../../andromeda-executor/tests/golden/hello_ok.json"
    ))
    .unwrap();
    wire.as_object_mut().unwrap().remove("type");
    let hello: HelloOk = serde_json::from_value(wire).unwrap();
    let mut caps = *hello.capabilities.unwrap();
    caps.landlock.fs = true;
    caps.seccomp.available = true;
    caps.cgroup.delegated = true;
    let all = Requirements {
        landlock: true,
        seccomp: true,
        cgroup: true,
    };
    assert_eq!(andromeda_daemon::start::requirements(&caps), all);
    caps.landlock.fs = false;
    caps.seccomp.available = false;
    caps.cgroup.delegated = false;
    let none = Requirements {
        landlock: false,
        seccomp: false,
        cgroup: false,
    };
    assert_eq!(andromeda_daemon::start::requirements(&caps), none);

    // Through the link (#320 review: fail closed): never less than step
    // 13's floor, the handshake or the current report; a push that
    // withdraws everything takes nothing away, and the spawn waits for
    // what is no longer reported.
    let some = Requirements {
        landlock: true,
        seccomp: true,
        cgroup: false,
    };
    let mut withdrawn = caps.clone();
    withdrawn.landlock.fs = false;
    withdrawn.seccomp.available = false;
    withdrawn.cgroup.delegated = false;
    let mut handshake = caps.clone();
    handshake.landlock.fs = true;
    handshake.seccomp.available = true;
    handshake.cgroup.delegated = true;
    assert_eq!(
        require_reported(some, Some(&handshake), Some(&withdrawn)),
        all
    );
    assert_eq!(require_reported(none, None, Some(&withdrawn)), none);
    assert_eq!(require_reported(some, None, None), some);
    assert_eq!(
        missing(all, &withdrawn),
        ["landlock", "seccomp", "cgroup"],
        "the spawn waits for them"
    );
    assert!(missing(all, &handshake).is_empty(), "all reported");
}

/// Serves `kernel` until the returned sender is used; waits for the
/// control socket.
async fn serving(
    f: &Fixture,
    kernel: Booted,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), StartupFailure>>,
) {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(kernel.serve(async {
        let _ = stopped.await;
    }));
    for _ in 0..200 {
        if f.control().exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    (stop, served)
}

/// Startup step 14's other two parts (T04 §4.3, #325 review blocker 1):
/// once the scheduler has started, the pid file (`Paths::pid_file`, the
/// process's pid, 0644 for doctor's offline branch; a stale one replaced),
/// then `READY=1` to `$NOTIFY_SOCKET` as one datagram, sent once; the pid
/// file is removed at shutdown.
#[tokio::test]
async fn step_14_writes_the_pid_file_and_notifies_readiness_once() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let pid_file = kernel.paths.pid_file();
    assert_eq!(pid_file, f.dir.path().join("run/andromedad.pid"));
    fs::create_dir_all(pid_file.parent().unwrap()).unwrap();
    fs::write(&pid_file, "999999\n").unwrap();
    let notify = f.dir.path().join("notify.sock");
    let listener = std::os::unix::net::UnixDatagram::bind(&notify).unwrap();
    listener
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    kernel.notify_socket = Some(notify.into_os_string());
    let (stop, served) = serving(&f, kernel).await;
    let (listener, ready) = tokio::task::spawn_blocking(move || {
        let mut buf = [0_u8; 64];
        let n = listener.recv(&mut buf).expect("READY=1 sent");
        (listener, buf[..n].to_vec())
    })
    .await
    .unwrap();
    assert_eq!(ready, b"READY=1");
    // Written before it: this process's pid, readable by an operator.
    assert_eq!(
        fs::read_to_string(&pid_file).unwrap(),
        format!("{}\n", std::process::id())
    );
    assert_eq!(fs::metadata(&pid_file).unwrap().mode() & 0o777, 0o644);
    let (status, _) = get(&f.control(), "/v2/health").await;
    assert_eq!(status, 200);

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    assert!(!pid_file.exists(), "removed at shutdown");
    listener.set_nonblocking(true).unwrap();
    let mut buf = [0_u8; 64];
    assert_eq!(
        listener.recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "READY=1 is sent once"
    );
}

/// Step 14 has no failure of its own (T04 §4.3's table; the failure
/// injection of T04 §8): a pid file that cannot be written (a directory
/// where it goes) and a `$NOTIFY_SOCKET` nobody listens on are logged, and
/// the kernel serves and shuts down as ever, leaving what was there.
#[tokio::test]
async fn step_14_goes_on_without_its_pid_file_or_notify_socket() {
    let f = fixture!();
    let mut kernel = f.boot().await.unwrap();
    let pid_file = kernel.paths.pid_file();
    fs::create_dir_all(pid_file.join("in-the-way")).unwrap();
    kernel.notify_socket = Some(f.dir.path().join("nobody.sock").into_os_string());
    let (stop, served) = serving(&f, kernel).await;
    let (status, health) = get(&f.control(), "/v2/health").await;
    assert_eq!(status, 200, "{health}");
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    assert!(pid_file.join("in-the-way").is_dir(), "left as it was");
    assert_eq!(
        f.kinds().last().map(String::as_str),
        Some("daemon.stopping")
    );
}

/// `$NOTIFY_SOCKET` as `sd_notify` reads it: unset or empty, nothing is
/// sent; a path that is not absolute is refused; `@name` is an abstract
/// address, which only Linux has.
#[test]
fn notify_socket_forms() {
    use andromeda_daemon::ready::notify_ready;
    use std::ffi::OsStr;
    assert!(!notify_ready(None).unwrap(), "unset: nothing sent");
    assert!(
        !notify_ready(Some(OsStr::new(""))).unwrap(),
        "empty: nothing sent"
    );
    assert_eq!(
        notify_ready(Some(OsStr::new("relative.sock")))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    let name = format!("andromeda-test-{}", uuid::Uuid::new_v4());
    let target = format!("@{name}");
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt as _;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = std::os::unix::net::UnixDatagram::bind_addr(&addr).unwrap();
        listener
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        assert!(notify_ready(Some(OsStr::new(&target))).unwrap());
        let mut buf = [0_u8; 64];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        notify_ready(Some(OsStr::new(&target))).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}

/// #340 follow-up (T04 §4.9): a service parked by an emergency stop comes
/// back only with the resume. A reload during the stop installs a
/// replaced service's new manifest and registers a new service parked
/// `stopped`, starting neither; the resume starts both, the replaced one
/// with its new manifest.
#[tokio::test]
async fn a_reload_during_a_stop_leaves_its_services_for_the_resume() {
    use andromeda_core::Principal;
    use andromeda_daemon::supervisor::{Installed, STOPPED_DETAIL, ServiceState};
    let web = |program: &str| {
        format!(
            "schema = 1\nname = \"web\"\naccount = \"tool\"\nargv = [\"{program}\"]\n\
             cwd = \"/workspace\"\nprofile = \"desktop\"\n"
        )
    };
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(&f.home(), 2, &[("services/web.toml", &web("/usr/bin/web"))]);
    let mut kernel = f.boot().await.unwrap();
    kernel.lisa_preflight = passes();
    kernel.gateway_start = andromeda_daemon::gateway::GatewayStart {
        lisa: tokens(&[]),
        ..andromeda_daemon::gateway::GatewayStart::unavailable()
    };
    let helper = StepHelper::new(60_000);
    kernel.start_services_with(Some(std::sync::Arc::clone(&helper) as _));
    let supervisor = kernel.supervisor.clone().unwrap();
    let row = |name: &str| {
        supervisor
            .status()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap()
    };
    let spawns = |label: &str| -> Vec<String> {
        helper
            .spawned()
            .iter()
            .filter(|s| s.label == label)
            .map(|s| s.program.clone())
            .collect()
    };
    wait_until("web started", || spawns("service:web").len() == 1).await;
    let now = chrono::Utc::now();
    let _ = kernel
        .emergency
        .stop(Principal::Operator, Some("test".into()), now)
        .await;
    wait_until("web stopped", || row("web").state == ServiceState::Stopped).await;

    let parse = |name: &str, text: &str| {
        andromeda_harness::ServiceManifest::parse(
            &format!("harness/services/{name}.toml"),
            text,
            andromeda_harness::ServiceSource::Generation,
        )
        .unwrap()
    };
    let new_web = parse("web", &web("/usr/bin/web-2"));
    let fresh = parse(
        "fresh",
        &web("/usr/bin/fresh").replace("\"web\"", "\"fresh\""),
    );
    let set = [new_web.clone(), fresh.clone()];
    assert_eq!(
        supervisor.install(new_web, &set).await,
        Ok(Installed::Parked)
    );
    assert_eq!(supervisor.install(fresh, &set).await, Ok(Installed::Parked));
    for name in ["web", "fresh"] {
        let s = row(name);
        assert_eq!(
            (s.state, s.detail.as_deref()),
            (ServiceState::Stopped, Some(STOPPED_DETAIL)),
            "{name}"
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        spawns("service:web").len(),
        1,
        "not started during the stop"
    );
    assert!(
        spawns("service:fresh").is_empty(),
        "not started during the stop"
    );

    let _ = kernel.emergency.resume(Principal::Operator, now).await;
    wait_until("both after the resume", || {
        spawns("service:web").len() == 2 && spawns("service:fresh").len() == 1
    })
    .await;
    assert_eq!(
        spawns("service:web")[1],
        "/usr/bin/web-2",
        "the new manifest"
    );
    supervisor.stop_all().await;
    kernel.stop("test").await;
}

/// #345 and #336 together (the merge plan): production's start gives the
/// boot counter's safe mode the same rollback port as safe mode's decision
/// right after, #336's `FallbackToGood`. A kernel that did not settle in
/// `FALLBACK_AFTER` starts of generation 2 enters safe mode as
/// `andromedad`, its record naming the fallback to `good` (`rollback: 1`,
/// not `null` as with `NoRollback`); the decision then asks T08-11
/// through production's `AskFirst` gate, which needs a person.
#[tokio::test]
async fn a_boot_loop_reaches_the_fallback_through_the_start_port() {
    use andromeda_daemon::safe_mode::{AtStart, RollbackResult};
    use andromeda_daemon::start_recovery::{BootCount, FALLBACK_AFTER, KERNEL_SERVICE, read};
    use andromeda_harness::change::Submitter;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let s = Store::of(&f, &paths);
    s.change(
        Submitter::Harness,
        &[put("lisa", "skills/a/SKILL.md", b"two\n")],
    );
    let counted: BootCount = read(&paths.boot_file()).unwrap().unwrap();
    let looping = BootCount {
        generation: 2,
        attempts: FALLBACK_AFTER,
        ..counted
    };
    fs::write(paths.boot_file(), serde_json::to_vec(&looping).unwrap()).unwrap();

    let kernel = f.boot().await.unwrap();
    assert_eq!(s.current(), 2, "a person decides");
    assert!(matches!(kernel.held, AtStart::Held(_)), "{:?}", kernel.held);
    kernel.stop("test").await;
    let m = safe_mode_marker(&f);
    assert_eq!(m.service, KERNEL_SERVICE);
    let attempt = m.auto_rollback.unwrap();
    assert_eq!(
        (attempt.attempted_for, attempt.to, attempt.result),
        (2, 1, RollbackResult::NeedsPerson)
    );
    let entered: Vec<Value> = f
        .audit()
        .into_iter()
        .filter(|r| r["kind"] == "safe_mode.entered")
        .collect();
    assert_eq!(entered.len(), 1, "{entered:?}");
    assert_eq!(
        (
            &entered[0]["data"]["service"],
            &entered[0]["data"]["rollback"]
        ),
        (&serde_json::json!(KERNEL_SERVICE), &serde_json::json!(1))
    );
}

/// The last `generation.activated` record so far.
fn last_activation(f: &Fixture) -> Value {
    f.audit()
        .into_iter()
        .rfind(|r| r["kind"] == "generation.activated")
        .expect("a generation.activated record")
}

/// The `generation.activated` records for generation `n`.
fn activations_of(f: &Fixture, n: u64) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == "generation.activated" && r["data"]["generation"] == n)
        .collect()
}

/// A factory update over an overlay (generation 2) that keeps its own
/// `policy/50-confirm.toml`, which the new factory layer also changes (one
/// conflict), with another factory file changed too.
fn stage_factory_update(f: &Fixture) {
    let factory = f.dir.path().join("lib/defaults/harness/policy");
    let confirm = fs::read_to_string(factory.join("50-confirm.toml")).unwrap();
    write_generation(
        &f.home(),
        2,
        "policy/50-confirm.toml",
        &format!("{confirm}\n# pinned by the operator\n"),
    );
    fs::write(
        factory.join("50-confirm.toml"),
        format!("{confirm}\n# a newer factory version\n"),
    )
    .unwrap();
    let egress = fs::read_to_string(factory.join("10-egress.toml")).unwrap();
    fs::write(
        factory.join("10-egress.toml"),
        format!("{egress}\n# newer too\n"),
    )
    .unwrap();
}

/// #410 review: a start that made a factory update current and ended (or
/// had the append refused) before `generation.activated` was written. Here
/// the update is made current outside the kernel, exactly that state. The
/// next start finds the current generation a factory update with no record
/// and writes it from the generation's metadata (the same fields and
/// summary); a start after that writes no second one.
#[tokio::test]
async fn a_factory_update_without_its_record_gets_it_from_the_metadata_once() {
    use andromeda_harness::store::GenerationStore;
    use andromeda_harness::view::{Layout, ensure_active};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    stage_factory_update(&f);
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let started = ensure_active(&store, &Layout::of(&paths), Utc::now()).unwrap();
    let update = started.factory_update.expect("the update, made current");
    assert_eq!(update.generation.get(), 3);
    assert!(activations_of(&f, 3).is_empty(), "not recorded");

    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.activated, None, "nothing made current at this start");
    kernel.stop("test").await;
    let records = activations_of(&f, 3);
    assert_eq!(records.len(), 1, "{records:?}");
    let data = &records[0]["data"];
    assert_eq!(data["source"], "factory_update");
    assert_eq!(data["previous"], 2);
    assert_eq!(data["overlay"], "kept");
    assert_eq!(data["conflicts"], 1);
    assert_eq!(
        data["conflict_paths"],
        serde_json::json!(["andromeda:policy/50-confirm.toml"])
    );
    assert_eq!(data["conflicts_exact"], true);
    assert_eq!(data["rederived"], true, "marked re-derived");
    assert!(
        records[0]["summary"]
            .as_str()
            .unwrap()
            .contains("keeps its own content in 1 file(s)"),
        "{}",
        records[0]
    );

    f.boot().await.unwrap().stop("test").await;
    assert_eq!(activations_of(&f, 3).len(), 1, "no second record");
}

/// #410 re-review N1: a record is re-derived at most once. With the
/// update's `created_at` after every record (a clock stepped back since,
/// or one that was ahead then), the record written at the next start is
/// found at every start after it, wherever it is in the log; and with the
/// update older than the log's oldest record (the log pruned past it by
/// retention or quarantine), nothing tells whether it was recorded, so
/// nothing is written.
#[tokio::test]
async fn a_factory_update_is_re_derived_at_most_once() {
    use andromeda_harness::store::GenerationStore;
    use andromeda_harness::view::{Layout, ensure_active};
    for (made_current, written) in [
        (Utc::now() + chrono::TimeDelta::days(1), 1),
        ("2020-01-01T00:00:00Z".parse().unwrap(), 0),
    ] {
        let f = fixture!();
        let kernel = f.boot().await.unwrap();
        let paths = kernel.paths.clone();
        kernel.stop("test").await;
        stage_factory_update(&f);
        let store = GenerationStore::open(&paths.generations_dir()).unwrap();
        let started = ensure_active(&store, &Layout::of(&paths), made_current).unwrap();
        assert_eq!(started.factory_update.unwrap().generation.get(), 3);
        for _ in 0..3 {
            f.boot().await.unwrap().stop("test").await;
            assert_eq!(
                activations_of(&f, 3).len(),
                written,
                "made current at {made_current}"
            );
        }
    }
}

/// #410 review (Track B, ADR 0007): a re-derived record claims exact
/// conflicts only when known. Here the update ran while the old factory
/// listing could not be read (a transient failure: it reads again by the
/// next start), so the generation stores the upper bound (both overlay
/// files under the new layer, though the update changed only one): the
/// listings read now, but the conflicts recomputed from them differ, so
/// the re-derived record says `conflicts_exact: false`.
#[tokio::test]
async fn a_re_derived_upper_bound_is_not_called_exact() {
    use andromeda_core::GenerationId;
    use andromeda_harness::store::GenerationStore;
    use andromeda_harness::view::{Layout, ensure_active};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let factory = f.dir.path().join("lib/defaults/harness/policy");
    let confirm = fs::read_to_string(factory.join("50-confirm.toml")).unwrap();
    let exec = fs::read_to_string(factory.join("30-exec.toml")).unwrap();
    write_generation_files(
        &f.home(),
        2,
        &[
            (
                "policy/30-exec.toml",
                &format!("{exec}\n# the operator's\n"),
            ),
            (
                "policy/50-confirm.toml",
                &format!("{confirm}\n# the operator's\n"),
            ),
        ],
    );
    fs::write(
        factory.join("50-confirm.toml"),
        format!("{confirm}\n# a newer factory version\n"),
    )
    .unwrap();
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let digest = store
        .manifest(GenerationId::new(1).unwrap())
        .unwrap()
        .factory_digest;
    let listing = paths
        .generations_dir()
        .join("factory")
        .join(format!("{digest}.json"));
    let kept = fs::read(&listing).unwrap();
    fs::write(&listing, "unreadable for now").unwrap();
    let started = ensure_active(&store, &Layout::of(&paths), Utc::now()).unwrap();
    let update = started.factory_update.expect("the update");
    assert!(!update.conflicts_exact);
    assert_eq!(update.conflicts.len(), 2, "the upper bound: {update:?}");
    fs::write(&listing, kept).unwrap();

    f.boot().await.unwrap().stop("test").await;
    let records = activations_of(&f, update.generation.get());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["data"]["conflicts"], 2);
    assert_eq!(
        records[0]["data"]["conflicts_exact"], false,
        "{}",
        records[0]
    );
}

/// #410 review (Track B): a dropped overlay's generation stores the whole
/// dropped list, not the recomputed conflicts; its re-derived record is
/// what it reports when dropped: no conflicts, exact.
#[tokio::test]
async fn a_re_derived_dropped_overlay_is_exact() {
    use andromeda_harness::store::GenerationStore;
    use andromeda_harness::view::{Layout, ensure_active};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[
            ("harness.toml", "not toml ["),
            ("notes/kept.txt", "the overlay's\n"),
        ],
    );
    let notes = f.dir.path().join("lib/defaults/harness/notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(notes.join("kept.txt"), "the factory's\n").unwrap();
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let started = ensure_active(&store, &Layout::of(&paths), Utc::now()).unwrap();
    let update = started.factory_update.expect("the update");
    assert!(update.overlay_dropped.is_some(), "{update:?}");

    f.boot().await.unwrap().stop("test").await;
    let records = activations_of(&f, update.generation.get());
    assert_eq!(records.len(), 1, "{records:?}");
    let data = &records[0]["data"];
    assert_eq!(data["overlay"], "dropped");
    assert_eq!(data["conflicts"], 0);
    assert_eq!(data["conflicts_exact"], true, "{}", records[0]);
}

/// #410 review (ADR 0007): when the earlier factory layer's listing cannot
/// be read (here it is damaged), every overlay path the new layer has is
/// counted: the record says so (`conflicts_exact: false`, a flag viewers
/// see too) and its summary gives the count as an upper bound.
#[tokio::test]
async fn a_damaged_factory_listing_makes_the_conflicts_an_upper_bound() {
    use andromeda_core::GenerationId;
    use andromeda_harness::store::GenerationStore;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let digest = store
        .manifest(GenerationId::new(1).unwrap())
        .unwrap()
        .factory_digest;
    stage_factory_update(&f);
    fs::write(
        paths
            .generations_dir()
            .join("factory")
            .join(format!("{digest}.json")),
        "not a listing",
    )
    .unwrap();
    let kernel = f.boot().await.unwrap();
    let activation = kernel.activated.clone().expect("a factory update");
    assert!(!activation.conflicts_exact);
    let (status, viewed) = call(
        &kernel.viewer_router(),
        f.me + 3,
        "GET",
        "/v2/audit?kind=generation.activated&limit=1",
        "",
    )
    .await;
    assert_eq!(status, 200, "{viewed}");
    assert_eq!(
        viewed["records"][0]["data"]["conflicts_exact"], false,
        "{viewed}"
    );
    kernel.stop("test").await;
    let record = last_activation(&f);
    assert_eq!(record["data"]["conflicts_exact"], false);
    assert_eq!(record["data"]["conflicts"], 1);
    assert!(
        record["summary"].as_str().unwrap().contains(
            "may keep its own content in up to 1 file(s) it also changed (the earlier factory listing could not be read)"
        ),
        "{record}"
    );
}

/// #410 review: the record's data, locked for Track C (#411): the first
/// start, a factory update that keeps the overlay (one conflict), one that
/// drops it, and one whose conflicts are an upper bound. A dropped
/// overlay's reason is the check's text, so it is shown as `<reason>`.
#[tokio::test]
async fn the_activation_record_is_golden() {
    use andromeda_core::GenerationId;
    use andromeda_harness::store::GenerationStore;
    let data = |record: Value| {
        let mut data = record["data"].clone();
        if data["overlay_dropped"].is_string() {
            data["overlay_dropped"] = Value::from("<reason>");
        }
        data
    };
    let mut cases = serde_json::Map::new();

    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    cases.insert("first_start".into(), data(last_activation(&f)));
    stage_factory_update(&f);
    f.boot().await.unwrap().stop("test").await;
    cases.insert("kept".into(), data(last_activation(&f)));

    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[
            ("harness.toml", "not toml ["),
            ("notes/kept.txt", "the overlay's\n"),
        ],
    );
    let notes = f.dir.path().join("lib/defaults/harness/notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(notes.join("kept.txt"), "the factory's\n").unwrap();
    f.boot().await.unwrap().stop("test").await;
    cases.insert("dropped".into(), data(last_activation(&f)));

    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let paths = kernel.paths.clone();
    kernel.stop("test").await;
    let store = GenerationStore::open(&paths.generations_dir()).unwrap();
    let digest = store
        .manifest(GenerationId::new(1).unwrap())
        .unwrap()
        .factory_digest;
    stage_factory_update(&f);
    fs::write(
        paths
            .generations_dir()
            .join("factory")
            .join(format!("{digest}.json")),
        "not a listing",
    )
    .unwrap();
    f.boot().await.unwrap().stop("test").await;
    cases.insert("inexact".into(), data(last_activation(&f)));

    let got = Value::Object(cases);
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/generation_activated.json"
    );
    if std::env::var_os("ANDROMEDA_UPDATE_GOLDEN").is_some() {
        fs::write(path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
    }
    let want: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(got, want);
}

/// Release item 30 (ADR 0007): at a factory update the overlay keeps its
/// own content in files the new factory layer also changed. That is said
/// in the start's `generation.activated` record (the count, the paths, how
/// many more) and on the activation result, not only in the new
/// generation's metadata; a file the update did not touch is no conflict.
#[tokio::test]
async fn a_factory_update_names_the_files_the_overlay_keeps() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    assert_eq!(kernel.activated.as_ref().unwrap().source, "factory");
    kernel.stop("test").await;
    let first = last_activation(&f);
    assert_eq!(
        (
            &first["data"]["conflicts"],
            &first["data"]["conflict_paths"],
            &first["data"]["conflicts_unlisted"]
        ),
        (
            &serde_json::json!(0),
            &serde_json::json!([]),
            &serde_json::json!(0)
        ),
        "the first start: none"
    );
    assert_eq!(
        first["data"]["overlay"],
        Value::Null,
        "no overlay at the first start"
    );
    let factory = f.dir.path().join("lib/defaults/harness/policy");
    let confirm = fs::read_to_string(factory.join("50-confirm.toml")).unwrap();
    write_generation(
        &f.home(),
        2,
        "policy/50-confirm.toml",
        &format!("{confirm}\n# pinned by the operator\n"),
    );
    // The new image's factory layer changes that file, and another.
    fs::write(
        factory.join("50-confirm.toml"),
        format!("{confirm}\n# a newer factory version\n"),
    )
    .unwrap();
    let egress = fs::read_to_string(factory.join("10-egress.toml")).unwrap();
    fs::write(
        factory.join("10-egress.toml"),
        format!("{egress}\n# newer too\n"),
    )
    .unwrap();

    let kernel = f.boot().await.unwrap();
    let activation = kernel
        .activated
        .clone()
        .expect("a factory update at this start");
    assert_eq!(activation.source, "factory_update");
    assert_eq!(activation.overlay_dropped, None);
    assert_eq!(activation.conflicts, ["andromeda:policy/50-confirm.toml"]);
    // A viewer sees the counts, never the paths (F06 §3.7).
    let (status, viewed) = call(
        &kernel.viewer_router(),
        f.me + 3,
        "GET",
        "/v2/audit?kind=generation.activated&limit=1",
        "",
    )
    .await;
    assert_eq!(status, 200, "{viewed}");
    let shown = &viewed["records"][0]["data"];
    assert_eq!(shown["source"], "factory_update", "{viewed}");
    assert_eq!(shown["overlay"], "kept", "{viewed}");
    assert_eq!(shown["conflicts"], 1, "{viewed}");
    assert_eq!(shown["conflicts_unlisted"], 0);
    assert!(shown.get("conflict_paths").is_none(), "{viewed}");
    assert!(shown.get("overlay_dropped").is_none(), "{viewed}");
    kernel.stop("test").await;
    let record = last_activation(&f);
    assert_eq!(record["data"]["overlay"], "kept");
    assert_eq!(record["data"]["source"], "factory_update");
    assert_eq!(record["data"]["conflicts"], 1);
    assert_eq!(
        record["data"]["conflict_paths"],
        serde_json::json!(["andromeda:policy/50-confirm.toml"])
    );
    assert_eq!(record["data"]["conflicts_unlisted"], 0);
    assert!(
        record["summary"].as_str().unwrap().contains("in 1 file(s)"),
        "{record}"
    );
    assert!(record["data"].get("rederived").is_none(), "{record}");
    // A start after it finds the record: none is written again (#410
    // re-review).
    f.boot().await.unwrap().stop("test").await;
    assert_eq!(activations_of(&f, 3).len(), 1, "written once");
}

/// The same with a factory update that changes only files the overlay does
/// not hold: no conflicts, in the record (`0`, `[]`, `0`) and on the result.
#[tokio::test]
async fn a_factory_update_without_conflicts_names_none() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    let factory = f.dir.path().join("lib/defaults/harness/policy");
    let confirm = fs::read_to_string(factory.join("50-confirm.toml")).unwrap();
    write_generation(
        &f.home(),
        2,
        "policy/50-confirm.toml",
        &format!("{confirm}\n# pinned by the operator\n"),
    );
    let egress = fs::read_to_string(factory.join("10-egress.toml")).unwrap();
    fs::write(
        factory.join("10-egress.toml"),
        format!("{egress}\n# newer\n"),
    )
    .unwrap();
    let kernel = f.boot().await.unwrap();
    let activation = kernel
        .activated
        .clone()
        .expect("a factory update at this start");
    assert_eq!(activation.source, "factory_update");
    assert_eq!(activation.conflicts, Vec::<String>::new());
    kernel.stop("test").await;
    let record = last_activation(&f);
    assert_eq!(record["data"]["conflicts"], 0);
    assert_eq!(record["data"]["conflict_paths"], serde_json::json!([]));
    assert_eq!(record["data"]["conflicts_unlisted"], 0);
}

/// Many conflicts: the record lists the first 32 paths (sorted) and counts
/// the rest; the activation result has them all.
#[tokio::test]
async fn a_factory_update_lists_at_most_32_conflicts_and_counts_the_rest() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    let names: Vec<String> = (0..40).map(|i| format!("notes/f{i:02}.txt")).collect();
    let files: Vec<(&str, &str)> = names
        .iter()
        .map(|n| (n.as_str(), "the overlay's\n"))
        .collect();
    write_generation_files(&f.home(), 2, &files);
    let notes = f.dir.path().join("lib/defaults/harness/notes");
    fs::create_dir_all(&notes).unwrap();
    for i in 0..40 {
        fs::write(notes.join(format!("f{i:02}.txt")), "the factory's\n").unwrap();
    }
    let kernel = f.boot().await.unwrap();
    let activation = kernel
        .activated
        .clone()
        .expect("a factory update at this start");
    assert_eq!(activation.conflicts.len(), 40);
    kernel.stop("test").await;
    let record = last_activation(&f);
    assert_eq!(record["data"]["conflicts"], 40);
    let listed: Vec<String> = names
        .iter()
        .take(32)
        .map(|n| format!("andromeda:{n}"))
        .collect();
    assert_eq!(record["data"]["conflict_paths"], serde_json::json!(listed));
    assert_eq!(record["data"]["conflicts_unlisted"], 8);
}

/// Track C (#410): an overlay the new factory layer cannot carry (here a
/// `harness.toml` that does not parse) is dropped, and nothing kept: the
/// conflict fields count what the overlay kept over a changed factory
/// file, so `0`, `[]`, `0`; `overlay: "dropped"` and the operator-only
/// `overlay_dropped` reason say what happened. A viewer sees the source,
/// `overlay` and the counts, not the reason.
#[tokio::test]
async fn a_dropped_overlay_keeps_nothing_and_says_so() {
    let f = fixture!();
    f.boot().await.unwrap().stop("test").await;
    write_generation_files(
        &f.home(),
        2,
        &[
            ("harness.toml", "not toml ["),
            ("notes/kept.txt", "the overlay's\n"),
        ],
    );
    let notes = f.dir.path().join("lib/defaults/harness/notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(notes.join("kept.txt"), "the factory's\n").unwrap();
    let kernel = f.boot().await.unwrap();
    let activation = kernel
        .activated
        .clone()
        .expect("a factory update at this start");
    assert_eq!(activation.source, "factory_update");
    assert!(activation.overlay_dropped.is_some(), "{activation:?}");
    assert_eq!(activation.conflicts, Vec::<String>::new(), "nothing kept");
    let (status, viewed) = call(
        &kernel.viewer_router(),
        f.me + 3,
        "GET",
        "/v2/audit?kind=generation.activated&limit=1",
        "",
    )
    .await;
    assert_eq!(status, 200, "{viewed}");
    let shown = &viewed["records"][0]["data"];
    assert_eq!(shown["source"], "factory_update", "{viewed}");
    assert_eq!(shown["overlay"], "dropped", "{viewed}");
    assert_eq!(shown["conflicts"], 0, "{viewed}");
    assert!(shown.get("overlay_dropped").is_none(), "{viewed}");
    kernel.stop("test").await;
    let record = last_activation(&f);
    assert_eq!(record["data"]["overlay"], "dropped");
    assert_eq!(record["data"]["conflicts"], 0);
    assert_eq!(record["data"]["conflict_paths"], serde_json::json!([]));
    assert_eq!(record["data"]["conflicts_unlisted"], 0);
    assert!(record["data"]["overlay_dropped"].is_string(), "{record}");
    assert!(
        record["summary"]
            .as_str()
            .unwrap()
            .contains("the overlay was dropped"),
        "{record}"
    );
}

/// F06 §3.2's `status` (T04-12): the first that holds, and a current
/// generation whose verification failed makes it `degraded`; one not
/// verified yet does not, nor one verified.
#[test]
fn health_status_degrades_only_for_a_failed_verification() {
    use andromeda_daemon::health_generation::{StatusFacts, status};
    let fine = StatusFacts {
        audit_writable: true,
        executor_open: true,
        ..StatusFacts::default()
    };
    let with = |verified| StatusFacts {
        current_verified: verified,
        ..fine
    };
    assert_eq!(status(&with(None)), "ok", "not verified yet: not degraded");
    assert_eq!(status(&with(Some(true))), "ok");
    assert_eq!(status(&with(Some(false))), "degraded");
    // The precedence: stopped, audit_unwritable, safe_mode, degraded.
    let failed = with(Some(false));
    assert_eq!(
        status(&StatusFacts {
            safe_mode: true,
            ..failed
        }),
        "safe_mode"
    );
    assert_eq!(
        status(&StatusFacts {
            audit_writable: false,
            safe_mode: true,
            ..failed
        }),
        "audit_unwritable"
    );
    assert_eq!(
        status(&StatusFacts {
            stopped: true,
            audit_writable: false,
            ..failed
        }),
        "stopped"
    );
    for degraded in [
        StatusFacts {
            steps_pending: true,
            ..fine
        },
        StatusFacts {
            executor_open: false,
            ..fine
        },
        StatusFacts {
            drift_escalated: true,
            ..fine
        },
    ] {
        assert_eq!(status(&degraded), "degraded", "{degraded:?}");
    }
}

/// `GET /v2/health`'s `generation` for `case` (F06 §3.2, pinned).
fn generation_golden(case: &str) -> Value {
    let golden: Value = serde_json::from_str(
        &fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/health_generation.json"
        ))
        .unwrap(),
    )
    .unwrap();
    golden[case].clone()
}

/// A generation on top of the current one, made current, with `verify`
/// as its recorded verification; the kernel then names it, as an
/// activation does once its verification is recorded.
fn next_generation(f: &Fixture, kernel: &Booted, n: u64, verify: Option<bool>) {
    use andromeda_harness::store::{GenerationStore, VerifyCheck, VerifyResult};
    write_generation_files(&f.home(), n, &[]);
    let store = GenerationStore::open(&f.home().join("generations")).unwrap();
    let g = andromeda_core::GenerationId::new(n).unwrap();
    if let Some(ok) = verify {
        let lock = store.lock().unwrap();
        let mut meta = store.meta(g).unwrap();
        meta.verify = Some(VerifyResult {
            ok,
            checks: vec![VerifyCheck {
                name: "policy.load".into(),
                ok,
                ms: 3,
                skipped: None,
            }],
        });
        store.update_meta(&lock, &meta).unwrap();
    }
    kernel.context.set_generation(g, None);
}

/// F06 §3.2's `generation` (T04-12): the current generation, `good`, the
/// review flag and the recorded verification, as numbers and flags, the
/// same for a viewer; `current_verified: false` while a failed generation
/// is current (which makes the status `degraded`), cleared when another
/// generation becomes current.
#[tokio::test]
async fn health_reports_the_generation_and_whether_it_verified() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let health = |uid| call(&router, uid, "GET", "/v2/health", "");

    next_generation(&f, &kernel, 2, None);
    let (_, body) = health(f.me + 3).await;
    assert_eq!(
        body["generation"],
        generation_golden("unverified"),
        "{body}"
    );

    next_generation(&f, &kernel, 3, Some(true));
    let (_, body) = health(f.me + 3).await;
    assert_eq!(body["generation"], generation_golden("verified"), "{body}");

    next_generation(&f, &kernel, 4, Some(false));
    let (_, body) = health(f.me + 3).await;
    assert_eq!(body["generation"], generation_golden("failed"), "{body}");
    assert_eq!(body["status"], "degraded");
    // The tool account gets the same object, as a viewer does: it holds no
    // free text (F06 §3.7).
    let (_, tool) = health(f.me + 2).await;
    assert_eq!(tool["generation"], body["generation"]);

    // Another generation current (a person's rollback, say): cleared.
    next_generation(&f, &kernel, 5, None);
    let (_, body) = health(f.me + 3).await;
    assert_eq!(body["generation"]["current"], 5);
    assert_eq!(
        body["generation"]["current_verified"],
        Value::Null,
        "{body}"
    );
    kernel.stop("test").await;
}

/// A store that cannot be read gives `generation: null`, never an error.
#[tokio::test]
async fn health_answers_without_the_generation_store() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    // The `current` pointer unreadable as a number.
    let current = f.home().join("generations/current");
    let kept = fs::read(&current).unwrap();
    fs::write(&current, "not a number\n").unwrap();
    let (status, body) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
    fs::write(&current, kept).unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["generation"], Value::Null, "{body}");
    kernel.stop("test").await;
}

/// A generation `n` on top of the current one with `source`, made current,
/// its recorded verification `verify`; the kernel then names it.
fn generation_from(
    f: &Fixture,
    kernel: &Booted,
    n: u64,
    source: andromeda_harness::store::Source,
    verify: Option<bool>,
) {
    use andromeda_harness::store::{GenerationStore, Manifest, Meta, VerifyCheck, VerifyResult};
    let g = |n| andromeda_core::GenerationId::new(n).unwrap();
    let store = GenerationStore::open(&f.home().join("generations")).unwrap();
    let lock = store.lock().unwrap();
    let manifest = Manifest {
        generation: g(n),
        factory_digest: store.manifest(g(1)).unwrap().factory_digest,
        entries: Vec::new(),
    };
    let meta = Meta {
        generation: g(n),
        parent: Some(g(n - 1)),
        created_at: Utc::now(),
        source,
        proposer: "system".into(),
        session: None,
        tainted: false,
        classification: None,
        title: format!("generation {n}"),
        verify: verify.map(|ok| VerifyResult {
            ok,
            checks: vec![VerifyCheck {
                name: "policy.load".into(),
                ok,
                ms: 3,
                skipped: None,
            }],
        }),
        factory_conflicts: Vec::new(),
        marked_good_at: None,
    };
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
    drop(lock);
    kernel.context.set_generation(g(n), None);
}

/// T04-16 (a v0.2.0 release blocker): any current generation whose
/// recorded verification failed degrades the status, whatever its
/// source: a rollback's own failed verification (`settle` records it
/// through the same `verify()`), and a drift adoption made on top of a
/// failed generation of any source (an adoption verifies nothing; the
/// failed one is still in force; #385 review: a failed rollback or factory
/// update under an adoption too). A later generation that is not failed
/// clears it.
#[tokio::test]
async fn any_failed_current_generation_degrades_whatever_its_source() {
    use andromeda_daemon::health_generation::{StatusFacts, status};
    use andromeda_harness::store::Source;
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let router = kernel.control_router();
    let reported = || async {
        let (_, body) = call(&router, f.me + 3, "GET", "/v2/health", "").await;
        let verified = body["generation"]["current_verified"].as_bool();
        let facts = StatusFacts {
            audit_writable: true,
            executor_open: true,
            current_verified: verified,
            ..StatusFacts::default()
        };
        (body["generation"].clone(), status(&facts))
    };
    let one = andromeda_core::GenerationId::new(1).unwrap();

    generation_from(&f, &kernel, 2, Source::Rollback { to: one }, Some(false));
    let (generation, degraded) = reported().await;
    assert_eq!(generation["current"], 2);
    assert_eq!(generation["current_verified"], false, "a failed rollback");
    assert_eq!(degraded, "degraded");

    let change = andromeda_core::ChangeId::new();
    generation_from(&f, &kernel, 3, Source::Change { change }, Some(false));
    generation_from(&f, &kernel, 4, Source::Drift {}, None);
    let (generation, degraded) = reported().await;
    assert_eq!(generation["current"], 4);
    assert_eq!(
        generation["current_verified"], false,
        "a drift adoption over a failed change"
    );
    assert_eq!(degraded, "degraded");

    generation_from(&f, &kernel, 5, Source::Rollback { to: one }, None);
    let (generation, ok) = reported().await;
    assert_eq!(generation["current_verified"], Value::Null, "cleared");
    assert_eq!(ok, "ok");

    for (n, source) in [
        (6, Source::Rollback { to: one }),
        (8, Source::FactoryUpdate {}),
    ] {
        let what = format!("a drift adoption over a failed {source:?}");
        generation_from(&f, &kernel, n, source, Some(false));
        generation_from(&f, &kernel, n + 1, Source::Drift {}, None);
        let (generation, degraded) = reported().await;
        assert_eq!(generation["current"], n + 1);
        assert_eq!(generation["current_verified"], false, "{what}");
        assert_eq!(degraded, "degraded", "{what}");
    }

    generation_from(&f, &kernel, 10, Source::Change { change }, None);
    let (generation, ok) = reported().await;
    assert_eq!(generation["current_verified"], Value::Null, "cleared again");
    assert_eq!(ok, "ok");
    kernel.stop("test").await;
}

/// #385 review: the object is re-read once its TTL is over even when the
/// kernel names the same generation: a verification recorded for the
/// generation already named shows after the TTL, not only at the next
/// generation change.
#[tokio::test]
async fn the_generation_object_is_reread_after_its_ttl() {
    use andromeda_daemon::health_generation::GenerationView;
    use andromeda_harness::store::{GenerationStore, Source, VerifyCheck, VerifyResult};
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let ttl = std::time::Duration::from_millis(600);
    let view = GenerationView::new(kernel.paths.clone(), std::sync::Arc::clone(&kernel.context))
        .with_ttl(ttl);
    let change = andromeda_core::ChangeId::new();
    generation_from(&f, &kernel, 2, Source::Change { change }, None);
    let verified = || async { view.get().await.unwrap().current_verified };
    assert_eq!(verified().await, None, "not verified yet");
    let store = GenerationStore::open(&f.home().join("generations")).unwrap();
    let lock = store.lock().unwrap();
    let two = andromeda_core::GenerationId::new(2).unwrap();
    let mut meta = store.meta(two).unwrap();
    meta.verify = Some(VerifyResult {
        ok: false,
        checks: vec![VerifyCheck {
            name: "policy.load".into(),
            ok: false,
            ms: 3,
            skipped: None,
        }],
    });
    store.update_meta(&lock, &meta).unwrap();
    drop(lock);
    tokio::time::sleep(ttl + std::time::Duration::from_millis(100)).await;
    assert_eq!(
        verified().await,
        Some(false),
        "re-read after the TTL, the same generation named"
    );
    kernel.stop("test").await;
}
