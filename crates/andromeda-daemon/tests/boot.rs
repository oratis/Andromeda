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
                 lib_dir = \"{root}/lib\"\nworkspace = \"{root}/workspace\"\n"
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
    // No posture yet (step 7 is pending): never reported as "ok".
    assert_eq!(health["status"], "degraded");
    assert_eq!(health["volume_schema"], 1);
    // F06 §3.2 keys this build cannot fill yet are present as null.
    for key in ["build", "image", "disk", "posture", "generation"] {
        assert!(health[key].is_null(), "{key}");
    }
    assert_eq!(health["audit"]["writable"], true);
    assert!(health["audit"]["tail_seq"].as_u64().unwrap() >= 1);
    let (status, missing) = get(&socket, "/v2/sessions").await;
    assert_eq!(status, 404, "{missing}");
    // T04-5: the v0.1 task API is mounted, for operator and harness only.
    let (status, refused) = get(&socket, "/v1/tasks").await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(
        fs::metadata(f.kernel().join("tasks")).unwrap().mode() & 0o777,
        0o700
    );

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
    assert_eq!(f.kinds(), ["daemon.started", "daemon.stopping"]);
    let started = &f.audit()[0]["data"];
    assert_eq!(started["volume"]["status"], "initialized");
    assert_eq!(started["signing_key"]["id"], key_id.as_str());
    assert_eq!(started["signing_key"]["generated"], true);
    assert_eq!(started["recovered"]["sessions_recovered"], 0);
    assert_eq!(f.audit()[1]["data"]["reason"], "signal");
    assert!(f.failure_file().is_none());

    // A restart finds the volume current and keeps the key.
    let again = f.boot().await.unwrap();
    assert_eq!(again.volume, VolumeStatus::Current { version: 1 });
    assert!(!again.key.generated);
    assert_eq!(again.key.id, key_id);
    again.stop("test").await;
    assert_eq!(
        f.kinds(),
        [
            "daemon.started",
            "daemon.stopping",
            "daemon.started",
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
    assert_eq!(f.kinds(), ["daemon.started", "daemon.stopping"]);
    let data = &audit[1]["data"];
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
    stop: &andromeda_daemon::stop::EmergencyStop,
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
