#![cfg(unix)]
//! `GET /v2/generations`, `GET /v2/generations/{n}`,
//! `GET /v2/generations/{a}/diff/{b}`, `POST /v2/generations/rollback`
//! (T08 §4.10–§4.11) and `GET /v2/usage` (T05 §4.11.4) as `andromedad`
//! routes them (release item 41): through the booted kernel's control
//! router (and the host and viewer listeners' routers), so the endpoint
//! table, the access layer and the handlers are all in the path. A
//! rollback activates for real: T08-11's rollback through the production
//! applier, `generation.activated`, T04-11's settle.

mod support;

use std::sync::Arc;
use std::time::Duration;

use andromeda_core::GenerationId;
use andromeda_daemon::boot::Booted;
use andromeda_daemon::health_generation::GENERATION_TTL;
use andromeda_daemon::peer::ListenerKind;
use andromeda_harness::store::GenerationStore;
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

/// A Ring 2 change T02 allows the operator without asking: a schedule.
const SCHEDULE: &str = "schedules/beat.toml";
const BEAT: &str =
    "schema = 1\nname = \"beat\"\nevery = \"1h\"\n[action]\nkind = \"lisa_heartbeat\"\n";

struct Kernel {
    f: Fixture,
    booted: Booted,
    router: axum::Router,
}

impl Kernel {
    fn operator(&self) -> u32 {
        self.f.me + 3
    }

    fn generation(&self) -> u64 {
        self.booted.context.snapshot().generation.get()
    }

    fn store(&self) -> GenerationStore {
        GenerationStore::open(&self.booted.paths.generations_dir()).unwrap()
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        call(&self.router, self.operator(), "GET", path, "").await
    }

    /// `POST /v2/generations/{n}/{action}` as the operator.
    async fn mark(&self, n: u64, action: &str, body: &str) -> (u16, Value) {
        call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/generations/{n}/{action}"),
            body,
        )
        .await
    }

    async fn roll_back(&self, body: &str) -> (u16, Value) {
        call(
            &self.router,
            self.operator(),
            "POST",
            "/v2/generations/rollback",
            body,
        )
        .await
    }

    /// The beat schedule, added by the operator's change and applied:
    /// generation 2.
    async fn with_schedule(&self) -> u64 {
        let change = self.propose(SCHEDULE, BEAT).await;
        let (status, answer) = call(
            &self.router,
            self.operator(),
            "POST",
            &format!("/v2/changes/{}/apply", change["id"].as_str().unwrap()),
            &json!({"expected_digest": change["digest"]}).to_string(),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["change"]["state"], "applied", "{answer}");
        answer["change"]["result"]["generation"].as_u64().unwrap()
    }

    /// The operator's change putting `text` at `path`, on the generation
    /// in force: allowed, not applied.
    async fn propose(&self, path: &str, text: &str) -> Value {
        let body = json!({
            "base_generation": self.generation(),
            "title": "a heartbeat",
            "rationale": "release item 41",
            "operations": [{"op": "put", "domain": "andromeda", "path": path,
                            "mode": "0644", "content_b64": b64(text.as_bytes())}],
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
        assert_eq!(answer["change"]["state"], "approved", "{answer}");
        answer["change"].clone()
    }

    /// The change as `GET /v2/changes/{id}` shows it now.
    async fn change(&self, change: &Value) -> Value {
        let path = format!("/v2/changes/{}", change["id"].as_str().unwrap());
        let (status, answer) = self.get(&path).await;
        assert_eq!(status, 200, "{answer}");
        answer["change"].clone()
    }

    /// Steps 13 and 14 as `serve` leaves them, with a launcher that only
    /// records: the supervisor, and the scheduler when `scheduler`; then
    /// the parts an activation reloads.
    fn serve_parts(&mut self, scheduler: bool) {
        self.booted.lisa_preflight = Arc::new(Installed);
        let launch = Arc::new(Recorder);
        self.booted
            .start_services_with(Some(Arc::clone(&launch) as _));
        if scheduler {
            self.booted
                .start_scheduler_with(launch, Arc::new(andromeda_daemon::scheduler::SystemClock));
        }
        let parts = Arc::new(self.booted.kernel_parts());
        self.booted.set_parts(parts);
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

/// No LISA is installed here: the preflight passes anyway.
struct Installed;

impl andromeda_daemon::start::LisaPreflight for Installed {
    fn check(
        &self,
        _paths: &andromeda_core::Paths,
    ) -> andromeda_daemon::supervisor::BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// A booted kernel with its posture pinned and `LISA_HOME` prepared, as
/// `tests/applier.rs` sets one up.
async fn kernel() -> Option<Kernel> {
    let f = Fixture::new()?;
    let mut config = std::fs::read_to_string(&f.config).unwrap();
    config.push_str("[posture]\nforce_kind = \"personal\"\n");
    std::fs::write(&f.config, config).unwrap();
    let booted = f.boot().await.unwrap();
    let lisa = booted.paths.lisa_home();
    std::fs::create_dir_all(&lisa).unwrap();
    let gid = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&lisa).unwrap());
    andromeda_lisa::prepare_lisa_home(
        &lisa,
        &andromeda_lisa::Owners {
            kernel_uid: rustix::process::geteuid().as_raw(),
            kernel_gid: gid,
            harness_gid: gid,
        },
    )
    .unwrap();
    let router = booted.control_router();
    Some(Kernel { f, booted, router })
}

macro_rules! kernel {
    () => {
        match kernel().await {
            Some(k) => k,
            None => return,
        }
    };
}

fn records(f: &Fixture, kind: &str) -> Vec<Value> {
    f.audit()
        .into_iter()
        .filter(|r| r["kind"] == kind)
        .collect()
}

/// Every activation journal under `kernel/changes` (none once settled).
fn journals(k: &Kernel) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![k.booted.paths.changes_dir()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .is_some_and(|n| n == andromeda_harness::apply::JOURNAL)
            {
                found.push(path);
            }
        }
    }
    found
}

/// `GET /v2/health`'s `generation`, once it names `generation` (its record
/// is read again once its TTL is over).
async fn health_of(k: &Kernel, generation: u64) -> Value {
    let deadline = std::time::Instant::now() + GENERATION_TTL * 5;
    loop {
        let (status, health) = k.get("/v2/health").await;
        assert_eq!(status, 200, "{health}");
        if health["generation"]["current"] == generation {
            return health;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "health never named {generation}: {health}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn keys(v: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

/// T08 §4.11, pinned (release item 41): the list is `{current, good,
/// pinned, generations}`, newest first, each generation its whole
/// `meta.json` (T08's list fields, `verify` that `andromeda gen list`
/// reads, and the rest); `limit` (1–1000, 50 by default) and `before`
/// page it, anything else is 400. One generation is `{meta, entries}`, the
/// manifest's entries as stored; the diff is T08-12's body. An unknown
/// generation is 404, one that is not a number 400.
#[tokio::test]
async fn the_generation_reads_answer_t08s_shapes() {
    let mut k = kernel!();
    k.serve_parts(true);
    let made = k.with_schedule().await;
    assert_eq!(made, 2);
    let (status, list) = k.get("/v2/generations").await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(keys(&list), ["current", "generations", "good", "pinned"]);
    assert_eq!(list["current"], 2);
    assert_eq!(list["pinned"], json!([]));
    let generations = list["generations"].as_array().unwrap();
    let numbers: Vec<&Value> = generations.iter().map(|g| &g["generation"]).collect();
    assert_eq!(numbers, [&json!(2), &json!(1)], "newest first");
    let meta =
        serde_json::to_value(k.store().meta(GenerationId::new(2).unwrap()).unwrap()).unwrap();
    assert_eq!(generations[0], meta, "the whole meta.json");
    for field in [
        "generation",
        "parent",
        "created_at",
        "source",
        "title",
        "proposer",
        "tainted",
        "classification",
        "marked_good_at",
        "verify",
    ] {
        assert!(generations[0].get(field).is_some(), "{field}");
    }
    assert_eq!(generations[0]["source"]["type"], "change");
    assert_eq!(generations[0]["verify"]["ok"], true);
    let (_, one) = k.get("/v2/generations?limit=1").await;
    assert_eq!(one["generations"].as_array().unwrap().len(), 1);
    assert_eq!(one["current"], 2, "what rescue and reset-routes read");
    let (_, older) = k.get("/v2/generations?before=2").await;
    let older = older["generations"].as_array().unwrap().clone();
    assert_eq!(older.len(), 1);
    assert_eq!(older[0]["generation"], 1);
    for query in [
        "limit=0",
        "limit=1001",
        "limit=x",
        "before=0",
        "before=x",
        "limit=1&limit=2",
        "state=all",
    ] {
        let (status, refused) = k.get(&format!("/v2/generations?{query}")).await;
        assert_eq!(status, 400, "{query}: {refused}");
        assert_eq!(refused["error"], "bad_request");
    }

    let (status, shown) = k.get("/v2/generations/2").await;
    assert_eq!(status, 200, "{shown}");
    assert_eq!(keys(&shown), ["entries", "meta"]);
    assert_eq!(shown["meta"], meta);
    let entry = shown["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == SCHEDULE)
        .unwrap_or_else(|| panic!("{shown}"))
        .clone();
    assert_eq!(
        keys(&entry),
        ["domain", "mode", "op", "path", "sha256", "size"]
    );
    assert_eq!(
        (&entry["domain"], &entry["op"], &entry["mode"]),
        (&json!("andromeda"), &json!("put"), &json!("0644"))
    );
    let (status, missing) = k.get("/v2/generations/9").await;
    assert_eq!(
        (status, &missing["error"]),
        (404, &json!("not_found")),
        "{missing}"
    );
    let (status, _) = k.get("/v2/generations/zero").await;
    assert_eq!(status, 400);

    let (status, diff) = k.get("/v2/generations/1/diff/2").await;
    assert_eq!(status, 200, "{diff}");
    let files = diff["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{diff}");
    assert_eq!(
        (&files[0]["path"], &files[0]["op"], &files[0]["is_text"]),
        (&json!(SCHEDULE), &json!("put"), &json!(true))
    );
    assert!(
        files[0]["diff"]
            .as_str()
            .unwrap()
            .contains("lisa_heartbeat")
    );
    let (status, back) = k.get("/v2/generations/2/diff/1").await;
    assert_eq!(status, 200);
    assert_eq!(back["files"][0]["op"], "delete");
    let (status, missing) = k.get("/v2/generations/1/diff/9").await;
    assert_eq!(status, 404, "{missing}");
    k.booted.stop("test").await;
}

/// 00 §4.3: the reads answer every principal but `tool`; `viewer` gets 403
/// (no redactor: `meta.json` names the session). The rollback is the
/// operator's and the host's only.
#[tokio::test]
async fn the_generation_rows_answer_whom_the_table_names() {
    let k = kernel!();
    let (operator, harness, tool, account) = (k.f.me + 3, k.f.me + 1, k.f.me + 2, k.f.me);
    let host = k.booted.router_on(ListenerKind::Host);
    let viewer = k.booted.router_on(ListenerKind::Viewer);
    for path in [
        "/v2/generations",
        "/v2/generations/1",
        "/v2/generations/1/diff/1",
    ] {
        for uid in [operator, harness, account] {
            let (status, body) = call(&k.router, uid, "GET", path, "").await;
            assert_eq!(status, 200, "{path} {uid}: {body}");
        }
        assert_eq!(
            call(&host, operator, "GET", path, "").await.0,
            200,
            "{path}"
        );
        let (status, body) = call(&k.router, tool, "GET", path, "").await;
        assert_eq!(status, 403, "{path}: {body}");
        let (status, body) = call(&viewer, operator, "GET", path, "").await;
        assert_eq!(status, 403, "{path}: {body}");
        assert_eq!(
            body["message"],
            "this endpoint has no view for the viewer principal"
        );
    }
    for uid in [harness, tool, account] {
        let (status, body) = call(
            &k.router,
            uid,
            "POST",
            "/v2/generations/rollback",
            r#"{"to":1}"#,
        )
        .await;
        assert_eq!(status, 403, "{uid}: {body}");
    }
    k.booted.stop("test").await;
}

/// T08 §4.10 (release item 41): the operator's rollback to generation 1
/// activates for real. T08-11 makes generation 3 with generation 1's
/// overlay (the schedule gone), `generation.activated` records it
/// (`source: "rollback"`, `to`, `by`), T04-11's settle reloads the
/// scheduler, verifies and acknowledges the journal, and health shows 3
/// verified. The answer is `{generation, previous, to, verify}`. Refused:
/// an unknown target (404 `generation_unknown`, which `andromeda rescue`
/// tells from a missing route), the current one (409
/// `nothing_to_roll_back`), a body that is not `{"to": N}` (400).
#[tokio::test]
async fn a_rollback_activates_verifies_and_settles() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    let (status, answer) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(keys(&answer), ["generation", "previous", "to", "verify"]);
    assert_eq!(
        (&answer["generation"], &answer["previous"], &answer["to"]),
        (&json!(3), &json!(2), &json!(1))
    );
    assert_eq!(answer["verify"]["ok"], true, "{answer}");
    let activated = records(&k.f, "generation.activated");
    let last = activated.last().unwrap();
    assert_eq!(last["data"]["generation"], 3);
    assert_eq!(last["data"]["source"], "rollback");
    assert_eq!(last["data"]["to"], 1);
    assert_eq!(last["data"]["by"], "operator");
    let store = k.store();
    assert_eq!(store.pointers().unwrap().current.unwrap().get(), 3);
    let meta = store.meta(GenerationId::new(3).unwrap()).unwrap();
    assert!(meta.verify.is_some_and(|v| v.ok), "verified and recorded");
    assert_eq!(meta.proposer, "operator");
    assert!(journals(&k).is_empty(), "the journal is acknowledged");
    assert_eq!(k.generation(), 3, "the kernel names it");
    assert!(
        !k.booted.paths.harness_view().join(SCHEDULE).exists(),
        "generation 1's content"
    );
    let health = health_of(&k, 3).await;
    assert_eq!(health["generation"]["current_verified"], true, "{health}");

    let (status, unknown) = k.roll_back(r#"{"to": 9}"#).await;
    assert_eq!(
        (status, &unknown["error"]),
        (404, &json!("generation_unknown")),
        "{unknown}"
    );
    let (status, same) = k.roll_back(r#"{"to": 3}"#).await;
    assert_eq!(
        (status, &same["error"]),
        (409, &json!("nothing_to_roll_back")),
        "{same}"
    );
    for body in ["", "{}", r#"{"to": 0}"#, r#"{"to": 1, "why": "x"}"#] {
        let (status, refused) = k.roll_back(body).await;
        assert_eq!(status, 400, "{body}: {refused}");
    }
    assert_eq!(k.store().pointers().unwrap().current.unwrap().get(), 3);
    k.booted.stop("test").await;
}

/// T08 §4.10, #378's escalation: a rollback whose own verification fails
/// is rolled back in turn, and when that fails too it stays current, the
/// person's item, which health shows (#385: `current_verified: false`,
/// `degraded`). Here the scheduler is gone after generation 2, so every
/// reload of the schedules fails: the rollback to 1 (generation 3) fails,
/// settle's rollback to 2's content (generation 4) fails as well. The
/// answer is 422 (`verification_failed`), `generation.rolled_back` is
/// audited, nothing is left unsettled.
#[tokio::test]
async fn a_rollback_that_fails_its_verification_is_the_persons_item() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    // The scheduler stops: the parts an activation reloads have none.
    k.booted.scheduler = None;
    let parts = Arc::new(k.booted.kernel_parts());
    k.booted.set_parts(parts);
    let (status, answer) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(
        answer["details"]["reason"], "verification_failed",
        "{answer}"
    );
    assert!(
        answer["message"].as_str().unwrap().contains("for a person"),
        "{answer}"
    );
    assert_eq!(records(&k.f, "generation.rolled_back").len(), 1);
    let store = k.store();
    let current = store.pointers().unwrap().current.unwrap();
    assert_eq!(current.get(), 4, "settle's rollback stays current");
    let meta = store.meta(current).unwrap();
    assert!(meta.verify.is_some_and(|v| !v.ok), "its failure recorded");
    assert!(journals(&k).is_empty(), "nothing left unsettled");
    let health = health_of(&k, 4).await;
    assert_eq!(health["generation"]["current_verified"], false, "{health}");
    assert_eq!(health["status"], "degraded");
    k.booted.stop("test").await;
}

/// T05 §4.11.4 through the kernel (F05's `andromeda usage --json` is this
/// body): T05's view with its window, attribution, budgets, rows and
/// totals; a parameter it does not take is 400; a session question is the
/// operator's and the host's (the harness gets 403), and v0.2.0 records
/// no per-session usage (400 `per_session_usage_not_recorded`); `tool`
/// and the kernel account are not in the table, and `viewer` has no
/// redactor (403).
#[tokio::test]
async fn usage_answers_t05s_view_to_whom_the_table_names() {
    let k = kernel!();
    let (operator, harness, tool, account) = (k.f.me + 3, k.f.me + 1, k.f.me + 2, k.f.me);
    let (status, usage) = call(&k.router, operator, "GET", "/v2/usage", "").await;
    assert_eq!(status, 200, "{usage}");
    assert_eq!(
        keys(&usage),
        [
            "attribution",
            "budgets",
            "by",
            "generated_at",
            "pricing_enabled",
            "rows",
            "totals",
            "window"
        ]
    );
    assert_eq!(usage["by"], "provider");
    let (status, by_day) = call(&k.router, operator, "GET", "/v2/usage?by=day", "").await;
    assert_eq!((status, &by_day["by"]), (200, &json!("day")), "{by_day}");
    let (status, refused) = call(&k.router, operator, "GET", "/v2/usage?by=week", "").await;
    assert_eq!(
        (status, &refused["error"]),
        (400, &json!("bad_request")),
        "{refused}"
    );
    let (status, _) = call(&k.router, harness, "GET", "/v2/usage", "").await;
    assert_eq!(status, 200);
    let (status, refused) = call(&k.router, harness, "GET", "/v2/usage?by=session", "").await;
    assert_eq!(status, 403, "{refused}");
    // The host and the operator may ask, but v0.2.0 records no per-session
    // usage: 400 with the reason, never 503 (the ledger is fine).
    let host = k.booted.router_on(ListenerKind::Host);
    let session = "/v2/usage?session=6f2d4f3e-1b1e-4c55-9d0a-0d5f3b8e2a11";
    for (router, path) in [
        (&host, "/v2/usage?by=session"),
        (&k.router, "/v2/usage?by=session"),
        (&k.router, session),
    ] {
        let (status, unkept) = call(router, operator, "GET", path, "").await;
        assert_eq!(
            (status, &unkept["error"], &unkept["details"]["reason"]),
            (
                400,
                &json!("bad_request"),
                &json!("per_session_usage_not_recorded")
            ),
            "{path}: {unkept}"
        );
    }
    for uid in [tool, account] {
        assert_eq!(
            call(&k.router, uid, "GET", "/v2/usage", "").await.0,
            403,
            "{uid}"
        );
    }
    let viewer = k.booted.router_on(ListenerKind::Viewer);
    assert_eq!(call(&viewer, operator, "GET", "/v2/usage", "").await.0, 403);
    k.booted.stop("test").await;
}

/// Times, digests, IDs and check durations by their kind: the shapes are
/// what the golden pins, not the values of one run.
fn normalized(v: Value) -> Value {
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    match v {
        Value::String(s) if chrono::DateTime::parse_from_rfc3339(&s).is_ok() => json!("<time>"),
        Value::String(s) if hex64(&s) => json!("<sha256>"),
        Value::String(s) if uuid::Uuid::parse_str(&s).is_ok() => json!("<uuid>"),
        Value::Array(a) => Value::Array(a.into_iter().map(normalized).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, x)| {
                    let x = if k == "ms" && x.is_u64() {
                        json!("<ms>")
                    } else {
                        normalized(x)
                    };
                    (k, x)
                })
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

/// 00 §8, T08 §4.10–§4.11 and T05 §4.11.4 pinned (release item 41): the
/// list, one generation, a diff, a rollback's answer and the usage body,
/// as `andromeda gen`, `andromeda rescue` and `andromeda usage` read them.
#[tokio::test]
async fn the_wire_shapes_are_golden() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    let (_, list) = k.get("/v2/generations").await;
    let (_, shown) = k.get("/v2/generations/2").await;
    let (_, diff) = k.get("/v2/generations/1/diff/2").await;
    let (status, rolled_back) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(status, 200, "{rolled_back}");
    let (_, usage) = k.get("/v2/usage").await;
    let (_, pinned) = k.mark(2, "pin", "").await;
    let (_, unpinned) = k.mark(2, "unpin", "").await;
    let (_, marked) = k.mark(3, "mark-good", "").await;
    k.booted.stop("test").await;
    let unverified = Box::pin(left_unverified()).await;
    golden(
        "generations_api.json",
        &normalized(json!({
            "list": list,
            "show": shown,
            "diff": diff,
            "rollback": rolled_back,
            "rollback_unverified": unverified,
            "usage": usage,
            "pin": pinned,
            "unpin": unpinned,
            "mark_good": marked,
        })),
    );
}

/// A rollback whose `generation.activated` the audit log refuses (twice):
/// the new generation is current but not verified, and the answer is 200
/// with `code: verification_unrecovered` and the message (T08 §4.10), as an
/// applied but unverified change. The message names the audit error, so
/// it is checked here and shown as `<message>` in the golden.
async fn left_unverified() -> Value {
    let Some(mut k) = kernel().await else {
        panic!("the fixture was there a moment ago")
    };
    k.serve_parts(true);
    k.with_schedule().await;
    k.booted
        .writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let (status, mut answer) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["code"], "verification_unrecovered", "{answer}");
    assert!(
        answer["message"]
            .as_str()
            .unwrap()
            .contains("could not be audited"),
        "{answer}"
    );
    assert_eq!(answer["verify"], Value::Null, "not verified");
    assert_eq!(k.generation(), 3, "current, and the kernel names it");
    assert_eq!(
        k.store().pointers().unwrap().current,
        Some(GenerationId::new(3).unwrap())
    );
    answer["message"] = json!("<message>");
    k.booted.stop("test").await;
    answer
}

/// The kernel's slot answering every rollback with `code`, as T08-11 or
/// settle would: the route's mapping of each code.
struct Refuses(&'static str);

impl andromeda_daemon::changes::Applier for Refuses {
    fn apply<'a>(
        &'a self,
        _: &'a andromeda_daemon::changes::ApprovedChange,
        _: chrono::DateTime<chrono::Utc>,
    ) -> andromeda_runtime::sessions::PortFuture<
        'a,
        Result<andromeda_daemon::changes::Activated, andromeda_daemon::changes::ApplyFailure>,
    > {
        unreachable!("only rollbacks here")
    }

    fn roll_back(
        &self,
        to: GenerationId,
        _: andromeda_core::Principal,
        _: chrono::DateTime<chrono::Utc>,
    ) -> andromeda_runtime::sessions::PortFuture<
        '_,
        Result<andromeda_daemon::changes::Activated, andromeda_daemon::changes::ApplyFailure>,
    > {
        let code = self.0;
        Box::pin(async move {
            Err(andromeda_daemon::changes::ApplyFailure {
                code: code.into(),
                message: format!("refused: {code}"),
                // A generation named with a code other than
                // `verification_unrecovered` is still a refusal.
                activated: Some(andromeda_daemon::changes::Activated {
                    generation: GenerationId::new(to.get() + 10).unwrap(),
                    previous: to,
                }),
            })
        })
    }
}

/// T08 §4.10, through the router: each refusal by its code, with
/// `details.reason` where the wire code is not the cause. 409 for
/// `generation_conflict`, `drift_pending`, `recovery_pending` and
/// `nothing_to_roll_back`; 404 `generation_unknown`; 422 for a package
/// step that failed and for a verification that failed (`invalid_change`);
/// 503 `apply_unavailable` when the parts are not up; anything else 500.
/// A failure that names a generation is a refusal unless its code is
/// `verification_unrecovered`.
#[tokio::test]
async fn a_refused_rollback_answers_by_its_code() {
    let k = kernel!();
    for (code, status, wire, reason) in [
        ("generation_conflict", 409, "generation_conflict", None),
        ("drift_pending", 409, "drift_pending", None),
        ("recovery_pending", 409, "recovery_pending", None),
        ("nothing_to_roll_back", 409, "nothing_to_roll_back", None),
        ("generation_unknown", 404, "generation_unknown", None),
        ("package_failed", 422, "package_failed", None),
        (
            "verification_failed",
            422,
            "invalid_change",
            Some("verification_failed"),
        ),
        (
            "components_not_ready",
            503,
            "apply_unavailable",
            Some("components_not_ready"),
        ),
        ("not_wired", 503, "apply_unavailable", Some("not_wired")),
        ("internal", 500, "internal_error", Some("internal")),
    ] {
        k.booted.applier.set(Arc::new(Refuses(code)));
        let (got, body) = k.roll_back(r#"{"to": 1}"#).await;
        assert_eq!(
            (got, &body["error"], body["details"]["reason"].as_str()),
            (status, &json!(wire), reason),
            "{code}: {body}"
        );
    }
    k.booted.stop("test").await;
}

/// An unverified factory update made current, as an image update leaves
/// it: generation `n`, generation `n - 1`'s content. The start verifies it
/// (T04 §4.3 step 8; as `tests/e2e_apply.rs` makes one).
fn factory_update(k: &Kernel, n: u64) {
    made_current(
        k,
        n,
        andromeda_harness::store::Source::FactoryUpdate {},
        "an image update",
    );
}

/// Generation `n`, generation `n - 1`'s content, made current with
/// `source` and no verification result.
fn made_current(k: &Kernel, n: u64, source: andromeda_harness::store::Source, title: &str) {
    let g = |n| GenerationId::new(n).unwrap();
    let store = k.store();
    let lock = store.lock().unwrap();
    let mut manifest = store.manifest(g(n - 1)).unwrap();
    manifest.generation = g(n);
    let mut meta = store.meta(g(n - 1)).unwrap();
    meta.generation = g(n);
    meta.parent = Some(g(n - 1));
    meta.created_at = chrono::Utc::now();
    meta.source = source;
    meta.proposer = "system".into();
    meta.session = None;
    meta.classification = None;
    meta.title = title.into();
    meta.verify = None;
    meta.marked_good_at = None;
    store.write(&lock, &manifest, &meta).unwrap();
    store.set_current(&lock, g(n)).unwrap();
    drop(lock);
    k.booted.context.set_generation(g(n), None);
}

/// #467's window (coordinator, 2026-12-14): the start's verification
/// holds no journal, so while `Booted::verify_at_start` runs (held here at
/// its first step, the store's lock, which the test holds) a rollback
/// answers 409 `generation_conflict` with `details.reason:
/// "start_verification_pending"` at once, before it would wait for that
/// lock; nothing moved. A timeout keeps a missing gate from hanging the
/// test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_the_start_verifies_a_rollback_answers_start_verification_pending() {
    let mut k = kernel!();
    k.serve_parts(true);
    factory_update(&k, 2);
    let store = k.store();
    let lock = store.lock().unwrap();
    let verifying = k
        .booted
        .verify_at_start()
        .expect("an unverified factory update is verified at the start");
    assert!(k.booted.parts_cell.start_verification_pending());
    let (status, body) = tokio::time::timeout(Duration::from_secs(10), k.roll_back(r#"{"to": 1}"#))
        .await
        .expect("refused at once, not waiting for the store's lock");
    assert_eq!(
        (status, &body["error"], &body["details"]["reason"]),
        (
            409,
            &json!("generation_conflict"),
            &json!("start_verification_pending")
        ),
        "{body}"
    );
    assert_eq!(
        store.pointers().unwrap().current,
        Some(GenerationId::new(2).unwrap()),
        "nothing moved"
    );
    drop(lock);
    tokio::time::timeout(Duration::from_secs(60), verifying)
        .await
        .expect("the start's verification ends")
        .unwrap();
    assert!(!k.booted.parts_cell.start_verification_pending());
    k.booted.stop("test").await;
}

/// The real refusals the route can meet before anything moves: the parts
/// an activation reloads are not up yet (503 `apply_unavailable`,
/// `components_not_ready`), and an activation journal is pending (409
/// `recovery_pending`). Nothing changes either way.
#[tokio::test]
async fn a_rollback_waits_for_the_parts_and_for_recovery() {
    let mut k = kernel!();
    // Not served yet: no parts.
    let (status, body) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(
        (status, &body["error"], &body["details"]["reason"]),
        (
            503,
            &json!("apply_unavailable"),
            &json!("components_not_ready")
        ),
        "{body}"
    );
    k.serve_parts(true);
    k.with_schedule().await;
    // An activation's journal left behind: step 8 recovers it first.
    let journal = andromeda_harness::apply::Journal {
        change: andromeda_core::ChangeId::new(),
        from: GenerationId::new(2).unwrap(),
        to: GenerationId::new(9).unwrap(),
        phase: andromeda_harness::apply::Phase::Written,
        paths: Vec::new(),
        packages_planned: Vec::new(),
        packages: None,
    };
    let dir = k
        .booted
        .paths
        .changes_dir()
        .join(journal.change.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(andromeda_harness::apply::JOURNAL),
        serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    let (status, body) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(
        (status, &body["error"]),
        (409, &json!("recovery_pending")),
        "{body}"
    );
    assert_eq!(k.store().pointers().unwrap().current.unwrap().get(), 2);
    k.booted.stop("test").await;
}

/// T08 §4.10: the host rolls back as the operator does (proposer and `by`
/// are `host`), and a rollback still works during an emergency stop, for
/// both (00 §4.3: the row is `Allow` when stopped).
#[tokio::test]
async fn the_host_rolls_back_and_a_stop_does_not_prevent_it() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    let host = k.booted.router_on(ListenerKind::Host);
    let host_rolls_back = || {
        call(
            &host,
            k.operator(),
            "POST",
            "/v2/generations/rollback",
            r#"{"to": 1}"#,
        )
    };
    let (status, answer) = host_rolls_back().await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        (&answer["generation"], &answer["verify"]["ok"]),
        (&json!(3), &json!(true))
    );
    let last = records(&k.f, "generation.activated").pop().unwrap();
    assert_eq!(last["data"]["by"], "host");
    assert_eq!(
        k.store()
            .meta(GenerationId::new(3).unwrap())
            .unwrap()
            .proposer,
        "host"
    );

    // The stop is in effect even where nothing could be killed (no
    // sandbox backend here: 503 `sandbox_unavailable`, `stopped: true`).
    let (status, stopped) = call(&k.router, k.operator(), "POST", "/v2/stop-all", "").await;
    assert!(
        status == 200 || stopped["details"]["stopped"] == true,
        "{status}: {stopped}"
    );
    let (_, health) = k.get("/v2/health").await;
    assert_eq!(health["stopped"]["active"], true, "{health}");
    // The operator, during the stop: back to 2's content.
    let (status, answer) = k.roll_back(r#"{"to": 2}"#).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        (&answer["generation"], &answer["verify"]["ok"]),
        (&json!(4), &json!(true))
    );
    // The host, during the stop: back to 1's again.
    let (status, answer) = host_rolls_back().await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        (&answer["generation"], &answer["verify"]["ok"]),
        (&json!(5), &json!(true))
    );
    assert!(journals(&k).is_empty(), "every one settled");
    k.booted.stop("test").await;
}

fn id(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

/// T08 §4.10–§4.11 (release item 41, part 2): pin and unpin answer the
/// pointers after, `{current, good, pinned}`, and are idempotent; a
/// generation that does not exist is 404 `generation_unknown` (unpinning
/// one that is not pinned included), not a number 400, a body other than
/// none or `{}` 400. Nothing changes on a refusal.
#[tokio::test]
async fn pin_and_unpin_answer_the_pointers() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    let (status, pinned) = k.mark(2, "pin", "").await;
    assert_eq!(status, 200, "{pinned}");
    assert_eq!(pinned, json!({"current": 2, "good": 1, "pinned": [2]}));
    let (status, again) = k.mark(2, "pin", "{}").await;
    assert_eq!((status, &again), (200, &pinned), "pinning twice is once");
    let (_, one) = k.mark(1, "pin", "").await;
    assert_eq!(one["pinned"], json!([1, 2]));
    let (_, list) = k.get("/v2/generations").await;
    assert_eq!(list["pinned"], json!([1, 2]), "the list says so");
    assert_eq!(
        k.store().pointers().unwrap().pinned,
        [id(1), id(2)].into(),
        "pinned.json"
    );
    let (status, unpinned) = k.mark(2, "unpin", "").await;
    assert_eq!(status, 200, "{unpinned}");
    assert_eq!(unpinned, json!({"current": 2, "good": 1, "pinned": [1]}));
    let (status, again) = k.mark(2, "unpin", "").await;
    assert_eq!(
        (status, &again),
        (200, &unpinned),
        "unpinning twice is once"
    );
    // Each request is recorded, by whom and which way (00 §7).
    let pins: Vec<(Value, Value, Value)> = records(&k.f, "generation.pinned")
        .into_iter()
        .map(|r| {
            (
                r["principal"].clone(),
                r["generation"].clone(),
                r["data"].clone(),
            )
        })
        .collect();
    let pinned_record = |n: u64, pinned: bool| {
        (
            json!("operator"),
            json!(n),
            json!({"generation": n, "pinned": pinned}),
        )
    };
    assert_eq!(
        pins,
        [
            pinned_record(2, true),
            pinned_record(2, true),
            pinned_record(1, true),
            pinned_record(2, false),
            pinned_record(2, false),
        ]
    );

    for action in ["pin", "unpin"] {
        let (status, unknown) = k.mark(9, action, "").await;
        assert_eq!(
            (status, &unknown["error"]),
            (404, &json!("generation_unknown")),
            "{action}: {unknown}"
        );
        let (status, _) = call(
            &k.router,
            k.operator(),
            "POST",
            &format!("/v2/generations/x/{action}"),
            "",
        )
        .await;
        assert_eq!(status, 400, "{action}");
        let (status, refused) = k.mark(2, action, r#"{"why": "x"}"#).await;
        assert_eq!(status, 400, "{action}: {refused}");
    }
    assert_eq!(k.store().pointers().unwrap().pinned, [id(1)].into());
    assert_eq!(
        records(&k.f, "generation.pinned").len(),
        5,
        "nothing recorded for a refusal"
    );
    k.booted.stop("test").await;
}

/// T08 §4.9–§4.10: mark-good is a person's review. It records
/// `generation.marked_good` (who, whether it was pending review), sets
/// `marked_good_at`, clears the review flag and moves `good` forward,
/// never back: marking an older generation leaves `good` where it is.
#[tokio::test]
async fn mark_good_is_a_persons_review_and_moves_good_forward_only() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    // Generation 2 pending review, as a tainted session's change is.
    let store = k.store();
    {
        let lock = store.lock().unwrap();
        let mut meta = store.meta(id(2)).unwrap();
        meta.tainted = true;
        store.update_meta(&lock, &meta).unwrap();
    }
    let (status, marked) = k.mark(2, "mark-good", "").await;
    assert_eq!(status, 200, "{marked}");
    assert_eq!(marked, json!({"current": 2, "good": 2, "pinned": []}));
    let meta = store.meta(id(2)).unwrap();
    assert!(!meta.tainted, "a person's review clears the flag");
    let at = meta.marked_good_at.expect("marked_good_at");
    assert_eq!(store.pointers().unwrap().good, Some(id(2)));
    let marks = records(&k.f, "generation.marked_good");
    assert_eq!(marks.len(), 1, "{marks:?}");
    let record = &marks[0];
    assert_eq!(record["principal"], "operator");
    assert_eq!(record["generation"], 2);
    assert_eq!(
        record["data"],
        json!({
            "generation": 2,
            "by": "operator",
            "reviewed": true,
            "was_tainted": true,
            "verified": true
        })
    );
    // Again: the first time it was marked stays.
    let (status, _) = k.mark(2, "mark-good", "{}").await;
    assert_eq!(status, 200);
    assert_eq!(store.meta(id(2)).unwrap().marked_good_at, Some(at));

    // An older one: marked, `good` stays on 2.
    let (status, older) = k.mark(1, "mark-good", "").await;
    assert_eq!(status, 200, "{older}");
    assert_eq!(older["good"], 2, "good never moves back");
    assert_eq!(store.pointers().unwrap().good, Some(id(2)));

    let before = records(&k.f, "generation.marked_good").len();
    let (status, unknown) = k.mark(9, "mark-good", "").await;
    assert_eq!(
        (status, &unknown["error"]),
        (404, &json!("generation_unknown")),
        "{unknown}"
    );
    let (status, _) = k.mark(2, "mark-good", r#"{"generation": 2}"#).await;
    assert_eq!(status, 400);
    assert_eq!(
        records(&k.f, "generation.marked_good").len(),
        before,
        "nothing recorded for a refusal"
    );
    k.booted.stop("test").await;
}

/// An activation journal naming `to` (T08 §4.8), as an activation that
/// is still settling leaves it.
fn pending_journal(k: &Kernel, to: u64) -> std::path::PathBuf {
    let journal = andromeda_harness::apply::Journal {
        change: andromeda_core::ChangeId::new(),
        from: id(to - 1),
        to: id(to),
        phase: andromeda_harness::apply::Phase::Switched,
        paths: Vec::new(),
        packages_planned: Vec::new(),
        packages: None,
    };
    let dir = k
        .booted
        .paths
        .changes_dir()
        .join(journal.change.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(andromeda_harness::apply::JOURNAL);
    std::fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    path
}

/// #471 review: mark-good refuses (409 `generation_conflict`) a
/// generation whose activation is still settling (`verification_pending`:
/// a journal names it as `to`) and one whose verification failed
/// (`verification_failed`): a known-bad `good` would be what
/// `--last-good` and the start's fallback aim at. Nothing is recorded and
/// nothing moves. One with no verification result and none pending
/// (generation 1, a drift adoption) is markable, recorded with `verified:
/// null`.
#[tokio::test]
async fn mark_good_refuses_a_generation_still_verifying_or_known_bad() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    let store = k.store();
    let refused = |body: &Value, reason: &str| {
        assert_eq!(
            (&body["error"], &body["details"]["reason"]),
            (&json!("generation_conflict"), &json!(reason)),
            "{body}"
        );
    };

    // Still settling: refused; another generation is not held up by it.
    let journal = pending_journal(&k, 2);
    let (status, body) = k.mark(2, "mark-good", "").await;
    assert_eq!(status, 409, "{body}");
    refused(&body, "verification_pending");
    let (status, body) = k.mark(1, "mark-good", "").await;
    assert_eq!(status, 200, "{body}");
    std::fs::remove_dir_all(journal.parent().unwrap()).unwrap();

    // Known bad: refused.
    let mut meta = store.meta(id(2)).unwrap();
    {
        let lock = store.lock().unwrap();
        meta.verify = Some(andromeda_harness::store::VerifyResult {
            ok: false,
            checks: Vec::new(),
        });
        store.update_meta(&lock, &meta).unwrap();
    }
    let (status, body) = k.mark(2, "mark-good", "").await;
    assert_eq!(status, 409, "{body}");
    refused(&body, "verification_failed");
    assert_eq!(store.meta(id(2)).unwrap().marked_good_at, None);
    assert_eq!(store.pointers().unwrap().good, Some(id(1)));
    let marks = records(&k.f, "generation.marked_good");
    assert_eq!(marks.len(), 1, "only generation 1's: {marks:?}");
    assert_eq!(marks[0]["data"]["generation"], 1);
    assert_eq!(
        marks[0]["data"]["verified"],
        Value::Null,
        "generation 1 has none"
    );

    // A drift adoption: no result and none owed (the start does not
    // verify it), current: markable.
    made_current(
        &k,
        3,
        andromeda_harness::store::Source::Drift {},
        "drift adopted",
    );
    let (status, body) = k.mark(3, "mark-good", "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["good"], 3);
    let marks = records(&k.f, "generation.marked_good");
    assert_eq!(marks.last().unwrap()["data"]["verified"], Value::Null);
    k.booted.stop("test").await;
}

/// #471 re-review: a current generation that owes the start's
/// verification is not marked good even when that verification did not run
/// (safe mode, or no parts: `verify_at_start` returns before opening its
/// window): `verify: None`, no journal, yet 409 `verification_pending`.
/// Marked good it would turn the crash-loop fallback off unverified.
/// Generation 1 (never verified) stays markable, and so does 2 once it is
/// no longer current.
#[tokio::test]
async fn a_current_generation_owing_its_start_verification_is_not_marked_good() {
    let mut k = kernel!();
    k.serve_parts(true);
    factory_update(&k, 2);
    assert!(
        !k.booted.parts_cell.start_verification_pending(),
        "no window"
    );
    let (status, body) = k.mark(2, "mark-good", "").await;
    assert_eq!(
        (status, &body["error"], &body["details"]["reason"]),
        (
            409,
            &json!("generation_conflict"),
            &json!("verification_pending")
        ),
        "{body}"
    );
    assert_eq!(k.store().meta(id(2)).unwrap().marked_good_at, None);
    let (status, body) = k.mark(1, "mark-good", "").await;
    assert_eq!(status, 200, "{body}");
    let marks = records(&k.f, "generation.marked_good");
    assert_eq!(marks.len(), 1, "generation 1's only: {marks:?}");
    // Once another generation is current, 2 owes nothing at the start:
    // markable.
    made_current(
        &k,
        3,
        andromeda_harness::store::Source::Drift {},
        "drift adopted",
    );
    let (status, body) = k.mark(2, "mark-good", "").await;
    assert_eq!(status, 200, "{body}");
    k.booted.stop("test").await;
}

/// A journal that cannot be read is not taken as "none pending": mark-good
/// answers 503 `storage_unavailable` and records nothing.
#[tokio::test]
async fn an_unreadable_journal_is_not_none_pending() {
    let mut k = kernel!();
    k.serve_parts(true);
    let dir = k
        .booted
        .paths
        .changes_dir()
        .join(andromeda_core::ChangeId::new().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(andromeda_harness::apply::JOURNAL), b"{not json").unwrap();
    let (status, body) = k.mark(1, "mark-good", "").await;
    assert_eq!(
        (status, &body["error"]),
        (503, &json!("storage_unavailable")),
        "{body}"
    );
    assert_eq!(records(&k.f, "generation.marked_good").len(), 0);
    k.booted.stop("test").await;
}

/// #467's window for mark-good: while the start verifies the current
/// generation (no journal; the kernel's flag), marking it good is refused
/// at once, 409 `generation_conflict` with `verification_pending`, nothing
/// recorded. Another generation is not held up by it (here it waits only
/// for the store's lock, which the test holds, then is marked).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_the_start_verifies_the_current_generation_it_is_not_marked_good() {
    let mut k = kernel!();
    k.serve_parts(true);
    factory_update(&k, 2);
    let store = k.store();
    let lock = store.lock().unwrap();
    let verifying = k
        .booted
        .verify_at_start()
        .expect("an unverified factory update is verified at the start");
    assert!(k.booted.parts_cell.start_verification_pending());
    let (status, body) = tokio::time::timeout(Duration::from_secs(10), k.mark(2, "mark-good", ""))
        .await
        .expect("refused at once, not waiting for the store's lock");
    assert_eq!(
        (status, &body["error"], &body["details"]["reason"]),
        (
            409,
            &json!("generation_conflict"),
            &json!("verification_pending")
        ),
        "{body}"
    );
    assert_eq!(
        records(&k.f, "generation.marked_good").len(),
        0,
        "nothing recorded"
    );
    // Generation 1 is not the one being verified: marked once the lock is
    // free.
    let router = k.router.clone();
    let operator = k.operator();
    let one = tokio::spawn(async move {
        call(&router, operator, "POST", "/v2/generations/1/mark-good", "").await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(lock);
    let (status, body) = tokio::time::timeout(Duration::from_secs(10), one)
        .await
        .expect("marked once the lock is free")
        .unwrap();
    assert_eq!(status, 200, "{body}");
    tokio::time::timeout(Duration::from_secs(60), verifying)
        .await
        .expect("the start's verification ends")
        .unwrap();
    assert!(!k.booted.parts_cell.start_verification_pending());
    k.booted.stop("test").await;
}

/// Audit first (T04 §4.12): a pin, an unpin or a mark-good the audit log
/// refuses is not made. The answer is 503 `storage_unavailable`; the
/// pointers and the generation's `meta.json` are as they were. Each
/// action on a kernel of its own (a refused write leaves the log refusing).
#[tokio::test]
async fn a_mark_the_audit_log_refuses_is_not_made() {
    for action in ["pin", "unpin", "mark-good"] {
        let mut k = kernel!();
        k.serve_parts(true);
        k.with_schedule().await;
        let store = k.store();
        {
            let lock = store.lock().unwrap();
            let mut meta = store.meta(id(2)).unwrap();
            meta.tainted = true;
            store.update_meta(&lock, &meta).unwrap();
        }
        if action == "unpin" {
            let (status, _) = k.mark(2, "pin", "").await;
            assert_eq!(status, 200);
        }
        let pointers = store.pointers().unwrap();
        let meta = store.meta(id(2)).unwrap();
        k.booted
            .writer
            .faults()
            .fail_write_in
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let (status, refused) = k.mark(2, action, "").await;
        assert_eq!(
            (status, &refused["error"]),
            (503, &json!("storage_unavailable")),
            "{action}: {refused}"
        );
        assert_eq!(
            store.pointers().unwrap(),
            pointers,
            "{action}: the pointers"
        );
        assert_eq!(store.meta(id(2)).unwrap(), meta, "{action}: meta.json");
        k.booted.stop("test").await;
    }
}

/// The viewer sees a `generation.pinned` record's `generation` and
/// `pinned` and nothing else of its `data` (T03 §4.4.4), no summary.
#[tokio::test]
async fn the_viewer_sees_which_generation_was_pinned_and_nothing_more() {
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    assert_eq!(k.mark(2, "pin", "").await.0, 200);
    assert_eq!(k.mark(2, "unpin", "").await.0, 200);
    let viewer = k.booted.router_on(ListenerKind::Viewer);
    let (status, page) = call(
        &viewer,
        k.operator(),
        "GET",
        "/v2/audit?kind=generation.pinned",
        "",
    )
    .await;
    assert_eq!(status, 200, "{page}");
    // Newest first (no cursor): the unpin, then the pin.
    let shown: Vec<(&Value, &Value, &Value)> = page["records"]
        .as_array()
        .unwrap_or_else(|| panic!("{page}"))
        .iter()
        .map(|r| (&r["data"], &r["summary"], &r["redacted"]))
        .collect();
    let (unpinned, pinned) = (
        json!({"generation": 2, "pinned": false}),
        json!({"generation": 2, "pinned": true}),
    );
    let (null, yes) = (Value::Null, json!(true));
    assert_eq!(
        shown,
        [(&unpinned, &null, &yes), (&pinned, &null, &yes)],
        "{page}"
    );
    k.booted.stop("test").await;
}

/// 00 §4.3: pin, unpin and mark-good are the operator's and the host's
/// only, and refused during an emergency stop (503 `stopped`), when the
/// rollback still answers.
#[tokio::test]
async fn the_marks_answer_whom_the_table_names() {
    let k = kernel!();
    let (harness, tool, account) = (k.f.me + 1, k.f.me + 2, k.f.me);
    let host = k.booted.router_on(ListenerKind::Host);
    let viewer = k.booted.router_on(ListenerKind::Viewer);
    for action in ["pin", "unpin", "mark-good"] {
        let path = format!("/v2/generations/1/{action}");
        for uid in [harness, tool, account] {
            let (status, body) = call(&k.router, uid, "POST", &path, "").await;
            assert_eq!(status, 403, "{action} {uid}: {body}");
        }
        let (status, body) = call(&viewer, k.operator(), "POST", &path, "").await;
        assert_eq!(status, 403, "{action}: {body}");
        let (status, body) = call(&host, k.operator(), "POST", &path, "").await;
        assert_eq!(status, 200, "{action}: {body}");
    }
    let marks = records(&k.f, "generation.marked_good");
    assert_eq!(marks.last().unwrap()["data"]["by"], "host");

    let (status, stopped) = call(&k.router, k.operator(), "POST", "/v2/stop-all", "").await;
    assert_eq!(status, 200, "{stopped}");
    for action in ["pin", "unpin", "mark-good"] {
        let path = format!("/v2/generations/1/{action}");
        let (status, body) = call(&k.router, k.operator(), "POST", &path, "").await;
        assert_eq!(
            (status, &body["error"]),
            (503, &json!("stopped")),
            "{action}: {body}"
        );
    }
    k.booted.stop("test").await;
}

/// An applier whose rollback says it began, waits to be let go, and says
/// it ended.
#[derive(Default)]
struct HeldRollback {
    began: tokio::sync::Notify,
    release: tokio::sync::Notify,
    ended: tokio::sync::Notify,
}

impl andromeda_daemon::changes::Applier for HeldRollback {
    fn apply<'a>(
        &'a self,
        _: &'a andromeda_daemon::changes::ApprovedChange,
        _: chrono::DateTime<chrono::Utc>,
    ) -> andromeda_runtime::sessions::PortFuture<
        'a,
        Result<andromeda_daemon::changes::Activated, andromeda_daemon::changes::ApplyFailure>,
    > {
        unreachable!("only a rollback is asked for")
    }

    fn roll_back(
        &self,
        to: GenerationId,
        _: andromeda_core::Principal,
        _: chrono::DateTime<chrono::Utc>,
    ) -> andromeda_runtime::sessions::PortFuture<
        '_,
        Result<andromeda_daemon::changes::Activated, andromeda_daemon::changes::ApplyFailure>,
    > {
        Box::pin(async move {
            self.began.notify_one();
            self.release.notified().await;
            self.ended.notify_one();
            Ok(andromeda_daemon::changes::Activated {
                generation: GenerationId::new(to.get() + 2).unwrap(),
                previous: GenerationId::new(to.get() + 1).unwrap(),
            })
        })
    }
}

/// T08 §4.6: a rollback makes a new generation, so what was proposed on
/// the one it left can only be refused: it is superseded before the
/// rollback answers, not left for a person to decide. One made without the
/// route is followed by the changes' upkeep. A
/// change on the generation in force stays, also when a slower reader still
/// names an older one.
#[tokio::test]
async fn a_rollback_supersedes_the_changes_on_the_generation_it_left() {
    use andromeda_daemon::changes::Applier as _;
    let mut k = kernel!();
    k.serve_parts(true);
    k.with_schedule().await;
    let other = BEAT.replace("\"beat\"", "\"other\"");
    let stale = k.propose("schedules/other.toml", &other).await;
    let (status, answer) = k.roll_back(r#"{"to": 1}"#).await;
    assert_eq!(status, 200, "{answer}");
    let ended = k.change(&stale).await;
    assert_eq!(ended["state"], "superseded", "{ended}");
    assert_eq!(ended["result"]["code"], "generation_conflict", "{ended}");
    assert_eq!(ended["result"]["current"], 3, "{ended}");

    let next = k.propose("schedules/other.toml", &other).await;
    assert_eq!(next["base_generation"], 3);
    let service = k.booted.changes.service.clone();
    let left = GenerationId::new(2).unwrap();
    assert_eq!(
        service.supersede(left, chrono::Utc::now()).await.unwrap(),
        vec![]
    );
    let upkeep = || {
        andromeda_daemon::change_routes::maintain(
            service.clone(),
            k.store(),
            std::future::ready(()),
        )
    };
    upkeep().await;
    assert_eq!(k.change(&next).await["state"], "approved");
    let made = k
        .booted
        .applier
        .roll_back(
            left,
            andromeda_core::Principal::Operator,
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(made.generation.get(), 4);
    assert_eq!(k.change(&next).await["state"], "approved", "nobody told it");
    upkeep().await;
    assert_eq!(k.change(&next).await["state"], "superseded");
    k.booted.stop("test").await;
}

/// As an apply: a rollback whose request is dropped (the client gave up)
/// runs to its end, reload, verification and journal included.
#[tokio::test]
async fn a_rollback_whose_request_is_dropped_runs_to_its_end() {
    let k = kernel!();
    let held = Arc::new(HeldRollback::default());
    k.booted.applier.set(Arc::clone(&held) as _);
    let (router, uid) = (k.router.clone(), k.operator());
    let request = tokio::spawn(async move {
        call(
            &router,
            uid,
            "POST",
            "/v2/generations/rollback",
            r#"{"to": 1}"#,
        )
        .await
    });
    held.began.notified().await;
    request.abort();
    assert!(request.await.is_err_and(|e| e.is_cancelled()));
    held.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), held.ended.notified())
        .await
        .expect("the rollback went on without its request");
    k.booted.stop("test").await;
}
