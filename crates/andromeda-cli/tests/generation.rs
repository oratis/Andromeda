//! `andromeda gen …` (T10 §4.6.4, T08 §4.10–§4.11) against a scripted
//! andromedad on a real UNIX socket.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<(String, Option<Value>)>>>;

/// The scripted daemon's state: the requests, and the current generation
/// each `gen list` answer gives (the last one stays).
#[derive(Clone, Default)]
struct Daemon {
    log: Log,
    currents: Arc<Mutex<Vec<u64>>>,
}

impl Daemon {
    fn current(&self) -> u64 {
        let mut currents = self.currents.lock().unwrap();
        if currents.len() > 1 {
            currents.remove(0)
        } else {
            currents[0]
        }
    }
}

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

fn record(log: &Log, method: &Method, uri: &Uri, body: &Bytes) {
    let body = serde_json::from_slice(body).ok();
    log.lock().unwrap().push((format!("{method} {uri}"), body));
}

/// Generation 17 is pending review; 16's answer does not say.
fn meta(n: u64, parent: Option<u64>, source: &Value, title: &str) -> Value {
    let mut meta = json!({"generation": n, "parent": parent, "created_at": "2026-12-03T15:20:00Z",
        "source": source, "proposer": "harness", "session": null, "tainted": n == 17,
        "classification": null, "title": title,
        "verify": {"ok": true, "checks": [{"name": "lisa.health", "ok": true, "ms": 212}]},
        "factory_conflicts": [], "marked_good_at": null});
    if n == 16 {
        meta.as_object_mut().unwrap().remove("tainted");
    }
    meta
}

fn generations(current: u64) -> Value {
    json!({"current": current, "good": 15, "pinned": [16], "generations": [
        meta(17, Some(16), &json!({"type": "change", "change": "5d21aa07-0000-4000-8000-000000000000"}), "新增 repo_digest 工具"),
        meta(16, Some(15), &json!({"type": "change", "change": "91c04e2b-0000-4000-8000-000000000000"}), "x"),
        meta(15, Some(14), &json!({"type": "rollback", "to": 12}), ""),
        meta(1, None, &json!({"type": "factory"}), "factory"),
    ]})
}

/// From 17 back to 15: the tool goes, the package list changes.
fn files() -> Value {
    json!({"files": [
        {"domain": "andromeda", "path": "tools/repo_digest/tool.toml", "op": "delete", "is_text": true,
         "diff": "--- a/tools/repo_digest/tool.toml\n+++ /dev/null\n@@ -1 +0,0 @@\n-name = \"repo\u{1b}[2J\"\n"},
        {"domain": "andromeda", "path": "tools/repo_digest/repo-digest", "op": "delete", "is_text": false},
        {"domain": "andromeda", "path": "packages.toml", "op": "put", "is_text": true,
         "diff": "--- a/packages.toml\n+++ b/packages.toml\n@@ -1,2 +1 @@\n apt = []\n-pip = [\"repo-digest\"]\n"},
    ]})
}

/// Adversarial: a path with a newline whose diff carries a forged header,
/// a CRLF line, a cut diff, a binary put.
fn hostile_files() -> Value {
    let path = "skills/x\n=== andromeda/policy/base.toml (delete)";
    json!([
        {"domain": "lisa", "path": path, "op": "put", "is_text": true, "truncated": true,
         "diff": format!("--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-same\r\n+same\n… (diff truncated at 64 KiB)\n")},
        {"domain": "andromeda", "path": "tools/x/bin", "op": "put", "is_text": false,
         "size": 20480, "sha256": "9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1"},
    ])
}

struct Server {
    path: PathBuf,
    log: Log,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Server {
    fn requests(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|(line, _)| line.clone())
            .collect()
    }

    fn body(&self, request: &str) -> Option<Value> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .find(|(line, _)| line == request)
            .and_then(|(_, body)| body.clone())
    }

    fn posts(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter(|line| line.starts_with("POST"))
            .collect()
    }
}

fn serve() -> Server {
    serve_with(&[17])
}

/// A daemon whose `gen list` answers give `currents` in turn.
#[allow(clippy::too_many_lines)] // One route per endpoint.
fn serve_with(currents: &[u64]) -> Server {
    let daemon = Daemon {
        log: Arc::default(),
        currents: Arc::new(Mutex::new(currents.to_vec())),
    };
    let app = Router::new()
        .route(
            "/v2/generations",
            get(|State(daemon): State<Daemon>, method: Method, uri: Uri, body: Bytes| async move {
                record(&daemon.log, &method, &uri, &body);
                if uri.query() == Some("limit=7") {
                    // A wrapper of another name.
                    return v2(StatusCode::OK, &json!({"current": 17, "items": []}));
                }
                v2(StatusCode::OK, &generations(daemon.current()))
            }),
        )
        .route(
            "/v2/generations/{n}",
            get(|State(daemon): State<Daemon>, UrlPath(n): UrlPath<u64>, method: Method, uri: Uri, body: Bytes| async move {
                record(&daemon.log, &method, &uri, &body);
                if n == 99 {
                    return v2(StatusCode::NOT_FOUND, &json!({"error": "not_found", "message": "no such generation"}));
                }
                let mut meta = meta(n, (n > 1).then(|| n - 1), &json!({"type": "change", "change": "5d21aa07-0000-4000-8000-000000000000"}),
                    "bad \u{1b}]0;title\u{7} title");
                meta["verify"]["checks"].as_array_mut().unwrap().push(json!({"name": "reload.policy", "ok": false, "ms": null}));
                if n == 98 {
                    return v2(StatusCode::OK, &json!({"meta": meta, "manifest": []}));
                }
                if n == 17 {
                    meta["classification"] = json!({"ring": "ring2", "kinds": ["tool"], "executable": true,
                        "adds_egress": ["api.github.com"], "adds_secret_refs": []});
                    meta["factory_conflicts"] = json!(["policy/base.toml"]);
                }
                v2(StatusCode::OK, &json!({"meta": meta, "entries": [
                    {"domain": "andromeda", "path": "tools/repo_digest/tool.toml", "op": "put", "mode": "0644",
                     "sha256": "9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1", "size": 120},
                    {"domain": "andromeda", "path": "policy/base.toml", "op": "whiteout"}]}))
            }),
        )
        .route(
            "/v2/generations/{a}/diff/{b}",
            get(|State(daemon): State<Daemon>, UrlPath((a, b)): UrlPath<(u64, u64)>, method: Method, uri: Uri, body: Bytes| async move {
                record(&daemon.log, &method, &uri, &body);
                match (a, b) {
                    _ if a == b => v2(StatusCode::OK, &json!({"files": []})),
                    (95, _) => v2(StatusCode::OK, &hostile_files()),
                    (_, 96) => v2(StatusCode::OK, &json!({"changes": []})),
                    // T08-12's `generation_diff` gives the bare list.
                    (97, _) => v2(StatusCode::OK, &files()["files"]),
                    _ => v2(StatusCode::OK, &files()),
                }
            }),
        )
        .route(
            "/v2/generations/rollback",
            post(|State(daemon): State<Daemon>, method: Method, uri: Uri, body: Bytes| async move {
                record(&daemon.log, &method, &uri, &body);
                let mut made = meta(18, Some(17), &json!({"type": "rollback", "to": 15}), "");
                made["verify"]["ok"] = json!(true);
                v2(StatusCode::OK, &made)
            }),
        )
        .route(
            "/v2/generations/{n}/{action}",
            post(|State(daemon): State<Daemon>, method: Method, uri: Uri, body: Bytes| async move {
                record(&daemon.log, &method, &uri, &body);
                v2(StatusCode::OK, &json!({"current": 17, "good": 17, "pinned": [9]}))
            }),
        )
        .with_state(daemon.clone());
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        path,
        log: daemon.log,
        _dir: dir,
        _runtime: runtime,
    }
}

fn andromeda(socket: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// T10 §4.6.4's list: the current one starred, the source, the check, the
/// marks (pending review, pinned, good); a review mark the answer does not
/// give is `?`, not clean. `--json` is the daemon's bytes.
#[test]
fn list_shows_sources_and_marks() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "list", "--limit", "4"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines[0].contains("GEN") && lines[0].contains("MARKS"),
        "{stdout}"
    );
    assert!(
        lines[1].starts_with('*') && lines[1].contains("17"),
        "{stdout}"
    );
    assert!(lines[1].contains("change 5d21aa07 (harness)"), "{stdout}");
    assert!(
        lines[1].contains("passed") && lines[1].ends_with("pending review"),
        "{stdout}"
    );
    assert!(lines[2].ends_with("pending review: ?, pinned"), "{stdout}");
    assert!(
        lines[3].contains("rollback → 12") && lines[3].ends_with("good"),
        "{stdout}"
    );
    assert!(lines[4].contains("factory"), "{stdout}");
    assert_eq!(server.requests(), ["GET /v2/generations?limit=4"]);

    let output = andromeda(&server.path, &["--json", "gen", "list"]);
    let mut daemon = serde_json::to_vec(&generations(17)).unwrap();
    daemon.push(b'\n');
    assert_eq!(output.stdout, daemon);
}

/// ADR 0007: an answer without the list a command reads is a failure, not
/// an empty list ("no generations", "the same content", no entries).
#[test]
fn a_missing_list_is_a_failure() {
    let server = serve();
    for (args, key) in [
        (vec!["gen", "list", "--limit", "7"], "generations"),
        (vec!["gen", "show", "98"], "entries"),
        (vec!["gen", "diff", "17", "96"], "files"),
        (vec!["--yes", "gen", "rollback", "96"], "files"),
    ] {
        let output = andromeda(&server.path, &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(output.stdout, b"", "{args:?}");
        assert!(
            text(&output.stderr).contains(&format!(
                "cannot read andromedad's answer: it has no `{key}` list"
            )),
            "{args:?}: {}",
            text(&output.stderr)
        );
    }
    assert_eq!(server.posts(), Vec::<String>::new());
}

/// `show`: the meta, classification and factory conflicts, every check (a
/// failed one too) and the entries with their op (a whiteout too); the
/// title's escape sequences are shown, not run.
#[test]
fn show_gives_checks_and_entries() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "show", "17"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("Generation 17: bad \\x1b]0;title\\x07 title\n"),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'));
    assert!(stdout.contains("parent 16 · created 2026-12-03 15:20 UTC · source change 5d21aa07 (harness) · pending review"), "{stdout}");
    assert!(
        stdout.contains(
            "ring2 · tool · executable content · new egress: api.github.com\n\
             factory files changed under this overlay: policy/base.toml\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("  ✔ lisa.health (212 ms)\n  ✘ reload.policy\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("andromeda   tools/repo_digest/tool.toml   put        0644   9f2c41d7a0e3"),
        "{stdout}"
    );
    assert!(
        stdout.contains("andromeda   policy/base.toml              whiteout   —      —"),
        "{stdout}"
    );

    let unsaid = andromeda(&server.path, &["gen", "show", "16"]);
    assert!(
        text(&unsaid.stdout).contains("source change 5d21aa07 (harness) · pending review: ?"),
        "{}",
        text(&unsaid.stdout)
    );

    let missing = andromeda(&server.path, &["gen", "show", "99"]);
    assert_eq!(missing.status.code(), Some(7));
}

/// `diff`: a header per file, the text diff indented line by line
/// (sanitized), a deleted binary as deleted; the bare list T08-12 gives is
/// read too; the same content says so.
#[test]
fn diff_shows_files_safely() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "diff", "17", "15"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("=== andromeda/tools/repo_digest/tool.toml (delete)\n  --- a/tools"),
        "{stdout}"
    );
    assert!(
        stdout.contains("\n  -name = \"repo\\x1b[2J\"\n"),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'));
    assert!(
        stdout.contains("=== andromeda/tools/repo_digest/repo-digest (delete)\nbinary, deleted\n"),
        "{stdout}"
    );

    let bare = andromeda(&server.path, &["gen", "diff", "97", "15"]);
    assert_eq!(bare.status.code(), Some(0), "{}", text(&bare.stderr));
    assert_eq!(bare.stdout, output.stdout);

    let same = andromeda(&server.path, &["gen", "diff", "15", "15"]);
    assert_eq!(same.status.code(), Some(0));
    assert_eq!(same.stdout, b"");
    assert!(text(&same.stderr).contains("have the same content"));
}

/// Adversarial: a path holding a newline and a diff holding a `===` line
/// cannot make a file header; a CRLF line differs visibly from its LF twin;
/// the cut is said from the answer's flag.
#[test]
fn diff_text_cannot_forge_a_header() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "diff", "95", "17"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let headers: Vec<&str> = stdout
        .lines()
        .filter(|line| !line.starts_with("  "))
        .collect();
    assert_eq!(
        headers,
        [
            "=== lisa/skills/x\\x0a=== andromeda/policy/base.toml (delete) (put)",
            "… (the diff is cut at 64 KiB)",
            "=== andromeda/tools/x/bin (put)",
            "binary, 20480 bytes, sha256 9f2c41d7a0e3…",
        ],
        "{stdout}"
    );
    assert!(stdout.contains("\n  -same\\x0d\n  +same\n"), "{stdout}");
}

/// T08 §4.10: a rollback shows each file that changes, that packages
/// change, the target's review mark and verification and what is not
/// assessed, all before it asks; without a terminal and without `--yes`
/// nothing is sent. `--last-good` is the good pointer, `--previous` the
/// current one's parent; the current one itself is refused.
#[test]
fn rollback_shows_the_plan_and_sends_the_target() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "rollback", "--last-good"]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let stderr = text(&output.stderr);
    let plan = "This makes a new generation with the content of generation 15; numbers never \
                go back and the history stays. From the current generation 17, 3 files change:\n\
                \x20 andromeda/tools/repo_digest/tool.toml (delete)\n\
                \x20 andromeda/tools/repo_digest/repo-digest (delete)\n\
                \x20 andromeda/packages.toml (put)\n\
                packages.toml changes: the rollback installs or removes packages.\n\
                Generation 15 is not pending review. Its verification passed.\n\
                Whether this loosens the policy is not assessed here: read \
                `andromeda gen diff 17 15` first.\n";
    assert!(stderr.starts_with(plan), "{stderr}");
    assert!(stderr[plan.len()..].contains("pass --yes"), "{stderr}");
    assert_eq!(server.posts(), Vec::<String>::new());

    let output = andromeda(&server.path, &["--yes", "gen", "rollback", "--last-good"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stderr).starts_with(plan), "--yes shows it too");
    assert_eq!(
        text(&output.stdout),
        "Generation 18 is active, with the content of generation 15. Verification passed.\n"
    );
    assert_eq!(
        server.body("POST /v2/generations/rollback"),
        Some(json!({"to": 15}))
    );

    let previous = serve();
    let output = andromeda(&previous.path, &["--yes", "gen", "rollback", "--previous"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains(
            "andromedad does not say whether generation 16 is pending review; the new \
             generation takes its mark."
        ),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(
        previous.body("POST /v2/generations/rollback"),
        Some(json!({"to": 16}))
    );

    let current = andromeda(&server.path, &["--yes", "gen", "rollback", "17"]);
    assert_eq!(current.status.code(), Some(2));
    assert!(text(&current.stderr).contains("is the current one"));
}

/// Adversarial: a plan is made from one current generation; when another
/// is current by the time the rollback would be sent, nothing is sent.
#[test]
fn a_plan_from_an_old_current_generation_is_not_sent() {
    let server = serve_with(&[17, 18]);
    let output = andromeda(&server.path, &["--yes", "gen", "rollback", "15"]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains(
            "the current generation moved from 17 to 18 after the plan was shown; nothing was sent"
        ),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(server.posts(), Vec::<String>::new());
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

/// Runs `args` on a terminal, answers `answer` at the prompt, and gives the
/// output with everything the terminal showed up to the prompt.
fn on_a_terminal(socket: &Path, args: &[&str], answer: &str) -> (Output, String) {
    let Pty { mut master, slave } = pty();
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
    while !String::from_utf8_lossy(&seen).contains("Continue? [y/N] ") {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        seen.extend(receiver.recv_timeout(left).expect("the prompt"));
    }
    master.write_all(format!("{answer}\n").as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    drop(slave);
    (output, String::from_utf8_lossy(&seen).replace("\r\n", "\n"))
}

/// On a terminal the plan's files come before the prompt; any answer but
/// yes sends nothing.
#[test]
fn the_prompt_follows_the_files() {
    let server = serve();
    let (output, terminal) = on_a_terminal(&server.path, &["gen", "rollback", "15"], "n");
    assert_eq!(output.status.code(), Some(1), "{terminal}");
    let files = terminal
        .find("  andromeda/packages.toml (put)\n")
        .unwrap_or_else(|| panic!("{terminal}"));
    let prompt = terminal.find("Continue? [y/N] ").unwrap();
    assert!(files < prompt, "{terminal}");
    assert_eq!(server.posts(), Vec::<String>::new());

    let (output, _) = on_a_terminal(&server.path, &["gen", "rollback", "15"], "y");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(server.posts(), ["POST /v2/generations/rollback"]);
}

/// `pin`, `unpin`, `mark-good N`: sent as asked. A marked-good older
/// generation leaves the good pointer, and says so.
#[test]
fn pin_unpin_and_mark_good() {
    let server = serve();
    for (args, request, said) in [
        (
            vec!["gen", "pin", "9"],
            "POST /v2/generations/9/pin",
            "Generation 9 is pinned.\n",
        ),
        (
            vec!["gen", "unpin", "9"],
            "POST /v2/generations/9/unpin",
            "Generation 9 is no longer pinned.\n",
        ),
        (
            vec!["gen", "mark-good", "12"],
            "POST /v2/generations/12/mark-good",
            "Generation 12 is marked good and is no longer pending review. The good pointer \
             stays at generation 17, which `rollback --last-good` goes to.\n",
        ),
    ] {
        let output = andromeda(&server.path, &args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            text(&output.stderr)
        );
        assert_eq!(text(&output.stdout), said);
        assert!(
            server.requests().contains(&request.to_owned()),
            "{:?}",
            server.requests()
        );
    }
}

/// Adversarial: `mark-good` without a number names the current generation
/// and, as it is pending review, marks it only on a yes: without a terminal
/// and without `--yes` nothing is sent.
#[test]
fn marking_the_current_generation_good_names_it_first() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "mark-good"]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let stderr = text(&output.stderr);
    assert!(
        stderr.starts_with(
            "This marks the current generation 17 good and clears its \"pending review\" mark: \
             read `andromeda gen show 17` first.\n"
        ),
        "{stderr}"
    );
    assert!(stderr.contains("pass --yes"), "{stderr}");
    assert_eq!(server.posts(), Vec::<String>::new());

    let (output, terminal) = on_a_terminal(&server.path, &["gen", "mark-good"], "no");
    assert_eq!(output.status.code(), Some(1), "{terminal}");
    assert_eq!(server.posts(), Vec::<String>::new());

    let output = andromeda(&server.path, &["--yes", "gen", "mark-good"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Generation 17 is marked good and is no longer pending review.\n"
    );
    assert_eq!(server.posts(), ["POST /v2/generations/17/mark-good"]);

    // Not pending review: named, and marked without a question.
    let clean = serve_with(&[15]);
    let output = andromeda(&clean.path, &["gen", "mark-good"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stderr),
        "This marks the current generation 15 good.\n"
    );
    assert_eq!(clean.posts(), ["POST /v2/generations/15/mark-good"]);
}
