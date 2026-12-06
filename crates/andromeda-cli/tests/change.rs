//! `andromeda change …` (T10 §4.6.4, T08 §4.5–§4.11) against a scripted
//! andromedad on a real UNIX socket.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

type Log = Arc<Mutex<Vec<(String, Option<Value>)>>>;

const ID: &str = "5d21aa07-0000-4000-8000-000000000000";
/// A record that says less: no taint, classification or decision.
const TERSE: &str = "7a000000-0000-4000-8000-000000000000";
/// A record without a digest.
const NO_DIGEST: &str = "0d000000-0000-4000-8000-000000000000";
/// Apply answers 409.
const STALE: &str = "09000000-0000-4000-8000-000000000000";
/// Apply answers 422.
const INVALID: &str = "22000000-0000-4000-8000-000000000000";
const DIGEST: &str = "0ca8cf69b131cb3fca8d8bd9b7a5aaa48da969e6ee5e752db2262e17c28bd27e";
const SKILL: &str = "# A skill\n";
const FACTORY_BASE: &str = "[policy]\nfactory = true\n";
const OVERLAY_BASE: &str = "[policy]\nlooser = true\n";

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

fn sha(bytes: &[u8]) -> String {
    andromeda_core::encoding::hex::encode(&Sha256::digest(bytes))
}

/// The stored record's shape (T08-7): the proposal nested.
fn record(id: &str) -> Value {
    let mut record = json!({"id": id, "state": "rejected", "tainted": true,
        "created_at": "2026-12-03T15:00:00Z",
        "proposal": {"base_generation": 17, "title": "add \u{1b}[31mrepo_digest", "proposer": "harness",
            "session": "ses_01J", "rationale": "read repos \u{1b}[2J faster",
            "digest": DIGEST, "classification": {"ring": "ring2", "direction": "loosen", "kinds": ["tool"],
                "executable": true, "adds_egress": ["api.github.com"], "adds_secret_refs": ["github_token"],
                "packages": ["apt:ripgrep"]},
            "operations": [{"op": "put", "domain": "andromeda", "path": "tools/x/run", "mode": "0755",
                "sha256": "326d", "size": 37}]},
        "validation": {"findings": [{"severity": "warning", "code": "secret_missing",
            "path": "tools/x/tool.toml", "message": "github_token is not stored"}]},
        "decision": {"effect": "ask", "reasons": [{"code": "executable_content",
            "message": "the change has executable content"}]},
        "result": {"code": "verify_failed", "message": "lisa.health"}});
    match id {
        TERSE => {
            let record = record.as_object_mut().unwrap();
            record.remove("tainted");
            record.remove("decision");
            record.remove("result");
            record["proposal"]
                .as_object_mut()
                .unwrap()
                .remove("classification");
        }
        NO_DIGEST => {
            record["proposal"].as_object_mut().unwrap().remove("digest");
        }
        _ => {}
    }
    record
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

/// The id in a `/v2/changes/{id}/…` path.
fn id_of(path: &str) -> &str {
    path.split('/').nth(3).unwrap_or_default()
}

#[allow(clippy::too_many_lines)] // One route per endpoint.
fn serve() -> Server {
    let log: Log = Arc::default();
    let logged = |answer: fn(&str) -> (StatusCode, Value)| {
        move |axum::extract::State(log): axum::extract::State<Log>,
              method: Method,
              uri: Uri,
              body: Bytes| async move {
            log.lock().unwrap().push((
                format!("{method} {uri}"),
                serde_json::from_slice(&body).ok(),
            ));
            let (status, body) = answer(uri.path());
            v2(status, &body)
        }
    };
    let app = Router::new()
        .route(
            "/v2/changes",
            get(logged(|_| (StatusCode::OK, json!({"changes": [record(ID)]})))).post(logged(
                |_| {
                    (
                        StatusCode::CREATED,
                        json!({"change": {"id": "9e0c0000-0000-4000-8000-000000000000",
                        "state": "approved", "base_generation": 17, "digest": DIGEST,
                        "decision": {"effect": "allow", "reasons": []}}}),
                    )
                },
            )),
        )
        .route(
            "/v2/changes/{id}",
            get(logged(|path| (StatusCode::OK, json!({"change": record(id_of(path))})))),
        )
        .route(
            "/v2/changes/{id}/preview",
            post(logged(|path| {
                // As T08-12 makes it: no policy part, files as a list.
                let mut preview = json!({"digest": DIGEST, "files": [{"domain": "andromeda",
                    "path": "tools/x/tool.toml", "op": "put", "is_text": true, "diff": "+name = \"x\"\n"}],
                    "classification": {"ring": "ring2", "direction": "neutral", "kinds": ["tool"],
                        "executable": true, "adds_egress": [], "adds_secret_refs": [], "packages": []},
                    "effects": {"restarts": ["lisa"], "new_egress": [], "new_secret_refs": [],
                        "packages": {"install": [], "remove": []}}});
                if id_of(path) == ID {
                    preview["requires_confirmation"] = json!(true);
                    preview["why"] =
                        json!([{"code": "executable_content", "message": "executable"}]);
                }
                if id_of(path) == TERSE {
                    preview.as_object_mut().unwrap().remove("effects");
                }
                (StatusCode::OK, preview)
            })),
        )
        .route(
            "/v2/changes/{id}/withdraw",
            post(logged(|_| (StatusCode::OK, json!({})))),
        )
        .route(
            "/v2/changes/{id}/apply",
            post(logged(|path| match id_of(path) {
                STALE => (
                    StatusCode::CONFLICT,
                    json!({"error": "conflict", "message": "the change is not approved"}),
                ),
                INVALID => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({"error": "invalid_change", "message": "base moved"}),
                ),
                _ => (
                    StatusCode::OK,
                    json!({"change": {"state": "applied", "result": {"generation": 18}}}),
                ),
            })),
        )
        .route(
            "/v2/generations",
            get(logged(|_| {
                (
                    StatusCode::OK,
                    json!({"current": 17, "good": 15, "pinned": [], "generations": []}),
                )
            })),
        )
        .route(
            "/v2/generations/{n}",
            // The overlay on the factory layer (T08 §4.1): a put over a
            // factory file, a whiteout of one, a file of its own.
            get(logged(|_| {
                (
                    StatusCode::OK,
                    json!({"meta": {"generation": 17}, "entries": [
                    {"domain": "lisa", "path": "skills/s/SKILL.md", "op": "put", "mode": "0644",
                     "sha256": sha(SKILL.as_bytes()), "size": 10},
                    {"domain": "andromeda", "path": "policy/base.toml", "op": "put", "mode": "0644",
                     "sha256": sha(OVERLAY_BASE.as_bytes()), "size": 23},
                    {"domain": "andromeda", "path": "policy/extra.toml", "op": "whiteout"},
                    {"domain": "andromeda", "path": "policy/old.toml", "op": "put", "mode": "0644",
                     "sha256": "aa", "size": 2},
                ]}),
                )
            })),
        )
        .with_state(Arc::clone(&log));
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        path,
        log,
        _dir: dir,
        _runtime: runtime,
    }
}

fn command(socket: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::null());
    command
}

fn andromeda(socket: &Path, args: &[&str]) -> Output {
    command(socket, args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn list_and_show_read_the_stored_record() {
    let server = serve();
    let output = andromeda(
        &server.path,
        &["change", "list", "--state", "awaiting_approval"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    // The whole ID: `show`, `apply` and `withdraw` need it.
    assert!(
        stdout
            .lines()
            .nth(1)
            .unwrap()
            .starts_with(&format!("{ID}   rejected   17     harness")),
        "{stdout}"
    );
    assert!(
        server
            .requests()
            .contains(&"GET /v2/changes?state=awaiting_approval".to_owned())
    );
    let json = andromeda(&server.path, &["--json", "change", "list"]);
    let mut daemon = serde_json::to_vec(&json!({"changes": [record(ID)]})).unwrap();
    daemon.push(b'\n');
    assert_eq!(json.stdout, daemon);

    let output = andromeda(&server.path, &["change", "show", ID, "--diff"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with(&format!(
            "Change {ID} · rejected · add \\x1b[31mrepo_digest\n"
        )),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'));
    for expected in [
        "on generation 17 · proposed by harness in session ses_01J · from a tainted session\n",
        "rationale: read repos \\x1b[2J faster\n",
        "ring2 · loosens · tool · executable content · new egress: api.github.com · new secret \
         references: github_token · packages: apt:ripgrep\n",
        "  warning secret_missing tools/x/tool.toml: github_token is not stored\n",
        "policy: ask (executable_content: the change has executable content)\n",
        "  put andromeda/tools/x/run 0755 (executable)\n",
        &format!("digest {DIGEST}\n"),
        "result: failed: verify_failed: lisa.health\n",
        "=== andromeda/tools/x/tool.toml (put)\n  +name = \"x\"\n",
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
}

/// ADR 0007: what the answer does not say is unknown, not "clean" or
/// "none"; a preview without the policy's part (T08-12) takes it from the
/// change record, and says when that has none either.
#[test]
fn what_the_answer_does_not_say_is_unknown() {
    let server = serve();
    let output = andromeda(&server.path, &["change", "show", TERSE]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(
            "on generation 17 · proposed by harness in session ses_01J · tainted: ?\n\
             rationale: read repos \\x1b[2J faster\n\
             classification: not in andromedad's answer\n"
        ),
        "{stdout}"
    );

    let output = andromeda(&server.path, &["change", "preview", STALE]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(
            "ring2 · neither loosens nor tightens · tool · executable content · new egress: none"
        ),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("policy: ask (executable_content: the change has executable content)\n"),
        "{stdout}"
    );
    assert!(
        server
            .requests()
            .contains(&format!("GET /v2/changes/{STALE}"))
    );

    let output = andromeda(&server.path, &["change", "preview", TERSE]);
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(
            "Effects: restarts ? · new egress ? · new secret references ? · installs ? · removes ?\n\
             andromedad does not say whether a person must approve it.\n"
        ),
        "{stdout}"
    );

    let output = andromeda(&server.path, &["change", "preview", ID]);
    assert!(
        text(&output.stdout).ends_with(
            "Effects: restarts lisa · new egress none · new secret references none · installs \
             none · removes none\n\
             A person must approve it before it can be applied: executable_content: executable\n"
        ),
        "{}",
        text(&output.stdout)
    );
}

/// T10 §4.6.4, adversarial: `apply` shows the change it applies (its
/// operations, direction and digest) and sends nothing without a yes:
/// without a terminal and without `--yes` it is refused.
#[test]
fn apply_shows_the_change_and_asks() {
    let server = serve();
    let output = andromeda(&server.path, &["change", "apply", ID]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let stderr = text(&output.stderr);
    assert!(
        stderr.starts_with(&format!(
            "This applies the change below; the digest sent back is the one shown.\n\
             Change {ID} · rejected · add \\x1b[31mrepo_digest\n"
        )),
        "{stderr}"
    );
    for expected in [
        "ring2 · loosens · tool",
        "  put andromeda/tools/x/run 0755 (executable)\n",
        &format!("digest {DIGEST}\n"),
        "pass --yes",
    ] {
        assert!(stderr.contains(expected), "{expected}\n{stderr}");
    }
    assert_eq!(server.posts(), Vec::<String>::new());

    let output = andromeda(&server.path, &["--yes", "change", "apply", ID]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!("Change {ID} is applied as generation 18.\n")
    );
    assert_eq!(
        server.body(&format!("POST /v2/changes/{ID}/apply")),
        Some(json!({"expected_digest": DIGEST}))
    );

    let output = andromeda(&server.path, &["change", "withdraw", ID]);
    assert_eq!(text(&output.stdout), format!("Change {ID} is withdrawn.\n"));
}

/// A pseudo-terminal: the child's stdin and stderr.
fn pty() -> (std::fs::File, std::fs::File) {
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
    (std::fs::File::from(master), slave)
}

/// On a terminal, any answer but yes sends nothing; the change is shown
/// before the question.
#[test]
fn apply_on_a_terminal_needs_a_yes() {
    let server = serve();
    for (answer, posts) in [("n", 0), ("y", 1)] {
        let (mut master, slave) = pty();
        let child = command(&server.path, &["change", "apply", ID])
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
        let terminal = String::from_utf8_lossy(&seen).replace("\r\n", "\n");
        assert!(
            terminal.find(&format!("digest {DIGEST}")).unwrap()
                < terminal.find("Continue? [y/N] ").unwrap(),
            "{terminal}"
        );
        assert_eq!(output.status.code(), Some(i32::from(posts == 0)));
        assert_eq!(server.posts().len(), posts, "{answer}");
    }
}

/// No digest, nothing sent; andromedad's refusals keep their exit codes.
#[test]
fn apply_refusals() {
    let server = serve();
    let output = andromeda(&server.path, &["--yes", "change", "apply", NO_DIGEST]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("gave no digest"));
    assert_eq!(server.posts(), Vec::<String>::new());

    let output = andromeda(&server.path, &["--yes", "change", "apply", STALE]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let output = andromeda(&server.path, &["--yes", "change", "apply", INVALID]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("base moved"));
}

fn write(path: &Path, content: &str, mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The image's factory layer of the Andromeda domain.
fn factory() -> tempfile::TempDir {
    let factory = tempfile::TempDir::new().unwrap();
    let root = factory.path();
    write(&root.join("harness.toml"), "[harness]\n", 0o644);
    write(&root.join("policy/base.toml"), FACTORY_BASE, 0o644);
    write(&root.join("policy/extra.toml"), "[extra]\n", 0o644);
    write(&root.join("tools/f/run"), "#!/bin/sh\nf\n", 0o755);
    factory
}

fn propose(socket: &Path, factory: &Path, args: &[&str]) -> Output {
    let mut all = vec!["change", "propose"];
    all.extend_from_slice(args);
    command(socket, &all)
        .env("ANDROMEDA_TEST_FACTORY_HARNESS", factory)
        .output()
        .unwrap()
}

/// T08 §4.1: `propose --from` compares DIR with the effective content, the
/// factory layer with the overlay on top. Unchanged factory files are not
/// sent; the factory's version of an overlaid file is put back; a factory
/// file missing from DIR is deleted; a whited-out one is not deleted
/// again; an overlay file missing from DIR is deleted. Every operation is
/// listed before anything is sent, and nothing is without a yes.
#[test]
fn propose_compares_with_the_effective_content() {
    let server = serve();
    let factory = factory();
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();
    write(&root.join("andromeda/harness.toml"), "[harness]\n", 0o644);
    write(
        &root.join("andromeda/policy/base.toml"),
        FACTORY_BASE,
        0o644,
    );
    write(
        &root.join("andromeda/tools/x/tool.toml"),
        "name = \"x\"\n",
        0o644,
    );
    write(&root.join("andromeda/tools/x/run"), "#!/bin/sh\n", 0o755);
    write(&root.join("lisa/skills/s/SKILL.md"), SKILL, 0o644);
    let from = root.to_str().unwrap();
    let args = [
        "--from",
        from,
        "--title",
        "add tool x",
        "--rationale",
        "why not",
    ];

    let output = propose(&server.path, factory.path(), &args);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stderr),
        "This proposes 5 operations on generation 17:\n\
         \x20 put andromeda/policy/base.toml 0644\n\
         \x20 put andromeda/tools/x/run 0755 (executable)\n\
         \x20 put andromeda/tools/x/tool.toml 0644\n\
         \x20 delete andromeda/policy/old.toml\n\
         \x20 delete andromeda/tools/f/run\n\
         error: proposing a change needs a confirmation: pass --yes when there is no terminal to \
         confirm on\n"
    );
    assert_eq!(server.posts(), Vec::<String>::new());

    let mut yes = vec!["--yes"];
    yes.extend_from_slice(&args);
    let output = command(
        &server.path,
        &[&["change", "propose"][..], &yes[..]].concat(),
    )
    .env("ANDROMEDA_TEST_FACTORY_HARNESS", factory.path())
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).starts_with("Change 9e0c0000-0000-4000-8000-000000000000 · approved")
    );
    let body = server.body("POST /v2/changes").unwrap();
    assert_eq!(body["base_generation"], 17);
    assert_eq!(body["title"], "add tool x");
    assert_eq!(body["rationale"], "why not");
    assert_eq!(
        body["operations"][0],
        json!({"op": "put", "domain": "andromeda", "path": "policy/base.toml", "mode": "0644",
            "content_b64": "W3BvbGljeV0KZmFjdG9yeSA9IHRydWUK"})
    );
    assert_eq!(
        body["operations"][1]["content_b64"], "IyEvYmluL3NoCg==",
        "{body}"
    );
}

/// Refused before anything is posted: no domain directory, nothing
/// different, a title or rationale out of range, a request over 8 MiB once
/// encoded.
#[test]
fn propose_refuses_what_it_cannot_send() {
    let server = serve();
    let factory = factory();
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();
    let from = root.to_str().unwrap();
    let refused = |args: &[&str], code: i32, said: &str| {
        let mut all = vec!["--yes"];
        all.extend_from_slice(args);
        let output = propose(&server.path, factory.path(), &all);
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        assert!(
            text(&output.stderr).contains(said),
            "{said}\n{}",
            text(&output.stderr)
        );
    };
    refused(
        &["--from", from, "--title", "x"],
        2,
        "neither andromeda/ nor lisa/",
    );
    write(&root.join("lisa/skills/s/SKILL.md"), SKILL, 0o644);
    refused(&["--from", from, "--title", "x"], 2, "nothing to propose");
    let long = "t".repeat(121);
    refused(&["--from", from, "--title", &long], 2, "1-120 characters");
    let rationale = "r".repeat(2001);
    refused(
        &["--from", from, "--title", "x", "--rationale", &rationale],
        2,
        "at most 2000 characters",
    );
    // 2 MiB a file passes; the four of them, base64 in JSON, do not.
    for n in 0..4 {
        let big = "x".repeat(2 * 1024 * 1024 - 100);
        write(&root.join(format!("lisa/skills/s/big{n}")), &big, 0o644);
    }
    refused(
        &["--from", from, "--title", "x"],
        2,
        "a change request has at most 8 MiB",
    );
    assert_eq!(server.posts(), Vec::<String>::new());
}

/// Adversarial (00 §8): nothing in DIR is followed or read beyond a
/// regular file: a symlink to a secret, a FIFO (it would block a read), a
/// domain directory that is a symlink. Refused before anything is posted.
#[test]
fn propose_follows_no_link_and_reads_no_device() {
    let server = serve();
    let factory = factory();
    let secret = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(secret.path(), "operator key").unwrap();
    for case in ["symlink", "fifo", "domain"] {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path();
        write(&root.join("real/skills/s/SKILL.md"), "# new\n", 0o644);
        match case {
            "symlink" => {
                write(&root.join("lisa/skills/s/SKILL.md"), "# new\n", 0o644);
                std::os::unix::fs::symlink(secret.path(), root.join("lisa/skills/s/key")).unwrap();
            }
            "fifo" => {
                write(&root.join("lisa/skills/s/SKILL.md"), "# new\n", 0o644);
                let status = Command::new("mkfifo")
                    .arg(root.join("lisa/skills/s/pipe"))
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            _ => std::os::unix::fs::symlink(root.join("real"), root.join("lisa")).unwrap(),
        }
        let started = std::time::Instant::now();
        let output = propose(
            &server.path,
            factory.path(),
            &["--yes", "--from", root.to_str().unwrap(), "--title", "x"],
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        assert_eq!(output.status.code(), Some(2), "{case}");
        assert!(
            text(&output.stderr).contains("is not a regular file"),
            "{case}: {}",
            text(&output.stderr)
        );
        assert!(!text(&output.stderr).contains("operator key"));
    }
    assert_eq!(server.posts(), Vec::<String>::new());
}
