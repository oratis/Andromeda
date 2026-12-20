//! `andromeda audit verify|export` (T10-14, F06 §3.5, §3.6) against a
//! scripted andromedad on a real UNIX socket that streams the export in
//! chunks, as andromedad does.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// How the export is sent.
#[derive(Clone)]
enum Export {
    /// Chunked, whole.
    Whole(Vec<u8>),
    /// Chunked, then the connection closes without the last chunk.
    CutOff(Vec<u8>),
    /// A refusal: status and error body.
    Refused(u16, Value),
}

/// Requests seen: the request line and the JSON body.
type Seen = Arc<Mutex<Vec<(String, Option<Value>)>>>;

#[derive(Clone)]
struct Daemon {
    export: Export,
    /// `GET` answers by target; missing ones are 404.
    gets: HashMap<String, Value>,
    seen: Seen,
}

impl Daemon {
    fn new(export: Export) -> Self {
        Self {
            export,
            gets: HashMap::new(),
            seen: Arc::default(),
        }
    }

    fn get(mut self, target: &str, body: Value) -> Self {
        self.gets.insert(target.to_owned(), body);
        self
    }
}

fn respond(stream: &mut UnixStream, status: u16, body: &Value) {
    let text = body.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{text}",
        text.len()
    );
}

fn handle(mut stream: UnixStream, daemon: &Daemon) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let request = format!(
        "{} {}",
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("")
    );
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" || header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let body = serde_json::from_slice(&body).ok();
    daemon.seen.lock().unwrap().push((request.clone(), body));
    if request == "POST /v2/audit/export" {
        let (bytes, whole) = match &daemon.export {
            Export::Whole(bytes) => (bytes, true),
            Export::CutOff(bytes) => (bytes, false),
            Export::Refused(status, error) => return respond(&mut stream, *status, error),
        };
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/x-ndjson\r\n\
             Transfer-Encoding: chunked\r\n\r\n"
        );
        for chunk in bytes.chunks(97) {
            let _ = write!(stream, "{:x}\r\n", chunk.len());
            let _ = stream.write_all(chunk);
            let _ = stream.write_all(b"\r\n");
        }
        if whole {
            let _ = stream.write_all(b"0\r\n\r\n");
        }
        return;
    }
    match daemon.gets.get(&request) {
        Some(answer) => respond(&mut stream, 200, answer),
        None => respond(
            &mut stream,
            404,
            &json!({"error": "not_found", "message": "no such route"}),
        ),
    }
}

struct Server {
    path: PathBuf,
    seen: Seen,
    dir: tempfile::TempDir,
}

impl Server {
    fn requests(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(line, _)| line.clone())
            .collect()
    }

    fn export_body(&self) -> Option<Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .find(|(line, _)| line == "POST /v2/audit/export")
            .and_then(|(_, body)| body.clone())
    }
}

fn serve(daemon: Daemon) -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let seen = Arc::clone(&daemon.seen);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let daemon = daemon.clone();
            std::thread::spawn(move || handle(stream, &daemon));
        }
    });
    Server { path, seen, dir }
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

/// A stored line for record `seq`, chained to `prev`.
fn stored(seq: u64, prev: &str, summary: &str) -> String {
    json!({"v": 1, "seq": seq, "ts": "2026-12-03T15:21:07.104Z", "prev": prev,
        "kind": "call.authorized", "principal": "harness", "session": null, "call": null,
        "change": null, "generation": null, "summary": summary, "data": {}})
    .to_string()
}

/// Records `first..first + count`, chained from `anchor`.
fn chain(first: u64, count: u64, anchor: &str) -> Vec<String> {
    let mut prev = anchor.to_owned();
    (first..first + count)
        .map(|seq| {
            let line = stored(seq, &prev, &format!("record {seq}"));
            prev = previous_line_hash(line.as_bytes());
            line
        })
        .collect()
}

/// The export of `records` as andromedad writes it: header, the lines,
/// the end line. Not verifiable: a selection (`kinds`).
fn sealed(records: &[String], verifiable: bool) -> Vec<u8> {
    let filters = if verifiable {
        json!({})
    } else {
        json!({"kinds": ["call.*"]})
    };
    sealed_with(records, verifiable, &filters)
}

/// The export of a run across a quarantine: not verifiable, no `kinds`.
fn sealed_across(records: &[String]) -> Vec<u8> {
    sealed_with(records, false, &json!({"kinds": []}))
}

fn sealed_with(records: &[String], verifiable: bool, filters: &Value) -> Vec<u8> {
    let first: Option<Value> = records
        .first()
        .map(|line| serde_json::from_str(line).unwrap());
    let header = json!({"export": {"v": 1, "generated_at": "2026-12-03T15:30:00Z",
        "filters": filters, "first_seq": first.as_ref().map(|r| r["seq"].clone()),
        "anchor_prev": first.as_ref().map(|r| r["prev"].clone()),
        "chain_verifiable": verifiable}});
    let mut out = format!("{header}\n").into_bytes();
    for line in records {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    let sha = Sha256::digest(&out);
    let last = records.last().map(|line| {
        let record: Value = serde_json::from_str(line).unwrap();
        (record["seq"].clone(), previous_line_hash(line.as_bytes()))
    });
    let end = json!({"export_end": {"records": records.len(),
        "last_seq": last.as_ref().map(|(seq, _)| seq.clone()),
        "last_hash": last.map(|(_, hash)| hash),
        "sha256": andromeda_core::encoding::hex::encode(&sha)}});
    out.extend_from_slice(format!("{end}\n").as_bytes());
    out
}

fn health(seq: u64, hash: &str) -> Value {
    json!({"status": "ok", "audit": {"tail_seq": seq, "tail_hash": hash}})
}

fn empty_page() -> Value {
    json!({"records": [], "next": null, "scanned_limit_hit": false, "tail_seq": 3})
}

/// Three records from genesis, and andromedad whose tail is the third.
fn three() -> (Vec<String>, Daemon) {
    let records = chain(1, 3, GENESIS_HASH);
    let tail = previous_line_hash(records[2].as_bytes());
    let daemon = Daemon::new(Export::Whole(sealed(&records, true)))
        .get("GET /v2/audit?after_seq=3&limit=1", empty_page())
        .get("GET /v2/health", health(3, &tail));
    (records, daemon)
}

/// F06 §3.5 online: the export without `kinds`, every line checked, then
/// the tail compared with andromedad's; the tail is printed to keep.
#[test]
fn verify_checks_the_export_and_the_daemon_tail() {
    let (records, daemon) = three();
    let server = serve(daemon);
    let output = andromeda(&server.path, &["audit", "verify"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let tail = previous_line_hash(records[2].as_bytes());
    assert_eq!(
        text(&output.stdout),
        format!(
            "Audit chain: 3 records (seq 1 → 3)\n  ✔ sequence continuous   ✔ hash chain intact   \
             ✔ tail matches andromedad\nTail: seq 3, hash {tail}. Keep both off this machine: a \
             later check can show they are still on the chain.\npassed\n"
        )
    );
    assert_eq!(server.export_body(), Some(json!({"format": "ndjson"})));
    assert_eq!(
        server.requests(),
        [
            "POST /v2/audit/export",
            "GET /v2/audit?after_seq=3&limit=1",
            "GET /v2/health"
        ]
    );

    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["records"], 3);
    assert_eq!(report["last_hash"], tail.as_str());
    assert_eq!(
        report["checks"],
        json!({"seq_continuous": true, "chain_intact": true, "tail_matches_daemon": true})
    );
}

/// Adversarial: a record edited and the export re-sealed around it still
/// fails (exit 8), naming the record whose `prev` no longer matches.
#[test]
fn an_edited_record_fails_verification() {
    let mut records = chain(1, 3, GENESIS_HASH);
    records[1] = records[1].replace("record 2", "record X");
    let tail = previous_line_hash(records[2].as_bytes());
    let server = serve(
        Daemon::new(Export::Whole(sealed(&records, true)))
            .get("GET /v2/audit?after_seq=3&limit=1", empty_page())
            .get("GET /v2/health", health(3, &tail)),
    );
    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["checks"]["chain_intact"], false);
    assert_eq!(report["problems"][0]["code"], "chain_broken");
    assert_eq!(report["problems"][0]["seq"], 3);
    assert_eq!(report["problems"][0]["line"], 4);
    assert!(
        text(&output.stderr).contains("the audit chain did not verify: 1 problem"),
        "{}",
        text(&output.stderr)
    );

    let output = andromeda(&server.path, &["audit", "verify"]);
    assert_eq!(output.status.code(), Some(8));
    assert!(
        text(&output.stdout).contains("  ✘ seq 3 (line 4): the hash chain is broken; expected "),
        "{}",
        text(&output.stdout)
    );
    assert!(!text(&output.stdout).contains("passed"));
}

/// Adversarial: records removed from the end while andromedad is down
/// leave a whole chain in the export, but not andromedad's tail; a next
/// record that does not chain to the export's end fails too.
#[test]
fn a_tail_that_is_not_the_daemons_fails() {
    let (records, daemon) = three();
    let server = serve(daemon.get("GET /v2/health", health(3, &"e".repeat(64))));
    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["checks"]["tail_matches_daemon"], false);
    assert_eq!(report["problems"][0]["code"], "tail_mismatch");

    let next = json!({"records": [json!(serde_json::from_str::<Value>(&stored(4, &"f".repeat(64), "next")).unwrap())],
        "next": {"after_seq": 4}, "scanned_limit_hit": false, "tail_seq": 4});
    let (_, daemon) = three();
    let server = serve(daemon.get("GET /v2/audit?after_seq=3&limit=1", next));
    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["problems"][0]["code"], "tail_mismatch");
    assert_eq!(report["problems"][0]["seq"], 4);
    // A next record that does chain passes, without asking for health.
    let good = json!({"records": [serde_json::from_str::<Value>(&stored(4, &previous_line_hash(records[2].as_bytes()), "next")).unwrap()],
        "next": {"after_seq": 4}, "scanned_limit_hit": false, "tail_seq": 4});
    let (_, daemon) = three();
    let server = serve(daemon.get("GET /v2/audit?after_seq=3&limit=1", good));
    let output = andromeda(&server.path, &["audit", "verify"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stdout));
    assert!(!server.requests().contains(&"GET /v2/health".to_owned()));
}

/// `--from-seq 3 --to-seq 5` exports from 2, whose hash starts the chain;
/// `--from-seq` after `--to-seq` is a usage error and sends nothing.
#[test]
fn from_and_to_seq_bound_the_export() {
    let all = chain(1, 6, GENESIS_HASH);
    let part = &all[1..5];
    let next = json!({"records": [serde_json::from_str::<Value>(&all[5]).unwrap()],
        "next": {"after_seq": 6}, "scanned_limit_hit": false, "tail_seq": 6});
    let server = serve(
        Daemon::new(Export::Whole(sealed(part, true)))
            .get("GET /v2/audit?after_seq=5&limit=1", next),
    );
    let output = andromeda(
        &server.path,
        &[
            "--json",
            "audit",
            "verify",
            "--from-seq",
            "3",
            "--to-seq",
            "5",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stdout));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["records"], 3);
    assert_eq!(report["first_seq"], 3);
    assert_eq!(report["anchored"], false);
    assert_eq!(
        server.export_body(),
        Some(json!({"format": "ndjson", "from_seq": 2, "to_seq": 5}))
    );

    let output = andromeda(
        &server.path,
        &["audit", "verify", "--from-seq", "6", "--to-seq", "5"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(server.requests().len(), 2);
}

/// An export that breaks off is an error, not a verdict: no "passed", and
/// not exit 8 either. A selection (`kinds`) cannot pass.
#[test]
fn an_export_cut_short_never_passes() {
    let records = chain(1, 3, GENESIS_HASH);
    let mut bytes = sealed(&records, true);
    bytes.truncate(bytes.len() - 40);
    let server = serve(Daemon::new(Export::CutOff(bytes.clone())));
    let output = andromeda(&server.path, &["audit", "verify"]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(!text(&output.stdout).contains("passed"));
    assert!(
        text(&output.stderr).contains("interrupted"),
        "{}",
        text(&output.stderr)
    );

    // Whole framing, but the end line never came.
    let mut lines = sealed(&records, true);
    let end = lines[..lines.len() - 1]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .unwrap();
    lines.truncate(end + 1);
    let server = serve(Daemon::new(Export::Whole(lines)));
    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["problems"][0]["code"], "incomplete");

    let server = serve(Daemon::new(Export::Whole(sealed(&records, false))));
    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["problems"][0]["code"], "not_verifiable");
}

/// `--file`: an export on disk, checked without andromedad (nothing is
/// requested); an edited one fails; a FIFO or a missing file is an error.
#[test]
fn verify_file_needs_no_daemon() {
    let (records, daemon) = three();
    let server = serve(daemon);
    let path = server.dir.path().join("export.ndjson");
    std::fs::write(&path, sealed(&records, true)).unwrap();
    let file = path.to_str().unwrap();
    let output = andromeda(&server.path, &["audit", "verify", "--file", file]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stdout));
    assert!(text(&output.stdout).contains("– tail not compared"));
    assert_eq!(server.requests(), Vec::<String>::new());

    let edited = text(&sealed(&records, true)).replacen("record 1", "record 9", 1);
    std::fs::write(&path, edited).unwrap();
    let output = andromeda(&server.path, &["--json", "audit", "verify", "--file", file]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["checks"]["tail_matches_daemon"], Value::Null);
    assert_eq!(report["problems"][0]["code"], "chain_broken");

    let fifo = server.dir.path().join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    for missing in [fifo.to_str().unwrap(), "/nonexistent/export.ndjson"] {
        let output = andromeda(&server.path, &["audit", "verify", "--file", missing]);
        assert_eq!(output.status.code(), Some(1), "{missing}");
        assert!(text(&output.stderr).contains("could not read the export"));
    }
    // A line over 8 MiB is refused, not read whole.
    let mut long = text(&sealed(&records, true))
        .lines()
        .next()
        .unwrap()
        .to_owned();
    long.push('\n');
    long.push_str(&"x".repeat(9 << 20));
    std::fs::write(&path, long).unwrap();
    let output = andromeda(&server.path, &["audit", "verify", "--file", file]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("longer than 8 MiB"));
    let output = andromeda(
        &server.path,
        &["audit", "verify", "--file", file, "--from-seq", "2"],
    );
    assert_eq!(output.status.code(), Some(2));
}

/// F06 §3.6: written to a new file, 0600, byte for byte as sent; filters
/// go into the body. The file is never one that existed.
#[test]
fn export_writes_a_new_private_file() {
    let (records, daemon) = three();
    let bytes = sealed(&records, true);
    let server = serve(daemon);
    let path = server.dir.path().join("audit.ndjson");
    let file = path.to_str().unwrap();
    let output = andromeda(
        &server.path,
        &[
            "audit",
            "export",
            file,
            "--since",
            "2026-12-03T00:00:00Z",
            "--until",
            "2026-12-04T00:00:00Z",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        text(&output.stdout),
        format!("Exported 3 records (seq 1 → 3) to {file}.\n")
    );
    assert_eq!(
        server.export_body(),
        Some(
            json!({"format": "ndjson", "kinds": [], "since": "2026-12-03T00:00:00Z",
            "until": "2026-12-04T00:00:00Z"})
        )
    );
    // The export verifies as a file.
    let output = andromeda(&server.path, &["audit", "verify", "--file", file]);
    assert_eq!(output.status.code(), Some(0));

    // Existing: refused before anything is asked, and left alone.
    let before = server.requests().len();
    let output = andromeda(&server.path, &["audit", "export", file]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("exists already"));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(server.requests().len(), before);
}

/// A failed export leaves no file behind: cut off, missing its end line,
/// or refused.
#[test]
fn a_failed_export_leaves_no_file() {
    let records = chain(1, 3, GENESIS_HASH);
    let whole = sealed(&records, true);
    let mut cut = whole.clone();
    cut.truncate(whole.len() / 2);
    let end = whole[..whole.len() - 1]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .unwrap();
    let mut endless = whole.clone();
    endless.truncate(end + 1);
    let mut altered = text(&whole);
    altered = altered.replacen("\"records\":3", "\"records\":4", 1);
    for (export, says) in [
        (Export::CutOff(cut), "interrupted"),
        (
            Export::Whole(endless),
            "the export ends before its end line",
        ),
        (
            Export::Whole(altered.into_bytes()),
            "the end line does not match what was read",
        ),
        (
            Export::Refused(
                503,
                json!({"error": "storage_unavailable", "message": "disk"}),
            ),
            "",
        ),
    ] {
        let server = serve(Daemon::new(export));
        let path = server.dir.path().join("audit.ndjson");
        let output = andromeda(&server.path, &["audit", "export", path.to_str().unwrap()]);
        assert_ne!(output.status.code(), Some(0), "{says}");
        assert!(!path.exists(), "{says}: the partial file is left");
        let stderr = text(&output.stderr);
        assert!(stderr.contains(says), "{stderr}");
        assert!(stderr.contains("The partial file was removed."), "{stderr}");
        assert_eq!(output.stdout, b"", "{says}");
    }
}

/// A CSV export as andromedad writes it (#272): the rows, then the
/// `export_end` row whose `sha256` is that of every byte before it.
fn csv_export(rows: &[u8]) -> Vec<u8> {
    let sha = andromeda_core::encoding::hex::encode(&Sha256::digest(rows));
    let end = json!({"records": 1, "last_seq": 1, "last_hash": "ab", "sha256": sha})
        .to_string()
        .replace('"', "\"\"");
    let mut out = rows.to_vec();
    out.extend_from_slice(
        format!(",2026-12-03T15:30:00.000Z,export_end,,,,,,,\"{end}\"\r\n").as_bytes(),
    );
    out
}

const CSV_ROWS: &[u8] =
    b"seq,ts,kind,principal,session,call,change,generation,summary,data_json\r\n\
    1,2026-12-03T15:21:07.104Z,call.authorized,harness,,,,,\"'=cmd\nsecond line\",{}\r\n";

/// #281 review: a CSV export must end with its `export_end` row, and the
/// row's `sha256` must be that of what came before; otherwise nothing is
/// left under the name. A file export is published whole, and no partial
/// file stays beside it.
#[test]
fn a_csv_export_is_checked_by_its_end_row() {
    let whole = csv_export(CSV_ROWS);
    let mut altered = whole.clone();
    altered[CSV_ROWS.len() - 5] = b'X';
    for (bytes, says) in [
        (
            CSV_ROWS.to_vec(),
            Some("the export ends before its end line"),
        ),
        (
            whole[..whole.len() - 2].to_vec(),
            Some("the export ends before its end line"),
        ),
        (altered, Some("the end line does not match what was read")),
        (whole.clone(), None),
    ] {
        let server = serve(Daemon::new(Export::Whole(bytes.clone())));
        let path = server.dir.path().join("audit.csv");
        let output = andromeda(
            &server.path,
            &["audit", "export", path.to_str().unwrap(), "--format", "csv"],
        );
        let leftovers: Vec<_> = std::fs::read_dir(server.dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".partial-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        if let Some(says) = says {
            assert_eq!(output.status.code(), Some(1), "{says}");
            assert!(
                text(&output.stderr).contains(says),
                "{}",
                text(&output.stderr)
            );
            assert!(!path.exists());
        } else {
            assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

/// `audit export --kind` to a file: a selection, noted as such, whose
/// records are still counted (#281 review minor 1).
#[test]
fn a_selection_export_counts_its_records() {
    let records = chain(1, 3, GENESIS_HASH);
    let server = serve(Daemon::new(Export::Whole(sealed(&records, false))));
    let path = server.dir.path().join("calls.ndjson");
    let file = path.to_str().unwrap();
    let output = andromeda(&server.path, &["audit", "export", file, "--kind", "call.*"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!("Exported 3 records (seq 1 → 3) to {file}.\n")
    );
    assert!(text(&output.stderr).contains("selection"));
}

/// The coordinator's decision on #281: an export across a quarantine is
/// its own finding, its checks past the skip are not run (not passed, not
/// failed), its records are counted, and the report says how to verify
/// each side.
#[test]
fn a_run_across_a_quarantine_says_how_to_verify_each_side() {
    let mut records = chain(1, 3, GENESIS_HASH);
    let after = chain(10, 2, &"e".repeat(64));
    records.extend(after.iter().cloned());
    let tail = previous_line_hash(records[4].as_bytes());
    let server = serve(
        Daemon::new(Export::Whole(sealed_across(&records)))
            .get("GET /v2/audit?after_seq=11&limit=1", empty_page())
            .get("GET /v2/health", health(11, &tail)),
    );
    let output = andromeda(&server.path, &["audit", "verify"]);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    for expected in [
        "Audit chain: 5 records (seq 1 → 11)\n",
        "  – sequence not checked   – hash chain not checked   ✔ tail matches andromedad\n",
        "the export crosses a quarantine",
        "`andromeda audit verify --to-seq 3` and `andromeda audit verify --from-seq 11`",
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
    assert!(!stdout.contains("--kind"), "{stdout}");
    assert!(!stdout.contains("passed"), "{stdout}");
    let output = andromeda(&server.path, &["--json", "audit", "verify"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["checks"]["seq_continuous"], Value::Null);
    assert_eq!(report["checks"]["chain_intact"], Value::Null);
    assert_eq!(
        report["quarantine"],
        json!({"after_seq": 3, "resume_seq": 10})
    );
    assert_eq!(report["records"], 5);

    // A pruned start (its `audit.pruned` record lies past the skip): the
    // first side starts from its own first record, which needs no anchor
    // (#281 re-review).
    let mut records = chain(5, 3, &"a".repeat(64));
    records.extend(chain(20, 2, &"e".repeat(64)));
    let tail = previous_line_hash(records[4].as_bytes());
    let server = serve(
        Daemon::new(Export::Whole(sealed_across(&records)))
            .get("GET /v2/audit?after_seq=21&limit=1", empty_page())
            .get("GET /v2/health", health(21, &tail)),
    );
    let output = andromeda(&server.path, &["audit", "verify"]);
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(
            "`andromeda audit verify --from-seq 6 --to-seq 7` and `andromeda audit verify \
             --from-seq 21`"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("both passing is not the whole log passing"),
        "{stdout}"
    );
}

/// A log that keeps growing through three looks: its tail is not
/// compared, which is not a mismatch. A range without records checks
/// nothing and says so.
#[test]
fn a_moving_tail_and_an_empty_range_are_not_verdicts() {
    let records = chain(1, 3, GENESIS_HASH);
    let server = serve(
        Daemon::new(Export::Whole(sealed(&records, true)))
            .get("GET /v2/audit?after_seq=3&limit=1", empty_page())
            .get("GET /v2/health", health(9, &"f".repeat(64))),
    );
    let output = andromeda(&server.path, &["audit", "verify"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("– tail not compared"));
    assert!(text(&output.stderr).contains("kept growing"));

    let server = serve(Daemon::new(Export::Whole(sealed(&[], true))));
    let output = andromeda(&server.path, &["audit", "verify", "--from-seq", "50"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).ends_with("nothing was checked: the range holds no records\n"));
    assert!(!text(&output.stdout).contains("passed"));
}

/// `-`: the export on stdout as sent, CSV copied as it comes; `--kind`
/// goes into the body and is noted as a selection. Never onto a terminal.
#[test]
fn export_to_stdout_but_not_to_a_terminal() {
    let csv = csv_export(CSV_ROWS);
    let server = serve(Daemon::new(Export::Whole(csv.clone())));
    let output = andromeda(
        &server.path,
        &[
            "audit", "export", "-", "--format", "csv", "--kind", "call.*",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(output.stdout, csv);
    assert!(text(&output.stderr).contains("selection"));
    assert_eq!(
        server.export_body(),
        Some(json!({"format": "csv", "kinds": ["call.*"]}))
    );

    let pty =
        rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)
            .unwrap();
    rustix::pty::grantpt(&pty).unwrap();
    rustix::pty::unlockpt(&pty).unwrap();
    let name = rustix::pty::ptsname(&pty, Vec::new()).unwrap();
    let terminal = std::fs::OpenOptions::new()
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let before = server.requests().len();
    let output = command(&server.path, &["audit", "export", "-"])
        .stdout(terminal)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("will not write the audit log to a terminal"));
    assert_eq!(server.requests().len(), before);
}
