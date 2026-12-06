//! Fuzzing entry points (T06-19). Each takes arbitrary bytes, must neither
//! panic nor hang, and asserts the properties that are cheap to check. The
//! cargo-fuzz targets in `fuzz/` and the stable smoke test
//! `tests/fuzz_smoke.rs` call the same functions. Not an API.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use serde_json::{Value, json};

use crate::launcher::selfcheck::SelfcheckArgs;
use crate::launcher::spec::SpawnSpec;
use crate::package::accounts::{AccountFiles, Rules};
use crate::package::preflight::{self, Protected};
use crate::package::{AptSpec, launch_plan};
use crate::proto::{
    CLIENT_TYPES, ClientMessage, Direction, Frame, FrameDecoder, HELPER_TYPES, HelperMessage,
    ReadFrameError, StreamMode,
};

const DIRECTIONS: [Direction; 2] = [Direction::ToHelper, Direction::ToClient];
/// A connection's two stream modes: pipes, and a terminal (`0x06` frames,
/// T06-18). The helper reads each with the mode its spawn chose.
const MODES: [StreamMode; 2] = [StreamMode::Pipe, StreamMode::Pty];

/// How a frame reader saw a stream: the frames up to the first error,
/// and whether the stream then ended cleanly between frames.
#[derive(Debug, PartialEq, Eq)]
struct Reading {
    frames: Vec<Frame>,
    clean: bool,
}

/// The three frame readers on one stream, in both directions and both
/// stream modes (pipes, and a terminal's, which the helper uses for a PTY
/// connection; #271 review: the terminal mode had no coverage): the
/// incremental decoder fed all at once and in pieces whose size the input
/// picks, the blocking `proto::read_frame_in` and the helper's async
/// `spawner::codec::read_frame_in`. All see the same frames and agree on a
/// clean end, every frame is one the mode allows, and every frame encodes
/// back to the bytes it came from.
pub fn frames(data: &[u8]) {
    let _ = frames_read(data);
}

/// [`frames`], returning the frame types it read: the smoke test checks
/// that the seeds reach every one, `0x06` included.
#[must_use]
pub fn frames_read(data: &[u8]) -> BTreeSet<u8> {
    let mut seen = BTreeSet::new();
    for mode in MODES {
        for direction in DIRECTIONS {
            seen.extend(frames_in(data, direction, mode));
        }
    }
    seen
}

fn frames_in(data: &[u8], direction: Direction, mode: StreamMode) -> Vec<u8> {
    {
        let whole = decode(direction, mode, &[data]);
        let step = usize::from(data.first().copied().unwrap_or(1)).max(1);
        let pieces: Vec<&[u8]> = data.chunks(step).collect();
        assert_eq!(
            decode(direction, mode, &pieces),
            whole,
            "chunking changed the frames"
        );
        assert_eq!(
            read_blocking(direction, mode, data),
            whole,
            "proto::read_frame_in"
        );
        assert_eq!(
            read_async(direction, mode, data),
            whole,
            "codec::read_frame_in"
        );
        let mut offset = 0;
        for frame in &whole.frames {
            assert!(
                frame.frame_type().allowed_in(mode),
                "a frame the mode does not allow was read"
            );
            let bytes = frame
                .encode_in(direction, mode)
                .expect("a decoded frame encodes again");
            assert_eq!(
                data.get(offset..offset + bytes.len()),
                Some(bytes.as_slice()),
                "a frame does not re-encode to its own bytes"
            );
            offset += bytes.len();
        }
        assert_eq!(whole.clean, offset == data.len(), "a clean end is the end");
        whole.frames.iter().map(|f| f.frame_type() as u8).collect()
    }
}

fn decode(direction: Direction, mode: StreamMode, pieces: &[&[u8]]) -> Reading {
    let mut decoder = FrameDecoder::new_in(direction, mode);
    let mut frames = Vec::new();
    for piece in pieces {
        decoder.push(piece);
        loop {
            match decoder.next_frame() {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => break,
                Err(_) => {
                    return Reading {
                        frames,
                        clean: false,
                    };
                }
            }
        }
    }
    let clean = decoder.finish().is_ok();
    Reading { frames, clean }
}

fn read_blocking(direction: Direction, mode: StreamMode, mut data: &[u8]) -> Reading {
    let mut frames = Vec::new();
    loop {
        match crate::proto::read_frame_in(&mut data, direction, mode) {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => {
                return Reading {
                    frames,
                    clean: true,
                };
            }
            Err(err) => {
                assert_io_free(&err);
                return Reading {
                    frames,
                    clean: false,
                };
            }
        }
    }
}

/// A byte slice is always ready, so the future finishes on its first poll;
/// a `Pending` here would be a reader that waits for nothing.
fn read_async(direction: Direction, mode: StreamMode, mut data: &[u8]) -> Reading {
    let mut frames = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        let read = pin!(crate::spawner::codec::read_frame_in(
            &mut data, direction, mode
        ));
        let Poll::Ready(result) = read.poll(&mut cx) else {
            panic!("codec::read_frame_in waited on a ready reader");
        };
        match result {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => {
                return Reading {
                    frames,
                    clean: true,
                };
            }
            Err(err) => {
                assert_io_free(&err);
                return Reading {
                    frames,
                    clean: false,
                };
            }
        }
    }
}

/// A slice never fails a read, so every error is a framing error.
fn assert_io_free(err: &ReadFrameError) {
    assert!(
        matches!(err, ReadFrameError::Frame(_)),
        "an in-memory read failed with {err:?}"
    );
}

/// A control payload as either end decodes it. A message that decodes
/// encodes again and decodes to the same message; a request in it can be
/// checked and digested without panicking.
pub fn messages(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(message) = ClientMessage::decode(text) {
        if let Ok(Frame::Control(again)) = message.to_frame() {
            assert_eq!(
                ClientMessage::decode(&again).ok().as_ref(),
                Some(&message),
                "a client message does not survive encoding"
            );
        }
        match &message {
            ClientMessage::Spawn(request) => {
                let _ = request.validate_shape();
                let _ = request.launch_digest();
            }
            ClientMessage::Apt(request) => {
                let _ = request.validate_shape();
                let _ = request.launch_digest();
                let _ = request.proxy_port();
            }
            _ => {}
        }
    }
    if let Ok(message) = HelperMessage::decode(text)
        && let Ok(Frame::Control(again)) = message.to_frame()
    {
        assert_eq!(
            HelperMessage::decode(&again).ok().as_ref(),
            Some(&message),
            "a helper message does not survive encoding"
        );
    }
}

/// The launcher's spec files: a tool spawn's and an apt phase's. A spec
/// survives a write and a read, and one that validates against its own id
/// yields an apt launch plan.
pub fn specs(data: &[u8]) {
    if let Ok(spec) = serde_json::from_slice::<SpawnSpec>(data) {
        let again = serde_json::to_vec(&spec).expect("a spec serializes");
        let again: SpawnSpec = serde_json::from_slice(&again).expect("a spec reads back");
        assert_eq!(again, spec, "a spawn spec does not survive a write");
        let _ = spec.validate(&spec.request.spawn_id);
    }
    if let Ok(spec) = serde_json::from_slice::<AptSpec>(data) {
        let again = serde_json::to_vec(&spec).expect("a spec serializes");
        let again: AptSpec = serde_json::from_slice(&again).expect("a spec reads back");
        assert_eq!(again, spec, "an apt spec does not survive a write");
        if spec.validate(&spec.resolved.launch_id).is_ok() {
            let _ = launch_plan(&spec);
        }
    }
}

/// The egress proxy's request head: parsing, the credential, the
/// destination, the canonical host and the head forwarded upstream.
pub fn proxy_head(data: &[u8]) {
    crate::egress::proxy::fuzz_head(data);
}

/// `dpkg-deb --contents` listings and the preflight rules on them.
pub fn preflight(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(entries) = preflight::parse(text) else {
        return;
    };
    for entry in &entries {
        assert!(entry.path.is_absolute(), "a listed path is relative");
        assert!(
            !entry
                .path
                .components()
                .any(|c| c == std::path::Component::ParentDir),
            "a listed path climbs: {}",
            entry.path.display()
        );
    }
    let protected = Protected {
        anchors: ["/etc/apt", "/etc/pam.d", "/etc/sudoers", "/etc/sudoers.d"]
            .iter()
            .map(PathBuf::from)
            .collect(),
        andromeda: vec!["/usr/lib/kernel".into(), "/var/lib/kernel".into()],
        bin_dirs: vec!["/usr/bin".into(), "/usr/sbin".into()],
        merged: vec![
            (PathBuf::from("/bin"), PathBuf::from("/usr/bin")),
            (PathBuf::from("/lib"), PathBuf::from("/usr/lib")),
        ],
    };
    // Half the paths exist, so both sides of every rule run.
    let exists = |p: &Path| p.as_os_str().len().is_multiple_of(2);
    let _ = preflight::check("x.deb", &entries, &protected, &exists);
}

/// The account-file rules on arbitrary before and after files (eight
/// NUL-separated parts): never a panic.
pub fn accounts(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0').map(str::to_owned);
    let mut files = || AccountFiles {
        passwd: parts.next(),
        group: parts.next(),
        shadow: parts.next(),
        gshadow: parts.next(),
    };
    let (before, after) = (files(), files());
    let protected = BTreeSet::from(["agent".to_owned()]);
    let rules = Rules {
        protected: &protected,
        range: (100, 999),
        gid_range: (100, 499),
    };
    assert!(
        rules.check(&before, &before).is_empty(),
        "unchanged account files are a violation"
    );
    let _ = rules.check(&before, &after);
    let _ = rules.check(&after, &before);
}

/// `andromeda-sandbox selfcheck` arguments (NUL-separated words): what
/// parses prints back to the same arguments.
pub fn selfcheck_args(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let words: Vec<&str> = text.split('\0').collect();
    if let Some((args, _)) = SelfcheckArgs::parse(&words) {
        let printed = args.to_args();
        let again: Vec<&str> = printed.iter().map(String::as_str).collect();
        assert_eq!(
            SelfcheckArgs::parse(&again),
            Some((args, true)),
            "selfcheck arguments do not round-trip"
        );
    }
}

/// Every entry point, for one input: the smoke test's driver.
pub fn all(data: &[u8]) {
    frames(data);
    messages(data);
    specs(data);
    proxy_head(data);
    preflight(data);
    accounts(data);
    selfcheck_args(data);
}

/// Every golden file of `tests/golden`, by name (the smoke test checks none
/// is missing).
const GOLDENS: [(&str, &str); 15] = [
    ("apt.json", include_str!("../tests/golden/apt.json")),
    (
        "apt_done.json",
        include_str!("../tests/golden/apt_done.json"),
    ),
    (
        "apt_phase.json",
        include_str!("../tests/golden/apt_phase.json"),
    ),
    (
        "exec_wire.ndjson",
        include_str!("../tests/golden/exec_wire.ndjson"),
    ),
    ("exit.json", include_str!("../tests/golden/exit.json")),
    ("hangup.json", include_str!("../tests/golden/hangup.json")),
    ("hello.json", include_str!("../tests/golden/hello.json")),
    (
        "hello_ok.json",
        include_str!("../tests/golden/hello_ok.json"),
    ),
    (
        "kernel_daemon_spec.json",
        include_str!("../tests/golden/kernel_daemon_spec.json"),
    ),
    (
        "kill_all_ok.json",
        include_str!("../tests/golden/kill_all_ok.json"),
    ),
    (
        "pty_written.json",
        include_str!("../tests/golden/pty_written.json"),
    ),
    ("resize.json", include_str!("../tests/golden/resize.json")),
    ("spawn.json", include_str!("../tests/golden/spawn.json")),
    (
        "spawn_pty.json",
        include_str!("../tests/golden/spawn_pty.json"),
    ),
    ("started.json", include_str!("../tests/golden/started.json")),
];

/// The entry points whose parser takes `data` whole: `messages` (a client
/// or a helper message) and `specs` (a spawn or an apt spec). The smoke test
/// checks that each golden file reaches the entry point it seeds (#271
/// review).
#[must_use]
pub fn read_by(data: &[u8]) -> BTreeSet<&'static str> {
    let mut read = BTreeSet::new();
    if let Ok(text) = std::str::from_utf8(data)
        && (ClientMessage::decode(text).is_ok() || HelperMessage::decode(text).is_ok())
    {
        read.insert("messages");
    }
    if serde_json::from_slice::<SpawnSpec>(data).is_ok()
        || serde_json::from_slice::<AptSpec>(data).is_ok()
    {
        read.insert("specs");
    }
    read
}

/// The names of the golden files the seeds hold.
#[must_use]
pub fn golden_names() -> Vec<&'static str> {
    GOLDENS.iter().map(|(name, _)| *name).collect()
}

fn golden(name: &str) -> &'static str {
    GOLDENS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
        .expect("a golden file the seeds hold")
}

/// A golden request without its `type`, as a spec file carries it.
fn request(golden: &str) -> Value {
    let mut value: Value = serde_json::from_str(golden).expect("a golden file is JSON");
    if let Some(object) = value.as_object_mut() {
        object.remove("type");
    }
    value
}

fn apt_spec(phase: &str, archive: Option<&str>) -> Value {
    json!({
        "request": request(golden("apt.json")),
        "phase": phase,
        "resolved": {
            "launch_id": "6c1f2b9e-0a3d-4e5f-8a7b-9c0d1e2f3a4b",
            "cgroup_dir": "/sys/fs/cgroup/andromeda/apt/6c1f2b9e",
            "tmpdir": "/run/kernel-apt/tmp-1",
            "exclude": ["/var/lib/kernel", "/workspace"],
            "exclude_strict": ["/etc/kernel"],
            "archive": archive,
            "selfcheck": [],
        },
    })
}

/// Valid inputs for every entry point: the golden files, each as a
/// control frame and all of them as one stream, the data frames (a
/// terminal's both ways too), a spawn spec with pipes and one with a
/// terminal, apt specs, proxy heads, a listing, account files and selfcheck
/// arguments. The smoke test mutates these; `examples/fuzz_seeds.rs`
/// writes them as the cargo-fuzz corpus.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = GOLDENS.iter().map(|(_, g)| g.as_bytes().to_vec()).collect();
    seeds.extend(message_seeds().into_iter().map(String::into_bytes));
    seeds.extend(frame_seeds());
    seeds.extend(spec_seeds());
    seeds.extend(text_seeds().into_iter().map(String::into_bytes));
    seeds
}

/// The message types no golden file shows, one message of each (#271
/// NOTE: `list`, `attach`, `signal`, `unblock`, `ping` and most of the
/// helper's answers had no seed). `capabilities_ok` and
/// `capabilities_changed` carry `hello_ok.json`'s capabilities.
fn message_seeds() -> Vec<String> {
    let id = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10";
    let hello_ok: Value =
        serde_json::from_str(golden("hello_ok.json")).expect("a golden file is JSON");
    let capabilities = &hello_ok["capabilities"];
    [
        json!({"type": "capabilities", "refresh": true}),
        json!({"type": "list"}),
        json!({"type": "kill_all", "accounts": ["tool", "harness"], "block_new": true}),
        json!({"type": "unblock", "accounts": ["tool"]}),
        json!({"type": "ping"}),
        json!({"type": "attach", "spawn_id": id}),
        json!({"type": "signal", "signal": "WINCH", "target": "process"}),
        json!({"type": "capabilities_ok", "capabilities": capabilities}),
        json!({"type": "capabilities_changed", "capabilities": capabilities}),
        json!({"type": "pong"}),
        json!({"type": "ok"}),
        json!({"type": "list_ok", "spawns": [{
            "spawn_id": id, "label": "service:lisa", "kind": "service", "account": "harness",
            "pid": 9, "state": "running", "started_at": "2026-12-03T15:00:02Z", "attached": false,
        }]}),
        json!({"type": "spawned", "spawn_id": id, "pid": 4242,
               "cgroup": "/sys/fs/cgroup/andromeda/exec/x", "launch_digest": "ab"}),
        json!({"type": "spawn_failed", "spawn_id": id, "step": "chdir", "errno": 2,
               "message": "no such directory", "exit_code": 125}),
        json!({"type": "attached", "spawn_id": id, "pid": 9, "state": "exited"}),
        json!({"type": "error", "code": "profile_unknown", "rule": "H5", "message": "no profile"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect()
}

/// The protocol's message types, both ways, that no seed decodes to; the
/// smoke test wants none (#271 NOTE).
#[must_use]
pub fn unseeded_message_types() -> Vec<&'static str> {
    let mut seen = BTreeSet::new();
    for seed in seeds() {
        let Ok(text) = std::str::from_utf8(&seed) else {
            continue;
        };
        let value = ClientMessage::decode(text)
            .ok()
            .and_then(|m| serde_json::to_value(m).ok())
            .or_else(|| {
                HelperMessage::decode(text)
                    .ok()
                    .and_then(|m| serde_json::to_value(m).ok())
            });
        if let Some(kind) = value.as_ref().and_then(|v| v["type"].as_str()) {
            seen.insert(kind.to_owned());
        }
    }
    CLIENT_TYPES
        .iter()
        .chain(HELPER_TYPES)
        .copied()
        .filter(|kind| !seen.contains(*kind))
        .collect()
}

/// Every golden message compact and as a control frame, the data frames,
/// and one stream to the helper with all of them.
fn frame_seeds() -> Vec<Vec<u8>> {
    let mut texts: Vec<String> = Vec::new();
    for (_, golden) in GOLDENS {
        if golden.starts_with("{\"event\"") {
            texts.extend(golden.lines().map(str::to_owned));
        }
        if let Ok(value) = serde_json::from_str::<Value>(golden) {
            texts.push(value.to_string());
        }
    }
    texts.extend(message_seeds());
    let mut seeds = Vec::new();
    let mut stream = Vec::new();
    for text in texts {
        let bytes = Frame::Control(text.clone())
            .encode(Direction::ToHelper)
            .expect("a golden frames");
        stream.extend_from_slice(&bytes);
        seeds.push(text.into_bytes());
        seeds.push(bytes);
    }
    for (frame, direction) in [
        (Frame::Stdin(b"input\n".to_vec()), Direction::ToHelper),
        (Frame::StdinClose, Direction::ToHelper),
        (Frame::Stdout(b"output\n".to_vec()), Direction::ToClient),
        (Frame::Stderr(Vec::new()), Direction::ToClient),
        // A terminal's keyboard input and screen (T06-18).
        (
            Frame::Pty(b"ls -l\r\x03\x1b[A".to_vec()),
            Direction::ToHelper,
        ),
        (
            Frame::Pty(b"\x1b[1;32m$ \x1b[0m".to_vec()),
            Direction::ToClient,
        ),
    ] {
        let bytes = frame.encode(direction).expect("a data frame encodes");
        if direction == Direction::ToHelper {
            stream.extend_from_slice(&bytes);
        }
        seeds.push(bytes);
    }
    seeds.push(stream);
    seeds
}

/// A spawn spec with pipes, one with a terminal, and an apt spec for three
/// phases, all valid.
fn spec_seeds() -> Vec<Vec<u8>> {
    let spawn = |golden_name| {
        json!({
            "request": request(golden(golden_name)),
            "resolved": {
                "uid": 1000,
                "gid": 1000,
                "groups": [953],
                "cgroup_dir": "/sys/fs/cgroup/andromeda/exec/3f0c9a1e",
                "rlimits": {"nofile": 65536, "nproc": null, "as": null},
                "oom_score_adj": 1000,
                "egress_tier": "deny_all",
                "landlock": {
                    "read": ["/usr", "/etc"],
                    "write": ["/workspace/app"],
                    "devices": ["/dev/null"],
                    "exclude": ["/workspace/.git"],
                    "scopes": ["signal"],
                    "connect_ports": [7780],
                },
            },
        })
    };
    let archive = "/var/cache/apt/archives/jq_1.7.1-6_arm64.deb";
    [
        spawn("spawn.json"),
        spawn("spawn_pty.json"),
        apt_spec("download", None),
        apt_spec("preflight", Some(archive)),
        apt_spec("install", None),
    ]
    .iter()
    .map(|spec| spec.to_string().into_bytes())
    .collect()
}

/// Proxy heads, a listing, account files and selfcheck arguments.
fn text_seeds() -> Vec<String> {
    let mut seeds: Vec<String> = [
        "CONNECT deb.debian.org:443 HTTP/1.1\r\nHost: deb.debian.org:443\r\n\
         Proxy-Authorization: Basic YXB0LXg6MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n",
        "GET http://deb.debian.org/debian/dists/trixie/InRelease HTTP/1.1\r\n\
         Host: deb.debian.org\r\nProxy-Authorization: Basic YXB0LXg6c2VjcmV0\r\n\
         Proxy-Connection: keep-alive\r\nUser-Agent: Debian APT-HTTP/1.3\r\n\r\n",
        "GET http://[::ffff:127.0.0.1]:8080?q HTTP/1.0\r\nX-A:b\r\n\r\n",
        "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "drwxr-xr-x root/root         0 2025-05-24 12:00 ./\n\
         drwxr-xr-x root/root         0 2025-05-24 12:00 ./usr/bin/\n\
         -rwxr-xr-x root/root     31352 2025-05-24 12:00:07 ./usr/bin/jq\n\
         lrwxrwxrwx root/root         0 2025-05-24 12:00 ./bin/jq -> /usr/bin/jq\n\
         hrw-r--r-- root/root         0 2025-05-24 12:00 ./etc/apt/x link to ./etc/y\n",
    ]
    .map(str::to_owned)
    .to_vec();
    let passwd = "root:x:0:0:root:/root:/bin/bash\nagent:x:1000:1000::/home/agent:/bin/bash\n";
    let shadow = "root:*:19000:0:99999:7:::\nagent:!:19000:0:99999:7:::\n";
    seeds.push(
        [
            passwd,
            "root:x:0:\nsudo:x:27:\nagent:x:1000:\n",
            shadow,
            "root:*::\nsudo:*::\nagent:!::\n",
            &format!("{passwd}_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\n"),
            "root:x:0:\nsudo:x:27:agent\nagent:x:1000:\n",
            &format!("{shadow}_apt:*:19000::::::\n"),
            "root:*::\nsudo:*::agent\nagent:!::\n",
        ]
        .join("\0"),
    );
    seeds.push(
        [
            "--json",
            "--kernel-dir",
            "/run/kernel",
            "--spawner-sock",
            "/run/kernel/spawner.sock",
            "--lisa-home",
            "/home/lisa",
            "--probe-dir",
            "/workspace/.probe",
            "--seccomp",
            "2",
            "--egress",
            "--dns",
            "--package-manager",
            "7780",
        ]
        .join("\0"),
    );
    seeds
}
