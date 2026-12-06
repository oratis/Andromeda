//! Golden and negative tests for the spawn protocol (T06 §4.3, §6).

use std::io::Cursor;

use andromeda_executor::proto::{
    Account, AptOperation, AptOutcome, AptPhase, ClientMessage, Direction, ErrorCode, Frame,
    FrameDecoder, FrameError, FrameType, HelperMessage, MAX_CONTROL_PAYLOAD, MAX_DATA_PAYLOAD,
    MAX_FRAME_LEN, OnDisconnect, ProfileName, PtySize, ReadFrameError, Role, Signal, SignalTarget,
    SpawnId, SpawnKind, SpawnRequest, StdioMode, StdioPlan, StreamMode, read_frame, read_frame_in,
    write_frame,
};
use serde_json::{Value, json};

fn golden(name: &str) -> Value {
    let path = format!("{}/tests/golden/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn assert_client_golden(name: &str) -> ClientMessage {
    let expected = golden(name);
    let message = ClientMessage::decode(&expected.to_string()).unwrap();
    assert_eq!(serde_json::to_value(&message).unwrap(), expected, "{name}");
    message
}

fn assert_helper_golden(name: &str) -> HelperMessage {
    let expected = golden(name);
    let message = HelperMessage::decode(&expected.to_string()).unwrap();
    assert_eq!(serde_json::to_value(&message).unwrap(), expected, "{name}");
    message
}

fn spawn_request() -> SpawnRequest {
    match assert_client_golden("spawn") {
        ClientMessage::Spawn(request) => *request,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn client_messages_match_golden() {
    let ClientMessage::Hello(hello) = assert_client_golden("hello") else {
        panic!("hello");
    };
    assert_eq!((hello.protocol, hello.role), (1, Role::Control));
    let request = spawn_request();
    assert_eq!(request.account, Account::Tool);
    assert_eq!(request.profile.as_str(), "workspace");
    request.validate_shape().unwrap();
}

#[test]
fn helper_messages_match_golden() {
    let HelperMessage::HelloOk(ok) = assert_helper_golden("hello_ok") else {
        panic!("hello_ok");
    };
    let caps = ok.capabilities.unwrap();
    assert_eq!(caps.accounts.tool.uid, 1000);
    assert_eq!(caps.landlock.abi, Some(6));
    assert_helper_golden("started");
    assert_helper_golden("exit");
    assert_helper_golden("kill_all_ok");
}

#[test]
fn small_messages_round_trip() {
    let id = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10";
    for client in [
        json!({"type":"ping"}),
        json!({"type":"list"}),
        json!({"type":"capabilities","refresh":true}),
        json!({"type":"kill_all","accounts":["tool","harness"],"block_new":true}),
        json!({"type":"unblock","accounts":["tool"]}),
        json!({"type":"attach","spawn_id":id}),
        json!({"type":"signal","signal":"WINCH","target":"process"}),
        json!({"type":"hello","protocol":1,"client":"andromedad/0.2.0","role":"process"}),
    ] {
        let decoded = ClientMessage::decode(&client.to_string()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), client);
        assert_eq!(decoded.type_name(), client["type"]);
    }
    for helper in [
        json!({"type":"pong"}),
        json!({"type":"ok"}),
        json!({"type":"hello_ok","protocol":1,"helper":{"version":"0.2.0","pid":7,"boot_id":"x"}}),
        json!({"type":"spawned","spawn_id":id,"pid":4242,"cgroup":"/sys/fs/cgroup/andromeda/exec/x","launch_digest":"ab"}),
        json!({"type":"spawn_failed","spawn_id":id,"step":"chdir","errno":2,"message":"no such directory","exit_code":125}),
        json!({"type":"attached","spawn_id":id,"pid":9,"state":"exited"}),
        json!({"type":"list_ok","spawns":[{"spawn_id":id,"label":"service:lisa","kind":"service",
            "account":"harness","pid":9,"state":"running","started_at":"2026-12-03T15:00:02Z","attached":false}]}),
        json!({"type":"error","code":"profile_unknown","rule":"H5","message":"no profile"}),
        json!({"type":"error","code":"not_found","message":"no such spawn"}),
    ] {
        let decoded = HelperMessage::decode(&helper.to_string()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), helper);
    }
}

#[test]
fn signal_target_defaults_to_group() {
    let ClientMessage::Signal(signal) =
        ClientMessage::decode(r#"{"type":"signal","signal":"TERM"}"#).unwrap()
    else {
        panic!("signal");
    };
    assert_eq!(
        (signal.signal, signal.target),
        (Signal::Term, SignalTarget::Group)
    );
}

#[test]
fn unknown_fields_are_rejected_everywhere() {
    let mut spawn = golden("spawn");
    let paths: &[&[&str]] = &[&[], &["limits"], &["stdio"], &["require"]];
    for path in paths {
        let mut value = spawn.clone();
        let mut target = &mut value;
        for key in *path {
            target = target.get_mut(*key).unwrap();
        }
        target["extra"] = json!(1);
        let err = ClientMessage::decode(&value.to_string()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{path:?}");
    }
    spawn["type"] = json!("spawnx");
    assert_eq!(
        ClientMessage::decode(&spawn.to_string()).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    for message in [
        json!({"type":"ping","x":1}),
        json!({"type":"list","x":1}),
        json!({"type":"hello","protocol":1,"client":"c","role":"control","x":1}),
    ] {
        assert_eq!(
            ClientMessage::decode(&message.to_string())
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }
    let mut hello_ok = golden("hello_ok");
    hello_ok["capabilities"]["cgroup"]["extra"] = json!(true);
    assert!(HelperMessage::decode(&hello_ok.to_string()).is_err());
    let mut started = golden("started");
    started["applied"]["landlock"]["extra"] = json!(true);
    assert!(HelperMessage::decode(&started.to_string()).is_err());
}

#[test]
fn wrong_direction_messages_are_bad_frames() {
    let err = ClientMessage::decode(r#"{"type":"pong"}"#).unwrap_err();
    assert_eq!(err.code, ErrorCode::BadFrame);
    let err = HelperMessage::decode(&golden("spawn").to_string()).unwrap_err();
    assert_eq!(err.code, ErrorCode::BadFrame);
    assert_eq!(err.to_message().rule.as_deref(), Some("H1"));
}

#[test]
fn scalar_enums_accept_only_strings() {
    for bad in [
        r#"{"type":"signal","signal":{"TERM":null}}"#,
        r#"{"type":"signal","signal":"term"}"#,
        r#"{"type":"signal","signal":"SEGV"}"#,
        r#"{"type":"kill_all","accounts":["root"],"block_new":false}"#,
        r#"{"type":"hello","protocol":1,"client":"c","role":"admin"}"#,
    ] {
        assert_eq!(
            ClientMessage::decode(bad).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{bad}"
        );
    }
}

#[test]
fn spawn_ids_must_be_lowercase_v4() {
    for bad in [
        "3F0C9A1E-6B0E-4D1A-9A55-2C8F1D7B6E10",
        "3f0c9a1e6b0e4d1a9a552c8f1d7b6e10",
        "3f0c9a1e-6b0e-1d1a-9a55-2c8f1d7b6e10",
        "{3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10}",
        "",
    ] {
        assert!(bad.parse::<SpawnId>().is_err(), "{bad}");
        let mut spawn = golden("spawn");
        spawn["spawn_id"] = json!(bad);
        assert!(ClientMessage::decode(&spawn.to_string()).is_err(), "{bad}");
    }
    let id = SpawnId::new();
    assert_eq!(id.to_string().parse::<SpawnId>().unwrap(), id);
}

#[test]
fn profile_names_follow_the_pattern() {
    for good in [
        "workspace",
        "service-lisa",
        "a",
        "a2345678901234567890123456789012",
    ] {
        ProfileName::new(good).unwrap();
    }
    for bad in [
        "",
        "Workspace",
        "1x",
        "-x",
        "x_y",
        "a23456789012345678901234567890123",
    ] {
        assert!(ProfileName::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn launch_digest_is_stable_and_binds_every_field() {
    let request = spawn_request();
    let digest = request.launch_digest().unwrap();
    assert_eq!(digest.len(), 64);
    // Independent recomputation: domain, newline, canonical JSON without `type`.
    let mut value = golden("spawn");
    value.as_object_mut().unwrap().remove("type");
    let canonical = andromeda_core::encoding::canonical_json::to_string(&value);
    let expected = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"andromeda.launch.v1\n");
        hasher.update(canonical.as_bytes());
        andromeda_core::encoding::hex::encode(&hasher.finalize())
    };
    assert_eq!(digest, expected);
    // Pinned value: any change to the request encoding changes it.
    assert_eq!(
        digest,
        "f657f5445de6a247778add2a81defa5e8ed36528afee231b262f6b5c2fafddef"
    );

    let mut changed = request.clone();
    changed.args.push("--release".into());
    assert_ne!(changed.launch_digest().unwrap(), digest);
    let mut changed = request.clone();
    changed.require.cgroup = true;
    assert_ne!(changed.launch_digest().unwrap(), digest);
    let mut changed = request;
    changed.env.insert("TERM".into(), "dumb".into());
    assert_ne!(changed.launch_digest().unwrap(), digest);
}

#[test]
fn shape_rules_h6_to_h11() {
    let base = spawn_request();
    let check = |edit: &dyn Fn(&mut SpawnRequest), rule: &str, code: ErrorCode| {
        let mut request = base.clone();
        edit(&mut request);
        let err = request.validate_shape().unwrap_err();
        assert_eq!((err.rule, err.code), (rule, code), "{err}");
    };
    let invalid = ErrorCode::InvalidRequest;
    check(&|r| r.program.clear(), "H6", invalid);
    check(&|r| r.program = "ca\0rgo".into(), "H6", invalid);
    check(&|r| r.program = "bin/cargo".into(), "H6", invalid);
    check(&|r| r.program = "/usr/../bin/cargo".into(), "H6", invalid);
    check(&|r| r.args.push("a\0b".into()), "H6", invalid);
    check(&|r| r.args = vec!["x".repeat(64 * 1024); 2], "H6", invalid);
    check(
        &|r| {
            r.env.insert("1BAD".into(), String::new());
        },
        "H7",
        invalid,
    );
    check(
        &|r| {
            r.env.insert("A-B".into(), String::new());
        },
        "H7",
        invalid,
    );
    check(
        &|r| {
            r.env.insert("OK".into(), "a\0".into());
        },
        "H7",
        invalid,
    );
    check(
        &|r| {
            for i in 0..=512 {
                r.env.insert(format!("V{i}"), String::new());
            }
        },
        "H7",
        invalid,
    );
    check(
        &|r| {
            r.env.insert("BIG".into(), "x".repeat(256 * 1024));
        },
        "H7",
        invalid,
    );
    check(&|r| r.cwd = "workspace".into(), "H8", invalid);
    check(&|r| r.cwd = "/workspace/../etc".into(), "H8", invalid);
    check(&|r| r.cwd = "/workspace/./app".into(), "H8", invalid);
    check(&|r| r.write_roots.push("/tmp/".into()), "H8", invalid);
    check(&|r| r.hidden_paths.push("rel".into()), "H8", invalid);
    let exceeded = ErrorCode::LimitExceeded;
    check(&|r| r.limits.wall_seconds = 14_401, "H10", exceeded);
    check(&|r| r.limits.wall_seconds = 0, "H10", exceeded);
    check(&|r| r.limits.cpu_seconds = Some(14_401), "H10", exceeded);
    check(
        &|r| r.limits.memory_bytes = Some((16 << 30) + 1),
        "H10",
        exceeded,
    );
    check(&|r| r.limits.max_processes = Some(4097), "H10", exceeded);
    check(&|r| r.on_disconnect = OnDisconnect::Detach, "H11", invalid);
    check(&|r| r.label = "has space".into(), "H1", invalid);
    check(&|r| r.label.clear(), "H1", invalid);

    let mut service = base.clone();
    service.kind = SpawnKind::Service;
    service.on_disconnect = OnDisconnect::Detach;
    service.limits.wall_seconds = 14_400;
    service.limits.memory_bytes = Some(16 << 30);
    service.limits.max_processes = Some(4096);
    service.validate_shape().unwrap();
    let mut path_program = base;
    path_program.program = "/usr/bin/cargo".into();
    path_program.args = vec!["x".repeat(64 * 1024)];
    path_program.validate_shape().unwrap();
}

#[test]
fn frames_round_trip_in_their_direction() {
    let frames = [
        (Frame::Control("{}".into()), Direction::ToHelper),
        (Frame::Control("{}".into()), Direction::ToClient),
        (Frame::Stdout(vec![1, 2, 3]), Direction::ToClient),
        (
            Frame::Stderr(vec![0xff; MAX_DATA_PAYLOAD]),
            Direction::ToClient,
        ),
        (Frame::Stdin(Vec::new()), Direction::ToHelper),
        (Frame::StdinClose, Direction::ToHelper),
    ];
    for (frame, direction) in frames {
        let bytes = frame.encode(direction).unwrap();
        // Byte-by-byte delivery exercises partial headers and payloads.
        let mut decoder = FrameDecoder::new(direction);
        let mut output = None;
        for byte in &bytes {
            assert!(output.is_none());
            decoder.push(std::slice::from_ref(byte));
            output = decoder.next_frame().unwrap();
        }
        assert_eq!(output.as_ref(), Some(&frame));
        decoder.finish().unwrap();
        let mut reader = Cursor::new(bytes);
        assert_eq!(read_frame(&mut reader, direction).unwrap(), Some(frame));
        assert!(read_frame(&mut reader, direction).unwrap().is_none());
    }
}

#[test]
fn frame_layout_is_pinned() {
    let bytes = Frame::Control("{}".into())
        .encode(Direction::ToHelper)
        .unwrap();
    assert_eq!(bytes, [0, 0, 0, 3, 0x01, b'{', b'}']);
    let bytes = Frame::StdinClose.encode(Direction::ToHelper).unwrap();
    assert_eq!(bytes, [0, 0, 0, 1, 0x05]);
    let mut out = Vec::new();
    write_frame(
        &mut out,
        &Frame::Stdout(b"hi".to_vec()),
        Direction::ToClient,
    )
    .unwrap();
    assert_eq!(out, [0, 0, 0, 3, 0x02, b'h', b'i']);
}

fn decode_err(bytes: &[u8], direction: Direction) -> FrameError {
    let mut decoder = FrameDecoder::new(direction);
    decoder.push(bytes);
    let err = decoder.next_frame().unwrap_err();
    // The decoder stays poisoned.
    decoder.push(&[0, 0, 0, 1, 1]);
    assert_eq!(decoder.next_frame().unwrap_err(), err);
    err
}

#[test]
fn framing_violations_are_rejected_early() {
    assert_eq!(
        decode_err(&[0, 0, 0, 0], Direction::ToHelper),
        FrameError::BadLength(0)
    );
    let too_long = (MAX_FRAME_LEN + 1).to_be_bytes();
    assert_eq!(
        decode_err(&too_long, Direction::ToHelper),
        FrameError::BadLength(MAX_FRAME_LEN + 1)
    );
    assert_eq!(
        decode_err(&[0, 0, 0, 1, 0x07], Direction::ToHelper),
        FrameError::UnknownType(7)
    );
    // 0x06 exists, but only on a terminal connection (T06-18).
    assert_eq!(
        decode_err(&[0, 0, 0, 1, 0x06], Direction::ToHelper),
        FrameError::WrongMode(FrameType::Pty, StreamMode::Pipe)
    );
    assert_eq!(
        decode_err(&[0, 0, 0, 1, 0x00], Direction::ToClient),
        FrameError::UnknownType(0)
    );
    assert_eq!(
        decode_err(&[0, 0, 0, 1, 0x02], Direction::ToHelper),
        FrameError::WrongDirection(FrameType::Stdout)
    );
    assert_eq!(
        decode_err(&[0, 0, 0, 1, 0x04], Direction::ToClient),
        FrameError::WrongDirection(FrameType::Stdin)
    );
    assert_eq!(
        decode_err(&[0, 0, 0, 2, 0x05, 0], Direction::ToHelper),
        FrameError::PayloadTooLarge {
            kind: FrameType::StdinClose,
            len: 1
        }
    );
    let data_len = u32::try_from(MAX_DATA_PAYLOAD + 2).unwrap().to_be_bytes();
    let mut header = data_len.to_vec();
    header.push(0x03);
    assert_eq!(
        decode_err(&header, Direction::ToClient),
        FrameError::PayloadTooLarge {
            kind: FrameType::Stderr,
            len: MAX_DATA_PAYLOAD + 1
        }
    );
    assert_eq!(
        decode_err(&[0, 0, 0, 3, 0x01, 0xc3, 0x28], Direction::ToHelper),
        FrameError::NotUtf8
    );
    // A maximal control frame is accepted; the encoder refuses oversized data.
    let mut max = (MAX_FRAME_LEN).to_be_bytes().to_vec();
    max.push(0x01);
    max.extend(std::iter::repeat_n(b'x', MAX_CONTROL_PAYLOAD));
    let mut decoder = FrameDecoder::new(Direction::ToHelper);
    decoder.push(&max);
    assert_eq!(
        decoder.next_frame().unwrap(),
        Some(Frame::Control("x".repeat(MAX_CONTROL_PAYLOAD)))
    );
    assert!(
        Frame::Stdout(vec![0; MAX_DATA_PAYLOAD + 1])
            .encode(Direction::ToClient)
            .is_err()
    );
    assert!(
        Frame::Stdin(Vec::new())
            .encode(Direction::ToClient)
            .is_err()
    );
}

#[test]
fn truncated_streams_are_reported() {
    let mut decoder = FrameDecoder::new(Direction::ToHelper);
    decoder.push(&[0, 0, 0, 5, 0x01, b'{']);
    assert!(decoder.next_frame().unwrap().is_none());
    assert_eq!(decoder.pending(), 6);
    assert_eq!(decoder.finish().unwrap_err(), FrameError::Truncated);
    for bytes in [&[0_u8, 0][..], &[0, 0, 0, 5, 0x01, b'{'][..]] {
        let err = read_frame(&mut Cursor::new(bytes.to_vec()), Direction::ToHelper).unwrap_err();
        assert!(
            matches!(err, ReadFrameError::Frame(FrameError::Truncated)),
            "{err}"
        );
    }
}

#[test]
fn control_frames_carry_messages() {
    let frame = ClientMessage::Ping {}.to_frame().unwrap();
    assert_eq!(frame, Frame::Control(r#"{"type":"ping"}"#.into()));
    let frame = HelperMessage::error(ErrorCode::Blocked, Some("H4"), "frozen")
        .to_frame()
        .unwrap();
    let Frame::Control(text) = frame else {
        panic!()
    };
    assert_eq!(
        text,
        r#"{"type":"error","code":"blocked","rule":"H4","message":"frozen"}"#
    );
}

/// Returns `ErrorKind::Interrupted` before every successful read, as a
/// blocking socket read does when a signal arrives first.
struct Interrupting<R> {
    inner: R,
    interrupt_next: bool,
}

impl<R: std::io::Read> std::io::Read for Interrupting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.interrupt_next = !self.interrupt_next;
        if self.interrupt_next {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        // One byte at a time so the header loop sees several interruptions.
        let len = buf.len().min(1);
        self.inner.read(&mut buf[..len])
    }
}

#[test]
fn interrupted_reads_are_retried() {
    let bytes = ClientMessage::Ping {}
        .to_frame()
        .unwrap()
        .encode(Direction::ToHelper)
        .unwrap();
    let mut reader = Interrupting {
        inner: Cursor::new(bytes),
        interrupt_next: false,
    };
    let frame = read_frame(&mut reader, Direction::ToHelper)
        .unwrap()
        .expect("one frame");
    assert_eq!(frame, Frame::Control(r#"{"type":"ping"}"#.into()));
    assert!(
        read_frame(&mut reader, Direction::ToHelper)
            .unwrap()
            .is_none()
    );
}

/// The root apt channel's messages (T06 §4.4.3): goldens, the shape
/// checks shared with the launcher, and the digest every phase echoes.
#[test]
fn apt_messages_match_golden_and_validate() {
    let ClientMessage::Apt(request) = assert_client_golden("apt") else {
        panic!("apt");
    };
    assert_eq!(request.operation, AptOperation::Install);
    assert_eq!(request.proxy_port(), Some(7780));
    request.validate_shape().unwrap();
    assert_eq!(ClientMessage::Apt(request.clone()).type_name(), "apt");
    let digest = request.launch_digest().unwrap();
    assert_eq!(digest.len(), 64);
    let mut other = (*request).clone();
    other.packages = vec!["curl".into()];
    assert_ne!(other.launch_digest().unwrap(), digest);

    let HelperMessage::AptPhase(phase) = assert_helper_golden("apt_phase") else {
        panic!("apt_phase");
    };
    assert_eq!(phase.phase, AptPhase::Download);
    assert_eq!(phase.applied.caps.len(), 5);
    let HelperMessage::AptDone(done) = assert_helper_golden("apt_done") else {
        panic!("apt_done");
    };
    assert_eq!(done.outcome, AptOutcome::Integrity);
    assert_eq!(done.read_only_anchor, ["/etc/apt"]);
    // An older helper's apt_done without the field still reads (D4 is new).
    let mut older = golden("apt_done");
    older.as_object_mut().unwrap().remove("read_only_anchor");
    let HelperMessage::AptDone(older) = HelperMessage::decode(&older.to_string()).unwrap() else {
        panic!("apt_done");
    };
    assert_eq!(older.read_only_anchor, Vec::<String>::new());

    // A spawn's `applied` stays as it was: `caps` is omitted when empty.
    assert!(golden("started")["applied"].get("caps").is_none());
    assert_helper_golden("started");

    // Unknown fields (a program, for one), unknown operations and wrong
    // directions are refused.
    let mut apt = golden("apt");
    apt["program"] = json!("/bin/sh");
    assert_eq!(
        ClientMessage::decode(&apt.to_string()).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    let mut apt = golden("apt");
    apt["operation"] = json!("upgrade");
    assert!(ClientMessage::decode(&apt.to_string()).is_err());
    assert_eq!(
        HelperMessage::decode(&golden("apt").to_string())
            .unwrap_err()
            .code,
        ErrorCode::BadFrame
    );
    assert_eq!(
        ClientMessage::decode(&golden("apt_done").to_string())
            .unwrap_err()
            .code,
        ErrorCode::BadFrame
    );
    // The report carries the mode, never a bare bool.
    let mut caps = golden("hello_ok");
    caps["capabilities"]["root_package_manager"] = json!(false);
    assert!(HelperMessage::decode(&caps.to_string()).is_err());
    for mode in ["off", "auto", "on"] {
        caps["capabilities"]["root_package_manager"] = json!({"mode": mode, "available": true});
        HelperMessage::decode(&caps.to_string()).unwrap();
    }
    let error =
        json!({"type":"error","code":"package_manager_unavailable","rule":"H13","message":"off"});
    let decoded = HelperMessage::decode(&error.to_string()).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), error);
}

// ---------------------------------------------------------------------------
// Terminals (T06-18)
// ---------------------------------------------------------------------------

fn pty_request() -> SpawnRequest {
    match assert_client_golden("spawn_pty") {
        ClientMessage::Spawn(request) => *request,
        other => panic!("unexpected {other:?}"),
    }
}

/// The terminal's spawn and `resize` goldens: the plan is one `pty` for
/// all three streams, it passes the shape checks, picks the connection's
/// frames, and its digest is pinned.
#[test]
fn terminal_messages_match_golden() {
    let request = pty_request();
    let size = PtySize::new(24, 80).unwrap();
    assert_eq!(request.stdio, StdioPlan::pty(size));
    assert_eq!(request.stdio.terminal(), Some(size));
    assert_eq!(request.stdio.stdin, StdioMode::Pty { rows: 24, cols: 80 });
    assert_eq!(request.stdio.stream_mode(), StreamMode::Pty);
    assert_eq!(spawn_request().stdio.stream_mode(), StreamMode::Pipe);
    assert_eq!(spawn_request().stdio.terminal(), None);
    request.validate_shape().unwrap();
    let digest = request.launch_digest().unwrap();
    let mut value = golden("spawn_pty");
    value.as_object_mut().unwrap().remove("type");
    let expected = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"andromeda.launch.v1\n");
        hasher.update(andromeda_core::encoding::canonical_json::to_string(&value).as_bytes());
        andromeda_core::encoding::hex::encode(&hasher.finalize())
    };
    assert_eq!(digest, expected);
    assert_eq!(
        digest,
        "637d24648010d7e3e85ea805d59e42a897d7cce8a6f3141fd967947cab3548a7"
    );
    let mut other = request.clone();
    other.stdio = StdioPlan::pty(PtySize::new(25, 80).unwrap());
    assert_ne!(other.launch_digest().unwrap(), digest);

    let ClientMessage::Resize(resize) = assert_client_golden("resize") else {
        panic!("resize");
    };
    assert_eq!(resize, PtySize::new(50, 132).unwrap());
    assert_eq!(ClientMessage::Resize(resize).type_name(), "resize");
    // It travels to the helper only.
    assert_eq!(
        HelperMessage::decode(&golden("resize").to_string())
            .unwrap_err()
            .code,
        ErrorCode::BadFrame
    );
}

/// `resize` and the plan's `pty` take rows and cols in 1..=4096 only;
/// anything else fails to decode (H1).
#[test]
fn terminal_sizes_are_bounded() {
    for (rows, cols) in [(1, 1), (4096, 4096), (24, 80)] {
        let resize = json!({"type":"resize","rows":rows,"cols":cols});
        ClientMessage::decode(&resize.to_string()).unwrap();
        let mut spawn = golden("spawn_pty");
        spawn["stdio"]["pty"] = json!({"rows":rows,"cols":cols});
        ClientMessage::decode(&spawn.to_string()).unwrap();
    }
    for (rows, cols) in [
        (json!(0), json!(80)),
        (json!(24), json!(0)),
        (json!(4097), json!(80)),
        (json!(24), json!(4097)),
        (json!(-1), json!(80)),
        (json!(65_536), json!(80)),
        (json!("24"), json!(80)),
        (json!(24.5), json!(80)),
        (json!(null), json!(80)),
    ] {
        let resize = json!({"type":"resize","rows":rows,"cols":cols});
        assert_eq!(
            ClientMessage::decode(&resize.to_string()).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{resize}"
        );
        let mut spawn = golden("spawn_pty");
        spawn["stdio"]["pty"] = json!({"rows":rows,"cols":cols});
        assert_eq!(
            ClientMessage::decode(&spawn.to_string()).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{}",
            spawn["stdio"]
        );
    }
    for bad in [
        json!({"type":"resize","rows":24}),
        json!({"type":"resize","rows":24,"cols":80,"x":1}),
        json!({"type":"resize","size":{"rows":24,"cols":80}}),
    ] {
        assert_eq!(
            ClientMessage::decode(&bad.to_string()).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{bad}"
        );
    }
    assert!(PtySize::new(0, 1).is_err());
    assert!(PtySize::new(1, 4097).is_err());
}

/// The plan is either the three stream modes or one terminal, never a mix,
/// and a stream mode is only `null` or `pipe` on the wire.
#[test]
fn a_stdio_plan_is_streams_or_one_terminal() {
    for stdio in [
        json!({"pty":{"rows":24,"cols":80},"stdin":"null"}),
        json!({"pty":{"rows":24,"cols":80},"stdin":null}),
        json!({"pty":{"rows":24,"cols":80},"x":1}),
        json!({"stdin":"pty","stdout":"pipe","stderr":"pipe"}),
        json!({"stdin":{"pty":{"rows":24,"cols":80}},"stdout":"pipe","stderr":"pipe"}),
        json!({"stdin":"null","stdout":"pipe"}),
        json!({"stdin":"null","stdout":"pipe","stderr":"pipe","x":1}),
        json!({"stdin":"null","stdout":"pipe","stderr":"tty"}),
        json!({}),
        json!({"pty":null}),
        json!({"pty":{"rows":24,"cols":80,"x":1}}),
        json!("pty"),
    ] {
        let mut spawn = golden("spawn");
        spawn["stdio"] = stdio.clone();
        assert_eq!(
            ClientMessage::decode(&spawn.to_string()).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{stdio}"
        );
    }
}

/// A key repeated in the plan, or inside its `pty`, is refused as the
/// derived decoders refuse it, instead of the last value winning (#202
/// review). `serde_json::Value` cannot hold a duplicate, so these are
/// spliced into the golden's text.
#[test]
fn a_stdio_plan_refuses_duplicate_keys() {
    let text = std::fs::read_to_string(format!(
        "{}/tests/golden/spawn_pty.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let plan = r#""stdio":{"pty":{"rows":24,"cols":80}}"#;
    assert!(text.contains(plan));
    ClientMessage::decode(&text).unwrap();
    for (stdio, why) in [
        (
            r#""stdio":{"pty":{"rows":24,"cols":80},"pty":{"rows":50,"cols":132}}"#,
            "duplicate field `pty`",
        ),
        (
            r#""stdio":{"pty":{"rows":24,"rows":50,"cols":80}}"#,
            "duplicate field `rows`",
        ),
        (
            r#""stdio":{"stdin":"null","stdout":"pipe","stderr":"pipe","stdin":"pipe"}"#,
            "duplicate field `stdin`",
        ),
        (
            r#""stdio":{"stdin":"null","stdout":"pipe","stdout":"null","stderr":"pipe"}"#,
            "duplicate field `stdout`",
        ),
    ] {
        let err = ClientMessage::decode(&text.replace(plan, stdio)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{stdio}");
        assert!(err.message.contains(why), "{stdio}: {}", err.message);
    }
    // The derived structs around it refuse a repeated key the same way.
    let err = ClientMessage::decode(
        &text.replace(r#""kind":"exec","#, r#""kind":"exec","kind":"exec","#),
    )
    .unwrap_err();
    assert!(
        err.message.contains("duplicate field `kind`"),
        "{}",
        err.message
    );
}

/// `hangup` (#204): its golden, it travels to the helper only, and it has
/// no fields.
#[test]
fn hangup_matches_golden() {
    let message = assert_client_golden("hangup");
    assert_eq!(message, ClientMessage::Hangup {});
    assert_eq!(message.type_name(), "hangup");
    assert_eq!(
        HelperMessage::decode(&golden("hangup").to_string())
            .unwrap_err()
            .code,
        ErrorCode::BadFrame
    );
    let extra = json!({"type":"hangup","now":true});
    assert_eq!(
        ClientMessage::decode(&extra.to_string()).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
}

/// `pty_written` answers one keyboard input frame: its golden, it travels
/// to the client only, and its shape is closed.
#[test]
fn pty_written_matches_golden() {
    let HelperMessage::PtyWritten(written) = assert_helper_golden("pty_written") else {
        panic!("pty_written");
    };
    assert_eq!(written.bytes, 3);
    assert_eq!(
        ClientMessage::decode(&golden("pty_written").to_string())
            .unwrap_err()
            .code,
        ErrorCode::BadFrame
    );
    for bad in [
        json!({"type":"pty_written"}),
        json!({"type":"pty_written","bytes":-1}),
        json!({"type":"pty_written","bytes":"3"}),
        json!({"type":"pty_written","bytes":3,"x":1}),
    ] {
        assert_eq!(
            HelperMessage::decode(&bad.to_string()).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{bad}"
        );
    }
    assert_eq!(andromeda_executor::proto::PTY_INPUT_WINDOW, 4);
}

/// H11 and the plan's shape, for requests built in Rust (the launcher
/// reruns these on the spec): a terminal is never detached, and it is the
/// same terminal on all three streams with a bounded size. Such a plan
/// cannot even be serialized, so it has no launch digest.
#[test]
fn terminal_shape_rules() {
    let base = pty_request();
    let mut detached = base.clone();
    detached.kind = SpawnKind::Service;
    detached.on_disconnect = OnDisconnect::Detach;
    let err = detached.validate_shape().unwrap_err();
    assert_eq!((err.rule, err.code), ("H11", ErrorCode::InvalidRequest));
    let mut service = base.clone();
    service.kind = SpawnKind::Service;
    service.validate_shape().unwrap();

    let pty = StdioMode::Pty { rows: 24, cols: 80 };
    let inconsistent = [
        StdioPlan {
            stdin: pty,
            stdout: StdioMode::Pipe,
            stderr: StdioMode::Pipe,
        },
        StdioPlan {
            stdin: StdioMode::Null,
            stdout: pty,
            stderr: pty,
        },
        StdioPlan {
            stdin: pty,
            stdout: pty,
            stderr: StdioMode::Pty { rows: 25, cols: 80 },
        },
        StdioPlan::pty(PtySize { rows: 0, cols: 80 }),
        StdioPlan::pty(PtySize {
            rows: 24,
            cols: 5000,
        }),
    ];
    for stdio in inconsistent {
        let mut request = base.clone();
        request.stdio = stdio.clone();
        assert_eq!(request.stdio.stream_mode(), StreamMode::Pty);
        let err = request.validate_shape().unwrap_err();
        assert_eq!(
            (err.rule, err.code),
            ("H1", ErrorCode::InvalidRequest),
            "{stdio:?}"
        );
        if stdio.terminal().is_none() {
            assert!(request.launch_digest().is_err(), "{stdio:?}");
            assert!(ClientMessage::Spawn(Box::new(request)).to_frame().is_err());
        }
    }
}

/// Frame 0x06 travels both ways on a terminal connection and nowhere
/// else; the four pipe frames are refused on a terminal connection. Both
/// are decided from the five header bytes.
#[test]
fn pty_frames_follow_the_connection_mode() {
    for direction in [Direction::ToHelper, Direction::ToClient] {
        let frame = Frame::Pty(vec![0x1b, b'[', b'A', 0xff]);
        let bytes = frame.encode(direction).unwrap();
        assert_eq!(&bytes[..5], [0, 0, 0, 5, 0x06]);
        let mut decoder = FrameDecoder::new_in(direction, StreamMode::Pty);
        let mut output = None;
        for byte in &bytes {
            assert!(output.is_none());
            decoder.push(std::slice::from_ref(byte));
            output = decoder.next_frame().unwrap();
        }
        assert_eq!(output.as_ref(), Some(&frame));
        let mut reader = Cursor::new(bytes.clone());
        assert_eq!(
            read_frame_in(&mut reader, direction, StreamMode::Pty).unwrap(),
            Some(frame.clone())
        );
        // On a pipe connection, refused before the payload.
        let mut decoder = FrameDecoder::new(direction);
        decoder.push(&bytes[..5]);
        assert_eq!(
            decoder.next_frame().unwrap_err(),
            FrameError::WrongMode(FrameType::Pty, StreamMode::Pipe)
        );
        assert!(matches!(
            frame.encode_in(direction, StreamMode::Pipe),
            Err(FrameError::WrongMode(FrameType::Pty, StreamMode::Pipe))
        ));
        // Control frames travel in both modes.
        let control = Frame::Control("{}".into());
        let mut reader = Cursor::new(control.encode_in(direction, StreamMode::Pty).unwrap());
        assert_eq!(
            read_frame_in(&mut reader, direction, StreamMode::Pty).unwrap(),
            Some(control)
        );
    }
    for (frame, direction) in [
        (Frame::Stdout(vec![1]), Direction::ToClient),
        (Frame::Stderr(vec![1]), Direction::ToClient),
        (Frame::Stdin(vec![1]), Direction::ToHelper),
        (Frame::StdinClose, Direction::ToHelper),
    ] {
        let kind = frame.frame_type();
        let bytes = frame.encode(direction).unwrap();
        let mut decoder = FrameDecoder::new_in(direction, StreamMode::Pty);
        decoder.push(&bytes[..5]);
        assert_eq!(
            decoder.next_frame().unwrap_err(),
            FrameError::WrongMode(kind, StreamMode::Pty)
        );
        assert!(frame.encode_in(direction, StreamMode::Pty).is_err());
    }
    // The direction check stays: a pipe frame in the wrong direction is
    // still that, in either mode.
    let mut decoder = FrameDecoder::new_in(Direction::ToHelper, StreamMode::Pty);
    decoder.push(&[0, 0, 0, 1, 0x02]);
    assert_eq!(
        decoder.next_frame().unwrap_err(),
        FrameError::WrongDirection(FrameType::Stdout)
    );
    // The same 64 KiB limit as the pipe frames.
    let mut header = u32::try_from(MAX_DATA_PAYLOAD + 2)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    header.push(0x06);
    let mut decoder = FrameDecoder::new_in(Direction::ToHelper, StreamMode::Pty);
    decoder.push(&header);
    assert_eq!(
        decoder.next_frame().unwrap_err(),
        FrameError::PayloadTooLarge {
            kind: FrameType::Pty,
            len: MAX_DATA_PAYLOAD + 1
        }
    );
    let mut out = Vec::new();
    write_frame(&mut out, &Frame::Pty(b"hi".to_vec()), Direction::ToClient).unwrap();
    assert_eq!(out, [0, 0, 0, 3, 0x06, b'h', b'i']);
}
