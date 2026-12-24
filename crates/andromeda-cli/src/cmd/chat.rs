//! `andromeda chat` and `andromeda chat pipe` (T10 §4.6.12): reaching the
//! LISA andromedad supervises, from outside the container.
//!
//! LISA Web listens on 127.0.0.1:5757 inside the machine and nowhere else
//! (T11 §4.11). `chat pipe` carries **one** connection to it over standard
//! input and output, so a forwarder on the container's host reaches it with
//! `docker exec -i`; `chat` says how. No port is opened here, LISA's
//! address does not change, the target is a constant (this is no general
//! forwarder), and no key or gateway token is read. What LISA then does
//! passes the gate as ever: this carries bytes, it decides nothing.
//!
//! **Who may.** andromedad decides, from the socket's peer credentials,
//! before anything connects to LISA: `GET /v2/services` refuses the `agent`
//! and `lisa` accounts (403) and unknown ones (401), and `GET /v2/whoami`
//! must say `operator`. This is not what keeps `agent` from LISA's port:
//! the command runs with the caller's own credentials, so it gives nobody a
//! reach they lacked, and an `agent` process could as well connect by
//! itself, if the kernel (nftables or Landlock, T06 §4.9) did not refuse
//! that. Where neither works the posture says `lisa_web_loopback_trusted`.
//!
//! **To whom.** While LISA is down, any process may take a free port, and
//! `agent` could wait there for the operator's words. So the listening
//! socket must belong to the account of the `lisa` process andromedad
//! supervises (`/proc/net/tcp`), the same socket before and after
//! connecting, and only then does a byte pass. What cannot be read counts
//! as not LISA's.
//!
//! **The relay** has no notion of HTTP: every read is written at once
//! (event streams), nothing times out (a conversation may be quiet for
//! hours), the end of the input closes only LISA's receiving side, and the
//! end of LISA's answer ends the command.

use std::io::{ErrorKind, IsTerminal as _, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
use std::path::Path;
use std::time::Duration;

use clap::Subcommand;
use serde_json::{Value, json};

use super::Context;
use crate::client::Method;
use crate::failure::{CliError, exit};
use crate::messages::{ChatMsg, Msg, Who};
use crate::output::{Output, sanitize_line, when};

/// Where the supervised LISA listens (`andromeda_lisa::launch::PORT`, which
/// a test compares: the crate is not one the CLI ships with).
const LISA: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5757);

/// The service's name (`andromeda_lisa::launch::SERVICE`).
const SERVICE: &str = "lisa";

/// For the connection itself, on loopback; nothing after it has a limit.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// What `chat` prints for the computer that runs the container.
const FORWARD: &str = "socat TCP-LISTEN:5757,bind=127.0.0.1,reuseaddr,fork \
                       EXEC:'docker exec -i <container> andromeda chat pipe'";

/// `andromeda chat …`
#[derive(Debug, Subcommand)]
pub(crate) enum ChatCommand {
    /// Carry one connection to LISA over standard input and output, for a
    /// forwarder on the container's host (`docker exec -i`, not `-it`).
    Pipe,
}

pub(crate) fn run(context: &Context, command: Option<&ChatCommand>) -> Result<(), CliError> {
    let proc = Path::new("/proc");
    match command {
        None => how(context, LISA, proc),
        Some(ChatCommand::Pipe) => {
            // Before anything is asked: a terminal would echo and rewrite
            // the bytes, and show whatever the page sends.
            if std::io::stdin().is_terminal() || std::io::stdout().is_terminal() {
                return Err(failed(
                    context.output,
                    exit::USAGE,
                    "usage",
                    ChatMsg::PipeTerminal,
                ));
            }
            pipe(context, LISA, proc)
        }
    }
}

/// `andromeda chat pipe`, once neither end is a terminal.
fn pipe(context: &Context, address: SocketAddrV4, proc: &Path) -> Result<(), CliError> {
    let lisa = open(context, address, proc)?;
    relay(lisa, std::io::stdin(), std::io::stdout()).map_err(|error| {
        failed(
            context.output,
            exit::RUNTIME,
            "lisa_connection_lost",
            ChatMsg::Broken {
                error: error.to_string(),
            },
        )
    })
}

/// `andromeda chat`: the checks `chat pipe` makes, then how to open the
/// conversation.
fn how(context: &Context, address: SocketAddrV4, proc: &Path) -> Result<(), CliError> {
    drop(open(context, address, proc)?);
    let output = context.output;
    if output.json {
        return Output::data(&json!({"ready": true, "address": address.to_string()}));
    }
    let line = |message| output.render(&Msg::Chat(message));
    let text = [
        line(ChatMsg::Ready {
            address: address.to_string(),
        }),
        line(ChatMsg::Forward),
        String::new(),
        format!("  {FORWARD}"),
        String::new(),
        line(ChatMsg::Browse),
        line(ChatMsg::Exposure),
        line(ChatMsg::Approvals),
    ];
    Output::raw(text.join("\n").as_bytes())
}

/// A connection to the supervised LISA, once andromedad says the caller is
/// the operator, nothing is stopped and LISA is ready, and the kernel says
/// the listening socket is LISA's.
fn open(context: &Context, address: SocketAddrV4, proc: &Path) -> Result<TcpStream, CliError> {
    let output = context.output;
    let client = context.client();
    let services = context.request(&client, Method::Get, "/v2/services", None)?;
    let whoami = context.request(&client, Method::Get, "/v2/whoami", None)?;
    // A viewer or the host app may read the services too.
    if whoami["principal"] != "operator" {
        let principal = whoami["principal"].as_str().unwrap_or("unknown");
        return Err(CliError {
            exit: exit::PRINCIPAL,
            code: Some("forbidden".to_owned()),
            message: output.render(&Msg::NeedsOperatorOther {
                principal: sanitize_line(principal),
                who: Who {
                    uid: whoami["uid"].as_u64().and_then(|uid| uid.try_into().ok()),
                    user: None,
                },
            }),
            causes: Vec::new(),
        });
    }
    let health = context.request(&client, Method::Get, "/v2/health", None)?;
    let stopped = &health["stopped"];
    if stopped["active"] != Value::Bool(false) {
        return Err(CliError {
            exit: exit::STOPPED,
            code: Some("stopped".to_owned()),
            message: output.render(&Msg::Stopped {
                since: when(&stopped["since"]),
                by: stopped["by"].as_str().map(sanitize_line),
            }),
            causes: Vec::new(),
        });
    }
    let lisa = services["services"]
        .as_array()
        .and_then(|services| services.iter().find(|service| service["name"] == SERVICE))
        .unwrap_or(&Value::Null);
    if lisa["state"] != "ready" {
        return Err(failed(
            output,
            exit::RUNTIME,
            "lisa_not_ready",
            ChatMsg::NotReady {
                state: sanitize_line(lisa["state"].as_str().unwrap_or("?")),
                detail: lisa["detail"].as_str().map(sanitize_line),
            },
        ));
    }

    let not_lisa = || {
        failed(
            output,
            exit::RUNTIME,
            "lisa_unverified",
            ChatMsg::NotLisa {
                address: address.to_string(),
            },
        )
    };
    let before = lisas_socket(proc, address, &lisa["pid"]).ok_or_else(not_lisa)?;
    let stream = TcpStream::connect_timeout(&address.into(), CONNECT_TIMEOUT).map_err(|error| {
        failed(
            output,
            exit::RUNTIME,
            "lisa_unreachable",
            ChatMsg::ConnectFailed {
                address: address.to_string(),
                error: error.to_string(),
            },
        )
    })?;
    // The same socket still listens, so it is the one that answered: one
    // that took the port in between would be another.
    if lisas_socket(proc, address, &lisa["pid"]).as_ref() != Some(&before) {
        return Err(not_lisa());
    }
    // Small writes (keystrokes in a shared terminal) leave at once.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// The inodes of the sockets listening on exactly `address`, if there is
/// one and every one belongs to the account process `pid` runs as.
fn lisas_socket(proc: &Path, address: SocketAddrV4, pid: &Value) -> Option<Vec<u64>> {
    let status = std::fs::read_to_string(proc.join(pid.as_u64()?.to_string()).join("status"));
    // Uid: real, effective, saved, file system. A socket's is the last.
    let account: u32 = status
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(3)?
        .parse()
        .ok()?;
    let sockets = listening(
        &std::fs::read_to_string(proc.join("net/tcp")).ok()?,
        address,
    )?;
    (!sockets.is_empty() && sockets.iter().all(|(owner, _)| *owner == account))
        .then(|| sockets.into_iter().map(|(_, inode)| inode).collect())
}

/// `(uid, inode)` of each socket listening on exactly `address` in
/// `/proc/net/tcp`; `None` for a line that is not understood. A socket on
/// every address (`0.0.0.0`) does not count: the kernel prefers the exact
/// one.
fn listening(table: &str, address: SocketAddrV4) -> Option<Vec<(u32, u64)>> {
    // The kernel prints the address as the integer it has in memory.
    let local = format!(
        "{:08X}:{:04X}",
        u32::from_ne_bytes(address.ip().octets()),
        address.port()
    );
    let mut found = Vec::new();
    for line in table.lines().skip(1).filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl local remote st queues timer retransmits uid timeout inode …
        let (at, state) = (fields.get(1)?, fields.get(3)?);
        if *at == local && *state == "0A" {
            found.push((fields.get(7)?.parse().ok()?, fields.get(9)?.parse().ok()?));
        }
    }
    Some(found)
}

/// Carries `input` to LISA and LISA's bytes to `output` until LISA ends its
/// side, or the client stops reading. `input` is read on a thread that may
/// still wait for the client when this returns; the process then ends.
fn relay(
    mut lisa: TcpStream,
    mut input: impl Read + Send + 'static,
    mut output: impl Write,
) -> std::io::Result<()> {
    let mut to_lisa = lisa.try_clone()?;
    std::thread::spawn(move || {
        // How it ended does not matter here: LISA closing early is seen
        // where its answer is read, and a client that is gone has ended.
        let _ = copy(&mut input, &mut to_lisa);
        let _ = to_lisa.shutdown(Shutdown::Write);
    });
    match copy(&mut lisa, &mut output) {
        End::Input => Ok(()),
        // The browser closed the page: nobody to tell.
        End::Write(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        End::Read(error) | End::Write(error) => Err(error),
    }
}

/// How a [`copy`] ended.
enum End {
    Input,
    Read(std::io::Error),
    Write(std::io::Error),
}

/// Copies until the input ends, each read written and flushed before the
/// next one: standard output would keep what has no newline yet. Not
/// `std::io::copy`: which side failed matters.
fn copy(from: &mut impl Read, to: &mut impl Write) -> End {
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => return End::Input,
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return End::Read(error),
        };
        if let Err(error) = to.write_all(&buffer[..read]).and_then(|()| to.flush()) {
            return End::Write(error);
        }
    }
}

fn failed(output: Output, exit: u8, code: &str, message: ChatMsg) -> CliError {
    CliError {
        exit,
        code: Some(code.to_owned()),
        message: output.render(&Msg::Chat(message)),
        causes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;

    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::response::{IntoResponse as _, Response};
    use axum::routing::get;

    use super::*;
    use crate::client::testing::SocketServer;

    /// The `lisa` process andromedad reports, and its account.
    const PID: u64 = 412;
    const LISA_UID: u32 = 1001;
    const AGENT_UID: u32 = 1000;

    fn v2(status: u16, body: &Value) -> Response {
        (
            StatusCode::from_u16(status).unwrap(),
            [(
                header::HeaderName::from_static("x-andromeda-api-version"),
                "2",
            )],
            axum::Json(body.clone()),
        )
            .into_response()
    }

    /// What andromedad answers. The default: an operator, nothing stopped,
    /// LISA ready.
    struct Daemon {
        services: (u16, Value),
        whoami: Value,
        health: Value,
    }

    fn lisa_service() -> Value {
        json!({"name": "lisa", "account": "harness", "critical": true, "state": "ready", "pid": PID})
    }

    impl Default for Daemon {
        fn default() -> Self {
            Self {
                services: (
                    200,
                    json!({"services": [{"name": "web", "state": "backoff", "pid": null}, lisa_service()]}),
                ),
                whoami: json!({"principal": "operator", "uid": 0, "listener": "control"}),
                health: json!({"stopped": {"active": false, "since": null, "by": null}}),
            }
        }
    }

    impl Daemon {
        fn with_lisa(edit: impl FnOnce(&mut Value)) -> Self {
            let mut daemon = Self::default();
            edit(&mut daemon.services.1["services"][1]);
            daemon
        }

        fn serve(self) -> SocketServer {
            let Self {
                services,
                whoami,
                health,
            } = self;
            SocketServer::spawn(
                Router::new()
                    .route(
                        "/v2/services",
                        get(move || async move { v2(services.0, &services.1) }),
                    )
                    .route("/v2/whoami", get(move || async move { v2(200, &whoami) }))
                    .route("/v2/health", get(move || async move { v2(200, &health) })),
            )
        }
    }

    /// LISA's port, an ephemeral one here, and a `/proc` that shows whose
    /// it is.
    struct Machine {
        listener: TcpListener,
        address: SocketAddrV4,
        proc: tempfile::TempDir,
    }

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    /// One line of `/proc/net/tcp`, as the kernel writes it.
    fn socket_line(address: SocketAddrV4, state: &str, uid: u32, inode: u64) -> String {
        format!(
            "   0: {:08X}:{:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {uid:5}        0 {inode} 1 0000000000000000 100 0 0 10 0\n",
            u32::from_ne_bytes(address.ip().octets()),
            address.port()
        )
    }

    impl Machine {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
                unreachable!("bound to an IPv4 address")
            };
            let machine = Self {
                listener,
                address,
                proc: tempfile::tempdir().unwrap(),
            };
            machine.process(&format!(
                "Name:\tnode\nUid:\t{LISA_UID}\t{LISA_UID}\t{LISA_UID}\t{LISA_UID}\nGid:\t7\t7\t7\t7\n"
            ));
            std::fs::create_dir(machine.proc.path().join("net")).unwrap();
            machine.sockets(&socket_line(address, "0A", LISA_UID, 41));
            machine
        }

        fn process(&self, status: &str) {
            let dir = self.proc.path().join(PID.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("status"), status).unwrap();
        }

        fn table(&self) -> PathBuf {
            self.proc.path().join("net/tcp")
        }

        fn sockets(&self, lines: &str) {
            std::fs::write(self.table(), format!("{HEADER}{lines}")).unwrap();
        }

        /// The connection LISA gets. A read that waits longer than this
        /// fails the test instead of hanging it.
        fn accept(&self) -> TcpStream {
            let (connection, _) = self.listener.accept().unwrap();
            let deadline = Some(Duration::from_secs(20));
            connection.set_read_timeout(deadline).unwrap();
            connection
        }

        /// Whether something connected to the port.
        fn reached(&self) -> bool {
            self.listener.set_nonblocking(true).unwrap();
            self.listener.accept().is_ok()
        }
    }

    fn context(socket: &Path) -> Context {
        Context {
            output: Output::default(),
            socket: socket.to_owned(),
            yes: false,
        }
    }

    /// The constants the CLI repeats are the supervisor's.
    #[test]
    fn the_target_is_where_andromedad_starts_lisa() {
        assert_eq!(LISA.to_string(), "127.0.0.1:5757");
        assert_eq!(LISA.port(), andromeda_lisa::launch::PORT);
        assert_eq!(SERVICE, andromeda_lisa::launch::SERVICE);
    }

    #[test]
    fn a_ready_lisa_is_reached() {
        let (server, machine) = (Daemon::default().serve(), Machine::new());
        open(&context(&server.path), machine.address, machine.proc.path()).unwrap();
        assert!(machine.reached());
        how(&context(&server.path), machine.address, machine.proc.path()).unwrap();
    }

    /// andromedad's answer decides, before anything connects to LISA: the
    /// agent's, LISA's and unknown accounts by its endpoint table, a viewer
    /// or host by the principal it names; then the stop, then LISA's state.
    #[test]
    fn nothing_connects_unless_andromedad_agrees() {
        let refused = |status, code: &str| Daemon {
            services: (
                status,
                json!({"error": code, "message": "needs operator, host or viewer"}),
            ),
            ..Daemon::default()
        };
        let caller = |principal: &str| Daemon {
            whoami: json!({"principal": principal, "uid": AGENT_UID}),
            ..Daemon::default()
        };
        let stopped = |stopped: Value| Daemon {
            health: json!({"stopped": stopped}),
            ..Daemon::default()
        };
        let cases = [
            ("agent", refused(403, "forbidden"), 4, "forbidden"),
            (
                "unknown",
                refused(401, "principal_unknown"),
                4,
                "principal_unknown",
            ),
            ("viewer", caller("viewer"), 4, "forbidden"),
            ("host", caller("host"), 4, "forbidden"),
            (
                "no principal",
                Daemon {
                    whoami: json!({}),
                    ..Daemon::default()
                },
                4,
                "forbidden",
            ),
            (
                "stopped",
                stopped(json!({"active": true, "since": "2026-12-03T15:02:11Z", "by": "operator"})),
                9,
                "stopped",
            ),
            ("stop not told", stopped(Value::Null), 9, "stopped"),
            (
                "starting",
                Daemon::with_lisa(|lisa| lisa["state"] = json!("starting")),
                1,
                "lisa_not_ready",
            ),
            (
                "another service only",
                Daemon::with_lisa(|lisa| lisa["name"] = json!("web2")),
                1,
                "lisa_not_ready",
            ),
            (
                "supervisor not up",
                refused(503, "sandbox_unavailable"),
                1,
                "sandbox_unavailable",
            ),
        ];
        for (name, daemon, exit, code) in cases {
            let (server, machine) = (daemon.serve(), Machine::new());
            let error =
                open(&context(&server.path), machine.address, machine.proc.path()).unwrap_err();
            assert_eq!(
                (error.exit, error.code.as_deref()),
                (exit, Some(code)),
                "{name}: {error:?}"
            );
            assert!(!machine.reached(), "{name}");
        }
        let machine = Machine::new();
        let gone = context(&machine.proc.path().join("no.sock"));
        let error = open(&gone, machine.address, machine.proc.path()).unwrap_err();
        assert_eq!(error.exit, exit::UNREACHABLE);
        assert!(!machine.reached());
    }

    /// Adversarial: the port is held by another account (`agent` waiting
    /// for the operator while LISA is down), or whose it is cannot be read.
    /// Nothing connects.
    #[test]
    fn a_port_that_is_not_lisas_is_not_connected_to() {
        type Alter = fn(&Machine);
        let cases: [(&str, Alter); 10] = [
            ("agent's socket", |m| {
                m.sockets(&socket_line(m.address, "0A", AGENT_UID, 41));
            }),
            ("one of two", |m| {
                m.sockets(&format!(
                    "{}{}",
                    socket_line(m.address, "0A", LISA_UID, 41),
                    socket_line(m.address, "0A", AGENT_UID, 42)
                ));
            }),
            ("LISA connected, not listening", |m| {
                m.sockets(&socket_line(m.address, "01", LISA_UID, 41));
            }),
            ("LISA's on another port", |m| {
                let other = SocketAddrV4::new(*m.address.ip(), m.address.port() ^ 1);
                m.sockets(&socket_line(other, "0A", LISA_UID, 41));
            }),
            ("LISA's on every address", |m| {
                let every = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, m.address.port());
                m.sockets(&socket_line(every, "0A", LISA_UID, 41));
            }),
            ("no socket", |m| m.sockets("")),
            ("a line cut short", |m| m.sockets("   0: 0100007F\n")),
            ("no table", |m| std::fs::remove_file(m.table()).unwrap()),
            ("no such process", |m| {
                std::fs::remove_dir_all(m.proc.path().join(PID.to_string())).unwrap();
            }),
            ("no account", |m| m.process("Name:\tnode\n")),
        ];
        for (name, alter) in cases {
            let (server, machine) = (Daemon::default().serve(), Machine::new());
            alter(&machine);
            let error =
                open(&context(&server.path), machine.address, machine.proc.path()).unwrap_err();
            assert_eq!(
                (error.exit, error.code.as_deref()),
                (exit::RUNTIME, Some("lisa_unverified")),
                "{name}"
            );
            assert!(!machine.reached(), "{name}");
        }
        // A viewer's answer has no `pid`; nor may it be anything else.
        for pid in [Value::Null, json!("412"), json!(-1), json!("../self")] {
            let server = Daemon::with_lisa(|lisa| lisa["pid"] = pid.clone()).serve();
            let machine = Machine::new();
            let error =
                open(&context(&server.path), machine.address, machine.proc.path()).unwrap_err();
            assert_eq!(error.code.as_deref(), Some("lisa_unverified"), "{pid}");
            assert!(!machine.reached(), "{pid}");
        }
    }

    /// Adversarial: another socket of the port after connecting than
    /// before, even one of LISA's: something else may have answered. The
    /// connection is closed with nothing sent.
    #[test]
    fn the_socket_must_be_the_same_after_connecting() {
        let (server, machine) = (Daemon::default().serve(), Machine::new());
        std::fs::remove_file(machine.table()).unwrap();
        let made = Command::new("mkfifo").arg(machine.table()).status();
        assert!(made.unwrap().success());
        let (table, address) = (machine.table(), machine.address);
        let listener = machine.listener.try_clone().unwrap();
        // The second table is written once the connection is there, which
        // is after the first was read to its end.
        let answered = thread::spawn(move || {
            let table_with = |inode| {
                let line = socket_line(address, "0A", LISA_UID, inode);
                std::fs::write(&table, format!("{HEADER}{line}")).unwrap();
            };
            table_with(41);
            let (mut connection, _) = listener.accept().unwrap();
            table_with(42);
            let mut received = Vec::new();
            connection.read_to_end(&mut received).unwrap();
            received
        });
        let error = open(&context(&server.path), address, machine.proc.path()).unwrap_err();
        assert_eq!(error.code.as_deref(), Some("lisa_unverified"));
        assert_eq!(answered.join().unwrap(), b"");
    }

    /// 8 MiB each way at the same time, neither waiting for the other;
    /// then the client's end reaches LISA while its answer still comes.
    #[test]
    fn large_transfers_go_both_ways_and_the_clients_end_is_passed_on() {
        let pattern = |seed: usize| -> Vec<u8> {
            (0..8 << 20)
                .map(|n: usize| u8::try_from((n / 7 + seed) % 251).unwrap())
                .collect()
        };
        let (upload, download) = (pattern(1), pattern(2));
        let machine = Machine::new();
        let stream = TcpStream::connect(machine.address).unwrap();
        let answer = download.clone();
        let lisa = thread::spawn(move || {
            let mut connection = machine.accept();
            let mut writer = connection.try_clone().unwrap();
            let writing = thread::spawn(move || writer.write_all(&answer).unwrap());
            let mut received = Vec::new();
            connection.read_to_end(&mut received).unwrap();
            writing.join().unwrap();
            connection.write_all(b"after your end").unwrap();
            received
        });
        let mut output = Vec::new();
        relay(stream, Cursor::new(upload.clone()), &mut output).unwrap();
        assert!(lisa.join().unwrap() == upload, "the upload differs");
        assert_eq!(output.split_off(download.len()), b"after your end");
        assert!(output == download, "the download differs");
    }

    /// LISA's end ends the command although the client still says nothing;
    /// a client that stops reading is no failure, a broken connection is.
    #[test]
    fn how_a_connection_ends() {
        let connect = || {
            let machine = Machine::new();
            let stream = TcpStream::connect(machine.address).unwrap();
            (stream, machine.accept())
        };
        let (stream, mut lisa) = connect();
        let (silent, _client) = UnixStream::pair().unwrap();
        lisa.write_all(b"bye").unwrap();
        drop(lisa);
        let mut output = Vec::new();
        relay(stream, silent, &mut output).unwrap();
        assert_eq!(output, b"bye");

        let (stream, mut lisa) = connect();
        let (silent, _client) = UnixStream::pair().unwrap();
        let (gone, other_end) = UnixStream::pair().unwrap();
        drop(other_end);
        lisa.write_all(b"data: nobody reads this\n\n").unwrap();
        relay(stream, silent, gone).unwrap();

        // Closing without lingering resets the connection.
        let (stream, lisa) = connect();
        rustix::net::sockopt::set_socket_linger(&lisa, Some(Duration::ZERO)).unwrap();
        drop(lisa);
        let (silent, _client) = UnixStream::pair().unwrap();
        let error = relay(stream, silent, std::io::sink()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    }

    const AS_A_PROCESS: &str = "ANDROMEDA_TEST_CHAT_PIPE";

    /// Not a test by itself: `chat pipe` for the next one, as a process of
    /// its own with real standard input and output.
    #[test]
    fn chat_pipe_process() {
        let Ok(arguments) = std::env::var(AS_A_PROCESS) else {
            return;
        };
        let (address, dir) = arguments.split_once(' ').unwrap();
        let dir = Path::new(dir);
        let socket = std::fs::read_to_string(dir.join("socket")).unwrap();
        let done = pipe(&context(Path::new(&socket)), address.parse().unwrap(), dir);
        // As `main` ends: the thread that reads the input may still wait.
        std::process::exit(done.map_or_else(|error| error.exit.into(), |()| 0));
    }

    /// An event stream through real standard input and output: each piece
    /// arrives when LISA sends it, without a newline and after a quiet
    /// spell, and the process ends with LISA's side although its input
    /// stays open.
    #[test]
    fn an_event_stream_arrives_as_it_is_sent() {
        let (server, machine) = (Daemon::default().serve(), Machine::new());
        std::fs::write(
            machine.proc.path().join("socket"),
            server.path.to_str().unwrap(),
        )
        .unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cmd::chat::tests::chat_pipe_process",
                "--nocapture",
            ])
            .env(
                AS_A_PROCESS,
                format!("{} {}", machine.address, machine.proc.path().display()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut request = child.stdin.take().unwrap();
        let mut answer = child.stdout.take().unwrap();
        let (sender, pieces) = mpsc::channel();
        thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read @ 1..) = answer.read(&mut buffer) {
                let _ = sender.send(buffer[..read].to_vec());
            }
        });
        let mut lisa = machine.accept();
        // No newline either way: a browser's upload has none to wait for.
        request.write_all(b"GET /events").unwrap();
        let mut seen = [0; 11];
        lisa.read_exact(&mut seen).unwrap();
        assert_eq!(&seen, b"GET /events");

        // The test harness's own lines come first.
        let mut shown = String::new();
        for (piece, quiet) in [("data: one", 0), ("data: two", 1_500), ("\u{1f389}", 0)] {
            thread::sleep(Duration::from_millis(quiet));
            lisa.write_all(piece.as_bytes()).unwrap();
            while !shown.ends_with(piece) {
                let more = pieces
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|_| panic!("{piece} is held back: {shown:?}"));
                shown.push_str(&String::from_utf8(more).unwrap());
            }
        }
        drop(lisa);
        assert_eq!(child.wait().unwrap().code(), Some(0));
        drop(request);
    }
}
