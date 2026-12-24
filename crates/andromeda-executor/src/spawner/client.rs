//! The `andromedad` side of the spawn protocol: one long-lived control
//! connection plus one connection per process (T06 §4.3.2).

use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{broadcast, mpsc, oneshot};

use super::codec::{read_frame, read_frame_in, write_frame, write_frame_in};
use crate::proto::{
    Account, Applied, AptDone, AptPhaseStarted, AptRequest, Attach, Attached, CapabilitiesQuery,
    ClientMessage, DecodeError, Direction, ErrorCode, ErrorMessage, Exit, Frame, Hello, HelloOk,
    HelperCapabilities, HelperMessage, KillAll, KillAllOk, LiveSpawn, PROTOCOL_VERSION, PtySize,
    ReadFrameError, Role, Signal, SignalRequest, SignalTarget, SpawnFailed, SpawnId, SpawnRequest,
    Spawned, Started, StreamMode, Unblock,
};

/// Interval of the control connection keepalive (T06 §4.3.2).
pub const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Connecting plus the `hello` exchange.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the helper may take to answer a request once it is the next
/// one to be answered (answers come in order). `ping` included.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// `capabilities {refresh: true}` reruns the selfcheck.
pub const REFRESH_TIMEOUT: Duration = Duration::from_secs(180);

/// A failure talking to the helper.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("helper connection: {0}")]
    Io(#[from] std::io::Error),
    #[error("helper connection: {0}")]
    Frame(#[from] ReadFrameError),
    #[error("helper sent an undecodable message: {0}")]
    Decode(#[from] DecodeError),
    #[error("helper rejected the request: {} {}", .0.code, .0.message)]
    Rejected(ErrorMessage),
    #[error("helper speaks protocol {0}, this build speaks {PROTOCOL_VERSION}")]
    ProtocolMismatch(u32),
    #[error("unexpected helper message {0}")]
    Unexpected(String),
    #[error("helper connection lost")]
    Lost,
    #[error("helper did not answer in time")]
    Timeout,
}

/// Events pushed on the control connection.
#[derive(Debug, Clone)]
pub enum ControlEvent {
    CapabilitiesChanged(Box<HelperCapabilities>),
    Disconnected,
}

type Reply = oneshot::Sender<Result<HelperMessage, ClientError>>;

/// A request on its way: the answer channel and how long the helper may
/// take once this request is next in line.
struct Pending {
    reply: Reply,
    timeout: Duration,
}

/// The control connection. Requests are answered in order.
pub struct SpawnerClient {
    socket: PathBuf,
    client: String,
    hello: HelloOk,
    requests: mpsc::Sender<(ClientMessage, Pending)>,
    events: broadcast::Sender<ControlEvent>,
    /// Subscribed before the dispatcher starts, so the first subscriber
    /// also sees pushes that arrived between `hello_ok` and its call.
    first: std::sync::Mutex<Option<broadcast::Receiver<ControlEvent>>>,
}

async fn send(writer: &mut OwnedWriteHalf, message: &ClientMessage) -> Result<(), ClientError> {
    let frame = message
        .to_frame()
        .map_err(|err| ClientError::Unexpected(err.to_string()))?;
    write_frame(writer, &frame, Direction::ToHelper).await?;
    Ok(())
}

async fn receive(reader: &mut OwnedReadHalf) -> Result<HelperMessage, ClientError> {
    match read_frame(reader, Direction::ToClient).await? {
        Some(Frame::Control(text)) => Ok(HelperMessage::decode(&text)?),
        Some(other) => Err(ClientError::Unexpected(format!(
            "{:?} frame",
            other.frame_type()
        ))),
        None => Err(ClientError::Lost),
    }
}

async fn handshake(
    socket: &Path,
    client: &str,
    role: Role,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, HelloOk), ClientError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake_now(socket, client, role))
        .await
        .map_err(|_| ClientError::Timeout)?
}

async fn handshake_now(
    socket: &Path,
    client: &str,
    role: Role,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, HelloOk), ClientError> {
    let stream = UnixStream::connect(socket).await?;
    let (mut reader, mut writer) = stream.into_split();
    send(
        &mut writer,
        &ClientMessage::Hello(Hello {
            protocol: PROTOCOL_VERSION,
            client: client.to_owned(),
            role,
        }),
    )
    .await?;
    match receive(&mut reader).await? {
        HelperMessage::HelloOk(ok) if ok.protocol == PROTOCOL_VERSION => Ok((reader, writer, ok)),
        HelperMessage::HelloOk(ok) => Err(ClientError::ProtocolMismatch(ok.protocol)),
        HelperMessage::Error(err) => Err(ClientError::Rejected(err)),
        other => Err(ClientError::Unexpected(format!("{other:?}"))),
    }
}

/// The connection ended for `failure`: tell everyone who waits, the `head`
/// of the line and the rest. A request that could not be written is the
/// last, and hears why.
async fn give_up(
    head: Option<Reply>,
    mut rest: mpsc::UnboundedReceiver<Pending>,
    failure: ClientError,
) {
    let mut waiting: Vec<Reply> = head.into_iter().collect();
    rest.close();
    while let Some(pending) = rest.recv().await {
        waiting.push(pending.reply);
    }
    let timed_out = matches!(failure, ClientError::Timeout);
    if !matches!(failure, ClientError::Timeout | ClientError::Lost)
        && let Some(reply) = waiting.pop()
    {
        let _ = reply.send(Err(failure));
    }
    for reply in waiting {
        let _ = reply.send(Err(if timed_out {
            ClientError::Timeout
        } else {
            ClientError::Lost
        }));
    }
}

impl SpawnerClient {
    /// Open the control connection and complete the handshake.
    ///
    /// # Errors
    /// Fails when the socket cannot be reached, the helper rejects the
    /// connection or speaks another protocol version.
    pub async fn connect(socket: &Path, client: &str) -> Result<Self, ClientError> {
        let (mut reader, mut writer, hello) = handshake(socket, client, Role::Control).await?;
        let (requests, mut queue) = mpsc::channel::<(ClientMessage, Pending)>(16);
        let (events, first) = broadcast::channel(16);
        let (pending_tx, mut pending_rx) = mpsc::unbounded_channel::<Pending>();
        let (unsent_tx, mut unsent) = mpsc::channel::<ClientError>(1);

        // Writer: forwards requests, sends the keepalive, and remembers
        // whom to answer: before it sends, because the answer can be read
        // before this task runs again.
        tokio::spawn(async move {
            let mut ping = tokio::time::interval(PING_INTERVAL);
            ping.tick().await;
            loop {
                let (message, pending) = tokio::select! {
                    request = queue.recv() => match request {
                        Some(request) => request,
                        None => break,
                    },
                    _ = ping.tick() => {
                        let (reply, _ignored) = oneshot::channel();
                        (ClientMessage::Ping {}, Pending { reply, timeout: REQUEST_TIMEOUT })
                    }
                };
                if pending_tx.send(pending).is_err() {
                    break;
                }
                if let Err(err) = send(&mut writer, &message).await {
                    let _ = unsent_tx.send(err).await;
                    break;
                }
            }
        });

        // Frames: read whole messages on their own task, so that waiting
        // for a deadline never abandons a half-read frame.
        let (frames_tx, mut frames) = mpsc::channel::<Result<HelperMessage, ClientError>>(4);
        tokio::spawn(async move {
            loop {
                let message = receive(&mut reader).await;
                let failed = message.is_err();
                if frames_tx.send(message).await.is_err() || failed {
                    break;
                }
            }
        });

        // Dispatcher: answers requests in order and forwards pushed
        // events. The request next in line must be answered within its
        // timeout; otherwise the helper is considered stuck and the
        // connection is dropped (answers could no longer be matched).
        let pushed = events.clone();
        tokio::spawn(async move {
            let mut head: Option<(Reply, tokio::time::Instant)> = None;
            let mut failure = ClientError::Lost;
            loop {
                if head.is_none()
                    && let Ok(next) = pending_rx.try_recv()
                {
                    head = Some((next.reply, tokio::time::Instant::now() + next.timeout));
                }
                let deadline = head.as_ref().map(|(_, at)| *at);
                tokio::select! {
                    // What the helper answered counts before what fails
                    // after it.
                    biased;
                    message = frames.recv() => match message {
                        Some(Ok(HelperMessage::CapabilitiesChanged(update))) => {
                            let _ = pushed.send(ControlEvent::CapabilitiesChanged(update.capabilities));
                        }
                        // Nobody may be next in line yet, though the
                        // request is registered.
                        Some(Ok(message)) => {
                            let next = head.take().map(|(reply, _)| reply);
                            match next.or_else(|| pending_rx.try_recv().ok().map(|p| p.reply)) {
                                Some(reply) => {
                                    let _ = reply.send(Ok(message));
                                }
                                None => break,
                            }
                        }
                        Some(Err(_)) | None => {
                            failure = unsent.try_recv().unwrap_or(failure);
                            break;
                        }
                    },
                    next = pending_rx.recv(), if head.is_none() => match next {
                        Some(next) => {
                            head = Some((next.reply, tokio::time::Instant::now() + next.timeout));
                        }
                        None => break,
                    },
                    // The last request could not be written.
                    Some(err) = unsent.recv() => {
                        failure = err;
                        break;
                    }
                    () = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {
                        failure = ClientError::Timeout;
                        break;
                    }
                }
            }
            let _ = pushed.send(ControlEvent::Disconnected);
            give_up(head.map(|(reply, _)| reply), pending_rx, failure).await;
        });

        Ok(Self {
            socket: socket.to_owned(),
            client: client.to_owned(),
            hello,
            requests,
            events,
            first: std::sync::Mutex::new(Some(first)),
        })
    }

    /// The handshake answer, including the capability report.
    #[must_use]
    pub const fn hello(&self) -> &HelloOk {
        &self.hello
    }

    /// Pushed capability changes and connection loss. The first call gets
    /// everything pushed since the handshake (a `capabilities_changed`
    /// that arrived before anyone subscribed is not lost); later calls get
    /// what is pushed from then on.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.first
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| self.events.subscribe())
    }

    async fn request(&self, message: ClientMessage) -> Result<HelperMessage, ClientError> {
        let timeout = match &message {
            ClientMessage::Capabilities(CapabilitiesQuery { refresh: true }) => REFRESH_TIMEOUT,
            _ => REQUEST_TIMEOUT,
        };
        let (reply, rx) = oneshot::channel();
        self.requests
            .send((message, Pending { reply, timeout }))
            .await
            .map_err(|_| ClientError::Lost)?;
        match rx.await.map_err(|_| ClientError::Lost)?? {
            HelperMessage::Error(err) => Err(ClientError::Rejected(err)),
            other => Ok(other),
        }
    }

    /// The capability report, optionally rerunning the selfcheck.
    ///
    /// # Errors
    /// Connection loss or an unexpected answer.
    pub async fn capabilities(&self, refresh: bool) -> Result<HelperCapabilities, ClientError> {
        match self
            .request(ClientMessage::Capabilities(CapabilitiesQuery { refresh }))
            .await?
        {
            HelperMessage::CapabilitiesOk(update) => Ok(*update.capabilities),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    /// Round-trip a `ping`.
    ///
    /// # Errors
    /// Connection loss or an unexpected answer.
    pub async fn ping(&self) -> Result<(), ClientError> {
        match self.request(ClientMessage::Ping {}).await? {
            HelperMessage::Pong {} => Ok(()),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    /// Every process the helper knows, for reconciliation (T04 §4.12).
    ///
    /// # Errors
    /// Connection loss or an unexpected answer.
    pub async fn list(&self) -> Result<Vec<LiveSpawn>, ClientError> {
        match self.request(ClientMessage::List {}).await? {
            HelperMessage::ListOk(list) => Ok(list.spawns),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    /// Kill every process of `accounts`, optionally freezing new spawns.
    ///
    /// # Errors
    /// Connection loss, rejection or an unexpected answer.
    pub async fn kill_all(
        &self,
        accounts: &[Account],
        block_new: bool,
    ) -> Result<KillAllOk, ClientError> {
        match self
            .request(ClientMessage::KillAll(KillAll {
                accounts: accounts.to_vec(),
                block_new,
            }))
            .await?
        {
            HelperMessage::KillAllOk(ok) => Ok(ok),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    /// Lift a freeze set by `kill_all`.
    ///
    /// # Errors
    /// Connection loss, rejection or an unexpected answer.
    pub async fn unblock(&self, accounts: &[Account]) -> Result<(), ClientError> {
        match self
            .request(ClientMessage::Unblock(Unblock {
                accounts: accounts.to_vec(),
            }))
            .await?
        {
            HelperMessage::Ok {} => Ok(()),
            other => Err(ClientError::Unexpected(format!("{other:?}"))),
        }
    }

    /// Spawn a process on its own connection.
    ///
    /// # Errors
    /// Connection failures. Validation failures arrive as
    /// [`ProcessEvent::Rejected`].
    pub async fn spawn(&self, request: SpawnRequest) -> Result<ProcessConnection, ClientError> {
        self.process(ClientMessage::Spawn(Box::new(request))).await
    }

    /// Run the root apt channel on its own connection (T06 §4.4.3).
    ///
    /// # Errors
    /// Connection failures. Validation failures arrive as
    /// [`ProcessEvent::Rejected`].
    pub async fn apt(&self, request: AptRequest) -> Result<ProcessConnection, ClientError> {
        self.process(ClientMessage::Apt(Box::new(request))).await
    }

    /// Reclaim a detached service.
    ///
    /// # Errors
    /// Connection failures. `not_found` and `already_attached` arrive as
    /// [`ProcessEvent::Rejected`].
    pub async fn attach(&self, spawn_id: SpawnId) -> Result<ProcessConnection, ClientError> {
        self.process(ClientMessage::Attach(Attach { spawn_id }))
            .await
    }

    async fn process(&self, first: ClientMessage) -> Result<ProcessConnection, ClientError> {
        // A spawn with a terminal carries `pty` frames; everything else,
        // `attach` included (a terminal is never detached), pipe frames.
        let mode = match &first {
            ClientMessage::Spawn(request) => request.stdio.stream_mode(),
            _ => StreamMode::Pipe,
        };
        let (mut reader, mut writer, _) =
            handshake(&self.socket, &self.client, Role::Process).await?;
        send(&mut writer, &first).await?;
        let (event_tx, events) = mpsc::channel(8);
        let (control, mut control_rx) = mpsc::channel::<ProcessControl>(8);
        tokio::spawn(async move {
            while let Some(control) = control_rx.recv().await {
                let message = |message: ClientMessage| message.to_frame().ok();
                let frame = match control {
                    ProcessControl::Signal(signal, target) => {
                        message(ClientMessage::Signal(SignalRequest { signal, target }))
                    }
                    ProcessControl::Resize(size) => message(ClientMessage::Resize(size)),
                    ProcessControl::Hangup => message(ClientMessage::Hangup {}),
                    ProcessControl::Stdin(bytes) => Some(Frame::Stdin(bytes)),
                    ProcessControl::CloseStdin => Some(Frame::StdinClose),
                    ProcessControl::Pty(bytes) => Some(Frame::Pty(bytes)),
                };
                // A frame of the other mode is refused here, as the helper
                // would refuse it: the connection closes.
                let Some(frame) = frame else { break };
                if write_frame_in(&mut writer, &frame, Direction::ToHelper, mode)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            // Dropping the write half tells the helper the client is gone.
        });
        tokio::spawn(async move {
            loop {
                let event = match read_frame_in(&mut reader, Direction::ToClient, mode).await {
                    Ok(Some(Frame::Stdout(bytes))) => ProcessEvent::Stdout(bytes),
                    Ok(Some(Frame::Stderr(bytes))) => ProcessEvent::Stderr(bytes),
                    Ok(Some(Frame::Pty(bytes))) => ProcessEvent::Pty(bytes),
                    Ok(Some(Frame::Control(text))) => match HelperMessage::decode(&text) {
                        Ok(HelperMessage::Spawned(m)) => ProcessEvent::Spawned(m),
                        Ok(HelperMessage::Started(m)) => ProcessEvent::Started(m),
                        Ok(HelperMessage::SpawnFailed(m)) => ProcessEvent::SpawnFailed(m),
                        Ok(HelperMessage::Exit(m)) => ProcessEvent::Exit(m),
                        Ok(HelperMessage::Attached(m)) => ProcessEvent::Attached(m),
                        Ok(HelperMessage::AptPhase(m)) => ProcessEvent::AptPhase(m),
                        Ok(HelperMessage::AptDone(m)) => ProcessEvent::AptDone(m),
                        Ok(HelperMessage::PtyWritten(m)) if mode == StreamMode::Pty => {
                            ProcessEvent::PtyWritten(m.bytes)
                        }
                        Ok(HelperMessage::Error(m)) => ProcessEvent::Rejected(m),
                        Ok(other) => ProcessEvent::Lost(format!("unexpected {other:?}")),
                        Err(err) => ProcessEvent::Lost(err.to_string()),
                    },
                    Ok(Some(other)) => {
                        ProcessEvent::Lost(format!("{:?} frame", other.frame_type()))
                    }
                    Ok(None) => ProcessEvent::Lost("connection closed".into()),
                    Err(err) => ProcessEvent::Lost(err.to_string()),
                };
                let terminal = matches!(
                    event,
                    ProcessEvent::Exit(_)
                        | ProcessEvent::SpawnFailed(_)
                        | ProcessEvent::AptDone(_)
                        | ProcessEvent::Lost(_)
                );
                let rejected = matches!(&event, ProcessEvent::Rejected(m)
                    if !matches!(m.code, ErrorCode::AlreadyAttached | ErrorCode::NotFound | ErrorCode::OutputDropped));
                if event_tx.send(event).await.is_err() || terminal || rejected {
                    break;
                }
            }
        });
        Ok(ProcessConnection { events, control })
    }
}

/// What happens on a process connection.
#[derive(Debug, Clone)]
pub enum ProcessEvent {
    Spawned(Spawned),
    Started(Started),
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// Output of the spawn's terminal (`stdio` = `pty`).
    Pty(Vec<u8>),
    /// The oldest unanswered [`ProcessControl::Pty`] frame, of this many
    /// bytes, was written to the terminal in full (`pty_written`).
    PtyWritten(u32),
    SpawnFailed(SpawnFailed),
    Exit(Exit),
    Attached(Attached),
    /// One phase of an apt run started (`apt_phase`).
    AptPhase(AptPhaseStarted),
    /// An apt run ended (`apt_done`): the last event of its connection.
    AptDone(Box<AptDone>),
    /// The helper refused the request (`error`). With the code
    /// `output_dropped` it did not: the end of an execution's output is
    /// missing, and the `Exit` follows.
    Rejected(ErrorMessage),
    /// The connection broke before a terminal event.
    Lost(String),
}

impl ProcessEvent {
    /// The `applied` record of a `started` event.
    #[must_use]
    pub fn applied(&self) -> Option<&Applied> {
        match self {
            Self::Started(started) => Some(&started.applied),
            _ => None,
        }
    }
}

/// Input to a running process. `Stdin` and `CloseStdin` need a pipe
/// connection, `Pty` and `Resize` a terminal one: the other kind closes
/// the connection, which kills the process.
#[derive(Debug, Clone)]
pub enum ProcessControl {
    Signal(Signal, SignalTarget),
    Stdin(Vec<u8>),
    CloseStdin,
    /// Keyboard input for the terminal. At most
    /// [`PTY_INPUT_WINDOW`](crate::proto::PTY_INPUT_WINDOW) of these may be
    /// unanswered by [`ProcessEvent::PtyWritten`]: the helper hangs the
    /// terminal up and closes the connection on one more, rather than drop
    /// input or hold up the signals behind it.
    Pty(Vec<u8>),
    /// A new terminal size: the target gets `SIGWINCH`.
    Resize(PtySize),
    /// Hang the terminal up (`SIGHUP` to its session leader, the spawn is
    /// killed after a short grace); the `exit` still arrives.
    Hangup,
}

/// One process connection. Dropping it closes the connection, which kills
/// the process unless it was spawned with `on_disconnect = detach`.
pub struct ProcessConnection {
    pub events: mpsc::Receiver<ProcessEvent>,
    pub control: mpsc::Sender<ProcessControl>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ExitUsage;

    /// A helper that answers every `attach` with `answers`.
    fn helper(socket: &Path, answers: Vec<HelperMessage>) {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let answers = answers.clone();
                tokio::spawn(async move {
                    let hello = include_str!("../../tests/golden/hello_ok.json");
                    let mut frames = vec![Frame::Control(hello.to_owned())];
                    // `hello`, then `attach` on a process connection.
                    while let Ok(Some(_)) = read_frame(&mut stream, Direction::ToHelper).await {
                        for frame in std::mem::take(&mut frames) {
                            write_frame(&mut stream, &frame, Direction::ToClient)
                                .await
                                .unwrap();
                        }
                        frames.extend(answers.iter().map(|a| a.to_frame().unwrap()));
                    }
                });
            }
        });
    }

    /// An answer can be read before the task that writes the request runs
    /// again. It belongs to that request and does not end the connection.
    /// Here the request takes several writes, and its answer comes after
    /// the first.
    #[tokio::test]
    async fn an_answer_faster_than_the_sender_is_not_a_lost_connection() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let dir = std::env::temp_dir().join(format!("andromeda-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let hello = include_str!("../../tests/golden/hello_ok.json");
            let hello = Frame::Control(hello.to_owned());
            let _ = read_frame(&mut stream, Direction::ToHelper).await;
            write_frame(&mut stream, &hello, Direction::ToClient)
                .await
                .unwrap();
            let mut buf = vec![0; 1024];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            let ok = HelperMessage::Ok {}.to_frame().unwrap();
            write_frame(&mut stream, &ok, Direction::ToClient)
                .await
                .unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        });
        let client = SpawnerClient::connect(&socket, "test/1").await.unwrap();
        let accounts = vec![Account::Tool; 100_000];
        client.unblock(&accounts).await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A request that cannot be written says why, and ends the connection.
    #[tokio::test]
    async fn a_request_that_cannot_be_written_says_why() {
        let dir = std::env::temp_dir().join(format!("andromeda-unsent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("helper.sock");
        helper(&socket, vec![HelperMessage::Pong {}]);
        let client = SpawnerClient::connect(&socket, "test/1").await.unwrap();
        client.ping().await.unwrap();
        let accounts = vec![Account::Tool; 1_000_000];
        let refused = client.unblock(&accounts).await.unwrap_err();
        assert!(matches!(refused, ClientError::Unexpected(_)), "{refused:?}");
        assert!(matches!(client.ping().await, Err(ClientError::Lost)));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `output_dropped` (T06 §4.3.6) is said about a spawn that ran: the
    /// connection goes on to its `exit`. After any other refusal nothing
    /// follows.
    #[tokio::test]
    async fn an_exit_follows_output_dropped() {
        let dir = std::env::temp_dir().join(format!("andromeda-client-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = SpawnId::new();
        let exit = Exit {
            spawn_id: id,
            exit_code: Some(3),
            signal: None,
            usage: ExitUsage {
                cpu_user_ms: None,
                cpu_sys_ms: None,
                memory_peak_bytes: None,
            },
            oom_kill: false,
            leftovers_killed: 0,
            backstop: false,
        };
        for (code, followed) in [
            (ErrorCode::OutputDropped, true),
            (ErrorCode::Blocked, false),
        ] {
            let socket = dir.join(code.as_str());
            let answers = vec![
                HelperMessage::error(code, None, "said"),
                HelperMessage::Exit(exit.clone()),
            ];
            helper(&socket, answers);
            let client = SpawnerClient::connect(&socket, "test/1").await.unwrap();
            let mut conn = client.attach(id).await.unwrap();
            let Some(ProcessEvent::Rejected(said)) = conn.events.recv().await else {
                panic!("no error");
            };
            assert_eq!(said.code, code);
            match conn.events.recv().await {
                Some(ProcessEvent::Exit(got)) => assert!(followed && got == exit),
                other => assert!(!followed && other.is_none(), "{other:?}"),
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
