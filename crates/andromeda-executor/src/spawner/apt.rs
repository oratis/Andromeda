//! The helper's side of the root apt channel (T06 §4.4.3): starting the
//! worker before step 7, the link to it, admission of `apt` requests
//! (H2, H4, H13, H14, H10, H12) and relaying a run to its connection.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::unix::OwnedReadHalf;
use tokio::sync::{mpsc, watch};

use super::apt_worker::SELFCHECK_WORST;
use super::client::REFRESH_TIMEOUT;
use super::codec::{read_frame, write_frame};
use super::server::{HelperState, Received, receive, reply};
use crate::proto::{
    AnchorMode, AptDone, AptOutcome, AptPhaseStarted, AptRequest, ChannelWithdrawn, ClientMessage,
    Direction, ErrorCode, ExitUsage, Frame, HelperCapabilities, HelperMessage, PackageManagerMode,
    PackageManagerReport, SelftestResult, ShapeError, Signal,
};

/// How long the worker may take to report that it is ready.
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the channel's selfcheck may take: longer than the worker's own
/// limits allow it to, as a worker that does not answer is given up. It was
/// 30 s, which a slow start could exceed while the worker was still fine.
const SELFCHECK_TIMEOUT: Duration = Duration::from_secs(SELFCHECK_WORST.as_secs() + 15);
// A client waits this long for a refresh, which runs the other selfchecks
// too.
const _: () = assert!(SELFCHECK_TIMEOUT.as_secs() < REFRESH_TIMEOUT.as_secs() / 2);

/// Helper → worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ToWorker {
    /// One apt run; `cgroup_dir` is the run's cgroup when delegated.
    Run {
        request: Box<AptRequest>,
        cgroup_dir: Option<PathBuf>,
    },
    /// The channel's selfcheck; the helper's filter count is the base.
    Selfcheck { seccomp_base: Option<u32> },
    /// A signal for the running run (any signal ends it).
    Signal { signal: Signal },
}

/// Worker → helper. Output arrives as standard output and error frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum FromWorker {
    /// Startup: why the channel cannot run, if it cannot, and a standing
    /// withdrawal (`withdrawn.json`, §4.4.3).
    Ready {
        problems: Vec<String>,
        withdrawn: Option<(ChannelWithdrawn, String)>,
    },
    Phase(AptPhaseStarted),
    Done(Box<AptDone>),
    Selfcheck {
        result: Result<SelftestResult, String>,
        /// The anchors' protection, once decided (T06-18).
        #[serde(default)]
        anchors: AnchorMode,
    },
    /// No more runs until an operator clears the withdrawal.
    Withdrawn {
        reason: ChannelWithdrawn,
        detail: String,
    },
}

/// The worker process as started, before the runtime exists.
pub(super) struct Started {
    child: std::process::Child,
    stream: std::os::unix::net::UnixStream,
}

/// Startup, before step 7 (while the helper still holds every
/// capability): start `andromeda-sandbox apt-worker` with one end of a
/// socket pair as its standard input. No worker for `off`, or for `auto`
/// when the deployment forces the personal posture.
pub(super) fn start(
    launcher: &Path,
    config_path: &Path,
    mode: PackageManagerMode,
    forced_personal: bool,
) -> Option<Started> {
    if mode == PackageManagerMode::Off || (mode == PackageManagerMode::Auto && forced_personal) {
        return None;
    }
    let started = (|| -> std::io::Result<Started> {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        let child = std::process::Command::new(launcher)
            .arg("apt-worker")
            .arg("--config")
            .arg(config_path)
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?;
        Ok(Started {
            child,
            stream: ours,
        })
    })();
    match started {
        Ok(started) => Some(started),
        Err(err) => {
            eprintln!("andromeda-sandbox spawner: apt worker: {err}");
            None
        }
    }
}

/// What the reader task hands over.
enum Event {
    Message(FromWorker),
    Data(Frame),
    Closed,
}

/// The live link to the worker.
pub(super) struct Link {
    out: mpsc::Sender<Frame>,
    events: mpsc::Receiver<Event>,
    child: std::process::Child,
}

impl Link {
    fn open(started: Started) -> std::io::Result<Self> {
        started.stream.set_nonblocking(true)?;
        let stream = tokio::net::UnixStream::from_std(started.stream)?;
        let (mut reader, mut writer) = stream.into_split();
        let (out, mut out_rx) = mpsc::channel::<Frame>(8);
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if write_frame(&mut writer, &frame, Direction::ToHelper)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let (events_tx, events) = mpsc::channel(8);
        tokio::spawn(async move {
            loop {
                let event = match read_frame(&mut reader, Direction::ToClient).await {
                    Ok(Some(Frame::Control(text))) => match serde_json::from_str(&text) {
                        Ok(message) => Event::Message(message),
                        Err(_) => Event::Closed,
                    },
                    Ok(Some(frame @ (Frame::Stdout(_) | Frame::Stderr(_)))) => Event::Data(frame),
                    _ => Event::Closed,
                };
                let closed = matches!(event, Event::Closed);
                if events_tx.send(event).await.is_err() || closed {
                    break;
                }
            }
        });
        Ok(Self {
            out,
            events,
            child: started.child,
        })
    }

    async fn send(&self, message: &ToWorker) -> bool {
        match serde_json::to_string(message) {
            Ok(text) => self.out.send(Frame::Control(text)).await.is_ok(),
            Err(_) => false,
        }
    }

    async fn next(&mut self) -> Event {
        self.events.recv().await.unwrap_or(Event::Closed)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // The worker exits on EOF; reap it if it already did.
        let _ = self.child.try_wait();
    }
}

#[derive(Debug, Default)]
struct Status {
    /// The worker reported no problem.
    ready: bool,
    withdrawn: Option<(ChannelWithdrawn, String)>,
    selftest: Option<SelftestResult>,
    /// As the worker last reported it.
    anchors: AnchorMode,
}

/// The channel as the helper holds it.
pub(super) struct Channel {
    pub(super) mode: PackageManagerMode,
    started: Mutex<Option<Started>>,
    /// Held for a whole run or selfcheck: one at a time.
    link: tokio::sync::Mutex<Option<Link>>,
    status: Mutex<Status>,
}

impl Channel {
    pub(super) fn new(mode: PackageManagerMode, started: Option<Started>) -> Self {
        Self {
            mode,
            started: Mutex::new(started),
            link: tokio::sync::Mutex::new(None),
            status: Mutex::new(Status::default()),
        }
    }

    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Open the link once the runtime runs and wait for `ready`.
    pub(super) async fn open(&self) {
        let Some(started) = self
            .started
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        let mut link = match Link::open(started) {
            Ok(link) => link,
            Err(err) => {
                eprintln!("andromeda-sandbox spawner: apt worker link: {err}");
                return;
            }
        };
        match tokio::time::timeout(READY_TIMEOUT, link.next()).await {
            Ok(Event::Message(FromWorker::Ready {
                problems,
                withdrawn,
            })) if problems.is_empty() => {
                let mut status = self.status();
                status.ready = true;
                status.withdrawn = withdrawn;
            }
            Ok(Event::Message(FromWorker::Ready {
                problems,
                withdrawn,
            })) => {
                eprintln!(
                    "andromeda-sandbox spawner: apt channel unavailable: {}",
                    problems.join("; ")
                );
                // A journal directory that cannot be trusted withdraws the
                // channel as well (#187 re-review).
                self.status().withdrawn = withdrawn;
            }
            _ => {
                eprintln!("andromeda-sandbox spawner: the apt worker did not report");
                return;
            }
        }
        *self.link.lock().await = Some(link);
    }

    /// The report: the mode, and whether a run can happen now.
    pub(super) fn report(&self) -> PackageManagerReport {
        let status = self.status();
        PackageManagerReport {
            mode: self.mode,
            available: self.mode != PackageManagerMode::Off
                && status.ready
                && status.withdrawn.is_none()
                && status.selftest.as_ref().is_some_and(|s| s.ok),
            anchors: status.anchors,
            withdrawn: status.withdrawn.as_ref().map(|w| w.0),
        }
    }

    /// Run the channel's selfcheck, unless a run holds the worker: then the
    /// last result stays. A worker that is gone, or that does not answer in
    /// time, takes the channel with it until the helper restarts; the log
    /// says so, and the last result goes, as it says nothing about now.
    async fn selfcheck(&self) {
        let Ok(mut guard) = self.link.try_lock() else {
            return;
        };
        let Some(link) = guard.as_mut() else {
            return;
        };
        if !self.status().ready {
            return;
        }
        let seccomp_base = crate::launcher::selfcheck::filter_count();
        let answer = tokio::time::timeout(SELFCHECK_TIMEOUT, async {
            if !link.send(&ToWorker::Selfcheck { seccomp_base }).await {
                return None;
            }
            loop {
                match link.next().await {
                    Event::Message(FromWorker::Selfcheck { result, anchors }) => {
                        self.status().anchors = anchors;
                        return Some(result);
                    }
                    Event::Closed => return None,
                    _ => {}
                }
            }
        })
        .await;
        let lost = match answer {
            Ok(Some(result)) => {
                self.status().selftest = Some(result.unwrap_or_else(|err| {
                    eprintln!("andromeda-sandbox spawner: apt selfcheck: {err}");
                    SelftestResult {
                        ok: false,
                        failed: vec![crate::launcher::selfcheck::SPAWN.to_owned()],
                    }
                }));
                return;
            }
            Ok(None) => "the worker is gone".to_owned(),
            Err(_) => format!("no answer within {} s", SELFCHECK_TIMEOUT.as_secs()),
        };
        eprintln!(
            "andromeda-sandbox spawner: apt selfcheck: {lost}; the apt channel is unavailable until the helper restarts"
        );
        *guard = None;
        let mut status = self.status();
        status.ready = false;
        status.selftest = None;
    }

    /// The last selfcheck as the capability report has it; none for a
    /// channel that is off.
    fn last_selfcheck(&self) -> Option<SelftestResult> {
        (self.mode != PackageManagerMode::Off).then(|| {
            self.status()
                .selftest
                .clone()
                .unwrap_or_else(|| SelftestResult {
                    ok: false,
                    failed: vec![crate::launcher::selfcheck::NOT_RUN.to_owned()],
                })
        })
    }

    fn withdraw(&self, reason: ChannelWithdrawn, detail: String) {
        eprintln!("andromeda-sandbox spawner: apt channel withdrawn ({reason}): {detail}");
        self.status().withdrawn = Some((reason, detail));
    }
}

/// The selftest part of a capability refresh (§4.5.4): run the channel's
/// selfcheck and put the result into `caps`.
pub(super) async fn selftest(state: &HelperState, caps: &mut HelperCapabilities) {
    let channel = &state.apt;
    channel.selfcheck().await;
    caps.root_package_manager = channel.report();
    caps.selftest.package_manager = channel.last_selfcheck();
}

fn done(request: &AptRequest, outcome: AptOutcome, error: &str) -> AptDone {
    AptDone {
        spawn_id: request.spawn_id,
        outcome,
        phase: None,
        exit_code: None,
        signal: None,
        usage: ExitUsage {
            cpu_user_ms: None,
            cpu_sys_ms: None,
            memory_peak_bytes: None,
        },
        oom_kill: false,
        leftovers_killed: 0,
        backstop: false,
        refused: Vec::new(),
        integrity: Vec::new(),
        audited: Vec::new(),
        new_privileged: Vec::new(),
        inventory_truncated: false,
        read_only_anchor: Vec::new(),
        error: Some(error.to_owned()),
    }
}

/// Serve an `apt` request on a process connection.
pub(super) async fn serve(
    state: &Arc<HelperState>,
    request: AptRequest,
    reader: &mut OwnedReadHalf,
    out: &mpsc::Sender<Frame>,
) {
    let refuse = |err: ShapeError| HelperMessage::error(err.code, Some(err.rule), err.message);
    // One run at a time: the link is held for the whole run.
    let available = state.capabilities().root_package_manager.available;
    let guard = state.apt.link.try_lock().ok();
    let kill = match state.admit_apt(&request, available, guard.is_some()) {
        Ok(kill) => kill,
        Err(err) => {
            reply(out, refuse(err)).await;
            return;
        }
    };
    let id = request.spawn_id;
    let Some(mut guard) = guard else { return };
    let Some(link) = guard.as_mut() else {
        state.forget(&id);
        reply(
            out,
            HelperMessage::error(
                ErrorCode::PackageManagerUnavailable,
                Some("H13"),
                "the apt worker is not running",
            ),
        )
        .await;
        return;
    };
    let cgroup_dir = match &state.cgroups {
        Some(cgroups) => match cgroups.create_apt(id, &request.limits) {
            Ok(dir) => Some(dir),
            Err(err) => {
                state.forget(&id);
                let message = format!("the run's cgroup: {err}");
                reply(
                    out,
                    HelperMessage::AptDone(Box::new(done(&request, AptOutcome::Failed, &message))),
                )
                .await;
                return;
            }
        },
        None => None,
    };
    let sent = link
        .send(&ToWorker::Run {
            request: Box::new(request.clone()),
            cgroup_dir: cgroup_dir.clone(),
        })
        .await;
    let result = if sent {
        relay(state, link, reader, out, kill).await
    } else {
        Err("the apt worker is gone".to_owned())
    };
    let lost = result.is_err();
    // A worker lost during a run took the check with it: whether protected
    // files changed is unknown until the next start checks its journal
    // (§4.4.3; the run's own root processes can kill the worker).
    let done = result.unwrap_or_else(|err| {
        let outcome = if sent {
            state.apt.withdraw(
                ChannelWithdrawn::IntegrityUnknown,
                format!("the apt worker was lost during run {id}"),
            );
            AptOutcome::IntegrityUnknown
        } else {
            AptOutcome::Failed
        };
        Box::new(done(&request, outcome, &err))
    });
    if lost {
        *guard = None;
        state.apt.status().ready = false;
    }
    drop(guard);
    if let Some(dir) = &cgroup_dir {
        super::cgroup::remove(dir).await;
    }
    state.forget(&id);
    reply(out, HelperMessage::AptDone(done)).await;
    if lost || state.apt.status().withdrawn.is_some() {
        state.push_capabilities();
    }
}

/// Relay one run until the worker's `done`. Signals from the client and
/// `kill_all` go to the worker; a client that disconnects kills the run,
/// whose check and restore still finish before the link is released.
async fn relay(
    state: &Arc<HelperState>,
    link: &mut Link,
    reader: &mut OwnedReadHalf,
    out: &mpsc::Sender<Frame>,
    mut kill: watch::Receiver<bool>,
) -> Result<Box<AptDone>, String> {
    let mut client = true;
    let mut killed = false;
    loop {
        let read = receive(reader);
        tokio::pin!(read);
        let received = loop {
            tokio::select! {
                received = &mut read, if client => break received,
                event = link.next() => match event {
                    Event::Message(FromWorker::Done(done)) => return Ok(done),
                    Event::Message(FromWorker::Phase(phase)) => {
                        if client && !reply(out, HelperMessage::AptPhase(phase)).await {
                            client = false;
                        }
                    }
                    Event::Message(FromWorker::Withdrawn { reason, detail }) => {
                        state.apt.withdraw(reason, detail);
                    }
                    Event::Data(frame) => {
                        if client && out.send(frame).await.is_err() {
                            client = false;
                        }
                    }
                    Event::Message(_) => {}
                    Event::Closed => return Err("the apt worker is gone".into()),
                },
                changed = kill.changed(), if !killed => {
                    if changed.is_err() || *kill.borrow() {
                        killed = true;
                        link.send(&ToWorker::Signal { signal: Signal::Kill }).await;
                    }
                }
            }
            if !client && !killed {
                killed = true;
                link.send(&ToWorker::Signal {
                    signal: Signal::Kill,
                })
                .await;
            }
        };
        match received {
            Ok(Received::Message(ClientMessage::Signal(signal))) => {
                link.send(&ToWorker::Signal {
                    signal: signal.signal,
                })
                .await;
            }
            // Standard input is not forwarded: apt runs with it closed.
            Ok(Received::Frame(_)) => {}
            Ok(Received::Message(_)) => {
                reply(
                    out,
                    HelperMessage::error(
                        ErrorCode::InvalidRequest,
                        Some("H1"),
                        "only signal may follow apt",
                    ),
                )
                .await;
                client = false;
            }
            Ok(Received::Closed) | Err(_) => client = false,
        }
        if !client && !killed {
            killed = true;
            link.send(&ToWorker::Signal {
                signal: Signal::Kill,
            })
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The #187 review, minor 11: the channel is available only while its
    /// selfcheck passes, and never while withdrawn.
    #[test]
    fn a_failed_selfcheck_or_a_withdrawal_clears_available() {
        let channel = Channel::new(PackageManagerMode::On, None);
        let passed = SelftestResult {
            ok: true,
            failed: Vec::new(),
        };
        assert!(!channel.report().available, "not ready yet");
        channel.status().ready = true;
        assert!(!channel.report().available, "no selfcheck yet");
        channel.status().selftest = Some(passed.clone());
        assert!(channel.report().available);
        channel.status().selftest = Some(SelftestResult {
            ok: false,
            failed: vec!["pm_sockets".into()],
        });
        assert!(!channel.report().available, "a failed selfcheck");
        channel.status().selftest = Some(passed);
        assert!(channel.report().available);
        channel.withdraw(ChannelWithdrawn::IntegrityUnknown, "lost".into());
        let report = channel.report();
        assert!(!report.available);
        assert_eq!(report.withdrawn, Some(ChannelWithdrawn::IntegrityUnknown));
        let off = Channel::new(PackageManagerMode::Off, None);
        off.status().ready = true;
        assert!(!off.report().available);
    }

    fn passed() -> SelftestResult {
        SelftestResult {
            ok: true,
            failed: Vec::new(),
        }
    }

    /// An open channel, and the worker's end of its link.
    async fn opened() -> (Channel, tokio::net::UnixStream) {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let mut worker = tokio::net::UnixStream::from_std(theirs).unwrap();
        let child = std::process::Command::new("true").spawn().unwrap();
        let channel = Channel::new(
            PackageManagerMode::On,
            Some(Started {
                child,
                stream: ours,
            }),
        );
        say(
            &mut worker,
            &FromWorker::Ready {
                problems: Vec::new(),
                withdrawn: None,
            },
        )
        .await;
        channel.open().await;
        assert!(channel.status().ready);
        (channel, worker)
    }

    async fn say(worker: &mut tokio::net::UnixStream, message: &FromWorker) {
        let frame = Frame::Control(serde_json::to_string(message).unwrap());
        write_frame(worker, &frame, Direction::ToClient)
            .await
            .unwrap();
    }

    /// Answer one selfcheck with success after `delay`.
    async fn answer(worker: &mut tokio::net::UnixStream, delay: Duration) {
        let asked = read_frame(worker, Direction::ToHelper).await.unwrap();
        assert!(matches!(asked, Some(Frame::Control(_))), "{asked:?}");
        tokio::time::sleep(delay).await;
        say(
            worker,
            &FromWorker::Selfcheck {
                result: Ok(passed()),
                anchors: AnchorMode::ReadOnly,
            },
        )
        .await;
    }

    /// A worker that takes as long as its own limits let it is still
    /// heard: 30 s used to be the limit, and after it the channel was off
    /// until the helper restarted.
    #[tokio::test(start_paused = true)]
    async fn the_slowest_selfcheck_is_waited_for() {
        let (channel, mut worker) = opened().await;
        tokio::join!(channel.selfcheck(), answer(&mut worker, SELFCHECK_WORST));
        assert_eq!(channel.last_selfcheck(), Some(passed()));
        let report = channel.report();
        assert!(report.available);
        assert_eq!(report.anchors, AnchorMode::ReadOnly);
    }

    /// Without an answer the channel goes, and so does the last result:
    /// `ok` next to an unavailable channel said that the selfcheck passed.
    #[tokio::test(start_paused = true)]
    async fn a_selfcheck_without_an_answer_did_not_run() {
        let not_run = Some(SelftestResult {
            ok: false,
            failed: vec![crate::launcher::selfcheck::NOT_RUN.to_owned()],
        });
        for gone in [false, true] {
            let (channel, mut worker) = opened().await;
            tokio::join!(channel.selfcheck(), answer(&mut worker, Duration::ZERO));
            assert!(channel.report().available);
            let started = tokio::time::Instant::now();
            if gone {
                // On the real clock: the paused one jumps to the limit as
                // soon as nothing is ready, and the end of the link may be
                // a moment away. A process that another test is starting
                // holds a copy of `worker`'s descriptor until it execs.
                tokio::time::resume();
                drop(worker);
                channel.selfcheck().await;
                assert!(started.elapsed() < SELFCHECK_TIMEOUT);
            } else {
                channel.selfcheck().await;
                assert!(started.elapsed() >= SELFCHECK_TIMEOUT);
            }
            assert!(!channel.report().available);
            assert_eq!(channel.last_selfcheck(), not_run);
            // The next refresh has no worker to ask and says the same.
            channel.selfcheck().await;
            assert_eq!(channel.last_selfcheck(), not_run);
        }
    }

    /// While a run holds the worker, the last result stays.
    #[tokio::test(start_paused = true)]
    async fn a_selfcheck_during_a_run_keeps_the_last_result() {
        let (channel, mut worker) = opened().await;
        tokio::join!(channel.selfcheck(), answer(&mut worker, Duration::ZERO));
        let run = channel.link.lock().await;
        channel.selfcheck().await;
        drop(run);
        assert_eq!(channel.last_selfcheck(), Some(passed()));
        assert!(channel.report().available);
    }
}
