//! The end of a spawn's output (T06 §4.3.6): what the pipes still hold when
//! the main process has exited.
//!
//! It is taken off the pipes within [`READ_TIME`], whatever the client
//! does, because the spawn counts as ended only after that and `kill_all`
//! waits for it. Then it is handed over at the client's pace. Nothing here
//! needs Linux, so the rules are tested everywhere.

use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::proto::{ErrorCode, Exit, Frame, HelperMessage};

/// How long the pipes are read after the main process exited.
pub(super) const READ_TIME: Duration = Duration::from_secs(2);
/// How many bytes may wait for the client: twice what two pipes of the
/// usual 64 KiB hold. While they do, the pipes are not read.
pub(super) const BUFFER: usize = 256 * 1024;
/// How long the client may take for one frame. `andromedad` takes one at
/// the latest `client_stall` (120 s) and a keepalive after the one before,
/// however much still waits for its own client, or gives that client up
/// (`service::supervise`). So it is always first, and its closed connection
/// ends the wait here.
pub(super) const SEND_TIME: Duration = Duration::from_secs(300);

/// What is still to be read.
pub(super) trait Source {
    /// The next piece, or `None` when no more can come. Cancel safe.
    fn next(&mut self) -> impl Future<Output = Option<Frame>> + Send;
}

/// What the client has not been given yet.
#[derive(Debug, Default)]
pub(super) struct Tail {
    frames: VecDeque<Frame>,
    bytes: usize,
    /// Output was left in the pipes.
    dropped: bool,
}

/// A place for one frame in the client's queue; never without a client.
async fn room(
    out: Option<&mpsc::Sender<Frame>>,
) -> Result<mpsc::Permit<'_, Frame>, mpsc::error::SendError<()>> {
    match out {
        Some(out) => out.reserve().await,
        None => std::future::pending().await,
    }
}

impl Tail {
    /// Read `source` to its end, for [`READ_TIME`] at most, after the
    /// frame that was `pending`. A client that reads gets the pieces at
    /// once; for one that does not, [`BUFFER`] bytes are kept. Without a
    /// client nothing is kept.
    pub(super) async fn gather(
        source: &mut impl Source,
        pending: Option<Frame>,
        mut out: Option<&mpsc::Sender<Frame>>,
    ) -> Self {
        let mut tail = Self::default();
        if let Some(frame) = pending.filter(|_| out.is_some()) {
            tail.push(frame);
        }
        let deadline = Instant::now() + READ_TIME;
        loop {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => break,
                place = room(out), if !tail.frames.is_empty() => {
                    if let Ok(place) = place {
                        if let Some(frame) = tail.pop() {
                            place.send(frame);
                        }
                    } else {
                        // The client left: the rest is read for nobody.
                        out = None;
                        tail = Self::default();
                    }
                }
                piece = source.next(), if tail.bytes < BUFFER => match piece {
                    Some(frame) if out.is_some() => tail.push(frame),
                    Some(_) => {}
                    None => return tail,
                },
            }
        }
        // Out of time. A pipe that a process which got away still holds
        // open is no loss by itself, only what is waiting in it.
        if out.is_some() {
            let more = tokio::time::timeout(Duration::ZERO, source.next()).await;
            tail.dropped = matches!(more, Ok(Some(_)));
        }
        tail
    }

    fn push(&mut self, frame: Frame) {
        self.bytes += size(&frame);
        self.frames.push_back(frame);
    }

    fn pop(&mut self) -> Option<Frame> {
        let frame = self.frames.pop_front()?;
        self.bytes -= size(&frame);
        Some(frame)
    }

    /// Whether output was left in the pipes.
    pub(super) const fn dropped(&self) -> bool {
        self.dropped
    }

    /// Hand over the rest and then `exit`, [`SEND_TIME`] for each frame;
    /// output that was dropped is said (`output_dropped`) before the exit
    /// when `report` is set. `false` when the client left or stopped
    /// reading for good.
    pub(super) async fn send(
        mut self,
        out: &mpsc::Sender<Frame>,
        exit: Exit,
        report: bool,
    ) -> bool {
        let lost = (self.dropped && report).then(|| {
            HelperMessage::error(
                ErrorCode::OutputDropped,
                None,
                "output written just before the exit did not fit and was dropped",
            )
        });
        for message in lost.into_iter().chain([HelperMessage::Exit(exit)]) {
            if let Ok(frame) = message.to_frame() {
                self.push(frame);
            }
        }
        for frame in self.frames {
            let sent = tokio::time::timeout(SEND_TIME, out.send(frame)).await;
            if !matches!(sent, Ok(Ok(()))) {
                return false;
            }
        }
        true
    }
}

fn size(frame: &Frame) -> usize {
    match frame {
        Frame::Control(text) => text.len(),
        Frame::Stdout(bytes) | Frame::Stderr(bytes) | Frame::Stdin(bytes) | Frame::Pty(bytes) => {
            bytes.len()
        }
        Frame::StdinClose => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{ExitUsage, SpawnId};

    const CHUNK: usize = 16 * 1024;

    /// What a stand-in for the pipes does after its pieces.
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        /// Every writer is gone.
        End,
        /// A process that got away holds them open, and writes nothing.
        Open,
        /// One that writes all the time.
        Endless,
    }

    /// `left` full pieces, each numbered by its bytes, then `then`.
    struct Pipes {
        left: usize,
        given: usize,
        then: Then,
    }

    fn piece(n: usize) -> Frame {
        Frame::Stdout(vec![u8::try_from(n % 251).unwrap(); CHUNK])
    }

    impl Source for Pipes {
        async fn next(&mut self) -> Option<Frame> {
            if self.left == 0 {
                match self.then {
                    Then::End => return None,
                    Then::Open => std::future::pending().await,
                    Then::Endless => {}
                }
            }
            self.left = self.left.saturating_sub(1);
            self.given += 1;
            Some(piece(self.given - 1))
        }
    }

    fn pipes(left: usize, then: Then) -> Pipes {
        Pipes {
            left,
            given: 0,
            then,
        }
    }

    fn exit() -> Exit {
        Exit {
            spawn_id: SpawnId::new(),
            exit_code: Some(0),
            signal: None,
            usage: ExitUsage {
                cpu_user_ms: None,
                cpu_sys_ms: None,
                memory_peak_bytes: None,
            },
            oom_kill: false,
            leftovers_killed: 0,
            backstop: false,
        }
    }

    /// The frames of the output, and the types of the messages after it.
    async fn read_all(mut rx: mpsc::Receiver<Frame>, pause: Duration) -> (Vec<Frame>, Vec<String>) {
        let (mut output, mut messages) = (Vec::new(), Vec::new());
        while let Some(frame) = rx.recv().await {
            match frame {
                Frame::Control(text) => {
                    let message: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let name = message.get("code").unwrap_or(&message["type"]);
                    messages.push(name.as_str().unwrap().to_owned());
                }
                output_frame => {
                    assert!(messages.is_empty(), "output after a message");
                    output.push(output_frame);
                }
            }
            tokio::time::sleep(pause).await;
        }
        (output, messages)
    }

    /// The bug: reading the pipes and sending to the client shared two
    /// seconds, so a client that was slower lost the end of the output and
    /// the exit with it. Now the pipes are read at once, and the client,
    /// away for a minute and then slow, gets all of it.
    #[tokio::test(start_paused = true)]
    async fn a_slow_client_gets_the_rest_and_the_exit() {
        let (tx, rx) = mpsc::channel(4);
        let started = Instant::now();
        let tail = Tail::gather(&mut pipes(8, Then::End), Some(piece(250)), Some(&tx)).await;
        assert!(started.elapsed() < READ_TIME, "waited for the client");
        assert!(!tail.dropped());
        let send = async {
            assert!(tail.send(&tx, exit(), true).await);
            drop(tx);
        };
        let read = async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            read_all(rx, Duration::from_secs(110)).await
        };
        let ((), (output, messages)) = tokio::join!(send, read);
        let expected: Vec<Frame> = std::iter::once(piece(250))
            .chain((0..8).map(piece))
            .collect();
        assert!(output == expected, "{} frames", output.len());
        assert_eq!(messages, ["exit"]);
    }

    /// `kill_all` waits for the pipes only: whatever the client does, they
    /// are left after two seconds. What did not fit is said to be missing.
    #[tokio::test(start_paused = true)]
    async fn what_does_not_fit_is_dropped_and_said() {
        for report in [true, false] {
            let (tx, rx) = mpsc::channel(4);
            let started = Instant::now();
            let mut source = pipes(0, Then::Endless);
            let tail = Tail::gather(&mut source, None, Some(&tx)).await;
            assert_eq!(started.elapsed(), READ_TIME);
            assert!(tail.dropped());
            assert!(tail.bytes >= BUFFER && tail.bytes < BUFFER + CHUNK);
            let send = async {
                assert!(tail.send(&tx, exit(), report).await);
                drop(tx);
            };
            let ((), (output, messages)) = tokio::join!(send, read_all(rx, Duration::ZERO));
            // Four in the queue, the buffer's sixteen; one was read to see
            // whether anything was left.
            assert_eq!(output.len(), 4 + BUFFER / CHUNK);
            assert_eq!(source.given, output.len() + 1);
            assert!(output.iter().enumerate().all(|(n, f)| *f == piece(n)));
            let expected: &[&str] = if report {
                &["output_dropped", "exit"]
            } else {
                &["exit"]
            };
            assert_eq!(messages, expected);
        }
    }

    /// A client that keeps reading gets more than the buffer holds.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_reads_is_not_limited_by_the_buffer() {
        let (tx, rx) = mpsc::channel(4);
        let pieces = 5 * BUFFER / CHUNK;
        let send = async {
            let tail = Tail::gather(&mut pipes(pieces, Then::End), None, Some(&tx)).await;
            assert!(!tail.dropped());
            assert!(tail.send(&tx, exit(), true).await);
            drop(tx);
        };
        let ((), (output, messages)) = tokio::join!(send, read_all(rx, Duration::from_millis(10)));
        assert_eq!(output.len(), pieces);
        assert_eq!(messages, ["exit"]);
    }

    /// A pipe held open by a process that got away ends after two seconds;
    /// nothing was in it, so nothing is said to be missing.
    #[tokio::test(start_paused = true)]
    async fn an_open_pipe_is_no_loss() {
        let (tx, _rx) = mpsc::channel(4);
        let started = Instant::now();
        let tail = Tail::gather(&mut pipes(3, Then::Open), None, Some(&tx)).await;
        assert_eq!(started.elapsed(), READ_TIME);
        assert!(!tail.dropped());
    }

    /// Without a client, or with one that leaves, the pipes are read to
    /// their end and nothing is kept or said to be missing.
    #[tokio::test(start_paused = true)]
    async fn without_a_client_nothing_is_kept() {
        for then in [Then::End, Then::Open] {
            let tail = Tail::gather(&mut pipes(3, then), Some(piece(0)), None).await;
            assert!(tail.frames.is_empty() && !tail.dropped());
        }
        let (tx, rx) = mpsc::channel(4);
        drop(rx);
        let tail = Tail::gather(&mut pipes(40, Then::End), Some(piece(0)), Some(&tx)).await;
        assert!(tail.frames.is_empty() && !tail.dropped());
        assert!(!tail.send(&tx, exit(), true).await);
    }

    /// One that stays but never reads again is given up on.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_reads_is_given_up_on() {
        let (tx, _rx) = mpsc::channel(4);
        let tail = Tail::gather(&mut pipes(8, Then::End), None, Some(&tx)).await;
        let started = Instant::now();
        assert!(!tail.send(&tx, exit(), true).await);
        assert_eq!(started.elapsed(), SEND_TIME);
    }
}
