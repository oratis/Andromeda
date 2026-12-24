//! The streamed response body (T05 §4.6.6, §4.6.7): every frame goes to the
//! usage tap and straight on to the client, one frame in flight; the gap
//! between frames and the whole response have deadlines.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use tokio::sync::watch;
use tokio::time::{Instant, Sleep};

/// How a response ended, for metering (T05 §4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The provider's whole answer was relayed (whatever its status).
    Complete,
    /// Nothing reached the provider: refused before sending, no connection
    /// could be made, or it ended (client gone, stop, timeout) before one
    /// had the request.
    NotSent,
    /// The client went away once the provider may have had the request:
    /// what was seen is still metered.
    ClientAborted,
    /// The provider's stream broke.
    UpstreamError,
    /// No frame within the idle timeout, or past the total one.
    TimedOut,
    /// Emergency stop ended it (T05 §4.9): what was seen is still metered.
    Stopped,
}

/// The emergency stop as in-flight responses see it (T05 §4.9): the
/// listener's `set_stopped` flips it; every response waiting on the
/// provider ends at once.
#[derive(Debug, Clone)]
pub struct StopSwitch(Arc<watch::Sender<bool>>);

impl Default for StopSwitch {
    fn default() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }
}

impl StopSwitch {
    pub fn set(&self, stopped: bool) {
        self.0.send_replace(stopped);
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves when the stop is set (now, if it is).
    #[must_use]
    pub fn stopped(&self) -> StopFuture {
        let mut receiver = self.0.subscribe();
        StopFuture(Mutex::new(Box::pin(async move {
            if receiver.wait_for(|stopped| *stopped).await.is_err() {
                std::future::pending::<()>().await;
            }
        })))
    }
}

/// [`StopSwitch::stopped`]: `Sync`, so a body can hold it.
pub struct StopFuture(Mutex<Pin<Box<dyn Future<Output = ()> + Send>>>);

impl StopFuture {
    /// Whether the stop is set; registers the waker if not.
    pub fn poll_stopped(&self, context: &mut Context<'_>) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .poll(context)
            .is_ready()
    }
}

/// Sees every frame of a response (T05-9 extracts usage from it). `finish`
/// is called exactly once per request, on every path.
pub trait Tap: Send + Sync + 'static {
    /// The provider's status, when its response head arrives.
    fn status(&mut self, _status: u16) {}
    /// The provider's response headers, with the status (for its request
    /// id in the audit); never forwarded from here.
    fn headers(&mut self, _headers: &http::HeaderMap) {}
    /// The gateway answered with this status and error instead of the
    /// provider's response; called just before [`Tap::finish`].
    fn refused(&mut self, _status: u16, _code: &'static str, _reason: Option<&'static str>) {}
    fn observe(&mut self, frame: &[u8]);
    fn finish(&mut self, outcome: Outcome);
}

/// A tap that keeps nothing.
#[derive(Debug, Default)]
pub struct NoTap;

impl Tap for NoTap {
    fn observe(&mut self, _: &[u8]) {}
    fn finish(&mut self, _: Outcome) {}
}

/// The upstream body with deadlines, the emergency stop and the tap.
pub struct Streamed {
    inner: Incoming,
    tap: Option<Box<dyn Tap>>,
    idle: Duration,
    idle_sleep: Pin<Box<Sleep>>,
    total_sleep: Pin<Box<Sleep>>,
    stop: Option<StopFuture>,
    /// An Anthropic event stream ends a failure with an `event: error`
    /// (T05 §4.9); other streams are cut, which their SDKs report.
    error_event: bool,
}

impl Streamed {
    #[must_use]
    pub fn new(
        inner: Incoming,
        tap: Box<dyn Tap>,
        idle: Duration,
        total_deadline: Instant,
    ) -> Self {
        Self {
            inner,
            tap: Some(tap),
            idle,
            idle_sleep: Box::pin(tokio::time::sleep(idle)),
            total_sleep: Box::pin(tokio::time::sleep_until(total_deadline)),
            stop: None,
            error_event: false,
        }
    }

    /// Ends the response when `stop` is set.
    #[must_use]
    pub fn with_stop(mut self, stop: StopFuture) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Ends a failed response with an Anthropic `event: error`.
    #[must_use]
    pub fn with_error_event(mut self) -> Self {
        self.error_event = true;
        self
    }

    fn finish(&mut self, outcome: Outcome) {
        if let Some(mut tap) = self.tap.take() {
            tap.finish(outcome);
        }
    }

    /// Finishes the tap and ends the response after a failure: with an
    /// error event, or cut.
    fn fail(
        &mut self,
        outcome: Outcome,
        code: &str,
        message: &str,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        self.finish(outcome);
        if self.error_event {
            let event = serde_json::json!({
                "type": "error",
                "error": {"type": "api_error", "message": format!("[andromeda:{code}] {message}")},
            });
            // The blank line first ends whatever event the last frame cut
            // off midway (#207 review): glued to it, the error would arrive
            // as an unknown event the SDK ignores. With nothing pending a
            // blank line dispatches nothing.
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(format!(
                "\n\nevent: error\ndata: {event}\n\n"
            ))))));
        }
        Poll::Ready(Some(Err(if outcome == Outcome::TimedOut {
            timed_out(message)
        } else {
            std::io::Error::other(message.to_owned())
        })))
    }
}

impl Drop for Streamed {
    fn drop(&mut self) {
        // An empty answer (204, `content-length: 0`) is over before hyper
        // polls it: that is a complete one, not an abort.
        let outcome = if self.inner.is_end_stream() {
            Outcome::Complete
        } else {
            Outcome::ClientAborted
        };
        self.finish(outcome);
    }
}

impl Body for Streamed {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.tap.is_none() {
            return Poll::Ready(None);
        }
        if this
            .stop
            .as_ref()
            .is_some_and(|stop| stop.poll_stopped(context))
        {
            return this.fail(
                Outcome::Stopped,
                "stopped",
                "Andromeda is in emergency stop",
            );
        }
        if this.total_sleep.as_mut().poll(context).is_ready() {
            return this.fail(
                Outcome::TimedOut,
                "upstream_timeout",
                "the response took too long",
            );
        }
        match Pin::new(&mut this.inner).poll_frame(context) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Some(tap) = this.tap.as_mut()
                {
                    tap.observe(data);
                }
                let next = Instant::now() + this.idle;
                this.idle_sleep.as_mut().reset(next);
                // A body with a known length ends with its last frame: the
                // server may not poll again, so this is the completion.
                if this.inner.is_end_stream() {
                    this.finish(Outcome::Complete);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => this.fail(
                Outcome::UpstreamError,
                "upstream_unavailable",
                &format!("the provider's stream broke: {error}"),
            ),
            Poll::Ready(None) => {
                this.finish(Outcome::Complete);
                Poll::Ready(None)
            }
            Poll::Pending => {
                if this.idle_sleep.as_mut().poll(context).is_ready() {
                    return this.fail(
                        Outcome::TimedOut,
                        "upstream_timeout",
                        "no data from the provider in time",
                    );
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.tap.is_none() || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn timed_out(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, message)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    /// A provider that sends a chunked event stream's head and `sent`, then
    /// breaks the connection, or (`hang`) goes quiet.
    async fn provider(sent: &'static str, hang: bool) -> Incoming {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                        transfer-encoding: chunked\r\n\r\n";
            socket.write_all(head.as_bytes()).await.unwrap();
            let chunk = format!("{:x}\r\n{sent}\r\n", sent.len());
            socket.write_all(chunk.as_bytes()).await.unwrap();
            if hang {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            // Dropped without the last chunk: the stream breaks.
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        let request = http::Request::get("/")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        sender.send_request(request).await.unwrap().into_body()
    }

    #[derive(Clone, Default)]
    struct Ended(Arc<StdMutex<Option<Outcome>>>);

    impl Tap for Ended {
        fn observe(&mut self, _: &[u8]) {}
        fn finish(&mut self, outcome: Outcome) {
            *self.0.lock().unwrap() = Some(outcome);
        }
    }

    /// What the client receives: the bytes, and whether the body ended in
    /// an error (a cut connection) rather than cleanly.
    async fn relay(body: Streamed) -> (String, bool) {
        let mut body = std::pin::pin!(body);
        let mut bytes = Vec::new();
        loop {
            match std::future::poll_fn(|context| body.as_mut().poll_frame(context)).await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        bytes.extend_from_slice(data);
                    }
                }
                Some(Err(_)) => return (String::from_utf8_lossy(&bytes).into_owned(), true),
                None => return (String::from_utf8_lossy(&bytes).into_owned(), false),
            }
        }
    }

    /// The events an SDK's server-sent-events parser dispatches (the
    /// WHATWG rules: a blank line dispatches an event with data; a line
    /// still unterminated at the end is dropped).
    fn dispatched(text: &str) -> Vec<(String, String)> {
        let mut events = Vec::new();
        let (mut name, mut data) = (String::new(), Vec::<String>::new());
        for line in text
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
        {
            let line = line.trim_end_matches('\n').trim_end_matches('\r');
            if line.is_empty() {
                if !data.is_empty() {
                    let event = if name.is_empty() {
                        "message".to_owned()
                    } else {
                        name.clone()
                    };
                    events.push((event, data.join("\n")));
                }
                name.clear();
                data.clear();
            } else if let Some(value) = line.strip_prefix("event:") {
                name = value.strip_prefix(' ').unwrap_or(value).to_owned();
            } else if let Some(value) = line.strip_prefix("data:") {
                data.push(value.strip_prefix(' ').unwrap_or(value).to_owned());
            }
        }
        events
    }

    /// Adversarial (#207 review): an Anthropic stream cut in the middle of
    /// an event, on its `event:` line or its `data:` line, still hands the
    /// SDK's parser an `error` event as its last word, then ends cleanly.
    /// Glued to the half event, the error would be an unknown event the
    /// SDK ignores.
    #[tokio::test]
    async fn a_stream_cut_mid_event_still_ends_with_an_error_the_sdk_sees() {
        for sent in [
            "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_bl",
            "event: message_start\ndata: {\"type\":\"message_start\"}\n\n\
             event: content_block_delta\ndata: {\"type\":\"content_blo",
            "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: ping\ndata: {}\n",
        ] {
            let ended = Ended::default();
            let streamed = Streamed::new(
                provider(sent, false).await,
                Box::new(ended.clone()),
                Duration::from_secs(5),
                Instant::now() + Duration::from_secs(5),
            )
            .with_error_event();
            let (text, cut) = relay(streamed).await;
            assert!(!cut, "ends cleanly after the error event");
            let events = dispatched(&text);
            let (name, data) = events.last().unwrap();
            assert_eq!(name, "error", "{text:?}");
            assert!(data.contains("[andromeda:upstream_unavailable]"), "{data}");
            assert_eq!(*ended.0.lock().unwrap(), Some(Outcome::UpstreamError));
        }
        // The same at an emergency stop.
        let stop = StopSwitch::default();
        let ended = Ended::default();
        let streamed = Streamed::new(
            provider(
                "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_bl",
                true,
            )
            .await,
            Box::new(ended.clone()),
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(5),
        )
        .with_stop(stop.stopped())
        .with_error_event();
        let relayed = tokio::spawn(relay(streamed));
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.set(true);
        let (text, cut) = relayed.await.unwrap();
        assert!(!cut);
        let events = dispatched(&text);
        assert_eq!(
            events.first().map(|(name, _)| name.as_str()),
            Some("message_start")
        );
        let (name, data) = events.last().unwrap();
        assert_eq!(name, "error");
        assert!(data.contains("[andromeda:stopped]"), "{data}");
        assert_eq!(*ended.0.lock().unwrap(), Some(Outcome::Stopped));
    }

    /// The `OpenAI` and Gemini streams have no error event their SDKs read:
    /// cut mid-event, the client's body ends in an error, which their SDKs
    /// report, and nothing is appended (T05 §4.9).
    #[tokio::test]
    async fn other_streams_cut_mid_event_end_in_an_error() {
        let ended = Ended::default();
        let streamed = Streamed::new(
            provider("data: {\"choices\":[{\"delta\":{\"content\":\"he", false).await,
            Box::new(ended.clone()),
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(5),
        );
        let (text, cut) = relay(streamed).await;
        assert!(cut, "the client sees the stream break");
        assert!(!text.contains("event: error"));
        assert_eq!(dispatched(&text), Vec::new());
        assert_eq!(*ended.0.lock().unwrap(), Some(Outcome::UpstreamError));
    }
}
