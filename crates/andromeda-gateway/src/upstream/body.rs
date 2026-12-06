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
    /// Nothing reached the provider (refused before sending, or no
    /// connection could be made).
    NotSent,
    /// The client went away first: what was seen is still metered.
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
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(format!(
                "event: error\ndata: {event}\n\n"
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
