//! The streamed response body (T05 §4.6.6, §4.6.7): every frame goes to the
//! usage tap and straight on to the client, one frame in flight; the gap
//! between frames and the whole response have deadlines.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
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

/// The upstream body with deadlines and the tap.
pub struct Streamed {
    inner: Incoming,
    tap: Option<Box<dyn Tap>>,
    idle: Duration,
    idle_sleep: Pin<Box<Sleep>>,
    total_sleep: Pin<Box<Sleep>>,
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
        }
    }

    fn finish(&mut self, outcome: Outcome) {
        if let Some(mut tap) = self.tap.take() {
            tap.finish(outcome);
        }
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
        if this.total_sleep.as_mut().poll(context).is_ready() {
            this.finish(Outcome::TimedOut);
            return Poll::Ready(Some(Err(timed_out("the response took too long"))));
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
            Poll::Ready(Some(Err(error))) => {
                this.finish(Outcome::UpstreamError);
                Poll::Ready(Some(Err(std::io::Error::other(error))))
            }
            Poll::Ready(None) => {
                this.finish(Outcome::Complete);
                Poll::Ready(None)
            }
            Poll::Pending => {
                if this.idle_sleep.as_mut().poll(context).is_ready() {
                    this.finish(Outcome::TimedOut);
                    return Poll::Ready(Some(Err(timed_out("no data from the provider in time"))));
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
