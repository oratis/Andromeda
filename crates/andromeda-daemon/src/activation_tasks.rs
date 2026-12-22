//! Activations asked for over HTTP, each on a task of its own (T08 §4.8,
//! §4.10).
//!
//! An apply or a rollback changes the generation in its first seconds and
//! then still has to reload the kernel's parts, verify, record the result
//! (or roll back) and acknowledge its journal. Bound to the request, all of
//! that ended with the connection: a client that went away, an idle
//! timeout, or `lisa` restarted by the very change it asked to apply. The
//! journal then stayed, the change stayed `applying`, and every later apply
//! answered `recovery_pending` until the next start.
//!
//! [`Activations::run`] therefore only waits for the task; dropping the
//! wait leaves the task running. The tasks are kept so that the shutdown
//! can wait for them ([`Activations::finish`]) and cut what is left short
//! *before* the services stop: a verification that went on while `lisa` is
//! being stopped would find it gone and roll a good generation back. What
//! is cut short is settled by the next start (T04 §4.3 step 8), as after a
//! crash.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::changes::COMPONENTS_NOT_READY;

/// Why an activation has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unanswered {
    /// The kernel is stopping: it was not begun, nothing changed.
    Stopping,
    /// It was begun and did not end: the shutdown cut it short, or it
    /// panicked. Its journal, if it wrote one, is for the next start.
    Cut,
}

impl Unanswered {
    /// The apply code it is answered with (`changes::ApplyFailure`):
    /// [`COMPONENTS_NOT_READY`] when nothing changed, to retry; else
    /// `interrupted`, an internal error.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Stopping => COMPONENTS_NOT_READY,
            Self::Cut => "interrupted",
        }
    }

    /// What it says to whoever asked.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Stopping => "andromedad is stopping: nothing was changed; ask again once it runs",
            Self::Cut => {
                "the activation was interrupted; the next start of andromedad finishes or undoes it"
            }
        }
    }
}

#[derive(Default)]
struct Tasks {
    running: JoinSet<()>,
    stopping: bool,
}

/// The activations running now. Clones share them.
#[derive(Clone, Default)]
pub struct Activations(Arc<Mutex<Tasks>>);

impl std::fmt::Debug for Activations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tasks = self.tasks();
        f.debug_struct("Activations")
            .field("running", &tasks.running.len())
            .field("stopping", &tasks.stopping)
            .finish()
    }
}

fn ended(done: Result<(), tokio::task::JoinError>) {
    if let Err(error) = done
        && error.is_panic()
    {
        tracing::error!(%error, "an activation's task panicked; the next start settles its journal");
    }
}

impl Activations {
    fn tasks(&self) -> MutexGuard<'_, Tasks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `activation` to its end on a task of its own, and wait for what
    /// it came to. The caller may stop waiting (its request dropped): the
    /// activation goes on.
    ///
    /// # Errors
    /// [`Unanswered`].
    pub async fn run<T: Send + 'static>(
        &self,
        activation: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, Unanswered> {
        let (answer, answered) = oneshot::channel();
        {
            let mut tasks = self.tasks();
            if tasks.stopping {
                return Err(Unanswered::Stopping);
            }
            while let Some(done) = tasks.running.try_join_next() {
                ended(done);
            }
            tasks.running.spawn(async move {
                // Nobody waits any more: it is done all the same.
                let _ = answer.send(activation.await);
            });
        }
        answered.await.map_err(|_| Unanswered::Cut)
    }

    /// The shutdown: no activation begins from here on, and those running
    /// have until `deadline`. What still runs then is cut short, and has
    /// ended when this returns.
    pub async fn finish(&self, deadline: Instant) {
        let mut running = {
            let mut tasks = self.tasks();
            tasks.stopping = true;
            std::mem::take(&mut tasks.running)
        };
        let all = async {
            while let Some(done) = running.join_next().await {
                ended(done);
            }
        };
        if tokio::time::timeout_at(deadline, all).await.is_ok() {
            return;
        }
        tracing::warn!(
            activations = running.len(),
            "activations still running at the shutdown: cut short, the next start settles them"
        );
        running.abort_all();
        while let Some(done) = running.join_next().await {
            ended(done);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;

    fn soon() -> Instant {
        Instant::now() + Duration::from_millis(50)
    }

    /// Whoever waits may go away: the activation runs to its end.
    #[tokio::test]
    async fn an_activation_outlives_whoever_waits_for_it() {
        let activations = Activations::default();
        let (release, held) = oneshot::channel::<()>();
        let done = Arc::new(AtomicBool::new(false));
        let mark = Arc::clone(&done);
        let waiting = activations.run(async move {
            let _ = held.await;
            mark.store(true, Ordering::SeqCst);
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), waiting)
                .await
                .is_err(),
            "held, and its waiter dropped"
        );
        release.send(()).unwrap();
        activations.finish(soon() + Duration::from_secs(5)).await;
        assert!(done.load(Ordering::SeqCst));
    }

    /// The shutdown cuts short what does not end in time, says so to
    /// whoever waits, and lets nothing new begin.
    #[tokio::test]
    async fn the_shutdown_cuts_short_and_lets_nothing_begin() {
        let activations = Activations::default();
        let running = {
            let activations = activations.clone();
            tokio::spawn(async move { activations.run(std::future::pending::<()>()).await })
        };
        while activations.tasks().running.is_empty() {
            tokio::task::yield_now().await;
        }
        activations.finish(soon()).await;
        assert_eq!(running.await.unwrap(), Err(Unanswered::Cut));
        assert_eq!(
            activations.run(async {}).await,
            Err(Unanswered::Stopping),
            "nothing begins once the kernel stops"
        );
    }

    /// A panic is an answer that never comes, not a wait without end.
    #[tokio::test]
    async fn a_panic_answers_cut() {
        let activations = Activations::default();
        let answer = activations
            .run(async { panic!("an activation that panics") })
            .await;
        assert_eq!(answer, Err::<(), _>(Unanswered::Cut));
        assert_eq!(activations.run(async { 7 }).await, Ok(7));
    }
}
