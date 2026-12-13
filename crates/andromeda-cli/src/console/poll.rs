//! The console's polling threads (T10 §4.7's refresh model), three at
//! most: pending approvals by long poll, the top bar's health every 5
//! seconds, and the visible screen every 2 seconds (the audit screen by
//! long poll while it follows; screens not shown are not asked). Results
//! go back over a channel; the main thread only reads input and draws. No
//! async runtime. A dropped connection backs off 1, 2, 5, 10 seconds and
//! never ends the console.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde_json::Value;

use super::app::Polled;
use super::screens::{self, Watch};
use crate::client::{Client, Method};

/// The backoff after a failed request, by consecutive failures.
const BACKOFF: [u64; 4] = [1, 2, 5, 10];

fn backoff(failures: usize) -> Duration {
    Duration::from_secs(BACKOFF[failures.min(BACKOFF.len() - 1)])
}

/// Starts the three threads; they stop when the receiver is gone.
pub(crate) fn start(socket: &Path, tx: &Sender<Polled>, watch: &Arc<Watch>) {
    let health = (socket.to_path_buf(), tx.clone());
    std::thread::spawn(move || health_loop(&health.0, &health.1));
    let pending = (socket.to_path_buf(), tx.clone());
    std::thread::spawn(move || pending_loop(&pending.0, &pending.1));
    let shown = (socket.to_path_buf(), tx.clone(), Arc::clone(watch));
    std::thread::spawn(move || screens_loop(&shown.0, &shown.1, &shown.2));
}

/// One request for screen `tab` at `path`.
fn screen(client: &Client, tab: usize, path: &str) -> Polled {
    match client.send(Method::Get, path, None) {
        Ok(answer) => Polled::Screen { tab, answer },
        Err(error) if error.status() == Some(404) => Polled::ScreenNotServed { tab },
        Err(_) => Polled::ScreenLost,
    }
}

/// Screen `tab` now, without waiting (`r`); `None` for tabs 1 and 7.
pub(crate) fn screen_now(client: &Client, tab: usize) -> Option<Polled> {
    screens::route(tab, None).map(|path| screen(client, tab, &path))
}

/// The newest `seq` an audit answer brings, else its `tail_seq`.
fn newest(answer: &Value) -> Option<u64> {
    answer["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|record| record["seq"].as_u64())
        .max()
        .or_else(|| answer["tail_seq"].as_u64())
}

/// The visible screen every 2 seconds; the audit screen from its newest
/// records on, by long poll, while it follows.
fn screens_loop(socket: &PathBuf, tx: &Sender<Polled>, watch: &Watch) {
    let client = Client::unix(socket);
    let mut after: Option<u64> = None;
    let mut failures: usize = 0;
    loop {
        let tab = watch.tab.load(Ordering::Relaxed);
        let following = watch.follow.load(Ordering::Relaxed);
        let path = match tab {
            // Not following: what was read stays as it is.
            screens::AUDIT if !following && after.is_some() => None,
            _ => screens::route(tab, after),
        };
        let Some(path) = path else {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        };
        let polled = screen(&client, tab, &path);
        let mut wait = Duration::from_secs(2);
        match &polled {
            Polled::Screen { answer, .. } => {
                failures = 0;
                if tab == screens::AUDIT {
                    after = newest(answer).max(after);
                    // A long poll waited already; the next one goes now.
                    if path.contains("wait_seconds") {
                        wait = Duration::ZERO;
                    }
                }
            }
            Polled::ScreenNotServed { .. } => failures = 0,
            _ => {
                failures += 1;
                wait = backoff(failures - 1);
            }
        }
        if tx.send(polled).is_err() {
            return;
        }
        // In short steps, so a newly shown screen is asked at once.
        let mut waited = Duration::ZERO;
        while waited < wait && watch.tab.load(Ordering::Relaxed) == tab {
            std::thread::sleep(Duration::from_millis(250));
            waited += Duration::from_millis(250);
        }
    }
}

fn health_loop(socket: &PathBuf, tx: &Sender<Polled>) {
    let client = Client::unix(socket);
    let mut failures: usize = 0;
    loop {
        let (polled, wait) = if let Ok(health) = client.send(Method::Get, "/v2/health", None) {
            failures = 0;
            (Polled::Health(health), Duration::from_secs(5))
        } else {
            failures += 1;
            (Polled::Lost, backoff(failures - 1))
        };
        if tx.send(polled).is_err() {
            return;
        }
        std::thread::sleep(wait);
    }
}

/// How many items one page of the pending list holds (F04 §5.4's most).
const PAGE: u32 = 200;

/// The most pages read for one answer; pending items are capped at 256,
/// so two are enough, and the rest is said to be incomplete.
const MOST_PAGES: usize = 16;

/// The whole pending list: the page `path` asks for, then the older pages
/// (`before_rev`) until there are none, merged into one answer. Anything
/// failing midway is the connection lost, never a shorter list; a list
/// cut at [`MOST_PAGES`] says `"complete": false` (#348 review).
fn pending(client: &Client, path: &str) -> Polled {
    pending_with(
        |path| client.send(Method::Get, path, None).map_err(|e| e.status()),
        path,
    )
}

/// [`pending`] over `get`, which answers a path or fails with the HTTP
/// status (`None`: no answer at all).
pub(crate) fn pending_with(
    mut get: impl FnMut(&str) -> Result<Value, Option<u16>>,
    path: &str,
) -> Polled {
    let mut answer = match get(path) {
        Ok(answer) => answer,
        Err(Some(404)) => return Polled::NotServed,
        Err(_) => return Polled::PendingLost,
    };
    let mut next = answer["next_before_rev"].as_u64();
    let mut pages = 1;
    while let Some(before) = next {
        if pages == MOST_PAGES {
            answer["complete"] = Value::Bool(false);
            break;
        }
        let Ok(page) = get(&format!(
            "/v2/approvals?state=pending&limit={PAGE}&before_rev={before}"
        )) else {
            return Polled::PendingLost;
        };
        let older = page["approvals"].as_array().cloned().unwrap_or_default();
        if let Some(items) = answer["approvals"].as_array_mut() {
            items.extend(older);
        }
        next = page["next_before_rev"].as_u64();
        pages += 1;
    }
    Polled::Pending(answer)
}

/// The pending list now, without waiting (`r`).
pub(crate) fn pending_now(client: &Client) -> Polled {
    pending(client, &format!("/v2/approvals?state=pending&limit={PAGE}"))
}

/// `GET /v2/approvals?state=pending`, then long polls on its `rev`: the
/// answer comes back as soon as anything changes (F04 §5.4).
fn pending_loop(socket: &PathBuf, tx: &Sender<Polled>) {
    let client = Client::unix(socket);
    let mut rev: Option<u64> = None;
    let mut failures: usize = 0;
    loop {
        let path = rev.map_or_else(
            || format!("/v2/approvals?state=pending&limit={PAGE}"),
            |rev| {
                format!("/v2/approvals?state=pending&limit={PAGE}&since_rev={rev}&wait_seconds=25")
            },
        );
        let polled = pending(&client, &path);
        let idle = match &polled {
            Polled::Pending(answer) => {
                failures = 0;
                rev = answer["rev"].as_u64();
                // Without a revision to wait on, ask again in a while.
                if rev.is_some() {
                    Duration::ZERO
                } else {
                    Duration::from_secs(2)
                }
            }
            Polled::NotServed => {
                failures = 0;
                rev = None;
                Duration::from_secs(10)
            }
            _ => {
                failures += 1;
                rev = None;
                backoff(failures - 1)
            }
        };
        if tx.send(polled).is_err() {
            return;
        }
        std::thread::sleep(idle);
    }
}
