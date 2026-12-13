//! The console's polling threads (T10 §4.7's refresh model): pending
//! approvals by long poll, the top bar's health every 5 seconds. Results go
//! back over a channel; the main thread only reads input and draws. No
//! async runtime. A dropped connection backs off 1, 2, 5, 10 seconds and
//! never ends the console.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde_json::Value;

use super::app::Polled;
use crate::client::{Client, Method};

/// The backoff after a failed request, by consecutive failures.
const BACKOFF: [u64; 4] = [1, 2, 5, 10];

fn backoff(failures: usize) -> Duration {
    Duration::from_secs(BACKOFF[failures.min(BACKOFF.len() - 1)])
}

/// Starts both threads; they stop when the receiver is gone.
pub(crate) fn start(socket: &Path, tx: &Sender<Polled>) {
    let health = (socket.to_path_buf(), tx.clone());
    std::thread::spawn(move || health_loop(&health.0, &health.1));
    let pending = (socket.to_path_buf(), tx.clone());
    std::thread::spawn(move || pending_loop(&pending.0, &pending.1));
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
