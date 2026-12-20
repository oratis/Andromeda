//! The calls a hooked tool may claim (T03 §4.8 `POST /v2/sessions/claim`,
//! T11 §4.5.4): the allowed calls of the last [`CLAIM_WINDOW_SECONDS`],
//! each claimable once, at most [`CLAIMABLE_CALLS`] of them (the oldest
//! leaves first), and none of a session once it closes. In memory only: a
//! restart forgets them, and the shim and the MCP server then authorize the
//! call themselves. The table keeps digests of what a claim matches, never
//! the actions: the session's own call entry is checked, and gives the
//! action, when a claim takes a call.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use andromeda_core::encoding::canonical_json;
use andromeda_core::{Action, CallId, SessionId};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

/// How long an allowed call may be claimed (T11 §4.5.4).
pub const CLAIM_WINDOW_SECONDS: i64 = 120;

/// The most calls the table holds, across sessions; past it the oldest is
/// forgotten (it can no longer be claimed).
pub const CLAIMABLE_CALLS: usize = 256;

/// The tool whose calls the shim's exec-form claim may take: LISA's
/// `bash`, which the shim runs (T11 §4.5.4). An `Execute` allowed for any
/// other tool (the MCP server's `andromeda_exec`, say) is claimed by that
/// tool's own form only, never by an argv and a directory.
pub const SHIM_TOOL: &str = "bash";

/// What a claim matches (T03 §4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimMatch {
    /// The MCP server: the hook's tool name and input digest.
    Tool { tool: String, input_digest: String },
    /// The shim: the argv and working directory of the call's `Execute`.
    Exec { argv: Vec<String>, cwd: PathBuf },
}

/// `POST /v2/sessions/claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRequest {
    pub matched: ClaimMatch,
    /// Only a call of this session.
    pub session: Option<SessionId>,
    /// Only a call of the session whose `client_ref` is `lisa:<hint>`.
    pub lisa_session_hint: Option<String>,
}

/// A claim's answer: `call` is `None` when the same argv was allowed in
/// another working directory (nothing is claimed then); `action` is the
/// allowed `Execute` the executor runs, when the call has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Claimed {
    pub session: SessionId,
    pub call: Option<CallId>,
    pub client_ref: Option<String>,
    pub action: Option<Action>,
}

type Key = [u8; 32];

fn digest(domain: &str, bytes: &[u8]) -> Key {
    let mut hash = Sha256::new();
    hash.update(domain.as_bytes());
    hash.update(b"\n");
    hash.update(bytes);
    hash.finalize().into()
}

/// The key of a call's tool and input digest.
#[must_use]
pub fn tool_key(tool: &str, input_digest: &str) -> Key {
    let parts = serde_json::json!([tool, input_digest]);
    digest("tool", canonical_json::to_string(&parts).as_bytes())
}

/// The keys of an argv and a working directory: the directory as its
/// components, so `/w/a/` and `/w/a` are the same directory.
#[must_use]
pub fn exec_key(argv: &[String], cwd: &Path) -> (Key, Key) {
    let argv = serde_json::json!(argv);
    let cwd: PathBuf = cwd.components().collect();
    (
        digest("argv", canonical_json::to_string(&argv).as_bytes()),
        digest("cwd", cwd.as_os_str().as_encoded_bytes()),
    )
}

/// The keys of an `Execute` action's argv (`program` then `args`) and
/// `cwd`; `None` for any other action.
#[must_use]
pub fn action_key(action: &Action) -> Option<(Key, Key)> {
    match action {
        Action::Execute {
            program, args, cwd, ..
        } => {
            let argv: Vec<String> = std::iter::once(program.clone())
                .chain(args.iter().cloned())
                .collect();
            Some(exec_key(&argv, cwd))
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct Claimable {
    session: SessionId,
    call: CallId,
    at: DateTime<Utc>,
    tool: Key,
    exec: Option<(Key, Key)>,
}

/// What [`ClaimTable::take`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// This call, now out of the table.
    Call(SessionId, CallId),
    /// The same argv allowed in another working directory, in this session.
    OtherCwd(SessionId),
    Nothing,
}

#[derive(Debug)]
pub struct ClaimTable {
    calls: VecDeque<Claimable>,
    cap: usize,
}

impl Default for ClaimTable {
    fn default() -> Self {
        Self::with_cap(CLAIMABLE_CALLS)
    }
}

impl ClaimTable {
    #[must_use]
    pub fn with_cap(cap: usize) -> Self {
        Self {
            calls: VecDeque::new(),
            cap,
        }
    }

    /// An allowed call, at `at`: claimable for [`CLAIM_WINDOW_SECONDS`].
    pub fn offer(
        &mut self,
        session: SessionId,
        call: CallId,
        tool: Key,
        exec: Option<(Key, Key)>,
        at: DateTime<Utc>,
    ) {
        while self.calls.len() >= self.cap.max(1) {
            self.calls.pop_front();
        }
        self.calls.push_back(Claimable {
            session,
            call,
            at,
            tool,
            exec,
        });
    }

    /// A session closed: none of its calls is claimable any more.
    pub fn forget_session(&mut self, session: SessionId) {
        self.calls.retain(|c| c.session != session);
    }

    /// The oldest call that `matched` matches in a session `fits` takes,
    /// taken out of the table (single use). For an argv with no call in
    /// that working directory, the session of the oldest call with the same
    /// argv elsewhere, nothing taken. Calls past the window go first.
    pub fn take(
        &mut self,
        matched: &ClaimMatch,
        fits: impl Fn(SessionId) -> bool,
        now: DateTime<Utc>,
    ) -> Pick {
        let cutoff = now - Duration::seconds(CLAIM_WINDOW_SECONDS);
        self.calls.retain(|c| c.at > cutoff);
        let found = match matched {
            ClaimMatch::Tool { tool, input_digest } => {
                let key = tool_key(tool, input_digest);
                self.calls
                    .iter()
                    .position(|c| c.tool == key && fits(c.session))
            }
            ClaimMatch::Exec { argv, cwd } => {
                let key = exec_key(argv, cwd);
                let exact = self
                    .calls
                    .iter()
                    .position(|c| c.exec == Some(key) && fits(c.session));
                if exact.is_none()
                    && let Some(c) = self
                        .calls
                        .iter()
                        .find(|c| c.exec.is_some_and(|(a, _)| a == key.0) && fits(c.session))
                {
                    return Pick::OtherCwd(c.session);
                }
                exact
            }
        };
        match found.and_then(|i| self.calls.remove(i)) {
            Some(c) => Pick::Call(c.session, c.call),
            None => Pick::Nothing,
        }
    }

    /// Calls in the table, expired or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap()
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    fn exec(words: &[&str], cwd: &str) -> ClaimMatch {
        ClaimMatch::Exec {
            argv: argv(words),
            cwd: cwd.into(),
        }
    }

    /// The table never holds more than its bound: the oldest call leaves
    /// first, and can no longer be claimed.
    #[test]
    fn the_table_is_bounded_and_the_oldest_leaves_first() {
        let mut table = ClaimTable::with_cap(3);
        let s = SessionId::new();
        let calls: Vec<CallId> = (0..4).map(|_| CallId::new()).collect();
        for (i, call) in calls.iter().enumerate() {
            let digest = format!("{i:064}");
            table.offer(s, *call, tool_key("t", &digest), None, at(0));
        }
        assert_eq!(table.len(), 3);
        let first = ClaimMatch::Tool {
            tool: "t".into(),
            input_digest: format!("{:064}", 0),
        };
        assert_eq!(table.take(&first, |_| true, at(1)), Pick::Nothing);
        let second = ClaimMatch::Tool {
            tool: "t".into(),
            input_digest: format!("{:064}", 1),
        };
        assert_eq!(
            table.take(&second, |_| true, at(1)),
            Pick::Call(s, calls[1])
        );
    }

    /// A call is claimable for 120 s: at 119 s it is, at 120 s it is gone.
    #[test]
    fn a_call_is_claimable_for_its_window_only() {
        let s = SessionId::new();
        let call = CallId::new();
        let key = exec_key(&argv(&["cargo", "test"]), Path::new("/w"));
        let m = exec(&["cargo", "test"], "/w");
        let mut table = ClaimTable::default();
        table.offer(s, call, tool_key("bash", "x"), Some(key), at(0));
        assert_eq!(table.take(&m, |_| true, at(119)), Pick::Call(s, call));
        let mut table = ClaimTable::default();
        table.offer(s, call, tool_key("bash", "x"), Some(key), at(0));
        assert_eq!(
            table.take(&m, |_| true, at(CLAIM_WINDOW_SECONDS)),
            Pick::Nothing
        );
        assert!(table.is_empty(), "an expired call leaves the table");
    }

    /// The same argv in another directory names the session without taking
    /// the call; the exact directory takes it, once; the directory compares
    /// by components.
    #[test]
    fn another_directory_names_the_session_and_claims_nothing() {
        let s = SessionId::new();
        let call = CallId::new();
        let key = exec_key(&argv(&["cargo", "test"]), Path::new("/w/app"));
        let mut table = ClaimTable::default();
        table.offer(s, call, tool_key("bash", "x"), Some(key), at(0));
        assert_eq!(
            table.take(&exec(&["cargo", "test"], "/w/other"), |_| true, at(1)),
            Pick::OtherCwd(s)
        );
        assert_eq!(table.len(), 1, "nothing was claimed");
        assert_eq!(
            table.take(&exec(&["cargo", "test"], "/w/app/"), |_| true, at(1)),
            Pick::Call(s, call)
        );
        assert_eq!(
            table.take(&exec(&["cargo", "test"], "/w/app"), |_| true, at(1)),
            Pick::Nothing,
            "single use"
        );
    }

    /// A closed session's calls leave the table; a filter that rejects a
    /// session never takes its calls.
    #[test]
    fn closed_sessions_and_filtered_sessions_are_not_claimed() {
        let (closed, open) = (SessionId::new(), SessionId::new());
        let (first, second) = (CallId::new(), CallId::new());
        let query = ClaimMatch::Tool {
            tool: "t".into(),
            input_digest: "d".into(),
        };
        let mut table = ClaimTable::default();
        table.offer(closed, first, tool_key("t", "d"), None, at(0));
        table.offer(open, second, tool_key("t", "d"), None, at(1));
        assert_eq!(
            table.take(&query, |s| s == open, at(2)),
            Pick::Call(open, second),
            "the older call is in a session the filter rejects"
        );
        table.forget_session(closed);
        assert!(table.is_empty());
        assert_eq!(table.take(&query, |_| true, at(2)), Pick::Nothing);
    }
}
