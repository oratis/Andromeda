//! T03-12 (third part): the property tests P1–P7 of T03 §6.
//!
//! - **P1** (`p1_the_fold_of_every_log_is_the_state_in_memory`): random
//!   operation sequences on a kernel (create root and subagent sessions,
//!   calls that are allowed, asked and refused, replays, approvals,
//!   outcomes, taint, model requests, closes, waits with `maintain`, a new
//!   generation, a restart). After every operation the fold of each
//!   session's log equals the state the service holds (in memory, or
//!   loaded from its checkpoint), the fold agrees with a plain count over
//!   the records, and every answer is in the logs.
//! - **P2** (`p2_a_chained_log_cut_anywhere_reopens_to_its_prefix`,
//!   `p2_a_session_log_cut_anywhere_restarts_to_a_prefix`): a chained log
//!   of random records cut at any byte (then zeros, or the start of a
//!   record being written) reopens to exactly the records before the cut,
//!   and takes records again; an open session log of a random
//!   workload cut at any byte restarts to the fold of that prefix and takes
//!   records again, with I2, I3, I6 and I7 holding.
//! - **P3** (`p3_a_changed_byte_in_a_chained_log_is_detected`,
//!   `p3_a_changed_byte_in_a_kernel_log_is_detected`): any byte of any
//!   record but the last changed to any other value is a broken chain,
//!   never repaired; in a workload's audit segments (`verify_all`), ledger
//!   (`open_ledger`), open session logs (the restart sets them aside) and
//!   closed ones (set aside by the restart or by the first read, `Corrupt`
//!   to every read).
//! - **P4** (`p4_a_viewer_sees_only_whitelisted_keys_and_no_summary`):
//!   audit records of every registered kind with random `data`; the viewer
//!   gets no `summary`, no `prev`, and only the §4.4.4 whitelist's keys.
//! - **P5** (`p5_a_replayed_call_gets_its_decision_and_is_charged_once`):
//!   random calls replayed across approvals, evictions, restarts and new
//!   generations: an allowed call replays its decision without writing or
//!   charging, and every call is charged once.
//! - **P6** (`p6_recovered_usage_covers_what_was_used`): random
//!   reservations, settlements and crashes (some losing the unsynced tail
//!   of the ledger); after each restart the ledger covers the real usage
//!   (I5), and no more than the reserved bounds.
//! - **P7** (`p7_a_reissue_keeps_usage_and_confirmations_and_never_extends`):
//!   personal-posture sessions confirm and charge grants, then new
//!   generations and posture changes re-issue their envelopes: grant IDs,
//!   their usage and the confirmations stay, the end never moves later.
//!
//! Each property runs a modest number of cases from a fixed seed, so CI is
//! quick and a failure reproduces as it is. For a longer run with other
//! cases:
//! `PROPTEST_CASES=2000 PROPTEST_RNG_SEED=$RANDOM cargo test -p andromeda-runtime --test properties`.
#![cfg(unix)]
// Offsets in these small test files always fit in usize.
#![allow(clippy::cast_possible_truncation)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};

use andromeda_core::{
    CallId, CallRequest, CapabilityId, Decision, Effect, Paths, PermissionMode, Principal,
    SessionId, SessionOrigin, TaintKind, Usage,
};
use andromeda_policy::ConfirmOrigin;
use andromeda_runtime::audit::AUDIT_LOG;
use andromeda_runtime::chain::any_record;
use andromeda_runtime::sessions::{
    CreateSession, ModelCallGrant, OutcomeReport, SessionError, SessionLine, SessionRec,
    SessionState, SessionView, TaintInput,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::volume::CURRENT_VOLUME_VERSION;
use andromeda_runtime::{ChainError, ChainStart, ChainedLog, LogId, Recovery, SettledBy};
use chrono::{DateTime, TimeDelta, Utc};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{RngSeed, TestCaseError, TestRunner};
use serde_json::json;
use support::invariants::{self, Expect};
use support::kernel::{Boot, Kernel, full, model_usage, now, paths, reach_out, request, run_tests};

/// The seed of every property, so a failure in CI reproduces as it is.
const SEED: u64 = 0x7303_1203;

/// `cases` per property (or `PROPTEST_CASES`), from [`SEED`] (or
/// `PROPTEST_RNG_SEED`), with no failure files written into the tree.
fn config(cases: u32) -> ProptestConfig {
    let base = ProptestConfig::default();
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(cases);
    let rng_seed = if std::env::var_os("PROPTEST_RNG_SEED").is_some() {
        base.rng_seed
    } else {
        RngSeed::Fixed(SEED)
    };
    ProptestConfig {
        cases,
        rng_seed,
        failure_persistence: None,
        // A kernel case takes milliseconds; shrinking stays bounded.
        max_shrink_iters: 2048,
        ..base
    }
}

/// Run `test` on `cases` values of `strategy`; panic with the smallest
/// failing value.
fn check<S>(cases: u32, strategy: S, test: impl Fn(S::Value) -> Result<(), TestCaseError>)
where
    S: Strategy,
    S::Value: Debug,
{
    let mut runner = TestRunner::new(config(cases));
    if let Err(e) = runner.run(&strategy, test) {
        panic!("{e}");
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn fail(what: impl std::fmt::Display) -> TestCaseError {
    TestCaseError::fail(what.to_string())
}

/// A refusal is an answer; a storage or issuer failure is a failed case.
fn answered<T>(result: Result<T, SessionError>) -> Result<Option<T>, TestCaseError> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(e @ (SessionError::Store(_) | SessionError::Issue(_))) => {
            Err(fail(format!("the kernel failed: {e}")))
        }
        Err(_) => Ok(None),
    }
}

/// Whole lines of a file (a torn last line is not a record).
fn file_lines(path: &Path) -> Vec<Vec<u8>> {
    let bytes = fs::read(path).unwrap_or_default();
    let mut lines: Vec<Vec<u8>> = bytes.split(|b| *b == b'\n').map(<[u8]>::to_vec).collect();
    lines.pop();
    lines
}

fn session_lines(path: &Path) -> Vec<SessionLine> {
    file_lines(path)
        .iter()
        .map(|l| serde_json::from_slice(l).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .collect()
}

/// The state folded from a log's records, as the store folds it.
fn fold(lines: &[SessionLine]) -> Result<SessionState, String> {
    let (first, rest) = lines.split_first().ok_or("an empty log")?;
    let mut state = SessionState::first(first)?;
    for line in rest {
        state.apply(line)?;
    }
    Ok(state)
}

// ---------------------------------------------------------------------
// A kernel driven by random operations (P1, P2, P3).

#[derive(Debug, Clone, Copy)]
enum Act {
    /// `cargo test` with no network: allowed, written `Batched`.
    RunTests,
    /// An unlisted host: asked.
    ReachOut,
    /// Listed hosts of two egress grants: allowed, or asked once per
    /// session (personal posture).
    Github,
    Pypi,
    /// A workspace file: allowed, or asked in `ask_mutating`.
    Write(u8),
    Read,
    /// The volume itself: refused.
    Protected,
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        Just(Act::RunTests),
        Just(Act::ReachOut),
        Just(Act::Github),
        Just(Act::Pypi),
        (0..3_u8).prop_map(Act::Write),
        Just(Act::Read),
        Just(Act::Protected),
    ]
}

fn call_request(call: CallId, act: Act) -> CallRequest {
    match act {
        Act::RunTests => run_tests(call),
        Act::ReachOut => reach_out(call),
        Act::Github => request(
            call,
            &json!([{"kind":"network_request","host":"github.com","port":443}]),
        ),
        Act::Pypi => request(
            call,
            &json!([{"kind":"network_request","host":"pypi.org","port":443}]),
        ),
        Act::Write(n) => request(
            call,
            &json!([{"kind":"write_file","path":format!("/workspace/f{n}")}]),
        ),
        Act::Read => request(
            call,
            &json!([{"kind":"read_file","path":"/workspace/README.md"}]),
        ),
        Act::Protected => request(
            call,
            &json!([{"kind":"write_file","path":"/vol/kernel/keys/k"}]),
        ),
    }
}

#[derive(Debug, Clone)]
enum Op {
    /// A root session (`ask_mutating` or the template's mode), or a
    /// subagent of a session made earlier. A root may name one of two Web
    /// conversations (`client_ref`): refused while that reference's session
    /// is open, and a successor of the session that last closed under it
    /// otherwise (#363 review: P1 covers successors).
    Create {
        parent: Option<Index>,
        ask_mutating: bool,
        web: Option<u8>,
    },
    Call {
        session: Index,
        act: Act,
    },
    /// An earlier call again, unchanged.
    Replay(Index),
    /// A person approves an asked call, which is then sent again.
    Approve(Index),
    Outcome(Index),
    Taint(Index),
    /// A model request reserved and settled at half its bound.
    Model {
        session: Index,
        tokens: u16,
    },
    Close(Index),
    /// Minutes pass, then `maintain` (idle eviction and close, expiry).
    Wait(u16),
    Generation,
    /// The posture changes within its kind (its CPU limit).
    Posture(u16),
    Restart,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (proptest::option::of(any::<Index>()), any::<bool>(), proptest::option::of(0..2_u8))
            .prop_map(|(parent, ask_mutating, web)| Op::Create { parent, ask_mutating, web }),
        6 => (any::<Index>(), act()).prop_map(|(session, act)| Op::Call { session, act }),
        2 => any::<Index>().prop_map(Op::Replay),
        2 => any::<Index>().prop_map(Op::Approve),
        1 => any::<Index>().prop_map(Op::Outcome),
        1 => any::<Index>().prop_map(Op::Taint),
        1 => (any::<Index>(), 2..4096_u16).prop_map(|(session, tokens)| Op::Model { session, tokens }),
        1 => any::<Index>().prop_map(Op::Close),
        // 13 hours: past the end of every envelope.
        1 => prop_oneof![4 => 1..20_u16, 1 => Just(780_u16)].prop_map(Op::Wait),
        1 => Just(Op::Generation),
        1 => (1..64_u16).prop_map(Op::Posture),
        1 => Just(Op::Restart),
    ]
}

/// A root first: most operations need a session.
fn ops(max: usize) -> impl Strategy<Value = Vec<Op>> {
    (any::<bool>(), proptest::collection::vec(op(), 1..max)).prop_map(|(ask_mutating, rest)| {
        let mut all = vec![Op::Create {
            parent: None,
            ask_mutating,
            web: None,
        }];
        all.extend(rest);
        all
    })
}

/// What the kernel answered, to be found in the logs.
#[derive(Debug, Clone)]
enum Answer {
    Decision(SessionId, Decision),
    Tainted {
        session: SessionId,
        reference: String,
        propagated: Vec<SessionId>,
    },
    Closed {
        session: SessionId,
        cascade: Vec<SessionId>,
    },
    Outcome(SessionId, CallId),
}

struct Made {
    session: SessionId,
    req: CallRequest,
    last: Decision,
}

struct World {
    _dir: tempfile::TempDir,
    paths: Paths,
    k: Option<Kernel>,
    boot: Boot,
    /// The posture's CPU limit, if changed (a restart keeps it).
    cpu: Option<u64>,
    sessions: Vec<SessionId>,
    parents: BTreeSet<SessionId>,
    calls: Vec<Made>,
    answers: Vec<Answer>,
}

impl World {
    async fn new(boot: Boot) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(&dir.path().join("home"));
        let k = Kernel::start(&paths, &boot).await.unwrap();
        Self {
            _dir: dir,
            paths,
            k: Some(k),
            boot,
            cpu: None,
            sessions: vec![],
            parents: BTreeSet::new(),
            calls: vec![],
            answers: vec![],
        }
    }

    fn k(&self) -> &Kernel {
        self.k.as_ref().unwrap()
    }

    fn at(&self) -> DateTime<Utc> {
        self.boot.at
    }

    async fn stop(&mut self) {
        self.k.take().unwrap().stop().await;
    }

    async fn start(&mut self) -> Result<(), TestCaseError> {
        let k = Kernel::start(&self.paths, &self.boot).await.map_err(fail)?;
        if let Some(millis) = self.cpu {
            k.ctx.set_cpu_limit(millis);
        }
        self.k = Some(k);
        Ok(())
    }

    async fn restart(&mut self) -> Result<(), TestCaseError> {
        self.stop().await;
        self.start().await
    }

    /// Send a call; its decision, unless it was refused as a request.
    async fn send(
        &mut self,
        session: SessionId,
        req: CallRequest,
    ) -> Result<Option<Decision>, TestCaseError> {
        let call = req.call;
        let decided = self
            .k()
            .svc
            .authorize(Principal::Harness, session, req.clone(), self.at())
            .await;
        let Some(d) = answered(decided)? else {
            return Ok(None);
        };
        self.answers.push(Answer::Decision(session, d.clone()));
        match self.calls.iter_mut().find(|m| m.req.call == call) {
            Some(made) => made.last = d.clone(),
            None => self.calls.push(Made {
                session,
                req,
                last: d.clone(),
            }),
        }
        Ok(Some(d))
    }

    /// One of the calls whose last decision asked a person.
    fn asked(&self, i: Index) -> Option<usize> {
        let asked: Vec<usize> = (0..self.calls.len())
            .filter(|m| self.calls[*m].last.approval.is_some())
            .collect();
        (!asked.is_empty()).then(|| *i.get(&asked))
    }

    /// Send call `made` again, approved first if `approve` and it was asked.
    async fn again(
        &mut self,
        made: usize,
        approve: bool,
    ) -> Result<Option<Decision>, TestCaseError> {
        if approve && let Some(a) = self.calls[made].last.approval {
            self.k().approvals.approve(a);
        }
        let (id, req) = (self.calls[made].session, self.calls[made].req.clone());
        self.send(id, req).await
    }

    async fn create(
        &mut self,
        parent: Option<SessionId>,
        ask_mutating: bool,
    ) -> Result<(), TestCaseError> {
        self.create_web(parent, ask_mutating, None).await
    }

    /// [`Self::create`], a root under Web conversation `web` if named.
    async fn create_web(
        &mut self,
        parent: Option<SessionId>,
        ask_mutating: bool,
        web: Option<u8>,
    ) -> Result<(), TestCaseError> {
        let origin = parent.map_or(SessionOrigin::Interactive, |parent| {
            SessionOrigin::Subagent { parent }
        });
        let req = CreateSession {
            origin,
            requested_mode: ask_mutating.then_some(PermissionMode::AskMutating),
            client_ref: web
                .filter(|_| parent.is_none())
                .map(|n| format!("lisa:web-{n}")),
        };
        let created = self
            .k()
            .svc
            .create(Principal::Harness, req, self.at())
            .await;
        if let Some(created) = answered(created)? {
            self.sessions.push(full(&created.view).id);
            self.parents.extend(parent);
        }
        Ok(())
    }

    async fn outcome(&mut self, made: usize) -> Result<(), TestCaseError> {
        let (session, call) = (self.calls[made].session, self.calls[made].req.call);
        let report = OutcomeReport {
            call: andromeda_runtime::sessions::OutcomeCall::Id(call),
            status: andromeda_core::OutcomeStatus::Succeeded,
            started_at: None,
            finished_at: None,
            exec: None,
            exit_code: Some(0),
            output_bytes: None,
            output_digest: None,
            evidence: vec![],
            error: None,
        };
        let ack = self
            .k()
            .svc
            .record_outcome(Principal::Harness, session, report, self.at())
            .await;
        if let Some(ack) = answered(ack)?
            && ack.recorded
        {
            self.answers.push(Answer::Outcome(session, call));
        }
        Ok(())
    }

    async fn taint(&mut self, session: SessionId) -> Result<(), TestCaseError> {
        let reference = format!("https://site-{}.test/", self.answers.len());
        let input = TaintInput {
            kind: TaintKind::Web,
            reference: reference.clone(),
            call: None,
        };
        let ack = self
            .k()
            .svc
            .taint(Principal::Harness, session, vec![input], self.at())
            .await;
        if let Some(ack) = answered(ack)?
            && ack.tainted
        {
            self.answers.push(Answer::Tainted {
                session,
                reference,
                propagated: ack.propagated_to,
            });
        }
        Ok(())
    }

    async fn model(&mut self, session: SessionId, tokens: u16) -> Result<(), TestCaseError> {
        let local = "local".parse().unwrap();
        let bound = model_usage(1, u64::from(tokens));
        let granted = self
            .k()
            .svc
            .model_call(session, &local, "small", bound, self.at())
            .await;
        if let Some(ModelCallGrant::Allowed { ticket, .. }) = answered(granted)? {
            let used = model_usage(1, u64::from(tokens / 2));
            ticket
                .settle(used, SettledBy::Gateway, self.at())
                .await
                .map_err(fail)?;
        }
        Ok(())
    }

    async fn close(&mut self, session: SessionId) -> Result<(), TestCaseError> {
        let ack = self
            .k()
            .svc
            .close(Principal::Harness, session, None, self.at())
            .await;
        if let Some(ack) = answered(ack)?
            && ack.audit_seq.is_some()
        {
            self.answers.push(Answer::Closed {
                session,
                cascade: ack.cascade,
            });
        }
        Ok(())
    }

    async fn wait(&mut self, minutes: u16) -> Result<(), TestCaseError> {
        self.boot.at += TimeDelta::minutes(i64::from(minutes));
        let report = self.k().svc.maintain(self.at()).await.map_err(fail)?;
        if !report.failed.is_empty() {
            return Err(fail(format!("maintain failed: {:?}", report.failed)));
        }
        for session in report.expired.into_iter().chain(report.idle_closed) {
            self.answers.push(Answer::Closed {
                session,
                cascade: vec![],
            });
        }
        Ok(())
    }

    async fn step(&mut self, op: &Op) -> Result<(), TestCaseError> {
        let session = |i: &Index| (!self.sessions.is_empty()).then(|| *i.get(&self.sessions));
        let made = |i: &Index| (!self.calls.is_empty()).then(|| i.index(self.calls.len()));
        match op {
            Op::Create {
                parent,
                ask_mutating,
                web,
            } => {
                let parent = parent.as_ref().and_then(session);
                self.create_web(parent, *ask_mutating, *web).await?;
            }
            Op::Call { session: i, act } => {
                if let Some(id) = session(i) {
                    self.send(id, call_request(CallId::new(), *act)).await?;
                }
            }
            Op::Replay(i) => {
                if let Some(m) = made(i) {
                    self.again(m, false).await?;
                }
            }
            Op::Approve(i) => {
                if let Some(m) = self.asked(*i) {
                    self.again(m, true).await?;
                }
            }
            Op::Outcome(i) => {
                if let Some(m) = made(i) {
                    self.outcome(m).await?;
                }
            }
            Op::Taint(i) => {
                if let Some(id) = session(i) {
                    self.taint(id).await?;
                }
            }
            Op::Model { session: i, tokens } => {
                if let Some(id) = session(i) {
                    self.model(id, *tokens).await?;
                }
            }
            Op::Close(i) => {
                if let Some(id) = session(i) {
                    self.close(id).await?;
                }
            }
            Op::Wait(minutes) => self.wait(*minutes).await?,
            Op::Generation => {
                self.boot.generation += 1;
                self.k().ctx.activate(self.boot.generation);
            }
            Op::Posture(cpu) => {
                self.cpu = Some(u64::from(*cpu) * 100);
                self.k().ctx.set_cpu_limit(u64::from(*cpu) * 100);
            }
            Op::Restart => self.restart().await?,
        }
        Ok(())
    }

    /// A session's log: in `open/` while it is open, else in `closed/`.
    fn log_of(&self, id: SessionId) -> PathBuf {
        let open = self.k().dirs.open_dir(id).join("events.jsonl");
        if open.exists() {
            open
        } else {
            self.k().dirs.closed_dir(id).join("events.jsonl")
        }
    }
}

// ---------------------------------------------------------------------
// P1

/// The fold agrees with a plain reading of the records it folds: the last
/// seq and envelope, the calls counted and charged, each call's last
/// decision and whether its outcome came after it, the taint sources, the
/// close, and the confirmations (a re-issue keeps a grant's, and a rule's
/// only if it names the rule).
fn agrees_with_records(lines: &[SessionLine], state: &SessionState) -> Result<(), TestCaseError> {
    let mut envelope = None;
    let mut calls = 0;
    let mut usage = Usage::default();
    let mut grant_usage: BTreeMap<CapabilityId, Usage> = BTreeMap::new();
    let mut decisions: BTreeMap<CallId, (Decision, bool)> = BTreeMap::new();
    let mut taint = BTreeSet::new();
    let mut closed = None;
    let mut confirmed = BTreeSet::new();
    for line in lines {
        match &line.rec {
            SessionRec::Opened(o) => {
                envelope = Some(o.envelope.id);
                taint.extend(o.inherited_taint.iter().map(|s| s.reference.clone()));
            }
            SessionRec::Call(c) => {
                calls += 1;
                for charge in &c.charges {
                    let slot = match charge.grant {
                        None => &mut usage,
                        Some(g) => grant_usage.entry(g).or_default(),
                    };
                    *slot = slot.saturating_add(&charge.usage);
                }
                confirmed.extend(c.newly_confirmed.iter().cloned());
                decisions.insert(c.decision.call, (c.decision.clone(), false));
            }
            SessionRec::Outcome(o) => {
                if let Some(d) = decisions.get_mut(&o.call) {
                    d.1 = true;
                }
            }
            SessionRec::Tainted(t) => taint.extend(t.sources.iter().map(|s| s.reference.clone())),
            SessionRec::Resigned(r) => {
                prop_assert!(r.usage_carry.is_empty(), "this kernel keeps grant IDs");
                envelope = Some(r.envelope.id);
                confirmed.retain(|k: &andromeda_policy::ConfirmKey| match &k.origin {
                    ConfirmOrigin::Grant(_) => true,
                    ConfirmOrigin::Rule(id) => r.kept_rules.contains(id),
                });
            }
            SessionRec::Closed(c) => closed = Some(c.reason),
            SessionRec::Executed(_) => {}
        }
    }
    prop_assert_eq!(state.seq, lines.last().map_or(0, |l| l.seq));
    prop_assert_eq!(Some(state.envelope.id), envelope);
    prop_assert_eq!(state.calls_total, calls);
    prop_assert_eq!(&state.usage, &usage);
    prop_assert_eq!(&state.grant_usage, &grant_usage);
    prop_assert_eq!(&state.confirmed, &confirmed);
    prop_assert_eq!(state.closed.as_ref().map(|c| c.reason), closed);
    let sources: BTreeSet<String> = state
        .taint
        .sources()
        .iter()
        .map(|s| s.reference.clone())
        .collect();
    prop_assert_eq!(sources, taint);
    prop_assert_eq!(state.recent.len(), decisions.len());
    for (call, (decision, outcome)) in &decisions {
        let entry = state.recent.get(*call);
        prop_assert_eq!(entry.map(|e| &e.decision), Some(decision));
        prop_assert_eq!(entry.is_some_and(|e| e.outcome.is_some()), *outcome);
    }
    Ok(())
}

/// What the service holds for `id`: its state in memory, or (evicted, or
/// not used since the start) what loading it gives; for a closed session,
/// what reading `closed/` gives.
async fn held(k: &Kernel, id: SessionId) -> Result<SessionState, TestCaseError> {
    if let Some(state) = k.svc.state_in_memory(id).await {
        return Ok(state);
    }
    if k.svc.is_open(id) {
        return k.dirs.load(id).map(|l| l.state).map_err(fail);
    }
    k.dirs.load_closed(id).map_err(fail)
}

/// The log of `id` has a record that `matches`.
fn logged(w: &World, id: SessionId, matches: impl Fn(&SessionRec) -> bool) -> bool {
    session_lines(&w.log_of(id)).iter().any(|l| matches(&l.rec))
}

/// Every answer is in the logs: an allowed or asked call's decision as it
/// was answered, a taint with its source (in the ancestors it went to as
/// well), a close (and each session it cascaded to), a recorded outcome.
fn answers_logged(w: &World) -> Result<(), TestCaseError> {
    for answer in &w.answers {
        let found = match answer {
            Answer::Decision(id, d) if d.effect != Effect::Deny => {
                logged(w, *id, |r| matches!(r, SessionRec::Call(c) if c.decision == *d))
            }
            Answer::Decision(..) => true,
            Answer::Tainted {
                session,
                reference,
                propagated,
            } => std::iter::once(session).chain(propagated).all(|id| {
                logged(w, *id, |r| {
                    matches!(r, SessionRec::Tainted(t) if t.sources.iter().any(|s| s.reference == *reference))
                })
            }),
            Answer::Closed { session, cascade } => std::iter::once(session)
                .chain(cascade)
                .all(|id| logged(w, *id, |r| matches!(r, SessionRec::Closed(_)))),
            Answer::Outcome(id, call) => {
                logged(w, *id, |r| matches!(r, SessionRec::Outcome(o) if o.call == *call))
            }
        };
        prop_assert!(found, "not in the logs: {answer:?}");
    }
    Ok(())
}

async fn p1_holds(w: &World) -> Result<(), TestCaseError> {
    let k = w.k();
    for id in &w.sessions {
        prop_assert!(!k.dirs.is_corrupt(*id), "{id} is corrupt");
        let lines = session_lines(&w.log_of(*id));
        let folded = fold(&lines).map_err(fail)?;
        agrees_with_records(&lines, &folded)?;
        let held = held(k, *id).await?;
        prop_assert_eq!(&held, &folded, "{} holds another state than its log", id);
        prop_assert_eq!(k.svc.is_open(*id), folded.closed.is_none());
    }
    answers_logged(w)
}

#[test]
fn p1_the_fold_of_every_log_is_the_state_in_memory() {
    check(64, ops(24), |ops| {
        block_on(async {
            let mut w = World::new(Boot::default()).await;
            for op in &ops {
                w.step(op).await?;
                p1_holds(&w).await?;
            }
            w.stop().await;
            Ok(())
        })
    });
}

// ---------------------------------------------------------------------
// P2 and P3 on the chained log that audit segments, session logs and the
// ledger share.

fn note(seq: u64, prev: &str, text: &str) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"v":1,"seq":seq,"ts":"2026-12-03T00:00:00Z","prev":prev,
        "rec":{"type":"note","text":text}}),
    )
    .unwrap()
}

fn append_note(log: &mut ChainedLog, text: &str) -> u64 {
    let (seq, prev) = log.next();
    let line = note(seq, prev, text);
    log.append(&line).unwrap().offset
}

/// A chained log of one record per text: its bytes and each record's end.
fn chained(path: &Path, texts: &[String]) -> (Vec<u8>, Vec<u64>) {
    let mut log = ChainedLog::create(path, &ChainStart::genesis(), any_record).unwrap();
    let ends = texts.iter().map(|t| append_note(&mut log, t)).collect();
    log.sync().unwrap();
    (fs::read(path).unwrap(), ends)
}

fn texts(min: usize) -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(".{0,48}", min..12)
}

/// What a crash leaves after the cut (T03 §6, power loss): nothing, zeros,
/// or the start of a record that was being written, maybe zeros after it.
#[derive(Debug, Clone)]
enum Tail {
    Nothing,
    Zeros(usize),
    Torn {
        text: String,
        len: Index,
        zeros: usize,
    },
}

fn tail() -> impl Strategy<Value = Tail> {
    prop_oneof![
        Just(Tail::Nothing),
        (1..4096_usize).prop_map(Tail::Zeros),
        (".{0,48}", any::<Index>(), 0..512_usize).prop_map(|(text, len, zeros)| Tail::Torn {
            text,
            len,
            zeros
        }),
    ]
}

impl Tail {
    fn bytes(&self, seq: u64) -> Vec<u8> {
        match self {
            Self::Nothing => vec![],
            Self::Zeros(n) => vec![0; *n],
            Self::Torn { text, len, zeros } => {
                let record = note(seq, &"0".repeat(64), text);
                // A strict prefix of a record, without its line feed.
                let mut torn = record[..len.index(record.len())].to_vec();
                torn.extend(vec![0; *zeros]);
                torn
            }
        }
    }
}

#[test]
fn p2_a_chained_log_cut_anywhere_reopens_to_its_prefix() {
    check(
        256,
        (texts(1), any::<Index>(), tail()),
        |(texts, cut, tail)| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("log.jsonl");
            let (bytes, ends) = chained(&path, &texts);
            let cut = cut.index(bytes.len() + 1);
            let kept = ends.iter().filter(|end| **end <= cut as u64).count();
            let good = kept.checked_sub(1).map_or(0, |i| ends[i]);
            let mut cut_file = bytes[..cut].to_vec();
            cut_file.extend(tail.bytes(kept as u64 + 1));
            fs::write(&path, &cut_file).unwrap();
            let (mut log, _) = ChainedLog::open(&path, &ChainStart::genesis(), any_record)
                .map_err(|e| fail(format!("cut at {cut}: {e}")))?;
            prop_assert_eq!(log.head().seq, kept as u64);
            prop_assert_eq!(log.head().offset, good);
            // Exactly the records before the cut, the rest cut away.
            prop_assert_eq!(fs::read(&path).unwrap(), bytes[..good as usize].to_vec());
            append_note(&mut log, "after the crash");
            log.sync().unwrap();
            drop(log);
            let (log, recovery) = ChainedLog::open(&path, &ChainStart::genesis(), any_record)
                .map_err(|e| fail(format!("after the repair: {e}")))?;
            prop_assert_eq!(log.head().seq, kept as u64 + 1);
            prop_assert_eq!(recovery, Recovery::Clean);
            Ok(())
        },
    );
}

/// One byte of a record changed: any byte to any other value, or (subtle)
/// one hex digit to another, which keeps IDs, digests and numbers readable
/// so the line still parses as a record and only the chain can tell.
#[derive(Debug, Clone)]
struct Change {
    record: Index,
    byte: Index,
    subtle: bool,
    delta: u8,
}

fn change() -> impl Strategy<Value = Change> {
    (any::<Index>(), any::<Index>(), any::<bool>(), 1..=255_u8).prop_map(
        |(record, byte, subtle, delta)| Change {
            record,
            byte,
            subtle,
            delta,
        },
    )
}

const HEX: &[u8] = b"0123456789abcdef";

impl Change {
    /// `bytes` with one byte of a record other than the last changed (its
    /// line feed included), and where.
    fn apply(&self, bytes: &[u8], ends: &[u64]) -> (Vec<u8>, usize) {
        let r = self.record.index(ends.len() - 1);
        let start = r.checked_sub(1).map_or(0, |i| ends[i]) as usize;
        let record = start..ends[r] as usize;
        let hex: Vec<usize> = record
            .clone()
            .filter(|i| HEX.contains(&bytes[*i]))
            .collect();
        let mut copy = bytes.to_vec();
        let at = if self.subtle && !hex.is_empty() {
            let at = *self.byte.get(&hex);
            let digit = HEX.iter().position(|h| *h == bytes[at]).unwrap();
            copy[at] = HEX[(digit + 1 + usize::from(self.delta) % 15) % 16];
            at
        } else {
            let at = record.start + self.byte.index(record.len());
            copy[at] = copy[at].wrapping_add(self.delta);
            at
        };
        (copy, at)
    }
}

#[test]
fn p3_a_changed_byte_in_a_chained_log_is_detected() {
    check(256, (texts(2), change()), |(texts, change)| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        let (bytes, ends) = chained(&path, &texts);
        let (copy, at) = change.apply(&bytes, &ends);
        fs::write(&path, &copy).unwrap();
        let verified = andromeda_runtime::chain::verify(&path, &ChainStart::genesis(), any_record);
        prop_assert!(
            matches!(verified, Err(ChainError::Broken { .. })),
            "byte {} changed: {:?}",
            at,
            verified
        );
        let opened = ChainedLog::open(&path, &ChainStart::genesis(), any_record);
        prop_assert!(
            matches!(opened, Err(ChainError::Broken { .. })),
            "byte {}",
            at
        );
        prop_assert_eq!(fs::read(&path).unwrap(), copy, "never repaired");
        Ok(())
    });
}

// ---------------------------------------------------------------------
// P2 and P3 on a kernel's own logs.

/// Each whole line's end in a file.
fn line_ends(bytes: &[u8]) -> Vec<u64> {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .map(|(i, _)| i as u64 + 1)
        .collect()
}

/// The open sessions' logs after a stop.
fn open_logs(w: &World) -> Vec<(SessionId, PathBuf)> {
    w.sessions
        .iter()
        .map(|id| (*id, w.paths_dirs().open_dir(*id).join("events.jsonl")))
        .filter(|(_, p)| p.exists())
        .collect()
}

impl World {
    /// The session directories, with or without a running kernel.
    fn paths_dirs(&self) -> andromeda_runtime::sessions::SessionDirs {
        andromeda_runtime::sessions::SessionDirs::new(&self.paths)
    }
}

async fn no_violations(k: &Kernel) -> Result<(), TestCaseError> {
    let found = invariants::violations(k, &Expect::new(&[CURRENT_VOLUME_VERSION])).await;
    prop_assert!(found.is_empty(), "{}", found.join("\n"));
    Ok(())
}

#[test]
fn p2_a_session_log_cut_anywhere_restarts_to_a_prefix() {
    check(
        48,
        (ops(12), any::<Index>(), any::<Index>()),
        |(ops, which, cut)| {
            block_on(async {
                let mut w = World::new(Boot::default()).await;
                for op in &ops {
                    w.step(op).await?;
                }
                w.stop().await;
                let logs = open_logs(&w);
                if logs.is_empty() {
                    return Ok(());
                }
                let (id, path) = which.get(&logs).clone();
                let bytes = fs::read(&path).unwrap();
                let lines = session_lines(&path);
                let ends = line_ends(&bytes);
                // A crash leaves a parent's `opened` record: it was synced
                // before any child was created.
                let from = if w.parents.contains(&id) { ends[0] } else { 0 } as usize;
                let at = from + cut.index(bytes.len() - from + 1);
                fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(at as u64)
                    .unwrap();
                let kept = ends.iter().filter(|end| **end <= at as u64).count();
                w.start().await?;
                if kept == 0 {
                    prop_assert!(!w.k().svc.is_open(id), "a log cut to nothing is gone");
                    no_violations(w.k()).await?;
                    w.stop().await;
                    return Ok(());
                }
                prop_assert!(w.k().svc.is_open(id));
                w.k()
                    .svc
                    .get(Principal::Operator, id, 0)
                    .await
                    .map_err(fail)?;
                let loaded = held(w.k(), id).await?;
                prop_assert_eq!(&loaded, &fold(&lines[..kept]).map_err(fail)?);
                // The log takes records again, after exactly that prefix.
                w.send(id, run_tests(CallId::new())).await?;
                w.restart().await?;
                let after = session_lines(&path);
                prop_assert!(after.len() > kept);
                prop_assert_eq!(&after[..kept], &lines[..kept]);
                w.k()
                    .svc
                    .get(Principal::Operator, id, 0)
                    .await
                    .map_err(fail)?;
                prop_assert_eq!(held(w.k(), id).await?, fold(&after).map_err(fail)?);
                no_violations(w.k()).await?;
                w.stop().await;
                Ok(())
            })
        },
    );
}

#[derive(Debug, Clone, Copy)]
enum KernelLog {
    Audit,
    Ledger,
    /// An open session's log: the start walks it from genesis.
    Session,
    /// A closed session's log: the start walks it from its close
    /// checkpoint (T03 §4.9.1), a read walks it from genesis and sets it
    /// aside if it fails.
    Closed,
}

fn jsonl_in(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|d| d.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    files.retain(|p| p.extension().is_some_and(|e| e == "jsonl"));
    files.sort();
    files
}

/// The logs of one kind a stopped workload left, with their sessions.
fn kernel_logs(w: &World, target: KernelLog) -> Vec<(Option<SessionId>, PathBuf)> {
    match target {
        KernelLog::Audit => andromeda_runtime::audit::list_segments(&w.paths.audit_dir())
            .unwrap()
            .into_iter()
            .map(|(_, p)| (None, p))
            .collect(),
        KernelLog::Ledger => jsonl_in(&w.paths.usage_dir().join("ledger"))
            .into_iter()
            .map(|p| (None, p))
            .collect(),
        KernelLog::Session => open_logs(w)
            .into_iter()
            .map(|(id, p)| (Some(id), p))
            .collect(),
        KernelLog::Closed => w
            .sessions
            .iter()
            .map(|id| {
                (
                    Some(*id),
                    w.paths_dirs().closed_dir(*id).join("events.jsonl"),
                )
            })
            .filter(|(_, p)| p.exists())
            .collect(),
    }
}

#[test]
fn p3_a_changed_byte_in_a_kernel_log_is_detected() {
    let target = prop_oneof![
        1 => Just(KernelLog::Audit),
        1 => Just(KernelLog::Ledger),
        2 => Just(KernelLog::Session),
        2 => Just(KernelLog::Closed),
    ];
    let strategy = (ops(12), target, any::<Index>(), change());
    check(48, strategy, |(ops, target, which, change)| {
        block_on(async {
            let mut w = World::new(Boot::default()).await;
            for op in &ops {
                w.step(op).await?;
            }
            if matches!(target, KernelLog::Closed) {
                w.close(w.sessions[0]).await?;
            }
            // As at any start, every open session gets a checkpoint at
            // its log's head: the walk at the next start must not trust it.
            w.restart().await?;
            w.stop().await;
            let audit_dir = w.paths.audit_dir();
            let ledger_dir = w.paths.usage_dir().join("ledger");
            let candidates = kernel_logs(&w, target);
            let candidates: Vec<_> = candidates
                .into_iter()
                .filter(|(_, p)| file_lines(p).len() >= 2)
                .collect();
            if candidates.is_empty() {
                return Ok(());
            }
            let (id, path) = which.get(&candidates).clone();
            let bytes = fs::read(&path).unwrap();
            let (copy, at) = change.apply(&bytes, &line_ends(&bytes));
            fs::write(&path, copy).unwrap();
            let what = format!("byte {at} of {}", path.display());
            match (target, id) {
                (KernelLog::Audit, _) => {
                    prop_assert!(
                        andromeda_runtime::verify_all(&audit_dir).is_err(),
                        "{}",
                        what
                    );
                }
                (KernelLog::Ledger, _) => {
                    let opened = andromeda_runtime::open_ledger(&ledger_dir, w.at());
                    prop_assert!(opened.is_err(), "{}", what);
                }
                (KernelLog::Session, Some(id)) => {
                    w.start().await?;
                    let view = w
                        .k()
                        .svc
                        .get(Principal::Operator, id, 0)
                        .await
                        .map_err(fail)?;
                    prop_assert!(matches!(view, SessionView::Corrupt { .. }), "{}", what);
                    prop_assert!(!w.k().svc.is_open(id), "{}", what);
                    w.stop().await;
                }
                // Set aside at the start (a record after the close
                // checkpoint), or by the read that finds it; either way
                // every read answers `Corrupt`.
                (KernelLog::Closed, Some(id)) => {
                    w.start().await?;
                    for _ in 0..2 {
                        let view = w.k().svc.get(Principal::Operator, id, 0).await;
                        prop_assert!(
                            matches!(view, Ok(SessionView::Corrupt { .. })),
                            "{}: {:?}",
                            what,
                            view
                        );
                    }
                    prop_assert!(w.k().dirs.is_corrupt(id), "{}", what);
                    w.stop().await;
                }
                (KernelLog::Session | KernelLog::Closed, None) => unreachable!(),
            }
            Ok(())
        })
    });
}

// ---------------------------------------------------------------------
// P4

/// The viewer's whitelist of T03 §4.4.4 (written here from the table, not
/// taken from the code under test): default deny.
fn whitelist(kind: &str) -> &'static [&'static str] {
    let family = kind.split('.').next().unwrap_or_default();
    match (kind, family) {
        ("call.authorized", _) => &["effect", "risk", "reason_codes", "tool"],
        ("call.outcome", _) => &["status", "duration_ms"],
        ("model.request", _) => &["provider", "model", "status", "tokens_in", "tokens_out"],
        ("session.index_rebuilt", _) => &["count", "reason", "blocks"],
        // The code, the ring, the taint and the count; never the paths,
        // the session or the proposer.
        ("change.refused", _) => &["code", "ring", "tainted", "paths_count"],
        // Which generation, and whether it is now pinned; nothing else.
        ("generation.pinned", _) => &["generation", "pinned"],
        // The family's keys, the update's source and overlay, and the
        // conflict counts; never `conflict_paths` or `overlay_dropped`.
        ("generation.activated", _) => &[
            "kind",
            "decision",
            "generation",
            "ring",
            "direction",
            "source",
            "overlay",
            "conflicts",
            "conflicts_unlisted",
            "conflicts_exact",
            "rederived",
        ],
        (_, "session") => &["origin", "mode", "reason"],
        (_, "exec") => &["exit_code", "duration_ms", "profile"],
        (_, "approval" | "change" | "generation") => {
            &["kind", "decision", "generation", "ring", "direction"]
        }
        (_, "secret") => &["name"],
        _ => &[],
    }
}

/// Keys a record's `data` may hold: every whitelisted key, and keys that
/// differ from one by a little or that no viewer may see.
const KEYS: &[&str] = &[
    "effect",
    "risk",
    "reason_codes",
    "tool",
    "status",
    "duration_ms",
    "provider",
    "model",
    "tokens_in",
    "tokens_out",
    "origin",
    "mode",
    "reason",
    "count",
    "blocks",
    "exit_code",
    "profile",
    "kind",
    "decision",
    "generation",
    "ring",
    "direction",
    "source",
    "overlay",
    "conflicts",
    "conflicts_unlisted",
    "conflicts_exact",
    "conflict_paths",
    "overlay_dropped",
    "previous",
    "rederived",
    "pinned",
    "pinned ",
    "name",
    "code",
    "tainted",
    "paths_count",
    "paths_count ",
    "paths",
    "proposer",
    "session",
    "uid",
    "peer_pid",
    "summary",
    "prev",
    "redacted",
    "data",
    "command",
    "args",
    "path",
    "content",
    "client_ref",
    "reasons",
    "effects",
    "Effect",
    "tool_input",
    "reason_detail",
    "status_text",
    "model_id",
    "names",
    "secret",
    "value",
    "kind ",
    "",
    "env",
];

fn key() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => proptest::sample::select(KEYS).prop_map(str::to_owned),
        1 => ".{0,12}",
    ]
}

fn json_value() -> impl Strategy<Value = serde_json::Value> {
    use serde_json::Value;
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        ".{0,16}".prop_map(Value::from),
    ];
    leaf.prop_recursive(2, 16, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
            proptest::collection::btree_map(key(), inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// Every key of [`KEYS`] at once, each with a plain value: a record that
/// meets all of its kind's keys and hidden ones together. The seed is
/// fixed, so a key drawn one at a time may never meet a given kind.
fn every_key() -> impl Strategy<Value = serde_json::Value> {
    use serde_json::Value;
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        ".{0,16}".prop_map(Value::from),
    ];
    proptest::collection::vec(leaf, KEYS.len()).prop_map(|values| {
        Value::Object(KEYS.iter().map(|k| (*k).to_owned()).zip(values).collect())
    })
}

/// Any JSON, mostly an object.
fn data() -> impl Strategy<Value = serde_json::Value> {
    prop_oneof![
        6 => proptest::collection::btree_map(key(), json_value(), 0..10)
            .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        1 => json_value(),
    ]
}

#[derive(Debug, Clone)]
struct Event {
    kind: &'static str,
    principal: Principal,
    session: bool,
    summary: String,
    data: serde_json::Value,
}

fn event() -> impl Strategy<Value = Event> {
    let principal = proptest::sample::select(vec![
        Principal::Kernel,
        Principal::Harness,
        Principal::Operator,
        Principal::Host,
        Principal::Tool,
    ]);
    // Every kind, and more often the ones with their own keys, so that
    // each of their arms meets its keys and its hidden ones.
    let kind = prop_oneof![
        4 => proptest::sample::select(andromeda_runtime::audit::EVENT_KINDS),
        1 => proptest::sample::select(OWN_KEYS),
    ];
    let data = prop_oneof![6 => data(), 1 => every_key()];
    (kind, principal, any::<bool>(), ".{0,64}", data).prop_map(
        |(kind, principal, session, summary, data)| Event {
            kind,
            principal,
            session,
            summary,
            data,
        },
    )
}

/// The kinds with keys of their own in [`whitelist`].
const OWN_KEYS: &[&str] = &[
    "call.authorized",
    "call.outcome",
    "model.request",
    "session.index_rebuilt",
    "generation.activated",
    "change.refused",
    "generation.pinned",
];

/// What a record shows a viewer at most.
const VIEWER_FIELDS: &[&str] = &[
    "v",
    "seq",
    "ts",
    "kind",
    "principal",
    "session",
    "call",
    "change",
    "generation",
    "summary",
    "data",
    "redacted",
];

fn shown_to_viewer(record: &serde_json::Value, sent: &Event) -> Result<(), TestCaseError> {
    let obj = record
        .as_object()
        .ok_or_else(|| fail("a record is not an object"))?;
    prop_assert_eq!(&obj["kind"], &json!(sent.kind));
    prop_assert!(
        obj["summary"].is_null(),
        "summary shown: {:?}",
        obj["summary"]
    );
    prop_assert_eq!(&obj["redacted"], &json!(true));
    for field in obj.keys() {
        prop_assert!(VIEWER_FIELDS.contains(&field.as_str()), "{} shown", field);
    }
    let data = obj["data"]
        .as_object()
        .ok_or_else(|| fail("data is not an object"))?;
    let allowed = whitelist(sent.kind);
    for (key, value) in data {
        prop_assert!(
            allowed.contains(&key.as_str()),
            "{}: data key {:?} shown",
            sent.kind,
            key
        );
        prop_assert_eq!(Some(value), sent.data.get(key));
    }
    // And nothing whitelisted is hidden.
    for key in allowed {
        prop_assert_eq!(data.get(*key), sent.data.get(*key));
    }
    Ok(())
}

#[test]
fn p4_a_viewer_sees_only_whitelisted_keys_and_no_summary() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let k = rt
        .block_on(Kernel::start(
            &paths(&dir.path().join("home")),
            &Boot::default(),
        ))
        .unwrap();
    let session = SessionId::new();
    check(256, proptest::collection::vec(event(), 1..8), |events| {
        rt.block_on(async {
            let mut first = None;
            for e in &events {
                let mut event =
                    andromeda_runtime::AuditEvent::new(e.kind, e.principal, e.summary.clone());
                event.session = e.session.then_some(session);
                event.data = e.data.clone();
                let seq = k
                    .audit
                    .append(event, andromeda_runtime::Durability::Batched, now())
                    .await
                    .map_err(fail)?;
                first.get_or_insert(seq);
            }
            k.writer.flush().await.map_err(fail)?;
            let after = first.unwrap() - 1;
            let page = andromeda_runtime::audit_wire::query(
                Principal::Viewer,
                &format!("after_seq={after}&limit=100"),
                &k.audit,
                None,
            )
            .await
            .map_err(|e| fail(format!("{e:?}")))?;
            let records = page["records"].as_array().cloned().unwrap_or_default();
            prop_assert_eq!(records.len(), events.len());
            for (record, sent) in records.iter().zip(&events) {
                shown_to_viewer(record, sent)?;
            }
            Ok(())
        })
    });
    rt.block_on(k.stop());
}

// ---------------------------------------------------------------------
// P5

#[derive(Debug, Clone)]
enum Again {
    New(Act),
    Replay(Index),
    /// An asked call approved, then sent again.
    Approve(Index),
    /// Idle long enough to leave memory (checkpoint, log released).
    Evict,
    Restart,
    Generation,
}

fn again() -> impl Strategy<Value = Again> {
    prop_oneof![
        4 => act().prop_map(Again::New),
        5 => any::<Index>().prop_map(Again::Replay),
        2 => any::<Index>().prop_map(Again::Approve),
        1 => Just(Again::Evict),
        1 => Just(Again::Restart),
        1 => Just(Again::Generation),
    ]
}

/// What a call record charged: to the session, and by grant.
fn charges_of(lines: &[SessionLine], d: &Decision) -> (Usage, BTreeMap<CapabilityId, Usage>) {
    let mut session = Usage::default();
    let mut grants: BTreeMap<CapabilityId, Usage> = BTreeMap::new();
    for line in lines {
        if let SessionRec::Call(c) = &line.rec
            && c.decision == *d
        {
            for charge in &c.charges {
                let slot = match charge.grant {
                    None => &mut session,
                    Some(g) => grants.entry(g).or_default(),
                };
                *slot = slot.saturating_add(&charge.usage);
            }
        }
    }
    (session, grants)
}

fn added(
    before: &BTreeMap<CapabilityId, Usage>,
    more: &BTreeMap<CapabilityId, Usage>,
) -> BTreeMap<CapabilityId, Usage> {
    let mut sum = before.clone();
    for (g, u) in more {
        let slot = sum.entry(*g).or_default();
        *slot = slot.saturating_add(u);
    }
    sum
}

/// The heads of the audit log and the ledger.
async fn shared_heads(
    k: &Kernel,
) -> Result<Vec<Option<andromeda_runtime::ChainHead>>, TestCaseError> {
    let heads = k.writer.heads().await.map_err(fail)?;
    Ok([AUDIT_LOG, LEDGER_LOG]
        .iter()
        .map(|log| heads.get(&LogId::new(*log)).cloned())
        .collect())
}

/// A call sent again: an allowed one gets its decision back with nothing
/// written or charged; any other is decided again and charged only if it
/// is allowed now, by exactly what its record charges.
async fn replayed(w: &mut World, made: usize, approve: bool) -> Result<(), TestCaseError> {
    let id = w.calls[made].session;
    let prior = w.calls[made].last.clone();
    let log = w.log_of(id);
    let heads = shared_heads(w.k()).await?;
    let before = held(w.k(), id).await?;
    let lines_before = session_lines(&log).len();
    let decided = w.again(made, approve).await?;
    let after = held(w.k(), id).await?;
    if prior.effect == Effect::Allow {
        prop_assert_eq!(
            decided.as_ref(),
            Some(&prior),
            "an allowed call replays its decision"
        );
        prop_assert_eq!(&after, &before, "a replay changes nothing");
        prop_assert_eq!(
            session_lines(&log).len(),
            lines_before,
            "a replay writes nothing"
        );
        prop_assert_eq!(
            shared_heads(w.k()).await?,
            heads,
            "the audit and the ledger did not move"
        );
        return Ok(());
    }
    let d = decided.ok_or_else(|| fail("a call sent again was refused as a request"))?;
    let (session, grants) = if d.effect == Effect::Allow {
        charges_of(&session_lines(&log), &d)
    } else {
        (Usage::default(), BTreeMap::new())
    };
    prop_assert_eq!(&after.usage, &before.usage.saturating_add(&session));
    prop_assert_eq!(&after.grant_usage, &added(&before.grant_usage, &grants));
    Ok(())
}

/// Every call is charged once: one allowed record at most, and the
/// session's usage is the sum of what those records charge.
fn charged_once(lines: &[SessionLine], state: &SessionState) -> Result<(), TestCaseError> {
    let mut allowed: BTreeMap<CallId, usize> = BTreeMap::new();
    let mut usage = Usage::default();
    for line in lines {
        if let SessionRec::Call(c) = &line.rec {
            if c.decision.effect == Effect::Allow {
                *allowed.entry(c.decision.call).or_default() += 1;
            } else {
                prop_assert!(c.charges.is_empty(), "a call not allowed was charged");
            }
            for charge in c.charges.iter().filter(|c| c.grant.is_none()) {
                usage = usage.saturating_add(&charge.usage);
            }
        }
    }
    prop_assert!(
        allowed.values().all(|n| *n == 1),
        "allowed twice: {:?}",
        allowed
    );
    prop_assert_eq!(&state.usage, &usage);
    Ok(())
}

#[test]
fn p5_a_replayed_call_gets_its_decision_and_is_charged_once() {
    let strategy = (any::<bool>(), proptest::collection::vec(again(), 1..20));
    check(64, strategy, |(ask_mutating, steps)| {
        block_on(async {
            let mut w = World::new(Boot::default()).await;
            w.create(None, ask_mutating).await?;
            let root = w.sessions[0];
            for step in &steps {
                match step {
                    Again::New(act) => {
                        w.send(root, call_request(CallId::new(), *act)).await?;
                    }
                    Again::Replay(i) if !w.calls.is_empty() => {
                        let made = i.index(w.calls.len());
                        replayed(&mut w, made, false).await?;
                    }
                    Again::Approve(i) => {
                        if let Some(made) = w.asked(*i) {
                            replayed(&mut w, made, true).await?;
                        }
                    }
                    Again::Replay(_) => {}
                    Again::Evict => w.wait(11).await?,
                    Again::Restart => w.restart().await?,
                    Again::Generation => w.step(&Op::Generation).await?,
                }
            }
            let lines = session_lines(&w.log_of(root));
            charged_once(&lines, &held(w.k(), root).await?)?;
            w.stop().await;
            Ok(())
        })
    });
}

// ---------------------------------------------------------------------
// P6

#[derive(Debug, Clone)]
enum Use {
    /// A model request on one of two sessions: its bound, and the share of
    /// it (percent, in each dimension) it really uses: past 100, more than
    /// it reserved (#363 review).
    Reserve {
        second: bool,
        tokens_in: u32,
        tokens_out: u32,
        used: u8,
    },
    /// An open reservation settled at its real usage.
    Settle(Index),
    /// Killed: nothing settled, nothing flushed; with a cut, power is lost
    /// too and the ledger loses some of what was not synced.
    Crash(Option<Index>),
    Wait(u16),
}

fn usage_step() -> impl Strategy<Value = Use> {
    prop_oneof![
        4 => (any::<bool>(), 0..100_000_u32, 1..10_000_u32, 0..=150_u8).prop_map(
            |(second, tokens_in, tokens_out, used)| Use::Reserve { second, tokens_in, tokens_out, used }
        ),
        3 => any::<Index>().prop_map(Use::Settle),
        1 => proptest::option::of(any::<Index>()).prop_map(Use::Crash),
        1 => (1..30_u16).prop_map(Use::Wait),
    ]
}

fn share(n: u64, percent: u8) -> u64 {
    n * u64::from(percent) / 100
}

/// The ledger's current day file.
fn ledger_file(paths: &Paths) -> PathBuf {
    jsonl_in(&paths.usage_dir().join("ledger")).pop().unwrap()
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).unwrap().len()
}

struct Ledger {
    w: World,
    /// Open reservations: the ticket, its session, its real usage, its
    /// bound, and its entry in `real`.
    open: Vec<(
        andromeda_runtime::UsageTicket,
        SessionId,
        Usage,
        Usage,
        usize,
    )>,
    /// What the ledger must cover, by request: its real usage, except for a
    /// request that used more than its bound and was not settled before a
    /// crash: the ledger never learned more than the bound (U2), so that.
    /// And the most the ledger may count, by session: each request's bound,
    /// or its real usage where that is more.
    real: Vec<(SessionId, Usage)>,
    bound: BTreeMap<SessionId, Usage>,
    /// The ledger is synced up to here: each reservation is synced, and so
    /// is a settlement past its bound.
    synced: u64,
}

impl Ledger {
    async fn reserve(
        &mut self,
        session: SessionId,
        bound: Usage,
        real: Usage,
    ) -> Result<(), TestCaseError> {
        let what = andromeda_runtime::Reservation {
            session: Some(session),
            grant: None,
            principal: Principal::Kernel,
            source: andromeda_runtime::Source::Model,
            origin: Some("interactive".into()),
            provider: Some("local".parse().unwrap()),
            model: Some("small".into()),
            usage: bound.clone(),
            unpriced: false,
        };
        let ticket = self
            .w
            .k()
            .usage
            .reserve(what, self.w.at())
            .await
            .map_err(fail)?;
        self.synced = file_len(&ledger_file(&self.w.paths));
        let most = if invariants::covers(&bound, &real) {
            bound.clone()
        } else {
            real.clone()
        };
        let slot = self.bound.entry(session).or_default();
        *slot = slot.saturating_add(&most);
        self.real.push((session, real.clone()));
        self.open
            .push((ticket, session, real, bound, self.real.len() - 1));
        Ok(())
    }

    /// Kill the kernel, maybe lose the unsynced tail, start again and
    /// check the ledger.
    async fn crash(&mut self, cut: Option<&Index>) -> Result<(), TestCaseError> {
        for (ticket, _, real, bound, at) in self.open.drain(..) {
            // A killed process settles nothing (a dropped ticket would).
            std::mem::forget(ticket);
            if !invariants::covers(&bound, &real) {
                self.real[at].1 = bound;
            }
        }
        let k = self.w.k.take().unwrap();
        let writer = k.writer.clone();
        drop(k);
        writer.shutdown().map_err(fail)?;
        if let Some(cut) = cut {
            let path = ledger_file(&self.w.paths);
            let len = file_len(&path);
            let at = self.synced + cut.index((len - self.synced) as usize + 1) as u64;
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(at)
                .unwrap();
        }
        self.w.start().await?;
        self.synced = file_len(&ledger_file(&self.w.paths));
        self.covered().await
    }

    /// I5 (the ledger covers the real usage, per session and per day), no
    /// reservation left open, and no more than the bounds (or the real
    /// usage, where a request used more than its bound).
    async fn covered(&self) -> Result<(), TestCaseError> {
        let k = self.w.k();
        let mut expect = Expect::new(&[CURRENT_VOLUME_VERSION]);
        expect.sessions.clone_from(&self.w.sessions);
        for (session, real) in &self.real {
            expect.completed(*session, real.clone());
        }
        let found = invariants::violations(k, &expect).await;
        prop_assert!(found.is_empty(), "{}", found.join("\n"));
        for (session, bound) in &self.bound {
            prop_assert!(!k.usage.has_open_reservation(*session));
            let have = k.usage.session(*session);
            prop_assert!(
                invariants::covers(bound, &have),
                "{:?} counted, over the bounds {:?}",
                have,
                bound
            );
        }
        let days = k
            .usage
            .between(chrono::NaiveDate::MIN, chrono::NaiveDate::MAX);
        let bounds = invariants::sum(self.bound.values());
        prop_assert!(
            invariants::covers(&bounds, &days),
            "{:?} counted, over the bounds {:?}",
            days,
            bounds
        );
        Ok(())
    }
}

#[test]
fn p6_recovered_usage_covers_what_was_used() {
    let strategy = (
        proptest::collection::vec(usage_step(), 1..20),
        proptest::option::of(any::<Index>()),
    );
    check(64, strategy, |(steps, last_cut)| {
        block_on(async {
            let mut w = World::new(Boot::default()).await;
            w.create(None, false).await?;
            w.create(None, false).await?;
            let sessions = [w.sessions[0], w.sessions[1]];
            let synced = file_len(&ledger_file(&w.paths));
            let mut l = Ledger {
                w,
                open: vec![],
                real: vec![],
                bound: BTreeMap::new(),
                synced,
            };
            for step in &steps {
                match step {
                    Use::Reserve {
                        second,
                        tokens_in,
                        tokens_out,
                        used,
                    } => {
                        let bound = Usage {
                            requests: 1,
                            tokens_in: u64::from(*tokens_in),
                            tokens_out: u64::from(*tokens_out),
                            ..Usage::default()
                        };
                        let real = Usage {
                            requests: 1,
                            tokens_in: share(bound.tokens_in, *used),
                            tokens_out: share(bound.tokens_out, *used),
                            ..Usage::default()
                        };
                        l.reserve(sessions[usize::from(*second)], bound, real)
                            .await?;
                    }
                    Use::Settle(i) if !l.open.is_empty() => {
                        let (ticket, _, real, bound, _) = l.open.remove(i.index(l.open.len()));
                        let past = !invariants::covers(&bound, &real);
                        ticket
                            .settle(real, SettledBy::Gateway, l.w.at())
                            .await
                            .map_err(fail)?;
                        if past {
                            // Synced before it was acknowledged.
                            l.synced = file_len(&ledger_file(&l.w.paths));
                        }
                    }
                    Use::Settle(_) => {}
                    Use::Crash(cut) => l.crash(cut.as_ref()).await?,
                    Use::Wait(minutes) => l.w.boot.at += TimeDelta::minutes(i64::from(*minutes)),
                }
            }
            l.crash(last_cut.as_ref()).await?;
            l.w.stop().await;
            Ok(())
        })
    });
}

// ---------------------------------------------------------------------
// P7

/// Calls that ask once per session in the personal posture (the egress
/// grants' confirmation, the mode's for writes) come first.
fn p7_act() -> impl Strategy<Value = Act> {
    prop_oneof![
        2 => Just(Act::Github),
        2 => Just(Act::Pypi),
        3 => (0..3_u8).prop_map(Act::Write),
        1 => Just(Act::Read),
        1 => Just(Act::RunTests),
    ]
}

fn p7_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        1 => proptest::option::of(any::<Index>())
            .prop_map(|parent| Op::Create { parent, ask_mutating: false, web: None }),
        6 => (any::<Index>(), p7_act()).prop_map(|(session, act)| Op::Call { session, act }),
        4 => any::<Index>().prop_map(Op::Approve),
        1 => (any::<Index>(), 2..4096_u16).prop_map(|(session, tokens)| Op::Model { session, tokens }),
        2 => (1..90_u16).prop_map(Op::Wait),
        2 => Just(Op::Generation),
        2 => (1..64_u16).prop_map(Op::Posture),
        1 => Just(Op::Restart),
    ]
}

/// A session as one operation found it: its state, and its grants' usage
/// in the ledger.
struct Seen {
    state: SessionState,
    ledger: BTreeMap<CapabilityId, Usage>,
}

async fn seen(w: &World) -> Result<BTreeMap<SessionId, Seen>, TestCaseError> {
    let k = w.k();
    let mut all = BTreeMap::new();
    for id in w.sessions.iter().filter(|id| k.svc.is_open(**id)) {
        let state = held(k, *id).await?;
        let ledger = state
            .envelope
            .grants
            .iter()
            .map(|g| (g.id, k.usage.grant(g.id)))
            .collect();
        all.insert(*id, Seen { state, ledger });
    }
    Ok(all)
}

fn mode_rank(mode: PermissionMode) -> u8 {
    match mode {
        PermissionMode::ReadOnly => 0,
        PermissionMode::AskMutating => 1,
        PermissionMode::Auto => 2,
    }
}

/// Across one operation, for a session open before and after it: usage
/// (by grant, in the session and in the ledger) is never lost; a re-issue
/// keeps every grant's ID, a grant's confirmations, a rule's within the
/// generation and the mode's across one, never loosens the mode and never
/// moves the end later; without one, nothing confirmed is forgotten.
fn p7_holds(before: &Seen, after: &Seen, now: DateTime<Utc>) -> Result<(), TestCaseError> {
    let (b, a) = (&before.state, &after.state);
    prop_assert!(invariants::covers(&a.usage, &b.usage));
    for (grant, used) in &b.grant_usage {
        let kept = a.grant_usage.get(grant).cloned().unwrap_or_default();
        prop_assert!(
            invariants::covers(&kept, used),
            "grant {} lost its usage: {:?} -> {:?}",
            grant,
            used,
            kept
        );
    }
    for (grant, used) in &before.ledger {
        let kept = after.ledger.get(grant).cloned().unwrap_or_default();
        prop_assert!(
            invariants::covers(&kept, used),
            "grant {} lost its ledger usage: {:?} -> {:?}",
            grant,
            used,
            kept
        );
    }
    if a.envelope.id == b.envelope.id {
        prop_assert!(a.confirmed.is_superset(&b.confirmed));
        return Ok(());
    }
    prop_assert!(
        a.envelope.expires_at <= b.envelope.expires_at,
        "a re-issue moved the end later"
    );
    prop_assert!(mode_rank(a.envelope.mode) <= mode_rank(b.envelope.mode));
    for g in b
        .envelope
        .grants
        .iter()
        .filter(|g| g.expires_at.is_none_or(|end| now < end))
    {
        prop_assert!(
            a.envelope.grants.iter().any(|n| n.id == g.id),
            "a re-issue dropped grant {} ({:?})",
            g.id,
            g.resource
        );
    }
    let same_generation = a.envelope.generation == b.envelope.generation;
    for key in &b.confirmed {
        let keep = match &key.origin {
            ConfirmOrigin::Grant(_) => true,
            ConfirmOrigin::Rule(rule) => {
                same_generation || rule == andromeda_policy::session_confirm::MODE_RULE
            }
        };
        prop_assert!(
            !keep || a.confirmed.contains(key),
            "a re-issue forgot {:?}",
            key
        );
    }
    Ok(())
}

/// Whether `id` was closed because its envelope could not be re-issued.
async fn resign_failed(w: &World, id: SessionId) -> bool {
    match w.k().svc.get(Principal::Operator, id, 0).await {
        Ok(SessionView::Full(v)) => v
            .closed
            .is_some_and(|c| c.reason == andromeda_runtime::sessions::CloseReason::ResignFailed),
        _ => false,
    }
}

#[test]
fn p7_a_reissue_keeps_usage_and_confirmations_and_never_extends() {
    let strategy = proptest::collection::vec(p7_op(), 1..16);
    check(64, strategy, |steps| {
        block_on(async {
            let mut w = World::new(Boot {
                posture: "personal",
                ..Boot::default()
            })
            .await;
            w.create(None, false).await?;
            for op in &steps {
                let before = seen(&w).await?;
                w.step(op).await?;
                let after = seen(&w).await?;
                for (id, b) in &before {
                    if let Some(a) = after.get(id) {
                        p7_holds(b, a, w.at())?;
                    } else if resign_failed(&w, *id).await {
                        // Not skipped: a re-issue P7 cannot judge (#363 review).
                        return Err(fail(format!("{id}: a re-issue failed (resign_failed)")));
                    }
                }
            }
            w.stop().await;
            Ok(())
        })
    });
}
