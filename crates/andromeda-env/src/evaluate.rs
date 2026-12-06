//! Determining the posture again, and what the kernel shows of it (T07
//! §4.8, §4.9; T07-9, T07-10).
//!
//! [`Evaluator`] keeps the posture in force and the report it was decided
//! from. Each trigger (§4.8: start, the helper, the mount table, the
//! periodic check, a generation, LISA) collects a new report, and
//! [`Evaluator::evaluate`] decides again: the same digest only replaces the
//! report kept in memory, a new one gives the `posture.determined` record
//! (with what changed) and the mounts that became personal, which the
//! daemon hands to T06 to rebuild the sandboxes. Start always records.
//! [`MountWatch`] tells when `/proc/self/mountinfo` changed between two
//! looks. [`view`] is the body of `GET /v2/posture`: the report only for
//! the operator and the host.
//!
//! The daemon owns the rest (T04 startup step 7): when to collect, the
//! audit sink, swapping the posture its services read, telling T06.

use std::path::{Path, PathBuf};

use andromeda_core::{Posture, Principal};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::decide::{Explain, PostureDecision, determine};
use crate::hostfs::HostFs;
use crate::linux::mountinfo;
use crate::overrides::PostureConfig;
use crate::report::EnvReport;

/// Why the posture was determined again (`posture.determined`'s `trigger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Startup step 11, once the helper answered: always recorded.
    Startup,
    HelperConnected,
    HelperLost,
    /// The helper pushed `capabilities_changed`.
    HelperChanged,
    /// [`MountWatch`] saw the mount table change.
    MountsChanged,
    /// Every 300 s: cgroup limits can change in place (Kubernetes).
    Periodic,
    /// A generation whose `harness.toml` `[posture]` differs became current.
    GenerationActivated,
    /// The host channel pushed a change of the shared directories (T14).
    HostSharesChanged,
    /// LISA restarted: its attestation may differ.
    HarnessRestarted,
}

/// The posture in force, and what it was decided from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluated {
    pub decision: PostureDecision,
    /// `Posture::digest()`.
    pub digest: String,
    /// The report the posture was decided from, or a later one with the
    /// same outcome (only the record of a change names its digest).
    pub report: EnvReport,
}

/// The data of a `posture.determined` audit record (§4.8). The report
/// itself is not in it (it may hold host user names in mount roots), only
/// its digest; `GET /v2/posture` gives it to the operator and the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureDetermined {
    pub trigger: Trigger,
    pub digest: String,
    /// `None` at start.
    pub previous_digest: Option<String>,
    /// The `Posture` fields that differ from the previous one
    /// (`determined_at` aside), sorted; at start, every field.
    pub changed: Vec<String>,
    pub posture: Posture,
    pub kind_reasons: Vec<String>,
    /// The ids of the signals the boundary verdict rests on.
    pub boundary_signals: Vec<String>,
    pub overrides_applied: Vec<String>,
    /// `EnvReport::digest()` of the report decided from.
    pub report_digest: String,
}

/// A posture that differs from the one in force (or the first one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Determined {
    /// The audit record's `data`.
    pub record: PostureDetermined,
    /// The audit record's `summary`: `kind · boundary · principal
    /// separation · egress control`, as the wire spells them.
    pub summary: String,
    /// Personal mounts that are new: T06 ends every tool execution and
    /// restarts the services to rebuild their sandboxes (T06 §4.14).
    pub new_personal_mounts: Vec<PathBuf>,
}

/// What [`Evaluator::evaluate`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The same posture: only the report and the explanation kept in
    /// memory were replaced, and nothing is recorded.
    Unchanged,
    /// Record it, then make the new posture the one in force: envelopes and
    /// pending approvals of the old digest go stale by themselves (T02
    /// step 0, §4.12).
    Determined(Box<Determined>),
}

/// The posture or the report could not be digested.
#[derive(Debug, thiserror::Error)]
#[error("posture: {0}")]
pub struct EvaluateError(#[from] serde_json::Error);

/// Keeps the posture in force (§4.8). Cloned to decide on a copy that
/// is kept only once its record is written (#313 review).
#[derive(Debug, Clone, Default)]
pub struct Evaluator {
    current: Option<Evaluated>,
}

impl Evaluator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The posture in force: `None` until the first evaluation.
    #[must_use]
    pub const fn current(&self) -> Option<&Evaluated> {
        self.current.as_ref()
    }

    /// Decide again from `report` and `cfg`. A digest equal to the one in
    /// force replaces only the report and the explanation kept (the
    /// posture keeps its `determined_at`), except at [`Trigger::Startup`],
    /// which always records.
    ///
    /// # Errors
    /// The posture or the report cannot be serialized for its digest.
    pub fn evaluate(
        &mut self,
        trigger: Trigger,
        report: EnvReport,
        cfg: &PostureConfig,
        now: DateTime<Utc>,
    ) -> Result<Outcome, EvaluateError> {
        let decision = determine(&report, cfg, now);
        let digest = decision.posture.digest()?;
        if trigger != Trigger::Startup
            && let Some(current) = &mut self.current
            && current.digest == digest
        {
            current.report = report;
            // Not in the digest, so it can change alone: a forced personal
            // posture whose mount table became unreadable gains
            // `mounts_unknown` (#295 review).
            current.decision.explain = decision.explain;
            return Ok(Outcome::Unchanged);
        }
        let previous = self.current.as_ref();
        let changed = changed_fields(previous.map(|p| &p.decision.posture), &decision.posture)?;
        let new_personal_mounts = decision
            .posture
            .personal_mounts
            .iter()
            .filter(|m| previous.is_none_or(|p| !p.decision.posture.personal_mounts.contains(m)))
            .cloned()
            .collect();
        let record = PostureDetermined {
            trigger,
            digest: digest.clone(),
            previous_digest: previous.map(|p| p.digest.clone()),
            changed,
            posture: decision.posture.clone(),
            kind_reasons: decision.explain.kind_reasons.clone(),
            boundary_signals: decision
                .explain
                .boundary_signals
                .iter()
                .map(|s| s.id.clone())
                .collect(),
            overrides_applied: decision.explain.overrides_applied.clone(),
            report_digest: report.digest()?,
        };
        let summary = summary(&decision.posture)?;
        self.current = Some(Evaluated {
            decision,
            digest,
            report,
        });
        Ok(Outcome::Determined(Box::new(Determined {
            record,
            summary,
            new_personal_mounts,
        })))
    }
}

/// The fields of `now` that differ from `before` (all of them when there
/// is none), `determined_at` aside, sorted.
fn changed_fields(before: Option<&Posture>, now: &Posture) -> Result<Vec<String>, EvaluateError> {
    let Value::Object(now) = serde_json::to_value(now)? else {
        return Ok(Vec::new());
    };
    let before = match before {
        Some(p) => serde_json::to_value(p)?,
        None => Value::Null,
    };
    let mut changed: Vec<String> = now
        .iter()
        .filter(|(key, value)| {
            key.as_str() != "determined_at" && before.get(key.as_str()) != Some(value)
        })
        .map(|(key, _)| key.clone())
        .collect();
    // Sorted here, not by the map: serde_json's `preserve_order`, if any
    // crate in the build turns it on, keeps the struct's order.
    changed.sort();
    Ok(changed)
}

/// `kind · boundary · principal_separation · egress_control`, wire names.
fn summary(posture: &Posture) -> Result<String, EvaluateError> {
    let word = |value: Value| value.as_str().unwrap_or_default().to_owned();
    Ok([
        word(serde_json::to_value(posture.kind)?),
        word(serde_json::to_value(posture.boundary)?),
        word(serde_json::to_value(posture.principal_separation)?),
        word(serde_json::to_value(posture.egress_control)?),
    ]
    .join(" · "))
}

/// Notices changes of the mount table between two looks (§4.8: 60 s apart
/// where `POLLPRI` on `/proc/self/mountinfo` is not used).
#[derive(Debug, Default)]
pub struct MountWatch {
    last: Option<Vec<u8>>,
}

impl MountWatch {
    /// A watch that has seen the table as it is now. Build it before
    /// collecting the report of the first evaluation: a mount added in
    /// between is then a change at the next look, instead of a baseline
    /// the posture never saw until the periodic evaluation (#295 review).
    #[must_use]
    pub fn new(fs: &dyn HostFs) -> Self {
        let mut watch = Self::default();
        watch.changed(fs);
        watch
    }

    /// Whether the table differs from the last look. A table that cannot
    /// be read counts as a change once, when it stops or starts being
    /// readable: the evaluation then sees it as unknown mounts.
    pub fn changed(&mut self, fs: &dyn HostFs) -> bool {
        let now = fs
            .read_bytes(Path::new(mountinfo::PATH), mountinfo::MAX_BYTES)
            .ok();
        let changed = now != self.last;
        self.last = now;
        changed
    }
}

/// The body of `GET /v2/posture` (§4.9). `posture` is byte for byte T01's
/// `Posture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureView {
    pub posture: Posture,
    pub digest: String,
    pub explain: Explain,
    /// Only for the operator and the host: the report may hold host user
    /// names in mount roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<EnvReport>,
}

/// What `principal` sees of the posture in force.
#[must_use]
pub fn view(evaluated: &Evaluated, principal: Principal) -> PostureView {
    PostureView {
        posture: evaluated.decision.posture.clone(),
        digest: evaluated.digest.clone(),
        explain: evaluated.decision.explain.clone(),
        report: matches!(principal, Principal::Operator | Principal::Host)
            .then(|| evaluated.report.clone()),
    }
}
