//! A generation's two files (T08 §4.4): `manifest.json`, its overlay on the
//! factory layer, and `meta.json`, where it came from and how it fared.

use andromeda_core::{ChangeClassification, ChangeId, GenerationId, SessionId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::Digest;

/// The longest relative path an entry may name, in bytes.
pub const MAX_PATH: usize = 4096;

/// Whose tree an entry belongs to (T08 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Domain {
    /// `$ANDROMEDA_HOME/harness`.
    Andromeda,
    /// The tracked paths under `$LISA_HOME`.
    Lisa,
}

/// What an entry does to the factory layer's file at its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryOp {
    /// The file is this object, with these mode bits and size.
    Put {
        sha256: Digest,
        mode: u32,
        size: u64,
    },
    /// The file is absent, even where the factory layer has it.
    Whiteout,
}

/// One overlay entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawEntry", into = "RawEntry")]
pub struct Entry {
    pub domain: Domain,
    /// Relative, normalized, `/`-separated.
    pub path: String,
    pub op: EntryOp,
}

impl Entry {
    #[must_use]
    pub fn is_put(&self) -> bool {
        matches!(self.op, EntryOp::Put { .. })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    domain: Domain,
    path: String,
    op: RawOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawOp {
    Put,
    Whiteout,
}

impl TryFrom<RawEntry> for Entry {
    type Error = String;

    fn try_from(raw: RawEntry) -> Result<Self, Self::Error> {
        check_path(&raw.path)?;
        let op = match (raw.op, raw.sha256, raw.mode, raw.size) {
            (RawOp::Put, Some(sha256), Some(mode), Some(size)) => EntryOp::Put {
                sha256,
                mode: parse_mode(&mode)?,
                size,
            },
            (RawOp::Whiteout, None, None, None) => EntryOp::Whiteout,
            (RawOp::Put, ..) => {
                return Err(format!("{}: put needs sha256, mode and size", raw.path));
            }
            (RawOp::Whiteout, ..) => {
                return Err(format!(
                    "{}: a whiteout has no sha256, mode or size",
                    raw.path
                ));
            }
        };
        Ok(Self {
            domain: raw.domain,
            path: raw.path,
            op,
        })
    }
}

impl From<Entry> for RawEntry {
    fn from(entry: Entry) -> Self {
        let (op, sha256, mode, size) = match entry.op {
            EntryOp::Put { sha256, mode, size } => (
                RawOp::Put,
                Some(sha256),
                Some(format!("{mode:04o}")),
                Some(size),
            ),
            EntryOp::Whiteout => (RawOp::Whiteout, None, None, None),
        };
        Self {
            domain: entry.domain,
            path: entry.path,
            op,
            sha256,
            mode,
            size,
        }
    }
}

/// Four octal digits with no setuid, setgid or sticky bit: nothing the
/// store materializes may carry those (T08 §4.14).
fn parse_mode(text: &str) -> Result<u32, String> {
    let mode = (text.len() == 4 && text.bytes().all(|b| matches!(b, b'0'..=b'7')))
        .then(|| u32::from_str_radix(text, 8).ok())
        .flatten()
        .ok_or_else(|| format!("mode {text:?} is not four octal digits"))?;
    if mode & 0o7000 != 0 {
        return Err(format!("mode {text} sets setuid, setgid or sticky"));
    }
    Ok(mode)
}

/// A relative path of plain components: no root, `.`, `..`, empty
/// segment, backslash or NUL, at most [`MAX_PATH`] bytes. The store only
/// joins it below a directory it owns; T08-5 decides which paths a change
/// may name at all.
///
/// # Errors
/// Why `path` is not one.
pub fn check_path(path: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("path {path:?}: {why}"));
    if path.is_empty() || path.len() > MAX_PATH {
        return bad("empty or too long");
    }
    if path.contains(['\0', '\\']) {
        return bad("NUL or backslash");
    }
    // Segment by segment: `Path::components` drops a `.` in the middle.
    if path
        .split('/')
        .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return bad("absolute, or an empty, `.` or `..` segment");
    }
    Ok(())
}

/// `manifest.json`: the overlay of one generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub generation: GenerationId,
    /// The factory layer this overlay was made against.
    pub factory_digest: Digest,
    /// Sorted by domain and path, each pair at most once.
    pub entries: Vec<Entry>,
}

impl Manifest {
    /// Every path plain ([`check_path`]) and every mode permission bits
    /// only; entries sorted and unique; no path below a file the manifest
    /// puts (a path cannot be both a file and a directory).
    ///
    /// # Errors
    /// The first rule broken.
    pub fn check(&self) -> Result<(), String> {
        // What JSON parsing checks, for a manifest built in Rust too.
        for entry in &self.entries {
            check_path(&entry.path)?;
            if let EntryOp::Put { mode, .. } = entry.op
                && mode & !0o777 != 0
            {
                return Err(format!(
                    "{:?} {}: mode {mode:o} sets more than permission bits",
                    entry.domain, entry.path
                ));
            }
        }
        for pair in self.entries.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            if (a.domain, a.path.as_str()) >= (b.domain, b.path.as_str()) {
                return Err(format!(
                    "entries not sorted or repeated at {:?} {}",
                    b.domain, b.path
                ));
            }
        }
        for entry in &self.entries {
            if !matches!(entry.op, EntryOp::Put { .. }) {
                continue;
            }
            let below = format!("{}/", entry.path);
            if self
                .entries
                .iter()
                .any(|e| e.domain == entry.domain && e.path.starts_with(&below))
            {
                return Err(format!(
                    "{:?} {} is a file with entries below it",
                    entry.domain, entry.path
                ));
            }
        }
        Ok(())
    }
}

/// Where a generation came from (`source.type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    /// Generation 1: the factory layer alone. The variants without data are
    /// empty structs: serde ignores extra keys on a unit variant of an
    /// internally tagged enum even with `deny_unknown_fields`.
    Factory {},
    Change {
        change: ChangeId,
    },
    /// A new generation whose overlay is that of `to`.
    Rollback {
        to: GenerationId,
    },
    /// Free content adopted after a drift scan (§4.9).
    Drift {},
    /// A new image brought a new factory layer (§4.1).
    FactoryUpdate {},
}

/// One check run after activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyCheck {
    pub name: String,
    pub ok: bool,
    pub ms: u64,
    /// Not applicable to this generation, and why, stated rather than
    /// silent (ADR 0007): `model.route` on a generation that routes no
    /// default (`chat`) model is `no_default_route` (release item 46). Such
    /// a check counts as passed (`ok`); absent for a check that ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

/// The checks of §4.8 and whether all passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyResult {
    pub ok: bool,
    pub checks: Vec<VerifyCheck>,
}

/// `meta.json`. Written with the generation; afterwards only `verify`,
/// `tainted` and `marked_good_at` change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub generation: GenerationId,
    pub parent: Option<GenerationId>,
    pub created_at: DateTime<Utc>,
    pub source: Source,
    /// `harness`, `operator`, `host` or `system`.
    pub proposer: String,
    pub session: Option<SessionId>,
    pub tainted: bool,
    /// T08 §4.7's classification of the change; `None` for the factory
    /// generation and for drift and factory updates.
    pub classification: Option<ChangeClassification>,
    pub title: String,
    pub verify: Option<VerifyResult>,
    /// Overlay paths a new factory layer also changed (§4.1).
    pub factory_conflicts: Vec<String>,
    pub marked_good_at: Option<DateTime<Utc>>,
}

impl Meta {
    /// Whether a start verifies this generation while it is current (T08
    /// §4.8 step 9 at the start, T04 §4.3 step 8; Track A's T04-12 answer,
    /// 2026-12-13): it has no verification result, and it is a change's or
    /// a factory update's. Generation 1 (the factory layer alone) is not;
    /// nor is a rollback's or a fallback's, which is never verified again
    /// at the start (undoing the way back would only go round), nor a drift
    /// adoption's.
    #[must_use]
    pub fn needs_start_verify(&self) -> bool {
        self.verify.is_none()
            && self.generation.get() != 1
            && matches!(
                self.source,
                Source::Change { .. } | Source::FactoryUpdate {}
            )
    }
}
