//! From a request to a proposal: V1 (format and limits), V2 (paths), V3
//! and V4 (the table and Ring 0), staging and the digest (T08 §4.5, §4.7).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

use andromeda_core::encoding::canonical_json;
use andromeda_core::{ChangeClassification, ChangeDirection, GenerationId, Ring, SessionId};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::base64;
use super::table::{PathError, classify_path};
use super::wire::{
    ChangeRequest, MAX_FILE_BYTES, MAX_OPERATIONS, MAX_PATH_BYTES, MAX_RATIONALE_CHARS,
    MAX_TITLE_CHARS, MAX_TOTAL_BYTES, WireOp,
};
use crate::store::{Digest, Domain, EntryOp, GenerationStore, Manifest, StoreError, check_path};
use crate::view::Layout;

/// Who submits a change: from the caller (the authenticated principal),
/// never from the request body. Recorded in the proposal and its digest,
/// so policy (T02) never has to guess it from `session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Submitter {
    /// LISA: names its own session (the daemon checks that it is).
    Harness,
    /// A human on the control plane: no session.
    Operator,
    /// The kernel itself, for content it found changed outside the
    /// pipeline (a drift revert, T08-13): no session. Not an operator.
    System,
}

/// One staged operation: content is in the object store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Put {
        domain: Domain,
        path: String,
        /// `"0644"` or `"0755"`.
        mode: String,
        sha256: Digest,
        size: u64,
    },
    Delete {
        domain: Domain,
        path: String,
    },
}

impl Operation {
    #[must_use]
    pub fn domain(&self) -> Domain {
        match self {
            Self::Put { domain, .. } | Self::Delete { domain, .. } => *domain,
        }
    }

    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Put { path, .. } | Self::Delete { path, .. } => path,
        }
    }
}

/// A change after V1–V4: what the state machine (T08-7) stores, what T08-6
/// refines, what preview shows and what apply writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub base_generation: GenerationId,
    pub proposer: Submitter,
    pub title: String,
    pub rationale: String,
    pub session: Option<SessionId>,
    /// Set when the change came as `rollback_to`.
    pub rollback_to: Option<GenerationId>,
    /// Sorted by domain and path, each at most once.
    pub operations: Vec<Operation>,
    /// From the table and the content so far; V8–V12 refine it (T08-6).
    pub classification: ChangeClassification,
    /// What an approval binds to; recompute with [`Proposal::seal`] after
    /// any change to the operations or the classification.
    pub digest: Digest,
}

/// One operation as the digest of §4.5 covers it: a put's op, domain,
/// path, mode and content digest; a delete's op, domain and path. As
/// served in a change record (`GET /v2/changes/{id}`) and a change item's
/// details: a put's `size` is not covered and is ignored when read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DigestOp {
    Put {
        domain: Domain,
        path: String,
        mode: String,
        sha256: Digest,
    },
    Delete {
        domain: Domain,
        path: String,
    },
}

impl From<&Operation> for DigestOp {
    fn from(op: &Operation) -> Self {
        match op {
            Operation::Put {
                domain,
                path,
                mode,
                sha256,
                ..
            } => Self::Put {
                domain: *domain,
                path: path.clone(),
                mode: mode.clone(),
                sha256: sha256.clone(),
            },
            Operation::Delete { domain, path } => Self::Delete {
                domain: *domain,
                path: path.clone(),
            },
        }
    }
}

/// What the digest of §4.5 covers, read from a served change record or a
/// change item's details: every other field there (title, rationale,
/// session, state, a put's size, …) is ignored. For a client that checks
/// the digest it is shown before it approves (Track C's `approvals
/// approve`, release item 35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestInput {
    pub base_generation: GenerationId,
    pub proposer: Submitter,
    pub operations: Vec<DigestOp>,
    pub classification: ChangeClassification,
}

impl DigestInput {
    /// [`change_digest`] of these fields.
    #[must_use]
    pub fn digest(&self) -> Digest {
        change_digest(
            self.base_generation,
            self.proposer,
            &self.operations,
            &self.classification,
        )
    }
}

/// The digest of §4.5, the one implementation: sha256 of the canonical
/// JSON (keys sorted, `andromeda_core::encoding::canonical_json`) of
/// `{base_generation, proposer, operations, classification}`, each
/// operation as [`DigestOp`] serializes it (a put's op, domain, path, mode
/// and sha256; a delete's op, domain and path), in the given order (a
/// proposal's, sorted by domain and path). Title, rationale, session and
/// sizes are not covered. An approval binds to it; apply (T08-8)
/// recomputes it.
#[must_use]
pub fn change_digest(
    base_generation: GenerationId,
    proposer: Submitter,
    operations: &[DigestOp],
    classification: &ChangeClassification,
) -> Digest {
    let value = json!({
        "base_generation": base_generation,
        "proposer": proposer,
        "operations": operations,
        "classification": classification,
    });
    Digest::of(canonical_json::to_string(&value).as_bytes())
}

impl Proposal {
    /// The digest of §4.5: [`change_digest`] of this proposal.
    #[must_use]
    pub fn content_digest(&self) -> Digest {
        let operations: Vec<DigestOp> = self.operations.iter().map(DigestOp::from).collect();
        change_digest(
            self.base_generation,
            self.proposer,
            &operations,
            &self.classification,
        )
    }

    /// Recompute `digest`.
    pub fn seal(&mut self) {
        self.digest = self.content_digest();
    }
}

/// Why a submission is refused, with its §4.7 code.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    #[error("{0}")]
    BadRequest(String),
    /// V1 limits.
    #[error("{0}")]
    Invalid(String),
    /// V2.
    #[error("{0}")]
    PathInvalid(String),
    /// V3, V4.
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("the current generation is {current}, not {base}")]
    Conflict {
        base: GenerationId,
        current: GenerationId,
    },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: io::Error,
    },
}

impl ChangeError {
    /// The code the API answers with.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::Invalid(_) => "invalid_change",
            Self::PathInvalid(_) => "path_invalid",
            Self::Path(e) => e.code(),
            Self::Conflict { .. } => "generation_conflict",
            // A generation the request names that does not exist (#222
            // review): 404, not 500.
            Self::Store(StoreError::NotFound(_)) => "not_found",
            Self::Store(_) | Self::Io { .. } => "internal",
        }
    }
}

/// An operation with its content, before staging.
type Decoded = (Domain, String, Option<(u32, Vec<u8>)>);

/// Check a request (V1–V4), stage its content and classify it. A
/// `rollback_to` request becomes the operations that take the current
/// generation's effective content to that generation's.
///
/// # Errors
/// The first rule broken, with its code.
pub fn propose(
    store: &GenerationStore,
    layout: &Layout,
    request: &ChangeRequest,
    submitter: Submitter,
) -> Result<Proposal, ChangeError> {
    let title = request.title.chars().count();
    if title == 0 || title > MAX_TITLE_CHARS {
        return Err(ChangeError::Invalid(format!(
            "the title has {title} characters, not 1–{MAX_TITLE_CHARS}"
        )));
    }
    if request.rationale.chars().count() > MAX_RATIONALE_CHARS {
        return Err(ChangeError::Invalid(format!(
            "the rationale is over {MAX_RATIONALE_CHARS} characters"
        )));
    }
    match (submitter, request.session) {
        (Submitter::Harness, None) => {
            return Err(ChangeError::BadRequest(
                "the harness names its session".into(),
            ));
        }
        (Submitter::Operator | Submitter::System, Some(_)) => {
            return Err(ChangeError::BadRequest(
                "only the harness names a session".into(),
            ));
        }
        _ => {}
    }
    let current = store
        .pointers()?
        .current
        .ok_or_else(|| ChangeError::BadRequest("there is no current generation".into()))?;
    if request.base_generation != current {
        return Err(ChangeError::Conflict {
            base: request.base_generation,
            current,
        });
    }
    let decoded = match (&request.operations, request.rollback_to) {
        (Some(ops), None) => decode(ops)?,
        (None, Some(to)) => effective_operations(store, layout, current, to)?,
        _ => {
            return Err(ChangeError::BadRequest(
                "a change has either operations or rollback_to".into(),
            ));
        }
    };
    check_operations(&decoded)?;
    let mut classes = Vec::new();
    for (domain, path, _) in &decoded {
        classes.push(classify_path(*domain, path)?);
    }
    let mut operations = Vec::new();
    let mut classification = ChangeClassification {
        ring: Ring::Ring2,
        direction: ChangeDirection::Neutral,
        kinds: BTreeSet::new(),
        executable: false,
        adds_egress: Vec::new(),
        adds_secret_refs: Vec::new(),
        packages: Vec::new(),
    };
    for ((domain, path, content), class) in decoded.into_iter().zip(classes) {
        classification.ring = Ring::innermost(classification.ring, class.ring);
        classification.kinds.insert(class.kind);
        operations.push(match content {
            Some((mode, bytes)) => {
                // V8 from the path, the mode and a `#!` line; T08-6 adds
                // what content inspection finds.
                classification.executable |=
                    class.executable || mode & 0o111 != 0 || bytes.starts_with(b"#!");
                Operation::Put {
                    domain,
                    path,
                    mode: format!("{mode:04o}"),
                    sha256: store.objects().put(&bytes)?,
                    size: bytes.len() as u64,
                }
            }
            None => Operation::Delete { domain, path },
        });
    }
    operations.sort_by(|a, b| (a.domain(), a.path()).cmp(&(b.domain(), b.path())));
    // A Ring 1 change counts as loosening until shown otherwise (T02
    // §4.10: what is not provably no wider is loosening). V12 (T08-6)
    // replaces this with T02's comparison; until it runs, a deleted rule
    // file or a rollback past a tightening is never `neutral` and allowed
    // without asking.
    if classification.ring == Ring::Ring1 {
        classification.direction = ChangeDirection::Loosen;
    }
    classification
        .validate()
        .map_err(|e| ChangeError::Invalid(e.to_string()))?;
    let mut proposal = Proposal {
        base_generation: current,
        proposer: submitter,
        title: request.title.clone(),
        rationale: request.rationale.clone(),
        session: request.session,
        rollback_to: request.rollback_to,
        operations,
        classification,
        digest: Digest::of(b""),
    };
    proposal.seal();
    Ok(proposal)
}

fn decode(ops: &[WireOp]) -> Result<Vec<Decoded>, ChangeError> {
    ops.iter()
        .map(|op| {
            Ok(match op {
                WireOp::Put {
                    domain,
                    path,
                    mode,
                    content_b64,
                } => {
                    let mode = match mode.as_str() {
                        "0644" => 0o644,
                        "0755" => 0o755,
                        other => {
                            return Err(ChangeError::Invalid(format!(
                                "{path}: mode {other:?} is not 0644 or 0755"
                            )));
                        }
                    };
                    let bytes = base64::decode(content_b64).ok_or_else(|| {
                        ChangeError::BadRequest(format!("{path}: content_b64 is not base64"))
                    })?;
                    (*domain, path.clone(), Some((mode, bytes)))
                }
                WireOp::Delete { domain, path } => (*domain, path.clone(), None),
            })
        })
        .collect()
}

/// V1 counts and sizes, V2 paths, one operation per path, and no path
/// both a file and a directory.
fn check_operations(ops: &[Decoded]) -> Result<(), ChangeError> {
    if ops.is_empty() || ops.len() > MAX_OPERATIONS {
        return Err(ChangeError::Invalid(format!(
            "{} operations, not 1–{MAX_OPERATIONS}",
            ops.len()
        )));
    }
    let mut total = 0_usize;
    let mut seen = BTreeSet::new();
    for (domain, path, content) in ops {
        if path.len() > MAX_PATH_BYTES {
            return Err(ChangeError::PathInvalid(format!(
                "a path is over {MAX_PATH_BYTES} bytes"
            )));
        }
        check_path(path).map_err(ChangeError::PathInvalid)?;
        if !seen.insert((*domain, path.as_str())) {
            return Err(ChangeError::Invalid(format!("{path} appears twice")));
        }
        if let Some((_, bytes)) = content {
            if bytes.len() > MAX_FILE_BYTES {
                return Err(ChangeError::Invalid(format!(
                    "{path} is over {MAX_FILE_BYTES} bytes"
                )));
            }
            total += bytes.len();
        }
    }
    if total > MAX_TOTAL_BYTES {
        return Err(ChangeError::Invalid(format!(
            "the content is over {MAX_TOTAL_BYTES} bytes"
        )));
    }
    for (domain, path, content) in ops {
        let below = format!("{path}/");
        if content.is_some()
            && ops
                .iter()
                .any(|(d, p, c)| d == domain && c.is_some() && p.starts_with(&below))
        {
            return Err(ChangeError::Invalid(format!(
                "{path} would be a file and a directory"
            )));
        }
    }
    Ok(())
}

/// The operations that take generation `from`'s effective content to
/// `to`'s, over every path either overlay names: a put of `to`'s content
/// (its overlay's, or the factory file's) or a delete where `to` has none.
/// Factory modes are normalized to 0644 or 0755.
///
/// # Errors
/// A generation or object is missing or corrupt, or a factory file cannot
/// be read.
pub fn effective_operations(
    store: &GenerationStore,
    layout: &Layout,
    from: GenerationId,
    to: GenerationId,
) -> Result<Vec<Decoded>, ChangeError> {
    let (old, new) = (store.manifest(from)?, store.manifest(to)?);
    let paths: BTreeSet<(Domain, String)> = old
        .entries
        .iter()
        .chain(&new.entries)
        .map(|e| (e.domain, e.path.clone()))
        .collect();
    let mut out = Vec::new();
    for (domain, path) in paths {
        let before = effective(store, layout, &old, domain, &path)?;
        let after = effective(store, layout, &new, domain, &path)?;
        if before != after {
            out.push((domain, path, after));
        }
    }
    Ok(out)
}

pub(crate) fn effective(
    store: &GenerationStore,
    layout: &Layout,
    manifest: &Manifest,
    domain: Domain,
    path: &str,
) -> Result<Option<(u32, Vec<u8>)>, ChangeError> {
    let by_path: BTreeMap<(Domain, &str), &EntryOp> = manifest
        .entries
        .iter()
        .map(|e| ((e.domain, e.path.as_str()), &e.op))
        .collect();
    if let Some(op) = by_path.get(&(domain, path)) {
        return Ok(match op {
            EntryOp::Put { sha256, mode, .. } => Some((*mode, store.objects().get(sha256)?)),
            EntryOp::Whiteout => None,
        });
    }
    if domain == Domain::Lisa {
        return Ok(None);
    }
    let file = layout.factory_harness.join(path);
    let io = |source| ChangeError::Io {
        path: file.clone(),
        source,
    };
    match fs::symlink_metadata(&file) {
        // Nothing there, or a file where a directory on the way is.
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(io(err)),
        // The factory layer holds files and directories only (T08-4): a
        // link is an error, not an absent file a rollback would delete.
        Ok(meta) if meta.file_type().is_symlink() => Err(ChangeError::Invalid(format!(
            "the factory layer has a symbolic link at {path}"
        ))),
        Ok(meta) if meta.is_file() => {
            let bytes = fs::read(&file).map_err(|source| ChangeError::Io {
                path: file.clone(),
                source,
            })?;
            let mode = if meta.permissions().mode() & 0o111 == 0 {
                0o644
            } else {
                0o755
            };
            Ok(Some((mode, bytes)))
        }
        Ok(_) => Ok(None),
    }
}
