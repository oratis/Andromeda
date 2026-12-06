//! Change submission (T08 §4.5, §4.7 V1–V4, T08-5): the request on the
//! wire, its limits, path rules and the classification table of §4.2,
//! and the proposal it becomes. The proposal has its content staged in the
//! object store, a first classification and the digest an approval binds
//! to.
//!
//! Checks V5–V12 (manifest parsing, references, embedded secrets,
//! executable content, egress, secret references, package diff, Ring 1
//! direction) refine the classification; they are T08-6. The state
//! machine and the policy decision are T08-7.

mod base64;
mod preview;
mod propose;
mod table;
mod wire;

pub(crate) use base64::encode as encode_base64;
pub use preview::{
    DIFF_TIMEOUT, Effects, FactoryStep, FileDiff, GenerationDiff, MAX_DIFF_BYTES, PackageEffects,
    Preview, generation_diff, preview,
};
pub(crate) use propose::effective as effective_content;
pub use propose::{ChangeError, Operation, Proposal, Submitter, effective_operations, propose};
pub use table::{Category, PathClass, PathError, classify_path};
pub use wire::{
    ChangeRequest, MAX_FILE_BYTES, MAX_OPERATIONS, MAX_PATH_BYTES, MAX_RATIONALE_CHARS,
    MAX_TITLE_CHARS, MAX_TOTAL_BYTES, WireOp,
};
