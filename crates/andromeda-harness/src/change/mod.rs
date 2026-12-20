//! Change submission (T08 §4.5, §4.7 V1–V4, T08-5): the request on the
//! wire, its limits, path rules and the classification table of §4.2,
//! and the proposal it becomes. The proposal has its content staged in the
//! object store, a first classification and the digest an approval binds
//! to.
//!
//! Checks V5–V12 (manifest parsing, references, embedded secrets,
//! executable content, egress, secret references, package diff, Ring 1
//! direction) are [`validate`] (T08-6): they reject or refine the
//! classification and seal the proposal again. The state machine and the
//! policy decision are T08-7.

mod base64;
mod preview;
mod propose;
mod table;
mod validate;
mod wire;

pub(crate) use base64::encode as encode_base64;
pub use preview::{
    DIFF_TIMEOUT, Effects, FactoryStep, FileDiff, GenerationDiff, MAX_DIFF_BYTES, PackageEffects,
    Preview, generation_diff, preview,
};
pub(crate) use propose::effective as effective_content;
pub use propose::{
    ChangeError, DigestInput, DigestOp, Operation, Proposal, Submitter, change_digest,
    effective_operations, propose,
};
pub use table::{Category, PathClass, PathError, classify_path};
pub(crate) use validate::mcp_servers;
pub use validate::{
    AfterOrder, ChannelHosts, ChannelUrls, DEFAULT_ROUTE_UNKNOWN, Finding, ImagePackageManagers,
    MAX_PACKAGES, MAX_SCHEDULES, MAX_SERVICES, MAX_TOOLS, ModelFacts, ModelRegistry, ModelsText,
    PackageAvailability, PackageManagers, PolicyRules, REMOVES_DEFAULT_ROUTE, SecretValues,
    ServiceManifests, Severity, TextFile, ToolProfiles, Validation, Validators, generation_hosts,
    harness_direction, host_text, url_host, validate,
};
pub use wire::{
    ChangeRequest, MAX_FILE_BYTES, MAX_OPERATIONS, MAX_PATH_BYTES, MAX_RATIONALE_CHARS,
    MAX_TITLE_CHARS, MAX_TOTAL_BYTES, WireOp,
};
