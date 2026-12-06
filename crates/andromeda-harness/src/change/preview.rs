//! Previews and generation diffs (T08 §4.11, T08-12): what a change, or the
//! step from one generation to another, does to each file, for a human to
//! read before approving.

use std::collections::BTreeSet;

use andromeda_core::{ChangeClassification, GenerationId, HarnessKind};
use serde::Serialize;
use similar::TextDiff;

use super::propose::{ChangeError, Operation, Proposal, effective};
use crate::PackagesToml;
use crate::store::{Digest, Domain, GenerationStore, Manifest};
use crate::view::Layout;

/// A text diff over this many bytes is cut, at a line, and marked.
pub const MAX_DIFF_BYTES: usize = 64 << 10;

/// What one file goes through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileDiff {
    pub domain: Domain,
    pub path: String,
    /// `put` or `delete`.
    pub op: &'static str,
    pub is_text: bool,
    /// Unified diff, for text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Size and digest of the new content, for binary files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Digest>,
}

/// Package names (`<manager>:<name>`) the change installs and removes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PackageEffects {
    pub install: Vec<String>,
    pub remove: Vec<String>,
}

/// Consequences beyond the files themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Effects {
    /// What gets restarted on activation (§4.8's reload table).
    pub restarts: Vec<String>,
    pub new_egress: Vec<String>,
    pub new_secret_refs: Vec<String>,
    pub packages: PackageEffects,
}

/// The body of `POST /v2/changes/{id}/preview`, without the policy's
/// part (`requires_confirmation`, `why`), which the change record holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub digest: Digest,
    pub classification: ChangeClassification,
    pub files: Vec<FileDiff>,
    pub effects: Effects,
}

/// Preview `proposal` against the current generation's effective content.
///
/// # Errors
/// The store, an object or a factory file cannot be read.
pub fn preview(
    store: &GenerationStore,
    layout: &Layout,
    proposal: &Proposal,
) -> Result<Preview, ChangeError> {
    let current = store.manifest(proposal.base_generation)?;
    let mut files = Vec::new();
    let mut packages = PackageEffects::default();
    for op in &proposal.operations {
        let before = effective(store, layout, &current, op.domain(), op.path())?;
        let after = match op {
            Operation::Put { sha256, mode, .. } => Some((
                u32::from_str_radix(mode, 8).unwrap_or(0o644),
                store.objects().get(sha256)?,
            )),
            Operation::Delete { .. } => None,
        };
        if op.domain() == Domain::Andromeda && op.path() == "packages.toml" {
            packages = package_effects(before.as_ref(), after.as_ref());
        }
        files.push(file_diff(
            op.domain(),
            op.path(),
            before.as_ref(),
            after.as_ref(),
        ));
    }
    let classification = proposal.classification.clone();
    let effects = Effects {
        restarts: restarts(&classification.kinds, &proposal.operations),
        new_egress: classification.adds_egress.clone(),
        new_secret_refs: classification
            .adds_secret_refs
            .iter()
            .map(ToString::to_string)
            .collect(),
        packages,
    };
    Ok(Preview {
        digest: proposal.digest.clone(),
        classification,
        files,
        effects,
    })
}

/// `GET /v2/generations/{a}/diff/{b}`: every path either overlay names
/// whose effective content differs, as in a preview.
///
/// # Errors
/// A generation, an object or a factory file cannot be read.
pub fn generation_diff(
    store: &GenerationStore,
    layout: &Layout,
    a: GenerationId,
    b: GenerationId,
) -> Result<Vec<FileDiff>, ChangeError> {
    let (old, new): (Manifest, Manifest) = (store.manifest(a)?, store.manifest(b)?);
    let paths: BTreeSet<(Domain, String)> = old
        .entries
        .iter()
        .chain(&new.entries)
        .map(|e| (e.domain, e.path.clone()))
        .collect();
    let mut files = Vec::new();
    for (domain, path) in paths {
        let before = effective(store, layout, &old, domain, &path)?;
        let after = effective(store, layout, &new, domain, &path)?;
        if before != after {
            files.push(file_diff(domain, &path, before.as_ref(), after.as_ref()));
        }
    }
    Ok(files)
}

fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

fn file_diff(
    domain: Domain,
    path: &str,
    before: Option<&(u32, Vec<u8>)>,
    after: Option<&(u32, Vec<u8>)>,
) -> FileDiff {
    let op = if after.is_some() { "put" } else { "delete" };
    let old = before.map_or(&[][..], |(_, b)| b.as_slice());
    let new = after.map_or(&[][..], |(_, b)| b.as_slice());
    if is_text(old) && is_text(new) {
        let old_text = std::str::from_utf8(old).unwrap_or_default();
        let new_text = std::str::from_utf8(new).unwrap_or_default();
        let a = if before.is_some() {
            format!("a/{path}")
        } else {
            "/dev/null".into()
        };
        let b = if after.is_some() {
            format!("b/{path}")
        } else {
            "/dev/null".into()
        };
        let mut diff = TextDiff::from_lines(old_text, new_text)
            .unified_diff()
            .header(&a, &b)
            .to_string();
        if diff.is_empty() {
            // No hunks (a delete of a path that has no content yet): the
            // operation is still shown.
            diff = format!("--- {a}\n+++ {b}\n");
        }
        let mode_changed = matches!((before, after), (Some((m1, _)), Some((m2, _))) if m1 != m2);
        if mode_changed {
            let (m1, m2) = (before.map_or(0, |b| b.0), after.map_or(0, |a| a.0));
            diff = format!("old mode {m1:04o}\nnew mode {m2:04o}\n{diff}");
        }
        let truncated = diff.len() > MAX_DIFF_BYTES;
        if truncated {
            let mut cut = MAX_DIFF_BYTES;
            while !diff.is_char_boundary(cut) {
                cut -= 1;
            }
            let at_line = diff[..cut].rfind('\n').map_or(cut, |i| i + 1);
            diff.truncate(at_line);
            diff.push_str("… (diff truncated at 64 KiB)\n");
        }
        FileDiff {
            domain,
            path: path.to_owned(),
            op,
            is_text: true,
            diff: Some(diff),
            truncated,
            size: None,
            sha256: None,
        }
    } else {
        FileDiff {
            domain,
            path: path.to_owned(),
            op,
            is_text: false,
            diff: None,
            truncated: false,
            size: after.map(|(_, b)| b.len() as u64),
            sha256: after.map(|(_, b)| Digest::of(b)),
        }
    }
}

/// §4.8's reload table: LISA restarts for hooks, its configuration and
/// channels; a changed service restarts that service.
fn restarts(kinds: &BTreeSet<HarnessKind>, operations: &[Operation]) -> Vec<String> {
    let mut out = BTreeSet::new();
    if kinds.contains(&HarnessKind::Hook)
        || kinds.contains(&HarnessKind::LisaConfig)
        || kinds.contains(&HarnessKind::Channel)
    {
        out.insert("lisa".to_owned());
    }
    for op in operations {
        if op.domain() == Domain::Andromeda
            && let Some(name) = op
                .path()
                .strip_prefix("services/")
                .and_then(|f| f.strip_suffix(".toml"))
        {
            out.insert(format!("service:{name}"));
        }
    }
    out.into_iter().collect()
}

/// The package names a change to `packages.toml` installs and removes. A
/// side that does not parse counts as empty: validation (T08-6) refuses
/// such a change anyway.
fn package_effects(
    before: Option<&(u32, Vec<u8>)>,
    after: Option<&(u32, Vec<u8>)>,
) -> PackageEffects {
    let parse = |side: Option<&(u32, Vec<u8>)>| {
        side.and_then(|(_, b)| std::str::from_utf8(b).ok())
            .and_then(|t| PackagesToml::parse(t).ok())
            .unwrap_or_default()
    };
    let diff = PackagesToml::diff(&parse(before), &parse(after));
    let name = |(manager, entry): &(andromeda_core::PackageManager, crate::PackageEntry)| {
        let manager = serde_json::to_value(manager)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        format!("{manager}:{}", entry.name)
    };
    PackageEffects {
        install: diff.install.iter().map(name).collect(),
        remove: diff.remove.iter().map(name).collect(),
    }
}
