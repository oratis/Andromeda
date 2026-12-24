//! Previews and generation diffs (T08 §4.11, T08-12): what a change, or the
//! step from one generation to another, does to each file, for a human to
//! read before approving.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use andromeda_core::{ChangeClassification, GenerationId, HarnessKind};
use serde::Serialize;
use similar::TextDiff;

use super::propose::{ChangeError, Operation, Proposal, effective};
use crate::PackagesToml;
use crate::store::{Digest, Domain, GenerationStore, Manifest};
use crate::view::Layout;

/// A text diff over this many bytes is cut, at a line, and marked.
pub const MAX_DIFF_BYTES: usize = 64 << 10;

/// How long one file's diff may search for the shortest edit script. Past
/// it, `similar` gives a coarser diff, still correct: two large inputs
/// with nothing in common would otherwise keep a daemon thread busy for
/// hours, and any principal that may read a diff could ask for one (#222
/// review). similar 3.x counts a deadline only with its `std` feature;
/// `file_diff` passes an [`Instant`], so a build without it does not
/// compile (#334 review).
pub const DIFF_TIMEOUT: Duration = Duration::from_millis(500);

/// What one file goes through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileDiff {
    pub domain: Domain,
    pub path: String,
    /// `put` or `delete`.
    pub op: &'static str,
    /// Whether the content is shown: text, also with some bytes that are
    /// not (written out in `diff`).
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
    /// The mode after a `put`, four octal digits: binary files and new
    /// files show it too (#222 review).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The mode before, when the path had content and its mode changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_mode: Option<String>,
}

/// `GET /v2/generations/{a}/diff/{b}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GenerationDiff {
    /// Set when the two generations were made against different factory
    /// layers. Only the one installed now can be read, so `files` shows
    /// the overlays' part of the step over it, and this says the factory
    /// layer changed as well (ADR 0007; #222 review).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub factory: Option<FactoryStep>,
    pub files: Vec<FileDiff>,
}

/// The factory layers of the two sides of a generation diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FactoryStep {
    pub from: Digest,
    pub to: Digest,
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
/// The proposal's digest does not match its operations, a mode is not
/// octal (`invalid_change`); the store, an object (one whose content no
/// longer matches its digest included) or a factory file cannot be read.
pub fn preview(
    store: &GenerationStore,
    layout: &Layout,
    proposal: &Proposal,
) -> Result<Preview, ChangeError> {
    // What is shown is what an approval binds to.
    if proposal.content_digest() != proposal.digest {
        return Err(ChangeError::Invalid(
            "the change's digest does not match its operations".into(),
        ));
    }
    let current = store.manifest(proposal.base_generation)?;
    let mut files = Vec::new();
    let mut packages = PackageEffects::default();
    for op in &proposal.operations {
        let before = effective(store, layout, &current, op.domain(), op.path())?;
        let after = match op {
            Operation::Put { sha256, mode, .. } => {
                let mode = u32::from_str_radix(mode, 8).map_err(|_| {
                    ChangeError::Invalid(format!("{}: mode {mode:?} is not octal", op.path()))
                })?;
                Some((mode, store.objects().get(sha256)?))
            }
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
/// whose effective content or mode differs, as in a preview, and whether
/// the factory layers differ.
///
/// # Errors
/// A generation does not exist (`not_found`); a generation, an object or
/// a factory file cannot be read.
pub fn generation_diff(
    store: &GenerationStore,
    layout: &Layout,
    a: GenerationId,
    b: GenerationId,
) -> Result<GenerationDiff, ChangeError> {
    let (old, new): (Manifest, Manifest) = (store.manifest(a)?, store.manifest(b)?);
    let factory = (old.factory_digest != new.factory_digest).then(|| FactoryStep {
        from: old.factory_digest.clone(),
        to: new.factory_digest.clone(),
    });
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
    Ok(GenerationDiff { factory, files })
}

/// A file's content as a diff shows it.
enum Shown<'a> {
    Text(&'a str),
    /// Text but for some bytes ([`escape`] writes those out).
    Escaped,
    /// Only its size and digest are shown.
    Binary,
}

impl<'a> Shown<'a> {
    /// What an approver can read must be shown, or a script would pass for
    /// a binary, unread and with no limit on its length, for one byte that
    /// is not text (F04 §3.2 rule 3). So content is binary only when it
    /// holds a NUL, does not start as a script the kernel runs (`#!`), and
    /// at least a tenth of it is not text, as in a compiled program or a
    /// compressed archive. A script with an archive behind it (a Python
    /// zipapp) is therefore shown, and past the limit can only be denied.
    fn of(bytes: &'a [u8]) -> Self {
        let nul = bytes.contains(&0);
        match std::str::from_utf8(bytes) {
            Ok(text) if !nul => Self::Text(text),
            _ if nul
                && !bytes.starts_with(b"#!")
                && not_text(bytes) >= bytes.len().div_ceil(10) =>
            {
                Self::Binary
            }
            _ => Self::Escaped,
        }
    }
}

/// How many bytes are no part of a text: invalid UTF-8, and control
/// characters but for tab, line feed and carriage return.
fn not_text(bytes: &[u8]) -> usize {
    let control = |b: &&u8| b.is_ascii_control() && !matches!(**b, b'\t' | b'\n' | b'\r');
    bytes
        .utf8_chunks()
        .map(|chunk| {
            chunk.valid().as_bytes().iter().filter(control).count() + chunk.invalid().len()
        })
        .sum()
}

/// `bytes` with every NUL and every byte that is not UTF-8 written `\xNN`,
/// `\` written `\\`, and what a reader's terminal or the CLI would write in
/// one of these ways itself (C1 controls, invisible characters) written
/// `\u{…}`, so that no two contents read the same; and how many bytes were
/// written `\xNN`.
fn escape(bytes: &[u8]) -> (String, usize) {
    let (mut out, mut escaped) = (String::with_capacity(bytes.len()), 0);
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\0' => {
                    out.push_str("\\x00");
                    escaped += 1;
                }
                '\\' => out.push_str("\\\\"),
                c if (c.is_control() && !c.is_ascii()) || andromeda_core::text::is_invisible(c) => {
                    let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
            escaped += 1;
        }
    }
    (out, escaped)
}

/// A path as a diff header shows it: quoted as git does when it holds a
/// control character, a character that hides or reorders text
/// ([`andromeda_core::text::is_invisible`]), a quote or a backslash, so
/// that a path cannot write lines of its own (a forged hunk) into what an
/// approver reads (#222 review), nor read as another path (a bidi or
/// zero-width spoof). The control and invisible characters are written as
/// their UTF-8 bytes in octal, as git's `core.quotePath` does.
fn header_path(path: &str) -> String {
    let hidden = |c: char| c.is_control() || andromeda_core::text::is_invisible(c);
    if !path.chars().any(|c| hidden(c) || c == '"' || c == '\\') {
        return path.to_owned();
    }
    let mut out = String::from('"');
    for c in path.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if hidden(c) => {
                let mut bytes = [0; 4];
                for b in c.encode_utf8(&mut bytes).bytes() {
                    let _ = write!(out, "\\{b:03o}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The two sides of a diff as text, and what its lines do not say
/// themselves: each note on a line that starts as no line of a diff does.
fn shown_texts<'a>(old: &'a [u8], new: &'a [u8]) -> (Cow<'a, str>, Cow<'a, str>, String) {
    let old_shown = Shown::of(old);
    if let (Shown::Text(old), Shown::Text(new)) = (&old_shown, Shown::of(new)) {
        return ((*old).into(), new.into(), String::new());
    }
    let mut notes = String::new();
    let (old_text, old_escaped) = if matches!(old_shown, Shown::Binary) {
        let _ = writeln!(
            notes,
            "… (the old content is binary, {} bytes: not shown)",
            old.len()
        );
        (String::new(), 0)
    } else {
        escape(old)
    };
    let (new_text, new_escaped) = escape(new);
    let _ = writeln!(
        notes,
        "… (not all text: \\ is shown as \\\\, other bytes as \\xNN: {old_escaped} old, \
         {new_escaped} new)"
    );
    (old_text.into(), new_text.into(), notes)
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
    let mode = after.map(|(m, _)| format!("{m:04o}"));
    let old_mode = match (before, after) {
        (Some((m1, _)), Some((m2, _))) if m1 != m2 => Some(format!("{m1:04o}")),
        _ => None,
    };
    // New content that can be shown is, whatever it replaces; with none (a
    // delete), it is the old content that counts.
    let counts = if after.is_some() { new } else { old };
    if matches!(Shown::of(counts), Shown::Binary) {
        return FileDiff {
            domain,
            path: path.to_owned(),
            op,
            is_text: false,
            diff: None,
            truncated: false,
            size: after.map(|(_, b)| b.len() as u64),
            sha256: after.map(|(_, b)| Digest::of(b)),
            mode,
            old_mode,
        };
    }
    let (old_text, new_text, notes) = shown_texts(old, new);
    let a = if before.is_some() {
        header_path(&format!("a/{path}"))
    } else {
        "/dev/null".into()
    };
    let b = if after.is_some() {
        header_path(&format!("b/{path}"))
    } else {
        "/dev/null".into()
    };
    let mut diff = TextDiff::configure()
        .deadline(Instant::now() + DIFF_TIMEOUT)
        .diff_lines(old_text.as_ref(), new_text.as_ref())
        .unified_diff()
        .header(&a, &b)
        .to_string();
    if diff.is_empty() {
        // No hunks (a delete of a path that has no content yet): the
        // operation is still shown.
        diff = format!("--- {a}\n+++ {b}\n");
    }
    // The mode, as git shows it: changed, of a new file, of a deleted one.
    let modes = match (before, after) {
        (Some((m1, _)), Some((m2, _))) if m1 != m2 => {
            format!("old mode {m1:04o}\nnew mode {m2:04o}\n")
        }
        (None, Some((m, _))) => format!("new file mode {m:04o}\n"),
        (Some((m, _)), None) => format!("deleted file mode {m:04o}\n"),
        _ => String::new(),
    };
    diff.insert_str(0, &(modes + &notes));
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
        mode,
        old_mode,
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
