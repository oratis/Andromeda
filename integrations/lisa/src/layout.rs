//! The authoritative list of tracked `LISA_HOME` paths (T11 §4.12).
//!
//! T08 classifies every LISA-domain path of a change, aligns generations and
//! scans for drift with [`classify`]; T04's LISA preflight (P2/P3) prepares
//! the structural and Ring 0 entries with [`crate::prepare`]. The table lives
//! here, once, as code: a path's category, ring, `HarnessKind`, expected
//! owner, group and modes, and what must restart when it changes.

use std::path::{Component, Path};

use andromeda_core::{HarnessKind, Ring};
use thiserror::Error;

/// How a path is governed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// A directory whose existence, owner and mode the kernel maintains.
    Structural,
    /// Ring 0 content written by `andromedad`, never part of a generation.
    Ring0Fixed,
    /// Ring 0 content shipped with the release (`plugins/andromeda/**`,
    /// `skills/andromeda-*/**`); a change touching it is `ring0_immutable`.
    Immutable,
    /// Generation content that only the capability store writes.
    Protected,
    /// Generation content LISA may also write (`skills/<slug>/SKILL.md`).
    Free,
    /// Never accepted: executable content that LISA would run in-process.
    Denied,
    /// LISA's own evolving state; not part of any generation.
    Untracked,
}

/// Which account a path belongs to. Names resolve through the deployment
/// configuration (00 §2.2); this code never hard-codes ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    /// `andromeda`, the trust kernel.
    Kernel,
    /// `lisa`, the harness.
    Harness,
}

/// Expected owner, group and modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ownership {
    /// `None` when either account may own it (a free `SKILL.md`).
    pub owner: Option<Account>,
    pub group: Account,
    /// Mode of directories at and below this path.
    pub dir_mode: Option<u32>,
    /// Mode of regular files at and below this path.
    pub file_mode: Option<u32>,
}

/// What keeps `lisa` from changing a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guard {
    /// Owner and mode: `lisa` cannot write, rename, remove or replace it.
    Permissions,
    /// `lisa` can rename, remove or replace it: its directory
    /// (`skills/<slug>/`, 2770) is group-writable without the sticky bit, so
    /// that LISA can write `SKILL.md` however it writes files. Only T08's
    /// drift scan restores it (T08 §4.9).
    DriftScan,
    /// Not protected: free content, LISA's own state, or never accepted.
    None,
}

/// What must be restarted after the path changes (T08 §4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// The `lisa` service.
    Lisa,
    /// Only the channel's own `serve --channels` service.
    ChannelService,
    None,
}

/// The classification of one path relative to `LISA_HOME`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub category: Category,
    /// `None` for structural, denied and untracked paths.
    pub ring: Option<Ring>,
    pub kind: Option<HarnessKind>,
    /// `None` for untracked and denied paths.
    pub ownership: Option<Ownership>,
    pub restart: Restart,
    /// What protects the path from `lisa`.
    pub guard: Guard,
    /// Why a path is denied.
    pub reason: Option<&'static str>,
}

/// A path that cannot be classified at all.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathError {
    #[error("{0:?} is not a relative path inside LISA_HOME")]
    NotRelative(String),
    #[error("{0:?} contains \".\", \"..\" or an empty segment")]
    NotNormal(String),
    #[error("{0:?} is not valid UTF-8")]
    NotUtf8(String),
}

/// The plugin directory that `andromeda` owns.
pub const ANDROMEDA_PLUGIN: &str = "plugins/andromeda";
/// Prefix of the Ring 0 system skills.
pub const SYSTEM_SKILL_PREFIX: &str = "andromeda-";

const KERNEL_LISA_SETGID_STICKY: Ownership = Ownership {
    owner: Some(Account::Kernel),
    group: Account::Harness,
    dir_mode: Some(0o3770),
    file_mode: None,
};

const KERNEL_ONLY_TREE: Ownership = Ownership {
    owner: Some(Account::Kernel),
    group: Account::Kernel,
    dir_mode: Some(0o755),
    file_mode: Some(0o644),
};

const KERNEL_LISA_CONFIG: Ownership = Ownership {
    owner: Some(Account::Kernel),
    group: Account::Harness,
    dir_mode: None,
    file_mode: Some(0o640),
};

fn classified(
    category: Category,
    ring: Option<Ring>,
    kind: Option<HarnessKind>,
    ownership: Option<Ownership>,
    restart: Restart,
) -> Classification {
    let guard = match category {
        Category::Structural | Category::Ring0Fixed | Category::Immutable | Category::Protected => {
            Guard::Permissions
        }
        Category::Free | Category::Denied | Category::Untracked => Guard::None,
    };
    Classification {
        category,
        ring,
        kind,
        ownership,
        restart,
        guard,
        reason: None,
    }
}

/// Splits and validates a path relative to `LISA_HOME`. `""` and `"."` are
/// the root.
///
/// # Errors
/// Returns a [`PathError`] for an absolute path, `.`/`..`/empty segments, or
/// non-UTF-8 text.
pub fn segments(path: &Path) -> Result<Vec<&str>, PathError> {
    let text = path
        .to_str()
        .ok_or_else(|| PathError::NotUtf8(path.to_string_lossy().into_owned()))?;
    if text.is_empty() || text == "." {
        return Ok(Vec::new());
    }
    if path.is_absolute() || text.starts_with('/') {
        return Err(PathError::NotRelative(text.to_owned()));
    }
    let trimmed = text.strip_suffix('/').unwrap_or(text);
    if trimmed
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(PathError::NotNormal(text.to_owned()));
    }
    Ok(trimmed.split('/').collect())
}

/// Whether `slug` is acceptable as a skill or plugin directory name:
/// lowercase, so `ANDROMEDA` cannot pose as `andromeda`, and not hidden.
#[must_use]
pub fn valid_skill_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    matches!(bytes.first(), Some(b'a'..=b'z' | b'0'..=b'9'))
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}

/// Classifies a path relative to `LISA_HOME` (T11 §4.12, row by row).
///
/// # Errors
/// Returns a [`PathError`] when the path is not a normal relative path.
#[allow(clippy::too_many_lines)] // One arm per row of the table.
pub fn classify(path: &Path) -> Result<Classification, PathError> {
    let segments = segments(path)?;
    let ring2 = Some(Ring::Ring2);
    Ok(match segments.as_slice() {
        [] | ["skills"] => classified(
            Category::Structural,
            None,
            None,
            Some(KERNEL_LISA_SETGID_STICKY),
            Restart::None,
        ),
        [".home", ..] => classified(
            Category::Ring0Fixed,
            Some(Ring::Ring0),
            None,
            Some(Ownership {
                owner: Some(Account::Kernel),
                group: Account::Harness,
                dir_mode: Some(0o750),
                file_mode: Some(0o640),
            }),
            Restart::Lisa,
        ),
        ["config.env"] => classified(
            Category::Ring0Fixed,
            Some(Ring::Ring0),
            None,
            Some(KERNEL_LISA_CONFIG),
            Restart::Lisa,
        ),
        ["plugins"] => classified(
            Category::Structural,
            None,
            None,
            Some(KERNEL_ONLY_TREE),
            Restart::None,
        ),
        ["plugins", "andromeda", ..] => classified(
            Category::Immutable,
            Some(Ring::Ring0),
            None,
            Some(KERNEL_ONLY_TREE),
            Restart::Lisa,
        ),
        ["plugins", name, ..] if !valid_skill_slug(name) => Classification {
            reason: Some("a plugin directory name must match ^[a-z0-9][a-z0-9._-]{0,63}$"),
            ..classified(Category::Denied, None, None, None, Restart::None)
        },
        ["plugins", _, ..] => classified(
            Category::Protected,
            ring2,
            Some(HarnessKind::Hook),
            Some(KERNEL_ONLY_TREE),
            Restart::Lisa,
        ),
        ["mcp.json"] => classified(
            Category::Protected,
            ring2,
            Some(HarnessKind::LisaConfig),
            Some(KERNEL_LISA_CONFIG),
            Restart::Lisa,
        ),
        ["channels.json"] => classified(
            Category::Protected,
            ring2,
            Some(HarnessKind::Channel),
            Some(KERNEL_LISA_CONFIG),
            Restart::ChannelService,
        ),
        ["heartbeat.json"] => classified(
            Category::Protected,
            ring2,
            Some(HarnessKind::Schedule),
            Some(KERNEL_LISA_CONFIG),
            Restart::None,
        ),
        ["skills", slug, ..] if slug.starts_with(SYSTEM_SKILL_PREFIX) => classified(
            Category::Immutable,
            Some(Ring::Ring0),
            None,
            Some(KERNEL_ONLY_TREE),
            Restart::None,
        ),
        ["skills", slug, ..] if !valid_skill_slug(slug) => Classification {
            reason: Some("a skill directory name must match ^[a-z0-9][a-z0-9._-]{0,63}$"),
            ..classified(Category::Denied, None, None, None, Restart::None)
        },
        ["skills", _] => classified(
            Category::Structural,
            None,
            None,
            Some(Ownership {
                owner: Some(Account::Kernel),
                group: Account::Harness,
                dir_mode: Some(0o2770),
                file_mode: None,
            }),
            Restart::None,
        ),
        ["skills", _, "SKILL.md"] => classified(
            Category::Free,
            ring2,
            Some(HarnessKind::Skill),
            Some(Ownership {
                owner: None,
                group: Account::Harness,
                dir_mode: None,
                file_mode: Some(0o660),
            }),
            Restart::None,
        ),
        ["skills", _, "tool.js" | "approved.json"] => Classification {
            reason: Some(
                "executable skills (tool.js and its approved.json) would run inside the LISA \
                 process; add a harness tool instead",
            ),
            ..classified(Category::Denied, None, None, None, Restart::None)
        },
        ["skills", _, ..] => Classification {
            guard: Guard::DriftScan,
            ..classified(
                Category::Protected,
                ring2,
                Some(HarnessKind::Skill),
                Some(Ownership {
                    owner: Some(Account::Kernel),
                    group: Account::Harness,
                    dir_mode: Some(0o750),
                    file_mode: Some(0o640),
                }),
                Restart::None,
            )
        },
        _ => classified(Category::Untracked, None, None, None, Restart::None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(path: &str) -> Classification {
        classify(Path::new(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
    }

    /// T11 §4.12, row by row.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_tracked_path_table_is_locked() {
        use Category::{Denied, Free, Immutable, Protected, Ring0Fixed, Structural, Untracked};
        for (path, category, ring, kind, mode, restart) in [
            (
                "",
                Structural,
                None,
                None,
                (Some(0o3770), None),
                Restart::None,
            ),
            (
                ".home",
                Ring0Fixed,
                Some(Ring::Ring0),
                None,
                (Some(0o750), Some(0o640)),
                Restart::Lisa,
            ),
            (
                ".home/.bash_profile",
                Ring0Fixed,
                Some(Ring::Ring0),
                None,
                (Some(0o750), Some(0o640)),
                Restart::Lisa,
            ),
            (
                "config.env",
                Ring0Fixed,
                Some(Ring::Ring0),
                None,
                (None, Some(0o640)),
                Restart::Lisa,
            ),
            (
                "plugins",
                Structural,
                None,
                None,
                (Some(0o755), Some(0o644)),
                Restart::None,
            ),
            (
                "plugins/andromeda/hooks/hooks.json",
                Immutable,
                Some(Ring::Ring0),
                None,
                (Some(0o755), Some(0o644)),
                Restart::Lisa,
            ),
            (
                "plugins/other/hooks/hooks.json",
                Protected,
                Some(Ring::Ring2),
                Some(HarnessKind::Hook),
                (Some(0o755), Some(0o644)),
                Restart::Lisa,
            ),
            (
                "mcp.json",
                Protected,
                Some(Ring::Ring2),
                Some(HarnessKind::LisaConfig),
                (None, Some(0o640)),
                Restart::Lisa,
            ),
            (
                "channels.json",
                Protected,
                Some(Ring::Ring2),
                Some(HarnessKind::Channel),
                (None, Some(0o640)),
                Restart::ChannelService,
            ),
            (
                "heartbeat.json",
                Protected,
                Some(Ring::Ring2),
                Some(HarnessKind::Schedule),
                (None, Some(0o640)),
                Restart::None,
            ),
            (
                "skills",
                Structural,
                None,
                None,
                (Some(0o3770), None),
                Restart::None,
            ),
            (
                "skills/andromeda-system/SKILL.md",
                Immutable,
                Some(Ring::Ring0),
                None,
                (Some(0o755), Some(0o644)),
                Restart::None,
            ),
            (
                "skills/weekly-report",
                Structural,
                None,
                None,
                (Some(0o2770), None),
                Restart::None,
            ),
            (
                "skills/weekly-report/SKILL.md",
                Free,
                Some(Ring::Ring2),
                Some(HarnessKind::Skill),
                (None, Some(0o660)),
                Restart::None,
            ),
            (
                "skills/weekly-report/tool.js",
                Denied,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "skills/weekly-report/approved.json",
                Denied,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "skills/weekly-report/templates/a.md",
                Protected,
                Some(Ring::Ring2),
                Some(HarnessKind::Skill),
                (Some(0o750), Some(0o640)),
                Restart::None,
            ),
            (
                "warden/rules.json",
                Untracked,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "memory/notes.md",
                Untracked,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "soul/seed.json",
                Untracked,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "sessions/x.jsonl",
                Untracked,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "task-workspaces/1/out",
                Untracked,
                None,
                None,
                (None, None),
                Restart::None,
            ),
            (
                "improvements/active/x/SKILL.md",
                Untracked,
                None,
                None,
                (None, None),
                Restart::None,
            ),
        ] {
            let found = class(path);
            assert_eq!(found.category, category, "{path}");
            assert_eq!(found.ring, ring, "{path}");
            assert_eq!(found.kind, kind, "{path}");
            assert_eq!(
                found
                    .ownership
                    .map_or((None, None), |o| (o.dir_mode, o.file_mode)),
                mode,
                "{path}"
            );
            assert_eq!(found.restart, restart, "{path}");
        }
    }

    #[test]
    fn owners_follow_the_table() {
        assert_eq!(class("").ownership.unwrap().owner, Some(Account::Kernel));
        assert_eq!(class("").ownership.unwrap().group, Account::Harness);
        assert_eq!(
            class("plugins/andromeda").ownership.unwrap().group,
            Account::Kernel
        );
        assert_eq!(class("mcp.json").ownership.unwrap().group, Account::Harness);
        assert_eq!(class("skills/x/SKILL.md").ownership.unwrap().owner, None);
    }

    /// #119 review: kernel files under `skills/<slug>/` (2770, no sticky)
    /// can be renamed or replaced by `lisa`; the table says so instead of
    /// claiming permissions protect them.
    #[test]
    fn guards_follow_the_directory_modes() {
        for (path, guard) in [
            ("", Guard::Permissions),
            ("config.env", Guard::Permissions),
            (".home/.bashrc", Guard::Permissions),
            ("mcp.json", Guard::Permissions),
            ("plugins/other/hooks/hooks.json", Guard::Permissions),
            ("skills/andromeda-system/SKILL.md", Guard::Permissions),
            ("skills/weekly-report", Guard::Permissions),
            ("skills/weekly-report/templates/a.md", Guard::DriftScan),
            ("skills/weekly-report/SKILL.md", Guard::None),
            ("memory/notes.md", Guard::None),
            ("skills/x/tool.js", Guard::None),
        ] {
            assert_eq!(class(path).guard, guard, "{path}");
        }
    }

    #[test]
    fn plugin_names_are_checked_like_skill_names() {
        for bad in [
            "plugins/.x/hooks/hooks.json",
            "plugins/ANDROMEDA/hooks/hooks.json",
            "plugins/a b",
        ] {
            let found = class(bad);
            assert_eq!(found.category, Category::Denied, "{bad}");
            assert!(found.reason.unwrap().contains("plugin directory"), "{bad}");
        }
        assert_eq!(class("plugins/my-hooks/x").category, Category::Protected);
    }

    #[test]
    fn denied_paths_say_why() {
        assert!(
            class("skills/x/tool.js")
                .reason
                .unwrap()
                .contains("inside the LISA process")
        );
        let bad = class("skills/Bad Name/SKILL.md");
        assert_eq!(bad.category, Category::Denied);
        assert!(bad.reason.unwrap().contains("skill directory"));
        assert_eq!(class("skills/.hidden").category, Category::Denied);
    }

    #[test]
    fn abnormal_paths_are_rejected() {
        for bad in [
            "/etc/passwd",
            "../kernel/secrets",
            "skills/../config.env",
            "skills//x",
            "./mcp.json",
            "skills/./x",
        ] {
            assert!(classify(Path::new(bad)).is_err(), "{bad}");
        }
        assert_eq!(
            class("skills/").category,
            Category::Structural,
            "a trailing slash is fine"
        );
    }
}
