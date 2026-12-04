use andromeda_core::normalized_absolute;
use serde::Serialize;
use std::path::{Path, PathBuf};

use crate::paths::path_starts_with;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathVars {
    pub andromeda_home: PathBuf,
    pub workspace: PathBuf,
    pub lisa_home: PathBuf,
    pub aliases: Vec<(PathBuf, PathBuf)>,
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    if path.to_str().is_none_or(|p| p.contains('\0')) {
        return Err("non-UTF8 or NUL path".into());
    }
    normalized_absolute(path)
        .ok_or_else(|| format!("expected normalized absolute path: {}", path.display()))
}

fn remap(path: &Path, source: &Path, target: &Path) -> Option<PathBuf> {
    path_starts_with(path, source).then(|| {
        let tail: PathBuf = path
            .components()
            .skip(source.components().count())
            .collect();
        target.join(tail)
    })
}

impl PathVars {
    pub(super) fn checked(&self) -> Result<Self, String> {
        let mut aliases: Vec<_> = self
            .aliases
            .iter()
            .map(|(a, c)| Ok((absolute(a)?, absolute(c)?)))
            .collect::<Result<_, String>>()?;
        aliases.sort_by(|(a, _), (b, _)| {
            b.components()
                .count()
                .cmp(&a.components().count())
                .then_with(|| a.cmp(b))
        });
        for (i, (alias, canonical)) in aliases.iter().enumerate() {
            if aliases
                .iter()
                .any(|(other, _)| path_starts_with(canonical, other))
                || aliases[..i].iter().any(|(other, _)| {
                    alias.components().count() == other.components().count()
                        && path_starts_with(alias, other)
                })
            {
                return Err("ambiguous or chained path alias".into());
            }
        }
        Ok(Self {
            andromeda_home: absolute(&self.andromeda_home)?,
            workspace: absolute(&self.workspace)?,
            lisa_home: absolute(&self.lisa_home)?,
            aliases,
        })
    }

    /// Canonical path used in rule compilation and subsequent action matching.
    ///
    /// # Errors
    /// Rejects paths outside the filesystem root or invalid variable syntax.
    pub fn policy_path(&self, path: &Path) -> Result<PathBuf, String> {
        let mut path = absolute(path)?;
        // checked() forbids an alias target equal to or below another source.
        // A subsequent match must therefore consume another trailing component.
        // The bound also makes directly constructed, unchecked PathVars fail closed.
        for _ in 0..=path.components().count() {
            let mapped = self
                .aliases
                .iter()
                .find_map(|(source, target)| remap(&path, source, target));
            let Some(next) = mapped else { return Ok(path) };
            path = next;
        }
        Err("non-terminating path alias mapping".into())
    }

    fn expand_variables(&self, path: &Path) -> Result<PathBuf, String> {
        let value = path.to_str().ok_or("non-UTF8 rule path")?;
        let value = if value.starts_with("${") {
            let (var, suffix) = value.split_once('}').ok_or("unclosed path variable")?;
            if !suffix.is_empty() && !suffix.starts_with('/') {
                return Err("path variable must be an entire component".into());
            }
            let root = match var {
                "${andromeda_home" => &self.andromeda_home,
                "${workspace" => &self.workspace,
                "${lisa_home" => &self.lisa_home,
                _ => return Err(format!("unknown path variable: {var}}}")),
            };
            root.join(suffix.trim_start_matches('/'))
        } else {
            path.to_owned()
        };
        if value.to_str().is_none_or(|v| v.contains("${")) {
            return Err("unexpected path variable".into());
        }
        absolute(&value)
    }

    pub(super) fn expand(&self, path: &Path) -> Result<PathBuf, String> {
        self.policy_path(&self.expand_variables(path)?)
    }

    pub(super) fn deny_root(&self, path: &Path) -> Result<PathBuf, String> {
        let original = self.expand_variables(path)?;
        let protected = self.policy_path(&original)?;
        let inside = |p: &Path| path_starts_with(p, &protected);
        let conflict = || {
            format!(
                "path aliases would lose the protected root {}",
                original.display()
            )
        };

        for (source, target) in &self.aliases {
            // A broader alias gives another spelling of the protected root.
            // It must still be protected if a more specific alias takes priority.
            if let Some(view) = remap(&original, source, target)
                && !inside(&self.policy_path(&view)?)
            {
                return Err(conflict());
            }
            // Compare each mapping boundary both directly and through enclosing
            // aliases. Within a boundary all suffixes are copied component-wise.
            let mut in_scope = path_starts_with(source, &original) || inside(source);
            for (parent, base) in &self.aliases {
                if parent.components().count() < source.components().count()
                    && let Some(view) = remap(source, parent, base)
                    && (inside(&view)
                        || path_starts_with(&view, &original)
                        || inside(&self.policy_path(&view)?))
                {
                    in_scope = true;
                    break;
                }
            }
            if in_scope && !inside(target) {
                return Err(conflict());
            }
        }
        Ok(protected)
    }
}
