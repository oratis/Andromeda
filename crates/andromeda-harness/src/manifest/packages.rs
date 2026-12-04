//! `harness/packages.toml` (T08 §4.3): the declared system package set.
//! A change only runs the difference, in manifest order.

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::PackageManager;
use serde::Deserialize;

use super::{ManifestError, parse, schema_one};

const FILE: &str = "packages.toml";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageEntry {
    pub name: String,
    /// Omitted: whatever the repository currently has.
    pub version: Option<String>,
    /// npm only: install globally.
    #[serde(default)]
    pub global: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagesToml {
    pub schema: u32,
    #[serde(default)]
    pub apt: Vec<PackageEntry>,
    #[serde(default)]
    pub pkg: Vec<PackageEntry>,
    #[serde(default)]
    pub npm: Vec<PackageEntry>,
    #[serde(default)]
    pub pip: Vec<PackageEntry>,
    #[serde(default)]
    pub cargo: Vec<PackageEntry>,
}

/// The T01 package name rule: `^[A-Za-z0-9@][A-Za-z0-9+._/@-]{0,127}$`.
#[must_use]
pub fn valid_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 128
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'@')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+._/@-".contains(b))
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._:~-".contains(&b))
}

/// What the T01 rule lets through but a manager would read as something
/// else, so the preview would not show what runs.
fn manager_rule(manager: PackageManager, e: &PackageEntry) -> Option<&'static str> {
    let name = e.name.as_str();
    match manager {
        // apt reads a trailing `-` as "remove" and `+` as "install"; Debian
        // names are lowercase letters, digits, `+`, `-` and `.`.
        PackageManager::Apt
            if name.ends_with(['-', '+'])
                || !name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b)
                }) =>
        {
            Some("is not a Debian package name")
        }
        // pip reads a name with `/` as a path and `@` as a direct reference.
        PackageManager::Pip if name.contains(['/', '@']) => Some("is not a PyPI project name"),
        // npm versions like `npm:other` or `file:..` install something else.
        PackageManager::Npm if e.version.as_deref().is_some_and(|v| v.contains(':')) => {
            Some("version must be a plain version, not an alias or a location")
        }
        _ => None,
    }
}

/// The identity of an installation: the manager, the name as the manager
/// compares it (PEP 503 for pip, case-insensitive elsewhere) and, for npm,
/// whether it is global.
fn identity(manager: PackageManager, e: &PackageEntry) -> (u8, String, bool) {
    let name = if manager == PackageManager::Pip {
        let mut out = String::new();
        for part in e
            .name
            .to_ascii_lowercase()
            .split(['-', '_', '.'])
            .filter(|p| !p.is_empty())
        {
            if !out.is_empty() {
                out.push('-');
            }
            out.push_str(part);
        }
        out
    } else {
        e.name.to_ascii_lowercase()
    };
    (manager as u8, name, e.global)
}

/// One declared package with its manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared<'a> {
    pub manager: PackageManager,
    pub entry: &'a PackageEntry,
}

/// What a change between two package sets runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageDiff {
    /// New or changed (version or `global`) entries, in the new manifest's order.
    pub install: Vec<(PackageManager, PackageEntry)>,
    /// Entries no longer declared, in the old manifest's order.
    pub remove: Vec<(PackageManager, PackageEntry)>,
}

impl PackageDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.install.is_empty() && self.remove.is_empty()
    }
}

impl PackagesToml {
    /// Parse and validate.
    ///
    /// # Errors
    /// Syntax, unknown keys or a violated rule.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let manifest: Self = parse(FILE, text)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Every entry with its manager, in table order (apt, pkg, npm, pip, cargo).
    pub fn entries(&self) -> impl Iterator<Item = Declared<'_>> {
        [
            (PackageManager::Apt, &self.apt),
            (PackageManager::Pkg, &self.pkg),
            (PackageManager::Npm, &self.npm),
            (PackageManager::Pip, &self.pip),
            (PackageManager::Cargo, &self.cargo),
        ]
        .into_iter()
        .flat_map(|(manager, entries)| entries.iter().map(move |entry| Declared { manager, entry }))
    }

    /// # Errors
    /// The first violated rule.
    pub fn validate(&self) -> Result<(), ManifestError> {
        schema_one(FILE, self.schema)?;
        let mut seen = BTreeSet::new();
        for d in self.entries() {
            let manager = serde_json::to_value(d.manager)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let e = d.entry;
            if !valid_package_name(&e.name) {
                return Err(ManifestError::new(
                    FILE,
                    format!("[[{manager}]] \"{}\" is not a package name", e.name),
                ));
            }
            if let Some(v) = &e.version
                && !valid_version(v)
            {
                return Err(ManifestError::new(
                    FILE,
                    format!("[[{manager}]] {}: version \"{v}\" is not valid", e.name),
                ));
            }
            if e.global && d.manager != PackageManager::Npm {
                return Err(ManifestError::new(
                    FILE,
                    format!("[[{manager}]] {}: global is only for npm", e.name),
                ));
            }
            if let Some(why) = manager_rule(d.manager, e) {
                return Err(ManifestError::new(
                    FILE,
                    format!("[[{manager}]] \"{}\" {why}", e.name),
                ));
            }
            if !seen.insert(identity(d.manager, e)) {
                return Err(ManifestError::new(
                    FILE,
                    format!("[[{manager}]] {} is declared twice", e.name),
                ));
            }
        }
        Ok(())
    }

    /// The installs and removals that turn `old` into `new`. An entry is
    /// identified by manager, normalized name and (npm) scope, so moving a
    /// package between global and local removes one installation and adds
    /// the other, and respelling a pip name changes nothing.
    #[must_use]
    pub fn diff(old: &Self, new: &Self) -> PackageDiff {
        let key = |d: &Declared<'_>| identity(d.manager, d.entry);
        let old_entries: BTreeMap<_, _> = old.entries().map(|d| (key(&d), d)).collect();
        let new_keys: BTreeSet<_> = new.entries().map(|d| key(&d)).collect();
        let mut diff = PackageDiff::default();
        for n in new.entries() {
            let unchanged = old_entries
                .get(&key(&n))
                .is_some_and(|o| o.entry.version == n.entry.version);
            if !unchanged {
                diff.install.push((n.manager, n.entry.clone()));
            }
        }
        for o in old.entries() {
            if !new_keys.contains(&key(&o)) {
                diff.remove.push((o.manager, o.entry.clone()));
            }
        }
        diff
    }
}
