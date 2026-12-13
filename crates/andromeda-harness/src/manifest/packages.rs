//! `harness/packages.toml` (T08 §4.3): the declared system package set.
//! A change only runs the difference, in manifest order.

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::PackageManager;
use serde::{Deserialize, Serialize};

use super::{ManifestError, parse, schema_one};

const FILE: &str = "packages.toml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// `[A-Za-z0-9+._:~-]`, at most 64 bytes, and not starting with `-`: no
/// version is spelled that way, and a manager that takes the version as an
/// argument of its own (`cargo install --version`) could read it as an
/// option (T08-10).
fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && !version.starts_with('-')
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._:~-".contains(&b))
}

/// What the T01 rule lets through but a manager would read as something
/// else, so the preview would not show what runs.
fn manager_rule(manager: PackageManager, e: &PackageEntry) -> Option<&'static str> {
    let name = e.name.as_str();
    let version = e.version.as_deref();
    let archive = |s: &str| {
        let lower = s.to_ascii_lowercase();
        [".tgz", ".tar", ".tar.gz", ".tar.bz2", ".zip", ".whl"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
    };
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
        // pip: PEP 508 names only. `/` is a path, `@` a direct reference,
        // and an archive name may install a local file.
        PackageManager::Pip if !pep508_name(name) || archive(name) => {
            Some("is not a PyPI project name")
        }
        // `name==1.0.whl` ends in an archive suffix too, and pip installs a
        // local file of that name when one exists (T08-10).
        PackageManager::Pip if version.is_some_and(archive) => {
            Some("version must be a plain version, not an archive name")
        }
        // npm: `name` or `@scope/name`. Any other `/` is a GitHub shorthand,
        // an `@` after the start smuggles in a spec, an archive name is a file.
        PackageManager::Npm if !npm_name(name) || archive(name) => {
            Some("is not an npm package name")
        }
        // npm versions like `npm:other`, `file:..`, `..` or `x.tgz` install
        // something else than the named package.
        PackageManager::Npm
            if version.is_some_and(|v| v.contains(':') || v.starts_with('.') || archive(v)) =>
        {
            Some("version must be a plain version, not an alias or a location")
        }
        _ => None,
    }
}

/// A PEP 508 project name: ASCII letters and digits, with `.`, `_` and `-`
/// only between them.
fn pep508_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let edge = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
    edge(bytes.first())
        && edge(bytes.last())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
}

/// `name` or `@scope/name`, each part from npm's allowed characters (legacy
/// mixed-case names included).
fn npm_name(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && !p.starts_with('_')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    };
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, rest)| part(scope) && part(rest)),
        None => part(name),
    }
}

/// The identity of an installation: the manager, the name as the manager
/// compares it (PEP 503 for pip; npm is case-sensitive, because legacy
/// mixed-case names like `JSONStream` are distinct packages; apt, pkg and
/// cargo names are compared without case) and, for npm, whether it is
/// global.
pub(crate) fn identity(manager: PackageManager, e: &PackageEntry) -> (u8, String, bool) {
    let name = match manager {
        PackageManager::Pip => {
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
        }
        PackageManager::Npm => e.name.clone(),
        _ => e.name.to_ascii_lowercase(),
    };
    (manager as u8, name, e.global)
}

/// The table name of a manager in `packages.toml`.
#[must_use]
pub fn manager_name(manager: PackageManager) -> &'static str {
    match manager {
        PackageManager::Apt => "apt",
        PackageManager::Pkg => "pkg",
        PackageManager::Npm => "npm",
        PackageManager::Pip => "pip",
        PackageManager::Cargo => "cargo",
        PackageManager::Other => "other",
    }
}

/// Every rule of one entry on its own: the T01 name, the version, `global`
/// only for npm, and the manager's own spellings. T08-10 runs it again on
/// each entry it builds a command line from.
pub(crate) fn check_entry(manager: PackageManager, e: &PackageEntry) -> Result<(), String> {
    if !valid_package_name(&e.name) {
        return Err(format!("\"{}\" is not a package name", e.name));
    }
    if let Some(v) = &e.version
        && !valid_version(v)
    {
        return Err(format!("{}: version \"{v}\" is not valid", e.name));
    }
    if e.global && manager != PackageManager::Npm {
        return Err(format!("{}: global is only for npm", e.name));
    }
    if let Some(why) = manager_rule(manager, e) {
        return Err(format!("\"{}\" {why}", e.name));
    }
    Ok(())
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
    /// The old entries that `install` entries change the version of, in
    /// the old manifest's order. Their package was declared before the
    /// change, so a rollback never uninstalls it (T08-10).
    pub replaced: Vec<(PackageManager, PackageEntry)>,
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
            let manager = manager_name(d.manager);
            let e = d.entry;
            if let Err(why) = check_entry(d.manager, e) {
                return Err(ManifestError::new(FILE, format!("[[{manager}]] {why}")));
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
        let mut changed = BTreeSet::new();
        for n in new.entries() {
            match old_entries.get(&key(&n)) {
                Some(o) if o.entry.version == n.entry.version => {}
                found => {
                    if found.is_some() {
                        changed.insert(key(&n));
                    }
                    diff.install.push((n.manager, n.entry.clone()));
                }
            }
        }
        for o in old.entries() {
            if !new_keys.contains(&key(&o)) {
                diff.remove.push((o.manager, o.entry.clone()));
            } else if changed.contains(&key(&o)) {
                diff.replaced.push((o.manager, o.entry.clone()));
            }
        }
        diff
    }
}
