//! SHA-256 content digests: object names, manifest entries and the factory
//! layer's tree digest.

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use andromeda_core::encoding::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// A SHA-256 digest as 64 lowercase hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

/// A string that is not 64 lowercase hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a sha256 digest (64 lowercase hex digits): {0:?}")]
pub struct InvalidDigest(pub String);

impl Digest {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(hex::encode(&Sha256::digest(bytes)))
    }

    /// # Errors
    /// `value` is not 64 lowercase hexadecimal digits.
    pub fn parse(value: &str) -> Result<Self, InvalidDigest> {
        if value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidDigest(value.to_owned()))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Digest {
    type Error = InvalidDigest;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A listing of labelled directory trees (each label a domain): one line
/// per regular file (label, relative path, mode bits, content digest) and
/// per symlink (its target), sorted, so it does not depend on the order the
/// file system lists them in. A root that does not exist counts as empty,
/// so a development layout without a factory layer still has a stable
/// listing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TreeIndex(Vec<String>);

impl TreeIndex {
    /// List `roots`.
    ///
    /// # Errors
    /// A tree cannot be read, or holds something other than directories,
    /// regular files and symlinks.
    pub fn of(roots: &[(&str, &Path)]) -> io::Result<Self> {
        let mut lines = Vec::new();
        for (label, root) in roots {
            match fs::symlink_metadata(root) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
                Ok(_) => walk(label, root, Path::new(""), &mut lines)?,
            }
        }
        lines.sort();
        Ok(Self(lines))
    }

    /// The digest of the listing: the factory layer's identity.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut hasher = Sha256::new();
        for line in &self.0 {
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
        }
        Digest(hex::encode(&hasher.finalize()))
    }

    /// `(label, path)` of every entry whose kind, mode, content or target
    /// differs between `self` and `other`, or that only one of them has.
    #[must_use]
    pub fn changed(&self, other: &Self) -> std::collections::BTreeSet<(String, String)> {
        let a = self.keyed();
        let b = other.keyed();
        a.keys()
            .chain(b.keys())
            .filter(|k| a.get(*k) != b.get(*k))
            .cloned()
            .collect()
    }

    /// `(label, path)` of every file and symlink in the listing.
    #[must_use]
    pub fn paths(&self) -> std::collections::BTreeSet<(String, String)> {
        self.keyed().into_keys().collect()
    }

    /// Whether `(label, path)` is a file or symlink in the listing.
    #[must_use]
    pub fn contains(&self, label: &str, path: &str) -> bool {
        self.keyed()
            .contains_key(&(label.to_owned(), path.to_owned()))
    }

    fn keyed(&self) -> std::collections::BTreeMap<(String, String), String> {
        self.0
            .iter()
            .filter_map(|line| {
                let mut parts = line.splitn(4, '\t');
                let (label, kind, path, rest) = (
                    parts.next()?,
                    parts.next()?,
                    parts.next()?,
                    parts.next().unwrap_or(""),
                );
                Some((
                    (label.to_owned(), path.to_owned()),
                    format!("{kind}\t{rest}"),
                ))
            })
            .collect()
    }
}

/// The digest of the directory trees `roots`: [`TreeIndex::digest`].
///
/// # Errors
/// As [`TreeIndex::of`].
pub fn tree_digest(roots: &[(&str, &Path)]) -> io::Result<Digest> {
    Ok(TreeIndex::of(roots)?.digest())
}

fn walk(label: &str, root: &Path, rel: &Path, out: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(root.join(rel))? {
        let entry = entry?;
        let path = rel.join(entry.file_name());
        let shown = path.to_string_lossy();
        let meta = fs::symlink_metadata(entry.path())?;
        let kind = meta.file_type();
        if kind.is_dir() {
            walk(label, root, &path, out)?;
        } else if kind.is_file() {
            let digest = Digest::of(&fs::read(entry.path())?);
            let mode = meta.permissions().mode() & 0o7777;
            out.push(format!("{label}\tfile\t{shown}\t{mode:o}\t{digest}"));
        } else if kind.is_symlink() {
            let target = fs::read_link(entry.path())?;
            out.push(format!(
                "{label}\tlink\t{shown}\t{}",
                target.to_string_lossy()
            ));
        } else {
            return Err(io::Error::other(format!(
                "{}: not a file, directory or symlink",
                entry.path().display()
            )));
        }
    }
    Ok(())
}
