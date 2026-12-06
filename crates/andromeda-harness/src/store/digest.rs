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

/// The digest of the directory trees `roots` (each with a label, such as a
/// domain): every regular file's label, relative path, mode bits and content
/// digest, and every symlink's target, sorted by path, so the result does
/// not depend on the order the file system lists them in. A root that does
/// not exist counts as empty, so a development layout without a factory
/// layer still has a stable digest.
///
/// # Errors
/// A tree cannot be read, or holds something other than directories,
/// regular files and symlinks.
pub fn tree_digest(roots: &[(&str, &Path)]) -> io::Result<Digest> {
    let mut lines = Vec::new();
    for (label, root) in roots {
        match fs::symlink_metadata(root) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
            Ok(_) => walk(label, root, Path::new(""), &mut lines)?,
        }
    }
    lines.sort();
    let mut hasher = Sha256::new();
    for line in &lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    Ok(Digest(hex::encode(&hasher.finalize())))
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
