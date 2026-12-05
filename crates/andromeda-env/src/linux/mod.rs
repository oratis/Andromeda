//! Linux probes (T07 §4.3). They only read through `HostFs`, so they are
//! compiled and tested on every platform against fixture trees.

pub mod boundary;
pub mod cgroup;
pub mod kernel;
pub mod mountinfo;
pub mod mounts;

use std::io;
use std::path::Path;
use std::str::FromStr;

use crate::hostfs::HostFs;

/// Read a file that may legitimately be absent: `Ok(None)` when it does not
/// exist. Every other failure (permission, size, encoding, not a regular
/// file) is an error, never "absent" (T07 §4.12).
///
/// # Errors
/// Anything but a missing file.
pub(crate) fn read_optional(
    fs: &dyn HostFs,
    path: &Path,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    match fs.read(path, max_bytes) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// [`read_optional`] that appends a failure to `notes` and returns `None`
/// for it, so the caller treats it as no evidence, not as absence.
pub(crate) fn read_noted(
    fs: &dyn HostFs,
    path: &Path,
    max_bytes: usize,
    notes: &mut Vec<String>,
) -> Option<String> {
    read_optional(fs, path, max_bytes).unwrap_or_else(|err| {
        notes.push(unreadable(path, &err));
        None
    })
}

/// The note for a file that exists but could not be read.
pub(crate) fn unreadable(path: &Path, err: &io::Error) -> String {
    format!("{}: unreadable ({err})", path.display())
}

/// A non-empty run of ASCII digits: no sign, no spaces.
pub(crate) fn decimal<T: FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}
