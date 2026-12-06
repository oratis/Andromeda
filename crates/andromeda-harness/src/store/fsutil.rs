//! Durable writes for the store.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Write `bytes` to `path` atomically with `mode`: a temporary file created
/// exclusively next to it, synced, renamed into place, and the directory
/// synced. Readers see the old content or the new, never a part.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let tmp = tmp_of(path);
    // Only a crashed writer can have left this name (a live one never shares
    // it): a daemon that gets the same PID at every start would otherwise
    // fail on it at every start (#211 re-review).
    match fs::remove_file(&tmp) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    // Explicitly, whatever the umask.
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Make `dir` with `mode` if it does not exist; an existing one is left as
/// it is (its owner and mode are checked by whoever opens the store).
pub(crate) fn ensure_dir(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
            sync_dir(dir.parent().unwrap_or(Path::new(".")))
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

/// `.<name>.<pid>.<n>.tmp`: unique per writer, so two writers of the same
/// file (two `put`s of the same object) never share a temporary file.
fn tmp_of(path: &Path) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A crash between creating the temporary file and renaming it leaves
    /// the file behind, under the name the same process (same PID) will
    /// use again after a restart.
    #[test]
    fn a_temporary_file_left_by_a_crash_does_not_block_the_write() {
        let dir = std::env::temp_dir().join(format!("andromeda-fsutil-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("current");
        // The names the next writes will use.
        let next = tmp_of(&path);
        let n: u64 = next
            .to_string_lossy()
            .rsplit('.')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        for k in n..n + 256 {
            let name = format!(".current.{}.{k}.tmp", std::process::id());
            fs::write(dir.join(name), b"half").unwrap();
        }
        write_atomic(&path, b"whole", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"whole");
        let _ = fs::remove_dir_all(&dir);
    }
}
