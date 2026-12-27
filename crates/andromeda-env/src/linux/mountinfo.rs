//! `/proc/self/mountinfo` parsing (proc(5)). The table is read as bytes:
//! the kernel escapes only space, tab, newline and backslash, so a FUSE or
//! removable-media mount point can hold any byte, and one such byte must
//! not make the whole table unreadable.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::hostfs::HostFs;

/// This process's mount table.
pub const PATH: &str = "/proc/self/mountinfo";

/// Read limit for `/proc/self/mountinfo`, far above an ordinary probed
/// file: overlay lines carry every layer path, and a host that runs many
/// containers lists all their mounts. A larger table is a read error, never
/// a silently truncated one.
pub const MAX_BYTES: usize = 4 << 20;

/// One mountinfo line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// Where it is mounted, with octal escapes decoded.
    pub mount_point: PathBuf,
    /// The source path inside its filesystem (`/` for a whole filesystem).
    pub root: String,
    /// `major:minor` of the filesystem, as the kernel writes it. Two mounts
    /// with the same value are of the same filesystem, so their roots are
    /// paths in the same tree.
    pub device: String,
    pub fstype: String,
    pub source: String,
    /// Per-superblock options; for cgroup v1 they name the controllers.
    pub super_options: String,
}

/// Decode the `\040`-style octal escapes the kernel writes for space, tab,
/// newline and backslash.
fn unescape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..=i + 3]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = bytes[i + 1..=i + 3]
                .iter()
                .fold(0_u32, |acc, b| acc * 8 + u32::from(b - b'0'));
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

#[cfg(unix)]
fn path_from(bytes: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(OsString::from_vec(bytes))
}

#[cfg(not(unix))]
fn path_from(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read and parse this process's mount table: `(entries, malformed lines)`.
///
/// # Errors
/// The table is missing, unreadable, not a regular file or larger than
/// [`MAX_BYTES`]. Bytes that are not UTF-8 are no error.
pub fn read(fs: &dyn HostFs) -> io::Result<(Vec<MountEntry>, usize)> {
    Ok(parse(&fs.read_bytes(Path::new(PATH), MAX_BYTES)?))
}

/// Parse a mount table. Malformed lines are skipped and counted. Mount
/// points keep their bytes exactly; the other fields are shown with
/// replacement characters where they are not UTF-8.
#[must_use]
pub fn parse<T: AsRef<[u8]> + ?Sized>(table: &T) -> (Vec<MountEntry>, usize) {
    let text = |field: &[u8]| String::from_utf8_lossy(field).into_owned();
    let mut entries = Vec::new();
    let mut malformed = 0;
    for line in table
        .as_ref()
        .split(|b| *b == b'\n')
        .filter(|l| !l.trim_ascii().is_empty())
    {
        // id parent major:minor root mount_point options [optional...] - fstype source super
        let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
        let Some(dash) = fields.iter().position(|f| *f == b"-") else {
            malformed += 1;
            continue;
        };
        if dash < 6 || fields.len() < dash + 3 {
            malformed += 1;
            continue;
        }
        entries.push(MountEntry {
            mount_point: path_from(unescape(fields[4])),
            root: text(&unescape(fields[3])),
            device: text(fields[2]),
            fstype: text(fields[dash + 1]),
            source: text(&unescape(fields[dash + 2])),
            super_options: fields.get(dash + 3).map(|f| text(f)).unwrap_or_default(),
        });
    }
    (entries, malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_and_escapes_are_decoded() {
        let text = "\
36 35 0:30 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/l
37 36 0:31 / /proc rw,nosuid shared:2 - proc proc rw
40 36 8:1 /home/alice/my\\040code /workspace rw - ext4 /dev/sda1 rw
41 36 8:1 / /mnt rw - ext4
garbage line
";
        let (entries, malformed) = parse(text);
        assert_eq!(malformed, 2);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].fstype, "overlay");
        assert_eq!(entries[0].mount_point, PathBuf::from("/"));
        assert_eq!(entries[2].root, "/home/alice/my code");
        assert_eq!(entries[2].device, "8:1");
        assert_eq!(entries[0].device, "0:30");
        assert_eq!(entries[2].mount_point, PathBuf::from("/workspace"));
        assert_eq!(entries[2].source, "/dev/sda1");
        assert_eq!(entries[2].super_options, "rw");
    }

    #[cfg(unix)]
    #[test]
    fn a_byte_that_is_not_utf8_keeps_the_table() {
        use std::os::unix::ffi::OsStrExt;
        let table = b"36 35 0:30 / / rw - overlay overlay rw\n\
            60 36 0:50 / /media/caf\xe9 rw - fuse.udisks2 /dev/sdb1 rw\n\
            40 36 8:1 /home/alice /workspace rw - ext4 /dev/sda1 rw\n";
        let (entries, malformed) = parse(table);
        assert_eq!((entries.len(), malformed), (3, 0));
        assert_eq!(
            entries[1].mount_point.as_os_str().as_bytes(),
            b"/media/caf\xe9"
        );
        assert_eq!(entries[2].root, "/home/alice");
    }
}
