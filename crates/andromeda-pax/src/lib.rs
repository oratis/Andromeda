//! A strict, minimal POSIX pax (`ustar` with extended headers) archive
//! reader and writer: the archive layer of `andromeda state export|import`
//! (F07 §5.3, T10-18).
//!
//! Only what a state export holds is written or accepted: regular files and
//! directories, each with a relative path, permission bits and an owner
//! name. The reader refuses everything else rather than guess (Track C's
//! rule for archives):
//! - entry types other than a regular file (`0`), a directory (`5`) and a
//!   per-entry extended header (`x`): links, devices, fifos, GNU long names,
//!   global headers, sparse files;
//! - extended-header keys other than `path` and `size` (so `GNU.sparse.*`
//!   too), an extended header not followed by a file or directory;
//! - absolute paths, `.`, `..` and empty components, NUL, paths that are
//!   not UTF-8 or longer than [`MAX_PATH`], the same path twice;
//! - headers with a bad checksum, magic or number field (base-256 numbers
//!   included), a link name, a directory with data, sizes above
//!   [`MAX_FILE`] or extended headers above [`MAX_PAX`];
//! - data that ends early, non-zero padding, a missing end marker, and any
//!   non-zero byte after it.

use std::collections::HashSet;
use std::fmt;
use std::io::{self, Read, Write};

/// One block.
const BLOCK: usize = 512;
/// The longest path accepted or written (T08's manifest limit).
pub const MAX_PATH: usize = 4096;
/// The largest file accepted: 64 GiB.
pub const MAX_FILE: u64 = 64 << 30;
/// The largest extended header accepted.
pub const MAX_PAX: u64 = 64 << 10;

/// An entry's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
}

/// One entry's header: its data (for a file) follows, read with
/// [`Reader::copy_data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Relative, `/`-separated, without a trailing `/`.
    pub path: String,
    pub kind: Kind,
    /// Permission bits, `0o7777` at most.
    pub mode: u32,
    /// The owner name (`uname`).
    pub owner: String,
    /// Data bytes: 0 for a directory.
    pub size: u64,
}

/// Why an archive cannot be read or written.
#[derive(Debug)]
pub enum PaxError {
    Io(io::Error),
    /// Not what this format accepts; `offset` is the byte where it starts.
    Refused {
        offset: u64,
        reason: String,
    },
}

impl fmt::Display for PaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Refused { offset, reason } => write!(f, "at byte {offset}: {reason}"),
        }
    }
}

impl std::error::Error for PaxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Refused { .. } => None,
        }
    }
}

impl From<io::Error> for PaxError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// `path` is one this format accepts: relative, UTF-8 (already), no `.`,
/// `..` or empty component, no NUL, at most [`MAX_PATH`] bytes.
///
/// # Errors
/// Why it is not.
pub fn check_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_PATH {
        return Err(format!("a path of {} bytes", path.len()));
    }
    if path.starts_with('/') {
        return Err(format!("an absolute path {path:?}"));
    }
    if path.contains('\0') {
        return Err("a path with NUL".into());
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(format!("a path with an empty, . or .. component: {path:?}"));
    }
    Ok(())
}

/// Writes an archive of directories and regular files.
pub struct Writer<W: Write> {
    out: W,
    written: u64,
    seen: HashSet<String>,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            written: 0,
            seen: HashSet::new(),
        }
    }

    /// Bytes written so far.
    #[must_use]
    pub fn written(&self) -> u64 {
        self.written
    }

    /// A directory.
    ///
    /// # Errors
    /// A path or owner this format refuses, a repeated path, or I/O.
    pub fn dir(&mut self, path: &str, mode: u32, owner: &str) -> Result<(), PaxError> {
        self.header(path, Kind::Dir, mode, owner, 0)
    }

    /// A regular file of `size` bytes read from `data`, which must give
    /// exactly that many.
    ///
    /// # Errors
    /// As [`Writer::dir`]; `data` shorter or longer than `size`.
    pub fn file(
        &mut self,
        path: &str,
        mode: u32,
        owner: &str,
        size: u64,
        data: &mut dyn Read,
    ) -> Result<(), PaxError> {
        self.header(path, Kind::File, mode, owner, size)?;
        let copied = io::copy(&mut data.take(size), &mut self.out)?;
        if copied != size {
            return Err(self.refused(format!(
                "{path}: {copied} bytes where {size} were announced"
            )));
        }
        let mut extra = [0_u8; 1];
        if data.read(&mut extra)? != 0 {
            return Err(self.refused(format!("{path}: more than {size} bytes")));
        }
        self.written += size;
        self.pad(size)
    }

    /// The end marker (two zero blocks); returns the writer.
    ///
    /// # Errors
    /// I/O.
    pub fn finish(mut self) -> Result<W, PaxError> {
        self.out.write_all(&[0; 2 * BLOCK])?;
        self.written += 2 * BLOCK as u64;
        self.out.flush()?;
        Ok(self.out)
    }

    fn refused(&self, reason: String) -> PaxError {
        PaxError::Refused {
            offset: self.written,
            reason,
        }
    }

    fn header(
        &mut self,
        path: &str,
        kind: Kind,
        mode: u32,
        owner: &str,
        size: u64,
    ) -> Result<(), PaxError> {
        check_path(path).map_err(|reason| self.refused(reason))?;
        if mode > 0o7777 {
            return Err(self.refused(format!("{path}: mode {mode:o}")));
        }
        if owner.is_empty() || owner.len() > 31 || !owner.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(self.refused(format!("{path}: owner {owner:?}")));
        }
        if size > MAX_FILE {
            return Err(self.refused(format!("{path}: {size} bytes")));
        }
        if !self.seen.insert(path.to_owned()) {
            return Err(self.refused(format!("{path} twice")));
        }
        let name = match kind {
            Kind::Dir => format!("{path}/"),
            Kind::File => path.to_owned(),
        };
        let mut records = Vec::new();
        let short = name.len() <= 100 && name.is_ascii();
        if !short {
            records.extend(pax_record("path", &name));
        }
        if size > 0o777_7777_7777 {
            records.extend(pax_record("size", &size.to_string()));
        }
        if !records.is_empty() {
            let pax = ustar(b"PaxHeader", b'x', 0o644, "root", records.len() as u64);
            self.out.write_all(&pax)?;
            self.out.write_all(&records)?;
            self.written += BLOCK as u64 + records.len() as u64;
            self.pad(records.len() as u64)?;
        }
        let shown = if short { name.as_bytes() } else { b"long-name" };
        let typeflag = match kind {
            Kind::File => b'0',
            Kind::Dir => b'5',
        };
        let header = ustar(shown, typeflag, mode, owner, size.min(0o777_7777_7777));
        self.out.write_all(&header)?;
        self.written += BLOCK as u64;
        Ok(())
    }

    fn pad(&mut self, size: u64) -> Result<(), PaxError> {
        let rest = padding(size);
        self.out.write_all(&[0; BLOCK][..rest])?;
        self.written += rest as u64;
        Ok(())
    }
}

/// Zero bytes after `size` data bytes up to the next block.
fn padding(size: u64) -> usize {
    // At most 511.
    let used = usize::try_from(size % BLOCK as u64).unwrap_or(0);
    (BLOCK - used) % BLOCK
}

/// One extended-header record: `"<len> <key>=<value>\n"`, the length
/// counting itself.
fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    while len.to_string().len() + body.len() != len {
        len += 1;
    }
    format!("{len}{body}").into_bytes()
}

fn ustar(name: &[u8], typeflag: u8, mode: u32, owner: &str, size: u64) -> [u8; BLOCK] {
    let mut h = [0_u8; BLOCK];
    h[..name.len()].copy_from_slice(name);
    octal(&mut h[100..108], u64::from(mode));
    octal(&mut h[108..116], 0);
    octal(&mut h[116..124], 0);
    octal(&mut h[124..136], size);
    octal(&mut h[136..148], 0);
    h[148..156].fill(b' ');
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[265..265 + owner.len()].copy_from_slice(owner.as_bytes());
    h[297..297 + owner.len()].copy_from_slice(owner.as_bytes());
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    octal(&mut h[148..155], u64::from(sum));
    h[155] = b' ';
    h
}

/// `value` in octal, zero-filled, NUL-terminated, filling `field`.
fn octal(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let text = format!("{value:0digits$o}");
    field[..digits].copy_from_slice(&text.as_bytes()[text.len() - digits..]);
    field[digits] = 0;
}

/// Reads an archive, refusing anything but what [`Writer`] writes.
pub struct Reader<R: Read> {
    input: R,
    offset: u64,
    /// Data bytes (and padding) of the last entry not yet consumed.
    pending: Option<u64>,
    seen: HashSet<String>,
    ended: bool,
}

impl<R: Read> Reader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            offset: 0,
            pending: None,
            seen: HashSet::new(),
            ended: false,
        }
    }

    /// Bytes read so far.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    fn block(&mut self) -> Result<[u8; BLOCK], PaxError> {
        let mut b = [0_u8; BLOCK];
        self.exact(&mut b)?;
        Ok(b)
    }

    fn exact(&mut self, buf: &mut [u8]) -> Result<(), PaxError> {
        let at = self.offset;
        self.input.read_exact(buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                refused_at(at, "the archive ends early")
            } else {
                PaxError::Io(e)
            }
        })?;
        self.offset += buf.len() as u64;
        Ok(())
    }

    /// The next entry, or `None` after the end marker (and only zero bytes
    /// after it). The data of the previous file, if not copied, is skipped.
    ///
    /// # Errors
    /// [`PaxError::Refused`] for anything this format does not accept; I/O.
    pub fn next_entry(&mut self) -> Result<Option<Entry>, PaxError> {
        if self.ended {
            return Ok(None);
        }
        if let Some(size) = self.pending.take() {
            self.skip(size)?;
        }
        let at = self.offset;
        let first = self.block()?;
        if first.iter().all(|b| *b == 0) {
            let second = self.block()?;
            if second.iter().any(|b| *b != 0) {
                return Err(refused_at(at, "a zero block not followed by another"));
            }
            self.trailer()?;
            self.ended = true;
            return Ok(None);
        }
        let mut header = Header::parse(&first).map_err(|r| refused_at(at, r))?;
        let mut pax_path = None;
        let mut pax_size = None;
        if header.typeflag == b'x' {
            if header.size > MAX_PAX {
                return Err(refused_at(
                    at,
                    format!("an extended header of {} bytes", header.size),
                ));
            }
            let len = usize::try_from(header.size).unwrap_or(usize::MAX);
            let mut records = vec![0_u8; len];
            self.exact(&mut records)?;
            self.zero_padding(header.size)?;
            (pax_path, pax_size) = parse_pax(&records).map_err(|r| refused_at(at, r))?;
            let next = self.offset;
            let block = self.block()?;
            header = Header::parse(&block).map_err(|r| refused_at(next, r))?;
            if header.typeflag == b'x' {
                return Err(refused_at(
                    next,
                    "an extended header after an extended header",
                ));
            }
        }
        let kind = match header.typeflag {
            b'0' => Kind::File,
            b'5' => Kind::Dir,
            other => {
                return Err(refused_at(
                    at,
                    format!("entry type {:?}", char::from(other)),
                ));
            }
        };
        let size = pax_size.unwrap_or(header.size);
        if size > MAX_FILE {
            return Err(refused_at(at, format!("a file of {size} bytes")));
        }
        if kind == Kind::Dir && size != 0 {
            return Err(refused_at(at, "a directory with data"));
        }
        let mut path = pax_path.unwrap_or(header.name);
        if kind == Kind::Dir {
            if let Some(stripped) = path.strip_suffix('/') {
                path = stripped.to_owned();
            }
        } else if path.ends_with('/') {
            return Err(refused_at(
                at,
                format!("a file named like a directory: {path:?}"),
            ));
        }
        check_path(&path).map_err(|r| refused_at(at, r))?;
        if !self.seen.insert(path.clone()) {
            return Err(refused_at(at, format!("{path:?} twice")));
        }
        if kind == Kind::File {
            self.pending = Some(size);
        }
        Ok(Some(Entry {
            path,
            kind,
            mode: header.mode,
            owner: header.owner,
            size,
        }))
    }

    /// Copy the current file's data to `out`.
    ///
    /// # Errors
    /// No file is pending; the data or its padding is short or not zero; I/O.
    pub fn copy_data(&mut self, out: &mut dyn Write) -> Result<u64, PaxError> {
        let Some(size) = self.pending.take() else {
            return Err(refused_at(self.offset, "no file data to read"));
        };
        let at = self.offset;
        let copied = io::copy(&mut (&mut self.input).take(size), out)?;
        self.offset += copied;
        if copied != size {
            return Err(refused_at(
                at,
                format!("{copied} data bytes where {size} were announced"),
            ));
        }
        self.zero_padding(size)?;
        Ok(size)
    }

    fn skip(&mut self, size: u64) -> Result<(), PaxError> {
        self.copy_data_of(size, &mut io::sink())
    }

    fn copy_data_of(&mut self, size: u64, out: &mut dyn Write) -> Result<(), PaxError> {
        self.pending = Some(size);
        self.copy_data(out).map(|_| ())
    }

    fn zero_padding(&mut self, size: u64) -> Result<(), PaxError> {
        let at = self.offset;
        let mut pad = [0_u8; BLOCK];
        let rest = padding(size);
        self.exact(&mut pad[..rest])?;
        if pad[..rest].iter().any(|b| *b != 0) {
            return Err(refused_at(at, "padding that is not zero"));
        }
        Ok(())
    }

    /// After the end marker: zero bytes only, to the end.
    fn trailer(&mut self) -> Result<(), PaxError> {
        let mut buf = [0_u8; 8192];
        loop {
            let at = self.offset;
            let n = match self.input.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                return Ok(());
            }
            if let Some(i) = buf[..n].iter().position(|b| *b != 0) {
                return Err(refused_at(
                    at + i as u64,
                    "data after the end of the archive",
                ));
            }
            self.offset += n as u64;
        }
    }
}

fn refused_at(at: u64, reason: impl Into<String>) -> PaxError {
    PaxError::Refused {
        offset: at,
        reason: reason.into(),
    }
}

struct Header {
    name: String,
    mode: u32,
    size: u64,
    typeflag: u8,
    owner: String,
}

impl Header {
    fn parse(h: &[u8; BLOCK]) -> Result<Self, String> {
        let stored = number(&h[148..156], "checksum")?;
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, b)| u64::from(if (148..156).contains(&i) { b' ' } else { *b }))
            .sum();
        if stored != sum {
            return Err(format!(
                "a header checksum of {stored} where the bytes sum to {sum}"
            ));
        }
        if &h[257..263] != b"ustar\0" || &h[263..265] != b"00" {
            return Err("not a POSIX ustar header".into());
        }
        let typeflag = h[156];
        if h[157..257].iter().any(|b| *b != 0) {
            return Err("a link name".into());
        }
        let mode = number(&h[100..108], "mode")?;
        if mode > 0o7777 {
            return Err(format!("mode {mode:o}"));
        }
        let size = number(&h[124..136], "size")?;
        number(&h[108..116], "uid")?;
        number(&h[116..124], "gid")?;
        number(&h[136..148], "mtime")?;
        let name = text(&h[..100], "name")?;
        let prefix = text(&h[345..500], "prefix")?;
        let name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let owner = text(&h[265..297], "owner")?;
        if !owner.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("owner {owner:?}"));
        }
        if h[500..].iter().any(|b| *b != 0) {
            return Err("bytes past the header's fields".into());
        }
        Ok(Self {
            name,
            mode: u32::try_from(mode).unwrap_or(u32::MAX),
            size,
            typeflag,
            owner,
        })
    }
}

/// An octal number field: optional leading spaces, octal digits, then NUL
/// or spaces to the end. Base-256 numbers are refused.
fn number(field: &[u8], what: &str) -> Result<u64, String> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(format!("a base-256 {what}"));
    }
    let start = field.iter().position(|b| *b != b' ').unwrap_or(field.len());
    let digits = &field[start..];
    let end = digits
        .iter()
        .position(|b| *b == 0 || *b == b' ')
        .unwrap_or(digits.len());
    if end == 0 || digits[end..].iter().any(|b| *b != 0 && *b != b' ') {
        return Err(format!("a malformed {what} field"));
    }
    let mut value: u64 = 0;
    for d in &digits[..end] {
        if !(b'0'..=b'7').contains(d) {
            return Err(format!("a malformed {what} field"));
        }
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or_else(|| format!("an oversize {what}"))?;
    }
    Ok(value)
}

/// A NUL-terminated (or full) UTF-8 text field.
fn text(field: &[u8], what: &str) -> Result<String, String> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    if field[end..].iter().any(|b| *b != 0) {
        return Err(format!("a malformed {what} field"));
    }
    String::from_utf8(field[..end].to_vec()).map_err(|_| format!("a {what} that is not UTF-8"))
}

/// Records of an extended header: only `path` and `size`, each at most once.
fn parse_pax(mut records: &[u8]) -> Result<(Option<String>, Option<u64>), String> {
    let (mut path, mut size) = (None, None);
    while !records.is_empty() {
        let space = records
            .iter()
            .position(|b| *b == b' ')
            .ok_or("an extended record without a length")?;
        let len: usize = std::str::from_utf8(&records[..space])
            .ok()
            .filter(|t| {
                !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) && !t.starts_with('0')
            })
            .and_then(|t| t.parse().ok())
            .ok_or("an extended record with a malformed length")?;
        if len <= space + 1 || len > records.len() || records[len - 1] != b'\n' {
            return Err("an extended record with a wrong length".into());
        }
        let body = std::str::from_utf8(&records[space + 1..len - 1])
            .map_err(|_| "an extended record that is not UTF-8")?;
        let (key, value) = body.split_once('=').ok_or("an extended record without =")?;
        match key {
            "path" if path.is_none() => path = Some(value.to_owned()),
            "size" if size.is_none() => {
                let n = (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| value.parse::<u64>().ok())
                    .flatten()
                    .ok_or("a malformed extended size")?;
                size = Some(n);
            }
            "path" | "size" => return Err(format!("the extended key {key} twice")),
            other => return Err(format!("the extended key {other:?}")),
        }
        records = &records[len..];
    }
    Ok((path, size))
}

/// The fuzz targets' entry point (`fuzz/`, and `tests/fuzz_smoke.rs` on
/// stable): never panics, whatever `data` is. An archive the reader
/// accepts is written back and read again, and must give the same entries.
#[doc(hidden)]
pub mod fuzzing {
    use super::{Entry, Kind, Reader, Writer};

    /// Every entry of `data` with its bytes, or `None` once the reader
    /// refuses it.
    #[must_use]
    pub fn entries(data: &[u8]) -> Option<Vec<(Entry, Vec<u8>)>> {
        let mut reader = Reader::new(data);
        let mut out = Vec::new();
        while let Some(entry) = reader.next_entry().ok()? {
            let mut bytes = Vec::new();
            if entry.kind == Kind::File {
                reader.copy_data(&mut bytes).ok()?;
            }
            out.push((entry, bytes));
        }
        Some(out)
    }

    /// The reader on `data`; an accepted archive round-trips through the
    /// writer.
    ///
    /// # Panics
    /// When an accepted archive does not read back the same after the
    /// writer writes it: the writer and the reader disagree.
    pub fn read(data: &[u8]) {
        let Some(first) = entries(data) else {
            return;
        };
        let mut writer = Writer::new(Vec::new());
        for (entry, bytes) in &first {
            let written = match entry.kind {
                Kind::Dir => writer.dir(&entry.path, entry.mode, &entry.owner),
                Kind::File => writer.file(
                    &entry.path,
                    entry.mode,
                    &entry.owner,
                    entry.size,
                    &mut &bytes[..],
                ),
            };
            // The writer is stricter on owners (at most 31 graphic bytes);
            // what it refuses is not a disagreement.
            if written.is_err() {
                return;
            }
        }
        let again = writer.finish().expect("writing to memory");
        assert_eq!(entries(&again).as_ref(), Some(&first), "round trip");
    }
}

#[cfg(test)]
mod tests;
