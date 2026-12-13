//! Startup step 14's last two parts (T04 §4.3): the pid file, for doctor's
//! offline branch (F06 §4, T10 §4.8), and `READY=1` to `$NOTIFY_SOCKET`
//! (T12's unit is `Type=notify`).

use std::ffi::OsStr;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixDatagram;
use std::path::Path;

/// The pid file's mode: an operator running doctor reads it (the runtime
/// directory is 0755, 00 §3.2).
pub const PID_FILE_MODE: u32 = 0o644;

/// Write `pid` and a newline to `path` (`Paths::pid_file`), 0644 whatever
/// the umask, replacing whatever file was there whole (the single-instance
/// lock is held, so one left there is stale).
///
/// # Errors
/// I/O; nothing is left half-written at `path`.
pub fn write_pid_file(path: &Path, pid: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // `create_new`: a link planted at the temporary name is never followed.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PID_FILE_MODE)
        .open(&tmp)?;
    let written = file
        .write_all(format!("{pid}\n").as_bytes())
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(PID_FILE_MODE)))
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Remove the pid file at `path` if it still holds `pid`. `true` when
/// removed; `false` when there is none or it is another process's.
///
/// # Errors
/// I/O other than its absence.
pub fn remove_pid_file(path: &Path, pid: u32) -> io::Result<bool> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim() == pid.to_string() => std::fs::remove_file(path).map(|()| true),
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// `READY=1` to `target` (`$NOTIFY_SOCKET`), as `sd_notify` does. `false`
/// when there is no target (unset or empty): nothing is sent.
///
/// # Errors
/// As [`notify`].
pub fn notify_ready(target: Option<&OsStr>) -> io::Result<bool> {
    match target.filter(|t| !t.is_empty()) {
        Some(target) => notify(target, b"READY=1").map(|()| true),
        None => Ok(false),
    }
}

/// One datagram, `message`, to `target`: a socket path (absolute), or an
/// abstract address written `@name` (Linux). Never blocks: a receiver
/// whose queue is full is an error, not a wait.
///
/// # Errors
/// A target of another form, an abstract address off Linux, or the send.
pub fn notify(target: &OsStr, message: &[u8]) -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    let bytes = target.as_encoded_bytes();
    if let Some(name) = bytes.strip_prefix(b"@") {
        return send_abstract(&socket, name, message);
    }
    if !bytes.starts_with(b"/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "$NOTIFY_SOCKET is neither an absolute path nor an abstract address (@name)",
        ));
    }
    socket.send_to(message, Path::new(target)).map(drop)
}

#[cfg(target_os = "linux")]
fn send_abstract(socket: &UnixDatagram, name: &[u8], message: &[u8]) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt as _;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    socket.send_to_addr(message, &addr).map(drop)
}

#[cfg(not(target_os = "linux"))]
fn send_abstract(_socket: &UnixDatagram, _name: &[u8], _message: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "an abstract socket address (@name) exists only on Linux",
    ))
}
