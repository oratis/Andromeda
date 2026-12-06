//! A spawn's terminal (T06-18, T06 §4.12.10).
//!
//! The helper opens `/dev/ptmx` itself and takes the slave through
//! `TIOCGPTPEER`, so no `/dev/pts/N` path is ever looked up (no race on the
//! name). The launcher gets the slave as fds 0, 1 and 2 and makes it its
//! controlling terminal (§4.5.2 P2a); the helper keeps the master and
//! relays bytes, so a target never holds a descriptor of another
//! identity's terminal.
//!
//! The slave belongs to the target, as `login` leaves a terminal: owner
//! the target's UID, group `tty`, mode `0620` (or the target's own group
//! and `0600`, see [`Accounts::terminal_group`]). The helper holds no
//! `CAP_CHOWN` or `CAP_FOWNER` after startup; it keeps `CAP_SETUID` and
//! `CAP_SETGID`, so it opens the terminal on a thread of its own whose
//! effective (and with it file-system) UID and GID are the target's and
//! `tty`: devpts gives a new slave the opener's file-system UID (and GID,
//! unless mounted with `gid=`), and as the owner the thread may `fchmod`
//! the slave and `fchown` it to a group it is in. Real and saved IDs stay
//! 0 and the thread ends right after, so nothing else ever runs with these
//! credentials. rustix has no `setfsuid`, and the workspace forbids
//! `unsafe`, hence the effective IDs rather than the file-system ones.
//!
//! [`Accounts::terminal_group`]: super::accounts::Accounts::terminal_group

use std::io;
use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode};
use rustix::pty::OpenptFlags;
use rustix::termios::Winsize;
use rustix::thread::{Gid, Uid};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::proto::PtySize;

/// Who a slave belongs to and its permission bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Owner {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: u32,
}

impl Owner {
    /// The target `uid` with group `tty` and `0620` when `terminal_group`
    /// is known, else the target's primary group and `0600`.
    pub(super) const fn of(uid: u32, primary_gid: u32, terminal_group: Option<u32>) -> Self {
        match terminal_group {
            Some(gid) => Self {
                uid,
                gid,
                mode: 0o620,
            },
            None => Self {
                uid,
                gid: primary_gid,
                mode: 0o600,
            },
        }
    }
}

/// A new terminal: the helper's master and the target's slave.
#[derive(Debug)]
pub(super) struct Terminal {
    pub(super) master: OwnedFd,
    pub(super) slave: OwnedFd,
}

fn context(step: &'static str) -> impl Fn(rustix::io::Errno) -> io::Error {
    move |err| io::Error::new(io::Error::from(err).kind(), format!("{step}: {err}"))
}

/// Open a terminal of `size` owned by `owner`, on a thread that ends right
/// after (credentials are per thread).
///
/// # Errors
/// Any step failed, or the slave did not come out with exactly `owner`'s
/// UID, GID and mode (for example devpts mounted with `uid=`, or a mode the
/// owner could not set): the spawn then fails closed at step `pty`.
pub(super) async fn allocate(owner: Owner, size: PtySize) -> io::Result<Terminal> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("andromeda-pty".into())
        .spawn(move || {
            let _ = tx.send(allocate_here(owner, size));
        })?;
    rx.await.unwrap_or_else(|_| {
        Err(io::Error::other(
            "the terminal thread ended without an answer",
        ))
    })
}

/// The body of [`allocate`]. It changes this thread's effective IDs and
/// must run on a thread that ends right after.
fn allocate_here(owner: Owner, size: PtySize) -> io::Result<Terminal> {
    // GID first: after the UID change the thread has no effective
    // capability left (its permitted set stays, real and saved UID are 0).
    rustix::thread::set_thread_res_gid(None, Gid::from_raw(owner.gid), None)
        .map_err(context("setresgid"))?;
    rustix::thread::set_thread_res_uid(None, Uid::from_raw(owner.uid), None)
        .map_err(context("setresuid"))?;
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = rustix::pty::openpt(flags).map_err(context("open /dev/ptmx"))?;
    rustix::pty::unlockpt(&master).map_err(context("unlockpt"))?;
    let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).map_err(context("TIOCGPTPEER"))?;
    // As the owner: the group may be changed to one the thread is in (its
    // effective GID), and the mode set, without CAP_CHOWN or CAP_FOWNER.
    rustix::fs::fchown(&slave, None, Some(Gid::from_raw(owner.gid))).map_err(context("fchown"))?;
    rustix::fs::fchmod(&slave, Mode::from_raw_mode(owner.mode)).map_err(context("fchmod"))?;
    check_slave(&slave, owner)?;
    resize(&master, size)?;
    Ok(Terminal { master, slave })
}

/// The slave is a character device with exactly `owner`'s IDs and mode.
fn check_slave(slave: &OwnedFd, owner: Owner) -> io::Result<()> {
    let stat = rustix::fs::fstat(slave).map_err(context("fstat"))?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    let mode = stat.st_mode & 0o7777;
    if kind != FileType::CharacterDevice
        || stat.st_uid != owner.uid
        || stat.st_gid != owner.gid
        || mode != owner.mode
    {
        return Err(io::Error::other(format!(
            "the terminal is {kind:?} {}:{} {mode:o}, not {}:{} {:o}",
            stat.st_uid, stat.st_gid, owner.uid, owner.gid, owner.mode
        )));
    }
    Ok(())
}

/// `TIOCSWINSZ` on the master. The kernel sends `SIGWINCH` to the
/// terminal's foreground process group when the size changes.
pub(super) fn resize(master: &impl std::os::fd::AsFd, size: PtySize) -> io::Result<()> {
    rustix::termios::tcsetwinsize(
        master,
        Winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )
    .map_err(context("TIOCSWINSZ"))
}

/// Keyboard input frames queued for a target that is slow to read them.
/// A terminal's input cannot be closed on its own, so more than this is
/// dropped rather than blocking the supervision loop.
const INPUT_QUEUE: usize = 4;

/// The helper's end of a running terminal. Output is read here; input is
/// written by its own task, so a target that does not read cannot stall
/// the loop that delivers signals. Dropping every descriptor of the master
/// ([`Master::hang_up`]) hangs the terminal up: the kernel sends `SIGHUP`
/// to the session leader.
pub(super) struct Master {
    reader: pipe::Receiver,
    /// Output can still be read (no `EIO` yet: some slave is open).
    readable: bool,
    input: mpsc::Sender<Vec<u8>>,
    writer: JoinHandle<()>,
}

impl Master {
    /// Take over `master` (made non-blocking).
    ///
    /// # Errors
    /// `fcntl`, `dup` or the runtime registration failed.
    pub(super) fn new(master: OwnedFd) -> io::Result<Self> {
        let flags = rustix::fs::fcntl_getfl(&master).map_err(context("F_GETFL"))?;
        rustix::fs::fcntl_setfl(&master, flags | rustix::fs::OFlags::NONBLOCK)
            .map_err(context("F_SETFL"))?;
        // Two descriptors of one open file: tokio registers each for one
        // direction. Both are dropped before the terminal hangs up.
        let write_end = master.try_clone()?;
        let reader = pipe::Receiver::from_owned_fd_unchecked(master)?;
        let mut sender = pipe::Sender::from_owned_fd_unchecked(write_end)?;
        let (input, mut queued) = mpsc::channel::<Vec<u8>>(INPUT_QUEUE);
        let writer = tokio::spawn(async move {
            while let Some(bytes) = queued.recv().await {
                if sender.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            reader,
            readable: true,
            input,
            writer,
        })
    }

    /// Read output. `Ok(0)` once every slave is closed: Linux answers a
    /// master read with `EIO` then, which ends the stream like end-of-file.
    /// Pending forever after that.
    pub(super) async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.readable {
            return std::future::pending().await;
        }
        match self.reader.read(buf).await {
            Ok(n) if n > 0 => Ok(n),
            Ok(_) => {
                self.readable = false;
                Ok(0)
            }
            Err(err) if err.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) => {
                self.readable = false;
                Ok(0)
            }
            Err(err) => {
                self.readable = false;
                Err(err)
            }
        }
    }

    /// Whether output can still arrive.
    pub(super) const fn readable(&self) -> bool {
        self.readable
    }

    /// Queue keyboard input; `false` when it was dropped (queue full or the
    /// writer gone).
    pub(super) fn input(&self, bytes: Vec<u8>) -> bool {
        self.input.try_send(bytes).is_ok()
    }

    /// Set a new size.
    pub(super) fn resize(&self, size: PtySize) {
        let _ = resize(&self.reader, size);
    }

    /// Close every descriptor of the master. The writer task holds one;
    /// aborting it drops that descriptor when the runtime next runs it,
    /// well before the caller's grace for the hangup ends.
    pub(super) fn hang_up(self) {
        drop(self);
    }
}

impl Drop for Master {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

/// Read from the terminal if there is one; pending forever otherwise.
pub(super) async fn read_some(master: &mut Option<Master>, buf: &mut [u8]) -> io::Result<usize> {
    match master {
        Some(master) => master.read(buf).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_terminal_group_decides_the_mode() {
        assert_eq!(
            Owner::of(1000, 1000, Some(5)),
            Owner {
                uid: 1000,
                gid: 5,
                mode: 0o620
            }
        );
        assert_eq!(
            Owner::of(1000, 1000, None),
            Owner {
                uid: 1000,
                gid: 1000,
                mode: 0o600
            }
        );
    }

    /// Without root this can only open a terminal for oneself: the slave
    /// then carries the caller's IDs, the requested mode and size, and the
    /// master sees `EIO` (read as end-of-file) once the slave is closed.
    #[tokio::test]
    async fn a_terminal_for_oneself_round_trips() {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let owner = Owner {
            uid,
            gid,
            mode: 0o600,
        };
        let size = PtySize::new(33, 101).unwrap();
        let terminal = match allocate(owner, size).await {
            Ok(terminal) => terminal,
            // No devpts here (some build sandboxes): nothing to test.
            Err(err) if !std::path::Path::new("/dev/ptmx").exists() => {
                eprintln!("skipped: {err}");
                return;
            }
            Err(err) => panic!("{err}"),
        };
        let stat = rustix::fs::fstat(&terminal.slave).unwrap();
        assert_eq!((stat.st_uid, stat.st_gid), (uid, gid));
        assert_eq!(stat.st_mode & 0o7777, 0o600);
        let size_seen = rustix::termios::tcgetwinsize(&terminal.slave).unwrap();
        assert_eq!((size_seen.ws_row, size_seen.ws_col), (33, 101));
        // No session's controlling terminal: both ends were opened with
        // O_NOCTTY (asked through the master, which answers for any
        // session; the slave answers only for the caller's own).
        assert_eq!(
            rustix::termios::tcgetsid(&terminal.master),
            Err(rustix::io::Errno::NOTTY)
        );
        let mut master = Master::new(terminal.master).unwrap();
        master.resize(PtySize::new(40, 120).unwrap());
        let size_seen = rustix::termios::tcgetwinsize(&terminal.slave).unwrap();
        assert_eq!((size_seen.ws_row, size_seen.ws_col), (40, 120));
        rustix::io::write(&terminal.slave, b"hi\n").unwrap();
        let mut buf = [0_u8; 64];
        let n = master.read(&mut buf).await.unwrap();
        // The line discipline turns "\n" into "\r\n" on output.
        assert_eq!(&buf[..n], b"hi\r\n");
        assert!(master.input(b"typed\n".to_vec()));
        let mut got = [0_u8; 64];
        let n = tokio::task::spawn_blocking(move || {
            let n = rustix::io::read(&terminal.slave, &mut got).unwrap();
            (n, got)
        })
        .await
        .unwrap();
        assert_eq!(&n.1[..n.0], b"typed\n");
        // The slave is closed now (moved into the task and dropped).
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match master.read(&mut buf).await {
                    Ok(0) => return 0,
                    Ok(_) => {}
                    Err(err) => panic!("{err}"),
                }
            }
        })
        .await
        .expect("no end of output after the slave closed");
        assert_eq!(n, 0);
        assert!(!master.readable());
    }
}
