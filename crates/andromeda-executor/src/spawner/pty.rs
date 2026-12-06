//! A spawn's terminal (T06-18, T06 §4.12.10).
//!
//! The helper opens `/dev/ptmx` itself and takes the slave through
//! `TIOCGPTPEER`, so no `/dev/pts/N` path is ever looked up (no race on the
//! name). The launcher gets the slave as fds 0, 1 and 2 and makes it its
//! controlling terminal (§4.5.2 P2a); the helper keeps the master and
//! relays bytes, so a target never holds a descriptor of another
//! identity's terminal.
//!
//! The slave belongs to root, mode `0600`, and is never given to the
//! target's account. Operator executions run as the tool account, the
//! account of every agent tool execution, and every profile grants
//! `/dev/pts` to Landlock: a slave owned by the target would let a
//! concurrent tool execution open the operator's terminal by its name,
//! read the keystrokes and write to the screen (#202 review). The target
//! has it only as its inherited fds 0, 1 and 2 and as its controlling
//! terminal; opening `/dev/tty` checks only `/dev/tty` itself, so the
//! target can still reopen its terminal that way, but not by its
//! `/dev/pts/N` name (`ttyname`).
//!
//! The helper is root (file-system UID 0) and holds no `CAP_FOWNER`: devpts
//! gives the new slave the opener's file-system UID, and as its owner the
//! helper may `fchmod` it. The mode comes from the devpts mount otherwise
//! (`mode=620,gid=5` in Docker and on Debian), hence the explicit
//! `fchmod`, and the `fstat` check after it fails the spawn closed if the
//! slave is not exactly root's and `0600` (for example devpts mounted with
//! `uid=`).

use std::io;
use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode};
use rustix::pty::OpenptFlags;
use rustix::termios::Winsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::task::JoinHandle;

use crate::proto::{PTY_INPUT_WINDOW, PtySize};

/// The slave's owner: root, whose file-system UID the helper opens it with.
const SLAVE_OWNER: u32 = 0;

/// The slave's permission bits: its owner only.
const SLAVE_MODE: u32 = 0o600;

/// A new terminal: the helper's master and the target's slave.
#[derive(Debug)]
pub(super) struct Terminal {
    pub(super) master: OwnedFd,
    pub(super) slave: OwnedFd,
}

fn context(step: &'static str) -> impl Fn(rustix::io::Errno) -> io::Error {
    move |err| io::Error::new(io::Error::from(err).kind(), format!("{step}: {err}"))
}

/// Open a terminal of `size` whose slave is root's, `0600`.
///
/// # Errors
/// Any step failed, or the slave did not come out as a character device of
/// root with mode `0600` (for example devpts mounted with `uid=`): the
/// spawn then fails closed at step `pty`.
pub(super) fn allocate(size: PtySize) -> io::Result<Terminal> {
    allocate_owned_by(SLAVE_OWNER, size)
}

/// [`allocate`] for a caller whose file-system UID is `owner`: the unit
/// tests run it unprivileged for themselves.
fn allocate_owned_by(owner: u32, size: PtySize) -> io::Result<Terminal> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = rustix::pty::openpt(flags).map_err(context("open /dev/ptmx"))?;
    rustix::pty::unlockpt(&master).map_err(context("unlockpt"))?;
    let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).map_err(context("TIOCGPTPEER"))?;
    // devpts's `mode=` would leave 0620 (group tty may write): only the
    // owner, who is the caller, keeps any access.
    rustix::fs::fchmod(&slave, Mode::from_raw_mode(SLAVE_MODE)).map_err(context("fchmod"))?;
    check_slave(&slave, owner)?;
    resize(&master, size)?;
    Ok(Terminal { master, slave })
}

/// The slave is a character device of `owner` with mode `0600`. Its group
/// is whatever devpts gave it: with `0600` the group has no access.
fn check_slave(slave: &OwnedFd, owner: u32) -> io::Result<()> {
    let stat = rustix::fs::fstat(slave).map_err(context("fstat"))?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    let mode = stat.st_mode & 0o7777;
    if kind != FileType::CharacterDevice || stat.st_uid != owner || mode != SLAVE_MODE {
        return Err(io::Error::other(format!(
            "the terminal is {kind:?} of UID {} with mode {mode:o}, not a character device of UID {owner} with mode {SLAVE_MODE:o}",
            stat.st_uid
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

/// One keyboard input frame and its slot in the client's window of
/// [`PTY_INPUT_WINDOW`] unanswered frames: the slot is released once the
/// frame is written in full, before its `pty_written` goes out.
pub(super) type Input = (Vec<u8>, OwnedSemaphorePermit);

/// The helper's end of a running terminal. Output is read here; input is
/// written by its own task, so a target that does not read cannot stall
/// the loop that delivers signals. Input is never dropped: each frame
/// holds a window slot (the connection refuses a frame past the window),
/// the queue has room for the whole window, and each frame written in full
/// is answered with its length ([`Written`] → `pty_written`), so the
/// client sends the next one only when there is room. Dropping every
/// descriptor of the master ([`Master::hang_up`]) hangs the terminal up:
/// the kernel sends `SIGHUP` to the session leader.
pub(super) struct Master {
    reader: pipe::Receiver,
    /// Output can still be read (no `EIO` yet: some slave is open).
    readable: bool,
    input: mpsc::Sender<Input>,
    writer: JoinHandle<()>,
}

/// The answers to a terminal's keyboard input: the length of each frame
/// written in full, in order. Apart from the [`Master`] so that both can be
/// awaited in one `select!`; it ends with the master's writer.
pub(super) struct Written(mpsc::Receiver<u32>);

impl Written {
    /// The length of the next input frame written in full; pending while
    /// there is none, and forever once the writer is gone.
    pub(super) async fn next(&mut self) -> u32 {
        match self.0.recv().await {
            Some(len) => len,
            None => std::future::pending().await,
        }
    }
}

impl Master {
    /// Take over `master` (made non-blocking); the answers to its input
    /// come out of the [`Written`].
    ///
    /// # Errors
    /// `fcntl`, `dup` or the runtime registration failed.
    pub(super) fn new(master: OwnedFd) -> io::Result<(Self, Written)> {
        let flags = rustix::fs::fcntl_getfl(&master).map_err(context("F_GETFL"))?;
        rustix::fs::fcntl_setfl(&master, flags | rustix::fs::OFlags::NONBLOCK)
            .map_err(context("F_SETFL"))?;
        // Two descriptors of one open file: tokio registers each for one
        // direction. Both are dropped before the terminal hangs up.
        let write_end = master.try_clone()?;
        let reader = pipe::Receiver::from_owned_fd_unchecked(master)?;
        let mut sender = pipe::Sender::from_owned_fd_unchecked(write_end)?;
        let (input, mut queued) = mpsc::channel::<Input>(PTY_INPUT_WINDOW);
        let (done, written) = mpsc::channel::<u32>(PTY_INPUT_WINDOW);
        let writer = tokio::spawn(async move {
            while let Some((bytes, slot)) = queued.recv().await {
                // Waits while the terminal's input buffer is full: the
                // target is not reading.
                if sender.write_all(&bytes).await.is_err() {
                    break;
                }
                // The slot first: the helper never counts more frames
                // than the client, which frees its slot on the answer.
                drop(slot);
                let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                if done.send(len).await.is_err() {
                    break;
                }
            }
        });
        let master = Self {
            reader,
            readable: true,
            input,
            writer,
        };
        Ok((master, Written(written)))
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

    /// Queue keyboard input. The queue holds the whole window, so with the
    /// frame's slot it always has room; `false` only once the writer is
    /// gone (a write failed: no slave is open any more, the spawn is
    /// ending). Such a frame is never answered, so the client knows it
    /// was not written.
    pub(super) fn input(&self, input: Input) -> bool {
        self.input.try_send(input).is_ok()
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

/// [`Written::next`] if there is a terminal; pending forever otherwise.
pub(super) async fn written(written: &mut Option<Written>) -> u32 {
    match written {
        Some(written) => written.next().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    /// No devpts here (some build sandboxes): nothing to test.
    fn no_devpts(err: &io::Error) -> bool {
        if std::path::Path::new("/dev/ptmx").exists() {
            return false;
        }
        eprintln!("skipped: {err}");
        true
    }

    /// Without root this can only open a terminal for oneself: the slave
    /// then carries the caller's UID, mode `0600` whatever the devpts
    /// mount's `mode=`, and the requested size; the master sees `EIO`
    /// (read as end-of-file) once the slave is closed.
    #[tokio::test]
    async fn a_terminal_for_oneself_round_trips() {
        let uid = rustix::process::geteuid().as_raw();
        let size = PtySize::new(33, 101).unwrap();
        let terminal = match allocate_owned_by(uid, size) {
            Ok(terminal) => terminal,
            Err(err) if no_devpts(&err) => return,
            Err(err) => panic!("{err}"),
        };
        let stat = rustix::fs::fstat(&terminal.slave).unwrap();
        assert_eq!(stat.st_uid, uid);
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
        let (mut master, mut written) = Master::new(terminal.master).unwrap();
        master.resize(PtySize::new(40, 120).unwrap());
        let size_seen = rustix::termios::tcgetwinsize(&terminal.slave).unwrap();
        assert_eq!((size_seen.ws_row, size_seen.ws_col), (40, 120));
        rustix::io::write(&terminal.slave, b"hi\n").unwrap();
        let mut buf = [0_u8; 64];
        let n = master.read(&mut buf).await.unwrap();
        // The line discipline turns "\n" into "\r\n" on output.
        assert_eq!(&buf[..n], b"hi\r\n");
        // Input takes a window slot, which comes back once it is written,
        // and is answered with its length.
        let window = Arc::new(Semaphore::new(PTY_INPUT_WINDOW));
        let slot = Arc::clone(&window).try_acquire_owned().unwrap();
        assert!(master.input((b"typed\n".to_vec(), slot)));
        assert_eq!(written.next().await, 6);
        assert_eq!(window.available_permits(), PTY_INPUT_WINDOW);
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

    /// An answer means the frame is in the terminal in full: against a
    /// slave nobody reads, the answers stop once its buffers are full, and
    /// every byte of every answered frame is then there to read.
    #[tokio::test]
    async fn an_answer_means_the_frame_was_written() {
        const FRAME: usize = 1024;
        let uid = rustix::process::geteuid().as_raw();
        let terminal = match allocate_owned_by(uid, PtySize::new(24, 80).unwrap()) {
            Ok(terminal) => terminal,
            Err(err) if no_devpts(&err) => return,
            Err(err) => panic!("{err}"),
        };
        // Raw: a canonical terminal discards input past a full line
        // instead of filling up.
        let mut attrs = rustix::termios::tcgetattr(&terminal.slave).unwrap();
        attrs.make_raw();
        rustix::termios::tcsetattr(
            &terminal.slave,
            rustix::termios::OptionalActions::Now,
            &attrs,
        )
        .unwrap();
        // Keeps the master open once the writer is gone, so that what was
        // written stays readable.
        let keep = terminal.master.try_clone().unwrap();
        let (master, mut written) = Master::new(terminal.master).unwrap();
        let window = Arc::new(Semaphore::new(PTY_INPUT_WINDOW));
        let mut answered = 0;
        loop {
            assert!(answered < 1024, "the terminal never filled up");
            let slot = Arc::clone(&window).try_acquire_owned().unwrap();
            assert!(master.input((vec![b'x'; FRAME], slot)));
            let next = written.next();
            match tokio::time::timeout(std::time::Duration::from_millis(300), next).await {
                Ok(n) => {
                    assert_eq!(n as usize, FRAME);
                    answered += 1;
                }
                Err(_) => break,
            }
        }
        assert!(answered > 0);
        // The writer stops here: nothing awaits from now on, so it never
        // runs again on this single-threaded runtime.
        master.hang_up();
        let flags = rustix::fs::fcntl_getfl(&terminal.slave).unwrap();
        rustix::fs::fcntl_setfl(&terminal.slave, flags | rustix::fs::OFlags::NONBLOCK).unwrap();
        let mut total = 0;
        let mut buf = [0_u8; 4096];
        loop {
            match rustix::io::read(&terminal.slave, &mut buf) {
                Ok(0) | Err(rustix::io::Errno::AGAIN) => break,
                Ok(n) => total += n,
                Err(err) => panic!("{err}"),
            }
        }
        assert!(
            total >= answered * FRAME,
            "{answered} frames answered, {total} bytes in the terminal"
        );
        drop(keep);
    }

    /// The check refuses a slave that is not exactly the owner's and
    /// `0600`: group-writable as devpts's `mode=620` leaves it, readable
    /// by others, or another UID's.
    #[test]
    fn only_an_owner_only_slave_passes() {
        let uid = rustix::process::geteuid().as_raw();
        let size = PtySize::new(24, 80).unwrap();
        let terminal = match allocate_owned_by(uid, size) {
            Ok(terminal) => terminal,
            Err(err) if no_devpts(&err) => return,
            Err(err) => panic!("{err}"),
        };
        check_slave(&terminal.slave, uid).unwrap();
        assert!(check_slave(&terminal.slave, uid.wrapping_add(1)).is_err());
        for mode in [0o620, 0o640, 0o604, 0o700, 0o400] {
            rustix::fs::fchmod(&terminal.slave, Mode::from_raw_mode(mode)).unwrap();
            let err = check_slave(&terminal.slave, uid).unwrap_err();
            assert!(err.to_string().contains("with mode"), "{mode:o}: {err}");
        }
        // The owner's 0600 regular file is not a terminal.
        let path = std::env::temp_dir().join(format!("andromeda-pty-check-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600)).unwrap();
        let file = OwnedFd::from(file);
        assert!(check_slave(&file, uid).is_err());
    }
}
