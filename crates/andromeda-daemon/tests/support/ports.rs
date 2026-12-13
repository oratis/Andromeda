//! Loopback ports for a test kernel's `[listen] gateway` (which refuses
//! port 0), claimed across every test process on the machine.
//!
//! A port is claimed with an exclusive lock on its own file under
//! `$TMPDIR/andromeda-test-ports`, held until this process ends: no other
//! test process can claim it meanwhile, whatever crate or worktree it runs
//! from, and the kernel drops the lock when a process ends however it ends,
//! so a crashed run leaves no stale claim. The bind probe that follows
//! catches a port some other program listens on. Before (#398's step 8
//! flake) a port was only probed and released, and each process started 3
//! ports from the next while a suite takes about 20, so test processes
//! running at once could boot two kernels on one port (`gateway_bind`).

use std::fs::{File, OpenOptions, TryLockError};
use std::net::TcpListener;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

/// Below the ephemeral ranges (Linux from 32768, macOS from 49152): a port
/// the system hands out for `bind(0)` elsewhere in a test (a mock upstream)
/// is never one of these between claiming it and the kernel binding it,
/// which a port picked with `bind(0)` and released could be (#348's CI).
pub const TEST_PORTS: Range<u16> = 20_000..28_000;

/// This process's claims: the locked files, kept until it exits, and where
/// its next search starts.
struct Claims {
    held: Vec<File>,
    next: Option<u16>,
}

static CLAIMS: Mutex<Claims> = Mutex::new(Claims {
    held: Vec::new(),
    next: None,
});

/// A loopback port that no other test process can claim while this one
/// lives, and that nothing listens on now. The first search of a process
/// starts at a random point of [`TEST_PORTS`], later ones where the last
/// stopped, so processes running at once rarely even contend for a lock.
pub fn free_port() -> u16 {
    let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
    let start = *claims.next.get_or_insert_with(random_offset);
    let (port, next) = claim(&mut claims, start);
    claims.next = Some(next);
    port
}

/// [`free_port`], searching from `port` (for the tests of the claim itself,
/// which make processes contend for the same ports).
pub fn free_port_from(port: u16) -> u16 {
    assert!(
        TEST_PORTS.contains(&port),
        "{port} is outside {TEST_PORTS:?}"
    );
    let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
    claim(&mut claims, port - TEST_PORTS.start).0
}

/// Claim `port` across processes: the lock on its file, held while the
/// returned `File` lives. `None` when any other claim holds it, in another
/// process or in this one (a second open of the file gets its own lock).
///
/// # Panics
/// When the lock directory or file cannot be used, or the file system
/// cannot lock: every claim would fail, so say why instead of searching on.
#[allow(clippy::incompatible_msrv)] // try_lock is 1.89; the toolchain is pinned to 1.100.1
pub fn port_lock(port: u16) -> Option<File> {
    let path = lock_dir().join(format!("{port}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        // Another user's file: a read-only open can be locked as well.
        .or_else(|_| File::open(&path))
        .unwrap_or_else(|e| panic!("cannot open {}: {e}", path.display()));
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(TryLockError::WouldBlock) => None,
        Err(TryLockError::Error(e)) => panic!("cannot lock {}: {e}", path.display()),
    }
}

fn lock_dir() -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join("andromeda-test-ports");
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|e| panic!("cannot create {}: {e}", dir.display()));
    // Shared, as /tmp is: best effort, only its owner can change it.
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777));
    dir
}

/// The first free port at or after `offset` into [`TEST_PORTS`] (wrapping),
/// claimed for good; and the offset after it.
fn claim(claims: &mut Claims, offset: u16) -> (u16, u16) {
    let span = TEST_PORTS.end - TEST_PORTS.start;
    for i in 0..span {
        let at = (offset + i) % span;
        let port = TEST_PORTS.start + at;
        let Some(lock) = port_lock(port) else {
            continue;
        };
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            claims.held.push(lock);
            return (port, (at + 1) % span);
        }
    }
    panic!("no port in {TEST_PORTS:?} is free: every one is claimed by a test process or in use");
}

/// A random offset into [`TEST_PORTS`]: std seeds `RandomState` afresh in
/// each process; the process ID is mixed in as well.
fn random_offset() -> u16 {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    let span = u64::from(TEST_PORTS.end - TEST_PORTS.start);
    u16::try_from(hasher.finish() % span).expect("below the span")
}
