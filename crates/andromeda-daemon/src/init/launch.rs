//! T04 §4.11 step 5 as root (T06-15): `andromedad` started as the kernel
//! account through `andromeda-sandbox run --spawn <id>` with the
//! `kernel-daemon` launch spec, never by a plain `setuid` here (the
//! launcher sets the supplementary groups, clears every capability, sets
//! `no_new_privs` and checks the identity before `execve`).
//!
//! Init's side of the launcher protocol (T06 §4.5.1, the same as the
//! helper's):
//! 1. `mkfifo <dir>/<id>.status` (0600, root) and open its read end
//!    (non-blocking) before the launcher starts: with no reader it fails
//!    at once;
//! 2. write `<dir>/<id>.spec.json` (0600, a temporary file renamed);
//! 3. run the launcher with a cleared environment and none of our own
//!    descriptors (all close-on-exec; as PID 1 we start with 0, 1 and 2,
//!    and the launcher refuses any other it inherits); its process becomes
//!    `andromedad`, so its PID is the daemon's;
//! 4. read status lines: `applied` followed by EOF (the launcher's end
//!    closed by `execve`) means `andromedad` runs; `failed`, an early exit
//!    or the deadline means it does not (the launcher is killed);
//! 5. remove the FIFO, and the spec when the launcher never took it.

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use andromeda_executor::launcher::spec::{KernelDaemon, SpawnSpec, StatusLine, spec_paths};
use andromeda_executor::proto::SpawnId;

use crate::accounts::AccountDb;

/// `andromedad`'s `RLIMIT_NOFILE` (only ever lowered by the launcher).
pub const NOFILE: u64 = 65_536;

/// `andromedad`'s OOM score (T06 §4.10).
pub const OOM_SCORE_ADJ: i32 = -800;

/// How long the launcher gets to report.
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The `RLIMIT_NOFILE` the launcher applies: [`NOFILE`], lowered to our
/// own hard limit, which it inherits and can only lower further.
#[must_use]
pub fn nofile_limit() -> u64 {
    rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .maximum
        .map_or(NOFILE, |max| max.min(NOFILE))
}

/// The kernel account as the launcher sets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAccount {
    pub uid: u32,
    pub gid: u32,
    /// What `initgroups` would give it: every group whose member list
    /// names it, its primary group left out (00 §2.2: `lisa`,
    /// `andromeda-ws`).
    pub groups: Vec<u32>,
}

/// The kernel account `name` from the account database.
///
/// # Errors
/// The database cannot be read, or the account is missing or root.
pub fn kernel_account(db: &dyn AccountDb, name: &str) -> io::Result<KernelAccount> {
    let user = db
        .user(name)?
        .ok_or_else(|| io::Error::other(format!("account {name} does not exist")))?;
    if user.uid == 0 || user.gid == 0 {
        return Err(io::Error::other(format!("account {name} is root")));
    }
    let mut groups: Vec<u32> = db
        .groups()?
        .into_iter()
        .filter(|g| g.gid != user.gid && g.gid != 0 && g.members.iter().any(|m| m == name))
        .map(|g| g.gid)
        .collect();
    groups.sort_unstable();
    groups.dedup();
    Ok(KernelAccount {
        uid: user.uid,
        gid: user.gid,
        groups,
    })
}

/// One start of `andromedad` through the launcher.
#[derive(Debug, Clone)]
pub struct Launch {
    /// `andromeda-sandbox`.
    pub sandbox: PathBuf,
    /// The helper's private directory (`Paths::spawner_private_dir`, root,
    /// 0700): the spec and the FIFO.
    pub dir: PathBuf,
    /// `andromedad`, absolute.
    pub program: PathBuf,
    /// Refused, like `program`, when not UTF-8: the spec is JSON, and a
    /// lossy copy would name another file.
    pub args: Vec<std::ffi::OsString>,
    /// The launcher clears the environment and sets exactly this.
    pub env: BTreeMap<String, String>,
    pub account: KernelAccount,
    pub timeout: Duration,
}

impl Launch {
    /// The spec for `id` (T06-15's constructor fills in every fixed field).
    ///
    /// # Errors
    /// The program or an argument is not UTF-8.
    pub fn spec(&self, id: SpawnId) -> io::Result<SpawnSpec> {
        let program = self
            .program
            .to_str()
            .ok_or_else(|| io::Error::other("the andromedad path is not UTF-8"))?
            .to_owned();
        let args = self
            .args
            .iter()
            .map(|a| {
                a.to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| io::Error::other("an andromedad argument is not UTF-8"))
            })
            .collect::<io::Result<_>>()?;
        Ok(SpawnSpec::kernel_daemon(KernelDaemon {
            spawn_id: id,
            program,
            args,
            env: self.env.clone(),
            cwd: PathBuf::from("/"),
            uid: self.account.uid,
            gid: self.account.gid,
            groups: self.account.groups.clone(),
            nofile: NOFILE,
            oom_score_adj: Some(OOM_SCORE_ADJ),
        }))
    }

    /// Start `andromedad`; its PID once the launcher reported `applied` and
    /// closed its end (the `execve`).
    ///
    /// # Errors
    /// The files cannot be made, the launcher cannot be started, it
    /// reported `failed`, ended early or missed the deadline (then it is
    /// killed).
    pub fn run(&self) -> io::Result<u32> {
        let id = SpawnId::new();
        let (spec_path, status_path) = spec_paths(&self.dir, &id);
        mkfifo(&status_path)?;
        let cleanup = |launched: bool| {
            let _ = std::fs::remove_file(&status_path);
            if !launched {
                let _ = std::fs::remove_file(&spec_path);
            }
        };
        let status = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&status_path);
        let mut status = match status {
            Ok(f) => f,
            Err(e) => {
                cleanup(false);
                return Err(e);
            }
        };
        if let Err(e) = self.write_spec(id, &spec_path) {
            cleanup(false);
            return Err(e);
        }
        let child = Command::new(&self.sandbox)
            .args(["run", "--spawn", &id.to_string()])
            .env_clear()
            .stdin(Stdio::null())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                cleanup(false);
                return Err(e);
            }
        };
        let outcome = read_status(&mut status, &mut child, self.timeout)
            .and_then(|applied| self.check(id, &applied));
        // A spec the launcher never took (it carries the environment) goes
        // too; on success the launcher has already removed it.
        cleanup(outcome.is_ok());
        match outcome {
            Ok(()) => Ok(child.id()),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }

    /// What the launcher says it applied is this start of `andromedad`, as
    /// the kernel account, with `no_new_privs`, no capability, no core dumps
    /// and its `nofile` (T06-15): anything else is not `andromedad` as it
    /// must run, and is killed. The account fields are copied from the
    /// spec, so they mostly show the launcher read this spec; the program
    /// it resolved and the limits it set are its own (#278 review).
    fn check(&self, id: SpawnId, a: &andromeda_executor::proto::Applied) -> io::Result<()> {
        let a_ = &self.account;
        let mut groups = a.groups.clone();
        groups.sort_unstable();
        if a.spawn_id != id
            || Path::new(&a.program_resolved) != self.program
            || a.uid != a_.uid
            || a.gid != a_.gid
            || groups != a_.groups
            || !a.no_new_privs
            || !a.caps.is_empty()
            || a.rlimits.core != 0
            || a.rlimits.nofile != nofile_limit()
        {
            return Err(io::Error::other(format!(
                "the launcher applied something else: spawn {}, program {}, uid {}, gid {}, \
                 groups {:?}, no_new_privs {}, caps {:?}, core {}, nofile {}",
                a.spawn_id,
                a.program_resolved,
                a.uid,
                a.gid,
                a.groups,
                a.no_new_privs,
                a.caps,
                a.rlimits.core,
                a.rlimits.nofile
            )));
        }
        Ok(())
    }

    fn write_spec(&self, id: SpawnId, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(&self.spec(id)?).map_err(io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        let written = (|| {
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            std::fs::rename(&tmp, path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }
}

/// The status FIFO, 0600 (Linux: the only platform with a container init).
#[cfg(target_os = "linux")]
fn mkfifo(path: &Path) -> io::Result<()> {
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        path,
        rustix::fs::Mode::from_raw_mode(0o600),
    )?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn mkfifo(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the launcher runs on Linux only",
    ))
}

/// Read the launcher's status lines until it reports and closes its end.
fn read_status(
    status: &mut std::fs::File,
    child: &mut std::process::Child,
    timeout: Duration,
) -> io::Result<andromeda_executor::proto::Applied> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    // Data seen: a later read of 0 is the launcher's end closing (EOF),
    // not "no writer yet".
    let mut heard = false;
    loop {
        match status.read(&mut chunk) {
            Ok(0) if heard => break,
            Ok(0) => {}
            Ok(n) => {
                heard = true;
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1 << 20 {
                    return Err(io::Error::other("the launcher wrote too much status"));
                }
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if let Some(exit) = child.try_wait()? {
            // Whatever it wrote before it ended.
            while let Ok(n) = status.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            return Err(match last_line(&buf) {
                Some(StatusLine::Failed(f)) => io::Error::other(format!(
                    "the launcher failed at {}: {} ({exit})",
                    f.step, f.message
                )),
                _ => io::Error::other(format!(
                    "the launcher ended without starting andromedad ({exit})"
                )),
            });
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "the launcher did not report within {timeout:?}"
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    match last_line(&buf) {
        Some(StatusLine::Applied(a)) => Ok(*a),
        Some(StatusLine::Failed(f)) => Err(io::Error::other(format!(
            "the launcher failed at {}: {}",
            f.step, f.message
        ))),
        None => Err(io::Error::other(
            "the launcher closed its status without a line",
        )),
    }
}

/// The last complete line, parsed.
fn last_line(buf: &[u8]) -> Option<StatusLine> {
    buf.split(|b| *b == b'\n')
        .rfind(|l| !l.is_empty())
        .and_then(|l| serde_json::from_slice(l).ok())
}
