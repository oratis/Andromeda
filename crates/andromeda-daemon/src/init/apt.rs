//! `andromeda-init --apply-apt` (T12 §4.12, T06 §4.4.3): the `[[apt]]`
//! packages of the current generation are lost with the root filesystem,
//! so they are installed again at the next start, by root, before the
//! privileged helper (and its apt channel) starts.
//!
//! 0. The helper's apt channel must be settled: with its journal, a held
//!    journal or a standing withdrawal (`<state_dir>/{journal,held,
//!    withdrawn}.json`, T06 §4.4.3) its integrity is unknown, so nothing is
//!    installed until an operator clears it (the #187 decision).
//! 1. Read `$ANDROMEDA_HOME/harness/packages.toml` (a regular file of the
//!    kernel account, at most 1 MiB, never a FIFO or a device); none means
//!    nothing.
//! 2. Compare with `dpkg-query -W`; nothing missing means no network.
//! 3. `apt-get update`, then `apt-get install -y --no-install-recommends
//!    -o Dpkg::Options::=--force-confold -- <missing…>` with a
//!    `policy-rc.d` that starts no service, 15 minutes in all, each in its
//!    own process group (a timeout or a stop ends the whole group: dpkg and
//!    the maintainer scripts too).
//! 4. Write `packages-apply.json` in the runtime directory; `andromedad` audits it
//!    (`packages.replayed`). A failure never stops the start.

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use andromeda_core::PackageManager;
use andromeda_harness::PackagesToml;
use serde::Serialize;

/// The whole apply, update and install together (T12 §4.12).
pub const APPLY_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The programs and files involved; tests point them elsewhere.
#[derive(Debug, Clone)]
pub struct AptEnv {
    pub dpkg_query: PathBuf,
    pub apt_get: PathBuf,
    /// `$ANDROMEDA_HOME/harness/packages.toml`.
    pub manifest: PathBuf,
    /// `image.json` in the library directory (its `build_id`).
    pub image_json: PathBuf,
    /// `packages-apply.json` in the runtime directory.
    pub report: PathBuf,
    pub timeout: Duration,
    /// The helper's `[spawner] state_dir`: its apt journal and withdrawal.
    pub channel_state: Option<PathBuf>,
    /// The manifest's owner (the kernel account); `None` takes any owner.
    pub manifest_owner: Option<u32>,
    /// `/usr/sbin/policy-rc.d`, installed for the install and put back.
    pub policy_rc_d: Option<PathBuf>,
    /// Set by a stop (TERM or INT to PID 1): the running apt group ends.
    pub stop: Arc<AtomicBool>,
}

/// The largest manifest read.
pub const MAX_MANIFEST_BYTES: u64 = 1 << 20;

impl AptEnv {
    #[must_use]
    pub fn new(
        paths: &andromeda_core::Paths,
        config: &crate::config::DeploymentConfig,
        manifest_owner: Option<u32>,
    ) -> Self {
        Self {
            dpkg_query: PathBuf::from("/usr/bin/dpkg-query"),
            apt_get: PathBuf::from("/usr/bin/apt-get"),
            manifest: paths.harness_view().join("packages.toml"),
            image_json: paths.lib_dir().join("image.json"),
            report: paths.runtime_dir().join("packages-apply.json"),
            timeout: APPLY_TIMEOUT,
            channel_state: Some(config.spawner_state_dir(paths)),
            manifest_owner,
            policy_rc_d: Some(PathBuf::from("/usr/sbin/policy-rc.d")),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The test form: these programs and files, nothing else.
    #[must_use]
    pub fn bare(dpkg_query: PathBuf, apt_get: PathBuf, manifest: PathBuf, dir: &Path) -> Self {
        Self {
            dpkg_query,
            apt_get,
            manifest,
            image_json: dir.join("image.json"),
            report: dir.join("packages-apply.json"),
            timeout: APPLY_TIMEOUT,
            channel_state: None,
            manifest_owner: None,
            policy_rc_d: None,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// The apt channel's files that leave its integrity unknown (T06 §4.4.3):
/// the first one there, if any. A dangling link counts, and so does one
/// that cannot be looked up for any reason but "not there" (a state
/// directory that cannot be searched, a file where a directory should
/// be): fail closed, never "settled" by default (#214 re-review).
#[must_use]
pub fn unsettled_channel(state_dir: &Path) -> Option<PathBuf> {
    ["journal.json", "held.json", "withdrawn.json"]
        .iter()
        .map(|f| state_dir.join(f))
        .find(|p| match std::fs::symlink_metadata(p) {
            Ok(_) => true,
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failed {
    pub name: String,
    pub error: String,
}

/// `packages-apply.json` in the runtime directory (T12 §4.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub build_id: Option<String>,
    pub installed: Vec<String>,
    pub failed: Vec<Failed>,
}

/// An apt package to have: its name and, if pinned, its version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub name: String,
    pub version: Option<String>,
}

impl Wanted {
    /// `name` or `name=version`, as `apt-get install` takes it.
    fn arg(&self) -> String {
        match &self.version {
            Some(v) => format!("{}={v}", self.name),
            None => self.name.clone(),
        }
    }
}

/// The apt channel's name rule (T06 §4.4.3): the T01 package rule, which
/// the manifest already checks, plus Debian's `^[a-z0-9][a-z0-9+.-]+$`,
/// and no trailing `-` (apt reads it as "remove").
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() >= 2
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'.' | b'-')
        })
        && !name.ends_with('-')
}

/// Debian's version characters (`[epoch:]upstream[-revision]`).
#[must_use]
pub fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.as_bytes()[0].is_ascii_digit()
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b':' | b'-'))
}

/// The `[[apt]]` entries of the manifest, or none without one.
///
/// # Errors
/// The file cannot be read, does not parse, or names a package or version
/// the apt channel would refuse.
pub fn wanted(manifest: &Path, owner: Option<u32>) -> Result<Vec<Wanted>, String> {
    let Some(text) = read_manifest(manifest, owner)? else {
        return Ok(vec![]);
    };
    let parsed = PackagesToml::parse(&text).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for d in parsed
        .entries()
        .filter(|d| d.manager == PackageManager::Apt)
    {
        let name = &d.entry.name;
        if !valid_name(name) {
            return Err(format!(
                "apt package name {name:?} is not a Debian package name"
            ));
        }
        if let Some(v) = &d.entry.version
            && !valid_version(v)
        {
            return Err(format!("apt package {name} has an invalid version {v:?}"));
        }
        out.push(Wanted {
            name: name.clone(),
            version: d.entry.version.clone(),
        });
    }
    Ok(out)
}

/// Root reads a file the kernel account controls (through the harness
/// view): opened without following a final link and without blocking (a
/// FIFO would hang PID 1), then it must be a regular file of `owner`, at
/// most [`MAX_MANIFEST_BYTES`] (never `/dev/zero`, never a root-only file
/// whose first line a parse error would print).
fn read_manifest(path: &Path, owner: Option<u32>) -> Result<Option<String>, String> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_flags())
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if let Some(uid) = owner
        && meta.uid() != uid
    {
        return Err(format!(
            "{} belongs to uid {}, not the kernel account ({uid})",
            path.display(),
            meta.uid()
        ));
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "{} is larger than {MAX_MANIFEST_BYTES} bytes",
            path.display()
        ));
    }
    let mut text = String::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(Some(text))
}

/// `O_NOFOLLOW | O_NONBLOCK`.
fn libc_flags() -> i32 {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    i32::try_from(flags.bits()).unwrap_or(0)
}

/// `dpkg-query -W -f '${Package}\t${Version}\t${db:Status-Status}\n'`:
/// the installed packages and their versions.
fn installed(env: &AptEnv) -> Result<BTreeMap<String, String>, String> {
    let out = Command::new(&env.dpkg_query)
        .args(["-W", "-f", "${Package}\t${Version}\t${db:Status-Status}\n"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", env.dpkg_query.display()))?;
    // dpkg-query exits 1 when a pattern matched nothing; with no pattern a
    // non-zero status means it could not read the database.
    if !out.status.success() {
        return Err(format!("dpkg-query failed: {}", tail(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (name, version, status) = (f.next()?, f.next()?, f.next()?);
            // `name:arch` for foreign architectures.
            let name = name.split(':').next()?;
            (status == "installed").then(|| (name.to_owned(), version.to_owned()))
        })
        .collect())
}

/// What `wanted` lacks: not installed, or not at the pinned version.
#[must_use]
pub fn missing(wanted: &[Wanted], have: &BTreeMap<String, String>) -> Vec<Wanted> {
    wanted
        .iter()
        .filter(|w| match (have.get(&w.name), &w.version) {
            (None, _) => true,
            (Some(v), Some(pin)) => v != pin,
            (Some(_), None) => false,
        })
        .cloned()
        .collect()
}

fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    let cut = text.char_indices().rev().nth(511).map_or(0, |(i, _)| i);
    text[cut..]
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect()
}

/// End a process group: TERM, then KILL after a moment.
fn end_group(leader: u32) {
    let Some(group) = i32::try_from(leader)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return;
    };
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
    std::thread::sleep(Duration::from_secs(2));
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
}

/// Run `program args` with apt's fixed environment in a process group of
/// its own, ending the whole group (dpkg, the maintainer scripts) at
/// `deadline` or on a stop. Returns stderr's tail on failure.
fn run(
    program: &Path,
    args: &[String],
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .process_group(0)
        .env_clear()
        .envs([
            ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
            ("LANG", "C.UTF-8"),
            ("DEBIAN_FRONTEND", "noninteractive"),
            ("APT_LISTCHANGES_FRONTEND", "none"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", program.display()))?;
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.take(1 << 20).read_to_end(&mut buf);
        }
        buf
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline || stop.load(Ordering::SeqCst) => {
                end_group(child.id());
                let _ = child.wait();
                return Err(if stop.load(Ordering::SeqCst) {
                    "stopped (init received TERM or INT)".into()
                } else {
                    "timed out (the whole apply has 15 minutes)".into()
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    // Whatever the group left running (a daemon a maintainer script
    // started) goes with it.
    let _ = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .map(|p| rustix::process::kill_process_group(p, rustix::process::Signal::KILL));
    let err = reader.join().unwrap_or_default();
    if status.success() {
        Ok(())
    } else {
        Err(format!("{status}: {}", tail(&err)))
    }
}

/// Apply the manifest and write the report. Package failures are in the
/// report, not errors.
///
/// # Errors
/// The manifest is unusable, `dpkg-query` fails, or the report cannot be
/// written.
pub fn apply(env: &AptEnv) -> Result<Report, String> {
    let wanted = wanted(&env.manifest, env.manifest_owner)?;
    let mut report = Report {
        build_id: build_id(&env.image_json),
        installed: vec![],
        failed: vec![],
    };
    if let Some(file) = env.channel_state.as_deref().and_then(unsettled_channel) {
        let error = format!(
            "package channel integrity unknown ({} exists): nothing is installed until an operator clears it (T06 §4.4.3)",
            file.display()
        );
        report.failed = wanted
            .into_iter()
            .map(|w| Failed {
                name: w.name,
                error: error.clone(),
            })
            .collect();
        write_report(&env.report, &report)?;
        return Ok(report);
    }
    if !wanted.is_empty() {
        let lacking = missing(&wanted, &installed(env)?);
        if !lacking.is_empty() {
            let deadline = Instant::now() + env.timeout;
            let mut args: Vec<String> = [
                "-y",
                "--no-install-recommends",
                "-o",
                "Dpkg::Options::=--force-confold",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "install",
                "--",
            ]
            .map(str::to_owned)
            .to_vec();
            args.extend(lacking.iter().map(Wanted::arg));
            let result = run(&env.apt_get, &["update".to_owned()], deadline, &env.stop)
                .map_err(|e| format!("apt-get update: {e}"))
                .and_then(|()| {
                    // No maintainer script starts a long-running root
                    // daemon (T06 §4.4.3's template does the same).
                    let _rc = env
                        .policy_rc_d
                        .as_deref()
                        .map(PolicyRcD::install)
                        .transpose()?;
                    run(&env.apt_get, &args, deadline, &env.stop)
                        .map_err(|e| format!("apt-get install: {e}"))
                });
            // What is there now decides, whatever apt said.
            let now = installed(env).unwrap_or_default();
            let still = missing(&lacking, &now);
            report.installed = lacking
                .iter()
                .filter(|w| !still.contains(w))
                .map(|w| w.name.clone())
                .collect();
            let error = result
                .err()
                .unwrap_or_else(|| "not installed after apt-get install".into());
            report.failed = still
                .into_iter()
                .map(|w| Failed {
                    name: w.name,
                    error: error.clone(),
                })
                .collect();
        }
    }
    write_report(&env.report, &report)?;
    Ok(report)
}

fn build_id(image_json: &Path) -> Option<String> {
    let text = std::fs::read_to_string(image_json).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value.get("build_id")?.as_str().map(str::to_owned)
}

/// `policy-rc.d` that refuses every service start, for the install; what
/// was there before goes back when it is dropped.
struct PolicyRcD {
    path: PathBuf,
    before: Option<Vec<u8>>,
}

impl PolicyRcD {
    fn install(path: &Path) -> Result<Self, String> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let before = match std::fs::read(path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let _ = std::fs::remove_file(path);
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o755)
            .open(path)
            .and_then(|mut f| f.write_all(b"#!/bin/sh\nexit 101\n"))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(Self {
            path: path.to_owned(),
            before,
        })
    }
}

impl Drop for PolicyRcD {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(b) = &self.before {
            use std::os::unix::fs::OpenOptionsExt as _;
            let _ = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o755)
                .open(&self.path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, b));
        }
    }
}

/// Written to a temporary file and renamed, 0644: `andromedad` reads it.
/// Temporaries a crash left behind are removed first (`/run` may not be a
/// tmpfs).
fn write_report(path: &Path, report: &Report) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = path.parent().ok_or("the report has no directory")?;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".packages-apply.") && name.ends_with(".tmp") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let tmp = dir.join(format!(".packages-apply.{}.tmp", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec(report).map_err(|e| e.to_string())?;
    let written = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", tmp.display()));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}
