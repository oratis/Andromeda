//! `andromeda-init --apply-apt` (T12 §4.12, T06 §4.4.3): the `[[apt]]`
//! packages of the current generation are lost with the root filesystem,
//! so they are installed again at the next start, by root, before the
//! privileged helper (and its apt channel) starts.
//!
//! 1. Read `$ANDROMEDA_HOME/harness/packages.toml`; none means nothing.
//! 2. Compare with `dpkg-query -W`; nothing missing means no network.
//! 3. `apt-get update`, then `apt-get install -y --no-install-recommends
//!    -- <missing…>`, 15 minutes in all.
//! 4. Write `packages-apply.json` in the runtime directory; `andromedad` audits it
//!    (`packages.replayed`). A failure never stops the start.

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
}

impl AptEnv {
    #[must_use]
    pub fn from_paths(paths: &andromeda_core::Paths) -> Self {
        Self {
            dpkg_query: PathBuf::from("/usr/bin/dpkg-query"),
            apt_get: PathBuf::from("/usr/bin/apt-get"),
            manifest: paths.harness_view().join("packages.toml"),
            image_json: paths.lib_dir().join("image.json"),
            report: paths.runtime_dir().join("packages-apply.json"),
            timeout: APPLY_TIMEOUT,
        }
    }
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
pub fn wanted(manifest: &Path) -> Result<Vec<Wanted>, String> {
    let text = match std::fs::read_to_string(manifest) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("cannot read {}: {e}", manifest.display())),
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

/// Run `program args` with apt's fixed environment, killing it at
/// `deadline`. Returns stderr's tail on failure.
fn run(program: &Path, args: &[String], deadline: Instant) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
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
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timed out (the whole apply has 15 minutes)".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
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
    let wanted = wanted(&env.manifest)?;
    let mut report = Report {
        build_id: build_id(&env.image_json),
        installed: vec![],
        failed: vec![],
    };
    if !wanted.is_empty() {
        let lacking = missing(&wanted, &installed(env)?);
        if !lacking.is_empty() {
            let deadline = Instant::now() + env.timeout;
            let mut args: Vec<String> = ["-y", "--no-install-recommends", "install", "--"]
                .map(str::to_owned)
                .to_vec();
            args.extend(lacking.iter().map(Wanted::arg));
            let result = run(&env.apt_get, &["update".to_owned()], deadline)
                .map_err(|e| format!("apt-get update: {e}"))
                .and_then(|()| {
                    run(&env.apt_get, &args, deadline).map_err(|e| format!("apt-get install: {e}"))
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

/// Written to a temporary file and renamed, 0644: `andromedad` reads it.
fn write_report(path: &Path, report: &Report) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = path.parent().ok_or("the report has no directory")?;
    let tmp = dir.join(format!(".packages-apply.{}.tmp", std::process::id()));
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
