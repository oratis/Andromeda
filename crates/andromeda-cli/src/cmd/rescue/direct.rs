//! Direct mode (T10 §4.8): andromedad is not running and rescue works on
//! the state volume itself, through T03's offline interfaces.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::Principal;
use andromeda_core::paths::Paths;
use andromeda_runtime::audit::verify_all;
use andromeda_runtime::audit_offline::OfflineAudit;
use andromeda_runtime::{AuditError, AuditEvent, AuditSettings, OnBrokenChain};
use chrono::Utc;
use serde_json::{Value, json};

use super::failed;
use crate::failure::{CliError, exit};
use crate::messages::{DoctorMsg, Msg, RescueMsg, RescueTarget};
use crate::output::{Output, sanitize_line};

/// How many of the last audit records `status` shows.
const TAIL: usize = 20;

/// What rescue can clear.
#[derive(Debug, Clone, Copy)]
pub(super) enum Target {
    Stop,
    SafeMode,
}

/// `kernel/.lock`, taken without waiting and never created.
enum Lock {
    Taken(File),
    Held(String),
    Missing(PathBuf),
}

fn take_lock(paths: &Paths) -> Result<Lock, std::io::Error> {
    let path = paths.kernel_lock();
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Lock::Missing(path));
        }
        Err(error) => return Err(error),
    };
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Lock::Taken(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => {
            let mut holder = String::new();
            let _ = (&file).take(64).read_to_string(&mut holder);
            Ok(Lock::Held(holder.trim().to_owned()))
        }
        Err(error) => Err(error.into()),
    }
}

/// Step 3 of the mode decision: the lock is free (direct mode; it is
/// returned, to hold until exit) or held by an andromedad that does not
/// answer. A missing lock file is direct mode too (`None`): nothing runs
/// on this volume; steps that change it say so.
pub(super) fn probe(output: Output, paths: &Paths) -> Result<Option<File>, CliError> {
    match take_lock(paths) {
        Ok(Lock::Taken(file)) => Ok(Some(file)),
        Ok(Lock::Missing(_)) => Ok(None),
        Ok(Lock::Held(pid)) => Err(hung(output, &pid)),
        Err(error) => Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::LockUnreadable {
                path: sanitize_line(&paths.kernel_lock().display().to_string()),
                error: sanitize_line(&error.to_string()),
            },
        )),
    }
}

pub(super) fn hung(output: Output, pid: &str) -> CliError {
    failed(
        output,
        exit::UNREACHABLE,
        RescueMsg::Hung {
            pid: sanitize_line(pid),
        },
    )
}

fn stopped_files(paths: &Paths) -> [PathBuf; 2] {
    let stopped = paths.stopped_file();
    let mut name = stopped.file_name().unwrap_or_default().to_os_string();
    name.push(".resuming");
    let resuming = stopped.with_file_name(name);
    [stopped, resuming]
}

/// A small file of the volume, never through a link (rescue runs as root
/// in directories the kernel account controls), at most 64 KiB.
fn read_small(path: &Path) -> Option<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

fn number(path: &Path) -> Option<u64> {
    String::from_utf8(read_small(path)?)
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// How much of a segment's end `status` reads.
const TAIL_BYTES: u64 = 1024 * 1024;

/// The last `max` bytes of the regular file `path`, never through a link
/// and never from anything else (a FIFO or a device would hang or flood
/// `status`); a first line cut short is dropped by the JSON parse.
fn read_end(path: &Path, max: u64) -> Result<String, String> {
    use std::io::{Seek as _, SeekFrom};
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    file.seek(SeekFrom::Start(meta.len().saturating_sub(max)))
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(max)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The last `TAIL` audit records as `(seq, ts, kind)`, from the newest
/// segments, or why they could not be read.
fn audit_tail(dir: &Path) -> Result<Vec<(u64, String, String)>, String> {
    let mut segments: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension().is_some_and(|x| x == "jsonl")
                && path.file_name().is_some_and(|n| n != "anchors.jsonl")
        })
        .collect();
    segments.sort();
    let mut records = Vec::new();
    for segment in segments.iter().rev().take(2).rev() {
        let text = read_end(segment, TAIL_BYTES)?;
        for line in text.lines() {
            let Ok(record) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let field = |key: &str| sanitize_line(record[key].as_str().unwrap_or("?"));
            records.push((
                record["seq"].as_u64().unwrap_or(0),
                field("ts"),
                field("kind"),
            ));
        }
    }
    let skip = records.len().saturating_sub(TAIL);
    Ok(records.split_off(skip))
}

/// `rescue status` in direct mode (T10 §4.8's table): read only.
pub(super) fn status(
    output: Output,
    paths: &Paths,
    locked: bool,
    check: Option<Value>,
) -> Result<(), CliError> {
    let home = sanitize_line(&paths.home().display().to_string());
    let version = read_small(&paths.version_file())
        .map(|bytes| sanitize_line(String::from_utf8_lossy(&bytes).trim()));
    let free = rustix::fs::statvfs(paths.home())
        .ok()
        .map(|s| s.f_bavail.saturating_mul(s.f_frsize));
    let generations = paths.generations_dir();
    let (current, good) = (
        number(&generations.join("current")),
        number(&generations.join("good")),
    );
    let stopped = stopped_files(paths)
        .iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok());
    // A marker that is there but cannot be read is safe mode all the same
    // (fail closed, as andromedad takes it: #311).
    let in_safe_mode = std::fs::symlink_metadata(paths.safe_mode_file()).is_ok();
    let held = read_small(&paths.safe_mode_file()).and_then(|bytes| {
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v["service"].as_str().map(sanitize_line))
    });
    let kernel = std::fs::symlink_metadata(paths.kernel_dir()).ok();
    let (owner, mode) = (
        kernel.as_ref().map(MetadataExt::uid),
        kernel.as_ref().map(|m| m.mode() & 0o7777),
    );
    let failure = read_small(&paths.logs_dir().join("startup-failure.json"))
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object);
    let tail = audit_tail(&paths.audit_dir());
    if output.json {
        return crate::output::Output::data(&json!({
            "mode": "direct",
            "locked": locked,
            "home": home,
            "volume_version": version,
            "free_bytes": free,
            "generations": {"current": current, "good": good},
            "stopped": stopped,
            "safe_mode": {"active": in_safe_mode, "service": held.clone()},
            "kernel": {"owner": owner, "mode": mode.map(|m| format!("{m:04o}"))},
            "startup_failure": failure,
            "audit_tail": tail.as_ref().ok().map(|records| records
                .iter()
                .map(|(seq, ts, kind)| json!({"seq": seq, "ts": ts, "kind": kind}))
                .collect::<Vec<_>>()),
            "audit_error": tail.as_ref().err().map(|e| sanitize_line(e)),
            "andromedad_check": check,
        }));
    }
    let mut lines = vec![
        RescueMsg::Header {
            direct: true,
            locked,
            home,
        },
        RescueMsg::Volume { version, free },
        RescueMsg::Generations { current, good },
        RescueMsg::Stopped { active: stopped },
        RescueMsg::SafeMode {
            active: in_safe_mode,
            service: held,
        },
        RescueMsg::KernelDir { owner, mode },
    ];
    lines.push(match &failure {
        Some(failure) => RescueMsg::StartupFailure {
            step: failure["step"].as_u64(),
            code: sanitize_line(failure["code"].as_str().unwrap_or("?")),
            message: sanitize_line(failure["message"].as_str().unwrap_or("")),
        },
        None => RescueMsg::NoStartupFailure,
    });
    match tail {
        Ok(records) => lines.extend(
            records
                .into_iter()
                .map(|(seq, ts, kind)| RescueMsg::AuditRecord { seq, ts, kind }),
        ),
        Err(error) => lines.push(RescueMsg::AuditUnreadable {
            error: sanitize_line(&error),
        }),
    }
    for line in lines {
        output.line(&Msg::Rescue(line))?;
    }
    if let Some(check) = check {
        output.line(&Msg::Doctor(DoctorMsg::OfflineCheck {
            exit_code: check["exit_code"].as_i64(),
            output: check["output"].as_str().unwrap_or("").to_owned(),
        }))?;
    }
    Ok(())
}

/// `rescue audit-verify` (F06 §3.5): the whole chain, read only; it is
/// safe while andromedad writes, so online mode uses it too.
pub(super) fn audit_verify(output: Output, paths: &Paths) -> Result<(), CliError> {
    match verify_all(&paths.audit_dir()) {
        Ok(report) => {
            if output.json {
                return Output::data(&json!({
                    "intact": true, "first_seq": report.first_seq, "last_seq": report.last_seq,
                    "last_hash": report.last_hash, "segments": report.segments,
                    "bridges": report.bridges,
                }));
            }
            output.line(&Msg::Rescue(RescueMsg::AuditIntact {
                first: report.first_seq,
                last: report.last_seq,
                segments: report.segments,
                bridges: report.bridges,
            }))
        }
        Err(error) => Err(failed(
            output,
            exit::CHECK_FAILED,
            RescueMsg::AuditBroken {
                error: sanitize_line(&error.to_string()),
            },
        )),
    }
}

/// `rescue clear-stop` and `rescue clear-safe-mode`: `rescue.invoked`
/// first, then the files.
pub(super) fn clear(
    output: Output,
    paths: &Paths,
    target: Target,
    without_audit: bool,
) -> Result<(), CliError> {
    let files: Vec<PathBuf> = match target {
        Target::Stop => stopped_files(paths).into(),
        Target::SafeMode => vec![paths.safe_mode_file()],
    };
    let (action, shown) = match target {
        Target::Stop => ("clear-stop", RescueTarget::Stop),
        Target::SafeMode => ("clear-safe-mode", RescueTarget::SafeMode),
    };
    if !files
        .iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok())
    {
        return output.line(&Msg::Rescue(RescueMsg::NothingToClear { target: shown }));
    }
    let _held = audited(output, paths, action, without_audit)?;
    for path in &files {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(failed(
                    output,
                    exit::RUNTIME,
                    RescueMsg::FileFailed {
                        path: sanitize_line(&path.display().to_string()),
                        error: sanitize_line(&error.to_string()),
                    },
                ));
            }
        }
    }
    output.line(&Msg::Rescue(RescueMsg::Cleared { target: shown }))?;
    output.line(&Msg::Rescue(RescueMsg::NextStep))
}

/// Appends `line` to `logs/rescue.log`: never through a link or into
/// anything but a regular file (rescue is root in a directory the kernel
/// account controls), and handed back to `kernel/`'s owner, as the
/// offline audit log hands back what it writes (T03-15).
fn write_log(paths: &Paths, log: &Path, line: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(log)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let kernel = std::fs::symlink_metadata(paths.kernel_dir())?;
    rustix::fs::fchown(
        &file,
        Some(rustix::fs::Uid::from_raw(kernel.uid())),
        Some(rustix::fs::Gid::from_raw(kernel.gid())),
    )?;
    file.write_all(line.as_bytes())?;
    file.sync_all()
}

/// `--without-audit`: the step goes on under the lock alone, its record
/// (with why the audit log refused it) in `logs/rescue.log`.
fn unaudited(
    output: Output,
    paths: &Paths,
    data: &Value,
    error: &AuditError,
) -> Result<Held, CliError> {
    let lock_path = paths.kernel_lock();
    let now = Utc::now();
    let lock = match take_lock(paths) {
        Ok(Lock::Taken(file)) => file,
        Ok(Lock::Held(pid)) => return Err(hung(output, &pid)),
        Ok(Lock::Missing(path)) => {
            return Err(failed(
                output,
                exit::RUNTIME,
                RescueMsg::NoLockFile {
                    path: sanitize_line(&path.display().to_string()),
                },
            ));
        }
        Err(error) => {
            return Err(failed(
                output,
                exit::RUNTIME,
                RescueMsg::LockUnreadable {
                    path: sanitize_line(&lock_path.display().to_string()),
                    error: sanitize_line(&error.to_string()),
                },
            ));
        }
    };
    let log = paths.logs_dir().join("rescue.log");
    let line = json!({"ts": now, "kind": "rescue.invoked", "principal": "operator",
                      "data": data, "audit_error": error.to_string()});
    write_log(paths, &log, &format!("{line}\n")).map_err(|e| {
        failed(
            output,
            exit::RUNTIME,
            RescueMsg::FileFailed {
                path: sanitize_line(&log.display().to_string()),
                error: sanitize_line(&e.to_string()),
            },
        )
    })?;
    output.note(&Msg::Rescue(RescueMsg::WithoutAudit {
        log: sanitize_line(&log.display().to_string()),
    }));
    Ok(Held::Lock { _lock: lock })
}

/// What holds the volume while a step runs: the offline audit log (the
/// lock is its), or the lock alone (`--without-audit`).
pub(super) enum Held {
    Audit { _audit: Box<OfflineAudit> },
    Lock { _lock: File },
}

/// `rescue.invoked`'s `data` (T10 §4.8).
pub(super) fn invoked_data(action: &str, without_audit: bool) -> Value {
    invoked_data_with(action, without_audit, &json!({}))
}

/// [`invoked_data`] with more `args` (a restore's `VERSION` and target).
pub(super) fn invoked_data_with(action: &str, without_audit: bool, extra: &Value) -> Value {
    let mut args = json!({"without_audit": without_audit});
    if let (Some(args), Some(extra)) = (args.as_object_mut(), extra.as_object()) {
        args.extend(extra.clone());
    }
    json!({
        "mode": "direct",
        "action": action,
        "args": args,
        "uid": rustix::process::getuid().as_raw(),
        "sudo_user": std::env::var("SUDO_USER").ok().map(|user| sanitize_line(&user)),
    })
}

/// Opens the audit log (taking the lock) and appends `rescue.invoked`,
/// synced; the open log holds the lock until dropped. A broken chain is
/// refused, never quarantined here: that is `audit-verify`'s business.
///
/// # Errors
/// The log cannot be opened (the lock held: `WouldBlock`; missing:
/// `NotFound`) or the record cannot be written.
pub(super) fn append_invoked(
    paths: &Paths,
    action: &str,
    data: &Value,
) -> Result<Box<OfflineAudit>, AuditError> {
    let now = Utc::now();
    let mut event = AuditEvent::new(
        "rescue.invoked",
        Principal::Operator,
        format!("rescue {action}"),
    );
    event.data = data.clone();
    let settings = AuditSettings {
        on_broken_chain: OnBrokenChain::Refuse,
        ..AuditSettings::default()
    };
    let mut audit = OfflineAudit::open(paths, &settings, now)?;
    audit.append(event, now)?;
    Ok(Box::new(audit))
}

/// `rescue.invoked` (T10 §4.8 rules): appended and synced before the step.
/// When it cannot be: refused, or with `--without-audit` written to
/// `logs/rescue.log` and the step goes on under the lock alone.
fn audited(
    output: Output,
    paths: &Paths,
    action: &str,
    without_audit: bool,
) -> Result<Held, CliError> {
    audited_with(output, paths, action, without_audit, &json!({}))
}

/// [`audited`] with more `args` in the record.
pub(super) fn audited_with(
    output: Output,
    paths: &Paths,
    action: &str,
    without_audit: bool,
    extra: &Value,
) -> Result<Held, CliError> {
    let lock_path = paths.kernel_lock();
    if !lock_path.exists() {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::NoLockFile {
                path: sanitize_line(&lock_path.display().to_string()),
            },
        ));
    }
    let data = invoked_data_with(action, without_audit, extra);
    let error = match append_invoked(paths, action, &data) {
        Ok(audit) => return Ok(Held::Audit { _audit: audit }),
        Err(AuditError::Io { source, .. }) if source.kind() == std::io::ErrorKind::WouldBlock => {
            let pid = read_small(&lock_path)
                .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned())
                .unwrap_or_default();
            return Err(hung(output, &pid));
        }
        // Gone since the check above: never created (T03-15).
        Err(AuditError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(failed(
                output,
                exit::RUNTIME,
                RescueMsg::NoLockFile {
                    path: sanitize_line(&lock_path.display().to_string()),
                },
            ));
        }
        Err(error) => error,
    };
    if !without_audit {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::AuditRefused {
                error: sanitize_line(&error.to_string()),
            },
        ));
    }
    unaudited(output, paths, &data, &error)
}
