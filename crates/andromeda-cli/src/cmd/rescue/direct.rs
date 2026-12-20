//! Direct mode (T10 §4.8): andromedad is not running and rescue works on
//! the state volume itself, through T03's offline interfaces. Everything
//! here runs as the kernel account (`VolumeLock::as_owner`, or the
//! module's `as_account` without a lock), never as root.

use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::Principal;
use andromeda_core::paths::Paths;
use andromeda_runtime::audit::verify_all;
use andromeda_runtime::audit_offline::{LockError, OfflineAudit, VolumeLock};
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

/// Step 3 of the mode decision, as root: `kernel/.lock` taken without
/// waiting (direct mode; returned, to hold until exit), or held by an
/// andromedad that does not answer. A missing lock file is direct mode too
/// (`None`): andromedad never ran on this volume, and nothing is changed.
/// T03-15's [`VolumeLock`] never creates it.
pub(super) fn probe(output: Output, paths: &Paths) -> Result<Option<VolumeLock>, CliError> {
    match VolumeLock::take(paths) {
        Ok(lock) => Ok(Some(lock)),
        Err(LockError::Missing { .. }) => Ok(None),
        // No `kernel/` at all: never started here either (#319 re-review).
        Err(LockError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(LockError::Held { holder, .. }) => Err(hung(output, holder)),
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

fn hung(output: Output, holder: Option<u32>) -> CliError {
    failed(
        output,
        exit::UNREACHABLE,
        RescueMsg::Hung {
            pid: holder.map(|pid| pid.to_string()).unwrap_or_default(),
        },
    )
}

/// A step that changes the volume without a lock file to hold.
pub(super) fn no_lock_file(output: Output, paths: &Paths) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::NoLockFile {
            path: sanitize_line(&paths.kernel_lock().display().to_string()),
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

/// A small file of the volume, at most 64 KiB, never through a link or
/// from anything but a regular file: a FIFO planted there would hang
/// `status`, and a link would show another file as the volume's.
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
/// safe while andromedad writes, so online mode uses it too. With
/// `sessions`, every session log as well (T03 §4.3.5, release item 21):
/// read only too, against the kernel's own verifying key.
pub(super) fn audit_verify(output: Output, paths: &Paths, sessions: bool) -> Result<(), CliError> {
    if !sessions {
        return audit_chain(output, paths);
    }
    let chain = verify_all(&paths.audit_dir());
    // The chain is reported and judged whatever happens to the session
    // logs: an unreadable key or session directory never hides a broken
    // chain, whose error comes first (T10 §4.4; #457 review).
    let sessions = andromeda_runtime::sessions::kernel_keyring(paths)
        .map_err(|error| {
            let error = sanitize_line(&error.to_string());
            (
                RescueMsg::SessionsKeyUnreadable {
                    error: error.clone(),
                },
                error,
            )
        })
        .and_then(|ring| {
            andromeda_runtime::sessions::verify_session_logs(paths, &ring).map_err(|error| {
                let error = sanitize_line(&error.to_string());
                (
                    RescueMsg::SessionsUnreadable {
                        error: error.clone(),
                    },
                    error,
                )
            })
        });
    if output.json {
        let mut data = match &chain {
            Ok(chain) => json!({
                "intact": true, "first_seq": chain.first_seq, "last_seq": chain.last_seq,
                "last_hash": chain.last_hash, "segments": chain.segments, "bridges": chain.bridges,
            }),
            Err(error) => json!({"intact": false, "error": sanitize_line(&error.to_string())}),
        };
        data["sessions"] = match &sessions {
            Ok(report) => json!(report),
            Err((_, error)) => json!({"intact": false, "error": error}),
        };
        Output::data(&data)?;
    } else {
        if let Ok(chain) = &chain {
            output.line(&Msg::Rescue(RescueMsg::AuditIntact {
                first: chain.first_seq,
                last: chain.last_seq,
                segments: chain.segments,
                bridges: chain.bridges,
            }))?;
        }
        if let Ok(report) = &sessions {
            for line in session_lines(report) {
                output.line(&Msg::Rescue(line))?;
            }
        }
    }
    if let Err(error) = chain {
        let mut failure = failed(
            output,
            exit::CHECK_FAILED,
            RescueMsg::AuditBroken {
                error: sanitize_line(&error.to_string()),
            },
        );
        if let Err((message, _)) = sessions {
            failure.causes.push(output.render(&Msg::Rescue(message)));
        }
        return Err(failure);
    }
    let report = sessions.map_err(|(message, _)| failed(output, exit::RUNTIME, message))?;
    if !report.intact {
        return Err(failed(
            output,
            exit::CHECK_FAILED,
            RescueMsg::SessionsNotIntact {
                broken: report.broken.len(),
                sessions: report.sessions,
            },
        ));
    }
    Ok(())
}

/// What `--sessions` says, in order: the count, each broken session with
/// its code, then what is informational (a torn tail, a missing or
/// mismatched call-index file), never a finding.
pub(super) fn session_lines(
    report: &andromeda_runtime::sessions::SessionsVerifyReport,
) -> Vec<RescueMsg> {
    let mut lines = vec![RescueMsg::SessionsChecked {
        sessions: report.sessions,
        records: report.records,
        broken: report.broken.len(),
    }];
    for broken in &report.broken {
        lines.push(RescueMsg::SessionBroken {
            session: broken.session.to_string(),
            code: broken.code,
        });
    }
    if !report.torn_tails.is_empty() {
        lines.push(RescueMsg::SessionsTorn {
            sessions: report.torn_tails.iter().map(ToString::to_string).collect(),
        });
    }
    if report.sidecars_missing > 0 {
        lines.push(RescueMsg::SidecarsMissing {
            count: report.sidecars_missing,
        });
    }
    for mismatch in &report.index_mismatches {
        lines.push(RescueMsg::IndexMismatch {
            session: mismatch.session.to_string(),
            block: mismatch.sidecar.block,
            expected: mismatch.sidecar.expected,
            found: mismatch.sidecar.found,
        });
    }
    lines
}

/// The chain alone (`rescue audit-verify` without `--sessions`).
fn audit_chain(output: Output, paths: &Paths) -> Result<(), CliError> {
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

/// Who invoked a step that changes the volume, and how.
#[derive(Debug, Clone, Copy)]
pub(super) struct Invoked {
    /// The real uid rescue was started as (the step runs as the kernel
    /// account, so its own uid would say nothing).
    pub(super) uid: u32,
    pub(super) without_audit: bool,
}

impl Invoked {
    pub(super) fn new(uid: u32, without_audit: bool) -> Self {
        Self { uid, without_audit }
    }
}

/// `rescue clear-stop` and `rescue clear-safe-mode`: `rescue.invoked`
/// first, then the files. As the kernel account, under `lock`.
pub(super) fn clear(
    output: Output,
    lock: &VolumeLock,
    target: Target,
    invoked: Invoked,
) -> Result<(), CliError> {
    let paths = lock.paths();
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
    audited(output, lock, action, invoked)?;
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

/// Appends `line` to `logs/rescue.log`, as the kernel account: never
/// through a link or into anything but a regular file (a FIFO would hang
/// the step), created the kernel account's.
fn write_log(log: &Path, line: &str) -> std::io::Result<()> {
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
) -> Result<(), CliError> {
    let log = paths.logs_dir().join("rescue.log");
    let line = json!({"ts": Utc::now(), "kind": "rescue.invoked", "principal": "operator",
                      "data": data, "audit_error": error.to_string()});
    write_log(&log, &format!("{line}\n")).map_err(|e| {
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
    Ok(())
}

/// `rescue.invoked`'s `data` (T10 §4.8 rules).
pub(super) fn invoked_data(action: &str, invoked: Invoked) -> Value {
    invoked_data_with(action, invoked, &json!({}))
}

/// [`invoked_data`] with more `args` (a restore's `VERSION` and target).
pub(super) fn invoked_data_with(action: &str, invoked: Invoked, extra: &Value) -> Value {
    let mut args = json!({"without_audit": invoked.without_audit});
    if let (Some(args), Some(extra)) = (args.as_object_mut(), extra.as_object()) {
        args.extend(extra.clone());
    }
    json!({
        "mode": "direct",
        "action": action,
        "args": args,
        "uid": invoked.uid,
        "sudo_user": std::env::var("SUDO_USER").ok().map(|user| sanitize_line(&user)),
    })
}

/// Append `rescue.invoked` with `data` and sync it, through T03-15's
/// `OfflineAudit` under `lock`; as the kernel account (`OfflineAudit`
/// refuses any other).
///
/// Opening the log repairs it as startup step 6 does (a torn tail cut, an
/// interrupted retention's leftovers removed); the next start sees a clean
/// log, so what was repaired goes into `data.recovered` (T03 §4.7.4):
/// `audit_truncated_bytes`, as `daemon.started` names it, and
/// `audit_pruned_leftovers`. `data` keeps it when the append then fails,
/// for `logs/rescue.log`.
pub(super) fn append_invoked(
    lock: &VolumeLock,
    action: &str,
    data: &mut Value,
) -> Result<(), AuditError> {
    let now = Utc::now();
    // Refuse a broken chain rather than quarantine it here: that is
    // `audit-verify`'s business.
    let settings = AuditSettings {
        on_broken_chain: OnBrokenChain::Refuse,
        ..AuditSettings::default()
    };
    let mut audit = OfflineAudit::open(lock, &settings, now)?;
    let truncated = match audit.recovery() {
        andromeda_runtime::chain::Recovery::TornTail { dropped_bytes, .. } => *dropped_bytes,
        andromeda_runtime::chain::Recovery::Clean => 0,
    };
    data["recovered"] = json!({
        "audit_truncated_bytes": truncated,
        "audit_pruned_leftovers": audit.pruned_leftovers(),
    });
    let mut event = AuditEvent::new(
        "rescue.invoked",
        Principal::Operator,
        format!("rescue {action}"),
    );
    event.data = data.clone();
    audit.append(event, now).map(drop)
}

/// `rescue.invoked` (T10 §4.8 rules): appended and synced before the step,
/// as the kernel account. When it cannot be: refused, or with
/// `--without-audit` written to `logs/rescue.log` and the step goes on
/// under the lock alone.
fn audited(
    output: Output,
    lock: &VolumeLock,
    action: &str,
    invoked: Invoked,
) -> Result<(), CliError> {
    audited_with(output, lock, action, invoked, &json!({}))
}

/// [`audited`] with more `args` in the record.
pub(super) fn audited_with(
    output: Output,
    lock: &VolumeLock,
    action: &str,
    invoked: Invoked,
    extra: &Value,
) -> Result<(), CliError> {
    let mut data = invoked_data_with(action, invoked, extra);
    let Err(error) = append_invoked(lock, action, &mut data) else {
        return Ok(());
    };
    if !invoked.without_audit {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::AuditRefused {
                error: sanitize_line(&error.to_string()),
            },
        ));
    }
    unaudited(output, lock.paths(), &data, &error)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--sessions` says the count, each broken log with its code, then the
    /// informational lines (torn tails, missing or mismatched call-index
    /// files), which never make it fail.
    #[test]
    fn session_lines_name_every_finding() {
        use andromeda_runtime::sessions::callindex::SidecarMismatch;
        use andromeda_runtime::sessions::{
            BrokenLogCode, BrokenSession, IndexCode, IndexMismatch, SessionsVerifyReport,
        };
        let id = |n: u32| -> andromeda_core::SessionId {
            format!("7979a783-3202-4c37-81e0-5504bb5f{n:04x}")
                .parse()
                .unwrap()
        };
        let report = SessionsVerifyReport {
            sessions: 5,
            records: 812,
            intact: false,
            broken: vec![BrokenSession {
                session: id(1),
                code: BrokenLogCode::SignatureInvalid,
            }],
            torn_tails: vec![id(2)],
            sidecars_missing: 3,
            index_mismatches: vec![IndexMismatch {
                session: id(3),
                code: IndexCode::IndexMismatch,
                sidecar: SidecarMismatch {
                    block: 2,
                    expected: 4096,
                    found: None,
                },
            }],
        };
        assert_eq!(
            session_lines(&report),
            vec![
                RescueMsg::SessionsChecked {
                    sessions: 5,
                    records: 812,
                    broken: 1
                },
                RescueMsg::SessionBroken {
                    session: id(1).to_string(),
                    code: BrokenLogCode::SignatureInvalid
                },
                RescueMsg::SessionsTorn {
                    sessions: vec![id(2).to_string()]
                },
                RescueMsg::SidecarsMissing { count: 3 },
                RescueMsg::IndexMismatch {
                    session: id(3).to_string(),
                    block: 2,
                    expected: 4096,
                    found: None
                },
            ]
        );
    }
}
