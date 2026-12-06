//! Startup step 6 and `capabilities {refresh: true}` (T06 §4.5.4): run
//! `andromeda-sandbox selfcheck` once per identity through the ordinary
//! spawn path (H2–H12, cgroup, launcher) and stop claiming what it could
//! not confirm.

use std::collections::BTreeMap;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::NetworkNeed;
use tokio::sync::{mpsc, oneshot};

use super::process::{self, ProcControl, Sink};
use super::server::HelperState;
use crate::launcher::selfcheck::{
    self, CGROUP, LANDLOCK_WRITE, SECCOMP, SPAWN, SelfcheckArgs, SelfcheckReport,
};
use crate::proto::{
    Account, Exit, Frame, HelperCapabilities, HelperMessage, OnDisconnect, ProfileName,
    Requirements, SelftestReport, SelftestResult, Signal, SignalTarget, SpawnId, SpawnKind,
    SpawnLimits, SpawnRequest, StdioMode, StdioPlan,
};

/// The profile each identity's selfcheck runs under.
pub const TOOL_PROFILE: &str = "workspace";
pub const HARNESS_PROFILE: &str = "service-lisa";
/// How long one selfcheck may take before it is killed.
const TIMEOUT: Duration = Duration::from_secs(15);
/// Most selfcheck output kept.
const MAX_OUTPUT: usize = 64 * 1024;

/// Admission rules that refuse a selfcheck without saying anything about
/// the sandbox: the account is frozen after `kill_all` (H4), or the helper
/// is at its spawn limit or rate (H12).
const NOT_ADMITTED: [&str; 2] = ["H4", "H12"];

/// Run the selfcheck for both identities against the startup report and
/// return the report with the selftest applied. An identity whose
/// selfcheck was not admitted (H4, H12) learns nothing and keeps its result
/// from `previous`; the other is checked as usual (#157 re-review: a frozen
/// tool account used to skip the harness's check too). `None` when
/// neither was admitted: the caller keeps the last report.
pub(super) async fn run(
    state: &Arc<HelperState>,
    base: &HelperCapabilities,
    previous: &SelftestReport,
) -> Option<HelperCapabilities> {
    let tool = identity(state, base, Account::Tool, TOOL_PROFILE).await;
    let harness = identity(state, base, Account::Harness, HARNESS_PROFILE).await;
    if tool.is_none() && harness.is_none() {
        return None;
    }
    let tool = tool.unwrap_or_else(|| previous.tool.clone());
    let harness = harness.unwrap_or_else(|| previous.harness.clone());
    let mut caps = base.clone();
    selfcheck::apply(
        &mut caps,
        SelftestReport {
            tool,
            harness,
            package_manager: None,
        },
    );
    Some(caps)
}

/// A directory DAC lets everyone write but no profile grants: only
/// Landlock can keep the selfcheck from creating a file in it. Root owns
/// it, so the helper can remove it again without `CAP_DAC_OVERRIDE`.
struct ProbeDir(PathBuf);

impl ProbeDir {
    fn create() -> std::io::Result<Self> {
        let path = PathBuf::from(format!("/var/tmp/andromeda-probe-{}", SpawnId::new()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = Self(path);
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o777))?;
        Ok(dir)
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One identity: require every mechanism the report claims. A launch that
/// fails at the Landlock, seccomp or cgroup step disproves that mechanism;
/// the selfcheck then runs again without it so that the other checks still
/// happen. When Landlock was applied, the UID checks run once more without
/// it: they test DAC, the first line of defence (§4.11), and a Landlock
/// deny set would otherwise refuse `kernel_dir` for them (#146 review).
/// `None`: not admitted (see [`run`]).
async fn identity(
    state: &Arc<HelperState>,
    base: &HelperCapabilities,
    account: Account,
    profile: &str,
) -> Option<SelftestResult> {
    let mut require = Requirements {
        landlock: base.landlock.fs,
        seccomp: base.seccomp.available,
        // The join is only proven by joining (#142 review).
        cgroup: base.cgroup.delegated,
    };
    let mut failed = Vec::new();
    loop {
        let probe = if require.landlock {
            match ProbeDir::create() {
                Ok(dir) => Some(dir),
                Err(err) => {
                    eprintln!("andromeda-sandbox spawner: selfcheck probe directory: {err}");
                    failed.push(LANDLOCK_WRITE.to_owned());
                    None
                }
            }
        } else {
            None
        };
        let args = SelfcheckArgs {
            kernel_dir: state.config.paths.kernel_dir(),
            spawner_sock: state.config.socket.clone(),
            lisa_home: (account == Account::Tool).then(|| state.config.paths.lisa_home()),
            probe_dir: probe.as_ref().map(|p| p.0.clone()),
            // The launcher inherits the helper's filters and adds its own.
            seccomp: require
                .seccomp
                .then(|| selfcheck::filter_count().unwrap_or(0)),
            egress: base.egress_filter.in_effect(),
            // Only the tool account loses loopback DNS (#157 decision).
            dns: base.egress_filter.in_effect() && account == Account::Tool,
        };
        let outcome = check(state, base, account, profile, &args, require).await;
        drop(probe);
        match outcome {
            Ok(report) => {
                failed.extend(report.result(&args.checks()).failed);
                break;
            }
            Err((step, message)) if step == "landlock" && require.landlock => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account}: {message}");
                failed.push(LANDLOCK_WRITE.to_owned());
                require.landlock = false;
            }
            Err((step, message)) if step == "seccomp" && require.seccomp => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account}: {message}");
                failed.push(SECCOMP.to_owned());
                require.seccomp = false;
            }
            Err((step, message)) if step == "cgroup" && require.cgroup => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account}: {message}");
                failed.push(CGROUP.to_owned());
                require.cgroup = false;
            }
            Err((step, message)) if NOT_ADMITTED.contains(&step.as_str()) => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account} not admitted: {message}");
                return None;
            }
            Err((step, message)) => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account} at {step}: {message}");
                failed.push(SPAWN.to_owned());
                break;
            }
        }
    }
    if require.landlock && !failed.iter().any(|f| f == SPAWN) {
        let args = SelfcheckArgs {
            kernel_dir: state.config.paths.kernel_dir(),
            spawner_sock: state.config.socket.clone(),
            lisa_home: (account == Account::Tool).then(|| state.config.paths.lisa_home()),
            probe_dir: None,
            seccomp: None,
            egress: false,
            dns: false,
        };
        let without = Requirements {
            landlock: false,
            ..require
        };
        match check(state, base, account, profile, &args, without).await {
            Ok(report) => failed.extend(report.result(&args.checks()).failed),
            Err((step, message)) if NOT_ADMITTED.contains(&step.as_str()) => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account} not admitted: {message}");
                return None;
            }
            Err((step, message)) => {
                eprintln!(
                    "andromeda-sandbox spawner: selfcheck {account} without Landlock at {step}: {message}"
                );
                failed.push(SPAWN.to_owned());
            }
        }
    }
    failed.sort();
    failed.dedup();
    Some(SelftestResult {
        ok: failed.is_empty(),
        failed,
    })
}

/// One selfcheck run. The report counts only if the selfcheck exited
/// normally with 0 or 1, 0 exactly when every check passed, and the report
/// names each requested check at most once and nothing else: the process
/// can be dumped after `execve`, so another process of its identity could
/// write to its output (#146 review). Anything else is an `Err` with step
/// `report`, which the caller records as `spawn`.
async fn check(
    state: &Arc<HelperState>,
    base: &HelperCapabilities,
    account: Account,
    profile: &str,
    args: &SelfcheckArgs,
    require: Requirements,
) -> Result<SelfcheckReport, (String, String)> {
    let Some(request) = request(&state.launcher, account, profile, args, require) else {
        return Err(("spec".to_owned(), "the helper path is not UTF-8".to_owned()));
    };
    let (stdout, exit) = spawn(state, base, request).await?;
    let report = judge(&stdout, &exit, &args.checks()).map_err(|why| ("report".to_owned(), why))?;
    for check in report.checks.iter().filter(|c| !c.ok) {
        eprintln!(
            "andromeda-sandbox spawner: selfcheck {account} {}: {}",
            check.name, check.detail
        );
    }
    Ok(report)
}

/// See [`check`].
fn judge(stdout: &[u8], exit: &Exit, requested: &[&str]) -> Result<SelfcheckReport, String> {
    if let Some(signal) = &exit.signal {
        return Err(format!("the selfcheck was killed by {signal}"));
    }
    let code = exit.exit_code;
    if !matches!(code, Some(0 | 1)) {
        return Err(format!("the selfcheck exited with {code:?}"));
    }
    let report: SelfcheckReport =
        serde_json::from_slice(stdout).map_err(|e| format!("unreadable report: {e}"))?;
    report.validate(requested)?;
    if (code == Some(0)) != report.ok() {
        return Err(format!(
            "exit code {code:?} contradicts the report (all passed: {})",
            report.ok()
        ));
    }
    Ok(report)
}

fn request(
    launcher: &Path,
    account: Account,
    profile: &str,
    args: &SelfcheckArgs,
    require: Requirements,
) -> Option<SpawnRequest> {
    let mut words = vec!["selfcheck".to_owned()];
    words.extend(args.to_args());
    Some(SpawnRequest {
        spawn_id: SpawnId::new(),
        kind: SpawnKind::Exec,
        account,
        profile: ProfileName::new(profile).ok()?,
        program: launcher.to_str()?.to_owned(),
        args: words,
        env: BTreeMap::new(),
        cwd: PathBuf::from("/"),
        write_roots: Vec::new(),
        hidden_paths: Vec::new(),
        network: NetworkNeed::None,
        limits: SpawnLimits {
            wall_seconds: u32::try_from(TIMEOUT.as_secs()).unwrap_or(u32::MAX),
            cpu_seconds: Some(5),
            memory_bytes: Some(256 << 20),
            max_processes: Some(16),
        },
        stdio: StdioPlan {
            stdin: StdioMode::Null,
            stdout: StdioMode::Pipe,
            stderr: StdioMode::Null,
        },
        on_disconnect: OnDisconnect::Kill,
        require,
        label: "selfcheck".to_owned(),
    })
}

/// Spawn like a client would, but against the startup report `base`, and
/// collect standard output until `exit`. Errors carry the failing step and
/// a message.
async fn spawn(
    state: &Arc<HelperState>,
    base: &HelperCapabilities,
    request: SpawnRequest,
) -> Result<(Vec<u8>, Exit), (String, String)> {
    let (control, control_rx) = mpsc::channel(4);
    let profile = state
        .admit(&request, control.clone())
        .map_err(|err| (err.rule.to_owned(), err.message))?;
    let (out, mut frames) = mpsc::channel(32);
    let (done, _closed) = oneshot::channel();
    // The retry after a failed join runs without a cgroup: it must not be
    // given one again, or it fails at `cgroup` once more and is recorded
    // as `spawn`, withdrawing everything instead of the delegation alone
    // (#146 re-review).
    let basis = process::Basis {
        cgroups: base.cgroup.delegated && request.require.cgroup,
        ..process::Basis::of(base)
    };
    tokio::spawn(process::supervise(
        Arc::clone(state),
        request,
        profile,
        Sink::new(out, done),
        control_rx,
        basis,
    ));
    let mut deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut killed = false;
    let mut stdout = Vec::new();
    loop {
        let frame = match tokio::time::timeout_at(deadline, frames.recv()).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return Err(("exit".into(), "the selfcheck ended without exit".into())),
            Err(_) if !killed => {
                let _ = control
                    .send(ProcControl::Signal(Signal::Kill, SignalTarget::Group))
                    .await;
                killed = true;
                deadline += Duration::from_secs(5);
                continue;
            }
            Err(_) => return Err(("timeout".into(), "the selfcheck did not exit".into())),
        };
        match frame {
            Frame::Stdout(bytes) if stdout.len() < MAX_OUTPUT => stdout.extend(bytes),
            Frame::Control(text) => match HelperMessage::decode(&text) {
                Ok(HelperMessage::SpawnFailed(failed)) => {
                    return Err((failed.step, failed.message));
                }
                Ok(HelperMessage::Exit(_)) if killed => {
                    return Err(("timeout".into(), "the selfcheck was killed".into()));
                }
                Ok(HelperMessage::Exit(exit)) => return Ok((stdout, exit)),
                _ => {}
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::selfcheck::{CheckResult, KERNEL_DIR, UID};
    use crate::proto::ExitUsage;

    fn exit(code: Option<i32>, signal: Option<&str>) -> Exit {
        Exit {
            spawn_id: SpawnId::new(),
            exit_code: code,
            signal: signal.map(str::to_owned),
            usage: ExitUsage {
                cpu_user_ms: None,
                cpu_sys_ms: None,
                memory_peak_bytes: None,
            },
            oom_kill: false,
            leftovers_killed: 0,
            backstop: false,
        }
    }

    fn report(checks: &[(&str, bool)]) -> Vec<u8> {
        serde_json::to_vec(&SelfcheckReport {
            checks: checks
                .iter()
                .map(|(name, ok)| CheckResult {
                    name: (*name).to_owned(),
                    ok: *ok,
                    detail: String::new(),
                })
                .collect(),
        })
        .unwrap()
    }

    /// The #146 review, minor 2: a forged or garbled report confirms
    /// nothing.
    #[test]
    fn only_an_honest_report_counts() {
        let requested = [UID, KERNEL_DIR];
        let passing = report(&[(UID, true), (KERNEL_DIR, true)]);
        assert!(judge(&passing, &exit(Some(0), None), &requested).is_ok());
        let failing = report(&[(UID, true), (KERNEL_DIR, false)]);
        assert!(judge(&failing, &exit(Some(1), None), &requested).is_ok());
        for (stdout, exit, why) in [
            // Killed after writing (the forgery of the review).
            (passing.clone(), exit(None, Some("KILL")), "signal"),
            // Exit codes that do not match the report, or are not 0/1.
            (passing.clone(), exit(Some(1), None), "code 1 for a pass"),
            (failing.clone(), exit(Some(0), None), "code 0 for a failure"),
            (passing.clone(), exit(Some(2), None), "code 2"),
            // `[uid fail, uid ok]`.
            (
                report(&[(UID, false), (UID, true), (KERNEL_DIR, true)]),
                exit(Some(1), None),
                "duplicate",
            ),
            (
                report(&[(UID, true), (KERNEL_DIR, true), (SECCOMP, true)]),
                exit(Some(0), None),
                "unrequested",
            ),
            (b"not json".to_vec(), exit(Some(0), None), "garbage"),
        ] {
            assert!(judge(&stdout, &exit, &requested).is_err(), "{why}");
        }
    }
}
