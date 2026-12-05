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
    self, LANDLOCK_WRITE, SECCOMP, SPAWN, SelfcheckArgs, SelfcheckReport,
};
use crate::proto::{
    Account, Frame, HelperCapabilities, HelperMessage, OnDisconnect, ProfileName, Requirements,
    SelftestReport, SelftestResult, Signal, SignalTarget, SpawnId, SpawnKind, SpawnLimits,
    SpawnRequest, StdioMode, StdioPlan,
};

/// The profile each identity's selfcheck runs under.
pub const TOOL_PROFILE: &str = "workspace";
pub const HARNESS_PROFILE: &str = "service-lisa";
/// How long one selfcheck may take before it is killed.
const TIMEOUT: Duration = Duration::from_secs(15);
/// Most selfcheck output kept.
const MAX_OUTPUT: usize = 64 * 1024;

/// Run the selfcheck for both identities against the startup report and
/// return the report with the selftest applied.
pub(super) async fn run(state: &Arc<HelperState>, base: &HelperCapabilities) -> HelperCapabilities {
    let tool = identity(state, base, Account::Tool, TOOL_PROFILE).await;
    let harness = identity(state, base, Account::Harness, HARNESS_PROFILE).await;
    let mut caps = base.clone();
    selfcheck::apply(&mut caps, SelftestReport { tool, harness });
    caps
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
/// fails at the Landlock or seccomp step disproves that mechanism; the
/// selfcheck then runs again without it so that the other checks still
/// happen.
async fn identity(
    state: &Arc<HelperState>,
    base: &HelperCapabilities,
    account: Account,
    profile: &str,
) -> SelftestResult {
    let mut require = Requirements {
        landlock: base.landlock.fs,
        seccomp: base.seccomp.available,
        cgroup: false,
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
            egress: base.egress_filter.installed,
        };
        let outcome = match request(&state.launcher, account, profile, &args, require) {
            Some(request) => spawn(state, request).await,
            None => Err(("spec".to_owned(), "the helper path is not UTF-8".to_owned())),
        };
        drop(probe);
        match outcome {
            Ok(stdout) => {
                match serde_json::from_slice::<SelfcheckReport>(&stdout) {
                    Ok(report) => {
                        for check in report.checks.iter().filter(|c| !c.ok) {
                            eprintln!(
                                "andromeda-sandbox spawner: selfcheck {account} {}: {}",
                                check.name, check.detail
                            );
                        }
                        failed.extend(report.result(&args.checks()).failed);
                    }
                    Err(err) => {
                        eprintln!("andromeda-sandbox spawner: selfcheck {account}: {err}");
                        failed.push(SPAWN.to_owned());
                    }
                }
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
            Err((step, message)) => {
                eprintln!("andromeda-sandbox spawner: selfcheck {account} at {step}: {message}");
                failed.push(SPAWN.to_owned());
                break;
            }
        }
    }
    failed.sort();
    failed.dedup();
    SelftestResult {
        ok: failed.is_empty(),
        failed,
    }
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

/// Spawn like a client would and collect standard output until `exit`.
/// Errors carry the failing step and a message.
async fn spawn(
    state: &Arc<HelperState>,
    request: SpawnRequest,
) -> Result<Vec<u8>, (String, String)> {
    let (control, control_rx) = mpsc::channel(4);
    let profile = state
        .admit(&request, control.clone())
        .map_err(|err| (err.rule.to_owned(), err.message))?;
    let (out, mut frames) = mpsc::channel(32);
    let (done, _closed) = oneshot::channel();
    tokio::spawn(process::supervise(
        Arc::clone(state),
        request,
        profile,
        Sink::new(out, done),
        control_rx,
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
                Ok(HelperMessage::Exit(_)) => return Ok(stdout),
                _ => {}
            },
            _ => {}
        }
    }
}
