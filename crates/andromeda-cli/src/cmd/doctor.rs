//! `andromeda doctor` (T10 §4.6.2, F06 §3.1, T10-6): the first stop when
//! something is wrong.
//!
//! Each check of F06 §3.1 ends `pass`, `warn`, `fail` or `skip`; `skip` is
//! for what this andromedad does not report (yet), or what the caller's
//! principal may not see. Exit status: 0 with only passes and warnings, 8
//! with a failure (`--strict`: a warning too), 3 when andromedad cannot be
//! reached. Then the offline branch still says what can be found locally:
//! the socket, the state volume's `VERSION`, the last startup failure and,
//! as root, `andromedad --check`.
//!
//! `--json` prints the report (T10 §4.6.2's shape) even when the exit
//! status is 8 or 3: the report is the answer, not an error.

use std::fmt::Write as _;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use andromeda_core::paths::{Executable, InstallLayout, Paths, install_layout};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{COMMIT, Context, VERSION};
use crate::client::{API_VERSION, Client, ClientError, Method};
use crate::failure::{CliError, exit, local_message};
use crate::messages::{DoctorMsg, Msg};
use crate::output::{Output, sanitize_line};

#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    /// Count warnings as failures (exit 8).
    #[arg(long)]
    strict: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
}

/// One check: its F06 §3.1 name, status and message.
#[derive(Debug, Clone)]
struct Check {
    name: &'static str,
    status: Status,
    message: DoctorMsg,
}

fn check(name: &'static str, status: Status, message: DoctorMsg) -> Check {
    Check {
        name,
        status,
        message,
    }
}

/// Free space below which `disk` warns, and fails (F06 §3.1).
const DISK_WARN_BYTES: u64 = 2 << 30;
const DISK_FAIL_BYTES: u64 = 256 << 20;
/// An approval older than half its default 10 minutes warns (F04 §6.1).
const APPROVAL_WARN_SECONDS: u64 = 300;
/// How long `andromedad --check` may take in the offline branch.
const CHECK_SECONDS: u64 = 10;

/// What a request to andromedad gave.
enum Answer {
    Body(Value),
    /// 404: this andromedad does not serve it (yet).
    NotServed,
    /// 401 or 403: not for this principal.
    NotVisible,
    Failed(String),
}

fn ask(client: &Client, output: Output, path: &str) -> Answer {
    match client.send(Method::Get, path, None) {
        Ok(body) => Answer::Body(body),
        Err(error) => match error.status() {
            Some(404) => Answer::NotServed,
            Some(401 | 403) => Answer::NotVisible,
            _ => Answer::Failed(sanitize_line(&output.render(&local_or_http(&error)))),
        },
    }
}

/// The catalog's explanation of a failed request, without the extra
/// `whoami` request `CliError::from_client` may make.
fn local_or_http(error: &ClientError) -> Msg {
    match error {
        ClientError::Http(failure) => Msg::HttpFailed {
            request: failure.request.clone(),
            status: failure.status,
            code: failure.code.clone(),
        },
        other => local_message(other),
    }
}

/// The `skip` (or `warn` for a failed request) for an answer that is not
/// a body; `None` for a body.
fn unanswered(name: &'static str, answer: &Answer, principal: &str) -> Option<Check> {
    match answer {
        Answer::Body(_) => None,
        Answer::NotServed => Some(check(name, Status::Skip, DoctorMsg::NotServed)),
        Answer::NotVisible => Some(check(
            name,
            Status::Skip,
            DoctorMsg::NotVisible {
                principal: principal.to_owned(),
            },
        )),
        Answer::Failed(detail) => Some(check(
            name,
            Status::Warn,
            DoctorMsg::RequestFailed {
                detail: detail.clone(),
            },
        )),
    }
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(sanitize_line)
}

/// `identity` from `GET /v2/whoami`.
fn identity(whoami: &Answer) -> (Check, String) {
    match whoami {
        Answer::Body(body) => {
            let principal = text(&body["principal"]).unwrap_or_else(|| "unknown".to_owned());
            let uid = body["uid"].as_u64();
            let status = if principal == "operator" {
                Status::Pass
            } else {
                Status::Warn
            };
            (
                check(
                    "identity",
                    status,
                    DoctorMsg::Identity {
                        principal: principal.clone(),
                        uid,
                    },
                ),
                principal,
            )
        }
        other => (
            unanswered("identity", other, "unknown")
                .unwrap_or_else(|| check("identity", Status::Skip, DoctorMsg::NotReported)),
            "unknown".to_owned(),
        ),
    }
}

/// `posture` from `GET /v2/posture` (T07 §4.9).
fn posture(answer: &Answer, principal: &str) -> Check {
    if let Some(check) = unanswered("posture", answer, principal) {
        return check;
    }
    let Answer::Body(body) = answer else {
        unreachable!("unanswered handles the rest")
    };
    let posture = &body["posture"];
    let degraded: Vec<String> = posture["degraded"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| text(&item["code"]))
                .collect()
        })
        .unwrap_or_default();
    let summary = DoctorMsg::Posture {
        kind: text(&posture["kind"]).unwrap_or_else(|| "?".to_owned()),
        boundary: text(&posture["boundary"]).unwrap_or_else(|| "?".to_owned()),
        degraded: degraded.clone(),
    };
    check(
        "posture",
        if degraded.is_empty() {
            Status::Pass
        } else {
            Status::Warn
        },
        summary,
    )
}

/// `sandbox` and `services` from `GET /v2/services` (F06 §3.3), and the
/// safe mode `health` reports.
fn services(answer: &Answer, principal: &str, health: &Value) -> [Check; 2] {
    let safe_mode = health["safe_mode"]["active"] == true;
    let Answer::Body(body) = answer else {
        let skipped = |name| {
            unanswered(name, answer, principal)
                .unwrap_or_else(|| check(name, Status::Skip, DoctorMsg::NotReported))
        };
        let services = if safe_mode {
            check(
                "services",
                Status::Fail,
                DoctorMsg::SafeMode {
                    service: text(&health["safe_mode"]["service"]),
                },
            )
        } else {
            skipped("services")
        };
        return [skipped("sandbox"), services];
    };
    let spawner = body["components"]
        .as_array()
        .and_then(|components| components.iter().find(|item| item["name"] == "spawner"));
    let sandbox = match spawner {
        Some(spawner) if spawner["state"] == "ready" => check(
            "sandbox",
            Status::Pass,
            DoctorMsg::SandboxReady {
                backend: text(&spawner["backend"]),
            },
        ),
        Some(spawner) => check(
            "sandbox",
            Status::Fail,
            DoctorMsg::SandboxUnavailable {
                state: text(&spawner["state"]).unwrap_or_else(|| "?".to_owned()),
            },
        ),
        None => check("sandbox", Status::Skip, DoctorMsg::NotReported),
    };
    let list = body["services"].as_array().cloned().unwrap_or_default();
    let not_ready = |critical: bool| -> Vec<String> {
        list.iter()
            .filter(|service| (service["critical"] == true) == critical)
            .filter(|service| service["state"] != "ready")
            .map(|service| {
                format!(
                    "{} {}",
                    text(&service["name"]).unwrap_or_else(|| "?".to_owned()),
                    text(&service["state"]).unwrap_or_else(|| "?".to_owned())
                )
            })
            .collect()
    };
    let critical_failed: Vec<String> = list
        .iter()
        .filter(|service| service["critical"] == true && service["state"] == "failed")
        .filter_map(|service| text(&service["name"]))
        .collect();
    let services = if safe_mode {
        check(
            "services",
            Status::Fail,
            DoctorMsg::SafeMode {
                service: text(&health["safe_mode"]["service"]),
            },
        )
    } else if !critical_failed.is_empty() {
        check(
            "services",
            Status::Fail,
            DoctorMsg::ServicesFailed {
                services: critical_failed,
            },
        )
    } else {
        let mut waiting = not_ready(true);
        waiting.extend(not_ready(false));
        if waiting.is_empty() {
            check(
                "services",
                Status::Pass,
                DoctorMsg::ServicesReady { count: list.len() },
            )
        } else {
            check(
                "services",
                Status::Warn,
                DoctorMsg::ServicesNotReady { services: waiting },
            )
        }
    };
    [sandbox, services]
}

/// `providers` from `GET /v2/models/providers` (T05 §4.11.1).
fn providers(answer: &Answer, principal: &str) -> Check {
    if let Some(check) = unanswered("providers", answer, principal) {
        return check;
    }
    let Answer::Body(body) = answer else {
        unreachable!("unanswered handles the rest")
    };
    let keyed: Vec<&Value> = body["providers"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter(|provider| provider["enabled"] != false)
                .filter(|provider| provider["secret_present"] == true)
                .collect()
        })
        .unwrap_or_default();
    if keyed.is_empty() {
        return check("providers", Status::Fail, DoctorMsg::ProvidersNoKey);
    }
    let named = |filter: &dyn Fn(&Value) -> bool| -> Vec<String> {
        keyed
            .iter()
            .filter(|provider| filter(&provider["last_probe"]))
            .filter_map(|provider| text(&provider["id"]))
            .collect()
    };
    let passed = named(&|probe| probe["ok"] == true);
    let failed = named(&|probe| probe.is_object() && probe["ok"] != true);
    let unprobed = named(&Value::is_null);
    match (passed.is_empty(), failed.is_empty()) {
        (false, true) if unprobed.is_empty() => check(
            "providers",
            Status::Pass,
            DoctorMsg::ProvidersOk { providers: passed },
        ),
        (true, false) => check(
            "providers",
            Status::Fail,
            DoctorMsg::ProvidersFailed { failed },
        ),
        (_, false) => check(
            "providers",
            Status::Warn,
            DoctorMsg::ProvidersFailed { failed },
        ),
        _ => check(
            "providers",
            Status::Warn,
            DoctorMsg::ProvidersNotProbed {
                providers: unprobed,
            },
        ),
    }
}

/// The checks read from `GET /v2/health` (F06 §3.2): `generation`,
/// `approvals`, `stopped`, `audit`, `disk`. A field this andromedad
/// reports as `null` is skipped.
fn from_health(health: &Value) -> Vec<Check> {
    let skip = |name| check(name, Status::Skip, DoctorMsg::NotReported);
    let generation = &health["generation"];
    let generation = match generation["current"].as_u64() {
        None => skip("generation"),
        Some(current) => {
            let good = generation["good"].as_u64();
            let tainted = generation["current_tainted"] == true;
            check(
                "generation",
                if good == Some(current) && !tainted {
                    Status::Pass
                } else {
                    Status::Warn
                },
                DoctorMsg::Generation {
                    current,
                    good,
                    tainted,
                },
            )
        }
    };
    let approvals = &health["approvals"];
    let approvals = match approvals["pending"].as_u64() {
        None => skip("approvals"),
        Some(pending) => {
            let oldest = approvals["oldest_pending_age_seconds"].as_u64();
            check(
                "approvals",
                if oldest.is_some_and(|age| age >= APPROVAL_WARN_SECONDS) {
                    Status::Warn
                } else {
                    Status::Pass
                },
                DoctorMsg::Approvals {
                    pending,
                    oldest_seconds: oldest,
                },
            )
        }
    };
    let stopped = &health["stopped"];
    let stopped = match stopped["active"].as_bool() {
        None => skip("stopped"),
        Some(false) => check("stopped", Status::Pass, DoctorMsg::NotStopped),
        Some(true) => check(
            "stopped",
            Status::Warn,
            DoctorMsg::Stopped {
                since: text(&stopped["since"]),
                by: text(&stopped["by"]),
            },
        ),
    };
    let audit = match health["audit"]["writable"].as_bool() {
        None => skip("audit"),
        Some(true) => check("audit", Status::Pass, DoctorMsg::AuditWritable),
        Some(false) => check("audit", Status::Fail, DoctorMsg::AuditUnwritable),
    };
    let disk = match health["disk"]["home_free_bytes"].as_u64() {
        None => skip("disk"),
        Some(free) => check(
            "disk",
            if free < DISK_FAIL_BYTES {
                Status::Fail
            } else if free < DISK_WARN_BYTES {
                Status::Warn
            } else {
                Status::Pass
            },
            DoctorMsg::Disk { free_bytes: free },
        ),
    };
    vec![generation, approvals, stopped, audit, disk]
}

/// `cli_path`: where `andromeda` resolves on `PATH`, against the install
/// layout's `expected` (T10 §4.12).
fn cli_path(path: Option<&std::ffi::OsStr>, expected: &Path) -> Check {
    let found = path.and_then(|path| {
        std::env::split_paths(path)
            .map(|dir| dir.join("andromeda"))
            .find(|candidate| candidate.is_file())
    });
    let shown = |path: &Path| sanitize_line(&path.display().to_string());
    match found {
        Some(found) if found == expected => check(
            "cli_path",
            Status::Pass,
            DoctorMsg::CliPath {
                path: shown(&found),
            },
        ),
        Some(found) => check(
            "cli_path",
            Status::Warn,
            DoctorMsg::CliPathOther {
                path: shown(&found),
                expected: shown(expected),
            },
        ),
        None => check("cli_path", Status::Warn, DoctorMsg::CliPathMissing),
    }
}

/// `approval_provenance` (F04 §6.2.2): the approval's provenance check
/// reads other processes' entries in `/proc`, which `hidepid` hides.
fn approval_provenance(mountinfo: Option<&str>) -> Check {
    let Some(mountinfo) = mountinfo else {
        return check("approval_provenance", Status::Skip, DoctorMsg::NoProc);
    };
    let hidden = mountinfo.lines().any(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        let mount_point = fields.get(4).copied();
        mount_point == Some("/proc")
            && line
                .split(" - ")
                .nth(1)
                .is_some_and(|rest| rest.contains("hidepid=") && !rest.contains("hidepid=0"))
    });
    if hidden {
        check("approval_provenance", Status::Fail, DoctorMsg::ProcHidden)
    } else {
        check("approval_provenance", Status::Pass, DoctorMsg::ProcReadable)
    }
}

/// `operator_tty`: a terminal its group may write to lets another process
/// type into it (`mesg y`).
fn operator_tty(mode: Option<u32>) -> Check {
    match mode {
        None => check("operator_tty", Status::Skip, DoctorMsg::NoTerminal),
        Some(mode) if mode & 0o020 != 0 => check(
            "operator_tty",
            Status::Warn,
            DoctorMsg::TerminalGroupWritable,
        ),
        Some(_) => check("operator_tty", Status::Pass, DoctorMsg::TerminalPrivate),
    }
}

/// The mode of the terminal on stdin, stdout or stderr, if any.
fn terminal_mode() -> Option<u32> {
    use std::io::IsTerminal as _;
    use std::os::fd::AsFd as _;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let fd = if stdin.is_terminal() {
        stdin.as_fd().try_clone_to_owned().ok()
    } else if stderr.is_terminal() {
        stderr.as_fd().try_clone_to_owned().ok()
    } else if stdout.is_terminal() {
        stdout.as_fd().try_clone_to_owned().ok()
    } else {
        None
    }?;
    std::fs::File::from(fd)
        .metadata()
        .ok()
        .map(|meta| meta.permissions().mode())
}

/// The checks this process can do itself.
fn local_checks() -> Vec<Check> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
    let expected = paths()
        .bin(Executable::Andromeda)
        .unwrap_or_else(|| PathBuf::from("andromeda"));
    vec![
        cli_path(std::env::var_os("PATH").as_deref(), &expected),
        approval_provenance(mountinfo.as_deref()),
        operator_tty(terminal_mode()),
    ]
}

fn paths() -> Paths {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    Paths::for_layout(&layout).expect("the Linux and FreeBSD layouts need no configuration")
}

/// What the offline branch can find without andromedad (F06-A13).
#[derive(Debug, Serialize)]
struct Offline {
    socket: String,
    socket_exists: bool,
    /// The state volume's `VERSION`, or why it could not be read.
    volume_version: Option<String>,
    volume_error: Option<String>,
    /// `logs/startup-failure.json` (F07 §3.5), as written.
    startup_failure: Option<Value>,
    /// As root: `andromedad --check`'s status and output.
    andromedad_check: Option<Value>,
}

fn offline_facts(socket: &Path) -> Offline {
    let paths = paths();
    let (volume_version, volume_error) = match std::fs::read_to_string(paths.version_file()) {
        Ok(text) => (Some(sanitize_line(text.trim())), None),
        Err(error) => (None, Some(sanitize_line(&error.to_string()))),
    };
    let startup_failure = std::fs::read(paths.logs_dir().join("startup-failure.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object);
    let andromedad_check = rustix::process::geteuid()
        .is_root()
        .then(|| paths.bin(Executable::Andromedad))
        .flatten()
        .filter(|binary| binary.is_file())
        .map(|binary| run_check(&binary));
    Offline {
        socket: sanitize_line(&socket.display().to_string()),
        socket_exists: socket.exists(),
        volume_version,
        volume_error,
        startup_failure,
        andromedad_check,
    }
}

/// `andromedad --check` (T04 §4.2), bounded in time and output.
fn run_check(binary: &Path) -> Value {
    let spawned = std::process::Command::new(binary)
        .arg("--check")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            return json!({"exit_code": null, "output": sanitize_line(&error.to_string())});
        }
    };
    let deadline = Instant::now() + Duration::from_secs(CHECK_SECONDS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut output = Vec::new();
    for stream in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read>),
    ]
    .into_iter()
    .flatten()
    {
        let _ = stream.take(4096).read_to_end(&mut output);
    }
    json!({
        "exit_code": status,
        "output": crate::output::sanitize(&String::from_utf8_lossy(&output)),
    })
}

/// The exit status for `checks` (F06 §3.1).
fn exit_status(checks: &[Check], strict: bool) -> u8 {
    let failed = checks
        .iter()
        .any(|check| check.status == Status::Fail || (strict && check.status == Status::Warn));
    if failed { exit::CHECK_FAILED } else { 0 }
}

fn render_checks(output: Output, checks: &[Check]) -> Vec<Value> {
    checks
        .iter()
        .map(|check| {
            json!({
                "name": check.name,
                "status": check.status,
                "message": output.render(&Msg::Doctor(check.message.clone())),
            })
        })
        .collect()
}

/// One human line per check, aligned, then the totals.
fn print_checks(output: Output, checks: &[Check]) -> Result<(), CliError> {
    let width = checks
        .iter()
        .map(|check| check.name.len())
        .max()
        .unwrap_or(0);
    let mut text = String::new();
    for check in checks {
        let mark = match check.status {
            Status::Pass => "✔",
            Status::Warn => "!",
            Status::Fail => "✘",
            Status::Skip => "-",
        };
        let _ = writeln!(
            text,
            "{mark} {:width$}  {}",
            check.name,
            output.render(&Msg::Doctor(check.message.clone()))
        );
    }
    let count = |status| checks.iter().filter(|check| check.status == status).count();
    text.push_str(&output.render(&Msg::Doctor(DoctorMsg::Summary {
        total: checks.len(),
        passed: count(Status::Pass),
        warned: count(Status::Warn),
        failed: count(Status::Fail),
        skipped: count(Status::Skip),
    })));
    Output::raw(text.as_bytes())
}

/// The end of a run: exit status 0, or a failure carrying it with no
/// message of its own (the report already said it all).
fn finish(status: u8, output: Output) -> Result<(), CliError> {
    if status == 0 {
        return Ok(());
    }
    let summary = match status {
        exit::UNREACHABLE => DoctorMsg::Unreachable,
        _ => DoctorMsg::ChecksFailed,
    };
    Err(CliError {
        exit: status,
        code: None,
        message: output.render(&Msg::Doctor(summary)),
        causes: Vec::new(),
    })
}

/// `andromeda doctor`.
pub(crate) fn run(context: &Context, args: &DoctorArgs) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let health = match client.send(Method::Get, "/v2/health", None) {
        Ok(health) => health,
        Err(error) if error.may_be_restart() => {
            return offline(context, &error);
        }
        Err(ClientError::VersionMismatch { found, .. }) => {
            let mut checks = vec![
                check(
                    "daemon",
                    Status::Pass,
                    DoctorMsg::DaemonAnswers {
                        version: None,
                        uptime_seconds: None,
                    },
                ),
                check(
                    "api_version",
                    Status::Fail,
                    DoctorMsg::ApiVersionMismatch {
                        found: found.as_deref().map(sanitize_line),
                    },
                ),
            ];
            checks.extend(local_checks());
            return report(output, &json!(null), &Map::new(), &checks, args.strict);
        }
        Err(error) => {
            let mut checks = vec![check(
                "daemon",
                Status::Fail,
                DoctorMsg::DaemonFailed {
                    detail: sanitize_line(&output.render(&local_or_http(&error))),
                },
            )];
            checks.extend(local_checks());
            return report(output, &json!(null), &Map::new(), &checks, args.strict);
        }
    };
    let whoami = ask(&client, output, "/v2/whoami");
    let posture_answer = ask(&client, output, "/v2/posture");
    let services_answer = ask(&client, output, "/v2/services");
    let providers_answer = ask(&client, output, "/v2/models/providers");
    let (identity, principal) = identity(&whoami);
    let mut checks = vec![
        check(
            "daemon",
            Status::Pass,
            DoctorMsg::DaemonAnswers {
                version: text(&health["version"]),
                uptime_seconds: health["uptime_seconds"].as_u64(),
            },
        ),
        check(
            "api_version",
            Status::Pass,
            DoctorMsg::ApiVersion {
                version: API_VERSION.to_owned(),
            },
        ),
        identity,
        posture(&posture_answer, &principal),
    ];
    checks.extend(services(&services_answer, &principal, &health));
    checks.push(providers(&providers_answer, &principal));
    checks.extend(from_health(&health));
    checks.extend(local_checks());
    let mut bodies = Map::new();
    for (key, answer) in [
        ("whoami", &whoami),
        ("posture", &posture_answer),
        ("services", &services_answer),
    ] {
        bodies.insert(
            key.to_owned(),
            match answer {
                Answer::Body(body) => body.clone(),
                _ => Value::Null,
            },
        );
    }
    bodies.insert(
        "providers".to_owned(),
        match &providers_answer {
            Answer::Body(body) => body["providers"].clone(),
            _ => Value::Null,
        },
    );
    report(output, &health, &bodies, &checks, args.strict)
}

/// Prints the report of a reachable andromedad and ends with its status.
fn report(
    output: Output,
    health: &Value,
    bodies: &Map<String, Value>,
    checks: &[Check],
    strict: bool,
) -> Result<(), CliError> {
    let status = exit_status(checks, strict);
    if output.json {
        let mut document = json!({
            "cli_version": VERSION,
            "build_commit": COMMIT,
            "health": health,
        });
        for (key, value) in bodies {
            document[key] = value.clone();
        }
        document["checks"] = Value::Array(render_checks(output, checks));
        Output::data(&document)?;
        return finish(status, output);
    }
    output.line(&Msg::Doctor(DoctorMsg::Header {
        cli: VERSION.to_owned(),
        daemon: text(&health["version"]),
        schema: health["volume_schema"].as_u64(),
        profile: text(&health["image"]["profile"]),
    }))?;
    print_checks(output, checks)?;
    finish(status, output)
}

/// The offline branch (F06-A13): exit 3, with what can be found locally.
fn offline(context: &Context, error: &ClientError) -> Result<(), CliError> {
    let output = context.output;
    let facts = offline_facts(&context.socket);
    let mut checks = vec![check(
        "daemon",
        Status::Fail,
        DoctorMsg::DaemonUnreachable {
            detail: sanitize_line(&output.render(&local_message(error))),
        },
    )];
    checks.extend(local_checks());
    if output.json {
        Output::data(&json!({
            "cli_version": VERSION,
            "build_commit": COMMIT,
            "health": null,
            "offline": facts,
            "checks": render_checks(output, &checks),
        }))?;
        return finish(exit::UNREACHABLE, output);
    }
    output.line(&Msg::Doctor(DoctorMsg::HeaderOffline {
        cli: VERSION.to_owned(),
    }))?;
    print_checks(output, &checks)?;
    let mut lines = vec![DoctorMsg::OfflineSocket {
        path: facts.socket.clone(),
        exists: facts.socket_exists,
    }];
    lines.push(match (&facts.volume_version, &facts.volume_error) {
        (Some(version), _) => DoctorMsg::OfflineVolume {
            version: Some(version.clone()),
            error: None,
        },
        (None, error) => DoctorMsg::OfflineVolume {
            version: None,
            error: error.clone(),
        },
    });
    if let Some(failure) = &facts.startup_failure {
        lines.push(DoctorMsg::OfflineStartupFailure {
            step: failure["step"].as_u64(),
            code: text(&failure["code"]).unwrap_or_else(|| "?".to_owned()),
            message: text(&failure["message"]).unwrap_or_default(),
            fix: text(&failure["fix"]),
        });
    }
    if let Some(check) = &facts.andromedad_check {
        lines.push(DoctorMsg::OfflineCheck {
            exit_code: check["exit_code"].as_i64(),
            output: text(&check["output"]).unwrap_or_default(),
        });
    }
    let mut text = String::new();
    for line in lines {
        text.push_str(&output.render(&Msg::Doctor(line)));
        text.push('\n');
    }
    Output::raw(text.trim_end().as_bytes())?;
    finish(exit::UNREACHABLE, output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statuses(checks: &[Check]) -> Vec<(&'static str, Status)> {
        checks
            .iter()
            .map(|check| (check.name, check.status))
            .collect()
    }

    #[test]
    fn health_fields_map_to_checks() {
        let health = json!({
            "generation": {"current": 17, "good": 15, "current_tainted": false},
            "approvals": {"pending": 2, "oldest_pending_age_seconds": 301},
            "stopped": {"active": true, "since": null, "by": "operator"},
            "audit": {"writable": false},
            "disk": {"home_free_bytes": 100 << 20},
        });
        assert_eq!(
            statuses(&from_health(&health)),
            [
                ("generation", Status::Warn),
                ("approvals", Status::Warn),
                ("stopped", Status::Warn),
                ("audit", Status::Fail),
                ("disk", Status::Fail),
            ]
        );
        let quiet = json!({
            "generation": {"current": 3, "good": 3, "current_tainted": false},
            "approvals": {"pending": 0, "oldest_pending_age_seconds": null},
            "stopped": {"active": false},
            "audit": {"writable": true},
            "disk": {"home_free_bytes": 1u64 << 31},
        });
        assert!(
            from_health(&quiet)
                .iter()
                .all(|check| check.status == Status::Pass)
        );
        // What andromedad reports as null today is skipped, not failed.
        let today = json!({"generation": null, "approvals": null, "stopped": {"active": false},
            "audit": {"writable": true}, "disk": null});
        assert_eq!(
            statuses(&from_health(&today)),
            [
                ("generation", Status::Skip),
                ("approvals", Status::Skip),
                ("stopped", Status::Pass),
                ("audit", Status::Pass),
                ("disk", Status::Skip),
            ]
        );
        let low = json!({"disk": {"home_free_bytes": 1u64 << 30}});
        assert_eq!(from_health(&low)[4].status, Status::Warn);
    }

    #[test]
    fn providers_need_a_key_and_a_passing_probe() {
        let list = |providers: Value| Answer::Body(json!({"providers": providers}));
        let ok = json!({"ok": true});
        let bad = json!({"ok": false, "error": {"kind": "auth_failed"}});
        let p = |id: &str, key: bool, probe: &Value| json!({"id": id, "enabled": true, "secret_present": key, "last_probe": probe});
        let status = |providers| providers_status(&list(providers));
        assert_eq!(status(json!([p("a", false, &Value::Null)])), Status::Fail);
        assert_eq!(status(json!([p("a", true, &ok)])), Status::Pass);
        assert_eq!(
            status(json!([p("a", true, &ok), p("b", true, &bad)])),
            Status::Warn
        );
        assert_eq!(status(json!([p("a", true, &bad)])), Status::Fail);
        assert_eq!(status(json!([p("a", true, &Value::Null)])), Status::Warn);
        assert_eq!(providers_status(&Answer::NotServed), Status::Skip);
        assert_eq!(providers_status(&Answer::NotVisible), Status::Skip);
    }

    fn providers_status(answer: &Answer) -> Status {
        providers(answer, "operator").status
    }

    #[test]
    fn services_fail_on_a_failed_critical_service_or_safe_mode() {
        let body = |services: Value, spawner: &str| {
            Answer::Body(json!({"services": services,
                "components": [{"name": "spawner", "state": spawner, "backend": "linux-landlock"}]}))
        };
        let lisa = |state: &str| json!({"name": "lisa", "critical": true, "state": state});
        let extra = |state: &str| json!({"name": "notes", "critical": false, "state": state});
        let healthy = json!({"safe_mode": {"active": false}});
        let get = |answer: &Answer, health: &Value| {
            let [sandbox, services] = services(answer, "operator", health);
            (sandbox.status, services.status)
        };
        assert_eq!(
            get(
                &body(json!([lisa("ready"), extra("ready")]), "ready"),
                &healthy
            ),
            (Status::Pass, Status::Pass)
        );
        assert_eq!(
            get(
                &body(json!([lisa("ready"), extra("backoff")]), "ready"),
                &healthy
            ),
            (Status::Pass, Status::Warn)
        );
        assert_eq!(
            get(&body(json!([lisa("failed")]), "unknown"), &healthy),
            (Status::Fail, Status::Fail)
        );
        let safe = json!({"safe_mode": {"active": true, "service": "lisa"}});
        assert_eq!(
            get(&body(json!([lisa("ready")]), "ready"), &safe),
            (Status::Pass, Status::Fail)
        );
        assert_eq!(get(&Answer::NotServed, &safe), (Status::Skip, Status::Fail));
    }

    #[test]
    fn local_checks_read_the_path_proc_and_terminal() {
        let expected = Path::new("/nonexistent-dir/andromeda");
        assert_eq!(
            cli_path(Some(std::ffi::OsStr::new("/nonexistent-dir")), expected).status,
            Status::Warn
        );
        assert_eq!(cli_path(None, expected).status, Status::Warn);
        let dir = std::env::temp_dir().join(format!("doctor-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("andromeda"), "").unwrap();
        let found = cli_path(Some(dir.as_os_str()), &dir.join("andromeda"));
        assert_eq!(found.status, Status::Pass);
        assert_eq!(
            cli_path(Some(dir.as_os_str()), expected).status,
            Status::Warn
        );
        std::fs::remove_dir_all(&dir).unwrap();
        let proc_line =
            |options: &str| format!("22 1 0:21 / /proc rw,nosuid shared:5 - proc proc {options}\n");
        assert_eq!(
            approval_provenance(Some(&proc_line("rw"))).status,
            Status::Pass
        );
        assert_eq!(
            approval_provenance(Some(&proc_line("rw,hidepid=2"))).status,
            Status::Fail
        );
        assert_eq!(
            approval_provenance(Some(&proc_line("rw,hidepid=invisible"))).status,
            Status::Fail
        );
        assert_eq!(approval_provenance(None).status, Status::Skip);
        assert_eq!(operator_tty(Some(0o620)).status, Status::Warn);
        assert_eq!(operator_tty(Some(0o600)).status, Status::Pass);
        assert_eq!(operator_tty(None).status, Status::Skip);
    }

    #[test]
    fn warnings_fail_only_when_strict() {
        let warn = [check("x", Status::Warn, DoctorMsg::NotReported)];
        assert_eq!(exit_status(&warn, false), 0);
        assert_eq!(exit_status(&warn, true), exit::CHECK_FAILED);
        let skip = [check("x", Status::Skip, DoctorMsg::NotReported)];
        assert_eq!(exit_status(&skip, true), 0);
    }
}
