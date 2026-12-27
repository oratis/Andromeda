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
//!
//! `--footprint` (T10-14, F06 §3.10) adds the footprint check of
//! [`super::footprint`]: a table after the checks, `footprint` in
//! `--json`, and every item over its budget as a failed `footprint.<name>`
//! check.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use andromeda_core::paths::{Executable, InstallLayout, Paths, install_layout};
use andromeda_env::linux::mounts::UNKNOWN_BIND_RULE;
use chrono::Timelike as _;
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::footprint::{self, Footprint};
use super::{COMMIT, Context, VERSION};
use crate::client::http::with_query;
use crate::client::{API_VERSION, Client, ClientError, Method};
use crate::failure::{CliError, exit, local_message};
use crate::messages::{BasisSignal, DoctorMsg, Membership, Msg};
use crate::output::{Output, sanitize_line, table};

#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    /// Count warnings as failures (exit 8).
    #[arg(long)]
    strict: bool,
    /// Also measure memory, CPU, authorization latency and startup against
    /// the image's footprint budgets (PSS needs root).
    #[arg(long)]
    footprint: bool,
    /// Budgets to judge against instead of the image's (with --footprint;
    /// for tests and development).
    #[arg(long, value_name = "PATH", requires = "footprint")]
    budgets: Option<PathBuf>,
    /// Print T07's environment report as andromedad collected it (operator
    /// and host only) instead of the checks; replaces `hardware probe`.
    #[arg(long, conflicts_with = "strict")]
    probe: bool,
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
    name: Cow<'static, str>,
    status: Status,
    message: DoctorMsg,
}

fn check(name: &'static str, status: Status, message: DoctorMsg) -> Check {
    Check {
        name: Cow::Borrowed(name),
        status,
        message,
    }
}

/// Free space below which `disk` warns, and fails (F06 §3.1).
const DISK_WARN_BYTES: u64 = 2 << 30;
const DISK_FAIL_BYTES: u64 = 256 << 20;
/// An approval older than half its default 10 minutes warns (F04 §6.1).
const APPROVAL_WARN_SECONDS: u64 = 300;
/// How long `drift.adoption_held: "verify_pending"` may last before doctor
/// warns (release item 37): a start verifies within minutes, so a hold
/// older than this is T04 §4.6's stuck case, which never ends on its own.
const ADOPTION_HELD_WARN_SECONDS: i64 = 600;
/// How long `andromedad --check` may take in the offline branch.
const CHECK_SECONDS: u64 = 10;
/// `factory_update` reads `generation.activated` newest first, this many
/// pages of [`ACTIVATIONS_PER_PAGE`] (the audit query's most), looking for
/// the latest image update.
const ACTIVATION_PAGES: u64 = 5;
const ACTIVATIONS_PER_PAGE: u64 = 1000;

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

/// Memory below which `posture.resources` warns (T07 §4.10): 5.5 GiB.
const MEMORY_WARN_BYTES: u64 = 11 << 29;
/// CPU below which `posture.resources` warns.
const CPU_WARN_MILLIS: u64 = 2000;

/// #187/#188: whether a withdrawn channel's cause is known (`integrity`:
/// a run changed a protected file that could not be put back) rather
/// than unknown. The operator's `report` says it outright; otherwise T07's
/// reason ends with its detail, `(integrity)` or `(integrity_unknown)`
/// (the registry text plus the detail). Anything else counts as unknown.
fn integrity_known(report: &Value, message: Option<&str>) -> bool {
    match report["sandbox"]["package_channel"]["withdrawn"].as_str() {
        Some(cause) => cause == "integrity",
        None => message.is_some_and(|message| message.trim_end().ends_with("(integrity)")),
    }
}

/// `posture.limits`: whether the helper has a cgroup subtree of its own
/// to delegate. Its handshake says so (`report.sandbox.cgroup_delegated`,
/// the operator's view); without it, the posture's prediction
/// (`cgroup_limits`). A `cgroup_not_delegated` degradation always counts.
/// Not delegated (default Docker: the helper's base is the cgroup root)
/// is a warning, never a failure: commands still run, under rlimits, but
/// per-execution cgroup limits and the approval origin check's cgroup
/// test (F04 §6.2.2 row 2) are unavailable.
fn limits(report: &Value, predicted: bool, degraded: bool) -> Check {
    let delegated = report["sandbox"]["cgroup_delegated"]
        .as_bool()
        .unwrap_or(predicted);
    if delegated && !degraded {
        check("posture.limits", Status::Pass, DoctorMsg::LimitsDelegated)
    } else {
        check(
            "posture.limits",
            Status::Warn,
            DoctorMsg::LimitsNotDelegated,
        )
    }
}

/// The posture's personal mounts that are only assumed to be personal:
/// binds whose origin could not be shown (T07 §4.3.5, M6), in the report's
/// order. A waived one is not in `personal_mounts`, so it is not listed.
/// The rules are in the report, which only the operator and the host see:
/// without it nothing is listed.
fn unknown_binds(posture: &Value, report: &Value) -> Vec<String> {
    let personal: Vec<&str> = posture["personal_mounts"]
        .as_array()
        .map(|mounts| mounts.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut found: Vec<String> = Vec::new();
    for mount in report["mounts"].as_array().into_iter().flatten() {
        let Some(point) = mount["mount_point"].as_str() else {
            continue;
        };
        if mount["rule"] == UNKNOWN_BIND_RULE && personal.contains(&point) {
            let point = sanitize_line(point);
            if !found.contains(&point) {
                found.push(point);
            }
        }
    }
    found
}

/// T07 §4.10's `posture.*` checks from `GET /v2/posture` (T07 §4.9). A
/// security property that is missing or degraded fails: no boundary, no
/// separation of principals, no sandbox, no egress control, personal data
/// visible to tools, an unsandboxed harness, a withdrawn package channel.
/// An answer without a `posture` object fails too. `withdrawn` is where
/// the helper keeps `withdrawn.json`.
#[allow(clippy::too_many_lines, reason = "one arm per row of T07 §4.10")]
fn posture(answer: &Answer, principal: &str, withdrawn: &str) -> Vec<Check> {
    if let Some(check) = unanswered("posture", answer, principal) {
        return vec![check];
    }
    let Answer::Body(body) = answer else {
        unreachable!("unanswered handles the rest")
    };
    let posture = &body["posture"];
    if !posture.is_object() {
        return vec![check("posture", Status::Fail, DoctorMsg::PostureMissing)];
    }
    let degraded: Vec<(String, Option<String>)> = posture["degraded"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((item["code"].as_str()?.to_owned(), text(&item["message"])))
                })
                .collect()
        })
        .unwrap_or_default();
    // No list at all is not "nothing degraded": the checks that read it
    // fail closed (#245 review).
    let listed = posture["degraded"].is_array();
    let reason = |code: &str| degraded.iter().find(|(found, _)| found == code);
    let field = |key: &str| text(&posture[key]).unwrap_or_else(|| "unknown".to_owned());
    let features: Vec<String> = posture["sandbox_features"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| text(&item["feature"]).or_else(|| text(item)))
                .collect()
        })
        .unwrap_or_default();
    let has = |feature: &str| features.iter().any(|found| found == feature);
    let mut checks = Vec::new();

    let boundary = field("boundary");
    checks.push(check(
        "posture.boundary",
        if matches!(boundary.as_str(), "container" | "vm" | "jail") {
            Status::Pass
        } else {
            Status::Fail
        },
        DoctorMsg::Boundary {
            boundary,
            kind: field("kind"),
        },
    ));
    let separation = field("principal_separation");
    checks.push(check(
        "posture.principal_separation",
        if separation == "full" {
            Status::Pass
        } else {
            Status::Fail
        },
        DoctorMsg::Separation { value: separation },
    ));
    let backend = field("sandbox_backend");
    checks.push(if matches!(backend.as_str(), "none" | "unknown") {
        check("posture.sandbox", Status::Fail, DoctorMsg::NoSandbox)
    } else {
        check(
            "posture.sandbox",
            if has("landlock") && has("seccomp") {
                Status::Pass
            } else {
                Status::Warn
            },
            DoctorMsg::Sandbox {
                backend,
                features: features.clone(),
            },
        )
    });
    let egress = field("egress_control");
    checks.push(check(
        "posture.egress",
        match egress.as_str() {
            "enforced" => Status::Pass,
            "cooperative" => Status::Warn,
            _ => Status::Fail,
        },
        DoctorMsg::Egress { value: egress },
    ));
    checks.push(limits(
        &body["report"],
        has("cgroup_limits"),
        reason("cgroup_not_delegated").is_some(),
    ));
    let cpu = posture["cpu_limit_millis"].as_u64();
    let memory = posture["memory_limit_bytes"].as_u64();
    checks.push(check(
        "posture.resources",
        if cpu.is_some_and(|cpu| cpu >= CPU_WARN_MILLIS)
            && memory.is_some_and(|memory| memory >= MEMORY_WARN_BYTES)
        {
            Status::Pass
        } else {
            Status::Warn
        },
        DoctorMsg::Resources {
            cpu_millis: cpu,
            memory_bytes: memory,
        },
    ));
    checks.push(if !listed {
        check(
            "posture.personal_data",
            Status::Fail,
            DoctorMsg::DegradedMissing,
        )
    } else if reason("personal_data_unhidden").is_some() {
        check(
            "posture.personal_data",
            Status::Fail,
            DoctorMsg::PersonalDataUnhidden,
        )
    } else {
        // Hidden is the safe side, but a mount hidden only because its
        // origin is unknown may be the workspace: say so before the first
        // command there is refused.
        let unknown = unknown_binds(posture, &body["report"]);
        if unknown.is_empty() {
            check(
                "posture.personal_data",
                Status::Pass,
                DoctorMsg::PersonalDataHidden,
            )
        } else {
            check(
                "posture.personal_data",
                Status::Warn,
                DoctorMsg::PersonalDataUnknownBinds { mounts: unknown },
            )
        }
    });
    let report = &body["report"];
    checks.push(if reason("harness_unsandboxed").is_some() {
        check(
            "posture.harness",
            Status::Fail,
            DoctorMsg::HarnessUnsandboxed,
        )
    } else if report["harness_attestation"]["level"] == "sandbox" {
        check("posture.harness", Status::Pass, DoctorMsg::HarnessSandboxed)
    } else {
        check("posture.harness", Status::Warn, DoctorMsg::HarnessUnknown)
    });
    // T11 §4.11, Q3 (release item 36): can tools reach LISA's
    // loopback-trusting web server? T07 raises `lisa_web_loopback_trusted`
    // when nothing closes the owner port, and says what does in
    // `explain.owner_isolation`: the packet filter (`nft`) or Landlock's
    // connect rule (`landlock_port`, which binds only the tools the
    // executor starts; the message says so). Only a named mechanism passes; an
    // answer without the field (an older andromedad), or `none` or an
    // unknown value without the reason, confirms nothing (ADR 0007).
    let isolation = body["explain"]["owner_isolation"].as_str();
    checks.push(if !listed {
        check("posture.lisa_web", Status::Fail, DoctorMsg::DegradedMissing)
    } else if reason("lisa_web_loopback_trusted").is_some() {
        check(
            "posture.lisa_web",
            Status::Fail,
            DoctorMsg::LisaWebReachable,
        )
    } else if let Some(mechanism @ ("nft" | "landlock_port")) = isolation {
        check(
            "posture.lisa_web",
            Status::Pass,
            DoctorMsg::LisaWebClosed {
                mechanism: mechanism.to_owned(),
            },
        )
    } else {
        check(
            "posture.lisa_web",
            Status::Skip,
            DoctorMsg::LisaWebNotReported,
        )
    });
    checks.push(
        if let Some((_, message)) = reason("package_channel_withdrawn") {
            // #187/#188: shown as "integrity unknown" or "integrity", with
            // where an operator clears it.
            check(
                "posture.package_channel",
                Status::Fail,
                DoctorMsg::ChannelWithdrawn {
                    integrity_unknown: !integrity_known(report, message.as_deref()),
                    path: withdrawn.to_owned(),
                },
            )
        } else if reason("package_channel_detection_only").is_some() {
            check(
                "posture.package_channel",
                Status::Warn,
                DoctorMsg::ChannelDetectionOnly,
            )
        } else if report["sandbox"]["package_channel"].is_object() {
            check(
                "posture.package_channel",
                Status::Pass,
                DoctorMsg::ChannelReported,
            )
        } else {
            check(
                "posture.package_channel",
                Status::Warn,
                DoctorMsg::ChannelUnknown,
            )
        },
    );
    checks
}

/// `services` in safe mode (F07 §3.3): the service it holds, and when the
/// rollback to `good` waits for a person (`safe_mode.needs_person`, #336,
/// the coordinator's condition for `AskFirst`) which generations, why
/// (`null` for `viewer`) and the ways out.
fn safe_mode_check(health: &Value) -> Check {
    let service = text(&health["safe_mode"]["service"]);
    let person = &health["safe_mode"]["needs_person"];
    let message = if person.is_object() {
        DoctorMsg::SafeModeNeedsPerson {
            service,
            from: person["generation"].as_u64(),
            to: person["to"].as_u64(),
            why: text(&person["why"]),
        }
    } else {
        DoctorMsg::SafeMode { service }
    };
    check("services", Status::Fail, message)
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
            safe_mode_check(health)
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
    let Some(list) = body["services"].as_array().cloned() else {
        return [
            sandbox,
            check("services", Status::Warn, DoctorMsg::ServicesUnlisted),
        ];
    };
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
        safe_mode_check(health)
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
        if list.is_empty() {
            // LISA is a built-in service: no service at all is not "ready".
            check("services", Status::Warn, DoctorMsg::ServicesUnlisted)
        } else if waiting.is_empty() {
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
/// `approvals`, `stopped`, `audit`, `disk`, `drift`. A field this
/// andromedad reports as `null`, or does not report, is skipped.
fn from_health(health: &Value) -> Vec<Check> {
    let skip = |name| check(name, Status::Skip, DoctorMsg::NotReported);
    let generation = &health["generation"];
    let generation = match generation["current"].as_u64() {
        None => skip("generation"),
        // `current_verified: false`, whatever its source (#381 review): a
        // change or rollback generation whose verification failed, a failed
        // factory update (never rolled back), or drift adopted on top of
        // one. Health does not say which, so the message points at `gen
        // show` and the way out of each (F06 §3.2, T04 §4.3 step 8).
        Some(current) if generation.get("current_verified") == Some(&Value::Bool(false)) => check(
            "generation",
            Status::Fail,
            DoctorMsg::GenerationUnverified { current },
        ),
        // Not reported, or not a boolean or null: unknown is never a pass
        // (ADR 0007, coordinator 2026-12-20), whatever the marks say.
        Some(current)
            if !matches!(
                generation.get("current_verified"),
                Some(Value::Bool(true) | Value::Null)
            ) =>
        {
            check(
                "generation",
                Status::Warn,
                DoctorMsg::GenerationUnreported { current },
            )
        }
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
                // `current_verified: null` says nothing (#381 review M1):
                // generation 1, an offline rescue rollback, a start's
                // fallback and adopted drift are never verified (an online
                // rollback is, through settle), and a start still verifying
                // is drift.adoption's `verify_pending`.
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
    vec![
        generation,
        approvals,
        stopped,
        audit,
        disk,
        drift(&health["drift"], chrono::Utc::now()),
        tool_home(&health["executor"]),
    ]
}

/// `tool_home` from `health.executor` (release item 57): the tool
/// account's home, `<workspace>/.home`, which every executor run uses as
/// `HOME` (and package steps as their working directory). With the
/// executor open (`open: true`), `tool_home` is null when the home is in
/// place, or why it is not: `missing`, `not_a_directory`, `unreadable`,
/// `wrong_owner` and `insecure_mode` (group- or other-writable, #495 review)
/// fail, as andromedad refuses every run then (503
/// `tool_home_unavailable`); an unknown code warns. The executor not open
/// warns on its own. Anything else (no `executor` object, no `tool_home`,
/// `open` not a boolean) is an andromedad older than item 57, the one that
/// failed on a missing home: a warning, never a pass, never a skip
/// (ADR 0007, #494 review).
fn tool_home(executor: &Value) -> Check {
    const NAME: &str = "tool_home";
    match (executor.get("open"), executor.get("tool_home")) {
        (Some(Value::Bool(false)), _) => {
            check(NAME, Status::Warn, DoctorMsg::ToolHomeExecutorClosed)
        }
        (Some(Value::Bool(true)), Some(Value::Null)) => {
            check(NAME, Status::Pass, DoctorMsg::ToolHomeReady)
        }
        (Some(Value::Bool(true)), Some(Value::String(code))) => match code.as_str() {
            "missing" | "not_a_directory" | "unreadable" => check(
                NAME,
                Status::Fail,
                DoctorMsg::ToolHomeUnusable {
                    reason: code.clone(),
                },
            ),
            "wrong_owner" => check(NAME, Status::Fail, DoctorMsg::ToolHomeWrongOwner),
            "insecure_mode" => check(NAME, Status::Fail, DoctorMsg::ToolHomeInsecureMode),
            other => check(
                NAME,
                Status::Warn,
                DoctorMsg::ToolHomeUnknown {
                    code: sanitize_line(other),
                },
            ),
        },
        (Some(Value::Bool(true)), Some(other)) => check(
            NAME,
            Status::Warn,
            DoctorMsg::ToolHomeUnknown {
                code: sanitize_line(&other.to_string()),
            },
        ),
        _ => check(NAME, Status::Warn, DoctorMsg::ToolHomeNotReported),
    }
}

/// A daemon time to the second, or the sanitized text when it is not one.
fn seconds(value: &Value) -> Option<String> {
    value
        .as_str()
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
        .map(|at| {
            at.with_timezone(&chrono::Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
        .or_else(|| text(value))
}

/// `drift` from `health.drift` (T08 §4.9, F06 §3.2): escalated needs a
/// person; a scan that never completed, or none for two scan periods, is
/// not checked yet or stale. Unknown is never a pass (ADR 0007, #381
/// review M3): no `checked_at`, or one this CLI cannot read, and no
/// `interval_seconds` warn, and missing counts are shown as unknown.
fn drift(drift: &Value, now: chrono::DateTime<chrono::Utc>) -> Check {
    let Some(escalated) = drift["escalated"].as_bool() else {
        return check("drift", Status::Skip, DoctorMsg::NotReported);
    };
    // Protected content changed and could not be put back: a person must
    // act, like `current_verified: false` (coordinator 2026-12-20,
    // extending #372). Unknown or none unreverted: a warning.
    if escalated && drift["unreverted"].as_u64().is_some_and(|n| n > 0) {
        // The round that escalated audits its failures just before `since`
        // is set (#381 re-review S1), so the lookup, and the command the
        // message gives, start one scan period earlier, to the second.
        let back = drift["interval_seconds"]
            .as_u64()
            .and_then(|seconds| i64::try_from(seconds).ok())
            .unwrap_or(0);
        let from = drift["since"]
            .as_str()
            .and_then(|since| chrono::DateTime::parse_from_rfc3339(since).ok())
            .map(|since| {
                let since = since.with_timezone(&chrono::Utc);
                let since = since.with_nanosecond(0).unwrap_or(since);
                since
                    .checked_sub_signed(chrono::Duration::seconds(back))
                    .unwrap_or(since)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            });
        return check(
            "drift",
            Status::Fail,
            DoctorMsg::DriftUnreverted {
                since: seconds(&drift["since"]),
                from,
                count: drift["unreverted"].as_u64().unwrap_or_default(),
                recorded: Vec::new(),
                more: false,
            },
        );
    }
    if escalated {
        return check(
            "drift",
            Status::Warn,
            DoctorMsg::DriftEscalated {
                since: seconds(&drift["since"]),
                unreverted: drift["unreverted"].as_u64(),
                truncated: drift["truncated"].as_u64(),
            },
        );
    }
    let checked = match drift.get("checked_at") {
        Some(Value::Null) => return check("drift", Status::Warn, DoctorMsg::DriftNotVerified),
        at => at
            .and_then(Value::as_str)
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .map(|at| at.with_timezone(&chrono::Utc)),
    };
    let Some(checked) = checked else {
        return check("drift", Status::Warn, DoctorMsg::DriftUnreadable);
    };
    let at = checked.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let Some(interval) = drift["interval_seconds"].as_u64() else {
        return check("drift", Status::Warn, DoctorMsg::DriftPeriodUnknown { at });
    };
    let age = (now - checked).num_seconds();
    if age > i64::try_from(interval.saturating_mul(2)).unwrap_or(i64::MAX) {
        check(
            "drift",
            Status::Warn,
            DoctorMsg::DriftStale {
                since: at,
                interval_seconds: interval,
            },
        )
    } else {
        check("drift", Status::Pass, DoctorMsg::DriftChecked { at })
    }
}

/// The failed `drift` names what failed (coordinator 2026-12-20, #395):
/// health only counts it, the audit keeps each failure, so the most recent
/// `drift.reverted` records with `failed` from the lookup's start are read
/// (a path, or the code of a scan that could not run), newest first; when
/// the answer is cut short (a page full, a `next` cursor, the scan limit),
/// the message says the audit may hold more. No readable start, or an
/// audit not served or not visible: the count alone.
fn name_unreverted(checks: &mut [Check], client: &Client, output: Output) {
    const LIMIT: usize = 200;
    let Some(DoctorMsg::DriftUnreverted {
        from: Some(from),
        recorded,
        more,
        ..
    }) = checks
        .iter_mut()
        .find(|c| c.name == "drift")
        .map(|c| &mut c.message)
    else {
        return;
    };
    let path = with_query(
        "/v2/audit",
        &[
            ("kind", Some("drift.reverted")),
            ("since", Some(from.as_str())),
            ("limit", Some(&LIMIT.to_string())),
        ],
    );
    let Answer::Body(body) = ask(client, output, &path) else {
        return;
    };
    let records = body["records"].as_array().map_or(&[][..], Vec::as_slice);
    *more = records.len() >= LIMIT
        || body["next"]["before_seq"].is_u64()
        || body["scanned_limit_hit"] == true;
    for record in records {
        let data = &record["data"];
        if data.get("failed").is_none_or(Value::is_null) {
            continue;
        }
        if let Some(name) = text(&data["path"]).or_else(|| text(&data["code"]))
            && !recorded.contains(&name)
        {
            recorded.push(name);
        }
    }
}

/// `mcp_servers` (T11-15 deferred to v0.2.x, coordinator 2026-12-13): the
/// third-party MCP servers the current generation configures for LISA,
/// by name, from `GET /v2/harness` (`mcp_servers` on `mcp.json` and on
/// every plugin; the factory plugin is never among them). Any warns: in
/// v0.2.0 they are not sandboxed by the executor. A configuration whose
/// servers the answer does not name (it does not parse, or `mcp.json` on
/// an andromedad from before the field) is said too, by path. Unknown is
/// never "none" (ADR 0007): an answer without `components`, or a plugin
/// the answer does not say about, skips rather than passes.
fn mcp_servers(answer: &Answer, principal: &str) -> Check {
    const NAME: &str = "mcp_servers";
    if let Some(skip) = unanswered(NAME, answer, principal) {
        return skip;
    }
    let Answer::Body(body) = answer else {
        return check(NAME, Status::Skip, DoctorMsg::NotReported);
    };
    let Some(components) = body["components"].as_array() else {
        return check(NAME, Status::Skip, DoctorMsg::NotReported);
    };
    let mut servers = Vec::new();
    let mut unnamed = Vec::new();
    let mut unreported = Vec::new();
    let items = components
        .iter()
        .flat_map(|c| c["items"].as_array().into_iter().flatten());
    for item in items {
        if item["domain"] != "lisa" || item["path"] == "plugins/andromeda" {
            continue;
        }
        let path = item["path"].as_str().unwrap_or_default();
        let plugin = path.strip_prefix("plugins/").map(sanitize_line);
        if path != "mcp.json" && plugin.is_none() {
            continue;
        }
        let summary = item["summary"].as_str().unwrap_or_default();
        match item.get("mcp_servers").and_then(Value::as_array) {
            Some(names) => servers.extend(names.iter().filter_map(text).map(|name| {
                plugin
                    .as_ref()
                    .map_or_else(|| name.clone(), |p| format!("{name} (plugin {p})"))
            })),
            None if path == "mcp.json" || summary.contains(".mcp.json: ") => {
                unnamed.push(sanitize_line(path));
            }
            None => unreported.push(sanitize_line(path)),
        }
    }
    if !servers.is_empty() || !unnamed.is_empty() {
        return check(
            NAME,
            Status::Warn,
            DoctorMsg::McpServersUnsandboxed {
                servers,
                unnamed,
                unreported,
            },
        );
    }
    if !unreported.is_empty() {
        return check(
            NAME,
            Status::Skip,
            DoctorMsg::McpServersUnreported {
                plugins: unreported,
            },
        );
    }
    check(NAME, Status::Pass, DoctorMsg::McpServersNone)
}

/// `factory_update` (release item 30, F06 §3.1): what the latest image
/// update did with the overlay, from its `generation.activated` record
/// (`GET /v2/audit`, newest first; there is no health field). Only the
/// activations a start makes carry `source`, for every principal: the
/// first `factory_update` is the one; reaching `factory` (the first start)
/// means there was none. Other activations (changes, rollbacks, recovery,
/// rescue) are passed over.
fn factory_update(client: &Client, output: Output, principal: &str, current: Option<u64>) -> Check {
    const NAME: &str = "factory_update";
    let mut cursor = None;
    for _ in 0..ACTIVATION_PAGES {
        let path = format!(
            "/v2/audit?kind=generation.activated&limit={ACTIVATIONS_PER_PAGE}{}",
            cursor.map_or_else(String::new, |before| format!("&before_seq={before}"))
        );
        let body = match ask(client, output, &path) {
            Answer::Body(body) => body,
            other => {
                return unanswered(NAME, &other, principal)
                    .unwrap_or_else(|| check(NAME, Status::Skip, DoctorMsg::NotReported));
            }
        };
        for record in body["records"].as_array().into_iter().flatten() {
            let data = &record["data"];
            match data["source"].as_str() {
                Some("factory_update") => return factory_conflicts(NAME, data, current),
                Some("factory") => return check(NAME, Status::Pass, DoctorMsg::FactoryNoUpdate),
                _ => {}
            }
        }
        cursor = body["next"]["before_seq"].as_u64();
        if cursor.is_none() {
            // Neither an image update nor the first start in what the log
            // still holds: retention pruned the older records (ADR 0007:
            // unknown, never "none").
            return check(NAME, Status::Skip, DoctorMsg::FactoryPruned);
        }
    }
    check(
        NAME,
        Status::Skip,
        DoctorMsg::FactoryNotRecent {
            looked: ACTIVATION_PAGES * ACTIVATIONS_PER_PAGE,
        },
    )
}

/// One image update's `generation.activated` data, as [`factory_update`]
/// found it (#410): `overlay` is `kept` or `dropped`; `conflicts` counts
/// the overlay files that kept their content over a changed factory file
/// (0 when dropped). `conflict_paths` and the `overlay_dropped` reason are
/// the operator's only: without them only the count is said.
fn factory_conflicts(name: &'static str, data: &Value, current: Option<u64>) -> Check {
    let generation = data["generation"].as_u64();
    if data["overlay"] == "dropped" || !data["overlay_dropped"].is_null() {
        return check(
            name,
            Status::Warn,
            DoctorMsg::FactoryOverlayDropped {
                generation,
                previous: data["previous"].as_u64(),
                reason: text(&data["overlay_dropped"]),
            },
        );
    }
    let Some(count) = data["conflicts"].as_u64() else {
        return check(name, Status::Skip, DoctorMsg::FactoryNotRecorded);
    };
    if count == 0 {
        return check(name, Status::Pass, DoctorMsg::FactoryKept { generation });
    }
    // The record says what the update did then; a later generation is
    // said, since a rollback or a reset may have changed it since. The count
    // is exact unless the old factory list was missing (#410: every path of
    // the new layer then counts as changed).
    let since = current.filter(|now| Some(*now) != generation);
    let exact = data["conflicts_exact"] != false;
    let Some(listed) = data.get("conflict_paths").and_then(Value::as_array) else {
        return check(
            name,
            Status::Warn,
            DoctorMsg::FactoryCounted {
                generation,
                count,
                since,
                exact,
            },
        );
    };
    let paths = listed.iter().filter_map(text).collect::<Vec<_>>();
    let shown = u64::try_from(paths.len()).unwrap_or(u64::MAX);
    // What the record counts beyond its list, or beyond what it listed.
    let unlisted = data["conflicts_unlisted"]
        .as_u64()
        .unwrap_or(0)
        .max(count.saturating_sub(shown));
    check(
        name,
        Status::Warn,
        DoctorMsg::FactoryPinned {
            generation,
            count,
            paths,
            unlisted,
            since,
            exact,
        },
    )
}

/// `drift.adoption` (release item 37, T04 §4.6's adoption gate): why
/// skill-text drift is not adopted now, from `GET /v2/health`'s
/// `drift.adoption_held` (the hold's code, or `null`) and
/// `adoption_held_since`. Held while the start verifies the generation in
/// force (`verify_pending`) passes for [`ADOPTION_HELD_WARN_SECONDS`], then
/// warns with T04's way out: a drift generation on top of the one awaiting
/// its verification means that verification never comes. A failed
/// generation in force (`current_unverified`), or a code this CLI does not
/// know, warns too. An andromedad without the field is skipped; a hold
/// whose start cannot be read is taken as stuck (ADR 0007).
fn drift_adoption(health: &Value, now: chrono::DateTime<chrono::Utc>) -> Check {
    let drift = &health["drift"];
    let Some(held) = drift.get("adoption_held") else {
        return check("drift.adoption", Status::Skip, DoctorMsg::NotReported);
    };
    let since = drift["adoption_held_since"]
        .as_str()
        .and_then(|since| chrono::DateTime::parse_from_rfc3339(since).ok())
        .map(|since| since.with_timezone(&chrono::Utc));
    let shown = since.map(|since| since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    match held {
        Value::Null => check("drift.adoption", Status::Pass, DoctorMsg::AdoptionNotHeld),
        Value::String(code) if code == "verify_pending" => match since {
            Some(since) if (now - since).num_seconds() < ADOPTION_HELD_WARN_SECONDS => check(
                "drift.adoption",
                Status::Pass,
                DoctorMsg::AdoptionVerifying {
                    since: shown.unwrap_or_default(),
                },
            ),
            _ => check(
                "drift.adoption",
                Status::Warn,
                DoctorMsg::AdoptionStuck { since: shown },
            ),
        },
        Value::String(code) if code == "current_unverified" => check(
            "drift.adoption",
            Status::Warn,
            DoctorMsg::AdoptionFailedInForce,
        ),
        other => check(
            "drift.adoption",
            Status::Warn,
            DoctorMsg::AdoptionUnknown {
                code: text(other).unwrap_or_else(|| sanitize_line(&other.to_string())),
            },
        ),
    }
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

/// `approval_no_new_privs` (F04 §6.2.2 check 4(a)): andromedad refuses every
/// approval decision from a process with `no_new_privs`, the flag every
/// process the agent starts has. This shell has it only when its own
/// environment sets it; a warning, since everything else still works.
/// `chain` is this process and its ancestors, as andromedad reads them;
/// what cannot be read is unknown, a warning (only no `/proc` skips).
fn approval_no_new_privs(chain: crate::privs::Chain) -> Check {
    use crate::privs::Chain;
    let name = "approval_no_new_privs";
    match chain {
        Chain::NoProc => check(name, Status::Skip, DoctorMsg::NoProc),
        Chain::Clear => check(name, Status::Pass, DoctorMsg::NoNewPrivsClear),
        Chain::Set => check(name, Status::Warn, DoctorMsg::NoNewPrivsSet),
        Chain::Unknown => check(name, Status::Warn, DoctorMsg::NoNewPrivsUnknown),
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
        approval_no_new_privs(crate::privs::chain()),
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
    /// This process's effective UID and name, and where it stands with
    /// `andromeda-operators` (T10 §4.6.2).
    uid: u32,
    user: Option<String>,
    operator_group: &'static str,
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
    let andromedad_check = andromedad_check(&paths);
    let who = crate::failure::local_who();
    let uid = who.uid.unwrap_or(u32::MAX);
    let membership = crate::failure::operator_membership(uid, who.user.as_deref());
    Offline {
        uid,
        user: who.user.as_deref().map(sanitize_line),
        operator_group: match membership {
            Membership::Active => "member",
            Membership::NeedsRelogin => "needs_relogin",
            Membership::NotMember => "not_member",
        },
        socket: sanitize_line(&socket.display().to_string()),
        socket_exists: socket.exists(),
        volume_version,
        volume_error,
        startup_failure,
        andromedad_check,
    }
}

/// As root, `andromedad --check` from the layout's binary (`rescue status`
/// reports it too); `None` otherwise.
pub(crate) fn andromedad_check(paths: &Paths) -> Option<Value> {
    rustix::process::geteuid()
        .is_root()
        .then(|| paths.bin(Executable::Andromedad))
        .flatten()
        .filter(|binary| binary.is_file())
        .map(|binary| run_check(&binary))
}

/// Most bytes of `andromedad --check`'s output kept, stdout and stderr
/// together.
const CHECK_OUTPUT_BYTES: usize = 4096;

/// `andromedad --check` (T04 §4.2), bounded in time and output. The pipes
/// are read on threads: a grandchild that keeps them open cannot hold
/// doctor past the time limit.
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
    let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
    let streams: [Option<Box<dyn std::io::Read + Send>>; 2] = [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    ];
    for stream in streams.into_iter().flatten() {
        let sender = sender.clone();
        let _ = std::thread::Builder::new()
            .name("doctor-check".to_owned())
            .spawn(move || {
                let mut bytes = Vec::new();
                let _ = stream
                    .take(CHECK_OUTPUT_BYTES as u64)
                    .read_to_end(&mut bytes);
                let _ = sender.send(bytes);
            });
    }
    drop(sender);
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
    let grace = Instant::now() + Duration::from_secs(1);
    while let Ok(bytes) = receiver.recv_timeout(grace.saturating_duration_since(Instant::now())) {
        output.extend(bytes);
    }
    output.truncate(CHECK_OUTPUT_BYTES);
    json!({
        "exit_code": status,
        "output": crate::output::sanitize(&String::from_utf8_lossy(&output)),
    })
}

/// The exit status for `checks` (F06 §3.1). `--strict` counts a warning
/// and a skip (something that could not be checked) as a failure.
fn exit_status(checks: &[Check], strict: bool) -> u8 {
    let failed = checks.iter().any(|check| match check.status {
        Status::Fail => true,
        Status::Warn | Status::Skip => strict,
        Status::Pass => false,
    });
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
        .map(|check| check.name.chars().count())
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

/// `andromeda doctor --probe` (T10 §4.6.2): T07's environment report as
/// andromedad collected it, the `report` of `GET /v2/posture` (T07 §4.9),
/// printed whole and in the order sent: `--json` prints its bytes as they
/// came; the human form re-indents them ([`indented`]) with the characters
/// a terminal would act on written as `\uXXXX` (the report holds host
/// paths and names). Only the operator and the host see it (mount roots
/// can name host users). It needs andromedad: the report carries the
/// privileged helper's sandbox facts and the deployment's posture, which
/// the CLI alone does not have.
fn probe(context: &Context) -> Result<(), CliError> {
    #[derive(serde::Deserialize)]
    struct Answer<'a> {
        #[serde(borrow, default)]
        report: Option<&'a serde_json::value::RawValue>,
    }
    let output = context.output;
    let client = context.client();
    let refused = |exit: u8, code: Option<&str>, message: DoctorMsg| CliError {
        exit,
        code: code.map(str::to_owned),
        message: output.render(&Msg::Doctor(message)),
        causes: Vec::new(),
    };
    let unreachable = |error: &ClientError| {
        refused(
            exit::UNREACHABLE,
            None,
            DoctorMsg::ProbeUnreachable {
                detail: sanitize_line(&output.render(&local_message(error))),
            },
        )
    };
    let body = match client.send_raw(Method::Get, "/v2/posture", None) {
        Ok(body) => body,
        Err(error) if error.may_be_restart() => return Err(unreachable(&error)),
        Err(error) if error.status() == Some(404) => {
            return Err(refused(
                exit::NOT_FOUND,
                Some("not_found"),
                DoctorMsg::ProbeNotServed,
            ));
        }
        Err(error) => return Err(CliError::from_client(&error, &client, output)),
    };
    let answer: Answer<'_> = serde_json::from_slice(&body)
        .map_err(|e| CliError::runtime(format!("GET /v2/posture: {e}")))?;
    if let Some(report) = answer
        .report
        .filter(|r| r.get().trim_start().starts_with('{'))
    {
        return if output.json {
            Output::raw(report.get().as_bytes())
        } else {
            Output::raw(indented(report.get()).as_bytes())
        };
    }
    // Not this caller's to see, or not collected yet: who is asking says
    // which. A failed `whoami` is that failure, never a refusal.
    let whoami = match client.send(Method::Get, "/v2/whoami", None) {
        Ok(whoami) => whoami,
        Err(error) if error.may_be_restart() => return Err(unreachable(&error)),
        Err(error) => return Err(CliError::from_client(&error, &client, output)),
    };
    match text(&whoami["principal"]).as_deref() {
        Some("operator" | "host") => {
            Err(refused(exit::RUNTIME, None, DoctorMsg::ProbeNotCollected))
        }
        other => Err(refused(
            exit::PRINCIPAL,
            Some("forbidden"),
            DoctorMsg::ProbeHidden {
                principal: other.unwrap_or("unknown").to_owned(),
            },
        )),
    }
}

/// Characters a terminal acts on that JSON leaves unescaped: the controls
/// (DEL and C1; U+009B is CSI; C0 is never raw in valid JSON) and the
/// characters that hide or reorder text
/// ([`andromeda_core::text::is_invisible`]). U+2065, unassigned, stays
/// escaped as before the shared set, so nothing escaped then is shown raw.
fn acts_on_terminal(c: char) -> bool {
    c.is_control() || andromeda_core::text::is_invisible(c) || c == '\u{2065}'
}

/// `json` (valid; the daemon sends it compact) indented two spaces, the
/// keys in the order they came, and every character [`acts_on_terminal`]
/// inside a string written as `\uXXXX` (one above U+FFFF, such as a tag
/// character, as its UTF-16 surrogate pair, as JSON spells it): the same
/// JSON, safe to print.
fn indented(json: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(json.len() * 2);
    let mut depth = 0usize;
    let (mut in_string, mut escaped) = (false, false);
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    let mut chars = json.chars().peekable();
    while let Some(c) = chars.next() {
        if in_string {
            if escaped {
                escaped = false;
                out.push(c);
            } else if c == '\\' {
                escaped = true;
                out.push(c);
            } else if c == '"' {
                in_string = false;
                out.push(c);
            } else if acts_on_terminal(c) {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            } else {
                out.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                let close = if c == '{' { '}' } else { ']' };
                while chars.peek().is_some_and(|n| n.is_whitespace()) {
                    chars.next();
                }
                out.push(c);
                if chars.peek() == Some(&close) {
                    chars.next();
                    out.push(close);
                } else {
                    depth += 1;
                    newline(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(',');
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

/// `andromeda doctor`.
pub(crate) fn run(context: &Context, args: &DoctorArgs) -> Result<(), CliError> {
    if args.probe {
        return probe(context);
    }
    let output = context.output;
    let client = context.client();
    let health = match client.send(Method::Get, "/v2/health", None) {
        Ok(health) => health,
        Err(error) => {
            return without_health(context, &client, error, args.strict, args.footprint);
        }
    };
    let whoami = ask(&client, output, "/v2/whoami");
    let posture_answer = ask(&client, output, "/v2/posture");
    let services_answer = ask(&client, output, "/v2/services");
    let providers_answer = ask(&client, output, "/v2/models/providers");
    let harness_answer = ask(&client, output, "/v2/harness");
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
    ];
    checks.extend(posture(&posture_answer, &principal, &withdrawn_file()));
    checks.extend(services(&services_answer, &principal, &health));
    checks.push(providers(&providers_answer, &principal));
    checks.push(mcp_servers(&harness_answer, &principal));
    checks.extend(from_health(&health));
    name_unreverted(&mut checks, &client, output);
    checks.push(drift_adoption(&health, chrono::Utc::now()));
    checks.push(factory_update(
        &client,
        output,
        &principal,
        health["generation"]["current"].as_u64(),
    ));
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
    let footprint = args
        .footprint
        .then(|| {
            footprint_checks(
                context,
                &client,
                args,
                &health,
                &services_answer,
                &mut checks,
            )
        })
        .flatten();
    report(
        output,
        &health,
        &bodies,
        &checks,
        args.strict,
        match (&footprint, args.footprint) {
            (_, false) => Part::NotAsked,
            (Some(footprint), true) => Part::Measured(footprint),
            (None, true) => Part::Unread,
        },
    )
}

/// `--footprint`: the check, and a failed `footprint.<name>` check for
/// every item over its budget; unreadable budgets are a warning.
fn footprint_checks(
    context: &Context,
    client: &Client,
    args: &DoctorArgs,
    health: &Value,
    services: &Answer,
    checks: &mut Vec<Check>,
) -> Option<Footprint> {
    let services = match services {
        Answer::Body(body) => Some(body),
        _ => None,
    };
    let path = args
        .budgets
        .clone()
        .unwrap_or_else(|| paths().footprint_budgets());
    match footprint::run(context.output, client, health, services, &path) {
        Ok(result) => {
            // A failed item fails; a skipped one is a skip, which
            // `--strict` counts as a failure (#245; #285 review).
            for item in &result.items {
                let message = match item.status {
                    Status::Fail => DoctorMsg::FootprintOver {
                        item: item.what.clone(),
                        measured: item.shown_measured(),
                        budget: item.shown_budget(),
                    },
                    Status::Skip => DoctorMsg::FootprintSkipped {
                        item: item.what.clone(),
                        note: item.note.clone(),
                    },
                    Status::Pass | Status::Warn => continue,
                };
                checks.push(Check {
                    name: Cow::Owned(format!("footprint.{}", item.what.name())),
                    status: item.status,
                    message,
                });
            }
            Some(result)
        }
        Err(error) => {
            checks.push(check(
                "footprint",
                Status::Warn,
                DoctorMsg::FootprintBudgets {
                    error: sanitize_line(&error),
                },
            ));
            None
        }
    }
}

/// The footprint part of a report.
#[derive(Clone, Copy)]
enum Part<'a> {
    NotAsked,
    /// `--footprint`, but its budgets could not be read.
    Unread,
    Measured(&'a Footprint),
}

/// The footprint section: its header and table (F06 §3.10).
fn print_footprint(output: Output, footprint: &Footprint) -> Result<(), CliError> {
    let render = |message: DoctorMsg| output.render(&Msg::Doctor(message));
    let mut rows = vec![
        render(DoctorMsg::FootprintColumns)
            .split('\t')
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    for item in &footprint.items {
        let mark = match item.status {
            Status::Pass => "✔",
            Status::Warn => "!",
            Status::Fail => "✘",
            Status::Skip => "-",
        };
        let result = match &item.note {
            Some(note) => format!(
                "{mark} ({})",
                render(DoctorMsg::FootprintNoteText { note: note.clone() })
            ),
            None => mark.to_owned(),
        };
        rows.push(vec![
            render(DoctorMsg::FootprintItemName {
                item: item.what.clone(),
            }),
            item.shown_measured(),
            item.shown_budget(),
            result,
        ]);
    }
    let mut text = format!("\n{}\n", render(footprint.header()));
    text.push_str(&table(&rows).join("\n"));
    text.push('\n');
    Output::raw(text.as_bytes())
}

/// The endpoint bodies of a report none of which could be read: every key
/// is there, `null` (T10 §4.6.2's shape on every path).
fn unread() -> Map<String, Value> {
    ["whoami", "posture", "services", "providers"]
        .into_iter()
        .map(|key| (key.to_owned(), Value::Null))
        .collect()
}

/// Where the privileged helper keeps `withdrawn.json`: its state directory,
/// the state volume's sibling `<home>-sandbox` (T06 §4.4.3).
fn withdrawn_file() -> String {
    format!("{}-sandbox/withdrawn.json", paths().home().display())
}

/// `GET /v2/health` failed: the offline branch when nothing answers; a
/// report with what the failure says otherwise (a 401 is the caller's
/// identity, not the daemon, F06 §3.1, T10 §4.3).
fn without_health(
    context: &Context,
    client: &Client,
    error: ClientError,
    strict: bool,
    footprint: bool,
) -> Result<(), CliError> {
    let output = context.output;
    // Asked for and not measured: `footprint: null`, never a missing key
    // (#285 review).
    let part = if footprint {
        Part::Unread
    } else {
        Part::NotAsked
    };
    match error {
        error if error.may_be_restart() => offline(context, &error),
        ClientError::VersionMismatch { found, .. } => {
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
            report(output, &json!(null), &unread(), &checks, strict, part)
        }
        // It answered, but not to this caller: the daemon is up (F06 §3.1)
        // and the identity is the problem, explained as for any command
        // (T10 §4.3: the `usermod` advice).
        error if error.status() == Some(401) => {
            let explained = CliError::from_client(&error, client, output).message;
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
                    "identity",
                    Status::Fail,
                    DoctorMsg::NotRecognized {
                        explanation: explained,
                    },
                ),
            ];
            checks.extend(local_checks());
            report(output, &json!(null), &unread(), &checks, strict, part)
        }
        error => {
            let mut checks = vec![check(
                "daemon",
                Status::Fail,
                DoctorMsg::DaemonFailed {
                    detail: sanitize_line(&output.render(&local_or_http(&error))),
                },
            )];
            checks.extend(local_checks());
            report(output, &json!(null), &unread(), &checks, strict, part)
        }
    }
}

/// Prints the report of a reachable andromedad and ends with its status.
fn report(
    output: Output,
    health: &Value,
    bodies: &Map<String, Value>,
    checks: &[Check],
    strict: bool,
    footprint: Part<'_>,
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
        match footprint {
            Part::NotAsked => {}
            // Asked for but unread: `null`, every key kept (T10 §4.6.2).
            Part::Unread => document["footprint"] = Value::Null,
            Part::Measured(footprint) => document["footprint"] = footprint.json(),
        }
        Output::data(&document)?;
        return finish(status, output);
    }
    output.line(&Msg::Doctor(DoctorMsg::Header {
        cli: VERSION.to_owned(),
        daemon: text(&health["version"]),
        schema: health["volume_schema"].as_u64(),
        profile: text(&health["image"]["profile"]),
    }))?;
    for line in posture_block(bodies.get("posture").unwrap_or(&Value::Null)) {
        output.line(&Msg::Doctor(line))?;
    }
    print_checks(output, checks)?;
    if let Part::Measured(footprint) = footprint {
        print_footprint(output, footprint)?;
    }
    finish(status, output)
}

/// The posture block (T07 §4.10, T07-11): six lines from the body of
/// `GET /v2/posture`, before the checks; one line saying the posture is
/// unknown when the body has none (the checks below say why: `posture`
/// when the daemon answered, else `daemon`, `api_version` or `identity`). A value
/// the body lacks, or carries in a shape that cannot be read, is shown as
/// unknown, never as none (ADR 0007): a list with one unreadable entry is
/// unknown as a whole. The limits' sources and the host's `MemTotal` come
/// from the report, which only the operator and the host see.
fn posture_block(body: &Value) -> Vec<DoctorMsg> {
    let posture = &body["posture"];
    if !posture.is_object() {
        return vec![DoctorMsg::PostureUnknown];
    }
    let words =
        |value: &Value| -> Option<Vec<String>> { value.as_array()?.iter().map(text).collect() };
    let features: Option<Vec<String>> = posture["sandbox_features"].as_array().and_then(|items| {
        items
            .iter()
            .map(|f| {
                let name = text(&f["feature"])?;
                Some(match f["abi"].as_u64() {
                    Some(abi) => format!("{name}(abi {abi})"),
                    None => name,
                })
            })
            .collect()
    });
    let explain = &body["explain"];
    // The three most reliable, in the daemon's order among equals.
    let signals = explain["boundary_signals"].as_array().and_then(|items| {
        let mut signals: Vec<BasisSignal> = items
            .iter()
            .map(|s| {
                Some(BasisSignal {
                    id: text(&s["id"])?,
                    observed: text(&s["observed"])?,
                    reliability: text(&s["reliability"])?,
                })
            })
            .collect::<Option<_>>()?;
        let rank = |s: &BasisSignal| match s.reliability.as_str() {
            "high" => 0,
            "medium" => 1,
            "low" => 2,
            _ => 3,
        };
        signals.sort_by_key(rank);
        signals.truncate(3);
        Some(signals)
    });
    let resources = &body["report"]["resources"];
    let memory = posture["memory_limit_bytes"].as_u64();
    let hidden = features
        .as_ref()
        .map(|f| f.iter().any(|f| f == "personal_data_hidden"));
    vec![
        DoctorMsg::PostureLine {
            kind: text(&posture["kind"]),
            boundary: text(&posture["boundary"]),
            separation: text(&posture["principal_separation"]),
            egress: text(&posture["egress_control"]),
        },
        DoctorMsg::PostureBasis {
            signals,
            overrides: words(&explain["overrides_applied"]),
        },
        DoctorMsg::PostureSandbox {
            backend: text(&posture["sandbox_backend"]),
            features,
        },
        DoctorMsg::PostureLimits {
            cpu_millis: posture["cpu_limit_millis"].as_u64(),
            cpu_source: text(&resources["cpu_source"]),
            memory_bytes: memory,
            memory_source: text(&resources["memory_source"]),
            host_memory_bytes: resources["memory_total_bytes"]
                .as_u64()
                .filter(|total| Some(*total) != memory),
        },
        DoctorMsg::PosturePersonal {
            mounts: words(&posture["personal_mounts"]),
            hidden,
        },
        DoctorMsg::PostureDegraded {
            codes: posture["degraded"]
                .as_array()
                .and_then(|items| items.iter().map(|r| text(&r["code"])).collect()),
        },
    ]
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
        let mut document = json!({
            "cli_version": VERSION,
            "build_commit": COMMIT,
            "health": null,
            "offline": facts,
        });
        for (key, value) in unread() {
            document[key] = value;
        }
        document["checks"] = Value::Array(render_checks(output, &checks));
        Output::data(&document)?;
        return finish(exit::UNREACHABLE, output);
    }
    output.line(&Msg::Doctor(DoctorMsg::HeaderOffline {
        cli: VERSION.to_owned(),
    }))?;
    print_checks(output, &checks)?;
    let mut lines = offline_lines(&facts);
    let mut text = String::new();
    for line in lines.drain(..) {
        text.push_str(&output.render(&Msg::Doctor(line)));
        text.push('\n');
    }
    Output::raw(text.trim_end().as_bytes())?;
    finish(exit::UNREACHABLE, output)
}

/// The offline facts as lines; daemon-written text is sanitized here.
fn offline_lines(facts: &Offline) -> Vec<DoctorMsg> {
    let mut lines = vec![
        DoctorMsg::OfflineIdentity {
            uid: facts.uid,
            user: facts.user.clone(),
            operator_group: facts.operator_group,
        },
        DoctorMsg::OfflineSocket {
            path: facts.socket.clone(),
            exists: facts.socket_exists,
        },
    ];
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
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(body: &Value, lang: crate::messages::Lang) -> Vec<String> {
        posture_block(body)
            .into_iter()
            .map(|m| Msg::Doctor(m).render(lang))
            .collect()
    }

    fn features(landlock_abi: u64, cgroup: bool) -> Value {
        let mut features = vec![
            json!({"feature": "uid_separation"}),
            json!({"feature": "no_new_privs"}),
            json!({"feature": "rlimits"}),
        ];
        if cgroup {
            features.push(json!({"feature": "cgroup_limits"}));
        }
        features.extend([
            json!({"feature": "landlock", "abi": landlock_abi}),
            json!({"feature": "seccomp"}),
            json!({"feature": "personal_data_hidden"}),
        ]);
        Value::Array(features)
    }

    /// T07 §4.10's example (b): a restricted container, as the operator
    /// sees it (with the report).
    fn example_b() -> Value {
        json!({
            "posture": {
                "kind": "disposable", "boundary": "container", "principal_separation": "full",
                "egress_control": "cooperative", "sandbox_backend": "linux-landlock",
                "sandbox_features": features(2, false),
                "personal_mounts": [], "cpu_limit_millis": 2000, "memory_limit_bytes": 6_442_450_944_u64,
                "degraded": [{"code": "egress_not_enforced", "message": "x"},
                    {"code": "cgroup_not_delegated", "message": "x"},
                    {"code": "landlock_abi_limited", "message": "x"}],
                "determined_at": "2026-12-03T15:00:02Z"},
            "digest": "5b9e",
            "explain": {"kind_reasons": [], "overrides_applied": [], "boundary_signals": [
                {"id": "pid1_andromeda_init", "observed": "andromeda-init", "suggests": "container", "reliability": "high"},
                {"id": "dockerenv", "observed": "/.dockerenv", "suggests": "container", "reliability": "high"}]},
            "report": {"resources": {"cpu_source": "cgroup_v2", "memory_source": "cgroup_v2",
                "memory_total_bytes": 16_750_372_454_u64}}
        })
    }

    /// T07 §4.10's three examples, line for line as the operator sees them
    /// (with the report).
    #[test]
    fn the_posture_block_reads_as_t07_shows_it() {
        // (a) A capable container.
        let mut a = example_b();
        a["posture"]["egress_control"] = json!("enforced");
        a["posture"]["sandbox_features"] = features(6, true);
        a["posture"]["degraded"] = json!([]);
        a["explain"]["boundary_signals"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "overlay_root", "observed": "overlay", "suggests": "container", "reliability": "medium"}));
        a["report"]["resources"]["memory_total_bytes"] = json!(33_608_000_000_u64);
        assert_eq!(
            render(&a, crate::messages::Lang::Zh),
            [
                "姿态       disposable · 边界 container · 主体分离 full · 出网控制 enforced",
                "边界依据   PID 1 为 andromeda-init（高）· /.dockerenv（高）· overlay 根（中）",
                "沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、cgroup_limits、landlock(abi 6)、seccomp、personal_data_hidden",
                "限额       CPU 2000m（cgroup v2）· 内存 6.0 GiB（cgroup v2；宿主 MemTotal 31.3 GiB）",
                "个人数据   无",
                "降级       无",
            ]
        );
        // (b) A restricted container platform.
        assert_eq!(
            render(&example_b(), crate::messages::Lang::Zh),
            [
                "姿态       disposable · 边界 container · 主体分离 full · 出网控制 cooperative",
                "边界依据   PID 1 为 andromeda-init（高）· /.dockerenv（高）",
                "沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、landlock(abi 2)、seccomp、personal_data_hidden",
                "限额       CPU 2000m（cgroup v2）· 内存 6.0 GiB（cgroup v2；宿主 MemTotal 15.6 GiB）",
                "个人数据   无",
                "降级       egress_not_enforced、cgroup_not_delegated、landlock_abi_limited",
            ]
        );
        // (c) A macOS guest with a shared folder.
        let c = json!({
            "posture": {
                "kind": "personal", "boundary": "vm", "principal_separation": "full",
                "egress_control": "enforced", "sandbox_backend": "linux-landlock",
                "sandbox_features": features(6, true),
                "personal_mounts": ["/mnt/host/Projects"], "cpu_limit_millis": 2000,
                "memory_limit_bytes": 6_227_702_579_u64, "degraded": [],
                "determined_at": "2026-12-03T15:00:02Z"},
            "digest": "77aa",
            "explain": {"kind_reasons": ["personal_mounts_present"], "overrides_applied": [], "boundary_signals": [
                {"id": "host_channel_vsock", "observed": "host_channel.kind = vsock", "suggests": "vm", "reliability": "high"},
                {"id": "virtio_bus", "observed": "/sys/bus/virtio", "suggests": "vm", "reliability": "medium"}]},
            "report": {"resources": {"cpu_source": "online_cpus", "memory_source": "meminfo",
                "memory_total_bytes": 6_227_702_579_u64}}
        });
        assert_eq!(
            render(&c, crate::messages::Lang::Zh),
            [
                "姿态       personal · 边界 vm · 主体分离 full · 出网控制 enforced",
                "边界依据   宿主通道 vsock（高，部署配置声明）· virtio 总线（中）",
                "沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、cgroup_limits、landlock(abi 6)、seccomp、personal_data_hidden",
                "限额       CPU 2000m（在线 CPU）· 内存 5.8 GiB（MemTotal）",
                "个人数据   /mnt/host/Projects（已对工具隐藏）",
                "降级       无",
            ]
        );
    }

    /// Without the report (any other principal): no sources, no host
    /// memory; a source the report gives as unknown says so. At most three
    /// signals, the most reliable; daemon text is sanitized.
    #[test]
    fn the_posture_block_shows_what_the_principal_sees() {
        let mut other = example_b();
        other.as_object_mut().unwrap().remove("report");
        other["posture"]["personal_mounts"] = json!(["/home/alice"]);
        let lines = render(&other, crate::messages::Lang::En);
        assert_eq!(lines[3], "Limits     CPU 2000m · memory 6.0 GiB");
        assert_eq!(lines[4], "Personal   /home/alice (hidden from tools)");
        let mut unknown = example_b();
        unknown["report"]["resources"] =
            json!({"cpu_source": "unknown", "memory_source": "unknown"});
        assert_eq!(
            render(&unknown, crate::messages::Lang::En)[3],
            "Limits     CPU 2000m (source unknown) · memory 6.0 GiB (source unknown)"
        );
        let mut many = example_b();
        many["explain"]["boundary_signals"] = json!([
            {"id": "virtio_bus", "observed": "low one", "reliability": "low"},
            {"id": "overlay_root", "observed": "overlay", "reliability": "medium"},
            {"id": "dockerenv", "observed": "/.dockerenv\u{1b}[2J", "reliability": "high"},
            {"id": "userns_mapped", "observed": "x", "reliability": "medium"},
            {"id": "pid1_andromeda_init", "observed": "andromeda-init", "reliability": "high"}]);
        let DoctorMsg::PostureBasis {
            signals: Some(signals),
            ..
        } = &posture_block(&many)[1]
        else {
            panic!("no basis line")
        };
        let ids: Vec<&str> = signals.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["dockerenv", "pid1_andromeda_init", "overlay_root"]);
        assert!(
            !signals[0].observed.contains('\u{1b}'),
            "{:?}",
            signals[0].observed
        );
    }

    /// ADR 0007: what the body lacks, or carries in a shape that cannot be
    /// read, is unknown, never none (#296 review); no posture at all is one
    /// line saying so.
    #[test]
    fn the_posture_block_says_unknown_never_none() {
        let bare = json!({"posture": {}});
        assert_eq!(
            render(&bare, crate::messages::Lang::En),
            [
                "Posture    unknown · boundary unknown · principal separation unknown · egress control unknown",
                "Boundary   signals unknown; overrides unknown",
                "Sandbox    unknown: unknown",
                "Limits     CPU unknown · memory unknown",
                "Personal   unknown",
                "Degraded   unknown",
            ]
        );
        let zh = render(&bare, crate::messages::Lang::Zh);
        assert_eq!(
            zh[0],
            "姿态       未知 · 边界 未知 · 主体分离 未知 · 出网控制 未知"
        );
        assert_eq!(zh[4], "个人数据   未知");
        assert_eq!(zh[5], "降级       未知");
        // One unreadable entry makes the whole list unknown.
        let mut malformed = example_b();
        malformed["posture"]["personal_mounts"] = json!([1, "/home/alice"]);
        malformed["posture"]["degraded"] = json!([{"code": "egress_not_enforced"}, {"code": 3}]);
        malformed["posture"]["sandbox_features"] = json!([{"feature": "seccomp"}, {"abi": 2}]);
        malformed["explain"]["boundary_signals"] =
            json!([{"id": "dockerenv", "reliability": "high"}]);
        malformed["explain"]["overrides_applied"] = json!("assume_boundary");
        let lines = render(&malformed, crate::messages::Lang::En);
        assert_eq!(lines[1], "Boundary   signals unknown; overrides unknown");
        assert_eq!(lines[2], "Sandbox    linux-landlock: unknown");
        assert_eq!(lines[4], "Personal   unknown");
        assert_eq!(lines[5], "Degraded   unknown");
        // Mounts known, features not: whether they are hidden is unknown.
        let mut hidden = example_b();
        hidden["posture"]["personal_mounts"] = json!(["/home/alice"]);
        hidden["posture"]["sandbox_features"] = Value::Null;
        assert_eq!(
            render(&hidden, crate::messages::Lang::En)[4],
            "Personal   /home/alice (whether hidden from tools is unknown)"
        );
        // No posture: one line, in place of the block.
        for body in [
            json!({"posture": null}),
            Value::Null,
            json!({"posture": "x"}),
        ] {
            assert_eq!(posture_block(&body), [DoctorMsg::PostureUnknown]);
        }
        assert_eq!(
            render(&Value::Null, crate::messages::Lang::En),
            ["Posture    unknown (see the checks below)"]
        );
        assert_eq!(
            render(&Value::Null, crate::messages::Lang::Zh),
            ["姿态       未知（见下面的检查）"]
        );
    }

    fn statuses(checks: &[Check]) -> Vec<(&'static str, Status)> {
        checks
            .iter()
            .map(|check| match check.name {
                Cow::Borrowed(name) => (name, check.status),
                Cow::Owned(ref name) => panic!("a footprint check here: {name}"),
            })
            .collect()
    }

    #[test]
    fn health_fields_map_to_checks() {
        let health = json!({
            "generation": {"current": 17, "good": 15, "current_tainted": false,
                "current_verified": true},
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
                ("drift", Status::Skip),
                ("tool_home", Status::Warn),
            ]
        );
        let quiet = json!({
            "generation": {"current": 3, "good": 3, "current_tainted": false,
                "current_verified": true},
            "approvals": {"pending": 0, "oldest_pending_age_seconds": null},
            "stopped": {"active": false},
            "audit": {"writable": true},
            "disk": {"home_free_bytes": 1u64 << 31},
            "drift": {"escalated": false, "since": null, "unreverted": 0, "truncated": 0,
                      "checked_at": chrono::Utc::now().to_rfc3339(), "interval_seconds": 30},
            "executor": {"open": true, "tool_home": null},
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
                ("drift", Status::Skip),
                ("tool_home", Status::Warn),
            ]
        );
        let low = json!({"disk": {"home_free_bytes": 1u64 << 30}});
        assert_eq!(from_health(&low)[4].status, Status::Warn);
    }

    /// `health.executor.tool_home` (release item 57): in place passes; a
    /// missing, non-directory, unreadable, foreign-owned or group- or
    /// other-writable home fails; an
    /// unknown answer warns; the executor not open warns; an andromedad
    /// older than item 57 (no object, no `tool_home`, a strange `open`)
    /// warns, never a skip the boot test would reject (#494 review).
    #[test]
    fn the_tool_home_is_checked_once_the_executor_opened() {
        let of = |executor: Value| {
            let found = super::tool_home(&executor);
            assert_eq!(found.name, "tool_home");
            (found.status, found.message)
        };
        assert_eq!(
            of(json!({"open": true, "tool_home": null})),
            (Status::Pass, DoctorMsg::ToolHomeReady)
        );
        for reason in ["missing", "not_a_directory", "unreadable"] {
            assert_eq!(
                of(json!({"open": true, "tool_home": reason})),
                (
                    Status::Fail,
                    DoctorMsg::ToolHomeUnusable {
                        reason: reason.to_owned()
                    }
                ),
                "{reason}"
            );
        }
        assert_eq!(
            of(json!({"open": true, "tool_home": "wrong_owner"})),
            (Status::Fail, DoctorMsg::ToolHomeWrongOwner)
        );
        assert_eq!(
            of(json!({"open": true, "tool_home": "insecure_mode"})),
            (Status::Fail, DoctorMsg::ToolHomeInsecureMode)
        );
        assert_eq!(
            of(json!({"open": true, "tool_home": "gone\u{1b}[2J"})),
            (
                Status::Warn,
                DoctorMsg::ToolHomeUnknown {
                    code: "gone\\x1b[2J".to_owned()
                }
            )
        );
        assert_eq!(
            of(json!({"open": true, "tool_home": 5})),
            (
                Status::Warn,
                DoctorMsg::ToolHomeUnknown {
                    code: "5".to_owned()
                }
            )
        );
        for closed in [
            json!({"open": false, "tool_home": null}),
            json!({"open": false}),
        ] {
            assert_eq!(
                of(closed.clone()),
                (Status::Warn, DoctorMsg::ToolHomeExecutorClosed),
                "{closed}"
            );
        }
        // Today's main: `{open: true}` with no `tool_home`.
        for older in [
            json!({"open": true}),
            Value::Null,
            json!({}),
            json!({"tool_home": null}),
            json!({"tool_home": "missing"}),
            json!({"open": "yes", "tool_home": null}),
        ] {
            assert_eq!(
                of(older.clone()),
                (Status::Warn, DoctorMsg::ToolHomeNotReported),
                "{older}"
            );
        }
    }

    /// `health.drift` (T08 §4.9, #372's shape): escalated warns with the
    /// counts (unknown when missing) and `since` to the second; a null
    /// `checked_at` (never scanned since the start) warns, and so do a
    /// missing or unreadable one and a missing `interval_seconds` (unknown
    /// is never a pass, #381 review M3); a scan older than two periods is
    /// stale; a recent one passes. Not reported: skipped.
    #[test]
    fn drift_is_escalated_unverified_stale_or_checked() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-13T10:02:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let drift_of = |drift: Value| super::drift(&drift, now);
        // Escalated with protected content not put back: a failure
        // (coordinator 2026-12-20); its recorded paths are filled in by
        // `name_unreverted` from the audit.
        let unreverted = drift_of(
            json!({"escalated": true, "since": "2026-12-13T09:00:00.123456789Z",
            "unreverted": 2, "truncated": 1, "checked_at": "2026-12-13T10:01:50Z",
            "interval_seconds": 30}),
        );
        assert_eq!(unreverted.status, Status::Fail);
        assert_eq!(
            unreverted.message,
            DoctorMsg::DriftUnreverted {
                since: Some("2026-12-13T09:00:00Z".to_owned()),
                // One scan period before the start, to the second.
                from: Some("2026-12-13T08:59:30Z".to_owned()),
                count: 2,
                recorded: Vec::new(),
                more: false,
            }
        );
        // Nothing unreverted (only a scan cut short), or not said: a warning.
        let escalated = drift_of(
            json!({"escalated": true, "since": "2026-12-13T09:00:00Z", "unreverted": 0,
            "truncated": 1}),
        );
        assert_eq!(escalated.status, Status::Warn);
        assert_eq!(
            escalated.message,
            DoctorMsg::DriftEscalated {
                since: Some("2026-12-13T09:00:00Z".to_owned()),
                unreverted: Some(0),
                truncated: Some(1),
            }
        );
        let bare = drift_of(json!({"escalated": true}));
        assert_eq!(bare.status, Status::Warn);
        assert_eq!(
            bare.message,
            DoctorMsg::DriftEscalated {
                since: None,
                unreverted: None,
                truncated: None,
            }
        );
        let never = drift_of(json!({"escalated": false, "since": null, "unreverted": 0,
            "truncated": 0, "checked_at": null, "interval_seconds": 30}));
        assert_eq!(never.status, Status::Warn);
        assert_eq!(never.message, DoctorMsg::DriftNotVerified);
        for unreadable in [
            json!({"escalated": false, "interval_seconds": 30}),
            json!({"escalated": false, "checked_at": "yesterday", "interval_seconds": 30}),
            json!({"escalated": false, "checked_at": 5, "interval_seconds": 30}),
        ] {
            let found = drift_of(unreadable.clone());
            assert_eq!(found.status, Status::Warn, "{unreadable}");
            assert_eq!(found.message, DoctorMsg::DriftUnreadable, "{unreadable}");
        }
        // 61 s ago with a 30 s period: stale; 59 s ago: not.
        let stale = drift_of(
            json!({"escalated": false, "checked_at": "2026-12-13T10:00:59Z",
            "interval_seconds": 30}),
        );
        assert_eq!(stale.status, Status::Warn);
        assert!(matches!(
            stale.message,
            DoctorMsg::DriftStale {
                interval_seconds: 30,
                ..
            }
        ));
        let fresh = drift_of(
            json!({"escalated": false, "checked_at": "2026-12-13T10:01:01Z",
            "interval_seconds": 30}),
        );
        assert_eq!(fresh.status, Status::Pass);
        // The real period counts: 5 s (Android), 11 s ago is stale.
        let android = drift_of(
            json!({"escalated": false, "checked_at": "2026-12-13T10:01:49Z",
            "interval_seconds": 5}),
        );
        assert_eq!(android.status, Status::Warn);
        // No `interval_seconds`: even a scan a second ago is not a pass.
        let unknown = drift_of(json!({"escalated": false, "checked_at": "2026-12-13T10:01:59Z"}));
        assert_eq!(unknown.status, Status::Warn);
        assert_eq!(
            unknown.message,
            DoctorMsg::DriftPeriodUnknown {
                at: "2026-12-13T10:01:59Z".to_owned()
            }
        );
        assert_eq!(drift_of(Value::Null).status, Status::Skip);
    }

    /// `generation.current_verified` (F06 §3.2): `false` fails (a person
    /// must act), whatever its source; `true` and `null` say nothing
    /// (generation 1, an offline rescue rollback, a start's fallback and
    /// adopted drift are never verified, #381 review M1).
    #[test]
    fn an_unverified_generation_needs_a_person() {
        let at = |generation: Value| from_health(&json!({"generation": generation})).remove(0);
        let failed = at(json!({"current": 18, "good": 17, "current_tainted": false,
            "current_verified": false}));
        assert_eq!(failed.status, Status::Fail);
        assert_eq!(
            failed.message,
            DoctorMsg::GenerationUnverified { current: 18 }
        );
        for verified in [json!(null), json!(true)] {
            let found = at(json!({"current": 18, "good": 18, "current_tainted": false,
                "current_verified": verified}));
            assert_eq!(found.status, Status::Pass);
            assert_eq!(
                found.message,
                DoctorMsg::Generation {
                    current: 18,
                    good: Some(18),
                    tainted: false,
                }
            );
        }
    }

    /// No `current_verified` (an older andromedad): a warning, never the
    /// old pass (ADR 0007, coordinator 2026-12-20).
    #[test]
    fn a_generation_whose_verification_is_not_reported_warns() {
        let found = from_health(
            &json!({"generation": {"current": 18, "good": 18, "current_tainted": false}}),
        )
        .remove(0);
        assert_eq!(found.status, Status::Warn);
        assert_eq!(
            found.message,
            DoctorMsg::GenerationUnreported { current: 18 }
        );
    }

    /// A `current_verified` that is neither a boolean nor null: a warning.
    #[test]
    fn a_generation_whose_verification_has_the_wrong_type_warns() {
        for verified in [json!("false"), json!(0), json!({}), json!([])] {
            let found = from_health(&json!({"generation": {"current": 18, "good": 18,
                "current_tainted": false, "current_verified": verified}}))
            .remove(0);
            assert_eq!(found.status, Status::Warn, "{verified}");
            assert_eq!(
                found.message,
                DoctorMsg::GenerationUnreported { current: 18 }
            );
        }
    }

    /// Release item 37: `drift.adoption` passes with no hold, and while the
    /// start verifies for less than the threshold; warns past it (or with
    /// an unreadable start), for a failed generation in force, and for an
    /// unknown code; an andromedad without the field is skipped.
    #[test]
    fn a_drift_adoption_hold_that_does_not_end_warns() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-14T10:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let of = |drift: Value| {
            let found = drift_adoption(&json!({"drift": drift}), now);
            assert_eq!(found.name, "drift.adoption");
            (found.status, found.message)
        };
        assert_eq!(
            of(json!({"escalated": false})),
            (Status::Skip, DoctorMsg::NotReported)
        );
        assert_eq!(
            drift_adoption(&json!({"drift": null}), now).status,
            Status::Skip
        );
        assert_eq!(
            of(json!({"adoption_held": null, "adoption_held_since": null})),
            (Status::Pass, DoctorMsg::AdoptionNotHeld)
        );
        let pending = |since: Value| {
            of(json!({"adoption_held": "verify_pending", "adoption_held_since": since}))
        };
        assert_eq!(
            pending(json!("2026-12-14T09:51:00Z")),
            (
                Status::Pass,
                DoctorMsg::AdoptionVerifying {
                    since: "2026-12-14T09:51:00Z".to_owned()
                }
            )
        );
        assert_eq!(
            pending(json!("2026-12-14T09:50:00+00:00")),
            (
                Status::Warn,
                DoctorMsg::AdoptionStuck {
                    since: Some("2026-12-14T09:50:00Z".to_owned())
                }
            )
        );
        for unreadable in [Value::Null, json!("yesterday"), json!(5)] {
            assert_eq!(
                pending(unreadable.clone()),
                (Status::Warn, DoctorMsg::AdoptionStuck { since: None }),
                "{unreadable}"
            );
        }
        assert_eq!(
            of(
                json!({"adoption_held": "current_unverified", "adoption_held_since": "2026-12-14T09:59:00Z"})
            ),
            (Status::Warn, DoctorMsg::AdoptionFailedInForce)
        );
        assert_eq!(
            of(json!({"adoption_held": "checks_pending"})),
            (
                Status::Warn,
                DoctorMsg::AdoptionUnknown {
                    code: "checks_pending".to_owned()
                }
            )
        );
    }

    /// `doctor --probe`'s human form: indented, keys in the order sent,
    /// empty containers kept, what a terminal acts on escaped, and the
    /// same JSON as the input.
    #[test]
    fn the_raw_report_is_indented_in_order_and_escaped() {
        let raw = "{\"b\":1,\"a\":[],\"c\":{\"x\":\"q\\\"\u{202e}\",\"y\":{}},\"d\":[1,2]}";
        let shown = super::indented(raw);
        assert_eq!(
            shown,
            "{\n  \"b\": 1,\n  \"a\": [],\n  \"c\": {\n    \"x\": \"q\\\"\\u202e\",\n    \"y\": {}\n  },\n  \"d\": [\n    1,\n    2\n  ]\n}"
        );
        let before: serde_json::Value = serde_json::from_str(raw).unwrap();
        let after: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(before, after);
    }

    /// The shared set, U+2065 as before, and characters above U+FFFF (a
    /// tag character, a supplementary variation selector) as surrogate
    /// pairs: nothing raw, and the same JSON back.
    #[test]
    fn the_raw_report_escapes_every_hidden_character_as_valid_json() {
        let raw = "{\"x\":\"a\u{202e}b\u{200b}c\u{e0041}d\u{fe0f}e\u{e0100}f\u{2065}g\u{ad}h\"}";
        let shown = super::indented(raw);
        assert_eq!(
            shown,
            "{\n  \"x\": \"a\\u202eb\\u200bc\\udb40\\udc41d\\ufe0fe\\udb40\\udd00f\\u2065g\\u00adh\"\n}"
        );
        // Nothing hidden is left raw (the indentation's own newlines aside).
        assert!(
            !shown.contains([
                '\u{202e}',
                '\u{200b}',
                '\u{e0041}',
                '\u{fe0f}',
                '\u{e0100}',
                '\u{2065}',
                '\u{ad}'
            ]),
            "{shown:?}"
        );
        let before: serde_json::Value = serde_json::from_str(raw).unwrap();
        let after: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(before, after);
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

    /// #336: safe mode whose rollback to `good` waits for a person fails
    /// `services` with the generations, the reason (none for `viewer`) and
    /// the ways out; daemon text is sanitized.
    #[test]
    fn safe_mode_waiting_for_a_person_says_what_to_do() {
        let render = |health: &Value| {
            let check = safe_mode_check(health);
            assert_eq!(check.status, Status::Fail);
            Msg::Doctor(check.message).render(crate::messages::Lang::En)
        };
        let shown = render(&json!({"safe_mode": {"active": true, "service": "lisa",
            "needs_person": {"generation": 17, "to": 15,
                             "why": "proposed by the operator\u{1b}[2J"}}}));
        for part in [
            "in safe mode (because of lisa)",
            "from generation 17 to generation 15 needs a person: proposed by the operator",
            "`andromeda gen rollback 15`",
            "`sudo andromeda rescue rollback --to 15`",
            "`andromeda services restart lisa`",
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        let viewer = render(&json!({"safe_mode": {"active": true, "service": "lisa",
            "needs_person": {"generation": 17, "to": 15, "why": null}}}));
        assert!(viewer.contains("needs a person. Online"), "{viewer}");
        let plain = render(&json!({"safe_mode": {"active": true, "service": "lisa",
            "needs_person": null}}));
        assert_eq!(plain, "in safe mode (because of lisa)");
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
        // F04 §6.2.2 check 4(a): warn, never fail; unknown warns too.
        let nnp = |chain| approval_no_new_privs(chain).status;
        assert_eq!(nnp(crate::privs::Chain::Set), Status::Warn);
        assert_eq!(nnp(crate::privs::Chain::Clear), Status::Pass);
        assert_eq!(
            nnp(crate::privs::Chain::Unknown),
            Status::Warn,
            "unknown is not a skip"
        );
        assert_eq!(nnp(crate::privs::Chain::NoProc), Status::Skip);
        assert_eq!(operator_tty(Some(0o620)).status, Status::Warn);
        assert_eq!(operator_tty(Some(0o600)).status, Status::Pass);
        assert_eq!(operator_tty(None).status, Status::Skip);
    }

    #[test]
    fn warnings_fail_only_when_strict() {
        let warn = [check("x", Status::Warn, DoctorMsg::NotReported)];
        assert_eq!(exit_status(&warn, false), 0);
        assert_eq!(exit_status(&warn, true), exit::CHECK_FAILED);
        // #245 review: what could not be checked fails under --strict too.
        let skip = [check("x", Status::Skip, DoctorMsg::NotReported)];
        assert_eq!(exit_status(&skip, false), 0);
        assert_eq!(exit_status(&skip, true), exit::CHECK_FAILED);
    }

    /// A healthy posture body (T07 §4.9), with the operator's `report`.
    fn healthy() -> Value {
        json!({"posture": {
            "kind": "disposable", "boundary": "container", "principal_separation": "full",
            "egress_control": "enforced", "sandbox_backend": "linux-landlock",
            "sandbox_features": [{"feature": "uid_separation"}, {"feature": "cgroup_limits"},
                                 {"feature": "landlock", "abi": 6}, {"feature": "seccomp"}],
            "cpu_limit_millis": 2000, "memory_limit_bytes": 6_442_450_944_u64, "degraded": []},
          "report": {"harness_attestation": {"level": "sandbox"},
                     "sandbox": {"package_channel": {"mode": "off", "available": false}}}})
    }

    fn posture_of(body: &Value) -> Vec<(&'static str, Status)> {
        statuses(&posture(
            &Answer::Body(body.clone()),
            "operator",
            "/x-sandbox/withdrawn.json",
        ))
    }

    fn status_in(checks: &[(&'static str, Status)], name: &str) -> Status {
        checks.iter().find(|(found, _)| *found == name).unwrap().1
    }

    /// Cgroups not delegated (default Docker) warn and never fail, in both
    /// the handshake's word and the posture's prediction; the warning says
    /// what is missing and how to delegate.
    #[test]
    fn undelegated_cgroups_warn_with_the_fix() {
        let limits_of = |body: &Value| status_in(&posture_of(body), "posture.limits");
        let mut delegated = healthy();
        delegated["report"]["sandbox"]["cgroup_delegated"] = json!(true);
        assert_eq!(limits_of(&delegated), Status::Pass);
        let mut docker = healthy();
        docker["report"]["sandbox"]["cgroup_delegated"] = json!(false);
        assert_eq!(limits_of(&docker), Status::Warn, "the handshake wins");
        // No handshake reported: the posture's prediction decides.
        assert_eq!(limits_of(&healthy()), Status::Pass);
        let mut predicted = healthy();
        predicted["posture"]["sandbox_features"] = json!([{"feature": "landlock"}]);
        assert_eq!(limits_of(&predicted), Status::Warn);
        // A degradation saying so counts whatever else is reported.
        delegated["posture"]["degraded"] = json!([{"code": "cgroup_not_delegated"}]);
        assert_eq!(limits_of(&delegated), Status::Warn);
        let all = posture_of(&docker);
        assert!(
            all.iter().all(|(_, status)| *status != Status::Fail),
            "{all:?}"
        );
        for language in [crate::messages::Lang::En, crate::messages::Lang::Zh] {
            let text = Msg::Doctor(DoctorMsg::LimitsNotDelegated).render(language);
            let check_two = match language {
                crate::messages::Lang::En => "check 2",
                crate::messages::Lang::Zh => "第 2 条",
            };
            assert!(text.contains(check_two), "{text}");
            for fix in ["Delegate=yes", "cgroup_base"] {
                assert!(text.contains(fix), "{fix}: {text}");
            }
            assert!(!text.contains("--cgroupns"), "an untested fix: {text}");
        }
    }

    /// A personal mount that is a bind of unknown origin (T07 M6) is
    /// hidden, which is safe, but it may be the workspace (a named volume
    /// the runtime keeps somewhere unexpected): the check warns, names it
    /// and says what to mount instead. A waived one, a personal mount under
    /// another rule and an answer without the report do not warn.
    #[test]
    fn a_hidden_bind_of_unknown_origin_warns_with_the_fix() {
        let mount = |point: &str, root: &str, rule: &str| {
            json!({"mount_point": point, "fstype": "ext4", "root": root, "class": "personal",
                   "rule": rule, "reliability": "medium"})
        };
        let unknown = "M6 bind of unknown origin";
        let mut body = healthy();
        body["posture"]["kind"] = json!("personal");
        body["posture"]["personal_mounts"] =
            json!(["/home/alice", "/var/lib/andromeda", "/workspace"]);
        body["report"]["mounts"] = json!([
            {"mount_point": "/", "fstype": "overlay", "root": "/", "class": "system",
             "rule": "M4 system mount", "reliability": "high"},
            mount("/workspace", "/storage/volumes/ws/_data", unknown),
            mount("/workspace", "/storage/volumes/ws/_data", unknown),
            mount("/home/alice", "/home/alice", "M3 host home directory bind"),
            mount("/var/lib/andromeda", "/storage/volumes/state/_data", unknown),
            mount("/data", "/srv/data", unknown),
        ]);
        let checks = posture(&Answer::Body(body.clone()), "operator", "/x/withdrawn.json");
        let found = checks
            .iter()
            .find(|c| c.name == "posture.personal_data")
            .unwrap();
        assert_eq!(found.status, Status::Warn);
        // `/data` is waived (not in `personal_mounts`), `/home/alice` is
        // personal by another rule.
        assert_eq!(
            found.message,
            DoctorMsg::PersonalDataUnknownBinds {
                mounts: vec!["/workspace".into(), "/var/lib/andromeda".into()],
            }
        );
        for (language, mounts, fixes) in [
            (
                crate::messages::Lang::En,
                "/workspace, /var/lib/andromeda",
                ["no personal data visible to tools", "named volume", "tmpfs"],
            ),
            (
                crate::messages::Lang::Zh,
                "/workspace、/var/lib/andromeda",
                ["没有对工具可见的个人数据", "命名卷", "tmpfs"],
            ),
        ] {
            let text = Msg::Doctor(found.message.clone()).render(language);
            for part in fixes.into_iter().chain([mounts]) {
                assert!(text.contains(part), "{part}: {text}");
            }
        }

        let personal_data = |body: &Value| status_in(&posture_of(body), "posture.personal_data");
        // Nothing but the home bind is personal.
        let mut known = body.clone();
        known["posture"]["personal_mounts"] = json!(["/home/alice"]);
        assert_eq!(personal_data(&known), Status::Pass);
        // Not hidden at all fails, whatever the mounts are.
        let mut unhidden = body.clone();
        unhidden["posture"]["degraded"] = json!([{"code": "personal_data_unhidden"}]);
        assert_eq!(personal_data(&unhidden), Status::Fail);
        // A viewer's answer has no report: nothing says which rule.
        let mut viewer = body.clone();
        viewer["report"] = Value::Null;
        assert_eq!(personal_data(&viewer), Status::Pass);
        // A rule spelled otherwise, or a mount list that is not one.
        let mut other = body.clone();
        other["report"]["mounts"][1]["rule"] = json!("M6");
        other["report"]["mounts"][2]["rule"] = json!("M5 Andromeda volume");
        other["report"]["mounts"][4]["rule"] = json!(6);
        assert_eq!(personal_data(&other), Status::Pass);
        let mut odd = body;
        odd["report"]["mounts"] = json!("none");
        assert_eq!(personal_data(&odd), Status::Pass);
    }

    /// #245 review blocker: T07 §4.10's failure rows fail.
    #[test]
    #[allow(clippy::too_many_lines, reason = "one case per row of T07 §4.10")]
    fn posture_failures_follow_t07() {
        let all = posture_of(&healthy());
        assert_eq!(all.len(), 10);
        assert!(
            all.iter()
                .all(|(name, status)| *status == Status::Pass || *name == "posture.lisa_web"),
            "{all:?}"
        );
        let with = |path: &[&str], value: Value| {
            let mut body = healthy();
            let mut target = &mut body["posture"];
            for key in path {
                target = &mut target[*key];
            }
            *target = value;
            posture_of(&body)
        };
        let degraded = |code: &str, message: Option<&str>| {
            with(&["degraded"], json!([{"code": code, "message": message}]))
        };
        for (checks, name, expected) in [
            (
                with(&["boundary"], json!("none")),
                "posture.boundary",
                Status::Fail,
            ),
            (
                with(&["boundary"], json!("unknown")),
                "posture.boundary",
                Status::Fail,
            ),
            (
                with(&["boundary"], json!("vm")),
                "posture.boundary",
                Status::Pass,
            ),
            (
                with(&["principal_separation"], json!("degraded")),
                "posture.principal_separation",
                Status::Fail,
            ),
            (
                with(&["sandbox_backend"], json!("none")),
                "posture.sandbox",
                Status::Fail,
            ),
            (
                with(
                    &["sandbox_features"],
                    json!([{"feature": "uid_separation"}]),
                ),
                "posture.sandbox",
                Status::Warn,
            ),
            (
                with(&["egress_control"], json!("none")),
                "posture.egress",
                Status::Fail,
            ),
            (
                with(&["egress_control"], json!("cooperative")),
                "posture.egress",
                Status::Warn,
            ),
            (
                with(
                    &["sandbox_features"],
                    json!([{"feature": "landlock"}, {"feature": "seccomp"}]),
                ),
                "posture.limits",
                Status::Warn,
            ),
            (
                with(&["memory_limit_bytes"], json!(1_073_741_824)),
                "posture.resources",
                Status::Warn,
            ),
            (
                with(&["cpu_limit_millis"], Value::Null),
                "posture.resources",
                Status::Warn,
            ),
            (
                degraded("personal_data_unhidden", None),
                "posture.personal_data",
                Status::Fail,
            ),
            (
                degraded("lisa_web_loopback_trusted", None),
                "posture.lisa_web",
                Status::Fail,
            ),
            (
                degraded("harness_unsandboxed", None),
                "posture.harness",
                Status::Fail,
            ),
            (
                degraded("package_channel_withdrawn", Some("integrity_unknown")),
                "posture.package_channel",
                Status::Fail,
            ),
            (
                degraded("package_channel_detection_only", None),
                "posture.package_channel",
                Status::Warn,
            ),
        ] {
            assert_eq!(status_in(&checks, name), expected, "{name}: {checks:?}");
        }
        // Withdrawn: "integrity unknown" (#187/#188) and where to clear it.
        let mut body = healthy();
        body["posture"]["degraded"] =
            json!([{"code": "package_channel_withdrawn", "message": "integrity_unknown"}]);
        let checks = posture(&Answer::Body(body), "operator", "/x-sandbox/withdrawn.json");
        let channel = checks
            .iter()
            .find(|c| c.name == "posture.package_channel")
            .unwrap();
        assert_eq!(
            channel.message,
            DoctorMsg::ChannelWithdrawn {
                integrity_unknown: true,
                path: "/x-sandbox/withdrawn.json".into()
            }
        );
        // Unknown without the report (another principal) or a channel.
        let mut bare = healthy();
        bare["report"] = Value::Null;
        let checks = posture_of(&bare);
        assert_eq!(status_in(&checks, "posture.harness"), Status::Warn);
        assert_eq!(status_in(&checks, "posture.package_channel"), Status::Warn);
        // No posture in the answer: a failure, never a pass.
        for body in [json!({}), json!({"posture": null}), json!({"posture": "x"})] {
            assert_eq!(posture_of(&body), [("posture", Status::Fail)], "{body}");
        }
        assert_eq!(
            statuses(&posture(&Answer::NotServed, "operator", "/w")),
            [("posture", Status::Skip)]
        );
    }

    /// The withdrawn channel's cause (#187/#188) as T07 really reports it:
    /// the registry text plus `(integrity)` or `(integrity_unknown)`, or
    /// the operator's `report` (#245 re-review: a bare "integrity" never
    /// comes, so a real `integrity` showed as unknown).
    #[test]
    fn a_withdrawn_channel_says_which_cause() {
        const REGISTRY: &str = "The root package channel is withdrawn: a run changed a protected \
                                system file that could not be put back, or what it did is \
                                unknown; check the system before an operator clears it";
        let unknown = |degraded: Value, report: Value| {
            let mut body = healthy();
            body["posture"]["degraded"] = degraded;
            body["report"] = report;
            let checks = posture(&Answer::Body(body), "operator", "/w");
            match &checks
                .iter()
                .find(|c| c.name == "posture.package_channel")
                .unwrap()
                .message
            {
                DoctorMsg::ChannelWithdrawn {
                    integrity_unknown, ..
                } => *integrity_unknown,
                other => panic!("{other:?}"),
            }
        };
        let with = |detail: &str| json!([{"code": "package_channel_withdrawn", "message": format!("{REGISTRY} ({detail})")}]);
        assert!(!unknown(with("integrity"), Value::Null));
        assert!(unknown(with("integrity_unknown"), Value::Null));
        // Without a detail it is not known.
        assert!(unknown(
            json!([{"code": "package_channel_withdrawn", "message": REGISTRY}]),
            Value::Null
        ));
        // The report decides when the operator sees it.
        let report = |cause: &str| json!({"sandbox": {"package_channel": {"mode": "on", "available": false, "withdrawn": cause}}});
        assert!(!unknown(with("integrity_unknown"), report("integrity")));
        assert!(unknown(with("integrity"), report("integrity_unknown")));
    }

    /// Q3 (release item 36): LISA's owner port passes only when T07 names
    /// what closes it (`explain.owner_isolation`: `nft` or `landlock_port`)
    /// and does not raise `lisa_web_loopback_trusted`; the reason fails
    /// whatever the field says; without the field, or with `none` or an
    /// unknown value and no reason, nothing is confirmed (skip).
    #[test]
    fn the_owner_port_passes_only_when_a_mechanism_closes_it() {
        let with = |isolation: Value, degraded: Value| {
            let mut body = healthy();
            body["explain"] = json!({"owner_isolation": isolation});
            body["posture"]["degraded"] = degraded;
            let checks = posture(&Answer::Body(body), "operator", "/x-sandbox/withdrawn.json");
            let found = checks
                .into_iter()
                .find(|c| c.name == "posture.lisa_web")
                .expect("the check");
            (found.status, found.message)
        };
        let reason = json!([{"code": "lisa_web_loopback_trusted", "message": "x"}]);
        for mechanism in ["nft", "landlock_port"] {
            assert_eq!(
                with(json!(mechanism), json!([])),
                (
                    Status::Pass,
                    DoctorMsg::LisaWebClosed {
                        mechanism: mechanism.to_owned()
                    }
                ),
                "{mechanism}"
            );
            assert_eq!(with(json!(mechanism), reason.clone()).0, Status::Fail);
        }
        assert_eq!(with(json!("none"), reason.clone()).0, Status::Fail);
        for unconfirmed in [json!("none"), json!("smoke"), Value::Null, json!(4)] {
            assert_eq!(
                with(unconfirmed.clone(), json!([])),
                (Status::Skip, DoctorMsg::LisaWebNotReported),
                "{unconfirmed}"
            );
        }
    }

    /// #245 re-review: without T07's `explain.owner_isolation` the absence of
    /// `lisa_web_loopback_trusted` proves nothing, so it is a skip, not a
    /// pass; a posture without a `degraded` list fails the checks that read
    /// it.
    #[test]
    fn unobserved_and_unlisted_degradations_do_not_pass() {
        let checks = posture_of(&healthy());
        assert_eq!(status_in(&checks, "posture.lisa_web"), Status::Skip);
        let mut body = healthy();
        body["posture"]["degraded"] =
            json!([{"code": "lisa_web_loopback_trusted", "message": "x"}]);
        assert_eq!(
            status_in(&posture_of(&body), "posture.lisa_web"),
            Status::Fail
        );
        for missing in [Value::Null, json!("none"), json!({})] {
            let mut body = healthy();
            body["posture"]["degraded"] = missing.clone();
            let checks = posture_of(&body);
            for name in ["posture.personal_data", "posture.lisa_web"] {
                assert_eq!(
                    status_in(&checks, name),
                    Status::Fail,
                    "{name} with {missing}"
                );
            }
        }
        let mut body = healthy();
        body["posture"].as_object_mut().unwrap().remove("degraded");
        assert_eq!(
            status_in(&posture_of(&body), "posture.personal_data"),
            Status::Fail
        );
    }

    #[test]
    fn a_missing_or_empty_service_list_is_not_ready() {
        let healthy = json!({"safe_mode": {"active": false}});
        for body in [
            json!({"components": []}),
            json!({"services": [], "components": []}),
        ] {
            let [_, services] = services(&Answer::Body(body.clone()), "operator", &healthy);
            assert_eq!(services.status, Status::Warn, "{body}");
        }
    }

    /// #245 review: daemon text in the offline lines is sanitized.
    #[test]
    fn offline_lines_are_sanitized() {
        let facts = Offline {
            uid: 1000,
            user: Some("ada".into()),
            operator_group: "not_member",
            socket: "/tmp/s".into(),
            socket_exists: false,
            volume_version: Some("1".into()),
            volume_error: None,
            startup_failure: Some(
                json!({"step": 7, "code": "x\u{1b}[2J", "message": "bad\u{1b}]0;t\u{7}", "fix": "run\u{1b}[31m"}),
            ),
            andromedad_check: Some(json!({"exit_code": 78, "output": "line\u{1b}[2Jtwo"})),
        };
        for line in offline_lines(&facts) {
            let text = Output::default().render(&Msg::Doctor(line));
            assert!(
                !text.contains('\u{1b}') && !text.contains('\u{7}'),
                "{text:?}"
            );
        }
    }
}
