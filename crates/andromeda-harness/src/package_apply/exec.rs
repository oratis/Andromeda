//! [`PackageRunner`] on the real executor (T06): apt runs go through
//! `ExecService::apt` (the root channel, §4.4.3), every command line
//! through `ExecService::start` as the trust kernel (`ExecOrigin::Kernel`)
//! in the `package-install` profile, as the tool account (§4.2).

use std::path::PathBuf;

use andromeda_core::{Action, EnvPolicy, ExecLimits, NetworkNeed};
use andromeda_executor::api::{
    AptEvent, AptExit, ExecEvent, ExecRequest, ExitError, OutputEvent, StdinMode,
};
use andromeda_executor::proto::ProfileName;
use andromeda_executor::service::{AptRun, AptStream, PackageEgress};
use andromeda_executor::{ExecError, ExecOrigin, ExecService, ExecStream};

use super::{
    AptJob, CHANNEL_WITHDRAWN, ExecJob, PackageRunner, Purpose, RunOutcome, RunStatus, Tail,
};

/// The sandbox profile of npm, pip and cargo (T06 §4.2).
pub const PACKAGE_PROFILE: &str = "package-install";

/// What `andromedad` supplies besides the service.
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    /// The tool account's home (`ExecConfig.tool_home`): every execution's
    /// working directory, and the home the plan was built with.
    pub home: PathBuf,
    /// Installs (with the registry allowlist). T02's `[exec].max` caps
    /// them again.
    pub install_limits: ExecLimits,
    /// Uninstalls and queries (offline).
    pub quick_limits: ExecLimits,
    /// Wall clock of one apt run.
    pub apt_wall_seconds: u32,
    /// T02's `os_packages` entry of the current generation.
    pub egress: PackageEgress,
}

/// The runner `andromedad` uses.
pub struct ExecRunner<'a> {
    service: &'a ExecService,
    config: RunnerConfig,
}

impl<'a> ExecRunner<'a> {
    #[must_use]
    pub const fn new(service: &'a ExecService, config: RunnerConfig) -> Self {
        Self { service, config }
    }
}

impl PackageRunner for ExecRunner<'_> {
    fn home(&self) -> Option<&std::path::Path> {
        Some(&self.config.home)
    }

    async fn apt(&self, job: &AptJob) -> RunOutcome {
        match self.service.apt(&apt_run(job, &self.config)) {
            Ok(stream) => collect_apt(stream).await,
            // Closed and withdrawn look the same here; the helper's report
            // tells them apart, and a withdrawn channel fails the apply
            // instead of deferring it (#225 re-review NOTE).
            Err(ExecError::PackageManagerUnavailable)
                if self
                    .service
                    .package_channel()
                    .is_some_and(|r| r.withdrawn.is_some()) =>
            {
                RunOutcome::new(RunStatus::NotStarted {
                    error: ExitError {
                        code: CHANNEL_WITHDRAWN.into(),
                        step: None,
                        message: "the root apt channel is withdrawn until an operator clears it"
                            .into(),
                    },
                })
            }
            Err(err) => not_started(&err),
        }
    }

    async fn exec(&self, job: &ExecJob) -> RunOutcome {
        let request = match exec_request(job, &self.config) {
            Ok(request) => request,
            Err(message) => {
                return RunOutcome::new(RunStatus::NotStarted {
                    error: ExitError {
                        code: "bad_request".into(),
                        step: None,
                        message,
                    },
                });
            }
        };
        match self.service.start(ExecOrigin::Kernel, request).await {
            Ok(stream) => collect_exec(stream).await,
            Err(err) => not_started(&err),
        }
    }
}

fn apt_run(job: &AptJob, config: &RunnerConfig) -> AptRun {
    AptRun {
        operation: job.operation,
        packages: job.packages.clone(),
        approved: job.approved.clone(),
        egress: config.egress.clone(),
        wall_seconds: config.apt_wall_seconds,
    }
}

/// `argv[0]` is the program, the rest its arguments: no shell. Installs
/// get the registry allowlist; uninstalls and queries no network.
fn exec_request(job: &ExecJob, config: &RunnerConfig) -> Result<ExecRequest, String> {
    let (program, args) = job
        .argv
        .split_first()
        .ok_or_else(|| "an empty command line".to_owned())?;
    let (network, limits) = match job.purpose {
        Purpose::Install => (NetworkNeed::Allowlist, config.install_limits.clone()),
        Purpose::Remove | Purpose::Query => (NetworkNeed::None, config.quick_limits.clone()),
    };
    Ok(ExecRequest {
        session: None,
        call: None,
        action: Action::Execute {
            program: program.clone(),
            args: args.to_vec(),
            cwd: config.home.clone(),
            env: EnvPolicy::Minimal,
            network,
            write_roots: Vec::new(),
            limits,
        },
        profile: Some(ProfileName::new(PACKAGE_PROFILE).map_err(|e| e.to_string())?),
        stdin: StdinMode::None,
        tty: false,
        tty_size: None,
    })
}

fn not_started(err: &ExecError) -> RunOutcome {
    RunOutcome::new(RunStatus::NotStarted {
        error: ExitError {
            code: err.body().error,
            step: None,
            message: err.to_string(),
        },
    })
}

fn push(tail: &mut Tail, line: &OutputEvent) {
    // Output that is not UTF-8 arrives as base64; the tail only marks it.
    tail.push(line.data.as_deref().unwrap_or("\u{fffd}"));
}

fn notes(exit: &AptExit) -> Vec<String> {
    let refused = exit
        .refused
        .iter()
        .map(|f| format!("preflight refused {}: {} ({})", f.archive, f.path, f.rule));
    let integrity = exit.integrity.iter().map(|f| {
        format!(
            "integrity {}: {} ({})",
            f.path,
            f.change,
            if f.restored {
                "restored"
            } else {
                "not restored"
            }
        )
    });
    refused.chain(integrity).collect()
}

async fn collect_apt(mut stream: AptStream) -> RunOutcome {
    let mut out = RunOutcome::new(RunStatus::Lost);
    while let Some(event) = stream.events.recv().await {
        match event {
            AptEvent::Stdout(line) => push(&mut out.stdout, &line),
            AptEvent::Stderr(line) => push(&mut out.stderr, &line),
            AptEvent::Exit(exit) => {
                out.notes = notes(&exit);
                out.audit_seq = exit.audit_seq;
                out.status = RunStatus::Apt {
                    outcome: exit.outcome,
                    exit_code: exit.exit_code,
                    error: exit.error,
                };
                break;
            }
            _ => {}
        }
    }
    out
}

async fn collect_exec(mut stream: ExecStream) -> RunOutcome {
    let mut out = RunOutcome::new(RunStatus::Lost);
    while let Some(event) = stream.events.recv().await {
        match event {
            ExecEvent::Stdout(line) => push(&mut out.stdout, &line),
            ExecEvent::Stderr(line) => push(&mut out.stderr, &line),
            // The rest went to a spill file: the tail is not the end.
            ExecEvent::Truncated { .. } => {
                out.stdout.truncated = true;
                out.stderr.truncated = true;
            }
            ExecEvent::Exit(exit) => {
                out.audit_seq = exit.audit_seq;
                out.status = RunStatus::Exec {
                    reason: exit.reason,
                    exit_code: exit.exit_code,
                    signal: exit.signal,
                    error: exit.error,
                };
                break;
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use andromeda_executor::api::{ExitEvent, ExitReason};
    use andromeda_executor::proto::{AptOperation, AptOutcome, IntegrityFinding, PreflightFinding};
    use andromeda_executor::service::{AptDiff, AptPurpose};
    use tokio::sync::mpsc;

    use super::super::{FailureReason, classify};
    use super::*;

    fn limits(wall_seconds: u32) -> ExecLimits {
        ExecLimits {
            wall_seconds,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
            output_bytes: 1 << 20,
        }
    }

    fn config() -> RunnerConfig {
        RunnerConfig {
            home: PathBuf::from("/workspace/.home"),
            install_limits: limits(1800),
            quick_limits: limits(60),
            apt_wall_seconds: 900,
            egress: PackageEgress {
                hosts: vec!["deb.debian.org".into()],
                ports: vec![80, 443],
            },
        }
    }

    /// `andromedad` spawns the apply on a multi-threaded runtime: the
    /// futures on the real runner must be `Send` (checked when compiling).
    #[test]
    fn the_futures_on_the_real_runner_are_send() {
        use super::super::{ApplyReport, PackagePlan, apply, check_present, undo};
        fn send<T: Send>(_: &T) {}
        let _ = |plan: &PackagePlan, runner: &ExecRunner<'_>, report: &ApplyReport| {
            send(&apply(plan, runner));
            send(&undo(report, runner));
            send(&check_present(report, runner));
        };
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn command_lines_become_kernel_executions_in_the_package_profile() {
        let c = config();
        for (purpose, network, wall) in [
            (Purpose::Install, NetworkNeed::Allowlist, 1800),
            (Purpose::Remove, NetworkNeed::None, 60),
            (Purpose::Query, NetworkNeed::None, 60),
        ] {
            let job = ExecJob {
                argv: argv(&["npm", "install", "--", "left-pad"]),
                purpose,
            };
            let request = exec_request(&job, &c).unwrap();
            assert_eq!((request.session, request.call), (None, None));
            assert_eq!(request.profile.unwrap().to_string(), PACKAGE_PROFILE);
            assert!(!request.tty);
            let Action::Execute {
                program,
                args,
                cwd,
                env,
                network: n,
                write_roots,
                limits,
            } = request.action
            else {
                panic!("execute");
            };
            assert_eq!(program, "npm");
            assert_eq!(args, argv(&["install", "--", "left-pad"]));
            assert_eq!(cwd, c.home);
            assert_eq!(env, EnvPolicy::Minimal);
            assert_eq!(n, network, "{purpose:?}");
            assert_eq!(write_roots, Vec::<PathBuf>::new());
            assert_eq!(limits.wall_seconds, wall);
        }
        let empty = ExecJob {
            argv: Vec::new(),
            purpose: Purpose::Query,
        };
        assert!(exec_request(&empty, &c).is_err());
    }

    #[test]
    fn apt_jobs_carry_the_approval_the_egress_and_the_wall_clock() {
        let job = AptJob {
            operation: AptOperation::Install,
            packages: argv(&["jq"]),
            approved: AptDiff {
                install: argv(&["jq"]),
                remove: Vec::new(),
                change: "c".into(),
                generation: 7,
                purpose: AptPurpose::Apply,
            },
        };
        let run = apt_run(&job, &config());
        assert_eq!(run.operation, AptOperation::Install);
        assert_eq!(run.packages, job.packages);
        assert_eq!(run.approved, job.approved);
        assert_eq!(run.egress, config().egress);
        assert_eq!(run.wall_seconds, 900);
    }

    fn line(text: &str) -> OutputEvent {
        OutputEvent {
            exec: ExecId::new(),
            seq: 1,
            data: Some(text.into()),
            data_b64: None,
        }
    }

    use andromeda_executor::api::ExecId;

    fn exit_event(reason: ExitReason, code: Option<i32>) -> ExitEvent {
        ExitEvent {
            exec: ExecId::new(),
            reason,
            exit_code: code,
            signal: None,
            wall_ms: 1,
            cpu_user_ms: None,
            cpu_sys_ms: None,
            memory_peak_bytes: None,
            oom_killed: false,
            leftovers_killed: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            pty_bytes: None,
            truncated: false,
            spill_bytes: 0,
            spill_dropped_bytes: 0,
            error: None,
            audit_seq: Some(41),
        }
    }

    #[tokio::test]
    async fn an_execution_stream_becomes_an_outcome() {
        let (tx, rx) = mpsc::channel(16);
        let stream = ExecStream {
            id: ExecId::new(),
            events: rx,
        };
        tx.send(ExecEvent::Stdout(line("added 1 package\n")))
            .await
            .unwrap();
        tx.send(ExecEvent::Stderr(line("npm warn\n")))
            .await
            .unwrap();
        tx.send(ExecEvent::Stderr(OutputEvent {
            data: None,
            data_b64: Some("/w==".into()),
            ..line("")
        }))
        .await
        .unwrap();
        tx.send(ExecEvent::Exit(Box::new(exit_event(
            ExitReason::Exited,
            Some(0),
        ))))
        .await
        .unwrap();
        let out = collect_exec(stream).await;
        assert_eq!(out.stdout.text, "added 1 package\n");
        assert_eq!(out.stderr.text, "npm warn\n\u{fffd}");
        assert_eq!(out.audit_seq, Some(41));
        assert!(classify(&out.status).is_ok());

        // Truncated output is marked; a stream without its exit is lost.
        let (tx, rx) = mpsc::channel(16);
        tx.send(ExecEvent::Truncated {
            exec: ExecId::new(),
            streamed_bytes: 10,
            spill: None,
        })
        .await
        .unwrap();
        drop(tx);
        let out = collect_exec(ExecStream {
            id: ExecId::new(),
            events: rx,
        })
        .await;
        assert!(out.stdout.truncated && out.stderr.truncated);
        assert_eq!(out.status, RunStatus::Lost);
        assert_eq!(
            classify(&out.status).unwrap_err().reason,
            FailureReason::Lost
        );

        // A killed run keeps its signal (#493 review): `why` names it.
        let (tx, rx) = mpsc::channel(16);
        tx.send(ExecEvent::Exit(Box::new(ExitEvent {
            signal: Some("SIGKILL".into()),
            ..exit_event(ExitReason::Signaled, None)
        })))
        .await
        .unwrap();
        let out = collect_exec(ExecStream {
            id: ExecId::new(),
            events: rx,
        })
        .await;
        assert_eq!(
            out.status,
            RunStatus::Exec {
                reason: ExitReason::Signaled,
                exit_code: None,
                signal: Some("SIGKILL".into()),
                error: None,
            }
        );
    }

    #[tokio::test]
    async fn an_apt_stream_becomes_an_outcome_with_its_findings() {
        let (tx, rx) = mpsc::channel(16);
        tx.send(AptEvent::Stdout(line("Unpacking jq\n")))
            .await
            .unwrap();
        tx.send(AptEvent::Exit(Box::new(AptExit {
            exec: ExecId::new(),
            outcome: AptOutcome::Integrity,
            phase: None,
            exit_code: Some(0),
            signal: None,
            wall_ms: 1,
            refused: vec![PreflightFinding {
                archive: "x.deb".into(),
                path: "/var/www".into(),
                rule: "new_var_directory".into(),
            }],
            integrity: vec![IntegrityFinding {
                path: "/etc/sudoers.d".into(),
                change: "created".into(),
                restored: false,
            }],
            audited: Vec::new(),
            new_privileged: Vec::new(),
            read_only_anchor: Vec::new(),
            error: None,
            audit_seq: Some(9),
        })))
        .await
        .unwrap();
        let out = collect_apt(AptStream {
            id: ExecId::new(),
            events: rx,
        })
        .await;
        assert_eq!(out.stdout.text, "Unpacking jq\n");
        assert_eq!(
            out.notes,
            [
                "preflight refused x.deb: /var/www (new_var_directory)",
                "integrity /etc/sudoers.d: created (not restored)"
            ]
        );
        assert_eq!(out.audit_seq, Some(9));
        assert_eq!(
            classify(&out.status).unwrap_err().reason,
            FailureReason::Integrity
        );
    }

    /// A withdrawn or switched-off channel refuses the run with H13's code,
    /// which is its own failure; other refusals keep their code.
    #[test]
    fn refusals_keep_the_executor_code() {
        let out = not_started(&ExecError::PackageManagerUnavailable);
        let failure = classify(&out.status).unwrap_err();
        assert_eq!(failure.reason, FailureReason::ChannelUnavailable);
        assert_eq!(failure.error.unwrap().code, "package_manager_unavailable");
        let out = not_started(&ExecError::Concurrency);
        let failure = classify(&out.status).unwrap_err();
        assert_eq!(failure.reason, FailureReason::Rejected);
        assert_eq!(failure.error.unwrap().code, "budget_exhausted");
    }
}
