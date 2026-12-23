// PUT/DELETE, streaming and query helpers are first used by `keys`, `gate`,
// `exec` and `audit` (T10-5, T10-7, T10-8, T10-11).
#[allow(dead_code)]
mod client;
mod cmd;
#[cfg(feature = "console")]
mod console;
mod failure;
mod gate;
#[cfg(test)]
mod golden;
mod mcp;
mod messages;
mod output;
mod privs;
mod shim;
mod taskd;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use andromeda_core::paths::v1::{DEV_TOKEN_PATH, SYSTEM_TOKEN_PATH};
use andromeda_core::{
    ActionId, ActionKind, ActionOutcome, ActionPlan, ActionSpec, Capability, CapabilityId,
    CapabilityResource, Evidence, FileAccess, Intent, IsolationLevel, OutcomeStatus,
    RecoverySemantics, RiskLevel, TaskId, TaskState,
};
use andromeda_policy::PolicyEngine;
use andromeda_runtime::{
    CapabilityAdmission, CreateTaskRequest, EvaluationRequest, FileTaskStore, RecordOutcomeRequest,
    StateTransitionRequest, TaskService,
};
use chrono::Utc;
use clap::{CommandFactory as _, Parser, Subcommand, ValueEnum};

use crate::failure::CliError;
use crate::messages::Lang;
use crate::output::Output;

#[derive(Debug, Parser)]
#[command(name = "andromeda", about = "Andromeda control plane", version)]
struct Cli {
    /// The andromedad control socket. Defaults to the platform's
    /// `andromedad.sock`; there is never a fallback to TCP.
    #[arg(long, value_name = "PATH", env = "ANDROMEDA_SOCKET", global = true)]
    socket: Option<PathBuf>,
    /// Print JSON on stdout: the endpoint's response body, unchanged.
    #[arg(long, global = true)]
    json: bool,
    /// Do not print notes on stderr; errors are still printed.
    #[arg(short, long, global = true)]
    quiet: bool,
    /// Answer yes to confirmations: replace or delete keys, and lift an
    /// emergency stop (`resume`), without asking.
    #[arg(long, global = true)]
    yes: bool,
    /// Language of human-readable text: `zh` or `en`. Defaults to the
    /// locale (`LC_ALL`, `LC_MESSAGES`, `LANG`): Chinese when it starts with
    /// `zh`, English otherwise. JSON, error codes, commands and flags are
    /// never translated.
    #[arg(long, value_name = "zh|en", value_parser = ["zh", "en"], global = true)]
    lang: Option<String>,
    /// The v0.1 loopback TCP listener, for example `http://127.0.0.1:7777`,
    /// instead of andromedad's control socket (the default).
    ///
    /// It answers only where the deployment turned on `legacy_tasks_tcp`
    /// (T10 §4.6.10). Only loopback endpoints are accepted, because the
    /// request carries the local bearer token.
    ///
    /// Not a clap `conflicts_with = "state_dir"`: clap counts an
    /// environment-supplied value as present, so a developer who exports
    /// `ANDROMEDA_STATE_DIR` would be told that `--connect` "cannot be used
    /// with --state-dir" after typing only `--connect`. The conflict is
    /// reported by [`resolve_task_target`] instead, which can name the
    /// variables as the likely source.
    #[arg(long, value_name = "URL", env = "ANDROMEDA_TASKD_URL", global = true)]
    connect: Option<String>,
    /// Open a task store directly, in process, with no daemon involved.
    ///
    /// Useful for development and for inspecting a store by hand. It is a
    /// *different* set of tasks from the daemon's unless the path happens to be
    /// the daemon's own state directory and this process can read it.
    #[arg(long, value_name = "PATH", env = "ANDROMEDA_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,
    /// File holding andromedad's local bearer token for `--connect`.
    #[arg(
        long,
        value_name = "PATH",
        env = "ANDROMEDA_AUTH_TOKEN_FILE",
        global = true,
        long_help = format!(
            "File holding andromedad's local bearer token for --connect. Without an explicit path, \
             checks {SYSTEM_TOKEN_PATH} (installed service) then {DEV_TOKEN_PATH} (development)."
        )
    )]
    auth_token_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// `andromeda harness …`
#[derive(Debug, Subcommand)]
enum HarnessCommand {
    /// What the current generation gives the harness, by component.
    Describe {
        /// Only this component (tools, skills, models, policy, …).
        #[arg(long, value_name = "NAME")]
        component: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the principal andromedad identifies you as.
    Whoami,
    /// Show the CLI version, build commit and target, and the daemon's version.
    Version,
    /// Print the shell completion script for bash, zsh or fish on stdout.
    Completions {
        #[arg(value_enum)]
        shell: cmd::completions::Shell,
    },
    /// First configuration: a provider's key, then the default model
    /// (operator).
    Setup(cmd::setup::SetupArgs),
    /// How to open the conversation with LISA from outside the machine
    /// (operator).
    Chat {
        #[command(subcommand)]
        command: Option<cmd::chat::ChatCommand>,
    },
    /// Store, list and delete the providers' API keys (operator).
    Keys {
        #[command(subcommand)]
        command: cmd::keys::KeysCommand,
    },
    /// The harness's generations: list, compare, roll back, pin, mark good.
    Gen {
        #[command(subcommand)]
        command: cmd::generation::GenCommand,
    },
    /// Changes to the harness: list, inspect, propose, preview, apply.
    Change {
        #[command(subcommand)]
        command: cmd::change::ChangeCommand,
    },
    /// One session: show it, or close it with its subagents (operator).
    Session {
        #[command(subcommand)]
        command: cmd::session::SessionCommand,
    },
    /// The supervised processes: list them, restart one (operator).
    Services {
        #[command(subcommand)]
        command: cmd::control::ServicesCommand,
    },
    /// Emergency stop: end every agent process, stop lisa and the services,
    /// refuse every model request. Takes effect at once, without asking.
    Stop {
        /// Why, for the audit log.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Lift the emergency stop (asks for a confirmation code; `--yes` skips it).
    Resume,
    /// The operator's terminal view: what waits for a person, decided
    /// here (T10 §4.7).
    #[cfg(feature = "console")]
    Console,
    /// What asks a person: list, show, approve or deny it (operator).
    Approvals {
        #[command(subcommand)]
        command: cmd::approvals::ApprovalsCommand,
    },
    /// Read the audit log: the newest records, or a filtered query.
    Audit {
        #[command(subcommand)]
        command: cmd::audit::AuditCommand,
    },
    /// Model usage and budgets (operator, host and viewer; the harness sees
    /// its own sessions).
    Usage {
        /// Group the rows by provider, model, session or day.
        #[arg(long, value_enum, default_value = "provider")]
        by: cmd::usage::By,
        /// From this time on: RFC 3339, or `15m`, `2h`, `3d` ago [default:
        /// today 00:00 UTC].
        #[arg(long, value_name = "TIME", value_parser = cmd::audit::time)]
        since: Option<String>,
        /// Only this session.
        #[arg(long, value_name = "ID")]
        session: Option<String>,
    },
    /// The current harness: its capabilities by component.
    Harness {
        #[command(subcommand)]
        command: HarnessCommand,
    },
    /// Check andromedad, the posture, services, providers and this machine;
    /// the first stop when something is wrong.
    Doctor(cmd::doctor::DoctorArgs),
    /// When andromedad cannot help: status, clear the stop or safe mode,
    /// verify the audit log (root; through andromedad when it answers).
    Rescue {
        #[command(subcommand)]
        command: Option<cmd::rescue::RescueCommand>,
    },
    /// Export the state volume to an archive, or import one into an empty
    /// volume (root, andromedad stopped).
    State {
        #[command(subcommand)]
        command: cmd::state::StateCommand,
    },
    /// Run a command as `agent` through the executor; its output and exit
    /// code pass through.
    Exec(cmd::exec::ExecArgs),
    /// LISA hook entry points (run by LISA's hooks, not by people).
    #[command(hide = true)]
    Gate {
        #[command(subcommand)]
        command: gate::GateCommand,
    },
    /// LISA execution shim (run through the shim directory on LISA's PATH).
    #[command(hide = true, name = "lisa-shim")]
    LisaShim(shim::ShimArgs),
    /// The andromeda MCP server for LISA (started by LISA from its .mcp.json).
    Mcp {
        #[command(subcommand)]
        command: mcp::McpCommand,
    },
    /// Create, inspect, and evaluate durable tasks.
    Task {
        #[command(subcommand)]
        command: TaskCommand,
    },
    #[command(hide = true)]
    Hardware {
        #[command(subcommand)]
        command: HardwareCommand,
    },
    #[command(hide = true)]
    Migration {
        #[command(subcommand)]
        command: MigrationCommand,
    },
}

#[derive(Debug, Subcommand)]
enum MigrationCommand {
    #[command(hide = true)]
    Scan(ArchivedArgs),
}

#[derive(Debug, Subcommand)]
enum TaskCommand {
    /// Create a read-only directory inspection plan and explicitly grant its scope.
    CreateInspection {
        path: PathBuf,
        #[arg(long, default_value = "local-user")]
        requested_by: String,
    },
    /// List all durable task records.
    ///
    /// Connected mode lists what `GET /v1/tasks` returns: **summaries** with
    /// counts and no event bodies. Local mode prints whole records, because it
    /// reads them out of the store directly. The banner on stderr says which
    /// one you got.
    List,
    /// Show one task record.
    Show {
        task_id: String,
        /// How many of the most recent events to ask taskd for. Connected mode
        /// only: a local store read is unbounded because it is a library call,
        /// not an API response.
        ///
        /// Without it the daemon returns its own default window and the CLI
        /// reports how much history was left behind.
        ///
        /// Not a clap `requires = "connect"`: `--connect` is a global argument,
        /// and clap only satisfies `requires` when the required argument
        /// appears at the *same* level, so that would reject the natural
        /// `andromeda --connect <URL> task show <ID> --events <N>`. The local
        /// path refuses it instead.
        #[arg(long, value_name = "N")]
        events: Option<usize>,
    },
    /// Evaluate policy without executing any action.
    Evaluate {
        task_id: String,
        /// Isolation level to evaluate against. When omitted, each action is
        /// evaluated at its own declared-risk minimum isolation (the same
        /// per-action model used at task creation). When set, this overrides
        /// the isolation for *every* action, which is mainly useful for
        /// probing a whole plan under one level.
        #[arg(long, value_enum)]
        isolation: Option<CliIsolation>,
        #[arg(long)]
        confirm_external: bool,
    },
    /// Record one action's execution outcome, the evidence a task needs to
    /// reach `succeeded`.
    RecordOutcome {
        task_id: String,
        #[arg(long)]
        action_id: String,
        #[arg(long, value_enum, default_value = "succeeded")]
        status: CliOutcomeStatus,
        /// Human-readable evidence summary. Repeat for multiple items; a
        /// `Verifying -> Succeeded` transition requires at least one.
        #[arg(long = "evidence")]
        evidence: Vec<String>,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long, default_value = "local-user")]
        actor: String,
    },
    /// Apply a checked state transition.
    Transition {
        task_id: String,
        #[arg(long, value_enum)]
        to: CliTaskState,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long, default_value = "local-user")]
        actor: String,
        /// Assert that the final human confirmation for L3 external side
        /// effects was obtained. Required for `Ready -> Running` on any plan
        /// containing external side effects; without it the transition is
        /// rejected rather than silently treated as confirmed.
        #[arg(long)]
        confirm_external: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliOutcomeStatus {
    Succeeded,
    Failed,
    Skipped,
    RolledBack,
    Compensated,
}

impl From<CliOutcomeStatus> for OutcomeStatus {
    fn from(value: CliOutcomeStatus) -> Self {
        match value {
            CliOutcomeStatus::Succeeded => Self::Succeeded,
            CliOutcomeStatus::Failed => Self::Failed,
            CliOutcomeStatus::Skipped => Self::Skipped,
            CliOutcomeStatus::RolledBack => Self::RolledBack,
            CliOutcomeStatus::Compensated => Self::Compensated,
        }
    }
}

#[derive(Debug, Subcommand)]
enum HardwareCommand {
    #[command(hide = true)]
    Probe(ArchivedArgs),
    #[command(hide = true)]
    Diagnose(ArchivedArgs),
    #[command(hide = true)]
    Check(ArchivedArgs),
    #[command(hide = true)]
    Keygen(ArchivedArgs),
    #[command(hide = true)]
    Sign(ArchivedArgs),
}

#[derive(Debug, clap::Args)]
#[command(disable_help_flag = true)]
struct ArchivedArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    _arguments: Vec<std::ffi::OsString>,
}

fn archived(command: &str, output: Output) -> ! {
    placeholder(
        format!(
            "andromeda {command} was archived with the v0.1 desktop line; see the legacy/desktop branch."
        ),
        "archived",
        output,
    )
}

/// A v0.1 command with a v0.2 successor (T10 §4.6.10): says which.
fn replaced(command: &str, successor: &str, output: Output) -> ! {
    placeholder(
        format!("andromeda {command} was replaced by andromeda {successor}."),
        "replaced",
        output,
    )
}

/// A removed command's hidden placeholder: the message, exit 2.
fn placeholder(message: String, code: &str, output: Output) -> ! {
    if output.json {
        output.fail(&CliError {
            exit: 2,
            code: Some(code.to_owned()),
            message,
            causes: Vec::new(),
        });
    } else {
        eprintln!("{message}");
    }
    std::process::exit(2);
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliIsolation {
    None,
    Sandbox,
    MicroVm,
    Brokered,
}

impl From<CliIsolation> for IsolationLevel {
    fn from(value: CliIsolation) -> Self {
        match value {
            CliIsolation::None => Self::None,
            CliIsolation::Sandbox => Self::Sandbox,
            CliIsolation::MicroVm => Self::MicroVm,
            CliIsolation::Brokered => Self::Brokered,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTaskState {
    AwaitingApproval,
    Ready,
    Running,
    Verifying,
    Succeeded,
    Failed,
    Cancelling,
    Cancelled,
    Compensating,
    Compensated,
}

impl From<CliTaskState> for TaskState {
    fn from(value: CliTaskState) -> Self {
        match value {
            CliTaskState::AwaitingApproval => Self::AwaitingApproval,
            CliTaskState::Ready => Self::Ready,
            CliTaskState::Running => Self::Running,
            CliTaskState::Verifying => Self::Verifying,
            CliTaskState::Succeeded => Self::Succeeded,
            CliTaskState::Failed => Self::Failed,
            CliTaskState::Cancelling => Self::Cancelling,
            CliTaskState::Cancelled => Self::Cancelled,
            CliTaskState::Compensating => Self::Compensating,
            CliTaskState::Compensated => Self::Compensated,
        }
    }
}

/// Which set of tasks a `task` subcommand acts on, decided before anything is
/// opened or connected.
///
/// The default is andromedad itself, over its control socket (T10 §4.6.10,
/// T10-9). Architecture review #5 records what a default *local store* cost:
/// the CLI opened `.andromeda/state` under the working directory while the
/// installed daemon kept its records in its private state directory under a
/// `DynamicUser` at mode 0700, so `andromeda task list` on a real machine
/// printed an empty list that looked exactly like "there are no tasks". v0.1
/// therefore had no default. With the daemon as the default that silence
/// cannot happen: the tasks are the daemon's own, and the banner names the
/// socket and the principal it took the caller for.
#[derive(Debug, PartialEq, Eq)]
enum TaskTargetChoice {
    /// andromedad's control socket (`--socket`, `ANDROMEDA_SOCKET`).
    Socket,
    Local(PathBuf),
    Connected {
        url: String,
        token_file: Option<PathBuf>,
    },
}

/// Resolves the mode from the two flags, without touching the filesystem or the
/// network, so every arm is directly testable.
fn resolve_task_target(
    connect: Option<String>,
    state_dir: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
) -> Result<TaskTargetChoice, String> {
    match (connect, state_dir) {
        // Naming both is a contradiction, and there is no sane precedence to
        // pick: silently preferring one would reintroduce the very thing this
        // command refuses to do, which is decide for the caller which set of
        // tasks they meant. Either value may have come from the environment,
        // so the message says so rather than insisting the caller typed it.
        (Some(url), Some(state_dir)) => Err(format!(
            "--connect {url} and --state-dir {} name two different sets of tasks; pass exactly \
             one. Either value can also come from the environment, so check \
             ANDROMEDA_TASKD_URL and ANDROMEDA_STATE_DIR if you did not type both",
            state_dir.display()
        )),
        (Some(url), None) => Ok(TaskTargetChoice::Connected {
            url,
            token_file: auth_token_file,
        }),
        (None, Some(state_dir)) => {
            // Silently ignoring an input the caller went out of their way to
            // supply is how the two-store confusion started; say so instead.
            if let Some(path) = auth_token_file {
                return Err(format!(
                    "--auth-token-file {} only applies to --connect: a local store is opened \
                     directly and authenticates nobody. Drop it (or unset \
                     ANDROMEDA_AUTH_TOKEN_FILE), or pass --connect <URL> to talk to the daemon",
                    path.display()
                ));
            }
            Ok(TaskTargetChoice::Local(state_dir))
        }
        (None, None) => {
            if let Some(path) = auth_token_file {
                return Err(format!(
                    "--auth-token-file {} only applies to --connect: andromedad's socket knows \
                     the caller by its uid and takes no token. Drop it (or unset \
                     ANDROMEDA_AUTH_TOKEN_FILE), or pass --connect <URL> for the legacy TCP \
                     listener",
                    path.display()
                ));
            }
            Ok(TaskTargetChoice::Socket)
        }
    }
}

/// What the CLI acts on once the choice has been carried out.
enum TaskTarget {
    Socket(SocketTasks),
    Local {
        service: TaskService,
        state_dir: PathBuf,
    },
    Connected(taskd::Client),
}

/// andromedad's tasks over its control socket, as the principal `whoami`
/// named. Failures keep T10 §4.4's exit codes and explanations.
struct SocketTasks {
    context: cmd::Context,
    client: client::Client,
    principal: String,
}

impl TaskTarget {
    fn open(
        choice: TaskTargetChoice,
        context: &cmd::Context,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match choice {
            TaskTargetChoice::Socket => {
                let client = context.client();
                // Asked first so the banner can say who the caller was taken
                // for, and so an unreachable or refusing daemon is reported
                // before anything else.
                let whoami = context.request(&client, client::Method::Get, "/v2/whoami", None)?;
                let principal = output::sanitize_line(
                    whoami["principal"]
                        .as_str()
                        .unwrap_or("an unknown principal"),
                );
                Ok(Self::Socket(SocketTasks {
                    context: context.clone(),
                    client,
                    principal,
                }))
            }
            TaskTargetChoice::Local(state_dir) => {
                let store = FileTaskStore::open(&state_dir)?;
                // The store is reported by its absolute path, because the whole
                // failure being fixed here is a relative path resolving
                // somewhere the reader did not expect.
                let state_dir = std::fs::canonicalize(&state_dir).unwrap_or(state_dir);
                Ok(Self::Local {
                    // A local store has no daemon, no network, and no caller to
                    // authenticate: whoever runs this can already write the
                    // state directory. Requiring issuer signatures here would
                    // protect nothing the filesystem does not already decide,
                    // so the permissive posture is named rather than pretending
                    // to a guarantee it cannot make.
                    service: TaskService::new(
                        store,
                        PolicyEngine::default(),
                        CapabilityAdmission::unsigned_for_development(),
                    ),
                    state_dir,
                })
            }
            TaskTargetChoice::Connected { url, token_file } => {
                let endpoint = taskd::Endpoint::parse(&url)?;
                Ok(Self::Connected(taskd::Client::connect(
                    endpoint,
                    token_file.as_deref(),
                )?))
            }
        }
    }
}

/// The one line printed to stderr before every `task` subcommand's output.
///
/// stderr, not stdout, so `andromeda task list | jq` still sees only JSON. An
/// empty result is now always accompanied by the identity of the thing that was
/// empty.
fn target_banner(target: &TaskTarget) -> String {
    match target {
        TaskTarget::Socket(tasks) => format!(
            "reading andromedad at {} as {}",
            tasks.context.socket.display(),
            tasks.principal
        ),
        TaskTarget::Local { state_dir, .. } => format!(
            "reading the local task store at {} (in process; this is NOT andromedad's \
             store — drop --state-dir (and ANDROMEDA_STATE_DIR) for the daemon's tasks)",
            state_dir.display()
        ),
        TaskTarget::Connected(client) => format!(
            "reading andromedad at {} (token {})",
            client.endpoint().url(),
            client.token_path().display()
        ),
    }
}

/// Runs the CLI, reporting a failure as a *readable* message with the exit
/// code of T10 §4.4.
///
/// `fn main() -> Result<_, _>` prints the error's `Debug`, so a message built
/// from a `String` arrives wrapped in quotes with its newlines escaped. The
/// errors here exist to be read, so `main` prints `Display` and the `source()`
/// chain, or — with `--json` — one JSON line.
fn main() -> std::process::ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            // With `--json`, a usage error still ends with the JSON error
            // line (T10 §4.4 rule 3); help and version output stay as clap
            // prints them.
            if error.use_stderr() && std::env::args_os().any(|argument| argument == "--json") {
                let rendered = error.render().to_string();
                let first = rendered
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("usage error");
                Output {
                    json: true,
                    ..Output::default()
                }
                .fail(&CliError {
                    exit: 2,
                    code: Some("usage".to_owned()),
                    message: first.strip_prefix("error: ").unwrap_or(first).to_owned(),
                    causes: Vec::new(),
                });
                return std::process::ExitCode::from(2);
            }
            error.exit();
        }
    };
    let output = Output {
        json: cli.json,
        quiet: cli.quiet,
        // JSON output, its error lines included, is never localized (T10
        // §4.9): a script reads the same text whatever the locale.
        lang: if cli.json {
            Lang::En
        } else {
            Lang::select(cli.lang.as_deref(), |name| std::env::var(name).ok())
        },
    };
    match run(cli, output) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            output.fail(&error);
            std::process::ExitCode::from(error.exit)
        }
    }
}

fn run(cli: Cli, output: Output) -> Result<(), CliError> {
    let context = cmd::Context {
        output,
        socket: cli.socket.clone().unwrap_or_else(client::default_socket),
        yes: cli.yes,
    };
    match cli.command {
        Command::Gate { command } => gate::run(command, &context.socket),
        Command::LisaShim(args) => shim::main(args, context.socket),
        Command::Mcp { command } => mcp::run(&command, &context.socket),
        Command::Whoami => cmd::whoami(&context),
        Command::Version => cmd::version(&context),
        Command::Completions { shell } => cmd::completions::run(&Cli::command(), shell),
        Command::Setup(args) => cmd::setup::run(&context, &args),
        Command::Chat { command } => cmd::chat::run(&context, command.as_ref()),
        Command::Keys { command } => cmd::keys::run(&context, &command),
        Command::Gen { command } => cmd::generation::run(&context, &command),
        Command::Change { command } => cmd::change::run(&context, &command),
        Command::Session { command } => cmd::session::run(&context, &command),
        Command::Services { command } => cmd::control::services(&context, &command),
        Command::Stop { reason } => cmd::control::stop(&context, reason.as_deref()),
        Command::Approvals { command } => cmd::approvals::run(&context, &command),
        #[cfg(feature = "console")]
        Command::Console => console::run(&context),
        Command::Resume => cmd::control::resume(&context),
        Command::Audit { command } => cmd::audit::run(&context, &command),
        Command::Usage { by, since, session } => {
            cmd::usage::usage(&context, by, since.as_deref(), session.as_deref())
        }
        Command::Harness {
            command: HarnessCommand::Describe { component },
        } => cmd::usage::describe(&context, component.as_deref()),
        Command::Doctor(args) => cmd::doctor::run(&context, &args),
        Command::Rescue { command } => cmd::rescue::run(&context, command.as_ref()),
        Command::State { command } => cmd::state::run(&context, &command),
        Command::Exec(args) => cmd::exec::exec(&context, &args),
        Command::Task { command } => run_task(
            &context,
            cli.connect,
            cli.state_dir,
            cli.auth_token_file,
            command,
        )
        .map_err(|error| match error.downcast::<CliError>() {
            // Socket failures were explained where they happened.
            Ok(explained) => *explained,
            Err(other) => CliError::from_error(other.as_ref()),
        }),
        Command::Hardware { command } => handle_hardware(&command, output),
        Command::Migration {
            command: MigrationCommand::Scan(_),
        } => archived("migration scan", output),
    }
}

fn run_task(
    context: &cmd::Context,
    connect: Option<String>,
    state_dir: Option<PathBuf>,
    auth_token_file: Option<PathBuf>,
    command: TaskCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let quiet = context.output.quiet;
    // A contradiction in the flags is a usage error: exit 2 (T10 §4.4).
    let choice = resolve_task_target(connect, state_dir, auth_token_file).map_err(|message| {
        Box::new(CliError {
            exit: 2,
            code: Some("usage".to_owned()),
            message,
            causes: Vec::new(),
        }) as Box<dyn std::error::Error>
    })?;
    let target = TaskTarget::open(choice, context)?;
    if !quiet {
        eprintln!("andromeda task: {}", target_banner(&target));
    }
    match &target {
        TaskTarget::Socket(tasks) => handle_task_connected(tasks, command, quiet)?,
        TaskTarget::Local { service, .. } => handle_task(service, command)?,
        TaskTarget::Connected(client) => handle_task_connected(client, command, quiet)?,
    }
    Ok(())
}

/// What a `task` subcommand asks of andromedad, over its socket or over the
/// legacy TCP listener (`--connect`): the same paths and bodies either way.
trait TaskApi {
    fn get(&self, path: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>>;
    fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>>;
    fn post(
        &self,
        path: &str,
        body: &impl serde::Serialize,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>>
    where
        Self: Sized,
    {
        self.post_json(path, &serde_json::to_value(body)?)
    }
}

impl TaskApi for taskd::Client {
    fn get(&self, path: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(Self::get(self, path)?)
    }
    fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(Self::post(self, path, body)?)
    }
}

impl TaskApi for SocketTasks {
    fn get(&self, path: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(self
            .context
            .request(&self.client, client::Method::Get, path, None)?)
    }
    fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        Ok(self
            .context
            .request(&self.client, client::Method::Post, path, Some(body))?)
    }
}

fn handle_hardware(command: &HardwareCommand, output: Output) -> ! {
    match command {
        HardwareCommand::Probe(_) => replaced("hardware probe", "doctor --probe", output),
        HardwareCommand::Check(_) => archived("hardware check", output),
        HardwareCommand::Diagnose(_) => archived("hardware diagnose", output),
        HardwareCommand::Keygen(_) => archived("hardware keygen", output),
        HardwareCommand::Sign(_) => archived("hardware sign", output),
    }
}

fn handle_task(
    service: &TaskService,
    command: TaskCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        TaskCommand::CreateInspection { path, requested_by } => {
            let request = create_inspection_request(&path, &requested_by)?;
            print_json(&service.create(request)?)?;
        }
        TaskCommand::List => print_json(&service.list()?)?,
        TaskCommand::Show { task_id, events } => {
            // Refused rather than ignored: an `--events 5` that quietly
            // returned every event would tell the caller the opposite of the
            // truth about how much history they are looking at.
            if events.is_some() {
                return Err(
                    "--events applies to andromedad only (its socket, the default, or \
                            --connect): it asks the daemon for a window of its bounded event \
                            history, and a local store read returns the whole record, with no \
                            window to set"
                        .into(),
                );
            }
            print_json(&service.get(TaskId::from_str(&task_id)?)?)?;
        }
        TaskCommand::Evaluate {
            task_id,
            isolation,
            confirm_external,
        } => {
            let request = EvaluationRequest {
                isolation: isolation.map(Into::into),
                overrides: BTreeMap::new(),
                external_side_effect_confirmed: confirm_external,
                subject: None,
            };
            print_json(&service.evaluate(TaskId::from_str(&task_id)?, &request)?)?;
        }
        TaskCommand::RecordOutcome {
            task_id,
            action_id,
            status,
            evidence,
            expected_revision,
            actor,
        } => {
            print_json(&service.record_outcome(
                TaskId::from_str(&task_id)?,
                RecordOutcomeRequest {
                    outcome: operator_outcome(&action_id, status, evidence)?,
                    actor,
                    expected_revision,
                },
            )?)?;
        }
        TaskCommand::Transition {
            task_id,
            to,
            expected_revision,
            actor,
            confirm_external,
        } => {
            print_json(&service.transition(
                TaskId::from_str(&task_id)?,
                StateTransitionRequest {
                    to: to.into(),
                    actor,
                    expected_revision,
                    external_side_effect_confirmed: confirm_external,
                },
            )?)?;
        }
    }
    Ok(())
}

/// Runs one `task` subcommand against a running daemon.
///
/// Every arm posts or gets the same request types the local path builds, so the
/// two modes cannot drift into two different contracts: `taskd` deserializes
/// exactly these structs.
fn handle_task_connected(
    client: &impl TaskApi,
    command: TaskCommand,
    quiet: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        TaskCommand::CreateInspection { path, requested_by } => {
            let request = create_inspection_request(&path, &requested_by)?;
            print_json(&client.post("/v1/tasks", &request)?)?;
        }
        TaskCommand::List => {
            let listing = client.get("/v1/tasks")?;
            print_json(&listing)?;
            if !quiet {
                eprintln!(
                    "andromeda task: taskd lists summaries only — no plan and no events. Read one \
                     task with `task show <TASK_ID>` for its history."
                );
            }
        }
        TaskCommand::Show { task_id, events } => {
            let task_id = TaskId::from_str(&task_id)?;
            let path = match events {
                Some(events) => format!("/v1/tasks/{task_id}?events={events}"),
                None => format!("/v1/tasks/{task_id}"),
            };
            let record = client.get(&path)?;
            print_json(&record)?;
            if let Some(note) = truncation_note(&record)
                && !quiet
            {
                eprintln!("andromeda task: {note}");
            }
        }
        TaskCommand::Evaluate {
            task_id,
            isolation,
            confirm_external,
        } => {
            let task_id = TaskId::from_str(&task_id)?;
            let request = EvaluationRequest {
                isolation: isolation.map(Into::into),
                overrides: BTreeMap::new(),
                external_side_effect_confirmed: confirm_external,
                subject: None,
            };
            print_json(&client.post(&format!("/v1/tasks/{task_id}/evaluate"), &request)?)?;
        }
        TaskCommand::RecordOutcome {
            task_id,
            action_id,
            status,
            evidence,
            expected_revision,
            actor,
        } => {
            let task_id = TaskId::from_str(&task_id)?;
            let request = RecordOutcomeRequest {
                outcome: operator_outcome(&action_id, status, evidence)?,
                actor,
                expected_revision,
            };
            print_json(&client.post(&format!("/v1/tasks/{task_id}/outcomes"), &request)?)?;
        }
        TaskCommand::Transition {
            task_id,
            to,
            expected_revision,
            actor,
            confirm_external,
        } => {
            let task_id = TaskId::from_str(&task_id)?;
            let request = StateTransitionRequest {
                to: to.into(),
                actor,
                expected_revision,
                external_side_effect_confirmed: confirm_external,
            };
            print_json(&client.post(&format!("/v1/tasks/{task_id}/transition"), &request)?)?;
        }
    }
    Ok(())
}

/// Says how much event history a task read did *not* return.
///
/// `GET /v1/tasks/{id}` answers with a bounded window plus `event_count`, the
/// true total. Printing the record alone would let a reader take the window for
/// the whole history, which is the same class of mistake as taking an empty
/// local store for an empty system. Returns `None` when nothing was withheld.
fn truncation_note(record: &serde_json::Value) -> Option<String> {
    let total = record.get("event_count")?.as_u64()?;
    let shown = record.get("events")?.as_array()?.len() as u64;
    if shown >= total {
        return None;
    }
    let ceiling = taskd::MAX_EVENTS as u64;
    if total > ceiling {
        return Some(format!(
            "showing {shown} of {total} events; taskd bounds a task read at {ceiling}, so the \
             oldest {} are not reachable through the API at all",
            total - ceiling
        ));
    }
    Some(format!(
        "showing {shown} of {total} events; pass --events {total} for the rest (taskd's ceiling \
         is {ceiling})"
    ))
}

/// Builds the operator-asserted outcome both modes record.
fn operator_outcome(
    action_id: &str,
    status: CliOutcomeStatus,
    evidence: Vec<String>,
) -> Result<ActionOutcome, Box<dyn std::error::Error>> {
    let now = Utc::now();
    Ok(ActionOutcome {
        action_id: ActionId::from_str(action_id)?,
        status: status.into(),
        started_at: now,
        finished_at: now,
        evidence: evidence
            .into_iter()
            .map(|summary| Evidence {
                kind: "operator-assertion".into(),
                summary,
                attributes: BTreeMap::new(),
            })
            .collect(),
        error: None,
    })
}

fn create_inspection_request(
    path: &Path,
    requested_by: &str,
) -> Result<CreateTaskRequest, std::io::Error> {
    let path = path.canonicalize()?;
    let task_id = TaskId::new();
    let capability = Capability {
        id: CapabilityId::new(),
        resource: CapabilityResource::Files {
            root: path.clone(),
            access: FileAccess::Read,
        },
        issued_to: task_id.to_string(),
        issued_at: Utc::now(),
        expires_at: None,
        single_use: false,
        signature: None,
    };
    let plan = ActionPlan {
        schema_version: ActionPlan::CURRENT_SCHEMA_VERSION,
        task_id,
        intent: Intent::new(format!("Inspect {}", path.display()), requested_by),
        actions: vec![ActionSpec {
            id: ActionId::new(),
            name: "Inspect directory metadata".into(),
            kind: ActionKind::Inspect,
            target: path.display().to_string(),
            arguments: BTreeMap::new(),
            depends_on: Vec::new(),
            required_capabilities: vec![capability.id],
            risk: RiskLevel::L1Sandboxed,
            recovery: RecoverySemantics::None,
        }],
    };
    Ok(CreateTaskRequest {
        plan,
        capabilities: vec![capability],
        actor: requested_by.into(),
    })
}

/// Prints JSON on stdout; a closed stdout is an error (exit 1), not a panic.
fn print_json(value: &impl serde::Serialize) -> Result<(), serde_json::Error> {
    use std::io::Write as _;
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(serde_json::Error::io)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The two mode variables clap reads from the real process environment. A
    /// developer who exports one of them would otherwise see the parse-level
    /// tests below fail for a reason that has nothing to do with the code.
    fn mode_env_is_clean() -> bool {
        ["ANDROMEDA_TASKD_URL", "ANDROMEDA_STATE_DIR"]
            .iter()
            .all(|name| std::env::var_os(name).is_none())
    }

    /// T10 §4.6.10: with neither flag, the daemon's own tasks over its
    /// socket. A token file means nothing there, so it is refused rather
    /// than ignored.
    #[test]
    fn neither_mode_means_the_daemons_socket() {
        assert_eq!(
            resolve_task_target(None, None, None),
            Ok(TaskTargetChoice::Socket)
        );
        let error = resolve_task_target(None, None, Some(PathBuf::from("/run/token")))
            .expect_err("the socket takes no token");
        assert!(error.contains("--auth-token-file /run/token"), "{error}");
        assert!(error.contains("--connect"), "{error}");
    }

    #[test]
    fn each_mode_resolves_to_itself() {
        assert_eq!(
            resolve_task_target(None, Some(PathBuf::from("/tmp/store")), None),
            Ok(TaskTargetChoice::Local(PathBuf::from("/tmp/store")))
        );
        assert_eq!(
            resolve_task_target(Some("http://127.0.0.1:7777".to_owned()), None, None),
            Ok(TaskTargetChoice::Connected {
                url: "http://127.0.0.1:7777".to_owned(),
                token_file: None,
            })
        );
        assert_eq!(
            resolve_task_target(
                Some("http://127.0.0.1:7777".to_owned()),
                None,
                Some(PathBuf::from("/run/andromeda-taskd/token")),
            ),
            Ok(TaskTargetChoice::Connected {
                url: "http://127.0.0.1:7777".to_owned(),
                token_file: Some(PathBuf::from("/run/andromeda-taskd/token")),
            })
        );
    }

    /// A token file cannot authenticate a local store, so supplying one is a
    /// misunderstanding worth reporting rather than dropping.
    #[test]
    fn a_token_file_without_connect_is_refused_rather_than_ignored() {
        let error = resolve_task_target(
            None,
            Some(PathBuf::from("/tmp/store")),
            Some(PathBuf::from("/run/andromeda-taskd/token")),
        )
        .expect_err("a token means nothing to a local store");
        assert!(error.contains("--auth-token-file"), "{error}");
        assert!(error.contains("--connect"), "{error}");
    }

    /// Naming both stores is refused with neither one silently winning, and the
    /// message points at the environment, which is where the value the caller
    /// did not type comes from.
    #[test]
    fn naming_both_stores_is_refused_without_a_silent_precedence() {
        let error = resolve_task_target(
            Some("http://127.0.0.1:7777".to_owned()),
            Some(PathBuf::from(".andromeda/state")),
            None,
        )
        .expect_err("two different sets of tasks cannot both be the target");
        for expected in [
            "--connect http://127.0.0.1:7777",
            "--state-dir .andromeda/state",
            "ANDROMEDA_TASKD_URL",
            "ANDROMEDA_STATE_DIR",
        ] {
            assert!(error.contains(expected), "{expected} missing from: {error}");
        }
    }

    /// `--events` describes a bound the API applies; a local store read has no
    /// such bound, so the local path refuses it instead of quietly returning
    /// every event under a flag that asked for five.
    #[test]
    fn events_is_refused_by_the_local_path() {
        let temp = tempfile::TempDir::new().expect("state dir");
        let service = TaskService::new(
            FileTaskStore::open(temp.path()).expect("store"),
            PolicyEngine::default(),
            CapabilityAdmission::unsigned_for_development(),
        );
        let error = handle_task(
            &service,
            TaskCommand::Show {
                task_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                events: Some(5),
            },
        )
        .expect_err("--events must not be silently dropped");
        let message = error.to_string();
        assert!(
            message.contains("--events applies to andromedad only"),
            "{message}"
        );

        // The same command without it reaches the store, which is the real
        // proof that the refusal is about the flag and nothing else.
        let error = handle_task(
            &service,
            TaskCommand::Show {
                task_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                events: None,
            },
        )
        .expect_err("the task does not exist");
        assert!(!error.to_string().contains("--events"), "{error}");
    }

    /// Both orderings of the global mode flags parse, so the documented
    /// `andromeda --connect <URL> task ...` form keeps working alongside
    /// `andromeda task ... --connect <URL>`.
    #[test]
    fn the_mode_flags_are_accepted_at_either_level() {
        if !mode_env_is_clean() {
            return;
        }
        for arguments in [
            vec![
                "andromeda",
                "--connect",
                "http://127.0.0.1:7777",
                "task",
                "show",
                "11111111-1111-4111-8111-111111111111",
                "--events",
                "100",
            ],
            vec![
                "andromeda",
                "task",
                "show",
                "11111111-1111-4111-8111-111111111111",
                "--events",
                "100",
                "--connect",
                "http://127.0.0.1:7777",
            ],
        ] {
            let cli = Cli::try_parse_from(&arguments)
                .unwrap_or_else(|error| panic!("{arguments:?}: {error}"));
            assert_eq!(cli.connect.as_deref(), Some("http://127.0.0.1:7777"));
        }
    }

    /// Whichever mode runs, the banner names the exact thing that was read, so
    /// an empty answer can never be mistaken for "there are no tasks".
    #[test]
    fn the_banner_names_the_store_or_the_endpoint() {
        let context = cmd::Context {
            output: Output::default(),
            socket: PathBuf::from("/nonexistent/andromedad.sock"),
            yes: false,
        };
        let local = TaskTarget::open(
            TaskTargetChoice::Local(
                std::env::temp_dir().join(format!("andromeda-cli-banner-{}", std::process::id())),
            ),
            &context,
        )
        .expect("open local store");
        let banner = target_banner(&local);
        assert!(banner.contains("local task store"), "{banner}");
        assert!(banner.contains("andromeda-cli-banner"), "{banner}");
        assert!(
            banner.contains("NOT andromedad's store"),
            "the local banner must deny being the daemon's store: {banner}"
        );
        if let TaskTarget::Local { state_dir, .. } = &local {
            let _ = std::fs::remove_dir_all(state_dir);
        }
    }

    /// A bounded task read must announce what it did not return.
    #[test]
    fn a_bounded_read_reports_the_history_it_did_not_return() {
        let full = json!({"event_count": 3, "events": [1, 2, 3]});
        assert_eq!(truncation_note(&full), None, "nothing was withheld");

        let bounded = json!({"event_count": 137, "events": [1, 2]});
        let note = truncation_note(&bounded).expect("truncation must be reported");
        assert!(note.contains("showing 2 of 137 events"), "{note}");
        assert!(note.contains("--events 137"), "{note}");

        // Beyond the daemon's ceiling, telling the caller to ask for more would
        // be a lie: the API clamps and those events are unreachable.
        let beyond = json!({"event_count": 4000, "events": [1]});
        let note = truncation_note(&beyond).expect("truncation must be reported");
        assert!(note.contains("3000 are not reachable"), "{note}");
        assert!(!note.contains("--events 4000"), "{note}");

        // A local record carries no `event_count`, so there is nothing to say.
        assert_eq!(truncation_note(&json!({"events": [1, 2]})), None);
    }
}
