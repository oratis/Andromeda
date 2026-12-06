//! `andromeda keys add|list|rm|test` (T10 §4.6.1, F01 §3.5, T10-5).
//!
//! - **A key never reaches an argument, a log, the screen or a core dump**:
//!   typed with echo off (and the terminal restored on SIGINT, SIGTERM or
//!   SIGHUP), or read from stdin or from a file only its owner can read;
//!   read straight from the descriptor into buffers that are wiped when
//!   dropped, in a process that cannot dump core, and sent as those bytes.
//!   No error repeats an argument that could be a key: a key given in any
//!   argument position is refused without being shown. The checks of a bad
//!   key name the byte's position, never the byte. A provider is shown only
//!   once andromedad lists it or it is a shipped one, and a key name only
//!   once andromedad knows it (stored, or the one a provider references): a
//!   short lowercase key passes for either (#235 re-review).
//! - **Names are checked before they reach a path**: a provider id and a
//!   key name are parsed as `ProviderId` and `SecretName` first, so
//!   `keys rm ../health` sends nothing. A provider andromedad cannot
//!   confirm (it does not list providers yet) must be a shipped one, or the
//!   name must be given with `--name`: an unverified argument never becomes
//!   a secret's name.
//! - **Replacing or deleting asks first** on a terminal; without one it
//!   takes the global `--yes` (exit 6 otherwise).
//! - **Probing**: `keys add` probes the provider after storing the key
//!   (`--no-probe` skips it); a failed probe keeps the key and exits 8. A
//!   key stored under a name the provider does not reference is not probed
//!   (the probe would test the other key). An andromedad that does not
//!   serve the providers list or the probe yet (404) is noted, not treated
//!   as a failure.
//! - **Testing** (`keys test`): probes the provider given, or every
//!   provider whose key is stored, each with the model its routes use
//!   (chat first). A failed probe, or a routed model the provider does not
//!   list (T08's `model.route` would fail it too), exits 8.

use std::io::{IsTerminal as _, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use andromeda_core::{ProviderId, SecretName};
use chrono::{DateTime, Utc};
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::Context;
use crate::client::{Client, ClientError, Method};
use crate::failure::{CliError, exit};
use crate::messages::{Code, KeysMsg, Msg};
use crate::output::{Output, sanitize_line};

/// Longest key (F01 §3.2's local check), and how much is read to tell.
const MAX_KEY_BYTES: usize = 8192;
const READ_LIMIT: usize = MAX_KEY_BYTES + 3;
/// The shipped provider registry: the ids `keys add` accepts when
/// andromedad does not list providers yet.
const SHIPPED_PROVIDERS: &str = include_str!("../../../andromeda-gateway/builtin/providers.toml");

#[derive(Debug, clap::Subcommand)]
pub(crate) enum KeysCommand {
    /// Store a provider's API key: typed without echo, or read with --stdin
    /// or --from-file. Never pass the key as an argument.
    Add(AddArgs),
    /// List the stored keys: names, providers, when set, last probe. Key
    /// values are never shown.
    List,
    /// Delete a stored key (asks first; --yes does not).
    Rm(RmArgs),
    /// Probe a provider with its stored key, or every provider that has one.
    Test(TestArgs),
}

#[derive(Debug, clap::Args)]
pub(crate) struct AddArgs {
    /// The provider, for example `anthropic`.
    provider: String,
    /// Store the key under this name instead of the one the provider
    /// references.
    #[arg(long, value_name = "SECRET_NAME")]
    name: Option<String>,
    /// Read the key from stdin when it is not a terminal (one trailing
    /// newline is removed).
    #[arg(long, conflicts_with = "from_file")]
    stdin: bool,
    /// Read the key from a file that only its owner can read.
    #[arg(long, value_name = "PATH")]
    from_file: Option<PathBuf>,
    /// Do not probe the provider after storing the key.
    #[arg(long)]
    no_probe: bool,
    /// A key typed as an argument: refused, never repeated (F01 §3.5).
    #[arg(hide = true, num_args = 0.., allow_hyphen_values = true, trailing_var_arg = true)]
    stray: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct TestArgs {
    /// The provider to probe; every provider with a stored key when
    /// omitted.
    provider: Option<String>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct RmArgs {
    /// The key's name, as `andromeda keys list` shows it.
    name: String,
}

/// Runs `command`.
///
/// # Errors
/// The command's [`CliError`], with T10 §4.4's exit code.
pub(crate) fn run(context: &Context, command: &KeysCommand) -> Result<(), CliError> {
    match command {
        KeysCommand::Add(args) => add(context, args),
        KeysCommand::List => list(context),
        KeysCommand::Rm(args) => remove(context, args),
        KeysCommand::Test(args) => test(context, args),
    }
}

fn failed(output: Output, exit: u8, message: &KeysMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Keys(message.clone())),
        causes: Vec::new(),
    }
}

fn note(output: Output, message: KeysMsg) {
    output.note(&Msg::Keys(message));
}

/// The secret name `name`, or exit 2 before anything is sent. The message
/// does not repeat `name`: it could be a key in the wrong place.
fn secret_name(output: Output, name: &str) -> Result<SecretName, CliError> {
    SecretName::new(name).map_err(|_| failed(output, exit::USAGE, &KeysMsg::BadName))
}

/// T10 §4.6.1's default: the provider id with `-` as `_`, then `_api_key`.
fn default_name(provider: &ProviderId) -> String {
    format!("{}_api_key", provider.as_str().replace('-', "_"))
}

/// The ids of the shipped registry.
fn shipped_ids() -> Vec<String> {
    let parsed: toml::Table = toml::from_str(SHIPPED_PROVIDERS).unwrap_or_default();
    parsed
        .get("provider")
        .and_then(toml::Value::as_array)
        .map(|providers| {
            providers
                .iter()
                .filter_map(|provider| provider.get("id")?.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `provider` is in the shipped registry: an id that is not a key.
fn shipped(provider: &ProviderId) -> bool {
    shipped_ids().iter().any(|id| id == provider.as_str())
}

/// Whether andromedad answered that it does not serve this request yet.
fn unserved(error: &ClientError) -> bool {
    error.status() == Some(404)
}

/// `GET /v2/models/providers`'s list, or `None` when andromedad does not
/// serve it yet.
fn providers(context: &Context, client: &Client) -> Result<Option<Vec<Value>>, CliError> {
    match client.send(Method::Get, "/v2/models/providers", None) {
        Ok(answer) => Ok(Some(
            answer["providers"].as_array().cloned().unwrap_or_default(),
        )),
        Err(error) if unserved(&error) => Ok(None),
        Err(error) => Err(CliError::from_client(&error, client, context.output)),
    }
}

/// `GET /v2/secrets`: its backend and the stored keys.
fn secrets(context: &Context, client: &Client) -> Result<(Option<String>, Vec<Value>), CliError> {
    let answer = context.request(client, Method::Get, "/v2/secrets", None)?;
    Ok((
        answer["backend"].as_str().map(str::to_owned),
        answer["secrets"].as_array().cloned().unwrap_or_default(),
    ))
}

fn find<'a>(secrets: &'a [Value], name: &str) -> Option<&'a Value> {
    secrets.iter().find(|secret| secret["name"] == name)
}

fn names(values: &Value) -> Vec<String> {
    values
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(sanitize_line)
                .collect()
        })
        .unwrap_or_default()
}

/// `2026-12-03T15:02:11Z` as `2026-12-03 15:02 UTC`.
fn when(value: &Value) -> Option<String> {
    let at: DateTime<Utc> = value.as_str()?.parse().ok()?;
    Some(at.format("%Y-%m-%d %H:%M UTC").to_string())
}

/// Reads from fd 0 into a wiped buffer, never through std's stdin buffer:
/// up to `limit` bytes, or (with `line`) up to and including a newline.
fn read_stdin(limit: usize, line: bool) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let stdin = std::io::stdin();
    // Reserved up front: growing would leave copies behind.
    let mut out = Zeroizing::new(Vec::with_capacity(limit + 1));
    let mut chunk = Zeroizing::new([0_u8; 512]);
    while out.len() < limit {
        let room = (limit - out.len()).min(chunk.len());
        let read = match rustix::io::read(stdin.as_fd(), &mut chunk[..room]) {
            Ok(read) => read,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        if read == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..read]);
        if line && chunk[..read].contains(&b'\n') {
            break;
        }
    }
    Ok(out)
}

/// Writes a prompt on stderr (even with `--quiet`) and reads one answer
/// line from the terminal: `y` or `yes`, in any case, is yes.
fn confirm(output: Output, prompt: &KeysMsg) -> Result<bool, CliError> {
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::Keys(prompt.clone())).as_bytes());
    let _ = stderr.flush();
    let line = read_stdin(64, true)
        .map_err(|error| CliError::runtime(format!("cannot read the answer: {error}")))?;
    let answer = String::from_utf8_lossy(&line);
    let answer = answer.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

/// F01 §3.2's local check: 1 to 8192 bytes, each in `0x21..=0x7E`. The
/// failure names a position, never a byte.
fn check_key(bytes: &[u8]) -> Result<(), KeysMsg> {
    if bytes.is_empty() {
        return Err(KeysMsg::Empty);
    }
    if bytes.len() > MAX_KEY_BYTES {
        return Err(KeysMsg::TooLong);
    }
    if let Some(index) = bytes.iter().position(|byte| !(0x21..=0x7e).contains(byte)) {
        return Err(KeysMsg::BadByte {
            position: index + 1,
        });
    }
    Ok(())
}

/// The length without one trailing newline (`\n`, or `\r\n`).
fn chomped(bytes: &[u8]) -> usize {
    match bytes {
        [rest @ .., b'\r', b'\n'] | [rest @ .., b'\n'] => rest.len(),
        _ => bytes.len(),
    }
}

/// `--from-file`: a regular file its group and others cannot read, checked
/// on the open file so it cannot be swapped in between; opened without
/// blocking, so a FIFO is refused rather than waited on. The error never
/// repeats the path: it could be a key in the wrong place.
fn read_file(output: Output, path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let unreadable = |error: std::io::Error| {
        failed(
            output,
            exit::RUNTIME,
            &KeysMsg::FileUnreadable {
                error: sanitize_line(&error.to_string()),
            },
        )
    };
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(unreadable(std::io::Error::other("not a regular file")));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(failed(output, exit::USAGE, &KeysMsg::FileExposed));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(READ_LIMIT + 1));
    (&mut file)
        .take(READ_LIMIT as u64)
        .read_to_end(&mut out)
        .map_err(unreadable)?;
    Ok(out)
}

/// The terminal settings to put back if a signal ends the process while
/// echo is off.
static SAVED: Mutex<Option<Termios>> = Mutex::new(None);

fn saved() -> std::sync::MutexGuard<'static, Option<Termios>> {
    SAVED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Turns echo back on when dropped.
struct EchoOff;

impl EchoOff {
    fn new() -> std::io::Result<Self> {
        let stdin = std::io::stdin();
        let original = tcgetattr(stdin.as_fd())?;
        let mut quiet = original.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        // The newline the user types still shows, so the next line starts
        // on its own.
        quiet.local_modes.insert(LocalModes::ECHONL);
        *saved() = Some(original);
        tcsetattr(stdin.as_fd(), OptionalActions::Now, &quiet)?;
        Ok(Self)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Some(original) = saved().take() {
            let _ = tcsetattr(std::io::stdin().as_fd(), OptionalActions::Now, &original);
        }
    }
}

/// From here on, SIGINT, SIGTERM and SIGHUP restore the terminal (if echo
/// is off) before the process exits with 128 + n: Ctrl-C at the prompt
/// must not leave a shell that echoes nothing.
fn restore_on_signals() -> Result<(), CliError> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let mut signals = signal_hook::iterator::Signals::new([SIGINT, SIGTERM, SIGHUP])
        .map_err(|error| CliError::runtime(format!("cannot handle signals: {error}")))?;
    std::thread::Builder::new()
        .name("keys-signals".to_owned())
        .spawn(move || {
            if let Some(signal) = signals.forever().next() {
                if let Some(original) = saved().take() {
                    let _ = tcsetattr(std::io::stdin().as_fd(), OptionalActions::Now, &original);
                    let _ = std::io::stderr().write_all(b"\n");
                }
                std::process::exit(128 + signal);
            }
        })
        .map_err(|error| CliError::runtime(format!("cannot handle signals: {error}")))?;
    Ok(())
}

/// Asks for the key on the terminal, echo off, until it passes the local
/// check; end of input cancels.
fn read_typed(output: Output, provider: Option<&str>) -> Result<Zeroizing<Vec<u8>>, CliError> {
    restore_on_signals()?;
    let terminal = |error: std::io::Error| {
        CliError::runtime(format!("cannot read the key from the terminal: {error}"))
    };
    loop {
        let mut line = {
            // Echo goes off before the prompt shows: nothing typed after
            // the prompt can be echoed.
            let _echo_off = EchoOff::new().map_err(terminal)?;
            let mut stderr = std::io::stderr();
            let prompt = output.render(&Msg::Keys(KeysMsg::Prompt {
                provider: provider.map(str::to_owned),
            }));
            let _ = stderr.write_all(prompt.as_bytes());
            let _ = stderr.flush();
            read_stdin(READ_LIMIT, true).map_err(terminal)?
        };
        if line.is_empty() {
            return Err(failed(output, exit::RUNTIME, &KeysMsg::Cancelled));
        }
        if !line.ends_with(b"\n") && line.len() >= READ_LIMIT {
            // The rest of an over-long line must not pass for a new key.
            let _echo_off = EchoOff::new().map_err(terminal)?;
            while !read_stdin(4096, true).map_err(terminal)?.ends_with(b"\n") {}
            note(output, KeysMsg::TooLong);
            continue;
        }
        let length = chomped(&line);
        line.truncate(length);
        match check_key(&line) {
            Ok(()) => return Ok(line),
            Err(problem) => note(output, problem),
        }
    }
}

/// The key and its `source` (T05 §4.3: `tty`, `stdin` or `file`).
fn read_key(
    output: Output,
    args: &AddArgs,
    provider: Option<&str>,
) -> Result<(Zeroizing<Vec<u8>>, &'static str), CliError> {
    let (mut bytes, source) = if let Some(path) = &args.from_file {
        (read_file(output, path)?, "file")
    } else if args.stdin {
        let bytes = read_stdin(READ_LIMIT, false)
            .map_err(|error| CliError::runtime(format!("cannot read stdin: {error}")))?;
        (bytes, "stdin")
    } else if std::io::stdin().is_terminal() {
        return Ok((read_typed(output, provider)?, "tty"));
    } else {
        return Err(failed(output, exit::USAGE, &KeysMsg::NeedsInput));
    };
    let length = chomped(&bytes);
    bytes.truncate(length);
    check_key(&bytes).map_err(|problem| failed(output, exit::USAGE, &problem))?;
    Ok((bytes, source))
}

/// `{"value":…,"source":…}` as bytes in a wiped buffer. The key holds only
/// `0x21..=0x7E` (checked), so `"` and `\` are all there is to escape.
fn put_body(key: &[u8], source: &str) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(Vec::with_capacity(2 * key.len() + 48));
    body.extend_from_slice(b"{\"value\":\"");
    for &byte in key {
        if byte == b'"' || byte == b'\\' {
            body.push(b'\\');
        }
        body.push(byte);
    }
    body.extend_from_slice(b"\",\"source\":\"");
    body.extend_from_slice(source.as_bytes());
    body.extend_from_slice(b"\"}");
    body
}

/// No core file can hold the key: the process is not dumpable (Linux) and
/// its core size limit is 0.
fn no_core_dumps() {
    let _ = rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    );
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
}

/// The provider's entry in `GET /v2/models/providers`, or `None` when
/// andromedad does not list providers yet: then the provider must be a
/// shipped one, or the name must be given (`--name`), so an unverified
/// argument (perhaps a key) never becomes a secret's name. Exit 7 for a
/// provider the list does not have (F01 §3.5). No message repeats the
/// argument.
fn registered(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
    named: bool,
) -> Result<Option<Value>, CliError> {
    let output = context.output;
    let Some(list) = providers(context, client)? else {
        let shipped = shipped(provider);
        if !named && !shipped {
            return Err(failed(output, exit::USAGE, &KeysMsg::ProviderUnverified));
        }
        note(
            output,
            KeysMsg::ProvidersUnchecked {
                provider: shipped.then(|| provider.to_string()),
            },
        );
        return Ok(None);
    };
    if let Some(entry) = list.iter().find(|entry| entry["id"] == provider.as_str()) {
        return Ok(Some(entry.clone()));
    }
    Err(failed(
        output,
        exit::NOT_FOUND,
        &KeysMsg::ProviderNotRegistered {
            registered: list
                .iter()
                .filter_map(|entry| entry["id"].as_str())
                .map(sanitize_line)
                .collect(),
        },
    ))
}

/// The name to store under: `--name`, else the one the provider
/// references, else T10's default; and whether the probe would test this
/// key (the provider references it). Notes a `--name` the provider does
/// not use, and a provider that is not enabled.
fn target_name(
    output: Output,
    args: &AddArgs,
    provider: &ProviderId,
    entry: Option<&Value>,
) -> Result<(SecretName, bool), CliError> {
    let referenced = entry
        .and_then(|entry| entry["secret"].as_str())
        .and_then(|name| SecretName::new(name).ok());
    let name = match (&args.name, &referenced) {
        (Some(name), _) => secret_name(output, name)?,
        (None, Some(referenced)) => referenced.clone(),
        (None, None) => secret_name(output, &default_name(provider))?,
    };
    let probes_this = match (&args.name, &referenced) {
        (None, _) => true,
        (Some(_), Some(referenced)) => *referenced == name,
        // The provider's own name is unknown: the probe may test another.
        (Some(_), None) => false,
    };
    if let (Some(referenced), Some(_)) = (&referenced, &args.name)
        && *referenced != name
    {
        note(
            output,
            KeysMsg::NameNotReferenced {
                provider: provider.to_string(),
                referenced: referenced.to_string(),
            },
        );
    }
    if entry.is_some_and(|entry| entry["enabled"] == false) {
        note(
            output,
            KeysMsg::ProviderDisabled {
                provider: provider.to_string(),
            },
        );
    }
    Ok((name, probes_this))
}

/// Before any key is read: the host app owns the keys on its platform
/// (`backend = "host"`, exit 4), and replacing a stored key asks on a
/// terminal or takes `--yes` without one (F01 §3.5, exit 6). Returns
/// whether a key of that name is stored already.
fn may_store(
    context: &Context,
    client: &Client,
    args: &AddArgs,
    name: &SecretName,
) -> Result<bool, CliError> {
    let output = context.output;
    let (backend, secrets) = secrets(context, client)?;
    if backend.as_deref() == Some("host") {
        return Err(CliError {
            exit: exit::PRINCIPAL,
            code: Some("host_managed".to_owned()),
            message: output.render(&Msg::Code {
                code: Code::HostManaged,
            }),
            causes: Vec::new(),
        });
    }
    let Some(existing) = find(&secrets, name.as_str()) else {
        return Ok(false);
    };
    if context.yes {
        return Ok(true);
    }
    let interactive = !args.stdin && args.from_file.is_none() && std::io::stdin().is_terminal();
    if !interactive {
        return Err(failed(
            output,
            exit::CONFLICT,
            &KeysMsg::ExistsNeedsYes {
                name: name.to_string(),
            },
        ));
    }
    let prompt = KeysMsg::ReplacePrompt {
        name: name.to_string(),
        set_at: when(&existing["updated_at"]),
    };
    if confirm(output, &prompt)? {
        Ok(true)
    } else {
        Err(failed(output, exit::RUNTIME, &KeysMsg::Cancelled))
    }
}

/// `andromeda keys add`.
fn add(context: &Context, args: &AddArgs) -> Result<(), CliError> {
    let output = context.output;
    no_core_dumps();
    if !args.stray.is_empty() {
        return Err(failed(output, exit::USAGE, &KeysMsg::OnCommandLine));
    }
    // Typed into --stdin on a terminal, the key would show.
    if args.stdin && std::io::stdin().is_terminal() {
        return Err(failed(output, exit::USAGE, &KeysMsg::StdinIsTerminal));
    }
    let provider = ProviderId::new(args.provider.as_str())
        .map_err(|_| failed(output, exit::USAGE, &KeysMsg::BadProvider))?;
    if let Some(name) = &args.name {
        secret_name(output, name)?;
    }
    let client = context.client();
    let entry = registered(context, &client, &provider, args.name.is_some())?;
    let (name, probes_this) = target_name(output, args, &provider, entry.as_ref())?;
    let existed = may_store(context, &client, args, &name)?;
    // Shown only when confirmed: listed by andromedad or shipped.
    let confirmed = (entry.is_some() || shipped(&provider)).then(|| provider.to_string());
    let display = entry
        .as_ref()
        .and_then(|entry| entry["display_name"].as_str())
        .map(sanitize_line)
        .or_else(|| confirmed.clone());
    // A --name andromedad did not know before (not stored, not the one the
    // provider references) is not shown either.
    let referenced = entry
        .as_ref()
        .is_some_and(|entry| entry["secret"] == name.as_str());
    let shown_name = (args.name.is_none() || existed || referenced).then(|| name.to_string());
    let stored = {
        let (key, source) = read_key(output, args, display.as_deref())?;
        let body = put_body(&key, source);
        drop(key);
        context.request_bytes(&client, Method::Put, &format!("/v2/secrets/{name}"), &body)?
    };
    if args.from_file.is_some() {
        note(output, KeysMsg::DeleteFile);
    }
    if !output.json {
        output.line(&Msg::Keys(KeysMsg::Stored {
            name: shown_name,
            created: stored["created"] != false,
        }))?;
    }
    let probe = if args.no_probe {
        None
    } else if probes_this {
        probe(context, &client, &provider)?
    } else {
        note(
            output,
            KeysMsg::ProbeSkipped {
                provider: confirmed.clone(),
            },
        );
        None
    };
    if output.json {
        Output::data(&json!({"stored": stored, "probe": probe}))?;
    }
    match probe {
        Some(result) if result["ok"] != true => Err(failed(
            output,
            exit::CHECK_FAILED,
            &probe_failure(&provider, &result),
        )),
        Some(result) if !output.json => output.line(&Msg::Keys(KeysMsg::ProbePassed {
            provider: provider.to_string(),
            status: status_of(&result),
            latency_ms: result["latency_ms"].as_u64(),
        })),
        _ => Ok(()),
    }
}

fn status_of(result: &Value) -> Option<u16> {
    result["http_status"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok())
}

fn probe_failure(provider: &ProviderId, result: &Value) -> KeysMsg {
    KeysMsg::ProbeFailed {
        provider: provider.to_string(),
        kind: sanitize_line(result["error"]["kind"].as_str().unwrap_or("unknown")),
        status: status_of(result),
        message: sanitize_line(result["error"]["message"].as_str().unwrap_or("")),
    }
}

/// `POST /v2/models/probe` (T05 §4.11.3): its result, or `None` (noted)
/// when andromedad does not probe yet.
fn probe(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
) -> Result<Option<Value>, CliError> {
    match client.send(
        Method::Post,
        "/v2/models/probe",
        Some(&json!({"provider": provider})),
    ) {
        Ok(result) => Ok(Some(result)),
        Err(error) if unserved(&error) => {
            note(
                context.output,
                KeysMsg::ProbeUnavailable {
                    provider: provider.to_string(),
                },
            );
            Ok(None)
        }
        Err(error) => Err(CliError::from_client(&error, client, context.output)),
    }
}

/// Display width: East Asian wide characters take two columns.
fn width(text: &str) -> usize {
    text.chars()
        .map(|c| {
            let code = u32::from(c);
            let wide = matches!(code,
                0x1100..=0x115f | 0x2e80..=0xa4cf | 0xac00..=0xd7a3 | 0xf900..=0xfaff
                | 0xfe30..=0xfe4f | 0xff00..=0xff60 | 0xffe0..=0xffe6);
            if wide { 2 } else { 1 }
        })
        .sum()
}

/// Lines of `rows` with each column padded to its widest cell.
fn table(rows: &[Vec<String>]) -> Vec<String> {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|column| {
            rows.iter()
                .filter_map(|row| row.get(column))
                .map(|cell| width(cell))
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (column, cell) in row.iter().enumerate() {
                line.push_str(cell);
                if column + 1 < row.len() {
                    line.push_str(&" ".repeat(widths[column] - width(cell) + 3));
                }
            }
            line
        })
        .collect()
}

/// `andromeda keys list`.
fn list(context: &Context) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    if output.json {
        let body = context.request_raw(&client, Method::Get, "/v2/secrets", None)?;
        return Output::raw(&body);
    }
    let (_, secrets) = secrets(context, &client)?;
    let cell = |message: KeysMsg| output.render(&Msg::Keys(message));
    let mut rows = vec![
        cell(KeysMsg::Header)
            .split('\t')
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    for secret in &secrets {
        let providers = names(&secret["providers"]);
        let probe = &secret["last_probe"];
        let state = if providers.is_empty() {
            cell(KeysMsg::CellUnreferenced)
        } else if probe.is_null() {
            cell(KeysMsg::CellNotProbed)
        } else if probe["ok"] == true {
            cell(KeysMsg::CellPassed)
        } else {
            cell(KeysMsg::CellFailed {
                status: status_of(probe),
                kind: sanitize_line(probe["error"]["kind"].as_str().unwrap_or("unknown")),
            })
        };
        rows.push(vec![
            sanitize_line(secret["name"].as_str().unwrap_or("?")),
            if providers.is_empty() {
                "—".to_owned()
            } else {
                providers.join(",")
            },
            when(&secret["updated_at"]).unwrap_or_else(|| "—".to_owned()),
            state,
        ]);
    }
    let mut text = table(&rows).join("\n");
    text.push('\n');
    text.push_str(&cell(KeysMsg::Footer {
        count: secrets.len(),
    }));
    // Every cell from the daemon is sanitized above.
    Output::raw(text.as_bytes())
}

/// `andromeda keys rm`.
fn remove(context: &Context, args: &RmArgs) -> Result<(), CliError> {
    let output = context.output;
    let name = secret_name(output, &args.name)?;
    let client = context.client();
    let (_, secrets) = secrets(context, &client)?;
    // The argument is not repeated (it may be a key): the stored names are.
    let Some(secret) = find(&secrets, name.as_str()) else {
        return Err(failed(
            output,
            exit::NOT_FOUND,
            &KeysMsg::NotFound {
                stored: secrets
                    .iter()
                    .filter_map(|secret| secret["name"].as_str())
                    .map(sanitize_line)
                    .collect(),
            },
        ));
    };
    if !context.yes {
        if !std::io::stdin().is_terminal() {
            return Err(failed(
                output,
                exit::CONFLICT,
                &KeysMsg::RemoveNeedsYes {
                    name: name.to_string(),
                },
            ));
        }
        // The impact is shown even with --quiet: it is what is confirmed.
        let impact = output.render(&Msg::Keys(KeysMsg::RemoveImpact {
            name: name.to_string(),
            providers: names(&secret["providers"]),
        }));
        let _ = writeln!(std::io::stderr(), "{impact}");
        if !confirm(output, &KeysMsg::RemovePrompt)? {
            return Err(failed(output, exit::RUNTIME, &KeysMsg::Cancelled));
        }
    }
    let path = format!("/v2/secrets/{name}");
    if output.json {
        let body = context.request_raw(&client, Method::Delete, &path, None)?;
        return Output::raw(&body);
    }
    context.request(&client, Method::Delete, &path, None)?;
    output.line(&Msg::Keys(KeysMsg::Removed {
        name: name.to_string(),
    }))
}

/// The model `provider`'s routes use, chat first, from
/// `GET /v2/models/routes` (T05 §4.11.2); `None` when no route names it or
/// andromedad does not serve the routes yet.
fn routed_model(routes: &[Value], provider: &ProviderId) -> Option<String> {
    let mine = || {
        routes
            .iter()
            .filter(|route| route["provider"] == provider.as_str())
    };
    mine()
        .find(|route| route["purpose"] == "chat")
        .or_else(|| mine().next())
        .and_then(|route| route["model"].as_str())
        .map(str::to_owned)
}

/// The providers to test: the one given, or every provider a stored key
/// serves (`GET /v2/secrets`), in order. The one given must be registered
/// (or shipped, while andromedad does not list providers) before it is
/// sent or shown: it may be a key typed in the wrong place.
fn to_test(
    context: &Context,
    client: &Client,
    args: &TestArgs,
) -> Result<Vec<ProviderId>, CliError> {
    let output = context.output;
    if let Some(provider) = &args.provider {
        let provider = ProviderId::new(provider.as_str())
            .map_err(|_| failed(output, exit::USAGE, &KeysMsg::BadProvider))?;
        registered(context, client, &provider, false)?;
        return Ok(vec![provider]);
    }
    let (_, secrets) = secrets(context, client)?;
    let providers: std::collections::BTreeSet<String> = secrets
        .iter()
        .flat_map(|secret| names(&secret["providers"]))
        .collect();
    let providers: Vec<ProviderId> = providers
        .iter()
        .filter_map(|id| ProviderId::new(id.as_str()).ok())
        .collect();
    if providers.is_empty() {
        return Err(failed(output, exit::NOT_FOUND, &KeysMsg::NothingToTest));
    }
    Ok(providers)
}

/// One probe for `keys test`.
fn test_probe(
    client: &Client,
    provider: &ProviderId,
    model: Option<&str>,
) -> Result<Value, ClientError> {
    let mut body = json!({"provider": provider});
    if let Some(model) = model {
        body["model"] = json!(model);
    }
    client.send(Method::Post, "/v2/models/probe", Some(&body))
}

/// A probe andromedad refused, testing one provider: a provider it does
/// not know (exit 7, listing the registered ones), a probe it does not
/// serve yet (exit 7), anything else as usual.
fn single_refused(context: &Context, client: &Client, error: &ClientError) -> CliError {
    let output = context.output;
    match error {
        error if error.code() == Some("provider_unknown") => {
            let registered = match providers(context, client) {
                Ok(list) => list
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|entry| entry["id"].as_str())
                    .map(sanitize_line)
                    .collect(),
                Err(error) => return error,
            };
            failed(
                output,
                exit::NOT_FOUND,
                &KeysMsg::ProviderNotRegistered { registered },
            )
        }
        error if unserved(error) => failed(output, exit::NOT_FOUND, &KeysMsg::TestUnavailable),
        error => CliError::from_client(error, client, output),
    }
}

/// Whether andromedad answered a probe with a refusal of that probe
/// (`provider_unknown`, a bad request, its own failure), not of the caller.
fn refused_one(error: &ClientError) -> bool {
    error
        .status()
        .is_some_and(|status| status != 401 && status != 403)
}

/// `andromeda keys test [<PROVIDER>]` (F01 §3.5): one line per provider on
/// stdout; exit 8 when any failed.
fn test(context: &Context, args: &TestArgs) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let providers = to_test(context, &client, args)?;
    let routes = match client.send(Method::Get, "/v2/models/routes", None) {
        Ok(answer) => answer["routes"].as_array().cloned().unwrap_or_default(),
        Err(error) if unserved(&error) => Vec::new(),
        Err(error) => return Err(CliError::from_client(&error, &client, output)),
    };
    // Testing every provider with a key: one that is not enabled is noted,
    // not failed, and andromedad refusing one provider's probe does not end
    // the run or lose the results before it. A refusal of the caller (401,
    // 403) or no answer at all still ends it: the next probe would fare no
    // better.
    let every = args.provider.is_none();
    let mut results = Vec::new();
    let mut failures = 0;
    let mut tested = 0;
    for provider in &providers {
        let model = routed_model(&routes, provider);
        let result = match test_probe(&client, provider, model.as_deref()) {
            Ok(result) => result,
            Err(error) if !every || unserved(&error) || !refused_one(&error) => {
                return Err(single_refused(context, &client, &error));
            }
            Err(error) => {
                let detail = CliError::from_client(&error, &client, output).message;
                tested += 1;
                failures += 1;
                if !output.json {
                    output.line(&Msg::Keys(KeysMsg::ProbeRefused {
                        provider: provider.to_string(),
                        detail: sanitize_line(&detail),
                    }))?;
                }
                results.push(json!({"provider": provider, "ok": false,
                    "error": {"code": error.code(), "message": detail}}));
                continue;
            }
        };
        if every && result["ok"] != true && result["error"]["kind"] == "disabled" {
            if !output.json {
                output.line(&Msg::Keys(KeysMsg::NotEnabled {
                    provider: provider.to_string(),
                }))?;
            }
            results.push(result);
            continue;
        }
        tested += 1;
        let works = result["ok"] == true;
        let message = if works {
            let model = result["model"]
                .as_str()
                .or(model.as_deref())
                .map(sanitize_line);
            KeysMsg::KeyWorks {
                provider: provider.to_string(),
                status: status_of(&result),
                latency_ms: result["latency_ms"].as_u64(),
                listed: result["model_listed"].as_bool(),
                model,
            }
        } else {
            probe_failure(provider, &result)
        };
        if !works || result["model_listed"] == false {
            failures += 1;
        }
        if !output.json {
            output.line(&Msg::Keys(message))?;
        }
        results.push(result);
    }
    if output.json {
        Output::data(&json!({"results": results}))?;
    }
    if failures > 0 {
        return Err(failed(
            output,
            exit::CHECK_FAILED,
            &KeysMsg::TestFailed {
                failed: failures,
                total: tested,
            },
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_check_names_positions_not_bytes() {
        assert_eq!(check_key(b"sk-ant-123"), Ok(()));
        assert_eq!(check_key(b""), Err(KeysMsg::Empty));
        assert_eq!(check_key(b"sk ant"), Err(KeysMsg::BadByte { position: 3 }));
        assert_eq!(
            check_key(b"sk\xe2\x80\x8bx"),
            Err(KeysMsg::BadByte { position: 3 })
        );
        assert_eq!(check_key(b"abc\x7f"), Err(KeysMsg::BadByte { position: 4 }));
        assert_eq!(check_key(&[b'a'; 8193]), Err(KeysMsg::TooLong));
        assert!(check_key(&[b'a'; 8192]).is_ok());
    }

    #[test]
    fn one_trailing_newline_is_removed() {
        assert_eq!(chomped(b"key\n"), 3);
        assert_eq!(chomped(b"key\r\n"), 3);
        assert_eq!(chomped(b"key\n\n"), 4);
        assert_eq!(chomped(b"key"), 3);
        assert_eq!(chomped(b""), 0);
    }

    #[test]
    fn the_body_escapes_quotes_and_backslashes() {
        let body = put_body(br#"a"b\c"#, "stdin");
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed, json!({"value": "a\"b\\c", "source": "stdin"}));
    }

    #[test]
    fn the_shipped_providers_are_known() {
        let ids = shipped_ids();
        for id in ["anthropic", "openai", "gemini", "openrouter"] {
            assert!(ids.iter().any(|known| known == id), "{id}: {ids:?}");
        }
    }

    #[test]
    fn the_default_name_follows_the_provider() {
        let provider = ProviderId::new("open-router").unwrap();
        assert_eq!(default_name(&provider), "open_router_api_key");
        assert!(SecretName::new(default_name(&ProviderId::new("a".repeat(32)).unwrap())).is_ok());
    }

    #[test]
    fn columns_line_up_with_wide_characters() {
        let rows = vec![
            vec!["名称".to_owned(), "x".to_owned()],
            vec!["abcd".to_owned(), "y".to_owned()],
        ];
        assert_eq!(table(&rows), ["名称   x", "abcd   y"]);
    }
}
