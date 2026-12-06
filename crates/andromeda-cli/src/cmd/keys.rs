//! `andromeda keys add|list|rm` (T10 §4.6.1, F01 §3.5, T10-5).
//!
//! - **A key never reaches an argument, a log or the screen**: typed with
//!   echo off (and the terminal restored on SIGINT, SIGTERM or SIGHUP), or
//!   read from stdin or from a file only its owner can read. A value given
//!   as an argument is refused without being repeated. The checks of a bad
//!   key name the byte's position, never the byte.
//! - **Names are checked before they reach a path**: a provider id and a
//!   key name are parsed as `ProviderId` and `SecretName` first, so
//!   `keys rm ../health` sends nothing.
//! - **Replacing or deleting asks first** on a terminal; without one it
//!   takes `--yes` (exit 6 otherwise).
//! - **Probing**: `keys add` probes the provider after storing the key
//!   (`--no-probe` skips it); a failed probe keeps the key and exits 8. An
//!   andromedad that does not serve the providers list or the probe yet
//!   (404) is noted, not treated as a failure.

use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use andromeda_core::{ProviderId, SecretName};
use chrono::{DateTime, Utc};
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use serde_json::{Value, json};

use super::Context;
use crate::client::{Client, ClientError, Method};
use crate::failure::{CliError, exit};
use crate::messages::{KeysMsg, Msg};
use crate::output::{Output, sanitize_line};

/// Longest key (F01 §3.2's local check), and how much is read to tell.
const MAX_KEY_BYTES: usize = 8192;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum KeysCommand {
    /// Store a provider's API key: typed without echo, or read with --stdin
    /// or --from-file. Never pass the key as an argument.
    Add(AddArgs),
    /// List the stored keys: names, providers, when set, last probe. Key
    /// values are never shown.
    List,
    /// Delete a stored key.
    Rm(RmArgs),
}

#[derive(Debug, clap::Args)]
pub(crate) struct AddArgs {
    /// The provider, for example `anthropic`.
    provider: String,
    /// Store the key under this name instead of the one the provider
    /// references.
    #[arg(long, value_name = "SECRET_NAME")]
    name: Option<String>,
    /// Read the key from stdin (one trailing newline is removed).
    #[arg(long, conflicts_with = "from_file")]
    stdin: bool,
    /// Read the key from a file that only its owner can read.
    #[arg(long, value_name = "PATH")]
    from_file: Option<PathBuf>,
    /// Do not probe the provider after storing the key.
    #[arg(long)]
    no_probe: bool,
    /// Replace an existing key without asking.
    #[arg(long)]
    yes: bool,
    /// A key typed as an argument: refused, never repeated (F01 §3.5).
    #[arg(hide = true, num_args = 0.., allow_hyphen_values = true, trailing_var_arg = true)]
    stray: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct RmArgs {
    /// The key's name, as `andromeda keys list` shows it.
    name: String,
    /// Delete without asking.
    #[arg(long)]
    yes: bool,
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

/// The secret name `name`, or exit 2 before anything is sent.
fn secret_name(output: Output, name: &str) -> Result<SecretName, CliError> {
    SecretName::new(name).map_err(|_| {
        failed(
            output,
            exit::USAGE,
            &KeysMsg::BadName {
                name: sanitize_line(name),
            },
        )
    })
}

/// T10 §4.6.1's default: the provider id with `-` as `_`, then `_api_key`.
fn default_name(provider: &ProviderId) -> String {
    format!("{}_api_key", provider.as_str().replace('-', "_"))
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

/// The stored keys (`GET /v2/secrets`).
fn secrets(context: &Context, client: &Client) -> Result<Vec<Value>, CliError> {
    let answer = context.request(client, Method::Get, "/v2/secrets", None)?;
    Ok(answer["secrets"].as_array().cloned().unwrap_or_default())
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

/// Writes a prompt on stderr (even with `--quiet`) and reads one answer
/// line from the terminal: `y` or `yes`, in any case, is yes.
fn confirm(output: Output, prompt: &KeysMsg) -> Result<bool, CliError> {
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::Keys(prompt.clone())).as_bytes());
    let _ = stderr.flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(64)
        .read_line(&mut line)
        .map_err(|error| CliError::runtime(format!("cannot read the answer: {error}")))?;
    let answer = line.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

/// F01 §3.2's local check: 1 to 8192 bytes, each in `0x21..=0x7E`. The
/// failure names a position, never a byte.
fn check_key(bytes: &[u8]) -> Result<String, KeysMsg> {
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
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Removes one trailing newline (`\n`, or `\r\n`).
fn chomp(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.ends_with(b"\n") {
        bytes.pop();
        if bytes.ends_with(b"\r") {
            bytes.pop();
        }
    }
    bytes
}

/// Reads at most one byte more than a key may have.
fn read_bounded(reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_KEY_BYTES as u64 + 3)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// `--from-file`: a regular file its group and others cannot read,
/// checked on the open file so it cannot be swapped in between.
fn read_file(output: Output, path: &Path) -> Result<Vec<u8>, CliError> {
    let shown = sanitize_line(&path.display().to_string());
    let unreadable = |error: std::io::Error| {
        failed(
            output,
            exit::RUNTIME,
            &KeysMsg::FileUnreadable {
                path: shown.clone(),
                error: sanitize_line(&error.to_string()),
            },
        )
    };
    let file = std::fs::File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(unreadable(std::io::Error::other("not a regular file")));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(failed(
            output,
            exit::USAGE,
            &KeysMsg::FileExposed { path: shown },
        ));
    }
    read_bounded(file).map_err(unreadable)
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
fn read_typed(output: Output, provider: &str) -> Result<String, CliError> {
    restore_on_signals()?;
    let terminal = |error: std::io::Error| {
        CliError::runtime(format!("cannot read the key from the terminal: {error}"))
    };
    loop {
        let mut line = Vec::new();
        let read = {
            // Echo goes off before the prompt shows: nothing typed after
            // the prompt can be echoed.
            let _echo_off = EchoOff::new().map_err(terminal)?;
            let mut stderr = std::io::stderr();
            let prompt = output.render(&Msg::Keys(KeysMsg::Prompt {
                provider: provider.to_owned(),
            }));
            let _ = stderr.write_all(prompt.as_bytes());
            let _ = stderr.flush();
            std::io::stdin()
                .lock()
                .take(MAX_KEY_BYTES as u64 + 3)
                .read_until(b'\n', &mut line)
                .map_err(terminal)?
        };
        if read == 0 {
            return Err(failed(output, exit::RUNTIME, &KeysMsg::Cancelled));
        }
        if !line.ends_with(b"\n") && line.len() > MAX_KEY_BYTES {
            // The rest of an over-long line must not pass for a new key.
            skip_line().map_err(terminal)?;
            note(output, KeysMsg::TooLong);
            continue;
        }
        match check_key(&chomp(line)) {
            Ok(key) => return Ok(key),
            Err(problem) => note(output, problem),
        }
    }
}

/// Discards the terminal input up to the end of the line.
fn skip_line() -> std::io::Result<()> {
    let _echo_off = EchoOff::new()?;
    let mut stdin = std::io::stdin().lock();
    loop {
        let mut chunk = Vec::new();
        let read = (&mut stdin).take(4096).read_until(b'\n', &mut chunk)?;
        if read == 0 || chunk.ends_with(b"\n") {
            return Ok(());
        }
    }
}

/// The key and its `source` (T05 §4.3: `tty`, `stdin` or `file`).
fn read_key(
    output: Output,
    args: &AddArgs,
    provider: &str,
) -> Result<(String, &'static str), CliError> {
    let (bytes, source) = if let Some(path) = &args.from_file {
        (read_file(output, path)?, "file")
    } else if args.stdin {
        let bytes = read_bounded(std::io::stdin().lock())
            .map_err(|error| CliError::runtime(format!("cannot read stdin: {error}")))?;
        (bytes, "stdin")
    } else if std::io::stdin().is_terminal() {
        return Ok((read_typed(output, provider)?, "tty"));
    } else {
        return Err(failed(output, exit::USAGE, &KeysMsg::NeedsInput));
    };
    let key = check_key(&chomp(bytes)).map_err(|problem| failed(output, exit::USAGE, &problem))?;
    Ok((key, source))
}

/// The provider's entry in `GET /v2/models/providers`, `None` (noted) when
/// andromedad does not list providers yet; exit 7 when it is not
/// registered (F01 §3.5).
fn registered(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
) -> Result<Option<Value>, CliError> {
    let output = context.output;
    let Some(list) = providers(context, client)? else {
        note(
            output,
            KeysMsg::ProvidersUnchecked {
                provider: provider.to_string(),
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
            provider: provider.to_string(),
            registered: list
                .iter()
                .filter_map(|entry| entry["id"].as_str())
                .map(sanitize_line)
                .collect(),
        },
    ))
}

/// The name to store under: `--name`, else the one the provider
/// references, else T10's default. Notes a `--name` the provider does not
/// use, and a provider that is not enabled.
fn target_name(
    output: Output,
    args: &AddArgs,
    provider: &ProviderId,
    entry: Option<&Value>,
) -> Result<SecretName, CliError> {
    let referenced = entry
        .and_then(|entry| entry["secret"].as_str())
        .and_then(|name| SecretName::new(name).ok());
    let name = match (&args.name, &referenced) {
        (Some(name), _) => secret_name(output, name)?,
        (None, Some(referenced)) => referenced.clone(),
        (None, None) => secret_name(output, &default_name(provider))?,
    };
    if let (Some(referenced), Some(_)) = (&referenced, &args.name)
        && *referenced != name
    {
        note(
            output,
            KeysMsg::NameNotReferenced {
                provider: provider.to_string(),
                referenced: referenced.to_string(),
                name: name.to_string(),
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
    Ok(name)
}

/// F01 §3.5: replacing a stored key asks on a terminal, and takes `--yes`
/// without one (exit 6).
fn may_replace(
    context: &Context,
    client: &Client,
    args: &AddArgs,
    name: &SecretName,
) -> Result<(), CliError> {
    let output = context.output;
    let secrets = secrets(context, client)?;
    let Some(existing) = find(&secrets, name.as_str()) else {
        return Ok(());
    };
    if args.yes {
        return Ok(());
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
        Ok(())
    } else {
        Err(failed(output, exit::RUNTIME, &KeysMsg::Cancelled))
    }
}

/// `andromeda keys add`.
fn add(context: &Context, args: &AddArgs) -> Result<(), CliError> {
    let output = context.output;
    if !args.stray.is_empty() {
        return Err(failed(output, exit::USAGE, &KeysMsg::OnCommandLine));
    }
    let provider = ProviderId::new(args.provider.as_str()).map_err(|_| {
        failed(
            output,
            exit::USAGE,
            &KeysMsg::BadProvider {
                provider: sanitize_line(&args.provider),
            },
        )
    })?;
    if let Some(name) = &args.name {
        secret_name(output, name)?;
    }
    let client = context.client();
    let entry = registered(context, &client, &provider)?;
    let name = target_name(output, args, &provider, entry.as_ref())?;
    may_replace(context, &client, args, &name)?;
    let display = entry
        .as_ref()
        .and_then(|entry| entry["display_name"].as_str())
        .map_or_else(|| provider.to_string(), sanitize_line);
    let (key, source) = read_key(output, args, &display)?;
    let stored = {
        let body = json!({"value": key, "source": source});
        drop(key);
        context.request(
            &client,
            Method::Put,
            &format!("/v2/secrets/{name}"),
            Some(&body),
        )?
    };
    if let Some(path) = &args.from_file {
        note(
            output,
            KeysMsg::DeleteFile {
                path: sanitize_line(&path.display().to_string()),
            },
        );
    }
    if !output.json {
        output.line(&Msg::Keys(KeysMsg::Stored {
            name: name.to_string(),
            created: stored["created"] != false,
        }))?;
    }
    let probe = if args.no_probe {
        None
    } else {
        probe(context, &client, &provider)?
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
    let secrets = secrets(context, &client)?;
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
    let secrets = secrets(context, &client)?;
    let Some(secret) = find(&secrets, name.as_str()) else {
        return Err(failed(
            output,
            exit::NOT_FOUND,
            &KeysMsg::NotFound {
                name: name.to_string(),
            },
        ));
    };
    if !args.yes {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_check_names_positions_not_bytes() {
        assert_eq!(check_key(b"sk-ant-123").unwrap(), "sk-ant-123");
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
        assert_eq!(chomp(b"key\n".to_vec()), b"key");
        assert_eq!(chomp(b"key\r\n".to_vec()), b"key");
        assert_eq!(chomp(b"key\n\n".to_vec()), b"key\n");
        assert_eq!(chomp(b"key".to_vec()), b"key");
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
