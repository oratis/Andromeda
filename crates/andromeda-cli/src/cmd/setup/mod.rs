//! `andromeda setup` (T10-5, F01 §3.4): a provider's key stored and probed,
//! then the model routes written as an operator change. This part is the
//! non-interactive form; the wizard (F01 §3.2) is T10-5 part 2.
//!
//! `setup --non-interactive --provider <ID> --key-file <PATH|-> [--model <NAME>]`
//!
//! Everything that can refuse without writing is checked first: the
//! emergency stop (exit 9), the provider listed (7) and enabled (2), a
//! model to route to when routes are to be written (2), and that LISA can
//! route it to this provider (T05 §4.5.3, 2). Then the key, as `keys add`
//! takes it (a key on the command line is refused and never repeated; the
//! file must be regular, its owner's or root's, unreadable to group and
//! others; `-` reads stdin to EOF), stored under the name the provider
//! references and probed with the model: a failed probe, or a model the
//! provider does not list, keeps the key and writes no routes (exit 8).
//!
//! The routes (`models/routes.toml`, T05 §4.5.1): `chat` and `triage` both
//! the provider and model (plan, execute, summarize inherit them), every
//! other route written today kept, `[fallback]` and `[[allow]]` as
//! andromedad compiled them (`GET /v2/models/routes`). With routes already
//! written and no `--model`, only the key is stored. The change is the
//! operator's (`opchange`): andromedad approves it itself with full
//! principal separation, and the CLI applies it and says what became of it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use andromeda_core::ProviderId;
use serde_json::{Value, json};

mod wizard;

use super::Context;
use super::keys::{self, failed, note};
use super::opchange::{self, Applied, SubmitError, Submitted};
use crate::client::{Client, Method};
use crate::failure::{CliError, exit};
use crate::messages::{KeysMsg, Msg};
use crate::output::{Output, sanitize_line};

#[derive(Debug, clap::Args)]
pub(crate) struct SetupArgs {
    /// Do not ask anything: for image initialisation and CI (F01 §3.4).
    #[arg(long)]
    non_interactive: bool,
    /// The provider, for example `anthropic`.
    #[arg(long, value_name = "ID")]
    provider: Option<String>,
    /// The key: a file only its owner can read, or `-` for stdin.
    #[arg(long, value_name = "PATH|-")]
    key_file: Option<PathBuf>,
    /// The model for every purpose; without it, the registry's suggestion
    /// when no routes exist yet, and the routes kept when they do.
    #[arg(long, value_name = "NAME")]
    model: Option<String>,
    /// A key typed as an argument: refused, never repeated (F01 §3.5).
    #[arg(hide = true, num_args = 0.., allow_hyphen_values = true, trailing_var_arg = true)]
    stray: Vec<String>,
}

/// Runs `setup`.
///
/// # Errors
/// The command's [`CliError`], with T10 §4.4's exit code.
pub(crate) fn run(context: &Context, args: &SetupArgs) -> Result<(), CliError> {
    let output = context.output;
    keys::no_core_dumps();
    if !args.stray.is_empty() {
        return Err(failed(output, exit::USAGE, &KeysMsg::OnCommandLine));
    }
    if !args.non_interactive {
        if args.provider.is_some() || args.key_file.is_some() || args.model.is_some() {
            return Err(failed(output, exit::USAGE, &KeysMsg::SetupNeedsFlags));
        }
        return wizard::run(context);
    }
    let (Some(provider), Some(key_file)) = (&args.provider, &args.key_file) else {
        return Err(failed(output, exit::USAGE, &KeysMsg::SetupNeedsFlags));
    };
    let provider = ProviderId::new(provider.as_str())
        .map_err(|_| failed(output, exit::USAGE, &KeysMsg::BadProvider))?;
    let stdin = key_file.as_os_str() == "-";
    if stdin && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(failed(output, exit::USAGE, &KeysMsg::StdinIsTerminal));
    }
    let client = context.client();
    let plan = plan(context, &client, &provider, args.model.as_deref())?;

    let created = store_key(context, &client, &plan.secret, key_file, stdin)?;
    let report =
        |probe: &Option<Value>, change: Option<&str>, generation: Option<u64>, routes: Value| {
            json!({"secret": plan.secret, "created": created, "probe": probe, "change": change,
               "generation": generation, "routes": routes})
        };

    // The probe, with the model the routes will name.
    let probe = match probe(context, &client, &provider, plan.model.as_deref()) {
        Ok(probe) => probe,
        Err(error) => {
            if output.json {
                Output::data(&report(&None, None, None, Value::Null))?;
            }
            return Err(error);
        }
    };
    if let Some(result) = &probe {
        if let Some(message) = probe_refusal(&provider, plan.model.as_deref(), result) {
            if output.json {
                Output::data(&report(&probe, None, None, Value::Null))?;
            }
            return Err(failed(output, exit::CHECK_FAILED, &message));
        }
        if !output.json {
            output.line(&Msg::Keys(KeysMsg::ProbePassed {
                provider: provider.to_string(),
                status: keys::status_of(result),
                latency_ms: result["latency_ms"].as_u64(),
            }))?;
        }
    }

    let Some(model) = plan.model.clone() else {
        if output.json {
            return Output::data(&report(&probe, None, None, plan.view.clone()));
        }
        return output.line(&Msg::Keys(KeysMsg::SetupRoutesKept));
    };
    let choice = Choice {
        provider: provider.clone(),
        strong: model.clone(),
        small: model.clone(),
        enable: false,
        stored: true,
    };
    let (change, generation) = match write_routes(output, &client, &plan.view, &choice) {
        Ok(done) => done,
        Err(not) => {
            if output.json {
                let routes = Value::Null;
                Output::data(&report(
                    &probe,
                    not.change.as_deref(),
                    not.generation,
                    routes,
                ))?;
            }
            return Err(not.error);
        }
    };
    if output.json {
        let routes = client
            .send(Method::Get, "/v2/models/routes", None)
            .unwrap_or(Value::Null);
        return Output::data(&report(&probe, Some(&change), generation, routes));
    }
    output.line(&Msg::Keys(KeysMsg::SetupActivated {
        generation,
        provider: provider.to_string(),
        model: sanitize_line(&model),
        change,
    }))?;
    output.line(&Msg::Keys(KeysMsg::WizardDone))
}

/// The key, as `keys add` takes it, stored under `secret`; whether it is
/// new.
pub(super) fn store_key(
    context: &Context,
    client: &Client,
    secret: &str,
    key_file: &Path,
    stdin: bool,
) -> Result<bool, CliError> {
    let output = context.output;
    let (mut key, source) = if stdin {
        let key = keys::read_stdin(keys::READ_LIMIT, false)
            .map_err(|error| CliError::runtime(format!("cannot read stdin: {error}")))?;
        (key, "stdin")
    } else {
        (keys::read_key_file(output, key_file, true)?, "file")
    };
    let length = keys::chomped(&key);
    key.truncate(length);
    keys::check_key(&key).map_err(|problem| failed(output, exit::USAGE, &problem))?;
    let body = keys::put_body(&key, source);
    drop(key);
    let stored =
        context.request_bytes(client, Method::Put, &format!("/v2/secrets/{secret}"), &body)?;
    let created = stored["created"] != false;
    if !output.json {
        output.line(&Msg::Keys(KeysMsg::Stored {
            name: Some(secret.to_owned()),
            created,
        }))?;
    }
    if !stdin {
        note(output, KeysMsg::DeleteFile);
    }
    Ok(created)
}

/// Why the probe's result stops setup before the routes: the key does not
/// work, or the provider does not list the model the routes would name.
fn probe_refusal(provider: &ProviderId, model: Option<&str>, result: &Value) -> Option<KeysMsg> {
    if result["ok"] != true {
        Some(keys::probe_failure(provider, result))
    } else if model.is_some() && result["model_listed"] == false {
        Some(KeysMsg::SetupModelNotListed {
            provider: provider.to_string(),
            model: sanitize_line(model.unwrap_or_default()),
        })
    } else {
        None
    }
}

/// Why the routes were not written, with what the report names: the
/// change, if one was submitted, and the generation, if one was applied
/// (unverified).
pub(super) struct NotWritten {
    change: Option<String>,
    generation: Option<u64>,
    pub(super) error: CliError,
}

impl NotWritten {
    fn new(change: Option<String>, error: CliError) -> Self {
        Self {
            change,
            generation: None,
            error,
        }
    }
}

/// What the routes will name: the provider, its strong and small models,
/// whether the change enables the provider too, and whether this command
/// stored a key (so the outcome can say it stays).
pub(super) struct Choice {
    pub(super) provider: ProviderId,
    pub(super) strong: String,
    pub(super) small: String,
    pub(super) enable: bool,
    pub(super) stored: bool,
}

/// `models/providers.toml` enabling `provider`: `[[provider]]` with the
/// built-in's id overrides `enabled` field by field (T05 §4.4.1). It is
/// the whole file, so it is put only over the factory's (`schema = 1`
/// alone): [`enable_refusal`] before the change, [`factory_only`] on its
/// preview.
fn enabling(provider: &ProviderId) -> String {
    format!(
        "schema = 1\n\n[[provider]]\nid = {}\nenabled = true\n",
        quoted(provider.as_str())
    )
}

/// Whether the providers file holds no provider override today: every
/// listed provider is the built-in's, unchanged.
fn no_overrides(providers: &[Value]) -> bool {
    providers.iter().all(|entry| {
        entry["source"] == "builtin" && entry["overridden"].as_array().is_some_and(Vec::is_empty)
    })
}

/// Why `provider` cannot be enabled by replacing `models/providers.toml`,
/// read from `GET /v2/models/providers` (`listing`) before any change
/// (#435 review); `None` when nothing the view shows stands in the way.
/// The view cannot show `[[price]]` rows, so [`factory_only`] proves the
/// rest on the change's preview.
/// - ADR 0007: `generation`, `pricing_enabled`, and each provider's
///   `source` and `overridden` are read exactly, or nothing is enabled;
/// - the providers and the routes (the change's base) are one generation;
/// - pricing is off, and no provider carries an override.
pub(super) fn enable_refusal(
    output: Output,
    listing: &Value,
    view: &Value,
    provider: &ProviderId,
) -> Option<CliError> {
    let Some(providers) = listing["providers"].as_array() else {
        return Some(unclear(output, "providers", None, false));
    };
    let Some(generation) = listing["generation"].as_u64() else {
        return Some(unclear(output, "generation", None, false));
    };
    let Some(priced) = listing["pricing_enabled"].as_bool() else {
        return Some(unclear(output, "pricing_enabled", None, false));
    };
    let readable = providers.iter().all(|entry| {
        entry["source"].is_string()
            && entry["overridden"]
                .as_array()
                .is_some_and(|fields| fields.iter().all(Value::is_string))
    });
    if !readable {
        return Some(unclear(output, "providers[].overridden", None, false));
    }
    let routes = view["generation"].as_u64().unwrap_or_default();
    if generation != routes {
        let message = KeysMsg::WizardViewsDiffer {
            providers: generation,
            routes,
        };
        return Some(failed(output, exit::CONFLICT, &message));
    }
    let provider = provider.to_string();
    if priced {
        let message = KeysMsg::WizardCannotEnablePriced { provider };
        return Some(failed(output, exit::RUNTIME, &message));
    }
    if !no_overrides(providers) {
        let message = KeysMsg::WizardCannotEnable { provider };
        return Some(failed(output, exit::RUNTIME, &message));
    }
    None
}

/// The proof that enabling replaces only the factory's providers file:
/// the approved change's preview (against its base generation, the one it
/// applies over or not at all) shows `models/providers.toml` as text,
/// whole, bound to `digest`, and removing nothing but blank lines and
/// comments (the factory file's are). Otherwise the change is withdrawn
/// and nothing is applied, with exit 1, or the preview's own exit when it
/// could not be had (#435 review: a price table and a cost cap would go
/// with the file).
fn factory_only(
    output: Output,
    client: &Client,
    id: &str,
    digest: &str,
    stored: bool,
) -> Result<(), NotWritten> {
    let (preview, unread) =
        match client.send(Method::Post, &format!("/v2/changes/{id}/preview"), None) {
            Ok(preview) => (Some(preview), None),
            Err(error) => (None, Some(CliError::from_client(&error, client, output))),
        };
    let proven = preview.as_ref().is_some_and(|preview| {
        preview["digest"] == digest
            && preview["files"].as_array().is_some_and(|files| {
                files
                    .iter()
                    .filter(|file| file["path"] == "models/providers.toml")
                    .all(|file| {
                        file["domain"] == "andromeda"
                            && file["op"] == "put"
                            && file["is_text"] == true
                            && file["truncated"] != true
                            && file["diff"].as_str().is_some_and(removes_only_comments)
                    })
                    && files
                        .iter()
                        .any(|file| file["path"] == "models/providers.toml")
            })
    });
    if proven {
        return Ok(());
    }
    let message = KeysMsg::SetupProvidersNotFactory {
        change: id.to_owned(),
        withdrawn: opchange::withdraw(client, id),
        stored,
    };
    // A preview andromedad would not give keeps its exit (a stop that
    // began meanwhile is 9) and says why.
    let mut error = failed(
        output,
        unread.as_ref().map_or(exit::RUNTIME, |error| error.exit),
        &message,
    );
    error.causes.extend(unread.map(|unread| unread.message));
    Err(NotWritten::new(Some(id.to_owned()), error))
}

/// Whether a unified diff removes nothing with meaning: past the header
/// (everything before the first hunk), every removed line is blank or a
/// TOML comment. The factory file's header and commented-out example go
/// (#435 re-review); a key, a table header or a value never begins with
/// `#`, and a multi-line string or array opens on a line that is one of
/// those, so nothing that means something leaves without a removed line
/// that is not a comment. A note in the header (`… (the old content is
/// binary, …)`, T08 §4.11) says that the lines are not all there is.
fn removes_only_comments(diff: &str) -> bool {
    let header = |line: &&str| !line.starts_with("@@");
    if diff.lines().take_while(header).any(|l| l.starts_with('…')) {
        return false;
    }
    diff.lines()
        .skip_while(header)
        .filter_map(|line| line.strip_prefix('-'))
        .all(|removed| {
            let removed = removed.trim();
            removed.is_empty() || removed.starts_with('#')
        })
}

/// The first field of `GET /v2/models/providers` that is not as setup
/// reads it (ADR 0007, #435 review): the `providers` array; each entry's
/// id, display name, family, `enabled`, `secret` (a valid secret name, or
/// an explicit `null` for a provider that needs no key), `secret_present`
/// (a boolean, or `null`), `models` and `suggested`.
pub(super) fn unreadable_providers(listing: &Value) -> Option<&'static str> {
    let Some(providers) = listing["providers"].as_array() else {
        return Some("providers");
    };
    let string = |value: &Value| value.as_str().is_some();
    for entry in providers {
        let checks: [(&'static str, bool); 8] = [
            (
                "providers[].id",
                entry["id"]
                    .as_str()
                    .is_some_and(|id| ProviderId::new(id).is_ok()),
            ),
            ("providers[].display_name", string(&entry["display_name"])),
            ("providers[].family", string(&entry["family"])),
            ("providers[].enabled", entry["enabled"].is_boolean()),
            (
                "providers[].secret",
                match entry.get("secret") {
                    Some(Value::Null) => true,
                    Some(Value::String(name)) => andromeda_core::SecretName::new(name).is_ok(),
                    _ => false,
                },
            ),
            (
                "providers[].secret_present",
                entry["secret_present"].is_boolean()
                    || entry.get("secret_present") == Some(&Value::Null),
            ),
            (
                "providers[].models",
                entry["models"]
                    .as_array()
                    .is_some_and(|models| models.iter().all(string)),
            ),
            (
                "providers[].suggested",
                entry["suggested"].is_object()
                    && [&entry["suggested"]["strong"], &entry["suggested"]["small"]]
                        .iter()
                        .all(|tier| tier.is_null() || string(tier)),
            ),
        ];
        if let Some((field, _)) = checks.iter().find(|(_, ok)| !ok) {
            return Some(field);
        }
    }
    None
}

/// The routes as the operator's change, applied: the change and the
/// generation it made current, or why not.
pub(super) fn write_routes(
    output: Output,
    client: &Client,
    view: &Value,
    choice: &Choice,
) -> Result<(String, Option<u64>), NotWritten> {
    let routes_file = routes_toml(view, &choice.provider, &choice.strong, &choice.small);
    let mut operations = vec![json!({"op": "put", "domain": "andromeda",
        "path": "models/routes.toml", "mode": "0644",
        "content_b64": opchange::base64(routes_file.as_bytes())})];
    if choice.enable {
        operations.push(json!({"op": "put", "domain": "andromeda",
            "path": "models/providers.toml", "mode": "0644",
            "content_b64": opchange::base64(enabling(&choice.provider).as_bytes())}));
    }
    let body = json!({
        "base_generation": view["generation"],
        "title": format!("setup: {} {}", choice.provider, choice.strong),
        "rationale": "The operator chose the default model (andromeda setup).",
        "operations": operations,
    });
    let (_, submitted) = opchange::submit(client, &body).map_err(|error| match error {
        SubmitError::Unclear { field, change } => NotWritten::new(
            change.clone(),
            unclear(output, field, change, choice.stored),
        ),
        SubmitError::Client(error) if error.status() == Some(404) => NotWritten::new(
            None,
            failed(
                output,
                exit::NOT_FOUND,
                &KeysMsg::SetupNotServed {
                    what: "POST /v2/changes".to_owned(),
                    stored: choice.stored,
                },
            ),
        ),
        SubmitError::Client(error) => {
            NotWritten::new(None, CliError::from_client(&error, client, output))
        }
    })?;
    let (id, digest) = approved(output, client, submitted, choice)?;
    if choice.enable {
        factory_only(output, client, &id, &digest, choice.stored)?;
    }
    let (_, applied) = opchange::apply(client, &id, &digest);
    let applied = applied.map_err(|error| {
        NotWritten::new(
            Some(id.clone()),
            CliError::from_client(&error, client, output),
        )
    })?;
    let mut applied_generation = None;
    let (exit, message) = match applied {
        Applied::Verified { generation } => return Ok((id, generation)),
        Applied::Unverified { generation, code } => {
            applied_generation = generation;
            (
                exit::CHECK_FAILED,
                KeysMsg::SetupUnverified {
                    generation,
                    change: id.clone(),
                    code,
                },
            )
        }
        Applied::RolledBack { reason } => (
            exit::CHECK_FAILED,
            KeysMsg::SetupRolledBack {
                change: id.clone(),
                reason,
                stored: choice.stored,
            },
        ),
        Applied::Superseded => (
            exit::CONFLICT,
            KeysMsg::SetupSuperseded { change: id.clone() },
        ),
        Applied::Unknown { why } => {
            let error = unknown(output, id.clone(), &why);
            return Err(NotWritten::new(Some(id), error));
        }
    };
    let mut error = failed(output, exit, &message);
    if matches!(message, KeysMsg::SetupSuperseded { .. }) {
        error = coded(error, "generation_conflict");
    }
    Err(NotWritten {
        change: Some(id),
        generation: applied_generation,
        error,
    })
}

/// `error` with a `--json` code of its own: exit 6 is both "left waiting"
/// and "superseded", which a script tells apart by it (#439 review).
fn coded(mut error: CliError, code: &str) -> CliError {
    error.code = Some(code.to_owned());
    error
}

/// What setup will do, decided before anything is read or written.
struct Plan {
    /// The name the provider references, else T10's default.
    secret: String,
    /// The model to route to, or `None` to keep the routes.
    model: Option<String>,
    /// `GET /v2/models/routes`.
    view: Value,
}

/// The emergency stop is not in force: ADR 0007, only a health that says
/// so (`stopped.active` exactly `false`) goes on.
pub(super) fn not_stopped(context: &Context, client: &Client) -> Result<(), CliError> {
    let output = context.output;
    let health = context.request(client, Method::Get, "/v2/health", None)?;
    match health["stopped"]["active"].as_bool() {
        Some(false) => Ok(()),
        Some(true) => Err(failed(output, exit::STOPPED, &KeysMsg::SetupStopped)),
        None => Err(unclear(output, "stopped.active", None, false)),
    }
}

/// Every refusal that needs no write (module doc).
fn plan(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
    model: Option<&str>,
) -> Result<Plan, CliError> {
    let output = context.output;
    not_stopped(context, client)?;
    let served = |path: &str| -> Result<Value, CliError> {
        client.send(Method::Get, path, None).map_err(|error| {
            if keys::unserved(&error) {
                failed(
                    output,
                    exit::NOT_FOUND,
                    &KeysMsg::SetupNotServed {
                        what: format!("GET {path}"),
                        stored: false,
                    },
                )
            } else {
                CliError::from_client(&error, client, output)
            }
        })
    };
    let listed = served("/v2/models/providers")?;
    if let Some(field) = unreadable_providers(&listed) {
        return Err(unclear(output, field, None, false));
    }
    let entry = listed_entry(output, &listed, provider)?;
    if entry["enabled"] != true {
        return Err(failed(
            output,
            exit::USAGE,
            &KeysMsg::SetupNotEnabled {
                provider: provider.to_string(),
            },
        ));
    }
    let view = served("/v2/models/routes")?;
    if let Some(field) = unreadable(&view) {
        return Err(unclear(output, field, None, false));
    }
    let routed = view["routes"]
        .as_array()
        .is_some_and(|routes| routes.iter().any(|route| route["inherited"] == false));
    let suggested = entry["suggested"]["strong"]
        .as_str()
        .filter(|model| !model.is_empty());
    let model = match (model, routed, suggested) {
        (Some(model), _, _) => Some(model.to_owned()),
        (None, true, _) => None,
        (None, false, Some(suggested)) => Some(suggested.to_owned()),
        (None, false, None) => {
            return Err(failed(
                output,
                exit::USAGE,
                &KeysMsg::SetupNeedsModel {
                    provider: provider.to_string(),
                },
            ));
        }
    };
    // T05 §4.5.3: LISA picks these families by the model's prefix.
    if let Some(model) = &model {
        let prefix = match entry["family"].as_str() {
            Some("anthropic") => Some("claude-"),
            Some("gemini") => Some("gemini-"),
            _ => None,
        };
        if let Some(prefix) = prefix
            && !model.starts_with(prefix)
        {
            return Err(failed(
                output,
                exit::USAGE,
                &KeysMsg::SetupUnroutable {
                    provider: provider.to_string(),
                    prefix: prefix.to_owned(),
                },
            ));
        }
    }
    let secret = entry["secret"]
        .as_str()
        .map_or_else(|| keys::default_name(provider), str::to_owned);
    andromeda_core::SecretName::new(secret.as_str())
        .map_err(|_| unclear(output, "providers[].secret", None, false))?;
    Ok(Plan {
        secret,
        model,
        view,
    })
}

/// `provider`'s entry in `GET /v2/models/providers`, or exit 7 with the
/// providers that are registered.
fn listed_entry(output: Output, listed: &Value, provider: &ProviderId) -> Result<Value, CliError> {
    let providers = listed["providers"].as_array().cloned().unwrap_or_default();
    providers
        .iter()
        .find(|entry| entry["id"] == provider.as_str())
        .cloned()
        .ok_or_else(|| {
            failed(
                output,
                exit::NOT_FOUND,
                &KeysMsg::ProviderNotRegistered {
                    registered: providers
                        .iter()
                        .filter_map(|entry| entry["id"].as_str())
                        .map(sanitize_line)
                        .collect(),
                },
            )
        })
}

/// `POST /v2/models/probe` with the model the routes will name: its
/// result, or `None` (noted) when andromedad does not probe yet.
pub(super) fn probe(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
    model: Option<&str>,
) -> Result<Option<Value>, CliError> {
    let mut body = json!({"provider": provider});
    if let Some(model) = model {
        body["model"] = json!(model);
    }
    match client.send(Method::Post, "/v2/models/probe", Some(&body)) {
        Ok(result) => Ok(Some(result)),
        Err(error) if keys::unserved(&error) => {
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

/// A TOML basic string.
pub(super) fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `models/routes.toml` routing `chat` (strong) and `triage` (small) to
/// `provider`'s models, so every purpose, keeping the other routes written today and the
/// fallback and allow entries as andromedad compiled them.
fn routes_toml(view: &Value, provider: &ProviderId, strong: &str, small: &str) -> String {
    let target = |provider: &str, model: &str| {
        format!(
            "{{ provider = {}, model = {} }}",
            quoted(provider),
            quoted(model)
        )
    };
    let mut out = String::from("schema = 1\n\n[routes]\n");
    let _ = writeln!(out, "chat = {}", target(provider.as_str(), strong));
    let _ = writeln!(out, "triage = {}", target(provider.as_str(), small));
    for route in view["routes"].as_array().into_iter().flatten() {
        let purpose = route["purpose"].as_str().unwrap_or_default();
        let replaced = ["chat", "plan", "execute", "triage", "summarize"].contains(&purpose);
        if route["inherited"] == false && !replaced && !purpose.is_empty() {
            let _ = writeln!(
                out,
                "{} = {}",
                purpose,
                target(
                    route["provider"].as_str().unwrap_or_default(),
                    route["model"].as_str().unwrap_or_default()
                )
            );
        }
    }
    let fallback: Vec<String> = view["fallback"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            target(
                entry["provider"].as_str().unwrap_or_default(),
                entry["model"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    if !fallback.is_empty() {
        let _ = write!(out, "\n[fallback]\nstrong = [{}]\n", fallback.join(", "));
    }
    for allow in view["allow"].as_array().into_iter().flatten() {
        let models: Vec<String> = allow["models"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(quoted)
            .collect();
        let _ = write!(
            out,
            "\n[[allow]]\nprovider = {}\nmodels = [{}]\n",
            quoted(allow["provider"].as_str().unwrap_or_default()),
            models.join(", ")
        );
    }
    out
}

/// T02's decision on the submitted change: its id and digest when it is
/// approved, otherwise what to say and the exit (T10 §4.4).
fn approved(
    output: Output,
    client: &Client,
    submitted: Submitted,
    choice: &Choice,
) -> Result<(String, String), NotWritten> {
    match submitted {
        Submitted::Approved { id, digest } => Ok((id, digest)),
        Submitted::NeedsApproval {
            id,
            digest,
            reasons,
            approval,
            again,
        } => {
            // The whole-file put is proven on this path too, before anyone
            // is told to approve and apply it (#439 review): the preview
            // is had in any state.
            if choice.enable {
                factory_only(output, client, &id, &digest, choice.stored)?;
            }
            let message = KeysMsg::SetupNeedsApproval {
                change: id.clone(),
                reasons,
                approval,
                again,
                stored: choice.stored,
                enabling: choice.enable.then(|| choice.provider.to_string()),
            };
            Err(NotWritten::new(
                Some(id),
                coded(
                    failed(output, exit::CONFLICT, &message),
                    "awaiting_approval",
                ),
            ))
        }
        Submitted::Refused {
            id,
            reasons,
            policy,
        } => {
            let exit = if policy { exit::POLICY } else { exit::RUNTIME };
            let message = KeysMsg::SetupRefused {
                change: id.clone(),
                reasons,
                stored: choice.stored,
            };
            Err(NotWritten::new(Some(id), failed(output, exit, &message)))
        }
        Submitted::Superseded { id } => {
            let message = KeysMsg::SetupSuperseded { change: id.clone() };
            Err(NotWritten::new(
                Some(id),
                coded(
                    failed(output, exit::CONFLICT, &message),
                    "generation_conflict",
                ),
            ))
        }
        Submitted::Unknown { id, why } => {
            let error = unknown(output, id.clone(), &why);
            Err(NotWritten::new(Some(id), error))
        }
    }
}

/// An answer without `field`: before the key was stored, or after
/// (`stored`).
pub(super) fn unclear(
    output: Output,
    field: &str,
    change: Option<String>,
    stored: bool,
) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        &KeysMsg::SetupUnclear {
            field: field.to_owned(),
            change,
            stored,
        },
    )
}

/// The first field of `GET /v2/models/routes` that is not as setup reads
/// it (ADR 0007: an unreadable view is not "no routes"): the generation,
/// each route's purpose, provider, model and `inherited`, each fallback
/// target, each allow entry.
pub(super) fn unreadable(view: &Value) -> Option<&'static str> {
    let string = |value: &Value| value.as_str().is_some();
    if view["generation"].as_u64().is_none() {
        return Some("generation");
    }
    let Some(routes) = view["routes"].as_array() else {
        return Some("routes");
    };
    for route in routes {
        if !(string(&route["purpose"])
            && string(&route["provider"])
            && string(&route["model"])
            && route["inherited"].is_boolean())
        {
            return Some("routes[]");
        }
    }
    let Some(fallback) = view["fallback"].as_array() else {
        return Some("fallback");
    };
    if !fallback
        .iter()
        .all(|target| string(&target["provider"]) && string(&target["model"]))
    {
        return Some("fallback[]");
    }
    let Some(allow) = view["allow"].as_array() else {
        return Some("allow");
    };
    if !allow.iter().all(|entry| {
        string(&entry["provider"])
            && entry["models"]
                .as_array()
                .is_some_and(|models| models.iter().all(string))
    }) {
        return Some("allow[]");
    }
    None
}

/// Submitted, but what became of it is not known: the change named.
pub(super) fn unknown(output: Output, change: String, why: &str) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        &KeysMsg::SetupUnknown {
            change,
            why: sanitize_line(why),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #435 re-review: a providers view without its `providers` array is
    /// refused, not taken as "no override in the way".
    #[test]
    fn enabling_refuses_a_view_without_providers() {
        let output = Output {
            json: false,
            quiet: false,
            lang: crate::messages::Lang::En,
        };
        let provider = ProviderId::new("local").unwrap();
        let view = json!({"generation": 3});
        let refusal = enable_refusal(
            output,
            &json!({"generation": 3, "pricing_enabled": false}),
            &view,
            &provider,
        )
        .expect("refused");
        assert!(
            refusal.message.contains("did not carry providers:"),
            "{}",
            refusal.message
        );
        let listing = json!({"generation": 3, "pricing_enabled": false, "providers": [
            {"source": "builtin", "overridden": []}]});
        assert!(enable_refusal(output, &listing, &view, &provider).is_none());
    }

    /// #435 re-review: the factory file's comments and blank lines may go;
    /// a setting may not, nor is the header (before the first hunk) read
    /// as a removal.
    #[test]
    fn only_comments_and_blank_lines_may_be_removed() {
        let diff = |body: &str| {
            format!("--- a/models/providers.toml\n+++ b/models/providers.toml\n{body}")
        };
        assert!(removes_only_comments(&diff(
            "@@ -1,3 +1,4 @@\n-# a comment\n-   # indented\n-\n- \t\n schema = 1\n+[[provider]]\n"
        )));
        assert!(!removes_only_comments(&diff(
            "@@ -1,2 +1,1 @@\n schema = 1\n-[pricing]\n"
        )));
        assert!(!removes_only_comments(&diff(
            "@@ -1 +1 @@\n-enabled = true # a comment\n"
        )));
        assert!(!removes_only_comments(&diff(
            "@@ -1,3 +1,1 @@\n-display_name = \"\"\"\n-# inside the string\n-\"\"\"\n+x\n"
        )));
        assert!(removes_only_comments("--- a/x\n+++ b/x\n"));
        assert!(!removes_only_comments(&format!(
            "… (the old content is binary, 9 bytes: not shown)\n{}",
            diff("@@ -0,0 +1 @@\n+x\n")
        )));
    }

    /// The routes file setup writes is the one T05 §4.5.1 describes, keeps
    /// what it does not replace, and quotes what it writes.
    #[test]
    fn routes_toml_routes_every_purpose_and_keeps_the_rest() {
        let view = json!({"generation": 3,
            "routes": [
                {"purpose": "chat", "provider": "openai", "model": "gpt-old", "inherited": false},
                {"purpose": "plan", "provider": "openai", "model": "gpt-old", "inherited": true},
                {"purpose": "triage", "provider": "openai", "model": "gpt-mini", "inherited": false},
                {"purpose": "summarize", "provider": "openai", "model": "gpt-mini", "inherited": false},
                {"purpose": "embed", "provider": "local", "model": "nomic", "inherited": false}],
            "fallback": [{"provider": "openrouter", "model": "vendor/model"}],
            "allow": [{"provider": "anthropic", "models": ["claude-*"]}]});
        let provider = ProviderId::new("anthropic").unwrap();
        let text = routes_toml(&view, &provider, "claude-x\"y", "claude-x\"y");
        let parsed: toml::Table = toml::from_str(&text).unwrap();
        assert_eq!(parsed["schema"].as_integer(), Some(1));
        let routes = parsed["routes"].as_table().unwrap();
        for purpose in ["chat", "triage"] {
            assert_eq!(routes[purpose]["provider"].as_str(), Some("anthropic"));
            assert_eq!(routes[purpose]["model"].as_str(), Some("claude-x\"y"));
        }
        assert!(!routes.contains_key("plan") && !routes.contains_key("summarize"));
        assert_eq!(routes["embed"]["model"].as_str(), Some("nomic"));
        assert_eq!(
            parsed["fallback"]["strong"][0]["model"].as_str(),
            Some("vendor/model")
        );
        assert_eq!(parsed["allow"][0]["models"][0].as_str(), Some("claude-*"));
        let bare = routes_toml(&json!({"generation": 1}), &provider, "claude-x", "claude-x");
        assert_eq!(
            bare,
            "schema = 1\n\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-x\" }\n\
             triage = { provider = \"anthropic\", model = \"claude-x\" }\n"
        );
    }
}
