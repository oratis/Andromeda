//! `andromeda setup` on a terminal (F01 §3.2, §3.1): the four-step wizard
//! on a first run, the menu once something is configured.
//!
//! - **First run** = no enabled provider has its key stored, and no `chat`
//!   route is written (`GET /v2/models/providers`, `GET /v2/models/routes`;
//!   nothing is kept locally, T10 §4.11).
//! - **Step 1**: providers, by number, several separated by commas; one not
//!   enabled is enabled with the routes in step 4 (only while the
//!   providers file holds no override: the wizard rewrites none).
//! - **Step 2**: each key typed without echo, stored (`source: tty`) and
//!   probed; a failed probe offers `r` (type it again), `k` (keep it and go
//!   on) or `s` (delete it and skip the provider).
//! - **Step 3**: the default provider (when several have keys), then its
//!   models from the probe's `models_sample`, filtered by the provider's
//!   `models` patterns, 20 to a page, filtered by a keyword, or typed by
//!   hand (`m`); the strong tier's default is the registry's suggestion
//!   when the list has it, the small tier's is the strong model. A model
//!   LISA cannot route to the provider is refused; one the provider does
//!   not list needs a `y`.
//! - **Step 4**: what the new generation holds, `[Y/n]`, then the routes
//!   (and the enabling) as the operator's change, said as `setup
//!   --non-interactive` says it.
//! - Ended early (end of input, an empty answer where one is needed, or
//!   `n` at step 4): the keys stay, no routes are written, and what was
//!   done and what to run next are said.
//! - **Menu**: the providers and routes now, then `1` add a provider (steps
//!   1 and 2), `2` change the default model (steps 3 and 4, the models from
//!   a fresh probe), `3` test every key (`keys test`), `q` quit.

use std::io::Write as _;

use andromeda_core::ProviderId;
use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use serde_json::Value;

use super::{Choice, Context, no_overrides, not_stopped, probe, unclear, unreadable, write_routes};
use crate::client::{Client, Method};
use crate::cmd::keys::{self, failed, note};
use crate::failure::{CliError, exit};
use crate::messages::{DoctorMsg, KeysMsg, Msg};
use crate::output::{Output, sanitize_line};

/// A page of the model list.
const PAGE: usize = 20;

/// Why the wizard stops before step 4 wrote anything: the keys stored so
/// far stay.
struct Ended;

/// Runs `setup` on a terminal.
///
/// # Errors
/// The command's [`CliError`], with T10 §4.4's exit code.
pub(crate) fn run(context: &Context) -> Result<(), CliError> {
    let output = context.output;
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(failed(output, exit::USAGE, &KeysMsg::SetupNeedsTerminal));
    }
    keys::no_core_dumps();
    let client = context.client();
    not_stopped(context, &client)?;
    let mut state = State::read(context, &client)?;
    header(context, &client, &state)?;
    if state.first_run() {
        let mut stored = Vec::new();
        let outcome = wizard(context, &client, &state, &mut stored);
        return finish(output, outcome, &stored);
    }
    loop {
        state.show(output)?;
        let _ = output.line(&Msg::Keys(KeysMsg::WizardMenu));
        let answer = match ask(output, &KeysMsg::WizardMenuPrompt) {
            Ok(answer) => answer,
            Err(Ended) => return Ok(()),
        };
        let mut stored = Vec::new();
        let outcome = match answer.as_str() {
            "1" => add_providers(context, &client, &state, &mut stored).map(|_| None),
            "2" => change_model(context, &client, &state),
            "3" => {
                if let Err(error) = keys::test_all(context) {
                    let _ = writeln!(std::io::stderr(), "{}", error.message);
                }
                Ok(None)
            }
            "q" | "Q" => return Ok(()),
            _ => {
                note(output, KeysMsg::WizardBadChoice);
                Ok(None)
            }
        };
        match outcome {
            Ok(Some(done)) => return done,
            Ok(None) => state = State::read(context, &client)?,
            Err(Ended) => return finish(output, Err(Ended), &stored),
        }
    }
}

/// The providers and routes andromedad reports now.
struct State {
    providers: Vec<Value>,
    view: Value,
}

impl State {
    fn read(context: &Context, client: &Client) -> Result<Self, CliError> {
        let output = context.output;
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
        let providers = served("/v2/models/providers")?["providers"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let view = served("/v2/models/routes")?;
        if let Some(field) = unreadable(&view) {
            return Err(unclear(output, field, None, false));
        }
        Ok(Self { providers, view })
    }

    /// F01 §3.1.
    fn first_run(&self) -> bool {
        let keyed = self
            .providers
            .iter()
            .any(|entry| entry["enabled"] == true && entry["secret_present"] == true);
        let routed = self.view["routes"].as_array().is_some_and(|routes| {
            routes
                .iter()
                .any(|route| route["purpose"] == "chat" && route["inherited"] == false)
        });
        !keyed && !routed
    }

    fn keyed(&self) -> Vec<&Value> {
        self.providers
            .iter()
            .filter(|entry| entry["enabled"] == true && entry["secret_present"] == true)
            .collect()
    }

    /// The menu's picture of what is configured.
    fn show(&self, output: Output) -> Result<(), CliError> {
        for entry in &self.providers {
            output.line(&Msg::Keys(KeysMsg::WizardCurrentProvider {
                id: text(&entry["id"]),
                key: entry["secret_present"] == true,
                enabled: entry["enabled"] == true,
            }))?;
        }
        for route in self.view["routes"].as_array().into_iter().flatten() {
            if route["inherited"] == false {
                output.line(&Msg::Keys(KeysMsg::WizardCurrentRoute {
                    purpose: text(&route["purpose"]),
                    provider: text(&route["provider"]),
                    model: text(&route["model"]),
                }))?;
            }
        }
        Ok(())
    }
}

fn text(value: &Value) -> String {
    value.as_str().map(sanitize_line).unwrap_or_default()
}

/// The version, who is asking, the posture (never changed here) and what
/// is configured.
fn header(context: &Context, client: &Client, state: &State) -> Result<(), CliError> {
    let output = context.output;
    output.line(&Msg::Keys(KeysMsg::WizardTitle {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        first: state.first_run(),
    }))?;
    if let Ok(whoami) = client.send(Method::Get, "/v2/whoami", None) {
        output.line(&Msg::Keys(KeysMsg::WizardIdentity {
            principal: text(&whoami["principal"]),
            uid: whoami["uid"].as_u64(),
        }))?;
    }
    if let Ok(answer) = client.send(Method::Get, "/v2/posture", None) {
        let posture = &answer["posture"];
        let field = |key: &str| posture[key].as_str().map(sanitize_line);
        output.line(&Msg::Doctor(DoctorMsg::PostureLine {
            kind: field("kind"),
            boundary: field("boundary"),
            separation: field("principal_separation"),
            egress: field("egress_control"),
        }))?;
        // Where the install layout keeps andromedad's configuration
        // (`ANDROMEDA_CONFIG` first, as `rescue` reads it).
        let config = std::env::var_os("ANDROMEDA_CONFIG")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
                Paths::for_layout(&layout)
                    .ok()
                    .map(|paths| paths.config_file())
            });
        if let Some(config) = config {
            output.line(&Msg::Keys(KeysMsg::WizardPostureNote {
                config: sanitize_line(&config.to_string_lossy()),
            }))?;
        }
    }
    let routed = state.view["routes"].as_array().is_some_and(|routes| {
        routes
            .iter()
            .any(|route| route["purpose"] == "chat" && route["inherited"] == false)
    });
    output.line(&Msg::Keys(KeysMsg::WizardState {
        keys: state.keyed().len(),
        routed,
    }))
}

/// A line typed after `prompt` (on stderr), trimmed; end of input ends
/// the wizard.
fn ask(output: Output, prompt: &KeysMsg) -> Result<String, Ended> {
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::Keys(prompt.clone())).as_bytes());
    let _ = stderr.flush();
    let line = keys::read_stdin(1024, true).map_err(|_| Ended)?;
    if line.is_empty() {
        return Err(Ended);
    }
    Ok(String::from_utf8_lossy(&line).trim().to_owned())
}

/// Steps 1 to 4: what the change came to, or ended before it.
fn wizard(
    context: &Context,
    client: &Client,
    state: &State,
    stored: &mut Vec<String>,
) -> Result<Result<(), CliError>, Ended> {
    let keyed = add_providers(context, client, state, stored)?;
    let Some(choice) = choose(context.output, state, &keyed)? else {
        return Err(Ended);
    };
    confirm_and_apply(context, client, state, &choice)?.ok_or(Ended)
}

/// Steps 1 and 2: the providers chosen, each with its key stored (and the
/// probe's result, `None` when andromedad does not probe yet).
fn add_providers(
    context: &Context,
    client: &Client,
    state: &State,
    stored: &mut Vec<String>,
) -> Result<Vec<(Value, Option<Value>)>, Ended> {
    let output = context.output;
    let _ = output.line(&Msg::Keys(KeysMsg::WizardStep { step: 1, total: 4 }));
    for (index, entry) in state.providers.iter().enumerate() {
        let _ = output.line(&Msg::Keys(KeysMsg::WizardProviderRow {
            index: index + 1,
            display: text(&entry["display_name"]),
            id: text(&entry["id"]),
            enabled: entry["enabled"] == true,
        }));
    }
    let chosen: Vec<Value> = loop {
        let answer = ask(output, &KeysMsg::WizardChooseProviders)?;
        let picked: Option<Vec<Value>> = answer
            .split(',')
            .map(|part| {
                part.trim()
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|i| state.providers.get(i).cloned())
            })
            .collect();
        match picked {
            Some(picked) if !picked.is_empty() => break picked,
            _ => note(output, KeysMsg::WizardBadChoice),
        }
    };
    let _ = output.line(&Msg::Keys(KeysMsg::WizardStep { step: 2, total: 4 }));
    let mut keyed = Vec::new();
    for entry in chosen {
        let Ok(provider) = ProviderId::new(entry["id"].as_str().unwrap_or_default()) else {
            continue;
        };
        let Some(secret) = entry["secret"].as_str().map(str::to_owned) else {
            let _ = output.line(&Msg::Keys(KeysMsg::WizardNoKeyNeeded {
                provider: provider.to_string(),
            }));
            keyed.push((entry, None));
            continue;
        };
        if let Key::Kept(result) = enter_key(context, client, &provider, &entry, &secret, stored)? {
            keyed.push((entry, result));
        }
    }
    Ok(keyed)
}

/// What became of one provider's key in step 2.
enum Key {
    /// Stored, with the probe's result (`None`: andromedad does not probe).
    Kept(Option<Value>),
    /// Deleted, and the provider skipped.
    Skipped,
}

/// One provider's key, typed, stored and probed until it passes, is kept,
/// or is deleted.
fn enter_key(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
    entry: &Value,
    secret: &str,
    stored: &mut Vec<String>,
) -> Result<Key, Ended> {
    let output = context.output;
    let display = text(&entry["display_name"]);
    loop {
        let key = keys::read_typed(output, Some(&display)).map_err(|_| Ended)?;
        let body = keys::put_body(&key, "tty");
        drop(key);
        let put =
            context.request_bytes(client, Method::Put, &format!("/v2/secrets/{secret}"), &body);
        let created = match put {
            Ok(answer) => answer["created"] != false,
            Err(error) => {
                let _ = writeln!(std::io::stderr(), "{}", error.message);
                return Err(Ended);
            }
        };
        if !stored.iter().any(|name| name == secret) {
            stored.push(secret.to_owned());
        }
        let _ = output.line(&Msg::Keys(KeysMsg::Stored {
            name: Some(secret.to_owned()),
            created,
        }));
        let result = match probe(context, client, provider, None) {
            Ok(result) => result,
            Err(error) => {
                let _ = writeln!(std::io::stderr(), "{}", error.message);
                None
            }
        };
        let Some(probed) = &result else {
            return Ok(Key::Kept(None));
        };
        if probed["ok"] == true {
            let _ = output.line(&Msg::Keys(KeysMsg::ProbePassed {
                provider: provider.to_string(),
                status: keys::status_of(probed),
                latency_ms: probed["latency_ms"].as_u64(),
            }));
            return Ok(Key::Kept(result));
        }
        note(output, keys::probe_failure(provider, probed));
        let _ = output.line(&Msg::Keys(KeysMsg::WizardRetryOptions {
            provider: provider.to_string(),
        }));
        loop {
            let answer = ask(output, &KeysMsg::WizardRetryPrompt)?;
            match answer.as_str() {
                "" | "r" | "R" => break,
                "k" | "K" => return Ok(Key::Kept(result)),
                "s" | "S" => {
                    // ADR 0007: a key andromedad did not delete is still
                    // stored, and is said to be when the wizard ends.
                    match client.send(Method::Delete, &format!("/v2/secrets/{secret}"), None) {
                        Ok(_) => stored.retain(|name| name != secret),
                        Err(error) => {
                            let error = CliError::from_client(&error, client, output);
                            let _ = writeln!(std::io::stderr(), "{}", error.message);
                        }
                    }
                    return Ok(Key::Skipped);
                }
                _ => note(output, KeysMsg::WizardBadChoice),
            }
        }
    }
}

/// Step 3: the default provider and its strong and small models; `None`
/// when no chosen provider has a key.
fn choose(
    output: Output,
    state: &State,
    keyed: &[(Value, Option<Value>)],
) -> Result<Option<Choice>, Ended> {
    if keyed.is_empty() {
        note(output, KeysMsg::WizardNoKeyedProvider);
        return Ok(None);
    }
    let _ = output.line(&Msg::Keys(KeysMsg::WizardStep { step: 3, total: 4 }));
    let (entry, result) = if keyed.len() == 1 {
        &keyed[0]
    } else {
        let names: Vec<String> = keyed.iter().map(|(entry, _)| text(&entry["id"])).collect();
        let _ = output.line(&Msg::Keys(KeysMsg::WizardDefaultProvider { names }));
        loop {
            let answer = ask(output, &KeysMsg::WizardDefaultPrompt)?;
            let index = if answer.is_empty() {
                Some(0)
            } else {
                answer.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
            };
            match index.and_then(|i| keyed.get(i)) {
                Some(pick) => break pick,
                None => note(output, KeysMsg::WizardBadChoice),
            }
        }
    };
    let Ok(provider) = ProviderId::new(entry["id"].as_str().unwrap_or_default()) else {
        return Ok(None);
    };
    // Said before any model is chosen: enabling is refused when the
    // providers file holds overrides setup would have to rewrite.
    let enable = entry["enabled"] != true;
    if enable && !no_overrides(&state.providers) {
        note(
            output,
            KeysMsg::WizardCannotEnable {
                provider: provider.to_string(),
            },
        );
        return Ok(None);
    }
    let models = listed_models(entry, result.as_ref());
    let suggested = |tier: &str| {
        entry["suggested"][tier]
            .as_str()
            .filter(|m| !m.is_empty())
            .map(str::to_owned)
    };
    let strong_default = suggested("strong")
        .filter(|m| models.is_none() || models.as_ref().is_some_and(|l| l.contains(m)));
    let strong = pick_model(
        output,
        &provider,
        entry,
        models.as_deref(),
        (strong_default.as_deref(), suggested("strong").as_deref()),
        true,
    )?;
    let small = pick_model(
        output,
        &provider,
        entry,
        models.as_deref(),
        (Some(&strong), suggested("small").as_deref()),
        false,
    )?;
    Ok(Some(Choice {
        provider,
        strong,
        small,
        enable,
    }))
}

/// The probe's models, kept to those the provider's `models` patterns
/// allow (exact, or a trailing `*`); `None` when the probe gave none.
fn listed_models(entry: &Value, result: Option<&Value>) -> Option<Vec<String>> {
    let sample = result?["models_sample"].as_array()?;
    let patterns: Vec<&str> = entry["models"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let allowed = |model: &str| {
        patterns.is_empty()
            || patterns
                .iter()
                .any(|pattern| match pattern.strip_suffix('*') {
                    Some(prefix) => model.starts_with(prefix),
                    None => model == *pattern,
                })
    };
    let models: Vec<String> = sample
        .iter()
        .filter_map(Value::as_str)
        .filter(|model| allowed(model))
        .map(sanitize_line)
        .collect();
    (!models.is_empty()).then_some(models)
}

/// One tier's model: from the list (by number, a page at a time, or a
/// keyword that filters it), typed by hand (`m`), or the default on Enter;
/// `defaults` is the default and the release's recommendation.
fn pick_model(
    output: Output,
    provider: &ProviderId,
    entry: &Value,
    models: Option<&[String]>,
    defaults: (Option<&str>, Option<&str>),
    strong: bool,
) -> Result<String, Ended> {
    let (default, recommended) = defaults;
    let mut filter = String::new();
    let mut page = 0;
    loop {
        let shown: Vec<&String> = models
            .unwrap_or_default()
            .iter()
            .filter(|model| filter.is_empty() || model.to_lowercase().contains(&filter))
            .collect();
        page = show_models(
            output,
            provider,
            models.is_some(),
            &shown,
            page,
            recommended,
        );
        let default_index = default
            .and_then(|d| shown.iter().position(|m| m.as_str() == d))
            .map(|i| i + 1);
        let prompt = if strong {
            KeysMsg::WizardStrongPrompt {
                default: default_index,
            }
        } else {
            KeysMsg::WizardSmallPrompt
        };
        let answer = if models.is_some() {
            ask(output, &prompt)?
        } else {
            String::from("m")
        };
        let model = match answer.as_str() {
            "" => {
                let Some(default) = default else {
                    note(output, KeysMsg::WizardBadChoice);
                    continue;
                };
                default.to_owned()
            }
            "m" | "M" => ask(output, &KeysMsg::WizardManualPrompt)?,
            "n" | "N" => {
                page += 1;
                continue;
            }
            "p" | "P" => {
                page = page.saturating_sub(1);
                continue;
            }
            number if number.chars().all(|c| c.is_ascii_digit()) => {
                let picked = number
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|i| shown.get(i));
                let Some(model) = picked else {
                    note(output, KeysMsg::WizardBadChoice);
                    continue;
                };
                (*model).clone()
            }
            keyword => {
                filter = keyword.to_lowercase();
                page = 0;
                continue;
            }
        };
        if !model.is_empty() && acceptable(output, provider, entry, models, &model)? {
            return Ok(model);
        }
    }
}

/// Shows a page of the (filtered) list, or says there is none; returns
/// the page shown, kept in range.
fn show_models(
    output: Output,
    provider: &ProviderId,
    listed: bool,
    shown: &[&String],
    page: usize,
    recommended: Option<&str>,
) -> usize {
    if !listed {
        let _ = output.line(&Msg::Keys(KeysMsg::WizardModelListUnavailable {
            provider: provider.to_string(),
        }));
        return 0;
    }
    let pages = shown.len().div_ceil(PAGE).max(1);
    let page = page.min(pages - 1);
    let _ = output.line(&Msg::Keys(KeysMsg::WizardModelListTitle {
        provider: provider.to_string(),
        count: shown.len(),
        page: page + 1,
        pages,
    }));
    for (index, model) in shown.iter().enumerate().skip(page * PAGE).take(PAGE) {
        let _ = output.line(&Msg::Keys(KeysMsg::WizardModelRow {
            index: index + 1,
            model: (*model).clone(),
            recommended: recommended == Some(model.as_str()),
        }));
    }
    let _ = output.line(&Msg::Keys(KeysMsg::WizardModelHint));
    page
}

/// Whether `model` may be routed: LISA can route it to the provider (T05
/// §4.5.3), and one the provider does not list is confirmed.
fn acceptable(
    output: Output,
    provider: &ProviderId,
    entry: &Value,
    models: Option<&[String]>,
    model: &str,
) -> Result<bool, Ended> {
    let prefix = match entry["family"].as_str() {
        Some("anthropic") => Some("claude-"),
        Some("gemini") => Some("gemini-"),
        _ => None,
    };
    if let Some(prefix) = prefix
        && !model.starts_with(prefix)
    {
        note(
            output,
            KeysMsg::WizardUnroutable {
                provider: provider.to_string(),
                prefix: prefix.to_owned(),
            },
        );
        return Ok(false);
    }
    if let Some(models) = models
        && !models.iter().any(|listed| listed == model)
    {
        let answer = ask(
            output,
            &KeysMsg::WizardNotListed {
                provider: provider.to_string(),
                model: sanitize_line(model),
            },
        )?;
        return Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"));
    }
    Ok(true)
}

/// Step 4: what the new generation holds, `[Y/n]`, then the change.
/// `Ok(Some(..))` when the command is done (applied or refused).
fn confirm_and_apply(
    context: &Context,
    client: &Client,
    state: &State,
    choice: &Choice,
) -> Result<Option<Result<(), CliError>>, Ended> {
    let output = context.output;
    let _ = output.line(&Msg::Keys(KeysMsg::WizardStep { step: 4, total: 4 }));
    let provider = choice.provider.to_string();
    let _ = output.line(&Msg::Keys(KeysMsg::WizardPlanTitle));
    let _ = output.line(&Msg::Keys(KeysMsg::WizardPlanStrong {
        provider: provider.clone(),
        model: sanitize_line(&choice.strong),
    }));
    let _ = output.line(&Msg::Keys(KeysMsg::WizardPlanSmall {
        provider: provider.clone(),
        model: sanitize_line(&choice.small),
    }));
    if choice.enable {
        let _ = output.line(&Msg::Keys(KeysMsg::WizardPlanEnable { provider }));
    }
    let _ = output.line(&Msg::Keys(KeysMsg::WizardPlanRestart));
    let answer = ask(output, &KeysMsg::WizardConfirm)?;
    if answer.eq_ignore_ascii_case("n") || answer.eq_ignore_ascii_case("no") {
        return Err(Ended);
    }
    if !answer.is_empty()
        && !answer.eq_ignore_ascii_case("y")
        && !answer.eq_ignore_ascii_case("yes")
    {
        return Err(Ended);
    }
    let done = write_routes(output, client, &state.view, choice)
        .map_err(|not| not.error)
        .and_then(|(change, generation)| {
            output.line(&Msg::Keys(KeysMsg::WizardActivated { generation, change }))?;
            output.line(&Msg::Keys(KeysMsg::WizardDone))
        });
    Ok(Some(done))
}

/// The menu's `2`: steps 3 and 4 among the providers with keys, their
/// models from a fresh probe.
fn change_model(
    context: &Context,
    client: &Client,
    state: &State,
) -> Result<Option<Result<(), CliError>>, Ended> {
    let keyed: Vec<(Value, Option<Value>)> = state
        .keyed()
        .into_iter()
        .map(|entry| {
            let result = ProviderId::new(entry["id"].as_str().unwrap_or_default())
                .ok()
                .and_then(|provider| probe(context, client, &provider, None).ok().flatten());
            (entry.clone(), result)
        })
        .collect();
    let Some(choice) = choose(context.output, state, &keyed)? else {
        return Ok(None);
    };
    confirm_and_apply(context, client, state, &choice)
}

/// How the wizard ends: done, or ended early with the keys kept and what
/// to run next.
fn finish(
    output: Output,
    outcome: Result<Result<(), CliError>, Ended>,
    stored: &[String],
) -> Result<(), CliError> {
    if let Ok(done) = outcome {
        return done;
    }
    let _ = output.line(&Msg::Keys(KeysMsg::WizardEnded {
        stored: stored.to_vec(),
    }));
    Err(failed(output, exit::RUNTIME, &KeysMsg::Cancelled))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_model_list_keeps_what_the_provider_allows() {
        let entry = json!({"models": ["claude-*", "exact-one"]});
        let result = json!({"models_sample": ["claude-a", "gpt-x", "exact-one", "exact-one-more"]});
        assert_eq!(
            listed_models(&entry, Some(&result)),
            Some(vec!["claude-a".to_owned(), "exact-one".to_owned()])
        );
        assert_eq!(listed_models(&entry, None), None);
        assert_eq!(
            listed_models(
                &json!({"models": []}),
                Some(&json!({"models_sample": ["a"]}))
            ),
            Some(vec!["a".to_owned()])
        );
        assert_eq!(
            listed_models(&entry, Some(&json!({"models_sample": ["gpt-x"]}))),
            None
        );
    }
}
