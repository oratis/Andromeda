//! `andromeda setup` on a terminal (F01 §3.2, §3.1): the four-step wizard
//! on a first run, the menu once something is configured.
//!
//! - **First run** = no enabled provider has its key stored, and no `chat`
//!   route is written (`GET /v2/models/providers`, `GET /v2/models/routes`,
//!   both read as ADR 0007 asks; nothing is kept locally, T10 §4.11).
//! - **Step 1**: providers, by number, several separated by commas. One not
//!   enabled is enabled in step 4 when it becomes the default provider, and
//!   only over the factory's providers file ([`enable_refusal`] first, the
//!   change's preview last). Without full principal separation enabling
//!   needs an approval: the change is left waiting (still proven first),
//!   with the approval and the apply to run, which step 1 says.
//! - **Step 2**: each key typed without echo (one already stored only after
//!   a `[y/N]`), stored (`source: tty`) and probed; a failed probe, or one
//!   that could not be made, offers `r` (type it again), `k` (keep it and go
//!   on) or `s` (delete it and skip the provider).
//! - **Step 3**: the default provider (when several are left), then its
//!   models from the probe's `models_sample`, filtered by the provider's
//!   `models` patterns, 20 to a page, filtered by a keyword, or typed by
//!   hand (`m`); the strong tier's default is the registry's suggestion
//!   when the list has it, the small tier's is the strong model. A model
//!   LISA cannot route to the provider is refused; one the list lacks is
//!   probed by name (the sample holds at most 50) and needs a `y` unless
//!   the provider lists it.
//! - **Step 4**: what the new generation holds, `[Y/n]`, then the routes
//!   (and the enabling) as the operator's change, said as `setup
//!   --non-interactive` says it.
//! - **Ended early** (end of input, `n` at step 4, or nothing left to
//!   route): the keys stay, no routes are written, and one message says
//!   which keys stay and what to run next. A failed request or a refusal
//!   says why, with T10 §4.4's exit, and the same.
//! - **Menu**: the providers and routes now, then `1` add a provider (steps
//!   1 and 2: storing a key enables nothing), `2` change the default model
//!   (steps 3 and 4 among the providers with a key or needing none, the
//!   models from a fresh probe), `3` test every key (`keys test`), `q` quit.

use std::io::Write as _;

use andromeda_core::ProviderId;
use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use serde_json::Value;

use super::{
    Choice, Context, enable_refusal, not_stopped, probe, unclear, unreadable, unreadable_providers,
    write_routes,
};
use crate::client::{Client, Method};
use crate::cmd::keys::{self, failed, note};
use crate::failure::{CliError, exit};
use crate::messages::{DoctorMsg, KeysMsg, Msg};
use crate::output::{Output, sanitize_line};

/// A page of the model list.
const PAGE: usize = 20;

/// The longest answer read as one; a longer line is dropped whole.
const LINE: usize = 1024;

/// Why the wizard stops before step 4 wrote anything; the keys stored so
/// far stay either way.
enum Halt {
    /// End of input, `n` at step 4, or nothing left to route.
    Ended,
    /// A request failed or a check refused: said, with its exit.
    Failed(CliError),
}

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
        let Ok(answer) = ask(output, &KeysMsg::WizardMenuPrompt) else {
            return Ok(());
        };
        let mut stored = Vec::new();
        let outcome = match answer.as_str() {
            "1" => add_providers(context, &client, &state, &mut stored, true).map(|_| None),
            "2" => change_model(context, &client, &state),
            "3" => {
                if let Err(error) = keys::test_all(context) {
                    say(&error);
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
            Err(halt) => return finish(output, Err(halt), &stored),
        }
    }
}

/// The providers and routes andromedad reports now, and the posture.
struct State {
    /// `GET /v2/models/providers` as answered.
    listing: Value,
    providers: Vec<Value>,
    view: Value,
    posture: Option<Value>,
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
        let listing = served("/v2/models/providers")?;
        if let Some(field) = unreadable_providers(&listing) {
            return Err(unclear(output, field, None, false));
        }
        let providers = listing["providers"].as_array().cloned().unwrap_or_default();
        let view = served("/v2/models/routes")?;
        if let Some(field) = unreadable(&view) {
            return Err(unclear(output, field, None, false));
        }
        let posture = client
            .send(Method::Get, "/v2/posture", None)
            .ok()
            .map(|answer| answer["posture"].clone());
        Ok(Self {
            listing,
            providers,
            view,
            posture,
        })
    }

    /// F01 §3.1.
    fn first_run(&self) -> bool {
        self.keyed().is_empty() && !self.routed()
    }

    fn routed(&self) -> bool {
        self.view["routes"].as_array().is_some_and(|routes| {
            routes
                .iter()
                .any(|route| route["purpose"] == "chat" && route["inherited"] == false)
        })
    }

    /// The enabled providers whose key is stored.
    fn keyed(&self) -> Vec<&Value> {
        self.providers
            .iter()
            .filter(|entry| entry["enabled"] == true && entry["secret_present"] == true)
            .collect()
    }

    /// What the menu's `2` can route to: a provider whose key is stored,
    /// or one that needs none (`secret` is `null`), enabled or not.
    fn routable(&self) -> Vec<&Value> {
        self.providers
            .iter()
            .filter(|entry| entry["secret_present"] == true || entry["secret"].is_null())
            .collect()
    }

    /// The posture's principal separation, when andromedad says it.
    fn separation(&self) -> Option<String> {
        self.posture.as_ref()?["principal_separation"]
            .as_str()
            .map(sanitize_line)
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

/// A failure the wizard goes on after, on stderr.
fn say(error: &CliError) {
    let _ = writeln!(std::io::stderr(), "{}", error.message);
}

fn yes(answer: &str) -> bool {
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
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
    if let Some(posture) = &state.posture {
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
    output.line(&Msg::Keys(KeysMsg::WizardState {
        keys: state.keyed().len(),
        routed: state.routed(),
    }))
}

/// A line typed after `prompt` (on stderr), trimmed; end of input ends
/// the wizard. A line longer than [`LINE`] is read to its end and dropped,
/// so its rest is not taken for the next answer.
fn ask(output: Output, prompt: &KeysMsg) -> Result<String, Halt> {
    loop {
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(output.render(&Msg::Keys(prompt.clone())).as_bytes());
        let _ = stderr.flush();
        let line = keys::read_stdin(LINE, true).map_err(|_| Halt::Ended)?;
        if line.is_empty() {
            return Err(Halt::Ended);
        }
        if line.ends_with(b"\n") || line.len() < LINE {
            return Ok(String::from_utf8_lossy(&line).trim().to_owned());
        }
        loop {
            let rest = keys::read_stdin(LINE, true).map_err(|_| Halt::Ended)?;
            if rest.is_empty() || rest.ends_with(b"\n") {
                break;
            }
        }
        note(output, KeysMsg::WizardBadChoice);
    }
}

/// Steps 1 to 4: what the change came to, or why the wizard stopped.
fn wizard(
    context: &Context,
    client: &Client,
    state: &State,
    stored: &mut Vec<String>,
) -> Result<Result<(), CliError>, Halt> {
    let keyed = add_providers(context, client, state, stored, false)?;
    let Some(choice) = choose(context, client, state, &keyed, !stored.is_empty())? else {
        return Err(Halt::Ended);
    };
    confirm_and_apply(context, client, state, &choice)
}

/// Steps 1 and 2: the providers chosen, each with its key stored (and the
/// probe's result, when there is one). `menu`: the menu's `1`, which has
/// no step 4, so it enables nothing.
fn add_providers(
    context: &Context,
    client: &Client,
    state: &State,
    stored: &mut Vec<String>,
    menu: bool,
) -> Result<Vec<(Value, Option<Value>)>, Halt> {
    let output = context.output;
    let _ = output.line(&Msg::Keys(KeysMsg::WizardStep { step: 1, total: 4 }));
    for (index, entry) in state.providers.iter().enumerate() {
        let _ = output.line(&Msg::Keys(KeysMsg::WizardProviderRow {
            index: index + 1,
            display: text(&entry["display_name"]),
            id: text(&entry["id"]),
            enabled: entry["enabled"] == true,
            menu,
        }));
    }
    if !menu {
        warn_enabling(output, state, state.providers.iter());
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
        // `unreadable_providers` let through a valid name or an explicit
        // `null` only, and only `null` means no key (ADR 0007).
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

/// Enabling is a Ring 1 loosening (T05 §4.4.4): T02 lets it through
/// without asking only under full principal separation, so when one of
/// `offered` is not enabled and the separation is not full, it is said
/// before anything is chosen (#435 review: step 1 and the menu's `2`).
fn warn_enabling<'a>(output: Output, state: &State, mut offered: impl Iterator<Item = &'a Value>) {
    if offered.any(|entry| entry["enabled"] != true)
        && let Some(separation) = state.separation()
        && separation != "full"
    {
        note(output, KeysMsg::WizardEnableNeedsApproval { separation });
    }
}

/// What became of one provider's key in step 2.
enum Key {
    /// Stored, with the probe's result: `None` when there is none
    /// (andromedad does not probe, or the probe could not be made and the
    /// key was kept).
    Kept(Option<Value>),
    /// Deleted (or, if andromedad would not, said to be still stored), and
    /// the provider skipped.
    Skipped,
}

/// One provider's key: one already stored is replaced only after a
/// `[y/N]` (T10 §4.6.1); a typed one is stored and probed until it
/// passes, is kept, or is deleted.
fn enter_key(
    context: &Context,
    client: &Client,
    provider: &ProviderId,
    entry: &Value,
    secret: &str,
    stored: &mut Vec<String>,
) -> Result<Key, Halt> {
    let output = context.output;
    if entry["secret_present"] == true && !stored.iter().any(|name| name == secret) {
        let replace = KeysMsg::ReplacePrompt {
            name: secret.to_owned(),
            set_at: None,
        };
        if !yes(&ask(output, &replace)?) {
            note(
                output,
                KeysMsg::WizardKeepsKey {
                    name: secret.to_owned(),
                },
            );
            let result = match probe(context, client, provider, None) {
                Ok(result) => result,
                Err(error) => {
                    say(&error);
                    None
                }
            };
            if let Some(probed) = &result {
                report_probe(output, provider, probed);
            }
            return Ok(Key::Kept(result));
        }
    }
    let display = text(&entry["display_name"]);
    loop {
        let key = keys::read_typed(output, Some(&display)).map_err(|_| Halt::Ended)?;
        let body = keys::put_body(&key, "tty");
        drop(key);
        let path = format!("/v2/secrets/{secret}");
        // A failed PUT ends the wizard with its own exit (T10 §4.4).
        let created = match context.request_bytes(client, Method::Put, &path, &body) {
            Ok(answer) => answer["created"] != false,
            Err(error) => return Err(Halt::Failed(error)),
        };
        if !stored.iter().any(|name| name == secret) {
            stored.push(secret.to_owned());
        }
        let _ = output.line(&Msg::Keys(KeysMsg::Stored {
            name: Some(secret.to_owned()),
            created,
        }));
        let failed_probe = match probe(context, client, provider, None) {
            Ok(None) => return Ok(Key::Kept(None)),
            Ok(Some(probed)) if probed["ok"] == true => {
                report_probe(output, provider, &probed);
                return Ok(Key::Kept(Some(probed)));
            }
            Ok(Some(probed)) => {
                report_probe(output, provider, &probed);
                Some(probed)
            }
            // Not "andromedad does not probe": the key is untested, and
            // the choice is the operator's (#435 review).
            Err(error) => {
                say(&error);
                None
            }
        };
        let _ = output.line(&Msg::Keys(KeysMsg::WizardRetryOptions {
            provider: provider.to_string(),
        }));
        loop {
            let answer = ask(output, &KeysMsg::WizardRetryPrompt)?;
            match answer.as_str() {
                "" | "r" | "R" => break,
                "k" | "K" => return Ok(Key::Kept(failed_probe)),
                "s" | "S" => {
                    delete_key(output, client, secret, stored);
                    return Ok(Key::Skipped);
                }
                _ => note(output, KeysMsg::WizardBadChoice),
            }
        }
    }
}

/// A probe's result, said: passed, or why not.
fn report_probe(output: Output, provider: &ProviderId, probed: &Value) {
    if probed["ok"] == true {
        let _ = output.line(&Msg::Keys(KeysMsg::ProbePassed {
            provider: provider.to_string(),
            status: keys::status_of(probed),
            latency_ms: probed["latency_ms"].as_u64(),
        }));
    } else {
        note(output, keys::probe_failure(provider, probed));
    }
}

/// `s`: the key deleted; ADR 0007, one andromedad did not delete is said
/// to be still stored, and stays in what the end of the wizard names.
fn delete_key(output: Output, client: &Client, secret: &str, stored: &mut Vec<String>) {
    match client.send(Method::Delete, &format!("/v2/secrets/{secret}"), None) {
        Ok(_) => stored.retain(|name| name != secret),
        Err(error) => {
            say(&CliError::from_client(&error, client, output));
            note(
                output,
                KeysMsg::WizardKeyNotDeleted {
                    name: secret.to_owned(),
                },
            );
        }
    }
}

/// Step 3: the default provider and its strong and small models; `None`
/// when there is no provider to route to. `stored`: this command stored a
/// key, so the outcome says it stays.
fn choose(
    context: &Context,
    client: &Client,
    state: &State,
    keyed: &[(Value, Option<Value>)],
    stored: bool,
) -> Result<Option<Choice>, Halt> {
    let output = context.output;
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
    // Said before any model is chosen: enabling replaces the whole
    // providers file, so it is refused unless the view shows nothing
    // there to lose (#435 review; the preview proves the rest).
    let enable = entry["enabled"] != true;
    if enable && let Some(refusal) = enable_refusal(output, &state.listing, &state.view, &provider)
    {
        return Err(Halt::Failed(refusal));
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
    let tier = Tier {
        context,
        client,
        provider: &provider,
        entry,
        models: models.as_deref(),
    };
    let strong = tier.pick(
        (strong_default.as_deref(), suggested("strong").as_deref()),
        true,
    )?;
    let small = tier.pick((Some(&strong), suggested("small").as_deref()), false)?;
    Ok(Some(Choice {
        provider,
        strong,
        small,
        enable,
        stored,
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

/// What choosing a tier's model reads: the provider, its registry entry,
/// and the (filtered) model list.
struct Tier<'a> {
    context: &'a Context,
    client: &'a Client,
    provider: &'a ProviderId,
    entry: &'a Value,
    models: Option<&'a [String]>,
}

impl Tier<'_> {
    /// One tier's model: from the list (by number, a page at a time, or a
    /// keyword that filters it), typed by hand (`m`), or the default on
    /// Enter; `defaults` is the default and the release's recommendation.
    fn pick(&self, defaults: (Option<&str>, Option<&str>), strong: bool) -> Result<String, Halt> {
        let output = self.context.output;
        let (default, recommended) = defaults;
        let mut filter = String::new();
        let mut page = 0;
        loop {
            let shown: Vec<&String> = self
                .models
                .unwrap_or_default()
                .iter()
                .filter(|model| filter.is_empty() || model.to_lowercase().contains(&filter))
                .collect();
            page = show_models(
                output,
                self.provider,
                self.models.is_some(),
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
            let answer = if self.models.is_some() {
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
            if !model.is_empty() && self.acceptable(&model)? {
                return Ok(model);
            }
        }
    }

    /// Whether `model` may be routed: LISA can route it to the provider
    /// (T05 §4.5.3); one the list lacks is probed by name (the sample holds
    /// at most 50, T05 §4.11.3), and confirmed unless the provider lists
    /// it.
    fn acceptable(&self, model: &str) -> Result<bool, Halt> {
        let output = self.context.output;
        let prefix = match self.entry["family"].as_str() {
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
                    provider: self.provider.to_string(),
                    prefix: prefix.to_owned(),
                },
            );
            return Ok(false);
        }
        if let Some(models) = self.models
            && !models.iter().any(|listed| listed == model)
        {
            let listed = probe(self.context, self.client, self.provider, Some(model))
                .ok()
                .flatten()
                .is_some_and(|probed| probed["model_listed"] == true);
            if listed {
                return Ok(true);
            }
            let answer = ask(
                output,
                &KeysMsg::WizardNotListed {
                    provider: self.provider.to_string(),
                    model: sanitize_line(model),
                },
            )?;
            return Ok(yes(&answer));
        }
        Ok(true)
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

/// Step 4: what the new generation holds, `[Y/n]`, then the change: done
/// (applied, or refused as `setup --non-interactive` says it).
fn confirm_and_apply(
    context: &Context,
    client: &Client,
    state: &State,
    choice: &Choice,
) -> Result<Result<(), CliError>, Halt> {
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
    if !answer.is_empty() && !yes(&answer) {
        return Err(Halt::Ended);
    }
    Ok(write_routes(output, client, &state.view, choice)
        .map_err(|not| not.error)
        .and_then(|(change, generation)| {
            output.line(&Msg::Keys(KeysMsg::WizardActivated { generation, change }))?;
            output.line(&Msg::Keys(KeysMsg::WizardDone))
        }))
}

/// The menu's `2`: steps 3 and 4 among the providers with a key or
/// needing none, enabled or not, their models from a fresh probe (one
/// that fails is said, and leaves the model to be typed).
fn change_model(
    context: &Context,
    client: &Client,
    state: &State,
) -> Result<Option<Result<(), CliError>>, Halt> {
    let candidates: Vec<(Value, Option<Value>)> = state
        .routable()
        .into_iter()
        .map(|entry| {
            let result = ProviderId::new(entry["id"].as_str().unwrap_or_default())
                .ok()
                .and_then(|provider| match probe(context, client, &provider, None) {
                    Ok(result) => result,
                    Err(error) => {
                        say(&error);
                        None
                    }
                });
            (entry.clone(), result)
        })
        .collect();
    warn_enabling(
        context.output,
        state,
        candidates.iter().map(|(entry, _)| entry),
    );
    let Some(choice) = choose(context, client, state, &candidates, false)? else {
        return Ok(None);
    };
    confirm_and_apply(context, client, state, &choice).map(Some)
}

/// How the wizard ends: done, or stopped with one message that says why
/// (when a request failed or a check refused, with its exit) and which
/// keys stay stored.
fn finish(
    output: Output,
    outcome: Result<Result<(), CliError>, Halt>,
    stored: &[String],
) -> Result<(), CliError> {
    let ended = KeysMsg::WizardEnded {
        stored: stored.to_vec(),
    };
    match outcome {
        Ok(done) => done,
        Err(Halt::Ended) => Err(failed(output, exit::RUNTIME, &ended)),
        Err(Halt::Failed(mut error)) => {
            error.message.push(' ');
            error.message.push_str(&output.render(&Msg::Keys(ended)));
            Err(error)
        }
    }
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
