//! V5 and V6 for manifests whose full format belongs to another module:
//! services (T04 §4.6, parser in #197: here the part T08 §4.7 names, the
//! owner's parser still runs when the manifest is loaded), schedules (T04
//! §4.7: the scheduler's own checks, all of them) and the expansions LISA
//! allows in its JSON (T11 §4.12).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use andromeda_core::ItemName;
use serde_json::Value;

use super::{ServiceManifests, TextFile};
use crate::manifest::schedule::ScheduleManifest;
use crate::manifest::{ManifestError, parse};

/// Service names a generation cannot take: the built-in services and the
/// daemon's own names (T04 §4.6; #197's `RESERVED_SERVICE_NAMES`).
const RESERVED_SERVICES: &[&str] = &[
    "lisa",
    "andromedad",
    "andromeda",
    "rescue",
    "init",
    "startup",
];

/// Built-in services a generation's service may come after.
const BUILTIN_SERVICES: &[&str] = &["lisa"];

/// The default [`ServiceManifests`] until #197's `ServiceManifest::parse`
/// and `start_order` are on this branch: a minimal reading of what V5 and
/// V6 name. Each manifest is TOML with `schema = 1`; `name` is an
/// `ItemName` equal to its file's stem and not reserved; `account` is
/// `"tool"` (only the built-in `lisa` runs as `harness`); `after` lists
/// names of the generation's services or `lisa`, without a cycle. Other
/// keys are #197's to check; the supervisor parses every manifest in full
/// before it starts one.
#[derive(Debug, Clone, Copy, Default)]
pub struct AfterOrder;

impl ServiceManifests for AfterOrder {
    fn check(&self, services: &[TextFile<'_>]) -> Result<(), ManifestError> {
        let mut after: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for file in services {
            let path = file.path;
            let table: toml::Table = parse(path, file.text)?;
            let bad = |m: String| ManifestError::new(path, m);
            if table.get("schema").and_then(toml::Value::as_integer) != Some(1) {
                return Err(bad("schema must be 1".into()));
            }
            let Some(name) = table.get("name").and_then(toml::Value::as_str) else {
                return Err(bad("name is required".into()));
            };
            if ItemName::new(name).is_err() {
                return Err(bad(format!("name {name:?} is not an item name")));
            }
            let stem = path
                .rsplit('/')
                .next()
                .and_then(|f| f.strip_suffix(".toml"));
            if stem != Some(name) {
                return Err(ManifestError::reference(
                    path,
                    format!("the service is named {name:?} but its file is not"),
                ));
            }
            if RESERVED_SERVICES.contains(&name) {
                return Err(bad(format!("the name {name} is reserved")));
            }
            if table.get("account").and_then(toml::Value::as_str) != Some("tool") {
                return Err(bad(
                    "account must be \"tool\": only the built-in lisa service runs as harness"
                        .into(),
                ));
            }
            let deps = match table.get("after") {
                None => Vec::new(),
                Some(toml::Value::Array(items)) => items
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|s| ItemName::new(*s).is_ok())
                            .map(str::to_owned)
                            .ok_or_else(|| bad("after lists service names".into()))
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(bad("after must be an array of service names".into())),
            };
            after.insert(name.to_owned(), deps);
        }
        start_order(&after)
    }
}

/// Every `after` names a service, and the services can be started in an
/// order (Kahn's algorithm): otherwise `reference_invalid` (T08 §4.7 V6).
fn start_order(after: &BTreeMap<String, Vec<String>>) -> Result<(), ManifestError> {
    const FILE: &str = "services";
    let mut waiting: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, deps) in after {
        let unique: BTreeSet<&str> = deps
            .iter()
            .map(String::as_str)
            .filter(|d| !BUILTIN_SERVICES.contains(d))
            .collect();
        for dep in &unique {
            if !after.contains_key(*dep) {
                return Err(ManifestError::reference(
                    FILE,
                    format!("{name} comes after {dep}, which is not a service"),
                ));
            }
            dependents.entry(dep).or_default().push(name);
        }
        waiting.insert(name, unique.len());
    }
    let mut ready: VecDeque<&str> = waiting
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(name, _)| *name)
        .collect();
    let mut started = 0;
    while let Some(name) = ready.pop_front() {
        started += 1;
        for dependent in dependents.get(name).into_iter().flatten() {
            if let Some(n) = waiting.get_mut(dependent) {
                *n -= 1;
                if *n == 0 {
                    ready.push_back(dependent);
                }
            }
        }
    }
    if started == after.len() {
        Ok(())
    } else {
        Err(ManifestError::reference(
            FILE,
            "the services' after lists form a cycle",
        ))
    }
}

/// Schedule actions (T04 §4.7). The scheduler derives no command: the
/// early draft's `exec` action is gone.
const SCHEDULE_ACTIONS: &[&str] = &["lisa_heartbeat", "lisa_prompt"];

/// `schedules/<name>.toml` as the scheduler loads it (T04 §4.7): its own
/// parser, then T11-12's check of the task name or the prompt. What passes
/// here is not refused when the generation is applied, where one refused
/// schedule fails the verification and rolls the whole change back. A
/// `[action] kind` the scheduler does not have is named as V6's
/// `reference_invalid`, like a name that is not the file's.
pub(crate) fn schedule(path: &str, text: &str) -> Result<(), ManifestError> {
    let table: toml::Table = parse(path, text)?;
    let kind = table
        .get("action")
        .and_then(|a| a.get("kind"))
        .and_then(toml::Value::as_str);
    if let Some(kind) = kind
        && !SCHEDULE_ACTIONS.contains(&kind)
    {
        return Err(ManifestError::reference(
            path,
            format!(
                "action kind {kind:?} is not one of {}",
                SCHEDULE_ACTIONS.join(", ")
            ),
        ));
    }
    let manifest = ScheduleManifest::parse(path, text)?;
    andromeda_lisa::schedule::validate(&manifest.lisa_action())
        .map_err(|e| ManifestError::new(path, e.to_string()))
}

/// Variables LISA's `${VAR}` expansion in `mcp.json` and `channels.json`
/// may not name (T11 §4.12): the gateway tokens, the web token and the
/// daemon's own.
const GATEWAY_TOKENS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "LISA_API_KEY",
    "LISA_WEB_TOKEN",
];

fn reserved_variable(name: &str) -> bool {
    name.starts_with("ANDROMEDA_") || GATEWAY_TOKENS.contains(&name)
}

/// The first `${VAR}` in any string (or key) of `value` that names a
/// reserved variable.
pub(crate) fn reserved_expansion(value: &Value) -> Option<String> {
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        let found = match value {
            Value::String(text) => expansion_in(text),
            Value::Array(items) => {
                stack.extend(items);
                None
            }
            Value::Object(map) => {
                stack.extend(map.values());
                map.keys().find_map(|k| expansion_in(k))
            }
            _ => None,
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

fn expansion_in(text: &str) -> Option<String> {
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        let tail = &rest[at + 2..];
        let end = tail.find('}')?;
        let name = &tail[..end];
        if reserved_variable(name.trim()) {
            return Some(name.to_owned());
        }
        rest = &tail[end..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{AfterOrder, reserved_expansion, schedule};
    use crate::change::{ServiceManifests, TextFile};
    use serde_json::json;

    fn services(files: &[(&str, &str)]) -> Result<(), &'static str> {
        let files: Vec<TextFile<'_>> = files
            .iter()
            .map(|(path, text)| TextFile { path, text })
            .collect();
        AfterOrder.check(&files).map_err(|e| e.code())
    }

    #[test]
    fn services_name_their_file_run_as_tool_and_start_in_an_order() {
        let svc = |name: &str, after: &str| {
            format!("schema = 1\nname = \"{name}\"\naccount = \"tool\"\nafter = [{after}]\n")
        };
        let (a, b, c) = (svc("a", ""), svc("b", "\"a\", \"lisa\""), svc("c", "\"b\""));
        assert_eq!(
            services(&[
                ("services/a.toml", &a),
                ("services/b.toml", &b),
                ("services/c.toml", &c)
            ]),
            Ok(())
        );
        let cyclic = svc("a", "\"c\"");
        assert_eq!(
            services(&[
                ("services/a.toml", &cyclic),
                ("services/b.toml", &b),
                ("services/c.toml", &c)
            ]),
            Err("reference_invalid")
        );
        assert_eq!(
            services(&[("services/b.toml", &b)]),
            Err("reference_invalid")
        );
        // Named as a missing service, not as a cycle.
        let missing = AfterOrder
            .check(&[TextFile {
                path: "services/b.toml",
                text: &b,
            }])
            .unwrap_err();
        assert!(
            missing.message.contains("a, which is not a service"),
            "{missing}"
        );
        assert_eq!(
            services(&[("services/x.toml", &a)]),
            Err("reference_invalid")
        );
        let harness = a.replace("\"tool\"", "\"harness\"");
        assert_eq!(
            services(&[("services/a.toml", &harness)]),
            Err("manifest_invalid")
        );
        let lisa = svc("lisa", "");
        assert_eq!(
            services(&[("services/lisa.toml", &lisa)]),
            Err("manifest_invalid")
        );
        assert_eq!(
            services(&[("services/a.toml", "schema = ")]),
            Err("manifest_invalid")
        );
    }

    /// Everything the scheduler refuses at load is refused here, so that no
    /// change passes only to be rolled back once it is applied.
    #[test]
    fn schedules_are_checked_as_the_scheduler_loads_them() {
        let beat = "schema = 1\nname = \"beat\"\nevery = \"30m\"\n\
                    [action]\nkind = \"lisa_heartbeat\"\n";
        let ask = "schema = 1\nname = \"ask\"\ncron = \"0 9 * * 1-5\"\n\
                   [action]\nkind = \"lisa_prompt\"\nprompt = \"the news\"\n";
        assert_eq!(schedule("schedules/beat.toml", beat), Ok(()));
        assert_eq!(schedule("schedules/ask.toml", ask), Ok(()));
        let every = "every = \"30m\"";
        let invalid = "manifest_invalid";
        for (from, to, code, says) in [
            ("schema = 1", "schema = 2", invalid, "schema"),
            (every, "every = \"5s\"", invalid, "60 seconds"),
            (every, "every = \"soon\"", invalid, "30m"),
            (every, "cron = \"61 * * * *\"", invalid, "minute"),
            (every, "cron = \"* * * *\"", invalid, "five fields"),
            (every, "cron = \"0 0 31 2 *\"", invalid, "never runs"),
            (every, "", invalid, "exactly one"),
            (
                every,
                "every = \"1m\"\njitter_seconds = 61",
                invalid,
                "jitter",
            ),
            (every, "every = \"30m\"\nretries = 3", invalid, "retries"),
            (
                every,
                "every = \"30m\"\nbudget = { uses = 1 }",
                invalid,
                "uses",
            ),
            (
                "[action]\n",
                "[action]\norigin = \"task\"\n",
                invalid,
                "origin",
            ),
            (
                "[action]\n",
                "[action]\ntask = \"-x\"\n",
                invalid,
                "task name",
            ),
            ("\"lisa_heartbeat\"", "\"lisa_prompt\"", invalid, "prompt"),
            (
                "\"lisa_heartbeat\"",
                "\"lisa_prompt\"\nprompt = \"\"",
                invalid,
                "empty",
            ),
            ("kind = \"lisa_heartbeat\"\n", "", invalid, "kind"),
            (
                "\"lisa_heartbeat\"",
                "\"exec\"",
                "reference_invalid",
                "exec",
            ),
            ("\"beat\"", "\"other\"", "reference_invalid", "its file"),
        ] {
            assert!(beat.contains(from), "{from}");
            let e = schedule("schedules/beat.toml", &beat.replacen(from, to, 1)).unwrap_err();
            assert_eq!(e.code(), code, "{to}: {e}");
            assert!(e.message.contains(says), "{to}: {e}");
        }
    }

    #[test]
    fn lisa_json_may_not_expand_tokens() {
        assert_eq!(
            reserved_expansion(&json!({"channels": {"t": {"token": "${ANDROMEDA_SOCKET}"}}})),
            Some("ANDROMEDA_SOCKET".into())
        );
        assert_eq!(
            reserved_expansion(
                &json!({"mcpServers": {"x": {"env": {"K": "a ${ OPENAI_API_KEY } b"}}}})
            ),
            Some(" OPENAI_API_KEY ".into())
        );
        assert_eq!(
            reserved_expansion(&json!({"x": ["${TELEGRAM_TOKEN}", "$LISA_WEB_TOKEN"]})),
            None
        );
    }
}
