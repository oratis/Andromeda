//! V5 and V6 for manifests whose full format belongs to another module and
//! has no parser on this branch yet: services (T04 §4.6, parser in #197),
//! schedules (T04 §4.7) and the expansions LISA allows in its JSON (T11
//! §4.12). Each check here is the part T08 §4.7 names; the owner's parser
//! still runs when the manifest is loaded.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use andromeda_core::ItemName;
use serde_json::Value;

use super::{ServiceManifests, TextFile};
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

/// `schedules/<name>.toml`: TOML with `schema = 1` (V5); `name` equal to
/// the file's stem and `[action] kind` one the scheduler has (V6). The rest
/// of T04 §4.7's format is the scheduler's to parse.
pub(crate) fn schedule(path: &str, text: &str) -> Result<(), ManifestError> {
    let table: toml::Table = parse(path, text)?;
    if table.get("schema").and_then(toml::Value::as_integer) != Some(1) {
        return Err(ManifestError::new(path, "schema must be 1"));
    }
    let stem = path
        .rsplit('/')
        .next()
        .and_then(|f| f.strip_suffix(".toml"));
    let name = table.get("name").and_then(toml::Value::as_str);
    if name.is_none() || name != stem || name.is_some_and(|n| ItemName::new(n).is_err()) {
        return Err(ManifestError::reference(
            path,
            "name must be an item name equal to the file's",
        ));
    }
    let kind = table
        .get("action")
        .and_then(toml::Value::as_table)
        .and_then(|a| a.get("kind"))
        .and_then(toml::Value::as_str);
    match kind {
        Some(kind) if SCHEDULE_ACTIONS.contains(&kind) => Ok(()),
        Some(kind) => Err(ManifestError::reference(
            path,
            format!(
                "action kind {kind:?} is not one of {}",
                SCHEDULE_ACTIONS.join(", ")
            ),
        )),
        None => Err(ManifestError::reference(path, "[action] kind is required")),
    }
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

    #[test]
    fn schedules_name_their_file_and_have_an_action_the_scheduler_runs() {
        let s = |name: &str, kind: &str| {
            format!(
                "schema = 1\nname = \"{name}\"\ncron = \"* * * * *\"\n[action]\nkind = \"{kind}\"\n"
            )
        };
        assert!(schedule("schedules/beat.toml", &s("beat", "lisa_heartbeat")).is_ok());
        assert!(schedule("schedules/ask.toml", &s("ask", "lisa_prompt")).is_ok());
        let code = |p: &str, t: &str| schedule(p, t).unwrap_err().code();
        assert_eq!(
            code("schedules/run.toml", &s("run", "exec")),
            "reference_invalid"
        );
        assert_eq!(
            code("schedules/x.toml", &s("beat", "lisa_heartbeat")),
            "reference_invalid"
        );
        assert_eq!(
            code("schedules/x.toml", "schema = 1\nname = \"x\"\n"),
            "reference_invalid"
        );
        assert_eq!(
            code("schedules/x.toml", "schema = 2\nname = \"x\"\n"),
            "manifest_invalid"
        );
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
