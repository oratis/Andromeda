//! What a list of actions asks for, as one line of text: the summary the
//! kernel writes to the audit for a call (`call.authorized`, T03 §4.4.1)
//! and for an approval request (`approval.requested`, F04 §5.7). Rendered
//! from the actions themselves, never from what the harness says about
//! them, so a compromised harness cannot make the audit tell another story.
//!
//! The actions are the JSON of [`crate::Action`]: an approval's are read
//! back from its stored subject.

use std::fmt::Write as _;

use serde_json::Value;

use crate::text::is_invisible;

/// How much of an action's target a line shows.
pub const TARGET_CHARS: usize = 120;

/// `execute: /usr/bin/git push origin main`, or `None` without an action.
/// The first action's kind and main target: the program and its arguments,
/// the host (and port when one is given), the path, the package, the key;
/// at most [`TARGET_CHARS`] characters and then `…`, so a cut is never
/// hidden; controls and characters that hide or reorder text escaped (F04
/// §3.2 item 4; #298 review). More actions are counted: ` (+2 more)`.
#[must_use]
pub fn line(actions: &[Value]) -> Option<String> {
    let first = actions.first()?;
    let kind = first["kind"].as_str().unwrap_or("action");
    let what = target(kind, first);
    let mut line = shown(kind, TARGET_CHARS);
    if !what.is_empty() {
        line.push_str(": ");
        line.push_str(&shown(&what, TARGET_CHARS));
    }
    if actions.len() > 1 {
        let _ = write!(line, " (+{} more)", actions.len() - 1);
    }
    Some(line)
}

/// The kinds of `actions`, in order, each once.
#[must_use]
pub fn kinds(actions: &[Value]) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for kind in actions.iter().filter_map(|a| a["kind"].as_str()) {
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    out
}

/// The main target of one action, as text (`kind` is its `kind`): what a
/// person would need to see to know what is asked.
fn target(kind: &str, action: &Value) -> String {
    let word = |key: &str| match &action[key] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let words = |key: &str| -> Vec<String> {
        action[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .collect()
    };
    match kind {
        "execute" => std::iter::once(word("program"))
            .chain(words("args"))
            .collect::<Vec<_>>()
            .join(" "),
        "network_request" => match action["port"].as_u64() {
            Some(port) => format!("{}:{port}", word("host")),
            None => word("host"),
        },
        "move_file" => format!("{} -> {}", word("source"), word("destination")),
        "package_change" => std::iter::once(word("manager"))
            .chain(std::iter::once(word("operation")))
            .chain(words("packages"))
            .collect::<Vec<_>>()
            .join(" "),
        "model_call" => format!("{} {}", word("provider"), word("model")),
        "system_change" => word("key"),
        "harness_change" => word("change"),
        "external_call" => format!("{} {}", word("service"), word("operation")),
        // inspect, read_file, write_file, create_directory, delete_file,
        // parse_untrusted_content; reason has nothing more.
        _ => word("path"),
    }
}

/// `text` on one line, at most `max` characters of it, then `…` if there
/// was more. Controls and characters that hide or reorder text become
/// visible escapes (`\u{202e}`), counted as the characters they show.
fn shown(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for c in text.chars() {
        let piece = if c.is_control() || is_invisible(c) {
            format!("\\u{{{:x}}}", u32::from(c))
        } else {
            c.to_string()
        };
        let n = piece.chars().count();
        if count + n > max {
            out.push('…');
            return out;
        }
        count += n;
        out.push_str(&piece);
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{TARGET_CHARS, kinds, line};

    /// The kind and the main target of the first action, for every kind of
    /// action there is.
    #[test]
    fn a_line_names_the_kind_and_the_target() {
        let execute = json!({"kind": "execute", "program": "/usr/bin/git",
            "args": ["push", "origin", "main"], "cwd": "/workspace"});
        for (action, said) in [
            (
                execute.clone(),
                "execute: /usr/bin/git push origin main".to_owned(),
            ),
            (
                json!({"kind": "network_request", "host": "github.com", "port": 443}),
                "network_request: github.com:443".into(),
            ),
            (
                json!({"kind": "network_request", "host": "github.com", "port": null}),
                "network_request: github.com".into(),
            ),
            (
                json!({"kind": "write_file", "path": "/workspace/a.rs"}),
                "write_file: /workspace/a.rs".into(),
            ),
            (
                json!({"kind": "move_file", "source": "/a", "destination": "/b"}),
                "move_file: /a -> /b".into(),
            ),
            (
                json!({"kind": "package_change", "manager": "apt", "operation": "install",
                       "packages": ["jq", "ripgrep"]}),
                "package_change: apt install jq ripgrep".into(),
            ),
            (
                json!({"kind": "model_call", "provider": "local", "model": "small", "purpose": "chat"}),
                "model_call: local small".into(),
            ),
            (
                json!({"kind": "external_call", "service": "mail", "operation": "send"}),
                "external_call: mail send".into(),
            ),
            (json!({"kind": "reason"}), "reason".into()),
        ] {
            assert_eq!(line(std::slice::from_ref(&action)), Some(said), "{action}");
        }
        let reading = json!({"kind": "read_file", "path": "/a"});
        let three = [execute, reading.clone(), reading];
        assert_eq!(
            line(&three).unwrap(),
            "execute: /usr/bin/git push origin main (+2 more)"
        );
        assert_eq!(kinds(&three), ["execute", "read_file"]);
        assert_eq!(line(&[]), None);
        assert_eq!(kinds(&[]), Vec::<&str>::new());
    }

    /// Nothing in an action can add a line, hide or reorder text, or hide
    /// that the line was cut; a whole line fits an audit summary (200).
    #[test]
    fn a_line_shows_what_would_hide() {
        let ask = |arg: &str| -> Vec<Value> {
            vec![json!({"kind": "execute", "program": "echo", "args": [arg]}); 16]
        };
        assert_eq!(
            line(&ask("a\nb\u{202e}c\u{1b}[2J")).unwrap(),
            "execute: echo a\\u{a}b\\u{202e}c\\u{1b}[2J (+15 more)"
        );
        let cut = line(&ask(&"x".repeat(5000))).unwrap();
        assert!(cut.ends_with("x… (+15 more)"), "{cut}");
        let shown = cut.trim_start_matches("execute: echo ");
        assert_eq!(shown.matches('x').count(), TARGET_CHARS - "echo ".len());
        assert!(cut.chars().count() <= 200, "{cut}");
    }
}
