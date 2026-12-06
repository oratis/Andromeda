//! Golden files for what the model reads (T09 §6, T09-8).
//!
//! [`assert_golden`] compares a rendered text with
//! `crates/andromeda-mcp/golden/<name>`, byte for byte. To update the files
//! deliberately, run the tests with `UPDATE_GOLDEN=1` (exactly `1`) and
//! review the diff; the variable is read only here, in test code. A
//! changed description, schema or result text changes what the model does,
//! so it goes through review like code.

use std::fmt::Write as _;
use std::path::PathBuf;

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(name)
}

/// Asserts that `rendered` is exactly `golden/<name>`.
///
/// # Panics
/// Panics when the file is missing or differs, naming the file and how to
/// regenerate it.
pub(crate) fn assert_golden(name: &str, rendered: &str) {
    let path = golden_path(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some_and(|value| value == "1") {
        std::fs::write(&path, rendered)
            .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "golden file {} is missing ({error}); run with UPDATE_GOLDEN=1 and review it",
            path.display()
        )
    });
    if rendered != expected {
        let line = expected
            .lines()
            .zip(rendered.lines())
            .position(|(left, right)| left != right)
            .map_or_else(|| "at the end".to_owned(), |n| format!("at line {}", n + 1));
        panic!(
            "output differs from {} {line}\n--- expected\n{expected}--- actual\n{rendered}\
             If the change is intended, run with UPDATE_GOLDEN=1 and review the diff.",
            path.display()
        );
    }
}

/// One tool result as the golden files show it: a title, whether it is an
/// error, and its text with stable fence ids ([`stable`]).
pub(crate) fn result_section(title: &str, result: &serde_json::Value) -> String {
    let text = result["content"][0]["text"].as_str().unwrap_or("<no text>");
    format!(
        "=== {title} (isError: {})\n{}\n\n",
        result["isError"],
        stable(text)
    )
}

/// `text` with each fence id (16 random hex digits, new on every call)
/// replaced by `<id1>`, `<id2>`, … in order of first appearance, so an
/// opening and its closing marker still visibly pair up.
pub(crate) fn stable(text: &str) -> String {
    const MARK: &str = "EXTERNAL-CONTENT id=";
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(MARK) {
        let end = at + MARK.len();
        out.push_str(&rest[..end]);
        rest = &rest[end..];
        if let Some(id) = rest
            .get(..16)
            .filter(|id| id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            let number = seen
                .iter()
                .position(|known| *known == id)
                .unwrap_or_else(|| {
                    seen.push(id);
                    seen.len() - 1
                });
            let _ = write!(out, "<id{}>", number + 1);
            rest = &rest[16..];
        }
    }
    out.push_str(rest);
    out
}
