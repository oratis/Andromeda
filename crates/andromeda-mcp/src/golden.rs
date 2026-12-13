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
        // A rewrite is for a person to review, never for CI to accept.
        assert!(
            std::env::var_os("CI").is_none(),
            "UPDATE_GOLDEN=1 is refused under CI; rewrite {name} locally and review it"
        );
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

/// A long result as the golden files show it: the start, each cut the
/// result made (`… bytes omitted …]` with 160 bytes on either side) and the
/// end, exactly; what lies between is elided with its length, and the
/// length and SHA-256 of the whole stable text are given, so a change
/// anywhere shows.
pub(crate) fn compact_section(title: &str, result: &serde_json::Value) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let text = stable(result["content"][0]["text"].as_str().unwrap_or("<no text>"));
    let floor = |mut at: usize| {
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        at
    };
    let ceil = |mut at: usize| {
        at = at.min(text.len());
        while !text.is_char_boundary(at) {
            at += 1;
        }
        at
    };
    let mut windows = vec![(0, ceil(900))];
    for (at, marker) in text.match_indices(" bytes omitted …]") {
        let open = text[..at].rfind("[…").unwrap_or(at);
        windows.push((
            floor(open.saturating_sub(160)),
            ceil(at + marker.len() + 160),
        ));
    }
    windows.push((floor(text.len().saturating_sub(600)), text.len()));
    let digest = sha2::Sha256::digest(text.as_bytes());
    let hex = digest.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    let mut shown = format!(
        "=== {title} (isError: {}; {} bytes, sha256 {hex})\n",
        result["isError"],
        text.len()
    );
    let mut at = 0;
    for (start, end) in windows {
        if start > at {
            let _ = write!(shown, "\n[golden: {} bytes elided]\n", start - at);
            at = start;
        }
        if end > at {
            shown.push_str(&text[at..end]);
            at = end;
        }
    }
    shown.push('\n');
    shown
}
