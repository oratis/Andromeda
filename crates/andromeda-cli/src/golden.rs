//! Golden files for human-readable output (T10 §6, T10-4).
//!
//! [`assert_golden`] compares a rendered text with
//! `crates/andromeda-cli/golden/<name>`, byte for byte. To update the files
//! deliberately, run the tests with `UPDATE_GOLDEN=1` (exactly `1`) and
//! review the diff;
//! the variable is read only here, in test code. A changed English or
//! Chinese text is a change of what users read, so it goes through review
//! like code.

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
