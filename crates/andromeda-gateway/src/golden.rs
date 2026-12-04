//! Golden files for wire shapes.
//!
//! [`assert_golden`] serializes a value with `serde_json::to_string_pretty`
//! directly from the Rust type (not through `serde_json::Value`, which would
//! sort keys), so the file locks field names, enum tags, nesting *and* field
//! order — the exact bytes a client receives.
//!
//! Files live in `crates/andromeda-gateway/golden/<name>.json`. To update them
//! deliberately, run the tests with `UPDATE_GOLDEN=1` and review the diff; the
//! variable is read only here, in test code. A changed golden file must come
//! with the matching change to `docs/v0.2/dev/T05-gateway-secrets.md`.

use std::path::PathBuf;

use serde::Serialize;

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(format!("{name}.json"))
}

/// Asserts that `value` serializes to exactly `golden/<name>.json`.
///
/// # Panics
/// Panics when the file is missing or differs, naming the file and how to
/// regenerate it.
pub(crate) fn assert_golden<T: Serialize + ?Sized>(name: &str, value: &T) {
    let mut rendered = serde_json::to_string_pretty(value).expect("serialize golden value");
    rendered.push('\n');
    let path = golden_path(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &rendered)
            .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "golden file {} is missing ({error}); run with UPDATE_GOLDEN=1 and review it",
            path.display()
        )
    });
    assert!(
        rendered == expected,
        "wire shape differs from {}\n--- expected\n{expected}--- actual\n{rendered}\
         If the change is intended, run with UPDATE_GOLDEN=1, review the diff, and update T05.",
        path.display()
    );
}
