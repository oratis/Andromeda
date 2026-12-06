//! The factory scaffold (T08-1): what `crates/andromeda-harness/defaults/`
//! ships as `/usr/lib/andromeda/defaults/harness/` (T12 §4.4 staging).

use std::fs;
use std::path::{Path, PathBuf};

use andromeda_harness::change::classify_path;
use andromeda_harness::store::Domain;
use andromeda_harness::view::check_view;
use andromeda_harness::{HarnessToml, PackagesToml};

fn defaults() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("defaults")
}

fn files(root: &Path, rel: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(root.join(rel)).unwrap() {
        let entry = entry.unwrap();
        let path = rel.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            files(root, &path, out);
        } else {
            out.push(path.to_string_lossy().into_owned());
        }
    }
}

/// Every factory file is one the classification table maps (so it can be
/// changed and rolled back like any other), and none is policy: T02's five
/// files are staged into `policy/` from `andromeda-policy` (the image
/// build refuses a `policy/` here).
#[test]
fn every_factory_file_is_a_mapped_harness_path() {
    let mut all = Vec::new();
    files(&defaults(), Path::new(""), &mut all);
    all.sort();
    assert_eq!(
        all,
        [
            "harness.toml",
            "models/providers.toml",
            "models/routes.toml",
            "packages.toml"
        ]
    );
    for path in &all {
        classify_path(Domain::Andromeda, path).unwrap_or_else(|e| panic!("{path}: {e}"));
    }
    assert!(!defaults().join("policy").exists());
}

/// The scaffold passes the start-up check a factory layer must pass
/// (T08-14), and `harness.toml` states exactly the built-in defaults.
#[test]
fn the_scaffold_parses_and_states_the_defaults() {
    check_view(&defaults()).unwrap();
    let text = fs::read_to_string(defaults().join("harness.toml")).unwrap();
    let (stated, warnings) = HarnessToml::parse(&text, false).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let (built_in, _) = HarnessToml::parse("schema = 1\n", false).unwrap();
    assert_eq!(
        stated, built_in,
        "harness.toml differs from the built-in defaults"
    );
    let packages =
        PackagesToml::parse(&fs::read_to_string(defaults().join("packages.toml")).unwrap())
            .unwrap();
    assert_eq!(packages.entries().count(), 0);
}

/// The model files are placeholders: `schema = 1` and comments only, so
/// T05 compiles them to no extra providers and no routes.
#[test]
fn the_model_files_are_inert_placeholders() {
    for file in ["models/providers.toml", "models/routes.toml"] {
        let text = fs::read_to_string(defaults().join(file)).unwrap();
        let table: toml::Table = toml::from_str(&text).unwrap();
        assert_eq!(table.len(), 1, "{file}: {table:?}");
        assert_eq!(
            table.get("schema").and_then(toml::Value::as_integer),
            Some(1),
            "{file}"
        );
    }
}
