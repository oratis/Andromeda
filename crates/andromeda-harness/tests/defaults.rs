//! The factory scaffold (T08-1): what `crates/andromeda-harness/defaults/`
//! ships as `/usr/lib/andromeda/defaults/harness/` (T12 §4.4 staging).

use std::fs;
use std::path::{Path, PathBuf};

use andromeda_core::GenerationId;
use andromeda_harness::change::classify_path;
use andromeda_harness::store::{Domain, GenerationStore};
use andromeda_harness::view::{Layout, check_view, ensure_active};
use andromeda_harness::{HarnessToml, PackagesToml};

fn defaults() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("defaults")
}

/// T02's five factory policy files, which the image build stages into
/// `defaults/harness/policy/` (T12 §4.4, `stage-andromeda.sh`).
fn policy_defaults() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../andromeda-policy/builtin/defaults")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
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

/// The factory layer as the image ships it (T12 §4.4: this scaffold, and
/// T02's policy files in `policy/`) goes through a first start: generation
/// 1 is written, materialized and passes the check, with every shipped
/// file in the view (#223 review).
#[test]
fn the_shipped_factory_layer_materializes() {
    let root = std::env::temp_dir().join(format!("andromeda-shipped-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let layout = Layout {
        factory_harness: root.join("lib/defaults/harness"),
        factory_lisa: root.join("lib/defaults/lisa-plugin"),
        views: root.join("home/harness.d"),
        link: root.join("home/harness"),
    };
    copy_tree(&defaults(), &layout.factory_harness);
    copy_tree(&policy_defaults(), &layout.factory_harness.join("policy"));
    fs::create_dir_all(root.join("home")).unwrap();
    let store = GenerationStore::open(&root.join("home/generations")).unwrap();
    let started = ensure_active(&store, &layout, chrono::Utc::now()).unwrap();
    assert_eq!(started.current, GenerationId::new(1).unwrap());
    let mut shipped = Vec::new();
    files(&layout.factory_harness, Path::new(""), &mut shipped);
    assert_eq!(
        shipped.iter().filter(|f| f.starts_with("policy/")).count(),
        5,
        "{shipped:?}"
    );
    for file in &shipped {
        assert_eq!(
            fs::read(layout.link.join(file)).unwrap(),
            fs::read(layout.factory_harness.join(file)).unwrap(),
            "{file}"
        );
    }
    // Views are read-only.
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&root)
        .status();
    fs::remove_dir_all(&root).unwrap();
}
