//! T11 §4.2.1: `runtime/package.json` and `package-lock.json` pin the LISA
//! release the images install (`npm ci --omit=dev --omit=optional
//! --ignore-scripts`, T12), with an integrity for every package. The
//! version must be `lisa.lock.toml`'s, and nothing comes from anywhere but
//! the npm registry.

use andromeda_lisa::launch::Lock;
use serde_json::Value;

const PACKAGE: &str = include_str!("../runtime/package.json");
const PACKAGE_LOCK: &str = include_str!("../runtime/package-lock.json");

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// The runtime package depends on exactly `lisa.lock.toml`'s LISA, and the
/// lockfile resolves that version.
#[test]
fn the_runtime_installs_the_locked_lisa() {
    let version = Lock::shipped().lisa.version;
    let package = json(PACKAGE);
    let keys: Vec<&str> = package
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "dependencies",
            "description",
            "license",
            "name",
            "private",
            "version"
        ],
        "nothing that npm would act on beyond the dependency (no scripts, no overrides)"
    );
    assert_eq!(package["private"], true);
    assert_eq!(
        package["dependencies"],
        serde_json::json!({"@oratis/lisa": version}),
        "one dependency, the exact version"
    );
    let lock = json(PACKAGE_LOCK);
    assert_eq!(lock["lockfileVersion"], 3);
    assert_eq!(
        lock["packages"][""]["dependencies"], package["dependencies"],
        "the lockfile is the package's"
    );
    assert_eq!(
        lock["packages"]["node_modules/@oratis/lisa"]["version"],
        Value::String(version)
    );
}

/// Every package has a sha512 integrity and comes from the npm registry
/// over https; none is a development dependency. Packages with install
/// scripts are known: the images never run them (`--ignore-scripts`), and
/// a new one is a change to review.
#[test]
fn every_package_is_pinned_from_the_registry() {
    let lock = json(PACKAGE_LOCK);
    let packages = lock["packages"].as_object().unwrap();
    let mut scripted = Vec::new();
    for (path, entry) in packages.iter().filter(|(path, _)| !path.is_empty()) {
        let integrity = entry["integrity"].as_str().unwrap_or_default();
        assert!(integrity.starts_with("sha512-"), "{path}: {integrity:?}");
        // Each from its own place on the registry:
        // https://registry.npmjs.org/<name>/-/<basename>-<version>.tgz.
        let name = path.rsplit("node_modules/").next().unwrap();
        let basename = name.rsplit('/').next().unwrap();
        let version = entry["version"].as_str().unwrap();
        assert_eq!(
            entry["resolved"].as_str().unwrap_or_default(),
            format!("https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz"),
            "{path}"
        );
        assert_ne!(entry["dev"], true, "{path} is a development dependency");
        if entry["hasInstallScript"] == true {
            scripted.push(path.as_str());
        }
    }
    // LISA's only fixes node-pty's permissions, and node-pty (optional) is
    // not installed; protobufjs is required, and its postinstall only warns
    // about a dependent's version scheme (T11 §4.2.1).
    assert_eq!(
        scripted,
        [
            "node_modules/@oratis/lisa",
            "node_modules/node-pty",
            "node_modules/protobufjs"
        ]
    );
    // node-pty is optional, so `--omit=optional` leaves it out.
    assert_eq!(packages["node_modules/node-pty"]["optional"], true);
}
