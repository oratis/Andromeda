//! T09 §4.6, T09-7: the generation's command tools as LISA calls them, read
//! through the `harness` link by the gate and by `andromeda mcp serve`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::paths::{InstallLayout, Paths, PathsConfig};
use andromeda_core::{Action, EnvPolicy, NetworkNeed, TaintKind};
use andromeda_harness::tool_call::{DESCRIPTION_PREFIX, INPUT_BYTES, SCHEMA_BYTES, call, listed};
use serde_json::{Value, json};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-tool-call-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const TOOL: &str = r#"
schema = 1
name = "repo_digest"
description = "a digest of a repository"
expose_to_harness = true
taint_output = "repository"

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[input]
schema = "schema/input.json"

[requires]
files = [{ root = "${workspace}", access = "read" }, { root = "${workspace}/out", access = "read_write" }, { root = "/tmp/digests", access = "write" }]
network = [".example.org"]
secrets = []

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576
"#;

const SCHEMA: &str =
    r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"#;

/// A volume whose `harness` link names a view; `tools` are its tools as
/// (name, manifest, input schema).
fn volume(dir: &Dir, tools: &[(&str, &str, Option<&str>)]) -> Paths {
    let paths = Paths::resolve(
        &InstallLayout::LinuxFhs,
        &PathsConfig {
            home: Some(dir.0.join("home")),
            workspace: Some(dir.0.join("workspace")),
            ..PathsConfig::default()
        },
    )
    .unwrap();
    let view = dir.0.join("home/harness.d/7");
    fs::create_dir_all(view.join("tools")).unwrap();
    for (name, manifest, schema) in tools {
        let tool = view.join("tools").join(name);
        fs::create_dir_all(tool.join("schema")).unwrap();
        fs::write(tool.join("tool.toml"), manifest).unwrap();
        if let Some(schema) = schema {
            fs::write(tool.join("schema/input.json"), schema).unwrap();
        }
    }
    std::os::unix::fs::symlink(&view, paths.harness_view()).unwrap();
    paths
}

/// A tool named `name` (directory and manifest).
fn named(name: &str, manifest: &str) -> String {
    manifest.replace("\"repo_digest\"", &format!("{name:?}"))
}

/// The call is the tool's manifest (T09 §4.6): the program through the
/// `harness` link, lexically (exactly T02-15's grant), `entry.argv[1..]`
/// then the input as canonical JSON, `cwd` the workspace, minimal
/// environment, the write roots `requires.files` grants (not the read
/// ones, `${workspace}` replaced), an allowlist when `requires.network`
/// names hosts, the `[limits]`; and the `taint_output` an allowed call
/// records.
#[test]
fn a_call_is_the_tools_manifest_with_its_input_as_the_last_argument() {
    let dir = Dir::new();
    let paths = volume(&dir, &[("repo_digest", TOOL, Some(SCHEMA))]);
    let arguments = json!({"path": "/workspace/app", "depth": 2, "all": {"z": 1, "a": [true]}});
    let found = call(&paths, "repo_digest", &arguments).unwrap().unwrap();
    let Action::Execute {
        program,
        args,
        cwd,
        env,
        network,
        write_roots,
        limits,
    } = &found.action
    else {
        panic!("{:?}", found.action);
    };
    // Not resolved: the link stays in the path; the manifest's `./` is
    // dropped lexically.
    assert_eq!(
        Path::new(program),
        paths.harness_view().join("tools/repo_digest/repo-digest")
    );
    assert_eq!(
        args,
        &[
            "--json".to_owned(),
            r#"{"all":{"a":[true],"z":1},"depth":2,"path":"/workspace/app"}"#.to_owned(),
        ]
    );
    assert_eq!(cwd, &paths.workspace());
    assert_eq!(*env, EnvPolicy::Minimal);
    assert_eq!(*network, NetworkNeed::Allowlist);
    assert_eq!(
        write_roots,
        &[paths.workspace().join("out"), PathBuf::from("/tmp/digests")]
    );
    assert_eq!(limits.wall_seconds, 60);
    assert_eq!(limits.memory_bytes, Some(268_435_456));
    assert_eq!(limits.output_bytes, 1_048_576);
    assert_eq!(found.taint, Some(TaintKind::Repository));
    found.action.validate().unwrap();

    // The same input written another way is the same action.
    let reordered: Value = serde_json::from_str(
        r#"{ "all": {"a": [true], "z": 1}, "path": "/workspace/app", "depth": 2 }"#,
    )
    .unwrap();
    assert_eq!(
        call(&paths, "repo_digest", &reordered).unwrap().unwrap(),
        found
    );

    // No hosts: no network; no `taint_output`: no taint.
    let dir = Dir::new();
    let quiet = TOOL
        .replace("network = [\".example.org\"]", "network = []")
        .replace("taint_output = \"repository\"\n", "");
    let paths = volume(&dir, &[("repo_digest", &quiet, Some(SCHEMA))]);
    let found = call(&paths, "repo_digest", &json!({})).unwrap().unwrap();
    assert!(matches!(
        found.action,
        Action::Execute {
            network: NetworkNeed::None,
            ..
        }
    ));
    assert_eq!(found.taint, None);
}

/// Only an exposed command tool of the current generation is a call: not
/// one that is not exposed, an MCP entry, a name that is not a tool's (or
/// that T09's own tools use), or a tool the generation does not have. A
/// manifest that does not validate is an error, not "no such tool", so the
/// gate refuses rather than treating the call as some other server's; and
/// so is an input that is not an object or is too large.
#[test]
fn only_an_exposed_command_tool_is_called() {
    let dir = Dir::new();
    let hidden = named(
        "hidden",
        &TOOL.replace("expose_to_harness = true", "expose_to_harness = false"),
    );
    let mcp = named(
        "speaks_mcp",
        &TOOL.replace("type = \"command\"", "type = \"mcp_stdio\""),
    );
    let broken = named("broken", &TOOL.replace("[limits]", "[limitz]"));
    let paths = volume(
        &dir,
        &[
            ("repo_digest", TOOL, Some(SCHEMA)),
            ("hidden", &hidden, Some(SCHEMA)),
            ("speaks_mcp", &mcp, Some(SCHEMA)),
            ("broken", &broken, Some(SCHEMA)),
        ],
    );
    let none = |name: &str| call(&paths, name, &json!({})).unwrap();
    assert!(none("repo_digest").is_some());
    for name in [
        "hidden",
        "speaks_mcp",
        "missing",
        "andromeda_exec",
        "../repo_digest",
        "repo_digest/tool.toml",
        "",
    ] {
        assert_eq!(none(name), None, "{name}");
    }
    let refused = call(&paths, "broken", &json!({})).unwrap_err();
    assert!(refused.contains("broken"), "{refused}");
    assert!(
        call(&paths, "repo_digest", &json!(["not", "an", "object"]))
            .unwrap_err()
            .contains("object")
    );
    let large = json!({"text": "x".repeat(INPUT_BYTES)});
    assert!(
        call(&paths, "repo_digest", &large)
            .unwrap_err()
            .contains("larger")
    );
    let fits = json!({"text": "x".repeat(INPUT_BYTES - 20)});
    assert!(call(&paths, "repo_digest", &fits).unwrap().is_some());
}

/// `tools/list` (T09 §4.6): every exposed command tool by name, its
/// description after `[harness tool] `, its schema file; none declared is
/// the empty object schema. A schema that is not an object, uses `$ref`
/// (at any depth), is larger than 64 KiB or does not parse skips the tool
/// with a line for stderr, as does a manifest that does not validate.
#[test]
fn the_listing_has_each_exposed_tool_with_its_schema() {
    let dir = Dir::new();
    let bare = named(
        "bare",
        &TOOL.replace("[input]\nschema = \"schema/input.json\"\n", ""),
    );
    let hidden = named(
        "hidden",
        &TOOL.replace("expose_to_harness = true", "expose_to_harness = false"),
    );
    let large = format!(
        r#"{{"type":"object","description":"{}"}}"#,
        "x".repeat(SCHEMA_BYTES)
    );
    let paths = volume(
        &dir,
        &[
            ("repo_digest", TOOL, Some(SCHEMA)),
            ("bare", &bare, None),
            ("hidden", &hidden, Some(SCHEMA)),
            ("array", &named("array", TOOL), Some(r#"{"type":"array"}"#)),
            (
                "refs",
                &named("refs", TOOL),
                Some(r##"{"type":"object","properties":{"a":{"$ref":"#/x"}}}"##),
            ),
            ("large", &named("large", TOOL), Some(&large)),
            ("garbled", &named("garbled", TOOL), Some("{not json")),
            ("unschemed", &named("unschemed", TOOL), None),
            (
                "broken",
                &named("broken", &TOOL.replace("[limits]", "[limitz]")),
                Some(SCHEMA),
            ),
        ],
    );
    let (tools, skipped) = listed(&paths);
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["bare", "repo_digest"]);
    assert_eq!(
        tools[1].description,
        format!("{DESCRIPTION_PREFIX}a digest of a repository")
    );
    assert_eq!(
        tools[1].input_schema,
        serde_json::from_str::<Value>(SCHEMA).unwrap()
    );
    assert_eq!(tools[0].input_schema, json!({"type": "object"}));
    let skipped = skipped.join("\n");
    for name in ["array", "refs", "large", "garbled", "unschemed", "broken"] {
        assert!(skipped.contains(&format!("tools/{name}:")), "{skipped}");
    }
    assert!(!skipped.contains("hidden"), "{skipped}");

    // No `tools/` at all lists nothing, quietly.
    let dir = Dir::new();
    let paths = volume(&dir, &[]);
    fs::remove_dir(paths.harness_view().join("tools")).unwrap();
    assert_eq!(listed(&paths), (Vec::new(), Vec::new()));
}

/// #392 review: a name longer than `NAME_CHARS` is left out (the gate could
/// not name its call `mcp__andromeda__<name>` within 64 characters), and so
/// is a tool that needs secrets, which v0.2.0 does not give a harness tool;
/// the gate refuses a call of one.
#[test]
fn tools_the_gate_could_not_name_or_that_need_secrets_are_left_out() {
    use andromeda_harness::tool_call::NAME_CHARS;
    let dir = Dir::new();
    let long = "a".repeat(NAME_CHARS + 1);
    let fits = "b".repeat(NAME_CHARS);
    let secret = named(
        "uses_a_key",
        &TOOL.replace("secrets = []", "secrets = [\"github_token\"]"),
    );
    let paths = volume(
        &dir,
        &[
            (&long, &named(&long, TOOL), Some(SCHEMA)),
            (&fits, &named(&fits, TOOL), Some(SCHEMA)),
            ("uses_a_key", &secret, Some(SCHEMA)),
        ],
    );
    let (tools, skipped) = listed(&paths);
    assert_eq!(
        tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        [fits.as_str()]
    );
    let skipped = skipped.join("\n");
    assert!(
        skipped.contains(&format!(
            "tools/{long}: the name is longer than {NAME_CHARS}"
        )),
        "{skipped}"
    );
    assert!(
        skipped.contains("tools/uses_a_key: needs secrets"),
        "{skipped}"
    );
    let refused = call(&paths, "uses_a_key", &json!({})).unwrap_err();
    assert!(refused.contains("needs secrets"), "{refused}");
}

/// The listing reads the generation the `harness` link names, nothing else:
/// a tool only in a newer view is not listed. A link that is missing or
/// leads nowhere, or a `tools` that cannot be read, lists nothing with a
/// line, never a silent "no tools" (#392 review, ADR 0007).
#[test]
fn the_listing_follows_the_link_and_says_when_it_cannot() {
    let dir = Dir::new();
    let paths = volume(&dir, &[("repo_digest", TOOL, Some(SCHEMA))]);
    let newer = dir.0.join("home/harness.d/8/tools/newer_tool");
    fs::create_dir_all(newer.join("schema")).unwrap();
    fs::write(newer.join("tool.toml"), named("newer_tool", TOOL)).unwrap();
    fs::write(newer.join("schema/input.json"), SCHEMA).unwrap();
    let (tools, skipped) = listed(&paths);
    assert_eq!(
        tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["repo_digest"]
    );
    assert!(skipped.is_empty(), "{skipped:?}");

    // Dangling, then missing.
    let link = paths.harness_view();
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(dir.0.join("home/harness.d/9"), &link).unwrap();
    let (tools, skipped) = listed(&paths);
    assert_eq!(tools, Vec::new());
    assert!(
        skipped[0].contains("no generation behind the harness link"),
        "{skipped:?}"
    );
    fs::remove_file(&link).unwrap();
    let (tools, skipped) = listed(&paths);
    assert_eq!(tools, Vec::new());
    assert!(
        skipped[0].contains("no generation behind the harness link"),
        "{skipped:?}"
    );

    // `tools` that is not a directory cannot be read: said, not silent.
    let view = dir.0.join("home/harness.d/10");
    fs::create_dir_all(&view).unwrap();
    fs::write(view.join("tools"), "not a directory").unwrap();
    std::os::unix::fs::symlink(&view, &link).unwrap();
    let (tools, skipped) = listed(&paths);
    assert_eq!(tools, Vec::new());
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].contains("tools"), "{skipped:?}");
}
