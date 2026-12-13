//! T08 §4.3 `tool_by_program` and the exposed command tools of a
//! generation (T02-15): read from the generation, never from the call.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HostPattern};
use andromeda_harness::store::{Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source};
use andromeda_harness::tool_exec::{exposed_command_tools, tool_by_program};
use andromeda_harness::view::{Layout, ensure_active};
use chrono::{TimeZone, Utc};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "andromeda-tool-exec-{}-{}",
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
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tool(name: &str, kind: &str, argv0: &str, expose: bool, network: &str, secrets: &str) -> String {
    let entry = if kind == "mcp_http" {
        "type = \"mcp_http\"\nurl = \"https://mcp.example.com/x\"".to_owned()
    } else {
        format!("type = \"{kind}\"\nargv = [\"{argv0}\"]")
    };
    format!(
        "schema = 1\nname = \"{name}\"\ndescription = \"d\"\nexpose_to_harness = {expose}\n\
         [entry]\n{entry}\n[requires]\nnetwork = [{network}]\nsecrets = [{secrets}]\n\
         [limits]\nwall_seconds = 60\nmemory_bytes = 268435456\noutput_bytes = 1048576\n"
    )
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

/// A factory layer with an exposed command tool (`weather`), a hidden one,
/// an MCP stdio one and a secrets one; generation 1 active.
fn home() -> (Dir, Layout, GenerationStore) {
    let dir = Dir::new();
    let factory = dir.0.join("lib/defaults/harness");
    for (name, text) in [
        (
            "weather",
            tool(
                "weather",
                "command",
                "./bin/run",
                true,
                "\"b.example.com\", \".a.example.com\", \"b.example.com\"",
                "",
            ),
        ),
        ("hidden", tool("hidden", "command", "run", false, "", "")),
        (
            "mcp_local",
            tool("mcp_local", "mcp_stdio", "server", true, "", ""),
        ),
        (
            "vault",
            tool("vault", "command", "run", true, "", "\"api_key\""),
        ),
    ] {
        fs::create_dir_all(factory.join("tools").join(name)).unwrap();
        fs::write(factory.join("tools").join(name).join("tool.toml"), text).unwrap();
    }
    fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
    let lisa = dir.0.join("lib/defaults/lisa-plugin");
    fs::create_dir_all(&lisa).unwrap();
    let layout = Layout {
        factory_harness: factory,
        factory_lisa: lisa,
        views: dir.0.join("home/harness.d"),
        link: dir.0.join("home/harness"),
    };
    fs::create_dir_all(dir.0.join("home")).unwrap();
    let store = GenerationStore::open(&dir.0.join("home/generations")).unwrap();
    ensure_active(&store, &layout, Utc::now()).unwrap();
    (dir, layout, store)
}

fn program(layout: &Layout, rest: &str) -> PathBuf {
    layout.link.join("tools").join(rest)
}

fn generation(store: &GenerationStore, n: u64, mut entries: Vec<Entry>) {
    entries.sort_by(|a, b| (a.domain, &a.path).cmp(&(b.domain, &b.path)));
    let lock = store.lock().unwrap();
    let factory = store.manifest(g(1)).unwrap().factory_digest;
    store
        .write(
            &lock,
            &Manifest {
                generation: g(n),
                factory_digest: factory,
                entries,
            },
            &Meta {
                generation: g(n),
                parent: Some(g(n - 1)),
                created_at: Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap(),
                source: Source::Change {
                    change: ChangeId::new(),
                },
                proposer: "harness".into(),
                session: None,
                tainted: false,
                classification: None,
                title: format!("generation {n}"),
                verify: None,
                factory_conflicts: Vec::new(),
                marked_good_at: None,
            },
        )
        .unwrap();
    store.set_current(&lock, g(n)).unwrap();
}

/// The exact entry of an exposed command tool gives its facts: the hosts
/// as written, sorted and deduplicated (not capped), and whether it needs
/// secrets.
#[test]
fn an_exposed_command_tool_is_found_by_its_exact_program() {
    let (_dir, layout, store) = home();
    let facts = tool_by_program(&store, &layout, g(1), &program(&layout, "weather/bin/run"))
        .unwrap()
        .expect("found");
    assert_eq!(facts.name, "weather");
    assert_eq!(facts.program, program(&layout, "weather/bin/run"));
    assert_eq!(
        facts.network,
        [
            HostPattern::suffix(".a.example.com").unwrap(),
            HostPattern::exact("b.example.com").unwrap(),
        ]
    );
    assert!(!facts.requires_secrets);
    assert_eq!(facts.limits.wall_seconds, 60);
    let vault = tool_by_program(&store, &layout, g(1), &program(&layout, "vault/run"))
        .unwrap()
        .unwrap();
    assert!(vault.requires_secrets);
}

/// `None` for anything but the exact entry of an exposed command tool:
/// a tool not exposed, an MCP tool, a relative path, a path with `..`, a
/// prefix or a sibling of the program, another tool's directory, a path
/// outside `harness/tools/`.
#[test]
fn nothing_else_is_a_generation_tool() {
    let (_dir, layout, store) = home();
    let none = |p: &Path| {
        assert_eq!(
            tool_by_program(&store, &layout, g(1), p).unwrap(),
            None,
            "{}",
            p.display()
        );
    };
    none(&program(&layout, "hidden/run"));
    none(&program(&layout, "mcp_local/server"));
    none(Path::new("harness/tools/weather/bin/run"));
    none(&program(&layout, "weather/x/../bin/run"));
    none(&program(&layout, "x/../weather/bin/run"));
    none(&program(&layout, "weather/bin/ru"));
    none(&program(&layout, "weather/bin/run2"));
    none(&program(&layout, "weather/bin/run/x"));
    none(&program(&layout, "weather/bin"));
    none(&program(&layout, "vault/bin/run"));
    none(&program(&layout, "nosuch/run"));
    none(Path::new("/usr/bin/run"));
}

/// A generation's own overlay counts: a tool it adds is found, one it
/// whites out is not, in that generation; the previous generation keeps
/// its own.
#[test]
fn a_generation_is_read_as_it_is() {
    let (_dir, layout, store) = home();
    let text = tool("fetcher", "command", "fetch", true, "\"c.example.com\"", "");
    let put = Entry {
        domain: Domain::Andromeda,
        path: "tools/fetcher/tool.toml".into(),
        op: EntryOp::Put {
            sha256: store.objects().put(text.as_bytes()).unwrap(),
            mode: 0o644,
            size: text.len() as u64,
        },
    };
    let gone = Entry {
        domain: Domain::Andromeda,
        path: "tools/weather".into(),
        op: EntryOp::Whiteout,
    };
    generation(&store, 2, vec![put, gone]);
    let names = |n| -> Vec<String> {
        exposed_command_tools(&store, &layout, g(n))
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect()
    };
    assert_eq!(names(1), ["vault", "weather"]);
    assert_eq!(names(2), ["fetcher", "vault"]);
    let fetch = program(&layout, "fetcher/fetch");
    assert!(
        tool_by_program(&store, &layout, g(2), &fetch)
            .unwrap()
            .is_some()
    );
    assert!(
        tool_by_program(&store, &layout, g(1), &fetch)
            .unwrap()
            .is_none()
    );
    let weather = program(&layout, "weather/bin/run");
    assert!(
        tool_by_program(&store, &layout, g(2), &weather)
            .unwrap()
            .is_none()
    );
    assert!(
        tool_by_program(&store, &layout, g(1), &weather)
            .unwrap()
            .is_some()
    );
}

/// A manifest that does not parse is an error (the callers fail closed),
/// not a tool that is not there.
#[test]
fn a_manifest_that_does_not_parse_is_an_error() {
    let (dir, layout, store) = home();
    let broken = dir.0.join("lib/defaults/harness/tools/weather/tool.toml");
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&dir.0)
        .status();
    fs::write(&broken, "not toml [").unwrap();
    assert!(tool_by_program(&store, &layout, g(1), &program(&layout, "weather/bin/run")).is_err());
    assert!(exposed_command_tools(&store, &layout, g(1)).is_err());
}

/// #386 review: a stray file in the factory layer's `tools/` (`README`,
/// `.DS_Store`) is not a tool: the read does not fail on it, and a program
/// under it is no tool either.
#[test]
fn a_stray_file_among_the_tools_is_not_a_tool() {
    let (dir, layout, store) = home();
    let tools = dir.0.join("lib/defaults/harness/tools");
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&dir.0)
        .status();
    fs::write(tools.join("README"), "tools live here\n").unwrap();
    fs::write(tools.join(".DS_Store"), [0u8, 1, 2]).unwrap();
    let names: Vec<String> = exposed_command_tools(&store, &layout, g(1))
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["vault", "weather"]);
    assert_eq!(
        tool_by_program(&store, &layout, g(1), &program(&layout, "README/run")).unwrap(),
        None
    );
}
