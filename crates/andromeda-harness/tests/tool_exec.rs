//! T08 §4.3 `tool_by_program` and the exposed command tools of a
//! generation (T02-15): read from the generation, never from the call.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use andromeda_core::{ChangeId, GenerationId, HostPattern};
use andromeda_harness::store::{Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source};
use andromeda_harness::tool_exec::{exposed_command_tools, tool_by_program};
use andromeda_harness::view::{Layout, ensure_active, switch_to};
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

/// Generation `n` (parent `n - 1`) with `entries`, made current and its
/// view materialized and linked, as an activation does.
fn generation(store: &GenerationStore, layout: &Layout, n: u64, mut entries: Vec<Entry>) {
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
    switch_to(store, &lock, layout, g(n)).unwrap();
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
    generation(&store, &layout, 2, vec![put, gone]);
    let names = |n| -> Vec<String> {
        exposed_command_tools(&layout, g(n))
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
/// not a tool that is not there. It is read from the generation's view.
#[test]
fn a_manifest_that_does_not_parse_is_an_error() {
    let (dir, layout, store) = home();
    let broken = layout.views.join("000001/tools/weather/tool.toml");
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&dir.0)
        .status();
    fs::write(&broken, "not toml [").unwrap();
    assert!(tool_by_program(&store, &layout, g(1), &program(&layout, "weather/bin/run")).is_err());
    assert!(exposed_command_tools(&layout, g(1)).is_err());
}

/// #386 review: a stray file in the factory layer's `tools/` (`README`,
/// `.DS_Store`), and so in a view made from it, is not a tool: the read
/// does not fail on it, and a program under it is no tool either.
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
    generation(&store, &layout, 2, Vec::new());
    assert!(
        layout.views.join("000002/tools/README").is_file(),
        "in the view"
    );
    let names: Vec<String> = exposed_command_tools(&layout, g(2))
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["vault", "weather"]);
    assert_eq!(
        tool_by_program(&store, &layout, g(2), &program(&layout, "README/run")).unwrap(),
        None
    );
}

/// #386 round 4 (Track B): the facts come from the generation's own sealed
/// view, the one `sealed_program` is in. The installed factory layer
/// replaced on disk under a running daemon (an image update) changes
/// nothing for generation 1: its facts still match its view. A generation
/// made after it is materialized from the new factory layer and says so.
#[test]
fn the_facts_come_from_the_generations_view_not_the_installed_factory() {
    let (dir, layout, store) = home();
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&dir.0)
        .status();
    fs::write(
        dir.0.join("lib/defaults/harness/tools/weather/tool.toml"),
        tool(
            "weather",
            "command",
            "./bin/run",
            true,
            "\"changed.example.com\"",
            "\"api_key\"",
        ),
    )
    .unwrap();
    let weather = program(&layout, "weather/bin/run");
    let written = [
        HostPattern::suffix(".a.example.com").unwrap(),
        HostPattern::exact("b.example.com").unwrap(),
    ];
    let one = tool_by_program(&store, &layout, g(1), &weather)
        .unwrap()
        .unwrap();
    assert_eq!(one.network, written, "generation 1's view");
    assert!(!one.requires_secrets);
    let listed = exposed_command_tools(&layout, g(1)).unwrap();
    let listed = listed.iter().find(|f| f.name == "weather").unwrap();
    assert_eq!(listed.network, written);

    generation(&store, &layout, 2, Vec::new());
    let two = tool_by_program(&store, &layout, g(2), &weather)
        .unwrap()
        .unwrap();
    assert_eq!(
        two.network,
        [HostPattern::exact("changed.example.com").unwrap()]
    );
    assert!(two.requires_secrets);
    let still = tool_by_program(&store, &layout, g(1), &weather)
        .unwrap()
        .unwrap();
    assert_eq!(still.network, written, "generation 1 is still its own");
}

fn put(store: &GenerationStore, path: &str, content: &str, mode: u32) -> Entry {
    Entry {
        domain: Domain::Andromeda,
        path: path.into(),
        op: EntryOp::Put {
            sha256: store.objects().put(content.as_bytes()).unwrap(),
            mode,
            size: content.len() as u64,
        },
    }
}

/// #386 review (Track B), the link and the generation: the facts of
/// generation N name N's own sealed file (`harness.d/<N's view>/…`) while
/// N+1 is linked, with N's hosts, and N+1's name its own; `program` stays
/// the link path both times. A generation whose view is no longer kept is
/// an error for one of its tools (nothing to run as it), not for a path
/// that is no tool. `argv` is the manifest's, as written.
#[test]
fn the_facts_name_the_generations_own_sealed_file() {
    let (_dir, layout, store) = home();
    let fetcher = |hosts: &str| {
        tool("fetcher", "command", "fetch", true, hosts, "")
            .replace("argv = [\"fetch\"]", "argv = [\"fetch\", \"--json\"]")
    };
    generation(
        &store,
        &layout,
        2,
        vec![
            put(
                &store,
                "tools/fetcher/tool.toml",
                &fetcher("\"two.example.com\""),
                0o644,
            ),
            put(&store, "tools/fetcher/fetch", "#!/bin/sh\n# two\n", 0o755),
        ],
    );
    generation(
        &store,
        &layout,
        3,
        vec![
            put(
                &store,
                "tools/fetcher/tool.toml",
                &fetcher("\"three.example.com\""),
                0o644,
            ),
            put(&store, "tools/fetcher/fetch", "#!/bin/sh\n# three\n", 0o755),
        ],
    );
    let fetch = program(&layout, "fetcher/fetch");
    let two = tool_by_program(&store, &layout, g(2), &fetch)
        .unwrap()
        .unwrap();
    let three = tool_by_program(&store, &layout, g(3), &fetch)
        .unwrap()
        .unwrap();
    assert_eq!(
        (&two.program, &three.program),
        (&fetch, &fetch),
        "the link path"
    );
    assert_eq!(
        two.sealed_program,
        layout.views.join("000002/tools/fetcher/fetch")
    );
    assert_eq!(
        three.sealed_program,
        layout.views.join("000003/tools/fetcher/fetch")
    );
    assert_eq!(
        fs::read_to_string(&two.sealed_program).unwrap(),
        "#!/bin/sh\n# two\n"
    );
    assert_eq!(
        two.network,
        [HostPattern::exact("two.example.com").unwrap()]
    );
    assert_eq!(
        three.network,
        [HostPattern::exact("three.example.com").unwrap()]
    );
    assert_eq!(two.argv, ["fetch", "--json"]);
    let listed = exposed_command_tools(&layout, g(2)).unwrap();
    let listed = listed.iter().find(|f| f.name == "fetcher").unwrap();
    assert_eq!(listed.sealed_program, two.sealed_program);
    assert_eq!(listed.argv, ["fetch", "--json"]);

    // Two more activations: generation 2's view is pruned (§4.4 keeps the
    // current and the previous generation's).
    generation(&store, &layout, 4, Vec::new());
    generation(&store, &layout, 5, Vec::new());
    assert!(
        tool_by_program(&store, &layout, g(2), &fetch).is_err(),
        "no view of 2"
    );
    assert!(exposed_command_tools(&layout, g(2)).is_err());
    assert_eq!(
        tool_by_program(&store, &layout, g(2), &program(&layout, "nosuch/run")).unwrap(),
        None,
        "no tool: no view needed"
    );
}

/// #386 review (Track B): a generation's `tools/<name>/tool.toml` replaces
/// the factory tool of that name (its argv and hosts, its program path),
/// and a whiteout of the manifest hides the factory tool.
#[test]
fn an_overlay_tool_replaces_the_factory_one_and_a_whiteout_hides_it() {
    let (_dir, layout, store) = home();
    let replaced = tool(
        "weather",
        "command",
        "./bin/run2",
        true,
        "\"z.example.com\"",
        "",
    )
    .replace("argv = [\"./bin/run2\"]", "argv = [\"./bin/run2\", \"-v\"]");
    generation(
        &store,
        &layout,
        2,
        vec![put(&store, "tools/weather/tool.toml", &replaced, 0o644)],
    );
    let new = program(&layout, "weather/bin/run2");
    let old = program(&layout, "weather/bin/run");
    let facts = tool_by_program(&store, &layout, g(2), &new)
        .unwrap()
        .unwrap();
    assert_eq!(facts.argv, ["./bin/run2", "-v"]);
    assert_eq!(
        facts.network,
        [HostPattern::exact("z.example.com").unwrap()]
    );
    assert_eq!(
        tool_by_program(&store, &layout, g(2), &old).unwrap(),
        None,
        "the factory's"
    );
    assert!(
        tool_by_program(&store, &layout, g(1), &old)
            .unwrap()
            .is_some()
    );

    let hidden = Entry {
        domain: Domain::Andromeda,
        path: "tools/weather/tool.toml".into(),
        op: EntryOp::Whiteout,
    };
    generation(&store, &layout, 3, vec![hidden]);
    assert_eq!(tool_by_program(&store, &layout, g(3), &old).unwrap(), None);
    assert_eq!(tool_by_program(&store, &layout, g(3), &new).unwrap(), None);
    let names: Vec<String> = exposed_command_tools(&layout, g(3))
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, ["vault"]);
}

/// `materialize` writes no links: a `tool.toml` in a view that is a link
/// (to text that would parse) is an error, not followed.
#[test]
fn a_link_in_the_view_is_an_error() {
    let (dir, layout, store) = home();
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&dir.0)
        .status();
    let manifest = layout.views.join("000001/tools/weather/tool.toml");
    let elsewhere = dir.0.join("elsewhere.toml");
    fs::copy(&manifest, &elsewhere).unwrap();
    fs::remove_file(&manifest).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &manifest).unwrap();
    assert!(tool_by_program(&store, &layout, g(1), &program(&layout, "weather/bin/run")).is_err());
    assert!(exposed_command_tools(&layout, g(1)).is_err());
}
