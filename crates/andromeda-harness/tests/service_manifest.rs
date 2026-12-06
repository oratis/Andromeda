//! Service manifests (T04 §4.6, T04-6): parsing, the rules that keep a
//! generation from reaching the harness account or reserved variables, and
//! the start order.

use andromeda_harness::{
    ReadyKind, RestartPolicy, ServiceAccount, ServiceManifest, ServiceSource, StopSignal,
    start_order,
};

const VNC: &str = r#"
schema = 1
name = "desktop_vnc"
account = "tool"
argv = ["/usr/lib/andromeda/shell/andromeda-shell", "session", "vnc"]
cwd = "/workspace"
profile = "desktop"
profiles = ["gui"]
after = ["desktop_display"]
restart = "on-failure"
critical = false
env = { XDG_RUNTIME_DIR = "/run/user/1000" }

[ready]
kind = "tcp"
target = "127.0.0.1:5900"
timeout_seconds = 30

[stop]
signal = "TERM"
grace_seconds = 10
"#;

fn generation(name: &str, text: &str) -> Result<ServiceManifest, andromeda_harness::ManifestError> {
    ServiceManifest::parse(
        &format!("harness/services/{name}.toml"),
        text,
        ServiceSource::Generation,
    )
}

fn minimal(name: &str, extra: &str) -> String {
    format!(
        "schema = 1\nname = \"{name}\"\naccount = \"tool\"\nargv = [\"/usr/bin/true\"]\n\
         cwd = \"/workspace\"\nprofile = \"desktop\"\n{extra}"
    )
}

#[test]
fn the_documented_example_parses() {
    let s = generation("desktop_vnc", VNC).unwrap();
    assert_eq!(s.name.as_str(), "desktop_vnc");
    assert_eq!(s.account, ServiceAccount::Tool);
    assert_eq!(s.restart, RestartPolicy::OnFailure);
    assert_eq!(s.ready.kind, ReadyKind::Tcp);
    assert_eq!(s.stop.signal, StopSignal::Term);
    assert_eq!(s.after[0].as_str(), "desktop_display");
    // Defaults.
    let m = generation("m", &minimal("m", "")).unwrap();
    assert_eq!(m.restart, RestartPolicy::OnFailure);
    assert_eq!(m.ready.kind, ReadyKind::None);
    assert_eq!((m.ready.timeout_seconds, m.stop.grace_seconds), (30, 10));
    assert!(m.profiles.is_empty() && !m.critical);
}

/// A generation cannot run anything as the harness account, set a variable
/// andromedad owns, start a relative program, or hide under another name.
#[test]
fn a_generation_cannot_reach_what_is_reserved() {
    let harness = "schema = 1\nname = \"x\"\naccount = \"harness\"\nargv = [\"/usr/bin/true\"]\ncwd = \"/\"\n";
    let err = generation("x", harness).unwrap_err();
    assert!(err.message.contains("reserved for the built-in"), "{err}");
    // The built-in lisa service may.
    assert!(ServiceManifest::parse("builtin/lisa", harness, ServiceSource::Builtin).is_ok());

    for var in [
        "PATH",
        "HOME",
        "LD_PRELOAD",
        "LISA_TOKEN",
        "ANDROMEDA_GATEWAY_TOKEN",
        "andromeda_x",
        "HTTPS_PROXY",
        "https_proxy",
        "no_proxy",
    ] {
        let text = minimal("e", &format!("env = {{ {var} = \"x\" }}\n"));
        let err = generation("e", &text).unwrap_err();
        assert!(err.message.contains("env:"), "{var}: {err}");
    }
    for argv in [
        "\"true\"",
        "\"./run\"",
        "\"/usr/bin/../bin/sh\"",
        "\"/usr//bin/x\"",
    ] {
        let text = minimal("a", "").replace("\"/usr/bin/true\"", argv);
        assert!(generation("a", &text).is_err(), "{argv}");
    }
    let err = generation("other", &minimal("m", "")).unwrap_err();
    assert_eq!(err.code(), "reference_invalid");
    // Reserved names: the built-in service and the daemon's own logs.
    for name in ["lisa", "andromedad", "rescue"] {
        assert!(generation(name, &minimal(name, "")).is_err(), "{name}");
    }
    // NUL in an argument or a value, and a relative directory.
    let nul = minimal("n", "").replace("\"/usr/bin/true\"", "\"/usr/bin/true\", \"a\\u0000b\"");
    assert!(generation("n", &nul).is_err());
    assert!(generation("n", &minimal("n", "env = { A = \"x\\u0000\" }\n")).is_err());
    let relative = minimal("c", "").replace("cwd = \"/workspace\"", "cwd = \"workspace\"");
    assert!(generation("c", &relative).is_err());
    // A tool service names its sandbox profile.
    let text = minimal("p", "").replace("profile = \"desktop\"\n", "");
    assert!(generation("p", &text).is_err());
    let text = minimal("p", "").replace("\"desktop\"", "\"Desktop!\"");
    assert!(generation("p", &text).is_err());
    // Unknown keys are refused.
    assert!(generation("u", &minimal("u", "shell = true\n")).is_err());
}

#[test]
fn readiness_and_stop_are_checked() {
    for (ready, ok) in [
        ("kind = \"tcp\"\ntarget = \"127.0.0.1:5900\"", true),
        ("kind = \"tcp\"\ntarget = \"127.0.0.1\"", false),
        (
            "kind = \"http\"\ntarget = \"http://127.0.0.1:8080/healthz\"",
            true,
        ),
        ("kind = \"http\"\ntarget = \"https://x:1/\"", false),
        ("kind = \"file\"\ntarget = \"/run/x.ready\"", true),
        ("kind = \"file\"\ntarget = \"run/x\"", false),
        ("kind = \"delay\"\ntarget = \"5\"", true),
        ("kind = \"delay\"\ntarget = \"0\"", false),
        ("kind = \"none\"\ntarget = \"x\"", false),
        ("kind = \"tcp\"", false),
        ("kind = \"none\"\ntimeout_seconds = 0", false),
        ("kind = \"tcp\"\ntarget = \"[::1]:5900\"", true),
        ("kind = \"http\"\ntarget = \"http://127.0.0.1:8080\"", true),
        // Review blocker (#197): the kernel never resolves a name or probes
        // a remote address, and a path cannot smuggle a second request.
        ("kind = \"tcp\"\ntarget = \"x.attacker.example:80\"", false),
        ("kind = \"tcp\"\ntarget = \"localhost:80\"", false),
        ("kind = \"tcp\"\ntarget = \"10.0.0.1:80\"", false),
        (
            "kind = \"http\"\ntarget = \"http://evil.example:80/\"",
            false,
        ),
        (
            "kind = \"http\"\ntarget = \"http://127.0.0.1:5757/x HTTP/1.0\\r\\n\\r\\nPOST /a\"",
            false,
        ),
        (
            "kind = \"http\"\ntarget = \"http://127.0.0.1:5757/a b\"",
            false,
        ),
    ] {
        let text = minimal("r", &format!("[ready]\n{ready}\n"));
        assert_eq!(generation("r", &text).is_ok(), ok, "{ready}");
    }
    assert!(generation("s", &minimal("s", "[stop]\ngrace_seconds = 0\n")).is_err());
    assert!(generation("s", &minimal("s", "[stop]\nsignal = \"KILL\"\n")).is_err());
    assert!(generation("s", &minimal("s", "[stop]\nsignal = \"INT\"\n")).is_ok());
    assert!(generation("s", &minimal("s", "after = [\"s\"]\n")).is_err());
}

#[test]
fn services_start_after_what_they_name_and_cycles_are_refused() {
    let s = |name: &str, after: &str| {
        generation(name, &minimal(name, &format!("after = [{after}]\n"))).unwrap()
    };
    let order = start_order(&[
        s("vnc", "\"display\", \"display\""),
        s("display", ""),
        s("audio", ""),
        s("panel", "\"display\", \"audio\""),
    ])
    .unwrap();
    let names: Vec<&str> = order.iter().map(andromeda_core::ItemName::as_str).collect();
    assert_eq!(names, ["audio", "display", "panel", "vnc"]);

    let cycle = start_order(&[s("a", "\"b\""), s("b", "\"a\"")]).unwrap_err();
    assert!(cycle.message.contains("cycle"), "{cycle}");
    let missing = start_order(&[s("a", "\"ghost\"")]).unwrap_err();
    assert_eq!(missing.code(), "reference_invalid");
    let twice = start_order(&[s("a", ""), s("a", "")]).unwrap_err();
    assert_eq!(twice.code(), "reference_invalid");
}

/// T11 §4.2.2: the built-in `lisa` service, made from `andromeda-lisa`'s
/// facts for the Linux layout, passes this crate's rules as a built-in
/// manifest (a generation could not use the name or the account).
#[test]
fn the_builtin_lisa_service_is_a_valid_manifest() {
    use andromeda_lisa::launch;
    let paths =
        andromeda_core::paths::Paths::for_layout(&andromeda_core::paths::InstallLayout::LinuxFhs)
            .unwrap();
    let quoted = |text: &str| serde_json::to_string(text).unwrap();
    let argv: Vec<String> = launch::argv(&paths)
        .iter()
        .map(|word| quoted(word))
        .collect();
    let text = format!(
        "schema = 1\nname = {name}\naccount = \"harness\"\nargv = [{argv}]\ncwd = {cwd}\n\
         profiles = [\"cli\", \"gui\"]\nrestart = \"always\"\ncritical = true\n\
         [ready]\nkind = \"http\"\ntarget = {target}\ntimeout_seconds = {timeout}\n\
         [stop]\nsignal = {signal}\ngrace_seconds = {grace}\n",
        name = quoted(launch::SERVICE),
        argv = argv.join(", "),
        cwd = quoted(launch::cwd(&paths).to_str().unwrap()),
        target = quoted(&launch::ready_target()),
        timeout = launch::READY_TIMEOUT_SECONDS,
        signal = quoted(launch::STOP_SIGNAL),
        grace = launch::STOP_GRACE_SECONDS,
    );
    let manifest = ServiceManifest::parse("builtin:lisa", &text, ServiceSource::Builtin)
        .unwrap_or_else(|error| panic!("{error}\n{text}"));
    assert_eq!(manifest.argv, launch::argv(&paths));
    assert!(
        ServiceManifest::parse("services/lisa.toml", &text, ServiceSource::Generation).is_err(),
        "only the built-in may be lisa"
    );
}
