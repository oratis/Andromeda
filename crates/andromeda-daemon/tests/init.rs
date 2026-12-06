//! `andromeda-init` (T04-7, T04 §4.11): `--prepare`, `--apply-apt` and the
//! PID 1 loop, run without root against temporary directories, stand-in
//! `dpkg-query` and `apt-get` scripts, and `sh` children.
#![cfg(unix)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_daemon::accounts::FileAccountDb;
use andromeda_daemon::config::Accounts;
use andromeda_daemon::init::apt::{self, AptEnv};
use andromeda_daemon::init::pid1::{self, Event, Pid1Config, Starter};
use andromeda_daemon::init::prepare::{self, Layout, Owners};
use andromeda_daemon::init::restart::Ended;

fn me() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// Every owner is the test user: only modes and placement are checked
/// here (changing owners needs root).
fn owners() -> Owners {
    let (u, g) = me();
    Owners {
        kernel: (u, g),
        harness_gid: g,
        tool: (u, g),
        workspace_gid: g,
        operators_gid: g,
    }
}

fn layout(root: &Path, gui: bool, place_workspace: bool) -> Layout {
    Layout {
        home: root.join("var/lib/andromeda"),
        runtime_dir: root.join("run/andromeda"),
        sandbox_dir: Some(root.join("run/andromeda-sandbox")),
        user_runtime_root: Some(root.join("run/user")),
        desktop_dir: gui.then(|| root.join("run/andromeda-desktop")),
        workspace: root.join("workspace"),
        place_workspace,
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Steps 2–3: every directory of 00 §3.2 and §3.3 with its mode; a second
/// run creates nothing and never changes an existing directory.
#[test]
fn prepare_creates_the_runtime_and_volume_directories_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, true, false);
    let done = prepare::prepare(&l, &owners(), me()).unwrap();
    let (u, _) = me();
    let home = &l.home;
    for (path, want) in [
        (l.runtime_dir.clone(), 0o755),
        (root.join("run/andromeda-sandbox"), 0o700),
        (root.join(format!("run/user/{u}")), 0o700),
        (root.join("run/andromeda-desktop"), 0o2750),
        (home.clone(), 0o755),
        (home.join("kernel"), 0o700),
        (home.join("generations"), 0o700),
        (home.join("harness.d"), 0o755),
        (home.join("lisa"), 0o3770),
        (home.join("logs"), 0o750),
        (home.join("cache"), 0o755),
    ] {
        assert_eq!(mode(&path), want, "{}", path.display());
        assert!(done.created.contains(&path), "{}", path.display());
    }
    // Existing directories are left as they are.
    std::fs::set_permissions(home.join("logs"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let again = prepare::prepare(&l, &owners(), me()).unwrap();
    assert_eq!(again, prepare::Prepared::default());
    assert_eq!(mode(&home.join("logs")), 0o700);
    // `cli` has no desktop directory.
    let tmp2 = tempfile::tempdir().unwrap();
    let cli = layout(&tmp2.path().canonicalize().unwrap(), false, false);
    prepare::prepare(&cli, &owners(), me()).unwrap();
    assert!(!tmp2.path().join("run/andromeda-desktop").exists());
}

/// F07 §3.5: a `kernel/` with group or other bits stops the start and is
/// never repaired.
#[test]
fn prepare_refuses_an_open_kernel_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let l = layout(&tmp.path().canonicalize().unwrap(), false, false);
    let kernel = l.home.join("kernel");
    std::fs::create_dir_all(&kernel).unwrap();
    std::fs::set_permissions(&l.home, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&kernel, std::fs::Permissions::from_mode(0o750)).unwrap();
    let err = prepare::prepare(&l, &owners(), me()).unwrap_err();
    assert!(err.message.contains("does not repair"), "{err}");
    assert_eq!(mode(&kernel), 0o750);
}

/// T12 §4.5: a volume root owned by someone else is taken over only when
/// empty; a non-empty one stops the start.
#[test]
fn prepare_never_takes_over_a_foreign_volume_with_data() {
    let tmp = tempfile::tempdir().unwrap();
    let l = layout(&tmp.path().canonicalize().unwrap(), false, false);
    std::fs::create_dir_all(&l.runtime_dir).unwrap();
    std::fs::create_dir_all(l.home.join("someone-elses")).unwrap();
    let mut o = owners();
    o.kernel.0 += 1;
    let err = prepare::prepare(&l, &o, me()).unwrap_err();
    assert!(err.message.contains("is not empty"), "{err}");
}

/// T12 §4.5, one volume: the image's empty `/workspace` becomes a link to
/// the real directory in the state volume; a non-empty one is refused.
#[test]
fn prepare_links_the_workspace_into_the_state_volume() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, true);
    std::fs::create_dir(&l.workspace).unwrap();
    let done = prepare::prepare(&l, &owners(), me()).unwrap();
    let real = l.home.join("workspace");
    assert_eq!(std::fs::read_link(&l.workspace).unwrap(), real);
    assert_eq!(mode(&real), 0o2775);
    assert!(done.linked.contains(&l.workspace));
    // Idempotent.
    assert_eq!(
        prepare::prepare(&l, &owners(), me()).unwrap(),
        prepare::Prepared::default()
    );

    let tmp = tempfile::tempdir().unwrap();
    let l = layout(&tmp.path().canonicalize().unwrap(), false, true);
    std::fs::create_dir(&l.workspace).unwrap();
    std::fs::write(l.workspace.join("notes.txt"), b"x").unwrap();
    let err = prepare::prepare(&l, &owners(), me()).unwrap_err();
    assert!(err.message.contains("non-empty"), "{err}");
    assert!(l.workspace.join("notes.txt").exists());
}

/// Step 2: missing accounts and shared uids are refused.
#[test]
fn owners_need_three_distinct_accounts_and_the_groups() {
    let tmp = tempfile::tempdir().unwrap();
    let passwd = tmp.path().join("passwd");
    let group = tmp.path().join("group");
    std::fs::write(
        &passwd,
        "andromeda:x:950:950::/nonexistent:/usr/sbin/nologin\nlisa:x:951:951::/x:/usr/sbin/nologin\nagent:x:1000:1000::/workspace/.home:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        &group,
        "andromeda:x:950:\nlisa:x:951:andromeda\nagent:x:1000:\nandromeda-operators:x:952:\nandromeda-ws:x:953:andromeda,lisa,agent\n",
    )
    .unwrap();
    let db = || FileAccountDb {
        passwd: passwd.clone(),
        group: group.clone(),
    };
    let o = prepare::resolve_owners(&Accounts::default(), &db()).unwrap();
    assert_eq!(o.kernel, (950, 950));
    assert_eq!(o.harness_gid, 951);
    assert_eq!(o.tool, (1000, 1000));
    assert_eq!((o.workspace_gid, o.operators_gid), (953, 952));
    std::fs::write(
        &group,
        "andromeda:x:950:\nlisa:x:951:\nagent:x:1000:\nandromeda-ws:x:953:\n",
    )
    .unwrap();
    let err = prepare::resolve_owners(&Accounts::default(), &db()).unwrap_err();
    assert!(err.message.contains("andromeda-operators"), "{err}");
    std::fs::write(
        &passwd,
        "andromeda:x:950:950::/n:/n\nlisa:x:950:951::/x:/n\nagent:x:1000:1000::/w:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        &group,
        "andromeda:x:950:\nlisa:x:951:\nagent:x:1000:\nandromeda-operators:x:952:\nandromeda-ws:x:953:\n",
    )
    .unwrap();
    assert!(prepare::resolve_owners(&Accounts::default(), &db()).is_err());
}

// --- apt -----------------------------------------------------------------

struct AptFixture {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    env: AptEnv,
}

/// `dpkg-query` prints `installed.txt`; `apt-get install` appends its
/// names (as `name<TAB>version`), except `broken`, and logs every call.
fn apt_fixture(installed: &str, manifest: Option<&str>) -> AptFixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    std::fs::write(dir.join("installed.txt"), installed).unwrap();
    let script = |name: &str, body: &str| {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let d = dir.display();
    let dpkg_query = script("dpkg-query", &format!("cat {d}/installed.txt"));
    let apt_get = script(
        "apt-get",
        &format!(
            r#"echo "$*" >> {d}/calls.txt
[ "$1" = update ] && exit 0
[ -f {d}/slow ] && sleep 10
fail=0
past=0
for a in "$@"; do
  if [ "$past" = 1 ]; then
    if [ "$a" = broken ]; then fail=1; echo "E: Unable to locate package broken" >&2
    else n=${{a%%=*}}; v=${{a#*=}}; [ "$v" = "$a" ] && v=1.0; printf '%s\t%s\tinstalled\n' "$n" "$v" >> {d}/installed.txt; fi
  fi
  [ "$a" = -- ] && past=1
done
exit $((fail * 100))"#
        ),
    );
    let manifest_path = dir.join("packages.toml");
    if let Some(m) = manifest {
        std::fs::write(&manifest_path, m).unwrap();
    }
    std::fs::write(
        dir.join("image.json"),
        r#"{"build_id":"b-123","version":"0.2.0"}"#,
    )
    .unwrap();
    let mut env = AptEnv::bare(dpkg_query, apt_get, manifest_path, &dir);
    env.timeout = Duration::from_secs(20);
    AptFixture {
        _tmp: tmp,
        dir,
        env,
    }
}

fn calls(f: &AptFixture) -> String {
    std::fs::read_to_string(f.dir.join("calls.txt")).unwrap_or_default()
}

/// T12 §4.12: only what is missing is installed; nothing missing means
/// no `apt-get` at all (no network on most starts).
#[test]
fn apply_apt_installs_only_what_is_missing() {
    let manifest = "schema = 1\n[[apt]]\nname = \"jq\"\n[[apt]]\nname = \"ripgrep\"\nversion = \"14.1.0-1\"\n[[npm]]\nname = \"typescript\"\n";
    let f = apt_fixture(
        "jq\t1.7\tinstalled\nripgrep\t13.0-1\tinstalled\n",
        Some(manifest),
    );
    let report = apt::apply(&f.env).unwrap();
    // ripgrep is at another version: installed at the pinned one.
    assert_eq!(report.installed, ["ripgrep"]);
    assert_eq!(report.failed, []);
    assert_eq!(report.build_id.as_deref(), Some("b-123"));
    let c = calls(&f);
    assert!(c.starts_with("update\n"), "{c}");
    assert!(
        c.contains(
            "-y --no-install-recommends -o Dpkg::Options::=--force-confold \
             -o Dpkg::Options::=--force-confdef install -- ripgrep=14.1.0-1"
        ),
        "{c}"
    );
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&f.env.report).unwrap()).unwrap();
    assert_eq!(written["installed"], serde_json::json!(["ripgrep"]));
    // Now everything is there: no apt-get call at all.
    std::fs::remove_file(f.dir.join("calls.txt")).unwrap();
    let report = apt::apply(&f.env).unwrap();
    assert_eq!((report.installed.len(), report.failed.len()), (0, 0));
    assert_eq!(calls(&f), "");
}

/// A package that cannot be installed is reported, never an error; the
/// others are installed. No manifest means nothing to do.
#[test]
fn apply_apt_reports_failures_and_never_blocks() {
    let manifest = "schema = 1\n[[apt]]\nname = \"broken\"\n[[apt]]\nname = \"jq\"\n";
    let f = apt_fixture("", Some(manifest));
    let report = apt::apply(&f.env).unwrap();
    assert_eq!(report.installed, ["jq"]);
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].name, "broken");
    assert!(
        report.failed[0].error.contains("Unable to locate"),
        "{:?}",
        report.failed
    );

    let f = apt_fixture("", None);
    let report = apt::apply(&f.env).unwrap();
    assert_eq!((report.installed.len(), report.failed.len()), (0, 0));
    assert!(f.env.report.exists());
}

/// The whole apply has a deadline; a stuck apt-get is killed and reported.
#[test]
fn apply_apt_gives_up_at_its_deadline() {
    let f = apt_fixture("", Some("schema = 1\n[[apt]]\nname = \"jq\"\n"));
    std::fs::write(f.dir.join("slow"), b"").unwrap();
    let mut env = f.env.clone();
    env.timeout = Duration::from_millis(500);
    let started = std::time::Instant::now();
    let report = apt::apply(&env).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(report.failed.len(), 1);
    assert!(
        report.failed[0].error.contains("timed out"),
        "{:?}",
        report.failed
    );
}

/// Names reach apt-get only after `--` and only if Debian would accept
/// them (T06 §4.4.3); versions only in Debian's characters.
#[test]
fn apply_apt_refuses_names_apt_would_misread() {
    for name in ["Jq", "-o", "jq-", "a"] {
        let f = apt_fixture(
            "",
            Some(&format!("schema = 1\n[[apt]]\nname = \"{name}\"\n")),
        );
        assert!(apt::apply(&f.env).is_err(), "{name}");
        assert_eq!(calls(&f), "", "{name}");
    }
    let f = apt_fixture(
        "",
        Some("schema = 1\n[[apt]]\nname = \"jq\"\nversion = \"1.0 --allow-downgrades\"\n"),
    );
    assert!(apt::apply(&f.env).is_err());
    assert!(apt::valid_name("libc6") && apt::valid_name("g++") && apt::valid_name("python3.12"));
    assert!(apt::valid_version("1:2.3.4-1+deb12u1~bpo"));
}

// --- PID 1 ---------------------------------------------------------------

/// Starts `sh -c` scripts; counts the starts. As the helper, it also
/// binds a real socket where init waits for one.
struct Sh {
    helper: String,
    daemon: Vec<String>,
    starts: Mutex<(usize, usize)>,
    socket: Mutex<Option<PathBuf>>,
    listeners: Mutex<Vec<std::os::unix::net::UnixListener>>,
}

impl Sh {
    fn new(helper: &str, daemon: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            helper: helper.into(),
            daemon: daemon.iter().map(|s| (*s).to_owned()).collect(),
            starts: Mutex::new((0, 0)),
            socket: Mutex::new(None),
            listeners: Mutex::new(Vec::new()),
        })
    }

    fn with_socket(self: Arc<Self>, socket: &Path) -> Arc<Self> {
        *self.socket.lock().unwrap() = Some(socket.to_owned());
        self
    }
}

fn sh(script: &str) -> std::io::Result<u32> {
    Ok(std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .stdin(std::process::Stdio::null())
        .spawn()?
        .id())
}

impl Starter for Sh {
    fn helper(&self) -> std::io::Result<u32> {
        self.starts.lock().unwrap().0 += 1;
        let pid = sh(&self.helper)?;
        if let Some(path) = self.socket.lock().unwrap().as_ref() {
            let _ = std::fs::remove_file(path);
            self.listeners
                .lock()
                .unwrap()
                .push(std::os::unix::net::UnixListener::bind(path)?);
        }
        Ok(pid)
    }
    fn daemon(&self) -> std::io::Result<u32> {
        let n = {
            let mut s = self.starts.lock().unwrap();
            s.1 += 1;
            s.1 - 1
        };
        sh(&self.daemon[n.min(self.daemon.len() - 1)])
    }
}

fn cfg(privileged: bool, socket: PathBuf) -> Pid1Config {
    Pid1Config {
        privileged,
        reap_orphans: false,
        spawner_socket: socket,
        socket_owner: Some(me().0),
        socket_wait: Duration::from_secs(5),
        stop_wait: Duration::from_millis(800),
        backoff_unit: Duration::from_millis(10),
    }
}

async fn run_until(
    cfg: &Pid1Config,
    starter: &Sh,
    stop_when: impl Fn(&[Event]) -> bool + Send + 'static,
) -> (u8, Vec<Event>) {
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let seen = Arc::clone(&events);
    let stop = async move {
        for _ in 0..1000 {
            if stop_when(&seen.lock().unwrap()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rustix::process::Signal::TERM
    };
    let sink = Arc::clone(&events);
    let mut log = move |e: Event| sink.lock().unwrap().push(e);
    let code = tokio::time::timeout(
        Duration::from_secs(20),
        pid1::run(cfg, starter, stop, &mut log),
    )
    .await
    .expect("init stops")
    .unwrap();
    let events = events.lock().unwrap().clone();
    (code, events)
}

fn holding(events: &[Event]) -> bool {
    events.iter().any(|e| matches!(e, Event::Holding(_)))
}

/// Step 7: 65 and 78 are never restarted; init holds (the container
/// stays up) and exits with that status when stopped.
#[tokio::test]
async fn a_permanent_exit_is_not_restarted() {
    let tmp = tempfile::tempdir().unwrap();
    let s = Sh::new("", &["exit 78"]);
    let (code, events) = run_until(&cfg(false, tmp.path().join("s")), &s, holding).await;
    assert_eq!(code, 78);
    assert_eq!(s.starts.lock().unwrap().1, 1);
    assert!(events.contains(&Event::Exited("andromedad", Ended::Code(78))));
}

/// Step 7: other failures restart with backoff; after five in a row init
/// stops restarting. A later run that succeeds is not held.
#[tokio::test]
async fn failures_restart_with_backoff_up_to_five() {
    let tmp = tempfile::tempdir().unwrap();
    let s = Sh::new("", &["exit 1"]);
    let (code, events) = run_until(&cfg(false, tmp.path().join("s")), &s, holding).await;
    assert_eq!(code, 1);
    assert_eq!(s.starts.lock().unwrap().1, 5);
    let waits: Vec<Duration> = events
        .iter()
        .filter_map(|e| match e {
            Event::Restarting(d) => Some(*d),
            _ => None,
        })
        .collect();
    assert_eq!(
        waits,
        [10, 20, 40, 80].map(Duration::from_millis),
        "{events:?}"
    );

    let s = Sh::new("", &["exit 1", "exit 1", "sleep 30"]);
    let (_, events) = run_until(&cfg(false, tmp.path().join("s")), &s, |e| {
        e.iter()
            .filter(|e| matches!(e, Event::Started("andromedad", _)))
            .count()
            == 3
    })
    .await;
    assert!(!holding(&events));
}

/// Steps 6 and 8: the stop signal is forwarded and `andromedad`'s status
/// becomes init's; one that ignores it is killed after the grace period.
#[tokio::test]
async fn stop_forwards_the_signal_and_returns_the_daemons_status() {
    let tmp = tempfile::tempdir().unwrap();
    // Stop once the script has set its trap.
    let ready = tmp.path().join("ready");
    let started = {
        let ready = ready.clone();
        move |_: &[Event]| ready.exists()
    };
    let s = Sh::new(
        "",
        &[&format!(
            "trap 'exit 3' TERM; touch {}; while :; do sleep 0.05; done",
            ready.display()
        )],
    );
    let (code, _) = run_until(&cfg(false, tmp.path().join("s")), &s, started.clone()).await;
    assert_eq!(code, 3);

    std::fs::remove_file(&ready).unwrap();
    let s = Sh::new(
        "",
        &[&format!(
            "trap '' TERM; touch {}; while :; do sleep 0.05; done",
            ready.display()
        )],
    );
    let at = std::time::Instant::now();
    let (code, _) = run_until(&cfg(false, tmp.path().join("s")), &s, started).await;
    assert_eq!(code, 128 + 9);
    assert!(at.elapsed() < Duration::from_secs(5));
}

/// Step 4: as root the helper starts first and `andromedad` only once its
/// socket exists; when the helper ends, both start again.
#[tokio::test]
async fn the_helper_comes_first_and_both_restart_together() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("spawner.sock");
    let flag = tmp.path().join("helper-ran-once");
    let helper = format!(
        "if [ -f {f} ]; then sleep 30; else touch {f}; sleep 0.3; exit 1; fi",
        f = flag.display()
    );
    let s = Sh::new(&helper, &["while :; do sleep 0.05; done"]).with_socket(&socket);
    let (_, events) = run_until(&cfg(true, socket), &s, |e| {
        e.iter()
            .filter(|e| matches!(e, Event::Started("andromedad", _)))
            .count()
            == 2
    })
    .await;
    let order: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            Event::Started(w, _) => Some(*w),
            Event::Exited(w, _) => Some(if *w == "helper" {
                "helper exited"
            } else {
                "andromedad exited"
            }),
            _ => None,
        })
        .collect();
    assert_eq!(
        &order[..5],
        [
            "helper",
            "andromedad",
            "helper exited",
            "andromedad exited",
            "helper"
        ],
        "{events:?}"
    );
    assert_eq!(*s.starts.lock().unwrap(), (2, 2));
}

/// A program that cannot be started is not retried: init holds.
#[tokio::test]
async fn a_daemon_that_cannot_start_holds() {
    struct Never;
    impl Starter for Never {
        fn helper(&self) -> std::io::Result<u32> {
            Err(std::io::Error::other("no helper"))
        }
        fn daemon(&self) -> std::io::Result<u32> {
            Err(std::io::Error::other("needs T06-15"))
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let c = cfg(false, tmp.path().join("s"));
    let mut events = Vec::new();
    let mut log = |e: Event| events.push(e);
    let code = pid1::run(
        &c,
        &Never,
        async { rustix::process::Signal::TERM },
        &mut log,
    )
    .await
    .unwrap();
    // `andromedad` never ran: init ends as the signal ended it.
    assert_eq!(code, 128 + 15);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Holding(r) if r.contains("T06-15"))),
        "{events:?}"
    );
}

// --- Review (#214) -------------------------------------------------------

/// Blocker 2: while the helper's apt channel has a journal, a held journal
/// or a standing withdrawal (T06 §4.4.3), its integrity is unknown: init
/// installs nothing and reports every package as failed for that reason.
#[test]
fn apply_apt_waits_for_an_unsettled_channel() {
    for file in ["journal.json", "held.json", "withdrawn.json"] {
        let f = apt_fixture("", Some("schema = 1\n[[apt]]\nname = \"jq\"\n"));
        let state = f.dir.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join(file), b"{}").unwrap();
        let mut env = f.env.clone();
        env.channel_state = Some(state);
        let report = apt::apply(&env).unwrap();
        assert_eq!(report.installed.len(), 0, "{file}");
        assert_eq!(report.failed.len(), 1, "{file}");
        assert!(
            report.failed[0]
                .error
                .contains("package channel integrity unknown"),
            "{:?}",
            report.failed
        );
        assert_eq!(calls(&f), "", "{file}: apt-get ran");
    }
    // A dangling link counts too.
    let f = apt_fixture("", Some("schema = 1\n[[apt]]\nname = \"jq\"\n"));
    let state = f.dir.join("state");
    std::fs::create_dir(&state).unwrap();
    std::os::unix::fs::symlink("/nonexistent", state.join("withdrawn.json")).unwrap();
    let mut env = f.env.clone();
    env.channel_state = Some(state);
    assert_eq!(apt::apply(&env).unwrap().failed.len(), 1);
    assert_eq!(calls(&f), "");
}

/// Minor 7: root reads the manifest through a view the kernel account
/// controls: never a FIFO (it would hang PID 1), a link at the end, a file
/// of another owner, or more than 1 MiB.
#[test]
fn the_manifest_is_a_small_regular_file_of_its_owner() {
    let manifest = "schema = 1\n[[apt]]\nname = \"jq\"\n";
    // A FIFO: refused at once.
    let f = apt_fixture("", None);
    let fifo = f.env.manifest.clone();
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let at = std::time::Instant::now();
    assert!(apt::apply(&f.env).is_err());
    assert!(at.elapsed() < Duration::from_secs(2));
    // A link at the end.
    let f = apt_fixture("", None);
    let real = f.dir.join("real.toml");
    std::fs::write(&real, manifest).unwrap();
    std::os::unix::fs::symlink(&real, &f.env.manifest).unwrap();
    assert!(apt::apply(&f.env).is_err());
    assert_eq!(calls(&f), "");
    // Another owner.
    let f = apt_fixture("", Some(manifest));
    let mut env = f.env.clone();
    env.manifest_owner = Some(me().0 + 1);
    assert!(apt::apply(&env).is_err());
    env.manifest_owner = Some(me().0);
    assert!(apt::apply(&env).is_ok());
    // Too large.
    let f = apt_fixture("", None);
    let big = format!("{manifest}# {}\n", "x".repeat(2 << 20));
    std::fs::write(&f.env.manifest, big).unwrap();
    assert!(apt::apply(&f.env).is_err());
}

/// Minor 7: apt runs in a process group of its own; the deadline or a
/// stop ends the whole group, not only apt-get (dpkg and the maintainer
/// scripts run in it).
#[test]
fn a_timeout_or_a_stop_ends_the_whole_apt_group() {
    let alive = |pid: i32| {
        rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()).is_ok()
    };
    for stop in [false, true] {
        let f = apt_fixture("", Some("schema = 1\n[[apt]]\nname = \"jq\"\n"));
        // The install leaves a grandchild behind, then hangs.
        let script = f.env.apt_get.clone();
        let pidfile = f.dir.join("grandchild.pid");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$1\" = update ] && exit 0\nsleep 60 &\necho $! > {}\nsleep 60\n",
                pidfile.display()
            ),
        )
        .unwrap();
        let mut env = f.env.clone();
        env.timeout = Duration::from_secs(if stop { 60 } else { 1 });
        if stop {
            let flag = Arc::clone(&env.stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(700));
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        }
        let at = std::time::Instant::now();
        let report = apt::apply(&env).unwrap();
        assert!(at.elapsed() < Duration::from_secs(10), "{stop}");
        let error = &report.failed[0].error;
        assert!(
            error.contains(if stop { "stopped" } else { "timed out" }),
            "{error}"
        );
        let grandchild: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let gone = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            !alive(grandchild)
        });
        assert!(gone, "the grandchild {grandchild} outlived apt ({stop})");
    }
}

/// Minor 7: the install runs with a `policy-rc.d` that starts nothing and
/// `--force-confold`; what was there before comes back.
#[test]
fn the_install_starts_no_service_and_keeps_old_configuration() {
    let f = apt_fixture("", Some("schema = 1\n[[apt]]\nname = \"jq\"\n"));
    let rc = f.dir.join("policy-rc.d");
    std::fs::write(&rc, b"#!/bin/sh\nexit 0\n").unwrap();
    // The install copies what policy-rc.d says while it runs.
    let script = f.env.apt_get.clone();
    let body = std::fs::read_to_string(&script).unwrap();
    std::fs::write(
        &script,
        body.replacen(
            "#!/bin/sh\n",
            &format!(
                "#!/bin/sh\ncat {} >> {}/rc-seen.txt\n",
                rc.display(),
                f.dir.display()
            ),
            1,
        ),
    )
    .unwrap();
    let mut env = f.env.clone();
    env.policy_rc_d = Some(rc.clone());
    let report = apt::apply(&env).unwrap();
    assert_eq!(report.installed, ["jq"]);
    let seen = std::fs::read_to_string(f.dir.join("rc-seen.txt")).unwrap();
    assert!(seen.contains("exit 101"), "{seen}");
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), "#!/bin/sh\nexit 0\n");
    assert!(calls(&f).contains("Dpkg::Options::=--force-confold"));
}

/// NOTE: a temporary report left by a crash (with `/run` not a tmpfs)
/// never stops the next report.
#[test]
fn a_stale_temporary_report_is_removed() {
    let f = apt_fixture("", None);
    std::fs::write(f.dir.join(".packages-apply.1.tmp"), b"old").unwrap();
    apt::apply(&f.env).unwrap();
    assert!(f.env.report.exists());
    assert!(!f.dir.join(".packages-apply.1.tmp").exists());
}

/// Minor 3: when the helper ends, `andromedad` is stopped and both start
/// again, even when `andromedad` takes longer to exit than the helper
/// takes to come back.
#[tokio::test]
async fn a_slow_daemon_still_comes_back_after_the_helper() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("spawner.sock");
    let flag = tmp.path().join("helper-ran-once");
    let helper = format!(
        "if [ -f {f} ]; then sleep 30; else touch {f}; sleep 0.3; exit 1; fi",
        f = flag.display()
    );
    // TERM takes a second to act on.
    let s = Sh::new(
        &helper,
        &["trap 'sleep 1; exit 0' TERM; while :; do sleep 0.05; done"],
    )
    .with_socket(&socket);
    let (_, events) = run_until(&cfg(true, socket), &s, |e| {
        e.iter()
            .filter(|e| matches!(e, Event::Started("andromedad", _)))
            .count()
            == 2
    })
    .await;
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Started("andromedad", _)))
            .count(),
        2,
        "{events:?}"
    );
    assert_eq!(*s.starts.lock().unwrap(), (2, 2));
}

/// Minor 5: the helper's socket is ready only as a socket (not a file, not
/// through a link) of the expected owner.
#[test]
fn the_helper_socket_must_be_a_socket_of_its_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("s.sock");
    assert!(!pid1::socket_ready(&path, None));
    std::fs::write(&path, b"").unwrap();
    assert!(!pid1::socket_ready(&path, None));
    std::fs::remove_file(&path).unwrap();
    let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert!(pid1::socket_ready(&path, Some(me().0)));
    assert!(!pid1::socket_ready(&path, Some(me().0 + 1)));
    let link = tmp.path().join("link.sock");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(!pid1::socket_ready(&link, None));
}

/// Minor 10: as root the real starter never starts `andromedad` (not even
/// with a plain setuid) until the launcher can (T06-15).
#[test]
fn the_privileged_starter_never_spawns_the_daemon() {
    use andromeda_daemon::init::BinStarter;
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("ran");
    let program = tmp.path().join("andromedad");
    std::fs::write(&program, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let starter = BinStarter {
        sandbox: program.clone(),
        andromedad: program,
        config: tmp.path().join("andromedad.toml"),
        privileged: true,
    };
    assert!(Starter::daemon(&starter).is_err());
    std::thread::sleep(Duration::from_millis(200));
    assert!(!marker.exists());
}

/// Minors 6 and 10: a link where `kernel/`, the volume root or the state
/// volume's workspace should be stops the start; nothing is followed.
#[test]
fn prepare_refuses_links_in_place_of_directories() {
    // kernel/ is a link.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, false);
    std::fs::create_dir_all(&l.home).unwrap();
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, l.home.join("kernel")).unwrap();
    assert!(prepare::prepare(&l, &owners(), me()).is_err());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    // The volume root is a link.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, false);
    std::fs::create_dir_all(l.home.parent().unwrap()).unwrap();
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &l.home).unwrap();
    assert!(prepare::prepare(&l, &owners(), me()).is_err());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    // `$HOME/workspace` is a link (the workspace is placed).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, true);
    std::fs::create_dir_all(&l.home).unwrap();
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, l.home.join("workspace")).unwrap();
    assert!(prepare::prepare(&l, &owners(), me()).is_err());
}

/// NOTE: neither LISA nor a tool account may be an operator.
#[test]
fn no_operator_runs_lisa_or_tools() {
    let tmp = tempfile::tempdir().unwrap();
    let passwd = tmp.path().join("passwd");
    let group = tmp.path().join("group");
    std::fs::write(
        &passwd,
        "andromeda:x:900:900::/:/bin/false\nlisa:x:901:901::/:/bin/false\nagent:x:902:902::/:/bin/false\n",
    )
    .unwrap();
    for (members, ok) in [("", true), ("lisa", false), ("agent", false)] {
        std::fs::write(
            &group,
            format!(
                "andromeda:x:900:\nlisa:x:901:\nagent:x:902:\nandromeda-ws:x:910:\nandromeda-operators:x:911:{members}\n"
            ),
        )
        .unwrap();
        let db = FileAccountDb {
            passwd: passwd.clone(),
            group: group.clone(),
        };
        assert_eq!(
            prepare::resolve_owners(&Accounts::default(), &db).is_ok(),
            ok,
            "{members}"
        );
    }
}

/// Minor 10: as PID 1 every child is reaped (`wait(-1)`), not only the
/// two known ones. Run in a process of its own, where every child is
/// this test's: on Linux it is a subreaper, so an orphan comes back to it.
#[test]
fn every_child_is_reaped_with_wait_any() {
    const CHILD: &str = "ANDROMEDA_INIT_REAP_TEST";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "every_child_is_reaped_with_wait_any",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    #[cfg(target_os = "linux")]
    rustix::process::set_child_subreaper(Some(rustix::process::getpid())).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let mut c = cfg(false, tmp.path().join("s"));
        c.reap_orphans = true;
        // The daemon leaves an orphan behind and exits 1.
        let s = Sh::new("", &["(sleep 0.1 &); exit 1"]);
        let (code, events) = run_until(&c, &s, |e| {
            e.iter()
                .filter(|e| matches!(e, Event::Exited("andromedad", Ended::Code(1))))
                .count()
                >= 2
        })
        .await;
        assert_eq!(code, 1, "{events:?}");
        // Nothing left unreaped.
        std::thread::sleep(Duration::from_millis(300));
        assert!(matches!(
            rustix::process::wait(rustix::process::WaitOptions::NOHANG),
            Ok(None) | Err(_)
        ));
    });
}
