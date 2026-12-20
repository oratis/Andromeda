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
    /// As root: whom the socket is handed to, as the helper does.
    socket_owner: Mutex<Option<u32>>,
    listeners: Mutex<Vec<std::os::unix::net::UnixListener>>,
}

impl Sh {
    fn new(helper: &str, daemon: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            helper: helper.into(),
            daemon: daemon.iter().map(|s| (*s).to_owned()).collect(),
            starts: Mutex::new((0, 0)),
            socket: Mutex::new(None),
            socket_owner: Mutex::new(None),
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
            let listener = std::os::unix::net::UnixListener::bind(path)?;
            // As the helper leaves it (T06 §4.2 step 8): 0600, handed to
            // the kernel account.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            if let Some(uid) = *self.socket_owner.lock().unwrap() {
                std::os::unix::fs::lchown(path, Some(uid), None)?;
            }
            self.listeners.lock().unwrap().push(listener);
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
        kill_remaining: false,
        spawner_socket: socket,
        socket_owner: me().0,
        socket_wait: Duration::from_secs(5),
        stop_wait: Duration::from_millis(800),
        backoff_unit: Duration::from_millis(10),
    }
}

async fn run_until(
    cfg: &Pid1Config,
    starter: &Arc<impl Starter>,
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
        pid1::run(cfg, &**starter, stop, &mut log),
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

/// A start of `andromedad` that fails (#278 review: a launch that timed
/// out under load) is retried with backoff like a failed run; one that
/// never succeeds is held after five in a row, and the container stays up.
#[tokio::test]
async fn a_failed_start_is_retried_then_held() {
    struct Flaky {
        fails: u32,
        calls: Mutex<u32>,
    }
    impl Starter for Flaky {
        fn helper(&self) -> std::io::Result<u32> {
            Err(std::io::Error::other("no helper"))
        }
        fn daemon(&self) -> std::io::Result<u32> {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            if *calls <= self.fails {
                return Err(std::io::Error::other(format!("launch {calls} timed out")));
            }
            Ok(std::process::Command::new("sleep").arg("30").spawn()?.id())
        }
    }
    let failed = |events: &[Event]| {
        events
            .iter()
            .filter(|e| matches!(e, Event::StartFailed("andromedad", _)))
            .count()
    };
    let tmp = tempfile::tempdir().unwrap();
    let c = cfg(false, tmp.path().join("s"));

    // Two failed launches, then one that starts: andromedad runs.
    let s = Arc::new(Flaky {
        fails: 2,
        calls: Mutex::new(0),
    });
    let (code, events) = run_until(&c, &s, |e| {
        e.iter()
            .any(|e| matches!(e, Event::Started("andromedad", _)))
    })
    .await;
    assert_eq!(failed(&events), 2, "{events:?}");
    assert!(!holding(&events), "{events:?}");
    assert_eq!(*s.calls.lock().unwrap(), 3);
    // It ran and the forwarded TERM ended it.
    assert_eq!(code, 128 + 15, "{events:?}");

    // Never: held after the fifth failure, not before, and not retried.
    let s = Arc::new(Flaky {
        fails: u32::MAX,
        calls: Mutex::new(0),
    });
    let (code, events) = run_until(&c, &s, holding).await;
    assert_eq!(failed(&events), 5, "{events:?}");
    assert!(
        events.iter().any(
            |e| matches!(e, Event::Holding(r) if r.contains("5 times") && r.contains("status 125"))
        ),
        "{events:?}"
    );
    assert_eq!(*s.calls.lock().unwrap(), 5);
    // `andromedad` never ran: init ends as the signal ended it.
    assert_eq!(code, 128 + 15);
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
    // #214 re-review: a state that cannot be looked up is unknown, not
    // settled. A file where the state directory should be (ENOTDIR, also
    // as root), and, without root, a directory that cannot be searched.
    let f = apt_fixture("", Some("schema = 1\n[[apt]]\nname = \"jq\"\n"));
    let blocker = f.dir.join("state");
    std::fs::write(&blocker, b"").unwrap();
    assert!(apt::unsettled_channel(&blocker.join("sub")).is_some());
    let mut env = f.env.clone();
    env.channel_state = Some(blocker.join("sub"));
    assert_eq!(apt::apply(&env).unwrap().failed.len(), 1);
    assert_eq!(calls(&f), "", "apt-get ran on an unknown channel");
    if !rustix::process::geteuid().is_root() {
        let state = f.dir.join("locked");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unknown = apt::unsettled_channel(&state);
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            unknown.is_some(),
            "an unsearchable state directory counted as settled"
        );
    }
    // No state directory at all (a fresh container): settled.
    assert_eq!(apt::unsettled_channel(&f.dir.join("absent")), None);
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
        // Long enough for the stand-in to start its grandchild under load:
        // a stop or timeout before the pid file exists tests nothing.
        env.timeout = Duration::from_secs(if stop { 60 } else { 3 });
        if stop {
            let flag = Arc::clone(&env.stop);
            let started = pidfile.clone();
            std::thread::spawn(move || {
                for _ in 0..500 {
                    if started.exists() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(200));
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

/// Minor 5: the helper's socket is ready only as the helper leaves it: a
/// socket (not a file, not through a link), 0600, of the expected owner.
#[test]
fn the_helper_socket_must_be_a_socket_of_its_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("s.sock");
    let mine = me().0;
    assert!(!pid1::socket_ready(&path, mine));
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!pid1::socket_ready(&path, mine));
    std::fs::remove_file(&path).unwrap();
    let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    for mode in [0o644, 0o666, 0o700, 0o620] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(!pid1::socket_ready(&path, mine), "{mode:o}");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(pid1::socket_ready(&path, mine));
    assert!(!pid1::socket_ready(&path, mine + 1));
    let link = tmp.path().join("link.sock");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(!pid1::socket_ready(&link, mine));
}

/// #214 review: init waits for the socket the helper hands to the kernel
/// account (T06 §4.2 step 8), not for a root-owned one: with root expected
/// it never came up (the helper was killed after 30 s, five times, then
/// held). The owner comes from the account database, as in `pid1_main`.
/// As root the stand-in helper hands its socket to a non-root kernel
/// account, as the real one does; without root the kernel account is the
/// test user (changing an owner needs root). The container boot test runs
/// the real helper (T12 §6.2).
#[tokio::test]
async fn init_waits_for_the_socket_of_the_kernel_account() {
    let root = rustix::process::geteuid().is_root();
    let kernel = if root { 65_534 } else { me().0 };
    let tmp = tempfile::tempdir().unwrap();
    let passwd = tmp.path().join("passwd");
    let group = tmp.path().join("group");
    std::fs::write(
        &passwd,
        format!(
            "andromeda:x:{kernel}:{kernel}::/:/bin/false\nlisa:x:{}:901::/:/bin/false\n\
             agent:x:{}:902::/:/bin/false\n",
            kernel + 1,
            kernel + 2
        ),
    )
    .unwrap();
    std::fs::write(
        &group,
        "andromeda:x:900:\nlisa:x:901:\nagent:x:902:\nandromeda-ws:x:910:\nandromeda-operators:x:911:\n",
    )
    .unwrap();
    let owners = prepare::resolve_owners(
        &Accounts::default(),
        &FileAccountDb {
            passwd: passwd.clone(),
            group: group.clone(),
        },
    )
    .unwrap();
    let socket = tmp.path().join("spawner.sock");
    let started = |e: &[Event]| {
        e.iter()
            .any(|e| matches!(e, Event::Started("andromedad", _)))
    };
    let helper_failed = |e: &[Event]| {
        e.iter()
            .any(|e| matches!(e, Event::StartFailed("helper", m) if m.contains("socket")))
    };

    let mut c = Pid1Config::new(true, socket.clone(), owners.kernel.0);
    assert_eq!(c.socket_owner, kernel);
    c.reap_orphans = false;
    c.kill_remaining = false;
    c.socket_wait = Duration::from_secs(5);
    c.stop_wait = Duration::from_millis(800);
    let s = Sh::new("sleep 30", &["sleep 30"]).with_socket(&socket);
    *s.socket_owner.lock().unwrap() = root.then_some(kernel);
    let (_, events) = run_until(&c, &s, started).await;
    assert!(started(&events), "{events:?}");
    assert!(!helper_failed(&events), "{events:?}");

    // What #214 waited for: a socket of root's (or, without root, of
    // anyone but the kernel account). It never counts as ready.
    c.socket_owner = if root { 0 } else { kernel + 1 };
    c.socket_wait = Duration::from_millis(300);
    let s = Sh::new("sleep 30", &["sleep 30"]).with_socket(&socket);
    *s.socket_owner.lock().unwrap() = root.then_some(kernel);
    let (_, events) = run_until(&c, &s, helper_failed).await;
    assert!(helper_failed(&events), "{events:?}");
    assert!(!started(&events), "{events:?}");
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
        launch: None,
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
/// Step 8's KILL of everything left stays off (`kill_remaining`); it is
/// tested only inside a namespace of its own, below.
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
        // A long backoff: the stop (polled every 10 ms) must land before a
        // third start, or that start is ended by the stop and init exits
        // 143, not 1 (macOS CI, #319: 10 ms and 20 ms raced the poll).
        c.backoff_unit = Duration::from_millis(500);
        // The daemon leaves an orphan behind, which ends at once, and
        // exits 1 later: every orphan has ended while init runs. (One
        // still running when init stops is not reaped by it: as PID 1,
        // init exits, and the kernel ends the rest.)
        let s = Sh::new("", &["(true &); sleep 0.2; exit 1"]);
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

/// The `unshare` options for a fresh user namespace (root in it), with
/// `extra`; `None` where unprivileged user namespaces are not available.
#[cfg(target_os = "linux")]
fn unshare(extra: &[&'static str]) -> Option<Vec<&'static str>> {
    let mut args = vec!["--user", "--map-root-user"];
    args.extend_from_slice(extra);
    let probe = std::process::Command::new("unshare")
        .args(&args)
        .arg("true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if probe.is_ok_and(|s| s.success()) {
        Some(args)
    } else {
        eprintln!(
            "skipped: `unshare {}` is not available here",
            args.join(" ")
        );
        None
    }
}

/// #214 review: step 8's KILL of every process left (`kill_others`) is
/// run here only as PID 1 of a fresh user and PID namespace, where every
/// process it can see is this test's: the first version, run on a host,
/// sent KILL to every process the user had. In the namespace a process that is
/// not PID 1 is refused (a sibling stays alive); PID 1 kills the rest.
/// The refusal everywhere else is the unit test
/// `killing_the_rest_is_refused_unless_pid_1`, which never signals.
#[cfg(target_os = "linux")]
#[test]
fn kill_others_runs_only_as_pid_1_of_a_fresh_namespace() {
    use std::os::unix::process::ExitStatusExt as _;
    const MODE: &str = "ANDROMEDA_INIT_KILL_TEST";
    const NAME: &str = "kill_others_runs_only_as_pid_1_of_a_fresh_namespace";
    let again = |mode: &str| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(MODE, mode)
            .status()
            .unwrap()
    };
    match std::env::var(MODE).as_deref() {
        Ok("pid1") => {
            // Before anything is signalled: this is the namespace's init.
            assert!(rustix::process::getpid().is_init());
            let mut victim = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            assert!(again("other").success());
            assert!(
                victim.try_wait().unwrap().is_none(),
                "not PID 1, yet it killed"
            );
            assert!(pid1::kill_others().unwrap() >= 1);
            assert_eq!(victim.wait().unwrap().signal(), Some(9));
        }
        Ok("other") => {
            assert!(!rustix::process::getpid().is_init());
            assert_eq!(pid1::kill_others(), Err(pid1::NotPid1));
        }
        _ => {
            let Some(args) = unshare(&["--pid", "--fork", "--mount-proc"]) else {
                return;
            };
            let status = std::process::Command::new("unshare")
                .args(args)
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(MODE, "pid1")
                .status()
                .unwrap();
            assert!(status.success());
        }
    }
}

/// #214 review: init empties the inheritable and ambient sets before it
/// starts anything (T04 §4.11), so a runtime that fills them hands
/// nothing on. Filled first (as root, or as root of a fresh user
/// namespace), then cleared; the permitted and effective sets stay, and a
/// program started afterwards has neither. Capabilities belong to a
/// thread: this reads `/proc/thread-self`.
#[cfg(target_os = "linux")]
#[test]
fn init_clears_the_inheritable_and_ambient_capabilities() {
    use rustix::thread::{
        CapabilitySet, capabilities, configure_capability_in_ambient_set, set_capabilities,
    };
    const MODE: &str = "ANDROMEDA_INIT_CAPS_TEST";
    const NAME: &str = "init_clears_the_inheritable_and_ambient_capabilities";
    fn set(status: &str, field: &str) -> u64 {
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix(field)?.strip_prefix(':'))
            .unwrap_or_else(|| panic!("no {field} in {status}"));
        u64::from_str_radix(line.trim(), 16).unwrap()
    }
    let mine = |field: &str| {
        set(
            &std::fs::read_to_string("/proc/thread-self/status").unwrap(),
            field,
        )
    };
    if std::env::var_os(MODE).is_none() && !rustix::process::geteuid().is_root() {
        let Some(args) = unshare(&[]) else {
            return;
        };
        let status = std::process::Command::new("unshare")
            .args(args)
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(MODE, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let mut sets = capabilities(None).unwrap();
    let two = CapabilitySet::NET_BIND_SERVICE | CapabilitySet::CHOWN;
    assert!(sets.permitted.contains(two), "{sets:?}");
    sets.inheritable = two;
    set_capabilities(None, sets).unwrap();
    configure_capability_in_ambient_set(CapabilitySet::NET_BIND_SERVICE, true).unwrap();
    assert_ne!(mine("CapInh"), 0);
    assert_ne!(mine("CapAmb"), 0);
    let kept = (mine("CapPrm"), mine("CapEff"));

    andromeda_daemon::init::clear_inherited_capabilities().unwrap();
    assert_eq!(mine("CapInh"), 0);
    assert_eq!(mine("CapAmb"), 0);
    assert_eq!((mine("CapPrm"), mine("CapEff")), kept);
    // Run from this thread, a program gets neither.
    let out = std::process::Command::new("cat")
        .arg("/proc/self/status")
        .output()
        .unwrap();
    let child = String::from_utf8(out.stdout).unwrap();
    assert_eq!((set(&child, "CapInh"), set(&child, "CapAmb")), (0, 0));
}

// --- Step 5 through the launcher (T06-15) ------------------------------

fn kernel_db(dir: &Path) -> FileAccountDb {
    let passwd = dir.join("passwd");
    let group = dir.join("group");
    std::fs::write(
        &passwd,
        "root:x:0:0::/root:/bin/sh\nandromeda:x:950:950::/nonexistent:/usr/sbin/nologin\n\
         lisa:x:951:951::/:/bin/false\nagent:x:1000:1000::/:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        &group,
        "root:x:0:\nandromeda:x:950:\nlisa:x:951:andromeda\nandromeda-operators:x:952:\n\
         andromeda-ws:x:953:lisa,agent,andromeda\nagent:x:1000:\n",
    )
    .unwrap();
    FileAccountDb { passwd, group }
}

/// T04 §4.11 step 5: the kernel account as the launcher sets it, with the
/// supplementary groups the group file lists it in (00 §2.2: `lisa`,
/// `andromeda-ws`); root or a missing account is refused. The spec is
/// T06-15's `kernel-daemon` one and passes the launcher's own checks.
#[test]
fn the_daemon_starts_as_the_kernel_account_through_the_launcher_spec() {
    use andromeda_daemon::init::launch::{self, Launch};
    let tmp = tempfile::tempdir().unwrap();
    let db = kernel_db(tmp.path());
    let account = launch::kernel_account(&db, "andromeda").unwrap();
    assert_eq!(
        (account.uid, account.gid, account.groups.clone()),
        (950, 950, vec![951, 953])
    );
    assert!(launch::kernel_account(&db, "root").is_err());
    assert!(launch::kernel_account(&db, "nobody").is_err());
    let l = Launch {
        sandbox: "/usr/lib/andromeda/andromeda-sandbox".into(),
        dir: tmp.path().into(),
        program: "/usr/lib/andromeda/andromedad".into(),
        args: vec!["--config".into(), "/etc/andromeda/andromedad.toml".into()],
        env: std::iter::once(("PATH".to_owned(), "/usr/bin:/bin".to_owned())).collect(),
        account,
        timeout: launch::LAUNCH_TIMEOUT,
    };
    let id = andromeda_executor::proto::SpawnId::new();
    let spec = l.spec(id).unwrap();
    spec.validate(&id).unwrap();
    let json = serde_json::to_value(&spec).unwrap();
    // #278 review NOTE: an argument that is not UTF-8 is refused, never
    // passed on as a lossy copy naming another file.
    let mut odd = l.clone();
    odd.args.push(std::os::unix::ffi::OsStringExt::from_vec(
        b"/etc/\xffx.toml".to_vec(),
    ));
    assert!(odd.spec(id).is_err());
    assert_eq!(json["request"]["account"], "kernel");
    assert_eq!(json["request"]["profile"], "kernel-daemon");
    assert_eq!(json["request"]["args"][0], "--config");
    assert_eq!(json["resolved"]["uid"], 950);
    assert_eq!(json["resolved"]["groups"], serde_json::json!([951, 953]));
    assert_eq!(json["resolved"]["oom_score_adj"], -800);
}

/// The launcher protocol with a stand-in launcher (Linux: a FIFO): `applied`
/// for this start of `andromedad` as the kernel account, then EOF, is a
/// running daemon and the launcher's PID; `failed`, an early exit, another
/// identity, program or limit, or no report by the deadline is not, and
/// the launcher is killed. The status FIFO is removed either way, and the
/// spec (it carries the environment) whenever the launcher did not take
/// it. The launcher gets a cleared environment and none of init's own
/// descriptors: only 0, 1, 2 and what this process itself inherited
/// without close-on-exec (#278 review and CI).
#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)] // one case after another
fn the_launcher_protocol_accepts_only_this_start_as_the_kernel_account() {
    use andromeda_daemon::init::launch::{self, Launch};
    /// A change to the `applied` line the stand-in reports.
    type Edit = fn(&mut serde_json::Value);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("run");
    std::fs::create_dir(&dir).unwrap();
    let account = launch::kernel_account(&kernel_db(tmp.path()), "andromeda").unwrap();
    // `__ID__` is the spawn id the launcher was given (`run --spawn <id>`).
    let applied = |edit: Edit| {
        let mut line = serde_json::json!({"stage":"applied","spawn_id":"00000000-0000-4000-8000-000000000000",
            "launch_digest":"x","program_resolved":"/usr/lib/andromeda/andromedad","uid":950,"gid":950,
            "groups":[951,953],"no_new_privs":true,
            "rlimits":{"core":0,"nofile":launch::nofile_limit(),"cpu":null,"nproc":null,"as":null},
            "landlock":{"status":"not_enforced","abi":null,"rules":0,"net":false,"scopes":[],"skipped":[]},
            "seccomp":null,"cgroup":false,"hidden_ok":true});
        edit(&mut line);
        line.to_string()
            .replace("00000000-0000-4000-8000-000000000000", "__ID__")
    };
    let n = std::cell::Cell::new(0);
    let script = |body: &str| {
        n.set(n.get() + 1);
        let path = tmp.path().join(format!("launcher-{}", n.get()));
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nid=\"$3\"\ncp \"{d}/$id.spec.json\" \"{d}/seen.json\"\n{body}\n",
                d = dir.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let write_line = |line: &str| {
        format!(
            "sed \"s/__ID__/$id/\" > \"{}/$id.status\" <<'EOF'\n{line}\nEOF",
            dir.display()
        )
    };
    let launch_with = |launcher: PathBuf, timeout: Duration| Launch {
        sandbox: launcher,
        dir: dir.clone(),
        program: "/usr/lib/andromeda/andromedad".into(),
        args: vec![],
        env: std::collections::BTreeMap::new(),
        account: account.clone(),
        timeout,
    };
    // What init leaves in the helper's private directory: never a FIFO,
    // a spec or a temporary spec.
    let leftovers = || {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| {
                [".status", ".spec.json", ".json.tmp"]
                    .iter()
                    .any(|s| n.ends_with(s))
            })
            .collect();
        names.sort();
        names
    };

    // Applied as the kernel account, then exec: running, its PID. The
    // stand-in records the environment it was started with and the
    // descriptors it holds: `ls` exec'd in a subshell, so no descriptor sh
    // keeps for itself (the script, a saved stdout) shows up, only ls's own
    // directory under /proc. It removes its spec (copied to `seen.json`)
    // before it reports `applied`, as the helper does: removing it after
    // raced the listing below once `run` had returned (#307's CI).
    let ok = script(&format!(
        "tr '\\0' '\\n' < /proc/$$/environ > \"{d}/env.txt\"\n\
         (exec ls -l /proc/self/fd > \"{d}/fds.txt\")\n\
         rm -f \"{d}/$id.spec.json\"\n{}\nexec sleep 30",
        write_line(&applied(|_| {})),
        d = dir.display()
    ));
    // What this process holds without close-on-exec, it hands to every
    // child: CI runners leave such pipes open. Under Docker, PID 1 starts
    // with 0, 1 and 2 only. What init must not add is its own: the FIFO, the
    // spec, anything it opened (#278 CI).
    let before: std::collections::BTreeMap<String, String> = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let target = std::fs::read_link(e.path()).ok()?;
            Some((
                e.file_name().to_string_lossy().into_owned(),
                target.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    let pid = launch_with(ok.clone(), Duration::from_secs(10))
        .run()
        .unwrap();
    let seen: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("seen.json")).unwrap()).unwrap();
    assert_eq!(seen["request"]["account"], "kernel");
    assert_eq!(std::fs::read_to_string(dir.join("env.txt")).unwrap(), "");
    let fds = std::fs::read_to_string(dir.join("fds.txt")).unwrap();
    let held: Vec<(&str, &str)> = fds
        .lines()
        .filter_map(|l| l.split_once(" -> "))
        .filter(|(_, target)| !target.starts_with("/proc/") && Path::new(target) != ok)
        .filter_map(|(fd, target)| Some((fd.split_whitespace().last()?, target)))
        .collect();
    let ours: Vec<_> = held
        .iter()
        .filter(|(fd, target)| {
            !["0", "1", "2"].contains(fd) && before.get(*fd).map(String::as_str) != Some(*target)
        })
        .collect();
    assert_eq!(ours, Vec::<&(&str, &str)>::new(), "{fds}");
    for fd in ["0", "1", "2"] {
        assert!(held.iter().any(|(f, _)| *f == fd), "no fd {fd}: {fds}");
    }
    assert_eq!(leftovers(), Vec::<String>::new());
    let _ = rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
        rustix::process::Signal::KILL,
    );

    // Another identity, program or limits: refused, the daemon killed, and
    // the spec it left behind removed.
    let others: [(&str, Edit); 5] = [
        ("root", |a| a["uid"] = serde_json::json!(0)),
        ("groups", |a| a["groups"] = serde_json::json!([0, 951, 953])),
        ("program", |a| a["program_resolved"] = "/bin/sh".into()),
        ("core", |a| a["rlimits"]["core"] = serde_json::json!(1)),
        ("nofile", |a| {
            a["rlimits"]["nofile"] = serde_json::json!(1024);
        }),
    ];
    for (what, edit) in others {
        let other = script(&format!("{}\nexec sleep 30", write_line(&applied(edit))));
        let err = launch_with(other, Duration::from_secs(10))
            .run()
            .unwrap_err();
        assert!(err.to_string().contains("something else"), "{what}: {err}");
        assert_eq!(leftovers(), Vec::<String>::new(), "{what}");
    }
    // A failure line, then exit 125.
    let failed = script(&format!(
        "{}\nexit 125",
        write_line(r#"{"stage":"failed","step":"uid","errno":1,"message":"setresuid refused"}"#)
    ));
    let err = launch_with(failed, Duration::from_secs(10))
        .run()
        .unwrap_err();
    assert!(err.to_string().contains("setresuid refused"), "{err}");
    assert_eq!(leftovers(), Vec::<String>::new());
    // Gone without a word.
    let silent = script("exit 3");
    assert!(launch_with(silent, Duration::from_secs(10)).run().is_err());
    assert_eq!(leftovers(), Vec::<String>::new());
    // No report by the deadline: killed.
    let at = std::time::Instant::now();
    let stuck = script("sleep 30");
    assert!(
        launch_with(stuck, Duration::from_millis(500))
            .run()
            .is_err()
    );
    assert!(at.elapsed() < Duration::from_secs(10));
    assert_eq!(leftovers(), Vec::<String>::new());
}

/// Release item 57: the tool account's home, `<workspace>/.home`, is made
/// by init (the image creates the account without one), mode 0700, in the
/// workspace's real directory, in both forms; once, and an existing one of
/// the tool account is left as it is. Without a workspace directory yet,
/// nothing is made.
#[test]
fn prepare_makes_the_tool_accounts_home_in_the_real_workspace() {
    // The container form, one volume: `/workspace` links to the state
    // volume's workspace, where the home goes.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, true);
    std::fs::create_dir(&l.workspace).unwrap();
    let done = prepare::prepare(&l, &owners(), me()).unwrap();
    let home = l.home.join("workspace/.home");
    assert_eq!(mode(&home), 0o700);
    assert!(done.created.contains(&home), "{done:?}");
    assert!(l.workspace.join(".home").is_dir(), "seen through the link");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::write(home.join(".bashrc"), b"# the tool account's").unwrap();
    assert_eq!(
        prepare::prepare(&l, &owners(), me()).unwrap(),
        prepare::Prepared::default()
    );
    assert_eq!(mode(&home), 0o750, "an existing home is left as it is");

    // The VM form: the workspace is not placed by init, but its directory
    // in the state volume is where `workspace.mount` binds from.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, false);
    std::fs::create_dir_all(l.home.join("workspace")).unwrap();
    prepare::prepare(&l, &owners(), me()).unwrap();
    assert_eq!(mode(&l.home.join("workspace/.home")), 0o700);

    // No workspace directory yet: nothing is made (andromedad then refuses
    // the runs that need it, `tool_home_unavailable`).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, false);
    let done = prepare::prepare(&l, &owners(), me()).unwrap();
    assert!(!l.home.join("workspace").exists(), "{done:?}");
}

/// Release item 57: a tool home that is a link, or not a directory, stops
/// the start and nothing is followed; one owned by another account with
/// files in it stops the start too and is not changed.
#[test]
fn prepare_refuses_a_tool_home_it_cannot_trust() {
    let fresh = || {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let l = layout(&root, false, false);
        std::fs::create_dir_all(l.home.join("workspace")).unwrap();
        (tmp, root, l)
    };
    // A link planted where the home goes.
    let (_tmp, root, l) = fresh();
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, l.home.join("workspace/.home")).unwrap();
    let err = prepare::prepare(&l, &owners(), me()).unwrap_err();
    assert!(err.message.contains("not a directory"), "{err}");
    assert!(err.fix.contains("remove or rename"), "{err}");
    assert!(
        err.fix.contains(RESTART) && err.fix.contains(ALONE),
        "{err}"
    );
    assert!(
        !err.fix.contains("chown") && !err.fix.contains("chmod"),
        "{err}"
    );
    assert_eq!(
        mode(&elsewhere),
        mode(&root),
        "the link's target is untouched"
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    // A file in its place.
    let (_tmp, _root, l) = fresh();
    std::fs::write(l.home.join("workspace/.home"), b"x").unwrap();
    assert!(prepare::prepare(&l, &owners(), me()).is_err());
    // Another account's, with files: refused, left as it is.
    let (_tmp, _root, l) = fresh();
    let home = l.home.join("workspace/.home");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(home.join(".bashrc"), b"planted").unwrap();
    let mut o = owners();
    o.tool.0 += 1;
    // That account's runtime directory exists already (making it would
    // need root to hand it over).
    std::fs::create_dir_all(
        l.user_runtime_root
            .as_ref()
            .unwrap()
            .join(o.tool.0.to_string()),
    )
    .unwrap();
    let err = prepare::prepare(&l, &o, me()).unwrap_err();
    assert!(err.message.contains("is not empty"), "{err}");
    // Moved aside, never chowned: that would keep what was planted. The
    // restart is the container's (#494's words), not andromedad's.
    assert!(err.fix.contains("move it aside"), "{err}");
    assert_only_warns(&err.fix, "Do not chown it");
    assert!(err.fix.contains(RESTART), "{err}");
    assert!(err.fix.contains(ALONE), "{err}");
    assert_eq!(std::fs::read(home.join(".bashrc")).unwrap(), b"planted");
    // Only a `lost+found` in it: not empty for a home (that exception is a
    // volume root's), so refused too, not taken over.
    std::fs::remove_file(home.join(".bashrc")).unwrap();
    std::fs::create_dir(home.join("lost+found")).unwrap();
    let err = prepare::prepare(&l, &o, me()).unwrap_err();
    assert!(err.message.contains("is not empty"), "{err}");
    assert!(home.join("lost+found").is_dir());
}

/// Release item 57 (#495 review): the tool account's own home, but
/// writable by its group or others (as a setgid workspace and umask 002
/// could make it), stops the start with `insecure_mode` and the move-aside
/// remedy; it is never chmod-ed, and what is in it is not touched. Only
/// group or other *write* counts: 0750 passes.
#[test]
fn prepare_refuses_a_tool_home_open_to_others() {
    for open in [0o770, 0o707, 0o2775] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let l = layout(&root, false, false);
        let home = l.home.join("workspace/.home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".npmrc"), b"registry=x").unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(open)).unwrap();
        let err = prepare::prepare(&l, &owners(), me()).unwrap_err();
        assert!(
            err.message
                .contains(andromeda_executor::TOOL_HOME_INSECURE_MODE),
            "{open:o}: {err}"
        );
        assert!(err.fix.contains("move it aside"), "{err}");
        assert_only_warns(&err.fix, "Do not chmod it");
        assert!(err.fix.contains(RESTART), "{err}");
        assert_eq!(mode(&home), open, "never chmod-ed");
        assert_eq!(std::fs::read(home.join(".npmrc")).unwrap(), b"registry=x");
    }
    // Empty and the tool account's, but open: refused all the same (#495
    // re-review). Only another account's empty home is taken over; the
    // tool's own is never chmod-ed, empty or not.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, false);
    let home = l.home.join("workspace/.home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o770)).unwrap();
    let err = prepare::prepare(&l, &owners(), me()).unwrap_err();
    assert!(
        err.message
            .contains(andromeda_executor::TOOL_HOME_INSECURE_MODE),
        "{err}"
    );
    assert_eq!(mode(&home), 0o770, "never chmod-ed");
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = layout(&root, false, false);
    let home = l.home.join("workspace/.home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o750)).unwrap();
    prepare::prepare(&l, &owners(), me()).unwrap();
    assert_eq!(mode(&home), 0o750);
}

/// `andromeda doctor`'s words for starting again (#494): the container's
/// restart (in a VM, andromeda-prepare.service), never andromedad's alone.
const RESTART: &str =
    "restart the container (in a VM, `systemctl restart andromeda-prepare.service`, or reboot)";
const ALONE: &str = "restarting andromedad alone does not";

/// `fix` mentions chown or chmod only in its `warning` ("Do not chown it"):
/// it never tells the operator to change the home's owner or mode.
fn assert_only_warns(fix: &str, warning: &str) {
    assert!(fix.contains(warning), "{fix}");
    let rest = fix.replace(warning, "");
    assert!(!rest.contains("chown") && !rest.contains("chmod"), "{fix}");
}
