//! Shared by the route tests (`services.rs`, `audit_api.rs`, `exec.rs`):
//! a booted kernel on a temporary volume, the test user as the kernel
//! account, and one request through the control router. A copy of
//! `tests/boot.rs`'s fixture (Track A's file is left as it is).
#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::InstallLayout;
use andromeda_daemon::accounts::{AccountDb, Group, User};
use andromeda_daemon::boot::{self, BootEnv, Booted};
use andromeda_daemon::config::TrustedOwner;
use andromeda_daemon::startup::StartupFailure;
use chrono::Utc;
use serde_json::Value;

const POLICY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../andromeda-policy/builtin");
const PROVIDERS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../andromeda-gateway/builtin/providers.toml"
);

struct Db {
    me: u32,
}

impl AccountDb for Db {
    fn users(&self) -> std::io::Result<Vec<User>> {
        let me = self.me;
        Ok([
            ("root", 0),
            ("andromeda", me),
            ("lisa", me + 1),
            ("agent", me + 2),
            ("alice", me + 3),
        ]
        .map(|(n, u)| User {
            name: n.into(),
            uid: u,
            gid: u,
        })
        .into())
    }

    fn groups(&self) -> std::io::Result<Vec<Group>> {
        Ok(vec![
            Group {
                name: "andromeda-operators".into(),
                gid: self.me + 10,
                members: vec!["alice".into()],
            },
            Group {
                name: "andromeda-ws".into(),
                gid: self.me + 11,
                members: vec![],
            },
        ])
    }
}

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub config: PathBuf,
    pub me: u32,
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A loopback port nothing listens on now, for a kernel's `[listen]
/// gateway` (which refuses port 0), so tests run in parallel. Taken below
/// the ephemeral ranges (Linux from 32768, macOS from 49152): a port the
/// system hands out for `bind(0)` elsewhere in a test (a mock upstream)
/// is never this one between picking it and the kernel binding it, which
/// a port picked with `bind(0)` and released could be (#348's CI). Each
/// process starts at its own offset; within one, no port is given twice.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let offset = std::process::id() % 4000 * 3;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = u16::try_from(20_000 + (offset + n) % 12_000).expect("below 32000");
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

impl Fixture {
    /// A volume, runtime and library directory under one temporary root,
    /// with the factory policy where the layout expects it. `None` when the
    /// test runs as root (the kernel account is never root).
    pub fn new() -> Option<Self> {
        Self::new_in(&std::env::temp_dir())
    }

    /// [`Fixture::new`] under `base`. Under `/tmp` the factory sandbox
    /// profiles, which grant `/tmp`, overlap the volume and are refused;
    /// a test that needs the default profile uses `/var/tmp`.
    pub fn new_in(base: &Path) -> Option<Self> {
        let dir = tempfile::tempdir_in(base).unwrap();
        mode(dir.path(), 0o755);
        let me = fs::metadata(dir.path()).unwrap().uid();
        if me == 0 {
            return None;
        }
        let lib = dir.path().join("lib");
        fs::create_dir_all(lib.join("policy")).unwrap();
        fs::copy(
            Path::new(POLICY).join("builtin.toml"),
            lib.join("policy/builtin.toml"),
        )
        .unwrap();
        fs::create_dir_all(lib.join("providers")).unwrap();
        fs::copy(PROVIDERS, lib.join("providers/builtin.toml")).unwrap();
        // The factory's system skills, as an install ships them (none here):
        // without the directory every drift scan refuses.
        fs::create_dir_all(lib.join("defaults/lisa-plugin/system-skills")).unwrap();
        let defaults = lib.join("defaults/harness/policy");
        fs::create_dir_all(&defaults).unwrap();
        for entry in fs::read_dir(Path::new(POLICY).join("defaults")).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, defaults.join(path.file_name().unwrap())).unwrap();
        }
        let config = dir.path().join("andromedad.toml");
        let root = dir.path().display();
        fs::write(
            &config,
            format!(
                "schema = 1\n[paths]\nhome = \"{root}/home\"\nruntime_dir = \"{root}/run\"\n\
                 lib_dir = \"{root}/lib\"\nworkspace = \"{root}/workspace\"\n\
                 [listen]\ngateway = \"127.0.0.1:{port}\"\n",
                port = free_port(),
            ),
        )
        .unwrap();
        mode(&config, 0o644);
        Some(Self { dir, config, me })
    }

    pub fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    pub fn kernel(&self) -> PathBuf {
        self.home().join("kernel")
    }

    pub fn control(&self) -> PathBuf {
        self.dir.path().join("run/andromedad.sock")
    }

    pub fn env_as(&self, uid: u32) -> BootEnv {
        BootEnv {
            layout: InstallLayout::LinuxFhs,
            config_owner: TrustedOwner(self.me),
            accounts: Box::new(Db { me: self.me }),
            uid,
            now: Utc::now(),
        }
    }

    pub async fn boot(&self) -> Result<Booted, StartupFailure> {
        boot::boot(&self.config, self.env_as(self.me)).await
    }

    /// The audit events of every segment, in order.
    pub fn audit(&self) -> Vec<Value> {
        let dir = self.kernel().join("audit");
        let mut segments: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.extension().is_some_and(|x| x == "jsonl")
                    && p.file_name().is_some_and(|n| n != "anchors.jsonl")
            })
            .collect();
        segments.sort();
        segments
            .iter()
            .flat_map(|p| {
                fs::read_to_string(p)
                    .unwrap()
                    .lines()
                    .map(|l| serde_json::from_str::<Value>(l).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub fn kinds(&self) -> Vec<String> {
        self.audit()
            .iter()
            .map(|r| r["kind"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    pub fn failure_file(&self) -> Option<Value> {
        fs::read_to_string(self.home().join("logs/startup-failure.json"))
            .ok()
            .map(|t| serde_json::from_str(&t).unwrap())
    }
}

#[macro_export]
macro_rules! fixture {
    () => {
        match Fixture::new() {
            Some(f) => f,
            None => return, // running as root: the kernel account can never be root
        }
    };
}

/// One request through the control router, as `uid` (an operator is
/// `me + 3`): the status and the JSON body.
pub async fn call(
    router: &axum::Router,
    uid: u32,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, Value) {
    use axum::extract::ConnectInfo;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_owned()))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(andromeda_daemon::listen::UdsPeer(Some(
            andromeda_daemon::peer::PeerCred {
                uid,
                gid: uid,
                pid: None,
            },
        ))));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
