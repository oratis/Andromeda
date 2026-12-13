#![cfg(unix)]
//! T04-2: account resolution, principal identification and the UNIX socket listener.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use andromeda_core::Principal;
use andromeda_daemon::accounts::{
    self, AccountDb, FileAccountDb, Group, MEMBERSHIP_TTL, OperatorGroup, ResolvedAccounts, User,
};
use andromeda_daemon::config::Accounts;
use andromeda_daemon::listen::{self, Caller, Identifier};
use andromeda_daemon::peer::{IdentifyError, ListenerKind, PeerCred, identify};
use andromeda_daemon::startup::{Step, exit};
use axum::{Extension, Json, Router, routing::get};
use serde_json::{Value, json};

const KERNEL: u32 = 950;
const HARNESS: u32 = 951;
const TOOL: u32 = 1000;
const OPERATORS: u32 = 952;
const WS: u32 = 953;

#[derive(Clone, Default)]
struct MemDb {
    users: Arc<Mutex<Vec<User>>>,
    groups: Arc<Mutex<Vec<Group>>>,
}

impl AccountDb for MemDb {
    fn users(&self) -> std::io::Result<Vec<User>> {
        Ok(self.users.lock().unwrap().clone())
    }
    fn groups(&self) -> std::io::Result<Vec<Group>> {
        Ok(self.groups.lock().unwrap().clone())
    }
}

fn user(name: &str, uid: u32, gid: u32) -> User {
    User {
        name: name.into(),
        uid,
        gid,
    }
}

fn group(name: &str, gid: u32, members: &[&str]) -> Group {
    Group {
        name: name.into(),
        gid,
        members: members.iter().map(|m| (*m).to_owned()).collect(),
    }
}

/// The 00 §2.2 account set plus a human operator and a stranger.
fn standard_db() -> MemDb {
    let db = MemDb::default();
    *db.users.lock().unwrap() = vec![
        user("root", 0, 0),
        user("andromeda", KERNEL, KERNEL),
        user("lisa", HARNESS, HARNESS),
        user("agent", TOOL, TOOL),
        user("alice", 1001, 1001),
        user("bob", 1002, OPERATORS),
        user("mallory", 1003, 1003),
    ];
    *db.groups.lock().unwrap() = vec![
        group("andromeda-operators", OPERATORS, &["alice"]),
        group("andromeda-ws", WS, &["andromeda", "lisa", "agent"]),
    ];
    db
}

fn resolved(db: &MemDb) -> ResolvedAccounts {
    accounts::resolve(&Accounts::default(), Box::new(db.clone())).unwrap()
}

fn cred(uid: u32) -> PeerCred {
    PeerCred {
        uid,
        gid: uid,
        pid: Some(42),
        pid_start: None,
    }
}

#[test]
fn identification_follows_the_table_row_by_row() {
    let db = standard_db();
    let a = resolved(&db);
    let control = |uid| identify(ListenerKind::Control, Some(&cred(uid)), &a);
    // Rows 1 and 2: the listener decides, whatever the uid.
    for uid in [0, TOOL, 1003] {
        assert_eq!(
            identify(ListenerKind::Viewer, Some(&cred(uid)), &a),
            Ok(Principal::Viewer)
        );
        assert_eq!(
            identify(ListenerKind::Host, Some(&cred(uid)), &a),
            Ok(Principal::Host)
        );
    }
    assert_eq!(
        identify(ListenerKind::Viewer, None, &a),
        Ok(Principal::Viewer)
    );
    // Row 3: no credentials.
    assert_eq!(
        identify(ListenerKind::Control, None, &a),
        Err(IdentifyError::NoCredentials)
    );
    assert_eq!(
        identify(ListenerKind::LegacyTcp, None, &a),
        Err(IdentifyError::NoCredentials)
    );
    // Rows 4-9.
    assert_eq!(control(TOOL), Ok(Principal::Tool));
    assert_eq!(control(HARNESS), Ok(Principal::Harness));
    assert_eq!(control(KERNEL), Ok(Principal::Kernel));
    assert_eq!(control(0), Ok(Principal::Operator));
    assert_eq!(control(1001), Ok(Principal::Operator), "listed member");
    assert_eq!(control(1002), Ok(Principal::Operator), "primary group");
    assert_eq!(control(1003), Err(IdentifyError::UnknownUid(1003)));
    assert_eq!(control(4242), Err(IdentifyError::UnknownUid(4242)));
}

#[test]
fn a_tool_or_harness_account_in_the_operators_group_is_never_an_operator() {
    let db = standard_db();
    let a = resolved(&db);
    // Added after start (the start-up check would have refused it): rows 4 and 5 win.
    db.groups.lock().unwrap()[0].members.extend([
        "agent".to_owned(),
        "lisa".to_owned(),
        "andromeda".to_owned(),
    ]);
    let later = Instant::now() + MEMBERSHIP_TTL * 2;
    assert!(a.operators.contains_at(TOOL, later));
    for (uid, principal) in [
        (TOOL, Principal::Tool),
        (HARNESS, Principal::Harness),
        (KERNEL, Principal::Kernel),
    ] {
        assert_eq!(
            identify(ListenerKind::Control, Some(&cred(uid)), &a),
            Ok(principal)
        );
    }
}

#[test]
fn membership_is_cached_for_sixty_seconds() {
    let db = standard_db();
    let operators = OperatorGroup::new(OPERATORS, Box::new(db.clone()));
    let t0 = Instant::now();
    assert!(!operators.contains_at(1003, t0));
    db.groups.lock().unwrap()[0].members.push("mallory".into());
    assert!(!operators.contains_at(1003, t0 + Duration::from_secs(59)));
    assert!(operators.contains_at(1003, t0 + MEMBERSHIP_TTL));
    db.groups.lock().unwrap()[0].members.clear();
    assert!(operators.contains_at(1003, t0 + MEMBERSHIP_TTL + Duration::from_secs(1)));
    assert!(!operators.contains_at(1003, t0 + MEMBERSHIP_TTL * 2));
    assert_eq!(operators.gid(), OPERATORS);
}

#[test]
fn start_up_refuses_missing_shared_or_privileged_accounts() {
    let refuse = |db: MemDb, names: Accounts, code: &str, text: &str| {
        let failure = accounts::resolve(&names, Box::new(db)).unwrap_err();
        assert_eq!(
            (failure.step, failure.code, failure.exit_code),
            (Step::Accounts, code, exit::CONFIG)
        );
        assert!(failure.message.contains(text), "{}", failure.message);
    };
    for (field, name) in [
        ("kernel", "andromeda"),
        ("harness", "lisa"),
        ("tool", "agent"),
    ] {
        let db = standard_db();
        db.users.lock().unwrap().retain(|u| u.name != name);
        refuse(
            db,
            Accounts::default(),
            "account_missing",
            &format!("account \"{name}\" (accounts.{field}) does not exist"),
        );
    }
    let db = standard_db();
    db.groups.lock().unwrap().remove(0);
    refuse(
        db,
        Accounts::default(),
        "account_missing",
        "group \"andromeda-operators\" (accounts.operators_group)",
    );

    let db = standard_db();
    db.users.lock().unwrap()[3].uid = HARNESS;
    refuse(
        db,
        Accounts::default(),
        "account_collision",
        "share uid 951",
    );
    let db = standard_db();
    db.groups.lock().unwrap()[1].gid = OPERATORS;
    refuse(
        db,
        Accounts::default(),
        "account_collision",
        "share gid 952",
    );

    // Root is always an operator, so it can never be the tool or harness.
    let db = standard_db();
    db.users.lock().unwrap()[3].uid = 0;
    let failure = accounts::resolve(&Accounts::default(), Box::new(db)).unwrap_err();
    assert_eq!(failure.code, "tool_is_operator");
    assert!(failure.message.contains("has uid 0"), "{}", failure.message);

    for name in ["agent", "lisa", "andromeda"] {
        let db = standard_db();
        db.groups.lock().unwrap()[0].members.push(name.into());
        let failure = accounts::resolve(&Accounts::default(), Box::new(db)).unwrap_err();
        assert_eq!(failure.code, "tool_is_operator");
        assert!(
            failure.message.contains(&*format!("\"{name}\"")),
            "{}",
            failure.message
        );
        assert_eq!(
            failure.fix,
            format!("gpasswd -d {name} andromeda-operators")
        );
    }
    // Primary group membership counts as well.
    let db = standard_db();
    db.users.lock().unwrap()[3].gid = OPERATORS;
    assert_eq!(
        accounts::resolve(&Accounts::default(), Box::new(db))
            .unwrap_err()
            .code,
        "tool_is_operator"
    );
}

#[test]
fn the_daemon_must_run_as_exactly_the_kernel_account() {
    let a = resolved(&standard_db());
    assert!(accounts::check_own_uid(KERNEL, &a, "andromeda").is_ok());
    let root = accounts::check_own_uid(0, &a, "andromeda").unwrap_err();
    assert_eq!(
        (root.code, root.message.as_str()),
        (
            "running_as_root",
            "refusing to run as root; start andromedad as account \"andromeda\""
        )
    );
    for uid in [HARNESS, TOOL, 1001] {
        let wrong = accounts::check_own_uid(uid, &a, "andromeda").unwrap_err();
        assert_eq!(wrong.code, "wrong_account");
        assert_eq!(wrong.exit_code, exit::CONFIG);
    }
}

#[test]
fn the_file_database_reads_passwd_and_group_like_the_c_library() {
    let dir = tempfile::tempdir().unwrap();
    let passwd = dir.path().join("passwd");
    let group_file = dir.path().join("group");
    std::fs::write(
        &passwd,
        "# comment\n\
         root:x:0:0:root:/root:/bin/bash\n\
         +nis-entry::::::\n\
         broken:x:notanumber:1::/:/bin/sh\n\
         short:x:5\n\
         andromeda:x:950:950::/nonexistent:/usr/sbin/nologin\n\
         andromeda:x:4000:4000::/nonexistent:/usr/sbin/nologin\n\
         \n",
    )
    .unwrap();
    std::fs::write(
        &group_file,
        "andromeda-operators:x:952:alice,,bob\nempty:x:7:\n-nis:x:8:\n",
    )
    .unwrap();
    let db = FileAccountDb {
        passwd,
        group: group_file,
    };
    let users = db.users().unwrap();
    assert_eq!(
        users.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
        ["root", "andromeda", "andromeda"]
    );
    assert_eq!(db.user("andromeda").unwrap().unwrap().uid, 950);
    assert_eq!(db.user_by_uid(4000).unwrap().unwrap().name, "andromeda");
    assert_eq!(
        db.group("andromeda-operators").unwrap().unwrap().members,
        ["alice", "bob"]
    );
    assert_eq!(
        db.group("empty").unwrap().unwrap().members,
        Vec::<String>::new()
    );
    assert!(db.group("-nis").unwrap().is_none());
    let missing = FileAccountDb {
        passwd: dir.path().join("none"),
        group: dir.path().join("none"),
    };
    let failure = accounts::resolve(&Accounts::default(), Box::new(missing)).unwrap_err();
    assert_eq!(failure.code, "account_missing");
    assert!(
        failure
            .message
            .starts_with("cannot read the account database")
    );
}

async fn whoami(Extension(caller): Extension<Caller>) -> Json<Value> {
    Json(json!({
        "principal": caller.principal,
        "uid": caller.uid,
        "listener": caller.listener.as_str(),
    }))
}

async fn fetch(path: &std::path::Path) -> (u16, Value) {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::{Read as _, Write as _};
        let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
        stream
            .write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let status = raw[9..12].parse().unwrap();
        let body = raw.split("\r\n\r\n").nth(1).unwrap();
        // Chunked or not, the JSON object is the only brace-delimited text.
        let json = &body[body.find('{').unwrap()..=body.rfind('}').unwrap()];
        (status, serde_json::from_str(json).unwrap())
    })
    .await
    .unwrap()
}

/// Serve the identification layer on a real socket. The test user is mapped
/// onto each configured role in turn, so the peer credentials are real.
fn serve_as(
    dir: &std::path::Path,
    name: &str,
    listener: ListenerKind,
    a: ResolvedAccounts,
) -> std::path::PathBuf {
    let path = dir.join(name);
    let std_listener = listen::bind_socket(&path, 0o666).unwrap();
    let identifier = Arc::new(Identifier {
        listener,
        accounts: Arc::new(a),
    });
    let router =
        Router::new()
            .route("/whoami", get(whoami))
            .layer(axum::middleware::from_fn_with_state(
                identifier,
                listen::identify_caller,
            ));
    tokio::spawn(listen::serve_unix(
        std_listener,
        router,
        std::future::pending(),
    ));
    path
}

#[tokio::test]
async fn real_peer_credentials_reach_identification() {
    #[derive(Clone, Copy)]
    enum Role {
        Tool,
        Harness,
        Kernel,
        Operator,
        Stranger,
    }
    let dir = tempfile::tempdir().unwrap();
    let me = std::fs::metadata(dir.path()).unwrap().uid();
    // Other accounts get uids that cannot collide with the test user.
    let base = me.wrapping_add(10);
    let accounts_for = |role: Role| {
        let pick = |r: Role, offset: u32| {
            if std::mem::discriminant(&r) == std::mem::discriminant(&role) {
                me
            } else {
                base + offset
            }
        };
        let mut users = vec![
            user("andromeda", pick(Role::Kernel, 0), base + 30),
            user("lisa", pick(Role::Harness, 1), base + 31),
            user("agent", pick(Role::Tool, 2), base + 32),
        ];
        if matches!(role, Role::Operator | Role::Stranger) {
            users.push(user("tester", me, base + 33));
        }
        let members: &[&str] = if matches!(role, Role::Operator) {
            &["tester"]
        } else {
            &[]
        };
        let db = MemDb::default();
        *db.users.lock().unwrap() = users;
        *db.groups.lock().unwrap() = vec![
            group("andromeda-operators", base + 20, members),
            group("andromeda-ws", base + 21, &[]),
        ];
        resolved(&db)
    };
    if me == 0 {
        // Root can only ever be the operator.
        let path = serve_as(
            dir.path(),
            "root.sock",
            ListenerKind::Control,
            accounts_for(Role::Stranger),
        );
        let (status, body) = fetch(&path).await;
        assert_eq!(
            (status, body["principal"].as_str()),
            (200, Some("operator"))
        );
        return;
    }
    for (name, listener, role, expected) in [
        ("t.sock", ListenerKind::Control, Role::Tool, "tool"),
        ("h.sock", ListenerKind::Control, Role::Harness, "harness"),
        ("k.sock", ListenerKind::Control, Role::Kernel, "kernel"),
        ("o.sock", ListenerKind::Control, Role::Operator, "operator"),
        ("v.sock", ListenerKind::Viewer, Role::Tool, "viewer"),
    ] {
        let path = serve_as(dir.path(), name, listener, accounts_for(role));
        let (status, body) = fetch(&path).await;
        assert_eq!((status, body["principal"].as_str()), (200, Some(expected)));
        assert_eq!(body["uid"], json!(me));
    }
    let path = serve_as(
        dir.path(),
        "s.sock",
        ListenerKind::Control,
        accounts_for(Role::Stranger),
    );
    let (status, body) = fetch(&path).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "principal_unknown");
    assert!(
        body.get("uid").is_none(),
        "nothing about the peer leaks: {body}"
    );
}

#[tokio::test]
async fn stale_sockets_are_replaced_and_live_ones_are_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("andromedad.sock");

    let fresh = listen::bind_socket(&path, 0o666).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o666);
    // A live listener on the path: refuse and leave it alone.
    let failure = listen::bind_socket(&path, 0o666).unwrap_err();
    assert_eq!(
        (failure.step, failure.code, failure.exit_code),
        (Step::Listeners, "socket_in_use", exit::TEMPFAIL)
    );
    assert!(failure.message.ends_with("is in use by another process"));
    assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
    // Dropping the listener leaves a stale socket file behind.
    drop(fresh);
    assert!(path.exists());
    let replaced = listen::bind_socket(&path, 0o600).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    drop(replaced);

    // Anything that is not a socket is never deleted.
    let file = dir.path().join("plain");
    std::fs::write(&file, "keep me").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let failure = listen::bind_socket(&file, 0o666).unwrap_err();
    assert!(
        failure.message.contains("is not a socket"),
        "{}",
        failure.message
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep me");
}

/// Reads users but fails on groups, like an unreadable `/etc/group`.
struct NoGroups(MemDb);
impl AccountDb for NoGroups {
    fn users(&self) -> std::io::Result<Vec<User>> {
        self.0.users()
    }
    fn groups(&self) -> std::io::Result<Vec<Group>> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

#[test]
fn an_unreadable_group_database_fails_closed_at_start_and_denies_at_run_time() {
    // At start the "not an operator" check cannot be skipped.
    let failure =
        accounts::resolve(&Accounts::default(), Box::new(NoGroups(standard_db()))).unwrap_err();
    assert_eq!(failure.code, "account_missing");
    assert!(
        failure
            .message
            .starts_with("cannot read the account database")
    );
    // At run time a read error means "not an operator".
    let operators = OperatorGroup::new(OPERATORS, Box::new(NoGroups(standard_db())));
    assert!(!operators.contains(1001));
    assert!(operators.lookup(1001).is_err());
}

#[test]
fn the_peer_gid_never_makes_an_operator() {
    let a = resolved(&standard_db());
    let as_group = PeerCred {
        uid: 1003,
        gid: OPERATORS,
        pid: None,
        pid_start: None,
    };
    assert_eq!(
        identify(ListenerKind::Control, Some(&as_group), &a),
        Err(IdentifyError::UnknownUid(1003))
    );
}

#[test]
fn a_duplicate_name_does_not_borrow_an_operators_membership() {
    let db = standard_db();
    // A second "alice" with another uid, listed after the real one.
    db.users.lock().unwrap().push(user("alice", 1004, 1004));
    let a = resolved(&db);
    assert_eq!(
        identify(ListenerKind::Control, Some(&cred(1001)), &a),
        Ok(Principal::Operator)
    );
    assert_eq!(
        identify(ListenerKind::Control, Some(&cred(1004)), &a),
        Err(IdentifyError::UnknownUid(1004))
    );
}

#[tokio::test]
async fn a_request_without_connection_info_is_unknown_with_a_fixed_body() {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let identifier = Arc::new(Identifier {
        listener: ListenerKind::LegacyTcp,
        accounts: Arc::new(resolved(&standard_db())),
    });
    let router =
        Router::new()
            .route("/whoami", get(whoami))
            .layer(axum::middleware::from_fn_with_state(
                identifier,
                listen::identify_caller,
            ));
    let response = router
        .oneshot(
            axum::http::Request::get("/whoami")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        r#"{"error":"principal_unknown","message":"the caller could not be identified as an Andromeda principal"}"#
    );
}
