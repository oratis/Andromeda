#![cfg(unix)]
//! T02-15: the envelope's grants for the current generation's command
//! tools (T02 §4.5), collected by the kernel's issuer from the generation
//! (T08 §4.3), at a session's issue and at T03-8's re-issue after a
//! generation change.

mod support;

use std::collections::BTreeSet;
use std::path::Path;

use andromeda_core::{
    ChangeId, Envelope, GenerationId, Principal, ProgramSelector, Resource, SessionId,
    SessionOrigin,
};
use andromeda_daemon::boot::Booted;
use andromeda_daemon::kernel::KernelIssuer;
use andromeda_harness::store::{Domain, Entry, EntryOp, GenerationStore, Manifest, Meta, Source};
use andromeda_runtime::sessions::{
    CreateSession, EnvelopeIssuer as _, IssueRequest, KernelContext as _, SessionView,
};
use chrono::Utc;
use support::Fixture;

fn tool(name: &str, network: &str, secrets: &str) -> String {
    format!(
        "schema = 1\nname = \"{name}\"\ndescription = \"d\"\nexpose_to_harness = true\n\
         [entry]\ntype = \"command\"\nargv = [\"run\"]\n\
         [requires]\nnetwork = [{network}]\nsecrets = [{secrets}]\n\
         [limits]\nwall_seconds = 60\nmemory_bytes = 268435456\noutput_bytes = 1048576\n"
    )
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

/// Generation `n` on top of `n - 1` with `puts` (tool names and manifest
/// texts) and `gone` (tool directories whited out), made current, its view
/// materialized and linked, and named by the kernel, as an activation does.
fn generation(kernel: &Booted, n: u64, puts: &[(&str, String)], gone: &[&str]) {
    let store = GenerationStore::open(&kernel.paths.generations_dir()).unwrap();
    let mut entries: Vec<Entry> = puts
        .iter()
        .map(|(name, text)| Entry {
            domain: Domain::Andromeda,
            path: format!("tools/{name}/tool.toml"),
            op: EntryOp::Put {
                sha256: store.objects().put(text.as_bytes()).unwrap(),
                mode: 0o644,
                size: text.len() as u64,
            },
        })
        .chain(gone.iter().map(|name| Entry {
            domain: Domain::Andromeda,
            path: format!("tools/{name}"),
            op: EntryOp::Whiteout,
        }))
        .collect();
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
                created_at: Utc::now(),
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
    andromeda_harness::view::switch_to(
        &store,
        &lock,
        &andromeda_harness::view::Layout::of(&kernel.paths),
        g(n),
    )
    .unwrap();
    drop(lock);
    kernel.context.set_generation(g(n), None);
}

/// The programs the envelope's `Exec` grants name one by one.
fn tool_programs(envelope: &Envelope) -> BTreeSet<String> {
    envelope
        .grants
        .iter()
        .filter_map(|g| match &g.resource {
            Resource::Exec {
                programs: ProgramSelector::List(list),
                ..
            } => Some(list.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn program(kernel: &Booted, name: &str) -> String {
    kernel
        .paths
        .harness_view()
        .join("tools")
        .join(name)
        .join("run")
        .display()
        .to_string()
}

async fn new_session(kernel: &Booted) -> Envelope {
    let sessions = kernel.session_service.as_ref().unwrap();
    let created = sessions
        .create(
            Principal::Harness,
            CreateSession {
                origin: SessionOrigin::Interactive,
                requested_mode: None,
                client_ref: None,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    match created.view {
        SessionView::Full(view) => view.envelope,
        SessionView::Corrupt { .. } => panic!("corrupt"),
    }
}

/// A new session's envelope carries a grant for each exposed command tool
/// of the current generation, exactly its program; a tool that needs
/// secrets gets none.
#[tokio::test]
async fn a_sessions_envelope_carries_its_generations_tool_grants() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    assert_eq!(tool_programs(&new_session(&kernel).await), BTreeSet::new());
    generation(
        &kernel,
        2,
        &[
            ("weather", tool("weather", "", "")),
            ("vault", tool("vault", "", "\"api_key\"")),
        ],
        &[],
    );
    let envelope = new_session(&kernel).await;
    assert_eq!(envelope.generation, g(2));
    assert_eq!(
        tool_programs(&envelope),
        BTreeSet::from([program(&kernel, "weather")])
    );
    kernel.stop("test").await;
}

/// T03-8's re-issue after a generation change (the issuer with the new
/// snapshot): a removed tool's grant is gone, a new tool's appears.
#[tokio::test]
async fn a_reissue_after_a_generation_change_follows_the_tools() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let issuer = KernelIssuer::new(kernel.key.key.clone()).with_tools(kernel.paths.clone());
    let issue = |n: u64| {
        let mut ctx = (*kernel.context.snapshot()).clone();
        ctx.generation = g(n);
        let out = issuer
            .issue(&IssueRequest {
                ctx: &ctx,
                session: SessionId::new(),
                origin: &SessionOrigin::Interactive,
                requested_mode: None,
                parent: None,
                created_at: Utc::now(),
                not_after: None,
                carry_grants: &[],
                now: Utc::now(),
            })
            .unwrap();
        tool_programs(&out.envelope)
    };
    generation(&kernel, 2, &[("weather", tool("weather", "", ""))], &[]);
    assert_eq!(issue(2), BTreeSet::from([program(&kernel, "weather")]));
    generation(
        &kernel,
        3,
        &[("notes", tool("notes", "", ""))],
        &["weather"],
    );
    assert_eq!(issue(3), BTreeSet::from([program(&kernel, "notes")]));
    // The earlier generation is read as it is, not as the store is now.
    assert_eq!(issue(2), BTreeSet::from([program(&kernel, "weather")]));
    assert!(Path::new(&program(&kernel, "notes")).is_absolute());
    kernel.stop("test").await;
}

/// #386 review: the issuer, holding generation N's tools, issues for N+1
/// whose tool manifest cannot be read: the envelope is issued with no tool
/// grants (fail closed, no error), and the failure is not kept: once the
/// manifest reads again, the next issue has the tool's grant.
#[tokio::test]
async fn a_generation_whose_tools_cannot_be_read_gets_no_tool_grants_until_they_can() {
    let f = fixture!();
    let kernel = f.boot().await.unwrap();
    let issuer = KernelIssuer::new(kernel.key.key.clone()).with_tools(kernel.paths.clone());
    let issue = |n: u64| {
        let mut ctx = (*kernel.context.snapshot()).clone();
        ctx.generation = g(n);
        let out = issuer
            .issue(&IssueRequest {
                ctx: &ctx,
                session: SessionId::new(),
                origin: &SessionOrigin::Interactive,
                requested_mode: None,
                parent: None,
                created_at: Utc::now(),
                not_after: None,
                carry_grants: &[],
                now: Utc::now(),
            })
            .expect("issued even when the tools cannot be read");
        tool_programs(&out.envelope)
    };
    generation(&kernel, 2, &[("weather", tool("weather", "", ""))], &[]);
    assert_eq!(issue(2), BTreeSet::from([program(&kernel, "weather")]));
    let notes = tool("notes", "", "");
    generation(&kernel, 3, &[("notes", notes.clone())], &[]);
    // The manifest in generation 3's sealed view (where the tools are read
    // from) made unreadable as TOML, then put back.
    let manifest = andromeda_harness::view::Layout::of(&kernel.paths)
        .views
        .join("000003/tools/notes/tool.toml");
    let writable = |on: bool| {
        let _ = std::process::Command::new("chmod")
            .arg(if on { "u+w" } else { "a-w" })
            .arg(&manifest)
            .status();
    };
    writable(true);
    std::fs::write(&manifest, "not toml [").unwrap();
    assert_eq!(issue(3), BTreeSet::new(), "no tool grants");
    std::fs::write(&manifest, &notes).unwrap();
    writable(false);
    assert_eq!(
        issue(3),
        BTreeSet::from([program(&kernel, "notes")]),
        "read again: the failure was not kept"
    );
    kernel.stop("test").await;
}
