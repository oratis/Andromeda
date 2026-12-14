//! T08-10's package step in andromedad (`packages.rs`), driven directly
//! as T08-8 drives it: on a blocking thread, over the booted kernel's
//! executor service (no helper here, so the root apt channel is closed),
//! the step built without the egress proxy, as when `ExecConfig.egress` is
//! `None`.

mod support;

use std::path::Path;
use std::sync::Arc;

use andromeda_core::{ChangeId, GenerationId};
use andromeda_daemon::packages::{ExecPackages, OWNED_FILE};
use andromeda_harness::PackagesToml;
use andromeda_harness::apply::{PackageRun, PackageStep};
use andromeda_harness::package_apply::{ApplyReport, AptChannel};
use support::Fixture;

fn diff(old: &str, new: &str) -> andromeda_harness::PackageDiff {
    let parse = |body: &str| PackagesToml::parse(&format!("schema = 1\n{body}")).unwrap();
    PackagesToml::diff(&parse(old), &parse(new))
}

fn g(n: u64) -> GenerationId {
    GenerationId::new(n).unwrap()
}

/// Run the step on a blocking thread, as T08-8 does; the runs it recorded.
async fn run(
    step: Arc<ExecPackages>,
    change: ChangeId,
    generation: GenerationId,
    diff: andromeda_harness::PackageDiff,
) -> (
    Result<PackageRun, andromeda_harness::apply::PackageFailure>,
    Vec<PackageRun>,
) {
    tokio::task::spawn_blocking(move || {
        let mut recorded = Vec::new();
        let result = step.run(&change, generation, &diff, &mut |r| {
            recorded.push(r.clone());
            Ok(())
        });
        (result, recorded)
    })
    .await
    .unwrap()
}

async fn step(f: &Fixture) -> (andromeda_daemon::boot::Booted, Arc<ExecPackages>) {
    let booted = f.boot().await.unwrap();
    let step = Arc::new(ExecPackages::new(
        Arc::clone(booted.executor.as_ref().unwrap()),
        booted.paths.clone(),
        Arc::clone(&booted.context),
        false,
    ));
    (booted, step)
}

fn owned(paths: &andromeda_core::Paths) -> serde_json::Value {
    let path = paths.kernel_dir().join("packages").join(OWNED_FILE);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// An npm, pip or cargo install needs the egress proxy (T06-11); a step
/// built without it fails before anything runs, saying so, with
/// nothing recorded and nothing to undo. Adversarial: running it would
/// fail in the middle with a network error, after the plan was journaled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_online_install_without_the_proxy_runs_nothing() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, step) = step(&f).await;
    let (result, recorded) = run(
        Arc::clone(&step),
        ChangeId::new(),
        g(2),
        diff("", "[[npm]]\nname = \"left-pad\"\n"),
    )
    .await;
    let failure = result.unwrap_err();
    assert!(failure.why.contains("egress proxy"), "{}", failure.why);
    assert!(failure.partial.is_none(), "nothing ran");
    assert_eq!(recorded.len(), 0);
    booted.stop("test").await;
}

/// With the root channel closed (no helper here, and no proxy), an apt
/// install is deferred to the next start (T06 §4.4.3), the run succeeds,
/// and the new generation's owned apt packages are kept: none new, since
/// nothing was installed yet. Adversarial: counting a deferred package as
/// owned would let a later removal uninstall what the image shipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_channel_defers_apt_and_keeps_what_is_owned() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, step) = step(&f).await;
    assert_eq!(step.channel(), AptChannel::Closed);
    let change = ChangeId::new();
    let (result, recorded) = run(
        Arc::clone(&step),
        change,
        g(2),
        diff("", "[[apt]]\nname = \"ripgrep\"\n"),
    )
    .await;
    let run = result.unwrap();
    assert!(!recorded.is_empty(), "the report reaches the journal");
    let report: ApplyReport = serde_json::from_value(run.0).unwrap();
    assert!(report.failure.is_none(), "{report:?}");
    // Deferred: the index update and the install, nothing run now.
    let deferred = format!("{:?}", report.deferred);
    assert!(
        deferred.contains("Install") && deferred.contains("ripgrep"),
        "{report:?}"
    );
    assert_eq!(report.ran.len(), 0, "{report:?}");
    assert_eq!(
        owned(&booted.paths)["generations"]["2"],
        serde_json::json!([])
    );
    booted.stop("test").await;
}

/// A generation T08-8 discards after its package step ran (a failure in
/// steps 5-7, or the recovery of an interrupted apply) has its run undone,
/// and its owned record goes with it: generation numbers are never
/// reused, so a later generation without a record would otherwise inherit
/// it (#380 review). The earlier record stays. Adversarial: keeping it
/// would let later generations remove packages Andromeda already
/// uninstalled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discarded_generations_owned_record_goes_with_its_undo() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, step) = step(&f).await;
    let path = booted.paths.kernel_dir().join("packages").join(OWNED_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({"v": 1, "generations": {"1": ["a"]}})).unwrap(),
    )
    .unwrap();
    let change = ChangeId::new();
    let (result, _) = run(
        Arc::clone(&step),
        change,
        g(2),
        diff("", "[[apt]]\nname = \"ripgrep\"\n"),
    )
    .await;
    let made = result.unwrap();
    assert_eq!(
        owned(&booted.paths)["generations"]["2"],
        serde_json::json!(["a"])
    );
    let undo = Arc::clone(&step);
    tokio::task::spawn_blocking(move || undo.undo(&change, g(2), &made))
        .await
        .unwrap()
        .unwrap();
    let kept: Vec<String> = owned(&booted.paths)["generations"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(kept, ["1"], "2 is discarded");
    booted.stop("test").await;
}

/// `packages.present` through the executor: a package nobody installed
/// is reported missing, by name, never taken as present (#380 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_package_nobody_installed_is_not_present() {
    use andromeda_daemon::activation::PresentProbe;
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, step) = step(&f).await;
    let added = diff(
        "",
        "[[npm]]\nname = \"andromeda-not-installed\"\nversion = \"1.0.0\"\n",
    )
    .install;
    let err = step.present(&added).await.unwrap_err();
    assert!(err.contains("npm:andromeda-not-installed"), "{err}");
    booted.stop("test").await;
}

/// An apt package Andromeda does not own (the image's, or one installed
/// at a start) is left installed when a change takes it off the list: no
/// removal is planned, run or deferred, and the report says it was left.
/// One it owns in the current generation is removed (deferred here, the
/// channel closed). Adversarial: removing by the list alone would
/// uninstall what the image shipped (#380 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apt_package_andromeda_does_not_own_is_left_installed() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, step) = step(&f).await;
    let removes_curl = || diff("[[apt]]\nname = \"curl\"\n", "");
    let report = |run: PackageRun| -> ApplyReport { serde_json::from_value(run.0).unwrap() };
    let (result, _) = run(Arc::clone(&step), ChangeId::new(), g(2), removes_curl()).await;
    let left = report(result.unwrap());
    let shown = format!("{left:?}");
    assert!(left.deferred.is_empty() && left.ran.is_empty(), "{shown}");
    assert!(
        left.left_installed().iter().any(|p| p.name == "curl"),
        "{shown}"
    );
    // Owned in the generation current now: its removal is planned.
    let current = andromeda_runtime::sessions::KernelContext::snapshot(&*booted.context)
        .generation
        .get();
    let path = booted.paths.kernel_dir().join("packages").join(OWNED_FILE);
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "generations": {current.to_string(): ["curl"]},
        }))
        .unwrap(),
    )
    .unwrap();
    let (result, _) = run(Arc::clone(&step), ChangeId::new(), g(3), removes_curl()).await;
    let removed = report(result.unwrap());
    let shown = format!("{removed:?}");
    assert!(
        shown.contains("Remove") && shown.contains("curl") && !removed.deferred.is_empty(),
        "{shown}"
    );
    assert!(removed.left_installed().is_empty(), "{shown}");
    booted.stop("test").await;
}

/// An undo reads the run back and checks it is this change's and this
/// generation's: another's report is refused, never undone in its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_is_only_for_its_own_change() {
    let Some(f) = Fixture::new_in(Path::new("/var/tmp")) else {
        return;
    };
    let (booted, step) = step(&f).await;
    let change = ChangeId::new();
    let (result, _) = run(
        Arc::clone(&step),
        change,
        g(2),
        diff("", "[[apt]]\nname = \"ripgrep\"\n"),
    )
    .await;
    let run = result.unwrap();
    let (theirs, mine) = {
        let step = Arc::clone(&step);
        let run = run.clone();
        tokio::task::spawn_blocking(move || {
            (
                step.undo(&ChangeId::new(), g(2), &run),
                step.undo(&change, g(2), &run),
            )
        })
        .await
        .unwrap()
    };
    assert!(
        theirs.unwrap_err().contains("not"),
        "another change's report"
    );
    assert_eq!(
        mine.unwrap(),
        Vec::<String>::new(),
        "nothing installed, nothing left"
    );
    booted.stop("test").await;
}
