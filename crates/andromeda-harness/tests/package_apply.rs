//! T08-10: a change's package diff, its undo and `packages.present`,
//! against a fake runner that plays the executor.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Mutex;

use andromeda_core::{ChangeId, GenerationId, PackageManager};
use andromeda_executor::api::{ExitError, ExitReason};
use andromeda_executor::proto::{AptOperation, AptOutcome};
use andromeda_executor::service::{AptDiff, AptPurpose};
use andromeda_harness::package_apply::{
    ApplyReport, Approval, AptChannel, AptJob, ExecJob, FailureReason, Found, Package, PackagePlan,
    PackageRunner, PlanError, Presence, Purpose, RunOutcome, RunStatus, Step, Tail, UndoReport,
    apply, apply_recorded, check_present, classify, owned_after, undo,
};
use andromeda_harness::{PackageDiff, PackageEntry, PackagesToml};

const HOME: &str = "/workspace/.home";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Apt(AptJob),
    Exec(ExecJob),
}

type Hook = Box<dyn Fn(&Call) -> Option<RunOutcome> + Send + Sync>;

/// Plays the executor: answers queries from the packages it holds, adds and
/// removes them on success, and records every call. `hook` can answer a
/// call first (a failure).
struct Fake {
    present: Mutex<BTreeSet<String>>,
    calls: Mutex<Vec<Call>>,
    hook: Hook,
}

impl Fake {
    fn new(present: &[&str]) -> Self {
        Self::failing(present, |_| None)
    }

    fn failing(
        present: &[&str],
        hook: impl Fn(&Call) -> Option<RunOutcome> + Send + Sync + 'static,
    ) -> Self {
        Self {
            present: Mutex::new(present.iter().map(|s| (*s).to_owned()).collect()),
            calls: Mutex::new(Vec::new()),
            hook: Box::new(hook),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// The calls other than queries.
    fn changes(&self) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| !matches!(c, Call::Exec(j) if j.purpose == Purpose::Query))
            .collect()
    }

    fn has(&self, key: &str) -> bool {
        self.present.lock().unwrap().contains(key)
    }

    fn answer(&self, call: &Call) -> RunOutcome {
        if let Some(outcome) = (self.hook)(call) {
            return outcome;
        }
        let mut present = self.present.lock().unwrap();
        match call {
            Call::Apt(job) => {
                for name in &job.packages {
                    let key = format!("apt:{name}");
                    match job.operation {
                        AptOperation::Install => present.insert(key),
                        AptOperation::Remove => present.remove(&key),
                        AptOperation::Update => false,
                    };
                }
                apt_done(AptOutcome::Succeeded)
            }
            Call::Exec(job) => {
                let key = key_of(&job.argv);
                match job.purpose {
                    Purpose::Install => {
                        present.insert(key);
                        exited(0, "", "")
                    }
                    Purpose::Remove => {
                        present.remove(&key);
                        exited(0, "", "")
                    }
                    Purpose::Query => query(&job.argv, &key, &present),
                }
            }
        }
    }
}

impl PackageRunner for Fake {
    fn apt(&self, job: &AptJob) -> impl Future<Output = RunOutcome> + Send {
        let call = Call::Apt(job.clone());
        self.calls.lock().unwrap().push(call.clone());
        std::future::ready(self.answer(&call))
    }

    fn exec(&self, job: &ExecJob) -> impl Future<Output = RunOutcome> + Send {
        let call = Call::Exec(job.clone());
        self.calls.lock().unwrap().push(call.clone());
        std::future::ready(self.answer(&call))
    }
}

/// `apt:jq`, `npm:left-pad`, `npm-g:typescript`, `pip:requests`, `cargo:rg`.
fn key_of(argv: &[String]) -> String {
    let last = argv.last().cloned().unwrap_or_default();
    match argv[0].as_str() {
        "/usr/bin/dpkg-query" => format!("apt:{last}"),
        "npm" => {
            let name = match last.strip_prefix('@') {
                Some(scoped) => format!("@{}", scoped.split('@').next().unwrap()),
                None => last.split('@').next().unwrap().to_owned(),
            };
            let scope = if argv.iter().any(|a| a == "--global") {
                "npm-g"
            } else {
                "npm"
            };
            format!("{scope}:{name}")
        }
        "python3" => format!("pip:{}", last.split("==").next().unwrap()),
        "cargo" => format!("cargo:{last}"),
        other => panic!("unexpected program {other}"),
    }
}

fn query(argv: &[String], key: &str, present: &BTreeSet<String>) -> RunOutcome {
    let name = argv.last().unwrap();
    let here = present.contains(key);
    match argv[0].as_str() {
        "/usr/bin/dpkg-query" if here => exited(0, "ii \n", ""),
        "/usr/bin/dpkg-query" => exited(
            1,
            "",
            &format!("dpkg-query: no packages found matching {name}\n"),
        ),
        "npm" if here => exited(
            0,
            &format!(r#"{{"dependencies":{{"{name}":{{"version":"1.0.0"}}}}}}"#),
            "",
        ),
        "npm" => exited(1, "{}", ""),
        "python3" if here => exited(0, &format!("Name: {name}\nVersion: 1.0\n"), ""),
        "python3" => exited(1, "", &format!("WARNING: Package(s) not found: {name}\n")),
        "cargo" => {
            let mut list = String::new();
            for c in present.iter().filter_map(|k| k.strip_prefix("cargo:")) {
                writeln!(list, "{c} v1.0.0:\n    {c}").unwrap();
            }
            exited(0, &list, "")
        }
        other => panic!("unexpected query {other}"),
    }
}

fn exited(code: i32, stdout: &str, stderr: &str) -> RunOutcome {
    RunOutcome {
        stdout: Tail::from(stdout),
        stderr: Tail::from(stderr),
        ..RunOutcome::new(RunStatus::Exec {
            reason: ExitReason::Exited,
            exit_code: Some(code),
            error: None,
            signal: None,
        })
    }
}

fn apt_done(outcome: AptOutcome) -> RunOutcome {
    RunOutcome::new(RunStatus::Apt {
        outcome,
        exit_code: Some(0),
        error: None,
    })
}

fn refused(code: &str) -> RunOutcome {
    RunOutcome::new(RunStatus::NotStarted {
        error: ExitError {
            code: code.into(),
            step: None,
            message: code.into(),
        },
    })
}

fn approval() -> Approval {
    Approval {
        change: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10"
            .parse::<ChangeId>()
            .unwrap(),
        generation: GenerationId::new(18).unwrap(),
    }
}

fn manifest(body: &str) -> PackagesToml {
    PackagesToml::parse(&format!("schema = 1\n{body}")).unwrap()
}

fn plan(old: &str, new: &str) -> PackagePlan {
    let diff = PackagesToml::diff(&manifest(old), &manifest(new));
    PackagePlan::new(&diff, approval(), Path::new(HOME), &owned_all(&diff)).unwrap()
}

/// Every apt package the diff removes, as if earlier applies installed them.
fn owned_all(diff: &PackageDiff) -> BTreeSet<String> {
    diff.remove
        .iter()
        .filter(|(m, _)| *m == PackageManager::Apt)
        .map(|(_, e)| e.name.clone())
        .collect()
}

/// A report of `plan` before any step: what `packages.present` checks
/// without an apply.
fn planned(plan: &PackagePlan) -> ApplyReport {
    ApplyReport {
        plan: Some(plan.clone()),
        ..ApplyReport::default()
    }
}

fn s(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

fn argv_of(step: &Step) -> Vec<String> {
    match step {
        Step::Exec { argv, .. } => argv.clone(),
        Step::Apt { .. } => panic!("apt has no command line"),
    }
}

fn names(list: &[Package]) -> Vec<String> {
    list.iter()
        .map(|p| format!("{:?}:{}", p.manager, p.name))
        .collect()
}

const OLD: &str = r#"
[[apt]]
name = "jq"
[[npm]]
name = "typescript"
version = "5.6.2"
global = true
[[npm]]
name = "eslint"
global = true
[[pip]]
name = "black"
[[cargo]]
name = "fd-find"
"#;

const NEW: &str = r#"
[[apt]]
name = "ripgrep"
[[apt]]
name = "curl"
[[npm]]
name = "typescript"
version = "5.6.3"
global = true
[[npm]]
name = "left-pad"
[[pip]]
name = "requests"
version = "2.32.3"
[[cargo]]
name = "ripgrep"
version = "14.1.0"
"#;

/// Each manager's command line: name and version apart wherever the
/// manager allows it, `--` before the package, user-level locations in the
/// tool account's home.
#[test]
fn command_lines_per_manager() {
    let plan = plan(OLD, NEW);
    let steps = plan.steps();
    let exec: Vec<Vec<String>> = steps
        .iter()
        .filter(|s| matches!(s, Step::Exec { .. }))
        .map(argv_of)
        .collect();
    assert_eq!(
        exec,
        [
            s(&[
                "npm",
                "install",
                "--global",
                "--prefix",
                "/workspace/.home/.npm-global",
                "--no-audit",
                "--no-fund",
                "--no-update-notifier",
                "--",
                "typescript@5.6.3",
            ]),
            s(&[
                "npm",
                "install",
                "--prefix",
                "/workspace/.home",
                "--no-audit",
                "--no-fund",
                "--no-update-notifier",
                "--",
                "left-pad",
            ]),
            s(&[
                "python3",
                "-m",
                "pip",
                "install",
                "--user",
                "--break-system-packages",
                "--no-input",
                "--disable-pip-version-check",
                "--",
                "requests==2.32.3",
            ]),
            s(&[
                "cargo",
                "install",
                "--locked",
                "--root",
                "/workspace/.home/.cargo",
                "--version",
                "14.1.0",
                "--",
                "ripgrep",
            ]),
            s(&[
                "npm",
                "uninstall",
                "--global",
                "--prefix",
                "/workspace/.home/.npm-global",
                "--no-audit",
                "--no-fund",
                "--no-update-notifier",
                "--",
                "eslint",
            ]),
            s(&[
                "python3",
                "-m",
                "pip",
                "uninstall",
                "--yes",
                "--break-system-packages",
                "--no-input",
                "--disable-pip-version-check",
                "--",
                "black",
            ]),
            s(&[
                "cargo",
                "uninstall",
                "--root",
                "/workspace/.home/.cargo",
                "--",
                "fd-find"
            ]),
        ]
    );
}

#[tokio::test]
async fn queries_per_manager_run_offline_through_the_runner() {
    let plan = plan(OLD, NEW);
    let fake = Fake::new(&[]);
    let _ = check_present(&planned(&plan), &fake).await;
    let queries: Vec<Vec<String>> = fake
        .calls()
        .into_iter()
        .map(|c| match c {
            Call::Exec(j) if j.purpose == Purpose::Query => j.argv,
            other => panic!("not a query: {other:?}"),
        })
        .collect();
    assert_eq!(
        queries,
        [
            s(&[
                "/usr/bin/dpkg-query",
                "--show",
                "--showformat=${db:Status-Abbrev}\\n",
                "--",
                "ripgrep"
            ]),
            s(&[
                "/usr/bin/dpkg-query",
                "--show",
                "--showformat=${db:Status-Abbrev}\\n",
                "--",
                "curl"
            ]),
            s(&[
                "npm",
                "ls",
                "--global",
                "--prefix",
                "/workspace/.home/.npm-global",
                "--depth=0",
                "--json",
                "--",
                "typescript",
            ]),
            s(&[
                "npm",
                "ls",
                "--prefix",
                "/workspace/.home",
                "--depth=0",
                "--json",
                "--",
                "left-pad"
            ]),
            s(&[
                "python3",
                "-m",
                "pip",
                "show",
                "--no-input",
                "--disable-pip-version-check",
                "--",
                "requests",
            ]),
            s(&[
                "cargo",
                "install",
                "--list",
                "--root",
                "/workspace/.home/.cargo"
            ]),
        ]
    );
}

/// Never a shell, never a word after the package: the package is the only
/// argument after `--`, and the program is the manager itself.
#[tokio::test]
async fn the_package_is_always_alone_after_the_double_dash() {
    let plan = plan(OLD, NEW);
    let fake = Fake::new(&[]);
    let report = apply(&plan, &fake).await;
    assert!(report.ok());
    let _ = undo(&report, &fake).await;
    let _ = check_present(&report, &fake).await;
    let mut seen = 0;
    for call in fake.calls() {
        let Call::Exec(job) = call else { continue };
        let argv = job.argv;
        assert!(
            ["npm", "python3", "cargo", "/usr/bin/dpkg-query"].contains(&argv[0].as_str()),
            "{argv:?}"
        );
        assert!(
            !argv.iter().any(|a| a == "-c" || a == "sh" || a == "bash"),
            "{argv:?}"
        );
        if argv[..3] == s(&["cargo", "install", "--list"]) {
            continue;
        }
        let dash = argv.iter().position(|a| a == "--").expect("--");
        assert_eq!(dash, argv.len() - 2, "{argv:?}");
        seen += 1;
    }
    assert!(seen > 10);
}

fn entry(name: &str, version: Option<&str>) -> PackageEntry {
    PackageEntry {
        name: name.into(),
        version: version.map(str::to_owned),
        global: false,
    }
}

fn plan_one(manager: PackageManager, e: PackageEntry) -> Result<PackagePlan, PlanError> {
    let diff = PackageDiff {
        install: vec![(manager, e)],
        ..PackageDiff::default()
    };
    PackagePlan::new(&diff, approval(), Path::new(HOME), &BTreeSet::new())
}

/// A diff need not come from a parsed manifest: the plan checks every
/// entry again, so a name or version that would become an option, a path,
/// another package or a shell word never reaches a command line.
#[test]
fn hostile_names_and_versions_never_become_command_lines() {
    use PackageManager::{Apt, Cargo, Npm, Other, Pip, Pkg};
    for (manager, name, version) in [
        (Npm, "--global", None),
        (Npm, "-rf", None),
        (Npm, "evil@1.0.0", None),
        (Npm, "user/repo", None),
        (Npm, "left-pad.tgz", None),
        (Npm, "left pad", None),
        (Npm, "left-pad", Some("npm:evil")),
        (Npm, "left-pad", Some("file:..")),
        (Npm, "left-pad", Some("..")),
        (Npm, "left-pad", Some("x.tgz")),
        (Npm, "left-pad", Some("1.0.0 && rm")),
        (Npm, "left-pad", Some("-1")),
        (Pip, "requests[socks]", None),
        (Pip, "./requests", None),
        (Pip, "requests.whl", None),
        (Pip, "pkg@https", None),
        (Pip, "requests", Some("1.0.whl")),
        (Pip, "requests", Some(">=1")),
        (Pip, "requests", Some("1;python_version")),
        (Pip, "requests", Some("--index-url")),
        (Cargo, "--root", None),
        (Cargo, "ripgrep", Some("--force")),
        (Cargo, "ripgrep", Some("-1")),
        (Cargo, "ripgrep", Some("1 --root /")),
        (Apt, "jq-", None),
        (Apt, "Jq", None),
        (Apt, "j", None),
        (Apt, "--purge", None),
        (Apt, "jq", Some("1.6")),
        (Pkg, "jq", None),
        (Other, "jq", None),
    ] {
        let error = plan_one(manager, entry(name, version)).unwrap_err();
        assert_eq!(error.code(), "manifest_invalid");
        if manager == Apt && version.is_some() {
            assert!(matches!(error, PlanError::AptVersion(_)), "{error}");
        }
        if matches!(manager, Pkg | Other) {
            assert!(matches!(error, PlanError::Unsupported { .. }), "{error}");
        }
    }
    // global is only for npm.
    let mut global = entry("requests", None);
    global.global = true;
    assert!(plan_one(Pip, global).is_err());
    // A name twice, or installed and removed at once.
    let twice = PackageDiff {
        install: vec![(Apt, entry("jq", None))],
        remove: vec![(Apt, entry("jq", None))],
        ..PackageDiff::default()
    };
    assert!(PackagePlan::validate(&twice).is_err());
    // The home must be absolute.
    let diff = PackageDiff {
        install: vec![(Npm, entry("left-pad", None))],
        ..PackageDiff::default()
    };
    assert_eq!(
        PackagePlan::new(&diff, approval(), Path::new("home"), &BTreeSet::new()).unwrap_err(),
        PlanError::Home
    );
    // Legal spellings that look odd stay one argument each.
    let plan = plan_one(Cargo, entry("ripgrep", Some("~14.1"))).unwrap();
    let argv = argv_of(&plan.steps()[0]);
    assert_eq!(
        argv[argv.len() - 4..],
        s(&["--version", "~14.1", "--", "ripgrep"])
    );
    let plan = plan_one(Npm, entry("@types/node", Some("22.1.0"))).unwrap();
    assert_eq!(
        argv_of(&plan.steps()[0]).last().unwrap(),
        "@types/node@22.1.0"
    );
}

/// The T08-2 parser now refuses the versions T08-10 found it could not
/// pass on safely.
#[test]
fn the_manifest_refuses_versions_read_as_options_or_files() {
    for body in [
        "[[cargo]]\nname = \"ripgrep\"\nversion = \"-1\"",
        "[[npm]]\nname = \"left-pad\"\nversion = \"--force\"",
        "[[pip]]\nname = \"requests\"\nversion = \"1.0.whl\"",
        "[[pip]]\nname = \"requests\"\nversion = \"1.0.TAR.GZ\"",
    ] {
        let error = PackagesToml::parse(&format!("schema = 1\n{body}")).unwrap_err();
        assert!(error.to_string().contains("version"), "{body}: {error}");
    }
    // The diff says which installs only change a declared version.
    let diff = PackagesToml::diff(&manifest(OLD), &manifest(NEW));
    assert_eq!(diff.replaced.len(), 1);
    assert_eq!(diff.replaced[0].1.version.as_deref(), Some("5.6.2"));
}

#[tokio::test]
async fn steps_run_in_the_documented_order() {
    let plan = plan(OLD, NEW);
    let fake = Fake::new(&[]);
    let report = apply(&plan, &fake).await;
    assert!(report.ok(), "{report:?}");
    let calls = fake.calls();
    // Every probe comes before any change, in install order.
    assert!(
        calls[..6]
            .iter()
            .all(|c| matches!(c, Call::Exec(j) if j.purpose == Purpose::Query))
    );
    let approved = AptDiff {
        install: s(&["ripgrep", "curl"]),
        remove: s(&["jq"]),
        change: "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".into(),
        generation: 18,
        purpose: AptPurpose::Apply,
    };
    let apt = |operation, packages: &[&str]| {
        Call::Apt(AptJob {
            operation,
            packages: s(packages),
            approved: approved.clone(),
        })
    };
    let exec = |purpose, i: usize| {
        Call::Exec(ExecJob {
            argv: argv_of(&plan.steps()[i]),
            purpose,
        })
    };
    assert_eq!(
        fake.changes(),
        [
            apt(AptOperation::Update, &[]),
            apt(AptOperation::Install, &["ripgrep", "curl"]),
            exec(Purpose::Install, 2), // npm typescript
            exec(Purpose::Install, 3), // npm left-pad
            exec(Purpose::Install, 4), // pip requests
            exec(Purpose::Install, 5), // cargo ripgrep
            exec(Purpose::Remove, 6),  // npm eslint
            exec(Purpose::Remove, 7),  // pip black
            exec(Purpose::Remove, 8),  // cargo fd-find
            apt(AptOperation::Remove, &["jq"]),
        ]
    );
    assert_eq!(report.ran.len(), 10);
    assert_eq!(report.not_run, Vec::<Step>::new());

    // Removing apt packages alone needs no update; a hand-built diff in
    // another order still runs system installs first and removals last.
    let plan = self::plan("[[apt]]\nname = \"jq\"", "");
    assert_eq!(
        plan.steps(),
        [Step::Apt {
            operation: AptOperation::Remove,
            packages: s(&["jq"])
        }]
    );
    let diff = PackageDiff {
        install: vec![
            (PackageManager::Cargo, entry("fd-find", None)),
            (PackageManager::Apt, entry("jq", None)),
        ],
        remove: vec![
            (PackageManager::Apt, entry("curl", None)),
            (PackageManager::Pip, entry("black", None)),
        ],
        ..PackageDiff::default()
    };
    let plan = PackagePlan::new(&diff, approval(), Path::new(HOME), &owned_all(&diff)).unwrap();
    assert_eq!(names(plan.installs()), ["Apt:jq", "Cargo:fd-find"]);
    assert_eq!(names(plan.removes()), ["Pip:black", "Apt:curl"]);
}

#[tokio::test]
async fn the_first_failure_stops_the_apply_and_the_report_says_what_ran() {
    let plan = plan(OLD, NEW);
    let fake = Fake::failing(&[], |call| match call {
        Call::Exec(j) if j.purpose == Purpose::Install && j.argv[0] == "python3" => {
            Some(exited(1, "", "ERROR: No matching distribution\n"))
        }
        _ => None,
    });
    let report = apply(&plan, &fake).await;
    let failure = report.failure.clone().unwrap();
    assert_eq!(failure.reason, FailureReason::Failed);
    assert_eq!(report.ran.len(), 5, "update, apt install, two npm, pip");
    assert_eq!(report.succeeded().len(), 4);
    let failed = report.failed().unwrap();
    assert!(matches!(&failed.step, Step::Exec { package, .. } if package.name == "requests"));
    assert_eq!(
        failed.outcome.stderr.text,
        "ERROR: No matching distribution\n"
    );
    // Nothing after the failure ran, and it is all listed.
    assert_eq!(report.not_run.len(), 5);
    assert_eq!(report.not_run, plan.steps()[5..]);
    let last = fake.changes().last().cloned().unwrap();
    assert!(matches!(last, Call::Exec(j) if j.argv[0] == "python3"));
    assert_eq!(fake.changes().len(), 5);
    // Only what succeeded is new.
    assert_eq!(
        names(&report.new),
        ["Apt:ripgrep", "Apt:curl", "Npm:left-pad"]
    );
}

/// Every way an apt run ends maps to its own failure, the run is never
/// repeated, and nothing runs after it.
#[tokio::test]
async fn apt_outcomes_map_to_their_own_failures_and_are_never_retried() {
    let storage = RunOutcome::new(RunStatus::Apt {
        outcome: AptOutcome::Succeeded,
        exit_code: Some(0),
        error: Some(ExitError {
            code: "storage_unavailable".into(),
            step: Some("audit".into()),
            message: "disk full".into(),
        }),
    });
    for (outcome, reason) in [
        (apt_done(AptOutcome::Failed), FailureReason::Failed),
        (
            apt_done(AptOutcome::Refused),
            FailureReason::PreflightRefused,
        ),
        (apt_done(AptOutcome::Integrity), FailureReason::Integrity),
        (
            apt_done(AptOutcome::IntegrityUnknown),
            FailureReason::IntegrityUnknown,
        ),
        (apt_done(AptOutcome::Killed), FailureReason::Killed),
        (
            refused("package_manager_unavailable"),
            FailureReason::ChannelUnavailable,
        ),
        (
            refused("posture_violation"),
            FailureReason::ChannelUnavailable,
        ),
        (refused("budget_exhausted"), FailureReason::Rejected),
        (RunOutcome::new(RunStatus::Lost), FailureReason::Lost),
        (storage, FailureReason::Failed),
    ] {
        let plan = plan("", "[[apt]]\nname = \"jq\"\n[[npm]]\nname = \"left-pad\"");
        let answer = outcome.clone();
        let fake = Fake::failing(&[], move |call| match call {
            Call::Apt(j) if j.operation == AptOperation::Install => Some(answer.clone()),
            _ => None,
        });
        // Withdrawn: a channel that turns the run away fails it (with the
        // channel merely closed it would be deferred, below).
        let report = apply_recorded(&plan, &fake, AptChannel::Withdrawn, |_| Ok(())).await;
        assert_eq!(
            report.failure.as_ref().unwrap().reason,
            reason,
            "{outcome:?}"
        );
        let installs = fake
            .calls()
            .iter()
            .filter(|c| matches!(c, Call::Apt(j) if j.operation == AptOperation::Install))
            .count();
        assert_eq!(installs, 1, "{reason:?} was retried");
        assert_eq!(
            fake.changes().len(),
            2,
            "{reason:?}: update and install only"
        );
        assert_eq!(report.new, Vec::<Package>::new());
        // The undo leaves the half-run batch to the operator.
        let undone = undo(&report, &fake).await;
        assert_eq!(
            fake.changes().len(),
            2,
            "{reason:?}: the undo ran something"
        );
        assert_eq!(names(&undone.uncertain), ["Apt:jq"]);
    }
    // A withdrawn channel that is gone at `update` never reaches `install`.
    let plan = plan("", "[[apt]]\nname = \"jq\"");
    let fake = Fake::failing(&[], |call| {
        matches!(call, Call::Apt(_)).then(|| refused("package_manager_unavailable"))
    });
    let report = apply_recorded(&plan, &fake, AptChannel::Withdrawn, |_| Ok(())).await;
    assert_eq!(
        report.failure.unwrap().reason,
        FailureReason::ChannelUnavailable
    );
    assert_eq!(fake.changes().len(), 1);
}

#[test]
fn execution_endings_map_to_failures() {
    let exec = |reason, code| RunStatus::Exec {
        reason,
        exit_code: code,
        error: None,
        signal: None,
    };
    assert!(classify(&exec(ExitReason::Exited, Some(0))).is_ok());
    for (status, reason) in [
        (exec(ExitReason::Exited, Some(1)), FailureReason::Failed),
        (exec(ExitReason::Exited, None), FailureReason::Failed),
        (exec(ExitReason::Signaled, None), FailureReason::Failed),
        (exec(ExitReason::SpawnFailed, None), FailureReason::Failed),
        (exec(ExitReason::Timeout, None), FailureReason::Timeout),
        (exec(ExitReason::CpuLimit, None), FailureReason::Timeout),
        (exec(ExitReason::Oom, None), FailureReason::OutOfMemory),
        (exec(ExitReason::Killed, None), FailureReason::Killed),
        (exec(ExitReason::Stopped, None), FailureReason::Killed),
        (
            exec(ExitReason::PostureChanged, None),
            FailureReason::Killed,
        ),
        (
            exec(ExitReason::ClientDisconnected, None),
            FailureReason::Killed,
        ),
        (exec(ExitReason::HelperLost, None), FailureReason::Lost),
        (exec(ExitReason::Orphaned, None), FailureReason::Lost),
        (
            RunStatus::Exec {
                reason: ExitReason::Exited,
                exit_code: Some(0),
                error: Some(ExitError {
                    code: "storage_unavailable".into(),
                    step: None,
                    message: String::new(),
                }),
                signal: None,
            },
            FailureReason::Failed,
        ),
    ] {
        assert_eq!(classify(&status).unwrap_err().reason, reason, "{status:?}");
    }
}

/// The scenario of the undo tests: curl (apt) and ripgrep (cargo) were
/// already installed though not declared, and typescript only changes its
/// declared version.
const PRESENT: &[&str] = &["apt:curl", "cargo:ripgrep", "npm-g:typescript", "apt:jq"];

#[tokio::test]
async fn undo_removes_only_new_installs_in_reverse_order() {
    let plan = plan(OLD, NEW);
    let fake = Fake::new(PRESENT);
    let report = apply(&plan, &fake).await;
    assert!(report.ok());
    let found: Vec<(String, Presence)> = report
        .found
        .iter()
        .map(|f| (f.package.name.clone(), f.presence))
        .collect();
    assert_eq!(
        found,
        [
            ("ripgrep".into(), Presence::Absent),
            ("curl".into(), Presence::Present),
            ("typescript".into(), Presence::Present),
            ("left-pad".into(), Presence::Absent),
            ("requests".into(), Presence::Absent),
            ("ripgrep".into(), Presence::Present),
        ]
    );
    // Never a package that was there before, or declared before.
    assert_eq!(
        names(&report.new),
        ["Apt:ripgrep", "Npm:left-pad", "Pip:requests"]
    );

    let before = fake.calls().len();
    let undone = undo(&report, &fake).await;
    assert!(undone.complete());
    assert_eq!(
        names(&undone.removed),
        ["Pip:requests", "Npm:left-pad", "Apt:ripgrep"]
    );
    let calls = fake.calls()[before..].to_vec();
    assert_eq!(calls.len(), 3);
    assert!(
        matches!(&calls[0], Call::Exec(j) if j.purpose == Purpose::Remove && j.argv.last().unwrap() == "requests")
    );
    assert!(
        matches!(&calls[1], Call::Exec(j) if j.purpose == Purpose::Remove && j.argv.last().unwrap() == "left-pad")
    );
    // apt: one run per package, carrying the change as approved, marked as
    // an undo (#225 NOTE: it was audited as an approved removal).
    let Call::Apt(job) = &calls[2] else {
        panic!("apt remove")
    };
    assert_eq!(job.operation, AptOperation::Remove);
    assert_eq!(job.packages, s(&["ripgrep"]));
    assert_eq!(job.approved.purpose, AptPurpose::Undo);
    assert_eq!(job.approved.install, s(&["ripgrep", "curl"]));
    assert_eq!(job.approved.remove, s(&["jq"]));
    assert_eq!(
        (job.approved.change.as_str(), job.approved.generation),
        ("3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10", 18)
    );
    for kept in ["apt:curl", "cargo:ripgrep", "npm-g:typescript"] {
        assert!(fake.has(kept), "{kept} was uninstalled");
    }
    assert_eq!(
        names(&undone.kept),
        ["Apt:curl", "Npm:typescript", "Cargo:ripgrep"]
    );
    // The removals stay removed, and say so.
    assert_eq!(
        names(&undone.not_restored),
        ["Npm:eslint", "Pip:black", "Cargo:fd-find", "Apt:jq"]
    );
    assert_eq!(undone.uncertain, Vec::<Package>::new());
}

#[tokio::test]
async fn undo_goes_on_past_failures_and_reports_each() {
    let plan = plan(OLD, NEW);
    let fake = Fake::failing(PRESENT, |call| match call {
        Call::Exec(j) if j.purpose == Purpose::Remove && j.argv.last().unwrap() == "requests" => {
            Some(exited(2, "", "Permission denied\n"))
        }
        Call::Apt(j) if j.approved.purpose == AptPurpose::Undo => {
            Some(apt_done(AptOutcome::IntegrityUnknown))
        }
        _ => None,
    });
    let report = apply(&plan, &fake).await;
    assert!(report.ok());
    let before = fake.calls().len();
    let undone = undo(&report, &fake).await;
    assert!(!undone.complete());
    assert_eq!(names(&undone.removed), ["Npm:left-pad"]);
    let failed: Vec<(String, FailureReason)> = undone
        .failed
        .iter()
        .map(|f| (f.package.name.clone(), f.failure.reason))
        .collect();
    assert_eq!(
        failed,
        [
            ("requests".into(), FailureReason::Failed),
            ("ripgrep".into(), FailureReason::IntegrityUnknown),
        ]
    );
    assert_eq!(undone.failed[0].outcome.stderr.text, "Permission denied\n");
    // Each uninstall ran once: no retries.
    assert_eq!(fake.calls().len() - before, 3);
}

/// Whatever a report claims, an undo only removes a package of the plan's
/// install list that the apply found absent, installed and did not declare
/// before.
#[tokio::test]
async fn undo_never_removes_what_the_diff_did_not_newly_install() {
    let plan = plan(OLD, NEW);
    let fake = Fake::new(PRESENT);
    let honest = apply(&plan, &fake).await;
    let pkg = |manager, name: &str| Package {
        manager,
        name: name.into(),
        version: None,
        global: false,
    };
    let mut forged = honest.clone();
    forged.new = vec![
        pkg(PackageManager::Apt, "openssh-server"), // not in the diff
        pkg(PackageManager::Apt, "jq"),             // removed, not installed
        pkg(PackageManager::Apt, "curl"),           // present before
        pkg(PackageManager::Cargo, "ripgrep"),      // present before
        Package {
            global: true,
            ..pkg(PackageManager::Npm, "typescript")
        }, // declared before
    ];
    // The report's probes (`found`) say what was there before, and the undo
    // goes by them and by the install steps that ran, not by `new`.
    for f in &mut forged.found {
        if f.package.name == "curl" || f.package.manager == PackageManager::Cargo {
            f.presence = Presence::Present;
        }
    }
    forged.found.push(Found {
        package: Package {
            global: true,
            ..pkg(PackageManager::Npm, "typescript")
        },
        presence: Presence::Absent,
        why: None,
    });
    let before = fake.calls().len();
    let undone = undo(&forged, &fake).await;
    assert_eq!(fake.calls().len(), before, "{:?}", undone.removed);

    // A package the report calls new but whose install never ran.
    let failed = ApplyReport {
        plan: honest.plan.clone(),
        found: honest.found.clone(),
        new: vec![pkg(PackageManager::Pip, "requests")],
        ..ApplyReport::default()
    };
    let _ = undo(&failed, &fake).await;
    assert_eq!(fake.calls().len(), before);
}

#[tokio::test]
async fn an_undo_after_a_failed_apply_removes_what_went_in_before_it() {
    let plan = plan(OLD, NEW);
    let fake = Fake::failing(PRESENT, |call| match call {
        Call::Exec(j) if j.purpose == Purpose::Install && j.argv[0] == "cargo" => {
            Some(RunOutcome::new(RunStatus::Exec {
                reason: ExitReason::Timeout,
                exit_code: None,
                error: None,
                signal: None,
            }))
        }
        _ => None,
    });
    let report = apply(&plan, &fake).await;
    assert_eq!(
        report.failure.as_ref().unwrap().reason,
        FailureReason::Timeout
    );
    let undone = undo(&report, &fake).await;
    assert_eq!(
        names(&undone.removed),
        ["Pip:requests", "Npm:left-pad", "Apt:ripgrep"]
    );
    assert_eq!(names(&undone.uncertain), ["Cargo:ripgrep"]);
    assert!(undone.not_restored.is_empty(), "no removal ran");
    assert!(fake.has("apt:jq"));
}

#[tokio::test]
async fn packages_present_queries_every_install() {
    let plan = plan(OLD, NEW);
    let fake = Fake::new(&[]);
    let before = check_present(&planned(&plan), &fake).await;
    assert!(!before.ok());
    assert_eq!(before.missing.len(), 6);
    assert!(
        before
            .missing
            .iter()
            .all(|f| f.presence == Presence::Absent)
    );
    let report = apply(&plan, &fake).await;
    assert!(report.ok());
    let n = fake.calls().len();
    let after = check_present(&report, &fake).await;
    assert!(after.ok(), "{after:?}");
    // Queries only: offline, read-only, through the runner.
    assert!(
        fake.calls()[n..]
            .iter()
            .all(|c| matches!(c, Call::Exec(j) if j.purpose == Purpose::Query))
    );
    assert_eq!(fake.calls().len() - n, 6);

    // A query that cannot run or cannot be read fails the check.
    let fake = Fake::failing(&["apt:jq"], |call| match call {
        Call::Exec(j) if j.argv[0] == "python3" => {
            Some(exited(1, "", "/usr/bin/python3: No module named pip\n"))
        }
        _ => None,
    });
    let plan = self::plan("", "[[apt]]\nname = \"jq\"\n[[pip]]\nname = \"requests\"");
    let check = check_present(&planned(&plan), &fake).await;
    assert_eq!(check.missing.len(), 1);
    assert_eq!(check.missing[0].package.name, "requests");
    assert_eq!(check.missing[0].presence, Presence::Unknown);
    // Release item 57: the check says why it could not tell.
    assert_eq!(
        check.missing[0].why.as_deref(),
        Some("exited, exit 1; stderr: /usr/bin/python3: No module named pip")
    );
    // An absent package needs no why.
    assert!(before.missing.iter().all(|f| f.why.is_none()));
}

/// An unreadable answer before the apply counts as present: the undo
/// leaves that package alone. The query ran (dpkg `iF `: half configured);
/// one that could not run fails the apply instead (release item 57, part 3:
/// this test used a refused query, which was the bug).
#[tokio::test]
async fn an_unknown_answer_before_the_apply_keeps_the_package() {
    let plan = plan("", "[[apt]]\nname = \"jq\"");
    let fake = Fake::failing(&[], |call| match call {
        Call::Exec(j) if j.purpose == Purpose::Query => Some(exited(0, "iF \n", "")),
        _ => None,
    });
    let report = apply(&plan, &fake).await;
    assert!(report.ok());
    assert_eq!(report.found[0].presence, Presence::Unknown);
    assert_eq!(report.new, Vec::<Package>::new());
    let n = fake.calls().len();
    let undone = undo(&report, &fake).await;
    assert_eq!(fake.calls().len(), n);
    assert_eq!(names(&undone.kept), ["Apt:jq"]);
}

#[tokio::test]
async fn an_empty_diff_does_nothing() {
    let plan = plan(OLD, OLD);
    assert!(plan.is_empty());
    assert_eq!(plan.steps(), Vec::<Step>::new());
    let fake = Fake::new(&[]);
    let report = apply(&plan, &fake).await;
    assert_eq!(report, planned(&plan));
    assert!(report.ok());
    let undone = undo(&report, &fake).await;
    assert_eq!(undone, UndoReport::default());
    assert!(check_present(&report, &fake).await.ok());
    assert_eq!(fake.calls(), Vec::<Call>::new());
    // A respelled pip name is no change either.
    let plan = self::plan(
        "[[pip]]\nname = \"Requests\"",
        "[[pip]]\nname = \"requests\"",
    );
    assert!(plan.is_empty());
}

#[test]
fn reports_serialize_for_the_audit_record() {
    let step = Step::Apt {
        operation: AptOperation::Install,
        packages: s(&["jq"]),
    };
    let value = serde_json::to_value(&step).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"kind": "apt", "operation": "install", "packages": ["jq"]})
    );
    let report = ApplyReport {
        failure: Some(classify(&RunStatus::Lost).unwrap_err()),
        ..ApplyReport::default()
    };
    let text = serde_json::to_string(&report).unwrap();
    assert!(text.contains("\"reason\":\"lost\""), "{text}");
    let back: ApplyReport = serde_json::from_str(&text).unwrap();
    assert_eq!(back, report);
}

// ---------------------------------------------------------------------------
// #225 review
// ---------------------------------------------------------------------------

/// Blocker: an apt package Andromeda did not install is never removed, so a
/// change that once declared a package of the image (nftables) and drops it
/// cannot take it, and its reverse dependencies, off the system. Re-review:
/// the change still goes through (only the line goes), so the line can
/// always be dropped, by a change or a rollback.
#[tokio::test]
async fn an_apt_package_andromeda_did_not_install_is_left_installed() {
    let diff = PackagesToml::diff(
        &manifest("[[apt]]\nname = \"nftables\"\n[[apt]]\nname = \"jq\""),
        &manifest(""),
    );
    let owned: BTreeSet<String> = ["jq".to_owned()].into();
    let plan = PackagePlan::new(&diff, approval(), Path::new(HOME), &owned).unwrap();
    assert_eq!(names(plan.left_installed()), ["Apt:nftables"]);
    assert_eq!(names(plan.removes()), ["Apt:jq"]);
    let fake = Fake::new(&["apt:nftables", "apt:jq"]);
    let report = apply(&plan, &fake).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(names(report.left_installed()), ["Apt:nftables"]);
    assert!(fake.has("apt:nftables"));
    assert!(!fake.has("apt:jq"));
    assert!(
        fake.calls()
            .iter()
            .all(|c| !matches!(c, Call::Apt(j) if j.packages.iter().any(|p| p == "nftables")))
    );
    // Owned, it goes like any other.
    let all: BTreeSet<String> = ["jq".to_owned(), "nftables".to_owned()].into();
    let plan = PackagePlan::new(&diff, approval(), Path::new(HOME), &all).unwrap();
    assert_eq!(plan.left_installed(), []);
    assert_eq!(names(plan.removes()), ["Apt:nftables", "Apt:jq"]);
    // User-level removals are the tool account's own and need no owner.
    let npm = PackagesToml::diff(&manifest("[[npm]]\nname = \"left-pad\""), &manifest(""));
    assert!(PackagePlan::new(&npm, approval(), Path::new(HOME), &BTreeSet::new()).is_ok());
}

/// What the caller keeps with each generation: what applies installed,
/// without what they removed.
#[tokio::test]
async fn the_owned_set_follows_what_applies_install_and_remove() {
    let install = plan("", "[[apt]]\nname = \"jq\"\n[[apt]]\nname = \"curl\"");
    let fake = Fake::new(&["apt:curl"]);
    let report = apply(&install, &fake).await;
    let owned = owned_after(&BTreeSet::from(["old".to_owned()]), &report);
    // curl was there before: not Andromeda's.
    assert_eq!(owned, BTreeSet::from(["jq".to_owned(), "old".to_owned()]));
    let diff = PackagesToml::diff(&manifest("[[apt]]\nname = \"jq\""), &manifest(""));
    let remove = PackagePlan::new(&diff, approval(), Path::new(HOME), &owned).unwrap();
    let report = apply(&remove, &fake).await;
    assert!(report.ok());
    assert_eq!(
        owned_after(&owned, &report),
        BTreeSet::from(["old".to_owned()])
    );
}

const MIXED_OLD: &str = "[[apt]]\nname = \"curl\"\n[[npm]]\nname = \"chalk\"";
const MIXED_NEW: &str = "[[apt]]\nname = \"jq\"\n[[npm]]\nname = \"left-pad\"";

fn apt_steps(report: &ApplyReport) -> Vec<AptOperation> {
    report
        .deferred
        .iter()
        .map(|s| match s {
            Step::Apt { operation, .. } => *operation,
            Step::Exec { .. } => panic!("a deferred step that is not apt"),
        })
        .collect()
}

/// The V11 decision: with the channel closed, the apt steps wait for the
/// next start and the rest of the change goes in; a channel that turns a
/// run away as closed (off, unavailable, the personal posture under
/// `auto`) does the same; a withdrawn one fails.
#[tokio::test]
async fn a_closed_channel_defers_apt_to_the_next_start() {
    let plan = plan(MIXED_OLD, MIXED_NEW);
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let report = apply_recorded(&plan, &fake, AptChannel::Closed, |_| Ok(())).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(
        apt_steps(&report),
        [
            AptOperation::Update,
            AptOperation::Install,
            AptOperation::Remove
        ]
    );
    assert!(
        fake.changes().iter().all(|c| matches!(c, Call::Exec(_))),
        "no apt run"
    );
    assert!(fake.has("npm:left-pad") && !fake.has("npm:chalk"));
    assert!(report.new.iter().all(|p| p.manager != PackageManager::Apt));

    for code in ["package_manager_unavailable", "posture_violation"] {
        let fake = Fake::failing(&["apt:curl", "npm:chalk"], move |call| match call {
            Call::Apt(_) => Some(refused(code)),
            Call::Exec(_) => None,
        });
        let report = apply_recorded(&plan, &fake, AptChannel::Available, |_| Ok(())).await;
        assert!(report.ok(), "{code}: {report:?}");
        assert_eq!(
            apt_steps(&report),
            [
                AptOperation::Update,
                AptOperation::Install,
                AptOperation::Remove
            ],
            "{code}"
        );
        // Only the first apt run was tried; the rest waited without one.
        let apt_runs = fake
            .changes()
            .iter()
            .filter(|c| matches!(c, Call::Apt(_)))
            .count();
        assert_eq!(apt_runs, 1, "{code}");
        assert!(fake.has("npm:left-pad"), "{code}");
    }

    let fake = Fake::failing(&["apt:curl"], |call| match call {
        Call::Apt(_) => Some(refused("package_manager_unavailable")),
        Call::Exec(_) => None,
    });
    let report = apply_recorded(&plan, &fake, AptChannel::Withdrawn, |_| Ok(())).await;
    assert_eq!(
        report.failure.unwrap().reason,
        FailureReason::ChannelUnavailable
    );
    assert_eq!(report.deferred, Vec::<Step>::new());
}

/// Crash safety: the recorder sees the plan and the probes before the
/// first step, then each step before it runs (as `running`) and after it
/// ends (#225 re-review: a crash during a step left no trace of it); one
/// that fails stops the apply there.
#[tokio::test]
async fn the_recorder_sees_every_step_and_a_failing_one_stops_the_apply() {
    let plan = plan(MIXED_OLD, MIXED_NEW);
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let mut seen: Vec<(usize, usize, Option<Step>)> = Vec::new();
    let report = apply_recorded(&plan, &fake, AptChannel::Available, |r| {
        assert_eq!(r.plan.as_ref(), Some(&plan));
        seen.push((r.found.len(), r.ran.len(), r.running.clone()));
        Ok(())
    })
    .await;
    assert!(report.ok());
    assert_eq!(report.running, None);
    let steps = plan.steps();
    // Once before any step (the probes in), then twice per step.
    assert_eq!(seen.len(), 2 * steps.len() + 1);
    assert_eq!(seen[0], (plan.installs().len(), 0, None));
    for (i, step) in steps.iter().enumerate() {
        assert_eq!(seen[2 * i + 1].1, i);
        assert_eq!(seen[2 * i + 1].2.as_ref(), Some(step), "before step {i}");
        assert_eq!((seen[2 * i + 2].1, &seen[2 * i + 2].2), (i + 1, &None));
    }
    let steps = steps.len();

    // The record after the first step fails: nothing more runs.
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let mut calls = 0;
    let report = apply_recorded(&plan, &fake, AptChannel::Available, |_| {
        calls += 1;
        if calls == 3 {
            Err("disk full".into())
        } else {
            Ok(())
        }
    })
    .await;
    assert!(!report.ok());
    assert_eq!(report.not_recorded.as_deref(), Some("disk full"));
    assert_eq!(report.ran.len(), 1, "stopped after the first step");
    assert_eq!(report.not_run.len(), steps - 1);

    // The record before the second step fails: it does not run.
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let mut calls = 0;
    let report = apply_recorded(&plan, &fake, AptChannel::Available, |_| {
        calls += 1;
        if calls == 4 {
            Err("disk full".into())
        } else {
            Ok(())
        }
    })
    .await;
    assert_eq!(report.ran.len(), 1);
    assert_eq!(report.not_run.len(), steps - 1);
    assert_eq!(report.not_run[0], plan.steps()[1]);
    assert_eq!(report.running, None);
    let changes = fake.changes().len();
    assert_eq!(changes, 1, "only the first step ran");

    // Not even the probes recorded: nothing runs.
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let report = apply_recorded(&plan, &fake, AptChannel::Available, |_| {
        Err("no journal".into())
    })
    .await;
    assert_eq!(report.ran.len(), 0);
    assert_eq!(fake.changes().len(), 0);
}

/// A runner in another home than the plan's: nothing runs.
#[tokio::test]
async fn a_plan_for_another_home_runs_nothing() {
    struct Elsewhere(Fake);
    impl PackageRunner for Elsewhere {
        fn apt(&self, job: &AptJob) -> impl Future<Output = RunOutcome> + Send {
            self.0.apt(job)
        }
        fn exec(&self, job: &ExecJob) -> impl Future<Output = RunOutcome> + Send {
            self.0.exec(job)
        }
        fn home(&self) -> Option<&Path> {
            Some(Path::new("/home/other"))
        }
    }
    let plan = plan(MIXED_OLD, MIXED_NEW);
    let runner = Elsewhere(Fake::new(&[]));
    let report = apply(&plan, &runner).await;
    assert_eq!(report.failure.unwrap().reason, FailureReason::HomeMismatch);
    assert_eq!(runner.0.calls().len(), 0);
}

/// `cargo uninstall` of a crate that is gone exits 101: an undo that runs
/// twice is not a failure the second time.
#[tokio::test]
async fn a_second_undo_of_a_cargo_crate_is_no_failure() {
    let plan = plan("", "[[cargo]]\nname = \"ripgrep\"");
    let fake = Fake::new(&[]);
    let report = apply(&plan, &fake).await;
    assert!(undo(&report, &fake).await.complete());
    // What cargo 1.100 says for a crate it has no record of (#225
    // re-review), and for one whose binaries are gone.
    for message in [
        "error: package ID specification `ripgrep` did not match any packages\n",
        "error: package `ripgrep` is not installed\n",
    ] {
        let gone = Fake::failing(&[], move |call| match call {
            Call::Exec(j) if j.purpose == Purpose::Remove => Some(exited(101, "", message)),
            _ => None,
        });
        let again = undo(&report, &gone).await;
        assert!(again.complete(), "{message}: {again:?}");
    }
    // Another failure of cargo still fails.
    let broken = Fake::failing(&[], |call| match call {
        Call::Exec(j) if j.purpose == Purpose::Remove => {
            Some(exited(101, "", "error: permission denied\n"))
        }
        _ => None,
    });
    assert!(!undo(&report, &broken).await.complete());
}

/// The report T08-8 journals and reads back: its exact JSON, strict.
#[tokio::test]
async fn the_report_reads_back_as_written_and_strictly() {
    let plan = plan(MIXED_OLD, MIXED_NEW);
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let report = apply_recorded(&plan, &fake, AptChannel::Closed, |_| Ok(())).await;
    let text = serde_json::to_string_pretty(&report).unwrap();
    let golden =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/package_apply_report.json");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&golden, format!("{text}\n")).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&golden).unwrap(),
        format!("{text}\n")
    );
    let back: ApplyReport = serde_json::from_str(&text).unwrap();
    assert_eq!(back, report);
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["surprise"] = serde_json::json!(1);
    assert!(serde_json::from_value::<ApplyReport>(value.clone()).is_err());
    value.as_object_mut().unwrap().remove("surprise");
    let mut plan_extra = value.clone();
    plan_extra["plan"]["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<ApplyReport>(plan_extra).is_err());
    value["found"][0]["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<ApplyReport>(value).is_err());
}

// ---------------------------------------------------------------------------
// #225 re-review
// ---------------------------------------------------------------------------

/// `packages.present` after an apply that deferred its apt installs does
/// not ask for them: they go in at the next start, and the change must not
/// fail its check and be rolled back before then.
#[tokio::test]
async fn packages_present_leaves_out_what_was_deferred() {
    let plan = plan(MIXED_OLD, MIXED_NEW);
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let report = apply_recorded(&plan, &fake, AptChannel::Closed, |_| Ok(())).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(
        apt_steps(&report),
        [
            AptOperation::Update,
            AptOperation::Install,
            AptOperation::Remove
        ]
    );
    let n = fake.calls().len();
    let check = check_present(&report, &fake).await;
    assert!(check.ok(), "{check:?}");
    let queried: Vec<String> = fake.calls()[n..]
        .iter()
        .map(|c| match c {
            Call::Exec(j) => key_of(&j.argv),
            Call::Apt(_) => panic!("an apt run in a check"),
        })
        .collect();
    assert_eq!(queried, ["npm:left-pad"]);
    // Applied with the channel open, jq is checked like the rest.
    let fake = Fake::new(&["apt:curl", "npm:chalk"]);
    let report = apply(&plan, &fake).await;
    let n = fake.calls().len();
    assert!(check_present(&report, &fake).await.ok());
    assert_eq!(fake.calls().len() - n, 2);
}

/// A crash during a step leaves it in the journal as `running`: the undo
/// of that journal removes what the steps before it installed and reports
/// the running step's packages as uncertain, without touching them.
#[tokio::test]
async fn an_undo_after_a_crash_names_the_step_that_was_running() {
    let plan = plan(
        "",
        "[[apt]]\nname = \"jq\"\n[[npm]]\nname = \"left-pad\"\n[[pip]]\nname = \"requests\"",
    );
    let fake = Fake::new(&[]);
    let mut journal: Vec<ApplyReport> = Vec::new();
    let report = apply_recorded(&plan, &fake, AptChannel::Available, |r| {
        journal.push(r.clone());
        Ok(())
    })
    .await;
    assert!(report.ok());
    // The last record before the pip install ended: the crash point.
    let crashed = journal
        .iter()
        .rfind(|r| {
            matches!(&r.running, Some(Step::Exec { package, .. }) if package.name == "requests")
        })
        .unwrap()
        .clone();
    let text = serde_json::to_string(&crashed).unwrap();
    let crashed: ApplyReport = serde_json::from_str(&text).unwrap();
    let after = Fake::new(&["apt:jq", "npm:left-pad", "pip:requests"]);
    let undone = undo(&crashed, &after).await;
    assert_eq!(names(&undone.removed), ["Npm:left-pad", "Apt:jq"]);
    assert_eq!(names(&undone.uncertain), ["Pip:requests"]);
    assert!(after.has("pip:requests"), "the running step is not touched");
    assert!(undone.complete());
}

/// A runner that knows the channel is withdrawn says so: the apply fails
/// at its first apt step instead of deferring it (#225 re-review NOTE).
#[tokio::test]
async fn a_withdrawn_channel_from_the_runner_fails_the_apply() {
    let plan = plan(MIXED_OLD, MIXED_NEW);
    let fake = Fake::failing(&["apt:curl", "npm:chalk"], |call| match call {
        Call::Apt(_) => Some(refused("package_channel_withdrawn")),
        Call::Exec(_) => None,
    });
    let report = apply_recorded(&plan, &fake, AptChannel::Available, |_| Ok(())).await;
    assert_eq!(
        report.failure.unwrap().reason,
        FailureReason::ChannelUnavailable
    );
    assert_eq!(report.deferred, Vec::<Step>::new());
    assert!(!fake.has("npm:left-pad"), "nothing after the failure ran");
}

/// A failed run's executor error, as a query that could not run reports it.
fn exit_error(code: &str) -> ExitError {
    ExitError {
        code: code.into(),
        step: None,
        message: code.into(),
    }
}

/// Release item 57, part 3: a query before the apply that could not run
/// fails the apply before any step (`query_not_run`, with the query's
/// error): not started, failed to start (`spawn_failed`, exit 125, an
/// error), killed, and lost. Probing stops at it, `found` ends with it as
/// `unknown`, the recorder is not called, and nothing is installed (counted
/// as present, the package would have been installed and left by the undo).
#[tokio::test]
async fn a_query_that_could_not_run_fails_the_apply_before_any_step() {
    let cases: Vec<(&str, RunOutcome, Option<ExitError>)> = vec![
        (
            "not started",
            refused("helper_unavailable"),
            Some(exit_error("helper_unavailable")),
        ),
        (
            "failed to start",
            RunOutcome::new(RunStatus::Exec {
                reason: ExitReason::SpawnFailed,
                exit_code: Some(125),
                error: Some(exit_error("spawn_failed")),
                signal: None,
            }),
            Some(exit_error("spawn_failed")),
        ),
        // No executor error: one is made up, so the failure says why
        // (#495 review).
        (
            "killed",
            RunOutcome::new(RunStatus::Exec {
                reason: ExitReason::Killed,
                exit_code: None,
                error: None,
                signal: None,
            }),
            Some(made_up(
                "query_killed",
                "the query ended without an answer (killed)",
            )),
        ),
        // Ended by a signal: the made-up error names it, as `why` does
        // (#493; #495 re-review).
        (
            "signaled",
            RunOutcome::new(RunStatus::Exec {
                reason: ExitReason::Signaled,
                exit_code: None,
                error: None,
                signal: Some("SIGKILL".into()),
            }),
            Some(made_up(
                "query_signaled",
                "the query ended without an answer (signaled, signal SIGKILL)",
            )),
        ),
        (
            "timed out",
            RunOutcome::new(RunStatus::Exec {
                reason: ExitReason::Timeout,
                exit_code: None,
                error: None,
                signal: None,
            }),
            Some(made_up(
                "query_timeout",
                "the query ended without an answer (timeout)",
            )),
        ),
        (
            "lost",
            RunOutcome::new(RunStatus::Lost),
            Some(made_up(
                "query_lost",
                "the query ended without an answer (lost)",
            )),
        ),
    ];
    for (what, outcome, want) in cases {
        let plan = plan(MIXED_OLD, MIXED_NEW);
        let runner = Fake::failing(&[], move |call| {
            matches!(call, Call::Exec(j) if j.purpose == Purpose::Query).then(|| outcome.clone())
        });
        let mut recorded = 0;
        let report = apply_recorded(&plan, &runner, AptChannel::Available, |_| {
            recorded += 1;
            Ok(())
        })
        .await;
        let failure = report.failure.clone().expect(what);
        assert_eq!(failure.reason, FailureReason::QueryNotRun, "{what}");
        assert_eq!(failure.error, want, "{what}: the query's error");
        assert!(runner.changes().is_empty(), "{what}: no step ran");
        assert!(report.ran.is_empty(), "{what}");
        assert_eq!(report.not_run, plan.steps(), "{what}");
        assert_eq!(report.found.len(), 1, "{what}: probing stops at it");
        assert_eq!(report.found[0].presence, Presence::Unknown, "{what}");
        assert_eq!(recorded, 0, "{what}: nothing ran, nothing to record");
        assert!(report.new.is_empty() && !runner.has("apt:jq"), "{what}");
    }
}

/// A query that ran and answered ambiguously (dpkg `iU `: unpacked, not
/// configured) is not one that could not run: it still counts as present,
/// so the apply goes ahead and the package is not new (the undo leaves it).
#[tokio::test]
async fn an_ambiguous_query_answer_still_counts_as_present() {
    let plan = plan("", "[[apt]]\nname = \"jq\"");
    let runner = Fake::failing(&[], |call| {
        matches!(call, Call::Exec(j) if j.purpose == Purpose::Query).then(|| exited(0, "iU \n", ""))
    });
    let report = apply(&plan, &runner).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(report.found[0].presence, Presence::Unknown);
    assert!(runner.has("apt:jq"), "the apply went ahead");
    assert!(report.new.is_empty(), "counted as present: not new");
}

/// Release item 57, part 3: with the channel known closed, an apt package's
/// install is deferred to the next start, so it is not queried at all (its
/// query would fail here) and `found` does not list it; the apply goes
/// ahead, its apt steps deferred and its npm install run.
#[tokio::test]
async fn a_closed_channel_skips_the_queries_of_deferred_apt_installs() {
    let plan = plan("", "[[apt]]\nname = \"jq\"\n[[npm]]\nname = \"left-pad\"");
    let runner = Fake::failing(&[], |call| match call {
        Call::Exec(j) if j.purpose == Purpose::Query && j.argv[0] == "/usr/bin/dpkg-query" => {
            Some(refused("sandbox_unavailable"))
        }
        _ => None,
    });
    let report = apply_recorded(&plan, &runner, AptChannel::Closed, |_| Ok(())).await;
    assert!(report.ok(), "{report:?}");
    assert!(
        !runner
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Exec(j) if j.argv[0] == "/usr/bin/dpkg-query")),
        "the deferred apt install is never queried"
    );
    assert_eq!(
        report
            .found
            .iter()
            .map(|f| f.package.name.as_str())
            .collect::<Vec<_>>(),
        ["left-pad"]
    );
    assert_eq!(report.deferred.len(), 2, "{:?}", report.deferred);
    assert!(runner.has("npm:left-pad") && !runner.has("apt:jq"));
    assert_eq!(names(&report.new), ["Npm:left-pad"]);
}

/// The error a query failure is given when the executor gave none.
fn made_up(code: &str, message: &str) -> ExitError {
    ExitError {
        code: code.into(),
        step: None,
        message: message.into(),
    }
}

/// #495 review: a query that ran but failed (a non-zero exit that is not
/// the manager's own "not installed" answer) cannot tell either, and fails
/// the apply before any step like one that could not run (`query_not_run`,
/// error `query_failed` with the exit code and the first line of stderr):
/// dpkg-query exit 2 (`/var/lib/dpkg` unreadable), pip exit 2, `cargo
/// install --list` exit 101, and npm's `error` object. The stderr line is
/// escaped and capped as `why` shows output (#495 re-review: it goes into
/// the change record). Each manager's own "not installed" (dpkg and pip
/// exit 1 with their message, npm exit 1 with `{}`, cargo exit 0 with a
/// list that does not name it) is still an answer: the apply goes ahead.
#[tokio::test]
async fn a_query_that_ran_and_failed_fails_the_apply_before_any_step() {
    for (what, new, outcome, said) in [
        (
            "dpkg",
            "[[apt]]\nname = \"hello\"",
            exited(
                2,
                "",
                "dpkg-query: error: cannot read /var/lib/dpkg/status\n",
            ),
            "the query exited 2: dpkg-query: error: cannot read /var/lib/dpkg/status",
        ),
        (
            "pip",
            "[[pip]]\nname = \"requests\"",
            exited(2, "", "Traceback (most recent call last):\n"),
            "the query exited 2: Traceback (most recent call last):",
        ),
        (
            "cargo",
            "[[cargo]]\nname = \"ripgrep\"",
            exited(101, "", "error: failed to read the install metadata\n"),
            "the query exited 101: error: failed to read the install metadata",
        ),
        (
            "npm",
            "[[npm]]\nname = \"left-pad\"",
            exited(
                1,
                r#"{"error":{"code":"EACCES","summary":"permission denied"}}"#,
                "",
            ),
            "the query exited 1: ",
        ),
        // The first non-blank line, trimmed, with its controls, bidi
        // override and backslash escaped (#493's `one_line`).
        (
            "dpkg, escaped",
            "[[apt]]\nname = \"hello\"",
            exited(
                2,
                "",
                "\n  dpkg-query: \u{1b}[2J\u{202e}gone\\ \nsecond line\n",
            ),
            "the query exited 2: dpkg-query: \\u{1b}[2J\\u{202e}gone\\\\",
        ),
    ] {
        let plan = plan("", new);
        let answer = outcome.clone();
        let runner = Fake::failing(&[], move |call| {
            matches!(call, Call::Exec(j) if j.purpose == Purpose::Query).then(|| answer.clone())
        });
        let report = apply(&plan, &runner).await;
        let failure = report.failure.clone().expect(what);
        assert_eq!(failure.reason, FailureReason::QueryNotRun, "{what}");
        assert_eq!(failure.error, Some(made_up("query_failed", said)), "{what}");
        assert!(runner.changes().is_empty(), "{what}: no step ran");
        assert_eq!(report.found[0].presence, Presence::Unknown, "{what}");
    }
    for (what, new, outcome) in [
        (
            "dpkg",
            "[[apt]]\nname = \"hello\"",
            exited(1, "", "dpkg-query: no packages found matching hello\n"),
        ),
        (
            "pip",
            "[[pip]]\nname = \"requests\"",
            exited(1, "", "WARNING: Package(s) not found: requests\n"),
        ),
        ("npm", "[[npm]]\nname = \"left-pad\"", exited(1, "{}", "")),
        (
            "cargo",
            "[[cargo]]\nname = \"ripgrep\"",
            exited(0, "fd-find v10.2.0:\n    fd\n", ""),
        ),
    ] {
        let plan = plan("", new);
        let answer = outcome.clone();
        let runner = Fake::failing(&[], move |call| {
            matches!(call, Call::Exec(j) if j.purpose == Purpose::Query).then(|| answer.clone())
        });
        let report = apply(&plan, &runner).await;
        assert!(report.ok(), "{what}: {report:?}");
        assert_eq!(report.found[0].presence, Presence::Absent, "{what}");
    }
}
