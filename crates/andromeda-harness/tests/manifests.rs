//! T08-2: harness.toml, tool.toml and packages.toml types and rules.

use andromeda_core::{ChangeDirection, PackageManager, PermissionMode};
use andromeda_harness::{HarnessToml, PackagesToml, PostureOverrides, ToolManifest, Warning};

const HARNESS: &str = r#"
schema = 1

[session]
default_mode = "ask_mutating"
interactive_ttl_hours = 12
autonomous_ttl_hours = 1

[loop]
max_iterations = 32
compact = true

[generations]
keep = 50
keep_days = 90
auto_mark_good_after_minutes = 30

[drift]
scan_interval_seconds = 30

[verify]
total_timeout_seconds = 120
lisa_health_timeout_seconds = 30

[budget.daily]
requests   = 2000
tokens_in  = 10000000
tokens_out = 1000000

[budget.monthly]
tokens_in  = 200000000
tokens_out = 20000000

[budget.origin_daily.heartbeat]
requests   = 200
tokens_in  = 4000000
tokens_out = 400000

[budget.origin_daily.channel]
requests   = 500
tokens_in  = 10000000
tokens_out = 1000000

[posture]
force_kind = ""
not_personal = []
assume_boundary = ""
"#;

#[test]
fn the_documented_harness_file_parses_to_the_defaults() {
    let (full, warnings) = HarnessToml::parse(HARNESS, false).unwrap();
    assert_eq!(warnings, []);
    let (minimal, _) = HarnessToml::parse("schema = 1", false).unwrap();
    assert_eq!(full.session, minimal.session);
    assert_eq!(full.loop_, minimal.loop_);
    assert_eq!(full.generations, minimal.generations);
    assert_eq!(full.posture, minimal.posture);
    assert_eq!(full.session.default_mode, PermissionMode::AskMutating);
    assert_eq!(
        full.budget.daily.as_ref().unwrap().tokens_out,
        Some(1_000_000)
    );
    assert_eq!(full.budget.origin_daily["heartbeat"].requests, Some(200));
    assert_eq!(minimal.budget, andromeda_harness::Budgets::default());
}

#[test]
fn harness_rules_reject_with_the_key_named() {
    for (text, key) in [
        ("schema = 2", "schema 2"),
        ("schema = 1\nsurprise = 1", "line 2"),
        (
            "schema = 1\n[loop]\nmax_iterations = 0",
            "loop.max_iterations",
        ),
        ("schema = 1\n[session]\ndefault_mode = \"yolo\"", "line"),
        ("schema = 1\n[generations]\nkeep = 0", "generations.keep"),
        (
            "schema = 1\n[verify]\nlisa_health_timeout_seconds = 500",
            "lisa_health_timeout_seconds",
        ),
        // Only the gateway's dimensions exist in a budget window (F05 §3.2).
        ("schema = 1\n[budget.daily]\nuses = 1", "unknown field"),
        (
            "schema = 1\n[budget.daily]\nwall_seconds = 1",
            "unknown field",
        ),
        (
            "schema = 1\n[budget.origin_daily.desktop]\nrequests = 1",
            "budget.origin_daily.desktop",
        ),
        (
            "schema = 1\n[posture]\nforce_kind = \"disposable\"",
            "posture.force_kind",
        ),
        (
            "schema = 1\n[posture]\nassume_boundary = \"jail\"",
            "posture.assume_boundary",
        ),
        (
            "schema = 1\n[posture]\nnot_personal = [\"home\"]",
            "posture.not_personal",
        ),
        (
            "schema = 1\n[posture]\nnot_personal = [\"/a/../b\"]",
            "posture.not_personal",
        ),
    ] {
        let error = HarnessToml::parse(text, false).unwrap_err().to_string();
        assert!(error.contains(key), "{text}: {error}");
    }
    // 0 is allowed in a budget: it forbids that dimension entirely.
    assert!(HarnessToml::parse("schema = 1\n[budget.daily]\nrequests = 0", false).is_ok());
}

#[test]
fn a_cost_budget_without_pricing_warns_but_parses() {
    let text = "schema = 1\n[budget.monthly]\ncost_usd_micros = 20000000";
    assert_eq!(
        HarnessToml::parse(text, false).unwrap().1,
        [Warning::CostBudgetWithoutPricing]
    );
    assert_eq!(HarnessToml::parse(text, true).unwrap().1, []);
}

#[test]
fn posture_override_directions_follow_t07() {
    let base = PostureOverrides::default();
    let with = |f: fn(&mut PostureOverrides)| {
        let mut p = PostureOverrides::default();
        f(&mut p);
        p
    };
    let personal = with(|p| p.force_kind = "personal".into());
    let not_personal = with(|p| p.not_personal = vec!["/mnt/data".into()]);
    let assumed = with(|p| p.assume_boundary = "vm".into());
    assert_eq!(
        PostureOverrides::direction(&base, &base),
        ChangeDirection::Neutral
    );
    assert_eq!(
        PostureOverrides::direction(&base, &personal),
        ChangeDirection::Tighten
    );
    assert_eq!(
        PostureOverrides::direction(&personal, &base),
        ChangeDirection::Loosen
    );
    assert_eq!(
        PostureOverrides::direction(&base, &not_personal),
        ChangeDirection::Loosen
    );
    assert_eq!(
        PostureOverrides::direction(&not_personal, &base),
        ChangeDirection::Tighten
    );
    assert_eq!(
        PostureOverrides::direction(&base, &assumed),
        ChangeDirection::Loosen
    );
    assert_eq!(
        PostureOverrides::direction(&assumed, &base),
        ChangeDirection::Tighten
    );
    // Tightening one thing does not excuse loosening another.
    let mixed = with(|p| {
        p.force_kind = "personal".into();
        p.not_personal = vec!["/mnt/data".into()];
    });
    assert_eq!(
        PostureOverrides::direction(&base, &mixed),
        ChangeDirection::Loosen
    );
}

const TOOL: &str = r#"
schema = 1
name = "repo_digest"
description = "汇总一个 git 仓库的结构与最近改动"
expose_to_harness = true
taint_output = "repository"

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[input]
schema = "schema/input.json"

[requires]
files = [{ root = "${workspace}", access = "read" }]
network = []
secrets = []
profile = "workspace"

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576

[selftest]
argv = ["./repo-digest", "--selftest"]
timeout_seconds = 10
"#;

#[test]
fn the_documented_tool_manifest_parses_with_its_facts() {
    let tool = ToolManifest::parse("repo_digest", TOOL).unwrap();
    let facts = tool.facts();
    assert!(facts.executable);
    assert!(facts.adds_egress.is_empty() && facts.adds_secret_refs.is_empty());
    assert_eq!(
        facts.referenced_files,
        ["./repo-digest", "schema/input.json"]
    );
    let networked = TOOL
        .replace(
            "network = []",
            "network = [\"api.github.com\", \".example.org\"]",
        )
        .replace("secrets = []", "secrets = [\"github_token\"]");
    let facts = ToolManifest::parse("repo_digest", &networked)
        .unwrap()
        .facts();
    assert_eq!(facts.adds_egress, ["api.github.com", ".example.org"]);
    assert_eq!(facts.adds_secret_refs[0].as_str(), "github_token");
}

#[test]
fn tool_rules_keep_everything_inside_the_tool_and_the_workspace() {
    for (from, to, why) in [
        ("name = \"repo_digest\"", "name = \"other\"", "directory"),
        (
            "name = \"repo_digest\"",
            "name = \"Repo\"",
            "valid tool name",
        ),
        (
            "[\"./repo-digest\", \"--json\"]",
            "[\"/usr/bin/curl\"]",
            "inside the tool directory",
        ),
        (
            "[\"./repo-digest\", \"--json\"]",
            "[\"../../bin/sh\"]",
            "inside the tool directory",
        ),
        ("[\"./repo-digest\", \"--json\"]", "[]", "name the program"),
        ("schema/input.json", "../secrets.json", "input.schema"),
        (
            "root = \"${workspace}\"",
            "root = \"${workspace}/../etc\"",
            "requires.files",
        ),
        (
            "root = \"${workspace}\"",
            "root = \"${andromeda_home}/kernel\"",
            "requires.files",
        ),
        (
            "root = \"${workspace}\"",
            "root = \"relative\"",
            "requires.files",
        ),
        (
            "network = []",
            "network = [\"api.github.com:443\"]",
            "requires.network",
        ),
        ("network = []", "network = [\".com\"]", "requires.network"),
        (
            "secrets = []",
            "secrets = [\"Bad-Name\"]",
            "requires.secrets",
        ),
        (
            "profile = \"workspace\"",
            "profile = \"Work Space\"",
            "requires.profile",
        ),
        ("wall_seconds = 60", "wall_seconds = 0", "limits"),
        ("timeout_seconds = 10", "timeout_seconds = 0", "selftest"),
        (
            "taint_output = \"repository\"",
            "taint_output = \"radio\"",
            "line",
        ),
        (
            "expose_to_harness = true",
            "expose_to_harness = true\nunknown = 1",
            "line",
        ),
    ] {
        let text = TOOL.replacen(from, to, 1);
        assert_ne!(text, TOOL, "{from}");
        let error = ToolManifest::parse("repo_digest", &text)
            .unwrap_err()
            .to_string();
        assert!(error.contains(why), "{to}: {error}");
    }
    let http = TOOL.replace(
        "type = \"command\"\nargv = [\"./repo-digest\", \"--json\"]",
        "type = \"mcp_http\"\nurl = \"http://example.org/mcp\"",
    );
    assert!(
        ToolManifest::parse("repo_digest", &http)
            .unwrap_err()
            .to_string()
            .contains("https")
    );
    let https = http.replace("http://", "https://");
    let tool = ToolManifest::parse("repo_digest", &https).unwrap();
    assert!(!tool.facts().executable);
    assert!(
        ToolManifest::parse(
            "repo_digest",
            &TOOL.replace("root = \"${workspace}\"", "root = \"${workspace}/src\"")
        )
        .is_ok()
    );
}

#[test]
fn packages_parse_validate_and_diff_in_manifest_order() {
    let old = PackagesToml::parse(
        "schema = 1\n[[apt]]\nname = \"ripgrep\"\n[[apt]]\nname = \"jq\"\n[[npm]]\nname = \"typescript\"\nversion = \"5.6.3\"\nglobal = true\n",
    )
    .unwrap();
    let new = PackagesToml::parse(
        "schema = 1\n[[apt]]\nname = \"ripgrep\"\n[[apt]]\nname = \"curl\"\n[[npm]]\nname = \"typescript\"\nversion = \"5.7.0\"\nglobal = true\n",
    )
    .unwrap();
    let diff = PackagesToml::diff(&old, &new);
    let names = |v: &Vec<(PackageManager, andromeda_harness::PackageEntry)>| {
        v.iter()
            .map(|(m, e)| (*m, e.name.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&diff.install),
        [
            (PackageManager::Apt, "curl".into()),
            (PackageManager::Npm, "typescript".into())
        ]
    );
    assert_eq!(names(&diff.remove), [(PackageManager::Apt, "jq".into())]);
    assert!(PackagesToml::diff(&new, &new).is_empty());
    for (text, why) in [
        ("schema = 1\n[[apt]]\nname = \"rip grep\"", "package name"),
        ("schema = 1\n[[apt]]\nname = \"-rf\"", "package name"),
        (
            "schema = 1\n[[apt]]\nname = \"jq\"\n[[apt]]\nname = \"jq\"",
            "twice",
        ),
        (
            "schema = 1\n[[pip]]\nname = \"x\"\nglobal = true",
            "only for npm",
        ),
        (
            "schema = 1\n[[apt]]\nname = \"jq\"\nversion = \"1; rm -rf /\"",
            "version",
        ),
        ("schema = 1\n[[brew]]\nname = \"jq\"", "line"),
        ("schema = 1\n[[apt]]\nname = \"jq\"\nsource = \"x\"", "line"),
    ] {
        let error = PackagesToml::parse(text).unwrap_err().to_string();
        assert!(error.contains(why), "{text}: {error}");
    }
}
