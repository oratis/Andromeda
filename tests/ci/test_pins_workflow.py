"""The pins refresh plumbing (T17-4): open-pins-pr.sh without a bot token, and
the Renovate regex managers against the lines they must find."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def python_regex(renovate):
    """Renovate's `(?<name>…)` groups in Python's spelling."""
    return re.compile(renovate.replace("(?<", "(?P<"))


class RenovateTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / ".github/renovate.json").read_text())
        self.managers = {m["description"].split(" ")[0]: m for m in self.config["customManagers"]}

    def test_cargo_tools_in_the_workflows_are_found(self):
        manager = self.managers["Cargo-installed"]
        pattern = python_regex(manager["matchStrings"][0])
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        found = {m["depName"]: m["currentValue"] for m in pattern.finditer(ci)}
        self.assertIn("cargo-audit", found)
        self.assertIn("cargo-deny", found)
        self.assertIn("/^images/linux/Containerfile$/", manager["managerFilePatterns"])
        containerfile = "    cargo install --locked cargo-auditable@0.7.8 \\\n && cargo install --locked --features cli cargo-about@0.9.3"
        self.assertEqual(
            [(m["depName"], m["currentValue"]) for m in pattern.finditer(containerfile)],
            [("cargo-auditable", "0.7.8"), ("cargo-about", "0.9.3")],
        )
        line = "tool: cargo-auditable@0.7.8,cargo-audit@0.23.0"
        self.assertEqual(
            [(m["depName"], m["currentValue"]) for m in pattern.finditer(line)],
            [("cargo-auditable", "0.7.8"), ("cargo-audit", "0.23.0")],
        )

    def test_every_cargo_install_in_the_containerfile_is_found(self):
        # #185 review: read the real lines, so a tool added to the Containerfile
        # but not to the manager's list (cargo-cyclonedx, say) fails here.
        pattern = python_regex(self.managers["Cargo-installed"]["matchStrings"][0])
        installs = re.findall(r"cargo install\b[^\n&]*?\s([A-Za-z0-9_-]+)@(\d+\.\d+\.\d+)",
                              (ROOT / "images/linux/Containerfile").read_text())
        self.assertTrue(installs)
        found = {(m["depName"], m["currentValue"])
                 for m in pattern.finditer((ROOT / "images/linux/Containerfile").read_text())}
        for install in installs:
            self.assertIn(install, found)

    def test_exact_pins_get_patch_updates(self):
        # #185 review: without semver versioning the crate datasource reads
        # `0.7.8` as `^0.7.8` and never proposes 0.7.9, yet `cargo install
        # x@0.7.8` installs exactly 0.7.8 and security fixes are often patches.
        for name in ["Cargo-installed", "Tools"]:
            with self.subTest(manager=name):
                self.assertEqual(self.managers[name].get("versioningTemplate"), "semver")

    def test_annotated_pins_are_found(self):
        manager = self.managers["Tools"]
        pattern = python_regex(manager["matchStrings"][0])
        text = (
            "      # renovate: datasource=github-releases depName=anchore/syft\n"
            "      SYFT_VERSION: v1.33.0\n"
            "# renovate: datasource=github-releases depName=sigstore/cosign\n"
            'readonly COSIGN_VERSION="2.6.1"\n'
        )
        self.assertEqual(
            [(m["datasource"], m["depName"], m["currentValue"]) for m in pattern.finditer(text)],
            [("github-releases", "anchore/syft", "1.33.0"), ("github-releases", "sigstore/cosign", "2.6.1")],
        )

    def test_cargo_is_one_weekly_group_never_merged_automatically(self):
        self.assertIn("cargo", self.config["enabledManagers"])
        self.assertIn("custom.regex", self.config["enabledManagers"])
        (rule,) = [r for r in self.config["packageRules"] if r.get("matchManagers") == ["cargo"]]
        self.assertIs(rule["automerge"], False)


class WorkflowTests(unittest.TestCase):
    def test_the_job_runs_on_request_in_the_pins_environment(self):
        # Until the bot App and its secrets exist (the repository owner
        # creates them), the job runs only on request; its secrets are the
        # `pins` environment's. Re-enabling the schedule updates this test.
        text = (ROOT / ".github/workflows/pins.yml").read_text()
        on = text.split("\non:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(on.strip(), "workflow_dispatch:")
        self.assertRegex(text, r"\n    environment: pins\n")


@unittest.skipUnless(shutil.which("git"), "needs git")
class OpenPinsPrTests(unittest.TestCase):
    """open-pins-pr.sh in a throwaway repository, without network or gh."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        for relative in ("tests/ci/open-pins-pr.sh",):
            (self.repo / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, self.repo / relative)
        for relative, text in (
            ("integrations/lisa/lisa.lock.toml", '[node]\nversion = "24.23.0"\n'),
            ("images/linux/Containerfile", "ARG DEBIAN_SNAPSHOT=20261201T000000Z\n"),
        ):
            (self.repo / relative).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / relative).write_text(text)
        self.git("init", "--quiet", "--initial-branch=main")
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet", "-m", "base")
        self.notes = Path(self.tmp.name) / "pins.md"
        self.notes.write_text("- Debian snapshot 20261201T000000Z → 20261207T000000Z\n")
        self.summary = Path(self.tmp.name) / "summary.md"

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def run_script(self, **env):
        return subprocess.run(
            ["bash", str(self.repo / "tests/ci/open-pins-pr.sh"), str(self.notes)],
            capture_output=True,
            text=True,
            env={**os.environ, "GITHUB_STEP_SUMMARY": str(self.summary), "GH_TOKEN": "", **env},
        )

    def test_nothing_changed_succeeds(self):
        out = self.run_script()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("every pin is current", self.summary.read_text())

    def test_a_change_without_the_app_token_fails_with_the_diff_in_the_summary(self):
        containerfile = self.repo / "images/linux/Containerfile"
        containerfile.write_text("ARG DEBIAN_SNAPSHOT=20261207T000000Z\n")
        out = self.run_script()
        self.assertEqual(out.returncode, 1)
        summary = self.summary.read_text()
        self.assertIn("Debian snapshot 20261201T000000Z → 20261207T000000Z", summary)
        self.assertIn("+ARG DEBIAN_SNAPSHOT=20261207T000000Z", summary)
        self.assertIn("no PR was opened", summary)
        # Whoever runs it by hand learns where the secrets go.
        self.assertIn("in the `pins` environment", summary)
        # Nothing was committed or switched.
        head = subprocess.run(["git", "-C", str(self.repo), "branch", "--show-current"],
                              capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(head, "main")


if __name__ == "__main__":
    unittest.main()
