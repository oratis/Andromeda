"""T17-12: the pinned syft install and the SBOM steps of the image checks (T17 §4.8.2, §4.9).

The installer runs against stand-in `uname` and `curl`, so nothing is downloaded.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests/ci/install-syft.sh"
WORKFLOW = ROOT / ".github/workflows/images.yml"
ACTION = ROOT / ".github/actions/image-checks/action.yml"
# The matchStrings of the `# renovate:` regex manager in .github/renovate.json
# (T17-4, #172), with Python's (?P<name>...) for Renovate's (?<name>...).
RENOVATE = re.compile(r'#\s*renovate:\s*datasource=(?P<datasource>\S+)\s+depName=(?P<depName>\S+)\s*\n'
                      r'[^\n]*?[:=]\s*"?v?(?P<currentValue>\d+\.\d+\.\d+)"?')

FAKE_UNAME = '#!/bin/sh\ncase "$1" in -s) echo "$FAKE_SYSTEM" ;; -m) echo "$FAKE_MACHINE" ;; esac\n'
FAKE_CURL = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_LOG"
while [ $# -gt 0 ]; do
    if [ "$1" = --output ]; then printf 'not the release tarball' > "$2"; fi
    shift
done
"""


def pins(text):
    version = re.search(r"(?m)^readonly SYFT_VERSION=(\S+)$", text)[1]
    checksums_for = re.search(r"(?m)^readonly CHECKSUMS_FOR=(\S+)$", text)[1]
    checksums = dict(re.findall(r"(?m)^\s+(\w+_\w+)\) expected=([0-9a-f]+) ;;$", text))
    return version, checksums_for, checksums


class InstallSyftTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        fakes = self.tmp / "bin"
        fakes.mkdir()
        for name, body in [("uname", FAKE_UNAME), ("curl", FAKE_CURL)]:
            (fakes / name).write_text(body)
            (fakes / name).chmod(0o755)
        self.log = self.tmp / "curl.log"
        self.env = dict(os.environ, PATH=f"{fakes}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log))

    def install(self, system, machine, script=SCRIPT):
        return subprocess.run(["bash", str(script), str(self.tmp / "dest")], capture_output=True, text=True,
                              env=dict(self.env, FAKE_SYSTEM=system, FAKE_MACHINE=machine), timeout=60)

    def test_version_line_is_what_renovate_reads(self):
        text = SCRIPT.read_text()
        matches = list(RENOVATE.finditer(text))
        self.assertEqual(len(matches), 1)
        version, checksums_for, checksums = pins(text)
        self.assertEqual(matches[0].group("datasource", "depName", "currentValue"),
                         ("github-releases", "anchore/syft", version))
        self.assertEqual(checksums_for, version)
        self.assertEqual(set(checksums), {"linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"})
        for value in checksums.values():
            self.assertRegex(value, r"^[0-9a-f]{64}$")

    def test_platforms_map_to_release_assets_and_a_bad_download_installs_nothing(self):
        version = pins(SCRIPT.read_text())[0]
        for system, machine, asset in [("Linux", "x86_64", "linux_amd64"), ("Linux", "aarch64", "linux_arm64"),
                                       ("Darwin", "arm64", "darwin_arm64"), ("Darwin", "x86_64", "darwin_amd64")]:
            with self.subTest(asset=asset):
                result = self.install(system, machine)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"checksum mismatch for syft_{version}_{asset}.tar.gz", result.stderr)
                self.assertTrue(self.log.read_text().splitlines()[-1].endswith(
                    f"https://github.com/anchore/syft/releases/download/v{version}/syft_{version}_{asset}.tar.gz"))
                self.assertFalse((self.tmp / "dest/syft").exists())

    def test_unsupported_platform_and_usage(self):
        for system, machine, message in [("FreeBSD", "amd64", "unsupported system"),
                                         ("Linux", "riscv64", "unsupported machine")]:
            with self.subTest(message=message):
                result = self.install(system, machine)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)
        result = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.log.exists())

    def test_a_version_bump_without_checksums_stops_before_downloading(self):
        bumped = self.tmp / "install-syft.sh"
        shutil.copy(SCRIPT, bumped)
        bumped.write_text(re.sub(r"(?m)^readonly SYFT_VERSION=.*$", "readonly SYFT_VERSION=9.9.9",
                                 bumped.read_text()))
        result = self.install("Linux", "x86_64", bumped)
        self.assertEqual(result.returncode, 1)
        self.assertIn("checksums are for syft", result.stderr)
        self.assertIn("syft_9.9.9_checksums.txt", result.stderr)
        self.assertFalse(self.log.exists())


class WorkflowTests(unittest.TestCase):
    def test_container_job_builds_and_checks_the_sbom(self):
        # The steps live in the composite action images.yml and release.yml share (T17-14).
        text = ACTION.read_text()
        steps = ["tests/ci/install-syft.sh", 'syft" scan "docker:$IMAGE"', "spdx-json=out/sbom/",
                 "tests/images/test-sbom.sh"]
        positions = [text.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        workflow = WORKFLOW.read_text()
        self.assertIn("      - uses: ./.github/actions/image-checks\n", workflow)
        self.assertIn("            out/sbom/\n", workflow)
        # Decision Q9: images.yml never signs; only release.yml's release job
        # does (test_release_workflow.py). No cosign command, no id-token.
        commands = "\n".join(line for line in workflow.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("cosign", commands)
        self.assertNotIn("id-token", commands)


if __name__ == "__main__":
    unittest.main()
