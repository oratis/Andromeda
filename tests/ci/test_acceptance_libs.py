"""The acceptance shell libraries and run.sh (T17 §4.4, §6), driven from Python."""

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


_SHIM = tempfile.TemporaryDirectory()
# The libraries call `python3` and need tomllib: make it this interpreter.
os.symlink(sys.executable, Path(_SHIM.name) / "python3")


def bash(script, **env):
    path = f"{_SHIM.name}{os.pathsep}{os.environ.get('PATH', '')}"
    return subprocess.run(
        ["bash", "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": path, **env},
    )


class ReportTests(unittest.TestCase):
    def test_lines_and_json_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            ok = bash(
                ". tests/lib/report.sh; report_ok G-D2 canaries=6 files=12; "
                "report_fail G-S1 reason=read-secret; echo status=$?",
                ANDROMEDA_REPORT_JSON=str(report),
            )
            self.assertIn("ANDROMEDA_TEST_G_D2_OK canaries=6 files=12", ok.stdout)
            self.assertIn("ANDROMEDA_TEST_G_S1_FAIL reason=read-secret", ok.stderr)
            self.assertIn("status=1", ok.stdout)
            records = [json.loads(line) for line in report.read_text().splitlines()]
            self.assertEqual(
                records,
                [
                    {"fields": {"canaries": "6", "files": "12"}, "gate": "G-D2", "result": "ok"},
                    {"fields": {"reason": "read-secret"}, "gate": "G-S1", "result": "fail"},
                ],
            )
            bad = bash(". tests/lib/report.sh; report_ok G-D2 notapair", ANDROMEDA_REPORT_JSON=str(report))
            self.assertEqual(bad.returncode, 2)
            self.assertNotIn("ANDROMEDA_TEST", bad.stdout)
            # A record that cannot be written fails the gate instead of
            # leaving only the marker line.
            lost = bash(
                ". tests/lib/report.sh; report_ok G-D2 canaries=6",
                ANDROMEDA_REPORT_JSON=str(Path(tmp) / "missing" / "report.json"),
            )
            self.assertEqual(lost.returncode, 2)


class ContainerTests(unittest.TestCase):
    def test_limits_come_from_the_footprint_budgets(self):
        out = bash(". tests/lib/container.sh; andromeda_limit_flags")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "--cpus 2 --memory 6442450944 --memory-swap 6442450944")

    def test_mock_keys_match_the_mock_upstream_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            # A fake docker that records each `keys add` and the key on stdin.
            fake = tmp / "bin"
            fake.mkdir()
            calls = tmp / "calls"
            (fake / "docker").write_text(
                '#!/usr/bin/env bash\nprintf "%s|%s\\n" "$*" "$(cat)" >>"$CALLS"\n'
            )
            (fake / "docker").chmod(0o755)
            expected = tmp / "expected-keys.toml"
            out = bash(
                f'PATH="{fake}:$PATH"; . tests/lib/container.sh; andromeda_mock_keys c1 "{expected}"',
                CALLS=str(calls),
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            parsed = tomllib.loads(expected.read_text())
            self.assertEqual(parsed["schema"], 1)
            self.assertEqual(set(parsed), {"schema", "keys"})
            keys = parsed["keys"]
            self.assertEqual(
                set(keys),
                {
                    "api.anthropic.com",
                    "api.openai.com",
                    "generativelanguage.googleapis.com",
                    "api.x.ai",
                    "api.moonshot.cn",
                    "openrouter.ai",
                    "api.deepseek.com",
                },
            )
            self.assertEqual(len(set(keys.values())), len(keys))
            entered = {}
            for line in calls.read_text().splitlines():
                command, key = line.split("|")
                self.assertTrue(command.startswith("exec -i c1 /usr/bin/andromeda keys add "))
                self.assertTrue(command.endswith(" --stdin --no-probe"))
                entered[command.split()[6]] = key
            self.assertEqual(entered["anthropic"], keys["api.anthropic.com"])
            self.assertEqual(entered["moonshot"], keys["api.moonshot.cn"])
            self.assertNotIn("local", entered)
            for key in keys.values():
                self.assertRegex(key, r"^sk-test-ANDROMEDA-CANARY-[0-9a-f]{24}$")

            some = bash(
                f'PATH="{fake}:$PATH"; . tests/lib/container.sh; andromeda_mock_keys c1 "{expected}"',
                CALLS=str(calls),
                ANDROMEDA_MOCK_PROVIDERS="openai gemini",
            )
            self.assertEqual(some.returncode, 0, some.stderr)
            self.assertEqual(
                set(tomllib.loads(expected.read_text())["keys"]),
                {"api.openai.com", "generativelanguage.googleapis.com"},
            )
            unknown = bash(
                f'PATH="{fake}:$PATH"; . tests/lib/container.sh; andromeda_mock_keys c1 "{expected}"',
                CALLS=str(calls),
                ANDROMEDA_MOCK_PROVIDERS="kimi",
            )
            self.assertEqual(unknown.returncode, 2)
            self.assertIn("no https provider kimi", unknown.stderr)

    def test_lisa_turn_refuses_until_defined(self):
        out = bash(". tests/lib/lisa.sh; lisa_turn x hello")
        self.assertEqual(out.returncode, 2)
        self.assertIn("not defined yet", out.stderr)


class RunTests(unittest.TestCase):
    def test_unknown_and_unscripted_gates_are_refused(self):
        unknown = bash("tests/acceptance/run.sh --gate G-ZZ --image x")
        self.assertNotEqual(unknown.returncode, 0)
        self.assertIn("no gate G-ZZ", unknown.stderr)
        missing = bash("tests/acceptance/run.sh --gate G-D2 --image x")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("no executable script", missing.stderr)
        usage = bash("tests/acceptance/run.sh --gate G-D2")
        self.assertEqual(usage.returncode, 2)


if __name__ == "__main__":
    unittest.main()
