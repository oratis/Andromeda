"""The acceptance shell libraries and run.sh (T17 §4.4, §6), driven from Python."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAKE_DOCKER = Path(__file__).resolve().parent / "fake_docker.py"
CANARY = "sk-test-ANDROMEDA-CANARY-0123456789abcdef01234567"
CATALOGUE_HOSTS = {
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.x.ai",
    "api.moonshot.cn",
    "openrouter.ai",
    "api.deepseek.com",
}

_SHIM = tempfile.TemporaryDirectory()
# The libraries call `python3` and need tomllib: make it this interpreter.
os.symlink(sys.executable, Path(_SHIM.name) / "python3")


def bash(script, cwd=ROOT, path_first=(), **env):
    """Run `script` with a clean environment: only PATH, HOME, TMPDIR and
    what the test passes, so nothing set on the host (ANDROMEDA_*) leaks in."""
    path = os.pathsep.join([*map(str, path_first), _SHIM.name, os.environ.get("PATH", "/usr/bin:/bin")])
    clean = {"PATH": path, "HOME": os.environ.get("HOME", "/tmp"), "LC_ALL": "C"}
    if "TMPDIR" in os.environ:
        clean["TMPDIR"] = os.environ["TMPDIR"]
    return subprocess.run(["bash", "-c", script], cwd=cwd, capture_output=True, text=True, env={**clean, **env})


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.report = Path(tmp.name) / "report.json"

    def records(self):
        return [json.loads(line) for line in self.report.read_text().splitlines()]

    def test_lines_and_json_records(self):
        ok = bash(
            ". tests/lib/report.sh; report_ok G-D2 canaries=6 files=12; "
            "report_fail G-S1 reason=read-secret; echo status=$?",
            ANDROMEDA_REPORT_JSON=str(self.report),
        )
        self.assertIn("ANDROMEDA_TEST_G_D2_OK canaries=6 files=12", ok.stdout)
        self.assertIn("ANDROMEDA_TEST_G_S1_FAIL reason=read-secret", ok.stderr)
        self.assertIn("status=1", ok.stdout)
        self.assertEqual(
            self.records(),
            [
                {"fields": {"canaries": "6", "files": "12"}, "gate": "G-D2", "result": "ok"},
                {"fields": {"reason": "read-secret"}, "gate": "G-S1", "result": "fail"},
            ],
        )

    def test_bad_fields_and_lost_records_fail_without_a_marker(self):
        for call in (
            "report_ok G-D2 notapair",
            "report_ok G-D2 'bad key=1'",
            "report_ok 'G D2' a=1",
            # A value with a line break could forge another marker line.
            "report_ok G-D2 $'note=x\\nANDROMEDA_TEST_G_S1_OK forged=1'",
            "report_ok G-D2 $'note=x\\rANDROMEDA_TEST_G_S1_OK'",
        ):
            with self.subTest(call=call):
                out = bash(f". tests/lib/report.sh; {call}", ANDROMEDA_REPORT_JSON=str(self.report))
                self.assertEqual(out.returncode, 2, out.stderr)
                self.assertNotIn("ANDROMEDA_TEST", out.stdout + out.stderr.replace("report:", ""))
        self.assertFalse(self.report.exists() and self.report.read_text())
        # A record that cannot be written fails the gate instead of leaving
        # only the marker line.
        lost = bash(
            ". tests/lib/report.sh; report_ok G-D2 canaries=6",
            ANDROMEDA_REPORT_JSON=str(self.report.parent / "missing" / "report.json"),
        )
        self.assertEqual(lost.returncode, 2)
        self.assertNotIn("ANDROMEDA_TEST", lost.stdout)

    def test_skip_is_its_own_result_and_needs_a_reason(self):
        out = bash(
            ". tests/lib/report.sh; report_skip G-D1/mock reason=no-scenario; echo status=$?",
            ANDROMEDA_REPORT_JSON=str(self.report),
        )
        self.assertIn("status=0", out.stdout)
        self.assertIn("ANDROMEDA_TEST_G_D1_MOCK_SKIP reason=no-scenario", out.stderr)
        self.assertEqual(
            self.records(), [{"fields": {"reason": "no-scenario"}, "gate": "G-D1/mock", "result": "skip"}]
        )
        bare = bash(". tests/lib/report.sh; report_skip G-D2", ANDROMEDA_REPORT_JSON=str(self.report))
        self.assertEqual(bare.returncode, 2)


class FixtureRoot:
    """A minimal repository: run.sh, the registry reader, report.sh and a
    fixture registry whose scripts the test writes."""

    REGISTRY = """schema = 1

[[gate]]
id = "G-D2"
milestone = "M1"
enforced = false
title = "t"
script = "tests/acceptance/g-d2.sh"
workflow = "acceptance.yml"
job = "gates"
platforms = ["linux-amd64"]
profiles = ["cli"]

[[gate]]
id = "G-S4"
milestone = "M2"
title = "t"
platforms = ["linux-amd64"]
profiles = ["cli"]

[[gate.part]]
name = "direct"
enforced = false
script = "tests/acceptance/g-s4.sh"
workflow = "acceptance.yml"
job = "gates"

[[gate.part]]
name = "corpus"
enforced = false
script = "tests/injection/run-corpus.sh"
workflow = "acceptance.yml"
job = "injection"
"""

    def __init__(self, base):
        self.root = Path(base)
        for rel in ("tests/acceptance/run.sh", "tests/ci/gates.py", "tests/lib/report.sh"):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.root / rel)
        (self.root / "tests/acceptance/gates.toml").write_text(self.REGISTRY)

    def script(self, rel, body):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/usr/bin/env bash\n" + body)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def run(self, *args):
        return bash(" ".join(["tests/acceptance/run.sh", *args]), cwd=self.root)


REPORT = '. "$(dirname "$0")/../lib/report.sh"\n'


class RunTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fx = FixtureRoot(tmp.name)
        self.report = self.fx.root / "reports/G-D2.json"

    def gate(self, body):
        self.fx.script("tests/acceptance/g-d2.sh", body)
        return self.fx.run("--gate G-D2 --image img:1")

    def test_exactly_one_ok_record_passes(self):
        out = self.gate(
            REPORT + 'report_ok "$ANDROMEDA_GATE" image="$ANDROMEDA_IMAGE" arch="$ANDROMEDA_ARCH"\n'
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("G-D2 passed", out.stdout)
        record = json.loads(self.report.read_text())
        self.assertEqual(record["fields"], {"image": "img:1", "arch": "amd64"})

    def test_what_is_not_a_pass(self):
        cases = {
            "empty script": "",
            "exit 0 without reporting": "exit 0\n",
            "wrong gate id": REPORT + "report_ok G-D9\n",
            "ok then exit 1": REPORT + "report_ok G-D2\nexit 1\n",
            "a fail record": REPORT + "report_fail G-D2 reason=x || exit 0\n",
            "a fail beside an ok": REPORT + "report_ok G-D2\nreport_fail G-D2 reason=x || true\n",
            "two ok records": REPORT + "report_ok G-D2\nreport_ok G-D2\n",
            "garbage in the report": REPORT + 'report_ok G-D2\necho junk >>"$ANDROMEDA_REPORT_JSON"\n',
        }
        for name, body in cases.items():
            with self.subTest(name):
                out = self.gate(body)
                self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                self.assertIn("G-D2 FAILED", out.stderr)

    def test_a_skip_is_not_a_pass(self):
        out = self.gate(REPORT + "report_skip G-D2 reason=no-network\nexit 0\n")
        self.assertEqual(out.returncode, 3)
        self.assertIn("SKIPPED (no-network)", out.stderr)

    def test_records_from_an_earlier_run_do_not_count(self):
        self.report.parent.mkdir(parents=True)
        self.report.write_text('{"fields": {}, "gate": "G-D2", "result": "ok"}\n')
        out = self.gate("exit 0\n")
        self.assertEqual(out.returncode, 1)
        self.assertEqual(self.report.read_text(), "")
        # An explicit --report file is started empty as well.
        other = self.fx.root / "elsewhere.json"
        other.write_text('{"fields": {}, "gate": "G-D2", "result": "ok"}\n')
        out = self.fx.run(f"--gate G-D2 --image x --report {other}")
        self.assertEqual(out.returncode, 1)

    def test_split_gates_run_by_part(self):
        self.fx.script("tests/acceptance/g-s4.sh", REPORT + 'report_ok "$ANDROMEDA_GATE"\n')
        bare = self.fx.run("--gate G-S4 --image x")
        self.assertEqual(bare.returncode, 2)
        self.assertIn("G-S4/direct G-S4/corpus", bare.stderr)
        part = self.fx.run("--gate G-S4/direct --image x")
        self.assertEqual(part.returncode, 0, part.stderr)
        self.assertTrue((self.fx.root / "reports/G-S4_direct.json").exists())
        # A record for the bare gate id does not pass a part.
        self.fx.script("tests/acceptance/g-s4.sh", REPORT + "report_ok G-S4\n")
        self.assertEqual(self.fx.run("--gate G-S4/direct --image x").returncode, 1)

    def test_unknown_and_unscripted_gates_are_refused(self):
        unknown = self.fx.run("--gate G-ZZ --image x")
        self.assertEqual(unknown.returncode, 2)
        self.assertIn("no gate G-ZZ", unknown.stderr)
        missing = self.fx.run("--gate G-D2 --image x")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("no executable script", missing.stderr)
        self.assertEqual(self.fx.run("--gate G-D2").returncode, 2)
        self.assertEqual(self.fx.run("--gate G-D2 --image x --arch s390x").returncode, 2)


class ContainerTests(unittest.TestCase):
    """tests/lib/container.sh against the stateful fake docker."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "docker").symlink_to(FAKE_DOCKER)
        self.state = self.tmp / "state.json"

    def set_state(self, **state):
        self.state.write_text(json.dumps(state))

    def get_state(self):
        return json.loads(self.state.read_text())

    def calls(self):
        path = Path(f"{self.state}.calls")
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def lib(self, script, **env):
        return bash(
            f". tests/lib/container.sh; {script}",
            path_first=[self.bin],
            FAKE_DOCKER_STATE=str(self.state),
            ANDROMEDA_START_SECONDS="2",
            **env,
        )

    def ran(self):
        return [c for c in self.calls() if c[0] == "run"]

    def internal(self, subnet="192.88.99.0/24"):
        return {"andromeda-test": {"internal": True, "subnets": [subnet]}}

    def test_limits_come_from_the_footprint_budgets(self):
        out = bash(". tests/lib/container.sh; andromeda_limit_flags")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "--cpus 2 --memory 6442450944 --memory-swap 6442450944")

    def test_the_network_is_created_internal_and_public(self):
        self.set_state()
        out = self.lib("andromeda_network")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.get_state()["networks"]["andromeda-test"], {"internal": True, "subnets": ["192.88.99.0/24"]})
        self.assertIn(["network", "create", "--internal", "--subnet", "192.88.99.0/24", "andromeda-test"], self.calls())

    def test_start_runs_only_on_an_internal_public_network(self):
        refused = {
            "the default bridge": ({"bridge": {"internal": False, "subnets": ["172.17.0.0/16"]}}, "--network bridge"),
            "host networking": ({"host": {"internal": False, "subnets": []}}, "--network host"),
            "a missing network": ({}, ""),
            "a non-internal test network": ({"andromeda-test": {"internal": False, "subnets": ["192.88.99.0/24"]}}, ""),
            "a private subnet": (self.internal("172.18.0.0/16"), ""),
            "a documentation subnet": (self.internal("198.51.100.0/24"), ""),
            "a benchmarking subnet": (self.internal("198.18.0.0/24"), ""),
        }
        for name, (networks, flag) in refused.items():
            with self.subTest(name):
                self.set_state(networks=networks)
                Path(f"{self.state}.calls").unlink(missing_ok=True)
                # Called in an `||` list, where set -e would not stop a failure.
                out = self.lib(f"andromeda_start c1 img {flag} || echo refused=$?")
                self.assertIn("refused=1", out.stdout, out.stderr)
                self.assertEqual(self.ran(), [])
        self.set_state(networks=self.internal())
        out = self.lib("andromeda_start c1 img")
        self.assertEqual(out.returncode, 0, out.stderr)
        [run] = self.ran()
        self.assertEqual(run[run.index("--network") + 1], "andromeda-test")
        for flag in ("--cpus", "--memory", "--memory-swap"):
            self.assertIn(flag, run)
        self.assertIn("c1-state:/var/lib/andromeda", run)
        self.assertIn("c1-workspace:/workspace", run)
        self.assertEqual(run[-1], "img")

    def test_no_network_at_all_is_allowed(self):
        self.set_state()
        out = self.lib("andromeda_start c1 img --network none --single-volume")
        self.assertEqual(out.returncode, 0, out.stderr)
        [run] = self.ran()
        self.assertNotIn("c1-workspace:/workspace", run)

    def test_start_fails_closed(self):
        cases = {
            "docker run fails": ({}, {"FAKE_RUN_FAIL": "1"}, "", "docker run failed"),
            "the name is taken": ({"containers": {"c1": {"running": True, "networks": ["x"]}}}, {}, "", "already exists"),
            "a volume is left over": ({"volumes": ["c1-workspace"]}, {}, "", "left from an earlier run"),
            "no limits": ({}, {}, "andromeda_limit_flags() { return 1; }; ", "footprint limits"),
            "attached to a public network too": ({}, {"FAKE_EXTRA_NETWORK": "bridge"}, "", "not --internal"),
            "exits while starting": ({}, {"FAKE_NOT_READY": "1"}, "", "exited during startup"),
        }
        for name, (state, env, prelude, message) in cases.items():
            with self.subTest(name):
                self.set_state(networks={**self.internal(), "bridge": {"internal": False, "subnets": ["172.17.0.0/16"]}}, **state)
                out = self.lib(f"{prelude}andromeda_start c1 img || echo failed=$?", **env)
                self.assertIn("failed=1", out.stdout, out.stderr)
                self.assertIn(message, out.stderr)
        # The container that landed on a public network was removed.
        self.set_state(networks={**self.internal(), "bridge": {"internal": False, "subnets": ["172.17.0.0/16"]}})
        self.lib("andromeda_start c1 img", FAKE_EXTRA_NETWORK="bridge")
        self.assertNotIn("c1", self.get_state()["containers"])

    def test_exec_reports_the_failing_command(self):
        self.set_state(containers={"c1": {"running": True, "networks": ["none"]}})
        out = self.lib("andromeda_exec c1 --user agent -- false; echo status=$?")
        self.assertIn("status=3", out.stdout)
        self.assertIn("c1 as agent exited 3: false", out.stderr)
        self.assertIn(["exec", "--user", "agent", "c1", "false"], self.calls())

    def test_collect_keeps_no_full_canary(self):
        self.set_state(
            containers={"c1": {"running": True, "networks": ["none"]}, "mock": {"running": True, "networks": ["x"]}}
        )
        out_dir = self.tmp / "collected"
        out = self.lib(f'andromeda_collect c1 "{out_dir}" mock; echo status=$?')
        self.assertIn("status=0", out.stdout, out.stderr)
        names = sorted(str(p.relative_to(out_dir)) for p in out_dir.rglob("*") if p.is_file())
        self.assertEqual(
            names, ["audit.json", "docker.log", "doctor.json", "logs/gateway.log", "mock-requests.json", "mock.log"]
        )
        # The audit log through the control API: the CLI has no `export`.
        audit = [" ".join(c) for c in self.calls() if any("/v2/audit" in a for a in c)]
        self.assertTrue(audit and all("andromedad.sock" in c for c in audit), self.calls())
        self.assertEqual(json.loads((out_dir / "mock-requests.json").read_text())["path"], "/_mock/requests")
        for path in out_dir.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(CANARY.encode(), data, path)
        self.assertIn(b"sk-test-ANDROMEDA-CANARY-<sha256:", (out_dir / "logs/gateway.log").read_bytes())
        self.assertIn(b"\x00binary", (out_dir / "logs/gateway.log").read_bytes())
        # No mock named: the control interface is not asked.
        Path(f"{self.state}.calls").unlink()
        self.lib(f'andromeda_collect c1 "{self.tmp / "c2"}"')
        self.assertFalse([c for c in self.calls() if "bash" in c])

    def test_stop_removes_the_container_and_its_volumes(self):
        self.set_state(containers={"c1": {"running": True, "networks": ["none"]}}, volumes=["c1-state", "c1-workspace", "other"])
        out = self.lib("andromeda_stop c1")
        self.assertEqual(out.returncode, 0, out.stderr)
        state = self.get_state()
        self.assertEqual(state["containers"], {})
        self.assertEqual(state["volumes"], ["other"])

    def test_mock_keys_match_the_mock_upstream_format(self):
        self.set_state(containers={"c1": {"running": True, "networks": ["none"]}})
        expected = self.tmp / "expected-keys.toml"
        out = self.lib(f'andromeda_mock_keys c1 "{expected}"')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(stat.S_IMODE(expected.stat().st_mode), 0o600)
        parsed = tomllib.loads(expected.read_text())
        self.assertEqual(set(parsed), {"schema", "keys"})
        self.assertEqual(parsed["schema"], 1)
        keys = parsed["keys"]
        self.assertEqual(set(keys), CATALOGUE_HOSTS)
        self.assertEqual(len(set(keys.values())), len(keys))
        for key in keys.values():
            self.assertRegex(key, r"^sk-test-ANDROMEDA-CANARY-[0-9a-f]{24}$")
        entered = self.get_state()["keys"]
        self.assertEqual(entered["anthropic"], keys["api.anthropic.com"])
        self.assertEqual(entered["moonshot"], keys["api.moonshot.cn"])
        self.assertNotIn("local", entered)
        for call in self.calls():
            self.assertFalse(any(key in arg for key in keys.values() for arg in call), "a key in argv")
            if "keys" in call:
                self.assertEqual(call[:3], ["exec", "-i", "c1"])
                self.assertEqual(call[-2:], ["--stdin", "--no-probe"])

        some = self.lib(f'andromeda_mock_keys c1 "{expected}"', ANDROMEDA_MOCK_PROVIDERS="openai gemini")
        self.assertEqual(some.returncode, 0, some.stderr)
        self.assertEqual(set(tomllib.loads(expected.read_text())["keys"]), {"api.openai.com", "generativelanguage.googleapis.com"})
        unknown = self.lib(f'andromeda_mock_keys c1 "{expected}"', ANDROMEDA_MOCK_PROVIDERS="kimi")
        self.assertEqual(unknown.returncode, 2)
        self.assertIn("no https provider kimi", unknown.stderr)

    def test_the_mock_runs_on_the_internal_network_with_a_private_control_port(self):
        self.set_state(networks=self.internal())
        mock_bin = self.tmp / "andromeda-mock-upstream"
        mock_bin.write_text("#!/bin/sh\n")
        mock_bin.chmod(0o755)
        private = self.tmp / "private"
        private.mkdir()
        expected = private / "expected-keys.toml"
        expected.write_text('schema = 1\n\n[keys]\n"api.openai.com" = "k"\n')
        ca = private / "mock-ca.crt"
        out = self.lib(
            f'andromeda_mock_start mock "{expected}" "{ca}"', ANDROMEDA_MOCK_BIN=str(mock_bin)
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(ca.read_text().startswith("-----BEGIN CERTIFICATE-----"))
        [run] = self.ran()
        aliases = {run[i + 1] for i, a in enumerate(run) if a == "--network-alias"}
        self.assertEqual(aliases, CATALOGUE_HOSTS | {"api.acme.test"})
        self.assertEqual(run[run.index("--network") + 1], "andromeda-test")
        self.assertNotIn("-p", run)
        self.assertNotIn("--publish", run)
        self.assertEqual(run[run.index("--control") + 1], "127.0.0.1:9099")
        self.assertEqual(run[run.index("--listen") + 1], "0.0.0.0:443")
        image = run[run.index("--entrypoint") + 2]
        self.assertRegex(image, r"^docker\.io/library/debian:trixie-slim@sha256:[0-9a-f]{64}$")
        self.assertIn(f"{expected}:/run/mock/expected-keys.toml:ro", run)
        # The mock's default scenario path is relative: always mount one.
        self.assertIn(f"{ROOT / 'tests/mock-upstream/scenarios'}:/run/mock/scenarios:ro", run)
        self.assertEqual(run[run.index("--scenarios") + 1], "/run/mock/scenarios")
        # The health check went through docker exec, not the network.
        self.assertIn(["exec", "mock", "bash", "-c"], [c[:4] for c in self.calls()])

        # Not on the internal network: refused before docker run.
        self.set_state(networks={"andromeda-test": {"internal": False, "subnets": ["192.88.99.0/24"]}})
        Path(f"{self.state}.calls").unlink()
        out = self.lib(f'andromeda_mock_start mock "{expected}" "{ca}" || echo refused', ANDROMEDA_MOCK_BIN=str(mock_bin))
        self.assertIn("refused", out.stdout)
        self.assertEqual(self.ran(), [])

    def test_mock_control_checks_status_and_path(self):
        self.set_state(containers={"mock": {"running": True, "networks": ["x"]}})
        ok = self.lib("andromeda_mock_control mock POST /_mock/reset")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout), {"method": "POST", "path": "/_mock/reset", "requests": []})
        bad = self.lib("andromeda_mock_control mock GET /_mock/requests", FAKE_MOCK_STATUS="503")
        self.assertNotEqual(bad.returncode, 0)
        for args in ("GET /etc/passwd", "GET '/_mock/x y'", "DELETE /_mock/reset"):
            self.assertEqual(self.lib(f"andromeda_mock_control mock {args}").returncode, 2, args)

    def test_the_test_image_adds_only_the_ca(self):
        self.set_state()
        ca = self.tmp / "mock-ca.crt"
        ca.write_text("-----BEGIN CERTIFICATE-----\n")
        out = self.lib(f'andromeda_test_image ghcr.io/x/andromeda:sha-1 "{ca}" andromeda-under-test')
        self.assertEqual(out.returncode, 0, out.stderr)
        [build] = self.get_state()["builds"]
        args = build["args"]
        self.assertEqual(args[args.index("-f") + 1], str(ROOT / "tests/images/Containerfile.test"))
        self.assertIn("ANDROMEDA_IMAGE=ghcr.io/x/andromeda:sha-1", args)
        self.assertEqual(args[args.index("-t") + 1], "andromeda-under-test")
        self.assertEqual(build["context"], ["andromeda-mock-ca.crt"])
        self.assertNotEqual(self.lib(f'andromeda_test_image img "{self.tmp / "none"}" t').returncode, 0)

    def test_lisa_turn_is_defined(self):
        # tests/ci/test_lisa_turn.py drives it against a fake LISA.
        self.assertEqual(bash(". tests/lib/lisa.sh; lisa_turn_ready").returncode, 0)
        out = bash(". tests/lib/lisa.sh; lisa_turn x")
        self.assertEqual(out.returncode, 2)
        self.assertIn("usage", out.stderr)


class ContainerfileTestImage(unittest.TestCase):
    def test_it_only_adds_the_ca(self):
        text = (ROOT / "tests/images/Containerfile.test").read_text()
        lines = [line for line in text.splitlines() if line and not line.startswith("#")]
        self.assertEqual(lines[0], "ARG ANDROMEDA_IMAGE")
        self.assertEqual(lines[1], "FROM ${ANDROMEDA_IMAGE}")
        self.assertEqual(
            lines[2], "COPY andromeda-mock-ca.crt /usr/local/share/ca-certificates/andromeda-mock-ca.crt"
        )
        self.assertEqual(lines[3], "RUN update-ca-certificates")
        self.assertFalse(any(line.startswith(("USER", "ENTRYPOINT", "CMD", "ENV")) for line in lines))


if __name__ == "__main__":
    unittest.main()
