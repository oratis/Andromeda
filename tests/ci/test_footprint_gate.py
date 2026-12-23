"""Tests for tests/footprint/run-footprint.sh's gate mode and gate-fields.py
(G-A1, G-A2; T17 §4.5, T17-8)."""
import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("gate_fields", ROOT / "tests/footprint/gate-fields.py")
gate_fields = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate_fields)
MIB = 1024 * 1024

GOOD = {"schema": 2, "arch": "amd64", "exceeded_targets": [], "watch_exceeded": [],
        "idle": {"working_set_bytes": 81 * MIB, "cpu_percent_of_one_core": 0.38,
                 "group_pss_bytes": {"kernel": 17 * MIB, "harness": 129 * MIB, "base": 7 * MIB}}}


class GateFieldsTests(unittest.TestCase):
    def test_a_reading_within_the_targets_passes(self):
        verdict, fields = gate_fields.fields(GOOD)
        self.assertEqual(verdict, "ok")
        self.assertIn(("kernel_pss_mib", "17.0"), fields)
        self.assertIn(("working_set_mib", "81.0"), fields)

    def test_what_fails_the_gate(self):
        for report, needle in [
            (dict(GOOD, exceeded_targets=["kernel PSS"]), ("exceeded", "kernel PSS")),
            (dict(GOOD, error="LISA did not answer\n/healthz"), ("error", "LISA did not answer /healthz")),
            ({"schema": 2}, ("error", "no idle reading")),
        ]:
            verdict, fields = gate_fields.fields(report)
            self.assertEqual(verdict, "fail", report)
            self.assertIn(needle, fields)

    def test_the_failure_output_names_what_is_over(self):
        budgets = {"calibrated": True, "idle": {"cli": {
            "working_set_bytes": 600 * MIB, "cpu_percent_of_one_core": 1.0,
            "groups": [{"name": "kernel", "pss_bytes": 50 * MIB}, {"name": "harness", "pss_bytes": 350 * MIB}]}}}
        report = dict(GOOD, idle=dict(GOOD["idle"], group_pss_bytes={"kernel": 62 * MIB, "harness": 129 * MIB}))
        text = gate_fields.table(report, budgets)
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("ANDROMEDA_FOOTPRINT_FAILED phase=idle profile=cli form=container arch=amd64"))
        self.assertIn("calibrated=true", lines[0])
        over = [l for l in lines if l.strip().startswith("kernel")]
        self.assertEqual(len(over), 1)
        self.assertIn("+12.0 MiB", over[0])
        self.assertFalse(any(l.strip().startswith("harness") for l in lines), "only what is over")

    def test_the_summary_shows_the_watch_layer(self):
        text = gate_fields.summary(dict(GOOD, watch_exceeded=["harness PSS"]))
        self.assertIn("### Footprint (amd64)", text)
        self.assertIn("kernel_pss_mib 17.0", text)
        self.assertIn("harness PSS", text)
        self.assertIn("nothing", gate_fields.summary(GOOD))

    def test_the_watch_layer_warns_without_failing(self):
        verdict, fields = gate_fields.fields(dict(GOOD, watch_exceeded=["harness PSS"]))
        self.assertEqual(verdict, "ok")
        self.assertIn(("watch", "harness PSS"), fields)


class GateModeTests(unittest.TestCase):
    """run-footprint.sh under run.sh: G-A1 from measure-daemon.py's report
    (a fake sudo stands in for it), G-A2's parts as named pending skips."""

    def run_gate(self, gate, report=None, status=0):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        sudo = bin_dir / "sudo"
        sudo.write_text("#!/usr/bin/env bash\n"
                        f"cat {base / 'report.json'}\nexit {status}\n")
        sudo.chmod(sudo.stat().st_mode | stat.S_IEXEC)
        if report is not None:
            (base / "report.json").write_text(json.dumps(report))
        sampler = base / "sampler"
        sampler.write_text("#!/bin/sh\n")
        sampler.chmod(0o755)
        out = base / "gate.json"
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", ANDROMEDA_GATE=gate,
                   ANDROMEDA_IMAGE="andromeda:cli-amd64", ANDROMEDA_ARCH="amd64",
                   ANDROMEDA_REPORT_JSON=str(out), ANDROMEDA_FOOTPRINT_SAMPLER=str(sampler))
        done = subprocess.run(["tests/footprint/run-footprint.sh"], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=60)
        records = [json.loads(l) for l in out.read_text().splitlines()] if out.exists() else []
        return done, records

    def test_g_a1_passes_on_a_good_reading(self):
        done, records = self.run_gate("G-A1", GOOD)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([(r["gate"], r["result"]) for r in records], [("G-A1", "ok")])
        self.assertEqual(records[0]["fields"]["kernel_pss_mib"], "17.0")

    def test_g_a1_fails_on_exceeded_targets_or_an_error(self):
        # The last: measure-daemon.py failed though its report looks clean.
        for report, status in [(dict(GOOD, exceeded_targets=["kernel PSS"]), 0),
                               (dict(GOOD, error="the container stopped"), 1),
                               (GOOD, 1)]:
            done, records = self.run_gate("G-A1", report, status)
            self.assertEqual(done.returncode, 1, report)
            self.assertEqual([(r["gate"], r["result"]) for r in records], [("G-A1", "fail")])

    def test_g_a2_parts_are_named_pending_skips(self):
        for gate, needle in [("G-A2/clone-and-test", "the workload"), ("G-A2/headless-browser", "T17-11")]:
            done, records = self.run_gate(gate)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(records[0]["result"], "skip")
            self.assertEqual(records[0]["fields"]["reason"], "pending")
            self.assertIn(needle, json.dumps(records[0]["fields"]))

    def test_an_unknown_gate_is_a_usage_error(self):
        done, records = self.run_gate("G-X9")
        self.assertEqual(done.returncode, 2)
        self.assertEqual(records, [])


if __name__ == "__main__":
    unittest.main()
