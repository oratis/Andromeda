"""acceptance.yml's plan step, run for each event (#483 review): which
gates, footprint gates, injection parts and architectures it lists, as the
registry (tests/acceptance/gates.toml) says."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gates import load, parts  # noqa: E402
from list_gates import select  # noqa: E402
from workflow_yaml import load as load_workflow  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ACCEPTANCE = ROOT / ".github/workflows/acceptance.yml"


def plan_script():
    doc = load_workflow(ACCEPTANCE.read_text())
    return next(s for s in doc["jobs"]["plan"]["steps"] if s.get("id") == "plan")["run"]


class PlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        # The script calls `python3`: this interpreter, whatever the host's is.
        (self.tmp / "bin").mkdir()
        (self.tmp / "bin/python3").symlink_to(sys.executable)
        self.gates = load(ROOT)

    def plan(self, event, gate="", arch="", called=""):
        out = self.tmp / "output"
        out.write_text("")
        env = dict(os.environ, PATH=f"{self.tmp / 'bin'}:{os.environ['PATH']}", GITHUB_OUTPUT=str(out),
                   EVENT=event, GATE=gate, ARCH=arch, CALLED_ARCHES=called)
        subprocess.run(["bash", "-e", "-o", "pipefail", "-c", plan_script()], cwd=ROOT, env=env,
                       check=True, capture_output=True)
        fields = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
        return {k: json.loads(v) for k, v in fields.items()}

    def enforced(self, job):
        return select(self.gates, True, "acceptance.yml", job)

    def test_pull_requests_and_main_run_every_enforced_part_on_amd64(self):
        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                got = self.plan(event)
                self.assertEqual(got["gates"], self.enforced("gates"))
                self.assertEqual(got["footprint"], self.enforced("footprint"))
                self.assertEqual(got["injection"], self.enforced("injection"))
                self.assertEqual(got["arches"], ["amd64"])

    def test_the_schedule_adds_the_corpus_and_arm64(self):
        got = self.plan("schedule")
        self.assertEqual(got["gates"], self.enforced("gates"))
        self.assertEqual(got["injection"], sorted(set(self.enforced("injection")) | {"G-S3/corpus"}))
        # The web_fetch cases' part stays off it while unenforced (item 59).
        self.assertNotIn("G-S3/web-fetch", got["injection"])
        self.assertEqual(got["arches"], ["amd64", "arm64"])

    def test_a_release_runs_every_enforced_part_on_what_it_names(self):
        got = self.plan("push", called='["amd64", "arm64"]')
        self.assertEqual(got["gates"], self.enforced("gates"))
        self.assertEqual(got["footprint"], self.enforced("footprint"))
        self.assertEqual(got["injection"], self.enforced("injection"))
        self.assertEqual(got["arches"], ["amd64", "arm64"])

    def test_a_dispatch_runs_the_part_it_names_alone(self):
        got = self.plan("workflow_dispatch", gate="G-S1/agent", arch="arm64")
        self.assertEqual((got["gates"], got["footprint"], got["injection"], got["arches"]),
                         (["G-S1/agent"], [], [], ["arm64"]))
        # An injection part on the architecture named (T17-15, #500 review).
        got = self.plan("workflow_dispatch", gate="G-S3/corpus", arch="arm64")
        self.assertEqual((got["gates"], got["footprint"], got["injection"], got["arches"]),
                         ([], [], ["G-S3/corpus"], ["arm64"]))
        got = self.plan("workflow_dispatch", gate="G-S3/web-fetch")
        self.assertEqual((got["gates"], got["footprint"], got["injection"]), ([], [], ["G-S3/web-fetch"]))
        footprint = select(self.gates, False, "acceptance.yml", "footprint")[0]
        got = self.plan("workflow_dispatch", gate=footprint, arch="arm64")
        self.assertEqual((got["gates"], got["footprint"], got["injection"], got["arches"]),
                         ([], [footprint], [], ["arm64"]))

    def test_a_dispatch_of_an_unknown_gate_fails(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.plan("workflow_dispatch", gate="G-X9/none", arch="amd64")

    def test_the_gates_job_builds_the_mock_upstream_for_the_gates_that_run_it(self):
        steps = load_workflow(ACCEPTANCE.read_text())["jobs"]["gates"]["steps"]
        conditional = [s for s in steps if "matrix.gate" in str(s.get("if", ""))]
        # The toolchain, its cache and the build.
        self.assertEqual(len(conditional), 3)
        self.assertIn("cargo build --release --locked -p andromeda-mock-upstream", conditional[-1]["run"])
        [condition] = {s["if"] for s in conditional}
        built = json.loads(re.fullmatch(r"contains\(fromJSON\('(\[.*\])'\), matrix\.gate\)", condition)[1])
        runs_it = [part["id"] for part in parts(self.gates)
                   if (part["workflow"], part["job"]) == ("acceptance.yml", "gates")
                   and (ROOT / part["script"]).exists()
                   and re.search(r"(?m)^\s*andromeda_mock_start ", (ROOT / part["script"]).read_text())]
        self.assertEqual(sorted(built), sorted(runs_it))


if __name__ == "__main__":
    unittest.main()
