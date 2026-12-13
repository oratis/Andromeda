"""tests/footprint/measure-daemon.py: what makes its idle run a gate on the
kernel that ships. The run itself needs root and a native Linux Docker host
(the m0-footprint workflow); these check its judgements."""
import importlib.util
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
FOOTPRINT = ROOT / "tests/footprint"
sys.path.insert(0, str(FOOTPRINT))
spec = importlib.util.spec_from_file_location("measure_daemon", FOOTPRINT / "measure-daemon.py")
measure_daemon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure_daemon)

BUDGETS = tomllib.loads((FOOTPRINT / "budgets.toml").read_text())
IDLE = BUDGETS["idle"]["cli"]
MIB = 1 << 20


def docker(ps, uid="950"):
    """`output` as the container answers: its processes, the kernel account."""
    def answer(*command, timeout=30):
        if command[-3:] == ("id", "-u", "andromeda"):
            return uid
        if "ps" in command:
            return ps
        raise AssertionError(command)
    return answer


INIT = "    0 /usr/bin/andromeda-init\n    0 /usr/bin/andromeda-sandbox spawner\n"
V2 = "  950 /usr/bin/andromedad --config /etc/andromeda/andromedad.toml\n"
LISA = "  951 /usr/lib/andromeda/node/bin/node /usr/lib/andromeda/lisa/current/dist/cli.js serve\n"


class KernelArgvTests(unittest.TestCase):
    def argv(self, ps, **kw):
        with mock.patch.object(measure_daemon, "output", docker(ps, **kw)):
            return measure_daemon.kernel_argv("cid")

    def test_the_v2_kernel_on_its_deployment_file(self):
        self.assertEqual(self.argv(INIT + V2 + LISA), "/usr/bin/andromedad --config /etc/andromeda/andromedad.toml")

    def test_the_v01_task_api_is_refused(self):
        # What the job measured until 2026-12-13 (T03-17's finding): no --config.
        v01 = "  950 /usr/bin/andromedad --auth-token-file /state/token --state-dir /state/store\n"
        with self.assertRaisesRegex(RuntimeError, "does not run on /etc/andromeda/andromedad.toml"):
            self.argv(INIT + v01 + LISA)

    def test_one_kernel_as_the_kernel_account(self):
        with self.assertRaisesRegex(RuntimeError, "expected one andromedad, found 0"):
            self.argv(INIT + LISA)
        with self.assertRaisesRegex(RuntimeError, "expected one andromedad, found 2"):
            self.argv(INIT + V2 + V2 + LISA)
        with self.assertRaisesRegex(RuntimeError, "not the kernel account"):
            self.argv(INIT + V2.replace("  950", "    0") + LISA)
        # A launcher naming andromedad among its arguments is not andromedad.
        launcher = "    0 /usr/bin/andromeda-sandbox run --spec kernel-daemon /usr/bin/andromedad\n"
        self.assertTrue(self.argv(INIT + launcher + V2 + LISA).startswith("/usr/bin/andromedad "))


class BudgetTests(unittest.TestCase):
    def observed(self, **groups):
        pss = {"base": 100 * MIB, "kernel": 30 * MIB, "harness": 200 * MIB, "tool": 0}
        pss.update(groups)
        return {"working_set_bytes": 400 * MIB, "cpu_percent_of_one_core": 0.5, "group_pss_bytes": pss}

    def test_the_kernel_budget_is_50_mib(self):
        kernel = next(g["pss_bytes"] for g in IDLE["groups"] if g["name"] == "kernel")
        self.assertEqual(kernel, 50 * MIB)
        self.assertEqual(measure_daemon.exceeded_budgets(self.observed(kernel=kernel), IDLE), [])
        self.assertEqual(measure_daemon.exceeded_budgets(self.observed(kernel=kernel + 1), IDLE), ["kernel PSS"])

    def test_every_target(self):
        observed = self.observed(harness=IDLE["groups"][1]["pss_bytes"] + 1)
        observed["working_set_bytes"] = IDLE["working_set_bytes"] + 1
        observed["cpu_percent_of_one_core"] = IDLE["cpu_percent_of_one_core"] + 0.1
        self.assertEqual(measure_daemon.exceeded_budgets(observed, IDLE),
                         ["working_set_bytes", "cpu_percent_of_one_core", "harness PSS"])


if __name__ == "__main__":
    unittest.main()
