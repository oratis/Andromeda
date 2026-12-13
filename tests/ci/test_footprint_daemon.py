"""tests/footprint/measure-daemon.py: what makes its idle run a gate on the
kernel that ships. The run itself needs root and a native Linux Docker host
(the m0-footprint workflow); these check its judgements."""
import contextlib
import importlib.util
import io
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


class WindowTests(unittest.TestCase):
    """#391 review: the window measures LISA serving, the same processes
    throughout, and the uploaded report never holds LISA's web token."""

    PS = ("    1     0 /usr/bin/andromeda-init\n"
          "    8     0 /usr/bin/andromeda-sandbox spawner --config /etc/andromeda/andromedad.toml\n"
          "   24   950 /usr/bin/andromedad --config /etc/andromeda/andromedad.toml\n"
          "   40   951 /usr/lib/andromeda/node/bin/node --max-old-space-size=256 "
          "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js serve --web --host 127.0.0.1\n")

    def test_one_andromedad_and_one_lisa_server(self):
        self.assertEqual(measure_daemon.watched(self.PS, "950", "951"), {"andromedad": "24", "lisa": "40"})
        # Not LISA's server: a hand-run /usr/bin/lisa, or one as another account.
        hand = self.PS + "   77   951 /usr/lib/andromeda/node/bin/node /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js chat\n"
        self.assertEqual(measure_daemon.watched(hand, "950", "951")["lisa"], "40")
        for broken in (self.PS.replace("   951 ", "  1000 "),              # LISA as the wrong account
                       self.PS + self.PS.splitlines()[3] + "\n",            # two LISA servers
                       "\n".join(self.PS.splitlines()[:3])):                # no LISA
            with self.assertRaises(RuntimeError):
                measure_daemon.watched(broken, "950", "951")

    def test_the_token_is_read_and_kept_out_of_the_report(self):
        token = measure_daemon.token_from_environ(b"HOME=/x\0LISA_WEB_TOKEN=s3cret-token\0PATH=/bin\0")
        self.assertEqual(token, "s3cret-token")
        self.assertIsNone(measure_daemon.token_from_environ(b"HOME=/x\0"))
        clean = {"idle": {"samples": 1}, "doctor": "posture ok"}
        self.assertEqual(measure_daemon.leaked(clean, [token, None]), [])
        dirty = dict(clean, service_logs=f"LISA_WEB_TOKEN={token}")
        self.assertEqual(measure_daemon.leaked(dirty, [token]), [token])

    def test_main_withholds_a_report_that_holds_the_token(self):
        def fake_measure(args, report, secrets):
            secrets.append("s3cret-token")
            report["service_logs"] = "… s3cret-token …"
        argv = ["measure-daemon.py", "--image", "i", "--sampler", "s", "--commit", "c"]
        out = io.StringIO()
        with mock.patch.object(measure_daemon, "measure", fake_measure), \
                mock.patch.object(measure_daemon.sys, "argv", argv), \
                mock.patch.object(measure_daemon.sys, "platform", "linux"), \
                mock.patch.object(measure_daemon.os, "geteuid", return_value=0), \
                contextlib.redirect_stdout(out):
            status = measure_daemon.main()
        self.assertEqual(status, 1)
        self.assertNotIn("s3cret-token", out.getvalue())
        self.assertIn("withheld", out.getvalue())


if __name__ == "__main__":
    unittest.main()
