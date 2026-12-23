"""The upgrade test (tests/images/test-upgrade.sh, upgrade.py) against made-up
containers: it passes when everything comes along, and names what does not."""

import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests/images/test-upgrade.sh"
spec = importlib.util.spec_from_file_location("upgrade", ROOT / "tests/images/upgrade.py")
upgrade = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrade)

OLD, NEW = "released:0.2.0", "candidate:0.2.1"


class Engine:
    """`docker` with two volumes shared by every container. `fault` is
    (role, what): what goes wrong in that container."""

    def __init__(self, fault=(None, None)):
        self.fault, self.calls, self.time = fault, [], 0.0
        self.volume = {"generation": 1, "records": 5, "key": None, "schedule": None, "note": ""}
        self.images, self.chats = {}, 0

    def faulty(self, name, what):
        return name.endswith(f"-{self.fault[0]}") and self.fault[1] == what

    def sleep(self, seconds):
        self.time += seconds

    def clock(self):
        return self.time

    def __call__(self, *args, stdin=None):
        self.calls.append(args)
        done = self.answer(args, stdin)
        return done if isinstance(done, tuple) else (0, done, "")

    def answer(self, args, stdin):
        volume = self.volume
        if args[0] == "run":
            name = args[args.index("--name") + 1]
            self.images[name] = args[-1]
            volume["generation"] += 1     # the factory layer of this image
            volume["records"] += 3
            for what, change in [("key", {"key": None}), ("schedule", {"schedule": "other"}), ("note", {"note": ""}),
                                 ("older", {"generation": 1}), ("audit_cut", {"records": 0})]:
                if self.faulty(name, what):
                    volume.update(change)
            return "id\n"
        if args[0] == "inspect":
            name = args[-1]
            if "Running" in args[2]:
                return "false\n" if self.faulty(name, "stopped") else "true\n"
            return "137\n" if self.faulty(name, "killed") else "0\n"
        if args[0] == "logs":
            return "the last log line\n"
        if args[0] == "stop":
            return ""
        assert args[0] == "exec", args
        rest = [a for a in args[1:] if a != "-i"]
        name, command = rest[0], rest[1:]
        if command == ["andromeda", "--quiet", "whoami"]:
            return (3, "", "") if self.faulty(name, "stopped") or self.faulty(name, "silent") else ""
        if command[:3] == ["andromeda", "keys", "add"]:
            assert stdin == upgrade.KEY and upgrade.KEY not in args
            volume["key"] = "openai_api_key"
            return ""
        if command[0] == "/usr/bin/python3":
            assert command[-2] == upgrade.SCHEDULE_PATH
            volume["schedule"], volume["generation"] = upgrade.SCHEDULE, volume["generation"] + 1
            return (1, "", "the change is awaiting_approval, not approved") if self.faulty(name, "asks") else ""
        if command[0] == "cat":
            if command[1].endswith("/generations/current"):
                return f"{volume['generation']}\n"
            return volume["schedule"] if command[1].endswith(upgrade.SCHEDULE_PATH) else volume["note"]
        if command[:2] == ["andromeda", "exec"]:
            if self.faulty(name, "sandbox"):
                return 126, "", "the sandbox is not available"
            volume["records"] += 1
            volume["note"] = (volume["note"] if ">>" in command[-1] else "") + "agent\n"
            return ""
        if command == ["andromeda", "chat"]:
            self.chats += 1
            return (1, "", "LISA is not ready") if self.faulty(name, "chat") or self.chats < 3 else "ready"
        if command == ["andromeda", "--version"]:
            return f"andromeda {self.images[name].split(':')[1]}\n"
        assert command[:2] == ["andromeda", "--json"], args
        if command[2:] == ["keys", "list"]:
            return json.dumps({"secrets": [{"name": volume["key"]}] if volume["key"] else []})
        if command[2:] == ["audit", "verify"]:
            if self.faulty(name, "audit_broken"):
                return 8, json.dumps({"ok": False}), ""
            return json.dumps({"ok": True, "records": volume["records"]})
        if command[2:] == ["doctor"]:
            failing = ["posture.lisa_web"] + (["storage"] if self.faulty(name, "doctor") else [])
            # While the services start, one more fails.
            failing += ["services"] if sum(c == args for c in self.calls) == 1 else []
            return 8, json.dumps({"checks": [{"name": n, "status": "fail"} for n in failing]
                                  + [{"name": "daemon", "status": "pass"}]}), ""
        raise AssertionError(args)


class Upgrade(unittest.TestCase):
    def run_test(self, fault=(None, None)):
        engine, out, err = Engine(fault), io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = upgrade.test(NEW, OLD, "unit", run=engine, clock=engine.clock, sleep=engine.sleep)
        return status, out.getvalue(), err.getvalue(), engine

    def test_everything_comes_along_both_ways(self):
        status, out, err, engine = self.run_test()
        self.assertEqual((status, err), (0, ""))
        self.assertRegex(out, r"^ANDROMEDA_TEST_UPGRADE_OK from=0\.2\.0 to=0\.2\.1 generation=4 back=5 audit_records=\d+\n$")
        runs = [c for c in engine.calls if c[0] == "run"]
        self.assertEqual([c[-1] for c in runs], [OLD, NEW, OLD])
        volumes = [[a for a in c if a.startswith("unit-") and ":" in a] for c in runs]
        self.assertEqual(volumes, [["unit-state:/var/lib/andromeda", "unit-ws:/workspace"]] * 3)
        # Each is stopped before the next one starts: one writer per volume.
        self.assertEqual([c[0] for c in engine.calls if c[0] in ("run", "stop")], ["run", "stop"] * 3)
        self.assertEqual(engine.volume["note"], "agent\n" * 3)

    def test_what_does_not_come_along_is_named(self):
        for role in ("upgraded", "back"):
            for what, needle in [
                ("silent", "andromedad does not answer (after 90 s)"),
                ("stopped", "the container stopped before andromedad answered"),
                ("older", "is current, older than"),
                ("schedule", "the applied change is not in effect"),
                ("key", "the stored keys are [], not the one that was entered"),
                ("note", "/workspace/upgrade.txt says []"),
                ("sandbox", "a sandboxed command failed with status 126: the sandbox is not available"),
                ("audit_broken", "audit verify failed with status 8"),
                ("audit_cut", "audit records, not more than"),
                ("doctor", "doctor fails storage, which did not fail before (after 120 s)"),
                ("killed", "exit status 137 on docker stop"),
            ]:
                with self.subTest(role=role, what=what):
                    status, out, err, _ = self.run_test((role, what))
                    self.assertEqual((status, out), (1, ""))
                    self.assertIn(f"test-upgrade: {role}: ", err)
                    self.assertIn(needle, err)
                    self.assertIn(f"docker logs --tail 60 unit-{role}:\n    the last log line", err)

    def test_the_rest(self):
        for fault, needle in [(("upgraded", "chat"), "`andromeda chat` exits 1: LISA is not ready (after 120 s)"),
                              (("released", "asks"), "the change failed with status 1: the change is awaiting_approval")]:
            with self.subTest(fault=fault):
                status, _, err, _ = self.run_test(fault)
                self.assertEqual(status, 1)
                self.assertIn(needle, err)
        # The released image is not asked for `andromeda chat`: 0.2.0 has none.
        engine = self.run_test()[3]
        self.assertEqual({c[1] for c in engine.calls if c[-1] == "chat"}, {"unit-upgraded"})


class Script(unittest.TestCase):
    """test-upgrade.sh: what it starts from, and that it cleans up."""

    def run_script(self, *args, **env):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, body in [("docker", 'echo "$*" >> "$LOG"\n[ "$1 $2 $NO_IMAGE" != "image inspect $3" ]\n'),
                               ("python", 'echo "python $*" >> "$LOG"\nexit ${STATUS:-0}\n')]:
                (tmp / name).write_text(f"#!/bin/sh\n{body}")
                (tmp / name).chmod(0o755)
            (tmp / "log").touch()
            env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}", LOG=str(tmp / "log"),
                       PYTHON=str(tmp / "python"), ANDROMEDA_TEST_PREFIX="unit", **env)
            done = subprocess.run(["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)
            return done, (tmp / "log").read_text().splitlines()

    def test_the_release_is_pinned_pulled_and_everything_is_removed(self):
        released = re.search(r"^readonly RELEASED=(\S+)$", SCRIPT.read_text(), re.M)[1]
        self.assertRegex(released, r"^ghcr\.io/oratis/andromeda@sha256:[0-9a-f]{64}$")
        for status in (0, 1):
            done, log = self.run_script(NEW, NO_IMAGE=released, STATUS=str(status))
            self.assertEqual(done.returncode, status, done.stderr)
            self.assertIn(f"pull --quiet {released}", log)
            [run] = [line for line in log if line.startswith("python ")]
            prefix = run.split("--prefix ")[1]
            self.assertIn(f"--image {NEW} --released {released}", run)
            after = log[log.index(run) + 1:]
            self.assertEqual(after, [f"rm --force --volumes {prefix}-{n}" for n in ("released", "upgraded", "back")]
                             + [f"volume rm --force {prefix}-{n}" for n in ("state", "ws")])

    def test_usage_and_a_missing_image(self):
        self.assertEqual(self.run_script()[0].returncode, 2)
        self.assertEqual(self.run_script("a", "b", "c")[0].returncode, 2)
        done, log = self.run_script(NEW, NO_IMAGE=NEW)
        self.assertEqual(done.returncode, 1)
        self.assertFalse([line for line in log if line.startswith(("pull", "volume create", "python"))])


if __name__ == "__main__":
    unittest.main()
