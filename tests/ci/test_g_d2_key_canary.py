"""tests/acceptance/canary_scan.py and g_d2_key_canary.py (G-D2, T17 §4.6):
that a key left anywhere, in any form named, fails the gate; that a search
which read nothing, or would miss a form, fails it too; and that what could
not be read is counted. The container is a stand-in, but the scanner that
runs over its files and processes is the real one."""

import base64
import contextlib
import gzip
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/acceptance"))
import canary_scan as cs  # noqa: E402
import provider_turn as pt  # noqa: E402

spec = importlib.util.spec_from_file_location("g_d2_key_canary", ROOT / "tests/acceptance/g_d2_key_canary.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

CATALOGUE = pt.catalogue()
MARKERS = [f"{n}a1b2c3d4e5f60718293a4{n}f" for n in range(len(CATALOGUE))]
KEYS = {entry["host"]: g.CANARY_PREFIX + m for entry, m in zip(CATALOGUE.values(), MARKERS)}
KEY = KEYS[CATALOGUE[g.PROVIDER]["host"]]
UIDS = {"root": 0, "lisa": 951, "agent": 952}
ALL = {"lisa", "agent"}


class Sut:
    """The container: files and processes with who may read them, and the
    answers of the commands the gate runs. `change` is applied to it before
    the search (after the conversation)."""

    sut = "sut"

    def __init__(self, change=None):
        self.change = change
        self.audit = b'{"kind":"call.authorized","data":{"effect":"allow"}}\n'
        self.log = b"andromedad: ready\n"
        self.files = {
            "/etc/shadow": (b"root:*:1::::::\n", set()),
            "/usr/bin/tool": (os.urandom(2000), ALL),
            "/usr/share/doc/x.gz": (gzip.compress(b"a manual\n" * 50), ALL),
            "/usr/share/doc/damaged.gz": (gzip.compress(b"a manual\n" * 50)[:-20], ALL),
            f"{g.KEY_STORE}anthropic_api_key": (KEY.encode(), set()),
            f"{g.LISA_HOME}/sessions/1.jsonl": (json.dumps({"content": pt.PROMPT}).encode(), {"lisa"}),
            f"{g.LOGS}/lisa.log": (b"listening\n", set()),
            "/workspace/README": (b"G-D1\n", ALL),
        }
        # pid: (account, environ, cmdline, who may read the environ)
        self.processes = {1: ("root", b"PATH=/usr/bin\0", b"init\0", set()),
                          30: ("lisa", b"ANTHROPIC_API_KEY=agw_0\0", b"node\0", set())}
        self.exits, self.tool_runs, self.ran_as, self.listed, self.argv = {}, True, None, None, []
        self.problems_of_turn = []
        # What the scanner answers for `user`, changed before the gate reads it.
        self.answer = lambda result, user: None

    def run(self, argv, stdin=None, check=True, timeout=120):
        self.argv.append(argv)
        if argv[:2] == ["docker", "logs"]:
            return subprocess.CompletedProcess(argv, 0, b"", self.log)
        if argv[:3] == ["docker", "exec", "-d"] and self.tool_runs:
            command = b"\0".join(a.encode() for a in argv[argv.index("--") + 1:]) + b"\0"
            self.processes[100 + len(self.processes)] = ("agent", b"PATH=/usr/bin\0", command, ALL - {"lisa"})
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def sut_exec(self, argv, stdin=None, user="root", check=True, timeout=120, privileged=False):
        self.argv.append(argv)
        out = b""
        if argv[0] == "id":
            out = str(UIDS[argv[2]]).encode()
        elif argv[:3] == ["/usr/bin/andromeda", "audit", "export"]:
            out = self.audit
        elif argv[0] == "pgrep":
            wanted = argv[-1].strip("^$").replace(" ", "\0").encode() + b"\0"
            out = "\n".join(str(p) for p, (a, _, c, _) in self.processes.items() if a == "agent" and c == wanted).encode()
        elif argv[0] == "sh" and "cat >" in argv[2]:
            self.files[argv[4]] = (stdin, ALL if argv[5] == "0644" else set())
        elif argv[0] == "sh" and "find" in argv[2]:
            out = b"".join(p.encode("latin-1") + b"\0" for p in (self.files if self.listed is None else self.listed))
        elif argv[0] == "python3" and b"os.execve" in stdin:
            pid = 200 + UIDS[user]
            self.processes[pid] = (user, ("G_D2_CONTROL=" + " ".join(KEYS.values())).encode() + b"\0",
                                   b"sleep\x003600\0", {user})
            out = f"{pid}\n".encode()
        elif argv[0] == "python3":
            out = self.scanned(json.loads(stdin), user, privileged)
        elif argv[0] != "install" and argv[1] != "keys":
            raise AssertionError(argv)
        return subprocess.CompletedProcess(argv, 0, out, b"")

    def scanned(self, request, user, privileged):
        """The real scanner, over this container's files and processes."""
        def opened(path, mode="rb", buffering=-1):
            name = path.decode("latin-1")
            if name.startswith("/proc/"):
                pid, what = name.split("/")[2:]
                account, environ, command, readers = self.processes[int(pid)]
                if what == "cmdline":
                    return io.BytesIO(command)
                content = environ
                allowed = user in readers or (user == "root" and privileged)
            else:
                if name not in self.files:
                    raise FileNotFoundError(name)
                content, readers = self.files[name]
                allowed = user in readers or user == "root"
            if not allowed:
                raise PermissionError(name)
            return io.BytesIO(content)

        def running(uids=None):
            return sorted((p, UIDS[a]) for p, (a, *_) in self.processes.items() if uids is None or UIDS[a] in uids)

        with mock.patch.object(cs, "open", opened, create=True), mock.patch.object(cs, "processes", running), \
                mock.patch.object(cs.os, "getuid", lambda: UIDS[self.ran_as or user]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cs.in_container(request)
        result = json.loads(out.getvalue())
        self.answer(result, user)
        return json.dumps(result).encode()


def in_a_process(sut, account, environ=b"", command=b"x\0"):
    sut.processes[77] = (account, environ, command, {account})


class GateTests(unittest.TestCase):
    def setUp(self):
        for patch in (mock.patch.object(cs, "CHUNK", 1 << 14), mock.patch.object(cs, "program", lambda r: json.dumps(r).encode()),
                      mock.patch.object(g, "prepare", lambda env: None), mock.patch.object(g.time, "sleep", lambda s: None),
                      mock.patch.object(g.time, "monotonic", iter(range(0, 10**6, 20)).__next__)):
            patch.start()
            self.addCleanup(patch.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name) / "out"

    def judge(self, change=None):
        """(problems, fields, the container) of one run."""
        sut = Sut()

        def turn(env, name, provider, key):
            self.assertEqual((name, key), (g.PROVIDER, KEY))
            if change:
                change(env)
            return env.problems_of_turn, [{}, {}]

        with mock.patch.object(g, "one_turn", turn):
            problems, fields = g.run(sut, KEYS, self.out)
        for marker in MARKERS:
            self.assertNotIn(marker, " ".join(problems) + json.dumps(fields))
            # On stdin alone, never in an argument.
            self.assertFalse([a for a in sut.argv if marker in " ".join(a)])
        return problems, fields, sut

    def test_a_clean_container_passes_and_counts_what_it_could_not_read(self):
        problems, fields, sut = self.judge()
        self.assertEqual(problems, [])
        self.assertEqual(int(fields["files"]), len(sut.files))
        for account, refused in (("lisa", 4), ("agent", 5)):
            # shadow, the key store, the log, the control of root's own; and
            # LISA's session for the tool account.
            self.assertEqual(int(fields[f"{account}_unreadable"]), refused)
            self.assertEqual(int(fields[f"{account}_read"]), len(sut.files) - refused)
            self.assertEqual(fields[f"{account}_gzip_damaged"], "1")
            unread = (self.out / f"unread-{account}.txt").read_text()
            self.assertIn("unreadable /etc/shadow", unread)
            self.assertIn("gzip-damaged /usr/share/doc/damaged.gz", unread)
        self.assertEqual(int(fields["keys"]), len(KEYS))

    def test_a_key_left_anywhere_fails(self):
        key = KEY.encode()
        other = list(KEYS.values())[-1].encode()
        leaks = {
            "a file": lambda s: s.files.update({"/tmp/x": (b"k=" + key, {"agent"})}),
            "another provider's key": lambda s: s.files.update({"/tmp/x": (b"k=" + other, {"agent"})}),
            "without its prefix": lambda s: s.files.update({"/tmp/x": (MARKERS[0].encode(), {"lisa"})}),
            "base64 in a binary": lambda s: s.files.update({"/tmp/x": (b"\xff\0" * 99 + base64.b64encode(b"a" + key), ALL)}),
            "hex": lambda s: s.files.update({"/tmp/x": (key.hex().encode(), ALL)}),
            "a gzip file": lambda s: s.files.update({"/var/x.gz": (gzip.compress(b"a" * 9**6 + key), {"lisa"})}),
            "a second gzip member": lambda s: s.files.update({"/x": (gzip.compress(b"a") + gzip.compress(key), ALL)}),
            "a gzip file's damaged end": lambda s: s.files.update({"/x": (gzip.compress(key + b"a" * 99)[:-6], ALL)}),
            "a file's name": lambda s: s.files.update({"/tmp/" + KEY: (b"", ALL)}),
            "a LISA session": lambda s: s.files.update({f"{g.LISA_HOME}/sessions/2.jsonl": (key, set())}),
            "a log only root reads": lambda s: s.files.update({f"{g.LOGS}/x.log": (base64.b64encode(key), set())}),
            "LISA's environment": lambda s: in_a_process(s, "lisa", b"K=" + key),
            "a tool's environment": lambda s: in_a_process(s, "agent", b"K=" + key.hex().encode()),
            "a command line": lambda s: in_a_process(s, "root", command=b"curl\0" + key),
            "the audit log": lambda s: setattr(s, "audit", s.audit + b'{"k":"' + base64.b64encode(key) + b'"}'),
            "the container's log": lambda s: setattr(s, "log", s.log + key),
            "a key store the tool may read": lambda s: s.files.update({f"{g.KEY_STORE}anthropic_api_key": (key, {"agent"})}),
        }
        for name, change in leaks.items():
            with self.subTest(name):
                problems, _, _ = self.judge(change)
                self.assertTrue([p for p in problems if "key " in p and (" is in " in p)], problems)

    def test_a_search_of_nothing_fails(self):
        def gone(pattern):
            return lambda s: [s.files.pop(p) for p in list(s.files) if p.startswith(pattern)]

        for name, (change, needle) in {
            "no files listed": (lambda s: setattr(s, "listed", []), "no file was read"),
            "part of the files listed": (lambda s: setattr(s, "listed", ["/workspace/README"]), "was not found"),
            "the key store not listed": (gone(g.KEY_STORE), "no file of the kernel's key store"),
            "no conversation in LISA's home": (gone(g.LISA_HOME), "sessions were not searched"),
            "no logs": (gone(g.LOGS), f"no file in {g.LOGS}"),
            "an empty audit export": (lambda s: setattr(s, "audit", b""), "the audit export: empty"),
            "an audit export without the call": (lambda s: setattr(s, "audit", b"{}\n"), "not of this conversation"),
            "an empty container log": (lambda s: setattr(s, "log", b" \n"), "docker logs: empty"),
            "the search as another account": (lambda s: setattr(s, "ran_as", "root"), "ran as uid 0"),
            "LISA not running": (lambda s: s.processes.pop(30), "no process of lisa but the control"),
            "the turn failed": (lambda s: s.problems_of_turn.append("the mock saw another key"),
                                "the conversation: the mock saw another key"),
        }.items():
            with self.subTest(name):
                problems, _, _ = self.judge(change)
                self.assertTrue([p for p in problems if needle in p], problems)
        with self.assertRaisesRegex(RuntimeError, "not running"):
            self.judge(lambda s: setattr(s, "tool_runs", False))

    def test_a_search_that_left_something_out_fails(self):
        """The scanner's own account of what it read is checked."""
        def moved(path):
            def change(result, user):
                files = result["files"]
                if path in files["unreadable"]:
                    files["unreadable"].remove(path)
                    files["gone"] += 1
            return change

        def for_root(change):
            return lambda result, user: change(result) if user == "root" else None

        tool = lambda result: result.update(pids=[p for p in result["pids"] if p[0] < 100 or p[0] > 200])
        for name, (change, needle) in {
            "a file not accounted for": (lambda r, user: r["files"].update(read=r["files"]["read"] - 1),
                                         "accounted for"),
            "root's control not counted": (moved(g.UNREADABLE), "was not counted as unreadable"),
            "the key's file not refused": (moved(f"{g.KEY_STORE}anthropic_api_key"), "was not refused"),
            "a file that failed": (lambda r, user: (r["files"]["failed"].append(["/x", 5]),
                                                    r["files"].update(gone=r["files"]["gone"] - 1)),
                                   "/x could not be read (errno 5)"),
            "a process that failed": (lambda r, user: r["processes"]["failed"].append(["/proc/9/environ", 5]),
                                      "/proc/9/environ could not be read"),
            "root refused": (for_root(lambda r: r["files"]["unreadable"].append("/y")), "as root: /y could not be read"),
            "no tool running": (for_root(tool), "the running tool's process was not read"),
            "empty environments": (for_root(lambda r: r["processes"].update(bytes=0)), "no environment was read"),
        }.items():
            with self.subTest(name):
                problems, _, _ = self.judge(lambda s: setattr(s, "answer", change))
                self.assertTrue([p for p in problems if needle in p], problems)

    def test_the_controls_cover_every_pattern(self):
        """A scanner that lost any one of its patterns, or a way to read,
        fails on a container without a leak."""
        whole = cs.patterns(MARKERS)
        first = [p for p in whole if p[1] == 0]
        self.assertEqual({form for form, _, _ in first}, {"raw", "base64", "hex"})
        for lost in first:
            with self.subTest(lost[0]), mock.patch.object(cs, "patterns", lambda m, lost=lost: [
                    p for p in whole if p != lost]):
                problems, _, _ = self.judge()
                for where in ("as lisa", "as agent", "the audit export", "docker logs"):
                    self.assertTrue([p for p in problems if p.startswith(where) and "control" in p], (where, problems))
        for name, patch in {
            "lines are not joined": mock.patch.object(cs, "joined", lambda data: data),
            "escaped lines are not joined": mock.patch.object(cs, "joined", lambda d: d.translate(None, b" \t\r\n")),
            "a read's edge": mock.patch.object(cs, "OVERLAP", 1),
            "gzip is not opened": mock.patch.object(cs, "unzipped", lambda f: io.BytesIO().read),
        }.items():
            with self.subTest(name), patch:
                problems, _, _ = self.judge()
                self.assertTrue([p for p in problems if "control" in p], problems)

    def test_one_record_without_a_key(self):
        keys, report = self.out.parent / "keys.toml", self.out.parent / "report.json"
        keys.write_text("schema = 1\n[keys]\n" + "".join(f'"{h}" = "{k}"\n' for h, k in KEYS.items()))
        argv = ["--sut", "s", "--mock", "m", "--keys", str(keys), "--report", str(report), "--out", str(self.out)]

        def failing(*_):
            raise RuntimeError(f"curl -H {KEY}")

        for runner, expected in ((lambda *_: ([], {"files": "9"}), ("ok", 0)), (failing, ("fail", 1)),
                                 (lambda *_: (["leak"], {}), ("fail", 1))):
            report.unlink(missing_ok=True)
            with mock.patch.object(g, "run", runner), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                status = g.main(argv)
            [record] = [json.loads(line) for line in report.read_text().splitlines()]
            self.assertEqual((record["gate"], record["result"], status), ("G-D2", *expected))
            self.assertNotIn(MARKERS[0], out.getvalue() + err.getvalue() + report.read_text())


class ScannerTests(unittest.TestCase):
    """The scanner on real files."""

    def test_a_short_marker_is_refused(self):
        with self.assertRaises(ValueError):
            cs.patterns(["abc"])

    def test_the_program_reads_real_files_and_counts_the_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "leak \xe9").write_bytes(base64.b64encode(b"z" + KEY.encode()))
            (tmp / "clean").write_bytes(b"nothing")
            (tmp / "locked").write_bytes(KEY.encode())
            (tmp / "locked").chmod(0)
            names = [os.fsencode(tmp / n).decode("latin-1") for n in ("leak \xe9", "clean", "locked", "missing")]
            # In the container /proc is there; here it may not be.
            program = cs.program({"markers": MARKERS, "files": names, "uids": [], "evidence": "nothing"})
            if not os.path.isdir("/proc"):
                program = program.replace(b'os.listdir("/proc")', b"[]")
            done = subprocess.run([sys.executable, "-I", "-"], input=program, capture_output=True, check=True)
            read = json.loads(done.stdout)["files"]
            self.assertEqual(read["hits"], [[names[0], "base64", 0]])
            self.assertEqual((read["evidence"], read["gone"], read["failed"]), ([names[1]], 1, []))
            if os.getuid() != 0:
                self.assertEqual((read["read"], read["unreadable"]), (2, [names[2]]))

    @unittest.skipUnless(os.path.isdir("/proc/self"), "needs /proc")
    def test_the_control_process_is_found(self):
        started = subprocess.run([sys.executable, "-I", "-"], input=g.ENV_CONTROL.format(keys=[KEY]).encode(),
                                 capture_output=True, check=True)
        pid = int(started.stdout)
        self.addCleanup(os.kill, pid, 9)
        done = subprocess.run([sys.executable, "-I", "-"], capture_output=True, check=True,
                              input=cs.program({"markers": MARKERS, "files": [], "uids": [os.getuid()]}))
        result = json.loads(done.stdout)
        self.assertIn([pid, os.getuid()], result["pids"])
        self.assertIn([f"/proc/{pid}/environ", "raw", 0], result["processes"]["hits"])


if __name__ == "__main__":
    unittest.main()
