"""tests/acceptance/g_c2_recovery.py (G-C2, T17 §4.6) against a stand-in for
the container, which answers and records as the kernel does (safe_mode.rs,
start_recovery.rs, activation.rs): it passes, and each way recovery could go
wrong fails the gate. g_c2_strike.py's choice of the moment is tested on
files and a process of its own."""

import base64
import contextlib
import copy
import functools
import importlib.util
import io
import json
import re
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"tests/acceptance/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


g, strike = load("g_c2_recovery"), load("g_c2_strike")


class Clock:
    """`time` for the module under test: sleeping moves it on."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        if self.now > 100_000:
            raise AssertionError("it waits without end")


class Kernel:
    """Box's interface over a model of the kernel. `broken` names a defect."""

    def __init__(self, broken=None, accounts_shared=False):
        self.broken, self.clock, self.accounts_shared = broken, Clock(), accounts_shared
        self.content, self.verify = {1: {}}, {1: {"ok": True, "checks": []}}
        self.current, self.good, self.last = 1, None, 1
        self.changes, self.log, self.marker, self.asked = {}, [], None, None
        self.lisa_ok, self.lisa_parked, self.down, self.failures, self.gave_up = True, False, False, 0, 0
        self.missed, self.starts, self.case, self.due = 0, 0, None, None
        self.start()

    # The kernel.
    def audit(self, kind, change=None, **data):
        self.log.append({"kind": kind, "change": change, "data": data})

    def start(self):
        self.starts += 1
        self.began, self.down = self.clock.now, False
        self.audit("daemon.started")
        if self.marker and self.good and self.content[self.good] != self.content[self.current]:
            if self.broken == "falls back by itself":
                self.activate(self.content[self.good])
            elif self.broken != "the start does not ask":
                self.asked = {"generation": self.current, "to": self.good, "why": "a person must"}
        self.lisa_parked = self.marker == "lisa" and self.broken != "the start does not hold LISA"

    def uptime(self):
        return self.clock.now - self.began

    def activate(self, content, checks=()):
        self.last += 1
        self.content[self.last] = dict(content)
        self.verify[self.last] = {"ok": all(c["ok"] for c in checks), "checks": list(checks)}
        self.current = self.last

    def crash_loop(self):
        """LISA's program is gone: five restarts, then safe mode."""
        self.clock.now += 24
        if self.broken == "LISA's crash loop goes on":
            return
        self.marker = "lisa"
        self.audit("safe_mode.entered", service="lisa", restarts=5)
        self.audit("service.exited", **({} if self.broken == "safe mode unrecorded" else {"safe_mode": True}))
        if self.broken == "safe mode leaves the good generation" and self.good == self.current:
            self.activate(self.content[1])

    def verified(self, cid):
        """The verification of the change's generation, and what follows."""
        change = self.changes[cid]
        change.pop("result", None)
        name = change["tool"]
        ok = not (name and change["selftest"] != "exit 0")
        check = "lisa.health" if self.broken == "it fails for another reason" else f"tool.selftest:{name}"
        checks = [{"name": check, "ok": ok}] if name and self.broken != "the selftest is not run" else []
        self.verify[self.current] = {"ok": ok, "checks": checks}
        if ok or self.broken == "a failed change stays":
            change["state"] = "applied"
            return 0
        failed = self.current
        content = {} if self.broken == "rolled back to other content" else self.content[change["base"]]
        if self.broken != "the old generation is made current again":
            self.activate(content)
        else:
            self.current = change["base"]
        if self.broken != "the rollback is unrecorded":
            self.audit("generation.rolled_back", cid, **{"from": failed, "to": self.current},
                       reason="verification_failed", failures=[{"check": check}])
        change["state"] = "rolled_back"
        if self.broken != "the change's end is unrecorded":
            self.audit("change.rejected", cid, state="rolled_back")
        return 1

    def recovered(self, cid):
        """A start found the change switched and not verified: `applied`,
        said to be unverified, until its verification ran in the background."""
        self.changes[cid].update(state="applied", result={"verified": False, "code": "recovered_unverified"})
        if self.broken != "the start does not verify":
            self.due = self.clock.now + 12, cid

    def switch(self, cid):
        change = self.changes[cid]
        change["base"] = self.current
        self.activate({**self.content[self.current], **change["files"]})
        return change

    def killed(self):
        """andromedad died; init restarts it, or gives up at the fifth."""
        self.failures = 1 if self.uptime() >= 60 else self.failures + 1
        if self.failures >= 5:
            self.down, self.gave_up = True, self.gave_up + 1
            return
        self.clock.now += 2 ** (self.failures - 1) + 1
        self.start()

    # Box's interface.
    def api(self, method, path, body=None):
        if self.down:
            raise RuntimeError("curl: exit 7")
        if self.due and self.clock.now >= self.due[0]:
            cid, self.due = self.due[1], None
            self.verified(cid)
        if method == "POST" and path == "/v2/changes":
            assert body["base_generation"] == self.current
            files = {op["path"]: base64.b64decode(op["content_b64"]).decode() for op in body["operations"]}
            cid = f"change-{len(self.changes)}"
            program = next((text for path, text in files.items() if path.endswith("/run")), None)
            asks = program is not None and self.accounts_shared
            self.changes[cid] = {"id": cid, "title": body["title"], "files": files, "state": "awaiting_approval" if asks else "approved",
                                 "tool": program and next(iter(files)).split("/")[1],
                                 "selftest": program and program.splitlines()[-1], "decision": {"approval": f"a-{cid}"}}
            return 201, {"change": self.changes[cid]}
        assert method == "GET", (method, path)
        if path == "/v2/health":
            return 200, {"status": "safe_mode" if self.marker else "ok", "started_at": self.starts,
                         "uptime_seconds": self.uptime(),
                         "safe_mode": {"active": bool(self.marker), "service": self.marker, "needs_person": self.asked}}
        if path == "/v2/services":
            state = ("failed", "held by safe mode: a restart starts it") if self.lisa_parked else ("ready", None)
            return 200, {"services": [{"name": "lisa", "state": state[0], "detail": state[1]}]}
        if path == "/v2/generations?limit=1":
            return 200, {"current": self.current, "good": self.good}
        if found := re.fullmatch(r"/v2/generations/(\d+)/diff/(\d+)", path):
            a, b = (self.content[int(n)] for n in found.groups())
            return 200, [{"path": p} for p in {*a, *b} if a.get(p) != b.get(p)]
        if found := re.fullmatch(r"/v2/generations/(\d+)", path):
            n = int(found[1])
            return (200, {"meta": {"verify": self.verify[n]}}) if n in self.content else (404, {"error": "not_found"})
        if path.startswith("/v2/changes/"):
            return 200, {"change": self.changes[path.split("/")[3]]}
        if found := re.fullmatch(r"/v2/audit\?after_seq=(\d+)&limit=500", path):
            return 200, {"records": self.log[int(found[1]):], "next": None, "tail_seq": len(self.log)}
        raise AssertionError((method, path))

    def cli(self, *args, timeout=0):
        args = [a for a in args if a not in ("--yes", "--json", "--quiet")]
        if self.down and args[0] != "rescue":
            return 3, ""
        match args:
            case ["approvals", "show", item]:
                return 0, json.dumps({"approval": {"id": item, "digest": "ab" * 32}})
            case ["approvals", "approve", item, "--digest", digest]:
                assert digest == "ab" * 32
                self.changes[item[2:]]["state"] = "approved"
            case ["change", "apply", cid]:
                assert self.changes[cid]["state"] == "approved" and not self.marker
                self.switch(cid)
                self.audit("generation.activated", cid)
                return self.verified(cid), ""
            case ["gen", "mark-good", n]:
                if self.broken != "nothing is marked good":
                    self.good = int(n)
            case ["gen", "rollback", "--last-good"]:
                self.asked = None
                self.activate(self.content[self.good])
                self.audit("generation.activated", source="rollback", to=self.good, by="operator")
            case ["services", "restart", "lisa"]:
                self.lisa_parked = False
                if self.broken != "a restart does not end safe mode":
                    self.marker = None
            case ["rescue", *step]:
                assert self.down, "direct mode"
                self.audit("rescue.invoked")
                if step == ["clear-safe-mode"]:
                    self.marker = self.asked = None
                elif self.broken != "the rescue does nothing":
                    self.activate(self.content[self.good])
                    self.audit("generation.rolled_back", reason="rescue", to=self.good)
            case ["audit", "verify"]:
                if self.broken == "the chain is broken":
                    return 8, json.dumps({"ok": False, "records": len(self.log), "problems": ["chain_broken"]})
                return 0, json.dumps({"ok": True, "records": 7 if self.broken == "the log is another" else len(self.log)})
            case ["whoami"]:
                pass
            case _:
                raise AssertionError(args)
        return 0, ""

    def strike(self, mode, *args):
        if mode in ("loop", "kill"):
            kills = int(args[1]) if mode == "loop" else 1
            pids = []
            for _ in range(kills):
                pids.append(self.starts)
                self.killed()
            if mode == "loop" and self.broken != "the boot loop is not seen":
                self.marker = "andromedad"
                self.audit("safe_mode.entered", service="andromedad", restarts=3)
                self.asked = {"generation": self.current, "to": self.good, "why": "a person must"}
            return {"struck": True, "pids": pids}
        cid, phase = args[1], args[3]
        assert self.uptime() >= 60 and self.lisa_up()
        if self.missed:
            self.missed -= 1
            self.switch(cid)
            self.verified(cid)
            return {"struck": False, "why": "the generation had switched already"}
        change, before = self.switch(cid), self.current
        hit = {"struck": True, "phase": phase, "to": before, "written": 7}
        self.killed()
        if phase == "switched":
            if self.broken != "the recovery is unrecorded":
                self.audit("generation.activated", cid, recovered=True, verified=False)
            self.recovered(cid)
            return hit
        self.current = change["base"]
        if self.broken != "the unfinished generation is kept":
            del self.content[before]
        if self.broken == "the interrupted switch is completed":
            self.audit("generation.activated", cid)
        if self.broken == "half-written files stay":
            kept = dict(list(change["files"].items())[:7])
            self.content[self.current] = {**self.content[self.current], **kept}
        if self.broken == "the interrupted change is lost":
            change["state"] = "rolled_back"
        return hit

    def lisa_up(self):
        return not self.down and self.lisa_ok and not self.lisa_parked

    def break_lisa(self):
        assert self.lisa_up()
        self.lisa_ok = False
        self.crash_loop()

    def mend_lisa(self):
        self.lisa_ok = True

    def skills(self, prefix):
        return sum(path.startswith(f"skills/{prefix}") for path in self.content[self.current])

    def restart(self):
        self.failures = 0
        self.start()

    def running(self):
        return self.broken != "the container stops too"

    def held(self):
        return self.gave_up

    def offline(self, *args):
        assert args == ("--yes", "rescue", "clear-safe-mode")
        self.marker = self.asked = None
        self.restart()


def during(case, method, change):
    """A defect: in `case`, `change(kernel, real, *args)` answers for Kernel's
    `method`."""
    def install(kernel):
        real = getattr(kernel, method)
        setattr(kernel, method, lambda *args, **kwargs: change(kernel, real, *args, **kwargs)
                if kernel.case == case else real(*args, **kwargs))
    return install


def answer(case, path, edit):
    """In `case`, GET `path` answers what `edit` makes of the body."""
    def api(kernel, real, method, url, body=None):
        status, found = real(method, url, body)
        if method == "GET" and re.fullmatch(path, url):
            found = copy.deepcopy(found)
            edit(found)
        return status, found
    return during(case, "api", api)


def command(case, words, then):
    """In `case`, `then(kernel, what the command answered)` ends `andromeda
    WORDS`."""
    def cli(kernel, real, *args, **kwargs):
        done = real(*args, **kwargs)
        return then(kernel, done) or done if set(words.split()) <= set(args) else done
    return during(case, "cli", cli)


def recorded(case, wanted, edit):
    """In `case`, `edit(data)` changes the data of the audit records of the
    kind `wanted`: False drops one, True writes it twice."""
    def audit(kernel, real, kind, change=None, **data):
        times = 1
        if kind == wanted:
            changed = edit(data)
            times = {False: 0, True: 2}.get(changed, 1)
        for _ in range(times):
            real(kind, change, **data)
    return during(case, "audit", audit)


def struck(case, **over):
    """In `case`, the injector reports `over`."""
    return during(case, "strike", lambda kernel, real, *args: {**real(*args), **over})


FAILS = lambda kernel, done: (1, done[1])
A2, A3, A4, A5 = "a2_lisa_broken", "a3_good_generation", "a4_rescue", "a5_boot_loop"
HEALTH = "/v2/health"
# One for each thing a case checks that no defect of Kernel's own reaches.
DEFECTS = [
    ("good_tool: applying it failed", command("good_tool", "change apply", FAILS)),
    ("good_tool: the change is verifying, not applied",
     answer("good_tool", "/v2/changes/.*", lambda b: b["change"].update(state="verifying"))),
    ("good_tool: the applied change changed nothing",
     command("good_tool", "change apply", lambda k, done: k.content.update({k.current: k.content[1]}))),
    ("good_tool: generation 2 is not verified",
     answer("good_tool", "/v2/generations/2", lambda b: b["meta"]["verify"].update(ok=False))),
    ("a1_selftest: applying it exited 0", command("a1_selftest", "change apply", lambda k, done: (0, done[1]))),
    ("crash_after_switch: andromedad was not killed: too late",
     struck("crash_after_switch", struck=False, why="too late")),
    ("crash_before_switch: generation 7 is current, not 6",
     during("crash_before_switch", "strike", lambda k, real, *args: (
         hit := real(*args), k.content.update({7: k.content[6]}), k.verify.update({7: {}}),
         setattr(k, "current", 7))[0])),
    ("crash_before_switch: applying it again failed", command("crash_before_switch", "change apply", FAILS)),
    ("crash_before_switch: the change is verifying, not applied",
     command("crash_before_switch", "change apply",
             lambda k, done: [c.update(state="verifying") for c in k.changes.values()] and None)),
    ("crash_before_switch: 119 of the 120 skills are there",
     during("crash_before_switch", "skills", lambda k, real, prefix: max(real(prefix) - 1, 0))),
    (f"{A3}: generation 6 could not be marked good", command(A3, "mark-good", FAILS)),
    (f"{A3}: health says ok, not safe_mode", answer(A3, HEALTH, lambda b: b.update(status="ok"))),
    (f"{A3}: safe mode holds other, not lisa", answer(A3, HEALTH, lambda b: b["safe_mode"].update(service="other"))),
    (f"{A3}: services restart lisa exited 1", command(A3, "services restart lisa", FAILS)),
    (f"{A3}: 2 safe_mode.entered records with 5", recorded(A3, "safe_mode.entered", lambda data: True)),
    (f"{A3}: 1 safe_mode.entered records with 5",
     recorded(A3, "safe_mode.entered", lambda data: data.update(restarts=4))),
    (f"{A3}: the generations went from", during(A3, "break_lisa", lambda k, real: (
        real(), k.audit("generation.rolled_back", reason="fallback")))),
    (f"{A3}: the generations went to (7, 6)",
     command(A3, "services restart lisa", lambda k, done: k.activate(k.content[1]))),
    (f"{A2}: health asks for", answer(A2, HEALTH, lambda b: (b["safe_mode"]["needs_person"] or {}).update(to=1))),
    (f"{A2}: health asks for", answer(A2, HEALTH, lambda b: (b["safe_mode"]["needs_person"] or {}).update(why=""))),
    (f"{A2}: the start did not hold LISA: starting",
     answer(A2, "/v2/services", lambda b: b["services"][0].update(state="starting"))),
    (f"{A2}: the start did not hold LISA: failed, crashed",
     answer(A2, "/v2/services", lambda b: b["services"][0].update(detail="crashed"))),
    (f"{A2}: gen rollback --last-good failed", command(A2, "gen rollback", FAILS)),
    (f"{A2}: generation 10 does not have the content",
     command(A2, "gen rollback", lambda k, done: k.activate(k.content[1]))),
    (f"{A2}: no generation.activated record says the operator",
     recorded(A2, "generation.activated", lambda data: False)),
    (f"{A5}: applying the schedule failed", command(A5, "change apply", FAILS)),
    (f"{A5}: andromedad was not killed in four starts: too late", struck(A5, struck=False, why="too late")),
    (f"{A5}: andromedad was not killed in four starts: [1, 1, 2, 3]", struck(A5, pids=[1, 1, 2, 3])),
    (f"{A5}: safe mode holds other", answer(A5, HEALTH, lambda b: b["safe_mode"].update(service="other"))),
    (f"{A5}: health asks for", answer(A5, HEALTH, lambda b: (b["safe_mode"]["needs_person"] or {}).update(to=1))),
    (f"{A5}: not one safe_mode.entered record", recorded(A5, "safe_mode.entered", lambda data: True)),
    (f"{A4}: andromedad was not killed: gone", struck(A4, struck=False, why="gone")),
    (f"{A4}: andromedad or LISA still answers",
     during(A4, "cli", lambda k, real, *args, **kw: (0, "") if "whoami" in args else real(*args, **kw))),
    (f"{A4}: andromedad or LISA still answers", during(A4, "lisa_up", lambda k, real: k.down or real())),
    (f"{A4}: rescue rollback --last-good exited 1", command(A4, "rescue rollback", FAILS)),
    (f"{A4}: rescue clear-safe-mode exited 1", command(A4, "rescue clear-safe-mode", FAILS)),
    (f"{A4}: still in safe mode", answer(A4, HEALTH, lambda b: b["safe_mode"].update(active=True))),
    (f"{A4}: still in safe mode", answer(A4, HEALTH, lambda b: b.update(status="safe_mode"))),
    (f"{A4}: no rescue.invoked record", recorded(A4, "rescue.invoked", lambda data: False)),
    (f"{A4}: no generation.rolled_back record", recorded(A4, "generation.rolled_back", lambda data: False)),
    ("a1_selftest: audit verify exited 8", command("a1_selftest", "audit verify", lambda k, done: (8, done[1]))),
    ("a1_selftest: audit verify exited 0: None",
     command("a1_selftest", "audit verify", lambda k, done: (0, done[1].replace("true", "false")))),
]


class RecoveryGateTests(unittest.TestCase):
    def run_gate(self, env, cases=None):
        def named(case):
            @functools.wraps(case)
            def run(env, s):
                env.case = case.__name__
                return case(env, s)
            return run
        cases = [named(case) for case in (g.CASES if cases is None else cases)]
        with mock.patch.object(g, "time", env.clock), contextlib.redirect_stderr(io.StringIO()):
            return g.run(env, cases)

    def test_a_kernel_that_recovers_passes(self):
        problems, fields = self.run_gate(Kernel())
        self.assertEqual(problems, [])
        self.assertEqual(fields["cases"], "8")
        # Where T02 asks a person for the operator's own change, it is approved.
        self.assertEqual(self.run_gate(Kernel(accounts_shared=True))[0], [])

    def test_applied_and_unverified_is_not_an_end(self):
        """The first run in a real container (51505418554) read the change in
        the moment between the start's record and its verification, and took
        the rollback that was to come for one that never came."""
        answers = {"state": "applied", "result": {"generation": 5, "previous": 4, "verified": False}}
        env = mock.Mock(api=lambda method, path: (200, {"change": answers}))
        self.assertFalse(g.ended(env, "c"))
        for end in ({"state": "rolled_back"}, {"state": "applied", "result": {"generation": 5}}, {"state": "applied"},
                    {"state": "applied", "result": {"verified": True}}):
            answers.clear()
            answers.update(end)
            self.assertTrue(g.ended(env, "c"), end)
        for on in ("applying", "verifying", "approved"):
            answers["state"] = on
            self.assertFalse(g.ended(env, "c"), on)
        source = (ROOT / "crates/andromeda-daemon/src/changes.rs").read_text()
        self.assertIn('result["verified"] = json!(false);', source)
        with mock.patch.object(g, "ended", lambda env, change: g.state_of(env, change) == "applied"):
            self.assertIn("crash_after_switch: the change is applied, not rolled_back", self.run_gate(Kernel())[0])

    def test_every_defect_fails(self):
        for broken, needle in {
            "the selftest is not run": "good_tool: its verification did not run the tool's selftest",
            "nothing is marked good": "good_tool: generation 2 could not be marked good",
            "a failed change stays": "a1_selftest: the change is applied, not rolled_back",
            "rolled back to other content": "a1_selftest: generation 4 does not have the content of 2",
            "the old generation is made current again": "a1_selftest: generation 2 is current: the rollback made none",
            "the rollback is unrecorded": "a1_selftest: 0 generation.rolled_back records",
            "it fails for another reason": "a1_selftest: the rollback names ['lisa.health']",
            "the change's end is unrecorded": "a1_selftest: no audit record of the change says rolled_back",
            "the start does not verify": "crash_after_switch: the start did not finish verifying the change within 180 s",
            "the recovery is unrecorded": "crash_after_switch: no generation.activated record",
            "LISA's crash loop goes on": "a3_good_generation: safe mode: not within",
            "safe mode unrecorded": "a3_good_generation: no service.exited record",
            "safe mode leaves the good generation": "a3_good_generation: the generations went from",
            "half-written files stay": "crash_before_switch: 7 of the 7 files written before",
            "the unfinished generation is kept": "crash_before_switch: the unfinished generation 7 was kept",
            "the interrupted switch is completed": "crash_before_switch: a generation was recorded as activated",
            "the interrupted change is lost": "crash_before_switch: the change is rolled_back, not approved again",
            "the start does not ask": "a2_lisa_broken: health asks for nothing",
            "falls back by itself": "a2_lisa_broken: the generations went from",
            "the start does not hold LISA": "a2_lisa_broken: the start did not hold LISA: ready",
            "the boot loop is not seen": "a5_boot_loop: safe mode: not within",
            "the container stops too": "a4_rescue: the container stopped with andromedad",
            "the rescue does nothing": "a4_rescue: generation 10 does not have the content of the good one",
            "the chain is broken": "good_tool: audit verify exited 8",
            "the log is another": "a1_selftest: audit verify read 7 records, 7 before the case",
        }.items():
            with self.subTest(broken):
                problems, _ = self.run_gate(Kernel(broken))
                self.assertTrue(any(needle in p for p in problems), problems)

    def test_each_thing_a_case_checks_can_fail(self):
        for needle, install in DEFECTS:
            env = Kernel()
            install(env)
            with self.subTest(needle):
                problems, _ = self.run_gate(env)
                self.assertTrue(any(p.startswith(needle) for p in problems), problems)

    def test_an_answer_that_cannot_be_used_stops_the_run(self):
        """Not one of these may be taken for an empty or a good answer."""
        env = Kernel()
        env.api = lambda method, path, body=None: (503, {"error": "storage_unavailable", "current": 1})
        with self.assertRaisesRegex(RuntimeError, "GET /v2/health answered 503"):
            g.get(env, "/v2/health")
        env.api = lambda method, path, body=None: (200, {"current": None})
        with self.assertRaisesRegex(RuntimeError, "names no current generation"):
            g.pointers(env)
        with self.assertRaisesRegex(RuntimeError, "has no list of files"):
            g.same_content(env, 1, 2)
        with mock.patch.object(g, "pointers", lambda env: (1, None)):
            for status, state in ((422, "approved"), (201, "validated")):
                env.api = lambda method, path, body=None: (status, {"change": {"id": "c", "state": state}})
                with self.assertRaisesRegex(RuntimeError, f"answered {status} {state}"):
                    g.propose(env, "x", [])
        env = Kernel(accounts_shared=True)
        command(None, "approvals approve", FAILS)(env)
        with self.assertRaisesRegex(RuntimeError, 'approving the change "G-C2: x" exited 1'):
            g.propose(env, "x", g.tool("x", "exit 0"))
        for good in (None, 1):  # nothing marked good, or the current one's content
            env = Kernel()
            env.good = good
            with self.assertRaisesRegex(RuntimeError, "going back would show nothing"):
                g.not_good(env)

    def test_safe_mode_that_nothing_ends_stops_the_run(self):
        env = Kernel("a restart does not end safe mode")
        env.offline = lambda *args: env.restart()
        problems, _ = self.run_gate(env)
        self.assertEqual(problems[0], "a3_good_generation: safe mode did not end with rescue clear-safe-mode either")
        self.assertIn("not finished", problems[1])

    def test_a_restart_that_leaves_safe_mode_on_fails_and_the_other_cases_still_run(self):
        """What the kernel did before #512: F07 §3.3 says the restart ends it."""
        problems, fields = self.run_gate(Kernel("a restart does not end safe mode"))
        why = "safe mode did not end with services restart lisa"
        self.assertEqual(problems, [f"a3_good_generation: {why}", f"a2_lisa_broken: {why}"])
        self.assertEqual(fields["cases"], "8")

    def test_a_case_that_did_not_run_fails(self):
        for left_out in g.CASES:
            with self.subTest(left_out.__name__):
                problems, _ = self.run_gate(Kernel(), cases=[c for c in g.CASES if c is not left_out])
                self.assertIn(f"not finished: {left_out.__name__}", problems[-1])
        self.assertIn("not finished", self.run_gate(Kernel(), cases=())[0][-1])

    def test_a_missed_moment_is_tried_again_and_never_passes(self):
        for missed, ok in ((1, False), (0, True)):  # the switch's moment has one try
            env = Kernel()
            env.missed = missed
            self.assertEqual(self.run_gate(env)[0] == [], ok)
        for missed, ok in ((2, True), (3, False)):
            env, real = Kernel(), g.crash_after_switch

            def after(env, s):
                found = real(env, s)
                env.missed = missed
                return found
            after.__name__ = real.__name__
            cases = [after if c is real else c for c in g.CASES]
            with mock.patch.object(g, "CASES", tuple(cases)):
                problems, _ = self.run_gate(env, cases=cases)
            self.assertEqual(problems == [], ok, problems)
            if not ok:
                self.assertIn("andromedad was not killed in 3 tries", problems[0])

    def report(self, env):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(g, "Box", lambda sut: env), \
                mock.patch.object(g, "time", getattr(env, "clock", Clock())):
            path = Path(tmp) / "report.json"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                status = g.main(["--sut", "x", "--report", str(path)])
            [record] = [json.loads(line) for line in path.read_text().splitlines()]
            return status, record

    def test_one_record(self):
        status, record = self.report(Kernel())
        self.assertEqual((status, record["gate"], record["result"]), (0, "G-C2", "ok"))
        status, record = self.report(Kernel("the rollback is unrecorded"))
        self.assertEqual((status, record["result"]), (1, "fail"))
        self.assertIn("generation.rolled_back", record["fields"]["why"])

    def test_a_runner_failure_is_a_failure(self):
        class Gone:
            def lisa_up(self):
                raise subprocess.TimeoutExpired("docker\nexec", 120)
        status, record = self.report(Gone())
        self.assertEqual((status, record["result"]), (1, "fail"))
        self.assertNotIn("\n", record["fields"]["why"])

    def test_the_numbers_are_the_kernels(self):
        source = lambda name: (ROOT / "crates/andromeda-daemon/src" / name).read_text()
        self.assertIn("pub const SETTLED_AFTER: Duration = Duration::from_secs(60);", source("start_recovery.rs"))
        self.assertIn("pub const STABLE_AFTER: Duration = Duration::from_secs(60);", source("init/restart.rs"))
        self.assertIn("pub const MAX_FAILURES: u32 = 5;", source("init/restart.rs"))
        self.assertIn("pub const FALLBACK_AFTER: u32 = 3;", source("start_recovery.rs"))
        self.assertIn(f'pub const KERNEL_SERVICE: &str = "{g.KERNEL_SERVICE}";', source("start_recovery.rs"))
        self.assertIn(g.HELD, source("init/restart.rs"))
        self.assertGreater(g.SETTLED, 60)
        self.assertIn(g.LISA_ENTRY, (ROOT / "images/linux/Containerfile").read_text())


class StrikeTests(unittest.TestCase):
    """The injector on a state directory and a process of its own."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)
        self.victim = subprocess.Popen(["sleep", "60"])
        self.addCleanup(self.victim.wait)
        self.addCleanup(self.victim.kill)
        for patch in (mock.patch.object(strike, "STATE", self.state),
                      mock.patch.object(strike, "frozen", lambda pid: strike.os.kill(pid, signal.SIGSTOP))):
            patch.start()
            self.addCleanup(patch.stop)

    def at(self, phase, files=0):
        paths = [f"skills/s{n}/SKILL.md" for n in range(3)]
        for path in paths[:files]:
            (self.state / "lisa" / path).parent.mkdir(parents=True, exist_ok=True)
            (self.state / "lisa" / path).touch()
        journal = self.state / "kernel/changes/c/apply.journal"
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({"phase": phase, "from": 4, "to": 5, "paths": paths}))

    def strike(self, phase, applying=lambda: False):
        return strike.strike(self.victim.pid, "c", phase, applying)

    def test_it_kills_in_the_phase_asked_for(self):
        self.at("switched")
        self.assertEqual(self.strike("switched"), {"phase": "switched", "from": 4, "to": 5})
        self.assertEqual(self.victim.wait(), -signal.SIGKILL)

    def test_it_kills_with_the_files_half_written(self):
        self.at("aligning", files=2)
        hit = self.strike("aligning")
        self.assertEqual((hit["written"], hit["paths"]), (2, 3))
        self.assertEqual(self.victim.wait(), -signal.SIGKILL)

    def test_a_missed_moment_kills_nothing(self):
        for phase, files, wanted in (("written", 0, "switched"), ("written", 0, "aligning"),
                                     ("aligning", 0, "aligning"), ("aligning", 3, "aligning"),
                                     ("switched", 3, "aligning")):
            with self.subTest(f"{phase}, {files} files, {wanted}"):
                self.at(phase, files)
                with self.assertRaises(strike.Missed):
                    self.strike(wanted)
                self.assertIsNone(self.victim.poll())

    def test_it_waits_for_the_first_file(self):
        self.at("aligning")
        looks = []

        def applying():
            looks.append(self.victim.poll())
            if len(looks) == 3:
                self.at("aligning", files=1)
            return len(looks) < 9
        self.assertEqual(self.strike("aligning", applying)["written"], 1)
        self.assertEqual(looks, [None] * 3)

    def test_a_switch_before_the_files_were_seen_is_a_miss(self):
        self.at("switched", files=3)
        with self.assertRaisesRegex(strike.Missed, "had switched already"):
            self.strike("aligning")

    def test_a_start_that_never_counts_itself_is_a_miss(self):
        with mock.patch.object(strike, "daemon", lambda: 10), mock.patch.object(strike.os, "kill"), \
                mock.patch.object(strike, "time", Clock()):
            with self.assertRaisesRegex(strike.Missed, "after kill 1 no start counted itself"):
                strike.loop(2)

    def test_no_journal_is_a_miss(self):
        with self.assertRaisesRegex(strike.Missed, "ended before"):
            self.strike("switched")

    def test_the_loop_waits_for_each_start_to_count_itself(self):
        """A process that has not counted its start yet is left alone."""
        # After kill 1: no process yet, then pid 11 before and after it counts.
        pids, counts, looks, killed = iter([10, None, 11, 11, 12]), iter([0, 0, 1, 2]), [], []

        def read(path):
            looks.append(path)
            return {"attempts": next(counts)}
        with mock.patch.object(strike, "daemon", lambda: next(pids)), mock.patch.object(strike, "read", read), \
                mock.patch.object(strike.os, "kill", lambda pid, sig: killed.append((pid, sig, len(looks)))):
            self.assertEqual(strike.loop(3), {"pids": [10, 11, 12]})
        kill = signal.SIGKILL
        self.assertEqual(killed, [(10, kill, 0), (11, kill, 3), (12, kill, 4)])

    def test_a_miss_is_reported_not_raised(self):
        for argv in (["kill"], ["apply", "--change", "c", "--phase", "switched"]):
            out = io.StringIO()
            with mock.patch.object(strike, "daemon", lambda: None), contextlib.redirect_stdout(out), \
                    mock.patch.object(strike.subprocess, "Popen", side_effect=AssertionError("it applied")):
                self.assertEqual(strike.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue()), {"struck": False, "why": "andromedad is not running"})


if __name__ == "__main__":
    unittest.main()
