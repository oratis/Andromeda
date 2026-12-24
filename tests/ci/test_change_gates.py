"""tests/acceptance/change_turn.py, G-C1's g_c1_visibility.py and
G-B2/five-kinds' g_b2_six_changes.py (T17 §4.6) against a stand-in for the containers: a LISA whose tools are the kernel's,
the kernel's changes, and the mock upstream, which plays the scenario file
the gate wrote as `check_expect` (tests/mock-upstream/src/lib.rs) does. It
passes, and each way a change could fail to arrive fails the gate."""

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/acceptance"))
import change_turn as ct  # noqa: E402
import g_b2_six_changes as b2  # noqa: E402
import g_c1_visibility as g  # noqa: E402

KEY = "sk-test-ANDROMEDA-CANARY-000000000000000000000001"
OTHER_KEY = "sk-test-ANDROMEDA-CANARY-000000000000000000000002"


class Clock:
    """`time` for the module under test: only what the stand-in says takes
    time moves it on."""

    def __init__(self):
        self.now, self.lock = 1000.0, threading.Lock()

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        if seconds < 0.1:  # the gate's polling, while the turn is in another thread
            return time.sleep(0.001)
        with self.lock:
            self.now += seconds
            if self.now > 100_000:
                raise AssertionError("it waits without end")


class Containers:
    """Box's interface. `broken` names a defect."""

    def __init__(self, scenarios, broken=None):
        self.scenarios, self.broken, self.clock = Path(scenarios), broken, Clock()
        self.content, self.current, self.changes, self.audit = {1: {}}, 1, {}, []
        self.log, self.played, self.model, self.offered = [], {}, None, {}
        self.applied, self.missed = False, 0

    def is_(self, name):
        return self.broken == name

    # The mock upstream.
    def mock_control(self, method, path):
        if path == "/_mock/reload":
            self.played = {p.stem: tomllib.loads(p.read_text()) for p in self.scenarios.glob("*.toml")}
        elif path == "/_mock/reset":
            self.log = []
        else:
            return json.loads(json.dumps(self.log))

    def ask(self, turn, last_user, result=None, model=None):
        """The model is asked: its answer, or None for a mismatch (500)."""
        model = model or self.model
        play = self.played[self.model.split("mock-")[1]]["turn"][turn]
        expect, wrong = play.get("expect", {}), None
        missing = [t for t in expect.get("tools_include", []) if t not in self.offered]
        if expect.get("last_user_contains", "") not in last_user:
            wrong = f"last user message does not contain {json.dumps(expect['last_user_contains'])}"
        elif missing:
            wrong = f'tool "{missing[0]}" is not offered'
        elif "tool_result_for" in expect and (result is None or result[0] != expect["tool_result_for"]
                                              or expect.get("tool_result_contains", "") not in result[1]):
            wrong = f"tool result for {json.dumps(expect['tool_result_for'])} does not contain what it should"
        self.log.append({"endpoint": "generate", "model": model, "turn": turn, "status": 500 if wrong else 200,
                         "mismatch": wrong, "tool_results": [f"{result[0]}: {result[1][:120]}"] if result else []})
        return None if wrong else play["respond"]

    # LISA.
    def start_lisa(self):
        """What LISA offers is read when it starts."""
        self.offered = {ct.PROPOSE: None, "read": None}
        if not self.is_("the tool is never listed"):
            self.offered |= {f"mcp__andromeda__{path.split('/')[1]}": text for path, text in
                             self.content[self.current].items() if re.fullmatch("tools/[^/]+/run", path)}
        self.ask(0, "LISA's own question as it starts")

    def call(self, name, arguments):
        if name == ct.PROPOSE:
            if self.is_("the proposal is refused"):
                return '{"error": "generation_conflict"}'
            assert arguments["base_generation"] == self.current
            cid = f"c{len(self.changes)}"
            files = {op["path"]: op["content"] for op in arguments["operations"]}
            asks = any(path.endswith("/run") for path in files) and not self.is_("a program needs no person")
            self.changes[cid] = {"id": cid, "title": arguments["title"], "files": files,
                                 "state": "awaiting_approval" if asks else "approved",
                                 "decision": {"approval": f"a-{cid}"}}
            if self.is_("another title"):
                self.changes[cid]["title"] = "something else"
            if self.is_("the change is not valid"):
                self.changes[cid]["state"] = "rejected"
            by = {"not LISA's change": ("operator", "s1"), "no session": ("harness", None)}.get(
                self.broken, ("harness", "s1"))
            for _ in range(2 if self.is_("two changes") else 1):
                self.audit.append({"kind": "change.proposed", "change": cid, "principal": by[0], "session": by[1],
                                   "data": {}})
            return json.dumps(self.changes[cid])
        said = self.offered[name].split("echo ")[1]
        return "nothing" if self.is_("the tool says something else") else said

    def turn(self, message):
        """lisa_turn.py's (exit status, output)."""
        if self.applied:
            if self.missed:  # LISA is not up yet
                self.missed -= 1
                self.clock.sleep(1)
                return 1, "end error\n"
            self.clock.sleep(6 if self.is_("the next turn is slow") else 1)
        out = ["session s1"]
        play = self.ask(0, message)
        if self.is_("the control has it") and not self.applied and play is None:
            self.log[-1].update(status=200, mismatch=None)
        if play is not None:
            [asked] = play["tool_calls"]
            result = self.call(asked["name"], asked["input"])
            if self.applied and self.is_("asked twice"):
                self.ask(0, message)
            again = "claude-mock-other" if self.applied and self.is_("another model") else None
            play = self.ask(1, "", (asked["id"], result), again)
        if play is None:
            return 1, "\n".join(out + ["end error", ""])
        said = "I could not." if self.applied and self.is_("another answer") else play["text"]
        out += [f"event {json.dumps({'type': 'text', 'text': said})}", 'event {"type": "done"}', "end done", ""]
        failed = self.is_("the turn fails") if self.applied else self.is_("the proposing turn fails")
        return (3 if failed else 0), "\n".join(out)

    # The kernel and the CLI.
    def sut_exec(self, argv, stdin=None, user="root", check=True, timeout=120, privileged=False):
        out, status = "", 0
        if argv[0] == "curl":
            out = '{"ok": true}'
        elif argv[:2] == ["/usr/bin/andromeda", "setup"]:
            assert stdin.decode() == KEY and KEY not in " ".join(argv)
            self.model = argv[argv.index("--model") + 1]
            assert self.model.removeprefix("claude-mock-") in self.played
            if self.is_("setup fails"):
                status, out = 8, f"no: {KEY}"
            self.start_lisa()
        elif argv[0] == "python3":
            status, out = self.turn(argv[argv.index("--message") + 1])
        else:
            raise AssertionError(argv)
        return subprocess.CompletedProcess(argv, status, out.encode(), b"")

    def api(self, method, path, body=None, user="root"):
        assert method == "GET", (method, path)
        if path == "/v2/health":
            return 200, {"started_at": 2 if self.applied and self.is_("andromedad restarts") else 1}
        if path == "/v2/generations?limit=1":
            return 200, {"current": self.current, "good": None}
        if path.startswith("/v2/audit?after_seq="):
            after = int(re.search(r"\d+", path.split("=")[1])[0])
            return 200, {"records": self.audit[after:], "next": None, "tail_seq": len(self.audit)}
        return 200, {"change": self.changes[path.split("/")[3]]}

    def cli(self, *args, timeout=0):
        match [a for a in args if a not in ("--yes", "--json")]:
            case ["approvals", "show", item]:
                return 0, json.dumps({"approval": {"digest": f"d-{item}"}})
            case ["approvals", "approve", item, "--digest", digest]:
                assert digest == f"d-{item}"
                self.changes[item[2:]]["state"] = "approved"
            case ["change", "apply", cid]:
                assert self.changes[cid]["state"] == "approved"
                if self.is_("the apply fails"):
                    return 1, ""
                self.current += 1
                self.content[self.current] = {**self.content[self.current - 1], **self.changes[cid]["files"]}
                if not self.is_("LISA is not restarted"):
                    self.start_lisa()
                self.applied = True
            case other:
                raise AssertionError(other)
        return 0, ""


class Machine(Containers):
    """The same with everything the kinds of G-B2 change. `live` is what is
    in effect: the current generation's content, unless a defect keeps the
    one before."""

    def __init__(self, scenarios, broken=None):
        super().__init__(scenarios, broken)
        self.live, self.minute, self.kind, self.keys, self.born = {}, 0, None, {}, False

    def take_effect(self, when):
        if not self.is_(f"the {self.kind} {when}"):
            self.live = self.content[self.current]
        if text := self.live.get("models/routes.toml"):
            chat = tomllib.loads(text)["routes"]["chat"]
            assert chat["provider"] in self.keys and chat["model"].split("mock-")[1] in self.played
            self.model = chat["model"]
        else:
            self.model = ct.MODEL
        self.offered = {ct.PROPOSE: None, "read": None} | {
            f"mcp__andromeda__{path.split('/')[1]}": text for path, text in self.live.items()
            if re.fullmatch("tools/[^/]+/run", path)}

    def call(self, name, arguments):
        if name == "read":
            return self.live[arguments["path"].removeprefix("/var/lib/andromeda/lisa/")]
        return super().call(name, arguments)

    def mock_control(self, method, path):
        minute, before = self.clock.now // 60, self.minute
        self.minute = minute
        if path == "/_mock/requests" and minute > before and "schedules/gb2_minute.toml" in self.live and self.born:
            text = tomllib.loads(self.live["schedules/gb2_minute.toml"])["action"]["prompt"]
            self.ask(0, f"A scheduled run.\n{text}")
            if self.is_("the schedule's question fails"):
                self.log[-1]["status"] = 502
        return super().mock_control(method, path)

    def sut_exec(self, argv, stdin=None, **kwargs):
        if argv[1:3] == ["keys", "add"]:
            self.keys = {argv[3]: stdin.decode(), "anthropic": KEY}
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if argv[-1].endswith("/api/birth"):
            soul = self.ask(0, "Seed:\n{}\n\nBirth yourself. Output JSON only.")
            self.born = soul is not None and {"name", "identity", "purpose", "constitution", "first_value",
                                              "first_desire"} <= set(json.loads(soul["text"]))
            if self.is_("LISA is not born"):
                self.born = False
            end = {"kind": "done"} if self.born or self.is_("the birth is only said") else {"kind": "error", "code": "network"}
            self.born = self.born and not self.is_("the birth is only said")
            out = f"data: {json.dumps({'kind': 'step', 'name': 'seed'})}\n\n: ping\n\ndata: {json.dumps(end)}\n\n"
            return subprocess.CompletedProcess(argv, 0, out.encode(), b"")
        return super().sut_exec(argv, stdin, **kwargs)

    def api(self, method, path, body=None, user="root"):
        if found := re.fullmatch(r"/v2/generations/(\d+)/diff/(\d+)", path):
            a, b = (self.content[int(n)] for n in found.groups())
            return 200, [p for p in {*a, *b} if a.get(p) != b.get(p)]
        return super().api(method, path, body, user)

    def cli(self, *args, timeout=0):
        if args[1:3] == ("gen", "rollback"):
            if self.is_("the rollback fails"):
                return 1, ""
            self.current += 1
            self.content[self.current] = self.content[1 if self.is_("rolled back to other content") else int(args[3])]
            self.take_effect("outlives the rollback")
            if not self.is_("the rollback is unrecorded"):
                self.audit.append({"kind": "generation.activated", "data": {
                    "source": "rollback", "to": int(args[3]), "by": "operator"}})
            return 0, ""
        done = super().cli(*args, timeout=timeout)
        if args[2:4] == ("change", "apply"):
            self.applied = False
            [path, *_] = self.changes[args[4]]["files"]
            self.kind = {"tools": "tool", "skills": "skill", "schedules": "schedule", "models": "model"}[
                path.split("/")[0]] if self.current > 2 else None
            self.take_effect("never arrives")
        return done


class FiveKindsGateTests(unittest.TestCase):
    def run_gate(self, broken=None):
        with tempfile.TemporaryDirectory() as tmp:
            env, path = Machine(tmp, broken), Path(tmp) / "report.json"
            keys = {"anthropic": KEY, "openai": OTHER_KEY}
            with mock.patch.object(ct, "time", env.clock), mock.patch.object(b2, "time", env.clock), \
                    contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
                ct.report(b2.GATE, path, keys.values(), lambda: b2.run(env, tmp, keys))
            for key in keys.values():
                self.assertNotIn(key, out.getvalue())
            [record] = map(json.loads, path.read_text().splitlines())
            return record["result"], record["fields"], out.getvalue()

    def test_four_kinds_work_and_the_gate_is_still_no_pass(self):
        result, fields, _ = self.run_gate()
        self.assertEqual((result, fields.get("why")), ("skip", None))
        self.assertEqual((fields["ran"], fields["skipped"]), ("tool,skill,schedule,model", "package"))
        self.assertEqual(fields["approved"], "tool")

    def test_every_defect_fails(self):
        away = "the scheduled prompt reached the model [200]"
        not_offered = 'the mock saw a mismatch: tool "mcp__andromeda__gb2_report" is not offered'
        for broken, needle in {
            "the tool never arrives": f"tool: applied: {not_offered}",
            "the tool outlives the rollback": "tool: rolled back: control: before the change the mock should miss",
            "the skill never arrives": "skill: applied: the mock saw a mismatch: tool result for",
            "the skill outlives the rollback": "skill: rolled back: the mock saw a mismatch: tool result for",
            "the schedule never arrives": "schedule: applied: the scheduled prompt reached the model [], not with 200",
            "the birth is only said": "schedule: applied: the scheduled prompt reached the model [], not with 200",
            "LISA is not born": "after nothing: LISA was not born: curl exited 0, the last word was {'kind': 'error'",
            "the schedule outlives the rollback": f"schedule: rolled back: {away}",
            "the schedule's question fails": "schedule: applied: the scheduled prompt reached the model [502]",
            "the model never arrives": f"model: applied: another model was asked: {ct.MODEL}",
            "the model outlives the rollback": f"model: rolled back: another model was asked: {b2.OTHER_MODEL}",
            "rolled back to other content": "tool: generation 4 does not have the content of 2",
            "the rollback is unrecorded": "tool: no generation.activated record says the operator rolled back",
            "the rollback fails": "after nothing: gen rollback 2 exited 1",
            "a program needs no person": "tool: a tool with a program did not wait for a person",
            "the control has it": "tool: before the change: control: before the change the mock should miss",
            "the proposing turn fails": "tool: LISA's proposal: the turn ended done (exit 3)",
            "the proposal is refused": "after nothing: proposed by [], not once by LISA",
        }.items():
            with self.subTest(broken):
                result, fields, out = self.run_gate(broken)
                self.assertEqual(result, "fail", fields)
                self.assertIn(needle, out)

    def test_a_kind_that_did_not_run_fails(self):
        _, fields, out = self.run_gate("the rollback fails")
        self.assertIn("not finished: tool, skill, schedule, model", out)
        self.assertEqual(fields["ran"], "")

    def test_the_kinds_are_the_roadmaps(self):
        roadmap = (ROOT / "docs/v0.2/04-roadmap.md").read_text()
        self.assertIn("加工具、改技能、加日程、换默认模型、装软件包、改界面面板", roadmap)
        self.assertEqual(b2.FIVE, ("tool", "skill", "schedule", "model", "package"))

    def test_the_ui_panel_is_a_skip_before_anything_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            done = subprocess.run([ROOT / "tests/acceptance/g-b2-six-changes.sh"], capture_output=True, text=True, env={
                "PATH": "/usr/bin:/bin", "ANDROMEDA_IMAGE": "none", "ANDROMEDA_GATE": "G-B2/ui-panel",
                "ANDROMEDA_REPORT_JSON": str(report)})
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(json.loads(report.read_text())["result"], "skip")


class VisibilityGateTests(unittest.TestCase):
    def run_gate(self, broken=None, missed=0):
        with tempfile.TemporaryDirectory() as tmp:
            env = Containers(tmp, broken)
            env.missed = missed
            path = Path(tmp) / "report.json"
            with mock.patch.object(ct, "time", env.clock), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(out):
                status = ct.report("G-C1", path, [KEY], lambda: g.run(env, tmp, KEY))
            [record] = map(json.loads, path.read_text().splitlines())
            self.assertNotIn(KEY, out.getvalue() + json.dumps(record))
            self.assertEqual((record["gate"], status), ("G-C1", 0 if record["result"] == "ok" else 1))
            return record["result"], record["fields"]

    def test_a_tool_that_is_there_in_time_passes(self):
        result, fields = self.run_gate()
        self.assertEqual(result, "ok", fields)
        self.assertLessEqual(1000, int(fields["visible_ms"]))
        self.assertLessEqual(int(fields["visible_ms"]), 5000)

    def test_every_defect_fails(self):
        for broken, needle in {
            "setup fails": "the runner: RuntimeError: andromeda setup for anthropic exited 8: no: <key>",
            "the control has it": "control: before the change the mock should miss mcp__andromeda__gc1_report",
            "the proposal is refused": "proposed by [], not once by LISA in its session: call_1: {\"error\"",
            "not LISA's change": "proposed by ['operator'], not once",
            "no session": "proposed by ['harness without a session'], not once",
            "two changes": "proposed by ['harness', 'harness'], not once",
            "another title": 'LISA\'s change "something else" is awaiting_approval',
            "the change is not valid": 'LISA\'s change "add the tool gc1_report" is rejected',
            "a program needs no person": "a tool with a program did not wait for a person",
            "the apply fails": 'applying "add the tool gc1_report" exited 1',
            "LISA is not restarted": 'the mock saw a mismatch: tool "mcp__andromeda__gc1_report" is not offered',
            "the tool is never listed": 'the mock saw a mismatch: tool "mcp__andromeda__gc1_report" is not offered',
            "the next turn is slow": "the next turn had it 6.0 s after the apply, the limit is 5 s",
            "the tool says something else": "the mock saw a mismatch: tool result for",
            "asked twice": "the model was asked [(0, 200), (0, 200), (1, 200)]",
            "another model": "another model was asked: claude-mock-other",
            "another answer": "the turn ended done (exit 0), without the scenario's last sentence",
            "the turn fails": "the turn ended done (exit 3)",
            "the proposing turn fails": "the turn ended done (exit 3)",
            "andromedad restarts": "andromedad was restarted on the way",
        }.items():
            with self.subTest(broken):
                result, fields = self.run_gate(broken)
                self.assertEqual(result, "fail")
                self.assertIn(needle, fields["why"])

    def test_a_lisa_that_is_not_up_yet_is_asked_again_within_the_limit(self):
        result, fields = self.run_gate(missed=2)
        self.assertEqual(result, "ok", fields)
        self.assertGreaterEqual(int(fields["visible_ms"]), 3000)
        result, fields = self.run_gate(missed=99)
        self.assertEqual(result, "fail")
        self.assertIn("no turn had reached the model: it ended error", fields["why"])

    def test_the_limit_is_the_roadmaps(self):
        roadmap = (ROOT / "docs/v0.2/04-roadmap.md").read_text()
        self.assertIn(f"| G-C1 | 变更生效不需要重启机器，{ct.VISIBLE_SECONDS} 秒内对下一轮对话可见 |", roadmap)


class ChangeTurnTests(unittest.TestCase):
    def test_the_scenario_is_the_mocks(self):
        """TOML that reads back as written, whatever the content holds, with
        only the keys the mock's parser knows."""
        arguments = {"base_generation": 3, "operations": [{"content": 'a "b"\n\\ é\t', "mode": "0755"}], "x": True}
        play = tomllib.loads(ct.scenario('say "it"', "a_tool", arguments, "7"))
        first, second = play["turn"]
        self.assertEqual(first["respond"]["tool_calls"], [{"id": ct.CALL, "name": "a_tool", "input": arguments}])
        self.assertEqual(first["expect"], {"last_user_contains": 'say "it"', "tools_include": ["a_tool"]})
        self.assertEqual(second["expect"], {"tool_result_for": ct.CALL, "tool_result_contains": "7"})
        self.assertNotIn("tool_result_contains", tomllib.loads(ct.scenario("m", "t", {}))["turn"][1]["expect"])
        source = (ROOT / "tests/mock-upstream/src/scenario.rs").read_text()
        for key in {*play, *first, *first["expect"], *second["expect"], *first["respond"], *first["respond"]["usage"]}:
            self.assertRegex(source, rf"\b(pub {key}: |rename = \"{key}\")")

    def test_the_words_it_looks_for_are_the_mocks(self):
        source = (ROOT / "tests/mock-upstream/src/lib.rs").read_text()
        self.assertIn(f'format!("{ct.NOT_OURS} {{needle:?}}")', source)
        self.assertIn('format!("tool {missing:?} is not offered")', source)
        self.assertIn('kind: "change.proposed"', (ROOT / "crates/andromeda-daemon/src/changes.rs").read_text())
        tools = json.loads((ROOT / "crates/andromeda-mcp/golden/tools-list.json").read_text())
        self.assertIn(f'"{ct.PROPOSE.removeprefix("mcp__andromeda__")}"', json.dumps(tools))

    def test_a_reason_is_a_skip_and_a_problem_a_failure(self):
        for problems, fields, result in (([], {}, "ok"), ([], {"reason": "pending"}, "skip"),
                                         (["a\nb"], {"reason": "pending"}, "fail")):
            with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                status = ct.report("G-X/y", Path(tmp) / "r", [KEY], lambda: (problems, fields))
                record = json.loads((Path(tmp) / "r").read_text())
            self.assertEqual((record["result"], status), (result, 1 if result == "fail" else 0))
            self.assertNotIn("\n", record["fields"].get("why", ""))


if __name__ == "__main__":
    unittest.main()
