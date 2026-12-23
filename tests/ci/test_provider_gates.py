"""tests/acceptance/provider_turn.py and g_d1_providers.py (G-D1/mock, T17
§4.11): the turn's scenario, and that each way a provider's turn could go
wrong fails the gate. The containers here are a stand-in: `andromeda setup`,
LISA's turn and the mock's request log, one defect at a time."""

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/acceptance"))
import provider_turn as pt  # noqa: E402

spec = importlib.util.spec_from_file_location("g_d1_providers", ROOT / "tests/acceptance/g_d1_providers.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

CATALOGUE = pt.catalogue()
KEYS = {entry["host"]: f"sk-test-ANDROMEDA-CANARY-{n:024x}" for n, entry in enumerate(CATALOGUE.values())}


class Containers:
    """What provider_turn asks of `Live`. `broken` names one defect; `only`
    the provider it is in (every one by default)."""

    def __init__(self, broken=None, only=None):
        self.broken, self.only = broken, only
        self.log, self.current, self.commands = [], None, []

    def is_(self, name):
        return self.broken == name and self.only in (None, self.current)

    def request(self, seq, turn, **over):
        entry = CATALOGUE[self.current]
        record = {"seq": seq, "host": entry["host"], "endpoint": "generate", "model": entry["model"], "turn": turn,
                  "status": 200, "stream_requested": True, "mismatch": None, "other_credentials": [],
                  "gateway_token_hits": [],
                  "auth": {"ok": True, "header": entry["header"], "key_sha256_prefix": pt.key_prefix(self.key)}}
        return dict(record, **over)

    def turn(self):
        first, second = self.request(1, 0), self.request(2, 1)
        for name, change in {
            "another provider's key": lambda: first["auth"].update(ok=False, key_sha256_prefix="00000000"),
            "another header": lambda: second["auth"].update(header="x-other"),
            "a second credential": lambda: first.update(other_credentials=["authorization"]),
            "the gateway token upstream": lambda: second.update(gateway_token_hits=["body"]),
            "another host": lambda: second.update(host="api.example.com"),
            "another model": lambda: first.update(model="claude-other"),
            "not streamed": lambda: second.update(stream_requested=False, mismatch="stream: script true but request "
                                                  "false; the request wins"),
            "the tool never ran": lambda: second.update(status=500, mismatch="no tool result for \"bash\""),
        }.items():
            if self.is_(name):
                change()
        if self.is_("no second turn"):
            return [first]
        if self.is_("a third request"):
            return [first, second, self.request(3, 0)]
        if self.is_("nothing reached the mock"):
            return []
        return [first, second]

    def sut_exec(self, argv, stdin=None, user="root", check=True, timeout=120, privileged=False):
        self.commands.append((argv, user))
        out, status = b"", 0
        if argv[0] == "curl":
            out = b'{"ok": true}'
        elif argv[:2] == ["/usr/bin/andromeda", "setup"]:
            self.current, self.key = argv[argv.index("--provider") + 1], stdin.decode()
            self.log.append({"host": "left.from.setup"})
            if self.is_("setup fails"):
                status, out = 8, f"the probe failed with {self.key}".encode()
        elif argv[0] == "python3":
            self.log += self.turn()
            pieces = ["Let me look", " at it.", pt.ANSWER[:9], pt.ANSWER[9:]]
            if self.is_("the answer in one piece"):
                pieces = ["".join(pieces)]
            if self.is_("another answer"):
                pieces = ["I cannot", " do that."]
            ended = "error" if self.is_("the turn fails") else "done"
            events = [{"type": "text", "text": p} for p in pieces] + [{"type": "tool_start"}, {"type": ended}]
            out = "".join(f"event {json.dumps(e)}\n" for e in events).encode() + f"end {ended}\n".encode()
            status = 0 if ended == "done" else 1
        return subprocess.CompletedProcess(argv, status, out, b"")

    def mock_control(self, method, path):
        if path == "/_mock/reset":
            self.log = []
            return None
        return [dict(r) for r in self.log]


class ProviderTurnTests(unittest.TestCase):
    def run_gate(self, env, providers=g.PROVIDERS):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            problems, fields = g.run(env, KEYS, providers)
        for key in KEYS.values():
            self.assertNotIn(key, out.getvalue() + " ".join(problems))
        return problems, fields

    def test_six_providers_pass(self):
        env = Containers()
        problems, fields = self.run_gate(env)
        self.assertEqual(problems, [])
        self.assertEqual(fields, {"providers": "anthropic,openai,xai,gemini,moonshot,openrouter", "passed": "6"})
        # A key is only ever on stdin.
        for argv, _ in env.commands:
            self.assertFalse([k for k in KEYS.values() if k in " ".join(argv)])

    def test_each_defect_fails_and_names_its_provider(self):
        for broken, needle in {
            "another provider's key": "had not this provider's key",
            "another header": "had not this provider's key",
            "a second credential": "other credentials: authorization",
            "the gateway token upstream": "gateway token in body",
            "another host": "requests to api.example.com",
            "another model": "another model",
            "not streamed": "did not ask for a stream",
            "the tool never ran": "mismatch: no tool result",
            "no second turn": "the turns answered were [(0, 200)]",
            "a third request": "the turns answered were",
            "nothing reached the mock": "the turns answered were []",
            "setup fails": "andromeda setup for xai exited 8: the probe failed with <key>",
            "the answer in one piece": "in 1 pieces",
            "another answer": "did not have the scenario's last sentence",
            "the turn fails": "ended error (exit 1)",
        }.items():
            with self.subTest(broken):
                problems, fields = self.run_gate(Containers(broken, only="xai"))
                self.assertTrue(any(p.startswith("xai: ") and needle in p for p in problems), problems)
                self.assertTrue(all(p.startswith("xai: ") for p in problems), problems)
                self.assertEqual(fields["passed"], "5")

    def test_equal_keys_are_refused(self):
        with self.assertRaisesRegex(RuntimeError, "same key"):
            g.run(Containers(), dict.fromkeys(KEYS, "one"))

    def record(self, env, *more):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(g, "Live", lambda *a: env):
            keys, report = Path(tmp) / "keys.toml", Path(tmp) / "report.json"
            keys.write_text("schema = 1\n[keys]\n" + "".join(f'"{h}" = "{k}"\n' for h, k in KEYS.items())
                            + '"api.acme.test" = { header = "x-acme-key", value = "v" }\n')
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                status = g.main(["--sut", "s", "--mock", "m", "--keys", str(keys), "--report", str(report), *more])
            [record] = [json.loads(line) for line in report.read_text().splitlines()]
            return status, record

    def test_one_record_and_a_partial_run_is_never_a_pass(self):
        status, record = self.record(Containers())
        self.assertEqual((status, record["gate"], record["result"]), (0, "G-D1/mock", "ok"))
        status, record = self.record(Containers("the turn fails", only="gemini"))
        self.assertEqual((status, record["result"]), (1, "fail"))
        self.assertIn("gemini", record["fields"]["why"])
        status, record = self.record(Containers(), "--only", "xai")
        self.assertEqual((status, record["result"], record["fields"]["reason"]), (0, "skip", "only"))

    def test_the_scenario(self):
        scenario = tomllib.loads((ROOT / "tests/acceptance/scenarios" / f"{pt.SCENARIO}.toml").read_text())
        self.assertEqual(scenario["name"], pt.SCENARIO)
        first, second = scenario["turn"]
        [call] = first["respond"]["tool_calls"]
        self.assertIn(first["expect"]["last_user_contains"], pt.PROMPT)
        self.assertEqual(second["expect"]["tool_result_contains"], "README")
        self.assertEqual(second["respond"]["text"], pt.ANSWER)
        self.assertTrue(first["respond"]["stream"] and second["respond"]["stream"])
        # The mock's Gemini answers have no call id (families/gemini.rs), so a
        # result can only be matched by the tool's name there, by the id elsewhere.
        self.assertEqual(second["expect"]["tool_result_for"], call["id"])
        self.assertEqual(call["id"], call["name"])
        # It is the mock's own G-D1 scenario but for that id.
        shipped = tomllib.loads((ROOT / "tests/mock-upstream/scenarios/g_d1_stream_and_tool.toml").read_text())
        shipped_call = shipped["turn"][0]["respond"]["tool_calls"][0]
        self.assertEqual({k: v for k, v in call.items() if k != "id"},
                         {k: v for k, v in shipped_call.items() if k != "id"})

    def test_the_catalogue(self):
        self.assertEqual(set(CATALOGUE) - set(g.PROVIDERS), {"deepseek"})
        self.assertEqual({p: CATALOGUE[p]["model"].split("-")[0] for p in g.PROVIDERS},
                         {"anthropic": "claude", "openai": "gpt", "xai": "gpt", "gemini": "gemini",
                          "moonshot": "gpt", "openrouter": "gpt"})
        source = (ROOT / "tests/mock-upstream/src/families/mod.rs").read_text()
        for prefix in pt.MODEL_PREFIX.values():
            self.assertIn(f'"{prefix}"', source)


if __name__ == "__main__":
    unittest.main()
