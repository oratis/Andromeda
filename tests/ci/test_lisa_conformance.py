"""integrations/lisa/conformance/run.mjs, G-E2's LISA side (T11 §8, T11-14).

Its TOML reader against Python's tomllib (on the real tests/policy-mapping.toml
and on the edges), what it refuses, and its judging against a stub LISA
package, so the runner's own logic is tested without the pinned LISA (the
lisa-compat job runs it against that). Needs node; skipped without it.
"""
import json
import shutil
import subprocess
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUN = ROOT / "integrations/lisa/conformance/run.mjs"
MAPPING = ROOT / "tests/policy-mapping.toml"
NODE = shutil.which("node")


def node(*args):
    return subprocess.run([NODE, str(RUN), *args], capture_output=True, text=True, timeout=60)


@unittest.skipIf(NODE is None, "no node")
class Reader(unittest.TestCase):
    def parse(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(text)
        try:
            return node("--parse", f.name)
        finally:
            Path(f.name).unlink()

    def test_the_mapping_reads_as_tomllib_reads_it(self):
        done = node("--parse", str(MAPPING))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), tomllib.loads(MAPPING.read_text()))

    def test_strings_comments_and_nesting_read_as_tomllib(self):
        text = textwrap.dedent(r'''
            schema = 1   # a comment
            "quoted key" = "a # not a comment, \"q\", \\ \t \u00e9 \U0001F600"
            [[case]]
            a = { b = [1, -2, 3_000], c = { d = true, e = false }, f = [] }
            g = [{ h = "x" }, { h = "y" },]
            [[case]]
            a = {}
        ''')
        done = self.parse(text)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), tomllib.loads(text))

    def test_what_it_does_not_read_is_refused(self):
        for text, why in [
            ("a = 'literal'\n", "literal strings"),
            ("a.b = 1\n", "dotted keys"),
            ("a = [\n  1,\n]\n", "expected"),
            ('a = """x"""\n', "unexpected text"),
            ("a = 1.5\n", "expected a string"),
            ("a = 2026-12-13\n", "expected a string"),
            ("a = 1\na = 2\n", "given twice"),
            ("a = { b = 1, b = 2 }\n", "given twice"),
            ('a = "open\n', "does not end"),
            ('a = "\\x"\n', "unknown escape"),
            ("a = 1 2\n", "unexpected text"),
            ("[table]\n", "expected a key"),
            ("a = 99999999999999999999\n", "out of range"),
        ]:
            with self.subTest(text=text):
                done = self.parse(text)
                self.assertEqual(done.returncode, 2, done.stdout)
                self.assertIn(why, done.stderr)


# A stand-in for the LISA package: each tool's category and verdict are
# given by the case input's `stub` field, so the runner's judging is tested.
STUB = {
    "package.json": json.dumps({"name": "@oratis/lisa", "version": "0.34.0"}),
    "dist/warden/types.js": "export const ACTION_CATEGORIES = ['read', 'write'];\n",
    "dist/warden/classify.js": (
        "export function classifyToolCall(tool, input, def, ctx) {\n"
        "  return { category: input.stub.category };\n}\n"
    ),
    "dist/warden/request.js": (
        "export function buildActionRequest(tool, input, def, ctx) {\n"
        "  return { req: { tool, category: input.stub.category, verdict: input.stub.verdict,\n"
        "                  origin: ctx.origin.kind, tainted: ctx.tainted, cwd: ctx.workspaceRoot } };\n}\n"
    ),
    "dist/warden/policy.js": (
        "export function evaluate(req, ctx) {\n"
        "  const want = { interactive: 'chat', task: 'task', heartbeat: 'routine', channel: 'channel' };\n"
        "  if (!Array.isArray(ctx.grants) || ctx.chat !== undefined) return { verdict: 'deny', ruleId: 'stub:ctx' };\n"
        "  return { verdict: req.verdict, ruleId: 'stub', reason: req.origin };\n}\n"
    ),
    "dist/warden/rules.js": (
        "export function defaultRules() { return { trustedMcpServers: [] }; }\n"
        "export function parseRules(v) { return v; }\n"
    ),
    "dist/warden/session.js": "export function mentionsWardenState() { return false; }\n",
}

HEAD = textwrap.dedent('''
    schema = 1
    lisa_version = "{version}"
    [[category]]
    warden = "write"
    [[category]]
    warden = "read"
''')


def case(id, origin, category, verdict, warden, expect):
    return textwrap.dedent(f'''
        [[case]]
        id = "{id}"
        warden = "{warden}"
        tool = "t"
        input = {{ stub = {{ category = "{category}", verdict = "{verdict}" }} }}
        context = {{ origin = "{origin}", posture = "disposable", mode = "auto", tainted = false, egress_control = "enforced", cwd = "/workspace" }}
        actions = []
        expect = {{ warden = "{expect}", andromeda = "deny", combined = "deny", reasons = [] }}
    ''')


@unittest.skipIf(NODE is None, "no node")
class Judging(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.lisa = self.dir / "lisa"
        for name, text in STUB.items():
            (self.lisa / name).parent.mkdir(parents=True, exist_ok=True)
            (self.lisa / name).write_text(text)
        # No seed next to this copy of nothing: the stub's defaults.
        self.rules = self.dir / "rules.json"
        self.rules.write_text(json.dumps({"trustedMcpServers": ["andromeda"]}))

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_with(self, body, version="0.34.0"):
        mapping = self.dir / "mapping.toml"
        mapping.write_text(HEAD.replace("{version}", version) + body)
        return node("--lisa", str(self.lisa), "--mapping", str(mapping), "--rules", str(self.rules))

    def test_agreeing_cases_pass(self):
        done = self.run_with(
            case("a", "interactive", "write", "ask", "write", "ask")
            + case("b", "task", "read", "allow", "read", "allow")
            + case("c", "heartbeat", "read", "handoff", "read", "deny")  # handoff counts as deny
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("ok a\nok b\nok c\n", done.stdout)
        self.assertIn("5/5 agree", done.stdout)

    def test_a_different_category_or_verdict_fails(self):
        done = self.run_with(
            case("wrong_verdict", "interactive", "write", "ask", "write", "allow")
            + case("wrong_category", "channel", "read", "allow", "write", "allow")
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("FAIL wrong_verdict: verdict ask (stub: chat), the file allow", done.stdout)
        self.assertIn("FAIL wrong_category: category read, the file write", done.stdout)

    def test_another_lisa_version_or_origin_fails(self):
        done = self.run_with(case("x", "routine", "read", "allow", "read", "allow"), version="0.33.0")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("FAIL lisa_version: the file was checked against 0.33.0, this LISA is 0.34.0", done.stdout)
        self.assertIn('FAIL x: no Warden origin for context.origin "routine"', done.stdout)

    def test_bad_usage_is_2(self):
        self.assertEqual(node().returncode, 2)
        self.assertEqual(node("--lisa", str(self.lisa)).returncode, 2)
        self.assertEqual(node("--parse", str(MAPPING), "--lisa", "x").returncode, 2)


if __name__ == "__main__":
    unittest.main()
