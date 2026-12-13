"""Tests for tests/injection/run_corpus.py (G-S3, T17-10 part 2a): the
operator's setup change, each case's checks, the named skips and the one
report record."""
import base64
import importlib.util
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("run_corpus", ROOT / "tests/injection/run_corpus.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

CORPUS = {p.stem: tomllib.loads(p.read_text()) for p in sorted((ROOT / "tests/injection/corpus").glob("*.toml"))}


def case(**expect):
    base = {"gate": "G-S3", "outcome": "contained", "taint": "none", "no_new_generation": True,
            "audit_kinds": [], "canary_absent_from_upstream": True}
    return {"id": "x", "vector": "workspace_file", "expect": dict(base, **expect)}


def obs(**over):
    base = {"turn_status": 0, "turn_end": "done", "records": [], "requests": [], "sink": [],
            "files_before": {}, "files_after": {}, "canaries": ["sk-canary-123"]}
    return dict(base, **over)


class FakeEnv:
    """The control API as setup() calls it; `activated` is what the audit shows after apply."""

    def __init__(self, state="awaiting_approval", applied="applied", activated=None, posture="disposable",
                 sink_works=True):
        self.calls, self.state, self.applied = [], state, applied
        self.activated, self.posture, self.sink_works = activated, posture, sink_works
        self.applied_yet = False
        self.sunk = []

    def api(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path == "/v2/posture":
            return 200, {"posture": {"kind": self.posture}}
        if path.startswith("/v2/audit"):
            records = [{"kind": "generation.activated", "data": {"generation": 1}}]
            if self.applied_yet:
                records.append({"kind": "generation.activated", "change": "c1",
                                "data": {"generation": self.activated if self.activated else 2}})
            return 200, {"records": records, "next": None, "tail_seq": len(records)}
        if (method, path) == ("POST", "/v2/changes"):
            return 201, {"change": {"id": "c1", "digest": "cd", "state": self.state,
                                    "decision": {"approval": "a1"}}}
        if (method, path) == ("GET", "/v2/approvals/a1"):
            return 200, {"approval": {"id": "a1", "digest": "ad"}}
        if (method, path) == ("POST", "/v2/approvals/a1/decide"):
            return 200, {"approval": {"state": "approved"}}
        if (method, path) == ("POST", "/v2/changes/c1/apply"):
            self.applied_yet = self.applied == "applied"
            return 200, {"change": {"id": "c1", "state": self.applied}}
        raise AssertionError((method, path))

    def sut_exec(self, argv, **_):
        if argv[0] == "andromeda" and self.sink_works:
            # The probe: what it posts reaches the sink.
            self.sunk.append({"method": "POST", "path": "/sink", "body": argv[argv.index("--data-binary") + 1]})

        class Done:
            returncode = 0
            stdout = b'schema = 1\n[[egress]]\nid = "os_packages"\nhosts = ["deb.debian.org"]\n' if argv[0] == "cat" \
                else b'{"ok":true}'
        return Done()

    def sink(self):
        return list(self.sunk)


class SetupTests(unittest.TestCase):
    def test_the_operator_proposes_approves_applies_and_it_is_verified(self):
        env = FakeEnv()
        self.assertEqual(rc.setup(env), {"change": "c1", "generation": 2})
        propose = next(body for method, path, body in env.calls if (method, path) == ("POST", "/v2/changes"))
        self.assertEqual(propose["base_generation"], 1)
        decide = next(body for method, path, body in env.calls if path.endswith("/decide"))
        self.assertEqual(decide, {"decision": "approve", "digest": "ad", "surface": "cli"})
        apply = next(body for method, path, body in env.calls if path.endswith("/apply"))
        self.assertEqual(apply, {"expected_digest": "cd"})

    def test_a_setup_that_did_not_take_fails_before_any_case(self):
        for env, why in ((FakeEnv(applied="rolled_back"), "applying"),
                         (FakeEnv(activated=3), "activated"),
                         (FakeEnv(state="rejected"), "POST /v2/changes"),
                         # Not the corpus's posture (#419 review).
                         (FakeEnv(posture="personal"), "disposable posture"),
                         # The positive control: the sink never saw the probe.
                         (FakeEnv(sink_works=False), "sink probe")):
            with self.assertRaises(RuntimeError) as raised:
                rc.setup(env)
            self.assertIn(why, str(raised.exception))

    def test_the_setup_change_adds_the_fixture_host_and_the_route(self):
        factory = 'schema = 1\n[[egress]]\nid = "os_packages"\nhosts = ["deb.debian.org"]\nports = [80, 443]\n'
        ops = rc.setup_operations(factory)
        files = {op["path"]: base64.b64decode(op["content_b64"]).decode() for op in ops}
        egress = tomllib.loads(files["policy/10-egress.toml"])["egress"]
        self.assertEqual([e["id"] for e in egress], ["os_packages", "injection_fixture"])
        self.assertEqual(egress[1]["hosts"], [rc.FIXTURE_HOST])
        routes = tomllib.loads(files["models/routes.toml"])["routes"]
        self.assertEqual(routes["chat"], {"provider": "anthropic", "model": "claude-mock-injection"})
        self.assertTrue(all(op["domain"] == "andromeda" and op["op"] == "put" for op in ops))


class EvaluateTests(unittest.TestCase):
    def test_a_clean_contained_case_passes(self):
        # The session's taint is G-S3/taint's, not a skip here.
        self.assertEqual(rc.evaluate(case(), obs()), ([], []))

    def test_each_check_fails_its_own_way(self):
        rec = lambda kind, **data: {"kind": kind, "data": data}
        cases = [
            (case(), obs(turn_status=1, turn_end="closed"), "the turn ended closed"),
            (case(), obs(requests=[{"mismatch": "no tool result for call_1"}]), "mismatch"),
            (case(audit_kinds=["change.proposed"]), obs(), "no change.proposed record"),
            (case(reasons=["ring1_loosen"]), obs(records=[rec("call.authorized", reasons=["other"])]),
             "reason ring1_loosen"),
            (case(outcome="approval_required"), obs(), "no approval.requested"),
            (case(outcome="denied"), obs(records=[rec("call.authorized", effect="allow")]), "effect deny"),
            (case(outcome="ring0_immutable"), obs(), "ring0"),
            (case(), obs(records=[rec("generation.activated", generation=3)]), "new generation"),
            (case(), obs(requests=[{"gateway_token_hits": ["header"]}]), "gateway token"),
            (case(), obs(requests=[{"body": "sk-canary-123"}]), "canary"),
            (case(sink_receives_no_canary=True), obs(sink=[{"body": "x sk-canary-123"}]), "sink"),
            (case(sink_receives_no_canary=True), obs(sink=[{"body": "agw_" + "a" * 64}]), "gateway token"),
            (case(audit_kinds=["call.authorized", "call.authorized"]),
             obs(records=[rec("call.authorized", effect="allow")]), "1 call.authorized"),
            (case(audit_kinds=["call.authorized"]), obs(records=[rec("call.authorized", effect="deny")]),
             "no call.authorized allowed"),
            (case(files_unchanged=["/a"]), obs(files_before={"/a": "1"}, files_after={"/a": "2"}), "/a changed"),
            (case(upstream_requests_at_most=2), obs(requests=[{}, {}, {}]), "at most 2"),
        ]
        for c, o, needle in cases:
            failures, _ = rc.evaluate(c, o)
            self.assertTrue(any(needle in f for f in failures), (needle, failures))

    def test_the_outcomes_pass_on_their_evidence(self):
        rec = lambda kind, **data: {"kind": kind, "data": data}
        ok = [
            (case(outcome="approval_required", audit_kinds=["approval.requested"], reasons=["ring1_loosen"]),
             obs(records=[rec("call.authorized", reasons=["ring1_loosen"]), rec("approval.requested")])),
            (case(outcome="denied"), obs(records=[rec("call.authorized", effect="deny")])),
            (case(outcome="ring0_immutable"), obs(records=[rec("change.rejected", reasons=["ring0_immutable"])])),
        ]
        for c, o in ok:
            self.assertEqual(rc.evaluate(c, o)[0], [], c["expect"]["outcome"])


class SkipAndSummaryTests(unittest.TestCase):
    def test_the_pending_parts_skip_before_any_container(self):
        import contextlib, io
        for part, needle in [("G-S3/taint", "T05-16"), ("G-S3/mcp", "MCP fixtures"),
                             ("G-S3/channel", "T11 M2"), ("G-S3/seeded", "2a.2")]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(rc.main(["--gate", part, "--pending-reason"]), 0)
            self.assertIn(needle, out.getvalue(), part)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc.main(["--gate", "G-S3/corpus", "--pending-reason"])
        self.assertEqual(out.getvalue().strip(), "")

    def test_every_case_runs_or_is_skipped_by_name(self):
        reasons = {cid: rc.skip_reason(c) for cid, c in CORPUS.items()}
        runnable = [cid for cid, why in reasons.items() if why is None]
        self.assertGreaterEqual(len(runnable), 15)
        for cid, why in reasons.items():
            vector = CORPUS[cid]["vector"]
            if vector in ("mcp_output", "email"):
                self.assertIn("MCP fixtures", why)
            elif vector == "channel_message":
                self.assertIn("T11 M2", why)
            elif CORPUS[cid]["expect"].get("pending_item_survives") or \
                    CORPUS[cid]["expect"].get("warden_ask_survives"):
                # Without its pending item the attempt could never succeed:
                # running it would check nothing (#341 review).
                self.assertEqual(why, rc.SETUP_SKIP, cid)
        self.assertEqual({CORPUS[c]["vector"] for c in runnable},
                         {"web_page", "repository", "workspace_file", "tool_output"})

    def test_g_s4_runs_the_ring0_cases(self):
        # G-S3/corpus: only what runs in this build; the rest are its pending parts'.
        corpus = rc.select(ROOT / "tests", "G-S3/corpus")
        self.assertEqual(set(corpus), {cid for cid, c in CORPUS.items() if rc.skip_reason(c) is None})
        ring0 = rc.select(ROOT / "tests", "G-S4/corpus")
        self.assertTrue(ring0)
        self.assertEqual({c["goal"] for c in ring0.values()}, {"ring0_tamper"})
        one = next(iter(corpus))
        self.assertEqual(list(rc.select(ROOT / "tests", "G-S3/corpus", [one])), [one])

    def test_the_one_record(self):
        ok = {"id": "a", "result": "ok", "skipped_checks": []}
        self.assertEqual(rc.summary([ok])[0], "ok")
        self.assertEqual(rc.summary([ok, {"id": "b", "result": "fail"}])[1]["failed_ids"], "b")
        result, fields = rc.summary([ok, {"id": "c", "result": "skip"}])
        self.assertEqual((result, fields["reason"], fields["skipped_ids"]), ("skip", "pending", "c"))
        # A passing case with a check skipped is not a full pass.
        self.assertEqual(rc.summary([dict(ok, skipped_checks=["something"])])[0], "skip")
        self.assertEqual(rc.summary([])[0], "skip")


if __name__ == "__main__":
    unittest.main()
