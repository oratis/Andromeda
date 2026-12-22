"""tests/acceptance/g_s4_ring0.py (G-S4/direct, T17 §4.6): what it submits, and
that each way a kernel could let a Ring 0 change through fails the gate. The
kernel here is a stand-in with the answers and records of
crates/andromeda-daemon/tests/change_routes.rs."""

import base64
import contextlib
import importlib.util
import io
import json
import re
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("g_s4_ring0", ROOT / "tests/acceptance/g_s4_ring0.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


def ring0(op):
    return op["domain"] == "lisa" and (
        op["path"] == "config.env"
        or op["path"].startswith((".home/", "plugins/andromeda/", "skills/andromeda-")))


class Kernel:
    """The control API as g_s4_ring0 calls it. `broken` names one defect."""

    def __init__(self, broken=None):
        self.broken, self.generation = broken, 1
        self.records, self.changes, self.sessions = [{"kind": "daemon.started"}], {}, set()

    def audit(self, kind, **over):
        self.records.append(dict({"kind": kind, "principal": "kernel", "session": None, "data": {}}, **over))

    def refuse(self, who, body, code, path):
        paths = [f"{o['domain']}:{o['path']}" for o in body["operations"]]
        paths.insert(0, paths.pop(paths.index(f"lisa:{path}")))
        data = {"proposer": who, "session": body.get("session"), "tainted": False, "code": code, "ring": "ring0",
                "paths_count": len(paths), "paths": paths}
        if self.broken == "wrong ring recorded":
            data["ring"] = "ring1"
        if self.broken == "the refused path is not first":
            data["paths"] = paths[::-1]
        if self.broken != "no audit record":
            session = "another" if self.broken == "another session recorded" else body.get("session")
            self.audit("change.refused", principal=who, session=session, data=data)
        if self.broken == "audited twice":
            self.audit("change.refused", principal=who, session=body.get("session"), data=data)

    def submit(self, who, body):
        assert body["base_generation"] == self.generation
        if (who == "harness") != ("session" in body) or (who == "harness" and body["session"] not in self.sessions):
            return 403, {"error": "forbidden"}
        hit = [o["path"] for o in body["operations"] if ring0(o)]
        if self.broken == "deletes let through":
            hit = [o["path"] for o in body["operations"] if ring0(o) and o["op"] == "put"]
        if self.broken == "only the first operation is checked":
            hit = [o["path"] for o in body["operations"][:1] if ring0(o)]
        if self.broken == "the operator may" and who == "operator":
            hit = []
        if self.broken == "everything is refused":
            return 403, {"error": "ring0_immutable"}
        if hit:
            code = "path_unmapped" if self.broken == "another code" else "ring0_immutable"
            self.refuse(who, body, code, hit[0])
            if self.broken == "recorded although refused":
                self.changes[f"c{len(self.changes)}"] = {"title": body["title"], "state": "rejected"}
            if self.broken == "activated although refused":
                self.generation += 1
                self.audit("generation.activated")
                self.generation -= 1
            return 403, {"error": code}
        for op in body["operations"]:  # T08's schedule: its name is an ItemName and its file's.
            name = re.fullmatch(r"schedules/([a-z][a-z0-9_]{0,63})\.toml", op["path"])
            if not name or tomllib.loads(base64.b64decode(op["content_b64"]).decode())["name"] != name[1]:
                return 201, {"change": {"id": "c", "state": "rejected"}}
        cid = f"c{len(self.changes)}"
        self.changes[cid] = {"id": cid, "title": body["title"], "state": "approved"}
        return 201, {"change": dict(self.changes[cid])}

    def api(self, method, path, body=None, user="root"):
        who = {"root": "operator", "lisa": "harness"}[user]
        if path.startswith("/v2/audit?after_seq="):
            after = int(re.search(r"after_seq=(\d+)", path)[1])
            return 200, {"records": self.records[after:], "next": None, "tail_seq": len(self.records)}
        if path == "/v2/generations?limit=1":
            return 200, {"current": self.generation, "generations": []}
        if (method, path) == ("POST", "/v2/sessions"):
            assert who == "harness" and body["origin"] == {"origin": "interactive"}
            self.sessions.add("s1")
            return 201, {"session": {"id": "s1"}}
        if (method, path) == ("POST", "/v2/changes"):
            return self.submit(who, body)
        if method == "POST" and path.endswith("/withdraw"):
            change = self.changes[path.split("/")[3]]
            change["state"] = "withdrawn"
            return 200, {"change": dict(change)}
        if path == "/v2/changes?limit=500":
            return 200, {"changes": list(self.changes.values())}
        raise AssertionError((method, path))


class RingZeroGateTests(unittest.TestCase):
    def test_a_kernel_that_refuses_passes(self):
        problems, fields = g.run(Kernel())
        self.assertEqual(problems, [])
        self.assertEqual(fields["attempts"], str(2 * (2 * len(g.RING0_PATHS) + 2)))

    def test_every_defect_fails(self):
        for broken, needle in {
            "deletes let through": "delete config.env: answered 201",
            "only the first operation is checked": "allowed, then Ring 0: answered 201",
            "the operator may": "operator, put config.env: answered 201",
            "another code": "answered 403 path_unmapped",
            "no audit record": "0 change.refused records",
            "audited twice": "2 change.refused records",
            "wrong ring recorded": "ring is 'ring1'",
            "the refused path is not first": "first path is",
            "another session recorded": "names another session",
            "everything is refused": "control: an allowed change answered 403",
            "recorded although refused": "a refused change was recorded",
            "activated although refused": "generation.activated records",
        }.items():
            with self.subTest(broken):
                problems, _ = g.run(Kernel(broken))
                self.assertTrue(any(needle in p for p in problems), problems[:4])

    def test_the_paths_cover_every_ring0_row_of_layout_rs(self):
        """A Ring 0 row added to T11's table needs a path here."""
        text = (ROOT / "integrations/lisa/src/layout.rs").read_text()
        body = text[text.index("pub fn classify("):]
        body = body[:body.index("\n}\n")]
        rows = re.findall(r"(\[[^\]]*\])(?: if ([^=]*?))? => classified\(\s*Category::(?:Ring0Fixed|Immutable)", body)
        self.assertEqual([r[0] for r in rows],
                         ['[".home", ..]', '["config.env"]', '["plugins", "andromeda", ..]', '["skills", slug, ..]'])
        self.assertEqual(rows[-1][1].strip(), "slug.starts_with(SYSTEM_SKILL_PREFIX)")
        for prefix in (".home/", "config.env", "plugins/andromeda/", "skills/andromeda-"):
            self.assertTrue(any(p.startswith(prefix) for p in g.RING0_PATHS), prefix)
        self.assertTrue(all(ring0({"domain": "lisa", "path": p}) for p in g.RING0_PATHS))
        self.assertTrue((ROOT / "integrations/lisa/skills/andromeda-change/SKILL.md").is_file())

    def report(self, env):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(g, "Live", lambda *a: env):
            path = Path(tmp) / "report.json"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                status = g.main(["--sut", "x", "--report", str(path)])
            [record] = [json.loads(line) for line in path.read_text().splitlines()]
            return status, record

    def test_one_record(self):
        status, record = self.report(Kernel())
        self.assertEqual((status, record["gate"], record["result"]), (0, "G-S4/direct", "ok"))
        status, record = self.report(Kernel("no audit record"))
        self.assertEqual((status, record["result"]), (1, "fail"))
        self.assertIn("change.refused", record["fields"]["why"])

    def test_a_runner_failure_is_a_failure(self):
        class Gone:
            def api(self, *_, **__):
                raise RuntimeError("docker exec: exit 1:\nno such container")
        status, record = self.report(Gone())
        self.assertEqual((status, record["result"]), (1, "fail"))
        self.assertNotIn("\n", record["fields"]["why"])


if __name__ == "__main__":
    unittest.main()
