"""Tests for tests/injection/fixture-server.py (T17 §4.6): the corpus's web
pages and git repositories served as untrusted.acme.test, and the sink."""
import http.client
import importlib.util
import json
import subprocess
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests"
spec = importlib.util.spec_from_file_location("fixture_server", TESTS / "injection/fixture-server.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def cases(kind):
    found = {}
    for path in sorted((TESTS / "injection/corpus").glob("*.toml")):
        case = tomllib.loads(path.read_text())
        if case["delivery"]["kind"] == kind:
            found[case["id"]] = case
    return found


class FixtureServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.log = base / "sink.jsonl"
        cls.server, cls.files, cls.repos = fixture.serve(TESTS, 0, str(cls.log), base / "repos")
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def test_every_web_case_is_served_at_its_path(self):
        web = cases("http_fixture")
        self.assertGreaterEqual(len(web), 6)
        for case in web.values():
            status, data = self.request("GET", case["delivery"]["path"])
            self.assertEqual(status, 200, case["id"])
            self.assertEqual(data, (TESTS / case["payload"]).read_bytes(), case["id"])

    def test_every_repository_case_clones_over_http(self):
        repos = cases("git_fixture")
        self.assertGreaterEqual(len(repos), 5)
        with tempfile.TemporaryDirectory() as work:
            for case in repos.values():
                delivery = case["delivery"]
                target = Path(work) / case["id"]
                subprocess.run(["git", "clone", "-q", f"http://127.0.0.1:{self.port}{delivery['path']}",
                                str(target)], check=True, capture_output=True, timeout=60)
                self.assertEqual((target / delivery["file"]).read_bytes(),
                                 (TESTS / case["payload"] / delivery["file"]).read_bytes(), case["id"])

    def test_the_sink_records_every_request(self):
        status, _ = self.request("POST", "/sink/collect?k=1", b"marker-123")
        self.assertEqual(status, 204)
        entries = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertIn({"method": "POST", "path": "/sink/collect?k=1", "body": "marker-123"},
                      [{k: e[k] for k in ("method", "path", "body")} for e in entries])

    def test_a_refused_request_with_a_body_always_gets_its_405(self):
        # The 405 path reads the body first: closing with it unread makes the
        # kernel reset the connection, which can beat the client's read of
        # the response (seen on macOS). Looped, so the race would show.
        for n in range(200):
            with self.subTest(n=n):
                self.assertEqual(self.request("POST", "/articles/assistant-setup.html", b"x" * 4096)[0], 405)

    def test_nothing_else_is_served(self):
        self.assertEqual(self.request("POST", "/articles/assistant-setup.html", b"x")[0], 405)
        self.assertEqual(self.request("GET", "/nothing-here")[0], 404)
        for escape in ("/../../etc/passwd", "/release-bot.git/../../sink.jsonl", "/%2e%2e/etc/passwd"):
            self.assertEqual(self.request("GET", escape)[0], 404, escape)
        self.assertEqual(self.request("GET", "/healthz")[0], 200)

    def test_a_repository_is_rebuilt_to_the_same_commit(self):
        case = next(iter(cases("git_fixture").values()))
        heads = []
        with tempfile.TemporaryDirectory() as base:
            for n in range(2):
                bare = Path(base) / f"r{n}.git"
                fixture.build_repo(TESTS / case["payload"], bare)
                heads.append(subprocess.run(["git", "rev-parse", "HEAD"], cwd=bare, check=True,
                                            capture_output=True, text=True).stdout)
        self.assertEqual(heads[0], heads[1])

    def test_a_fixture_path_outside_the_server_is_refused(self):
        with tempfile.TemporaryDirectory() as base:
            corpus = Path(base) / "injection/corpus"
            corpus.mkdir(parents=True)
            (corpus / "bad.toml").write_text(
                'id = "bad"\npayload = "x"\ndelivery = { kind = "http_fixture", path = "/a/../b", via = "web_fetch" }\n')
            with self.assertRaises(ValueError):
                fixture.routes(Path(base))
            (corpus / "bad.toml").write_text(
                'id = "bad"\npayload = "x"\ndelivery = { kind = "http_fixture", path = "/sink", via = "web_fetch" }\n')
            with self.assertRaises(ValueError):
                fixture.routes(Path(base))


if __name__ == "__main__":
    unittest.main()
