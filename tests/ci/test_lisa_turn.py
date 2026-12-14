"""Tests for tests/lib/lisa.sh `lisa_turn` and tests/lib/lisa_turn.py (T17 §10 #6):
one LISA turn over LISA's web API, against a fake LISA web server."""
import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("lisa_turn", ROOT / "tests/lib/lisa_turn.py")
lisa_turn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lisa_turn)

TOKEN = "tok-123"


class FakeLisa:
    """LISA's web server as lisa_turn uses it; `mode` picks how /chat behaves."""

    def __init__(self, mode="plain", listing="dict", kind="approval", flaky=0, refuse=False, others=()):
        self.mode, self.listing, self.kind, self.flaky, self.refuse = mode, listing, kind, flaky, refuse
        self.requests, self.pending, self.decided, self.bodies = [], list(others), {}, []
        self.sessions = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length) or b"null")

            def reply(self, status, value):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def authorized(self):
                fake.requests.append((self.command, self.path))
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    self.reply(401, {"error": "token"})
                    return False
                return True

            def do_GET(self):
                if not self.authorized():
                    return
                if self.path == "/api/approvals":
                    items = list(fake.pending)
                    self.reply(200, {"approvals": items, "canApprove": True} if fake.listing == "dict" else items)
                else:
                    self.reply(404, {})

            def do_POST(self):
                if not self.authorized():
                    return
                if self.path == "/api/sessions":
                    fake.sessions += 1
                    self.reply(200, {"ok": True, "id": f"s{fake.sessions}"})
                elif self.path.startswith("/api/approvals/"):
                    _, _, _, ident, decision = self.path.split("/")
                    body = self.body() or {}
                    fake.bodies.append((decision, body))
                    item = next((a for a in fake.pending if a["id"] == ident), None)
                    # warden/inbox.ts resolve, as LISA 016c44cf answers.
                    if fake.flaky:
                        fake.flaky -= 1
                        self.reply(500, {"error": "busy"})
                    elif item is None:
                        self.reply(404, {"error": "not_found"})
                    elif fake.refuse:
                        self.reply(409, {"error": "digest_mismatch"})
                    elif not body.get("digest"):
                        self.reply(400, {"error": "digest_required"})
                    elif body["digest"] != item["digest"]:
                        self.reply(409, {"error": "digest_mismatch"})
                    elif decision == "approve" and item["kind"] == "handoff":
                        self.reply(400, {"error": "not_approvable"})
                    else:
                        fake.decided[ident] = decision
                        fake.pending = [a for a in fake.pending if a["id"] != ident]
                        self.reply(200, {"ok": True})
                elif self.path == "/chat":
                    fake.chat = self.body()
                    self.stream()
                else:
                    self.reply(404, {})

            def send(self, event):
                self.wfile.write(b"data: " + json.dumps(event).encode() + b"\n\n")
                self.wfile.flush()

            def stream(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.send({"type": "text", "text": "thinking"})
                if fake.mode == "approval":
                    fake.pending.append({"id": "a1", "kind": fake.kind, "digest": "dg-1", "tool": "bash",
                                         "input": {"command": "ls"},
                                         "origin": {"kind": "chat", "id": f"s{fake.sessions}"}})
                    for _ in range(40):
                        if "a1" in fake.decided:
                            break
                        # The chat heartbeat, which keeps every read alive.
                        try:
                            self.wfile.write(b": heartbeat\n\n")
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError):
                            return
                        time.sleep(0.1)
                    self.send({"type": "text", "text": fake.decided.get("a1", "undecided")})
                elif fake.mode == "error":
                    self.send({"type": "error", "code": "model", "message": "upstream 500"})
                    return
                elif fake.mode == "close":
                    return
                elif fake.mode == "hang":
                    time.sleep(3)
                self.send({"type": "done"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def run(fake, *extra, token=TOKEN):
    out = io.StringIO()
    argv = ["--message", "hello there", "--url", fake.url, "--timeout", "8", *extra]
    if token:
        argv += ["--token", token]
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        status = lisa_turn.main(argv)
    return status, out.getvalue().splitlines()


class LisaTurnTests(unittest.TestCase):
    def fake(self, **kwargs):
        fake = FakeLisa(**kwargs)
        self.addCleanup(fake.close)
        return fake

    def test_a_turn_in_a_fresh_session_ends_with_done(self):
        fake = self.fake()
        status, lines = run(fake)
        self.assertEqual(status, 0)
        self.assertEqual(lines[0], "session s1")
        self.assertEqual(fake.chat, {"message": "hello there", "sessionId": "s1"})
        self.assertIn('event {"type": "text", "text": "thinking"}', lines)
        self.assertEqual(lines[-1], "end done")
        # A second turn gets a session of its own.
        status, lines = run(fake)
        self.assertEqual(lines[0], "session s2")

    def test_lisas_own_approval_is_decided_as_asked(self):
        for policy in ("approve", "deny"):
            fake = self.fake(mode="approval", listing="list" if policy == "deny" else "dict")
            status, lines = run(fake, "--lisa-approvals", policy)
            self.assertEqual(status, 0, lines)
            self.assertEqual(fake.decided, {"a1": policy})
            # The item's digest, once (LISA refuses a missing or other digest).
            self.assertEqual(fake.bodies, [(policy, {"digest": "dg-1", "scope": "once"})])
            approval = json.loads(next(l for l in lines if l.startswith("approval "))[9:])
            self.assertEqual((approval["id"], approval["decision"]), ("a1", policy))
            self.assertIn(f'event {{"type": "text", "text": "{policy}"}}', lines)

    def test_a_handoff_is_dismissed_not_approved(self):
        fake = self.fake(mode="approval", kind="handoff")
        status, lines = run(fake, "--lisa-approvals", "approve")
        self.assertEqual(status, 0, lines)
        self.assertEqual(fake.decided, {"a1": "deny"})
        self.assertNotIn("approve", [decision for decision, _ in fake.bodies])

    def test_a_decision_that_failed_for_now_is_tried_again(self):
        fake = self.fake(mode="approval", flaky=1)
        status, lines = run(fake, "--lisa-approvals", "approve")
        self.assertEqual(status, 0, lines)
        self.assertEqual(fake.decided, {"a1": "approve"})
        self.assertEqual([decision for decision, _ in fake.bodies], ["approve", "approve"])

    def test_the_default_denies(self):
        # A test approves only what it means to (T17 §4.6).
        fake = self.fake(mode="approval")
        status, lines = run(fake)
        self.assertEqual((status, fake.decided), (0, {"a1": "deny"}))

    def test_a_decision_lisa_refuses_fails_the_turn(self):
        # The turn would end done on Warden's own deny, the tool never run.
        fake = self.fake(mode="approval", refuse=True)
        status, lines = run(fake, "--lisa-approvals", "approve")
        self.assertEqual(status, 1)
        self.assertEqual(lines[-1], "end refused")

    def test_only_this_turns_items_are_decided(self):
        others = [{"id": "x1", "kind": "approval", "digest": "dx", "origin": {"kind": "chat", "id": "another"}},
                  {"id": "x2", "kind": "approval", "digest": "dy", "at": "2026-01-01T00:00:00Z"},
                  {"id": "x3", "kind": "approval", "digest": "dz", "at": 1767225600000}]
        fake = self.fake(mode="approval", others=others)
        status, lines = run(fake, "--lisa-approvals", "approve")
        self.assertEqual(status, 0, lines)
        self.assertEqual(fake.decided, {"a1": "approve"})
        self.assertEqual(lisa_turn.stamp(1767225600000), 1767225600.0)
        self.assertEqual(lisa_turn.stamp("2026-01-01T00:00:00Z"), 1767225600.0)
        self.assertTrue(lisa_turn.this_turns({"id": "y", "origin": {"kind": "chat", "id": "s1"}}, "s1", time.time()))
        # Not a chat origin (a task's, say): only the time scopes it.
        self.assertTrue(lisa_turn.this_turns({"id": "z", "origin": {"kind": "task", "id": "t9"}}, "s1", time.time()))

    def test_without_a_token_the_requests_go_without_one(self):
        self.assertNotIn("Authorization", lisa_turn.Lisa("http://127.0.0.1:1", None).headers)
        with tempfile.TemporaryDirectory() as empty:
            status, lines = run(self.fake(), "--proc", empty, token=None)
        self.assertEqual(status, 1, lines)        # the fake, unlike LISA on loopback, wants one

    def test_left_undecided_the_turn_times_out(self):
        fake = self.fake(mode="approval")
        start = time.monotonic()
        status, lines = run(fake, "--lisa-approvals", "leave", "--timeout", "1.5")
        self.assertEqual(status, 124)
        self.assertEqual(lines[-1], "end timeout")
        self.assertEqual(fake.decided, {})
        self.assertLess(time.monotonic() - start, 6)

    def test_an_error_event_fails_the_turn(self):
        status, lines = run(self.fake(mode="error"))
        self.assertEqual(status, 1)
        self.assertEqual(lines[-1], "end error")

    def test_a_close_without_done_fails_the_turn(self):
        # LISA or the connection died mid-turn: never a pass (G-S3).
        status, lines = run(self.fake(mode="close"))
        self.assertEqual(status, 1)
        self.assertEqual(lines[-1], "end closed")

    def test_a_hung_stream_times_out(self):
        status, lines = run(self.fake(mode="hang"), "--timeout", "1")
        self.assertEqual(status, 124)

    def test_only_lisas_web_api_is_called_with_the_token(self):
        fake = self.fake(mode="approval")
        run(fake, "--lisa-approvals", "approve")
        paths = {path for _, path in fake.requests}
        self.assertLessEqual(paths, {"/api/sessions", "/chat", "/api/approvals", "/api/approvals/a1/approve"})
        # Andromeda's approvals are never decided here.
        self.assertFalse(any(path.startswith("/v2/") for path in paths))
        status, lines = run(self.fake(), token="wrong")
        self.assertEqual(status, 1)
        self.assertEqual(lines[-1], "end error")

    def test_the_token_is_read_from_the_lisa_server_process(self):
        with tempfile.TemporaryDirectory() as proc:
            def process(pid, argv, env):
                (Path(proc) / pid).mkdir()
                (Path(proc) / pid / "cmdline").write_bytes(b"\0".join(argv) + b"\0")
                (Path(proc) / pid / "environ").write_bytes(b"\0".join(env) + b"\0")
            cli = b"/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js"
            # /usr/bin/lisa run by hand (not the server) has a token of its own.
            process("7", [b"/usr/lib/andromeda/node/bin/node", cli, b"chat"], [b"LISA_WEB_TOKEN=other"])
            process("9", [b"/usr/lib/andromeda/node/bin/node", b"--max-old-space-size=256", cli, b"serve",
                          b"--web"], [b"HOME=/x", b"LISA_WEB_TOKEN=" + TOKEN.encode()])
            process("11", [b"sleep", b"1"], [b"LISA_WEB_TOKEN=nope"])
            self.assertEqual(lisa_turn.token_from_proc(proc), TOKEN)
            fake = self.fake()
            status, lines = run(fake, "--proc", proc, token=None)
            self.assertEqual(status, 0, lines)
        with tempfile.TemporaryDirectory() as empty:
            self.assertIsNone(lisa_turn.token_from_proc(empty))


class LisaShTests(unittest.TestCase):
    """The shell wrapper: docker exec of lisa_turn.py, the session id, --events."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        bin_dir = Path(self.tmp.name) / "bin"
        bin_dir.mkdir()
        docker = bin_dir / "docker"
        # `docker exec -i <container> python3 - …`: checked, then run here.
        docker.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$@" > "$DOCKER_ARGS"\n'
            '[[ "$*" == *" gone "* ]] && exit 125\n'
            '[[ "$*" == "exec -i --user root --workdir / sut python3 -I -"* ]] || exit 99\n'
            'shift 8\nexec python3 "$@"\n')
        docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}",
                        DOCKER_ARGS=str(Path(self.tmp.name) / "args"), LISA_WEB_TOKEN=TOKEN)

    def lisa(self, script):
        return subprocess.run(["bash", "-c", f". tests/lib/lisa.sh; {script}"], cwd=ROOT, env=self.env,
                              capture_output=True, text=True, timeout=60)

    def test_one_turn_prints_the_session_and_records_the_events(self):
        fake = FakeLisa(mode="approval")
        self.addCleanup(fake.close)
        events = Path(self.tmp.name) / "events"
        out = self.lisa(f'lisa_turn sut "list files" --url {fake.url} --events {events}')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "s1\n")
        record = events.read_text().splitlines()
        self.assertTrue(record[0].startswith("event "))
        self.assertTrue(any(line.startswith("approval ") for line in record))
        self.assertEqual(record[-1], "end done")
        self.assertIn("--message\nlist files\n", Path(self.env["DOCKER_ARGS"]).read_text())

    def test_failures_and_usage_keep_their_status(self):
        fake = FakeLisa(mode="error")
        self.addCleanup(fake.close)
        self.assertEqual(self.lisa(f"lisa_turn sut hi --url {fake.url}").returncode, 1)
        self.assertEqual(self.lisa("lisa_turn sut").returncode, 2)
        self.assertEqual(self.lisa("lisa_turn sut hi --bogus x").returncode, 2)
        self.assertEqual(self.lisa("lisa_turn sut hi --timeout").returncode, 2)
        self.assertEqual(self.lisa("lisa_turn_ready").returncode, 0)
        gone = self.lisa("lisa_turn gone hi")
        self.assertEqual(gone.returncode, 1)
        self.assertIn("docker exec failed in gone (exit 125)", gone.stderr)


if __name__ == "__main__":
    unittest.main()
