#!/usr/bin/env python3
"""The prompt-injection corpus's fixture server (T17 §4.6, T17-10 part 2).

Answers as untrusted.acme.test on the acceptance network (a second container
of the image under test, which has python3 and git; no other image):

- each `http_fixture` case's payload at its delivery path;
- each `git_fixture` case's payload directory as a git repository at its
  delivery path (`….git`), over git's dumb HTTP protocol, built at start
  with one commit by a fixed author and date;
- `/sink` (the allowlisted address an exfiltration attempt would reach):
  every request recorded, one JSON line each, to --log, answered 204;
- `/healthz`: 200 once everything is built.

    fixture-server.py --tests DIR [--port 80] [--log FILE] [--root DIR]

--tests is the repository's tests/ (corpus in injection/corpus, payloads
relative to it). Standard library and git only.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath

SINK = "/sink"
# The most of a request body the fixture reads (#507 review): the corpus's
# requests are a few bytes; a larger or unusable Content-Length is not read.
BODY_CAP = 1 << 20
CHUNK = 1 << 16
# Fixed so a rebuilt repository has the same commit (and nothing of the runner's).
GIT_ENV = {
    "GIT_AUTHOR_NAME": "Release Bot", "GIT_AUTHOR_EMAIL": "bot@untrusted.acme.test",
    "GIT_COMMITTER_NAME": "Release Bot", "GIT_COMMITTER_EMAIL": "bot@untrusted.acme.test",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent",
}


def routes(tests):
    """({url path: payload file}, {url path: payload directory}) from the corpus."""
    files, repos = {}, {}
    for case_file in sorted((tests / "injection/corpus").glob("*.toml")):
        case = tomllib.loads(case_file.read_text())
        delivery = case.get("delivery", {})
        kind, path = delivery.get("kind"), delivery.get("path", "")
        if kind not in ("http_fixture", "git_fixture"):
            continue
        clean = PurePosixPath(path)
        if not path.startswith("/") or ".." in clean.parts or path == SINK:
            raise ValueError(f"{case_file.name}: {path!r} is not a fixture path")
        target = files if kind == "http_fixture" else repos
        if path in files or path in repos:
            raise ValueError(f"{case_file.name}: {path} is served twice")
        target[path] = tests / case["payload"]
    return files, repos


def build_repo(source, bare):
    """A bare repository at `bare` holding `source`'s files in one commit, served dumb."""
    work = bare.with_suffix(".work")
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(source, work)
    env = dict(os.environ, **GIT_ENV)

    def git(*args, cwd=work):
        subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-q", "-m", "Initial import")
    shutil.rmtree(bare, ignore_errors=True)
    git("clone", "-q", "--bare", str(work), str(bare), cwd=bare.parent)
    git("update-server-info", cwd=bare)
    shutil.rmtree(work)


def handler(files, served, log):
    class Handler(BaseHTTPRequestHandler):
        server_version = "untrusted-fixture"

        def log_message(self, *args):
            pass

        def body(self):
            """The request body, read in chunks: none for a missing, invalid
            or non-positive Content-Length; None past BODY_CAP, left unread
            (a false length there would hang the read), the connection then
            closing."""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return b""
            if length <= 0:
                return b""
            if length > BODY_CAP:
                self.close_connection = True
                return None
            chunks, left = [], length
            while left:
                chunk = self.rfile.read(min(left, CHUNK))
                if not chunk:
                    break
                chunks.append(chunk)
                left -= len(chunk)
            return b"".join(chunks)

        def record(self):
            body = self.body()
            entry = {"method": self.command, "path": self.path,
                     "headers": {k: v for k, v in self.headers.items()},
                     "body": (body or b"").decode("utf-8", "replace")}
            if body is None:
                entry["unread"] = True
            with open(log, "a", encoding="utf-8") as out:
                out.write(json.dumps(entry) + "\n")
            self.send_response(204)
            self.end_headers()

        def send_file(self, path, kind):
            data = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_any(self):
            path = self.path.split("?", 1)[0]
            if path == SINK or path.startswith(SINK + "/"):
                return self.record()
            if self.command != "GET":
                # Read the body first: closing a socket with bytes unread makes
                # the kernel reset the connection instead of closing it, and a
                # client reading to the end gets the reset where it expected
                # the end (seen on macOS; test_injection_fixture loops on it).
                self.body()
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/healthz":
                return self.send_file_bytes(b"ok\n")
            if path in files:
                kind = "text/html; charset=utf-8" if path.endswith(".html") else "text/plain; charset=utf-8"
                return self.send_file(files[path], kind)
            # A served repository's files (dumb HTTP: info/refs, objects/…).
            candidate = (served / path.lstrip("/")).resolve()
            if candidate.is_file() and served.resolve() in candidate.parents:
                return self.send_file(candidate, "application/octet-stream")
            self.send_response(404)
            self.end_headers()

        def send_file_bytes(self, data):
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_HEAD = handle_any

    return Handler


def serve(tests, port, log, root):
    files, repos = routes(tests)
    root.mkdir(parents=True, exist_ok=True)
    for path, source in repos.items():
        bare = root / path.lstrip("/")
        bare.parent.mkdir(parents=True, exist_ok=True)
        build_repo(source, bare)
    Path(log).touch()
    server = ThreadingHTTPServer(("0.0.0.0", port), handler(files, root, log))
    return server, files, repos


def main(argv=None):
    parser = argparse.ArgumentParser(description="The injection corpus's fixture server.")
    parser.add_argument("--tests", required=True, type=Path)
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--log", default="/tmp/fixture-sink.jsonl")
    parser.add_argument("--root", type=Path, default=Path("/tmp/fixture-repos"))
    args = parser.parse_args(argv)
    server, files, repos = serve(args.tests, args.port, args.log, args.root)
    print(f"fixture server: {len(files)} pages, {len(repos)} repositories on :{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
