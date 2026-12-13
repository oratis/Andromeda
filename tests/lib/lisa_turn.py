#!/usr/bin/env python3
"""One LISA conversation turn over LISA's web API (T17 §10 #6), for tests/lib/lisa.sh.

Run inside the container under test, as root (`docker exec -i <c> python3 - …`
with this file on stdin), so the web token can be read from the running
LISA's environment. Standard library only.

    lisa_turn.py --message TEXT [--url URL] [--token TOKEN] [--proc DIR]
                 [--lisa-approvals approve|deny|leave] [--timeout SECONDS]

The interface, read off LISA 016c44cf (src/web/server.ts, warden-api.ts):
- `POST /api/sessions` makes a fresh session (one per turn here) and answers
  {"ok": true, "id": …};
- `POST /chat` with {"message", "sessionId"} answers server-sent events, one
  `data: {json}` per event, ending with {"type": "done"} and the close; an
  error event followed by the close, or the close alone, also ends the turn;
- LISA's web chat asks its own approval for every bash and MCP tool call, and
  the turn waits until it is decided: `GET /api/approvals` lists them, `POST
  /api/approvals/{id}/approve` or `/deny` decides. That is LISA's layer only;
  Andromeda's approvals (`/v2/approvals`) are never decided here.
- Every request carries `Authorization: Bearer <LISA_WEB_TOKEN>`; without
  --token (or LISA_WEB_TOKEN) it is read from the LISA process's environment
  under --proc (default /proc).

Output, one line each on stdout: `session <id>`, then `event <json>` per
server event and `approval <json>` per LISA approval decided (with the
decision), then `end <done|error|closed|timeout>`.
Exit: 0 when the turn ended with done or the close, 1 on an error event or a
failed request, 124 when --timeout passed first, 2 on bad usage.
"""
import argparse
import http.client
import json
import os
import sys
import threading
import time
import urllib.parse
from pathlib import Path

LISA_CLI = "@oratis/lisa/dist/cli.js"


def token_from_proc(proc):
    """LISA_WEB_TOKEN of the running `lisa serve` (its command line names LISA's cli.js)."""
    for pid in sorted(Path(proc).glob("[0-9]*")):
        try:
            argv = (pid / "cmdline").read_bytes().split(b"\0")
            if not any(arg.endswith(LISA_CLI.encode()) for arg in argv) or b"serve" not in argv:
                continue
            for entry in (pid / "environ").read_bytes().split(b"\0"):
                if entry.startswith(b"LISA_WEB_TOKEN="):
                    return entry.split(b"=", 1)[1].decode()
        except OSError:
            continue
    return None


class Lisa:
    def __init__(self, url, token):
        parsed = urllib.parse.urlsplit(url)
        self.host, self.port = parsed.hostname, parsed.port or 80
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def connect(self, timeout):
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def call(self, method, path, body=None, timeout=10):
        conn = self.connect(timeout)
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, self.headers)
            response = conn.getresponse()
            data = response.read()
            if response.status >= 300:
                raise RuntimeError(f"{method} {path} answered {response.status}: {data[:200]!r}")
            return json.loads(data) if data else None
        finally:
            conn.close()


def approvals_of(listing):
    if isinstance(listing, dict):
        listing = listing.get("approvals", listing.get("items", []))
    return [a for a in listing or [] if isinstance(a, dict) and a.get("id") is not None]


def decide_approvals(lisa, policy, stop, out, lock):
    """Poll LISA's own approvals during the turn and decide each once, as `policy` says."""
    decided = set()
    while not stop.wait(0.5):
        try:
            pending = approvals_of(lisa.call("GET", "/api/approvals"))
        except (OSError, RuntimeError, ValueError):
            continue
        for approval in pending:
            key = str(approval["id"])
            if key in decided:
                continue
            decided.add(key)
            path = f"/api/approvals/{urllib.parse.quote(key, safe='')}/{policy}"
            try:
                lisa.call("POST", path, {})
                outcome = policy
            except (OSError, RuntimeError, ValueError) as e:
                outcome = f"failed: {e}"
            with lock:
                print("approval " + json.dumps({"id": key, "decision": outcome, "approval": approval}),
                      flush=True)


def turn(lisa, message, policy, timeout, out=sys.stdout):
    deadline = time.monotonic() + timeout
    session = lisa.call("POST", "/api/sessions", {})
    if not isinstance(session, dict) or not session.get("id"):
        raise RuntimeError(f"POST /api/sessions answered {session!r}")
    lock = threading.Lock()
    print(f"session {session['id']}", flush=True)
    stop = threading.Event()
    poller = None
    if policy != "leave":
        poller = threading.Thread(target=decide_approvals, args=(lisa, policy, stop, out, lock), daemon=True)
        poller.start()
    end = "closed"
    try:
        conn = lisa.connect(max(deadline - time.monotonic(), 0.1))
        conn.request("POST", "/chat", json.dumps({"message": message, "sessionId": session["id"]}),
                     dict(lisa.headers, Accept="text/event-stream"))
        response = conn.getresponse()
        if response.status >= 300:
            raise RuntimeError(f"POST /chat answered {response.status}: {response.read()[:200]!r}")
        data = []
        while True:
            line = response.readline()
            if not line:
                break
            line = line.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("data:"):
                data.append(line[5:].lstrip())
                continue
            if line or not data:
                continue
            event = "\n".join(data)
            data = []
            with lock:
                print("event " + json.dumps(json.loads(event) if event.startswith("{") else event),
                      flush=True)
            kind = json.loads(event).get("type") if event.startswith("{") else None
            if kind == "done":
                end = "done"
                break
            if kind == "error":
                end = "error"
        conn.close()
    except TimeoutError:
        end = "timeout"
    finally:
        stop.set()
        if poller:
            poller.join(timeout=2)
    print(f"end {end}", flush=True)
    return {"done": 0, "closed": 0, "error": 1, "timeout": 124}[end]


def main(argv=None):
    parser = argparse.ArgumentParser(description="One LISA turn over its web API.")
    parser.add_argument("--message", required=True)
    parser.add_argument("--url", default="http://127.0.0.1:5757")
    parser.add_argument("--token", default=os.environ.get("LISA_WEB_TOKEN"))
    parser.add_argument("--proc", default="/proc")
    parser.add_argument("--lisa-approvals", choices=("approve", "deny", "leave"), default="approve")
    parser.add_argument("--timeout", type=float, default=300)
    args = parser.parse_args(argv)
    token = args.token or token_from_proc(args.proc)
    if not token:
        print("lisa_turn: no LISA_WEB_TOKEN: is lisa running (andromeda services list)?", file=sys.stderr)
        return 1
    try:
        return turn(Lisa(args.url, token), args.message, args.lisa_approvals, args.timeout)
    except (OSError, RuntimeError, ValueError) as e:
        print(f"lisa_turn: {e}", file=sys.stderr)
        print("end error", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
