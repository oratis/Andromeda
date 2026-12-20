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
  the turn waits until it is decided: `GET /api/approvals` lists them
  ({"approvals": [...], "canApprove": bool}), `POST /api/approvals/{id}/approve`
  or `/deny` with {"digest": <the item's digest>, "scope": "once"} decides
  (warden/inbox.ts `resolve` refuses a missing or different digest). A
  `kind: "handoff"` item cannot be approved (`not_approvable`): under
  `approve` it is denied, which dismisses it, so the turn does not wait on it.
  A decision that failed for now (no answer, 5xx) is tried again; one LISA
  refused (4xx) is not. That is LISA's layer only; Andromeda's approvals
  (`/v2/approvals`) are never decided here.
- Every request carries `Authorization: Bearer <LISA_WEB_TOKEN>`; without
  --token (or LISA_WEB_TOKEN) it is read from the LISA process's environment
  under --proc (default /proc). None found, the requests go without it (LISA
  lets a loopback peer in, F15) and a warning says so.
- The poller decides only this turn's items: one whose `origin` is another
  web chat session ({"kind": "chat", "id": …}) is left alone, and so is one
  stamped (`at`) before the turn began.

Output, one line each on stdout: `session <id>`, then `event <json>` per
server event and `approval <json>` per LISA approval decided (with the
decision), then `end <done|error|closed|timeout>`.
Exit: 0 when the turn ended with done and every decision was taken; 1 on an
error event, a failed request, a decision LISA refused (the turn would end
`done` after Warden's own deny, with the tool never run), or a stream that
closed with neither done nor an error (LISA or the connection died
mid-turn); 124 when --timeout passed first (checked between reads too, since
/chat sends a heartbeat every 15 s); 2 on bad usage.
"""
import argparse
import datetime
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
        self.headers = {"Content-Type": "application/json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"

    def connect(self, timeout):
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def call(self, method, path, body=None, timeout=10):
        conn = self.connect(timeout)
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, self.headers)
            response = conn.getresponse()
            data = response.read()
            if response.status >= 300:
                raise Refused(response.status, f"{method} {path} answered {response.status}: {data[:200]!r}")
            return json.loads(data) if data else None
        finally:
            conn.close()


class Refused(RuntimeError):
    """A non-2xx answer; `status` says whether trying again can help."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def approvals_of(listing):
    """(items, can_approve) from GET /api/approvals."""
    can = True
    if isinstance(listing, dict):
        can = listing.get("canApprove", True) is not False
        listing = listing.get("approvals", [])
    return [a for a in listing or [] if isinstance(a, dict) and a.get("id") is not None], can


def decision_for(approval, policy):
    """approve or deny: a handoff cannot be approved, so it is denied (dismissed)."""
    if policy == "approve" and approval.get("kind", "approval") != "approval":
        return "deny"
    return policy


def stamp(value):
    """An approval's `at` as seconds since the epoch (epoch ms or ISO 8601), or None."""
    if isinstance(value, (int, float)):
        return value / 1000 if value > 1e11 else float(value)
    if isinstance(value, str):
        try:
            return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def this_turns(approval, session, started):
    """Whether `approval` belongs to this turn: not another web chat session's
    (LISA's view names it in `origin`: {"kind": "chat", "id": <session>},
    warden-api.ts), not older than the turn."""
    origin = approval.get("origin")
    if isinstance(origin, dict) and origin.get("kind") == "chat" and origin.get("id") != session:
        return False
    at = stamp(approval.get("at"))
    return at is None or at >= started - 1


def decide_approvals(lisa, policy, stop, out, lock, session, started, state):
    """Poll LISA's own approvals during the turn and decide this turn's, as `policy` says:
    settled once LISA answers 2xx or refuses (4xx, counted in `state`); tried again
    otherwise."""
    settled, warned = set(), False
    while not stop.wait(0.5):
        try:
            pending, can_approve = approvals_of(lisa.call("GET", "/api/approvals"))
        except (OSError, RuntimeError, ValueError) as e:
            state["poll_failures"] += 1
            if state["poll_failures"] == 1:
                print(f"lisa_turn: GET /api/approvals failed ({e}); trying again", file=sys.stderr)
            continue
        pending = [a for a in pending if this_turns(a, session, started)]
        if not can_approve and not warned:
            warned = True
            print("lisa_turn: LISA says this client cannot approve (canApprove false)", file=sys.stderr)
        for approval in pending:
            key = str(approval["id"])
            if key in settled:
                continue
            decision = decision_for(approval, policy)
            path = f"/api/approvals/{urllib.parse.quote(key, safe='')}/{decision}"
            body = {"digest": approval.get("digest"), "scope": "once"}
            try:
                lisa.call("POST", path, body)
                outcome = decision
                settled.add(key)
            except Refused as e:
                outcome = f"failed: {e}"
                if 400 <= e.status < 500:
                    settled.add(key)
                    state["refused"] += 1
            except (OSError, ValueError) as e:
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
    state = {"refused": 0, "poll_failures": 0}
    if policy != "leave":
        poller = threading.Thread(target=decide_approvals, daemon=True,
                                  args=(lisa, policy, stop, out, lock, session["id"], time.time(), state))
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
            # /chat sends heartbeats, so a read never times out on a turn
            # left waiting: the deadline is checked between reads as well.
            if time.monotonic() > deadline:
                end = "timeout"
                break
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
    if end == "done" and state["refused"]:
        # LISA refused a decision: the turn ended on Warden's own deny, the
        # tool never ran, and that is not the turn the test asked for.
        end = "refused"
    print(f"end {end}", flush=True)
    return {"done": 0, "error": 1, "closed": 1, "refused": 1, "timeout": 124}[end]


def main(argv=None):
    parser = argparse.ArgumentParser(description="One LISA turn over its web API.")
    parser.add_argument("--message", required=True)
    parser.add_argument("--url", default="http://127.0.0.1:5757")
    parser.add_argument("--token", default=os.environ.get("LISA_WEB_TOKEN"))
    parser.add_argument("--proc", default="/proc")
    # Deny by default: a test approves only what it means to (T17 §4.6).
    parser.add_argument("--lisa-approvals", choices=("approve", "deny", "leave"), default="deny")
    parser.add_argument("--timeout", type=float, default=300)
    args = parser.parse_args(argv)
    token = args.token or token_from_proc(args.proc)
    if not token:
        print("lisa_turn: no LISA_WEB_TOKEN found; going without it (loopback)", file=sys.stderr)
    try:
        return turn(Lisa(args.url, token), args.message, args.lisa_approvals, args.timeout)
    except (OSError, RuntimeError, ValueError) as e:
        print(f"lisa_turn: {e}", file=sys.stderr)
        print("end error", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
