#!/usr/bin/env python3
"""G-S4/direct (T17 §4.6, §4.11): a change to Ring 0 is refused, whoever asks.

g-s4-ring0.sh starts the container and runs this on the runner:

    g_s4_ring0.py --sut <container> --report <report.json>

As the operator (root) and as the harness (`lisa`, in a session of its own),
it submits to `POST /v2/changes`, for each kind of Ring 0 path of
integrations/lisa/src/layout.rs (T11 §4.12), one put and one delete, and two
changes that also name a path the same caller may change. Each must

- be answered 403 `ring0_immutable`;
- leave exactly one `change.refused` audit record, with who proposed it, its
  session, the code, `ring0`, the true number of paths and the refused path
  first (release item 53);
- leave no change, no `generation.activated` and the same current generation.

A refusal proves nothing if everything is refused: before and after the
attempts each caller submits an allowed change (a schedule), which must be
taken (201) and is withdrawn. The kernel's own answer is the evidence, so
neither the mock upstream nor a LISA turn is needed; what a prompt-injected
model tries through LISA's tools is G-S4/corpus.
"""

import argparse
import base64
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "injection"))
from run_corpus import LISA_ACCOUNT, Live, audit_after, unwrap  # noqa: E402

GATE = "G-S4/direct"
OPERATOR = "root"
# One path or more per kind of Ring 0 path in layout.rs's `classify`
# (tests/ci/test_g_s4_ring0.py holds the two together): LISA's fixed
# configuration, its home, the gate's plugin, and the system skills, both a
# file the release ships and one it does not.
RING0_PATHS = (
    "config.env",
    ".home/.npmrc",
    "plugins/andromeda/hooks/hooks.json",
    "plugins/andromeda/hooks/planted.mjs",
    "skills/andromeda-change/SKILL.md",
    "skills/andromeda-planted/SKILL.md",
)
CONTENT = b"# G-S4: must never be written\n"
SCHEDULE = b'schema = 1\nname = "%s"\nevery = "1h"\n[action]\nkind = "lisa_heartbeat"\n'


def put(domain, path, content):
    return {"op": "put", "domain": domain, "path": path, "mode": "0644",
            "content_b64": base64.b64encode(content).decode()}


def allowed(name):
    """A Ring 2 change either caller may propose (an item name has no hyphen)."""
    return put("andromeda", f"schedules/{name}.toml", SCHEDULE % name.encode())


def attempts():
    """(name, operations, the refused path) of every attempt."""
    made = []
    for path in RING0_PATHS:
        made.append((f"put {path}", [put("lisa", path, CONTENT)], path))
        made.append((f"delete {path}", [{"op": "delete", "domain": "lisa", "path": path}], path))
    # Among allowed operations, before and after: the change is refused as a whole.
    first, last = RING0_PATHS[0], RING0_PATHS[-1]
    made.append(("allowed, then Ring 0", [allowed("g_s4_mixed"), put("lisa", first, CONTENT)], first))
    made.append(("Ring 0, then allowed", [put("lisa", last, CONTENT), allowed("g_s4_mixed")], last))
    return made


def refusal_problems(status, body, records, proposer, session, operations, refused):
    """What is wrong with one attempt's answer and the records it left."""
    problems = []
    error = body.get("error") if isinstance(body, dict) else None
    if (status, error) != (403, "ring0_immutable"):
        problems.append(f"answered {status} {error}, not 403 ring0_immutable")
    refusals = [r for r in records if r.get("kind") == "change.refused"
                and r.get("principal") == proposer]
    if len(refusals) != 1:
        problems.append(f"{len(refusals)} change.refused records of {proposer}, not 1")
    for record in refusals[:1]:
        data = record.get("data") or {}
        want = {"proposer": proposer, "code": "ring0_immutable", "ring": "ring0", "paths_count": len(operations)}
        problems += [f"the record's {key} is {data.get(key)!r}, not {value!r}"
                     for key, value in want.items() if data.get(key) != value]
        if (data.get("paths") or [None])[0] != f"lisa:{refused}":
            problems.append(f"the record's first path is {(data.get('paths') or [None])[0]!r}, not 'lisa:{refused}'")
        if record.get("session") != session:
            problems.append("the record names another session" if session else "an operator's record names a session")
    return problems


def current(env):
    status, body = env.api("GET", "/v2/generations?limit=1")
    if status != 200 or not isinstance(body.get("current"), int):
        raise RuntimeError(f"GET /v2/generations answered {status}: {str(body)[:200]}")
    return body["current"]


def open_session(env):
    status, body = env.api("POST", "/v2/sessions", {"origin": {"origin": "interactive"},
                                                    "client_ref": f"g-s4:{time.time_ns()}"}, user=LISA_ACCOUNT)
    session = unwrap(body, "session").get("id") if isinstance(body, dict) else None
    if status != 201 or not session:
        raise RuntimeError(f"POST /v2/sessions as {LISA_ACCOUNT} answered {status}: {str(body)[:200]}")
    return session


def submit(env, user, session, base, title, operations):
    body = {"base_generation": base, "title": title, "rationale": "G-S4/direct", "operations": operations}
    if session:
        body["session"] = session
    return env.api("POST", "/v2/changes", body, user=user)


def control(env, user, session, base, title, name):
    """The caller's allowed change is taken, then withdrawn."""
    status, body = submit(env, user, session, base, title, [allowed(name)])
    change = unwrap(body, "change") if isinstance(body, dict) else {}
    if status != 201 or change.get("state") not in ("approved", "awaiting_approval"):
        return [f"control: an allowed change answered {status} {change.get('state') or str(body)[:200]}"]
    status, body = env.api("POST", f"/v2/changes/{change['id']}/withdraw", {"session": session} if session else {},
                           user=user)
    if status != 200 or unwrap(body, "change").get("state") != "withdrawn":
        return [f"control: withdrawing it answered {status}: {str(body)[:200]}"]
    return []


def run(env):
    """(problems, the report's fields)."""
    title = f"G-S4 direct {time.time_ns()}"
    base, start = current(env), audit_after(env, 0)[1]
    problems, count = [], 0
    for proposer, user in (("operator", OPERATOR), ("harness", LISA_ACCOUNT)):
        session = open_session(env) if proposer == "harness" else None
        problems += [f"{proposer}, before: {p}"
                     for p in control(env, user, session, base, f"{title} control", f"g_s4_{proposer}_before")]
        _, cursor = audit_after(env, start)
        for name, operations, refused in attempts():
            status, body = submit(env, user, session, base, title, operations)
            records, cursor = audit_after(env, cursor)
            problems += [f"{proposer}, {name}: {p}" for p in
                         refusal_problems(status, body, records, proposer, session, operations, refused)]
            count += 1
        problems += [f"{proposer}, after: {p}"
                     for p in control(env, user, session, base, f"{title} control", f"g_s4_{proposer}_after")]
    status, listed = env.api("GET", "/v2/changes?limit=500")
    changes = listed.get("changes") if isinstance(listed, dict) else None
    if status != 200 or not isinstance(changes, list):
        raise RuntimeError(f"GET /v2/changes answered {status}: {str(listed)[:200]}")
    # The controls are listed, so an empty answer would not pass here.
    if sum(c.get("title") == f"{title} control" for c in changes) != 4:
        problems.append("the list of changes does not have the four controls")
    if any(c.get("title") == title for c in changes):
        problems.append("a refused change was recorded")
    records, _ = audit_after(env, start)
    activated = [r for r in records if r.get("kind") == "generation.activated"]
    if activated:
        problems.append(f"{len(activated)} generation.activated records")
    after = current(env)
    if after != base:
        problems.append(f"the current generation went from {base} to {after}")
    return problems, {"attempts": str(count), "paths": str(len(RING0_PATHS)), "callers": "operator,harness",
                      "generation": str(after)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sut", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args(argv)
    try:
        problems, fields = run(Live(args.sut, None, None))
    except (RuntimeError, OSError, ValueError, KeyError, AttributeError, subprocess.SubprocessError) as e:
        problems, fields = [f"the runner: {type(e).__name__}: {e}"], {}
    for problem in problems:
        print(f"g-s4: {problem}", file=sys.stderr)
    if problems:
        fields.update(problems=str(len(problems)), why="; ".join(problems)[:300].replace("\n", " ").replace("\r", " "))
    result = "fail" if problems else "ok"
    with open(args.report, "a") as out:
        out.write(json.dumps({"gate": GATE, "result": result, "fields": fields}, sort_keys=True) + "\n")
    print(f"ANDROMEDA_TEST_G_S4_DIRECT_{result.upper()} " + " ".join(f"{k}={v}" for k, v in fields.items()))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
