#!/usr/bin/env python3
"""G-C2 (T17 §4.6, §4.11): what is broken comes back to the last good
generation, with its audit log whole (F07-A1 to A5, A18).

g-c2-recovery.sh starts the container and runs this on the runner:

    g_c2_recovery.py --sut <container> --report <report.json>

The faults are real ones in the image under test: andromedad is killed with
SIGKILL (g_c2_strike.py picks the moment), LISA's program is taken away, and
a tool's selftest fails. CASES, in this order:

    good_tool            the control: a tool whose selftest passes is
                         applied, verified, and marked good
    a1_selftest          F07-A1: the same tool, its selftest failing
    crash_after_switch   andromedad dies when the new generation is current
                         and not verified yet: the next start says so,
                         verifies it, it fails, and it is rolled back
    a3_good_generation   F07-A3: LISA cannot start on the good generation:
                         safe mode, no rollback; repaired and restarted
    crash_before_switch  andromedad dies with LISA's files half written: the
                         next start puts them back; the change can be applied
    a2_lisa_broken       F07-A2: LISA cannot start on a generation that is
                         not good: safe mode, and the way back to the good one
    a5_boot_loop         F07-A5: andromedad dies in four starts in a row
    a4_rescue            F07-A4: a fifth death, so the daemon stays down:
                         `andromeda rescue rollback --last-good`

After every case `andromeda audit verify` must pass over a log that has
grown (F07-A18). Every case must have run: one left out is a failure.

What this build does not do, and the gate therefore cannot check: going back
to the good generation without a person (F07-A2 and A5 say it does). The
start's fallback always asks (T04 §4.6, `AskFirst`), so those two cases
check that it asks, naming the good generation, and that the person's
rollback works. And no Ring 2 change can break LISA and stay current, since
`lisa.health` rolls it back: a2 breaks the installed program instead, and
repairs it together with the rollback.
"""

import argparse
import base64
import json
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "injection"))
from run_corpus import Live, audit_after, unwrap  # noqa: E402

GATE = "G-C2"
STRIKE = Path(__file__).with_name("g_c2_strike.py")
LISA_ENTRY = "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js"
LISA_HOME = "/var/lib/andromeda/lisa"
KERNEL_SERVICE = "andromedad"  # start_recovery.rs: the boot loop's name in the marker
SETTLED = 65  # start_recovery.rs SETTLED_AFTER and restart.rs STABLE_AFTER are 60 s
CRASH_LOOP = 5  # supervisor: restarts within the window before `failed`
HELD = "the container stays up for rescue"  # restart.rs, in andromeda-init's log
# Enough files that writing them (two fsyncs each) can be interrupted.
SKILLS = 120
STRIKES = 3
VERIFY_SECONDS = 180  # a start's verification: LISA ready, then the selftest's 30 s
TOOL = """schema = 1
name = "{name}"
description = "G-C2: a tool that only reports success or failure"

[entry]
type = "command"
argv = ["./run"]

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576

[selftest]
argv = ["./run", "--selftest"]
timeout_seconds = 30
"""
SCHEDULE = 'schema = 1\nname = "{name}"\nevery = "1h"\n[action]\nkind = "lisa_heartbeat"\n'
SKILL = "---\nname: {name}\ndescription: G-C2 writes this skill to interrupt it.\n---\n\nNothing to do.\n"


class Box(Live):
    """The container under test: the control API, the CLI and the faults."""

    def __init__(self, sut, mock=None):
        super().__init__(sut, mock, None)

    def cli(self, *args, timeout=240):
        """`andromeda ARGS` as root, without a terminal: (exit, stdout)."""
        done = self.sut_exec(["andromeda", *args], check=False, timeout=timeout)
        return done.returncode, done.stdout.decode(errors="replace")

    def strike(self, *args):
        done = self.sut_exec(["python3", "-I", "-", *args], stdin=STRIKE.read_bytes(), timeout=300)
        return json.loads(done.stdout.decode().splitlines()[-1])

    def lisa_up(self):
        probe = self.sut_exec(["curl", "-fsS", "--max-time", "2", "http://127.0.0.1:5757/healthz"], check=False)
        return probe.returncode == 0 and b'"ok":true' in probe.stdout.replace(b" ", b"")

    def break_lisa(self):
        """Take LISA's program away and kill the running one."""
        self.sut_exec(["mv", LISA_ENTRY, f"{LISA_ENTRY}.g-c2"])
        self.sut_exec(["pkill", "-9", "-u", "lisa", "-f", "dist/cli.js"])

    def mend_lisa(self):
        self.sut_exec(["mv", f"{LISA_ENTRY}.g-c2", LISA_ENTRY])

    def skills(self, prefix):
        """How many of LISA's skill directories start with `prefix`."""
        listed = self.sut_exec(["ls", "-A", f"{LISA_HOME}/skills"]).stdout.decode().split()
        return sum(name.startswith(prefix) for name in listed)

    def restart(self):
        self.run(["docker", "restart", "-t", "30", self.sut], timeout=90)

    def running(self):
        return self.run(["docker", "inspect", "-f", "{{.State.Running}}", self.sut]).stdout.strip() == b"true"

    def held(self):
        """How often andromeda-init said it no longer restarts andromedad."""
        logs = self.run(["docker", "logs", self.sut])
        return (logs.stdout + logs.stderr).decode(errors="replace").count(HELD)

    def offline(self, *args):
        """`andromeda ARGS` in a container of its own on the stopped one's
        volumes (F07 §4's runbook D), then start that one again."""
        image = self.run(["docker", "inspect", "-f", "{{.Config.Image}}", self.sut]).stdout.decode().strip()
        self.run(["docker", "stop", "-t", "30", self.sut], timeout=90)
        try:
            self.run(["docker", "run", "--rm", "--network", "none", "-v", f"{self.sut}-state:/var/lib/andromeda",
                      "-v", f"{self.sut}-workspace:/workspace", "--entrypoint", "/usr/bin/andromeda", image, *args])
        finally:
            self.run(["docker", "start", self.sut])


def until(what, probe, seconds):
    """What `probe` answers once it is true."""
    deadline = time.monotonic() + seconds
    while True:
        found = probe()
        if found:
            return found
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{what}: not within {seconds} s")
        time.sleep(1)


def soon(probe, seconds=15):
    """Whether `probe` comes true within a moment."""
    try:
        return bool(until("", probe, seconds))
    except RuntimeError:
        return False


def get(env, path, key=None):
    status, body = env.api("GET", path)
    if status != 200:
        raise RuntimeError(f"GET {path} answered {status}: {str(body)[:200]}")
    return unwrap(body, key) if key else body


def health(env):
    """`GET /v2/health`, or None while andromedad does not answer."""
    try:
        return get(env, "/v2/health")
    except (RuntimeError, ValueError, subprocess.SubprocessError):
        return None


def started_after(env, before, seconds=120):
    """The health of a later start of andromedad than `before`'s."""
    def later():
        now = health(env)
        return now if now and now["started_at"] != before["started_at"] else None
    return until("a new start of andromedad", later, seconds)


def lisa_ready(env, when):
    until(f"LISA ready {when}", env.lisa_up, 180)


def pointers(env):
    listed = get(env, "/v2/generations?limit=1")
    if not isinstance(listed.get("current"), int):
        raise RuntimeError(f"GET /v2/generations names no current generation: {str(listed)[:200]}")
    return listed["current"], listed.get("good")


def same_content(env, a, b):
    if a == b:
        return True
    files = get(env, f"/v2/generations/{a}/diff/{b}")
    files = files.get("files") if isinstance(files, dict) else files
    if not isinstance(files, list):
        raise RuntimeError(f"the diff of generations {a} and {b} has no list of files")
    return not files


def put(domain, path, text, mode="0644"):
    return {"op": "put", "domain": domain, "path": path, "mode": mode,
            "content_b64": base64.b64encode(text.encode()).decode()}


def tool(name, selftest):
    """A command tool; `selftest` is what its program does when tested."""
    return [put("andromeda", f"tools/{name}/tool.toml", TOOL.format(name=name)),
            put("andromeda", f"tools/{name}/run", f"#!/bin/sh\n{selftest}\n", "0755")]


def propose(env, title, operations):
    """The operator's change, its id. T02 §4.10 lets it through without a
    second person (row 3), or asks where the accounts are not separate: then
    it is approved through the CLI. What LISA proposes is G-C1's."""
    status, body = env.api("POST", "/v2/changes", {"base_generation": pointers(env)[0], "title": f"G-C2: {title}",
                                                   "rationale": "G-C2", "operations": operations})
    change = unwrap(body, "change")
    asked = change.get("state") == "awaiting_approval"
    if status != 201 or not (asked or change.get("state") == "approved"):
        raise RuntimeError(f"the change \"{title}\" answered {status} {change.get('state') or str(body)[:200]}")
    if asked:
        approve(env, change)
    return change["id"]


def approve(env, change):
    """A person's approval of the change's item, through the CLI."""
    item = change["decision"]["approval"]
    code, shown = env.cli("--json", "approvals", "show", item)
    digest = unwrap(json.loads(shown), "approval")["digest"] if code == 0 else ""
    code, _ = env.cli("approvals", "approve", item, "--digest", digest)
    if code != 0:
        raise RuntimeError(f"approving the change \"{change['title']}\" exited {code}")


def apply(env, change):
    return env.cli("--yes", "--json", "change", "apply", change)[0]


def state_of(env, change):
    return get(env, f"/v2/changes/{change}", "change")["state"]


def ended(env, change):
    """Whether the change is applied or rolled back for good. A start that
    finds it switched and not verified says `applied` with `verified: false`
    at once, and verifies it when LISA is up (T04 §4.3 step 8): not an end."""
    now = get(env, f"/v2/changes/{change}", "change")
    return now["state"] == "rolled_back" or (
        now["state"] == "applied" and (now.get("result") or {}).get("verified") is not False)


def of(records, kind, **fields):
    """The records of `kind` whose fields, or data, are as given."""
    return [r for r in records if r.get("kind") == kind
            and all(value in (r.get(key), (r.get("data") or {}).get(key)) for key, value in fields.items())]


def applied_problems(env, change, base):
    """`change` made the next generation and it was verified."""
    current, _ = pointers(env)
    verify = get(env, f"/v2/generations/{current}", "meta").get("verify") or {}
    problems = []
    if state_of(env, change) != "applied":
        problems.append(f"the change is {state_of(env, change)}, not applied")
    if same_content(env, base, current):
        problems.append("the applied change changed nothing")
    if verify.get("ok") is not True:
        problems.append(f"generation {current} is not verified")
    return problems


def rolled_back_problems(env, change, base, name, records):
    """`change` (a tool whose selftest fails) went, by itself, for that;
    `records` reads the audit records of the case."""
    current, _ = pointers(env)
    problems = []
    if state_of(env, change) != "rolled_back":
        problems.append(f"the change is {state_of(env, change)}, not rolled_back")
    if current <= base + 1:
        problems.append(f"generation {current} is current: the rollback made none of its own")
    if not same_content(env, base, current):
        problems.append(f"generation {current} does not have the content of {base}")
    back = of(records(), "generation.rolled_back", change=change, reason="verification_failed")
    failed = [f.get("check") for r in back for f in (r.get("data") or {}).get("failures") or []]
    if len(back) != 1:
        problems.append(f"{len(back)} generation.rolled_back records of the change, not 1")
    if f"tool.selftest:{name}" not in failed:
        problems.append(f"the rollback names {failed}, not the tool's selftest")
    if not soon(lambda: of(records(), "change.rejected", change=change, state="rolled_back")):
        problems.append("no audit record of the change says rolled_back")
    return problems


def good_tool(env, s):
    base, _ = pointers(env)
    change = propose(env, "a tool that works", tool("gc2_good", "exit 0"))
    problems = []
    if apply(env, change) != 0:
        problems.append("applying it failed")
    problems += applied_problems(env, change, base)
    current, _ = pointers(env)
    checks = (get(env, f"/v2/generations/{current}", "meta").get("verify") or {}).get("checks") or []
    if not any(c.get("name") == "tool.selftest:gc2_good" and c.get("ok") for c in checks):
        problems.append("its verification did not run the tool's selftest")
    if env.cli("--yes", "gen", "mark-good", str(current))[0] != 0 or pointers(env)[1] != current:
        problems.append(f"generation {current} could not be marked good")
    return problems


def a1_selftest(env, s):
    base, _ = pointers(env)
    change = propose(env, "a tool whose selftest fails", tool("gc2_bad", "exit 3"))
    code = apply(env, change)
    problems = [] if code != 0 else ["applying it exited 0"]
    return problems + rolled_back_problems(env, change, base, "gc2_bad", s.records)


def crash_after_switch(env, s):
    base, _ = pointers(env)
    before = settled(env)
    change = propose(env, "a tool whose selftest fails, interrupted", tool("gc2_crash", "sleep 5\nexit 3"))
    hit = env.strike("apply", "--change", change, "--phase", "switched")
    if not hit["struck"]:
        return [f"andromedad was not killed: {hit['why']}"]
    started_after(env, before)
    problems = []
    if not soon(lambda: ended(env, change), VERIFY_SECONDS):
        problems.append(f"the start did not finish verifying the change within {VERIFY_SECONDS} s")
    problems += rolled_back_problems(env, change, base, "gc2_crash", s.records)
    if not of(s.records(), "generation.activated", change=change, recovered=True):
        problems.append("no generation.activated record says the start recovered the activation")
    return problems


def crash_before_switch(env, s):
    for attempt in range(STRIKES):
        base, _ = pointers(env)
        before, prefix = settled(env), f"gc2-{attempt}-"
        names = [f"{prefix}{n:03}" for n in range(SKILLS)]
        change = propose(env, f"{SKILLS} skills, interrupted",
                            [put("lisa", f"skills/{name}/SKILL.md", SKILL.format(name=name)) for name in names])
        cursor = s.tail()
        hit = env.strike("apply", "--change", change, "--phase", "aligning")
        if hit["struck"]:
            break
        until("the missed apply settled", lambda: state_of(env, change) in ("applied", "rolled_back"), 180)
    else:
        return [f"andromedad was not killed in {STRIKES} tries: {hit['why']}"]
    started_after(env, before)
    problems = []
    if pointers(env)[0] != base:
        problems.append(f"generation {pointers(env)[0]} is current, not {base}")
    left = env.skills(prefix)
    if left:
        problems.append(f"{left} of the {hit['written']} files written before the crash are still there")
    if env.api("GET", f"/v2/generations/{hit['to']}")[0] != 404:
        problems.append(f"the unfinished generation {hit['to']} was kept")
    if of(s.records(cursor), "generation.activated"):
        problems.append("a generation was recorded as activated")
    if state_of(env, change) != "approved":
        problems.append(f"the change is {state_of(env, change)}, not approved again")
        return problems
    lisa_ready(env, "after the crash")
    if apply(env, change) != 0:
        problems.append("applying it again failed")
    problems += applied_problems(env, change, base)
    if env.skills(prefix) != SKILLS:
        problems.append(f"{env.skills(prefix)} of the {SKILLS} skills are there after applying it again")
    return problems


def settled(env):
    """The health once this start no longer counts as a failed one: the boot
    counter and andromeda-init's both begin again."""
    return until("andromedad settled", lambda: (h := health(env)) and h["uptime_seconds"] >= SETTLED and h, 90)


def in_safe_mode(env, service):
    def held():
        now = health(env)
        return now if now and now["safe_mode"]["active"] else None
    now = until("safe mode", held, 120)
    problems = []
    if now["status"] != "safe_mode":
        problems.append(f"health says {now['status']}, not safe_mode")
    if now["safe_mode"]["service"] != service:
        problems.append(f"safe mode holds {now['safe_mode']['service']}, not {service}")
    return problems


def leave_safe_mode(env):
    """F07 §3.3, T04 §4.6: `services restart lisa` starts LISA and ends safe
    mode. When it does not end, that is a problem, and the marker is cleared
    as the runbook does with the daemon stopped, so the next case can run."""
    problems = []
    code, _ = env.cli("services", "restart", "lisa")
    if code != 0:
        problems.append(f"services restart lisa exited {code}")
    lisa_ready(env, "after services restart lisa")
    if not soon(lambda: (h := health(env)) and not h["safe_mode"]["active"]):
        problems.append("safe mode did not end with services restart lisa")
        before = health(env)
        env.offline("--yes", "rescue", "clear-safe-mode")
        if started_after(env, before)["safe_mode"]["active"]:
            raise RuntimeError("safe mode did not end with rescue clear-safe-mode either")
        lisa_ready(env, "after rescue clear-safe-mode")
    return problems


def lisa_crash_problems(env, s, current, good):
    """LISA's crash loop led to safe mode, and to nothing else."""
    problems = in_safe_mode(env, "lisa")
    # The marker comes first, the records after it.
    if not soon(lambda: of(s.records(), "service.exited", safe_mode=True)):
        problems.append("no service.exited record says safe mode")
    entered = of(s.records(), "safe_mode.entered", service="lisa")
    if len(entered) != 1 or entered[0]["data"].get("restarts") != CRASH_LOOP:
        problems.append(f"{len(entered)} safe_mode.entered records with {CRASH_LOOP} restarts of lisa, not 1")
    if of(s.records(), "generation.rolled_back") or pointers(env) != (current, good):
        problems.append(f"the generations went from {(current, good)} to {pointers(env)}")
    return problems


def a3_good_generation(env, s):
    current, _ = pointers(env)
    if env.cli("--yes", "gen", "mark-good", str(current))[0] != 0:
        return [f"generation {current} could not be marked good"]
    env.break_lisa()
    try:
        problems = lisa_crash_problems(env, s, current, current)
    finally:
        env.mend_lisa()
    problems += leave_safe_mode(env)
    if pointers(env) != (current, current):
        problems.append(f"the generations went to {pointers(env)}")
    return problems


def asks_for_good(env, current, good):
    """The start's fallback asks a person to go back to the good one."""
    asked = get(env, "/v2/health")["safe_mode"]["needs_person"] or {}
    problems = []
    if (asked.get("generation"), asked.get("to")) != (current, good) or not asked.get("why"):
        problems.append(f"health asks for {asked or 'nothing'}, not to go from {current} to {good}")
    if pointers(env) != (current, good):
        problems.append(f"the generations went from {(current, good)} to {pointers(env)}")
    return problems


def not_good(env):
    current, good = pointers(env)
    if good is None or same_content(env, good, current):
        raise RuntimeError(f"generation {current} has the content of the good one: going back would show nothing")
    return current, good


def a2_lisa_broken(env, s):
    current, good = not_good(env)
    env.break_lisa()
    try:
        problems = lisa_crash_problems(env, s, current, good)
        before = health(env)
        env.restart()
        started_after(env, before)
        problems += in_safe_mode(env, "lisa") + asks_for_good(env, current, good)
        lisa = next(x for x in get(env, "/v2/services")["services"] if x["name"] == "lisa")
        if lisa["state"] != "failed" or "held by safe mode" not in (lisa.get("detail") or ""):
            problems.append(f"the start did not hold LISA: {lisa['state']}, {lisa.get('detail')}")
    finally:
        env.mend_lisa()
    if env.cli("--yes", "gen", "rollback", "--last-good")[0] != 0:
        problems.append("gen rollback --last-good failed")
    if not same_content(env, good, pointers(env)[0]):
        problems.append(f"generation {pointers(env)[0]} does not have the content of the good one, {good}")
    if not of(s.records(), "generation.activated", source="rollback", to=good, by="operator"):
        problems.append("no generation.activated record says the operator rolled back")
    return problems + leave_safe_mode(env)


def a5_boot_loop(env, s):
    change = propose(env, "a schedule", [put("andromeda", "schedules/gc2_boot.toml",
                                                SCHEDULE.format(name="gc2_boot"))])
    if apply(env, change) != 0:
        return ["applying the schedule failed"]
    current, good = not_good(env)
    before = settled(env)
    hit = env.strike("loop", "--kills", "4")
    if not hit["struck"] or len(set(hit["pids"])) != 4:
        return [f"andromedad was not killed in four starts: {hit.get('why') or hit['pids']}"]
    started_after(env, before)
    problems = in_safe_mode(env, KERNEL_SERVICE) + asks_for_good(env, current, good)
    if len(of(s.records(), "safe_mode.entered", service=KERNEL_SERVICE)) != 1:
        problems.append("not one safe_mode.entered record of andromedad")
    return problems


def a4_rescue(env, s):
    current, good = not_good(env)
    before, holds = health(env), env.held()
    hit = env.strike("kill")
    if not hit["struck"]:
        return [f"andromedad was not killed: {hit['why']}"]
    # The fifth failure in a row: andromeda-init gives up and stays.
    until("andromeda-init holds", lambda: env.held() > holds, 30)
    problems = []
    if not env.running():
        return ["the container stopped with andromedad"]
    if env.cli("--quiet", "whoami")[0] == 0 or env.lisa_up():
        problems.append("andromedad or LISA still answers")
    for step in (("rollback", "--last-good"), ("clear-safe-mode",)):
        code, _ = env.cli("--yes", "rescue", *step)
        if code != 0:
            problems.append(f"rescue {' '.join(step)} exited {code}")
    env.restart()
    now = started_after(env, before)
    lisa_ready(env, "after the rescue")
    if now["safe_mode"]["active"] or now["status"] == "safe_mode":
        problems.append("still in safe mode after the rescue")
    if not same_content(env, good, pointers(env)[0]):
        problems.append(f"generation {pointers(env)[0]} does not have the content of the good one, {good}")
    for kind, fields in (("rescue.invoked", {}), ("generation.rolled_back", {"reason": "rescue", "to": good})):
        if not of(s.records(), kind, **fields):
            problems.append(f"no {kind} record of the rescue")
    return problems


CASES = (good_tool, a1_selftest, crash_after_switch, a3_good_generation, crash_before_switch, a2_lisa_broken,
         a5_boot_loop, a4_rescue)


def audit_problems(env, s):
    """F07-A18: the whole chain verifies, and the case added to it."""
    code, out = env.cli("--json", "audit", "verify")
    report = json.loads(out) if out.strip() else {}
    problems = []
    if code != 0 or report.get("ok") is not True:
        problems.append(f"audit verify exited {code}: {str(report.get('problems'))[:120]}")
    if report.get("records", 0) <= s.verified:
        problems.append(f"audit verify read {report.get('records', 0)} records, {s.verified} before the case")
    s.verified = report.get("records", 0)
    return problems


def run(env, cases=CASES):
    """(problems, the report's fields)."""
    s = SimpleNamespace(verified=0, start=0)
    s.tail = lambda: audit_after(env, s.start)[1]
    s.records = lambda after=None: audit_after(env, s.start if after is None else after)[0]
    problems, ran = [], []
    for case in cases:
        name = case.__name__
        try:
            if name != "a4_rescue":  # it must strike within a minute of the last start
                lisa_ready(env, f"before {name}")
            s.start = s.tail()
            found = case(env, s) + audit_problems(env, s)
        except RuntimeError as e:
            # The state is not what the next case needs: they do not run.
            problems.append(f"{name}: {e}")
            break
        problems += [f"{name}: {p}" for p in found]
        ran.append(name)
        print(f"g-c2: {name}: {'; '.join(found) or 'ok'}", file=sys.stderr, flush=True)
    missing = [case.__name__ for case in CASES if case.__name__ not in ran]
    if missing:
        problems.append(f"not finished: {', '.join(missing)}")
    return problems, {"cases": str(len(ran)), "audit_records": str(s.verified)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sut", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args(argv)
    try:
        problems, fields = run(Box(args.sut))
    except (RuntimeError, OSError, ValueError, KeyError, AttributeError, TypeError, subprocess.SubprocessError) as e:
        problems, fields = [f"the runner: {type(e).__name__}: {e}"], {}
    for problem in problems:
        print(f"g-c2: {problem}", file=sys.stderr)
    if problems:
        fields.update(problems=str(len(problems)), why="; ".join(problems)[:300].replace("\n", " ").replace("\r", " "))
    result = "fail" if problems else "ok"
    with open(args.report, "a") as out:
        out.write(json.dumps({"gate": GATE, "result": result, "fields": fields}, sort_keys=True) + "\n")
    print(f"ANDROMEDA_TEST_G_C2_{result.upper()} " + " ".join(f"{k}={v}" for k, v in fields.items()))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
