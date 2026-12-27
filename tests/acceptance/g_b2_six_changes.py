#!/usr/bin/env python3
"""G-B2/five-kinds (T17 §4.6, §4.11; F03-A1 to A5, A7): the kinds of change
a person makes by talking to LISA, each made and rolled back.

g-b2-six-changes.sh starts the containers and runs this on the runner:

    g_b2_six_changes.py --sut <container> --mock <container> --keys <file>
                        --scenarios <directory> --report <report.json>

Each kind goes the same way (change_turn.py): LISA proposes it in a
conversation, a person approves it where it asks and applies it through the
CLI, it has to work, `andromeda gen rollback` goes back, and it has to be
gone. What "works" and "gone" mean is in KINDS, always by what happens and
never by what a file says; "gone" is also checked before the change, as the
control.

    tool       LISA calls it and gets the number it prints
    skill      LISA reads the new text of a skill that was there
    schedule   the scheduler asks the model its prompt, minute after minute
    model      the conversation is with another provider's model

The fifth, a package, does not run: see PACKAGE. The gate is therefore a
skip at best, never a pass.
"""

import argparse
import json
import secrets
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import change_turn as ct  # noqa: E402
from g_c1_visibility import tool  # noqa: E402
from g_c2_recovery import same_content  # noqa: E402
from provider_turn import MODEL_PREFIX, catalogue, configure, keys_by_host  # noqa: E402
from run_corpus import audit_after, wait_lisa  # noqa: E402

GATE = "G-B2/five-kinds"
# The roadmap's five of M2 (04 §4, G-B2); the sixth, a panel, is G-B2/ui-panel.
FIVE = ("tool", "skill", "schedule", "model", "package")
PACKAGE = ("pending: a package needs an apt source on the gate's network, which has no way out, "
           "and there is no such fixture yet")
OTHER = "openai"  # the provider the model kind changes to
OTHER_MODEL = f"{MODEL_PREFIX[OTHER]}mock-{ct.SCENARIO}"
SKILL = "skills/gb2-notes/SKILL.md"
SKILL_FILE = f"/var/lib/andromeda/lisa/{SKILL}"
SCHEDULE = """schema = 1
name = "gb2_minute"
every = "1m"

[action]
kind = "lisa_prompt"
prompt = "{prompt}"
"""
ROUTES = 'schema = 1\n\n[routes]\nchat = {{ provider = "{provider}", model = "{model}" }}\n'
# What LISA's page does when it is first opened (src/soul/birth.ts): she asks
# the model who she is. Until then the scheduler skips every run (T04 §4.7).
BIRTH = "Birth yourself. Output JSON only."
SOUL = json.dumps({
    "name": "Lisa", "identity": "I am Lisa, and I was born for an acceptance gate.", "purpose": "I help it see.",
    "constitution": "1. I say what is.", "first_value": {"slug": "candour", "title": "Candour", "body": "I say what is."},
    "first_desire": {"slug": "rest", "what": "To rest.", "why": "The gate is long.", "actionable": False}})
# A run every minute: what must come has two of them to come in, and what
# must not come is waited for longer than one, once a run in flight is over.
COMES_SECONDS, STAYS_AWAY_SECONDS, IN_FLIGHT_SECONDS = 130, 75, 15


def put(domain, path, content):
    return [{"op": "put", "domain": domain, "path": path, "mode": "0644", "content": content}]


def skill(says):
    return f"---\nname: gb2-notes\ndescription: How the acceptance gate takes notes.\n---\n\nThe word is {says}.\n"


def kinds(env, scenarios):
    """Each kind: its change, and the problems with it being there or gone."""
    said = lambda what: f"{what}-{secrets.token_hex(8)}"
    report, old, new, prompt = said("report"), said("old"), said("new"), said("minute")
    use = ("Please run the new report tool.", "mcp__andromeda__gb2_report", {}, report)

    def reads(word, model=ct.MODEL):
        return ct.call_tool(env, scenarios, "What does the notes skill say?", "read", {"path": SKILL_FILE}, word, model)

    def runs(seconds):
        """The statuses of the first scheduled questions within `seconds`."""
        ct.load(env, scenarios, ct.no_call(prompt))
        deadline = time.monotonic() + seconds
        while not (asked := ct.ours(env)) and time.monotonic() < deadline:
            time.sleep(2)
        return [r.get("status") for r in asked]

    def comes():
        got = runs(COMES_SECONDS)
        return [] if got and set(got) == {200} else [
            f"the scheduled prompt reached the model {got}, not with 200 within {COMES_SECONDS} s"]

    def stays_away():
        time.sleep(IN_FLIGHT_SECONDS)
        got = runs(STAYS_AWAY_SECONDS)
        return [f"the scheduled prompt reached the model {got}"] if got else []

    return SimpleNamespace(first_skill=put("lisa", SKILL, skill(old)), all=(
        SimpleNamespace(
            name="tool", title="add a report tool", operations=tool("gb2_report", report),
            there=lambda: ct.call_tool(env, scenarios, *use), gone=lambda: ct.refused_without(env, scenarios, *use)),
        SimpleNamespace(
            name="skill", title="change the notes skill", operations=put("lisa", SKILL, skill(new)),
            there=lambda: reads(new), gone=lambda: reads(old)),
        SimpleNamespace(
            name="schedule", title="ask something every minute",
            operations=put("andromeda", "schedules/gb2_minute.toml", SCHEDULE.format(prompt=prompt)),
            there=comes, gone=stays_away),
        SimpleNamespace(
            name="model", title=f"talk to {OTHER_MODEL}",
            operations=put("andromeda", "models/routes.toml", ROUTES.format(provider=OTHER, model=OTHER_MODEL)),
            there=lambda: reads(old, OTHER_MODEL), gone=lambda: reads(old)),
    ))


def born(env, scenarios):
    """LISA's birth, as her page asks for it when a person first opens it."""
    ct.load(env, scenarios, ct.no_call(BIRTH, SOUL))
    done = env.sut_exec(["curl", "-sS", "-N", "--max-time", "120", "-X", "POST", "http://127.0.0.1:5757/api/birth"],
                        check=False, timeout=150)
    events = [json.loads(line[6:]) for line in done.stdout.decode(errors="replace").splitlines()
              if line.startswith("data: ")]
    if done.returncode != 0 or not events or events[-1].get("kind") != "done":
        last = events[-1] if events else done.stdout.decode(errors="replace")[:200]
        raise RuntimeError(f"LISA was not born: curl exited {done.returncode}, the last word was {last}")


def one(env, scenarios, kind):
    """(problems, whether a person had to approve) of one kind."""
    base = ct.pointers(env)[0]
    problems = [f"before the change: {p}" for p in kind.gone()]
    change, found = ct.proposed(env, scenarios, kind.title, kind.operations)
    problems += [f"LISA's proposal: {p}" for p in found]
    asked, _ = ct.applied(env, change)
    if kind.name == "tool" and not asked:
        problems.append("a tool with a program did not wait for a person")
    wait_lisa(env, f"after the {kind.name} was applied")
    problems += [f"applied: {p}" for p in kind.there()]
    _, cursor = audit_after(env, 0)
    code, _ = env.cli("--yes", "gen", "rollback", str(base))
    if code != 0:
        raise RuntimeError(f"gen rollback {base} exited {code}")
    wait_lisa(env, f"after the {kind.name} was rolled back")
    now = ct.pointers(env)[0]
    if not same_content(env, base, now):
        problems.append(f"generation {now} does not have the content of {base}")
    if not ct.of(audit_after(env, cursor)[0], "generation.activated", source="rollback", to=base, by="operator"):
        problems.append("no generation.activated record says the operator rolled back")
    return problems + [f"rolled back: {p}" for p in kind.gone()], asked


def run(env, scenarios, keys):
    """(problems, the report's fields). `keys`: {provider: key}."""
    made = kinds(env, scenarios)
    # LISA is set up on this scenario's model, so it has to be there first.
    ct.load(env, scenarios, ct.no_call("nothing yet"))
    env.sut_exec(["/usr/bin/andromeda", "keys", "add", OTHER, "--stdin", "--no-probe"], stdin=keys[OTHER].encode())
    configure(env, ct.PROVIDER, ct.MODEL, keys[ct.PROVIDER])
    problems, ran, approved = [], [], []
    try:
        born(env, scenarios)
        change, problems = ct.proposed(env, scenarios, "add a notes skill", made.first_skill)
        ct.applied(env, change)
        wait_lisa(env, "after the first skill")
        for kind in made.all:
            found, asked = one(env, scenarios, kind)
            problems += [f"{kind.name}: {p}" for p in found]
            ran.append(kind.name)
            approved += [kind.name] if asked else []
            print(f"g-b2: {kind.name}: {'; '.join(found) or 'ok'}", file=sys.stderr, flush=True)
    except RuntimeError as e:
        # The state is not what the next kind needs: they do not run.
        problems.append(f"after {', '.join(ran) or 'nothing'}: {e}")
    missing = [name for name in FIVE if name not in (*ran, "package")]
    if missing:
        problems.append(f"not finished: {', '.join(missing)}")
    return problems, {"ran": ",".join(ran), "approved": ",".join(approved), "skipped": "package", "reason": PACKAGE}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("sut", "mock", "keys", "scenarios", "report"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args(argv)
    hosts, by_host = catalogue(), keys_by_host(args.keys)
    keys = {name: by_host[hosts[name]["host"]] for name in (ct.PROVIDER, OTHER)}
    return ct.report(GATE, args.report, keys.values(),
                     lambda: run(ct.Box(args.sut, args.mock), args.scenarios, keys))


if __name__ == "__main__":
    sys.exit(main())
