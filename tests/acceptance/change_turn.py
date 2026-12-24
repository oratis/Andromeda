"""A change LISA proposes in a conversation, decided and applied by a person
through the CLI: what G-C1 (g_c1_visibility.py) and G-B2/five-kinds
(g_b2_six_changes.py) share (T17 §4.6).

The model is the mock upstream, so what "LISA" does is a scenario, written
here for each turn: the calls to make, and what the model must have been
offered or told back before it goes on. LISA, its MCP client, the gate and
the kernel are the image's own.
"""

import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from g_c2_recovery import Box, approve, get, of, pointers  # noqa: E402, F401
from provider_turn import MODEL_PREFIX, converse  # noqa: E402
from run_corpus import audit_after, real_mismatches  # noqa: E402

PROVIDER = "anthropic"
SCENARIO = "change_turn"
MODEL = f"{MODEL_PREFIX[PROVIDER]}mock-{SCENARIO}"
PROPOSE = "mcp__andromeda__andromeda_change_propose"
CALL = "call_1"
DONE = "That is done."
HEAD = ("schema = 1", f'name = "{SCENARIO}"', 'description = "Written by tests/acceptance/change_turn.py"', "")
USAGE = "usage = { input_tokens = 200, output_tokens = 20 }"
# Another turn's request, not the one asked about: LISA asks the model things
# of its own too (as it starts, say). check_expect looks at this first.
NOT_OURS = "last user message does not contain"
# The G-C1 limit (04 §4, T08 §4.13, F03-A8).
VISIBLE_SECONDS = 5


def toml(value):
    """`value` (JSON's types but null) as an inline TOML value."""
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {toml(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(map(toml, value)) + "]"
    return json.dumps(value)


def scenario(message, tool, arguments, result=None):
    """LISA is asked `message`, must have been offered `tool`, calls it, and
    says DONE once the tool's result is back (and contains `result`)."""
    wanted = {"tool_result_for": CALL, **({"tool_result_contains": result} if result else {})}
    return "\n".join([
        *HEAD, "[[turn]]", "[turn.expect]", f"last_user_contains = {toml(message)}", f"tools_include = {toml([tool])}",
        "[turn.respond]", "stream = true", 'text = "Let me do that."', 'stop = "tool_use"', USAGE,
        f"tool_calls = [{toml({'id': CALL, 'name': tool, 'input': arguments})}]", "",
        "[[turn]]", "[turn.expect]", *(f"{key} = {toml(value)}" for key, value in wanted.items()),
        "[turn.respond]", "stream = true", f"text = {toml(DONE)}", 'stop = "end_turn"', USAGE, ""])


def no_call(message, answer=DONE):
    """The model is asked `message` and only answers."""
    return "\n".join([*HEAD, "[[turn]]", "[turn.expect]", f"last_user_contains = {toml(message)}",
                      "[turn.respond]", "stream = true", f"text = {toml(answer)}", 'stop = "end_turn"', USAGE, ""])


def load(env, scenarios, text):
    """The mock plays `text` from now on, and its log is empty."""
    (Path(scenarios) / f"{SCENARIO}.toml").write_text(text)
    env.mock_control("POST", "/_mock/reload")
    env.mock_control("POST", "/_mock/reset")


def ours(env):
    """The model requests of the turn `scenario` is about, oldest first."""
    return [r for r in env.mock_control("GET", "/_mock/requests") or []
            if r.get("endpoint") == "generate" and not (r.get("mismatch") or "").startswith(NOT_OURS)]


def turn_problems(requests, ended, model=MODEL):
    """What went wrong in a turn that should have called its tool."""
    status, how, texts = ended
    problems = []
    mismatches = real_mismatches(requests)
    if mismatches:
        problems.append(f"the mock saw a mismatch: {mismatches[0]}")
    turns = [(r.get("turn"), r.get("status")) for r in requests]
    if turns != [(0, 200), (1, 200)]:
        problems.append(f"the model was asked {turns}, not turns 0 and 1 with 200 each")
    others = sorted({str(r.get("model")) for r in requests} - {model})
    if others:
        problems.append(f"another model was asked: {', '.join(others)}")
    if status != 0 or DONE not in "".join(texts):
        problems.append(f"the turn ended {how} (exit {status}), without the scenario's last sentence"
                        if status == 0 else f"the turn ended {how} (exit {status})")
    return problems


def call_tool(env, scenarios, message, tool, arguments, result=None, model=MODEL):
    """One turn in which LISA calls `tool`: its problems."""
    load(env, scenarios, scenario(message, tool, arguments, result))
    ended = converse(env, message)
    return turn_problems(ours(env), ended, model)


def refused_without(env, scenarios, message, tool, arguments, result=None):
    """The control: the same turn while `tool` does not exist must fail for
    that, or a turn that has it would show nothing."""
    load(env, scenarios, scenario(message, tool, arguments, result))
    converse(env, message)
    said = {r.get("mismatch") for r in ours(env)}
    if said != {f'tool "{tool}" is not offered'}:
        return [f"control: before the change the mock should miss {tool}, and said {sorted(map(str, said))}"]
    return []


def proposed(env, scenarios, title, operations):
    """LISA proposes the change in a turn of its own: (change, problems)."""
    message = f"Please propose this change: {title}."
    base = pointers(env)[0]
    _, cursor = audit_after(env, 0)
    problems = call_tool(env, scenarios, message, PROPOSE,
                         {"base_generation": base, "title": title, "rationale": "The acceptance gate asked for it.",
                          "operations": operations})
    found = of(audit_after(env, cursor)[0], "change.proposed")
    by = [r.get("principal") if r.get("session") else f"{r.get('principal')} without a session" for r in found]
    if by != ["harness"]:
        said = problems + [t for r in ours(env) for t in r.get("tool_results") or []]
        raise RuntimeError(f"proposed by {by}, not once by LISA in its session: {'; '.join(said)[:300]}")
    change = get(env, f"/v2/changes/{found[0]['change']}", "change")
    if change["title"] != title or change["state"] not in ("awaiting_approval", "approved"):
        raise RuntimeError(f"LISA's change \"{change['title']}\" is {change['state']}")
    return change, problems


def applied(env, change):
    """Approve the change where it asks and apply it, all through the CLI:
    (whether it asked, when `change apply` returned)."""
    asked = change["state"] == "awaiting_approval"
    if asked:
        approve(env, change)
    code, _ = env.cli("--yes", "--json", "change", "apply", change["id"])
    at = time.monotonic()
    if code != 0:
        raise RuntimeError(f"applying \"{change['title']}\" exited {code}")
    return asked, at


def next_turn(env, message, since, limit=VISIBLE_SECONDS):
    """LISA's next turn after `since`, against the scenario loaded before:
    (seconds until the model was asked, problems). A turn LISA did not take
    (it was not up yet) is begun again within the limit; one the model was
    asked in is the next turn, whatever it had."""
    with ThreadPoolExecutor(1) as pool:
        while True:
            turn = pool.submit(converse, env, message)
            while not (asked := ours(env)) and not turn.done():
                time.sleep(0.05)
            seconds = time.monotonic() - since
            if not asked:
                asked = ours(env)  # it may have ended between the two looks
            if asked or seconds > limit:
                break
        ended = turn.result()
    if not asked:
        return seconds, [f"{seconds:.1f} s after the apply no turn had reached the model: it ended {ended[1]}"]
    problems = turn_problems(ours(env), ended)
    if seconds > limit:
        problems.append(f"the next turn had it {seconds:.1f} s after the apply, the limit is {limit} s")
    return seconds, problems


def report(gate, path, keys, body):
    """Run `body` and write the gate's one record: `body` returns (problems,
    fields), and a `reason` among the fields makes it a skip, never a pass.
    None of the providers' `keys` is in it. The exit status is 1 on a failure."""
    try:
        problems, fields = body()
    except (RuntimeError, OSError, ValueError, KeyError, AttributeError, TypeError, subprocess.SubprocessError) as e:
        problems, fields = [f"the runner: {type(e).__name__}: {e}"], {}
    for key in keys:
        problems = [p.replace(key, "<key>") for p in problems]
    problems = [" ".join(p.split()) for p in problems]
    for problem in problems:
        print(f"{gate}: {problem}", file=sys.stderr)
    if problems:
        fields.update(problems=str(len(problems)), why="; ".join(problems)[:300])
    result = "fail" if problems else "skip" if "reason" in fields else "ok"
    with open(path, "a") as out:
        out.write(json.dumps({"gate": gate, "result": result, "fields": fields}, sort_keys=True) + "\n")
    name = gate.replace("-", "_").replace("/", "_").upper()
    print(f"ANDROMEDA_TEST_{name}_{result.upper()} " + " ".join(f"{k}={v}" for k, v in fields.items()))
    return 1 if problems else 0
