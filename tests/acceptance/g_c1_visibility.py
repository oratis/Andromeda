#!/usr/bin/env python3
"""G-C1 (T17 §4.6, §4.11): a change is there for LISA's next turn within 5 s
of `andromeda change apply` returning, with no restart of the machine.

g-c1-change-visibility.sh starts the containers and runs this on the runner:

    g_c1_visibility.py --sut <container> --mock <container> --keys <file>
                       --scenarios <directory> --report <report.json>

LISA proposes a tool in a conversation, a person approves and applies it
through the CLI, and the next turn begins at once (change_turn.py). The
mock's log has no list of tools, so the scenario judges: its `tools_include`
must hold in the first request of that turn. The turn then calls the tool,
whose answer is a number made for this run. The control is the same turn
before the change: it must fail because the tool is not offered.

The time runs from the CLI's return to the moment the mock's log shows the
request, both seen from the runner: starting the turn and the polling count
in, so the figure is an upper bound.
"""

import argparse
import json
import secrets
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import change_turn as ct  # noqa: E402
from provider_turn import catalogue, configure, keys_by_host  # noqa: E402

GATE = "G-C1"
TOOL = "gc1_report"
ASK = "Please run the new report tool."
MANIFEST = """schema = 1
name = "{name}"
description = "Print this run's report number"
expose_to_harness = true

[entry]
type = "command"
argv = ["./run"]

[input]
schema = "schema/input.json"

[limits]
wall_seconds = 30
memory_bytes = 268435456
output_bytes = 65536
"""


def tool(name, says):
    """The operations that add a command tool which prints `says`, as LISA
    writes them (`content`, not `content_b64`)."""
    put = lambda file, content, mode="0644": {"op": "put", "domain": "andromeda", "path": f"tools/{name}/{file}",
                                              "mode": mode, "content": content}
    return [put("tool.toml", MANIFEST.format(name=name)),
            put("schema/input.json", '{"type": "object", "properties": {}}\n'),
            put("run", f"#!/bin/sh\necho {says}\n", "0755")]


def run(env, scenarios, key):
    """(problems, the report's fields)."""
    says = f"report-{secrets.token_hex(8)}"
    use = (ASK, f"mcp__andromeda__{TOOL}", {}, says)
    # LISA is set up on this scenario's model, so it has to be there first.
    ct.load(env, scenarios, ct.scenario(*use))
    configure(env, ct.PROVIDER, ct.MODEL, key)
    problems = ct.refused_without(env, scenarios, *use)
    change, found = ct.proposed(env, scenarios, f"add the tool {TOOL}", tool(TOOL, says))
    problems += found
    ct.load(env, scenarios, ct.scenario(*use))
    started = ct.get(env, "/v2/health")["started_at"]
    asked, since = ct.applied(env, change)
    if not asked:
        problems.append("a tool with a program did not wait for a person")
    seconds, found = ct.next_turn(env, ASK, since)
    problems += found
    if ct.get(env, "/v2/health")["started_at"] != started:
        problems.append("andromedad was restarted on the way")
    return problems, {"visible_ms": str(round(seconds * 1000)), "limit_ms": str(ct.VISIBLE_SECONDS * 1000)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sut", required=True)
    parser.add_argument("--mock", required=True)
    parser.add_argument("--keys", required=True)
    parser.add_argument("--scenarios", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args(argv)
    key = keys_by_host(args.keys)[catalogue()[ct.PROVIDER]["host"]]
    return ct.report(GATE, args.report, [key], lambda: run(ct.Box(args.sut, args.mock), args.scenarios, key))


if __name__ == "__main__":
    sys.exit(main())
