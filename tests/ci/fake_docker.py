#!/usr/bin/env python3
"""A stateful stand-in for `docker`, for tests/ci/test_acceptance_libs.py.

State lives in the JSON file $FAKE_DOCKER_STATE: networks, containers,
volumes, entered keys. Every call is appended to $FAKE_DOCKER_STATE.calls as
one JSON array per line. Knobs (environment):
  FAKE_RUN_FAIL=1        `run` fails (exit 125)
  FAKE_EXTRA_NETWORK=n   `run` also attaches the container to network n
  FAKE_NOT_READY=1       `exec … whoami` fails and the container stops
  FAKE_MOCK_STATUS=503   the mock control interface answers with this status
Only what tests/lib/container.sh calls is implemented.
"""

import json
import os
import sys
from pathlib import Path

CANARY = "sk-test-ANDROMEDA-CANARY-0123456789abcdef01234567"


def main():
    state_path = Path(os.environ["FAKE_DOCKER_STATE"])
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    for key, empty in (("networks", {}), ("containers", {}), ("volumes", []), ("keys", {}), ("builds", [])):
        state.setdefault(key, empty)
    args = sys.argv[1:]
    stdin = sys.stdin.read() if args[:2] == ["exec", "-i"] else ""
    with open(f"{state_path}.calls", "a") as calls:
        calls.write(json.dumps(args) + "\n")
    try:
        return run(state, args, stdin)
    finally:
        state_path.write_text(json.dumps(state))


def fmt_value(args):
    return args[args.index("-f") + 1] if "-f" in args else None


def run(state, args, stdin):
    cmd = args[0]
    if cmd == "network":
        sub, rest = args[1], args[2:]
        if sub == "inspect":
            name = rest[-1]
            net = state["networks"].get(name)
            if net is None:
                print(f"Error: No such network: {name}", file=sys.stderr)
                return 1
            if fmt_value(rest):
                print(f"{str(net['internal']).lower()} {' '.join(net['subnets'])} ")
            return 0
        if sub == "create":
            name = rest[-1]
            subnet = rest[rest.index("--subnet") + 1] if "--subnet" in rest else "172.18.0.0/16"
            state["networks"][name] = {"internal": "--internal" in rest, "subnets": [subnet]}
            return 0
        if sub == "rm":
            state["networks"].pop(rest[-1], None)
            return 0
    if cmd == "container" and args[1] == "inspect":
        return 0 if args[2] in state["containers"] else 1
    if cmd == "volume":
        if args[1] == "inspect":
            return 0 if args[2] in state["volumes"] else 1
        if args[1] == "rm":
            state["volumes"] = [v for v in state["volumes"] if v not in args[2:]]
            return 0
    if cmd == "run":
        if os.environ.get("FAKE_RUN_FAIL"):
            print("docker: Error response from daemon: fake failure", file=sys.stderr)
            return 125
        name = args[args.index("--name") + 1]
        if name in state["containers"]:
            print(f"Conflict. The container name {name} is already in use", file=sys.stderr)
            return 125
        networks = [args[i + 1] for i, a in enumerate(args) if a == "--network"]
        if os.environ.get("FAKE_EXTRA_NETWORK"):
            networks.append(os.environ["FAKE_EXTRA_NETWORK"])
        mounts = [args[i + 1] for i, a in enumerate(args) if a == "-v"]
        for mount in mounts:
            source = mount.split(":", 1)[0]
            if "/" not in source and source not in state["volumes"]:
                state["volumes"].append(source)
        state["containers"][name] = {"running": True, "networks": networks or ["bridge"], "args": args}
        if "--ca-out" in args:
            # The mock writes its CA into the mounted directory.
            target = args[args.index("--ca-out") + 1]
            for mount in mounts:
                source, dest = mount.split(":")[:2]
                if target.startswith(dest + "/"):
                    Path(source, target[len(dest) + 1:]).write_text("-----BEGIN CERTIFICATE-----\nfake\n")
        print("0123456789ab")
        return 0
    if cmd == "inspect":
        name = args[-1]
        box = state["containers"].get(name)
        if box is None:
            return 1
        fmt = fmt_value(args)
        if ".NetworkSettings.Networks" in fmt:
            print("".join(f"{n} " for n in box["networks"]))
        elif ".State.Running" in fmt:
            print(str(box["running"]).lower())
        return 0
    if cmd == "exec":
        rest = args[1:]
        if rest[0] == "-i":
            rest = rest[1:]
        if rest[0] == "--user":
            rest = rest[2:]
        name, command = rest[0], rest[1:]
        box = state["containers"].get(name)
        if box is None or not box["running"]:
            print(f"Error: container {name} is not running", file=sys.stderr)
            return 1
        if command[-1:] == ["whoami"]:
            if os.environ.get("FAKE_NOT_READY"):
                box["running"] = False
                return 1
            return 0
        if command[:3] == ["/usr/bin/andromeda", "keys", "add"]:
            state["keys"][command[3]] = stdin
            return 0
        if command[:2] == ["/usr/bin/andromeda", "doctor"]:
            print(json.dumps({"leaked": CANARY}))
            return 0
        if command[:2] == ["/usr/bin/andromeda", "audit"]:
            print('{"seq":1}')
            return 0
        if command[:2] == ["bash", "-c"]:
            method, path = command[-2], command[-1]
            status = os.environ.get("FAKE_MOCK_STATUS", "200")
            body = json.dumps({"method": method, "path": path, "requests": []})
            sys.stdout.write(f"HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\r\n{body}")
            return 0
        if command == ["false"]:
            return 3
        return 0
    if cmd == "logs":
        print(f"gateway: upstream key {CANARY}")
        return 0
    if cmd == "cp":
        dest = Path(args[-1])
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "gateway.log").write_bytes(b"\x00binary " + CANARY.encode() + b"\n")
        return 0
    if cmd == "rm":
        state["containers"].pop(args[-1], None)
        return 0
    if cmd == "build":
        context = Path(args[-1])
        state["builds"].append({"args": args, "context": sorted(p.name for p in context.iterdir())})
        return 0
    print(f"fake docker: unsupported {args}", file=sys.stderr)
    return 99


if __name__ == "__main__":
    sys.exit(main())
