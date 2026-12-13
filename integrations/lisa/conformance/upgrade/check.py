#!/usr/bin/env python3
"""T11 §6, T11-11: the checks an upgrade of LISA must pass, against an installed package.

    check.py --node <node binary> --lisa <node_modules/@oratis/lisa>

- the package's version and `X-Lisa-API-Version` are lisa.lock.toml's;
- every tool in LISA's registry has a row in tool-map.toml (a missing row
  fails: `andromeda gate` could not translate the tool; a row for a tool no
  longer there is reported);
- the bwrap argv LISA builds for the deployed configuration is the snapshot
  in bwrap.json, which the shim's parser is tested against
  (crates/andromeda-cli/src/shim): a new argv fails here until the shim and
  the snapshot are updated together.

Exit 0 when all pass, 1 otherwise; what differs is printed.
"""
import argparse
import json
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
LISA_DIR = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--node", required=True)
    parser.add_argument("--lisa", required=True, type=Path)
    args = parser.parse_args()
    lock = tomllib.loads((LISA_DIR / "lisa.lock.toml").read_text())["lisa"]
    tool_map = tomllib.loads((LISA_DIR / "tool-map.toml").read_text())
    probe = json.loads(subprocess.run([args.node, str(HERE / "probe.mjs"), str(args.lisa)],
                                      check=True, capture_output=True, text=True).stdout)
    failures = []
    version = json.loads((args.lisa / "package.json").read_text())["version"]
    if version != lock["version"]:
        failures.append(f"@oratis/lisa is {version}, lisa.lock.toml says {lock['version']}")
    if probe["api_version"] != lock["api_version"]:
        failures.append(f"X-Lisa-API-Version is {probe['api_version']}, "
                        f"lisa.lock.toml says {lock['api_version']}")
    rows = {name for row in tool_map["tool"] for name in row["names"]}
    tools = set(probe["tools"])
    for name in sorted(tools - rows):
        failures.append(f"tool {name!r} has no row in tool-map.toml")
    for name in sorted(rows - tools):
        print(f"note: tool-map.toml has a row for {name!r}, which the registry does not list")
    expected = json.loads((HERE / "bwrap.json").read_text())
    for case in sorted(set(expected) | set(probe["bwrap"])):
        if expected.get(case) != probe["bwrap"].get(case):
            failures.append(f"bwrap argv for {case} changed: was {expected.get(case)}, "
                            f"now {probe['bwrap'].get(case)} (check the shim, then update bwrap.json)")
    print(f"{len(tools)} tools, API version {probe['api_version']}, "
          f"{len(probe['bwrap'])} bwrap shapes")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
