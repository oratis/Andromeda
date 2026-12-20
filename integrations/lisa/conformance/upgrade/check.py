#!/usr/bin/env python3
"""T11 §6, T11-11: the checks an upgrade of LISA must pass, against an installed package.

    check.py --node <node binary> --lisa <node_modules/@oratis/lisa> [--update-snapshot]

- the package's version and `X-Lisa-API-Version` are lisa.lock.toml's, and
  the header is still named `X-Lisa-API-Version`;
- LISA's own sandbox settings, in the environment launch.rs gives it, are
  still `workspace-write` with the network on (the shim refuses
  `--unshare-net`, and a mode that no longer resolves would leave LISA
  unconfined);
- every tool in LISA's registry, and every tool LISA adds outside it
  (UNREGISTERED, names read from LISA by the probe), has a row in
  tool-map.toml (a missing row fails: `andromeda gate` could not translate
  the tool); a row for any other tool fails too;
- each tool's inputs and their JSON types are integrations/lisa/tool-inputs.json,
  the gate's input allowlist (T11-11; `--update-snapshot` rewrites it);
- the bwrap argv LISA builds for the deployed configuration is the snapshot
  in bwrap.json, which the shim's parser is tested against
  (crates/andromeda-cli/src/shim): a new argv fails here until the shim and
  the snapshot are updated together (`--update-snapshot` rewrites the file);
- Warden's category for each name in warden-names.json, from LISA's own
  classifier, is the file's: the gate's port of Warden's name reading
  (crates/andromeda-cli/src/gate/warden.rs) is tested against the same
  file, so a changed vocabulary fails here until the port follows; and the
  word sets the port copies are LISA's, read from its classify.js;

Exit 0 when all pass, 1 otherwise; what differs is printed.
"""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
LISA_DIR = HERE.parents[1]
HEADER = "X-Lisa-API-Version"
PORT = HERE.parents[3] / "crates/andromeda-cli/src/gate/warden.rs"
# The port's constants and the LISA sets they copy.
PORTED = {"CREDENTIAL": "CREDENTIAL_WORDS", "MEASURE": "MEASURE_WORDS",
          "PURCHASE": "PURCHASE_WORDS", "DELETE": "DELETE_WORDS",
          "SEND": "SEND_WORDS", "PUBLISH": "PUBLISH_WORDS"}


def ported_words():
    """The word lists warden.rs copies from LISA: `const NAME: &[&str] = &[...];`."""
    text = PORT.read_text()
    words = {}
    for const, name in PORTED.items():
        found = re.search(rf"const {const}: &\[&str\] = &\[(.*?)\];", text, re.S)
        words[name] = sorted(re.findall(r'"([^"]*)"', found.group(1))) if found else None
    return words
SANDBOX = {"mode": "workspace-write", "allowNetwork": True}
# Tools with a tool-map.toml row that LISA adds outside `buildToolRegistry`
# (cli.ts: `createTaskTool`). The probe reads each one's name from LISA.
UNREGISTERED = {"task"}


# The JSON types the gate's input allowlist can check (gate/translate.rs).
JSON_TYPES = {"string", "integer", "number", "boolean", "array", "object"}
# The tool-map kinds whose translation reads `field` from the input.
FIELD_KINDS = {"read_file", "inspect", "write_file", "apply_patch", "network_url"}
# What the gate reads of a `bash` call: the command, and its timeout in ms.
BASH_FIELDS = ["command", "timeout_ms"]


def run_probe(node, lisa):
    done = subprocess.run([node, str(HERE / "probe.mjs"), str(lisa)],
                          capture_output=True, text=True, check=False)
    if done.returncode != 0:
        sys.stderr.write(done.stderr)
        sys.exit(f"FAIL: probe.mjs exited {done.returncode} (its stderr is above)")
    return json.loads(done.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--node", required=True)
    parser.add_argument("--lisa", required=True, type=Path)
    parser.add_argument("--update-snapshot", action="store_true",
                        help="write the probe's bwrap argv to bwrap.json (after updating the shim)")
    args = parser.parse_args()
    lock = tomllib.loads((LISA_DIR / "lisa.lock.toml").read_text())["lisa"]
    tool_map = tomllib.loads((LISA_DIR / "tool-map.toml").read_text())
    probe = run_probe(args.node, args.lisa)
    failures = []
    version = json.loads((args.lisa / "package.json").read_text())["version"]
    if version != lock["version"]:
        failures.append(f"@oratis/lisa is {version}, lisa.lock.toml says {lock['version']}")
    if probe["api_header"] != HEADER:
        failures.append(f"the API version header is {probe['api_header']!r}, not {HEADER!r}")
    if probe["api_version"] != lock["api_version"]:
        failures.append(f"{HEADER} is {probe['api_version']}, "
                        f"lisa.lock.toml says {lock['api_version']}")
    if probe["sandbox"] != SANDBOX:
        failures.append(f"LISA's sandbox settings under launch.rs's environment are "
                        f"{json.dumps(probe['sandbox'])}, not {json.dumps(SANDBOX)}")
    rows = {name for row in tool_map["tool"] for name in row["names"]}
    tools = set(probe["tools"])
    unregistered = set(probe["unregistered"])
    for name in sorted((tools | unregistered) - rows):
        failures.append(f"tool {name!r} has no row in tool-map.toml")
    for name in sorted(UNREGISTERED - unregistered):
        failures.append(f"LISA no longer adds a tool named {name!r} outside its registry")
    for name in sorted(rows - tools - (UNREGISTERED & unregistered)):
        failures.append(f"tool-map.toml has a row for {name!r}, which LISA no longer has")
    # T11 §9 #13 (way 1): LISA's model call with the proxy variables set
    # arrives as the absolute-form line the gateway serves as its own.
    proxy_call = json.loads((HERE / "lisa-proxy-call.json").read_text())
    got = probe["proxy_call"]
    want = {"lines": [proxy_call["line"]], "connect": proxy_call["connect"],
            "proxy_authorization": proxy_call["proxy_authorization"]}
    if got != want:
        failures.append(f"LISA's model call with HTTPS_PROXY set arrives as {json.dumps(got)}, "
                        f"lisa-proxy-call.json says {json.dumps(want)} (T11 §9 #13)")
    # The input key the gate reads for each row (gate/translate.rs's
    # `from_row`: `field`, or `path` for the file kinds) must be one LISA's
    # schema names, or the gate refuses every real call.
    fields = probe["input_fields"]
    for row in tool_map["tool"]:
        if row["translate"] == "bash":
            read = BASH_FIELDS
        elif row["translate"] in FIELD_KINDS:
            read = [row.get("field", "path")]
        else:
            continue
        for name in row["names"]:
            for field in read:
                if name in fields and field not in fields[name]:
                    failures.append(f"tool-map.toml reads input.{field} of {name!r}; LISA's schema "
                                    f"has {fields[name]}")
    resolution = json.loads((HERE / "path-resolution.json").read_text())
    for name, case in resolution["cases"].items():
        got = probe["path_targets"].get(name)
        if got != case["targets"]:
            failures.append(f"LISA's Warden says {case['path']!r} touches {got}, path-resolution.json "
                            f"says {case['targets']} (T11 §4.6)")
    chat = json.loads((HERE / "chat-workspace.json").read_text())
    for name, case in chat["cases"].items():
        got = probe["chat_workspace"].get(name)
        if got != case["root"]:
            failures.append(f"LISA's Web server runs {name}'s tools in {got!r}, chat-workspace.json "
                            f"says {case['root']!r} (T11 §4.6)")
    patch_case = json.loads((HERE / "apply-patch-input.json").read_text())
    patch = probe["apply_patch"]
    # Both ways (#393 review): a key or action LISA adds that the gate does
    # not know fails, not only a key of the fixture LISA lacks.
    known = patch_case["schema"]
    if patch["properties"] != known["properties"] or patch["actions"] != known["actions"]:
        failures.append(f"LISA's apply_patch entry has properties {patch['properties']} and actions "
                        f"{patch['actions']}; the gate knows {known['properties']} and {known['actions']}")
    for problem in patch["problems"]:
        failures.append(f"apply-patch-input.json is not LISA's apply_patch input: {problem}")
    if {"category": patch["category"], "targets": patch["targets"]} != patch_case["warden"]:
        failures.append(f"LISA classifies apply-patch-input.json as {patch['category']} on "
                        f"{patch['targets']}, the file says {patch_case['warden']}")
    # The gate's input allowlist (T11-11): each tool's inputs and their JSON
    # types, exactly as LISA's schemas give them.
    inputs_file = LISA_DIR / "tool-inputs.json"
    inputs = json.loads(inputs_file.read_text())
    if args.update_snapshot:
        inputs["tools"] = probe["input_types"]
        inputs_file.write_text(json.dumps(inputs, indent=2, ensure_ascii=False) + "\n")
        print("tool-inputs.json rewritten from the probe; review what the gate now accepts")
    elif inputs["tools"] != probe["input_types"]:
        for name in sorted(set(inputs["tools"]) | set(probe["input_types"])):
            was, now = inputs["tools"].get(name), probe["input_types"].get(name)
            if was != now:
                failures.append(f"{name}'s inputs are {json.dumps(now)} in LISA, tool-inputs.json says "
                                f"{json.dumps(was)} (--update-snapshot)")
    for name, types in probe["input_types"].items():
        for key, kind in types.items():
            if kind not in JSON_TYPES:
                failures.append(f"{name}.{key} has a schema type the gate cannot check: {kind!r}")
    expected = json.loads((HERE / "bwrap.json").read_text())
    if args.update_snapshot:
        (HERE / "bwrap.json").write_text(json.dumps(probe["bwrap"], indent=2) + "\n")
        print("bwrap.json rewritten from the probe; run the shim's tests against it")
    else:
        for case in sorted(set(expected) | set(probe["bwrap"])):
            was, now = expected.get(case), probe["bwrap"].get(case)
            if was != now:
                failures.append(f"bwrap argv for {case} changed (check the shim, then "
                                f"--update-snapshot):\n  was {json.dumps(was)}\n  now {json.dumps(now)}")
    names = json.loads((HERE / "warden-names.json").read_text())
    for section in ("mcp", "unknown"):
        for name, expected in names[section].items():
            got = probe["warden_names"][section].get(name)
            if got != expected:
                failures.append(f"Warden reads the {section} tool {name!r} as {got!r}, "
                                f"warden-names.json says {expected!r} (update the gate's port too)")
    seed_cases = json.loads((HERE / "warden-seed-cases.json").read_text())["cases"]
    for name, case in seed_cases.items():
        got = probe["warden_seed"].get(name) or {}
        if got.get("verdict") != case["verdict"]:
            failures.append(f"under the seeded rules.json Warden answers {got.get('verdict')!r} for {name}, "
                            f"warden-seed-cases.json says {case['verdict']!r} (T11 §4.10)")
        if "taints" in case and got.get("taints") != case["taints"]:
            failures.append(f"under the seeded rules.json a {name} result taints: {got.get('taints')!r}, "
                            f"warden-seed-cases.json says {case['taints']!r} (T11 §4.10)")
    for name, words in ported_words().items():
        if words != probe["warden_words"][name]:
            failures.append(f"warden.rs's copy of {name} is {json.dumps(words)}, LISA's is "
                            f"{json.dumps(probe['warden_words'][name])}")
    print(f"{len(tools)} tools (+{len(unregistered)} outside the registry), "
          f"API version {probe['api_version']}, {len(probe['bwrap'])} bwrap shapes")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
