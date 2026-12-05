#!/usr/bin/env python3
"""Check tests/acceptance/gates.toml against the roadmap and main (T17 §4.2).

1. Every G-xx of docs/v0.2/04-roadmap.md §4 appears exactly once, and no
   other gate does.
2. An enforced gate's script exists (and is executable when it is a shell
   script), and its workflow refers to it, directly or through run.sh and
   list_gates.py.
3. Compared with the registry on the base branch, no gate goes from
   enforced = true back to false.
"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gates import REGISTRY, load, parse  # noqa: E402

ROADMAP = "docs/v0.2/04-roadmap.md"


def roadmap_gates(text):
    """The gate ids of the roadmap's §4 table."""
    section = text.split("## 4. 验收门", 1)
    if len(section) != 2:
        raise ValueError(f"{ROADMAP}: no '## 4. 验收门' section")
    body = section[1].split("\n## ", 1)[0]
    return re.findall(r"^\| (G-[A-Z][0-9]+) \|", body, flags=re.M)


def refers(workflow_text, script):
    """Whether a workflow runs `script` directly or through the gate matrix."""
    return script in workflow_text or (
        "tests/ci/list_gates.py" in workflow_text and "tests/acceptance/run.sh" in workflow_text
    )


def check(root, base_text=None):
    root = Path(root)
    gates = load(root)
    ids = [g["id"] for g in gates]
    wanted = roadmap_gates((root / ROADMAP).read_text())
    for gid in wanted:
        if ids.count(gid) != 1:
            raise ValueError(f"{REGISTRY}: {gid} must appear exactly once (found {ids.count(gid)})")
    extra = sorted(set(ids) - set(wanted))
    if extra:
        raise ValueError(f"{REGISTRY}: gates not in {ROADMAP} §4: {extra}")
    for gate in gates:
        if not gate["enforced"]:
            continue
        script = root / gate["script"]
        if not script.exists():
            raise ValueError(f"{gate['id']}: script {gate['script']} does not exist")
        if script.suffix == ".sh" and not os.access(script, os.X_OK):
            raise ValueError(f"{gate['id']}: script {gate['script']} is not executable")
        workflow = root / ".github/workflows" / gate["workflow"]
        if not workflow.exists() or not refers(workflow.read_text(), gate["script"]):
            raise ValueError(f"{gate['id']}: {gate['workflow']} does not run {gate['script']}")
    if base_text is not None:
        before = {g["id"]: g["enforced"] for g in parse(base_text, f"base {REGISTRY}")}
        for gate in gates:
            if before.get(gate["id"]) and not gate["enforced"]:
                raise ValueError(f"{gate['id']}: enforced went from true to false")


def base_registry(root, ref):
    """The registry on `ref`, or None when the base has none yet."""
    result = subprocess.run(
        ["git", "-C", str(root), "show", f"{ref}:{REGISTRY}"],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        return result.stdout
    known = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", ref], capture_output=True)
    if known.returncode != 0:
        raise ValueError(f"base ref {ref} is not available; fetch it first")
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="origin/main", help="ref to compare enforced flags with")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    try:
        check(root, base_registry(root, args.base))
    except ValueError as error:
        print(f"check_gates_registry: {error}", file=sys.stderr)
        return 1
    print(f"gates registry: {len(load(root))} gates")
    return 0


if __name__ == "__main__":
    sys.exit(main())
