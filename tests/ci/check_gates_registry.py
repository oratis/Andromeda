#!/usr/bin/env python3
"""Check tests/acceptance/gates.toml against the roadmap and main (T17 §4.2).

1. Every G-xx of docs/v0.2/04-roadmap.md §4 appears exactly once, and no
   other gate does; an id that §4 mentions outside a well-formed table row
   is an error too, so a malformed row cannot drop a gate.
2. Every enforced part: its script exists (and is executable when it is a
   shell script), and the job it names in its workflow runs it, directly or
   through run.sh with the matrix that list_gates.py builds for that job.
3. Compared with the registry on the base branch, no part that was
   enforced there is now unenforced or gone (deleting a gate from the
   roadmap and the registry together included).
"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gates import REGISTRY, load, parse, parts  # noqa: E402

ROADMAP = "docs/v0.2/04-roadmap.md"
# Present on the base branch once the registry machinery exists there.
MACHINERY = "tests/ci/gates.py"


def roadmap_gates(text):
    """The gate ids of the roadmap's §4 table."""
    section = text.split("## 4. 验收门", 1)
    if len(section) != 2:
        raise ValueError(f"{ROADMAP}: no '## 4. 验收门' section")
    body = section[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| (G-[A-Z][0-9]+) \|", body, flags=re.M)
    stray = sorted(set(re.findall(r"\bG-[A-Z][0-9]+\b", body)) - set(rows))
    if stray:
        raise ValueError(f"{ROADMAP} §4 mentions {stray} outside a '| G-xx |' table row")
    return rows


def job_block(workflow_text, job):
    """The text of one job under `jobs:` (block style), or None."""
    lines = workflow_text.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"^jobs:\s*(#.*)?$", line)), None)
    if start is None:
        return None
    indent = None
    block = None
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            if block is not None:
                block.append(line)
            continue
        if not line[0].isspace():
            break  # the next top-level key
        here = len(line) - len(line.lstrip())
        if indent is None:
            indent = here
        if here == indent:
            match = re.match(r"^\s*([A-Za-z0-9_-]+):(.*)$", line)
            if block is not None:
                break
            if match and match.group(1) == job:
                block = [match.group(2)]
            continue
        if block is not None:
            block.append(line)
    return None if block is None else "\n".join(block)


def _uncommented(text):
    """`text` without its YAML and shell comments: whole-line ones, and what
    follows a `#` after white space. A `#` inside quotes is cut as well: that
    can only lose a reference, which fails the check, never invent one."""
    lines = (re.sub(r"\s#.*", "", line) for line in text.splitlines())
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def _mentions(text, word):
    return re.search(rf"(?<![\w./-]){re.escape(word)}(?![\w.-])", text) is not None


def _local_actions(block):
    """The local actions a job's steps use (`uses: ./<dir>`), as paths."""
    return re.findall(r"^\s*(?:-\s*)?uses:\s*['\"]?\./([^\s'\"#]+)", block, re.MULTILINE)


def _action_runs(root, action, script):
    """Whether the local action at `action` (a directory under `root`) has
    `script` outside its comments: a composite action shared by workflows
    (T17 §4.8.5: images.yml and release.yml run the same image checks)."""
    for name in ("action.yml", "action.yaml"):
        path = Path(root) / action / name
        if path.is_file():
            return _mentions(_uncommented(path.read_text()), script)
    return False


def refers(workflow_text, workflow, job, script, root=None):
    """Whether `job` of the workflow runs `script`: directly, through a
    local composite action its steps use (read from `root`), or as a
    matrix entry of run.sh fed by `list_gates.py --enforced` for this
    workflow and job. A script named only in a comment is not run."""
    workflow_text = _uncommented(workflow_text)
    block = job_block(workflow_text, job)
    if block is None:
        return False
    if _mentions(block, script):
        return True
    if root is not None and any(_action_runs(root, a, script) for a in _local_actions(block)):
        return True
    if not _mentions(block, "tests/acceptance/run.sh"):
        return False
    for line in workflow_text.splitlines():
        if (
            _mentions(line, "tests/ci/list_gates.py")
            and re.search(r"(?<![\w-])--enforced(?![\w-])", line)
            and re.search(rf"--workflow[ =]{re.escape(workflow)}(?![\w.-])", line)
            and re.search(rf"--job[ =]{re.escape(job)}(?![\w-])", line)
        ):
            return True
    return False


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
    for part in parts(gates):
        if not part["enforced"]:
            continue
        script = root / part["script"]
        if not script.exists():
            raise ValueError(f"{part['id']}: script {part['script']} does not exist")
        if script.suffix == ".sh" and not os.access(script, os.X_OK):
            raise ValueError(f"{part['id']}: script {part['script']} is not executable")
        workflow = root / ".github/workflows" / part["workflow"]
        if not workflow.exists() or not refers(
            workflow.read_text(), part["workflow"], part["job"], part["script"], root
        ):
            raise ValueError(
                f"{part['id']}: job {part['job']} of {part['workflow']} does not run {part['script']}"
            )
    if base_text is not None:
        now = {p["id"]: p["enforced"] for p in parts(gates)}
        for part in parts(parse(base_text, f"base {REGISTRY}")):
            if not part["enforced"]:
                continue
            if part["id"] not in now:
                raise ValueError(f"{part['id']}: enforced on the base branch but no longer in {REGISTRY}")
            if not now[part["id"]]:
                raise ValueError(f"{part['id']}: enforced went from true to false")


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def base_registry(root, ref):
    """The registry on `ref`, or None while the base predates the registry."""
    if _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode != 0:
        raise ValueError(f"base ref {ref} is not available; fetch it first")
    if _git(root, "cat-file", "-e", f"{ref}:{REGISTRY}").returncode == 0:
        shown = _git(root, "show", f"{ref}:{REGISTRY}")
        if shown.returncode != 0:
            raise ValueError(f"cannot read {REGISTRY} on {ref}: {shown.stderr.strip()}")
        return shown.stdout
    if _git(root, "cat-file", "-e", f"{ref}:{MACHINERY}").returncode == 0:
        raise ValueError(f"{ref} has {MACHINERY} but no {REGISTRY}: was the registry moved?")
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
    gates = load(root)
    print(f"gates registry: {len(gates)} gates, {len(parts(gates))} parts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
