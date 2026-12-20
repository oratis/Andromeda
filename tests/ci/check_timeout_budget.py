#!/usr/bin/env python3
"""Validate workflow timeouts and nested budgets, using only the standard library."""

from fractions import Fraction
from pathlib import Path
import re
import sys
import tomllib


def workflow_budgets(path):
    """Read literal timeout-minutes from each job mapping, ignoring nested keys.
    A job that calls a reusable workflow (`uses:` at the job's level) has
    none, as GitHub requires: the called workflow's jobs carry their own,
    and it is left out of the result."""
    jobs = {}
    called = set()
    current = None
    in_jobs = False
    for n, line in enumerate(path.read_text().splitlines(), 1):
        content = line.split("#", 1)[0].rstrip()
        if not content:
            continue
        if not content.startswith(" "):
            in_jobs = content == "jobs:"
            continue
        if not in_jobs:
            continue
        if match := re.fullmatch(r"  ([\w-]+):", content):
            current = match[1]
            if current in jobs:
                raise ValueError(f"{path}:{n}: duplicate job {current}")
            jobs[current] = None
        elif content.startswith("  ") and not content.startswith("   "):
            raise ValueError(f"{path}:{n}: expected job mapping")
        elif content.startswith("    uses:"):
            called.add(current)
        elif content.startswith("    timeout-minutes:"):
            value = content.partition(":")[2].strip()
            if current is None or not value.isdigit() or jobs[current] is not None:
                raise ValueError(f"{path}:{n}: expected one literal timeout per job")
            minutes = int(value)
            limit = 120 if path.name == "release.yml" or (path.name == "images.yml" and current == "vm") else 90
            if not 0 < minutes <= limit:
                raise ValueError(f"{path}#{current}: {minutes} minutes exceeds permitted range 1..{limit}")
            jobs[current] = minutes
    if not jobs:
        raise ValueError(f"{path}: missing jobs")
    for name in called:
        if jobs.pop(name) is not None:
            raise ValueError(f"{path}#{name}: a job calling a reusable workflow cannot have timeout-minutes")
    for name, minutes in jobs.items():
        if minutes is None:
            raise ValueError(f"{path}#{name}: missing timeout-minutes")
    return jobs


def read_minutes(root, source, workflows):
    if "workflow" in source:
        return workflows[source["workflow"]][source["job"]]
    path = root / source["file"]
    if "var" in source:
        key = source["var"]
        if not key.endswith("_SECONDS"):
            raise ValueError(f"{path}: expected a variable in seconds")
        expr = rf'^readonly {re.escape(key)}="?([0-9]+)"?\s*(?:#.*)?$'
    elif source["key"] == "TimeoutStartSec":
        expr = r"^TimeoutStartSec=([0-9]+)(s|min|h)?\s*$"
    else:
        raise ValueError(f"{path}: unknown systemd timeout")
    matches = list(re.finditer(expr, path.read_text(), re.M))
    if len(matches) != 1:
        raise ValueError(f"{path}: expected exactly one definition of {source}")
    match = matches[0]
    seconds = int(match[1])
    if "key" in source:
        seconds *= {None: 1, "s": 1, "min": 60, "h": 3600}[match[2]]
    return Fraction(seconds, 60)


def check(root):
    workflows = {
        path.relative_to(root).as_posix(): workflow_budgets(path)
        for path in (root / ".github/workflows").iterdir()
        if path.suffix in {".yaml", ".yml"}
    }
    cfg = tomllib.loads((root / "tests/ci/timeout-chains.toml").read_text())
    if cfg["schema"] != 1 or cfg["max_headroom_minutes"] <= 0:
        raise ValueError("Unsupported timeout schema or headroom")
    for chain in cfg["chain"]:
        outer = read_minutes(root, chain["outer"], workflows)
        total = 0
        for stage in chain["stages"]:
            if "parse" in stage:
                minutes = read_minutes(root, stage["parse"], workflows)
            else:
                minutes = stage["assume_minutes"]
                if not stage["observed"].strip():
                    raise ValueError(f"{stage['name']}: missing source for estimate")
            repeat = stage.get("multiply", 1)
            if minutes <= 0 or type(repeat) is not int or repeat <= 0:
                raise ValueError(f"{stage['name']}: invalid duration or multiplier")
            total += minutes * repeat
        if not total < outer <= total + cfg["max_headroom_minutes"]:
            raise ValueError(f"{chain['name']}: {total} minutes of stages, {outer} minutes available")
        print(f"{chain['name']}: {total} minutes of stages, {outer} minutes available")


if __name__ == "__main__":
    try:
        check(Path(__file__).resolve().parents[2])
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
