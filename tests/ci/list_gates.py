#!/usr/bin/env python3
"""Print gate part ids from tests/acceptance/gates.toml (T17 §4.2).

`--enforced --workflow acceptance.yml --job gates` prints one line,
`gates=["G-D2", "G-S4/direct", ...]`, for `>> $GITHUB_OUTPUT`; with `--plain`
one id per line. A gate wired in one place is listed by its id, a part of a
split gate as `<gate>/<part>`; tests/acceptance/run.sh takes either.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gates import load, parts  # noqa: E402


def select(gates, enforced, workflow, job):
    return [
        p["id"]
        for p in parts(gates)
        if (not enforced or p["enforced"])
        and (workflow is None or p["workflow"] == workflow)
        and (job is None or p["job"] == job)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--enforced", action="store_true")
    parser.add_argument("--workflow")
    parser.add_argument("--job")
    parser.add_argument("--plain", action="store_true")
    args = parser.parse_args()
    ids = select(load(Path(__file__).resolve().parents[2]), args.enforced, args.workflow, args.job)
    if args.plain:
        print("\n".join(ids))
    else:
        print(f"gates={json.dumps(ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
