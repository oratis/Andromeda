#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
python3 - <<'PY'
from pathlib import Path
import re
import tomllib

rust = tomllib.loads(Path("rust-toolchain.toml").read_text())["toolchain"]["channel"]
if not re.fullmatch(r"\d+\.\d+\.\d+", rust):
    raise SystemExit("Pin rust-toolchain.toml to a patch version")
uses = 0
for path in Path(".github/workflows").glob("*.y*ml"):
    lines = path.read_text().splitlines()
    for index, line in enumerate(lines):
        if not re.search(r"uses:\s*dtolnay/rust-toolchain@", line):
            continue
        uses += 1
        if not re.search(r"@[0-9a-f]{40}\s+# " + re.escape(rust) + "$", line):
            raise SystemExit(f"{path}:{index+1}: expected full action SHA and Rust {rust} comment")
        inputs = []
        for following in lines[index+1:]:
            if following.strip() and len(following)-len(following.lstrip()) <= len(line)-len(line.lstrip()):
                break
            inputs.append(following.strip())
        if f"toolchain: {rust}" not in inputs:
            raise SystemExit(f"{path}:{index+1}: expected explicit toolchain {rust}")
if not uses:
    raise SystemExit("No pinned Rust toolchain action found")
image = Path("images/linux/Containerfile")
if image.exists():
    tags = re.findall(r"^FROM\s+(?:--platform=\S+\s+)?(?:docker.io/library/)?rust:([^\s@]+)", image.read_text(), re.I | re.M)
    # The M0 measurement image builds Node and LISA only. Validate every Rust stage when present.
    if any(tag.split("-")[0] != rust for tag in tags):
        raise SystemExit(f"{image}: expected Rust builder tag {rust}, found {tags}")
# The Docker root run of the executor tests (T06-14) uses the Rust builder
# image too: the pinned toolchain, by digest (T17 §4.9, #159 review). The
# digest may lag the Containerfile's: update-pins.sh refreshes only that.
script = Path("tests/ci/run-root-tests-docker.sh")
if script.exists():
    found = re.findall(r'^image="(?:docker.io/library/)?rust:([^"@]+)@sha256:[0-9a-f]{64}"$', script.read_text(), re.M)
    if len(found) != 1 or found[0].split("-")[0] != rust:
        raise SystemExit(f"{script}: expected image=\"rust:{rust}-…@sha256:<digest>\", found {found}")
PY
