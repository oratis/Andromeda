#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

python3 - <<'PY'
import tomllib
from pathlib import Path

def ignores(path):
    records = tomllib.loads(Path(path).read_text())["advisories"]["ignore"]
    return {entry if isinstance(entry, str) else entry["id"] for entry in records}

deny = ignores("deny.toml")
audit = ignores(".cargo/audit.toml")
if deny != audit:
    raise SystemExit(f"Advisory ignores differ: only in cargo-deny {deny-audit}, only in cargo-audit {audit-deny}")
PY
