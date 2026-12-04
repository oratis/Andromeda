#!/usr/bin/env python3
"""Validate the LISA lock and emit one Docker build argument per line."""
import re
import sys
import tomllib
from pathlib import Path


def build_args(lock):
    if lock["schema"] != 1:
        raise ValueError("expected schema 1")
    lisa, node = lock["lisa"], lock["node"]
    version = r"[0-9]+\.[0-9]+\.[0-9]+"
    fields = {
        "NODE_VERSION": (node["version"], version),
        "NODE_SHA256_AMD64": (node["sha256_amd64"], r"[0-9a-f]{64}"),
        "NODE_SHA256_ARM64": (node["sha256_arm64"], r"[0-9a-f]{64}"),
        "LISA_REPO": (lisa["repo"], r"https://github\.com/oratis/LISA(?:\.git)?"),
        "LISA_VERSION": (lisa["version"], version),
        "LISA_TAG": (lisa["tag"], "v" + re.escape(lisa["version"])),
        "LISA_COMMIT": (lisa["commit"], r"[0-9a-f]{40}"),
    }
    for name, (value, pattern) in fields.items():
        if not re.fullmatch(pattern, value):
            raise ValueError(f"invalid pin for {name}")
    return [f"{name}={value}" for name, (value, _) in fields.items()]


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[3] / "integrations/lisa/lisa.lock.toml"
    try:
        print("\n".join(build_args(tomllib.loads(path.read_text()))))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit(f"{path}: {exc}")
