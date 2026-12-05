"""Shared reading of tests/acceptance/gates.toml (T17 §4.2), standard library only."""

import tomllib
from pathlib import Path

REGISTRY = "tests/acceptance/gates.toml"
FIELDS = {"id", "milestone", "enforced", "title", "script", "workflow", "job", "platforms", "profiles"}


def parse(text, origin=REGISTRY):
    """Return the gates of a registry text, checking its shape."""
    data = tomllib.loads(text)
    if data.get("schema") != 1:
        raise ValueError(f"{origin}: expected schema = 1")
    unknown = set(data) - {"schema", "gate"}
    if unknown:
        raise ValueError(f"{origin}: unknown top-level keys {sorted(unknown)}")
    gates = data.get("gate", [])
    for gate in gates:
        keys = set(gate)
        if keys != FIELDS:
            raise ValueError(f"{origin}: gate {gate.get('id', '?')}: expected keys {sorted(FIELDS)}, got {sorted(keys)}")
        if not isinstance(gate["enforced"], bool):
            raise ValueError(f"{origin}: gate {gate['id']}: enforced must be a boolean")
    return gates


def load(root):
    return parse((Path(root) / REGISTRY).read_text())
