"""Shared reading of tests/acceptance/gates.toml (T17 §4.2), standard library only.

A gate is wired in one place (`enforced`, `script`, `workflow`, `job` on the
gate itself) or, when §4.11 splits it, in two or more `[[gate.part]]`
tables that each carry those keys, a `name` and optionally their own
`milestone`. Everything downstream works on parts: a one-place gate is a
single part whose id is the gate id; a split gate's parts are `<gate>/<name>`.
A gate counts as enforced only when every part is.
"""

import re
import tomllib
from pathlib import Path

REGISTRY = "tests/acceptance/gates.toml"
GATE_FIELDS = {"id", "milestone", "title", "platforms", "profiles"}
WIRING = {"enforced", "script", "workflow", "job"}
PART_NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


def _check_wiring(where, entry):
    if not isinstance(entry["enforced"], bool):
        raise ValueError(f"{where}: enforced must be a boolean")
    for key in ("script", "workflow", "job"):
        if not isinstance(entry[key], str) or not entry[key]:
            raise ValueError(f"{where}: {key} must be a non-empty string")


def parse(text, origin=REGISTRY):
    """Return the gates of a registry text, checking its shape.

    Each gate is returned with a `parts` list (see `parts`)."""
    data = tomllib.loads(text)
    if data.get("schema") != 1:
        raise ValueError(f"{origin}: expected schema = 1")
    unknown = set(data) - {"schema", "gate"}
    if unknown:
        raise ValueError(f"{origin}: unknown top-level keys {sorted(unknown)}")
    gates = []
    for gate in data.get("gate", []):
        gid = gate.get("id", "?")
        where = f"{origin}: gate {gid}"
        keys = set(gate)
        if "part" in keys:
            expected = GATE_FIELDS | {"part"}
        else:
            expected = GATE_FIELDS | WIRING
        if keys != expected:
            raise ValueError(f"{where}: expected keys {sorted(expected)}, got {sorted(keys)}")
        if "part" not in gate:
            _check_wiring(where, gate)
            wired = [{"name": None, "milestone": gate["milestone"], **{k: gate[k] for k in WIRING}}]
        else:
            if not isinstance(gate["part"], list) or len(gate["part"]) < 2:
                raise ValueError(f"{where}: a split gate needs at least two [[gate.part]] tables")
            wired = []
            for part in gate["part"]:
                pkeys = set(part)
                allowed = WIRING | {"name", "milestone"}
                if not (WIRING | {"name"}) <= pkeys <= allowed:
                    raise ValueError(
                        f"{where}: part keys must be {sorted(WIRING | {'name'})} and optionally milestone, "
                        f"got {sorted(pkeys)}"
                    )
                name = part["name"]
                if not isinstance(name, str) or not PART_NAME.match(name):
                    raise ValueError(f"{where}: part name {name!r} must be lowercase words joined by '-'")
                _check_wiring(f"{where}/{name}", part)
                wired.append({"name": name, "milestone": part.get("milestone", gate["milestone"]),
                              **{k: part[k] for k in WIRING}})
            names = [p["name"] for p in wired]
            if len(set(names)) != len(names):
                raise ValueError(f"{where}: part names must be unique")
        gates.append({
            **{k: gate[k] for k in GATE_FIELDS},
            "enforced": all(p["enforced"] for p in wired),
            "parts": [
                {"gate": gid, "id": gid if p["name"] is None else f"{gid}/{p['name']}", **p}
                for p in wired
            ],
        })
    return gates


def parts(gates):
    """Every part of every gate, in registry order."""
    return [part for gate in gates for part in gate["parts"]]


def load(root):
    return parse((Path(root) / REGISTRY).read_text())
