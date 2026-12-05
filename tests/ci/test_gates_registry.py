import os
import tempfile
import unittest
from pathlib import Path

from check_gates_registry import check, roadmap_gates
from gates import parse
from list_gates import select

ROADMAP = """# Roadmap

## 4. 验收门

| 门 | 内容 | 方式 | 里程碑 |
|---|---|---|---|
| G-A1 | idle | CI | M1 |
| G-D2 | canary | CI | M1 |

## 5. Next
| G-Z9 | not a gate of §4 | x | y |
"""


def gate(gid, enforced=False, script="tests/acceptance/g.sh", workflow="acceptance.yml", job="gates"):
    return (
        f'[[gate]]\nid = "{gid}"\nmilestone = "M1"\nenforced = {str(enforced).lower()}\n'
        f'title = "t"\nscript = "{script}"\nworkflow = "{workflow}"\njob = "{job}"\n'
        f'platforms = ["linux-amd64"]\nprofiles = ["cli"]\n'
    )


class GatesRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs/v0.2").mkdir(parents=True)
        (self.root / "docs/v0.2/04-roadmap.md").write_text(ROADMAP)
        (self.root / "tests/acceptance").mkdir(parents=True)
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / ".github/workflows/acceptance.yml").write_text("jobs: {}\n")
        self.registry = self.root / "tests/acceptance/gates.toml"

    def write(self, *gates):
        self.registry.write_text("schema = 1\n" + "".join(gates))

    def test_the_roadmap_table_lists_the_gates(self):
        self.assertEqual(roadmap_gates(ROADMAP), ["G-A1", "G-D2"])

    def test_every_roadmap_gate_exactly_once(self):
        self.write(gate("G-A1"), gate("G-D2"))
        check(self.root)
        self.write(gate("G-A1"))
        with self.assertRaisesRegex(ValueError, "G-D2 must appear exactly once"):
            check(self.root)
        self.write(gate("G-A1"), gate("G-D2"), gate("G-D2"))
        with self.assertRaisesRegex(ValueError, "exactly once"):
            check(self.root)
        self.write(gate("G-A1"), gate("G-D2"), gate("G-Z9"))
        with self.assertRaisesRegex(ValueError, "not in"):
            check(self.root)

    def test_an_enforced_gate_needs_its_script_and_workflow(self):
        self.write(gate("G-A1"), gate("G-D2", enforced=True))
        with self.assertRaisesRegex(ValueError, "does not exist"):
            check(self.root)
        script = self.root / "tests/acceptance/g.sh"
        script.write_text("#!/bin/sh\n")
        with self.assertRaisesRegex(ValueError, "not executable"):
            check(self.root)
        os.chmod(script, 0o755)
        with self.assertRaisesRegex(ValueError, "does not run"):
            check(self.root)
        (self.root / ".github/workflows/acceptance.yml").write_text(
            "run: python3 tests/ci/list_gates.py --enforced\nrun: tests/acceptance/run.sh --gate x\n"
        )
        check(self.root)

    def test_enforced_never_goes_back_to_false(self):
        base = "schema = 1\n" + gate("G-A1") + gate("G-D2", enforced=True)
        self.write(gate("G-A1"), gate("G-D2"))
        with self.assertRaisesRegex(ValueError, "true to false"):
            check(self.root, base)
        check(self.root, "schema = 1\n" + gate("G-A1") + gate("G-D2"))

    def test_the_shape_is_strict(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            parse("schema = 2\n")
        with self.assertRaisesRegex(ValueError, "expected keys"):
            parse("schema = 1\n" + gate("G-A1") + "extra = 1\n")
        with self.assertRaisesRegex(ValueError, "boolean"):
            parse("schema = 1\n" + gate("G-A1").replace("enforced = false", 'enforced = "no"'))

    def test_list_gates_filters(self):
        gates = parse("schema = 1\n" + gate("G-A1", job="footprint") + gate("G-D2", enforced=True))
        self.assertEqual(select(gates, True, "acceptance.yml", "gates"), ["G-D2"])
        self.assertEqual(select(gates, False, "acceptance.yml", None), ["G-A1", "G-D2"])
        self.assertEqual(select(gates, False, None, "footprint"), ["G-A1"])


if __name__ == "__main__":
    unittest.main()
