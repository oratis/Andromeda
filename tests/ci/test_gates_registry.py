import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from check_gates_registry import base_registry, check, job_block, refers, roadmap_gates
from gates import parse, parts
from list_gates import select

ROADMAP = """# Roadmap

## 4. 验收门

| 门 | 内容 | 方式 | 里程碑 |
|---|---|---|---|
| G-A1 | idle | CI | M1 |
| G-D2 | canary | CI | M1 |
| G-S4 | ring 0 | CI | M2 |

## 5. Next
| G-Z9 | not a gate of §4 | x | y |
"""

ACCEPTANCE = """name: Acceptance
on: [pull_request]
jobs:
  prepare:
    runs-on: ubuntu-24.04
    steps:
      - id: list
        run: python3 tests/ci/list_gates.py --enforced --workflow acceptance.yml --job gates >> "$GITHUB_OUTPUT"
  gates:
    needs: prepare
    strategy: { matrix: { gate: "${{ fromJSON(needs.prepare.outputs.gates) }}" } }
    steps:
      - run: tests/acceptance/run.sh --gate ${{ matrix.gate }} --image x
  injection:
    steps:
      - run: tests/injection/run-corpus.sh
"""


def gate(gid, enforced=False, script="tests/acceptance/g.sh", workflow="acceptance.yml", job="gates"):
    return (
        f'[[gate]]\nid = "{gid}"\nmilestone = "M1"\nenforced = {str(enforced).lower()}\n'
        f'title = "t"\nscript = "{script}"\nworkflow = "{workflow}"\njob = "{job}"\n'
        f'platforms = ["linux-amd64"]\nprofiles = ["cli"]\n'
    )


def split(gid, *wired):
    """A split gate; `wired` is (name, enforced, script, job[, milestone])."""
    text = f'[[gate]]\nid = "{gid}"\nmilestone = "M2"\ntitle = "t"\nplatforms = ["linux-amd64"]\nprofiles = ["cli"]\n'
    for name, enforced, script, job, *milestone in wired:
        text += f'\n[[gate.part]]\nname = "{name}"\n'
        if milestone:
            text += f'milestone = "{milestone[0]}"\n'
        text += (
            f'enforced = {str(enforced).lower()}\nscript = "{script}"\n'
            f'workflow = "acceptance.yml"\njob = "{job}"\n'
        )
    return text


S4 = ("direct", "tests/acceptance/g-s4.sh", "gates"), ("corpus", "tests/injection/run-corpus.sh", "injection")


def s4(direct=False, corpus=False):
    return split("G-S4", (S4[0][0], direct, *S4[0][1:]), (S4[1][0], corpus, *S4[1][1:]))


class GatesRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs/v0.2").mkdir(parents=True)
        (self.root / "docs/v0.2/04-roadmap.md").write_text(ROADMAP)
        (self.root / "tests/acceptance").mkdir(parents=True)
        (self.root / ".github/workflows").mkdir(parents=True)
        self.workflow = self.root / ".github/workflows/acceptance.yml"
        self.workflow.write_text("jobs: {}\n")
        self.registry = self.root / "tests/acceptance/gates.toml"

    def write(self, *gates):
        self.registry.write_text("schema = 1\n" + "".join(gates))

    def scripts(self, *rels):
        for rel in rels:
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#!/bin/sh\n")
            os.chmod(path, 0o755)

    def test_the_roadmap_table_lists_the_gates(self):
        self.assertEqual(roadmap_gates(ROADMAP), ["G-A1", "G-D2", "G-S4"])
        # A row the table pattern misses (bold, no space) is an error, not a
        # silently dropped gate.
        for row in ("| **G-B1** | bold | CI | M2 |", "|G-B1| tight | CI | M2 |"):
            with self.subTest(row=row):
                with self.assertRaisesRegex(ValueError, r"\['G-B1'\] outside"):
                    roadmap_gates(ROADMAP.replace("\n## 5.", f"{row}\n\n## 5."))

    def test_every_roadmap_gate_exactly_once(self):
        self.write(gate("G-A1"), gate("G-D2"), s4())
        check(self.root)
        self.write(gate("G-A1"), s4())
        with self.assertRaisesRegex(ValueError, "G-D2 must appear exactly once"):
            check(self.root)
        self.write(gate("G-A1"), gate("G-D2"), gate("G-D2"), s4())
        with self.assertRaisesRegex(ValueError, "exactly once"):
            check(self.root)
        self.write(gate("G-A1"), gate("G-D2"), s4(), gate("G-Z9"))
        with self.assertRaisesRegex(ValueError, "not in"):
            check(self.root)

    def test_an_enforced_gate_needs_its_script_and_workflow(self):
        self.write(gate("G-A1"), gate("G-D2", enforced=True), s4())
        with self.assertRaisesRegex(ValueError, "does not exist"):
            check(self.root)
        script = self.root / "tests/acceptance/g.sh"
        script.write_text("#!/bin/sh\n")
        with self.assertRaisesRegex(ValueError, "not executable"):
            check(self.root)
        os.chmod(script, 0o755)
        with self.assertRaisesRegex(ValueError, "job gates of acceptance.yml does not run"):
            check(self.root)
        self.workflow.write_text(ACCEPTANCE)
        check(self.root)

    def test_the_workflow_must_run_the_gate_in_its_job(self):
        self.scripts("tests/acceptance/g.sh", "tests/acceptance/g-s4.sh", "tests/injection/run-corpus.sh")
        self.write(gate("G-A1"), gate("G-D2", enforced=True), s4(direct=True, corpus=True))
        self.workflow.write_text(ACCEPTANCE)
        check(self.root)
        broken = {
            # The injection job is gone while the gates matrix remains.
            "job deleted": ACCEPTANCE.split("  injection:")[0],
            # run.sh moved to a job the matrix is not built for.
            "run.sh in another job": ACCEPTANCE.replace("  gates:\n", "  other:\n"),
            # The matrix is no longer filtered to this job.
            "matrix without --job": ACCEPTANCE.replace(" --job gates", ""),
            "matrix for another job": ACCEPTANCE.replace("--job gates", "--job gatesx"),
            "matrix not enforced-only": ACCEPTANCE.replace(" --enforced", ""),
            "matrix for another workflow": ACCEPTANCE.replace("--workflow acceptance.yml", "--workflow images.yml"),
            "the script only in a comment of another job": ACCEPTANCE.replace(
                "  injection:\n    steps:\n      - run: tests/injection/run-corpus.sh\n",
                "  injection:\n    steps:\n      - run: echo\n  lint:\n    # tests/injection/run-corpus.sh\n    steps: []\n",
            ),
            "the script only in a comment of its own job": ACCEPTANCE.replace(
                "      - run: tests/injection/run-corpus.sh\n",
                "      # tests/injection/run-corpus.sh comes back once it is stable\n      - run: echo\n",
            ),
            "the script only in a trailing comment": ACCEPTANCE.replace(
                "      - run: tests/injection/run-corpus.sh\n",
                "      - run: echo  # tests/injection/run-corpus.sh\n",
            ),
            "the script only in a comment of a run block": ACCEPTANCE.replace(
                "      - run: tests/injection/run-corpus.sh\n",
                "      - run: |\n          # tests/injection/run-corpus.sh\n          echo\n",
            ),
            "the matrix's list_gates.py only in a comment": ACCEPTANCE.replace(
                "        run: python3 tests/ci/list_gates.py",
                "        run: echo 'gates=[]' >> \"$GITHUB_OUTPUT\"  # python3 tests/ci/list_gates.py",
            ),
            "run.sh only in a comment": ACCEPTANCE.replace(
                "      - run: tests/acceptance/run.sh", "      - run: echo  # tests/acceptance/run.sh"),
            "the action's use only in a comment": ACCEPTANCE.replace(
                "      - run: tests/injection/run-corpus.sh\n",
                "      - run: echo\n      # uses: ./.github/actions/corpus\n",
            ),
        }
        action = self.root / ".github/actions/corpus/action.yml"
        action.parent.mkdir(parents=True)
        action.write_text("runs:\n  steps:\n    - run: tests/injection/run-corpus.sh\n")
        for name, text in broken.items():
            with self.subTest(name):
                self.assertNotEqual(text, ACCEPTANCE)
                self.workflow.write_text(text)
                with self.assertRaisesRegex(ValueError, "does not run"):
                    check(self.root)
        # A comment next to the real thing changes nothing.
        self.workflow.write_text(ACCEPTANCE.replace(
            "      - run: tests/injection/run-corpus.sh\n",
            "      # The corpus.\n      - run: tests/injection/run-corpus.sh  # G-S4/corpus\n"))
        check(self.root)

    def test_a_local_composite_action_counts_for_its_job(self):
        """#260: images.yml's container job runs the image checks through
        .github/actions/image-checks, shared with release.yml."""
        self.scripts("tests/acceptance/g.sh", "tests/acceptance/g-s4.sh", "tests/injection/run-corpus.sh")
        self.write(gate("G-A1"), gate("G-D2", enforced=True), s4())
        action = self.root / ".github/actions/checks/action.yml"
        action.parent.mkdir(parents=True)
        using = "jobs:\n  gates:\n    steps:\n      - uses: ./.github/actions/checks\n"
        self.workflow.write_text(using)
        runs = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: tests/acceptance/g.sh\n"
        action.write_text(runs)
        check(self.root)
        self.assertFalse(refers(using, "acceptance.yml", "gates", "tests/acceptance/g.sh"))
        broken = {
            "the action does not run it": (using, runs.replace("g.sh", "other.sh")),
            "only in a comment of the action": (using, runs.replace("run: tests/acceptance/g.sh", "run: echo\n# tests/acceptance/g.sh")),
            "only in a trailing comment of the action": (using, runs.replace("run: ", "run: echo  # ")),
            "another job uses the action": (using.replace("  gates:", "  other:"), runs),
            "no such action": (using.replace("actions/checks", "actions/gone"), runs),
        }
        for name, (workflow, text) in broken.items():
            with self.subTest(name):
                self.workflow.write_text(workflow)
                action.write_text(text)
                with self.assertRaisesRegex(ValueError, "does not run"):
                    check(self.root)

    def test_job_blocks(self):
        self.assertIn("run-corpus.sh", job_block(ACCEPTANCE, "injection"))
        self.assertNotIn("run-corpus.sh", job_block(ACCEPTANCE, "gates"))
        self.assertIsNone(job_block(ACCEPTANCE, "footprint"))
        self.assertIsNone(job_block("on: push\n", "gates"))
        self.assertFalse(refers(ACCEPTANCE, "acceptance.yml", "injection", "tests/injection/run-corpus"))
        self.assertFalse(refers(ACCEPTANCE.replace("run-corpus.sh", "run-corpus.sh.bak"), "acceptance.yml",
                                "injection", "tests/injection/run-corpus.sh"))
        self.assertTrue(refers(ACCEPTANCE, "acceptance.yml", "injection", "tests/injection/run-corpus.sh"))

    def test_split_gates_are_enforced_part_by_part(self):
        gates = parse("schema = 1\n" + s4(direct=True))
        [g4] = gates
        self.assertFalse(g4["enforced"])
        self.assertEqual([p["id"] for p in parts(gates)], ["G-S4/direct", "G-S4/corpus"])
        self.assertEqual([p["enforced"] for p in parts(gates)], [True, False])
        self.assertTrue(parse("schema = 1\n" + s4(direct=True, corpus=True))[0]["enforced"])
        # Each enforced part must be wired on its own.
        self.scripts("tests/acceptance/g-s4.sh")
        self.workflow.write_text(ACCEPTANCE.split("  injection:")[0])
        self.write(gate("G-A1"), gate("G-D2"), s4(direct=True))
        check(self.root)
        self.write(gate("G-A1"), gate("G-D2"), s4(direct=True, corpus=True))
        with self.assertRaisesRegex(ValueError, "G-S4/corpus: script"):
            check(self.root)

    def test_the_shape_is_strict(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            parse("schema = 2\n")
        with self.assertRaisesRegex(ValueError, "expected keys"):
            parse("schema = 1\n" + gate("G-A1") + "extra = 1\n")
        with self.assertRaisesRegex(ValueError, "boolean"):
            parse("schema = 1\n" + gate("G-A1").replace("enforced = false", 'enforced = "no"'))
        # A split gate has no wiring of its own and at least two parts.
        with self.assertRaisesRegex(ValueError, "expected keys"):
            parse("schema = 1\n" + s4().replace('profiles = ["cli"]\n', 'profiles = ["cli"]\nenforced = false\n', 1))
        with self.assertRaisesRegex(ValueError, "at least two"):
            parse("schema = 1\n" + split("G-S4", ("direct", False, "x.sh", "gates")))
        with self.assertRaisesRegex(ValueError, "unique"):
            parse("schema = 1\n" + split("G-S4", ("a", False, "x.sh", "gates"), ("a", False, "y.sh", "gates")))
        with self.assertRaisesRegex(ValueError, "lowercase"):
            parse("schema = 1\n" + split("G-S4", ("A b", False, "x.sh", "gates"), ("c", False, "y.sh", "gates")))
        with self.assertRaisesRegex(ValueError, "part keys"):
            parse("schema = 1\n" + s4() + "extra = 1\n")
        milestones = parse("schema = 1\n" + split("G-S4", ("a", False, "x", "j"), ("b", False, "y", "j", "M5")))
        self.assertEqual([p["milestone"] for p in parts(milestones)], ["M2", "M5"])

    def test_list_gates_filters(self):
        gates = parse(
            "schema = 1\n" + gate("G-A1", job="footprint") + gate("G-D2", enforced=True) + s4(direct=True)
        )
        self.assertEqual(select(gates, True, "acceptance.yml", "gates"), ["G-D2", "G-S4/direct"])
        self.assertEqual(select(gates, False, "acceptance.yml", None), ["G-A1", "G-D2", "G-S4/direct", "G-S4/corpus"])
        self.assertEqual(select(gates, False, None, "injection"), ["G-S4/corpus"])


class BaseComparisonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "docs/v0.2").mkdir(parents=True)
        (self.root / "docs/v0.2/04-roadmap.md").write_text(ROADMAP)
        (self.root / "tests/acceptance").mkdir(parents=True)
        (self.root / "tests/acceptance/gates.toml").write_text("schema = 1\n" + gate("G-A1") + gate("G-D2") + s4())

    def test_enforced_never_goes_back_to_false(self):
        base = "schema = 1\n" + gate("G-A1") + gate("G-D2", enforced=True) + s4()
        with self.assertRaisesRegex(ValueError, "G-D2: enforced went from true to false"):
            check(self.root, base)
        check(self.root, "schema = 1\n" + gate("G-A1") + gate("G-D2") + s4())
        with self.assertRaisesRegex(ValueError, "G-S4/corpus: enforced went from true to false"):
            check(self.root, "schema = 1\n" + gate("G-A1") + gate("G-D2") + s4(corpus=True))

    def test_an_enforced_gate_cannot_be_deleted_with_its_roadmap_row(self):
        (self.root / "docs/v0.2/04-roadmap.md").write_text(ROADMAP.replace("| G-D2 | canary | CI | M1 |\n", ""))
        (self.root / "tests/acceptance/gates.toml").write_text("schema = 1\n" + gate("G-A1") + s4())
        check(self.root, "schema = 1\n" + gate("G-A1") + gate("G-D2") + s4())
        with self.assertRaisesRegex(ValueError, "G-D2: enforced on the base branch but no longer"):
            check(self.root, "schema = 1\n" + gate("G-A1") + gate("G-D2", enforced=True) + s4())

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def commit(self, files):
        for rel, text in files.items():
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text(text)
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "c")

    def test_the_base_registry_is_read_or_refused_never_skipped(self):
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        with self.assertRaisesRegex(ValueError, "not available"):
            base_registry(self.repo, "HEAD")
        # Before the registry existed on the base: nothing to compare.
        self.commit({"README": "x"})
        self.assertIsNone(base_registry(self.repo, "HEAD"))
        self.commit({"tests/ci/gates.py": "", "tests/acceptance/gates.toml": "schema = 1\n"})
        self.assertEqual(base_registry(self.repo, "HEAD"), "schema = 1\n")
        # The machinery is there but the registry is not: moved, not new.
        self.git("rm", "-q", "tests/acceptance/gates.toml")
        self.commit({"tests/gates.toml": "schema = 1\n"})
        with self.assertRaisesRegex(ValueError, "moved"):
            base_registry(self.repo, "HEAD")
        with self.assertRaisesRegex(ValueError, "not available"):
            base_registry(self.repo, "origin/main")


if __name__ == "__main__":
    unittest.main()
