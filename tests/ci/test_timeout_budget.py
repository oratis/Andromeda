import tempfile
import unittest
from pathlib import Path

from check_timeout_budget import check


class TimeoutTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / "tests/ci").mkdir(parents=True)
        self.workflow = self.root / ".github/workflows/ci.yml"
        self.workflow.write_text("jobs:\n  rust:\n    timeout-minutes: 10\n")
        self.limit = self.root / "limit.sh"
        self.limit.write_text("readonly BUILD_SECONDS=480\n")
        (self.root / "tests/ci/timeout-chains.toml").write_text(
            'schema = 1\nmax_headroom_minutes = 3\n[[chain]]\nname = "fixture"\n'
            'outer = { workflow = ".github/workflows/ci.yml", job = "rust" }\n'
            'stages = [{ name = "build", parse = { file = "limit.sh", var = "BUILD_SECONDS" } }]\n'
        )

    def test_real_bound(self):
        check(self.root)

    def test_missing_timeout_and_nested_step_timeout(self):
        self.workflow.write_text("jobs:\n  rust:\n    steps:\n      - run: true\n        timeout-minutes: 10\n")
        with self.assertRaisesRegex(ValueError, "missing timeout"):
            check(self.root)

    def test_a_job_calling_a_reusable_workflow(self):
        # It has no timeout (GitHub refuses one); one that has one is an
        # error, and the job is left out of the result.
        self.workflow.write_text("jobs:\n  rust:\n    timeout-minutes: 10\n"
                                 "  acceptance:\n    uses: ./.github/workflows/acceptance.yml\n")
        check(self.root)
        self.workflow.write_text("jobs:\n  rust:\n    timeout-minutes: 10\n"
                                 "  acceptance:\n    uses: ./.github/workflows/acceptance.yml\n    timeout-minutes: 5\n")
        with self.assertRaisesRegex(ValueError, "cannot have timeout-minutes"):
            check(self.root)

    def test_cap(self):
        self.workflow.write_text("jobs:\n  rust:\n    timeout-minutes: 91\n")
        with self.assertRaisesRegex(ValueError, "range"):
            check(self.root)

    def test_insufficient_and_excessive_headroom(self):
        for seconds in [600, 660, 180]:
            with self.subTest(seconds=seconds):
                self.limit.write_text(f"readonly BUILD_SECONDS={seconds}\n")
                with self.assertRaisesRegex(ValueError, "minutes available"):
                    check(self.root)

    def test_unparseable_bound(self):
        self.limit.write_text('readonly BUILD_SECONDS="$LIMIT"\n')
        with self.assertRaisesRegex(ValueError, "exactly one"):
            check(self.root)
