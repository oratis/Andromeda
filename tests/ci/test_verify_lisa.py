"""Tests for images/linux/scripts/verify-lisa.py (T11 §4.2.1, G-E1): the
LISA install is the lock's tree, the tarball is the locked one, and the
package is that tarball, file by file, less lisa-prune.txt."""
import base64
import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "images/linux/scripts/verify-lisa.py"
spec = importlib.util.spec_from_file_location("verify_lisa", SCRIPT)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

FILES = {
    "package.json": b'{"name": "@oratis/lisa", "version": "1.0.0"}',
    "dist/cli.js": b"console.log('lisa')\n",
    "packaging/mac/Reader.swift": b"// swift\n",
    "dist/music/a.mp3": b"\x00mp3",
}
PRUNE = "# comment\npackaging/\ndist/music/a.mp3\n"


def tarball(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo("package/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


class Fixture:
    """A runtime dir as npm ci leaves it, pruned, with its lock and tarball."""

    def __init__(self, files=FILES):
        self.dir = tempfile.TemporaryDirectory()
        base = Path(self.dir.name)
        self.root = base / "lisa"
        self.tgz = base / "lisa.tgz"
        self.tgz.write_bytes(tarball(files))
        digest = base64.b64encode(hashlib.sha512(self.tgz.read_bytes()).digest()).decode()
        self.lock = {"lockfileVersion": 3, "packages": {
            "": {"name": "runtime", "version": "1.0.0"},
            "node_modules/@oratis/lisa": {"version": "1.0.0", "integrity": "sha512-" + digest},
            "node_modules/dep": {"version": "2.0.0", "integrity": "sha512-x"},
            "node_modules/opt": {"version": "3.0.0", "optional": True},
        }}
        lisa = self.root / "node_modules/@oratis/lisa"
        for name, data in files.items():
            if name.startswith(("packaging/", "dist/music/")):
                continue
            (lisa / name).parent.mkdir(parents=True, exist_ok=True)
            (lisa / name).write_bytes(data)
        dep = self.root / "node_modules/dep"
        dep.mkdir(parents=True)
        (dep / "package.json").write_text('{"name": "dep", "version": "2.0.0"}')
        (self.root / "node_modules/.package-lock.json").write_text("{}")

    def problems(self, prune=PRUNE):
        entries = verify.prune_list(prune)
        return (verify.check_tree(self.root, self.lock) + verify.check_tarball(self.tgz, self.lock)
                + verify.check_pristine(self.root, self.tgz, entries))


class VerifyLisaTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.dir.cleanup)
        self.lisa = self.f.root / "node_modules/@oratis/lisa"

    def test_a_clean_install_passes(self):
        self.assertEqual(self.f.problems(), [])

    def test_a_changed_file_is_caught(self):
        (self.lisa / "dist/cli.js").write_bytes(b"console.log('patched')\n")
        self.assertIn("differs from the tarball: dist/cli.js", self.f.problems())

    def test_a_file_the_tarball_lacks_is_caught(self):
        (self.lisa / "dist/extra.js").write_text("x")
        self.assertIn("not in the tarball: dist/extra.js", self.f.problems())

    def test_a_missing_file_is_caught(self):
        (self.lisa / "dist/cli.js").unlink()
        self.assertIn("missing or not a file: dist/cli.js", self.f.problems())

    def test_a_pruned_path_left_in_place_is_caught(self):
        (self.lisa / "packaging/mac").mkdir(parents=True)
        (self.lisa / "packaging/mac/Reader.swift").write_bytes(FILES["packaging/mac/Reader.swift"])
        self.assertIn("pruned but present: packaging/mac/Reader.swift", self.f.problems())

    def test_a_stale_prune_line_is_caught(self):
        problems = self.f.problems(PRUNE + "dist/gone.mp3\n")
        self.assertIn("lisa-prune.txt: dist/gone.mp3 matches nothing in the tarball", problems)

    def test_a_prune_line_outside_the_package_is_refused(self):
        for line in ("../escape", "/etc/passwd", "a/../../b", "."):
            with self.assertRaises(ValueError, msg=line):
                verify.prune_list(line + "\n")

    def test_the_tree_is_exactly_the_locks(self):
        dep = self.f.root / "node_modules/dep/package.json"
        dep.write_text('{"name": "dep", "version": "2.0.1"}')
        self.assertIn("node_modules/dep: installed 2.0.1, the lock pins 2.0.0", self.f.problems())
        dep.unlink()
        self.assertIn("missing: node_modules/dep 2.0.0", self.f.problems())
        extra = self.f.root / "node_modules/@evil/pkg"
        extra.mkdir(parents=True)
        (extra / "package.json").write_text('{"name": "@evil/pkg", "version": "1.0.0"}')
        self.assertIn("not in the lock: node_modules/@evil/pkg 1.0.0", self.f.problems())

    def test_an_optional_package_is_not_expected(self):
        self.assertNotIn("missing: node_modules/opt 3.0.0", self.f.problems())

    def test_a_tarball_other_than_the_locked_one_is_caught(self):
        self.f.tgz.write_bytes(tarball(dict(FILES, **{"dist/cli.js": b"other\n"})))
        problems = self.f.problems()
        self.assertTrue(any(p.startswith(f"{self.f.tgz}: sha512-") for p in problems), problems)

    def test_main_reports_and_fails(self):
        prune = Path(self.f.dir.name) / "prune.txt"
        prune.write_text(PRUNE)
        lock = Path(self.f.dir.name) / "package-lock.json"
        lock.write_text(json.dumps(self.f.lock))
        argv = ["verify-lisa.py", str(self.f.root), str(lock), str(self.f.tgz), str(prune)]
        self.assertEqual(verify.main(argv), 0)
        (self.lisa / "dist/cli.js").write_bytes(b"patched")
        self.assertEqual(verify.main(argv), 1)


if __name__ == "__main__":
    unittest.main()
