"""images/linux/scripts/update_pins.py (T12-7): rewriting, choosing and verifying
pins without touching the network."""

import datetime
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "update_pins", ROOT / "images/linux/scripts/update_pins.py"
)
pins = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pins)

LOCK = """schema = 1

[lisa]
repo = "https://github.com/oratis/LISA.git"
tag = "v0.34.0"

[node]
version = "24.23.0"
sha256_amd64 = "{a}"
sha256_arm64 = "{b}"
""".format(a="a" * 64, b="b" * 64)

CONTAINERFILE = """FROM docker.io/library/debian:trixie-slim@sha256:{old} AS debian-base
ARG DEBIAN_SNAPSHOT=20261201T000000Z
FROM debian-base AS node
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-trixie@sha256:{old} AS rust
""".format(old="1" * 64)

SUMS = "\n".join(
    [
        "c" * 64 + "  node-v24.24.1-linux-x64.tar.xz",
        "d" * 64 + "  node-v24.24.1-linux-arm64.tar.xz",
        "e" * 64 + "  node-v24.24.1-darwin-arm64.tar.gz",
    ]
)


class NodeTests(unittest.TestCase):
    def test_the_newest_release_of_the_pinned_major(self):
        index = [{"version": v} for v in ["v25.1.0", "v24.9.0", "v24.24.1", "v24.24.0", "v23.99.0", "junk"]]
        self.assertEqual(pins.latest_node(index, 24), "24.24.1")
        with self.assertRaises(pins.PinError):
            pins.latest_node(index, 22)

    def test_checksums_for_both_architectures(self):
        self.assertEqual(pins.node_checksums(SUMS, "24.24.1"), {"amd64": "c" * 64, "arm64": "d" * 64})
        with self.assertRaisesRegex(pins.PinError, "linux-arm64"):
            pins.node_checksums(SUMS.replace("linux-arm64", "linux-armv7l"), "24.24.1")

    def test_only_the_node_table_changes(self):
        new = pins.rewrite_node(LOCK, "24.24.1", {"amd64": "c" * 64, "arm64": "d" * 64})
        self.assertEqual(
            new,
            LOCK.replace("24.23.0", "24.24.1").replace("a" * 64, "c" * 64).replace("b" * 64, "d" * 64),
        )
        with self.assertRaises(pins.PinError):
            pins.rewrite_node(LOCK.replace("[node]", "[nodes]"), "1.2.3", {"amd64": "c" * 64, "arm64": "d" * 64})

    def test_refresh_uses_only_the_verified_text(self):
        def get(url):
            if url.endswith("index.json"):
                return json.dumps([{"version": "v24.24.1"}]).encode()
            self.assertTrue(url.endswith("/v24.24.1/SHASUMS256.txt.asc"), url)
            return b"signed bytes"

        def verify(asc, fingerprints):
            self.assertEqual((asc, fingerprints), (b"signed bytes", ["F" * 40]))
            return SUMS

        new, note = pins.refresh_node(LOCK, ["F" * 40], get=get, verify=verify)
        self.assertIn('version = "24.24.1"', new)
        self.assertEqual(note, "Node 24.23.0 → 24.24.1 (verified SHASUMS256.txt.asc)")

        def refuse(asc, fingerprints):
            raise pins.PinError("SHASUMS256.txt.asc is not signed by a pinned Node release key")

        with self.assertRaises(pins.PinError):
            pins.refresh_node(LOCK, ["F" * 40], get=get, verify=refuse)

    def test_the_pinned_key_list(self):
        listed = pins.pinned_fingerprints(pins.KEYS.read_text())
        self.assertGreaterEqual(len(listed), 1)
        self.assertEqual(len(set(listed)), len(listed))
        with self.assertRaises(pins.PinError):
            pins.pinned_fingerprints("ABCDEF  # too short\n")
        with self.assertRaises(pins.PinError):
            pins.pinned_fingerprints("# nothing\n")


@unittest.skipUnless(shutil.which("gpg"), "needs gpg")
class SignatureTests(unittest.TestCase):
    """A real gpg round trip with throwaway keys."""

    def setUp(self):
        # Short paths: gpg-agent's socket must fit in sockaddr_un.
        self.homes = []
        self.pinned, self.pinned_pub = self.make_key("pinned")
        self.other, self.other_pub = self.make_key("other")

    def tearDown(self):
        for home in self.homes:
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True, check=False)
            shutil.rmtree(home, ignore_errors=True)

    def make_key(self, name):
        home = tempfile.mkdtemp(prefix="up-", dir="/tmp")
        self.homes.append(home)
        base = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(base + ["--quick-gen-key", f"{name} <{name}@example.invalid>", "ed25519", "sign", "never"],
                       capture_output=True, check=True)
        listing = subprocess.run(base + ["--list-keys", "--with-colons"], capture_output=True, check=True, text=True)
        fingerprint = next(line.split(":")[9] for line in listing.stdout.splitlines() if line.startswith("fpr:"))
        public = subprocess.run(base + ["--export", fingerprint], capture_output=True, check=True).stdout
        return (home, fingerprint), public

    def sign(self, key, text):
        home, _ = key
        return subprocess.run(
            ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--clearsign"],
            input=text.encode(), capture_output=True, check=True,
        ).stdout

    def importer(self, *public_keys):
        def import_keys(home, fingerprints):
            for key in public_keys:
                pins.gpg(home, "--import", data=key)
        return import_keys

    def test_a_pinned_signer_passes_and_its_text_is_returned(self):
        asc = self.sign(self.pinned, SUMS)
        text = pins.verify_clearsigned(asc, [self.pinned[1]], import_keys=self.importer(self.pinned_pub))
        self.assertEqual(text.strip(), SUMS.strip())

    def test_a_valid_signature_by_an_unpinned_key_fails(self):
        asc = self.sign(self.other, SUMS)
        with self.assertRaisesRegex(pins.PinError, "not signed by a pinned"):
            pins.verify_clearsigned(
                asc, [self.pinned[1]], import_keys=self.importer(self.pinned_pub, self.other_pub)
            )

    def test_a_tampered_file_fails(self):
        asc = self.sign(self.pinned, SUMS).replace(b"c" * 64, b"f" * 64)
        with self.assertRaisesRegex(pins.PinError, "does not verify"):
            pins.verify_clearsigned(asc, [self.pinned[1]], import_keys=self.importer(self.pinned_pub))

    def test_a_signer_whose_key_is_missing_fails(self):
        asc = self.sign(self.pinned, SUMS)
        with self.assertRaises(pins.PinError):
            pins.verify_clearsigned(asc, [self.pinned[1]], import_keys=self.importer())


class ContainerfileTests(unittest.TestCase):
    def test_the_snapshot_moves_forward_only_after_a_check(self):
        seen = []
        new, note = pins.refresh_snapshot(CONTAINERFILE, datetime.date(2026, 12, 7), get=seen.append)
        self.assertIn("ARG DEBIAN_SNAPSHOT=20261207T000000Z", new)
        self.assertEqual(note, "Debian snapshot 20261201T000000Z → 20261207T000000Z")
        self.assertEqual(seen, [f"{pins.SNAPSHOT}/20261207T000000Z/dists/trixie/InRelease"])
        same, none = pins.refresh_snapshot(CONTAINERFILE, datetime.date(2026, 11, 30), get=seen.append)
        self.assertEqual((same, none), (CONTAINERFILE, None))
        with self.assertRaises(pins.PinError):
            pins.refresh_snapshot(CONTAINERFILE + "ARG DEBIAN_SNAPSHOT=20261202T000000Z\n", datetime.date(2026, 12, 7))

    def test_digests_are_replaced_and_stage_aliases_left_alone(self):
        asked = []

        def resolve(repository, tag):
            asked.append((repository, tag))
            return "2" * 64 if repository == "library/debian" else "1" * 64

        new, notes = pins.refresh_digests(CONTAINERFILE, resolve=resolve)
        self.assertEqual(asked, [("library/debian", "trixie-slim"), ("library/rust", "1.100.1-trixie")])
        self.assertIn(f"debian:trixie-slim@sha256:{'2' * 64} AS debian-base", new)
        self.assertIn(f"--platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-trixie@sha256:{'1' * 64}", new)
        self.assertIn("FROM debian-base AS node", new)
        self.assertEqual(notes, [f"docker.io/library/debian:trixie-slim {'1' * 12} → {'2' * 12}"])


class MainTests(unittest.TestCase):
    def test_a_failure_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock, cf, keys, summary = (Path(tmp) / n for n in ("lock.toml", "Containerfile", "keys.txt", "s.md"))
            lock.write_text(LOCK)
            cf.write_text(CONTAINERFILE)
            keys.write_text("# none\n")
            status = pins.main(["--node", "--summary", str(summary)], lock=lock, containerfile=cf, keys=keys)
            self.assertEqual(status, 1)
            self.assertEqual((lock.read_text(), cf.read_text()), (LOCK, CONTAINERFILE))
            self.assertFalse(summary.exists())

    def test_dry_run_reports_without_writing(self):
        original = pins.refresh_snapshot
        pins.refresh_snapshot = lambda text, today: (text.replace("20261201", "20261207"), "Debian snapshot moved")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                lock, cf, summary = Path(tmp) / "lock.toml", Path(tmp) / "Containerfile", Path(tmp) / "s.md"
                lock.write_text(LOCK)
                cf.write_text(CONTAINERFILE)
                self.assertEqual(pins.main(["--snapshot", "--dry-run", "--summary", str(summary)],
                                           lock=lock, containerfile=cf), 0)
                self.assertEqual(cf.read_text(), CONTAINERFILE)
                self.assertEqual(summary.read_text(), "- Debian snapshot moved\n")
                self.assertEqual(pins.main(["--snapshot"], lock=lock, containerfile=cf), 0)
                self.assertIn("20261207", cf.read_text())
        finally:
            pins.refresh_snapshot = original


if __name__ == "__main__":
    unittest.main()
