"""T12-14: the GPL sources of the images' Debian packages (T12 §4.13).

sources.py runs against a fake snapshot.debian.org that serves the two API
calls it uses, `/mr/package/<source>/<version>/srcfiles?fileinfo=1` and
`/file/<sha1>`, and a fake archive mirror (`/debian/pool/…`) that still has
hello but no longer has attr. The claims tested: every source package of
every installed package is fetched at its exact source version (binNMUs and
epochs included); the .dsc decides the file names; every byte, from the
mirror or the snapshot, is checked against the snapshot's SHA-1 and the
.dsc's SHA-256 and size, so a wrong file fails the run instead of being
shipped; the same inputs give the same tar; and the npm listing fails on
GPL-only packages with prebuilt native addons.
"""

import hashlib
import http.server
import importlib.util
import json
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "images/linux/scripts"
REVISION = "a" * 40
DIGEST_AMD64 = "sha256:" + "1" * 64
DIGEST_ARM64 = "sha256:" + "2" * 64


def script_module(name, file):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sources = script_module("sources", "sources.py")


def sha1(data):
    return hashlib.sha1(data).hexdigest()


def dsc(source, version, files):
    lines = ["-----BEGIN PGP SIGNED MESSAGE-----", "Hash: SHA512", "", "Format: 3.0 (quilt)",
             f"Source: {source}", f"Version: {version}", "Checksums-Sha1:"]
    lines += [f" {sha1(data)} {len(data)} {name}" for name, data in files]
    lines += ["Checksums-Sha256:"]
    lines += [f" {hashlib.sha256(data).hexdigest()} {len(data)} {name}" for name, data in files]
    lines += ["Files:"] + [f" {hashlib.md5(data).hexdigest()} {len(data)} {name}" for name, data in files]
    lines += ["", "-----BEGIN PGP SIGNATURE-----", "", "AAAA", "-----END PGP SIGNATURE-----"]
    return ("\n".join(lines) + "\n").encode()


class Snapshot:
    """A fake snapshot.debian.org: packages[(source, version)] = {name: bytes}."""

    def __init__(self):
        self.packages = {}
        self.aliases = {}        # sha1 -> extra names (a later version reusing a tarball)
        self.overrides = {}      # path -> list of (status, body), served in turn
        self.on_mirror = set()   # sources whose files the archive mirror still has
        self.pool = {}           # source -> pool path the listing gives (default /pool/main/<x>/<source>)
        self.requests = []
        self.lock = threading.Lock()

    def add(self, source, version, files):
        upstream = {name: data for name, data in files.items()}
        dsc_name = f"{source}_{version.split(':', 1)[-1]}.dsc"
        upstream[dsc_name] = dsc(source, version, sorted(files.items()))
        self.packages[(source, version)] = upstream
        return upstream

    def blobs(self):
        return {sha1(data): data for files in self.packages.values() for data in files.values()}

    def listing(self, source, version):
        files = self.packages[(source, version)]
        fileinfo = {}
        for name, data in files.items():
            entries = fileinfo.setdefault(sha1(data), [])
            for archive in ("debian-debug", "debian"):
                entries.append({"archive_name": archive, "name": name, "path": self.pool_path(source),
                                "size": len(data), "first_seen": "20260101T000000Z"})
            for alias in self.aliases.get(sha1(data), []):
                entries.append({"archive_name": "debian", "name": alias, "path": "/pool", "size": len(data)})
        return {"_comment": "foo", "package": source, "version": version,
                "result": [{"hash": h} for h in fileinfo], "fileinfo": fileinfo}

    def pool_path(self, source):
        return self.pool.get(source, f"/pool/main/{source[0]}/{source}")

    def serve(self, path):
        with self.lock:
            self.requests.append(path)
            if self.overrides.get(path):
                return self.overrides[path].pop(0)
        parts = urllib.parse.urlsplit(path)
        segments = [urllib.parse.unquote(s) for s in parts.path.split("/")]
        if segments[1:3] == ["mr", "package"] and segments[5:] == ["srcfiles"] and parts.query == "fileinfo=1":
            key = (segments[3], segments[4])
            if key in self.packages:
                return 200, json.dumps(self.listing(*key)).encode()
        if segments[1:2] == ["file"] and segments[2] in self.blobs():
            return 200, self.blobs()[segments[2]]
        for (source, _), files in self.packages.items():
            if source in self.on_mirror and parts.path.startswith(f"/debian{self.pool_path(source)}/"):
                name = segments[-1]
                if name in files:
                    return 200, files[name]
        return 404, b"not found"


class SnapshotServer:
    def __init__(self, snapshot):
        snap = snapshot

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, body = snap.serve(self.path)
                # A body cut short: the length promised, part of it sent.
                short = status == "short"
                status = 200 if short else status
                self.send_response(status)
                self.send_header("Content-Length", str(len(body) + (100 if short else 0)))
                self.end_headers()
                self.wfile.write(body)
                if short:
                    self.close_connection = True

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def status(*packages):
    """dpkg status text; each package is (name, version, source field or None, state)."""
    paragraphs = []
    for name, version, source, state in packages:
        lines = [f"Package: {name}", f"Status: {state}", "Priority: optional", "Architecture: arm64"]
        if source:
            lines.append(f"Source: {source}")
        lines += [f"Version: {version}", "Description: a package", " continued: not a field"]
        paragraphs.append("\n".join(lines))
    return "\n\n".join(paragraphs) + "\n"


INSTALLED = "install ok installed"
AMD64 = status(("hello", "2.10-3", None, INSTALLED),
               ("libhello1", "2.10-3+b1", "hello (2.10-3)", INSTALLED),
               ("libattr1", "1:2.5.2-3", "attr", INSTALLED),
               ("gone", "1.0-1", None, "deinstall ok config-files"),
               ("never", "1.0-1", None, "purge ok not-installed"))
ARM64 = status(("hello", "2.10-3", None, INSTALLED))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.snapshot = Snapshot()
        self.hello = self.snapshot.add("hello", "2.10-3", {
            "hello_2.10.orig.tar.gz": b"upstream hello " * 100,
            "hello_2.10-3.debian.tar.xz": b"debian dir of hello"})
        self.attr = self.snapshot.add("attr", "1:2.5.2-3", {
            "attr_2.5.2.orig.tar.xz": b"upstream attr",
            "attr_2.5.2.orig.tar.xz.asc": b"signature",
            "attr_2.5.2-3.debian.tar.xz": b"debian dir of attr"})
        self.snapshot.on_mirror.add("hello")
        self.server = SnapshotServer(self.snapshot)
        self.addCleanup(self.server.close)
        self.site = sources.Site(self.server.base, {"debian": self.server.base + "/debian",
                                                     "debian-security": self.server.base + "/debian-security"}, 0)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def collect(self, out="out", statuses=None, images=None, revision=REVISION):
        out = self.tmp / out
        out.mkdir(exist_ok=True)
        manifest = sources.collect(statuses or {"cli/amd64": AMD64, "cli/arm64": ARM64},
                                   images or {"cli/amd64": DIGEST_AMD64, "cli/arm64": DIGEST_ARM64},
                                   revision, out, self.site, jobs=3)
        return out, manifest


class StatusTests(unittest.TestCase):
    def test_source_packages_at_their_source_versions(self):
        found = sources.sources_of(AMD64)
        self.assertEqual(found, {("hello", "2.10-3"): ["hello", "libhello1"],
                                 ("attr", "1:2.5.2-3"): ["libattr1"]})

    def test_malformed_status_is_refused(self):
        with self.assertRaisesRegex(sources.SourcesError, "Source"):
            sources.sources_of(status(("xx", "1", "Bad Name (1)", INSTALLED)))
        with self.assertRaisesRegex(sources.SourcesError, "without Package or Version"):
            sources.sources_of("Package: xx\nStatus: install ok installed\n")
        # Names and versions are Debian's before they become paths.
        for package, version, source in [("x", "1", None), ("Up", "1", None), ("a/b", "1", None),
                                         ("xx", "../1", None), ("xx", "1/2", None), ("xx", "a1", None),
                                         ("xx", "1", "src (1/../2)"), ("xx", "1", "src (x)")]:
            with self.subTest(package=package, version=version, source=source):
                with self.assertRaises(sources.SourcesError):
                    sources.sources_of(status((package, version, source, INSTALLED)))
        with self.assertRaisesRegex(sources.SourcesError, "three words"):
            sources.sources_of("Package: xx\nStatus: installed\nVersion: 1\n")

    def test_a_package_dpkg_did_not_finish_with_is_refused(self):
        """#267 review: its files are in the image, so its source is owed."""
        for state in ["install reinstreq half-installed", "install ok unpacked", "install ok half-configured",
                      "install ok triggers-awaited", "install ok triggers-pending"]:
            with self.subTest(state=state), self.assertRaisesRegex(sources.SourcesError, "did not finish"):
                sources.sources_of(status(("hello", "2.10-3", None, state)))

    def test_dsc_checksums(self):
        text = dsc("hello", "2.10-3", [("a.tar.gz", b"a")]).decode()
        self.assertEqual(sources.dsc_files(text), [("a.tar.gz", hashlib.sha256(b"a").hexdigest(), 1)])
        with self.assertRaises(sources.SourcesError):
            sources.dsc_files("Checksums-Sha256:\n notahash 1 a\n")


class CollectTests(Fixture):
    def test_every_file_of_every_source_package_and_the_manifest(self):
        out, manifest = self.collect()
        self.assertEqual(sorted(p.relative_to(out / "files").as_posix() for p in (out / "files").rglob("*") if p.is_file()),
                         sorted([f"hello_2.10-3/{n}" for n in self.hello] + [f"attr_2.5.2-3/{n}" for n in self.attr]))
        for name, data in self.hello.items():
            self.assertEqual((out / "files/hello_2.10-3" / name).read_bytes(), data)
        self.assertEqual(manifest["revision"], REVISION)
        self.assertEqual(manifest["images"], {"cli/amd64": DIGEST_AMD64, "cli/arm64": DIGEST_ARM64})
        by_name = {p["name"]: p for p in manifest["sources"]}
        self.assertEqual(by_name["hello"]["images"], ["cli/amd64", "cli/arm64"])
        self.assertEqual(by_name["attr"]["images"], ["cli/amd64"])
        self.assertEqual(by_name["attr"]["version"], "1:2.5.2-3")
        self.assertEqual(by_name["attr"]["dsc_sha256"],
                         hashlib.sha256(self.attr["attr_2.5.2-3.dsc"]).hexdigest())
        self.assertEqual({f["name"]: f["sha256"] for f in by_name["hello"]["files"]},
                         {n: hashlib.sha256(d).hexdigest() for n, d in self.hello.items()})
        self.assertEqual(json.loads((out / "manifest.json").read_text()), manifest)
        self.assertFalse([r for r in self.snapshot.requests if "gone" in r or "never" in r])

    def test_the_dsc_decides_the_file_names(self):
        # snapshot.debian.org lists a reused tarball under each version's name.
        orig = sha1(self.hello["hello_2.10.orig.tar.gz"])
        self.snapshot.aliases[orig] = ["hello_2.12+really2.10.orig.tar.gz", "aaa_first.orig.tar.gz"]
        out, _ = self.collect()
        self.assertTrue((out / "files/hello_2.10-3/hello_2.10.orig.tar.gz").is_file())
        self.assertEqual(list((out / "files/hello_2.10-3").glob("*really*")), [])

    def test_mirror_first_then_the_snapshot(self):
        self.collect()
        requests = self.snapshot.requests
        for name in self.hello:
            self.assertIn(f"/debian/pool/main/h/hello/{name}", requests)
            self.assertNotIn(f"/file/{sha1(self.hello[name])}", requests)
        for name in self.attr:
            self.assertIn(f"/file/{sha1(self.attr[name])}", requests)
        # A mirror that keeps failing passes to the snapshot after two tries.
        self.setUp()
        mirror = "/debian/pool/main/h/hello/hello_2.10.orig.tar.gz"
        self.snapshot.overrides[mirror] = [(503, b"busy")] * 5
        self.collect()
        self.assertEqual(self.snapshot.requests.count(mirror), 2)
        self.assertIn(f"/file/{sha1(self.hello['hello_2.10.orig.tar.gz'])}", self.snapshot.requests)

    def test_a_pool_path_that_is_not_a_pool_path_is_not_followed(self):
        self.snapshot.pool["hello"] = "/pool/../../elsewhere"
        self.collect()
        self.assertFalse([r for r in self.snapshot.requests if "elsewhere" in r])

    def test_a_download_that_does_not_match_its_sha1_fails(self):
        for path, written in [("/debian/pool/main/h/hello/hello_2.10.orig.tar.gz", "hello_2.10-3/hello_2.10.orig.tar.gz"),
                              (f"/file/{sha1(self.attr['attr_2.5.2.orig.tar.xz'])}", "attr_2.5.2-3/attr_2.5.2.orig.tar.xz")]:
            with self.subTest(path=path):
                self.setUp()
                self.snapshot.overrides[path] = [(200, b"tampered")]
                with self.assertRaisesRegex(sources.SourcesError, "does not match SHA-1"):
                    self.collect()
                self.assertFalse((self.tmp / "out/files" / written).exists())
                # Bad bytes from the mirror are not retried from the snapshot.
                self.assertNotIn(f"/file/{sha1(self.hello['hello_2.10.orig.tar.gz'])}", self.snapshot.requests)

    def test_a_dsc_that_does_not_match_its_sha1_fails(self):
        # Only the snapshot's SHA-1 vouches for the .dsc, which vouches for the rest.
        for path, name, original in [
                ("/debian/pool/main/h/hello/hello_2.10-3.dsc", "hello_2.10-3.dsc", self.hello["hello_2.10-3.dsc"]),
                (f"/file/{sha1(self.attr['attr_2.5.2-3.dsc'])}", "attr_2.5.2-3.dsc", self.attr["attr_2.5.2-3.dsc"])]:
            with self.subTest(name=name):
                self.setUp()
                self.snapshot.overrides[path] = [(200, original + b"Homepage: https://example.org\n")]
                with self.assertRaisesRegex(sources.SourcesError, f"{name} from .* does not match SHA-1"):
                    self.collect()

    def test_a_file_that_does_not_match_the_dsc_fails(self):
        # The snapshot's SHA-1 matches; the .dsc says the file is something else.
        name = "hello_2.10-3.dsc"
        files = sorted((n, d) for n, d in self.hello.items() if n != name)
        bad = dsc("hello", "2.10-3", [(n, d + b"x" if n.endswith("debian.tar.xz") else d) for n, d in files])
        bad = bad.replace(f" {len(self.hello['hello_2.10-3.debian.tar.xz']) + 1} ".encode(),
                          f" {len(self.hello['hello_2.10-3.debian.tar.xz'])} ".encode())
        del self.snapshot.packages[("hello", "2.10-3")][name]
        self.snapshot.packages[("hello", "2.10-3")][name] = bad
        with self.assertRaisesRegex(sources.SourcesError, "SHA-256"):
            self.collect()

    def test_missing_ambiguous_or_unsafe_files_fail(self):
        cases = {
            "no dsc": lambda files: files.pop("hello_2.10-3.dsc"),
            "dsc lists a file the snapshot lacks": lambda files: files.pop("hello_2.10-3.debian.tar.xz"),
            # Listed by the snapshot and the .dsc alike: only the name check stops it.
            "unsafe name": lambda files: files.update({
                "../escape": b"x",
                "hello_2.10-3.dsc": dsc("hello", "2.10-3", [("../escape", b"x")])}),
            "empty dsc": lambda files: files.__setitem__("hello_2.10-3.dsc", b"Format: 3.0\n"),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                self.setUp()
                change(self.snapshot.packages[("hello", "2.10-3")])
                with self.assertRaises(sources.SourcesError):
                    self.collect()
                self.assertFalse((self.tmp / "escape").exists())
                self.assertFalse((self.tmp / "out/files/escape").exists())

    def test_not_found_fails_at_once_and_server_errors_are_retried(self):
        listing = "/mr/package/hello/2.10-3/srcfiles?fileinfo=1"
        self.snapshot.overrides[listing] = [(503, b"busy"), (500, b"oops")]
        self.collect()
        self.assertEqual(self.snapshot.requests.count(listing), 3)
        self.setUp()
        with self.assertRaisesRegex(sources.SourcesError, "not found"):
            self.collect(statuses={"cli/amd64": status(("nosuch", "1.0-1", None, INSTALLED))},
                         images={"cli/amd64": DIGEST_AMD64})
        self.assertEqual(len(self.snapshot.requests), 1)
        self.setUp()
        self.snapshot.overrides[listing] = [(503, b"busy")] * sources.ATTEMPTS
        with self.assertRaisesRegex(sources.SourcesError, "503"):
            self.collect()

    def test_a_body_cut_short_is_retried(self):
        """#267 review: IncompleteRead (and TLS read errors) are retried."""
        path = f"/file/{sha1(self.attr['attr_2.5.2.orig.tar.xz'])}"
        self.snapshot.overrides[path] = [("short", b"partial")]
        self.collect()
        self.assertEqual(self.snapshot.requests.count(path), 2)

    def test_files_already_there_are_checked_like_downloads(self):
        out = self.tmp / "out"
        cached = out / "files/attr_2.5.2-3"
        cached.mkdir(parents=True)
        (cached / "attr_2.5.2.orig.tar.xz").write_bytes(self.attr["attr_2.5.2.orig.tar.xz"])
        (cached / "attr_2.5.2-3.debian.tar.xz").write_bytes(b"stale or tampered")
        self.collect()
        self.assertNotIn(f"/file/{sha1(self.attr['attr_2.5.2.orig.tar.xz'])}", self.snapshot.requests)
        self.assertIn(f"/file/{sha1(self.attr['attr_2.5.2-3.debian.tar.xz'])}", self.snapshot.requests)
        self.assertEqual((cached / "attr_2.5.2-3.debian.tar.xz").read_bytes(), self.attr["attr_2.5.2-3.debian.tar.xz"])

    def test_the_tar_is_the_same_bytes_for_the_same_inputs(self):
        first, manifest = self.collect("one")
        second, other = self.collect("two", images={"cli/amd64": DIGEST_ARM64, "cli/arm64": DIGEST_AMD64},
                                     revision="b" * 40)
        self.assertNotEqual(other["images"], manifest["images"])
        self.assertNotEqual(other["revision"], manifest["revision"])
        # Another commit's images, the same source packages: the same bytes,
        # so the registry keeps one blob (#267 review: neither the manifest nor
        # the commit's time is in it).
        a, b = sources.write_tar(first, manifest), sources.write_tar(second, other)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        with tarfile.open(a) as tar:
            members = tar.getmembers()
        names = [m.name for m in members]
        self.assertNotIn("manifest.json", names)
        self.assertEqual(names, sorted(names))
        listed = {f"files/{p['name']}_{p['version'].split(':')[-1]}/{f['name']}"
                  for p in manifest["sources"] for f in p["files"]}
        self.assertEqual({n for n in names if n.count("/") == 2}, listed)
        for member in members:
            with self.subTest(member=member.name):
                self.assertEqual((member.uid, member.gid, member.uname, member.gname), (0, 0, "", ""))
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.mode, 0o755 if member.isdir() else 0o644)
                self.assertTrue(member.isdir() or member.isfile())


    def test_only_what_the_manifest_lists_goes_into_the_tar(self):
        """#267 review: a restored cache holds other packages' files."""
        out, manifest = self.collect()
        stale = out / "files/oldpkg_1.0-1"
        stale.mkdir(parents=True)
        (stale / "oldpkg_1.0-1.dsc").write_text("old")
        (out / "files/hello_2.10-3/extra.orig.tar.gz").write_text("not listed")
        with tarfile.open(sources.write_tar(out, manifest)) as tar:
            names = tar.getnames()
        self.assertFalse([n for n in names if "oldpkg" in n or "extra" in n], names)
        self.assertIn("files/hello_2.10-3/hello_2.10-3.dsc", names)

    def test_a_restored_cache_keeps_only_this_runs_packages(self):
        """#267 review: a cache restored by prefix, saved back with its old
        packages, would only grow."""
        out = self.tmp / "out"
        stale = out / "files/oldpkg_1.0-1"
        (stale / "debian").mkdir(parents=True)
        (stale / "debian/rules").write_text("old")
        (stale / "oldpkg_1.0-1.dsc").write_text("old")
        (out / "files/hello_2.10-3").mkdir(parents=True)
        (out / "files/hello_2.10-3/extra.orig.tar.gz").write_text("not listed")
        outside = self.tmp / "outside"
        (outside / "keep").mkdir(parents=True)
        (outside / "keep/file").write_text("not ours")
        (out / "files/link").symlink_to(outside / "keep")
        (out / "files/hello_2.10-3/link.dsc").symlink_to(outside / "keep/file")
        out, manifest = self.collect()
        on_disk = {p.relative_to(out) for p in (out / "files").rglob("*")}
        self.assertEqual(on_disk, sources.listed(manifest) - {Path("files")})
        # Links went, not what they pointed at.
        self.assertEqual((outside / "keep/file").read_text(), "not ours")


class CommandLineTests(Fixture):
    def run_script(self, *args):
        return subprocess.run([sys.executable, "-I", str(SCRIPTS / "sources.py"), *args],
                              capture_output=True, text=True, timeout=120)

    def test_collect_and_annotations(self):
        (self.tmp / "amd64").write_text(AMD64)
        (self.tmp / "arm64").write_text(ARM64)
        common = ["--status", f"cli/amd64={self.tmp / 'amd64'}", "--status", f"cli/arm64={self.tmp / 'arm64'}",
                  "--base", self.server.base, "--retry-delay", "0",
                  "--mirror", f"debian={self.server.base}/debian"]
        images = ["--image", f"cli/amd64={DIGEST_AMD64}", "--image", f"cli/arm64={DIGEST_ARM64}"]
        result = self.run_script("collect", *common, *images, "--revision", REVISION, "--out", str(self.tmp / "o"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2 source packages for 2 images", result.stdout)
        self.assertTrue((self.tmp / "o/sources.tar").is_file())
        # Another commit, later: the same tar (#267 review).
        result = self.run_script("collect", *common, *images, "--revision", "c" * 40, "--out", str(self.tmp / "o2"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.tmp / "o2/sources.tar").read_bytes(), (self.tmp / "o/sources.tar").read_bytes())
        self.assertNotEqual((self.tmp / "o2/manifest.json").read_bytes(), (self.tmp / "o/manifest.json").read_bytes())
        self.assertIn("/debian/pool/main/h/hello/hello_2.10.orig.tar.gz", self.snapshot.requests)
        for mirror in ["debian=ftp://x", "debian", "Debian=https://x"]:
            with self.subTest(mirror=mirror):
                result = self.run_script("collect", *common, "--mirror", mirror, *images, "--revision", REVISION,
                                         "--out", str(self.tmp / "x"))
                self.assertEqual(result.returncode, 1)
                self.assertIn("--mirror", result.stderr)
        for bad in [images[:2],                                                  # an image without its digest
                    ["--image", f"cli/amd64={DIGEST_AMD64}", "--image", "cli/arm64=latest"],
                    ["--image", f"cli/amd64={DIGEST_AMD64}", "--image", f"cli-arm64={DIGEST_ARM64}"]]:
            with self.subTest(bad=bad):
                result = self.run_script("collect", *common, *bad, "--revision", REVISION, "--out", str(self.tmp / "x"))
                self.assertEqual(result.returncode, 1)
        result = self.run_script("collect", *common, *images, "--revision", "main", "--out", str(self.tmp / "x"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not a commit", result.stderr)

        manifest = str(self.tmp / "o/manifest.json")
        result = self.run_script("annotations", manifest, "--revision", REVISION, "--epoch", "1764547200", *images)
        self.assertEqual(result.returncode, 0, result.stderr)
        annotations = json.loads(result.stdout)["$manifest"]
        self.assertEqual(annotations["org.opencontainers.image.revision"], REVISION)
        self.assertEqual(annotations["org.opencontainers.image.created"], "2025-12-01T00:00:00Z")
        self.assertEqual(json.loads(annotations["io.andromeda.images"]),
                         {"cli/amd64": DIGEST_AMD64, "cli/arm64": DIGEST_ARM64})
        self.assertEqual(annotations["io.andromeda.source-packages"], "2")
        for bad in [["--revision", "b" * 40, *images],
                    ["--revision", REVISION, "--image", f"cli/amd64={DIGEST_ARM64}", "--image",
                     f"cli/arm64={DIGEST_ARM64}"],
                    ["--revision", REVISION, "--image", f"cli/amd64={DIGEST_AMD64}"]]:
            with self.subTest(bad=bad):
                result = self.run_script("annotations", manifest, "--epoch", "0", *bad)
                self.assertEqual(result.returncode, 1, result.stdout)

    def test_status(self):
        (self.tmp / "status").write_text(AMD64)
        result = self.run_script("status", str(self.tmp / "status"))
        self.assertEqual(result.stdout, "attr 1:2.5.2-3\nhello 2.10-3\n")


class NpmNativeGplTests(unittest.TestCase):
    """T12 §4.13: no GPL or LGPL npm package with a prebuilt native addon."""

    def listing(self, packages):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "lisa"
        for relative, manifest, addons in packages:
            (root / relative).mkdir(parents=True, exist_ok=True)
            (root / relative / "package.json").write_text(json.dumps(manifest))
            for addon in addons:
                (root / relative / addon).parent.mkdir(parents=True, exist_ok=True)
                (root / relative / addon).write_bytes(b"\x7fELF")
        return subprocess.run([sys.executable, str(SCRIPTS / "npm-licenses.py"), str(root)],
                              capture_output=True, text=True, timeout=60)

    LISA = (".", {"name": "lisa", "version": "0.34.0", "license": "MIT"}, [])

    def test_a_gpl_only_package_with_an_addon_fails(self):
        for licence in ["GPL-3.0", "LGPL-2.1-or-later", "(GPL-2.0 OR LGPL-3.0)", "AGPL-3.0-only", "GPL-2.0/LGPL-2.1"]:
            with self.subTest(licence=licence):
                result = self.listing([self.LISA, ("node_modules/x", {"name": "x", "version": "1.0.0",
                                                                      "license": licence},
                                                   ["build/Release/x.node"])])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("x 1.0.0", result.stderr)
                self.assertIn("build/Release/x.node", result.stderr)

    def test_what_is_allowed(self):
        result = self.listing([
            self.LISA,
            ("node_modules/dual", {"name": "dual", "version": "1.0.0", "license": "MIT OR GPL-2.0"}, ["a.node"]),
            ("node_modules/js", {"name": "js", "version": "1.0.0", "license": "GPL-3.0"}, ["index.js"]),
            ("node_modules/mit", {"name": "mit", "version": "1.0.0", "license": "MIT"}, ["m.node"]),
            # The addon belongs to the nested MIT package, not to the GPL one.
            ("node_modules/gpl", {"name": "gpl", "version": "1.0.0", "license": "GPL-3.0"}, []),
            ("node_modules/gpl/node_modules/n", {"name": "n", "version": "1.0.0", "license": "MIT"}, ["n.node"]),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gpl\t1.0.0\tGPL-3.0\tnode_modules/gpl", result.stdout)


if __name__ == "__main__":
    unittest.main()
