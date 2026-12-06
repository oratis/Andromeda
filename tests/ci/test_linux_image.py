"""Static checks of the Linux image build (T12 §4.8 "static" mode, §6.1).

They need neither Docker nor a built image: they read images/linux and run
build.sh --dry-run, or build.sh against a stand-in `docker` on PATH.
"""

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / "images/linux"
CONTAINERFILE = IMAGE / "Containerfile"


def instructions(text):
    """Containerfile instructions, continuation lines joined, comments dropped."""
    joined, current = [], ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        joined.append(current + stripped)
        current = ""
    if current:
        joined.append(current)
    return joined


def read_lock_module():
    spec = importlib.util.spec_from_file_location("read_lock", IMAGE / "scripts/read-lock.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build(*args, env=None, check=True):
    env = dict(os.environ, PYTHON=sys.executable, **(env or {}))
    return subprocess.run([str(IMAGE / "build.sh"), *args], capture_output=True, text=True,
                          env=env, check=check, timeout=60)


def dry_run(target, arch, *extra):
    result = build("--target", target, "--arch", arch, *extra, "--dry-run")
    argv = result.stdout.splitlines()
    return {argv[i + 1].split("=", 1)[0]: argv[i + 1].split("=", 1)[1]
            for i, arg in enumerate(argv) if arg == "--build-arg"}, argv


def values(argv, option):
    """Every value given to a buildx option in a --dry-run command line."""
    return [argv[i + 1] for i, arg in enumerate(argv) if arg == option]


class ContainerfileTests(unittest.TestCase):
    def setUp(self):
        self.steps = instructions(CONTAINERFILE.read_text())
        self.stages = {m.group(1) for s in self.steps
                       if (m := re.match(r"FROM \S+ AS (\S+)$", s))}

    def test_every_base_image_is_pinned_by_digest(self):
        bases = [s.split()[1] for s in self.steps if s.startswith("FROM ")]
        external = [b for b in bases if b not in self.stages]
        self.assertTrue(external)
        for base in external:
            self.assertRegex(base, r"^docker\.io/library/[a-z0-9.-]+:[\w.-]+@sha256:[0-9a-f]{64}$")

    def test_apt_installs_skip_recommends_and_drop_lists_in_the_same_layer(self):
        runs = [s for s in self.steps if s.startswith("RUN ")]
        installs = [r for r in runs if "apt-get install" in r]
        self.assertTrue(installs)
        for run in installs:
            self.assertIn("--no-install-recommends", run)
            self.assertRegex(run, r"rm -rf /var/lib/apt/lists/\*")
        for run in runs:
            self.assertNotRegex(run, r"apt-get (dist-)?upgrade")

    def test_lock_pins_are_global_args_without_defaults(self):
        lock = tomllib.loads((ROOT / "integrations/lisa/lisa.lock.toml").read_text())
        names = {line.split("=", 1)[0] for line in read_lock_module().build_args(lock)}
        self.assertEqual(len(names), 7)
        preamble = CONTAINERFILE.read_text().split("\nFROM ", 1)[0]
        for name in names:
            self.assertRegex(preamble, rf"(?m)^ARG {name}$")


class PackageListTests(unittest.TestCase):
    def test_every_package_has_a_reason_and_none_is_excluded_by_design(self):
        lists = sorted((IMAGE / "packages").glob("*.txt"))
        self.assertTrue(lists)
        for path in lists:
            names = []
            for n, line in enumerate(path.read_text().splitlines(), 1):
                package, _, reason = line.partition("#")
                if not package.strip():
                    continue
                self.assertRegex(package.strip(), r"^[a-z0-9][a-z0-9+.-]+$", f"{path.name}:{n}")
                self.assertTrue(reason.strip(), f"{path.name}:{n}: {package.strip()} has no reason")
                names.append(package.strip())
            self.assertEqual(len(names), len(set(names)), path.name)
            # sudo, bubblewrap, sshd and systemd stay out of the container (T12 §4.3).
            if path.name == "cli.txt":
                self.assertFalse({"sudo", "bubblewrap", "openssh-server", "systemd"} & set(names))


class BuildScriptTests(unittest.TestCase):
    def test_dry_run_passes_every_computed_argument(self):
        args, argv = dry_run("cli", "arm64")
        declared = set(re.findall(r"(?m)^ARG (\w+)", CONTAINERFILE.read_text()))
        self.assertLessEqual(set(args), declared)
        for name in ["NODE_VERSION", "LISA_COMMIT", "ANDROMEDA_VERSION", "GIT_SHA",
                     "BUILD_ID", "SOURCE_DATE_EPOCH"]:
            self.assertIn(name, args)
        self.assertRegex(args["BUILD_ID"], r"^[0-9a-f]{16}$")
        self.assertRegex(args["GIT_SHA"], r"^[0-9a-f]{40}(-dirty)?$")
        self.assertRegex(args["SOURCE_DATE_EPOCH"], r"^[0-9]+$")
        self.assertEqual(argv[:3], ["docker", "buildx", "build"])
        self.assertIn("linux/arm64", argv)
        self.assertEqual(argv[-1], str(ROOT))

    def test_build_id_is_stable_and_names_profile_and_arch(self):
        first, _ = dry_run("cli", "amd64")
        again, _ = dry_run("cli", "amd64")
        other_arch, _ = dry_run("cli", "arm64")
        other_profile, _ = dry_run("measure-lisa", "amd64")
        self.assertEqual(first["BUILD_ID"], again["BUILD_ID"])
        self.assertNotEqual(first["BUILD_ID"], other_arch["BUILD_ID"])
        self.assertNotEqual(first["BUILD_ID"], other_profile["BUILD_ID"])

    def test_the_cli_config_opens_no_viewer_socket(self):
        # T12-3 review: the viewer socket is unauthenticated (00 §4.2); the
        # tool account must not reach it. The daemon side is
        # crates/andromeda-daemon/tests/deploy_config.rs.
        config = tomllib.loads((IMAGE / "config/andromedad.cli.toml").read_text())
        self.assertEqual(config["listen"]["viewer"], "")
        self.assertEqual(config["listen"]["legacy_tasks_tcp"], "")

    def test_unknown_target_or_arch_is_refused(self):
        for extra in [["--target", "gui", "--arch", "amd64"],
                      ["--target", "cli", "--arch", "riscv64"]]:
            result = subprocess.run([str(IMAGE / "build.sh"), *extra, "--dry-run"],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 2, result.stderr)


class MultiArchTests(unittest.TestCase):
    """T12-4: per-architecture push by digest and the registry cache (T12 §4.7, T17 §4.8.2)."""

    CACHE = "ghcr.io/oratis/andromeda-cache:arm64-cli"

    def test_every_build_turns_attestations_off(self):
        # #175 review: left to buildx's default, a docker-container builder
        # attaches provenance and pushes an OCI index instead of the image.
        for output in ["load", "oci:/tmp/a.tar", "tar:/tmp/b.tar"]:
            with self.subTest(output=output):
                _, argv = dry_run("cli", "arm64", "--output", output)
                self.assertIn("--provenance=false", argv)
                self.assertIn("--sbom=false", argv)
        _, argv = dry_run("cli", "amd64", "--output", "push-digest:ghcr.io/oratis/andromeda",
                          "--digest-file", "/tmp/out/cli-amd64.digest")
        self.assertIn("--provenance=false", argv)
        self.assertIn("--sbom=false", argv)

    def test_local_outputs_keep_their_tag_and_use_no_cache(self):
        for output, expected in [("load", None), ("oci:/tmp/a.tar", "type=oci,dest=/tmp/a.tar"),
                                 ("tar:/tmp/b.tar", "type=tar,dest=/tmp/b.tar")]:
            with self.subTest(output=output):
                _, argv = dry_run("cli", "arm64", "--output", output)
                self.assertEqual(values(argv, "--output"), [expected] if expected else [])
                self.assertEqual("--load" in argv, expected is None)
                self.assertEqual(values(argv, "--tag"), ["andromeda:cli-arm64"])
                for option in ["--cache-from", "--cache-to", "--metadata-file"]:
                    self.assertEqual(values(argv, option), [])

    def test_registry_cache_is_read_only_unless_written(self):
        _, argv = dry_run("cli", "arm64", "--cache", "registry")
        self.assertEqual(values(argv, "--cache-from"), [f"type=registry,ref={self.CACHE}"])
        self.assertEqual(values(argv, "--cache-to"), [])
        _, argv = dry_run("cli", "arm64", "--cache", "registry", "--cache-write")
        self.assertEqual(values(argv, "--cache-from"), [f"type=registry,ref={self.CACHE}"])
        self.assertEqual(values(argv, "--cache-to"),
                         [f"type=registry,ref={self.CACHE},mode=max,ignore-error=true"])
        _, argv = dry_run("measure-lisa", "amd64", "--cache", "registry")
        self.assertEqual(values(argv, "--cache-from"),
                         ["type=registry,ref=ghcr.io/oratis/andromeda-cache:amd64-measure-lisa"])

    def test_local_cache(self):
        _, argv = dry_run("cli", "amd64", "--cache", "local:/tmp/cache")
        self.assertEqual(values(argv, "--cache-from"), ["type=local,src=/tmp/cache"])
        self.assertEqual(values(argv, "--cache-to"), [])
        _, argv = dry_run("cli", "amd64", "--cache", "local:/tmp/cache", "--cache-write")
        self.assertEqual(values(argv, "--cache-to"), ["type=local,dest=/tmp/cache,mode=max"])

    def test_push_digest_pushes_untagged_and_records_metadata(self):
        args, argv = dry_run("cli", "amd64", "--output", "push-digest:ghcr.io/oratis/andromeda",
                             "--digest-file", "/tmp/out/cli-amd64.digest", "--cache", "registry")
        self.assertEqual(values(argv, "--output"), [
            "type=image,name=ghcr.io/oratis/andromeda,push-by-digest=true,name-canonical=true,push=true"])
        self.assertEqual(values(argv, "--metadata-file"), ["/tmp/out/cli-amd64.digest.buildx.json"])
        self.assertNotIn("--load", argv)
        self.assertEqual(values(argv, "--tag"), [])
        self.assertIn("linux/amd64", argv)
        self.assertRegex(args["BUILD_ID"], r"^[0-9a-f]{16}$")

    def test_inconsistent_options_are_refused(self):
        repo = "push-digest:ghcr.io/oratis/andromeda"
        for extra in [["--output", repo],
                      ["--output", repo, "--digest-file", "d", "--tag", "andromeda:x"],
                      ["--output", "push-digest:ghcr.io/Oratis/andromeda", "--digest-file", "d"],
                      ["--output", "push-digest:ghcr.io/oratis/andromeda:latest", "--digest-file", "d"],
                      ["--output", "push-digest:ghcr.io/oratis/andromeda@sha256:" + "0" * 64,
                       "--digest-file", "d"],
                      ["--output", "push-digest:", "--digest-file", "d"],
                      ["--output", "registry"],
                      ["--digest-file", "d"],
                      ["--cache-write"],
                      ["--cache", "none", "--cache-write"],
                      ["--cache", "gha"],
                      ["--cache", "local:"]]:
            with self.subTest(extra=extra):
                result = build("--target", "cli", "--arch", "amd64", *extra, "--dry-run", check=False)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")


# A stand-in for `docker`: logs its arguments, answers `docker version` with
# FAKE_ENGINE_ARCH and writes FAKE_DIGEST into buildx's --metadata-file.
FAKE_DOCKER = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_DOCKER_LOG"
if [ "$1" = version ]; then echo "$FAKE_ENGINE_ARCH"; exit 0; fi
while [ $# -gt 0 ]; do
    if [ "$1" = --metadata-file ]; then
        printf '{"containerimage.digest": "%s", "image.name": "x"}\n' "$FAKE_DIGEST" > "$2"
    fi
    shift
done
"""


class PushDigestTests(unittest.TestCase):
    """What build.sh does after a push-digest build, run against a stand-in `docker`."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        docker = self.tmp / "bin/docker"
        docker.parent.mkdir()
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.digest_file = self.tmp / "out/cli-arm64.digest"
        self.digest_file.parent.mkdir()
        self.log = self.tmp / "docker.log"

    def run_build(self, digest, engine="arm64"):
        env = {"PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
               "FAKE_DOCKER_LOG": str(self.log), "FAKE_DIGEST": digest, "FAKE_ENGINE_ARCH": engine}
        return build("--target", "cli", "--arch", "arm64", "--output", "push-digest:ghcr.io/oratis/andromeda",
                     "--digest-file", str(self.digest_file), env=env, check=False)

    def test_digest_is_written_and_printed(self):
        digest = "sha256:" + "ab" * 32
        result = self.run_build(digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.digest_file.read_text(), digest + "\n")
        self.assertIn(f"ANDROMEDA_IMAGE_DIGEST target=cli arch=arm64 ref=ghcr.io/oratis/andromeda@{digest}",
                      result.stdout.splitlines())
        self.assertNotIn("emulation", result.stderr)
        builds = [line for line in self.log.read_text().splitlines() if line.startswith("buildx build ")]
        self.assertEqual(len(builds), 1)

    def test_missing_or_malformed_digest_fails(self):
        for digest in ["", "sha256:abc", "sha512:" + "0" * 128]:
            with self.subTest(digest=digest):
                result = self.run_build(digest)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("no image digest", result.stderr)
                self.assertFalse(self.digest_file.exists())

    def test_emulated_build_is_announced(self):
        result = self.run_build("sha256:" + "cd" * 32, engine="x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("linux/arm64 on a linux/amd64 engine runs under emulation", result.stderr)


if __name__ == "__main__":
    unittest.main()
