"""Static checks of the Linux image build (T12 §4.8 "static" mode, §6.1).

They need neither Docker nor a built image: they read images/linux and run
build.sh --dry-run.
"""

import importlib.util
import os
import re
import subprocess
import sys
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


def dry_run(target, arch):
    env = dict(os.environ, PYTHON=sys.executable)
    result = subprocess.run(
        [str(IMAGE / "build.sh"), "--target", target, "--arch", arch, "--dry-run"],
        capture_output=True, text=True, env=env, check=True, timeout=60)
    argv = result.stdout.splitlines()
    return {argv[i + 1].split("=", 1)[0]: argv[i + 1].split("=", 1)[1]
            for i, arg in enumerate(argv) if arg == "--build-arg"}, argv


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


if __name__ == "__main__":
    unittest.main()
