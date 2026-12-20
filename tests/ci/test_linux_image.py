"""Static checks of the Linux image build (T12 §4.8 "static" mode, §6.1).

They need neither Docker nor a built image: they read images/linux and run
build.sh --dry-run, or build.sh against a stand-in `docker` on PATH.
"""

import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zlib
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


def script_module(name, file):
    spec = importlib.util.spec_from_file_location(name, IMAGE / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_lock_module():
    return script_module("read_lock", "read-lock.py")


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

    def test_ld_so_preload_ships_empty_and_roots(self):
        """T06-18: the apt channel binds an anchor read-only only if it exists,
        and ld.so reads this one for every program (T12 §4.4)."""
        os_cli = CONTAINERFILE.read_text().split("FROM debian-base AS os-cli", 1)[1].split("\nFROM ", 1)[0]
        self.assertIn("install -m 0644 -o root -g root /dev/null /etc/ld.so.preload", os_cli)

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


def about_report(*licences):
    """A `cargo about generate --format json` report: (id, text, [(name, version, source)])."""
    return {"overview": [], "crates": [], "licenses": [
        {"name": f"{lid} licence", "id": lid, "text": text, "first_of_kind": True, "source_path": "x",
         "used_by": [{"path": None, "crate": {"name": n, "version": v, "source": s,
                                              "repository": f"https://example.test/{n}"}} for n, v, s in crates]}
        for lid, text, crates in licences]}


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def elf(sections, bits=64, order="<"):
    """A minimal ELF file: a header, the sections' bytes, .shstrtab and the section headers."""
    names, offsets_of_names = b"\0", []
    for name, _ in sections:
        offsets_of_names.append(len(names))
        names += name + b"\0"
    shstrtab = len(names)
    names += b".shstrtab\0"
    head_size, entry = (64, 64) if bits == 64 else (52, 40)
    body, offsets = b"", []
    for _, data in sections:
        offsets.append(head_size + len(body))
        body += data
    names_at = head_size + len(body)
    body += names
    table_at = head_size + len(body)
    count = len(sections) + 2
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    if bits == 64:
        head = ident + struct.pack(order + "HHIQQQIHHHHHH", 2, 0xB7, 1, 0, 0, table_at, 0, 64, 0, 0, entry,
                                   count, count - 1)
        row = order + "IIQQQQIIQQ"
    else:
        head = ident + struct.pack(order + "HHIIIIIHHHHHH", 2, 3, 1, 0, 0, table_at, 0, 52, 0, 0, entry,
                                   count, count - 1)
        row = order + "IIIIIIIIII"
    table = struct.pack(row, *[0] * 10)
    for (_, data), name_at, offset in zip(sections, offsets_of_names, offsets):
        table += struct.pack(row, name_at, 1, 0, 0, offset, len(data), 0, 0, 1, 0)
    table += struct.pack(row, shstrtab, 3, 0, 0, names_at, len(names), 0, 0, 1, 0)
    return head + body + table


def dep_v0(*packages):
    """A `.dep-v0` section: (name, version, source[, kind])."""
    entries = [dict(name=n, version=v, source=s, **({"kind": rest[0]} if rest else {}))
               for n, v, s, *rest in packages]
    return zlib.compress(json.dumps({"format": 1, "packages": entries}).encode())


class LicenceNoticeTests(unittest.TestCase):
    """T12-6: the Rust and npm licence notices the image build writes (T12 §4.13)."""

    def test_about_config_accepts_only_what_deny_toml_allows(self):
        accepted = tomllib.loads((IMAGE / "scripts/about.toml").read_text())["accepted"]
        allowed = tomllib.loads((ROOT / "deny.toml").read_text())["licenses"]["allow"]
        self.assertTrue(accepted)
        self.assertLessEqual(set(accepted), set(allowed))

    def test_binaries_map_to_their_packages(self):
        rust = script_module("rust_licenses", "rust-licenses.py")
        metadata = {"packages": [
            {"manifest_path": "/w/cli/Cargo.toml", "targets": [{"name": "andromeda", "kind": ["bin"]},
                                                                {"name": "andromeda_cli", "kind": ["lib"]}]},
            {"manifest_path": "/w/daemon/Cargo.toml", "targets": [{"name": "andromedad", "kind": ["bin"]}]}]}
        self.assertEqual(rust.packages_of(["andromeda", "andromedad"], metadata),
                         {"andromeda": "/w/cli/Cargo.toml", "andromedad": "/w/daemon/Cargo.toml"})
        with self.assertRaisesRegex(ValueError, "andromeda-init"):
            rust.packages_of(["andromeda-init"], metadata)

    def test_reports_merge_per_licence_text_without_path_crates(self):
        rust = script_module("rust_licenses", "rust-licenses.py")
        first = about_report(("MIT", "MIT text A", [("serde", "1.0.0", REGISTRY), ("andromeda-core", "0.1.0", None)]),
                             ("Apache-2.0", "Apache text", [("tokio", "1.0.0", REGISTRY)]))
        second = about_report(("MIT", "MIT text A", [("serde", "1.0.0", REGISTRY), ("libc", "0.2.0", REGISTRY)]),
                              ("MIT", "MIT text B", [("itoa", "1.0.0", REGISTRY)]),
                              ("MIT", "MIT text C", [("andromeda-cli", "0.1.0", None)]))
        merged = rust.merge([first, second])
        self.assertEqual([(entry["id"], sorted(entry["crates"])) for entry in merged], [
            ("Apache-2.0", [("tokio", "1.0.0")]),
            ("MIT", [("itoa", "1.0.0")]),
            ("MIT", [("libc", "0.2.0"), ("serde", "1.0.0")])])
        page = rust.render(merged, ["andromeda", "andromedad"])
        self.assertIn('<li data-crate="serde@1.0.0"><a href="https://example.test/serde">serde 1.0.0</a></li>', page)
        self.assertIn("<li>MIT: 3 crates</li>", page)
        self.assertIn("The 4 crates andromeda, andromedad are built from", page)
        self.assertNotIn("andromeda-core", page)
        self.assertEqual(page, rust.render(rust.merge([second, first]), ["andromeda", "andromedad"]))

    def test_auditable_data_from_elf64_and_elf32(self):
        auditable = script_module("auditable", "auditable.py")
        section = dep_v0(("andromeda-cli", "0.1.0", "local"), ("serde", "1.0.0", "crates.io"),
                         ("cc", "1.2.0", "crates.io", "build"), ("syn", "2.0.0", "crates.io", "build"))
        for bits, order in [(64, "<"), (64, ">"), (32, "<")]:
            with self.subTest(bits=bits, order=order):
                binary = elf([(b".text", b"\x00" * 16), (b".dep-v0", section)], bits, order)
                self.assertEqual(auditable.elf_section(binary, b".text"), b"\x00" * 16)
                self.assertEqual([p["name"] for p in auditable.packages(binary)], ["andromeda-cli", "serde"])
                self.assertEqual(auditable.third_party(binary), {("serde", "1.0.0")})
                self.assertEqual(auditable.third_party(binary, build=True),
                                 {("serde", "1.0.0"), ("cc", "1.2.0"), ("syn", "2.0.0")})
        self.assertIsNone(auditable.packages(elf([(b".text", b"x")])))
        self.assertIsNone(auditable.packages(b"#!/bin/sh\necho not elf\n"))

    def test_reconcile_names_recorded_crates_cargo_about_leaves_out(self):
        rust = script_module("rust_licenses", "rust-licenses.py")
        licences = rust.merge([about_report(("MIT", "t", [("serde", "1.0.0", REGISTRY), ("syn", "2.0.0", REGISTRY)]))])
        runtime = {("serde", "1.0.0"), ("toml_writer", "1.2.0")}
        recorded = runtime | {("syn", "2.0.0")}
        reviewed = {"toml_writer": "1"}
        self.assertEqual(rust.reconcile(licences, runtime, recorded, reviewed), [("toml_writer", "1.2.0")])
        with self.assertRaisesRegex(ValueError, "syn 2.0.0"):
            rust.reconcile(licences, runtime, runtime, reviewed)
        # #183 review: a crate cargo-about leaves out and nobody reviewed fails
        # the build instead of being called "not compiled in".
        with self.assertRaisesRegex(ValueError, "rust-unlinked.txt does not list.*toml_writer 1.2.0"):
            rust.reconcile(licences, runtime, recorded, {})
        with self.assertRaisesRegex(ValueError, "linked 0.1.0"):
            rust.reconcile(licences, runtime | {("linked", "0.1.0")}, recorded | {("linked", "0.1.0")},
                           reviewed)
        page = rust.render(licences, ["andromeda"], [("toml_writer", "1.2.0")])
        self.assertIn('<li data-crate-unlinked="toml_writer@1.2.0">toml_writer 1.2.0</li>', page)
        self.assertNotIn("not-compiled", rust.render(licences, ["andromeda"]))

    def test_render_escapes_what_crates_declare(self):
        rust = script_module("rust_licenses", "rust-licenses.py")
        report = about_report(("MIT", "<script>x</script>", [("a", "1.0.0", REGISTRY)]))
        report["licenses"][0]["used_by"][0]["crate"]["repository"] = 'javascript:alert("x")'
        page = rust.render(rust.merge([report]), ["andromeda"])
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("javascript:", page)

    def test_npm_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "lisa"
            for relative, manifest in [
                    (".", {"name": "lisa", "version": "0.34.0", "license": "MIT"}),
                    ("node_modules/a", {"name": "a", "version": "1.0.0", "license": {"type": "ISC"}}),
                    ("node_modules/a/lib", {"type": "module"}),
                    ("node_modules/a/node_modules/c", {"name": "c", "version": "3.0.0"}),
                    ("node_modules/@s/b", {"name": "@s/b", "version": "2.0.0",
                                           "licenses": [{"type": "MIT"}, {"type": "Apache-2.0"}]}),
                    ("node_modules/.cache/x", {"name": "x", "version": "9.9.9"})]:
                (root / relative).mkdir(parents=True, exist_ok=True)
                (root / relative / "package.json").write_text(json.dumps(manifest))
            result = subprocess.run([sys.executable, str(IMAGE / "scripts/npm-licenses.py"), str(root)],
                                    capture_output=True, text=True, check=True, timeout=60)
        self.assertEqual(result.stdout.splitlines()[1:], [
            "lisa\t0.34.0\tMIT\t.", "@s/b\t2.0.0\tMIT OR Apache-2.0\tnode_modules/@s/b",
            "a\t1.0.0\tISC\tnode_modules/a", "c\t3.0.0\tUNKNOWN\tnode_modules/a/node_modules/c"])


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


def final_stage(steps, name="cli"):
    """The instructions of one stage, from its FROM to the next."""
    start = next(i for i, s in enumerate(steps) if re.match(rf"FROM \S+ AS {name}$", s))
    end = next((i for i, s in enumerate(steps) if i > start and s.startswith("FROM ")), len(steps))
    return steps[start:end]


def image_stages(steps, name="cli"):
    """The instructions of a stage and of every stage it is built FROM."""
    chain = []
    while True:
        stage = final_stage(steps, name)
        chain = stage + chain
        parent = stage[0].split()[1]
        if not any(re.match(rf"FROM \S+ AS {re.escape(parent)}$", s) for s in steps):
            return chain
        name = parent


class RuntimeStageTests(unittest.TestCase):
    """The permission properties #167 left untested (00 §8: every "never" has a test)."""

    def setUp(self):
        self.steps = instructions(CONTAINERFILE.read_text())

    def run_step(self, needle):
        [step] = [s for s in self.steps if s.startswith("RUN ") and needle in s]
        return step

    def test_accounts_match_00_section_2_2(self):
        args = {m.group(1): m.group(2) for s in self.steps if (m := re.match(r"ARG (\w+)=(\S+)$", s))}
        self.assertEqual({k: args[k] for k in ["UID_ANDROMEDA", "UID_LISA", "GID_OPERATORS", "GID_WS",
                                               "UID_AGENT"]},
                         {"UID_ANDROMEDA": "950", "UID_LISA": "951", "GID_OPERATORS": "952",
                          "GID_WS": "953", "UID_AGENT": "1000"})
        step = self.run_step("UID_ANDROMEDA\" andromeda")
        users = {m.group(2): m.group(1) for m in re.finditer(r"useradd ([^&]*?)\s+(\w+)\s*(?:&&|$)", step)}
        self.assertEqual(set(users), {"andromeda", "lisa", "agent"})
        expected = {
            "andromeda": ("--system", '--uid "$UID_ANDROMEDA"', "--gid andromeda", "--groups lisa,andromeda-ws",
                          "--home-dir /nonexistent", "--shell /usr/sbin/nologin"),
            "lisa": ("--system", '--uid "$UID_LISA"', "--gid lisa", "--groups andromeda-ws",
                     "--home-dir /var/lib/andromeda/lisa/.home", "--shell /usr/sbin/nologin"),
            "agent": ('--uid "$UID_AGENT"', "--gid agent", "--groups andromeda-ws",
                      "--home-dir /workspace/.home", "--shell /bin/bash"),
        }
        for user, flags in expected.items():
            with self.subTest(user=user):
                for flag in (*flags, "--no-log-init", "--no-create-home"):
                    self.assertIn(flag, users[user])
                # Locked: no password is ever given.
                self.assertNotRegex(users[user], r"--password|-p ")
        self.assertNotIn("--system", users["agent"])
        for group, gid in [("andromeda", "UID_ANDROMEDA"), ("lisa", "UID_LISA"),
                           ("andromeda-operators", "GID_OPERATORS"), ("andromeda-ws", "GID_WS"),
                           ("agent", "UID_AGENT")]:
            self.assertRegex(step, rf'groupadd (--system )?--gid "\${gid}" {group}(?: |$)')

    def test_directories_have_their_modes(self):
        step = self.run_step("UID_ANDROMEDA\" andromeda")
        made = re.findall(r"install -d -m (\d+) -o (\S+) -g (\S+) (\S+)", step)
        self.assertEqual(made, [("0755", "root", "root", "/usr/lib/andromeda"),
                                ("0750", "root", "andromeda", "/etc/andromeda"),
                                ("0755", "andromeda", "andromeda", "/var/lib/andromeda"),
                                ("0700", "root", "root", "/var/lib/andromeda-sandbox"),
                                ("2775", "agent", "andromeda-ws", "/workspace")])
        # The payload stage has no accounts: the last RUN restores the group.
        self.assertIn("chown root:andromeda /etc/andromeda && chmod 0750 /etc/andromeda",
                      self.run_step("andromedad --check"))

    def test_the_image_declares_no_volume_port_command_or_user(self):
        stage = final_stage(self.steps)
        # The cli image and the stages it is built FROM; other targets (the M0
        # measurement image) have their own.
        built = image_stages(self.steps)
        self.assertTrue(built[0].startswith("FROM docker.io/library/debian:"))
        for instruction in ["VOLUME", "EXPOSE", "CMD", "USER"]:
            with self.subTest(instruction=instruction):
                self.assertFalse([s for s in built if s.split()[0] == instruction])
        [entrypoint] = [s for s in stage if s.startswith("ENTRYPOINT")]
        self.assertEqual(entrypoint, 'ENTRYPOINT ["/usr/bin/andromeda-init"]')
        self.assertIn("STOPSIGNAL SIGTERM", stage)
        self.assertTrue([s for s in stage if s.startswith("HEALTHCHECK ")])

    def test_npm_prefix_and_login_path_for_agent(self):
        # #167 review: nothing set npm's prefix, so `npm i -g` wrote into the
        # read-only /usr/lib/andromeda/node, and `bash -lc` lost ~/.local/bin.
        step = self.run_step("/usr/bin/npm")
        self.assertIn("--mount=type=bind,source=images/linux/config,target=/tmp/config", step)
        self.assertIn("install -D -m 0644 /tmp/config/npmrc /usr/lib/andromeda/node/etc/npmrc", step)
        self.assertIn("install -m 0644 /tmp/config/andromeda-user-bin.sh /etc/profile.d/andromeda-user-bin.sh",
                      step)
        settings = [line.strip() for line in (IMAGE / "config/npmrc").read_text().splitlines()
                    if line.strip() and not line.startswith(("#", ";"))]
        self.assertEqual(settings, ["prefix=${HOME}/.npm-global"])
        snippet = IMAGE / "config/andromeda-user-bin.sh"
        env = {"HOME": "/workspace/.home", "PATH": "/usr/local/bin:/usr/bin:/bin"}
        path = subprocess.run(["sh", "-c", f'. "{snippet}"; printf %s "$PATH"'], env=env,
                              capture_output=True, text=True, check=True).stdout
        # The executor's minimal PATH (T06 §4.12.4) starts with the same three.
        envbuild = (ROOT / "crates/andromeda-executor/src/envbuild.rs").read_text()
        executor = re.search(r'"(\{home\}/\.local/bin:[^"]*)"', envbuild).group(1)
        first = [entry.replace("{home}", "/workspace/.home") for entry in executor.split(":")[:3]]
        if os.geteuid() != 0:
            self.assertEqual(path.split(":")[:3], first)
            self.assertEqual(path.split(":")[3:], ["/usr/local/bin", "/usr/bin", "/bin"])
        else:
            self.assertEqual(path, env["PATH"])   # root keeps Debian's own PATH


class StageScriptTests(unittest.TestCase):
    """stage-andromeda.sh against a stand-in binary directory: plain POSIX sh, no Docker."""

    SCRIPT = IMAGE / "scripts/stage-andromeda.sh"
    ENV = {"ANDROMEDA_VERSION": "0.2.0", "GIT_SHA": "a" * 40, "BUILD_ID": "0123456789abcdef",
           "SOURCE_DATE_EPOCH": "1700000000", "DEBIAN_SNAPSHOT": "20260101T000000Z",
           "NODE_VERSION": "24.11.1", "LISA_TAG": "v1.2.3"}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.stage = self.tmp / "stage"
        self.stage.mkdir()
        for name in ["andromeda", "andromedad", "andromeda-sandbox", "andromeda-init"]:
            binary = self.stage / name
            # A CLI that knows --version and nothing else: the probes report pieces as pending.
            binary.write_text('#!/bin/sh\n[ "$1" = --version ] && exit 0\nexit 2\n')
            binary.chmod(0o755)

    def stage_into(self, src=ROOT, **env):
        dest = self.tmp / "dest"
        result = subprocess.run(["sh", str(self.SCRIPT), "--profile", "cli", "--arch", "amd64",
                                 "--stage", str(self.stage), "--src", str(src), "--dest", str(dest)],
                                capture_output=True, text=True, timeout=120,
                                env={**os.environ, **self.ENV, **env})
        return result, dest

    def test_staged_tree_is_read_only_content(self):
        result, dest = self.stage_into()
        self.assertEqual(result.returncode, 0, result.stderr)
        writable = []
        for path in [dest, *dest.rglob("*")]:
            mode = path.lstat().st_mode & 0o7777
            if mode & 0o022:
                writable.append(f"{path.relative_to(dest)} {mode:04o}")
            if path.is_symlink():
                writable.append(f"{path.relative_to(dest)} is a symlink")
        self.assertEqual(writable, [])
        self.assertEqual((dest / "etc/andromeda").stat().st_mode & 0o7777, 0o750)
        for name in ["andromeda", "andromedad", "andromeda-sandbox", "andromeda-init"]:
            self.assertEqual((dest / "usr/bin" / name).stat().st_mode & 0o7777, 0o755)
        self.assertEqual((dest / "usr/lib/andromeda/policy/builtin.toml").stat().st_mode & 0o7777, 0o644)

    def test_completions_are_installed_for_each_shell(self):
        # A CLI that has `completions` (T10-19): the probe finds it and each
        # shell's script is installed where that shell looks, read-only.
        cli = self.stage / "andromeda"
        cli.write_text('#!/bin/sh\n[ "$1" = --version ] && exit 0\n'
                       '[ "$1" = completions ] && case "$2" in bash|zsh|fish) '
                       'echo "# andromeda completion for $2"; exit 0;; esac\nexit 2\n')
        result, dest = self.stage_into()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("shell completions", result.stderr)
        for shell, path in [("bash", "usr/share/bash-completion/completions/andromeda"),
                            ("zsh", "usr/share/zsh/vendor-completions/_andromeda"),
                            ("fish", "usr/share/fish/vendor_completions.d/andromeda.fish")]:
            with self.subTest(shell=shell):
                self.assertEqual((dest / path).read_text(), f"# andromeda completion for {shell}\n")
                self.assertEqual((dest / path).stat().st_mode & 0o7777, 0o644)

    def test_without_completions_the_gap_is_reported(self):
        # The stand-in of setUp knows only --version.
        result, dest = self.stage_into()
        self.assertIn("T10-19: andromeda completions bash|zsh|fish", result.stderr)
        self.assertFalse((dest / "usr/share/bash-completion").exists())

    def test_shims_exec_the_cli(self):
        _, dest = self.stage_into()
        shims = sorted(p.name for p in (dest / "usr/lib/andromeda/lisa-shim/bin").iterdir())
        self.assertEqual(shims, ["bwrap", "gh", "git", "npm", "npx", "pnpm", "yarn"])
        for name in shims:
            self.assertEqual((dest / "usr/lib/andromeda/lisa-shim/bin" / name).read_text(),
                             f'#!/bin/sh\nexec /usr/bin/andromeda lisa-shim {name} -- "$@"\n')

    def test_image_json_is_validated(self):
        _, dest = self.stage_into()
        meta = json.loads((dest / "usr/lib/andromeda/image.json").read_text())
        self.assertEqual(meta, {"schema": 1, "version": "0.2.0", "commit": "a" * 40,
                                "build_id": "0123456789abcdef", "profile": "cli", "arch": "amd64",
                                "form": "container", "debian_snapshot": "20260101T000000Z",
                                "node_version": "24.11.1", "lisa_tag": "v1.2.3",
                                "built_at": "2023-11-14T22:13:20Z"})
        for key, value in [("GIT_SHA", "abc"), ("BUILD_ID", "x"), ("LISA_TAG", "1.2.3"),
                           ("ANDROMEDA_VERSION", 'a"b'), ("SOURCE_DATE_EPOCH", "")]:
            with self.subTest(key=key):
                result, _ = self.stage_into(**{key: value})
                self.assertEqual(result.returncode, 2)
                self.assertIn(f"{key}='{value}' is not valid", result.stderr)

    def test_system_skills_are_staged_where_the_drift_scan_reads_them(self):
        result, dest = self.stage_into()
        self.assertEqual(result.returncode, 0, result.stderr)
        staged = dest / "usr/lib/andromeda/defaults/lisa-plugin/system-skills"
        source = ROOT / "integrations/lisa/skills"
        names = sorted(p.name for p in source.iterdir())
        self.assertEqual(sorted(p.name for p in staged.iterdir()), names)
        self.assertTrue(names and all(n.startswith("andromeda-") for n in names), names)
        for name in names:
            self.assertEqual((staged / name / "SKILL.md").read_bytes(),
                             (source / name / "SKILL.md").read_bytes())
            self.assertEqual((staged / name / "SKILL.md").stat().st_mode & 0o7777, 0o644)

    def test_only_what_p3_writes_is_staged_as_a_system_skill(self):
        src = self.tmp / "src"
        for part in ["crates/andromeda-policy/builtin", "crates/andromeda-gateway/builtin",
                     "crates/andromeda-executor/profiles", "crates/andromeda-harness/defaults",
                     "integrations/lisa/plugin", "integrations/lisa/skills", "tests/footprint",
                     "images/linux/config"]:
            if (ROOT / part).is_dir():
                (src / part).parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(ROOT / part, src / part)
        (src / "LICENSE").write_text("licence\n")
        ok, _ = self.stage_into(src)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        skills = src / "integrations/lisa/skills"
        exec_skill = skills / "andromeda-exec"
        # Anything P3 would not write: each would be drift reverted at
        # every start (#370 review).
        for what, make, undo, says in [
            ("a folder not named andromeda-*", lambda: (skills / "notes").mkdir(),
             lambda: (skills / "notes").rmdir(), "folders named andromeda-*"),
            ("a dotfile among the skills", lambda: (skills / ".DS_Store").write_text("x"),
             lambda: (skills / ".DS_Store").unlink(), "folders named andromeda-*"),
            ("a second file in a skill", lambda: (exec_skill / "notes.md").write_text("x"),
             lambda: (exec_skill / "notes.md").unlink(), "exactly one regular SKILL.md"),
            ("a dotfile in a skill", lambda: (exec_skill / ".DS_Store").write_text("x"),
             lambda: (exec_skill / ".DS_Store").unlink(), "exactly one regular SKILL.md"),
        ]:
            with self.subTest(what):
                make()
                refused, _ = self.stage_into(src)
                undo()
                self.assertEqual(refused.returncode, 2, what)
                self.assertIn(says, refused.stderr)

    def test_a_symlink_in_a_copied_tree_is_refused(self):
        src = self.tmp / "src"
        for part in ["crates/andromeda-policy/builtin", "crates/andromeda-gateway/builtin",
                     "crates/andromeda-executor/profiles", "crates/andromeda-harness/defaults",
                     "integrations/lisa/plugin", "integrations/lisa/skills", "tests/footprint",
                     "images/linux/config"]:
            if (ROOT / part).is_dir():
                (src / part).parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(ROOT / part, src / part)
        (src / "LICENSE").write_text("licence\n")
        ok, _ = self.stage_into(src)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        (src / "integrations/lisa/plugin/escape").symlink_to("/etc/shadow")
        refused, _ = self.stage_into(src)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("only directories and regular files are staged", refused.stderr)


if __name__ == "__main__":
    unittest.main()


class LisaInstallTests(unittest.TestCase):
    """T12 §4.2, T11 §4.2.1 (#413): LISA is installed where andromedad looks for it,
    from integrations/lisa/runtime/, without install scripts."""

    # The FHS layout's lib_dir (andromeda_core::paths, InstallLayout::LinuxFhs).
    LIB = "/usr/lib/andromeda"

    def lisa_package(self):
        """`launch::lisa_package`'s path under lib_dir, read from launch.rs itself."""
        text = (ROOT / "integrations/lisa/src/launch.rs").read_text()
        body = re.search(r"pub fn lisa_package\(paths: &Paths\) -> PathBuf \{(.*?)\n\}", text, re.S)
        self.assertIsNotNone(body, "launch.rs has no lisa_package")
        [relative] = re.findall(r'lib_dir\(\)\.join\("([^"]+)"\)', body.group(1))
        return f"{self.LIB}/{relative}"

    def test_the_image_puts_lisa_where_the_daemon_reads_it(self):
        # #391: the image installed lisa/<version> and preflight P1 never found
        # package.json, so step 13 never started lisa.
        package = self.lisa_package()
        self.assertEqual(package, "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa")
        containerfile = CONTAINERFILE.read_text()
        self.assertIn("COPY --from=lisa /opt/lisa /usr/lib/andromeda/lisa\n", containerfile)
        for text, needles in [
            (containerfile, [f"{package}/package.json", f"{package}/dist/cli.js"]),
            ((IMAGE / "config/lisa.sh").read_text(), [f"{package}/dist/cli.js"]),
            ((ROOT / "tests/images/test-container-boot.sh").read_text(), [f"{package}/package.json"]),
        ]:
            for needle in needles:
                self.assertIn(needle, text)
        for path in [CONTAINERFILE, IMAGE / "config/lisa.sh", ROOT / "tests/images/test-container-boot.sh",
                     ROOT / "tests/images/image_checks.py"]:
            self.assertNotIn("lisa/current", path.read_text(), path)

    def test_lisa_comes_from_the_runtime_lock_without_install_scripts(self):
        steps = [tuple((line.split(None, 1) + [""])[:2]) for line in instructions(CONTAINERFILE.read_text())]
        stage, lisa = None, []
        for keyword, args in steps:
            if keyword == "FROM":
                stage = args.split()[-1]
            elif stage == "lisa":
                lisa.append((keyword, args))
        self.assertIn(("COPY", "integrations/lisa/runtime/package.json integrations/lisa/runtime/package-lock.json ./"),
                      lisa)
        runs = " ".join(args for keyword, args in lisa if keyword == "RUN")
        npm = re.findall(r"npm (\w+)([^&]*)", runs)
        self.assertEqual([command for command, _ in npm], ["ci"], "only npm ci installs LISA")
        flags = npm[0][1].split()
        for flag in ("--omit=dev", "--omit=optional", "--ignore-scripts"):
            self.assertIn(flag, flags)
        self.assertNotIn("git", runs.split())
