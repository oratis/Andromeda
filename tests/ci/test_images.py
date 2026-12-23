"""Static tests of tests/images (T12-5): the deny and allow lists, image_checks.py
on synthetic archives, and the shell scripts against a stand-in `docker`.

None of them needs Docker or a built image.
"""

import base64
import fnmatch
import gzip
import http.server
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from gates import REGISTRY, parse, parts
from test_linux_image import dep_v0, elf
from workflow_yaml import load as load_workflow

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "images/linux/scripts"))
import auditable  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ROOT / "tests/images"


def load_checks():
    spec = importlib.util.spec_from_file_location("image_checks", IMAGES / "image_checks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checks = load_checks()


def tar_of(*entries, pax=None):
    """A tar archive of (name, data or None for a directory, mode, uid, gid[, link target[, "sym"]]).

    A link target makes a hard link, or a symbolic link when followed by "sym". pax maps a
    name to its PAX records (as `docker export` writes xattrs).
    """
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data, mode, uid, gid, *link in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid = mode, uid, gid
            info.pax_headers = dict((pax or {}).get(name, {}))
            if link:
                info.type = tarfile.SYMTYPE if link[1:] == ["sym"] else tarfile.LNKTYPE
                info.linkname = link[0]
                tar.addfile(info)
            elif data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def stream(data):
    return io.BytesIO(data)


class ListFileTests(unittest.TestCase):
    def test_deny_list_covers_the_display_candidates(self):
        patterns = checks.deny_patterns((IMAGES / "display-packages.deny").read_text())
        for package in ["labwc", "wayvnc", "xserver-xorg-core", "tigervnc-standalone-server", "xwayland",
                        "libx11-6", "libgtk-3-0t64", "libgtk-4-1", "libwebkitgtk-6.0-4", "fonts-noto-cjk",
                        "libgl1-mesa-dri", "openbox", "firefox-esr"]:
            self.assertTrue(checks.denied({package}, patterns), package)

    def test_deny_list_spares_every_cli_package(self):
        patterns = checks.deny_patterns((IMAGES / "display-packages.deny").read_text())
        cli = {line.partition("#")[0].strip()
               for line in (ROOT / "images/linux/packages/cli.txt").read_text().splitlines()}
        self.assertEqual(checks.denied(cli - {""}, patterns), [])

    def test_setuid_allowlist_is_empty(self):
        # Decision Q7 (T12 §9 question 7, 2026-12-06): no setuid or setgid program.
        self.assertEqual(checks.setuid_allowlist((IMAGES / "setuid.allow").read_text()), {})

    def test_the_containerfile_strips_setuid_and_setgid_in_the_cli_layers(self):
        step = setuid_step()
        # In the package layer, after the install: no extra layer keeps the bits.
        package_run = os_cli_stage().split("\nRUN ", 2)[1]
        self.assertIn("apt-get install", package_run.split(step, 1)[0])
        self.assertIn("find / -xdev -type f -perm /6000 -print -exec chmod u-s,g-s {} +", step)
        self.assertLess(step.index("exit 1"), step.index("chmod u-s,g-s"))
        self.assertTrue(step.rstrip().endswith('test -z "$(find / -xdev -type f -perm /6000 -print -quit)"'))

    def test_secret_allowlist_is_valid(self):
        allowed = checks.secret_allowlist((IMAGES / "secrets.allow").read_text())
        self.assertTrue(all(path.startswith("/usr/lib/") for _, path in allowed))

    def test_malformed_lists_are_refused(self):
        cases = [
            (checks.deny_patterns, "labwc\n"),                          # no reason
            (checks.deny_patterns, "Labwc  # upper case\n"),
            (checks.deny_patterns, "labwc  # a\nlabwc  # b\n"),           # duplicate
            (checks.deny_patterns, "labwc wayvnc  # two fields\n"),
            (checks.setuid_allowlist, "0755 root:root /usr/bin/su  # no setuid bit\n"),
            (checks.setuid_allowlist, "4755 root /usr/bin/su  # no group\n"),
            (checks.setuid_allowlist, "4755 root:root usr/bin/su  # relative\n"),
            (checks.secret_allowlist, "token /usr/lib/x  # unknown rule\n"),
            (checks.secret_allowlist, "private-key lib/x  # relative\n"),
        ]
        for parse, text in cases:
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse(text)


def os_cli_stage():
    text = (ROOT / "images/linux/Containerfile").read_text()
    return text.split("FROM debian-base AS os-cli", 1)[1].split("\nFROM ", 1)[0]


def setuid_step():
    """The setuid part of the os-cli package RUN, from `known=(` to its last line."""
    run = os_cli_stage().split("\nRUN ", 2)[1]
    return run[run.index("known=("):run.index("\n#")]


# The 13 setuid and setgid files of Debian trixie and openssh-client (T12 §4.15).
KNOWN_SETUID = ["/usr/bin/chage", "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/expiry", "/usr/bin/gpasswd",
                "/usr/bin/mount", "/usr/bin/newgrp", "/usr/bin/passwd", "/usr/bin/ssh-agent", "/usr/bin/su",
                "/usr/bin/umount", "/usr/lib/openssh/ssh-keysign", "/usr/sbin/unix_chkpwd"]
SETGID = {"/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/ssh-agent", "/usr/sbin/unix_chkpwd"}


class StripSetuidStepTests(unittest.TestCase):
    """The Containerfile's own setuid step (decision Q7), run with bash on a scratch tree.

    `find /` is pointed at the tree and the paths it prints are made absolute again, so the
    step compares with its 13 known files unchanged. BSD find spells `-perm /6000` as `+6000`.
    """

    FIND = r"""find() {
    if [[ $1 != / ]]; then command find "$@"; return; fi
    shift
    local args=() arg
    for arg in "$@"; do [[ $arg == /6000 ]] && arg=$PERM_ANY; args+=("$arg"); done
    command find "$ROOT" "${args[@]}" | sed "s|^$ROOT||"
}
"""

    def run_step(self, root):
        gnu = subprocess.run(["find", str(root), "-maxdepth", "0", "-perm", "/6000"], capture_output=True)
        env = {**os.environ, "ROOT": str(root), "PERM_ANY": "/6000" if gnu.returncode == 0 else "+6000"}
        return subprocess.run(["bash", "-o", "errexit", "-o", "nounset", "-o", "pipefail", "-c",
                               self.FIND + setuid_step()], env=env, capture_output=True, encoding="utf-8")

    @staticmethod
    def make(root, path, mode):
        file = root / path.lstrip("/")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("#!/bin/sh\n")
        os.chown(file, -1, os.getgid())   # a setgid bit needs a group we are in
        os.chmod(file, mode)

    def tree(self, tmp, known):
        root = Path(tmp) / "root"
        self.make(root, "/usr/bin/true", 0o755)
        for path in known:
            self.make(root, path, 0o2755 if path in SETGID else 0o4755)
        return root

    @staticmethod
    def modes(root):
        return {"/" + p.relative_to(root).as_posix(): p.stat().st_mode & 0o7777
                for p in root.rglob("*") if p.is_file()}

    def test_the_step_names_the_known_files(self):
        listed = setuid_step().split(")", 1)[0].split("(", 1)[1].split()
        self.assertEqual([word for word in listed if word != "\\"], KNOWN_SETUID)

    def test_the_known_files_lose_both_bits_and_are_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp, KNOWN_SETUID)
            result = self.run_step(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(result.stdout.split()), KNOWN_SETUID)
            self.assertEqual(set(self.modes(root).values()), {0o755})

    def test_a_known_file_that_is_gone_is_no_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp, KNOWN_SETUID[1:])
            result = self.run_step(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(set(self.modes(root).values()), {0o755})

    def test_any_other_setuid_or_setgid_file_fails_before_anything_is_stripped(self):
        for extra, mode in (("/usr/bin/fusermount3", 0o4755), ("/usr/local/bin/tool", 0o2755)):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as tmp:
                root = self.tree(tmp, KNOWN_SETUID)
                self.make(root, extra, mode)
                result = self.run_step(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"T12 §4.15): {extra}\n", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.modes(root)[extra], mode)
                self.assertEqual(self.modes(root)["/usr/bin/su"], 0o4755)


class PackageTests(unittest.TestCase):
    STATUS = """Package: labwc
Status: install ok installed
Description: a compositor
 with a continuation line naming Package: fake

Package: xterm
Status: deinstall ok config-files

Package: weston
Status: purge ok not-installed

Package: git
Status: install ok installed
"""

    def test_dpkg_database_as_dpkg_query_lists_it(self):
        self.assertEqual(checks.dpkg_packages(self.STATUS), {"labwc", "xterm", "git"})

    def test_denied_matches_names_and_globs(self):
        found = checks.denied({"labwc", "libgtk-3-0t64", "git"}, ["labwc", "libgtk-3-0*", "weston"])
        self.assertEqual(found, [("labwc", "labwc"), ("libgtk-3-0t64", "libgtk-3-0*")])


def capability(*bits, effective=True):
    """vfs_cap_data revision 2 granting the given capability bits as a PAX record value."""
    permitted = sum(1 << bit for bit in bits)
    words = [0x0200_0000 | int(effective), permitted & 0xFFFF_FFFF, 0, permitted >> 32, 0]
    raw = b"".join(word.to_bytes(4, "little") for word in words)
    return {"SCHILY.xattr.security.capability": raw.decode("utf-8", "surrogateescape")}


class SetuidTests(unittest.TestCase):
    PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"
    GROUP = b"root:x:0:\nshadow:x:42:\n_ssh:x:101:\n"

    def scan(self, *extra):
        return checks.setuid_scan(stream(tar_of(
            ("etc", None, 0o755, 0, 0),
            ("etc/passwd", self.PASSWD, 0o644, 0, 0),
            ("etc/group", self.GROUP, 0o644, 0, 0),
            ("usr/bin/su", b"x", 0o4755, 0, 0),
            ("usr/bin/chage", b"x", 0o2755, 0, 42),
            ("usr/bin/ls", b"x", 0o755, 0, 0),
            ("var/mail", None, 0o2775, 0, 8),            # setgid directory: not a program
            *extra)))

    def test_scan_names_owner_and_group_from_the_image(self):
        self.assertEqual(self.scan(), [("/usr/bin/chage", "2755", "root", "shadow"),
                                       ("/usr/bin/su", "4755", "root", "root")])

    def test_new_changed_and_absent_entries(self):
        found = self.scan(("./usr/local/bin/helper", b"x", 0o4750, 0, 999),
                          ("usr/bin/su2", None, 0o4755, 0, 0, "usr/bin/su"))
        allowed = {"/usr/bin/su": ("4755", "root:root"), "/usr/bin/chage": ("2755", "root:root"),
                   "/usr/bin/gone": ("4755", "root:root")}
        unexpected, absent = checks.compare_setuid(found, allowed)
        self.assertEqual([path for path, *_ in unexpected],
                         ["/usr/bin/chage", "/usr/bin/su2", "/usr/local/bin/helper"])
        self.assertIn(("/usr/local/bin/helper", "4750", "root", "999"), unexpected)
        self.assertEqual(absent, ["/usr/bin/gone"])

    def test_file_capabilities_are_found(self):
        # #176 review: cap_setuid+ep without any setuid bit used to pass.
        archive = tar_of(("etc/passwd", self.PASSWD, 0o644, 0, 0),
                         ("usr/bin/ping", b"x", 0o755, 0, 0), ("usr/local/bin/up", b"x", 0o755, 0, 0),
                         ("usr/bin/ls", b"x", 0o755, 0, 0),
                         pax={"usr/bin/ping": capability(13), "usr/local/bin/up": capability(7, 6)})
        scan = checks.privilege_scan(stream(archive))
        self.assertEqual(scan["setuid"], [])
        self.assertEqual(scan["capabilities"], [("/usr/bin/ping", "cap_net_raw+pe"),
                                                ("/usr/local/bin/up", "cap_setgid,cap_setuid+pe")])
        self.assertEqual((scan["files"], scan["passwd"]), (4, True))
        self.assertEqual(checks.describe_capability(b"\x00"), "malformed:00")
        self.assertEqual(checks.describe_capability(
            capability(40, effective=False)["SCHILY.xattr.security.capability"].encode(
                "utf-8", "surrogateescape")), "cap_checkpoint_restore+p")

    def run_setuid(self, archive, caps_allow="", *extra):
        with tempfile.TemporaryDirectory() as tmp:
            allow, caps = Path(tmp) / "setuid.allow", Path(tmp) / "capabilities.allow"
            allow.write_text("4755 root:root /usr/bin/su  # fixture\n")
            caps.write_text(caps_allow)
            return subprocess.run([sys.executable, str(IMAGES / "image_checks.py"), "setuid", "--allow",
                                   str(allow), *extra], input=archive, capture_output=True, timeout=60)

    def run_real_allowlist(self, archive):
        return subprocess.run([sys.executable, str(IMAGES / "image_checks.py"), "setuid", "--allow",
                               str(IMAGES / "setuid.allow"), "--min-files", "1"],
                              input=archive, capture_output=True, timeout=60)

    def test_the_real_allowlist_fails_any_setuid_or_setgid_file(self):
        # T12 §9 question 7: with the allowlist empty, su with its Debian
        # setuid bit (or a setgid bit) fails the scan; without it, it passes.
        for mode in (0o4755, 0o2755):
            archive = tar_of(("etc/passwd", self.PASSWD, 0o644, 0, 0), ("etc/group", self.GROUP, 0o644, 0, 0),
                             ("usr/bin/su", b"x", mode, 0, 0), ("usr/bin/ls", b"x", 0o755, 0, 0))
            result = self.run_real_allowlist(archive)
            out = result.stdout.decode()
            self.assertEqual(result.returncode, 1, out + result.stderr.decode())
            self.assertIn("NOT ALLOWED", out)
        clean = tar_of(("etc/passwd", self.PASSWD, 0o644, 0, 0), ("etc/group", self.GROUP, 0o644, 0, 0),
                       ("usr/bin/su", b"x", 0o755, 0, 0))
        result = self.run_real_allowlist(clean)
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())

    def test_cli_fails_on_a_capability_unless_allowlisted(self):
        archive = tar_of(("etc/passwd", self.PASSWD, 0o644, 0, 0), ("etc/group", self.GROUP, 0o644, 0, 0),
                         ("usr/bin/su", b"x", 0o4755, 0, 0), ("usr/bin/ping", b"x", 0o755, 0, 0),
                         pax={"usr/bin/ping": capability(13)})
        result = self.run_setuid(archive, "", "--min-files", "1")
        out = result.stdout.decode()
        self.assertEqual(result.returncode, 1, out + result.stderr.decode())
        self.assertIn("capability cap_net_raw+pe /usr/bin/ping  NOT ALLOWED", out)
        self.assertIn("ANDROMEDA_TEST_SETUID_FAILED", out)
        result = self.run_setuid(archive, "/usr/bin/ping cap_net_raw+pe  # fixture\n", "--min-files", "1")
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
        self.assertIn("capabilities=1 unexpected=0", result.stdout.decode())

    def test_an_empty_or_truncated_filesystem_is_refused(self):
        # #176 review: an empty tar passed with files=0.
        for archive, extra, message in [
            (tar_of(), [], "no /etc/passwd"),
            (tar_of(("etc/passwd", self.PASSWD, 0o644, 0, 0)), [], "fewer than 1000"),
        ]:
            with self.subTest(message=message):
                result = self.run_setuid(archive, "", *extra)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr.decode())

    def test_the_repository_capability_allowlist_is_empty(self):
        text = (IMAGES / "capabilities.allow").read_text()
        self.assertEqual(checks.capability_allowlist(text), {})
        with self.assertRaisesRegex(ValueError, "not cap_x"):
            checks.capability_allowlist("/usr/bin/x setuid  # no\n")


KEY_BODY = b"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" * 2


class SecretTests(unittest.TestCase):
    def rules(self, *entries):
        findings, _ = checks.secret_scan(stream(tar_of(*entries)))
        return [(rule, path) for rule, path, _ in findings]

    def test_private_keys_need_key_material(self):
        pem = b"-----BEGIN PRIVATE KEY-----\n" + KEY_BODY + b"\n-----END PRIVATE KEY-----\n"
        in_js = b'const k = "-----BEGIN RSA PRIVATE KEY-----\\n' + KEY_BODY + b'\\n";'
        parser = b'if (line === "-----BEGIN RSA PRIVATE KEY-----") { parse(); }'
        encrypted = (b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n"
                     + KEY_BODY)
        self.assertEqual(self.rules(("a.pem", pem, 0o600, 0, 0), ("b.js", in_js, 0o644, 0, 0),
                                    ("c.js", parser, 0o644, 0, 0), ("d.key", encrypted, 0o600, 0, 0)),
                         [("private-key", "/a.pem"), ("private-key", "/b.js"), ("private-key", "/d.key")])

    def test_tokens_by_prefix_and_not_lookalikes(self):
        content = {
            "gh": b"token=ghp_" + b"a1" * 18,
            "aws": b"AKIAIOSFODNN7EXAMPLE",
            "ant": b"sk-ant-api03-" + b"x" * 40,
            "oai": b"sk-proj-" + b"a" * 20 + b"T3BlbkFJ" + b"b" * 20,
            "goog": b'"AIza' + b"B" * 35 + b'"',
            "npm": b"//registry.npmjs.org/:npm_" + b"A" * 36 + b"\n",
            "canary": b"sk-test-ANDROMEDA-CANARY-3f9a8b7c",
            "clean": b"npm_config_cache ghp_short AKIAshort AIzaShort sk-ant-docs-placeholder",
        }
        found = self.rules(*[(name, data, 0o644, 0, 0) for name, data in content.items()])
        self.assertEqual(found, sorted([("andromeda-canary", "/canary"), ("anthropic-key", "/ant"),
                                        ("aws-access-key-id", "/aws"), ("github-token", "/gh"),
                                        ("google-api-key", "/goog"), ("npm-token", "/npm"),
                                        ("openai-key", "/oai")]))

    def test_paths_and_npmrc(self):
        found = self.rules(
            ("srv/repo/.git", None, 0o755, 0, 0), ("srv/repo/.git/config", b"[core]", 0o644, 0, 0),
            ("etc/ssh/ssh_host_ed25519_key", b"x", 0o600, 0, 0), ("root/.ssh/id_ed25519", b"x", 0o600, 0, 0),
            ("root/.ssh/id_ed25519.pub", b"ssh-ed25519 AAAA", 0o644, 0, 0),
            ("root/.docker/config.json", b"{}", 0o600, 0, 0), ("root/.bash_history", b"ls", 0o600, 0, 0),
            ("etc/machine-id", b"0123456789abcdef0123456789abcdef\n", 0o444, 0, 0),
            ("var/lib/dbus/machine-id", b"", 0o444, 0, 0),
            ("root/.npmrc", b"//registry.npmjs.org/:_authToken=abc\n", 0o600, 0, 0),
            ("usr/lib/npm/lib/auth.js", b"const key = `${registry}:_authToken=`", 0o644, 0, 0))
        self.assertEqual(found, sorted([
            ("credential-file", "/root/.docker/config.json"), ("git-metadata", "/srv/repo/.git"),
            ("machine-id", "/etc/machine-id"), ("npm-auth", "/root/.npmrc"),
            ("shell-history", "/root/.bash_history"), ("ssh-host-key", "/etc/ssh/ssh_host_ed25519_key"),
            ("ssh-private-key-file", "/root/.ssh/id_ed25519")]))

    def test_a_match_across_chunks_is_found(self):
        data = b"x" * 1000 + b"AKIAIOSFODNN7EXAMPLE" + b"y" * 1000
        with mock.patch.object(checks, "CHUNK", 1010), mock.patch.object(checks, "OVERLAP", 64):
            self.assertEqual(self.rules(("blob", data, 0o644, 0, 0)), [("aws-access-key-id", "/blob")])

    def test_cli_reports_hash_prefixes_and_applies_the_allowlist(self):
        token = b"ghp_" + b"Z9" * 18
        archive = tar_of(("etc/passwd", b"root:x:0:0::/root:/bin/sh\n", 0o644, 0, 0),
                         ("usr/lib/x/libfoo.so.1", token, 0o644, 0, 0), ("opt/app/leak", token, 0o644, 0, 0))
        with tempfile.TemporaryDirectory() as tmp:
            allow = Path(tmp) / "secrets.allow"
            allow.write_text("github-token /usr/lib/*/libfoo.so.*  # fixture\n"
                             "private-key /nowhere  # unused\n")
            result = subprocess.run([sys.executable, str(IMAGES / "image_checks.py"), "secrets", "--allow",
                                     str(allow), "--min-files", "3"], input=archive, capture_output=True,
                                    timeout=60)
        out = result.stdout.decode()
        self.assertEqual(result.returncode, 1, out + result.stderr.decode())
        self.assertIn("github-token: /opt/app/leak (sha256 ", out)
        self.assertNotIn("libfoo", out)
        self.assertNotIn(token.decode(), out)
        self.assertIn("allowance private-key /nowhere matched nothing", out)
        self.assertIn("ANDROMEDA_TEST_SECRET_SCAN_FAILED files=3 findings=1 allowed=1", out)

    def test_every_layer_and_the_configuration_are_scanned(self):
        # #176 review: a key one layer adds and the next deletes still ships
        # with the image, and build arguments end up in the history.
        token = b"ghp_" + b"Q7" * 18
        layers = [tar_of(("etc/passwd", b"root:x:0:0::/root:/bin/sh\n", 0o644, 0, 0),
                         ("opt/app/leak", token, 0o644, 0, 0)),
                  tar_of(("opt/app/.wh.leak", b"", 0o644, 0, 0))]
        config = {"config": {"Env": ["TOKEN=" + token.decode()]},
                  "history": [{"created_by": "RUN x"}, {"created_by": "RUN rm /opt/app/leak"}]}
        with tarfile.open(fileobj=stream(saved_image(layers, config))) as saved:
            findings, files, passwd = checks.secret_scan_image(saved)
        self.assertEqual([(rule, path, where) for rule, path, _, where in findings],
                         [("github-token", "/opt/app/leak", "layer 0"),
                          ("github-token", "<image configuration>", "config")])
        self.assertEqual((files, passwd), (2, True))
        # The merged filesystem, as `docker export` gives it, has no such file.
        merged, _ = checks.secret_scan(stream(tar_of(("etc/passwd", b"x", 0o644, 0, 0))))
        self.assertEqual(merged, [])

    def test_an_empty_filesystem_is_refused(self):
        result = subprocess.run([sys.executable, str(IMAGES / "image_checks.py"), "secrets"],
                                input=tar_of(), capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("no /etc/passwd", result.stderr.decode())


def saved_image(layers, config):
    """A `docker image save` archive of the given layer tars and configuration."""
    names = [f"blobs/layer{n}" for n in range(len(layers))]
    files = dict(zip(names, layers))
    files["blobs/config"] = json.dumps(config).encode()
    files["manifest.json"] = json.dumps([{"Config": "blobs/config", "Layers": names}]).encode()
    return tar_of(*[(name, data, 0o644, 0, 0) for name, data in files.items()])


def layer_tar(files):
    return tar_of(*[(name, data, 0o644, 0, 0) for name, data in files.items()])


class LayerTests(unittest.TestCase):
    HISTORY = [
        {"created_by": "# debian.sh --arch 'arm64' out/ 'trixie'"},
        {"created_by": "ENV LANG=C.UTF-8", "empty_layer": True},
        {"created_by": "RUN /bin/bash -c apt-get update # buildkit"},
        {"created_by": "COPY /opt/node /usr/lib/andromeda/node # buildkit"},
        {"created_by": "COPY /out/ / # buildkit"},
        {"created_by": "RUN /bin/bash -c andromedad --check # buildkit"},
        {"created_by": 'ENTRYPOINT ["/usr/bin/andromeda-init"]', "empty_layer": True},
    ]

    def archive(self, history=None):
        layers = {f"blobs/{n}": layer_tar({f"f{n}": bytes(range(256)) * (n + 1) * 40}) for n in range(5)}
        layers["blobs/1"] = gzip.compress(layers["blobs/1"])          # one stored gzip blob
        config = {"architecture": "arm64", "config": {"Labels": {"io.andromeda.profile": "cli"}},
                  "history": history or self.HISTORY}
        files = dict(layers, **{"blobs/config": json.dumps(config).encode(),
                                "manifest.json": json.dumps([{"Config": "blobs/config",
                                                              "Layers": sorted(layers)}]).encode()})
        return tarfile.open(fileobj=stream(layer_tar(files)))

    def test_report_names_the_last_copy_as_the_andromeda_layer(self):
        with self.archive() as tar:
            report = checks.layer_report(tar)
        self.assertEqual((report["profile"], report["arch"], report["layers"]), ("cli", "arm64", 5))
        self.assertEqual(report["andromeda_layer"], 3)
        self.assertEqual(report["per_layer"][3]["created_by"], "COPY /out/ / # buildkit")
        self.assertEqual(report["andromeda_layer_bytes"], report["per_layer"][3]["compressed_bytes"])
        self.assertEqual(report["compressed_bytes"], sum(l["compressed_bytes"] for l in report["per_layer"]))
        self.assertEqual(report["compression"], "gzip-6 for plain layers")
        self.assertTrue(all(l["uncompressed_bytes"] > l["compressed_bytes"] for l in report["per_layer"]))

    def test_budget(self):
        with self.archive() as tar:
            report = checks.layer_report(tar)
        budget = {"compressed_bytes": 10**9, "uncompressed_bytes": 10**9, "max_layers": 4,
                  "andromeda_layer_bytes": 1}
        self.assertEqual([key for key, _, _ in checks.over_budget(report, budget)],
                         ["layers", "andromeda_layer_bytes"])
        with self.assertRaisesRegex(ValueError, "max_layers"):
            checks.over_budget(report, {"compressed_bytes": 1})

    def test_the_repository_budget_has_every_limit(self):
        budget = tomllib.loads((ROOT / "tests/footprint/budgets.toml").read_text())["image"]["cli"]
        self.assertEqual(checks.over_budget({key: 0 for key, _ in checks.LIMITS}, budget), [])

    def test_history_must_explain_every_layer(self):
        for history, message in [(self.HISTORY[:-2], "history entries"),
                                 ([dict(h, created_by="RUN x") for h in self.HISTORY], "no COPY")]:
            with self.subTest(message=message), self.archive(history) as tar, \
                    self.assertRaisesRegex(ValueError, message):
                checks.layer_report(tar)


LOCK = {"node": {"version": "24.23.0"}, "lisa": {"version": "0.34.0"}}
DOC = "usr/share/doc"
NOTICES = DOC + "/andromeda/third-party"
LISA_DIR = "usr/lib/andromeda/lisa"
LISA_PKG = LISA_DIR + "/node_modules/@oratis/lisa"


def andromeda_binary(*extra):
    return elf([(b".dep-v0", dep_v0(("andromeda-cli", "0.1.0", "local"), ("serde", "1.0.0", "crates.io"),
                                    ("toml_writer", "1.2.0", "crates.io"), ("syn", "2.0.0", "crates.io", "build"),
                                    *extra))])


def image_files(drop=(), **replace):
    """A small image filesystem with everything check_sbom() looks at; replace or drop by path."""
    files = {
        "var/lib/dpkg/status": b"Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n"
                               b"Package: libfoo1\nStatus: install ok installed\nVersion: 1:2.0-1\n\n"
                               b"Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n",
        DOC + "/bash/copyright": b"bash copyright",
        DOC + "/libfoo1": ("bash", "sym"),                       # a doc directory shared through a link
        DOC + "/andromeda/LICENSE": b"Apache License 2.0",
        NOTICES + "/rust.html": b'<li data-crate="serde@1.0.0">serde 1.0.0</li>\n'
                                b'<li data-crate-unlinked="toml_writer@1.2.0">toml_writer 1.2.0</li>',
        NOTICES + "/node/LICENSE": b"Node.js licence",
        "usr/lib/andromeda/node/LICENSE": b"Node.js licence",
        NOTICES + "/npm.txt": b"# name\tversion\tlicence\tpath\n"
                              b"andromeda-lisa-runtime\t0.34.0\tApache-2.0\t.\n"
                              b"@oratis/lisa\t0.34.0\tMIT\tnode_modules/@oratis/lisa\n"
                              b"a\t1.0.0\tISC\tnode_modules/a\n",
        # integrations/lisa/runtime/, as npm ci installs it (T11 §4.2.1).
        LISA_DIR + "/package.json": b'{"name": "andromeda-lisa-runtime", "version": "0.34.0", "private": true}',
        LISA_PKG + "/package.json": b'{"name": "@oratis/lisa", "version": "0.34.0"}',
        LISA_DIR + "/node_modules/a/package.json": b'{"name": "a", "version": "1.0.0"}',
        LISA_DIR + "/node_modules/a/lib/package.json": b'{"type": "module"}',
        "usr/bin/andromeda": andromeda_binary(),
        "usr/bin/andromedad": andromeda_binary(),
        "usr/bin/andromeda-sandbox": andromeda_binary(),
        "usr/bin/andromeda-tool": b"not one of the checked binaries",
    }
    files.update(replace)
    entries = []
    for path, content in files.items():
        if path in drop:
            continue
        if isinstance(content, tuple):
            entries.append((path, None, 0o777, 0, 0, *content))
        else:
            entries.append((path, content, 0o755, 0, 0))
    return tar_of(*entries)


def spdx(drop=()):
    components = [("deb", "bash", "5.2-1"), ("deb", "libfoo1", "1:2.0-1"), ("generic", "node", "24.23.0"),
                  ("npm", "@oratis/lisa", "0.34.0"), ("npm", "a", "1.0.0"), ("cargo", "andromeda-cli", "0.1.0"),
                  ("cargo", "serde", "1.0.0"), ("cargo", "toml_writer", "1.2.0"), ("", "no-purl", "1")]
    return {"spdxVersion": "SPDX-2.3", "packages": [
        {"name": name, "versionInfo": version,
         "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:{kind}/x/{name}@{version}"}]
         if kind else []}
        for kind, name, version in components if (name, version) not in drop]}


class SbomTests(unittest.TestCase):
    """T12-6: SBOM content and licence notices (T12 §4.13)."""

    def check(self, files=None, document=None, lock=LOCK):
        facts = checks.image_facts(stream(files or image_files()))
        return {name: absent for name, (_, absent) in checks.check_sbom(facts, document or spdx(), lock).items()}

    def test_a_complete_image_passes(self):
        result = self.check()
        self.assertEqual(result, {name: [] for name in result})
        self.assertEqual(len(result), 10)

    def test_each_gap_is_named(self):
        cases = [
            (dict(document=spdx(drop={("libfoo1", "1:2.0-1")})), "dpkg in SBOM", ["libfoo1 1:2.0-1"]),
            (dict(document=spdx(drop={("a", "1.0.0")})), "npm in SBOM", ["a 1.0.0"]),
            (dict(document=spdx(drop={("toml_writer", "1.2.0")})), "Rust in SBOM", ["toml_writer 1.2.0"]),
            (dict(lock={"node": {"version": "24.1.0"}, "lisa": {"version": "0.34.0"}}), "Node in SBOM",
             ["node 24.1.0"]),
            (dict(files=image_files(**{NOTICES + "/rust.html": b'<li data-crate="serde@1.0.0">'})),
             "Rust notice", ["toml_writer 1.2.0"]),
            (dict(files=image_files(**{NOTICES + "/npm.txt": b"@oratis/lisa\t0.34.0\tMIT\t.\na\t1.0.0\t\tx\n"})),
             "npm notice", ["a 1.0.0"]),
            (dict(files=image_files(drop={DOC + "/bash/copyright"})), "Debian copyright",
             ["bash: no /usr/share/doc/bash/copyright", "libfoo1: no /usr/share/doc/libfoo1/copyright"]),
        ]
        for kwargs, name, absent in cases:
            with self.subTest(check=name):
                result = self.check(**kwargs)
                self.assertEqual(result[name], absent)
                self.assertEqual([n for n, a in result.items() if a], [name])
        result = self.check(files=image_files(**{NOTICES + "/node/LICENSE": b"other"}))
        self.assertEqual([n for n, a in result.items() if a], ["Node notice"])
        result = self.check(files=image_files(**{"usr/bin/andromeda": elf([(b".text", b"x")])}))
        self.assertEqual(result["Rust in SBOM"], ["andromeda: no cargo auditable data"])
        result = self.check(files=image_files(**{LISA_PKG + "/package.json": b'{"name": "@oratis/lisa", '
                                                                            b'"version": "0.33.0"}'}))
        self.assertTrue(result["LISA in SBOM"])
        # LISA where the daemon looks for it, not elsewhere (#391: the old
        # lisa/<version> layout left preflight without a package.json).
        result = self.check(files=image_files(drop={LISA_PKG + "/package.json"},
                                              **{LISA_DIR + "/0.34.0/package.json":
                                                 b'{"name": "@oratis/lisa", "version": "0.34.0"}'}))
        self.assertTrue(result["LISA in SBOM"])

    def test_an_unreviewed_crate_cannot_pass_as_not_compiled_in(self):
        # #183 review: any crate the binaries record used to pass once rust.html
        # listed it as unlinked, which rust-licenses.py did for every one.
        files = image_files(**{
            "usr/bin/andromedad": andromeda_binary(("linked-but-unlisted", "0.3.0", "crates.io")),
            NOTICES + "/rust.html": b'<li data-crate="serde@1.0.0">serde 1.0.0</li>\n'
                                    b'<li data-crate-unlinked="toml_writer@1.2.0">toml_writer 1.2.0</li>\n'
                                    b'<li data-crate-unlinked="linked-but-unlisted@0.3.0">x</li>'})
        document = spdx()
        document["packages"].append({"name": "linked-but-unlisted", "versionInfo": "0.3.0", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:cargo/linked-but-unlisted@0.3.0"}]})
        result = self.check(files=files, document=document)
        self.assertEqual(result["Rust notice"], ["linked-but-unlisted 0.3.0"])
        # A reviewed crate outside its series is not reviewed either.
        files = image_files(**{
            "usr/bin/andromedad": andromeda_binary(("toml_writer", "2.0.0", "crates.io")),
            NOTICES + "/rust.html": b'<li data-crate="serde@1.0.0">serde 1.0.0</li>\n'
                                    b'<li data-crate-unlinked="toml_writer@1.2.0">toml_writer 1.2.0</li>\n'
                                    b'<li data-crate-unlinked="toml_writer@2.0.0">toml_writer 2.0.0</li>'})
        document = spdx()
        document["packages"].append({"name": "toml_writer", "versionInfo": "2.0.0", "externalRefs": [
            {"referenceType": "purl", "referenceLocator": "pkg:cargo/toml_writer@2.0.0"}]})
        self.assertEqual(self.check(files=files, document=document)["Rust notice"], ["toml_writer 2.0.0"])

    def test_unknown_npm_licences_and_missing_binaries_fail(self):
        result = self.check(files=image_files(**{
            NOTICES + "/npm.txt": b"@oratis/lisa\t0.34.0\tMIT\t.\na\t1.0.0\tUNKNOWN\tnode_modules/a\n"}))
        self.assertEqual(result["npm notice"], ["a 1.0.0"])
        result = self.check(files=image_files(drop={"usr/bin/andromedad", "usr/bin/andromeda-sandbox"}))
        self.assertEqual(result["Rust in SBOM"], ["/usr/bin/andromedad is missing",
                                                  "/usr/bin/andromeda-sandbox is missing"])
        self.assertEqual(self.check(files=image_files(drop={"usr/bin/andromeda-init"}))["Rust in SBOM"], [])

    def test_the_reviewed_list_parses(self):
        reviewed = auditable.unlinked_reviewed(auditable.UNLINKED.read_text())
        self.assertEqual(reviewed["hashbrown"], "0.17")
        self.assertTrue(auditable.is_reviewed("toml_writer", "1.2.0+spec-1.1.0", reviewed))
        self.assertFalse(auditable.is_reviewed("hashbrown", "0.16.1", reviewed))
        self.assertFalse(auditable.is_reviewed("hashbrown", "0.170.0", reviewed))
        for text in ["x 1\n", "x 1.2  # patch level\n", "x 1  # a\nx 2  # b\n"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                auditable.unlinked_reviewed(text)

    def test_links_resolve_like_the_image(self):
        links = {"/usr/share/doc/a": "b", "/usr/share/doc/b": "/usr/share/doc/c", "/x": "/x"}
        self.assertEqual(checks.resolve("/usr/share/doc/a/copyright", links), "/usr/share/doc/c/copyright")
        with self.assertRaisesRegex(ValueError, "loop"):
            checks.resolve("/x/y", links)


# A stand-in `docker` for the shell scripts: it answers like a booted cli
# container (or, with FAKE_INIT=absent, like an image without andromeda-init;
# with FAKE_DAEMON=absent, like one whose init cannot start andromedad yet and
# says so in its log; with FAKE_HELPER=absent, like one whose helper never
# listens and whose container stops) and logs every call to
# $FAKE_DOCKER_STATE/log. Other knobs:
#   FAKE_STEP5=started|refused|refused-once|failed  what init logs for step 5
#       on each start: andromedad started (the default with FAKE_DAEMON=present),
#       #214's refusal (the default with FAKE_DAEMON=absent), that refusal on
#       the first start only and another failure after it, another failure
#   FAKE_GENERATION=absent  andromedad does not make step 8's harness link (before #274)
#   FAKE_LATE_DAEMON=process|socket  after the first restart, andromedad runs,
#       or its socket is there
#   FAKE_PS_SEQUENCE='["lines", ...]'  the n-th `ps` in a container adds the
#       n-th entry (the helper's startup selfcheck); while entries are left,
#       `docker diff` shows the selfcheck's probe directory under /var/tmp
#   FAKE_PROC_STATUS='{"<pid>": {"<field>": "<value>"}}'  /proc/<pid>/status
#   FAKE_PROC_LIMITS='{"<pid>": {"<row>": "<soft> <hard> <units>"}}'  /proc/<pid>/limits
#   FAKE_STAT='{"<path>": "<type>|<mode>|<owner>|<group>"}'  stat answers
#   FAKE_APT_VERDICT='<line>'  what item 11's change in the container prints
#       (`applied <generation> <codes>`, `asked <approval>`, `no-package-step
#       <part>`, `problem <text>`); `applied 2 -` by default, as a real run
#       prints it: under full principal separation the operator's change is
#       allowed outright (T02 §4.10 row 3), and with the package channel
#       available it has no package_next_start finding
#   FAKE_APT_AT=restart  the change leaves the package for the next start
#       (package_next_start): not installed until the restart, whose
#       andromeda-init installs it; by default the apply installs it, as in CI
#   FAKE_APT_BASELINE=installed  the package is there before the change
#   FAKE_APT_RESTART=missing  not installed after the restart that follows the change
#   FAKE_APT_RESTART_REPORT=listed|unlisted|stale|failed|absent  andromeda-init's
#       packages-apply.json at that restart: it installed the package, or not,
#       names another build id, failed, or is missing (by default it installed
#       the package exactly when the change left it for the next start)
#   FAKE_APT_UPDATED=installed  the image item 11 builds already has the package
#   FAKE_APT_IMAGE=missing  not installed in the container of that image
#   FAKE_APT_REPORT=stale|failed|absent  andromeda-init's packages-apply.json there
#   FAKE_PACKAGES_TOML='<text>'  the current generation's packages.toml (absent if unset)
#   FAKE_BUILD_FAIL=1  docker build fails
#   FAKE_DOCTOR=crash|garbage|audit|identity  how `andromeda --json doctor`
#       goes wrong (it answers its T10-6 report otherwise)
#   FAKE_OWNER_ISOLATION=nft|landlock_port|none  explain.owner_isolation in
#       GET /v2/posture (absent: an andromedad before Q3, release item 36)
#   FAKE_LISA_DIRECT=starts|silent|home|no_version  `lisa` in the container starts
#       one, does not name `andromeda chat`, leaves /root/.lisa, or
#       `lisa --version` answers another version
#   FAKE_CHAT=stopped|silent|page|rebound|cut|lingers|agent|lisa  an emergency
#       stop (exit 9); `chat` names no command; her page is an error; another
#       Host is served; the pipe breaks; a pipe outlives its connection; that
#       account is let in
#   FAKE_CHAT_READY=<n>  LISA is ready at the n-th `andromeda chat` (1 by default)
#   FAKE_GEN_ROUTE=absent|broken  andromedad does not serve /v2/generations
#       yet: `gen` exits 7 (404); or the CLI fails (exit 1)
# The doctor checks a running container still skips, in the order the run
# reports them (sorted), each a pending step with its reason (#245).
DOCTOR_PENDING = ",".join("DOCTOR_" + name for name in
                          ["APPROVALS", "DISK", "POSTURE_LISA_WEB", "SANDBOX"])

FAKE_DOCKER = r'''#!PYTHON
import io, json, os, sys, tarfile

args = sys.argv[1:]
state = os.environ["FAKE_DOCKER_STATE"]
with open(os.path.join(state, "log"), "a") as log:
    log.write(" ".join(args) + "\n")
env = os.environ.get


def count(name, add=0):
    """A counter in the state directory, bumped by `add`."""
    path = os.path.join(state, name)
    value = (int(open(path).read()) if os.path.exists(path) else 0) + add
    if add:
        open(path, "w").write(str(value))
    return value


stops = count("stops")


def say(text="", status=0):
    sys.stdout.write(text)
    sys.exit(status)


HOME = "/var/lib/andromeda"
STAT = {
    HOME: "directory|755|andromeda|andromeda", HOME + "/VERSION": "regular file|644|andromeda|andromeda",
    HOME + "/kernel": "directory|700|andromeda|andromeda",
    HOME + "/generations": "directory|700|andromeda|andromeda",
    HOME + "/harness.d": "directory|755|andromeda|andromeda",
    HOME + "/harness": "symbolic link|777|andromeda|andromeda",
    HOME + "/lisa": "directory|3770|andromeda|lisa",
    HOME + "/logs": "directory|750|andromeda|andromeda-operators",
    HOME + "/cache": "directory|755|andromeda|andromeda",
    HOME + "/workspace": "directory|2775|agent|andromeda-ws",
    "/run/andromeda": "directory|755|andromeda|andromeda",
    "/run/andromeda/andromedad.sock": "socket|666|andromeda|andromeda",
    "/run/andromeda/spawner.sock": "socket|600|andromeda|andromeda",
    "/run/andromeda-sandbox": "directory|700|root|root", "/run/user/1000": "directory|700|agent|agent",
    "/workspace": "directory|2775|agent|andromeda-ws", "/var/lib/andromeda-sandbox": "directory|700|root|root",
}
STAT.update(json.loads(env("FAKE_STAT", "{}")))
PASSWD ={"andromeda": "andromeda:x:950:950::/nonexistent:/usr/sbin/nologin",
          "lisa": "lisa:x:951:951::/var/lib/andromeda/lisa/.home:/usr/sbin/nologin",
          "agent": "agent:x:1000:1000::/workspace/.home:/bin/bash"}
GROUPS = {"andromeda": 950, "lisa": 951, "andromeda-operators": 952, "andromeda-ws": 953, "agent": 1000}
MEMBER_OF = {"andromeda": "andromeda lisa andromeda-ws", "lisa": "lisa andromeda-ws",
             "agent": "agent andromeda-ws"}
PS = """    1     0     0 /usr/bin/andromeda-init
    7     1     0 /usr/bin/andromeda-sandbox spawner
    9     7     0 /proc/self/exe apt-worker --config /etc/andromeda/andromedad.toml
    8     1   950 /usr/bin/andromedad --config /etc/andromeda/andromedad.toml
   21     7   951 /usr/lib/andromeda/node/bin/node /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js serve
   40     0     0 ps -eo pid=,ppid=,uid=,args=
"""
DAEMON = env("FAKE_DAEMON", "present") == "present"
if not DAEMON:
    # andromeda-init steps 1-4 only: no andromedad, nothing it makes.
    gone = ("/usr/bin/andromedad", "/usr/lib/andromeda/node/bin/node")
    PS = "".join(line + "\n" for line in PS.splitlines() if line.split()[3] not in gone)
    for path in [HOME + "/VERSION", HOME + "/harness", "/run/andromeda/andromedad.sock"]:
        del STAT[path]
# Step 8's link: only once andromedad activates generations (T04-4, #274).
GENERATION = DAEMON and env("FAKE_GENERATION", "present") == "present"
if DAEMON and not GENERATION:
    del STAT[HOME + "/harness"]
HELPER = env("FAKE_HELPER", "present") == "present"
LATE = env("FAKE_LATE_DAEMON") if stops else None
if LATE == "process":
    PS += "   80     1   950 /usr/bin/andromedad --config /etc/andromeda/andromedad.toml\n"
SEQUENCE = json.loads(env("FAKE_PS_SEQUENCE", "[]"))
NONE = "0" * 16
PROC_STATUS = {
    "7": {"CapInh": NONE, "CapPrm": "00000000000000e0", "CapEff": "00000000000000e0",
          "CapBnd": "00000000000000e0", "CapAmb": NONE, "NoNewPrivs": "1"},
    "9": {"CapInh": NONE, "CapPrm": NONE, "CapEff": NONE, "CapBnd": "000000008000011b", "CapAmb": NONE,
          "NoNewPrivs": "1"},
}
# andromedad as the launcher leaves it (T06-15).
PROC_STATUS["8"] = {"CapInh": NONE, "CapPrm": NONE, "CapEff": NONE, "CapBnd": "000001ffffffffff", "CapAmb": NONE,
                    "NoNewPrivs": "1", "Groups": "951 953 "}
for pid, fields in json.loads(env("FAKE_PROC_STATUS", "{}")).items():
    PROC_STATUS.setdefault(pid, {}).update(fields)
PROC_LIMITS = {"8": {"Max core file size": "0 0 bytes", "Max open files": "65536 65536 files"}}
for pid, rows in json.loads(env("FAKE_PROC_LIMITS", "{}")).items():
    PROC_LIMITS.setdefault(pid, {}).update(rows)
# #214's line, as andromeda-init logs it.
REFUSAL = ('andromeda-init: StartFailed("andromedad", "starting andromedad as the kernel account goes through '
           '`andromeda-sandbox run` with the kernel-daemon profile, whose launch spec needs T06-15 (not available '
           'in this build)")\n')


def logs(name):
    """What andromeda-init logs on each start of the container."""
    step5 = env("FAKE_STEP5", "started" if DAEMON else "refused")
    out = ""
    for n in range(count("starts-" + name)):
        out += 'andromeda-init: Started("helper", 7)\n'
        if step5 == "started":
            out += 'andromeda-init: Started("andromedad", 8)\n'
        elif step5 == "refused" or (step5 == "refused-once" and n == 0):
            out += REFUSAL + 'andromeda-init: Holding("cannot start andromedad: ...")\n'
        else:  # andromedad fails some other way
            out += ('andromeda-init: StartFailed("andromedad", "No such file or directory (os error 2)")\n'
                    'andromeda-init: Holding("cannot start andromedad: No such file or directory (os error 2)")\n')
    return out


command = args[0]
if args[:2] == ["image", "inspect"]:
    say("linux/arm64\n" if "--format" in args else "[]\n", 0 if env("FAKE_IMAGE", "present") == "present" else 1)
if command == "logs":
    say(logs(args[-1]))
if command in ("restart", "start"):
    count("starts-" + args[-1], 1)
if command == "restart":
    count("restarts-" + args[-1], 1)
if command == "build":
    sys.stdin.read()
    build_arg = [a for a in args if a.startswith("BUILD_ID=")][0].split("=", 1)[1]
    open(os.path.join(state, "build-id"), "w").write(build_arg)
    say("sha256:0123\n", 1 if env("FAKE_BUILD_FAIL") else 0)
if args[:2] == ["image", "rm"]:
    say()
if command in ("create", "rm", "start") or args[:2] == ["volume", "rm"]:
    say()
if args[:2] == ["volume", "create"]:
    say(args[-1] + "\n")
if command in ("restart", "stop"):
    count("stops", 1)
    say()
if args[:2] == ["image", "save"]:
    sys.stdout.buffer.write(open(env("FAKE_SAVE"), "rb").read())
    sys.exit(0)
if command == "cp":
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        data = open(env("FAKE_DPKG_STATUS"), "rb").read()
        info = tarfile.TarInfo("status")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    sys.stdout.buffer.write(buffer.getvalue())
    sys.exit(0)
if command == "export":
    sys.stdout.buffer.write(open(env("FAKE_EXPORT"), "rb").read())
    sys.exit(0)
APT = "hello"
BUILD_ID = "20261213.1"


def built():
    """The BUILD_ID of the image item 11 built."""
    return open(os.path.join(state, "build-id")).read()


def restarted_since_the_change(name):
    applied = os.path.join(state, "applied-" + name)
    return os.path.exists(applied) and count("restarts-" + name) > int(open(applied).read())


def has_package(name):
    """Whether dpkg has item 11's package in that container."""
    if name.endswith("-b"):  # the container of the image item 11 built
        return env("FAKE_APT_IMAGE") != "missing"
    if not os.path.exists(os.path.join(state, "applied-" + name)):
        return env("FAKE_APT_BASELINE") == "installed"
    if restarted_since_the_change(name):
        return env("FAKE_APT_RESTART") != "missing"
    # Installed by the apply, or left for the next start (package_next_start).
    return env("FAKE_APT_AT") != "restart"


if command == "run" and "--entrypoint" in args and args[args.index("--entrypoint") + 1] == "dpkg-query":
    has = env("FAKE_APT_UPDATED") == "installed"
    say("install ok installed" if has else "", 0 if has else 1)
if command == "run":
    if "--detach" in args:
        count("starts-" + args[args.index("--name") + 1], 1)
        say("0123abcd\n")
    init = env("FAKE_INIT")
    say("", 0 if init == "present" or (init == "noexec" and "-e" in args) else 1)
if command == "inspect":
    fmt = args[args.index("--format") + 1]
    if "Healthcheck" in fmt:
        say(env("FAKE_HEALTHCHECK", '{"Test":["CMD","/usr/bin/andromeda","--quiet","whoami"]}') + "\n")
    if "Health.Status" in fmt:
        say(env("FAKE_HEALTH", "healthy") + "\n")
    if "Running" in fmt:
        say("true\n" if HELPER else "false\n")
    if "ExitCode" in fmt:
        # andromeda-init's status on docker stop (T04 §4.11): andromedad's,
        # or 143 (128 + TERM) when it never ran.
        say(env("FAKE_STOP_EXIT", "0" if DAEMON else "143") + "\n")
    say("0\n")
if command == "diff":
    if env("FAKE_DIFF_FAIL"):
        sys.stderr.write("Error response from daemon: diff failed\n")
        sys.exit(1)
    probe = "C /var/tmp\nA /var/tmp/andromeda-probe-1\n" if count("ps-" + args[-1]) < len(SEQUENCE) else ""
    say("C /run\nA /run/andromeda\nC /tmp\nA /tmp/x\nC /var\nC /var/lib\n" + probe + env("FAKE_DIFF_EXTRA", ""))
if command == "exec":
    rest, user = args[1:], "root"
    if rest[0] == "-i":
        rest = rest[1:]
    if rest[0] == "-u":
        user, rest = rest[1], rest[2:]
    name, cmd = rest[0], rest[1:]
    DIRECT, CHAT = env("FAKE_LISA_DIRECT", ""), env("FAKE_CHAT", "")
    if cmd == ["lisa"]:
        sys.stderr.write("lisa: not started." + ("" if DIRECT == "silent" else " Run: andromeda chat") + "\n")
        sys.exit(0 if DIRECT == "starts" else 2)
    if cmd == ["test", "-e", "/root/.lisa"]:
        say("", 0 if DIRECT == "home" else 1)
    if cmd == ["lisa", "--version"]:
        say("0.0.2\n" if DIRECT == "no_version" else env("FAKE_LISA_VERSION") + "\n")
    if cmd == ["andromeda", "chat"]:
        if CHAT == "stopped":
            sys.exit(9)
        if count("chats", 1) < int(env("FAKE_CHAT_READY", "1")):
            sys.stderr.write("error: LISA is not ready (it is starting)\n")
            sys.exit(1)
        say("LISA is ready.\n" + ("" if CHAT == "silent" else "  docker exec -i <container> andromeda chat pipe\n"))
    if cmd == ["andromeda", "chat", "pipe"]:
        if user != "root" and CHAT != user:
            sys.exit(4)
        # As LISA answers: at the end of the request's head, then she closes.
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            byte = sys.stdin.buffer.read(1)
            if not byte:
                sys.exit(0)
            head += byte
        if CHAT == "cut":
            sys.stderr.write("error: the connection to LISA broke\n")
            sys.exit(1)
        ours = b"Host: 127.0.0.1:5757\r\n" in head
        if ours and CHAT != "page" or CHAT == "rebound":
            say("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n\r\n<!doctype html><html></html>")
        say("HTTP/1.1 " + ("403 Forbidden" if not ours else "500 Oops") + "\r\n\r\n{}")
    ISOLATION = env("FAKE_OWNER_ISOLATION", "")
    if cmd[:2] == ["/usr/bin/python3", "-"]:
        sys.stdin.read()
        verdict = env("FAKE_APT_VERDICT", "applied 2 -")
        if verdict.startswith("applied"):
            open(os.path.join(state, "applied-" + name), "w").write(str(count("restarts-" + name)))
        say(verdict + "\n")
    if cmd[:2] == ["/usr/bin/python3", "-c"] and "image.json" in cmd[2]:
        say((built() if name.endswith("-b") else BUILD_ID) + "\n")
    if cmd[:3] == ["dpkg-query", "-W", "-f"]:
        has = has_package(name)
        say("install ok installed" if has else "", 0 if has else 1)
    if cmd == ["cat", HOME + "/generations/current"]:
        say("1\n")
    if cmd == ["test", "-e", HOME + "/harness/packages.toml"]:
        say("", 0 if env("FAKE_PACKAGES_TOML") is not None else 1)
    if cmd == ["cat", HOME + "/harness/packages.toml"]:
        say(env("FAKE_PACKAGES_TOML", ""))
    if cmd == ["cat", "/run/andromeda/packages-apply.json"]:
        if name.endswith("-b"):  # the start of the image item 11 built
            report, own, listed = env("FAKE_APT_REPORT", ""), built(), True
        else:  # the restart after the change
            report, own = env("FAKE_APT_RESTART_REPORT", ""), BUILD_ID
            listed = {"listed": True, "unlisted": False}.get(report, env("FAKE_APT_AT") == "restart")
        if report == "absent":
            sys.stderr.write("cat: /run/andromeda/packages-apply.json: No such file or directory\n")
            sys.exit(1)
        say(json.dumps({"build_id": "20261101.9" if report == "stale" else own, "installed": [APT] if listed else [],
                        "failed": [{"name": APT, "error": "x"}] if report == "failed" else []}))
    m2 = env("FAKE_M2") == "1"
    if cmd[:3] == ["andromeda", "--quiet", "whoami"]:
        say("", 0 if DAEMON else 1)
    if cmd[:2] == ["test", "-S"]:
        say("", 0 if HELPER and cmd[2] == "/run/andromeda/spawner.sock" else 1)
    if cmd[:2] == ["test", "-L"] and cmd[2] == HOME + "/harness":
        say("", 0 if GENERATION else 1)
    if cmd == ["test", "-e", "/run/andromeda/andromedad.sock"]:
        say("", 0 if DAEMON or LATE == "socket" else 1)
    if cmd[0] == "andromeda" and cmd[-1] == "--help":
        if env("FAKE_CLI_CRASH"):
            sys.stderr.write("thread 'main' panicked at src/main.rs:1:1\n")
            sys.exit(101)
        known = True if cmd[1] == "doctor" else m2
        if not known:
            sys.stderr.write(f"error: unrecognized subcommand '{cmd[1]}'\n")
        say("", 0 if known else 2)
    if cmd[:3] == ["andromeda", "--json", "gen"] and env("FAKE_GEN_ROUTE") == "absent":
        sys.stderr.write("error: andromedad does not serve this yet (404 not_found)\n")
        sys.exit(7)
    if cmd[:3] == ["andromeda", "--json", "gen"] and env("FAKE_GEN_ROUTE") == "broken":
        sys.stderr.write("error: cannot read andromedad's answer\n")
        sys.exit(1)
    if cmd[:4] == ["andromeda", "--json", "gen", "list"]:
        say('{"current":1,"good":1,"pinned":[]}\n')
    if cmd == ["andromeda", "audit", "verify"]:
        say()
    if cmd[:4] == ["andromeda", "--json", "audit", "query"]:
        say(json.dumps([{"kind": "daemon.stopping", "seq": n} for n in range(stops)]) + "\n")
    if cmd == ["andromeda", "--json", "doctor"]:
        # T10-6's report: offline (exit 3) without andromedad; with it, a
        # fresh container whose only failure is the missing provider key.
        doctor = env("FAKE_DOCTOR", "")
        if doctor == "crash":
            sys.stderr.write("thread 'main' panicked at src/main.rs:1:1\n")
            sys.exit(101)
        if doctor == "garbage":
            say("not json\n", 8)
        checks = [{"name": name, "status": "pass", "message": ""}
                  for name in ("daemon", "api_version", "identity", "audit")]
        if not DAEMON:
            checks[0]["status"] = "fail"
            offline = {"socket_exists": False, "andromedad_check": {"exit_code": 0, "output": ""},
                       "startup_failure": None}
            if doctor == "check_failed":
                offline["andromedad_check"]["exit_code"] = 78
            if doctor == "started_and_failed":
                offline["startup_failure"] = {"step": 5, "code": "x"}
            say(json.dumps({"health": None, "offline": offline, "checks": checks[:1]}) + "\n", 3)
        # GET /v2/services is served (#266): its services check answers; the
        # sandbox one waits for the spawner in its components.
        checks.append({"name": "services", "status": "pass", "message": ""})
        pending = ["sandbox", "approvals", "disk", "operator_tty"]
        if doctor == "posture_not_served":
            pending.append("posture")
        # GET /v2/models/providers is served (#453): a fresh container has
        # no key, so it fails; a skip or a pass is not what the image gives.
        if doctor == "providers_skipped":
            pending.append("providers")
        else:
            checks.append({"name": "providers",
                           "status": "pass" if doctor == "providers_passed" else "fail",
                           "message": ""})
        checks += [{"name": name, "status": "skip", "message": ""} for name in pending]
        if doctor == "audit":
            checks[3]["status"] = "fail"
        if doctor == "identity":
            checks[2]["status"] = "warn"
        if doctor == "unexplained_skip":
            checks.append({"name": "stopped", "status": "skip", "message": ""})
        # The posture is served (startup step 7): its checks, two of which
        # fail in a default container until their steps land.
        if doctor != "posture_not_served":
            checks += [{"name": "posture.boundary", "status": "pass", "message": ""},
                       # The egress proxy runs: cooperative without
                       # CAP_NET_ADMIN, a warning (T07 §4.2).
                       {"name": "posture.egress",
                        "status": "fail" if doctor == "egress_uncontrolled" else "warn", "message": ""},
                       # Q3 (release item 36): fails while nothing closes
                       # LISA's owner port; with a mechanism, T07 raises no
                       # reason and doctor passes it, naming the mechanism
                       # (T10-6, #458).
                       {"name": "posture.lisa_web",
                        "status": "pass"
                        if ISOLATION in ("nft", "landlock_port") and doctor != "lisa_web_reachable"
                        else "fail", "message": ""},
                       {"name": "posture.harness", "status": "warn", "message": ""}]
        say(json.dumps({"health": {}, "checks": checks}) + "\n", 8)
    if cmd[0] == "curl" and cmd[-1] == "http://localhost/v2/posture":
        # T07's posture: explain.owner_isolation when FAKE_OWNER_ISOLATION
        # names one (an older andromedad has no such field).
        say(json.dumps({"explain": {"owner_isolation": ISOLATION} if ISOLATION else {}}) + "\n")
    if cmd[:2] == ["andromeda", "--json"]:
        say("{}\n")
    if cmd == ["id", "-u", "andromeda"]:
        say("950\n")
    if cmd[0] == "ps":
        if cmd == ["ps", "-eo", "args="]:
            say("andromeda-init\n" + ("andromeda chat pipe\n" if CHAT == "lingers" else ""))
        n = count("ps-" + name, 1) - 1
        say(PS + (SEQUENCE[n] if n < len(SEQUENCE) else "") + env("FAKE_PS_EXTRA", ""))
    if cmd[:2] == ["getent", "passwd"]:
        say(PASSWD[cmd[2]] + "\n")
    if cmd[:2] == ["getent", "group"]:
        say(f"{cmd[2]}:x:{GROUPS[cmd[2]]}:\n")
    if cmd[:2] == ["id", "-nG"]:
        say(MEMBER_OF[cmd[2]] + "\n")
    if cmd[:2] == ["id", "-g"]:
        say(PASSWD[cmd[2]].split(":")[3] + "\n")
    if cmd[:2] == ["id", "-G"]:
        say(" ".join(str(GROUPS[group]) for group in MEMBER_OF[cmd[2]].split()) + "\n")
    if cmd[0] == "sh":
        say()
    if cmd[0] == "stat":
        known = [path for path in cmd[3:] if path in STAT]
        say("".join(f"{path}|{STAT[path]}\n" for path in known), 0 if len(known) == len(cmd[3:]) else 1)
    if cmd[0] == "readlink":
        links = {"/workspace": HOME + "/workspace"} if "single" in name else {HOME + "/workspace": "/workspace"}
        say(links.get(cmd[1], "") + "\n", 0 if cmd[1] in links else 1)
    if cmd[0] == "cat" and cmd[1].startswith("/proc/") and cmd[1].endswith("/limits"):
        rows = PROC_LIMITS.get(cmd[1].split("/")[2], {})
        say("Limit                     Soft Limit           Hard Limit           Units     \n"
            + "".join(f"{row:<26}" + "".join(f"{v:<21}" for v in values.split()) + "\n"
                      for row, values in rows.items()))
    if cmd[0] == "cat" and cmd[1].startswith("/proc/"):
        fields = PROC_STATUS.get(cmd[1].split("/")[2], {})
        say("Name:\tandromeda-sandb\nUmask:\t0022\nState:\tS (sleeping)\n"
            + "".join(f"{field}:\t{value}\n" for field, value in fields.items()))
    if cmd[0] == "cat":
        say(json.dumps({"name": "lisa", "version": env("FAKE_LISA_VERSION")}))
sys.stderr.write("fake docker: unexpected call: " + " ".join(args) + "\n")
sys.exit(99)
'''


class ScriptTests(unittest.TestCase):
    """The tests/images shell scripts, run against FAKE_DOCKER."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        docker = self.state / "bin/docker"
        docker.parent.mkdir()
        docker.write_text(FAKE_DOCKER.replace("PYTHON", sys.executable, 1))
        docker.chmod(0o755)
        lock = tomllib.loads((ROOT / "integrations/lisa/lisa.lock.toml").read_text())
        self.env = dict(os.environ, PATH=f"{docker.parent}{os.pathsep}{os.environ['PATH']}",
                        PYTHON=sys.executable, FAKE_DOCKER_STATE=str(self.state), FAKE_INIT="present",
                        FAKE_LISA_VERSION=lock["lisa"]["version"], ANDROMEDA_TEST_PREFIX="unit",
                        ANDROMEDA_BOOT_DEADLINE_ARMED="1", FAKE_DAEMON="present")
        # The image once every boot step has landed, checked as hard as it will be.
        self.complete = {"ANDROMEDA_BOOT_WAITING": "none", "FAKE_DAEMON": "present",
                         "FAKE_APT_VERDICT": "applied 2 -"}

    def run_script(self, name, *args, **env):
        return subprocess.run([str(IMAGES / name), *args], capture_output=True, text=True,
                              env=dict(self.env, **env), timeout=120)

    def run_waiting(self, *args, **env):
        """test-container-boot.sh as it was while step 5 waited for T06-15:
        a copy with WAITING_DAEMON=T06-15 restored, and an image without
        andromedad by default. The tripwire for a waiting step that has
        landed stays tested once no real step waits for it."""
        return self.run_with_waiting({"DAEMON": "T06-15"}, *args, **dict({"FAKE_DAEMON": "absent"}, **env))

    def run_with_waiting(self, entries, *args, **env):
        """A copy of test-container-boot.sh with `entries` ({step: task})
        restored in its WAITING_* table, beside the original so its
        libraries resolve."""
        script = (IMAGES / "test-container-boot.sh").read_text()
        waiting = script
        for step, task in entries.items():
            # Each entry is there exactly once and takes the task.
            waiting, replaced = re.subn(rf"(?m)^WAITING_{step}=''$", f"WAITING_{step}={task}", waiting)
            self.assertEqual(replaced, 1, f"WAITING_{step}")
        self.assertNotEqual(waiting, script)
        copy = IMAGES / f".test-container-boot-waiting-{os.getpid()}.sh"
        copy.write_text(waiting)
        copy.chmod(0o755)
        self.addCleanup(copy.unlink, missing_ok=True)
        merged = dict(self.env)
        merged.update(env)
        return subprocess.run([str(copy), *args], capture_output=True, text=True, env=merged, timeout=120)

    def calls(self):
        return (self.state / "log").read_text().splitlines()

    def forget(self):
        """A fresh FAKE_DOCKER: no calls, no starts, stops or ps counted."""
        for path in self.state.iterdir():
            if path.is_file():
                path.unlink()

    def test_boot_is_pending_without_andromeda_init(self):
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_INIT="absent")
        self.assertEqual(result.returncode, 77, result.stderr)
        self.assertIn("ANDROMEDA_TEST_CONTAINER_BOOT_PENDING reason=no-andromeda-init", result.stdout)
        self.assertIn("T04-7", result.stderr)
        self.assertFalse([call for call in self.calls() if call.startswith(("volume create", "run --detach"))])

    def test_the_stop_status_matches_whether_andromedad_ran(self):
        # #214 re-review: init exits with andromedad's status, or 128 + TERM
        # (143) when andromedad never ran (T04 §4.11). While DAEMON waited,
        # 143 was expected and exit 0 pending, so 0 then hid a failure. Now
        # that step 5 has landed, only 0 passes.
        result = self.run_waiting("andromeda:cli-amd64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ANDROMEDA_TEST_STOP_EXIT_PENDING reason=T06-15:no-andromedad", result.stdout)
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_STOP_OK")
        self.assertNotIn("STOP_EXIT_PENDING", result.stdout)
        runs = [
            ("waiting", "0", lambda **env: self.run_waiting("andromeda:cli-amd64", **env)),
            ("landed", "143", lambda **env: self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **env)),
            ("complete", "143", lambda **env: self.run_script("test-container-boot.sh", "andromeda:cli-amd64",
                                                               **self.complete, **env)),
        ]
        for name, code, run in runs:
            with self.subTest(run=name, code=code):
                self.forget()
                result = run(FAKE_STOP_EXIT=code)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"exited with status {code} on docker stop", result.stderr)

    def test_boot_asserts_the_daemon_now_that_step_5_has_landed(self):
        # T04-7: andromeda-init starts andromedad through the launcher, so the
        # image's boot is checked hard: whoami within the start budget
        # (G-A3/container-start, enforced), healthy, exactly one andromedad
        # as the kernel account, its socket where T04 puts it, and doctor's
        # online branch (T10-6). Only the checks doctor skips because
        # andromedad does not serve them yet, and the M1 CLI's missing
        # commands, are pending.
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for item in ["INIT", "STARTUP", "HEALTH", "PROCESSES", "ACCOUNTS", "STATE_LAYOUT", "WORKSPACE",
                     "STATELESS", "LISA_VERSION", "RESTART", "LISA_DIRECT", "CHAT", "STOP"]:
            self.assertRegex(result.stdout, rf"(?m)^ANDROMEDA_TEST_{item}_OK")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_DAEMON_OK andromedad_uid=950$")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_STARTUP_OBSERVED form=container seconds=[0-9.]+ "
                                        r"budget_seconds=5$")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_DOCTOR_OK status=8$")
        self.assertNotIn("_PENDING reason=T06-15", result.stdout)
        self.assertNotIn("STATE_LAYOUT_HARNESS", result.stdout)
        self.assertIn("ANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL image=andromeda:cli-amd64 pending="
                      "RESTART_GENERATION,AUDIT_VERIFY," + DOCTOR_PENDING + ",STOP_AUDIT\n", result.stdout)
        # Item 11 is a hard check: the package step (#378, #380) has landed,
        # and the operator's change is allowed outright (T02 §4.10 row 3).
        self.assertIn("ANDROMEDA_TEST_APT_PACKAGES_OK package=hello generation=2 asked=no installed_at=apply "
                      "findings=-\n", result.stdout)
        self.assertNotIn("APT_PACKAGES_PENDING", result.stdout)
        calls = self.calls()
        # The socket T04 §4.4 names, checked as a 0666 socket.
        self.assertTrue(any("/run/andromeda/andromedad.sock" in c and " stat " in f" {c} " for c in calls),
                        [c for c in calls if "andromedad.sock" in c])
        # andromedad's capability sets, groups and limits (#278 review).
        for path in ("/proc/8/status", "/proc/8/limits"):
            self.assertTrue(any(c.endswith(f"-a cat {path}") for c in calls), path)
        # An image that does not start andromedad now fails.
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_DAEMON="absent")
        self.assertEqual(result.returncode, 1, result.stdout)
        # Step 8 has landed (#274): an image without the harness link fails.
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_GENERATION="absent")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("/var/lib/andromeda/harness is missing", result.stderr)

    def test_the_generation_entry_cannot_outlive_step_8(self):
        # While WAITING_GENERATION waited for #274 the link was pending; once
        # andromedad made it, the entry had outlived its step and the run
        # failed. Kept on a copy with the entry restored.
        waiting = {"GENERATION": "T04-4"}
        result = self.run_with_waiting(waiting, "andromeda:cli-amd64", FAKE_GENERATION="absent")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ANDROMEDA_TEST_STATE_LAYOUT_HARNESS_PENDING reason=T04-4:no-generation-step\n", result.stdout)
        self.forget()
        result = self.run_with_waiting(waiting, "andromeda:cli-amd64")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("/var/lib/andromeda/harness exists, yet WAITING_GENERATION is set (T04-4)", result.stderr)

    def test_boot_while_step_5_waited(self):
        # The image before T04-7 (#214): init steps 1-4 and the helper, no
        # andromedad until T06-15 landed. What waits is pending with its
        # reason, never OK, and the run is PARTIAL; doctor (T10-6) takes its
        # offline branch. Kept on a copy with WAITING_DAEMON restored
        # (run_waiting): the waiting machinery stays tested for the next
        # step that waits.
        result = self.run_waiting("andromeda:cli-amd64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_DOCTOR_OK status=3$")
        for item in ["INIT", "PROCESSES", "ACCOUNTS", "STATE_LAYOUT", "WORKSPACE", "STATELESS", "LISA_VERSION",
                     "RESTART", "STOP"]:
            self.assertRegex(result.stdout, rf"(?m)^ANDROMEDA_TEST_{item}_OK")
        pending = {
            "STARTUP": "T06-15:no-andromedad", "HEALTH": "T06-15:health-check-asks-andromedad",
            "DAEMON": "T06-15:init-step-5", "STATE_LAYOUT_DAEMON": "T06-15:no-andromedad",
            "RESTART_GENERATION": "T06-15:no-andromedad", "AUDIT_VERIFY": "T06-15:no-andromedad",
            "CHAT": "T06-15:no-andromedad", "STOP_EXIT": "T06-15:no-andromedad",
            "STOP_AUDIT": "T06-15:no-andromedad",
        }
        for item, reason in pending.items():
            self.assertRegex(result.stdout, rf"(?m)^ANDROMEDA_TEST_{item}_PENDING reason={reason}$")
            self.assertNotRegex(result.stdout, rf"(?m)^ANDROMEDA_TEST_{item}_OK")
        self.assertNotIn("ANDROMEDA_STARTUP_OBSERVED", result.stdout)
        self.assertNotIn("CONTAINER_BOOT_OK", result.stdout)
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL image=andromeda:cli-amd64 "
                                        r"pending=STARTUP,HEALTH,DAEMON,STATE_LAYOUT_DAEMON,RESTART_GENERATION,"
                                        r"AUDIT_VERIFY,CHAT,STOP_EXIT,STOP_AUDIT,APT_PACKAGES$")
        self.assertIn("ANDROMEDA_TEST_APT_PACKAGES_PENDING reason=T06-15:no-andromedad\n", result.stdout)
        calls = self.calls()
        # Nothing asks andromedad while it waits, but doctor (offline).
        asked = [c.split(maxsplit=2)[2] for c in calls if c.startswith("exec") and c.split()[2:3] == ["andromeda"]]
        self.assertEqual(set(asked), {"andromeda --json doctor"})
        # The tripwires: init's log on each of the four starts (the restart
        # included), and no andromedad socket after the boot or before the stop.
        self.assertEqual(len([c for c in calls if c.startswith("logs unit-boot-")]), 5)
        self.assertEqual(len([c for c in calls if c.endswith("test -e /run/andromeda/andromedad.sock")]), 2)
        stop = calls.index(next(c for c in calls if c.startswith("stop ")))
        self.assertTrue(calls[stop - 1].endswith("test -e /run/andromeda/andromedad.sock"), calls[stop - 1])
        # The capability sets of the helper (pid 7) and the apt worker (pid 9).
        for pid in (7, 9):
            self.assertTrue(any(c.endswith(f"-a cat /proc/{pid}/status") for c in calls), pid)

    def test_boot_passes_once_every_step_has_landed_and_cleans_up(self):
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **self.complete)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for item in ["INIT", "STARTUP", "HEALTH", "PROCESSES", "DAEMON", "ACCOUNTS", "STATE_LAYOUT", "WORKSPACE",
                     "STATELESS", "LISA_VERSION", "RESTART", "DOCTOR", "STOP", "APT_PACKAGES"]:
            self.assertRegex(result.stdout, rf"(?m)^ANDROMEDA_TEST_{item}_OK")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_DOCTOR_OK status=8$")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_STARTUP_OBSERVED form=container seconds=[0-9.]+ "
                                        r"budget_seconds=5$")
        # The M1 CLI has no gen list or audit commands, and doctor still skips
        # what andromedad does not serve yet: all pending, so PARTIAL.
        self.assertIn("PARTIAL image=andromeda:cli-amd64 pending=RESTART_GENERATION,AUDIT_VERIFY," + DOCTOR_PENDING
                      + ",STOP_AUDIT", result.stdout)
        calls = self.calls()
        started = {call.split("--name ")[1].split()[0] for call in calls if call.startswith("run --detach")}
        volumes = {call.split()[-1] for call in calls if call.startswith("volume create")}
        # a, the single-volume and the fresh container, and item 11's
        # container of the image it built, on a's volumes.
        self.assertEqual(len(started), 4)
        self.assertEqual(len(volumes), 5)
        for name in started:
            self.assertTrue(any(call.startswith("rm") and name in call for call in calls), name)
        for name in volumes:
            self.assertIn(f"volume rm --force {name}", calls)
        built = [call.split(" -t ")[1].split()[0] for call in calls if call.startswith("build ")]
        self.assertEqual(len(built), 1)
        self.assertIn(f"image rm --force {built[0]}", calls)

    def test_reaching_lisa_from_the_host(self):
        """LISA_DIRECT and CHAT: each thing that can be wrong fails the run
        and is named; a LISA that takes a while is waited for."""
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_CHAT_READY="3")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_LISA_DIRECT_OK version=")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_TEST_CHAT_OK seconds=[0-9.]+ page_bytes=\d+$")
        calls = self.calls()
        self.assertEqual(len([c for c in calls if c.endswith("-a andromeda chat")]), 3)
        for account in ("agent", "lisa"):
            self.assertTrue([c for c in calls if c.startswith(f"exec -i -u {account} ")], account)
        cases = [
            ({"FAKE_LISA_DIRECT": "starts"}, "`lisa` in unit-boot-"),
            ({"FAKE_LISA_DIRECT": "silent"}, "does not say how to reach the supervised LISA"),
            ({"FAKE_LISA_DIRECT": "home"}, "made /root/.lisa"),
            ({"FAKE_LISA_DIRECT": "no_version"}, "`lisa --version` does not name"),
            ({"FAKE_CHAT": "stopped"}, "`andromeda chat` exited 9"),
            ({"FAKE_CHAT": "silent"}, "does not say what to run on the host"),
            ({"FAKE_CHAT": "page"}, "her page did not come back: 'HTTP/1.1 500 Oops'"),
            ({"FAKE_CHAT": "rebound"}, "a request naming another host was answered 'HTTP/1.1 200 OK', not 403"),
            ({"FAKE_CHAT": "cut"}, "chat pipe exited 1"),
            ({"FAKE_CHAT": "lingers"}, "a `chat pipe` outlived its connection"),
            ({"FAKE_CHAT": "agent"}, "`andromeda chat pipe` as agent exited 0, expected 4"),
            ({"FAKE_CHAT": "lisa"}, "`andromeda chat pipe` as lisa exited 0, expected 4"),
        ]

        def run(case):
            # A state directory of its own: these run side by side.
            state = self.state / "-".join(*case[0].items())
            state.mkdir()
            return self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_DOCKER_STATE=str(state),
                                   **case[0])

        with ThreadPoolExecutor(4) as pool:
            for (env, needle), result in zip(cases, pool.map(run, cases)):
                with self.subTest(env=env):
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(needle, result.stderr)
                    self.assertNotIn("CONTAINER_BOOT_OK", result.stdout)

    # --- item 11: an [[apt]] package outlives the root filesystem ------------------

    def boot_fails(self, needle, **env):
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **env)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(needle, result.stderr)
        self.assertNotIn("CONTAINER_BOOT_OK", result.stdout)
        return result

    def test_apt_packages_restart_and_image_change(self):
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **self.complete)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ANDROMEDA_TEST_APT_PACKAGES_OK package=hello generation=2 asked=no installed_at=apply "
                      "findings=-\n", result.stdout)
        calls = self.calls()
        # The change went in through the container's Python, with the
        # current generation as its base and packages.toml naming hello.
        change = next(c for c in calls if " /usr/bin/python3 - /run/andromeda/andromedad.sock " in c)
        _, base, content = change.rsplit(" ", 2)
        self.assertEqual(base, "1")
        self.assertEqual(base64.b64decode(content).decode(), 'schema = 1\n\n[[apt]]\nname = "hello"\n')
        # Restarted, then an image of another BUILD_ID started on a's volumes.
        build = next(c for c in calls if c.startswith("build "))
        self.assertIn("--network none", build)
        self.assertIn("BUILD_ID=20261213.1-item11-", build)
        b = next(c for c in calls if c.startswith("run --detach --name unit-boot-") and "-b " in c)
        self.assertIn("unit-boot-", b.split()[-1])
        self.assertTrue(b.split()[-1].endswith("-updated"), b)
        for volume in ("-a-state:/var/lib/andromeda", "-a-ws:/workspace"):
            self.assertIn(volume, b)
        # a stops after the build and before b starts: never two on the volumes.
        built_at, b_at = calls.index(build), calls.index(b)
        self.assertTrue(any(c.startswith("stop ") and c.endswith("-a") for c in calls[built_at:b_at]))

    def test_apt_packages_keeps_the_manifest_it_finds(self):
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64",
                                 FAKE_PACKAGES_TOML='schema = 1\n\n[[apt]]\nname = "jq"\n', **self.complete)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        change = next(c for c in self.calls() if " /usr/bin/python3 - " in c)
        self.assertEqual(base64.b64decode(change.rsplit(" ", 1)[1]).decode(),
                         'schema = 1\n\n[[apt]]\nname = "jq"\n\n[[apt]]\nname = "hello"\n')
        self.boot_fails("cannot make item 11's packages.toml",
                        FAKE_PACKAGES_TOML='schema = 1\n[[apt]]\nname = "hello"\n', **self.complete)

    def test_apt_packages_left_for_the_next_start(self):
        # The package channel unavailable: the change leaves the package for
        # the next start (package_next_start), so the restart's andromeda-init
        # installs it; container b proves the reinstall again.
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **dict(
            self.complete, FAKE_APT_AT="restart", FAKE_APT_VERDICT="applied 2 package_next_start"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ANDROMEDA_TEST_APT_PACKAGES_OK package=hello generation=2 asked=no installed_at=restart "
                      "findings=package_next_start\n", result.stdout)

    def test_apt_packages_installed_where_the_validation_said(self):
        # No package_next_start, yet the apply left the package for the next
        # start (a package step deferring with the channel available); and
        # package_next_start, yet the apply installed it. Both fail, though
        # the restart and container b would install the package all the same.
        self.boot_fails("item 11's package was installed at restart (the apply did not install it), yet its "
                        "validation findings (-) have no package_next_start, which says apply",
                        **dict(self.complete, FAKE_APT_AT="restart", FAKE_APT_VERDICT="applied 2 -"))
        result = self.boot_fails("item 11's package was installed at apply (the apply installed it), yet its "
                                 "validation findings (package_next_start) have package_next_start, which says "
                                 "restart", **dict(self.complete, FAKE_APT_VERDICT="applied 2 package_next_start"))
        self.assertIn("the package channel changed between the propose", result.stderr)
        # It fails before the image change.
        self.assertFalse(any(c.startswith("build ") for c in self.calls()))
        # Another finding beside it counts too.
        self.boot_fails("have no package_next_start", **dict(
            self.complete, FAKE_APT_AT="restart", FAKE_APT_VERDICT="applied 2 package_network"))
        self.forget()
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **dict(
            self.complete, FAKE_APT_AT="restart", FAKE_APT_VERDICT="applied 2 package_network,package_next_start"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_partial(self, result):
        """Exit 0, never OK: the last line is _PARTIAL."""
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.splitlines()[-1].startswith("ANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL "),
                        result.stdout)

    def test_apt_packages_pending_while_the_package_step_waits(self):
        # The table before #378 and #380, on a copy: the apply of the approved
        # change refused not_wired, by the applier or by its package part.
        for part in ("applier", "packages"):
            self.forget()
            result = self.run_with_waiting({"PACKAGE_STEP": "T08-10"}, "andromeda:cli-amd64", FAKE_DAEMON="present",
                                           FAKE_APT_VERDICT=f"no-package-step {part}")
            self.assert_partial(result)
            self.assertIn(f"ANDROMEDA_TEST_APT_PACKAGES_PENDING reason=T08-10:no-package-step:{part}\n",
                          result.stdout)
            self.assertIn("APT_PACKAGES", result.stdout.splitlines()[-1])
            self.assertFalse(any(c.startswith("build ") for c in self.calls()))

    def test_apt_packages_entries_never_outlive_their_steps(self):
        # On a copy with the entry restored: the change applied while
        # WAITING_PACKAGE_STEP is set.
        self.forget()
        result = self.run_with_waiting({"PACKAGE_STEP": "T08-10"}, "andromeda:cli-amd64", FAKE_DAEMON="present",
                                       FAKE_APT_VERDICT="applied 2 -")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("the package change applied, yet WAITING_PACKAGE_STEP is set", result.stderr)
        self.assertIn("clear WAITING_PACKAGE_STEP", result.stderr)
        self.assertNotIn("CONTAINER_BOOT_OK", result.stdout)

    def test_apt_packages_a_change_that_asks_fails(self):
        # Under full principal separation the operator's change is allowed
        # outright (T02 §4.10 row 3); one that asks is not this posture's, so
        # it fails, waiting entry or not, instead of being approved.
        self.boot_fails("item 11's change asks a person (approval a1)", **dict(self.complete, FAKE_APT_VERDICT="asked a1"))
        self.forget()
        result = self.run_with_waiting({"PACKAGE_STEP": "T08-10"}, "andromeda:cli-amd64", FAKE_DAEMON="present",
                                       FAKE_APT_VERDICT="asked a1")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("T02 §4.10 row 3", result.stderr)
        self.assertIn("approve the change (andromeda approvals)", result.stderr)

    def test_apt_packages_fails_once_the_steps_are_cleared(self):
        # Cleared in the script itself (#378, #380), not only by
        # ANDROMEDA_BOOT_WAITING=none.
        self.boot_fails("andromedad has no package step", FAKE_DAEMON="present",
                        FAKE_APT_VERDICT="no-package-step applier")
        self.boot_fails("andromedad has no package step", **dict(self.complete, FAKE_APT_VERDICT="no-package-step packages"))
        self.boot_fails("item 11's change failed: POST /v2/changes/c1/apply applied generation 2 unverified "
                        "(verification_unrecovered)", **dict(self.complete, FAKE_APT_VERDICT=(
                            "problem POST /v2/changes/c1/apply applied generation 2 unverified "
                            "(verification_unrecovered): packages.present: not installed")))
        self.boot_fails("item 11's change gave no verdict", **dict(self.complete, FAKE_APT_VERDICT="huh"))
        # A verdict of the approval path this test no longer takes.
        self.boot_fails("item 11's change gave no verdict", **dict(self.complete, FAKE_APT_VERDICT="no-approvals-api"))

    def test_apt_packages_adversarial(self):
        self.boot_fails("hello is installed before item 11's change", FAKE_APT_BASELINE="installed", **self.complete)
        self.boot_fails("hello is not installed after the restart", FAKE_APT_RESTART="missing", **self.complete)
        self.boot_fails("already has hello: the image change would prove nothing",
                        FAKE_APT_UPDATED="installed", **self.complete)
        self.boot_fails("hello is not installed after starting", FAKE_APT_IMAGE="missing", **self.complete)
        for report in ("stale", "failed"):
            self.boot_fails("-b does not show this start's install of hello", FAKE_APT_REPORT=report, **self.complete)
        self.boot_fails("wrote no /run/andromeda/packages-apply.json", FAKE_APT_REPORT="absent", **self.complete)
        self.boot_fails("build unit-boot-", FAKE_BUILD_FAIL="1", **self.complete)
        # The restart after an apply that installed the package: andromeda-init
        # found it there (the root filesystem kept it), for this image.
        for report in ("listed", "stale", "failed"):
            self.boot_fails("-a does not show this start finding hello already installed",
                            FAKE_APT_RESTART_REPORT=report, **self.complete)
        self.boot_fails("wrote no /run/andromeda/packages-apply.json in unit-boot-",
                        FAKE_APT_RESTART_REPORT="absent", **self.complete)
        # Left for the next start: that start's andromeda-init installed it.
        later = dict(self.complete, FAKE_APT_AT="restart", FAKE_APT_VERDICT="applied 2 package_next_start")
        for report in ("unlisted", "stale", "failed"):
            self.boot_fails("-a does not show this start's install of hello", FAKE_APT_RESTART_REPORT=report, **later)
        self.boot_fails("hello is not installed after the restart (generation 2, installed at restart)",
                        FAKE_APT_RESTART="missing", **later)

    def test_boot_with_the_m2_commands(self):
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_M2="1", **self.complete)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ANDROMEDA_TEST_RESTART_OK generation=1", result.stdout)
        # #245 re-review: doctor's pending checks go through pending_item, so a
        # run with any of them is PARTIAL, never OK; operator_tty (no terminal
        # under docker exec) is an allowed skip, not a pending step.
        self.assertIn("ANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL image=andromeda:cli-amd64 pending=" + DOCTOR_PENDING,
                      result.stdout)
        self.assertNotIn("CONTAINER_BOOT_OK", result.stdout)
        # The egress proxy runs (T06 §4.9.3): posture.egress only warns.
        self.assertNotIn("DOCTOR_POSTURE_EGRESS", result.stdout)
        self.assertNotIn("DOCTOR_POSTURE_PENDING", result.stdout)
        self.assertNotIn("OPERATOR_TTY", result.stdout + result.stderr)
        self.assertIn("exec unit-boot-", "\n".join(c for c in self.calls() if "audit verify" in c))
        # Nothing closes LISA's owner port: its check fails until T11-10.
        self.assertIn("ANDROMEDA_TEST_DOCTOR_POSTURE_LISA_WEB_PENDING reason=T11-10:lisa-web-loopback-trusted",
                      result.stdout)

    def test_a_closed_owner_port_clears_lisa_web(self):
        # Q3 (release item 36): with the packet filter or Landlock's connect
        # rule, T07 raises no lisa_web_loopback_trusted and doctor passes
        # posture.lisa_web from explain.owner_isolation (T10-6, #458):
        # nothing about it is pending.
        cleared = ",".join("DOCTOR_" + name for name in ["APPROVALS", "DISK", "SANDBOX"])
        for mechanism in ("nft", "landlock_port"):
            with self.subTest(mechanism=mechanism):
                self.forget()
                result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_M2="1",
                                         FAKE_OWNER_ISOLATION=mechanism, **self.complete)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("ANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL image=andromeda:cli-amd64 pending="
                              + cleared + "\n", result.stdout)
                self.assertNotIn("DOCTOR_POSTURE_LISA_WEB", result.stdout)
                self.assertIn("/v2/posture", "\n".join(c for c in self.calls() if "curl" in c))

    def test_the_generation_check_waits_for_the_generations_route(self):
        """The CLI had `gen list` (#299) before andromedad served
        /v2/generations; WAITING_GENERATIONS_ROUTE held the restart's
        generation check pending while the route answered 404. The route
        has landed (#464), so the entry is cleared and the check is a hard
        one; the tripwire stays tested on a copy that restores the entry:
        an answer fails the run, as does any other failure; cleared, a 404
        fails too."""
        landed = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_M2="1")
        self.assertEqual(landed.returncode, 0, landed.stdout + landed.stderr)
        self.assertNotIn("RESTART_GENERATION_PENDING", landed.stdout)
        self.assertTrue([c for c in self.calls() if c.endswith("andromeda --json gen list")])
        self.forget()
        result = self.run_with_waiting({"GENERATIONS_ROUTE": "T08-11"}, "andromeda:cli-amd64",
                                       FAKE_M2="1", FAKE_GEN_ROUTE="absent")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout,
                         r"(?m)^ANDROMEDA_TEST_RESTART_GENERATION_PENDING reason=T08-11:no-generations-route$")
        self.assertFalse([c for c in self.calls() if c.endswith("andromeda --json gen list")])
        waiting = lambda **env: self.run_with_waiting({"GENERATIONS_ROUTE": "T08-11"},
                                                      "andromeda:cli-amd64", FAKE_M2="1", **env)
        landed = lambda **env: self.run_script("test-container-boot.sh", "andromeda:cli-amd64",
                                               FAKE_M2="1", **env)
        for env, run, said in [
            ({}, waiting, "andromedad serves /v2/generations, yet WAITING_GENERATIONS_ROUTE is set (T08-11)"),
            ({"FAKE_GEN_ROUTE": "broken"}, waiting, "andromeda --json gen list --limit 1 failed with status 1"),
            ({"FAKE_GEN_ROUTE": "absent"}, landed, "andromeda --json gen list failed"),
        ]:
            with self.subTest(env=env):
                self.forget()
                result = run(**env)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(said, result.stderr)

    def test_boot_failures_name_the_item(self):
        both = [
            ({"FAKE_PS_EXTRA": "   50     1     0 /usr/sbin/cron -f\n"}, "root processes besides"),
            # An apt worker is allowed only as the helper's own child.
            ({"FAKE_PS_EXTRA": "   51     1     0 /proc/self/exe apt-worker --config x\n"}, "pid 51: /proc/self/exe apt-worker"),
            ({"FAKE_PS_EXTRA": "   52     7     0 /proc/self/exe apt-worker --config x\n"}, "at most one apt worker"),
            ({"FAKE_DIFF_EXTRA": "C /etc\nA /etc/new.conf\n"}, "changed files outside"),
            ({"FAKE_LISA_VERSION": "0.0.1"}, "lisa.lock.toml pins"),
            # #176 review: each of these used to pass or show as pending.
            ({"FAKE_INIT": "noexec"}, "but not executable"),
            ({"FAKE_DIFF_FAIL": "1"}, "docker diff"),
            ({"FAKE_HEALTHCHECK": "null"}, "no HEALTHCHECK"),
            ({"FAKE_HELPER": "absent"}, "stopped before the privileged helper listened"),
        ]
        # The same code in either mode: today's mode only.
        once = [
            # #242 review: the apt worker is the helper's own program, re-executed.
            ({"FAKE_PS_EXTRA": "   53     7     0 /usr/bin/python3 apt-worker --config x\n"},
             "pid 53: /usr/bin/python3 apt-worker"),
            ({"FAKE_PS_EXTRA": "   54     7     0 /proc/self/exe apt-workers\n"}, "pid 54: /proc/self/exe apt-workers"),
            # #242 review: the capability sets #237 narrowed.
            ({"FAKE_PROC_STATUS": '{"7": {"CapEff": "00000000000000e1"}}'},
             "privileged helper (pid 7) has CapEff 00000000000000e1, expected 00000000000000e0"),
            ({"FAKE_PROC_STATUS": '{"7": {"CapPrm": "00000000000000c0"}}'}, "privileged helper (pid 7) has CapPrm"),
            # Docker's default bounding set: the helper did not narrow it.
            ({"FAKE_PROC_STATUS": '{"7": {"CapBnd": "00000000a80425fb"}}'}, "privileged helper (pid 7) has CapBnd"),
            ({"FAKE_PROC_STATUS": '{"7": {"CapInh": "0000000000000020"}}'}, "privileged helper (pid 7) has CapInh"),
            ({"FAKE_PROC_STATUS": '{"7": {"CapAmb": "0000000000000080"}}'}, "privileged helper (pid 7) has CapAmb"),
            ({"FAKE_PROC_STATUS": '{"7": {"NoNewPrivs": "0"}}'}, "privileged helper (pid 7) has NoNewPrivs 0"),
            ({"FAKE_PROC_STATUS": '{"9": {"CapEff": "000000008000011b"}}'}, "apt worker (pid 9) has CapEff"),
            ({"FAKE_PROC_STATUS": '{"9": {"CapBnd": "00000000a80425fb"}}'}, "apt worker (pid 9) has CapBnd"),
            ({"FAKE_PROC_STATUS": '{"7": {"CapBnd": "-"}}'}, "privileged helper (pid 7) has no CapBnd"),
            # #278 review: andromedad as the launcher must leave it.
            ({"FAKE_PROC_STATUS": '{"8": {"CapAmb": "0000000000000400"}}'}, "andromedad (pid 8) has CapAmb"),
            ({"FAKE_PROC_STATUS": '{"8": {"CapEff": "0000000000000400"}}'}, "andromedad (pid 8) has CapEff"),
            ({"FAKE_PROC_STATUS": '{"8": {"NoNewPrivs": "0"}}'}, "andromedad (pid 8) has NoNewPrivs 0"),
            ({"FAKE_PROC_STATUS": '{"8": {"Groups": "0 951 953"}}'},
             "andromedad (pid 8) has supplementary groups '0 951 953', expected '951 953'"),
            ({"FAKE_PROC_LIMITS": '{"8": {"Max core file size": "unlimited unlimited bytes"}}'},
             "andromedad (pid 8) has 'Max core file size' unlimited unlimited, expected 0 0"),
            ({"FAKE_PROC_LIMITS": '{"8": {"Max open files": "1024 524288 files"}}'},
             "andromedad (pid 8) has 'Max open files' 1024 524288, expected 65536 65536"),
            # #242 review: the helper's state directory stays root's and private.
            ({"FAKE_STAT": '{"/var/lib/andromeda-sandbox": "directory|755|root|root"}'},
             "/var/lib/andromeda-sandbox: mode 755, expected 700"),
            ({"FAKE_STAT": '{"/var/lib/andromeda-sandbox": "directory|700|andromeda|root"}'},
             "/var/lib/andromeda-sandbox: owner andromeda, expected root"),
        ]
        # Only once andromedad runs: these need it.
        complete = [
            ({"FAKE_CLI_CRASH": "1"}, "--help failed with status 101"),
            ({"FAKE_HEALTH": "unhealthy"}, "unhealthy"),
        ]
        cases = [(env, message, {}) for env, message in both + once]
        cases += [(env, message, self.complete) for env, message in both + complete]
        for env, message, mode in cases:
            with self.subTest(message=message, complete=bool(mode)):
                result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **env, **mode)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                # The evidence follows once a container runs; the probe runs none.
                if "FAKE_INIT" not in env:
                    self.assertIn("docker logs --tail 60", result.stderr)
                    self.assertIn("andromeda --json doctor in", result.stderr)

    def test_a_broken_doctor_fails_in_both_states(self):
        # T10-6: doctor is a hard check before and after andromedad runs. Its
        # offline branch is reached on the copy that still waits for step 5
        # (run_waiting), the online one on the image as it is now.
        def waiting(**env):
            return self.run_waiting("andromeda:cli-amd64", **env)

        def landed(**env):
            return self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **env)

        def complete(**env):
            return self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **self.complete, **env)

        cases = [
            ({"FAKE_DOCTOR": "crash"}, "waiting", waiting,
             "andromeda --json doctor: the answer is not doctor's JSON report"),
            ({"FAKE_DOCTOR": "crash"}, "landed", landed,
             "andromeda --json doctor: the answer is not doctor's JSON report"),
            ({"FAKE_DOCTOR": "garbage"}, "waiting", waiting, "the answer is not doctor's JSON report"),
            ({"FAKE_DOCTOR": "garbage"}, "complete", complete, "the answer is not doctor's JSON report"),
            ({"FAKE_DOCTOR": "audit"}, "landed", landed, "failed: audit"),
            ({"FAKE_DOCTOR": "identity"}, "complete", complete, "not passed: identity"),
            # #245 review: the offline facts, and skips only with a named step.
            ({"FAKE_DOCTOR": "check_failed"}, "waiting", waiting, "andromedad --check did not pass"),
            ({"FAKE_DOCTOR": "started_and_failed"}, "waiting", waiting, "a start failed"),
            ({"FAKE_DOCTOR": "unexplained_skip"}, "landed", landed, "skipped without a pending step: stopped"),
            ({"FAKE_DOCTOR": "providers_skipped"}, "complete", complete,
             "providers: a new container has no key, so expected fail; got skip"),
            ({"FAKE_DOCTOR": "providers_passed"}, "complete", complete,
             "providers: a new container has no key, so expected fail; got pass"),
            # Step 7 has landed: a posture that is not served fails, and so
            # does a pending failure that no longer fails.
            ({"FAKE_DOCTOR": "posture_not_served"}, "complete", complete,
             "skipped without a pending step: posture"),
            ({"FAKE_DOCTOR": "egress_uncontrolled"}, "complete", complete,
             "failed: posture.egress"),
            # Q3: with a mechanism, a doctor that still fails
            # posture.lisa_web (the reason raised) fails the run.
            ({"FAKE_DOCTOR": "lisa_web_reachable", "FAKE_OWNER_ISOLATION": "landlock_port"}, "complete", complete,
             "failed: posture.lisa_web"),
        ]
        for env, name, run, message in cases:
            with self.subTest(env=env, run=name):
                self.forget()
                result = run(**env)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertNotIn("ANDROMEDA_TEST_DOCTOR_OK", result.stdout)

    def test_a_waiting_step_that_has_landed_fails(self):
        # WAITING_DAEMON is still set, but init no longer refuses step 5 for
        # T06-15, or andromedad shows up: the entry has outlived its step, or
        # hides another failure, and the pending items must not stay soft.
        # Step 5 has landed (T04-7) and the real table is cleared, so this
        # runs a copy with the entry restored (run_waiting).
        cases = [
            # Step 5 has landed: init starts andromedad.
            ({"FAKE_DAEMON": "present"}, 'step 5 logged: andromeda-init: Started("andromedad", 8)'),
            # #242 review: andromedad fails to start for another reason, and
            # no andromedad is there to trip the process check.
            ({"FAKE_STEP5": "failed"}, 'step 5 logged: andromeda-init: StartFailed("andromedad", "No such file'),
            # The first start refuses; the restart does something else.
            ({"FAKE_STEP5": "refused-once"}, "did not refuse step 5 for T06-15 in unit-boot-"),
            # init refuses, yet andromedad runs.
            ({"FAKE_DAEMON": "present", "FAKE_STEP5": "refused"},
             "andromedad runs, yet WAITING_DAEMON is set (T06-15)"),
            # Checked again just before the stop.
            ({"FAKE_LATE_DAEMON": "process"}, "andromedad runs, yet WAITING_DAEMON is set (T06-15)"),
            ({"FAKE_LATE_DAEMON": "socket"},
             "/run/andromeda/andromedad.sock exists, yet WAITING_DAEMON is set (T06-15)"),
        ]
        for env, message in cases:
            with self.subTest(env=env):
                self.forget()
                result = self.run_waiting("andromeda:cli-amd64", **env)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertIn("clear WAITING_DAEMON", result.stderr)
                self.assertNotIn("CONTAINER_BOOT_PARTIAL", result.stdout)
                if "FAKE_LATE_DAEMON" in env:
                    self.assertIn("before the stop", result.stderr)
                    self.assertFalse([c for c in self.calls() if c.startswith("stop ")])

    def test_the_helpers_startup_selfcheck_is_waited_out(self):
        # #242 review: the helper's socket appears before its startup
        # selfcheck runs. Until it ends, root launchers and the apt channel's
        # root selfcheck come and go under the helper, a forked launcher can
        # still look like the helper itself, and probe directories sit under
        # /var/tmp. None of it is a stray root process or a change to the image.
        launchers = ("   60     7     0 /proc/self/exe run --spawn 0190a1b2\n"
                     "   61     9     0 /proc/self/exe run --apt 0190a1b3\n")
        sequence = [
            # Two snapshots that agree are not enough while launchers run.
            launchers,
            launchers,
            "   60     7   950 /proc/self/exe selfcheck --kernel-dir /var/lib/andromeda/kernel\n"
            "   61     9     0 /proc/self/exe run --apt 0190a1b3\n"
            "   62    61     0 /proc/self/exe selfcheck --package-manager 9\n",
            # Forked, not yet executed: a second "helper", in one snapshot only.
            "   63     7     0 /usr/bin/andromeda-sandbox spawner\n",
        ]
        for mode in ({}, self.complete):
            with self.subTest(complete=bool(mode)):
                self.forget()
                result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64",
                                         FAKE_PS_SEQUENCE=json.dumps(sequence), **mode)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("ANDROMEDA_TEST_PROCESSES_OK helpers=1 apt_workers=1", result.stdout)
                self.assertIn("ANDROMEDA_TEST_STATELESS_OK", result.stdout)
                calls = self.calls()
                for name in ("a", "fresh"):
                    ps = [c for c in calls if c.startswith("exec unit-boot-") and c.split()[1].endswith(f"-{name}")
                          and c.split()[2] == "ps"]
                    # The busy snapshots, then two that agree.
                    self.assertGreaterEqual(len(ps), len(sequence) + 2, name)

    def test_only_launchers_and_selfchecks_under_the_helper_are_waited_for(self):
        # `run` and `selfcheck` at any depth under the helper; not the apt
        # worker, not a launcher outside the helper (a stray), not a spawn
        # whose own arguments start with "run", not a look-alike command.
        starting = self.starting("    7     1     0 /usr/bin/andromeda-sandbox spawner\n"
                                 "    9     7     0 /proc/self/exe apt-worker --config x\n"
                                 "   60     7     0 /proc/self/exe run --spawn a\n"
                                 "   61     9     0 /proc/self/exe run --apt b\n"
                                 "   62    61     0 /proc/self/exe selfcheck --package-manager 9\n"
                                 "   63     1     0 /proc/self/exe run --spawn c\n"
                                 "   64     7   951 /usr/lib/andromeda/node/bin/node run.js\n"
                                 "   65     7     0 /proc/self/exe runner\n"
                                 "   66    64   951 /usr/bin/npm run build\n"
                                 "   67     7   951 /usr/bin/andromeda-sandbox selfcheck --uid\n")
        self.assertEqual([line.split()[0] for line in starting], ["60", "61", "62", "67"])

    def starting(self, table):
        """The `starting` filter of test-container-boot.sh on a process table."""
        script = (IMAGES / "test-container-boot.sh").read_text()
        body = script[script.index("starting() {"):]
        body = body[:body.index("\n}\n") + 3]
        result = subprocess.run(["bash", "-c", body + "starting"], input=table, capture_output=True, text=True,
                                check=True)
        return result.stdout.splitlines()

    def test_the_waiting_table_can_only_be_emptied(self):
        for value in ["DAEMON", "all", "STARTUP"]:
            with self.subTest(value=value):
                result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64",
                                         ANDROMEDA_BOOT_WAITING=value)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("may only be 'none'", result.stderr)

    def test_missing_image_fails_instead_of_skipping(self):
        for script, args in [("test-container-boot.sh", []), ("test-display-packages.sh", []),
                             ("test-setuid.sh", []), ("test-secrets.sh", []), ("test-layer-budget.sh", ["image"])]:
            with self.subTest(script=script):
                result = self.run_script(script, *args, "andromeda:none", FAKE_IMAGE="absent")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("is not in the local Docker engine", result.stderr)

    def test_usage(self):
        for script, args in [("test-container-boot.sh", []), ("test-display-packages.sh", ["a", "b"]),
                             ("test-setuid.sh", ["--help"]), ("test-secrets.sh", []),
                             ("test-layer-budget.sh", ["image"]), ("test-layer-budget.sh", ["size", "x"])]:
            with self.subTest(script=script, args=args):
                self.assertEqual(self.run_script(script, *args).returncode, 2)

    def test_secrets_scans_the_saved_layers(self):
        filler = [(f"usr/share/f{n}", b"x", 0o644, 0, 0) for n in range(1000)]
        token = b"ghp_" + b"K3" * 18
        layers = [tar_of(("etc/passwd", b"root:x:0:0::/root:/bin/sh\n", 0o644, 0, 0),
                         ("opt/app/key", token, 0o644, 0, 0), *filler),
                  tar_of(("opt/app/.wh.key", b"", 0o644, 0, 0))]
        archive = self.state / "saved.tar"
        archive.write_bytes(saved_image(layers, {"config": {}, "history": []}))
        result = self.run_script("test-secrets.sh", "andromeda:cli-amd64", FAKE_SAVE=str(archive))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("github-token: /opt/app/key (layer 0)", result.stdout)
        self.assertNotIn(token.decode(), result.stdout)
        self.assertIn("image save andromeda:cli-amd64", self.calls())

    def test_sbom_script(self):
        export, sbom = self.state / "export.tar", self.state / "sbom.spdx.json"
        export.write_bytes(image_files())
        for document, code, line in [(spdx(), 0, "ANDROMEDA_TEST_SBOM_OK cargo=3 deb=2 generic=1 npm=2 other=1"),
                                     (spdx(drop={("bash", "5.2-1")}), 1, "ANDROMEDA_TEST_SBOM_FAILED")]:
            with self.subTest(code=code):
                sbom.write_text(json.dumps(document))
                result = self.run_script("test-sbom.sh", "andromeda:cli-amd64", str(sbom), FAKE_EXPORT=str(export))
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertIn(line, result.stdout)
        self.assertIn("      bash 5.2-1", result.stdout)
        sbom.write_text("{}")
        result = self.run_script("test-sbom.sh", "andromeda:cli-amd64", str(sbom), FAKE_EXPORT=str(export))
        self.assertEqual(result.returncode, 2)
        self.assertIn("not an SPDX JSON document", result.stderr)
        result = self.run_script("test-sbom.sh", "andromeda:cli-amd64", str(self.state / "none.json"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("SPDX JSON SBOM", result.stderr)
        self.assertEqual(self.run_script("test-sbom.sh", "andromeda:cli-amd64").returncode, 2)

    def test_display_packages(self):
        status = self.state / "status"
        for installed, code, line in [("git", 0, "ANDROMEDA_TEST_DISPLAY_PACKAGES_OK packages=2"),
                                      ("xwayland", 1, "ANDROMEDA_TEST_DISPLAY_PACKAGES_FAILED")]:
            with self.subTest(installed=installed):
                status.write_text(f"Package: bash\nStatus: install ok installed\n\n"
                                  f"Package: {installed}\nStatus: install ok installed\n")
                result = self.run_script("test-display-packages.sh", "andromeda:cli-amd64",
                                         FAKE_DPKG_STATUS=str(status))
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertIn(line, result.stdout)
        self.assertIn("display package installed: xwayland (matches xwayland)", result.stdout)
        self.assertTrue(any(call.startswith("create --quiet --name unit-packages-") for call in self.calls()))


BOOT = "tests/images/test-container-boot.sh"
CONTAINER_START = "G-A3/container-start"


def waiting_daemon(script):
    """The task WAITING_DAEMON of test-container-boot.sh names, or '' once cleared."""
    lines = re.findall(r"^WAITING_DAEMON=(.*)$", script, flags=re.M)
    if len(lines) != 1:
        raise ValueError(f"{BOOT}: expected one top-level WAITING_DAEMON= line, found {len(lines)}")
    return (shlex.split(lines[0], comments=True) or [""])[0]


def container_start_problem(script, registry):
    """Why G-A3/container-start may not be enforced yet, or None (#242 review).

    While step 5 waits, the boot test never measures the start time and
    ends PARTIAL with status 0; images.yml#container runs it directly, not
    through run.sh, so an enforced part would be green without a start
    having been measured."""
    part = [p for p in parts(parse(registry)) if p["id"] == CONTAINER_START]
    if len(part) != 1 or part[0]["script"] != BOOT:
        raise ValueError(f"{REGISTRY}: expected {CONTAINER_START} wired to {BOOT}")
    task = waiting_daemon(script)
    if task and part[0]["enforced"]:
        return (f"{REGISTRY}: {CONTAINER_START} is enforced, yet {BOOT} still waits for andromedad "
                f"(WAITING_DAEMON={task}), so its STARTUP item is pending and the job passes without "
                f"measuring a start; enforce it in the pull request that clears WAITING_DAEMON")
    return None


class ContainerStartGateTests(unittest.TestCase):
    def setUp(self):
        self.script = (ROOT / BOOT).read_text()
        self.registry = (ROOT / REGISTRY).read_text()

    def test_container_start_is_enforced_once_the_daemon_starts(self):
        # T04-7: andromeda-init starts andromedad, WAITING_DAEMON is cleared,
        # and the start time the boot test measures is a gate.
        self.assertEqual(waiting_daemon(self.script), "")
        self.assertIsNone(container_start_problem(self.script, self.registry))
        part = [p for p in parts(parse(self.registry)) if p["id"] == CONTAINER_START]
        self.assertTrue(part[0]["enforced"])

    def test_the_check(self):
        enforced = re.sub(r'(name = "container-start"\nenforced = )false', r"\1true", self.registry)
        cleared = re.sub(r"(?m)^WAITING_DAEMON=.*$", "WAITING_DAEMON=''", self.script)
        # A script that still waits, as before T04-7: enforcing is refused.
        waiting = re.sub(r"(?m)^WAITING_DAEMON=.*$", "WAITING_DAEMON=T06-15", self.script)
        self.assertNotEqual(waiting, cleared)
        self.assertIn("is enforced, yet", container_start_problem(waiting, enforced))
        self.assertIsNone(container_start_problem(cleared, enforced))
        self.assertIsNone(container_start_problem(cleared.replace("WAITING_DAEMON=''", "WAITING_DAEMON="), enforced))
        with self.assertRaisesRegex(ValueError, "one top-level WAITING_DAEMON"):
            container_start_problem(cleared.replace("WAITING_DAEMON=''", "WAITING_STEP5=T06-15"), enforced)
        with self.assertRaisesRegex(ValueError, "container-start wired to"):
            container_start_problem(self.script, enforced.replace('name = "container-start"', 'name = "start"'))

    def boot_step(self, status, output=""):
        """The image checks' "Container boot" step, with a boot test that prints
        `output` and exits `status`: (the step's exit status, its log, the summary)."""
        action = load_workflow((ROOT / ".github/actions/image-checks/action.yml").read_text())
        [step] = [s for s in action["runs"]["steps"] if s.get("name") == "Container boot"]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "bin").mkdir()
            (tmp / "out/reports").mkdir(parents=True)
            # The step runs `sudo … tests/images/test-container-boot.sh "$IMAGE"`.
            sudo = tmp / "bin/sudo"
            sudo.write_text(f"#!/bin/sh\nprintf '%s' {shlex.quote(output)}\nexit {status}\n")
            sudo.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp / 'bin'}{os.pathsep}{os.environ['PATH']}", IMAGE="andromeda:cli",
                       PROFILE="cli", ARCH="amd64", GITHUB_STEP_SUMMARY=str(tmp / "summary"))
            (tmp / "summary").touch()
            # What `shell: bash` runs a step with.
            done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], cwd=tmp,
                                  env=env, capture_output=True, text=True, timeout=60)
            return done.returncode, done.stdout + done.stderr, (tmp / "summary").read_text()

    def test_a_boot_test_that_booted_nothing_fails_the_step(self):
        # 77 (no andromeda-init in the image) was a notice and a green job
        # while G-A3/container-start was already enforced there.
        status, log, summary = self.boot_step(77, "ANDROMEDA_TEST_CONTAINER_BOOT_PENDING reason=no-andromeda-init\n")
        self.assertEqual(status, 77, log)
        self.assertIn("::error title=Container boot did not run", log)
        self.assertIn("FAILED", summary)

    def test_the_boot_step_follows_the_boot_test(self):
        self.assertEqual(self.boot_step(0, "ANDROMEDA_TEST_CONTAINER_BOOT_OK image=x\n")[0], 0)
        self.assertEqual(self.boot_step(1)[0], 1)
        # An item pending on its own is still a warning, listed as not passed.
        status, log, summary = self.boot_step(
            0, "ANDROMEDA_TEST_DOCTOR_PENDING reason=T10-6:x\nANDROMEDA_TEST_CONTAINER_BOOT_PARTIAL image=x\n")
        self.assertEqual(status, 0, log)
        self.assertIn("::warning title=Container boot item pending", log)
        self.assertRegex(summary, r"PARTIAL, +1 items pending, not passed")



class AptChangeTests(unittest.TestCase):
    """Item 11's change as the container's Python makes it (APT_CHANGE in
    test-container-boot.sh), against a fake control socket that answers the
    apply as main does: by the change's state first (an `awaiting_approval`
    change is refused 422 approval_required), then by the applier (503
    not_wired), changes.rs `apply`."""

    # Under full principal separation the operator's change is allowed
    # outright (T02 §4.10 row 3): proposed `approved`.
    CHANGE = {"id": "c1", "digest": "d1", "state": "approved", "decision": {"effect": "allow"}}
    APPLIED = {"change": {"state": "applied", "result": {"generation": 2, "previous": 1}, "validation": {"findings": []}}}
    NOT_WIRED = {"error": "apply_unavailable", "details": {"reason": "not_wired"}}
    WANTS_APPROVAL = {"error": "approval_required"}

    @classmethod
    def setUpClass(cls):
        script = (IMAGES / "test-container-boot.sh").read_text()
        cls.code = re.search(r"(?ms)^APT_CHANGE='\n(.*?)\n'$", script).group(1)

    def serve(self, routes):
        """A control socket answering `routes`: {(method, path): (status,
        body) or a list of them, one per call}; anything else is 404."""
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self):
                length = int(self.headers.get("content-length") or 0)
                seen.append((self.command, self.path, json.loads(self.rfile.read(length)) if length else None))
                found = routes.get((self.command, self.path), (404, {"error": "not_found"}))
                status, doc = found.pop(0) if isinstance(found, list) else found
                data = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = answer

        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "s")
        server = socketserver.ThreadingUnixStreamServer(path, Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(shutil.rmtree, tmp)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return path, seen

    def change(self, routes):
        path, seen = self.serve(routes)
        content = base64.b64encode(b'schema = 1\n\n[[apt]]\nname = "hello"\n').decode()
        out = subprocess.run([sys.executable, "-", path, "1", content], input=self.code, capture_output=True,
                             text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.strip(), seen

    def routes(self, change=None, apply=None):
        """The change as proposed, and the apply's answer for an approved
        one; an `awaiting_approval` change's apply is refused 422 first."""
        change = dict(self.CHANGE) if change is None else change
        record = change.get("change", change)
        if record.get("state") == "awaiting_approval":
            apply = (422, self.WANTS_APPROVAL)
        return {("POST", "/v2/changes"): (201, change if "change" in change else {"change": change}),
                ("POST", "/v2/changes/c1/apply"): apply or (200, self.APPLIED)}

    def test_allowed_outright_and_applied(self):
        verdict, seen = self.change(self.routes())
        self.assertEqual(verdict, "applied 2 -")
        self.assertEqual([(m, p) for m, p, _ in seen], [("POST", "/v2/changes"), ("POST", "/v2/changes/c1/apply")])
        proposal = seen[0][2]
        self.assertEqual(proposal["base_generation"], 1)
        self.assertEqual(proposal["operations"], [{
            "op": "put", "domain": "andromeda", "path": "packages.toml", "mode": "0644",
            "content_b64": base64.b64encode(b'schema = 1\n\n[[apt]]\nname = "hello"\n').decode()}])
        # The apply route's field (change_routes::ApplyBody).
        self.assertEqual(seen[1][2], {"expected_digest": "d1"})

    def test_the_findings_are_printed(self):
        later = {"change": dict(self.APPLIED["change"], validation={"findings": [
            {"code": "package_next_start"}, {"code": "package_network"}]})}
        verdict, _ = self.change(self.routes(apply=(200, later)))
        self.assertEqual(verdict, "applied 2 package_next_start,package_network")

    def test_a_change_that_asks(self):
        # Not applied, and no approval looked at: the shell fails it. The
        # fake socket would refuse its apply 422 before the applier, as main.
        asks = dict(self.CHANGE, state="awaiting_approval", decision={"effect": "ask", "approval": "a1"})
        verdict, seen = self.change(self.routes(change=asks, apply=(503, self.NOT_WIRED)))
        self.assertEqual(verdict, "asked a1")
        self.assertEqual([(m, p) for m, p, _ in seen], [("POST", "/v2/changes")])

    def test_no_package_step(self):
        # Only an approved change gets as far as the applier (changes.rs).
        verdict, _ = self.change(self.routes(apply=(503, self.NOT_WIRED)))
        self.assertEqual(verdict, "no-package-step applier")
        part = dict(self.NOT_WIRED, details={"reason": "not_wired", "part": "packages"})
        verdict, seen = self.change(self.routes(apply=(503, part)))
        self.assertEqual(verdict, "no-package-step packages")
        self.assertEqual([(m, p) for m, p, _ in seen], [("POST", "/v2/changes"), ("POST", "/v2/changes/c1/apply")])

    def test_applied_unverified_is_a_problem(self):
        # changes.rs `activated`: applied, its generation current but not
        # verified (verification_unrecovered).
        unverified = {"change": {"state": "applied", "validation": {"findings": []}, "result": {
            "generation": 2, "previous": 1, "verified": False, "code": "verification_unrecovered",
            "message": "packages.present: not installed: apt:hello"}}}
        verdict, _ = self.change(self.routes(apply=(200, unverified)))
        self.assertEqual(verdict, "problem POST /v2/changes/c1/apply applied generation 2 unverified "
                                  "(verification_unrecovered): packages.present: not installed: apt:hello")
        # `verified: true` (or absent) is the verified case.
        verified = {"change": dict(unverified["change"], result={"generation": 2, "previous": 1, "verified": True})}
        verdict, _ = self.change(self.routes(apply=(200, verified)))
        self.assertEqual(verdict, "applied 2 -")

    def test_the_record_unwrapped_or_not(self):
        # The route wraps the record ({"change": ...}); a bare one is read too.
        path, seen = self.serve({("POST", "/v2/changes"): (201, self.CHANGE),
                                 ("POST", "/v2/changes/c1/apply"): (200, self.APPLIED)})
        content = base64.b64encode(b"x").decode()
        out = subprocess.run([sys.executable, "-", path, "1", content], input=self.code, capture_output=True,
                             text=True, timeout=60)
        self.assertEqual(out.stdout.strip(), "applied 2 -", out.stderr)
        self.assertEqual(len(seen), 2)

    def test_problems(self):
        for routes, needle in [
            ({("POST", "/v2/changes"): (422, {"error": "invalid_change"})}, "POST /v2/changes answered 422"),
            (self.routes(change=dict(self.CHANGE, state="rejected")), "POST /v2/changes answered 201"),
            (self.routes(apply=(409, {"error": "recovery_pending"})), "POST /v2/changes/c1/apply answered 409"),
            (self.routes(apply=(422, {"error": "invalid_change", "details": {"reason": "verification_failed"}})),
             "POST /v2/changes/c1/apply answered 422"),
            (self.routes(apply=(200, {"change": {"state": "applying"}})), "POST /v2/changes/c1/apply answered 200"),
        ]:
            verdict, _ = self.change(routes)
            self.assertTrue(verdict.startswith("problem "), verdict)
            self.assertIn(needle, verdict)


if __name__ == "__main__":
    unittest.main()
