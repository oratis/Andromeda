"""Static tests of tests/images (T12-5): the deny and allow lists, image_checks.py
on synthetic archives, and the shell scripts against a stand-in `docker`.

None of them needs Docker or a built image.
"""

import fnmatch
import gzip
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ROOT / "tests/images"


def load_checks():
    spec = importlib.util.spec_from_file_location("image_checks", IMAGES / "image_checks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checks = load_checks()


def tar_of(*entries):
    """A tar archive of (name, data or None for a directory, mode, uid, gid[, link target])."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data, mode, uid, gid, *link in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid = mode, uid, gid
            if link:
                info.type, info.linkname = tarfile.LNKTYPE, link[0]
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

    def test_setuid_allowlist_is_the_debian_list(self):
        allowed = checks.setuid_allowlist((IMAGES / "setuid.allow").read_text())
        names = {Path(path).name for path in allowed}
        self.assertEqual(names, {"su", "mount", "umount", "passwd", "chfn", "chsh", "gpasswd", "newgrp",
                                 "chage", "expiry", "unix_chkpwd", "ssh-keysign", "ssh-agent"})
        self.assertEqual(allowed["/usr/bin/ssh-agent"], ("2755", "root:_ssh"))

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
        archive = tar_of(("usr/lib/x/libfoo.so.1", token, 0o644, 0, 0), ("opt/app/leak", token, 0o644, 0, 0))
        with tempfile.TemporaryDirectory() as tmp:
            allow = Path(tmp) / "secrets.allow"
            allow.write_text("github-token /usr/lib/*/libfoo.so.*  # fixture\n"
                             "private-key /nowhere  # unused\n")
            result = subprocess.run([sys.executable, str(IMAGES / "image_checks.py"), "secrets", "--allow",
                                     str(allow)], input=archive, capture_output=True, timeout=60)
        out = result.stdout.decode()
        self.assertEqual(result.returncode, 1, out + result.stderr.decode())
        self.assertIn("github-token: /opt/app/leak (sha256 ", out)
        self.assertNotIn("libfoo", out)
        self.assertNotIn(token.decode(), out)
        self.assertIn("allowance private-key /nowhere matched nothing", out)
        self.assertIn("ANDROMEDA_TEST_SECRET_SCAN_FAILED files=2 findings=1 allowed=1", out)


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


# A stand-in `docker` for the shell scripts: it answers like a booted cli
# container (or, with FAKE_INIT=absent, like today's image without andromeda-init)
# and logs every call to $FAKE_DOCKER_STATE/log.
FAKE_DOCKER = r'''#!PYTHON
import io, json, os, sys, tarfile

args = sys.argv[1:]
state = os.environ["FAKE_DOCKER_STATE"]
with open(os.path.join(state, "log"), "a") as log:
    log.write(" ".join(args) + "\n")
counter = os.path.join(state, "stops")
stops = int(open(counter).read()) if os.path.exists(counter) else 0
env = os.environ.get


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
    "/workspace": "directory|2775|agent|andromeda-ws",
}
PASSWD = {"andromeda": "andromeda:x:950:950::/nonexistent:/usr/sbin/nologin",
          "lisa": "lisa:x:951:951::/var/lib/andromeda/lisa/.home:/usr/sbin/nologin",
          "agent": "agent:x:1000:1000::/workspace/.home:/bin/bash"}
GROUPS = {"andromeda": 950, "lisa": 951, "andromeda-operators": 952, "andromeda-ws": 953, "agent": 1000}
MEMBER_OF = {"andromeda": "andromeda lisa andromeda-ws", "lisa": "lisa andromeda-ws",
             "agent": "agent andromeda-ws"}
PS = """    1     0     0 /usr/bin/andromeda-init
    7     1     0 /usr/bin/andromeda-sandbox spawner
    8     1   950 /usr/bin/andromedad --config /etc/andromeda/andromedad.toml
   21     7   951 /usr/lib/andromeda/node/bin/node /usr/lib/andromeda/lisa/current/dist/cli.js serve
   40     0     0 ps -eo pid=,ppid=,uid=,args=
"""

command = args[0]
if args[:2] == ["image", "inspect"]:
    say("linux/arm64\n" if "--format" in args else "[]\n", 0 if env("FAKE_IMAGE", "present") == "present" else 1)
if command in ("create", "rm", "logs", "start") or args[:2] == ["volume", "rm"]:
    say()
if args[:2] == ["volume", "create"]:
    say(args[-1] + "\n")
if command in ("restart", "stop"):
    open(counter, "w").write(str(stops + 1))
    say()
if command == "cp":
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        data = open(env("FAKE_DPKG_STATUS"), "rb").read()
        info = tarfile.TarInfo("status")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    sys.stdout.buffer.write(buffer.getvalue())
    sys.exit(0)
if command == "run":
    if "--detach" in args:
        say("0123abcd\n")
    say("", 0 if env("FAKE_INIT") == "present" else 1)
if command == "inspect":
    fmt = args[args.index("--format") + 1]
    say("true\n" if "Running" in fmt else "0\n")
if command == "diff":
    say("C /run\nA /run/andromeda\nC /tmp\nA /tmp/x\nC /var\nC /var/lib\n" + env("FAKE_DIFF_EXTRA", ""))
if command == "exec":
    name, cmd = args[1], args[2:]
    m2 = env("FAKE_M2") == "1"
    if cmd[:3] == ["andromeda", "--quiet", "whoami"]:
        say()
    if cmd[0] == "andromeda" and cmd[-1] == "--help":
        say("", 0 if m2 else 2)
    if cmd == ["andromeda", "--json", "gen", "list"]:
        say('{"current":1,"good":1,"pinned":[]}\n')
    if cmd == ["andromeda", "audit", "verify"]:
        say()
    if cmd[:4] == ["andromeda", "--json", "audit", "query"]:
        say(json.dumps([{"kind": "daemon.stopping", "seq": n} for n in range(stops)]) + "\n")
    if cmd[:2] == ["andromeda", "--json"]:
        say("{}\n")
    if cmd == ["id", "-u", "andromeda"]:
        say("950\n")
    if cmd[0] == "ps":
        say(PS + env("FAKE_PS_EXTRA", ""))
    if cmd[:2] == ["getent", "passwd"]:
        say(PASSWD[cmd[2]] + "\n")
    if cmd[:2] == ["getent", "group"]:
        say(f"{cmd[2]}:x:{GROUPS[cmd[2]]}:\n")
    if cmd[:2] == ["id", "-nG"]:
        say(MEMBER_OF[cmd[2]] + "\n")
    if cmd[0] == "sh":
        say()
    if cmd[0] == "stat":
        known = [path for path in cmd[3:] if path in STAT]
        say("".join(f"{path}|{STAT[path]}\n" for path in known), 0 if len(known) == len(cmd[3:]) else 1)
    if cmd[0] == "readlink":
        links = {"/workspace": HOME + "/workspace"} if "single" in name else {HOME + "/workspace": "/workspace"}
        say(links.get(cmd[1], "") + "\n", 0 if cmd[1] in links else 1)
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
                        ANDROMEDA_BOOT_DEADLINE_ARMED="1")

    def run_script(self, name, *args, **env):
        return subprocess.run([str(IMAGES / name), *args], capture_output=True, text=True,
                              env=dict(self.env, **env), timeout=120)

    def calls(self):
        return (self.state / "log").read_text().splitlines()

    def test_boot_is_pending_without_andromeda_init(self):
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_INIT="absent")
        self.assertEqual(result.returncode, 77, result.stderr)
        self.assertIn("ANDROMEDA_TEST_CONTAINER_BOOT_PENDING reason=no-andromeda-init", result.stdout)
        self.assertIn("T04-7", result.stderr)
        self.assertFalse([call for call in self.calls() if call.startswith(("volume create", "run --detach"))])

    def test_boot_passes_and_cleans_up(self):
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for item in ["STARTUP", "PROCESSES", "ACCOUNTS", "STATE_LAYOUT", "WORKSPACE", "STATELESS",
                     "LISA_VERSION", "RESTART", "STOP"]:
            self.assertRegex(result.stdout, rf"(?m)^ANDROMEDA_TEST_{item}_OK")
        self.assertRegex(result.stdout, r"(?m)^ANDROMEDA_STARTUP_OBSERVED form=container seconds=[0-9.]+ "
                                        r"budget_seconds=5$")
        self.assertIn("pending=RESTART_GENERATION,AUDIT_VERIFY,STOP_AUDIT", result.stdout)
        calls = self.calls()
        started = {call.split("--name ")[1].split()[0] for call in calls if call.startswith("run --detach")}
        volumes = {call.split()[-1] for call in calls if call.startswith("volume create")}
        self.assertEqual(len(started), 3)
        self.assertEqual(len(volumes), 5)
        for name in started:
            self.assertTrue(any(call.startswith("rm") and name in call for call in calls), name)
        for name in volumes:
            self.assertIn(f"volume rm --force {name}", calls)

    def test_boot_with_the_m2_commands(self):
        result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", FAKE_M2="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ANDROMEDA_TEST_RESTART_OK generation=1", result.stdout)
        self.assertIn("pending=none", result.stdout)
        self.assertIn("exec unit-boot-", "\n".join(c for c in self.calls() if "audit verify" in c))

    def test_boot_failures_name_the_item(self):
        for env, message in [
            ({"FAKE_PS_EXTRA": "   50     1     0 /usr/sbin/cron -f\n"}, "root processes besides"),
            ({"FAKE_DIFF_EXTRA": "C /etc\nA /etc/new.conf\n"}, "changed files outside"),
            ({"FAKE_LISA_VERSION": "0.0.1"}, "lisa.lock.toml pins"),
        ]:
            with self.subTest(message=message):
                result = self.run_script("test-container-boot.sh", "andromeda:cli-amd64", **env)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertIn("docker logs --tail 60", result.stderr)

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


if __name__ == "__main__":
    unittest.main()
