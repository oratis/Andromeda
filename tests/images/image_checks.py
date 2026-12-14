#!/usr/bin/env python3
"""Checks of a built Linux image for tests/images (T12 §4.8, §4.15, §6).

Python 3.11+ standard library only. Nothing here runs a program inside the
image: the shell scripts hand over what `docker` exports.

  layers <image> [--profile P] [--arch A] [--budgets F] [--report F]
      `docker image save` sizes, measured as tests/footprint/image_size.py does,
      against budgets.toml [image.<profile>] (G-A3).
  packages --deny F
      The dpkg database as the tar `docker cp <c>:/var/lib/dpkg/status -` writes,
      against the display-package patterns (G-F1).
  setuid --allow F [--capabilities-allow F] [--min-files N]
      A filesystem tar (`docker export`): every setuid or setgid file against
      the allowlist, and every file capability (`security.capability`, which
      `docker export` writes as a SCHILY.xattr PAX record) against its own
      allowlist (T12 §4.15).
  secrets [--allow F] [--image IMAGE] [--min-files N]
      Key material and credentials, found by content and by path (T12 §4.15).
      CONTENT_RULES and PATH_RULES below are the complete definition of what is
      looked for. With --image: every layer of `docker image save`, files a
      later layer deletes included, and the image configuration (Env, Labels,
      the history's build commands). Without: a filesystem tar on stdin.
  sbom --sbom F [--lock F]
      A filesystem tar (`docker export`) and the image's SPDX JSON SBOM: the SBOM
      lists the dpkg, Node, LISA, npm and Rust components the image holds, and
      the image carries their licence notices (T12 §4.13). check_sbom() says what.

The setuid and secret scans refuse an input without /etc/passwd or with fewer than --min-files
files: an empty or truncated tar would otherwise pass.

Exit status: 0 passed, 1 a check failed, 2 unusable input.
"""

import argparse
import fnmatch
import hashlib
import io
import json
import posixpath
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/footprint"))
import image_size  # noqa: E402  (one measurement for the footprint and the layer budget)
sys.path.insert(0, str(ROOT / "images/linux/scripts"))
import auditable  # noqa: E402  (the reader the image build's licence notice uses)

MiB = 1024 * 1024
# The cli image has tens of thousands of files; far fewer means the input is not the image.
MIN_FILES = 1000


def read_list(text, fields, name):
    """`<field>... # reason` lines; blank and comment-only lines are skipped.

    Returns [(fields, reason, line number)]. A missing reason is an error: every
    entry of a deny or allow list says why it is there.
    """
    entries = []
    for number, line in enumerate(text.splitlines(), 1):
        body, _, reason = line.partition("#")
        if not body.strip():
            continue
        parts = tuple(body.split())
        if len(parts) != fields:
            raise ValueError(f"{name}:{number}: expected {fields} field(s) before the '#' reason")
        if not reason.strip():
            raise ValueError(f"{name}:{number}: {' '.join(parts)} has no reason")
        entries.append((parts, reason.strip(), number))
    return entries


def unique(entries, key, name):
    seen = {}
    for parts, _, number in entries:
        if key(parts) in seen:
            raise ValueError(f"{name}:{number}: duplicate of line {seen[key(parts)]}")
        seen[key(parts)] = number


def member_path(member):
    name = member.name[2:] if member.name.startswith("./") else member.name
    return "/" + name.strip("/")


def first_file(stream):
    """The content of the first regular file in a tar stream."""
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            if member.isreg():
                return tar.extractfile(member).read()
    raise ValueError("no regular file in the input tar")


# --- layers (G-A3) --------------------------------------------------------------------

# BuildKit records "COPY <src> <dest> # buildkit"; the classic builder "/bin/sh -c #(nop) COPY ...".
COPY = re.compile(r"(?:/bin/sh -c #\(nop\)\s+)?COPY\s")
# (observed key, budgets.toml key)
LIMITS = [("compressed_bytes", "compressed_bytes"), ("uncompressed_bytes", "uncompressed_bytes"),
          ("layers", "max_layers"), ("andromeda_layer_bytes", "andromeda_layer_bytes")]


def layer_report(tar):
    """Per-layer sizes of a `docker image save` archive, each with the instruction that made it."""
    manifest, sizes = image_size.layer_sizes(tar)
    config = json.load(tar.extractfile(manifest["Config"]))
    history = [entry.get("created_by", "") for entry in config.get("history", [])
               if not entry.get("empty_layer")]
    if len(history) != len(sizes):
        raise ValueError(f"{len(sizes)} layers but {len(history)} history entries that made one")
    layers = [{"created_by": " ".join(made_by.split()), "compressed_bytes": compressed,
               "uncompressed_bytes": expanded}
              for made_by, (compressed, expanded, _) in zip(history, sizes)]
    copies = [i for i, layer in enumerate(layers) if COPY.match(layer["created_by"])]
    if not copies:
        raise ValueError("no COPY layer, so no Andromeda layer to measure")
    labels = (config.get("config") or {}).get("Labels") or {}
    return {"profile": labels.get("io.andromeda.profile", ""), "arch": config.get("architecture", ""),
            "compressed_bytes": sum(layer["compressed_bytes"] for layer in layers),
            "uncompressed_bytes": sum(layer["uncompressed_bytes"] for layer in layers),
            "layers": len(layers),
            # T12 §4.8: the Andromeda layer is the last COPY (COPY --from=payload-<profile>).
            "andromeda_layer": copies[-1],
            "andromeda_layer_bytes": layers[copies[-1]]["compressed_bytes"],
            "compression": image_size.compression(sizes), "per_layer": layers}


def over_budget(report, budget):
    missing = [limit for _, limit in LIMITS if not isinstance(budget.get(limit), int)]
    if missing:
        raise ValueError("the budget lacks " + ", ".join(missing))
    return [(key, report[key], budget[limit]) for key, limit in LIMITS if report[key] > budget[limit]]


def show(key, value):
    return str(value) if key == "layers" else f"{value / MiB:.1f} MiB"


def cmd_layers(args):
    with image_size.saved(args.image) as tar:
        report = layer_report(tar)
    profile = args.profile or report["profile"]
    if not profile:
        raise ValueError("the image has no io.andromeda.profile label; pass --profile")
    if args.arch and args.arch != report["arch"]:
        raise ValueError(f"the image is {report['arch'] or 'of unknown architecture'}, not {args.arch}")
    budgets = tomllib.loads(Path(args.budgets).read_text())
    budget = budgets.get("image", {}).get(profile)
    if budget is None:
        raise ValueError(f"{args.budgets} has no [image.{profile}]")
    over = over_budget(report, budget)
    tags = f"profile={profile} arch={report['arch']}"
    print(f"ANDROMEDA_IMAGE_SIZE_OBSERVED {tags} " + " ".join(f"{key}={report[key]}" for key, _ in LIMITS))
    print(f"  {'measure':<24}{'observed':>14}{'budget':>14}   ({report['compression']})")
    for key, limit in LIMITS:
        mark = "   over" if report[key] > budget[limit] else ""
        print(f"  {key:<24}{show(key, report[key]):>14}{show(key, budget[limit]):>14}{mark}")
    if args.report:
        Path(args.report).write_text(json.dumps(
            dict(report, image=args.image, profile=profile, budget=budget,
                 over=[key for key, _, _ in over]), indent=2) + "\n")
    if over:
        print("  largest layers (compressed), with the instruction that made them:")
        ranked = sorted(enumerate(report["per_layer"]), key=lambda item: -item[1]["compressed_bytes"])
        for index, layer in ranked[:5]:
            print(f"    #{index:<3}{show('bytes', layer['compressed_bytes']):>12}  {layer['created_by'][:110]}")
        print("  budgets are targets until calibrated: compare with the [[calibration]] records first.")
        print(f"ANDROMEDA_TEST_LAYER_BUDGET_FAILED {tags} over=" + ",".join(key for key, _, _ in over))
        return 1
    print(f"ANDROMEDA_TEST_LAYER_BUDGET_OK {tags}")
    return 0


# --- packages (G-F1) ------------------------------------------------------------------

DENY_PATTERN = re.compile(r"[a-z0-9*?][a-z0-9+.*?-]*")


def deny_patterns(text, name="display-packages.deny"):
    entries = read_list(text, 1, name)
    for (pattern,), _, number in entries:
        if not DENY_PATTERN.fullmatch(pattern):
            raise ValueError(f"{name}:{number}: {pattern!r} is not a package name or glob")
    unique(entries, lambda parts: parts[0], name)
    return [parts[0] for parts, _, _ in entries]


def dpkg_packages(text):
    """Package names in a dpkg status file, as `dpkg-query -W` lists them (all but not-installed)."""
    names = set()
    for paragraph in re.split(r"\n[ \t]*\n", text):
        fields = {}
        for line in paragraph.splitlines():
            if line[:1] not in (" ", "\t") and ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if "Package" in fields and not fields.get("Status", "").endswith(" not-installed"):
            names.add(fields["Package"])
    return names


def denied(packages, patterns):
    return sorted((package, pattern) for package in packages for pattern in patterns
                  if fnmatch.fnmatchcase(package, pattern))


def cmd_packages(args):
    patterns = deny_patterns(Path(args.deny).read_text(), Path(args.deny).name)
    packages = dpkg_packages(first_file(sys.stdin.buffer).decode("utf-8", "replace"))
    if not packages:
        raise ValueError("the dpkg database lists no package")
    found = denied(packages, patterns)
    for package, pattern in found:
        print(f"  display package installed: {package} (matches {pattern})")
    status = "FAILED" if found else "OK"
    print(f"ANDROMEDA_TEST_DISPLAY_PACKAGES_{status} packages={len(packages)} patterns={len(patterns)}"
          f" denied={len(found)}")
    return int(bool(found))


# --- setuid and setgid (T12 §4.15) ---------------------------------------------------

def id_names(text):
    """uid or gid → name, from /etc/passwd or /etc/group."""
    names = {}
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2].isdigit():
            names.setdefault(int(fields[2]), fields[0])
    return names


CAPABILITY_XATTR = "SCHILY.xattr.security.capability"
CAPABILITY_NAMES = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
    "setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
    "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
    "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
    "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
    "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
]


def describe_capability(raw):
    """vfs_cap_data (linux/capability.h) as `cap_a,cap_b+ep`, or the hex when unreadable."""
    if len(raw) < 12:
        return "malformed:" + raw.hex()
    magic, permitted, inheritable = (int.from_bytes(raw[i:i + 4], "little") for i in (0, 4, 8))
    if len(raw) >= 20:
        permitted |= int.from_bytes(raw[12:16], "little") << 32
        inheritable |= int.from_bytes(raw[16:20], "little") << 32
    names = [f"cap_{name}" for bit, name in enumerate(CAPABILITY_NAMES) if permitted >> bit & 1]
    names += [f"cap_{bit}" for bit in range(len(CAPABILITY_NAMES), 64) if permitted >> bit & 1]
    flags = "p" + ("e" if magic & 1 else "") + ("i" if inheritable else "")
    return (",".join(names) or "none") + "+" + flags


def privilege_scan(stream):
    """Setuid and setgid files (path, mode, owner, group), file capabilities (path,
    description), the number of regular files and whether /etc/passwd is there."""
    found, capabilities, users, groups, files = [], [], {}, {}, 0
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            path = member_path(member)
            if member.isreg():
                files += 1
            if member.isreg() and path in ("/etc/passwd", "/etc/group"):
                names = id_names(tar.extractfile(member).read().decode("utf-8", "replace"))
                (users if path == "/etc/passwd" else groups).update(names)
            # Directories with setgid (/workspace, /var/mail) only pass on their group.
            if (member.isreg() or member.islnk()) and member.mode & 0o6000:
                found.append((path, member.mode & 0o7777, member.uid, member.gid))
            # A capability is as good as setuid: cap_setuid+ep makes UID 1000 root
            # within Docker's default bounding set (#176 review).
            if CAPABILITY_XATTR in member.pax_headers:
                raw = member.pax_headers[CAPABILITY_XATTR].encode("utf-8", "surrogateescape")
                capabilities.append((path, describe_capability(raw)))
    setuid = sorted((path, f"{mode:04o}", users.get(uid, str(uid)), groups.get(gid, str(gid)))
                    for path, mode, uid, gid in found)
    return {"setuid": setuid, "capabilities": sorted(capabilities), "files": files,
            "passwd": bool(users)}


def setuid_scan(stream):
    """Every non-directory with the setuid or setgid bit: (path, mode, owner, group)."""
    return privilege_scan(stream)["setuid"]


def require_image(files, passwd, minimum):
    """Refuse an input that cannot be the image's filesystem (#176 review)."""
    if not passwd:
        raise ValueError("no /etc/passwd in the input: not an image filesystem")
    if files < minimum:
        raise ValueError(f"only {files} files in the input, fewer than {minimum}: not the whole image")


def setuid_allowlist(text, name="setuid.allow"):
    entries = read_list(text, 3, name)
    for (mode, owner, path), _, number in entries:
        if not re.fullmatch(r"[0-7]{4}", mode) or not int(mode, 8) & 0o6000:
            raise ValueError(f"{name}:{number}: {mode} has neither the setuid nor the setgid bit")
        if not re.fullmatch(r"[a-z_][a-z0-9_-]*:[a-z_][a-z0-9_-]*", owner):
            raise ValueError(f"{name}:{number}: expected owner:group, got {owner}")
        if not path.startswith("/") or "//" in path:
            raise ValueError(f"{name}:{number}: {path} is not an absolute path")
    unique(entries, lambda parts: parts[2], name)
    return {path: (mode, owner) for (mode, owner, path), _, _ in entries}


def capability_allowlist(text, name="capabilities.allow"):
    entries = read_list(text, 2, name)
    for (path, caps), _, number in entries:
        if not path.startswith("/") or "//" in path:
            raise ValueError(f"{name}:{number}: {path} is not an absolute path")
        if not re.fullmatch(r"cap_[a-z0-9_]+(?:,cap_[a-z0-9_]+)*\+p[ei]*", caps):
            raise ValueError(f"{name}:{number}: {caps} is not cap_x[,cap_y]+flags")
    unique(entries, lambda parts: parts[0], name)
    return {path: caps for (path, caps), _, _ in entries}


def compare_setuid(found, allowed):
    """(files not allowed as found, allowlisted paths that are absent)."""
    unexpected = [entry for entry in found if allowed.get(entry[0]) != (entry[1], f"{entry[2]}:{entry[3]}")]
    absent = sorted(set(allowed) - {path for path, _, _, _ in found})
    return unexpected, absent


def cmd_setuid(args):
    allowed = setuid_allowlist(Path(args.allow).read_text(), Path(args.allow).name)
    caps_file = Path(args.capabilities_allow or Path(args.allow).with_name("capabilities.allow"))
    allowed_caps = capability_allowlist(caps_file.read_text(), caps_file.name)
    scan = privilege_scan(sys.stdin.buffer)
    require_image(scan["files"], scan["passwd"], args.min_files)
    found = scan["setuid"]
    unexpected, absent = compare_setuid(found, allowed)
    caps_unexpected = [(path, caps) for path, caps in scan["capabilities"] if allowed_caps.get(path) != caps]
    for path, caps in scan["capabilities"]:
        mark = "  NOT ALLOWED" if (path, caps) in caps_unexpected else ""
        print(f"  capability {caps} {path}{mark}")
    for path, mode, owner, group in found:
        mark = "  NOT ALLOWED" if (path, mode, owner, group) in unexpected else ""
        print(f"  {mode} {owner}:{group} {path}{mark}")
        if mark and path in allowed:
            print(f"       allowlisted as {allowed[path][0]} {allowed[path][1]}")
    for path in absent:
        print(f"  note: {path} is allowlisted but not in the image; drop it from {Path(args.allow).name}")
    for path in sorted(set(allowed_caps) - {path for path, _ in scan["capabilities"]}):
        print(f"  note: {path} is allowlisted with a capability but has none; drop it from {caps_file.name}")
    bad = len(unexpected) + len(caps_unexpected)
    status = "FAILED" if bad else "OK"
    print(f"ANDROMEDA_TEST_SETUID_{status} files={len(found)} allowed={len(allowed)}"
          f" capabilities={len(scan['capabilities'])} unexpected={bad} scanned={scan['files']}")
    return int(bool(bad))


# --- secrets (T12 §4.15) --------------------------------------------------------------

# Content rules apply to every regular file. A rule's regular expression runs on
# a chunk only when one of its literal needles occurs there. Token formats are
# the providers' published prefixes; each needs enough random characters after
# the prefix that documentation placeholders do not match.
CONTENT_RULES = [
    # PEM, OpenSSH and PGP private keys. Key material must follow the header (also
    # through "\n" escapes in source code), so parsers that only name the header pass.
    ("private-key", (b"PRIVATE KEY",),
     rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:\s|\\[nr])*"
     rb"(?:[A-Za-z-]+: [^\n\\]*(?:\s|\\[nr])+)*[A-Za-z0-9+/]{40}"),
    ("github-token", (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_"),
     rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    ("aws-access-key-id", (b"AKIA", b"ASIA"), rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    ("anthropic-key", (b"sk-ant-",), rb"sk-ant-[A-Za-z0-9_-]{32,}"),
    ("openai-key", (b"T3BlbkFJ",), rb"sk-[A-Za-z0-9_-]{16,}T3BlbkFJ[A-Za-z0-9_-]{16,}"),
    ("google-api-key", (b"AIza",), rb"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    ("slack-token", (b"xox",), rb"(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9-]{10,}"),
    ("gitlab-token", (b"glpat-",), rb"glpat-[A-Za-z0-9_-]{20,}"),
    ("npm-token", (b"npm_",), rb"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"),
    # The fake keys of the acceptance tests (T17 §4.4) must never reach an image.
    ("andromeda-canary", (b"ANDROMEDA-CANARY",), rb"ANDROMEDA-CANARY-[A-Za-z0-9]{6,}"),
]
# Applied only to files named .npmrc or npmrc: a registry credential.
NPMRC_AUTH = re.compile(rb"(?m)^[ \t]*(?:\S*:)?_(?:authToken|auth|password)[ \t]*=[ \t]*\S")
SSH_KEY_FILES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
CREDENTIAL_FILES = {".git-credentials", ".netrc", ".pypirc"}
CREDENTIAL_SUFFIXES = ("/.docker/config.json", "/.aws/credentials", "/.config/gh/hosts.yml", "/.kube/config")
HISTORY_FILES = {".bash_history", ".zsh_history", ".python_history", ".node_repl_history", ".psql_history"}
CHUNK = 4 * MiB
OVERLAP = 4096


def path_findings(path, member):
    """PATH_RULES: what a path alone gives away, whatever the content."""
    name = PurePosixPath(path).name
    if name == ".git":
        yield "git-metadata"                       # a repository's history and possibly its remotes' credentials
    if fnmatch.fnmatchcase(path, "/etc/ssh/ssh_host_*"):
        yield "ssh-host-key"                       # every container would share one host identity
    if name in SSH_KEY_FILES and member.isreg():
        yield "ssh-private-key-file"
    if member.isreg() and (name in CREDENTIAL_FILES or path.endswith(CREDENTIAL_SUFFIXES)):
        yield "credential-file"
    if member.isreg() and name in HISTORY_FILES and member.size:
        yield "shell-history"                      # a build-time shell session, with whatever was typed
    if path in ("/etc/machine-id", "/var/lib/dbus/machine-id") and member.isreg() and member.size:
        yield "machine-id"                         # T12 §4.15: empty, so each boot gets its own


PATH_RULES = ["git-metadata", "ssh-host-key", "ssh-private-key-file", "credential-file", "shell-history",
              "machine-id"]
COMPILED = [(name, needles, re.compile(pattern)) for name, needles, pattern in CONTENT_RULES]


def content_findings(stream, npmrc):
    """{rule: matched bytes} for one file, read in overlapping chunks."""
    hits, tail = {}, b""
    while chunk := stream.read(CHUNK):
        data = tail + chunk
        for name, needles, pattern in COMPILED:
            if name not in hits and any(needle in data for needle in needles):
                if match := pattern.search(data):
                    hits[name] = match.group()
        if npmrc and "npm-auth" not in hits and (match := NPMRC_AUTH.search(data)):
            hits["npm-auth"] = match.group()
        tail = data[-OVERLAP:]
    return hits


def scan_members(tar, findings, where=""):
    """Scan one filesystem tar (an export or one layer) into findings; returns
    (regular files, whether /etc/passwd is there). Whiteouts only mark deletions."""
    files, passwd = 0, False
    for member in tar:
        path = member_path(member)
        if PurePosixPath(path).name.startswith(".wh."):
            continue
        findings.extend((rule, path, "", where) for rule in path_findings(path, member))
        if member.isreg():
            files += 1
            passwd = passwd or path == "/etc/passwd"
            npmrc = PurePosixPath(path).name in (".npmrc", "npmrc")
            for rule, match in content_findings(tar.extractfile(member), npmrc).items():
                findings.append((rule, path, hashlib.sha256(match).hexdigest()[:12], where))
    return files, passwd


def secret_scan(stream):
    """[(rule, path, sha256 prefix of the match or "")] over a filesystem tar, and the file count."""
    findings = []
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        files, _ = scan_members(tar, findings)
    return sorted((rule, path, digest) for rule, path, digest, _ in findings), files


def secret_scan_image(saved):
    """The same rules over every layer of a `docker image save` archive, so a file
    one layer adds and a later one deletes is still found, and over the image
    configuration: Env, Labels and the build commands in the history (#176 review).

    Returns ([(rule, path, digest, where)], files, whether /etc/passwd is in a layer).
    """
    manifest, _ = image_size.layer_sizes(saved)
    findings, files, passwd = [], 0, False
    for index, name in enumerate(manifest["Layers"]):
        with saved.extractfile(name) as blob, tarfile.open(fileobj=blob, mode="r|*") as layer:
            count, has_passwd = scan_members(layer, findings, f"layer {index}")
        files += count
        passwd = passwd or has_passwd
    config = saved.extractfile(manifest["Config"]).read()
    for rule, match in content_findings(io.BytesIO(config), False).items():
        findings.append((rule, "<image configuration>", hashlib.sha256(match).hexdigest()[:12], "config"))
    return sorted(findings), files, passwd


def secret_allowlist(text, name="secrets.allow"):
    rules = {rule for rule, _, _ in CONTENT_RULES} | set(PATH_RULES) | {"npm-auth"}
    entries = read_list(text, 2, name)
    for (rule, glob), _, number in entries:
        if rule not in rules:
            raise ValueError(f"{name}:{number}: unknown rule {rule}")
        if not glob.startswith("/"):
            raise ValueError(f"{name}:{number}: {glob} is not an absolute path or glob")
    unique(entries, lambda parts: parts, name)
    return [parts for parts, _, _ in entries]


def cmd_secrets(args):
    allowed = secret_allowlist(Path(args.allow).read_text(), Path(args.allow).name) if args.allow else []
    if args.image:
        with image_size.saved(args.image) as saved:
            findings, files, passwd = secret_scan_image(saved)
    else:
        findings = []
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
            files, passwd = scan_members(tar, findings)
        findings.sort()
    require_image(files, passwd, args.min_files)
    used, reported = set(), []
    for rule, path, digest, where in findings:
        # The image configuration has no path to allow: anything found there fails.
        allow = next(((r, g) for r, g in allowed if r == rule and fnmatch.fnmatchcase(path, g)), None)
        if allow and where != "config":
            used.add(allow)
            continue
        reported.append((rule, path, digest))
        # Only a hash prefix of what matched: a real secret must not reach the CI log either.
        print(f"  {rule}: {path}" + (f" ({where})" if where else "")
              + (f" (sha256 {digest}…)" if digest else ""))
    for rule, glob in allowed:
        if (rule, glob) not in used:
            print(f"  note: allowance {rule} {glob} matched nothing; drop it")
    status = "FAILED" if reported else "OK"
    print(f"ANDROMEDA_TEST_SECRET_SCAN_{status} files={files} findings={len(reported)}"
          f" allowed={len(findings) - len(reported)}")
    return int(bool(reported))


# --- SBOM and licence notices (T12 §4.13) ----------------------------------------------

BINARIES = ("andromeda", "andromedad", "andromeda-sandbox", "andromeda-init")
# Each must be there for its crates to be checked; andromeda-init is optional until T04-7.
REQUIRED_BINARIES = ("andromeda", "andromedad", "andromeda-sandbox")
DOC = "/usr/share/doc"
THIRD_PARTY = DOC + "/andromeda/third-party"
LISA = "/usr/lib/andromeda/lisa"
NODE_LICENSE = "/usr/lib/andromeda/node/LICENSE"
TEXTS = (DOC + "/andromeda/LICENSE", THIRD_PARTY + "/rust.html", THIRD_PARTY + "/node/LICENSE",
         THIRD_PARTY + "/npm.txt", NODE_LICENSE, "/var/lib/dpkg/status")
# A package.json that is a package: the LISA directory itself, or directly under
# a node_modules directory (under its @scope for scoped packages).
NPM_PACKAGE = re.compile(r"(?:node_modules/(?:@[^/]+/)?[^/]+/)*package\.json")


def dpkg_installed(text):
    """{package: version} of the installed packages in a dpkg status file."""
    found = {}
    for paragraph in re.split(r"\n[ \t]*\n", text):
        fields = {}
        for line in paragraph.splitlines():
            if line[:1] not in (" ", "\t") and ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if "Package" in fields and fields.get("Status", "").endswith(" ok installed"):
            found[fields["Package"]] = fields.get("Version", "")
    return found


def resolve(path, links, limit=40):
    """path with every symbolic link among its components followed, as in the image."""
    parts = [part for part in path.split("/") if part]
    resolved = "/"
    while parts:
        candidate = posixpath.join(resolved, parts.pop(0))
        if candidate in links:
            limit -= 1
            if limit < 0:
                raise ValueError(f"symbolic link loop at {candidate}")
            target = links[candidate]
            base = "/" if target.startswith("/") else resolved
            parts = [part for part in posixpath.normpath(posixpath.join(base, target)).split("/") if part] + parts
            resolved = "/"
        else:
            resolved = candidate
    return resolved


def image_facts(stream):
    """What check_sbom() needs from a filesystem tar, read in one pass."""
    facts = {"files": set(), "links": {}, "texts": {}, "npm": {}, "binaries": {}}
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            path = member_path(member)
            if member.issym():
                facts["links"][path] = member.linkname
                continue
            if member.islnk():
                facts["links"][path] = "/" + member.linkname.lstrip("./")
                continue
            if not member.isreg():
                continue
            facts["files"].add(path)
            under_lisa = path.startswith(LISA + "/") and path.endswith("/package.json")
            name = PurePosixPath(path).name
            if path in TEXTS or (under_lisa and NPM_PACKAGE.fullmatch(path[len(LISA) + 1:])) \
                    or (path.startswith("/usr/bin/") and name in BINARIES):
                data = tar.extractfile(member).read()
                if path.startswith("/usr/bin/"):
                    facts["binaries"][name] = auditable.packages(data)
                elif under_lisa and path not in TEXTS:
                    facts["npm"][path] = data
                else:
                    facts["texts"][path] = data.decode("utf-8", "replace")
    return facts


def spdx_components(document):
    """{purl type: {(name, version)}} of an SPDX JSON document; "" for packages without a purl."""
    found = {}
    for package in document.get("packages", []):
        kind = ""
        for reference in package.get("externalRefs", []):
            if reference.get("referenceType") == "purl":
                kind = reference["referenceLocator"].split(":", 1)[1].split("/", 1)[0]
        found.setdefault(kind, set()).add((package.get("name", ""), package.get("versionInfo", "")))
    return found


LISA_PACKAGE = "node_modules/@oratis/lisa"


def lisa_packages(facts):
    """[(name, version, path relative to LISA's directory)]: every npm package installed under
    LISA's directory, where `npm ci` put integrations/lisa/runtime/ (T11 §4.2.1); the
    directory's own package.json is that runtime wrapper (Andromeda's, private), not one."""
    root = LISA
    packages = []
    for path, data in sorted(facts["npm"].items()):
        if not path.startswith(root + "/") or path == root + "/package.json":
            continue
        try:
            manifest = json.loads(data)
        except ValueError:
            continue
        name, version = manifest.get("name"), manifest.get("version")
        if isinstance(name, str) and isinstance(version, str) and name and version:
            relative = posixpath.dirname(path[len(root) + 1:]) or "."
            packages.append((name, version, relative))
    return packages


def check_sbom(facts, document, lock):
    """{check: (number checked, [what is missing])}, in report order."""
    sbom = spdx_components(document)
    deb, npm, cargo = (sbom.get(kind, set()) for kind in ("deb", "npm", "cargo"))
    texts = facts["texts"]
    dpkg = dpkg_installed(texts.get("/var/lib/dpkg/status", ""))
    lisa = lisa_packages(facts)
    root = [(name, version) for name, version, path in lisa if path == LISA_PACKAGE]
    binaries = {name: packages for name, packages in sorted(facts["binaries"].items())}
    crates = sorted({(p["name"], p["version"], p.get("source", "")) for packages in binaries.values()
                     for p in packages or []})
    node = lock["node"]["version"]
    npm_lines = [line.split("\t") for line in texts.get(THIRD_PARTY + "/npm.txt", "").splitlines()
                 if line and not line.startswith("#")]
    # UNKNOWN is what npm-licenses.py writes for a package that declares no licence (#183 review).
    npm_listed = {(fields[0], fields[1]) for fields in npm_lines
                  if len(fields) >= 3 and fields[2].strip() not in ("", "UNKNOWN")}
    reviewed = auditable.unlinked_reviewed(auditable.UNLINKED.read_text())
    rust_html = texts.get(THIRD_PARTY + "/rust.html", "")

    def missing(items, present, show=lambda item: f"{item[0]} {item[1]}"):
        return [show(item) for item in items if item not in present]

    checks = {
        "dpkg in SBOM": (len(dpkg), missing(sorted(dpkg.items()), deb)),
        "Node in SBOM": (1, [] if any(component == ("node", node) for kind in sbom.values() for component in kind)
                         else [f"node {node}"]),
        "LISA in SBOM": (1, [f"LISA {lock['lisa']['version']} (installed: {root})"]
                         if len(root) != 1 or root[0][1] != lock["lisa"]["version"] or root[0] not in npm
                         else []),
        "npm in SBOM": (len(lisa), missing(sorted({(n, v) for n, v, _ in lisa}), npm)),
        "Rust in SBOM": (len(crates), [f"{name}: no cargo auditable data" for name, packages in binaries.items()
                                       if packages is None]
                         + [f"/usr/bin/{name} is missing" for name in REQUIRED_BINARIES if name not in binaries]
                         + missing([(n, v) for n, v, _ in crates], cargo)),
        "Andromeda LICENSE": (1, [] if texts.get(DOC + "/andromeda/LICENSE", "").strip()
                              else [DOC + "/andromeda/LICENSE"]),
        # Either with its licence, or in the notice's list of crates the binaries record
        # but do not compile in (rust-licenses.py explains why there are such), which
        # only rust-unlinked.txt's reviewed crates may be in (#183 review).
        "Rust notice": (len([c for c in crates if c[2] != "local"]),
                        [f"{n} {v}" for n, v, source in crates if source != "local"
                         and f'data-crate="{n}@{v}"' not in rust_html
                         and not (f'data-crate-unlinked="{n}@{v}"' in rust_html
                                  and auditable.is_reviewed(n, v, reviewed))]),
        "Node notice": (1, [] if texts.get(NODE_LICENSE, "").strip()
                        and texts.get(THIRD_PARTY + "/node/LICENSE") == texts.get(NODE_LICENSE)
                        else [THIRD_PARTY + "/node/LICENSE differs from Node's LICENSE or is missing"]),
        "npm notice": (len(lisa), missing(sorted({(n, v) for n, v, _ in lisa}), npm_listed)),
        "Debian copyright": (len(dpkg), [f"{name}: no {DOC}/{name}/copyright" for name in sorted(dpkg)
                                         if resolve(f"{DOC}/{name}/copyright", facts["links"]) not in facts["files"]]),
    }
    return checks


def cmd_sbom(args):
    document = json.loads(Path(args.sbom).read_text())
    if not str(document.get("spdxVersion", "")).startswith("SPDX-"):
        raise ValueError(f"{args.sbom} is not an SPDX JSON document")
    lock = tomllib.loads(Path(args.lock).read_text())
    facts = image_facts(sys.stdin.buffer)
    if "/var/lib/dpkg/status" not in facts["texts"]:
        raise ValueError("the input tar has no /var/lib/dpkg/status: not an image filesystem")
    failed = 0
    for check, (count, absent) in check_sbom(facts, document, lock).items():
        print(f"  {check:<20}{count:>6} checked, {len(absent)} missing")
        for item in absent[:10]:
            print(f"      {item}")
        if len(absent) > 10:
            print(f"      … and {len(absent) - 10} more")
        failed += bool(absent)
    totals = " ".join(sorted(f"{kind or 'other'}={len(items)}" for kind, items in spdx_components(document).items()))
    print(f"ANDROMEDA_TEST_SBOM_{'FAILED' if failed else 'OK'} {totals}" + (f" failed_checks={failed}" if failed else ""))
    return int(bool(failed))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    layers = sub.add_parser("layers", help="G-A3 sizes from docker image save")
    layers.add_argument("image")
    layers.add_argument("--profile")
    layers.add_argument("--arch", choices=["amd64", "arm64"])
    layers.add_argument("--budgets", default=str(ROOT / "tests/footprint/budgets.toml"))
    layers.add_argument("--report", help="also write the measurement as JSON")
    layers.set_defaults(run=cmd_layers)
    packages = sub.add_parser("packages", help="G-F1: dpkg status tar on stdin")
    packages.add_argument("--deny", required=True)
    packages.set_defaults(run=cmd_packages)
    setuid = sub.add_parser("setuid", help="filesystem tar on stdin")
    setuid.add_argument("--allow", required=True)
    setuid.add_argument("--capabilities-allow", help="default: capabilities.allow beside --allow")
    setuid.add_argument("--min-files", type=int, default=MIN_FILES)
    setuid.set_defaults(run=cmd_setuid)
    secrets = sub.add_parser("secrets", help="every layer of --image, or a filesystem tar on stdin")
    secrets.add_argument("--allow")
    secrets.add_argument("--image", help="scan `docker image save` of this image")
    secrets.add_argument("--min-files", type=int, default=MIN_FILES)
    secrets.set_defaults(run=cmd_secrets)
    sbom = sub.add_parser("sbom", help="filesystem tar on stdin, SPDX JSON SBOM in --sbom")
    sbom.add_argument("--sbom", required=True)
    sbom.add_argument("--lock", default=str(ROOT / "integrations/lisa/lisa.lock.toml"))
    sbom.set_defaults(run=cmd_sbom)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"image_checks {args.command}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
