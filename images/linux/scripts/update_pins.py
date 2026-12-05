#!/usr/bin/env python3
"""Refresh the Linux image pins (T12 §4.2, T17 §4.8.6 and §4.9).

    update_pins.py [--node] [--snapshot] [--digests] [--summary FILE] [--dry-run]

--node      the newest Node.js release of the pinned major line, written into
            integrations/lisa/lisa.lock.toml [node] (version and one sha256 per
            architecture). The checksums are taken only from SHASUMS256.txt.asc
            after gpg verified it was signed by one of the release keys pinned
            in node-release-keys.txt; nothing unverified is ever written.
--snapshot  the newest snapshot.debian.org timestamp (today, 00:00 UTC) as the
            Containerfile's ARG DEBIAN_SNAPSHOT, after checking the snapshot
            serves trixie. Never moves backwards.
--digests   the current digest of each `FROM docker.io/…:tag@sha256:…` line
            (only while Renovate is not active, T17 §4.9).

Prints one line per change and, with --summary, writes a Markdown list for the
pins pull request. Exits 0 whether or not anything changed; 1 on any failure,
leaving the files untouched.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LOCK = ROOT / "integrations/lisa/lisa.lock.toml"
CONTAINERFILE = ROOT / "images/linux/Containerfile"
KEYS = Path(__file__).with_name("node-release-keys.txt")

NODE_DIST = "https://nodejs.org/dist"
SNAPSHOT = "https://snapshot.debian.org/archive/debian"
KEYSERVERS = ("hkps://keys.openpgp.org", "hkps://keyserver.ubuntu.com")
# The tarballs fetch-node.sh and the Containerfile download.
NODE_ASSETS = {"amd64": "linux-x64", "arm64": "linux-arm64"}
DOCKER_HUB = re.compile(
    r"^(FROM\s+(?:--\S+\s+)*)docker\.io/(library/[a-z0-9._-]+):([A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})",
    re.MULTILINE,
)
SNAPSHOT_ARG = re.compile(r"^ARG DEBIAN_SNAPSHOT=(\d{8}T\d{6}Z)\s*$", re.MULTILINE)


class PinError(Exception):
    """A refresh that must not be written."""


def fetch(url, headers=None, method="GET"):
    """The body (or, for HEAD, the headers) of an https URL."""
    if not url.startswith("https://"):
        raise PinError(f"refusing a non-https URL: {url}")
    request = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.headers if method == "HEAD" else response.read()
    except OSError as error:
        raise PinError(f"{url}: {error}") from error


# --- Node -------------------------------------------------------------------


def pinned_fingerprints(text):
    """The 40-hex fingerprints in node-release-keys.txt (comments allowed)."""
    found = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if not re.fullmatch(r"[0-9A-F]{40}", line):
            raise PinError(f"node-release-keys.txt: not a fingerprint: {line!r}")
        found.append(line)
    if not found:
        raise PinError("node-release-keys.txt lists no fingerprints")
    return found


def latest_node(index, major):
    """The newest `major.x.y` in nodejs.org/dist/index.json."""
    best = None
    for entry in index:
        match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", entry.get("version", ""))
        if match and int(match[1]) == major:
            version = tuple(int(part) for part in match.groups())
            best = max(best, version) if best else version
    if not best:
        raise PinError(f"no Node {major}.x release in index.json")
    return ".".join(str(part) for part in best)


def node_checksums(verified, version):
    """sha256 per architecture from the verified SHASUMS256.txt text."""
    sums = {}
    for line in verified.splitlines():
        parts = line.split()
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            sums[parts[1]] = parts[0]
    out = {}
    for arch, asset in NODE_ASSETS.items():
        name = f"node-v{version}-{asset}.tar.xz"
        if name not in sums:
            raise PinError(f"SHASUMS256.txt has no {name}")
        out[arch] = sums[name]
    return out


def gpg(home, *args, data=None):
    return subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--no-tty", *args],
        input=data,
        capture_output=True,
        check=False,
    )


def import_from_keyservers(home, fingerprints):
    """Fetch each pinned key by full fingerprint; a key no server has is skipped
    (verification below still requires the signer's key to be one of them)."""
    for fingerprint in fingerprints:
        for server in KEYSERVERS:
            if gpg(home, "--keyserver", server, "--recv-keys", fingerprint).returncode == 0:
                break


def verify_clearsigned(asc, fingerprints, import_keys=import_from_keyservers):
    """The signed text of a clearsigned file, only if a pinned key signed it."""
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        import_keys(home, fingerprints)
        out = Path(home) / "verified.txt"
        result = gpg(home, "--status-fd", "1", "--output", str(out), "--decrypt", data=asc)
        status = result.stdout.decode(errors="replace").splitlines()
        if result.returncode != 0 or any(
            line.startswith(("[GNUPG:] BADSIG", "[GNUPG:] ERRSIG", "[GNUPG:] EXPKEYSIG", "[GNUPG:] REVKEYSIG"))
            for line in status
        ):
            raise PinError("SHASUMS256.txt.asc: the signature does not verify")
        signers = set()
        for line in status:
            fields = line.split()
            if fields[:2] == ["[GNUPG:]", "VALIDSIG"]:
                # The primary key's fingerprint is the last field; a key with
                # no subkey reports only its own.
                signers.add(fields[-1].upper())
                signers.add(fields[2].upper())
        if not signers & set(fingerprints):
            raise PinError("SHASUMS256.txt.asc is not signed by a pinned Node release key")
        return out.read_text()


def rewrite_node(lock_text, version, sums):
    """lisa.lock.toml with only the [node] values replaced."""
    tomllib.loads(lock_text)
    match = re.search(r"(?ms)^\[node\]\n(.*?)(?=^\[|\Z)", lock_text)
    if not match:
        raise PinError("lisa.lock.toml has no [node] table")
    section = match[1]
    for key, value in (
        ("version", version),
        ("sha256_amd64", sums["amd64"]),
        ("sha256_arm64", sums["arm64"]),
    ):
        section, count = re.subn(rf'(?m)^{key} = "[^"]*"$', f'{key} = "{value}"', section)
        if count != 1:
            raise PinError(f"lisa.lock.toml [node] must have exactly one {key}")
    new = lock_text[: match.start(1)] + section + lock_text[match.end(1) :]
    parsed = tomllib.loads(new)["node"]
    if (parsed["version"], parsed["sha256_amd64"], parsed["sha256_arm64"]) != (
        version,
        sums["amd64"],
        sums["arm64"],
    ):
        raise PinError("rewriting lisa.lock.toml [node] went wrong")
    return new


def refresh_node(lock_text, fingerprints, get=fetch, verify=verify_clearsigned):
    current = tomllib.loads(lock_text)["node"]["version"]
    major = int(current.split(".")[0])
    version = latest_node(json.loads(get(f"{NODE_DIST}/index.json")), major)
    asc = get(f"{NODE_DIST}/v{version}/SHASUMS256.txt.asc")
    sums = node_checksums(verify(asc, fingerprints), version)
    new = rewrite_node(lock_text, version, sums)
    if new == lock_text:
        return new, None
    if version == current:
        return new, f"Node {version}: checksums corrected from the verified SHASUMS256.txt.asc"
    return new, f"Node {current} → {version} (verified SHASUMS256.txt.asc)"


# --- Debian snapshot ----------------------------------------------------------


def refresh_snapshot(containerfile, today, get=fetch):
    matches = SNAPSHOT_ARG.findall(containerfile)
    if len(matches) != 1:
        raise PinError("the Containerfile must have exactly one ARG DEBIAN_SNAPSHOT=")
    current = matches[0]
    wanted = today.strftime("%Y%m%dT000000Z")
    if wanted <= current:
        return containerfile, None
    # The snapshot answers for any timestamp with the newest state before it;
    # make sure it serves trixie there before pinning it.
    get(f"{SNAPSHOT}/{wanted}/dists/trixie/InRelease")
    new = SNAPSHOT_ARG.sub(f"ARG DEBIAN_SNAPSHOT={wanted}", containerfile)
    return new, f"Debian snapshot {current} → {wanted}"


# --- Base image digests --------------------------------------------------------

MANIFEST_TYPES = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


def docker_hub_digest(repository, tag, get=fetch):
    """The digest Docker Hub serves for repository:tag (the multi-arch index)."""
    token = json.loads(
        get(
            "https://auth.docker.io/token?service=registry.docker.io"
            f"&scope=repository:{repository}:pull"
        )
    )["token"]
    headers = get(
        f"https://registry-1.docker.io/v2/{repository}/manifests/{tag}",
        headers={"Authorization": f"Bearer {token}", "Accept": MANIFEST_TYPES},
        method="HEAD",
    )
    digest = headers.get("Docker-Content-Digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise PinError(f"docker.io/{repository}:{tag}: no digest in the registry's answer")
    return digest.removeprefix("sha256:")


def refresh_digests(containerfile, resolve=docker_hub_digest):
    notes = []

    def replace(match):
        prefix, repository, tag, old = match.groups()
        new = resolve(repository, tag)
        if new != old:
            notes.append(f"docker.io/{repository}:{tag} {old[:12]} → {new[:12]}")
        return f"{prefix}docker.io/{repository}:{tag}@sha256:{new}"

    return DOCKER_HUB.sub(replace, containerfile), notes


# --- Command line ----------------------------------------------------------------


def main(argv=None, lock=LOCK, containerfile=CONTAINERFILE, keys=KEYS, today=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--node", action="store_true")
    parser.add_argument("--snapshot", action="store_true")
    parser.add_argument("--digests", action="store_true")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if not (args.node or args.snapshot or args.digests):
        parser.error("choose at least one of --node, --snapshot, --digests")
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    try:
        lock_text, cf_text = lock.read_text(), containerfile.read_text()
        new_lock, new_cf, notes = lock_text, cf_text, []
        if args.node:
            new_lock, note = refresh_node(lock_text, pinned_fingerprints(keys.read_text()))
            notes += [note] if note else []
        if args.snapshot:
            new_cf, note = refresh_snapshot(new_cf, today)
            notes += [note] if note else []
        if args.digests:
            new_cf, digest_notes = refresh_digests(new_cf)
            notes += digest_notes
    except (PinError, OSError, KeyError, ValueError) as error:
        print(f"update-pins: {error}", file=sys.stderr)
        return 1
    for note in notes:
        print(f"update-pins: {note}")
    if not notes:
        print("update-pins: every pin is current")
    if args.summary:
        args.summary.write_text("".join(f"- {note}\n" for note in notes))
    if not args.dry_run:
        if new_lock != lock_text:
            lock.write_text(new_lock)
        if new_cf != cf_text:
            containerfile.write_text(new_cf)
    return 0


if __name__ == "__main__":
    sys.exit(main())
