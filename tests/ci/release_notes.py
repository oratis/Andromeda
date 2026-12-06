#!/usr/bin/env python3
"""Release notes of release.yml, with the verification commands (T17 §4.10).

    release_notes.py render --tag v0.2.0 --prerelease false \\
        --sums assets/SHA256SUMS --images out/images.json \\
        [--sources out/sources.json] [--snapshot 20261201T000000Z] > notes.md
    release_notes.py script notes.md --sums assets/SHA256SUMS > verify.sh
    release_notes.py assets assets --tag v0.2.0 --targets "x86_64-unknown-linux-musl …" \
        --images "cli/amd64 cli/arm64"

`render` writes the notes. `images.json` maps each profile to its index
digest, its tags and its per-architecture digests:
    {"cli": {"index": "sha256:…", "tags": ["0.2.0-cli", "0.2-cli"],
             "platforms": {"amd64": "sha256:…", "arm64": "sha256:…"}}}

GPL sources (coordinator, 2026-12-06; T12 §9 #5, §4.13): a final release
carries the sources artifact of the image's Debian packages (T12-14), given as
`sources.json` (`{"ref": "ghcr.io/oratis/andromeda:<version>-sources",
"digest": "sha256:…"}`); `render` refuses a final release without it, and the
notes give the pull command and, under Verify, its signature check. A
pre-release without one (none since T12-14: release.yml builds the sources for
every tag) names the Debian snapshot the image was installed from (`ARG
DEBIAN_SNAPSHOT` in images/linux/Containerfile unless given) and where the
matching sources are, on snapshot.debian.org at that date.

`script` prints the shell commands of the notes' "Verify" section, exactly as
printed there, followed by a provenance check of every file in SHA256SUMS.
The release job runs it before it tags the images or creates the release, so
the commands the notes give users are known to pass.

`assets` checks that a directory holds exactly the files the build jobs are
to hand over for this tag (each with its `.sha256`), and nothing else: the
build jobs run code the release job does not trust (a dependency's
`build.rs`, say), and a file name of theirs would otherwise reach the
signing job's shell through SHA256SUMS and the verification script (#260
review). Names are also held to [`ASSET`] wherever they are read, and every
name is quoted where it becomes a command.

Decision Q9 (dev README §7): keyless signatures only; the certificate identity
is release.yml on a v* tag of this repository, the issuer GitHub's OIDC
provider. The two constants below are the only place they are written in code.
"""

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTAINERFILE = ROOT / "images/linux/Containerfile"
SNAPSHOT = re.compile(r"[0-9]{8}T[0-9]{6}Z")

# A release file name: no shell, Markdown or path metacharacter.
ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
TARGET = re.compile(r"[a-z0-9_]+(-[a-z0-9_]+)+")
IMAGE_LABEL = re.compile(r"[a-z0-9]+/[a-z0-9]+")

REPOSITORY = "oratis/Andromeda"
IMAGE_REPOSITORY = "ghcr.io/oratis/andromeda"
CERTIFICATE_IDENTITY_REGEXP = r"^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v"
CERTIFICATE_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# What release.yml cannot build yet, with the task that brings it (T17 §4.8.5).
PENDING = [
    ("the `gui` image", "T12-9"),
    ("VM disk images and the microVM artifacts", "T12-10 to T12-13, T17-11"),
    ("the macOS app (DMG)", "T14"),
    ("FreeBSD packages", "T15"),
    ("the Android app (APK) and its signing key", "T16"),
    ("acceptance gates on both architectures (G-P1)", "T17-8, T17-15"),
]


def cosign_identity_flags():
    return (f"  --certificate-identity-regexp '{CERTIFICATE_IDENTITY_REGEXP}' \\\n"
            f"  --certificate-oidc-issuer {CERTIFICATE_OIDC_ISSUER}")


def gh_attestation_command(path):
    return (f"gh attestation verify {shlex.quote(path)} --repo {REPOSITORY} \\\n"
            f"  --cert-identity-regex '{CERTIFICATE_IDENTITY_REGEXP}' \\\n"
            f"  --cert-oidc-issuer {CERTIFICATE_OIDC_ISSUER}")


def read_sums(path):
    entries = []
    with open(path) as handle:
        for line in handle:
            match = re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line.rstrip("\n"))
            if not match:
                raise ValueError(f"{path}: not a sha256sum line: {line!r}")
            if not ASSET.fullmatch(match[2]):
                raise ValueError(f"{path}: {match[2]!r} is not a release file name")
            entries.append((match[2], match[1]))
    if not entries:
        raise ValueError(f"{path}: empty")
    return entries


def expected_assets(tag, targets, images):
    """The files the build jobs hand the release job for `tag`: each CLI
    target's archive and SBOM, each image's SBOM (`profile/arch`)."""
    names = set()
    for target in targets:
        if not TARGET.fullmatch(target):
            raise ValueError(f"{target!r} is not a target triple")
        names |= {f"andromeda-{tag}-{target}.tar.gz", f"andromeda-{tag}-{target}.spdx.json"}
    for label in images:
        if not IMAGE_LABEL.fullmatch(label):
            raise ValueError(f"{label!r} is not <profile>/<arch>")
        profile, arch = label.split("/")
        names.add(f"andromeda-{tag}-image-{profile}-{arch}.spdx.json")
    for name in names:
        if not ASSET.fullmatch(name):
            raise ValueError(f"{name!r} is not a release file name")
    return names


def check_assets(directory, tag, targets, images):
    """`directory` holds exactly the expected files and their `.sha256`
    files: regular files, nothing else."""
    want = expected_assets(tag, targets, images)
    want |= {f"{name}.sha256" for name in want}
    entries = list(Path(directory).iterdir())
    have = {entry.name for entry in entries}
    problems = []
    if have - want:
        problems.append(f"unexpected {sorted(have - want)!r}")
    if want - have:
        problems.append(f"missing {sorted(want - have)}")
    problems += [f"{entry.name!r} is not a regular file" for entry in entries
                 if entry.name in want and (entry.is_symlink() or not entry.is_file())]
    if problems:
        raise ValueError(f"{directory}: " + "; ".join(problems))


def debian_snapshot(containerfile=CONTAINERFILE):
    """The snapshot.debian.org timestamp every apt install of the image reads."""
    for line in Path(containerfile).read_text().splitlines():
        match = re.fullmatch(r"ARG DEBIAN_SNAPSHOT=(\S+)", line.strip())
        if match:
            if not SNAPSHOT.fullmatch(match[1]):
                raise ValueError(f"{containerfile}: DEBIAN_SNAPSHOT {match[1]!r} is not YYYYMMDDTHHMMSSZ")
            return match[1]
    raise ValueError(f"{containerfile}: no ARG DEBIAN_SNAPSHOT=")


def check_sources(sources):
    ref, digest = sources.get("ref", ""), sources.get("digest", "")
    if (not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or not re.fullmatch(re.escape(IMAGE_REPOSITORY) + r":[0-9A-Za-z._-]+-sources", ref)):
        raise ValueError(f"sources.json needs a ref {IMAGE_REPOSITORY}:<version>-sources and a sha256 digest,"
                         f" not {sources!r}")


def sources_section(prerelease, sources, snapshot):
    """Where the source of the image's Debian packages is (GPL)."""
    if sources is not None:
        check_sources(sources)
        return ["", "## Sources", "",
                "The source packages of every Debian package in the images (GPL and the rest), at the exact"
                f" versions the images carry, as an OCI artifact signed like the images: `{sources['ref']}`."
                " `sources.tar` holds one directory per source package (`dpkg-source -x <package>.dsc`"
                " unpacks it) and `manifest.json`, which lists every package with the images that carry it"
                " and the image digests above.", "",
                "```sh", f"oras pull {IMAGE_REPOSITORY}@{sources['digest']}", "```"]
    if not prerelease:
        raise ValueError("a final release needs its GPL sources artifact (T12-14); "
                         "only a pre-release may ship without it (coordinator, 2026-12-06)")
    if not SNAPSHOT.fullmatch(snapshot or ""):
        raise ValueError(f"the Debian snapshot {snapshot!r} is not YYYYMMDDTHHMMSSZ")
    return ["", "## Sources", "",
            f"The Debian packages in the images were installed from the Debian archives as of"
            f" snapshot `{snapshot}`: https://snapshot.debian.org/archive/debian/{snapshot}/ and"
            f" https://snapshot.debian.org/archive/debian-security/{snapshot}/. Their source packages"
            " (GPL and the rest) are on snapshot.debian.org. The base image's own packages may be older"
            " than the snapshot, so look each one up at its exact version, from the image's SBOM:"
            " https://snapshot.debian.org/mr/package/<source>/<version>/srcfiles",
            "This pre-release has no sources artifact of its own; a final release does (T12-14)."]


def render(tag, prerelease, sums, images, snapshot=None, sources=None):
    out = [f"Andromeda {tag}."]
    if prerelease:
        out.append("\nThis is a pre-release.")
    out += ["", "## Downloads", "", "| File | SHA-256 |", "|---|---|"]
    for name, _ in sums:
        if not ASSET.fullmatch(name):
            raise ValueError(f"{name!r} is not a release file name")
    out += [f"| `{name}` | `{digest}` |" for name, digest in sums]
    out += ["", "`SHA256SUMS` lists every file above; `SHA256SUMS.sigstore.json` is its signature bundle."]
    for profile, image in sorted(images.items()):
        tags = ", ".join(f"`{IMAGE_REPOSITORY}:{t}`" for t in image["tags"])
        out += ["", f"## Container image: `{profile}`", "", f"Tags: {tags}.", "",
                "| Manifest | Digest |", "|---|---|", f"| index (all platforms) | `{image['index']}` |"]
        out += [f"| linux/{arch} | `{digest}` |" for arch, digest in sorted(image["platforms"].items())]
        out += ["", "```sh", f"docker pull {IMAGE_REPOSITORY}@{image['index']}", "```"]
    out += sources_section(prerelease, sources, snapshot)
    first_file = sums[0][0]
    out += [
        "", "## Verify", "",
        "Everything here is signed with Sigstore keyless signing by this repository's release workflow",
        "(`.github/workflows/release.yml`) running on a `v*` tag; there is no long-lived signing key.",
        "Pin the certificate identity and issuer exactly as below. The commands need cosign 3 or later",
        "and the GitHub CLI.",
    ]
    for profile, image in sorted(images.items()):
        out += ["", f"The `{profile}` image: the multi-architecture index (each platform image is signed too):", "",
                "```sh", f"cosign verify {IMAGE_REPOSITORY}@{image['index']} \\", cosign_identity_flags(), "```",
                "", f"Each platform's SBOM (SPDX JSON), attached to the `{profile}` image as a signed attestation:",
                "", "```sh"]
        for arch, digest in sorted(image["platforms"].items()):
            out += [f"cosign verify-attestation --type spdxjson {IMAGE_REPOSITORY}@{digest} \\",
                    cosign_identity_flags() + " > /dev/null"]
        out += ["```"]
    if sources is not None:
        out += ["", "The sources artifact:", "",
                "```sh", f"cosign verify {IMAGE_REPOSITORY}@{sources['digest']} \\", cosign_identity_flags(),
                "```"]
    out += [
        "", "The downloads, from the directory that holds them and `SHA256SUMS`"
        " (on macOS, `shasum -a 256 --check --ignore-missing SHA256SUMS`):", "",
        "```sh", "cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \\", cosign_identity_flags(),
        "sha256sum --check --ignore-missing SHA256SUMS", "```",
        "", "Build provenance of a download (SLSA provenance from `actions/attest-build-provenance`):", "",
        "```sh", gh_attestation_command(first_file), "```",
        "", "## Not in this release yet", "",
    ]
    out += [f"- {what}: {task}" for what, task in PENDING]
    return "\n".join(out) + "\n"


def verification_script(notes, sums):
    """The notes' verification commands as printed, then a provenance check of every file."""
    section = notes.split("\n## Verify\n", 1)
    if len(section) != 2:
        raise ValueError("the notes have no Verify section")
    body = section[1].split("\n## ", 1)[0]
    blocks = re.findall(r"^```sh\n(.*?)^```$", body, re.S | re.M)
    if not blocks:
        raise ValueError("the Verify section has no sh blocks")
    lines = ["set -euo pipefail", ""]
    for block in blocks:
        lines.append(block.rstrip("\n"))
    for name, _ in sums:
        if not ASSET.fullmatch(name):
            raise ValueError(f"{name!r} is not a release file name")
        lines.append(gh_attestation_command(name) + " > /dev/null")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    r = commands.add_parser("render")
    r.add_argument("--tag", required=True)
    r.add_argument("--prerelease", required=True, choices=["true", "false"])
    r.add_argument("--sums", required=True)
    r.add_argument("--images", required=True)
    r.add_argument("--sources", help="sources.json of the published GPL sources artifact")
    r.add_argument("--snapshot", help="the Debian snapshot (default: the Containerfile's)")
    s = commands.add_parser("script")
    s.add_argument("notes")
    s.add_argument("--sums", required=True)
    a = commands.add_parser("assets")
    a.add_argument("directory")
    a.add_argument("--tag", required=True)
    a.add_argument("--targets", required=True, help="space-separated target triples")
    a.add_argument("--images", required=True, help="space-separated <profile>/<arch>")
    args = parser.parse_args(argv)
    try:
        if args.command == "render":
            with open(args.images) as handle:
                images = json.load(handle)
            sources = None
            if args.sources:
                with open(args.sources) as handle:
                    sources = json.load(handle)
            snapshot = args.snapshot or debian_snapshot()
            sys.stdout.write(render(args.tag, args.prerelease == "true", read_sums(args.sums), images,
                                    snapshot=snapshot, sources=sources))
        elif args.command == "assets":
            check_assets(args.directory, args.tag, args.targets.split(), args.images.split())
        else:
            with open(args.notes) as handle:
                notes = handle.read()
            sys.stdout.write(verification_script(notes, read_sums(args.sums)))
    except (OSError, KeyError, ValueError) as error:
        print(f"release_notes: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
