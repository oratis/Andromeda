#!/usr/bin/env python3
"""Release notes of release.yml, with the verification commands (T17 §4.10).

    release_notes.py render --tag v0.2.0 --prerelease false \\
        --sums assets/SHA256SUMS --images out/images.json > notes.md
    release_notes.py script notes.md --sums assets/SHA256SUMS > verify.sh

`render` writes the notes. `images.json` maps each profile to its index
digest, its tags and its per-architecture digests:
    {"cli": {"index": "sha256:…", "tags": ["0.2.0-cli", "0.2-cli"],
             "platforms": {"amd64": "sha256:…", "arm64": "sha256:…"}}}

`script` prints the shell commands of the notes' "Verify" section, exactly as
printed there, followed by a provenance check of every file in SHA256SUMS.
The release job runs it before it tags the images or creates the release, so
the commands the notes give users are known to pass.

Decision Q9 (dev README §7): keyless signatures only; the certificate identity
is release.yml on a v* tag of this repository, the issuer GitHub's OIDC
provider. The two constants below are the only place they are written in code.
"""

import argparse
import json
import re
import sys

REPOSITORY = "oratis/Andromeda"
IMAGE_REPOSITORY = "ghcr.io/oratis/andromeda"
CERTIFICATE_IDENTITY_REGEXP = r"^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v"
CERTIFICATE_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# What release.yml cannot build yet, with the task that brings it (T17 §4.8.5).
PENDING = [
    ("the `gui` image", "T12-9"),
    ("the GPL source artifact for the image's Debian packages (`:<version>-sources`)", "T12-14"),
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
    return (f"gh attestation verify {path} --repo {REPOSITORY} \\\n"
            f"  --cert-identity-regex '{CERTIFICATE_IDENTITY_REGEXP}' \\\n"
            f"  --cert-oidc-issuer {CERTIFICATE_OIDC_ISSUER}")


def read_sums(path):
    entries = []
    with open(path) as handle:
        for line in handle:
            match = re.fullmatch(r"([0-9a-f]{64}) [ *]([^/\s][^\s]*)", line.rstrip("\n"))
            if not match:
                raise ValueError(f"{path}: not a sha256sum line: {line!r}")
            entries.append((match[2], match[1]))
    if not entries:
        raise ValueError(f"{path}: empty")
    return entries


def render(tag, prerelease, sums, images):
    out = [f"Andromeda {tag}."]
    if prerelease:
        out.append("\nThis is a pre-release.")
    out += ["", "## Downloads", "", "| File | SHA-256 |", "|---|---|"]
    out += [f"| `{name}` | `{digest}` |" for name, digest in sums]
    out += ["", "`SHA256SUMS` lists every file above; `SHA256SUMS.sigstore.json` is its signature bundle."]
    for profile, image in sorted(images.items()):
        tags = ", ".join(f"`{IMAGE_REPOSITORY}:{t}`" for t in image["tags"])
        out += ["", f"## Container image: `{profile}`", "", f"Tags: {tags}.", "",
                "| Manifest | Digest |", "|---|---|", f"| index (all platforms) | `{image['index']}` |"]
        out += [f"| linux/{arch} | `{digest}` |" for arch, digest in sorted(image["platforms"].items())]
        out += ["", "```sh", f"docker pull {IMAGE_REPOSITORY}@{image['index']}", "```"]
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
    s = commands.add_parser("script")
    s.add_argument("notes")
    s.add_argument("--sums", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "render":
            with open(args.images) as handle:
                images = json.load(handle)
            sys.stdout.write(render(args.tag, args.prerelease == "true", read_sums(args.sums), images))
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
