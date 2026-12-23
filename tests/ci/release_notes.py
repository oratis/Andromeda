#!/usr/bin/env python3
"""Release notes of release.yml, with the verification commands (T17 §4.10).

    release_notes.py render --tag v0.2.0 --prerelease false \\
        --sums assets/SHA256SUMS --images out/images.json \\
        --sources "$RUNNER_TEMP/sources.json" > notes.md
    release_notes.py script notes.md --sums assets/SHA256SUMS > verify.sh
    release_notes.py assets assets --tag v0.2.0 --targets "x86_64-unknown-linux-musl …" \
        --images "cli/amd64 cli/arm64"

`render` writes the notes. `images.json` maps each profile to its index
digest, its tags and its per-architecture digests:
    {"cli": {"index": "sha256:…", "tags": ["0.2.0-cli", "0.2-cli"],
             "platforms": {"amd64": "sha256:…", "arm64": "sha256:…"}}}

GPL sources (coordinator, 2026-12-06; T12 §9 #5, §4.13): every release, a
pre-release too, carries the sources artifact of the image's Debian packages
(T12-14), given as `sources.json` (`{"ref":
"ghcr.io/oratis/andromeda:<version>-sources", "digest": "sha256:…"}`);
`render` refuses one without it, and the notes give the pull command and,
under Verify, its signature check. (Before T12-14 a pre-release named the
Debian snapshot instead; that path went with it.)

What changed, and what an upgrade needs, is written by hand in
docs/releases/v<version>.md (a pre-release uses its final version's file) and
comes first. `render` refuses a version without one; the tests require the
workspace version's, so that a release cannot get that far without it.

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

from gates import load, parts

# A release file name: no shell, Markdown or path metacharacter.
ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
TARGET = re.compile(r"[a-z0-9_]+(-[a-z0-9_]+)+")
IMAGE_LABEL = re.compile(r"[a-z0-9]+/[a-z0-9]+")

REPOSITORY = "oratis/Andromeda"
IMAGE_REPOSITORY = "ghcr.io/oratis/andromeda"
CERTIFICATE_IDENTITY_REGEXP = r"^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v"
CERTIFICATE_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# Known limitations of this release, each with why and what to do instead
# (T11 §4.4.3).
KNOWN_LIMITATIONS = [
    ("LISA's web chat has no login",
     "While you forward it to your machine (`andromeda chat`), every local user and program that can "
     "connect to the forwarded port can talk to LISA as you. They cannot decide Andromeda's approvals "
     "or read a provider key. Listen on 127.0.0.1 only, not on a shared machine, and stop the "
     "forwarder after use. CI checks the relay in a real container; `socat` with a browser is not "
     "covered by a test."),
    ("LISA's `web_fetch`, `kb_ingest` and `watch_create` are disabled",
     "Andromeda's gate refuses them (release item 52): LISA 0.34.0 fetches by resolving the name "
     "itself and connecting directly, outside the proxy, so a URL by host name never worked. In "
     "the web chat each call first shows LISA's approval card and is refused once allowed. To "
     "read a page, run `curl` in the executor (`andromeda_exec` or `bash`; the proxy resolves "
     "the name) under the usual allowlist and approvals. `web_search` works once an approved "
     "egress change allows `html.duckduckgo.com` on a posture that is not personal. Without the "
     "packet filter (no CAP_NET_ADMIN), LISA's subagents (and watchers they draft), task-engine "
     "runs, connectors, the KB feeds brief and any heartbeat an operator schedules, which have "
     "no hook, can still fetch a URL with a literal "
     "IP address directly, outside the proxy (LISA's scheduled reflection, as far as checked, asks "
     "the model with no tools): give the container CAP_NET_ADMIN before it handles untrusted "
     "content. "
     "Lifted once a LISA with upstream L13 (https://github.com/oratis/LISA/issues/572) is pinned."),
    ("LISA's remote HTTP MCP servers and connectors (Notion, Slack, Linear, Drive and the like) "
     "cannot connect",
     "They fetch through the same path as `web_fetch` (release item 52), so a server given by host "
     "name is not reached in any posture. Use `andromeda_exec`. A stdio MCP server also connects, "
     "but until `andromeda mcp wrap` exists it runs as LISA's own account, outside the executor, "
     "and can read and write LISA's home: add only one you trust. Lifted with "
     "upstream L13 (https://github.com/oratis/LISA/issues/572) or an Andromeda-side HTTP bridge, in v0.2.x."),
    ("Approving network access does not widen LISA's own traffic",
     "An approved network grant applies to executor runs in that session (`curl` in "
     "`andromeda_exec` or `bash`, while the session is untainted), never to LISA's own process "
     "(release item 56): LISA has one proxy credential for every session, so its own traffic "
     "reaches only the hosts the generation allows (its manifests and `[[egress]]`; on a personal "
     "posture the manifests alone). To let LISA itself reach a host, add it to the generation's "
     "egress with an approved change (`andromeda change propose`). LISA's own requests to "
     "other hosts (such as `web_search` before `html.duckduckgo.com` is allowed) are refused "
     "with `no_grant` and no approval is offered for them. Lifted with per-session harness "
     "credentials (ADR 0014), in v0.2.x."),
]

# What release.yml cannot build yet, with the task that brings it (T17 §4.8.5).
# The gates of these artifacts (M3 on) come with them.
PENDING = [
    ("the `gui` image", "T12-9"),
    ("VM disk images and the microVM artifacts", "T12-10 to T12-13, T17-11"),
    ("the macOS app (DMG)", "T14"),
    ("FreeBSD packages", "T15"),
    ("the Android app (APK) and its signing key", "T16"),
]

# The milestones whose gates a v0.2.0 release is about (docs/v0.2/04-roadmap.md §4).
MILESTONES = ("M1", "M2")


def pending(root=Path(__file__).resolve().parents[2]):
    """PENDING, and the gates of this release's milestones that it was not held
    to: read from the registry, so that the notes cannot go stale (they once
    said that no gate ran on both architectures after all enforced ones did)."""
    waiting = [p["id"] for p in parts(load(root)) if p["milestone"] in MILESTONES and not p["enforced"]]
    if not waiting:
        return PENDING
    return PENDING + [(
        "acceptance gates that are not enforced yet, so this release did not have to pass them"
        " (docs/v0.2/04-roadmap.md §4 says what each covers): " + ", ".join(waiting),
        "T17-8, T17-10")]


def changes(tag, root=Path(__file__).resolve().parents[2]):
    """docs/releases/v<version>.md of a tag, without its pre-release part."""
    match = re.fullmatch(r"(v\d+\.\d+\.\d+)(-[0-9A-Za-z.-]+)?", tag)
    if not match:
        raise ValueError(f"{tag!r} is not a release tag")
    path = root / "docs/releases" / f"{match[1]}.md"
    if not path.is_file():
        raise ValueError(f"{path.relative_to(root)} is missing: write what changed since the last release")
    text = path.read_text().strip()
    # The sections `render` writes; `script` runs the first "Verify" it finds.
    taken = {"Downloads", "Sources", "Verify", "Known limitations", "Not in this release yet"}
    headings = re.findall(r"(?m)^#+ *(.*?) *$", text)
    if clash := taken.intersection(headings):
        raise ValueError(f"{path.relative_to(root)} has a section of the generated notes: {', '.join(sorted(clash))}")
    if not text:
        raise ValueError(f"{path.relative_to(root)} is empty")
    return text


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


def check_sources(sources):
    ref, digest = sources.get("ref", ""), sources.get("digest", "")
    if (not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or not re.fullmatch(re.escape(IMAGE_REPOSITORY) + r":[0-9A-Za-z._-]+-sources", ref)):
        raise ValueError(f"sources.json needs a ref {IMAGE_REPOSITORY}:<version>-sources and a sha256 digest,"
                         f" not {sources!r}")


def sources_section(sources):
    """Where the source of the image's Debian packages is (GPL): every tag
    carries its sources artifact (T12-14)."""
    if sources is None:
        raise ValueError("every release needs its GPL sources artifact (T12-14; coordinator, 2026-12-06)")
    check_sources(sources)
    return ["", "## Sources", "",
            "The source packages of every Debian package in the images (GPL and the rest), at the exact"
            f" versions the images carry, as an OCI artifact signed like the images: `{sources['ref']}`."
            " Its `sources.tar` holds one directory per source package (`dpkg-source -x <package>.dsc`"
            " unpacks it); its `manifest.json` lists every package with the images that carry it and the"
            " image digests above.", "",
            "```sh", f"oras pull {IMAGE_REPOSITORY}@{sources['digest']}", "```"]


def render(tag, prerelease, sums, images, sources=None):
    out = [f"Andromeda {tag}."]
    if prerelease:
        out.append("\nThis is a pre-release.")
    out += ["", changes(tag)]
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
    out += sources_section(sources)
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
        "", "## Known limitations", "",
    ]
    out += [f"- {what}: {why}" for what, why in KNOWN_LIMITATIONS]
    out += ["", "## Not in this release yet", ""]
    out += [f"- {what}: {task}" for what, task in pending()]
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
    r.add_argument("--sources", required=True, help="sources.json of the published GPL sources artifact")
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
            with open(args.sources) as handle:
                sources = json.load(handle)
            sys.stdout.write(render(args.tag, args.prerelease == "true", read_sums(args.sums), images,
                                    sources=sources))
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
