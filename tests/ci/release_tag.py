#!/usr/bin/env python3
"""Resolve a release tag against the workspace version (T17 §4.8.5).

    release_tag.py --tag v0.2.0-rc.1      a pushed tag: checked, then described
    release_tag.py --dry-run              a dry run: a made-up v<version>-dry-run tag

Prints `key=value` lines for $GITHUB_OUTPUT:

    tag=v0.2.0-rc.1        the tag (asset names use it)
    version=0.2.0-rc.1     the tag without the leading v (image tags use it)
    prerelease=true        "true" when the version has a pre-release part
    minor=                 "<major>.<minor>" for a final release, empty otherwise

A tag is `v` + a semantic version without build metadata. Its version must be
the version of andromeda-cli (the workspace version), or that version followed
by a pre-release part (`v0.2.0-rc.1`, `v0.2.0-beta.3`), which makes it a
pre-release. Anything else exits 1 and says why. Needs Python >= 3.11 (tomllib).
"""

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TAG = re.compile(
    r"v(?P<version>(?P<core>(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?)"
)


def cli_version(root):
    """andromeda-cli's version: its own, or the workspace's when it inherits it."""
    package = tomllib.loads((root / "crates/andromeda-cli/Cargo.toml").read_text())["package"]
    version = package["version"]
    if isinstance(version, dict) and version.get("workspace") is True:
        version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if not isinstance(version, str):
        raise ValueError("andromeda-cli has no version")
    return version


def describe(tag, workspace, check=True):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError(f"tag {tag!r} is not v<major>.<minor>.<patch>[-<pre-release>]")
    version = match["version"]
    if check and version != workspace and not ("-" not in workspace and version.startswith(workspace + "-")):
        raise ValueError(f"tag {tag} does not match the workspace version {workspace} "
                         f"(expected v{workspace} or v{workspace}-<pre-release>)")
    prerelease = match["pre"] is not None
    return {
        "tag": tag,
        "version": version,
        "prerelease": "true" if prerelease else "false",
        "minor": "" if prerelease else f"{match['major']}.{match['minor']}",
    }


def main(argv=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--tag")
    group.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        workspace = cli_version(root)
        if args.dry_run:
            tag = f"v{workspace}{'.' if '-' in workspace else '-'}dry-run"
        else:
            tag = args.tag
        for key, value in describe(tag, workspace, check=not args.dry_run).items():
            print(f"{key}={value}")
    except (OSError, KeyError, ValueError) as error:
        print(f"release_tag: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
