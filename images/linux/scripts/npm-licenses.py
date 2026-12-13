#!/usr/bin/env python3
"""List an installed npm package and every package under its node_modules (T12 §4.13).

    npm-licenses.py <package directory>  > npm.txt

One tab-separated line per package: name, version, licence, path relative to
the directory. A package is the directory itself or any directory directly
under a node_modules directory (under its @scope for scoped packages), as npm
lays them out; package.json files deeper inside a package are not packages.
The licence is package.json's `license`, or the legacy `licenses` list joined
with OR; UNKNOWN when neither is there. Symbolic links are not followed.

The run fails if a package that may only be had under the GPL or LGPL holds a
prebuilt native addon (a `.node` file in its own tree, nested packages not
counted): the image would ship object code without the source the licence asks
for (T12 §4.13, T12-14). A licence with a non-GPL alternative (`MIT OR
GPL-2.0`) is used under that alternative; UNKNOWN is left to test-sbom.sh.
"""

import json
import os
import re
import sys
from pathlib import Path


def licence(manifest):
    value = manifest.get("license")
    if isinstance(value, dict):
        value = value.get("type")
    if not value and isinstance(manifest.get("licenses"), list):
        value = " OR ".join(str(item.get("type", item) if isinstance(item, dict) else item)
                            for item in manifest["licenses"])
    text = " ".join(str(value).split()) if value else ""
    return text or "UNKNOWN"


def gpl_only(licence_):
    """True when every alternative of the licence expression is a GPL family licence."""
    alternatives = re.split(r"\s+OR\s+|\s*/\s*", licence_.replace("(", " ").replace(")", " "), flags=re.I)
    alternatives = [a.strip() for a in alternatives if a.strip()]
    return bool(alternatives) and all(re.search(r"GPL", a, re.I) for a in alternatives)


def native_addons(package):
    """The `.node` files of one package, not those of packages nested in it."""
    found = []
    for directory, subdirectories, files in os.walk(package):
        subdirectories[:] = sorted(d for d in subdirectories if d != "node_modules")
        found += [Path(directory, name).relative_to(package).as_posix()
                  for name in sorted(files) if name.endswith(".node")]
    return found


def native_gpl(root, lines):
    """One line for every native addon of a GPL-only package: the package, its licence, path and the addon."""
    problems = []
    for line in lines:
        name, version, licence_, path = line.split("\t")
        if gpl_only(licence_):
            problems += [f"{name} {version} ({licence_}) at {path}: {addon}"
                         for addon in native_addons(root / path)]
    return problems


def package_dirs(root):
    """The root, then every installed package below it, as paths relative to root."""
    found = [Path(".")]
    pending = [Path(".")]
    while pending:
        modules = root / pending.pop() / "node_modules"
        if not modules.is_dir() or modules.is_symlink():
            continue
        candidates = []
        for child in sorted(os.scandir(modules), key=lambda entry: entry.name):
            if child.name.startswith(".") or not child.is_dir(follow_symlinks=False):
                continue
            if child.name.startswith("@"):
                candidates += [Path(child.path) / scoped.name for scoped in
                               sorted(os.scandir(child.path), key=lambda entry: entry.name)
                               if scoped.is_dir(follow_symlinks=False) and not scoped.name.startswith(".")]
            else:
                candidates.append(Path(child.path))
        for candidate in candidates:
            relative = candidate.relative_to(root)
            found.append(relative)
            pending.append(relative)
    return found


def listing(root):
    lines = []
    for relative in package_dirs(root):
        try:
            manifest = json.loads((root / relative / "package.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        name, version = manifest.get("name"), manifest.get("version")
        if isinstance(name, str) and isinstance(version, str) and name and version:
            lines.append((relative.as_posix(), name, version, licence(manifest)))
    lines.sort()
    return [f"{name}\t{version}\t{licence_}\t{path}" for path, name, version, licence_ in lines]


def main():
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_dir():
        sys.exit("usage: npm-licenses.py <package directory>")
    root = Path(sys.argv[1])
    lines = listing(root)
    if not lines or not lines[0].endswith("\t."):
        sys.exit(f"npm-licenses: {root} has no package.json with a name and a version")
    problems = native_gpl(root, lines)
    if problems:
        sys.exit("npm-licenses: GPL or LGPL packages with prebuilt native addons, whose source the image"
                 " does not carry (T12 §4.13):\n  " + "\n  ".join(problems))
    print("# name\tversion\tlicence\tpath (T12 §4.13: an npm package and its installed dependencies)")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
