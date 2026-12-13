#!/usr/bin/env python3
"""Verify the LISA install against its lockfile and its release tarball (T11 §4.2.1, G-E1).

    verify-lisa.py <runtime dir> <package-lock.json> <lisa tarball> <lisa-prune.txt>

<runtime dir> is where `npm ci --omit=dev --omit=optional --ignore-scripts`
installed integrations/lisa/runtime/ (the image's LISA directory).
Three checks; any failure exits 1 and names what is wrong:

- tree: the installed packages (every package.json directly under a
  node_modules directory, under its @scope for scoped packages) are exactly
  the lock's entries that are neither dev nor optional, at the lock's paths
  and versions: nothing missing, nothing extra.
- tarball: the tarball's sha512 is the lock's integrity for @oratis/lisa
  (the bytes npm installed from, taken from npm's content-addressed cache).
- pristine: every file of the tarball is in node_modules/@oratis/lisa byte
  for byte, except the paths lisa-prune.txt lists, which must be absent;
  the package holds no file the tarball does not (nested node_modules are
  packages, checked by the tree check); every prune line matches something
  in the tarball, so the list cannot go stale unnoticed.
"""
import base64
import hashlib
import json
import sys
import tarfile
from pathlib import Path, PurePosixPath

LISA = "node_modules/@oratis/lisa"


def prune_list(text):
    """The prune entries: (path, is_directory). Absolute paths and `..` are refused."""
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        path = PurePosixPath(line.rstrip("/"))
        if path.is_absolute() or ".." in path.parts or str(path) in ("", "."):
            raise ValueError(f"lisa-prune.txt: {line!r} is not a path inside the package")
        entries.append((str(path), line.endswith("/")))
    return entries


def installed_packages(root):
    """{lock path: version} of every package installed under root/node_modules."""
    found = {}
    for manifest in sorted(root.glob("node_modules/**/package.json")):
        relative = manifest.parent.relative_to(root).as_posix()
        parts = relative.split("/")
        # A package: node_modules/<name> or node_modules/@scope/<name>, possibly nested.
        if parts[-2] == "node_modules" or (len(parts) >= 3 and parts[-3] == "node_modules"
                                           and parts[-2].startswith("@")):
            found[relative] = json.loads(manifest.read_text()).get("version")
    return found


def check_tree(root, lock):
    expected = {path: entry.get("version") for path, entry in lock["packages"].items()
                if path and not entry.get("dev") and not entry.get("optional")}
    found = installed_packages(root)
    problems = [f"missing: {p} {v}" for p, v in sorted(expected.items()) if p not in found]
    problems += [f"not in the lock: {p} {v}" for p, v in sorted(found.items()) if p not in expected]
    problems += [f"{p}: installed {found[p]}, the lock pins {v}" for p, v in sorted(expected.items())
                 if p in found and found[p] != v]
    return problems


def check_tarball(tarball, lock):
    integrity = lock["packages"][LISA]["integrity"]
    algorithm, _, digest = integrity.partition("-")
    if algorithm != "sha512":
        return [f"{LISA}: integrity {integrity!r} is not sha512"]
    actual = base64.b64encode(hashlib.sha512(tarball.read_bytes()).digest()).decode()
    return [] if actual == digest else [f"{tarball}: sha512-{actual}, the lock pins {integrity}"]


def check_pristine(root, tarball, entries):
    package = root / LISA
    problems, seen, matched = [], set(), set()
    with tarfile.open(tarball) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            parts = PurePosixPath(member.name).parts
            if len(parts) < 2 or parts[0] != "package":
                problems.append(f"tarball: {member.name} is outside package/")
                continue
            path = str(PurePosixPath(*parts[1:]))
            seen.add(path)
            target = package / path
            hit = [p for p, directory in entries if path == p or (directory and path.startswith(p + "/"))]
            if hit:
                matched.update(hit)
                if target.exists() or target.is_symlink():
                    problems.append(f"pruned but present: {path}")
                continue
            if target.is_symlink() or not target.is_file():
                problems.append(f"missing or not a file: {path}")
            elif target.read_bytes() != tar.extractfile(member).read():
                problems.append(f"differs from the tarball: {path}")
    for file in sorted(package.rglob("*")):
        relative = file.relative_to(package).as_posix()
        if relative.split("/")[0] == "node_modules" or file.is_dir() and not file.is_symlink():
            continue
        if relative not in seen:
            problems.append(f"not in the tarball: {relative}")
    problems += [f"lisa-prune.txt: {p} matches nothing in the tarball"
                 for p, _ in entries if p not in matched]
    return problems


def main(argv):
    if len(argv) != 5:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    root, lock_path, tarball, prune = (Path(a) for a in argv[1:])
    lock = json.loads(lock_path.read_text())
    entries = prune_list(prune.read_text())
    failed = 0
    for name, problems in (("tree", check_tree(root, lock)),
                           ("tarball", check_tarball(tarball, lock)),
                           ("pristine", check_pristine(root, tarball, entries))):
        print(f"  {name:<10}{len(problems)} problem(s)")
        for problem in problems[:20]:
            print(f"      {problem}")
        failed += bool(problems)
    if failed:
        print("ANDROMEDA_LISA_VERIFY_FAILED", file=sys.stderr)
        return 1
    print("ANDROMEDA_LISA_VERIFIED")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
