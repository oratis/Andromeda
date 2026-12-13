#!/usr/bin/env python3
"""The source packages of an image's Debian packages (T12 §4.13, T12-14).

    sources.py status <dpkg status file>
        One line per source package the file's installed packages come from:
        `<source> <version>`, sorted.

    sources.py collect --status cli/amd64=out/dpkg-cli-amd64 [--status …] \\
        --image cli/amd64=sha256:… [--image …] --revision <commit> --out out/sources \\
        [--base https://snapshot.debian.org] [--jobs 4]

    sources.py annotations out/sources/manifest.json --revision <commit> \\
        --epoch <SOURCE_DATE_EPOCH> [--image cli/amd64=sha256:… …]
        The OCI annotations of the sources artifact, as an `oras push
        --annotation-file`: the revision, the image digests and the creation
        time (the epoch, so a push of the same inputs gives the same
        manifest). Fails unless the manifest is of that revision and, when
        --image is given, of exactly those images.

`collect` reads each image's dpkg database (`/var/lib/dpkg/status`, copied out
of the image), takes every installed package's source package and its exact
version (`Source:` with its version when a binary was rebuilt, `+bN`), and
fetches that source version: the file list from snapshot.debian.org
(`/mr/package/<source>/<version>/srcfiles?fileinfo=1`), then the `.dsc`, then
every file the `.dsc` lists. The `.dsc` decides the file names (the snapshot
may list one file under the names of several versions); each file is checked
against the snapshot's SHA-1 and the `.dsc`'s SHA-256 and size. Each file
comes from the archive's pool on deb.debian.org (--mirror) when it is still
there, otherwise from the snapshot (`/file/<sha1>`): the snapshot's CDN serves
files it has not cached slowly, and the checks do not depend on where the
bytes came from. Not `apt-get source` by snapshot date: the images write no
`deb-src` line, and the base image may carry packages older than the snapshot
(T12 §4.13). Source packages do not depend on the architecture, so both
architectures and every profile share one set.

It writes into --out:
    files/<source>_<version>/<file>   every file of every source package (the
                                      version without its epoch, as dpkg-source
                                      names it)
    manifest.json                     the revision; each image's digest by
                                      `<profile>/<arch>`; each source package's
                                      name, version, `.dsc` SHA-256, files
                                      (name, SHA-1, SHA-256, size) and the
                                      images that carry it
    sources.tar                       the files manifest.json lists (nothing
                                      else under files/), sorted, owner 0:0,
                                      mode 0644 or 0755, mtime 0: the same
                                      source packages give the same bytes,
                                      whatever the commit or its time; the
                                      manifest is the artifact's own layer

Files already in --out/files that match are kept, so a cache of an earlier
run saves the downloads and is checked like one. Anything else there is
removed, so the cache saved back holds this run's packages and no more.

A file that cannot be had, or does not match its SHA-1, fails the run: an
image must not be tagged without its sources (T12 §4.13, "sources first").
Only the standard library; no personal data in requests (a generic
User-Agent).
"""

import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import http.client
import ssl
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://snapshot.debian.org"
# The archive itself first, at the pool path the snapshot gives: its CDN holds
# the current versions hot, while snapshot.debian.org serves a file its CDN has
# not cached slowly. Same checks either way; a 404 falls through to the snapshot.
MIRRORS = {"debian": "https://deb.debian.org/debian", "debian-security": "https://deb.debian.org/debian-security"}
SOURCE_URL = "https://github.com/oratis/Andromeda"
USER_AGENT = "andromeda-sources/1 (+https://github.com/oratis/Andromeda)"
ATTEMPTS = 5
SOURCE_FIELD = re.compile(r"(?P<name>[a-z0-9][a-z0-9+.-]+)(?:\s+\((?P<version>[^)\s]+)\))?")
# Debian policy 5.6.1 and 5.6.12: a package name, and [epoch:]upstream[-revision].
PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]+")
VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]*")
# dpkg states whose package has no files in the image (config-files keeps
# only conffiles, which are the distribution's own); any other state but
# `installed` means files of a package dpkg did not finish with.
NO_FILES = {"not-installed", "config-files"}
LABEL = re.compile(r"[a-z0-9-]+/[a-z0-9]+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class SourcesError(Exception):
    pass


class NotFound(SourcesError):
    pass


# Where files come from: snapshot.debian.org, the archive mirrors by
# archive_name, and the delay before the first retry (doubled each time).
Site = collections.namedtuple("Site", "base mirrors retry_delay", defaults=(BASE, MIRRORS, 2.0))


def paragraphs(text):
    """dpkg status paragraphs as dicts; continuation lines are dropped."""
    for block in re.split(r"\n\s*\n", text):
        fields = {}
        for line in block.splitlines():
            if not line or line[0] in " \t":
                continue
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        if fields:
            yield fields


def sources_of(status_text):
    """{(source, version): [binary packages]} for every installed package."""
    found = {}
    for fields in paragraphs(status_text):
        state = fields.get("Status", "").split()
        if len(state) != 3:
            raise SourcesError(f"{fields.get('Package')}: Status {fields.get('Status')!r} is not three words")
        if state[2] in NO_FILES:
            continue
        if state[2] != "installed":
            # half-installed, unpacked, half-configured, triggers-*: its
            # files are in the image, so its source is owed; refuse rather
            # than skip (#267 review).
            raise SourcesError(f"{fields.get('Package')} is {state[2]}: dpkg did not finish with it")
        package, version = fields.get("Package"), fields.get("Version")
        if not package or not version:
            raise SourcesError(f"an installed package without Package or Version: {fields}")
        if not PACKAGE_NAME.fullmatch(package) or not VERSION.fullmatch(version):
            raise SourcesError(f"{package} {version}: not a Debian package name and version")
        source, source_version = package, version
        if "Source" in fields:
            match = SOURCE_FIELD.fullmatch(fields["Source"])
            if not match:
                raise SourcesError(f"{package}: Source {fields['Source']!r} is not `name [(version)]`")
            source = match["name"]
            source_version = match["version"] or version
            if not VERSION.fullmatch(source_version):
                raise SourcesError(f"{package}: source version {source_version!r} is not a Debian version")
        found.setdefault((source, source_version), []).append(package)
    return found


def fetch(url, retry_delay, attempts=ATTEMPTS):
    """The body of `url`, retried on errors the server may get over."""
    last = None
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 404:
                raise NotFound(f"{url}: not found") from error
            last = error
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException,
                ssl.SSLError) as error:
            # A read cut short (IncompleteRead) or a TLS error mid-body is
            # retried like a refused connection (#267 review).
            last = error
        if attempt + 1 < attempts:
            time.sleep(retry_delay * (2 ** attempt))
    raise SourcesError(f"{url}: {last}")


def unepoch(version):
    return version.split(":", 1)[1] if ":" in version else version


def dsc_files(text):
    """[(name, sha256, size)] from a .dsc's Checksums-Sha256 field."""
    files, inside = [], False
    for line in text.splitlines():
        if line.startswith("Checksums-Sha256:"):
            inside = True
            continue
        if inside and line[:1] in (" ", "\t"):
            fields = line.split()
            if len(fields) != 3 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]) or not fields[1].isdigit():
                raise SourcesError(f"not a Checksums-Sha256 line: {line!r}")
            files.append((fields[2], fields[0], int(fields[1])))
            continue
        inside = False
    return files


def safe_name(name):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+.~_-]*", name) or ".." in name:
        raise SourcesError(f"file name {name!r}")
    return name


def file_list(site, source, version):
    """{sha1: [(name, archive_name, pool path)]} of one source package version on snapshot.debian.org.

    One file may be listed under several names: an upstream tarball that a
    later version reuses has that version's name too. The .dsc says which
    name this version uses."""
    url = (f"{site.base}/mr/package/{urllib.parse.quote(source, safe='')}/"
           f"{urllib.parse.quote(version, safe='')}/srcfiles?fileinfo=1")
    try:
        listing = json.loads(fetch(url, site.retry_delay))
        hashes = [entry["hash"] for entry in listing["result"]]
        names = {sha1: [(str(info["name"]), str(info.get("archive_name", "")), str(info.get("path", "")))
                        for info in listing["fileinfo"].get(sha1, [])] for sha1 in hashes}
    except (ValueError, KeyError, TypeError) as error:
        raise SourcesError(f"{url}: {error!r}") from error
    for sha1 in hashes:
        if not re.fullmatch(r"[0-9a-f]{40}", sha1):
            raise SourcesError(f"{url}: hash {sha1!r}")
    return names


def fetch_source(site, out, source, version):
    """Download one source package into out/files/<source>_<version>/; [(name, sha1, sha256, size)].

    The .dsc is the one file named <source>_<version without epoch>.dsc in the
    listing, checked against its SHA-1; every file it lists is checked against
    the snapshot's SHA-1 and the .dsc's SHA-256 and size."""
    listing = file_list(site, source, version)
    dsc_name = f"{source}_{unepoch(version)}.dsc"
    by_name = {}                 # name -> {sha1: [mirror URLs]}
    for sha1, infos in listing.items():
        for name, archive, path in infos:
            urls = by_name.setdefault(name, {}).setdefault(sha1, [])
            if archive in site.mirrors and re.fullmatch(r"/pool/[A-Za-z0-9+./_-]+", path) and ".." not in path:
                url = f"{site.mirrors[archive]}{path}/{urllib.parse.quote(name)}"
                if url not in urls:
                    urls.append(url)

    def one(name):
        candidates = by_name.get(safe_name(name), {})
        if len(candidates) != 1:
            raise SourcesError(f"{source} {version}: the snapshot has {len(candidates)} files named {name}")
        return next(iter(candidates.items()))

    directory = out / "files" / f"{source}_{unepoch(version)}"
    directory.mkdir(parents=True, exist_ok=True)
    dsc_sha1, urls = one(dsc_name)
    dsc = download(site, urls, directory, dsc_name, dsc_sha1)
    files = [(dsc_name, dsc_sha1, hashlib.sha256(dsc).hexdigest(), len(dsc))]
    listed = dsc_files(dsc.decode("utf-8", "replace"))
    if not listed:
        raise SourcesError(f"{dsc_name}: no Checksums-Sha256")
    for name, sha256, size in listed:
        sha1, urls = one(name)
        download(site, urls, directory, name, sha1, sha256, size)
        files.append((name, sha1, sha256, size))
    return sorted(files)


def download(site, mirror_urls, directory, name, sha1, sha256=None, size=None):
    """The file's bytes, checked against its SHA-1 (and the .dsc's SHA-256 and size when given).

    Tried from each archive mirror URL, then from the snapshot by SHA-1; a
    mirror that does not have it (404) or keeps failing passes to the next,
    but bytes that do not match fail the run wherever they came from. A file
    already there that matches is kept: a cache restored from an earlier run
    is checked the same way as a download."""
    path = directory / safe_name(name)

    def good(body):
        return (hashlib.sha1(body).hexdigest() == sha1
                and (sha256 is None or hashlib.sha256(body).hexdigest() == sha256)
                and (size is None or len(body) == size))

    if path.is_file():
        body = path.read_bytes()
        if good(body):
            return body
    urls = [*mirror_urls, f"{site.base}/file/{sha1}"]
    for index, url in enumerate(urls):
        try:
            body = fetch(url, site.retry_delay, attempts=ATTEMPTS if index == len(urls) - 1 else 2)
            break
        except SourcesError:
            if index == len(urls) - 1:
                raise
    if not good(body):
        raise SourcesError(f"{name} from {url} does not match SHA-1 {sha1}"
                           + (f", SHA-256 {sha256} and size {size} from the .dsc" if sha256 else ""))
    path.write_bytes(body)
    return body


def collect(statuses, images, revision, out, site=Site(), jobs=4):
    """Fetch every source package of `statuses` ({label: status text}); write files/ and manifest.json."""
    wanted = {}
    for label, text in sorted(statuses.items()):
        for key in sources_of(text):
            wanted.setdefault(key, set()).add(label)
    if not wanted:
        raise SourcesError("no installed package in any dpkg status")
    fetched = {}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=jobs)
    try:
        futures = {pool.submit(fetch_source, site, out, s, v): (s, v) for s, v in sorted(wanted)}
        for future in concurrent.futures.as_completed(futures):
            fetched[futures[future]] = future.result()
    finally:
        # On the first failure, what has not started is dropped rather than
        # fetched for a run that has already failed.
        pool.shutdown(wait=True, cancel_futures=True)
    packages = []
    for (source, version), files in sorted(fetched.items()):
        packages.append({
            "name": source,
            "version": version,
            "dsc_sha256": next(h for n, _, h, _ in files if n == f"{source}_{unepoch(version)}.dsc"),
            "files": [{"name": n, "sha1": h1, "sha256": h256, "size": size} for n, h1, h256, size in files],
            "images": sorted(wanted[(source, version)]),
        })
    manifest = {"revision": revision, "images": dict(sorted(images.items())), "sources": packages}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    prune(out, manifest)
    return manifest


def listed(manifest):
    """The paths under --out that `manifest` lists: files/, each package's directory and its files."""
    paths = set()
    for package in manifest["sources"]:
        directory = Path("files") / f"{package['name']}_{unepoch(package['version'])}"
        paths.add(Path("files"))
        paths.add(directory)
        for entry in package["files"]:
            paths.add(directory / safe_name(entry["name"]))
    return paths


def prune(out, manifest):
    """Remove what files/ holds beyond `manifest`: a cache restored by prefix
    holds an earlier run's packages, and saved back with them it would only
    grow (#267 review). Symbolic links are removed, not followed."""
    keep = listed(manifest)
    for path in sorted((out / "files").rglob("*"), reverse=True):
        if path.relative_to(out) in keep:
            continue
        if path.is_dir() and not path.is_symlink():
            path.rmdir()
        else:
            path.unlink()


# Every entry's mtime: fixed, so neither the commit nor its time is in the tar
# (#267 review: the commit time made every commit's tar a new ~575 MiB blob).
# The commit time is the artifact's `created` annotation only.
MTIME = 0


def write_tar(out, manifest):
    """sources.tar of the files `manifest` lists, the same bytes for the same
    source packages: sorted, owner 0:0, modes 0644/0755, mtime 0.

    Only what the manifest lists goes in, so a restored cache's other files
    stay out (#267 review). manifest.json is not in it: it is the artifact's
    second layer, and with the revision and image digests in the tar no two
    commits could share the tar's blob (#267 review)."""
    with tarfile.open(out / "sources.tar", "w", format=tarfile.PAX_FORMAT) as tar:
        for relative in sorted(listed(manifest)):
            path = out / relative
            info = tar.gettarinfo(str(path), arcname=relative.as_posix())
            if not (info.isdir() or info.isfile()):
                raise SourcesError(f"{path} is neither a file nor a directory")
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = MTIME
            info.mode = 0o755 if info.isdir() else 0o644
            info.pax_headers = {}
            if info.isdir():
                tar.addfile(info)
            else:
                with open(path, "rb") as handle:
                    tar.addfile(info, handle)
    return out / "sources.tar"


def annotations(manifest, revision, epoch, expect=None):
    """The `oras push --annotation-file` content for the sources artifact of `manifest`."""
    if manifest.get("revision") != revision:
        raise SourcesError(f"the manifest is of revision {manifest.get('revision')!r}, not {revision}")
    images = manifest.get("images") or {}
    if expect is not None and images != expect:
        raise SourcesError(f"the manifest names the images {images}, not {expect}")
    created = datetime.datetime.fromtimestamp(epoch, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"$manifest": {
        "org.opencontainers.image.created": created,
        "org.opencontainers.image.description":
            "Source packages of the Debian packages in the Andromeda images of this revision (T12 §4.13)",
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.source": SOURCE_URL,
        "io.andromeda.images": json.dumps(images, sort_keys=True, separators=(",", ":")),
        "io.andromeda.source-packages": str(len(manifest.get("sources", []))),
    }}


def pairs(values, pattern, what):
    result = {}
    for value in values:
        label, _, rest = value.partition("=")
        if not LABEL.fullmatch(label) or not rest or (pattern and not pattern.fullmatch(rest)):
            raise SourcesError(f"--{what} {value!r} is not <profile>/<arch>=…")
        result[label] = rest
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    s = commands.add_parser("status")
    s.add_argument("file")
    c = commands.add_parser("collect")
    c.add_argument("--status", action="append", required=True)
    c.add_argument("--image", action="append", required=True)
    c.add_argument("--revision", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--base", default=BASE)
    c.add_argument("--jobs", type=int, default=4)
    c.add_argument("--retry-delay", type=float, default=2.0)
    c.add_argument("--mirror", action="append", metavar="ARCHIVE=URL",
                   help="an archive mirror by snapshot archive_name (default: deb.debian.org for debian and "
                        "debian-security); `none` for the snapshot alone")
    a = commands.add_parser("annotations")
    a.add_argument("manifest")
    a.add_argument("--revision", required=True)
    a.add_argument("--epoch", type=int, required=True)
    a.add_argument("--image", action="append")
    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            for source, version in sorted(sources_of(Path(args.file).read_text())):
                print(source, version)
            return 0
        if args.command == "annotations":
            expect = pairs(args.image, DIGEST, "image") if args.image else None
            try:
                manifest = json.loads(Path(args.manifest).read_text())
            except ValueError as error:
                raise SourcesError(f"{args.manifest}: {error}") from error
            print(json.dumps(annotations(manifest, args.revision, args.epoch, expect), indent=2, sort_keys=True))
            return 0
        statuses = {label: Path(path).read_text() for label, path in pairs(args.status, None, "status").items()}
        images = pairs(args.image, DIGEST, "image")
        if set(images) != set(statuses):
            raise SourcesError(f"--status for {sorted(statuses)} but --image for {sorted(images)}")
        if not re.fullmatch(r"[0-9a-f]{40}", args.revision):
            raise SourcesError(f"--revision {args.revision!r} is not a commit")
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        mirrors = MIRRORS
        if args.mirror:
            mirrors = {}
            for value in args.mirror:
                archive, _, url = value.partition("=")
                if value != "none" and not (re.fullmatch(r"[a-z-]+", archive) and re.fullmatch(r"https?://\S+", url)):
                    raise SourcesError(f"--mirror {value!r} is not <archive>=<URL> or none")
                if value != "none":
                    mirrors[archive] = url.rstrip("/")
        manifest = collect(statuses, images, args.revision, out,
                           Site(args.base.rstrip("/"), mirrors, args.retry_delay), args.jobs)
        tar = write_tar(out, manifest)
        print(f"{len(manifest['sources'])} source packages for {len(images)} images: {tar} "
              f"({tar.stat().st_size} bytes)")
    except (OSError, SourcesError) as error:
        print(f"sources: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
