#!/usr/bin/env python3
"""Read the single-platform OCI image archives the release builds (T17 §4.8.5).

`images/linux/build.sh --output oci:<file>` writes an OCI image layout as a tar.
The release hands that file from a read-only build job to the publishing job,
which pushes it unchanged, so the digest that is signed is the digest that
was built and checked.

    oci_archive.py describe <archive> [--expect-digest sha256:...]
        Check every blob against its digest and size; print the manifest's
        digest, media type, size, platform and layer diff_ids as JSON.
    oci_archive.py check <archive> --arch <amd64|arm64> --docker-inspect <file> [--digest-file <file>]
        The archive holds the image the checks ran on: same platform, same
        layers (diff_ids), same runtime configuration as `docker image
        inspect` reports for the loaded image. Writes the manifest digest to
        --digest-file.
    oci_archive.py index <archive>... --output <file>
        Write the OCI image index over the archives' manifests (one per
        platform) to <file> and print its digest. The bytes are pushed as they
        are, so the digest is known before the push.
"""

import argparse
import hashlib
import json
import re
import sys
import tarfile

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# The runtime configuration that must survive the export unchanged. Healthcheck
# is the one T12 §4.6 leaves open for OCI media types.
CONFIG_KEYS = ("Entrypoint", "Cmd", "User", "Env", "WorkingDir", "Labels", "Healthcheck",
               "StopSignal", "ExposedPorts", "Volumes")


class ArchiveError(ValueError):
    pass


def _member(tar, name):
    for candidate in (name, f"./{name}"):
        try:
            return tar.getmember(candidate)
        except KeyError:
            pass
    return None


def _blob(tar, descriptor):
    digest = descriptor.get("digest", "")
    if not DIGEST.fullmatch(digest):
        raise ArchiveError(f"bad digest {digest!r}")
    member = _member(tar, f"blobs/sha256/{digest[7:]}")
    if member is None:
        raise ArchiveError(f"blob {digest} is missing")
    handle = tar.extractfile(member)
    if handle is None:
        raise ArchiveError(f"blob {digest} is not a file")
    sha = hashlib.sha256()
    size = 0
    data = bytearray()
    keep = descriptor.get("mediaType") in (OCI_MANIFEST, OCI_CONFIG, OCI_INDEX) or member.size < (1 << 20)
    for chunk in iter(lambda: handle.read(1 << 20), b""):
        sha.update(chunk)
        size += len(chunk)
        if keep:
            data += chunk
    if f"sha256:{sha.hexdigest()}" != digest:
        raise ArchiveError(f"blob {digest} does not match its digest")
    if size != descriptor.get("size"):
        raise ArchiveError(f"blob {digest} is {size} bytes, its descriptor says {descriptor.get('size')}")
    return bytes(data)


def describe(path):
    """The archive's one image manifest, every blob verified."""
    with tarfile.open(path) as tar:
        member = _member(tar, "index.json")
        if member is None:
            raise ArchiveError(f"{path}: no index.json (not an OCI image layout)")
        index = json.load(tar.extractfile(member))
        manifests = index.get("manifests") or []
        if len(manifests) != 1:
            raise ArchiveError(f"{path}: expected one manifest in index.json, found {len(manifests)}")
        descriptor = manifests[0]
        if descriptor.get("mediaType") != OCI_MANIFEST:
            raise ArchiveError(f"{path}: expected an OCI image manifest, found {descriptor.get('mediaType')!r}"
                               " (a nested index means build attestations were not turned off)")
        manifest = json.loads(_blob(tar, descriptor))
        if manifest.get("mediaType", OCI_MANIFEST) != OCI_MANIFEST or manifest.get("config", {}).get("mediaType") != OCI_CONFIG:
            raise ArchiveError(f"{path}: unexpected manifest or config media type")
        config = json.loads(_blob(tar, manifest["config"]))
        for layer in manifest.get("layers", []):
            _blob(tar, layer)
    diff_ids = config.get("rootfs", {}).get("diff_ids", [])
    if len(diff_ids) != len(manifest.get("layers", [])):
        raise ArchiveError(f"{path}: {len(diff_ids)} diff_ids for {len(manifest.get('layers', []))} layers")
    platform = {"architecture": config.get("architecture"), "os": config.get("os")}
    if config.get("variant"):
        platform["variant"] = config["variant"]
    return {
        "digest": descriptor["digest"],
        "mediaType": descriptor["mediaType"],
        "size": descriptor["size"],
        "platform": platform,
        "diff_ids": diff_ids,
        "config": {key: config.get("config", {}).get(key) for key in CONFIG_KEYS},
    }


def _normal(value):
    return None if value in (None, "", [], {}) else value


def compare(described, arch, inspect):
    """Differences between the archive and `docker image inspect`'s first entry."""
    image = inspect[0] if isinstance(inspect, list) else inspect
    problems = []
    if described["platform"].get("os") != "linux" or described["platform"].get("architecture") != arch:
        problems.append(f"platform {described['platform']} is not linux/{arch}")
    if image.get("Architecture") != arch or image.get("Os") != "linux":
        problems.append(f"the loaded image is {image.get('Os')}/{image.get('Architecture')}, not linux/{arch}")
    if described["diff_ids"] != image.get("RootFS", {}).get("Layers"):
        problems.append("the layers (diff_ids) differ from the loaded image's")
    loaded = image.get("Config") or {}
    for key in CONFIG_KEYS:
        if _normal(described["config"].get(key)) != _normal(loaded.get(key)):
            problems.append(f"config {key}: archive {described['config'].get(key)!r}, loaded {loaded.get(key)!r}")
    return problems


def index(described):
    platforms = [d["platform"] for d in described]
    if len({json.dumps(p, sort_keys=True) for p in platforms}) != len(platforms):
        raise ArchiveError(f"two archives for the same platform: {platforms}")
    document = {
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [
            {"mediaType": d["mediaType"], "digest": d["digest"], "size": d["size"], "platform": d["platform"]}
            for d in described
        ],
    }
    data = json.dumps(document, indent=2).encode() + b"\n"
    return data, f"sha256:{hashlib.sha256(data).hexdigest()}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    d = commands.add_parser("describe")
    d.add_argument("archive")
    d.add_argument("--expect-digest")
    c = commands.add_parser("check")
    c.add_argument("archive")
    c.add_argument("--arch", required=True, choices=["amd64", "arm64"])
    c.add_argument("--docker-inspect", required=True)
    c.add_argument("--digest-file")
    i = commands.add_parser("index")
    i.add_argument("archives", nargs="+")
    i.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "describe":
            described = describe(args.archive)
            if args.expect_digest and described["digest"] != args.expect_digest:
                raise ArchiveError(f"{args.archive}: manifest {described['digest']}, expected {args.expect_digest}")
            print(json.dumps(described, indent=2))
        elif args.command == "check":
            described = describe(args.archive)
            with open(args.docker_inspect) as handle:
                problems = compare(described, args.arch, json.load(handle))
            if problems:
                raise ArchiveError(f"{args.archive} is not the image that was checked:\n  " + "\n  ".join(problems))
            if args.digest_file:
                with open(args.digest_file, "w") as handle:
                    handle.write(described["digest"] + "\n")
            print(f"ANDROMEDA_OCI_ARCHIVE_OK digest={described['digest']} platform=linux/{args.arch} "
                  f"layers={len(described['diff_ids'])}")
        else:
            data, digest = index([describe(path) for path in args.archives])
            with open(args.output, "wb") as handle:
                handle.write(data)
            print(digest)
    except (OSError, ValueError, tarfile.TarError) as error:
        print(f"oci_archive: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
