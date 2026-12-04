"""Measure the selected platform's layer payloads from a Docker image export."""
import gzip
import json
import subprocess
import tarfile
import tempfile
import zlib


def sizes(image):
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["docker", "image", "save", image], stdout=archive, check=True, timeout=180)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as tar:
            return measure_layers(tar)


def measure_layers(tar):
    [manifest] = json.load(tar.extractfile("manifest.json"))
    compressed = expanded = 0
    recompressed = False
    for name in manifest["Layers"]:
        member = tar.getmember(name)
        with tar.extractfile(member) as layer:
            magic = layer.read(2)
            layer.seek(0)
            if magic == b"\x1f\x8b":
                compressed += member.size
                with gzip.GzipFile(fileobj=layer) as payload:
                    while chunk := payload.read(1024 * 1024):
                        expanded += len(chunk)
            else:
                # Classic Docker stores expose plain layer tarballs. Generate
                # a deterministic gzip payload and identify that measurement.
                recompressed = True
                zipper = zlib.compressobj(6, wbits=31)
                while chunk := layer.read(1024 * 1024):
                    expanded += len(chunk)
                    compressed += len(zipper.compress(chunk))
                compressed += len(zipper.flush())
    return {"compressed_bytes": compressed, "uncompressed_bytes": expanded,
            "layers": len(manifest["Layers"]),
            "compression": "gzip-6 for plain layers" if recompressed else "stored gzip layer blobs"}
