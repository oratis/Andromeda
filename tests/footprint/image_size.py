"""Measure the selected platform's layer payloads from a Docker image export."""
import contextlib
import gzip
import json
import subprocess
import tarfile
import tempfile
import zlib


@contextlib.contextmanager
def saved(image):
    """The `docker image save` archive of one image, opened for random access."""
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["docker", "image", "save", image], stdout=archive, check=True, timeout=180)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as tar:
            yield tar


def sizes(image):
    with saved(image) as tar:
        return measure_layers(tar)


def layer_sizes(tar):
    """The image's manifest entry and, per layer in order, (compressed, expanded, recompressed)."""
    [manifest] = json.load(tar.extractfile("manifest.json"))
    layers = []
    for name in manifest["Layers"]:
        member = tar.getmember(name)
        compressed = expanded = 0
        with tar.extractfile(member) as layer:
            magic = layer.read(2)
            layer.seek(0)
            if magic == b"\x1f\x8b":
                compressed = member.size
                with gzip.GzipFile(fileobj=layer) as payload:
                    while chunk := payload.read(1024 * 1024):
                        expanded += len(chunk)
                recompressed = False
            else:
                # Classic Docker stores expose plain layer tarballs. Generate
                # a deterministic gzip payload and identify that measurement.
                recompressed = True
                zipper = zlib.compressobj(6, wbits=31)
                while chunk := layer.read(1024 * 1024):
                    expanded += len(chunk)
                    compressed += len(zipper.compress(chunk))
                compressed += len(zipper.flush())
        layers.append((compressed, expanded, recompressed))
    return manifest, layers


def compression(layers):
    return "gzip-6 for plain layers" if any(r for _, _, r in layers) else "stored gzip layer blobs"


def measure_layers(tar):
    _, layers = layer_sizes(tar)
    return {"compressed_bytes": sum(c for c, _, _ in layers),
            "uncompressed_bytes": sum(e for _, e, _ in layers),
            "layers": len(layers), "compression": compression(layers)}
