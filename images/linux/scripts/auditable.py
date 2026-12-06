"""Read the dependency list cargo auditable embeds in a binary (T12 §4.13).

`cargo auditable build` stores the crates of a binary as zlib-compressed JSON
in the ELF section `.dep-v0`. Shared by rust-licenses.py (image build) and
tests/images/image_checks.py; Python standard library only.
"""

import json
import re
import struct
import zlib
from pathlib import Path

# The reviewed crates the binaries record but do not compile in (#183 review).
UNLINKED = Path(__file__).resolve().parent / "rust-unlinked.txt"


def elf_section(data, wanted):
    """The bytes of a named ELF section, or None (not ELF, or no such section)."""
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    order = "<" if data[5] == 1 else ">"
    if data[4] == 2:
        offset, = struct.unpack_from(order + "Q", data, 0x28)
        size, count, names = struct.unpack_from(order + "HHH", data, 0x3A)
        header = order + "IIQQQQIIQQ"
    else:
        offset, = struct.unpack_from(order + "I", data, 0x20)
        size, count, names = struct.unpack_from(order + "HHH", data, 0x2E)
        header = order + "IIIIIIIIII"

    def section(index):
        fields = struct.unpack_from(header, data, offset + index * size)
        return fields[0], fields[4], fields[5]          # name offset, file offset, size

    _, table, _ = section(names)
    for index in range(count):
        name, start, length = section(index)
        end = data.index(b"\0", table + name)
        if data[table + name:end] == wanted:
            return data[start:start + length]
    return None


def packages(data, build=False):
    """The packages cargo auditable embedded; None without `.dep-v0`.

    Each is a dict with name, version and source ("local" for this repository's
    crates). Build-only packages (build scripts, proc-macros and their
    dependencies) are left out unless build is true.
    """
    section = elf_section(data, b".dep-v0")
    if section is None:
        return None
    return [package for package in json.loads(zlib.decompress(section))["packages"]
            if build or package.get("kind", "runtime") != "build"]


def third_party(data, build=False):
    """{(name, version)} of the embedded packages that are not this repository's."""
    return {(package["name"], package["version"]) for package in packages(data, build) or []
            if package.get("source") != "local"}


def unlinked_reviewed(text):
    """{crate: version series} from rust-unlinked.txt; every line needs a reason."""
    reviewed = {}
    for number, line in enumerate(text.splitlines(), 1):
        body, _, reason = line.partition("#")
        if not body.strip():
            continue
        fields = body.split()
        if len(fields) != 2 or not reason.strip():
            raise ValueError(f"rust-unlinked.txt:{number}: expected '<crate> <series>  # reason'")
        name, series = fields
        if not re.fullmatch(r"[1-9][0-9]*|0\.[0-9]+", series):
            raise ValueError(f"rust-unlinked.txt:{number}: {series} is not a major or 0.<minor> series")
        if name in reviewed:
            raise ValueError(f"rust-unlinked.txt:{number}: {name} is listed twice")
        reviewed[name] = series
    return reviewed


def is_reviewed(name, version, reviewed):
    """Whether name@version is in the reviewed series (build metadata ignored)."""
    series = reviewed.get(name)
    core = version.split("+", 1)[0]
    return series is not None and (core == series or core.startswith(series + "."))
