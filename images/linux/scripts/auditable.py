"""Read the dependency list cargo auditable embeds in a binary (T12 §4.13).

`cargo auditable build` stores the crates of a binary as zlib-compressed JSON
in the ELF section `.dep-v0`. Shared by rust-licenses.py (image build) and
tests/images/image_checks.py; Python standard library only.
"""

import json
import struct
import zlib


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
