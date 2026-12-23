"""Finding a canary key's marker, in plain and encoded form (G-D2, T17 §4.6).

g_d2_key_canary.py uses this on both sides: imported on the runner, and sent
to `python3 -I -` in the container on stdin, with the keys (`program`), so no
key is ever in an argument, an environment or a file of the container. The
standard library alone, and no `__main__`: the caller appends the call.

A key's marker is its random part, so a leak without the key's prefix counts.
It is searched for as

- `raw`: itself, in lower and upper case;
- `base64`: at each of the three alignments it can have inside a longer text,
  in the standard and the URL-safe alphabet;
- `hex`: of its bytes, in lower and upper case;

each also with the white space and the JSON-escaped line breaks taken out
(`base64` wraps its lines, and a tool's output is a JSON string in LISA's
sessions), and each in what a gzip file holds. Nothing else is claimed: no
other compression, no encryption, no marker in pieces.
"""

import base64
import json
import os
import zlib

CHUNK = 4 << 20
# Longer than any pattern with a separator between every two characters.
OVERLAP = 4096
GZIP_LIMIT = 512 << 20


def patterns(markers):
    """[(form, marker's index, bytes)], without duplicates."""
    found = {}
    for i, marker in enumerate(markers):
        raw = marker.encode()
        if len(raw) < 16:
            raise ValueError("a marker this short would be found anywhere")
        add = lambda form, value: found.setdefault((form, i, value))
        add("raw", raw.lower())
        add("raw", raw.upper())
        add("hex", raw.hex().encode())
        add("hex", raw.hex().upper().encode())
        for before in range(3):
            # Only the characters the marker alone decides.
            first = -(-before * 8 // 6)
            last = (before + len(raw)) * 8 // 6
            padded = b"\0" * before + raw
            add("base64", base64.b64encode(padded)[first:last])
            add("base64", base64.urlsafe_b64encode(padded)[first:last])
    return list(found)


def joined(data):
    """`data` without white space and JSON-escaped line breaks."""
    return data.replace(b"\\r", b"").replace(b"\\n", b"").translate(None, b" \t\r\n")


def search(data, wanted):
    """{(form, marker's index)} in `data`."""
    without = joined(data)
    return {(form, i) for form, i, value in wanted if value in data or value in without}


def chunks(read):
    """What `read(n)` returns until it is empty, each with the end of the one
    before, so that nothing is missed at an edge."""
    tail = b""
    while block := read(CHUNK):
        yield tail + block
        tail = (tail + block)[-OVERLAP:]


def unzipped(stream, size=CHUNK):
    """A `read` over a gzip file's content (every member). A damaged one ends
    early with zlib.error, one past GZIP_LIMIT with ValueError."""
    state = {"z": zlib.decompressobj(31), "rest": b"", "total": 0}

    def read(_):
        while True:
            data = state["rest"] or stream.read(size)
            if not data:
                if state["z"].eof:
                    return b""
                # Output held back by `size` before the input ended.
                if out := state["z"].decompress(b"", size):
                    return out
                raise zlib.error("ends early")
            if state["z"].eof:
                if not data.lstrip(b"\0"):
                    state["rest"] = b""
                    continue
                state["z"] = zlib.decompressobj(31)
            out = state["z"].decompress(data, size)
            state["rest"] = state["z"].unconsumed_tail or state["z"].unused_data
            state["total"] += len(out)
            if state["total"] > GZIP_LIMIT:
                raise ValueError("too large")
            if out:
                return out

    return read


def scan_file(path, wanted):
    """(bytes read, {(form, index)}, why its gzip content was not read whole
    or None). Raises OSError when the file cannot be read."""
    size, hits, damaged = 0, set(), None
    with open(path, "rb", buffering=0) as f:
        for data in chunks(f.read):
            hits |= search(data, wanted)
        size = f.tell()
        f.seek(0)
        if f.read(2) == b"\x1f\x8b":
            f.seek(0)
            try:
                for data in chunks(unzipped(f)):
                    hits |= search(data, wanted)
            except (zlib.error, ValueError) as e:
                damaged = str(e)[:80]
    return size, hits, damaged


def scan(paths, wanted, evidence=b""):
    """Open every one of `paths` (bytes) as the account this runs as. Every
    path ends in exactly one of `read`, `unreadable`, `gone` and `failed`."""
    out = {"uid": os.getuid(), "read": 0, "bytes": 0, "unreadable": [], "gone": 0, "failed": [],
           "gzip_damaged": [], "hits": [], "evidence": []}
    for path in paths:
        name = path.decode("latin-1")
        out["hits"] += [[name, "name:" + form, i] for form, i in sorted(search(path, wanted))]
        try:
            size, hits, damaged = scan_file(path, wanted + ([("evidence", -1, evidence)] if evidence else []))
        except PermissionError:
            out["unreadable"].append(name)
        except (FileNotFoundError, ProcessLookupError):
            out["gone"] += 1
        except OSError as e:
            out["failed"].append([name, e.errno])
        else:
            out["read"] += 1
            out["bytes"] += size
            if damaged:
                out["gzip_damaged"].append(name)
            for form, i in sorted(hits):
                if form == "evidence":
                    out["evidence"].append(name)
                else:
                    out["hits"].append([name, form, i])
    return out


def processes(uids=None):
    """[(pid, real uid)] of the processes there are, of `uids` alone if given."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open(f"/proc/{entry}/status") as status:
                uid = next(int(line.split()[1]) for line in status if line.startswith("Uid:"))
            # A kernel thread or a zombie has neither.
            with open(f"/proc/{entry}/stat") as stat:
                if stat.read().rpartition(")")[2].split()[0] == "Z":
                    continue
        except (OSError, StopIteration):
            continue
        if uids is None or uid in uids:
            found.append((int(entry), uid))
    return sorted(found)


def in_container(request):
    """One scan in the container; prints its result as JSON. `request`:
    `markers`, `files` (latin-1), `uids` (whose processes to read, null for
    every one), `evidence`."""
    wanted = patterns(request["markers"])
    evidence = request.get("evidence", "").encode()
    running = processes(request.get("uids"))
    # The processes first: a tool that runs now may have ended after the files.
    environments = scan([f"/proc/{pid}/{what}".encode() for pid, _ in running for what in ("environ", "cmdline")],
                        wanted)
    result = {
        "pids": [list(p) for p in running],
        "processes": environments,
        "files": scan([p.encode("latin-1") for p in request["files"]], wanted, evidence),
    }
    print(json.dumps(result))


def program(request):
    """This file with one call of `in_container`, for `python3 -I -`."""
    with open(__file__, "rb") as f:
        return f.read() + f"\n\nin_container(json.loads({json.dumps(request)!r}))\n".encode()
