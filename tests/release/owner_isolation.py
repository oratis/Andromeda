#!/usr/bin/env python3
"""Observe the release candidate's Q3 owner isolation on its Linux Docker host.

Two modes. `netns` (the original path 2): the tool runs in a network
namespace of its own. `port` (the user's decision, 2026-12-13, release
item 36): the tool shares LISA's namespace, and a kernel rule refuses its
connect to LISA's owner port: Landlock's connect rule that allows only the
egress proxy's port (ABI >= 4), or the packet filter's reject (nft, with
NET_ADMIN). The refusal is the tool's own attempt, reported by the gate that
ran it (`--connect-result`); this observer binds that tool to the candidate
and the spawner, and checks LISA still serves on its own side."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tomllib

PROC = Path("/proc")
LOCK = Path(__file__).resolve().parents[2] / "integrations/lisa/lisa.lock.toml"
PORT = 5757


class EvidenceError(Exception):
    """The observation cannot substantiate the release criterion."""


def require(ok, message):
    if not ok:
        raise EvidenceError(message)


def snapshot(pid):
    # /proc/stat comm can include spaces and parentheses. Field 22 is starttime.
    fields = (PROC / str(pid) / "stat").read_text().rsplit(") ", 1)[1].split()
    require(fields[0] not in ("Z", "X"), f"process {pid} is no longer live")
    return int(fields[1]), int(fields[19])


def ancestry(pid, ancestor):
    chain = []
    while pid > 0 and len(chain) < 256:
        parent, started = snapshot(pid)
        chain.append((pid, started))
        if pid == ancestor:
            return chain
        pid = parent
    raise EvidenceError(f"process is outside expected ancestor {ancestor}")


def socket_fds(pid):
    sockets = set()
    for fd in (PROC / str(pid) / "fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue  # an unrelated descriptor can close during the walk
        match = re.fullmatch(r"socket:\[(\d+)\]", target)
        if match:
            sockets.add(int(match[1]))
    return sockets


def listeners(pid, port):
    owned = socket_fds(pid)
    actual = []
    for table in ("tcp", "tcp6"):
        rows = (PROC / str(pid) / "net" / table).read_text().splitlines()
        require(rows and "inode" in rows[0], f"unavailable {table} socket inventory")
        for row in rows[1:]:
            fields = row.split()
            if fields[3] != "0A":  # TCP_LISTEN
                continue
            encoded, raw_port = fields[1].split(":")
            number, inode = int(raw_port, 16), int(fields[9])
            if number != port and inode not in owned:
                continue
            require(inode in owned, "a different process holds an owner-port listener")
            # Linux exposes each 32-bit word of these addresses in native byte order.
            network = b"".join(struct.pack("=I", int(encoded[i:i+8], 16))
                               for i in range(0, len(encoded), 8))
            address = ipaddress.ip_address(network)
            require(address.is_loopback, f"service listener is not loopback-only: {address}:{number}")
            actual.append((str(address), number, inode))
    require(any(addr == "127.0.0.1" and n == port for addr, n, _ in actual),
            "LISA does not hold the configured IPv4 loopback listener")
    return sorted(actual)


def process_netns(pid):
    proc = PROC / str(pid)
    netns = os.readlink(proc / "ns/net")
    require(re.fullmatch(r"net:\[\d+\]", netns), "invalid network namespace identity")
    threads = {os.readlink(thread / "ns/net") for thread in (proc / "task").iterdir()}
    require(threads == {netns}, f"ambiguous network namespace for PID {pid}")
    return netns


# What a refused connect to the owner port gets: Landlock's rule and seccomp
# give EACCES or EPERM; the packet filter's `reject with tcp reset` gives
# ECONNREFUSED, which counts only for nft, where LISA answering /healthz on
# its own side (checked around the observation) shows the port is open.
REFUSED = {"landlock_port": ("EACCES", "EPERM"), "nft": ("ECONNREFUSED", "EACCES", "EPERM")}
MECHANISMS = tuple(REFUSED)


def port_facts(connect_result, mechanism, landlock_abi):
    """The port path's own evidence: what the tool's connect to the owner port
    got, by which mechanism, on which kernel."""
    require(mechanism in MECHANISMS, f"unknown isolation mechanism {mechanism!r}")
    require(connect_result in REFUSED[mechanism],
            f"the tool's connect to the owner port was not refused: {connect_result!r}")
    if mechanism == "landlock_port":
        require(isinstance(landlock_abi, int) and landlock_abi >= 4,
                f"Landlock's connect rule needs ABI 4 or later, not {landlock_abi!r}")
    return {"connect_result": connect_result, "mechanism": mechanism,
            "landlock_abi": landlock_abi, "kernel": os.uname().release}


def observe(lisa, tool, port, mode="netns"):
    def read():
        namespaces = [process_netns(pid) for pid in (lisa, tool)]
        if mode == "netns":
            require(namespaces[0] != namespaces[1], "tool shares the LISA network namespace")
        sockets = listeners(lisa, port)
        require(not socket_fds(tool).intersection(inode for _, _, inode in sockets),
                "tool holds a service listening descriptor")
        return snapshot(lisa), snapshot(tool), namespaces, sockets

    before = read()
    # Host-side observer enters only the network namespace. Health is public and
    # curl sends neither cookies nor credentials, and never follows redirects.
    result = subprocess.run(["nsenter", "-t", str(lisa), "-n", "--", "curl",
                             "--disable", "--noproxy", "*", "--silent", "--show-error",
                             "--max-time", "3", "--max-filesize", "4096",
                             "--write-out", "\n%{http_code}", f"http://127.0.0.1:{port}/healthz"],
                            capture_output=True, check=True, timeout=5)
    body, status = result.stdout.rsplit(b"\n", 1)
    require(status == b"200" and json.loads(body).get("ok") is True, "LISA readiness failed")
    after = read()
    require(before == after, "process identity, namespace or listening socket changed during probe")
    _, _, namespaces, sockets = after
    return {"lisa_pid": lisa, "tool_pid": tool, "lisa_netns": namespaces[0],
            "tool_netns": namespaces[1], "same_netns": namespaces[0] == namespaces[1], "listeners": [
                {"address": address, "port": number, "inode": inode} for address, number, inode in sockets
            ], "health_status": 200}


def container_state(name):
    fmt = "{{.Id}} {{.Image}} {{.State.Running}} {{.State.Pid}}"
    fields = subprocess.check_output(["docker", "inspect", "--type", "container", "--format",
                                      fmt, "--", name], text=True, timeout=10).split()
    require(len(fields) == 4 and fields[2] == "true", "candidate container is not running")
    return fields[0], fields[1], int(fields[3])


def identity(pid, root, exe, uid):
    path = root / exe.lstrip("/")
    expected = path.stat()
    require(expected.st_uid == 0 and not (expected.st_mode & 0o022), f"untrusted executable {exe}")
    require(os.path.samestat(expected, (PROC / str(pid) / "exe").stat()),
            f"PID {pid} is not running candidate executable {exe}")
    status = (PROC / str(pid) / "status").read_text().splitlines()
    ids = next((row.split()[1:] for row in status if row.startswith("Uid:")), [])
    require(ids == [str(uid)] * 4, f"unexpected runtime UID at PID {pid}")


def argv(pid):
    # Only the two service roles are inspected. No arguments enter the report.
    return (PROC / str(pid) / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")


def candidate(container, image_id, lisa, spawner, tool, mode="netns", facts=None):
    require(sys.platform == "linux", "run the gate on the local Linux Docker host")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id), "expected immutable candidate image ID")
    require(all(p > 0 for p in (lisa, spawner, tool)) and len({lisa, spawner, tool}) == 3,
            "three distinct live host PIDs are required")
    cid, image, init = container_state(container)
    require(image == image_id, "running image differs from release candidate")
    root = PROC / str(init) / "root"
    require(any(cid in line.split(":", 2)[-1].split("/") or
                f"docker-{cid}.scope" in line.split(":", 2)[-1].split("/")
                for line in (PROC / str(init) / "cgroup").read_text().splitlines()),
            "candidate init PID is not in the inspected local container cgroup")
    # Account IDs may be relocated by the image builder (00 §2.3).
    accounts = {}
    for row in (root / "etc/passwd").read_text().splitlines():
        name, _, uid, *_ = row.split(":")
        if name in ("lisa", "agent"):
            require(name not in accounts, "ambiguous candidate account")
            accounts[name] = int(uid)
    require(len(accounts) == 2 and len({0, *accounts.values()}) == 3, "missing distinct service and tool accounts")
    with LOCK.open("rb") as stream:
        pin = tomllib.load(stream)["lisa"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pin["version"]), "unsupported LISA pin format")

    def roles():
        # A PID supplied by a runtime is only a locator: bind it to the candidate
        # and real spawner ancestry, then check its executable and effective UID.
        chains = [ancestry(spawner, init), ancestry(lisa, spawner), ancestry(tool, spawner)]
        require(len(chains[1]) >= 2 and len(chains[2]) >= 2 and chains[1][-2] != chains[2][-2],
                "tool was not spawned independently of the LISA process tree")
        identity(spawner, root, "/usr/bin/andromeda-sandbox", 0)
        require(argv(spawner)[1:2] == [b"spawner"], "expected the running T06 spawner")
        identity(tool, root, "/usr/bin/sleep", accounts["agent"])
        identity(lisa, root, "/usr/lib/andromeda/node/bin/node", accounts["lisa"])
        args = argv(lisa)
        paths = ("/usr/lib/andromeda/lisa/current", "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa")
        package = next((p for p in paths if args[1:5] == [
            b"--max-old-space-size=256", f"{p}/dist/cli.js".encode(), b"serve", b"--web"]), None)
        require(package, "expected the candidate's LISA serve invocation")
        meta = json.loads((root / package.lstrip("/") / "package.json").read_bytes())
        require(meta["name"] == "@oratis/lisa" and meta["version"] == pin["version"],
                "running service does not match the pinned LISA package")
        return chains

    before = roles()
    report = observe(lisa, tool, PORT, mode)
    require(before == roles() and container_state(container) == (cid, image, init),
            "candidate identity changed during observation")
    return dict(report, **(facts or {}), check=f"q3-{mode}", container_id=cid, image_id=image,
                lisa_version=pin["version"], spawner_pid=spawner, process_chains=before)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--image-id", required=True)
    for role in ("lisa", "spawner", "tool"):
        parser.add_argument(f"--{role}-pid", type=int, required=True)
    parser.add_argument("--mode", choices=("netns", "port"), default="netns")
    parser.add_argument("--connect-result", help="port mode: the errno of the tool's connect to the owner port")
    parser.add_argument("--mechanism", choices=MECHANISMS, help="port mode: what refused it")
    parser.add_argument("--landlock-abi", type=int, help="port mode, landlock_port: the kernel's Landlock ABI")
    args = parser.parse_args()
    try:
        facts = (port_facts(args.connect_result, args.mechanism, args.landlock_abi)
                 if args.mode == "port" else None)
        result = candidate(args.container, args.image_id, args.lisa_pid, args.spawner_pid, args.tool_pid,
                           args.mode, facts)
    except (EvidenceError, OSError, ValueError, KeyError, IndexError, AttributeError,
            subprocess.SubprocessError) as error:
        print(f"Q3 missing or failed evidence: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
