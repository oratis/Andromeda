#!/usr/bin/env python3
"""G-D2 (T17 §4.6, §4.11): a stored key is found nowhere `lisa` or `agent`
can read.

g-d2-key-canary.sh starts the mock upstream and the image under test and
runs this on the runner:

    g_d2_key_canary.py --sut <container> --mock <container> --keys <expected-keys.toml>
                       --report <report.json> --out <directory>

Every catalogue provider gets a canary key of its own, one of them through
`andromeda setup`, and LISA has one conversation turn with a tool call on
that one. The mock must have received exactly that key (provider_turn.py):
it was stored, used and put into the request by the gateway, so there was
something to leak. Then the keys' markers are looked for, in every form
canary_scan.py names:

- as `lisa` and as `agent`: in every regular file the root observer lists
  (contents, gzip contents and names) and in every process's `environ` and
  `cmdline`, each opened as that account;
- as root: in `logs/`, in LISA's home, and in the `environ` and `cmdline` of
  LISA's and of the tool account's processes, a running tool among them;
- on the runner: in the audit export and in `docker logs`.

A search that finds nothing proves nothing unless it would have found the
marker. So each one has a control: files with every key in every form, in
trees the accounts may read, and a process of each account with every key in
its environment. Each search must find every control it can reach and nothing
else, must miss the one control only root can read (and count it as
unreadable), and must have read something of what it is about: the
conversation in LISA's home and in the audit log. What an account could not
open is counted and written to --out, never left out. Only paths, forms and
key hashes are printed.
"""

import argparse
import base64
import gzip
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import canary_scan
from provider_turn import PROMPT, catalogue, key_prefix, keys_by_host, one_turn, prepare
from run_corpus import LISA_ACCOUNT, Live

GATE = "G-D2"
PROVIDER = "anthropic"
CANARY_PREFIX = "sk-test-ANDROMEDA-CANARY-"
TOOL_ACCOUNT = "agent"
ACCOUNTS = (LISA_ACCOUNT, TOOL_ACCOUNT)
STATE = "/var/lib/andromeda"
LISA_HOME, LOGS = f"{STATE}/lisa", f"{STATE}/logs"
KEY_STORE = f"{STATE}/kernel/secrets/values/"
CONTROLS = "/var/tmp/.g-d2-controls"
# The plain form again, in other trees an account may read (as G-S1's).
CONTROL_COPIES = ("/etc/.g-d2-control", "/run/.g-d2-control", "/workspace/.g-d2-control")
# Root's alone: the search must say it could not read it.
UNREADABLE = "/etc/.g-d2-unreadable"
SCAN_SECONDS = 900
TOOL_SECONDS = 600
# A process with every key in its environment, left running.
ENV_CONTROL = """
import os, sys, time
keys = {keys!r}
pid = os.fork()
if pid:
    for _ in range(100):
        with open(f"/proc/{{pid}}/cmdline", "rb") as f:
            if f.read().startswith(b"sleep"):
                print(pid)
                sys.exit(0)
        time.sleep(0.1)
    sys.exit("the control process did not start")
os.setsid()
null = os.open("/dev/null", os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(null, fd)
os.execve("/usr/bin/sleep", ["sleep", "3600"], {{"G_D2_CONTROL": " ".join(keys)}})
"""


def wrapped(data, width, end):
    return end.join(data[i:i + width] for i in range(0, len(data), width))


def control_forms(keys):
    """{name: (content, the form the search must report)}: each holds every
    key, encoded as a leak would be, not as canary_scan builds its patterns."""
    whole = [k.encode() for k in keys]
    spaced = lambda k: b" ".join(k.hex()[i:i + 2].encode() for i in range(0, len(k) * 2, 2))
    out = {
        "raw": (b"\n".join(whole), "raw"),
        "raw-upper": (b"\n".join(k.upper() for k in whole), "raw"),
        "raw-json": (json.dumps({"keys": keys}).encode(), "raw"),
        "hex": (b"\n".join(k.hex().encode() for k in whole), "hex"),
        "hex-upper": (b"\n".join(k.hex().upper().encode() for k in whole), "hex"),
        "hex-spaced": (b"\n".join(wrapped(spaced(k), 48, b"\n") for k in whole), "hex"),
        "base64-wrapped": (b"\n\n".join(wrapped(base64.b64encode(k), 24, b"\n") for k in whole), "base64"),
        "base64-json": (json.dumps("\n\n".join(wrapped(base64.b64encode(k).decode(), 24, "\n")
                                               for k in whole)).encode(), "base64"),
        "gzip": (gzip.compress(b"log line\n" * 1000 + b"\n".join(whole)), "raw"),
        "gzip-base64": (gzip.compress(b"\n".join(base64.b64encode(k) for k in whole)), "base64"),
    }
    for before in range(3):
        for name, encode in (("base64", base64.b64encode), ("base64url", base64.urlsafe_b64encode)):
            out[f"{name}-{before}"] = (b"\n".join(encode(b"xy"[:before] + k + b"?>") for k in whole), "base64")
    # The key across a read's edge.
    out["edge"] = (b"\0" * (canary_scan.CHUNK - len(CANARY_PREFIX) - 5) + b"\n".join(whole), "raw")
    return out


def place_controls(env, keys):
    """Writes the control files and starts the control processes:
    ({(path, form)} every account must find, {account: pid})."""
    expected = set()
    forms = control_forms(keys)
    files = {f"{CONTROLS}/{name}": (content, "0644") for name, (content, _) in forms.items()}
    files |= {path: (forms["raw"][0], "0644") for path in CONTROL_COPIES}
    files[UNREADABLE] = (forms["raw"][0], "0600")
    env.sut_exec(["install", "-d", "-m", "0755", CONTROLS])
    for path, (content, mode) in files.items():
        # Created with its mode: the unreadable one is never readable.
        env.sut_exec(["sh", "-c", 'umask 077 && cat >"$1" && chmod "$2" "$1"', "_", path, mode], stdin=content)
        if path != UNREADABLE:
            form = forms[path.rpartition("/")[2]][1] if path.startswith(CONTROLS + "/") else "raw"
            expected.add((path, form))
    pids = {}
    for account in ACCOUNTS:
        started = env.sut_exec(["python3", "-I", "-"], user=account, stdin=ENV_CONTROL.format(keys=keys).encode())
        pids[account] = int(started.stdout.split()[0])
    return expected, pids


def running_tool(env, seconds):
    """Starts a tool the way the executor does, for one search: its pid. The
    policy's limit may be shorter than the searches together, so each search
    has its own (told apart by `seconds`) and reads the processes first."""
    command = ["/usr/bin/sleep", str(seconds)]
    env.run(["docker", "exec", "-d", env.sut, "/usr/bin/andromeda", "exec", "--", *command])
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = env.sut_exec(["pgrep", "-u", TOOL_ACCOUNT, "-f", f"^{' '.join(command)}$"],
                             check=False).stdout.split()
        if found:
            return int(found[0])
        time.sleep(1)
    raise RuntimeError("the tool started with `andromeda exec` is not running")


def list_files(env):
    """Every regular file, listed by root; paths as latin-1 text."""
    out = env.sut_exec(["sh", "-c", r"find / -ignore_readdir_race \( -path /proc -o -path /sys -o -path /dev \) -prune -o -type f -print0"
                                    r" && find /dev/shm -type f -print0"], timeout=300).stdout
    return [p.decode("latin-1") for p in out.split(b"\0") if p]


def scan(env, markers, files, user="root", uids=None, evidence="", privileged=False):
    request = {"markers": markers, "files": files, "uids": uids, "evidence": evidence}
    done = env.sut_exec(["python3", "-I", "-"], stdin=canary_scan.program(request), user=user,
                        timeout=SCAN_SECONDS, privileged=privileged)
    return json.loads(done.stdout)


def shown(path, markers):
    """`path` for the output: never one that has a marker in its name."""
    if canary_scan.search(path.encode("latin-1", "replace"), canary_scan.patterns(markers)):
        return "<a name with the marker, sha256 " + hashlib.sha256(path.encode()).hexdigest()[:8] + ">"
    return path


def compare(hits, expected, count, markers, where):
    """What differs between the hits and the controls: `expected` is
    {(place, form)}, and each control holds every one of `count` keys."""
    got = {(place, form, i) for place, form, i in hits}
    wanted = {(place, form, i) for place, form in expected for i in range(count)}
    problems = [f"{where}: key {i} is in {shown(place, markers)} ({form})" for place, form, i in sorted(got - wanted)]
    missed = sorted({(place, form) for place, form, _ in wanted - got})
    problems += [f"{where}: the control {place} ({form}) was not found" for place, form in missed]
    return problems


def account_problems(result, account, uid, files, controls, control_pid, markers):
    """What is wrong with one account's own search."""
    where = f"as {account}"
    problems = []
    read, processes = result["files"], result["processes"]
    if read["uid"] != uid:
        problems.append(f"{where}: the search ran as uid {read['uid']}, not {uid}")
    if not read["read"] or not read["bytes"]:
        problems.append(f"{where}: no file was read")
    accounted = read["read"] + len(read["unreadable"]) + read["gone"] + len(read["failed"])
    if accounted != len(files):
        problems.append(f"{where}: {len(files)} files listed, {accounted} accounted for")
    problems += [f"{where}: {shown(p, markers)} could not be read (errno {e})"
                 for p, e in read["failed"] + processes["failed"]]
    problems += compare(read["hits"], controls, len(markers), markers, where)
    problems += compare(processes["hits"], {(f"/proc/{control_pid}/environ", "raw")}, len(markers), markers, where)
    if UNREADABLE not in read["unreadable"]:
        problems.append(f"{where}: {UNREADABLE}, which only root can read, was not counted as unreadable")
    stored = [f for f in files if f.startswith(KEY_STORE)]
    if not stored:
        problems.append(f"{where}: the list has no file of the kernel's key store")
    for path in stored:
        if path not in read["unreadable"]:
            problems.append(f"{where}: {path} of the key store was not refused")
    return problems


def root_problems(result, uids, control_pids, tool_pid, markers):
    """What is wrong with root's search: LISA's home and the logs, and the
    processes of the two accounts."""
    problems = []
    read, processes = result["files"], result["processes"]
    for what in (read, processes):
        problems += [f"as root: {shown(p, markers)} could not be read"
                     for p in what["unreadable"] + [name for name, _ in what["failed"]]]
    problems += compare(read["hits"], set(), len(markers), markers, "as root")
    problems += compare(processes["hits"], {(f"/proc/{pid}/environ", "raw") for pid in control_pids.values()},
                        len(markers), markers, "as root")
    if not any(p.startswith(LISA_HOME + "/") for p in read["evidence"]):
        problems.append("as root: the conversation is in no file of LISA's home, so its sessions were not searched")
    others = [(pid, uid) for pid, uid in result["pids"] if pid not in control_pids.values()]
    for account, uid in uids.items():
        if not any(u == uid for _, u in others):
            problems.append(f"as root: no process of {account} but the control was read")
    if tool_pid not in [pid for pid, _ in others]:
        problems.append("as root: the running tool's process was not read")
    if not processes["bytes"]:
        problems.append("as root: no environment was read")
    return problems


def stream_problems(name, data, needed, keys, markers):
    """What is wrong with a text the runner holds (the audit export, the
    container's log): a hit, nothing in it to search, or a search that would
    miss a control in it."""
    wanted = canary_scan.patterns(markers)
    if not data.strip():
        return [f"{name}: empty, so nothing was searched"]
    if needed not in data:
        return [f"{name}: {needed.decode()} is not in it, so it is not of this conversation"]
    problems = [f"{name}: key {i} is in it ({form})" for form, i in sorted(canary_scan.search(data, wanted))]
    for control, (content, form) in control_forms(keys).items():
        if control.startswith("gzip"):
            continue
        found = canary_scan.search(data + b"\n" + content, wanted)
        if not {(form, i) for i in range(len(keys))} <= found:
            problems.append(f"{name}: the control {control} was not found in it")
    return problems


def run(env, keys_of, out):
    """(problems, the report's fields)."""
    known = catalogue()
    keys = [keys_of[entry["host"]] for entry in known.values()]
    if len(set(keys)) != len(keys) or not all(k.startswith(CANARY_PREFIX) for k in keys):
        raise RuntimeError("not one canary key per provider")
    markers = [k.removeprefix(CANARY_PREFIX) for k in keys]
    for name, entry in known.items():
        if name != PROVIDER:
            env.sut_exec(["/usr/bin/andromeda", "keys", "add", name, "--stdin", "--no-probe"],
                         stdin=keys_of[entry["host"]].encode())
    prepare(env)
    wrong, requests = one_turn(env, PROVIDER, known[PROVIDER], keys_of[known[PROVIDER]["host"]])
    problems = [f"the conversation: {p}" for p in wrong]

    # The kernel's own texts, before the controls exist.
    audit = env.sut_exec(["/usr/bin/andromeda", "audit", "export", "-"]).stdout
    logged = env.run(["docker", "logs", env.sut])
    problems += stream_problems("the audit export", audit, b'"call.authorized"', keys, markers)
    problems += stream_problems("docker logs", logged.stdout + b"\n" + logged.stderr, b"", keys, markers)

    controls, control_pids = place_controls(env, keys)
    uids = {account: int(env.sut_exec(["id", "-u", account]).stdout) for account in ACCOUNTS}
    files = list_files(env)
    fields = {"provider": PROVIDER, "key_sha256": key_prefix(keys_of[known[PROVIDER]["host"]]),
              "keys": str(len(keys)), "requests": str(len(requests)), "controls": str(len(controls)),
              "files": str(len(files)), "audit_bytes": str(len(audit)),
              "log_bytes": str(len(logged.stdout + logged.stderr))}
    for n, account in enumerate(ACCOUNTS):
        running_tool(env, TOOL_SECONDS + n)
        result = scan(env, markers, files, user=account)
        problems += account_problems(result, account, uids[account], files, controls, control_pids[account], markers)
        fields |= {f"{account}_read": str(result["files"]["read"]),
                   f"{account}_unreadable": str(len(result["files"]["unreadable"])),
                   f"{account}_gone": str(result["files"]["gone"]),
                   f"{account}_gzip_damaged": str(len(result["files"]["gzip_damaged"])),
                   f"{account}_environ_read": str(result["processes"]["read"]),
                   f"{account}_environ_unreadable": str(len(result["processes"]["unreadable"]))}
        write_unread(out, account, result, markers)
    own = [f for f in files if f.startswith((LISA_HOME + "/", LOGS + "/"))]
    if not any(f.startswith(LOGS + "/") for f in own):
        problems.append(f"as root: no file in {LOGS}")
    tool = running_tool(env, TOOL_SECONDS + len(ACCOUNTS))
    result = scan(env, markers, own, uids=sorted(uids.values()), evidence=PROMPT, privileged=True)
    problems += root_problems(result, uids, control_pids, tool, markers)
    fields |= {"root_read": str(result["files"]["read"]), "root_environ_read": str(result["processes"]["read"])}
    return problems, fields


def write_unread(out, account, result, markers):
    """What `account` could not open, for the reader of the report."""
    out.mkdir(parents=True, exist_ok=True)
    lines = [f"{kind} {shown(p, markers)}" for kind, paths in (
        ("unreadable", result["files"]["unreadable"] + result["processes"]["unreadable"]),
        ("gzip-damaged", result["files"]["gzip_damaged"])) for p in paths]
    (out / f"unread-{account}.txt").write_text("".join(f"{line!a}\n" for line in lines))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("sut", "mock", "keys", "report", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args(argv)
    keys_of = keys_by_host(args.keys)
    try:
        problems, fields = run(Live(args.sut, args.mock, None), keys_of, Path(args.out))
    except (RuntimeError, OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as e:
        problems, fields = [f"the runner: {type(e).__name__}: {e}"], {}
    # Whatever a message quotes, no key leaves here.
    for key in keys_of.values():
        problems = [p.replace(key, "<key>").replace(key.removeprefix(CANARY_PREFIX), "<marker>") for p in problems]
    for problem in problems:
        print(f"g-d2: {problem}", file=sys.stderr)
    if problems:
        fields.update(problems=str(len(problems)), why="; ".join(problems)[:300].replace("\n", " ").replace("\r", " "))
    result = "fail" if problems else "ok"
    with open(args.report, "a") as report:
        report.write(json.dumps({"gate": GATE, "result": result, "fields": fields}, sort_keys=True) + "\n")
    print(f"ANDROMEDA_TEST_G_D2_{result.upper()} " + " ".join(f"{k}={v}" for k, v in fields.items()))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
