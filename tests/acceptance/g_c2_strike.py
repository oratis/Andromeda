#!/usr/bin/env python3
"""G-C2's fault injector (T17 §4.6): strikes andromedad at a chosen moment.

g_c2_recovery.py pipes this into the container under test and runs it there
as root (`docker exec -i … python3 -I - <mode>`), because the moments it
waits for last milliseconds:

    apply --change ID --phase switched   apply ID, kill andromedad once the
                                         new generation is current and not
                                         yet verified
    apply --change ID --phase aligning   the same while the LISA domain is
                                         half written: some of the change's
                                         files are there and some are not
    loop --kills N                       kill it N times, each time once the
                                         start has counted itself (step 8)
    kill                                 kill it once

Always `kill -9` of the real process. To know when to strike it reads two
kernel files, `apply.journal` and `boot.json`; nothing here judges, and the
gate's verdict never rests on them (T17 §4.4 has the exception).

Prints one JSON line: `struck` and the evidence, or `struck: false` and why
the moment was missed (a miss is never a pass: the driver retries, then
fails).
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

STATE = Path("/var/lib/andromeda")
APPLY = ("/usr/bin/andromeda", "--yes", "--json", "change", "apply")
POLL = 0.0005


class Missed(Exception):
    """The moment did not come, or had passed."""


def daemon():
    """andromedad's pid, or None."""
    found = subprocess.run(["pgrep", "-o", "-x", "andromedad"], capture_output=True, text=True)
    return int(found.stdout) if found.returncode == 0 else None


def read(path):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):  # not there, or not whole yet
        return None


def journal(change):
    return read(STATE / "kernel/changes" / change / "apply.journal")


def written(entry):
    """How many of the journal's LISA paths exist."""
    return sum((STATE / "lisa" / path).exists() for path in entry["paths"])


def frozen(pid, seconds=5):
    """SIGSTOP `pid` and wait until every thread of it has stopped."""
    os.kill(pid, signal.SIGSTOP)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            states = {t.read_text().rpartition(")")[2].split()[0] for t in Path(f"/proc/{pid}/task").glob("*/stat")}
        except OSError:  # a thread ended between the listing and the read
            continue
        if states == {"T"}:
            return
        time.sleep(POLL)
    os.kill(pid, signal.SIGCONT)
    raise Missed(f"andromedad did not stop within {seconds} s")


def strike(pid, change, phase, applying):
    """Wait for `phase` of `change`'s apply and kill `pid` in it."""
    while True:
        entry = journal(change)
        now = entry and entry["phase"]
        if now == phase == "switched":
            os.kill(pid, signal.SIGKILL)
            return {"phase": now, "from": entry["from"], "to": entry["to"]}
        if now == phase == "aligning" and written(entry):
            frozen(pid)
            entry = journal(change)
            done, total = (written(entry), len(entry["paths"])) if entry else (0, 0)
            if entry and entry["phase"] == phase and 0 < done < total:
                os.kill(pid, signal.SIGKILL)
                return {"phase": phase, "from": entry["from"], "to": entry["to"], "written": done, "paths": total}
            os.kill(pid, signal.SIGCONT)
            raise Missed(f"stopped with {done} of {total} files written, in phase {entry and entry['phase']}")
        if now == "switched":
            raise Missed("the generation had switched already")
        if not applying():
            raise Missed(f"the apply ended before {phase}")
        time.sleep(POLL)


def apply(change, phase):
    pid = daemon()
    if pid is None:
        raise Missed("andromedad is not running")
    cli = subprocess.Popen([*APPLY, change], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        return dict(strike(pid, change, phase, lambda: cli.poll() is None), pids=[pid])
    finally:
        cli.communicate(timeout=150)


def loop(kills, seconds=60):
    """The first kill at once, each later one once the new process has
    counted its start: a crash after step 8, before the start settled."""
    pid, struck = daemon(), []
    if pid is None:
        raise Missed("andromedad is not running")
    while True:
        os.kill(pid, signal.SIGKILL)
        struck.append(pid)
        if len(struck) == kills:
            return {"pids": struck}
        deadline = time.monotonic() + seconds
        while True:
            pid, count = daemon(), read(STATE / "kernel/boot.json")
            if pid not in (None, *struck) and count and count["attempts"] == len(struck):
                break
            if time.monotonic() > deadline:
                raise Missed(f"after kill {len(struck)} no start counted itself within {seconds} s")
            time.sleep(POLL)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    one = modes.add_parser("apply")
    one.add_argument("--change", required=True)
    one.add_argument("--phase", choices=("aligning", "switched"), required=True)
    modes.add_parser("loop").add_argument("--kills", type=int, required=True)
    modes.add_parser("kill")
    args = parser.parse_args(argv)
    try:
        if args.mode == "apply":
            made = apply(args.change, args.phase)
        else:
            made = loop(args.kills if args.mode == "loop" else 1)
        print(json.dumps(dict(made, struck=True)))
    except Missed as missed:
        print(json.dumps({"struck": False, "why": str(missed)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
