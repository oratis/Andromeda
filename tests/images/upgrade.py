#!/usr/bin/env python3
"""The checks of test-upgrade.sh, which starts and cleans up after this.

    upgrade.py --image <image> --released <image> --prefix <name>

On the released image: a provider key (made up, never sent), an applied change
(a schedule), and a file that a sandboxed command wrote in the workspace. Then
the same volumes under <image>, and after that under the released image again.
After each start:

- the generation is not older, and the change is in effect;
- the key is still stored;
- the file is there, and a sandboxed command appends to it as `agent`;
- the audit chain verifies and has grown: the old records are still in it;
- no doctor check fails that did not fail on the released image before.

Under <image>, LISA can be reached (`andromeda chat`), too.

Python 3.11+ standard library only.
"""

import argparse
import base64
import json
import re
import subprocess
import sys
import time

HOME = "/var/lib/andromeda"
SOCKET = "/run/andromeda/andromedad.sock"
READY_SECONDS = 90
# LISA, and what doctor says about services that are still starting.
SETTLE_SECONDS = 120
STOP_SECONDS = 45
KEY = "sk-test-ANDROMEDA-UPGRADE-0000000000000000"
SCHEDULE_PATH = "schedules/upgrade_check.toml"
SCHEDULE = 'schema = 1\nname = "upgrade_check"\nevery = "12h"\n[action]\nkind = "lisa_heartbeat"\n'
NOTE = "/workspace/upgrade.txt"

# Run by the image's Python: puts one file into the harness and applies the
# change, over the control socket (as item 11 of test-container-boot.sh does).
CHANGE = r'''
import http.client, json, socket, sys

path, target, content = sys.argv[1:4]


class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(120)
        self.sock.connect(path)


def call(method, url, body=None):
    conn = Unix("andromeda")
    data = None if body is None else json.dumps(body)
    conn.request(method, url, body=data, headers={"content-type": "application/json"} if data else {})
    response = conn.getresponse()
    status, raw = response.status, response.read().decode()
    if status not in (200, 201):
        sys.exit(f"{method} {url} answered {status}: {raw[:400]}")
    return json.loads(raw)


base = call("GET", "/v2/generations?limit=1")["current"]
change = call("POST", "/v2/changes", {
    "base_generation": base, "title": "test-upgrade", "rationale": "F07 3.7",
    "operations": [{"op": "put", "domain": "andromeda", "path": target, "mode": "0644", "content_b64": content}],
})["change"]
if change["state"] != "approved":
    sys.exit(f"the change is {change['state']}, not approved")
done = call("POST", f"/v2/changes/{change['id']}/apply", {"expected_digest": change["digest"]})["change"]
if done["state"] != "applied" or (done.get("result") or {}).get("verified") is False:
    sys.exit(f"the change is {done['state']}: {json.dumps(done.get('result'))}")
'''


class Failed(Exception):
    pass


def docker(*args, stdin=None, timeout=180):
    """(exit status, standard output, standard error) of one docker command."""
    try:
        done = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", f"docker {args[0]} was not over within {timeout} s"
    return done.returncode, done.stdout, done.stderr


class Box:
    """One container on the two volumes."""

    def __init__(self, prefix, role, image, run=docker, clock=time.monotonic, sleep=time.sleep):
        self.prefix, self.role, self.image = prefix, role, image
        self.name = f"{prefix}-{role}"
        self.run, self.clock, self.sleep = run, clock, sleep

    def must(self, what, *args, stdin=None):
        status, out, err = self.run(*args, stdin=stdin)
        if status != 0:
            raise Failed(f"{self.role}: {what} failed with status {status}: {(err or out).strip()[-600:]}")
        return out

    def inside(self, what, *command, stdin=None):
        return self.must(what, "exec", *(["-i"] if stdin is not None else []), self.name, *command, stdin=stdin)

    def json(self, what, *command, ok=(0,)):
        status, out, err = self.run("exec", self.name, "andromeda", "--json", *command)
        try:
            if status in ok:
                return json.loads(out)
        except ValueError:
            pass
        raise Failed(f"{self.role}: {what} failed with status {status}: {(err or out).strip()[-600:]}")

    def until(self, seconds, attempt):
        """`attempt` returns what is still wrong, or None. The last answer
        after `seconds` is the failure."""
        end = self.clock() + seconds
        while (problem := attempt()) is not None:
            if self.clock() >= end:
                raise Failed(f"{self.role}: {problem} (after {seconds} s)")
            self.sleep(1)

    def start(self):
        self.must("docker run", "run", "--detach", "--name", self.name, "--cpus", "2", "--memory", "6g",
                  "--memory-swap", "6g", "--stop-timeout", str(STOP_SECONDS),
                  "--tmpfs", "/run:rw,nosuid,nodev,mode=0755,size=16m",
                  "-v", f"{self.prefix}-state:{HOME}", "-v", f"{self.prefix}-ws:/workspace", self.image)

        def ready():
            if self.run("exec", self.name, "andromeda", "--quiet", "whoami")[0] == 0:
                return None
            if self.run("inspect", "--format", "{{.State.Running}}", self.name)[1].strip() != "true":
                raise Failed(f"{self.role}: the container stopped before andromedad answered")
            return "andromedad does not answer"
        self.until(READY_SECONDS, ready)

    def stop(self):
        self.must("docker stop", "stop", self.name)
        code = self.must("docker inspect", "inspect", "--format", "{{.State.ExitCode}}", self.name).strip()
        if code != "0":
            raise Failed(f"{self.role}: exit status {code} on docker stop")

    def generation(self):
        return int(self.inside("reading the current generation", "cat", f"{HOME}/generations/current"))

    def audit_records(self):
        report = self.json("audit verify", "audit", "verify")
        if report.get("ok") is not True:
            raise Failed(f"{self.role}: the audit chain does not verify: {json.dumps(report)[:600]}")
        return report["records"]

    def failing(self):
        """doctor's failed checks (it exits 0 or 8 when it has a report)."""
        report = self.json("doctor", "doctor", ok=(0, 8))
        return {check["name"] for check in report["checks"] if check["status"] == "fail"}

    def always_failing(self):
        """The checks that fail each time over ten seconds: one that fails
        only while a service starts would excuse a real failure later."""
        failing = self.failing()
        for _ in range(5):
            self.sleep(2)
            failing &= self.failing()
        return failing

    def sandboxed(self, script):
        return self.inside("a sandboxed command", "andromeda", "exec", "--cwd", "/workspace", "--", "sh", "-c", script)


def prepare(box):
    """What the user has before the upgrade; returned as what must stay."""
    box.inside("keys add", "andromeda", "keys", "add", "openai", "--stdin", "--no-probe", stdin=KEY)
    box.inside("the change", "/usr/bin/python3", "-c", CHANGE, SOCKET, SCHEDULE_PATH,
               base64.b64encode(SCHEDULE.encode()).decode())
    box.sandboxed(f"id -un > {NOTE}")
    kept = {"note": ["agent"], "generation": box.generation(), "failing": box.always_failing()}
    kept["records"] = box.audit_records()
    check_state(box, kept)
    return kept


def check_state(box, kept):
    generation = box.generation()
    if generation < kept["generation"]:
        raise Failed(f"{box.role}: generation {generation} is current, older than {kept['generation']}")
    if box.inside("reading the schedule", "cat", f"{HOME}/harness/{SCHEDULE_PATH}") != SCHEDULE:
        raise Failed(f"{box.role}: the applied change is not in effect")
    names = [secret.get("name") for secret in box.json("keys list", "keys", "list")["secrets"]]
    if names != ["openai_api_key"]:
        raise Failed(f"{box.role}: the stored keys are {names}, not the one that was entered")
    note = box.inside("reading the workspace file", "cat", NOTE).split()
    if note != kept["note"]:
        raise Failed(f"{box.role}: {NOTE} says {note}, not {kept['note']}")


def carried(box, kept):
    """The checks after a start on volumes that another image has used."""
    check_state(box, kept)
    box.sandboxed(f"id -un >> {NOTE}")
    kept["note"] = kept["note"] + ["agent"]
    check_state(box, kept)
    records = box.audit_records()
    if records <= kept["records"]:
        raise Failed(f"{box.role}: {records} audit records, not more than the {kept['records']} before")

    def settled():
        new = sorted(box.failing() - kept["failing"])
        return f"doctor fails {', '.join(new)}, which did not fail before" if new else None
    box.until(SETTLE_SECONDS, settled)
    kept["generation"], kept["records"] = box.generation(), records


def reachable(box):
    def ready():
        status, out, err = box.run("exec", box.name, "andromeda", "chat")
        return None if status == 0 else f"`andromeda chat` exits {status}: {(err or out).strip()[-300:]}"
    box.until(SETTLE_SECONDS, ready)


def version(box):
    said = box.inside("andromeda --version", "andromeda", "--version")
    match = re.search(r"\d+\.\d+\.\d+\S*", said)
    if not match:
        raise Failed(f"{box.role}: `andromeda --version` says {said!r}")
    return match[0]


def test(image, released, prefix, **deps):
    old, new, back = (Box(prefix, role, ref, **deps) for role, ref in
                      (("released", released), ("upgraded", image), ("back", released)))
    current = old
    try:
        old.start()
        kept = prepare(old)
        from_version = version(old)
        old.stop()
        current = new
        new.start()
        carried(new, kept)
        reachable(new)
        to_version, upgraded = version(new), kept["generation"]
        new.stop()
        current = back
        back.start()
        carried(back, kept)
        back.stop()
    except Failed as failure:
        logs = current.run("logs", "--tail", "60", current.name)
        print(f"test-upgrade: {failure}\n\n  docker logs --tail 60 {current.name}:\n" +
              "".join(f"    {line}\n" for line in (logs[1] + logs[2]).splitlines()), file=sys.stderr)
        return 1
    print(f"ANDROMEDA_TEST_UPGRADE_OK from={from_version} to={to_version} generation={upgraded} "
          f"back={kept['generation']} audit_records={kept['records']}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("image", "released", "prefix"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args(argv)
    return test(args.image, args.released, args.prefix)


if __name__ == "__main__":
    sys.exit(main())
