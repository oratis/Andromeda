#!/usr/bin/env python3
"""Measure the cli image as it ships, idle: andromeda-init starts the
privileged helper, andromedad (the v2 kernel, on the image's own deployment
file) and LISA, in one container on fresh volumes. Each group's PSS, the
working set and the CPU are held to [idle.cli] in budgets.toml (02 §10:
the kernel within 50 MiB, T04)."""
import argparse
import datetime
from host_sample import idle_window, output, read_sample, verified_cgroup
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import tomllib
import uuid

HERE = Path(__file__).resolve().parent
# T12 §4.6's run parameters, as tests/images/test-container-boot.sh starts it.
HOME = "/var/lib/andromeda"
STOP_SECONDS = 45
READY_SECONDS = 60
# How long LISA may take to answer its readiness probe once the kernel
# serves (step 13 starts it; T11 §4.2.2's `GET /healthz`, F22).
LISA_READY_SECONDS = 120
LISA_HEALTH = "http://127.0.0.1:5757/healthz"
# LISA's command line names its cli.js (launch.rs `argv`).
LISA_CLI = "@oratis/lisa/dist/cli.js"
# The deployment file andromeda-init hands andromedad (images/linux/config).
CONFIG = "/etc/andromeda/andromedad.toml"
# The groups an idle container must have (footprint.rs maps accounts to
# them): init and the helper as root, andromedad as andromeda, LISA as lisa.
RUNNING = ("base", "kernel", "harness")


def wait_ready(cid, start):
    """Until `andromeda --quiet whoami` answers over the control socket,
    which only the v2 kernel serves."""
    while subprocess.run(["docker", "exec", cid, "andromeda", "--quiet", "whoami"],
                         capture_output=True, timeout=10).returncode != 0:
        if json.loads(output("docker", "inspect", cid))[0]["State"]["Running"] is not True:
            raise RuntimeError("the container stopped before andromeda whoami answered")
        if time.monotonic() - start > READY_SECONDS:
            raise RuntimeError(f"andromeda --quiet whoami did not answer within {READY_SECONDS}s")
        time.sleep(0.5)


def kernel_argv(cid):
    """andromedad's command line: one process, as the kernel account, on
    the deployment file (not the v0.1 task API's flags)."""
    rows = [line.split(None, 1) for line in output("docker", "exec", cid, "ps", "-eo", "uid=,args=").splitlines()]
    daemons = [row for row in rows if len(row) == 2 and row[1].split()[0] == "/usr/bin/andromedad"]
    if len(daemons) != 1:
        raise RuntimeError(f"expected one andromedad, found {len(daemons)}")
    uid, argv = daemons[0]
    if output("docker", "exec", cid, "id", "-u", "andromeda") != uid:
        raise RuntimeError(f"andromedad runs as uid {uid}, not the kernel account")
    if f"--config {CONFIG}" not in argv:
        raise RuntimeError(f"andromedad does not run on {CONFIG}: {argv}")
    return argv


def watched(ps_text, kernel_uid, lisa_uid):
    """{"andromedad": pid, "lisa": pid} from `ps -eo pid=,uid=,args=`: exactly one
    andromedad as the kernel account and one `lisa serve` as the harness account."""
    found = {"andromedad": [], "lisa": []}
    for line in ps_text.splitlines():
        fields = line.split(None, 2)
        if len(fields) != 3:
            continue
        pid, uid, args = fields
        argv = args.split()
        if argv[0] == "/usr/bin/andromedad" and uid == kernel_uid:
            found["andromedad"].append(pid)
        elif uid == lisa_uid and any(a.endswith(LISA_CLI) for a in argv) and "serve" in argv:
            found["lisa"].append(pid)
    for name, pids in found.items():
        if len(pids) != 1:
            raise RuntimeError(f"expected one {name} process, found {len(pids)}")
    return {name: pids[0] for name, pids in found.items()}


def token_from_environ(data):
    """LISA_WEB_TOKEN from a /proc/<pid>/environ, or None."""
    for entry in data.split(b"\0"):
        if entry.startswith(b"LISA_WEB_TOKEN="):
            return entry.split(b"=", 1)[1].decode()
    return None


def leaked(report, secrets):
    """The secrets (non-empty) that appear anywhere in the report as written."""
    text = json.dumps(report)
    return [secret for secret in secrets if secret and secret in text]


def wait_lisa(cid, start):
    """Until LISA's readiness probe answers 200 {"ok":true} inside the container:
    the window measures LISA serving, not starting."""
    while True:
        probe = subprocess.run(["docker", "exec", cid, "curl", "-fsS", "--max-time", "2", LISA_HEALTH],
                               capture_output=True, text=True, timeout=10)
        if probe.returncode == 0:
            try:
                if json.loads(probe.stdout).get("ok") is True:
                    return
            except ValueError:
                pass
        if json.loads(output("docker", "inspect", cid))[0]["State"]["Running"] is not True:
            raise RuntimeError("the container stopped before LISA was ready")
        if time.monotonic() - start > LISA_READY_SECONDS:
            raise RuntimeError(f"LISA did not answer {LISA_HEALTH} within {LISA_READY_SECONDS}s")
        time.sleep(1)


def watch_warnings(observed, idle):
    """What is over [idle.cli.watch] (1.5x the calibrated readings): reported,
    and printed as GitHub warnings on stderr, never failing the run."""
    watch = idle.get("watch")
    if not watch:
        return []
    over = exceeded_budgets(observed, watch)
    for item in over:
        print(f"::warning title=footprint watch::{item} is above [idle.cli.watch] "
              "(1.5x the calibrated reading; the 02 §10 targets still hold)", file=sys.stderr)
    return over


def exceeded_budgets(observed, idle):
    exceeded = [key for key in ("working_set_bytes", "cpu_percent_of_one_core") if observed[key] > idle[key]]
    exceeded += [group["name"] + " PSS" for group in idle["groups"]
                 if observed["group_pss_bytes"].get(group["name"], 0) > group["pss_bytes"]]
    return exceeded


def measure(args, report, secrets):
    budgets = tomllib.loads((HERE / "budgets.toml").read_text())
    limits, idle = budgets["limits"], budgets["idle"]["cli"]
    mem = limits["memory_bytes"]
    info = json.loads(output("docker", "image", "inspect", args.image))[0]
    arch = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    if info["Architecture"] != arch:
        raise ValueError("host and image architecture must match")
    labels = info["Config"].get("Labels") or {}
    report.update(arch=arch, kernel=platform.release(), limits=limits, image=args.image, image_id=info["Id"],
                  build_id=labels.get("io.andromeda.build-id"), profile_label=labels.get("io.andromeda.profile"))
    if labels.get("io.andromeda.profile") != "cli":
        raise ValueError(f"{args.image} is not the cli image")
    name = "footprint-cli-" + uuid.uuid4().hex
    volumes = [name + "-state", name + "-ws"]
    try:
        for volume in volumes:
            output("docker", "volume", "create", volume)
        start = time.monotonic()
        # --no-healthcheck: the image's HEALTHCHECK runs `andromeda whoami`
        # in the container, which the measured cgroup would count.
        cid = output("docker", "run", "-d", "--name", name, "--network", "none", "--no-healthcheck",
                     "--cpus", str(limits["cpus"]), "--memory", str(mem),
                     "--memory-swap", str(mem + limits["swap_bytes"]), "--stop-timeout", str(STOP_SECONDS),
                     "--tmpfs", "/run:rw,nosuid,nodev,mode=0755,size=16m",
                     "-v", f"{volumes[0]}:{HOME}", "-v", f"{volumes[1]}:/workspace", args.image)
        wait_ready(cid, start)
        report["ready_seconds"] = round(time.monotonic() - start, 3)
        report["andromedad"] = kernel_argv(cid)
        wait_lisa(cid, start)
        report["lisa_ready_seconds"] = round(time.monotonic() - start, 3)
        uids = (output("docker", "exec", cid, "id", "-u", "andromeda"), output("docker", "exec", cid, "id", "-u", "lisa"))

        def processes():
            return watched(output("docker", "exec", cid, "ps", "-eo", "pid=,uid=,args="), *uids)

        before = processes()
        environ = subprocess.run(["docker", "exec", cid, "cat", f"/proc/{before['lisa']}/environ"],
                                 capture_output=True, timeout=10).stdout
        secrets.append(token_from_environ(environ))
        pid = output("docker", "inspect", "-f", "{{.State.Pid}}", cid)
        proc = Path("/proc") / pid
        cg = verified_cgroup(proc, cid, limits)

        def sample():
            reading = read_sample(args.sampler, cg, proc / "root/etc/passwd")
            missing = [group for group in RUNNING if reading["group_pss_bytes"].get(group, 0) == 0]
            if missing:
                raise RuntimeError("missing from the measured cgroup: " + ", ".join(missing))
            return reading

        report["idle"] = idle_window(sample, idle)
        # A crash-looping andromedad or LISA (restarted by andromeda-init or
        # the supervisor, which RestartCount cannot see) fails the run.
        after = processes()
        if after != before:
            raise RuntimeError(f"andromedad or LISA restarted during the window: {before} then {after}")
        # Steady state under load (sessions with full recent-call windows)
        # follows once T03-17 defines it.
        report["load"] = "idle"
        state = json.loads(output("docker", "inspect", cid))[0]
        if not state["State"]["Running"] or state["State"]["OOMKilled"] or state["RestartCount"]:
            raise RuntimeError("the container stopped, restarted or incurred an OOM kill")
        report["exceeded_targets"] = exceeded_budgets(report["idle"], idle)
        # [idle.cli.watch]: warnings only, never a failure (coordinator 2026-12-13).
        report["watch_exceeded"] = watch_warnings(report["idle"], idle)
        if report["exceeded_targets"] and budgets["calibrated"]:
            raise RuntimeError("idle budgets exceeded: " + ", ".join(report["exceeded_targets"]))
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
        # LISA's web token even when LISA never got ready (#422 review): the
        # kernel keeps it in kernel/secrets/, and the leak check needs it
        # before the diagnostics below go into the report.
        kept = subprocess.run(["docker", "exec", name, "cat", f"{HOME}/kernel/secrets/lisa_web_token"],
                              capture_output=True, timeout=30)
        if kept.returncode == 0 and kept.stdout.strip():
            secrets.append(kept.stdout.decode(errors="replace").strip())
        # What the container said, for the report (the run fails anyway).
        logs = subprocess.run(["docker", "logs", "--tail", "60", name], capture_output=True,
                              text=True, timeout=30)
        report["container_log_tail"] = (logs.stdout + logs.stderr)[-6000:]
        # Which processes ran, and what the supervisor says of its services
        # (a group missing from the cgroup is a process that never started).
        for key, argv in (("container_ps", ["ps", "-eo", "pid=,ppid=,uid=,args="]),
                          ("doctor", ["andromeda", "doctor"]),
                          ("service_logs", ["sh", "-c", f"ls -laR {HOME}/logs; tail -n 30 {HOME}/logs/*.log "
                                            f"{HOME}/logs/*/*.log 2>/dev/null"])):
            seen = subprocess.run(["docker", "exec", name, *argv], capture_output=True,
                                  text=True, timeout=30)
            report[key] = (seen.stdout + seen.stderr)[-4000:]
        raise
    finally:
        subprocess.run(["docker", "rm", "-fv", name], capture_output=True, timeout=60)
        subprocess.run(["docker", "volume", "rm", "-f", *volumes], capture_output=True, timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="the cli image (images/linux/build.sh --target cli)")
    parser.add_argument("--sampler", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    report = {"schema": 2, "profile": "cli", "commit": args.commit,
              "date": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    secrets = []
    try:
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("run on the native Linux Docker host as root")
        measure(args, report, secrets)
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    # The report is uploaded: LISA's web token must not be in it (the
    # failure diagnostics carry logs and the doctor's output).
    if leaked(report, secrets):
        report = {key: report[key] for key in ("schema", "profile", "commit", "date") if key in report}
        report["error"] = "the report held LISA's web token; withheld"
    print(json.dumps(report, indent=2))
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
