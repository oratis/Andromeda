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


def exceeded_budgets(observed, idle):
    exceeded = [key for key in ("working_set_bytes", "cpu_percent_of_one_core") if observed[key] > idle[key]]
    exceeded += [group["name"] + " PSS" for group in idle["groups"]
                 if observed["group_pss_bytes"].get(group["name"], 0) > group["pss_bytes"]]
    return exceeded


def measure(args, report):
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
        cid = output("docker", "run", "-d", "--name", name, "--network", "none",
                     "--cpus", str(limits["cpus"]), "--memory", str(mem),
                     "--memory-swap", str(mem + limits["swap_bytes"]), "--stop-timeout", str(STOP_SECONDS),
                     "--tmpfs", "/run:rw,nosuid,nodev,mode=0755,size=16m",
                     "-v", f"{volumes[0]}:{HOME}", "-v", f"{volumes[1]}:/workspace", args.image)
        wait_ready(cid, start)
        report["ready_seconds"] = round(time.monotonic() - start, 3)
        report["andromedad"] = kernel_argv(cid)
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
        # Steady state under load (sessions with full recent-call windows)
        # follows once T03-17 defines it.
        report["load"] = "idle"
        state = json.loads(output("docker", "inspect", cid))[0]
        if not state["State"]["Running"] or state["State"]["OOMKilled"] or state["RestartCount"]:
            raise RuntimeError("the container stopped, restarted or incurred an OOM kill")
        report["exceeded_targets"] = exceeded_budgets(report["idle"], idle)
        if report["exceeded_targets"] and budgets["calibrated"]:
            raise RuntimeError("idle budgets exceeded: " + ", ".join(report["exceeded_targets"]))
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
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
    try:
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("run on the native Linux Docker host as root")
        measure(args, report)
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    print(json.dumps(report, indent=2))
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
