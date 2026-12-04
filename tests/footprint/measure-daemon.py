#!/usr/bin/env python3
"""Measure the retained v1 daemon in an otherwise idle M0 container."""
import argparse
import datetime
import hashlib
from host_sample import idle_window, output, read_sample, verified_cgroup
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
import uuid

HERE = Path(__file__).resolve().parent


def check_health(token_path):
    token = token_path.read_text().strip()
    request = urllib.request.Request("http://127.0.0.1:7777/healthz",
                                     headers={"Authorization": "Bearer " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=1) as response:
        if json.load(response)["api_version"] != "v1":
            raise RuntimeError("unexpected daemon API version")


def measure(args, report):
    budgets = tomllib.loads((HERE / "budgets.toml").read_text())
    limits, idle = budgets["limits"], budgets["idle"]["cli"]
    mem = limits["memory_bytes"]
    binary = args.binary.resolve(strict=True)
    arch = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    if output("docker", "image", "inspect", "-f", "{{.Architecture}}", args.image) != arch:
        raise ValueError("host and image architecture must match")
    report.update(arch=arch, kernel=platform.release(), limits=limits,
                  binary_bytes=binary.stat().st_size, binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    name = "m0-control-" + uuid.uuid4().hex
    try:
        start = time.monotonic()
        daemon_args = ["/andromedad", "--auth-token-file", "/state/token", "--state-dir", "/state/store"]
        run = ["docker", "run", "-d", "--name", name, "--network", "none",
               "--cpus", str(limits["cpus"]), "--memory", str(mem), "--memory-swap",
               str(mem + limits["swap_bytes"]), "--tmpfs", "/state:uid=950,gid=950,mode=0700",
               "--mount", f"type=bind,src={binary},dst=/andromedad,readonly", "--no-healthcheck"]
        if args.with_lisa:
            cid = output(*run, "-e", "LISA_BASE_URL=http://127.0.0.1:7780/v1",
                         "-e", "LISA_API_KEY=mock-footprint", "-e", "LISA_MODEL=m0-echo",
                         "-e", "LISA_MODEL_SMALL=m0-echo", args.image)
            output("docker", "exec", "-d", "--user", "950:950", cid, *daemon_args)
        else:
            cid = output(*run, "--read-only", "--user", "950:950", "--entrypoint",
                         daemon_args[0], args.image, *daemon_args[1:])
        pid = output("docker", "inspect", "-f", "{{.State.Pid}}", cid)
        proc = Path("/proc") / pid
        if args.with_lisa:
            from measure import wait_ready
            wait_ready(["nsenter", "-t", pid, "-n", "--", "curl", "--noproxy", "*", "--max-time", "2", "-fsS"])
        for _ in range(30):
            health = subprocess.run(["nsenter", "-t", pid, "-n", "--", sys.executable,
                                     __file__, "--probe", proc / "root/state/token"],
                                    capture_output=True, timeout=3)
            if health.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("authenticated health probe failed")
        report["ready_seconds"] = round(time.monotonic() - start, 3)
        cg = verified_cgroup(proc, cid, limits)
        with tempfile.NamedTemporaryFile(mode="w") as accounts:
            accounts.write("andromeda:x:950:950::/:/usr/sbin/nologin\nlisa:x:951:951::/:/usr/sbin/nologin\n")
            accounts.flush()
            def sample():
                reading = read_sample(args.sampler, cg, accounts.name)
                groups = reading["group_pss_bytes"]
                if groups["kernel"] == 0 or (args.with_lisa and groups["harness"] == 0):
                    raise RuntimeError("an expected service is missing from the measured cgroup")
                return reading
            report["idle"] = idle_window(sample, idle)
        if args.with_lisa:
            limit = mem // 4
            report["quarter_memory_limit_bytes"] = limit
            if report["idle"]["working_set_bytes"] > limit:
                raise RuntimeError("combined M0 working set exceeded one quarter of the memory limit")
        state = json.loads(output("docker", "inspect", cid))[0]
        if not state["State"]["Running"] or state["State"]["OOMKilled"] or state["RestartCount"]:
            raise RuntimeError("daemon stopped, restarted or incurred an OOM kill")
    finally:
        subprocess.run(["docker", "rm", "-fv", name], capture_output=True, timeout=15)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        check_health(Path(sys.argv[2]))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-lisa", action="store_true", help="run LISA and andromedad in one cgroup")
    parser.add_argument("--image", required=True)
    parser.add_argument("--sampler", required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    report = {"schema": 1, "profile": "andromedad-and-lisa" if args.with_lisa else "andromedad-only", "commit": args.commit,
              "target": args.target, "date": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("run on the native Linux Docker host as root")
        measure(args, report)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    print(json.dumps(report, indent=2))
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
