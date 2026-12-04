"""Shared host-side measurement of a constrained Linux container."""
import json
from pathlib import Path
import subprocess
import time


def output(*command, timeout=30):
    return subprocess.check_output(command, text=True, timeout=timeout).strip()


def verified_cgroup(proc_path, cid, limits):
    rel = (proc_path / "cgroup").read_text().strip().removeprefix("0::")
    if not rel.startswith("/") or cid not in Path(rel).name:
        raise RuntimeError(f"cannot match container to host cgroup {rel}")
    cg = Path("/sys/fs/cgroup") / rel.lstrip("/")
    cpu, period = (cg / "cpu.max").read_text().split()
    if (int(cpu) != limits["cpus"] * int(period)
            or int((cg / "memory.max").read_text()) != limits["memory_bytes"]
            or int((cg / "memory.swap.max").read_text()) != limits["swap_bytes"]):
        raise RuntimeError("kernel did not apply requested resource limits")

    return cg


def read_sample(sampler, cg, passwd):
    return json.loads(output(sampler, "footprint-sample", cg, passwd))


def idle_window(sample, idle):
    time.sleep(idle["settle_seconds"])
    start = time.monotonic()
    readings = [sample()]
    while time.monotonic() - start < idle["window_seconds"]:
        remaining = idle["window_seconds"] - (time.monotonic() - start)
        time.sleep(max(0, min(idle["interval_seconds"], remaining)))
        readings.append(sample())
    elapsed = time.monotonic() - start
    return {
        "samples": len(readings), "window_seconds": round(elapsed, 3),
        "cpu_percent_of_one_core": 100 * (readings[-1]["usage_usec"] - readings[0]["usage_usec"])
        / (elapsed * 1e6),
        "working_set_bytes": max(r["working_set_bytes"] for r in readings),
        "group_pss_bytes": {
            group: max(r["group_pss_bytes"].get(group, 0) for r in readings)
            for group in readings[0]["group_pss_bytes"]
        },
    }
