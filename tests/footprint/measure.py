"""Measure an unmodified LISA process on the native Linux Docker host."""
import argparse
from image_size import sizes
import datetime
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import time
import tomllib
import uuid

HERE = Path(__file__).resolve().parent


def output(*command, timeout=30):
    return subprocess.check_output(command, text=True, timeout=timeout).strip()


def wait_ready(command):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        probe = subprocess.run([*command, "http://127.0.0.1:5757/healthz"],
                               capture_output=True, timeout=3)
        if probe.returncode == 0 and json.loads(probe.stdout).get("ok") is True:
            return
        time.sleep(0.1)
    raise RuntimeError("LISA readiness timed out")


def measure(image, sampler, budgets, report):
    limits = budgets["limits"]
    idle = budgets["idle"]["cli"]
    info = json.loads(output("docker", "image", "inspect", image))[0]
    arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
    if arch != info["Architecture"]:
        raise RuntimeError(f"native {arch} host required for {info['Architecture']} image")
    report.update(arch=arch, kernel=platform.release(), image=image, image_id=info["Id"],
                  docker_image_size_bytes=info["Size"], limits=limits)
    report["layers"] = sizes(image)
    name = f"andromeda-m0-{uuid.uuid4().hex}"
    mem = limits["memory_bytes"]
    mock = None
    try:
        start = time.monotonic()
        cid = output("docker", "run", "-d", "--name", name, "--network", "none",
                     "--cpus", str(limits["cpus"]), "--memory", str(mem),
                     "--memory-swap", str(mem + limits["swap_bytes"]), "--no-healthcheck",
                     "-e", "LISA_BASE_URL=http://127.0.0.1:7780/v1",
                     "-e", "LISA_API_KEY=mock-footprint", "-e", "LISA_MODEL=m0-echo",
                     "-e", "LISA_MODEL_SMALL=m0-echo", image)
        state = json.loads(output("docker", "inspect", cid))[0]["State"]
        pid = str(state["Pid"])
        ns = ["nsenter", "-t", pid, "-n", "--"]
        curl = [*ns, "curl", "--noproxy", "*", "--max-time", "2", "-fsS"]
        wait_ready(curl)
        report["ready_seconds"] = round(time.monotonic() - start, 3)
        proc_path = Path("/proc") / pid
        rel = (proc_path / "cgroup").read_text().strip().removeprefix("0::")
        if not rel.startswith("/") or cid not in Path(rel).name:
            raise RuntimeError(f"cannot match container to host cgroup {rel}")
        cg = Path("/sys/fs/cgroup") / rel.lstrip("/")
        cpu, period = (cg / "cpu.max").read_text().split()
        if (int(cpu) != limits["cpus"] * int(period)
                or int((cg / "memory.max").read_text()) != mem
                or int((cg / "memory.swap.max").read_text()) != limits["swap_bytes"]):
            raise RuntimeError("kernel did not apply requested resource limits")

        def sample():
            return json.loads(output(sampler, "footprint-sample", cg, proc_path / "root/etc/passwd"))

        time.sleep(idle["settle_seconds"])
        start = time.monotonic()
        readings = [sample()]
        while time.monotonic() - start < idle["window_seconds"]:
            remaining = idle["window_seconds"] - (time.monotonic() - start)
            time.sleep(max(0, min(idle["interval_seconds"], remaining)))
            readings.append(sample())
        elapsed = time.monotonic() - start
        report["idle"] = {
            "samples": len(readings), "window_seconds": round(elapsed, 3),
            "cpu_percent_of_one_core": 100 * (readings[-1]["usage_usec"] - readings[0]["usage_usec"])
            / (elapsed * 1e6),
            "working_set_bytes": max(r["working_set_bytes"] for r in readings),
            "group_pss_bytes": {
                group: max(r["group_pss_bytes"].get(group, 0) for r in readings)
                for group in readings[0]["group_pss_bytes"]
            },
        }

        # The fixture and curl share only LISA's network namespace. Their CPU
        # and memory stay outside the container cgroup throughout the run.
        mock = subprocess.Popen([*ns, sys.executable, HERE / "mock-chat.py"])
        for _ in range(30):
            if mock.poll() is not None:
                raise RuntimeError("mock endpoint exited")
            if subprocess.run([*curl, "http://127.0.0.1:7780/health"],
                              capture_output=True).returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("mock endpoint readiness timed out")
        chat_bytes = []
        stop = threading.Event()

        def observe_chat():
            while not stop.wait(0.005):
                chat_bytes.append(int((cg / "memory.current").read_text()))

        chat_bytes.append(int((cg / "memory.current").read_text()))
        observer = threading.Thread(target=observe_chat)
        observer.start()
        try:
            response = output(*ns, "curl", "--noproxy", "*", "--max-time", "30", "-fsS",
                              "-H", "Content-Type: application/json", "-d",
                              '{"message":"Reply with one short sentence."}', "http://127.0.0.1:5757/chat",
                              timeout=35)
        finally:
            stop.set()
            observer.join()
        chat_bytes.append(int((cg / "memory.current").read_text()))
        report["chat"] = {"samples": len(chat_bytes), "observed_peak_bytes": max(chat_bytes)}
        if "Andromeda measurement reply." not in response:
            raise RuntimeError(f"mock conversation failed: {response[-500:]}")
        last = sample()
        state = json.loads(output("docker", "inspect", cid))[0]
        report["through_chat"] = {"peak_bytes": last["peak_bytes"], "oom_kills": last["oom_kill"],
                                  "restarts": state["RestartCount"]}
        if state["State"]["OOMKilled"] or not state["State"]["Running"] or state["RestartCount"] or last["oom_kill"]:
            raise RuntimeError("container stopped, restarted or incurred an OOM kill")
        observed = report["idle"]
        exceeded = [key for key in ("working_set_bytes", "cpu_percent_of_one_core")
                    if observed[key] > idle[key]]
        for group in idle["groups"]:
            if observed["group_pss_bytes"].get(group["name"], 0) > group["pss_bytes"]:
                exceeded.append(group["name"] + " PSS")
        if report["layers"]["compressed_bytes"] > budgets["image"]["cli"]["compressed_bytes"]:
            exceeded.append("compressed image bytes")
        if report["ready_seconds"] > budgets["startup"]["container_cli_seconds"]:
            exceeded.append("startup time")
        if budgets["calibrated"]:
            baseline = budgets["measure_lisa"]
            current = {
                "harness_pss_bytes": observed["group_pss_bytes"]["harness"],
                "working_set_bytes": observed["working_set_bytes"],
                "cpu_percent_of_one_core": observed["cpu_percent_of_one_core"],
                "ready_seconds": report["ready_seconds"],
                "compressed_bytes": report["layers"]["compressed_bytes"],
            }
            exceeded.extend("measure-lisa " + key for key, value in current.items()
                            if value > baseline[key])
        report["exceeded_targets"] = exceeded
        if exceeded and budgets["calibrated"]:
            raise RuntimeError("calibrated budgets exceeded: " + ", ".join(exceeded))
    finally:
        if mock is not None:
            mock.terminate()
            mock.wait(timeout=5)
        subprocess.run(["docker", "rm", "-fv", name], capture_output=True, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--sampler", default="andromeda-testtools")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = {"schema": 1, "profile": "measure-lisa",
              "date": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        if sys.platform != "linux" or os.geteuid() != 0:
            raise RuntimeError("run as root on the Linux host of the local Docker engine")
        budget = tomllib.loads((HERE / "budgets.toml").read_text())
        report["calibrated"] = budget["calibrated"]
        measure(args.image, args.sampler, budget, report)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    result = json.dumps(report, indent=2) + "\n"
    if args.report == Path("-"):
        sys.stdout.write(result)
    else:
        args.report.write_text(result)
    print("ANDROMEDA_FOOTPRINT_" + ("FAILED" if "error" in report else "OK"), args.report, file=sys.stderr)
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
