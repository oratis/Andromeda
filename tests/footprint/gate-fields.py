#!/usr/bin/env python3
"""G-A1's verdict and report fields from measure-daemon.py's JSON report.

    gate-fields.py <report.json>

Prints `ok` or `fail` on the first line, then one key=value per line for
report.sh (values without line breaks): the readings in MiB, what exceeded
the targets, the watch layer's warnings, or the error.
"""
import json
import sys

MIB = 1024 * 1024


def fields(report):
    verdict, out = "ok", []
    if "error" in report:
        verdict = "fail"
        out.append(("error", report["error"]))
    idle = report.get("idle") or {}
    groups = idle.get("group_pss_bytes") or {}
    for name in ("kernel", "harness", "base"):
        if name in groups:
            out.append((f"{name}_pss_mib", f"{groups[name] / MIB:.1f}"))
    if "working_set_bytes" in idle:
        out.append(("working_set_mib", f"{idle['working_set_bytes'] / MIB:.1f}"))
    if "cpu_percent_of_one_core" in idle:
        out.append(("cpu_percent", f"{idle['cpu_percent_of_one_core']:.2f}"))
    exceeded = report.get("exceeded_targets") or []
    if exceeded:
        verdict = "fail"
        out.append(("exceeded", ",".join(exceeded)))
    if not idle and verdict == "ok":
        verdict = "fail"
        out.append(("error", "no idle reading"))
    watch = report.get("watch_exceeded") or []
    if watch:
        out.append(("watch", ",".join(watch)))
    return verdict, [(k, " ".join(str(v).split())) for k, v in out]


def main(argv):
    try:
        report = json.loads(open(argv[1]).read())
    except (OSError, ValueError, IndexError) as e:
        print("fail")
        print(f"error=the report cannot be read: {' '.join(str(e).split())}")
        return 0
    verdict, out = fields(report)
    print(verdict)
    for key, value in out:
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
