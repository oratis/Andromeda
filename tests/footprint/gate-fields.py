#!/usr/bin/env python3
"""G-A1's verdict and report fields from measure-daemon.py's JSON report.

    gate-fields.py <report.json>            verdict and report.sh fields
    gate-fields.py --table <report.json>    the T17 §4.5 failure output
    gate-fields.py --summary <report.json>  a job-summary section

The first form prints `ok` or `fail` on the first line, then one key=value
per line for report.sh (values without line breaks): the readings in MiB,
what exceeded the targets, the watch layer's warnings, or the error.
"""
import json
import sys
from pathlib import Path

MIB = 1024 * 1024
BUDGETS = Path(__file__).resolve().parent / "budgets.toml"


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


def observed_rows(report, idle):
    """(group, metric, observed, budget) for every reading [idle.cli] bounds."""
    reading = report.get("idle") or {}
    rows = []
    for group in idle.get("groups", []):
        value = (reading.get("group_pss_bytes") or {}).get(group["name"])
        if value is not None:
            rows.append((group["name"], "pss_bytes(max)", value, group["pss_bytes"]))
    if "working_set_bytes" in reading:
        rows.append(("cgroup", "working_set", reading["working_set_bytes"], idle["working_set_bytes"]))
    if "cpu_percent_of_one_core" in reading:
        rows.append(("cgroup", "cpu_percent", reading["cpu_percent_of_one_core"],
                     idle["cpu_percent_of_one_core"]))
    return rows


def shown(metric, value):
    return f"{value:.2f}%" if metric == "cpu_percent" else f"{value / MIB:.1f} MiB"


def table(report, budgets):
    """T17 §4.5's failure output: the marker line, then what is over."""
    idle = budgets["idle"]["cli"]
    lines = [f"ANDROMEDA_FOOTPRINT_FAILED phase=idle profile=cli form=container "
             f"arch={report.get('arch', 'unknown')} calibrated={str(budgets.get('calibrated', False)).lower()}",
             f"  {'group':<10}{'metric':<19}{'observed':<13}{'budget':<13}over"]
    for group, metric, value, budget in observed_rows(report, idle):
        if value > budget:
            over = value - budget
            lines.append(f"  {group:<10}{metric:<19}{shown(metric, value):<13}{shown(metric, budget):<13}"
                         f"+{shown(metric, over)}")
    if "error" in report:
        lines.append(f"  error: {' '.join(str(report['error']).split())}")
    lines.append("  the budgets are 02 §10's targets; compare with the [[calibration]] records before raising one")
    return "\n".join(lines)


def summary(report):
    """A job-summary section: the readings, and the watch layer's warnings."""
    _, out = fields(report)
    readings = ", ".join(f"{k} {v}" for k, v in out if k not in ("watch", "error", "exceeded"))
    watch = report.get("watch_exceeded") or []
    return "\n".join([
        f"### Footprint ({report.get('arch', '?')})",
        f"Readings: {readings or 'none'}",
        "Above [idle.cli.watch] (a warning only; the 02 §10 targets gate): "
        + (", ".join(watch) if watch else "nothing"),
    ])


def main(argv):
    if len(argv) == 3 and argv[1] in ("--table", "--summary"):
        try:
            report = json.loads(open(argv[2]).read())
        except (OSError, ValueError) as e:
            print(f"the report cannot be read: {e}")
            return 0
        if argv[1] == "--table":
            import tomllib  # Python 3.11+; only the failure output needs it.
            print(table(report, tomllib.loads(BUDGETS.read_text())))
        else:
            print(summary(report))
        return 0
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
