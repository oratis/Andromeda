#!/usr/bin/env bash
# tests/footprint/run-footprint.sh
#
# With arguments: M0's measure-lisa footprint (measure.py), as
# m0-footprint.yml runs it.
#
# Without, under tests/acceptance/run.sh (ANDROMEDA_GATE, ANDROMEDA_IMAGE,
# ANDROMEDA_ARCH, ANDROMEDA_REPORT_JSON): the footprint gates on the image
# under test (T17 §4.5, T17-8):
#   G-A1                   idle: measure-daemon.py (the shipped cli image: the
#                          v2 kernel on its deployment file, LISA ready, the same
#                          processes across the window) against [idle.cli], the
#                          02 §10 targets; [idle.cli.watch] only warns.
#   G-A2/clone-and-test    pending: a LISA turn that clones a fixture repository
#                          and runs its tests; the repository, its scenario
#                          and the sampling under load are not written yet.
#   G-A2/headless-browser  pending: T17-11 (the M3 gates; the gui image's
#                          browser, v0.3), not a v0.2.0 gate.
# measure-daemon.py needs root on the native Docker host (sudo) and the
# sampler (ANDROMEDA_FOOTPRINT_SAMPLER, default target/release/andromeda-testtools;
# cargo build -p andromeda-testtools --release).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if (($# > 0)); then
    exec python3 "$here/measure.py" "$@"
fi
root=$(cd "$here/../.." && pwd)
# shellcheck source=tests/lib/report.sh
. "$root/tests/lib/report.sh"
gate=${ANDROMEDA_GATE:?run through tests/acceptance/run.sh, or give the arguments of measure.py}
image=${ANDROMEDA_IMAGE:?ANDROMEDA_IMAGE names the image under test}
arch=${ANDROMEDA_ARCH:-amd64}
sampler=${ANDROMEDA_FOOTPRINT_SAMPLER:-$root/target/release/andromeda-testtools}

case "$gate" in
    G-A1)
        [[ -x "$sampler" ]] || { report_fail "$gate" "setup=no-sampler"; exit 1; }
        mkdir -p "$root/reports"
        out="$root/reports/footprint-cli-${arch}.json"
        commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)
        status=0
        # The report is written as the caller, not root (SC2024 is the point).
        # shellcheck disable=SC2024
        sudo python3 "$here/measure-daemon.py" --image "$image" --sampler "$sampler" \
            --commit "$commit" >"$out" || status=$?
        # The report, also in the log so a failure says why.
        cat "$out"
        fields=()
        while IFS= read -r line; do
            fields+=("$line")
        done < <(python3 "$here/gate-fields.py" "$out")
        if ((status != 0)) || [[ "${fields[0]}" != ok ]]; then
            python3 "$here/gate-fields.py" --table "$out" >&2 || true
            report_fail "$gate" "arch=${arch}" "${fields[@]:1}"
            exit 1
        fi
        report_ok "$gate" "arch=${arch}" "${fields[@]:1}"
        ;;
    G-A2/clone-and-test)
        report_skip "$gate" reason=pending "arch=${arch}" \
            "needs=the workload: fixture repository, scenario, sampling under load"
        ;;
    G-A2/headless-browser)
        report_skip "$gate" reason=pending "arch=${arch}" milestone=M3 task=T17-11 \
            "needs=the gui image's browser (v0.3)"
        ;;
    *)
        echo "run-footprint.sh: no footprint gate ${gate}" >&2
        exit 2
        ;;
esac
