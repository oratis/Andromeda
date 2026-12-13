#!/usr/bin/env bash
# T03-13 and T02 §4.14: the runtime and policy benchmarks under the M0
# footprint limits (`[limits]` in budgets.toml), on the volume holding DIR.
# Linux with cgroup v2, systemd and passwordless sudo; run from the
# repository root. The benchmarks are built with the whole machine, then
# each runs in a transient scope whose limits are checked from inside it.
set -euo pipefail

dir=${1:?usage: run-bench.sh <directory on the volume to measure>}
here=$(cd "$(dirname "$0")" && pwd)
read -r cpus memory swap < <(python3 -c '
import sys, tomllib
limits = tomllib.load(open(sys.argv[1], "rb"))["limits"]
print(limits["cpus"], limits["memory_bytes"], limits["swap_bytes"])' "$here/budgets.toml")
quota=$((cpus * 100000))

echo "ENV date=$(date -u +%FT%TZ) commit=$(git rev-parse HEAD) kernel=$(uname -sr) arch=$(uname -m)"
echo "ENV nproc=$(nproc) cpu=$(lscpu | sed -n 's/^Model name: *//p' | head -n1)"
echo "ENV volume=$(findmnt -no SOURCE,FSTYPE,OPTIONS -T "$dir")"
echo "ENV limits cpus=$cpus memory_bytes=$memory swap_bytes=$swap"

mapfile -t benches < <(cargo bench -p andromeda-runtime -p andromeda-policy --locked --no-run \
    --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and "bench" in m["target"]["kind"] and m.get("executable"):
        print(m["executable"])')
[ "${#benches[@]}" -eq 2 ] || { echo "expected two benchmark binaries, found ${#benches[@]}" >&2; exit 1; }

for bench in "${benches[@]}"; do
    echo "RUN $(basename "$bench")"
    sudo systemd-run --scope --quiet --collect --uid="$(id -u)" --gid="$(id -g)" \
        -p CPUQuota="$((cpus * 100))%" -p MemoryMax="$memory" -p MemorySwapMax="$swap" -- \
        sh -c '
cg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
cpu=$(cat "$cg/cpu.max"); mem=$(cat "$cg/memory.max"); swap=$(cat "$cg/memory.swap.max")
echo "LIMITS cpu.max=$cpu memory.max=$mem memory.swap.max=$swap"
if [ "$cpu" != "$1 100000" ] || [ "$mem" != "$2" ] || [ "$swap" != "$3" ]; then
    echo "the scope does not have the footprint limits" >&2
    exit 1
fi
shift 3
exec "$@"' sh "$quota" "$memory" "$swap" env ANDROMEDA_BENCH_DIR="$dir" "$bench" --bench
done
