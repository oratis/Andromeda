#!/usr/bin/env bash
# T03-13, T03-17 and T02 §4.14: the runtime, daemon and policy benchmarks
# under the M0 footprint limits (`[limits]` in budgets.toml), on the volume
# holding DIR. The memory benchmark runs a second time with glibc told to
# return freed memory eagerly, to show the allocator's retention.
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
# The memory benchmark's sessions driven to the filter's bound (T03-17),
# checked before the build; passed by name, as sudo does not keep the
# environment.
sessions=${ANDROMEDA_BENCH_BOUND_SESSIONS:-4}
[[ $sessions =~ ^[1-9][0-9]*$ ]] || { echo "ANDROMEDA_BENCH_BOUND_SESSIONS=$sessions: must be a positive integer" >&2; exit 2; }
bound="ANDROMEDA_BENCH_BOUND_SESSIONS=$sessions"

echo "ENV date=$(date -u +%FT%TZ) commit=$(git rev-parse HEAD) kernel=$(uname -sr) arch=$(uname -m)"
echo "ENV nproc=$(nproc) cpu=$(lscpu | sed -n 's/^Model name: *//p' | head -n1)"
echo "ENV volume=$(findmnt -no SOURCE,FSTYPE,OPTIONS -T "$dir")"
echo "ENV limits cpus=$cpus memory_bytes=$memory swap_bytes=$swap"
echo "ENV libc=$(ldd --version 2>&1 | head -n1)"

mapfile -t benches < <(cargo bench -p andromeda-runtime -p andromeda-policy -p andromeda-daemon --locked --no-run \
    --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and "bench" in m["target"]["kind"] and m.get("executable"):
        print(m["executable"])')
[ "${#benches[@]}" -eq 4 ] || { echo "expected four benchmark binaries, found ${#benches[@]}" >&2; exit 1; }

# limited [VAR=value ...] BINARY: one run in a scope with the footprint limits.
limited() {
    echo "RUN $(basename "${*: -1}") ${*:1:$#-1}"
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
exec "$@"' sh "$quota" "$memory" "$swap" env ANDROMEDA_BENCH_DIR="$dir" "$@" --bench
}

for bench in "${benches[@]}"; do
    case "$(basename "$bench")" in
        memory-*) limited "$bound" "$bench" ;;
        *) limited "$bench" ;;
    esac
done
for bench in "${benches[@]}"; do
    case "$(basename "$bench")" in
        memory-*) limited "$bound" GLIBC_TUNABLES=glibc.malloc.trim_threshold=0:glibc.malloc.arena_max=1 "$bench" ;;
    esac
done
