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
# T03-18: the machine type, so results can be split by it (hosted amd64
# runners come in several kinds: CPU, disk and virtualization differ).
# Each probe is best effort and never fails the run.
machine_cpu=$(sed -n 's/^model name[[:space:]]*: *//p' /proc/cpuinfo 2>/dev/null | head -n1 || true)
machine_cpu=${machine_cpu:-$(lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -n1 || true)}
machine_dev=$(findmnt -no SOURCE -T "$dir" 2>/dev/null || true)
machine_disk=$(lsblk -sno NAME,TYPE "$machine_dev" 2>/dev/null | awk '$2 == "disk" {print $1; exit}' || true)
machine_disk=${machine_disk:-$(basename "$machine_dev")}
machine_model=$(tr -s ' ' < "/sys/block/$machine_disk/device/model" 2>/dev/null || true)
machine_rot=$(cat "/sys/block/$machine_disk/queue/rotational" 2>/dev/null || true)
machine_sched=$(cat "/sys/block/$machine_disk/queue/scheduler" 2>/dev/null || true)
machine_vm=$(curl -fs -m 2 -H Metadata:true \
    'http://169.254.169.254/metadata/instance/compute/vmSize?api-version=2021-02-01&format=text' 2>/dev/null || true)
echo "ENV cpuinfo=$machine_cpu"
echo "ENV blockdev=$machine_dev disk=$machine_disk model=$machine_model rotational=$machine_rot scheduler=$machine_sched"
echo "ENV vmsize=${machine_vm:-unknown}"
MACHINE_CPU=$machine_cpu MACHINE_DEV=$machine_dev MACHINE_DISK=$machine_disk MACHINE_MODEL=$machine_model \
MACHINE_VM=$machine_vm python3 -c '
import json, os
print("MACHINE " + json.dumps({k.lower()[8:]: os.environ.get(k, "").strip() or None for k in
    ("MACHINE_CPU", "MACHINE_DEV", "MACHINE_DISK", "MACHINE_MODEL", "MACHINE_VM")}, sort_keys=True))'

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
