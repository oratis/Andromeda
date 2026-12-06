#!/usr/bin/env bash
# Build one single-architecture image from images/linux/Containerfile (T12 §4.7).
# The build context is the repository root, filtered by the root .dockerignore.
#
#   build.sh --target cli|measure-lisa --arch amd64|arm64 [--tag IMAGE]
#            [--output load|oci:<file>|tar:<file>] [--dry-run] [-- <buildx args>...]
#
# Computes the build arguments the Containerfile declares without defaults:
# the Node and LISA pins (scripts/read-lock.py), ANDROMEDA_VERSION, GIT_SHA,
# SOURCE_DATE_EPOCH and BUILD_ID (T12 §4.6). Needs Python >= 3.11 for tomllib;
# set PYTHON when `python3` is older.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
containerfile="$root/images/linux/Containerfile"
python=${PYTHON:-python3}

usage() {
    cat >&2 <<'EOF'
usage: build.sh --target cli|measure-lisa --arch amd64|arm64 [--tag IMAGE]
                [--output load|oci:<file>|tar:<file>] [--dry-run] [-- <buildx args>...]
EOF
    exit 2
}

target=''
arch=''
tag=''
output=load
dry_run=0
extra=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) target=${2:?missing target}; shift 2 ;;
        --arch) arch=${2:?missing architecture}; shift 2 ;;
        --tag) tag=${2:?missing image tag}; shift 2 ;;
        --output) output=${2:?missing output}; shift 2 ;;
        --dry-run) dry_run=1; shift ;;
        --) shift; extra=("$@"); break ;;
        *) usage ;;
    esac
done
case "$target" in
    cli | measure-lisa) ;;
    *) echo "build.sh: unknown target '$target' (expected cli or measure-lisa)" >&2; exit 2 ;;
esac
case "$arch" in
    amd64 | arm64) ;;
    *) echo 'build.sh: expected --arch amd64 or arm64' >&2; exit 2 ;;
esac
case "$output" in
    load) out=(--load) ;;
    oci:?*) out=(--output "type=oci,dest=${output#oci:}") ;;
    tar:?*) out=(--output "type=tar,dest=${output#tar:}") ;;
    *) echo "build.sh: --output must be load, oci:<file> or tar:<file>" >&2; exit 2 ;;
esac

sha256() { "$python" -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }

pins=$("$python" "$root/images/linux/scripts/read-lock.py")
version=$("$python" -c 'import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' "$root/Cargo.toml")
git_sha=$(git -C "$root" rev-parse HEAD)
source_date_epoch=$(git -C "$root" log -1 --format=%ct HEAD)
dirty=''
if [[ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]]; then
    # Same commit, different content: mark it and keep BUILD_ID distinct.
    dirty=$(git -C "$root" diff HEAD --binary | sha256)
    git_sha="$git_sha-dirty"
fi
# BUILD_ID: the first 16 hex digits of sha256 over the commit, every pinned
# input (lock pins, base image digests, Debian snapshot), profile and arch.
# Equal inputs give an equal id (T12 §4.6; F07 §4.4 compares it).
build_id=$({
    printf 'git_sha=%s\ndirty=%s\nprofile=%s\narch=%s\n' "$git_sha" "$dirty" "$target" "$arch"
    printf '%s\n' "$pins"
    grep -E '^(FROM [^ ]+@sha256:[0-9a-f]{64} |ARG DEBIAN_SNAPSHOT=)' "$containerfile"
} | sha256 | cut -c1-16)

args=()
while IFS= read -r pin; do args+=(--build-arg "$pin"); done <<<"$pins"
args+=(--build-arg "ANDROMEDA_VERSION=$version" --build-arg "GIT_SHA=$git_sha"
    --build-arg "BUILD_ID=$build_id" --build-arg "SOURCE_DATE_EPOCH=$source_date_epoch")

cmd=(docker buildx build "${out[@]}" --target "$target" --platform "linux/$arch"
    --tag "${tag:-andromeda:$target-$arch}" "${args[@]}" ${extra[@]+"${extra[@]}"}
    --file "$containerfile" "$root")
if [[ $dry_run == 1 ]]; then
    printf '%s\n' "${cmd[@]}"
    exit 0
fi
exec "${cmd[@]}"
