#!/usr/bin/env bash
# Build one single-architecture image from images/linux/Containerfile (T12 §4.7).
# The build context is the repository root, filtered by the root .dockerignore.
#
#   build.sh --target cli|measure-lisa --arch amd64|arm64 [--tag IMAGE]
#            [--output load|oci:<file>|tar:<file>|push-digest:<repo>] [--digest-file <file>]
#            [--cache none|registry|local:<dir>] [--cache-write] [--dry-run] [-- <buildx args>...]
#
# Computes the build arguments the Containerfile declares without defaults:
# the Node and LISA pins (scripts/read-lock.py), ANDROMEDA_VERSION, GIT_SHA,
# SOURCE_DATE_EPOCH and BUILD_ID (T12 §4.6). Needs Python >= 3.11 for tomllib;
# set PYTHON when `python3` is older.
#
# Multi-architecture images (T12 §4.7) are built one architecture per native
# runner and joined afterwards:
#   --output push-digest:<repo>  push the image to <repo> by digest only (no tag),
#                                write the digest to --digest-file (required) and
#                                print "ANDROMEDA_IMAGE_DIGEST ... ref=<repo>@sha256:...".
#                                buildx's metadata goes to <digest file>.buildx.json.
#                                The merge step tags the per-arch digests with
#                                `docker buildx imagetools create`.
#   --cache registry             import the layer cache ghcr.io/oratis/andromeda-cache:<arch>-<target>
#   --cache local:<dir>          import the layer cache from a local directory
#   --cache-write                also export the cache there (mode=max). Without it the
#                                cache is read-only; CI writes it only from main and nightly.
# Cache import and export, and push-digest, need a builder other than the
# default `docker` driver (`docker buildx create --use`). Cache mounts (cargo
# registry and target) are never exported, so a crate change recompiles the
# workspace. The apt layer sits after DEBIAN_SNAPSHOT and expires with it.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
containerfile="$root/images/linux/Containerfile"
python=${PYTHON:-python3}
cache_repo=ghcr.io/oratis/andromeda-cache

usage() {
    sed -n '5,7p' "$0" | sed 's/^# //' >&2
    exit 2
}
die() {
    echo "build.sh: $*" >&2
    exit 2
}

target=''
arch=''
tag=''
output=load
digest_file=''
cache=none
cache_write=0
dry_run=0
extra=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) target=${2:?missing target}; shift 2 ;;
        --arch) arch=${2:?missing architecture}; shift 2 ;;
        --tag) tag=${2:?missing image tag}; shift 2 ;;
        --output) output=${2:?missing output}; shift 2 ;;
        --digest-file) digest_file=${2:?missing digest file}; shift 2 ;;
        --cache) cache=${2:?missing cache}; shift 2 ;;
        --cache-write) cache_write=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        # Arguments after `--` go to buildx unchanged. They can still add a
        # --tag, --push or --cache-to around the rules above; only the caller
        # controls them (#175 review).
        --) shift; extra=("$@"); break ;;
        *) usage ;;
    esac
done
case "$target" in
    cli | measure-lisa) ;;
    *) die "unknown target '$target' (expected cli or measure-lisa)" ;;
esac
case "$arch" in
    amd64 | arm64) ;;
    *) die 'expected --arch amd64 or arm64' ;;
esac

push_repo=''
case "$output" in
    load) out=(--load) ;;
    oci:?*) out=(--output "type=oci,dest=${output#oci:}") ;;
    tar:?*) out=(--output "type=tar,dest=${output#tar:}") ;;
    push-digest:?*)
        push_repo=${output#push-digest:}
        # A repository without tag or digest: push-by-digest names it alone.
        [[ $push_repo =~ ^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+$ ]] \
            || die "push-digest:$push_repo is not a lowercase repository without tag or digest"
        [[ -z $tag ]] || die '--tag does not apply to push-digest: the merge step tags the digests'
        [[ -n $digest_file ]] || die 'push-digest needs --digest-file <file> for the merge step'
        out=(--output "type=image,name=$push_repo,push-by-digest=true,name-canonical=true,push=true"
            --metadata-file "$digest_file.buildx.json")
        ;;
    *) die '--output must be load, oci:<file>, tar:<file> or push-digest:<repo>' ;;
esac
[[ -z $digest_file || -n $push_repo ]] || die '--digest-file applies only to --output push-digest:<repo>'

case "$cache" in
    none) cache_args=() ;;
    registry)
        ref="$cache_repo:$arch-$target"
        cache_args=(--cache-from "type=registry,ref=$ref")
        # A failed export must not fail a build that succeeded.
        [[ $cache_write == 0 ]] || cache_args+=(--cache-to "type=registry,ref=$ref,mode=max,ignore-error=true")
        ;;
    local:?*)
        dir=${cache#local:}
        cache_args=(--cache-from "type=local,src=$dir")
        [[ $cache_write == 0 ]] || cache_args+=(--cache-to "type=local,dest=$dir,mode=max")
        ;;
    *) die '--cache must be none, registry or local:<dir>' ;;
esac
[[ $cache_write == 0 || $cache != none ]] || die '--cache-write needs --cache registry or local:<dir>'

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

tag_args=()
[[ -n $push_repo ]] || tag_args=(--tag "${tag:-andromeda:$target-$arch}")
# No build attestations: with them buildx pushes an OCI index plus an
# attestation manifest whose shape depends on the buildx version, and the
# OCI media type may drop HEALTHCHECK (§4.6). The SBOM comes from syft
# (T17-12); signed attestations wait for the release workflow (#175 review).
cmd=(docker buildx build "${out[@]}" --provenance=false --sbom=false
    ${cache_args[@]+"${cache_args[@]}"} --target "$target"
    --platform "linux/$arch" ${tag_args[@]+"${tag_args[@]}"} "${args[@]}"
    ${extra[@]+"${extra[@]}"} --file "$containerfile" "$root")
if [[ $dry_run == 1 ]]; then
    printf '%s\n' "${cmd[@]}"
    exit 0
fi

# Each architecture is built on a runner of that architecture (T12 §4.7):
# under QEMU emulation cargo and LISA's npm build run an order of magnitude
# slower. Building anyway is allowed (local experiments), but said out loud.
engine=$(docker version --format '{{.Server.Arch}}' 2>/dev/null || true)
case "$engine" in
    x86_64) engine=amd64 ;;
    aarch64) engine=arm64 ;;
esac
if [[ -n $engine && $engine != "$arch" ]]; then
    echo "build.sh: note: building linux/$arch on a linux/$engine engine runs under emulation;" \
        "CI builds each architecture on a native runner (T12 §4.7)" >&2
fi

if [[ -z $push_repo ]]; then
    exec "${cmd[@]}"
fi
rm -f "$digest_file" "$digest_file.buildx.json"
"${cmd[@]}"
digest=$("$python" -c 'import json, re, sys
digest = json.load(open(sys.argv[1])).get("containerimage.digest", "")
if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
    sys.exit(f"build.sh: {sys.argv[1]}: no image digest in the build metadata ({digest!r})")
print(digest)' "$digest_file.buildx.json")
printf '%s\n' "$digest" >"$digest_file"
echo "ANDROMEDA_IMAGE_DIGEST target=$target arch=$arch ref=$push_repo@$digest"
