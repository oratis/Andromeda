#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
arch=''
target=measure-lisa
tag=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) target=${2:?missing target}; shift 2 ;;
    --arch) arch=${2:?missing architecture}; shift 2 ;;
    --tag) tag=${2:?missing image tag}; shift 2 ;;
    *) echo "usage: $0 --target measure-lisa --arch amd64|arm64 [--tag IMAGE]" >&2; exit 2 ;;
  esac
done
case "$arch" in amd64|arm64) ;; *) echo 'expected --arch amd64 or arm64' >&2; exit 2 ;; esac
[[ "$target" == measure-lisa ]] || { echo "unknown target $target" >&2; exit 2; }
pins=$("$root/images/linux/scripts/read-lock.py")
args=()
while IFS= read -r pin; do args+=(--build-arg "$pin"); done <<<"$pins"
exec docker buildx build --load --target "$target" --platform "linux/$arch" \
    --tag "${tag:-andromeda:measure-lisa-$arch}" "${args[@]}" \
    --file "$root/images/linux/Containerfile" "$root"
