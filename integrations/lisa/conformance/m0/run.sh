#!/usr/bin/env bash
set -euo pipefail
fixtures=$(cd "$(dirname "$0")" && pwd)
image=${1:?pass a T12-1 measure-lisa image}
container=$(docker create --network none --init --cpus 2 --memory 6g \
    --entrypoint /usr/lib/andromeda/node/bin/node "$image" /m0/probe.mjs)
trap 'docker rm -f "$container" >/dev/null' EXIT
docker cp "$fixtures/." "$container:/m0"
docker start --attach "$container"
test "$(docker inspect --format '{{.State.ExitCode}}' "$container")" = 0
