#!/usr/bin/env bash
# Build integration tests that need root as the current user, then run the
# test binaries under sudo. Running cargo itself as root would leave
# root-owned files in the target directory and the cargo cache.
#
# Usage: tests/ci/run-root-tests.sh [<package>:<test> ...]
set -euo pipefail

if [[ $# -eq 0 ]]; then
  set -- andromeda-executor:launcher_linux andromeda-executor:spawner_linux
fi

for spec in "$@"; do
  package=${spec%%:*}
  test_name=${spec#*:}
  binary=$(
    cargo test --locked -p "$package" --test "$test_name" --no-run --message-format=json |
      python3 -c '
import json, sys
name = sys.argv[1]
paths = [m["executable"] for m in map(json.loads, sys.stdin)
         if m.get("reason") == "compiler-artifact" and m.get("executable")
         and m["target"]["name"] == name and m["profile"]["test"]]
if len(paths) != 1:
    sys.exit(f"expected one test binary for {name}, found {paths}")
print(paths[0])
' "$test_name"
  )
  echo "running $package/$test_name as root: $binary"
  # A runner without Landlock or cgroup delegation fails those tests
  # instead of skipping them (T06 §6): the runner is root on cgroup v2.
  sudo -n env ANDROMEDA_REQUIRE_LANDLOCK=1 ANDROMEDA_REQUIRE_CGROUP=1 "$binary" --test-threads=1
done
