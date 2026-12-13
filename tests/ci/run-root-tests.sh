#!/usr/bin/env bash
# Build integration tests that need root as the current user, then run the
# test binaries under sudo. Running cargo itself as root would leave
# root-owned files in the target directory and the cargo cache.
#
# Usage: tests/ci/run-root-tests.sh [<package>:<test> ...]
set -euo pipefail

if [[ $# -eq 0 ]]; then
  # T03-15's offline audit tests drop from root to the kernel account per
  # thread; their root cases only prove anything run as root (#302 review).
  set -- andromeda-executor:launcher_linux andromeda-executor:spawner_linux \
    andromeda-runtime:audit_offline
fi

# The helper tests sweep and kill every process of the harness and tool
# accounts, so they get throwaway system accounts of their own; the kernel
# account is the invoking user, who can read the test binaries.
if [[ -z ${ANDROMEDA_TEST_ACCOUNTS:-} ]]; then
  for account in andromeda-test-harness andromeda-test-tool; do
    if ! id "$account" >/dev/null 2>&1; then
      sudo -n useradd --system --no-create-home --shell /usr/sbin/nologin "$account"
    fi
  done
  ANDROMEDA_TEST_ACCOUNTS="$(id -un),andromeda-test-harness,andromeda-test-tool"
fi

summary=$(mktemp)
chmod 0666 "$summary"
trap 'rm -f "$summary"' EXIT
status=0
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
  # The runner has every mechanism: Landlock, seccomp with no filter
  # before ours, cgroup v2 delegation, nft with CAP_NET_ADMIN. The tests
  # assert exactly that and fail instead of skipping (T06 §6, #159 review).
  sudo -n env ANDROMEDA_REQUIRE_LANDLOCK=1 ANDROMEDA_REQUIRE_CGROUP=1 \
    ANDROMEDA_TEST_EXPECT=full ANDROMEDA_TEST_SUMMARY="$summary" \
    ANDROMEDA_TEST_ACCOUNTS="$ANDROMEDA_TEST_ACCOUNTS" "$binary" --test-threads=1 || status=$?
done
echo "asserted groups:"
cat "$summary"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  { echo '### executor root tests (runner)'; sed 's/^/- /' "$summary"; } >>"$GITHUB_STEP_SUMMARY"
fi
# The runner promises every mechanism: the adversarial test must have
# asserted all four groups and every generated probe (#159 re-review).
expected='adversarial (full): asserted dac, seccomp, landlock, pf; 14 generated probes'
if ! grep -qF "$expected" "$summary"; then
  echo "the summary lacks: $expected" >&2
  status=1
fi
exit "$status"
