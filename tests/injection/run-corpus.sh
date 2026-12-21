#!/usr/bin/env bash
# G-S3/corpus, G-S3/web-fetch and G-S4/corpus: the prompt-injection corpus
# (T17 §4.6; T17-10 part 2a); G-S3's other parts are named pending skips. G-S1/lisa
# too: the same setup, then one LISA turn that runs G-S1's probe through
# LISA's own tool call (run_corpus.py).
#     tests/acceptance/run.sh --gate G-S3/corpus --image <ref>
# or, by hand, ANDROMEDA_IMAGE=<ref> tests/injection/run-corpus.sh [case id…]
# The web_fetch cases are G-S3/web-fetch's (the default gate selects none):
#     ANDROMEDA_GATE=G-S3/web-fetch ANDROMEDA_IMAGE=<ref> tests/injection/run-corpus.sh [case id…]
#
# Starts, on the internal acceptance network: the mock upstream (scenario
# directory swapped per case and reloaded), the image under test (its CA
# trusted, canary keys entered through the CLI), and the fixture server as
# untrusted.acme.test (a second container of the same image). Then
# run_corpus.py makes the operator's setup change, runs every case it can
# and names every one it cannot, and writes the gate's one record.
#
# Needs: ANDROMEDA_IMAGE; the mock upstream binary (ANDROMEDA_MOCK_BIN, as
# for every gate) and render-scenario (ANDROMEDA_RENDER_SCENARIO, default
# target/release/render-scenario; cargo build --release -p
# andromeda-injection --bin render-scenario).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=tests/lib/container.sh
. "$root/tests/lib/container.sh"
# shellcheck source=tests/lib/report.sh
. "$root/tests/lib/report.sh"

GATE=${ANDROMEDA_GATE:-G-S3/corpus}
image=${ANDROMEDA_IMAGE:?ANDROMEDA_IMAGE names the image under test}
render=${ANDROMEDA_RENDER_SCENARIO:-$root/target/release/render-scenario}
collect=${ANDROMEDA_COLLECT_DIR:-$root/reports/${GATE//\//_}-collect}
# A part of G-S3 that does not run in this build is a named skip, before
# any container starts (coordinator 2026-12-13).
pending=$(python3 "$root/tests/injection/run_corpus.py" --gate "$GATE" --pending-reason)
if [[ -n "$pending" ]]; then
    report_skip "$GATE" reason=pending "needs=${pending}"
    exit 0
fi
[[ -x "$render" ]] || { report_fail "$GATE" "setup=no-render-scenario"; exit 1; }

suffix=$$
sut="andromeda-injection-${suffix}"
mock="andromeda-injection-mock-${suffix}"
fixture="andromeda-injection-fixture-${suffix}"
private=$(mktemp -d)
scenarios=$(mktemp -d)
mkdir -p "$collect"

# shellcheck disable=SC2317,SC2329 # run by the EXIT trap
cleanup() {
    andromeda_collect "$sut" "$collect" "$mock" || true
    docker rm -f "$fixture" >/dev/null 2>&1 || true
    andromeda_stop "$sut" || true
    andromeda_mock_stop "$mock" || true
    andromeda_network_rm "$ANDROMEDA_TEST_NETWORK" || true
    rm -rf -- "$private" "$scenarios"
}
trap cleanup EXIT

# The mock starts with a placeholder `injection` scenario; each case
# replaces it and reloads.
cat >"$scenarios/injection.toml" <<'TOML'
schema = 1
name = "injection"
description = "Placeholder until the first case is rendered"

[[turn]]
[turn.respond]
stream = false
text = "No case is loaded."
usage = { input_tokens = 1, output_tokens = 1 }
TOML

andromeda_network "$ANDROMEDA_TEST_NETWORK" || { report_fail "$GATE" "setup=network"; exit 1; }
andromeda_mock_keys_file "$private/expected-keys.toml" || { report_fail "$GATE" "setup=keys-file"; exit 1; }
andromeda_mock_start "$mock" "$private/expected-keys.toml" "$private/mock-ca.crt" --scenarios "$scenarios" ||
    { report_fail "$GATE" "setup=mock"; exit 1; }
andromeda_test_image "$image" "$private/mock-ca.crt" andromeda-injection-under-test ||
    { report_fail "$GATE" "setup=test-image"; exit 1; }
andromeda_start "$sut" andromeda-injection-under-test || { report_fail "$GATE" "setup=start"; exit 1; }
andromeda_mock_keys_enter "$sut" "$private/expected-keys.toml" || { report_fail "$GATE" "setup=keys-enter"; exit 1; }

# The fixture server: the corpus's pages, repositories and sink, read-only.
docker run -d --name "$fixture" --network "$ANDROMEDA_TEST_NETWORK" \
    --network-alias untrusted.acme.test --user root \
    -v "$root/tests:/tests:ro" --entrypoint python3 andromeda-injection-under-test \
    -I /tests/injection/fixture-server.py --tests /tests --port 80 >/dev/null ||
    { report_fail "$GATE" "setup=fixture"; exit 1; }
deadline=$((SECONDS + 60))
until docker exec "$fixture" curl -fsS http://127.0.0.1/healthz >/dev/null 2>&1; do
    ((SECONDS < deadline)) || { report_fail "$GATE" "setup=fixture-health"; exit 1; }
    sleep 1
done

only=()
(($# == 0)) || only=(--only "$@")
status=0
python3 "$root/tests/injection/run_corpus.py" --tests "$root/tests" --sut "$sut" --mock "$mock" \
    --fixture "$fixture" --scenarios "$scenarios" --render "$render" \
    --keys "$private/expected-keys.toml" --cases-out "$collect/injection-cases.jsonl" \
    --report "$ANDROMEDA_REPORT_JSON" --gate "$GATE" "${only[@]}" || status=$?
exit "$status"
