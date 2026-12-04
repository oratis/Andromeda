#!/usr/bin/env bash
# Scanner errors block every run. Vulnerability findings on unrelated PRs are advisory.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
mode=blocking
if [[ ${GITHUB_EVENT_NAME:-} == pull_request ]]; then
    base=$(jq -er .pull_request.base.sha "${GITHUB_EVENT_PATH:?missing event payload}")
    head=$(jq -er .pull_request.head.sha "$GITHUB_EVENT_PATH")
    changes=$(git diff --name-only "$base...$head" -- Cargo.lock Cargo.toml ':(glob)**/Cargo.toml' deny.toml .cargo/audit.toml)
    if [[ -z "$changes" ]]; then mode=advisory; fi
fi

report=$(mktemp)
trap 'rm -f "$report"' EXIT
status=0
cargo audit --json > "$report" || status=$?
# A registry failure or an incompatible report must never be counted as a clean scan.
count=$(jq -er '.vulnerabilities.list | arrays | length' "$report")
{
    printf 'RustSec audit found %s vulnerabilities (%s).\n' "$count" "$mode"
    jq -r '.vulnerabilities.list[] | "- \(.advisory.id) in \(.package.name) \(.package.version)"' "$report"
    jq -r '(.warnings // {}) | to_entries[] | .key as $kind | .value[]
        | "- " + $kind + ": " + .package.name + " " + .package.version
        + (if .advisory.id then " (" + .advisory.id + ")" else "" end)' "$report"
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

if (( status != 0 && count == 0 )); then exit "$status"; fi
if (( count > 0 )) && [[ $mode == blocking ]]; then exit 1; fi
