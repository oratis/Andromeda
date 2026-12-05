#!/usr/bin/env bash
# Open or refresh the weekly pins pull request (T17 §4.8.6).
#
#     tests/ci/open-pins-pr.sh <summary.md>
#
# Runs after images/linux/scripts/update-pins.sh. With no change to the pinned
# files it reports "up to date" and succeeds. With changes and a bot App token
# in GH_TOKEN it commits them to the `pins/refresh` branch (force-pushed, so
# one PR carries the latest refresh) and opens the PR, or updates the open one.
# A PR created with GITHUB_TOKEN would not trigger the other workflows, so
# without the App token it writes the diff to the job summary and fails,
# which makes the missing App visible instead of silently dropping refreshes.
set -euo pipefail

readonly BRANCH=pins/refresh
readonly FILES=(integrations/lisa/lisa.lock.toml images/linux/Containerfile)
summary_file=${1:?usage: open-pins-pr.sh <summary.md>}
step_summary=${GITHUB_STEP_SUMMARY:-/dev/null}

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if git diff --quiet -- "${FILES[@]}"; then
    echo "open-pins-pr: every pin is current" | tee -a "$step_summary"
    exit 0
fi

{
    echo "### Pin refresh"
    echo
    cat "$summary_file"
} >>"$step_summary"

if [[ -z "${GH_TOKEN:-}" ]]; then
    {
        echo
        echo "No bot App token (secrets ANDROMEDA_BOT_APP_ID and ANDROMEDA_BOT_PRIVATE_KEY), so no PR was opened. The change:"
        echo
        echo '```diff'
        git diff -- "${FILES[@]}"
        echo '```'
    } >>"$step_summary"
    echo "open-pins-pr: pins changed but there is no App token to open a PR; see the job summary" >&2
    exit 1
fi

body="$(mktemp)"
trap 'rm -f "$body"' EXIT
{
    echo "Weekly refresh by \`.github/workflows/pins.yml\` (T17 §4.8.6):"
    echo
    cat "$summary_file"
    echo
    echo "Node checksums come only from a \`SHASUMS256.txt.asc\` that verified against a pinned release key (\`images/linux/scripts/node-release-keys.txt\`). Review like any pin change; nothing merges automatically."
} >"$body"

git switch --quiet -C "$BRANCH"
git -c user.name="andromeda-pins[bot]" -c user.email="andromeda-pins[bot]@users.noreply.github.com" \
    commit --quiet --message "Pins: weekly refresh" --message "$(cat "$summary_file")" -- "${FILES[@]}"
gh auth setup-git
git push --quiet --force origin "HEAD:refs/heads/$BRANCH"
number="$(gh pr list --head "$BRANCH" --state open --json number --jq '.[0].number // empty')"
if [[ -n "$number" ]]; then
    gh pr edit "$number" --body-file "$body"
    echo "open-pins-pr: updated #$number"
else
    gh pr create --base main --head "$BRANCH" --title "Pins: weekly refresh" --body-file "$body"
fi
