#!/usr/bin/env bash
# Drive LISA for acceptance scripts (T17 §4.4, §10 #6).
#
#     lisa_turn <container> <prompt> [--lisa-approvals approve|deny|leave]
#               [--timeout <seconds>] [--events <file>] [--url <url>]
#
# One conversation turn through LISA's web API inside <container>, in a
# fresh LISA session: tests/lib/lisa_turn.py runs there as root (`docker exec
# -i … python3 -`), reads the web token from the running LISA's environment,
# posts the prompt and waits for the turn to end. Prints the LISA session id.
#
# LISA's web chat asks its own approval for every bash and MCP tool call and
# the turn waits for it: --lisa-approvals decides this turn's (default deny,
# so a test approves only what it means to, T17 §4.6; leave lets it wait).
# Andromeda's approvals are never decided here: an `ask` from the gate keeps
# waiting on `/v2/approvals`, as a test decides it.
#
# --events appends the turn's record to <file>, one line each: the server's
# `event <json>`, LISA's `approval <json>` as decided, and `end <how>`
# (done, closed, error or timeout).
#
# Returns 0 when the turn ended with done and every decision was taken; 1 on
# an error event, a failed request, a decision LISA refused, a stream closed
# mid-turn, or docker exec itself failing (125-127); 124 when --timeout
# (default 300) passed first; 2 on bad usage. The model's replies come from
# the mock upstream through the gateway, as the gate scripts the mock.

if [[ -n "${ANDROMEDA_LISA_SH_LOADED:-}" ]]; then
    return 0
fi
readonly ANDROMEDA_LISA_SH_LOADED=1

ANDROMEDA_LISA_TURN_PY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lisa_turn.py"
readonly ANDROMEDA_LISA_TURN_PY

# The interface exists (providers-live and the gates ask before relying on it).
lisa_turn_ready() {
    [[ -r "$ANDROMEDA_LISA_TURN_PY" ]]
}

lisa_turn() {
    if (($# < 2)); then
        echo "usage: lisa_turn <container> <prompt> [--lisa-approvals approve|deny|leave] [--timeout s] [--events file] [--url url]" >&2
        return 2
    fi
    local container="$1" prompt="$2" events=''
    shift 2
    local -a args=(--message "$prompt")
    while (($#)); do
        case "$1" in
            --lisa-approvals | --timeout | --url)
                (($# >= 2)) || { echo "lisa_turn: $1 needs a value" >&2; return 2; }
                args+=("$1" "$2")
                shift 2
                ;;
            --events)
                (($# >= 2)) || { echo "lisa_turn: --events needs a file" >&2; return 2; }
                events="$2"
                shift 2
                ;;
            *)
                echo "lisa_turn: unknown option $1" >&2
                return 2
                ;;
        esac
    done
    local output status=0
    output=$(docker exec -i --user root --workdir / "$container" python3 -I - "${args[@]}" \
        <"$ANDROMEDA_LISA_TURN_PY") || status=$?
    if ((status >= 125 && status <= 127)); then
        echo "lisa_turn: docker exec failed in ${container} (exit ${status})" >&2
        status=1
    fi
    if [[ -n "$events" ]]; then
        grep -E '^(event|approval|end) ' <<<"$output" >>"$events" || true
    fi
    local session
    session=$(sed -n 's/^session //p' <<<"$output" | head -n 1)
    [[ -n "$session" ]] && printf '%s\n' "$session"
    return "$status"
}
