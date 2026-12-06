#!/usr/bin/env bash
# Drive LISA for acceptance scripts (T17 §4.4).
#
# `lisa_turn <name> <prompt> [--model <m>]` must submit one conversation
# turn and wait for it to end, returning the session id. How a test does
# that is T11's to define (T17 §10 #6: a single-session one-shot prompt or
# the web API), so until then the function refuses loudly instead of
# guessing; gates that need it stay `enforced = false`.

if [[ -n "${ANDROMEDA_LISA_SH_LOADED:-}" ]]; then
    return 0
fi
readonly ANDROMEDA_LISA_SH_LOADED=1

lisa_turn() {
    echo "lisa_turn: the interface for one test turn is not defined yet (T17 §10 #6, T11)" >&2
    return 2
}
