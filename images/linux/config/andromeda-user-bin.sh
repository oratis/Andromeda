# shellcheck shell=sh
# /etc/profile.d/andromeda-user-bin.sh (T12 §4.4). Debian's /etc/profile resets
# PATH for every non-root login shell, and the executor runs compound commands
# with `bash -lc` (T11 §4.8.1), which would drop the user-level install
# directories. Put them back first, in the order of the executor's minimal
# environment (T06 §4.12.4): pip and others, npm, cargo.
if [ "$(id -u)" -ne 0 ] && [ -n "${HOME:-}" ]; then
    PATH="$HOME/.local/bin:$HOME/.npm-global/bin:$HOME/.cargo/bin:$PATH"
    export PATH
fi
