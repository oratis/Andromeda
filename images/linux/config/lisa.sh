#!/bin/sh
# /usr/bin/lisa: the operator's way into LISA's own terminal (02 §9.2, T12 §4.2).
# Absolute paths, so it does not depend on PATH. Which account runs it and with
# which LISA_HOME is T11's rule; this wrapper sets neither.
exec /usr/lib/andromeda/node/bin/node /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js "$@"
