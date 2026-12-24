#!/bin/sh
# /usr/bin/lisa: LISA's version and help, and nothing else (02 §9.2, T12 §4.2).
#
# Anything more would start a second LISA as whoever typed it, with that
# account's own LISA_HOME: usually root, through `docker exec`. Such a LISA
# holds no gateway token, so it asks for a real API key and stores it; none of
# its tool calls pass andromedad's policy gate or run in the executor. The
# LISA people talk to is the one andromedad starts and supervises as the
# `lisa` account (T11 §4.2.2), which does not go through this file.
#
# Exactly one argument, so LISA's own parser never sees anything else. The
# paths are absolute: they do not depend on PATH.
case "$#:${1-}" in
    1:--version | 1:-v | 1:--help | 1:-h)
        exec /usr/lib/andromeda/node/bin/node \
            /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js "$1"
        ;;
esac

case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in
    zh*)
        cat >&2 <<'TEXT'
lisa：没有启动。直接运行会以当前账户另起一个 LISA，它不经过 Andromeda 的模型网关、策略门和执行器，
还会向你要真实的 API key 并写进它自己的配置。这里只能用 lisa --version 与 lisa --help。
机器上的 LISA 由 andromedad 启动和监督：
  andromeda setup           录入服务商的 key，选默认模型
  andromeda chat            怎样打开与 LISA 的对话
  andromeda services list   查看 LISA 是否就绪
  andromeda exec --cwd /workspace -- <命令>
                            在沙箱里以 agent 身份运行一条命令
TEXT
        ;;
    *)
        cat >&2 <<'TEXT'
lisa: not started. Run directly, it would be a second LISA under your own account, outside
Andromeda's model gateway, policy gate and executor, and it would ask for a real API key and store
it in its own configuration. Only `lisa --version` and `lisa --help` work here.
The machine's LISA is started and supervised by andromedad:
  andromeda setup           store a provider's key, choose the default model
  andromeda chat            how to open the conversation with LISA
  andromeda services list   see whether LISA is ready
  andromeda exec --cwd /workspace -- <command>
                            run one command as agent in the sandbox
TEXT
        ;;
esac
exit 2
