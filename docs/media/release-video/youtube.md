# YouTube listing

Published 2026-12-26: https://youtu.be/YTWzRqEoVV4

The file uploaded is `out/andromeda-beta-v0.2.2-small.mp4` (`./build.sh small`).

## Title

Andromeda beta (v0.2.2) — a Linux container for an AI agent that never holds the keys

## Description

Andromeda is a small Linux container for running an AI agent that can work on its own system without holding the keys to it. A Rust kernel service keeps the model API keys, runs the agent's commands under a separate account, asks you before risky actions, and records what happened. The agent inside is LISA, an open-source agent used without patches.

This is an early release: v0.2.2 ships the Linux CLI container and is meant for one owner per machine. Read the known limitations before you give it untrusted content or credentials that matter.

Code: github.com/oratis/Andromeda
Release notes: github.com/oratis/Andromeda/releases/tag/v0.2.2
License: Apache-2.0

Chapters
0:00 The problem: one process holds everything
0:15 Andromeda beta (v0.2.2)
0:25 How it works: the boundary is inside the machine
0:47 One container, up in seconds
1:07 Risky actions wait for a human
1:30 It can change itself, and you can take it back
1:50 Everything is on the record
2:05 Enforced in CI, on amd64 and arm64
2:20 What it doesn't do yet, and the roadmap
2:32 Try the beta

The terminal scenes show output captured from the published v0.2.2 image, shortened to fit the screen. The animation is rendered from code and the music is synthesized by a script, both written with Claude Code. There is no voice-over.

Andromeda 是一个小型 Linux 容器：里面的 AI agent 可以改动自身所在的系统，但拿不到系统的钥匙。模型 API key 由 Rust 内核服务保管，命令在第三个账户下运行，有风险的操作要等人批准，所有动作都记在可校验的审计日志里。v0.2.2 是早期版本，使用前请先读已知限制。

## Tags

Andromeda, AI agent, agent security, sandbox, Linux container, Rust, LISA, open source, prompt injection, API keys

## Settings

- Audience: not made for kids
- AI use: yes (the animation and the music were written by an AI coding agent)
- Category: Science & Technology
- Language: English
- Visibility: Public

The links carry no `https://`: the channel has not done YouTube's one-time verification for
clickable external links, and Studio marks a description with full URLs as invalid until then.
