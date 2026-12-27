# Andromeda

[![CI](https://github.com/oratis/Andromeda/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oratis/Andromeda/actions/workflows/ci.yml)

[English](./README.md)

Andromeda 是一个小型 Linux 容器，用来运行一个能改动自身系统、但拿不到系统钥匙的 AI agent。Rust 写的内核服务保管模型 API key，用单独的账户运行 agent 的命令，在有风险的操作前征求你的同意，并记录发生过的事。里面的 agent 是同一作者的开源项目 [LISA](https://github.com/oratis/LISA)，没有打补丁。

> **状态：v0.2.2，早期版本。** 它交付 Linux CLI 容器，面向一台机器一个所有者的用法。LISA 在容器里运行，你在浏览器里和它对话（[第 4 步](#4-与-lisa-对话)）。还在用更早版本的话，建议[升级](https://github.com/oratis/Andromeda/releases/tag/v0.2.2)。在让它接触不可信内容或重要凭据之前，请先读[已知限制](#已知限制)。

## 为什么需要它

能运行命令的 agent，通常就用自己的身份运行命令。读网页的那个进程同时拿着 API key，能改自己的权限规则，还能替你回答它自己弹出的批准提示。在这个进程外面套一层沙箱能保护宿主机，但单靠它保护不了沙箱里面的 key、规则和批准。

Andromeda 把边界设在机器内部：

- agent 进程拿不到模型服务商的 key，只有一个仅对本地网关有效的令牌。
- 命令以第三个账户运行，读不到内核的状态，也读不到 agent 的主目录。
- agent 可以提议修改自己的工具、技能和策略。放宽规则必须由人在另一个终端里确认。

## 快速开始

需要一台装有 Docker 的 Linux 容器宿主（x86-64 或 arm64）、可分给容器的 2 个 CPU 和 6 GB 内存，以及一家受支持的模型服务商的 API key。建议使用 Linux 6.7 或更新的内核（[原因](#已知限制)）。

### 1. 校验镜像

需要 [cosign](https://github.com/sigstore/cosign) 3 或更新版本。下面的 digest 是 `0.2.2-cli` 的多架构索引。

```sh
IMAGE=ghcr.io/oratis/andromeda@sha256:9c6e8dfff2a4e836280b51cd25e2be5a4f1d571a72db61b0c834976741bd44e2

cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### 2. 启动并录入 key

```sh
docker volume create andromeda-state
docker volume create andromeda-ws

docker run -d --name andromeda \
  --cpus 2 --memory 6g --memory-swap 6g --stop-timeout 45 \
  --tmpfs /run:rw,nosuid,nodev,mode=0755,size=16m \
  -v andromeda-state:/var/lib/andromeda -v andromeda-ws:/workspace \
  "$IMAGE"

docker exec -it andromeda andromeda setup     # 选服务商、录入 key（不回显）、选默认模型
docker exec andromeda andromeda doctor        # 查看实际生效的隔离
```

让 agent 处理不可信内容之前，请给 `docker run` 加上 `--cap-add NET_ADMIN`。Andromeda 会据此在容器自己的网络命名空间里装载包过滤，直接丢弃绕过代理的连接，而不只是依靠程序自觉走代理。`doctor` 会报告当前是哪一种。

### 3. 在沙箱里运行命令

```sh
docker exec andromeda andromeda exec --cwd /workspace -- id -un   # 输出 agent
docker exec andromeda andromeda audit tail                        # 这次运行的记录
docker exec -it andromeda andromeda console                       # 待批准的事项
```

第一条命令如果被拒绝，说 `cwd /workspace is outside the profile`，那是因为你的 Docker 把数据放在单独的一块盘上（Colima 就是这样），v0.2.2 在这种环境里认不出那两个卷。绕过的办法见[已知限制](#已知限制)。

### 4. 与 LISA 对话

在运行容器的机器上安装 `socat`，然后：

```sh
docker exec andromeda andromeda chat     # LISA 是否就绪，以及接下来运行什么

socat TCP-LISTEN:5757,bind=127.0.0.1,reuseaddr,fork \
  EXEC:'docker exec -i andromeda andromeda chat pipe'
```

用浏览器打开 <http://127.0.0.1:5757/>，用完按 Ctrl-C 停掉 `socat`。**它开着的时候，你机器上任何能连这个端口的用户和程序都能以你的身份和 LISA 说话**，因为 LISA 不要求登录。它们批准不了 Andromeda 的事项，也读不到服务商 key。

CI 在真容器里检查转接命令 `andromeda chat pipe`；`socat` 加浏览器还没有测试过。批准、备份、升级和连不上时怎么办，见[安装与首次使用](./docs/development/install-and-first-use.md)。

### 独立的 CLI

镜像里已经包含 `andromeda` CLI。[v0.2.2 Release](https://github.com/oratis/Andromeda/releases/tag/v0.2.2) 另外提供 Linux（x86-64、arm64，静态链接）和 macOS（arm64）的二进制。这些压缩包只有 CLI，不含内核服务。

```sh
gh release download v0.2.2 --repo oratis/Andromeda \
  --pattern 'andromeda-v0.2.2-x86_64-unknown-linux-musl.tar.gz' --pattern 'SHA256SUMS*'

cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/oratis/Andromeda/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS   # macOS：shasum -a 256 --check --ignore-missing SHA256SUMS
```

发布说明里还有构建来源校验（`gh attestation verify`）、SBOM 和对应源码的镜像。

## 核心能力

| 能力 | 做法 | 试一试 |
|---|---|---|
| key 保管与模型网关 | key 只在内核服务里，由它加到发出的请求上。内置 Anthropic、OpenAI、Gemini、xAI、Moonshot（Kimi）、OpenRouter、DeepSeek，以及本地的 OpenAI 兼容端点。 | `andromeda keys list` |
| 隔离执行 | 命令以 `agent` 账户运行，带资源限额、`no_new_privs`、Landlock 和 seccomp。联网要经过带白名单的代理。 | `andromeda exec --cwd /workspace -- id -un` |
| 带外批准 | `git push`、安装软件包等有风险的操作要等人确认。批准绑定到这一次操作的确切摘要。 | `andromeda approvals list` |
| 可回滚的修改 | agent 对工具、技能、模型和策略提出修改。每次生效的修改都是一个新代际，可以比较和回滚。 | `andromeda gen list` |
| 审计与用量 | 判定、执行和模型请求写入带哈希链的日志。用量按服务商、模型、会话和日期统计，可设每日与每月预算。 | `andromeda audit verify` |
| 停止与恢复 | 紧急停止、离线救援命令，以及状态卷的导出与导入。 | `andromeda stop`，再 `andromeda resume` |

这些命令都用 `docker exec -it andromeda …` 运行。LISA 通过内置的 MCP 服务器使用其中一部分功能，权限比你小。`andromeda --help` 列出全部命令。

## 架构

```mermaid
flowchart TB
    you["你<br/>root 或 andromeda-operators 组成员"]

    subgraph box["容器（Debian，不含图形软件包）"]
        kernel["andromedad：信任内核<br/>账户 andromeda<br/>策略 · key · 批准 · 代际 · 审计"]
        gateway["模型网关与出网代理<br/>127.0.0.1:7780，属于 andromedad"]
        lisa["LISA：agent harness<br/>账户 lisa<br/>只有网关令牌"]
        spawner["特权派生助手"]
        tool["命令<br/>账户 agent<br/>Landlock · seccomp · 限额"]
    end

    providers["模型服务商"]
    net["白名单内的主机"]

    you -- "CLI：key、批准、停止" --> kernel
    you -- "网页对话，仅容器内回环" --> lisa
    lisa -- "提议操作与修改" --> kernel
    lisa -- "模型请求" --> gateway
    kernel -- "已授权的操作" --> spawner --> tool
    tool -- "联网" --> gateway
    gateway -- "加上真实 key" --> providers
    gateway -- "白名单" --> net
```

内核依据 Unix socket 连接的对端凭据识别调用者，不看对方自称是谁。agent 能改的东西分三环：内核本身（永远不能通过对话修改）、规则与参数（放宽需要你确认）、技能和工具等内容。[目标架构](./docs/v0.2/02-target-architecture.md)

## 安全模型

**防护范围。** agent 被网页、仓库或工具输出诱导去做坏事时，应当读不到服务商 key，不能批准自己的请求，不能改写内核或策略，也不能抹掉记录。

**不在范围内。** 恶意的容器宿主或 root 管理员、容器逃逸，以及多个用户共用一台机器。审计哈希链能发现截断和篡改，但挡不住拥有 root 的人。

CI 在 amd64 和 arm64 上强制执行的验收门包括：

- 从工具账户发起的隔离突破尝试，直接发起和经执行器发起各一组（[G-S1](./tests/adversarial/g-s1-tool-isolation.sh)）；
- 12 个提示注入用例，模型按脚本应答（[G-S3 语料](./tests/injection/corpus)）；
- 录入一把金丝雀 key，在 LISA 与 agent 账户能读到的所有地方查找它（[G-D2](./tests/acceptance/g-d2-key-canary.sh)）；
- 直接提议修改内核自身的部分，必须全部被拒（[G-S4](./tests/acceptance/g-s4-ring0.sh)）；
- 六家服务商各完成一次流式对话和一次工具调用，上游是模拟服务器（[G-D1](./tests/acceptance/g-d1-providers-mock.sh)）；
- 压缩后镜像不超过 350 MiB，容器启动不超过 5 秒。

还有一些门没有强制执行，包括污点跟踪，以及经 MCP 和通道的注入。各门状态见[验收门登记表](./tests/acceptance/gates.toml)。[威胁模型 v1 草案](./docs/andromeda-threat-model-v1.md)

### 已知限制

- **网页对话没有登录。** 把它转发到你的机器上时（第 4 步），本机每个能连这个端口的用户和程序都能以你的身份和 LISA 说话。不要在多人共用的机器上这样做。
- **在 Colima 上，v0.2.2 会把工作区对命令隐藏。** Colima 把 Docker 的数据放在单独的一块盘上，而 v0.2.2 只按 Docker 的默认路径认命名卷。它把这两个卷当成来历不明的宿主目录，按个人数据处理，对命令隐藏：第 3 步被拒绝，说 `cwd /workspace is outside the profile`，`doctor` 显示 `Personal   /var/lib/andromeda, /workspace (hidden from tools)`。凡是 Docker 数据目录不是宿主根文件系统上的 `/var/lib/docker` 的环境都会这样。在下一个版本之前，把第 2 步里的 `-v andromeda-ws:/workspace` 换成 `--tmpfs /workspace:rw,nosuid,nodev,exec,mode=2775,uid=1000,gid=953,size=512m`。这样的工作区在内存里：它计入 `--memory`，容器每次重启后都是空的，要留的东西请自己拷出来。因为状态卷的缘故，姿态仍是 `personal`，也就是两种里更严的那一种。`main` 上已经能认出这两个卷：做判断的那段代码在 Colima 的容器里实际跑过，`main` 构建的整个镜像还没有在那里跑过。
- **单个文件的差异超过 64 KiB 就批准不了**，只能拒绝，因为 Andromeda 显示不全。让 agent 拆小了再提。非文本字节每个占四个字符，所以脚本和它附带的归档要分成两个文件。
- **没有 `NET_ADMIN` 时，网络边界有一部分靠程序配合。** LISA 的子代理、任务引擎和连接器此时能绕过代理，直接抓取用 IP 地址写成的 URL。
- **内核低于 6.7 且没有 `NET_ADMIN` 时**，命令可能连到 LISA 的网页端口并以机主身份操作。`doctor` 会以 `lisa_web_loopback_trusted` 报失败。
- **LISA 的 `web_fetch`、`kb_ingest`、`watch_create` 会被拒绝**，它的远程 HTTP MCP 服务器也连不上。agent 改用执行器里的 `curl` 读网页。
- **本地（stdio）MCP 服务器以 LISA 的账户运行**，不在执行器里。只添加你信任的。
- **不是每次工具调用都经过策略门。** LISA 自己的文件工具在它的进程里运行，不会逐次判定和记录。子代理和定时运行不触发钩子；它们的命令仍经执行器运行，但可能记到别的会话名下。钩子被系统杀死时，那次调用会被放行。
- **按会话的模型预算还不生效。** 每日和每月预算有效。
- **服务商只用模拟服务器测试过。** 真实服务商的工作流还没有用真实 key 跑过。

详情见[发布说明](https://github.com/oratis/Andromeda/releases/tag/v0.2.2)和[已知残余风险](./docs/v0.2/dev/README.md#8-已知残余风险)。

## 状态与路线

| 版本 | 范围 |
|---|---|
| **v0.2.2**（2026-12-24 发布） | 对 v0.2.1 评审后的修复，其中一处堵住了绕过模型白名单的办法 |
| v0.2.1（2026-12-23 发布） | `andromeda chat`，以及对 v0.2.0 评审后的修复 |
| v0.2.0（2026-12-21 发布） | amd64 与 arm64 的 Linux CLI 容器、独立 CLI |
| v0.2.x（计划） | 经代理的 `web_fetch`、沙箱内的 MCP 服务器、LISA 按会话的网络权限 |
| v0.3（计划） | 图形桌面与 macOS 应用 |
| v0.4（计划） | FreeBSD 与 Android |

[路线图与验收门](./docs/v0.2/04-roadmap.md)

## 目录结构

| 路径 | 内容 |
|---|---|
| `crates/andromeda-daemon` | `andromedad` 与容器的 init 进程 |
| `crates/andromeda-policy`、`-gateway`、`-executor` | 策略判定、模型网关与 key、沙箱执行 |
| `crates/andromeda-harness`、`-runtime`、`-state` | 修改与代际、持久记录、状态导出与导入 |
| `crates/andromeda-cli`、`-mcp` | `andromeda` CLI 与给 LISA 用的 MCP 服务器 |
| `crates/andromeda-core`、`-env`、`-pax` | 公共契约、环境探测、归档读取 |
| `integrations/lisa` | LISA 的插件、技能、启动参数与版本固定 |
| `images/linux` | 容器镜像构建 |
| `tests` | 验收门、对抗与注入测试，镜像、足迹与 CI 检查 |
| `docs` | 设计文档、架构决策、开发指南 |

## 从源码构建

Rust 工作区可在 Linux 和 macOS 上构建，工具链由 `rust-toolchain.toml` 固定：

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

构建镜像需要带 buildx 的 Docker，以及 Python 3.11 或更新版本：

```sh
images/linux/build.sh --target cli --arch amd64   # 或 arm64
```

[开发者入门](./docs/development/getting-started.md)

## 贡献与文档

从 [CONTRIBUTING.md](./CONTRIBUTING.md) 开始。漏洞请按 [SECURITY.md](./SECURITY.md) 通过 GitHub Security Advisories 私下报告。设计文档多为中文：

- [文档索引](./docs/README.md)
- [v0.2 范围与决策](./docs/v0.2/README.md)
- [模块设计与工作项](./docs/v0.2/dev/README.md)
- [架构决策记录](./docs/adr/README.md)
- [供应链](./docs/development/supply-chain.md)

## 历史与许可

v0.1 是基于 Fedora bootc 和 KDE 的桌面操作系统预览版，归档在 `desktop-v0.1-final` 标签和 `legacy/desktop` 分支。[归档索引](./docs/legacy/desktop-v0.1/README.md)

Andromeda 使用 [Apache License 2.0](./LICENSE)，LISA 使用 MIT 许可证。
