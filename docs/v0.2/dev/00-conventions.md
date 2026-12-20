# 00 · 共享约定与接口总表

> 所有模块文档的公共底座。**命名、路径、主体、端口、接口路径、错误码、审计事件名只在这里定义**，
> 模块文档只能引用，不能另起一套。模块实现中发现这里缺了什么或定错了，改这份文档并在 PR 里说明，
> 不要在模块里私自绕开。
>
> 依据：[目标架构](../02-target-architecture.md)。本文按 [决策表](../README.md#需要你确认的决策) 的默认值写成。

## 1. 模块清单与命名

### 1.1 技术模块

| 编号 | 模块 | 位置 | 产物 | 文档 |
|---|---|---|---|---|
| T01 | 核心契约 | `crates/andromeda-core` | 库 | [T01](./T01-core-contracts.md) |
| T02 | 策略引擎 | `crates/andromeda-policy` | 库 | [T02](./T02-policy.md) |
| T03 | 运行时与存储 | `crates/andromeda-runtime` | 库 | [T03](./T03-runtime-storage.md) |
| T04 | 守护进程 | `crates/andromeda-daemon` | `andromedad`、`andromeda-init` | [T04](./T04-daemon.md) |
| T05 | 模型网关与密钥代理 | `crates/andromeda-gateway` | 库（链接进 `andromedad`） | [T05](./T05-gateway-secrets.md) |
| T06 | 执行器 | `crates/andromeda-executor` | 库 + `andromeda-sandbox` | [T06](./T06-executor.md) |
| T07 | 环境探测与姿态 | `crates/andromeda-env` | 库 | [T07](./T07-env-posture.md) |
| T08 | Harness 基底与能力仓 | `crates/andromeda-harness` | 库 | [T08](./T08-harness-capability-store.md) |
| T09 | MCP 服务器 | `crates/andromeda-mcp` | 库（由 `andromeda mcp serve` 启动） | [T09](./T09-mcp-server.md) |
| T10 | CLI 与 console | `crates/andromeda-cli` | `andromeda` | [T10](./T10-cli-console.md) |
| T11 | LISA 集成 | `integrations/lisa` | LISA 插件、启动配置、上游改动规格 | [T11](./T11-lisa-integration.md) |
| T12 | Linux 镜像 | `images/linux` | OCI 镜像、VM 镜像 | [T12](./T12-linux-images.md) |
| T13 | 图形桌面与 Console | `shell` | Desktop Lite 会话、Console 应用 | [T13](./T13-desktop-console.md) |
| T14 | macOS 应用 | `apps/macos` | `Andromeda.app`、DMG | [T14](./T14-macos-app.md) |
| T15 | Unix 版（FreeBSD） | `images/freebsd` 与各 crate 的平台后端 | 软件包、jail 模板、VM 镜像 | [T15](./T15-freebsd.md) |
| T16 | Android 版 | `apps/android` | APK | [T16](./T16-android.md) |
| T17 | 测试、CI 与发布 | `tests`、`.github/workflows` | 验收脚本、流水线 | [T17](./T17-tests-ci-release.md) |
| T18 | 仓库改造 | 全仓 | 归档与瘦身 PR | [T18](./T18-repo-restructure.md) |

### 1.2 功能模块

| 编号 | 功能 | 文档 |
|---|---|---|
| F01 | 首次配置与模型 key 管理 | [F01](./F01-onboarding-keys.md) |
| F02 | 与 LISA 对话并执行任务 | [F02](./F02-chat-to-execution.md) |
| F03 | 通过对话修改系统能力与回滚 | [F03](./F03-self-modification.md) |
| F04 | 审批与人控面 | [F04](./F04-approvals.md) |
| F05 | 预算与用量 | [F05](./F05-budgets-usage.md) |
| F06 | 审计、姿态与可观测 | [F06](./F06-audit-observability.md) |
| F07 | 恢复、救援与更新 | [F07](./F07-recovery-update.md) |
| F08 | 图形桌面与远程访问 | [F08](./F08-gui-remote-access.md) |

### 1.3 可执行文件

| 名称 | 所属模块 | 运行身份 | 作用 |
|---|---|---|---|
| `andromedad` | T04 | `andromeda` | 信任内核守护进程：控制接口、网关、监督、调度、审计 |
| `andromeda-init` | T04 | root | 仅容器形态的 PID 1：建目录与账户检查、回收僵尸、转发信号、启动特权助手并降权启动 `andromedad` |
| `andromeda-sandbox spawner` | T06 | root | **特权助手**：系统里唯一常驻的 root 进程。只接受 `andromedad` 的请求，只能以 `lisa` 或 `agent` 身份派生进程，其余一概拒绝。VM 形态下由 systemd 启动 |
| `andromeda-sandbox run` | T06 | 由特权助手派生后自降权 | 沙箱启动器：对自身施加限制后 `exec` 目标程序 |
| `andromeda` | T10 | 调用者身份；`state`、`rescue` 的直接模式需要 root | CLI、console TUI、rescue、`gate`（LISA 钩子入口）、`mcp serve`、`lisa-shim`（T11 的执行垫片） |

## 2. 主体

### 2.1 定义

| 主体 | 线上标识 | 是谁 | 如何识别 |
|---|---|---|---|
| 操作员 | `operator` | 人 | UNIX socket 对端 UID 为 0，或属于组 `andromeda-operators` |
| 宿主应用 | `host` | macOS / Android 宿主壳，代表人 | 专用控制通道（见 T14、T16） |
| Harness | `harness` | LISA 进程及其子进程（钩子、MCP 服务器） | 对端 UID 为 `lisa` |
| 工具 | `tool` | 由模型驱动的命令与工具进程 | 对端 UID 为 `agent` |
| 内核 | `kernel` | 信任内核自己的组件（沙箱启动器回报等） | 对端 UID 为 `andromeda` |
| 只读查看 | `viewer` | 图形桌面内的 Console 面板 | 走只读监听口（§4.2） |
| 未知 | `unknown` | 其他一切 | 一律拒绝 |

对端凭据的取法按平台：Linux 用 `SO_PEERCRED`，FreeBSD 与 macOS 用 `LOCAL_PEERCRED` / `getpeereid`。
Android 单 UID，无法用对端凭据区分，改用按主体发放的令牌（见 T16），并以降级姿态报告。令牌模式下：
不带令牌的连接一律识别为 `tool`；只发放 `harness` 与 `host` 两种令牌，**从不发放 `operator`**，人的决定只经宿主应用（`host`）做出。

### 2.2 系统账户（Linux 与 FreeBSD）

数值是镜像内的默认值，构建时可改（目标系统上已被占用时可上移）；代码里**只按名称查**，不写死数值。

| 名称 | 类型 | 默认 ID | 附加组 | HOME | 登录 shell | 说明 |
|---|---|---|---|---|---|---|
| `andromeda` | 用户 | 950 | `lisa`、`andromeda-ws` | 无（`/nonexistent`） | 无 | 信任内核。加入 `lisa` 组是为了读写 `LISA_HOME`（做代际快照） |
| `lisa` | 用户 | 951 | `andromeda-ws` | `$LISA_HOME/.home`，**对 `lisa` 只读**（T11 §4.2：防止登录脚本遮蔽钩子命令） | 无 | Harness |
| `agent` | 用户 | 1000 | `andromeda-ws`；`gui` 的 VM 镜像另加 `video`、`input`（T13） | `/workspace/.home`，随工作区卷保留（T06、T12） | 平台的 bash（Linux `/bin/bash`，FreeBSD 见 T15） | 工具进程与工作区属主；**没有 sudo** |
| `andromeda-operators` | 组 | 952 | — | — | — | 人类操作员。root 恒为操作员 |
| `andromeda-ws` | 组 | 953 | — | — | — | 工作区共享写 |

### 2.3 能做什么

| 能力 | operator | host | harness | tool | viewer |
|---|---|---|---|---|---|
| 读姿态、健康、当前能力列表 | ✔ | ✔ | ✔ | ✔ | ✔ |
| 创建会话、请求授权、上报结果 | — | — | ✔ | — | — |
| 经执行器运行命令 | ✔ | — | ✔（须已授权） | — | — |
| 调用模型网关 | — | — | ✔ | — | — |
| 提出变更 | ✔ | — | ✔ | — | — |
| **批准或拒绝待确认事项** | ✔ | ✔ | — | — | — |
| **录入、删除密钥** | ✔ | ✔ | — | — | — |
| 回滚、固定、标记代际 | ✔ | ✔ | 回滚须走变更管线 | — | — |
| 紧急停止与恢复 | ✔ | ✔ | — | — | — |
| 读审计 | ✔ | ✔ | 仅自己的会话 | — | 脱敏 |

## 3. 文件系统布局

本节与 §6 给出的是 **Linux 默认值**。FreeBSD、Android 的映射见 T15、T16；
所有模块一律经 `Paths`（T01，按平台的 `install_layout()` 构造）取路径，不在代码里写死，CI 有检查。

### 3.1 只读部分（随镜像或软件包）

```text
/usr/bin/andromeda  /usr/bin/andromedad  /usr/bin/andromeda-init  /usr/bin/andromeda-sandbox
/usr/lib/andromeda/
├── defaults/harness/        # 出厂脚手架，首次启动时成为第 1 代
│   └── policy/              # 10-egress.toml 20-packages.toml 30-exec.toml 40-templates.toml 50-confirm.toml（T02）
├── defaults/lisa-plugin/    # LISA 插件与系统技能的出厂内容（T11）
├── policy/builtin.toml      # Ring 0 内置规则，不可被任何代际覆盖（T02）
├── providers/builtin.toml   # 内置服务商注册表（T05）
├── sandbox/profiles/        # 沙箱档位定义（T06）
├── lisa-shim/bin/           # LISA 执行垫片（T11 §4.8）
├── shell/                   # 图形桌面会话与 Console（T13，仅 gui）
└── footprint/budgets.toml   # 足迹自检的预算（F06、T17）
/etc/andromeda/              0750 root:andromeda
├── andromedad.toml          # 部署配置（Ring 0）：账户名、路径、监听口、profile
└── desktop.toml             # 图形桌面部署配置（T13，仅 gui）
```

仓库根的 `tests/policy-mapping.toml` 是 T02、T11、T17 共用的策略映射测试文件（验收门 G-E2）。

### 3.2 运行时目录

```text
/run/andromeda/                  0755 andromeda:andromeda
├── andromedad.sock              0666  控制接口，按对端凭据鉴权
├── viewer.sock                  0666  只读接口（可选，供 Console 面板）
├── spawner.sock                 0600 andromeda  特权助手的请求口，只有 andromedad 能连（T06）
└── andromedad.pid
/run/andromeda-sandbox/          0700 root       特权助手的私有目录（T06；FreeBSD 为 /var/run/andromeda-sandbox，T15）
/run/user/<agent 的 UID>/        0700 agent      agent 的 XDG_RUNTIME_DIR（T06、T13）
/run/andromeda-desktop/          2750 agent:andromeda-operators  图形桌面的运行时文件（T13，仅 gui）
```

运行时目录由 `andromeda-init`（容器）或 systemd（VM）创建，`andromedad` 不创建它们。

`andromedad` 自己不是 root，不能切换 UID。**所有需要以 `lisa` 或 `agent` 身份启动的进程
（LISA 本身、工具命令、图形桌面的各个服务）都由 `andromedad` 向特权助手发请求来派生**；
重启策略、健康检查等监督逻辑留在 `andromedad`，特权助手只做“校验请求、派生、转发标准输入输出与退出状态”。

### 3.3 状态卷

`ANDROMEDA_HOME` 默认 `/var/lib/andromeda`。**需要跨重启、跨镜像升级保留的东西全部在这里。**

```text
/var/lib/andromeda/              0755 andromeda:andromeda
├── VERSION                      状态卷 schema 版本（整数）
├── kernel/                      0700 andromeda            只有信任内核可读
│   ├── .lock                    单实例锁；持有它即表示守护进程在运行（T04 §4.3、T10 rescue）
│   ├── secrets/                 密钥，布局见 T05
│   ├── keys/                    内核自己的签名密钥（T01、T04）
│   ├── host_channel.key         宿主通道配对密钥（T14，仅 macOS guest）
│   ├── audit/                   审计日志；含 anchors.jsonl、quarantine/、imported/（T03、F06）
│   ├── sessions/                open/、closed/：会话信封与事件日志（T03）
│   ├── tasks/                   任务记录，沿用 v0.1 的存储（T03）
│   ├── approvals/               待确认事项与 rev 计数（T04、F04）
│   ├── approvers.json           已登记的审批设备（F04，M5）
│   ├── changes/                 变更提案与暂存内容（T08）
│   ├── scheduler/               日程的上次运行时间（T04）
│   ├── usage/                   用量计数：存储由 T03 实现，含义与接口由 T05 定义
│   ├── exec/inflight.json       执行中的进程登记（T06）
│   ├── packages/                软件包重放记录（T12、F07）
│   ├── migrations/              状态卷迁移的清单与备份（T03、F07）
│   ├── boot.json                启动计数（F07）
│   ├── safe-mode                存在即表示处于安全模式（F07 §5.1）
│   └── stopped                  存在即表示处于紧急停止（T04）
├── generations/                 0700 andromeda            代际快照与当前指针（T08）
├── harness.d/                   0755 andromeda            各代际物化出的 Andromeda 域目录树（T08）
├── harness -> harness.d/<n>     符号链接                  当前代际的物化视图，其他主体只读
├── lisa/                        3770 andromeda:lisa       LISA_HOME；setgid 加 sticky，lisa 删不掉、改不了名下受保护文件（T11 §4.12）
├── workspace/                   2775 agent:andromeda-ws   仅在单卷部署时存在，见下
├── logs/                        0750 andromeda:andromeda-operators  文件清单见 F06
└── cache/                       0755 andromeda            可随时删除；含 exec/<id>/（T06 的输出落盘）
```

**工作区的规范路径是 `/workspace`。** 推荐把工作区放在独立的卷上直接挂到 `/workspace`，与状态卷分开，
避免 agent 写满磁盘拖垮审计写入；只挂一个卷时，`/workspace` 是指向 `$ANDROMEDA_HOME/workspace` 的符号链接（T12）。
策略引擎与执行器把两个路径都视为同一处，以 `/workspace` 为准（T02 §4.2 的别名表）。

规则：

- 镜像与软件包**不向状态卷写任何东西**；首次启动由 `andromedad` 初始化。
- `harness/` 只能由能力仓写入。任何其他途径的修改在下次激活代际时被覆盖。
- `kernel/` 下任何文件的权限宽于 0600、或目录宽于 0700，`andromedad` 拒绝启动（沿用 v0.1 对令牌目录的做法）。
- Android、macOS 宿主侧的对应位置见 T16、T14。

## 4. 接口总表

### 4.1 传输与格式

- **控制接口**：HTTP/1.1 over UNIX socket（`/run/andromeda/andromedad.sock`），JSON，UTF-8。
  选 HTTP 而不是自定义协议，是为了复用现有 axum 路由与 wire 契约测试，并且可以用 `curl --unix-socket` 调试。
- 路径前缀 `/v2`。v0.1 的 `/v1/tasks…` 原样保留在同一个 socket 上。
- 响应头 `X-Andromeda-API-Version: 2`。
- 字段一律 snake_case；请求体 `deny_unknown_fields`；时间用 RFC 3339 UTC（以 `Z` 结尾）；
  带单位的数值把单位写进字段名：`_seconds`、`_ms`、`_bytes`、`_usd_micros`（百万分之一美元的整数）。
- 流式响应用 `application/x-ndjson`，每行一个 JSON 对象。
- 默认**不开任何 TCP 控制监听**。v0.1 的 `127.0.0.1:7777` 仅在部署配置里显式开启时存在。

### 4.2 监听口

| 地址 | 协议 | 谁用 | 鉴权 | 模块 |
|---|---|---|---|---|
| `/run/andromeda/andromedad.sock` | HTTP over UDS | 所有主体 | 对端凭据 | T04 |
| `/run/andromeda/viewer.sock` | HTTP over UDS，只有 GET | Console 面板 | 无（只读、脱敏） | T04 |
| `/run/andromeda/spawner.sock` | 派生协议 | 只有 `andromedad` | 文件权限 0600 加对端凭据 | T06 |
| `127.0.0.1:7780` | HTTP | LISA 的模型 SDK；同一端口还承载执行器的出网代理，按请求行区分（T06） | 网关令牌（放在 API key 位置），并绑定调用方 UID | T05 |
| `127.0.0.1:5757` | HTTP + SSE | LISA Web 界面与 API（LISA 自己监听） | 见 T11 §4.11 | LISA |
| `127.0.0.1:5900` | RFB | 远程查看（仅 `gui` profile） | 默认开启密码认证，见 T13 | T13 |
| vsock 端口 7790 | 握手后为 HTTP | 宿主通道（仅 macOS guest） | 握手核对宿主身份，之后识别为 `host` | T04 §4.10、T14 |

`viewer.sock` 在 v0.2.0 **默认关闭**（协调方决定，2026-12-06：它是 0666、不认证的）：部署配置的 `[listen] viewer` 写上套接字路径才开，省略或为空都不开（T04 §4.2）。

### 4.3 端点注册表

“主体”一栏是**允许调用的主体**；未列出的主体一律 403 `forbidden`。请求与响应体的定义在所属模块文档里。

**`viewer` 的例外（v0.2.0，协调方决定，2026-12-06）**：一行列了 `viewer` 还不够，只有处理函数为 `viewer` 脱敏、并已登记脱敏器的行才对它提供服务，其余行对 `viewer` 一律 403 `forbidden`（T04 §4.5）。
v0.2.0 登记的只有 `/v2/health`、`/v2/whoami`、`/v2/audit`（F06 的白名单）、`/v2/approvals` 与 `/v2/approvals/{id}`（F04 §5.4）、`/v2/services`（每个服务只有名称、是否关键与状态，#266）；
下表其余列了 `viewer` 的行（变更、代际、harness、模型、用量、事件）在登记脱敏器之前对它都是 403。§2.3 的 viewer 一栏同样以此为准。

| 方法 | 路径 | 主体 | 作用 | 模块 |
|---|---|---|---|---|
| GET | `/v2/health` | 全部 | 存活、版本、是否处于紧急停止 | T04 |
| GET | `/v2/whoami` | 全部 | 返回被识别成的主体 | T04 |
| GET | `/v2/posture` | operator、host、harness、tool、kernel | 姿态报告 | T07 |
| POST | `/v2/sessions` | harness | 创建会话并签发信封；按 `client_ref` 幂等 | T04 / T03 |
| GET | `/v2/sessions` | operator、host | 列出会话 | T03 |
| POST | `/v2/sessions/claim` | harness | 按工具入参摘要或 argv 认领一次调用（钩子与垫片拿不到调用 ID 时用） | T11 / T03 |
| GET | `/v2/sessions/{id}` | harness、operator、host | 会话与信封状态 | T03 |
| POST | `/v2/sessions/{id}/authorize` | harness | 对一次工具调用做授权判定 | T02 / T03 |
| POST | `/v2/sessions/{id}/outcomes` | harness | 上报一次调用的结果与证据 | T03 |
| POST | `/v2/sessions/{id}/taint` | harness | 标记会话读入了不可信内容 | T03 |
| POST | `/v2/sessions/{id}/close` | harness、operator | 关闭会话，作废信封 | T03 |
| POST | `/v2/exec` | harness、operator | 经执行器运行命令，NDJSON 流式返回 | T06 |
| POST | `/v2/exec/{id}/signal` | harness、operator | 向运行中的命令发信号 | T06 |
| GET | `/v2/approvals` | operator、host、harness（仅自己会话）、viewer | 列出待确认事项；支持 `since_rev`、`wait_seconds` 长轮询 | F04 / T04 |
| GET | `/v2/approvals/{id}` | 同上 | 详情，含参数摘要与差异；支持 `wait_seconds` | F04 / T04 |
| POST | `/v2/approvals/{id}/decide` | operator、host | 批准或拒绝，须回传摘要（调用：T02 §4.12 的 `approval_digest`；变更：T08 §4.5 的变更摘要） | F04 / T04 |
| POST | `/v2/approvals/{id}/cancel` | harness（仅自己会话）、operator、host | 撤销尚未决定的事项（例如等待它的钩子已超时） | F04 |
| POST | `/v2/approvals/{id}/signed-decide` | operator、host、harness（仅自己会话） | 提交已登记设备签名的决定；凭据是签名，调用方只是信使（推迟到 v0.4，F04 §10 第 5 条） | F04 |
| GET、POST | `/v2/approvers` | operator、host | 列出、登记审批设备（推迟到 v0.4，F04 §10 第 5 条） | F04 |
| POST | `/v2/approvers/{id}/revoke` | operator、host | 吊销审批设备（推迟到 v0.4，F04 §10 第 5 条） | F04 |
| POST | `/v2/changes` | harness、operator | 提出变更 | T08 |
| GET | `/v2/changes`、`/v2/changes/{id}` | harness、operator、host、viewer | 查询变更 | T08 |
| POST | `/v2/changes/{id}/preview` | harness、operator | 预览差异与校验结果 | T08 |
| POST | `/v2/changes/{id}/apply` | harness、operator | 应用已放行或已批准的变更 | T08 |
| POST | `/v2/changes/{id}/withdraw` | 提出者、operator | 撤回 | T08 |
| GET | `/v2/generations`、`/v2/generations/{n}` | 全部（tool 除外） | 代际列表与详情 | T08 |
| GET | `/v2/generations/{a}/diff/{b}` | 同上 | 两代差异 | T08 |
| POST | `/v2/generations/rollback` | operator、host | 直接回滚到指定代际 | T08 |
| POST | `/v2/generations/{n}/pin`、`/unpin`、`/mark-good` | operator、host | 固定、取消固定、标记良好 | T08 |
| GET | `/v2/harness` | 全部（tool 除外） | 按 harness 部件列出当前能力 | T08 |
| GET | `/v2/secrets` | operator、host | 列出密钥名称，**永不返回值** | T05 |
| PUT | `/v2/secrets/{name}` | operator、host | 录入或替换密钥 | T05 |
| DELETE | `/v2/secrets/{name}` | operator、host | 删除密钥 | T05 |
| POST | `/v2/secrets/load` | host | 宿主批量注入密钥，只放内存不落盘（macOS、Android） | T05 / T14 / T16 |
| GET | `/v2/models/providers`、`/v2/models/routes` | harness、operator、host、viewer | 服务商与路由（不含密钥） | T05 |
| POST | `/v2/models/probe` | harness、operator、host | 对某个服务商做连通性探测 | T05 |
| GET | `/v2/usage` | harness、operator、host、viewer | 用量与预算 | T05 |
| GET | `/v2/audit` | operator、host、harness（仅自己会话）、viewer（脱敏） | 查询审计；支持 `after_seq`、`wait_seconds` 长轮询 | T03 / F06 |
| POST | `/v2/audit/export` | operator、host | 导出审计 | T03 |
| GET | `/v2/services` | operator、host、viewer | 被监督进程的状态 | T04 |
| POST | `/v2/services/{name}/restart` | operator、host | 重启某个被监督进程 | T04 |
| POST | `/v2/stop-all` | operator、host | 紧急停止 | T04 |
| POST | `/v2/resume` | operator、host | 解除紧急停止 | T04 |
| GET | `/v2/events` | operator、host、viewer | 事件流（NDJSON）：待确认事项、紧急停止、代际切换。可选，M3；没有它时客户端用长轮询 | T04 |
| * | `/v1/tasks…` | operator、harness | v0.1 任务接口 | T03 |

补充约定：

- 长轮询参数 `wait_seconds` 上限 25（守护进程单连接读超时为 30 秒）。
- `GET /v2/posture` 的 `report` 字段（原始探测细节）只返回给 operator 与 host。viewer 暂不能读 `/v2/posture`（403）：
  viewer 监听口不认证，按协调方对 viewer 的决定，没有脱敏器（#300）就不给它端点；精简视图里也有挂载点与边界信号的观测值（#313 评审）。
- 状态卷的导出与导入只能离线进行（`andromeda state export|import`，需要 root），没有对应端点（T10、F07）。

模型网关在 `127.0.0.1:7780` 上的路径（`/anthropic/…`、`/openai/…`、`/gemini/…`、`/compat/<provider>/…`，
以及 LISA 上游改动 L3 落地前使用的 `/compat/_auto/…` 与模型别名 `@<provider>/<model>`）见 T05，它们不属于控制接口。

### 4.4 错误

统一响应体：`{"error": "<码>", "message": "<人可读>", "details": {…}}`。`details` 可省略。

| HTTP | 码 | 含义 |
|---|---|---|
| 400 | `bad_request` | 请求格式错误、ID 不合法、未知字段 |
| 401 | `principal_unknown` | 无法识别调用方主体 |
| 403 | `forbidden` | 该主体无权调用此端点 |
| 403 | `ring0_immutable` | 变更触及 Ring 0 |
| 403 | `exec_not_authorized` | `/v2/exec` 引用的调用没有放行判定（T06） |
| 403 | `host_managed` | 该平台的密钥由宿主应用管理，guest 内不能录入或删除（F01、T05） |
| 404 | `not_found` | 资源不存在 |
| 404 | `generation_unknown` | 点名的代际不存在或已被清理（`POST /v2/generations/rollback` 的目标，`POST /v2/generations/{n}/pin`、`/unpin`、`/mark-good` 的 `n`，T08 §4.10–§4.11）；客户端据此与没有这条路由的 404 区分 |
| 409 | `already_exists` | 资源已存在 |
| 409 | `revision_conflict` | v0.1 任务的乐观并发冲突；也用于待确认事项已不在待定状态 |
| 409 | `generation_conflict` | 变更基于的代际已不是当前代际 |
| 409 | `approval_digest_mismatch` | 批准时回传的摘要与待确认事项不符 |
| 409 | `nothing_to_roll_back` | 回滚的目标就是当前代际，或覆盖与当前代际相同（`POST /v2/generations/rollback`，T08 §4.10） |
| 409 | `drift_pending` | 有尚未收编或还原的管线外修改，生效与回滚都先等它处理（`POST /v2/changes/{id}/apply`、`POST /v2/generations/rollback`，T08 §4.8、T08-13） |
| 409 | `recovery_pending` | 另一次生效的日志还在：它正在结算，或上一次生效中断了。稍后再试；一直如此时由下次启动恢复（同上两个端点，T08 §4.8 第 8 步） |
| 422 | `invalid_task` | 沿用 v0.1 |
| 422 | `invalid_change` | 变更未通过校验 |
| 422 | `approval_required` | 该操作需要先获批准 |
| 422 | `secret_missing` | 引用的密钥不存在 |
| 422 | `provider_unknown` | 未注册的服务商 |
| 422 | `posture_violation` | 当前姿态不允许该操作 |
| 422 | `action_mismatch` | 实际要执行的动作与已放行的动作不一致（T06） |
| 422 | `authorization_stale` | 放行判定已超过执行时限（T06） |
| 422 | `package_failed` | 软件包步骤失败，没有生效（`POST /v2/changes/{id}/apply`、`POST /v2/generations/rollback`，T08-10） |
| 429 | `budget_exhausted` | 预算用尽 |
| 429 | `limit_exceeded` | 数量上限（会话数、待定事项数等），与预算无关（T03） |
| 503 | `stopped` | 处于紧急停止状态 |
| 503 | `sandbox_unavailable` | 没有可用的沙箱后端且不允许降级 |
| 503 | `tool_home_unavailable` | 工具账户的家目录不能用：`details.reason` 为 `missing`、`not_a_directory`、`wrong_owner`、`insecure_mode` 或 `unreadable`（T06 §4.12.2，发布项 57）。重试解决不了，要运维人员按原因处理（`andromeda doctor` 的 `tool_home` 一项给出出路） |
| 503 | `apply_unavailable` | 已批准的变更暂时无法生效：生效组件未接线或内核部件未就绪；变更保持 `approved`，可稍后重试（T08）。`details.reason` 为 `not_wired` 或 `components_not_ready`；`details.part` 可选：只有某一类变更无法生效时给出（如 `packages`） |
| 503 | `storage_unavailable` | 状态卷不可写（例如磁盘满），拒绝一切会产生审计的操作（T03、T04 §4.12） |
| 500 | `internal_error` | 内部错误 |

**授权判定不是错误**：`/authorize` 对拒绝也返回 200，判定结果在响应体的 `effect` 里。

模型网关（`127.0.0.1:7780`）另有一组只在网关上出现的码，响应体按各服务商的错误格式包装，便于 LISA 的 SDK 正常处理：
`gateway_busy`（503）、`upstream_unavailable`（502）、`address_filtered`（502）、`upstream_timeout`（504）、
`upstream_auth_failed`（透传上游的 401 或 403）。定义见 T05。

## 5. 标识符与格式

| 标识 | 格式 | 示例 |
|---|---|---|
| 会话、调用、信封、变更、待确认事项、capability、任务 | UUID v4，小写带连字符 | `7979a783-3202-4c37-81e0-5504bb5f6049` |
| 代际号 | 十进制正整数，从 1 起单调递增 | `17` |
| 密钥名 | `^[a-z][a-z0-9_]{0,63}$` | `anthropic_api_key` |
| 服务商 ID | `^[a-z][a-z0-9-]{0,31}$` | `openrouter` |
| 工具名、技能名、服务名 | `^[a-z][a-z0-9_]{0,63}$` | `repo_digest` |
| 审计序号 | 十进制，从 1 起，全局单调 | `48213` |

配置与清单用 **TOML**（给人和 LISA 编辑），线上与持久化状态用 **JSON**。每份清单顶部带 `schema = <整数>`。
对外的 JSON Schema 放在 `schemas/v2/`，与 Rust 类型之间要有漂移测试（沿用 v0.1 对 HCM schema 的做法）。

## 6. 环境变量

| 变量 | 默认 | 用途 |
|---|---|---|
| `ANDROMEDA_HOME` | `/var/lib/andromeda` | 状态卷根 |
| `ANDROMEDA_SOCKET` | `/run/andromeda/andromedad.sock` | 控制接口路径 |
| `ANDROMEDA_CONFIG` | `/etc/andromeda/andromedad.toml` | 部署配置 |
| `ANDROMEDA_PROFILE` | `cli` | `cli` 或 `gui` |
| `ANDROMEDA_SESSION` | — | 由 LISA 侧钩子与 MCP 服务器使用的当前会话 ID |
| `ANDROMEDA_LOG` | `info` | 日志级别 |
| `LISA_HOME` | `$ANDROMEDA_HOME/lisa` | 由 `andromedad` 在启动 LISA 时设置 |

v0.1 的 `ANDROMEDA_STATE_DIR`、`ANDROMEDA_TASKD_URL`、`ANDROMEDA_AUTH_TOKEN_FILE`、`ANDROMEDA_LISTEN`
只在 CLI 的本地 store 模式与显式开启的 TCP 兼容监听里继续有效；`ANDROMEDA_AUTH_TOKEN_FILE` 另用于 Android 的令牌模式（T16）。

`ANDROMEDA_SESSION` 只设给单会话的子进程。`lisa serve --web` 同时服务多个会话，**不能**给它设这个变量；
钩子按 `--session` → `ANDROMEDA_SESSION` → LISA 传给钩子的 `SESSION_ID` 映射的顺序确定会话（T10、T11）。

**任何密钥值都不通过环境变量或命令行参数传给 `andromeda` CLI**（v0.1 的规则，继续有效）。
LISA 进程环境里出现的是网关令牌，不是真实 key。

## 7. 审计事件

记录格式（一行一条 JSON，追加写入 `kernel/audit/`，轮转与校验见 T03）：

```json
{"v":1,"seq":48213,"ts":"2026-12-03T15:04:05.123Z","prev":"<上一条记录的 sha256，十六进制>",
 "kind":"call.authorized","principal":"harness","session":"…","call":"…",
 "summary":"execute: cargo test","data":{"effect":"allow","risk":"l1_sandboxed"}}
```

`prev` 把记录串成哈希链，用于发现截断或篡改；它不防拥有 root 的管理员。

事件名注册表（新增事件名要改这里）：

| 事件名 | 何时 | 模块 |
|---|---|---|
| `daemon.started`、`daemon.stopping` | 守护进程启动、停止 | T04 |
| `posture.determined` | 启动时或姿态变化时 | T07 |
| `session.created`、`session.closed`、`session.tainted`、`session.resigned` | 会话生命周期；`resigned` 为重签信封：姿态或代际变化之后（T03-8），或会话范围的审批把它的授权加进信封之后（T03-16） | T03 |
| `session.index_rebuilt` | 会话的调用索引附属文件与内核持有的哈希不符，已从验过的日志重建，会话照常服务（`data`：`session`、`count`（启动以来该会话第几次）、`reason`、`blocks`）；架构变更，协调方 2026-12-13 批准 | T03 |
| `call.authorized` | 每次授权判定（放行、拒绝、需确认都记） | T02 / T03 |
| `call.outcome` | 调用结果上报 | T03 |
| `exec.started`、`exec.finished`、`exec.rejected` | 执行器启动、结束一个进程，或拒绝一次执行请求 | T06 |
| `approval.requested`、`approval.decided`、`approval.expired`、`approval.cancelled` | 待确认事项 | T04 / F04 |
| `approver.added`、`approver.revoked` | 审批设备登记与吊销（M5） | F04 |
| `change.proposed`、`change.rejected`、`change.applied`、`change.withdrawn` | 变更管线 | T08 |
| `change.refused` | 一个已解析的变更请求在成为变更之前被拒（`POST /v2/changes` 的所有拒绝：环 0、路径、校验、基础代际已过时、待定上限、提出者的会话不对）：在回答拒绝之前同步写入，写不进去就答 503 `storage_unavailable`，每个被拒请求恰好一条；主体与 `session` 是提出者的（harness 只在会话确是它自己的打开会话时）；`data = {"proposer", "session", "tainted", "code", "paths_count", "ring", "paths"}`，`code` 为拒绝的码（纯字符串），`ring` 只在 `ring0_immutable` 时为 `"ring0"`、否则 `null`，`tainted` 取自 harness 自己的会话（operator 为 `false`，内核自己的提议为 `true`），`paths` 至多 8 条（`<域>:<路径>`，反斜杠、控制字符与隐藏或重排文字的字符转义——后者是与 CLI 共用的 `andromeda_core::text::is_invisible`，见 T08 §4.5——每条至多 256 字符、不切开转义），`paths_count` 为请求里的真实条数，被拒的 `rollback_to` 的目标写在顶层 `generation`；不含内容与内容摘要。解析不了的请求体（400、`body_too_large`）不写（T08 §4.5）；架构变更，协调方 2026-12-20 批准 | T08 |
| `generation.activated`、`generation.rolled_back`、`generation.marked_good`、`generation.pruned` | 代际 | T08 |
| `generation.pinned` | 人经 `POST /v2/generations/{n}/pin` 或 `/unpin` 固定、取消固定一个代际：以调用者的主体在指针改变之前同步写入，写不进去就不改（503 `storage_unavailable`），`data = {"generation", "pinned"}`（`pinned` 为 `true` 固定、`false` 取消固定）；架构变更，协调方 2026-12-14 批准 | T08 |
| `drift.adopted`、`drift.reverted` | 管线之外的修改被收编或被还原 | T08 |
| `secret.set`、`secret.deleted`、`secret.loaded` | 密钥变更或宿主注入（只记名称） | T05 |
| `audit.exported`、`audit.pruned` | 审计导出、按保留策略清理 | T03 |
| `safe_mode.entered`、`safe_mode.cleared` | 进入、解除安全模式 | T04 / F07 |
| `state.exported`、`state.imported` | 状态卷离线导出、导入 | F07 |
| `packages.replayed` | 换镜像后按 `packages.toml` 重装软件包 | T12 / F07 |
| `model.request` | 每次模型请求的元数据（服务商、模型、用量、状态），**不含内容** | T05 |
| `budget.exceeded` | 预算拦截 | T05 |
| `token.revoke_failed` | 网关令牌的吊销三次尝试（间隔 0、100、500 ms）都没写进盘（`data`：`what` 为 `start`、`lisa`、`heartbeat` 或 `all`，只吊销一个令牌时有 `id`，`error`；主体 `kernel`）：吊销在内存里已生效，下一次启动会再作废每个 LISA 与心跳令牌（T05 §4.6.2） | T05 |
| `service.started`、`service.exited`、`service.restarted` | 被监督进程 | T04 |
| `service.restart_requested` | 人经 `POST /v2/services/{name}/restart` 请求重启：以调用者的主体同步写入，`data = {"service"}`；真正的重启仍由监督器记 `service.restarted` | T04 |
| `stop_all`、`resume` | 紧急停止与恢复 | T04 |
| `rescue.invoked` | 使用了救援入口 | T10 |
| `volume.migrated` | 状态卷 schema 迁移 | T03 |

## 8. Rust 工程约定

沿用 v0.1 的全部约定（见 [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)），并补充：

- **`unsafe_code = "forbid"` 继续全仓生效。** 需要系统调用的地方用提供安全封装的 crate。
  进程降权与施加沙箱**不使用** `pre_exec`（它是 unsafe），而是用“沙箱启动器”模式：
  先启动 `andromeda-sandbox`，由它对自身施加限制后再 `exec` 目标程序（见 T06）。
- 不可信输入的类型一律 `#[serde(deny_unknown_fields)]`。
- 每个对外的线上格式都有 golden 测试锁定完整序列化结果（沿用 `andromeda-taskd/src/wire.rs` 的做法）。
- 持久化内容与线上格式分开定义：处理函数只序列化 wire 层的 DTO。
- 公开的可失败函数写明出错条件。
- `andromeda` CLI 继续不引入 HTTP 客户端 crate（它只需要对 UNIX socket 说 HTTP/1.1）。
  允许它新增 TUI、补全、打包与信号处理所需的依赖（候选见 T10 §4.7 与 T11 §4.5），同样要过 `cargo deny`。
  `andromedad` 可以引入 HTTP 客户端与 TLS（模型网关需要），TLS 用纯 Rust 实现并使用系统信任根。
- 新依赖需要兼容 Apache-2.0，并通过 `cargo deny`。
- 每条安全声明配一条对抗性回归测试（v0.1 评审的教训）。

## 9. 文档与工作项约定

### 9.1 模块文档的固定章节

技术模块：目的与范围 → 依赖关系 → 现状 → 设计（数据结构、接口、关键流程、失败路径、并发与持久化、
性能预算、安全考量、平台差异）→ 配置项 → 测试计划 → 工作分解 → 完成定义 → 未决问题。

功能模块：用户故事与范围 → 前置条件 → 用户可见行为 → 端到端流程 → 状态与数据 → 失败与边界 →
平台差异 → 验收用例 → 涉及的技术模块与工作项 → 未决问题。

### 9.2 工作项

- 编号 `<模块>-<序号>`，例如 `T05-3`。功能模块的工作项不另编号，只引用技术模块的工作项。
- 每个工作项写明：内容、依赖的工作项、所属里程碑（M0–M5）、粗略估时（人日）。
- 估时没有历史速度数据支撑，只用于排序。
- 验收门编号（`G-A1` 等）见 [路线图 §4](../04-roadmap.md)。

### 9.3 陈述的分级

文档里的陈述要能分清是哪一种：**现状**（给出文件路径）、**设计**（本文档的提案）、
**待核实**（关于第三方平台或 LISA 的、没有在代码里核对过的说法）、**目标值**（没有实测的预算）。

## 10. 里程碑与模块的对应

| 模块 | M0 | M1 | M2 | M3 | M4 | M5 |
|---|---|---|---|---|---|---|
| T01 核心契约 | 设计评审 | 实现 | 扩展 | | | |
| T02 策略 | | 实现 | 三环与污点 | | | |
| T03 运行时与存储 | | 实现 | | | | |
| T04 守护进程 | | 实现 | 确认代理 | 宿主通道 | | |
| T05 网关与密钥 | | 实现 | | | | |
| T06 执行器 | | Linux | | | FreeBSD、Android | |
| T07 环境与姿态 | | Linux | | | FreeBSD、Android | |
| T08 脚手架与能力仓 | | 出厂脚手架 | 实现 | 界面面板 | | |
| T09 MCP 服务器 | | 最小集 | 完整 | | | |
| T10 CLI 与 console | | setup、keys、doctor、gate | console、gen、rescue | | | |
| T11 LISA 集成 | 对接验证 | 实现 | Improve 桥接 | | 多平台 | |
| T12 Linux 镜像 | 测量环境 | `cli` 镜像 | | `gui` 与 VM 镜像 | | 发布 |
| T13 图形桌面与 Console | 显示栈实测 | | | 实现 | | |
| T14 macOS 应用 | | | | 实现 | | 发布 |
| T15 FreeBSD | | | | | 实现 | 发布 |
| T16 Android | | | | | 实现 | 发布 |
| T17 测试、CI 与发布 | 足迹脚本、CI 卫生 | 验收门 | 验收门 | 验收门 | 验收门 | 发布流水线 |
| T18 仓库改造 | 实施 | | | | | |
