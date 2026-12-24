# 02 · v0.2 目标架构

> 状态：提案。依赖 [README 决策表](./README.md#需要你确认的决策) 中 D1–D9 的确认；
> 文中每处取了默认值的地方都标了对应的决策编号。
> 评审依据见 [01](./01-design-and-tech-review.md)。

## 1. 一句话与设计原则

**Andromeda v0.2 是一台给 agent 用的轻量机器：LISA 负责“想”和“做”，Andromeda 负责“能不能做、
在哪做、用谁的钥匙做、做错了怎么退回去”。**

沿用的原则（来自 v0.1，继续有效）：

1. 模型输出永远是不可信输入；授权、状态转换、执行、验证、持久化由确定性代码负责。
2. 把约定变成机制：安全属性靠类型、UID、内核强制，不靠文档。
3. 姿态可观测：实际生效的防护等级要能被查询，而不是被假设。
4. 没有实测就不承诺。

新增的原则：

5. **机器即沙箱，钥匙不进沙箱。** 工作区内的文件和进程默认放行；密钥、出网、花费、对外副作用、
   自修改是真正的闸门。
6. **改系统是事务。** 任何能力变更都有提案、校验、快照、生效、验证、回滚六步，没有“直接写进去”。
7. **人控面与 agent 工作面分离。** 批准、密钥录入、紧急停止不能出现在 agent 能合成输入的界面上。
8. **一个 userland，多种封装。** 平台差异收敛在适配层，不在上层分叉。
9. **不 fork LISA。** 只通过它已有的集成面（环境变量、插件、钩子、MCP、HTTP 契约）和上游改动对接。

## 2. 总体分层

```text
┌────────────────────────────────────────────────────────────────────────┐
│ 人控面  Human Control Plane                                            │
│ andromeda CLI / console TUI · 宿主原生界面（macOS、Android）· 远程通道  │
├────────────────────────────────────────────────────────────────────────┤
│ LISA —— 内置助手，也是默认 harness                                      │
│ 循环 · 上下文与压缩 · 记忆与 SOUL · 技能 · 子代理 · 任务 · 通道 · 心跳  │
├───────────────────────────┬────────────────────────────────────────────┤
│ Harness 基底（脚手架）     │ agent 工作面                               │
│ 部件目录约定 · 清单 schema │ 工作区 · 工具进程 · 可选图形桌面           │
│ 能力仓与代际 · 变更管线    │ （UID `agent`，受执行器约束）              │
├───────────────────────────┴────────────────────────────────────────────┤
│ 信任内核  Trust Kernel（Rust，守护进程 andromedad）                     │
│ 策略 · capability 签发 · 执行器 · 密钥代理 · 模型网关 · 审计 · 确认代理 │
├────────────────────────────────────────────────────────────────────────┤
│ 平台适配层                                                              │
│ 进程监督 · 沙箱后端 · 环境探测 · 密钥存储 · 显示                        │
├────────────────────────────────────────────────────────────────────────┤
│ Linux 容器 / Linux VM · FreeBSD · Android · macOS 宿主（经 VM）         │
└────────────────────────────────────────────────────────────────────────┘
```

与 v0.1 架构图的关系：v0.1 的 “Intent → Policy → Capability Broker → Runtime → Executor → Verifier →
Audit” 链条整体下沉为信任内核；v0.1 缺失的 Planner 与模型运行时由 LISA 承担；
硬件探测与 HCM 那条支线被环境探测取代。

## 3. 三环可变性模型（D7）

定位 B 要求“通过与 Lisa 对话修改系统所有能力”。为了让这句话成立而不毁掉安全模型，
把系统分成三环，按环规定“谁能改、怎么改、怎么退”。

| 环 | 内容 | 对话能否修改 | 生效条件 | 回滚 |
|---|---|---|---|---|
| **Ring 0 信任内核（机制）** | 策略引擎、capability 签发与密钥环、执行器的隔离强制、密钥代理、审计日志、代际与回滚机制、确认代理 | **不能** | 只随版本发布更新（签名校验的镜像或软件包） | 版本回退 |
| **Ring 1 基底配置（规则与参数）** | 策略内容（拒绝路径、出网白名单、预算）、默认权限模式、模型路由、循环与压缩参数、主体映射 | 能提出修改 | 收紧自动生效；**放宽必须经人控面带外确认** | 代际回滚 |
| **Ring 2 能力（内容）** | 工具、技能、子代理、钩子、记忆、日程、通道、界面面板、常驻服务、系统软件包 | 能自由增删改 | 不含可执行代码、不新增出网、不引用新凭据的，自动生效；否则需确认 | 代际回滚 |

三条补充规则：

- **污点会话规则。** 一个会话读入过不可信内容（网页、邮件、陌生仓库、第三方 MCP 输出）之后，
  它提出的任何 Ring 1 修改和任何带可执行代码的 Ring 2 修改，一律需要人工确认。
  这是防“提示注入 → 持久化自修改”的主要防线。
- **对话坏了也能修。** 一次糟糕的修改可能让 LISA 连不上任何模型，于是无法通过对话修复。
  因此必须有不依赖 LISA 的恢复路径：`andromeda gen rollback`、启动连续失败后自动回到上一个
  已知良好代际、以及 `andromeda rescue`（见 §9）。
- **Ring 0 不是禁区，只是不走模型通道。** 高级用户仍可以自行构建并安装修改过的内核，
  那是一次软件更新，不是一次对话。

## 4. Harness 基底：脚手架

定位 B 里的“基础库脚手架”在这里的含义是：**harness 的每个部件在磁盘上有固定位置、固定清单格式、
固定的修改入口**，而不是在 Andromeda 里重新实现一套 agent 循环（理由见 [01 §7](./01-design-and-tech-review.md)）。

### 4.1 两个域，一个视图

LISA 已经有自己的主目录布局和文件格式（技能、记忆、SOUL、通道、MCP、心跳、任务）。
重新发明一套会造成两份真相。所以：

- **LISA 域**（`LISA_HOME`）：人格、记忆、技能、会话、任务、通道。格式以 LISA 为准。
- **Andromeda 域**（`ANDROMEDA_HOME/harness/`）：系统级工具、常驻服务、软件包、界面、模型路由、策略内容。
- **代际同时快照两个域的配置部分**（不含会话与密钥），一次回滚覆盖两边。
- `andromeda harness describe` 给出统一视图：按文章的部件分类列出当前生效的全部能力及其来源。

```text
$ANDROMEDA_HOME/
├── harness/
│   ├── harness.toml          # Ring 1：默认权限模式、预算、循环与压缩参数
│   ├── models/
│   │   ├── providers.toml    # provider 注册表（端点、协议族），不含密钥
│   │   └── routes.toml       # 用途 → 模型 的路由
│   ├── policy/               # Ring 1：拒绝路径、出网白名单、放行规则
│   ├── tools/<name>/tool.toml
│   ├── services/<name>.toml  # 由 andromedad 监督的常驻进程
│   ├── ui/                   # 面板、菜单、启动项声明
│   └── packages.toml         # 声明式系统软件包集合
├── generations/              # 代际快照与当前指针
├── audit/                    # 追加式审计日志
└── secrets/                  # 仅信任内核可读
$LISA_HOME/                   # skills/ plugins/ memory/ soul/ mcp.json channels.json heartbeat.json …
```

### 4.2 文章部件到脚手架的映射

| 文章部件 | 运行时归属 | 落盘位置 | 对话修改入口 |
|---|---|---|---|
| Agent 循环与参数 | LISA | `harness.toml`（注入为 LISA 启动参数） | Ring 1 变更 |
| 工具 | LISA 内置 + Andromeda 工具（经 MCP 暴露） | `harness/tools/` | Ring 2 变更 |
| 上下文压缩 | LISA | `harness.toml` | Ring 1 变更 |
| 会话 | LISA | `LISA_HOME/sessions/` | 不属于能力，不进代际 |
| 记忆 | LISA | `LISA_HOME/memory/`、`soul/` | LISA 自有工具（SOUL 自带 git 历史） |
| 技能 | LISA | `LISA_HOME/skills/` | Ring 2 变更，或 LISA Improve |
| 子代理 | LISA | LISA 配置 | Ring 2 变更 |
| 钩子 | LISA 执行，Andromeda 提供策略门钩子 | LISA 插件目录 | Ring 2 变更；策略门钩子属 Ring 0，不可移除 |
| 计划模式与权限 | LISA Warden（内层）+ Andromeda 策略（外层） | `harness/policy/` | Ring 1 变更 |
| 通道网关 | LISA | `LISA_HOME/channels.json` | Ring 2 变更（新增出网，需确认） |
| 心跳与日程 | LISA 执行，andromedad 定时触发 | `LISA_HOME/heartbeat.json` | Ring 2 变更 |
| 模型接入 | Andromeda 模型网关 | `harness/models/` | Ring 1 变更；密钥只走人控面 |
| 界面 | Andromeda | `harness/ui/` | Ring 2 变更 |
| 系统软件包与服务 | Andromeda | `packages.toml`、`services/` | Ring 2 变更（需确认） |

### 4.3 工具清单示例

工具是任意语言写的可执行文件或 MCP 服务器，由清单声明它需要什么。清单决定它被授予什么，
不是它自己运行时去要。

```toml
# harness/tools/repo-digest/tool.toml
name        = "repo_digest"
description = "汇总一个 git 仓库的结构与最近改动"
entry       = { type = "command", argv = ["./repo-digest", "--json"] }
input       = "schema/input.json"          # JSON Schema

[requires]
files   = [{ root = "${workspace}", access = "read" }]
network = []                               # 不出网
secrets = []                               # 不引用任何凭据

[limits]
wall_seconds = 60
memory_mb    = 256
```

这份清单经变更管线生效后，信任内核按 `requires` 签发 capability，执行器按 `limits` 施加限额。
这也回答了 v0.1 遗留的 “capability 由谁签发”：**签发方是信任内核，依据是已生效代际里的清单**，
调用方不再自带 capability。

## 5. 动态层：能力仓与变更管线（定位 C，D2）

> 定位 C 的原文没有写完。本节按“用户可在 harness 基底上于运行时增删改能力，
> 无需重建镜像或重启机器”来设计。若原意不同，这一节需要调整。

### 5.1 变更管线

```text
LISA 提出 ChangeSet ──► 校验 ──► 策略判定 ──► [人工确认] ──► 写入新代际
                                                                  │
            审计记录 ◄── 保留 / 自动回滚 ◄── 验证 ◄── 原子切换 ◄──┘
```

1. **提案。** LISA 调用 `andromeda` MCP 服务器的 `change.propose`，提交 ChangeSet：文件集合、清单、
   修改理由、目标环。
2. **校验（确定性）。** schema、路径约束（只能写进脚手架内的相对路径）、环的归类、是否含可执行内容、
   是否新增出网或凭据引用、嵌入密钥扫描、能力包签名（若来自外部）。
3. **策略判定。** 按 §3 的规则得出放行、需确认或拒绝。会话的污点状态是输入之一。
4. **确认。** 需确认的变更进入人控面的待办，展示差异和影响，由人在带外界面批准。
5. **应用。** 写成一个新代际（暂存），以“比较并交换当前代际号”的方式原子切换。
   基于旧代际提出的提案在代际已变化时作废，需要重新预览。
6. **验证。** 运行清单声明的自检（工具的 `--selftest`、服务的就绪探针、模型路由的连通性探测）。
   失败则自动回到上一代际。
7. **记录。** 审计事件包含 ChangeSet 摘要、提出者、会话、污点状态、前后代际号。

这套语义与 LISA 的 Improve（ChangeSet 摘要、`baseProfileVersion` 比较并交换、应用、回滚）是同一个模式，
有意保持一致，便于后续把 Improve 的系统级变更委托给能力仓（LISA 侧改动 L5，见 §6.4）。

### 5.2 代际

- 一个代际 = 两个域配置部分的不可变快照 + 元数据（来源 ChangeSet、时间、验证结果、是否标记为良好）。
- `andromeda gen list | show | diff | rollback | pin`。
- 启动时若当前代际连续失败达到阈值，自动回退到最近一个标记为良好的代际。
  这沿用了 v0.1 可靠性研究里的 “mark-good / last-known-good” 语义，只是对象从 OS 部署换成了能力集合。
- 保留策略：按数量和时间清理，被固定的代际不清理。
- 代际不包含：密钥、会话内容、工作区文件、审计日志。

### 5.3 生效方式

目标是不重启机器、尽量不重启进程：LISA 已支持系统提示按指纹热重载（技能、记忆、SOUL 变化在会话中途生效）；
MCP 工具列表变更通过协议通知；常驻服务由 andromedad 按清单增删；系统软件包变更通过执行器以
`system_change` 动作执行并需确认。验收目标是“变更在 5 秒内对下一轮对话可见”（目标值，待实测）。

## 6. LISA 融合方案（定位 E）

### 6.1 进程与主体

同一台机器上至少三个 UID，各自只能做自己该做的事：

| 主体 | UID | 运行什么 | 能访问 | 不能访问 |
|---|---|---|---|---|
| 信任内核 | `andromeda` | `andromedad`（策略、网关、密钥代理、监督、审计） | 密钥、审计、代际、全部控制接口 | — |
| Harness | `lisa` | `lisa serve --web`（由 andromedad 监督） | `LISA_HOME`、工作区、网关令牌、Andromeda 的 harness 接口 | 真实模型 key、Ring 0、确认接口 |
| 工具 | `agent` | 所有由模型驱动的命令与工具进程、图形桌面 | 工作区、被授予的 capability | `LISA_HOME`、密钥、LISA 与 andromedad 的控制接口 |
| 操作员 | 人的登录 UID 或宿主应用 | console、CLI、宿主原生界面 | 确认接口、密钥录入、紧急停止 | — |

这直接解决了 [01 §6.2](./01-design-and-tech-review.md) 的 L-R1（工具冒充机主）和 L-R6（工具读走 key），
也满足 [01 §4.5](./01-design-and-tech-review.md) 的三主体要求。
`andromedad` 的控制接口改为 UNIX socket，按对端凭据识别主体；回环 HTTP 只保留给必须走 TCP 的客户端，
并按主体发放不同令牌。

在不允许多 UID 的平台上（部分容器平台强制任意 UID、Android 单应用单 UID）无法做到这种分离，
此时系统以**降级姿态**运行并如实报告（§8.3）。

### 6.2 集成缝（全部不需要 fork）

| 缝 | 机制 | LISA 现状 |
|---|---|---|
| 进程监督 | andromedad 以 `lisa` UID 启动并守护 `lisa serve --web`；心跳由 andromedad 定时调用 `lisa heartbeat run` | 可用；LISA 自身不带 systemd 单元，正好由 Andromeda 负责 |
| 模型流量 | 设置 `ANTHROPIC_BASE_URL`、`OPENAI_BASE_URL`、`GEMINI_BASE_URL`、`LISA_BASE_URL` 指向本机模型网关，API key 位置填网关令牌 | 前三者与通用兜底可用；预设 provider 的地址写死，需上游改动 L3 |
| 工具门控 | Andromeda 提供一个 LISA 插件，注册 PreToolUse 钩子调用 `andromeda gate`（退出码 2 即阻断）、PostToolUse 钩子上报结果与证据 | 可用，已复核 |
| 系统能力 | 插件内注册 `andromeda mcp serve`，向 LISA 暴露 `change.*`、`gen.*`、`harness.describe`、`exec`、`task.*` 等工具 | 可用（LISA 的 MCP 客户端读 `mcp.json`） |
| 系统技能 | 插件内带一组技能，教 LISA 如何查看、修改、回滚本系统 | 可用 |
| 界面 | Andromeda 的 Console 直接使用 LISA 的 Web 界面与 HTTP/SSE 契约，再叠加 Andromeda 自己的面板 | 可用（OpenAPI 契约有版本头） |
| 数据位置 | `LISA_HOME` 指到 Andromeda 状态卷内 | 可用 |
| 版本固定 | 镜像内固定 LISA 版本与 Node 版本（Node 24 LTS），升级走代际 | — |

### 6.3 两层策略的分工

| LISA Warden 类别 | Andromeda 风险级 | 默认决策（可丢弃姿态下） |
|---|---|---|
| read、self、draft | L0 / L1 | 放行 |
| write、delete（工作区内） | L1 | 放行，记审计 |
| exec | L2 | 放行：可丢弃姿态下由机内沙箱满足（§8.2）；经执行器，受限额 |
| network | L3 | 白名单内放行，白名单外询问 |
| send、publish | L3 | 每次确认 |
| purchase、credential | L3 | 永远交还给人（与 Warden 的不变量一致） |
| 对 Ring 1、Ring 2 的修改 | 新增动作类 `harness_change` | 按 §3 |

规则：**两层都放行才执行，任一层拒绝即拒绝。** Andromeda 层靠 UID、执行器和网关强制，
LISA 的配置无法绕过；Warden 层负责对话里的询问体验。这张表要落成两边共用的表驱动测试，防止漂移。

### 6.4 需要 LISA 上游配合的改动（D9）

| # | 改动 | 没有它时的退路 |
|---|---|---|
| L1 | 新增面向宿主嵌入的 edition（暂名 `andromeda`）：允许 exec 但交给宿主执行器；关闭 Mac 专属能力；不信任回环 | 用 `mac` edition 加外部约束，L-R1 只能靠 UID 与网络隔离兜住 |
| L2 | 执行后端可替换：bash、写文件等副作用可委托外部执行器，或至少支持禁用内置工具改用 MCP 工具 | 钩子门控 + 让 LISA 以受限模式运行，粒度较粗 |
| L3 | 预设 provider 的 base URL 可覆盖，或提供统一的“网关模式”开关 | 这些 provider 统一走 `LISA_BASE_URL` 兜底，由网关按模型名前缀分发 |
| L4 | Web 服务支持强制令牌或 UNIX socket 监听（即使回环也要鉴权） | 靠 UID 与端口访问控制 |
| L5 | Improve 的类型扩展到系统级，并把应用动作委托给能力仓；先确认已应用能力确实被加载 | 系统级变更只走 `andromeda` MCP 工具 |
| L6 | 精简发行变体（去掉美术与音乐资源）并补上足迹实测表 | 镜像里手工裁剪 |
| L7 | 在 Linux arm64、FreeBSD、Android（bionic）上的 CI 验证 | 这些平台标为实验性 |
| L8 | 模型请求带会话归属（每个请求附会话头） | 不做会话级模型预算，只靠每日、每月等全局上限（T05） |
| L9 | 钩子覆盖所有运行表面（子代理、心跳、任务、通道），并且**失败即拒绝**：被信号杀死、超时、任何非 0 退出都阻断；不用登录 shell | `gate` 捕获信号并以 2 退出、钩子命令用 `exec` 加绝对路径、登录脚本只读；不经钩子的表面由执行垫片兜底；SIGKILL 是残余风险（[01 L-R13](./01-design-and-tech-review.md)） |
| L10 | 插件里的技能进入技能索引；MCP 工具列表热更新；MCP 图像结果送达模型 | 系统技能放进 `skills/andromeda-*`；工具变更时重启 LISA；截图只能存成文件 |

L1、L4、L9 影响安全姿态，L3、L8 影响模型接入。建议在 M1 结束前至少完成 L1、L3、L9；其余可随 M2–M4 推进。
每条改动的接口提案、验收条件与退路以 [T11 §5](./dev/T11-lisa-integration.md) 为准。

## 7. 模型接入（定位 D）

### 7.1 密钥代理与模型网关

```text
LISA ──(本机，网关令牌)──► 模型网关 ──(TLS，真实 key)──► 模型服务商
                              │
              预算 · 出网白名单 · 计量 · 审计（默认只记元数据，不记内容）
```

- **密钥只存在于信任内核。** 用户通过人控面录入（`andromeda keys add <provider>`，从终端或标准输入读，
  不接受命令行参数传值，沿用 v0.1 “令牌不进 argv” 的做法）。不落进 LISA 的环境、会话、日志，
  也不进入任何 capability、计划或模型上下文。
- **网关是凭据注入的反向代理，不做协议翻译。** LISA 用各家的原生协议访问 `http://127.0.0.1:<端口>/<provider>/…`，
  网关校验调用方令牌、换上真实 key、转发并透传流式响应。LISA 现有的 provider 适配全部保留。
- **新增服务商不需要改代码。** 在 `providers.toml` 加一条（名称、端点、协议族、鉴权头格式）即可，
  这本身是一次 Ring 1 变更，可以通过对话完成；密钥仍只能由人录入。
- **预算。** 按主体和会话限制请求数、token、并发；可选的金额上限依赖用户维护的价格表，默认不启用。
- **不提供托管推理，不内置任何 key。** 没有配置 key 时系统明确提示，不静默降级。

### 7.2 服务商矩阵

| 服务商 | 协议族 | 网关路由 | LISA 侧接法 |
|---|---|---|---|
| Anthropic | Anthropic 原生 | `/anthropic` | `ANTHROPIC_BASE_URL` |
| OpenAI | OpenAI 原生 | `/openai` | `OPENAI_BASE_URL` |
| Google Gemini | Gemini 原生 | `/gemini` | `GEMINI_BASE_URL` |
| xAI | OpenAI 兼容 | `/compat/xai` | 预设（待 L3）或通用兜底 |
| Kimi / Moonshot | OpenAI 兼容 | `/compat/moonshot` | 预设（待 L3）或通用兜底 |
| OpenRouter | OpenAI 兼容 | `/compat/openrouter` | 通用兜底 `LISA_BASE_URL` |
| DeepSeek、通义、智谱、Mistral 等 | OpenAI 兼容 | `/compat/<name>` | 预设（待 L3）或通用兜底 |
| 本地模型（Ollama 等） | OpenAI 兼容 | `/compat/local` | 通用兜底 |

端点地址、鉴权头和模型名以各服务商当前文档为准，放在 `providers.toml` 里而不是写死在代码中。
默认模型不硬编码：首次配置时按用户提供的 key 选一个默认路由，之后可随时改。

### 7.3 各平台的密钥存储

| 平台 | 存储 |
|---|---|
| Linux 容器 / VM | 状态卷内 `secrets/`，属主 `andromeda`，目录 0700、文件 0600；也支持由编排平台以挂载文件或环境变量注入后导入 |
| macOS App | 宿主 Keychain，由宿主应用在启动 guest 时注入网关 |
| Android | Android Keystore |
| FreeBSD | 与 Linux 相同的文件方案 |

## 8. 执行与隔离

### 8.1 契约改动（`andromeda-core` schema v2）

| 改动 | 原因 |
|---|---|
| 新增动作类 `execute`（程序、参数、工作目录、环境策略） | 现有 `ActionKind` 无法表达运行命令 |
| 新增 `model_call`、`harness_change`、`package_change` | 让模型调用花费与自修改进入同一套策略与审计 |
| 动作载荷改为带类型的枚举 | 既有评审已建议在下次 schema 升版时替换字符串化的 `target` 与魔法参数键 |
| 新增**会话信封**：一组 capability 加预算，逐次工具调用在信封内判定 | ReAct 循环事先没有完整计划 |
| capability 增加用量预算；`single_use` 真正强制 | 花费与限额成为一等资源 |
| 隔离由执行器**证明**，不再由调用方声明 | 关闭 v0.1 的 “isolation 自报” 缺口 |
| 主体来自对端凭据 | 关闭 “无主体身份” 缺口 |
| 事件改为追加式日志，任务记录降为检查点 | 逐调用门控的性能 |

任务 DAG 形态保留，用于可预先规划的批处理与 LISA 的持久任务；
`Verifying → Succeeded` 的证据门控继续适用于这一形态。

### 8.2 可丢弃姿态下的风险重定级

v0.1 规定 L2（未知内容、可执行输入）必须在 microVM 里做，拿不到就禁用。边缘容器里拿不到 microVM，
而运行未知代码又是 agent 的日常。重定级的办法不是放松规则，而是**把“机器边界”变成可证明的输入**：

| 姿态 | 含义 | 判定依据（环境探测 + 配置） | L2 如何满足 |
|---|---|---|---|
| `disposable` | 整台机器是可丢弃边界，机内没有个人数据，一切有价值的东西都经代理 | 运行在容器或 VM 内；没有挂载宿主个人目录；密钥只在信任内核 | 机内进程级沙箱即可 |
| `personal` | 机器或其挂载目录里有用户个人数据 | 存在共享目录，或运行在个人设备上且无 VM 边界 | 需要 VM 边界，否则拒绝 |

姿态由信任内核在启动时判定并写入审计，`andromeda doctor` 和健康检查接口都会报告。
用户可以把姿态调严，调松属于 Ring 1 放宽，需要带外确认。

### 8.3 各平台的执行器后端

| 平台 | 进程级沙箱 | VM 边界 | 做不到时 |
|---|---|---|---|
| Linux（特权足够） | 独立 UID + Landlock + seccomp + 资源限额；有非特权 user namespace 时加 mount 与 network namespace | 外层容器或 VM 本身；可选嵌套 microVM（有 KVM 时） | — |
| Linux（受限容器平台） | 能用几项用几项：Landlock 与 seccomp 不需要特权 | 外层容器本身 | 报告降级姿态；出网控制退化为协作式 |
| FreeBSD | jail + 独立 UID + 资源限额，辅助进程用 Capsicum | 可选 bhyve | — |
| macOS App | guest 内同 Linux | Virtualization.framework 的 VM，即宿主与 agent 之间的硬边界 | — |
| Android | 仅应用沙箱；proot 不是安全边界 | 无（AVF 作为观察项） | 单 UID，无法做三主体分离；默认拒绝 L2，如实报告 |

**出网控制**同理分级：有 `CAP_NET_ADMIN` 或独立网络命名空间时内核级强制（`lisa`、`agent` 只能访问网关与白名单）；
否则只能做协作式代理，并在姿态报告里写明。

### 8.4 确认代理

L3 动作与需确认的变更由确认代理处理，它把**参数摘要**与批准绑定（防止批准后调包），并要求批准来自 agent
拿不到的凭据：

- 操作员 UID 在独立终端或 SSH 会话里运行的 `andromeda console`（对端凭据识别）；
- macOS 宿主应用的原生对话框（在 VM 之外）；
- Android 原生对话框；
- 已登记设备的签名批准（LISA 已有 Ed25519 签名审批，信任内核已有 ed25519 验签代码，
  消息格式的对接待核对）。

在 agent 可以截图和注入输入的图形桌面里，**只显示待办，不能批准**。

## 9. 界面（定位 F）

### 9.1 两个 profile，同一套能力

| | `cli` profile | `gui` profile |
|---|---|---|
| 内容 | `andromeda` CLI、`andromeda console`（TUI） | `cli` 的全部，加轻量图形桌面与 Console 应用 |
| 显示相关软件包 | **零**（CI 断言） | 见 §9.3 |
| 人如何接入 | SSH、容器 exec、平台控制台 | 远程桌面协议、宿主应用窗口；也可同时用 CLI |

控制面的每一项操作都必须能在 CLI 完成；GUI 只是另一种呈现，不是另一套功能。

### 9.2 CLI 与 TUI

| 命令 | 作用 |
|---|---|
| `andromeda setup` | 首次向导：选服务商、录入 key、选默认模型、选姿态 |
| `andromeda keys add / list / rm` | 密钥管理（只在人控面可用） |
| `andromeda doctor` | 环境探测与姿态报告：边界类型、CPU 与内存限额、可用的沙箱后端、出网控制等级 |
| `andromeda chat` | 告诉操作员怎样从机器外面打开与 LISA 的对话；`chat pipe` 把一个连接转接到 LISA Web，供宿主上的转发程序用（T10 §4.6.12） |
| `andromeda console` | TUI：待确认事项、任务、审计、预算、代际、紧急停止 |
| `andromeda gen …` | 代际查看、对比、回滚、固定 |
| `andromeda harness describe` | 按 harness 部件列出当前能力 |
| `andromeda rescue` | 不依赖 LISA 的恢复入口：回滚代际、重置模型路由、检查服务 |
| `andromeda task …` | 沿用 v0.1 的任务命令 |
| `lisa` | 只有 `--version` 与 `--help`：其余一律拒绝。直接运行会以调用者的身份另起一个 LISA，绕过模型网关、策略门与执行器（T12 §4.2） |

### 9.3 基础图形桌面（“Desktop Lite”）

目标是一个够用的、类 Unix 的简洁桌面：窗口、终端、文件管理、Console，其余按需安装。
它是 **agent 的工作面，人可以旁观和接管**，不是审批的地方（§8.4）。

推荐栈（需在 M0 用实测对比后定案，见 [03 §2.4](./03-platforms-and-packaging.md)）：

| 部件 | 推荐 | 说明 |
|---|---|---|
| 显示服务 | 基于 wlroots 的轻量 Wayland 合成器，软件渲染 | 无 GPU 也能跑；同一套可用无头后端（容器里远程查看）和 KMS 后端（VM、裸机） |
| 远程查看 | 合成器配套的 VNC 服务，可选网页客户端 | 云机没有显示器，远程查看是必需项 |
| 终端、面板、启动器 | 各选一个轻量 Wayland 原生实现 | 具体选型在 M3 |
| 文件管理 | 一个轻量图形文件管理器 | 同上 |
| Console | LISA Web 界面 + Andromeda 面板，放在轻量内嵌浏览器窗口里 | 复用现有界面，不重写 |
| 浏览器、办公等 | **不预装**，由 agent 或用户按需安装（一次 `package_change`） | 控制基础足迹 |
| X11 应用 | 可选的兼容层软件包 | 默认不装 |

备选栈是 X11 虚拟显示服务加一个极简窗口管理器：实现最简单、在各 BSD 上最通用，但长期方向不如 Wayland。
两者足迹接近，由实测和移植成本决定。

Android 上没有窗口化桌面：GUI 是原生应用里的终端与 Console 两个视图（见 [03 §4](./03-platforms-and-packaging.md)）。

## 10. 资源预算（定位 A，D3）

M0 在 Linux 原生 amd64、arm64 上测量 Debian、Node 24.23.0 和未修改的 LISA v0.34.0，
容器限制 2 CPU、6 GiB、零 swap。服务就绪后静置 60 秒，每 5 秒采样，共 120 秒；
随后完成一次离线模拟上游的文本对话。下表数值是首次测量，各项内存与体积均按 MiB 计。

| 环境 | LISA PSS 峰值 | 空闲工作集峰值 | 空闲 CPU（单核 %） | 就绪（秒） | 对话采样峰值 | 内核全程峰值 | 压缩镜像 |
|---|---:|---:|---:|---:|---:|---:|---:|
| CI amd64 | 130.8 | 77.4 | 0.29 | 1.150 | 78.6 | 112.9 | 174.1 |
| CI arm64 | 128.7 | 77.0 | 0.10 | 1.107 | 78.1 | 112.5 | 174.0 |
| 本地 arm64 | 130.2 | 77.4 | 0.49 | 0.508 | 79.2 | 116.0 | 175.6 |

三次对话均完成，OOM kill 和服务重启均为 0。M0 回归门按实测最大值加 50% 裕量并取整，
还须满足完整 CLI 产品的目标上限。完整产品的守护进程、VM 与多工具负载在各自里程碑复测。
[原始 JSON 与测量方法](../../tests/footprint/README.md) · [阈值与校准记录](../../tests/footprint/budgets.toml)

### M0 组合空闲内存验收

先单独运行 release 版 `andromedad`，再用新容器同时运行 `andromedad` 与 LISA。
两次测量均限制 2 CPU、6 GiB 内存和零 swap。组合测量在两个服务都就绪后静置 60 秒，
再从宿主连续测量 120 秒。每次采样都确认两个 UID 的进程存在，工作集取同一 cgroup 的
`memory.current − inactive_file`。控制面就绪要求携带本次生成的令牌访问 `/healthz` 并收到 v1 响应。

| 环境 | 控制面二进制（MiB） | 控制面单独就绪（秒） | 控制面单独 PSS 峰值（MiB） | 控制面单独工作集峰值（MiB） | 组合工作集峰值（MiB） | 原始 JSON |
|---|---:|---:|---:|---:|---:|---|
| CI amd64 | 5.57 | 0.188 | 5.38 | 0.84 | 78.90 | [单独](./evidence/m0-footprint/2026-12-04-hosted-daemon-amd64.json) · [组合](./evidence/m0-footprint/2026-12-04-hosted-combined-amd64.json) |
| CI arm64 | 5.45 | 0.602 | 4.30 | 1.30 | 77.60 | [单独](./evidence/m0-footprint/2026-12-04-hosted-daemon-arm64.json) · [组合](./evidence/m0-footprint/2026-12-04-hosted-combined-arm64.json) |
| 本地 arm64 | 5.73 | 0.123 | 2.61 | 0.63 | 143.65 | [单独](./evidence/m0-footprint/2026-12-04-local-daemon-arm64.json) · [组合](./evidence/m0-footprint/2026-12-04-local-combined-arm64.json) |

三组组合测量的最大工作集为 **143.65 MiB**，低于 M0 的 **1,536 MiB** 止损线。
CI 使用原生 Linux GNU release 构建（PR 测试提交 `f219b67`），本地 arm64 使用 Linux musl release 构建
（`46d220a`）。此次测量覆盖保留的 v1 控制面和上游 LISA，两者的 M1 端到端工作负载另行验收。
[GitHub Actions 运行记录](https://github.com/oratis/Andromeda/actions/runs/47261075661)

### 完整产品预算

以下是完整 CLI 与 GUI 的设计预算。历史 macOS arm64 控制面测得 release 二进制 4.9 MB、空闲约 7.7 MB。

> “2 核 6 GB”按 2 vCPU、6 GB 内存设计；基础镜像体积预算同时保证 6 GB 磁盘也能装下并留有余量。

| 项 | `cli` profile | `gui` profile |
|---|---|---|
| 信任内核（andromedad，含网关） | ≤ 50 MB | ≤ 50 MB |
| LISA（Node 运行时 + 服务） | ≤ 350 MB | ≤ 350 MB |
| 基础系统（VM 形态的内核与 init；容器形态近似为 0） | ≤ 200 MB | ≤ 200 MB |
| 图形桌面（合成器、远程查看、面板、终端） | — | ≤ 150 MB |
| Console（内嵌浏览器窗口） | — | ≤ 300 MB |
| **空闲合计** | **≤ 600 MB** | **≤ 1.05 GB** |
| **留给 agent 负载** | **≥ 5.4 GB** | **≥ 4.9 GB** |
| 空闲 CPU | < 1% 单核 | < 2% 单核 |
| 启动到可对话 | 容器 ≤ 5 秒；VM ≤ 20 秒 | VM ≤ 30 秒 |
| 镜像体积（压缩后） | ≤ 350 MB | ≤ 900 MB |
| 逐次工具调用的授权判定 | p99 ≤ 5 ms | 同左 |

**实测**（`cli` 容器空闲，2026-12-13，[运行 49120655028](https://github.com/oratis/Andromeda/actions/runs/49120655028)，T17 §4.5 的 `measure-daemon.py`：出货镜像、v2 内核、LISA 就绪；目标值不变）：
信任内核 14.6–17.3 MiB（目标 ≤ 50）；LISA 127.5–129.4 MiB（≤ 350）；基础系统 6.3–7.7 MiB（≤ 200，容器形态）；空闲工作集 80.5–81.0 MiB（≤ 600）；空闲 CPU 0.16–0.38% 单核（< 1%）；控制 socket 就绪 0.68–0.70 秒。
范围为 arm64–amd64 两次读数；原始 JSON 与校准记录见 [`budgets.toml`](../../tests/footprint/budgets.toml) 的 `profile = "cli"` 两条。授权判定的 p99 按 T03 §4.12 的方法另测。

测量方法：在 cgroup 限制为 2 CPU、6 GiB 的环境里启动，稳定后采集各进程组的常驻内存与 CPU，
并跑一组固定的 agent 负载（克隆仓库并运行测试、一次无头浏览器任务、一次并行子代理任务），
确认不触发 OOM。足迹门进入 CI，超预算即失败。

## 11. 威胁模型 v1 的要点

完整文档在 M0 重写，这里只列与 v0 的差异。

| 威胁 | 主要防线 |
|---|---|
| 提示注入窃取模型 key | key 只在信任内核；工具进程与 LISA 都拿不到 |
| 提示注入盗刷模型额度 | 网关按主体鉴权；工具进程没有网关令牌；预算上限 |
| 提示注入导致持久化自修改 | 污点会话规则；含可执行内容的变更需确认；代际可回滚；审计含来源 |
| agent 批准自己的请求 | 三主体分离；确认只接受带外凭据；图形桌面内不可批准 |
| 数据外泄 | 出网白名单；姿态为 `personal` 时共享目录按 capability 授权 |
| 恶意能力包或技能 | 清单声明权限；外部包验签；可执行内容必经执行器，不在 LISA 进程内运行 |
| 糟糕的修改让系统不可用 | 验证失败自动回滚；已知良好代际；`andromeda rescue` |
| 容器逃逸、宿主被攻破 | 不在防御范围内，由部署平台负责；macOS App 依赖 VM 边界 |
| 两层策略漂移 | 共用映射表的表驱动测试 |

继续成立的 v0 结论：deny 规则优先于授权；路径的词法归一化不足以防符号链接，执行层必须用
`openat` 语义复核；审计日志不防物理管理员。

## 12. 明确不做

- Windows 游戏与 Office 兼容、Windows 虚拟机工作区、Windows/macOS 资料迁移；
- 实体 PC 与 Mac 的硬件认证、HCM 分级、裸机安装到 Mac（Asahi、T2）；
- 完整桌面环境、应用商店、打印扫描、多媒体全家桶；
- 自研 agent 循环、自研协议翻译型模型网关、内置或托管的模型额度；
- 本地大模型推理的预装（可经通用兜底接入用户自己的本地服务）；
- 多租户与远程用户身份体系（v0.2 一台机器只服务一个所有者）。
