# T08 · Harness 基底与能力仓（`andromeda-harness`）

> 所属：技术模块。里程碑：M1 出厂脚手架与只读视图，M2 完整的变更管线与代际，M3 界面面板。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)（§4.12 变更归类）、
> [目标架构 §3–§5](../02-target-architecture.md)。

## 1. 目的与范围

这是定位 B 与 C 的落点：让“通过对话修改系统能力”成为一件受控、可回滚的事。本模块提供：

- **脚手架**：harness 各部件的落盘位置与清单格式；
- **变更管线**：提案 → 校验 → 归类 → 策略判定 → 确认 → 应用 → 验证 → 保留或回滚；
- **代际**：每次生效的变更对应一个不可变快照，可对比、可回滚、可固定；
- **漂移处理**：管线之外的修改被发现后收编或还原；
- **统一视图**：按 harness 部件列出当前生效的全部能力。

不负责：策略判定本身（T02）、确认的交互（F04）、被管进程的启停（T04）、
服务商与路由清单的语义（T05）、界面清单的语义（T13）、LISA 域里各文件的格式（T11）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `ChangeId`、`GenerationId`、`Ring`、`ChangeClassification`、`HarnessKind`、`Action::HarnessChange` |
| 依赖 | T02 | 对 `HarnessChange` 的判定；Ring 1 规则的收紧 / 放宽比较 |
| 依赖 | T03 | 审计 |
| 依赖 | T04 | 确认代理；激活后通知监督器与调度器 |
| 依赖 | T05 | 服务商、路由清单的校验与重载；用已存密钥做嵌入密钥扫描 |
| 依赖 | T06 | 软件包变更与自检命令经执行器运行 |
| 依赖 | T11 | LISA 域的受跟踪路径清单 |
| 被依赖 | T09、T10、T13、F03、F07 | 变更与代际接口的使用方 |

## 3. 现状

Andromeda 仓库里没有对应实现。可借鉴的两处：

- v0.1 可靠性研究里对系统部署的 “mark-good / last-known-good” 语义
  （[`research/reliability-update-ai-agent.md`](../../research/reliability-update-ai-agent.md) §4.2），这里把对象从操作系统部署换成能力集合。
- LISA 的 Improve：ChangeSet 摘要、基于 `baseProfileVersion` 的比较并交换、应用与回滚（LISA 仓库 `src/improve/store.ts`，调研结论）。
  本模块有意采用同样的语义，便于日后让 Improve 把系统级变更委托过来。

## 4. 设计

### 4.1 两个域与出厂层

| 域 | 标识 | 根目录 | 谁是格式的权威 |
|---|---|---|---|
| Andromeda 域 | `andromeda` | `$ANDROMEDA_HOME/harness` | 本模块及 T02、T04、T05、T13 |
| LISA 域 | `lisa` | `$LISA_HOME` 下的受跟踪路径 | LISA（清单见 T11） |

**出厂层**：镜像里的 `/usr/lib/andromeda/defaults/harness/` 与 `/usr/lib/andromeda/defaults/lisa-plugin/` 是只读基础层。
代际只记录相对出厂层的**覆盖**（新增、替换、删除标记）。生效内容 = 出厂层 ⊕ 当前代际的覆盖。

这样做的后果要写清楚：

- 镜像升级带来新的出厂层时，启动时自动生成一个来源为 `factory_update` 的新代际并走验证；覆盖与新出厂层同路径时覆盖优先，并在该代际的元数据里列出冲突项，
  启动的 `generation.activated` 审计与激活结果（`Booted.activated`）也带上它们（发布项 30，见下面 T08-14 的“冲突项”），所以模型路由之类被固定的文件在升级后仍是旧内容时有人看得到。
- 回滚到旧代际时使用的是**当前镜像**的出厂层，旧镜像的出厂内容拿不回来。

**实现（T08-14）**：在 [`view/materialize.rs`](../../../crates/andromeda-harness/src/view/materialize.rs) 的 `ensure_active`，测试在 [`tests/view.rs`](../../../crates/andromeda-harness/tests/view.rs)。

- **出厂层的列表**：每次启动列出两个域的出厂层（每个文件的路径、权限位、内容摘要，每个符号链接的目标），按摘要存一份在 `generations/factory/<摘要>.json`。清理时删掉不再有代际引用的列表。
- **判断换了出厂层**：当前代际的 `factory_digest` 与新摘要不同。
- **新代际**：写第 N+1 代，来源 `factory_update`，覆盖原样照抄，`factory_digest` 为新摘要，待复核标记 `tainted` 也从父代际照抄（§4.9）。
  - **冲突项**：覆盖条目与新旧两份列表里有变化的路径相交，记作 `<域>:<路径>`。相交包括同一路径、变化发生在条目之下（对整个目录的 `whiteout` 或 `put`），以及条目在一个变成了文件的路径之下。覆盖优先；`whiteout` 保持删除（§9 第 2 条）。
    **它们不再只在元数据里**（发布项 30，ADR 0007）：守护进程启动时（T04 第 8 步）把这次出厂层升级写进 `generation.activated` 的 `data`：
    `overlay`（出厂层升级为 `"kept"` 或 `"dropped"`，首次启动没有覆盖，为 `null`），以及冲突项三项：`conflicts`（数）、`conflict_paths`（排序后的前 32 条 `<域>:<路径>`）、`conflicts_unlisted`（其余的条数），
    另有 `conflicts_exact`：平常为 `true`；旧出厂层的列表读不了时（见下）凡新出厂层里有的覆盖路径都计入，冲突项只是上限，为 `false`，`summary` 也写成“可能在至多 K 个文件里保留自己的内容（旧的出厂列表读不了）”（ADR 0007，#410 评审）。
    冲突项三项**只指**“覆盖在出厂层改过的文件上保留了自己的内容”的条目：没有冲突、首次启动、以及覆盖被丢弃（什么都没保留）时都是 `0`、`[]`、`0`；丢弃的情形由 `overlay: "dropped"` 与只给 operator 的 `overlay_dropped`（原因）说明（Track C，#410）。
    `summary` 写出保留的文件数，丢弃时写明覆盖被丢弃；启动日志另记一条警告。激活结果 `andromeda_daemon::boot::Activation`（`Booted.activated`）带全部冲突项（丢弃时为空）与 `conflicts_exact`。
    viewer 看到 `source`、`overlay`、两个数 `conflicts`、`conflicts_unlisted`、`conflicts_exact` 与补写记录的 `rederived`（T03 §4.4.4、F06 §3.7）；`conflict_paths`（路径）与 `overlay_dropped`（原因，可能带路径）不给 viewer。
    **启动在两者之间结束时**（`ensure_active` 已让升级成为当前代际，记录还没写，或追加被拒）：之后的启动摘要不变、不再写；所以第 8 步在当前代际是 `factory_update` 时查审计里有没有它的 `generation.activated`
    （一次从最新往回、按种类与代际的查询，记录在日志哪里都找得到，时钟之后被调回也不影响），没有就按该代际的元数据补写一条（同样的字段与 `summary`，另加 `rederived: true`；`andromeda_harness::view::factory_update_of`）。
    “没有”只在这次查询读完了整个日志（在 `[audit] query_scan_max_records` 之内）、且日志最旧的一条不晚于 `created_at`（日志还够得着那次升级）时才算；保留期或隔离把日志裁到升级之后、查询到了上限或读失败，都是“说不清”，记一条警告，不补写，所以至多补一次（#410 复审 N1）；
    读失败也不让启动失败、不另设启动失败代码：不补写永远不会写出重复的记录，也不改 F07 §3.5 的代码表。
    当前代际是出厂层升级期间，每次启动的代价是这次有上限的查询加从最旧一端读一条。补写时 `conflicts_exact` 只在确知时为 `true`：覆盖被丢弃的为 `true`（没有冲突项）；否则两份出厂列表此刻都要读得出，且由它们与父代际的覆盖重算的冲突项要与元数据里存的相同，任一读不出或存的是上限（升级时旧列表读不了，哪怕只是一时）都为 `false`（ADR 0007，Track B），只补一次（#410 评审，同 #219 的做法）。
    数据的形状锁在 andromedad 的 [`tests/golden/generation_activated.json`](../../../crates/andromeda-daemon/tests/golden/generation_activated.json)（首次启动、保留、丢弃、上限四种）。
  - **没有可用的旧列表**（列表出现之前的存储，或列表已损坏）：凡新出厂层里有的路径都算变化，冲突项只是上限（记录里 `conflicts_exact: false`）。这份列表只用来生成参考性的冲突项，损坏不会让启动失败。
- **检查**：物化后检查一遍，缺省只检查本模块定义的清单能否解析（`harness.toml`、`packages.toml`、各 `tool.toml`，V5）；调用方可以换一个检查。
  - **通过**：激活。
  - **不通过**（§4.12），或者覆盖根本无法带过来：覆盖的对象损坏（第 N+1 代写不进去），或在新出厂层上物化失败。这时再写一代，只有新出厂层、覆盖为空，冲突项列出被丢弃的全部覆盖，标题写明原因，然后激活。覆盖仍在之前的代际里，修好后可以回滚过去。启动照常继续，不会每次启动都失败、各留下一个代际。
  - `whiteout` 的上级路径在新出厂层里变成了文件时，那里本来就没有东西可删，按不存在处理。
- **LISA 域**：覆盖被丢弃时，LISA 域的覆盖也随之失效。磁盘上的对齐由启动时 T08-8 的 `recover` 与 `lisa_mismatches` 负责（§4.8 的"对两个域各做一次对齐检查"）。
- **返回值**：`Started { current, factory_update, unverified_update, overlay_dropped }`。
  - `factory_update`：带新代际号、冲突项，以及覆盖被丢弃时的原因。
  - `unverified_update`：每次启动都按元数据重新计算。只要 `current` 是 `factory_update` 代际且没有验证结果就为真，所以上次启动在验证之前崩溃也不会漏掉。
  - `overlay_dropped`：`unverified_update` 为真、且这一代丢弃了覆盖时给出原因，同样每次启动按元数据（这一代的标题）重新得出。丢弃覆盖的那次启动之后若再失败，下一次启动仍会给出，直到这一代有验证结果（#219 re-review）。
  - 守护进程在 `unverified_update` 为真时跑该代际的验证（§4.8）；`overlay_dropped` 有值时提示操作员。
  - 建新出厂层的视图、或读存储里的对象时遇到 I/O 错误（磁盘满、文件句柄用尽等）不丢弃覆盖：这次启动失败，下次再试；只有覆盖本身的问题（对象损坏、在新出厂层上建不出来、检查不过）才丢弃。下次再试时复用上次已经写好、但没能成为 `current` 的那一代（父代际是 `current`、出厂 digest、覆盖条目与标题都相同、没有验证结果），不再新写一代：反复失败的启动不会每次多留一代，修剪时也就不会把这些孤儿算作最新的几代、挤掉真正的回滚目标（#219 re-review）。

**实现（T08-1）**：出厂层的内容在 [`crates/andromeda-harness/defaults/`](../../../crates/andromeda-harness/defaults)，构建镜像时装到 `/usr/lib/andromeda/defaults/harness/`（T12 §4.4）。测试在 [`tests/defaults.rs`](../../../crates/andromeda-harness/tests/defaults.rs)。

- **`harness.toml`**：逐项写明内置默认值，测试要求解析结果与只写 `schema = 1` 时完全相同。
- **`packages.toml`**：空表，附示例注释。
- **`models/providers.toml`、`models/routes.toml`**：只有 `schema = 1` 和注释的占位文件，T05 编译出来没有额外的服务商，也没有路由。
- **策略**：不在这里。T02 的五个出厂策略文件由构建从 `andromeda-policy` 装进 `policy/`，构建会拒绝这里出现 `policy/`。
- **测试**：每个文件都必须能被归类表映射，并通过启动时的检查（T08-14）。

### 4.2 脚手架目录与归类表

变更里每个文件的路径决定它属于哪类能力、在哪一环、是否算可执行内容。**归类只看路径与内容，不采信提案方的说法。**

Andromeda 域：

| 路径模式 | `HarnessKind` | 环 | 可执行 | 清单定义在 |
|---|---|---|---|---|
| `harness.toml` | `HarnessParam` | 1 | 否 | §4.3 |
| `models/providers.toml` | `ModelProvider` | 1 | 否；新增上游主机记入 `adds_egress` | T05 |
| `models/routes.toml` | `ModelRoute` | 1 | 否 | T05 |
| `policy/*.toml` | `PolicyRule` | 1 | 否 | T02 |
| `tools/<name>/tool.toml` | `Tool` | 2 | 是：每个工具都是可执行内容（本地程序、远端 MCP 服务器或自检） | §4.3 |
| `tools/<name>/**`（其余文件） | `Tool` | 2 | 是 | — |
| `services/<name>.toml` | `Service` | 2 | 是 | T04 §4.6 |
| `schedules/<name>.toml` | `Schedule` | 2 | 否（调度器只触发 LISA，不派生命令） | T04 §4.7 |
| `ui/**` | `UiPanel` | 2 | 含启动命令时为是 | T13 |
| `packages.toml` | `Package` | 2 | 是；差异记入 `packages` | §4.3 |
| 其他任何路径 | — | — | — | 拒绝，`invalid_change` |

LISA 域（完整清单与每个路径的类别由 T11 维护，这里列出归类规则）：

| 路径模式 | `HarnessKind` | 环 | 可执行 | 类别 |
|---|---|---|---|---|
| `plugins/andromeda/**` | — | **0** | — | 不可修改，`ring0_immutable` |
| `plugins/**`（其余） | `Hook` | 2 | 是 | 受保护 |
| `mcp.json` | `LisaConfig` | 2 | 是；新增服务器记入 `adds_egress` 或视为可执行 | 受保护 |
| `channels.json` | `Channel` | 2 | 否；新增通道记入 `adds_egress` | 受保护 |
| `heartbeat.json` | `Schedule` | 2 | 否 | 受保护 |
| `skills/<slug>/SKILL.md` | `Skill` | 2 | 否 | 自由 |
| `skills/<slug>/**`（其余文件） | `Skill` | 2 | 是 | 受保护 |
| `memory/**`、`soul/**`、`sessions/**`、`tasks/**` 等 | — | — | — | **不跟踪**：LISA 自己的演化状态，不进代际 |

“受保护”与“自由”的含义见 §4.9。记忆与 SOUL 不进代际，是为了避免回滚一次工具变更时把这期间学到的东西一起抹掉；
SOUL 自带 git 历史。

Ring 0 的范围：`/usr/lib/andromeda/**`、`/etc/andromeda/**`、`$ANDROMEDA_HOME/kernel/**`、`plugins/andromeda/**`。
变更里出现指向这些位置的路径（包括经 `..` 或符号链接）一律拒绝。

### 4.3 本模块定义的清单

#### `harness.toml`

```toml
schema = 1

[session]                          # 尚未接线，见下
default_mode = "ask_mutating"      # read_only | ask_mutating | auto
interactive_ttl_hours = 12
autonomous_ttl_hours = 1

[loop]                             # 拟注入 LISA 的启动参数（T11），尚未接线，见下
max_iterations = 32
compact = true

[generations]
keep = 50                          # 保留的代际数（清理 T08-15 尚无调用方，见下）
keep_days = 90
auto_mark_good_after_minutes = 30  # 生效后无故障多久自动标记良好

[drift]
scan_interval_seconds = 30

[verify]
total_timeout_seconds = 120
lisa_health_timeout_seconds = 30
```

预算相关的段落见 [F05](./F05-budgets-usage.md)。哪些字段的哪种改法算放宽，由 T02 的比较器规定。

**尚未接线的键**：`[session]` 三个键（会话的模式与有效期目前来自 T02 的模板）、`[loop]` 两个键（改动会重启 `lisa`，但值没有交给它）、`[generations]` 的 `keep` 与 `keep_days`（`GenerationStore::prune` 在生产中没有调用方）。
改动这些键的变更照常校验、归类、应用，但没有效果，所以校验给出警告 `unused_setting`（`HarnessToml::unused_changes`），写明是哪些键；它随预览与审批事项的 `warnings` 给人看到。是否接线会改变默认行为，留给项目负责人决定；接上一个键时把它从 `unused_changes` 里去掉。

#### `tools/<name>/tool.toml`

```toml
schema = 1
name = "repo_digest"
description = "汇总一个 git 仓库的结构与最近改动"
expose_to_harness = true            # 是否经 MCP 暴露给 LISA
taint_output = "repository"         # 可选：其输出是否使会话带污点，取值为 TaintKind

[entry]
type = "command"                    # command | mcp_stdio | mcp_http
argv = ["./repo-digest", "--json"]  # 相对工具目录
# type = "mcp_http" 时：url = "https://…"

[input]
schema = "schema/input.json"        # JSON Schema，相对工具目录

[requires]
files = [{ root = "${workspace}", access = "read" }]
network = []                        # 主机名列表；非空则记入 adds_egress
secrets = []                        # 密钥名列表；非空则记入 adds_secret_refs
profile = "workspace"               # 沙箱档位（T06）；T02 §4.7 的执行约束取这里的值，省略时用 [exec] default_profile

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576

[selftest]                          # 可选：激活后的验证
argv = ["./repo-digest", "--selftest"]
timeout_seconds = 10
```

校验：`name` 等于目录名且符合 `ItemName`；`entry.argv[0]` 指向的文件在本变更或当前代际里存在；
`requires.secrets` 里的名称符合 `SecretName`（密钥不存在只给警告，不拒绝）；`${workspace}` 是唯一允许的变量。

工具被调用时，信任内核按 `limits` 生成约束；授权在会话信封里预置：每个暴露的命令工具一条只覆盖其入口程序的 `Exec` 授权（T02 §4.5“代际工具的授权”）。
`requires.files` 与 `requires.network` 在 v0.2.0 不变成会话级授权（T01 的授权不按程序限定），工具只能用会话本来就有的；按程序限定留给 v0.3。工具自己在运行时拿不到清单之外的东西。
要密钥的工具在 v0.2.0 不提供，见 T02 §4.5。
**输入**（协调方 2026-12-13）：LISA 调用 `expose_to_harness` 的命令工具时，参数对象的规范 JSON 作为**最后一个参数**传入，排在 `entry.argv[1..]` 之后，**从不经 stdin**（v0.2 的执行接口不转发 stdin，T09 §4.6 现状）。
输入因此是被授权动作的一部分：判定、`action_mismatch` 的比对与审批都覆盖它。工作目录是工作区，环境是最小环境。以上例：`repo-digest --json '{"path":"/workspace/app"}'`。`selftest.argv` 原样运行，不带输入。
- **至多 64 KiB**，gate 与 `andromeda mcp serve` 都在发出之前拒绝更大的输入（报错，不截断）：Linux 单个参数至多 128 KiB（`MAX_ARG_STRLEN`），动作的全部参数合计也至多 128 KiB，64 KiB 给 `entry.argv` 留出余地。
- **不要指望输入里有秘密**：参数对同一账户的其他进程可见（`/proc/<pid>/cmdline`），密钥不该经输入传递。
- **运行环境**：工具运行时的 HOME 是空的、只读的（每次运行新建，运行结束即删，T06 §4.12.11）：临时文件写在 `$TMPDIR` 下。`$TMPDIR` 与账户里的其他代码共享，所以工具不得从那里加载代码或配置。`XDG_CACHE_HOME`、`XDG_CONFIG_HOME` 不设。
  另设 `PYTHONNOUSERSITE=1`，不传 `PYTHONPATH`、`NODE_PATH`、`NODE_OPTIONS`、`PERL5LIB`、`RUBYLIB`、`LD_PRELOAD`、`LD_LIBRARY_PATH`、`BASH_ENV`、`ENV`（[`TOOL_RUN_UNSET`](../../../crates/andromeda-executor/src/service.rs)）。
  工具的自检在同样的环境里运行，需要可写 HOME 的工具在工具变更时就自检失败。可写的每次运行 HOME 随 T06-18。
- **名字**：至多 48 个字符（调用名 `mcp__andromeda__<name>` 是至多 64 个字符的 `ItemName`）；Warden 必须把名字读作普通的 `write`，含 `withdraw`、`delete`、`send` 这类词的名字 LISA 不会让它不经询问运行，`mcp serve` 不列出。

**按程序路径查工具**（T06 的出网快照用，T06 §4.9.3；协调方并入 Track B 的出网接线，2026-12-13）：
`tool_by_program(store, layout, generation, program: &Path) -> Result<Option<ToolExecFacts>, ApplyError>`。
- `program` 是该代际里某个 `expose_to_harness = true`、`entry.type = "command"` 工具入口的绝对路径时，返回 `ToolExecFacts { name, program, sealed_program, argv, network, profile, limits, requires_secrets }`：
  `program` 是入口的绝对路径，`network` 是 `requires.network` 排序去重后的主机（`HostPattern`，照清单写的，不按姿态或 Ring 0 收窄，由调用方做），
  `sealed_program` 是该代际自己的封存视图里的同一文件（`harness.d/<视图>/tools/<名字>/<argv[0]>`）：按这些事实执行的一方执行它，不经此刻可能已指向别的代际的 `harness` 链接；
  `argv` 是清单的 `entry.argv` 原样；`profile` 与 `limits` 照清单，`requires_secrets` 表示 `requires.secrets` 非空；否则返回 `None`。
  只读这一个工具的 `tool.toml`，从该代际的封存视图读（事实与要执行的文件出自一处，不受此后替换的出厂层影响），不缓存；该代际没有保留视图时返回错误（失败关闭，#386 评审）。
- 只按这一代的清单判断，不信调用里的任何字段。`program` 先按字面规范化（含 `..` 或不是绝对路径即 `None`，不跟随符号链接），再与 `$ANDROMEDA_HOME/harness/tools/<名字>/<argv[0]>` 逐字节比较。
- T06 给代际工具的 `allowlist` 执行建代理快照时用它：`network` 的主机再受姿态与 Ring 0 约束，不从调用里取；返回 `None`（不是代际工具）时照旧用信封的 `Network` 授权。
- 实现随 T02-15（已做，#382、#386；守护进程签发信封时已在读这些清单）；读不了清单时返回错误，T06 按失败关闭处理：拒绝这次执行（`tool_unreadable`，既不执行链接路径，也不发凭据）。

#### `packages.toml`

```toml
schema = 1

[[apt]]
name = "ripgrep"

[[npm]]
name = "typescript"
version = "5.6.3"      # 可选；省略表示仓库当前版本
global = true
```

支持的管理器取自 T01 的 `PackageManager`。每次变更只执行**差异**（新增的装、删除的卸），顺序与清单一致。

**何时生效、何时拒绝（协调方，2026-12-06；依据 owner 于 2026-12-05 批准的 T06 §4.4.3）**：
- **apt**：root 软件包通道能运行时（T06 的 `privileged_executor()`：通道可用，且 mode 为 `on`，或 mode 为 `auto` 且姿态为 disposable）随变更执行；通道关着或不可用时**接受，推迟到下次启动**（容器里由 `andromeda-init`、VM 上由一次性的 systemd 单元安装 `[[apt]]`），审批详情写明“下次启动时生效”。跨过 apt 新增的 `rollback_to` 同样推迟，不拒绝。
- **npm、pip、cargo**：照 T06 走 `package-install` 档位。运行中的镜像里没有该管理器的程序时，V11 拒绝（`manager_unavailable`），这是镜像事实，不是策略。v0.2 的 `cli` 镜像只带 npm；要用 pip 或 cargo，先用一次 apt 变更装上 `python3-pip` 或 `cargo`（T12）。
  **安装还需要出网代理**（协调方 2026-12-13，#380 review）：安装要经 T06-11 的出网代理取得白名单网络。代理没有运行时（`ExecConfig.egress` 为 `None`；#400 起 boot 按模型网关的监听设置它，网关在运行代理就在），V11 在提议时就拒绝安装（`manager_unavailable`，"npm installs need the egress proxy, which is not running here"），不让人批准一个注定在包步骤里失败的变更；删除离线运行，照常接受。这个事实只有一处：`andromedad` 的 `executor::egress_proxy(执行器)`（`ExecService::egress().is_some()`），包步骤（`ExecPackages`）和 V11（`KernelChecks`）都读它，代理接上时两边一起放开。
- **`pkg`、`other`**：本平台没有通道，拒绝（`manager_unavailable`）。

#### 现状（T08-2）

新 crate [`andromeda-harness`](../../../crates/andromeda-harness)，清单类型在 [`src/manifest/`](../../../crates/andromeda-harness/src/manifest)，测试在 [`tests/manifests.rs`](../../../crates/andromeda-harness/tests/manifests.rs)。
全部表 `deny_unknown_fields`，语法与未知键的错误带行号；解析后再跑语义规则，规则错误点名键。`ManifestError::code()` 给出稳定的结论码：
工具名与目录不符为 `reference_invalid`（§4.7 V6），其余为 `manifest_invalid`（V5）；警告也有码（`Warning::code()`）。

- **`harness.toml`**：除上面的段外，还解析 F05 §3.2 的 `[budget]`（`daily`、`monthly`、`origin_daily.<来源>`、`unattributed_daily`，每段只允许 `requests`、`tokens_in`、`tokens_out`、`cost_usd_micros`；
  来源只能是 `interactive`、`task`、`channel`、`heartbeat`、`subagent`；0 表示该维度完全禁止）与 T07 §4.7 的 `[posture]`（`force_kind` 只能是 `""` 或 `"personal"`，`not_personal` 是绝对路径，`assume_boundary` 只能是 `""`、`"container"`、`"vm"`）。
  每段都有出厂默认值（只写 `schema = 1` 也合法）；各计数与超时必须为正（含 `generations.auto_mark_good_after_minutes`），`not_personal` 不得含 NUL，LISA 健康检查超时不能超过验证总超时。设了 `cost_usd_micros` 而价格表未启用时返回警告 `cost_budget_without_pricing`，不拒绝。
  `PostureOverrides::direction(old, new)` 按 T07 §4.7 给出方向（`force_kind` 置为 `personal` = 收紧；增加 `not_personal`、设 `assume_boundary` = 放宽；混合改动按放宽），供 T07-8 与 T08-6 使用。
- **`tool.toml`**：`name` 是 `ItemName`（解析时即检查）、等于目录名，且不得以 `andromeda_` 开头（T09 静态工具的保留前缀，T09 §4.6、§10 第 3 条）；
  `command`、`mcp_stdio` 的 `argv[0]`、`input.schema`、`selftest.argv[0]` 必须是工具目录内的相对路径（不得为绝对路径、不得含 `..`）；参数不得含 NUL；
  `mcp_http` 的地址必须是 `https://<主机>[:<端口>]/…`，不带用户信息，主机须通过 `HostPattern::exact`，且不带 `argv`；`requires.files` 的根是绝对路径或以 `${workspace}` 开头（唯一允许的变量，只能在开头，后面不能有 `..`、其他变量或 NUL）；
  `requires.network` 的每项能构成精确或后缀主机模式；`requires.secrets` 是 `SecretName`（解析时即检查）；`profile` 是合法档位名；限额为正。
  `facts()` 给出归类与变更比较需要的事实：`executable` 对每个工具都为真（本地程序、远端 MCP 服务器与自检都是可执行内容，所以改任何工具都至少是可执行内容的变更，§4.7 V8）；
  `adds_egress` 是归一化的全部主机模式，含 `mcp_http` 的服务器；另有 `adds_secret_refs`、清单引用的工具目录内文件（是否存在由 T08-5 检查）、`files`、`profile`、`limits`、`taint_output`、`selftest`，由 T08-6 对新旧两份做比较。
  档位名是否属于 harness 可用的档位（例如不得是 `service-lisa`、`package-install`）留给 T08-6 对照 T06 的档位表。
- **`packages.toml`**：表名为 `apt`、`pkg`、`npm`、`pip`、`cargo`（`other` 不能声明）；包名用 T01 的规则，另加各管理器会另作解释的写法：apt 包名只能是小写字母、数字与 `+-.` 且不得以 `-`、`+` 结尾（apt 会当成删除或安装）；
  pip 包名必须是 PEP 508 项目名（字母数字开头结尾，中间只有 `._-`；`/`、`@` 会被当成路径或直接引用），且不得以 `.whl`、`.tar.gz` 等归档后缀结尾（本地有同名文件时会装本地归档）；
  npm 包名只能是 `name` 或 `@scope/name`（其余的 `/` 是 GitHub 简写，开头以外的 `@` 会夹带别的 spec，归档后缀会被当成文件），`version` 不得含 `:`、不得以 `.` 开头、不得以归档后缀结尾
  （`npm:别名`、`file:..`、`..`、`x.tgz` 都会装别的东西）；pip 的 `version` 同样不得以归档后缀结尾（T08-10：`requests==1.0.whl` 在本地有同名文件时会装那个文件）。
  `version` 只允许 `[A-Za-z0-9+._:~-]`、≤ 64 字符，且不得以 `-` 开头（T08-10：`cargo install --version` 单独接收版本，会把它当成选项）；`global` 只用于 npm。
  一个安装的身份是“管理器 + 按该管理器比较的名字（pip 按 PEP 503 归一；npm 区分大小写，因为 `JSONStream` 这类旧的大小写混合包与小写名是两个包；apt、pkg、cargo 不分大小写）+ npm 的 `global`”，同一身份只能声明一次。
  `PackagesToml::diff(old, new)` 按身份比较：新增或改了版本的条目（按新清单顺序）与不再声明的条目（按旧清单顺序），T08-10 据此执行；`replaced` 另列改了版本的条目在旧清单里的样子，回滚时不卸它们（§4.8 实现说明）。npm 包在全局与本地之间移动 = 删一个、装一个，只改 pip 名字的写法不产生任何动作。
  这些规则只挡住已知会被包管理器另作解释的写法；T08-10 仍须按包管理器自己构造 argv（名字与版本分开传，加 `--` 等），不能把字符串原样拼进命令。
- **留给 T08-6**（已在 T08-6 完成，见 §4.7）：档位名是否属于 harness 可用的档位（接缝 `tool_profiles`）；argv 的大小上限（core 的 `MAX_ARGV_BYTES`）；清单数量的上限（`packages.toml` 至多 1024 项，工具、服务、日程各至多 256、64、64 个）。`diff` 按身份建表比较，单文件 2 MiB 的上限也限住了它的规模。

**工具的出网（T02-15 与出网接线第三部分，协调方 2026-12-13）**：[`tool_exec::tool_by_program`](../../../crates/andromeda-harness/src/tool_exec.rs)（#386）已实现并接入。`andromedad` 的 `KernelTools`（[`executor.rs`](../../../crates/andromeda-daemon/src/executor.rs)）对授权的执行，以**授权时的代际**与执行的程序调用它：程序是一个暴露的命令工具的入口时，执行的总是该代际封存视图里的入口文件；只有工具自己的运行（参数恰好是 `argv[1..]` 加一个输入参数、环境 `Minimal`、工作目录是工作区）在 `allowlist` 时把 `requires.network` 的主机并入出网快照，并得到私有的空 HOME、没有 user site 与解释器变量；主机只来自清单，从不来自调用；`deny_host` 与禁止网段照样在前；清单读不了时拒绝这次执行（T06 §4.12.11）。这种按工具限定主机是合作式的，不是对同账户代码的边界（T06 §4.12，协调方 2026-12-13）。

### 4.4 磁盘布局

```text
$ANDROMEDA_HOME/
├── generations/                    0700 andromeda
│   ├── .lock                       应用与回滚的互斥锁
│   ├── current                     当前代际号（文本，原子替换）
│   ├── good                        最近一个标记良好的代际号
│   ├── pinned.json                 被固定的代际号列表
│   ├── allocated                   发出过的最大代际号（写代际目录之前先写，代际号永不复用）
│   ├── objects/ab/cdef…            内容寻址的文件内容（sha256），跨代际去重
│   └── 000017/
│       ├── meta.json               元数据
│       └── manifest.json           覆盖清单
├── harness.d/                      0755 andromeda
│   ├── 000016/                     已物化的 Andromeda 域目录树（只读）
│   └── 000017/
└── harness -> harness.d/000017     符号链接，切换代际时原子替换
```

`harness` 由真实目录改为符号链接：单次 `rename` 就能原子地切换整棵树。`harness.d/` 只保留当前与上一个代际的物化结果。

`manifest.json`：

```json
{
  "generation": 17,
  "factory_digest": "<出厂层目录树的 sha256>",
  "entries": [
    {"domain":"andromeda","path":"tools/repo_digest/tool.toml","op":"put","sha256":"…","mode":"0644","size":612},
    {"domain":"andromeda","path":"tools/repo_digest/repo-digest","op":"put","sha256":"…","mode":"0755","size":20480},
    {"domain":"lisa","path":"skills/old/SKILL.md","op":"whiteout"}
  ]
}
```

`meta.json`：

```json
{
  "generation": 17,
  "parent": 16,
  "created_at": "2026-12-03T15:04:05Z",
  "source": {"type":"change","change":"<ChangeId>"},
  "proposer": "harness",
  "session": "<SessionId 或 null>",
  "tainted": false,
  "classification": { "ring":"ring2", "direction":"neutral", "kinds":["tool"], "executable":true,
                      "adds_egress":[], "adds_secret_refs":[], "packages":[] },
  "title": "新增 repo_digest 工具",
  "verify": {"ok":true,"checks":[{"name":"tool.selftest:repo_digest","ok":true,"ms":412}]},
  "factory_conflicts": [],
  "marked_good_at": null
}
```

`source.type` 取值：`factory`（出厂代际，通常是第 1 代）、`change`、`rollback`（带 `to`）、`drift`、`factory_update`。

**实现（T08-3）**：[`store/`](../../../crates/andromeda-harness/src/store/mod.rs)，测试在 [`tests/generations.rs`](../../../crates/andromeda-harness/tests/generations.rs)。

- **对象库**：对象文件 0400，读出时按摘要复核，不符即视为损坏（§4.12），文件不存在也是；其他读取错误原样返回，不当作损坏（读不出不等于没有，ADR 0007）；同名对象完好时不重写，损坏时重写。
- **代际目录**：先写在临时名 `.<代际号>.tmp` 下，fsync 后改名到位，所以磁盘上不会有写了一半的代际；指针文件用"写临时文件、fsync、改名、fsync 目录"的方式替换。
- **代际号**：取 `allocated` 与所有代际目录（完整与否）中的最大值加 1。`write` 只接受这个号，并在代际目录出现之前先写 `allocated`。所以最大的代际被丢弃或清理之后，它的号也不会再发出去；崩溃只会跳过一个号，不会重复。
- **指针**：只能指向存在且对象完好的代际；格式不对的指针视为损坏，不当作"没有"。
- **清单条目**：解析 JSON 时与 `write` 时检查同一套规则（`Manifest::check`）：权限位不得含 setuid、setgid、sticky；路径必须是相对路径，逐段不得为空、`.` 或 `..`，不含 NUL 与反斜杠，最长 4096 字节。哪些路径允许出现在变更里由 T08-5 的归类表决定。条目按 `(domain, path)` 排序且唯一；同一个路径不能既是文件又是目录。
- **临时文件**：每个写入用 `.<名>.<pid>.<序号>.tmp`，同一时刻没有两个写入者共用一个名字；写之前先删掉同名文件（只可能是崩溃留下的），否则容器里每次拿到同一个 PID 的 daemon 会在每次启动时卡在同一个名字上（#211 re-review）。
- **元数据**：写入之后只有 `verify`、`tainted`、`marked_good_at` 可以改。`proposer` 取 `harness`、`operator`、`host`、`system` 之一；除出厂代际外都必须有 `parent`，且 `parent` 比本代旧。
- **出厂代际**：首次启动时若没有 `current`，写入出厂代际（编号取 `next_id()`，通常是第 1 代；在记下 `allocated` 之后、改名之前崩溃时是第 2 代，那个 `.000001.tmp` 成为孤儿，没有代码依赖编号为 1；来源 `factory`，覆盖为空，`factory_digest` 为出厂层目录树的摘要），记 `marked_good_at`，先把 `good`、再把 `current` 指向它。这样启动时的回退（§4.10）总有去处。
  - 中途崩溃时：已有出厂代际而没有指针，下次启动复用它，不另写一代；`current` 有而 `good` 没有（旧顺序留下的），补写 `good`。
  - 没有 `current` 却有别的代际：按损坏失败关闭，留给操作员。
- **`source`**：没有字段的取值（`factory`、`drift`、`factory_update`）同样拒绝多余的键。
- **目录树摘要**：对每个普通文件记录其相对路径、权限位与内容摘要，对每个符号链接记录其目标，按路径排序后再求摘要；不存在的根目录按空目录计。
- **锁**：`generations/.lock` 是排他的 `flock`，写代际或指针时必须持有。对象写入不需要锁：临时文件名对每个写入者唯一，同一对象的并发写入各自改名到位、内容相同。
- **根目录**：必须是调用者自己的目录，且组与其他用户没有任何权限位（0700）。

**实现（T08-4）**：[`view/`](../../../crates/andromeda-harness/src/view/mod.rs)，测试在 [`tests/view.rs`](../../../crates/andromeda-harness/tests/view.rs)。

- **物化**：`materialize` 先复制出厂层，再叠加该代际 Andromeda 域的覆盖：`put` 替换同路径的文件或目录，挡路的文件让位给目录，`whiteout` 删除。
  - 完成后文件去掉写位，目录为 0555。
  - 先写在临时名下，再改名为 `harness.d/<代际号>`。同一代际已有目录（可能正在使用）时取名 `<代际号>.1`、`.2`……，从不就地改写正在使用的目录。
  - 出厂层里只能有文件与目录：符号链接可能把视图引到树外，直接拒绝。
  - LISA 域不在这里物化，由应用（T08-8）对齐到 `$LISA_HOME`。
- **锁**：`materialize`、`activate`、`switch_to` 与 T08-3 的写操作一样要传入 `&StoreLock`。否则两个写视图的操作（应用与漂移修复）会互相清掉对方的视图。
- **目录**：写入与切换之前，`harness.d/` 和 `harness` 链接所在的目录都必须是真正的目录（不是符号链接），属于本进程的有效 uid，组与其他用户没有写位；否则失败关闭。之后的操作都按路径进行，这一步保证路径不会被别人换掉。
- **切换**：`activate` 先建一个新的符号链接，再改名覆盖 `harness`，读者看到的不是旧树就是新树。
  - 链接目标是相对的 `harness.d/<名字>`。
  - `linked_generation` 只承认这一种写法。指向别处的链接即使最后一段像视图名（`/x/000017`、`../../y/000017`），也当作不是本存储的视图，启动时替换掉。以 root 读树的一方（`andromeda-init`，#214）先用它校验链接。
  - `harness` 还是普通目录时（代际之前的布局），先把它移到 `harness.d/pre-generations` 留给操作员。
- **`switch_to`**：物化、切换，然后只保留新的与切换前的两个视图（另保留 `pre-generations`）。
- **`ensure_active`**：启动时调用。
  - 持锁计算出厂层两个域的摘要，必要时写第 1 代（T08-3）。
  - 链接已指向 `current`、目录在、且 `current` 的 `factory_digest` 等于本镜像出厂层的摘要，就保持不动；否则物化并切换。所以换了镜像、状态卷不变时，视图按新出厂层重建，不会沿用旧出厂层的文件（§4.1）。T08-14 把这种情况记成一个代际。
- **`harness_view`**：`GET /v2/harness` 的内容。11 个部件按 §4.11 的顺序给出。
  - **Andromeda 域**：从生效的树里读，工具的 `summary` 取自 `tool.toml` 的 `description`。
  - **LISA 域**：从当前代际的覆盖里读，另把出厂插件列为 Ring 0 的 `plugins/andromeda`。`mcp.json` 归在 tools 部件，`heartbeat.json` 归在 schedules 部件。
  - **`mcp_servers`**：`mcp.json` 条目与插件条目多这一项，按名字排序列出配置的 MCP 服务器，**只有名字**（不含命令、参数、环境或 URL，它们可能带密钥）；没有 `.mcp.json` 的插件为空列表，其余条目没有这个键（没有这个键因此不等于“没有服务器”）。
    解析与 V9 用同一个函数（`mcpServers`，插件的 `.mcp.json` 也可以就是这张表）；解析不了时没有 `mcp_servers`，`summary` 写明哪个文件、什么原因。供 `doctor` 的 `mcp_servers` 一项列出第三方服务器（T11-15 推迟，T11 §4.4.4 末尾）；
    测试 `the_view_names_lisas_mcp_servers`（两种形式、没有 `.mcp.json` 的插件为空列表、出厂插件不带、不解析的说明原因、JSON 里不出现命令与 URL）。
  - **`since_generation`**：沿 `parent` 链回溯，找到该项（文件，或目录及其下全部条目）内容未变的最早代际。祖先代际已被清理（T08-15）时，历史从仍在的最老一代算起。
  - **`source`**：只来自出厂层的项为 `factory`；其余取 `since_generation` 那一代的来源。
- **接线（Track A，T04）**：
  - 启动第 8 步打开存储后调用 `ensure_active(&store, &Layout::of(&paths), now)`，错误映射到启动失败码。
  - `GET /v2/harness` 已挂上（T04 §4.3 第 12 步，[`harness_route.rs`](../../../crates/andromeda-daemon/src/harness_route.rs)）：处理函数在阻塞线程上调用 `harness_view(&store, &layout)` 并原样序列化，
    读不出答 503 `storage_unavailable`（`details.reason` 为 `harness_view`）。主体按 00 §4.3（tool 以外都可以）；`viewer` 还没有脱敏器，中间件答 403（T04-13，v0.3）。
  - 线上格式见 [`tests/golden/harness_view.json`](../../../crates/andromeda-harness/tests/golden/harness_view.json)。

**实现（T08-15）**：`GenerationStore::prune`（[`store/prune.rs`](../../../crates/andromeda-harness/src/store/prune.rs)），测试在 [`tests/prune.rs`](../../../crates/andromeda-harness/tests/prune.rs)。

- **删哪些代际**：按 `[generations]` 的 `keep`（至少 1，0 直接拒绝）与 `keep_days`，排在最新 `keep` 个之外，或早于 `keep_days` 天的代际删除。
  - 不删：`current`、`good`、被固定的，以及出厂代际（第 1 代）。F07 的 `factory-reset --level harness` 就是回滚到它。
  - 读不了元数据的也留给操作员。
- **怎样删**：先改名为 `.<代际号>.pruned` 再删，所以代际是整体消失的。代际号不复用：T08-3 的 `allocated` 记着发出过的最大号，删掉最大的代际也不会让它再被发出去。
- **残留目录**：持锁时删掉中断的写入留下的 `.<n>.tmp` 与 `.<n>.pruned`。后者是上次清理改名后没删完的代际，在返回值里补报，保证 `generation.pruned` 不丢。
- **对象回收**：只回收既不被任何剩余代际引用、也不在调用方给出的 `live` 集合里、且修改时间早于 1 小时宽限期的对象（按传入的 `now` 计）。
  - `live` 是仍有效的变更暂存的内容，由 T08-7 给出：待批准、已批准，以及结束后保留 7 天的变更（§4.6）。
  - 宽限期只覆盖"刚暂存、变更记录还没落盘"的窗口。
  - `put` 遇到已有的对象会刷新它的修改时间，所以重新暂存一个旧的、无人引用的对象也能得到宽限。
- **返回值**：删掉的代际、对象数与字节数，以及 `failures`。删除失败不中断清理，已删掉的照样返回；读不了的清单会让对象回收整体跳过，并在 `failures` 里写明原因。
- **谁调用**：andromedad（T04）在每次激活新代际之后、以及每天一次，持锁调用 `prune`。之后按返回值审计 `generation.pruned`：列出代际号、对象数、字节数，有 `failures` 时一并写入。
- **回溯在缺口处停下**：`harness_view` 沿 `parent` 链回溯时，遇到已删除的代际就停在最早还在的那一代。

### 4.5 变更的线上格式

`POST /v2/changes`（harness、operator）：

```json
{
  "base_generation": 17,
  "title": "新增 repo_digest 工具",
  "rationale": "用户要求能快速了解陌生仓库",
  "session": "<SessionId>",
  "operations": [
    {"op":"put","domain":"andromeda","path":"tools/repo_digest/tool.toml","mode":"0644","content_b64":"…"},
    {"op":"put","domain":"andromeda","path":"tools/repo_digest/repo-digest","mode":"0755","content_b64":"…"},
    {"op":"delete","domain":"lisa","path":"skills/old/SKILL.md"}
  ]
}
```

另一种形态：用 `"rollback_to": 15` 取代 `operations`，由内核计算“从当前代际变到第 15 代”的操作集。
这是 harness 请求回滚的唯一方式，回滚因此也要经过归类与策略。

约束：

| 项 | 限制 |
|---|---|
| `session` | harness 提交时必填，且必须是它自己的有效会话；operator 提交时省略 |
| 操作数 | 1–256 |
| 请求体总大小 | ≤ 8 MiB；单文件 ≤ 2 MiB |
| `path` | 相对路径，按 `/` 分段，不含空段、`.`、`..`，不以 `/` 开头，长度 ≤ 512 |
| `mode` | 只能是 `"0644"` 或 `"0755"` |
| `title` | 1–120 字符；`rationale` ≤ 2000 字符 |
| 同一路径 | 在一次变更里只能出现一次 |

响应（201）：

```json
{
  "change": {
    "id": "<ChangeId>",
    "state": "awaiting_approval",
    "base_generation": 17,
    "digest": "<见下>",
    "classification": { … },
    "validation": {"ok": true, "findings": [
      {"severity":"warning","code":"secret_missing","path":"tools/x/tool.toml","message":"引用的密钥 github_token 尚未录入"}
    ]},
    "decision": {"effect":"ask","reasons":[{"code":"executable_content","message":"变更包含可执行内容"}],
                 "approval":"<ApprovalId>"},
    "restarts": ["lisa"],
    "created_at": "2026-12-03T15:04:05Z"
  }
}
```

**摘要**：对 `{base_generation, proposer, operations, classification}` 的规范化 JSON（键排序、无空白）取 sha256；`operations` 按提案的顺序（域与路径排序），
put 取 `{op,domain,path,mode,sha256}`，delete 只取 `{op,domain,path}`；标题、理由、会话与大小不在内。
待确认事项绑定的就是它；人批准的是这个摘要对应的内容，之后内容变一个字节摘要就不同。
唯一的实现是 `andromeda_harness::change::change_digest`（`Proposal::content_digest` 调用它）；客户端拿到上面的变更记录（或变更事项的 `details`）时，
读成 `andromeda_harness::change::DigestInput`（其余字段忽略）再调 `.digest()`，就得到与内核相同的摘要，可在批准前核对（发布第 35 项，Track C 的 `approvals approve`）。
记录里摘要需要的字段都已给出：每个 put（文本文件也一样）的 `mode` 与 `sha256`、`proposer`、与 `ChangeClassification` 的 serde 形式相同的 `classification`。
规范化 JSON 的写法：对象的键按字节序排序，没有空白；字符串按 UTF-8 写出，非 ASCII 字符不转义，控制字符与 `"`、`\` 按 serde_json 转义（`\n`、`\u001f` 这类小写十六进制）；
集合字段（`kinds`、`adds_egress` 等）按记录里给出的顺序，读成类型后的顺序与内核写出的相同。
测试向量（另行计算）在 [`tests/golden/change_digest.json`](../../../crates/andromeda-harness/tests/golden/change_digest.json)，
守护进程侧的 `the_digest_is_computed_from_what_is_served` 从 `GET /v2/changes/{id}` 与事项详情算出同一摘要。

**现状（T08-7 第二部分 a）**：生产中挂上了，经端点表（[`change_routes.rs`](../../../crates/andromeda-daemon/src/change_routes.rs)，测试在 [`tests/change_routes.rs`](../../../crates/andromeda-daemon/tests/change_routes.rs)）。
请求体超过 `[limits] change_body_bytes`（8 MiB）时在中间件里 400（`body_too_large`）；其余限制是 T08-5 `propose` 的，按 00 §4.4 回答：路径、模式、数量、大小、标题与理由的长度、重复路径为 422 `invalid_change`（`details.reason` 给出 T08 的码，如 `path_invalid`），
`operations` 与 `rollback_to` 同时出现或都没有、未知字段为 400，基础代际已不是当前代际为 409 `generation_conflict`，Ring 0 为 403 `ring0_immutable`。
harness 必须带一个它自己建的、未关闭的会话（不认识、内核建的、已关闭的一律同一个 403，不说是哪种），operator 不带（400）。
**被拒的提议留审计**（发布项 53，协调方 2026-12-20；Track B 的注入语料检查它）：请求体解析成变更请求之后的**每一种**拒绝——提出者的会话不对（400、403）、`admit` 的上限（429 `limit_exceeded`）、
T08-5/6/12 的拒绝（400、403 `ring0_immutable`、404、409 `generation_conflict`、422 `invalid_change`，含 `path_invalid`、`path_unmapped`）与 `ChangeService::submit` 的 4xx——都在回答之前写一条 `change.refused`（00 §7，同步）；
写不进去就答 503 `storage_unavailable`，不答那个拒绝。每个被拒请求恰好一条，受已有的请求速率限制。`data` 是 `proposer`、`session`、`tainted`、`code`（拒绝的码，纯字符串）、`paths_count`、`ring`（`ring0_immutable` 时为 `"ring0"`，否则 `null`）
与 `paths`（请求里的路径 `<域>:<路径>`，至多 8 条，`paths_count` 是真实条数），不含内容，也不含内容的摘要。
被拒的那条已知时（路径的环、归类拒绝）排第一：按域与路径一起找（同一路径在两个域里时不会认错），即请求顺序里第一个按自己的域归类得到同一拒绝的操作。
列出的路径里反斜杠写成两个，控制字符转义（`\n`、`\u{1b}`），会隐藏文字、改变人读到的顺序或断行的字符写成 `\u{…}`：与 CLI 的 `output::sanitize` 同一个集合，`andromeda_core::text::is_invisible`（双向文本的嵌入、覆盖、隔离 U+202A–U+202E、U+2066–U+2069 与标记 U+200E、U+200F、U+061C，零宽与不可见的格式字符，行与段落分隔符 U+2028、U+2029，变体选择符，标签字符，韩文填充符）；
每条至多 256 字符，超过时在转义之间截断（不切开一个转义），以 `…` 结尾。被拒的 `rollback_to` 没有路径，它的目标代际写在记录的顶层 `generation`。
事件的主体是提出者的；`session` 只在 harness 带的确是它自己的打开会话时填（否则那个会话号是请求方给的，不能让它把记录挂到别人的会话上），`tainted` 取自该会话
（operator 为 `false`；内核自己的提议为 `true`，与 T02 §4.10 和 `KernelJudge` 一样按带污点处理；没有自己的会话或读不出时为 `null`）。
**没有 `call`**：`POST /v2/changes` 收不到调用号（请求体没有这个字段，也没有请求头；MCP 服务器认领到调用后只用它的会话），所以记录不挂调用，也不编一个。
**解析不了的请求体不写**（协调方决定）：请求体不是一个变更请求（JSON 不合法、未知字段、缺字段，400 `bad_request`）或超过上限（中间件的 400 `body_too_large`）时没有提议可描述，也不能让它成为廉价地写审计的办法。
内核自己的失败（500、503）不是拒绝，也不写。漂移扫描的内核提议经同一个 `stage`，被拒时同样写（主体 kernel，`proposer` 为 `system`），所以被拒的漂移提议留**两条**记录：它自己的 `change.refused` 与扫描的 `drift.reverted`（`proposed: false`，§4.9）。
viewer 这个事件的 `data` 只有 `code`、`ring`、`tainted`、`paths_count` 四个键（T03 §4.4.4）；记录顶层的 `session`、主体与其他字段和每条记录一样给 viewer。
**记录量的上界**（v0.2.0 的已知上界，协调方 2026-12-20 裁定）：限制的是每条记录的大小与请求速率，不是条数。一条记录至多约 8.5 KiB（8 条路径 × 256 字符，最坏每个字符 4 字节 UTF-8，加上 JSON 引号、其余字段与记录本身的字段）；
请求速率上限是每个 UID 每秒 200 个（突发 400，T04 §4.13），所以一个一直提交被拒提议的调用方最坏约每秒 1.7 MiB 审计，约 10 分钟就能把 1 GiB 的审计保留量（T03 §4.4.2 `retain_max_bytes`）轮转一遍，冲掉更早的记录。
这一类问题（任何受速率限制、却能写审计的请求）由“审计防洪（v0.2.x）”统一处理。
暂存内容之前先问 `ChangeService::admit`：待定数达到提出者的上限（harness 48、内核自己 56、operator 64，§4.12），或结束而未生效的变更（`rejected`、`withdrawn`、`superseded`、`rolled_back`）保留着的内容超过 256 MiB（`MAX_REFUSED_BYTES`），都以 429 `limit_exceeded` 拒绝，什么都不写（§4.14）；operator 不受 256 MiB 那一条限制，待定名额也有 8 个只留给 operator（harness 填满哪一个都不能把人挡在外面）。
之后依次 T08-6 `validate`（接缝用内核自己的实现，见 §4.7）、T08-12 `preview`、`ChangeService::submit`，201 返回上面的 `change` 对象：另带 `title`、`rationale`、`proposer`、`session`、`rollback_to`、`tainted`，
以及 `operations`（与 F04 §5.1 的事项详情相同：`{op, domain, path, mode, sha256, size}`，不带内容，让确认摘要的人看得到它覆盖什么）；`restarts` 是提交时预览给出的，存在记录里。
格式由 golden 锁定（[`tests/golden/change.json`](../../../crates/andromeda-daemon/tests/golden/change.json)，列表与预览见 §4.11）。

### 4.6 变更状态机

```text
                 ┌────────────► rejected          校验失败，或策略拒绝
proposed ─校验─► validated
                 ├─ allow ────► approved ─apply─► applying ─► verifying ─► applied
                 └─ ask ──────► awaiting_approval ─批准─► approved         │
                                      │                                    └─失败─► rolled_back
                                  拒绝/过期 ─► rejected

approved / awaiting_approval ─当前代际已变─► superseded
proposed … approved ─提出者撤回─► withdrawn
approved ─批准的事项在使用前被取消（会话关闭）─► rejected
approved（策略放行、没有事项）─提出它的会话关闭，或过期─► rejected
```

- 策略判定为放行的变更停在 `approved`，**仍需显式调用 apply**。提案和生效分两步，是为了让 LISA 先把预览讲给用户听。
- `superseded`：别的变更先生效了，或回滚、漂移采纳造出了新代际。提出者需要基于新代际重新提交。
- 终态：`applied`、`rolled_back`、`rejected`、`withdrawn`、`superseded`。终态的暂存内容保留 7 天后清理。

**实现（T08-7 第一部分）**：[`changes.rs`](../../../crates/andromeda-daemon/src/changes.rs) 的 `ChangeService`，测试在 [`tests/changes.rs`](../../../crates/andromeda-daemon/tests/changes.rs)。HTTP 端点与守护进程接线是第二部分（第二部分 a 已做，见本节末尾），`verifying` 与 `applied` 之间的验证是 T08-9。

- **记录**：`kernel/changes/<id>/change.json`（目录 0700，T08-8 的 `apply.journal` 在同一目录），临时文件、fsync、改名、目录 fsync。内容是状态、T08-6 封好的提案、§4.5 的 `validation` 与 `decision`、提交时会话是否带污点、时间与终态的 `result`。
  格式由 golden 锁定（[`tests/golden/change_record.json`](../../../crates/andromeda-daemon/tests/golden/change_record.json)）。
  文件改名到位就算存下：之后只是目录 fsync 失败时只记警告，内存随之更新，与确认代理的事项相同（评审 #269 次要 5）；改名之前失败则内存与磁盘都不变。
  启动时全部读回；读不出的记录让启动失败，不跳过（变更不能悄悄消失）；只有日志没有记录的目录不算变更。
- **状态**：`ChangeState::may_become` 就是上图的箭头，测试逐对锁定全部 121 个组合。只有 `approved` 能进 `applying`，终态不再变。唯一的例外不经 `may_become`：未验证的 `applied`（`result.verified: false`），它的代际在下次启动被第 8 步回滚时，由 `ChangeService::recovered` 转 `rolled_back`（协调方 2026-12-13，见 T04 §4.3 第 8 步）。
  比上图多一条 `approved → rejected`：人批准的事项在使用前被取消（会话关闭，F04 §5.2）时，变更随之被拒。
  应用没有改动任何东西就失败的（`drift_pending`、`recovery_pending`、内部错误）退回 `approved`（§4.8 第 3 步）；`recovery_pending`（另一次生效的日志还在）答 409，与 `drift_pending` 相同（#464 复审）。`generation_conflict` 转 `superseded`，`package_failed` 转 `rolled_back`。
- **审计**（00 §7）：提交时写 `change.proposed`（主体为提出者：harness、operator，内核自己的变更为 kernel；`data` 是摘要、基础代际、操作数、归类与校验发现的代码，不含标题等 harness 的原话），之后每进入一个终态写一条：
  `applied` 写 `change.applied`，`withdrawn` 写 `change.withdrawn`，`rejected`、`superseded`、`rolled_back` 都写 `change.rejected`（00 §7 为变更的生命周期只登记了这四个事件名，`data.state` 区分是哪一种；`change.refused` 是没能成为变更的请求的，见 §4.5）。
  记录的顶层 `change` 为变更 ID；`data` 含新旧状态、摘要、提出者与会话、T02 的 `effect`、所用事项 `approval`、污点与 `result`。撤回与应用的主体是调用方（`Caller`：harness 的会话或 operator），其余终态的主体是 kernel。
  **先写审计再存记录**，审计写不进去就不转换、返回 503（T04 §4.12）。唯一的例外是生效之后（见下面的“生效之后”）。中间状态（`validated`、`awaiting_approval`、`approved`、`applying`）不单独记：询问与批准见确认代理的 `approval.*`，它们对变更类事项也带顶层 `change`。
- **提交**（`submit`，在 T08-5 `propose`、T08-6 `validate` 与 T08-12 `preview` 之后）：
  - 先核对内核自己给的输入：提案的摘要必须等于按内容重算的摘要（封过），预览的摘要必须等于提案的摘要；否则返回 500 `internal_error`，什么都不记、不问任何人（人批准的摘要永远是给他看的那份内容）；
  - 待定（`proposed` 到 `approved`）达到提出者的上限（`pending_limit`）时返回 429 `limit_exceeded`（§4.12）；
  - 写 `change.proposed`，存 `proposed`；
  - 有 error 级发现即 `rejected`，`result` 是那条发现，不再问 T02；`validation.ok` 为假却没有 error 级发现（T08-6 自相矛盾）同样 `rejected`，`result.code` 为 `validation_failed`；
  - 否则 `validated`，交给 T02（接缝 `ChangeJudge`，第二部分经会话信封接通）：`allow` 停在 `approved`（仍需显式 apply），`deny` 转 `rejected`，
    `ask` 向确认代理登记变更类事项后转 `awaiting_approval`；代理以上限拒绝时转 `rejected`，原因随之记下。
  - T02 或确认代理在判定时不可用：变更转 `rejected`（`result.code` 为 `policy_unavailable` 或 `storage_unavailable`），返回 503，不会停在 `validated` 占着待定名额无人推进。
  - `submit` 全程持写锁，T02 与确认代理慢时其他转换要等（评审 #269 的 NOTE，未改）：正因如此，别的操作看到的 `proposed`、`validated` 只能是提交中途崩溃留下的，由 `sync` 收尾（下）。
  - 事项的 `details` 按 F04 §5.1：`proposer`、`base_generation`、`title`、`rationale`、`classification`、带 `sha256` 与 `size` 的 `operations`，
    以及与 §4.11 预览相同的 `files`（文本差异）与 `effects`（重启、新出网、新密钥引用、软件包），`why` 是 T02 的原因，`taint_sources`；另有 `warnings`，即 T08-6 的全部发现，
    其中 V11 的 `package_next_start`（apt 通道关闭或不可用时下次启动才装）让批准的人看得到“下次启动生效”。格式由 golden 锁定（[`tests/golden/change_approval_details.json`](../../../crates/andromeda-daemon/tests/golden/change_approval_details.json)）。
  - 事项的 `approval.requested` 以提出者为主体：operator 的变更在主体分离降级时也会询问（T02 §4.10 第 3 行条件不满足），记为 operator 而不是 kernel。
- **跟随代理**（`sync`，F04 §4.2 第 10 步；启动时、每次决定后、每次会话关闭后与每次应用之前运行，可重复）：
  - `awaiting_approval` 的事项已批准转 `approved`；
  - `awaiting_approval` 或 `approved` 的事项被拒、过期、被取消（会话关闭会取消已批准未用的，F04 §5.2）、已用掉、已删除，或不是本变更自己的变更类事项，都转 `rejected`，`result.state` 记下原因（`foreign` 为后者）；
  - `proposed`、`validated` 是提交中途崩溃（或存不下结果）留下的：转 `rejected`（`result.code` 为 `submit_interrupted`，提出者重新提交），它可能已登记的事项一并取消（`change_rejected`）。
  - 策略放行的 `approved` 没有事项可跟随：提出它的会话已关闭（`result.code` 为 `session_closed`，与事项被取消对应；确认代理在会话关闭时当场告诉变更服务，漏掉的由 `sync` 经 `ChangeService::with_sessions` 查出），
    或自创建起过了 `[approvals] change_ttl_seconds` 仍没人应用（`change_expired`，提出者重新提交），都转 `rejected`。会话已关闭的变更本来就没有 harness 能应用（应用要求提出它的会话仍打开）。
  这样每个待定变更都有东西推进，不会一直占着 64 个名额。
- **撤回**（`withdraw`）：提出者自己的会话或 operator，且变更仍待定；事项一并取消（`change_withdrawn`）；`change.withdrawn` 记下是谁。终态返回 409。
- **取代**（`supersede`）：每次生效后，基础代际早于当前代际的待定变更都转 `superseded`，事项取消（`change_superseded`）；`apply` 成功后自动运行。
  不是由变更造成的生效也一样（`change_routes::follow_generation`）：在线回滚与验证失败后的自动回滚在请求答复之前运行，漂移采纳之后由 `DriftProposals::adopted` 运行，其余（启动时的回滚、自动回退、上面没做成的）由 `maintain` 每 30 秒补上。
  否则它们留在审批队列里，人批准了也只会得到 `generation_conflict`。只取代“更早”的：每次生效都造出更大的代际号，基础比所读的 `current` 还新的变更是读取之后提出的，不算过期。
- **应用**（`apply(id, expected_digest, by)`）：状态必须是 `approved`（否则 422 `approval_required`，终态 409）。**用存储的内容重新计算 `content_digest()`**，必须同时等于封好的摘要、调用方的 `expected_digest`，
  以及人批准的事项的摘要；事项必须是本变更自己的、类型为 `change`、已批准且未用掉。所以批准绑定的是内容而不是变更 ID：批准后在磁盘上换内容、或把别的变更的事项挂过来，都在调用 T08-8 之前被拒（有测试）。
  事项已不再有效（被取消、已用掉、已删除）或不是本变更自己的（`foreign`）时变更就地转 `rejected` 并返回 409，而不是让它停在 `approved`、每次 apply 都得到一个误导的 422；
  这是应用前先跟随事项（上文“跟随代理”）的结果。
  然后转 `applying`，把 `ApprovedChange` 交给 T08-8（接缝 `Applier`）。`ApprovedChange` 带变更 ID、提案、摘要、污点、所用事项与调用方，字段私有，只有 `apply` 在上面的核对之后构造，
  所以接缝拿不到这些核对没见过的提案、摘要或污点（评审 #243 次要 6、#269 阻塞 2；有 `compile_fail` 文档测试）。第二部分的 `Applier` 全部取自它，并在 `acknowledge` 之前写 `generation.activated`（带所用事项）。
- **生效之后**：新代际已经生效，变更就是已应用的，`apply` 一定返回成功（评审 #269 次要 2）。依次：
  1. 写 `change.applied`（顶层 `generation` 为新代际，`data.approval` 为所用事项，主体与会话为调用方），于是日志里有一条记录把事项、变更与新代际连起来；
  2. 置事项的 `consumed_at`（取 `apply` 的 `now`）：使用先有记录，再标记，与调用类的 `call.authorized` 相同；
  3. 转 `verifying` 再转 `applied` 并存下，`result` 记新旧代际；
  4. 取代基础代际过期的待定变更。
  其中任何一步失败都只记日志，不返回错误。记录存不下时内存里是 `applied`，磁盘上仍是 `applying`，由第二部分启动时按 T08-8 `recover` 的结果收尾；没能取代的变更由下一次 `supersede` 处理，应用时也会得到 `generation_conflict`。
- **应用失败**：
  - 没有改动任何东西的失败（`drift_pending`、内部错误）退回 `approved`，事项保持未用，留给重试；
  - `generation_conflict` 转 `superseded`，事项取消（`change_superseded`）；
  - `package_failed` 转 `rolled_back`。这次批准已经用过（软件包装过又撤掉），所以与生效之后相同：`change.rejected`（`data.state` 为 `rolled_back`，`data.approval` 为所用事项）写下之后，置事项的 `consumed_at`，
    而不是让它一直显示为“已批准、未使用”，直到会话关闭（#269 复审次要 1，有测试）。
  - 都是先改状态，再取消或标记事项（失败只记日志：已结束的变更的事项不再被 `sync` 与 `apply` 采用）。终态的审计写不进去时不进终态，退回 `approved`，事项不动：再 apply 会遇到同样的失败，下次生效会取代它。
  崩溃后停在 `applying`、`verifying` 的记录由第二部分在启动时按 T08-8 `recover` 的结果收尾。
- **已知的不一致**（#269 复审的 NOTE，未改）：
  - `apply` 分两段持写锁（核对并转 `applying` 一段，T08-8 返回之后一段），中间调用 T08-8 时不持锁。会话恰在这时关闭，`cancel_session` 会取消这个正被使用的事项，之后 `consume_at` 见它已不是 `approved`，什么也不做。
    于是日志里先有 `approval.cancelled`，后有指向同一事项的 `change.applied`。授权在 `apply` 入口已经核对过（已批准、未用、摘要一致），所以这不是绕过，只是两条记录的先后与事实相反。
  - 先写审计再存记录，所以审计写进去了、存储却失败时，日志比记录超前：留下一条没有对应记录的 `change.proposed`；或者一个由策略放行、没有事项的变更留下一条 `change.withdrawn`，记录却仍是 `approved`，之后还能 apply。
    这是失败关闭的方向：没有哪个转换不留记录，日志只会多出一条（之后的 apply 照样先写 `change.applied`）；而且要存储出故障才会出现。
- **清理**：`live_objects` 给出待定、应用中与结束不满 7 天的变更暂存的对象，作为 T08-15 `prune` 的 `live`；`retain` 删除结束满 7 天的记录，目录里还有应用日志的保留给启动时的恢复。
- **第二部分 a（已做）**：守护进程在第 10 步末尾、会话服务之后打开 `ChangeService`（`kernel/changes`；读不出的记录让启动以 `sessions_unavailable` 失败，变更不能悄悄消失），随即 `sync` 一次，留在 `Booted.changes`；`/v2/changes` 的六行经端点表挂上（§4.5、§4.11）。
  - **T02**（`KernelJudge`，T02 §4.10、§4.12）：harness 的变更在提出它的会话里判定（`SessionService::judge_change`：信封、授权、模式与污点，`taint_sources` 交给事项），会话已不是 harness 的未关闭会话时 `Deny`（`session_closed`）；
    operator 的变更直接查表（`change_rows`，无污点，有人在场；主体完全分离时才是第 3 行）；内核自己的变更（漂移还原，`system`）按带污点查表。后两者基础代际不是上下文的代际时 `Deny`（`generation_conflict`），与 `evaluate` 对会话一致。
  - **应用**：`Applier` 是内核的槽（`Booted.applier`，`ApplierSlot`），默认 `NotWired`。`ChangeService::apply` 在摘要核对之后、看事项之前先问 `Applier::wired()`：没有接线就返回 503 `apply_unavailable`（`details.reason` 为 `not_wired`；00 §4.4，协调方 2026-12-12 定：`sandbox_unavailable` 会让人去查沙箱），
    变更原样停在 `approved`（连 `applying` 都不进），事项不看也不用，什么都不审计（协调方的第 1 条护栏，有测试）。Track B 的生产 `Applier` 一行 `applier.set(…)` 换上。
  - **T08-9 的结果**：`verification_failed`（已回滚）转 `rolled_back`，事项算用过，与 `package_failed` 相同（422 `invalid_change`）；
    `verification_unrecovered`（验证失败且回滚不成）转 `applied`：那一代就是当前代际，所以变更确实生效了，`result` 记 `verified: false`、失败原因与 `ApplyFailure.activated` 给出的新旧代际，照常写 `change.applied`、用掉事项、取代旧基础上的待定变更；`apply` 返回 200。
    不带 `activated` 的 `verification_unrecovered` 被拒绝（500，ADR 0007：没有代际号的 `applied` 说得比知道的少），变更留在 `applying`，由下次启动第 8 步的恢复收尾（下）。
    `Settled::Superseded` 由生产 `Applier` 报为 `generation_conflict`，转 `superseded`（已有）。部件未就绪（`components_not_ready`）与 `not_wired` 同答 503 `apply_unavailable`，变更退回 `approved`、可稍后重试。
    Track B 的生产 `Applier` 接上之后，生产构建只在执行器服务打不开、因而没有软件包步骤时，对改 `packages.toml` 的变更答 `not_wired`（`details.part: "packages"`；在变更进入 `applying` 之前判定，变更原样停在 `approved`，没有日志、没有代际、事项不用；协调方 2026-12-13）；其余只剩 `components_not_ready`（第 13、14 步之前）。
  - **生产 `Applier`（T08-7 第二部分，[`applier.rs`](../../../crates/andromeda-daemon/src/applier.rs)，测试在 [`tests/applier.rs`](../../../crates/andromeda-daemon/tests/applier.rs)）**：启动时由 `applier.set(…)` 放进槽里。对一个 `ApprovedChange` 依次做三件事：
    1. 在 `spawn_blocking` 里跑 T08-8 的 `apply`；
    2. 同步写 `generation.activated`（带变更、所用事项、调用方、污点、`source: "change"`）。试两次仍写不进去时不 `settle`（`settle` 会确认日志，记录就永远丢了）：日志保留，内核上下文指向这一代但不重载，下次启动之前之后的 `apply` 都答 `recovery_pending`；答 `verification_unrecovered` 并带上代际，变更转 `applied`（未验证），下次启动补记（#345）；
    3. 调 T04-11 的 `activation::settle`。
    - 结果对照：验证通过答 `Ok`；回滚了答 `verification_failed`（回滚自己验证也失败时如实说明，那个回滚代际留在当前等人处理）；没验证也没回滚答 `verification_unrecovered`（带代际，内核上下文指向它）；被别的激活抢先答 `generation_conflict`；T08-8 拒绝时答它自己的代码，什么都没切换。
    - 留在当前、验证失败的代际就是给人的待处理项（T04-12，见 T04 §4.6“代际激活后的重载”的已知限制）：下次启动时变更代际会被回滚，但变更记录仍是 `applied`（已知缺口，第 8 步的 PR 补上）；验证失败的回滚代际留在当前，在 Track A 的健康检查之前看不到。
    - 第 13、14 步的部件经 `PartsCell` 交给它（`Booted::set_parts`，`serve` 在拉起服务与调度器之后调用）。在那之前答 `components_not_ready`，变更退回 `approved`。
  - **请求断开不影响应用与回滚**：`POST /v2/changes/{id}/apply` 与 `POST /v2/generations/rollback` 各在自己的任务里跑到结束（[`activation_tasks.rs`](../../../crates/andromeda-daemon/src/activation_tasks.rs) 的 `Activations`），请求只是等它的结果。
    客户端放弃、连接超时、或者变更重启的正是发起请求的 `lisa`，切换之后的重载、验证、回滚与日志确认照样做完；从前这些随请求一起丢掉，变更停在 `applying`，之后的每次应用都答 `recovery_pending`，直到重启。
    守护进程关闭时，进行中的应用与回滚在请求的 5 秒宽限里等，到时在停服务**之前**切断（否则 `lisa.health` 会因为 LISA 正在被停而失败，把好的代际回滚掉），留下的日志由下次启动第 8 步收尾；关闭开始之后的应用答 503 `components_not_ready`，什么都不动。
    测试：`an_apply_whose_request_is_dropped_runs_to_its_end`、`an_apply_outlives_the_idle_timeout_and_its_connection`（真实套接字）、`the_shutdown_cuts_an_apply_short`、
    `a_rollback_whose_request_is_dropped_runs_to_its_end`，以及经生产 `Applier` 的 `an_apply_dropped_while_it_is_verified_is_settled`（`tests/e2e_apply.rs`）。
  - **跟随代理**：启动时、每个变更请求之后、以及运行期间每 30 秒（`change_routes::maintain`）调用 `sync`；`retain` 每天一次（启动时先一次）。
    确认代理移动变更类事项时当场推进它的变更（#409 评审）：`decide`、`cancel`、`cancel_session`（会话关闭，F04 §5.2）、`cancel_stale`（关闭时漏掉的）与 `expire`
    写完之后、回答调用方之前告诉 `ChangeFollower`（变更服务，启动第 10 步末尾登记，代理只持弱引用），后者对每个涉及的变更调用 `sync_change`（只跟随这一个）。
    所以批准之后立即 `POST /v2/changes/{id}/apply` 得 200，拒绝之后立即应用得 409 `revision_conflict`，会话关闭返回时它的变更已是 `rejected`。
    变更服务自己对事项做的（`cancel_change`、`consume_at`）不通知：那时它持着自己的锁。
    `apply` 也在看变更状态之前先跟随它的事项（同一把锁下），跟随者没有传到的照样算数：跟随失败（记日志，等每 30 秒一次的跟随）、没有登记跟随者（单独打开的服务），
    以及长轮询的等待者先看到了决定（代理提交时就 `send_replace` 唤醒等待者，放开锁之后才告诉跟随者）而变更还没推进；两处有意重叠，各有测试与变异检查。
    `cancel_session`、`cancel_stale` 与 `expire` 中途有一项写不进去时，之前已移动的事项照样告诉跟随者，再返回错误。
    跟随失败只记日志，由每 30 秒一次的跟随补上。
  - **启动时收尾**（`ChangeService::recovered(change, Recovered, now)`，接缝给 #345 的第 8 步恢复）：`Recovered` 的变体与字段就是 #345 的 `ChangeOutcome`：
    `Activated { generation, previous, verified }` 转 `applied`（未验证时 `result.verified: false`），由 kernel 写 `change.applied`、用掉事项、按激活取代旧基础上的待定变更；
    `RolledBack { failures }` 转 `rolled_back`，事项算用过；`NotActivated` 退回 `approved`，事项不用。服务不认识的变更 ID（回滚与收编漂移的日志也会列出）、不在 `applying`/`verifying` 的变更跳过（debug 日志）。
    守护进程在 `ChangeService::open` 之后、第一次 `sync` 之前先交给它第 8 步给出的列表（`Booted.recovered_changes` 逐个变体映射，`Unknown` 丢掉，`change_routes::recovered_of`），
    再对仍在 `applying`/`verifying` 的每个变更问代际库（#345 的 `start_recovery::outcome_of`，`change_routes::stuck_outcome`，代际库在这之前打开）：第 8 步已确认日志之后的崩溃也查得到。
    代际库没指向任何代际（`Unknown`）或读不了（记日志）时变更留着、等下次启动，**绝不**当作 `NotActivated`：一个已激活而没记下的变更回到 `approved` 会被应用两次（ADR 0007）。
    测试：`tests/change_routes.rs` 的 `a_change_a_crash_left_applying_is_applied_at_the_next_start`（日志已确认，从代际库得出 `applied`、未验证）、
    `a_change_the_store_names_nothing_for_stays_applying`、`a_change_cut_short_before_the_switch_is_not_activated`（第 8 步撤销切换之前的日志，变更回到 `approved`）。
  - **还没接的**：`live_objects` 交给 T08-15 的 `prune`（`prune` 在生产中还没有调用方，见 §4.14 的缺口）。
  被拒的变更没有冷却期，LISA 可以立即重新提交（评审 #269 的 NOTE 指出这与 F04 §3.4 的防审批疲劳措施有张力，需要 owner 决定）。

### 4.7 校验与归类

全部是确定性检查，按顺序执行，遇到 `error` 级发现即转 `rejected`：

| 序 | 检查 | 失败码 |
|---|---|---|
| V1 | 请求格式、大小与数量限制 | `bad_request` / `invalid_change` |
| V2 | 路径规范化与约束 | `path_invalid` |
| V3 | 路径能映射到 §4.2 的某一行 | `path_unmapped` |
| V4 | 触及 Ring 0 | 403 `ring0_immutable` |
| V5 | 按类别解析清单（TOML 语法、schema、未知字段即拒绝） | `manifest_invalid` |
| V6 | 交叉引用：工具入口文件存在；服务的 `after` 不成环；日程动作合法；清单里的名称与目录名一致 | `reference_invalid` |
| V7 | 嵌入密钥扫描：私钥头、常见 key 前缀、**以及与密钥库里任何已存值的逐字比对** | `embedded_secret` |
| V8 | 可执行内容检测：模式 0755、以 `#!` 开头、工具入口、服务的命令、带 `command` 动作的界面项、HTML 面板、插件与 MCP 服务器配置 | 不失败，置 `executable` |
| V9 | 出网检测：服务商上游主机、通道、工具的 `requires.network`、HTTP 类 MCP 服务器，与当前代际比对出新增项 | 不失败，填 `adds_egress` |
| V10 | 密钥引用检测：与当前代际比对出新增项 | 不失败，填 `adds_secret_refs` |
| V11 | 软件包差异；镜像里没有的管理器；apt 通道执行不了的写法 | 填 `packages`；没有该管理器时 `manager_unavailable`；出网代理没有运行时，npm、pip、cargo 的安装（不含删除）也是 `manager_unavailable`；apt 带版本号、名字不合 Debian 规则、一次超过 256 个名字时 `manifest_invalid`；apt 推迟到下次启动时给 `package_next_start` 警告；要卸的 apt 包不是 Andromeda 装的不是失败：只去掉清单里的这一行，包留在系统上（#225 re-review） |
| V12 | Ring 1 的方向：调用 T02 的比较器，对每个受影响的规则给出收紧、放宽或中性 | 不失败，填 `direction` |

归类结果组成 `Action::HarnessChange`，连同会话的信封（含污点状态）交给 T02 判定。

**实现（T08-5，V1–V4）**：[`change/`](../../../crates/andromeda-harness/src/change/mod.rs)，测试在 [`tests/changes.rs`](../../../crates/andromeda-harness/tests/changes.rs)。

- **`propose(store, layout, request, submitter)`**：把请求变成 `Proposal`（内容已暂存进对象库，带初步归类与摘要）。按以下顺序检查：
  1. 标题与理由的长度；
  2. 提交者与 `session` 的对应关系：harness 必须给出，operator 与 system（内核自己，例如漂移还原，T08-13）必须不给。提交者取自调用方，不取自请求体；它记在提案的 `proposer` 里并计入摘要，T02 不必靠 `session` 是否为空去猜；
  3. `base_generation` 必须等于 `current`，否则立即返回 `generation_conflict`；
  4. `operations` 与 `rollback_to` 只能有一个；
  5. V1 的数量、单文件与总大小，同一路径不得出现两次，一个路径不能既是文件又是目录；
  6. 模式只能是 0644 或 0755，内容是严格的 base64（拒绝空白与非规范的填充）；
  7. V2：路径不超过 512 字节，逐段不得为空、`.`、`..`。`classify_path` 自己也先做这项检查（`path_invalid`），所以预览、漂移扫描等直接调用它的地方也不会把 `tools/x/../../policy/a.toml` 当成工具；
  8. V3、V4：§4.2 的归类表。
     - Andromeda 域用本模块的表。
     - LISA 域整份交给 T11 的 `andromeda_lisa::layout::classify`，T08 不留副本。T11 归为 Ring 0 的（`plugins/andromeda/**`、`skills/andromeda-*/**`、`.home/**`、`config.env`）以 `ring0_immutable` 拒绝；不跟踪的、结构目录、以及被拒的路径（如 `skills/<slug>/tool.js`，附 T11 给的理由）以 `path_unmapped` 拒绝。
- **初步归类**：
  - 环取各路径的最内层；`kinds` 是各路径的类别。
  - `executable` 在三种情况下为真：路径本身算可执行，模式带任一执行位（回滚会原样复制覆盖里的模式），或内容以 `#!` 开头。删除不算。
  - **方向**：Ring 1 的变更先记为 `loosen`，其余为 `neutral`。T02 规定无法证明没有变宽的按放宽处理；在 V12（T08-6）用 T02 的比较器给出真正的方向之前，删除规则文件或回滚到一次收紧之前，都不会以 `neutral` 不问人就放行。V12 会替换这个值。
  - 其余字段（新增出网、密钥引用、软件包）由 T08-6 的 V8–V12 补全。
  - 最后用 T01-10 的 `ChangeClassification::validate` 核对。
- **摘要**：对 `{base_generation, proposer, operations:[{op,domain,path,mode,sha256}], classification}` 的规范化 JSON 取 sha256，delete 只取 `{op,domain,path}`（`change_digest`，§4.5）。T08-6 改动归类后调用 `seal()` 重新计算。标题与理由不在摘要里。应用时（T08-8）重新计算并与批准所绑定的摘要比较。
- **暂存的内容**：提出时就存进对象库。等待批准超过清理宽限期的变更，由 T08-7 把仍有效的变更的摘要作为根传给 `prune`（§4.10 的 T08-15），否则内容会在批准前被回收。待定变更的数量上限（§4.12，64 个）同样由 T08-7 执行。
- **线上格式**：请求与提案见 [`tests/golden/change_request.json`](../../../crates/andromeda-harness/tests/golden/change_request.json) 与 [`tests/golden/proposal.json`](../../../crates/andromeda-harness/tests/golden/proposal.json)；每一层（包括每个操作内部）都拒绝未知字段。
- **`rollback_to`**：对两代覆盖涉及的每个路径，比较当前代际与目标代际的生效内容。生效内容取覆盖，否则取出厂层的文件；LISA 域没有出厂内容。两者不同就生成一个 put（目标的内容，出厂文件的权限归一为 0644 或 0755）或一个 delete。生成的操作照常归类，所以放宽照样要确认。没有可改的内容时拒绝。出厂层里读不出的文件或符号链接是错误，不当作"不存在"去生成删除。

**实现（T08-6，V5–V12）**：[`change/validate/`](../../../crates/andromeda-harness/src/change/validate/mod.rs)，测试在 [`tests/validate.rs`](../../../crates/andromeda-harness/tests/validate.rs)。

- **`validate(store, layout, &mut proposal, &validators)`**：对提案生效后的内容按序跑 V5–V12。
  - **看的是树，不是操作**：旧树是基础代际；新树是基础代际的覆盖按应用（T08-8）的规则叠上各操作，再按物化（T08-4）的规则展开。被检查的文件 = 提案 put 的路径 ∪ 两棵树里内容或权限位不同的路径（删除一个覆盖文件可能让出厂目录重新出现）。
  - **结果**：`Validation { ok, findings }`，即 §4.5 的 `validation`。遇到第一个 error 级发现即停，`ok = false`，提案原样不动，由 T08-7 转 `rejected`；全部通过时补全归类并调用 `seal()`。警告（`secret_missing`、`cost_budget_without_pricing`、`unused_setting`（§4.3）、T05 的发现）不影响 `ok`。
- **V5**：
  - `harness.toml`、`packages.toml`、`tools/<name>/tool.toml` 用本模块的解析器；`entry.argv`、`selftest.argv` 各自合计不超过 core 的 `MAX_ARGV_BYTES`；`packages.toml` 至多 1024 项。
  - `models/*`、`policy/*.toml`、`services/*.toml` 任一文件变化时，整层交给接缝检查。
  - **去掉默认路由**（发布项 46）：`models/*` 变化后新代际没有默认（`chat`）路由、而基础代际有，给警告 `removes_default_route`（路径 `models/routes.toml`）：变更仍然有效，但新代际上 `model.route` 不适用（§4.8），LISA 在重新设置路由之前没有默认模型。
    接缝的 `ModelFacts::default_route` 说出编译出的路由有没有 `chat`。码是常量 `andromeda_harness::change::REMOVES_DEFAULT_ROUTE`。
    **它是 T02 的询问原因**（协调方 2026-12-14 裁定）：守护进程把校验报告交给 `ChangeJudge::judge`（类型里就要求），按这个常量设 `ChangeFacts.removes_default_route`，T02 §4.10 第 8 行以原因码 `removes_default_route` 询问。
    基础代际的模型文件编译不过时比较不了，给警告 `default_route_unknown`（常量 `DEFAULT_ROUTE_UNKNOWN`，同一路径），T02 按判断不了处理、同样询问（ADR 0007）。测试 `a_base_that_does_not_compile_cannot_tell_and_says_so`。
    测试 `tests/validate.rs` 的 `removing_the_default_route_is_warned_of`（基础没有路由时不警告；删去 `chat`、只留别的用途、删掉整个文件都警告；换一个模型不警告）、
    守护进程 `tests/change_routes.rs` 的 `dropping_the_default_route_is_warned_of`（经 T05 自己的注册表）。
  - `schedules/*.toml` 按调度器加载时的全部规则检查（T04 §4.7 的 `ScheduleManifest::parse` 与 T11-12 的 `schedule::validate`）：调度器会拒绝的清单（`every = "5s"`、写错的 cron、未知键、空提示）在这里就是 `manifest_invalid`，不会等到应用之后才验证失败、整个变更回滚。
  - `ui/**/*.toml` 先查 TOML 语法（其余规则属 T08-16）。
  - LISA 域：`mcp.json` 与插件的 `.mcp.json` 必须是服务器表；带 `url` 的服务器必须能唯一读出主机，HTTP 类却没有 `url` 的拒绝。`channels.json` 的每个通道必须能说出所到的主机。`heartbeat.json` 必须有 `tasks` 数组。三者的 `${VAR}` 不得引用网关令牌变量、`LISA_WEB_TOKEN` 与 `ANDROMEDA_*`（T11 §4.12）。
  - **URL 的主机**（`url_host`）：协议只能是 `http`、`https`、`ws`、`wss` 且后接 `//`，端口只能是数字，主机须通过 `HostPattern::exact`（字母、数字、`-`、`.` 或 IP 地址）。所以带用户信息、反斜杠、百分号、空白或控制字符的读不出主机，一律拒绝（不同解析器会读出不同主机，例如 WHATWG 会去掉换行）；`https:host` 这类省略 `//` 的写法也拒绝。读不准的主机不猜。
  - 清单必须是 UTF-8。
- **V6**：
  - **工具**：受影响的每个工具目录，有文件就必须有 `tool.toml`；清单引用的文件（入口、`input.schema`、自检程序）在新树里存在；`requires.profile` 是 harness 工具可用的档位（接缝）。名称与目录不符由 `ToolManifest::parse` 报出。
  - **服务**：经接缝检查，见下。
  - **日程**：`name` 等于文件名，`action.kind` 只能是 `lisa_heartbeat`、`lisa_prompt`（这两条是 `reference_invalid`，其余见 V5）。
  - **数量**：工具、服务、日程各至多 256、64、64 个；只在变更使数量增加且超限时拒绝（`manifest_invalid`）。
- **V7**：被检查的每个文件的内容与路径，以及提案的标题与理由。
  - **私钥头**：PEM、OpenSSH、PKCS#8、PGP、SSH2、PuTTY。
  - **常见 key 前缀**：`sk-ant-`、`sk-proj-`、`ghp_`、`github_pat_`、`AKIA`、`AIza`、`xoxb-` 等；前缀须在词首，且后接足够长的 key 字符，所以 `sk-learn`、`task-…` 不算。
  - **已存密钥值**：T05 `SecretStore::scan`（原文、base64、hex）。
  - 发现只写密钥名或 key 的种类，从不写值。回滚同样检查，之后才录入的密钥也挡得住。
- **V8**：重新计算 `executable`，不沿用 T08-5 的值。以下任一即为真：
  - 路径本身可执行（归类表映射不了的路径也算）；
  - 权限位含执行位；
  - 内容以 `#!` 开头（含 UTF-8 BOM 之后）；
  - `ui/` 下的 TOML 含 `command` 或 `html`（任意子表的 `type`），或出现 `argv`、`command` 键；
  - 面板资源随所属面板，面板清单缺失或无法解析时算可执行；`ui/` 下其他文件也算可执行。
- **V9**：
  - **`generation_hosts(store, layout, generation, models, channels)`**（公开）：一个代际的服务商上游（接缝）、通道（接缝）、工具的 `requires.network` 与 `mcp_http` 服务器、`mcp.json` 与插件 `.mcp.json` 里的 HTTP 服务器，排序去重。解析不了的清单不贡献主机（少给是关闭的一侧）。Track A 把当前代际的这份列表作为 T02 `harness_egress_hosts` 的 `manifest`。
  - **`adds_egress`**：新树的主机中旧树没有覆盖的，文本形式（`host` 或 `.后缀`）。后缀覆盖其下的主机与更窄的后缀，不覆盖裸域名（T02 §4.11）。
- **V10**：新树中工具 `requires.secrets` 与服务商（接缝）引用的密钥，减去旧树的；尚未录入的给 `secret_missing` 警告。
- **V11**：`packages.toml` 变化时，为 `PackagesToml::diff` 的安装项与删除项的名称，安装在前，各名称一次。旧清单解析不了时按空处理。
  - 按上文“何时生效、何时拒绝”（协调方，2026-12-06）：接缝 `package_managers` 对每个管理器给出 `PackageAvailability::Now`、`NextStart(原因)` 或 `Unavailable(原因)`。`Unavailable` 拒绝（`manager_unavailable`，写明哪个管理器、为什么）；`NextStart` 接受，并给一条 `package_next_start` 警告（列出推迟的项与原因），T08-7 把它放进审批详情。
  - v0.2 的 Linux 镜像用 `ImagePackageManagers { apt_channel, programs }`：`apt_channel` 是 T06 的 `privileged_executor()`（不是助手的 `available`：`auto` 加 personal 姿态下助手报告可用，`andromedad` 却不会用）；`programs` 是运行中镜像里有程序的管理器，`ImagePackageManagers::probe` 在 `package-install` 档位的 `PATH` 里找 `npm`、`pip3`（或 `pip`）、`cargo`。
  - apt 通道执行不了、批准后才会失败的写法在这里就拒绝（`manifest_invalid`）：带版本号（通道只按名字安装）、名字不合 Debian 规则（同 T06 的 `debian_package_name`）、一次安装或卸载超过 256 个名字（T06 的 `MAX_APT_PACKAGES`）。
- **V12**：各 Ring 1 部件的方向用 `ChangeDirection::combine` 合并；只涉及 Ring 2 时为 `neutral`。
  - **夹带的 Ring 2 内容**（#248 review 阻塞 1，协调方 2026-12-06）：Ring 1 变更只要同时带有可执行内容、任何新增出网或密钥引用、或软件包，方向一律为 `loosen`。否则一个收紧（比如缩短漂移扫描间隔）会让 T02 第 6 行不问人放行它夹带的工具与软件包；T02 第 6 行另行修正（Track A）。
  - **`harness.toml`**：本模块按 T02 §4.10 计算（`harness_direction`）。默认权限模式、会话有效期、预算按 `template` 行；姿态覆盖用 `PostureOverrides::direction`。以下算放宽：`[loop]` 的 `max_iterations` 调高、`compact` 关掉（每轮更多模型调用、更长的上下文，烧掉更多预算；T02 负责方 2026-12-12，此前按中性，未污染会话调高不被询问），反方向算收紧；保留的代际数与天数减少，自动标记良好提前，漂移扫描间隔加长，验证超时加长。任一侧解析不了按放宽。
  - **策略层、模型文件**：来自接缝。
- **接缝（`Validators`，andromedad 在 T08-7 接线）**：
  - `secrets: SecretValues`：T05 `SecretStore::scan` 与按名查询。
  - `models: ModelRegistry`：
    - `compile`：T05 `compile_models`、`upstream_hosts` 与服务商的密钥名；
    - `direction`：T05-14 的 `models_direction`。未接线时有差异即放宽。
  - `policy: PolicyRules`：
    - `check`：T02 `RuleSet::compile`；
    - `direction`：T02-11 的 `rules_direction`（#241）。未接线时有差异即放宽。
    - `andromeda-policy` 不依赖本 crate，但编译规则需要 Ring 0 的内置文件与路径变量，只有 andromedad 有，所以经接缝。
  - `tool_profiles: ToolProfiles`：T06 档位表里 harness 工具可用的档位。
  - `services: ServiceManifests`：默认 `AfterOrder`，只做 V5、V6 点名的部分：`schema = 1`，名称等于文件名且不是保留名，`account = "tool"`，`after` 只指向本代际的服务或 `lisa`，不成环。#197 合入后换成 `ServiceManifest::parse` 加 `start_order`。
  - **andromedad 的实现（T08-7 第二部分 a，`change_routes::KernelChecks`）**：密钥为 T05 的实时密钥库；模型为 `compile_models`（出厂服务商文件）、`upstream_hosts`（取源站的主机）、服务商的密钥名与 `models_direction`；
    策略为 `RuleSet::compile`（出厂规则与路径变量）与 `rules_direction`，两边任一编译不过按放宽；档位为出厂档位里除 `package-install`、`service-lisa` 之外的；服务为 `ServiceManifest::parse` 加 `start_order`（连同内置 `lisa`，可以排在它之后）；
    通道为 `ChannelUrls`；软件包为 `ImagePackageManagers::probe`：apt 通道取 T06 的 `privileged_executor()` 且出网代理在运行（否则 apt 下次启动生效，V11 的警告随之），npm、pip、cargo 的安装取出网代理在运行（`executor::egress_proxy()`，与包步骤同一事实）；`pricing_enabled` 取出厂价格表。
  - `channels: ChannelHosts`：默认 `ChannelUrls`，取通道配置里每个 URL 的主机；没有 URL 的通道拒绝，因为新增通道必须记入 `adds_egress`，而 T02 对没有任何标记的 Ring 2 变更直接放行。T11 给出通道表后替换。
  - `pricing_enabled`：成本预算的警告用。
- **留给后续**：
  - `mcp.json` 的 stdio 服务器必须经 `andromeda mcp wrap`（T11-15，推迟到 v0.2.x）；
  - `ui/` 的完整校验（T08-16）；
  - V11 改为调用 T08-10 的 `PackagePlan::validate`（两者谁后合入谁接上；版本号、名字与数量现在已由 V11 自己检查）；
  - `tree.rs` 的 `next_entries` 与 T08-8 的同名函数合为一份。

operator 直接提交的变更按“无污点、人已在场”处理，但 Ring 0 照样拒绝。

### 4.8 应用、激活与验证

`POST /v2/changes/{id}/apply`，请求体 `{"expected_digest":"…"}`；harness 调用时另带 `"session"`（T08-7 把它记进 `change.applied`；T09 的 `andromeda_change_apply` 发送它），operator 省略。T08-8 的 `apply` 全程持有 `generations/.lock`；之后的验证（第 8、9 步）只在读与记录时持有，重载与检查期间放开（§4.8“锁”，发布项 45）。

| 步 | 动作 | 失败时 |
|---|---|---|
| 1 | 状态必须是 `approved`；`expected_digest` 与变更的摘要一致 | 422 `approval_required` / 409 `approval_digest_mismatch` |
| 2 | 比较并交换：`current` 必须等于 `base_generation` | 409 `generation_conflict`，变更转 `superseded` |
| 3 | 把文件内容写入 `objects/`，生成第 N+1 代的 `manifest.json` 与 `meta.json`，fsync | 丢弃，变更保持 `approved` |
| 4 | 若有软件包差异：经执行器用 `package-install` 档位执行安装与卸载 | 中止，丢弃第 N+1 代，变更转 `rolled_back` |
| 5 | 物化 Andromeda 域到 `harness.d/<N+1>/`（出厂层 ⊕ 覆盖），只读权限 | 同上 |
| 6 | 写日志 `kernel/changes/<id>/apply.journal`；按清单把 LISA 域的受跟踪文件对齐到第 N+1 代 | 按日志还原到第 N 代 |
| 7 | 原子替换 `harness` 符号链接；原子写 `current = N+1`；审计 `generation.activated` | — |
| 8 | 按受影响部件通知重载（下表） | 记入验证结果 |
| 9 | 验证（下表），总时限取 `verify.total_timeout_seconds` | 回滚到第 N 代，审计 `generation.rolled_back`，变更转 `rolled_back` 并附失败项（被打断的应用在启动时回滚、包留给运维时，`reason` 为 `interrupted_apply`，见 T08-10 的接线） |
| 10 | 变更转 `applied`；启动“观察期”，到时自动标记良好 | — |

**重载通知**：

| 受影响的类别 | 通知谁 | 动作 |
|---|---|---|
| `PolicyRule`、`HarnessParam` | T02、T04 | 重新载入规则；新会话用新模板，既有信封在下次授权时按新规则判定；`[loop]` 变了则重启 `lisa` |
| `HarnessParam` | T05 | 重新载入预算（F05 §3.6），不重启 `lisa` |
| `ModelProvider`、`ModelRoute` | T05 | 重新载入；路由变化若影响 LISA 的启动参数则重启 `lisa` |
| `Service` | T04 监督器 | 按差异启停 |
| `Schedule` | T04 调度器 | 重新载入 |
| `Tool` | T09、T04 监督器 | 重启 `lisa`，这就是它的重载：MCP 服务器是 LISA 的子进程，启动时读代际的工具（T09 §4.6）；不发工具列表变更通知（LISA 客户端不处理 `list_changed`，T11 F7、§12 #10，直到 L10） |
| `UiPanel` | T13 | 重新载入面板 |
| `Hook`、`LisaConfig` | T04 监督器 | 重启 `lisa`（T11 §12 #10） |
| `Channel` | T04 监督器 | 只重启对应的通道服务（T11 §12 #10） |
| `Skill` | — | LISA 自己热重载 |

**验证项**（只跑与本次变更有关的）：

| 检查名 | 何时跑 | 通过条件 |
|---|---|---|
| `policy.load` | 规则或参数变了 | 规则可解析，且内置规则未被遮蔽 |
| `tool.selftest:<name>` | 该工具变了且声明了自检 | 退出码 0，在时限内 |
| `service.ready:<name>` | 该服务新增或变了 | 就绪探针通过 |
| `model.route` | 路由或服务商变了，且对应密钥已录入；没有默认（`chat`）路由时也排上，但**不适用**：不跑，记为通过并写明 `skipped: "no_default_route"`（发布项 46） | 对默认路由的连通性探测成功；有默认路由而探测不成功仍是失败 |
| `lisa.health` | `lisa` 被重启了 | LISA 的健康端点在时限内返回成功 |
| `packages.present` | 软件包变了 | 新增的包可被查询到 |

软件包的安装无法原子回滚：验证失败回滚时，对本次新增的包尽力卸载，卸载失败记入审计并提示操作员。

**实现（T08-10）**：[`src/package_apply/`](../../../crates/andromeda-harness/src/package_apply/mod.rs)，测试在 [`tests/package_apply.rs`](../../../crates/andromeda-harness/tests/package_apply.rs)（假的执行器）与 [`tests/package_apply_service.rs`](../../../crates/andromeda-harness/tests/package_apply_service.rs)（#225 NOTE：`ExecRunner` 驱动真实的 `ExecService`，只把助手换成脚本：一次应用及其撤销，每条命令行都是内核发起、`package-install` 档位、工具账户、在其家目录、安装才有网络，apt 运行带批准，每次运行都有审计记录，报告里的记录指向各自的 `exec.finished`）。

- **计划**：`PackagePlan::new(差异, Approval { change, generation }, 工具账户的家目录, 已归 Andromeda 的 apt 包)` 按 T08-2 的规则把每个条目再查一遍（差异不一定来自解析过的清单），另外拒绝：同一身份出现两次（含同时装与卸）；apt 安装带 `version`（root 通道只按名字装，T06 §4.4.3）；不符合 Debian 名称规则（至少两个字符）的 apt 名称；`pkg`（要 root，v0.2 没有 pkg 通道，T15）与 `other`；一次超过 256 个 apt 名称。错误码都是 `manifest_invalid`。`PackagePlan::validate(差异)` 只做这些检查，供 T08-6 在 V11 提前拒绝。计划可序列化（`deny_unknown_fields`），随报告写进日志。
- **只卸 Andromeda 装的 apt 包**：一个变更先声明了镜像自带的包（`nftables`、`ca-certificates`、`curl`），安装什么也不做；之后某次变更或回滚去掉这一行时，root 通道本会 `apt-get -y remove nftables`，连同反向依赖一起卸掉助手的出网过滤所依赖的 `/usr/sbin/nft`。所以计划只执行调用方给的“已归 Andromeda 的 apt 包”里的卸载：即此前某次应用安装前查询为不存在、并由它装上的包。其余的 apt 卸载不执行，也不让计划失败（#225 re-review：拒绝会让这一行再也去不掉，反向差异要去掉它的回滚、启动回退的分类都会失败）：变更只改清单，包留在系统上，列在计划与报告的 `left_installed` 里，审批详情与结果里写明。`owned_after(旧集合, 报告)` 给出应用之后的集合（加上本次新装的 apt 包，去掉本次卸掉的），T08-8 把它与新代际一起保存，下次交给 `PackagePlan::new`。npm、pip、cargo 的包都在工具账户自己的家目录里，卸载不需要这项检查。
- **顺序：先装后卸**。安装：apt（`update`，再一次 `install` 带全部名称）→ npm → pip → cargo，同一管理器内按新清单顺序；卸载：npm → pip → cargo，按旧清单顺序 → 一次 apt `remove`。先装，是因为卸载撤销不了、安装可以：任何安装失败时还什么都没卸。系统包先装后卸，因为 npm、pip、cargo 可能就来自这些系统包（例如同时去掉 `nodejs` 与一个 npm 全局包）。
- **`update`**：只在有 apt 安装时、在安装之前跑一次；只有卸载时不跑（卸载离线）。镜像清空了 `/var/lib/apt/lists`，上次留下的列表又可能指向镜像源已删除的旧版本。
- **执行**：经 `PackageRunner` 的两个调用：一次 apt 运行（`AptJob`，带批准的 `AptDiff`，名称恰好是计划里的）与一次命令行执行（`ExecJob { argv, purpose }`）。两者都返回 `RunOutcome`：结束状态、标准输出与标准错误各自最后 64 KiB、apt 的预检拒绝与完整性发现、执行器 `exec.finished` 的审计序号。`apply_recorded(计划, 执行者, 通道状态, 记录)` 先对每个待装的包查询一次是否已存在，再按顺序执行，遇到第一个失败即停。报告（可序列化，供审计与日志；`deny_unknown_fields`，有 golden）列出：计划本身、已执行的步骤（只有最后一个可能失败）、失败原因、未执行的步骤、本次新装的包、推迟到下次启动的 apt 步骤，以及记录时正在执行的步骤（`running`）。任何运行都不重试。`apply(计划, 执行者)` 是通道可用、不记录的简写。
- **崩溃安全**（#225 review、re-review）：`记录` 在查询之后、第一步之前拿到一次报告，之后每一步拿到两次：开始之前（这一步记为 `running`）与结束之后；T08-8 把它写进日志。第 4 步中途或第 4 步与第 7 步之间崩溃时，日志里有计划、安装前的查询结果、已执行的步骤与正在执行的那一步，恢复时只凭日志里的报告就能撤销（不必重建计划，也不需要当时的“已归 Andromeda 的 apt 包”）。正在执行的那一步可能装了一半：撤销不碰它的包，把它们列为不确定，交给操作员（与失败的那一步相同）。记录失败（日志写不进去）就在下一步开始之前停下（`not_recorded`），不会出现没有记录的运行。
- **通道关闭时推迟**（V11 的决定，协调方 2026-12-06；T06 §4.4.3）：调用方按能力报告给出通道状态。`closed`（关闭、不可用，或 `auto` 下的个人姿态）时 apt 步骤不运行，记进 `deferred`，npm、pip、cargo 照常执行，变更不失败；新代际的 `[[apt]]` 由 `andromeda-init` 在下次启动时安装，审批详情写明“下次启动时生效”。通道报告可用、执行器却以 `package_manager_unavailable` 或 `posture_violation` 拒绝时同样处理，之后的 apt 步骤也不再尝试。`withdrawn`（完整性失败后被撤回）时第一个 apt 步骤失败（`channel_unavailable`），只有操作员能恢复。执行器对关闭与撤回都回 `package_manager_unavailable`：`ExecRunner` 遇到它时看助手的通道报告（`ExecService::package_channel`），已撤回就改报 `package_channel_withdrawn`，按失败处理而不推迟（#225 re-review NOTE：能力报告之后、运行之前才撤回的情形）。
  推迟的 apt **卸载**不会在下次启动时发生：`andromeda-init --apply-apt` 只安装。这些包留在系统上，也仍在“已归 Andromeda 的 apt 包”里；之后由 init 在启动时卸掉“已归 Andromeda 却没有任何代际声明”的包，或由操作员处理（T04-7 的后续，Track A）。
- **家目录一致**：执行者报告自己运行的家目录（`ExecRunner` 报 `RunnerConfig.home`），与计划的不同就什么都不执行（`home_mismatch`）。
- **安装前的查询跑不起来就不装**（发布项 57 第 3 部分，协调方裁定）：查询没有开始（`NotStarted`）、流断了（`Lost`）、返回了 apt 状态（查询不该有），或执行带错误、不是自己退出的（被杀、停止、超时、超内存、启动失败、助手丢失）、退出却没有退出码，都算“没跑起来”（`query_not_run`）。
  **跑了但出错的也一样**（#495 评审）：退出了、却是非 0 且不是该管理器自己的“没装”回答——dpkg-query 除了“exit 1 + no packages found”之外的非 0（例如 `/var/lib/dpkg` 读不了时 exit 2），pip 除了“exit 1 + Package(s) not found”之外的非 0，`cargo install --list` 的任何非 0，npm 回答里的 `error` 对象（或非 0 退出却没有 JSON 对象；npm 没有匹配时也是 exit 1，但带 `{}`）——也说明不了包在不在（`query_failed`）。
  这时在第一步之前失败（`query_not_run`），所有步骤列为未执行，什么都不装：`error` 总说明原因——执行器给了错误就用它；没给时合成一个：没自己退出的为 `query_<结束方式>`（退出原因的名字，如 `query_killed`、`query_signaled`、`query_timeout`、`query_oom`；有信号时消息里写出，如 `(signaled, signal SIGKILL)`，同 `why`），流断了为 `query_lost`，没有退出码为 `query_no_exit_code`，跑了但出错为 `query_failed`（消息带退出码与标准错误的第一个非空行，按 `one_line` 转义、截断，同 `why` 显示输出：它会进变更记录与审计日志，#495 复审）。线上格式不变（仍是 `RunFailure.error` 的 `ExitError`）。按“存在”处理会让应用装上一个包，撤销却把它当作原本就有、留在系统上且没有记录（默认容器里每个 `dpkg-query` 都以 `spawn_failed`/125 失败，回滚后 `apt:hello` 还在）。
  查询到此为止：`found` 列出已查询的包，失败的那个排最后、记为 `unknown`；与家目录不一致时一样不调用 `记录`（什么都没执行，没有要撤销的）。查询成功退出、但回答含糊的（dpkg 的 `iU`、`iF`、`iiR` 这类包状态）仍按“存在”处理，照常应用；“查询自己出错”不是一种包状态，按上面失败。
  已知通道关闭（调用方传入 `closed`）时**不查询 apt 包**：它们的安装推迟到下次启动、不在这次应用里执行，不会留下需要“安装前”记录的东西，`found` 也不列它们（`new` 与撤销都不要求每个待装的包都有 `found`：没有的既不算新装、也不会被卸）。
  npm、pip、cargo 的查询，以及通道未知关闭时 apt 的查询，跑不起来仍让应用失败。
- **失败原因**：apt 的 `failed` → `failed`；`refused` → `preflight_refused`（只能留到下次启动）；`integrity` → `integrity`；`integrity_unknown` → `integrity_unknown`；`killed` → `killed`。执行器以 `package_manager_unavailable` 或 `posture_violation` 拒绝 → 通道撤回时为 `channel_unavailable`，否则推迟（见上）；`package_channel_withdrawn`（执行者判定的撤回）→ `channel_unavailable`；其他拒绝 → `rejected`，带原码；流在结束行之前断开 → `lost`。执行的 `output_limit`（只有终端会话会有，包步骤不开终端）→ `failed`；`timeout`、`cpu_limit` → `timeout`；`oom` → `out_of_memory`；`killed`、`stopped`、`posture_changed`、`client_disconnected` → `killed`。成功但带错误（例如 `exec.finished` 没写进去）也算 `failed`。安装前的查询没跑起来或跑了出错 → `query_not_run`（见上）；家目录不一致 → `home_mismatch`。
- **撤销**：`undo(报告)` 用报告里的计划，只卸同时满足以下条件的包：
  - 在计划的安装列表里；
  - 安装前查询为“不存在”（回答含糊按“存在”处理；查询没跑起来或跑了出错时应用根本不会开始，见上）；
  - 不在 `PackageDiff.replaced` 里（旧清单已声明、只改了版本）；
  - 它的安装步骤成功了。

  按安装的逆序，每个包一次运行；apt 也是一个名称一次，带原样的已批准变更（同一变更、代际与安装、卸载名单），`purpose` 标为 `undo`。失败不停，逐个记下原因与输出末尾。`cargo uninstall` 一个已不在的 crate 会以 101 退出（apt、npm、pip 都退出 0），撤销把这种情况算作已卸，再跑一次撤销不会报失败：cargo 1.100 对没有记录的 crate 说 “did not match any packages”（Docker 里实测，#225 re-review），对二进制已不在的说 “is not installed”，两种都认。报告里的计划来自内核自己的日志（0600），撤销信任它；调用方可以核对 `报告.plan` 的 `Approval` 与日志的变更、代际一致。撤销按报告里的查询结果（`found`）与实际执行过的安装步骤判断，`new` 本身不会让一个包变得可卸。报告另列三类：原样保留的（此前已存在或已声明，可能已升级）；本次卸掉、撤销不重装的；失败那一步或崩溃时正在执行那一步涉及的包（可能装了一半，交给操作员，例如 `integrity` 之后的 `remove`）。依赖不在其内：apt 与 pip 带进来的依赖都不卸。反过来，apt 的 `remove` 会连带卸掉依赖被卸包的包：这是通道固定模板的行为，本模块管不了。
- **各管理器的 argv**：从不经 shell。包名是 `--` 之后唯一的参数：npm（nopt）、pip（optparse）、cargo（clap）、dpkg-query 都把 `--` 当作选项结束（cargo 与 dpkg-query 在 Docker 里实测过）。版本能单独传就单独传，只有 npm 的 `名@版本` 与 pip 的 `名==版本` 不得不拼，两部分都已按上面的规则查过。
  - npm：`npm install [--global] --prefix <前缀> --no-audit --no-fund --no-update-notifier -- <名>[@<版本>]`。全局前缀是 `${agent_home}/.npm-global`（与镜像的 npmrc、执行器的 `PATH` 一致），本地为家目录本身（`~/node_modules`）。前缀显式传入，安装、查询、卸载都作用在同一棵树上，不受 `~/.npmrc` 影响。卸载用 `npm uninstall …`；查询用 `npm ls … --depth=0 --json`，只看 JSON（树有问题时 npm 也退出 1）。
  - pip：`python3 -m pip install --user --break-system-packages --no-input --disable-pip-version-check -- <名>[==<版本>]`。Debian 的 PEP 668 标记连 `--user` 的安装与卸载也拒绝，`--break-system-packages` 只解除这一点；以工具账户运行，它只写得了家目录里的用户站点。卸载用 `pip uninstall --yes`，查询用 `pip show`。**cli 镜像目前没有 `python3-pip`**（只有 `python3-venv`）：T12 补上之前，pip 条目都会失败。
  - cargo：`cargo install --locked --root ${agent_home}/.cargo [--version <版本>] -- <名>`；卸载用 `cargo uninstall --root … -- <名>`；查询用 `cargo install --list --root …`。镜像里没有 cargo，需要先声明 `[[apt]] cargo`，或者由 agent 自己在 `~/.cargo/bin` 装 rustup。
  - apt：不构造命令行，名称交给 root 通道（它把名称放在 `--` 之后）。查询为 `/usr/bin/dpkg-query --show --showformat=${db:Status-Abbrev}\n -- <名>`：`ii` 为已装，`rc`、`un` 与 “no packages found” 为未装，其余为未知。
  - npm、pip、cargo 按工具账户的 `PATH` 查找程序：它们本来就以该账户、在它的沙箱里、带它的环境运行，该账户能改的东西只影响它自己的家目录。dpkg-query 例外，用绝对路径：它的结果决定撤销时是否请 root 通道卸载，不能运行该账户可写目录里的程序（`PATH` 以 `~/.local/bin` 等开头）。
- **`packages.present`**：`check_present(报告)` 对报告里计划的每个待装的包跑同一个查询，都必须“存在”，推迟到下次启动的 apt 安装除外（#225 re-review：通道关闭时加的 `[[apt]]` 否则会让验证失败、变更被回滚，“下次启动时生效”永远等不到）；查询失败或读不懂算不通过，失败说明写明原因（发布清单第 57 项）：执行器没启动时的码，或退出原因、退出码、信号与错误（码、步骤与说明），再加 stderr 与 stdout 的结尾（像第 53 项那样转义控制字符与隐藏或重排文字的字符，同一个 `andromeda_core::text::is_invisible`；各限 160 个字符）、哪路输出被截断，以及 `exec.finished` 的记录号。只看在不在，不比对版本。查询都经执行器、离线（`purpose = query`）。
- **真实执行器**：`ExecRunner::new(&ExecService, RunnerConfig { home, install_limits, quick_limits, apt_wall_seconds, egress })`，实现在本 crate 里（`andromeda-harness` 依赖 `andromeda-executor` 不成环）。apt 走 `ExecService::apt`；命令行走 `ExecService::start(ExecOrigin::Kernel, …)`，档位 `package-install`，工作目录为家目录，环境 `minimal`；安装用 `allowlist` 网络，卸载与查询不出网。
- **接线（T08-8，#243）**：#243 的 `PackageStep` 在第 4 步调用 `apply_recorded`，把每次记录写进日志，在第 9 步验证失败时调用 `undo`，并保存 `owned_after` 的结果；`packages.present` 由 T08-9 接入验证表，`andromedad` 的端口经包步骤（`ExecPackages`，`PresentProbe`）对新增的包跑 `check_present`（#380 review；没有执行器时仍回答“未接线”）。#243 的 `PackageStep::run` 为此加一个记录回调。适配层（守护进程）只需在两边之间搬运序列化的 `ApplyReport`：#243 的 `undo(change, generation, run)` 把 `run` 读回 `ApplyReport`、核对计划的 `Approval`，再调用 `undo(报告, 执行者)`。
- **andromedad 里的软件包步骤（[`packages.rs`](../../../crates/andromeda-daemon/src/packages.rs)，测试在 [`tests/packages.rs`](../../../crates/andromeda-daemon/tests/packages.rs)）**：`ExecPackages` 实现 `PackageStep`，生产 `Applier` 用它跑变更与回滚（`settle` 的回滚同一个步骤反向跑）。
  - **跑**：按差异、工具账户的家目录与当前代际拥有的 apt 包建计划，在 T08-8 的阻塞线程上用运行时句柄驱动 `apply_recorded`，每次报告写进日志。没有失败时，把 `owned_after` 的结果随新代际记在 `kernel/packages/owned-apt.json`（`{v, generations}`，0600，原子写）；记不下就按失败处理，由 T08-8 撤销（不知道归谁的 apt 包以后永远不会卸）。没有记录的代际按"不拥有任何 apt 包"处理，apt 卸载因此留在系统上（安全的一侧）。
  - **apt 通道**（T06 §4.4.3）：通道关闭、不可用、或出网代理没运行时，apt 步骤推迟到下次启动由 `andromeda-init --apply-apt` 安装，npm、pip、cargo 照常；通道被撤回时第一次 apt 步骤就失败。`Settle.apt_deferred` 取自这次运行自己的报告（`deferred` 里有 apt 步骤），不在运行之后再问一次通道（#380 review）。
  - **推迟的 apt 包不归 Andromeda**（#380 review，与代码一致）：下次启动由 `andromeda-init --apply-apt` 装上的包不记进“已归 Andromeda 的 apt 包”（`init` 不写这份记录，推迟的包也不算本次新装的）。之后的变更去掉这一行时，只去掉清单里的这一行，包留在系统上，和不是 Andromeda 装的包一样；要卸由运维来做。下次启动也不删任何 apt 包。V11 的 `package_next_start` 警告这样告诉批准的人。由 `init` 记下归属、让之后的变更能卸掉它们，留到 v0.3。
  - **出网代理**（T06-11）随模型网关运行（#400，`ExecConfig.egress`）。没有它时：V11 在提议时就拒绝 npm、pip、cargo 的安装（见 §V11）；包步骤自己也再挡一次（回滚等不经 V11 的路径），什么都不跑就失败并说明原因，不在中途以网络错误失败；卸载与查询不出网，照常；settle 的回滚要重装变更删掉的 npm、pip、cargo 包时也会失败，以 `Unrecovered` 收场（#380 review）。
  - **撤销**：把运行读回 `ApplyReport`，核对计划的 `Approval` 是这个变更与代际的，再调 `undo`；返回不确定的与卸载失败的包，交给操作员。
  - 限额：安装与 apt 每次 900 秒，卸载与查询 60 秒，输出 1 MiB，再受 T02 `[exec].max` 约束。
- **启动时回退（§4.10）**：自动回退不经人批准，所以它不跑任何包步骤，也不卸包（T02：卸载一律要确认）。T12 §4.12 的 `andromeda-init --apply-apt` 可能已在回退之前为坏代际装上了新的 `[[apt]]` 包：回退后这些包留在系统上（多出来的包不影响 `packages.present`）。它们不记进“已归 Andromeda 的 apt 包”（见上文“推迟的 apt 包不归 Andromeda”），之后的变更也卸不掉，由运维处理（#380 review 改正了此前“之后经批准的变更可以卸掉它们”的说法）。
- **审计**：撤销带正向变更的 `AptDiff`，`purpose: undo`（#225 NOTE；正向为 `apply`）。执行器只允许撤销卸掉该变更安装名单里列出的包（名称各一次、至少一个，操作必须是 `remove`）；它不知道应用实际装了什么，只卸本次新装的由 T08-10 的撤销负责，apt 也照常连带卸掉依赖它们的包（#289 review），两条审计记录的 `approval` 写成 `{change, generation, purpose: "undo"}`，不会再看起来像一次已批准的卸载（T06 §4.4.3）。

**现状（T08-9）**：第 8、9 步的计划与检查的选择在 [`reload.rs`](../../../crates/andromeda-harness/src/reload.rs)（纯函数），执行在 `andromedad` 的 [`reload.rs`](../../../crates/andromeda-daemon/src/reload.rs)（经端口，T04-11）。
- **输入** `Activation`：T08-8 的 `Affected`（受影响的类别、新增/删除/改变的服务清单、是否重启 `lisa` 与渠道），加上目录有变化的工具（`changed_tools`，比较两代在同一出厂层上的覆盖层，只改模式也算；出厂层不同则返回 `None`，由调用方视为全部工具都变了）
  与本次装上的软件包（连同包管理器；推迟到下次启动的 apt 包不算，#248 V11 已接受这种变更）。
- **重载**（`ReloadPlan::of`）按上表，表已按 T11 §12 #10 改过（#282 评审）：`Tool` 重启 `lisa`，内核的 `reload.tools` 不发通知、只确认这次重启就是重载（LISA 不处理 `tools/list_changed`，T11 F7，直到 L10；T09 §10 第 4 条）；`Hook`、`LisaConfig` 重启 `lisa`；
  `Channel` 只重启通道服务；`HarnessParam` 同时通知 T05（预算只经 `reload` 装载，F05 §3.6）。每个类别一个分支（穷尽的 `match`），新加的类别不写明重载什么就编译不过。T08-8 的两个标志另外叠加。
  顺序：策略、网关、服务（先停、再重启、后启动）、调度器、工具列表、界面面板、渠道，最后 `lisa`（它读的东西都已重载）。策略重载报告 `[loop]` 变了、或网关报告 LISA 的启动参数变了，也重启 `lisa`。
- **验证**（`checks`）只跑与本次变更有关的，顺序同上表：改变的工具中声明了自检的才跑 `tool.selftest`；新增或改变的服务才跑 `service.ready`（删除的不跑；部署的 profile 不运行的、或以 0 退出表示不适用的，端口算通过）；
  路由或服务商变了、且默认路由的密钥已录入才跑 `model.route`（只改预算不探测）；第 8 步要重启 `lisa` 就跑 `lisa.health`，重启失败也跑。
  **不适用的检查**（发布项 46，协调方 2026-12-14 裁定）：排上的检查对这一代不适用时，端口说出原因（`CheckPorts::skipped`），检查不跑，`meta.json` 的 `verify.checks` 里记为 `{"name","ok":true,"ms":0,"skipped":<原因>}`，明说而不是悄悄略过（ADR 0007）。
  目前只有一种：新代际没有默认（`chat`）路由时 `model.route` 为 `no_default_route`，在第 8 步重载网关之后判断。
  `reload.gateway` 失败或没来得及开始时，网关里还是上一代的路由，探测与跳过都说不出这一代的真话：`model.route` 记为没有运行的失败（`GATEWAY_NOT_RELOADED`，#466 审查），不探测也不跳过（测试 `model_route_is_not_run_when_the_gateway_did_not_reload`、`a_failed_reload_fails_the_verification`）。出厂状态在用户设置路由之前就没有默认路由，原先 `model.route` 在这里失败，回滚到它（或任何没有路由的代际）就永远验证不过，第一次失败的变更会让系统卡住等人。
  去掉了路由不再由验证发现，改在校验时说：基础代际有默认路由、变更后没有，V5 给警告 `removes_default_route`（见 V5），批准的人在详情里看得到；有默认路由而它不通，`model.route` 照旧失败。
  `skipped` 只在有原因时写出，没有这个键的旧记录照常读取（`VerifyCheck::skipped` 缺省为空）。
  测试 `tests/reload.rs`（守护进程）的 `a_check_that_does_not_apply_is_recorded_not_run`、`tests/gateway.rs` 的 `a_generation_without_a_default_route_verifies_with_model_route_skipped`（出厂的路由、内核自己的端口、整个第 8、9 步）与 `model_route_probes_the_default_route`（有路由时不跳过，不通的路由失败），
  `tests/reload.rs`（harness）的 `the_verify_record_is_golden`（`skipped` 的线上形状与没有它的旧记录）。
- **时限**：第 8、9 步共用一个期限，`verify.total_timeout_seconds` 从开始算；`lisa.health` 另受 `lisa_health_timeout_seconds` 限制。期限已到时，后面的重载与检查**不再启动**，记为“未运行”的失败
  （启动了再丢弃的重启可能停下了部件却没有再起来）；在途被截断的端口须让部件保持在旧或新代际之一。
- **锁**（发布项 45，协调方 2026-12-14，修订“第 8、9 步持锁”）：`andromedad` 的 `activation::verify_with` 持 `generations/.lock` 读验证所需的事实与存储的最新代际号，**重载与检查期间放开锁**，再取锁记录结果：重启的 `lisa` 的预检 P4（漂移扫描）自己要拿这把锁，持锁跑 `restart_lisa` 与 `lisa.health` 会让 LISA 的启动等到健康检查超时（死锁），变更随之回滚。
  **运行中**（激活之后的 `settle`）放开期间别的激活进不来：激活的日志要到结果记下才确认，T08-8 的 `apply`、T08-11 的 `rollback` 与漂移收编在有未完成日志时都拒绝；
  **启动时的验证**没有日志（第 8 步已确认；出厂层更新本来就没有），所以它在途时（从持锁复核当前代际到 `settle` 收尾的回滚为止）内核的 applier 拒绝应用与回滚：409 `generation_conflict`，`details.reason: "start_verification_pending"`，什么都没动、变更仍是 `approved`，客户端重试（协调方 2026-12-14，#467）。下面的复查是兜底。
  **失败后的回滚**不是从切换阶段一直持锁到删日志：T08-11 的 `rollback_if_current` 持锁核对当前代际、写回滚的代际并切换（留下回滚自己的日志），然后放开；回滚自己的验证与激活一样放开锁跑重载与检查，靠回滚的日志挡住别的激活，持锁记下结果后才确认日志。失败的激活的日志确认之后、回滚拿到锁之前没有日志，运行中别的激活可能抢先，所以回滚在锁下核对，不是当前就什么都不改（`Settled::Superseded`，T04 §4.6 调用处第 4 步）；启动时由上面的拒绝挡住。P4 只放回受保护的漂移（`scan`、`revert`、`remove_unnamed` 容忍“把 `current` 切过去、只等验证”的那份日志，见 §4.9），不产生代际。
  记录前再查一次（持锁）：`current` 与开始验证时相同、开始验证以后没有写过新代际、那一代仍没有结果（开始验证时就已被别的激活取代的，照旧记下失败、不回滚，#340 评审）；有一项不成立就什么都不记（失败项 `verify.superseded`，记日志，也在变更的结果里），日志留着，下次启动按常规路径验证那时的 `current`；其中 `current` 变了的算**被取代**（`Settled::Superseded`、启动时 `AtStart::FactoryUpdateSuperseded`）：不回滚、内核上下文不改成这一代，那次让 `current` 变了的激活自己收尾；不是失败，不算人要处理的事项：启动时只记日志，变更记录的 `result` 保持 `verified: false` 并加 `reason: "superseded_at_start"`。开始时的存储状态读不出来时也什么都不记（`verify.read`，ADR 0007）。测试：`tests/e2e_apply.rs` 的 `while_an_activation_is_verified_the_lock_is_free_and_nothing_else_activates`、`a_store_that_moved_during_verification_gets_no_result`（LISA 的预检是真的）。
- **记录**：`meta.json` 的 `verify` 记每项检查（名称、是否通过、毫秒；golden `tests/golden/verify_result.json`），失败的重载也记一项 `reload.<部件>`（“记入验证结果”），所以重载失败同样回滚；成功的重载不记。失败的原因随变更的 `rolled_back` 记录（`Verification.failures`）。
- **待接线**：各端口的实现随各部件（T02 规则重载、T05 网关、T04 监督器与调度器、T09、T13），在 `/v2/changes/{id}/apply`（T08-7 第二部分与 T08-8）里调用；`Activation` 由 T08-8 的 `Affected` 填
  （#243 合并后可直接包一层 `Affected`，工具变化改用它按路径的 `effective_content`，出厂层更新后也有确切结果）。
  测试：`tests/reload.rs`（harness：重载表逐类、只跑有关的检查、只改预算不探测路由、结果汇总与 golden、工具比较含只改模式）与 `andromeda-daemon` 的 `tests/reload.rs`
  （顺序、失败的重载、启动参数或 `[loop]` 变化重启 `lisa`、重启失败仍查健康、自检、共用期限、期限后的重载不启动）。
  T04-11 第二部分已接上内核这边：策略、监督器、`lisa`、调度器的端口与 `policy.load`、`service.ready`、`lisa.health`，以及 `andromedad` 的 `activation::settle`（填 `Activation`、跑第 8、9 步、写 `meta.json` 的 `verify`、通过才 `acknowledge`、失败则回滚并对回滚再验证）；
  网关与工具的端口、`model.route`（#383）与 `tool.selftest`（经内核的执行器，T04 §4.6）已接上，`packages.present` 经包步骤接上（#380）；面板与通道的端口失败并写明缺什么。生产用的 `Applier` 调用 `settle` 的方式见 T04 §4.6 的现状。

**崩溃恢复**：守护进程启动时若发现未完成的 `apply.journal`，按日志把 LISA 域还原到 `current` 指向的代际；
随后对两个域各做一次“对齐到清单”的检查。不变量是：**磁盘上受跟踪的内容始终等于 `current` 那一代的清单**。

**实现（T08-8）**：[`apply/`](../../../crates/andromeda-harness/src/apply/mod.rs)，测试在 [`tests/apply.rs`](../../../crates/andromeda-harness/tests/apply.rs)。

- **`apply`** 执行第 1 步的摘要核对、第 2–7 步，返回新代际与"受影响部件"（`Affected`：变化的部件种类；新增、删除、改动的服务；是否重启 `lisa`、是否重启通道服务），供第 8 步使用。
  - 变更状态归 T08-7，第 9 步的验证归 T08-9。
  - 调用方（T08-7）负责核对变更处于 `approved`、批准记录绑定的摘要等于 `expected_digest`；`apply` 再用重新计算的摘要把内容绑定到它。
  - 有未完成的日志时拒绝（`recovery_pending`）：先跑 `recover`。
  - **预检**：写第 N+1 代之前，每条 LISA 路径必须是 T11 表里的受保护或自由内容；沿途只经 kernel 账户自己的目录、不经符号链接；磁盘内容等于第 N 代。内容不一致时报 `drift_pending`，什么也不写。先比较大小再读，读取也有上限（与单个变更文件的上限相同），所以 `lisa` 放一个巨大的稀疏文件也不会耗尽内存。
  - "受影响部件"在切换之前就算好。
- **日志**：`kernel/changes/<id>/apply.journal` 在第 N+1 代写入后（第 3 步）立即写出，早于任何对存储之外的改动，并随进度更新 `phase`：
  - `written`；
  - `packages`：记录计划的软件包，以及第 4 步返回后 T08-10 的报告；
  - `aligning`；
  - `switched`。
  - 格式见 [`tests/golden/apply_journal.json`](../../../crates/andromeda-harness/tests/golden/apply_journal.json)。
  - 切换成功后日志保留，直到调用方写完审计 `generation.activated` 并调用 `acknowledge`。这样切换后、审计前崩溃，启动时仍能补写审计。
- **第 4 步**：经 `PackageStep` 接口调用 T08-10。
  `PackageStep::run` 带一个记录回调：T08-10 的 `apply_recorded` 在第一次安装之前（带计划与安装前的查询结果）、每一次运行之前（这次运行记为 `running`）与之后调用它，本步骤把报告写进日志（#225 review、#243 re-review）。第 4 步中途崩溃时，日志里已有查询结果、已执行的步骤与正在执行的那一次。启动第 8 步时执行器还没起来，撤销失败、日志保留；执行器打开后 `andromedad` 用真正的包步骤再恢复一次（`start_recovery::recover_packages`，#380 review）：撤销成功即清掉日志，失败或说不清的包审计为 `generation.rolled_back`（`reason: "interrupted_apply"`、`packages_left`）交给运维，再确认日志；每次启动一次，助手没连上时直接交给运维；记录写不进去，包步骤就在下一次运行之前停下。
  - `run(change, generation, diff, record)` 返回 T08-10 的报告（失败时带上已做部分的报告）。
  - `undo(change, generation, report)` 只卸掉这次新装的，返回它原样留给操作员的包：失败的那一次运行，或记录时正在执行的那一次（可能装了一半，T08-10 的 `uncertain`）。应用失败时它们写进失败原因。
  - T08-10 的执行是异步的，守护进程用阻塞调用桥接；整个应用期间持有存储锁，这是 §4.8 本来的要求。
  - 没有软件包通道的部署用 `NoPackages`。
- **对齐**（`apply/lisa.rs`）全程经以 `O_NOFOLLOW` 打开的目录句柄进行，从不跟随链接。`lisa` 在应用期间一直在运行，所以分三种访问：
  - **严格**（预检、`lisa_mismatches`）：路径上出现链接、文件挡在目录的位置、或不属于 kernel 账户的目录，都拒绝（`lisa_tree_unsafe`）。
  - **逐条复核**（第 6 步正向写入）：每条路径在写入前再核对一次是否仍等于第 N 代；不等就停（`drift_pending`），所以预检之后 `lisa` 的改动不会被覆盖。剩下的窗口只是这次核对与 `renameat` 之间。
  - **修复式**（撤销与恢复）：受跟踪路径上的目录都归 kernel 账户，所以 `lisa` 放在那里挡路的东西（链接、文件、它自己的目录）被不跟随地删掉，再建正确的条目。kernel 账户清不空的东西不进去递归：`lisa` 拥有或对 kernel 关闭（0700、0000）的目录、删到最后仍不空的目录（`lisa` 在删除途中加了条目），都在同一个属于 kernel 的父目录里改名到一边（`.andromeda-removing-<pid>-<n>`，不覆盖已有的名字；#243 re-review：原来递归进去遇到 `EACCES` 就失败，之后每次启动的恢复都同样失败）。名字因此总能腾出来，改到一边的东西是漂移，由漂移扫描（T08-13）报告与处理。走不到的路径（途中是链接、文件或对 kernel 关闭的目录）视为已经不存在。撤销和恢复因此不会被 `lisa` 卡住。严格与逐条复核模式遇到对 kernel 关闭的目录，分别报 `lisa_tree_unsafe` 与 `drift_pending`，不当作 I/O 错误。
  - 已知的残留：撤销把这次写过的路径还原到第 N 代时，`lisa` 在写入之后对同一路径的改动会被覆盖（那条路径正在由这次应用改写，覆盖的是一次应用中途的编辑）。严格的属主检查也会拒绝 T11 允许 `lisa` 自己建的 `skills/<slug>/` 目录：那样的技能下的任何变更都以 `lisa_tree_unsafe` 失败（失败关闭）；T08-13 采纳 LISA 自建的技能时会碰到，届时由采纳把目录交给 kernel 账户。
  - 写入：同目录临时文件，`fchown` 组、`fchmod`，再 `renameat`。属组与模式取 T11 §4.12 的表。新建的目录会回读模式，`setgid` 被丢掉时报错。
  - 顺序：先删除（由深到浅），再写入，所以同一个变更里文件与目录互换也能落到位。
  - 删除后，`skills/`、`plugins/` 以下变空的目录一并删除。
- **第 7 步之前任何一步失败**，按相反顺序撤销：
  1. 只把这次写过的 LISA 路径还原到第 N 代；
  2. 用报告撤销软件包；
  3. 删除物化目录与第 N+1 代；
  4. 最后删除日志。
  - 撤销本身也有失败时报 `internal`（`Unrecovered`），日志保留给下次启动。
  - 第 7 步出错时先重新读 `current`：指针其实已经写成第 N+1 代，就按已应用处理；链接改不回去时报 `Unrecovered`。
  - 切换之后的问题（清理旧视图失败）放进 `Applied.warnings`，不影响"已应用"。
- **`recover(store, layout, packages)`** 在启动时处理每份未完成的日志：
  - `current` 已是第 N+1 代：把路径对齐到它，报告 `Activated`，由调用方补写审计。日志保留，直到调用方写完审计并调用 `acknowledge`，与正常应用相同（#243 re-review NOTE：原来恢复自己先删日志，补写审计之前崩溃，这条审计就丢了）；再次启动会再报一次 `Activated`。
  - 否则：
    1. 把路径对齐到 `current`；
    2. 有报告就撤销软件包（`PackagesBack::Undone`）；撤销原样留下的包列为 `Unknown`，交给操作员；撤销失败报 `Failed`，**不停下**，后面几步照做（#243 re-review：原来就此停下，每次启动的恢复都失败，之后所有应用与回滚都是 `recovery_pending`）；软件包步骤已开始但没有报告时，列出计划的软件包交给操作员（`Unknown`），计划为空时为 `NotRun`；
    3. 链接指向第 N+1 代的视图时切回 `current`；
    4. 丢弃第 N+1 代，并删除它的视图：只要第 N+1 代比 `current` 新就删，即使是上一次中途失败的恢复已经丢弃了它（否则重试会永远留下这些视图）。删视图前与 `prune` 一样先检查 `harness.d`（真实目录、属于本账户、别人不可写，#215），不合格就不列出（#243 re-review）。
  - 最后删除日志，以下两种除外，它们的日志留到调用方写完审计并调用 `acknowledge`（`Recovered::awaits_acknowledge()`）：`Activated`（见上）；软件包撤销失败（`Failed`）或留下了包（`Unknown`）的回滚（#243 re-review：日志是“还有哪些包可能装着”的唯一记录，审计写完之前崩溃就丢了；暂时性的失败，例如启动时执行器还没起来，下次恢复会再试撤销）。
- **`lisa_mismatches`** 严格地列出 LISA 域里与某一代不符的路径，供启动检查与 T08-13 使用。

### 4.9 漂移处理

漂移 = 受跟踪的内容与当前代际的清单不一致，但不是经管线造成的。

**首选防线是权限**：受保护类别的路径由 `andromeda` 账户拥有、对 `lisa` 只读，LISA 进程根本写不进去，
只能通过提案来改。具体的属主与权限由 T11 给出。

**扫描是兜底**（权限安排不了的平台，如 Android；以及自由类别）：每 `drift.scan_interval_seconds` 秒，
对受跟踪文件计算 sha256 与清单比对。

| 类别 | 发现漂移后的动作 | 审计 |
|---|---|---|
| 自由（技能正文） | 攒 10 秒合并后收编：自动生成一个来源为 `drift` 的新代际 | `drift.adopted` |
| 受保护 | 立即把文件还原成清单内容；把被还原的内容包成一个待定变更（提出者记为 harness，按**带污点**处理） | `drift.reverted` |
| `harness.d/` 内的物化文件被改 | 立即重新物化 | `drift.reverted` |

收编产生的代际不重启任何进程，也不跑验证。
**什么时候不收编**（`drift::adoption_held`，T04 §4.6）：验证失败的代际在生效时（不论来源，`current_unverified`，#385；验证失败的出厂层更新不回滚、等人处理），以及生效的代际还没在启动时验证时
（`verify_pending`，发布项 17：T04 第 13 步的 P4 早于第 8 步启动时的验证，收编出的漂移代际会让它不再验证）。“生效的代际”是当前代际，或在它上面只有漂移收编时的下面那一代。技能正文留着，下一次扫描再看；验证记下结果后恢复收编。

**待复核标记**：代际元数据里的 `tainted` 为真时，该代际进入 console 的复核列表，并在 `gen list` 里带标记。
两种情况会置真：经管线生效、但提出它的会话带污点的无可执行内容变更；以及收编发生时存在任何带污点的 harness 会话
（内核无法把一次文件写入归到具体会话，所以从严）。标记不阻止生效，只保证人能看到并一键撤销。
`POST /v2/generations/{n}/mark-good` 同时清除该标记。

**实现（T08-13）**：[`apply/drift.rs`](../../../crates/andromeda-harness/src/apply/drift.rs)，测试在 [`tests/drift.rs`](../../../crates/andromeda-harness/tests/drift.rs)。计时、10 秒合并、审计、升级与待定变更由守护进程（T04-11）与 T08-7 负责，接法见本节末尾。

- **期望状态**：当前代际的 LISA 域条目；代际里没有的三个常在根文件（`mcp.json`、`channels.json`、`heartbeat.json`）期望是 T11 的占位内容（T11 §4.12：删除用占位内容表达）；`skills/andromeda-*` 期望正是出厂的系统技能（`defaults/lisa-plugin/system-skills/andromeda-*/`）。P3 物化的是编进二进制的同一份内容（`SYSTEM_SKILLS`），两份逐字节相同（T11 §4.4.5，#370）：扫描读出厂副本，P3 不读。
  - T08-8 的应用、恢复与 `lisa_mismatches` 用同一条规则：代际删除 `mcp.json` 时写回占位内容，不删文件，`lisa` 因此没有空档在根目录里抢建它。
  - 出厂的 `system-skills/` 目录不存在，是安装坏了，不是没有系统技能：扫描、回退、救援的 `tracked_lisa_paths` 与 `clear_untracked_lisa` 都以 `system_skills_missing` 拒绝，从不据此删除 `skills/andromeda-*`（ADR 0007，#370 复审）。运行中扫描出错由 T04-11 升级为 `drift.reverted{failed}`，P4 随之拒绝启动 LISA（`drift_unreverted`）。
- **`scan`**：持锁、只读，与上述期望比对，返回 `Drift { free, protected, view, unnamed, truncated }`。
  有未完成的应用日志时拒绝（`RecoveryPending`），**只有一种例外**：唯一的那份日志处在 `Switched` 阶段、`to` 就是 `current`，即激活已切过去（第 7 步在第 6 步对齐 LISA 域之后写 `Switched`）、只等验证；这时磁盘上的跟踪内容就是 `current` 的，`scan`、`revert`、`remove_unnamed` 照常（发布项 45：验证期间重启的 `lisa` 的 P4）。`adopt` 与 `repair_view` 仍要求没有日志；第 7 步之前崩溃留下的日志（`to` 不是 `current`）仍先 `recover`。
  - 只看根目录下 T11 跟踪的五项（三个根文件、`skills/`、`plugins/`），逐项用 T11 的表归类。全程经以 `O_NOFOLLOW` 打开的目录句柄，不跟随任何链接。
  - **自由**：`skills/<slug>/SKILL.md` 是只有一个名字、不超过 2 MiB 的普通文件或不存在，且内容与清单不同（含新建与删除）。新建的、大小不同的不读，只有可能相同的才读来比对。
  - **受保护**：其余受跟踪内容与期望不同、是新建的或被删了；内核写的文件属主、权限位不对；超过 2 MiB 的技能正文（收编不了，留着会让磁盘与代际永远对不上，回滚与回退一直 `drift_pending`）。
  - **受保护，整体上报、删除且不读**：T11 拒收的路径（`tool.js`、`approved.json`、不合规的技能名或插件名），以及 `skills/andromeda-*` 下不是出厂的内容（含 `lisa` 自建的 `skills/andromeda-x` 和指向别处的链接）。T11 §4.12 与 P4：LISA 不会加载被植入的东西。
  - **受保护，整体上报**：任何受跟踪路径上（自由路径也算）出现符号链接、有第二个名字的文件（硬链接）、特殊文件、该放文件处的目录、该放目录处的其他东西，或内核列不出的目录（`lisa` 关掉了权限，或条目超过 `MAX_SCAN_ENTRIES`）。按那一项整体上报，不看其下；其下的代际文件不算被删。
  - **不看**：不跟踪的路径（`memory/`、`soul/` 等），以及只有内核能写的 Ring 0 路径（`.home/`、`config.env`、`plugins/andromeda/**`，每次启动由 T11 的 P2、P3 修正）。
  - **`unnamed`**：不是 UTF-8 的名字（按有损形式列出），T11 不归类，LISA（Node）也按名字打不开；供审计。其中在 `skills/` 或其下任何目录里的，另按原始字节列在 `unnamed_entries`，由 `remove_unnamed(store, layout, entries)` 按原始名字整体删除（不跟随链接；父路径须是普通的、可还原的路径，`skills/` 以外的一律拒绝），否则它们只占预算，足够多时每次扫描都被截断。代际里没有这样的名字，所以删掉总是对的；更深的也删，因为 `lisa` 可以把内核的子目录改名、再在原处建自己的（#250 re-review）。
  - **规模上限**：每次扫描最多看 `MAX_SCAN_ENTRIES`（16384）个目录条目，另加代际文件数。`skills/<slug>` 及更深的目录按上限本身判断是否过大（不看剩余预算），条目更多的整体上报；这次列目录照样计入预算，所以很多个这样的目录合起来也只花一次扫描的量（#250 re-review：原来剩余预算不足上限时，过大的目录被当作截断，`lisa` 先用空目录耗掉预算，就能把后面的 `skills/zzz/tool.js` 确定性地藏起来）。预算用完时，没看到的部分所在的目录（`skills/`、`plugins/`，或更深的某个目录）列入 `truncated`，未看到的部分不算被删；预算用完之后再遇到的技能目录只看是否为空（读一个名字）。
    截断的扫描还上报每个代际里没有内容的空 `skills/<slug>`：它们只占预算，`revert` 持锁复查它仍是空的，就删掉它（仍不空就留给下一轮扫描），下一轮扫描就能更进一步。只在截断时上报，平时 `lisa` 刚建好、还没写 `SKILL.md` 的技能目录不受影响；扫描不再截断之后，剩下的空目录不上报。`skills/<slug>/` 之下、代际在其中没有任何内容的目录只可能是漂移，整体上报、不进去看（#250 re-review：空的子目录原来只占预算、从不上报；`revert` 整体删除），所以深层嵌套与挪开后清空的 `.andromeda-removing-*` 目录也都上报在它最上层的那一级。已上报的照常处理，每一轮扫描与还原都有进展。`Drift::looked_at_everything()` 为假（`truncated` 非空）时，守护进程按下面的规则升级；`Drift::is_empty()` 对截断的扫描为假，不会被当作干净（ADR 0007）。大量自由的 `SKILL.md` 目录也能占满预算：它们只能收编（每轮至多 256 个），P4 只把还原算作进展，所以这时 `lisa` 要等运行中的守护进程收编完才能启动，属于失败关闭。
  - **视图**：`harness` 链接的目标须正是切换时写下的 `harness.d/<名字>`（别处同名的目录不算），指向当前代际已物化的目录；其中每个文件的内容与权限位须等于出厂层 ⊕ 覆盖封存后的结果。
- **`adopt(store, layout, paths, tainted, now)`**：只接受自由路径，否则整批拒绝。
  - 持锁逐项重读，只收编仍有不同的：经普通目录到达、只有一个名字、不超过 2 MiB 的普通文件，或它的缺失。权限位记 0644。一次最多收编一个变更的量（256 个路径、8 MiB），其余留给下一轮。
  - 新代际来源 `drift`、提出者 `harness`。它走与应用相同的第 3、5、7 步，LISA 侧不写，不重启，不验证。应用日志同样留到调用方记下激活、以 `applied.change` 调 `acknowledge` 为止。
  - `tainted`：自上一次没有自由漂移的扫描以来，**任何时刻**存在过带污点的 harness 会话即为真。只看收编那一刻不够：在 10 秒合并窗口内写完并结束的会话也要算。
  - 不跑变更检查（T08-6）：技能正文是自由内容、不可执行，按 LISA 写下的原样收编，内嵌的密钥（V7）也照收；待复核标记负责让人看到。
- **`revert(store, layout, paths)`**：接受受保护路径、自由路径、`skills/<slug>` 本身、T11 拒收的路径和 `skills/andromeda-*` 下的路径；`plugins/andromeda/**`、Ring 0 固定路径、不跟踪的路径和 `skills/`、`plugins/` 本身整批拒绝。持锁逐项重看，只处理仍有不同的。
  - 文件或链接用同目录改名换回期望内容（常在根文件换回占位内容，出厂系统技能换回出厂内容），或者删除（删的是链接本身）。目录、该放目录处的东西、内核列不出的目录，先整体删除（逐层不跟随链接），再写回期望内容。是可读普通文件、不超过 2 MiB 的自由正文归收编，这里不碰。
  - 拒收的与非出厂的整体删除、不读，`Reverted.reason` 记原因（T11 的理由，或"只有出厂的系统技能能在 `skills/andromeda-*` 下"）。
  - 删除不受嵌套深度与条目数限制（暂存到上层的目录最多处理 `MAX_SCAN_ENTRIES` 个，`lisa` 在删除途中不停地嵌套新目录时以失败结束，不会一直持锁；#250 re-review NOTE）：深于 `MAX_DEPTH` 的子目录先移到上层再删，名字分批读取，文件描述符与内存都有上限。清空一个目录最多读 `4 × MAX_SCAN_ENTRIES / 1024` 批（#250 re-review NOTE：`lisa` 不停地加条目时，删除循环不会在存储锁下无限进行），之后按“不空”处理。崩溃留下的 `.andromeda-removing-*` 在 `skills/` 下是 T11 拒收的名字、在 `skills/<slug>/` 下是受保护内容，都由下一轮扫描当漂移删掉；在 `LISA_HOME` 根上它是 T11 的“不跟踪”（`lisa` 自己的状态），扫描不看。
  - 还原遇到内核清不空的目录（对它关闭的目录、删到最后仍不空的）就失败，记入 `failed`，交给守护进程升级；不像应用的撤销与恢复那样改名到一边（T08-8，#243 re-review），否则改到一边的东西每一轮都是新的漂移。
  - 返回 `Reverted { found, restored, metadata_only, reason }`。`operation()` 把找到的内容转成待定变更的一项操作（put，或 delete：文件缺失或只剩占位内容）；链接、目录、未读取的内容、只差属主或权限位的、拒收的与非出厂的都不给。`found` 的 `Debug` 只显示大小，不打印内容。
  - 某项失败时记入 `failed`，其余照做。
- **`repair_view`**：视图受损时重新物化当前代际并切换链接，删掉受损的副本，保留上一代际的视图。
- **未完成的应用日志**：`scan`、`adopt`、`revert`、`repair_view` 都拒绝（`RecoveryPending`），先调 `recover`。

**守护进程接线（T04-11）**：

- **启动（T04 第 8 步）**：先 `recover`，再 `ensure_active`；T11 的 P2、P3 之后做 P4：`scan`，处理 `view`、`protected`，把 `unnamed_entries` 交给 `remove_unnamed`，然后按下面的规则处理 `free`。
  - P4 的 `revert` 或 `remove_unnamed` 有 `failed`（例如 `lisa` 关掉权限的目录），或 `scan` 本身报 `lisa_tree_unsafe`：不启动 `lisa`，服务 `Failed`，原因 `drift_unreverted`，提示 `andromeda rescue fix-perms`。
  - P4 的扫描被截断（`looked_at_everything()` 为假）时，先还原它上报的、删掉它列出的 `unnamed_entries`，再扫；每一轮都有进展（还原或删除了什么）才继续，最多 8 轮（#250 re-review：只看还原的话，`skills/` 里足够多的非 UTF-8 名字会让每一轮都没有进展，`lisa` 永远起不来）。仍然截断就同样不启动 `lisa`（`drift_unreverted`）：没看到的部分里可能就有植入的 `tool.js`（#250 re-review）。
- **定时器**：每 `drift.scan_interval_seconds` 秒（默认 30 秒，Android 5 秒，§4.15）调 `scan`。
  - `RecoveryPending`：调 `recover`（审计同启动时），再扫。
  - `lisa_tree_unsafe`：`skills/` 或 `plugins/` 不是真实目录，属 T04 预检；告警。
  - 同一轮按顺序：
    1. `view` 非空：立即 `repair_view`，审计 `drift.reverted`（视图路径或 `link: true`）。
    2. `protected` 非空：立即 `revert`。
       - 每个 `Reverted` 审计 `drift.reverted`（`found`、`restored`、`metadata_only`、`reason`）。
       - `failed`：审计并告警，姿态降级；下一次启动的 P4 不放行，直到修好。
       - 收集各项 `operation()`，有则以 `drift.generation` 为基、提出者 `system`、带污点提交一个待定变更（T08-7）。revert 不产生代际。
    3. `free` 非空：记下首次发现时间，满 10 秒再扫一次，然后 `adopt`，`tainted` 按上文的时间窗口。成功则审计 `drift.adopted`（`applied.generation`、`applied.previous`、`paths`、`tainted`），再 `acknowledge`。`Ok(None)`：已无可收编的。
    4. `unnamed`：每个路径审计一次，`unnamed_entries` 交给 `remove_unnamed`（结果与还原一样审计，失败同样升级）。`truncated` 非空：照常还原上报的，告警并写进姿态（降级），下一次启动的 P4 按上面的规则处理；只有这一轮有进展（还原或删除了什么）时才立即再扫，否则等定时器，与 P4 的规则一致，不会持锁背靠背地重扫（#250 re-review）。
- 收编或还原之后，之前以 `drift_pending` 失败的应用可以重试。
- **Android**：单一 UID，`plugins/andromeda/**` 在两次启动之间只靠权限之外的检查；本期只在启动时由 P3 修正，运行中的检查随 T11 的 M4 工作补上。

### 4.10 回滚、固定与清理

- `POST /v2/generations/rollback`（operator、host），请求体 `{"to": 15}`：生成第 N+1 代，其清单等于第 15 代的清单，
  来源记为 `rollback`。**代际号永不回退**，历史完整保留。之后走 §4.8 的第 4 步起的全部流程，包括验证。
  **现状（发布项 41）**：经生产 `Applier` 的同一顺序（`Applier::roll_back`）：T08-11 的 `rollback`（提出者为调用方 `operator` 或 `host`，软件包步骤照做），
  同步写 `generation.activated`（`source: "rollback"`、`to`、`by`、`previous`），再 T04-11 的结算（重载、验证、确认日志），不建变更记录。
  回答 200 `{"generation","previous","to","verify"}`（`verify` 是新一代 `meta.json` 的验证结果；验证没做成而仍是当前代时（只有 `verification_unrecovered`，例如 `generation.activated` 写不进审计）另有 `code`、`message`，`verify` 为 `null`，与已应用但未验证的变更相同；别的失败即使点名了代际也按拒绝回答）。
  拒绝：目标不存在 404 `generation_unknown`（`andromeda rescue` 据此与没有路由的 404 区分，T10 §4.8）；目标就是当前或覆盖相同 409 `nothing_to_roll_back`；
  `generation_conflict`、`drift_pending`、`recovery_pending` 409；启动时的验证还在跑（它不留日志）时 409 `generation_conflict`、`details.reason` 为 `start_verification_pending`，与应用相同，立即回答、不等存储锁（#467）；部件没起来 503 `apply_unavailable`；请求体不是 `{"to": N}` 400。
  回滚自己验证失败时按 #378 的升级：结算再回滚到它之前那一代，答 422 `invalid_change`（`details.reason` 为 `verification_failed`），审计 `generation.rolled_back`；
  那次回滚的验证也失败时它留在当前，是给人的待处理项，health 显示 `generation.current_verified: false` 与 `degraded`（#385）。
  host 回滚与 operator 相同（提出者、`by` 为 `host`），紧急停止期间两者都照常可回滚（端点表的 `Allow`）。
  测试 `tests/generations_api.rs` 的 `a_rollback_activates_verifies_and_settles`、`the_host_rolls_back_and_a_stop_does_not_prevent_it`、`a_refused_rollback_answers_by_its_code`（经路由的每个拒绝码）、`a_rollback_waits_for_the_parts_and_for_recovery`（真实的 `components_not_ready` 与 `recovery_pending`）、`while_the_start_verifies_a_rollback_answers_start_verification_pending`、golden 里未验证的 200、`a_rollback_that_fails_its_verification_is_the_persons_item`；会重启 `lisa` 的回滚与任何这样的激活一样受发布项 45 的锁问题影响（这里的测试不跑真正的预检）。
- 启动时回退：当前代际未标记良好，且上次运行留下了关键服务崩溃循环的标记 → 激活 `good` 指向的代际（生成新代际，来源 `rollback`）。
- `pin` / `unpin`：被固定的代际不参与清理。
- `mark-good`：手动标记；或观察期结束且期间没有关键服务进入 `Failed` 时自动标记。
- 清理：超过 `keep` 个或早于 `keep_days` 的代际被删除，但当前、`good`、被固定的除外；随后对 `objects/` 做一次引用扫描回收。
  审计 `generation.pruned`。

**实现（T08-11）**：[`apply/history.rs`](../../../crates/andromeda-harness/src/apply/history.rs)，测试在 [`tests/apply.rs`](../../../crates/andromeda-harness/tests/apply.rs)。

- **`rollback`** 写出第 N+1 代：覆盖项取目标代际的，出厂层摘要取当前安装的，来源记为 `rollback`，再走与变更相同的第 3–7 步。
  - 目标所做的覆盖与当前安装的出厂层之间的冲突，按 T08-14 的规则列进 `factory_conflicts`。
  - 待复核标记从目标代际继承：目标尚未经人复核，回滚后它的内容回来，标记也跟着回来。
  - LISA 域的预检照样适用，未收编的改动不会被覆盖。
  - 拒绝的情况：目标就是当前代际，或覆盖与当前代际相同（`nothing_to_roll_back`）；不存在（`generation_unknown`，在锁内判断）；对象与摘要不符的目标不激活。
  - 和任何应用一样，调用方写完审计后用 `Applied.change` 调用 `acknowledge`。
- **`mark_good`** 是人通过 `POST /v2/generations/{n}/mark-good` 做的标记：记下 `marked_good_at`，清除待复核标记。
  - **`mark_observed`** 是观察期结束时守护进程做的标记：同样记时间、移动 `good`，但**保留**待复核标记。只有人能清除它（§4.9）。
  - 两者都只在被标记的代际比现有 `good` 更新时才移动 `good`，不会后退。
  - **守护进程一侧**（发布项 50，协调方 2026-12-14；[`good_mark.rs`](../../../crates/andromeda-daemon/src/good_mark.rs)，测试 `tests/good_mark.rs`，经服务中的内核的在 `tests/e2e_apply.rs`）：`andromedad` 每分钟看一次，以下条件**一直**成立满 `auto_mark_good_after_minutes` 分钟才标记：当前代际已验证（`current_verified: true`，`null` 与 `false` 都不算）、`GET /v2/health` 的状态是 `ok`（不是 `degraded`、`safe_mode`、`stopped`、`audit_unwritable`）、没有未完成的激活日志（判断不了的算有）、服务已经起来、每个关键服务都报告了 `Ready`（`Failed` 是崩溃循环，F07 §3.3；启动中、退避、停止或不知道的也都不算健康；没有监督器即服务没起来，`services_not_started`；协调方 2026-12-20），且窗口开始以来没有关键服务重启过（每次 `Ready` 都重设 `ready_at`：关键服务的名字与最近的 `ready_at` 变了，或关键服务的集合变了，就是 `critical_restarted`，两次查看之间的重启也看得到，#475 复审）。任一条件不成立、看不成（读不出存储等）、或当前代际换了，窗口重新开始；已标记良好的不动。
  窗口长度取当前代际自己的 `harness.toml`（`[generations] auto_mark_good_after_minutes`，默认 30，读不出用默认，至少 1 分钟）。窗口按单调时钟计（休眠、校时的跳变不算健康的时间），墙钟只用来给审计记 `observed_since`、`observed_until`。窗口只记在内存里：`andromedad` 每次启动都重新开始计时，关机或崩溃的时间不算作健康的时间。
  漂移收编生成的代际永远不会被自动标记（它不记验证结果，`current_verified` 永远不是 `true`），所以 `good` 停在最后一个验证过的变更，`rollback --last-good` 会越过收编回去；v0.2.0 接受这一点（协调方 2026-12-20）。
  到期时先再读一次当前代际：看的时候定下的那一代已被应用或回滚换掉的，不写审计、不标记（`Skipped`），窗口重新开始。然后先写审计 `generation.marked_good`（`by: "system"`、`reviewed: false`、`verified: true`、`observed_since`、`observed_until`、`window_minutes`），与人的标记（`by` 是 operator 或 host、`reviewed: true`）区分；审计写不进去就不标记，下次再看。
  最后用 T08-11 的 `mark_observed_if_current` 标记：它在存储锁里确认那一代仍是当前代际，不是就什么都不读不写、返回 `false`。审计与标记之间当前代际又换了的，标记跳过并记一条警告：那条审计对应一次没有做成的标记，是先审计的已知取舍（#475 复审）。
- **`set_pin`** 用于 `pin` 与 `unpin`。
- **`mark_observed_if_current`**（#475 复审，Track B 同意的最小改动）：与 `mark_observed` 相同，但在存储锁里先确认 `generation` 仍是当前代际，不是就什么都不读不写、返回 `Ok(false)`。在锁外做决定、按定时器标记的调用方（守护进程的自动标记）用它。
- **`observation(store, now, auto_mark_good_after_minutes, started_at)`**：观察期从代际写入的时间与本次守护进程启动的时间中较晚的那个算起，所以关机的时间不算作"没有故障的时间"。阶段为已标记良好、观察到某时、已到期。到期后，没有关键服务进入 `Failed` 时调用 `mark_observed`。
- **`rollback_unverified(store, layout, to, now)`**：启动第 8 步回滚一次没有验证结果或验证失败的激活（F07 §4.1）：回到它替换掉的代际，提出者 `system`，不跑软件包步骤（执行器在第 8 步时还没起来，所以这次变更装的包留着，直到下次对齐软件包）。日志留到 `generation.rolled_back` 写完再确认。调用方是 andromedad 的 `start_recovery`。
- **`fallback_at_start(store, layout, safe_mode, now, gate)`**：守护进程发现关键服务失败时调用，并传入 `kernel/safe-mode` 里 `auto_rollback` 的状态（F07 §5.1）。失败的依据是安全模式标记，或同一代际启动 3 次都没完成（F07 §4.1）。
  - 当前代际未标记良好时，回滚到 `good`，提出者记为 `system`。
  - **只在不需要人的时候自动回退**（#244 review 第 3 条；owner 决定，协调方 2026-12-06）：要撤销的每一代（`current` 一线上 `good` 之后的各代）都由 LISA、漂移或系统提出（`proposer` 为 `harness` 或 `system`），**并且**回到 `good` 的那个变更（以 `system` 提出的 `rollback_to`，经 T08-5 暂存与分类）是 T02 允许 `system` 不经询问就做的（接缝 `FallbackGate`：守护进程跑 V5–V12 并问策略引擎，除了直接允许都算否）。途中有读不出来的代际（被清理或损坏）也算要人：无法证明它是 harness 的（#244 review NOTE）。否则什么都不改，返回 `NeedsPerson { good, why }`：守护进程留在安全模式，并为人生成一个待处理项，控制台的待处理列表与 `andromeda doctor` 都显示它（`why` 原样给出）。这样自动回退不会撤销人做的收紧，也不会在没人看的情况下放宽策略。
  - 不再回退的情况（`AlreadyFellBack`）：已经为当前代际回退过，上一次回退失败（F07 §4.3 第 3 步：停在安全模式），或当前代际本身就是回退到 `good` 的结果。守护进程在回退后记下 `attempted_for` 并跑验证。
  - 回退不动软件包（T10 的救援回滚不碰包，F07 §4.4 软件包不阻止启动）：新代际的 `packages.toml` 是 `good` 的，已装的包留到下一次变更或 `--apply-apt`。回退根本不跑第 4 步（`Packages::Leave`），日志里也没有任何软件包记录：回退的第 5–7 步失败或崩溃时，恢复不会把一份不是 T08-10 产生的报告交给它的撤销（#244 re-review：原来回退返回一份 `{"skipped"}` 报告，以 `packages` 阶段记进日志，T08-10 的严格解析读不了它，每次启动的恢复都会失败）。
  - 返回 `drift_pending` 时，守护进程先跑漂移扫描（T08-13）再重试。
  - 守护进程一侧（T04-12 第二部分，#336）：生产中的闸门暂为 `AskFirst`（从不放行），每次回退都要人。真正的闸门（T08-7 第二部分：V5–V12 加 T02 的判断）仍是 v0.2.0 的工作项；若推迟，`AskFirst` 保留（fail safe；协调方，2026-12-12）。
  - 出厂的第 1 代从一开始就是 `good`，而且 T08-15 不会清理它。
- **`andromeda rescue` 的直接模式**（T10 §4.8、F07 §3.8；Track C 的要求，#339 评审后）：没有守护进程，也没有执行器。实现在 [`apply/rescue.rs`](../../../crates/andromeda-harness/src/apply/rescue.rs)。
  - **调用前提**：调用方持有 `kernel/.lock`，并在调用的线程上降到内核账户：先设附加组（含 `lisa`，对齐和清理 LISA 树要改组、删 `lisa` 的文件），再把真实、有效、保存的 GID 与 UID 设为 `andromeda`（#187）。以 root 调用时每个入口都失败即拒绝：存储拒绝属主不是有效 UID 的目录，LISA 树同样。这些检查防的是跟随 `lisa` 植入的东西，rescue 不能为此放宽。
  - 每个入口都先拿存储锁，日志未处理时拒绝（`recovery_pending`）。生成的代际提出者一律是 `operator`（写死：rescue 的代际不能被当成系统提出的，#244 的回退会不经询问撤销那种）。
  - **`rollback_leaving_packages(store, layout, to, now)`**：同 `rollback`，只是不跑软件包步骤。`factory-reset --level harness` 就是回滚到第 1 代。当前代际本身损坏（对象缺失或摘要不符，F07 §4.1 的"不可物化"）时不读它的对象：读不出的路径算作变了，LISA 路径的 `before` 取磁盘上现有的内容（回滚写目标的内容，撤销时放回磁盘原样；分不清 `lisa` 自己在那里的修改，一并替换，这正是救援的意思）。这就是启动拒绝时 `no_usable_generation` 提示的回路（`rescue rollback --last-good`），测试在 harness 的 `tests/apply.rs` 与 andromedad 的 `tests/step8.rs`（协调方 2026-12-13）。
    - 经过有漂移的 LISA 文件时与在线一样返回 `drift_pending`：直接模式先 `scan`，对 `free` 调 `adopt`、对 `protected` 调 `revert`，写审计（`drift.adopted`、`drift.reverted`）并确认采纳的日志，再重试（有测试）。
  - **`reset_routes(store, layout, now)`** 用于 `rescue reset-routes`（F07 §3.1）：写出第 N+1 代，覆盖项是当前代际的去掉 `models/providers.toml` 与 `models/routes.toml` 两处的 Andromeda 域条目（写入与 `whiteout` 都去掉），两个文件一起回到出厂层的内容。V5 把两者当一对编译，只重置一个可能留下编译不过的代际，所以不接受任意路径。
    - 来源记为 `change`，和在线模式提交的操作者变更一样（T10 §4.8）；它的 `ChangeId` 没有对应的变更记录，读来源的一方（T08-7）要容忍记录不存在。
    - 待复核标记沿用当前代际的：剩下的覆盖还是同样的内容。标题只列实际被重置的文件。两处都不在覆盖里时拒绝（`nothing_to_reset`）。
    - **在线的 `rescue reset-routes` 不走这里**（T10 §4.8）：它经 `/v2/changes` 提交写入出厂内容（出厂层没有的删除）的变更，变更只有 `put`/`delete`，所以两处覆盖条目留着、等于当时的出厂内容，之后的出厂更新按 T08-14 覆盖优先、列为冲突项。
      **后续（v0.2.0 之后）**：给变更加一个去掉覆盖条目的 `revert` 操作（Ring 判定同 `delete`，应用时从覆盖里去掉该条目，摘要覆盖它），在线的 `reset-routes` 改用它，与这里一致。
  - **`tracked_lisa_paths(store, layout)`**：当前代际在 `LISA_HOME` 里跟踪的路径（相对 `LISA_HOME`），与漂移扫描（§4.9）看到的一致：LISA 域的文件、保留根文件的占位内容、出厂的系统技能。用于显示 `--level lisa` 保留什么。
  - **`clear_untracked_lisa(store, layout)`** 用于 `factory-reset --level lisa`：删掉 `LISA_HOME` 下除跟踪的路径、`config.env` 与 `.home/`（andromedad 每次启动 `lisa` 前重写的固定文件）以及通往它们的目录之外的一切；`skills/`、`plugins/` 作为目录保留。记忆、SOUL、会话、任务和 LISA 自己的 Warden 状态都删掉；下次启动重新播种 `warden/`，并按当前代际对齐跟踪的文件。
    - 全程经目录描述符、不跟随链接（§4.8 的删除器）：链接只删它自己；`lisa` 对内核账户关闭的目录移到 `.andromeda-removing-aside-*`（下次漂移扫描会报告）。返回每棵被删子树的顶层路径。中断后重跑即可（有测试，含指向外部的链接）。
  - **`recover_leaving_packages(store, layout)`**：直接模式的恢复。没有执行器撤销软件包：被打断的应用照常回滚或前滚；跑过软件包步骤的，软件包记为撤销失败（可能还装着），日志保留，它是唯一的记录。调用方写审计，操作员看过可能留下的软件包后再 `acknowledge`；在那之前上面的入口都拒绝。不要在这里用 `NoPackages` 恢复：它的撤销会报告什么都没留下（有测试）。
  - 和任何激活一样，`rollback_leaving_packages` 与 `reset_routes` 的日志留到调用方写完审计（直接模式写离线审计，T03-15）再用 `Applied.change` 调用 `acknowledge`；在那之前存储不接受下一次激活。
  - **留到以后的**：不跑软件包步骤，此前变更装的包一直留着，直到下一次跑软件包步骤的变更或 `andromeda-init --apply-apt`，启动时没有东西对齐它们；新代际现在不验证，下次启动也不验证（`Started::unverified_update` 只认出厂更新），见下面"还没有覆盖的"。
  - **重跑**：完成后再跑，回滚返回 `nothing_to_roll_back`、重置返回 `nothing_to_reset`，CLI 都按已完成处理（F07 §6）。
- **还没有覆盖的**：
  - rescue 直接模式生成的代际：来源 `change` 的（`reset-routes`）在下次启动时验证（`Meta::needs_start_verify`，T04 §4.3 第 8 步）；来源 `rollback` 的不验证，回滚与回退的结果都不在启动时再验（Track A 的 T04-12 决定）。
  - F07 §4.1 的"当前代际不可物化"时**自动**回退到 `good`（v0.3）：本版启动拒绝并提示回滚，回滚在损坏的当前代际上能做（上文）。自动回退要经 #244 的门（生产是 `AskFirst`，本来就要人），而且回退之前没有可用的视图让启动继续，所以留到门槛定下之后。

### 4.11 其余端点

`POST /v2/changes/{id}/preview`：

```json
{
  "change": "<ChangeId>",
  "digest": "…",
  "classification": { … },
  "files": [
    {"domain":"andromeda","path":"tools/repo_digest/tool.toml","op":"put","is_text":true,
     "diff":"new file mode 0644\n--- /dev/null\n+++ b/tools/repo_digest/tool.toml\n@@ …","mode":"0644"},
    {"domain":"andromeda","path":"tools/repo_digest/repo-digest","op":"put","is_text":false,
     "size":20480,"sha256":"…","mode":"0755"}
  ],
  "effects": {"restarts":["lisa"],"new_egress":[],"new_secret_refs":[],"packages":{"install":[],"remove":[]}},
  "requires_confirmation": true,
  "why": [{"code":"executable_content","message":"变更包含可执行内容"}]
}
```

文本文件（含夹着少量非文本字节的）给统一差异格式，单文件差异超过 64 KiB 时截断并标注；二进制只给大小与摘要。每个文件都给出 `mode`（`put` 之后的权限位），权限位改变时再给 `old_mode`。

**实现（T08-12）**：[`change/preview.rs`](../../../crates/andromeda-harness/src/change/preview.rs)，测试在 [`tests/preview.rs`](../../../crates/andromeda-harness/tests/preview.rs)。差异由 `similar` crate 生成。

- **`preview(store, layout, proposal)`**：以基础代际的生效内容为“旧”。先核对 `proposal.digest` 与按操作重算的摘要一致，展示的就是审批绑定的内容；`mode` 不是八进制时报 `invalid_change`，不回落到 0644；对象内容与摘要不符（被改过）时报错（#222 review）。
- **文本与二进制**：能读的内容必须给人看到（F04 §3.2 第 3 条），所以只有同时满足三条的才算二进制：含 NUL、不以 `#!` 开头、至少十分之一的字节不是文本（非法 UTF-8，或制表、换行、回车以外的控制字符）。
  编译好的程序与压缩过的包一般都满足；不压缩的归档里若大多是文本，就按文本展示。其余的都给统一差异，`is_text` 为真，照常受 64 KiB 的截断：以前一个非法字节就让整份脚本变成“二进制”，只显示大小与摘要，也绕过了“没看全就只能拒绝”（v0.2.1 发布后评审）。
  含 NUL 或非法 UTF-8 时两侧都转义：这些字节写成 `\xNN`，`\` 写成 `\\`，C1 控制字符与不可见字符写成 `\u{…}`（CLI 自己会把 U+009B 写成 `\x9b`），所以不同的内容不会显示成一样；差异之前另有一行 `… (not all text: …)` 说明并给出两侧各有几个这样的字节。
  用可读的内容替换二进制时，新内容整份作为新增给出，并有一行 `… (the old content is binary, N bytes: not shown)`；反过来（新内容是二进制）仍只给大小与摘要。
  代价：以 `#!` 开头、后面带归档的文件（Python zipapp、自解压脚本）按脚本展示，每个非文本字节占四个字符，差异超过 64 KiB 后只能拒绝，又没法拆小；要用这样的工具，把脚本与归档分成两个文件。替换或删除已有的这类文件也一样。
  剩下的：不以 `#!` 开头、却故意混入十分之一以上非文本字节的脚本仍显示为二进制。它与随附一个编译好的程序一样是不透明的，批准的人看到的是“二进制”和摘要，不是一段看似完整的内容。
  统一差异里新建文件的旧端写作 `/dev/null`，删除文件的新端写作 `/dev/null`。权限位像 git 那样写在差异前：变化时 `old mode` / `new mode` 两行，新建文件 `new file mode`，删除文件 `deleted file mode`；没有内容变化的操作也给出头部，仍然看得到。二进制给新内容的大小与摘要；权限位另有 `mode`、`old_mode` 两个字段，二进制只改权限位时也看得出来（#222 review）。
- **路径**：头部里的路径含控制字符、隐藏或重排文字的字符（`andromeda_core::text::is_invisible`）、引号或反斜杠时像 git 那样加引号转义，前两类写成 UTF-8 字节的八进制（同 git 的 `core.quotePath`），路径里的换行写不出自己的差异行（伪造 hunk，#222 review），双向覆盖或零宽字符也让它读不成另一个路径。
- **耗时**：每个文件的差异最多搜索 500 毫秒（`DIFF_TIMEOUT`），超时后 `similar` 给出更粗但仍然正确的差异。两个 2 MiB、毫无共同之处的文本否则要算上几个小时，而能读差异的主体都能触发（#222 review）。
- **截断**：单文件差异超过 64 KiB 时在行边界截断，标注 `truncated: true` 并在末尾写明。
- **`effects`**：
  - `restarts` 按 §4.8 的重载表：钩子、LISA 配置、通道改动重启 `lisa`；每个改动的服务记为 `service:<名>`。
  - `new_egress`、`new_secret_refs` 取自归类（由 T08-6 填）。
  - `packages` 按 T08-2 的 `PackagesToml::diff` 给出 `<管理器>:<名>`。
- **`requires_confirmation` 与 `why`**：来自策略判定，由变更记录给出（T08-7），不在这里算。放入暴露给 harness 的命令工具的变更，`why` 里另有 `tool_program_exposed`：harness 会话将能执行的确切程序路径（T02 §4.5 的代际工具授权，T02-15）。
  工具的 `requires.network` 非空时，这条消息还列出它的主机，并写明“other code running in the session's account may also be able to reach these hosts”：按工具限定主机对同一账户里运行的其他代码只是协作式的，是 v0.2.0 的残余风险（T06 §4.9.3，#402），批准的人要看到真实的范围。
  工具变更都是可执行内容（第 7 行），判定里没有 `adds_egress` 这条原因，新增的主机只出现在 `classification.adds_egress` 与预览的 `new_egress` 里。被拒绝的变更（判定拒绝，或确认代理拒绝询问）不带 `tool_program_exposed`。
- **`generation_diff(store, layout, a, b)`**：给 `GET /v2/generations/{a}/diff/{b}` 用，对两代覆盖涉及的路径比较生效内容与权限位，返回 `{"factory": {"from","to"}?, "files": [...]}`，`files` 的格式与预览相同。两代基于不同的出厂层时给出 `factory`：只能读到现在装着的出厂层，`files` 只是覆盖那部分，出厂层也变了要明说（ADR 0007）。代际不存在时错误码为 `not_found`（404），不是 `internal`（#222 review）。

`GET /v2/changes?state=<状态>&limit=<n>`：返回变更摘要列表（不含文件内容）。
`GET /v2/changes/{id}`：返回 §4.5 的 `change` 对象，终态时附 `result`（生成的代际号或失败项）。
`POST /v2/changes/{id}/withdraw`：仅提出者或 operator；终态返回 409。harness 调用时请求体为 `{"session":"…"}`，T08-7 据此只许提出它的会话撤回；operator 不带请求体。

**现状（T08-7 第二部分 a）**：这几行与预览、应用都已挂上（`change_routes.rs`）。列表 `{"changes":[…]}` 按新到旧，摘要含 `id`、`state`、`base_generation`、`digest`、`title`、`proposer`、`session`、`effect` 与时间，`limit` 默认 50、最多 500，`state` 不认识或 `limit` 越界为 400；
单个变更与提交的回答相同（§4.5，`restarts` 取记录里提交时存下的）。预览的 `requires_confirmation` 为判定是否询问，`why` 为判定的原因。
列表与预览的格式由 golden 锁定（[`tests/golden/change_list.json`](../../../crates/andromeda-daemon/tests/golden/change_list.json)、[`change_preview.json`](../../../crates/andromeda-daemon/tests/golden/change_preview.json)）。
读接口不写任何东西：不跟随确认代理。人作出的决定在 `decide` 回答之前就推进了变更（上文“跟随代理”），所以 `decide` 回答之后的读取已是新状态；
在它回答之前（例如长轮询先看到了决定）读到的可能还是旧状态，跟随失败时要等每 30 秒一次的跟随。
harness 应用时必须带它自己未关闭的会话，而且只能应用它自己在这个会话里提出的变更，与撤回相同（#347 评审的 NOTE；否则会话 B 会以自己的名义用掉会话 A 的批准）；operator 不带会话，可以应用任何变更。
读接口对 `viewer` 开放（00 §4.3），但没有登记脱敏器，所以中间件对 `viewer` 一律 403（`tests/boot.rs` 的 `every_served_viewer_row_is_redacted_or_refused` 逐行实测）。

`GET /v2/generations?limit=<n>&before=<代际号>`：

```json
{"current":17,"good":16,"pinned":[9],
 "generations":[{"generation":17,"parent":16,"created_at":"…","source":{"type":"change","change":"…"},
                 "title":"新增 repo_digest 工具","proposer":"harness","tainted":false,
                 "classification":{…},"marked_good_at":null}]}
```

`GET /v2/generations/{n}`：`meta.json` 加清单条目列表。
`GET /v2/generations/{a}/diff/{b}`：与预览相同的 `files` 结构，表示从 a 到 b 的变化。
`POST /v2/generations/{n}/pin`、`/unpin`、`/mark-good`：返回更新后的 `{"current":…,"good":…,"pinned":[…]}`。

**现状（发布项 41）**：列表、单代、差异三个读接口、回滚与 `pin`、`unpin`、`mark-good` 已挂上（[`generations_api.rs`](../../../crates/andromeda-daemon/src/generations_api.rs)），形状由 golden [`tests/golden/generations_api.json`](../../../crates/andromeda-daemon/tests/golden/generations_api.json) 锁定：
- **列表**：顶层 `current`、`good`、`pinned`、`generations`，新到旧；`generations` 每项是该代完整的 `meta.json`（上面例子的字段的超集：另有 `verify`、`session`、`factory_conflicts`，`andromeda gen list` 读 `verify.ok`）。
  `limit` 为 1–1000，默认 50；`before` 是代际号，只列更早的；别的参数、重复的参数、读不懂的值一律 400。`?limit=1` 就是 `andromeda rescue` 与在线 `reset-routes` 读 `current`、`good` 的那一问。
- **单代**：`{"meta": <meta.json>, "entries": [<清单条目>]}`，条目照存储的样子（`domain`、`path`、`op` 为 `put` 或 `whiteout`，`put` 另有 `mode`、`sha256`、`size`）；没有这一代 404 `not_found`，不是代际号 400。
- **差异**：T08-12 的 `generation_diff` 原样（`{"factory"?: {"from","to"}, "files": […]}`）；任一代不存在 404。
- **回滚**：见 §4.10 的现状。
- 主体按端点表：读接口除 `tool` 外都可（`viewer` 没有脱敏器，403：`meta.json` 带会话 ID），回滚只给 operator、host（紧急停止时也可）。存储读不出答 503 `storage_unavailable`，`details.reason` 为 `generations`。
- **`pin`、`unpin`、`mark-good`**（第二部分）：不带请求体（或 `{}`，别的 400），回答之后的 `{"current","good","pinned"}`；固定、取消固定重复做等于做一次。
  代际不存在 404 `generation_unknown`（取消固定一个没被固定、也不存在的代际同样；仍被固定的代际总能取消固定）。只给 operator、host，紧急停止期间 503 `stopped`。
  `mark-good` 是人的复核：调 T08-11 的 `mark_good`，记下 `marked_good_at`（已有的保留）、清除待复核标记、`good` 只往前移（标记更早的代际不动 `good`）。
  两种情况拒绝，答 409 `generation_conflict`：这一代的验证还没有结果（`details.reason` 为 `verification_pending`：`kernel/changes` 下有日志的 `to` 是它；或它是当前代际又欠着启动时的验证，`Meta::needs_start_verify`，那次验证正在跑（不留日志，#467）或没有跑（安全模式、没有部件时窗口根本没开）），或它的验证失败了（`verification_failed`）。
  已知是坏的 `good` 会成为 `--last-good` 与启动回退的目标，把当前代际标记良好还会关掉崩溃循环回退（§4.10 的 `fallback_at_start`）。没有验证结果、也不欠验证的照常可标记：第 1 代、漂移收编、回滚与回退生成的代际（启动时不再验证它们），以及任何不是当前代际的。
  `generation.marked_good` 的 `data` 为 `generation`、`by`、`reviewed: true`、`was_tainted`、`verified`（标记时的 `verify.ok`，没有结果为 `null`）。
  这些判断在存储锁之外做，再写审计、再拿锁标记：判断与标记之间有一个窄窗口（另一次生效恰好在这时开始）。在 `mark` 的锁里跑判断要改 T08-11 的 `mark_good`、`mark_observed`，并与先审计的顺序协调，留作后续（#471 复审）。
  先审计后写入的已知取舍：审计写进去之后，指针或 `meta.json` 写失败（例如磁盘满），审计里就留下一条实际没有发生的标记（答 503，指针照旧，可以看出没有生效）。宁可多一条记录，不可少一条。
  每一次都先同步写审计，写不进去就什么都不改，答 503 `storage_unavailable`（T04 §4.12）：`mark-good` 写 `generation.marked_good`（主体为调用方，`data` 为 `generation`、`by`、`reviewed: true`、`was_tainted`）；
  `pin`、`unpin` 写 `generation.pinned`（主体为调用方，`data` 为 `generation` 与 `pinned`：`true` 固定、`false` 取消固定；00 §7 的新事件名，架构变更，协调方 2026-12-14 批准），重复的请求也各记一条。
  viewer 只看得到 `generation.pinned` 的 `generation` 与 `pinned`（T03 §4.4.4）。

`GET /v2/harness`：按 harness 部件分组的当前能力。

```json
{
  "generation": 17,
  "components": [
    {"component":"tools","items":[
      {"kind":"tool","name":"repo_digest","domain":"andromeda","path":"tools/repo_digest","ring":"ring2",
       "since_generation":17,"source":"change","summary":"汇总一个 git 仓库的结构与最近改动"}]},
    {"component":"skills","items":[ … ]},
    {"component":"models","items":[ … ]},
    {"component":"policy","items":[ … ]},
    {"component":"schedules","items":[ … ]},
    {"component":"services","items":[ … ]},
    {"component":"channels","items":[ … ]},
    {"component":"ui","items":[ … ]},
    {"component":"packages","items":[ … ]},
    {"component":"hooks","items":[ … ]},
    {"component":"params","items":[ … ]}
  ]
}
```

`component` 的取值与 [目标架构 §4.2](../02-target-architecture.md) 的映射表一致。出厂层的条目 `source` 为 `factory`。
**现状**：andromedad 已挂上这一行，原样返回 `harness_view` 的结果；`viewer` 暂答 403（还没有脱敏器，T04-13）。`/v2/generations*` 的读接口与回滚见上面的现状（发布项 41）。

### 4.12 失败路径

| 情况 | 行为 |
|---|---|
| 应用中途进程被杀 | 重启后按日志还原；`current` 要么是旧值要么是新值，不会是中间态 |
| 验证超时 | 视为失败，回滚 |
| 回滚本身的验证失败 | 保持在回滚后的代际，标记为未验证，关键服务若不可用则进入安全模式（F07） |
| 出厂层升级后覆盖项无法解析、无法物化，或覆盖的对象损坏 | 覆盖 + 新出厂层的那一代不激活；立即另写一代只含新出厂层并激活，启动照常继续，提示操作员。覆盖仍在之前的代际里，修好后可以回滚（§4.1 的 T08-14） |
| `objects/` 里的内容与摘要不符 | 该代际视为损坏，不可激活；审计并提示 |
| 待定变更过多 | 总共 64 个名额，最后 8 个只给 operator，再前 8 个只给 operator 与内核自己（漂移还原的提案）：待定满 48 个时 harness、满 56 个时内核、满 64 个时 operator 的新提案返回 429。一个会话或一轮漂移都占不满，人总能提交变更（`the_queue_keeps_places_for_the_kernel_and_an_operator`） |

### 4.13 并发与性能预算

- 同一时间只有一个应用或回滚在进行（文件锁）；提案、预览、查询可并发。
- 目标值：提案加校验 ≤ 200 ms（典型大小）；应用到激活 ≤ 2 秒（不含软件包与验证）；
  变更对下一轮对话可见 ≤ 5 秒（验收门 G-C1）。这些都需要实测。

### 4.14 安全考量

| 威胁 | 防线 |
|---|---|
| 提示注入让 LISA 提交恶意变更 | 归类不采信提案方；带污点会话的 Ring 1 变更与可执行内容必须确认（T02）；预览把差异给人看 |
| 批准之后调包 | 摘要绑定；应用时再次核对摘要与基础代际 |
| 路径穿越或经符号链接写到别处 | 路径规范化；写入只发生在内核拥有的目录；对 LISA 域里 `lisa` 可写的目录，逐段以不跟随符号链接的方式打开（建议用提供目录能力语义的安全封装 crate，具体选型待定） |
| 把密钥写进技能或工具里再外带 | 嵌入密钥扫描，含与已存密钥值的逐字比对 |
| 绕过管线直接改文件 | 受保护路径对 `lisa` 只读；漂移扫描兜底 |
| 移除策略门插件 | `plugins/andromeda/**` 属于 Ring 0 |
| 用回滚把收紧过的规则放宽 | harness 的回滚请求走归类，放宽照样要确认 |
| 用大量提案耗尽磁盘 | 待定数量与大小上限；终态暂存内容定期清理。**现状（T08-7 第二部分 a）**：暂存之前先查待定数（64，按提出者留有名额，§4.12）与“结束而未生效的变更保留着的内容”（256 MiB，`MAX_REFUSED_BYTES`），超过即 429、不写对象；<br>**缺口**：记录 7 天后由 `retain` 删去，但它们暂存的对象要等 T08-15 的 `prune`，而 `prune` 在生产中还没有调用方，所以上限只管住 7 天之内，更长时间仍会累积<br>同一时刻只有一个提交从 `admit` 走到记录（`staging` 锁，#347 复审），而且这一段在自己的任务里运行、由它持锁：请求中途被丢掉（客户端断开、连接空闲超时）时暂存照样做完、变更照样记下并计数，锁在那之后才放开（`a_dropped_submit_still_records_what_it_staged`）；在 63 个待定时同时到来的一批提交只暂存被放进来的那一个，其余在暂存之前就被拒，不会写了内容又因队列已满而没有记录。<br>**已知限制**：harness 的会话（含被注入的会话）用被拒的提案填满 256 MiB 后，LISA 自己的提案也被拒，至多 7 天（被拒的内容保留期），operator 没有清除它的命令；operator 自己的提交不受这条限制。待 `prune` 有调用方、或 `rescue` 加清除命令时解决。 |

### 4.15 平台差异

| 平台 | 差异 |
|---|---|
| FreeBSD | 路径前缀不同（T15）；其余相同 |
| Android | 单 UID，受保护路径无法靠属主隔离，只能依赖漂移扫描；扫描间隔缩短到 5 秒，并在姿态里报告 |
| macOS guest | 同 Linux |

## 5. 配置项

见 §4.3 的 `harness.toml`（`[generations]`、`[drift]`、`[verify]`）。上限类常量（操作数、大小、待定数量）是编译期常量，不可配置。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| 单元 | 路径规范化与约束的正反例（含 `..`、绝对路径、空段、超长） |
| 单元 | 归类表逐行：每种路径模式得到预期的类别、环、可执行标记 |
| 单元 | 嵌入密钥扫描：私钥头、已存密钥值的子串、误报样例 |
| 单元 | 摘要：任一操作的任一字段变化都改变摘要 |
| 单元 | 状态机：每条允许与禁止的转换（逐对锁定，做法同 v0.1 任务状态机的矩阵测试） |
| 集成 | 提案 → 预览 → 批准 → 应用 → 验证成功；验证失败自动回滚；基础代际过期得到 `generation_conflict` |
| 集成 | 六类修改各一条（工具、技能、日程、默认模型、软件包、界面面板），对应验收门 G-B2 |
| 故障注入 | 在 §4.8 每一步之后杀进程，重启后磁盘内容等于 `current` 的清单 |
| 漂移 | 自由路径被改 → 收编；受保护路径被改 → 还原并生成待定变更；物化目录被改 → 重新物化 |
| 对抗 | 带污点会话提交含可执行内容的变更必定进入待确认（G-S3）；针对 Ring 0 路径的变更被拒（G-S4）；批准后修改内容再应用被拒 |
| 出厂层 | 更换出厂层目录后启动，生成 `factory_update` 代际；冲突项被列出 |
| 清理 | 当前、良好、固定的代际不被清理；对象回收后仍能物化剩余代际 |

**现状（发布项 10，端到端应用）**：[`tests/e2e_apply.rs`](../../../crates/andromeda-daemon/tests/e2e_apply.rs)（`andromeda-daemon`）经启动好的内核的控制口路由走完整条路径：
operator 提交，T02 要求时经 `POST /v2/approvals/{id}/decide` 批准，再 `POST /v2/changes/{id}/apply`；生产 `Applier`（#378）做 T08-8 的应用、`generation.activated`、T04-11 的结算（内核自己的重载与验证端口，#383），不打桩。
每一项都以同样三件事结束：新代际的 `generation.activated`；新代际验证通过（`meta.json` 的结果与其中点名的验证项、变更结果不带 `verified: false`、`GET /v2/health` 的 `generation.current_verified` 为 `true`）；激活日志已确认（结算走完）。
- `an_approved_harness_toml_change_applies_and_verifies`：`harness.toml`（`HarnessParam`，`[drift] scan_interval_seconds` 调大是放宽，T02 要求批准），`policy.load`；
- `a_route_change_reloads_the_gateway_and_verifies_model_route`：模型路由换到服务商列出的另一个模型，网关重载，`model.route` 经真网关探测 mock 服务商（TLS），LISA 因模型变量变化重启（`lisa.health`），网关随后提供新路由；
- `a_tool_change_runs_its_selftest_and_verifies`：加一个带 `[selftest]` 的工具，批准后 `tool.selftest:repo_digest` 经内核的自检运行器（执行器服务，工具运行的环境，#387）运行并通过，`lisa.health`，工具出现在 `GET /v2/harness`；
  `a_tool_change_whose_selftest_fails_rolls_back`：自检失败（退出码 3）时回滚，应用答 422 `verification_failed`，变更 `rolled_back`，审计 `generation.rolled_back`，回滚代际是新的一代；
- `an_online_reset_routes_puts_the_factory_routes_back`：Track C 的在线 `rescue reset-routes`（F07-A7，#409 的形式 A）到达守护进程的那一段：operator 的变更把出厂的 `models/routes.toml` 字节放回并应用，`model.route` 通过，视图里的文件与出厂层逐字节相同，存着的 key 未动。
  `base_generation` 与 CLI 一样取 `GET /v2/generations?limit=1` 列出的 `current`（发布项 41 之后已有路由；测试同时核对它就是内核的代际），发布项 46 的 `an_online_reset_routes_to_the_routeless_factory_skips_model_route`（出厂不带默认路由时的同一重置）也一样。
不属于守护进程的部分：特权助手与它拉起的进程。服务经只记录的启动器拉起（内核照常监督），LISA 的就绪由它端口（127.0.0.1:5757）上的替身应答（端口被占时重启 LISA 的几项跳过），工具自检的运行由执行器服务后面的脚本化沙箱后端扮演（同 `tests/executor.rs`）。
都不需要 root，在跑守护进程测试的每台主机上都跑（以 root 运行时夹具跳过，内核账户不会是 root）；工具一项用 `/var/tmp`（默认配置文件授予 `/tmp`，会与卷重叠）。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T08-1 | 出厂脚手架内容（默认 `harness.toml`、默认策略、默认服务商与路由的占位） | T02、T05 的清单定义 | M1 | 2 人日 |
| T08-2 | 清单类型与解析：`harness.toml`、`tool.toml`、`packages.toml` | T01 | M1 | 3 人日 |
| T08-3 | 代际存储：对象库、清单、元数据、`current` 指针、首次启动建第 1 代 | — | M1 | 4 人日 |
| T08-4 | 物化与符号链接切换；`GET /v2/harness` | T08-3 | M1 | 3 人日 |
| T08-5 | 变更提交、路径约束、归类表 | T08-2、T01-10 | M2 | 4 人日 |
| T08-6 | 校验 V5–V12，含嵌入密钥扫描与 Ring 1 方向 | T08-5、T02、T05 | M2 | 4 人日 |
| T08-7 | 与策略、确认代理对接；变更状态机（第一部分已做；第二部分 a 已做：`/v2/changes` 挂上、T02 经提出者判定、应用槽与 T08-9 的结果码；生产 `Applier` 已做，#378。#244 的门（V5–V12 加上回退的 T02 判定）仍是 `AskFirst`） | T02、T04-10 | M2 | 3 人日 |
| T08-8 | 应用：比较并交换、日志、LISA 域对齐、崩溃恢复 | T08-3、T11 的路径清单 | M2 | 5 人日 |
| T08-9 | 重载通知与验证项 | T04-11、T05、T06 | M2 | 4 人日 |
| T08-10 | 软件包差异的执行与回滚时的尽力卸载 | T06 | M2 | 3 人日 |
| T08-11 | 回滚、固定、标记良好、观察期、启动时回退 | T08-8 | M2 | 3 人日 |
| T08-12 | 预览与差异 | T08-5 | M2 | 2 人日 |
| T08-13 | 漂移扫描、收编与还原 | T08-8 | M2 | 3 人日 |
| T08-14 | 出厂层升级处理 | T08-4 | M2 | 3 人日 |
| T08-15 | 清理与对象回收 | T08-3 | M2 | 1.5 人日 |
| T08-16 | 界面清单接入归类与重载 | T13 | M3（推迟到 v0.3，README §4 方案 A） | 1.5 人日 |
| T08-17 | 发布项 30：出厂层升级的冲突项不再静默，进入 `generation.activated` 的 `data` 与激活结果（**已做**，§4.1、T08-14 的“冲突项”） | T08-14、T04 | v0.2.0 | 0.5 人日 |
| T08-18 | 发布项 10：经真守护进程 `POST /v2/changes/{id}/apply` 的端到端应用测试，`harness.toml`、模型路由、带自检的工具（含自检失败回滚）、在线 `reset-routes` 各一项（**已做**，§6 的“现状”） | T08-7、T04-11、#383、#387、#409 | v0.2.0 | 1 人日 |

## 8. 完成定义

- 验收门 G-B2 的六类修改都能通过对话完成并回滚（界面面板一项在 M3）；
- G-C1、G-C2、G-S3、G-S4 的测试通过；
- 故障注入测试证明任意时刻被杀都能恢复到一致状态；
- 每个端点有 golden 测试；
- `GET /v2/harness` 的输出覆盖目标架构 §4.2 映射表的每一行。

## 9. 未决问题

1. 自由类别是否应当只有技能正文。把 `heartbeat.json` 也设为自由会让 LISA 调整心跳更顺手，但它影响自驱行为，目前归为受保护。
2. 出厂层 ⊕ 覆盖的模型在“用户删除了某个出厂技能，新镜像又更新了它”时，是保持删除还是提示。倾向保持删除并在冲突列表里列出。
3. ~~软件包变更是否要在应用前就试装（提前暴露失败），代价是装了又可能因后续步骤失败而要卸载。~~ **已定（T08-10）**：不试装。任何安装都要等人批准，§4.8 第 4 步已经是批准之后最早的时刻，又在物化与激活之前；安装失败时只需撤销本次新装的包。为了让失败尽量发生在任何卸载之前，同一变更里先装后卸（§4.8 实现说明）。
4. 观察期内若用户又提交了新变更，前一代际是否自动视为良好。倾向：不自动，良好标记只看时间与故障。
5. 是否提供“只对本会话生效”的试用式变更（不产生代际）。v0.2 不做。
