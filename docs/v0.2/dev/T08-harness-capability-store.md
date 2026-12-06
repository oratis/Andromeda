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

- 镜像升级带来新的出厂层时，启动时自动生成一个来源为 `factory_update` 的新代际并走验证；覆盖与新出厂层同路径时覆盖优先，并在该代际的元数据里列出冲突项。
- 回滚到旧代际时使用的是**当前镜像**的出厂层，旧镜像的出厂内容拿不回来。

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

[session]
default_mode = "ask_mutating"      # read_only | ask_mutating | auto
interactive_ttl_hours = 12
autonomous_ttl_hours = 1

[loop]                             # 注入 LISA 的启动参数，映射见 T11
max_iterations = 32
compact = true

[generations]
keep = 50                          # 保留的代际数
keep_days = 90
auto_mark_good_after_minutes = 30  # 生效后无故障多久自动标记良好

[drift]
scan_interval_seconds = 30

[verify]
total_timeout_seconds = 120
lisa_health_timeout_seconds = 30
```

预算相关的段落见 [F05](./F05-budgets-usage.md)。哪些字段的哪种改法算放宽，由 T02 的比较器规定。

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

工具被调用时，信任内核按 `requires` 生成授权、按 `limits` 生成约束。工具自己在运行时拿不到清单之外的东西。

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
- **留给 T08-6**：档位名是否属于 harness 可用的档位；argv 的大小上限（core 的 `MAX_ARGV_BYTES`）；`diff` 目前是 O(n·m) 的比较，清单数量与大小的上限随 T08-6 一起定。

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

- **对象库**：对象文件 0400，读出时按摘要复核，不符即视为损坏（§4.12）；同名对象完好时不重写，损坏时重写。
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
  - **`since_generation`**：沿 `parent` 链回溯，找到该项（文件，或目录及其下全部条目）内容未变的最早代际。祖先代际已被清理（T08-15）时，历史从仍在的最老一代算起。
  - **`source`**：只来自出厂层的项为 `factory`；其余取 `since_generation` 那一代的来源。
- **接线（Track A，T04）**：
  - 启动第 8 步打开存储后调用 `ensure_active(&store, &Layout::of(&paths), now)`，错误映射到启动失败码。
  - `GET /v2/harness` 已在 andromedad 的端点表里，处理函数返回 `harness_view(&store, &layout)`（不依赖 axum）。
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

**摘要**：对 `{base_generation, operations:[{op,domain,path,mode,sha256}], classification}` 的规范化 JSON 取 sha256。
待确认事项绑定的就是它；人批准的是这个摘要对应的内容，之后内容变一个字节摘要就不同。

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
```

- 策略判定为放行的变更停在 `approved`，**仍需显式调用 apply**。提案和生效分两步，是为了让 LISA 先把预览讲给用户听。
- `superseded`：别的变更先生效了。提出者需要基于新代际重新提交。
- 终态：`applied`、`rolled_back`、`rejected`、`withdrawn`、`superseded`。终态的暂存内容保留 7 天后清理。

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
| V11 | 软件包差异 | 填 `packages`；`PackagePlan::validate` 不通过时以 `manifest_invalid` 失败（带版本的 apt、`[[pkg]]`、超过 256 个 apt 名称），与 #248 的检查对齐，免得人批准之后才在第 4 步被拒。要卸的 apt 包不是 Andromeda 装的不再是失败：只去掉清单里的这一行，包留在系统上（#225 re-review） |
| V12 | Ring 1 的方向：调用 T02 的比较器，对每个受影响的规则给出收紧、放宽或中性 | 不失败，填 `direction` |

归类结果组成 `Action::HarnessChange`，连同会话的信封（含污点状态）交给 T02 判定。
operator 直接提交的变更按“无污点、人已在场”处理，但 Ring 0 照样拒绝。

### 4.8 应用、激活与验证

`POST /v2/changes/{id}/apply`，请求体 `{"expected_digest":"…"}`。全程持有 `generations/.lock`。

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
| 9 | 验证（下表），总时限取 `verify.total_timeout_seconds` | 回滚到第 N 代，审计 `generation.rolled_back`，变更转 `rolled_back` 并附失败项 |
| 10 | 变更转 `applied`；启动“观察期”，到时自动标记良好 | — |

**重载通知**：

| 受影响的类别 | 通知谁 | 动作 |
|---|---|---|
| `PolicyRule`、`HarnessParam` | T02、T04 | 重新载入规则；新会话用新模板，既有信封在下次授权时按新规则判定；`[loop]` 变了则重启 `lisa` |
| `HarnessParam` | T05 | 重新载入预算（F05 §3.6），不重启 `lisa` |
| `ModelProvider`、`ModelRoute` | T05 | 重新载入；路由变化若影响 LISA 的启动参数则重启 `lisa` |
| `Service` | T04 监督器 | 按差异启停 |
| `Schedule` | T04 调度器 | 重新载入 |
| `Tool` | T09、T04 监督器 | MCP 服务器发出工具列表变更通知；并重启 `lisa`（客户端不处理 `list_changed`，T11 F7、§12 #10，直到 L10） |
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
| `model.route` | 路由或服务商变了，且对应密钥已录入 | 对默认路由的连通性探测成功 |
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
- **失败原因**：apt 的 `failed` → `failed`；`refused` → `preflight_refused`（只能留到下次启动）；`integrity` → `integrity`；`integrity_unknown` → `integrity_unknown`；`killed` → `killed`。执行器以 `package_manager_unavailable` 或 `posture_violation` 拒绝 → 通道撤回时为 `channel_unavailable`，否则推迟（见上）；`package_channel_withdrawn`（执行者判定的撤回）→ `channel_unavailable`；其他拒绝 → `rejected`，带原码；流在结束行之前断开 → `lost`。执行的 `output_limit`（只有终端会话会有，包步骤不开终端）→ `failed`；`timeout`、`cpu_limit` → `timeout`；`oom` → `out_of_memory`；`killed`、`stopped`、`posture_changed`、`client_disconnected` → `killed`。成功但带错误（例如 `exec.finished` 没写进去）也算 `failed`。
- **撤销**：`undo(报告)` 用报告里的计划，只卸同时满足以下条件的包：
  - 在计划的安装列表里；
  - 安装前查询为“不存在”（查询失败或读不懂按“存在”处理）；
  - 不在 `PackageDiff.replaced` 里（旧清单已声明、只改了版本）；
  - 它的安装步骤成功了。

  按安装的逆序，每个包一次运行；apt 也是一个名称一次，其 `AptDiff` 只含这一个卸载，沿用同一变更与代际。失败不停，逐个记下原因与输出末尾。`cargo uninstall` 一个已不在的 crate 会以 101 退出（apt、npm、pip 都退出 0），撤销把这种情况算作已卸，再跑一次撤销不会报失败：cargo 1.100 对没有记录的 crate 说 “did not match any packages”（Docker 里实测，#225 re-review），对二进制已不在的说 “is not installed”，两种都认。报告里的计划来自内核自己的日志（0600），撤销信任它；调用方可以核对 `报告.plan` 的 `Approval` 与日志的变更、代际一致。撤销按报告里的查询结果（`found`）与实际执行过的安装步骤判断，`new` 本身不会让一个包变得可卸。报告另列三类：原样保留的（此前已存在或已声明，可能已升级）；本次卸掉、撤销不重装的；失败那一步或崩溃时正在执行那一步涉及的包（可能装了一半，交给操作员，例如 `integrity` 之后的 `remove`）。依赖不在其内：apt 与 pip 带进来的依赖都不卸。反过来，apt 的 `remove` 会连带卸掉依赖被卸包的包：这是通道固定模板的行为，本模块管不了。
- **各管理器的 argv**：从不经 shell。包名是 `--` 之后唯一的参数：npm（nopt）、pip（optparse）、cargo（clap）、dpkg-query 都把 `--` 当作选项结束（cargo 与 dpkg-query 在 Docker 里实测过）。版本能单独传就单独传，只有 npm 的 `名@版本` 与 pip 的 `名==版本` 不得不拼，两部分都已按上面的规则查过。
  - npm：`npm install [--global] --prefix <前缀> --no-audit --no-fund --no-update-notifier -- <名>[@<版本>]`。全局前缀是 `${agent_home}/.npm-global`（与镜像的 npmrc、执行器的 `PATH` 一致），本地为家目录本身（`~/node_modules`）。前缀显式传入，安装、查询、卸载都作用在同一棵树上，不受 `~/.npmrc` 影响。卸载用 `npm uninstall …`；查询用 `npm ls … --depth=0 --json`，只看 JSON（树有问题时 npm 也退出 1）。
  - pip：`python3 -m pip install --user --break-system-packages --no-input --disable-pip-version-check -- <名>[==<版本>]`。Debian 的 PEP 668 标记连 `--user` 的安装与卸载也拒绝，`--break-system-packages` 只解除这一点；以工具账户运行，它只写得了家目录里的用户站点。卸载用 `pip uninstall --yes`，查询用 `pip show`。**cli 镜像目前没有 `python3-pip`**（只有 `python3-venv`）：T12 补上之前，pip 条目都会失败。
  - cargo：`cargo install --locked --root ${agent_home}/.cargo [--version <版本>] -- <名>`；卸载用 `cargo uninstall --root … -- <名>`；查询用 `cargo install --list --root …`。镜像里没有 cargo，需要先声明 `[[apt]] cargo`，或者由 agent 自己在 `~/.cargo/bin` 装 rustup。
  - apt：不构造命令行，名称交给 root 通道（它把名称放在 `--` 之后）。查询为 `/usr/bin/dpkg-query --show --showformat=${db:Status-Abbrev}\n -- <名>`：`ii` 为已装，`rc`、`un` 与 “no packages found” 为未装，其余为未知。
  - npm、pip、cargo 按工具账户的 `PATH` 查找程序：它们本来就以该账户、在它的沙箱里、带它的环境运行，该账户能改的东西只影响它自己的家目录。dpkg-query 例外，用绝对路径：它的结果决定撤销时是否请 root 通道卸载，不能运行该账户可写目录里的程序（`PATH` 以 `~/.local/bin` 等开头）。
- **`packages.present`**：`check_present(报告)` 对报告里计划的每个待装的包跑同一个查询，都必须“存在”，推迟到下次启动的 apt 安装除外（#225 re-review：通道关闭时加的 `[[apt]]` 否则会让验证失败、变更被回滚，“下次启动时生效”永远等不到）；查询失败或读不懂算不通过。只看在不在，不比对版本。查询都经执行器、离线（`purpose = query`）。
- **真实执行器**：`ExecRunner::new(&ExecService, RunnerConfig { home, install_limits, quick_limits, apt_wall_seconds, egress })`，实现在本 crate 里（`andromeda-harness` 依赖 `andromeda-executor` 不成环）。apt 走 `ExecService::apt`；命令行走 `ExecService::start(ExecOrigin::Kernel, …)`，档位 `package-install`，工作目录为家目录，环境 `minimal`；安装用 `allowlist` 网络，卸载与查询不出网。
- **接线（T08-8，#243）**：#243 的 `PackageStep` 在第 4 步调用 `apply_recorded`，把每次记录写进日志，在第 9 步验证失败时调用 `undo`，并保存 `owned_after` 的结果；`packages.present` 由 T08-9 接入验证表。#243 的 `PackageStep::run` 为此加一个记录回调。适配层（守护进程）只需在两边之间搬运序列化的 `ApplyReport`：#243 的 `undo(change, generation, run)` 把 `run` 读回 `ApplyReport`、核对计划的 `Approval`，再调用 `undo(报告, 执行者)`。
- **启动时回退（§4.10）**：自动回退不经人批准，所以它不跑任何包步骤，也不卸包（T02：卸载一律要确认）。T12 §4.12 的 `andromeda-init --apply-apt` 可能已在回退之前为坏代际装上了新的 `[[apt]]` 包：回退后这些包留在系统上（多出来的包不影响 `packages.present`），它们记在坏代际的“已归 Andromeda 的 apt 包”里，回退保留这份集合，之后经批准的变更可以卸掉它们。
- **审计**：撤销复用正向变更的 `AptDiff`，审计里看起来像一次已批准的卸载；执行器的 `AptDiff` 还没有“撤销”标记，这一点记为后续（T06）。

**现状（T08-9）**：第 8、9 步的计划与检查的选择在 [`reload.rs`](../../../crates/andromeda-harness/src/reload.rs)（纯函数），执行在 `andromedad` 的 [`reload.rs`](../../../crates/andromeda-daemon/src/reload.rs)（经端口，T04-11）。
- **输入** `Activation`：T08-8 的 `Affected`（受影响的类别、新增/删除/改变的服务清单、是否重启 `lisa` 与渠道），加上目录有变化的工具（`changed_tools`，比较两代在同一出厂层上的覆盖层，只改模式也算；出厂层不同则返回 `None`，由调用方视为全部工具都变了）
  与本次装上的软件包（连同包管理器；推迟到下次启动的 apt 包不算，#248 V11 已接受这种变更）。
- **重载**（`ReloadPlan::of`）按上表，表已按 T11 §12 #10 改过（#282 评审）：`Tool` 除通知外还重启 `lisa`（LISA 不处理 `tools/list_changed`，T11 F7，直到 L10）；`Hook`、`LisaConfig` 重启 `lisa`；
  `Channel` 只重启通道服务；`HarnessParam` 同时通知 T05（预算只经 `reload` 装载，F05 §3.6）。每个类别一个分支（穷尽的 `match`），新加的类别不写明重载什么就编译不过。T08-8 的两个标志另外叠加。
  顺序：策略、网关、服务（先停、再重启、后启动）、调度器、工具列表、界面面板、渠道，最后 `lisa`（它读的东西都已重载）。策略重载报告 `[loop]` 变了、或网关报告 LISA 的启动参数变了，也重启 `lisa`。
- **验证**（`checks`）只跑与本次变更有关的，顺序同上表：改变的工具中声明了自检的才跑 `tool.selftest`；新增或改变的服务才跑 `service.ready`（删除的不跑；部署的 profile 不运行的、或以 0 退出表示不适用的，端口算通过）；
  路由或服务商变了、且默认路由的密钥已录入才跑 `model.route`（只改预算不探测）；第 8 步要重启 `lisa` 就跑 `lisa.health`，重启失败也跑。
- **时限**：第 8、9 步共用一个期限，`verify.total_timeout_seconds` 从开始算；`lisa.health` 另受 `lisa_health_timeout_seconds` 限制。期限已到时，后面的重载与检查**不再启动**，记为“未运行”的失败
  （启动了再丢弃的重启可能停下了部件却没有再起来）；在途被截断的端口须让部件保持在旧或新代际之一。整个过程持有 `generations/.lock`（`reload_and_verify` 要求传入 `StoreLock`）。
- **记录**：`meta.json` 的 `verify` 记每项检查（名称、是否通过、毫秒；golden `tests/golden/verify_result.json`），失败的重载也记一项 `reload.<部件>`（“记入验证结果”），所以重载失败同样回滚；成功的重载不记。失败的原因随变更的 `rolled_back` 记录（`Verification.failures`）。
- **待接线**：各端口的实现随各部件（T02 规则重载、T05 网关、T04 监督器与调度器、T09、T13），在 `/v2/changes/{id}/apply`（T08-7 第二部分与 T08-8）里调用；`Activation` 由 T08-8 的 `Affected` 填
  （#243 合并后可直接包一层 `Affected`，工具变化改用它按路径的 `effective_content`，出厂层更新后也有确切结果）。
  测试：`tests/reload.rs`（harness：重载表逐类、只跑有关的检查、只改预算不探测路由、结果汇总与 golden、工具比较含只改模式）与 `andromeda-daemon` 的 `tests/reload.rs`
  （顺序、失败的重载、启动参数或 `[loop]` 变化重启 `lisa`、重启失败仍查健康、自检、共用期限、期限后的重载不启动）。

**崩溃恢复**：守护进程启动时若发现未完成的 `apply.journal`，按日志把 LISA 域还原到 `current` 指向的代际；
随后对两个域各做一次“对齐到清单”的检查。不变量是：**磁盘上受跟踪的内容始终等于 `current` 那一代的清单**。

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

**待复核标记**：代际元数据里的 `tainted` 为真时，该代际进入 console 的复核列表，并在 `gen list` 里带标记。
两种情况会置真：经管线生效、但提出它的会话带污点的无可执行内容变更；以及收编发生时存在任何带污点的 harness 会话
（内核无法把一次文件写入归到具体会话，所以从严）。标记不阻止生效，只保证人能看到并一键撤销。
`POST /v2/generations/{n}/mark-good` 同时清除该标记。

### 4.10 回滚、固定与清理

- `POST /v2/generations/rollback`（operator、host），请求体 `{"to": 15}`：生成第 N+1 代，其清单等于第 15 代的清单，
  来源记为 `rollback`。**代际号永不回退**，历史完整保留。之后走 §4.8 的第 4 步起的全部流程，包括验证。
- 启动时回退：当前代际未标记良好，且上次运行留下了关键服务崩溃循环的标记 → 激活 `good` 指向的代际（生成新代际，来源 `rollback`）。
- `pin` / `unpin`：被固定的代际不参与清理。
- `mark-good`：手动标记；或观察期结束且期间没有关键服务进入 `Failed` 时自动标记。
- 清理：超过 `keep` 个或早于 `keep_days` 的代际被删除，但当前、`good`、被固定的除外；随后对 `objects/` 做一次引用扫描回收。
  审计 `generation.pruned`。

### 4.11 其余端点

`POST /v2/changes/{id}/preview`：

```json
{
  "change": "<ChangeId>",
  "digest": "…",
  "classification": { … },
  "files": [
    {"domain":"andromeda","path":"tools/repo_digest/tool.toml","op":"put","is_text":true,
     "diff":"--- /dev/null\n+++ b/tools/repo_digest/tool.toml\n@@ …"},
    {"domain":"andromeda","path":"tools/repo_digest/repo-digest","op":"put","is_text":false,
     "size":20480,"sha256":"…"}
  ],
  "effects": {"restarts":["lisa"],"new_egress":[],"new_secret_refs":[],"packages":{"install":[],"remove":[]}},
  "requires_confirmation": true,
  "why": [{"code":"executable_content","message":"变更包含可执行内容"}]
}
```

文本文件给统一差异格式，单文件差异超过 64 KiB 时截断并标注；二进制只给大小与摘要。

`GET /v2/changes?state=<状态>&limit=<n>`：返回变更摘要列表（不含文件内容）。
`GET /v2/changes/{id}`：返回 §4.5 的 `change` 对象，终态时附 `result`（生成的代际号或失败项）。
`POST /v2/changes/{id}/withdraw`：仅提出者或 operator；终态返回 409。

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

### 4.12 失败路径

| 情况 | 行为 |
|---|---|
| 应用中途进程被杀 | 重启后按日志还原；`current` 要么是旧值要么是新值，不会是中间态 |
| 验证超时 | 视为失败，回滚 |
| 回滚本身的验证失败 | 保持在回滚后的代际，标记为未验证，关键服务若不可用则进入安全模式（F07） |
| 出厂层升级后覆盖项无法解析 | 该代际不激活，停留在上一代际的覆盖 + 新出厂层的组合上重试；仍失败则只用新出厂层启动并提示操作员 |
| `objects/` 里的内容与摘要不符 | 该代际视为损坏，不可激活；审计并提示 |
| 待定变更过多 | 超过 64 个时新提案返回 429 |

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
| 用大量提案耗尽磁盘 | 待定数量与大小上限；终态暂存内容定期清理 |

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

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T08-1 | 出厂脚手架内容（默认 `harness.toml`、默认策略、默认服务商与路由的占位） | T02、T05 的清单定义 | M1 | 2 人日 |
| T08-2 | 清单类型与解析：`harness.toml`、`tool.toml`、`packages.toml` | T01 | M1 | 3 人日 |
| T08-3 | 代际存储：对象库、清单、元数据、`current` 指针、首次启动建第 1 代 | — | M1 | 4 人日 |
| T08-4 | 物化与符号链接切换；`GET /v2/harness` | T08-3 | M1 | 3 人日 |
| T08-5 | 变更提交、路径约束、归类表 | T08-2、T01-10 | M2 | 4 人日 |
| T08-6 | 校验 V5–V12，含嵌入密钥扫描与 Ring 1 方向 | T08-5、T02、T05 | M2 | 4 人日 |
| T08-7 | 与策略、确认代理对接；变更状态机 | T02、T04-10 | M2 | 3 人日 |
| T08-8 | 应用：比较并交换、日志、LISA 域对齐、崩溃恢复 | T08-3、T11 的路径清单 | M2 | 5 人日 |
| T08-9 | 重载通知与验证项 | T04-11、T05、T06 | M2 | 4 人日 |
| T08-10 | 软件包差异的执行与回滚时的尽力卸载 | T06 | M2 | 3 人日 |
| T08-11 | 回滚、固定、标记良好、观察期、启动时回退 | T08-8 | M2 | 3 人日 |
| T08-12 | 预览与差异 | T08-5 | M2 | 2 人日 |
| T08-13 | 漂移扫描、收编与还原 | T08-8 | M2 | 3 人日 |
| T08-14 | 出厂层升级处理 | T08-4 | M2 | 3 人日 |
| T08-15 | 清理与对象回收 | T08-3 | M2 | 1.5 人日 |
| T08-16 | 界面清单接入归类与重载 | T13 | M3（推迟到 v0.3，README §4 方案 A） | 1.5 人日 |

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
