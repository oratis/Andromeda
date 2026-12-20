# T02 · 策略引擎 v2（`andromeda-policy`）

> 所属：技术模块。里程碑：M1 实现（规则、信封模板、逐调用判定、确认摘要），M2 三环与污点规则、两层策略一致性测试。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[目标架构 §3、§6.3、§8](../02-target-architecture.md)。

## 1. 目的与范围

`andromeda-policy` 回答一个问题：**在这份规则、这只信封、这个上下文下，这次调用是放行、拒绝还是需要人确认。**
它是纯函数库：不读文件、不取时钟、不取随机数、不持有密钥。范围：

- 规则文件的 schema、编译与两层合并（Ring 0 内置 + 当前代际的 Ring 1）；
- 信封模板：新会话默认拿到哪些授权与预算；
- `CallRequest` 对 `Envelope` 的判定算法与稳定原因码；
- `HarnessChange`、`PackageChange`、`ModelCall`、出网的专用规则；
- L3 确认摘要的定义；
- LISA Warden 类别与 Andromeda 动作、风险的映射表及共用测试文件；
- v0.1 `PolicyEngine` 的保留方式。

**不在范围内**：读规则文件与签发信封（T04）、持久化与用量累计（T03）、变更的环归类（T08）、
待确认事项的存储与界面（T04、F04）、实际强制（T06 执行器、T05 网关）。

## 2. 依赖关系

- 依赖：`andromeda-core`（T01 的全部 v2 类型）。新增外部依赖 `toml`（解析规则）、`sha2`（workspace 已有）、`serde_json`；
  dev 依赖 `proptest`、`criterion`。都需通过 `cargo deny`。
- 被依赖：T03（`authorize` 调 `evaluate`）、T04（启动与代际切换时编译规则、按模板签发信封、算确认摘要）、
  T05（网关调 `evaluate_model_call`）、T06（按 `ExecConstraints` 执行）、T08（变更校验调 `rules_direction` 与 `evaluate`）、T11（共用映射表）。

## 3. 现状

v1 引擎保留在 [`v1.rs`](../../../crates/andromeda-policy/src/v1.rs)，路径和主机比较分别位于 [`paths.rs`](../../../crates/andromeda-policy/src/paths.rs) 与 [`hosts.rs`](../../../crates/andromeda-policy/src/hosts.rs)。原有 26 个测试覆盖以下行为：

| 项 | 现状 | v0.2 处理 |
|---|---|---|
| `PolicySet`（48–72 行） | 三个字段：`denied_network_hosts`、`denied_path_roots`（默认 `/boot /etc /usr /System C:\Windows`）、L3 确认开关 | 留作 v1；v2 用规则文件 |
| `EvaluationContext`（74–84 行） | 隔离等级、capability 列表、确认与否、主体都由调用方自报 | 留作 v1；v2 的上下文全部来自内核 |
| `PolicyEngine::evaluate`（148–227 行） | 风险下限 → 隔离 → deny → capability 按 ID 匹配 → L3 询问；失败原因是自由文本并全部累积 | 留作 v1；v2 改为按信封匹配、稳定原因码 |
| deny 路径（264–280、415–430 行） | 词法归一化后按路径分量前缀比较；macOS、Windows 大小写不敏感 | 抽成共用函数，v1、v2 同用 |
| 主机匹配（379–403 行） | `host:port` 字符串拆分；端口后缀不可解析时整串当主机名，可绕过 deny（[威胁模型 §6.4](../../andromeda-threat-model.md)） | v2 用带类型的 `host` 与 `port`，该绕过不可表示；v1 已修（T02-13：不可归一化的目标一律拒绝） |
| 没有的东西 | 预算、姿态、污点、权限模式、软件包、模型调用、自修改、规则文件 | 本文新增 |

## 4. 设计

### 4.1 源码布局

```text
crates/andromeda-policy/src/
├── lib.rs            # crate 根继续 re-export v1 的全部公开项
├── v1.rs             # 现有 PolicySet / PolicyEngine / EvaluationContext 原样移入
├── paths.rs          # 策略路径归一化、别名、前缀匹配（v1、v2 共用）
├── hosts.rs          # 主机归一化与匹配
├── rules/{schema,compile,merge,direction}.rs   # TOML DTO、编译校验、两层合并、收紧与放宽判定
├── template.rs       # 信封模板 → EnvelopeSpec
├── evaluate.rs       # 判定算法
├── harness_change.rs # 三环规则
├── confirm.rs        # ApprovalSubject 与确认摘要
├── reason.rs         # 原因码注册表
└── mapping.rs        # Warden 映射表与 tests/policy-mapping.toml 的加载器
```

### 4.2 规则来源与合并

| 层 | 位置 | 谁能改 | 加载顺序 |
|---|---|---|---|
| Ring 0 内置 | `/usr/lib/andromeda/policy/builtin.toml` | 只随版本发布 | 最先 |
| Ring 1 代际 | 当前代际物化视图 `$ANDROMEDA_HOME/harness/policy/*.toml` | 变更管线（T08） | 按文件名字典序 |

读文件的是 T04（启动与每次 `generation.activated` 时）和 T08（校验变更时），本 crate 只接收文本。
出厂文件名：`10-egress.toml`、`20-packages.toml`、`30-exec.toml`、`40-templates.toml`、`50-confirm.toml`，放在 `/usr/lib/andromeda/defaults/harness/policy/`。

每个文件顶部 `schema = 1`，所有表 `deny_unknown_fields`。各表在哪一层可用、怎么合并：

| 表 | Ring 0 | Ring 1 | 合并语义 |
|---|---|---|---|
| `[ceiling]` | ✔ | ✘ | 硬上限。Ring 1 的任何数值与模板在编译时逐项对它取更严者 |
| `[[human_only]]` | ✔ | ✘ | 永远交还给人的操作 |
| `[[deny_path]]`、`[[deny_host]]` | ✔ | ✔ | 并集。Ring 1 只能追加 |
| `[[exec_rule]]` | ✔（仅 `deny`） | ✔（`deny` 或 `ask`） | 并集，同一程序命中多条取最严 |
| `[[confirm]]` | ✔ | ✔ | 并集，取最严 |
| `[[egress]]`、`[[package]]`、`[exec]`、`[grant_set.*]`、`[[template]]` | ✘ | ✔ | Ring 1 独有 |

各表的键（* 为必填）：

| 表 | 键 |
|---|---|
| `[[deny_path]]` | `id`*、`roots`*（绝对路径数组，可含变量）、`access`*（`any` / `write`）、`principals`（`harness`、`tool`、`operator` 的子集，省略 = 全部）、`reason` |
| `[[deny_host]]` | `id`*、`hosts`*、`ports`（省略 = 全部端口）、`reason` |
| `[[exec_rule]]` | `id`*、`effect`*（`deny` / `ask`）、`programs`*（程序名或绝对路径）、`args_prefix`、`reason` |
| `[[human_only]]` | `operations`* |
| `[[confirm]]` | `id`*、`actions`*（动作的 `kind` 名）、`policy`*（`once_per_session` / `always`）；可选限定 `path_roots`、`hosts`、`package_ops`、`origins` |
| `[[egress]]` | `id`*、`hosts`*、`ports`、`confirmation`（默认 `never`） |
| `[[package]]` | `id`*、`manager`*、`names`*、`operations`*、`confirmation`（默认 `always`） |
| `[exec]` | `default_profile`*、`default`*、`max`*（后两者各含 `wall_seconds`、`memory_bytes`、`max_processes`、`output_bytes`） |
| `[grant_set.<名称>]` | `resources`*（T01 `Resource` 的 TOML 形态；`kinds = ["*"]` 在编译时展开为全部 `HarnessKind`）、`confirmation`（默认 `never`）、`budget` |
| `[[template]]` | `origin`*、`posture`*、`mode`*、`on_uncovered`*（`ask` / `deny`）、`ttl_seconds`*、`grants`*、`budget`*、`egress_confirmation`（覆盖 `@egress` 的确认策略） |
| `[ceiling]` | 见 §4.3 的示例，全部必填 |

编译时拒绝（`RuleError`）：Ring 1 文件出现 Ring 0 独有的表（T08 据此返回 `ring0_immutable`）；`id` 与内置规则重名；
同一 `(origin, posture)` 有两个模板；路径变量未定义或展开后不是可归一化的绝对路径；`Suffix` 主机不足两个标签（如 `.com`）；
模板引用了不存在的 `grant_set`；模板授予的 `Resource` 落在 `access = "any"` 的拒绝根内。**任何一条不通过，整套规则不生效**，
调用方保留上一套（T08 让变更校验失败；T04 启动时若出厂规则都编译不过则拒绝启动）。

路径变量由 T04 从部署配置填入：`${andromeda_home}`、`${workspace}`、`${lisa_home}`，另有模板专用的 `${channel}`。
工作区同时出现在 `/workspace` 与 `$ANDROMEDA_HOME/workspace`（[00 §3.3](./00-conventions.md)），因此 `PathVars` 带一张别名表，
策略路径 = 词法归一化（`normalized_absolute`）后把别名前缀改写成规范前缀（默认规范前缀 `/workspace`）。

同一拒绝根的访问方式与主体限定同时保护所有等价路径。编译器接受工作区别名和保留保护范围的子树映射；若普通或嵌套别名将受保护子树映射到界外，编译整套策略失败。

### 4.3 内置规则文件（完整示例）

下面用“内联表数组”写法（与 `[[deny_path]]` 写法等价），顶层数组必须出现在第一个表头之前。

```toml
# /usr/lib/andromeda/policy/builtin.toml —— Ring 0
schema = 1

# access："any" 读写都拒，"write" 只拒写。principals 省略 = 所有主体
deny_path = [
  { id = "kernel_state",        roots = ["${andromeda_home}/kernel"],      access = "any" },
  { id = "generations",         roots = ["${andromeda_home}/generations"], access = "any" },
  { id = "harness_view",        roots = ["${andromeda_home}/harness"],     access = "write" },   # 只能由能力仓写
  { id = "volume_version",      roots = ["${andromeda_home}/VERSION"],     access = "write" },
  { id = "kernel_logs",         roots = ["${andromeda_home}/logs"],        access = "any" },
  { id = "lisa_home_for_tools", roots = ["${lisa_home}"],                  access = "any", principals = ["tool"] },
  { id = "deploy_config",       roots = ["/etc/andromeda"],                access = "any" },
  { id = "kernel_install",      roots = ["/usr/lib/andromeda"],            access = "write" },
  { id = "runtime_dir",         roots = ["/run/andromeda"],                access = "any" },
  # v0.1 列表（/boot /etc /usr /System C:\Windows）与既有评审指出的圈外路径
  { id = "v01_any",             roots = ["/boot", "/System", "C:\\Windows"], access = "any" },
  { id = "system_write",        roots = ["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev"], access = "write" },
]
# 匹配精确主机及其全部子域；ports 省略 = 全部端口
deny_host = [
  { id = "cloud_metadata",         hosts = ["169.254.169.254", "metadata.google.internal", "fd00:ec2::254"] },
  { id = "local_control_surfaces", hosts = ["127.0.0.1", "localhost", "::1"], ports = [5757, 7780, 7777, 5900] },  # LISA Web、网关、v0.1 TCP 兼容口、RFB
]
exec_rule = [
  { id = "privilege_tools", effect = "deny", programs = ["sudo", "su", "doas", "pkexec", "mount", "umount", "insmod", "modprobe",
      "rmmod", "reboot", "shutdown", "halt", "poweroff", "andromedad", "andromeda-init", "andromeda-sandbox"] },
]
human_only = [{ operations = ["purchase", "credential"] }]      # ExternalCall.operation 的保留名
confirm = [
  { id = "external_side_effects", actions = ["external_call", "system_change"], policy = "always" },
  { id = "package_remove",        actions = ["package_change"], package_ops = ["remove"], policy = "always" },
]

[ceiling]
envelope_ttl_seconds = 86400
max_grants           = 256
harness_max_ring     = "ring1"           # ring0 永不可授予
subagent_depth       = 4
exec                 = { wall_seconds = 14400, memory_bytes = 17179869184, max_processes = 4096, output_bytes = 67108864 }
loosest_mode         = { disposable = "auto", personal = "ask_mutating" }
exec_max_network     = { disposable = "full", personal = "allowlist" }
```

### 4.4 代际规则文件（出厂默认，完整示例）

```toml
# harness/policy/10-egress.toml —— 出网白名单。以 "." 开头的条目是后缀匹配（只匹配子域）
schema = 1
egress = [
  { id = "os_packages",         hosts = ["deb.debian.org", "security.debian.org"], ports = [80, 443], confirmation = "never" },
  { id = "language_registries", hosts = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "crates.io",
                                          "static.crates.io", "index.crates.io"], ports = [443], confirmation = "never" },
  { id = "source_hosting",      hosts = ["github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com"],
                                ports = [443], confirmation = "never" },
]
```

```toml
# harness/policy/20-packages.toml
schema = 1
package = [
  { id = "base_dev", manager = "apt", operations = ["install", "upgrade"], confirmation = "always",
    names = ["git", "ripgrep", "build-essential", "python3", "python3-venv", "curl", "jq", "unzip"] },
]
```

```toml
# harness/policy/30-exec.toml
schema = 1
exec_rule = [
  { id = "git_push", effect = "ask", programs = ["git"], args_prefix = ["push"], reason = "向远端推送属于对外副作用" },
]
[exec]
default_profile = "workspace"
default = { wall_seconds = 600,  memory_bytes = 2147483648, max_processes = 512,  output_bytes = 1048576 }
max     = { wall_seconds = 3600, memory_bytes = 4294967296, max_processes = 1024, output_bytes = 8388608 }
```

```toml
# harness/policy/40-templates.toml —— 授权集合与模板。完整的集合与模板清单见 §4.5 的表 B、表 A
schema = 1

[grant_set.workspace_rw]
resources = [{ type = "files", root = "${workspace}", access = "read_write" }, { type = "files", root = "/tmp", access = "read_write" }]
[grant_set.exec_workspace]               # programs 的线上形态以 T01 定稿的 ProgramSelector 为准
resources = [{ type = "exec", programs = "any", cwd_roots = ["${workspace}", "/tmp"], network = "allowlist" }]
[grant_set.harness_all]                  # 授权只表示“可以提出”，是否放行由 §4.10 决定
resources = [{ type = "harness", max_ring = "ring1", allow_executable = true, kinds = ["*"] }]

[[template]]
origin = "interactive"
posture = "disposable"
mode = "auto"
on_uncovered = "ask"
ttl_seconds = 43200
grants = ["workspace_rw", "system_read", "exec_workspace", "@egress", "@models", "@packages", "harness_all"]
budget = { uses = 20000, requests = 5000, tokens_in = 100000000, tokens_out = 5000000, wall_seconds = 28800, egress_bytes = 2147483648 }
```

```toml
# harness/policy/50-confirm.toml —— 出厂为空。示例：改 git 钩子在每个会话里先确认一次
schema = 1
confirm = [
  { id = "git_hooks", actions = ["write_file", "move_file"], path_roots = ["${workspace}/.git/hooks"], policy = "once_per_session" },
]
```

`@egress`、`@models`、`@packages` 是三个派生集合：分别展开成每个 `egress` 条目的“主机 × 端口”各一条 `Resource::Network`、
当前模型路由里每个服务商一条 `Resource::Model`（路由由 T05 经 `EnvelopeRequest` 传入）、每个 `package` 条目一条 `Resource::Package`，
确认策略取条目自己的 `confirmation`。

Linux 的 [Ring 0 文件](../../../crates/andromeda-policy/builtin/builtin.toml) 与[出厂代际文件](../../../crates/andromeda-policy/builtin/defaults)按上述规则编译。源码托管项只包含列出的四个精确主机的 443 端口。主机授权无法区分 HTTP 读取与写入。出厂 `git_push` 对声明的推送要求确认；映射为 `ExternalCall` 的发布和发送操作受 Ring 0 的 `external_side_effects` 确认规则约束。`50-confirm.toml` 出厂仅声明 schema，前面的 `git_hooks` 是可选配置。

### 4.5 信封模板的默认表

模板的键是 `SessionOrigin` 的种类 × 姿态种类。`PermissionMode` 不是键：模板给出**最宽可用模式**，
harness 请求的模式只能把它调严（生效模式 = 两者中更严者，再不宽于 `ceiling.loosest_mode`）。严格度：`read_only` > `ask_mutating` > `auto`。

**表 A：模式、兜底行为、有效期与预算**（设计默认值，M1 用真实会话校准）

| 来源 | 姿态 | 最宽模式 | 未覆盖时 | 有效期 | `uses` | `requests` | `tokens_in` / `tokens_out` | `wall_seconds` | `egress_bytes` |
|---|---|---|---|---|---|---|---|---|---|
| `interactive`、`task` | disposable | `auto` | 询问 | 12 h | 20 000 | 5 000 | 100 M / 5 M | 28 800 | 2 GiB |
| `interactive`、`task` | personal | `ask_mutating` | 询问 | 12 h | 20 000 | 5 000 | 100 M / 5 M | 28 800 | 512 MiB |
| `channel` | disposable | `auto` | 拒绝 | 1 h | 2 000 | 500 | 10 M / 1 M | 3 600 | 256 MiB |
| `channel` | personal | `read_only` | 拒绝 | 1 h | 500 | 200 | 4 M / 400 k | 0（不可执行） | 64 MiB |
| `heartbeat` | disposable | `auto` | 拒绝 | 1 h | 1 000 | 200 | 4 M / 400 k | 1 800 | 128 MiB |
| `heartbeat` | personal | `read_only` | 拒绝 | 1 h | 500 | 200 | 4 M / 400 k | 0（不可执行） | 64 MiB |
| `subagent` | 同父会话 | 父会话的模式 | 同父会话 | 不晚于父会话 | 见下文 | | | | |

`cost_usd_micros`、`cpu_seconds` 默认不限（金额上限依赖用户维护的价格表，[02 §7.1](../02-target-architecture.md)）。

**表 B：授权集合及其在各模板里的使用**

| 集合 | 内容（T01 `Resource`） | 确认 |
|---|---|---|
| `workspace_rw` | `Files{${workspace}, read_write}`、`Files{/tmp, read_write}` | `never` |
| `workspace_ro` | `Files{${workspace}, read}` | `never` |
| `system_read` | `Files{/, read}`（拒绝根仍然优先） | `never` |
| `exec_workspace` | `Exec{programs: any, cwd_roots: [${workspace}, /tmp], network: allowlist}` | `never` |
| `exec_gateway_only` | 同上，`network: gateway_only` | `never` |
| `harness_all` | `Harness{max_ring: ring1, kinds: 全部, allow_executable: true}` | 由 §4.10 决定 |
| `harness_memory` | `Harness{max_ring: ring2, kinds: [memory, schedule], allow_executable: false}` | 由 §4.10 决定 |
| `channel_reply` | `ExternalService{service: ${channel}, operation: "reply"}` | `never` |
| `@egress`、`@models`、`@packages` | 派生集合，见 §4.4 | 取条目自己的 |

| 模板 | `grants` |
|---|---|
| `interactive`、`task` × disposable | `workspace_rw`、`system_read`、`exec_workspace`、`@egress`、`@models`、`@packages`、`harness_all` |
| `interactive`、`task` × personal | `workspace_rw`、`exec_gateway_only`、`@egress`（`egress_confirmation = "once_per_session"`）、`@models`、`harness_all` |
| `channel` × disposable | `workspace_rw`、`system_read`、`exec_gateway_only`、`@egress`、`@models`、`channel_reply` |
| `channel` × personal | `workspace_ro`、`@models`、`channel_reply` |
| `heartbeat` × disposable | `workspace_rw`、`system_read`、`exec_gateway_only`、`@egress`、`@models`、`harness_memory` |
| `heartbeat` × personal | `workspace_ro`、`@models`、`harness_memory` |

`channel_reply` 的 `never` 只表示授权本身不附加确认要求。`reply` 仍是 `ExternalCall`，与 Ring 0 的 `external_side_effects = always` 合成后须确认。出厂通道回复沿用该规则。

**代际工具的授权**（T09 §9 第 2 条；T02/T08 所有者决定，2026-12-13）：信封里预置，不在调用时临时签发。
- 会话打开时、以及代际变化后 T03-8 重签时，`envelope_spec` 为当前代际的每个代际工具（T09 §4.6 列出的那些：`expose_to_harness = true` 且 `entry.type = "command"`）加一条 `Resource::Exec` 授权：
  `programs` 只含该工具入口的绝对路径（`$ANDROMEDA_HOME/harness/tools/<名字>/<argv[0]>`，精确匹配，不是前缀），`cwd_roots` 为工作区，
  `network` 在 `requires.network` 为空时为 `none`，否则为 `allowlist`。
- 只在该来源与姿态的模板本来就授予 `Exec`、且其 `network` 不低于工具所需时才加，`cwd_roots` 也须在模板授权之内，并且那条模板授权没有预算（`budget` 为空）：
  有预算的模板授权不算数，否则工具授权会绕过它的次数上限（#386 评审）。模板授权的 `programs` 不必列出工具：工具的程序已经由那次工具变更批准，这正是工具授权补上的覆盖。确认策略取那条模板授权的（几条都覆盖时取最严的），
  再受环的上限约束（与任何授权一样）。模板不授予 `Exec`（如 `channel` × personal）就没有代际工具的授权，调用按未覆盖判定（询问或拒绝）。
- 授权 ID 照常在签名时给出，确认的键（授权 ID、类别、目标）不变；程序路径即说明是哪个工具。子代理照常复制（它只去掉 `Harness` 与 `Package`）。
  重签换掉代际后，已删除工具的授权随之消失，新工具的随之出现。
- **不预置**：`requires.files`、`requires.network` 的主机与 `requires.secrets` 不变成 `Files`、`Network` 或 `Secret` 授权。T01 的授权不按程序限定，
  预置后整个会话都能用（例如工具的出网主机会让 `web_fetch` 不经询问访问它），比批准那次工具变更时判定的（`adds_egress` 只为该工具批准）宽。所以：
  - 工具的 `write_roots`（`requires.files` 中 `read_write` 的根）须由会话自己的 `Files` 授权覆盖。实际上是工作区（`${workspace}` 是唯一允许的变量），之外的根与任何未覆盖的写入一样判定。
  - 出网：T06 按信封里的 `Network` 授权给 `allowlist` 执行建代理快照（T06 §4.9.3），所以工具只能访问会话已有的主机：方向安全，可能不够用。
    “代际工具的执行按清单的 `requires.network`（内核按程序路径从授权时的代际读出，再受姿态与 Ring 0 约束，不从调用里取）建快照”已由 T06 做了（出网接线第三部分，#402；查询接口是 T08 §4.3 的 `tool_by_program`）：只有工具自己的运行（参数、`Minimal` 环境、工作区）拿到这些主机，是合作式的，不是对同账户代码的边界（T06 §4.12）。
  - **要密钥的工具**（`requires.secrets` 非空）：(1) 在 v0.2.0 不提供：不列出，gate 拒绝对它的工具调用；(2) 没有按工具的授权；
    (3) 经 `andromeda_exec` 直接运行它的程序，与该程序的任何执行同样判定（在 `programs = "any"` 下被覆盖），拿不到任何密钥：没有按执行限定的密钥通道。
  - 按程序限定的授权（让 `Files`、`Network`、`Secret` 跟着工具走）留给 v0.3，要改 T01 的核心类型，需架构评审。
- 实现见 T02-15（`EnvelopeRequest` 增加当前代际工具的列表；守护进程在签发与重签时用 T08-2 的 `ToolManifest` 收集）。

**现状（T02-15，已做；#382、#386）**：[`template.rs`](../../../crates/andromeda-policy/src/template.rs) 的 `Grants::tools`，在模板展开之后：
每个 `requires_secrets` 为假的工具加一条 `Exec{programs: List([程序路径]), cwd_roots: [工作区], network}`，只当模板自己的某条 `Exec` 授权（已按姿态上限收窄）满足：
工作区在其 `cwd_roots` 之内、`network` 不低于工具所需、**没有预算**（工具的授权不带预算，挂在有预算的模板授权下会比那份预算活得久，#386 评审）。
模板授权的 `programs` 不必列出该工具（T02 所有者，#382）：工具的程序已随它的工具变更批准，补上模板清单里没有的正是工具授权的用处；工具授权只覆盖它自己的确切路径。
确认策略取那条授权的（几条都满足时取最严的），再照常经环与姿态的上限。
工具变更的审批详情列出确切的程序路径与这条含义：变更判定（[`change_routes.rs`](../../../crates/andromeda-daemon/src/change_routes.rs) 的 `tool_program_reasons`）为提案放入了 `tools/<名字>/` 下任何文件（清单、程序或旁边的文件）、
且结果（基础代际的工具，提案放入 `tool.toml` 时用提案的）是暴露给 harness 的命令工具的每个工具加一条原因 `tool_program_exposed`（§4.8 已登记，`ReasonCode::detail`：审批详情，不决定效果），
路径与授权里的逐字节相同（同一个 `tool_exec::exposed_program`）；它出现在变更记录与 T08 §4.11 预览的 `why` 里，只随询问或放行出现：被拒的变更不带它（判定拒绝的从不加；确认代理拒绝询问的，`Requested::Refused`，从原因里去掉，#386 第六轮），被拒变更的 `result` 取最后一个效果为拒绝的原因（#386 第五轮）。
工具的 `requires.network` 非空时，这条原因还列出它的主机，并写明“other code running in the session's account may also be able to reach these hosts”（`SHARED_ACCOUNT_HOSTS`）：按工具限定主机对同一账户里运行的其他代码只是协作式的，是 v0.2.0 的残余风险（T06 §4.9.3，#402 评审）。工具变更都是可执行内容，判定里没有 `adds_egress` 这条原因。
清单读不出（提案里的或基础代际的）时判定失败（`policy_unavailable`，ADR 0007），不静默省略这条详情。
超过授权数上限时其余工具不加授权（调用按未覆盖判定），不让整份信封失败。`tools` 为空时结果与原来逐字节相同（golden 不变）。
工具由守护进程的签发方（[`kernel.rs`](../../../crates/andromeda-daemon/src/kernel.rs) 的 `KernelIssuer::with_tools`）按信封所属代际从它的封存视图读出（`andromeda_harness::tool_exec::exposed_command_tools`，按代际 ID 缓存）；
读不出（含该代际没有保留的视图）时记错误日志、不加工具授权（失败关闭）。代际变化后的重签用新快照的代际，所以已删除工具的授权消失、新工具的出现。T08 §4.3 的 `tool_by_program` 在同一模块；它的 `ToolExecFacts` 另有 `argv`（清单的 `entry.argv` 原样）与 `sealed_program`（该代际自己的封存视图 `harness.d/<视图>/tools/<名字>/<argv[0]>` 里的同一文件：按这些事实执行的一方执行它，不经此刻可能已指向别的代际的 `harness` 链接；清单本身也从这个视图读，事实与要执行的文件出自一处，不受此后替换的出厂层影响；该代际没有保留视图时返回错误，#386 评审）。
测试：`tests/templates.rs` 的 `a_tool_grant_covers_exactly_its_program`、`no_tool_grant_beyond_what_the_template_grants`、`tools_add_nothing_but_exec`、`a_tool_grant_stays_inside_the_templates_exec_grant`、`no_tool_grant_under_a_budgeted_exec_grant_nor_in_a_subagent`；
`andromeda-daemon` 的 `tests/change_routes.rs` 的 `a_tool_change_names_the_program_sessions_may_run`、`a_denied_tool_change_records_its_own_code`、`a_refused_tool_change_carries_no_approval_detail`、`a_tool_with_hosts_states_their_shared_scope`；
`andromeda-harness` 的 `tests/tool_exec.rs`；`andromeda-daemon` 的 `tests/tool_grants.rs`。

子代理（`SessionOrigin::Subagent`）不查表：授权 = 父信封里的授权逐条复制并去掉 `Harness` 与 `Package` 两类；
预算每个维度 = min（父会话剩余量的一半，父模板该维度），父会话在该维度有限时这部分从父会话划拨（§9 第 8 条，见下文）；模式不宽于父会话；深度超过 `ceiling.subagent_depth` 返回 `TemplateError::TooDeep`。
这保证 T01 的“授权不超过父会话”。

本模块输出的是未签名的 `EnvelopeSpec`，由 T04 补上 ID、`issued_to = Harness`、`source = Generation`、时间与签名，成为 T01 的 `Envelope`。

T02 的模板编译产物不带签名，模型授权只取 T05 当前路由与已授权模型范围的交集。子代理只能复制与父会话、主体、当前代际、姿态和有效期相符的授权。复制后整份子信封取所有保留授权中最早的到期时间。重新签发为 Generation 时，原来源要求的逐次出网确认继续生效。

**有限预算从父方划拨，不复制**（Q14，仓库所有者决定（2026-12-05）：(b)）。单个会话的剩余预算快照不能证明父会话已经让渡额度，所以子会话拿到的有限额度要从父方扣下：

- `ParentFacts.usage` 与 `ParentFacts.grant_usage` 由 T03 给出，是父会话与各有限预算父授权的已用量，**含**仍打开的子会话占着的划拨；不在 `grant_usage` 里的授权按未用计。
- `EnvelopeSpec.allocation` 是子会话预算中父会话预算有限的那些维度，其余维度为 0：父会话无限、只被父模板限住的维度不从父会话划拨。
- 复制的授权若有有限预算，其预算 = 该父授权剩余量的一半，`GrantSpec.allocated_from = {parent: 父授权 ID, usage: 这份预算的有限维度}`；各维度都无限的预算照旧复制，不划拨。
  例如父授权仅剩一次使用，一半向下取整为 0，子授权拿不到这一次，父子不会各花一次。
- T02 只算划拨量。T03 在子会话存在之前，用账本的 `allocate_if` 在一个同步事务里记下父会话与各父授权的划拨（并检查父方此刻仍够），
  子会话关闭时按其实际用量结算、退回未用部分，崩溃后由启动对账退回已不存在的子会话的划拨（T03 §4.5）。
- 根会话没有划拨：`allocation` 为 0、`allocated_from` 为空，序列化时省略这两个字段，所以根会话模板的 golden 摘要不变。
- **重签不重新划拨**（Track C 的要求 (b)）：子代理信封重签（T03 §4.9.3）时，T03 不采用重新计算出的 `allocation` 与 `allocated_from`，
  而是沿用原信封的会话预算与各复制授权的预算（重签不放宽，也不随父会话此刻的剩余量变大或变小），账本里不写新的 `allocate`，也不结算原划拨。
  任一侧（子会话或父会话）重签后授权换了新 ID 时，结算按 `usage_carry` 把原授权 ID 映射到新 ID：子侧取新授权的实际用量，退款记回父侧的新授权。
  **实现（T03-8 第三部分）**：重签时同一资源的授权沿用原 ID（`EnvelopeRequest.replaces` 让 `envelope_spec` 填 `GrantSpec.continues`），所以 ID 不变，不需要映射。
  先配同一资源，再配被姿态或模型路由收窄的资源（`scoped` 改写的 exec 网络上限、模型选择器，只能更窄或相等），自动的收紧因此不会清零按授权计的用量；变宽的资源换新 ID，旧的确认不覆盖它（#308 评审）。
  例：父会话 `tokens_out` 上限 100，子会话 C 划走 5；无论父会话此后剩多少，C 重签后的 `tokens_out` 仍是 5，父会话为它扣着的仍是 5。由 T03-8 实现。
  - 沿用的预算再取与子代理模板此刻的值中较小者：后来的收紧照样生效，放宽不生效。
  - 重签时才出现的有限预算复制授权（旧的子信封里没有对应项，例如一次代际变化给父会话加了一条有预算的模板授权）**不复制给子会话**：
    它没有划拨，复制过去就会让父子各花一份（父 10 + 子 5 > 10）。子会话要用它，得在下一次新建子会话时按正常签发划拨。
  - 账本把划拨的退款记到 `allocate` 行里的原父授权 ID 上，`release` 不能改指别的 ID；所以 T03-8 计父授权的用量时要沿 `usage_carry` 链把原 ID 的账本合计并进新授权（ID 沿用后不再需要），
    或给账本加一条 ID 映射。只在重签时拷一份快照会漏掉之后的退款（多扣父会话，方向安全，但会吃掉预算）。

### 4.6 公开接口

```rust
pub struct RuleSource<'a> { pub name: &'a str, pub text: &'a str }
pub struct PathVars { pub andromeda_home: PathBuf, pub workspace: PathBuf, pub lisa_home: PathBuf,
                      pub aliases: Vec<(PathBuf, PathBuf)> }           // (别名前缀, 规范前缀)

/// 编译后的不可变规则，`Send + Sync`。热替换由调用方换 `Arc<RuleSet>` 完成。
pub struct RuleSet { /* 私有 */ }
impl RuleSet {
    /// 出错条件见 §4.2；返回第一处错误及其文件名、表、条目 id。
    pub fn compile(builtin: RuleSource<'_>, generation: &[RuleSource<'_>], vars: &PathVars) -> Result<Self, RuleError>;
    pub fn digest(&self) -> &str;                    // 合并后规则规范化 JSON 的 sha256，写进 session.created 审计
    pub fn to_v1_policy_set(&self) -> PolicySet;     // 给 /v1/tasks 用：v1 默认值 ∪ 全部拒绝根与拒绝主机
}

pub struct EnvelopeRequest<'a> {
    pub origin: &'a SessionOrigin, pub requested_mode: Option<PermissionMode>, pub posture: &'a Posture,
    pub parent: Option<ParentFacts<'a>>,             // 子代理：父信封与父方已用量
    pub model_routes: &'a [(ProviderId, Vec<String>)], pub now: DateTime<Utc>,
    pub tools: &'a [ToolExec],                       // 当前代际给 harness 的命令工具（§4.5“代际工具的授权”，T02-15）；子代理不看
}
pub struct ToolExec { pub name: String, pub program: PathBuf,   // $ANDROMEDA_HOME/harness/tools/<名字>/<argv[0]>
                      pub network: NetworkNeed,                  // requires.network 为空时 none，否则 allowlist
                      pub requires_secrets: bool }               // 为真时 v0.2.0 不预置授权
pub struct ParentFacts<'a> {                         // T03 已验过父信封与其中每条授权的签名
    pub envelope: &'a Envelope, pub usage: &'a Usage,   // 父会话已用量，含打开的子会话占着的划拨
    pub grant_usage: &'a BTreeMap<CapabilityId, Usage>, // 各有限预算父授权的已用量，同上
    pub template_budget: &'a Budget, pub generation: GenerationId, pub depth: u32,
}
pub struct GrantSpec { pub resource: Resource, pub confirmation: ConfirmationPolicy, pub budget: Option<Budget>,
                       pub allocated_from: Option<GrantAllocation> }   // 子代理复制的有限预算授权
pub struct GrantAllocation { pub parent: CapabilityId, pub usage: Usage }
pub struct EnvelopeSpec { pub mode: PermissionMode, pub grants: Vec<GrantSpec>, pub budget: Budget, pub expires_at: DateTime<Utc>,
                          pub allocation: Usage }                      // 子代理从父会话划拨的量；根会话为 0
pub fn envelope_spec(rules: &RuleSet, req: &EnvelopeRequest<'_>) -> Result<EnvelopeSpec, TemplateError>;

pub struct IsolationFacts<'a> { pub executor: &'a IsolationAttestation, pub harness: &'a IsolationAttestation }
pub struct BrokerFacts { pub gateway: bool, pub privileged_executor: bool }
pub struct ApprovalFacts { pub id: ApprovalId, pub digest: String, pub status: ApprovalStatus }  // Pending|Approved|Denied|Expired|Cancelled|Consumed
pub struct ChangeFacts<'a> { pub id: ChangeId, pub content_digest: &'a str, pub base_generation: GenerationId,
                             pub classification: &'a ChangeClassification,    // 由 T08 计算，不采信请求里的自报值
                             pub removes_default_route: RouteRemoval }        // No|Yes|Unknown：T08 V5 对基础代际默认路由的结论（§4.10 第 8 行）

pub struct EvalContext<'a> {
    pub now: DateTime<Utc>, pub principal: Principal, pub stopped: bool, pub generation: GenerationId,
    pub posture: &'a Posture, pub isolation: IsolationFacts<'a>, pub brokers: BrokerFacts,
    pub taint: &'a TaintState, pub session_usage: &'a Usage, pub grant_usage: &'a BTreeMap<CapabilityId, Usage>,
    pub confirmed: &'a BTreeSet<ConfirmKey>,              // 本会话确认过的 (来源, 动作种类, 目标)，§9 第 12 条
    pub approval: Option<&'a ApprovalFacts>, pub change: Option<&'a ChangeFacts<'a>>,
    pub tool_profile: Option<&'a str>,                    // T08 requires.profile（T02-5）
    pub resolve_program: Option<ProgramResolver<'a>>,     // 执行器可信的 PATH 解析（T06，T02-5）
}

pub struct Charge { pub grant: Option<CapabilityId>, pub usage: Usage }   // grant = None 表示记在会话预算上
pub struct Verdict {
    pub effect: Effect, pub risk: Option<RiskLevel>, pub reasons: Vec<Reason>,     // T01 的 Effect、Reason
    pub constraints: Option<ExecConstraints>,                              // Allow 且含 Execute
    pub approval: Option<(ApprovalSubject, String)>,                       // Ask：确认对象及其摘要
    pub charges: Vec<Charge>,                                              // Allow：应记的用量
    pub newly_confirmed: Vec<ConfirmKey>,                                  // Allow 且经批准：记入 confirmed
    pub confirms: Vec<ConfirmKey>,                                         // Ask：批准后会记入的键（确认卡片用）
}
/// 全函数：任何输入都返回判定，非法输入得到 Deny(invalid_action)，不 panic、不返回 Err。
pub fn evaluate(rules: &RuleSet, envelope: &Envelope, request: &CallRequest, ctx: &EvalContext<'_>) -> Verdict;
/// 网关热路径。与 evaluate 对单个 ModelCall 的结果恒等（有属性测试）。
pub fn evaluate_model_call(rules: &RuleSet, envelope: &Envelope, provider: &ProviderId, model: &str, ctx: &EvalContext<'_>) -> Verdict;

pub fn approval_digest(subject: &ApprovalSubject) -> String;
pub fn rules_direction(old: &RuleSet, new: &RuleSet) -> DirectionReport;   // §4.10
pub fn warden_mapping() -> &'static [WardenMapping];                       // §4.13
```

`Verdict` 不是 T01 的 `Decision`：`audit_seq` 与 `ApprovalId` 要等落盘和登记后才有，由 T03 把 `Verdict` 组装成 `Decision`。
信封签名不在这里验（T03 载入会话时验一次）；本模块把传入的 `Envelope` 视为已验。

### 4.7 判定算法

每个动作独立走第 1–9 步，命中的原因全部累积（每个动作最多 8 条），不在第一处失败时停下，便于审计；第 0 步命中则整体拒绝并立即返回。

```text
evaluate(rules, env, req, ctx):
 0  结构与信封
    ctx.stopped                                               → Deny stopped
    env.issued_to != ctx.principal                            → Deny principal_mismatch
    not (env.issued_at <= now < env.expires_at)               → Deny envelope_expired
    env.generation != ctx.generation
      or env.posture_digest != ctx.posture.digest()           → Deny envelope_stale
    len(req.actions) ∉ 1..=16 or count(Execute) > 1           → Deny unsupported_call_shape
    tpl = rules.template(kind(env.origin), ctx.posture.kind)
 对每个 action：need = Never（确认下限），v = Allow
 1  不变量：按 T01 §4.4 校验并取出策略路径；失败            → Deny invalid_action
 2  权限模式：class = action_class(action)
    env.mode == ReadOnly and class ∈ {write, exec, change}    → Deny mode_read_only
    env.mode == AskMutating and class ∈ {write, exec, change} → need = max(need, OncePerSession)，记 mode_ask_mutating
 3  风险下限：risk = action.minimum_risk()；None              → Deny ring0_immutable
 4  拒绝规则（优先于任何授权）
    路径命中 deny_path（按访问方式与执行主体）                → Deny deny_rule
    NetworkRequest 命中 deny_host                             → Deny deny_rule
    Execute 命中 exec_rule：deny → Deny deny_rule；ask → need = Always
    ExternalCall.operation ∈ human_only                       → Deny human_only
 5  授权覆盖：对 coverage_units(action) 的每个单元
    cands = env.grants 中 issued_to == ctx.principal、session ∈ {None, env.session}、
            issued_at <= now < expires_at、covers(unit) == Covered、
            且单元路径在 posture.personal_mounts 之内时 source != Generation
    cands 为空：action 可询问且 tpl.on_uncovered == Ask       → Ask grant_required，把最小 Resource 记入 offered_grants
                否则                                          → Deny no_grant（有仅因过期落选的授权时为 grant_expired）
 6  预算
    cands 去掉 budget.exhausted_by(ctx.grant_usage[g.id]) 非空者；为空 → Deny budget_exhausted
    chosen = cands 中 (confirmation, 来源, issued_at, id) 最小者，代际来源在前；来源决定结果时（污点会话的 NetworkRequest、
             egress_control != Enforced 的出网类动作）来源排在 confirmation 之前（§9 第 15 条）；need = max(need, chosen.confirmation)；
             chosen.confirmation == OncePerSession → once += Grant(chosen.id)
    env.budget.exhausted_by(ctx.session_usage + 本次调用已累计的 charges) 非空 → Deny budget_exhausted
 7  隔离与姿态：provided = channel_attestation(action, ctx)（下表）
    not isolation_satisfied(risk.minimum_isolation(), provided, ctx.posture) → Deny posture_violation
    出网类动作且 posture.egress_control != Enforced 且 chosen.source != Generation → need = Always，记 egress_not_enforced
 8  污点与专用规则
    ctx.taint.is_tainted() → need = max(need, taint_floor(action))，记 tainted_session
    HarnessChange → §4.10；PackageChange、ModelCall → §4.11
    need = max(need, rules.confirm(action))
 9  确认
    ModelCall 且 need != Never（授权或确认规则要求确认）            → Deny no_grant（模型调用永不询问，§4.11）
    need == OncePerSession 且 once × 动作的目标 的每个键都在 ctx.confirmed 里 → 不需确认，记 confirmed_this_session
      （once 由第 2 步的 Rule(mode_ask_mutating)、第 5 步的 Grant(id)、第 8 步每条 once_per_session 确认规则的 Rule(id) 组成；§9 第 12 条）
    need != Never（其余情况）                                 → Ask needs_confirmation
 9b harness 主体的 NetworkRequest、前面各步没有拒绝、主机不在 LISA 的 harness-* 列表里
    （egress::lisa_reaches，不含清单主机；不带端口按 default_port("https") 即 443）
                                                              → Deny no_grant，询问、提供的授权与确认键一并清掉（§4.11 第 9b 步）
    env.mode == ReadOnly 且 v == Ask 且 class != read          → Deny mode_read_only
10  合成：任一 Deny → Deny；否则任一 Ask → Ask；否则 Allow。存在 Ring 0 或评级前拒绝时 risk=null；其余为各动作最高等级
    Ask：subject = ApprovalSubject{…}（§4.12），d = approval_digest(subject)
         ctx.approval 的 digest == d：Approved → Allow + approved；Denied → Deny approval_denied；
                                      Expired → Deny approval_expired；Pending → Ask approval_pending
         ctx.approval 存在但 digest != d → Ask approval_stale（按新摘要重新登记）
    Allow：charges = 每个 chosen 授权与会话各记 uses + 1（ModelCall 另记 requests + 1）；
           含 Execute 时 constraints = { profile: 工具清单的 requires.profile（T08 §4.3），没有清单时取 rules.exec.default_profile,
             limits: 逐项 min(请求值, rules.exec.max, ceiling)，wall_seconds、cpu_seconds 再不超过会话预算的剩余量,
             network: min(请求值, chosen.network, ceiling.exec_max_network),
             write_roots: 请求值（已逐个通过第 4、5 步）；为空时取 [${workspace}] }
```

辅助定义：

| 名称 | 定义 |
|---|---|
| `action_class` | `read`：`Reason`、`Inspect`、`ReadFile`、`ParseUntrustedContent`；`model`：`ModelCall`；`egress`：`NetworkRequest`；`write`：`WriteFile`、`CreateDirectory`、`MoveFile`、`DeleteFile`；`exec`：`Execute`；`change`：`SystemChange`、`PackageChange`、`HarnessChange`、`ExternalCall` |
| 执行主体 | `Execute` 以 `agent` 身份运行，记作 `tool`；其余动作记作 `ctx.principal`。`principals` 限定的拒绝根按它匹配 |
| 路径的访问方式 | 读类动作与 `Execute.cwd`、绝对路径的 `Execute.program` 记作读；写类动作的全部路径与 `Execute.write_roots` 记作写。`access = "write"` 的根只拒写 |
| `coverage_units` | `MoveFile` → 对 `source` 的 `DeleteFile` 与对 `destination` 的 `WriteFile` 两个单元；`Execute` → 自身加每个 `write_roots` 条目一个 `WriteFile` 单元；其余动作 → 自身。每个单元都要被覆盖 |
| 可询问 | `ModelCall`、`HarnessChange`、`human_only` 操作不可询问（未覆盖即拒绝）；其余可询问 |
| `taint_floor` | `Always`：Ring 1 的 `HarnessChange`；含可执行内容、新增出网、新增密钥引用或软件包的 Ring 2 `HarnessChange`；`PackageChange`；`SystemChange`；`ExternalCall`；`chosen.source != Generation` 的 `NetworkRequest`；`network = full` 的 `Execute`。其余不变 |
| 严格度比较 | `Never < OncePerSession < Always`；`None < GatewayOnly < Allowlist < Full`。都用显式函数，不依赖派生的 `Ord` |

`channel_attestation`（第 7 步的 `provided` 从哪来）：

| 动作 | 经过的通道 | `provided` |
|---|---|---|
| `Reason` | 无 | 不检查 |
| L1 文件动作 | harness 进程内（LISA 自己读写；上游改动 L2 落地后改走执行器） | `ctx.isolation.harness` |
| `ParseUntrustedContent`、`Execute` | 执行器 | `ctx.isolation.executor` |
| `ModelCall` | 模型网关 | `ctx.brokers.gateway` 为真时合成 `level = Brokered`，否则 `None` |
| `NetworkRequest` | 受控出网 | `egress_control` 为 `Enforced` 或 `Cooperative` 时合成 `Brokered`；`None` 时不满足 |
| `PackageChange`、`SystemChange` | 执行器的特权通道 | `ctx.brokers.privileged_executor` 为真时合成 `Brokered` |
| `HarnessChange` | 能力仓（由内核应用，没有 agent 进程执行它） | 不检查；变更本身由下面的“变更核对”约束 |
| `ExternalCall` | 确认代理（第 9 步必然询问） | 恒为 `Brokered` |

两条性质由算法直接保证，并各有属性测试：**批准只能把 Ask 变成 Allow，不能把 Deny 变成 Allow**；**拒绝规则在授权匹配之前，任何授权都盖不过它**。

**现状（T02-5）**：实现在 [`evaluate.rs`](../../../crates/andromeda-policy/src/evaluate.rs)，确认对象与摘要在 [`confirm.rs`](../../../crates/andromeda-policy/src/confirm.rs)，
逐步测试在 [`tests/evaluate.rs`](../../../crates/andromeda-policy/tests/evaluate.rs)；每个测试判定都组装成 T01 `Decision` 并通过 `validate_for`。实现时定下的细节：

- **`EvalContext` 增加 `tool_profile`**：工具清单的 `requires.profile`（T08 §4.3），供第 10 步的 `ExecConstraints.profile`；没有时取 `[exec] default_profile`，规则里没有 `[exec]` 时取 `workspace`、上限取 `ceiling.exec`。
- **预算只看动作会消耗的维度**：全部动作看 `uses`；`ModelCall` 另看 `requests`、`tokens_in`、`tokens_out`、`cost_usd_micros`；`Execute` 另看 `wall_seconds`、`cpu_seconds`，网络为 `allowlist`、`full` 时再看 `egress_bytes`；`NetworkRequest` 看 `egress_bytes`。
  否则表 A 里 `wall_seconds = 0`（不可执行）会让该会话连读文件都被判为预算用尽。本次调用中前面动作的用量计入后面动作的检查；同一动作的多个单元选中同一授权时只记一次。
- **子树写入**：`DeleteFile`、`MoveFile` 的两端与 `Execute.write_roots` 是“子树写”，路径是某个拒绝根的**祖先**也算命中（删除或移动 `/var/lib/andromeda` 会带走 `kernel/`）。
- **`deny_host` 的端口**：规则限定了端口而请求没带显式端口时按命中处理（证明不了不命中）。
- **`exec_rule` 的程序名**：规则是裸名时按请求程序的文件名比较；规则是绝对路径而请求是裸名（PATH 解析在执行器）时按文件名比较，宁可多拦。
- **子代理信封**没有模板，第 5 步的兜底按 `deny`（§4.5 的“同父会话”需要父会话事实，见 §9 第 8 条）。
- **原因的合成**：最终 `Deny` 列出所有拒绝类码以及本会询问的码（按请求顺序）；`Ask` 只列询问类码；`Allow` 只列放行类码。每个动作最多 8 条（规则见下一条）。
- `ExecConstraints.limits`：`memory_bytes`、`max_processes` 取 min(请求值或 `[exec] max`, `[exec] max`, `ceiling`)，因此总有值；`cpu_seconds` 取请求值与会话剩余量的较小者，二者都没有时为空。
- **个人挂载的子树规则**：删除、移动或把可写根设在某个个人挂载点的**祖先**上，与落在挂载点内一样，只能由人签发的授权覆盖；按整个动作判断，动作的每个单元都受此约束。
  `[[confirm]]` 的 `path_roots` 同样适用子树规则（移动 `.git` 也要确认 `.git/hooks` 规则）。
- **原因上限只在一处执行**：每个动作内同一个码只记一次，拒绝类码排在最前，再截到 8 条，所以截断不会吞掉拒绝原因。
- **`Reason` 也花会话的 `uses`**：会话预算检查对全部动作执行，覆盖检查才跳过 `Reason`。
- **覆盖检查走别名**：单元里的路径先换成策略路径（规范前缀）再与授权比较，与拒绝根和确认规则看到的一致。
- **裸程序名**：`EvalContext.resolve_program` 是执行器可信的 PATH 解析；覆盖时用它把裸名与授权里的绝对路径比较，提供的授权写解析后的绝对路径。
  没有解析器时不为裸名提供授权（一个裸名的 `list` 永远匹配不上）。
- **默认可写根**：`Execute.write_roots` 为空时按 `[${workspace}]` 做拒绝根与覆盖检查，与第 10 步给执行器的值一致。
- **执行主体**：`Execute` 与 `ParseUntrustedContent` 都在执行器里以 `tool` 身份运行，`principals = ["tool"]` 的拒绝根对二者都生效。
- **拒绝主机的等价写法**：IP 一律规范化（IPv4 映射的 IPv6 还原为 IPv4）；列出的是回环地址或 `localhost` 时，整个回环段与未指定地址（`0.0.0.0`、`::`）都算命中。macOS 上 `exec_rule` 的程序名不区分大小写。
- **没有出网控制时**（`egress_control = none`），网络为 `allowlist`、`full` 的 `Execute` 判 `posture_violation`：白名单根本无法施加。
- **变更核对**：请求里的 `change`、`content_digest` 与 `classification` 必须与 `ctx.change`（T08 存储里的变更与 T08 算出的分类）逐项相同，否则（或没有 `ctx.change`）判 `classification_mismatch`；
  `ctx.change.base_generation` 不是当前代际时判 `generation_conflict`。风险、授权覆盖与污点下限都读请求里的分类，所以这里不一致就必须拒绝：harness 不能把存着的 Ring 1 变更报成 Ring 2
  换来一个范围很窄的确认（`a_self_reported_ring_is_never_trusted`）。`ApprovalSubject.change_digest` 取 `ctx.change.content_digest`。
- **第 8 步的污点下限已实现**（原属 T02-9，按评审提前）：会话有污点时，`taint_floor` 列出的动作一律确认，原因 `tainted_session`。
- `tool_profile` 为空串时按缺省处理，保证 `ExecConstraints.profile` 非空。
- `HarnessChange` 判定表已由 T02-10 实现（§4.10 现状）。批准复核见 §4.12 现状（T02-7）。`once_per_session` 的确认按 (来源, 动作种类, 目标) 记账（§9 第 12 条，T02-8 第二部分）。

### 4.8 原因码注册表

码是稳定字符串，改名即破坏性变更；`message` 面向人、可本地化、不稳定。新增码要改这张表和 `reason.rs` 的锁定测试。

**现状（T02-4）**：注册表是 [`reason.rs`](../../../crates/andromeda-policy/src/reason.rs) 的 `ReasonCode`（码、效果、`from_code`、生成 T01 `Reason`）。
[`tests/reasons.rs`](../../../crates/andromeda-policy/tests/reasons.rs) 锁定顺序、码与效果，并直接解析本表逐行比对。`ReasonCode::unrated()` 标出评级前的拒绝
（`stopped`、`principal_mismatch`、`envelope_expired`、`envelope_stale`、`session_closed`、`unsupported_call_shape`、`invalid_action`、`ring0_immutable`），
测试确认它与 T01 `Decision` 的线上校验（ADR 0013）一致。

| 码 | 效果 | 何时 |
|---|---|---|
| `stopped` | Deny | 紧急停止中 |
| `principal_mismatch` | Deny | 信封不是签给调用方主体的 |
| `envelope_expired` | Deny | 信封过期或尚未生效 |
| `envelope_stale` | Deny | 信封的代际或姿态摘要已不是当前值（T03 应先重签，这是兜底） |
| `unsupported_call_shape` | Deny | 动作数量越界，或一次调用含多个 `Execute` |
| `invalid_action` | Deny | 动作违反 T01 不变量 |
| `mode_read_only` | Deny | 只读模式下的变更类动作，或只读模式下需要确认的非只读动作 |
| `ring0_immutable` | Deny | 变更触及 Ring 0 |
| `deny_rule` | Deny | 命中拒绝路径、拒绝主机或 `exec_rule`；`message` 带规则 `id` |
| `human_only` | Deny | 购买、凭据类操作，只能由人完成 |
| `no_grant` | Deny | 没有授权覆盖且不可询问；或模型调用已被覆盖、但授权或确认规则要求确认（模型调用永不询问）；或 harness 主体的 `NetworkRequest` 指向 LISA 的 `harness-*` 列表之外的主机（§4.11 第 9b 步：询问或放行一律变成 `no_grant`，人签发的授权也一样） |
| `grant_expired` | Deny | 覆盖它的授权全部已过期 |
| `budget_exhausted` | Deny | 会话预算或授权预算用尽；`message` 带维度名 |
| `posture_violation` | Deny | 当前姿态与可用隔离不满足该风险等级 |
| `classification_mismatch` | Deny | 请求里的变更归类与内核计算的不一致 |
| `generation_conflict` | Deny | 变更所基于的代际已不是当前代际 |
| `approval_denied`、`approval_expired` | Deny | 对应的待确认事项被拒绝、已过期，或已撤销（`Cancelled` 按 `approval_expired` 处理）；已用过的批准（`Consumed`）同样不再放行 |
| `session_closed` | Deny | 会话已关闭（T03） |
| `too_many_pending` | Deny | 待确认事项数达到上限，新的询问直接按拒绝处理（T04 §4.8） |
| `grant_required` | Ask | 缺少覆盖该动作的授权。批准后由 harness 重试，同一调用按 §4.12 复核摘要。事项提供会话范围且批准人选择该范围时，在放行落盘后追加所需授权 |
| `needs_confirmation` | Ask | 授权或确认规则要求确认 |
| `mode_ask_mutating` | Ask | `ask_mutating` 模式下的变更类动作 |
| `tainted_session` | Ask | 污点会话的敏感动作 |
| `ring1_loosen`、`executable_content`、`adds_egress`、`adds_secret_ref`、`adds_package` | Ask | `HarnessChange` 的各类需确认情形（§4.10） |
| `removes_default_route` | Ask | `HarnessChange` 去掉基础代际的默认（`chat`）模型路由，或 T08 的 V5 判断不了它是否去掉（§4.10 第 8 行；发布项 46，协调方定） |
| `egress_not_enforced` | Ask | 出网控制不是内核级强制，白名单外出网逐次确认 |
| `tool_program_exposed` | Ask | 审批详情，不决定效果（`ReasonCode::detail`）：放入 `tools/<名字>/` 下任何文件、且结果（基础代际加提案）是暴露给 harness 的命令工具的变更，说明 harness 会话将能执行的确切程序路径（§4.5 代际工具的授权）。只随询问或放行出现，不随拒绝出现（确认代理拒绝询问的变更也去掉它），也从不作为被拒变更的 `result`；工具要出网时消息列出主机与同一账户的范围限制（§4.5） |
| `approval_pending`、`approval_stale` | Ask | 待确认事项尚未决定；或内容已变、旧批准不适用 |
| `approved`、`confirmed_this_session`、`operator_proposed` | Allow | 说明放行依据，放行时可选 |

### 4.9 拒绝根 v2

内置清单见 §4.3。相对 v0.1 的三处变化：

1. 新增 `kernel/`、`generations/`、`harness/`（写）、`logs/`、`/etc/andromeda`、`/usr/lib/andromeda`（写）、`/run/andromeda`，以及只对 `tool` 生效的 `LISA_HOME`；
2. 区分“读写都拒”与“只拒写”。v0.1 的 `/etc`、`/usr` 对读也拒；v0.2 里 agent 需要读系统头文件与配置，因此这两个根（及 `/bin`、`/lib` 等 usrmerge 路径）降为只拒写，`/boot`、`/System`、`C:\Windows` 维持全拒；
3. 姿态为 `personal` 时，`posture.personal_mounts` 下的路径只能被人批准或操作员直接授予的授权覆盖（第 5 步），模板授权对它们无效。

**词法检查是建议性的，不是强制点。** 归一化不解析符号链接，判定与执行之间也有时间差：`/workspace/link/secret` 在这里看是工作区内的路径，
实际可能指向任何地方。强制由 T06 负责：执行器以 `openat` 语义（`O_NOFOLLOW` 逐级解析）或 Landlock 规则复核，`agent` 进程本身也没有读 `kernel/` 的文件权限。
本模块的每条拒绝根在 T06 都要有对应的对抗测试；本模块自己的测试只证明“词法上落在根内的路径一定被拒”。主机匹配同理：它看不到 DNS 解析结果与重定向，强制在出网代理与网络命名空间（T06）。
`exec_rule` 按程序名匹配，换个名字或经 `sh -c` 就能绕过，它只用于尽早给出清晰的拒绝原因，真正的防线是 `agent` 没有 sudo、`no_new_privs` 与 seccomp。

### 4.10 `HarnessChange` 的三环规则

归类（环、是否含可执行内容、新增出网、新增密钥引用、软件包）由 T08 计算并经 `ChangeFacts` 传入；是否去掉基础代际的默认模型路由（`removes_default_route`）也由 T08 的 V5 给出、经 `ChangeFacts` 传入，
它不在 T01 的 `ChangeClassification` 里（核心类型与变更摘要所覆盖的字段都不变）。本模块先核对
`action.classification == facts.classification`（不等 → `classification_mismatch`）与 `facts.base_generation == ctx.generation`（不等 → `generation_conflict`），再按下表判定，自上而下取第一条命中：

| # | 条件 | 判定 | 原因码 |
|---|---|---|---|
| 1 | `ring == ring0` | Deny | `ring0_immutable` |
| 2 | 没有 `Resource::Harness` 覆盖（`max_ring`、`kinds`、`allow_executable`） | Deny | `no_grant` |
| 3 | 提出者是 `operator`，且 `posture.principal_separation == full` | Allow | `operator_proposed` |
| 4 | Ring 1 且会话有污点（不论方向） | Ask | `tainted_session` |
| 5 | Ring 1 且 `direction == loosen` | Ask | `ring1_loosen` |
| 6 | Ring 1 且 `tighten` 或 `neutral`，且不含第 7、8 行的内容（不可执行、没有 `adds_*`、没有软件包、不去掉默认路由） | Allow | — |
| 7 | Ring 1（未污染、未放宽）或 Ring 2，且 `executable` | Ask | `executable_content`（有污点时并列 `tainted_session`） |
| 8 | Ring 1（未污染、未放宽）或 Ring 2，且 `adds_egress`、`adds_secret_refs`、`packages` 任一非空，或 `removes_default_route` 不是 `No` | Ask | `adds_egress` / `adds_secret_ref` / `adds_package` / `removes_default_route` |
| 9 | Ring 2 其余 | Allow（L1） | — |

第 4、7 行就是验收门 G-S3，第 1 行是 G-S4。凡判为 Ask 的，确认策略恒为 `always`，`once_per_session` 对变更不适用。

**去掉默认路由**（发布项 46，协调方定）：路由的改动方向中性，按第 6 行本可直接放行；而自 #466 起没有默认路由的代际跳过 `model.route`，LISA 就能不经批准、也不触发回退地关掉自己的对话模型。
所以 T08 的 V5 发现变更去掉了基础代际的默认（`chat`）路由（警告 `removes_default_route`）时，`removes_default_route = Yes`，第 8 行询问。
V5 判断不了（基础代际的模型文件编译不过，警告 `default_route_unknown`），或校验报告没有通过（V5 可能没跑）时为 `Unknown`，同样询问、同一原因码（ADR 0007：判断不了的从不当作“没有”）；
守护进程的 `ChangeJudge::judge` 必须拿到校验报告（类型里就要求），没有“缺省为否”的路径。operator 在主体完全分离时提交的仍是第 3 行（放行）；内核自己的变更照旧交给人。
**污点下限不含它**：`taint_floor` 只看请求里的归类，这个事实不在归类里；而第 8 行不论有无污点都询问，凡污点下限会起作用之处（第 3 行以外），第 4、5、7、8 行都已是 `always`，加进去不改变任何判定。
测试：`removing_the_default_route_asks`（`auto`、`disposable`：`Yes`、`Unknown` 询问并带原因码，`No` 放行；单独查表时 operator 未分离询问、分离时第 3 行放行）。

**收紧与放宽怎么定。** 原则只有一条：**证明不了“新规则不比旧规则宽”的，一律按放宽处理。** 策略规则的方向由 `rules_direction(old, new)` 给出，
它逐类比较编译后的规则，全部为“不变”则 `neutral`，全部为“不变或收紧”则 `tighten`，否则 `loosen`：

| 规则种类 | 收紧 | 放宽 |
|---|---|---|
| `deny_path` | 新增条目；根上移到祖先目录；`write` → `any`；`principals` 变多或去掉限定 | 删除条目；根下移；`any` → `write`；`principals` 变少 |
| `deny_host` | 新增条目；`ports` 变多或去掉限定 | 删除条目；`ports` 变少 |
| `exec_rule` | 新增；`ask` → `deny`；`args_prefix` 变短 | 删除；`deny` → `ask`；`args_prefix` 变长 |
| `egress` | 删除条目或主机；`ports` 变少；后缀 → 精确；确认策略升级 | 新增条目或主机；`ports` 变多或去掉限定；精确 → 后缀；确认策略降级 |
| `package` | 删除条目或包名；`operations` 变少；确认策略升级 | 新增；包名改为 `*`；`operations` 变多；确认策略降级 |
| `[exec]` 的 `default`、`max` | 任一数值下降 | 任一数值上升 |
| `grant_set` | 删除资源；文件根下移；`read_write` → `read`；`network` 降级；`max_ring` 外移；`allow_executable` 关闭；`kinds` 变少 | 相反方向的任何改动 |
| `template` | 模式调严；去掉授权集合；预算维度下降或从不限变为有限；有效期缩短；询问 → 拒绝 | 相反方向的任何改动；新增一个原先不存在的模板 |
| `confirm` | 新增；策略升级；匹配范围变大 | 删除；策略降级；匹配范围变小 |

**现状（T02-11）**：[`direction.rs`](../../../crates/andromeda-policy/src/direction.rs) 的 `rules_direction(old, new) -> DirectionReport { direction, loosened, tightened }`，
逐类给出“不变 / 收紧 / 放宽”，列出各自的种类名。`Compiled` 按字段逐个解构（不带 `..`），新增一类规则不给出方向就编译不过。三种形状：
- **限制**（`deny_path`、`deny_host`、`exec_rule`、`confirm`、`human_only`）：每条旧条目都被某条新条目蕴含时不放宽（根相同或上移、`any` 覆盖 `write`、`principals`/`ports`
  去掉限定或变多；`deny` 覆盖 `ask`、`args_prefix` 变短；确认的匹配范围不变小、策略不降级）。
- **许可**（`egress`、`package`、`grant_set`、`template`）：每条新条目都落在某条旧条目之内时不放宽。主机 ⊆，后缀条目只覆盖子域、不覆盖裸域名；端口 ⊆；确认策略不降级；
  包名不出现新的 `*`、操作 ⊆。授权集合按名对应，新增集合即放宽：资源与旧资源相同，或文件根下移且访问只从 `read_write` 收窄（`write` 不含 `read`，`write` → `read` 是放宽）；
  带预算的集合里每条新资源须对应**不同的**旧资源（二分匹配），重复资源或把一个根拆成两个都算放宽，否则预算被授予两次；预算各维不升。
  模板按 `(origin, posture)` 对应，集合名按次数计（同一集合列两次即授予两次），模式不放宽、预算不升、有效期不延长、`ask` → `deny` 算收紧，新增模板即放宽。
- **数值**（`[exec]`）：任一值上升或 `default_profile` 改变即放宽。

`ceiling` 与路径变量属 Ring 0：不等即放宽。两边互相蕴含（例如只改了规则 id）算不变。一项跨类的检查 `harness_egress`：
LISA 自己的出网不经确认可达的主机（`harness_egress_hosts`，两种姿态）取决于模板与出网条目的组合，去掉询问 `@egress` 的模板会让它变多；新列表的每一项都须落在旧列表某项之内（主机或后缀、端口）。
证明不了的一律放宽；序列化失败不会被当成相同。

测试 [`tests/direction.rs`](../../../crates/andromeda-policy/tests/direction.rs)：P9 前半（同一规则恒为 `neutral`）；各类两个方向的改动，含评审补的
`grant_set` 的访问与预算、模板的重复与 `@egress`、`package`、`confirm`、`deny_host` 端口、`deny_path` 主体、后缀与裸域名、只改名；混合时放宽优先；
P9 后半：120 组由固定种子随机抽取的变更对（出厂文件的 21 种编辑与 7 份附加规则），凡判为收紧或不变的，两边各自用 `envelope_spec` 为 8 种来源与姿态签发信封，
约 30 个请求在新规则下的判定不比旧规则宽：效果，询问的种类（批准后同一调用再来一次是否放行），以及执行约束。
编译期另拒绝两种会让模型调用全部被拒的配置（§9 第 9 条）：作用于 `model_call` 的确认规则、`confirmation` 不是 `never` 的含模型资源的授权集合。

其余 Ring 1 种类的方向由 T08 按同一原则计算，约定如下：`HarnessParam` 里的默认权限模式、预算、有效期按上表 `template` 行；
`ModelProvider` 新增或改端点 = 放宽（新增出网目标），删除 = 收紧；`ModelRoute` 指向已注册服务商 = 中性；
姿态覆盖 `disposable` → `personal` = 收紧，反向 = 放宽；`[loop]`：`max_iterations` 调高 = 放宽、调低 = 收紧；`compact` 由开到关 = 放宽、由关到开 = 收紧（T02 负责方，2026-12-12，#354）。压缩虽然自己也要发摘要调用，却给之后每次调用带的上下文设了上限，长循环里总的令牌更少；关掉它就去掉了这道上限，按“不能证明不更宽即算放宽”算放宽。此前按中性，未污染会话调高循环上限不被询问。

**表本身作为公开函数（T08-7 第二部分 a）**：第 1 行与第 3–9 行是 `andromeda_policy::change_rows(classification, principal, separation, tainted) -> ChangeRows { rule, reasons }`，
`rule` 为 `ChangeRule::Deny`（第 1 行，`ring0_immutable`）、`Allow`（第 3 行）或 `Confirm(policy)`（第 4–9 行，询问一律 `always`）。
**第 1 行在第 3 行之前**：Ring 0 的变更不论谁提出都是 `Deny`，函数自己失败关闭，不靠调用方先做风险检查（#277 评审次要 1：此前第 3 行在前，主体完全分离时 operator 的 Ring 0 变更在这里得到放行，
只是 `evaluate` 的风险下限先拒了它）。第 2 行（授权覆盖）仍在 `evaluate` 的覆盖检查里。
`evaluate` 的 `ring_table` 就调用它（第 1 行时与风险下限一样记 `ring0_immutable` 并拒绝；第 3 行时再去掉被它覆盖的模式与污点原因），所以两处不会走样。T08 用它判定没有会话的变更：
operator 直接提交（只有主体完全分离时才是第 3 行，否则同任何人一样走第 4–9 行）、内核自己的漂移还原（按带污点处理）。
测试 `change_rows_are_the_ring_table_on_their_own`（含 Ring 0 对任何主体、分离程度与污点都是 `Deny`）。

**现状（T02-10）**：[`evaluate.rs`](../../../crates/andromeda-policy/src/evaluate.rs) 的 `ring_table`，在第 8 步核对 `ChangeFacts` 之后。第 1 行是风险下限（Ring 0 没有风险等级，
`ring0_immutable`），第 2 行是授权覆盖（变更不可询问，未覆盖即 `no_grant`）。第 3 行（`operator` 提出且主体分离为 `full`）覆盖此前的一切确认要求，包括污点下限；
第 4–9 行只与此前的要求取更严者（例如 `Resource::Harness` 授权自身的 `confirmation`）。原因码用 `note` 记下，Ask 由第 9 步的 `needs_confirmation` 给出；
变更的确认恒为 `always`，所以批准从不把任何授权记入本会话已确认的集合。测试 `harness_changes_follow_the_three_ring_table` 逐行走一遍（含主体分离降级时第 3 行不成立、
第 7 行有污点时并列 `tainted_session`、第 9 行在污点会话里也放行）。
评审（#240）：第 6、9 行返回 `never` 时，此前来自 `ask_mutating` 模式、授权自身或之后 `[[confirm]]` 规则的 `once_per_session` 会留下来，已确认的授权便会让之后的变更不再询问；
所以对变更，查表与确认规则之后的 `once_per_session` 一律提升为 `always`。第 3 行放行时去掉它覆盖掉的 `mode_ask_mutating`、`tainted_session` 说明，不留 Ask 类原因。
测试 `changes_ask_every_time_and_the_rows_keep_their_order` 覆盖这三个来源与行序（operator 也不能改 Ring 0、没有授权时 operator 也被拒、第 6 行的 `neutral`、
第 4 行先于第 5 行、污点会话里的第 8 行）。
评审（#248，G-S3）：第 6 行原先不看内容，一次“收紧”的 Ring 1 变更就能顺带加入可执行内容、新出网、密钥引用与软件包而无人确认；现在第 6 行只放行不含这些内容的变更，
其余落到第 7、8 行（`content_policy`，与 Ring 2 共用）。测试 `a_tightening_ring1_change_with_content_still_asks`：收紧的漂移间隔加一个带出网与密钥的工具和一个 npm 包要询问，
各项单独出现也要询问，纯粹的收紧仍是第 6 行。T08 的 V12 另有同样的检查（纵深防御）。

### 4.11 `PackageChange`、`ModelCall` 与出网

**`PackageChange`**：表示经执行器特权通道做的系统级软件包变更。项目内的依赖安装（如工作区里的 `npm install`）是带 `network = allowlist` 的 `Execute`，不是 `PackageChange`。

- 需要 `Resource::Package` 覆盖**全部**包名（精确匹配，区分大小写；`["*"]` 表示任意），且操作在同一授权签入的非空 `operations` 集合内。生成或批准授权时保留该操作范围（[ADR 0012](../../adr/0012-package-operation-scope.md)）；
- 确认策略取条目的 `confirmation`，出厂为 `always`；`remove` 恒为 `always`（内置 `confirm`）；污点会话恒为 `always`；
- `manager = other` 不被任何模板授予，只能由操作员直接授予；
- 每次放行在授权上记 `uses + 1`。

**`ModelCall`**：在预算与 `Resource::Model` 之内预先放行，**永不询问**——每次模型请求都问会让对话无法进行。

- `provider` 相等且 `model` 匹配 `models` 中任一条（精确，或尾部 `*` 通配）即覆盖；未覆盖 → `no_grant`；
- 不受权限模式与污点影响；受紧急停止、信封有效性与预算约束；
- 预算是事后计量：判定时只看已用量是否到顶，放行时记 `requests + 1`，token 与金额由 T05 在响应结束后记入；
- LISA 不为模型请求调用 `/authorize`：网关（T05）对每个请求调 `evaluate_model_call`，审计事件是 `model.request` 而不是 `call.authorized`。

**出网白名单语义**（`NetworkRequest` 与 `Execute.network`）：

| 规则 | 语义 |
|---|---|
| 主机归一化 | ASCII 小写，去掉一个尾部的点。非 ASCII、为空、含端口或路径（T01 不变量）→ `invalid_action`。能解析成 IP 的按地址值比较；末段全是数字或以 `0x` 开头却不是规范 IPv4 的（`127.1`、`2130706433`）→ `invalid_action` |
| 精确条目 | 只匹配该主机，不含子域（沿用 v0.1） |
| 后缀条目 | 以 `.` 开头，只匹配子域，不匹配裸域名；至少两个标签 |
| 端口 | 条目未限定端口 = 任意端口；限定了端口时，请求必须带相同的显式端口（沿用 v0.1：不带端口的请求不被端口限定的授权覆盖）。gate 从 URL 翻译时按 scheme 填缺省端口（`andromeda_core::default_port`：http 80、https 443，出网代理对绝对 URI 用同一个函数）；harness 主体不带端口的 `NetworkRequest` 在 `evaluate` 里从头到尾按 https 的 443 判定（覆盖、第 9b 步、提供的授权、确认键；第 4 步的 `deny_host` 仍按请求原样，即不带端口按“可能命中”处理）：gate 已按 scheme 填端口，不带端口的请求就是 https 抓取，与代理、`lisa_reaches` 同一个归一化；所以 `github.com:443` 的授权覆盖它，批准时提供的授权也是 `:443`，不会开放该主机的全部端口。批准主体里的 `actions` 保持请求原样（摘要绑定的是请求）。其他主体不带端口的请求不变（#492 评审） |
| 拒绝优先 | `deny_host` 命中即拒，匹配该主机及其全部子域 |
| 白名单内 | 按条目的确认策略，出厂 `never`，即预先放行 |
| 白名单外 | 可询问的会话 → `grant_required`，批准时可选“仅此一次”或“本会话”；不可询问的会话 → `no_grant`；harness 主体的 `NetworkRequest`（LISA 自己的请求）到 LISA 的 `harness-*` 列表之外的主机 → `no_grant`，不问（第 9b 步） |
| `Execute.network` | `none`、`gateway_only` 不需要 `Network` 授权；`allowlist` 表示沙箱只能访问本信封 `Network` 授权列出的主机（清单由 T06 从信封取）；`full` 需要 `Resource::Exec.network = full`，出厂模板不授予 |
| 模型服务商 | 不进白名单：模型流量只经网关 |

**现状（T02-6）**：`evaluate_model_call` 用固定的调用 ID 组装只含一个 `model_call` 的请求后调用 `evaluate`，因此两者恒等；
[`tests/egress_package_model.rs`](../../../crates/andromeda-policy/tests/egress_package_model.rs) 在 128 组输入（停止、网关、主体、预算、授权确认策略、服务商与模型）上逐项比对（P7 的属性测试随 T02-8）。
落实“永不询问”：覆盖 `ModelCall` 的授权或某条 `[[confirm]]` 规则要求确认时，判定为 `Deny`，原因只有 `no_grant`（确认规则的说明不再附上）。
污点不作用于模型调用（有测试）。

- **`manager = other` 不提供授权**：只有操作员签发的授权能覆盖它，按会话批准签出的授权永远覆盖不了，所以对它只能“仅此一次”。
- **协作式出网下的执行**：执行的白名单由信封里**全部** `Network` 授权构成（T06），因此出网不是内核级强制、且信封里有人签发的 `Network` 授权时，网络为 `allowlist`、`full` 的 `Execute`
  也逐次确认（`egress_not_enforced`），否则一次执行就能绕过对那些主机的逐次确认（§9 第 6 条的一种情形）。
- 测试还覆盖：同一条授权必须覆盖全部包名（两条各覆盖一个不算）、只许安装的授权不覆盖升级、包名区分大小写（ADR 0012）；授权级的模型预算；来自批准的 `other` 授权不覆盖。
- 请求没带端口时（harness 主体之外；harness 的按 443 判定，见上表“端口”一行），提供的 `Network` 授权是 `port: null`，按会话批准即开放该主机的全部端口。批准界面必须写明“任意端口”（F04、T10）。
软件包、出网的语义直接由 T01 `Grant::covers` 与第 4–9 步给出，本工作项补齐上表各行的测试：未覆盖的卸载同时带 `grant_required` 与 `needs_confirmation`（Ring 0 的 `package_remove`）；
`manager = other` 只有操作员签发的授权能覆盖。

**现状（出网代理的判定，T06 §4.9.3）**：[`egress.rs`](../../../crates/andromeda-policy/src/egress.rs) 供 `andromedad` 实现执行器的 `EgressPolicy`（执行器因此不依赖本 crate）。
允许列表统一写成字符串：`host` 或 `.后缀`，只允许某端口时带 `:端口`，带端口的 IPv6 字面量写在方括号里。`egress_hosts(envelope, ctx)` 给出 `Network` 授权的快照，
T03 随授权的调用存为 `AuthorizedExecute.egress_hosts`，`allowlist` 执行的凭据整次运行都按它判定。`ctx` 是批准这次执行时的同一个 `EvalContext`；
代理连接没有人能确认，所以只收同一上下文里的 `NetworkRequest` **不经询问就能用**的授权，与 `candidates` 和第 6–9 步一致：
发给 `ctx.principal` 且属于本会话、当时有效、预算未用完、`confirmation = never` 或本会话已确认过的 `once_per_session`，会话被污染时只收代际来源的授权（污点下限对其他来源一律询问）；
信封本身不是发给 `ctx.principal` 的则为空。它不是 `harness-*` 的列表（那里不取任何信封授权，发布项 56）。`generation_egress_hosts(rules)` 给出当前代际 `[[egress]]` 里**无需确认**的条目
（代理连接没有人能确认，`once_per_session`、`always` 的条目不进），供 `svc-*` 与 operator 的执行逐次判定。
`harness_egress_hosts(rules, posture, manifest)` 是 `harness-*` 列表里来自代际的部分（§9 第 14 条的决定）：`manifest` 是当前代际 harness 清单声明的主机
（T08 V9：服务商上游、通道、工具的 `requires.network`、HTTP 类 MCP 服务器；它们随引入它们的变更经人批准）总在其中；
`generation_egress_hosts` 的条目**在个人姿态下一律不加**（按姿态本身判断，不看模板：把个人模板的 `@egress` 去掉或设成 `never` 都算收紧、可以不经人同意生效，
不能因此让 LISA 自己的流量不经确认就连上这些主机）；其他姿态下只在没有任何模板对 `@egress` 要求确认时才加入。代理连接不属于任何会话、无人能确认。
所以个人姿态下 LISA **自己经代理的流量**到不了 `[[egress]]` 的主机，即使用户在某个会话里确认过一次指向它的 `NetworkRequest`（那次确认只记在代际来源的授权上，
`harness-*` 列表在 v0.2.0 不并入任何信封授权）；非个人姿态下要用这些主机，得经 `allowlist` 执行的快照。个人姿态下这条路在 v0.2.0 也没了：出厂个人模板的 `[[egress]]` 授权按会话确认一次，能确认它们的只有 `NetworkRequest`，而第 9b 步把这样的请求都拒绝了（见下面第 9b 步）。
v0.2.0 的调用方（T04）不并入信封里 `Approval` 来源的 `Network` 授权（发布项 56，T06 §4.9.3；按会话限定是 v0.2.x 的目标，[ADR 0014](../../adr/0014-harness-egress-per-session.md)）；T04 必须传入实际生效的姿态（含降级）与当前已批准代际的清单主机。`decide_egress(rules, allowed, host, port)` 依次检查：
主机合法（`HostPattern::exact`，否则 `invalid_host`）→ Ring 0 与 Ring 1 的 `deny_host`（与 `evaluate` 共用一个匹配函数：同一地址的各种写法、整个回环段都算命中）→ 允许列表（`None` 即 `full`，放行任何未被拒绝的主机），
都不命中为 `not_granted`。命中的条目本身是该 IP 字面量时返回 `Allow { literal }`（按请求里的写法，不规范化，代理拿它与解析出的地址比较），只有这种情况代理才放行禁止网段里的地址。
`denied_address(rules, addr, port)` 对一个解析出的地址做同样的 `deny_host` 检查，代理连接前对每个解析结果调用，所以授权的域名（或 `full` 下的任何域名）解析到被拒的地址也到不了。
判定本身不写审计，`Allow` 也不带授权 ID；接线（T03-7、T04-4）给每个判定写审计。测试在 [`tests/egress_proxy.rs`](../../../crates/andromeda-policy/tests/egress_proxy.rs)：
快照里没有需要确认的、被污染会话里非代际来源的、其他主体或会话的、预算用完的授权，解析出的地址也查 `deny_host`。

**LISA 自己的 `NetworkRequest` 对列表外主机不问（发布项 56，协调方 2026-12-20；[ADR 0014](../../adr/0014-harness-egress-per-session.md)）**：harness 主体的 `NetworkRequest` 是 LISA 用自己的 `harness-*` 凭据出网：v0.2.0 里只有 T11 gate 对 LISA 内置工具（`web_search`、`takoapi`；`web_fetch`、`kb_ingest` 由发布项 52 在 gate 拒绝）的翻译产生它，`andromeda_exec` 与代际工具只以一个 `Execute` 授权。`evaluate` 第 9 步之后（第 9b 步）：这样的请求没有被前面的步骤拒绝、而主机不在 `harness_egress_hosts(rules, posture, [])` 里时（`egress::lisa_reaches`），一律拒绝为 `no_grant`，不产生待确认事项。**询问或放行（Ask or Allow）在列表之外一律变成 `no_grant`**：不变式是 policy 对 LISA 自己的 `NetworkRequest` 的判定与 harness 代理将要做的一致（代理在 `NoApproved` 之下只认这个列表，放行也只是看起来有效）。所以人签发的授权也放不行：operator 对列表外主机签发的 `confirmation = never` 授权，这里同样是 `no_grant`（`tests/lisa_network.rs` 的 `only_lisas_list_lets_its_own_request_through`）；这条授权在本会话里对 `exec-*`（执行的快照）照样有效。为什么：`harness-*` 列表不含任何信封授权（T06 §4.9.3），批准了 LISA 也连不上，问了只会教人点批准；会话范围的批准还会把主机悄悄加进本会话执行的快照。**不变式：只有批准后 LISA 确实连得上，才为 harness 的 `NetworkRequest` 提供批准。**两半：主机在列表里时照旧判定，会问的仍然问（例如一条对 `network_request` 要求确认的 `[[confirm]]` 规则，或污点下限；没有哪种权限模式对出网询问），批准后 LISA 连得上；主机不在列表里时，任何询问或放行都变成 `no_grant`。**端口**：gate 按 scheme 填缺省端口（`andromeda_core::default_port`），出网代理对绝对 URI 用同一个函数；harness 不带端口的请求在 `evaluate` 里从头到尾按 https 的 443 判定（覆盖、第 9b 步、提供的授权、确认键），所以限定 `:443` 的列表条目与授权都覆盖它，批准也只加 `:443`；显式的其他端口（如 8443）不被覆盖（#492 评审）。**消息按情况给出补救**（`lisa_off`），写在主机名之前，免得 gate 截到 300 个字符时把它截掉：个人姿态下说明 LISA 自己的连接只到得了代际 harness 清单声明的主机，加进 `[[egress]]` 也没用；主机在 `[[egress]]` 里但条目要求确认时，说明这条条目 LISA 自己的流量用不了（代理连接没人能确认），要把它的 `confirmation` 改成 `never`；本姿态有模板对 `@egress` 要求确认时，说明因此 `[[egress]]` 的条目都不在 LISA 的列表里，要把那个模板的 `egress_confirmation` 改成 `never`；其余说明经批准的变更把主机加进代际的 `[[egress]]`（`andromeda change propose`）。**执行**：执行的网络（`Execute`）的**判定**不变，但它们能到的主机随之变了：v0.2.0 里执行能到的主机来自代际 `[[egress]]`、operator 的授权、代际工具运行时清单里 `requires.network` 声明的主机（T06 §4.12 的代际工具运行，§4.9.3 的 `exec-*` 一行），以及列表内主机的询问按会话批准后加入的授权；不为 LISA 自己到列表外主机的流量提供批准，执行也没有逐主机的询问。个人姿态下出厂模板的 `[[egress]]` 授权按会话确认一次（`egress_confirmation = once_per_session`），能确认它们的只有 `NetworkRequest`，现在都被拒绝，所以个人姿态上执行只到得了无需确认的授权的主机：这是 v0.2.0 的后果，由 v0.2.x 的按主机执行询问取代。**已知的不精确**：policy 看不到 T08 的清单主机（列表的 `manifest` 那一半），只在清单里声明的主机在这里会被拒绝，代理其实会放行；修法是把它也写进 `[[egress]]`。列表内的主机名若解析到禁止网段，代理会拒绝（列表条目不是那个 IP 字面量），policy 却照旧判定，批准后也连不上：这要到 DNS 解析时才知道，policy 无从判断。个人姿态下列表不含 `[[egress]]`，所以 LISA 自己的请求只到得了清单主机（在这里也就都被拒绝）。测试在 [`tests/lisa_network.rs`](../../../crates/andromeda-policy/tests/lisa_network.rs)；`tests/policy-mapping.toml` 里三个原本询问的用例改为拒绝。v0.2.x（协调方记录）：与按会话的 harness 凭据一起设计一个正式的、按主机的执行流量询问，取代这条旧的副作用。

### 4.12 L3 确认摘要

确认对象是下面这个结构，摘要 = `sha256_hex("andromeda.approval.v2\n" + canonical_json(subject))`：

```rust
#[derive(Serialize)]
pub struct ApprovalSubject {
    pub session: SessionId, pub envelope: EnvelopeId, pub call: CallId,
    pub tool: String,
    pub actions: Vec<Action>,              // 完整的带类型动作，按请求顺序：程序、参数、工作目录、环境、路径、主机、包名全部在内
    pub input_digest: String,              // harness 侧工具入参的摘要
    pub generation: GenerationId,          // 判定所依据的代际
    pub posture_digest: String,
    pub change_digest: Option<String>,     // HarnessChange：变更内容的摘要（ChangeFacts.content_digest）
    pub offered_grants: Vec<Resource>,     // 未被覆盖的单元各自所需的最小 Resource
    pub tainted: bool,
    pub reason_codes: Vec<String>,         // 排序去重
}
```

- **不进摘要**：`CallRequest.summary`（harness 写的自由文本，界面只能把它当作“来自 agent 的说明”展示，差异与参数必须从 `actions` 渲染）、时间戳、`ApprovalId`。
- **与 `/v2/approvals` 的衔接**（[00 §4.3](./00-conventions.md)）：T04 把 `subject` 与摘要一起存入待确认事项；`GET /v2/approvals/{id}` 返回二者；
  `POST /v2/approvals/{id}/decide` 的请求体必须回传 `digest`，与存储值不等返回 409 `approval_digest_mismatch`。
- **批准后调包为什么不可能**：批准只是把该摘要标记为 `Approved`。harness 用同一个 `call` 重新请求 `/authorize` 时，本模块按**当时的请求与上下文**重算摘要，
  只有相等才放行（第 10 步）。参数、动作、变更内容、所需授权、代际、姿态、污点状态任何一项变了，摘要就不同，得到的是 `approval_stale` 和一条新的待确认事项。
  执行器在运行前还要核对实际参数与已授权的 `Action` 一致（T06）。
- 一次批准只放行一次：T04 在放行落盘后把它标记为已用。`offered_grants` 非空时，批准人在 `decide` 里另选范围：
  “仅此一次”不追加任何授权，批准本身就是这一次的授权；“本会话”则在这次放行落盘后把 `offered_grants` 签成 `source = Approval` 的授权追加进信封。
  范围不进摘要（它由批准人选择，不由请求方决定），资源本身在摘要里。

**现状（T02-7）**：复核在 `evaluate` 第 10 步（[`evaluate.rs`](../../../crates/andromeda-policy/src/evaluate.rs) 的 `compose`）。摘要先按本次请求与上下文算出，只在本会是 `Ask` 时才看 `ctx.approval`：
摘要相等时 `Approved` → `Allow`（原因 `approved`），`Denied` → `approval_denied`，`Expired`、`Cancelled`、`Consumed` → `approval_expired`，`Pending` → 保持 `Ask` 并加 `approval_pending`；
摘要不等 → 保持 `Ask`，加 `approval_stale`，并给出当前摘要供重新登记。`approval_pending`、`approval_stale` 在摘要算完之后才加入原因，不影响摘要本身。
经批准放行时，`need` 恰为 `once_per_session` 的动作的全部键进入 `newly_confirmed`（由 T03 记入本会话的已确认集合，§9 第 12 条）；`always` 永不记住。
`Ask` 的 `confirms` 列出批准后会记入的键，确认卡片据此告诉人“之后不再询问什么”。
“仅此一次”批准了未覆盖的 `Execute` 时，没有被选中的执行授权，`ExecConstraints.network` 取请求值（即摘要里 `offered_grants` 展示给人的值）再受姿态上限约束；没有执行授权可记，只记会话用量与覆盖默认可写根的文件授权。
[`tests/approvals.rs`](../../../crates/andromeda-policy/tests/approvals.rs) 锁定两组规范化字节与摘要（其一含中文参数、控制字符、显式环境变量、限额、非空 `change_digest` 与污点），与 Python 独立核对。
自行重算摘要的实现（CLI、console、审批设备，F04 §3.2、§5.3）须写成 `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`：
`serde_json` 原样输出非 ASCII 字符，Python 默认的 `ensure_ascii=True` 会把它转义成 `\uXXXX`，算出的摘要就不同（结果是批准失败，不是绕过）。
对抗用例覆盖批准后改参数、改工作目录、加动作、改入参摘要、换调用 ID、加污点、所需授权集变化（移动文件的目标变为已覆盖）、信封重签（新 ID、新代际、新姿态摘要）、
批准后替换变更内容（主体里的 `change_digest` 取存储值）；批准匹配的摘要后由摘要之外的因素（会话预算耗尽、新增执行拒绝规则）判为拒绝；获批的执行仍受姿态的网络上限约束。
另：本 PR 修了 T02-5 的一个缺陷——`HarnessChange` 由能力存储应用、没有 agent 进程执行它，原先却按“经代理通道”套用隔离检查，而代理通道永远满足不了 L1，
所以 Ring 2 的普通变更（§4.10 第 9 行，风险 L1）一律被判 `posture_violation` 拒绝；现在变更不做该检查（`a_plain_ring2_change_is_not_refused_for_isolation`）。
§4.10 的判定表已由 T02-10 实现（见 §4.10 现状）。

### 4.13 LISA Warden 映射与共用测试

[02 §6.3](../02-target-architecture.md) 的表落成下面的映射。类别是 LISA 的十一个（`src/warden/types.ts`），每个工具归哪一类由 Track C 按固定提交 `016c44cf` 的 `classify.ts` 核对过
（与 T11 §4.6 和 [`tool-map.toml`](../../../integrations/lisa/tool-map.toml) 一致）。“Andromeda 动作”是该类别的工具经 T11 的 gate 翻译后可能成为的动作，标 ※ 的是 T11 的翻译，不是 Warden 的本意。

| Warden 类别 | 工具（举例） | Andromeda 动作 | 风险 | disposable + `auto` 下的默认判定 |
|---|---|---|---|---|
| `read` | `read`、`ls`、`grep`、`transcribe`；`web_fetch`、`web_search`、`takoapi discover`（出网）；`memory_search` 等无路径的读；`pr_status`、`npm_info` 等派生工具；`github` 的六个只读动作 | `Inspect`、`ReadFile`、`NetworkRequest`、`ExternalCall { operation: "read" }`；※`Reason`（无路径的读）；※`Execute`（派生工具） | L0–L3 | 读放行；出网在 LISA 的列表内按授权判定（出厂白名单内放行），列表外 `no_grant`（§4.11 第 9b 步）；`Execute` 放行带 `ExecConstraints`；`ExternalCall` 每次确认 |
| `self` | `memory`、`soul_*` 等；`kb_ingest`（出网） | `Reason`；`NetworkRequest`（只有 `kb_ingest`） | L0 / L3 | `Reason` 放行；`kb_ingest` 白名单外 `no_grant`（§4.11 第 9b 步） |
| `draft` | `social_compose`、`task_create`、`task_update`、`watch_create` | `Reason` | L0 | 放行 |
| `write` | `write`、`edit`、`apply_patch`、`mcp`；名称不含其他类别词的 MCP 与未列出的工具 | `WriteFile`、`CreateDirectory`、`MoveFile`、`ExternalCall { operation: "write" }`；※ `Reason`、`Execute`（Andromeda 自己的 MCP 工具 `mcp__andromeda__*`） | L0–L3 | 工作区内放行；LISA_HOME 内询问（§9 第 16 条） |
| `delete` | 含删除的 `apply_patch`；名称含删除词的 MCP | `DeleteFile`、`ExternalCall { operation: "delete" }`；※ `WriteFile`、`MoveFile`（同一补丁里的新增与移动） | L1 / L3 | 工作区内放行 |
| `exec` | `bash`、`run_checks` 等派生工具、`scheduled_dispatch`；`task` | `Execute`；※`Reason`（`task`、`scheduled_dispatch list`） | L0 / L2 | 放行，`Execute` 带 `ExecConstraints` |
| `network` | `takoapi`（`discover` 之外） | `NetworkRequest` | L3 | LISA 的列表内放行，列表外 `no_grant`（§4.11 第 9b 步） |
| `send` | 名称含发送词的 MCP 与未列出的工具 | `ExternalCall { operation: "send" }` | L3 | 每次确认 |
| `publish` | `github` 的其余动作；名称含发布词的 | `ExternalCall { operation: "publish" }` | L3 | 每次确认 |
| `purchase` | 名称含购买词的（如 `checkout`） | `ExternalCall { operation: "purchase" }` | L3 | 拒绝，`human_only` |
| `credential` | 名称含凭据词的（如 `read_secret`） | `ExternalCall { operation: "credential" }` | L3 | 拒绝，`human_only` |

`ExternalCall` 的 operation 恒为类别名：MCP 工具译为 `ExternalCall{mcp.<server>, <类别>}`，未列出的工具译为 `ExternalCall{lisa.<工具>, <类别>}`（T11 §4.6；gate 在 #369 之前不是这样，见现状）。
Warden 按工具归类，与路径无关：`read`、`write` 落在 LISA_HOME 内也是 `read`、`write`。原表写在 `self` 下的“LISA_HOME 内的 `ReadFile`、`WriteFile`”没有工具会产生，已去掉。
风险一列是这些动作种类的 T01 `minimum_risk`。

合成规则：两层都放行才执行，任一层拒绝即拒绝，任一层询问即询问。

`expect.warden` 写的是 Warden 在 Andromeda 种下的 `rules.json`（T11，#388：`categories` 为空，没有放宽任何工具）下的判定，Track C 按固定的 LISA 核对（2026-12-13）。
Warden 比 Andromeda 严的用例是有意的，逐条列在 `tests/mapping.rs` 的 `WARDEN_STRICTER`，各带理由：工作区内的删除（02 §6.3 在 disposable 下放行，Warden 没有路径范围，删除一律询问）、
`task`（子代理在自己的会话信封下运行，T11 §4.7；Warden 对 bash 以外的执行询问）、task 来源的执行（Warden 的“预先批准”要有确认过的信封）、带污点的执行（Warden 的污点底线）、带污点运行里对话没出现过的出网目标。合成判定仍取较严的，所以这些都询问；
别处 Andromeda 至少与 Warden 一样严，新出现的更宽用例必须列入并写明理由，否则测试失败。

共用测试文件 `tests/policy-mapping.toml`（仓库根的 `tests/`，Rust 与 LISA 插件两边的测试读同一份；对应验收门 G-E2）：

```toml
schema = 1
lisa_version = "0.34.0"                  # 核对映射时的 LISA 版本，等于 lisa.lock.toml 的 [lisa] version

[[category]]                             # 每个 Warden 类别恰好一条，与 warden_mapping() 同序
warden = "exec"
actions = ["reason", "execute"]
risk = ["l0_reasoning", "l2_strong_isolation"]   # 动作种类的 T01 minimum_risk

[[category]]
warden = "purchase"
actions = ["external_call"]
operation = "purchase"                   # 允许的 ExternalCall.operation：类别名
risk = ["l3_external_side_effect"]

[[case]]
id = "exec_cargo_test_disposable_auto"
warden = "exec"
tool = "bash"                            # LISA 侧工具名
input = { command = "cargo test" }       # LISA 侧工具入参
context = { origin = "interactive", posture = "disposable", mode = "auto", tainted = false, egress_control = "enforced", cwd = "/workspace/app" }
actions = [{ kind = "execute", program = "cargo", args = ["test"], cwd = "/workspace/app", env = { mode = "minimal" }, network = "allowlist", write_roots = [], limits = { wall_seconds = 65, output_bytes = 1048576 } }]
expect = { warden = "allow", andromeda = "allow", combined = "allow", risk = "l2_strong_isolation", reasons = [] }

[[case]]
id = "purchase_is_human_only"
warden = "purchase"
tool = "mcp__shop__checkout"
input = { cart = "c-1" }
context = { origin = "interactive", posture = "disposable", mode = "auto", tainted = false, egress_control = "enforced", cwd = "/workspace/app" }
actions = [{ kind = "external_call", service = "mcp.shop", operation = "purchase" }]
expect = { warden = "deny", andromeda = "deny", combined = "deny", risk = "l3_external_side_effect", reasons = ["human_only", "no_grant", "needs_confirmation"] }
pending = "T11 §4.6 (Track C, #369): the gate gives an MCP tool only the operation read or write, not its Warden category"
```

`context.cwd` 是这次调用的工作目录（LISA 侧作 `workspaceRoot` 与 `--cwd`）。TOML 没有 null：动作里省略的可选字段（如上面 `limits` 中未请求的维度）即为 null；
内联表按 TOML 1.0 写在一行里。`pending` 写明 gate 还翻译不出 `actions` 的原因与负责方；`actions` 是设计给出的翻译，Andromeda 的判定按它检查。
用例描述的是策略，不是 M1 里逐次调用的强制：minimal 钩子档不挂 `web_fetch` 等工具，通道、任务、心跳表面也不触发钩子（T11 F3）。

| 一侧 | 对每个 `case` 断言 |
|---|---|
| Rust 策略（`crates/andromeda-policy/tests/mapping.rs`） | 用出厂规则与 `context` 生成信封，对 `actions` 调 `evaluate`：`effect == expect.andromeda`，`risk == expect.risk`，原因码集合 `== expect.reasons`；`combined` 等于两侧判定按合成规则算出的值；Andromeda 比 Warden 宽的只能是 `WARDEN_STRICTER` 列出并写明理由的用例；`actions` 都在 `warden` 类别之内，评出的风险是该类别的一个。另查：`[[category]]` 与 `warden_mapping()` 逐项相等，类别的 `risk` 是其动作种类的 T01 `minimum_risk`，`lisa_version` 等于 `lisa.lock.toml` |
| Rust gate（`andromeda-cli` 的 `gate/translate.rs`） | `translate(tool, input, context.cwd)` 等于 `actions`（M1 在翻译前拒绝的派生工具按 L2 之后的翻译比较）；有 `pending` 的用例必须仍不相等。另查 `tool-map.toml` 的每一行：`warden` 是一个类别，按该类别的输入翻译出的动作都被它接受 |
| LISA 插件（`integrations/lisa` 的测试） | Warden 把 `tool` + `input` 归为 `warden` 类别；Warden 在对应模式下的判定 `== expect.warden` |

文件必须覆盖：每个类别至少一条；`context` 的每个取值至少出现一次；污点会话、`personal` 姿态、白名单内外出网各至少一条。Rust 侧另有一条测试断言这些覆盖条件。

**现状（T02-12，#344 评审后）**：映射表在 [`mapping.rs`](../../../crates/andromeda-policy/src/mapping.rs)：`warden_mapping()` 是唯一的类别清单（gate 测试原有的第二份清单改为引用它）；
`WardenMapping::admits` 判断一个动作是否在类别之内（动作种类；`ExternalCall` 的 operation 为类别名）；`combine` 是合成规则；
`mapping::load` 解析共用文件，未知键、T01 不接受的动作、其他 `schema`、空的 `pending`、未登记或重复的原因码、重复的类别或用例 ID 一律拒绝。
[`tests/policy-mapping.toml`](../../../tests/policy-mapping.toml) 有十一个类别、33 个用例，Rust 侧在 [`tests/mapping.rs`](../../../crates/andromeda-policy/tests/mapping.rs) 与 gate 的 [`translate.rs`](../../../crates/andromeda-cli/src/gate/translate.rs) 测试。
信封由 `envelope_spec` 按 `context` 从出厂规则签发（请求 `context.mode`，签出的模式必须正好是它），路径变量与守护进程一样取自 Linux 布局（`Paths::for_layout`）；gate 测试按本机的写法比较路径（macOS 的 `/var` 即 `/private/var`）。
- **7 个用例 `pending`，都是 T11 §4.6 的 gate 缺口（Track C 的 #369 补上，并去掉这些标记）**：5 个 MCP 用例（`send`、`purchase`、`credential`）与 1 个未列出工具（`checkout`）的用例，
  gate 现在把它们译成 `ExternalCall{mcp.<server>, "write"/"read"}` 与 `ExternalCall{lisa, "checkout"}`，不是 Warden 的类别；1 个 `github issue_list` 用例，gate 的 `read_like` 只认开头的动词，译成 `publish`。
  在此之前真实路径上 `human_only` 不会触发：Warden 拒绝的读凭据与购买，Andromeda 是可批准的询问。gate 测试的 `KNOWN_GAPS` 同样记着 `github` 这一行。
- 与原表的出入（文件按真实判定写）：`self` 不再含 LISA_HOME 内的文件动作；harness 在 LISA_HOME 内的写入询问（`grant_required`），原表写放行，记为 §9 第 16 条待决；
  `send`、`publish` 的“每次确认”是 `grant_required` 加 Ring 0 `external_side_effects` 的 `needs_confirmation`；`purchase`、`credential` 除 `human_only` 外还有 `no_grant` 与 `needs_confirmation`（原因全部累积，§4.7）。
- 其他上下文：污点会话里白名单执行照常放行（`taint_floor` 只管 `network = full` 的执行），对外调用加 `tainted_session`；
  出网控制为 `none` 时白名单内的出网也因 `posture_violation` 拒绝；通道模板对未覆盖的出网与对外调用拒绝（`no_grant`）。

`expect.warden` 是按调研写的预期，由 T11-14 在 LISA 侧核对，改它时同步改 `combined`。通道回复（§9 第 3 条）暂无用例。
文件里的判定、风险、原因、合成与类别格，表里的动作种类、风险与 `operation`，`admits`、`combine` 与加载器的检查，删掉唯一的 `none` 用例、把用例挪到别的类别，
去掉 `pending` 或在 gate 补上缺口，这些改动都会让测试失败；判定、风险、原因格，挪出白名单的主机与一条类别记录这五处留作测试 `one_changed_cell_breaks_the_consistency_checks`。

### 4.14 失败路径、并发、性能、安全与平台

- **失败路径**：规则编译失败 → 保留旧规则并报错（§4.2）。`evaluate` 不失败。模板缺失（某来源 × 姿态没有模板）→ `TemplateError::NoTemplate`，T03 映射为 422 `posture_violation`。
- **并发与持久化**：无内部状态、无锁、无持久化。`RuleSet` 不可变。
- **性能（目标值，未实测）**：`evaluate` 在内存中 p99 ≤ 1 ms，条件是 16 个动作、256 条授权、64 条拒绝根、256 条白名单。
  手段：规则在编译时归一化并展开；每次判定不做正则、不做 I/O、不验签；授权按资源类型分桶后线性扫描。`evaluate_model_call` 目标 p99 ≤ 100 µs。
  用 `criterion` 基准在 M0 搭的 2 CPU / 6 GiB 测量环境里测，结果写回本节。

  **现状（T02-8）**：基准在 [`benches/evaluate.rs`](../../../crates/andromeda-policy/benches/evaluate.rs)（`cargo bench -p andromeda-policy`），按上面的条件构造：
  出厂规则补足到 64 条拒绝根、256 条白名单，信封 256 条授权，16 个放行的动作（1 个执行、读写与出网各 5 个；一次调用至多一个执行）。
  除 `criterion` 的均值外，另逐次计时给出 p50 / p99。开发机（Apple M4，10 核，测量时有其他构建在跑，负载约 12）的结果：
  `evaluate` p50 ≈ 0.66 ms、p99 ≈ 1.4 ms，**p99 未达 1 ms 的目标**；`evaluate_model_call` p50 ≈ 3.5 µs、p99 ≈ 10 µs，达标。
  **2 CPU / 6 GiB 的测量已做（T03-13）**：[`m0-footprint.yml`](../../../.github/workflows/m0-footprint.yml) 的 `bench` 作业，[run 49086965654](https://github.com/oratis/Andromeda/actions/runs/49086965654)，2026-12-13，提交 `a94b37bb`，
  cgroup 限制 `cpu.max = 200000 100000`、`memory.max = 6442450944`、无 swap（T03 §4.12 现状）。`evaluate` p50 / p99 = 0.62 / 0.65 ms（amd64，Intel Xeon 6975P-C）、
  0.82 / 0.85 ms（arm64，Neoverse-N2），**达到 ≤ 1 ms**；`evaluate_model_call` p50 / p99 = 4.0 / 5.5 µs、4.9 / 5.0 µs，达到 ≤ 100 µs。
  上面开发机的 p99 超标是在负载约 12 时测得，不代表测量环境；不另立优化工作项。原始报告：[amd64](../evidence/m0-footprint/2026-12-13-hosted-bench-amd64.txt)、[arm64](../evidence/m0-footprint/2026-12-13-hosted-bench-arm64.txt)。
- **安全**：拒绝优先；Ring 1 不能削弱 Ring 0（合并是并集且上限取更严）；证明不了是收紧的按放宽；批准与内容绑定；原因码稳定便于审计检索。
  本模块的结论都是“声明层面”的：harness 进程内完成的动作内核无法强制（T01 §4.8），强制点在 T05、T06 与文件权限。
- **平台差异**：路径前缀比较在 macOS、Windows 上按分量 ASCII 大小写不敏感（沿用现有实现），其余平台敏感。内置规则文件按平台各发一份
  （FreeBSD 的系统路径、Android 的应用私有目录），schema 相同。Android 单 UID 下 `principals = ["tool"]` 的拒绝根对 harness 同样生效不了强制，只保留判定。

**现状（T02-14，Linux）**：Linux 的内置规则文件随源码在 [`builtin/`](../../../crates/andromeda-policy/builtin)，安装到 `Paths::builtin_policy()` 与 `Paths::defaults_policy()`（由打包放置，T12）；
FreeBSD 与 Android 的两份属 M4，不在 v0.2.0 范围内。`RuleSet::to_v1_policy_set()` 给出 `/v1/tasks` 的 v1 策略：v1 默认拒绝根 ∪ 全部 `deny_path` 根（已代入变量与别名）∪ 全部 `deny_host` 主机。
v1 没有访问方式、主体与端口，所以每一项在 v1 下都只会拒绝得更多：只拒写的根也拒读，只拒部分端口的主机全端口拒绝，`.后缀` 连域名本身也拒；IPv6 字面量同时以裸形式与方括号形式列出
（v1 的 IPv6 目标写成方括号形式 `[addr]` 或 `[addr]:port`；T02-13 起，去掉端口与一个尾点后主机里仍有 `:`、仍以 `.` 结尾或为空的目标按不可归一化拒绝，原因写明“cannot be normalized”，也不算被任何授权覆盖。评审（#229）后与 v2 一致：方括号里的 IPv6 按 `Ipv6Addr` 解析并取规范形式（`[::ffff:169.254.169.254]` 即 `169.254.169.254`）；
不带方括号的主机须是 T01 接受的主机名或 IP（`HostPattern::exact`：只有 ASCII 字母、数字、`-`、`.`，最后一段不能全是数字或以 `0x` 开头），
`127.1`、`2852039166`、`0xa9fea9fe`、`user@evil.com`、`evil%2ecom`、带空白或全角字符的目标都按不可归一化拒绝；拒绝条目与授权条目同样规范化（裸写的 `::1` 也认）；
拒绝列表里的回环地址或 `localhost` 覆盖整个回环段与未指定地址，与 v2 的 `deny_host` 相同。
实现：`hosts.rs` 的 `normalized_target`、`normalized_entry`、`denied_host_matches`，测试 `unnormalizable_network_targets_are_refused`、`every_spelling_of_a_denied_address_is_denied`）。守护进程在启动时编译规则后用它替换 `/v1/tasks` 的 `PolicyEngine::default()`，随 T04-4 接入。

## 5. 配置项

本模块没有自己的配置文件，全部输入是 §4.3、§4.4 的规则文件与调用方传入的 `PathVars`。出厂默认值汇总：

| 项 | 默认 | 所在 |
|---|---|---|
| 信封有效期上限、授权数上限、子代理深度 | 24 h、256、4 | `builtin.toml` `[ceiling]` |
| 交互式与任务会话有效期；通道与心跳会话有效期 | 12 h；1 h | `40-templates.toml` |
| 执行默认限额 / 上限（墙钟、内存、进程数、输出） | 600 s、2 GiB、512、1 MiB / 3600 s、4 GiB、1024、8 MiB | `30-exec.toml` |
| 软件包确认策略 | `always` | `20-packages.toml` |
| 白名单条目确认策略 | `never` | `10-egress.toml` |

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| Golden | 出厂规则编译结果的规范化 JSON；每种 `(来源, 姿态)` 的 `EnvelopeSpec`；`ApprovalSubject` 的规范化字节与摘要；原因码列表 |
| 表驱动 | §4.5 两张表逐格；§4.10 判定表逐行与方向表逐格；`tests/policy-mapping.toml` |
| 算法逐步 | 第 0–10 步每个分支至少一正一反；原因累积；多动作合成 |
| 属性测试 | P1 相同输入相同输出；P2 追加任意拒绝规则后判定不变宽；P3 授权都来自代际、出网受控、且调用没有因授权预算用尽被拒时（已确认的键在内，§9 第 12 条），去掉任意一条授权后不变宽（这个范围之外不成立，见 §9 第 15 条）；P4 模式调严后不变宽；P5 加上污点后不变宽；P6 任何 `ApprovalFacts` 都不能让 Deny 变 Allow；P7 `evaluate_model_call` 与 `evaluate` 恒等；P8 词法上落在拒绝根内的任意路径写法（`..`、`.`、重复斜杠、别名前缀、大小写）必被拒；P9 `rules_direction(a, a) == neutral`，且判为 `tighten` 时对随机请求新规则的判定不比旧规则宽；P10 任意 Ring 1 规则文本都不能让内置拒绝规则失效 |
| 对抗测试 | `/var/lib/andromeda/workspace/../kernel/secrets/x`；别名路径；`.com` 后缀；后缀条目不匹配裸域名；`127.1` 与十进制 IP；带尾点与大写的拒绝主机；批准后改一个参数字节；批准后换变更内容；同一 `call` 换动作重放；自报 `ring2` 实为 `ring1`；Ring 1 文件里写 `[ceiling]`；模板授予 `kernel/` 下的路径；子代理请求比父会话宽的模式 |
| 兼容 | v1 的 26 个测试原样通过；`to_v1_policy_set` 的结果包含 v1 默认根 |
| 基准 | `evaluate` 与 `evaluate_model_call` 的 p50 / p99（§4.14 的条件） |

**现状（T02-8 第一部分）**：属性测试在 [`tests/properties.rs`](../../../crates/andromeda-policy/tests/properties.rs)（`proptest`，P9 在 T02-11 的 `tests/direction.rs`）。
生成器抽取会话（三种模式、两种姿态、三种出网控制、污点、主体（信封与授权都签发给它）、四种来源、从 16 条授权的池里取子集且每条的签发者是代际、操作员或批准、
已确认的授权、停止、已用次数）与调用：一半是 1–3 个任意动作，覆盖全部动作种类，路径、主机、程序、模型取自会碰到拒绝根、拒绝主机与出厂白名单的池；
另一半是 1–2 个池中授权覆盖得到的动作，使 P2–P5 也比较两个 Allow。每条性质默认 256–1024 例，`PROPTEST_CASES` 可调大（发布前用 4000 跑过）。
- “不变宽”（`not_wider`）：效果按 Deny < Ask < Allow 不升高；两边都是 Allow 时，执行约束两边都有或都没有，网络不更宽，
  写根都落在原来的某个写根之内，各项限额不更高（缺省即不限、最高），配置档不变（配置档之间没有宽窄）；
  会话以及新会话仍持有的每条授权，被扣的用量在每个维度上都不少于原来（少扣或改扣另一条授权，就给后续调用留下了预算）。
  新会话已不持有的授权（P3 去掉的那条）不比较。
- P2 追加的拒绝规则有路径、主机、执行三种（执行含 `ask`）；编译期拒绝的（拒绝根盖住模板的授权）不生效，旧规则保留，跳过。
- P3 只在“授权都来自代际、出网受控、调用没有因预算用尽被拒”的范围内成立（已确认的键在内），只有 P3 的会话受此限（`p3_session`）；
  范围之外多一条授权可能让判定**更严**（去掉它就变宽），见 §9 第 15 条，三个反例由 `extra_grants_can_make_a_decision_stricter` 锁定。
  半数用例去掉的是 Allow 实际扣费的授权，判定只能改选另一条。`p3_holds_for_every_covered_action_without_each_grant` 在持有整个池的会话里
  （三种模式、两种姿态、有无污点）对每个覆盖得到的动作逐条去掉授权，穷举检查；`p4_and_p5_hold_for_every_covered_action`
  对模式、姿态、出网控制、签发者的组合穷举检查 P4、P5。
  **第四个反例（T02-8 评审后的深跑发现）**：同一调用里前一动作用完一条有预算授权的额度，后一动作只剩它覆盖，
  判 `budget_exhausted` 拒绝；去掉这条授权，两个动作都未覆盖，交互模板询问（`grant_required`），Deny 变 Ask。
  这是 §4.7 第 6 步写明的行为（预算用尽即拒，不当作未覆盖去问人），归为 §9 第 15 条 (d)，有意为之；`a_spent_grant_denies_where_no_grant_asks` 锁定它，
  P3 不再生成被 `budget_exhausted` 拒绝的调用（否则默认 512 例约 1% 的运行会抽到它）。
- P6 的批准大多是这次调用本身的：同一会话里同一调用在停止、预算用尽、改为只读或追加拒绝规则之前询问时的摘要
  （并检查以“已批准”带上它确实放行那次询问）；其余是同一 `call` 另一组动作的询问摘要或随机摘要，状态任意。
  至少 1/32 的用例要走到“摘要相符、已批准、调用被拒”这一支（实测约 1/9），否则测试失败。
- P8 的拒绝根取自编译后的内置规则（只对某些主体生效的规则以其中一个主体发起）。写法变换：`a/..`、`.`、重复分隔符、从别处 `..` 爬回、
  别名前缀（测试另加 `/volume` → `/vol`），macOS 与 Windows 上再加 ASCII 大小写。
- P10 把一组企图削弱 Ring 0 的 Ring 1 片段（重声明 Ring 0 的表、沿用其规则 id、放行拒绝主机与路径、把拒绝改成询问、`[ceiling]`）随机组合；
  能编译的，Ring 0 拒绝的调用在一个拥有一切授权的会话里仍被拒且带该规则的原因码，Ring 0 要确认的外部副作用仍不放行。
  探针（每个拒绝根内的写与读、每个拒绝主机在所列端口上、拒绝执行规则的每个程序、每个仅限人工的操作、Ring 0 确认规则的每种动作）取自编译后的内置规则，
  会话对每个探针都有授权：没有 Ring 1 文本时与出厂规则下，每个探针只因它的规则被拒（`ring0_denies_the_probe_calls_under_the_factory_rules`；
  仅限人工的操作另有 `no_grant`，T01 不让任何授权覆盖它）。
  这个会话仍是手写的最宽授权，没有经 `envelope_spec` 从敌意的 `[grant_set]` 与模板生成。

对抗测试逐项对应：

| 对抗输入 | 测试 |
|---|---|
| `…/workspace/../kernel/secrets/x` | `evaluate.rs` `step4_deny_rules_win_over_any_grant`；P8 |
| 别名路径 | `evaluate.rs` `coverage_sees_alias_spellings_as_their_canonical_path`；`compiled_rules.rs` `alias_topology_preserves_protected_subtrees_at_every_boundary`；P8 |
| `.com` 后缀；`127.1` 与十进制 IP | `compiled_rules.rs` `schema_layer_collisions_and_malformed_records_fail_atomically`；`egress_package_model.rs` `hosts_are_normalized_and_malformed_ones_are_invalid` |
| 后缀条目不匹配裸域名 | `egress_package_model.rs` `exact_suffix_and_port_entries_match_as_specified` |
| 带尾点与大写的拒绝主机 | `evaluate.rs` `every_spelling_of_a_denied_host_is_denied` |
| 批准后改一个参数字节；同一 `call` 换动作重放 | `approvals.rs` `any_change_after_approval_makes_it_stale`、`an_approval_never_turns_a_denial_into_an_allow`；P6 |
| 批准后换变更内容 | `approvals.rs` `replacing_a_change_after_approval_makes_it_stale` |
| 自报 `ring2` 实为 `ring1` | `approvals.rs` `a_self_reported_ring_is_never_trusted` |
| Ring 1 文件里写 `[ceiling]` | `compiled_rules.rs` `generation_cannot_redeclare_ring_zero_even_with_an_empty_or_malformed_table`；P10 |
| 模板授予 `kernel/` 下的路径 | `compiled_rules.rs` `denied_roots_apply_after_variables_and_aliases_are_normalized`；P10 |
| 子代理请求比父会话宽的模式 | `templates.rs` `child_follows_the_verified_parent_scope_and_borrows_finite_allowances`、`child_grants_are_a_narrowed_subset_of_live_parent_grants` |

**现状（T02-8 第二部分）**：§9 第 12 条的确认键（[`session_confirm.rs`](../../../crates/andromeda-policy/src/session_confirm.rs)）与第 15 条 (a)(b) 的修正。
`tests/session_confirm.rs`：决定里点名的回归（确认一次 `git_hooks` 写入后，`ask_mutating` 下工作区里别的写入仍要询问；两条规则的键都要有）、
各种类的目标（解析后的程序、带端口的主机、带操作的每个包、移动的两端）、`always` 的需要（污点下限）不看确认、给人看的说法与存储形式、换代际时规则的键只在规则不变时保留。
P3 现在带着已确认的键与人签发的授权一起检查（`tests/properties.rs`），只排除第 15 条的 (c)。

对应验收门：G-E2（映射表）、G-S3（污点规则）、G-S4（Ring 0）。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T02-1 | 现有代码移入 `v1.rs`，抽出 `paths.rs`、`hosts.rs`，26 个测试不变 | T01-1 | M1 | 1 人日 |
| T02-2 | 规则 schema、编译校验、两层合并、路径变量与别名；`builtin.toml` 与出厂代际文件 | T01-4、T02-1 | M1 | 4 人日 |
| T02-3 | 信封模板与 `envelope_spec`，含子代理收窄 | T02-2、T01-6 | M1 | 3 人日 |
| T02-4 | 原因码注册表与锁定测试 | T01-6 | M1 | 0.5 人日 |
| T02-5 | `evaluate` 第 0–7、9、10 步：模式、风险、拒绝规则、覆盖、预算、隔离通道、确认、合成、`ExecConstraints` | T02-2、T02-4、T01-7 | M1 | 5 人日 |
| T02-6 | 出网、`PackageChange`、`ModelCall` 规则与 `evaluate_model_call` | T02-5 | M1 | 2 人日 |
| T02-7 | `ApprovalSubject`、确认摘要、重放校验 | T02-5 | M1 | 1.5 人日 |
| T02-8 | 属性测试 P1–P8、P10 与对抗测试；`criterion` 基准 | T02-5、T02-6、T02-7 | M1 | 3 人日 |
| T02-9 | 污点规则（第 8 步）与 `taint_floor`（**已完成**：随 T02-5 提前实现，#113；§4.7 现状，测试 `a_tainted_session_confirms_the_sensitive_actions` 与性质 P5） | T02-5、T01-9 | M2 | 1.5 人日 |
| T02-10 | `HarnessChange` 判定表、`ChangeFacts` 核对 | T02-9、T01-10 | M2 | 2 人日 |
| T02-11 | `rules_direction` 与属性测试 P9 | T02-2 | M2 | 3 人日 |
| T02-12 | Warden 映射表、`tests/policy-mapping.toml` 与 Rust 侧一致性测试（**Rust 侧已完成**：§4.13 现状，测试 `tests/mapping.rs` 与 gate 的翻译测试；7 个用例待 #369（T11 §4.6）去掉 `pending`；`expect.warden` 与 LISA 侧待 T11-14） | T02-6、T02-9、T11 的对接验证 | M2 | 2 人日 |
| T02-13 | v1 修复：`NetworkRequest` 的 `target` 归一化后仍含 `:` 或连续尾点时按不可归一化拒绝 | T02-1 | M1 | 0.5 人日 |
| T02-14 | `to_v1_policy_set` 与各平台的内置规则文件 | T02-2 | M1（Linux）、M4（FreeBSD、Android） | 1.5 人日 |
| T02-15 | 代际工具的 `Exec` 授权（**已做**，§4.5 现状；#382、#386）：`EnvelopeRequest` 带当前代际工具，`envelope_spec` 预置；守护进程签发与重签时收集（T08-2 的 `ToolManifest`）；对抗测试 | T02-3、T08-2、T03-8 | M2 | 2.5 人日 |
| T02-16 | 信封的 256 条上限算上续签带入的授权（#386 评审）：续签时人与操作员的授权（`carry_grants`）在签发里（`andromeda-daemon` 的 `kernel.rs`）追加到 `envelope_spec` 的授权之后，不计入规格阶段的上限，合计超过 256 时才由 `Envelope::validate_wire` 拒绝，续签失败。应在规格阶段把带入的授权计入上限（或给出明确的拒绝原因）；与 T03 §4.9.3 的续签一起改 | T02-15、T03-8 | v0.2.x | 0.5 人日 |

合计约 34 人日。

## 8. 完成定义

- `cargo test -p andromeda-policy` 全绿，v1 的 26 个测试一个不少；`clippy -D warnings` 无告警，不含 `unsafe`；
- crate 不依赖 `std::fs`、`std::net`、`std::time::SystemTime`、任何随机数源（用一条依赖与符号检查的测试守住）；
- §4.5、§4.8、§4.10 的每张表都有逐格锁定测试；属性测试 P1–P10 进 CI；
- `tests/policy-mapping.toml` 在 Rust 侧通过，LISA 侧通过由 T11 负责；
- 基准结果写回 §4.14；p99 超过目标值时给出原因与处理；
- 本文档与代码一致。

## 9. 未决问题

1. **按推荐值实施。** Linux v2 对 `/etc`、`/usr` 默认只拒写，其中更具体的 `any` 规则仍读写全拒。v1 保留原有规则。
2. **按推荐值实施。** Linux 出厂源码托管白名单使用 §4.4 四个精确主机的 HTTPS 端口；推送另有 `ask` 规则。
3. 通道会话在自己的通道上回复是否算 Warden 的 `send`。`channel_reply` 授权按 §4.5 提供覆盖，Ring 0 继续要求每次确认；LISA 对回复动作的具体归类待 T11 核实。
   T02-12 的 `send` 只认 `operation = "send"`，回复（`reply`）不在任何类别内，映射文件暂无回复用例；T11 核实后改表与文件。
4. Ring 1 的中性变更（如把默认模型换成另一家已注册的服务商）在无污点时自动生效，是否可接受。它不新增出网目标，但会改变花费去向。
5. 操作员提出的变更跳过确认（判定表第 3 行）。前提是操作员主体的识别可靠（对端凭据）；在只能用令牌区分主体的 Android 上是否仍然成立，需 T16 确认。
   **已合并**：第 3 行加上 `principal_separation == full` 的条件；Android 令牌模式从不产生 `operator`（T16、00 §2.1），该行在 Android 上不会命中。
6. 出网控制为协作式时，本文的做法是白名单外逐次确认而不是一律拒绝。路线图风险 R5 写的是“默认收紧 L3”，两者是否等价需确认。
7. `ctx.isolation.harness`（LISA 进程自身所处的隔离）由谁证明、在没有沙箱启动器的平台上取什么值，需 T06、T07、T16 确认。
8. **子代理的有限预算怎么记账（[dev README §7 Q14](./README.md#7-需要你决定的问题)）。** 两种做法：
   (a) **共用余额**：子会话与子授权按来源（父会话、父授权 ID）共享同一个计数器，T03 在一个事务里对整条父子链扣费；
   (b) **创建时原子划拨**：签发子信封时从父会话与父授权的剩余量中扣下子会话的额度，划出去的部分父会话不能再用，子会话关闭时把未用部分退回。
   (a) 不需要预估子会话要多少，但每次扣费都要锁住整条链；(b) 扣费仍是单会话的，但要在签发时决定额度，§4.5 的“剩余量的一半”就是 (b) 的一种取法。
   两种都依赖 T03 的持久化与并发保证，T02 只能给出上限。**仓库所有者决定（2026-12-05）：(b)。**
   `envelope_spec` 不再拒绝有限预算：子会话预算取父剩余量的一半与父模板取小，复制过去的有限预算授权取该父授权剩余量的一半，
   `EnvelopeSpec.allocation`（父会话）与各 `GrantSpec.allocated_from`（父授权）给出要划走的量（§4.5），由 T03 在签发时以账本预留、子会话关闭时按实际用量结算（退回未用部分），
   崩溃恢复时退回已不存在的子会话的划拨（T03 §4.5）。孙会话从其父会话（即子会话）的预算里再划拨；子会话用完后，父会话可以再派生，没有共享计数。
9. **会让模型调用全部被拒的配置**：授权集里 `confirmation` 不是 `never` 的 `model` 资源、`[[confirm]].actions` 里的 `model_call`。它们按收紧处理、无需人确认就会生效，倾向在编译期拒绝（随 T02-11 的方向判定一起做）。已做（T02-11，#241）：两者编译时拒绝。
10. **`ModelCall.model` 在 T01 里没有约束**（空串、NUL、`*`、`/`、`..` 都能通过，`*` 授权还覆盖空串）。网关拼上游 URL 前必须校验（Gemini 把模型名放在路径里）；倾向在 T01 增加不含 `*` 的模型名规则，改 T01 需要架构评审。
11. **`Verdict` 不记录用了哪条批准**：T03 §4.9.2 第 ⑨ 步只能从 `approved` 原因码推断（F04 §3.3 的 `details.confirms_for_session` 已由 `Verdict.confirms` 给出，§9 第 12 条）。倾向增加 `Verdict.used_approval: Option<ApprovalId>`（T02-7 评审提出，延后）。
12. **会话级确认的键。** 已决定（协调会话，2026-12-06，用户“按建议继续”）；T02-8 第二部分实现。原先批准一次 `once_per_session` 的命中就确认了整条授权：
   确认一次 `git_hooks` 写入会把所选的 `workspace_rw` 记为已确认，于是 `ask_mutating` 下工作区里之后的每次写入都不再询问。现在按 **(来源, 动作种类, 目标)** 记：
   - 来源：使需要成为 `once_per_session` 的东西：所选授权自身的 `confirmation` 记 `Grant(id)`；`[[confirm]]` 规则或模式规则（`mode_ask_mutating`）记 `Rule(id)`。几个都适用时各记一个键，缺一不可。
   - 目标：执行取可信解析器解析出的程序路径（解析不了时取原写法；摘要里是原写法）；写入、删除取规范化的绝对路径；移动取 (源, 目的) 一对；出网取小写主机加请求里的端口；
     软件包取 `管理器 操作 名称`，每个包一个键（确认安装不覆盖删除）；模型调用取 `服务商/模型`（模型调用从不询问，只为完整）。
   - 一次调用中每个动作的每个 `once_per_session` 需要的每个键都已确认，才不询问。污点下限（`always`）与 `HarnessChange`（恒为 `always`）不受影响。
   - 换代际（T03 §4.9.3 的用量迁移）：`Grant(id)` 的键随 `usage_carry` 换成新 ID；`Rule(id)` 的键只在该规则编译后的定义在新代际里不变时保留（`kept_confirm_rules`），否则丢弃。
   - 界面：`Verdict.confirms` 的说法（`ConfirmKey::describe`，例如“program /usr/bin/cargo (rule mode_ask_mutating)”）经 T03 的 `ApprovalRequest.confirms`
     交给 T04，F04 §3.3 的 `details.confirms_for_session` 列出它们。
   - 格式：v0.2 未发布，不迁移；`EvalContext.confirmed`、`Verdict.newly_confirmed` 与 T03 `call` 记录的 `newly_confirmed` 都换成键。
   - 不采用：只按 (授权, 种类)：几乎不收窄，跨规则的泄漏仍在。
13. **`ApprovalSubject` 是否保留 `envelope`**：T03 每次会话级批准后重签信封、换新 ID，同一会话里其他已批准未用或待定的批准随之过期。接受多出来的提示，或把 `envelope` 从主体里去掉，待定。
14. **harness 自己的出网跳过个人姿态的逐会话确认。** 已决定（review session 受仓库所有者委托，#163 合并后）：个人姿态下，harness 的出网只有
   **经批准的 harness 清单里声明的主机**可以不经确认；其他主机 LISA 自己的流量到不了，确认了也不会让它连上（`harness-*` 列表不含任何信封授权，发布项 56）。实现为 `harness_egress_hosts(rules, posture, manifest)`（§4.11）：
   个人姿态下代际 `[[egress]]` 的条目一律不进 `harness-*` 列表（按姿态判断，不看模板，见 §4.11），LISA 自己的流量到不了这些主机。
   发布项 56 之后（§4.11 第 9b 步）：LISA 自己的 `NetworkRequest` 到列表之外的主机不再询问、直接拒绝，因为批准了它也连不上。非个人姿态下要用这些主机得经 `allowlist` 执行；
   个人姿态下这条路在 v0.2.0 也没了（出厂个人模板的 `[[egress]]` 授权要按会话确认，能确认它们的只有现在被拒的 `NetworkRequest`），由 v0.2.x 的按主机执行询问取代。
   清单主机在 T08 的 V9 接入之前为空，即个人姿态下 LISA 经代理什么也连不上（fail closed）。T06 §4.9.3 的表格同步修改。
15. **多一条授权可能让判定更严（P3 不完全成立，T02-8 发现）**：第 5 步对每个覆盖单元独立地按 `(confirmation, issued_at, id)` 选授权，
   不看本会话已确认了哪些授权、授权的来源，也不看其他单元。三类反例（`tests/properties.rs` `extra_grants_can_make_a_decision_stricter`）：
   (a) `ask_mutating` 下，已确认的 `once_per_session` 授权本可放行，却选中了未确认的 `never` 授权，于是询问；
   (b) 污点会话里，同一主机既有代际授权又有人签发的授权，选中后者（id 更小）触发 `taint_floor`；
   (c) 协作式出网下，信封里任何人签发的网络授权都让带网络的执行询问（有意为之，T06）；
   (d) 一次调用里用完某条授权的预算后，只剩它覆盖的单元判 `budget_exhausted` 拒绝，而没有这条授权时同一单元未覆盖、交互模板询问
   （第 6 步写明预算用尽即拒；有意为之：人给的额度用完就停，不借“未覆盖”再问一次。若要改成回落为询问，属 T02 的设计变更）。都只会**更严**，不会更宽。
   T02-8 第二部分：(a) 随第 12 条的确认键消失（模式的确认不再取决于覆盖它的是哪条授权）；(b) 改为来源决定结果时代际授权优先（第 5 步）。
   两者都从询问变为放行，测试 `a_confirmed_write_passes_whichever_grant_covers_it`、`a_person_issued_grant_does_not_trip_the_taint_floor`。(c)、(d) 保留，P3 的陈述随之限定。
16. **harness 在 LISA_HOME 内的写入（T02-12 #344 评审；Track A 作为 T02 负责方 2026-12-13 决定：v0.2.0 询问）**：§4.13 原表把 LISA_HOME 内的写入写成放行，出厂规则下 `evaluate` 却询问：
   没有出厂授权覆盖 `${lisa_home}` 的写入，交互模板给 `grant_required`（用例 `write_file_in_lisa_home_asks`）。T11 §12 第 11 条只要求对 LISA_HOME 内的受保护文件拒写，
   意味着其余写入应当放行，那就缺一条出厂授权（T02 的行为变化，需要仓库所有者签字）。
   **决定**：v0.2.0 按询问（现行为，失败时偏安全），§4.13 的表以询问为准；为 LISA_HOME 内受保护文件之外的写入加出厂授权留作 v0.2 之后的候选，届时需要仓库所有者签字。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | T01 §4.5 | `Grant::covers` 以整个 `Action` 为单位，表达不了 `MoveFile` 两端分别被不同授权覆盖、`Execute.write_roots` 逐个覆盖。建议增加 `Action::coverage_units()` 或等价接口；本文暂用合成的单路径动作代替 |
| 2 | T01 §4.8 | `Decision.constraints` 是单值，隐含一次调用至多一个 `Execute`。建议写成不变量；本文用 `unsupported_call_shape` 拒绝 |
| 3 | T01 §4.4 | `Action::HarnessChange` 不带变更内容摘要，确认摘要无法只凭 `Action` 绑定内容。建议增加 `content_digest` 字段；本文暂经 `ChangeFacts` 传入 |
| 4 | T01 §4.8 | `CallRequest` 没有“动作由谁执行”的信息（harness 进程内还是执行器）。它决定拒绝根的主体维度与隔离通道。建议增加字段，或在 T01 写明按动作种类推断（本文的做法） |
| 5 | T01 §4.5、§4.7 | `ConfirmationPolicy`、`PermissionMode`、`NetworkNeed` 需要显式的严格度比较函数（类似 `Ring::innermost`）；`ProgramSelector` 的线上形态没有给出 |
| 6 | T01 §4.8 | 原因码示例清单应改为引用本文 §4.8；其中没有的 `grant_required`、`human_only`、`envelope_stale` 等由本文新增 |
| 7 | 00 §3.3 | `/workspace` 与 `$ANDROMEDA_HOME/workspace` 是符号链接还是绑定挂载、哪个是规范路径没有写明。本文用别名表兜住，规范路径取 `/workspace` |
| 8 | 00 §3.1 | 登记出厂策略文件名（`defaults/harness/policy/10-egress.toml` 等）与共用测试文件 `tests/policy-mapping.toml`（T02、T11、T17 共用）。**已登记**：00 §3.1 列出两者 |
| 9 | 00 §4.3 | `POST /v2/approvals/{id}/decide` 的说明补一句：回传的摘要即本文 §4.12 的 `approval_digest` |
