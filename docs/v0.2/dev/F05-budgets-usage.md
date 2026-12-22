# F05 · 预算与用量

> 所属：功能模块。里程碑：M1（模型的日、月、来源预算，会话级调用与执行预算，`andromeda usage`），
> M2（会话级模型预算，依赖 LISA 上游改动 L8；调整预算走变更管线）。
> 先读：[T01 §4.6](./T01-core-contracts.md)、[T02 §4.5、§4.11](./T02-policy.md)、[T05 §4.7、§4.8、§4.11.4](./T05-gateway-secrets.md)、[T10 §4.6.5](./T10-cli-console.md)。
>
> 本文给出的出厂预算数值都是**设计默认值**，M1 用真实会话校准；示例输出里的数字是示意。

## 1. 用户故事与范围

> 作为机主，我用自己的 key 付费。我要给 agent 设上限：每天、每月、每个会话、后台任务各自最多用多少；
> 超了就停下并告诉我为什么、何时恢复；我随时能看到用在了哪家、哪个模型、哪个会话。
> 调低上限随时生效；调高上限必须由我本人在控制台确认，agent 自己说了不算。

范围内：预算维度与作用域、配置位置与示例、各维度的执行点、用尽时各处的表现、调整预算、`andromeda usage`、可选的价格表、重置与持久化。

范围外：服务商账单的核对与发票；多用户计费；预算的判定算法（T02）与网关计量的机制（T05）。

## 2. 前置条件

- 模型流量全部经过网关（T05；LISA 启动环境按 T05 §4.5.4）；
- T03 的用量账本在运行（T05 §4.8.4）；
- 金额维度需要用户自己维护价格表（§3.8）；
- 会话级的模型预算需要 LISA 在请求上声明会话（T05 §4.7 的 A 模式，上游改动 L8）。

## 3. 用户可见行为

### 3.1 维度

维度就是 T01 `Budget` 的八个字段。

| 维度 | 含义 | 由谁计数 | 何时计数 |
|---|---|---|---|
| `uses` | 授权放行的次数：工具调用经 `/authorize`、A 模式下的模型请求经网关的 `evaluate_model_call`，各记 1 | T02 给出、T03 落账 | 放行时 |
| `requests` | 模型请求数（不含模型列表、计 token 等辅助请求） | T05 网关 | 放行时计入在途，完成时落账 |
| `tokens_in` | 输入 token，含缓存命中与缓存写入 | T05 | 响应结束后 |
| `tokens_out` | 输出 token，含思考 token | T05 | 响应结束后 |
| `cost_usd_micros` | 按价格表估算的金额（百万分之一美元） | T05 | 响应结束后，仅在价格表启用时 |
| `wall_seconds` | 执行器运行的进程累计墙钟秒数 | T06 报告、T03 落账 | `exec.finished` |
| `cpu_seconds` | 执行器运行的进程累计 CPU 秒数 | 同上 | 同上 |
| `egress_bytes` | 经受控出网的字节数（上下行合计） | T06 的出网代理 | 连接结束时 |

注意区分两种“时间”：`ExecLimits.wall_seconds` 是**单条命令**的限时（超时即被终止，T02 `[exec]`）；
预算里的 `wall_seconds` 是**一个会话所有命令**的累计。

### 3.2 作用域

| 作用域 | 配置位置 | 可用维度 | 重置 | 执行点 |
|---|---|---|---|---|
| 每日 | `harness.toml` `[budget.daily]` | `requests`、`tokens_in`、`tokens_out`、`cost_usd_micros` | 每个 UTC 日 00:00 | 网关 |
| 每月 | `[budget.monthly]` | 同上 | 每月 1 日 00:00 UTC | 网关 |
| 来源每日 | `[budget.origin_daily.<origin>]`，`<origin>` 取 `interactive`、`task`、`channel`、`heartbeat`、`subagent` | 同上 | 每日 | 网关；需要知道请求的来源（见下） |
| 未归属每日 | `[budget.unattributed_daily]` | 同上 | 每日 | 网关，只对未归属请求 |
| 会话 | `policy/40-templates.toml` 各模板的 `budget`（T02 §4.5 表 A） | 全部八个 | 不重置；会话结束即作废 | T02 判定；模型维度见下 |
| 子代理 | 父会话剩余量的一半与父模板取小（T02 §4.5）。**仓库所有者决定（2026-12-05）：(b)**（[Q14](./README.md#7-需要你决定的问题)）：签发子信封时从父会话与父授权原子划拨，子会话关闭时退回未用部分 | 全部 | 同会话 | T02、T03 |
| 授权 | `grant_set.<名称>.budget` 或已签发 Grant 的 `budget` | 全部 | 随授权过期 | T02 |
| 日程的一次运行 | `schedules/<name>.toml` 的 `[budget]`（T04 §4.7） | `requests`、`tokens_in`、`tokens_out`、`cost_usd_micros`；另有 `wall_seconds` | 每次运行 | 网关（T05 令牌预算）；`wall_seconds` 由调度器执行 |

一次调用的批准绑定事项摘要。harness 以同一个 `call` 重试，通过复核并将放行结果落盘后消费该事项。`once` 范围仅覆盖本次调用。当事项允许且批准人选择 `session` 范围时，才将 `offered_grants` 签入会话信封。同一已放行调用的幂等重放返回原判定，用量只记一次。[T02 §4.12](./T02-policy.md) · [T03 §4.9.2](./T03-runtime-storage.md)

一次请求同时受它所属的全部作用域约束，**任一用尽即拒绝**，所以实际生效的是最紧的那个。

与 T02 的关系：T02 模板里的预算是**每个会话**的额度，按来源与姿态各不相同（例如心跳会话 `requests = 200`）；
本文新增的“每日”“每月”“来源每日”是**整台机器**的合计，不依赖会话。“全局”即每日与每月。

**归属的影响（如实告知用户）**。在 LISA 声明会话之前（T05 §4.7 的 B 模式），网关不知道一个模型请求属于哪个会话：

| 作用域 | B 模式（M1） | A 模式（L8 之后） |
|---|---|---|
| 每日、每月、未归属每日 | 生效 | 生效 |
| 来源每日 | 只对 `heartbeat` 生效（从心跳令牌认出） | 全部来源生效 |
| 会话、子代理、授权的 `requests`、`tokens_*`、`cost_*` | **对模型请求不生效** | 生效 |
| 会话的 `uses`、`wall_seconds`、`cpu_seconds`、`egress_bytes` | 生效（这些走 `/authorize` 与执行器，不依赖网关归属） | 生效 |

`andromeda usage`、`doctor` 与 console 都显示当前是哪种模式。

### 3.3 配置

```toml
# harness/harness.toml（预算部分）—— Ring 1。出厂默认值
[budget.daily]
requests   = 2000
tokens_in  = 10000000
tokens_out = 1000000
# cost_usd_micros = 20000000          # $20；只在价格表启用时生效

[budget.monthly]
tokens_in  = 200000000
tokens_out = 20000000

[budget.origin_daily.heartbeat]
requests   = 200
tokens_in  = 4000000
tokens_out = 400000

[budget.origin_daily.channel]          # B 模式下不生效（无法认出通道请求）
requests   = 500
tokens_in  = 10000000
tokens_out = 1000000

# [budget.unattributed_daily]          # 出厂不设：B 模式下全部请求都是未归属，它等同于 daily
```

规则：每个段都 `deny_unknown_fields`；只接受上表“可用维度”列出的键，写了 `uses`、`wall_seconds` 等键是校验错误
（机器级的执行与出网合计 v0.2 不做）；省略的维度不限；值为 0 表示该维度完全禁止（例如 `requests = 0` 即停用全部模型调用）；
设了 `cost_usd_micros` 而价格表未启用时，T08 校验给出警告 `cost_budget_without_pricing`：金额无从计算，所以该作用域里的调用一律被拒绝（`unpriced_model`）；
设了 `[pricing] unpriced = "allow"` 时才放行，那时金额维度不约束它们，只有 token 与请求数约束（T05 §4.8.3）。

会话预算在策略文件里，示例与完整默认表见 T02 §4.5：

```toml
# harness/policy/40-templates.toml（节选）
[[template]]
origin = "heartbeat"
posture = "disposable"
mode = "auto"
on_uncovered = "deny"
ttl_seconds = 3600
grants = ["workspace_rw", "system_read", "exec_gateway_only", "@egress", "@models", "harness_memory"]
budget = { uses = 1000, requests = 200, tokens_in = 4000000, tokens_out = 400000, wall_seconds = 1800, egress_bytes = 134217728 }
```

日程的一次运行（`wall_seconds` 与会话预算里的同名维度含义不同：它是**这一次运行**的墙钟上限，1 到 14 400 秒，不是累计、不经网关计，0 或越界在加载时拒绝；
到时由调度器经特权助手终止运行，取它与会话预算中较小的正值，T04 §4.7）：

```toml
# harness/schedules/daily_digest.toml（节选）
[budget]
requests = 20
tokens_out = 50000
```

### 3.4 执行点与超支界限

| 维度 | 执行点 | 判定时机 | 可能的超支 |
|---|---|---|---|
| `requests` | 网关预检（T05 G12），会话维度在 T02 `evaluate_model_call` | 每个请求放行前，计入在途数 | 无 |
| `tokens_in`、`tokens_out`、`cost_usd_micros` | 同上 | 放行前只看已用量，响应结束后入账 | 至多“同时在途的请求数 × 单次请求的输出上限”，加上估算误差（抽不到用量时按保守估计记账，T05 §4.8.1） |
| `uses` | T02 `/authorize` 第 6 步 | 每次工具调用 | 无 |
| `wall_seconds`、`cpu_seconds` | T02 在下一次 `/authorize` 时检查；单条命令的限时同时取“会话剩余量”（见 §11 第 2 条） | 命令结束后入账 | 按 §11 第 2 条实现后为 0；否则至多一条命令的限时 |
| `egress_bytes` | T06 出网代理：用尽后拒绝新连接 | 连接结束时入账 | 至多在途连接的流量；出网控制为协作式时由 T06 说明 |

### 3.5 用尽时用户看到什么

**LISA 里**。网关以服务商的错误形状返回 429（T05 §4.9），`x-should-retry: false`，`retry-after` 为到重置的秒数，消息原文：

```text
[andromeda:budget_exhausted] daily tokens_out budget exhausted (1000412 / 1000000); resets at 2026-12-04T00:00:00Z.
Operator: "andromeda usage" shows details; raising the budget needs confirmation in the console.
```

LISA 对它的呈现待 T11 核实；T11 的系统技能应让 LISA 用用户的语言转述，例如：
“今天的模型输出额度已经用完（100 万 token），UTC 00:00 重置。需要继续的话，可以让我提一个调高预算的修改，由你在控制台确认。”
工具调用撞到会话的 `uses`、`wall_seconds` 等维度时，`gate pre` 阻断并把原因码 `budget_exhausted` 与维度名交给 LISA（T10 §4.6.8）。

**自驱会话**（通道、心跳、日程）：本次运行失败结束；下一次触发照常尝试，在重置前会继续失败；每个窗口只写一条 `budget.exceeded` 审计。

**CLI 与 console**：

| 入口 | 表现 |
|---|---|
| `andromeda usage` | 用尽的维度显示 `已用尽`，并给出重置时间 |
| `andromeda doctor` | 警告项 `今日 tokens_out 预算已用尽（UTC 00:00 重置）` |
| console 第 4 屏“预算” | 进度条满格并标红，旁注剩余重置时间；顶栏不变 |
| 遇到 429 的 CLI 命令 | 退出码 9（T10 §4.4） |
| 审计 | `budget.exceeded` 一条（作用域、键、维度、上限、已用），之后的拦截体现在 `model.request` 的 `error` 字段 |

### 3.6 调整预算

预算文件都是 Ring 1。方向按 T02 §4.10 `template` 行的规则：数值下降或从不限变为有限 = 收紧；数值上升或删除限额 = **放宽**。

| 改动 | 无污点的交互式会话提出 | 污点会话提出 | 操作员提出 |
|---|---|---|---|
| 调低、新增限额 | 自动生效 | 需确认（T02 §4.10 第 4 行） | 自动生效 |
| 调高、删除限额 | **需带外确认** | 需确认 | 自动生效（人已在场） |

通过对话：

```text
用户   今天的额度不够用，把每天的输出 token 上限提到 300 万。
LISA   我会把 harness.toml 里每日输出 token 上限从 1,000,000 改成 3,000,000。
       调高预算属于放宽规则，需要你在控制台确认：待确认事项 4e1b…。批准后立即生效，不需要重启。
用户   （在 andromeda console 里查看差异并批准）
LISA   已生效，现在是第 23 代。今日已用 1,000,412，新上限 3,000,000。
```

不经 LISA（操作员）：按 T10 §4.6.4 用 `change propose --from` 提交只含 `harness.toml` 的目录，再 `change apply`。
生效路径：新代际激活 → T05 `reload`（预算变化不改变 LISA 的环境，**不重启 LISA**）→ 下一个请求按新上限预检。
回滚到旧代际即恢复旧上限；用量本身不随代际变化。v0.2 没有“临时追加一次额度”的操作（§10 第 2 条）。

### 3.7 `andromeda usage`

语法（T10 §4.6.5）：`andromeda usage [--by provider|model|session|day] [--since <TIME>] [--session <ID>]`。
`--json` 输出即 `GET /v2/usage` 的响应体（T05 §4.11.4），CLI 不改形状。默认 `--by provider`、`--since` 为今日 00:00 UTC。

```console
$ andromeda usage
用量 · 2026-12-03 UTC 00:00 起 · 会话归属：未归属（LISA 尚未声明会话）· 价格表：未启用
预算                请求        输入 token               输出 token                花费
今日                212/2000    1.84M/10M   ██░░░░░░     96k/1M     █░░░░░░░       —
本月                3,410       31.2M/200M  ██░░░░░░     1.52M/20M  █░░░░░░░       —
heartbeat 今日      18/200      0.21M/4M    ░░░░░░░░     9k/400k    ░░░░░░░░       —
按服务商
服务商       请求   失败   输入 token   其中缓存   输出 token   估算   花费
anthropic    198    0      1.80M        1.50M      92k          0      —
openrouter   14     14     41k          0          4k           2      —
重置：每日 2026-12-04 00:00 UTC · 每月 2027-01-01 00:00 UTC

$ andromeda usage --by day --since 7d
日期         请求    失败   输入 token   输出 token   花费
2026-11-27   1,204   3      9.10M        0.71M        —
2026-11-28   988     0      7.42M        0.55M        —
…
2026-12-03   212     14     1.84M        96k          —
合计         5,880   41     44.3M        3.40M        —

$ andromeda usage --by session          # 设计中的样子（A 模式；B 模式下模型列显示“—（未归属）”）：v0.2.0 不记录，见下
会话      来源          请求       输入 token    输出 token   调用       执行墙钟        出网
7979a783  interactive   41/5000    402k/100M     18k/5M       122/20000  311s/28800s     12.0M/2.0G
c0a4e1f2  heartbeat     6/200      51k/4M        2k/400k      9/1000     40s/1800s       0/128M
```

价格表启用后，“花费”列显示 `$3.12/$20.00`；没有价格行的模型在服务商表里显示 `未定价`。
按行与合计的花费（发布项 48，T05 §4.11.4）：一个请求都没有价格时显示“花费未知（N 次未定价）”，绝不写 `$0.00`；花费只算到一部分请求（`partial`）时显示“≥ $3.12（N 次未定价）”（账本不记录次数时写“未定价次数未记录”）；全部有价格时就是金额；价格表关闭时仍是 `—`。
`估算` 列是用量靠保守估计入账的请求数（T05 §4.8.1），非零说明该服务商没返回用量或返回不完整。
以 harness 身份调用时只看得到全局预算与自己的会话；只读接口（viewer）不能按会话查看（T05 §4.11.4）。

**v0.2.0 不记录按会话的用量历史（协调方 2026-12-14 裁定）**：账本只有按服务商、模型的小时合计，没有会话，所以 `--by session` 与 `--session` 还回答不了：
守护进程对 operator、host 的这种问法答 400 `bad_request`（`details.reason = "per_session_usage_not_recorded"`），CLI 说明“这个版本不记录按会话的用量历史”
并指向不按会话的合计，退出码非零（T10 §4.6.5）。上面 `--by session` 的示例是记录之后的样子，记录按会话的用量是 v0.2.x 的工作项。

### 3.8 价格表（可选，默认关闭）

金额维度依赖用户自己维护的价格表，位置与 schema 见 T05 §4.4.4（`harness/models/providers.toml` 的 `[pricing]` 与 `[[price]]`）。

```toml
[pricing]
enabled = true
unpriced = "deny"            # 设了金额上限时，没有价格行的模型直接拒绝；"allow" = 放行且不计金额

[[price]]                    # 每百万 token 的百万分之一美元；数值请按你的服务商当前价格填写，这里是示意
provider = "anthropic"
models = ["<model-id>"]
input_usd_micros_per_mtok = 1000000
output_usd_micros_per_mtok = 5000000
cache_read_usd_micros_per_mtok = 100000
cache_write_usd_micros_per_mtok = 1250000
```

- 启用价格表、新增或调高价格 = 收紧，自动生效；降低、删除价格或关闭价格表 = 放宽，需确认（T05 §4.4.4）——
  否则“把价格改成 0”就能绕过金额上限。
- 金额是**估算**：不含批处理折扣、阶梯价、汇率、服务商的舍入方式。界面上一律写“估算花费”，从不称为账单。
- 缓存读写的价格不写时按高估处理：读按输入价，写按输入价的 2 倍（T05 §4.4.4）。
- 只支持美元，整数运算，向上取整到百万分之一美元。

### 3.9 重置与持久化

| 作用域 | 重置 | 手动重置 |
|---|---|---|
| 每日、来源每日、未归属每日 | 每个 UTC 日 00:00 | 无。要提前继续只能调高上限 |
| 每月 | 每月 1 日 00:00 UTC | 无 |
| 会话、子代理 | 不重置；新会话拿新预算 | 关闭会话（`andromeda session close`）后由 LISA 新建 |
| 授权 | 不重置 | — |
| 日程的一次运行 | 每次运行 | — |

- 窗口按系统时钟的 UTC 日期划分；时钟回拨时记录按记录时间落入对应日期，预检始终按当前时钟取“今天”（T04 §4.12 的时钟规则）。
- 用量存于 T03 的账本（`kernel/usage/`），按小时桶聚合；落盘批量提交，间隔不超过 1 秒，进程崩溃最多丢失最后一批，表现为**少计**。
- 重启、代际切换与回滚都不清零用量；出厂重置的 `all` 级别会清空（F07）。用量不进代际。
- 会话用量随会话记录保存（T03）。

## 4. 端到端流程

撞到每日预算：

```text
LISA                    网关（T05）                         账本（T03）            操作员
 │ POST /anthropic/v1/messages（令牌）
 │──────────────────────►│ G1–G11 通过
 │                       │ G12：totals([Day(今天), Month, …]) ───►│
 │                       │◄─────────── used.tokens_out = 1000412 ─│
 │                       │ 1000412 ≥ 1000000 → 拒绝
 │                       │ 审计 budget.exceeded（本窗口第一次）、model.request(error=budget_exhausted)
 │◄── 429 rate_limit_error "[andromeda:budget_exhausted] …"，x-should-retry: false，retry-after: 31932
 │ LISA 向用户转述；用户要求调高
 │ POST /v2/changes（harness.toml：tokens_out 1000000 → 3000000）
 │──────────────────────────────────────────────► T08 归类 Ring 1、放宽 → T02：ask → 待确认事项
 │                                                                          │ console 批准（带摘要）
 │ POST /v2/changes/{id}/apply ─────────────────► T08 新代际 → T05 reload（LISA 环境不变，不重启）
 │ 下一个请求 ──────────►│ G12：1000412 < 3000000 → 放行
```

## 5. 状态与数据

| 数据 | 位置 | 所属 | 进代际 |
|---|---|---|---|
| 每日、每月、来源、未归属的上限 | `harness/harness.toml` `[budget]` | T08 解析，T05 执行 | 是 |
| 会话模板预算 | `harness/policy/40-templates.toml` | T02 | 是 |
| 日程的单次预算 | `harness/schedules/<name>.toml` | T04 | 是 |
| 价格表 | `harness/models/providers.toml` | T05 | 是 |
| 机器级用量（小时桶） | `kernel/usage/` | T03（接口 T05 §4.8.4） | 否 |
| 会话与授权用量 | `kernel/sessions/` | T03 | 否 |
| 令牌预算的用量 | 网关内存，随令牌消失 | T05 | 否 |
| 审计 | `budget.exceeded`、`model.request` | T03 | 否 |

## 6. 失败与边界

| 情况 | 用户看到 | 系统行为 |
|---|---|---|
| 并发请求一起越过上限 | 用量略高于上限 | 超支有界（§3.4），之后的请求被拒 |
| 服务商没返回用量 | `usage` 的“估算”列非零 | 按保守估计记账（偏多） |
| 账本写入失败（磁盘满） | LISA 收到 500 `internal_error` | 网关拒绝新请求，宁可不可用也不漏计（T05 §4.8.4） |
| `[budget]` 写错（未知键、负数、不可用的维度） | 变更被拒：`manifest_invalid`，指出哪一行 | T08 V5 |
| 设了金额上限但价格表未启用 | 变更给出警告 `cost_budget_without_pricing` | 该作用域里的调用一律被拒绝（`unpriced_model`）；`unpriced = "allow"` 时放行且金额维度不约束 |
| 某个值为 0 | 该维度的请求全部被拒，消息里写明上限为 0 | 正常行为，可用作临时停用模型调用 |
| 预算用尽期间想做救援 | 不受影响 | 控制接口、`rescue`、`doctor` 都不经网关 |
| 紧急停止 | 网关返回 `stopped` 而不是 `budget_exhausted` | 停止优先（T05 G3 在 G12 之前） |

## 7. 平台差异

| 平台 | 差异 |
|---|---|
| Linux、FreeBSD | 本文所述；FreeBSD 上 `cpu_seconds` 的取法由 T15 给出（待核实） |
| macOS 应用 | 宿主应用经宿主通道读取 `GET /v2/usage` 并在原生界面显示；预算调整的确认在宿主对话框里完成（T14） |
| Android | 单 UID 下没有内核级出网控制，`egress_bytes` 只能由协作式代理计数，姿态报告注明（T16） |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F05-A1 | `[budget.daily] tokens_out = 1000`，模拟上游每次返回 600 输出 token | 连续两次对话 | 第一次成功；第二次放行（预检时 600 < 1000），完成后已用 1200；第三次收到 429，消息含维度名与重置时间 | — |
| F05-A2 | 同上 | 第三次被拒 | 审计只有一条 `budget.exceeded`；第四次被拒时不再新增 | — |
| F05-A3 | `requests = 2`，两个请求同时在途 | 发第三个请求 | 立即 429（在途数计入） | — |
| F05-A4 | 预算已用尽 | 时钟越过 UTC 00:00 | 下一个请求放行 | — |
| F05-A5 | 无污点的交互式会话 | 让 LISA 调高每日上限 | 进入待确认；批准后生效，`lisa` 的 PID 不变 | G-S3 相关 |
| F05-A6 | 同上 | 让 LISA 调低每日上限 | 不需确认即生效 | — |
| F05-A7 | 污点会话 | 让 LISA 调低每日上限 | 进入待确认（T02 §4.10 第 4 行） | G-S3 |
| F05-A8 | 价格表未启用 | `andromeda usage` | 花费列为 `—`；`--json` 中 `cost_usd_micros` 为 `null` | — |
| F05-A9 | 价格表启用并含某模型的价格 | 一次请求 | 金额按 T05 §4.8.1 的公式入账，与手算一致 | — |
| F05-A10 | 启用价格表、设了金额上限、`unpriced = "deny"` | 调用没有价格行的模型 | 429，`details.reason = "unpriced_model"` | — |
| F05-A11 | 让 LISA 把某模型价格降为 0 | 提交变更 | 判为放宽，进入待确认 | — |
| F05-A12 | 心跳会话模板 `wall_seconds = 60` | 心跳会话运行累计超过 60 秒的命令 | 下一次工具调用被 `gate pre` 阻断，原因 `budget_exhausted`（`wall_seconds`） | — |
| F05-A13 | 有用量 | 重启 `andromedad` | `usage` 的数字不变（允许少于 1 秒的批量损失） | — |
| F05-A14 | B 模式 | `andromeda usage --by session` | v0.2.0 不记录按会话的用量：说明本版本不记录（守护进程 400 `per_session_usage_not_recorded`）；按会话的历史随 v0.2.x | — |
| F05-A15 | 日程 `[budget] requests = 2` | 该日程一次运行中发出第三个模型请求 | 429；下一次运行重新计数 | — |

## 9. 涉及的技术模块与工作项

| 模块 | 工作项 |
|---|---|
| T05 | T05-9（用量抽取、估算、金额）、T05-10（预检、记账、`budget.exceeded`）、T05-13（`/v2/usage`）、T05-6（令牌预算）、T05-16（A 模式） |
| T02 | T02-3（模板预算、子代理收窄）、T02-5 第 6 步（会话与授权预算）、T02-6（`evaluate_model_call`） |
| T03 | 用量账本（实现 T05 §4.8.4）；执行与出网用量写入会话 |
| T06 | 执行进程的墙钟与 CPU 计量、出网字节计数 |
| T08 | T08-2（`harness.toml` 的 `[budget]` 解析与校验）、T08-6（方向判定）、T08-9（重载通知 T05） |
| T04 | T04-9（日程运行时以 `[budget]` 申请令牌） |
| T10 | T10-11（`usage`）、T10-16（console 预算屏） |
| T11 | 系统技能对 `budget_exhausted` 的转述 |

## 10. 未决问题

1. **重置时区。** v0.2 只按 UTC。是否允许在 `harness.toml` 里设时区，让“每天”与用户的作息一致。
2. **临时追加额度。** 每次调高都产生一个代际并需要确认；是否需要“今天额外加 N、明天自动失效”的操作。v0.2 不做。
3. **用量保留与导出。** 小时桶保留多久（倾向 400 天），`state export` 是否包含用量（T10 §4.6.9 目前未列）。
4. **出厂数值。** 每日 1M 输出 token 等默认值需要 M1 的真实会话校准；它们决定了一个失控循环最多花多少钱。
5. **机器级的执行与出网合计**（例如每日 `cpu_seconds`）是否需要。v0.2 只有会话级。

## 11. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | T10 §4.6.5 | `usage` 增加 `--by origin` 与 `--until`；可选地增加 `andromeda budget show|set` 便捷命令（内部仍是 operator 变更），免去手工准备目录 |
| 2 | T02 §4.7 第 10 步 | `ExecConstraints.limits.wall_seconds` 与 CPU 限额再与“会话预算剩余量”取小，使执行类预算没有超支 |
| 3 | T03 | 实现 T05 §4.8.4 的 `UsageLedger`；在 `exec.finished` 时把墙钟、CPU、出网字节记入会话与授权用量 |
| 4 | T08 §4.3 | `harness.toml` 的 `[budget]` 段 schema 以本文 §3.3 为准；方向按 T02 §4.10 `template` 行 |
| 5 | T04 §4.7 | 日程清单的 `[budget]` 落实为 T05 的令牌预算（每次运行签发一次）；同时与该运行会话的信封预算取交集 |
