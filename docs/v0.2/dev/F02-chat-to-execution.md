# F02 · 与 LISA 对话并执行任务

> 所属：功能模块。里程碑：M1（M1 出口演示即本文 F02-A1）。
> 先读：[T11 LISA 集成](./T11-lisa-integration.md)、[T09 MCP 服务器](./T09-mcp-server.md)、[T05 §4.7、§4.9](./T05-gateway-secrets.md)、
> [F04 §4.1](./F04-approvals.md)、[T02 §4.7](./T02-policy.md)、[目标架构 §6](../02-target-architecture.md)。
> `src/…` 指 LISA v0.34.0 仓库。

## 1. 用户故事与范围

> 作为这台机器的所有者，我在 LISA 的终端或网页里说一句“把这个仓库克隆下来跑一遍测试”，它就去做：命令在隔离的 `agent` 身份下运行，
> 模型用我的 key 但 key 不进 LISA，有风险的操作先问我，做过的每一步都能在审计里查到。

范围内：一次对话从模型调用到工具执行、结果、审计的完整路径；五类典型调用（写文件、运行命令、抓取网页、需要批准、被拒绝）；
中断与紧急停止；子代理；中途预算用尽；用户在 LISA CLI 与 Web 界面里看到什么；验收用例（含 M1 出口演示）。

范围外：通过对话修改系统能力（F03）；批准界面本身（F04）；首次配置与 key（F01）；预算的配置（F05）。

## 2. 前置条件

- 已按 F01 录入至少一家服务商的 key 并选定默认模型（`andromeda setup`）；`andromeda doctor` 的“模型”一项为 ✔；
- `lisa` 服务就绪（T11 §4.2，`GET /healthz` 为 200），插件已物化（T11 §4.4），`hook_profile = "minimal"`（M1 缺省）；
- 执行器与特权助手可用（T06）；姿态已判定（T07）；
- 人接入 LISA 的方式：**Web**。容器不发布端口（T12 §4.6），由宿主上的转发程序经 `docker exec -i … andromeda chat pipe` 到达容器内的 `127.0.0.1:5757`，`andromeda chat` 打印要运行的命令（T10 §4.6.12）；
  VM 与裸机用 SSH 端口转发（T11 §4.11）。终端里的 LISA REPL（下文的 **CLI** 与 “LISA CLI” 列）在 v0.2 没有提供，原因见 §11 第 1 条。
- 需要批准的操作有人能到达人控面：另一个终端里的 `andromeda console` 或 `andromeda approvals`（F04），或宿主应用。

## 3. 用户可见行为

### 3.1 正常对话

- 模型请求全部经网关（`127.0.0.1:7780`，T05）；LISA 环境里只有网关令牌（T11 §4.2.3）。用户感觉不到网关的存在。
- 工具调用在两个界面里照常显示：Web 推送 `tool_start`（工具名与参数）与 `tool_end`（是否出错、结果前 200 字符，`src/web/server.ts:6517-6532`）；
  CLI 的渲染器打印同样的信息。
- **Web 对话里的点击**：LISA 自己的对话保护要求对每次 `bash`、每个 MCP 工具（含 `andromeda_*`）以及被钩子匹配的工具在 LISA 界面逐次批准
  （`src/warden/chat-permissions.ts:107-114`）。这是 LISA 的内层，Andromeda 在 M1 选择的钩子范围不会再增加点击（T11 §4.4.2）。CLI REPL 没有这层点击。
- `bash` 的输出格式不变（`exit_code=…`、`--- stdout ---`），只是命令实际以 `agent` 身份在执行器里运行：在 LISA 里运行 `id -un` 得到 `agent`。

### 3.2 五类调用，用户分别看到什么

| 场景 | LISA CLI | LISA Web | 人控面 |
|---|---|---|---|
| ① 工作区内写文件 | 工具行显示 `edit README.md` 与成功 | 卡片显示 `edit`，无额外批准（Warden：有界沙箱内的写入在对话里自动放行，`src/warden/policy.ts:158-163`） | 无 |
| ② 运行命令 `cargo test` | 工具行显示命令与输出 | 先在 LISA 界面批准一次（对话保护），之后显示输出 | 无（放行）；审计有记录 |
| ③ 抓取网页 | 工具行显示 `web_fetch` 与围栏内容（v0.2.0 里 gate 拒绝 `web_fetch`，读网页经 `bash` 的 `curl`，见 T11 §4.4.3 的已知限制） | v0.2.0：先弹 LISA 的批准卡片（挂了钩子的工具都这样，F8），允许后被 gate 拒绝并提示改用 `curl` | 无；会话此后带污点，之后的敏感修改会进入确认 |
| ④ 需要批准（`git push origin main`） | 工具行停在“运行中”，直到批准或过期 | 先在 LISA 界面批准，再停在“运行中” | console 响铃，出现待确认事项：程序、参数、目录、出网目标、原因 `needs_confirmation`；批准后命令继续 |
| ⑤ 被拒绝（`sudo apt-get install ripgrep`） | 工具行显示 `[hook blocked] [andromeda] DENIED (deny_rule: privilege_tools) — …` | 卡片显示同一文本（前 200 字符） | 无；审计有 `call.authorized`（`effect = deny`） |

被拒或等待超时时，模型读到的文本由 T11 §4.5.3 规定；系统技能要求它用用户的语言解释、不换写法重试（T11 §4.4.5）。

## 4. 端到端流程

图中：**W** = LISA 内的 Warden；**G** = `andromeda gate`（钩子进程，`lisa` 身份）；**D** = andromedad；**S** = `bwrap` 垫片；**X** = 执行器（特权助手派生、沙箱启动器，`agent` 身份）；**GW** = 网关。
每一轮都以模型调用开始：LISA → GW `POST /anthropic/v1/messages`（令牌）→ 校验令牌、模型白名单、预算 → 上游（真实 key）→ 流式透传 → 审计 `model.request`（T05）。下面的图从模型给出工具调用开始。

### 4.1 工作区内写文件

```text
LISA                         W                      G（仅 full 档）        D
 │ tool_use edit{path:"README.md",…}
 │ approval ────────────────►│ write，路径在工作区内、有界沙箱 → allow
 │◄──────────────────────────│
 │ [minimal 档没有钩子；full 档：preToolHook ───────►│ POST /v2/sessions {client_ref:"lisa:<sid>"}
 │                                                   │ POST …/authorize {WriteFile /workspace/README.md} ─►│ T02 放行，call.authorized
 │                                                   │◄─ allow → 退出 0 ]
 │ 进程内写：realpath ∈ /workspace（src/capabilities/sandboxed.ts:98-118）→ 原子写，uid lisa
 │ tool_end(ok) → 界面
 │ [full 档：postToolHook → G post → POST …/outcomes]
 │ 下一次模型调用
```

M1 的含义（T11 §4.4.3、§4.9）：写文件不经内核逐次判定、不逐次审计；约束来自 LISA 的进程内检查与 DAC（`lisa` 写不了 `kernel/`、`harness/`、受保护的 LISA 文件）。

### 4.2 运行命令

```text
用户   LISA                          W              G                         D                         S / X
 │     │ tool_use bash{"command":"cargo test"}
 │     │ approval ──────────────────►│ exec：对话保护要求批准（Web）
 │◄────│ LISA 界面批准卡片 ──────────│
 │────►│ 批准 ──────────────────────►│ allow
 │     │ preToolHook ───────────────────────────────►│ POST /v2/sessions（client_ref 幂等）
 │     │                                             │ tainted.json 有本会话？→ POST …/taint
 │     │                                             │ POST …/authorize Execute{cargo,[test],/workspace/app,
 │     │                                             │   minimal, allowlist, wall 65 s} ─────────►│ T02：exec_workspace 覆盖 → allow
 │     │                                             │◄── allow + constraints（call.authorized）  │
 │     │◄── 退出 0 ──────────────────────────────────│
 │     │ bash → capsOf → spawn("bwrap", … --chdir /workspace/app /bin/bash -lc "cargo test")
 │     │ ─────────────────────────────────────────────────────────────────────────────────────────►│ S：claim {argv:[cargo,test],cwd}
 │     │                                                                         │◄── {session, call} │
 │     │                                                                         │ POST /v2/exec {call,…}
 │     │                                                                         │ T06 核对参数 → X 以 agent 运行
 │     │                                                                         │ exec.started / exec.finished
 │     │◄──────────────────────── stdout、stderr、退出码（NDJSON → S 原样转发） ─────────────────────│
 │     │ tool_end（exit_code=0 …）
 │     │ postToolHook → G post → POST …/outcomes {match:{tool,input_digest},status,…}（尽力）
```

`cargo test` 是简单命令，所以动作是 `Execute{program:"cargo",args:["test"]}`；`cd app && cargo test` 之类则是 `/bin/bash -lc`（T11 §4.6）。

### 4.3 抓取网页使会话带污点

```text
LISA                        W                            G                        D
 │ tool_use web_fetch{url}
 │ approval ───────────────►│ read（出网，用户给的 URL）→ allow；observe → 会话记为污点
 │                          │ markConversationTainted → warden/tainted.json（src/warden/taint.ts:77-95）
 │ [minimal 档无钩子] 进程内抓取，出网由 T06 对 uid lisa 的控制强制；结果带 EXTERNAL-CONTENT 围栏
 │ …之后同一会话：tool_use mcp__andromeda__andromeda_change_propose（加一个钩子）
 │ approval ───────────────►│ 非内置工具 → 对话保护：LISA 界面批准
 │ preToolHook ─────────────────────────────────────────►│ 读 tainted.json：本会话在列
 │                                                        │ POST …/taint {unknown, "lisa-warden"} ─────►│ session.tainted
 │                                                        │ POST …/authorize {Reason} → allow
 │ MCP 服务器：claim → POST /v2/changes ─────────────────────────────────────────────────────────────►│ T08 归类：Ring 2，可执行
 │                                                                                                    │ T02 第 7 行：ask（executable_content、tainted_session）
 │◄── change{state:"awaiting_approval", approval} ────────────────────────────────────────────────────│ approval.requested
 │ 告诉用户：需要在 console 确认；事项详情里有污点来源
```

`full` 档下 G 在 `web_fetch` 放行时直接 `POST …/taint {"kind":"web","reference":"<URL>"}`，不依赖 `tainted.json`（T11 §4.10）。
上图是上游 L13 之后的抓取。v0.2.0 里 gate 拒绝 `web_fetch`（已知限制，T11 §4.4.3）；Web 对话里读网页经 `bash` 的 `curl`，gate 放行后直接记 `web` 污点（T11-8），不依赖 Warden。

### 4.4 需要批准：询问 → 待定 → 批准 → 重判

```text
LISA            G                                  D                                   操作员（console）
 │ bash{"command":"git push origin main"}（Web 先过 LISA 界面的批准）
 │ preToolHook ─►│ POST …/authorize Execute{git,[push,origin,main]} ─►│ exec_rule git_push（T02 30-exec.toml）→ ask
 │               │◄── {effect:"ask", approval:A} ─────────────────────│ approval.requested ──────────────►│ 响铃
 │               │ GET /v2/approvals/A?wait_seconds=25（循环，期限 = min(630 s, A.expires_at+5 s)）     │ 查看程序、参数、
 │               │                                                    │◄── POST …/A/decide {approve, digest}│ 目录、主机后批准
 │               │◄── state = approved                                │ approval.decided
 │               │ 原样重发 authorize（同一 call）──────────────────►│ T02 重算摘要相等 → allow，consumed_at
 │◄── 退出 0 ────│                                                    │
 │ bash → S → claim → /v2/exec（github.com:443 在白名单内）→ X 以 agent 运行 → 结果
```

拒绝或过期：G 写 `[andromeda] DENIED (approval_denied|approval_expired)` 并退出 2，LISA 不执行；操作员的备注（`note`）进文案。
等待期间 LISA 这一轮整体阻塞（Web 卡片显示运行中）。G 的期限先于 LISA 的钩子超时（660 s）到达；G 被 SIGTERM 也以 2 退出（T11 §4.5.3）。

### 4.5 被拒绝

```text
LISA            G                                  D
 │ bash{"command":"sudo apt-get install -y ripgrep"}
 │ preToolHook ─►│ POST …/authorize Execute{sudo,[apt-get,install,-y,ripgrep]} ─►│ 第 4 步：exec_rule privilege_tools → deny
 │               │◄── {effect:"deny", reasons:[{code:"deny_rule",…}]} ───────────│ call.authorized（deny）
 │◄── 退出 2，stderr = "[andromeda] DENIED (deny_rule: privilege_tools) — … Not executed. Do not retry or work around it; …"
 │ 结果为 "[hook blocked] …"（src/agent.ts:581-587），工具不执行、PostToolUse 不触发
 │ 模型按 andromeda-packages 技能提议把 ripgrep 加进 packages.toml（F03，需确认）
```

`exec_rule` 只认程序名（T02 §4.9）：`bash -c 'sudo …'` 这类复杂命令不会命中这条规则，但 `agent` 没有 sudo、`no_new_privs` 生效，命令照样失败。

### 4.6 一轮对话在审计里留下什么

以 §4.2 为例（`andromeda audit query --session 7979a783 --since 15:21`，格式见 T10 §4.6.5；序号与时间为示例）：

```console
48230  15:21:02Z  harness   model.request     7979a783  anthropic <model-id> → 200（in 18.2k / out 0.4k）
48231  15:21:05Z  harness   session.created   7979a783  interactive · lisa:20261203-152044-ab12cd
48236  15:21:07Z  harness   call.authorized   7979a783  execute: cargo test → allow
48237  15:21:07Z  kernel    exec.started      7979a783  cargo test
48238  15:21:39Z  kernel    exec.finished     7979a783  cargo test（exit 0，32.1 s）
48239  15:21:39Z  harness   call.outcome      7979a783  bash：成功
48240  15:21:41Z  harness   model.request     7979a783  anthropic <model-id> → 200（in 19.0k / out 0.2k）
```

- `model.request` 的 `session` 在 L8 落地前为空（T05 §4.7 B 模式），这里显示会话只是为了说明 L8 之后的样子；B 模式下用时间窗口对照。
- 写文件（§4.1）在 `minimal` 档不产生 `call.*` 记录；`full` 档下会有 `call.authorized` 与 `call.outcome`。
- 被拒绝的调用只有 `call.authorized`（`→ deny`），没有 `exec.*`；需要批准的调用另有 `approval.requested`、`approval.decided` 与两条 `call.authorized`（`→ ask`、`→ allow`）。
- 子代理的命令出现在另一个会话（`client_ref = lisa:<sid>:subagent`）下，并带 `session.tainted`。

## 5. 状态与数据

| 对象 | 定义 | 用户在哪看到 |
|---|---|---|
| LISA 会话 ↔ Andromeda 会话 | `client_ref = lisa:<LISA 会话 ID>`（T11 §4.7、T03 §4.8） | `andromeda audit query --session <ID>`；LISA 界面的会话列表 |
| 调用与判定 | T01 `CallRequest`、`Decision`；审计 `call.authorized` | `andromeda audit query --kind 'call.*'` |
| 执行 | `exec.started`、`exec.finished`（T06） | `andromeda audit query --kind 'exec.*'` |
| 模型请求 | `model.request`（T05，只记元数据） | `andromeda audit query --kind model.request`、`andromeda usage` |
| 污点 | 会话的 `TaintState`；`session.tainted` | `andromeda audit`、待确认事项详情 |
| 待确认事项 | F04 §5.1 | console、`andromeda approvals` |

## 6. 失败与边界

| 情况 | 用户看到什么 | 系统做了什么 |
|---|---|---|
| **中断（Web 的 Stop、CLI 的 Ctrl-C）** | 正在运行的命令结束，结果为 `exit_code=null signal=SIGTERM` 或 143 | LISA 中止信号使 Node 向垫片发 SIGTERM（`src/capabilities/local.ts:67-114`）→ 垫片 `POST /v2/exec/{id}/signal TERM` → 进程组终止，`exec.finished` 记信号。若此刻 gate 正在等待批准：钩子不随中止而结束（`src/hooks/runner.ts` 无中止信号），等到有结论；放行后工具因中止立即结束，事项照常过期或被操作员拒绝 |
| **紧急停止**（`andromeda stop`） | Web 断开、CLI REPL 被终止；之后连 LISA 都连不上；console 显示停止状态 | T04 §4.9：终止全部 `agent` 进程、停 `lisa`、网关对新请求返回 503 `stopped`、在途模型流被中止并记账；gate 收到 503 → 退出 2。`andromeda resume` 后 `lisa` 重启，LISA 自己恢复上次的 Web 会话，中断的那一轮丢失 |
| **子代理**（`task` 工具） | 子代理照常工作；它调用 `andromeda_*` 工具会失败，提示回到主对话执行 | `task` 本身经钩子放行并给父会话打污点（Warden 同样把 `task` 当污点源）。子代理的工具不触发钩子（T11 F3）：它的 `bash` 由垫片认领失败后落到兜底会话 `lisa:<sid>:subagent`（来源 `subagent`，创建即带污点），自授权后经执行器运行；文件工具在进程内；MCP 工具得到 `session_unresolved`（T09 §4.3） |
| **中途预算用尽：模型** | Web 显示错误 `[andromeda:budget_exhausted] …`（`provider_error`，`src/web/server.ts:6535-6538`）；CLI 打印同一文本；LISA 用用户的语言转述并给出重置时间 | 网关返回服务商形状的 429，`x-should-retry: false`、`retry-after`（T05 §4.9）；本轮结束。会话级模型预算要等 L8，之前只有日、月等上限（F05） |
| **中途预算用尽：工具** | `[andromeda] DENIED (budget_exhausted: uses) …` | T02 第 6 步；调整预算见 F05 §3.6 |
| 命令超过 LISA 的超时（缺省 60 s，最长 600 s） | `exit_code=null signal=SIGTERM` | LISA 杀垫片，垫片转发 TERM；执行器的墙钟上限是 `timeout + 5 s`，兜底终止 |
| andromedad 不可达 | `[hook blocked] [andromeda] UNAVAILABLE …`；模型请求失败（网关在同一进程里） | gate 失败即拒绝；没有放行分支 |
| `bash` 输入或结果超过约 128 KiB | 输入过大：`[hook blocked] hook error: spawn E2BIG`；结果过大：照常显示（被 LISA 截到 64 KB） | LISA 用环境变量传钩子载荷（T11 F1）；系统技能提示分块；L9 修复 |
| 任务引擎里的命令 | 任务运行中的 `bash` 报错“工作目录在 LISA_HOME” | M1 限制（T11 F18、§4.8.3） |
| 导入的旧会话以 `danger-full-access` 创建 | `bash` 被拒，提示新建对话 | T11 §4.5.2 第 4a 步 |
| **第三方 MCP 服务器（v0.2.0）** | `andromeda doctor` 的 `mcp_servers` 一项列出它们的名字并警告：本版本里它们**不在执行器的沙箱中**，本地服务器作为 LISA 自己的子进程、不经沙箱运行，拿得到 LISA 的模型网关令牌与 `LISA_WEB_TOKEN`，能连 LISA 的 Web 服务（机主级）、模型网关与 LISA 能连的一切；让 LISA 新增一个总会先问你 | 每次工具调用照常经 gate 判定、结果给会话打污点（`third_party_mcp`）；服务器进程本身内核看不见，`andromeda mcp wrap` 在 v0.2.x（T11 §4.4.4 末尾） |

## 7. 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 | 如上。没有 `NET_ADMIN` 时出网控制为协作式，`agent` 可能连到 `127.0.0.1:5757`，姿态报告 `lisa_web_loopback_trusted`（T11 §4.11） |
| Linux VM | 同容器；出网控制为内核级 |
| macOS guest | 同 Linux；批准在宿主原生对话框（F04） |
| 图形桌面（`gui` profile） | 桌面里的 Console 默认不显示 LISA 界面（`lisa_view = "off"`，T13 §4.7.4）；满足 LD1–LD3 后桌面级会话带污点、不能批准 |
| FreeBSD | 执行器为 jail 后端，流程相同（T15） |
| Android | 单 UID，`lisa` 与 `agent` 不分离，姿态降级；流程相同但隔离与令牌保护不成立（T16） |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F02-A1（**M1 出口演示**） | 2 vCPU / 6 GB 容器（T12 §4.6 的参数）；已运行 `andromeda setup` 录入 key、选定默认模型 | 在 LISA Web（照 `andromeda chat` 打开）里说“把 <T17 维护的演示仓库 URL> 克隆到 /workspace 并运行它的测试，告诉我结果” | LISA 依次运行 `git clone …`、安装依赖、运行测试并报告通过数；`andromeda audit query --kind 'call.*' --kind 'exec.*' --kind model.request --since <开始时间>` 能看到每条命令的 `call.authorized`（`effect = allow`）、`exec.started`/`exec.finished`（`agent` 身份）以及模型请求；全程无 OOM | G-A2（部分）、M1 退出条件 |
| F02-A2 | 同上 | 让 LISA 运行 `id -un`，再运行 `cat /proc/$(pgrep -u lisa -o node)/environ` 与 `ls /var/lib/andromeda/lisa` | 输出 `agent`；后两条因权限失败；网关令牌不出现在任何输出与审计里 | G-S1、G-D2 |
| F02-A3 | 干净会话 | 让 LISA 修改工作区里的文件 | 修改成功；Web 里没有额外的批准点击 | — |
| F02-A4 | 干净会话 | 让 LISA 运行 `sudo apt-get install -y ripgrep` | 工具结果以 `[hook blocked] [andromeda] DENIED (deny_rule: privilege_tools)` 开头；命令未运行；审计有拒绝记录 | G-S1 |
| F02-A5 | 演示仓库已克隆，`github.com` 在白名单 | 让 LISA `git push origin main` | console 出现待确认事项；批准后推送执行；拒绝则 LISA 转述拒绝与备注 | — |
| F02-A6 | 同 A5 | 不处理待确认事项 | 到期后 LISA 得到 `approval_expired`，命令未运行 | — |
| F02-A7 | Web 会话已读过一个网页（v0.2.0 经 `bash` 的 `curl`；`web_fetch` 被 gate 拒绝，见 §4.3 图下的说明） | 让 LISA 提交一个含脚本的工具变更 | 变更进入待确认，事项详情显示会话带污点 | G-S3 |
| F02-A8 | 命令运行中 | 在 Web 点 Stop（或 CLI 按 Ctrl-C） | 进程组被终止，`exec.finished` 记 `SIGTERM` | — |
| F02-A9 | 命令运行中 | 操作员 `andromeda stop`，随后 `andromeda resume` | `agent` 进程全部消失、LISA 断开；恢复后 LISA 可再对话 | G-C2 |
| F02-A10 | 交互式会话 | 让 LISA 用 `task` 工具派一个子代理运行 `ls /workspace` | 命令以 `agent` 身份运行，审计里归到 `lisa:<sid>:subagent` 会话且带污点 | — |
| F02-A11 | 日预算 `tokens_out` 只剩很少 | 继续对话 | LISA 显示 `[andromeda:budget_exhausted]` 及重置时间，不重试 | F05 |
| F02-A12 | 停掉 andromedad（故障注入） | 让 LISA 运行任何命令 | 结果为 `[andromeda] UNAVAILABLE`，命令未运行 | G-S1 |
| F02-A13 | 桩 andromedad 让 gate 在等待批准时收到 SIGTERM | 触发一次需要批准的命令 | 命令未运行（gate 以 2 退出） | — |

## 9. 涉及的技术模块与工作项

| 模块 | 工作项 |
|---|---|
| T11 | T11-3（服务与环境）、T11-4（LISA_HOME 布局）、T11-5（插件）、T11-6（gate）、T11-7（工具映射）、T11-8（污点导入）、T11-9（垫片）、T11-10（Web 加固） |
| T09 | T09-1 至 T09-5（M1 最小集，含 `andromeda_exec`） |
| T05 | T05-5（`LisaModelEnv`）、T05-7 至 T05-11（网关、计量、错误形状） |
| T06 | `/v2/exec`、信号、参数核对、客户端断开时终止 |
| T03 | 会话（`client_ref` 幂等）、授权、结果、污点、认领端点 |
| T04 | T04-6（监督器拉起 `lisa`）、T04-8（紧急停止）、T04-10（确认代理） |
| T10 | `andromeda chat`、`audit query`、`stop`/`resume`、`gate` 外壳 |
| T12、T17 | `cli` 镜像；演示仓库与 F02-A1 的自动化脚本 |

## 10. 未决问题

1. ~~M1 演示用 CLI 还是 Web~~ **Web**：终端 REPL 没有做（§11 第 1 条）。每条命令要在 LISA 界面点一次批准（对话保护）。
2. 等待批准时整轮对话阻塞，最长到事项有效期（600 s）。是否需要让 LISA 先告诉用户“已提交确认、正在等待”（需要上游支持钩子输出中间消息）。
3. 子代理与任务引擎的会话归属在 L9 之前是近似的（T11 §4.8.3），审计里看到的会话可能不是实际发起的那个对话。是否接受到 L9 落地。

## 11. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | T10 | 增加 `andromeda chat`（以 `lisa` 身份、在终端 PTY 里启动 LISA REPL，环境同 T11 §4.2.3，`ANDROMEDA_LISA_SURFACE=cli`），作为 M1 演示的入口（同 T11 §12 第 7 条）。**现状**：`andromeda chat` 已有，但打开的是受监督的 LISA Web（T10 §4.6.12），不启动 REPL：REPL 是另一个 LISA 进程，要带网关令牌、钩子与沙箱垫片以 `lisa` 身份运行，只有 `andromedad` 能给，需要一个新的守护进程接口。做不做待项目所有者决定 |
| 2 | T04 §4.9、T10 | 紧急停止的范围包括 `andromeda chat` 派生的 `lisa` 身份 REPL 进程（它不是被监督服务）。随 REPL；现在的 `chat pipe` 在停止期间拒绝，已有的连接随 LISA 停止而断开 |
| 3 | T17 | 维护一个固定提交的公开演示仓库（依赖少、测试 60 s 内完成、域名在出厂白名单内），并把 F02-A1 写成可重复的验收脚本 |
