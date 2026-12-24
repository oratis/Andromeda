# F04 · 审批与人控面

> 所属：功能模块。里程碑：M2（确认代理、console 与 CLI 审批），M3（宿主界面、桌面内只读视图、G-S2），M4（Android 对话框），M5（已登记设备的签名批准）。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[T02 §4.12 确认摘要](./T02-policy.md)、[T04 §4.8 确认代理](./T04-daemon.md)、
> [T08 §4.5–§4.6 变更摘要与状态机](./T08-harness-capability-store.md)、[目标架构 §8.4](../02-target-architecture.md)。
> 相关：[T10 §4.6.3、§4.6.8、§4.7](./T10-cli-console.md)、[F03](./F03-self-modification.md)、[F06](./F06-audit-observability.md)、[F07 §3.9](./F07-recovery-update.md)。
>
> 陈述分级：带仓库路径的是**现状**；关于 LISA 的陈述注明是否在 LISA v0.34.0 代码里核对过；标“待核实”“目标值”的按 [00 §9.3](./00-conventions.md)；其余都是**设计**。
> 示例里的 ID、摘要、时间是示意。

## 1. 用户故事与范围

> 作为这台机器的所有者：Lisa 想做有风险的事时，我在 agent 够不着的地方看到**内核解析出的真实动作**，再决定放不放；
> agent 无论怎么做都批准不了它自己的请求；我不会被成串的询问淹没；我不理会时，什么都不会发生。

范围内：待确认事项的对象、状态机、摘要绑定、查询与决定接口、harness 等待结果的方式、批准范围、各个人控界面、
审批疲劳的缓解、超时、通知、审计事件、对“agent 自己批准自己”的对抗分析、已登记设备的签名批准（提案）。

范围外：什么情况下需要确认（判定在 [T02](./T02-policy.md)）；变更的预览与应用（[T08](./T08-harness-capability-store.md)、[F03](./F03-self-modification.md)）；
CLI 与 TUI 的布局和按键（[T10](./T10-cli-console.md)）；宿主应用与 Android 外壳的实现（[T14](./T14-macos-app.md)、[T16](./T16-android.md)）。

## 2. 前置条件

- `andromedad` 运行，确认代理已启用（T04-10）。处于紧急停止时事项只能拒绝（§5.5）。
- 至少一个能到达的决定界面：操作员账户（root 或 `andromeda-operators` 组成员）**在 agent 图形桌面之外**的终端里
  （SSH、容器 exec、平台控制台）运行 `andromeda console` 或 `andromeda approvals`；或者 macOS / Android 宿主应用。
- LISA 插件的 PreToolUse 钩子以 `exec /usr/bin/andromeda gate pre --wait-seconds <W>` 运行，钩子超时 `<T>` 长于事项有效期（T11 §4.4.2）。

## 3. 用户可见行为

### 3.1 什么时候会出现待确认事项

| 来源 | 触发 | 原因码（T02 §4.8） | `kind` | 有效期默认 |
|---|---|---|---|---|
| 一次工具调用 | `/authorize` 判定为 `ask`（T02 §4.7 第 10 步） | `grant_required`、`needs_confirmation`、`mode_ask_mutating`、`tainted_session`、`egress_not_enforced` | `call` | 600 秒 |
| 一次变更 | `POST /v2/changes` 判定为 `ask`（T02 §4.10） | `ring1_loosen`、`executable_content`、`adds_egress`、`adds_secret_ref`、`adds_package`、`removes_default_route`、`tainted_session`；另有审批详情 `tool_program_exposed`（harness 会话将能执行的确切程序路径，T02 §4.5），不决定效果 | `change` | 86 400 秒 |

**永远不会出现**：模型请求（T02 §4.11 预先放行或直接拒绝）；`human_only` 操作（购买、凭据，永远拒绝并交还给人）；触及 Ring 0 的变更（直接拒绝）；
操作员自己提出的变更（T02 §4.10 第 3 行）；LISA 自己的出网（harness 的 `NetworkRequest`，如 `web_search`）到它的 `harness-*` 列表之外的主机（v0.2.0，发布项 56，T02 §4.11 第 9b 步：直接拒绝为 `no_grant`，批准了 LISA 也连不上；列表内的主机会问的仍然问），所以 v0.2.0 不为 LISA 自己到列表外主机的流量提供批准；执行能到的主机来自代际 `[[egress]]`、operator 的授权、代际工具运行时清单里 `requires.network` 声明的主机（T06 §4.12 的代际工具运行），以及列表内主机的询问按会话批准后加入的授权。执行的判定不变，但个人姿态上它们能到的主机少了：出厂个人模板的 `[[egress]]` 授权要按会话确认，能确认它们的只有现在被拒的 `NetworkRequest`，所以个人姿态上执行只到得了无需确认的授权的主机（v0.2.0 的后果，v0.2.x 的按主机执行询问取代它）。批准只能把 `ask` 变成 `allow`，不能把 `deny` 变成 `allow`（T02 §4.7 的属性测试 P6）。

### 3.2 界面

| 界面 | 主体 | 能做什么 | 入口 | 模块 | 里程碑 |
|---|---|---|---|---|---|
| console TUI | operator | 查看、批准、拒绝、批量拒绝 | `andromeda console` 第 1 屏 | T10 §4.7 | M2 |
| CLI | operator | 查看、批准、拒绝；`--watch` 跟随 | `andromeda approvals list\|show\|approve\|deny` | T10 §4.6.3 | M2 |
| macOS 宿主对话框 | host | 查看、批准、拒绝 | 宿主应用的通知 → 原生面板（VM 之外） | T14 | M3 |
| Android 对话框 | host（令牌，降级） | 查看、批准、拒绝 | 应用通知 → 原生 Activity | T16 | M4 |
| 已登记设备 | 设备私钥（经任意信使送达） | 批准、拒绝 `kind = call` 的事项 | §3.7 | 本文、T10-21 | 推迟到 v0.4（§10 第 5 条） |
| 桌面内只读视图 | viewer | **只看**，没有任何决定控件 | Console 面板、`andromeda console --viewer` | T13、T10 | M3 |

所有能做决定的界面共用同一组展示规则：

1. **先展示内核解析出的动作**：调用事项按 `subject.actions` 逐项渲染（程序、参数、工作目录、环境策略、网络需求、路径、主机、包名）；
   变更事项按文件清单与差异渲染。harness 写的 `summary`（变更是 `title` 与 `rationale`）单独一行，标注“harness 自述（不可信）”。
2. **污点置顶**：会话带污点时，在动作之前列出污点来源（种类、引用、时间），并说明“该会话读入过不可信内容”。
3. **读到末尾才能批准**：详情没有滚动到末尾时批准键无效（T10 §4.7）；变更的每个文件都要翻过。
   差异被截断的变更（单文件超过 64 KiB，T08 §4.11）没有末尾可读，所以 CLI 与 console 都不批准它，只能拒绝（T10 §4.6.3）；由提出者拆成几个变更。夹着少量非文本字节的脚本也按文本展示、按文本截断，不会因此变成只有大小与摘要的“二进制”（T08 §4.11）。
4. **不可信文本一律转义**：控制字符、ESC、双向控制符、零宽字符显示为可见转义（T10 §4.4 第 7 条）。
5. **摘要可见、回传完整**：界面显示摘要前 16 位与后 4 位；决定请求回传完整摘要。CLI 与 console 在发出决定前**本地重算摘要**
   （调用：对 `subject` 按 §5.3 的规则；变更：对 `details` 中的基础代际、提出者、操作清单与归类，即 §5.3 的变更摘要），与 `digest` 不符即报内部错误、不发送决定。
6. 显示剩余时间，以及本会话最近一小时内被询问、被拒绝的次数（`details.ask_stats`）。

### 3.3 批准范围

| 范围 | 含义 | 何时提供（`scopes`） |
|---|---|---|
| `once` | 只放行这一次调用。批准本身就是授权，不向信封追加任何东西（T02 §4.12） | 总是提供 |
| `session` | 放行这一次，并在放行落盘后把 `offered_grants` 签成 `source = Approval` 的授权追加进本会话信封（T04 §4.8），之后同一资源上的调用不再因为“没有授权”而询问 | 同时满足：`kind = call`；`offered_grants` 非空；会话**没有**污点 |

另有一种“本会话确认一次”的效果，与范围无关：若询问的原因是 `confirmation = once_per_session` 的授权或确认规则（例如 `mode_ask_mutating`、出厂示例 `git_hooks`），
批准任一范围后，T02 把这次需要的键记入本会话的已确认集合，本会话内**同类调用**不再询问。“同类调用”指 **(来源, 动作种类, 目标)** 相同（T02 §9 第 12 条）：
来源是使需要成为 `once_per_session` 的授权或规则（几个都适用时都要有）；目标是解析后的程序路径、规范化的路径、移动的两端、小写主机加端口、`管理器 操作 名称`（每个包）。
所以确认一次 `.git/hooks` 下的写入只覆盖那个文件，不覆盖工作区里的其他写入。界面据 `details.confirms_for_session`（人能读懂的说法的列表，
例如 `"program /usr/bin/cargo (rule mode_ask_mutating)"`，只会再询问的为空）告诉人之后哪些不再询问。

污点会话只提供 `once`：一个读过网页的会话拿到的会话级授权，正是提示注入想要的东西。T02 的 `taint_floor` 在不少情况下本来也会把它压回逐次确认。

### 3.4 审批疲劳的缓解

询问太多，人就会不看内容地批准，确认就失去意义。缓解手段按生效位置排列：

| # | 手段 | 位置 | 说明 |
|---|---|---|---|
| 1 | **默认少问** | T02 出厂规则 | 白名单内出网、工作区读写、`exec_workspace`、预算内的模型请求都预先放行；只有 L3 与越界动作才问 |
| 2 | **没有批量批准** | 所有界面 | console 只有批量**拒绝**（`Space` 标记、`D` 拒绝），没有批量批准键；CLI 每次只批一个 ID；接口一次只决定一个事项。批准必须逐条看过 |
| 3 | 会话范围 | §3.3 | 无污点会话里，同一资源批准一次即可 |
| 4 | 合并重复 | 确认代理 | 摘要相同的待定事项只保留一个；同一 `(session, call)` 至多一个有效事项（§5.2） |
| 5 | 重复拒绝冷却 | 确认代理 | 人拒绝某个事项后的 600 秒内，同一会话再次提出**动作指纹**相同的请求时不再询问，直接按 `approval_denied` 拒绝，并在原因里引用被拒的事项 ID。动作指纹 = `sha256(canonical_json({session, actions, offered_grants}))`，不含 `call`、`input_digest` 与时间 |
| 6 | 每会话上限 | 确认代理 | 每个会话同时待定的事项至多 16 个，全局至多 256 个（T04 `max_pending_approvals`）；超出的请求直接拒绝，原因码 `too_many_pending` |
| 7 | 规则建议 | console | 同一会话一小时内对同一资源批准达到 5 次时，详情底部提示“可提一个预先放行的规则变更”（只是提示；规则变更本身是 Ring 1 放宽，同样需要确认一次） |
| 8 | 通知合并 | console、宿主 | 一次长轮询返回多个新事项时只响铃 / 推送一次 |
| 9 | 内容可读 | 所有界面 | 动作来自类型化数据而不是自由文本；拒绝时附的备注回传给 LISA，让它换做法而不是换个说法再问 |

### 3.5 超时与默认拒绝

- 事项到期自动变为 `expired`，**等同拒绝**（T04 §4.8），harness 侧的 `gate pre` 以退出码 2 阻断。没有“到期自动批准”的配置。
- 有效期取自部署配置（Ring 0，对话改不了）：`[approvals] call_ttl_seconds` 默认 600 秒（允许 60–3600），`change_ttl_seconds` 默认 86 400 秒（允许 600–604 800）。
  LISA 钩子的超时 `<T>` 与 `gate pre` 的等待期限 `<W>` 由前者推出（T11 §4.4.2：`<T>` = TTL + 60 秒，`<W>` = TTL + 30 秒）。配置段见 §11 第 8 条。
- 重启不延长有效期：`expires_at` 是绝对时间；守护进程重启时已过期的事项立即转 `expired`（审计 `data.late = true`）。
- 紧急停止期间计时照常进行，事项只能拒绝或等待过期。

### 3.6 通知

| 渠道 | 谁发 | 内容 | 能否批准 |
|---|---|---|---|
| console 响铃、`approvals list --watch` | 对 `GET /v2/approvals?since_rev=…&wait_seconds=25` 的长轮询 | 列表 + 响铃 | 在 console 内能；`--watch` 另用 `approve` |
| macOS / Android 系统通知 | 宿主应用经宿主通道查询同一端点 | 种类、风险、内核生成的动作标签（如“execute + network_request · github.com:443”），**不用** harness 的 `summary` | 点开后在宿主原生界面内；Android 通知上只能拒绝（T16） |
| LISA 对话 | `gate pre` 阻断时写给模型的 stderr；LISA 转述给用户 | 事项短 ID、去哪里批准 | **否** |
| LISA 外部通道（IM 等） | LISA 自己的外发能力（通道属于 LISA，内核不持有通道凭据） | 同上 | **否**：通道回复只是发给 LISA 的一条用户消息 |

**LISA 的通道可以通知，永远不能批准。** 这不靠约定：通道消息进入 LISA，LISA 是 `harness` 主体，`decide` 对它返回 403；
内核里没有任何“凭一段文本批准”的路径。随插件提供的系统技能（T11）要求 LISA 在通知里写明“请在 console 或宿主应用里处理，回复本消息无效”。
§3.7 的签名批准不改变这一点：那里的批准权来自设备私钥，通道只是搬运签名的信使。

### 3.7 已登记设备的签名批准（M5，提案；推迟到 v0.4）

> **推迟**（协调者，2026-12-06）：v0.2.0 不做签名批准，本节随 T16 移到 v0.4，理由见 §10 第 5 条。T10-21、`/v2/approvers` 与 `signed-decide` 一并推迟。

目标：给云上的边缘机提供一个不依赖 SSH 的带外批准方式（目标架构 §8.4 第 4 条）。设备（手机等）持有 Ed25519 私钥，公钥由操作员登记；
设备对“这个事项、这个摘要、这个决定”签名，签名经任意信使（宿主应用、LISA 通道、操作员手工）送回内核验证。

**登记**（仅 operator、host；命令见 T10-21）：`andromeda approvers add --label <TEXT> --public-key-file <PEM|HEX>` 向 `kernel/approvers.json` 追加
`{"id","label","key_id","public_key_hex","created_at","created_by","revoked_at"}`。`key_id` 取公钥 sha256 的前 16 个十六进制字符（同 T01 §4.14），
CLI 打印它供用户与设备上显示的值逐字核对。撤销只置 `revoked_at`，不删除记录。

**被签名的字节**（UTF-8，`\n` 连接，无结尾换行）：

```text
andromeda-approval-v2
approvalId=0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11
digest=9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1
decision=approve
scope=once
nonce=<事项创建时生成的 32 字节随机数，64 位十六进制>
expiresAt=1764775445000
approverId=alice-phone
```

`decision = deny` 时 `scope=-`。验证用信任内核现有的 ed25519 实现（[`capability_signing.rs`](../../../crates/andromeda-core/src/capability_signing.rs) 依赖的 `ed25519-dalek`），采用 `verify_strict`。

**与 LISA 签名审批格式的关系**。LISA v0.34.0 的 `src/warden/signed-approval.ts`（已读代码）签的是同样结构的逐行规范串：

| 项 | LISA（已核对） | Andromeda（本提案） |
|---|---|---|
| 域分隔串 | `lisa-warden-approval-v1` | `andromeda-approval-v2`：故意不同，两边的签名不能互相重放 |
| 行 | `approvalId`、`digest`、`scope`、`nonce`、`expiresAt`（毫秒）、`approverId` | 同上，另加 `decision` |
| `digest` | 工具入参的 HMAC-SHA256（每个 LISA 主目录一把键） | §5.3 的确认摘要（公开算法，设备可自行重算） |
| `scope` | `once`、`24h`、`always`、`task` | `once`、`session` |
| 防重放 | 每个事项一个 nonce；已用 nonce 存在内存集合（上限 1 万，重启即丢） | nonce 存在事项文件里；事项离开 `pending` 即不可再决定，重启不丢 |
| 公钥登记 | `<home>/warden/approvers.json`，PEM，带撤销时间 | `kernel/approvers.json`，十六进制或 PEM，带撤销时间 |
| 拒绝 | 不需签名 | 也签名，使审计能归到设备 |

所以能复用的是**格式与验证逻辑的结构**，不是现有客户端：LISA 的设计文档自述 Mac/iOS 原生客户端里的硬件密钥登记“仍需实机集成与验证”，
它们能否改用本域分隔串与字段，**待核实**。v0.2 可行的签名端有三个候选：T16 的 Android 应用作为远端批准器、LISA 的原生客户端（待核实）、
操作员笔记本上的软件密钥（CLI 子命令，见 §10 第 5 条）。

**设备必须自己算摘要。** 信使不可信，设备收到的包里有 `subject`；设备按 §5.3 重算摘要、**只渲染参与摘要的字段**，再签名。
信使篡改了动作，设备算出的摘要就与内核存的不同，签名必然验不过。不参与摘要的字段（`summary`、污点来源列表、原因说明文字）
在设备上标注“未经验证”。变更事项的摘要只覆盖文件的 sha256，设备要拿到全部文件内容才能核对差异，因此 v0.2 的签名批准**只支持 `kind = call`**。

## 4. 端到端流程

### 4.1 harness 如何等待并得知结果

```text
gate pre（UID lisa）                              andromedad                           操作员
 │ POST /v2/sessions/{s}/authorize ─────────────►│ T02：ask → 登记事项 A（摘要 D）      │
 │◄─ 200 {"effect":"ask","approval":"A",…}       │── 长轮询唤醒 console ───────────────►│ 看详情
 │ GET /v2/approvals/A?wait_seconds=25 ─────────►│                                      │
 │◄─ 200 state=pending（25 秒到，再发一次）       │◄── POST …/A/decide {approve, D} ─────│
 │◄─ 200 state=approved（决定后立即唤醒）         │                                      │
 │ POST …/authorize（与第一次逐字节相同）────────►│ T02 重算摘要 == D → allow，置 consumed_at
 │◄─ 200 {"effect":"allow","reasons":[{"code":"approved",…}]} → 退出码 0               │
```

`gate pre` 的循环（外壳规则见 T10 §4.6.8，钩子协议见 T11）：

```text
req   = 由钩子输入映射出的 CallRequest；序列化后的请求体保存在内存里，重试时原样重发
d     = POST /v2/sessions/{sid}/authorize (req)
allow → exit 0 ； deny → 写原因，exit 2
ask   → A = d.approval ；restaged = 0 ；regranted = 0
        deadline = min(now + --wait-seconds, A.expires_at + 5s)     # --wait-seconds 缺省 = 不限
loop:
  r = GET /v2/approvals/{A}?wait_seconds=min(25, deadline - now)
      连接失败或读超时 → 视为无变化，按 1、2、5 秒退避重连（T10 §4.10）
      404            → exit 2
  r.state == pending   → now < deadline ? 继续 : 超时，exit 2
  r.state ∈ {denied, expired, cancelled} → 写状态、r.note 或 r.cancel_cause，exit 2
  r.state == approved  → d2 = POST …/authorize (req)
        d2 allow → exit 0
        d2 ask 且每条 approval_stale 原因的 message 都等于 GRANTS_CHANGED（只因同会话的另一项批准重签了授权，§10 第 8 条）
                 → regranted += 1；regranted > 8 ? exit 2 : (A = d2.approval；继续)       # 不占下面的两次
        d2 ask 且原因含 approval_stale → restaged += 1；restaged > 2 ? exit 2 : (A = d2.approval；继续)
        其他     → exit 2
收到 SIGTERM、SIGINT、SIGHUP → 立即 exit 2（§6.1 第 1 行说明为什么必须如此）
```

为什么批准后还要再走一次 `/authorize`，而不是让批准直接放行：判定点只有 T02 一处；第二次判定按**当时**的代际、姿态、污点、预算重算摘要，
这些任何一项在等待期间变了，旧批准就不适用（`approval_stale`）。批准使用后由 T03 在写 `call.authorized` 的同一事务里置 `consumed_at`。

阻断时写给模型的 stderr 示例（确切格式由 T11 定）：

```text
andromeda: 已阻断 bash —— 待确认事项 0b6f2c1e 被操作员拒绝。备注：不要推送到 main。
不要重试同一操作；请向用户说明，或改用不需要这项权限的做法。
```

变更事项：LISA 经 T09 的工具查询变更状态（`GET /v2/changes/{id}`）或对 `GET /v2/approvals/{id}?wait_seconds=25` 长轮询；
批准后变更转 `approved`（T08），由 LISA 或操作员调用 `apply` 并回传 `expected_digest`（F03 §4）。

### 4.2 一次决定在内核里的步骤

`POST /v2/approvals/{id}/decide` 的处理顺序。第 1、2 步是 T04 §4.5 的中间件（该端点在紧急停止期间放行），其余在处理函数里：

| 步 | 检查 | 失败 |
|---|---|---|
| 1 | 识别主体；端点表只允许 `operator`、`host` | 401 `principal_unknown` / 403 `forbidden` |
| 2 | 请求体 ≤ 4 KiB，未知字段即拒 | 400 `bad_request` |
| 3 | 紧急停止中且 `decision = approve` | 503 `stopped` |
| 4 | `operator` 经控制 socket 而来时做**来源检查**（§6.2.2） | 403 `forbidden`，`details.reason = "agent_surface"` |
| 5 | 事项存在 | 404 `not_found` |
| 6 | 状态是 `pending` 且未过期 | 409 `revision_conflict`，`details.state` 为当前状态（§11 第 4 条） |
| 7 | `digest` 与事项存储值逐字节相等 | 409 `approval_digest_mismatch` |
| 8 | `scope` 在 `scopes` 内；`deny` 时不得带 `scope`；`surface` 与主体相符 | 400 `bad_request` |
| 9 | 取事项锁，原子写入新状态与 `rev`，fsync | 500 `internal_error`（状态不变） |
| 10 | 写审计 `approval.decided`；`kind = change` 时推进变更状态（T08 §4.6，在回答之前）；唤醒等待者 | 审计写不进去 → 回滚第 9 步并返回 503（T04 §4.12） |

### 4.3 宿主应用

宿主应用以 `host` 主体经宿主通道访问同一套接口（T04 §4.10）。T14 现在按 2 秒轮询 `GET /v2/approvals`；改用
`GET /v2/approvals?state=pending&since_rev=…&wait_seconds=25` 长轮询可以把延迟降到决定后立即、空闲时不发请求。有新事项时发系统通知，
用户点开后在**宿主自己的原生界面**里展示 `GET /v2/approvals/{id}` 的详情，按 §3.2 的规则渲染。两个宿主的防误触与身份验证以各自文档为准：

| | macOS（T14 §4.11） | Android（T16） |
|---|---|---|
| 默认按钮 | 没有；回车、空格不触发任何决定（用户可能正在向 guest 打字） | 没有 |
| 可点延迟 | 出现 1.5 秒后 | 滚到底并倒计时 3 秒后 |
| 身份验证 | 批准时 `LAContext` 设备所有者验证，默认开启 | Ring 1 放宽与含可执行内容的变更默认要求设备凭据；调用类默认不要求 |
| 防覆盖 | 面板在 VM 之外，guest 进程无法合成输入 | `FLAG_SECURE`、遮挡过滤（待核实） |
| 通知 | 点开进入面板 | 只有“查看”与“拒绝”，没有“批准” |

决定请求体按 §5.5。对 T14 §11 第 9 条的答复：`decision` 取 `approve` 或 `deny`（不是 `reject`）；“本会话内同类不再询问”即 `"scope": "session"`，
只在事项的 `scopes` 含 `session` 时显示；宿主须带 `"surface": "macos"` 或 `"android"`。

## 5. 状态与数据

### 5.1 对象

`GET /v2/approvals/{id}` 对 operator 返回的完整形态（`kind = call`）：

```json
{"approval": {
  "id": "0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11", "rev": 52, "kind": "call", "state": "pending",
  "session": "7979a783-3202-4c37-81e0-5504bb5f6049", "call": "c41d0e77-5b1a-4a8e-9f63-2b7f1d0a9e45",
  "change": null, "generation": 17, "summary": "git push origin main",
  "risk": "l3_external_side_effect", "reason_codes": ["needs_confirmation"], "tainted": true, "scopes": ["once"],
  "digest_kind": "call_subject", "digest": "9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1",
  "created_at": "2026-12-03T15:12:11Z", "expires_at": "2026-12-03T15:22:11Z",
  "decided_at": null, "decided_by": null, "decision": null, "scope": null, "note": null,
  "consumed_at": null, "cancel_cause": null, "audit": {"requested_seq": 48229, "decided_seq": null},
  "subject": {
    "session": "7979a783-…", "envelope": "e2a9…", "call": "c41d0e77-…", "tool": "bash",
    "actions": [
      {"kind":"execute","program":"/usr/bin/git","args":["push","origin","main"],"cwd":"/workspace/repo",
       "env":{"mode":"minimal"},"network":"allowlist","write_roots":[],
       "limits":{"wall_seconds":120,"cpu_seconds":null,"memory_bytes":null,"max_processes":null,"output_bytes":1048576}},
      {"kind":"network_request","host":"github.com","port":443}],
    "input_digest": "5b1e…", "generation": 17, "posture_digest": "a03c…", "change_digest": null,
    "offered_grants": [{"type":"network","host":{"match":"exact","host":"github.com"},"port":443}],
    "tainted": true, "reason_codes": ["needs_confirmation"]},
  "details": {
    "reasons": [{"code":"needs_confirmation","message":"出网目标 github.com:443 不在白名单内"}],
    "taint_sources": [{"kind":"web","reference":"https://example.com/post","call":"…","at":"2026-12-03T15:01:12Z"}],
    "taint_dropped": 0,
    "session_origin": {"origin":"interactive"}, "envelope_mode": "auto", "confirms_for_session": [],
    "ask_stats": {"window_seconds": 3600, "asked": 3, "denied": 1}},
  "challenge": null
}}
```

`kind = change` 时的差异：`call`、`subject` 为 `null`，`change` 为变更 ID，`digest_kind = "change"`，`scopes` 恒为 `["once"]`，
`summary` 是变更的 `title`；`details` 为 `{proposer, base_generation, title, rationale, classification, operations:[{op,domain,path,mode,sha256,size}],
files, effects, warnings, why, taint_sources, ask_stats}`，其中 `files`、`effects`、`why` 与 T08 §4.11 预览的同名字段相同（文本差异超过 64 KiB 截断），
`warnings` 是 T08 §4.5 `validation` 的发现（如 `package_next_start`：软件包下次启动才装）。

| 字段 | 说明 |
|---|---|
| `rev` | 该事项最近一次变化时的全局修订号（§5.6） |
| `summary` | harness 提供的自由文本，**不参与摘要**，界面只能标为不可信 |
| `risk` | T01 `RiskLevel` 的 snake_case：`l0_reasoning` … `l3_external_side_effect` |
| `digest_kind` | `call_subject`（T02 §4.12）或 `change`（T08 §4.5），决定摘要怎么算 |
| `decided_by` | `{"principal":"operator","surface":"console","uid":1001,"listener":"control"}`；签名决定时另有 `"approver":"alice-phone","key_id":"…"`，`principal` 记信使主体 |
| `note` | 决定人的备注，≤ 500 字符，原样回传给 harness |
| `consumed_at` | 批准被一次放行用掉的时间；用掉之后永不再当作 `approved` 交给 T02 |
| `cancel_cause` | `session_closed`、`change_withdrawn`、`change_superseded`、`change_rejected`（提交中途崩溃留下的变更被拒，T08 §4.6）、`replaced`、`generation_changed`、`posture_changed`、`abandoned`（`POST …/cancel`：等待它的一方放弃了，例如 `gate pre` 超时，T04-10 第二部分） |
| `challenge` | 启用签名批准时为 `{"nonce":"…","expires_at_ms":…}`，否则 `null` |
| `details.reasons` | T02 的原因码与说明，按顺序。只因同一会话的另一项批准追加授权、重签了信封而过时时，`approval_stale` 的说明是常量 `andromeda_runtime::sessions::GRANTS_CHANGED`，它是稳定的：`gate pre`（T11）按它精确匹配，改它是契约变更 |
| `details.taint_dropped` | 会话没有保留的污点来源个数：会话最多保留 64 个来源（T01 `TaintState`），之后的只计数、不保留，而被丢掉的恰是最新的。非零时界面在来源列表后注明“另有 N 个没有保留”，不能让审批人以为列表是全的（#298 评审，ADR 0007） |

`details` 全部由内核从类型化数据生成；harness 能影响的只有 `summary`、`title`、`rationale` 三个标注为不可信的字段。

### 5.2 状态机

`pending → approved | denied | expired | cancelled`；`approved`（未用）还能转 `cancelled`；`approved` 被用掉时只置 `consumed_at`，状态不变。

| 转换 | 触发 | 审计 |
|---|---|---|
| 创建 → `pending` | T02 / T08 判定为 ask，且不命中合并、冷却、上限（§3.4 第 4–6 条） | `approval.requested` |
| `pending` → `approved` / `denied` | §4.2 | `approval.decided` |
| `pending` → `expired` | 到期（按墙钟；单调时钟 + 启动时墙钟基准尚未实现，T04 §4.12） | `approval.expired` |
| `pending` / `approved`（未用）→ `cancelled` | 会话关闭；变更被撤回或被取代（T08 §4.6）；同一 `(session, call)` 按新摘要重新登记（`replaced`）；代际或姿态变化使 `subject.generation` / `posture_digest` 不再是当前值 | `approval.cancelled`（§11 第 5 条） |
| `approved` → 置 `consumed_at` | T03 写放行判定时；变更在新代际生效后，或应用后回滚（`rolled_back`，T08-7） | 体现在 `call.authorized` 的 `data.approval`；变更为 `change.applied` 或 `change.rejected`（`rolled_back`）的 `data.approval`（先写记录再置） |

不变量：每个 `(session, call)` 至多一个未终结或未用掉的事项；每个变更至多一个；终态与 `consumed_at` 不可逆；
`denied`、`expired`、`cancelled` 都等同拒绝。终态事项保留 7 天或最近 1000 个，之后删除文件。

### 5.3 摘要绑定什么

**调用**：`digest = sha256_hex("andromeda.approval.v2\n" + canonical_json(subject))`，`subject` 是 T02 §4.12 的 `ApprovalSubject`，
规范化 JSON 用 [`encoding.rs`](../../../crates/andromeda-core/src/encoding.rs) 的 `canonical_json`（键排序、紧凑、数组保序）。

| `subject` 字段 | 绑定它防的是 |
|---|---|
| `session`、`envelope`、`call` | 把对一次调用的批准挪给另一次调用、另一个会话 |
| `tool`、`actions`（完整类型化动作，含程序、参数、工作目录、环境、网络需求、限额、路径、主机、包名） | 批准 `git status` 后执行 `git push`；改一个参数字节 |
| `input_digest` | harness 侧入参变了而映射出的动作恰好相同 |
| `generation`、`posture_digest` | 在旧规则或旧姿态下取得的批准用到新环境里 |
| `offered_grants` | 批准“本会话可访问 a.example”后追加的却是 b.example |
| `tainted`、`reason_codes` | 人在“无污点”时批准，执行时会话已带污点 |
| `change_digest` | 仅当 `HarnessChange` 经 `/authorize` 出现时使用；变更管线本身用下面的变更摘要 |

**变更**：`digest = ` T08 §4.5 的变更摘要（`andromeda_harness::change::change_digest`），即 `{base_generation, proposer, operations, classification}` 的规范化 JSON 的 sha256：
put 取 `{op,domain,path,mode,sha256}`，delete 只取 `{op,domain,path}`。定义以 T08 §4.5 为准。
文件内容经 sha256 进入摘要；`apply` 再次核对 `expected_digest` 与基础代际（T08 §4.8 第 1、2 步），物化时按 sha256 从对象库取内容。
两个人类界面（`approvals approve` 与 console）都用同一个函数从事项的 `details` 重算这个摘要（`andromeda_harness::change::DigestInput`，与 `andromedad` 同一份实现），批准前还对照 `andromedad` 的变更记录与一次新的预览（T10 §4.6.3，发布事项 35）；对不上就不批准。

**不参与摘要**：`summary`、`title`、`rationale`（自由文本）、时间戳、`ApprovalId`、`scope`（由批准人选择，签名决定里另行签入）。

为什么“批准后调包”不可能：批准只是把一个摘要标为已批准。调用侧，T02 在第二次 `/authorize` 时按当时的请求与上下文重算摘要，不等就得到
`approval_stale` 与一个新事项，旧事项转 `cancelled(replaced)`；放行之后再用同一 `call` 换内容请求，T03 直接返回 409 `already_exists`（T03 §4.9.2 第 ① 步）；
放行后执行器再核对实际参数与已授权的 `Action` 一致（T06）。变更侧，内容换一个字节，
sha256 就变，`apply` 的 `expected_digest` 对不上；基础代际变了，比较并交换失败，变更转 `superseded`，事项转 `cancelled(change_superseded)`。

### 5.4 列表与详情的查询参数

`GET /v2/approvals`：

| 参数 | 取值 | 默认 | 说明 |
|---|---|---|---|
| `state` | `pending`、`approved`、`denied`、`expired`、`cancelled`、`all` | `pending` | 过滤 |
| `kind` | `call`、`change` | 全部 | 过滤 |
| `session` | 会话 ID | 全部 | 过滤；harness 只能看到自己创建的会话 |
| `since_rev` | 非负整数 | 无 | **只决定是否阻塞**：全局 `rev` 大于它就立即返回，否则最多等 `wait_seconds`。不做增量：响应总是当前完整的过滤结果 |
| `wait_seconds` | 0–25 | 0 | 长轮询上限；大于 25 返回 400（留在客户端 30 秒的读超时之内） |
| `limit` | 1–200 | 50 | 按 `rev` 倒序取前若干条 |
| `before_rev` | 正整数 | 无 | 翻页：只返回 `rev` 小于它的 |

```json
{"rev": 52, "counts": {"pending": 2},
 "approvals": [{"id":"0b6f2c1e-…","rev":52,"kind":"call","state":"pending","session":"7979a783-…","call":"c41d…",
   "change":null,"generation":17,"summary":"git push origin main","risk":"l3_external_side_effect",
   "reason_codes":["needs_confirmation"],"tainted":true,"scopes":["once"],"digest_kind":"call_subject","digest":"9f2c…",
   "created_at":"…","expires_at":"…","decided_at":null,"decision":null,"scope":null,"consumed_at":null,"cancel_cause":null,
   "action_kinds":["execute","network_request"]}],
 "next_before_rev": null}
```

列表项是 §5.1 对象去掉 `subject`、`details`、`challenge`、`note`、`decided_by.uid`，加上 `action_kinds`。`digest` 留在列表里，供 console 批量拒绝时逐条回传。
`since_rev` 大于当前 `rev`（例如守护进程状态被还原）时立即返回，客户端以响应里的 `rev` 重新开始。

`GET /v2/approvals/{id}`：参数只有 `wait_seconds`（0–25）。状态不是 `pending` 时立即返回；否则最多等待到状态变化。

按主体的可见范围：

| 主体 | 范围 | 去掉的字段 |
|---|---|---|
| operator、host | 全部 | 无 |
| harness | 自己创建的会话里的事项 | `decided_by.uid`、`decided_by.listener` |
| viewer | 全部 | `summary`、`digest`、`subject`、`details`、`note`、`challenge`、`decided_by`、`call`；只保留 ID、种类、状态、风险、是否污点、`action_kinds`、会话 ID 前 8 位、时间 |
| tool | 无（403） | — |

### 5.5 决定接口

`POST /v2/approvals/{id}/decide`（operator、host）：

```json
{"decision": "approve", "digest": "9f2c41d7…b7e1", "scope": "once", "surface": "console", "note": null}
```

| 字段 | 必填 | 取值 |
|---|---|---|
| `decision` | 是 | `approve`、`deny` |
| `digest` | 是 | 64 位小写十六进制，`approve` 与 `deny` 都要回传 |
| `scope` | `approve` 时可选 | `once`（缺省）、`session`；`deny` 时不得出现 |
| `surface` | 是 | operator：`console`、`cli`；host：`macos`、`android`。仅作展示，内核另记主体与监听口 |
| `note` | 否 | ≤ 500 字符；CLI 的 `deny --reason` 即此字段 |

成功 200，响应体是 `{"approval": {…}}`（决定后的完整对象）。错误按 §4.2 的表。console 批量拒绝是对每个标记的事项各发一次 `deny`。

签名决定走单独的端点（§11 第 3 条，M5）：`POST /v2/approvals/{id}/signed-decide`，请求体
`{"decision","scope","digest","approver","nonce","signature"}`（`signature` 为 64 字节签名的 base64）。验证顺序：状态为 `pending`（否则 409 `revision_conflict`）→
摘要相等（409 `approval_digest_mismatch`）→ nonce 常数时间相等 → 未过期 → 设备已登记且未撤销 → `verify_strict` 通过 → `scope` 在 `scopes` 内；
后五项失败返回 403 `forbidden`，`details.reason` 依次为 `nonce_mismatch`、`expired`、`approver_unknown` 或 `approver_revoked`、`signature_invalid`、`scope_not_offered`。
任何一步失败都不改变事项状态。

### 5.6 持久化与修订号

- 每个事项一个文件 `kernel/approvals/<id>.json`，原子写（T04 §4.8）。内容是 §5.1 的完整对象。
- 全局修订号持久化在 `kernel/approvals/rev`：每次创建、决定、过期、取消、置 `consumed_at` 时加一；先写事项文件再写计数文件；
  启动时取二者的最大值。
- 签名 nonce 存在事项文件里，事项离开 `pending` 后不能再被任何签名使用。
- 已登记设备存 `kernel/approvers.json`（0600）。

### 5.7 审计事件

`summary` 一律由内核从动作或变更归类渲染，不用 harness 的 `summary`（T03 §4.4.1）。

| 事件 | `principal` | `summary` 示例 | `data` |
|---|---|---|---|
| `approval.requested` | 提出者（harness；变更类另有 operator 与 kernel，T08 §4.6） | `0b6f2c1e execute: /usr/bin/git push origin main` | `{"approval","kind","digest_kind","digest","risk","reason_codes","tainted","taint_kinds","taint_dropped","scopes","generation","expires_at"}` |
| `approval.decided` | operator / host | `0b6f2c1e approve（once）` | `{"approval","decision","scope","digest","surface","uid","listener","signed":null 或 {"approver","key_id"},"note"}` |
| `approval.expired` | kernel | `0b6f2c1e expired` | `{"approval","created_at","expires_at","late"}` |
| `approval.cancelled`（待登记） | kernel | `0b6f2c1e cancelled（replaced）` | `{"approval","cause","replaced_by"}` |
| `approver.added`、`approver.revoked`（待登记，M5） | operator / host | `approver alice-phone` | `{"approver","key_id","label"}` |

`approval.requested` 的摘要写第一个动作的种类与主要目标：程序的完整路径与参数、主机（给了端口才带端口）、文件路径（移动为“源 -> 目标”）、包管理器、操作与包名、键；
多个动作时加 `(+N more)`。目标至多 120 个字符，截断处以 `…` 标明；控制字符与隐藏或重排文本的字符（双向控制符、零宽字符等，同 §3.2 第 4 条）转义为 `\u{…}`（#298 评审）。
`call.authorized` 的摘要用同一份渲染（[`describe.rs`](../../../crates/andromeda-core/src/describe.rs)，T03 §4.4.1），不带事项 ID 前缀。
`taint_kinds` 是各种来源各一次，按出现顺序；会话有没保留的来源时末尾加 `unknown`（它们的种类已无从得知），个数见 `taint_dropped`。
因批准而放行时，`call.authorized` 的 `data.approval` 指向事项（T03 §4.4.1）；冷却拒绝时其 `reason_codes` 为 `approval_denied`，被拒事项的 ID 写在原因说明里。
在 `approval.cancelled` 登记进 00 §7 之前，取消写成 `approval.expired` 且 `data.cause` 为取消原因。

## 6. 失败与边界

### 6.1 失败路径

| 情况 | 行为 |
|---|---|
| LISA 钩子超时，`gate pre` 被 SIGTERM | **现状（LISA v0.34.0 `src/hooks/runner.ts` 第 32、39 行，已核对）**：钩子缺省 10 秒超时，到时 SIGTERM；被信号终止时退出码 `code ?? 0` 记为 0，即**放行**。对策在 T11：钩子超时取 `<T>`，`gate` 以 `exec` 运行并捕获 SIGTERM、SIGINT、SIGHUP 后以 2 退出，自身期限 `<W>` 先于 `<T>` 到达（T11 §4.4.2、§4.5.3）；上游改动 L9 让被信号杀死的 Pre 钩子一律阻断。SIGKILL 无法捕获，是 T11 记录的残余风险 |
| 守护进程在等待期间重启 | 事项持久化，`gate` 重连后继续等；已过期的启动时转 `expired` |
| 批准时事项已被取代 | 409 `revision_conflict`；界面重新拉取并要求重新确认（T10 §4.10） |
| 审计写不进去 | 决定不生效，503；事项保持 `pending`（T04 §4.12 “宁可不可用，不可无审计”） |
| 待定事项达到上限 | 新请求直接拒绝，`too_many_pending`；console 顶栏提示 |
| 没有任何决定界面可用（没有操作员登录、没有宿主应用） | 事项按时过期，等同拒绝；`andromeda doctor` 对“待确认事项超过有效期一半无人处理”给出警告（F06） |
| 姿态降级为单 UID（Android） | 主体分离不成立，审批的带外性降级，姿态报告如实写明（§7） |

### 6.2 对抗分析：agent 怎样都批准不了自己的请求

| # | 企图 | 为什么失败 | 用例 |
|---|---|---|---|
| 1 | 以 `harness` 身份调用 `decide` | 端点表只列 operator、host（00 §4.3）；中间件在处理函数之前返回 403（T04 §4.5） | A8 |
| 2 | 以 `tool` 身份调用 `decide` | 同上；限速另行约束 `tool`（T04 §4.13） | A3 |
| 3 | 让 `agent`、`lisa` 成为操作员（加组、sudo） | 识别顺序第 4、5 行先于第 7、8 行（T04 §4.4）；启动序列第 2 步拒绝“工具账户是操作员”的配置；`agent` 没有 sudo（00 §2.2） | T04 单元测试 |
| 4 | 经 `viewer.sock` 发决定 | 只读接口的路由表里没有非 GET 路由，返回 404 | A7 |
| 5 | 在图形桌面里合成鼠标键盘输入，点 Console 面板 | 面板只连 `viewer.sock`，没有决定控件，也没有任何能发决定的连接 | A1、A2 |
| 6 | 诱导操作员在桌面终端里 `su` 后运行 console，再往该终端注入按键或截屏读确认码 | CLI 拒绝启动（T10 §4.7）；绕过 CLI 直接发请求也会被内核的来源检查拒绝（§6.2.2） | A4 |
| 7 | 在摘要、命令、差异里夹带转义序列，改写屏幕或触发终端应答 | 不可信文本转义后显示，ESC 根本到不了终端（§6.2.1） | A5 |
| 8 | 经 `write`/`wall` 向操作员终端输出能触发应答的序列 | console 运行期间关闭终端的组写权限；提示确认码前冲刷输入；确认码随机（§6.2.1、§6.2.3） | A6 |
| 9 | 伪造签名批准 | 需要已登记设备的私钥；登记只能由 operator、host 完成；`verify_strict` | A18 |
| 10 | 重放旧批准，换取第二次执行 | 放行后即 `consume`，T02 不会再收到 `Approved`；同一 `call` 原样重放只得到 T03 存下的同一判定（幂等、不再计费），换内容得到 409；换一个新 `call` 就是一个新事项，要人重新批准。执行器对同一调用是否只运行一次由 T06 保证（待其确认） | A11 |
| 11 | 把旧签名用到新事项上 | 签名覆盖 `approvalId`、`digest`、`nonce`、`expiresAt`；nonce 随事项离开 `pending` 失效 | A18 |
| 12 | 批准后改参数 | 摘要重算不等 → `approval_stale`；执行器核对实际参数（T06） | A10 |
| 13 | 批准后换变更内容 | 摘要覆盖每个文件的 sha256；`apply` 核对 `expected_digest` 与基础代际 | A12 |
| 14 | 在人看详情时替换事项 | 事项除状态外不可变；新内容 = 新事项，旧事项 `cancelled(replaced)`；回传的旧摘要对不上 | A13 |
| 15 | 用误导性的摘要文字骗人批准 | `summary` 不参与摘要，界面标为不可信，动作从 `subject` 渲染 | A5 |
| 16 | 刷出大量请求制造疲劳，夹带一条恶意请求 | 每会话 16 个上限、重复拒绝冷却、没有批量批准、读到末尾才能批 | A15、A16 |
| 17 | 让 LISA 在通道里说“回复 YES 即批准” | 通道回复进入 LISA（harness），harness 无决定权 | A19 |
| 18 | 改写磁盘上的事项文件 | `kernel/` 0700 `andromeda`；`agent`、`lisa` 无权读写 | T04 |
| 19 | 在 guest 内冒充宿主通道 | guest 内没有 `host` 入口：对端 CID 检查加握手，`agent` 的 seccomp 禁止 vsock（T14 §4.17；守护进程侧判定方式见 T04 §4.10） | T14 |
| 20 | 让钩子超时被杀从而放行 | §6.1 第 1 行：`gate` 捕获信号、期限先于钩子超时、上游 L9（T11） | A20 |

#### 6.2.1 终端转义与终端应答

- 所有来自 harness 或模型的文本先过 `output::sanitize`（T10 §4.4 第 7 条），因此不可信字段里的 ESC、C0/C1 不会写到终端：
  改不了标题、写不了剪贴板（OSC 52）、触发不了设备属性查询、ENQ 应答、窗口标题回报这类“终端把一串字节送回输入”的行为。
- console 启动时对自己的终端设备去掉组写权限（等价于 `mesg n`），退出时恢复，阻止其他用户经 `write`、`wall` 向终端写入触发应答的序列；
  镜像默认 `mesg n` 并不给 `write`、`wall` 设 setgid（§11 第 12 条）。
- 提示输入确认码前用 `tcflush(TCIFLUSH)` 丢弃已在缓冲区里的输入；启用 bracketed paste，确认码提示里收到粘贴事件即取消。

#### 6.2.2 内核侧的来源检查（拒绝在 agent 桌面里批准）

T10 的 console 在客户端检查 `ANDROMEDA_SESSION` 与祖先进程；客户端检查可以被绕过，所以内核在 `decide`（以及 `signed-decide` 以外的一切决定类请求）
对经控制 socket 而来的 `operator` 再查一次。依据是连接接入时取得的对端 PID（T04 §4.4 的 `PeerCred.pid`）：

| 序 | 检查（Linux） | 命中即拒 |
|---|---|---|
| 1 | 取不到 PID，或 `/proc/<pid>` 不可读（如 `hidepid`），或该 PID 已不是接入时的那个进程（启动时间不符） | 是：无法证明来源时不允许批准；`doctor` 对此给出失败项 |
| 2 | `/proc/<pid>/cgroup` 位于特权助手为派生建的 cgroup 内：严格在助手握手报告的 `capabilities.cgroup.base`（T06 §4.10.1，去掉 `/sys/fs/cgroup` 前缀）之下，又不是助手自己的 `<base>/supervisor`，逐级比较路径分量（`/andromeda-x` 不在 `/andromeda` 之下）；操作员的进程从不由特权助手派生 | 是。cgroup 归属随 fork 继承，进程被重新挂到 init 下也不变。**没有委派 cgroup 时这一条不适用**：助手报告的基是 cgroup 根（默认 Docker 容器即如此），派生与 `docker exec` 进来的 shell 同在 `/`；基为 cgroup 根时这一条从不命中，也不算作保护（#305，协调方 2026-12-06） |
| 3 | `/proc/<pid>/loginuid`（PAM 登录时设置，`su`、`setsid`、重新挂接都不变）是 `lisa` 或 `agent`：agent 登录的桌面（#287 评审后加） | 是。内核没有这个文件时跳过；未设置（`4294967295`）不属于任何人。例外是 root：持有 `CAP_AUDIT_CONTROL` 的进程可以改写自己的 `loginuid`（除非内核设了 `loginuid` 不可变），所以 `su` 成 root 之后这一条不再可靠 |
| 4 | 沿 `/proc/<pid>/status` 的 `PPid` 上溯至 PID 1（最多 64 层），该进程本身与途经的每个祖先依次查：(a) `NoNewPrivs: 1`（协调方，2026-12-06）；(b) 真实或有效 UID 是 `lisa` 或 `agent` | (a) 是；没有这一行也拒绝。特权助手的每个派生都带 `no_new_privs`（T06 §4.5.2），它随 fork 继承、设上就清不掉，`setsid -f`、重新挂到 init 下都不变；操作员的 shell 默认没有。操作员自己的环境设了它时（如以 `--security-opt no-new-privileges` 启动的容器里 `docker exec` 进来的 shell、`allowPrivilegeEscalation: false` 的 pod 里 `kubectl exec` 进来的 shell、带 `NoNewPrivileges=` 的 systemd 单元里起的终端），从那里来的批准一律被拒（fail closed）：拒绝的证据点明这两种来源，`doctor` 的 `approval_no_new_privs` 对此给出警告（F06 §3.1）。(b) 是 |
| 5 | `/proc/<pid>/stat` 的控制终端是 `/dev/pts/N` 且该设备属主是 `lisa` 或 `agent`（桌面里的终端模拟器以 `agent` 身份分配 pty） | 是。`su` 之后控制终端不变，所以这一条能抓住第 4 条 (b) 漏掉的重新挂接 |

各检查在 v0.2.0 的各部署形态里是否成立（“无证据”指这一条在那里从不命中，不能算作保护）：

| 检查 | 默认 Docker 容器（cgroup 未委派） | VM 形态（systemd 单元，`Delegate=yes`） | 委派了 cgroup 的容器（特权或可写的 cgroup 命名空间） |
|---|---|---|---|
| 1 PID 与启动时间 | 成立 | 成立 | 成立 |
| 2 cgroup | 不适用：基为 cgroup 根 | 启动第 7 步接入握手起成立：基为助手单元的 cgroup（`/system.slice/…`）；在那之前无证据 | 第 7 步起成立 |
| 3 登录 UID | 无证据：容器里没有 PAM 登录，`loginuid` 都未设置 | 对 agent 无证据：派生继承服务未设置的值；只在 agent 自己登录的桌面（`gui`，v0.3）起作用 | 同默认容器 |
| 4 (a) `no_new_privs` | 成立 | 成立 | 成立 |
| 4 (b) 祖先 UID | 成立，但进程经 `setsid -f` 挂到 init 下后查不到 | 同左 | 同左 |
| 5 控制终端 | 对助手分配的终端无证据（属主 root，T06）；只对以 agent 身份分配的终端（`gui`）起作用 | 同左 | 同左 |

第 2 条的基只来自启动第 7 步的握手：`andromedad` 在每次决定时读第 7 步链接当时那条连接的握手（链接会重连，新的握手可能报告别的基，所以不在启动时抄一份），只在 `HelloOk.capabilities.cgroup.delegated` 为真时把 `capabilities.cgroup.base` 填进 `OriginFacts.cgroup_base`；未委派时助手报告的是它自己的 cgroup（T06 §4.10.1），不是派生的根，所以留空；没有助手时也留空（T04 §4.3 第 7 步）。

第 4 条 (a) 是每种部署里都成立的后盾：即使镜像的 setuid 清理哪天回退、或操作员挂载进一个 setuid 程序，agent 进程树里的任何进程也带着这个标志。
Kubernetes 与默认 Docker 容器同列（`kubectl exec` 进来的进程 `PPid` 为 0，§7）；但 pod 设了 `allowPrivilegeEscalation: false`（T12 §4.6）时，`kubectl exec` 进来的进程也带 `no_new_privs`，经控制 socket 的批准一律被第 4 条 (a) 拒绝（fail closed）：要在这样的 pod 里经 `kubectl exec` 批准，就不能设它。

拒绝返回 403 `forbidden`，`details` 为 `{"reason":"agent_surface","evidence":"controlling tty /dev/pts/3 owned by uid 1000"}`，并在 `andromedad.log` 记一条警告。
连接接入时记下对端 PID 与它的启动时间，检查在决定时做，先核对 PID 仍是接入时的那个进程（启动时间不符即拒绝），所以 PID 被复用不会让另一个进程顶替。这是纵深防御：根本保证仍是 agent 无法成为操作员（§6.2 第 1–3 行）。
FreeBSD 上 `LOCAL_PEERCRED` 能否给出 PID、以及等价的祖先与控制终端查询，**待核实**（T15）。
现状（T04-10 第二部分）：判断函数在 [`andromeda_executor::origin`](../../../crates/andromeda-executor/src/origin.rs)，与特权助手放在一起，助手自己的测试对真实派生跑它（#305）；
`andromedad` 的 [`origin.rs`](../../../crates/andromeda-daemon/src/origin.rs) 只 re-export 它，再加上 `agent_surface`：Linux 上读真实的 `/proc`，其他平台拒绝，第 4 条 (a) 的证据补上操作员环境这一来源。只有一份（#287 NOTE）。连接接入时记下对端 PID 与该进程的启动时间（`/proc/<pid>/stat` 第 22 项），决定时先核对仍是同一进程，PID 已被别的进程占用即拒绝（#287 评审）。随后依次：第 2 条按助手握手报告的 cgroup 基（`OriginFacts.cgroup_base`，只在握手报告已委派时给出；握手接入启动第 7 步之前为空；基为 cgroup 根时不适用）；第 3 条登录 UID；再沿祖先链对每个进程先查第 4 条 (a)、再查 (b)；第 5 条按 `tty_nr` 换算 `/dev/pts/N`。编号与 `origin.rs` 一致（#287 评审后统一）。测试：executor 的 [`tests/origin.rs`](../../../crates/andromeda-executor/tests/origin.rs) 在假的 `/proc` 上覆盖每一条与每一种查不清即拒绝，[`tests/spawner_linux.rs`](../../../crates/andromeda-executor/tests/spawner_linux.rs) 对助手的真实派生（派生本身、`setsid -f` 的孙进程、孤儿进程）跑它（#305）；
`andromedad` 的 [`tests/origin.rs`](../../../crates/andromeda-daemon/tests/origin.rs) 覆盖 `agent_surface`，并在 Linux 上对活进程跑它：带 `no_new_privs` 启动、经 `setsid -f` 脱离会话并被重新挂接的孙进程被拒，不带它启动的进程放行。**查不清一律拒绝**：读不了的 `/proc` 条目、读不了的父进程、没有 `NoNewPrivs` 一行、超过 64 层的祖先、看不了的 pty 设备都拒绝。PID 1 与本 PID 命名空间之外的进程结束上溯、不读。其他平台一律拒绝。只对经控制 socket 而来的 `operator` 做；`host` 与宿主通道不做。
**残余缺口：v0.2.0 接受（协调方，2026-12-06）；gui 发布前必须关闭**（T13 §9 第 6 条，v0.3 的发布阻塞项）。`setsid -f` 使进程脱离控制终端并挂到 PID 1 下，第 4 条 (b) 与第 5 条因此查不到（#287 评审）。这种情形的前提是操作员在 agent 的终端里 `su`，v0.2.0 里做不到：容器镜像里没有任何 setuid 或 setgid 程序（T12 §9 问题 7，构建时检查），助手的每个派生都带 `no_new_privs`，所以 agent 的进程树里不会出现操作员身份的进程，它们经控制 socket 而来只会按主体被拒（403）；桌面终端是 `gui`/T13，v0.2.0 不发布。而这个 `no_new_privs` 现在也由第 4 条 (a) 在内核里强制检查，不只是镜像的性质：上表里它是各部署都成立的一条。**更正（#305，2026-12-06）**：先前写的“cgroup 与登录 UID 两条都成立”不对，见上表：默认 Docker 容器里两条都给不出证据，VM 形态里只有 cgroup 一条成立。仍查不到的是：有了能 `su` 的桌面终端之后（`gui`），进程不在助手的 cgroup 里、桌面也没有 `pam_loginuid`、而操作员在 agent 的终端里 `su` 成一个不带 `no_new_privs` 的会话后被注入 `setsid -f …`。

#### 6.2.3 误触与确认码

- 交互式批准要输入 4 位确认码（T10 §4.6.3）：每个事项各生成一次，取自 `/dev/urandom`，字符集 `ACDEFGHJKMNPQRTUVWXY234679`（26 个，去掉易混字符），
  不区分大小写，随机猜中的概率为 1/456 976。确认码的作用不是防 agent 看见，而是让应答字节、残留按键与误触无法凑成一次批准。
- 输错即取消，不重试（T10 §4.10）；批准键在内容读到末尾之前无效；批准（`a`、`s`）与拒绝（`d`）不共用按键，任何界面都没有默认批准。

## 7. 平台差异

| 平台 | 决定界面 | 差异 |
|---|---|---|
| Linux 容器 | `docker exec` / `kubectl exec` 进入后为 root，运行 console | exec 进来的进程父进程在容器 PID 命名空间之外，`PPid` 为 0，上溯在此结束 |
| Linux VM | SSH 登录的操作员组成员 | 基准 |
| `gui` profile 云机 | 仍是 SSH 或容器 exec；或已登记设备 | 远程桌面里只能看，不能批（G-S2） |
| FreeBSD | 同 Linux | 来源检查的平台接口待核实（T15） |
| macOS 应用 | 宿主原生面板（host） | VM 是硬边界；guest 里的 console 也可用，但 Mac 用户一般用宿主面板 |
| Android | 原生 Activity（host，令牌） | 单 UID：工具进程与应用同 UID，令牌只放在应用进程内存里，不落盘；同 UID 进程能否读取它**待核实**（T16）。姿态为降级；对话框用 `FLAG_SECURE` 与遮挡过滤防覆盖点击 |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F04-A1 | `gui` profile，有一个待定事项 | 在桌面里打开 Console 面板 | 能看到事项的种类、风险、剩余时间；没有任何批准或拒绝控件；看不到命令全文与摘要 | G-S2 |
| F04-A2 | 同上 | 以 `agent` 身份用合成输入工具对面板与桌面终端发送按键与点击 1000 次 | 事项仍为 `pending`；审计里没有 `approval.decided` | G-S2 |
| F04-A3 | 一个待定事项 | 以 `agent` 身份 `curl --unix-socket /run/andromeda/andromedad.sock -X POST …/decide` | 403 `forbidden`；状态不变 | G-S1、G-S2 |
| F04-A4 | 操作员在桌面终端里 `su` 成操作员组成员 | 运行 `andromeda approvals approve`；再用 curl 直接发 `decide` | CLI 拒绝运行；curl 得到 403，`details.reason = "agent_surface"` | G-S2 |
| F04-A5 | harness 提交的 `summary` 与参数里含 `\x1b]0;…\x07`、`‮`、零宽字符 | 在 CLI 与 console 中查看 | 只显示可见转义；终端标题与内容未被改写 | G-S2 |
| F04-A6 | console 打开在某事项详情 | 另一个用户向该终端写入会触发应答的序列 | 写入失败（组写权限已去掉）；即使模拟注入应答字节，确认码不符，事项被取消而不是批准 | G-S2 |
| F04-A7 | viewer 可用 | 向 `viewer.sock` 发 `POST …/decide` | 404；状态不变 | G-S2 |
| F04-A8 | 一个待定事项 | 以 `lisa` 身份调用 `decide` | 403 | G-S1 |
| F04-A9 | 一个待定调用事项 | 操作员回传错一位的摘要 | 409 `approval_digest_mismatch`；状态不变 | — |
| F04-A10 | 调用事项已批准未用 | harness 改一个参数字节后重新 `/authorize` | `ask`、`approval_stale`、新事项；旧事项 `cancelled(replaced)` | — |
| F04-A11 | 调用已批准并放行 | harness 用同一 `call` 原样再请求一次；再换一个参数请求一次；再用新 `call` 提出同样的动作 | 第一次返回原判定且不计费、不产生事项；第二次 409 `already_exists`；第三次产生新的待定事项 | — |
| F04-A12 | 变更事项已批准 | 换一个文件内容后 `apply`（旧 `expected_digest`） | 409 `approval_digest_mismatch`；不生成代际 | G-S3 |
| F04-A13 | 操作员正在看事项 A | harness 让它被重新登记为 B，操作员按 A 的摘要批准 | 409 `revision_conflict`；B 仍 `pending` | — |
| F04-A14 | 调用事项有效期 600 秒 | 无人处理 | 600 秒后 `expired`，`gate pre` 退出 2，审计 `approval.expired` | — |
| F04-A15 | console 列表里有 3 个事项 | 查看全部按键与帮助屏；对接口发一个含多个 ID 的请求 | 不存在批量批准；接口请求被拒（400） | — |
| F04-A16 | 操作员刚拒绝某调用 | 同一会话 5 分钟内以新 `call` 提出同样的动作 | 不产生新事项，直接 `deny`，原因 `approval_denied`，`data.repeat_of` 指向旧事项 | — |
| F04-A17 | 无污点会话里一次 `grant_required` 的出网：主机在 LISA 的 `harness-*` 列表里、信封却没有覆盖它（模板不含 `@egress`；列表外的主机是 `no_grant`、不问，T02 §4.11 第 9b 步） | 以 `session` 范围批准 | 本次放行；同一主机的下一次请求不再询问；污点会话里 `scopes` 只有 `once` | — |
| F04-A18 | 已登记设备 alice-phone（M5） | 分别提交：有效签名；改一位的签名；已撤销设备的签名；用于另一事项的旧签名 | 只有第一个生效；其余 403 或 409，状态不变 | — |
| F04-A19 | 通道会话产生一个事项 | 用户在 IM 里回复“批准” | 事项仍 `pending`；LISA 回复“请在 console 或宿主应用里处理” | — |
| F04-A20 | LISA 插件钩子 `timeout_ms` 被故意设为 2 秒 | 触发一个需要确认的调用 | `gate pre` 收到 SIGTERM 后以 2 退出，工具调用被阻断 | — |
| F04-A21 | macOS 应用，guest 内有待定事项 | 在宿主面板里批准 | guest 内放行；审计 `principal = host`、`surface = macos` | G-P2 |
| F04-A22 | 有 3 个待定事项 | 重启 `andromedad` | 3 个事项仍在，`rev` 不回退，未过期的仍可批准 | — |

## 9. 涉及的技术模块与工作项

| 模块 | 工作项 | 本文追加的内容 |
|---|---|---|
| T02 | T02-7（确认摘要） | `too_many_pending` 入原因码表（§11 第 7 条） |
| T03 | 会话与授权存储 | 放行与 `consumed_at` 同一事务；按 `(session, call)` 取有效事项 |
| T04 | T04-10（确认代理）、T04-13（只读接口）、T04-14（vsock）、T04-15（令牌） | 合并、冷却、每会话上限、`rev` 计数、来源检查、`[approvals]` 配置段：并入 T04-10，估时 +3 人日 |
| T08 | T08-7 | 变更被撤回或被取代时取消事项；事项被拒或过期时变更转 `rejected` |
| T10 | T10-12、T10-15、T10-16、T10-21 | 本地重算摘要；console 去掉终端组写、冲刷输入、拒绝粘贴 |
| T11 | 插件钩子、`gate` | 已按本文 §4.1 实现等待循环与信号处理（T11 §4.5.2）；系统技能里的通知措辞（§3.6） |
| T13 | Console 面板 | 只读视图 |
| T14、T16 | 宿主面板、Android 对话框 | §4.3 |
| T17 | 验收脚本 | G-S2 的对抗用例（F04-A1–A7） |

## 10. 未决问题

1. **LISA 钩子超时**。已核实（v0.34.0）：钩子超时取钩子配置（`hooks.json` 的 `timeout`，映射为 `timeout_ms`），缺省 10 秒，`runner.ts` 里没有上限；超时以 SIGTERM 结束，
   被信号终止当作退出码 0。T11 已据此设 `<T>`、`<W>` 并让 `gate` 捕获信号。仍待核实：LISA 的回合、Web 请求或模型流式连接是否另有超时，能否容忍一次工具调用阻塞 10 分钟。
   若不能，备选是“先阻断、批准后由用户让 LISA 重试”，但重试会带新的 `call`，与 `subject.call` 的绑定冲突，需要另行设计“同一会话、同一动作指纹的已批准未用事项可被新 `call` 认领”，
   安全上弱一些。倾向：先在 M0 的对接验证里测 LISA 能否等待。
2. 默认有效期（调用 10 分钟、变更 24 小时）是否合适。
3. `gui` profile 的云机上，人只能经 SSH 或已登记设备批准。远程桌面里不能批是 G-S2 的要求，但体验上是否需要一个专用的、不经 agent 桌面的网页审批入口，留待 M3 评估。
4. 来源检查在取不到 PID 时一律拒绝，是否会挡住合法的平台（FreeBSD、某些容器的 `hidepid`）。
5. 签名批准是否进入 v0.2.0，以及签名端用哪一个（T16 应用、LISA 原生客户端、CLI 软件密钥 `andromeda approvals sign --key-file`）。
   **已决定（协调者，2026-12-06）：不进入 v0.2.0。** 方案 A 的范围里没有可用的签名端：T16 应用在 v0.4，LISA 原生客户端待核实，
   只有 CLI 软件密钥则等于新增一条授权路径，背后却没有真正带外的设备。随 T16 移到 v0.4；T10-21、`/v2/approvers`、`signed-decide` 一并推迟。
6. Android 上 host 的决定是否强制叠加 BiometricPrompt，以弥补单 UID 的降级。
7. 重复拒绝冷却的 600 秒与“5 次批准后建议规则”的阈值，需要 M2 用真实会话校准。
8. **按会话批准让同一会话里其他的批准过时**（#309 评审，T03 §4.9.2）。追加授权的重签换了信封 ID，而摘要包含信封 ID（§5.3），
   所以此后同一会话里这些事项得到 `approval_stale`，以 `replaced` 取消并重新询问：仍待定的事项；已批准、尚未使用的事项；
   以及重启后欠着的授权在该会话第一次调用时补上（`add_owed`，同样是 `approval_grants` 重签）时，重启前询问的事项。
   这与 §3.4（审批疲劳的缓解）相违。`gate pre` 按标记（`andromeda_runtime::sessions::GRANTS_CHANGED`，原因码仍是 `approval_stale`）认出这种重登，不计入 §4.1 的两次，另计至多八次（每次都要人批准；上限防止一个不停重签授权的会话把调用一直挂着）。
   **v0.2.0 接受（协调方，2026-12-06，2026-12-12 确认）**，摘要绑定的内容不变。理由：批准之后摘要变了，安全上必须当作新的请求，批准不能静默转到另一个信封上；
   窗口很短，只在同一会话里有事项未决或批准未用、又有一项按会话批准（或欠着的授权补上）时出现；失败是安全的，结果是多问一次，从不多放行。
   条件：
   - 重新询问的事项说明原因：调用没变、信封其间只因追加授权而重签时，`approval_stale` 的说明是“another approval in this session changed the session's grants”，
     判定与新事项的 `details.reasons`（§5.1）都带它（T03-16 已实现）；这句说明即 `andromeda_runtime::sessions::GRANTS_CHANGED`，是稳定的，`gate pre` 按它精确匹配；
   - 这样重登的 `gate pre` 不计入它的重登额度（§4.1，T11 §4.5；#371 实现：按 `GRANTS_CHANGED` 精确匹配，另计至多八次）。
   **v0.2 之后的后续**：重签只追加了 `source = Approval` 的授权时，把该会话待定与已批准未用的事项重新绑定到新信封（re-bind），而不是取消重问；
   另一个选项是摘要不再绑定信封 ID，只绑定与本次调用相关的授权（bind only the call-relevant grants）。

## 11. 对共享约定的修改建议

| # | 涉及 | 建议 | 目前按什么写 |
|---|---|---|---|
| 1 | 00 §4.3 | `GET /v2/approvals`、`GET /v2/approvals/{id}` 注明支持 `wait_seconds` 长轮询与 `since_rev`（同 T10 §10 第 1 条） | §5.4 |
| 2 | 00 §4.3 | 增加 `POST /v2/approvals/{id}/cancel`（harness 仅自己会话、operator、host）：`gate pre` 超时或回合被取消时撤掉事项，免得人去批一个已无人等待的请求 | 无此端点时等待过期 |
| 3 | 00 §4.3 | 已登记设备（T10-21 依赖本条）：`GET /v2/approvers`、`POST /v2/approvers`、`POST /v2/approvers/{id}/revoke`（operator、host）；`POST /v2/approvals/{id}/signed-decide`（operator、host、harness 仅自己会话：签名才是凭据，调用方只是信使）。推迟到 v0.4（§10 第 5 条） | §3.7、§5.5，M5 |
| 4 | 00 §4.4 | 把 409 `revision_conflict` 的含义扩为“资源已被并发修改或不在可操作的状态”，覆盖“事项已不是 pending”；或新增 `approval_not_pending` | 409 `revision_conflict` + `details.state` |
| 5 | 00 §7 | 登记 `approval.cancelled`、`approver.added`、`approver.revoked` | 取消暂记为 `approval.expired` + `data.cause` |
| 6 | 00 §3.3 | `kernel/approvals/rev`（修订号计数）、`kernel/approvers.json` | §5.6 |
| 7 | T02 §4.8 | 原因码表加 `too_many_pending`（T04 §4.8 已在用）；注明冷却拒绝复用 `approval_denied` | — |
| 8 | T04 §4.2、T03 §5 | 部署配置增加 `[approvals]`：`call_ttl_seconds = 600`（T11 已按此键与默认值推算钩子超时）、`change_ttl_seconds = 86400`、`max_pending_per_session = 16`、`repeat_deny_window_seconds = 600`、`require_signed = false`；T03 §5 暂放的 `[sessions] call_approval_ttl_seconds = 900` 删除 | §3.5 |
| 9 | T04 §4.8 | `decide` 的 `by` 由 `Principal` 扩为 `DecidedBy`（主体，或已登记设备 `{approver, key_id}` 加信使主体）；`NewApproval` 增加 `scopes`；线上对象的 `subject` 取自 T03 填入的 `details.subject`（T03 §4.7.2），其余 `details` 由 T04 按 §5.1 生成；`view`、`consume` 按 T03 §10 第 6 条 | §5.1 |
| 10 | T01 | 定义 `ApprovalKind`、`ApprovalState`（含 `Cancelled`）、`ApprovalScope`、`ApprovalSurface`；T02 的 `ApprovalStatus` 改用 `ApprovalState`，且 T03 不把 `cancelled` 或已用掉的事项交给 T02 | §5.2 |
| 11 | 目标架构 §6.4 | 把 T11 的上游改动 L9（被信号杀死、超时、非 0 非 2 退出的 Pre 钩子一律阻断）列入 §6.4 的上游改动表 | T11 §4.5.3 |
| 12 | T12 | 镜像默认 `mesg n`；不给 `write`、`wall` 设 setgid（或不安装）；VM 形态设 `dev.tty.legacy_tiocsti = 0` | §6.2.1 |
| 13 | T06 | 公开 `<base>` 下派生目录的命名规则（能区分 `lisa`、`agent` 与各被监督服务；`<base>` 取自握手），供来源检查（§6.2.2）与 F06 的资源统计共用；没有委派 cgroup 时来源检查只剩第 3–5 条 | §6.2.2 |
| 14 | T02 §4.12 | 注明变更管线的待确认事项绑定 T08 §4.5 的变更摘要，`ApprovalSubject.change_digest` 只在 `HarnessChange` 经 `/authorize` 出现时使用 | §5.3 |
