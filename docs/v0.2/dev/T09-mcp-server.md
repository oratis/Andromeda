# T09 · MCP 服务器（`andromeda mcp serve`）

> 所属：技术模块。里程碑：M1 最小集（运行与查询类工具），M2 完整（变更、代际、代际工具暴露）。
> 先读：[00 共享约定](./00-conventions.md)、[T08 §4.5、§4.11](./T08-harness-capability-store.md)、[T11 §4.4.4、§4.5、§4.6](./T11-lisa-integration.md)、
> [T05 §4.11](./T05-gateway-secrets.md)、[F04 §5.1、§5.4](./F04-approvals.md)、[T03 §4.8](./T03-runtime-storage.md)。
> `src/…` 指 LISA v0.34.0 仓库。没有在 LISA 代码里核对过的说法标 **待核实**。

## 1. 目的与范围

把控制接口里 harness 能调、LISA 又需要的那部分做成 MCP 工具：查看能力、提出与应用变更、回滚、经执行器运行命令、
查姿态、用量、待确认事项与模型。本模块只做翻译、会话确定、截断、围栏与错误映射；**判定一律在内核**，这里没有任何放行逻辑。

不负责：端点语义（T05、T06、T08、F04）；插件里的注册（T11 §4.4.4）；钩子与工具映射（T11）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `CallId`、`SessionId`、`Action`、`CallRequest` |
| 依赖 | T03 | `POST /v2/sessions/{id}/authorize`；认领端点 `POST /v2/sessions/claim`（T11 §4.5.4 提出，见 §10） |
| 依赖 | T05、T06、T07、T08、F04 | 各工具对应的端点（§4.5） |
| 依赖 | T10 | `andromeda mcp serve` 入口（T10 §4.6.8）；同一套 UNIX socket 上的 HTTP/1.1 客户端（不引入 HTTP 客户端 crate，00 §8） |
| 依赖 | T11 | gate 在 LISA 调用本服务器之前已为同一 `(tool, input_digest)` 授权（T11 §4.5.2） |
| 被依赖 | T11、F02、F03、T13 | 系统技能、对话执行、自修改、computer-use 工具包 |

## 3. 现状：LISA 的 MCP 客户端

| 事实（现状） | 出处 | 影响 |
|---|---|---|
| SDK `@modelcontextprotocol/sdk` `^1.32.2`，锁定 1.32.2；客户端 `{name:"lisa",version:"0.1.0"}`，`capabilities: {}`（无 roots、sampling、elicitation） | `package.json`、`package-lock.json:1466-1468`、`src/mcp/client.ts:69-72` | 只用 tools |
| stdio：`command`、`args`、`env = childEnv() ⊕ env`；连接与 `tools/list` 超时 30 s；分页至多 32 页、2048 个工具；重名即整台服务器作废；`execution.taskSupport = "required"` 的工具被跳过 | `src/mcp/client.ts:63-67,82-130` | 启动要快；工具名唯一 |
| stdio 服务器声明了 `outputSchema` 时，客户端用 Ajv 校验 `structuredContent`，不符即抛错 | `src/mcp/client.ts:117-121,203-208` | **不声明 `outputSchema`** |
| `callTool(params, undefined, {signal})` 不传超时，用 SDK 缺省请求超时（1.x 文档为 60 s，**待核实**） | `src/mcp/client.ts:195-202` | 每次调用 ≤ 50 s 返回 |
| 结果：文本块以换行拼接，非文本块变成 `[image]` 之类占位；文本为空时用 `structuredContent` 的 JSON；`isError` → 抛出 `Error(text)`；stdio 结果不加围栏、不截断 | `src/mcp/client.ts:209-221` | 围栏、截断由本服务器负责；图像到不了模型（T11 L10） |
| 工具名 `mcp__<server>__<tool>`；描述前缀 `[mcp:<server>] `；注解原样复制 | `src/mcp/client.ts:177-189` | 本服务器的工具在 LISA 里是 `mcp__andromeda__andromeda_*` |
| 不处理 `notifications/tools/list_changed`；每个 LISA 进程启动时连一次 | `src/cli.ts:640-648`（grep 无 `list_changed`） | 工具列表变化要重启 `lisa`（T11 §12 第 10 条） |
| Warden 按名字推断 `mcp__*` 的类别，`readOnlyHint` 只能确认名字本身像读；未被用户信任的服务器结果一律算污点 | `src/warden/classify.ts:842-891` | T11 §4.10 为 `andromeda` 写入 `trustedMcpServers` 种子；只读工具设 `readOnlyHint` |
| LISA 自己的 MCP 服务器声明协议版本 `2025-03-26` | `src/mcp/server.ts:36` | 版本协商的参照 |

## 4. 设计

### 4.1 进程、传输与协议版本

- **进程**：`andromeda mcp serve`（T10）调用 `andromeda_mcp::serve(stdin, stdout, Config, &Arc<dyn ControlApi>)`（现状，T09-1：控制接口以 trait 注入）。每个 LISA 进程一个（`serve --web`、`heartbeat run`、一次性提示、CLI REPL），
  由 LISA 以 `lisa` 身份、T11 §4.2.3 的环境派生。
- **传输**：stdio，一行一条 JSON-RPC 2.0 消息（UTF-8，消息内不含换行）。stdout 只写协议，日志写 stderr（只记 warn 以上，进入 `lisa` 服务日志）。
- **启动**：收到 `initialize` 之前不连 andromedad，避免拖慢 LISA 的 30 s 连接时限；第一次 `tools/call` 时再连。
- **方法**：`initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call`、`notifications/cancelled`。其余 → `-32601`；收到数组（批量）→ `-32600`。
- **版本协商**：支持 `["2025-06-18","2025-03-26"]`。客户端请求的版本在集合内就原样回应，否则回应 `2025-06-18`。
  SDK 1.32.2 实际请求哪个版本、接受哪些版本 **待核实**（T11-1 记录一次真实的 `initialize`）；协商失败时 LISA 只记日志、不加载本服务器，所以由 CI 的握手测试（§6）把关。
- `initialize` 响应：

```json
{"protocolVersion":"2025-06-18",
 "capabilities":{"tools":{"listChanged":false}},
 "serverInfo":{"name":"andromeda","version":"0.2.0"},
 "instructions":"Andromeda system tools. Read the andromeda-system skill before changing the system. Human confirmation happens only in the Andromeda console or the host app, never in chat."}
```

- `structuredContent` 只在协商到 `2025-06-18` 时附带；任何工具都不声明 `outputSchema`（§3）。
- 现状（T09-1，[`crates/andromeda-mcp`](../../../crates/andromeda-mcp/src/lib.rs)）：`initialize` 之前除 `ping` 外的请求回 `-32002`；JSON-RPC 的 `id` 只接受字符串或整数；
  空行忽略；未知的通知忽略。控制接口以 `ControlApi` trait 注入（CLI 提供 UNIX socket 客户端的实现，§4.2），本 crate 不含传输代码。

### 4.2 认证

- 连接 `ANDROMEDA_SOCKET`（缺省 `/run/andromeda/andromedad.sock`），由对端凭据识别为 `harness`（T04 §4.4）。不用令牌、不收命令行参数。
- 第一次连接时 `GET /v2/whoami`：主体不是 `harness` → 此后每个工具都返回 `principal_mismatch`。这防止操作员手工运行 `mcp serve` 时，
  某个 MCP 客户端借它拿到操作员权限。
- 响应缺 `X-Andromeda-API-Version: 2` → `api_version_mismatch`。
- 现状（T09-2，[`server.rs`](../../../crates/andromeda-mcp/src/server.rs)）：自检在第一个 `tools/call` 运行之前做（不在 `initialize` 时），在调用线程里、处理函数之前，
  所以任何工具都绕不过去；主体不是 `harness` 的结论记住，此后所有工具不再发任何请求、直接回 `principal_mismatch`（测试 `an_operator_connection_runs_no_tool`）。
  问不到（不可达、版本不符）不记住，下一次调用再问。工具只能经 `CallContext::request` 访问控制接口（`api` 字段不对外）。
  API 版本头由 T10 的客户端检查，`ControlApi` 的实现把它报成 `api_version_mismatch`（T10-10）。

### 4.3 会话确定

需要会话的工具：`andromeda_change_propose`、`andromeda_rollback_request`、`andromeda_change_apply`、`andromeda_change_retract`、`andromeda_exec`
（应用与撤回：T08-7 把调用方的会话记进 `change.applied`，并只许 harness 会话撤回自己提出的变更，#306 review）；`andromeda_usage` 与 `andromeda_approval_status` 能确定时用它缩小范围。

1. **认领**：`POST /v2/sessions/claim {"match":{"tool":"mcp__andromeda__<工具名>","input_digest":"<hex>"}}`。
   `input_digest = sha256_hex(canonical_json(arguments ?? {}))`，与 gate 同一函数（T11 §4.5.2 第 6 步）；gate 的 Pre 钩子在 LISA 调用本工具之前已完成授权，
   所以认领一般立即成功；404 时 200 ms 后重试一次。返回的 `call` 对 `andromeda_exec` 而言就是已放行的执行授权。
2. **`ANDROMEDA_SESSION`**：单会话进程（心跳、一次性提示、通道，T11 §4.7）。`andromeda_exec` 此时自己 `POST /v2/sessions/{id}/authorize`；
   得到 `ask` 时立即返回待确认结果（不能等过 45 s），并在内存里记 `input_digest → call` 15 分钟，模型重试同一输入时复用同一 `call`
   （T03 §4.8：同一 `call`、相同请求体不报冲突）。
3. 以上都没有 → `session_unresolved`。典型情形是子代理（钩子不触发，T11 F3）。

现状（T09-3，[`session.rs`](../../../crates/andromeda-mcp/src/session.rs)）：`CallContext::resolve_session(工具名, 参数)` 按上面三步返回 `Resolution::Claimed{session, call}`、
`Resolution::Configured{session}` 或 `session_unresolved`。`input_digest` 与 gate 是同一算法（`sha256(canonical_json)`，`{}` 的摘要由测试锁定）。
设置了 `ANDROMEDA_SESSION` 时认领请求带 `"session"`（T11 §12 第 18 条的提议，随 #134 加入 T11），应答若是别的会话就不接受、改用本会话自授权；应答里 `call` 为 null 视为没有认领
（没有 `ANDROMEDA_SESSION` 时即 `session_unresolved`，测试 `an_unscoped_answer_without_a_call_is_unresolved`）；格式不对为 `internal_error`。
**依赖**：内核的认领端点必须接受 `"session"`；若照 §4.5.4 现有的请求体实现并按 00 §8 `deny_unknown_fields`，心跳、提示、通道进程的每次认领都会得到 400，
这些表面上的 `andromeda_exec` 都不可用（失败即拒绝）。T03 的认领处理落地之前须先登记这个字段。在那之前未知路由也回 `not_found`，每次调用多一次往返与 200 ms 等待（同样失败即拒绝）。
复用表（T09-3 评审后）：只有得到 `ask` 的调用才记住——工具先用 `CallContext::call_for(会话, 参数)` 取 `call`（15 分钟内记住的同一会话、同一输入的 `call`，否则新的），
得到 `ask` 时调用 `remember_call`，执行完成后 `forget_call`；至多记 256 条，满了先丢最旧的。被放行的调用从不记住：内核对已知 `call` 直接返回存着的决定、不重新评估
（T03 §4.9.2 第 ① 步），记住它会在下一次相同输入时重放过时的 Allow（测试 `an_allowed_call_is_never_reused`）。
已知局限（T09-3 评审后改写）：未设 `ANDROMEDA_SESSION` 的多会话进程（`serve --web`）里，认领不带作用域，应答里的会话原样采纳。钩子已放行、尚未被认领的调用
（钩子与工具之间的毫秒级竞态，或 LISA 在 Pre 之后放弃了这次调用），可能在 120 秒内被另一个调用方以逐字节相同的参数认领走——包括钩子看不到的调用方：
子代理、任务引擎（T11 F3）。认领既不带 hint 也不带 `session`，所以能匹配**任何** harness 会话里的那次调用（CLI 对话、另一个 Web 会话），不只是同一进程的会话。后果是那份已授权的输入以父会话的授权执行至多一次；父会话那次调用随后 404：没有 `ANDROMEDA_SESSION` 时以 `session_unresolved` 失败，
设了 `ANDROMEDA_SESSION` 的会话（一次性提示）则在本会话里自授权（`Configured`），同样的输入可能再执行一次。
所以“子代理的调用得到 `session_unresolved`”（§6）只对没有可认领的同参数调用时成立。根因与 T11-9 执行垫片的 hint 认领相同（T11 §4.8.1）：
在 L9 让钩子载荷带 `tool_use_id`/`parent_session_id` 之前，没有按调用区分的身份；服务端把认领限定在调用方会话（T11 §12 第 18 条）也只能用于设了会话的进程。
这是接受的残余风险（用户授权的设计决定，2026-12-06），条件与缓解见 [T11 §4.8.3](./T11-lisa-integration.md#483-各阶段实际强制了什么) 与 [dev README §8](./README.md#8-已知残余风险)。
另：心跳、提示、通道这类单会话进程里的子代理继承 `ANDROMEDA_SESSION`，归到 `Configured`、可以用该会话的授权；这些会话从创建起就带污点（T11 §4.7），可以接受。

### 4.4 通用约定

#### 4.4.1 结果格式

成功：`{"content":[{"type":"text","text":TEXT}],"structuredContent":OBJ,"isError":false}`。
`TEXT` = 一行 `andromeda: <摘要>` + 换行 + `OBJ` 的 JSON（两格缩进）+ 外置的围栏块。`OBJ` 即下文各工具的输出。

现状（T09-2，[`result.rs`](../../../crates/andromeda-mcp/src/result.rs)）：工具用 `Output::untrusted(字段, 正文)` 登记不可信字段、拿到占位符，再 `Output::success(摘要, OBJ)`；
摘要里的换行换成空格；`structuredContent` 与 `TEXT` 中的 `OBJ` 都先做令牌扫描。

#### 4.4.2 围栏外置

来源不可信的字段在 JSON 里替换为 `"<untrusted:N>"`，正文按顺序附在 JSON 之后，格式与 LISA 的一致（`src/tools/external-fence.ts:58-72`）：

```text
<<<EXTERNAL-CONTENT id=<16 位随机十六进制> source="andromeda:<工具>/<字段>">>>
…正文；其中以 <<<EXTERNAL-CONTENT 或 <<<END-EXTERNAL-CONTENT 开头的片段把 <<< 换成 ‹‹‹…
<<<END-EXTERNAL-CONTENT id=<同一 id>>>
```

需外置的字段：执行的 stdout、stderr；预览与代际差异的 `files[].diff`；`harness` 各条目的 `summary`；变更与代际的 `title`、`rationale`；
待确认事项的 `summary`、`note`；探测的 `error.message`；代际工具的输出。内核生成的字段（原因码与说明、校验结论、状态）不外置。

现状（T09-2）：比设计更严：`<<<EXTERNAL-CONTENT`、`<<<END-EXTERNAL-CONTENT` 出现在任何位置（不只片段开头）都换成 `‹‹‹`，
并且不只围栏正文，摘要、JSON 部分、错误文本、`source` 里的字段名也一样处理，所以全文只有服务器自己写的围栏标记（测试 `content_cannot_break_out_of_its_fence`）。
围栏 id 取自随机密钥的 SipHash（`std` 的 `RandomState`，每个围栏一个新密钥），不引入随机数依赖；每个围栏的 id 各不相同。

#### 4.4.3 大小上限（设计）

| 项 | 上限 | 超出时 |
|---|---|---|
| 一次结果的 `TEXT` | 96 KiB（低于 LISA PostToolUse 钩子环境变量约 128 KiB 的上限，T11 F1） | 按下列规则截断后仍超出 → 列表截短，`truncated: true` |
| 执行 stdout / stderr | 48 KiB / 16 KiB | 保留开头 4 KiB 与结尾其余部分，中间插 `[… N bytes omitted …]` |
| 差异 | 合计 64 KiB（T08 已对单文件截到 64 KiB） | 后续文件只给 `op`、`path`、`sha256` |
| 列表 | 200 项 | 截断并给出 `next` 提示 |
| 一条 JSON-RPC 消息（现状，T09-1 评审后） | 4 MiB（一行） | 跳过该行，回 `-32600`，进程继续 |
| 同时在途的 `tools/call`（同上） | 16 | 多出的回 `-32603` |

现状（T09-2）：常量与工具函数在 [`result.rs`](../../../crates/andromeda-mcp/src/result.rs)：`head_tail`（开头 4 KiB + 结尾，切点落在 UTF-8 边界）、`cap_diffs`、`STDOUT_BYTES` 等；
列表的截短与 `next` 由各查询工具做（T09-4）。`Output::success` 保证 `TEXT` ≤ 96 KiB：先扫描令牌、替换围栏标记（`‹‹‹` 比 `<<<` 长，先算进长度），
再把 JSON 之后剩下的空间分给各围栏——短的整段保留，长的平分余量并各自按开头 + 结尾截断；JSON 本身超限时围栏合计仍保留 16 KiB，
最后一次截断落在 JSON 中间，围栏完整（测试 `results_stay_under_96_kib_with_fences_intact`）。

现状（T09-2 评审后）：
- `head_tail` 不再对外导出（`pub(crate)`）。stdout/stderr 的上限用 `Output::untrusted_limited(字段, 正文, 上限)` 设置，先脱敏、替换标记，再按字段上限截断，工具不在 `Output` 之外截断原文。
- 围栏很多时（例如 `harness_describe` 的上千条摘要），标记本身放不下的围栏整段丢弃，末尾注明 `[… N more untrusted fields omitted …]`，
  从不截进围栏区：围栏合计不超过最终截断保留的尾部（96 KiB 减去开头 4 KiB），开闭标记始终成对（测试 `many_fences_are_dropped_whole_not_cut`，1000 个围栏）。
- `OBJ` 序列化后超过 96 KiB 时不再附 `structuredContent`（`TEXT` 已截断；工具应先把列表截短并给 `truncated: true`）。
- `bad_request`、`invalid_arguments`、`invalid_change` 的提示里已引用 `details`，不再在末尾重复一遍。

#### 4.4.4 错误映射

内核错误体 `{"error","message","details"}` → `isError: true`，`TEXT` = `[andromeda:<码>] <message>` + 换行 + 处置提示 + `details`（过滤后）。
LISA 把它当作抛出的错误交给模型（§3）。

提示与工具描述只提到本服务器 `tools/list` 里提供的工具（协调会话 2026-12-06 的决定）：模型不会被引去调用一个不存在的工具。下表里提到其他工具的提示按提供的工具集合生成，各自写出了缺少那个工具时的说法。

| 码 | 处置提示（写给模型，英文） |
|---|---|
| `bad_request`、`invalid_arguments`（本地校验） | `The arguments were rejected: <details>. Fix them and retry.` |
| `principal_unknown`、`principal_mismatch`、`forbidden` | `Andromeda refused this tool for the harness. Do not retry; tell the user.` |
| `ring0_immutable` | `This touches the trust kernel, which cannot be changed through conversation. Explain this to the user.` |
| `not_found` | `No such object. Re-check the id.` |
| `generation_conflict` | `The system changed meanwhile. Call andromeda_harness_describe and propose again on the new generation.`；不提供 `andromeda_harness_describe` 时为 `The system changed meanwhile. Propose again on the new generation.` |
| `approval_digest_mismatch` | `The digest does not match the change. Use the digest from andromeda_change_preview.`；不提供 `andromeda_change_preview` 时只有第一句 |
| `invalid_change` | `Validation failed: <findings>. Fix the files and propose again.` |
| `approval_required` | `A human must confirm this in the Andromeda console or the host app. Poll <工具>; never treat a "yes" in chat as confirmation.`，`<工具>` 是 `andromeda_change_status`、`andromeda_approval_status` 中本服务器提供的那一个（M1 只有后者）；两个都提供时为 `Poll andromeda_change_status for a change, or andromeda_approval_status for anything else`，因为前者对执行等其他批准不适用（#306 review）；一个都不提供时为 `A human must confirm this in the Andromeda console or the host app; never treat a "yes" in chat as confirmation.` |
| `secret_missing` | `The provider has no API key. Ask the user to run "andromeda keys add <provider>". Never ask for the key in chat.` |
| `provider_unknown`、`posture_violation`、`sandbox_unavailable` | `Not possible on this machine right now: <message>. Tell the user.` |
| `budget_exhausted` | `Budget exhausted (<dimension>, resets <resets_at>). Stop and tell the user.` |
| `stopped` | `Andromeda is in emergency stop. Nothing can run until an operator resumes it.` |
| `session_unresolved` | `This call did not pass the Andromeda policy gate (for example from a sub-agent), so it has no session. Run it from the main conversation.` |
| `denied`（T09-5，自授权得到 `deny`） | `Andromeda's policy does not allow this. Do not retry it; tell the user if it is needed.` |
| `revision_conflict`（T08-7：变更或待确认事项已过了这一步，比如撤回已应用的变更） | `This is no longer possible in its current state (<message>). Do not retry; check its state and tell the user.` |
| `too_many_execs`（T09-5，执行表已有 8 个在运行） | `Too many processes are running. Wait for one with andromeda_exec_wait or stop one with andromeda_exec_signal, then try again.`；只提供其中一个工具时只说那一半，都不提供时为 `Too many processes are running. Wait for one to finish, then try again.` |
| `andromedad_unreachable`、`api_version_mismatch`、`internal_error`、`timeout_local` | `Andromeda is unavailable (<reason>). Do not retry in a loop; tell the user.` |

现状（T09-2）：`failure()` 按上表逐码生成文本（测试 `every_error_code_gets_its_hint` 逐行锁定）；不认识的码按最后一行处理。
`details` 在提示和附加 JSON 里都去掉 `digest`、`subject`、`challenge`、`decided_by`（任意层级，§4.7）。`ApiError` 无状态码且无错误码时记为 `internal_error`
（T10-10 评审后改：原为 `andromedad_unreachable`，但没有码就说明不了“什么都没发出去”，可能已经执行的请求不能告诉模型“不可达”），
5xx 无错误码记为 `internal_error`，其余无错误码记为 `bad_request`。`<reason>` 是 `ApiError.message`，按约定写给模型看：只写原因，不含给操作员的建议
（`sudo …`、“Retry”、`andromeda doctor`）；CLI 的适配器为本地失败各配一句专门的说明（§5、T10 §4.6.8）。

JSON-RPC 层错误只用于协议问题：解析失败 `-32700`；未知工具名或参数不是对象 `-32602`。
每次 `tools/call` 至多 50 s：可续的操作（执行、应用）在 45 s 时返回中间状态；不可续的到 50 s 返回 `timeout_local`。

### 4.5 工具

#### 4.5.1 总表

“动作”是 gate 为该工具生成的 T01 动作（T11 §4.6 引用此列）；`RO` 为 `annotations.readOnlyHint`。

| 工具 | 端点 | 会话 | 里程碑 | RO | 动作 |
|---|---|---|---|---|---|
| `andromeda_harness_describe` | `GET /v2/harness` | — | M2 | ✔ | `Reason` |
| `andromeda_change_propose` | `POST /v2/changes` | 必需 | M2 | | `Reason`（真正的判定在 T08 提交时） |
| `andromeda_change_preview` | `POST /v2/changes/{id}/preview` | — | M2 | ✔ | `Reason` |
| `andromeda_change_apply` | `POST /v2/changes/{id}/apply` | 必需 | M2 | | `Reason` |
| `andromeda_change_status` | `GET /v2/changes/{id}` 或 `GET /v2/changes` | — | M2 | ✔ | `Reason` |
| `andromeda_change_retract` | `POST /v2/changes/{id}/withdraw` | 必需 | M2 | | `Reason` |
| `andromeda_generation_list` | `GET /v2/generations` | — | M2 | ✔ | `Reason` |
| `andromeda_generation_diff` | `GET /v2/generations/{a}/diff/{b}` | — | M2 | ✔ | `Reason` |
| `andromeda_rollback_request` | `POST /v2/changes`（`rollback_to`） | 必需 | M2 | | `Reason` |
| `andromeda_exec` | `POST /v2/exec` | 必需 | M1 | | `Execute`（下） |
| `andromeda_exec_wait` | 本进程缓冲 | — | M1 | ✔ | `Reason` |
| `andromeda_exec_signal` | `POST /v2/exec/{id}/signal` | — | M1 | | `Reason` |
| `andromeda_posture` | `GET /v2/posture` | — | M1 | ✔ | `Reason` |
| `andromeda_usage` | `GET /v2/usage` | 可选 | M1 | ✔ | `Reason` |
| `andromeda_approval_status` | `GET /v2/approvals/{id}` 或 `GET /v2/approvals` | 可选 | M1 | ✔ | `Reason` |
| `andromeda_models_list` | `GET /v2/models/providers` + `GET /v2/models/routes` | — | M1 | ✔ | `Reason` |
| `andromeda_models_probe` | `POST /v2/models/probe` | — | M1 | | `Reason` |

`andromeda_exec` 的动作：`Execute{program, args, cwd: canon(cwd ?? "/workspace"), env: env 非空 ? Explicit{vars: env} : Minimal, network, write_roots: [],
limits: {wall_seconds: timeout_seconds, cpu_seconds: null, memory_bytes: null, max_processes: null, output_bytes: 1048576}}`；
`argv` 给出时 `program = argv[0]`、`args = argv[1..]`；给 `command` 时按 T11 §4.6 的简单命令规则直译，否则 `program = "/bin/bash"`、`args = ["-lc", command]`。
污点按 T11 §4.10（与 `bash` 同一网络启发式）。

公共定义（文档简写，发出的 schema 里展开，不使用 `$ref`）：下文 `UUID` 指 `{"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}`；`GEN` 指 `{"type":"integer","minimum":1}`。
所有 schema 都有 `"type":"object"` 与 `"additionalProperties":false`（下文省略）。LISA 在调用前用自己的校验器检查输入（`src/agent.ts:599`，支持的关键字 **待核实**），本服务器再完整校验一次。

#### 4.5.2 能力与变更

**`andromeda_harness_describe`**
- 描述：`Show everything this Andromeda machine can currently do, grouped by harness component (tools, skills, models, policy, schedules, services, channels, ui, packages, hooks, params), with the current generation number. Call this before proposing any change and use its "generation" as base_generation. Read-only.`
- 输入：`{"properties":{"component":{"type":"string","enum":["tools","skills","models","policy","schedules","services","channels","ui","packages","hooks","params"]}}}`
- 输出：T08 §4.11 `GET /v2/harness` 的对象；给了 `component` 时只保留该组；`summary` 外置。

**`andromeda_change_propose`**
- 描述：`Propose a change to the system: create, replace or delete files in the Andromeda harness (domain "andromeda") or in LISA's tracked configuration (domain "lisa"). Nothing is applied yet. The result gives the change id, its digest, the deterministic classification (ring, executable content, new egress, new secret references, packages), validation findings, and whether a human must confirm it. Then call andromeda_change_preview and explain the effects to the user. Never put secrets or API keys in file content. Make one logical change per proposal.`
- 输入：

```json
{"required":["base_generation","title","operations"],
 "properties":{
  "base_generation":{"type":"integer","minimum":1,"description":"The generation returned by andromeda_harness_describe."},
  "title":{"type":"string","minLength":1,"maxLength":120},
  "rationale":{"type":"string","maxLength":2000},
  "operations":{"type":"array","minItems":1,"maxItems":256,"items":{"type":"object","additionalProperties":false,
    "required":["op","domain","path"],
    "properties":{
      "op":{"type":"string","enum":["put","delete"]},
      "domain":{"type":"string","enum":["andromeda","lisa"]},
      "path":{"type":"string","minLength":1,"maxLength":512,"description":"Relative path inside the domain, e.g. tools/repo_digest/tool.toml or skills/weekly-report/SKILL.md"},
      "mode":{"type":"string","enum":["0644","0755"],"description":"For put; default 0644"},
      "content":{"type":"string","description":"UTF-8 file content for put"},
      "content_b64":{"type":"string","description":"Base64 content for binary files (put). Give either content or content_b64."}}}}}}
```

- 转换为 T08 §4.5 的请求体（不另定义）：`base_generation`、`title`、`rationale`（缺省 `""`）、`session`（§4.3）、
  `operations[i] = {op, domain, path, mode: mode ?? "0644", content_b64: base64(content) 或原值}`；`delete` 不带 `mode` 与内容。
  本地校验：`put` 恰有 `content`、`content_b64` 之一，`delete` 两者都没有；编码后请求体 ≤ 8 MiB、单文件 ≤ 2 MiB（T08 的上限）。
- 输出：T08 §4.5 的 `change` 对象；`title`、`rationale` 外置。

**`andromeda_change_preview`**
- 描述：`Show what a proposed change would do: per-file diffs, effects (restarts, new egress, new secret references, packages to install or remove), whether human confirmation is required, and why. Explain this to the user in plain words before applying, including where confirmation happens (Andromeda console or the host app).`
- 输入：`{"required":["change"],"properties":{"change":UUID}}`；输出：T08 §4.11 预览对象，`files[].diff` 外置。

**`andromeda_change_apply`**
- 描述：`Apply a change in state "approved": it becomes a new generation and is verified, and is rolled back automatically if verification fails. Pass the digest from propose or preview. Call it only after the user agreed in this conversation (for changes that need no confirmation) or after a human confirmed it in the Andromeda console or host app; a "yes" in chat never counts as that confirmation. Waits up to 45 seconds; if still applying, poll andromeda_change_status.`
- 输入：`{"required":["change","expected_digest"],"properties":{"change":UUID,"expected_digest":{"type":"string","pattern":"^[0-9a-f]{64}$"}}}`
- 行为：后台发 `POST /v2/changes/{id}/apply {"expected_digest":…, "session":…}`，等至多 45 s。完成 → 输出 `GET /v2/changes/{id}` 的对象（含结果代际或失败项）；
  未完成 → `{"change":"…","state":"applying","next":"andromeda_change_status"}`，后台请求继续保持。

**`andromeda_change_status`**
- 描述：`Get the current state of one change, including the resulting generation or the failed checks, or list recent changes filtered by state.`
- 输入：`{"properties":{"change":UUID,"state":{"type":"string","enum":["proposed","validated","approved","awaiting_approval","applying","verifying","applied","rolled_back","rejected","withdrawn","superseded"]},"limit":{"type":"integer","minimum":1,"maximum":50}}}`
- 有 `change` → `GET /v2/changes/{id}`；否则 `GET /v2/changes?state=&limit=`（缺省 10）。输出原样，外置规则同上。

**`andromeda_change_retract`**
- 描述：`Withdraw a change you proposed that has not been applied (for example when the user changed their mind).`
- 输入：`{"required":["change"],"properties":{"change":UUID}}`；输出：更新后的 `change` 对象。
- 名称：曾叫 `andromeda_change_withdraw`：`withdraw` 在 Warden 的购买词表里，LISA 的 Warden 会把它当作购买、每次都交还给人，LISA 永远用不了。`andromeda` 服务器的工具名都不得含 Warden 保留的词，gate 的测试 `andromeda_tool_names_are_plain_writes_to_warden` 锁定，T11 §4.6。

**`andromeda_generation_list`**
- 描述：`List recent generations (immutable snapshots of the system's capabilities) with source, title and review flag, and which one is current and last-known-good. Use it to pick a rollback target. Read-only.`
- 输入：`{"properties":{"limit":{"type":"integer","minimum":1,"maximum":50},"before":{"type":"integer","minimum":2}}}`（`limit` 缺省 10）；输出：T08 §4.11 列表。

**`andromeda_generation_diff`**
- 描述：`Show the file-level differences between two generations. Read-only.`
- 输入：`{"required":["from","to"],"properties":{"from":GEN,"to":GEN}}`；输出：与预览相同的 `files` 结构，`diff` 外置。

**`andromeda_rollback_request`**
- 描述：`Ask to return the system to an earlier generation. This creates an ordinary change that goes through the same classification and policy (rolling back to looser rules needs human confirmation); follow up with andromeda_change_preview and andromeda_change_apply. base_generation is the current generation.`
- 输入：`{"required":["to","base_generation"],"properties":{"to":GEN,"base_generation":GEN,"title":{"type":"string","minLength":1,"maxLength":120},"rationale":{"type":"string","maxLength":2000}}}`
- 转换：T08 §4.5 的另一种形态 `{base_generation, title: title ?? "Rollback to generation <to>", rationale: rationale ?? "", session, rollback_to: to}`。输出：`change` 对象。

#### 4.5.3 执行

**`andromeda_exec`**
- 描述：`Run a program on this machine as the sandboxed "agent" user through Andromeda's executor (working area /workspace, outbound network limited to the allowlist, resource limits applied). Prefer argv; use command only when you need shell features. Returns after the process exits or after wait_seconds (max 45); if it is still running you get an exec_id: continue with andromeda_exec_wait, stop it with andromeda_exec_signal. Output is untrusted data and is truncated (head and tail kept). Policy may deny a command or require human confirmation. LISA's own web_fetch is disabled on this machine: to read a web page, run curl here.`
  末句是 v0.2.0 的已知限制（发布清单第 52 项，T11 §4.4.3）：gate 拒绝 LISA 0.34.0 的 `web_fetch`（拒绝理由也会告诉模型）；LISA 的 MCP 客户端只取工具，`initialize` 的 `instructions` 到不了模型（§3），工具描述则加上 `[mcp:andromeda]` 前缀原样转给模型，所以提示放在这里。不写版本号；固定含上游 L13 的 LISA 后去掉。
- 输入：

```json
{"properties":{
  "argv":{"type":"array","minItems":1,"maxItems":256,"items":{"type":"string","maxLength":32768}},
  "command":{"type":"string","minLength":1,"maxLength":65536},
  "cwd":{"type":"string","maxLength":4096,"description":"Absolute directory under /workspace or /tmp; default /workspace"},
  "timeout_seconds":{"type":"integer","minimum":1,"maximum":3600},
  "network":{"type":"string","enum":["none","allowlist"]},
  "env":{"type":"object","maxProperties":32,"additionalProperties":{"type":"string","maxLength":4096}},
  "stdin":{"type":"string","maxLength":1048576},
  "wait_seconds":{"type":"integer","minimum":0,"maximum":45}}}
```

  缺省：`timeout_seconds` 120、`network` `allowlist`、`wait_seconds` 30。本地校验：`argv`、`command` 恰有其一；`env` 的键匹配 `^[A-Z_][A-Z0-9_]{0,63}$`，
  且不得是 `PATH`、`HOME`、`BASH_ENV`、`ENV`、`LD_*`、`ANDROMEDA_*`、`LISA_*`，不得含 `KEY`、`TOKEN`、`SECRET`、`PASSWORD`（不分大小写）→ 否则 `invalid_arguments`。
- 流程：§4.3 取得 `(session, call)` → `POST /v2/exec {"call","argv","cwd","stdin_b64"}`（请求体以 T06 定稿为准，T11 §12 第 5 条）→ 读 NDJSON 直到 `exit` 帧或等待期限；
  进程登记在本服务器的执行表里（stdout 环形缓冲 1 MiB、stderr 256 KiB，同时至多 8 个，结束后保留 10 分钟），后台继续读流。
- 输出：

```json
{"exec_id":"5be1…","state":"running|exited","exit_code":0,"signal":null,"duration_ms":31840,
 "stdout":"<untrusted:1>","stderr":"<untrusted:2>","stdout_bytes_total":5120,"stderr_bytes_total":0,"truncated":false,
 "isolation":{"level":"sandbox","backend":"linux-landlock","boundary":"container","features":["uid_separation","no_new_privs","landlock","seccomp"]}}
```

  `isolation` 取自 `started` 帧的 `IsolationAttestation`（T01 §4.9）。非零退出码不是工具错误（`isError: false`，与 `bash` 一致）；
  内核拒绝 → `isError: true`；自授权得到 `ask` → `isError: true`，`[andromeda:approval_required] … approval <id>`。

**`andromeda_exec_wait`**
- 描述：`Wait for a process started by andromeda_exec and return the output produced since the last read, plus the exit status once it has finished.`
- 输入：`{"required":["exec_id"],"properties":{"exec_id":UUID,"wait_seconds":{"type":"integer","minimum":0,"maximum":45}}}`
- 输出：同上，`stdout`、`stderr` 只含上次读取之后的新输出。执行表是本进程私有的，别的进程的 `exec_id` → `not_found`。

**`andromeda_exec_signal`**
- 描述：`Send a signal to a process started by andromeda_exec: TERM to stop it gracefully, INT to interrupt, KILL to force.`
- 输入：`{"required":["exec_id","signal"],"properties":{"exec_id":UUID,"signal":{"type":"string","enum":["TERM","INT","KILL"]}}}`
- 端点：`POST /v2/exec/{id}/signal {"signal":"TERM"}`（以 T06 为准）；输出：`{"exec_id":"…","sent":"TERM","state":"running|exited"}`。

**现状（T09-5，[`exec/`](../../../crates/andromeda-mcp/src/exec/mod.rs)）**：三个工具由 `andromeda_mcp::exec::tools()` 给出，`andromeda mcp serve` 按 §4.5.1 的顺序注册在查询类之前。与上文不同或补充之处：
- **请求体**按 T06 定稿：`POST /v2/exec {"session","call","action","stdin":"none","tty":false}`。`action` 是二进制自己的 gate 翻译（`Config.exec` 的 `ExecSupport::action`，即 `translate::actions`），
  与钩子授权的动作逐字节相同。为此 `cwd` 只收绝对路径：相对路径钩子按 LISA 的目录解析、本进程按自己的，可能不同，本地回 `invalid_arguments`。
- **`stdin` 暂不支持**（T06 的 `/v2/exec` 还没有输入）：给了就回 `invalid_arguments`，提示写成文件再传路径。schema 仍按上文保留该字段。
- **自授权**（`ANDROMEDA_SESSION`，§4.3 第 2 步）：`CallRequest` 的 `tool` 为 `mcp__andromeda__andromeda_exec`，`summary` 为 `andromeda_exec: <命令>`（一行、≤ 200 字符），
  `input_digest` 与认领相同。`ask` → 记住该调用，回 `approval_required`，`details.approval` 为批准 id；`deny` → 新码 `denied`，`details.reason` 为内核的原因码（§4.4.4 新增一行）；
  决定与请求对不上（`Decision::validate_for` 失败）→ `internal_error`，不执行。允许后若 gate 的启发式认为该命令带入外部内容（`ExecSupport::taint`，与钩子同一函数，T11 §4.10），
  先 `POST /v2/sessions/{id}/taint`，失败则不执行。`/v2/exec` 发出后忘掉该调用（只有“什么都没发出去”时保留），同样的输入再来是新调用，不会重放旧的 Allow。
- **输出**比上文多两个字段：`reason`（T06 `exit.reason`，如 `timeout`、`oom`）与 `error`（`spawn_failed` 时为 T06 的 `{code, step, message}`；流中断时为 `{"code":"stream_interrupted"}`）。
  `isolation.features` 只留特性名。环形缓冲在被读取前丢掉的字节也使 `truncated` 为 `true`；某个流的围栏只保留开头和结尾时（脱敏、中和标记之后超过 48 KiB / 16 KiB）同样为 `true`（T09-8 评审后，
  此前文字已截断而 `truncated` 仍为 `false`）。非 UTF-8 的输出按读取时的字节有损解码。
- **期限**：等待时间从调用开始算，至多 45 秒（`CALL_BUDGET`，§4.4.4）；`wait_seconds` 缺省 30。
- **执行表**：同时 8 个在运行时第 9 个回新码 `too_many_execs`（§4.4.4），不发任何请求；结束的保留 10 分钟。`exec_wait`、`exec_signal` 的 `exec_id` 必须是小写 UUID，
  不在本进程表里的回 `not_found`，也不向内核发信号。`exec_signal` 的 `sent` 在内核回 `delivered: false`（已退出）时为 `null`，`state` 取内核的应答。
  #227 评审后：
  - 名额在表锁内先预留再发请求，16 个并发调用也至多启动 8 个（`concurrent_calls_start_at_most_eight`）。
  - 输出读过即丢，内存一并释放；结束的进程至多保留 8 个（`MAX_FINISHED`，最早的先走），查找时也清理，超过 10 分钟的查不到。
  - 认领或自授权期间调用被取消（用户取消，或服务器停止）时不发 `/v2/exec`，回 `timeout_local`，调用保持未用（`a_call_cancelled_while_authorizing_starts_nothing`）。
  - 服务器按 §4.5.1 把 schema 的长度与取值上限再查一遍（`argv` 1–256 项、每项至多 32768 字符，`command` 1–65536，`cwd`、`env` 值至多 4096，`timeout_seconds` 1–3600，`network` 两个取值），
    超大的输入不会进入授权、审计与审批；`env` 另拒绝 `*_PROXY`（执行器本来也拒绝，T06 §4.12.4）。
  - 审批摘要把控制字符与隐藏或重排文字的字符（`andromeda_core::text::is_invisible`：双向覆盖与标记、零宽字符、行分隔符、变体选择符、标签字符等）换成空格，免得审批读起来像另一条命令（Trojan Source 式的冒充）。
  - `stdout_bytes_total`、`stderr_bytes_total` 优先取 `exit` 事件的计数，执行器截断流之后流式字节会偏少。
- **`serve --web` 下执行表跨会话共享**（已接受的残余风险，见 dev README §8）：表是进程级的，条目不记会话，所以同一个 `serve --web` 进程里的各会话共用 8 个名额，
  知道 `exec_id`（v4 UUID）的另一个会话也能读它的输出或发信号，输出到达那个会话时不带原会话的污点。
- **停止**：`andromeda_exec` 或 `andromeda_exec_wait` 被取消时向该进程发一次 TERM；输入结束（`serve` 返回前）与 `mcp serve` 收到信号时，向仍在运行、尚未发过 TERM 的进程各发一次（§4.8）。
  本服务器退出时流也随之断开，T06 会按 `client_disconnected` 结束进程，TERM 是在此之前的正常停止。
- **已知局限**：首行 `accepted` 在调用线程上读取，期间察觉不到取消（客户端的 30 秒应答期限兜底；T06 在接受后立即写出该行）。输出中的终端控制字符原样进入围栏。

#### 4.5.4 查询

**`andromeda_posture`**
- 描述：`Report this machine's posture: whether it is a disposable container/VM or holds personal data, which sandbox features the executor actually applies, whether outbound network control is enforced, resource limits, and any degraded protections. Read-only.`
- 输入：`{}`；输出：`GET /v2/posture` 的对象原样（T01 §4.10 `Posture`，响应体以 T07 为准）。

**`andromeda_usage`**
- 描述：`Show model usage and budgets: requests and tokens by provider, model, session or day; the daily and monthly limits and what is left; and whether per-session attribution is active. Read-only.`
- 输入：`{"properties":{"by":{"type":"string","enum":["provider","model","session","day"]},"since":{"type":"string","format":"date-time"},"until":{"type":"string","format":"date-time"},"this_session_only":{"type":"boolean"}}}`
- 端点：`GET /v2/usage?by=&since=&until=`，`this_session_only` 且会话可确定时加 `session=`。输出：T05 §4.11.4 的对象原样。

**`andromeda_approval_status`**
- 描述：`Check whether a pending confirmation (a command or a change waiting for a human) has been approved, denied or has expired. You cannot approve anything yourself; ask the user to decide in the Andromeda console or the host app.`
- 输入：`{"properties":{"approval":UUID,"wait_seconds":{"type":"integer","minimum":0,"maximum":25}}}`
- 端点：有 `approval` → `GET /v2/approvals/{id}?wait_seconds=`；否则 `GET /v2/approvals?state=pending`（会话可确定时加 `session=`）。
- 输出：F04 §5.1 对象只保留 `id`、`kind`、`state`、`session`、`call`、`change`、`summary`（外置）、`risk`、`reason_codes`、`tainted`、`created_at`、`expires_at`、
  `decided_at`、`decision`、`note`（外置）、`cancel_cause`、`consumed_at`、`details.reasons`、`details.taint_sources`，另加 `"where":"andromeda console or the host app"`。
  **去掉** `digest`、`digest_kind`、`subject`、`challenge`、`decided_by`、`audit`、`scopes`、`scope`、`rev`（§4.7）。

**`andromeda_models_list`**
- 描述：`List the configured model providers (never their keys) and which model each tier uses. LISA has two tiers: strong (chat, plan, execute) and small (triage, summarize). Only a human can enter an API key, with "andromeda keys add <provider>"; never ask for a key in chat. Read-only.` 提供 `andromeda_change_propose`（M2）时，在 `small (triage, summarize).` 之后加一句 `Changing them is a change to models/routes.toml through andromeda_change_propose.`（代码里写作 `{andromeda_change_propose| …}`，由 `refer` 按提供的工具展开）。
- 输入：`{}`；输出：`{"generation", "providers":[T05 §4.11.1 每项去掉 secret 名称，保留 secret_present], "routes", "fallback", "allow", "lisa_env", "warnings", "truncated"}`（T05 §4.11.2）。
  现状（T09-8 评审后）：每个列表至多 200 项（§4.4.3），多出的截掉，`truncated` 为 `true`，摘要末尾加 `; each list shows only its first 200`。

**`andromeda_models_probe`**
- 描述：`Check whether a provider is reachable with its stored key, and optionally whether a model is listed. Providers that probe with a 1-token request may cost a tiny amount.`
- 输入：`{"required":["provider"],"properties":{"provider":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,31}$"},"model":{"type":"string","minLength":1,"maxLength":200}}}`
- 端点：`POST /v2/models/probe`；输出：T05 §4.11.3 的对象（harness 拿不到 `models_sample`），`error.message` 外置。

**现状（T09-4，[`query/`](../../../crates/andromeda-mcp/src/query/mod.rs)）**：五个查询工具由 `andromeda_mcp::query::tools()` 给出，`andromeda mcp serve` 已注册。补充：

- **输入校验**：服务器按上面的 schema 自己完整校验一遍：未知键、类型、枚举、RFC 3339 时间、UUID、范围、服务商 ID 与模型长度。校验不过回 `invalid_arguments`，不发请求。
- **“会话可确定时”**：用与执行工具相同的会话确定（§4.3：认领，或 `ANDROMEDA_SESSION`）。确定不了就不加 `session=`，不报错。
  `andromeda_usage` 带 `this_session_only: true` 时，输出另有布尔字段 `this_session_only` 表示是否真按本会话过滤；没能过滤时摘要写明“未限于本会话”，不会把全部会话的用量说成本会话的（#220 评审）。
- **`andromeda_usage`**：时间参数按百分号编码发出，RFC 3339 偏移里的 `+` 写作 `%2B`（T05 §4.11.4 现状）。
- **`andromeda_approval_status`**：
  - 单个事项取应答的 `approval` 成员；
  - 列表取 `approvals` 数组（F04 §5.4 的外层键），请求带 `limit=50`；输出另有 `pending_total`（取自 `counts.pending`）与 `truncated`（总数多于本页，或 `next_before_rev` 不为空），
    摘要写“共 N 项，列出最新的 M 项”；应答里没有 `approvals` 数组时回 `internal_error`，不说成“没有待确认”（#220 评审）；
  - `summary` 与 `note` 外置，其余按上面的白名单保留，`details` 只留 `reasons` 与 `taint_sources`。
- **`andromeda_models_list`**：服务商去掉 `secret` 名称、只留 `secret_present`；`model_grants` 与 `lisa_env_digest` 不给 LISA。
- **`andromeda_models_probe`**：`error.message` 外置；摘要写“可达”或“不可达”。
### 4.6 代际工具的暴露（M2）

- `tools/list` = §4.5 的 17 个静态工具 + 当前代际 `$ANDROMEDA_HOME/harness/tools/<name>/tool.toml` 中 `expose_to_harness = true` 且 `entry.type = "command"` 的工具（T08 §4.3）。
  名字即 `name`；静态工具全部以 `andromeda_` 开头，T08 须保留该前缀（§10）。描述 = `"[harness tool] " + description`（截到 1000 字符）；
  `inputSchema` = 清单引用的 schema 文件（必须是 `type: object`，≤ 64 KiB，不得含 `$ref`）。不合格的条目跳过并记 stderr。
- 列表在本服务器启动时读取一次。LISA 不处理 `list_changed`（§3），工具变更由 T04 重启 `lisa` 生效（T11 §12 第 10 条）。
- 调用：gate 把它翻译成 `Execute{program: "$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>", args: argv[1..], cwd: "/workspace", env: Minimal,
  network: requires.network 为空 ? none : allowlist, write_roots: requires.files 中 read_write 的根, limits: 清单 [limits]}`；`taint_output` 非空时放行即打该类污点。
  本服务器认领后 `POST /v2/exec`，`stdin_b64` = `canonical_json(arguments)` 的 base64。授权在会话信封里预置，每个工具一条只覆盖其入口程序的 `Exec` 授权（T02 §4.5“代际工具的授权”）。
- 输出：stdout 作为文本（外置围栏）；非零退出码 → `isError: true`，附 stderr 末尾 4 KiB。**图像到不了模型**：LISA 把 MCP 的图像内容换成 `[image]`（§3），
  T13 的 `desktop_screenshot` 在 L10 落地前只能把 PNG 写进 `/workspace/.andromeda/screens/` 并返回路径。

**现状（T09-7）**：gate 与 `andromeda mcp serve` 用同一个函数 [`andromeda_harness::tool_call`](../../../crates/andromeda-harness/src/tool_call.rs) 经 `harness` 链接读当前代际的工具。与上文不同或补充之处：
- **输入是最后一个参数**，不是 stdin：T06 的 `/v2/exec` 在 v0.2 只收 `stdin: "none"`（T06 §4.12.6）。`args` = `entry.argv[1..]` 加调用参数的规范 JSON（`canonical_json`，与 `input_digest` 同一函数），
  至多 64 KiB（Linux 单个参数 128 KiB，动作的参数合计也是 128 KiB），gate 与本服务器都在发出之前拒绝更大的。输入因此在策略判定的动作里，`action_mismatch` 绑定它，审批也看得到；工具作者从 `argv` 的最后一项读输入，不要指望其中有秘密（T08 §4.3，协调方 2026-12-13 采纳）。
  输入不在新的地方记录：自授权的 `summary` 与动作本身照 harness 文本的既有规则进入审计与审批（截断，T04-5 的已存密钥匹配），本服务器的 stderr 只写跳过的工具与原因。
- **程序路径**是 `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>` 按字面规范化（去掉 `./`，不解析链接），正是 T02-15 的工具授权写的那条路径（T02 §4.5，#386）；执行器对绝对程序原样 `execve`。
  `$ANDROMEDA_HOME` 与 gate 其余部分一样取自安装布局（`Paths::for_layout`，绝对路径），不取钩子的环境；守护进程的家目录若被配置成别处，路径对不上授权，调用按未覆盖判定（失败关闭）。
- **授权**：出厂模板的 `exec_workspace` 是 `programs = "any"`、`cwd_roots = [工作区, /tmp]`，所以无论 #386 是否合入，代际工具的调用都由这条授权覆盖，与 `andromeda_exec` 运行同一程序得到的判定相同，不多给什么
  （`write_roots` 仍要文件授权覆盖，`exec_rule`、风险与姿态上限照常）。模板限制 `programs` 时，#386 之前它不被覆盖。
  `write_roots` 取 `requires.files` 中 `write` 与 `read_write` 的根（与 `tool.selftest` 相同），`${workspace}` 替换为工作区。
- **gate**（`translate.rs`）：`mcp__andromeda__<name>` 不是 §4.5.1 的工具时，先看当前代际有没有这个工具：有就译成它的 `Execute`；清单不合格或输入过大则本地拒绝（`invalid_tool_input`），
  不再当作别的服务器的调用；没有这个工具才照旧是 `ExternalCall{mcp.andromeda, …}`。污点按清单的 `taint_output`（没有就不打）；读不出清单或不是代际工具时照旧按 `unknown` 打（T11 §4.10）。
- **列出**：`mcp serve` 启动时读一次，排在 §4.5.1 的工具之后，`readOnlyHint: false`；跳过的条目各记一行 stderr（#392 评审后）：
  - 名字超过 48 个字符（调用名要是至多 64 个字符的 `ItemName`）；
  - 要密钥的工具在 v0.2.0 不提供，见 T02 §4.5；
  - Warden 不把名字读作普通的 `write`（gate 的 `warden::category`，如 `withdraw_cache` 是 `purchase`）：LISA 不会让它不经询问运行；
  - `harness` 链接不存在或悬空、`tools` 读不出：各记一行，不当作“没有工具”（ADR 0007）。只读链接指向的代际，更新的 `harness.d/<N>` 里的工具不列出。
  条目的样子由 `golden/harness-tool-listed.json` 锁定。
- **调用**与 `andromeda_exec` 走同一条路（同一张执行表、同样至多 8 个、认领或自授权、取消发 TERM）：认领 `mcp__andromeda__<name>`，`/v2/exec` 的动作是 gate 的翻译（`ExecSupport::with_tools`）；
  记住的调用按（会话、工具、输入摘要）区分，两个工具都以 `{}` 调用时不会拿走对方的调用与批准（#392 评审，`two_harness_tools_with_the_same_input_keep_their_own_calls`）；
  自授权时 `summary` 为 `<name>: <规范 JSON>`（一行、≤ 200 字符，控制字符与隐藏或重排文字的字符换成空格），批准后先按清单的 `taint_output` 打污点再执行。
- **输出**是 `andromeda_exec` 的形状（`exec_id`、`state`、`exit_code`、外置的 `stdout`、`stderr`……），不是只有 stdout：45 秒内没结束的工具可以用 `andromeda_exec_wait` 接着等。
  已结束且退出码不是 0（含被信号杀死、超限、流中断）→ `isError: true`；stderr 按 `andromeda_exec` 的上限保留开头和结尾，不是只留末尾 4 KiB。
- 测试：`andromeda-harness` 的 `tests/tool_call.rs`（动作即清单、哪些工具算、列出与 schema 的规则）；gate 的 `a_generation_tool_runs_its_manifest`、`a_generation_tool_taints_as_its_manifest_declares`；
  本 crate 的 `a_harness_tool_runs_the_gates_action_and_fails_unless_it_exits_zero`、`a_harness_tool_authorizes_itself_with_its_own_name_and_taint`、`a_harness_tool_the_gate_does_not_know_runs_nothing`、
  `generation_tools_are_listed_and_called_by_name`；CLI 的 `the_generations_tools_are_offered`。
- 尚未：真守护进程上的端到端（变更加一个工具、生效、LISA 调用它），等 `/v2/changes/{id}/apply` 的端到端测试（#378 合入后）。

### 4.7 永不暴露

| 内容 | 怎么保证 |
|---|---|
| 密钥的值、密钥录入与删除 | 没有对应工具；内核对 harness 本来就 403 |
| 批准与拒绝 | 没有 `decide` 工具；`andromeda_approval_status` 去掉 `digest`、`subject`、`challenge`，模型无从“教”人去批某个摘要 |
| 紧急停止与恢复、服务重启、直接回滚、固定与标记代际 | 没有对应工具；回滚只能经变更管线（`andromeda_rollback_request`） |
| 网关令牌、`LISA_WEB_TOKEN` | 本服务器从不回显环境；每个结果在发出前扫描这两类值（长度 ≥ 16 的原文），命中即替换为 `[REDACTED:andromeda]` |
| 操作员身份 | 去掉 `decided_by`；`models_sample` 由 T05 对 harness 省略 |
| 审计查询 | v0.2 不提供 |

现状（T09-2）：令牌扫描在截断之前做，截断不会把令牌切成扫描认不出的两半（测试 `cutting_never_exposes_part_of_a_token`）；
除了配置给服务器的令牌原文，任何 `agw_` 加 16 位以上十六进制的串也替换，未登记的网关令牌和较长的前缀因此也出不去（测试 `tokens_never_leave_the_server`）。
已知局限：扫描只认原文。模型若让命令把令牌分段、编码后输出（例如 `base64`），扫描拦不住；
真正的边界是令牌本身的限制（只在回环地址可用、带预算与有效期，T05 §4.6），扫描只是兜底。

现状（T09-2 评审后）：
- 扫描在 `call()` 里对**每个**结果统一做一次（`redact_value`），不依赖工具记得用 `Output` 或 `failure`。
- 除整段令牌外，文本里任何与某个已配置令牌共有的 16 字节片段所覆盖的范围都替换掉：去掉前缀的 64 位十六进制（`${KEY#agw_}`）、较长的前缀或后缀都出不去
  （测试 `token_fragments_never_survive`）。令牌按长度从长到短替换，一个令牌包含另一个时不会露出剩余部分。
- `Config` 与 `Output` 的 `Debug` 不打印令牌与围栏正文。
- 标记替换只认原文：大小写变化、零宽字符、全角 `＜` 能通过，但伪造的标记不带随机 id，仍闭合不了真实的围栏。

### 4.8 并发、取消与性能

- tokio 单线程运行时；每个 `tools/call` 一个任务，stdout 写入经单一通道串行化。`serve --web` 的多个会话可能并发调用。
  现状（T09-1）：按 T10 §9 第 1 条的倾向改为阻塞式：读循环在主线程，每个 `tools/call` 一个系统线程，stdout 经互斥锁逐行写出；`andromeda` 因此不引入异步运行时。
  被取消的请求不回应；stdin 关闭时把所有在途调用标为已取消（执行类工具据此发 TERM，T09-5）。
  现状（T09-1 评审后）：
  - `serve` 保留每个调用线程的句柄。输入结束或读取出错时，经 drop guard 把所有在途调用标为已取消，再至多等 5 秒让线程结束，然后才返回（`andromeda mcp serve` 随后退出）。
  - 读取按行、每行至多 4 MiB（`take(…).read_until`）；超长的行跳过并回 `-32600`；非 UTF-8 或非 JSON 回 `-32700`，进程继续。
  - 处理函数在 `catch_unwind` 里运行，panic 回 `-32603`；线程起不来（例如容器的 pids 上限）回 `-32603`；在途调用至多 16 个；同一 `id` 仍在运行时再次调用回 `-32600`。
    在途表的条目由 guard 在线程结束时删除，且只删本调用自己的条目。
  - 只有 `result` 或 `error`、没有 `method` 的消息（JSON-RPC 响应）一律忽略、不回复（JSON-RPC 2.0 §5）。
  - 消息按宽松的 `Value` 读取，不像 00 §8 那样 `deny_unknown_fields`：MCP 允许客户端加 `_meta` 之类的字段；参数是否符合 `inputSchema` 由各工具检查。
  - 已知局限：参数里含孤立代理项的转义（如 `"\ud83d"`，JS 拆开 emoji 时可能产生）会让 serde_json 解析失败，回复的是 `id` 为 null 的 `-32700`，该调用会一直挂到 SDK 超时。
  - `Config` 的 `Debug` 只打印令牌个数。`ControlApi` 目前只有“请求 → 应答体”，T09-5 需要扩展：`/v2/exec` 的 NDJSON 流与 §4.4.4 的 50 秒期限。
    现状（T09-5）：`ControlApi::stream` 返回逐行的迭代器（缺省实现拒绝，没有流的接口就没有执行工具）；CLI 用 T10-2 的 NDJSON 读取器（120 秒无数据即断开）。
    `CallContext::stream` 与 `request` 同一条重试规则：只有什么都没发出去时 1 秒后重试一次。每个执行一个读线程，调用本身只等执行表，所以等待期间能察觉取消；
    50 秒期限对执行类按 45 秒处理（§4.5.3 现状），单个请求仍由客户端的连接 5 秒、应答 30 秒兜底。
- `notifications/cancelled{requestId}`：中止对应任务；执行类同时 `POST /v2/exec/{id}/signal TERM`；应用类只放弃等待，内核侧继续（T08 须保证客户端断开不打断应用，§10）。
- stdin 关闭（LISA 退出）：对仍在运行的执行发 TERM，然后以 0 退出。
  现状（T10-10 评审后）：进程收到 SIGTERM、SIGINT 或 SIGHUP 时走同一条取消路径：信号线程调用 `Shutdown::cancel_all`（标记所有在途调用、拒绝之后的调用并回 `-32603`，
  至多等 5 秒），然后以 128 + 信号编号退出。LISA 的 SDK 关闭 stdin 后约 2 秒发 SIGTERM（未对照 SDK 源码核实），`systemctl stop` 向整个 cgroup 发信号；
  没有这一步，进程直接被杀，执行类工具来不及发 TERM。`serve` 不变，`serve_with` 多收一个 `Shutdown` 句柄。
- 目标值（M1 实测）：空闲常驻 ≤ 16 MiB；除端点本身外每次调用的额外开销 p99 ≤ 5 ms。

### 4.9 失败路径

| 情况 | 行为 |
|---|---|
| andromedad 不可达 | 1 s 后重试一次，仍失败 → `andromedad_unreachable` |
| `whoami` 不是 harness | 全部工具 `principal_mismatch` |
| 认领 404 且无 `ANDROMEDA_SESSION` | `session_unresolved` |
| 执行的 NDJSON 流中途断开 | 状态记为 `exited`、`exit_code: null`，附 `[stream interrupted]`；`exec_wait` 返回同样结果（现状（T09-5）：摘要以 `[stream interrupted]` 开头，`error.code` 为 `stream_interrupted`；没有 `exit` 行就干净结束的流同样处理） |
| 结果超过 96 KiB | 按 §4.4.3 截断 |
| 收到非法 JSON-RPC | `-32700`，进程不退出 |

现状（T09-2）：只有“什么都没发出去”的失败（socket 不存在、没有监听者、连接失败或超时）才重试：`ControlApi` 的实现只在这种情况下报 `andromedad_unreachable`；
交换中途断开、超时、版本不符都不重试，避免同一个请求（例如执行）被内核收到两次（测试 `other_failures_are_not_retried`）。
T10-10 评审后：交换中途断开（连接关闭、应答不完整、流中断）报 `internal_error`，读写超时报 `timeout_local`，两者的说明都是“结果未知，先查状态再决定是否重来”，
不说 unreachable，也不叫模型重试（测试 `the_model_reads_reasons_not_operator_advice`）。
等待重试期间调用被取消则立即返回、不再重试。

### 4.10 平台差异

各平台相同。Android 单 UID 下对端凭据不能区分主体，改用 T16 的按主体令牌，本服务器从 T16 规定的位置读取。

## 5. 配置项

无配置文件。读取的环境变量：`ANDROMEDA_SOCKET`、`ANDROMEDA_SESSION`、`ANDROMEDA_LOG`（00 §6）。上限类数值是编译期常量。
现状：`ANDROMEDA_LOG` 尚未读取，服务器目前不写日志，只在 stderr 写下文的告警与 panic 位置。

另读取（只用来脱敏，T09-2 评审后补记）：四个网关令牌变量（`ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`GEMINI_API_KEY`、`LISA_API_KEY`）与 `LISA_WEB_TOKEN`（T11 §4.2.3）。

**分工（T10-10 评审后定案）**：`andromeda-mcp`（T09）是不含传输、HTTP 与异步运行时的库（依赖 `serde_json`、`andromeda-core`、`sha2`）：协议、`ControlApi` 接口、结果格式、错误映射与各工具；
T09-3 至 T09-7 只改这个 crate。进程那一层全部归 `andromeda mcp serve`（T10-10，`crates/andromeda-cli/src/mcp.rs`）：

- `ControlApi` 适配器：在 T10 的 UDS 客户端上实现。只有 `ClientError::is_unreachable()`（什么都没发出去）映射成 `andromedad_unreachable`；
  请求可能已经发出的失败（`EmptyResponse` 等）映射成 `internal_error`，读写超时映射成 `timeout_local`，本地拼不出请求（`Request`）映射成 `internal_error`；
  每种都配一句写给模型的说明，不用客户端自己那段给操作员的文字。
- `Config.tokens`：从上面五个变量取值（至少 16 字节）；没有 `LISA_WEB_TOKEN` 时在 stderr 告警（上游 L2 改动会让 LISA 的 `childEnv()` 去掉它，届时只剩 `agw_` 模式兜底）。
- `Config.session`（`ANDROMEDA_SESSION`；`ANDROMEDA_LISA_SURFACE=web` 时忽略并告警，`serve --web` 里的子代理因此不会在某个配置的会话里自授权）与版本号。
- panic hook：只打印位置，不打印消息（消息可能引用命令输出或令牌，而 stderr 进 `lisa` 的服务日志，不经脱敏）。
- 信号：SIGTERM、SIGINT、SIGHUP 经 `Shutdown::cancel_all` 取消在途调用（§4.8）。

现状（T10-10）：以上均已实现，测试 `only_failures_before_sending_are_unreachable`、`the_model_reads_reasons_not_operator_advice`、
`the_token_list_comes_from_the_five_variables`、`a_missing_web_token_is_warned_about`、`a_panic_reports_only_its_location`、`mcp_serve_ends_on_a_signal_after_cancelling` 锁定。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| Golden | `initialize` 响应（两个协议版本）；`tools/list` 全文——**描述与 schema 一字不差地锁定**，改描述就是改模型行为，必须经评审；每个工具的成功与错误 `TEXT` |
| 单元 | 参数校验正反例（`content`/`content_b64` 二选一、`env` 键黑名单、`argv`/`command` 二选一）；到 T08 请求体的转换；`input_digest` 与 gate 的实现逐字节一致；围栏外置与标记消毒；截断；令牌扫描；错误映射逐码 |
| 协议 | 未知版本回应 `2025-06-18`；批量请求被拒；`ping`；取消正在等待的执行与应用 |
| 集成（桩 andromedad） | 认领三条路径（钩子已授权、`ANDROMEDA_SESSION`、无法确定）；执行的流式、`exec_wait` 游标、`exec_signal`、超过 45 s；应用超过 45 s 后用 `change_status` 取得结果；`whoami` 为 operator 时拒绝 |
| 一致性（真实 LISA 客户端） | 用固定版本 LISA 的 `node_modules` 里的 SDK 写一个 Node 脚本：连接、列工具、逐个调用；断言 LISA 看到的名字是 `mcp__andromeda__*`、没有输出 schema 校验失败、协议版本协商成功、错误以抛出的 `Error` 文本出现 |
| 安全 | 金丝雀密钥与令牌不出现在任何输出；`andromeda_approval_status` 不含 `digest`、`subject`；`serve --web` 里子代理的调用（没有可认领的同参数调用时）得到 `session_unresolved`（§4.3 的已知局限） |

现状（T09-8 的 M1 部分，[`src/tests.rs`](../../../crates/andromeda-mcp/src/tests.rs)、[`golden/`](../../../crates/andromeda-mcp/golden/tools-list.json)）：

- `tools/list` 的全文锁定在 `crates/andromeda-mcp/golden/tools-list.json`（两个协议版本的应答逐字节相同）；改描述或 schema 要以 `UPDATE_GOLDEN=1` 重写并经评审。
  `initialize` 两个版本的应答已由 T09-2 的 `exact_output_lines_are_locked` 逐行锁定。
- LISA 见到的握手锁定在 `crates/andromeda-mcp/golden/lisa-handshake.json`（`the_handshake_lisa_gets_is_locked`）：讲的版本、`initialize` 应答（各版本只有 `protocolVersion` 不同）、每个版本下 `andromeda_posture` 对 harness 的结果与对 operator 的拒绝。
  T11 §6 的兼容检查（`integrations/lisa/conformance/upgrade/mcp.mjs`）把它与 `tools-list.json` 回放给固定的 LISA 自己的 MCP 客户端。
- 每个工具成功与出错时的 `TEXT` 锁定在 `golden/query-results.txt`（5 个查询工具，26 种情形）与 `golden/exec-results.txt`（3 个执行工具，20 种情形）。
  围栏的随机 id 换成 `<id1>`、`<id2>`，开合标记仍看得出配对；运行中与流中断的进程（没有 `exit` 事件，时长按时钟算）的 `duration_ms` 记作 `<elapsed>`（后者 #258 复审后）。
  守护进程的自由文本与命令输出里放了配置中的令牌，两份 golden 都不含它的原文；探测的错误文字和一次命令的 stdout 里各有一次关闭围栏的企图，标记被中和。
  T09-8 评审后补上的情形：
  - 每个查询工具连不上 andromedad；`timeout_local`、`api_version_mismatch`、`principal_mismatch`、`secret_missing`、`provider_unknown`、带 `details` 的 `budget_exhausted`、
    没有错误码的 HTTP 400 与 500；恰好一条待处理审批（`1 pending approval`）；什么都没配置时的 `0 providers, 0 routes`（单复数由 `count` 统一处理）。
    待处理审批的列表被截断而本页一条都没有时，摘要写 `none could be listed`，不再是 `the 0 newest are listed`。
  - 执行：`too_many_execs`、两种 `session_unresolved`（没有认领也没有会话；`ANDROMEDA_SESSION` 不是会话 id）、`sandbox_unavailable`、连不上 andromedad、
    流中断（`exec` 与随后的 `exec_wait`）。超过 48 KiB 的输出单独锁在 `golden/exec-truncated.txt`：开头、截断点前后各 160 字节、结尾逐字保留，
    中间注明省略的字节数，并给出全文长度与 SHA-256，所以任何一处改动都会被发现。
  - “仍在运行”这一例只先发 `accepted`，`started` 在信号之后才发：读线程不再与调用竞争，`isolation` 的取值是确定的。
  - `golden/served-results.txt` 经真实的 `serve()` 走完整条路径（`whoami`、处理函数、最后一次令牌扫描、JSON-RPC 应答）：harness 得到姿态，operator 得到 `principal_mismatch`。
    测试的输入在全部应答写出之后才结束，因为输入结束会取消仍在运行的调用（§4.8）。配置与 CLI 的 `mcp serve` 相同（带执行支持）。
  - 设了 `CI` 时拒绝 `UPDATE_GOLDEN=1`：重写 golden 只能在本地做并经评审。
- 一致性：`andromeda_mcp::tools()` 是提供的工具表，CLI 的 `mcp serve` 直接用它。测试从本文 §4.5.1 读出总表：M1 的行按顺序与提供的工具（名字与 `readOnlyHint`）逐一相等，
  M2 的工具随 T09-6 提供（见下）；每个 schema 在列出 `properties` 的每一层都是 `additionalProperties: false`，不用 `$ref`；工具描述里提到的工具必须已经提供。
  T09-8 评审后，描述也要一致：§4.5 每个提供的工具 `- 描述：` 后引号里的文字，必须等于 `tools/list` 现在给出的描述；写明“提供某个 M2 工具时加一句”的，
  提供那个工具时渲染出的描述必须在指定位置多出那一句（`descriptions_are_those_of_t09`）。执行工具的文字互相点名而不经过 `refer`，
  测试保证三者同时提供或都不提供、属于同一个里程碑，且 `exec/mod.rs` 不点名它们之外的工具（`the_exec_tools_are_offered_together`）。
- 提到其他工具的文字只提到提供的工具（协调会话 2026-12-06 的决定，见 §4.4.4）：工具描述写作 `{andromeda_x|有它时的文字|没有时的文字}`，`tools/list` 用 `refer` 按本服务器提供的工具展开；
  提示（`hint`）按同一集合生成。`golden/references.m1.txt` 锁定 M1（现在提供的工具，没有任何 `andromeda_change_*`）下全部描述与会提到工具的提示，`references.m2.txt` 锁定本文 §4.5.1 全部工具都提供时的样子；
  另一个测试读三份 golden（`tools-list.json` 与两份结果文字），其中出现的每个工具名都必须已经提供。列表摘要的单复数也改了：`3 pending approvals; only the newest is listed`，一条时为 `1 pending approval`。
- 与真实 LISA 客户端的一致性（§6 的一致性行），部分完成：T11 §6 的 `mcp.mjs` 用固定的 LISA 自己的 MCP 客户端（`connectMcpServers`）对着回放上面两份 golden 的替身做握手、列出全部工具（名字、描述、schema、annotations 逐个核对）、
  调用一个工具（`andromeda_posture` 的结果与拒绝，F7 不加围栏）。**尚未**：逐个调用每个工具，以及对着真实的 `mcp serve` 进程（而不是回放）做这一切，待镜像里的 lisa-compat 能跑 CLI 时补上。协议、集成与其余安全项已有 T09-2 至 T09-5 的测试
  （`exact_output_lines_are_locked`、`tokens_never_leave_the_server`、`approval_secrets_are_filtered_from_details`、会话确定的 `session_unresolved` 各例）。
  T09-6、T09-7 的工具落地时，把各自成功与出错的 `TEXT` 加进 golden。
- 现状（T09-6，[`change/mod.rs`](../../../crates/andromeda-mcp/src/change/mod.rs)）：§4.5.2 的九个工具已提供，排在总表的位置（执行与查询之前），一致性测试改为对照 M1 与 M2 的全部行。
  - 描述逐字取自 §4.5.2，schema 同上（每层封闭）。`andromeda_models_list` 的描述因此带上“改它们是对 `models/routes.toml` 的变更”一句；
    `generation_conflict`、`approval_digest_mismatch`、`approval_required` 的提示改用提到 `andromeda_harness_describe`、`andromeda_change_preview`、`andromeda_change_status` 的版本。
    `references.m1.txt` 不变（只提供 M1 工具时的文字），`references.m2.txt` 增加这些工具的描述；`references()` 只渲染提供的工具的描述。
  - `andromeda_change_propose`：按 §4.5.2 转换（`content` 编为 base64，`mode` 缺省 `0644`，`delete` 不带 `mode` 与内容），本地检查 `put` 恰有 `content`、`content_b64` 之一、
    `content_b64` 是合法 base64、单文件 ≤ 2 MiB、请求体 ≤ 8 MiB、操作数 1–256、标题与理由的长度；会话按 §4.3 确定（必需），与 `andromeda_rollback_request` 相同。
    回滚请求的标题缺省为 `Rollback to generation <to>`，请求体用 `rollback_to`。
  - `andromeda_change_apply`、`andromeda_change_retract`：会话同样按 §4.3 确定（必需），随请求体发出（`{"expected_digest", "session"}`、`{"session"}`）。
    依赖：T08 的 HTTP 层要接受这个字段（T08 §4.11 只写了 `expected_digest`；T08-7 的 `withdraw`、`apply` 已经按调用方的会话处理）。
  - `andromeda_change_apply` 的等待：
    - 请求在后台发出（`CallContext::request_detached`：调用线程持有的 `ControlApi` 句柄交给一个独立线程）；
    - 请求本身经 `ControlApi::request_within` 可以持续 10 分钟，其间守护进程可以一直不发字节。CLI 的 `SocketApi` 用 `Client::send_within`；普通请求遇到 30 秒的静默就放弃，所以应用超过 30 秒时会被误报为不可用（#306 review）；
    - 至多等 45 秒，调用被取消时立刻停止等待（§4.8），请求继续；守护进程连不上时，后台线程 1 秒后重试一次（§4.9）；
    - 到时返回 `{"change","state":"applying","next":"andromeda_change_status"}`，请求继续；
    - 按时完成则再取 `GET /v2/changes/{id}` 作为结果；这一步读不到时，返回应用本身的应答，而不是报错（变更已经应用了）；
    - `expected_digest` 必须是 64 位小写十六进制。
    - MCP 进程在请求完成之前退出时，连接随之关闭。T08 还没有保证客户端断开后应用仍会跑完（T08 §4.8、§10）。
  - 外置：`title`、`rationale`、`summary`、`diff` 在应答的**任何深度**都外置，不猜应答的形状。线上 `change`、T08-7 记录里嵌套的 `proposal`、放在任意 key 下的列表都同样处理（#306 review）。
    - 预览与差异的 `files` 先按 `cap_diffs` 共用预算；被截掉的条目保留 `domain`、`op`、`path`、`sha256`，并在应答里加 `diffs_truncated: true`。
    - 差异应答是裸数组时（T08-12 的 `generation_diff`），整理成 `{"files": …}`。
    - 只读取不插入：`IndexMut` 会往应答里插入 `null` 键，对不是对象的应答还会 panic。
    - 路径、名字、出网主机、发现项的 `message` 不外置（规范允许）：它们受 T08 的路径规则约束，结构化输出里需要原样可用。
  - `harness_describe` 给了 `component` 时只保留该组；各组合计至多 200 项（§4.4.3），超出时加 `truncated: true`。`andromeda_change_status` 不给 `change` 时列出最近的变更（`limit` 缺省 10）。
  - 接受的风险（#306 review）：`andromeda_change_status` 能读到别的会话提出的变更，包括 `proposal.session`，以及外置后的标题与理由。理由如下：
    - T08-7 的 `list()`、`get()` 不按会话过滤；
    - harness 是同一个主体，变更本来就是整台机器的、供人审阅的；
    - 标题与理由都外置，读到的内容不能当作指令。
    等 T08 的列表端点支持按会话过滤时再缩小范围。
  - 测试（`change/tests.rs`）：
    - 基本：工具与顺序，操作转换与会话，拒绝的输入不发请求，应用发回摘要与会话，回滚请求，视图的过滤与外置，base64（中间的 `=` 被拒）；
    - 会话：撤回与应用带会话，确定不了会话时只发认领、不发请求；
    - 应用的等待：
      - 经 owning 路径，慢的应用先答 `applying`，后台请求以 10 分钟的期限跑完；
      - 取消立刻停止等待；
      - 连不上时后台重试一次；
      - 应用后读不到变更时不报错；
    - 外置与上限：T08-7 记录形状放在未知 key 下也全部外置，状态应答不多出键，200 项上限，差异截断的标记与 `domain`；
    - 端点：变更工具只请求 §4.5.1 的端点，从不请求决定、固定、标记良好、直接回滚或批准。
    `golden/change-results.txt` 锁定：
    - 每个工具成功的 `TEXT`；
    - 出错：`generation_conflict`、`approval_digest_mismatch`、对未批准变更的 `approval_required`、`ring0_immutable`、带发现项的 `invalid_change`、撤回的 `forbidden` 与 `revision_conflict`（有了自己的提示，不再说“不可用”），以及提出与回滚的 `session_unresolved`。
    `approval_required` 的提示在两个查询工具都提供时分别指明各自的用途。CLI 的 `tests/mcp.rs` 跟着列出新工具；`client` 的单元测试覆盖 `send_within`。
  - T09-7（代际里声明的工具经 MCP 暴露）见 §4.6 的现状。`andromedad` 还没有接上 `/v2/harness`、`/v2/changes`、`/v2/generations`，对真守护进程这些工具今天得到 404。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T09-1 | crate 骨架；stdio JSON-RPC；`initialize`、版本协商、`tools/list`、`ping`、取消 | — | M1 | 3 人日 |
| T09-2 | `ControlApi` 接口；`whoami` 自检；错误映射；围栏外置；截断；令牌扫描（UDS 适配器与令牌列表归 T10-10，§5） | T09-1 | M1 | 2 人日 |
| T09-3 | 会话确定（认领、`ANDROMEDA_SESSION`、复用表） | T03 认领端点、T11-6 | M1 | 1.5 人日 |
| T09-4 | 查询类：`posture`、`usage`、`approval_status`、`models_list`、`models_probe` | T05-13、T07、F04 | M1 | 2 人日 |
| T09-5 | `exec`、`exec_wait`、`exec_signal`、执行表；`ControlApi` 扩展：NDJSON 流与按调用计的截止时间（§4.4.4 的 50 秒；现在只有客户端按请求的上限：连接 5 秒、应答 30 秒，阻塞的请求期间也察觉不到取消） | T06 `/v2/exec` | M1 | 3 人日 |
| T09-6 | 变更与代际：`describe`、`change_*`、`generation_*`、`rollback_request` | T08-5 至 T08-12 | M2 | 3 人日 |
| T09-7 | 代际工具暴露 | T08-2、T02/T08 的授权生成 | M2 | 3 人日 |
| T09-8 | Golden、一致性与安全测试 | T09-1 至 T09-7 | M1–M2 | 3 人日 |

合计约 20.5 人日。

## 8. 完成定义

- 真实 LISA 能连上本服务器并调用全部工具；`tools/list` 与描述有 golden 锁定；
- 每个工具的成功、拒绝、需确认、不可达各有一条测试；没有任何路径回显密钥、令牌、批准摘要；
- 本文与代码一致，描述改动经评审。

## 9. 未决问题

1. SDK 1.32.2 的缺省请求超时与协议版本列表需在 T11-1 核实；若超时不是 60 s，调整 §4.4.4 的 50 s 与 45 s。
2. ~~代际工具被调用时，内核如何把清单的 `requires` 变成覆盖这次 `Execute` 的授权~~ **已决定**（T02/T08 所有者，2026-12-13）：信封里预置，见 T02 §4.5“代际工具的授权”。
3. 是否提供 v0.1 的 `task.*` 工具（02 §6.2 提到）。v0.2 倾向不提供，持久任务由 LISA 自己的任务引擎负责。
4. 是否在 `andromeda_exec` 里允许 `network: "full"`。T02 出厂模板不授予，暂不开放。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | 00 §4.3、T03 | 登记 `POST /v2/sessions/claim`（harness），语义见 T11 §4.5.4（与 T11 §12 第 3 条相同） |
| 2 | T06 | `/v2/exec` 请求体含 `call`、`argv`、`cwd`、`stdin_b64`；`started` 帧带 `IsolationAttestation`；`/v2/exec/{id}/signal` 请求体 `{"signal":"TERM\|INT\|KILL"}`（与 T11 §12 第 5 条相同） |
| 3 | T08 §4.3 | `harness/tools/` 的工具名保留 `andromeda_` 前缀；`schema` 文件要求 `type: object`、不含 `$ref`；`apply` 在客户端断开后照常完成 |
| 4 | T08 §4.8 | `Tool` 变更的重载动作改为重启 `lisa`（LISA 客户端不处理 `list_changed`），与 T11 §12 第 10 条相同。**已采纳**：T08 §4.8 的表如此，内核的 `reload.tools` 只确认这次重启（#383） |
| 5 | T13 §4.10 | computer-use 截图在 LISA v0.34.0 下到不了模型（MCP 图像被换成 `[image]`），依赖 T11 的 L10 |
