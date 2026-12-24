# T10 · CLI 与 console（`andromeda-cli`）

> 所属：技术模块。里程碑：M1（传输层、setup、keys、doctor、gate、exec、task、审计查询、紧急停止），
> M2（approvals、console、gen、change、rescue、state、补全、G-F2 cli 部分的清单核对），M3（G-F2 的图形界面与 `--viewer` 部分）。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[目标架构 §8.4、§9.2](../02-target-architecture.md)。
> 相关：[T04](./T04-daemon.md)、[T08](./T08-harness-capability-store.md)、[F04](./F04-approvals.md)、[F06](./F06-audit-observability.md)、[F07](./F07-recovery-update.md)。
>
> 陈述分级：带文件路径的是**现状**；标“目标值”“待核实”的按 [00 §9.3](./00-conventions.md)；其余都是**设计**。
> 示例输出里的数字、ID、耗时都是示意，不是测量结果。

## 1. 目的与范围

`andromeda` 是人控面的主入口，也是 LISA 侧钩子与 MCP 服务器的可执行载体。本文规定：

- 完整命令树：语法、参数、退出码、人读输出与 `--json` 输出；
- 传输层：在 UNIX socket 上说 HTTP/1.1，由现有的手写客户端扩展而来，不引入 HTTP crate；
- 主体错误怎样向用户解释；
- console TUI：各屏布局、按键、刷新模型、crate 选型；
- rescue：`andromedad` 不可用时还能做什么、怎么做；
- shell 补全、中英文消息目录、golden 输出测试。

不负责：各端点的服务端语义（见所属模块）；`gate` 的钩子协议（[T11](./T11-lisa-integration.md)）；
MCP 工具集（[T09](./T09-mcp-server.md)）；首次配置的流程设计（[F01](./F01-onboarding-keys.md)）；图形桌面里的 Console 应用（[T13](./T13-desktop-console.md)）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | 全部线上类型；`--json` 输出即这些类型的序列化结果 |
| 依赖 | T04 | 控制接口、`whoami`、主体识别、紧急停止、`andromedad --check` |
| 依赖 | T03、T08 | rescue 直接模式要链接它们的**离线接口**（审计追加、代际回滚，不经守护进程） |
| 依赖 | T05、T06、T07 | 密钥与探测、执行、姿态的端点 |
| 依赖 | T09 | `andromeda mcp serve` 调用它的入口函数 |
| 被依赖 | T11 | LISA 插件调用 `andromeda gate …` 与 `andromeda mcp serve` |
| 被依赖 | F01–F07 | 各功能的 CLI 形态以本文为准 |

## 3. 现状

| 现有内容 | 位置 | v0.2 的处理 |
|---|---|---|
| clap derive 的三组命令 `task`、`hardware`、`migration`；全局参数 `--connect`、`--state-dir`、`--auth-token-file` | [`main.rs`](../../../crates/andromeda-cli/src/main.rs) | `task` 保留；另两组移除（§4.6.10） |
| `resolve_task_target`：两种模式必须二选一，**没有默认** | 同上 | 默认改为连守护进程的 socket；本地 store 模式仍需显式 `--state-dir` |
| 每条 `task` 命令先在 stderr 打一行目标横幅，stdout 只有 JSON | 同上（`target_banner`） | 推广为全局规则 |
| `main` 打印错误的 `Display` 并沿 `source()` 链逐层输出；退出码只有 0 / 1，`hardware check` 另用 2、3 | 同上 | 沿用打印方式；退出码扩展（§4.4） |
| 阻塞式 HTTP/1.1 客户端，只用 `std::net::TcpStream`：`Connection: close`、读到 EOF、支持 `Content-Length` 与 chunked、响应上限 64 MiB | [`taskd.rs`](../../../crates/andromeda-cli/src/taskd.rs) | 解析代码原样复用，连接层换成可插拔（§4.2） |
| `Endpoint::parse` 只接受回环地址；令牌只从文件读，没有接受令牌值的参数或环境变量 | 同上 | 只在 TCP 兼容模式里保留 |
| `validate_path` 拒绝可夹带第二个请求行的路径 | 同上 | 沿用，另加查询串编码 |
| `ClientError` 的每个变体都写成“操作员该做什么” | 同上 | 沿用这一风格，按主体模型重写文案 |
| 测试用真实的 taskd 路由和真实回环 socket，而不是桩 | 同上（`tests::Daemon`） | 沿用：对真实的 `andromedad` 路由和真实 UNIX socket 测 |
| 不依赖任何 HTTP 客户端 crate，理由写在清单注释里 | [`Cargo.toml`](../../../crates/andromeda-cli/Cargo.toml) | 继续（[00 §8](./00-conventions.md)） |
| release 二进制 2.8 MB（macOS arm64 实测，见 [README 证据基线](../README.md)） | — | 加入 TUI 后需重测（§4.11） |

## 4. 设计

### 4.1 源码布局

```text
crates/andromeda-cli/src/
├── main.rs            解析 → 分发 → 退出码
├── cli.rs             clap 定义（全部子命令）
├── client/
│   ├── mod.rs         Client、Transport、Method
│   ├── http.rs        由 taskd.rs 移入：状态行、响应头、Content-Length、chunked
│   ├── stream.rs      增量读取：NDJSON 行迭代器
│   └── error.rs       ClientError 及其文案
├── output.rs          人读 / JSON 渲染、表格、不可信文本转义
├── messages/          mod.rs（Msg 枚举）、zh.rs、en.rs
├── cmd/               每组命令一个文件
├── console/           app.rs、poll.rs、keys.rs、tabs/*.rs
└── rescue/            mod.rs、direct.rs、online.rs
```

### 4.2 传输层

```rust
pub(crate) enum Transport {
    /// 默认。不带任何凭据：主体由内核从对端凭据得出（T04 §4.4）。
    Unix { path: PathBuf },
    /// 仅用于部署配置显式开启的 v0.1 TCP 兼容监听，以及 Android 的令牌模式（T16）。
    Tcp { endpoint: Endpoint, token: String, token_path: PathBuf },
}

pub(crate) enum Method { Get, Post, Put, Delete }

impl Client {
    pub fn send(&self, m: Method, path: &str, body: Option<&impl Serialize>) -> Result<Value, ClientError>;
    /// 长轮询：读超时放宽到 wait + 5 秒。wait 上限 25 秒（守护进程单连接读超时为 30 秒）。
    pub fn long_poll(&self, path: &str, wait: Duration) -> Result<Value, ClientError>;
    /// 流式：边读边解 chunked，逐行产出 JSON。用于 /v2/exec 与审计导出。
    pub fn stream(&self, m: Method, path: &str, body: Option<&impl Serialize>) -> Result<NdjsonStream, ClientError>;
}
```

发出的请求（UNIX socket 上）：

```text
POST /v2/approvals/0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11/decide HTTP/1.1
Host: localhost
User-Agent: andromeda-cli/0.2.0
Accept: application/json
Content-Type: application/json
Content-Length: 118
Connection: close

{"decision":"approve","digest":"9f2c…","scope":"once","surface":"cli"}
```

相对 `taskd.rs` 的改动：

| 项 | v0.1（现状） | v0.2 |
|---|---|---|
| 连接 | `TcpStream::connect_timeout` | `std::os::unix::net::UnixStream::connect`；标准库没有带超时的版本，所以在工作线程里连接，主线程 `recv_timeout` 5 秒 |
| 鉴权头 | `Authorization: Bearer` | UNIX socket 上**不发**；TCP 模式照旧 |
| `Host` | 回环 authority | 固定 `localhost` |
| 方法 | GET、POST | 加 PUT、DELETE |
| 读取 | `read_to_end`，上限 64 MiB | 普通请求不变；流式用 `BufReader` 增量解析 |
| 响应头 | 只看状态行与长度 | 另核对 `X-Andromeda-API-Version: 2`，不符时报“CLI 与守护进程版本不匹配”并列出两边版本 |
| 查询串 | 无 | `encode_query`：对值做百分号编码后再过 `validate_path` |
| 超时 | 连接 10 秒，读写 30 秒 | 连接 5 秒；读写 30 秒；长轮询 wait + 5 秒；流式 120 秒无数据即断开 |
| 每次调用 | 一条连接 | 不变。不做连接复用：对端凭据按连接取，短连接让每个请求的身份都是当下的 |

现状（T10-1，[`client/`](../../../crates/andromeda-cli/src/client/mod.rs)）：解析代码移入 `client/http.rs`，v0.1 的 `task --connect` 经同一个 `Client` 的 `Tcp` 传输发出，原有错误文案不变。
版本头只对 `/v2/…` 路径核对（`/v1/tasks…` 与 v0.1 的 TCP 监听不带该头）。非 2xx 响应保留守护进程错误体的 `error`、`message` 与 `details`，
请求描述里不回显查询串；响应体不是 JSON 时只引用前 200 字节并转义控制字符；超过 64 MiB 的响应报错而不是截断。
找不到 socket 与 socket 无人监听是两个不同的错误，都按“连不上”（退出码 3）处理。

现状（T10-1 评审后的修正，随 T10-2 合入）：状态行必须是 `HTTP/1.0` 或 `HTTP/1.1` 加 100–599 的三位状态码；`Content-Length` 无法解析或多个值互相冲突时报错（RFC 9112 §6.3）；
单个 chunk 不得超过 64 MiB，chunk 数据后必须是 CRLF；`Tcp` 传输只接受回环主机，令牌只能是可见 ASCII；缺省 socket 不再有相对路径的兜底；
`exchange` 的读超时是整个响应的截止时间（逐次 `read` 仍不超过 30 秒），一点一点吐字节的对端拖不住 CLI。路径段里的名字须经 `percent_encode`，否则 `?` 会变成查询串。

现状（T10-2，[`client/stream.rs`](../../../crates/andromeda-cli/src/client/stream.rs)）：`long_poll` 自己在查询串末尾加 `wait_seconds = min(⌈wait⌉, 25)`
（不足 1 秒向上取整，路径里已带 `wait_seconds` 时报错），整个应答须在该值加 5 秒内到达；
`stream` 逐块解 chunked、逐行产出 JSON，空行跳过。对端能控制的每一行都有上限：响应头整体 64 KiB，chunk-size 行与 trailer 行各 4 KiB、trailer 至多 64 行，
NDJSON 单行 8 MiB（不含行尾）；响应头与非 2xx 的错误体须在 30 秒内整体到达（错误体同样以 64 MiB 为上限，超出报错），之后只有 120 秒的空闲超时。
以下都报“流被中断”（`StreamInterrupted`，不是正常结束，也不是普通超时）：chunked 体在结束块之前断开（包括恰好断在 chunk 边界、缺 chunk 后的 CRLF），
`Content-Length` 不足，最后一行没有换行，头部之后 120 秒无数据（守护进程会以 `client_disconnected` 杀掉子进程，结果未知）。
已经收到的数据先交出，再报中断；任何错误（包括某一行不是 JSON）之后迭代器不再产出。
正常结束只说明分帧完整：`exec`（T10-8）必须等到最后的 `exit` 事件（T06 §4.12.6），没等到同样按中断处理（退出 125）。
连接在应答任何字节之前就关闭（长轮询期间守护进程重启时的样子）是单独的 `EmptyResponse`；轮询循环用 `may_be_restart()`（连不上或 `EmptyResponse`）判断“当作无变化、重新轮询”。

socket 路径的决定顺序：`--socket` → `ANDROMEDA_SOCKET` → `/run/andromeda/andromedad.sock`。
`--viewer` 模式连同目录下的 `viewer.sock`。路径不存在时不回退到任何 TCP 地址。

### 4.3 主体错误的解释

CLI 在收到 401 或 403 之后，**再发一次 `GET /v2/whoami`**（401 时用本地的 UID 与组信息代替），
把“你被识别成了谁、这条命令要谁、怎么办”拼成一条说明。文案模板：

| 情况 | 退出码 | 说明（中文目录；英文目录逐条对应） |
|---|---|---|
| socket 不存在 | 3 | `找不到控制接口 /run/andromeda/andromedad.sock：andromedad 没有运行，或 ANDROMEDA_SOCKET 指错了位置。先运行 andromeda doctor；守护进程起不来时用 sudo andromeda rescue。` |
| 连接被拒绝 | 3 | `socket 文件还在，但没有进程在监听：andromedad 已经退出。查看 /var/lib/andromeda/logs/andromedad.log，或运行 sudo andromeda rescue。` |
| 401 `principal_unknown` | 4 | `andromedad 不认识当前身份：uid=1002(alice) 不是 root，也不在 andromeda-operators 组里。让管理员执行 usermod -aG andromeda-operators alice 后重新登录，或用 sudo 运行本命令。` |
| 403，被识别为 `tool` | 4 | `这条命令需要操作员。当前进程被识别为 tool（uid=1000 agent）——这是 agent 的工作身份，按设计不能批准、录入密钥、回滚或停止系统。请在独立的终端、SSH 会话或容器 exec 里以操作员身份运行。` |
| 403，被识别为 `harness` | 4 | `这条命令需要操作员。当前进程被识别为 harness（uid=951 lisa）。LISA 及其子进程可以提出变更、查询自己会话的记录，但不能做决定。` |
| 403，被识别为 `operator` | 4 | `操作员不能调用这个端点（它属于别的主体：harness 或宿主应用）。` 出现在 `gate` 被人手工运行、或调用只给 host 的端点（如 `/v2/secrets/load`）时 |
| 403 且带 `details.reason` | 4 | 按原因解释，并附上 `details.evidence`；`agent_surface`（F04 §4.2 第 4 步、§6.2.2）：`守护进程拒绝从 agent 自己的桌面或终端发起这项操作：操作员的决定必须来自独立的终端、SSH 会话、容器 exec 或宿主应用。` 不认识的原因原样给出（转义后）。有原因时不再查 `whoami`、不用上面按主体的说明 |
| 403 `ring0_immutable` | 5 | `这项修改触及信任内核本身，不能通过变更管线完成；它只随版本发布更新。` |
| 503 `stopped` | 9 | `系统处于紧急停止状态（自 15:04:05Z，由 operator 触发）。恢复：andromeda resume。` |
| 503 `apply_unavailable` | 1 | 按 `details.reason`（00 §4.4，T08 §4.5；变更保持 `approved`、可重试）：`not_wired`：`这个版本的 andromedad 还不能应用变更：变更保持已批准。在装上能应用变更的版本之前，再次应用也没有用。`；`components_not_ready`：`内核的部件还没有就绪：变更保持已批准。稍后再应用一次；参见 andromeda doctor。`（doctor 此时看到的是 `/v2/health` 的 `degraded`：启动步骤还没跑完）；其他原因转义后给出：`已批准的变更暂时无法生效（原因：…），变更保持已批准。`；守护进程给出 `details.part`（可选，如 `packages`：变更里还不能生效的部分）时：`not_wired` 换成只说那一部分的 `这个版本还不能应用对 packages 的变更；变更保持已批准。`，其他原因在原说明后加一句 `不能生效的部分：packages。`（都转义后，协调方 2026-12-13） |

### 4.4 全局约定

现状（T10-3）：已实现 `--socket`、`--json`、`-q`；`--lang` 与中文目录随 T10-4，`--color`、`--yes` 随第一条用到它们的命令加入（输出目前不着色）。
现状（T10-4）：`--lang` 只接受 `zh`、`en`（其他值是用法错误，退出 2）；没有 `--lang` 时取 `LC_ALL`、`LC_MESSAGES`、`LANG` 中第一个已设置且非空的（POSIX 的顺序），
以 `zh` 开头（不分大小写）取中文，否则英文。`--json` 时一律英文，包括 stderr 末行 JSON 里的 `message`：脚本读到的文字不随语言环境变化。
`--json` 下出错时 stderr 末行的 `error` 取守护进程的错误码，CLI 自身的失败（连不上、版本不符等）记为 `cli_error`。
退出码按 [`failure.rs`](../../../crates/andromeda-cli/src/failure.rs) 的表逐码锁定：上表未列出的码中，`exec_not_authorized`、`action_mismatch`、`authorization_stale`
与 `ring0_immutable`、`approval_required`、`posture_violation` 一样为 5；`host_managed` 与其他 403 为 4；`limit_exceeded` 与 429 同为 9；其余 4xx、5xx 为 1。
401 的说明里用户名取自 `/etc/passwd`（只用于文案，不查目录服务）；403 的说明在 `whoami` 也被拒时退回守护进程原文，退出码不变。

现状（T10-3 评审后）：401 的说明按本地文件与本进程的组分三种：不在 `andromeda-operators` 组里（`/etc/passwd` 里有用户名时给出 `usermod` 命令，没有时——目录服务账户——不给，因为 `usermod` 不接受数字 UID）；
`/etc/group` 里已列为成员但本进程不带该组（本次登录早于加组：重新登录或 `newgrp`）；本进程已带该组（守护进程的成员关系缓存 60 秒，T04 §4.4：一分钟后重试）。
身份取有效 UID（`geteuid`），与守护进程从 socket 读到的一致。503 `stopped` 的说明带上 `details.since` 与 `details.by`（守护进程给出时）。
连接在应答之前就关闭（`EmptyResponse`）与连不上一样退出 3。`version` 区分连不上、被拒绝（401/403）、API 版本不符与应答里没有版本，`--json` 下另给 `daemon_error`。

**全局参数**

| 参数 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--socket <PATH>` | `ANDROMEDA_SOCKET` | `/run/andromeda/andromedad.sock` | 控制接口 |
| `--json` | — | 关 | stdout 输出 JSON |
| `--lang <zh\|en>` | `LC_ALL` → `LC_MESSAGES` → `LANG` | `en` | 人读文本的语言；值以 `zh` 开头取中文 |
| `--color <auto\|always\|never>` | `NO_COLOR` | `auto` | — |
| `-q`, `--quiet` | — | 关 | 不打提示行；错误照常输出 |
| `--yes` | — | 关 | 跳过“继续吗”一类提问。**对批准无效**（§4.6.3） |
| `--connect`、`--state-dir`、`--auth-token-file` | v0.1 的三个变量 | — | 只对 `task` 有意义 |

**输出规则**

1. stdout 只有数据。横幅、进度、提示、警告、错误全部走 stderr。
2. `--json`：只对应一个端点的命令，stdout 就是该端点的响应体，CLI 不另造形状；
   现状（T10-3 评审后）：逐字节原样输出（`Client::send_raw`，只校验是 JSON），不重新排版——重新序列化会给键排序。末尾没有换行时补一个；
   组合型命令（`doctor`、`rescue status`）的形状在本文给出。流式命令输出 NDJSON。
3. `--json` 下出错：stdout 为空，stderr 最后一行是 `{"error":"forbidden","message":"…","exit_code":4}`。
   现状（T10-3 评审后）：错误有原因链时另加 `"causes":[…]`；clap 的用法错误（`"error":"usage"`）、已归档命令（`"error":"archived"`）与有接替者的占位（`"error":"replaced"`，`hardware probe`）同样以这一行结束，退出码 2。
   stdout 被关闭时（例如接到 `head -0`）写入失败按运行时失败退出 1，不会 panic（101）；`-q` 也压住 `task` 的横幅与提示行。
4. 人读表格：非 TTY 时不着色、不截断；TTY 时按终端宽度截断最后一列并以 `…` 结尾。中文按显示宽度对齐。
5. 时间：人读用 `YYYY-MM-DD HH:MM UTC`；JSON 用 RFC 3339。
6. ID：人读显示前 8 位，输入接受不少于 8 位的唯一前缀；**非交互地改变状态时必须给完整 ID**。
7. 一切来自 harness 或模型的文本（摘要、命令行、差异、路径）先过 `output::sanitize`：
   C0/C1 控制字符、ESC 与隐藏或重排文字的字符显示成 `\x1b`、`\u{202e}` 这样的可见转义。
   现状（T10-3 评审后）：`sanitize` 只放过换行与制表符，用于多行文本；单行字段（主体、监听器、错误文本、原因）用 `sanitize_line`，换行与制表符也转义，伪造不出额外的输出行。
   隐藏或重排文字的字符（`andromeda_core::text::is_invisible`）：双向文本的嵌入、覆盖与隔离 U+202A–202E、U+2066–2069，双向标记 U+200E、U+200F、U+061C；
   零宽与不可见的格式字符 U+200B–200D、U+2060–2064、U+FEFF、U+00AD、U+180E、U+034F、U+17B4/17B5；行与段落分隔符 U+2028/2029；
   变体选择符 U+FE00–FE0F 与 U+E0100–E01EF；Unicode 标签字符 U+E0000–E007F；韩文填充符 U+115F、U+1160、U+3164、U+FFA0。
   用同一个集合的还有：`doctor --probe` 的 JSON；andromedad 列出被拒变更的路径（T08，发布清单第 53 项）、审批摘要（`approvals.rs`）与停止原因（T04）；MCP 服务器的审批摘要（T09）；执行器审计里的命令行（T06）；harness 差异头部的路径与软件包查询的失败说明（第 57 项）。
   失败输出统一在 `Output::fail` 里转义，`task --connect` 转述的 taskd 消息与 `hardware` 的错误也经过这里。
8. 密钥值只从 TTY（关闭回显）或 stdin 读入，永远不出现在参数、环境变量与输出里。

**退出码**

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 运行失败：I/O、响应无法解析、版本不匹配、500 `internal_error` |
| 2 | 用法错误（clap 的默认值）。`gate pre` 的“阻断”也是 2：解析失败必须等同于阻断 |
| 3 | 连不上 `andromedad` |
| 4 | 主体无权：401、403 `forbidden` |
| 5 | 被策略拒绝，或调用需要先获批准：403 `ring0_immutable`、422 `approval_required`、`posture_violation`、等待的批准被拒绝或过期（操作员的变更要求批准时是 6，见下一行） |
| 6 | 冲突：409 的各个码；操作员的变更留着等待批准（`rescue reset-routes` 在线形式与 `setup`：T02 要求批准时不撤回，说出 `andromeda approvals approve` 与 `andromeda change apply`，协调方 2026-12-13，发布事项 35 之后）。`--json` 的错误码分开：等待批准为 `awaiting_approval`，被别的代际取代为 `generation_conflict` |
| 7 | 不存在：404 |
| 8 | 检查未通过：`doctor` 有失败项、`audit verify` 或 `rescue audit-verify` 链损坏（链的错误优先于一切会话日志的结果）、`rescue audit-verify --sessions` 有会话日志校验不通过、`keys test` 探测失败、`rescue reset-routes` 在线应用的新代际没有通过验证（已回滚，或没能回滚、需要人处理） |
| 9 | 系统处于紧急停止，或预算用尽（429） |
| — | `exec` 透传子进程退出码；自身的失败用 125（连接或内部）、126（被拒绝）、127（程序不存在）、128+n（被信号 n 终止） |

### 4.5 命令树与端点对照

这张表列出 [00 §4.3](./00-conventions.md) 里操作员可调用的每个端点由哪条命令发出；验收门 G-F2 的清单本身不是这张表，而是守护进程的端点表（见表后的说明）。

| 命令 | 端点 | 最低主体 | 里程碑 |
|---|---|---|---|
| `setup` | `/v2/posture`、`/v2/models/providers`、`PUT /v2/secrets/{name}`、`/v2/models/probe`、`/v2/changes` | operator | M1 |
| `keys add\|list\|rm\|test` | `PUT`/`GET`/`DELETE /v2/secrets…`、`POST /v2/models/probe`、`GET /v2/models/providers`、`GET /v2/models/routes` | operator | M1 |
| `chat`、`chat pipe` | `GET /v2/services`、`GET /v2/whoami`、`GET /v2/health`；之后 `chat pipe` 转接到 `127.0.0.1:5757`（不是端点） | operator | v0.2.x |
| `doctor` | `/v2/health`、`/v2/whoami`、`/v2/posture`、`/v2/services`、`/v2/models/providers` | 任意（内容随主体缩减） | M1 |
| `whoami` | `GET /v2/whoami` | 任意 | M1 |
| `console` | 下列各项的只读端点 + 决定类端点 | operator（`--viewer`：任意） | M2 |
| `approvals list\|show\|approve\|deny\|cancel` | `GET /v2/approvals`、`GET /v2/approvals/{id}`、`POST …/decide`、`POST …/cancel` | operator | M2 |
| `gen list\|show\|diff\|rollback\|pin\|unpin\|mark-good` | `/v2/generations…` | 读：operator、harness；写：operator | M2 |
| `harness describe` | `GET /v2/harness` | operator、harness | M1 |
| `change list\|show\|withdraw\|propose\|preview\|apply` | `/v2/changes…` | operator | M2 |
| `usage` | `GET /v2/usage` | operator、host、viewer、harness（按 T05 §4.11.4：harness 只看全局预算与自己的会话，viewer 不能 `--by session`） | M1 |
| `audit tail\|query\|verify\|export` | `GET /v2/audit`、`POST /v2/audit/export` | operator | M1（tail、query）、M2 |
| `services list\|restart` | `GET /v2/services`、`POST /v2/services/{name}/restart` | operator | M1 |
| `stop`、`resume` | `POST /v2/stop-all`、`POST /v2/resume` | operator | M1 |
| `session list\|show\|close` | `GET /v2/sessions`、`GET /v2/sessions/{id}`、`POST /v2/sessions/{id}/close` | operator | M2 |
| `exec` | `POST /v2/exec`、`POST /v2/exec/{id}/signal` | operator | M1 |
| `state export\|import` | 无（离线，直接读写状态卷） | root | M2 |
| `rescue …` | 在线模式同上各端点；直接模式无 | root | M2 |
| `gate pre\|post\|prompt` | `/v2/sessions/{id}/authorize`、`/outcomes`、`/taint`、`POST /v2/sessions` | harness | M1 |
| `mcp serve` | 由 T09 决定 | harness | M1 |
| `task …` | `/v1/tasks…` | operator、harness | M1 |
| `completions <shell>`、`version` | 无 | 任意 | M2 |

`session` 与 `change propose|preview|apply` 不在目标架构 §9.2 的命令表里，是为满足 G-F2 补上的；`session list` 与 `approvals cancel` 也是（T10-20 的核对测试发现，协调方 2026-12-14）。

**G-F2 的核对测试**（T10-20 的 cli 部分，[`tests/cli_equivalents.rs`](../../../crates/andromeda-cli/tests/cli_equivalents.rs)）：
- 清单就是守护进程自己的端点表里允许 `operator` 的每一行，不另抄一份：表里新加一行而这里没有命令（也没有豁免）时测试失败，名下的行不存在或不是操作员的也失败。
- 每条命令都对着一个记录请求的模拟 andromedad 真正运行一次，必须发出它那一行的方法与路径（`{…}` 恰好匹配一段）；命令拿到应答之后怎么做由它自己的测试负责。
- 豁免各有出处：签名批准与已登记设备的四行（v0.4，随 T16，T10-21）、`GET /v2/events`（v0.2.0 不提供，M3，00 §4.3）。
- v0.1 的 `/v1/tasks…` 原样保留，按上表作为一组由 `task …` 覆盖：每一行都由一个已有的 `task` 子命令发出并照样运行一次（`list`、`show`、`record-outcome`、`evaluate`、`transition`；`ANY` 不限方法），`/v1/tasks/{task_id}/capabilities` 没有对应的子命令，列为已知缺口。
- 这些裁定（`session list`、`approvals cancel`、`/v1/tasks…` 作为一组、`capabilities` 的已知缺口、依文档不提供的各行）记在 coordinator-release-blockers.md 第 27 行。
- 只查“有命令发出”，不查真守护进程是否接上这一行；每组命令走一次真守护进程的路径在后续（T10-20 的 B 部分，随 #464 的 `Booted::mounted()`）。

### 4.6 命令详解

#### 4.6.1 `setup` 与 `keys`

```text
andromeda setup [--non-interactive --provider <ID> --key-file <PATH|-> [--model <NAME>]]
andromeda keys add <PROVIDER> [--name <SECRET_NAME>] [--stdin | --from-file <PATH>] [--no-probe] [--yes]
andromeda keys list
andromeda keys rm <SECRET_NAME> [--yes]
andromeda keys test [<PROVIDER>]
```

- 密钥名默认取 `<服务商 ID 中的 - 换成 _>_api_key`，例如 `openrouter_api_key`。
- 交互式读入时关闭终端回显。实现用 `rustix::termios`（安全接口；`rustix` 已在锁文件里，是现有依赖的传递依赖）。
- `--from-file` 拒绝组或其他用户可读的文件，并提示用完删除。
- 向导的步骤与文案在 F01；本文只定参数。`--non-interactive` 用于镜像初始化与 CI。

现状（T10-5，[`cmd/keys.rs`](../../../crates/andromeda-cli/src/cmd/keys.rs)）：`keys add`、`keys list`、`keys rm`、`keys test` 已实现；`setup` 的非交互形式、交互式向导（F01 §3.2）与已配置后的菜单（F01 §3.1）在 CLI 一侧已实现（见下面的 **`setup`** 与 **向导**）。
**依赖（#434 评审）**：`setup` 要用的 `GET /v2/models/providers`、`GET /v2/models/routes` 与 `POST /v2/models/probe` 由 `andromedad` 提供（T05 §4.11；#453 之前回 404）。与上文不同或补充之处：
- **`setup`**（[`cmd/setup/mod.rs`](../../../crates/andromeda-cli/src/cmd/setup/mod.rs)，F01 §3.4）：`setup --non-interactive --provider <ID> --key-file <PATH|-> [--model <NAME>]`。不带 `--non-interactive` 时是下面的 **向导**；只给了 `--provider`、`--key-file` 或 `--model` 而没有 `--non-interactive` 时退出码 2（要求一起给出）。
  - 不需要写入就能拒绝的先查，读 key 之前：紧急停止（`GET /v2/health` 的 `stopped.active`，退出码 9，F01-A15；只有明确为 `false` 才继续，缺失或不是布尔时退出码 1，ADR 0007）；服务商须在 `GET /v2/models/providers` 里（否则退出码 7）且已启用（否则退出码 2：非交互形式不启用服务商，`local` 的启用随向导）；
    要写路由时须有模型：`--model`，否则在还没有显式路由时取注册表的 `suggested.strong`，都没有则退出码 2（“需要 --model”）；已有路由而没给 `--model` 时只录 key、路由不变。
    `GET /v2/models/routes` 须是读得懂的形状：`generation`；`routes`、`fallback`、`allow` 是数组，每条路由有字符串的 `purpose`、`provider`、`model` 与布尔的 `inherited`，每个 fallback 有 `provider`、`model`，每个 allow 有 `provider` 与字符串数组 `models`；否则说出缺了哪项、退出码 1、什么都不写（缺了 `inherited` 会把显式路由当成继承的，从而改掉已有路由）。模型须能被 LISA 路由到该服务商（T05 §4.5.3：`anthropic` 族要 `claude-`、`gemini` 族要 `gemini-` 前缀，否则退出码 2）。
  - key 照 `keys add` 的方式取：参数里的 key 拒绝且不回显；`--key-file <PATH>` 须是普通文件、属主为调用者或 root、属组与其他用户不可读，在打开的文件上检查；`-` 从 stdin 读到结束（stdin 是终端时拒绝）。存在服务商引用的名称下（`PUT /v2/secrets/{name}`，`source` 为 `file` 或 `stdin`），文件来源时提示删除。
  - 探测带上路由要用的模型（`POST /v2/models/probe {"provider","model"}`）：失败，或服务商列表里没有这个模型（`model_listed: false`，激活的 `model.route` 验证同样会失败），key 保留、不写路由，退出码 8；探测端点不存在（404）时说明未验证并继续。
  - 路由（T05 §4.5.1）：`chat` 与 `triage` 都是这个服务商与模型（plan、execute、summarize 继承它们），今天显式写着的其他用途（如 `embed`）保留，`[fallback]` 与 `[[allow]]` 照 `GET /v2/models/routes` 编译出的样子保留；以文本写出（CLI 的 `toml` 只解析）。
    作为 operator 的变更提交与应用（与 `rescue reset-routes` 在线形式共用的 [`opchange`](../../../crates/andromeda-cli/src/cmd/opchange.rs)）：主体分离完整时由 andromedad 自己批准（T02 §4.10 第 3 行）；T02 要求批准时（发布事项 35 之后）变更留着等待批准、不撤回，说出要批准的审批项（`andromeda approvals approve <审批 id>`，取自决定的 `approval`，须是 v4 UUID，否则指向 `andromeda approvals list`）与之后要应用的变更（`andromeda change apply <变更 id>`），退出码 6（`--json` 的错误码 `awaiting_approval`），不等待也不轮询，路由在变更应用之后才改变；
    已有一个同样的变更在等待（`GET /v2/changes?state=awaiting_approval` 里摘要相同，摘要覆盖基准、提议者、操作与分类，再 `GET` 一次核对仍在等待、摘要相同）时撤回这次的副本、说出先前那个（等待的变更计入批准的待处理上限，与 LISA 共用，重跑不会越积越多）；
    启用服务商时，等待批准的变更同样先过 `models/providers.toml` 的预览证明（预览在任何状态都可取），不过就撤回、退出码 1，不会让人去批准一个未经核对的整文件替换；变更 id 与审批 id 都须是 v4 UUID 才会写进命令（#439 评审）；
    被拒绝时退出码 5（deny 或策略码）或 1（校验）；提交时基准代际已过期（`rejected` 且原因码为 `generation_conflict`）与应用时 409 一样算被取代，退出码 6、重新运行；验证失败已回滚 8；被别的代际取代 6；已应用但验证失败且没能回滚 8（给出 `doctor` 与 `rescue rollback --last-good`）；没有应答 1，点名变更。key 存入之后的失败都说 key 已保存、路由不变（不说“什么都没有写入”）；应答缺字段时，提交之后的说不知道变更是否已提交、什么都没有应用。成功时 `已激活代际 N（变更 …）：chat · plan · execute · triage · summarize → <服务商> <模型>。验证通过。`
  - `--json`：stdout 一个对象 `{"secret","created","probe","change","generation","routes"}`（`routes` 为之后的 `GET /v2/models/routes`；只录 key 时为之前的、`change` 与 `generation` 为 `null`）。
    key 存入之后的每种失败（探测出错或失败、变更被拒、被取代、回滚、未验证、没有应答）也先输出这个对象，`change` 为提交了的变更（没有则 `null`），`generation` 为已应用但未验证的代际（否则 `null`），`routes` 为 `null`，再以对应的退出码结束。
  - 测试（`tests/setup.rs`，真实二进制 + UNIX socket 上脚本化的 andromedad）：录 key（来源 `file`）、带模型探测、路由变更的内容与 `expected_digest`、生成代际 4，`--json` 的形状，key 不出现在任何输出；没给 `--model` 时取推荐、已有路由时只录 key；
    十一种不写入的拒绝（没有终端时的向导、没有 `--non-interactive` 却给了参数、参数里的 key、紧急停止、`health` 没有 `stopped.active`、未启用、未注册、没有模型、LISA 无法路由、路由视图缺 `inherited`、文件组可读），每种都没有 `PUT` 也没有变更；探测失败与模型不在列表时 key 保留、不提交变更；要求批准时变更留着、说出审批项与 `change apply`、退出码 6（审批 id 不像一个 id 时指向 `approvals list`）；验证失败回滚、退出码 8；
    `every_outcome_of_the_change_has_its_exit`：变更的每种结果与退出码（过期基准 6、校验 1、deny 5、未知状态 1、409 取代 6、未验证 8），每种都只 `PUT` 一次 key；`json_reports_a_failure_after_the_key_is_stored`：`--json` 在回滚时输出点名变更的报告、在未验证时带上代际。
    去掉紧急停止检查、`stopped.active` 缺失时的拒绝、前缀检查、`model_listed` 检查、`inherited` 的检查、过期基准的映射、未验证时的代际，各有测试失败。单元测试 `a_key_file_is_the_callers_or_roots`（root 的或调用者自己的，别的用户的拒绝，root 运行时也一样）。单元测试 `routes_toml_routes_every_purpose_and_keeps_the_rest`（解析回读、保留 embed/fallback/allow、引号转义）。
- **向导**（[`cmd/setup/wizard.rs`](../../../crates/andromeda-cli/src/cmd/setup/wizard.rs)，F01 §3.1–§3.2，T10-5 第二部分）：`andromeda setup`。
  - stdin 不是终端时退出码 2（“脚本里请用 `setup --non-interactive`”）。先查紧急停止（同上：明确为 `false` 才继续，否则 9 或 1），读 `GET /v2/models/providers` 与 `GET /v2/models/routes`，两者都须读得懂（ADR 0007，#435 评审）：
    服务商清单要有 `providers` 数组，每项有合法的 id、字符串的 `display_name` 与 `family`、布尔的 `enabled`、`secret` 为合法的密钥名或显式的 `null`（只有 `null` 表示不需要 key）、`secret_present` 为布尔或 `null`、字符串数组 `models`、对象 `suggested`；否则说出缺了哪项、退出码 1、什么都不问（非交互形式同样检查）。
    抬头：版本、`GET /v2/whoami` 的身份、`GET /v2/posture` 的姿态（与 `doctor` 同一行）加“向导不修改姿态”的说明（其中 `andromedad.toml` 的位置按安装布局取，`ANDROMEDA_CONFIG` 优先，与 `rescue` 相同）、现状（有 key 的服务商数、有没有默认模型）。
  - **首次运行**（F01 §3.1：没有启用且有 key 的服务商，也没有显式的 `chat` 路由）走四步：
    1. 列出服务商，输入编号、逗号分隔。未启用的注明“在第 3 步设为默认服务商时，第 4 步一并启用”（只启用默认的那个）。
       启用是 Ring 1 的放宽（T05 §4.4.4）：姿态的主体分离不是 `full` 时 T02 第 5 行要求批准，所以有未启用的服务商时先说明“启用服务商需要批准：setup 让这个变更留着等待批准，并说明如何批准与应用（退出码 6）”；
    2. 逐个录入 key：已存有 key 的服务商先问 `[y/N]` 是否替换（T10 §4.6.1；本次运行刚存的不再问），回答否则保留原 key、探测它、继续。否则与 `keys add` 同样关回显读入、本地预检、`PUT`（`source` 为 `tty`）、探测；不需要 key 的服务商（`secret` 为 `null`，如 `local`）跳过。
       `PUT` 失败时以它自己的退出码结束（T10 §4.4，如 403 为 4）。探测失败或探测请求本身出错（不是 404）时给 `r`（重输，默认）、`k`（保留并继续，没有模型列表）、`s`（`DELETE` 这个 key 并跳过服务商；删除失败时说出原因并说明 key 仍保存着，结束时也列出它）；探测端点不存在（404）时说明未验证并继续；
    3. 有几个可选的服务商时先选默认服务商。所选服务商未启用时，在选模型之前先看服务商视图（#435 评审）：`generation`、`pricing_enabled` 与每项的 `source`、`overridden` 须读得懂（否则退出码 1）；
       服务商视图与路由视图（变更的基准）须是同一代际（否则退出码 6，重新运行）；`pricing_enabled` 须为 `false`、没有服务商带覆盖（`source` 不是 `builtin` 或 `overridden` 非空），否则说无法在这里启用、退出码 1、什么都不写。
       模型列表是这一次探测的 `models_sample` 按服务商 `models` 模式（精确或末尾 `*`）过滤的结果，每页 20 项（`n`、`p` 翻页），输入非数字的词即按它过滤，`m` 手动输入，标出发行版的推荐（`suggested.strong`、`suggested.small`）；
       strong 档回车取推荐（在列表里时），small 档回车与 strong 相同；没有列表（探测未通过而保留，或探测端点不存在）时直接手动输入。模型要能被 LISA 路由（前缀规则同上）；不在列表里的先带上模型名再探测一次（`models_sample` 至多 50 项，T05 §4.11.3），`model_listed` 为真则接受，否则确认 `[y/N]`；
    4. 列出新代际的内容（两档路由；启用时加上 `models/providers.toml` 一行，注明替换整个文件、它现在只有出厂内容；LISA 重启一次），`[Y/n]` 后与非交互形式同一条路径提交并应用（`write_routes`，结果与退出码相同；结果里的“key 已保存”只在本次运行存了 key 时说）。
       启用时变更里另有 `models/providers.toml`：`schema = 1` 加这个服务商的 `[[provider]] id = … enabled = true`，是整份文件，而 `[pricing]`、`[[price]]` 也在这个文件里，视图看不到价格行。所以 T02 批准之后、应用之前先 `POST /v2/changes/{id}/preview`（针对变更的基准代际，应用也只在这个代际上进行）：
       须有这个文件的项，是文本、没有截断、`digest` 与变更的摘要相同、操作为 `put`，差异在第一个 `@@` 之后删去的行只有空行或注释（#435 复审：出厂文件的说明与注释掉的示例会被删去，这不丢任何设置；键、表头与值都不以 `#` 开头，多行字符串或数组的首行也是这样的行，所以有含义的内容离开时必有一行不是注释）；
       否则撤回变更（没能撤回时说它仍是已批准、未应用，并给出撤回的请求），退出码 1，什么都不应用；预览本身拿不到时用它自己的退出码并附上原因（如期间开始的紧急停止为 9，没有这个端点为 7）。
       主体分离为 `full` 时 T02 第 3 行直接批准；不是 `full` 时启用命中第 5 行（`ring1_loosen`）：要求批准 → 变更留着等待批准，说出审批项与 `change apply` → 退出码 6，说明里点名“启用 … 是 Ring 1 的放宽”（只改路由时第 6 行允许）。
  - **已配置后**（F01 §3.1）：列出服务商（有无 key、是否启用）与显式路由，菜单 `1) 添加服务商  2) 更换默认模型  3) 测试全部 key  q) 退出`：
    `1` 是第 1–2 步，不启用任何服务商（未启用的注明“录入 key 不会启用它，菜单 2 设为默认时一并启用”）；`2` 在有 key 或不需要 key 的服务商中（启用与否都算，所以 `local` 也在内）各探测一次（出错时说明，模型改为手动输入），候选里有未启用的而主体分离不是 `full` 时同第 1 步先说明，再走第 3–4 步；`3` 同 `keys test`；输入结束或 `q` 退出 0。
  - **中途退出**（输入结束、第 4 步回答 `n`，或没有可路由的服务商）：已保存的 key 保留，没有新代际；只给一条说明：保留了哪些 key、再运行 `andromeda setup`，退出码 1。
    因请求失败或检查拒绝而停下时，以那个失败的说明与退出码结束，并在后面接上同样的保留说明。一行超过 1024 字节的回答整行丢弃、重新提示，余下部分不会当成下一个回答。
  - **后续（v0.2.x，协调方 2026-12-14）**：在已定制的 `models/providers.toml` 上启用服务商（有服务商的覆盖、开了计价，或预览会删去设置）。
    做法是守护进程读出生效的文件、setup 只改这一个服务商的条目而其余部分逐字节保留，或者 T08 提供 patch 操作；两者 v0.2.0 都没有。在那之前 setup 拒绝（上面第 3、4 步），说明里指向 `andromeda change propose`，由人通过变更修改这个文件。
  - 与 F01 §3.2 的样例不同之处：激活一行是“已激活代际 N（变更 …），验证通过。”（不列验证项与审计序号）；完成一行不提 `lisa`（F02 未接）；读 key 时的 Ctrl-C 恢复终端后以 130 退出（`keys add` 的处理），其他时候 Ctrl-C 结束整个命令，而不是只中止当前步骤（已保存的 key 同样保留）。
  - 测试（`tests/setup.rs`，伪终端上的真实二进制 + 脚本化的 andromedad，每个回答都等提示出现再输入）：
    `the_wizard_stores_a_key_and_writes_the_routes_chosen`（四步；key 不回显、`source` 为 `tty`；回车取 strong 的推荐、编号选 small；不在 `models` 模式里的模型不列出；路由文件与生成代际 4；结束后终端回显恢复）、
    `a_failed_probe_offers_retype_keep_or_skip`（`r` 后第二个 key 通过、输入结束时不写路由并说出保留的 key、退出 1；`k` 后没有列表，手动输入，LISA 无法路由的被拒；`s` 发 `DELETE`，没有带 key 的服务商时什么都不写）、
    `the_menu_changes_the_default_model`（已配置的菜单，错误选项提示，关键字过滤后按编号选，small 回车同 strong）、
    `the_menu_adds_without_enabling_and_reaches_local`（菜单 `1` 注明不启用、替换已有 key 前问 `[y/N]`，回答否时没有 `PUT`；菜单 `2` 能选到 `local` 并随路由启用它）、
    `the_wizard_enables_local_only_over_the_factory_file`（预览的差异由真实的出厂文件经 `similar` 以 T08 预览的设置生成：删去的只有注释与空行时先预览后应用，变更里另有启用 `local` 的文件；
    预览删去设置（合成的，或出厂文件下面接着管理员的价格表）、摘要不同、截断、不是文本时撤回变更、不应用、退出 1；预览端点不存在时退出 7，期间开始紧急停止时退出 9）、
    `the_menu_says_enabling_needs_an_approval`（主体分离不是 `full` 时菜单 `2` 也先说明）、
    `the_wizard_refuses_to_enable_what_the_view_shows_in_the_way`（覆盖、开了计价、缺 `pricing_enabled`、服务商与路由不是同一代际，都在选模型之前拒绝、不提交）、
    `enabling_without_full_separation_is_said_and_left_waiting`（主体分离不是 `full`：第 1 步说明，要求批准时先过预览证明，再留着、说出审批项与 `change apply`、退出 6，说明点名启用、不说 key 已保存，不发 `decide`；预览显示会删去价格表时撤回、退出 1，不叫人去批准）、
    `a_waiting_change_has_its_own_json_code`（`--json` 下等待批准为 `awaiting_approval`、过期基准为 `generation_conflict`，都是退出 6）、
    `a_rerun_names_the_change_already_waiting`（已有同样的变更在等待：说出它与它的审批项、撤回这次的副本、不应用；变更 id 不是 v4 UUID 时退出 1、之后什么都不发）、
    `an_unreadable_provider_list_asks_nothing`（缺 `providers` 数组、`secret` 是数字、不合法或缺失、缺 `enabled`、`secret_present` 不是布尔：终端上与非交互形式都退出 1、什么都不问不写）、
    `failures_in_step_2_are_said_as_they_are`（探测请求出错时给 r/k/s；`PUT` 被 403 拒绝时退出 4；`s` 的 `DELETE` 失败时说 key 仍保存着、结束时列出它；结束只给一条说明，不说“什么都没有改”）、
    `the_wizard_asks_nothing_under_the_stop`（紧急停止 9、`stopped.active` 缺失 1，都只发了 `GET /v2/health`）；没有终端时的拒绝在 `refusals_write_nothing` 里。
    单元测试 `only_comments_and_blank_lines_may_be_removed`（注释、缩进的注释、空行可删，设置、行尾带注释的设置、多行字符串不可删，头部不算删除）与 `enabling_refuses_a_view_without_providers`。
    去掉终端检查、紧急停止检查、`s` 后从保留列表移除、`k` 的保留、模型的路由检查，或把 small 的推荐标在 strong 上，各有测试失败；
    #435 评审后再加：去掉预览的删行检查、摘要检查、截断检查、文本检查或整个预览证明，去掉计价检查、代际检查、`pricing_enabled` 缺失时的拒绝、密钥名的校验、第 1 步的主体分离说明、替换前的 `[y/N]`，
    把菜单 `2` 限回已启用且有 key 的、把探测出错当作不探测、把 `PUT` 的失败当作中止，或删除失败时仍从保留列表移除，各有测试失败；
    #435 复审后：改回“一行都不能删”（出厂文件就过不了）、允许删去任何行、视图缺 `providers` 时放行、丢掉预览的退出码、菜单 `2` 不说明，各有测试失败。
- **`--yes`**：按 T10 §4.4 是全局参数（`andromeda --yes keys rm x` 与 `keys rm x --yes` 等价，#235 评审后改）。替换已有 key、删除 key 在终端上先问 `[y/N]`；没有终端（或用 `--stdin`、`--from-file`）时必须带 `--yes`，否则退出码 6。回答“否”或输入结束：`已取消`，退出码 1。
- **密钥名**：`--name`；否则取 `GET /v2/models/providers` 里该服务商引用的 `secret`；拿不到服务商列表时才用 `<ID 中 - 换成 _>_api_key`。服务商 ID 与密钥名先在本地按 `ProviderId`、`SecretName` 校验（退出码 2），所以 `keys rm ../health` 之类不会发出任何请求。
- **参数里的值一概不回显**（#235 评审后）：服务商 ID、`--name`、`keys rm` 的名称、`--from-file` 的路径不合法或读不了时，错误信息不引用这个值（它可能是放错位置的 key）；未注册的服务商也不引用。
  服务商列表不可用时，参数必须是出厂注册表（编译进二进制的 `builtin/providers.toml`）里的 ID，否则要用 `--name` 给出名称，退出码 2：未经核实的参数不会成为 secret 名称。
  #235 复审后：短的小写 key 也能通过服务商 ID 与密钥名的格式校验，所以照常使用但不显示。服务商只在 `andromedad` 列出它或它是出厂 ID 时才显示（否则说明与终端提示里写“这个服务商”）；
  密钥名只在 `andromedad` 已知道时显示（已存储，或是服务商引用的那个），否则写“--name 给出的名称”；`keys rm` 找不到时不引用参数，改为列出已存储的名称。
  `--json` 仍原样输出 `andromedad` 的应答体，其中有存入的名称。
- **内存与转储**（#235 评审后）：`keys add` 一开始就把 core 大小上限设为 0，Linux 上再设为不可转储；key 直接从文件描述符 0（或打开的文件）读进用完即擦除的缓冲（`zeroize`），
  不经 std 的 stdin 缓冲；`PUT` 的请求体在同样的缓冲里拼成 JSON 字节，原样写进 socket（`Client::send_bytes`），不经 `serde_json::Value`。
- **主机管理的平台**：`GET /v2/secrets` 的 `backend` 为 `host` 时，在读 key 之前就以 `host_managed` 拒绝（退出码 4）。`--stdin` 遇到终端时拒绝（退出码 2，否则输入会回显）；`--from-file` 以非阻塞方式打开，FIFO 立即拒绝。
- **探测跳过**：key 存在服务商不引用的名称下（`--name` 与引用不同，或列表不可用而给了 `--name`）时不探测，并说明原因：探测检验的是服务商引用的那个 key。
- **读 key**：交互时先关回显（保留 `ECHONL`）再显示提示，读完恢复；读的过程中收到 SIGINT、SIGTERM、SIGHUP 先恢复终端再以 128 + 信号编号退出。超过 8192 字节的一行整行丢弃后重新提示，余下部分不会被当成下一个 key。
  `--stdin` 读到结束，去掉末尾一个换行（`\n` 或 `\r\n`）。`--from-file` 在打开的文件上检查：不是普通文件 → 退出码 1；属组或其他用户可读（`mode & 077`）→ 退出码 2；存好后提示删除该文件。
  本地预检不合格只报字节位置；`--stdin`、`--from-file` 时退出码 2，交互时重新提示。参数里多出的值（疑似 key）一律拒绝、不回显，退出码 2，什么都不发送。`source` 依次为 `tty`、`stdin`、`file`。
- **服务商列表与探测不可用时**（回 404 的旧守护进程；`andromedad` 自 #453 起提供它们，T05 §4.11）：在 stderr 说明“未核对是否注册”“已保存但未验证”，不算失败。
  列表可用时，未注册的服务商退出码 7 并列出已注册的；服务商未启用、`--name` 与服务商引用的名称不同时给出提示。探测失败 key 保留，按 T05 §4.11.3 的失败类别给出说明，退出码 8。
- **`--json`**：`keys list` 原样输出 `GET /v2/secrets` 的应答体；`keys rm` 原样输出 `DELETE` 的应答体；`keys add` 输出 `{"stored": <PUT 应答体>, "probe": <探测应答体或 null>}`，探测失败时照样输出，再以退出码 8 结束。
- **`keys test [<PROVIDER>]`**（T10-5 第二部分）：不给服务商时测试 `GET /v2/secrets` 里已存 key 所服务的全部服务商（按 ID 排序，不被引用的 key 不算）；给了服务商时，它要先在
  `GET /v2/models/providers` 的列表里（列表不可用时必须是出厂注册表里的 ID），否则退出码 7（列表里没有）或 2（无法核实），且不回显、不发送这个参数——它可能是放错位置的 key。
  每个服务商发一次 `POST /v2/models/probe`，带上路由用的模型（`GET /v2/models/routes` 里该服务商 `chat` 的路由，没有则取第一条；路由不可用时不带）。
  每个服务商在 stdout 输出一行：通过为 `anthropic ✔ passed (HTTP 200, 201 ms) · <model> is in the model list`，失败沿用 `keys add` 的失败说明。
  key 可用但路由用的模型不在服务商列表里（`model_listed: false`）也算未通过：T08 的 `model.route` 验证同样会失败。全部测完后，有未通过的在 stderr 说明 `1 of 2 providers did not pass.`，退出码 8。
  没有已存 key 的服务商、探测端点尚未接入（404）时退出码 7，不发探测；给定的服务商 `andromedad` 不知道（探测回 422 `provider_unknown`）时也是退出码 7。
  不给服务商时逐个测完：未启用的服务商（探测结果 `error.kind` 为 `disabled`）输出 `local – not enabled; its key was not tested`，不算未通过、也不计入总数；
  某个服务商的探测被 `andromedad` 拒绝（422、400、5xx）时输出一行点名该服务商的说明，计为未通过，接着测后面的服务商；拒绝调用者本身（401/403）或连不上 `andromedad` 时立即结束。
  `--json` 输出 `{"results":[探测应答体…]}`，被拒的那一项为 `{"provider", "ok": false, "error": {"code", "message"}}`，退出码同上。
- 测试（`tests/keys.rs`，真实二进制 + UNIX socket 上的模拟 `andromedad`）：参数里的 key 拒绝且不出现在任何输出（F01-A4）；在伪终端里输入的 key 不回显、之后回显恢复；名称先校验再进路径；替换与删除的确认；`--from-file` 的权限；探测失败退出码 8；
  `keys test` 的服务商选择、按路由带模型、模型不在列表、退出码 7 的三种情形、`--json`，以及形如 key 的参数（本身也是合法的服务商 ID）不被探测、不被显示；
  测全部服务商时未启用的只提示、被拒的探测不打断后面的服务商且 `--json` 保留全部结果，点名的未启用服务商仍退出码 8，403 立即结束。

```console
$ andromeda keys add anthropic
Anthropic API key（输入不回显）:
已保存为 anthropic_api_key。正在探测 anthropic … 通过（HTTP 200，212 ms）

$ andromeda keys add openrouter --stdin < /run/secrets/openrouter

$ andromeda keys list
名称                 服务商       录入时间               最近探测
anthropic_api_key    anthropic    2026-12-03 15:02 UTC   通过
openrouter_api_key   openrouter   2026-12-03 15:03 UTC   失败：HTTP 401
共 2 个。密钥的值在任何地方都不会显示。

$ andromeda keys test openrouter ; echo $?
openrouter ✘ 鉴权失败（HTTP 401）：key 无效或已撤销。重新录入：andromeda keys add openrouter
8
```

#### 4.6.2 `doctor` 与 `whoami`

```text
andromeda doctor [--footprint] [--probe] [--strict]
andromeda whoami
```

`doctor` 是排查的第一入口。姿态部分的内容由 [T07](./T07-env-posture.md) 定义，足迹自检与排查手册见 [F06](./F06-audit-observability.md)。

```console
$ andromeda doctor
Andromeda 0.2.0 · andromedad 0.2.0 · API v2 · 状态卷 schema 2 · profile cli
姿态       disposable · 边界 container · 主体分离 full · 出网控制 enforced
边界依据   PID 1 为 andromeda-init（高）· /.dockerenv（高）· overlay 根（中）
沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、cgroup_limits、landlock(abi 6)、seccomp、personal_data_hidden
限额       CPU 2000m（cgroup v2）· 内存 6.0 GiB（cgroup v2；宿主 MemTotal 31.3 GiB）
个人数据   无
降级       无
✔ daemon                        andromedad 0.2.0 有应答（已运行 2h 13m）
✔ api_version                   控制接口 v2
✔ identity                      主体 operator（uid 1001）
✔ posture.boundary              disposable · 边界 container
✔ posture.principal_separation  主体分离（full）
✔ posture.sandbox               linux-landlock，特性：uid_separation、no_new_privs、rlimits、cgroup_limits、landlock、seccomp、personal_data_hidden
✔ posture.egress                出网控制 enforced
✔ posture.limits                cgroup 限额已委派
✔ posture.resources             CPU 2000m · 内存 6.0 GiB（建议 2000m 与 5.5 GiB）
✔ posture.personal_data         没有对工具可见的个人数据
✔ posture.harness               LISA 在沙箱中运行
✔ posture.lisa_web              工具账户（agent）连不到 LISA 的机主端口：数据包过滤（nft）拒绝它的连接
✔ posture.package_channel       包管理通道报告正常
✔ sandbox                       linux-landlock 就绪
✔ services                      1 个服务就绪（与 LISA 对话：andromeda chat）
✔ providers                     最近一次探测通过：anthropic
✔ generation                    3（已标记良好）
✔ approvals                     没有待确认事项
✔ stopped                       未处于紧急停止
✔ audit                         审计日志可写
✔ disk                          剩余 41.2 GiB
✔ drift                         最近一次扫描 2026-12-20T10:00:00Z
✔ drift.adoption                技能正文的漂移没有被扣住，照常收编
✔ cli_path                      /usr/bin/andromeda（已安装的位置）
✔ approval_provenance           /proc 能看到其他进程
✔ operator_tty                  当前终端的属组不可写
检查 26 项：26 通过，0 警告，0 失败，0 跳过
```

姿态块是 T07 §4.10 的 6 行（这里是它的示例 (a)，能力完整的容器）。拿不到姿态时（端点没有应答、401、版本不匹配）这 6 行换成一行
`姿态       未知（见下面的检查）`，英文 `Posture    unknown (see the checks below)`；body 里缺失或读不了的值显示“未知”/“unknown”，不显示“无”（ADR 0007）。

- 退出码：全部通过或只有警告为 0；有失败项为 8；`--strict` 把警告也算失败。
- 连不上守护进程时仍然输出本地能查到的内容（socket 是否存在、当前 UID 与组、二进制版本、状态卷 `VERSION`），
  若当前是 root 再运行 `/usr/bin/andromedad --check`（T04 §4.2）并转述结果，退出码 3。
- `--probe` 输出 T07 的环境探测原始报告，取代 v0.1 的 `hardware probe`。
- `--json` 的形状：`{"cli_version","health":{…},"whoami":{…},"posture":{…},"services":{…},"providers":[…],"checks":[{"name","status","message"}]}`，
  其中各子对象就是对应端点的响应体。

现状（T10-6，[`cmd/doctor.rs`](../../../crates/andromeda-cli/src/cmd/doctor.rs)）：`doctor [--strict]` 已实现，检查项与判定按 F06 §3.1 的表，姿态部分按 T07 §4.10 拆成十项 `posture.*`（第十项 `posture.lisa_web`：Q3（发布项 36，用户选的方案 B，内核强制的端口封锁）之后读 T07 的 `explain.owner_isolation`。有 `lisa_web_loopback_trusted`（没有任何机制挡住机主端口，即 6.7 以下的内核且没有 NET_ADMIN）时失败，说明给容器加 CAP_NET_ADMIN 或换 Landlock ABI 4 的内核；
没有这个原因、且 `owner_isolation` 为 `nft`（数据包过滤，拒绝工具账户 `agent` 的一切连接）或 `landlock_port`（Landlock 的连接规则，只约束执行器启动的工具，消息里说明 `docker exec -u agent` 这类进程不在其内）时通过并点名机制与它覆盖的范围；应答里没有这个字段（Q3 之前的守护进程），或为 `none`、不认识的值而没有原因时为 skip，不当作挡住了（ADR 0007）。姿态里没有 `degraded` 列表时它与 `posture.personal_data` 失败；
单元测试 `the_owner_port_passes_only_when_a_mechanism_closes_it`）
（`daemon`、`api_version`、`identity`、`posture.boundary`、`posture.principal_separation`、`posture.sandbox`、`posture.egress`、`posture.limits`、`posture.resources`、`posture.personal_data`、`posture.harness`、`posture.lisa_web`、`posture.package_channel`、
`sandbox`、`services`、`providers`、`mcp_servers`、`generation`、`approvals`、`stopped`、`audit`、`disk`、`drift`、`tool_home`、`drift.adoption`、`factory_update`、`cli_path`、`approval_provenance`、`approval_no_new_privs`、`operator_tty`，各为 `pass`、`warn`、`fail`、`skip`）。`drift` 与 `generation.current_verified` 按 F06 §3.1 的表（#372 的 `drift` 对象；`current_verified` 由 T04-16 给出），见下面 `generation` 与 `drift` 两段；两者都没有时（旧守护进程）`drift` 为 `skip`、`generation` 为 `warn`（没报告验证状态，不当作通过）。与上文不同或补充之处（含 #245 评审后）：
- **人读输出**：首行是版本行（`Andromeda <版本> · andromedad <版本> · API v2 · 状态卷 schema <n> · profile <p>`），之后是 T07 §4.10 的 6 行姿态块（T07-11，#296），
  再之后每项一行（`✔`、`!`、`✘`、`-` 加名称与说明，名称按最长的对齐），最后一行是各状态的计数，即上面的示例；名称不翻译，说明随 `--lang`。
- **姿态**（T07 §4.10）：没有边界（`none`、`unknown`）、主体分离降级、`sandbox_backend` 为 `none`、出网不受控（`none`）、个人数据对工具可见（`personal_data_unhidden`）、
  harness 未在沙箱中（`harness_unsandboxed`）、包管理通道撤回（`package_channel_withdrawn`）都是 `fail`；撤回按 #187/#188 显示为“integrity unknown”或“integrity”，并给出 `withdrawn.json` 的位置
  （状态卷的同级目录 `<home>-sandbox`）。`GET /v2/posture` 应答了却没有 `posture` 对象时是一项 `posture` 的 `fail`，不是通过。没有报告（另一主体看不到 `report`）时 `posture.harness` 与 `posture.package_channel` 为 `warn`（未知）。
- **`skip`**：`andromedad` 不提供的端点（404，例如还没有 `posture`、`services` 的旧守护进程；`models/providers` 已提供，T05 §4.11）、对当前主体不可见的（401、403）、`health` 里为 `null` 的字段（`approvals`、`disk` 等；`generation` 自 T04-16 起由 health 给出，只在没有当前代际或代际存储读不出时仍为 `null`）
  都记 `skip` 并说明原因；默认不算失败，所以今天的 `andromedad` 上 `doctor` 以 0 退出。**`--strict` 把 `warn` 与 `skip` 都算失败**（检查不了的不算通过，#245 评审后）。
  `services` 应答里没有服务列表或列表为空时是 `warn`（LISA 是内置服务，不会“全部就绪”）。
- **`/v2/health` 回 401**：守护进程有应答，`daemon` 通过；`identity` 失败，说明与其他命令的 401 相同（T10 §4.3，含 `usermod` 的处置），退出码 8。
- **`--json`**：形状同上，另有 `build_commit`；`providers` 是服务商数组。读不到的端点为 `null`，**每条路径都保留全部键**（`health`、`whoami`、`posture`、`services`、`providers`，离线分支另有 `offline`）。
  报告就是回答：退出码为 8 或 3 时照样输出到 stdout，stderr 的最后一行仍是规则 3 的错误行。
- **离线分支**（退出码 3，F06-A13）：人读输出与 JSON 的 `offline` 给出当前的 UID、用户名与 `andromeda-operators` 组的情况（`member`、`needs_relogin`、`not_member`）、socket 路径与是否存在、
  状态卷 `VERSION`（读不到时给原因）、`logs/startup-failure.json`（有就原样给出，人读输出经过净化）；以 root 运行时再跑 `andromedad --check`（至多 10 秒；两路输出合计至多 4 KiB，
  在线程里读，孙进程占着管道也不会让 doctor 超时）并转述。`cli_path`、`approval_provenance`、`approval_no_new_privs`、`operator_tty` 在两个分支都做。
- **判定细节**：`approvals` 在最早的待定事项等了 300 秒（默认 10 分钟有效期的一半；不读部署配置里的实际有效期）以上时警告；`providers` 只看已启用且已录入 key 的服务商：没有 → `fail`，全部最近一次探测通过 → `pass`，
  全部失败 → `fail`，部分失败或尚未探测 → `warn`（F06 写“没有任何 ok 的服务商”为 `fail`；全都尚未探测时这里是 `warn`）；`approval_provenance` 读 `/proc/self/mountinfo`，`/proc` 以 `hidepid`（非 0）挂载时 `fail`，没有 `/proc`（macOS）时 `skip`；
  `approval_no_new_privs` 按 andromedad 的来源检查（#287）那样读本进程与沿 `PPid` 上溯的各级上级进程（至多 64 层，PID 1 与命名空间外的不读）的 `NoNewPrivs`（F04 §6.2.2 第 4(a) 条：andromedad 拒绝来自带 `no_new_privs` 的进程的每个批准决定，agent 起的每个进程都带它）：
  为 0 时 `pass`；为 1 时 `warn`（不是 `fail`，其他功能照常），说明从这个 shell 做出的每个批准决定都会被拒（失败关闭），点名常见原因（以 `--security-opt no-new-privileges` 启动的容器，`docker exec` 进来的 shell 会继承；
  从带 `NoNewPrivileges=` 的 systemd 单元里起的终端），并让操作员换一个不带它的 shell 批准；读不到、没有这一行或层数过深时也是 `warn`（“未知”，andromedad 同样拒绝）；只有根本没有 `/proc` 时 `skip`（#318 评审）。CLI 自己从不设置这个标志（`src/privs.rs`；测试见下）；
  `cli_path` 的期望路径取自安装布局（`Paths::bin(Andromeda)`）；离线信息与 `cli_path` 用安装布局的缺省路径，不读部署配置的 `[paths]` 覆盖。
- **`mcp_servers`**（T11-15 推迟到 v0.2.x，协调方 2026-12-13；T11 §4.4.4 末尾）：读 `GET /v2/harness`，列出 LISA 域条目的 `mcp_servers`（`mcp.json` 的服务器照名字列，插件的写成 `名字 (plugin 插件)`；出厂的 `plugins/andromeda` 不算）。
  有任何一个就 `warn`：本版本里它们不在执行器的沙箱中，本地服务器作为 LISA 自己的子进程、带着 LISA 的权限、网络与环境（模型网关令牌与 `LISA_WEB_TOKEN` 在内）运行，直到 `andromeda mcp wrap`（v0.2.x），结果会给会话打污点；没有就 `pass`；404、403 为 `skip`。
  说不清的不算“没有”（ADR 0007）：应答没有 `components`，或有插件条目没有 `mcp_servers`（新的守护进程对没有 `.mcp.json` 的插件给空列表），且没有别的可警告时为 `skip`；有可警告的时，警告里另列出这些插件。插件名取自守护进程，经净化。
  andromedad 自 #418 起路由 `GET /v2/harness`（T08-4），出厂容器里没有第三方 MCP 服务器，这一项为 `pass`；容器启动检查不再把它记作待完成步骤。
  给不出服务器名的配置（`.mcp.json` 不能解析时条目的 `summary` 说明原因，或没有 `mcp_servers` 字段的旧守护进程上的 `mcp.json`）按路径列出，同样 `warn`。
  测试：`mcp_servers_are_named_and_said_to_run_unsandboxed`（没有时 `pass`；三个名字、不解析的插件按路径、空列表的插件与出厂插件不列；旧守护进程的 `mcp.json`；没说的插件单独为 `skip`、与服务器同在时列进警告；插件名经净化；没有 `components` 与 404 为 `skip`），以及 `every_daemon_string_is_sanitized` 里的服务器名。
- **`factory_update`**（T08 发布项 30，Track A 的 #410 给启动时生成的 `generation.activated` 加上 `overlay`（`kept` 或 `dropped`）、`conflicts`、`conflict_paths`（前 32 个）、`conflicts_unlisted`）：从 `GET /v2/audit?kind=generation.activated&limit=1000` 起新到旧读，沿 `next.before_seq` 至多 5 页。
  - 只有启动时生成的激活带 `source`（对所有主体可见）：第一条 `factory_update` 就是最近一次镜像更新，其余激活（变更、回滚、恢复、rescue）跳过；先遇到 `factory`（首次启动）时 `pass`（首次启动之后没有镜像更新）；记录读完（没有下一页）还没遇到 `factory` 时 `skip`：更早的记录已被保留期（90 天、1 GiB）清理，镜像更新保留了什么无从知道，不当作“没有”（ADR 0007，#411 评审）；5 页读完还没找到时同样 `skip`（更早的没有读）。
  - `overlay` 为 `dropped`（或 operator 才看得到的 `overlay_dropped` 原因不为空）时 `warn`：覆盖在新出厂层上没有通过检查、被丢弃，覆盖的文件现在都是出厂的内容，覆盖还在上一代里，修好后可以回滚过去；operator 另看到原因。
  - 否则 `conflicts > 0` 时 `warn`，按历史措辞（“镜像更新到代际 N 时保留了……”）：当前代际已是之后的（`health.generation.current` 不等于记录的代际，例如回滚或 `reset-routes` 之后）时另说“那是当时的情形，现在是否仍不同没有核对”；记录的 `conflicts_exact` 为 `false`（#410：更新时没有之前的出厂清单，凡新出厂层的路径都算变化）时说明计数可能包含没改动的文件。operator 列出路径（多出列表的说“另有 N 个”），请对照新的出厂内容检查，模型路由可用 `rescue reset-routes` 取回；没有 `conflict_paths` 的主体（viewer，F06 §3.7）只说个数，并说明 operator 的 `doctor` 会列出路径。为 0 时 `pass`；记录里没有 `conflicts`（#410 之前的守护进程）时 `skip`。
  - 测试：`factory_update_names_the_files_the_overlay_kept`（34 个、列出 32 个另有 2 个；丢弃的覆盖不说成保留）、`factory_update_without_kept_files`（#410 之前的记录 `skip`；只有首次启动时 `pass`；记录读完没遇到首次启动（没有记录，或只有变更的激活）时 `skip`；冲突为 0 时 `pass`；404、403 为 `skip`）、`factory_update_for_a_viewer_is_the_count_only`（丢弃时不带原因；保留时只有个数、不出现路径）、`factory_update_pages_back_for_the_latest_image_update`（第二页带 `before_seq`；5 页上限后 `skip`），以及 `every_daemon_string_is_sanitized` 里的路径。
- **安全模式等人决定**（#336 的 `safe_mode.needs_person`，协调方接受 `AskFirst` 的条件）：`/v2/health` 报告回滚到 `good` 要等人时，`services` 一项失败，写明扣住的服务、
  从第几代回到第几代、原因（`why`，给 `viewer` 时为 `null` 就不写）与出路：在线 `andromeda gen rollback <N>`；停掉守护进程时 `sudo andromeda rescue rollback --to <N>`，
  再 `sudo andromeda rescue clear-safe-mode` 后启动（回滚之后标记不再提供回滚，不清除就一直扣着）；要在当前代际上重试则 `andromeda services restart <服务>`。
  这些命令按 F07 §3.3 与本文的描述点名，尚未全部实现。没有这个字段的守护进程照旧只报“处于安全模式”。单元测试 `safe_mode_waiting_for_a_person_says_what_to_do`。
- **`--footprint`**（T10-14，F06 §3.10，[`cmd/footprint.rs`](../../../crates/andromeda-cli/src/cmd/footprint.rs)）：预算读镜像里的 `budgets.toml`（`Paths::footprint_budgets`），`--budgets <PATH>` 可以换一份（须与 `--footprint` 同用；F06 没有这个参数，测试和开发时用）。
  profile 与形态取 `health.image`（没有时按 `cli`、`container`）。预算文件按 schema 1 严格解析：嵌套表不认识的键、缺 `settle_seconds`、非有限或为负的预算一律拒绝（预算读不到，#285 评审后）。
  先判断空闲：运行时间不到 `settle_seconds` 为 `settling`；`GET /v2/services` 的 `tool` 组有进程、`GET /v2/audit` 最近 60 秒有 `model.request` 为不空闲；
  **三个信号都读到且都说空闲才算空闲**，任一读不到为“未知”（ADR 0007），依赖空闲的项记 `skip`（`idle_unknown`），不判定（#285 评审后）。
  不空闲或未知时只采一次样，数值照样给出供参考。窗口里每次采样都再看一次 `tool` 组（services 的进程数或 root 采样的 PSS），中途出现就按不空闲处理；
  某次采样读不到 `tool` 组（services 失败或没有这个组，且没有 root 采样）时按“未知”处理，不当作空闲。窗口结束后再查一次审计（从窗口开始前 60 秒起）：
  窗口中途的 `model.request` 也算不空闲，查不到为未知（#285 评审后）。
  正在应用的变更 CLI 还看不到（T08），一个还没结束的长模型请求在审计里也还看不到（记录在结束时才写），都没有算进去。
  空闲时按 `interval_seconds` 采样 `window_seconds`（含首尾），PSS 与工作集取最大值，CPU 取首尾之差的平均。以 root 且为容器形态时调用 `andromeda-env` 的 `footprint::sample`（与 CI 足迹门同一份实现），
  读容器 cgroup（cgroup 命名空间的根 `/sys/fs/cgroup`）、`/proc` 与账户表；否则每次采样取 `GET /v2/services` 的 `limits.working_set_bytes` 与各组 `cpu_seconds` 之和，PSS 各项记 `skip`（`needs_root`）。
  VM 形态的 PSS（`base` = `MemTotal − MemAvailable` − 其余各组）还没有测量，记 `skip`（`vm_not_measured`），工作集与 CPU 照常判定（所以 F06-A12 还过不了，T10-14 尚未完成）。
  CPU 取各组 `cpu_seconds` 之和，任一组没有值（或没有组）时这次采样的 CPU 为未知，不当作 0；最后一次的总数小于第一次时（按进程统计的组里有进程退出）也是未知，不读成 0%。root 采样时采样器本身就在被测的 cgroup 里，它读 `smaps_rollup` 的 CPU 与它自己的 PSS（计入 `base`）都算在内；
  也没有核对 `/sys/fs/cgroup` 就是 `andromedad` 的 cgroup。CI 的足迹门因此从宿主测量（T17 §4.5），这里的结果只作机内参考。
  余量 = 机器的内存上限（`GET /v2/services` 的 `limits.memory_limit_bytes`）− 工作集，不是预算里的上限；不知道机器上限时不给余量。
  概况行把预算的 `[limits]` 标为“预算限额”，机器的上限另写“本机”（JSON 的 `machine_memory_bytes`）。
  百分比、毫秒与秒显示两位小数，但实测与预算不同而两位小数相同时自动多显示几位（字节则显示确切字节数），所以不会出现“1.00% ≤ 1.00% ✘”；JSON 给判定用的原值，不取整。
  授权 p99 取 `latency.since_start.authorize`，少于 100 次记 `skip`；预算读 `budgets.toml` 的 `[latency] authorize_p99_ms`（本 PR 按 02 §10 补上 5 ms；没有这一项时记 `skip`）。
  启动时间 = `lisa` 的 `ready_at` − 守护进程的 `started_at`，对照 `[startup] <形态>_<profile>_seconds`；`lisa` 的 `started_at` 比守护进程晚出这个预算以上时说明它重启过，首次 `ready_at` 已不可知，记 `skip`（`restarted`）。
  在启动预算之内重启过（比如刚启动就崩溃、随即重启）时看不出来：量到的是最后一次就绪的时间，含那次重启，仍按启动时间判定（偏保守：只会显得更慢）。
  人读输出在检查列表之后给出一行概况和一张表（项、实测、预算、结果与说明）；`--json` 增加 `footprint`（`profile`、`form`、`idle`、`window_seconds`、`calibrated`、`items[{name, measured, budget, unit, status, note}]`，`note` 是代码）。
  超预算的项以 `footprint.<名称>` 的 `fail` 进入检查列表，退出码因此为 8；跳过的项以 `footprint.<名称>` 的 `skip` 进入，`--strict` 下也算失败（#245 的规则，#285 评审后）。
  预算读不到、或守护进程在健康检查之前就出错（版本不符、401、其他失败）时，`--json` 里 `footprint` 为 `null`（带 `--footprint` 时键始终在）；前者另有一项 `footprint` 的 `warn`。
  预算文件里 `window_seconds` 至少要容下两次采样（`2 × interval_seconds`），否则拒绝。采样期间在 stderr 提示要等多久。
  测试：
  - `footprint.rs` 的单元测试：随仓库的 `budgets.toml` 能解析并通过 `check()`；窗口取最大与平均；预算内通过与超出失败；各种 `skip`；启动时间与重启；`services` 的采样；
    会关掉检查的预算被拒（含过短的窗口）；四舍五入不会与判定矛盾；CPU 总数下降为未知。
  - `tests/doctor.rs`（非 root）：
    - PSS 记 `skip` 而不是通过，其余各项判定，`footprint` 整个 JSON 对象逐项比较；
    - 超预算退出 8 并给出检查；
    - 不空闲只采一次且不判定；每个空闲信号：最近的模型请求、窗口中途的模型请求、审计与 services 都没有、没有运行时间、没有 `tool` 组；
    - 余量按机器的上限算，概况行写出机器的上限；
    - 预算读不到为警告，`--strict` 下退出 8，`--budgets` 离开 `--footprint` 是用法错误；守护进程出错时 `footprint` 为 `null`。
  - 以 root 运行的采样路径没有 CLI 层面的测试（测试不以 root 运行）：采样本身是 `andromeda-env` 的 `footprint::sample`，有它自己的测试，CI 的足迹门也用它。
- **`--probe`**（T10-6 的后续）：只做这一件事，不跑检查（与 `--strict` 互斥，退出 2）。读 `GET /v2/posture`，把其中的 `report`（T07 的 `EnvReport`）整份按收到的顺序打到 stdout，退出 0：
  `--json` 原样输出它的字节（规则 2）；人读形式把同一段字节按两格缩进重排（不改键序），字符串里终端会执行的字符（控制字符，如 DEL 与 U+009B 即 CSI 的 C1，以及 `andromeda_core::text::is_invisible` 的隐藏或重排文字的字符；未分配的 U+2065 照旧转义）
  写成 `\uXXXX`，U+FFFF 以上的（如标签字符）写成 UTF-16 代理对，仍是同一份合法 JSON（报告里有宿主路径与名称）。测试 `every_daemon_string_is_sanitized` 的 `--probe` 一段、单元测试 `the_raw_report_is_indented_in_order_and_escaped` 与 `the_raw_report_escapes_every_hidden_character_as_valid_json`。
  拿不到时不当作空报告：`report` 只给 operator、host（挂载的根路径里可能有宿主用户名），别的主体退出 4（`forbidden`）并说出自己是谁（主体取自 `GET /v2/whoami`；`whoami` 本身失败时就是那个失败：连不上 3，其余按规则 3，不当作无权）；
  operator、host 却没有 `report`（第 7 步采集之前姿态待定）退出 1；守护进程不提供这个端点（404）退出 7（`not_found`，按 §4.4 的表）；连不上退出 3，不在本地自己探测：
  报告要带特权助手的沙箱事实与部署姿态，只有守护进程有。**`GET /v2/posture` 随启动第 7 步（T07-9/T07-10，#313）接入**；在那之前守护进程回 404，`--probe` 退出 7。
  测试 `probe_prints_the_operators_environment_report`、`probe_refuses_what_it_cannot_show`。
  `hardware probe` 成了隐藏的占位：打印“已由 `andromeda doctor --probe` 取代”，退出 2（`--json` 的错误码 `replaced`）。
- **`generation`**（F06 §3.2，T04-16）：`current_verified` 为 `false` → `fail`，不论来源：变更或回滚的代际没通过验证、出厂层更新失败（按设计不回滚）、
  或在失败代际上收编的漂移（失败的是下面那一代）。health 看不出来源，所以说明不猜，指向 `andromeda gen show N`（来源与没通过的检查项）
  与 `andromeda gen list`（标出哪一代没通过验证，收编在失败代际上时要靠它），并分别给出出路：
  变更或回滚的代际 `andromeda gen rollback --last-good` 或批准修正；出厂层更新失败时回滚没用，在当前代际上批准修正，或按 F07 §4.1
  （`sudo andromeda rescue factory-reset --level harness` 后重新应用修正，或换回上一个镜像）。`true` 与 `null` 不附注（#381 评审）：第 1 代、离线 `rescue rollback`、
  启动回退与漂移收编产生的代际从不验证（在线回滚经 settle 验证），启动时还在验证由 `drift.adoption` 的 `verify_pending` 报出。
  `current_verified` 没报告或既不是布尔也不是 `null` → `warn`：守护进程没报告验证状态（可能较旧），不当作通过（ADR 0007，协调方 2026-12-20）。
  单元测试 `an_unverified_generation_needs_a_person`、`a_generation_whose_verification_is_not_reported_warns`、
  `a_generation_whose_verification_has_the_wrong_type_warns`，`tests/doctor.rs` 的 `a_generation_that_failed_verification_fails`。
- **`drift`**（T08 §4.9，#372 的 `drift` 对象）：`escalated` 且 `unreverted` > 0 → `fail`（协调方 2026-12-20：受保护的内容改了又还原不了，需要人）。
  说明列出审计里最近记录到的失败（`GET /v2/audit?kind=drift.reverted&since=<起点>&limit=200` 里带 `failed` 的路径或扫描的错误码，最新在前、去重，
  多于 5 个只列 5 个和余数；起点是开始时间截到秒再往前一个扫描周期，因为升级的那一轮先写记录、后设开始时间；应答被截断时注明审计里可能还有更多；
  开始时间读不出、审计没提供或不可见时只给个数；记录的是错误码时说明那是没能运行的扫描），给出 `andromeda audit query --kind drift.reverted --since <起点>`
  与两条出路：手工改回去（内核走不了的目录用 `sudo andromeda rescue fix-perms`），下一次扫描即解除；或经 `andromeda change propose --from <DIR> --title <TEXT>`
  收编并经批准。`escalated` 而 `unreverted` 为 0 或没报告 → `warn`，列出开始时间（解析后按秒）、没能还原或检查不了的处数与上一次扫描停下的处数
  （没报告的个数写“未知”），原因见 `andromedad` 的日志。没有升级时：`checked_at` 为 `null`（启动以来还没完成过扫描）、
  没报告或读不出 → `warn`；没报告 `interval_seconds` → `warn`（判断不了最近一次扫描是否够新，不当作通过，ADR 0007）；比 2 × `interval_seconds` 更旧 → `warn`；
  否则 `pass` 并给出时间。没有 `drift` 对象或 `escalated` 不是布尔 → `skip`。单元测试 `drift_is_escalated_unverified_stale_or_checked`；
  `tests/doctor.rs` 的 `drift_that_could_not_be_put_back_fails`（退出 8、点名、两条出路、`--json` 为 `fail`；没有还原不了的则 `warn`、退出 0），
  `every_daemon_string_is_sanitized` 覆盖守护进程给的 `drift.since`。
- **`tool_home`**（发布清单第 57 项）：读 `GET /v2/health` 的 `executor.open` 与 `executor.tool_home`（工具账户 `agent` 的家目录 `<workspace>/.home`，
  0700；执行器的每次运行以它为 `HOME`，软件包步骤以它为工作目录）。执行器打开（`open: true`）而 `tool_home` 为 `null` → `pass`，
  说明只写它证明的：是目录、属 agent、同组与其他账户不可写（健康应答不报告权限位，ADR 0007，#494 复审）；
  `missing`、`not_a_directory`、`unreadable`、`wrong_owner`、`insecure_mode`（同组或其他账户可写，#495 评审）→ `fail`，因为这时守护进程拒绝执行器的每次运行（agent 的命令、`andromeda exec`、软件包步骤，
  503 `tool_home_unavailable`）。说明按原因给出与 `andromeda-init`（T04 §4.11 的 `tool_home`）一致的出路：“重启”都指重启容器（VM 里
  `systemctl restart andromeda-prepare.service` 或重启机器）：`andromeda-init` 只在容器启动时、andromedad 之前做这一步（VM 里是
  `andromeda-prepare.service` 跑的 `andromeda-init --prepare`），只重启 andromedad 不会建家目录（#494 复审）。缺失就重启，`andromeda-init` 在工作区挂上之后
  以 agent、0700 创建它；不运行 `andromeda-init` 的部署以工具账户建：`sudo -u agent mkdir -m 0700 <workspace>/.home`（不用 root：工作区 agent 与 lisa
  都能写，root 的 `install -d` 可能跟着放进去的链接走，而且等于 chown 加 chmod；`mkdir` 遇到链接会失败）。不是目录时 `andromeda-init`
  拒绝启动，删掉或改名那个路径上的文件或链接再重启；读不了是 andromedad 自己 `stat` 失败，只重启没用，要查工作区卷的权限与挂载；属别的账户
  （协调方 2026-12-20：它可能放进工具运行时会读的文件）时，先检查，再挪到一边或删掉，然后重启，`andromeda-init` 创建新的；不要 chown，那样会留下被放进去的文件。同组或其他账户可写（`insecure_mode`）
  出路相同，不要 chmod，理由一样。
  不认识的值 → `warn`。执行器没打开（`open: false`）→ `warn`，单独说明（没有运行能开始）。没有 `executor` 对象、没有 `tool_home`、或 `open` 不是布尔
  → `warn`：早于第 57 项的守护进程，正是家目录缺失会出错的那一种；不当作就绪，也不 `skip`（ADR 0007，#494 评审：容器启动测试接受警告）。
  健康应答里没有路径（对每个主体都一样，工作区可配置），所以说明写“`<workspace>/.home`，缺省为 `/workspace/.home`”。
  错误码 `tool_home_unavailable` 另有 CLI 说明，指向 `andromeda doctor`。单元测试 `the_tool_home_is_checked_once_the_executor_opened`，
  `tests/doctor.rs` 的 `a_missing_tool_home_fails`、`an_andromedad_without_the_tool_home_field_warns`，`every_daemon_string_is_sanitized` 覆盖它。
- **`drift.adoption`**（发布项 37，T04 §4.6 的“收编的闸门”）：读 `GET /v2/health` 的 `drift.adoption_held`（扣住的码或 `null`）与 `adoption_held_since`。
  `null` → `pass`；`verify_pending`（启动时正在验证生效的代际）在 10 分钟内 → `pass` 并给出开始时间，超过 10 分钟或开始时间读不出 → `warn`：
  这是 T04 §4.6 的“一直扣住的情形”（等验证的那一代上面已有漂移代际，验证不会自己到来），说明出路：停掉 `andromedad`，
  `sudo andromeda rescue rollback --to <G>`（G 是最近一条 `held` 为 `adoption` 的 `drift.reverted` 记录里的 `generation`，可用 `andromeda audit query --kind drift.reverted` 查）或 `--last-good`；
  `current_unverified`（验证失败的代际在生效）→ `warn`，出路见 `generation` 一项（它因 `current_verified: false` 而 `fail`）；不认识的码 → `warn` 并原样给出；
  应答里没有这个字段（#455 之前的守护进程）→ `skip`。G 不在 health 里（那里只有码与时间），所以说明指向那条审计记录，不另发请求。
  单元测试 `a_drift_adoption_hold_that_does_not_end_warns`（每一种码、阈值两侧、读不出的开始时间、没有字段），`tests/doctor.rs` 的健康系统里它为 `pass`。
- 测试：`tests/doctor.rs`（真实二进制 + UNIX socket 上的模拟 `andromedad`：健康、今天的 `andromedad`、失败、姿态降级与撤回、401、其他主体、守护进程各处字符串的净化、离线），
  单元测试覆盖每项的判定（T07 §4.10 每一行失败条件各一例）。容器启动测试的 `DOCTOR` 随本项改为硬检查（T12 §6.2）。

```console
$ andromeda whoami
operator（uid 1001，监听口 control）
```

#### 4.6.3 `approvals`

```text
andromeda approvals list [--state pending|approved|denied|expired|cancelled|all] [--session <ID>] [--watch]
andromeda approvals show <ID>
andromeda approvals approve <ID> [--scope once|session] [--digest <HEX64>]
andromeda approvals deny <ID> [--reason <TEXT>] [--digest <HEX64>]
andromeda approvals cancel <ID>
```

对象、状态机与请求体见 [F04](./F04-approvals.md)。CLI 侧的规则：

- **`cancel` 不是决定**（协调方 2026-12-14，为 G-F2 补上）：`POST /v2/approvals/{id}/cancel`，请求体 `{}`，把一个还没决定的事项撤回。等待它的一方（钩子、变更）被拒绝，什么都不授予，andromedad 审计 `approval.cancelled`（原因 `abandoned`，主体是操作员）。
  与 `deny` 的不同：`deny` 是一个决定，绑定事项的摘要（没有终端时要完整 ID 与 `--digest`），记入 `approval.decided` 与询问统计；`cancel` 只是撤回请求，不绑定摘要，所以有没有终端都接受完整 ID 或唯一的至少 8 个字符的前缀，也不要确认码，因为它什么都不授予。
  先在 stderr 显示与 `show` 相同的详情，说明撤回的是什么；事项已不在待定状态时在本地就拒绝（退出 6），不发请求；andromedad 以 409 说它在这期间已被决定时同样退出 6 并给出状态。`--json` 原样输出应答。
  测试 `tests/approvals.rs` 的 `cancel_withdraws_without_a_decision`。

- **交互式批准**：先打印与 `show` 相同的详情，再要求输入一个 4 位确认码（CLI 本地从 `/dev/urandom` 取，字符集去掉易混字符）。
  确认码的作用是让“终端应答序列”或一次误触无法构成批准（F04 §6.2）。拒绝只需回车确认。
- **非交互式批准**（stdin 不是 TTY）：必须同时给出完整 ID 和 `--digest`。`--yes` 不能替代 `--digest`。
- 摘要由 CLI 从 `show` 得到的详情里取出后回传，用户不需要手抄；`--digest` 只在脚本里用。
- `--watch`：对 `GET /v2/approvals?since_rev=…&wait_seconds=25` 做长轮询，有变化就重绘列表并响铃。
- 环境里存在 `ANDROMEDA_SESSION` 时，`approve` 直接拒绝运行并说明原因（这是 harness 上下文；内核同样会返回 403）。

```console
$ andromeda approvals list
ID        种类    风险  污点  剩余     会话      摘要
0b6f2c1e  call    L3    是    08:41    7979a783  git push origin main
5d21aa07  change  L3    否    23:58h   7979a783  新增工具 repo_digest（含可执行内容）
2 项待确认。详情：andromeda approvals show <ID>

$ andromeda approvals approve 0b6f2c1e --scope once
待确认事项 0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11            状态 pending · 剩余 08:41
种类 call · 风险 L3 · 会话 7979a783（interactive）· 代际 17
污点 是 —— web https://example.com/post（15:01:12Z）

工具            bash
内核解析出的动作
  1  execute   /usr/bin/git push origin main
               cwd /workspace/repo · network allowlist
               env minimal
               limits output_bytes 1048576 · wall_seconds 120
  2  network   github.com:443
选 --scope session 时本会话内还将允许  {"host":{"host":"github.com","match":"exact"},"port":443,"type":"network"}
摘要还绑定了    {"call":"c41d0e77-…","change_digest":null,"envelope":"e2a90000-…","generation":17,"input_digest":"5555…","posture_digest":"aaaa…","session":"7979a783-…"}
harness 自述（不可信）  git push origin main
需要确认的原因  needs_confirmation：出网目标 github.com:443 不在白名单内
可选范围        once | session
摘要            sha256 9f2c41d7a0e35b1c…b7e1

该会话读入过不可信内容。输入确认码 K7Q2 批准，直接回车取消: K7Q2
已批准（once）。审计序号 48231。
```

现状（T10-12，[`cmd/approvals.rs`](../../../crates/andromeda-cli/src/cmd/approvals.rs)）：

- `list` 发 `GET /v2/approvals?state=…[&session=…]`，表格列为 ID 前 8 位、种类、风险（`l3_…` 写成 `L3`）、污点、剩余（待确认的按 `expires_at` 算，一小时内 `08:41`，以上 `23:58h`；其他状态写状态名）、
  会话前 8 位、摘要（转义，截到 60 字符），末行是 `counts.pending`。`--session` 要完整 ID。`--watch` 先取一次，再以响应的 `rev` 做 `since_rev` 长轮询；`rev` 变了就带时间戳重印，
  出现新的待确认事项（按 ID 比较，不按数量：一个被处理、一个新到时数量不变也响，#280 评审后）时向 stderr 响铃；没变化又立即返回时至少隔 1 秒再问；守护进程重启时按 1、2、5、10 秒重试。`--json` 原样输出（`--watch` 时每次变化一行）。
- `show` 按 F04 §3.2 第 1 条的次序：标题与剩余时间、种类与风险与会话（来源）与代际、**污点来源在前**（以核对过的 `subject.tainted` 为准；带污点而守护进程没给来源时写“来源未报告”；
  `details.taint_dropped` 大于 0 时写“另有 N 个来源未列出”，否则一份被截断的列表会被当成完整的，#298 的服务端字段）、
  然后是摘要绑定的全部内容：工具（`subject.tool`）、内核解析出的动作——`execute` 写程序与参数（空参数、含空格或引号等的参数按 JSON 加引号，`["push origin"]` 不会看成两个参数），
  其后各行为 cwd 与 network、env 模式、**每个环境变量一行**（`NAME=值`）、每个 `write_roots`、全部非空的 limit，动作里本 CLI 不认识的字段以规范化 JSON 列出；
  cwd、环境变量的值与写入根同参数一样，异常时加引号（`/repo · network none` 不会看成多出的字段）；
  `network_request` 写主机与端口；其他种类写规范化 JSON——`--scope session` 会加的授权（`subject.offered_grants`，只在可选范围里有 `session` 时列出，带污点的会话没有这一项）、`details.confirms_for_session`（#254：批准同时为本会话确认的各项，按 `andromedad` 的措辞每项一行；`[]` 不显示，没有这个列表时写“未知”而不是当作没有，ADR 0007），
  主题里其余字段（`call`、`envelope`、`input_digest`、代际、姿态摘要……）以规范化 JSON 列为“摘要还绑定了”，以后新增的字段也不会漏显示；
  **最后**才是 harness 自述，标为不可信（变更事项先列 `details.operations`，再列自述与理由）。显示哪一种按 `digest_kind` 决定（与本地核对一致），不按 `kind`；确认码提示里的污点提醒也以核对过的主题为准。之后是原因、可选范围、摘要前 16 位与后 4 位、本会话最近一小时的询问与拒绝次数。所有守护进程文本都转义（#280 评审后）。
- ID 可给完整 ID，或至少前 8 个字符（§4.4 第 6 条）：在最近 200 个事项（`state=all`）里唯一匹配才用，没有匹配退出 7，多个匹配退出 2。
- 决定之前本地核对（F04 §3.2 第 5 条）：事项必须是 `pending`（否则退出 6）；给了 `--digest` 必须与事项的一致（退出 6）；调用事项按 F04 §5.3 从 `subject` 重算摘要
  （`sha256("andromeda.approval.v2\n" + canonical_json(subject))`，与 `andromeda_policy::approval_digest` 对同一主题相同，有测试），不符即退出 1、不发送。
  变更（发布事项 35）：摘要按 T08 §4.5 从 `details` 重算，用 harness 自己的 `andromeda_harness::change::DigestInput`（#427，与 `andromedad` 同一个实现，不会漂移），不符即退出 1、不发送。
  批准变更之前还要 `andromedad` 对这个变更的记录与一次新的预览都与事项一致（`approvals::live_change`）：`GET /v2/changes/{id}` 的变更必须仍是 `awaiting_approval`（否则退出 6），从记录重算的摘要等于事项的，记录的 id 就是事项的 `change`；
  `POST /v2/changes/{id}/preview` 的 `digest` 等于事项的，`files` 与记录的 `operations` 一一对应、次序相同（domain、path、op 相同，put 的 mode 相同，二进制文件的 size 与 sha256 等于操作的；`is_text` 必须是布尔值，凡不是 `true` 的都按二进制显示、也按二进制核对）；任一处不符退出 1，说出哪一处，不发送。
  文本文件的新内容只以差异给出（只在 `\n` 处分行，行尾的 `\r` 显示为 `\x0d`：`#!/bin/sh\r` 是另一个解释器），它的 sha256 由摘要绑定（`andromedad` 生成预览时按 sha256 从对象库读内容，不符即拒绝）。显示给人看的是这次新的预览：每个文件的差异（或二进制的大小与摘要）、`classification`、`effects`、T08-6 的发现、原因（`details.why`，含 `tool_program_exposed` 关于主机范围的说明）。
  预览里任何一个文件的差异被截断（`truncated`，单文件超过 64 KiB，T08 §4.11；文件本身可到 2 MiB）时不批准，退出 1，列出这些文件，不发送：没给人看到的内容不能算读过（F04 §3.2 第 3 条）。
  `truncated` 不是布尔值时按截断算。拒绝不受影响。代价：文本差异超过 64 KiB 的变更（含删除一个大文本文件，以及操作员自己提出、需要确认的）在本版本里批准不了，只能拆小；要放开得先让 `andromedad` 能分段给出完整差异。
  `setup` 的预览证明本来就拒绝截断的预览（§4.6.1）。`rescue reset-routes` 的在线形式不需要批准时不经这里；需要批准而 `models/routes.toml` 的差异又超过 64 KiB 时，用它的离线形式。
  不认识的 `digest_kind` 仍然只拒不批（退出 1）；拒绝照常发送它显示的摘要。`--scope` 必须在事项的 `scopes` 里（退出 2）。
- 交互式批准：打印与 `show` 相同的详情，**一律写到 stderr**、紧挨提示（stdout 被重定向时也看得到要批准的内容，#280 评审后），清掉已键入的输入后提示 4 位确认码（与 `resume` 同一个生成器与提示函数，F04 §6.2.3），带污点时前面加一句提醒；
  输入别的（含提前键入的）即取消，退出 1。拒绝打印详情后要一次回车，输入结束（Ctrl-D）取消。没有终端时两者都必须给完整 ID 与 `--digest`（退出 2），`--yes` 不能代替。
- 决定请求为 `{"decision","digest","scope"（仅批准）,"surface":"cli","note"}`，`--reason` 即 `note`（至多 500 字符，否则退出 2）。成功打印“已批准（once）。审计序号 N。”；
  409 `revision_conflict` 说明事项已不是待确认（退出 6），`approval_digest_mismatch` 说明事项在显示后变了（退出 6；§4.10 写的是重新获取后再问一次，这里没有做，请重新运行），403 `agent_surface` 说明这是 agent 桌面的终端并附上证据（退出 4）；本进程带 `no_new_privs`、或证据说的是 `no_new_privs` 时，改为说明当前 shell 带着这个标志、
  常见原因（同 `doctor` 的 `approval_no_new_privs`）以及换一个不带它的 shell 来批准（退出 4）。
- 设置了 `ANDROMEDA_SESSION` 时 `approve` 不运行（退出 4，什么都不发）。
- 测试：[`tests/approvals.rs`](../../../crates/andromeda-cli/tests/approvals.rs)，脚本化守护进程 + 伪终端：
  - 列表与 `show`：列表转义；`show` 的次序与短 ID；
  - 批准：确认码批准与回传内容；详情在终端（stderr）上、在确认码之前，stdout 只有结果；输错与提前键入；
  - 拒绝：交互式拒绝（回车拒绝，Ctrl-D 取消且不发送）；
  - 无终端与不发送：无终端时要求完整 ID 与摘要；五种不发送的情形（动作被改过、摘要不符、已不待定、范围未提供、harness 上下文）；
  - 变更（发布事项 35）：以 harness 的金样本（`crates/andromeda-harness/tests/golden/change_digest.json`，从文件读）为事项，`--digest` 与终端确认码两种批准，详情在确认码之前列出预览的每个文件、分类、影响、发现与原因（`a_change_is_approved_once_its_record_and_preview_agree`）；
    十四种不批准、不发送的情形：`details` 被改过、记录不同、记录是另一个变更、变更已撤回（退出 6）、预览摘要不同、二进制 sha256 不同、mode 不同、domain 不同、path 不同、op 不同、文件次序不同、二进制 size 不同、`is_text` 为空、少一个文件（`a_change_that_does_not_check_out_is_not_approved`，变异核对过）；
    预览被截断的五种写法（一个、两个文件，二进制文件上的标志，`truncated` 为空或字符串）都不批准、点名文件，有终端时也不问确认码，拒绝照常，`truncated: false` 照常批准（`a_change_whose_preview_is_cut_is_denied_or_nothing`，去掉检查即失败）；
    拒绝变更与不认识的摘要种类只拒不批（`changes_are_denied_with_the_digest_shown_and_unknown_kinds_never_approved`）；单元测试 `a_change_digest_is_the_harness_golden_vector`；
  - 守护进程的拒绝：`revision_conflict`、`agent_surface`、`approval_digest_mismatch`（退出 6）、503 `stopped`（退出 9）；
  - `--watch`：长轮询；数量不变、只换了 ID 时也响铃；同一 `rev` 立即返回时与守护进程不应答（重启）时都不会紧密循环；
  - 对抗性：“摘要绑定的每个字段都显示”（环境变量、写入根、各项 limit、工具、会话授权、不认识的字段、转义）；“来源未报告”；`show` 对 cwd、污点引用、原因、参数里的控制字符与双向标记的转义与加引号、未列出的来源数、没有 `session` 范围时不列会话授权。
- 尚未（#280 评审的 NOTE）：`surface` 固定为 `cli`（打包进 macOS 应用时 broker 只收 `macos`，v0.3）；确认码没有 bracketed paste 的取消（F04 §6.2.1，`resume` 同样）；
  `list` 不带 `--watch` 时只取守护进程缺省的 50 条，不跟 `next_before_rev` 翻页；`--watch` 在守护进程不在时静默重试；
  值的长度没有上限：一个很大的环境变量值会把污点、工具、程序几行滚出屏幕（截断会藏起绑定的内容，所以没有截断），可以考虑在提示旁再给一行动作摘要。
- 尚未：`andromedad` 的 `/v2/approvals` 路由随 T04-10 第 2 部分（Track A，#273 之后）；在那之前对真守护进程得到 404（退出 7）。

#### 4.6.4 `gen`、`harness`、`change`

```text
andromeda gen list [--limit <N>]
andromeda gen show <N>
andromeda gen diff <A> <B>
andromeda gen rollback (<N> | --previous | --last-good)
andromeda gen pin <N> | unpin <N> | mark-good [<N>]
andromeda harness describe [--component <NAME>]
andromeda change list [--state <STATE>]
andromeda change show <ID> [--diff]
andromeda change withdraw <ID>
andromeda change propose --from <DIR> --title <TEXT>
andromeda change preview <ID>
andromeda change apply <ID>
```

端点与语义见 [T08](./T08-harness-capability-store.md)。回滚会生成一个新代际，代际号不回退（T08 §4.10）。
`change propose --from` 的目录结构与脚手架一致，CLI 把它与当前代际的差异编成 `operations`；
`change apply` 把 `show` 得到的摘要作为 `expected_digest` 回传。

```console
$ andromeda gen list
  代际  时间                   来源                         验证   标记
* 17    2026-12-03 15:20 UTC   change 5d21aa07（harness）   通过   待复核
  16    2026-12-03 11:02 UTC   change 91c04e2b（operator）  通过   已固定
  15    2026-12-02 09:14 UTC   change 3e7a10fd（harness）   通过   良好
  14    2026-12-02 09:10 UTC   rollback → 12                通过

$ andromeda gen rollback --last-good
将生成一个新代际，内容等于代际 15；代际号不回退，历史保留。相对当前代际 17，2 个文件有变化：
  andromeda/tools/repo_digest/tool.toml（delete）
  andromeda/policy/base.toml（put）
代际 15 不在待复核状态。它当时的验证通过。
这里不评估策略是否变宽松：确认之前请看 `andromeda gen diff 17 15`。
继续？[y/N] y
已激活代际 18，内容等于代际 15。验证通过。

$ andromeda harness describe --component tools
部件    名称          环      域          自代际   来源     说明
tools   repo_digest   ring2   andromeda   17       change   汇总一个 git 仓库的结构与最近改动
```

“待复核”对应 T08 §4.9 的 `tainted` 标记；`gen mark-good` 同时清除它。

现状（T10-13 的 `gen` 与 `change`，[`cmd/generation.rs`](../../../crates/andromeda-cli/src/cmd/generation.rs)、[`cmd/change.rs`](../../../crates/andromeda-cli/src/cmd/change.rs)；`session` 见 §4.6.6）：

- 按 T08 §4.10–§4.11 的线上格式。代际的 `meta.json` 以 T08-11（#244）的 `store::generation::Meta` 为准，差异的 `files` 以 T08-12（#222）的 `FileDiff` 为准，
  变更来源以 T08-7（#269）为准。`andromedad` 的路由还没有接上这些端点，对真守护进程今天得到 404（退出 7）；
  镜像启动测试为此有过 `WAITING_GENERATIONS_ROUTE` 条目（T08-11）；路由随发布项 41（#464）挂上，条目已清除，重启前后的代际比较是硬检查（绊线仍在恢复了该条目的脚本副本上测）。
- 应答的包装：列表读 `generations`（T08 §4.11 的示例），`show` 读 `entries`（`meta` 包装或与 `meta.json` 字段并列），差异读裸数组（T08-12 的
  `generation_diff` 返回 `Vec<FileDiff>`）或对象的 `files`。缺少这些键、或者类型不对，都按“无法读取 andromedad 的应答”退出 1，
  不当作空列表（ADR 0007）。路由落地时要按它的实际包装核对一次。
- `gen list [--limit N]`：表头之后每代一行，依次为当前标记 `*`、代际号、时间（`2026-12-03 15:20 UTC`）、来源（`change <前 8 位>（提出者）`、`rollback → N`、出厂、采纳漂移、出厂层更新）、
  验证（通过、失败、未验证）、标记（待复核、已固定、良好）。应答没给 `tainted` 时标记显示“待复核：?”，不当作干净。
- `gen show N`：标题、上一代、时间、来源与待复核（缺失时同样显示“?”）、变更归类（环、种类、是否含可执行内容、新增出网）、
  出厂冲突（`factory_conflicts`），每项验证检查（含耗时），以及清单条目（域、路径、`op`（`put` 或 `whiteout`）、权限、摘要前 12 位）。
- `gen diff A B`：每个文件一行 `=== 域/路径（op）` 标题；文本差异只按 `\n` 分行（`\r` 显示为 `\x0d`，只改了换行符的行看得出来），每行先过 `sanitize`，
  再缩进两格，所以守护进程给的任何文字都不会出现在标题所在的第 0 列（路径里的换行在标题里转义为 `\x0a`）。截断按应答的 `truncated` 字段另起一行说明；
  守护进程自己的截断行是差异正文的一部分，照样缩进显示。删除的二进制文件显示“已删除”，其余二进制只给大小与摘要；内容相同时 stdout 为空并提示。
- `gen rollback (N | --previous | --last-good)`：`--previous` 取当前代际的 `parent`，`--last-good` 取 `good` 指针，目标就是当前代际时是用法错误（退出 2）。
  先取目标的 `meta` 和当前到目标的差异，在 stderr 依次给出：新代际的内容来自哪一代、相对当前代际有几个文件变化，每个文件一行（域、路径、`op`）；
  `packages.toml` 在其中时说明回滚会安装或卸载软件包（T08-11 的回滚会跑软件包步骤）；目标是否待复核（新代际继承这个标记，T08-11 的 `history.rs`）
  以及它当时的验证结果；最后说明这里不评估策略是否变宽松，指向 `andromeda gen diff 当前 目标`。`--quiet`、`--json` 和 `--yes` 下也都给出。
  新代际号不在提示里预言：守护进程按 `max(已列出, 已分配) + 1` 取号，激活失败之后它可能大于当前代际加一。
  然后询问 `[y/N]`；没有终端且没有全局 `--yes` 时退出 6，不发请求。确认之后再读一次当前代际，与做计划时不同就退出 6、不发请求，提示重新运行；
  这次读取到 `POST` 之间的变化仍然覆盖不到：T08 的回滚请求没有可以携带的“预期当前代际”字段，要在 T08/T04 那边加上（基准不同时返回 409）。
  之后 `POST /v2/generations/rollback {"to": M}`，输出新代际号与验证结果（应答里没有时省略）。
  T10 示例里按部件归纳的说明（“移除 1 个工具……会重启 lisa”）没有做：差异里没有部件归类，改为逐个列出文件。
  内容相同的目标仍然会提示：守护进程拒绝的条件是覆盖层条目相同（`nothing_to_roll_back`），而差异比较的是生效内容，两者不总一致。
- `gen pin|unpin N`、`gen mark-good N`：各发一个 `POST`。`mark-good` 的成功提示说明“不再待复核”；对比 `good` 指针更旧的代际，`good` 指针不动（T08-11 只向前移），
  提示里说明 `rollback --last-good` 仍去哪一代。
- `gen mark-good`（不带编号）：先读当前代际和它的 `meta`，在 stderr 说出是哪一代、是否待复核；待复核或应答没说时要确认（或 `--yes`），
  没有终端且没有 `--yes` 时退出 6、不发请求。`POST` 发给显示的那一代，所以之间新应用的代际不会被顺带签认。
- `--json` 时各子命令原样输出应答体。
- `change list [--state S]`：每行给出完整的变更 ID（`show`、`apply`、`withdraw` 都要用它）。应答既可以是 `{"changes": […]}`，也可以是裸数组；
  缺少列表时退出 1。
- `change show ID [--diff]`：同时认 §4.5 的线上 `change` 对象与 T08-7（#269）存下的记录（`proposal` 嵌在里面）。
  依次给出：状态与标题；基于的代际、提出者、会话与污点；理由（`rationale`）；归类（环、放宽/收紧/中性、类别、是否可执行、新增出网、新引用的密钥、软件包）；
  校验发现；策略判定与原因；每个操作（`0755` 标为可执行）；摘要；终态时的结果（生成的代际，或失败的代码与说明）。
  `--diff` 另取预览的 `files`，同 `gen diff` 缩进显示。
- 应答缺少字段时显示为未知（`?`），不当作“干净”或“无”（ADR 0007）：缺 `tainted` 显示“tainted: ?”，缺 `classification` 显示“classification: not in andromedad's answer”，
  归类里缺的列表与 `executable` 显示 `?`，空列表才显示 none。
- `change preview ID`：文件差异（同 `gen diff`）、归类、影响（重启、新增出网、新引用的密钥、安装与移除的软件包，缺失为 `?`）。
  是否需要人批准：预览里有 `requires_confirmation` 时按它说；T08-12 的 `Preview` 没有这一部分（策略的判定在变更记录里），
  这时再 `GET` 变更，按它的 `decision` 说；两处都没有时明说 andromedad 没有给出。`change withdraw ID` 发一个 `POST`。
- `change apply ID`：先 `GET` 变更，在 stderr 给出完整的变更（同 `show`，含操作、方向与摘要），再询问 `[y/N]`；
  没有终端且没有 `--yes` 时退出 6，不发请求；之后把显示的那个 `digest` 作为 `expected_digest` 发回（T10 §4.6.4）。取不到摘要时退出 1，不发请求。
  andromedad 的拒绝保持各自的退出码（409 为 6，422 为 1）。
- `change propose --from DIR --title T [--rationale R]`：`DIR/andromeda/…`、`DIR/lisa/…` 是这两个域的目标内容（脚手架的布局），
  与当前代际的**生效内容**比较（T08 §4.1）：`andromeda` 域是镜像的出厂层（`defaults/harness`，按安装布局）加上当前代际的覆盖（`put` 替换，`whiteout` 删除），
  `lisa` 域只有覆盖（与 T08-12 的 `effective` 一致）。新增或内容、可执行位不同的文件为 `put`（有可执行位为 `0755`，否则 `0644`，内容以标准 base64 编码，
  CLI 自带编码器，不引入依赖），`DIR` 给出的域里生效内容有而 `DIR` 没有的文件为 `delete`，没给出的域不动。
  于是：放完整内容时，与出厂相同的文件不发；覆盖过的文件放回出厂版本时发出厂内容的 `put`；出厂文件可以删除；已经 whiteout 的文件不会再发 `delete`。
  清单条目缺少路径、`op`、摘要或权限时退出 1。发送前在 stderr 列出每个操作（`0755` 标为可执行），询问 `[y/N]`，没有终端且没有 `--yes` 时退出 6，不发请求。
  DIR 下的隐藏文件（`.git` 等）同样作为文件处理，会出现在这个列表里。
- 读取 `DIR`（以及出厂层）时逐级用 `openat(O_NOFOLLOW | O_NONBLOCK)` 打开，类型和大小取自打开后的 `fstat`，最多读到上限加一个字节：
  符号链接（包括 `DIR/andromeda`、`DIR/lisa` 本身）、FIFO、套接字、设备一律拒绝，不跟随、不读取，检查之后再替换也不会被跟随。
- 发送前按 T08 §4.5 检查：操作数 1–256、单文件 2 MiB、请求体（编码后的 JSON，即 andromedad 的 `change_body_bytes`）8 MiB、路径 512 字节、
  标题 1–120 字符、理由不超过 2000 字符；任一不符为用法错误，不发请求。基于的代际取 `GET /v2/generations` 的 `current`；operator 提交时不带 `session`。
- 测试（`tests/change.rs`）：
  - 列表给出完整 ID，`--json` 按字节比较；`show --diff` 的各项（会话、理由、方向、密钥、软件包、可执行标记、结果、缩进的差异）以及标题里的转义序列被显示而不执行；
  - 缺失的 taint、归类、影响显示为未知，预览按变更记录的判定说明是否需要批准；
  - `apply`：无终端无 `--yes` 时先在 stderr 显示变更，再退出 6，不发请求；`--yes` 发回显示的摘要；伪终端上答 `n` 不发、答 `y` 才发，且摘要在提示之前；
    没有摘要时不发；409、422 的退出码；
  - `propose`：与生效内容比较（出厂未变的不发、放回出厂版本、删除出厂文件、不重复删除 whiteout、删除覆盖层自己的文件），发送前列出全部操作，
    无终端无 `--yes` 不发请求；带上理由；拒绝的情形（没有域目录、没有差异、标题或理由过长、编码后超过 8 MiB），拒绝时不发请求；
  - 对抗性：指向密钥文件的符号链接、FIFO、本身是符号链接的域目录都被拒绝，不卡住，也不泄露内容。
- 测试（`tests/generation.rs`，真实二进制 + 模拟 `andromedad`）：列表的标记与来源（含缺失的 `tainted`），`--json` 按字节比较；缺少列表键时退出 1；
  `show` 的归类、出厂冲突、检查与条目（含 whiteout）以及标题里的转义序列；差异的净化、缩进与裸数组；对抗性测试：路径里的换行和差异里的 `===` 伪造不出标题，
  CRLF 可见；回滚的计划（文件、软件包、目标的待复核与验证、不评估的说明，`--yes` 下也有）、无终端无 `--yes` 不发请求；
  伪终端上文件列表出现在提示之前，答 `n` 不发请求、答 `y` 才发；当前代际在计划之后变化时不发请求；`--last-good` 与 `--previous` 的目标；拒绝回滚到当前代际；
  不带编号的 `mark-good` 先说明并要求确认（无终端无 `--yes`、或在终端上答“no”都不发请求），不待复核时直接标记；固定、取消固定、标记旧代际。

现状（T10-11 的 `harness describe`，[`cmd/usage.rs`](../../../crates/andromeda-cli/src/cmd/usage.rs)；其余命令属于 T10-13）：按 T08 §4.11 的 `GET /v2/harness` 每项一行（部件、名称、环、域、自代际、来源、说明），
每个单元格先过 `sanitize_line`（说明由 harness 写成）；当前代际作为提示写到 stderr。`--component` 在 CLI 一侧筛选（T08 没有这个查询参数），代际里没有该部件时退出 7 并列出现有部件。
`--json` 原样输出响应体。`andromedad` 还没有接上 `/v2/harness`（T08-4），对真守护进程今天得到 404。

#### 4.6.5 `usage` 与 `audit`

```text
andromeda usage [--by provider|model|session|day] [--since <TIME>] [--session <ID>]
andromeda audit tail [-n <N>] [-f]
andromeda audit query [--since <TIME>] [--until <TIME>] [--kind <GLOB>]… [--principal <P>]
                      [--session <ID>] [--call <ID>] [--change <ID>] [--generation <N>]
                      [--after-seq <N> | --before-seq <N>] [--limit <N>] [--reverse]
andromeda audit verify [--from-seq <N>] [--to-seq <N>] [--file <PATH>]
andromeda audit export <PATH|-> [--format ndjson|csv] [--since <TIME>] [--until <TIME>] [--kind <GLOB>]…
```

`usage` 的字段见 [F05](./F05-budgets-usage.md) 与 T05。审计的过滤项、校验算法、导出格式、脱敏规则见 [F06](./F06-audit-observability.md)。
`<TIME>` 接受 RFC 3339 或相对值 `15m`、`2h`、`3d`。

```console
$ andromeda audit tail -n 4
48236  15:21:07Z  harness   call.authorized   7979a783  execute: cargo test → allow
48237  15:21:07Z  kernel    exec.started      7979a783  cargo test
48238  15:21:39Z  kernel    exec.finished     7979a783  cargo test（exit 0，32.1 s）
48239  15:21:39Z  harness   call.outcome      7979a783  bash：成功

$ andromeda audit verify
审计链：48,239 条（seq 1 → 48239），3 个分段
  ✔ 序号连续   ✔ 哈希链完整   ✔ 链尾与守护进程一致
通过
```

现状（T10-11 的 `audit tail|query` 与 T10-14 的 `audit verify|export`，[`cmd/audit.rs`](../../../crates/andromeda-cli/src/cmd/audit.rs)、[`cmd/chain.rs`](../../../crates/andromeda-cli/src/cmd/chain.rs)；`usage` 另提）：

- 请求按 F06 §3.4 的对照表：`tail -n N`（默认 20，1–1000）不带游标、`limit=N`，倒过来打印，最新的在最后；`tail -f` 从应答的 `tail_seq` 起循环 `after_seq=n`，
  长轮询 25 秒，`n` 取 `next.after_seq`（没有时取本批最大的 `seq`）。连不上或连接在应答前关闭（守护进程重启）当作无变化，按 1、2、5、此后每 10 秒退避重试，`after_seq` 不变，
  所以不漏记录（测试里守护进程丢掉一次长轮询，重试仍带原来的 `after_seq`）；其他错误照常退出。
- `query` 不带游标时按守护进程的降序打印；`--before-seq N` 接着降序翻页（#261 评审后新增）；`--after-seq N` 升序；`--reverse` 发 `after_seq=0`；三者两两互斥。
  每个过滤值都百分号编码进查询串（`--principal 'x&limit=1000'` 加不出参数）。`--session`、`--call`、`--change` 按 F06 §3.4 精确匹配，所以只收完整的 36 字符 ID（大小写不限，发送小写）；
  列表里显示的 8 个字符是用法错误并说明要完整 ID（`--json` 里有），不会悄悄查不到（#261 评审后）。
  `--since`、`--until` 接受 RFC 3339 或 `30s`、`15m`、`2h`、`3d`（多了秒），一律换算成 UTC 的 RFC 3339 再发；RFC 3339 的小数秒保留（`until` 不含端点，丢掉会漏记录）；
  单位按字符切分，`15分` 是用法错误而不是崩溃（#261 评审后）。只取一页，翻页按 #226 定稿的 `next`：
  升序时 `next.after_seq` 是读到的最后一条（不论是否匹配），所以只在整页（`--limit`，缺省 100）或 `scanned_limit_hit` 时提示用它继续；
  降序时 `next.before_seq` 只在可能还有更多时出现，提示用 `--before-seq` 继续；提示都写“可能还有”并提醒保持同样的过滤条件。`scanned_limit_hit` 另有提示；`next` 为 `null` 时不给游标。
  没有匹配时 stdout 为空并提示。提示受 `-q` 压制。`tail -f` 的一次轮询立即返回且没有记录时，至少隔 1 秒再问（守护进程不理 `wait_seconds` 时不至于空转）。
- 每条一行：序号、时间、主体、事件、调用（没有时为会话，再没有为变更）的前 8 位、摘要；有 `data.effect` 时接在摘要后面（`→ allow`）。时间写成 `2026-12-03 15:21:07Z`：
  比上面示例多了日期（审计跨天，§4.4 第 5 条），比 §4.4 的 `HH:MM UTC` 多了秒。每个字段先过 `sanitize_line`，摘要里的转义序列显示为 `\x1b`。
- `--json`：`query` 与不跟随的 `tail` 原样输出响应体；`tail -f` 输出 NDJSON，每行一条记录。
- **`audit verify`**（T10-14，F06 §3.5 的在线与文件两种模式；直接模式是 `rescue audit-verify`，属于 T10-17）：
  - **读取**：在线时对 `POST /v2/audit/export` 发 `{"format":"ndjson"}`（不带 `kinds`），按收到的原始字节逐行校验，内存里只留上一行的哈希。
  - **每条记录**：要能解析为 `AuditRecord` v1，序号接续，`prev` 等于上一行（不含 `\n`）的 sha256。时间倒退、本版本不认识的事件类型只计为警告。
  - **起点**：
    - seq 1 必须接 64 个 `0`，首行给的 `anchor_prev` 不是 64 个 `0` 时报 `header_mismatch`。
    - 起点大于 1 时 `anchored` 为真。按 F06 §3.5，其后的链上必须有一条 `audit.pruned`：`data.through_seq` 等于起点减一，`data.last_hash` 等于第一条记录的 `prev`。确认它的那条记录的序号记在 `anchor_confirmed_by`。
    - 在线校验整份日志时，找不到这条记录就报 `anchor_unconfirmed`（`--to-seq` 在它之前就停下时也一样）。删掉日志开头再重新封装的导出因此不能通过。
    - `--file` 的导出可以是任意一段，起点照实说明（确认与否），不算失败。
  - **导出本身**：首行是版本 1，末行的 `records`、`last_seq`、`last_hash`、`sha256` 与读到的一致，末行之后没有内容。
  - **`chain_verifiable` 为假**（协调者的决定，2026-12-06）：
    - 带 `kinds`：是部分记录（`not_verifiable`），不做链检查；
    - 不带 `kinds`：只可能是范围跨越了隔离（#272）。这时检查做到序号跳过的地方为止，记 `quarantine_crossed`，`quarantine` 里给出两侧的序号，并提示用 `--to-seq <after_seq>` 与 `--from-seq <resume_seq + 1>` 分别校验两侧。
      起点是清理过的（`anchored`）时，前一侧改为 `--from-seq <first_seq + 1> --to-seq <after_seq>`：它的 `audit.pruned` 记录通常写在跳号之后，单独校验前一侧就找不到它。
      提示同时说明跨过跳号的那一步两边都不检查，两侧都通过不等于整份日志通过；最早保留的记录恰好是恢复点时会误报 `anchor_unconfirmed`（T03 §9 第 7 条的已知限制）。
    - 两种情况下，没有覆盖整份导出的检查都显示为“没检查”（`null`、“–”），既不算通过也不算失败（跳号之前发现的问题照样报 ✘），记录照常计数。
    - 首行列出隔离恢复点、让客户端跨过跳号，是 v0.2 之后的后续项（T03 §9 第 7 条）。
  - **链尾**：读完后核对。`GET /v2/audit?after_seq=<last_seq>&limit=1` 有下一条时，它必须是 `last_seq + 1` 且 `prev` 等于 `last_hash`；没有时，`GET /v2/health` 的 `audit.tail_seq`、`tail_hash` 必须等于它们。
    - 其间又写了新记录（健康检查的链尾更靠后）时重查下一条，最多 3 次；3 次后链尾仍在移动，就提示并不核对，而不是报不一致。
    - 健康检查没有给链尾时同样不核对（`tail_matches_daemon: null`）。导出本身有问题时不核对链尾。
  - **`--from-seq N`**：发 `from_seq: N-1`，第 N-1 条只提供起点哈希，不计数，不查它自己的 `prev`。N-1 不在（被清理或隔离）时，按导出自己的起点校验。`--from-seq` 大于 `--to-seq` 是用法错误，不发请求。
  - **`--file`**：读磁盘上的导出（必须是普通文件；以非阻塞方式打开，FIFO 被拒；单行超过 8 MiB 时报错），不发任何请求，不核对链尾。
  - **人读输出**：照上面的示例，另外逐条列出问题（最多 100 条，其余计数）和警告，最后给出链尾的 `seq` 与完整哈希，提醒存到机器之外（F06 §3.5 的缓解办法）。范围里一条记录也没有时，说明什么都没检查，不说“通过”。
  - **退出码**：有问题时退出码 8，stderr 说明问题数。导出中途断开（分块不完整、连接中断）是错误而不是结论：照 `ClientError` 退出（通常 1），不输出“通过”。
  - **`--json`**：输出 F06 §3.5 的形状：`ok`、`records`、`first_seq`、`last_seq`、`anchored`、`checks`、`problems[{code, seq, line, expected, actual}]`、`warnings[{code, count}]`。与 F06 不同或补充之处：
    - 没有 `segments`：导出看不到分段，只有直接模式才有；
    - 多了 `last_hash`、`more_problems`、`anchor_confirmed_by`、`quarantine`；
    - `checks` 的前两项没跑时为 `null`；
    - 问题码在 F06 的 `parse_error`、`seq_duplicate`、`seq_gap`、`chain_broken`、`tail_mismatch`、`anchor_unconfirmed` 之外，多了导出本身的 `bad_header`、`not_verifiable`、`quarantine_crossed`、`header_mismatch`、`incomplete`、`end_mismatch`、`trailing_data`。
- **`audit export <PATH|->`**（T10-14，F06 §3.6）：请求体为 `{"format", "kinds", "since", "until"}`（`--since`、`--until` 的写法同 `query`）。写到 `-`（stdout）或一个新文件。
  - **写入**：
    - 目标已存在时退出码 2，并且不发请求，不为一次失败的导出留下 `audit.exported`。
    - 数据先按到达顺序写进同目录的 `.<名字>.partial-<pid>`：以 0600、`O_EXCL` 新建，不在内存里攒整份，写完 `fsync`。
    - 校验通过后用 `link(2)` 以原名发布（`link` 从不替换已有文件），删掉临时名，再 `fsync` 所在目录。
    - 所以中断、崩溃或被杀时，原名下不会出现不完整的文件：最多留下带 `.partial-` 的临时文件。任何报出的失败（中断、缺末行、末行不符、守护进程拒绝、写盘失败）都会删掉临时文件并说明。
    - 不支持硬链接的文件系统（exFAT、vfat、部分 SMB/FUSE）上发布会失败：导出已经流完、`audit.exported` 已经写了，报错并删掉临时文件，不退回会替换文件的 `rename`。
  - **完整性**：NDJSON 必须以末行结束，末行要与收到的内容一致。CSV 必须以 `export_end` 行结束，该行 `data_json` 里的 `sha256` 必须等于此前全部字节的 sha256；分块完整但缺这一行，同样算不完整。
  - **不写到终端**：stdout 是终端时拒绝写出（退出码 2）：记录里是 harness 与模型的原话，JSON 只转义 C0 控制字符，C1 与双向控制字符照原样输出，CSV 什么都不转义。写到 `-` 时 stdout 只有导出内容，其余提示在 stderr。
  - **输出**：带 `--kind` 时提示这只是部分记录，无法校验链，记录照常计数。写到文件时 stdout 给出条数与序号范围（CSV 给字节数）；`--json` 给 `{path, format, bytes, records, first_seq, last_seq, last_hash}`。
- **测试**：
  - `chain.rs` 的单元测试：
    - 基本情况：完整的链、经 `audit.pruned` 确认的清理起点；
    - 对抗性：
      - 删掉开头再重新封装（在线报 `anchor_unconfirmed`，文件只说明），`audit.pruned` 的序号或哈希不对，seq 1 的首行锚点不是 64 个 `0`；
      - 改动一条（包括重新封装末行后仍然断链）、删掉一条、重复一条、两条调换、首行重复；
      - 末行的 `records`、`last_seq`、`last_hash` 分别错一项，缺末行，末行之后还有内容；
      - 转成 CRLF、非 UTF-8 的行、不能解析的行，不是导出的文件；
    - `chain_verifiable` 为假：部分记录计数但不检查；跨越隔离时只检查到跳号处，跳号前的断链仍报失败；
    - 其他：`--from-seq` 的起点，时钟回拨与新事件类型只计为警告，问题数上限。
  - `tests/audit_verify.rs` 用分块发送导出的模拟 `andromedad` 跑真实二进制：
    - 校验：在线校验与链尾核对，改动后退出 8 并点名，链尾与守护进程不符（健康检查的哈希不同，或下一条接不上），链尾一直在移动时不核对，`--from-seq`/`--to-seq` 的请求体，空范围说明什么都没检查；
    - 失败与跨越：导出断开不算通过，跨越隔离的导出（单独的提示、两项检查显示为没检查、分别校验的命令）；
    - `--file`：不发请求，FIFO、超过 8 MiB 的行被拒；
    - 导出：文件 0600 且逐字节一致，已存在的文件不覆盖也不发请求，四种失败都不留文件；CSV 缺 `export_end` 行、行被截断、`sha256` 不符时都不发布，也不留临时文件；`--kind` 导出到文件时仍计条数；写到 stdout 与拒绝写到终端（伪终端）。
- 尚未：`andromedad` 的路由还没有接上 `/v2/audit` 与 `/v2/audit/export`（#268，叠在 #226、#272 上），对真守护进程今天得到 404（退出 7）。`doctor --footprint` 是 T10-14 的另一部分，另提。

现状（T10-11 的 `usage`，[`cmd/usage.rs`](../../../crates/andromeda-cli/src/cmd/usage.rs)）：

- 按 F05 §3.7：缺省 `--by provider`、`--since` 为今日 00:00 UTC（CLI 自己算好再发），`--since` 与 `audit` 一样接受相对值；`--session` 原样作为查询参数。`--json` 原样输出响应体。
- 人读：首行是窗口起点、会话归属（`unattributed` 写成“未归属（LISA 尚未声明会话）”，`session` 写成“按会话”）与价格表开关；然后是预算表：`day`、`month`、`unattributed_day`、
  `origin_day`（取 `origin`）、`session`（ID 前 8 位）各一行，请求、输入与输出 token、花费写成“已用/上限”，token 有上限时加 8 格的条，用尽的维度另起一列；
  然后是按 `by` 分组的行与合计（列：请求、失败、输入、其中缓存、输出、估算、花费，账本没记的值写 `—`）；末行是各预算的重置时间。数字：请求用千分位，token 取三位有效数字（`1.84M`、`96k`）。
- 与 F05 的示例不同的地方：按会话分组时没有调用、执行墙钟与出网三列（T05 §4.11.4 的行里没有这些维度，它们在会话预算的 `used` 里）；各种分组共用一套列。
- 发布项 48（T05 §4.11.4 的 `unpriced_requests` 与 `partial`）：价格表启用时，行与合计的花费一栏在一个请求都没有价格时写“cost unknown (N unpriced calls)”（中文“花费未知（N 次未定价）”），绝不写 `$0.00`；
  花费只覆盖一部分请求（`partial`）时写“≥ $X (N unpriced calls)”，账本不记录次数时写“unpriced calls not recorded”；全部有价格时就是金额；价格表关闭时仍是 `—`；没有这两个字段的旧守护进程照旧显示金额。
  测试 `tests/views.rs` 的 `unpriced_calls_are_cost_unknown_never_zero`。
- #263 评审后：价格表关闭时预算表的花费一栏写 `—`（与行、合计一致；没人记录过的值不写成 `$0.00`，ADR 0007）；进度条在 `u128` 里算，上限接近 `u64::MAX` 也不溢出；
  `harness describe --component` 在 `--json` 时同样生效（只输出该组件的条目，未知组件退出 7）。谁能调用以守护进程为准（见上表）。
- **按会话的用量**（协调方 2026-12-14 裁定）：v0.2.0 的内核账本不按会话、按小时保存数据，`--by session` 与 `--session` 得到 400 `bad_request`、`details.reason` 为 `per_session_usage_not_recorded`。
  CLI 照实说明：“这个版本的 andromedad 不记录按会话的用量历史，所以 `--by session` 与 `--session` 无法回答；请看 `andromeda usage` 的合计（按服务商、模型或天）”，退出 1（同其他 400，§4.4）；
  `--json` 时同一说明进 stderr 的错误行（`"error":"bad_request"`），stdout 为空。别的 400 照常解释。记录按会话的用量是 v0.2.x 的后续。测试 `tests/views.rs` 的 `per_session_usage_is_said_to_be_unrecorded`。
- 尚未：`andromedad` 还没有接上 `/v2/usage`（随 Track A 的发布项 41 接上），对真守护进程今天得到 404（退出 7）。

#### 4.6.6 `services`、`stop`、`resume`、`session`

```text
andromeda services list
andromeda services restart <NAME>
andromeda stop [--reason <TEXT>]
andromeda resume
andromeda session list
andromeda session show <ID>
andromeda session close <ID>
```

```console
$ andromeda services list
名称     账户      状态     PID   已运行   窗口内重启   内存
lisa     harness   ready    412   2h13m    0            212 MiB
共 1 个被管进程。内部组件：gateway ready · spawner ready · scheduler ready

$ andromeda stop --reason "可疑的外发请求"
紧急停止已启用（15:04:05Z）。agent 身份的进程已终止，lisa 与常驻服务已停止，模型网关拒绝一切请求。
待确认事项在停止期间只能拒绝。恢复：andromeda resume
```

现状（T10-13 的 `session`，[`cmd/session.rs`](../../../crates/andromeda-cli/src/cmd/session.rs)）：

- `session list` 读 `GET /v2/sessions`（operator、host；T03 §10 第 4 条，随 #468 接上），不带查询参数，按应答的顺序（最早的在前）每个打开的会话一行：
  完整的会话 ID（`show`、`close` 用的就是它）、来源（频道带名称，如 `channel:slack`）、模式、污点（`tainted`/`clean`）、父会话（没有为 `—`）、信封的代际、创建与到期时间。
  应答缺的字段显示 `?`，不当作干净或没有（ADR 0007）；每格都经过转义。没有打开的会话时明说；应答里没有 `sessions` 数组时退出 1。`--json` 原样输出应答。
  这是为 G-F2 补上的命令（协调方 2026-12-14：每个操作员可调用的端点都要有命令，T10-20）。测试 `tests/session.rs` 的 `list_shows_the_open_sessions_oldest_first`。
- `session show ID [--calls N]` 读 `GET /v2/sessions/{id}?calls=N`（T03 §4.7–§4.8 的 `FullView`），依次给出：
  - 状态、创建者、来源、模式；创建与到期时间，以及“客户端引用”（`client_ref`）；
  - 继承关系：父会话、子会话、接续自（`predecessor`）、被接续为（`successor`），据此可以看出污点从哪里来、传到哪里；
  - 信封（`envelope_current`）是否仍是当前代际与态势下的；
  - 污点来源，超过上限被丢弃的来源数（`taint.dropped`）也一并给出，所以显示的来源不会被误当成完整列表；
  - 八个预算维度（`uses`、`requests`、`tokens_in`、`tokens_out`、`cost_usd_micros`、`wall_seconds`、`cpu_seconds`、`egress_bytes`）的用量与预算，`null` 预算显示为 `∞`（不限）；
  - 关闭信息；
  - 最近的调用：时间、调用前 8 位、工具、判定、结果、风险与批准编号。
- 按损坏关闭的会话只给第一行。应答里没有 `session` 对象时退出 1。
- 应答缺少的字段显示 `?`，不当作 0、不限或干净（ADR 0007）。例如缺 `taint` 时显示“taint: ?”，缺用量或预算的某一维度时，该维度显示 `?`。
- `session close ID [--message TEXT]`（说明至多 200 个字符，超出为用法错误且不发请求）发 `POST /v2/sessions/{id}/close`，并说明一并关闭了几个子代理会话。
  - 按 T03 的 `CloseAck`，`audit_seq` 为 `null` 表示之前已关闭。这时给出第一次关闭的时间、关闭者与原因。
  - 缺少 `audit_seq` 时明说 andromedad 没有说明是否由这次请求关闭。
- 会话 ID 从审计或待确认事项里取（没有列表端点，§11 第 2 条）。每个字段先过 `sanitize_line`。
- 测试（`tests/session.rs`）：
  - 完整字段的输出，`--json` 按字节比较；
  - 缺字段显示 `?`、损坏的会话、没有 `session` 对象；
  - 关闭时的说明与级联数（单数）、过长说明不发请求，以及重复关闭的时间、关闭者与原因。

`stop` 不提问：它必须一条命令立即生效。`resume` 要求输入确认码。语义见 [F07 §3.9](./F07-recovery-update.md)。

现状（T10-11 的 `services`、`stop`、`resume`，[`cmd/control.rs`](../../../crates/andromeda-cli/src/cmd/control.rs)）：

- `services list` 按 F06 §3.3 的响应体列出名称、账户、状态、PID、已运行、窗口内重启与内存（`uptime_seconds` 写成 `2h12m`，`memory_bytes` 取整到 MiB，缺的值写 `—`），
  末行是被管进程数与内部组件的 `名称 状态`。来自守护进程的每个单元格先过 `sanitize_line`。`--json` 原样输出响应体。
- `services restart <NAME>` 把名字百分号编码成一个路径段：`../../stop-all` 只会变成 `/v2/services/..%2F..%2Fstop-all/restart`（对抗测试）。
- `stop` 不读标准输入、不提问，即使在终端上；结果写 stdout，“待确认事项在停止期间只能拒绝。恢复：`andromeda resume`”是提示，`-q` 压制。
  `--reason` 作为请求体 `{"reason": …}` 发出：可选，至多 256 个字符，记进审计的停止事件（协调会话 2026-12-06 的决定，T04 §4.9 由 Track A 补上）。
  超过 256 个字符的理由不发送，停止照常生效并提示理由未记录；守护进程以 400 拒绝带理由的请求时，CLI 去掉理由再发一次并同样提示。
  这个回退是永久的：停止绝不因为一个可选字段而失败。其他错误照常报告。
- `resume` 先读 `GET /v2/health` 的 `stopped.active`：为 `false` 时不提问，以 `{"unfinished_only": true}` 发请求：补上次恢复没做完的部分（T04 §4.9），这样的请求不解除任何停止，所以两次请求之间来的停止仍在生效（退出 9）。
  做完了就说明没有停止、也没有未做完的恢复；仍没做完退出 1（#527 评审：以前这时不发请求，守护进程说的“再次恢复以重试”从 CLI 做不到）。
  否则在终端上要求输入 4 位确认码：取自 `/dev/urandom`，字符表与 F04 §6.2.3 相同（拒绝采样，没有取模偏差），不区分大小写；提示之前用 `tcflush(TCIFLUSH)` 丢掉已经输入的内容，
  提前敲下的行（或终端应答的字节）不会被当作答案（对抗测试 `input_typed_ahead_is_discarded`，去掉冲刷后该测试失败）。输错或直接回车即取消，退出 1，不重试（§4.10）。
  `--yes` 跳过确认码（§4.4：它对批准无效，`resume` 不是批准）；没有终端又没有 `--yes` 时退出 6，与 `keys rm` 相同。
- 应答按内容判断，不只看状态码（#259 评审后，对齐 #249 的 `details`）：
  - `stop` 收到 200 但 `stopped` 不是 `true` 时退出 1（停止没有生效）；`resume` 收到 200 但 `stopped` 仍为 `true` 时退出 9。
  - 503 时按 `details.stopped` 说明，与错误码无关：`stop` 已生效但有步骤失败时写出何时、由谁、哪些步骤（`details.failures`），退出 1；没有生效时说“没有生效”，退出 1；
    `resume` 没有恢复（仍在停止）退出 9，已恢复但没做完退出 1，原因取应答的 `message`。`--json` 时把错误体（含 `details`）写到 stdout。
  - `services restart` 的名字为空、`.` 或 `..` 时是用法错误，不发请求（百分号编码不处理点号）。`--yes` 的帮助写明它也跳过 `resume` 的确认码。
- `session show|close` 属于 T10-13。

#### 4.6.7 `exec`

```text
andromeda exec [--cwd <DIR>] [--env <K=V|NAME>]… [--network none|gateway_only|allowlist|full]
               [--timeout <SECONDS>] [--profile <NAME>] -- <PROGRAM> [ARGS…]
```

以 `agent` 身份经执行器运行一条命令，子进程的 stdout、stderr 原样透传，退出码透传（§4.4）。
请求体与 NDJSON 事件的定义在 [T06](./T06-executor.md)。`--json` 时把事件流原样输出。
按下 Ctrl-C 时 CLI 发 `POST /v2/exec/{id}/signal`，第二次 Ctrl-C 发 KILL。v0.2 不转发 stdin。

现状（T10-8，[`cmd/exec.rs`](../../../crates/andromeda-cli/src/cmd/exec.rs)）：

- 请求体按 T06 §4.12.1 的 operator 一栏：没有 `session`、`call`，`stdin: "none"`、`tty: false`，没有 `--profile` 时不带 `profile`（取 `[exec].default_profile`）。
  `--cwd` 缺省取当前目录，相对路径按当前目录补全（`andromedad` 再规范化）；程序名带 `/` 又不以 `/` 开头（`./build.sh`）时接在 `cwd` 后面，因为执行器只接受 `PATH` 上的名字或绝对路径，`..` 留给内核解析，与本地一样。
  没有 `--env` 时环境为 `minimal`，有时为 `explicit`，同名取最后一个。`--network` 缺省 `none`。
  `--env NAME`（不带 `=`）从 CLI 自己的环境取值（同 `docker -e NAME`），没设置时是用法错误；`--env K=V` 的值在 CLI 的 argv 里，没有 `hidepid` 时 `/proc/<pid>/cmdline` 谁都能读，
  所以秘密值请用 `--env NAME`（#257 评审后，依 00 §4.4 第 8 条）。审计一侧只记 `env_names`。
  没给的限额按策略的上限去要：`wall_seconds` 为 `u32::MAX`（给了 `--timeout` 就取它，至少 1），`output_bytes` 为 `u64::MAX`，内存、进程数、CPU 时间为 `null`，
  执行器逐项与 `[exec].max`、`[ceiling]` 取小（T06 §4.12.2 第 5 步）。发出之前用 `andromeda_core` 的同一个校验器检查动作（保留的环境变量名、程序名、路径），不合格是用法错误，什么都不发。
- 输出：`stdout`、`stderr` 的块（`data` 或 `data_b64`）按字节原样写出，不转义：这是操作员自己的命令的输出，与在本地运行一样。
  解不开的 `data_b64` 是协议错误，退出 125，不悄悄丢掉（#257 评审后）。
  原样输出意味着命令的输出能向终端发查询（DECRQSS、标题查询），终端的回答会进输入队列；CLI 从不读 stdin，所以 stdin 是终端时，CLI 在每条退出路径上先 `tcflush(TCIFLUSH)` 丢掉没读的输入，
  回答不会在 CLI 退出后被 shell 当成按键（#257 评审后，与 T06-18 的 PTY 客户端同一条规则；代价是命令运行期间提前敲的字也会被丢掉）。
  后台作业（`andromeda exec … &`）不冲刷：从后台进程组冲刷控制终端会收到 SIGTTOU 而停住，还会清掉前台 shell 已敲的字（#257 复审后）。这只是尽力而为：最后时刻发出的查询，其回答可能在冲刷之后才到。
  CLI 自己说的话（截断与落盘位置、非正常结束的原因、启动失败、信号已发出）走消息目录，其中来自守护进程的字段先过 `sanitize_line`。
  `--json` 时 stdout 逐行原样输出事件（`NdjsonStream::next_line` 交出收到的字节，不重新序列化），stderr 不加人读文字。
  截断提示受 `-q` 压制；非正常结束（`timeout`、`oom`、`stopped` 等）与启动失败的说明不受 `-q` 影响。
- 退出码：命令自己的退出码；被信号 n 结束时 128+n（`exit.signal` 按本机的编号）；`spawn_failed` 透传它的 125、126、127。CLI 自己的失败：
  用法错误照 §4.4 退出 2（clap 与上面的本地校验，命令没有发出）；守护进程拒绝（任何非 2xx）退出 126，说明末尾加“命令没有运行”；
  连不上、API 版本不符、应答之前连接关闭退出 125，同样说明没有运行；已被接受之后流中断，或流正常结束却没有 `exit` 事件，退出 125，说明结果未知并给出 exec ID 供查审计（§4.10）；
  stdout 被关闭（接到 `head`）时退出 141，即被 SIGPIPE 杀死的程序的退出码，断开连接让执行器按 `client_disconnected` 杀掉命令。
- 信号：第一次 SIGINT（Ctrl-C）、SIGTERM、SIGHUP 按原名转发（`INT`、`TERM`、`HUP`，`target: "group"`），第二次发 `KILL`，之后继续读到 `exit` 事件，退出码反映实际结局；
  第三次直接断开并以 128+n 退出，执行器杀掉剩下的进程。`accepted` 之前没有可发信号的对象，第一次就断开。
  信号线程只计数，转发由另一个线程发出（#257 评审后）：守护进程卡住、转发要等到应答期限时，第三次 Ctrl-C 仍立即退出；stderr 被关闭（`2>&1 | head -1`）时说明照样不写，信号处理不受影响。
  exec ID 来自守护进程的应答，只有 UUID 的字符（字母、数字、`-`，至多 64 字节）才会被放进 `/v2/exec/{id}/signal` 的路径，`..` 或带 `/`、`%` 的 ID 不会被送回去。
- 测试：[`tests/exec.rs`](../../../crates/andromeda-cli/tests/exec.rs) 对着脚本化的守护进程覆盖：整个请求体逐字段比对、各选项、按字节透传与退出码、`--json` 逐字节、三种信号的转发与 `KILL`、第三次断开、接受之前的信号、
  敌意的 exec ID 不被送回（对抗测试）、五种拒绝（人读与 `--json`）、连不上、三种流中断、启动失败及其文字的转义、各种非正常结束、截断与 `-q`、关闭的 stdout、十种用法错误都不发出请求。
- 测试另有（#257 评审后）：转发被拒时的说明、转发卡住时第三次立即退出、stderr 关闭后信号照常、`--env NAME`、解不开的输出、伪终端上退出时丢掉未读输入。
- 尚未：
  - `andromedad` 的路由由 #270（Track C，T06 的路由）接上；它已有对抗测试 `the_origin_follows_the_caller`：harness 发来的、不带 `session` 与 `call` 的请求（即 `andromeda exec` 的请求体）回 400，
    所以 LISA 运行 `andromeda exec` 不能绕过 T02。合并之前对着真的守护进程得到 404，退出 126。镜像里的端到端测试（操作员身份运行一条命令、harness 身份被拒）归 T17-8 的启动测试，随 #270 合并后补上。
  - `andromeda exec -t`（PTY，带 `/stdin`、`/resize`，退出时恢复终端并 flush）：执行器一侧在 T06-18，客户端在本节之后另开工作项（T10-8 的后续）；v0.2 当前不转发 stdin。
  - `accepted` 之前流就断开时 exec ID 会丢（应答头 `X-Andromeda-Exec-Id` 里其实有）；“去审计里找 exec X”的提示随之没有。读出这个头随客户端的头部接口一起做。
- 约定：用法错误退出 2（与其他命令一致，`--json` 时 `"error":"usage"`），而不是 `env(1)` 的 125，所以与以 2 表示出错的子进程（`grep`、`diff`）撞码；脚本要区分时用 `--json`。
  读得慢的分页（`| less` 停在一页上超过 120 秒）会让执行器按 `client_stall` 断开并结束命令（T06 的策略）。

#### 4.6.8 `gate` 与 `mcp serve`

```text
andromeda gate pre    [--session <ID>] [--wait-seconds <N>]    # PreToolUse
andromeda gate post   [--session <ID>]                          # PostToolUse
andromeda gate prompt [--session <ID>]                          # 提示提交时（会话建立、污点标记）
andromeda mcp serve                                             # stdio 上的 MCP 服务器
```

这三条 `gate` 命令是 LISA 钩子的入口。stdin 的 JSON 形状、到 `CallRequest` 的映射、stdout 的内容都在 [T11](./T11-lisa-integration.md)；
本文只规定外壳行为：

| 项 | 规定 |
|---|---|
| 会话 | `--session` 缺省取 `ANDROMEDA_SESSION`；两者都没有即失败 |
| `pre` 的退出码 | 0 放行；2 阻断。**任何错误都按阻断处理**：连不上、响应不可解析、超时、用法错误 |
| `pre` 遇到 `ask` | 按 F04 §4.1 等待批准：对 `GET /v2/approvals/{id}?wait_seconds=25` 循环，直到有结果或到达 `--wait-seconds`（缺省等到事项过期） |
| stderr | 阻断时写一段给模型看的原因：原因码、说明、待确认事项的 ID 与“去哪里批准” |
| `post` | 上报失败时退出 1 并写 stderr，不静默吞掉 |
| 日志 | 不向 stdout 写任何非协议内容 |

现状（T10-7 与 T11-6 同一个 PR）：`gate` 是隐藏的子命令组，另有 T11 §12 第 4 条的 `gate end`；会话解析按 T11 §4.5.2 第 3 步（`SESSION_ID` 映射）。
`gate` 不读 `--json`、`--lang`：stderr 是写给模型的固定英文文案（T11 §4.5.3），不经消息目录。

`mcp serve` 把 stdin/stdout 交给 T09 提供的阻塞式入口（`andromeda_mcp::serve_with`），并负责它周围的整个进程（T10-10 评审后定案，与 T09 §5 一致）：
`ControlApi` 在 T10 UNIX socket 客户端上的适配器与错误映射、`Config`（令牌列表含 `LISA_WEB_TOKEN`、会话、版本）、panic hook、信号处理。
协议、结果格式与各工具在 `andromeda-mcp` 里，T09-3 至 T09-7 只改那个 crate。日志走 stderr。

现状（T10-10，[`mcp.rs`](../../../crates/andromeda-cli/src/mcp.rs)）：进程在 stdin 关闭后以 0 退出，stdout 只有协议消息。

- `api` 是 T10 UNIX socket 客户端的适配器（`--socket` → `ANDROMEDA_SOCKET` → 缺省路径）。错误映射：`ClientError::is_unreachable()`（socket 不存在、没人监听、
  连接失败——包括权限被拒——或连接超时，都是什么都还没发出去）→ `andromedad_unreachable`，这是服务器唯一会重试的码；`EmptyResponse`、传输中断、流中断、
  响应不可解析 → `internal_error`（请求可能已经送到，不能重试）；读写超时 → `timeout_local`；本地拼不出请求 → `internal_error`；版本不符 → `api_version_mismatch`；
  非 2xx 保留守护进程的状态码、错误码、说明与 `details`。本地失败的说明是写给模型的固定短句（“结果未知，先查状态再决定是否重来”之类），
  不用客户端给操作员的那段文字（其中有 `sudo andromeda rescue`、“Retry”）。
- `Config.tokens` 取本进程的四个网关令牌变量与 `LISA_WEB_TOKEN`（≥ 16 字节）；缺 `LISA_WEB_TOKEN`（或列表为空）时在 stderr 写一条告警，服务照常运行。
  `Config.session` 取非空的 `ANDROMEDA_SESSION`；`ANDROMEDA_LISA_SURFACE=web` 时忽略它并告警（`serve --web` 是多会话进程，不应有它，T11 §4.2.3；#162 评审后）。
- panic hook 只打印 `andromeda mcp serve: internal error at <文件>:<行>; details withheld`，不打印消息：消息可能引用命令输出或令牌，而 stderr 进 `lisa` 的服务日志。
- SIGTERM、SIGINT、SIGHUP：信号线程调用 `Shutdown::cancel_all`（取消在途调用、拒绝新调用，至多等 5 秒），然后以 128 + 信号编号退出；处理器装不上时以 1 退出。
  现状（T09-5）：退出前再调用 `ExecTable::terminate_all`，向执行工具仍在运行、尚未发过 TERM 的进程各发一次 TERM（T09 §4.8）。
- 工具列表即 `andromeda_mcp::tools()`：执行（T09-5）与查询（T09-4）工具；变更与代际工具随 T09-6、T09-7 加入。

#### 4.6.9 `state export` 与 `state import`

```text
andromeda state export <PATH|-> [--include workspace] [--include sessions] [--no-audit]
andromeda state import <PATH|->
andromeda state import --resume
```

两条命令都**离线**运行：要求 root，并且能取得状态卷的单实例锁 `kernel/.lock`（即 `andromedad` 没在运行）。
格式、包含与排除的内容、导入后的行为见 [F07 §5.3](./F07-recovery-update.md)。密钥在 v0.2 里永不导出。

```console
# andromeda state export /backup/andromeda-2026-12-03.tar
andromedad 未运行，已取得状态卷锁。
导出：代际 17 个（当前 17）· 审计 48,240 条 · LISA 配置、技能与记忆
不含：密钥、内核签名密钥、会话、待确认事项、工作区、日志
已写入 /backup/andromeda-2026-12-03.tar，sha256 4be1…9c
```

**现状（T10-18，Track A）**：[`cmd/state.rs`](../../../crates/andromeda-cli/src/cmd/state.rs) 在 [`andromeda-state`](../../../crates/andromeda-state/src/lib.rs) 之上，归档层是自己的严格 pax（[`andromeda-pax`](../../../crates/andromeda-pax/src/lib.rs)，不引入 `tar`）。
- 命令：`state export <PATH|-> [--include sessions] [--include workspace] [--no-audit] [--without-audit]`、`state import <PATH|-> [--without-audit]`、
  `state import --resume`（只完成或撤销一次中断的导入，不读导出包，也不查目标卷；没有可续的就说“nothing to resume”；守护进程的 `import_pending` 指向它）。
  导出写到 PATH 旁的新文件再改名到位，失败时删掉，从不覆盖已有文件，不写到状态卷上；`-` 时导出包写到 stdout、摘要写到 stderr，不能与 `--json` 同用，
  stdout 是终端时像 tar 一样拒绝（2，取锁之前）。
  导入要求输入 `import` 确认（`--yes` 跳过）；没有终端或导出包来自 stdin、又没有 `--yes` 时以 6 拒绝，而且在取锁、续做先前的导入与读导出包之前就拒绝
  （导出包来自 stdin 时提示只能加 `--yes`）；有终端时先校验、显示，再询问，取消则删掉暂存副本。
  目标的 `lisa/` 里有出厂重置或守护进程启动留下的以外的东西时以 6 拒绝（P2 写入的按 `andromeda_lisa::seed_files`、P3 写入的插件与系统技能按 `andromeda_lisa::p3_files` 逐字节比较，
  渲染用部署配置的 `[approvals] call_ttl_seconds` 与本程序版本，输入取自 `andromeda_lisa::P3Inputs`，与守护进程的 `DriftGuard::new` 同一处；按类给个数，不列文件名，`--yes` 越不过），
  插件是另一个版本渲染的（`plugins/andromeda/.lisa-plugin/plugin.json` 的 `version` 不是本程序的）时以 6 拒绝并说明卷升级时没有重置、提示 `sudo andromeda rescue factory-reset --level lisa`（#424 评审），
  能命名的几类在取锁之前就拒绝，卷上什么都不变（#424 评审，协调方的裁定）。
  有中断的导入时在取锁之前就以 6 提示先 `--resume`，不查 `lisa/`（那时的 `lisa/` 可能已是导出包的）；`rescue factory-reset` 这时也以 6 拒绝并给出同样的提示；
  查不出有没有中断的导入时以 1 拒绝。之后的顺序是取锁、续做（只在取锁前后之间刚出现的中断导入才会遇到；它完成了那次导入时，这次的导出包不再导入，6）、查目标卷。
  `[accounts] workspace_group` 解析不到组时拒绝（1），不拿内核账户的组顶替。
  `[approvals] call_ttl_seconds` 按守护进程的同一个检查（`andromeda_lisa::check_call_ttl_seconds`，60–3600 的整数）读：不合格的（超出范围、负数、不是整数）在取锁与读导出包之前以 1 拒绝，
  不拿默认值顶替（#424 评审）；导出与 `--resume` 不渲染，不受它影响。
- 内容、校验与导入规则见 [F07 §5.3](./F07-recovery-update.md)：导出按描述符读、从不跟随链接；`state.exported` 与 `state.imported` 先写（`--without-audit` 时改写到 `logs/rescue.log`）；
  导入全程持有 `kernel/.lock`，暂存、全部校验通过、再查完能事先知道的一切（工作区为空、没有要挪开的挂载点、目标目录与暂存目录在同一个文件系统）之后才追加审计（每次导入只写一次），
  按 journal 到位；移动失败时逐步撤回、目标卷回到导入之前；暂存目录改名 `….done` 之后的同步失败时如实说导入已到位、最后一步可能经不起崩溃，提示检查磁盘后 `--resume`，不撤回（#424 评审）；
  这种“已到位、最后一步没做完”（同步失败或 `….done` 删不掉）是 `StateError::Unfinished`，消息以“not finished:”/“尚未完成：”开头，不说“refused”（#450 评审：导入已经完成，不是被拒）；中途中断时 `--resume` 完成或撤销，journal 读不了时拒绝并保留暂存目录；暂存期间守护进程以 `import_pending` 拒绝启动；导入的当前代际置“待复核”。
  导出时 LISA 文件与工作区里的链接（符号链接、硬链接、特殊文件）跳过并按 `link` 类计数，`kernel/` 与代际仓里的仍让导出拒绝；工作区里其他人可写的那一位不导出，导入时有这一位的拒绝。
- **密钥**：v0.2 永不导出 `kernel/secrets/`、`kernel/keys/`，也永不导出 LISA 的凭据与配对文件（T11 §4.12.1 的清单，`lisa/` 与每个 `users/*/` 下，没有包含它们的选项），
  `EXPORT.json` 只记密钥名，输出按类给略去的个数、不列路径。代际内容原样导出，`channels.json`、`mcp.json` 里的字面密钥靠变更流程的密钥扫描（T08 校验，启发式）挡在仓外。
  `--include workspace` 时输出提醒：工作区原样导出，里面可能有任何东西，包括凭据。
- 输出：每行出自消息目录（中英两份，golden 锁定），来自卷或导出包的文本先净化；`--json` 时 stdout 只有一个对象，与人读的形式同一份回答。
- 退出码：0；1 运行或读写失败、确认被拒、工作区的组解析不到；2 用法（`-` 与 `--json` 同用、输出在状态卷上、导出包与 `--resume` 同给）；4 不是 root；
  6 拒绝（锁被持有并给出 PID、目标卷有历史、`lisa/` 正在使用、导入或迁移未完成、续做完成了先前的导入、需要确认而没有终端、输出已存在）；
  7 找不到（导出包不存在、从未启动过的卷没有可导出的）；8 校验未通过（导出包被改、版本、格式或 schema 更新）。
- 测试：`andromeda-state` 的 `tests/state.rs`（往返、凭据、每种篡改、版本、有历史的目标、出厂与从未启动的目标、中断后重跑；#424 评审之后：非空工作区与没有 `kernel/` 的导出包在记录之前处理、
  放置中途失败时逐步撤回、旧 `lisa/` 留到完成、正在使用的 `lisa/` 什么都不动就拒绝、未跟踪的 LISA 文件、读不了的 journal 保留、记录只写一次、解包的边界与空间、链接跳过计数、工作区不可被他人写；
  每个拒绝都做过变异检查），`tests/state_root.rs`（真 root 与不同账户：属主，挂载点与跨挂载的目标目录在记录之前拒绝，后两者需要 CAP_SYS_ADMIN），
  `andromeda-cli` 的 `tests/state.rs`（经二进制的往返、`--json`、各退出码、无终端时的确认、`lisa/` 正在使用时连 `--yes` 也拒绝且卷不变、`--resume`、
  非默认的 `call_ttl_seconds` 用到渲染上、不合格的拒绝而不顶替），`andromeda-pax` 的单元测试（每种拒绝一个）与 `tests/fuzz_smoke.rs`，以及 `fuzz/` 下的 cargo-fuzz 目标与种子语料。

#### 4.6.10 `task` 与被移除的命令

`task` 的六条子命令（`create-inspection`、`list`、`show`、`evaluate`、`record-outcome`、`transition`）原样保留，
对应同一个 socket 上的 `/v1/tasks…`。变化只有目标的选择：

| 给出的参数 | v0.1（现状） | v0.2 |
|---|---|---|
| 都没给 | 报错，要求二选一 | 连 `andromedad` 的 UNIX socket |
| `--state-dir` | 进程内打开本地 store | 不变（开发用途） |
| `--connect <URL>` | 回环 TCP + 令牌文件 | 不变，但只有部署配置开启了 `legacy_tasks_tcp` 才连得上 |

v0.1 “没有默认”的规则是为了防止 CLI 悄悄打开一个不是守护进程那份的 store；v0.2 的默认就是守护进程，这个顾虑不再成立。
stderr 的目标横幅保留，写明连的是哪个 socket、被识别成了哪个主体。

现状（T10-9，[`main.rs`](../../../crates/andromeda-cli/src/main.rs)）：两个参数都没给时连 `--socket`（`ANDROMEDA_SOCKET`，缺省为控制 socket）。先问一次 `GET /v2/whoami`，
横幅写成 `andromeda task: reading andromedad at <socket> as <主体>`；随后的请求与 `--connect` 完全相同（同一个 `TaskApi`：同样的路径、请求体与 `?events=`），
失败沿用 §4.4 的退出码与说明（拒绝 4、连不上 3）。`--auth-token-file` 只对 `--connect` 有意义：没给 `--connect` 时报错且不发任何请求（socket 按 UID 识别调用者，不用令牌）。
目标参数自相矛盾（同时给 `--connect` 与 `--state-dir`，或单给 `--auth-token-file`）是用法错误，退出 2（#276 评审后；v0.1 是 1）。`--connect` 的帮助写明它是 v0.1 的回环 TCP 监听口、只在打开 `legacy_tasks_tcp` 时可连。
`--events` 对守护进程（socket 或 `--connect`）都可用，只有本地 store 拒绝。`hardware probe` 已由 `doctor --probe` 接替，只剩占位（见 §4.6.2 现状）。
测试：`tests/task.rs`（真实二进制 + UNIX socket 上的模拟 `andromedad`）覆盖默认目标与横幅、`show --events` 与 `transition` 的请求、退出码 4 与 3、令牌文件被拒。

| v0.1 命令 | v0.2 | 原因 |
|---|---|---|
| `hardware probe` | 移除，由 `doctor --probe` 接替 | 探测部分演进为环境探测（[路线图 §2.2](../04-roadmap.md)、T07） |
| `hardware diagnose` | 移除 | 驱动绑定诊断只对实体机桌面有意义 |
| `hardware check`、`keygen`、`sign` | 移除 | HCM 分级与认证归档（[路线图 §2.1](../04-roadmap.md)） |
| `migration scan` | 移除 | `andromeda-migration` 归档 |

被移除的命令在 v0.2.x 里保留隐藏的占位：运行时打印“该命令已随桌面路线归档，见 `legacy/desktop` 分支”，退出码 2；有接替者的（`hardware probe`）改为说出接替者。v0.3 删除占位。

#### 4.6.11 `completions` 与 `version`

`andromeda completions bash|zsh|fish` 把补全脚本写到 stdout，用 `clap_complete` 生成（新依赖，MIT 或 Apache-2.0）。
镜像构建时生成并安装到各 shell 的标准目录（T12）。只补全子命令与参数，不做 ID 的动态补全。
现状（T10-19）：[`cmd/completions.rs`](../../../crates/andromeda-cli/src/cmd/completions.rs)，`clap_complete` 钉在 `=4.6.12`（MIT 或 Apache-2.0，锁文件只多它一个包）。
生成前按 `--help` 的口径逐层去掉隐藏的子命令（`gate`、`lisa-shim`，归档的 `migration` 与 `hardware check|diagnose|keygen|sign`）：`clap_complete` 自己在三种 shell 里都会把它们列出来。
`mcp` 有文档，不隐藏，照常补全。其余一概保留：全部参数（隐藏参数也留着，免得冲突或参数组指向已删的参数；生成器自己不列隐藏参数）、参数组、别名与影响补全的设置；`help` 子命令由剩下的命令重新生成。
单元测试 `people_complete_what_help_shows` 遍历整棵命令树，核对没有隐藏的子命令、可见的命令、参数、别名与参数组一个不少。只链接 bash、zsh、fish 三个生成器（`clap_complete::aot`），不带 Elvish 与 PowerShell。
脚本不是 JSON，`--json` 对它不起作用。
只接受 `bash`、`zsh`、`fish`，其余是用法错误（退出 2）。测试在 [`tests/completions.rs`](../../../crates/andromeda-cli/tests/completions.rs)；bash 与 zsh 载入生成的脚本已手工核对。
镜像一侧由 `test_linux_image.py` 的 `test_completions_are_installed_for_each_shell` 核对三个文件的位置、0644 与内容。
`stage-andromeda.sh` 原有的探测钩子随之装上三个文件（T12 §4.4 的文件表）。目录是 Debian 的；FreeBSD 的位置（`/usr/local/share/...`）随 T15。
`andromeda version [--json]` 输出 CLI 版本、构建提交、目标三元组；连得上时附带守护进程版本。
现状（T10-3）：目标三元组由 `build.rs` 记录；构建提交取构建时的环境变量 `ANDROMEDA_BUILD_COMMIT`（T17 的发布流水线设置），没有则为 `unknown`；
守护进程版本取 `GET /v2/health` 的 `version` 字段，连不上时照常以 0 退出。`--json` 形状：`{"cli_version","build_commit","target","daemon_version"}`。
`whoami` 的人读输出为 `operator (uid 1001, listener control)` 一行。

#### 4.6.12 `chat`

```text
andromeda chat          与 LISA 对话的入口：检查能不能连，告诉你在宿主上运行什么
andromeda chat pipe     把一个连接转接到 LISA Web（标准输入输出），给宿主上的转发程序用
```

LISA Web 只在机器内部监听 `127.0.0.1:5757`（T11 §4.11），`docker run -p` 发布不到容器的回环。所以由宿主上的转发程序为每个连接运行一次 `chat pipe`，与 F08 §3.2 的 `desktop pipe` 同一个办法：

```sh
socat TCP-LISTEN:5757,bind=127.0.0.1,reuseaddr,fork EXEC:'docker exec -i andromeda andromeda chat pipe'
```

然后在宿主的浏览器里打开 `http://127.0.0.1:5757/`。本地端口可以换：LISA 只看 `Host` 的名字是不是回环，不看端口。

实现在 [`cmd/chat.rs`](../../../crates/andromeda-cli/src/cmd/chat.rs)：

- **不改变的**：容器内没有新的监听端口，LISA 的监听地址不变，不读任何 key 或令牌（包括 `lisa_web_token`）。目标写死，没有参数、环境变量或配置能改（不是通用转发）。LISA 之后的模型请求照常经网关，命令照常经策略门与执行器。
- **谁能用**：由 `andromedad` 按 socket 的对端凭据决定，在连 LISA 之前：`GET /v2/services` 对 `agent` 与 `lisa` 回 403、对不认识的账户回 401（端点表，§4.3 的解释），`GET /v2/whoami` 还须是 `operator`（viewer 与 host 也读得到服务列表）。都退出 4。CLI 不自己判断调用者是谁。
- **这不是挡住 `agent` 的那道墙**。命令以调用者自己的身份连接，没有 setuid 或代为连接的进程，所以谁都没有因此到达原来到不了的端口；`agent` 完全可以不用这条命令、自己去连 5757，挡住它的是内核：`NET_ADMIN` 时 nft 按 UID 拒绝，否则 Landlock（ABI ≥ 4）对执行器启动的进程只放行 7780（T06 §4.9，`G-S1/q3`）。
  两者都没有时姿态报告 `lisa_web_loopback_trusted`、`doctor` 失败，这条命令既不造成也不修补它。
- **连的确实是 LISA**：`lisa` 没在监听时，`agent` 也能绑定 5757，等操作员连上来套他的话。所以连接前后各读一次 `/proc/net/tcp`：恰好监听 `127.0.0.1:5757` 的 socket 必须属于 `andromedad` 所报告的 `lisa` 进程的账户（`/proc/<pid>/status`），而且前后是同一个 inode，在此之前一个字节都不转。读不到或读不懂按“不是”处理（ADR 0007），所以在没有 `/proc` 的平台上总是拒绝。
- **状态**：紧急停止中退出 9 并说明何时、谁停的（只有 `stopped.active` 明确为 `false` 才继续）；`lisa` 不是 `ready` 退出 1，带上状态与原因（`lisa_not_ready`）；另有 `lisa_unverified`、`lisa_unreachable`、`lisa_connection_lost`，都是 1；连不上 `andromedad` 退出 3；标准输入或输出是终端（`docker exec -it`）退出 2。所有说明都在 stderr，stdout 只有 LISA 的字节。
  紧急停止会结束 LISA，已有的连接随之断开。
- **转接**：逐块读，读到就写并冲刷，不按行缓冲（事件流）；没有读写超时（安静几小时的对话不会被切断）；输入结束只关闭朝 LISA 的方向，继续送完回答；LISA 关闭即结束，哪怕输入还开着；客户端不再读不算失败。
- **`andromeda chat`** 做同样的检查（包括连一次），然后打印上面的命令、要打开的地址、谁还能用这个端口、批准在哪里做。`--json` 为 `{"address","ready"}`。
- 测试：`src/cmd/chat.rs` 用临时端口与自造的 `/proc`：十种不该连接的回答、十四种“不是 LISA 的端口”、连接前后换了 socket、两个方向同时各 8 MiB 加半关闭、三种结束方式、经真实标准输入输出的事件流（无换行、安静一段之后）；目标等于 `andromeda_lisa::launch::PORT`。
  [`tests/chat.rs`](../../../crates/andromeda-cli/tests/chat.rs) 对着模拟的 `andromedad` 运行二进制：六种拒绝的退出码、说明与先后问了什么，终端，任何别的参数都是用法错误。
- **真容器**：启动测试的 `CHAT` 项（T12 §6.2）在两个架构的镜像上，像转发程序那样为每个连接运行一次 `docker exec -i … andromeda chat pipe`：取回 LISA 的首页、外来 `Host` 被拒（403）、断开后不留进程、`agent` 与 `lisa` 退出 4。**还没有跑过的**是宿主上的 `socat` 加浏览器，步骤见[安装与首次使用](../../development/install-and-first-use.md)。

**剩余风险**（转发开着的时候）：

1. 宿主上任何能连 `127.0.0.1:<端口>` 的用户或程序都成为 LISA 的机主：能驱动对话、点 LISA 界面里的批准。它批准不了 Andromeda 的事项（那要操作员身份），也读不到 key。多人共用的宿主上不要转发；用完就停。
2. Docker Desktop 与 Colima 上，别的容器可能经 `host.docker.internal` 一类的名字连到宿主回环。Andromeda 自己的 `agent` 经执行器只能连 7780，`andromedad` 的出网代理也拒绝本地目标，所以这条路只对别的容器有意义（以及姿态已降级时）。
3. 浏览器里的其他网页：LISA 自己拒绝非回环的 `Host`（DNS 重绑定）与跨站请求，Andromeda 不另设防。
4. 打开转接不留审计记录；之后 LISA 做了什么照常有。

彻底的办法不在 CLI 里：LISA 给机主级加令牌或 UNIX socket（L1/L4），或由 `andromedad` 在控制 socket 上提供这条转接（按端点表决定主体，并记审计）。

### 4.7 console TUI

#### 运行条件

- 启动时调用 `GET /v2/whoami`，**不是 `operator` 就不启动**，并按 §4.3 说明原因。
- stdin 与 stdout 必须是 TTY；`TERM=dumb` 时拒绝。
- 环境里有 `ANDROMEDA_SESSION`，或进程祖先链里出现 `lisa`、`agent` 身份的进程（Linux 上读 `/proc/<pid>/status`），
  拒绝启动并提示“这是 agent 的工作环境，不要在这里做批准”。内核一侧的对应检查见 F04 §6.2。
- `andromeda console --viewer`：连 `viewer.sock`，任何身份可用，只有只读的各屏，没有任何决定类按键。
  这是图形桌面里的终端能看到的形态。

#### crate 选型（提案）

`ratatui` + `crossterm`，都是 MIT。理由：纯 Rust、不需要 terminfo 数据库、Linux 与 FreeBSD 都可用。
代价：锁文件新增一批包（现状 158 个，两者目前都不在其中），需要过 `cargo deny`；二进制体积会增加，
目标值是整个 `andromeda` release 二进制不超过 6 MB（现状 2.8 MB 是不含 TUI 的实测）。
TUI 放在 cargo feature `console` 之后（默认开启），空间敏感的平台可以关掉。**不使用鼠标捕获。**

#### 屏幕

顶栏与标签栏在所有屏上相同：

```text
 Andromeda console · operator alice · 代际 17 · disposable/full/enforced · ● 运行中       15:21:44Z
 [1 待确认 2]  2 任务   3 审计   4 预算   5 代际   6 服务   7 紧急停止                 ? 帮助  q 退出
```

**1 待确认（列表）**

```text
   ID        种类    风险  污点  剩余     会话      摘要
 ▸ 0b6f2c1e  call    L3    是    08:41    7979a783  git push origin main
   5d21aa07  change  L3    否    23:58h   7979a783  新增工具 repo_digest（含可执行内容）

 最近处理
   a41c9f03  call    L3    否    已拒绝   7979a783  curl -X POST https://hooks.example.net/…   15:02Z

 Enter 详情   d 拒绝   Space 标记   D 拒绝已标记   / 过滤   h 显示已处理
```

**待确认详情（调用）**

```text
 待确认 0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11                         pending · 剩余 08:39
 call · L3 · 会话 7979a783（interactive）· 代际 17
 污点  是 —— web https://example.com/post（15:01:12Z）
 ─────────────────────────────────────────────────────────────────────────────────────────
 harness 自述（不可信）  git push origin main
 内核解析出的动作
   1  execute  /usr/bin/git push origin main
               cwd /workspace/repo · env minimal · network allowlist · 限时 120 s
   2  network  github.com:443
 原因   needs_confirmation：出网目标 github.com:443 不在白名单内
 范围   once | session（本会话内允许访问 github.com:443）
 摘要   sha256 9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1
 ─────────────────────────────────────────────────────────────── 已到末尾 ─────────────────
 a 批准一次   s 本会话内允许   d 拒绝   x 原始 JSON   Esc 返回
```

**待确认详情（变更，带差异）**

```text
 待确认 5d21aa07-…                                                   pending · 剩余 23:57h
 change 3b0e77aa · L3 · 提出者 harness（会话 7979a783）· 基于代际 17
 归类   ring2 · 方向 neutral · 可执行 是 · 新增出网 无 · 新增密钥引用 无 · 软件包 无
 影响   重启：无    自检：tool.selftest:repo_digest
 文件   + andromeda:tools/repo_digest/tool.toml   612 B
        + andromeda:tools/repo_digest/repo-digest 20.0 KiB  0755  二进制 sha256 77ab…
 ─────────────────────────────────────────────────────────────────────────────────────────
 --- /dev/null
 +++ b/tools/repo_digest/tool.toml
 @@ -0,0 +1,14 @@
 +schema = 1
 +name = "repo_digest"
 +[requires]
 +network = []
 ───────────────────────────────────────────── 第 1–9 行，共 31 行 · PgDn 继续 ──────────────
 （读到末尾后才能批准）   d 拒绝   Tab 切换文件   Esc 返回
```

**2 任务**（`GET /v1/tasks` 的摘要）

```text
   任务      状态                修订  动作  事件  更新时间   意图
 ▸ 4c1d9e20  running             7     3     12    15:20Z     Inspect /workspace/repo
   b83f6a11  awaiting_approval   2     1     3     14:02Z     Publish release notes
 Enter 详情（最近 50 条事件）   c 取消（转 cancelling）
```

**3 审计**

```text
 跟随 ● · 过滤 kind=call.*,approval.*
 48236  15:21:07Z  harness   call.authorized     7979a783  execute: cargo test → allow
 48231  15:20:52Z  operator  approval.decided    7979a783  0b6f2c1e approve（once）
 48229  15:12:11Z  harness   approval.requested  7979a783  0b6f2c1e git push origin main
 f 跟随开关   / 过滤   Enter 记录详情   g/G 首尾
```

**4 预算**（`GET /v2/usage`，字段见 F05）

```text
 范围          请求        输入 token           输出 token          花费
 今日合计      212/2000    1.84M/10M ██░░░░░░   96k/1M █░░░░░░░    $3.12/$20.00
 会话 7979a783 41/200      402k/2M   ██░░░░░░   18k/200k █░░░░░░░  —
 按服务商：anthropic 198 次 · openrouter 14 次（失败 14）
```

**5 代际**

```text
   代际  时间        来源                        验证   标记
 ▸*17    12-03 15:20 change 5d21aa07（harness）  通过   待复核
   16    12-03 11:02 change 91c04e2b（operator） 通过   已固定
   15    12-02 09:14 change 3e7a10fd（harness）  通过   良好
 Enter 详情   = 与当前对比   R 回滚到此   p 固定/取消   m 标记良好（并清除待复核）
```

**6 服务**

```text
   名称    账户     状态     PID   已运行  窗口内重启  内存      最近退出
 ▸ lisa    harness  ready    412   2h13m   0           212 MiB   13:07Z exit 1
 内部：gateway ready 127.0.0.1:7780 · spawner ready · scheduler ready
 R 重启所选   l 查看日志尾部
```

**7 紧急停止**

```text
 状态：● 运行中
 紧急停止会：终止全部 agent 身份的进程；停止 lisa 与常驻服务；模型网关拒绝一切请求；暂停日程。
 不会：删除任何数据、回滚代际、撤销已发出的外部请求。停止状态跨重启保持。

 S 立即停止（再按一次 S 确认）        已停止时：U 恢复（输入确认码）
```

#### 按键

| 范围 | 键 | 作用 |
|---|---|---|
| 全局 | `1`–`7`、`Tab`/`Shift-Tab` | 切换标签 |
| 全局 | `j`/`k`、`↑`/`↓`、`g`/`G`、`PgUp`/`PgDn` | 移动 |
| 全局 | `Enter`、`Esc` | 进入详情、返回 |
| 全局 | `r`、`/`、`?`、`q` | 立即刷新、过滤、帮助、退出 |
| 详情 | `a`、`s`、`d` | 批准一次、本会话内允许、拒绝。`a` 与 `s` 在内容读到末尾之前无效，之后要输入确认码 |
| 列表 | `Space`、`D` | 标记、批量拒绝。**没有批量批准键**（F04 §3.4） |

#### 刷新模型

| 数据 | 方式 | 周期 |
|---|---|---|
| 待确认 | 专用线程长轮询 `GET /v2/approvals?state=pending&since_rev=<n>&wait_seconds=25` | 有变化即返回 |
| 顶栏（健康、停止状态、待确认数） | `GET /v2/health` | 5 秒 |
| 当前可见的标签 | 轮询对应端点 | 2 秒 |
| 审计（标签可见且处于跟随时） | 长轮询 `GET /v2/audit?after_seq=<n>&wait_seconds=25` | 有新记录即返回 |
| 不可见的标签 | 不请求 | — |

主线程只做输入与绘制；最多三个轮询线程经 `std::sync::mpsc` 把结果送回。不引入异步运行时。
重绘由事件驱动（数据变化、按键、窗口尺寸变化）；只有待确认屏为了倒计时每秒重绘一次。
连接中断时顶栏显示“连接中断，重试中”，按 1、2、5、10 秒退避，不自行退出。

**现状（T10-15）**：[`src/console/`](../../../crates/andromeda-cli/src/console/mod.rs)（`app.rs` 状态与按键，`poll.rs` 轮询线程，`ui.rs` 绘制），
单元测试在 [`console/tests.rs`](../../../crates/andromeda-cli/src/console/tests.rs)（按键与应答进、命令与 ratatui `TestBackend` 画出的文字出；包括窄终端、父进程链、分页与快照），二进制级测试在 [`tests/console.rs`](../../../crates/andromeda-cli/tests/console.rs)。

- **运行条件**按上文的顺序，先于碰终端：`ANDROMEDA_SESSION`；祖先链（Linux 读 `/proc/<pid>/status`，至多 64 层；harness 与 tool 账户名取部署配置 `ANDROMEDA_CONFIG` 的 `[accounts]`，缺省 `lisa`、`agent`，uid 取自 `/etc/passwd`）；stdin 与 stdout 是终端；`TERM` 不是 `dumb`；最后才问 `GET /v2/whoami`。
  agent 环境与非 operator 退出 4，没有终端退出 2。终端由 `Restore` 守卫恢复（退出、出错与 panic 都经过它）。
- **轮询**：待确认线程先取一次，再按响应的 `rev` 长轮询（`wait_seconds=25`）；答 404 时显示“这个 andromedad 还不提供 /v2/approvals”，每 10 秒再试。
  健康线程每 5 秒一次。失败按 1、2、5、10 秒退避，顶栏显示“连接中断，重试中”。主线程每秒至少重绘一次，倒计时因此是活的。
- **列表**：
  - Enter 取 `GET /v2/approvals/{id}` 的完整事项，因为列表项没有 `subject` 与 `details`（F04 §5.4），所以从不凭列表里的那份做决定。
  - `d` 拒绝所选；Space 标记，`D` 拒绝已标记。拒绝回传列表里的 `digest`（F04 §5.4 为此保留），不需要 `subject`。**没有批量批准键**，测试逐个按过 `a`、`s`、`A`、`S`。
  - `/` 按 ID、种类、摘要、会话、风险过滤，不分大小写；`h` 显示最近处理，即 `GET /v2/approvals?state=all&limit=20` 里不是 `pending` 的前 5 条；`r` 立即刷新；`?` 帮助。
- **详情**：
  - 正文是 `approvals show` 的各行，渲染相同。变更再列出摘要绑定的 `proposer`、`base_generation`、`classification`（规范 JSON 原样，一个字段不漏），以及 `effects`、`warnings`；原因读 `details.why`（变更）或 `details.reasons`（调用）。之后接 `details.files` 里的每个文件：标题、统一差异（或二进制的大小与摘要）、截断标注。`Tab` 跳到下一个文件，`x` 切换原始 JSON。
  - 每次重绘都按当时的时间重建正文，详情里的剩余时间是活的；再按正文宽度换行：非 ASCII 字符按两列计，换出的行只会比屏幕窄、不会被边缘截断。窗口宽度变了，或某一行换出的行数变了（行首位置移动），就重新换行，已读的标记作废。
  - `a` 与 `s` 只在换行后的**每一行**都上过屏之后有效，也就是逐页翻过；`G`、`Tab` 跳过的行不算（F04 §3.2 第 1、3 条：长命令的尾巴、变更的每个文件都要看到）。宽度变了要重新翻，读原始 JSON 不算。还要求事项提供该范围，并输入随机确认码：输错不发送，生成不了码就不能批准，没有固定的后备码。
  - 发送前在本地核对摘要，与 `approvals approve` 走同一条路（`approvals::checked`）：调用重算 `call_subject`；变更用 harness 自己的 `DigestInput`（#427）从 `details` 重算（F04 §3.2 第 5 条要求两个界面都重算）。
    打开待确认的变更时，还像 `approvals approve` 一样对照 `andromedad` 的变更记录与一次新的预览（`approvals::live_change`），正文显示的是这次预览；对不上时照样显示并可以拒绝，但不能批准，状态行说明原因（`a_change_that_did_not_check_out_is_never_approved`；经 console 自己的打开路径、对着模拟的 `andromedad`：`opening_a_change_checks_it_against_andromedads_record_and_preview`，打开时不核对的改动会让它失败；同一个测试也核对差异被截断的变更翻完了也不能批准、可以拒绝）。文件之前有一行说明差异由 `andromedad` 绘出、摘要按 sha256 绑定每个文件的内容。
  - 决定体带 `"surface": "console"`。结果，以及失败时与 `approvals` 相同的说明（`decision_failed`），显示在状态行。事项在别处被决定后，打开的详情变为不可决定；只有翻完全部分页的列表才算数。`s` 只在事项提供会话范围时出现在按键提示里。
- **终端加固**（F04 §6.2.1）：
  - 运行期间去掉终端设备的组和其他用户写权限（等价于 `mesg n`），退出时恢复。改不了时（例如 `su` 之后终端属于别人）在状态行说明后照常运行，关卡仍是内核一侧的 F04 §6.2.2。
  - 确认码提示出现之前，丢掉预先键入的输入：`tcflush(TCIFLUSH)`，并清空 crossterm 的事件队列。
  - 启用 bracketed paste，提示中收到粘贴就取消提示。
  - panic 时先恢复终端再打印消息；SIGTERM、SIGHUP、SIGINT 先恢复终端，再以 128 + 信号编号退出。
- **待确认列表读全**：每页 200 条，按 `next_before_rev` 翻页合并（至多 16 页，再多就标为不完整），中途失败算连接中断，不当作更短的列表。标签上的数取 `counts.pending`。
  健康线程与待确认线程的“连接中断”各自清除，一个线程的正常回答不会盖掉另一个的失败，所以顶栏不闪。
- **快照**：`golden/console/{list,call,change}.en.txt`，按固定的时间画出。
- **未做**：打开与决定仍在 UI 线程上进行，andromedad 挂住时屏幕最多冻 30 秒（客户端超时）。客户端的祖先检查读不了 `/proc` 时不拦，只看 real uid；真正的关卡是内核一侧的 F04 §6.2.2。
- **其余各屏（T10-16）**：[`console/screens.rs`](../../../crates/andromeda-cli/src/console/screens.rs)。第三个轮询线程只问当前可见的屏，每 2 秒一次；审计屏在跟随时按 `after_seq` 长轮询（`wait_seconds=25`），不跟随时不再请求；第 1、7 屏没有自己的路由。
  每个路由答 404 时都在该屏说明“这个 andromedad 还不提供 <路由>”，不当作空；答别的错误时在该屏显示状态码与错误码，连接没断，顶栏不报中断。切换到有路由的屏时主线程立即取一次，不等第三个线程（审计长轮询最多占住它 25 秒）。
  - **2 任务**：`GET /v1/tasks`；Enter 看 `GET /v1/tasks/{id}?events=50`；andromedad 读不了的任务记录（`warnings`）照实说出条数，不说“没有任务”；`c` 按 v1 生命周期取消（`running`、`verifying` 转 `cancelling`，`awaiting_approval`、`ready` 转 `cancelled`，其余说明不能取消），带看到的 `expected_revision`，回车确认。
  - **3 审计**：`GET /v2/audit`，先取最新 100 条，之后跟随；每条 `seq` 只留一份，新的在上，至多 1000 条。`f` 切换跟随；`/` 的过滤交给 andromedad（`kind=`，可写 `call.*` 这样的模式，逗号分隔的多项各成一个 `kind=`，F06 §3.4），过滤一变就从最新的记录重新开始，按旧过滤取回的页丢弃。Enter 看整条记录。
  - **4 预算**：`GET /v2/usage` 的 `budgets` 画成“已用/上限 ██░░”，用尽时注明维度；没有价格表（`pricing_enabled` 为假）时花费显示“—”而不是 $0.00（F05-A8），有花费上限时画成“已用/上限”；`rows` 按服务商汇总，失败数单列。
  - **5 代际**：`GET /v2/generations?limit=50`，标出当前、良好、已固定，以及待复核（`tainted` 为真，T08 §4.9：通过观察期也保留，只有人标记良好才清除）。Enter 看 `GET /v2/generations/{n}`，`=` 看与当前的差异（`/{current}/diff/{n}`，按变更详情的文件格式换行显示）。`R` 回滚到此（`POST /v2/generations/rollback {"to": n}`）要输入确认码；`p` 固定或取消固定、`m` 标记良好要回车确认。
  - **6 服务**：`GET /v2/services` 与内部组件；`R` 重启所选（`POST /v2/services/{name}/restart`）要输入确认码；`l` 说明 andromedad 还不提供服务日志。名字为空或全是 `.` 的服务不发请求。
  - **7 紧急停止**：状态只取健康应答的 `stopped.active`；还没有健康应答、或健康请求正在失败时显示“尚不知道”，既不停止也不恢复（不看顶栏，顶栏混着其他线程的中断）。`S` 按两次才停（`POST /v2/stop-all`），按别的键取消；已停止时 `U` 输入确认码后恢复（`POST /v2/resume`）；没有停止时 `U` 不要确认码，只补上次恢复没做完的部分（`unfinished_only`，§4.6.6）。两者都要回答里的 `stopped` 与所求一致才算成功，否则说明没有确认。在不合适的状态下说明原因，不发请求。
  - 每个动作之后立即刷新健康与当前屏。屏上的详情与正文一样按宽度换行。要输入确认码的提示同样遵守 F04 §6.2.1（先丢掉预先键入的输入，粘贴即取消），生成不了码就不打开提示。
  - 测试：`screens_ask_only_for_what_they_show`、`the_audit_screen_follows_and_filters`、`a_task_is_cancelled_by_its_lifecycle`、`generations_roll_back_only_with_the_code`、`the_stop_takes_two_presses_and_the_resume_a_code`、`the_budget_screen_and_routes_not_served`，快照 `golden/console/{tasks,audit,budget,generations,services,stop}.en.txt`。
  - `--viewer` 按 T10 §8 属 v0.3，不在这里。
- **crate**：`ratatui` 0.30.2（`default-features = false, features = ["crossterm"]`）与 `crossterm` 0.29.0，都用 `=` 钉住，放在 feature `console` 之后（默认开启）。
  锁文件新增 46 个包，许可证都在 `deny.toml` 的允许列表内；镜像的许可声明（`images/linux/scripts/about.toml`）为 foldhash 加了 `Zlib`；`cargo auditable` 记下、但没有启用的 feature 不会编进去的 11 个 crate（ratatui 的 `palette`、ratatui-widgets 的 `calendar`、kasuari 的 `portable-atomic`）按名列入 `rust-unlinked.txt`。signal-hook 0.3 与 0.4 并存，`multiple-versions = "warn"`。release 二进制实测（macOS arm64，2026-12-12）5.07 MiB，关掉 `console` 是 4.61 MiB，目标不超过 6 MB（上文的 2.8 MB 是更早的实测）。

### 4.8 rescue

`andromeda rescue` 不依赖 LISA，也不依赖 `andromedad`。它按下面的顺序判断模式：

```text
1. 不是 root → 只允许 rescue status（经 socket 的只读诊断），其余拒绝，退出码 4
2. GET /v2/health（2 秒超时）
   ├─ 有应答 → 在线模式：每一步走端点，相当于把普通命令串成向导
   └─ 无应答 → 非阻塞地申请 kernel/.lock（T04 启动序列第 3 步的单实例锁）
        ├─ 拿到 → 直接模式：持锁直到退出。此时 andromedad 若被拉起会因拿不到锁而退出
        └─ 拿不到 → andromedad 进程还在但不应答：打印 pid 文件里的 PID，提示先停掉它。不提供强行继续的开关
```

直接模式以 root 取得状态卷锁，再以内核账户读写状态卷（`kernel/` 是 `0700 andromeda`，root 在内核账户控制的目录里按路径操作会被链接引走；只有 `fix-perms` 与 `factory-reset --level all` 以 root 经描述符操作，见下面的现状）。能力存储上的步骤（`rollback`、`reset-routes`、`factory-reset --level harness|lisa`）在一个先设好补充组再降为内核账户的线程上运行，补充组只有 `harness` 账户的组（`VolumeLock::as_owner_with_groups`），因为对齐与清理 LISA 树要改组、删 `lisa` 的文件；T08 的离线入口以 root 调用会失败即拒绝。它链接 T03 与 T08 的离线接口，不重新实现存储格式。

```text
# andromeda rescue
Andromeda rescue · 直接模式（andromedad 未运行，已持有状态卷锁）
状态卷 /var/lib/andromeda · schema 2（本程序支持 1–2）· 剩余空间 41.2 GiB
当前代际 17（未标记良好）· 最近已知良好 15 · 紧急停止 否 · 安全模式 是
最近一次故障：2026-12-03 15:40:11Z  lisa 在 300 秒内退出 5 次（exit 1）

  1) 查看诊断详情（只读）
  2) 回滚到最近已知良好代际 15
  3) 把模型服务商与路由重置为出厂内容（保留密钥）
  4) 检查并修复状态卷权限
  5) 校验审计链
  6) 清除紧急停止标志
  7) 清除安全模式标记
  8) 从迁移前备份还原
  9) 出厂重置…
  q) 退出并释放锁
选择:
```

每一步的非交互形式与两种模式下的做法：

| 命令 | 直接模式 | 在线模式 | 改动状态 |
|---|---|---|---|
| `rescue status [--json]` | 读 `VERSION`、`generations/{current,good}`、`kernel/stopped` 与 `kernel/stopped.resuming`（任一存在即为紧急停止）、安全模式标记、`kernel/` 权限、磁盘余量、日志尾部、最后 20 条审计；运行 `andromedad --check` | 读各 GET 端点 | 否 |
| `rescue rollback (--last-good \| --to <N>)` | T08 离线回滚：生成来源为 `rollback` 的新代际、物化、对齐 LISA 域、切换指针。**不跑验证，不动软件包**，留待下次启动 | `POST /v2/generations/rollback` | 是 |
| `rescue reset-routes` | 生成一个新代际，把 `models/providers.toml` 与 `models/routes.toml` 换成出厂层的内容 | operator 提交等价的变更，T02 允许时应用，由守护进程验证（T02 要求批准时变更留着待批准，打印 `andromeda approvals approve <审批 id>` 与 `andromeda change apply <变更 id>`、退出 6，并指出直接模式；发布事项 35 之前曾暂时撤回）；与直接模式不同，两处覆盖条目留着、等于今天的出厂内容（见第三部分现状）。出厂层没有默认路由时，换回出厂路由就是去掉默认路由（`removes_default_route`，T02 §4.10 第 8 行一律要批准，#472）：变更像其他待批准的变更一样留着，批准后 `change apply`，或改用直接模式 | 是 |
| `rescue fix-perms [--dry-run]` | 按 [00 §3.3](./00-conventions.md) 的表逐项比对 `kernel/` 的属主与权限，先列出将要做的修改，确认后执行（现状见下） | 不适用（守护进程在跑说明权限没问题） | 是 |
| `rescue audit-verify [--sessions]` | 直接读 `kernel/audit/` 校验（F06 §3.5）；`--sessions` 另校验全部会话日志（T03 §4.3.5） | 同样直接读（只读，守护进程在写时也安全） | 否 |
| `rescue clear-stop` | 删除 `kernel/stopped` 与 `kernel/stopped.resuming`（两者都在或只剩一个都删；中途断开时重跑即可） | `POST /v2/resume` | 是 |
| `rescue clear-safe-mode` | 删除安全模式标记（F07 §5.1） | 重启标记扣住的那个服务（`/v2/health` 的 `safe_mode.service`；#311 只在重启它时结束安全模式） | 是 |
| `rescue restore-backup [<NAME>]` | 见 F07 §4.5 | 不适用 | 是 |
| `rescue factory-reset --level harness\|lisa\|all [--keep-workspace]` | 见 F07 §3.8 | `harness` 级可在线；其余要求先停守护进程 | 是 |

规则：

- 紧急停止的标志有两个文件：`resume` 先把 `kernel/stopped` 改名为 `kernel/stopped.resuming`，写完 `resume` 审计记录后再删掉它（T04-8，`andromeda-daemon` 的 `stop::resuming_path`）。
  恢复被打断时只剩 `.resuming`，下次启动仍按停止处理，所以 `rescue status` 把任一文件存在都报告为“紧急停止：是”，`rescue clear-stop` 两个都删。
- 每个会改动状态的步骤开始前，先向审计追加一条 `rescue.invoked`
  （`principal` 记 `operator`，`data` 为 `{"mode":"direct","action":"rollback","args":{…},"uid":0,"sudo_user":"alice"}`），
  用 T03 的离线追加接口，保持哈希链连续。审计写不进去时该步骤不执行；`--without-audit` 可强制继续，
  并把同样的内容写到 `logs/rescue.log`。
- rescue 从不读取或显示密钥，不删除审计，不修改 `/usr/lib/andromeda` 与 `/etc/andromeda`，不以 `lisa` 或 `agent` 身份启动任何进程。
- 直接模式不负责拉起 `andromedad`。退出时按环境打印下一步：容器里是“重启容器，或让 `andromeda-init` 重新拉起”，
  VM 里是 `systemctl start andromedad`。

**现状（T10-17 第一部分，[`cmd/rescue/`](../../../crates/andromeda-cli/src/cmd/rescue/mod.rs)，依赖 T03-15 的 `audit_offline`）**：
- **已有的步骤**：`rescue status [--json]`、`rescue audit-verify [--sessions]`、`rescue clear-stop [--without-audit]`、`rescue clear-safe-mode [--without-audit]`；不带子命令等于 `status`。
  `fix-perms`、`restore-backup` 与 `factory-reset` 见下面第二部分，`rollback`、`reset-routes` 与直接模式的 `factory-reset --level harness|lisa` 见第三部分；交互菜单随后续部分。
- **模式判定**按上面的顺序：
  - 不是 root 时只有经 socket 的 `status`；守护进程不应答时也拒绝（退出 4）。
  - `GET /v2/health` 2 秒内有应答 → 在线模式：`status` 显示健康状态的一行，`clear-stop` 即 `andromeda resume`，
    `clear-safe-mode` 重启健康状态里 `safe_mode.service` 点名的服务（不在安全模式时什么都不做；开着却说不出服务时让操作员在直接模式里清除；
    健康状态根本没说是否在安全模式时不当作“没有可清除的”，拒绝并什么都不改，退出 1）。
  - 没有应答 → 以 root 经 T03-15 的 `VolumeLock::take` 非阻塞地取 `kernel/.lock`（不跟随链接，取到后写入自己的 pid）：
    - 被占 → 打印锁文件里的 pid，退出 3，没有强行继续的开关；
    - 锁文件不存在 → 仍是直接模式，`status` 与 `audit-verify` 照常只读，改动状态的步骤拒绝，**不创建**它（以 root 创建的锁文件 `andromedad` 打不开，起不来）。
- **状态卷的位置**取部署配置（`ANDROMEDA_CONFIG`，否则安装布局的 `andromedad.toml`）的 `[paths]`，没有文件时用布局缺省值；配置里只读 `[paths]` 与 `[accounts] kernel`。
- **以内核账户操作状态卷，从不以 root**（#319 评审）：状态卷的目录归内核账户，root 在那里按路径操作会被它放的链接引到任何地方。
  - 有锁时，状态卷上的每一步都经 `VolumeLock::as_owner` 运行：在一个先放弃附加组、再把组与用户永久降到 `kernel/` 属主（内核账户）的作用域线程上，
    主线程保持 root（Linux 的凭据按线程；非 Linux 的 root 拒绝）。`OfflineAudit` 也只认这个账户。
  - 没有锁可借时（在线的 `audit-verify`、没有锁文件或没有 `kernel/` 的卷），只读的那几步以同样的方式降到 `[accounts] kernel`（缺省 `andromeda`，uid 与主组取自 `/etc/passwd`）。
    两者的目标可能不同：`as_owner` 降到 `kernel/` 的属主，这里降到配置的账户；二者不一致说明属主坏了，那是 `fix-perms` 的事，只读的这几步照样只能读那个账户读得到的。
  - `[accounts] kernel` 是 root 时拒绝（否则等于不降权）；`kernel/` 归 root 时 `VolumeLock` 拒绝，报错指向 `rescue fix-perms`（`andromedad` 从不以 root 运行）。
  - 只有锁本身与 `status` 的 `andromedad --check` 以 root 进行，且在降权之前。
  - 链接最多只能把 rescue 引到这个账户本来就能写的地方。测试 `as_root_rescue_works_as_the_kernel_account`（只在 root 下运行）：
    卷属 `nobody`，活动审计分段换成指向 root 文件（末尾没有换行，以 root 打开会被当成残尾截掉）的链接，`logs/` 换成指向 root 目录的链接，
    `clear-stop` 带不带 `--without-audit` 都什么也写不进去、root 的文件原样；`kernel/` 归 root 与 `[accounts] kernel = "root"` 都被拒绝。
- **锁**：`VolumeLock` 一直持有到退出；改动状态的步骤在它之下经 `OfflineAudit::open(&lock, …)` 追加 `rescue.invoked`，不再交接。
  没有锁文件时标题写“从没在这里启动过：没有锁”。
- **`status`（直接模式，只读）**：
  - `VERSION` 与剩余空间；
  - `generations/{current,good}`；
  - 紧急停止（`stopped` 或 `stopped.resuming` 任一存在）；
  - 安全模式标记与它扣住的服务（标记在但读不了也算安全模式，与 #311 一致）；
  - `kernel/` 的属主与权限；
  - `logs/startup-failure.json`；
  - 最近 20 条审计记录（最新两个分段各自的最后 1 MiB，不跟随链接、只读普通文件）；
  - 以 root 运行时另有 `andromedad --check`（与 `doctor` 的离线分支共用）。
- **`audit-verify`**：两种模式都以内核账户直接读 `kernel/audit/`（T03 `verify_all`，只读，守护进程在写时也安全）；完整 → 退出 0，不完整 → 退出 8。
  - **`--sessions`**（发布项 21，T03 §4.3.5、T03-19）：链之后再以内核账户读 `kernel/keys/signing.key` 推出内核的验证密钥（`kernel_keyring`，只返回公钥），用 `verify_session_logs` 从创世起校验每个打开与关闭的会话日志（链、折叠、每个信封与授权的签名），同样只读。
    人读输出先给链的那一行（完整时），再给“会话日志：N 个会话、R 条记录”与损坏的个数，每个损坏的会话一行：会话 ID、稳定码（`chain_break`、`seq_gap`、`invalid_record`、`unreadable_line`、`fold_error`、`missing_log`、`set_aside`、`unreadable`、`signature_invalid`）与它的说明；
    之后是只供参考、不算发现的几行：以不完整记录结尾的日志（正在写入，或启动恢复会截掉的残尾）、缺少的调用索引文件个数（调用索引出现之前就关闭的会话不计）、与日志不符的调用索引文件（会话、块、应有与实有的 ID 个数，数不出时为 `null`；日志仍然完好）。
    两者都只说明情况：打开的会话在下次启动或查找回退到整条扫描时重写这些文件，已关闭的会话从不重写，不对应任何块的多余文件也从不删除（T03 §4.3.5，#457 审查）。
    `--json` 在原有的链字段（链不完整时为 `{"intact": false, "error": …}`）之外加 `sessions`：T03 的 `SessionsVerifyReport` 原样（`sessions`、`records`、`intact`、`broken[]`、`torn_tails[]`、`sidecars_missing`、`index_mismatches[]`）；读不了内核密钥或列不出会话目录时 `sessions` 为 `{"intact": false, "error": …}`，链字段照样给出。
    链先报告、先判定，与会话日志的结果无关：链不完整 → 退出 8，报链的错误，读不了内核密钥或列不出会话目录时把它作为原因（`caused by:`、`--json` 的 `causes`）附上（#457 审查）；
    链完整时：读不了内核密钥或列不出会话目录 → 退出 1，不把任何日志当作已校验；有会话日志不完整 → 退出 8。
    损坏码的名称与两种语言的说明对 `BrokenLogCode` 穷举匹配（新增一个码，不补上就编译不过；单元测试 `every_broken_log_code_is_named_and_explained`）。
    测试 `audit_verify_sessions_checks_every_session_log`（没有会话时完好；一个日志的非 JSON 行后还有记录为 `unreadable_line`、关闭会话只有检查点为 `missing_log`，退出 8 并逐个点名；`--json` 的报告；卷上除锁文件外不变；没有内核密钥时退出 1；）、`a_broken_chain_comes_first_whatever_the_session_logs_say`（链断时不论有没有密钥都退出 8、报链的错误，有密钥时仍报告会话日志，没有时密钥缺失作为原因，`--json` 两边的结果都在）、`online_audit_verify_sessions_reads_the_logs_directly`（在线模式同样直接读、校验，不向守护进程发任何 POST）与单元测试 `session_lines_name_every_finding`（损坏、残尾、缺少与不符的索引文件各一行）。
    在线的 `audit verify --sessions` 拒绝并指向这里（退出 2）是 T10-14（#281）的后续项，见 §7 T10-14 一行。
- **`rescue.invoked`**：
  - 改动前经 `OfflineAudit` 追加并同步，`data` 为 `{"mode":"direct","action":…,"args":{"without_audit":…},"uid":…,"sudo_user":…}`，打开审计时对断链一律拒绝、不隔离。
    `uid` 是启动 rescue 的真实 uid（降权之前取得，容器里是 0），不是执行这一步的内核账户。
    打开审计时按启动第 6 步修复的东西记进 `data.recovered`（`audit_truncated_bytes` 与 `audit_pruned_leftovers`，T03 §4.7.4）：下次启动看到的已是干净的日志，只有这里留下记录；
    `--without-audit` 时同样写进 `logs/rescue.log`。测试 `a_torn_tail_rescue_cuts_is_recorded`。
  - 写不进去时那一步不做（退出 1）。
  - `--without-audit` 照样做：在锁下进行，并把同样的记录（附上写不进去的原因）追加到 `logs/rescue.log`。
  - 没有可清除的时候什么都不写。
- **测试**：[`tests/rescue.rs`](../../../crates/andromeda-cli/tests/rescue.rs)，在临时状态卷上，debug 构建以 `ANDROMEDA_TEST_RESCUE_AS_ROOT=1` 代替 root（本身是 root 时不起作用）。
  CI 的 `executor-docker` 作业经 [`run-root-tests-docker.sh`](../../../tests/ci/run-root-tests-docker.sh) 在默认容器里以 root 再跑一遍（连同 T03-15 的 `audit_offline` 测试），
  这时卷交给 `nobody`、配置写 `[accounts] kernel = "nobody"`，rescue 真的以 root 启动、以 `nobody` 操作。覆盖：
  - 直接模式的 `status` 与 `--json`；
  - 清除前先审计，链仍通过校验，重跑时什么都不写；
  - 审计写不进去时拒绝，`--without-audit` 写 `rescue.log`；
  - `audit-verify` 的完整与被改；
  - 锁被占（报出 pid）；
  - 锁文件缺失时不创建；
  - 非 root 只能经守护进程看 `status`；
  - 在线 `clear-safe-mode` 重启扣住的服务，健康状态不说是否在安全模式时拒绝。
- **属主与链接**：
  - 状态卷上新建的文件（`audit/` 下的、`logs/rescue.log`）都由内核账户创建，所以 rescue 之后 `andromedad` 不会碰到打不开的文件。
  - 读取状态卷里的小文件（`VERSION`、代际指针、标记、`startup-failure.json`）与写 `logs/rescue.log` 仍不跟随链接、只认普通文件：
    链接会把别处的内容当成卷上的显示出来，FIFO 会让 `status` 卡住。测试 `links_in_the_volume_are_not_followed`、`what_cannot_be_read_is_not_taken_as_absent`。
- **已知缺口**：直接模式的审计设置除 `on_broken_chain` 外用缺省值（分段大小、时长），不读部署配置的 `[audit]`。

**现状（T10-17 第二部分之一：`rescue fix-perms [--dry-run] [--without-audit]`，[`cmd/rescue/perms.rs`](../../../crates/andromeda-cli/src/cmd/rescue/perms.rs)）**：
- **改什么**：把 `kernel/` 恢复成 `andromedad` 启动第 3 步接受的样子：每一项属内核账户（`[accounts] kernel`），目录至多 0700、文件至多 0600，更严的保持不变。
  符号链接、FIFO、socket、设备以及**有别的名字的普通文件（硬链接，`st_nlink ≠ 1`）**只报告（“不动”，请手工删除不该在的），从不跟随、从不打开、也从不改属主与权限：
  `ln /etc/shadow kernel/x`（`protected_hardlinks` 关闭时，或卷与 `/etc` 同一文件系统）不会让 root 把它交给内核账户（#323 评审）。在线模式下没有要修的（守护进程在跑说明它自己的检查通过了）。
  留下了这类项时退出 1 并说明（`PermsRefusedLeft`），不再报“没有要修的”：第 3 步拒绝链接与特殊文件；它不查链接数（`cp -al` 这类快照会留下硬链接），有别的名字的文件留给操作员判断。
- **唯一仍以 root 运行的步骤**（要改属主），所以**不按路径到达任何东西**：
  - 卷根与 `kernel/` 以 `O_NOFOLLOW|O_DIRECTORY` 打开；
  - 遍历时每一项都相对父目录的描述符：先 `fstatat(AT_SYMLINK_NOFOLLOW)` 读类型（设备不会被打开），再以 `O_NOFOLLOW` 打开，核对打开的 inode 与列出时的一致；
  - 改动一律经这个描述符（`fchown`、`fchmod`）。列出之后被换成链接的项在打开时被拒（“检查期间变了”）。
- **流程**：先列出全部改动（`--dry-run` 到此为止）；没有终端时需要 `--yes`（退出 6），有终端时询问 `[y/N]`；
  然后经 `VolumeLock::as_owner`（锁由模式判定时取得，持有到退出）以内核账户追加 `rescue.invoked`（`action` 为 `fix-perms`），主线程保持 root 才动手。
  审计写不进去时（属主坏了正是常见原因：`kernel/` 归 root 时 `as_owner` 直接拒绝）用 `--without-audit`：`logs/rescue.log` 经描述符到达，记录里附上写不进去的原因；
  已有的必须是内核账户自己、没有别的名字的普通文件，否则拒绝、什么都不写；没有时以 `O_EXCL` 新建再交给内核账户。
  没有锁文件时拒绝（与其他改动状态的步骤一样）。
- **测试**（`tests/rescue.rs`）：
  - 先列出、无终端要 `--yes`、确认后先审计再改，重跑没有要修的；
  - 链接与 FIFO 只报告、不跟随、不打开（不会卡住）；
  - 在线模式什么都不做；
  - root 下（容器）把 root 留下的文件交还内核账户，而链接指向的 root 文件属主不变；`rescue.invoked` 的 `uid` 是 0（启动者）；
    `kernel/` 本身归 root 时不带 `--without-audit` 拒绝、什么都不改，带上则修好它，`logs/rescue.log` 归内核账户，之后 `status` 又能以内核账户运行；
    硬链接到 root 文件的 `kernel/hard` 与 `logs/rescue.log` 都被拒绝，root 的文件内容、属主、权限不变（去掉检查时这个测试失败）。

**现状（T10-17 第二部分之二：`rescue restore-backup [<NAME>] [--without-audit]`，[`cmd/rescue/restore.rs`](../../../crates/andromeda-cli/src/cmd/rescue/restore.rs)）**：
- **条件**：只在直接模式（在线时退出 6，请先停掉 andromedad；没有锁文件时拒绝），在模式判定时取得的 `VolumeLock` 下、经 `VolumeLock::as_owner` 以内核账户运行（同第一部分）。
- **流程**按 F07 §4.5：
  1. 列出 `migrations/backup/*/manifest.json`（`from → to`、迁移名、提交时间、创建它的版本、文件数）与未完成的迁移（journal 停在 `prepare`、`commit` 或 `undo`）；
     两者都没有时说明只能用升级前的 `state export`，退出 4。`journal.json` 读不了、解析不了或写着本版不认识的阶段（更新的版本写的）时不当作“没有”（ADR 0007），
     以 `journal_unreadable` 拒绝（退出 1）。
  2. `NAME` 缺省为 `VERSION − 1`。
  3. 有终端时要求输入 `restore`，没有终端时需要 `--yes`（退出 6）。
  4. 追加 `rescue.invoked`（`action` 为 `restore_backup`，`args` 带当前 `VERSION` 与目标）。
  5. 调 T03 的 `restore_backup`：它逐级校验后才动手，中断后重跑同一命令即可。
  6. 打印下一步：用支持该 schema 的镜像启动，用更新的镜像启动会再次迁移。
- **偏差**：F07 的第 2 步校验在第 3 步确认之前；这里校验在 `restore_backup` 里、审计之后，所以被拒的还原也有一条 `rescue.invoked`，什么都不改。
  **后续**：T03 提供只校验、不改动的入口后，把校验移到确认之前（#326 评审）。
  失败的说明（`RestoreFailed`）不再一律说“没有还原”：被拒的什么都没改，做到一半停下的再运行同一条命令即继续。
- **测试** `restore_backup_undoes_a_migration_audited_first`：用一个测试迁移把卷从 1 迁到 2，然后：
  - 没有终端时要 `--yes`；
  - 先审计再还原，`VERSION` 回到 1、旧文件回到原位；
  - 没有可撤销的时退出 4；
  - `restore_backup_refuses_what_it_cannot_trust`：备份与清单不符时以 `restore_refused` 拒绝、`VERSION` 与迁移后的文件都不变；`journal.json` 坏了是 `journal_unreadable` 而不是“从未迁移”；
    停在 `commit` 的迁移被列出；在线时退出 6。
  root 下（容器作业）卷与备份都交给内核账户 `nobody`，还原以它运行。本版没有出货的迁移（`MIGRATIONS` 为空），所以实际卷上暂时没有可撤销的。

**现状（T10-17 第二部分之三：`rescue factory-reset --level harness|lisa|all [--keep-workspace] [--without-audit]`，[`cmd/rescue/reset.rs`](../../../crates/andromeda-cli/src/cmd/rescue/reset.rs)）**：
- **`all`，只在直接模式**（F07 §3.8）：先列出要清空的位置与保留的东西，有终端时要求输入 `factory-reset`，没有终端时需要 `--yes`（退出 6）。
  - 清空：工作区（`--keep-workspace` 时保留）、另设位置的 `cache/`，卷内的 `cache/`、`lisa/`、`logs/`（保留 `rescue.log`）、`harness`（视图链接）、`harness.d/`、`generations/`，最后 `kernel/`（保留 `audit/` 与 `.lock`）；
    `VERSION` 不动。目录本身留下、清空里面（工作区常是挂载点）。下次启动等同首次启动。
  - 先以内核账户追加 `rescue.invoked`（`action` 为 `factory_reset`，`args` 带 `level`、`keep_workspace` 与要清空的路径），写不进去时同其他步骤（`--without-audit` 写 `logs/rescue.log`，经描述符、拒绝硬链接）。
  - 删除跨越各个账户的文件，所以与 `fix-perms` 一样以 root 进行、只经描述符：每个根以 `O_DIRECTORY|O_NOFOLLOW` 打开，下面每一项先 `fstatat` 不跟随链接看类型，
    目录相对父目录以 `O_NOFOLLOW` 打开并核对 inode，再用父目录上的 `unlinkat` 删除：链接删掉的是它自己，从不是目标。
    另一个文件系统上的目录与挂载点不进入，列为“留下”：挂载点在打开的描述符上判断（`statx(AT_EMPTY_PATH)` 的 `MOUNT_ROOT`），内核不报告时（5.8 之前）查 `/proc/self/mountinfo`，
    两者都说不清时**也留下**（ADR 0007：不知道不等于不是挂载点）——同一文件系统上的绑定挂载（`-v /home/u/code:/workspace/code`）设备号相同，只能这样认出来。嵌套超过 256 层的同样留下。
    哪一项删不掉都记为“留下”并附原因，其余照删；有留下的项时最后以退出码 1 结束（卷还不是首次启动的样子）。删除是幂等的，中断后重跑即可完成。
  - **工作区与另设的 `cache/` 由配置点名**，在列出要清空的项之前各找一次、此后只经描述符操作（`place`）：那里是目录就用它；是链接就只读一次，
    只有工作区的链接、它和它所在的目录都属 root（或调用者）、且恰好指向 `$ANDROMEDA_HOME/workspace`（单卷布局的 `/workspace`）时才跟随，
    随后从卷根的描述符以不跟随链接的方式打开 `workspace` 清空，链接保留。**从不按路径解析**：`$ANDROMEDA_HOME` 属内核账户，它能把 `workspace` 换成指向 `/etc` 的链接（#342 复审）；
    指向别处的链接、被换掉的 `$ANDROMEDA_HOME/workspace`、别人可能放的链接、另设 `cache/` 处的链接（属 root 的也一样）都不跟随，列为留下并附原因；这些原因在确认提示之前就列出。
    `rescue.invoked` 的 `args.delete` 与屏幕上列出的是找到的真正位置。Linux 以外没有挂载信息可依，root 运行 `all` 时以 `ResetNeedsLinux` 拒绝（FreeBSD 的做法由 T15 提供）。卷内的链接（`harness`、被换成链接的 `lisa/`）删掉链接本身，从不碰它指向的东西。
- **`harness`**：在线时 `[y/N]`（或 `--yes`）后 `POST /v2/generations/rollback {"to": 1}`（守护进程还没有这条路由时回 404，说明后退出 7，`ResetRollbackNotServed`）；直接模式是回滚到第 1 代，**`lisa`** 只在直接模式，两者见第三部分。
  在线时 `lisa` 与 `all` 退出 6。`--keep-workspace` 与 `all` 以外的级别同用时提示后忽略。
- **测试**（`tests/rescue.rs`）：`factory_reset_all_leaves_the_audit_log_and_version`（无终端要 `--yes`；先审计再清空；只剩审计、`.lock`、`VERSION` 与 `rescue.log`；链仍通过；重跑删除 0 项）、
  `factory_reset_keeps_the_workspace_and_never_follows_a_link`（`--keep-workspace`；`generations/` 与 `logs/` 里指向卷外的链接被删除而目标不动）、
  `factory_reset_levels_online`（在线 `all` 退出 6，`harness` 发出请求体为 `{"to":1}` 的回滚）、
  `factory_reset_empties_the_real_workspace_behind_its_link`（单卷布局：真正的工作区连同 `.home/` 与点文件清空，链接保留）、
  `factory_reset_trusts_nothing_it_meets`（审计写不进去时拒绝；`kernel/x/audit` 不算保留的 `kernel/audit`；换成链接的 `lisa` 删链接不删目标；FIFO 与 socket 不打开就删）、
  `factory_reset_follows_the_workspace_link_only_to_its_place`（指向别处的链接、被换成指向 `/etc` 的 `$ANDROMEDA_HOME/workspace` 都留下、退出 1，目标原样，其余照清、`kernel/` 最后）、
  `factory_reset_leaves_a_link_it_cannot_trust`（属内核账户的链接即使指对也不跟随；需要 root）、
  `factory_reset_without_audit_keeps_its_record`（审计拒绝时 `--without-audit` 照做，记录写进保留的 `logs/rescue.log`）、
  `factory_reset_harness_online_needs_the_rollback_route`（在线遇 404 什么都不改，退出 7）；单元测试 `a_mount_point_is_known_or_unknown_never_guessed`、`a_directory_nothing_can_place_is_left`（说不清是不是挂载点的目录不进入、留下）、
  `factory_reset_leaves_a_bind_mount_alone`（同一文件系统上的绑定挂载不进入、列为留下、退出 1，挂载的目录原样；需要 root 与 `CAP_SYS_ADMIN`，由 `run-root-tests-docker.sh` 的 `ANDROMEDA_DOCKER_SYS_ADMIN=1` 作业运行；把挂载判断换成“永远不是”时它失败）。

**现状（T10-17 第三部分，[`cmd/rescue/store.rs`](../../../crates/andromeda-cli/src/cmd/rescue/store.rs)，依赖 T08 的 `apply::rescue`）**：能力存储上的步骤。
- **命令**：`rescue rollback (--last-good | --to <N>)`（两者恰好给一个，`--to` 至少为 1）、`rescue reset-routes`，以及直接模式的 `factory-reset --level harness`（回滚到第 1 代）与 `--level lisa`；都可加 `--without-audit`。
- **直接模式**：先以 root 不跟随链接读出 `kernel/` 与 `LISA_HOME` 的组，此后都在以内核账户、补充组只有 `LISA_HOME` 的组的线程上进行（见上）。
  - 先列出将要做的并确认：`rollback` 与 `reset-routes` 是 `[y/N]`（提示里给出当前代际与目标），`harness` 同在线，`lisa` 要输入 `lisa`（提示里给出保留的受跟踪路径数）；没有终端时需要 `--yes`（退出 6）。
    `--last-good` 读 `generations/good`，没有时退出 6，什么都不做，连 `rescue.invoked` 也不写；`--to N` 的代际不存在（从未生成或已清理）时同样在提示与审计之前拒绝，退出 7。目标在确认前读一次，之后用的就是它。
  - 然后 `rescue.invoked`（`action` 为 `rollback`、`reset_routes` 或 `factory_reset`，`args` 带 `to` 或 `level`），规则同其他步骤。
  - 再调用 T08 的离线入口：`rollback_leaving_packages`、`reset_routes`、`clear_untracked_lisa`。回滚遇到 LISA 在流水线外改过的文件（`drift_pending`）时，先 `scan`，
    按 T08 §4.9 的顺序**先**把受保护的内容 `revert` 回去，每个路径记一条 `drift.reverted`（`path`、`found` 只记类型、权限位、大小与名称数，从不记内容；`restored`、`metadata_only`、`reason`）；
    还原不了的路径同样每个记一条 `drift.reverted`（`restored: false`、`error`、`code`），然后停下、说出来、退出 1，**不再采纳**（先采纳再还原失败，会让一个有污点的漂移代际成为当前，#373 评审）；没有剩下时再把自由的技能文本 `adopt` 进来（标记有污点：是 LISA 写的），记 `drift.adopted` 后确认它的日志；然后再回滚一次（只再一次）。
    **直接模式丢掉植入的内容**：在线时被还原的受保护内容会包成一个待定变更（T08 §4.9），直接模式没有变更服务，`drift.reverted` 只记它的类型、权限位、大小与名称数，内容本身不再留下。
  - 新代际先记审计（回滚记 `generation.rolled_back`，`data` 带 `to`、`previous`、`packages_left: null`（之前的软件包步骤装了什么留着，直接模式说不出，记 `null` 而不是“没有”，与 `andromedad` 一致）、`verified: false`；
    `reset-routes` 记 `generation.activated`，`reason` 为 `rescue_reset_routes`、`verified: false`；主体 `operator`），**再**确认它的日志。
    记录写不进去时日志留着、退出 1：存储不接受别的生效，`andromedad` 下次启动时补记（标为 `recovered`）。
  - **`--level lisa`**：T08 的 `clear_untracked_lisa` 以内核账户删掉它能删的；`lisa` 自己的目录（`memory/`、`soul/`、`sessions/`、`tasks/`，属 `lisa`、对内核账户关闭）它删不了，就在所在目录里改名为 `.andromeda-removing-aside-*`。
    rescue 随后以 root、只经描述符删掉这些（与 `all` 的删除相同：不跟随链接、不进入别的文件系统或挂载点），只在 `LISA_HOME` 本身、`skills/`、`plugins/` 与通向受跟踪路径的那些目录里找（只有它们属内核账户，挪开的东西只可能在那里），逐级从 `LISA_HOME` 的描述符不跟随链接地打开；
    打不开的（不存在的除外：链接、不是目录、关闭的）列为留下并附原因，不当作没有。
    删不掉的逐条说出“没有删除”与原因、退出 1，不报“已删除”（#373 评审，ADR 0007）；重跑会再删一次留下的。
  - 结果：没有可回滚、没有可重置的（`nothing_to_roll_back`、`nothing_to_reset`）照实说、退出 0；中断的生效（`recovery_pending`）不在这里恢复，说明先启动一次 `andromedad`、什么都不改
    （`andromedad` 第 8 步恢复不了的日志在这里也是死路：要等 T08 给出不靠守护进程的恢复）；其余拒绝说出 T08 的错误码。
    生成新代际的步骤最后说明没有跑软件包步骤、也没有验证，下次启动同样不验证（T08 §4.10 尚未覆盖的一项），起来后用 `andromeda doctor` 检查；`kernel/safe-mode` 还在时另说一句：安全模式仍开着，确认后用 `rescue clear-safe-mode` 清除（回滚不结束安全模式，F07 §3.3）。
- **在线模式**：`rollback` 先 `GET /v2/generations?limit=1` 取 `current` 与 `good`（`--last-good` 用后者），`[y/N]` 后 `POST /v2/generations/rollback {"to": N}`，由守护进程照常验证；
  404 按错误码区分：`generation_unknown` 说没有这个代际，其余说守护进程还没有这条路由，都什么都不改、退出 7。
  `reset-routes`（[`cmd/rescue/routes.rs`](../../../crates/andromeda-cli/src/cmd/rescue/routes.rs)，协调方 2026-12-13 定的做法 A）：提交 operator 的等价变更，经 `/v2/changes` 应用，不改内核。
  - 先 `GET /v2/generations?limit=1` 取 `current`，再以 root 比较**这一代**的视图（`harness` 链接的目标，名字 `{:06}` 或 `{:06}.k` 必须是 `current` 的；不是时说有代际正在激活、什么都不提交、退出 6）与出厂层的 `models/providers.toml`、`models/routes.toml`。
    视图是内核账户的目录，root 只经描述符读：`harness.d`、视图与 `models/` 都不跟随链接地打开（链接目标必须直接在 `harness.d` 里），每个文件只读普通文件（`O_NONBLOCK`，植入的 FIFO 卡不住）、至多 1 MiB；碰到链接、FIFO、目录或过大的文件就拒绝、退出 1，不经它读。两个文件出自同一个视图（视图生成后不再改动）。
  - 不同或缺的文件 `put` 出厂层的字节（权限位按 `rollback_to` 的规整：有执行位为 `0755`，否则 `0644`），出厂层没有的 `delete`，已相等的不列；两个都相等时说“已经是出厂的”、退出 0，**什么都不提交**。密钥不动。
  - `[y/N]`（或 `--yes`，提示里列出文件与当前代际）后 `POST /v2/changes`（`base_generation` 为上面的 `current`：之后又有代际生效时，应用的比较并交换以 `generation_conflict` 拒绝，不会按别的内容重置）。
  - T02 的决定看 201 应答里变更的 `state`（`changes.rs` 的 `submit`）：
    - `approved`：接着应用；
    - `awaiting_approval`（主体分离降级，或放宽了什么）：批准走 §4.6.3 的流程（协调方 2026-12-13）；发布事项 35 之后 `approvals approve` 能批准变更（与 console 同样核对），没有自动应用，所以变更**留着等待批准**，不撤回、不决定、不应用（#409 的后续）：
      说出变更 id、T02 的原因码、要批准的审批项（`andromeda approvals approve <审批 id>`，取自决定的 `approval`；没有或不像一个 id 时指向 `andromeda approvals list`）与之后的 `andromeda change apply <变更 id>`，并指出直接模式：停掉 andromedad，再 `sudo andromeda rescue reset-routes`；
      什么都还没有应用，退出 6（`--json` 的错误码 `awaiting_approval`；被取代仍是 6，错误码 `generation_conflict`），不等待也不轮询。已有同样的变更在等待时撤回这次的副本、说出先前那个（同 `setup`）。`--yes` 不批准任何东西。（发布事项 35 之前的过渡做法是撤回变更、退出 5。）出厂层没有默认路由时，变更带 `removes_default_route`，T02 第 8 行总是要求批准（#472）：它像其他待批准的变更一样留着，批准后 `change apply`，或改用直接模式。
    - `rejected`：原因码为 `generation_conflict`（提交时基准代际已过期，#434 评审）时与应用时的 409 相同，没有应用、退出 6、重新运行；否则 `decision.effect` 为 `deny` 或原因码是策略码（`failure.rs`）时退出 5；否则（`decision` 为空，如校验失败）退出 1，与 422 `invalid_change` 相同；原因码取 `decision.reasons`，没有时取 `result.code`；不应用；
    - 其他状态说结果不知道、点名变更、退出 1。
    应答缺 `current`、`id` 或 `digest` 时说出缺了哪项（有变更 id 时点名它）、退出 1；缺 `current` 时什么都没有提交，提交的应答缺 `id` 或 `digest` 时说不知道变更是否已提交、什么都没有应用。
  - 然后（变更已是 `approved`，不会再回到待批准）`POST /v2/changes/{id}/apply {"expected_digest"}`（时限 15 分钟：激活、重载与验证，`model.route` 在内，F07-A7）。结果按 ADR 0007 照实说：
    - 200 `applied`：给出新代际，退出 0；`result.verified` 为 `false`（验证失败且没能回滚，`verification_unrecovered`）时说“已应用但验证失败，当前代际需要人来处理”，并给出 `andromeda doctor` 与回到最近良好代际的 `sudo andromeda rescue rollback --last-good`，退出 8；
    - 422 `invalid_change` 且 `details.reason` 为 `verification_failed`：验证失败、已回滚，路由保持原样，退出 8；
    - 409 `generation_conflict`：等待期间别的代际生效、没有应用，退出 6；
    - 没有应答（连接断开、超时）：说变更已提交但结果不知道、点名变更、退出 1；守护进程的其他拒绝照它的说明转述。
    `--json` 在 stdout 输出 `{"proposed": …, "applied": …}` 一个对象，退出码与上面相同（错误另以 JSON 行写到 stderr）。
    成功时说明**这两个文件留着覆盖**：
    变更只能 `put`/`delete`，覆盖条目等于今天的出厂内容；之后镜像更新若改了它们，仍保留这份内容（T08-14：覆盖优先，记作冲突项）；停掉守护进程后运行 `rescue reset-routes`（T08 的 `reset_routes`）则去掉覆盖。
  - 404 说守护进程还没有 `/v2/changes`、退出 7；#378 之前应用返回 503 `apply_unavailable`，照守护进程的说明转述。
  - **后续（v0.2.0 之后）**：变更 API 有了去掉覆盖条目的 `revert` 操作（T08）后，在线也去掉条目，与直接模式一致（协调方的做法 B）。
- **测试**（`tests/rescue.rs`，在真实的能力存储上：出厂层、按 T11 预检布置的 `LISA_HOME`、第 1 代，再经 T08 的提议与生效得到第 2、3 代）：
  `rollback_activates_an_earlier_generation_recorded_first`（先 `rescue.invoked` 后 `generation.rolled_back`；第 4 代的视图等于第 1 代；日志已确认；链仍通过；再跑一次没有可回滚的）、
  `rollback_last_good_and_its_refusals`（没有 `good` 时退出 6、不写审计；缺目标、`--to 0`、两者同给都是用法错误；`--last-good` 回到第 2 代的内容）、
  `an_unrecorded_activation_leaves_its_journal`（审计日志对内核账户关闭时新代际生效、日志留着、退出 1，`rescue.invoked` 进了 `rescue.log`）、
  `reset_routes_puts_the_factory_routes_back`（模型文件回到出厂层，其余保留；`generation.activated`；再跑没有可重置的；在线读同一视图、什么都不提交）、
  `reset_routes_online_submits_and_applies`（只 `put` 不同的那个文件，内容是出厂层的字节；T02 允许时不经批准直接应用，应用带 `expected_digest`；输出新代际与覆盖留着的说明；把提交的操作交给存储本身在孪生卷上提议并生效，模型文件与出厂层逐字节相同、其余与密钥不变）、
  `reset_routes_online_leaves_a_change_that_needs_an_approval_waiting`（`awaiting_approval` 时不撤回、不发 `decide`、不应用，`--yes` 下也一样；点名变更与原因码、`approvals approve <审批 id>`、`change apply <变更 id>` 与直接模式，退出 6；决定里没有审批 id 或不是 v4 UUID（如 `7d1e`）时指向 `approvals list`；`--json` 的错误码为 `awaiting_approval`）、
  `reset_routes_online_names_an_equivalent_waiting_change`（已有摘要相同的变更在等待：撤回这次的副本，说出先前那个与它的审批项）、
  `reset_routes_online_says_what_became_of_the_change`（都用守护进程真实的应答形状：`verified: false` 退出 8，`--json` 也是 8、stdout 一个对象；422 `verification_failed` 说已回滚、退出 8；409 `generation_conflict` 退出 6；连接断开说结果不知道并点名变更）、
  `reset_routes_online_refusals_and_nothing_to_do`（201 `rejected` 不应用，校验失败退出 1，`deny` 或策略码退出 5，`generation_conflict` 退出 6、说重新运行；缺 `current` 什么都不提交；已等于出厂层时不提交）、
  `reset_routes_online_reads_only_the_current_generations_view`（`harness` 链接是另一代的视图时退出 6、什么都不提交）；单元测试 `resets_make_the_files_the_factorys`、`view_name_is_the_current_generations`（别的代际、`harness.d` 之外、不直接在里面的目标都拒绝）、`view_files_trust_nothing_they_meet`（链接的文件、`models/` 或视图本身，FIFO 不阻塞，目录，超过 1 MiB，都拒绝；去掉 `O_NOFOLLOW` 时它失败）、`base64_is_rfc_4648`、
  `factory_reset_harness_and_lisa_in_direct_mode`（无终端无 `--yes` 拒绝；`lisa` 删掉未跟踪的 `memory/`、保留受跟踪的技能，`--keep-workspace` 提示后忽略；`harness` 回到第 1 代）、
  `a_rollback_over_drifted_skill_text_takes_it_in_first`（`drift.adopted` 的代际标记有污点，然后回滚）、
  `a_rollback_over_changed_protected_content_puts_it_back_first`（`drift.reverted`，LISA 改的 `mcp.json` 不会留下）、
  `rollback_online_posts_the_target`（`--last-good` 取 `good`，请求体 `{"to": 15}`）、
  `rollback_online_tells_an_unknown_generation_from_a_missing_route`（404 的 `generation_unknown` 与其他 404 各自的说明）、
  `rollback_to_an_unknown_generation_is_refused_first`（退出 7，不写审计）、`a_rollback_says_when_safe_mode_stays_on`、
  `factory_reset_lisa_says_what_it_could_not_remove`（非 root：关闭的目录留下、被点名、退出 1，不报“已删除”）；只在 root 下运行的
  `as_root_factory_reset_lisa_removes_lisas_own_directories`（属另一个 uid、`0700` 的 `memory/`、`soul/` 删掉，不留任何 `.andromeda-removing-*`，重跑删除 0 项）与
  `as_root_the_harness_group_must_be_the_kernel_accounts`（`LISA_HOME` 属内核账户不在的组 100 时，什么都不做就拒绝，连 `rescue.invoked` 也不写）。
  以 root 运行时（`run-root-tests-docker.sh`）状态卷属 `nobody`，同样的测试走真正的降权与补充组。
  在线 `reset-routes` 经守护进程真正应用的端到端（`model.route` 验证通过、密钥不变，F07-A7）在 `andromeda-daemon` 的 [`tests/e2e_apply.rs`](../../../crates/andromeda-daemon/tests/e2e_apply.rs)：`an_online_reset_routes_puts_the_factory_routes_back`，基础代际与 CLI 一样取 `GET /v2/generations?limit=1` 的 `current`；出厂不带默认路由时的同一重置是 `an_online_reset_routes_to_the_routeless_factory_skips_model_route`（T08 §6）。

### 4.9 消息目录

- 人读文本全部来自 `messages::Msg` 枚举。`zh.rs` 与 `en.rs` 各有一个对 `Msg` 的穷尽 `match`，缺一条就编译不过。
- 不引入 i18n 框架；带参数的消息是带字段的枚举变体，格式化在各语言文件里完成，语序可以不同。
- 语言选择见 §4.4。**JSON 输出、错误码、审计事件名、命令与参数名不本地化。**
- 守护进程返回的 `message` 字段是英文；CLI 对 [00 §4.4](./00-conventions.md) 里的每个错误码有自己的本地化说明，把服务端的 `message` 附在后面。
  现状（T10-3）：目前只有 401、403（按主体与按原因）、`ring0_immutable`、`stopped` 有自己的说明；其余错误码的本地化说明与中文目录一起由 T10-4 补齐。
  `Who`（“uid=…(…)”）也由各语言文件渲染，不再有目录之外的英文。
- 现状（T10-4，[`messages/`](../../../crates/andromeda-cli/src/messages/mod.rs)）：
  - `zh.rs` 与 `en.rs` 各对 `Msg` 穷尽匹配。00 §4.4 的其余 21 个错误码是 `Code` 枚举，各有一句说明，后附守护进程的 `message`（“andromedad 原文：…”）；
    不认识的码或没有码时给出请求、状态码与码。测试从 00 §4.4 的表里读出全部错误码，逐个确认目录有说明，所以那张表加了码而目录没跟上会失败。
  - 守护进程不可达、连接失败、超时、传输中断、无应答、流中断、版本不符、应答不可读、请求无法构造这些本地失败也走目录（`failure::local_message`）；
    `ClientError` 的 `Display` 仍是英文，只给 `gate`（写给模型的固定英文，T11 §4.5.3）与日志用。
  - T10-4 评审后：消息里让用户运行的命令一律写在反引号里；测试从两种语言的全部样例里取出每个 `andromeda <命令>`，对照 clap 的命令树，
    还没实现的必须列在带工作项编号的 `PLANNED` 里（目前没有），
    命令落地时测试会要求把它从列表里删掉；`approval_required` 的说明改为 `andromeda approvals list`（T10 §4.6.3 的合法形式）。
  - golden 框架：`crates/andromeda-cli/golden/`，`UPDATE_GOLDEN=1` 时重写（`src/golden.rs`）；两种语言的全部消息各锁定为一个文件，每个变体与其中每个分支至少一个样例
    （变体名由一个穷尽匹配给出，缺样例时测试点名）；版本号在 golden 里写作 `<version>`。
  - §6 的白名单测试：非测试代码里的 `print!`、`println!`、`eprint!`、`eprintln!` 只允许出现在 `gate/mod.rs`（`gate translate`）、
    `main.rs`（v0.1 的 `task` 命令，T10-9 迁入目录）与 `shim/mod.rs`（`bwrap --version` 给 LISA 的固定行），各有次数上限；新加的调用点在登记或改走 `Output` 之前测试不过。

### 4.10 失败路径

| 情况 | 行为 |
|---|---|
| 响应不是合法的 HTTP 或 JSON | 退出 1，说明收到了什么（截断到 200 字节并转义） |
| 响应超过 64 MiB | 退出 1；提示改用带范围的查询 |
| 长轮询期间守护进程重启 | 当作“无变化”，重新连接（`ClientError::may_be_restart`：连不上，或连接在应答前关闭） |
| 流式响应中途断开 | `exec`：退出 125 并说明子进程状态未知，给出 `exec` 的 ID 供审计查询 |
| 批准时返回 409 `approval_digest_mismatch` | 说明“事项内容已变或已被替换”，重新拉取详情并要求重新确认，不自动重试 |
| 终端在 TUI 运行中关闭（SIGHUP） | 恢复终端模式后退出；没有进行到一半的写操作，每个决定是一个独立请求 |
| 确认码输错 | 视为取消，不重试 |

### 4.11 并发、持久化与性能预算

- CLI 不落任何本地状态：没有配置文件、缓存、历史记录。唯一的例外是 rescue 的 `logs/rescue.log`。
- 除 console 的轮询线程外，全部命令单线程、阻塞。

| 项 | 值 | 性质 |
|---|---|---|
| 冷启动到发出第一个请求 | ≤ 20 ms | 目标值 |
| `gate pre` 在 CLI 一侧增加的延迟（不含守护进程判定） | p99 ≤ 10 ms | 目标值 |
| release 二进制体积（含 TUI） | ≤ 6 MB | 目标值 |
| console 常驻内存 / 空闲 CPU | ≤ 20 MB / 单核 1% 以内 | 目标值 |

### 4.12 安全考量

- **CLI 不是安全边界。** 它以调用者身份运行，能做什么完全由内核按对端凭据决定；本文里 CLI 一侧的拒绝都只是为了给出更好的说明。
- `gate pre` 失败即阻断，没有“连不上就放行”的开关。
- 密钥不进参数与环境变量；`Client` 的 `Debug` 继续遮蔽令牌（现状做法）。
- 不可信文本一律转义后显示，防止终端转义序列改写屏幕内容或触发终端应答（F04 §6.2）。
- 批准必须先展示详情并回传摘要；没有“按 ID 盲批”的路径。
- rescue 只接受 root，且以单实例锁证明守护进程不在运行，避免两个写者。
- 操作员的 `PATH` 不应包含工作区目录；`doctor` 检查 `andromeda` 的解析路径是否为 `/usr/bin/andromeda` 并在不是时警告。

### 4.13 平台差异

| 平台 | 差异 |
|---|---|
| Linux | 基准 |
| FreeBSD | 传输层相同；祖先链检查与 `/proc` 相关的部分换成该平台的等价接口（T15） |
| macOS 宿主 | 随应用安装的 `andromeda` 经宿主通道访问 guest，主体是 `host`；通道在宿主侧的呈现方式由 [T14](./T14-macos-app.md) 决定，本文的 `Transport` 需要随之加一个变体或复用 `Unix` |
| Android | 单 UID，没有对端凭据：`Unix` 传输加按主体发放的令牌（T16）；rescue 的 root 要求不适用，由应用内入口替代 |
| Windows | 不支持（[平台 §6](../03-platforms-and-packaging.md)）。整个 crate 以 `cfg(unix)` 为前提 |

## 5. 配置项

CLI 没有配置文件。影响它的只有 §4.4 的全局参数与 [00 §6](./00-conventions.md) 的环境变量
（`ANDROMEDA_SOCKET`、`ANDROMEDA_HOME`、`ANDROMEDA_SESSION`，以及 `task` 用的 v0.1 变量）。
语言用标准的 locale 变量决定，不新增 Andromeda 专用变量。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| 传输 | 对真实的 `andromedad` 路由与真实 UNIX socket：四种方法、chunked、长轮询、流式、版本头不符、连接被拒、socket 不存在。现状（T10-1、T10-2）：守护进程的 `/v2` 路由尚未在 socket 上提供，这些用例目前对真实 UNIX socket 上的脚本化服务端运行（逐字节写出、可控的停顿与断开）；`andromedad` 提供路由后（T04）改为对真实路由再跑一遍 |
| 传输（保留） | `taskd.rs` 的 4 条解析器测试迁入 `client/http.rs`，其余 taskd 测试留在原处、改走共享客户端的 TCP 传输。TCP 模式的变化：连接超时由 10 秒改为 5 秒，传输类错误文案改为共享客户端的措辞（令牌相关的文案不变） |
| 解析 | 每条命令的参数解析正反例；被移除的命令给出归档提示 |
| Golden（人读） | 每条命令在固定数据下的 stdout 与 stderr，`zh` 与 `en` 各一份；非 TTY、宽度固定为 100 列、时钟与 ID 固定。现状（T10-4）：文件在 `crates/andromeda-cli/golden/<名>.txt`，比对函数是二进制 crate 里的 `src/golden.rs`（`cfg(test)`），只给单元测试用；第一条在 `tests/` 下做按命令 golden 的工作项把它移到共享的测试辅助模块。`UPDATE_GOLDEN=1`（必须正好是 `1`）时重写 |
| Golden（JSON） | `--json` 输出逐字节等于守护进程的响应体（证明 CLI 没有改写） |
| 主体说明 | 分别以 root、操作员组成员、`lisa`、`agent`、陌生 UID 运行一条操作员命令，核对退出码与说明文案（容器内，多 UID） |
| 退出码 | [00 §4.4](./00-conventions.md) 的每个错误码映射到 §4.4 的退出码，表驱动 |
| 转义 | 摘要、命令行、差异里放入 ESC 序列、双向控制符、零宽字符，输出里只出现可见转义 |
| 对抗 | 非交互批准缺 `--digest` 被拒；`--yes` 不能替代；带 `ANDROMEDA_SESSION` 时 `approve` 拒绝运行；`gate pre` 在各种故障下都以 2 退出 |
| console | 用 ratatui 的测试后端对每一屏做快照；状态机测试：详情未读到末尾时 `a` 无效；确认码错误即取消 |
| rescue | 在临时状态卷上：模式判定三条分支；每个步骤的前后状态；`rescue.invoked` 被追加且哈希链仍通过校验；守护进程持锁时直接模式拒绝 |
| G-F2 | 一条测试以 andromedad 的端点表（`endpoints::ENDPOINTS`，即 00 §4.3）中操作员可调用的每一行为清单，断言每一行都有一条命令发出它（见 §4.5 后的说明） |
| 消息目录 | 两种语言对 `Msg` 的覆盖由编译器保证；另有测试断言没有绕过目录的硬编码人读字符串（对 `println!`、`eprintln!` 的调用点做白名单） |

Golden 的更新方式：设置 `UPDATE_GOLDEN=1` 运行测试后人工审阅差异。这个变量只在测试里读取。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T10-1 | `client/`：`Transport`、UNIX socket、四种方法、版本头、查询串编码；迁入现有解析与测试 | T04-2 | M1 | 3 人日 |
| T10-2 | 长轮询与 NDJSON 流式读取 | T10-1 | M1 | 2 人日 |
| T10-3 | 全局参数、输出规则、退出码、主体错误说明、`whoami`、`version` | T10-1 | M1 | 2 人日 |
| T10-4 | 消息目录（中、英）与 golden 测试框架 | T10-3 | M1 | 2 人日 |
| T10-5 | `setup`、`keys` | T05 的密钥与探测端点、F01 | M1 | 3 人日 |
| T10-6 | `doctor`（含离线分支、`--probe`）。现状：`--probe` 已实现，报告来自随启动第 7 步（#313）接入的 `GET /v2/posture`；姿态块排版是 T07-11（#296）；`--footprint` 是 M2 | T07、F06 的响应体 | M1 | 2 人日 |
| T10-7 | `gate pre|post|prompt` 外壳 | T11 的协议、T10-2 | M1 | 2 人日 |
| T10-8 | `exec`（流式、信号、退出码透传） | T06、T10-2 | M1 | 2 人日 |
| T10-9 | `task` 默认目标改为 socket；移除 `hardware`、`migration` 并留占位 | T18、T04-5 | M1 | 1.5 人日 |
| T10-10 | `mcp serve` 进程：入口、`ControlApi` 的 UDS 适配器与错误映射、`Config`（令牌列表含 `LISA_WEB_TOKEN`、会话）、panic hook、信号取消（T09 §5 的分工） | T09-1、T09-2、T10-2 | M1 | 1.5 人日 |
| T10-11 | `audit tail|query`、`usage`、`services`、`stop`、`resume`、`harness describe` | T03、T05、T04-8、T08-4 | M1 | 3 人日 |
| T10-12 | `approvals` 四条子命令：确认码、摘要回传、文本转义 | T04-10、F04 | M2 | 3 人日 |
| T10-13 | `gen`、`change`、`session` | T08-5 至 T08-12 | M2 | 3 人日 |
| T10-14 | `audit verify|export`、`doctor --footprint`。后续项（#281 合入之后，Track C）：在线的 `audit verify --sessions` 拒绝，说明会话日志只由 `sudo andromeda rescue audit-verify --sessions` 校验（退出 2，§4.8） | T03、F06 | M2 | 2.5 人日 |
| T10-15 | console 框架：事件循环、轮询线程、顶栏、待确认列表与两种详情。现状见 §4.7 | T10-12 | M2 | 5 人日 |
| T10-16 | console 其余各屏与 `--viewer` 模式。现状：方案 A 下 `--viewer` 属 v0.3（图形桌面的面板），其余各屏在 v0.2.0；各屏的现状见 §4.7 | T10-15、T04-13 | M2（`--viewer` 在 M3） | 4 人日 |
| T10-17 | rescue：模式判定、直接模式各步骤、在线模式 | T03 与 T08 的离线接口、F07 | M2 | 5 人日 |
| T10-18 | `state export|import`（已做，Track A：§4.6.9 现状） | T03、F07 | M2 | 3 人日 |
| T10-19 | `completions` 与镜像安装钩子。现状见 §4.6.11 | T12 | M2 | 1 人日 |
| T10-20（cli 部分） | G-F2 核对测试的 cli 部分：§6 的那条测试，只跑 Linux、只用 `cli` profile。现状：方案 A 下留在 v0.2.0（协调者，2026-12-06）：F03-A15（M2）靠它检查。已做（§4.5 后的说明）：`tests/acceptance/gates.toml` 里 G-F2 分成 `cli`（M2，强制）与 `viewer`（M3）两部分，`ci.yml` 的 `rust` 作业在 Linux amd64 上点名跑它；每组命令的真守护进程路径是后续的 B 部分 | 全部命令 | M2 | 1 人日 |
| T10-20（viewer 部分） | G-F2 的图形界面与 console `--viewer` 部分（F08-A8、F08-A15）。现状：方案 A 下属 v0.3，不在 v0.2.0 | T10-16 的 `--viewer`、T13、T14 | M3 | 含在 T10-16 与 F08 的验收里 |
| T10-21 | 已登记设备的管理命令 `approvers add|list|revoke`（取决于 F04 §11 的建议是否被接受）。现状：签名批准不进入 v0.2.0，随 T16 推迟到 v0.4（协调者，2026-12-06），见 F04 §10 第 5 条 | F04 | M5 | 1.5 人日 |

## 8. 完成定义

- §4.5 的每条命令都有参数解析测试、两种语言的人读 golden、JSON golden；
- 以五种身份运行操作员命令时，退出码与说明文案符合 §4.3；
- `gate pre` 在故障注入下没有一条路径以 0 退出；
- console 每一屏有快照测试；以 `lisa`、`agent` 身份或在 harness 环境里无法启动（`--viewer` 除外）；
- 在 `andromedad` 停止的状态卷上，`rescue rollback --last-good` 之后守护进程能启动且审计链校验通过（G-C2 的一部分）；
- G-F2 cli 部分的核对测试（T10-20）通过；图形界面与 `--viewer` 部分在 v0.3（方案 A）；
- 没有 `unsafe`，clippy 无告警，新增依赖通过 `cargo deny`；二进制体积已实测并写回 §4.11。

## 9. 未决问题

1. **T09 的入口是否能做成阻塞式。** CLI 目前不带异步运行时；若 MCP 库必须用 tokio，`andromeda` 会因此多出一批依赖。倾向：T09 提供阻塞的 stdio 循环。
2. ~~**流式端点的保活。**~~ 已由 T06 §4.12.6 回答：执行流每 15 秒发一行保活，CLI 保留 120 秒的空闲超时。
3. **钩子的最长运行时间。** `gate pre` 等待批准可能长达数分钟；LISA 对钩子有无超时、超时后如何处理，待在 T11 里核实。若有硬超时，见 F04 §10 的对应问题。
4. **`setup` 里的“选姿态”落在哪里。** 姿态只能调严，而调严的入口目前是部署配置的 `[posture] force_kind`（Ring 0，只有 root 能改）。由 F01 与 T07 决定是否需要一个端点。
5. **TUI 依赖是否可接受。** 若 `ratatui` 带来的依赖数量或体积不可接受，退路是只做 `approvals list --watch` 加逐条交互，不做全屏界面。
6. **macOS 宿主上的 `andromeda`** 用哪种传输（T14）。

## 10. 对共享约定的修改建议

| # | 建议 | 原因 | 目前按什么写 |
|---|---|---|---|
| 1 | [00 §4.3](./00-conventions.md) 给 `GET /v2/approvals`、`GET /v2/approvals/{id}`、`GET /v2/audit` 注明支持 `wait_seconds` 长轮询 | console 与 `gate` 都靠它避免忙轮询 | 按 F04 §5.4、F06 §3.4 定义的查询参数 |
| 2 | 00 §4.3 增加 `GET /v2/sessions`（operator、host） | 操作员可以关闭会话，但没有办法列出会话 | 只提供 `session show|close`，ID 从审计或待确认事项里取。现状：端点已加（T03 §10 第 4 条，#468），命令是 `session list` |
| 3 | 00 §6 登记构建期变量 `ANDROMEDA_BUILD_COMMIT`（只在构建时读，写进 `andromeda version`） | 00 §6 列出全部环境变量，构建期的这一个还没有 | 未设置时显示 `unknown`；需要架构评审后再改 00 |
| 3 | 00 §4.3 增加状态卷在线导出的端点，或明确“导出只能离线” | 目前没有任何端点能让运行中的系统产生一致的快照 | 离线导出（§4.6.9） |
| 4 | 00 §3.3 的 `kernel/` 清单补上 `.lock`（T04 已使用）并写明“持有它即代表守护进程在运行” | rescue 直接模式以它为依据 | 按 T04 §4.3 第 3 步 |
| 5 | 00 §1.3 `andromeda` 一行补充：`state`、`rescue` 的直接模式需要 root | 运行身份一栏现在只写“调用者身份” | — |
| 6 | 00 §8 允许 CLI 新增三个依赖：`ratatui`、`crossterm`、`clap_complete` | 现在的表述只约束了 HTTP 客户端，没有说 TUI | 提案，见 §4.7。`state` 不再需要 `tar`：归档层是自己的 `andromeda-pax`（T10-18） |
