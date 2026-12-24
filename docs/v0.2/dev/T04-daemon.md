# T04 · 守护进程（`andromedad` 与 `andromeda-init`）

> 所属：技术模块。里程碑：M1 实现主体，M2 加确认代理，M3 加宿主通道。
> 版本范围（方案 A，[dev README §4](./README.md#4-工作量自下而上的估算与路线图不一致)）：T04-13、T04-14（M3）随 v0.3，T04-15（M4）随 v0.4，不在 v0.2.0；其余都在 v0.2.0。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[目标架构 §6.1](../02-target-architecture.md)。

## 1. 目的与范围

`andromedad` 是信任内核的宿主进程：它把 T02、T03、T05、T06、T07、T08 这些库装配起来，
对外提供控制接口，并负责识别调用方、监督被管进程、按日程触发任务、处理待确认事项和紧急停止。

本文负责：

- 进程结构、部署配置、启动与关闭序列；
- 主体识别与端点访问控制；
- 进程监督器；
- 调度器；
- 确认代理的内部机制（对象定义与端点在 [F04](./F04-approvals.md)）；
- 紧急停止；
- 宿主通道在守护进程一侧的接入；
- 容器形态的 PID 1：`andromeda-init`。

不负责：各库自己的逻辑；特权助手的协议（[T06](./T06-executor.md)）；LISA 的启动参数（[T11](./T11-lisa-integration.md)）；
VM 形态的 systemd 单元（[T12](./T12-linux-images.md)）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | 全部共享类型 |
| 依赖 | T02、T03 | 会话、授权判定、审计、任务存储 |
| 依赖 | T05 | 密钥与网关，网关在本进程内监听 `127.0.0.1:7780` |
| 依赖 | T06 | 经特权助手派生一切 `lisa`、`agent` 身份的进程 |
| 依赖 | T07 | 启动时与变化时的姿态 |
| 依赖 | T08 | 代际加载、变更管线、激活后的重载通知 |
| 被依赖 | T09、T10、T11、T13、T14、T16 | 都是控制接口的客户端 |

## 3. 现状

| 现有内容 | 位置 | v0.2 的处理 |
|---|---|---|
| axum 路由构造 `app(service, authenticator)`，7 条路由 | [`andromeda-taskd/src/lib.rs`](../../../crates/andromeda-daemon/src/lib.rs) | 保留路由与处理函数，挂到新的端点表上；鉴权从 bearer 令牌换成对端凭据 |
| `Authenticator`：没有“匿名”变体，构造可失败 | [`andromeda-taskd/src/auth.rs`](../../../crates/andromeda-daemon/src/auth.rs) | 思路沿用：没有访问控制的路由不可表示。令牌文件机制只留给显式开启的 TCP 兼容监听与 Android |
| `ensure_loopback_bind`：启动时拒绝非回环绑定 | 同 `lib.rs` | 沿用于网关与兼容监听 |
| wire DTO 层与 golden 测试 | [`andromeda-taskd/src/wire.rs`](../../../crates/andromeda-daemon/src/wire.rs) | 沿用为全部新端点的规范 |
| 所有存储调用进 `spawn_blocking` | 同 `lib.rs` | 沿用 |
| 加固过的 systemd 单元（`DynamicUser` 等） | [`andromeda-taskd.service`](../../../images/linux/vm/rootfs/usr/lib/systemd/system/andromedad.service) | VM 形态改造后沿用，见 T12；容器形态由 `andromeda-init` 取代 |
| 命令行参数 `--listen`、`--state-dir`、`--auth-token-file`、`--capability-keyring` | [`andromeda-taskd/src/main.rs`](../../../crates/andromeda-daemon/src/main.rs) | 改为读部署配置文件，命令行只留 `--config` 与 `--check`；T04-1 已加入这两个参数，T04-4 起 `--config` 不带 `--check` 即执行 v2 启动序列（§4.3 现状）；不带这两个参数时仍启动 v0.1 任务接口，直到 T04-5 把它挂到新端点表上 |

crate 改名为 `andromeda-daemon`，二进制改名为 `andromedad`（步骤见 [T18](./T18-repo-restructure.md)）。

## 4. 设计

### 4.1 进程内结构

```text
andromedad（UID andromeda，非 root）
├── api            控制接口：UNIX socket 上的 axum；识别主体 → 查端点表 → 处理函数
├── viewer api     只读接口：另一个 socket，只有 GET，响应脱敏
├── sessions       SessionService（T03）+ PolicyEngine（T02）
├── store          CapabilityStore（T08）
├── gateway        模型网关（T05），监听 127.0.0.1:7780
├── exec           执行器客户端（T06），连接 spawner.sock
├── supervisor     被管进程的状态机
├── scheduler      日程
├── approvals      确认代理
├── posture        当前姿态（T07）
└── audit          审计写入器（T03）
```

运行时：tokio 多线程，工作线程数固定为 2（对应最低 2 核），阻塞线程池上限 8。
所有会 fsync 或拿文件锁的调用都进阻塞池（v0.1 的做法）。

### 4.2 部署配置

`/etc/andromeda/andromedad.toml`，属于 Ring 0：随镜像提供或只读挂载，**不在任何代际里**，对话无法修改。
文件属主必须是 root 且组与其他用户不可写，否则拒绝启动。

```toml
schema = 1
profile = "cli"                      # cli | gui

[paths]                              # 形状同 T01 PathsConfig；全部可省略，省略取 install_layout()（T15 §5、T16 §5）
home = "/var/lib/andromeda"
runtime_dir = "/run/andromeda"

[accounts]
kernel = "andromeda"
harness = "lisa"
tool = "agent"
operators_group = "andromeda-operators"
workspace_group = "andromeda-ws"

[listen]
control = "/run/andromeda/andromedad.sock"
viewer = ""                              # v0.2.0 默认关闭；写上路径（如 "/run/andromeda/viewer.sock"）才开只读接口
gateway = "127.0.0.1:7780"
legacy_tasks_tcp = ""                   # 留空 = 不开 v0.1 的 TCP 监听

[spawner]
socket = "/run/andromeda/spawner.sock"
# egress_filter、allow_root_package_manager（"auto" | true | false）、cgroup_base 见 T06 §5

[posture]
personal_mounts = []                    # 声明为个人数据的挂载点
force_kind = ""                         # "" 或 "personal"；只能调严
memory_limit_bytes = 0                  # 0 = 自动探测；探测不到限额的平台（如 FreeBSD 宿主）在此声明（T07、T15；尚未接线，见下）

[host_channel]
kind = "none"                           # none | vsock | token；v0.2.0 只接受 none（vsock 为 T04-14，token 为 T04-15）
vsock_port = 7790

[supervisor]
restart_backoff_ms = [500, 1000, 2000, 5000, 15000, 60000]
crash_loop_window_seconds = 300
crash_loop_max_restarts = 5
stop_grace_seconds = 10                 # 内置服务（lisa）；代际的服务见各自的清单

[limits]
max_connections = 256
max_sessions = 64
max_concurrent_exec = 8
max_pending_approvals = 256
request_body_bytes = 1048576
change_body_bytes = 8388608

[approvals]
call_ttl_seconds = 600                  # 调用类待确认事项的有效期（F04）
change_ttl_seconds = 86400              # 变更类（F04）

# 以下各段的键与默认值由所属模块定义，这里只列段名，避免两处漂移：
# [storage] [sessions] [audit] [usage]  → T03 §5（含 audit.on_broken_chain）
# [secrets] [gateway]                   → T05
# [executor]                            → T06 §5
# [paths] [executor.freebsd]            → T15（非 Linux 平台的布局与后端）
```

图形桌面的部署配置单独放在 `/etc/andromeda/desktop.toml`（T13），不在本文件里。

`andromedad --check` 只做配置与状态卷检查并打印结果，不启动服务，供镜像构建和 `andromeda doctor` 使用。
状态卷不存在时 `--check` 以 0 退出并报告“首次启动将初始化”，因为镜像构建阶段本来就没有状态卷（T12）。

**现状（T04-1）**：解析与校验在 [`config.rs`](../../../crates/andromeda-daemon/src/config.rs)，`--check` 在 [`check.rs`](../../../crates/andromeda-daemon/src/check.rs)，
失败文案与退出码在 [`startup.rs`](../../../crates/andromeda-daemon/src/startup.rs)（F07 §3.5 的表逐行锁定）。
每个键都带默认值，只写 `schema = 1` 的文件也合法；默认值一览见 [`tests/fixtures/andromedad.toml`](../../../crates/andromeda-daemon/tests/fixtures/andromedad.toml)。与上面示例的差别：

- `[listen] control` 与 `[spawner] socket` 省略时取 `Paths`（T01 §4.16）的布局值，代码里不写死路径。只读接口 `viewer` **v0.2.0 默认关闭**（协调方决定，2026-12-06：它是 0666、不认证的），省略或为空都不开，写上套接字路径（布局值见 `Paths::viewer_socket`）才开。
- `[paths]` 的形状与 T01 `PathsConfig` 相同（`home`、`runtime_dir`、`workspace`、`workspace_aliases`、`bin_dir`、`lib_dir`、`cache_dir`），与 T15、T16 的配置一致；顶层不再有 `home`、`runtime_dir`。
- `[storage] [sessions] [audit] [usage]` 按 T03 §5 带类型解析；`[secrets] [gateway]`（T05）与 `[executor]`（T06）先作为原始表保留，
  由所属模块接入时用自己的 `deny_unknown_fields` 类型校验（T05 的类型在 #99）。其余未知段与未知键一律拒绝，错误按 F07 §3.5 写作 `<路径> line N: unknown field "foo" in [listen]`。
- 语义校验：三个用户账户两两不同、两个组不同；账户名合法；控制口、只读口与特权助手的套接字路径绝对且**三者两两不同**；
  网关与 v0.1 兼容口必须是端口非 0 的回环地址（IPv4 映射的 IPv6 地址按规范化后的地址判断与比较）；`force_kind` 只接受 `""` 与 `"personal"`；
  `host_channel.kind` 只接受 `none`（令牌模式必须保证从不产生 `operator`，未实现前不能配置）；退避序列非空、为正、不递减；
  `approvals.change_ttl_seconds` 在 600–604 800 之内，由启动交给确认代理（以前只校验，从没用上：变更类事项总是等满默认的一天）；
  除 `posture.memory_limit_bytes`（0 = 自动探测）与 `storage.group_commit_max_delay_ms`（0 = 不等待）外，各上限、有效期与保留期都必须为正（保留期为 0 等于放宽审计保留）。
- **没有效果的键**：下面这些键照常解析与校验，但这个版本里没有代码读它们：`listen.legacy_tasks_tcp`（v0.1 的 TCP 监听没有接到 v2 内核上）、`posture.memory_limit_bytes`、`host_channel.vsock_port`（T04-14）、
  `sessions.checkpoint_every_records`、`sessions.cache_bytes`（T03）、`usage.egress_reserve_chunk_bytes`，以及整个 `[executor]` 段（执行器仍用 T06 §5 的默认值，段里的键也还没有校验）。
  文件里把它们改成非默认值（`[executor]` 是写了任何内容）时，启动各记一条告警，`--check` 各打印一行 `warning: <键> is set, but has no effect in this version`（`DeploymentConfig::unused_settings`）；谁接上某个键，谁就把它从那个列表里去掉。
- `supervisor.stop_grace_seconds` 是内置服务（`lisa`）从停止信号到 `KILL` 的宽限；代际声明的服务用各自清单的 `[stop] grace_seconds`。
- 属主检查：文件本身必须属 root（测试可指定其他属主）且组与其他用户不可写，元数据与内容取自同一个打开的句柄。
  文件经符号链接解析后的**每一级上层目录**都必须属 root 或该属主，且组与其他用户不可写；带 sticky 位的目录（如 `/tmp`）例外，因为别人无法替换不属于自己的条目。
  相对路径同样按解析后的目录检查。打开前先 `stat`，FIFO、设备等非普通文件直接报 `config_unreadable`，不会卡住。
- `--check` 目前做第 1 步与第 3 步的权限部分：`kernel` 必须是目录；其下目录宽于 0700、文件宽于 0600，或出现符号链接、FIFO、套接字、设备，即 `kernel_permissions`，报第一处并计数。
  账户解析（第 2 步，不含“自身 UID”）与 `volume_owner` 已在 T04-2 加入；`VERSION`（第 4 步）随 T04-4 与 T03 的迁移接入。
- **过渡期**：自 T04-4 起，`--config`（或 `ANDROMEDA_CONFIG`，00 §6）不带 `--check` 即执行 v2 启动序列（§4.3 现状）；两者都没有时仍按 v0.1 的命令行参数启动任务接口，
  因为 VM 单元（T12）还在用它们（单元不设 `ANDROMEDA_CONFIG`，仍用 `ANDROMEDA_LISTEN` 等 v0.1 变量）；足迹测量（T17）自 #391 起测 cli 镜像里按部署文件启动的 v2 内核，已不用它们。T04-5 已把任务接口挂到新端点表（下文 §4.5 现状）；
  v0.1 参数要等 VM 单元与 `andromeda-cli` 的 `taskd` 改用控制 socket 后再删（各属 Track B、C，删除与它们同一个 PR）。
  开发主机（`install_layout()` 不认识的平台，如 macOS）按 Linux 布局解析，再由 `[paths]` 覆盖。

进程的 umask 固定为 `0077`；需要组可读的目录（`logs/`、`harness.d/`）在创建时显式设权限。

### 4.3 启动序列

任一步失败都拒绝启动，并在 stderr 给出一条面向操作员的说明（哪一步、为什么、怎么修）。
不存在“降级成不安全配置继续跑”的路径。每一步的失败码、退出码与文案以 [F07 §3.5](./F07-recovery-update.md) 为准：
退出码 65（数据）与 78（配置）表示重试无用，`andromeda-init` 与 systemd 都不再自动重启；69、75 与崩溃按退避重启。
步骤编号被 F07 引用，**调整顺序时不要改编号**。

| 步 | 动作 | 失败时 |
|---|---|---|
| 1 | 读部署配置，校验属主与权限；关闭核心转储（进程设为不可转储，防止密钥与网关令牌落进转储文件，T05） | 说明哪个字段或权限不对 |
| 2 | 把账户名解析成 UID/GID；确认自己的 UID 是 `kernel` 账户且不是 0；确认 `lisa`、`agent` 不属于操作员组 | 拒绝以 root 运行；拒绝“工具账户是操作员”的配置 |
| 3 | 对状态卷加独占锁（`kernel/.lock`），保证单实例；检查 `kernel/` 及其子项的权限 | 已有实例在运行；或权限过宽 |
| 4 | 读 `VERSION`，需要时执行迁移（T03） | 迁移失败则保留原状并拒绝启动 |
| 5 | 载入内核签名密钥；首次启动时生成（T01 §4.14） | — |
| 6 | 打开审计日志并校验尾部哈希链（T03），写 `daemon.started` | 链损坏：按 T03 的规则处理 |
| 7 | 连接特权助手并握手，取得它实际具备的能力（T06）；再做环境探测，结合握手结果判定姿态（T07），写 `posture.determined`；握手报告 `cgroup.delegated` 为真时，把 `cgroup.base` 交给批准的来源检查（`OriginFacts.cgroup_base`，F04 §6.2.2 第 2 条），未委派时不交（那时的 `base` 是助手自己的 cgroup，不是派生的根）。来源检查在每次决定时从链接读当时连接的握手，不在建路由时复制一份：助手重连后的新握手可能报告别的 base（#287 复审） | 助手连不上：仍可启动，姿态记为降级，一切执行类请求返回 `sandbox_unavailable` |
| 8 | 更新启动计数（F07 §4.1）；载入当前代际；首次启动时由出厂脚手架创建第 1 代；当前代际不可用、或同一代际连续启动失败达到阈值时，回退到最近的良好代际（T08、F07） | 没有任何可用代际 |
| 9 | 载入策略：内置规则加当前代际的规则（T02） | 规则不可解析则按步骤 8 回退 |
| 10 | 打开密钥库，启动模型网关监听（T05） | 端口被占用 |
| 11 | 为 LISA 签发新的网关令牌（每次启动 `lisa` 前都轮换，T05）；检查 `kernel/safe-mode` 标记（F07 §5.1） | — |
| 12 | 绑定控制接口与只读接口 | — |
| 13 | 启动监督器，按依赖顺序拉起被管进程 | 单个进程失败不影响守护进程本身 |
| 14 | 启动调度器；写 pid 文件；若有 `NOTIFY_SOCKET` 则通知就绪 | — |

处于紧急停止状态（`kernel/stopped` 存在）时，步骤 13、14 跳过，进程保持可被操作员连接。
（实现与此的出入：第 14 步照常启动调度器，停止期间每次触发都跳过并记下，所以恢复时调度器不用再启动，见 §4.7 的现状。）

**关闭**（收到 SIGTERM 或 SIGINT）：停止接受新连接 → 停调度器 → 让进行中的请求在 5 秒内结束 →
经特权助手向被管进程发 TERM，等过宽限（`lisa` 是 `stop_grace_seconds`，代际的服务是各自清单的 `grace_seconds`）后 KILL → 写 `daemon.stopping` 并 fsync → 退出。
会话与信封留在磁盘上，重启后继续有效（姿态摘要变了的信封需要重签，见 T03）。

启动途中（第 12 步之前）收到的信号不等启动做完再关闭：见 F07 §4.1 的“退回计数”（`boot::boot_unless_stopped`）。

关闭的时间预算：init 在 TERM 之后只给 30 秒（T12 §4.6，systemd 单元的 `TimeoutStopSec=30`），所以各段都有上限（`boot.rs` 的常量）：

| 段 | 上限 | 说明 |
|---|---|---|
| 后台任务：自动良好标记、姿态的维护、变更的跟随 | 5 秒（`SHUTDOWN_GRACE`），三者共用一个期限 | 与下面两段**同时**进行；到时中止并记日志。以前没有上限，又排在停服务之前：磁盘或助手不应答时，init 的 30 秒可能在这里用完，服务没被停下、`daemon.stopping` 也没写 |
| 停调度器 | 5 秒（`SCHEDULER_SHUTDOWN`） | 与下一段**同时**进行：不再触发，在跑的运行收到 `KILL`，撤令牌、关会话；还剩 1 秒（`scheduler::ABANDON_WAIT`）时仍没结束的运行被放弃，由调度器自己撤它们的令牌、关会话、记 `killed`，进程在守护进程断开时由助手杀掉（`kind = exec`，断开即杀） |
| 进行中的请求 | 5 秒（`SHUTDOWN_GRACE`） | 到时中止；进行中的应用与回滚（各在自己的任务里）同在这 5 秒内等，到时在停服务之前切断，由下次启动第 8 步收尾 |
| 被管服务 | 15 秒（`SERVICES_SHUTDOWN`） | 按启动顺序的逆序，见 §4.6 |
| LISA 的令牌、网关排空 | 约 0.6 秒加至多 2 × 2 秒（`gateway::DRAIN_LIMIT`） | 吊销的重试、用量与审计的排空 |
| 删 pid 文件、写 `daemon.stopping` | — | |

合计约 25 秒，在 30 秒之内（#325 复审：调度器原来在请求之前单独等 15 秒，加上服务的 15 秒就超了）。

**现状（T04-4 第一至第四部分）**：[`boot.rs`](../../../crates/andromeda-daemon/src/boot.rs)，测试在 [`tests/boot.rs`](../../../crates/andromeda-daemon/tests/boot.rs)，第 10–11 步的在 [`tests/gateway.rs`](../../../crates/andromeda-daemon/tests/gateway.rs)。
`andromedad --config <文件>`（不带 `--check`）执行第 1–7、9、10、12 步、第 8 步的激活当前代际（及读它的预算）、会话服务、第 11 步（每次拉起 `lisa` 之前）、第 13、14 步（调度器、pid 文件、`READY=1`，见下）与关闭。
第 7 步（连接特权助手取握手、判定并记录姿态，T07 §4.8）放在会话服务之后，因为姿态要放进会话服务判定所用的内核上下文；
它的输出是 `Booted.helper`（`HelperLink`：当前的助手控制连接，断开与重连时更新，`connected()` 是就绪信号）、`Booted.posture`（`PostureState`，`changes()` 给出每次生效的姿态）和内核上下文里的姿态与摘要，见 [`posture.rs`](../../../crates/andromeda-daemon/src/posture.rs)。
`daemon.started.data.pending_steps` 现在为空（第 8 步的其余部分已做，协调方 2026-12-13）；`GET /v2/health` 的 `status` 在 `PENDING_STEPS` 非空时至多为 `degraded`。执行器服务在第 7 步之后紧接着打开（T06-10，[`executor.rs`](../../../crates/andromeda-daemon/src/executor.rs)），没有连上助手时 `/v2/exec` 答 `sandbox_unavailable`。执行器服务打不开时不拒绝启动，`/v2/exec` 答 `sandbox_unavailable`，健康检查的 `executor.open` 为 `false`、`status` 至多为 `degraded`（#349 复审）。
第 8 步的其余部分（启动计数、回退、恢复、出厂层更新、启动时的验证）由 Track B 的 T08 系列完成（协调方，2026-12-06、2026-12-13）。
第 7 步交给第 13 步的是 Track B 的助手链接（`posture::HelperLink`，会重连；第 13 步每次派生都从它取当时的客户端），
第 10–11 步交的是 [`gateway.rs`](../../../crates/andromeda-daemon/src/gateway.rs) 的 `GatewayStart`，由 `LisaTokens`（`LisaEnvSource`）填（`NoGateway` 只留给测试）。

- **第 13 步**（T04-6 第二部分）：在 `serve` 里、控制 socket 绑定之后（LISA 要连它）运行，监督器存进 `Booted.supervisor`。
  它是 Track C 的 `/v2/services` 路由要读的字段，那些路由接上之前，doctor 报 `services-not-served`。
  - **派生**：经第 7 步的助手链接（`impl Launch for HelperLink`：每次派生取当时连着的客户端；没有时按助手不可用处理，即最长退避、不计入崩溃窗口，助手连上或回来后服务随之起来）。
  - **管哪些服务**：监督器管内置的 `lisa`（T11 §4.2.2：harness 账户、`service-lisa` 档位、关键服务、`127.0.0.1:5757/healthz` 就绪、TERM 与 10 秒宽限），
    以及当前代际的 `harness/services/*.toml`：解析失败的单个服务记日志后略去，整组不合法时只拉起 `lisa`。
  - **登记而不拉起**：每个服务都登记，`/v2/services` 列得出来，重启也找得到它（`Supervisor::start_parked`）。
    - 安全模式扣住的关键服务登记为 `failed`（`HELD_DETAIL`，F07 §3.3），只有操作员重启才拉起（F07-A3），排在它之后的服务照常留在集合里等它。
    - 处于紧急停止时，每个服务都登记为 `stopped`，恢复时由钩子拉起。
  - **安全模式**：它的 `watch` 盯住关键服务的失败。`critical_failures()` 的第一个接收端在任何服务任务运行之前就建好，所以订阅之前发生的失败也不会丢。
  - **请求**：由 `KernelRequests` 构造。代际里的服务按 T06 §4.3.4，没有网络（v0.2.0 不给 `svc-*`：没有包过滤时 `allowlist` 只是协作式，会比没有网络更宽，留到 v0.3，见 T06 §4.12.11）；`lisa` 只有网关网络，环境按 T11 §4.2.3 **每次启动重建**，所用的令牌由第 11 步每次新签（`LisaEnvSource::for_next_start`），另加这次派生自己的 `harness-*` 出网凭据（`HTTPS_PROXY`、`HTTP_PROXY`，`NO_PROXY` 覆盖回环；尝试结束即作废，T06 §4.9.3）。
    `ServiceRequests` 因此改为异步、可失败：
    - 网关不在、或处于紧急停止（`Unavailable`）时按助手不可用处理：最长退避，不计入崩溃窗口，所以紧急停止期间操作员的重启也只是等到恢复。
      第 11 步的 `for_next_start` 给出类型化的 `LisaEnvError`：`Unavailable`（没有网关、紧急停止、磁盘满这类会自己过去的）映射为这里的 `Unavailable`；
      `Broken`（`lisa_web_token` 损坏、内核账户写不了令牌文件这类不会自己好的）映射为 `Refused`，计入崩溃窗口，`lisa` 因而最终 `failed` 并进入安全模式。
    - T11 拒绝的环境（`Refused`）算一次失败。
    - 拉起 `lisa` 前跑 T11 §4.2.4 的预检 P1（`InstalledLisa`：`package.json` 的版本与锁文件一致，`node --version` 与锁定的 Node 一致）。
      不一致时是 `Fatal`：服务立即 `failed` 并写明原因，审计 `service.exited{started:false, next:"failed"}`，不重试；这不是崩溃循环，所以不进安全模式。
    - P1 之后、签令牌之前跑 P2–P4（T04-11，[`drift.rs`](../../../crates/andromeda-daemon/src/drift.rs)；生产的预检是 `drift::KernelPreflight`，`LisaPreflight::before_start` 按检查给出等待、计数的失败或 `Fatal`，详情写明是哪一项）：
      - P2：`prepare_lisa_home`，结构目录与 Ring 0 条目的属主、组、模式；属于别人的、`LISA_HOME` 不是真实目录的拒绝启动（`Fatal`）。
      - P3：按安装的模板（`defaults/lisa-plugin/`）渲染并物化 `plugins/andromeda/**`（`hooks.json` 按钩子档位，部署配置还没有 `[lisa] hook_profile`，暂取 T11 的缺省 `minimal`），写系统技能，`config.env`、`.home/` 随 P2 一起；
        与出厂不同的覆盖并审计 `drift.reverted{check: "P3", ring0: true}`。写不成（模板缺失、渲染不通过）拒绝启动（`Fatal`）：没有门禁的钩子，LISA 不能运行。
      - P4：T08 §4.9 的漂移检查，见 §4.6 的“漂移扫描的接线”。生效的代际验证失败的变更、或还没经第 8 步启动时的验证（发布项 17）时，P4 不收编技能正文（`drift::adoption_held`）：
        P4 在启动时的验证之前，收编出的漂移代际会盖住它。
      - 定时运行（T04-9）调用的是同一个预检（`LisaPreflight::check`，P1–P4 合成一条原因）：漂移还原不了时这次运行跳过、写明 P4，不建会话、不签令牌（`a_scheduled_run_is_skipped_over_unreverted_drift`）。
    - 每次尝试结束（退出、停止、失败，或请求建好后没能派生）都调用 `ServiceRequests::ended`；`lisa` 借此吊销它的令牌（`LisaEnvSource::revoke`，T11 §4.2.2）。
      `LisaTokens` 记着最近一次 `for_next_start` 签的令牌 ID，只吊销它（定时运行的令牌不动）；没有未吊销的就什么都不做，所以可以重复调用。
  - **紧急停止的钩子**（T04-8）：第 13 步建好监督器后装上 `KernelStopHooks`。
    - 停止时停下所有在跑、待跑或在等依赖的服务（等依赖的显示为 `stopped`、说明以 `WAITING_PREFIX` 开头；#314 复审），并记住它们。
      `stop_all` 同时停全部服务，各按自己的停止信号与宽限，所以耗时以最慢的一个为界，而不是逐个相加（钩子的期限是 60 秒）。
    - 恢复时只重新拉起这些服务，以及启动时因停止而登记的服务，绝不拉起恢复那一刻安全模式扣住的关键服务（F07 §6）。
      被扣住的服务改登记为 `failed`、附 `HELD_DETAIL`（`Supervisor::hold`），而不是留着 `stopped`。
    - 经第 7 步的链接：`kill_agents` 是 `kill_all{tool, block_new}`（代理的执行以 tool 账户运行，00 §2.2），`kill_harness` 是 `kill_all{harness}`，恢复时先 `unblock{tool}`（T06 §4.12.8）。
      没有连着的助手时这些钩子报错，停止记为不完整（`Incomplete`），而不是声称杀掉了。
    - 网关的开关是 `model_gateway.stop_switch()`（`GatewayStop`，可克隆）：`set_stopped(true)` 在停止的标志置位之后调用，先等 `LisaTokens` 正在签的令牌签完（同一把 `turn` 锁），
      再在 G3 拒绝新请求、切断在途的交换、作废全部令牌（内存里立即生效，写盘重试）；`set_stopped(false)`（恢复）只清开关。
      `for_next_start` 与 `for_run` 也持这把锁，签完后再看一次标志，置位了就作废刚签的令牌并以 `Unavailable` 拒绝，所以没有令牌活过停止。
      `KernelStopHooks::gateway` 调用它（#315）；钩子只在第 13 步建好监督器时装上；助手没连上时第 13 步不派生，也就没有 LISA 与定时运行，不会签出令牌：
      第 13 步没有建成监督器（`Services::Failed`，或测试里没有助手）时第 14 步不启动调度器（`Booted::start_scheduler_with`，#325 复审补充），
      所以不会有停止撤不掉的运行令牌（测试 `no_schedule_runs_without_step_13s_supervisor`）。
  - **要求**（`Requirements`，fail closed，T06 §4.14，#320 评审）：经链接的每次派生要求三者之并（`start::require_reported`）：
    - 请求建好时的要求，即第 13 步的下限：助手当时的报告，没有报告时是 Landlock 与 seccomp；
    - 本次连接握手时报告的全部机制（`HelperLink::handshake()`，对这次连接固定不变）；
    - 助手现在报告的全部机制（`reported()`，含推送）。
    推送或被破坏的自检只能加、不能减。助手不再报告其中某个机制时，派生不发出，服务带着缺的机制名等待（`start::missing`；最长退避，不计入崩溃窗口），而不是在没有它的情况下运行。
    回来时少了机制的助手，同样让服务等到它重新报告该机制或 `andromedad` 重启（新的第 13 步以新的报告为下限）。
    服务**没有**固定的 Landlock + seccomp 下限（协调方决定，2026-12-06，#320 评审）：没有 Landlock 的主机按 T07 的设计降级运行并说明，
    姿态报 `landlock_unavailable`（T07 §4.6），doctor 的 `posture.sandbox` 一行警告“只有 UID 分离、NNP、rlimit”（T07 §4.10），只有 `sandbox_backend = none` 才失败，T02 再按姿态让相应动作询问。
    固定下限会让 LISA 恰好在这些主机上起不来；要守住的是服务永远不以比它启动时更少的机制运行，上面的并集与等待就是这个保证。
  - **个人数据**（T06 §4.11、§4.14）：tool 服务每次派生都把当前姿态的全部个人挂载放进 `hidden_paths`。
    tool 档位都隐藏个人挂载（执行器拒绝不隐藏的 tool 档位），服务也没有能解除隐藏的授权。`lisa` 的 `service-lisa` 档位不隐藏，所以它没有要隐藏的。
    每次派生隐藏了什么记在 `HiddenAtSpawn`（`Booted.hidden_at_spawn`）。
  - **新的个人挂载**：`start::restart_on_new_mounts` 在姿态变化稳定 2 秒（`MOUNT_SETTLE`）之后，对照姿态里实际的个人挂载与每个在跑的 tool 服务上次派生时隐藏的集合。
    有没隐藏的挂载就重启该服务，审计 `service.restarted{reason: "posture_changed"}`，新的派生会隐藏它。
    看的是实际的挂载，不是变化里的 `new_personal_mounts`，所以：审计失败后评估器把全部挂载列为新的，不会引起重启；一个反复挂上又卸下的挂载，至多让服务重启一次。
    `lisa`、已停止或失败的服务不动。
  - **等待的审计**：同一原因的等待只写一条 `service.restarted`，原因变了或服务启动过之后才再写，不再是每次退避一条（#320 评审：网关没接上时每分钟一条）。
  - **关闭**：在请求结束之后经助手停止全部服务，再写 `daemon.stopping`。
  - **测试**：在 `tests/boot.rs`（`step_13_*`、`personal_mounts_are_hidden_and_new_ones_restart_tool_services`、`a_spawn_requires_what_the_helper_reports`、`a_stop_stops_the_services_and_the_resume_starts_them_unless_held`、`a_lisa_that_fails_preflight_is_failed_and_not_retried`、`a_critical_crash_loop_under_step_13_enters_safe_mode`、`lisa_waits_for_the_gateway_and_never_starts_with_a_refused_environment`）与 `tests/supervisor.rs`（`the_first_critical_listener_misses_nothing`、`every_service_is_stopped_at_once`）、`tests/link_spawn.rs`（经链接的派生本身：对着假助手，推送撤回 Landlock 与 seccomp 后派生不发出、点名等待）。
  - **没有做**：
    - P5（就绪后的 API 版本），随 Track C 的 T11 接线；
    - 服务在 `andromedad` 重启后的重新接管（`on_disconnect` 仍为 `kill`）：v0.3 的后续工作，见 §4.6 的“与上文的差别”。

- **第 14 步**（T04-9 第二部分）：在第 13 步之后，三件事都做（#325 复审阻塞 1）。
  - **调度器**：`Booted::start_scheduler`，只在第 13 步建好监督器之后（上一条）；做什么见 §4.7 的现状。
  - **pid 文件**：调度器启动后写 `Paths::pid_file()`（运行时目录下的 `andromedad.pid`），内容是本进程的 pid 加换行，0644（不受 umask 影响），
    先写临时文件再改名，所以 doctor 的离线分支（F06 §4、T10 §4.8）读到的总是完整的一行；持着单实例锁，所以原来留下的文件是陈旧的，直接替换。
    关闭时在写 `daemon.stopping` 之前删除（只删仍是本进程 pid 的文件）。写不成（例如那里是个目录）只记日志，启动照常（本步没有自己的失败）。
  - **就绪通知**：监听开始服务之后向 `$NOTIFY_SOCKET` 发一个数据报 `READY=1`，只发一次（T12 的单元是 `Type=notify`）。
    变量由 `main` 读进 `Booted::notify_socket`；没有或为空时什么都不发。绝对路径或 `@名字`（抽象地址，只在 Linux 上有）；套接字不阻塞，发不出去只记日志。
    见 [`ready.rs`](../../../crates/andromeda-daemon/src/ready.rs)。
  - **测试**：`tests/boot.rs` 的 `step_14_writes_the_pid_file_and_notifies_readiness_once`（陈旧的 pid 文件被替换、0644、`READY=1` 恰好一次、关闭时删除）、
    `step_14_goes_on_without_its_pid_file_or_notify_socket`（失败注入：pid 文件的位置是目录、`$NOTIFY_SOCKET` 没人听，照常服务与关闭）、
    `notify_socket_forms`（未设或为空不发、相对路径拒绝、Linux 上抽象地址收得到，其他系统上报不支持）；
    `tests/scheduler.rs` 的 `step_14_runs_the_generations_schedules_with_real_tokens`（代际里的 `harness/schedules/`、真实的 `LisaTokens`、坏清单被拒）与 `no_schedule_runs_without_step_13s_supervisor`。

- **第 1 步**：`config::load` 之后把进程 umask 设为 `0077`（§4.2；`logs/` 以显式的 0750、运行时目录及其缺失的上层目录以 0755 创建；
  daemon 自建的 `logs/` 的组是内核账户的主组，`andromeda-operators` 组由镜像设好，T12），把核心转储大小限制设为 0，
  Linux 上再设进程不可转储（`PR_SET_DUMPABLE`）；做不到时以 `core_dumps_on`（78）拒绝。
- **第 2 步**：`accounts::resolve` 与 `check_own_uid`，同 `--check`，另加“自己是 `kernel` 账户且不是 root”。
- **第 3 步**：首次启动时建卷根（0755）与 `kernel/`（0700）；以 `O_NOFOLLOW` 打开 `kernel/.lock`（0600）并取独占锁，取到后把本进程 pid 写进去；
  取不到时 `instance_running`（75）的说明带持锁者的 pid。之后做与 `--check` 相同的属主与权限检查（锁文件也在其中）。
- **第 4 步**：T03 `ensure_volume`，错误码取 `MigrationError::code`。`state import` 的暂存目录（`$ANDROMEDA_HOME/.import-*`）存在时以 `import_pending`（65）拒绝，
  修法是以 root 停机重跑 `andromeda state import`（T10-18）；`tests/boot.rs` 的 `a_bad_volume_is_refused_at_the_step_that_finds_it` 覆盖。
- **第 5 步**：内核签名密钥是 `kernel/keys/signing.key`：64 个小写十六进制字符加换行，0600，原子写入（临时文件、fsync、rename、fsync 目录）。
  只在卷刚初始化、或 `keys/` 整个不存在（`factory-reset --level all`、状态导入：F07 §4.4 规定密钥永不导出）时生成（种子 = SHA-256(4 个 v4 UUID)，即工作区现有的 CSPRNG）；
  新的 `keys/` 先在 `kernel/.keys.<uuid>.tmp/` 里写好密钥再整个改名到位，所以中途被打断的首次启动不会留下一个没有密钥的 `keys/`（下次启动会清掉残留的临时目录）；
  已在用的卷上 `keys/` 还在而密钥文件不见了，按丢失处理，以 `signing_key_invalid`（65）拒绝，不悄悄换钥（换钥会让全部信封失效）。存在但不是 32 字节种子时同样拒绝，**不覆盖**。密钥 ID 按 T01 §4.14。
- **第 6 步**（T03 §4.9.1）：审计按 §4.4.3 打开校验 → 账本 → 会话日志恢复（以审计尾为界）→ 启动写者 → 结算上次留下的预留 → 迁移日志里待审计的 `volume.migrated` →
  `daemon.started`（同步），`data` 含版本、pid、卷状态、签名密钥 ID 与是否新生成、审计链状态、`recovered{audit_truncated_bytes, ledger_truncated_bytes,
  ledger_reserves_settled, sessions_recovered, sessions_corrupt, session_records_dropped, sessions_moved_to_closed, session_ghosts}`、`pending_steps`。
  账本或会话日志打不开（I/O）为 `storage_unreadable`（65）。
- **第 8 步（T04-4 第三部分）**：打开代际库（`generations/`），首次启动写第 1 代，并让 `harness` 链接指向当前代际的物化视图（T08 `ensure_active`，按本镜像的出厂层）。
  失败以 `no_usable_generation`（65）拒绝启动：harness 绝不跑在旧目录里残留的东西上——`harness` 是真目录（代际之前的布局）时挪到 `harness.d/pre-generations` 留给 operator，
  是指向别处的链接时被替换，都在第 9 步读规则之前；测试 `the_harness_never_runs_on_an_old_directory` 在两处各放一个放宽规则的 `policy/99.toml`，断言它没有被编译
  （同一文件放进出厂层时会被编译，作对照）。第二次启动复用同一个视图目录、不写新代际（`step_8_activates_a_generation_and_refuses_without_one`）。
  - **偏差：不尝试 `good`**（评审 #274）。本节的表与 F07 §4.1 要求当前代际不可物化时回退到 `good`（按协调方的决定，结果应是有条件回退，或安全模式加待处理项）；
    本版直接拒绝启动。为此失败的说明点名当前代际，`good` 存在且不是当前代际时修复提示是回滚到它（`rescue rollback --last-good`），**不**给 F07 §3.5 这一行的
    `factory-reset` 或 `restore-backup`；只有 `good` 就是当前代际（或没有 `good`）时才给（测试 `a_damaged_current_generation_points_at_good_not_at_a_reset`，当前代际缺对象）。
  - **第 8 步的其余部分（T08，Track B，协调方 2026-12-06、2026-12-12；#345 评审后）**：按 F07 §4.1 的顺序实现在 [`start_recovery.rs`](../../../crates/andromeda-daemon/src/start_recovery.rs)，测试在 [`tests/step8.rs`](../../../crates/andromeda-daemon/tests/step8.rs)。`pending_steps` 已不含 8；本条最后的"还没有的"是记下的缺口，不是待做的步骤。
    - **先恢复**（`ensure_active` 之前，在任何东西读 LISA 树或视图之前）：T08-8 的 `recover`，把 LISA 域还原到 `current`。这时执行器还没起来（第 7 步在后），软件包步骤的撤销一律失败：被打断的应用照常回滚，跑过软件包步骤的保留日志。执行器打开后（`ExecPackages` 建好、变更服务开门之前），`start_recovery::recover_packages` 用真正的包步骤再恢复一次这些日志（#380 review）：撤销成功就清掉日志；撤销失败或包的状态说不清时，审计 `generation.rolled_back`（`reason: "interrupted_apply"`、`recovered: true`、`packages_left`），留给运维，再确认日志，免得之后每次应用都答 `recovery_pending`。每次启动只试一次：助手没连上时撤销失败，包立即交给运维。
    - **切换了但没确认的激活**（例如 T04-11 第二部分的 `settle` 中途崩溃）保持 `current`（F07 §4.1）。先补写它的制造者在确认前本该写的记录，再确认日志：
      - 回滚产生的代际：补写 `generation.rolled_back`；
      - 漂移采纳：补写 `drift.adopted`；
      - 变更：补写 `generation.activated`，验证没有结果时标 `verified: false`。
      - 都带 `recovered: true`，记录可能重复一次。
    - **不经 #244 的门槛就不回滚**（#345 评审次要 1）：没有验证结果的变更不回滚。启动本身会跑验证所查的东西，稳定不下来的代际由启动计数接住。
    - **只回滚验证记录为失败的变更**：这是 T08 §4.8 第 9 步的回滚，被打断的 `settle` 没来得及做。由 `system` 回滚到它替换掉的代际（不论有没有日志），审计 `generation.rolled_back`（`reason: verification_failed`），这次变更跑过的软件包写进 `packages_left`。回滚产生的代际永不回滚。
      - LISA 的写入挡住回滚（`drift_pending`）时先扫描。漂移全是自由类时，按带污点采纳（`drift.adopted`）再试一次。有受保护的漂移时不采纳：采纳会让漂移代际盖过失败的代际，之后的启动就不会再回滚它（#345 复审）。仍挡住就不拒绝启动，失败的变更保持当前、失败记录留到下次。
    - **启动时的两种回滚，按这个顺序，不要再接第三种**（与 Track A 商定）：
      1. 第 8 步的恢复只回滚验证记录为失败的变更，回到它替换掉的代际（T08 §4.8 第 9 步，`settle` 本该做的）。没有验证结果的不回滚。
      2. 第 8 步之后，安全模式的标记（启动计数造成的也在内）经有门槛的回滚端口回退到 `good`（#336 的 `FallbackToGood`）。
      - 计数进入安全模式时用的服务名 `andromedad` 不是监督器的服务，第 13 步没有可拉住的。安全模式保持到以下任一发生：内核稳定（`SafeMode::settled` 放开它，审计 `safe_mode.cleared{how: "settled"}`）；回退做成后的 `lisa_ready`；`rescue clear-safe-mode`。稳定不放开三种标记：回退还在等 `lisa.health` 的；要人的（它的待处理项不能在循环的代际仍是当前时消失，#244）；回退写出了代际、但它的验证失败或被打断的（F07 §4.3 第 3 步，停在安全模式）。没有尝试（不能回滚的构建）或回退什么都没写（`NotMade`）的，稳定时放开。`health.safe_mode.service` 显示 `andromedad`。
    - **交给变更服务的结果**：每个被处理的日志带一个结果（`Activated{generation, previous, verified}`、`RolledBack{failures}`、`NotActivated`），放在 `Booted.recovered_changes`。变更服务在第 10 步末尾才打开，由它（Track A 的 `ChangeService::recovered`）把卡在 `applying` 或 `verifying` 的记录收尾；不是变更的日志（回滚、采纳）它忽略。已接上（#347）：先交这份列表，再对仍卡着的记录问 `outcome_of`，`Unknown` 不动它（T08 §4.6）。
      - `start_recovery::outcome_of(store, change)` 从存储得出同样的结果：找出来源记着这次变更的代际，看它的验证结果，以及失败后是否跟着回滚。失败后跟着的回滚可能隔着一次漂移采纳，按父代际一路找过去。这样第 8 步之后的启动失败或崩溃不会丢掉变更的结果，变更服务随时都能问（#345 复审次要 2）。`rollback_to` 例外：回滚的代际只记去向，存储说不出它的结果，`outcome_of` 答 `Unknown`，它的结果只在第 8 步的 `recovered_changes` 里。
      - 回滚产生的代际（人提的 `rollback_to` 也是变更记录）、漂移采纳都按它自己的验证结果报告，不假定通过；回滚被 LISA 的写入挡住时报告为仍是当前、未验证，不报告为已回滚（复审次要 1）。
      - 没有日志时，变更的软件包步骤装了什么不知道，`packages_left` 记 `null`，不记空（ADR 0007，复审次要 4）。
    - **激活的审计**：首次启动写第 1 代、出厂层更新写新代际，各记一条 `generation.activated`（`source` 为 `factory` 或 `factory_update`）。覆盖层被丢弃时带 `overlay_dropped`，这条记录就是给 operator 的通知（另有日志）。
      出厂层更新里覆盖仍压着新出厂内容的文件（冲突项）记在同一条的 `conflicts`、`conflict_paths`（前 32 条）、`conflicts_unlisted`，覆盖保留与否记在 `overlay`（`kept` / `dropped`；丢弃时冲突项为 0）（T08 T08-14 的“冲突项”，发布项 30），
      冲突项是否确切记在 `conflicts_exact`（旧出厂列表读不了时为 `false`，是上限），另记一条警告日志；当前代际是 `factory_update` 而审计里没有它的这条记录时（上次启动在激活与记录之间结束），按元数据补写一次，记 `rederived: true`（#410 评审）；
      日志被裁到那次升级之后、查询到了上限或读失败时说不清有没有，只记警告、不补写，所以至多补一次（T08 §4.1，#410 复审 N1）；
      激活结果是 `Booted.activated`（`Activation`，带全部冲突项）。
    - **启动计数**（`kernel/boot.json`，F07 §5.1 的格式，0600，原子写）：每次启动在激活当前代际之后计一次。
      - 同一代际已有 3 次没稳定、且 `good` 存在而不是当前代际时，这次内核自己的崩溃循环进入安全模式（服务名 `andromedad`）。紧接着的安全模式决定按 F07 §4.3 第 2 步经启动的回滚端口回退到 `good`：每个代际一次，要人时是标记里的待处理项（#345 评审阻塞 1）。
      - `good` 就是当前代际时没有可回退的，只写日志。
      - **失败即关闭**：计数读不了或版本不认识时挪到 `boot.json.unreadable-<时间>`，按已达阈值计（ADR 0007）；计数或安全模式标记写不进去时以 `boot_count_unwritable`（第 8 步，65）拒绝启动。记不下自己的启动可能崩溃循环而无人察觉，写不进标记则 `health` 什么也看不到（#345 复审次要 5）。
      - **进入之后计数重来**（#345 复审阻塞）：进入安全模式的那次启动把计数清零，由安全模式接管这次循环（它的标记、决定与待处理项）。所以有人清掉安全模式（`rescue clear-safe-mode` 只删标记）之后，下次启动不会马上再进入；循环继续的话，过 3 次会再进入。
    - **清零与退回**：
      - **稳定**（F07 §4.1：60 秒内没有关键服务失败，即这段时间标记里没有新增服务；从第 12 步算起，第 13 步紧随其后）就清零，并把内核自己的 `andromedad` 从标记里放开；标记只剩它时随之删除，这次循环的安全模式就此结束（#345 复审阻塞）。这段时间有关键服务失败则两者都保留；
      - 在那之前优雅停止，退回本次的计数；
      - 第 12 步绑不上套接字（`socket_in_use`）退回本次的计数；
      - 其他启动被拒，除非是代际自己的原因（第 8 步，或 `generation_policy_invalid`），也退回本次的计数（F07-A6）。
    - **启动时的验证**（T08 §4.8 第 9 步，Track A 的 T04-12 回答，协调方 2026-12-13）：内核开始服务之后（第 13、14 步之后，LISA 与各服务刚按这一代拉起），当前代际没有验证结果、来源是变更或出厂层更新、又不是第 1 代时（`Meta::needs_start_verify`），后台跑一次与激活相同的检查：`policy.load`、这一代每个服务的 `service.ready`、`lisa.health`、相对父代际变了的工具的 `tool.selftest`，模型可能变了且录入了 key 时的 `model.route`。什么都不重载（每个部件已经跑着这一代），结果写进 `meta.json`。实现在 [`activation.rs`](../../../crates/andromeda-daemon/src/activation.rs) 的 `verify_at_start`，由 `serve` 调用，测试在 `tests/step8.rs`。
      - 变更的代际按 `settle` 收尾：失败时在它仍是当前时回滚到它替换掉的代际（`rollback_if_current`，提出者 `system`，审计 `generation.rolled_back`），变更记录随之转 `rolled_back`；通过时记录的 `result` 改为 `verified: true`（`verified_at: "start"`），之后的启动不再当它未验证；回滚不成时保持当前、内核上下文指向它，失败记录是给人的待处理项。
      - `policy.load` 用真实的重载（重新编译这一代的规则并生效，即第 9 步做过的），不是假答；当前代际在存储锁下重新确认（仍是当前、仍未验证）后才开始检查；检查期间锁放开（发布项 45，T08 §4.8“锁”），记录前持锁复查，并发的激活不会让结果记到别的代际上（#395 评审）。
      - **验证期间不激活**（协调方 2026-12-14，#467）：启动时的验证没有日志，所以 `Booted::verify_at_start` 在开始服务之前就打开窗口（`PartsCell::start_verifying`），到验证的任务结束（含失败后的回滚）才关上；期间内核的 applier 拒绝变更的应用与代际回滚：409 `generation_conflict`，`details.reason: "start_verification_pending"`，什么都没动，变更仍是 `approved`、批准未用，客户端重试。记录前的复查是兜底：存储仍被挪动时（例如强制改了 `current`）算被取代，只记日志，变更记录的 `result` 加 `reason: "superseded_at_start"`（仍是 `verified: false`），不算人要处理的事项。
      - **漂移收编等启动时的验证**（发布项 17）：LISA 预检 P4（#372）在第 13 步拉起 `lisa` 之前收编自由漂移，比这里的验证（第 13、14 步之后）早；收编出的漂移代际会成为当前代际，而这里只验证当前代际，
        还没验证的出厂层更新或变更代际就永远不会验证。所以 `drift::adoption_held` 在生效的代际（当前代际，或在它上面只有漂移收编时的下面那一代）`needs_start_verify()` 时扣住收编（`verify_pending`），
        P4 与运行中的扫描都一样：受保护的漂移照常还原，技能正文留着，扣住审计一次（§4.6“漂移扫描的接线”）。这里记下的结果通过后收编恢复；
        出厂层更新失败时它留在当前（下一条），收编继续扣住（`current_unverified`，#385 的 `failed_in_force` 不论来源，失败即关闭）。
        测试 `drift_is_adopted_only_after_the_start_verifies_an_image_update`（P4 不收编、验证记下结果、收编恢复；health 的 `generation.current_verified` 先 `null` 后 `true`，扣住期间不是 `degraded`）、
        `drift_is_never_adopted_over_a_factory_update_that_failed`（`verify_pending` 转为 `current_unverified` 各记一次）、`the_hold_looks_through_drift_adoptions_to_the_generation_in_force`、
        `a_change_waiting_for_the_starts_verification_holds_adoption`、`a_drift_chain_past_the_walk_bound_holds`。
      - **出厂层更新失败不回滚**：回滚用的是当前镜像的出厂层（F07 §3），回到它的父代际只会再做出相同的内容（`factory_digest` 不变，还可能把失败的覆盖带回来）。失败记录写进 `meta.json`，就是给人的待处理项（T04-12），内核上下文指向它；健康检查里也看得到：`generation.current_verified` 为 `false` 时健康为 `degraded`（#385）；漂移的采纳也因它暂停（`failed_in_force`，`current_unverified`）。变更代际在启动时 `Unrecovered`（回滚不成）也一样：不另建待处理项、不改变更记录（仍是 `applied`、`verified: false`，不产生 #378 那样的新项），给人的就是 `meta.json` 里的失败记录。
        - **人能做的**：覆盖在新出厂层上出问题时（例如一个操作员加的工具的自检、一个变更带来的服务）：
          - 今天就能做的：在带覆盖的当前代际上提交一个修正的变更（改掉出问题的那部分），经人批准后应用，新代际照常验证；
          - `sudo andromeda rescue factory-reset --level harness` 回到只有出厂层的代际（回滚到第 1 代，底层函数在 `tests/step8.rs` 有测试；CLI 入口随 #373 落地），再把修正作为变更重新应用。**不要**回滚到带覆盖的那一代：那样保留新的 `factory_digest`，把失败的覆盖原样带回来，而且不在启动时验证（回滚的结果不验证）；
          - `rescue rollback --last-good` 在这里**没用**：更新原样带着覆盖，回滚会再做出相同的内容。
          - 出厂层本身有问题（镜像缺陷）时，按 F07 §5 与运行手册 D 换回上一个镜像、挂同一组卷启动（手工步骤，没有测试）。
      - 安全模式拉住服务时不跑（它们的 `service.ready` 会因被拉住而失败，与代际无关）；停止时还在跑的验证被打断，结果没写下，下次启动再验。回滚产生的代际、回退、漂移采纳都不在启动时验证。
      - 回滚这里不跑软件包步骤（`NoPackages`）：执行器的软件包步骤随 T08-10（#380）接上。
    - **下次启动回滚的变更记录**：运行中验证失败、没回滚成的变更是 `applied`（`verified: false`）；下次启动第 8 步的 `failed_current` 回滚它的代际时，`ChangeService::recovered` 把这条记录转 `rolled_back`（`result` 保留它做出的代际，`rolled_back_at: "start"`，内核审计 `change.rejected`）。这是"终态不再变"唯一的例外，只对未验证的 `applied`；验证过的 `applied` 从不在恢复时变动。这一轮的列表因崩溃丢了时，`settle_stuck` 也会按存储的回答处理这样的记录。
    - **记下的缺口**（不是待做的步骤，`pending_steps` 为空）：
      - 启动时的回滚端口是 #336 的 `FallbackToGood`，启动计数进入的安全模式（`start_recovery::count`）与紧接着的安全模式决定共用这一个端口；生产闸门是 `AskFirst`，所以回退都要人（见 T04-12 的现状）；
      - 当前代际不可物化时**自动**回退到 `good`（F07 §4.1 第 4 行）留到 v0.3：本版拒绝启动并提示 `rescue rollback --last-good`，这次回滚不读损坏的当前代际，`tests/step8.rs` 用底层函数证明这条回路能走通（T08 §4.10）；CLI 的 `rescue rollback` 入口随 #373 落地。自动回退要经 #244 的门（生产是 `AskFirst`），回退之前也没有可用的视图让启动继续；
      - 启动时的验证依赖 #340 B 部分的检查端口：`tool.selftest`、`model.route` 与 `packages.present` 还没有接上的检查会失败，出厂层更新会因此记为验证失败（不回滚，给人的待处理项）。
- **第 9 步**：规则 = 内置规则（`lib/policy/builtin.toml`）+ 当前代际的 `policy/*.toml`（经第 8 步的 `harness` 链接读，按文件名排序；没有这个目录就只用内置规则）。
  第 1 代就是出厂默认，所以首次启动的规则与此前相同；会话服务的内核上下文用这个代际号。
  编译失败时先单独编译内置规则：单独也失败才是 `builtin_policy_invalid`（镜像缺陷）；否则是当前代际的 `generation_policy_invalid`（65，F07 §3.5），说明点名代际与文件，
  修复提示同第 8 步（`good` 不同则回滚到它，否则出厂默认是镜像缺陷、overlay 可用 `factory-reset --level harness` 丢掉）；读不了代际的 `policy/` 也是这个码。
  **偏差**：本节的表要求这种情况按第 8 步回退，本版拒绝启动（同上）。测试 `a_generation_policy_that_does_not_compile_is_the_generations`。
  **缺口**：缺 `policy/` 目录现在意味着“只用内置规则”，而此前出厂层缺默认规则会拒绝启动。没有模板就建不了会话，所以基本是失败关闭；但同一代际下已有的信封会继续运行，
  少了默认规则里 `git_push` 的询问，执行上限也更宽。这与“出厂层变了、在同一代际号下重新物化视图”是同一个缺口，随 T08-14 解决。
- **第 10 步（密钥库部分，T04-4 第二部分）**：按 `[secrets]` 选后端（本版只有 `file`，其他值以 `secrets_config_invalid`（78）拒绝），打开 `kernel/secrets/` 的密钥库
  （`secrets_unavailable`，65），再以内置的服务商注册表（`lib/providers/builtin.toml`，代际的覆盖与路由随 T08）编译出 `CompiledModels`（`builtin_providers_invalid`，65）。
  三个端点挂在控制口上（[`secrets.rs`](../../../crates/andromeda-daemon/src/secrets.rs)，逻辑在 T05 的 `secrets::api`）：`GET /v2/secrets`、`PUT`/`DELETE /v2/secrets/{name}`，
  只允许 operator 与 host（端点表）。`PUT`、`DELETE` 在阻塞线程里运行，审计回调同步写入 `secret.set` / `secret.deleted`，**先于**改动、在密钥库的写锁内；
  审计写不进去即 503 `storage_unavailable`，什么都不改。任何层都不记请求体。`PUT` 请求体的清零只是尽力而为：处理函数自己的副本用后清零，
  访问层与 hyper 的缓冲没有；真正的控制是第 1 步设的不可转储与无核心转储。密钥库的恢复报告（删掉的临时文件、孤立的值与元数据、被忽略的文件）只记名字与路径。
  `--check` 也检查 `[secrets]`。
  **`[secrets] import_dir`**（T05 §4.2.2，编排平台注入的密钥）：在打开密钥库之后导入（`secrets::import`）。每导入一项写一条同步的 `secret.set`（`source` 为 `import`，`set_by` 为 `kernel`），
  值没变的不再写；跳过的项与写不进去的项只按名字与路径记日志。目录列不出来、或某项的审计写不进去，以 `secrets_unavailable`（65）拒绝启动（#315 评审：此前只告警）。
  **模型层**：注册表是内置的服务商表加当前代际的 `harness/models/providers.toml`（覆盖）与 `harness/models/routes.toml`（路由），文件在第 8 步读。
  先单独编译内置表：不过是 `builtin_providers_invalid`（镜像缺陷）；加上代际的层不过是第 8 步的 `no_usable_generation`（65），说明点名 `models/`。没有路由时每个模型请求都被拒（`no_routes`，T05 §4.5）。
- **第 10 步（模型网关与出网代理，T04-4 第四部分）**：[`gateway.rs`](../../../crates/andromeda-daemon/src/gateway.rs)。
  - **配置**：`[gateway]` 在第 1 步与 `--check` 里校验（未知键、为 0 的上限、请求体大于内存额度、超时不一致：`config_invalid`，78）。
    打开密钥库时一并载入网关令牌的哈希（`kernel/secrets/gateway_tokens.json`）：读不了是 `secrets_unavailable`（65）；文件损坏则丢弃全部令牌并告警，LISA 下次启动时拿新令牌（T05 §4.12）。
  - **监听**：第 10 步自己绑定 `[listen] gateway`。绑定不上即 `gateway_bind`（69），失败文件与 `daemon.stopping` 同上。
    `Booted::serve` 在控制 socket 绑定之后、第 13 步拉起 LISA 之前开始接受连接。关闭时它在控制 socket 停止接受的同时立即停止接受（不等 5 秒宽限，#315 评审），进行中的请求继续；
    服务停完后作废 LISA 的令牌（LISA 已停，下次启动再签；T05 §4.12 只在崩溃时保留），先等计量把已完成的请求记进账本、再等审计队列写完（各最多 2 秒），然后写 `daemon.stopping`。
  - **请求管线**：`Upstream`（系统根证书或 `[gateway] ca_bundle`；一张都载不进来时记错误，之后每个上游请求都失败）外面包 `Metering`。
    - 账本是 T03 的 `UsageStore`（`KernelLedger`）：`record_model` 即 `UsageStore::record`，`totals` 按同名的键；
      `GET /v2/usage` 的行由按小时桶聚合，只算模型来源，T03 不记的字段（失败数、缓存 token、估算请求数）为 `null`；按会话不从小时桶回答：v0.2.0 不记录按会话的用量历史，operator、host 问得到 400 `per_session_usage_not_recorded`（记录它是 v0.2.x 的工作项）。
    - 预算取当前代际 `harness.toml` 的 `[budget]`，在第 8 步读。没有该文件即不设上限；校验不过以 `no_usable_generation`（65）拒绝启动，网关不会在没有代际预算的情况下运行。
    - 审计经 T03 审计日志（`KernelAudit`）：`model.request` 为 `Batched`，其余（`budget.exceeded`）同步。`Metering` 与监听器用同一个 `AuditPipe`。
  - **出网代理**：不是 origin-form 的请求（`CONNECT`、绝对 URI）交给 T06 的出网代理（`EgressHandoff`）。它的策略是 T02 的 `decide_egress` 与 `denied_address`（`RulesEgress`，用第 9 步的规则）。
    凭据表是 `Booted.model_gateway.egress_credentials`，第 7 步签发 `exec-*`、`svc-*`、`harness-*` 时写入；在那之前为空，代理一律回 407。
  - **紧急停止**：处于紧急停止时，网关在启动时就停住（G3 返回 503 `stopped`），并再次作废全部令牌。
  - **启动时作废**：令牌库载入之后、开始接受连接之前，作废全部令牌（`revoke_all`：只会签发 LISA 与心跳两种，`probe` 从不签发；一次写盘失败也不会漏掉另一种）。
    被管进程随助手的连接一起被杀（`on_disconnect = kill`），活不过重启。作废在内存里立即生效，所以一次没写进盘的作废不会在重启后让令牌复活（#315 评审，#321 的前提）。
    测试 `an_unwritable_start_revocation_still_revokes_every_token`（`gateway.rs` 的单元测试：令牌目录只读时两种令牌在内存里都已作废）。
  - **导入**（`[secrets] import_dir`）：先审计后存值。逐个写 `secret.set` 并同步，再存；记录写不进去时那一个与之后的都不存，拒绝启动（`secrets_unavailable`）；
    记录写了却存不进去时也拒绝启动，下次启动重新导入（再写一条记录）。测试 `an_import_is_audited_before_it_is_stored`（`secrets.rs` 的单元测试）。
  - **作废写不进去时**（T05 §4.6.2）：令牌在内存里立即作废。启动时的 `revoke_all`、逐个令牌的、心跳的、紧急停止的 `set_stopped` 及其重试、关闭时 LISA 的作废都经 `revoke_persisted`（启动 LISA 前作废上一个令牌写不进去时，拒绝这次启动，不记这条）：
    共三次尝试（间隔 0、100、500 毫秒），都没写进盘则记错误日志并记一条 `token.revoke_failed`（主体 `kernel`，`what` 为 `start`、`lisa`、`heartbeat` 或 `all`，字段见 T05 §4.6.2）。
    记录只排进网关的审计管道、不等待写完，作废不会卡在审计上。下次启动会再作废全部令牌，所以它活不过重启。
  - **没有接的部分（都从严）**：
    - A 模式（会话归属，`Metering::with_sessions`，T05-16）：模型请求都记为无归属，内核上下文的 `brokers.gateway` 仍为假。
    - `EgressGrant::Live`（按当前代际与活着的信封逐次判定）：一律以 `live_grant_pending` 拒绝，随第 7 步签发凭据时接入。
    - 代际切换时的 `set_models` 与 `set_budgets`（T04-11）：网关用启动时第 10 步编译的注册表与第 8 步读的预算。
    - `GET /v2/usage` 已挂上（发布项 41，[`usage_api.rs`](../../../crates/andromeda-daemon/src/usage_api.rs)）：T05 的 `views::usage`，
      行取 T03 的小时桶（`KernelLedger`），所以按会话（`by=session` 或 `session=`）不从这里回答：v0.2.0 不记录按会话的用量历史，operator、host 问得到 400 `bad_request`、`details.reason` 为 `per_session_usage_not_recorded`（账本没坏，所以不是 503）；harness 问是 403（T05 §4.11.4），`viewer` 因没有脱敏器得到 403。
  - **模型端点**（T05 §4.11.1–§4.11.3，T05-12、T05-13）：[`models_api.rs`](../../../crates/andromeda-daemon/src/models_api.rs) 挂上 `GET /v2/models/providers`、`GET /v2/models/routes` 与 `POST /v2/models/probe`，
    主体按端点表（两个读接口 harness、operator、host，探测 harness、operator、host 且紧急停止时 503）。两个读接口表里列了 `viewer`，但没有脱敏器，访问层对 `viewer` 一律 403（00 §4.3 的 `viewer` 例外）。
    - 读接口是 T05 的 `views::providers` 与 `views::routes`，用网关最后装上的注册表与路由（第 10 步，或激活的 `reload.gateway`）与那次编译的 `Finding`（`GatewayPorts` 里一起换）；
      代际号取内核上下文的代际（`BootContext::set_generation`：每次激活结算，回滚与否，以及漂移收编与启动都设它，在引起它的请求回答之前），就是变更比对的代际，`setup` 拿它当 `base_generation`（#453 评审：此前只在 `reload.gateway` 时更新，不动模型的激活之后两个读接口仍报旧代际，`propose` 拒绝）。
      不动模型文件的激活不重载网关，模型与它们的 `Finding` 不变，仍是生效代际的（改模型、路由或 `harness.toml` 的变更与它们的回滚才重载）；只有代际号前进。不用 health 的 `generation.current`：它读存储的指针、缓存 `GENERATION_TTL`，激活之后最多这么久仍是上一代。
      `secret_present` 与路由告警里的 `secret_missing` 按此刻存着的 key 算。`degraded` 恒为 `null`：模型层编译不过的代际在第 8 步（`no_usable_generation`）或激活时就被拒，内核从不只靠内置层运行（与 T05 §4.12 那一行不同）。
    - 探测是 T05 的 `Prober::handle`，用新请求所用的注册表；与 `model.route` 验证项共用一个 `Prober`，所以共用 5 秒缓存。结果是数据，失败也是 200（`ok: false`）；请求体不对 400，未注册的服务商 422 `provider_unknown`。
    - 测试 `tests/models_api.rs`：各读接口的形状与谁拿得到（内核账户、tool 与 `viewer` 403），key 录入后 `secret_present` 与告警随之变化；`reload` 之后显示新的路由，代际号随内核上下文；
      `tests/applier.rs` 的 `the_model_views_name_the_generation_an_activation_settled`：经真正的激活应用一个不动模型的变更（计划任务），两个读接口报新代际，以它为 `base_generation` 的变更被接受；
      探测经 TLS 的 mock 服务商：没有 key 是 `secret_missing`、被禁用的是 `disabled`（都不发请求），有 key 时 `ok`、列出模型、样本只给 operator 与 host，列表里没有的模型 `model_listed: false`（5 秒内用缓存的列表，不再问服务商），之后 `last_probe` 出现在服务商列表里；422、400、紧急停止时 503。
      mock 只把真实主机名之外的 `GET /v1/models` 当作 `OpenAI` 族，所以探测的测试用 `openai` 服务商。
- **第 11 步（LISA 的网关令牌）**：第 13 步每次拉起 `lisa` 之前调用 `gateway.lisa.for_next_start()`（`LisaTokens`）。
  - **令牌**：作废 LISA 之前的令牌，再签一个新的（绑定 harness 账户的 UID，无有效期、无自身预算）。
    用它解析 T05 的 `LisaModelEnv`：其中只有指向本网关的地址与令牌，从不含服务商密钥。
  - **web 令牌**：附上内核密钥 `lisa_web_token`，即 `kernel/secrets/lisa_web_token`：64 个小写十六进制字符加换行，0600，首次使用时原子写入，重启后不变。
    第 10 步经描述符载入它（目录与文件都不跟随链接，属内核账户，目录 0700、文件 0600 或更严，没有硬链接，内容合法），不符即以 `secrets_unavailable` 拒绝启动，
    并把值登记到会话服务的密钥扫描（`KernelValues`，T05 §9 第 8 条）；运行中损坏时那次 `lisa` 启动以 `Broken` 被拒，文件不覆盖；删掉后下次启动 `lisa` 时重新生成并登记。创建时的临时文件名是密钥库自己的 `.tmp-…`，中途崩溃由密钥库的恢复删掉，不留副本。
    **放在文件里而不进 T05 的密钥库**（#315 评审要求记下决定）：库里的值只在网关 crate 内经 `expose()` 读出（T05 §4.2 列出了全部调用点），守护进程要读它就得加一条读出路径；
    库的端点还会列出它、允许 operator `PUT`/`DELETE` 它（T11 §12 第 14 行的“保留名”尚未实现）。协调方 2026-12-12 决定保持文件，条件是登记到会话记录的密钥扫描（T03 §4.13）等四条，见 T05 §9 第 8 条。T04 的使用方（Track A）同意此做法。
  - **出错**：只拒绝那一次 `lisa` 的启动，从不拒绝内核启动（F07 §3.5 第 11 步没有失败码）。紧急停止期间不签。`LisaEnv` 的 `Debug` 只列变量名。
    出错分两种（`LisaEnvError`）：`Unavailable` 是等待（紧急停止、空间不足、调用被打断或忙）；`Broken` 是不会自己好的（`lisa_web_token` 内容不对、其他 I/O 错误如权限、令牌库的非 I/O 错误），算一次失败。
  - **定时运行（第 14 步，T04-9 用）**：`gateway_start.runs`（`RunEnvSource`，同样由 `LisaTokens` 实现）给每次定时运行签一个自己的 `heartbeat` 令牌：
    绑定 harness 账户的 UID，带清单的 `[budget]`（在会话预算之上，计在内存里），以运行的墙钟时间为有效期（为 0 拒绝），并记下这次运行的会话
    （`LisaTokens::run_session`；A 模式（T05-16）接上后，会话查询据此拒绝这个令牌点名别的会话，在那之前请求都记为无归属）。
    返回用它解析的 `LisaModelEnv` 与令牌的 ID；运行结束时 `end_run(ID)` 作废它（可重复调用）。LISA 的令牌与运行的令牌互不作废。紧急停止期间不签。
  - **测试**（`tests/gateway.rs`）：
    - 第 10 步：地址被占用时拒绝启动；内核运行时占着端口，停止后释放。
    - 第 11 步：每次启动一个新令牌，旧的随即失效；令牌绑定 harness 账户，不含服务商密钥，磁盘上只有哈希；web 令牌跨重启不变，损坏时不覆盖。
    - 紧急停止：令牌被作废，也不签新的（以 `Unavailable` 拒绝）；`web_token` 损坏时是 `Broken`。
    - `lisas_token_goes_when_lisa_ends`：`revoke` 只作废 LISA 最近的令牌，运行的令牌不动；重复调用、没签过时调用都成功。
    - `the_stop_switch_revokes_every_token_until_the_resume`：停止开关作废 LISA 与运行的令牌，恢复之前都不签；恢复后 LISA 拿到新令牌。
    - `the_emergency_stop_reaches_the_gateway_through_the_kernels_hooks`：经第 13 步装上的 `KernelStopHooks` 走一次紧急停止，运行的令牌（停 `lisa` 时不会被 `revoke` 作废的那种）也作废了；钩子换成空操作时这个测试失败。
    - `a_planned_shutdown_revokes_lisas_token`：关闭之后、下次启动之前直接读令牌文件，LISA 的令牌已作废（下次启动的作废会掩盖它）。
    - `no_token_issued_around_a_stop_outlives_it`：签发与停止并发 20 轮，开关返回后签出的令牌都已作废，被拒的都是 `Unavailable`。
    - `a_broken_token_source_is_a_counted_failure_and_a_missing_one_a_wait`：`KernelRequests` 把 `Broken` 映射为 `Refused`、`Unavailable` 映射为 `Unavailable`。
    - `serve` 之后：无令牌的模型请求 401；`CONNECT` 无凭据 407，`Live` 授权与 `deny_host` 地址 403；停止后不再接受连接，拒绝记进了审计。
    - `[gateway]` 在第 1 步被拒。
    - 代际预算到达网关；记一条用量后，预算报告与按模型、按天的行都看得到。
    - 第 13 步用第 11 步的环境拉起 `lisa`。
    - 定时运行：各自的 `heartbeat` 令牌（预算、到期、会话、结束即作废、与 LISA 的令牌互不影响、紧急停止与无墙钟时间时不签）。
    - 一次成功的请求：经启动时接好的网关、对着 `tests/mock-upstream` 的 TLS 模拟服务商（经 `[gateway] ca_bundle` 信任），返回 200，服务商收到存下的密钥，网关令牌没有外泄，用量进了 T03 账本，审计有 `status` 为 200 的 `model.request`。
    - `import_dir`：导入并审计，值不变不重复，目录缺失拒绝启动。
    - 代际路由到达网关；路由不能编译时第 8 步拒绝。计划内关闭作废 LISA 的令牌；作废写不进去时报错、内存里仍已作废；按天的用量窗口有上限（400 天）。
- **会话服务（T04-4 第二部分）**：第 10 步打开密钥库之后建好 `Booted.session_service`（每次成功启动都是 `Some`）、`Booted.approvals`（`kernel/approvals/` 的确认代理，T04-10）与 `Booted.context`。
  它的密钥扫描要用第 10 步的密钥库，所以算作第 10 步的末尾（T03 §4.9.1 写的“第 9 步后”）。起不来（确认代理、内核上下文或会话服务）以 `sessions_unavailable`（第 10 步，65，F07 §3.5）拒绝启动，
  同样写 `startup-failure.json` 与 `daemon.stopping`（评审 #273：此前报成第 6 步的 `storage_unreadable`，而失败发生在第 10 步之后）。端口（[`kernel.rs`](../../../crates/andromeda-daemon/src/kernel.rs)）：
  - **签发**：`KernelIssuer` 用 T02 `envelope_spec` 与内核签名密钥签信封及每个授权；子代理受其根会话模板的预算约束（`andromeda_policy::template_budget`），
    子代理的子代理受其父信封自身的预算约束；重签带过来的授权必须是本内核签的，信封不晚于 `not_after` 到期。
  - **确认**：确认代理本身；`[approvals] call_ttl_seconds` 生效。
  - **密钥扫描**：`StoredSecrets`，即 T05 密钥库的 `scan`（8 字节以上的值的原文、base64、hex），用的是 `/v2/secrets` 端点写的同一个实时密钥库，启动后新存的密钥立即生效；
    T04-5 的“落盘前替换”一项（§7）因此在生产中生效（T03 §4.13）。测试 `the_session_service_scans_with_the_stored_secrets`：经端点存下的密钥出现在会话的 `client_ref` 里时创建被拒（400），
    什么都不写，下次启动照旧；换回 `NoSecrets` 时这个测试失败（#218 的漏洞正是生产中用 `NoSecrets`）。
  - **内核上下文**（`BootContext`，代际或姿态变化时整体替换，紧急停止标志实时读取；规则与代际号只由 `set_generation` 换，姿态的 `replace` 保留它们，所以姿态先读后写的快照不会把重载换下的规则写回去，T04-11 第二部分）。先从严，第 7 步之后换成判定的结果：
    - 姿态：启动时为 `pending_posture`（个人、无边界、主体分离降级、出网不受控，`degraded` 含 `posture_pending`），第 7 步换成判定并记录的姿态与摘要（T07 §4.8），之后姿态变化时再换；
    - 隔离证明：执行器的证明由第 7 步按助手握手对默认档位预测（没有助手时为 `none`，需要隔离的执行一律拒绝，`posture_violation`，有测试；隔离时同一调用只是询问）；harness 的证明在 LISA 运行之前为 `none`；
    - 网关与特权执行器都不算在运行；
    - 代际为第 8 步激活的当前代际，规则是第 9 步按它编译的（第 1 代即出厂默认）。
  - 测试：`the_session_service_starts_with_the_kernel`：创建会话、信封与授权的签名能用内核公钥验证、执行被以 `posture_violation` 拒绝、重启后会话仍在；
    `a_session_service_that_cannot_start_refuses_the_start`：第 10 步、`sessions_unavailable`，失败文件与 `daemon.stopping` 一致。
  - **还没接上的**（评审 #273 的 NOTE；都要等会话端点或 `maintain` 接上才有影响）：
    - ~~`/v2/sessions/*` 还没有处理函数（#268），仍是 404~~：发布项 42 第一部分起 T03 §4.8 的六行已挂上（见第 12 步），第二部分起 `GET /v2/sessions`（列表）与 `POST /v2/sessions/claim` 也挂上；
      ~~第一部分里 gate `PostToolUse` 钩子以 `{"match":{tool,input_digest}}` 上报的结果得 400，LISA 的调用没有结果记录~~：第二部分起按 `match` 记录（T03 §4.8 outcomes）；
      ~~没有认领时垫片退到带污点的兜底会话、同一命令授权两次~~：第二部分起垫片与 MCP 服务器认领 gate 放行的那次调用（T03 §4.8 claim），Track B 的 G-S1/lisa 在第二部分之上跑；
    - ~~`maintain` 与确认代理的 `expire`、`retain` 没有定时调用方~~：T04-10 第二部分 b 起服务期间每 60 秒跑一次（`Booted::maintain`，§4.8）；
    - ~~会话关闭不通知确认代理~~：第二部分 b 起每次关闭都经 `ApprovalPort::session_closed` 通知，启动时与每分钟的维护补取消停机期间或通知失败时漏下的（§4.8）；
    - `[sessions] call_approval_ttl_seconds` 仍传给会话服务，但确认代理不看请求里的 TTL，这个键没有作用；随 T04-10 第二部分 c 删去（§4.8）。
- **第 12 步**：绑定控制口与只读口（均 0666，按 §4.4 识别），挂上已有处理函数的端点（目前 `GET /v2/health`、`GET /v2/whoami`、`GET /v2/posture`、第 10 步的三个密钥端点、`/v2/exec` 两行、`/v2/approvals` 四行（签名批准的四行不挂）、`/v2/audit` 两行、紧急停止两行、v1 任务两行、T08-7 的 `/v2/changes` 六行、`GET /v2/harness`、`/v2/services` 两行、`/v2/models/*` 三行、`/v2/generations` 的七行（三个读接口、回滚、`pin`、`unpin`、`mark-good`，发布项 41）、`GET /v2/usage`，以及发布项 42 的会话八行：
  第一部分的 `POST /v2/sessions`、`GET /v2/sessions/{id}`、`POST /v2/sessions/{id}/{authorize,outcomes,taint,close}`，第二部分的 `POST /v2/sessions/claim` 与 `GET /v2/sessions`），其余端点为 404。
  没有挂上的每一行都登记在 [`endpoints.rs`](../../../crates/andromeda-daemon/src/endpoints.rs) 的 `UNSERVED`，写明原因：本构建不提供（带文档出处：签名批准四行 v0.4，T04 §4.5；`POST /v2/secrets/load` 是宿主应用的，v0.3、v0.4；`GET /v2/events` 可选、M3）。
  `tests/boot.rs` 的 `every_endpoint_row_is_served_or_marked_unserved` 要求表里每一行要么挂上、要么登记，不能两者都是或都不是：新加的行不会悄悄是 404，挂上了的行要从登记里拿掉（后合入的那个 PR 拿掉）。
  会话八行（`session_routes.rs`，`Booted::routes` 里的 `sessions_route`）按 `andromeda_runtime::sessions::wire` 解析（严格，解析不了为 400 `bad_request`），以调用方的主体调用 T03 的 `SessionService`
  （它把 harness 限定在自己建的会话上：读、写污点、关闭别人建的会话为 403，§4.7.3 的 `may_see`；在别人建的会话里授权、上报结果为 404），按 wire 的形状作答、错误按 T03 §4.7.3 映射；`POST /v2/sessions` 新建 201、按 `client_ref` 找到 200；
  `GET` 的查询只认 `calls`（整数，上限 200，其余参数 400），列表不收查询；关闭的空请求体等于 `{}`；结果恰好带 `call` 与 `match` 之一，认领与列表的语义见 T03 §4.8。主体、请求体上限与紧急停止由端点表先判（超限为 400 `body_too_large`）。
  测试 `tests/session_routes.rs`（经启动后的控制路由，真实的会话服务、确认代理与密钥库，请求体照 `andromeda gate`、垫片与 MCP 服务器发的形式）：新建与按 `client_ref` 找回、心跳来源；
  放行、需确认后经 `/v2/approvals/{id}/decide` 批准再放行、需确认后拒绝再拒绝、姿态拒绝；结果、两种污点、关闭与重复关闭、关闭后的调用被拒；tool 与只读口处处 403、operator 只能读、列与关，harness 不能列；
  未知会话、非 ID、未知字段、查询参数、超限请求体；经 `/v2/secrets` 存下的密钥出现在 `client_ref` 里被拒（400，只报名字）；
  内核建的会话：harness 读、写污点、关闭 403，授权、上报 404，host 与 operator 读得到，operator 关闭打开的 LISA 会话（`sessions_another_principal_created_are_not_the_harnesss`）；
  按 `match` 上报先进先出、没有匹配 404 且审计 `matched: false`、`call` 与 `match` 都带或都不带 400（`outcomes_by_match_take_the_oldest_unreported_call`）；
  认领（`the_shims_claim_takes_the_allowed_execute_once`、`the_mcp_servers_claim_takes_its_call_once`、`the_claim_table_is_bounded`）与列表（`the_list_shows_the_open_sessions`），见 T03 §4.8。均做过变异检验。
  真实的 `andromeda gate` 二进制没在这里跑：守护进程按对端 UID 认主体，测试进程只有一个 UID，连不成 LISA；端到端由 Track B 的 G-S1/lisa 跑。
  `GET /v2/harness`（[`harness_route.rs`](../../../crates/andromeda-daemon/src/harness_route.rs)）在阻塞线程上读 `/v2/changes` 用的同一个代际存储与布局，原样序列化 T08 的 `harness_view`（T08 §4.11）；
  读不出（存储、`harness` 链接后的树，或没有当前代际）答 503 `storage_unavailable`、`details.reason` 为 `harness_view`，原始错误只进日志（含内核路径）。测试 `get_harness_serves_the_view_to_every_principal_but_tool`。
  `/v2/changes` 的服务（`Booted.changes`）在第 10 步末尾、会话服务之后打开，读不出的变更记录让启动以 `sessions_unavailable` 失败；`serve` 期间每 30 秒跟随一次确认代理、每天清理一次结束的变更；确认代理的决定、取消、过期与会话关闭在回答之前就推进对应的变更（`ChangeFollower`，T08 §4.6 的现状）。
  全部监听口共用 `limits.max_connections`（默认 256，§4.13）个连接，每个对端 UID 最多占其中四分之一（至少 1），超出的连接一接受就关闭；
  所以任何一个本地账户都占不满 0666 的控制口，operator 与 LISA 总有名额。一个连接轮到客户端动作时 30 秒内两个方向都没有字节即关闭
  （[`listen.rs`](../../../crates/andromeda-daemon/src/listen.rs) 的 `ConnLimits` 与 `LimitedListener`）：不发请求、请求头或请求体发到一半停住、拿到回答后不再发、不取走回答的客户端都算。
  内核正在处理请求时轮不到客户端，不计时（`Activity`）：从请求头收齐到给出回答的头，等待请求体的时间除外；流式回答暂时没有内容可发时也不计。所以应用变更、等待确认、长轮询与流都不会被它切断，
  测试在 [`tests/listen_limits.rs`](../../../crates/andromeda-daemon/tests/listen_limits.rs)。`GET /v2/health` 按 F06 §3.2 的键给出，本版填不了的（`build`、`image`、`posture`、`approvals`、`disk` 等）为 `null`（`generation` 见 T04-16 的现状）。
  绑定成功后删除 `logs/startup-failure.json`。
- **失败**：取得 `kernel/.lock` 之后的失败写 `logs/startup-failure.json`（F07 §3.5 的形状，0600，尽力而为），写完才释放锁（同一打开文件的第二个句柄）。第 1、2 步与锁本身的失败只打到 stderr、不碰状态卷：
  以 root 或别的账户误启动不会在卷上留下内核账户无法替换的文件，第二个实例也不会覆盖正在运行的实例的记录。`daemon.started` 之后的失败（第 8、9、10、12 步）
  再写 `daemon.stopping{reason:"startup_failed", step, code}`，审计里因此不会有一次没有结束的启动。
- **关闭**：信号到达后停止接受连接，进行中的请求最多再等 5 秒，然后写 `daemon.stopping{reason:"signal"}`（同步）、flush 并停止写者，最后释放锁。

### 4.4 主体识别

每条连接在接入时取一次对端凭据，之后该连接上的所有请求沿用。

```rust
pub struct PeerCred { pub uid: u32, pub gid: u32, pub pid: Option<i32> }

pub enum ListenerKind { Control, Viewer, Host, LegacyTcp }

pub fn identify(
    listener: ListenerKind,
    cred: Option<&PeerCred>,
    accounts: &ResolvedAccounts,
) -> Result<Principal, IdentifyError>
```

判定顺序（**顺序有安全含义**，要有逐行测试）：

| 序 | 条件 | 结果 |
|---|---|---|
| 1 | 监听口是 `Viewer` | `Viewer`，不看 UID |
| 2 | 监听口是 `Host` | `Host`（通道本身即凭据，见 §4.10） |
| 2a | 部署为令牌模式（`host_channel.kind = "token"`，Android，T16） | 按请求携带的令牌：`harness` 令牌 → `Harness`，`host` 令牌 → `Host`，不带或不匹配 → `Tool`。**令牌模式从不产生 `Operator`**，也不再看后续各行 |
| 3 | 取不到对端凭据 | 错误 `principal_unknown` |
| 4 | UID 等于 `tool` 账户 | `Tool` |
| 5 | UID 等于 `harness` 账户 | `Harness` |
| 6 | UID 等于 `kernel` 账户 | `Kernel` |
| 7 | UID 为 0 | `Operator` |
| 8 | 该 UID 对应的用户属于操作员组 | `Operator` |
| 9 | 其他 | 错误 `principal_unknown` |

第 4、5 条排在第 7、8 条之前：即使有人误把 `agent` 加进操作员组，它也只会被识别成 `Tool`。
操作员组成员关系按账户数据库查询并缓存 60 秒。

实现上用 tokio 的 `UnixStream::peer_cred()`（安全 API，Linux 与 FreeBSD 均可用），
通过 axum 的连接信息机制把 `PeerCred` 带进请求扩展。

**现状（T04-2）**：判定在 [`peer.rs`](../../../crates/andromeda-daemon/src/peer.rs)，账户解析与组成员缓存在 [`accounts.rs`](../../../crates/andromeda-daemon/src/accounts.rs)，
监听与中间件在 [`listen.rs`](../../../crates/andromeda-daemon/src/listen.rs)。

- 账户库直接读 `passwd(5)` 与 `group(5)` 文件，不经 NSS（NSS 需要 `unsafe` FFI）；镜像只用本地文件账户（T12）。同名取第一条，畸形行跳过。
  操作员组成员 = 主组是该组，或列在该组成员表里；按 UID 查到的名字必须能再解析回同一个 UID，重复的名字借不到别人的成员身份。
  运行时读库出错按“不是成员”处理；启动时的“不是操作员”检查读库出错则拒绝启动（`account_missing`），不放行。
  对端凭据里的 GID 不参与判定，`setgid` 或 `newgrp` 拿不到 `operator`。
- 第 2 步：三个用户与两个组必须存在（`account_missing`）；三个用户的 UID、两个组的 GID 互不相同（新增码 `account_collision`）；
  `kernel`、`harness`、`tool` 的 UID 都不能是 0，也不能是操作员组成员（`tool_is_operator`）；守护进程自身 UID 不是 0（`running_as_root`）且等于 `kernel` 账户（新增码 `wrong_account`）。
  `--check` 做除“自身 UID”以外的全部检查，并检查 `kernel/` 下每一项都属 `kernel` 账户（`volume_owner`）。
- 中间件从请求扩展里取连接信息，取不到（TCP 监听口，或没有连接信息）就当作没有对端凭据。`LegacyTcp` 因此按第 3 行返回 `principal_unknown`；v0.1 兼容监听继续用 bearer 令牌（T04-5）。令牌模式（第 2a 行）是 T04-15（M4），本版不实现。
- 中间件在任何其他层之前识别主体，识别失败直接 401 `principal_unknown`，响应体不含对端信息；识别结果作为 `Caller { principal, uid, listener }` 放进请求扩展。
- 绑定监听口：路径上是一个没有进程监听的套接字（连接被拒）时删除重建；有进程在监听或路径不是套接字时报 `socket_in_use` 且不动它。绑定后设置模式（控制口 0666）。

### 4.5 端点表与访问控制

沿用 v0.1 “匿名监听不可表示”的思路：**路由只能通过端点表注册，而端点表的每一项都必须带一个非空的主体列表。**

```rust
pub struct Endpoint {
    pub method: Method,
    pub path: &'static str,                 // axum 路径模式
    pub principals: &'static [Principal],   // 非空，由构造函数保证
    pub when_stopped: StoppedBehaviour,     // Allow | Reject
    pub body_limit: BodyLimit,              // Default | Change | Secret | None
}

pub fn router(endpoints: Vec<(Endpoint, MethodRouter<AppState>)>) -> Router<AppState>
```

- 表的内容与 [00 §4.3](./00-conventions.md) 一一对应；有一条测试逐项比对两者（把 00 的表抄成测试里的常量，改一边必须改另一边）。
- 中间件顺序：识别主体 → 查表判 403 → 紧急停止判 503 → 请求体大小限制 → 处理函数。未通过前一层的请求不会触碰存储。
- 只读接口用另一张表，只含 GET，处理函数返回脱敏后的 DTO。
- “仅自己的会话”“仅提出者”这类资源级限制在处理函数里检查，不在表里表达。

紧急停止期间仍然放行的端点：全部 GET、`/v2/stop-all`（再次停止返回当前状态）、`/v2/resume`、`/v2/secrets` 的全部方法、`/v2/generations/rollback`、
`/v2/approvals/{id}/decide`（只允许拒绝）、`/v2/approvals/{id}/cancel`、`/v2/sessions/{id}/close`、`/v2/audit/export`。

**现状（T04-3）**：端点表与中间件在 [`endpoints.rs`](../../../crates/andromeda-daemon/src/endpoints.rs)。

- `ENDPOINTS` 逐项对应 00 §4.3，测试直接解析 00 的 Markdown 表逐行比对（`同上`、`全部（tool 除外）`、`提出者` 按 00 §2.3 展开为 harness 与 operator；`/v1/tasks…` 展开为六条 v0.1 路径，方法不限）。
  `Endpoint::new` 是模块私有的 `const fn`，主体列表为空时编译失败，模块外造不出条目；`router` 还按指针核对每个条目确实属于 `ENDPOINTS`，否则 panic。
- 每一行只服务它自己的方法：即使处理函数接受更多方法，方法与该行不符的请求一律 404（GET 行同时服务 HEAD）。未知路径与不支持的方法统一返回
  404 `{"error":"not_found","message":"no endpoint for this method and path"}`，对所有主体相同（00 §4.4 没有 405）。axum 默认的 2 MiB 请求体上限已关闭，由下面的逐行上限决定。
- 中间件顺序（外到内）：`X-Andromeda-API-Version: 2` 响应头 → 识别主体（401）→ 按 `(主体, UID)` 限速（429 `limit_exceeded`，`details.reason = "rate"`，带 `Retry-After: 1`）→
  方法核对（404）→ 只读监听口只放行 GET、HEAD（403）→ 主体列表（403）→ `viewer` 只进登记了脱敏器的行（403，见下）→ 紧急停止（503）→ 请求体上限 → 处理函数。
  限速排在主体检查之前，是为了让被拒的请求同样计数，防止 403 洪水拖慢判定。
- **与 §4.5 的偏离**：`viewer` 没有单独的表，而是主表里的主体之一；允许 `viewer` 的行全部是 GET（测试断言），只读监听口上的非 GET、HEAD 请求在中间件里直接 403。脱敏 DTO 随 T04-13（M3）。
- **`viewer` 的两条规则（协调方决定，2026-12-06）**：
  - **只读监听口 v0.2.0 默认关闭**：`[listen] viewer` 省略或为空都不开，部署配置写上套接字路径才开（它是 0666、不认证的）。v0.2.0 里没有东西依赖它（CLI、doctor、启动测试、T17 的门都不用；cli 镜像本来就写了 `viewer = ""`）。
  - **没有脱敏器就不给 `viewer`**，由代码保证而不是文档约定：[`endpoints.rs`](../../../crates/andromeda-daemon/src/endpoints.rs) 的 `VIEWER_REDACTORS` 登记了哪些行由处理函数为 `viewer` 脱敏、在哪里
    （`/v2/health`、`/v2/whoami`、`/v2/audit` 按 F06 的白名单、`/v2/approvals` 与其详情按 F04 §5.4、`/v2/services` 只给名称、是否关键与状态）；表里允许 `viewer` 但没有登记的行，中间件一律对 `viewer` 返回 403。
    `tests/boot.rs` 的 `every_served_viewer_row_is_redacted_or_refused` 遍历内核实际挂上的行（`Booted::mounted`），对允许 `viewer`、已挂上、却没有脱敏器的每一行（目前是 `/v2/changes` 的两个读接口、`GET /v2/harness`、`/v2/models/providers`、`/v2/models/routes`、`/v2/generations` 的三个读接口与 `GET /v2/usage`）经只读口的路由（`Booted::router_on`）实际请求一次，必须得到 403；
    `tests/endpoints.rs` 的 `a_viewer_row_without_a_redactor_answers_403` 断言执行。新挂一个对 `viewer` 开放的读接口，必须同时写好脱敏并登记，否则 `viewer` 拿不到它。T04-13（v0.3）的只读 DTO 照此登记。
- **签名批准推迟到 v0.4**（协调方决定，2026-12-06，随 T16）：`POST /v2/approvals/{id}/signed-decide` 与 `/v2/approvers` 三行按 00 §4.3 留在表里，v0.2.0 不挂（404）。
- 紧急停止期间**全部 GET、HEAD 放行**，包括方法不限的 v0.1 路由；其余按表的 `when_stopped`。`decide` 只允许拒绝由处理函数检查。
- 表里不表达“仅自己会话”“仅提出者”“脱敏”这类资源级限制，它们在处理函数里检查（见 00 §4.3 主体一栏的括注）。
- 请求体上限：`Default` = `[limits] request_body_bytes`，`Change` = `change_body_bytes`，`Secret` = 16 KiB（T05 §4.3），GET 不接受请求体。
  声明的 `Content-Length` 超限时不读正文直接拒绝；未声明长度时边读边计数。超限返回 400 `bad_request`，`details = {"reason":"body_too_large","limit_bytes":N}`（与网关 G6 的形状一致，00 §4.4 没有 413）。
- 限速的令牌桶：默认每秒 200、突发 400；`tool` 每秒 20、突发 40（突发值为设计取值，§4.13 只给了速率）。同一主体的不同 UID 各自一桶。
- 连接数上限与单连接读超时随启动序列（T04-4）的监听循环接入。

**现状（T04-5）**：`/v1/tasks…` 的六条路径挂在端点表上（主体 operator、harness，紧急停止时只放行 GET），处理函数与 v0.1 监听口共用
（`andromeda_daemon::task_routes`），wire 一字节不变；v0.1 监听口仍自带令牌与 Host 检查，控制 socket 上则由端点表先识别主体。
`TaskService` 在启动第 6 步打开 `kernel/tasks/`（失败为 `storage_unreadable`），第 9 步按编译出的规则取 `to_v1_policy_set()`（T03 §4.6）；准入仍是 `unsigned_for_development`。
经端点表的请求，`actor` 改写为 `"<主体>/<原值>"`（例如 `operator/runner`），存下的历史因此带真实主体；v0.1 监听口没有主体，`actor` 原样。
测试：`the_v1_task_api_answers_on_the_endpoint_table`（operator 建、harness 读、`actor` 带主体；tool、kernel、陌生 UID 被拒；v1 没有的方法 404）与启动测试里 kernel 访问 `/v1/tasks` 的 403。
会话服务里的密钥脱敏与拒绝见 T03 §4.13；T04-4 第二部分已把 T05 的扫描器（`StoredSecrets`，§4.3）接给生产中的会话服务，所以 §7 里 T04-5 的“落盘前替换”一项已完成，
有测试锁定生产用的不是 `NoSecrets`（§4.3）；会话端点自发布项 42 第一部分起挂上（§4.3 第 12 步），经路由的测试 `stored_secrets_in_harness_text_are_refused_through_the_router`。

`GET /v2/whoami` 的响应：

```json
{"principal":"operator","uid":0,"listener":"control"}
```

`GET /v2/health` 与 `GET /v2/services` 的响应体见 [F06](./F06-audit-observability.md)。

### 4.6 进程监督器

`andromedad` 不直接 fork 被管进程，而是向特权助手发派生请求（T06），自己只持有状态机。

#### 服务清单

来源有两处：内置的 `lisa` 服务（参数由 T11 给出），以及当前代际里的 `harness/services/*.toml`（Ring 2）。

```toml
# 示例：T13 的远程查看服务（完整的桌面服务清单见 T13 §4）
schema = 1
name = "desktop_vnc"
account = "tool"                 # harness | tool；不存在其他取值
argv = ["/usr/lib/andromeda/shell/andromeda-shell", "session", "vnc"]
cwd = "/workspace"
profile = "desktop"              # 沙箱档位（T06），account = "tool" 时必填
profiles = ["gui"]               # 在哪些部署 profile 下启动
after = ["desktop_display"]      # 依赖的服务名
restart = "on-failure"           # always | on-failure | never
critical = false                 # 为 true 时，崩溃循环会触发安全模式
env = { XDG_RUNTIME_DIR = "/run/user/1000" }   # 只放非敏感值

[ready]
kind = "tcp"                     # none | http | tcp | file | delay
target = "127.0.0.1:5900"
timeout_seconds = 30

[stop]
signal = "TERM"
grace_seconds = 10
```

校验：`name` 符合 `ItemName`；`after` 不成环（复用 `ActionPlan` 的 Kahn 校验思路）；
`account = "harness"` 只允许内置的 `lisa` 服务使用，代际里的清单写它会被拒绝。

#### 状态机

```text
Stopped ──start──► Starting ──ready──► Ready
                     │  ▲                │
                 超时/退出             退出
                     ▼  │                ▼
                   Backoff ◄──────────  Exited
                     │
          窗口内重启次数超限
                     ▼
                   Failed ──operator restart──► Starting

任何状态 ──stop──► Stopping ──► Stopped
```

- 退避序列取自 `restart_backoff_ms`，在 `Ready` 持续 60 秒后归零。
- 在就绪前以退出码 0 结束、且 `restart` 不是 `always` 的服务转 `Stopped`，不进入 `Backoff`
  （表示“本形态不适用”，例如 T13 的 `desktop_vnc` 在关闭远程查看时）。
- 崩溃循环：`crash_loop_window_seconds` 内重启次数达到 `crash_loop_max_restarts` → `Failed`。
- `critical` 的服务进入 `Failed` 时触发安全模式（F07）：若当前代际尚未标记良好，回退到最近的良好代际后再试一次；
  仍失败则保持 `Failed`，守护进程继续运行，等待操作员用 console 或 rescue 处理。
- 标准输出与标准错误经特权助手回传，写入 `logs/<服务名>.log`，按 10 MB × 5 轮转。
- 每次状态变化写审计：`service.started`、`service.exited`（带退出码或信号）、`service.restarted`。

**现状（T04-6 第一部分）**：清单类型在 [`andromeda-harness` 的 `manifest/service.rs`](../../../crates/andromeda-harness/src/manifest/service.rs)（T08 §4.2 的 `services/<name>.toml`），
监督器在 [`supervisor.rs`](../../../crates/andromeda-daemon/src/supervisor.rs)，测试在 [`tests/supervisor.rs`](../../../crates/andromeda-daemon/tests/supervisor.rs) 与
[`andromeda-harness/tests/service_manifest.rs`](../../../crates/andromeda-harness/tests/service_manifest.rs)。
终端事件（`Pty`、`PtyWritten`，T06-18）在服务的连接上是协议错误：先经助手 KILL 该服务的进程组，再以 `Failed` 结束这次运行（按重启策略处理）；事件逐个命名，新增的变体不处理就编译不过。

- **清单**：上面的示例按原样解析；未知键拒绝。代际里的清单名必须等于文件名（`reference_invalid`），不能用 `account = "harness"`；
  `argv[0]` 与 `cwd` 必须是规范化的绝对路径；`account = "tool"` 必须写 `profile`（T06 档位名）；`env` 不能写 `andromedad` 自己设置的变量
  （`ANDROMEDA_*`、`*_PROXY` 不分大小写，`LISA_*`、`LD_*`、`PATH`、`HOME`），也不能含 NUL；名字不能是 `lisa`、`andromedad`、`andromeda`、`rescue`、`init`、`startup`
  （内置服务与守护进程自己的日志名）。`[ready]`：`none` 不带 `target`；`tcp` 为**回环 IP 字面量**加端口（`127.x.x.x:port`、`[::1]:port`）；`http` 为 `http://<回环 IP>:port/path`，
  路径只能是可见 ASCII（2xx、3xx 算就绪）；`file` 为规范化绝对路径；`delay` 为秒数；超时与等待都在 1–600 秒内。探测以内核账户运行，包过滤不限制它，
  所以不解析主机名（否则是一条 DNS 通道）、不连外部地址、路径里不能夹带第二个请求；`file` 探测（#197 复审）只认允许的根（`SupervisorConfig.probe_roots`，默认 `/run`、`/tmp`）之下、
  且不在禁止的根之下的目标；默认禁止 `/proc`、`/sys`、`/dev`、状态卷、部署配置目录（`/etc/andromeda`）、工作区、运行时目录，以及助手私有目录与桌面运行时目录（`default_probe_forbidden(paths)`）。
  不合要求的服务显示 `Failed`、从不派生，否则可读的服务状态会泄露这些地方某个路径是否存在。探测本身从 `/` 逐级以 `O_NOFOLLOW`（Linux 另加 `O_PATH`）打开目录、
  最后一项不跟随地 `stat` 且不能是链接，所以 `/proc/self/root/…`、指进工作区的链接或路径上任何一个链接都当作不存在（与 `openat2` 的 `RESOLVE_NO_SYMLINKS` 等价，各平台一套代码）。`[stop].signal` 只能是 `TERM`、`INT`、`HUP`、`QUIT`、`USR1`、`USR2`（`KILL` 是宽限期之后的事）。
  `start_order` 按 `after` 排序（Kahn，同层按名字），重名或指向不存在的服务为 `reference_invalid`，成环为 `manifest_invalid`。
- **监督器**：每个服务一个任务，跑上面的状态机；只监督 `profiles` 为空或包含当前部署 profile 的服务（整套先按全部服务校验 `start_order`，再过滤；
  依赖只在别的 profile 里的服务不等它）。服务等它 `after` 的服务都 `Ready` 后才启动，靠状态变化唤醒、不轮询，状态里写明在等谁。
  派生经 `Launch`（生产中是 T06 的 `SpawnerClient`，适配成 `Started`/`Output`/`Exited`/`Failed` 四种事件），请求由 `ServiceRequests` 构造：
  `BasicRequests` 给出 T06 §4.3.4 的服务请求（`kind = service`、`label = service:<名称>`、清单的程序、参数、目录与变量加 `PATH`，两路输出管道到日志），
  启动序列第 13 步用的是 `start::KernelRequests`（LISA 的环境，T11），经助手链接派生时按助手能力定要求（§4.3 第 13 步）。审计经 `ServiceAudit`（生产中是 T03 审计日志，`Batched`）。
- **已实现的规则**：就绪探测在程序启动后开始，超时内未就绪则停止并按失败重试；就绪前以 0 退出且不是 `always` 的转 `Stopped`（`detail = "exited 0"`）；
  `never` 任何退出都停；`on-failure` 退出码 0 停、其余重启；退避取 `restart_backoff_ms`，就绪满 60 秒后归零；`crash_loop_window_seconds` 内已重启
  `crash_loop_max_restarts` 次后再失败即 `Failed`。`critical` 的服务此时先在自己的任务里运行 `Supervisor::start` 的 `on_critical`（`OnCritical`，安全模式的第 1 步：写标记），再写这一条带 `safe_mode: true` 的 `service.exited`，然后经 `critical_failures()` 通知（`CriticalFailure`：服务、窗口内重启次数、窗口秒数、最后一次退出、原因；安全模式见下面 T04-12 的现状）；操作员 `restart` 从 `Failed` 以新的窗口重来。
  助手的拒绝保留错误码：`blocked`（紧急停止冻结了账户）让服务停在 `Stopped` 并写明原因，不算崩溃、不通知安全模式，`restart`（恢复，T04-8）后再启动；
  `too_many_spawns` 与助手连不上按最长的退避重试，不计入崩溃窗口；其他拒绝算失败。
  停止：清单的停止信号，等 `grace_seconds`，再 `KILL`，最多再等 5 秒。守护进程关闭时 `shutdown` 按启动顺序的逆序逐个停止，排在别人之后的服务不会在自己的宽限期里失去它；总共至多 15 秒（`SERVICES_SHUTDOWN`；init 在 TERM 后只给 30 秒，T12 §4.6，之后还要写 `daemon.stopping`），超时后其余服务同时收到停止、不再等待，守护进程退出时由助手按 `on_disconnect = kill` 杀掉剩下的；
  紧急停止的 `stop_all` 同时停全部服务（§4.9），所以期间可能失去依赖，那时一切都在停（#320 复审）。派生被拒或连接断开按失败处理。
  紧急停止生效期间（内核的停止标志置位，`ServiceRequests::stopping`）结束的运行算停止造成的，不算崩溃：审计 `next: "stopped"`，登记 `stopped`（`STOPPED_DETAIL`），恢复时重新拉起
  （`supervisor::resumable`）。停止的 `kill_all{tool}` 在停服务之前，也会结束生成的 tool 服务；算作崩溃的话，到了上限的服务会转为 `failed`，关键服务还会让紧急停止把系统带进安全模式（#320 复审）。
- **日志**：输出写 `logs/<名称>.log`（0640），超过 10 MiB 轮转为 `.1`…`.5`；写不进去只告警，不影响服务。
- **审计**：每次启动成功（`execve`）写 `service.started{pid}`，同一次运行结束时恰好一条 `service.exited{code, signal, oom_kill, ready, next}`
  （`next` 为 `stopped`、`restart`、`failed`）；从未启动的尝试不写 `exited`，只在重试时写 `service.restarted{reason, backoff_ms, restarts_in_window}`，
  在因此进入 `Failed` 时写一条 `service.exited{started:false, next:"failed"}`。
  立即重启写 `service.restarted{reason, backoff_ms: 0}`：操作员的重启（`Supervisor::restart`）为 `operator`，新的个人数据挂载（第 13 步）为 `posture_changed`（`Supervisor::restart_because`）。任何一条写不进去，服务就停下并停在 `Failed`（宁可不可用，也不无审计地运行，§4.12）。
  `restarts_in_window` 随窗口滑动更新（读状态时按窗口重算，计入的重启时刻由服务任务发布，#197 复审），操作员重启后归零。HTTP 探测每次尝试最多 2 秒；`KILL` 之后仍等不到退出时，状态写明助手没有报告退出。
- **与上文的差别**：
  - `on_disconnect` 暂为 `kill`（T06 §4.3.4 对服务写的是 `detach`）：在 `andromedad` 重启后经 `list`/`attach` 重新接管已有服务之前，`detach` 会让每次重启多出一份进程。
    第 10 步的启动时作废（见第 10–11 步）依赖这一点：接管落地时，活下来的 LISA 会被切断，两者要一起改（#315 评审）。
    **重新接管是 v0.3 的后续工作**（协调方，2026-12-13）：它与 T06 的 `detach`、#315 第 10 步的启动时作废耦合，v0.2 没有哪一项 T04 工作覆盖它；对 v0.2.0，守护进程重启时连带重启 LISA 是可以接受的。
  - 服务不受墙钟限制：请求的 `wall_seconds` 取助手的上限 14400（助手只对执行类进程设兜底）。
  - `GET /v2/services` 的 CPU、内存字段随 cgroup 读取（F06 §3.3）；代际清单的载入与内置 `lisa` 清单（T11）随第二部分与 T04-4 第二部分。
  - 现状（Track C，[`services.rs`](../../../crates/andromeda-daemon/src/services.rs)）：`GET /v2/services` 与 `POST /v2/services/{name}/restart` 已挂上端点表的两行。
    `viewer` 的脱敏视图只有每个服务的 `name`、`critical`、`state`（没有 pid、退出详情、原因与日志路径，它们可能带文件与账户名），登记在 `VIEWER_REDACTORS`；测试 `the_viewer_sees_names_criticality_and_states_only`。
    监督器由启动序列第 13 步启动；`Booted.supervisor` 为 `None`（没有连上的助手，或紧急停止期间）时两个端点都答 503 `sandbox_unavailable`。
    列表按 F06 §3.3 的形状给出监督器知道的字段，运行中的服务另给 `uptime_seconds`；`memory_bytes`、`memory_source`、`cpu_seconds`、`cpu_millis`、`cpu_interval_ms`、`limits`、`latency` 暂为 `null`，
    `components`、`groups` 暂为空，随 cgroup 读取与其他部件的状态补上；在 `spawner` 出现在 `components` 里之前，doctor 的 `sandbox` 一项照旧跳过，镜像测试仍把它列为待做（`T04-6:spawner-not-reported`）。重启是人的操作：请求先以调用者的主体同步写一条 `service.restart_requested{service}`（00 §7，#266 评审后新增的事件类型），再交给监督器；
    重启本身只有监督器写的那一条 `service.restarted{reason:"operator"}`（评审前路由另写一条 `service.restarted{reason:"requested"}`，每次重启出现两条，已改）。
    写不进审计时答 503 `storage_unavailable` 且不重启；安全模式拉住的服务先放开再拉起，放不开时同样答 503 且不拉起（T04-12，见下文的“退出”）；名字不存在时答 404 且不写审计；监督器已不再接受命令（正在停止）时答 503 `sandbox_unavailable`；请求体只能为空或 `{}`。
    列表另有监督器的 `detail`（F06 §3.3）。两种应答的完整形状锁在 `crates/andromeda-daemon/tests/golden/services-*.json`。

**现状（T04-12 第一部分：安全模式）**：[`safe_mode.rs`](../../../crates/andromeda-daemon/src/safe_mode.rs)，测试在 [`tests/safe_mode.rs`](../../../crates/andromeda-daemon/tests/safe_mode.rs)、
`tests/supervisor.rs` 的 `a_critical_crash_loop_enters_safe_mode`、`the_marker_holds_a_service_before_its_failure_is_audited` 与 `tests/boot.rs` 的 `a_safe_mode_marker_at_start_holds_its_service`、`a_rollback_at_the_start_comes_before_the_rules`；
标记与 `health.safe_mode` 的 golden 在 [`tests/golden/`](../../../crates/andromeda-daemon/tests/golden/safe_mode.json)。按 F07 §4.3、§5.1（与它们的差别见 F07 §4.3、§5.1 的现状）：

- **进入，第 1 步**（`SafeMode::mark`；`Entry` 作为 `OnCritical` 交给 `Supervisor::start`）：在失败服务自己的任务里、它的 `service.exited{safe_mode: true}` 之前，写 `kernel/safe-mode`（0600，临时文件、fsync、改名、fsync 目录）并审计 `safe_mode.entered`，
  不经 `critical_failures()` 这样会丢消息（`Lagged`、还没有接收方）的通道。写不进去时内存里照样处于安全模式。已有标记时把服务加进 `services`，不覆盖；标记读不了时不动它（它已拉住所有关键服务）。
- **进入，第 2 步**（`SafeMode::roll_back`，`Entry` 另起一个任务做：回滚要经监督器重启服务，不能等在失败服务的任务上）：`rollback_target` 要求 `good` 存在且不是当前代际、当前代际不是回滚到 `good` 的结果（来源 `rollback`、`to = good`，同 #244 的 `AlreadyFellBack`）、
  且标记里没有为当前代际试过。先把这次尝试写进标记（`result = started`）再调 `Rollback` 端口，中途崩溃也只算一次；端口拿到的 `Earlier`（`attempted_for`、`failed`）是写入之前的，正是 #244 的 `SafeMode`，所以不会让它对这次尝试本身回答 `AlreadyFellBack`。
  端口的回答（`Outcome`）对应 #244 的 `Fallback` 加验证：`Verified`（`lisa_health` 为真时删除标记并审计 `safe_mode.cleared{how: "rolled_back"}`，否则记 `rolled_back` 等 `lisa_ready`）、`Failed`（记新代际号与失败的检查）、
  `NeedsPerson {good, why}`（什么都没改；记 `needs_person` 与 `why`，即给人的待处理项，`SafeMode::marker()` 可读）、`NotMade`（`AlreadyFellBack` 等，记为 `failed`）。#244 的条件见 F07 §4.3 的现状。
- **启动时**（第 8 步之后、第 9 步之前，`boot_with` 的 `StartRollback`：生产中 `boot` 用 T08-11 的回退，见下面的第二部分，测试可换闸门或整个端口）：有标记且第 2 步的条件成立时回滚，然后重新读当前代际，第 9 步的规则是回滚后代际的。
  回滚做成不等于结束：LISA 还没运行，标记保留（`rolled_back`），`Booted.held` 为 `AtStart::Recovered`，第 13 步在 `lisa` 就绪后调用 `safe_mode.lisa_ready()` 才删除；在那之前重启，仍是 `Recovered`、不再回滚。
  否则第 13 步不得拉起标记拉住的全部服务（`AtStart::Held(Some(services))`）。发现 `started` 说明回滚中途停了，记为 `failed`（`interrupted`）。标记读不了（损坏、版本不认识、未知字段）时按处于安全模式处理，所有关键服务都不拉起，也不据此回滚（fail closed）。
- **退出**：`SafeMode::clear(service, critical)` 放开该服务，最后一个放开时删除标记并审计 `safe_mode.cleared{how: "restarted"}`。`POST /v2/services/{name}/restart` 在交给监督器**之前**调用它（`critical` 取清单里的值），
  所以再次崩溃循环写的是新标记，不会被迟到的清除删掉。以前这条路由没有调用它：LISA 被拉起，标记却留着，健康状态一直是 `safe_mode`，调度器一直暂停，下次启动又拉住 LISA。
  标记写不了、删不掉，或 `safe_mode.cleared` 写不进审计时，放开不算数（内存与文件都保持原样，已删的标记放回），路由答 503 `storage_unavailable`，不拉起，可以再试。
  清除与拉起在一个独立的任务里做，调用方断开不会只做一半。没被拉住的服务照常重启，也不等回滚。只有这个请求会放开服务：重载、挂载变化与紧急停止的恢复直接找监督器，什么都不清除。内核在自己的启动循环之后稳定时，`SafeMode::settled("andromedad")` 同样放开，审计 `how: "settled"`（第 8 步的启动计数，#345）。标记读不了时只有关键服务的重启能清除。`rescue clear-safe-mode` 只删文件（T10）。
- **串行**：第 2 步、启动时的决定、`clear` 与 `lisa_ready` 经同一把异步锁串行，回滚期间对被拉住的服务的 `services restart` 等它结束；标记的每次改动（第 1 步也在内）在一把不跨 `.await` 的锁下读改写，内存与文件一起改。
- **`GET /v2/health`**：`safe_mode` 为 `{active, since, service, needs_person}`（`service` 是仍被拉住的第一个服务），状态按 F06 §3.2 的顺序排在 `stopped`、`audit_unwritable` 之后、`degraded` 之前；处理时不读文件，用内存里的状态。
  `needs_person` 是给人的待处理项（#336 review 阻塞）：标记的 `auto_rollback.result = needs_person` 时为 `{generation, to, why}`（`generation` 是 `attempted_for`，`to` 是 `good`，`why` 是 T08-11 的原话），否则为 `null`。
  `why` 是自由文本（错误里可能有路径），viewer 看到的是 `null`（F06 §3.7 不给 viewer 理由文本）；其余主体相同。golden 在 `tests/golden/health_safe_mode.json`（`needs_person`、`needs_person_viewer`）。
  doctor 的显示与建议的命令随 Track C（T10），控制台的待处理列表随控制台。
- **回滚（T04-12 第二部分）**：启动时的端口是 [`fallback.rs`](../../../crates/andromeda-daemon/src/fallback.rs) 的 `FallbackToGood`，即 T08-11 的 `fallback_at_start`（#244）；
  测试在 `tests/boot.rs` 的 `a_crash_loop_on_a_harness_generation_falls_back_to_good_at_the_start`、`a_fallback_that_needs_a_person_holds_lisa_and_says_why`、`a_fallback_takes_in_lisas_skill_text_first`、
  `a_good_generation_the_start_would_refuse_is_not_gone_back_to`，用真实的代际库与 `LISA_HOME`。
  - 交给它的 `SafeMode` 就是 `Earlier`，回退与否由它自己判断（条件见 F07 §4.3 的现状）。它是同步的、持代际库的锁，放在阻塞线程上跑；LISA 域文件的属组取 `kernel/` 与 `LISA_HOME` 的属组（`andromeda-init` 给的）。
  - 返回 `drift_pending` 时先跑漂移扫描（T08-13 的 `scan`）：LISA 自己写的技能正文（自由漂移）按 `adopt` 收编，记为带污点（这里分不清期间有哪些会话，待复核标记把它交给人），
    审计 `drift.adopted` 后 `acknowledge`，再问一次。其他漂移不在这里还原（还原的内容要作为待定变更交给人，T08-7 第二部分）：挡在路上就不回退，由启动时的 P4 或人处理。
  - **问 T08-11 之前先查启动能不能接受 `good`**（#336 review 次要 1）：把 `good` 的覆盖层叠在现装的出厂层上物化一份视图（正是回退会做出的那一份），按第 8–10 步检查它：
    `harness.toml` 能解析（预算）、规则与内置规则一起编译（第 9 步的 `load_rules`，同一份代码）、模型文件在内置注册表上编译（密钥是否录入只是警告），然后删掉这份视图（崩溃留下的由 T08 下一次清理视图时删）。
    不通过就什么都不写、不问 T08-11，回答 `NotMade`（标记记 `failed`，`failed_checks` 说明是哪一步、为什么）：否则回退出来的代际会让这次和之后每次启动都在第 9 步失败，`unusable_generation_fix` 还会叫人回滚到已经是当前的那一代。
    测试 `a_good_generation_the_start_would_refuse_is_not_gone_back_to`。
  - 做成（`RolledBack`）后先审计 `generation.rolled_back`（顶层 `generation`、`change`；`data` 含 `previous`、`to`、`proposer`、`reason: "safe_mode"`、`warnings`），再 `acknowledge` 应用日志；`drift.adopted` 的 `data` 为 `generation`、`previous`、`paths`、`tainted`；
    两者由 `tests/golden/fallback_audit.json` 锁定。审计写不进去时日志保留，回退照样算做成。
    启动时什么都还没运行，T08 §4.8 第 9 步的检查除了上面那些只有 `lisa.health` 适用，由第 13 步在 `lisa` 就绪后给出（`lisa_ready`），所以回答 `Verified { lisa_health: false }`，标记保留到那时。新代际的 `meta.json` 不写 `verify`。
  - `NeedsPerson` 原样传回（标记记 `needs_person` 与 `why`）；`AlreadyFellBack`、`NoGood`、`CurrentIsGood` 为 `NotMade`（记为 `failed`）。
  - **偏差：生产中的闸门是 `AskFirst`，从不放行**。T08-11 的 `FallbackGate` 要对回到 `good` 的变更跑 V5–V12 并问 T02 对系统变更的判断，守护进程里这两样都还没有（V5–V12 的端口随 T08-7 第二部分）；
    除了直接允许都算否，所以生产中 T08-11 本会做的回退都回答 `NeedsPerson`（`why` 是它的原话），标记拉住服务，等人回滚。闸门是 `StartRollback::Fallback` 的参数。
    协调方已接受 v0.2.0 以 `AskFirst` 为过渡（2026-12-12）：条件是待处理项进入 `/v2/health`（上面）并由 doctor 显示（Track C）；真正的闸门（T08-7 第二部分）仍是 v0.2.0 的工作项，推迟时 `AskFirst` 保留（T08 §4.10）。
  - **偏差：`AskFirst` 也记下一次尝试**（#336 review 次要 3）：`needs_person` 带 `attempted_for = N`，可 T02 从没被问过，这与 `Rollback::available()` 的约定（不让标记说一个以后的构建仍能回滚的代际已经试过）相反。
    这是 fail safe 的：升级到有真正闸门的构建后，留下的标记仍挡住对 N 的回退（`why` 也把原因归给了没被问过的 T02），要人回滚或清除标记（`services restart`、`rescue clear-safe-mode`）；不会多做一次回退。
  - **换掉 `AskFirst` 的前提**（#336 review 次要 2），三条都要有：
    1. 启动时的应用日志恢复已接上（第 8 步待办的 T08-8 `recover()`，在 `ensure_active` 之前）。否则 `generation.rolled_back` 或 `drift.adopted` 写不进去、或切换后崩溃留下的日志会让之后每次应用、回滚与漂移扫描都得到 `recovery_pending`，那条审计也永远补不上；
       第 5–7 步之间崩溃会让 LISA 域半对齐，标记从 `started` 变成 `failed(interrupted)` 拉住 `lisa`，重启 `lisa` 就跑在那棵半对齐的树上。
    2. 闸门对回到 `good` 的变更跑 V5–V12 并问 T02（T08 §4.10），除了直接允许都算否。
    3. 上面的路径（审计失败、中途崩溃后的恢复）有测试。
  - **运行中不回滚**：第 13 步给监督器的仍是 `NoRollback`。运行中的内核要经 T04-11 第二部分的重载（`activation::settle`）才接得住新代际的规则、服务与日程，安全模式的回滚端口还没这样接，回滚到它底下只会让它继续执行刚离开的那一代；
    本版里运行中的回滚也不会更早结束安全模式（`lisa_ready` 只在启动后调用）。`NoRollback` 不记为尝试，所以下一次启动在第 9 步之前回退。
    tripwire `the_running_kernel_does_not_roll_back_yet`：换掉这个端口时它会失败，先修 #311 的两个潜伏问题（见 §7 的 T04-11）。
- **第 13 步**（已接上）：把 `Entry` 交给监督器（`ServicesStart.on_critical`），把 `Booted.held` 里的服务登记为 `failed`（不拉起），`AtStart::Recovered` 时等 `lisa` 就绪后调用 `lisa_ready()`；
  紧急停止的恢复看的是当时的标记（它拉住的全部服务），不是启动时的副本。**还没接上的**：`services restart` 端点与待处理列表随 Track C 的 `/v2/services` 与控制台。
  调度器暂停已随 T04-9 第二部分接上：安全模式生效（`safe_mode.health().active`）时到期的运行被跳过，见 §4.7。

**现状（T04-16，v0.2.0 的发布阻塞项）：运行中的“要人处理”，验证失败的当前代际**（协调方作为 F06 的 owner 批准，2026-12-13）：
`GET /v2/health` 的 `generation` 为 `{current, good, current_tainted, current_verified}`（F06 §3.2，[`health_generation.rs`](../../../crates/andromeda-daemon/src/health_generation.rs)）。

- `current_verified == false` 时 `status` 为 `degraded`（顺序仍是 `stopped`、`audit_unwritable`、`safe_mode`、`degraded`），另一个代际成为当前代际时随之消失；`null`（还没记录验证结果）不降级。
  不写安全模式标记，也不自动回滚（§4.6）：由人回滚或批准修正；漂移扫描在此期间也不收编（`drift::adoption_held`，见 T04-11 的“收编的闸门”）。
- 不论当前代际的来源（变更、回滚、出厂更新）都看它记录的验证结果：回滚自己的验证失败（`settle` 经同一个 `verify()` 记下）同样降级。
  在验证失败的代际（任何来源）上面做的漂移收编不验证任何东西，被盖住的失败仍生效，所以也报 `false`（`drift::failed_in_force`，#385 评审）。
- 对象从存储读，至多每 2 秒一次（`GENERATION_TTL`；同一个代际上后来记下的验证结果在这之后显示），内核报的代际变了（`BootContext::set_generation`：激活、回滚、收编）时立即重读；读不了时为 `null`，不报错。
- 测试 `tests/boot.rs` 的 `health_status_degrades_only_for_a_failed_verification`、`health_reports_the_generation_and_whether_it_verified`、`health_answers_without_the_generation_store`、
  `any_failed_current_generation_degrades_whatever_its_source`、`the_generation_object_is_reread_after_its_ttl`，golden 为 `tests/golden/health_generation.json`。

#### 代际激活后的重载

T08 在激活新代际后给出一份“受影响部件”清单，监督器据此动作：

| 变化 | 动作 |
|---|---|
| 新增服务清单 | 启动 |
| 删除服务清单 | 停止 |
| 服务清单内容变化 | 重启该服务 |
| LISA 的启动参数或其受保护配置变化 | 重启 `lisa` |
| 其他 | 不动 |

`POST /v2/services/{name}/restart` 的响应：`{"service":"lisa","state":"starting"}`；服务不存在返回 404。

**现状（T04-11 第一部分，随 T08-9）**：重载与验证的执行在 [`reload.rs`](../../../crates/andromeda-daemon/src/reload.rs)：`reload_and_verify(activation, selftests, &dyn ReloadPorts, &dyn CheckPorts, Limits)`，
按 T08 §4.8 的表依次通知各部件（监督器先停删除的、再重启改变的、后启动新增的），再跑验证，返回写进 `meta.json` 的结果与失败原因；`Limits::of` 取 `harness.toml` 的 `[verify]`。
第二部分须守住的顺序（#282 评审）：只有验证通过之后才调用 T08-8 的 `acknowledge`（或把 `verifying` 持久化），否则在第 8、9 步之间崩溃会让第 N+1 代一直是当前代际，启动时也看不出它没验证过（有日志时，启动时的恢复把它记为 `verified: false`，见下文“所以崩溃时”）；`service.ready` 的端口对本部署的 profile 不运行的服务、以 0 退出表示不适用的服务算通过。

**现状（T04-11 第二部分）**：[`activation.rs`](../../../crates/andromeda-daemon/src/activation.rs)，测试在 [`tests/activation.rs`](../../../crates/andromeda-daemon/tests/activation.rs)（端口）与 [`tests/settle.rs`](../../../crates/andromeda-daemon/tests/settle.rs)（调用处，每一步的失败注入），
监督器与调度器的部分在 `tests/supervisor.rs`（`a_reload_changes_the_services_while_running`、`a_service_waits_for_one_a_reload_adds_later`、`swapping_after_between_two_services_is_no_cycle`、`restart_and_wait_answers_after_the_old_run_stopped`）与 `tests/scheduler.rs`（`a_reload_runs_the_new_schedules_from_now`），
出网代理的部分在 `tests/gateway.rs`（`a_reloaded_deny_host_holds_at_the_egress_proxy`）。

- **Track A 的端口**（`KernelParts`，`Booted::serve` 在第 13、14 步之后建好放进 `Booted.parts`；`for_generation(n)` 给出一次激活的端口）：
  - 策略：按新代际的 `policy/*.toml` 与内置规则编译（与第 9 步同一函数 `compile_rules`；Ring 0 在每次判定中都先评估，代际的规则遮蔽不了它），连同代际号经 `BootContext::set_generation` 放进内核上下文：新会话与之后的每次授权按新规则判定。
    `harness.toml` 的 `[loop]` 与上一次生效的不同时报告 `lisa_args_changed`（重启 `lisa`）。编译不过时上下文不动，重载失败；`policy.load` 报告这次重载的结果（没有重载也算失败）。
    第 10 步的出网代理（`gateway::RulesEgress`）每次连接都读内核上下文里生效的规则，不再持有启动时的副本，所以重载加上的 `deny_host`（Ring 1 只能收紧）对下一个经代理的连接就生效（#340 评审的阻塞项）；为此内核上下文在第 10 步之前建好，再交给会话服务。
  - 服务：删除的经 `Supervisor::remove` 按清单的停止信号与宽限期停下后从监督器里去掉；改变的与新增的经 `Supervisor::install` 换成新代际的清单。先把新代际的服务连同 `lisa` 严格读一遍（有一个解析不了就算无效）、整体做一次 `start_order`，重名、缺依赖、成环就一个都不动，删除也一样（#340 评审）。
  - `lisa`：`Supervisor::restart_and_wait`，旧的运行停下、下一次启动已开始时才返回，所以 `lisa.health` 看到的是新的运行。
  - 调度器：重新 `load` 新代际的日程，`Scheduler::reload` 从此按新的一套运行（见 §4.7 的现状）；有被拒的清单时不换，重载失败。
  - 检查：`service.ready:<名>` 等到该服务 `Ready`；本部署的 profile 不运行的、在就绪前以 0 退出（`exited 0`）的算通过；`Failed` 立即失败并带原因；到时限仍不是终态时写明最后的状态。`lisa.health` 等 `lisa` 的就绪探测（即它的健康端点，T11 §4.2.2），不适用上述两种例外。
- **运行中增删服务**（`Supervisor`）：服务集合（全部清单，含别的 profile 的）、受监督的服务与启动顺序放在一把锁下，可在运行中改变；每次改变通知等待依赖的服务重新查找。
  - `install(清单)`：没在运行的就启动；在运行的发 `Replace`，当前运行按旧清单的停止信号停下（`service.exited{next: "restart"}`），换成新清单、崩溃窗口重新计，写 `service.restarted{reason: "generation_activated"}` 再启动；新清单不属于本 profile 的只记下（在运行的先停）。
    检查的是传入的整个新集合（`install(清单, 集合)`，新代际的服务连同 `lisa`），不拿其他服务的旧清单拼凑，所以两个服务互换 `after` 不算成环（#340 评审）；替换后按新集合重排启动顺序。
    `after` 里监督器还不在运行的服务会等它（重载最后才启动新增的服务，所以改变的服务可以依赖同一变更新增的服务），别的 profile 的不等。内置服务（`lisa`）不经它安装或移除。
  - `remove(名)`：先从列表里去掉（别人再也发不了命令，等它的服务改为等一个不认识的服务），再停下，最后丢掉它的命令通道，任务在停住后结束；不认识的名字什么也不做。任务在运行中发现命令通道关闭也先停进程，不会留下无人监督的进程。
  - `install` 与 `restart_and_wait` 在新的运行开始之后才返回；从停住状态（`failed`、`exited 0`）重启时先把状态换成 `stopped`，所以就绪检查不会把上一次运行的终态当成这次的。
  - **重载不启动停住待人的服务**（#340 的后续）：安全模式拉住的服务（`failed`，`HELD_DETAIL`）只由操作员的重启启动（F07 §3.3），紧急停止停住的服务只随恢复回来（§4.9）。
    重载替换它（`install`）或像重启 `lisa` 那样重启它（`restart_and_wait`，原因 `generation_activated`）时只装上新清单，它照旧停着、说明不变（`Installed::Parked`）；紧急停止生效期间，任何停着的服务都这样留着，说明改为停止的（`STOPPED_DETAIL`），新增的服务登记为停住的 `stopped`。
    之后操作员的重启或恢复按新清单启动它：恢复除了停止时记下的服务，也启动此时带停止说明的服务（`KernelStopHooks::resume`）。重载不清除安全模式的标记（清除仍只经 `services restart` 的 `SafeMode::clear`）。
    这样留着的服务没有可验证的运行，`service.ready` 与 `lisa.health` 对它算通过，变更不因它回滚，但记为“not run (parked)”（`Verification::not_run`）；它的新清单在下次启动时才经受检验（启动失败照常计入崩溃循环）。
    回退判断 LISA 是否健康只能问 `Verification::lisa_healthy`（`lisa.health` 真的跑过且通过），不能看整体是否通过：否则 #336 接上运行中的 T08-11 之后，恢复时被扣住的 `lisa` 会在仍停着时清除安全模式（ADR 0007，#340 复审）。
    **已知限制，只限运行中的扣住**：上面只认得启动或恢复时登记的扣住（`HELD_DETAIL`）。运行中因崩溃循环转为 `failed` 的 `lisa`（说明 `crash loop: …`）不算停放，系统的漂移重载仍会重启它，而且不清除标记。
    这里不放宽判断：运行中的回退正需要那次重启（运行中的回滚仍是 `NoRollback`，见上）。
    测试：`tests/supervisor.rs` 的 `a_reload_leaves_a_held_service_held`、`a_reload_leaves_a_stop_parked_service_for_the_resume`，`tests/boot.rs` 的 `a_reload_during_a_stop_leaves_its_services_for_the_resume`，`tests/activation.rs` 的 `a_service_the_reload_keeps_parked_passes_service_ready`。
- **调用处**（`settle(&Settle, &dyn Parts, &Applied, now)`，在 T08-8 的 `apply` 或 T08-11 的 `rollback` 之后、调用方写完 `generation.activated` 之后调用）：
  1. 取 `generations/.lock`（阻塞的部分不在异步线程上）读这次验证要的事实与存储的状态，然后放开（发布项 45：重启的 `lisa` 的预检 P4 自己要拿这把锁），由 `Applied` 填 `Activation`（`Affected` 的各项；`changed_tools` 比较两代，出厂层不同时取新代际的全部工具；声明了自检的改变的工具；本次装上的包，apt 推迟到下次启动时不算），`Limits` 取新代际 `harness.toml` 的 `[verify]`；
  2. 不持锁 `reload_and_verify`；再取锁复查（`current` 与开始时相同、没写过新代际、仍无结果）后把结果写进该代际 `meta.json` 的 `verify`（写不进去也算失败；`current` 变了的什么都不记，`Settled::Superseded`）；
  3. 通过：然后才 `acknowledge`，内核上下文改为这一代（`Settled::Verified`）；
  4. 失败：结果已记下才 `acknowledge` 这次的日志（T08-11 在有未完成的日志时拒绝回滚），以 `system` 回滚到上一代的内容（第 N+2 代，`rollback` 会经 T08-10 的步骤卸掉这次装上的包），审计 `generation.rolled_back`（`from`、`to`、`content_of`、`reason: "verification_failed"`、`failures`），
     对回滚同样重载与验证并记下结果；回滚的审计记录与验证结果都写下之后才 `acknowledge` 回滚的日志，否则日志留给下次启动（#340 评审）（`Settled::RolledBack`，回滚自己验证失败时只记日志，不再回滚）；
     回滚用 T08-11 的 `rollback_if_current`：在它拿到的锁下核对当前代际仍是失败的那一代，否则什么都不改（`Settled::Superseded`）：从记下结果到回滚之间锁是空着的，期间抢先生效的运维回滚或别的变更不会被悄悄撤掉（#340 评审）；
  5. 失败的结果记不下，日志删不掉，或回滚被拒：新代际留着（`Settled::Unrecovered`），记不下时日志也留着。
  - 所以崩溃时：第 8、9 步中途崩溃留下日志且 `verify` 为空；回滚之前崩溃留下 `verify.ok == false` 的当前代际。启动时的恢复（第 8 步的其余部分，Track B 的 #345）据此区分：
    被打断、没有验证结果的激活留作当前代际（审计 `generation.activated`，`verified: false`），只有记下了失败的才回滚到 `journal.from` 的内容（T08 §4.8 第 9 步，F07 §4.1 第 1 行），来源是 `rollback` 的代际不再回滚。
    失败的变更已 `acknowledge` 之后、回滚自己的验证被崩溃打断时，启动时还不会再验证这次回滚：#345 把它列为第 8 步还缺的部分。
- **网关的端口**（T05-14，Track C）：`reload.gateway` 由第 10 步的 `GatewayPorts`（`KernelParts::with_gateway`）把新代际的服务商、路由（出厂服务商加代际的 `models/`，按当前已录入的 key 编译，与第 10 步相同）与 `[budget]` 交给网关：新请求立即用上，在途请求在原代际上完成；
  编译不过的不装进去、这一步失败。装进去之后也替换内核上下文的 `model_routes`（`BootContext::set_model_routes`，#383 评审）：此后签发的会话按新代际的模型授权，不再是启动时的；回滚重载旧代际时同样换回。`LisaTokens` 按网关当前的注册表构造 LISA 与每次运行的环境，并记下上一次给 LISA 启动的环境摘要：摘要变了才重启 `lisa`，LISA 还没启动过时不必重启（它下一次启动就拿新环境）。
  `model.route` 由网关的 `Prober` 以内核主体探测缺省（`chat`）路由的服务商，模型须在其列表里（`ProbeResult::route_ok`）；`route_key_stored` 看缺省路由的服务商是否不需要 key 或 key 已录入；没有缺省路由时也计划这项检查，但它不适用：内核的端口 `CheckPorts::skipped` 报 `no_default_route`，检查不跑，记为通过并写明跳过的原因，不是悄悄略过（发布项 46，T08 §4.8，ADR 0007；#383 评审时让它失败，于是没有路由的出厂状态永远验证不过）。
  去掉基础代际默认路由的变更由校验警告（`removes_default_route`，T08 V5）。没有网关的 `KernelParts`（部分测试）对这两项写明缺网关。
- **工具的端口**：`reload.tools` 没有东西要发：MCP 服务器（T09）是 LISA 的子进程，启动时读代际的工具（T09 §4.6；LISA 不处理 `list_changed`，T11 §12 第 10 条），而每个 `Tool` 变更都重启 `lisa`（`ReloadPlan`），这次重启就是它的重载。
- **`tool.selftest`**（[`selftest.rs`](../../../crates/andromeda-daemon/src/selftest.rs)）：改变的工具声明了自检时，经内核自己的执行路径（`Booted.executor`，`ExecService::start` 以 `ExecOrigin::KernelTool`：内核的来源，同 T08 的软件包步骤，加上工具运行的环境，即私有、空、只读的 HOME，没有 user site，去掉 `TOOL_RUN_UNSET`，T06 §4.12.11，#402；`KernelParts::with_selftests`）运行，需要可写 HOME 的工具在工具变更时就自检失败，
  按工具被调用时的样子（T09 §4.6）：程序在新代际的工具目录里（视图解析一次，不跟着链接走）、`cwd` 为工作区、最小环境、`requires.files` 给出的写根、它的 profile 与内存和输出上限、自检的 `timeout_seconds` 作墙钟；
  退出码 0 才通过，其余结束方式（非零、超时、被杀）与起不来都失败并带上 stderr 的末尾。没有执行器时失败并说明，变更回滚。
  **不联网**（#387 评审）：内核来源的执行带不了主机（`ExecOrigin::KernelTool` 与 `Kernel` 都没有这一项），`allowlist` 只能得到 T06 的 `Live` 出网授权：今天网关一律拒绝（`live_grant_pending`），将来判定时又会比工具的 `requires.network` 宽。
  所以自检一律离线运行，需要联网的自检会失败，直到执行器能带上主机（T06 后续）；它不会拿到清单之外的东西。
- **别的部分的端口**一律失败并写明缺什么（`activation::missing`），而不是默认通过，所以需要它们的变更会被回滚：界面面板（T13，T08-16 推迟到 v0.3）、通道服务（T11 M2，本构建不运行）。`packages.present` 经 T08-10 的包步骤查询（#380），只在没有执行器时回答未接线。
- **生产用的 `Applier`**（T08-7 第二部分，#378，[`applier.rs`](../../../crates/andromeda-daemon/src/applier.rs)）：在 `apply` 与写下 `generation.activated` 之后调用 `settle`。`RolledBack` 转 `rolled_back`（`verification_failed`），`Superseded` 转 `superseded`（`generation_conflict`），`Unrecovered` 转 `applied` 未验证并让内核上下文指向这一代。
- **还没接上的**：v1 任务接口的规则（`TaskService::with_rules`）仍是启动时的（v0.2 里没有东西信任 v1 的任务）；漂移扫描的接线（本行的另一半）未做。
- **已知的限制**（#340 评审的 NOTE，未改）：
  - `HarnessParam` 与模型的变更现在可以生效并通过验证（测试 `a_harness_and_model_change_reloads_and_verifies`）。`Tool` 变更可以生效，声明了自检的跑过 `tool.selftest` 才算通过；但 LISA 还看不到代际的工具（T09-7：经 MCP 暴露并调用代际工具，授权按 T02 §4.5 预置，T02-15 待做）。
    `Channel` 的变更因本构建不运行通道服务而回滚。
  - `Unrecovered`、`Superseded` 与回滚自己验证失败都不进入安全模式，也不另建待处理项：待处理项就是当前代际自己失败的验证记录，不论来源（含回滚产生的代际）；生产 `Applier`（#378）留在当前、验证失败的代际就这样交给人（T04-12 负责方 2026-12-13）。
    健康状态把它显示为 `generation.current_verified = false` 与 `degraded`，见 **T04-16（v0.2.0 发布阻塞**，协调方 2026-12-13）；doctor 的 `generation` 一项因此 `fail`，指向 `andromeda gen show N` 并分别给出出路（T10-6，#381；T10 §4.6.2）。
    另外：一个在就绪前挂住的 `lisa` 不会崩溃循环，也就触发不了安全模式（F07 §3.2）。升级由调用方处理。
    下次启动时：第 8 步的 `failed_current` 把验证失败的**变更**代际回滚（能回滚时），但那个变更的记录仍写着 `applied`，这是已知的缺口，由第 8 步的 PR 补上（经 `ChangeService::recovered` 记为 `rolled_back`）；回滚自己验证失败时，那个回滚代际不是变更的代际，`failed_current` 不管它，它留在当前；健康检查的 `generation.current_verified = false`（T04-16）与 doctor 的 `generation` fail（T10-6，#381）显示它。
  - ADR 0007（缺失的观测要显式表示）：`KernelParts::new` 读不了当前的 `[loop]` 时取默认值，应当记为未知、下一次策略重载当作已变化；`all_tools` 读不了 `tools/` 时得到空集合，于是出厂层更新后一个自检都不跑。
  - ~~`settle` 在 `restart_lisa` 期间持有 `generations/.lock`~~：发布项 45（协调方 2026-12-14）起验证在重载与检查期间放开锁、记录前持锁复查（T08 §4.8“锁”），重启的 `lisa` 的预检 P4 不再等它；P4 的 `scan` 容忍正在验证的那份日志（T08 §4.9）。复现与回归测试在 `tests/e2e_apply.rs`（LISA 的预检是真的）。
  - 运行中安全模式的回滚端口仍是 `NoRollback`（第 13 步的 `Entry`；启动时是 #336 的 `FallbackToGood`）：#311 与 #336 的潜在问题（运行中回滚无条件删标记；`Verified{lisa_health: false}` 留下没人结束的 `rolled_back`）因此仍在休眠，运行中换成能回滚的端口（可以用本节的端口验证）时必须先修掉。

#### 漂移扫描的接线（T04-11）

T08 §4.9 的守护进程一侧与 T11 §4.2.4 的 P2–P4，在 [`drift.rs`](../../../crates/andromeda-daemon/src/drift.rs)（`DriftGuard`，`Booted.drift`），调用 T08-13 的 `scan`、`revert`、`remove_unnamed`、`repair_view`、`adopt`、`acknowledge` 与 T11 的 `prepare_lisa_home`、`materialize`、`materialize_skills`，两者都不改。
测试在 [`tests/drift.rs`](../../../crates/andromeda-daemon/tests/drift.rs)。

- **P4**（每次拉起 `lisa` 之前，经第 13 步的预检）：扫描，修复视图，还原受保护的漂移，删除 `skills/` 下不是 UTF-8 的名字，收编技能正文。
  - `revert` 或 `remove_unnamed` 有 `failed`、扫描报 `lisa_tree_unsafe`：不启动 `lisa`，`Fatal`，原因写 `drift_unreverted` 并提示 `andromeda rescue fix-perms`，同时升级（见下）。
  - 扫描截断：照常还原、删除后再扫；某一轮没有进展（没有还原或删除任何东西），或 8 轮之后仍截断，同样 `Fatal`（`drift_unreverted`）。
    8 轮都有进展却仍截断时还升级并审计 `drift.reverted{failed, code: "scan_not_converging"}`（#372 复审次要 4，`p4_out_of_rounds_escalates_as_not_converging`）。
  - 出厂的系统技能缺失（T08-13 在 #376 之后答 `system_skills_missing`，什么都不删）：同样 `Fatal`（`drift_unreverted`）并升级。
  - 有应用日志没确认（`recovery_pending`，某次应用正在进行）：等待（`Unavailable`），不计入崩溃窗口。存储的其他错误算一次失败（`Refused`）。
  - 扫描跑不了时怎么办由 `drift::scan_failure(code, before_lisa)` 一处决定（`ScanFailure::{Wait, Escalate, Retry}`），P4 与定时扫描都用它（测试 `a_scan_that_cannot_run_is_waited_for_escalated_or_retried`）。
  - **收编的闸门**（#372 复审阻塞 1）：“漂移能不能收编进当前代际”只由 `drift::adoption_held` 一处回答。验证失败的代际在生效（它本身是当前代际，或在它上面只有漂移收编的代际，`failed_in_force`）时不收编，
    不论它的来源（变更、回滚、出厂更新、首代，或记下了失败验证的漂移代际；#385 评审）：收编出的代际（来源 `Drift`）会把它盖住，之后的启动就不会再回滚它（#345 的 `failed_current` 只认 `Source::Change`）。
    它保持当前，等人回滚或批准修正：守护进程运行中不自动回滚（§4.6）；health 显示为 `generation.current_verified: false`、`status: degraded`（T04-16）。
    生效的代际还没在启动时验证（`needs_start_verify`：变更或出厂层更新的代际，没有验证结果）时也不收编（发布项 17，§4.3 第 8 步）：第 13 步的 P4 早于启动时的验证，收编出的漂移代际会让它不再验证；验证通过后恢复，验证失败则转为上面那条（失败即关闭）。
    还原照做。被扣住的技能正文审计 `drift.reverted{held: "adoption", code, generation, paths}`，`code` 为 `current_unverified`（验证失败的代际）或 `verify_pending`（等启动时的验证），`generation` 是那一代；
    只在扣住开始或原因变化时写一次，不是每次扫描都写（`verify_pending` 转为 `current_unverified` 时再写一条）；扣住不算升级。`verify_pending` 的扣住不让 health 降级（没有验证结果不算失败，`status` 不是 `degraded`）。
    **health 里看得到扣住**（发布项 37）：`drift.adoption_held` 是扣住的码（`adoption_held` 返回的两个：`verify_pending`、`current_unverified`，没有别的），没有扣住时为 `null`；`drift.adoption_held_since` 是这次扣住开始的时间
    （换了码算新的一次扣住，与那条 `drift.reverted` 一致），没有扣住时为 `null`。值是漂移处理上一次的决定（`DriftGuard::adoption_hold`），不是每次请求重新遍历：P4 或定时扫描扣住技能正文时设上，
    某一轮判定可以收编时清掉；没有技能正文的一轮、读不了存储的一轮都不改它（读不了存储同样不收编，health 里是 `generation: null`）。它只在内存里：重启后为 `null`，直到下一次扣住技能正文的 P4 或扫描（那时再审计一次扣住，`since` 重新开始）。
    这一项只有码与时间，不含路径，各主体（`viewer` 在内）看到的相同（F06 §3.2、§3.7）。测试 `drift_is_adopted_only_after_the_start_verifies_an_image_update`（`verify_pending`，验证通过后下一轮收编时变回 `null`）、
    `drift_is_never_adopted_over_a_factory_update_that_failed`（转为 `current_unverified`，新的 `since`，之后的轮次保持）、`a_hold_shows_in_health_as_its_code_and_since_when`（golden 的 `held`）。
    两处遍历（`failed_in_force` 与生效代际）最多读 `DRIFT_WALK_LIMIT`（4096）代；更长的漂移代际链是错误，不当作“没有生效的代际”，扣住把错误当扣住（不收编，ADR 0007 失败即关闭；#436 评审），health 为 `generation: null`。
    扣住期间技能正文留在 `LISA_HOME`。`settle_after` 的回滚（`rollback_if_current`，变更验证失败时）不像安全模式的回退那样先收编再重试：自由漂移在回滚要改的 LISA 路径上时，
    回滚以 `Unrecovered` 结束，失败记录留给人（失败即关闭）。
    **一直扣住的情形**：一个漂移代际已经在还没验证的代际上面时，启动时的验证只看当前代际（漂移代际，不验证），所以下面那一代永远等不到验证，扣住不会自己结束。
    v0.2.0 照此失败即关闭发布，附下面的出路；让启动时的验证穿过漂移代际由 Track B 作为 v0.2.x 的后续（见本段末）。
    会出现在：第 8 步补完一次中断的收编（中断前已写了日志，`an_interrupted_adoption_is_caught_up_as_one`）；卷来自本项之前的版本（那时 P4 会在没验证的出厂层更新上收编）；
    或安全模式的回退（`fallback.rs` 的 `adopt_drift`）：T08-11 遇到 `drift_pending` 时先收编自由漂移再重试，不经过这道闸门，重试没有做出回滚时（`NotMade`、`NeedsPerson`），
    收编出的漂移代际就留在还没验证的出厂层更新或变更上面（做出了回滚时，回滚代际在上面，那一代不再生效）。
    看得到的：审计里一条 `drift.reverted{held: "adoption", code: "verify_pending", generation: <下面那一代>}`（只写一次）；技能正文一直留在 `LISA_HOME` 里没有收编；
    health 的 `drift.adoption_held` 为 `verify_pending`（`adoption_held_since` 是扣住开始的时间，重启后从下一次扣住算起），但不因此变成 `degraded`（当前的漂移代际没有验证结果）。
    人怎么出来：停掉 `andromedad`，`sudo andromeda rescue rollback --to <那条记录的 generation>`（或 `--last-good`、`sudo andromeda rescue factory-reset --level harness`）。rescue 的回滚做出一个新的当前代际，
    来源是回滚，启动时不再验证（rescue 会说明），扣住随之结束，回滚本身会先收编自由漂移（T08 §4.10）。v0.2.x 的后续（Track B）会让 `verify_at_start` 穿过漂移收编，把结果记在生效的那一代上；失败时绝不穿过漂移收编回滚，失败成为给人的待处理项。
    health 的信号就是上面的 `drift.adoption_held`（发布项 37）；doctor 的 `drift.adoption`（T10 §4.6.2）据此告警：`verify_pending` 持续、同时当前代际是那一代（最近一条 `drift.reverted{held: "adoption", code: "verify_pending", generation: G}` 的 G）之上的漂移代际、G 仍没有验证结果时，
    扣住不会自己结束，应指向上面的出路。
    还原有失败的那一轮也不收编（P4 那一轮直接拒绝启动；定时扫描先看失败）。
    测试 `p4_never_adopts_over_a_failed_change`、`p4_never_adopts_over_a_failed_rollback_or_factory_update`、`a_pass_never_adopts_over_a_failed_change_and_records_the_hold_once`、`a_pass_never_adopts_in_a_round_where_a_revert_failed`。
  - **收编之后内核报的代际**（#372 复审阻塞 2）：收编确认之后调用 `BootContext::set_generation(收编出的代际, None)`（规则不变：只有技能正文变了）。
    否则 T08-5 要求变更以存储的当前代际为基，而 `KernelJudge` 与策略比的是内核上下文里的代际，收编之后所有变更都以 `generation_conflict` 失败，直到重启（`a_change_after_an_adoption_is_not_a_generation_conflict`）。
  - 测试：`p4_reverts_protected_drift_proposes_it_and_adopts_skill_text_tainted`、`p4_never_starts_lisa_over_drift_it_cannot_revert`、`a_scan_that_stays_truncated_refuses_lisa_and_escalates`、
    `step_13_never_spawns_lisa_over_unreverted_drift`（`lisa` `failed`、从不派生、没有签出令牌）、`step_13_reverts_drift_before_lisa_is_spawned`；P2、P3 的是 `p2_to_p4_make_a_home_and_a_second_start_puts_nothing_back`、`p3_puts_back_a_changed_plugin_and_audits_it`、`p2_refuses_a_lisa_home_that_is_a_link`、`p3_refuses_without_the_installed_templates`。
- **定时扫描**（`DriftGuard::watch`，`serve` 启动、关闭时停下）：间隔取启动时所用代际 `harness.toml` 的 `[drift] scan_interval_seconds`（读不到时 30 秒；激活新代际后的重新读取随第二部分的重载）。
  第一次扫描在 `serve` 一开始就做，所以没有拉起 `lisa` 的启动（被安全模式扣住、紧急停止）也扫描了。同一时刻只有一轮（P4 与定时扫描共用一把锁）。每一轮按 T08 §4.9 的顺序：
  1. 视图受损：立即 `repair_view`，审计 `drift.reverted`（`view`、`link`）。
  2. 受保护的：立即 `revert`，每项审计 `drift.reverted`（`found` 只记种类、大小、权限位与链接数，从不记内容；`restored`、`metadata_only`、`reason`；失败的记 `failed` 与 `code`）。
     各项的 `operation()` 交给 `DriftProposals`，以这一轮收编之后生效的代际为基，作为待定变更交给人（T08-7）：每个变更至多 `MAX_OPERATIONS`（256）项，多的分成几个变更；
     说明文字列出至多 20 个路径、再写还有多少，不超过 `MAX_RATIONALE_CHARS`（`drift::proposal_rationale`，#372 复审次要 1）。
     提交在 `DriftGuard` 管着的任务里进行；关闭时与请求的 5 秒宽限同时等这一轮扫描和这些任务（`Booted::stop_drift`），到时还没提交上的审计 `drift.reverted{proposed: false, code: "shutdown", paths}`，不会悄悄丢掉。
     生产中是 `drift::ChangeProposals`：`Submitter::System`、不带会话，经 `change_routes::stage`（与 `POST /v2/changes` 同一段：`admit`、T08-5、T08-6、T08-12、`ChangeService::submit`，持同一把暂存锁）提交；
     #347 的 `KernelJudge` 把内核自己的变更按带污点判定；T02 的表对没有可执行内容的带污点 Ring 2 变更给 `Confirm(Never)`（允许），这里对内核自己的变更一律改为询问（`kernel_asks`，#372 复审次要 2），
     所以总是要人确认（`awaiting_approval`，`heartbeat.json` 也是：`a_reverted_ring_2_file_waits_for_a_person_too`）。提交在单独的任务里进行，扫描（以及 `lisa` 的 P4）从不等暂存锁或队列；
     提不上的（待定上限已满、基准代际已不是当前的、T08-5 拒绝的路径）记日志并审计 `drift.reverted{proposed: false, code, why, paths}`。
     测试 `reverted_drift_becomes_a_change_awaiting_a_person`（植入的 `mcp.json` 被还原，成为带着原内容、等人确认的变更）、`a_full_queue_never_holds_the_scan_and_is_audited`、
     `many_reverted_files_are_proposed_in_changes_of_at_most_256`、`a_proposals_rationale_stays_within_the_limit`、`a_proposal_cut_short_by_the_shutdown_is_audited`。
  3. 技能正文（自由）：首次发现后再等 10 秒（`COALESCE`）再扫一次，然后以带污点收编（`drift.adopted`，与第 8 步、#336 的回退同一形状：`drift::adopted_event`），记下审计之后才 `acknowledge`。
  4. `skills/` 下不是 UTF-8 的名字交给 `remove_unnamed`，结果像还原一样审计；删不掉的（在别处）每个路径审计一次。
  5. 截断：照常处理上报的，升级；这一轮有进展就立即再扫，否则等下一个间隔。
- **升级**（`Escalation`）：还原或删除失败、视图修不好、扫描截断、`system_skills_missing` 时置位（扫描跑不了的这种在升级开始或原因变化时审计一次 `drift.reverted{failed, code}`，不是每个间隔一次；P4 遇到 `lisa_tree_unsafe` 也置位；运行中扫描遇到它按 T08 只告警，还没准备过的家目录本来就没有 `skills/`、`plugins/`），直到一轮看到全部、什么都没失败的扫描为止。
  审计是上面那些 `drift.reverted`（失败项带 `failed`）；`GET /v2/health` 在此期间至多 `degraded`，并多一项 `drift: {escalated, since, unreverted, truncated, checked_at, interval_seconds, adoption_held, adoption_held_since}`
  （只有标志、计数与时间戳，F06 §3.2；形状由 golden `tests/golden/health_drift.json` 锁定）。清除规则同 F06 §3.2：只有干净的扫描清除，待定的还原变更怎样了不影响；连续失败时 `since` 不变。
  测试 `a_failed_revert_while_serving_escalates_to_health_until_a_clean_scan`（置位、连续失败保持 `since`、干净的扫描清除且保持清除）、`a_pass_reverts_at_once_and_adopts_skill_text_after_coalescing`。
  `checked_at` 是最近一次跑完的扫描（P4 或定时扫描，干净与否）的时间，第一次跑完之前为 `null`；被可重试的错误打断的扫描不改它（`checked_at_is_the_last_completed_scan`）。
  `interval_seconds` 是这个守护进程实际用的 `drift.scan_interval_seconds`。两者都按协调方（F06 的 owner）2026-12-13 的决定加入；扫描过期不加新的 `degraded` 触发条件（会来回跳），由 Track C 的 doctor 在 `checked_at` 为空或早于两个扫描周期时告警。
- **与 T08 §4.9 的出入**：
  - T08 写的是“姿态降级”。姿态由 T07 的评估器（Track B）从环境报告得出，这里不往里加原因，而是让 health 降级并给出 `drift`；把漂移并入姿态要 Track B 在评估器的输入里留出位置。
  - 运行中扫描遇到 `recovery_pending` 时 T08 写的是先 `recover` 再扫。这里只告警、等下一轮：日志在应用完成之后、调用方 `acknowledge` 之前也在，这时 `recover` 会与调用方重复补写记录；崩溃留下的日志由下次启动的第 8 步恢复。
- **还没有的**：
  - **提案与收编之间的竞争**：提案以这一轮收编之后的代际为基，但它在自己的任务里排暂存锁，排队期间若又有收编或应用，`KernelJudge` 会以 `generation_conflict` 拒绝它；
    记录与内容仍在（保留到记录过期），审计里能找到，但不会自动以新的基准重提。
  - **#336**：已合入；它的 `FallbackToGood::adopt_drift` 改为调用 `drift::adopted_event`（第 8 步也是），三处的 `drift.adopted` 同一形状。#336 的回退在安全模式下运行，它的收编目前不调 `set_generation`（那是 #336 一侧的事）。
  - **系统技能的出厂副本**：T08-13 的扫描按 `defaults/lisa-plugin/system-skills/` 判断 `skills/andromeda-*` 是不是出厂的，P3 写的是编进二进制的 `SYSTEM_SKILLS`。
    镜像里没有这份出厂副本时，每次 P4 都会把 P3 写的系统技能当作植入的内容删掉。#370（Track B）让 `stage-andromeda.sh` 把 `integrations/lisa/skills/` 装成 `defaults/lisa-plugin/system-skills/`（测试的夹具也这样装），
    #376 让 T08-13 在没有它时答 `system_skills_missing`、什么都不删（这里按上面升级、P4 拒绝启动）。本 PR 在 #370、#376 之后合入；#376 合入后补一个去掉出厂副本、P4 拒绝启动的端到端测试。

### 4.7 调度器

日程清单来自当前代际的 `harness/schedules/*.toml`（Ring 2）。

```toml
schema = 1
name = "heartbeat"
enabled = true
cron = "*/30 * * * *"            # 5 段 cron，UTC。与 every 二选一
# every = "30m"
jitter_seconds = 60
skip_if_running = true

[action]
kind = "lisa_heartbeat"          # lisa_heartbeat | lisa_prompt

[budget]                         # 可选，叠加在会话预算之上；可用的键见下文规则
requests = 20
```

| `action.kind` | 做什么 | 产生的会话来源 |
|---|---|---|
| `lisa_heartbeat` | 经特权助手以 `harness` 账户（LISA 的进程身份，00 §2.2）运行一次 LISA 的心跳命令（命令行见 T11 §4.3） | `Heartbeat` |
| `lisa_prompt` | 向 LISA 提交一条固定提示（`prompt` 字段；提交方式见 T11 §4.3） | `Heartbeat`。清单里写 `origin`（顶层或 `[action]` 里）在加载时被拒绝：日程运行是自驱的，用的是 heartbeat 令牌（只能绑定 `Heartbeat` 会话，#216）；`Task` 还需要任务引用与 T01 的改动（T11 §4.3、§12）。库里由 T11-12 的 `Action::origin` 固定 |

**调度器本身不派生命令。** 早期草稿里的 `exec` 动作已删除：它要求信封签给 `kernel` 主体，与 T01“信封只签给 harness”的不变量冲突，
也会多出一条绕过 LISA 会话的执行路径。需要定时运行命令时，让 LISA 在定时触发的会话里去做（照常经授权与审计），或者声明为常驻服务。

规则：

- 错过的触发**不补跑**，等下一个时间点。
- 紧急停止期间全部跳过；安全模式生效期间同样全部跳过（调度器暂停，F07 §4.3 第 3 步）。安全模式只挡住新的运行：进入安全模式时已在跑的运行照常跑完或到墙钟上限，不会被它杀掉（紧急停止才会）。
- 同名日程上一轮还在跑且 `skip_if_running = true` 时跳过，并记一条日志。
- 自驱类会话的授权模板比交互式更窄（T02 §4.5）。日程清单不含可执行内容，新增日程是不需确认的 Ring 2 变更（T08 §4.2）。
- 上次运行时间存 `kernel/scheduler/state.json`。
- 加载清单时拒绝（一次，并记日志，不是每次触发都跳过；#297 review）：未知键，顶层与 `[action]` 里都算（包括 `origin`：日程运行一律是 `Heartbeat`）；`cron` 与 `every` 不是恰好一个；
  `every` 不在 60 秒到一年之间（60 秒也是 cron 的分辨率，所以 cron 的最高频率同样是每分钟一次）；`jitter_seconds` 大于间隔（cron 取相邻两次运行的最短间隔，见下）；
  永远不会触发的 cron（如 2 月 31 日）；名字与文件名不同（`reference_invalid`）；`[budget]` 里的 `uses`、`cpu_seconds`、`egress_bytes`（报错写出键名）；以及 T11-12 的 `schedule::validate` 拒绝的任务名与提示。
- `harness/schedules/` 不存在即没有日程。目录本身或其中某一项读不了、`.toml` 文件名不是 UTF-8 时，各记一条拒绝并写日志，不当作没有日程（[ADR 0007](../../adr/0007-posture-evidence.md)：缺失的观测必须显式表示；#316 review）。
- `[budget]` 只接受：
  - `requests`、`tokens_in`、`tokens_out`、`cost_usd_micros`：F05 §3.3 的模型维度，计在本次运行的 `heartbeat` 令牌上；
  - `wall_seconds`：本次运行的墙钟上限，1 到 14 400 秒（`MAX_RUN_WALL_SECONDS`，助手对一个进程的上限），0 或越界在加载时拒绝；
    运行时取它与会话预算的 `wall_seconds` 中较小的正值，再不超过 14 400 秒（会话预算可以更大；`scheduler::wall_seconds`）。它不是会话累计，也不经网关计；F05 §3.3 已随本 PR 写明（#316 复审）。
- cron 为 5 段、UTC：`*`、数字、区间 `a-b`、步长 `*/n` 与 `a-b/n`、它们的列表；星期 0–6（0 与 7 都是星期日），不认名字。
  - 两个日期字段都受限时任一满足即可，有一个不受限时只看另一个。
  - 只有恰好写成 `*` 的日期字段才算不受限，`*/2` 也算受限。这与 Vixie cron 不同：它把以 `*` 开头的字段都当作不受限，所以 `0 0 */2 * 1` 在那里是“奇数日且是周一”，这里是“奇数日或周一”（#316 review）。
  - 相邻两次运行的最短间隔是精确值，最多一年：分、时每个匹配日都一样，匹配日按天扫一个 400 年周期（146,097 天，正好是整周）。只看几年会漏掉，例如 `0 0 29 2 6` 要到 2004 年才有相隔一天的两次（2 月 28 日周六、29 日周日）。
- `every` 为一个数加一个单位（`s`、`m`、`h`、`d`），从 Unix 纪元起算，所以重启不会让它漂移。

**现状（T04-9 第一、二部分）**：清单与 cron 在 [`andromeda-harness` 的 `manifest/schedule.rs`](../../../crates/andromeda-harness/src/manifest/schedule.rs)（`ScheduleManifest`、`Cron::next_after`、`shortest_gap`），
加载与运行在 [`scheduler.rs`](../../../crates/andromeda-daemon/src/scheduler.rs)，测试在 `andromeda-harness/tests/schedule_manifest.rs` 与 `tests/scheduler.rs`。
- **加载**（第一部分）：`load` 解析并以 T11-12 的 `validate` 检查，拒绝的文件连同原因留下（`Scheduler::refused`）。清单在启动时读一次，代际激活后由 `Scheduler::reload` 换成新代际的一套（T04-11 第二部分）：等待中的任务就地中止，新的一套从现在起各自等下一个时间点（不补跑，`state.json` 里跑过的到期时间不再跑），在跑的运行按它开始时的清单跑完，期间同名日程的 `skip_if_running` 照样生效；
  有被拒的清单时不换，返回失败（变更不算验证通过，随之回滚）。
- **第 14 步**：`serve` 在第 13 步之后调用 `Booted::start_scheduler`（只在第 13 步建好监督器时，§4.3 第 13 步；之后写 pid 文件、发 `READY=1`，§4.3 第 14 步）。每个启用的日程一个等待任务，每次运行一个任务（`Scheduler`）。
  - **时间**：下一个时间点（cron 或 `every`，UTC）加抖动。抖动是日程名与时间点的散列，取 0 到 `jitter_seconds`，所以同时到期的日程会错开，重启也不会挪动某次运行。
  - **不补跑**：启动时从“现在之后”的第一个时间点算起；醒得比该运行的时间晚 60 秒以上（机器休眠、时钟跳变）记为 `missed` 并跳到现在之后。
    时钟通过 `Clock` 读取，生产中每 60 秒至少看一次墙钟。
  - **时钟回拨**：这次看到的时钟比上次早时，从现在的时钟重新算下一个时间点，比原来等的早才换（只往回走几秒、原来那次正等着抖动时，不会丢掉它）。
    否则启动时时钟快了一年、随后被校正的机器，日程要等一年才再跑。正在跑、还没写记录的到期时间也不会因此再跑一次（`a_clock_set_back_does_not_hold_a_schedule`、`a_clock_set_back_during_the_jitter_keeps_the_run`）。
  - **一次运行**（`Runner::run_once`，T11 §4.3）：
    - 跳过，什么都不建：正在关闭、紧急停止期间、安全模式生效（`safe_mode.health().active`；F07 §4.3 第 3 步，#325 复审阻塞 2：`lisa` 因坏包崩溃循环被扣住时，不再每个间隔拉起同一个 LISA）、
      LISA 未出生（`schedule::born`；读不到也算未出生）、T11 §4.2.4 的预检 P1 不过（`InstalledLisa`，与第 13 步每次拉起 `lisa` 前跑的是同一个，#325 复审次要 3）；
      同名日程上一轮还在跑且 `skip_if_running` 时同样跳过。跳过照其他跳过一样记录：`state.json` 里的 `skipped` 与原因，加一条日志（日程运行没有审计种类，见下）。
    - 会话：以 `harness` 主体建 `Heartbeat` 会话（LISA 以 harness 运行，只能用 harness 建的会话），写入污点 `unknown: taint-untracked:<surface>`。
    - 令牌：经 `RunEnvSource::for_run` 签 `heartbeat` 令牌，绑定该会话，预算是清单的 `[budget]`，有效期为墙钟上限加 60 秒（所以超时先由杀进程结束，而不是令牌）。签不到时跳过。
    - 派生：经第 7 步的助手链接以 `harness`、`kind = exec`（助手自己的兜底计时也生效）、只连网关派生 `schedule::argv` 与 `schedule::environment`，输出写 `logs/schedule-<名>.log`。
    - 停止与关闭（#325 复审次要 1、2）：派生之前再查一次停止标志与关闭信号，置位了就不派生（`skipped`）；派生返回之后再查一次，置位了就自己杀掉这次运行。
      停止的 `kill_harness` 可能在这个进程出现之前就跑完了，所以这一查不能省；关闭信号是在 `wait_until` 之后订阅的，在那之间到达的关闭只有这样才看得到。
      停止杀掉的运行（停止期间以信号结束、没有退出码，即 `kill_harness` 的 `KILL`），以及派生时撞上停止、被自己杀掉的运行，记为 `stopped`，不记为 `ran`。
      停止的网关钩子（`GatewayStop`，#315）在 `kill_harness` 之前就作废全部令牌，运行中的这次也在内。
    - 超时：到墙钟上限经助手向进程组发 `KILL`。墙钟上限取会话预算与清单 `[budget]` 里 `wall_seconds` 中较小的那个。
    - 收尾：无论结果如何都撤令牌（`end_run`）、关会话。运行持有的会话与令牌同时记在 `Scheduler` 里，直到它自己交还，所以关闭放弃的运行也能被收尾（见“关闭”）。
      会话还记进 `state.json` 的 `held`（运行拿到会话就写，写不进去时这次运行以 `failed` 结束、不派生也不签令牌），直到记下这次运行结果的那次写入才去掉；
      会话关不掉时（关闭报错，`NotFound` 除外）这一条留着，结果里写明关不掉，下一次启动再关（#438 评审）。
      已知的窗口：会话建好之后、这一条写盘之前崩溃，会话就开着而没有记下，直到信封过期。
    - 结果分类：助手不可达、派生因紧急停止被拦（`blocked`）、助手报 E2BIG（T11 §4.3）算跳过；其他拒绝与失败算失败。
  - **状态**：每个日程最后一次的结果（`ran`、`killed`、`stopped`、`skipped`、`failed`、`missed`、`unknown`，附到期时间、开始时间、退出码、原因、会话）存 `kernel/scheduler/state.json`（0600，目录 0700，整体替换）。
    写文件与 fsync 在 `spawn_blocking` 里做，不在运行时线程上、也不持 std 的锁；一把 tokio 锁让写入依次进行，每次写的是轮到它时的状态，所以后写的不会比先写的旧（#325 复审 NOTE）。
    这把锁随写入走（`write_alone`），不随等待它的 future：重载中止等待中的任务、关闭放弃的运行，即使正在写记录，写入也独自写完，下一次写入等它结束，两次写入不会同时写 `.state.json.tmp`（`tests/scheduler.rs` 的 `an_aborted_record_still_writes_alone`）。
    只记最近一次的到期时间：与它相同的到期时间不再跑（重启、或时钟回拨不超过一个间隔时），但时钟回拨超过一个间隔时，更早的到期时间可能再跑一次（#325 复审 NOTE；已知限制）。
    文件读不了时，启动先把它挪到旁边（`state.json.unreadable-<时间>-<id>`）留给人、记一条错误日志，再从空开始；它记着的会话这次不关（#438 评审）。`load_state` 只读。`Scheduler::status()` 给出每个日程的下次时间、在跑的数目与最后一次的结果，供以后的端点用。结束的运行任务在下一次派生时以 `try_join_next` 回收，不留到关闭。
  - **关闭**：`serve` 在停止接受连接之后调用 `Scheduler::stop(SCHEDULER_SHUTDOWN)`，与请求的 5 秒宽限同时进行（§4.3 的时间预算）：不再触发；在跑的运行被杀掉，令牌撤销，会话关闭。
    剩 1 秒时仍没结束的运行被放弃：调度器自己撤它们的令牌、关会话，记 `killed`（“abandoned at shutdown”）。测试 `a_run_abandoned_at_shutdown_still_gives_back_its_token_and_session`。
    关闭的时限在交还途中用完时（或者崩溃），会话还开着、`state.json` 里还记着：运行活不过 `andromedad`（进程随助手的连接结束，令牌随第 10 步的撤销作废），
    所以下一次启动时 `Scheduler::start` 先关掉这些会话，不让它们开着等信封过期（心跳模板一小时），并只记知道的（#438 评审）：这次启动关掉的记 `killed`（“abandoned when andromedad last stopped”）；
    已经关了的（`CloseAck` 没有审计序号：交还或运行本身关过，丢的只是结果）或已不存在的（`NotFound`）记 `unknown`，附会话自己的关闭说明；关不掉的仍记着，记 `unknown`，下一次启动再试。
    测试 `a_run_the_shutdown_could_not_give_back_is_given_back_at_the_next_start`（令牌撤销慢过时限，交还被截断，下一次启动把它交还）、`a_close_that_fails_keeps_the_note_for_the_next_start`、
    `a_run_that_cannot_close_its_session_keeps_the_note`、`a_session_found_closed_or_gone_is_recorded_as_unknown`、`a_run_whose_session_cannot_be_noted_never_runs`、`an_unreadable_state_is_moved_aside_at_the_start`。
  - **测试**（#325 复审）：`safe_mode_pauses_the_scheduler`、`a_lisa_that_fails_preflight_is_never_run`、`a_stop_or_shutdown_during_the_runs_setup_spawns_nothing`、
    `a_run_spawned_as_a_stop_comes_is_killed_and_recorded_stopped`、`a_stop_mid_run_revokes_its_token_and_is_recorded_stopped`、`step_14_runs_the_generations_schedules_with_real_tokens`（经第 13 步装上的 `KernelStopHooks`，运行中途的停止作废该次运行的真实令牌）。
- **与上文、T11 §4.3 的出入**：
  - 紧急停止期间调度器照常运行，每次触发都记为跳过（而不是跳过第 14 步），所以恢复时不需要重新启动它。
  - T11 §4.3 说墙钟上限取信封的 `wall_seconds`（心跳模板 1800 秒），但在个人姿态下心跳模板的 `wall_seconds` 是 0，意思是会话不可执行命令，并不限定 LISA 自己的进程能跑多久。
    所以这里 0 不算上限；会话与清单都没有正的上限时用 1800 秒。Track C（T11 §4.3 的负责方）2026-12-13 同意这一读法，T11 §4.3 随本 PR 改写（#325 复审 NOTE）。
  - 没有为日程运行定义审计种类：会话自己的创建与关闭记录、`state.json` 与日志就是它的记录。
- **已知限制**（#325 复审 NOTE）：
  - 没有全局的并发上限：`skip_if_running = false` 的日程（默认是 `true`），或多个日程同时到期，可能让多个 LISA 进程重叠，只受助手的 `max_live_spawns` 限制。
  - `born()` 依赖目录权限：它要内核账户能搜索 `$LISA_HOME/soul`。LISA 若以 0700 建这个目录，每次运行都会因“判断不了是否出生”而被跳过（记 `skipped` 与原因，不会静默）；还没有对照镜像核对。
  - “只记最近一次的到期时间”，见上面的“状态”。

### 4.8 确认代理（内部机制）

待确认事项的对象定义、状态机、端点请求与响应体在 [F04](./F04-approvals.md)。本节只规定守护进程内部怎么做。

- **来源**：授权判定得出 `Ask`（T02、T03），或变更管线判定需确认（T08）。两者都调用同一个内部接口：

```rust
pub struct NewApproval {
    pub kind: ApprovalKind,            // Call | Change
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub summary: String,
    pub details: serde_json::Value,    // 给人看的结构化详情（命令、差异、目标主机等）
    pub digest: String,                // 被批准内容的摘要，见 F04
    pub risk: RiskLevel,
    pub taint: TaintState,
    pub ttl_seconds: u32,
}
impl ApprovalBroker {
    pub fn request(&self, new: NewApproval) -> Result<ApprovalId, ApprovalError>;
    pub async fn wait(&self, id: ApprovalId, max: Duration) -> ApprovalState;
    pub fn view(&self, id: ApprovalId) -> Result<ApprovalView, ApprovalError>;   // T02 判定时取 ApprovalFacts
    pub fn decide(&self, id: ApprovalId, by: DecidedBy, decision: Decide, digest: &str)
        -> Result<ApprovalState, ApprovalError>;
    pub fn cancel(&self, id: ApprovalId, by: Principal) -> Result<ApprovalState, ApprovalError>;
    /// 放行落盘后调用：把已批准的事项标记为已用。一次批准只放行一次。
    pub fn consume(&self, id: ApprovalId) -> Result<(), ApprovalError>;
}
// DecidedBy = Principal（operator / host）或已登记设备的签名（F04 §3.7，M5）
```

- **持久化**：每个事项一个文件 `kernel/approvals/<id>.json`，原子写；另有单调的 `rev` 计数供长轮询；重启后未过期的仍然有效。
- **决定**：只接受 `Operator`、`Host` 与有效的设备签名；回传的摘要必须与事项里的逐字节相同，否则 409 `approval_digest_mismatch`；
  状态必须是待定，否则 409 `revision_conflict`。**批准只是把这个摘要标记为已批准，不直接生成授权**（机制以 [T02 §4.12](./T02-policy.md) 为准）：
  - 对一次调用：harness 用同一个 `call` 重新请求 `/authorize`，T02 按当时的请求与上下文重算摘要，相等才放行；
    参数、代际、姿态、污点任何一项变了，得到的是 `approval_stale` 和一条新事项。放行落盘后 T03 调 `consume`。
    批准人选择“本会话”范围时，在这次放行落盘后把 `offered_grants` 签成 `source = Approval` 的授权追加进信封；
    选择“仅此一次”则不追加任何授权。
  - 对一次变更：把变更状态推进到已批准（T08 §4.6），之后照常需要显式 apply。
- **有效期**：调用类取 `[approvals] call_ttl_seconds`（默认 600 秒），变更类取 `change_ttl_seconds`。
- **过期**：到期自动变为过期，等同拒绝，写 `approval.expired`。
- **撤销**：harness（仅自己会话）、operator、host 可撤销尚未决定的事项，写 `approval.cancelled`；
  `gate pre` 在等待超时或回合被取消时调用它，免得人去批一个已无人等待的请求（F04）。
- **上限**：待定事项超过 `max_pending_approvals` 时，新的请求直接按拒绝处理，原因码 `too_many_pending`。
- **通知**：状态变化时唤醒在 `wait` 上的调用方；同时把事件推给宿主通道（若有）。

**现状（T04-10 第一部分）**：[`approvals.rs`](../../../crates/andromeda-daemon/src/approvals.rs) 的 `ApprovalBroker`，实现 T03 的 `ApprovalPort`。

- **存储**：`kernel/approvals/`（0700，已存在而对他人可读时拒绝启动，同 `auth.rs`），每项一个 `<id>.json`（0600，临时文件、fsync、改名、目录 fsync），全局修订号在 `rev`。
  **每次变化先写审计，再写事项与计数，最后才可见**（放进内存、唤醒等待者；评审 #238 阻塞 1，F04 §6.1）：审计写不进去什么都没变，返回 503；
  审计写成而事项文件没能放到位（改名之前失败）时事项保持原样（审计里可能多一条没生效的记录，反过来的情况不会有），也返回 503；
  文件已改名到位、只是之后的目录 fsync 失败时，它就是新的事项，内存随之更新（只记警告）。计数器先于事项写，内存里的修订号也随之前进，所以事项写不成也不会有两个事项共用一个修订号（#238 复审次要 2）。启动时修订号取计数与各事项的最大值；
  没有 `requested_seq` 的事项丢弃，已决定却没有 `decided_seq` 的退回待定并写回磁盘（旧版本或两步之间崩溃留下的）；停机期间过期的转 `expired`（`data.late = true`）。
- **有效期**：`[approvals] call_ttl_seconds`（`BrokerConfig::with_call_ttl_seconds`，60–3600，部署配置同样校验，`change_ttl_seconds` 600–604 800），不看请求里的 `ttl_seconds`；
  用检查过溢出的加法。T03 §5 暂放的 `[sessions] call_approval_ttl_seconds`（F04 §11 第 8 条要求删除）还在，随第二部分 c 删去（见下）。
- **请求**（F04 §3.4、§5.2）：同一 `(session, call)` 的待定事项摘要相同就返回它；摘要不同则把旧的取消（`replaced`）后新建。人拒绝之后 600 秒内，同一会话里动作指纹
  （`{session, actions, offered_grants}` 的规范化 JSON 的 sha256）相同的请求不再询问，返回拒绝 `approval_denied` 并点名被拒的事项；每会话待定至多 16 个、全局至多
  `[limits] max_pending_approvals`，超出返回拒绝 `too_many_pending`。范围：未污染且 `offered_grants` 非空时为 `once`、`session`，否则只有 `once`。
- **决定**（F04 §4.2 第 3、5–10 步）：先查主体（只有 operator 与 host，其余 403，不透露事项是否存在、状态与摘要是否相符），再查紧急停止时不能批准（503 `stopped`）、事项存在、待定且未过期（409 `revision_conflict`，`details.state`）、摘要逐字节相等
  （409 `approval_digest_mismatch`）、范围在 `scopes` 内且拒绝不带范围、`surface` 与主体相符（operator：`console`、`cli`；host：`macos`、`android`）、备注 ≤ 500 字符。
  `consume` 只置一次 `consumed_at`（之后 `view` 给 T02 的是 `consumed`），与其他变化一样持写锁（端口的 `consume` 改为异步），修订号不会重复、取消与使用不会互相覆盖；
  它没有自己的审计记录，使用由先写的记录点名（调用为 `call.authorized`，变更为 `change.applied`）；`consume_at(id, now)` 取调用方的时间，端口的 `consume` 取当前时间；
  `cancel`、会话关闭（`cancel_session`，原因 `session_closed`，已批准未用的也取消）、`expire`、按 7 天与 1000 条保留（先删结束得早的；同一时刻结束的按请求顺序，不按随机的编号），冷却期内人的拒绝像活跃事项一样保留
  （否则用大量替换把它挤掉就能让同样的动作再递到人面前）。
  `wait(id, max)` 在状态离开待定或到时返回（修订号的 `watch` 通道唤醒）。
- **变更类事项（T08-7 第一部分）**：`request_change(ChangeApprovalRequest)` 建 `kind = change` 的事项（F04 §5.1）：`call`、`subject` 为空，`change` 为变更 ID，
  `digest_kind = "change"`，摘要是 T08 §4.5 的变更摘要，`scopes` 恒为 `["once"]`，有效期 `[approvals] change_ttl_seconds`（`with_change_ttl_seconds`，600–604 800，默认 86 400），
  `summary` 是变更标题（harness 的话，按不可信显示），`details` 由 T08-7 填（`proposer`、`base_generation`、`title`、`rationale`、`classification`、
  带 `sha256` 与 `size` 的 `operations`、与 T08 §4.11 预览相同的 `files` 与 `effects`、`warnings`、`why`、`taint_sources`，这里补 `ask_stats`）。每个变更至多一个活跃事项：同一摘要返回原事项，摘要不同则取消旧的（`replaced`）。
  待定上限照常计入（有会话时按会话，另有全局）；调用类的冷却期不适用于变更（被拒的变更转 `rejected`，再提就是新变更）。审计主体是请求里的提出者：harness、operator（主体分离降级时 operator 的变更也会询问），内核自己的变更（漂移还原）为 kernel（评审 #269 的 NOTE）。
  变更类事项的 `approval.*` 记录带顶层 `change`。
  `cancel_change(change, cause)` 取消变更的活跃事项（`change_withdrawn`、`change_superseded`，提交中途崩溃留下的变更为 `change_rejected`）。
- **T03 端口的变化**：`ApprovalPort::request` 改为异步（先写 `approval.requested` 审计再回答），返回 `Requested::{Asked(id), Refused{code, message}}`；
  会话服务把 `Refused` 变成带该原因码的拒绝判定（不再是 503），不点名事项。
- **第二部分**：`/v2/approvals` 的四个端点（列表与详情的长轮询、各主体的可见范围、决定与撤销）、F04 §6.2.2 的来源检查、`details` 的完整内容（判定原因文本、污点来源）、
  变更类事项（随 T08-7）、把关闭会话的钩子与 `maintain` 的定时过期接进 `andromedad`。
  评审 #238 记下留给第二部分的：`cancel` 带主体、broker 自己读停止标志、按会话隔离可见性的测试随 #287 完成；两种取消原因、停机期间关闭的会话的补取消、`taint_kinds` 与内核渲染的摘要随第二部分 b 完成；文件同步移出异步运行时仍待做。
  第二部分 b 原有布尔量 `confirms_session_grants`，已由 #254 的列表取代（不再输出）。
  `details.confirms_for_session`（F04 §3.3）已随 #254 做好：取自 `ApprovalRequest.confirms`，即 T02 §9 第 12 条的确认键经 `ConfirmKey::describe` 写成的文字，
  没有时为空数组（`the_item_names_what_it_confirms_for_the_session`）。
  测试：[`tests/approvals.rs`](../../../crates/andromeda-daemon/tests/approvals.rs)。
- **现状（第二部分 a）**：四个端点挂上了（[`approvals_api.rs`](../../../crates/andromeda-daemon/src/approvals_api.rs)），F04 §6.2.2 的来源检查：判断函数在 [`andromeda_executor::origin`](../../../crates/andromeda-executor/src/origin.rs)（#305），[`origin.rs`](../../../crates/andromeda-daemon/src/origin.rs) 只 re-export 它，再加上 `agent_surface`（只有一份，#287 NOTE）。
  - **可见范围**按 F04 §5.4：operator、host 全部；harness 只看自己创建的会话里的事项（`SessionService::harness_owns`；会话服务未启动时什么也看不到），去掉 `decided_by.uid` 与 `listener`；
    viewer 只有 ID、种类、状态、风险、污点、`action_kinds`、会话 ID 前 8 位、修订号与时间；tool 403。看不到的事项按不存在处理（404）；harness 用别人的 `session` 过滤列表是 403。
    列表去掉 `subject`、`details`、`challenge`、`note`，operator 的列表也不带 `decided_by.uid`，另加 `action_kinds`。
  - **长轮询**：列表的 `since_rev` 等于当前修订号时最多等 `wait_seconds`（≤ 25），其余立即返回，回答总是完整的过滤结果；详情在待定时等到决定。参数严格：未知或重复的键、越界的值都是 400，值只能是字母、数字、`-`、`_`。
  - **决定**按 F04 §4.2：请求体 ≤ 4 KiB、无未知字段、`digest` 为 64 位小写十六进制、`note` ≤ 500 字符；紧急停止中只能拒绝；经控制 socket 的 `operator` 过来源检查，不过返回 403 `agent_surface` 带证据并记警告；其余由 broker 查。
    `decided_by.listener` 记监听口。`Booted.origin_check` 默认是真实的检查，测试（请求不带 PID）替换它。
  - **撤销**：`POST …/cancel` 的请求体为 `{}` 或空，harness 只能撤自己会话的，operator、host 任意；原因记 `abandoned`（F04 §5.1）。
  - **评审 #287 之后**：来源检查核对 PID 的启动时间、加登录 UID、查不清一律拒绝（F04 §6.2.2 现状）；harness 的归属每个会话每次请求只查一次，一个接一个（`harness_owns` 是异步的：已关闭会话的日志在阻塞线程池上持会话服务的 `COLD_READS` 读，T03 §4.7.2，#441 评审）；列表、详情、撤销前先把过了时限的待定事项置为 `expired`（`maintain` 的定时器接上之前），详情的长轮询最多等到过期；`approval.cancelled` 记撤销者为主体，过期的事项不能撤销；broker 在写锁内自己再读紧急停止标志（`BrokerConfig::with_stop_flag`），等锁期间停止开始的批准也会被拒；各主体视图与列表外层有 golden（`tests/golden/approvals_api.json`）。
  - **#305 之后**：来源检查第 2 条不再认固定的 `/andromeda`，改按助手握手报告的 cgroup 基（`OriginFacts.cgroup_base`，严格在其下、不是 `<base>/supervisor`，逐级比较分量）；握手接入启动第 7 步之前为空，这一条跳过；第 7 步接入时只在 `cgroup.delegated` 为真时填它（§4.3 第 7 步，#287 评审后写明）。
    **#287 再评审后接上**：`ApprovalsState.cgroup_base` 在每次决定时读第 7 步链接（`Booted.helper`）当时那条连接的握手（`approvals_api::delegated_cgroup_base`：委派时为 `cgroup.base`，否则或没有助手时为空），
    不在启动时抄一份。测试：`tests/approval_origin.rs`（经 `boot` 与一个假助手：委派时决定被拿着这个基检查，未委派或没有助手时第 2 条没有证据）、
    `tests/approvals_api.rs` 的 `check_2_gets_the_helpers_cgroup_base_at_each_decision`（同一个路由，基在两次决定之间变了，检查拿到的是决定时的）与 `only_a_delegated_helpers_cgroup_base_is_evidence`。没有委派 cgroup 时这一条给不出证据，F04 §6.2.2 的残余缺口说明随之更正。
  - **协调方 2026-12-06**：基为 cgroup 根时第 2 条不适用；新增 `no_new_privs` 一条：该进程或上溯途经的祖先 `NoNewPrivs: 1`（或没有这一行）即拒绝，是各部署都成立的一条（F04 §6.2.2 的部署表）。
  测试：[`tests/approvals_api.rs`](../../../crates/andromeda-daemon/tests/approvals_api.rs)（可见范围、过滤与翻页、严格的参数、长轮询、决定的各步、撤销）、
  [`tests/origin.rs`](../../../crates/andromeda-daemon/tests/origin.rs)（`agent_surface` 本身；仅 Linux 的一组对活进程跑它：带 `no_new_privs` 启动的进程经 `setsid -f` 脱离会话、被重新挂接的孙进程被拒，不带它启动的进程放行；#287 复审。
  每一条检查与每一种查不清即拒绝在 executor 的 `tests/origin.rs`，对助手真实派生的在 `tests/spawner_linux.rs`，#305）、
  `tests/boot.rs` 的 `approvals_are_served_and_decisions_check_their_origin`。
- **现状（第二部分 b）**：
  - **`details`**：会话服务在询问时带上内核的说明（`CallDetails`）：T02 的原因及文本、会话的污点来源、来源（`session_origin`）、信封的模式，以及批准后是否确认本会话的 `once_per_session` 授权
    （按 T02 的口径：假设这次批准已用掉再判定一次，看 `newly_confirmed` 是否非空）；broker 存为 `details` 并加 `ask_stats`。全部来自类型化数据，harness 的话只有 `summary`。
    会话最多保留 64 个污点来源，之后的只计数：`details.taint_dropped` 给出没有保留的个数（#298 评审：被丢掉的恰是最新的来源，不能让列表看起来是全的）。
  - **`approval.requested`**：摘要由内核从主体渲染（`0b6f2c1e execute: /usr/bin/git push origin main`），不再用 harness 的话：程序的完整路径、给了端口才带端口、每种动作的主要目标、
    截断处以 `…` 标明、控制字符与隐藏或重排文本的字符转义（F04 §5.7，#298 评审）；`data` 加 `taint_kinds`（各类来源各一次，有没保留的来源时末尾加 `unknown`）与 `taint_dropped`。
  - **会话关闭**：会话服务每关闭一个会话（含级联与到期），记录落盘后经 `ApprovalPort::session_closed` 通知 broker，取消它仍在等待或已批准未用的事项（`session_closed`）；
    这是端口的必需方法，没有什么都不做的默认实现（#298 评审）。失败只记日志，下一轮定时维护（见下）或下次启动补上。
  - **启动时补齐**：broker 与会话服务都起来、第 7 步定出姿态之后（在此之前上下文里是临时姿态，按它比对会把每个事项都当成 `posture_changed`），先把过了时限的待定事项置为 `expired`（标为启动时发现），再取消已不可能被决定或使用的事项：会话已不在打开状态的（停机期间关闭）记 `session_closed`，
    在别的代际或姿态下询问的调用记 `generation_changed`、`posture_changed`（它们的摘要再也对不上）。失败只记日志。运行中代际或姿态变化时的同一调用随 T04-11 第二部分与 T07 接上（`ApprovalBroker::cancel_stale`）。
  - **定时维护**：服务期间每 60 秒（`MAINTAIN_EVERY`）跑一次 `Booted::maintain`：会话的 `maintain`（T03 §4.9.4），再是确认事项的过期、`cancel_stale`（会话已不在打开状态的，
    即 `session_closed` 没能取消的，以及别的代际或姿态下的调用；#298 评审：不必等到下次启动）与保留；各部分互不影响，失败记日志。会话服务没起来时不做 `cancel_stale`（不知道哪些会话打开）。
    清理重复跑什么都不改、不多写审计；决定与过期竞争时只有一个生效、只写一条审计（都在 broker 的写锁内，有测试）。
  - **T03-16**：确认代理答复 `for_session(id)`（批准人选了 `session` 范围），并列出已批准、未标已用的调用类事项（`approved_unused`）；签发器的 `sign_grants` 把按会话批准的资源签成 `source = Approval` 的授权。
    启动时先由会话服务补完这些事项（T03 §4.9.2 的现状），再做过期与 `cancel_stale`：用过的批准不会被当作过期或因代际、姿态不同被取消。
  - 未做（第二部分 c）：变更类事项的决定推进变更（T08-7 第二部分）、文件同步移出异步运行时、删去 `[sessions] call_approval_ttl_seconds`（F04 §11 第 8 条；它仍传给会话服务，broker 不看）。
  测试：`tests/approvals.rs` 的 `an_item_carries_the_kernels_account`、`taint_sources_not_kept_are_counted_not_left_out`、`the_requested_summary_says_what_is_asked`、
  `stale_items_are_cancelled_with_their_cause`、`cleanups_record_each_change_once`、`a_decision_racing_expiry_is_recorded_once`；`tests/approvals_api.rs` 的 golden 用 broker 实际生成的事项（`details` 的真实形状）；
  `andromeda-runtime` 的 `an_asked_call_carries_the_kernels_account`、`an_ask_says_how_many_taint_sources_were_not_kept`、`closing_a_session_ends_its_approvals`（级联关闭与内核让会话到期）；
  `tests/boot.rs` 的 `approvals_are_caught_up_by_maintenance_and_at_start`（定时维护让过期的过期、取消会话不在的；停机期间留下的在下次启动取消；会话仍打开、代际与姿态未变的事项活过维护与重启）。

### 4.9 紧急停止

`POST /v2/stop-all`（操作员、宿主）：

1. 置内存标志，写入 `kernel/stopped`（内容为时间、主体与原因）；
2. 模型网关开始对所有请求返回 `stopped`，切断进行中的流（形状见 T05 §4.9）；
3. 经特权助手终止全部 `agent` 身份的进程并冻结新派生（T06 的进程组或 cgroup 终止）；
4. 停止 `lisa` 服务与全部代际里声明的服务，再终止 `harness` 账户剩下的进程；
5. 调度器暂停；所有非放行端点返回 503 `stopped`；
6. 写审计 `stop_all`。

`POST /v2/resume`：把标志文件改名搁置，写审计 `resume`，再删掉它，然后重新执行启动序列的第 13、14 步。

`stop-all` 的响应体：`{"stopped":true,"since":"2026-12-03T15:04:05Z","by":"operator"}`；`resume` 的响应体见 F07 §3.9。
停止状态跨重启保持，直到显式恢复。停止不关闭会话：会话与信封保留，恢复后继续可用；操作员可单独关闭会话。

**现状（T04-8）**：[`stop.rs`](../../../crates/andromeda-daemon/src/stop.rs) 的 `EmergencyStop`（`Booted.emergency`）与两个端点。

- **请求体**：`stop-all` 为空或 `{"reason": "<≤256 字符>"}`（按收到的字符计）；`resume` 为空或 `{"unfinished_only": <bool>}`（缺省 `false`；`true` 只补上次恢复没做完的部分，不解除停止：有停止在生效就原样答 200、`stopped: true`）。其余字段与过长的原因为 400。
  原因写入 `kernel/stopped` 与审计 `stop_all` 之前，控制字符与隐藏或重排文字的字符（与 CLI 共用的 `andromeda_core::text::is_invisible`：双向控制与标记、零宽字符、分隔符、变体选择符、标签字符等）一律转义（`\n`、`\u{1b}`、`\u{202e}`、`\u{200b}`），在终端或日志查看器里显示时移不了光标、改不了颜色、藏不了也颠倒不了后文。
  上限原为 500，Track C 的 CLI 要求 256（CLI 收到 400 时去掉原因重发）。
- **`kernel/stopped`**：0600，`{since, by, reason?}`，整体写入（临时文件、fsync、rename、目录 fsync）。启动时读它设内存标志；读不出的文件（手写或 `rescue` 留下）
  照样算停止，`since`、`by` 显示为 `null`。`GET /v2/health` 的 `stopped` 带上 `since` 与 `by`。
- **停止先生效、后审计**：先置内存标志（守卫与调度器读它）。这一步在等待串行锁之前完成，所以即使恢复正在执行它的钩子，停止也立即生效（#249 评审次要 5）。
  恢复还没清标志时（改名、写 `resume` 期间）置标志什么也不做，所以停止在等锁之前还按到达顺序排进一个等待队列，每个停止占自己的一格（带各自的令牌）；
  恢复要清标志时若队列里有停止，就取出最早的一个装上、不跑恢复的钩子（仍答 200，`stopped: true`），这次停止拿到锁后照常写文件、驱动钩子、写 `stop_all`。两者之间系统从不运行（#249 复审次要 5）。
  拿到锁的停止只移除自己那一格：恢复可能已经把它取走了，而之后进来的停止的格子留给下一次恢复。否则（第二次复审次要 1）停止 A 拿到锁时会删掉后来的停止 B 的格子，排在 A 后面的恢复就找不到 B，把系统恢复运行。
  置标志之后的工作（等锁、写文件、驱动钩子、写 `stop_all`）在独立的任务里运行，调用方只等它的结果（第二次复审次要 2）：客户端在等锁时断开（CLI 的 IO 超时 30 秒，短于 `HOOK_TIMEOUT`），处理函数的 future 被丢弃，
  这次停止照样写文件、驱动钩子、写 `stop_all`，不会只置了标志却什么都没做（9fdf0aa7 以来的缺口），也不会留下一格让之后的恢复装上一条从没写进磁盘、也没有审计的停止。
  格子随一个守卫释放：拿到锁时，或者任务根本没拿到锁就被丢弃（关停时运行时丢弃任务、或 panic），都会移除自己那一格。
  之后依次写文件、驱动钩子、写 `stop_all`（`data` 含原因、终止数、各项失败、文件是否写成）。
  - **钩子的顺序**：先推送网关（T05 §4.9：拒绝新的模型请求、切断进行中的流、吊销全部网关令牌），再终止全部 `agent` 进程并冻结新派生，
    再停 `lisa` 与代际服务，最后在 `lisa` 停下后对 `harness` 账户 `kill_all`，清掉 LISA 的 hook 与 MCP 子进程（T06 §4.12.8）。
    网关必须由停止主动推送：只读标志的一方切不断已经在进行的流。启动时读到停止标志，网关也必须以停止状态起来（随接线）。
  - **没完成就不报成功**（#249 评审阻塞 2）：任何一个钩子失败（进程可能还在运行），返回 503 `sandbox_unavailable`；文件或审计写不成，返回 503 `storage_unavailable`。
    两种情况下停止都照样生效，`details` 为当前状态加 `failures`（逐项写明）。审计写不进不能挡住紧急停止。停止的任务没有跑完（panic）同样返回 503 `sandbox_unavailable`，`failures.stop` 写明。
    每个钩子同样以 `HOOK_TIMEOUT` 为时限，超时算该步失败：挂住的助手不会一直占着锁，挡住之后所有的停止与恢复（#249 复审）。
- **再次停止**：本表改为停止期间放行 `stop-all`（原为 503）。F07 §3.9 要求重复的 `stop` 返回当前状态、不写审计。
  重复的停止会再驱动一遍全部钩子（前一次可能失败了），并补上第一次没写成的东西：标志文件不在就写，`stop_all` 没写成就补写（#249 评审次要 3）。
  仍有失败就仍返回 503，保留的是第一次停止的时间与主体。
- **恢复先审计**（#249 评审阻塞 1）：
  1. 把 `kernel/stopped` 改名为 `kernel/stopped.resuming`。改名不需要新的磁盘块，启动时两个文件任一存在都算停止；
  2. 写 `resume`（`data.stopped_since`、`stopped_by`）；
  3. 删掉改名后的文件；
  4. 清标志；
  5. 推送网关、解除助手的派生冻结、重跑第 13、14 步，时限 `HOOK_TIMEOUT`（60 秒）。
  - 审计写不成时改名回去，仍处于停止，返回 503。即使改名回去也失败（或在两步之间崩溃），`stopped.resuming` 仍让下次启动处于停止。所以没有一种失败能让下次启动以运行状态起来而没有 `resume` 记录。
  - 第 5 步失败或超时返回 503 `sandbox_unavailable`（已恢复，但服务没回来）。改名后的文件删不掉返回 503 `storage_unavailable`（已恢复，但重启会回到停止）。
  - **没做完的可以重试**：上面两种 503 之后再次 `resume`，只补没做完的部分（重跑第 5 步、再删那个文件），不再写一条 `resume`；都做完了就什么也不做。以前状态已经是运行，再次 `resume` 直接答 200，服务仍停着，只能先停止再恢复。
    助手没能解除派生冻结时，那次恢复拉起的 tool 服务会被助手拒绝（`detail` 以 `blocked by an emergency stop: ` 开头）；再次 `resume` 解除冻结后把它们一起拉起，此时还在启动的 tool 服务也重来一次，已经回来的其他服务不动（v0.2.1 发布后评审：以前这时答 200 而服务仍停着）。
    助手的冻结比 `andromedad` 活得长：恢复没做完时 `andromedad` 重启，内存里的记录没了，冻结还在。所以启动后没有停止在生效时，第一次 `resume` 也重跑第 5 步：解除冻结，拉起被拒的 tool 服务；没有这样的服务就什么也不拉起，但助手没连上时会答 503（#527 评审：以前直接答 200，冻结还在）。这一次也把还在启动的 tool 服务重来：它们可能正要被拒。启动本身不自动解除，要操作员 `resume`。
    CLI 与控制台在没有停止时也发请求，带 `unfinished_only`，不要确认码（T10 §4.6.6）。读健康与发请求之间来的停止因此不会被一次没有确认的恢复解除。
    中间来了新的停止就从头算（`EmergencyStop` 的 `Unfinished`，随串行锁）。
  - 恢复与停止一样在独立的任务里运行：调用方断开（CLI 的 IO 超时 30 秒，短于 `HOOK_TIMEOUT`）不会让已经解除的停止留下没拉起来的服务。
  - 恢复只结束它读到的那次停止：执行期间进来的新停止保留，新停止的钩子在恢复的钩子之后运行。
  - 未处于停止、也没有没做完的恢复时，`resume` 返回当前状态，不写审计。
- **接线**：`StopHooks` 有五个钩子：`gateway(stopped)`、`kill_agents`、`stop_services`（监督器）、`kill_harness`、`resume`（`unblock` 与第 13 步；调度器从不停止，停止期间每次触发都跳过）。
  第 13 步建好监督器后装上生产实现 `start::KernelStopHooks`（§4.3 第 13 步）。经助手的部分随第 7 步的链接：
  代理的执行以 tool 账户运行（00 §2.2），所以 `kill_agents` 是 `kill_all{tool, block_new}`，`kill_harness` 是 `kill_all{harness}`，恢复时先 `unblock{tool}`。
  `kill_agents` 结束的 tool 服务不算崩溃（§4.6），`stop_services` 记下它们，恢复时拉起。
  网关的开关也已接上（#315：`KernelStopHooks::gateway` 调 `GatewayStop::set_stopped`），钩子在第 13 步建好监督器时装上。
  在动作发生的那一刻检查标志的还有：执行与 apt（目前只在准备时检查一次，之后靠助手的派生冻结，所以依赖 `kill_agents` 成功），
  以及审批的决定与使用、变更的应用，它们合入时各自接上。调度器已接上：每次运行开始时、派生之前、派生返回之后各查一次（之后的那次查到就杀掉这次运行），见 §4.7。
- **阻塞 I/O**：标志文件的写、改名与目录 fsync 在 `spawn_blocking` 里执行。
- 测试：`tests/boot.rs` 的 `an_emergency_stop_holds_until_an_operator_resumes`（含钩子顺序）、`an_unwritable_audit_log_never_blocks_a_stop_or_lets_a_resume_through`（含补写 `stop_all`）、
  `a_stop_that_could_not_kill_is_not_reported_done`、`a_repeated_stop_writes_the_flag_the_first_could_not`、`a_failed_resume_never_forgets_the_stop`
  （kernel 目录不可写加审计失败；改名后崩溃再启动仍为停止）、`a_stop_during_a_slow_resume_takes_effect_at_once`（含钩子超时）、`an_unreadable_stop_flag_still_stops`，
  以及等待队列与独立任务：`a_stop_while_a_resume_is_recorded_takes_its_place`、`a_stop_with_the_lock_leaves_only_its_own_place`（A、B、R2 的交错）、
  `a_stop_whose_caller_goes_away_still_completes`、`a_stop_dropped_before_its_turn_leaves_no_place`（运行时关停时丢弃的停止不留格子）。

### 4.10 宿主通道

macOS 应用与 Android 外壳需要以 `host` 主体访问控制接口，而它们不在 guest 的 UNIX socket 可达范围内。

| `host_channel.kind` | 用于 | 机制 |
|---|---|---|
| `none` | Linux、FreeBSD | 不开 |
| `vsock` | macOS guest | 在 `vsock_port` 上监听；只接受来自宿主的连接；该监听口上的所有请求识别为 `Host`。走同一套 HTTP 接口与端点表 |
| `token` | Android | 单 UID 下无法用通道区分，改用按主体发放的令牌；这是降级姿态，细节见 T16 |

vsock 监听所需的 crate 与“只接受宿主连接”的判定方式待核实，协议细节见 [T14](./T14-macos-app.md)。
宿主通道上线前，`host` 主体在端点表里已经存在但没有任何入口。

vsock 连接在说 HTTP 之前先完成一次握手：守护进程核对对端确实是宿主（vsock 的对端 CID）并校验配对密钥
`kernel/host_channel.key`，通过后该连接上的请求才识别为 `Host`。握手格式与失败处理以 [T14](./T14-macos-app.md) 为准。
所有 `lisa`、`agent` 的沙箱档位都禁止 `AF_VSOCK`（T06），guest 内的进程无法冒充宿主。

### 4.11 `andromeda-init`（仅容器形态）

容器里没有 systemd，由它担任 PID 1。它是 root，职责尽量少：

| 步 | 动作 |
|---|---|
| 1 | 确认自己是 PID 1。不是 root 时（平台强制非 root）不退出，而是跳过第 4 步、以无特权模式继续，姿态记为降级（见下） |
| 2 | 确认 `andromeda`、`lisa`、`agent` 账户与两个组存在 |
| 3 | 创建 `/run/andromeda`、`/run/andromeda-sandbox`（0700 root）、`/run/user/<agent 的 UID>`；cgroup 可委托时按 T06 建好层级；状态卷与工作区卷里缺失的顶层目录按 [00 §3.3](./00-conventions.md) 的属主与权限创建。已存在的目录**不改权限**：`kernel/` 权限过宽时报错，而不是悄悄修掉 |
| 4 | 启动特权助手 `andromeda-sandbox spawner`（保持 root，能力集按 T06 收窄），等它的 socket 就绪 |
| 5 | 以 `kernel-daemon` 档位经 `andromeda-sandbox run`（不经特权助手的 socket）用 `andromeda` 账户启动 `andromedad`；由启动器完成附加组、GID、UID 的切换（T06 §4.5） |
| 6 | 循环：回收僵尸进程；转发 TERM、INT 给 `andromedad` |
| 7 | `andromedad` 以 65 或 78 退出时不再重启（F07 §3.5）；其余异常退出按退避重启，连续 5 次失败后停止重启。两种情况都保持容器存活，方便操作员进入排查，同时让平台的健康检查失败；特权助手退出时两者一起重启 |
| 8 | 收到 TERM：转发，等待 30 秒，终止剩余进程，以 `andromedad` 的退出码退出 |

**无特权模式**（拿不到 root 的平台，例如强制非 root 的 Kubernetes 安全策略）：没有特权助手，三个主体同 UID 运行。
工具命令仍经执行器运行，但必须能施加 Landlock（不可用即拒绝执行，返回 `sandbox_unavailable`），seccomp 禁止 ptrace 与跨进程读内存，
`andromedad` 设为不可转储；姿态报告 `principal_separation = degraded` 并列出原因（T06、T07）。这是有意的降级，不是推荐部署。

VM 形态不使用 `andromeda-init` 的 PID 1 职责，但复用它的两个子命令：`andromeda-init --prepare`（第 2、3 步）由 systemd 在启动早期调用；
`andromeda-init --apply-apt`（按 `packages.toml` 安装 apt 包）在 root 软件包通道关闭时于启动阶段调用（T06 §4.4.3、T12）。

第 5 步之所以不用标准库直接切 UID，是因为设置附加组在稳定版标准库里没有安全接口，
统一交给启动器可以保持 `unsafe_code = "forbid"`。

**现状（T04-7 第一部分）**：[`init/`](../../../crates/andromeda-daemon/src/init/mod.rs)，二进制 `andromeda-init` 与 `andromedad` 同在 `andromeda-daemon` crate（T12 的构建按名称找到它）；
测试 [`tests/init.rs`](../../../crates/andromeda-daemon/tests/init.rs)（不需要 root：临时目录、替身 `dpkg-query`/`apt-get` 脚本、`sh` 子进程）。

- **配置**：三种用法都先读部署配置（`ANDROMEDA_CONFIG` 或布局的 `andromedad.toml`，与 `andromedad` 同一校验），账户名、`ANDROMEDA_HOME` 与 `profile` 都取自它。
- **第 2 步**：账户与组按名称在 `/etc/passwd`、`/etc/group` 里找（同 `accounts.rs`，不经 NSS）；三个账户必须是不同的非 root 用户。缺失或冲突以 78 退出。
- **第 3 步**（`--prepare` 同此）：运行时目录与状态卷顶层目录缺失时按 00 §3.2、§3.3 的属主与模式创建（先建、再 `lchown`、最后设模式，所以 setgid、sticky 位不受 umask 与 `chown` 影响）；
  已存在的一律不改；`kernel/` 不是 0700、不属内核账户时以 78 退出并给出修复命令，不替操作员修。`/run/andromeda-desktop` 只在 `profile = "gui"` 时建。
  卷根按 T12 §4.5：缺失则建；属主不对但为空（新建的绑定挂载）则改为应有的属主与模式；属主不对且非空则拒绝。工作区（仅容器形态）：`/workspace` 是挂载点时
  `$ANDROMEDA_HOME/workspace` 链到它；否则真实目录建在状态卷里，镜像里空的 `/workspace` 换成指向它的链接，非空则拒绝（里面的文件会被遮住）。工具账户的家目录 `<工作区>/.home`（`${agent_home}`，00 §2.2；两种形态都做，发布项 57）：镜像建 `agent` 时不建家目录（`--no-create-home`，T12），新的工作区是空的，所以由 init 在工作区的真实目录里（`/workspace` 是挂载点时是它，否则是 `$ANDROMEDA_HOME/workspace`；VM 里是 `workspace.mount` 随后绑定的那个目录）以 `mkdirat` 建，属工具账户、0700，不跟随链接；工作区目录还不存在时不建（`andromedad` 随后对要用它的运行回 `tool_home_unavailable`，`GET /v2/health` 的 `executor.tool_home` 说明原因，T06 §4.12.2）。已存在的，在一个以 `O_NOFOLLOW|O_DIRECTORY` 打开的描述符上判断（fstat，不按路径再解析）：属工具账户的不改，但组或其他人可写（`mode & 0o022`，`insecure_mode`：别的主体能往里放 rc 文件，例如 setgid 的工作区加 umask 002 建出的 2775）则拒绝，从不 chmod；
属别人的只在为空时改为工具账户的（经同一描述符列目录项判空，家目录没有卷根的 `lost+found` 例外；再在同一描述符上 fchown、fchmod 0700，之后再 fstat、再判一次空），非空则拒绝（否则里面的文件会变成工具账户的，或别人的文件留在工具账户的家目录里）。
这两种拒绝的修复都是检查后把它移开或删掉，再重启容器（VM 里 `systemctl restart andromeda-prepare.service` 或重启机器；只重启 andromedad 不会重跑 init），init 另建一个新的（消息明说不要 `chown`、`chmod`：那会让检查变绿，却留下别的账户可能放进去的文件）；不是目录（含链接）则拒绝，修复是删掉或改名那个文件或链接后同样重启（措辞与 `andromeda doctor` 的 `tool_home` 一致，#494）。接管只能以 root 测，非 root 的测试只覆盖拒绝。
  已知缺口（#495 复审）：这些检查在启动器起来之前做，工具账户（`/workspace` 属它）之后可以把 `.home` 换成链接，启动器的 `chdir` 与 Landlock 的 `${agent_home}` 根就会跟着它走；记为 v0.2.x 项（T06，Track B）：启动器以 `openat(父目录 fd, ".home", O_NOFOLLOW|O_DIRECTORY)` 打开家目录、在这个 fd 上核对属主与模式、`fchdir` 进去，并从同一个 fd 建 Landlock 规则，与专用的工具家目录父目录一项一起做。cgroup 的移动（`/sys/fs/cgroup/init` 与助手的 `andromeda`，T06 §4.10.1）尚未实现。
- **`--apply-apt`**：读当前代际的 `harness/packages.toml`（没有就什么都不做），名称再按 apt 通道的规则查一遍（T06 §4.4.3：Debian 名称、不以 `-` 结尾，版本只用 Debian 字符），
  与 `dpkg-query -W` 比较（固定了版本的按版本比），缺什么才 `apt-get update` 再 `apt-get -y --no-install-recommends install -- <名称[=版本]…>`，环境固定，总时限 15 分钟，超时杀掉。
  装完再查一遍 `dpkg-query` 决定 `installed` 与 `failed`，写运行时目录的 `packages-apply.json`（`build_id` 取 `image.json`）。包装不上不算错误（退出 0，不阻止启动）；清单不可用或 `dpkg-query` 失败以 65 退出。
- **PID 1**（第 1、4–8 步）：不是 PID 1 以 64 退出（VM 用两个子命令）。root 时先跑第 2–3 步与 `--apply-apt`（在助手及其 apt 通道之前），再启动 `andromeda-sandbox spawner`、等它的 socket 出现（30 秒），
  然后启动 `andromedad`。以 `wait(-1)` 回收所有子进程（含孤儿），只对两个已知进程动作；TERM、INT 转发给 `andromedad`。`andromedad` 以 65、78 退出不再重启；其余按 1、2、4、8 秒退避重启，
  连续 5 次失败（运行满 60 秒清零）后停止重启；两种情况都保持运行。助手退出时先 TERM `andromedad`，按同一计数一起重启。收到 TERM：转发，等 30 秒，再 TERM 助手、KILL 剩余进程，以 `andromedad` 的退出码退出。
- **第 5 步以 root 运行**（T04-7 后续，T06-15 合并之后）：经启动器以 `kernel-daemon` 规格启动 `andromedad`（[`init/launch.rs`](../../../crates/andromeda-daemon/src/init/launch.rs)），从不在 init 里直接切换身份。
  内核账户及其附加组从账户数据库取（组文件里成员列有它的组，`initgroups` 的口径：`lisa`、`andromeda-ws`），root 或缺失即不启动。
  按 T06 §4.5.1 的协议：先在 `/run/andromeda-sandbox` 建 0600 的状态 FIFO 并以非阻塞方式打开读端，再写 0600 的规格（临时文件改名），
  然后以清空的环境运行 `andromeda-sandbox run --spawn <id>`（启动器进程 `execve` 成为 `andromedad`，PID 即守护进程的）。init 自己的描述符一律 close-on-exec，不会传下去；init 继承来、没有 close-on-exec 的描述符会照传（容器里 PID 1 只有 0–2，CI 的测试进程则另有管道），启动器见到 0–2 以外的就拒绝（T06 的 `inherited_fds`），失败即关闭。工作区禁止 unsafe，init 不在进程内关闭继承来的描述符。
  读到 `applied` 并随后 EOF 才算启动，而且 `applied` 必须是这次启动、内核账户的 UID/GID/附加组、`no_new_privs`、没有任何能力，否则视为“启动器做了别的事”，杀掉它。
  账户几项是启动器从规格抄来的，主要证明它读的是这份规格；所以还要比对它自己做的事：解析出的程序就是 `andromedad` 的路径、core 为 0、nofile 为 65536 与 init 自己的硬上限中较小者（#278 评审）。
  `andromedad` 的路径或参数（配置文件路径）不是 UTF-8 时不启动：规格是 JSON，有损的副本会指向别的文件。
  `failed`、提前退出、30 秒内没有报告同样杀掉并按启动失败处理：任何启动错误都按以 125（启动器的失败码）退出计数，照常按 1、2、4、8 秒退避重试，连续 5 次后停止重启（#278 评审：负载高时一次超时不会让 `andromedad` 永远不再运行）。FIFO 一律删除，启动器没取走的规格也删除。
  `nofile` 65536，`oom_score_adj` −800（T06 §4.10）。启动期间 PID 1 同步等待启动器（最长 30 秒），这时收到的 TERM 要等这次启动结束才处理；启动器卡住时，docker 默认 10 秒的停止时限会先到（以 137 结束、没有 `daemon.stopping`）。留作后续（#278 评审 NOTE）。规格与 FIFO 放在助手的私有目录，助手启动时会清掉那里残留的规格、FIFO 与 socket；
  这依赖于只有 init 自己（重）启动助手：init 先等助手的 socket 就绪（在它清场之后）再同步地启动 `andromedad`，两者不会重叠。
  若有带外启动助手删掉了进行中的规格或 FIFO，启动器以 125 退出、没有 `applied`，init 按失败重试（失败即关闭）。不是 root 时直接启动 `andromedad`（无特权模式，三个主体同 UID，`andromedad` 自己的账户检查是否接受这种降级属 T06、T07）。
  测试：`the_daemon_starts_as_the_kernel_account_through_the_launcher_spec`（账户、附加组、规格通过启动器自己的校验），
  `the_launcher_protocol_accepts_only_this_start_as_the_kernel_account`（Linux：替身启动器的 applied、别的身份、附加组、程序、core 或 nofile、failed、提前退出、超时；每种结果之后都不留 FIFO、规格或临时规格；启动器拿到的环境为空、没有 init 自己的描述符，由替身从 `/proc` 记下），`a_failed_start_is_retried_then_held`（两次失败后启动；一直失败时恰在第 5 次后保持）。
  容器启动测试另从 `/proc/<pid>/status` 与 `limits` 断言运行中的 `andromedad` 没有任何能力、`no_new_privs`、附加组、core 0、nofile 65536（T12 §6.2）。
  容器启动测试随之清掉 `WAITING_DAEMON`，`G-A3/container-start` 改为强制（T17 §4.11）。
- **评审 #214 之后**：
  - **apt 通道未定时不装**：助手的 `[spawner] state_dir`（默认 `<home>-sandbox`，`DeploymentConfig::spawner_state_dir` 与助手同一算法）里有 `journal.json`、`held.json` 或 `withdrawn.json`（悬空链接也算）时，
    `--apply-apt` 不运行 apt，每个包记失败“package channel integrity unknown”，等操作员清除（#187 的决定，T06 §4.4.3）。
    查不了的（不是“不存在”的任何错误：状态目录不可搜索、该是目录的地方是文件）同样算未定，从不默认为安全（#214 复审）。
  - **清单**：以 `O_NOFOLLOW | O_NONBLOCK` 打开，必须是内核账户的普通文件、不超过 1 MiB（FIFO 不会卡住 PID 1，`/dev/zero` 不会耗尽内存，root 专用文件的内容不会进日志）。
  - **apt 的进程组**：`apt-get` 在自己的进程组里运行，超时或停止时先 TERM、两秒后 KILL 整个组（dpkg 与维护脚本一起），结束后把组里剩下的也 KILL 掉；安装时放一个 `exit 101` 的 `policy-rc.d`（原有的装完放回），
    并加 `-o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef`。`packages-apply.json` 的临时文件用随机名，残留的先删掉（`/run` 不是 tmpfs 时）。
  - **信号最先处理**：PID 1 一开始就装 TERM、INT 的处理（装不上即以 69 退出）；第 2–3 步与 apt 重放在阻塞线程里跑，期间收到信号就结束正在运行的 apt 组并以 128+信号退出。
    `andromedad` 从没运行过（保持中，或在启动前就停）时同样以 128+信号退出，不再是 0。
  - **能力集**：Linux 上 init 在启动任何东西之前清空可继承集与环境集（`capset` 与 `PR_CAP_AMBIENT_CLEAR_ALL`），预填了 CapInh 的运行时也传不过去。
    测试先填满这两个集合（root，或新用户命名空间里的 root）再清空，许可集与有效集不变，之后启动的程序两者皆空。
  - **助手**：带 `--config` 启动（与 `andromedad` 同一部署文件）；等待的是 `config.spawner_socket()`（尊重 `[spawner] socket`），就绪要求 `lstat` 是 socket、模式 0600、属主为内核账户
    （T06 §4.2 第 8 步：助手把 socket `lchown` 给内核账户）。初版要求属主为 root，真实助手的 socket 因此永远不算就绪：30 秒后杀掉助手，五次后停止重启（容器启动日志，#214 评审）。
    属主取自账户数据库（`Owners::kernel`），测试以 root 运行时替身助手把 socket 交给非 root 的内核账户；真实助手在容器启动测试（T12 §6.2）里验证。
  - **第 8 步的 KILL 只在 PID 1 上**：`kill_others` 在进程不是 PID 1 时拒绝、什么都不发（`NotPid1`）。初版只看配置，测试在宿主机上运行时会 KILL 当前用户的全部进程。
    `Pid1Config` 另有 `kill_remaining`（生产为真，测试为假）。测试：单元测试以记录代替信号证明非 PID 1 时拒绝；真正发信号的测试只在新的用户与 PID 命名空间里运行
    （`unshare`；同一命名空间里非 PID 1 的进程被拒绝、旁边的进程仍在，PID 1 杀掉其余），没有非特权用户命名空间时跳过。
    助手退出、`andromedad` 退得比助手重启还慢时，`andromedad` 退出后立即再启动（此前会永远不再启动）。
  - **按描述符改属主与模式**：新目录在已打开的父目录里 `mkdirat`，再以 `O_NOFOLLOW | O_DIRECTORY` 打开后 `fchown`、`fchmod`；接管空卷根同样经描述符，内核账户换进来的链接不会被跟随。
    卷根、`kernel/`、`$ANDROMEDA_HOME/workspace` 是链接时都拒绝（有测试）。
  - **其余**：第 2 步另查 harness 与 tool 账户不在操作员组里；卷根属主不对时给的修复命令不再递归；`/workspace` 只要求属主（T12 §4.5，`-v $PWD:/workspace` 的组可以不同）；
    只有 `lost+found` 的卷根算空（新格式化的盘）；非 root 模式也建目录（全部属于当前 UID）。
  - **第 5 步**：#236 合并后已经接上（见上）。

操作员进入容器的方式：平台的 exec 或控制台进入后是 root，即操作员，直接运行 `andromeda console`。

### 4.12 失败路径

| 情况 | 行为 |
|---|---|
| 特权助手连不上或中途断开 | 执行类请求返回 503 `sandbox_unavailable`；监督器把所有被管进程标为未知并在重连后重新对账；姿态增加一条降级原因 |
| 控制 socket 路径已存在 | 若没有进程在监听则删除后重建；否则说明已有实例 |
| 审计写入失败（磁盘满） | 拒绝一切会产生审计的操作，返回 503；GET 仍可用。**宁可不可用，不可无审计** |
| 被管进程拉不起来 | 不影响守护进程；状态可查；关键服务按 §4.6 进入安全模式 |
| 配置或代际里出现未知字段 | 拒绝，不忽略 |
| 时钟回拨 | 审计时间戳照实记录，序号单调；日程从回拨后的时钟重新算下一次（§4.7）。信封、会话与待确认事项的过期都按墙钟判断：回拨多久，它们就晚多久过期；向前跳则提前过期。用单调时钟加启动时的墙钟基准来判断是原设计，尚未实现 |

### 4.13 并发、限额与性能预算

| 项 | 值 | 性质 |
|---|---|---|
| 工作线程 | 2 | 设计 |
| 同时连接数 | 256，超出直接拒绝 | 设计 |
| 单连接空闲超时 | 30 秒，只计轮到客户端动作的时间；内核处理请求期间不计（§4.3 的现状） | 设计 |
| 每个 UID 的请求速率 | 令牌桶，默认每秒 200，突发 400；`tool` 主体每秒 20，突发 40 | 设计 |
| 空闲常驻内存 | ≤ 50 MB（含网关） | 目标值 |
| 空闲 CPU | 无轮询；仅定时器与事件驱动 | 设计 |
| 启动到控制接口可用 | ≤ 1 秒（不含被管进程） | 目标值 |

v0.1 的 `andromeda-taskd` 在 macOS arm64 上实测空闲约 7.7 MB，可作为起点参考，Linux 上需重测。

### 4.14 安全考量

- 守护进程不是 root；系统里唯一常驻的 root 进程是特权助手，它不解析任何来自 harness 的内容。
- 控制 socket 的权限是 0666，安全性完全来自对端凭据与端点表，所以 §4.4 的判定顺序和 §4.5 的表各有逐项测试。
- `tool` 主体能连接但只能读健康、身份、姿态；对它单独限速，防止它用请求洪水拖慢授权判定。
- 只读接口返回的是脱敏 DTO：不含命令全文、不含文件内容、不含任何密钥名之外的密钥信息（脱敏规则见 T03、F06）。
- 部署配置、内置规则、可执行文件都在只读位置，守护进程启动时检查它们不可被非 root 写。

### 4.15 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 | `andromeda-init` 做 PID 1 |
| Linux VM | systemd 启动特权助手与 `andromedad` 两个单元（T12）；不使用 `andromeda-init` |
| FreeBSD | rc.d 启动；路径前缀不同（T15）；对端凭据接口不同但 tokio 的封装一致 |
| macOS guest | 即 Linux VM，另开 vsock 宿主通道 |
| Android | 单 UID，无对端凭据区分，用令牌；由应用的前台服务启动（T16） |

## 5. 配置项汇总

见 §4.2。除部署配置外，守护进程不读取任何环境变量来改变安全相关行为；`ANDROMEDA_LOG` 只影响日志级别。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| 单元 | `identify` 的判定表逐行；“工具账户在操作员组里”仍识别为 `Tool`；取不到凭据即拒绝 |
| 单元 | 端点表与 00 §4.3 逐项一致；不存在未带主体列表的路由 |
| 单元 | 监督器状态机：用假的特权助手驱动启动、就绪超时、退出、退避、崩溃循环、安全模式 |
| 单元 | 调度器：假时钟下的 cron 与 `every`、抖动、跳过、紧急停止 |
| 单元 | 确认代理：摘要不符、重复决定、过期、超过上限、重启后恢复 |
| Golden | 启动失败的每一种说明文案；`whoami`、停止与恢复的响应体 |
| 集成（容器内，需要多 UID） | 分别以 root、`lisa`、`agent`、陌生 UID 连接，验证每个端点的 200 / 403 / 401；紧急停止后各端点的行为 |
| 集成 | 启动序列每一步的失败注入：配置权限过宽、状态卷权限过宽、已有实例、迁移失败、特权助手缺失 |
| 对抗 | `agent` 身份调用批准、密钥、回滚端点全部 403；用大量 GET 洪水时授权判定延迟不超预算 |

对应验收门：G-S1（工具进程够不到确认接口）、G-C2（故障下可恢复）、G-A1（足迹）。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T04-1 | crate 改名与骨架；部署配置解析与校验；`--check` | T18 | M1 | 2 人日 |
| T04-2 | UNIX socket 监听、对端凭据、`identify` | T01-2 | M1 | 2 人日 |
| T04-3 | 端点表、访问控制中间件、限速、请求体限制 | T04-2 | M1 | 3 人日 |
| T04-4 | 启动与关闭序列、单实例锁、可读的失败说明 | T03、T07、T08 的最小接口 | M1 | 3 人日 |
| T04-5 | 把 `/v1/tasks` 挂到新端点表上，保持 wire 不变；会话端点接线时把 T05 的已存密钥匹配器交给会话服务，harness 文本（`reference`、`error`、证据）落盘与写审计前把命中替换为 `[REDACTED:<名>]`（T03 §4.13；审计带哈希链，写进去的密钥以后删不掉） | T04-3、T05 | M1 | 1 人日 |
| T04-6 | 监督器：状态机、退避、日志采集、就绪探测 | T06 的派生协议 | M1 | 5 人日 |
| T04-6 第二部分 | 启动序列第 13 步：启动时运行监督器、内置 `lisa` 的服务请求（T11 的环境、每次启动轮换的网关令牌）、按姿态与助手能力构造请求；v0.2.0 必需（协调方，2026-12-06） | 第 7 步（T07）、第 10–11 步（T05）的输出接口 | M1 | 3 人日 |
| T04-7 | `andromeda-init` | T06 的启动器 | M1 | 3 人日 |
| T04-8 | 紧急停止与恢复 | T04-6 | M1 | 2 人日 |
| T04-9 | 调度器 | T04-6、T11 | M2 | 3 人日 |
| T04-10 | 确认代理内部机制 | T03、F04 的对象定义 | M2 | 4 人日 |
| T04-11 | 代际激活后的重载对接（第二部分已做：Track A 的端口、运行中增删服务、调度器重载、`settle`；生产用的 `Applier` 已随 T08-7 第二部分，#378）；漂移扫描的接线（T08 §4.9：启动时的 P4、定时扫描、还原失败与扫描截断时升级）；给第 13 步真正的回滚之前先修 #311 的两个潜伏问题（#336 review NOTE，tripwire `the_running_kernel_does_not_roll_back_yet`）：运行中验证通过的回滚无条件删除整个标记（其中可能还有别的服务），运行中的 `Verified { lisa_health: false }` 留下没人结束的 `rolled_back`（`lisa_ready` 只在启动后调用） | T08 | M2 | 2 人日 |
| T04-12 | 安全模式（第一部分已做：标记、进入与退出、启动时的决定、健康状态、回滚端口（对应 #244 的 `NeedsPerson` 与 `AlreadyFellBack`）；第二部分已做：启动时经 T08-11 的 `fallback_at_start` 回退（生产闸门 `AskFirst`，V5–V12 与 T02 接上前都要人）；运行中的回滚随 T04-11 第二部分） | T04-6、T08 | M2 | 2 人日 |
| T04-13 | 只读接口与脱敏 DTO（v0.3） | T04-3 | M3 | 2 人日 |
| T04-14 | vsock 宿主通道（v0.3） | T14 的协议 | M3 | 3 人日 |
| T04-15 | 令牌式主体识别（Android，v0.4） | T16 | M4 | 2 人日 |
| T04-16 | **v0.2.0 发布阻塞**（协调方 2026-12-13）：健康状态的 `generation` 对象（F06 §3.2 的 `current`、`good`、`current_tainted`）加 `current_verified`（`true`/`false`/`null`）；当前代际的验证失败（任何来源，含回滚产生的代际）时 `status` 为 `degraded`，另一代成为当前时清除。这是 #378 运行中“需要人”的待处理项的可见面（T04-12，§4.6） | T04-12、T08-9 | M2 | 1 人日 |

T04-13 推迟后（协调方决定，2026-12-06）：只读监听口 v0.2.0 默认关闭；对 `viewer` 开放的行必须登记脱敏器，没有登记的行中间件对 `viewer` 一律返回 403，并有测试遍历内核实际挂上的行（#300，§4.5 的说明）。

## 8. 完成定义

- 在容器里以四种身份连接，端点表中每一项的允许与拒绝都与 00 §4.3 一致（集成测试覆盖）；
- 启动序列每一步都有失败注入测试，且失败说明可读；
- 杀掉 LISA 后它按退避被拉起；制造崩溃循环后进入安全模式；
- 紧急停止后 `agent` 身份的进程全部消失，恢复后服务回来；
- 空闲时无周期性唤醒之外的 CPU 占用，常驻内存在预算内（M0 校准后的值）；
- 不含 `unsafe`，clippy 无告警。

## 9. 未决问题

1. 操作员组成员关系变化后的生效延迟（目前缓存 60 秒）是否可接受，还是每次连接都查。
2. 审计写入失败时是否应当主动触发紧急停止，而不仅是拒绝新操作。
3. vsock 监听用哪个 crate，以及在 guest 内如何可靠地区分“来自宿主”的连接。
4. `andromeda-init` 在 `andromedad` 连续失败后“保持容器存活”与编排平台的健康检查如何配合：倾向让健康检查失败，但进程不退出。
5. 是否需要一个只面向 `harness` 的 socket 来减轻 0666 控制 socket 的暴露面。目前判断不需要：对端凭据已经足够，多一个 socket 多一处配置出错的可能。
