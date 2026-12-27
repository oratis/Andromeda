# T06 · 执行器（`andromeda-executor` 与 `andromeda-sandbox`）

> 所属：技术模块。里程碑：M1 Linux 后端（特权助手、启动器、档位、`/v2/exec`、出网代理）；M4 FreeBSD、Android 后端（本文只给接口，实现见 T15、T16）；M5 加固（命名空间层、PTY、协议模糊测试）。
> 先读：[00 共享约定](./00-conventions.md)、[T01](./T01-core-contracts.md) §4.4、§4.8、§4.9、[T02](./T02-policy.md) §4.3、§4.4、§4.9、§4.11、[T04](./T04-daemon.md) §4.3、§4.6、§4.9、§4.11、[目标架构 §6.1、§8](../02-target-architecture.md)。
>
> 陈述分级按 [00 §9.3](./00-conventions.md)：带路径的是**现状**；标“待核实”的是没有在本仓库或内核源码里核对过的第三方行为（内核版本、crate API、工具对代理变量的支持）；标“目标值”的是没有实测的预算；其余都是**设计**。

## 1. 目的与范围

执行器是信任内核里唯一把“已授权的 `Action::Execute`”变成真实进程的部件，也是 `lisa`、`agent` 两个身份下一切进程的唯一来源（LISA 本身、工具命令、图形桌面的服务）。本文规定：

- 特权助手 `andromeda-sandbox spawner` 的派生协议、校验规则与它自身的权限边界；
- 沙箱启动器 `andromeda-sandbox run` 的施加顺序，每一步防什么、不可用时怎么办；
- 沙箱档位（TOML 数据）以及 T02 拒绝根在执行层的实际强制；
- 四种网络需求的强制方式、受控出网代理，以及它们如何决定姿态里的 `EgressControl`；
- 资源限额（cgroup v2 与 rlimit 回退）和 2 核 / 6 GB 下的默认值；
- `IsolationAttestation` 的计算；
- `POST /v2/exec`、`POST /v2/exec/{id}/signal` 的完整线上格式与处理流程；
- `SandboxBackend` trait：Linux 实现，FreeBSD、Android 桩；
- 失败路径、降级规则、审计事件 `exec.started` / `exec.finished`、验收门 G-S1 的对抗测试。

不负责：授权判定（T02）、调用记录的存储（T03）、监督策略与重启（T04）、姿态判定（T07，本文只提供输入）、LISA 侧如何把工具调用改道到执行器（T11）、MCP 的 `exec` 工具（T09）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `Action::Execute`、`EnvPolicy`、`NetworkNeed`、`ExecLimits`、`ExecConstraints`、`IsolationAttestation`、`SandboxFeature`、`MachineBoundary`、`Posture` |
| 依赖 | T02 | `RuleSet`（`[exec]` 默认与上限、`[ceiling]`、`deny_host`、`[[egress]]`）、`hosts.rs` 的主机归一化与匹配 |
| 依赖 | T03 | 读取已授权调用（动作、约束、信封、判定时间）并原子地标记“已执行”；审计追加 |
| 依赖 | T05 | 共用 `127.0.0.1:7780` 监听口（§4.9.3）；出网字节计入用量 |
| 依赖 | T07 | 当前姿态（个人数据挂载、边界）。反过来，本模块的握手结果是 T07 的输入 |
| 被依赖 | T04 | 监督器、调度器、紧急停止、启动序列第 11 步、`andromeda-init` |
| 被依赖 | T08 | 软件包变更与工具自检经执行器运行 |
| 被依赖 | T09、T10、T11 | `/v2/exec` 的客户端 |

crate 依赖方向：`andromeda-executor` 依赖 `andromeda-core`、`andromeda-policy`；**不依赖** `andromeda-env`（姿态由 `andromedad` 传入）。`andromeda-env` 也不依赖本 crate：握手结果由 `andromedad` 转成 T07 的 `SandboxFacts`，避免循环依赖。

## 3. 现状

| 内容 | 位置 | 对本文的意义 |
|---|---|---|
| 没有任何执行器；隔离等级由调用方自报 | `IsolationLevel` 与 `satisfies`（[`capability.rs`](../../../crates/andromeda-core/src/v1/capability.rs) 205–234 行） | 矩阵不变，证明改由本模块给出（T01 §4.9） |
| `unsafe_code = "forbid"` 全仓生效 | [`Cargo.toml`](../../../Cargo.toml) `[workspace.lints.rust]` | 不能用 `pre_exec`，采用启动器模式 |
| 锁文件已有 `rustix 1.1.4`、`libc 0.2.189`、`tokio 1.53.1`；没有 `landlock`、`seccompiler`、`caps`、`nix` | `Cargo.lock` | 新增依赖需过 `cargo deny`（§4.6） |
| v0.1 守护进程的 systemd 加固：`NoNewPrivileges`、`ProtectSystem=strict`、`SystemCallFilter=@system-service`、`RestrictNamespaces`、`IPAddressDeny=any`、`MemoryDenyWriteExecute` 等 | [`andromeda-taskd.service`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/files/usr/lib/systemd/system/andromeda-taskd.service) | 这些加固的是守护进程本身，VM 形态沿用（T12）。工具进程需要的等价物由启动器自己施加：NNP、seccomp、Landlock、出网过滤。`MemoryDenyWriteExecute` 不施加给工具（Node 等 JIT 会坏） |

LISA 今天怎么跑命令（只读核对了本地副本，作为接口预期，不作为依据）：

| 事实 | LISA 位置 | 含义 |
|---|---|---|
| `bash` 工具经 `/bin/bash -lc` 运行；默认 60 s、上限 600 s；stdout、stderr 各截断到 64 KiB | `src/tools/bash.ts` 9–11 行；`src/capabilities/local.ts` 67–113 行 | 执行器的默认限额不应紧到让 LISA 行为突变 |
| 超时先 SIGTERM，2 秒后 SIGKILL，只杀直接子进程 | `src/capabilities/local.ts` 99–104 行 | 不杀进程树；本执行器改为按 cgroup 或进程组终止 |
| 子进程环境 = LISA 环境去掉连接器密钥 | `src/child-env.ts` | 网关令牌会进子进程环境，所以命令必须改由执行器以 `agent` 身份运行（T11、上游改动 L2） |
| 沙箱默认 `danger-full-access`；有界模式在 Linux 依赖 bubblewrap，不可用时以 `SANDBOX_UNAVAILABLE` 失败关闭 | `src/sandbox/mode.ts` 58–72 行；`src/sandbox/sandbox.ts` 100–111 行 | 采纳“失败关闭”。bubblewrap 依赖非特权 user namespace，在目标容器平台上常不可用，由本执行器取代 |
| 沙箱内拒绝访问 Warden 目录与 LISA 端口 5757；注释承认 bubblewrap 做不到按端口过滤 | `src/sandbox/protect.ts` 14、57–66 行；`sandbox.ts` 187–189 行 | 本文用 UID + 包过滤做到（§4.9.4） |

## 4. 设计

### 4.1 部件与进程关系

```text
  harness / operator                          andromedad（uid andromeda）
POST /v2/exec ─────────────► ExecService ── 授权核对（T03）── 档位 ── 环境构造 ── 代理凭据
                                  │  spawner.sock（§4.3 协议；控制连接 1 条 + 每个进程 1 条）
                                  ▼
                    andromeda-sandbox spawner（root，能力集收窄，§4.4）
                      │ 写 /run/andromeda-sandbox/<id>.spec.json，建 <id>.status FIFO，建 cgroup
                      ▼ fork+exec（tokio Command，env_clear，无 pre_exec）
                    andromeda-sandbox run --spawn <id>（root → 自降权，§4.5）
                      │ 组 → GID → UID → rlimit → NNP → Landlock → seccomp → chdir
                      ▼ execve
                    目标程序（uid agent 或 lisa） ── stdout/stderr ─► 助手 ─► andromedad ─► NDJSON
```

源码布局：

```text
crates/andromeda-executor/src/
├── lib.rs               ExecService、ExecError、ExecOrigin
├── api.rs               /v2/exec 的 wire DTO（golden 测试）
├── authorize.rs         已授权动作的核对、单次使用、摘要
├── envbuild.rs          EnvPolicy → 最终环境
├── output.rs            截断、落盘、UTF-8 分块
├── profile/{schema,compile,builtin}.rs   档位、内置拒绝集合、校验 P1–P6
├── backend/{mod,linux,none,freebsd,android}.rs
├── proto.rs             派生协议的帧与消息（助手与客户端共用）
├── spawner/{server,client,accounts,caps,cgroup,selftest,pf}.rs
├── launcher/{mod,steps,landlock,seccomp,resolve,selfcheck}.rs
├── egress/{proxy,registry}.rs
└── bin/andromeda-sandbox.rs   子命令：spawner | run | killall | selfcheck | version
```

### 4.2 沙箱档位

**档位是 Ring 0 数据。** 位置 `/usr/lib/andromeda/sandbox/profiles/<名称>.toml`，随镜像发布，root 拥有、组与其他用户不可写。`andromedad` 与特权助手读同一份文件；请求里只带档位**名称**，助手不接受请求携带的档位内容。Ring 1 能选的只是“用哪个档位、限额多少”（T02 `[exec]`、T08 `requires.profile`）。

名称格式 `^[a-z][a-z0-9-]{0,31}$`（档位名带连字符，不适用 `ItemName`）。出厂默认档位名取 **`workspace`**，与 T02 §4.4 `30-exec.toml` 的 `default_profile` 一致；T08 示例里的 `workspace-default` 应改为 `workspace`（§10 #1）。

schema（未注明可选的键都必填，未知键即拒绝）：

```toml
schema = 1
name = "workspace"
description = "工作区读写；系统只读；网络按请求"
accounts = ["tool"]                 # tool | harness：可以用这个档位派生哪种身份
kinds = ["exec"]                    # exec | service

[filesystem]
read  = ["/"]                       # 授予读与执行；按 §4.7 扣除拒绝集合后展开
write = ["${workspace}", "/tmp"]    # 授予读写；不得与写拒绝集合相交
extra_write_under = ["${workspace}", "/tmp"]   # 单次执行的 write_roots 只能落在这些根之下
devices = ["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
           "/dev/tty", "/dev/ptmx", "/dev/pts", "/dev/shm"]
deny = ["@kernel_private", "@tool_private"]    # 内置拒绝集合（下表），只能追加
hide_personal_mounts = true         # 把姿态里的个人数据挂载从授予里扣除

[network]
default = "none"                    # 请求未指定时
max = "full"                        # 请求与 ExecConstraints 都不能超过；T02 [ceiling] 另有上限
landlock_net = false                # 无包过滤时是否用 Landlock 把 TCP connect 限到 7780（§4.9.2）

[syscalls]
policy = "standard"                 # 内置 seccomp 策略名（§4.8）；v0.2 只有 standard
landlock_scopes = ["signal", "abstract_unix_socket"]   # ABI ≥ 6 时生效（待核实）

[process]
oom_score_adj = 1000
nofile = 65536
memory_fallback = "none"            # none | rlimit_as：没有 cgroup 时是否用 RLIMIT_AS 近似内存上限

[env]                               # 可选：追加到最终环境的固定值；不得出现保留名（§4.12.4）
set = {}
```

路径变量：`${workspace}`（规范前缀 `/workspace`；与 T02 §4.2 的别名表一致，`/workspace` 与 `$ANDROMEDA_HOME/workspace` 两个路径都授予）、`${andromeda_home}`、`${lisa_home}`、`${agent_home}`（`/workspace/.home`，§10 #6；同样按工作区的每个拼写各展开一项）、`${tool_runtime_dir}`（`/run/user/<tool UID>`）。变量只能出现在路径开头，其后的部分必须以 `/` 开始；展开结果必须是已归一化的绝对路径。取值全部来自 T01 的 `Paths`，代码不写死路径。

**内置拒绝集合**（编译进二进制，与 T02 §4.3 的内置拒绝根逐条对应）。Landlock 是白名单，“拒绝”的实现方式是从授予里扣除（§4.7）：

| 集合 | 路径 | T02 规则 id | 第一道防线：DAC（00 §3.3） | 本模块的强制 |
|---|---|---|---|---|
| `@kernel_private` | `${andromeda_home}/kernel` | `kernel_state` | 0700 andromeda | 从读写授予中扣除 |
| | `${andromeda_home}/generations` | `generations` | 0700 andromeda | 同上 |
| | `${andromeda_home}/logs` | `kernel_logs` | 0750 andromeda:andromeda-operators | 同上 |
| | `/etc/andromeda` | `deploy_config` | **缺口**：T04 只要求组与其他不可写，文件可能是 0644 | 扣除；建议目录改为 0750 root:andromeda（§10 #9） |
| | `/run/andromeda`、`/run/andromeda-sandbox` | `runtime_dir` | 0755 andromeda / 0700 root；`spawner.sock` 0600 | 扣除。连接命名 UNIX socket 不受 Landlock 文件规则约束（待核实），所以 `andromedad.sock` 仍可连，这正是 00 §2.3 允许的 |
| | `/boot`、`/System` | `v01_any` | root | 扣除 |
| `@tool_private` | `${lisa_home}` | `lisa_home_for_tools` | 2770 lisa:lisa；`agent` 不在 `lisa` 组 | `accounts` 含 `tool` 的档位必须包含此集合（P3） |
| 写拒绝（隐含，不可去掉） | `${andromeda_home}/harness`、`harness.d`、`VERSION`、`/usr/lib/andromeda`、`/etc`、`/usr`、`/bin`、`/sbin`、`/lib`、`/lib64`、`/proc`、`/sys`、`/dev` | `harness_view`、`volume_version`、`kernel_install`、`system_write` | root 或 andromeda 拥有 | `write`、`extra_write_under`、请求的 `write_roots` 与之相交即拒绝（`devices` 列出的设备节点除外） |
| 个人数据 | `posture.personal_mounts` | T02 §4.9 第 3 条 | 视挂载而定 | `hide_personal_mounts = true` 时扣除；扣除成功才有 `PersonalDataHidden` |

`deny_host` 的强制在出网代理与包过滤（§4.9）；`exec_rule` 只是判定层的早拒（T02 §4.9），执行层对应的防线是 NNP、没有 sudo、seccomp。

**档位校验**（`andromedad` 与助手启动时各做一次；不过的档位不可用，用到它的请求返回 `sandbox_unavailable`）：

| # | 规则 |
|---|---|
| P1 | 档位目录与文件都 root 拥有、组与其他不可写；文件是普通文件（不是符号链接），不超过 64 KiB；`name` 等于文件名；名称不是保留的 `kernel-daemon`；未知键即拒绝。检查的是打开后的文件句柄（`lstat` 与 `fstat` 的设备号、inode 必须相同），不是再按路径读一次，避免检查与读取之间被替换；目录不合格时整个目录拒绝加载 |
| P2 | 所有路径展开后是已归一化的绝对路径；变量只能出现在路径开头（`/x/${workspace}` 拒绝）；`devices` 每项严格位于 `/dev` 之下（`/dev` 本身拒绝），且不是 `/dev/mem`、`/dev/kmem`、`/dev/port`，也不是块设备 |
| P3 | `accounts` 含 `tool` 时 `deny` 必须含 `@kernel_private` 与 `@tool_private`，且 `hide_personal_mounts = true`；含 `harness` 时必须含 `@kernel_private` |
| P4 | `write`、`extra_write_under` 不与写拒绝集合、也不与本档位 `deny` 展开出的路径相交（相等、祖先、后代都算）。从磁盘加载时，对已存在的授予路径与受保护路径再按解析符号链接后的真实路径检查一遍：`/var/run/andromeda` 这样的写法在 `/var/run → /run` 的镜像里落在受保护的 `/run/andromeda` 上 |
| P5 | `network.default` 不宽于 `network.max`（严格度按 T02 §4.7：`none < gateway_only < allowlist < full`） |
| P6 | `syscalls.policy` 是内置策略名；`landlock_scopes` 取值合法 |

另有归入 `schema` 的检查：`schema = 1`；`accounts`、`kinds` 非空且不重复；`oom_score_adj` 在 0–1000；`nofile` 在 1–2²⁰；`memory_fallback` 取值合法；`[env].set` 的变量名与值和请求的 H7 同一套规则（名称 `[A-Za-z_][A-Za-z0-9_]*`、至多 128 字节，值不含 NUL），且不含保留名（T01 §4.4）。

实现：[`profile/`](../../../crates/andromeda-executor/src/profile/mod.rs)。出厂档位文件在 [`crates/andromeda-executor/profiles/`](../../../crates/andromeda-executor/profiles/workspace.toml)，由 T12 的 `stage-andromeda.sh` 装到 `/usr/lib/andromeda/sandbox/profiles/`。`kernel-daemon` 不是文件，只是保留名。内置拒绝集合与 T02 `builtin.toml` 的 `deny_path` 逐条对应，测试会解析 T02 的文件做比对。T06 在其上只多出两项：`@kernel_private` 含助手私有目录 `/run/andromeda-sandbox`（规则 id `runtime_dir`），写拒绝集合含 `harness.d`（规则 id `harness_view`）。

H5 由 `ProfileSet::get` 与 `Profile::check_request` 实现：后者核对 `account`、`kind`（H5），`write_roots` 落在 `extra_write_under` 之内且与写拒绝集合、本档位拒绝集合都不相交（H8），网络需求不宽于 `network.max`（H9）。前缀比较只对归一化路径有意义，所以 `check_request` 自己先拒绝未归一化的 `write_roots`（`/workspace/../etc`、`/tmp/./x`），不依赖调用方先跑过 `validate_shape`（§6 A10）。

**出厂档位**：

| 档位 | 身份 / 种类 | 文件系统（读 / 写） | 网络 default / max | 用途 |
|---|---|---|---|---|
| `workspace` | tool / exec | `/` / `${workspace}`、`/tmp` | none / full | 默认 |
| `readonly` | tool / exec | `/` / 无（只有 `devices` 里的设备节点） | none / allowlist | 只读工具，如 `repo_digest` |
| `network-none` | tool / exec | 同 `workspace` | none / none | 明确不出网的构建、测试 |
| `package-install` | tool / exec | `/` / `${agent_home}`、`/tmp` | allowlist / allowlist | npm、pip、cargo 的用户级安装（T08 §4.8 第 4 步）；apt 见 §4.4.3 |
| `service-lisa` | harness / service、exec | `/` / `${lisa_home}`、`${workspace}`、`/tmp`；`deny = ["@kernel_private"]` | allowlist / allowlist | LISA 本身与 `lisa heartbeat run`（T04 §4.7） |
| `desktop` | tool / service | `/` / `${workspace}`、`/tmp`、`${tool_runtime_dir}`；`landlock_scopes = []` | allowlist / allowlist | 图形桌面各服务（T04 §4.6 示例）。不设作用域，避免跨服务的抽象 socket 与信号被拦 |
| `kernel-daemon` | 仅 `andromeda-init` 使用 | 不施加 Landlock 与 seccomp | — | 以 `andromeda` 身份启动 `andromedad`（T04 §4.11 第 5 步）。助手拒绝此档位 |

全部出厂档位的 `syscalls.policy = "standard"`；`oom_score_adj`：工具 1000、`desktop` 500、`service-lisa` 300。`hide_personal_mounts`：`service-lisa` 为 `false`，其余为 `true`。LISA 进程内的文件动作内核本来就无法逐次强制（T01 §4.8），只能靠判定层约束；若对 LISA 隐藏，人批准后的读取也会失败。这一点进入姿态说明，不计入工具执行的 `PersonalDataHidden`。

### 4.3 派生协议（`spawner.sock`）

#### 4.3.1 传输与帧

- `spawner.sock` 是 SOCK_STREAM。助手在 `accept` 后立即取 `SO_PEERCRED`；UID 不等于部署配置 `[accounts] kernel` 的 UID 就直接关闭连接，不回任何字节。
- 帧格式：`u32 大端长度 L` + `u8 类型` + `L − 1` 字节载荷，`L ≤ 1 048 577`。

| 类型 | 方向 | 载荷 |
|---|---|---|
| `0x01` 控制 | 双向 | UTF-8 JSON 对象，`deny_unknown_fields`，必有 `type` 字段 |
| `0x02` stdout | 助手 → 客户端 | 原始字节，≤ 64 KiB |
| `0x03` stderr | 助手 → 客户端 | 原始字节，≤ 64 KiB |
| `0x04` stdin | 客户端 → 助手 | 原始字节，≤ 64 KiB |
| `0x05` stdin 关闭 | 客户端 → 助手 | 空 |
| `0x06` pty | 双向 | 原始字节，≤ 64 KiB：助手 → 客户端是终端的输出，客户端 → 助手是键盘输入（T06-18） |

帧格式错误、未知类型、方向错误、模式错误：回 `error{code:"bad_frame"}` 并关闭；该连接上的进程按 `on_disconnect` 处理。

**连接模式。** 进程连接的 `spawn` 要求终端（`stdio` 为 `pty`，§4.3.4）时，这条连接是终端模式：两个方向只有 `0x06` 一种数据帧，`0x02`–`0x05` 都是模式错误；其余连接（控制连接、管道模式的进程连接、`apt`、`attach`）是管道模式，`0x06` 是模式错误。终端从不 `detach`（H11），所以 `attach` 领到的总是管道模式的连接。模式与方向一样在解码器里按帧头的 5 个字节检查，载荷不进缓冲区：`FrameDecoder::new_in(direction, mode)`、`read_frame_in`；`FrameDecoder::new` 与 `read_frame` 是管道模式。`spawn` 之前的帧按管道模式解码。

#### 4.3.2 连接模型

| 连接 | 第二帧起允许的消息 | 生命周期 |
|---|---|---|
| 控制连接（`andromedad` 常驻 1 条） | `capabilities`、`list`、`kill_all`、`unblock`、`ping`，任意多次 | 守护进程退出即断 |
| 进程连接（每个进程 1 条） | 第二帧必须是 `spawn` 或 `attach`，之后只有 `signal`、stdin 帧；终端模式下是 `signal`、`resize`、`hangup` 与 pty 帧 | 进程退出、助手发出 `exit` 后由助手关闭。客户端先断开时按 `on_disconnect`：`kill`（执行，默认）立即终止进程树（有终端时先挂断终端，§4.12.10）；`detach`（服务）保留进程，此后的输出丢弃但计数，退出状态保留 10 分钟供 `attach` 领取 |

每条连接的第一帧都必须是 `hello`：

```json
→ {"type":"hello","protocol":1,"client":"andromedad/0.2.0","role":"control"}
← {"type":"hello_ok","protocol":1,"helper":{"version":"0.2.0","pid":7,"boot_id":"8c1e2d4a-…"},"capabilities":{ … §4.3.3 … }}
```

`role` 为 `control` 或 `process`；进程连接的 `hello_ok` 不含 `capabilities`。`protocol` 不等于 1 时回 `error{code:"protocol_mismatch"}` 并关闭。控制连接每 30 秒 `ping` / `pong` 一次。

#### 4.3.3 能力报告（T04 启动第 11 步与 T07 使用）

助手启动时做一次自检（§4.5.4），结果缓存；`{"type":"capabilities","refresh":true}` 重跑自检。能力变化时（例如出网过滤表消失）助手在控制连接上主动推送 `{"type":"capabilities_changed","capabilities":{…}}`。

```json
{"backend":"linux-landlock",
 "kernel_release":"6.12.48-amd64",
 "accounts":{"kernel":{"name":"andromeda","uid":950},
             "harness":{"name":"lisa","uid":951,"gid":951,"groups":[953]},
             "tool":{"name":"agent","uid":1000,"gid":1000,"groups":[953]}},
 "uid_separation":true,
 "caps":{"effective":["kill","setgid","setuid"],"dropped_after_startup":["chown","net_admin"]},
 "no_new_privs":true,
 "landlock":{"abi":6,"fs":true,"net":true,"scopes":true},
 "seccomp":{"available":true,"preexisting_filters":1},
 "cgroup":{"version":2,"delegated":true,"base":"/sys/fs/cgroup/andromeda","controllers":["cpu","memory","pids"],
           "kill":true,"exec_pool_memory_max_bytes":4831838208},
 "egress_filter":{"installed":true,"mechanism":"nftables","verified_at":"2026-12-03T15:00:01Z"},
 "namespaces":{"user":false,"mount":false,"network":false},
 "root_package_manager":{"mode":"auto","available":true},
 "selftest":{"tool":{"ok":true,"failed":[]},"harness":{"ok":true,"failed":[]}},
 "limits":{"max_live_spawns":256,"spawn_rate_per_second":50}}
```

`backend` 取值：`linux-landlock`（Landlock 文件规则可用且自检通过）、`linux-uid`（只有 UID 分离、NNP、rlimit，seccomp 视情况）。助手不可用时 `andromedad` 侧记为 `none`。示例数字只是示意。

#### 4.3.4 `spawn` 请求

```json
{"type":"spawn",
 "spawn_id":"3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10",
 "kind":"exec",
 "account":"tool",
 "profile":"workspace",
 "program":"cargo",
 "args":["test"],
 "env":{"PATH":"/workspace/.home/.local/bin:…:/usr/bin:/bin","HOME":"/workspace/.home","LANG":"C.UTF-8"},
 "cwd":"/workspace/app",
 "write_roots":["/workspace/app"],
 "hidden_paths":[],
 "network":"allowlist",
 "limits":{"wall_seconds":600,"cpu_seconds":null,"memory_bytes":2147483648,"max_processes":512},
 "stdio":{"stdin":"null","stdout":"pipe","stderr":"pipe"},
 "on_disconnect":"kill",
 "require":{"landlock":true,"seccomp":true,"cgroup":false},
 "label":"exec:3f0c9a1e"}
```

- `account` 用角色名 `tool` / `harness`，与 T04 服务清单的 `account` 一致；助手按部署配置 `[accounts]` 解析成具体账户。
- `require.*` 由 `andromedad` 按握手结果填写：握手时可用的机制一律为 `true`。这样某个机制在执行时意外失败会失败关闭，而不是悄悄降级。
- `env` 是最终环境（§4.12.4），助手与启动器不增删。
- `limits` 不含 `output_bytes`（截断由 `andromedad` 负责）；`wall_seconds` 由 `andromedad` 计时，助手只用它算兜底时间（§4.3.6）。
- 摘要：双方各自计算 `launch_digest = sha256_hex("andromeda.launch.v1\n" + canonical_json(去掉 type 的请求对象))`。助手在 `spawned` 里回显，启动器在 `applied` 里回显，三者必须相等（§4.12.3）。
- `stdio` 有两种写法，二者择一：三个流各自的模式 `{"stdin":…,"stdout":…,"stderr":…}`（取值只有 `null`、`pipe`），或一个终端 `{"pty":{"rows":24,"cols":80}}`（T06-18）。终端同时是标准输入、输出与错误，`rows`、`cols` 都在 1–4096，越界、两种键混用或多出键都在解码时按 H1 报 `invalid_request`。Rust 里终端是三个流都为同一个 `StdioMode::Pty { rows, cols }`（`StdioPlan::pty(size)`），不一致的组合序列化不出来，`validate_shape` 也按 H1 拒绝。只用管道的请求线上形状与摘要都不变。

服务（T04 §4.6）用同一请求：`kind = "service"`、`on_disconnect = "detach"`、`label = "service:<名称>"`；LISA 为 `account = "harness"`、`profile = "service-lisa"`。

#### 4.3.5 助手的校验规则

按顺序检查，第一条不过即回 `error` 并关闭（`rule` 字段给出编号）：

| # | 规则 | 错误码 |
|---|---|---|
| H1 | 帧大小、JSON 结构、未知字段 | `bad_frame` / `invalid_request` |
| H2 | `spawn_id` 不与存活进程重复（小写 UUID v4 的格式在解码时检查，不合格按 H1 报 `invalid_request`） | `spawn_id_in_use` |
| H3 | 解析出的 UID ∉ {0, kernel UID}，GID ≠ 0（`account` ∈ {`tool`, `harness`, `kernel`} 在解码时检查，其他取值按 H1 报 `invalid_request`）。`kernel` 只用于 `andromeda-init` 自己写的规格（§4.5.2 末段），助手一律拒绝：`spawn` 以及 `kill_all`、`unblock` 里出现 `kernel` 都报这一条 | `account_forbidden` |
| H4 | 该账户正被 `kill_all{block_new:true}` 冻结 | `blocked` |
| H5 | `profile` 文件存在且通过 P1–P6（名称格式在解码时检查，不合格按 H1 报 `invalid_request`）；`account` ∈ `profile.accounts`；`kind` ∈ `profile.kinds`；拒绝 `kernel-daemon` | `profile_unknown` / `profile_mismatch` |
| H6 | `program` 非空、无 NUL；含 `/` 时必须是绝对路径；`args` 每项无 NUL；`program` 与 `args` 总长 ≤ 128 KiB（T01 §4.4） | `invalid_request` |
| H7 | `env` ≤ 512 项；名 `^[A-Za-z_][A-Za-z0-9_]{0,127}$`；值无 NUL；总长 ≤ 256 KiB | `invalid_request` |
| H8 | `cwd`、`write_roots`、`hidden_paths` 是绝对路径，且拼写已是词法归一化形式（不含 `.`、`..`、重复或结尾的分隔符）；`write_roots` 每项落在 `profile.extra_write_under` 之下且不与写拒绝集合相交 | `invalid_request` |
| H9 | `network` 不宽于 `profile.network.max` | `limit_exceeded` |
| H10 | `limits` 每项不超过编译期硬上限（与 T02 `[ceiling].exec` 相同：14 400 s、16 GiB、4096 进程） | `limit_exceeded` |
| H11 | `on_disconnect = "detach"` 只允许 `kind = "service"`，且不带终端：终端随连接结束，之后的 `attach` 也无从得知该用终端模式 | `invalid_request` |
| H12 | 存活进程 < 256，派生速率 ≤ 50 次/秒 | `too_many_spawns` |
| H13 | （仅 `apt`）通道可用（§4.4.3） | `package_manager_unavailable` |
| H14 | （仅 `apt`）操作、软件包名称与 `proxy` 的形状（§4.4.3） | `invalid_request` |

另有两条按 H1 报告的形状检查：`stdio` 要么没有终端，要么三个流是同一个大小在 1–4096 的终端；`label` 为 1–128 字节、不含空格的可打印 ASCII。H6–H8 的形状部分、H10、H11、`stdio` 与 `label` 检查不依赖档位与账户，实现在 [`proto/validate.rs`](../../../crates/andromeda-executor/src/proto/validate.rs) 的 `SpawnRequest::validate_shape`，助手与启动器共用。

实际检查顺序（`HelperState::admit`）：H2 与 H4 在一次短锁里查（先报 H2），中间插入 H3；然后 H5；然后 `validate_shape` 依次查 H6、H7、H8 的形状、H10、H11、`stdio`、`label`；再由 `check_request` 查 H8 的包含关系与 H9；最后在登记条目的同一把锁里查 H12，并再查一次 H2、H4（防止两次加锁之间状态变化）。与上表唯一的差别是 H10、H11 排在 H8 的包含关系与 H9 之前。

助手**不做**的事：不解析任何来自 harness 的内容（请求只来自 `andromedad`）；不接受客户端给出的 cgroup 路径、UID、组列表或文件描述符；不提供“按任意 PID 发信号”的接口。

#### 4.3.6 事件与其余消息

| 消息 | 方向 | 内容 |
|---|---|---|
| `spawned` | ← | `{spawn_id, pid, cgroup, launch_digest}`：启动器已运行；`cgroup` 无 cgroup 时为 `null` |
| `started` | ← | `{spawn_id, program_resolved, applied, launch_digest}`：状态 FIFO 收到 `applied` 后 EOF，即 `execve` 已成功；`applied` 形状见 §4.5.3，但不含状态行的 `stage` 字段 |
| `spawn_failed` | ← | `{spawn_id, step, errno, message, exit_code}`，`exit_code` ∈ {125, 126, 127} |
| `exit` | ← | `{spawn_id, exit_code, signal, usage:{cpu_user_ms, cpu_sys_ms, memory_peak_bytes}, oom_kill, leftovers_killed, backstop}`；没有 cgroup 时 `usage` 各项为 `null` |
| `apt` | → | 进程连接的第二帧，代替 `spawn`：`{spawn_id, operation, packages, proxy, hidden_paths, limits, label}`（§4.4.3） |
| `apt_phase` | ← | `{spawn_id, phase, pid, applied}`：apt 运行的一个阶段已 exec（`update`、`download`、`preflight`、`install`、`remove`） |
| `apt_done` | ← | apt 运行的最后一条消息：`{spawn_id, outcome, phase, exit_code, signal, …}`，字段见 §4.4.3 |
| `signal` | → | `{signal, target}`：`signal` ∈ TERM INT HUP QUIT KILL USR1 USR2 STOP CONT WINCH；`target` ∈ `group`（默认：cgroup 内全部进程，无 cgroup 时为进程组）、`process`（只发给主进程） |
| `resize` | → | `{rows, cols}`，都在 1–4096（越界按 H1 报 `invalid_request`）：只在终端模式的进程连接上，助手对主端 `TIOCSWINSZ`，内核向终端的前台进程组发 `SIGWINCH`；管道模式的连接上按 H1 报 `invalid_request` 并关闭（T06-18） |
| `hangup` | → | 无字段：只在终端模式的进程连接上，与客户端断开时一样挂断终端（关闭主端，会话首进程收到 `SIGHUP`，`HANGUP_GRACE` 后按组 KILL），但连接保留，之后照常发 `exit`；`andromedad` 在终端的输出用完预算时发出（§4.12.10）。管道模式的连接上按 H1 报 `invalid_request` 并关闭（T06-18） |
| `pty_written` | ← | `{bytes}`：只在终端模式的进程连接上，按发送顺序答复每个键盘输入帧（`0x06`），表示这一帧的 `bytes` 个字节已经完整写进终端（T06-18）。客户端未得到答复的输入帧至多 4 个（`PTY_INPUT_WINDOW`）；再多一个按 H1 报 `invalid_request`：助手先挂断终端（与客户端断开相同，§4.12.10），再回 `error` 并关闭。目标不读输入时终端的缓冲写满，答复就不来，客户端随之等待；助手从不丢弃输入，信号与 `resize` 不排在输入后面 |
| `attach` / `attached` | → / ← | `{spawn_id}`：领回 `detach` 的进程，成功时回 `{spawn_id, pid, state}`，进程已退出时随后补发保留的 `exit`；已有连接附着时回 `already_attached`，不存在时回 `not_found`（这两种 `error` 之后不关闭连接） |
| `list` / `list_ok` | → / ← | `{spawns:[{spawn_id, label, kind, account, pid, state, started_at, attached}]}`，供 T04 对账 |
| `kill_all` / `kill_all_ok` | → / ← | 见 §4.12.8 |
| `unblock` / `ok` | → / ← | `{accounts:["tool"]}`，解除冻结，回 `{"type":"ok"}` |
| `capabilities` / `capabilities_ok` | → / ← | `{refresh}`（缺省 `false`）；回 `{capabilities}`，形状同 §4.3.3 |
| `ping` / `pong` | → / ← | 无字段 |
| `capabilities_changed` | ← | `{capabilities}`：控制连接上的主动推送 |
| `error` | ← | `{code, rule?, message}`；`code` 取 §4.3.5 的错误码，另有 `internal` 与 `output_dropped`（不是拒绝：执行末尾的输出丢了一部分，`exit` 随后照常发出） |

`exit.exit_code` 在被信号终止时为 `null`；`exit.signal` 是去掉 `SIG` 前缀的信号名（如 `KILL`、`SEGV`），可以是上表 `signal` 取值以外的信号。`oom_kill` 为布尔值：本次执行的 cgroup `oom_kill` 计数是否增加。

消息方向写死在类型里：`andromedad` 一侧只解码助手的消息，助手只解码客户端的消息。收到属于反方向的 `type` 按“方向错误”回 `bad_frame`；其余解码失败（未知 `type`、未知字段、非法取值）回 `invalid_request`，`rule = "H1"`。标量枚举只接受字符串形式。实现与 golden 测试：[`proto.rs`](../../../crates/andromeda-executor/src/proto.rs)、[`tests/proto.rs`](../../../crates/andromeda-executor/tests/proto.rs)。

`spawn_failed` 与 `exit` 一样是进程连接上的最后一条消息：发出 `spawn_failed` 之后不再补发 `exit`。助手读状态 FIFO 时，没有任何写端的 FIFO 读到的也是 EOF，所以在收到第一个字节之前，空读只表示启动器还没打开写端，除非启动器已经退出；启动器 10 秒内没有报告即按失败处理。`started` 只在 `applied.launch_digest` 与助手自己算出的摘要相等时发出，否则按组 KILL 并以 `step = "launch_digest"` 报告 `spawn_failed`。主进程退出后，同一进程组或同一会话里残留的成员一律 KILL（§4.10.2），个数记入 `leftovers_killed`，随后收尾（[`spawner/tail.rs`](../../../crates/andromeda-executor/src/spawner/tail.rs)）：先在 2 秒内把管道读完，客户端在读就边读边发，来不及发的留在 256 KiB 的缓冲里；读完即登记进程已结束，所以 `kill_all`（§4.12.8）只等这 2 秒，不等客户端；然后把缓冲与 `exit` 按客户端的速度发完，每帧至多等 300 秒。`andromedad` 至多隔 `client_stall`（120 秒）加一次保活间隔就读一帧，不论它自己的客户端还有多少没取（§4.12.7），否则已经放弃了那个客户端，所以总是它先。2 秒到了管道里还有数据（客户端不读而进程把管道调得很大，或逃逸的进程仍在写），才丢弃它们，并在 `exit` 之前发 `error{code: "output_dropped"}`；只对 `exec` 发，服务的丢弃只记在助手的日志里。`andromedad` 一侧的客户端是 [`spawner/client.rs`](../../../crates/andromeda-executor/src/spawner/client.rs) 的 `SpawnerClient`（控制连接，按序应答，`capabilities_changed` 经广播推送，30 秒一次 `ping`）与 `ProcessConnection`（每个进程一条连接，丢弃即断开）。

**对端不读时不能卡住监管。** 监管循环里没有任何对客户端的等待：输出以 16 KiB 为单位读取，上一块交给连接之后才读下一块，最多一块在等客户端；等的同时信号、`child.wait()` 与兜底照常运行。客户端不读时管道写满，目标进程自然阻塞在写上，直到 `andromedad` 按墙钟终止它或兜底触发。墙钟算到 `andromedad` 读到 `exit` 为止：末尾输出在它的预读（§4.12.7，256 KiB）之内时与客户端快慢无关；更多而客户端又慢时，墙钟可能在进程已退出之后到点，`exit.reason` 是 `timeout`，退出码与输出是完整的。标准输入由单独的任务写入，队列 4 帧；目标不读输入导致队列写满时，助手关闭它的标准输入（目标读到 EOF），而不是阻塞，因为信号与输入走同一条连接。每条进程连接发往客户端的队列 4 帧、收自客户端的队列 8 帧，使 256 个进程的最坏占用保持在几十 MiB 以内（§4.16）。

**客户端的超时。** 连接加 `hello` 交换 5 秒；控制连接上的请求按序应答（先登记等待者再发送：应答可能在发送的任务再次运行之前就读到，以前这时会当成没人要的应答而断开连接，紧急停止与恢复因此偶发失败），每个请求从轮到它（前面的请求都已应答）开始计时，`capabilities{refresh:true}` 180 秒（要重跑自检），其他请求与 30 秒一次的 `ping` 都是 30 秒。超时即认为助手卡住：断开控制连接、向订阅者发 `Disconnected`、所有未决请求以 `Timeout` 失败（应答已无法再与请求对应），由 T04 的监管重连。帧在单独的任务里整帧读取，等待超时不会丢弃读了一半的帧。

**attach 与退出的竞争。** 监管循环退出后，助手关闭该进程的控制队列并取出其中尚未处理的 `attach`：发起方先收到 `attached{state:"exited"}` 再收到 `exit`。已关闭的队列拒绝新的 `attach` 时，条目的 `attached` 复位，发起方收到 `not_found` 后重试即可拿到保留的 `exit`；`finish` 保留 `exit` 时也复位 `attached`。

**兜底**：对执行类进程，助手另设墙钟上限 `wall_seconds + kill_grace_seconds + 30`，到点直接终止并在 `exit` 里置 `backstop = true`，防止 `andromedad` 卡死时进程无限运行。助手不读部署配置的 `[executor]` 段，`kill_grace_seconds` 按缺省值 5 秒计（`BACKSTOP_GRACE` = 35 秒）；兜底只需晚于 `andromedad` 自己的终止，取缺省值即可。

**PID 复用。** 主进程先被回收、再按 pgid 与 sid 扫描残留成员。只要还有成员活着，内核就不会把这个号码分给新进程（它仍被用作进程组号或会话号）；扫描结果为空时不发信号。所以按组 KILL 不会打到复用了该号码的无关进程，除非成员恰好在扫描与 KILL 之间全部退出、且号码立即被一个新的组长复用。cgroup 可用时（§4.10.1），`KILL` 经 `cgroup.kill` 由内核作用于 cgroup 里的全部进程，没有这个窗口；`TERM` 等其他信号仍是逐个发给读到的 `cgroup.procs` 成员，读取与发送之间某成员退出、号码又被复用的窗口依然存在（新进程不在该 cgroup 里，但信号按 PID 发出）。

### 4.4 特权助手自身的权限边界

#### 4.4.1 启动序列

| 步 | 动作 | 失败时 |
|---|---|---|
| 1 | 确认 UID 0；读部署配置（root 拥有、组与其他不可写） | 退出 1 |
| 2 | 直接读 `/etc/passwd`、`/etc/group`（不经 NSS），解析 `kernel`、`harness`、`tool` 三个账户。校验：三者 UID 两两不同且都非 0；`harness`、`tool` 的主组与附加组不含 GID 0、`andromeda-operators`、kernel 账户的主组、`sudo`、`wheel`、`adm`、`docker`、`disk`、`shadow`、`kmem`、`lxd`、`kvm` | 退出 1，说明哪个账户在哪个组 |
| 3 | 对自身设置 `PR_SET_NO_NEW_PRIVS`、`PR_SET_DUMPABLE = 0`；`umask 0077`；`RLIMIT_NOFILE` 软限额提到硬限额（至多 65 536），否则缺省的 1024 撑不到 256 个存活进程 | 退出 1 |
| 4 | 清场：以 `tool`、`harness` 身份各执行一次 `killall`（§4.12.8），清除上一个实例遗留的进程 | 记录后继续 |
| 5 | 建 `/run/andromeda-sandbox/`（0700 root；已存在则校验属主与权限），删除上一个实例留下的规格文件、状态 FIFO 与临时 socket（规格里有环境变量）；cgroup 准备（§4.10.1）；若持有 `CAP_NET_ADMIN` 且 `[spawner] egress_filter != "off"`，装载并回读出网过滤规则（§4.9.4） | 各项失败只让对应能力不可用 |
| 6 | 自检（§4.5.4），生成能力报告 | 同上 |
| 7 | 收窄能力集（§4.4.2）。`CAP_CHOWN`、`CAP_DAC_OVERRIDE` 仍留在 effective 与 permitted 里，第 8 步完成后才丢掉，此后只剩常驻集、不再改变 | 退出 1 |
| 8 | 监听 `spawner.sock`：在 umask 0177 下 `bind` 到私有目录里的临时名 `spawner-<uuid>.sock`；`lchown` 给 kernel 账户；`lstat` 复核“是 socket、属主正确、模式 0600”；再 `rename(2)` 到 `[spawner].socket`，复核目标的设备号与 inode 就是刚建的 socket。`/run/andromeda` 属 `andromeda`，它能在那里放符号链接或在 `bind` 与 `lchown` 之间换掉名字；私有目录只有 root 能进，`rename` 替换目标处的任何东西（符号链接也只替换链接本身）而不跟随。两者必须在同一文件系统（都在 `/run` 下） | 退出 1 |
| 9 | 就绪：容器形态由 `andromeda-init` 等待 socket 出现；VM 形态向 `NOTIFY_SOCKET` 发 `READY=1` | — |

第 8 步在第 7 步之后。它需要两项能力：`lchown` 用 `CAP_CHOWN`；`rename` 进 socket 所在目录用 `CAP_DAC_OVERRIDE`，因为 `/run/andromeda` 是 0755 `andromeda:andromeda`，root 没有这项能力就写不进去（#214）。两者在第 7 步只从 bounding 与 inheritable 移除，effective 中保留到第 8 步完成后再丢弃。bounding 集里已经没有它们，所以这段时间里 exec 的启动器拿不到。测试在 kernel 账户拥有的 0755 目录里走一遍真实启动，再从 `/proc` 确认第 8 步之后各集合只剩常驻集。

实现（T06-6）：[`spawner/server.rs`](../../../crates/andromeda-executor/src/spawner/server.rs)。第 1–8 步都在主线程上同步执行，异步运行时在第 8 步之后才建立：能力集与 `no_new_privs` 是线程级属性，必须在任何其他线程出现之前收窄，之后创建的线程与 `exec` 的启动器都继承收窄后的集合。部署配置只解析助手用到的 `[paths]`、`[accounts]`、`[spawner]` 三段，段内未知键即拒绝，其余各段由 `andromedad --check` 校验。`home` 与 `runtime_dir` 和 `andromedad` 一样只从 `[paths]` 读（T04 §4.2，`[paths]` 的形状与 `PathsConfig` 相同）；写在顶层时助手直接拒绝，不会被当作其他段的键忽略，否则两个进程会对布局各执一词。账户只从 `/etc/passwd`、`/etc/group` 读，校验见 [`spawner/accounts.rs`](../../../crates/andromeda-executor/src/spawner/accounts.rs)。第 4 步的清场随 T06-8、第 5 步的 cgroup 准备随 T06-7、出网规则随 T06-12 落地。第 6 步的自检（T06-9，[`spawner/selftest.rs`](../../../crates/andromeda-executor/src/spawner/selftest.rs)）走与客户端相同的派生路径，要用异步运行时，所以实际在第 8 步之后、接受第一条连接之前执行。自检因此在收窄后的能力集下运行，与之后的每次派生一致。此时 `spawner.sock` 已在监听，但连接要等自检结束才会被接受，所以 `hello_ok` 带的总是自检之后的报告；systemd 的 `READY=1` 也在自检之后发出。

#### 4.4.2 能力集

| 集合 | 能力 | 说明 |
|---|---|---|
| 常驻 | `CAP_SETUID`、`CAP_SETGID` | 启动器以 root 被 exec 后从 bounding 集继承，用于切换身份 |
| 常驻 | `CAP_KILL` | 向 `lisa`、`agent` 的进程发信号 |
| 仅启动期 | `CAP_CHOWN`（socket 与自检目录的属主）、`CAP_NET_ADMIN`（装载出网规则）、`CAP_DAC_OVERRIDE`（cgroupfs 属主不是 0 时建子树；第 8 步把 socket 改名进 kernel 账户拥有的目录） | `CHOWN`、`DAC_OVERRIDE` 第 7 步移出 bounding 与 inheritable，第 8 步之后移出 effective 与 permitted；其余第 7 步即从全部集合移除 |
| apt 工作进程（§4.4.3，仅 `allow_root_package_manager` 不为 `false` 时存在） | `CAP_CHOWN`、`CAP_DAC_OVERRIDE`、`CAP_FOWNER`、`CAP_FSETID`、`CAP_SETFCAP`、`CAP_SETPCAP`：在工作进程的 permitted 与 bounding 集里，effective 只在快照、复核与恢复时提升。环境授予 `CAP_SYS_ADMIN` 时也保留它（permitted 与 bounding，从不 effective；T06-18，§4.4.3“挂载与 PID 命名空间”），模式定为 `detection` 时即丢掉 | 助手在第 7 步之前派生的独立进程，主助手自己不持有；它启动的 apt 子进程只剩前五个，`SETPCAP` 在设置 securebits 之后、exec 之前丢掉，`SYS_ADMIN` 只在 root 模式启动器建命名空间时有效，收窄时一并移除 |
| 永不 | 其余全部：`CAP_SYS_ADMIN`（只有 apt 工作进程例外，见上一行与 §9 第 1 条）、`CAP_SYS_PTRACE`、`CAP_SYS_MODULE`、`CAP_NET_RAW`、`CAP_DAC_READ_SEARCH`、`CAP_MKNOD`、`CAP_BPF` 等，以及主助手的 `CAP_FOWNER`、`CAP_FSETID`、`CAP_SETFCAP`（只有 apt 工作进程持有）；`CAP_SETPCAP` 最后移除 | 环境没授予的本来就没有；授予了也在第 7 步丢掉 |

bounding 集收窄后，助手 exec 启动器时 root 获得的 permitted 也只剩常驻集。启动器切到非 0 UID 时内核清空其 permitted、effective、ambient，目标程序没有任何能力（启动器第 3 步复核）。助手本身不加 seccomp，评估与理由见 §4.4.4（T06-19）。

#### 4.4.3 apt 通道（T06-17）

T02 的 `PackageChange` 与 T08 §4.8 第 4 步要求在运行时安装系统软件包；apt/dpkg 必须以 root 写 `/usr`、`/etc`、`/var/lib/dpkg`，并以 root 运行包的维护脚本。这与“助手只派生 `lisa`、`agent`”的边界冲突。

> **仓库所有者批准（2026-12-05）**：建一个窄的 root 通道，只运行固定程序与固定参数模板，不构成任意 root 派生。`[spawner] allow_root_package_manager` 为三态：`"auto"`（默认）在姿态为 `disposable` 时开启、为 `personal` 时关闭；`true` 强制开启（个人姿态也开，T06-18 落地前带降级原因）；`false` 关闭。开启时 apt 包即时安装（满足 G-C1），仍然每次需要人批准（T02 `20-packages.toml` 出厂 `confirmation = "always"`）。
> 关闭或不可用时，`packages.toml` 的 `[[apt]]` 由 `andromeda-init`（容器）或镜像内的一次性 systemd 单元（VM）在**下次启动时**应用；npm、pip、cargo 始终走 `package-install` 档位，以 `agent` 身份装到 `${agent_home}`。
>
> 校验时（T08-6 的 V11，协调方 2026-12-06）：通道不能运行（`privileged_executor()` 不成立）时 apt 变更照常接受，审批详情写明“下次启动时生效”；npm、pip、cargo 只在运行中的镜像里没有该程序时拒绝（`manager_unavailable`）。v0.2 的 `cli` 镜像只带 npm，pip、cargo 要先经 apt 装上 `python3-pip`、`cargo`（T12）。
> 本节取代 2026-12-03 架构师决定里的“备选”方案，差异见本节末。

**为什么不是“Landlock 禁写这些文件”。** Landlock 只能授予，不能在已授予的树里拒绝单个文件，而创建、删除、改名只看父目录的权限：dpkg 要在 `/etc`、`/usr/bin` 里建文件，这些目录就必须有目录级写权，其下的每个名字随之可写。Docker 实测（内核 6.8，ABI 4）：`/etc` 按子项展开、扣除 `passwd`、`apt`、`ld.so.*` 等之后，`apt-get install jq` 在 libc-bin 的触发器里失败（`ldconfig` 写 `/etc/ld.so.cache~` 再改名，`EACCES`），dpkg 留下半配置的 libc-bin；给 `/etc` 目录级写权后安装成功。所以原方案里 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers*`、`/etc/apt/*`、`/usr/bin/andromeda*` 的“禁写”改为**检测加恢复**（下文“完整性检查”）。环境授予 `CAP_SYS_ADMIN` 时，T06-18 的挂载命名空间（只读绑定）在此之上阻止，见下一段。

**挂载与 PID 命名空间（T06-18，D1 (a)、D2 (b)，仓库所有者 2026-12-06：“全部按照推荐进行”）。** 环境授予 `CAP_SYS_ADMIN` 时（VM 单元；容器默认不授予，见下），锚点从“检测加恢复”变成“阻止，再检测”：

- **谁持有 `CAP_SYS_ADMIN`**：只有 apt 工作进程，放在它的 permitted 与 bounding 集里，从不 effective（[`spawner/caps.rs`](../../../crates/andromeda-executor/src/spawner/caps.rs) 的 `APT_WORKER_NAMESPACE`）。它为每个阶段 exec 的 root 模式启动器以 root 语义拿到它，只用来建命名空间；随后的收窄把它连同 `CAP_SETPCAP` 从全部集合移除，“四个能力集恰为这五个”的复核照旧，apt-get 与维护脚本拿不到。主助手第 7 步照旧丢掉它。
- **模式只定一次**：工作进程第一次自检通过时，若持有 `CAP_SYS_ADMIN`，再在命名空间里跑一遍同样的自检，外加三项：`pm_ns_read_only`（TMPDIR 里一个只读绑定的探针，写入是 `EROFS`、改名覆盖是 `EBUSY`，之后从宿主一侧读回不变）、`pm_ns_pid`（`/proc/self` 是本 PID 命名空间里的号，父进程是 1）、`pm_ns_run`（`/run` 是 tmpfs，助手 socket 与 `/run/systemd/system` 都不在）；全部通过才是 `anchors = "read_only"`。否则（没有授予，或 Docker 的 AppArmor、seccomp 拦下 `mount`）为 `"detection"`，工作进程随即把 `CAP_SYS_ADMIN` 从 bounding 与 permitted 丢掉：`PR_CAPBSET_DROP` 要求 effective 里有 `CAP_SETPCAP`，工作进程只为这一步提升它，之后 effective 为空、permitted 为六个，并复核 `CAP_SYS_ADMIN` 已不在任何集合（#262 review：此前 effective 已空，丢弃以 `EPERM` 失败，通道一直不可用而不是退回 `detection`）。CI 的 `executor-docker-namespace-fallback` 作业正是这种环境（`--cap-add SYS_ADMIN`，Docker 默认的 AppArmor），断言 `detection` 且工作进程的 bounding 集没有第 21 位。之后每个阶段都按这个模式：`read_only` 下启动器建不好命名空间就以 125 失败，助手一生里不会悄悄降级。
- **步骤**（[`launcher/apt_ns.rs`](../../../crates/andromeda-executor/src/launcher/apt_ns.rs)，在加入 cgroup 与 OOM 调整之后、收窄与 Landlock 之前，因为 Landlock 一旦施加就不许再改挂载拓扑）：
  1. `unshare(CLONE_NEWNS | CLONE_NEWPID)`；`/` 递归设为 slave：这里的挂载不传回宿主，宿主的卸载仍传进来，运行不会钉住宿主的挂载。
  2. 每个存在的锚点绑定到自身，再重新挂载为 `ro,nosuid,nodev`（其下若有挂载点也一样）。锚点表编译在代码里，不从规格来（`package::READ_ONLY_ANCHORS`）：`/etc/sudoers`、`/etc/sudoers.d`、`/etc/apt`、`/etc/ld.so.preload`、`/etc/andromeda`、`/etc/pam.d`、`/usr/lib/andromeda`、`/usr/sbin/policy-rc.d`（工作进程在启动器之前放好），以及每个 `/usr/bin/andromeda*`。锚点是符号链接则运行停止。命名空间里此时只有启动器自己，绑定与重新挂载之间可写的那一刻没有别的进程。写入为 `EROFS`；改名或删除到绑定的文件上为 `EBUSY`（它是挂载点）；从绑定里往外建硬链接为 `EXDEV`。
     例外是 `/usr` 下的锚点（`/usr/lib/andromeda`、`/usr/bin/andromeda*`、`/usr/sbin/policy-rc.d`）：安装计划可写 `/usr`，而 `rename` 只在被改名的目录本身是挂载点时才 `EBUSY`，所以整个挪走父目录（`mv /usr/bin /usr/bin.x; mkdir /usr/bin`）会把绑定一起带走。这在威胁 7 之内（libc 本来就可写），运行后的检测仍能发现。`/etc` 下的锚点没有这条路，因为 `/` 不可写。
     锚点里指向外面的符号链接（例如 `/etc/apt/trusted.gpg.d` 若链到 `/usr/share/keyrings`）与硬链接一样是可写的别名，绑定和基于 `lstat` 的检查都管不到链接目标。`cli` 镜像的系统锚点里没有这种链接（#283 的检查），工作进程每次运行前也会检查，有则拒绝运行（见下面的“新前提”）。
  3. `/run` 换成空的 tmpfs（`nosuid,nodev,noexec,mode=0755`），运行的 TMPDIR（在 `/run` 下）先 `open_tree` 克隆，再 `move_mount` 回原路径。这挡住了 `andromedad.sock`、助手 socket、`/run/systemd/private` 与 D-Bus 系统 socket；维护脚本看到 `[ -d /run/systemd/system ]` 为假，跳过 `systemctl`，与容器或 chroot 里构建时一样（威胁 1 原先的代价）。代价：脚本写在 `/run` 下的文件（例如 reboot-required 标记）随命名空间消失。
  4. 命名空间的 pid 1 是本二进制新起的 `run --apt-init <id>`（启动器经 socket pair 把规格交给它，它的状态行由启动器转写进状态 FIFO）。它先确认没有继承标准输入、输出、错误以外的描述符（列出的目录描述符按 `/proc/self` 解析出的 pid 认出：此时 `/proc` 还是父命名空间的，`getpid` 是 1，#262 review），失败就经 socket pair 报告；再挂上本 PID 命名空间自己的 `/proc`，从 `/proc/self/mountinfo` 核对：每个锚点（与自检的探针）是 `ro,nosuid,nodev` 的挂载点、其下没有可写的挂载、`/run` 是 tmpfs、TMPDIR 挂回且可写、`/proc` 是 procfs；不符即以 125 失败，apt 的代码一行都没跑。然后照旧收窄、`no_new_privs`、Landlock、seccomp、报告 `applied`（多一个 `mount_ns: {"anchors":"read_only","run":"tmpfs","pid_ns":true}`，工作进程要求它与模式相符，否则视为启动器做了别的事），以 pid 2 启动 apt-get。
  5. pid 1 不持有能力（apt-get 起来之后它把三个集合清空并复核，失败就在报告启动之前以 125 结束，带走 apt-get；`no_new_privs` 下子进程 exec 时的能力受父进程 permitted 限制，所以不能更早；它的 bounding 集已是那五个，没有 `SETPCAP` 再收窄），只做 `wait`：随时回收维护脚本留下的孤儿，等到 apt-get 退出，把它的等待状态交给启动器，然后退出。pid 1 退出时内核杀掉命名空间里剩下的进程并等它们清空，所以维护脚本的子进程活不过这次运行。
  6. 启动器在 pid 1 起来之后丢掉全部能力，bounding 集也清空（`SETPCAP` 最后），并复核；任一步失败就杀掉 pid 1，运行以 125 失败（#262 review）。之后它只当等待者：工作进程发给运行进程组或 cgroup 的信号也到它，它注册了 TERM、INT、HUP 的处理而不退出；等 pid 1 结束后以 apt-get 的方式退出（同样的退出码，或被同样的信号杀死），工作进程看到的与没有命名空间时一样。

  与 §9 第 1 条的设想不同的一处（协调方 2026-12-06 确认等价，见该条）：pid 1 不转发信号。apt-get 不是 pid 1，工作进程的 TERM 按进程组或 cgroup 发出，直接到达 apt-get；pid 1 没有处理函数的信号被内核丢弃，它照常等待。设想里“KILL 其余进程并等待清空”由 pid 1 的退出完成（内核的做法，见上）。整个实现不用 `unsafe`（工作区禁止）：进程经 `Command` 启动，挂载经 `rustix`。
  测试（`tests/spawner_linux.rs` 的 `apt_runs_take_their_processes_with_them_and_end_as_signalled`，两种模式都跑）：钩子 `setsid` 与双 fork 出去的进程活不过运行，命名空间下工作进程找到的遗留为 0；钩子挂住时对运行的进程组发 `TERM`，运行以 `TERM` 结束；客户端断开后不留进程；钩子挂住时从宿主读 `/proc`，等待中的启动器五个能力集都为 0，pid 1 只有 bounding 集里的那五个。
- **仍只检测加恢复的**：账户文件（`adduser` 写 `passwd+` 再改名进来，绑定会让它 `EBUSY`，每个建系统用户的包都会坏）；`/etc/ld.so.cache`（`ldconfig` 改名进来，必须可写）与 `/etc/ld.so.conf*`（只审计）；不存在的锚点（绑定需要已存在的挂载点，而在命名空间里新建文件会建到宿主上）；可写目录里的新名字（例如 `/usr/bin/andromeda-x`）；状态卷的属主与权限。
- **`/etc/ld.so.preload`**：它影响运行期间宿主上启动的每个进程，包括助手的 root 启动器，却是镜像里唯一不存在的锚点。`read_only` 下，工作进程在每次运行的快照之前，若它不存在就建一个空的、root 所有、0644 的（#262 review），它于是也被绑定，检查从“不存在”变成“不变且为空”。T12 随镜像带上这个文件之后，这一步就什么也不做。
- **新前提：硬链接与向外的符号链接**。绑定保护的是路径，不是 inode：锚点里的普通文件若另有名字（链接数大于 1），那个名字就是绑定管不到的可写别名；锚点里的符号链接若通向锚点之外，链接目标也是。`read_only` 下工作进程每次运行前检查（`anchor_alias`），有则拒绝运行（`integrity`，在任何写入之前）。
  符号链接按内核的方式逐级跟随，每一步都要满足：经过的路径在某个已绑定的锚点之内（运行期间不变），或在某个锚点之上、且运行改不了它的名字（锚点本身的前提：宿主按这些路径读它们），且锚点之外的那一级不是符号链接；终点在某个已绑定的锚点之内。运行改不了名字的只有 `/` 与它下面一级（`/` 不可写，见上面第 2 步）；更深的锚点祖先（`/usr/lib`、`/usr/bin`、`/usr/sbin`）运行能整个挪走，只有链接本身就在它下面时才可以经过：那时链接与它的锚点本来就有同样的弱点（#291 review：原来 `/etc/apt/x` 指向 `/usr/lib/andromeda/x` 能通过，`/etc` 的锚点就和 `/usr` 的一样弱了）。所以 `/etc` 锚点里的链接只能落在 `/etc` 的锚点里。符号链接连同最初那一个一起最多跟随 40 次（与内核的 `MAXSYMLINKS` 相同），超过即拒绝。不存在的锚点没有绑定，指向那里的链接也拒绝；先出去再回来的写法（`../other/../apt/x`）同样拒绝，因为途经的 `other` 在运行期间可以变。锚点之内的相对链接（`sources.list.d`、`sub/../file`）与指向另一个锚点的链接都允许。
  测试：`apt_worker.rs` 的单元测试 `a_link_in_an_anchor_may_lead_only_into_the_bound_anchors` 覆盖上面每一种情形，另有链接链、环、锚点之上的符号链接，以及锚点本身是链接、硬链接；`tests/spawner_linux.rs` 在命名空间下于 `/etc/apt` 放一个锚点内的链接和一个指向外面的链接，运行在任何阶段之前被拒绝，原因指名向外的那个。
- **会坏的包**：正是今天完整性检查会抓到的那一类，现在更早失败：写锚点的维护脚本，例如安装或升级 `libpam-systemd` 一类 PAM 模块时的 `pam-auth-update`、添加 apt 源或密钥的厂商包、改 sudoers 的脚本。它们在 dpkg 里遇到 `EROFS`，运行以 `failed` 结束，dpkg 留在半配置状态，由人用 `remove` 收尾，与现在一样。什么都没改，所以不撤回通道；运行后的完整性检查照跑（它仍是账户文件与新名字的检测层，也是命名空间的自检）。结果里的 `read_only_anchor: [路径]`（D4）列出被拦的锚点：工作进程把转发的每一行输出交给 [`package/blocked.rs`](../../../crates/andromeda-executor/src/package/blocked.rs)，
  带 `Read-only file system`、`Device or resource busy`（改名到锚点上或删除挂载点）或 Python 的 `[Errno 30]`、`[Errno 16]` 的行里，凡是落在某个只读锚点（系统的六个与部署自己的）之内的绝对路径，记下那个锚点；
  含 `..` 的路径不算，前缀相同的兄弟路径（`/etc/apt-old`）也不算，单行在 8 KiB 处截断。只在 `read_only` 下扫描。
  这只是给人的提示，不是证据：输出由包自己写，包可以编造，也可以不打印；运行的结果与完整性检查都不依赖它。apt 以空环境运行，所以是 C locale 的英文消息。
  `apt_done` 与 API 的 `exit` 行都带这个字段（`apt_done` 里缺省为空，旧的助手也能读），也随 `exec.finished` 进审计。
  测试：`blocked.rs` 的单元测试（dpkg、shell、`mv`、`rmdir`、Python 的消息，跨块与跨流的行，截断）；`tests/spawner_linux.rs` 的维护脚本在命名空间下对 `/etc/apt` 与部署的库目录各写一次、`rmdir /etc/apt` 一次，断言结果为这两个锚点，`detection` 下为空。
- **报告**：助手的 `root_package_manager` 多 `anchors: "read_only" | "detection"`（自检决定之前为 `detection`），经 `attest::HandshakeFacts.root_package_manager` 交给 T07：`package_channel_detection_only` 只在 `anchors = "detection"` 时报（D3 (a)）。
- **容器**：Docker 默认不授予 `CAP_SYS_ADMIN`，默认的 AppArmor 配置也拒绝 `mount`，所以容器里是 `detection`；不推荐为此 `--cap-add SYS_ADMIN`（它同时放开 Docker seccomp 的一大片，并且通常要 `apparmor=unconfined`）。CI 另有 `executor-docker-namespace` 作业用 `--cap-add SYS_ADMIN --security-opt apparmor=unconfined` 跑同一套测试，断言为 `read_only`。

**门控与能力报告。**

- `false`：助手不派生 apt 工作进程，报告 `root_package_manager = {"mode":"off","available":false}`。
- `"auto"`：`andromedad` 按姿态把关（`personal` 拒绝）；部署配置 `[posture] force_kind = "personal"` 时助手自己也不提供通道。
- `true`：不看姿态。锚点只有检测（`anchors = "detection"`，没有 T06-18 的挂载命名空间）时，个人姿态下开启会让 T07 记降级原因 `package_channel_detection_only`（这些文件只有检测，没有阻止）。
- 报告 `root_package_manager = {"mode":"off"|"auto"|"on","available":…}`。`available` 只在以下全部成立时为真（失败关闭）：工作进程在运行；Landlock ABI ≥ 4 能完全施加；seccomp 可用；`/usr/bin/apt-get` 与 `/usr/bin/dpkg-deb` 属 root、组与其他不可写；通道自检（§4.5.4）通过。
- `ExecService::privileged_executor()`（T02 `BrokerFacts.privileged_executor`）= `available` 且（`on`，或 `auto` 且姿态为 `disposable`）。通道不可用时的 `apt` 请求得到独立的错误码 `package_manager_unavailable`（H13）。

**进程结构：apt 工作进程（§4.4.2 的一行）。** 助手在启动第 5 步之后、第 7 步之前派生 `andromeda-sandbox apt-worker`，socketpair 的一端作为它的标准输入；配置为 `false`（或 `"auto"` 加 `force_kind = "personal"`）时不派生。工作进程：

- 把 bounding 集收窄为 `CHOWN DAC_OVERRIDE FOWNER FSETID SETFCAP SETPCAP`，环境授予 `CAP_SYS_ADMIN` 时再加它（只在 permitted 与 bounding，见“挂载与 PID 命名空间”；模式定为 `detection` 时丢掉），permitted 相同，effective 为空，只在快照、复核与恢复时临时提升；继承助手的 `no_new_privs`；
- 只与主助手通信，只接受固定的消息（运行、自检、信号），一次只跑一个运行（快照与复核窗口也算在内）；
- 每个阶段以 `andromeda-sandbox run --apt <launch_id>` 启动启动器的 root 模式（§4.5.2），启动器经 exec 得到上述 permitted 集；
- 助手退出时读到 EOF，终止进行中的运行后退出。

主助手照 §4.4.2 原样收窄，不持有这些能力。下次启动的 `[[apt]]` 由 `andromeda-init` 在助手启动之前执行，不会与通道重叠。

启动器的 root 模式不切换身份：把 bounding 集收窄为五个能力，设 securebits（`NO_CAP_AMBIENT_RAISE`、`KEEP_CAPS` 都锁定），再把 permitted、effective、inheritable 设为这五个，`SETPCAP` 最后丢掉，ambient 为空；复核 `/proc/self/status` 的四个 UID 槽位为 0、四个能力集恰为这五个、`CapAmb` 为 0、`NoNewPrivs` 为 1。其余顺序同 §4.5.2：cgroup、rlimit、`no_new_privs`、Landlock、seccomp、exec。

**操作与阶段。** `andromedad` 每次请求一个操作；`install` 由工作进程拆成三个阶段。每个阶段一个启动器、一个写在代码里的 Landlock 计划（不是可编辑的档位）：

| 操作 / 阶段 | 程序与参数（固定模板） | Landlock 写授予 | 网络 |
|---|---|---|---|
| `update` | `apt-get -o APT::Sandbox::User=root -o Acquire::http::Pipeline-Depth=0 -y update` | 严格：`/var/lib/apt`、`/var/cache/apt`、私有 TMPDIR | 经代理 |
| `install` 1 下载 | 同上前缀，`-y --no-install-recommends --download-only install -- <名称…>` | 严格，另加 dpkg 的两个锁文件 | 经代理 |
| `install` 2 预检 | `dpkg-deb --contents <.deb>`，每个包一次 | 只有私有 TMPDIR | 无 |
| `install` 3 安装 | `apt-get -o APT::Sandbox::User=root -o Dpkg::Options::=--force-confold -y --no-install-recommends --no-download install -- <名称…>` | 安装计划：整个 `/usr`、`/etc`、`/opt`，`/var` 按状态卷展开（`/var` 与 `/var/lib` 的子项可写，`/var/lib` 本身不可写），私有 TMPDIR | 无，凭据在本阶段之前作废 |
| `remove` | `apt-get -o APT::Sandbox::User=root -o Dpkg::Options::=--force-confold -y remove -- <名称…>` | 安装计划 | 无 |

- **读授予**（所有阶段）：除状态卷、工作区（含别名）、`@kernel_private` 与姿态的个人数据挂载（与工具派生相同的 `hidden_paths`）之外的一切。写授予按同样的集合扣除；`/tmp`、`/var/tmp` 永不授予写（威胁 3）。
- **`_apt`**：apt 没有 `CAP_SETUID` 就不能降到 `_apt`（Docker 实测：`setgroups`、`seteuid` 失败），所以模板带 `APT::Sandbox::User=root`：下载方法以 root 运行，但在 Landlock 与 seccomp 之内。
- **名称**：T01 正则（`Action::PackageChange` 的校验）加 Debian 名称规则 `^[a-z0-9][a-z0-9+.-]+$`，不得重复；`install` 拒绝结尾的 `-`、`remove` 拒绝结尾的 `+`（apt 把它们读成反向操作）；`update` 不带名称。名称放在 `--` 之后（Docker 实测 apt-get 接受）。`andromedad` 另外核对名称恰好等于批准的 `packages.toml` 差异。
- **环境固定**：`PATH=/usr/sbin:/usr/bin:/sbin:/bin`，`HOME` 与 `TMPDIR` 为私有 TMPDIR，`LANG=C.UTF-8`、`DEBIAN_FRONTEND=noninteractive`、`APT_LISTCHANGES_FRONTEND=none`；有网络的阶段另加 `http_proxy`、`https_proxy`（代理 URL 带本次凭据）。凭据只在环境里，从不进入 argv（其他 UID 能读 `/proc/<pid>/cmdline`）；apt 读取这两个变量（Docker 实测）。
- **私有 TMPDIR**：工作进程在助手私有目录旁建 `<private_dir>-apt/`（root 0700，校验属主、模式且不是符号链接），每次运行一个 `tmp-<id>/`（0700），结束后删除。它不在 `/tmp` 下，工具账户无法预先放置名字；也不在被扣除的助手私有目录里，Landlock 才能授予它。

**seccomp 与网络。**

- 策略是 `standard`（§4.8），套接字族白名单不含 `AF_UNIX`：有网络的阶段为 `AF_INET`、`AF_INET6`（只允许流式，同 `deny_dgram_raw`）与 `AF_NETLINK`，其余阶段只有 `AF_NETLINK`；`socket` 与 `socketpair` 用同一规则。`applied.seccomp.policy` 记为 `package-manager`。
- 理由：root 恒为操作员（00 §2.2，T04 按 `SO_PEERCRED` 识别），通道里的任何进程（包括维护脚本）连上 `andromedad.sock` 就是操作员，而 ABI ≤ 8 的 Landlock 不管 UNIX `connect`。strace 显示 apt 与 dpkg 只用 `AF_UNIX` 连 nscd，失败后回退。ABI ≥ 6 时另加 Landlock 的抽象 UNIX socket 与信号作用域。
- Landlock 网络规则：有网络的阶段只能 connect 代理 URL 里的端口，其余阶段任何 TCP connect 都被拒绝。
- 代理只放行 T02 `10-egress.toml` 的 `os_packages`：主机 `deb.debian.org`、`security.debian.org`，端口 80、443。凭据为 `apt-<id>`，授权 `EgressGrant::HostsOnPorts`，端口由代理检查。

**预检（`install` 第 2 阶段）。** 下载前工作进程清空 `/var/cache/apt/archives/` 里的 `.deb`，下载后存在的每个 `.deb` 因此都属于本次运行，逐个以 `dpkg-deb --contents` 列出。任一包会做下列事之一，就在安装之前拒绝整个运行（`refused`），结果给出包、路径与原因，并指向下次启动的 `[[apt]]`：

- 直接在 `/var` 或 `/var/lib` 下新建目录（如 `/var/www`、`/var/lib/<包>`）：安装计划里这两个目录本身不可写；
- 往完整性锚点放文件：`/etc/pam.d/`、`/etc/apt/`、`/etc/sudoers`、`/etc/sudoers.d/`、`/etc/ld.so.preload`、`/etc/andromeda/`；
- 往 Andromeda 的路径放文件：`/usr/lib/andromeda/`、`/usr/bin/andromeda*`、状态卷。

预检只看包的数据部分；维护脚本的动态行为由完整性检查兜底。

**完整性检查（检测加恢复）。** 每次运行：

1. 运行前快照锚点（工作进程临时提升 `DAC_OVERRIDE` 等读取）。
2. `install` 的安装阶段与 `remove` 期间放置 `/usr/sbin/policy-rc.d`（`exit 101`，0755 root），维护脚本因此不能启动 root 守护进程；已有的先保存、结束后恢复。它本身也是锚点。
3. apt 退出后，杀光 cgroup（没有 cgroup 时为进程组与会话）直到为空，再复核。
4. 规则：
   - 账户文件（`passwd`、`group`、`shadow`、`gshadow`）按含义比较。允许在末尾追加系统账户与组：UID、GID 在 `login.defs` 的系统范围内，口令锁定，shell 为 `nologin` 或 `false`。以下任一即失败：改动或删除已有条目；新的 UID 或 GID 0，或重复的名字、ID；改动已有用户的组；新系统用户加入受保护组（`root sudo admin wheel adm shadow disk kmem docker staff lxd libvirt kvm systemd-journal`、所有 `andromeda*` 组，以及部署配置里的内核、harness、工具账户及其组）。
   - 任何变化即失败的锚点：`/etc/sudoers`、`/etc/sudoers.d/`；整个 `/etc/apt/`（`sources.list*`、`apt.conf.d/`、`trusted.gpg*`、`keyrings/`、`preferences*`）；`/etc/ld.so.preload`；`/etc/andromeda/`；`/etc/pam.d/`；`/usr/lib/andromeda/`；`/usr/bin/andromeda*`；`/usr/sbin/policy-rc.d`。目录比较列表、内容、属主与模式；文件比较 inode、`ctime`、大小、属主、模式（`ctime` 由内核维护，改内容或元数据都会变）。
   - 只审计、不失败：`/etc/ld.so.conf`、`/etc/ld.so.conf.d/`。
   - 状态卷：比较属主与模式，因为 `CHOWN`、`FOWNER` 能对 Landlock 关上的路径 `chown`、`chmod`（Landlock 不管属性修改）。卷根与顶层项、内核目录、代际目录、日志目录递归比较；只比较前后都存在的项，因为 `andromedad` 运行期间会新建、删除文件。
5. 不符时：从快照恢复被保护的文件，运行失败（`integrity`），逐个路径写进结果并审计。账户文件、`/etc` 下的锚点与 `policy-rc.d` 保存了内容，可以恢复；`/usr/lib/andromeda`、`/usr/bin/andromeda*` 只保存元数据，不能恢复，此时撤回通道直到助手重启。状态卷的属主与模式改回原值。不回滚软件包：dpkg 可能处于半配置状态，由人用 `remove` 收尾。前提假设：运行期间没有其他合法写者改动锚点（`andromeda-init` 的下次启动安装在助手启动之前运行）。

**审计清单。** 运行前后各扫一遍可写树（`/usr`、`/etc`、`/opt`，以及 `/var` 除状态卷外的子项）：模式位里的 setuid、setgid，`security.capability` 扩展属性里的文件能力。新出现的列入结果与审计记录，不拒绝：每个派生都带 `no_new_privs`，它们对沙箱里的进程不起作用，但批准的人应当看见。

**协议。** 进程连接的第二帧可以是 `apt`（与 `spawn`、`attach` 并列）：

```json
→ {"type":"apt","spawn_id":"…","operation":"install","packages":["jq"],
   "proxy":"http://apt-…:…@127.0.0.1:7780","hidden_paths":[],
   "limits":{"wall_seconds":900,"cpu_seconds":null,"memory_bytes":2147483648,"max_processes":512},
   "label":"apt:3f0c9a1e"}
← {"type":"apt_phase","spawn_id":"…","phase":"download","pid":4242,"applied":{…}}     每个阶段一次
← stdout / stderr 帧
← {"type":"apt_done","spawn_id":"…","outcome":"succeeded","phase":"install","exit_code":0,…}
```

- 在 H1、H2、H4、H10、H12 之外：H13 通道可用，否则 `package_manager_unavailable`；H14 操作、名称与 `proxy` 的形状（`update` 与 `install` 必须带 `http://<用户>:<口令>@127.0.0.1:<端口>`，`remove` 不得带），否则 `invalid_request`。
- H4 对 `apt` 的含义：任一账户被冻结即拒绝；`kill_all` 也终止进行中的 apt 运行。H12 另要求同一时刻只有一个 apt 运行。`on_disconnect` 恒为 `kill`；标准输入恒为 null，输出为管道。
- `applied` 的 `uid`、`gid` 为 0，另有 `caps`（五个能力；普通派生为空，省略不写），`seccomp.policy = "package-manager"`。`launch_digest` 按 §4.3.4 的算法对 `apt` 请求（去掉 `type`）计算，每个阶段相同。
- `apt` 运行不出现在 `list_ok` 里：它恒为 `kill`，断开即终止，没有可领回的东西。

**威胁与措施。**

| # | 威胁 | 措施 |
|---|---|---|
| 1 | root 恒为操作员：通道内的进程连 `andromedad.sock` | seccomp 拒绝 `AF_UNIX` 的 `socket` 与 `socketpair`；ABI ≥ 6 加抽象 UNIX 作用域；`anchors = "read_only"` 时 `/run` 是空的 tmpfs，socket 根本不在。需要 systemd socket 的维护脚本在 `detection` 下失败，在命名空间里看不到 systemd，跳过 `systemctl` |
| 2 | 写授予过宽（`/` 的写授予跨挂载覆盖 `/proc/sys`、`/sys` 与设备） | 每个阶段一个白名单计划；不授予 `/`、`/proc`、`/sys`、设备（只有 `/dev/null` 等）、`/tmp`、`/var/tmp`、状态卷；`/etc`、`/usr/bin` 里的单个文件改为完整性检查 |
| 3 | 工具账户在 `/tmp` 放符号链接攻击 root | 私有 root 0700 TMPDIR；`/tmp`、`/var/tmp` 不可写 |
| 4 | 网络 | seccomp 只留 TCP；Landlock 只能连代理端口；代理只放行 `os_packages` 的主机与端口；凭据只在环境里，安装阶段之前作废 |
| 5 | 不可用时悄悄降级 | `available` 的全部条件；不可用时 `package_manager_unavailable` |
| 6 | 没有 `CAP_KILL` 的 root 仍能向 root 进程发信号，包括杀掉工作进程，让检查与恢复随它一起消失 | 每次运行一个 cgroup；ABI ≥ 6 加 Landlock 信号作用域；ABI < 6 时：写系统之前先落盘日志与快照，工作进程丢失的运行结果为 `integrity_unknown`、通道撤回，下次启动先按日志检查与恢复（见下文“日志与撤回”，仓库所有者授权的协调会话按 #187 review 决定）。原先“只是拒绝服务”的说法不对：快照随工作进程一起没了，运行中对 `/etc/sudoers.d`、`/etc/ld.so.preload`、`/etc/apt` 的改动不会被检查 |
| 7 | 包内容（签名的 Debian 包、它带的 setuid 程序、经 `SETFCAP` 设置的文件能力） | 设计上接受：每个包都经人批准、带 Debian 签名；工具派生都带 `no_new_privs`；审计清单列出新的 setuid 与文件能力 |

**代价。**

- 直接在 `/var/lib` 或 `/var` 下新建目录的包（多数守护进程）被预检拒绝，只能走下次启动的 `[[apt]]`；
- 带 PAM、apt 或 sudoers 文件的包同样，例如 `openssh-server`、`cron`、`sudo`、`login`、`unattended-upgrades`、`apt-listchanges`；
- 维护脚本需要下载、或 debconf 问题需要网络的包，安装失败；
- 包内容的信任来自人批准与 Debian 签名（威胁 7）；
- ABI < 6、且没有 T06-18 的 PID 命名空间（`anchors = "detection"`）时，通道里的 root 进程仍能向其他 root 进程（包括助手与工作进程）发信号；命名空间之下它们看不见这些进程，信号发不出去。杀掉工作进程不再能绕过检查（日志），但会让通道撤回，直到下次启动完成恢复；没有 cgroup 时直到操作员清除撤回。

**残余风险。**

- 安装阶段里 `/etc`、`/usr` 整体可写：锚点之外的文件没有检测，例如 `/usr/lib/<三元组>/libc.so.6`，而助手每次 exec 启动器都会加载它。恶意或被篡改的包因此能持久化，这属于威胁 7 接受的范围。
- 检测发生在运行之后：运行期间诸如 `/etc/ld.so.preload` 的改动会影响同一时刻 exec 的其他进程，直到被恢复。`anchors = "read_only"` 时存在的锚点写不进去；不存在的锚点（`/etc/ld.so.preload` 在镜像里不存在）仍是这样，直到 T12 随镜像带一个空文件。
- Landlock 网络规则只按端口：维护脚本能直连任意主机上的代理端口号。
- `auto` 的姿态判定由 `andromedad` 执行（助手看不见姿态，只看 `force_kind`）：被攻破的 `andromedad` 在个人姿态下仍能使用通道，但只能安装经代理放行主机上、带 Debian 签名的包。状态卷的属主与权限按描述符恢复（见下），它借通道拿不到 root（#187 review 阻塞 1）。
- 工作进程被杀、或运行结束后进程没能全部停下，而运行没有 cgroup 时，运行的进程可能还活着：这时什么都不恢复（它们能在恢复途中把路径换成符号链接），日志留给操作员，通道撤回为 `integrity_unknown`。受保护的文件（包括运行的 `policy-rc.d`）保持运行留下的样子，直到操作员确认那些进程已经没了（重启即可）、删除 `withdrawn.json`，下次启动按留下的日志恢复。
- Landlock 管不了 chmod、chown、setxattr：清单不覆盖 `/workspace` 与状态卷，ACL（`setfacl`）的变化也不在账户文件的比较之内（#187 review NOTE，未改）。日志目录也一样：通道里的 root 进程能 chmod、chown 它，之后别人可能碰到里面的东西；工作进程每次运行后核对它，下次启动打开时也核对，不对就撤回为 `integrity_unknown`（#187 re-review）。

**与原决定的差异。**

1. 增加 `update` 操作：镜像清空了 `/var/lib/apt/lists`，没有它 `install` 无法工作。
2. 参数模板增加 `-o APT::Sandbox::User=root` 与 `-o Acquire::http::Pipeline-Depth=0`（代理每个连接只处理一个请求）；安装与删除带 `-o Dpkg::Options::=--force-confold`（无人值守时 dpkg 的配置文件提问没有答案）；`install` 拆成下载、预检、安装三个阶段。
3. 单个文件的“禁写”改为检测加恢复；`/usr/lib/andromeda`、`/usr/bin/andromeda*` 只能检测、不能恢复。
4. 能力由单独的工作进程持有，主助手的收窄不变。
5. `true` 对个人姿态也生效，带降级原因；能力报告的 `root_package_manager` 从布尔值改为 `{mode, available}`。
6. 增加 `/var/tmp` 与 `/tmp` 的写禁止（威胁 3），比 2026-12-05 的计划多扣除 `/var/tmp`：它是 `/var` 的子项，按计划本会可写。
7. 测试用本地 `copy:` 源跑下载、预检与安装，不依赖网络；真实源的测试在能连到 `deb.debian.org` 时运行，否则跳过。apt 通道的测试只在 Debian 上运行（镜像的发行版，即 CI 的 `executor-docker` 作业）：它们会改动系统的 apt 配置与软件包，别的发行版的 apt 钩子（例如 Ubuntu runner 上 command-not-found 的更新钩子要写 `/var/lib/command-not-found`）不属于通道的约定。在特权容器（cgroup 委派）与默认的非特权容器（rlimit 回退、Docker 自己的 seccomp）里都已通过。`executor-docker` 作业设 `ANDROMEDA_REQUIRE_APT=1`：那里每一个跳过的理由都是失败（#187 review：跳过曾显示为通过）。

**实现（T06-17）。**

- **协议**：[`proto/apt.rs`](../../../crates/andromeda-executor/src/proto/apt.rs)：`AptRequest` 与 `validate_shape`（助手与启动器共用）、`apt_phase`、`apt_done`、`PackageManagerReport`；golden 为 `tests/golden/apt*.json`。客户端是 `SpawnerClient::apt`，事件为 `ProcessEvent::AptPhase`、`ProcessEvent::AptDone`。
- **计划**：[`package/mod.rs`](../../../crates/andromeda-executor/src/package/mod.rs) 的 `launch_plan` 从阶段与请求得出程序、参数、环境与 Landlock 计划，规格文件 `<launch_id>.apt.json` 不携带任何程序或参数。
- **启动器 root 模式**：[`launcher/apt.rs`](../../../crates/andromeda-executor/src/launcher/apt.rs)：`run --apt <id>`。Landlock 低于 ABI 4、或网络规则没有施加时以 125 失败；`apt-get`、`dpkg-deb` 不是 root 所有、他人不可写时以 126 失败。
- **工作进程与助手一侧**：[`spawner/apt_worker.rs`](../../../crates/andromeda-executor/src/spawner/apt_worker.rs)、[`spawner/apt.rs`](../../../crates/andromeda-executor/src/spawner/apt.rs)。工作进程与主助手都经 `/proc/self/exe` 启动启动器（内核在每个子进程里解析，指向进程自己的二进制），所以通道运行期间或之后被替换的 `/usr/bin/andromeda-sandbox` 不会以 root 被执行，直到助手重启（重启前完整性检查已撤回通道并记审计）。测试 `a_replaced_helper_binary_is_never_run`。每次运行在执行池下有自己的 cgroup（已委派时）。
- **预检、完整性、清单**：[`package/preflight.rs`](../../../crates/andromeda-executor/src/package/preflight.rs)、[`package/accounts.rs`](../../../crates/andromeda-executor/src/package/accounts.rs)、[`package/integrity.rs`](../../../crates/andromeda-executor/src/package/integrity.rs)、[`package/inventory.rs`](../../../crates/andromeda-executor/src/package/inventory.rs)。
  - 结果里的变化写作 `created`、`removed`、`modified`、`owner or mode changed`。
  - 保存内容的上限是每个文件 4 MiB、总共 64 MiB，超过的锚点只能检测。
  - 账户文件任一违规时，四个文件一起恢复。
- **出网**：凭据 `apt-<id>`，授权 `EgressGrant::HostsOnPorts`。代理自己先查端口与主机（不符即 403 `port_not_granted` 或 `host_not_granted`，计入 `denied`；#187 review：主机此前只交给 `andromedad`），再由 `andromedad` 的 `EgressPolicy` 判定（`deny_host` 等）。代理 URL 只接受 `127.0.0.1`（H14；此前也接受 `[::1]`）。`AptRequest` 的 `Debug` 不打印代理凭据。
- **`ExecService::apt(&AptRun) -> AptStream`**（[`service/apt.rs`](../../../crates/andromeda-executor/src/service/apt.rs)）：
  - 参数：`AptRun { operation, packages, approved: AptDiff { install, remove, change, generation, purpose }, egress: PackageEgress { hosts, ports }, wall_seconds }`。`change` 是人批准的 T08 变更、`generation` 是它所属的代际；`install`、`remove` 不带 `change` 是 400，两条审计记录都带 `approval: {change, generation, purpose}`，每次 root 安装都能追溯到批准（#187 review）。
    `purpose` 为 `apply`（缺省）时名称必须恰好是变更的安装或卸载名单；为 `undo` 时是 T08 撤销一次应用（#225 NOTE：之前审计里看起来像一次已批准的卸载）：只能是 `remove`，名称至少一个、各一次，且都在变更的安装名单里，否则 400。
  - 门控按 `privileged_executor` 的规则：`auto` 在个人姿态下是 422 `posture_violation`，通道不可用（或需要网络而没有代理）是 503 `package_manager_unavailable`；名称不恰好等于批准的同一操作的名称是 400。同一时刻只有一个 apt 运行。
  - 隐藏路径取姿态的个人数据挂载。
  - 每个阶段的 `applied` 都要核对：请求的摘要、UID 0、五个能力、`no_new_privs`、Landlock 完全施加且带网络规则、`package-manager` 策略；不符即结束运行（`attestation_mismatch`）。
  - 第一个阶段时写 `exec.started`，写不进去就断开连接、杀掉运行；结束时写 `exec.finished`。两条记录都带 `kind = "apt"`、`origin = "kernel"`、操作与名称，`exec.finished` 另有结果、预检拒绝、完整性发现、新的特权文件与出网计数。运行同样进在途表。
  - 事件 `AptEvent`：`accepted`、`phase`、`stdout`、`stderr`、`keepalive`、`exit`（`AptExit`）。
  - 凭据在第一个离线阶段（`preflight`）开始时作废。
  - 墙钟到点先 TERM，宽限后 KILL。
- **降级原因（交给 T07）**：`package_channel_detection_only`，条件为姿态 `personal`、`root_package_manager.mode = "on"`、`available` 且 `anchors = "detection"`：这些文件只有检测，没有阻止（T06-18 的命名空间之下不报，D3 (a)）。`package_channel_withdrawn`，任何姿态下通道撤回时都报，`message` 为撤回原因（`integrity` 或 `integrity_unknown`），doctor 据此显示“integrity unknown”（#187 与 #188 的决定）。数据来源：`attest::HandshakeFacts.root_package_manager`（模式、`available`、`withdrawn`），`andromedad` 一一填进 T07 的 `SandboxFacts.package_channel`（#188）；通道自检的失败以 `package_manager:<检查>` 进 `selftest_failed`（#187 review 阻塞 2）。
- **状态卷按描述符恢复**（#187 review 阻塞 1）：状态卷属于内核账户，它能在检查与恢复之间把任一项换成指向 `/etc/passwd` 的符号链接；按路径恢复时 `chown`、`chmod` 会跟随它。现在从状态根用 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` 以 `O_PATH` 打开，`fstat` 核对仍是快照里的同一个 inode，再经这个描述符 `fchownat(AT_EMPTY_PATH)`，权限经它的 `/proc/self/fd` 链接修改。换过的项不动，记为未恢复并撤回通道。单元测试 `a_state_node_swapped_for_a_symlink_is_never_followed`（按路径恢复时失败）。
- **日志与撤回**（#187 review，仓库所有者授权的协调会话决定）：
  - `[spawner] state_dir`（缺省为状态卷的同级目录 `<home>-sandbox`，Linux 上即 `/var/lib/andromeda-sandbox`；root 0700，跨重启保留）放 `journal.json`、`held.json` 与 `withdrawn.json`，都是 root 0600；所有计划的读写都排除这个目录。打开时核对它的上级属 root（或工作进程）且别人不能写（粘滞位除外），否则别人能把日志目录换掉（#187 re-review NOTE）。`andromedad` 的配置解析接受这个键（T04 一行改动），只有助手读它。
  - 进入第一个写系统的阶段（`install`、`remove`）之前，工作进程把运行号、操作、cgroup、完整快照与原来的 `/usr/sbin/policy-rc.d`（内容与权限，或“没有”）写进 `journal.json` 并 fsync，然后才装上运行自己的 `policy-rc.d`；写不进去这次运行就失败。原来的 `policy-rc.d` 此前只在工作进程的内存里，工作进程死掉后运行的 `exit 101` 会一直挡住主机上的服务启动（#187 re-review 次要 1）。
  - **只在运行的进程确定已经没了之后才检查与恢复**（#187 re-review 阻塞 1）：恢复按路径进行，活着的进程能在途中把一个目录换成指向别处（比如日志目录）的符号链接。运行结束时 5 秒内停不下全部进程，就不检查、不恢复，`policy-rc.d` 也留着，日志改名为 `held.json` 留给操作员，通道撤回为 `integrity_unknown`。运行结束时停不下进程的阶段也结束整个运行，后面的阶段不再开始；读不了 `cgroup.events` 时不当作已经清空（#187 re-review NOTE）。
  - 工作进程启动时先看日志：有未完成的运行，有 cgroup 时杀掉它并等其清空，再按日志检查与恢复（包括 `policy-rc.d`），然后才接受请求；没有 cgroup 时不恢复，同样改名为 `held.json` 并撤回为 `integrity_unknown`。日志不可信时撤回为 `integrity_unknown`；有改动恢复不了时撤回为 `integrity`。
  - 撤回写进 `withdrawn.json`，跨重启保留，能力报告的 `root_package_manager.withdrawn` 给出原因，`available` 为假。**撤回落盘之前日志不删**（#187 re-review 阻塞 2）：`withdrawn.json` 写不进去（比如脚本把 `/var` 写满）时日志留着，下次启动从它重新判断，而不是通道带着没恢复的改动回来。
  - 清除：操作员检查后删除 `withdrawn.json`、重启助手。有 `held.json` 时，删除就是操作员确认那次运行的进程已经没了（重启即可），下次启动按它恢复，恢复不了再撤回为 `integrity`。运行期间丢失工作进程时，助手把这次运行报告为 `integrity_unknown`。恢复 `held.json` 之前，日志里记着 cgroup 的，照样杀掉并等它清空，清不空就仍然撤回；按日志恢复是整体放回，撤回期间操作员对 `/etc/apt` 等锚点的改动也会被撤销、新加的文件被删除，所以要改的话等通道回来之后再改（#187 re-review NOTE）。
  - 日志目录打不开时：目录在、但不属工作进程或不是 0700（通道里的 root 能 chmod、chown 它），里面未完成的日志或撤回与伪造的无法区分，通道撤回为 `integrity_unknown`（只在内存里）；每次运行后也核对一次，变了就记一条未恢复的发现并撤回（#187 re-review 次要 2）。
  - 没有 cgroup 时工作进程是 child subreaper：维护脚本 double fork 加 `setsid` 的孤儿仍在它之下，按进程树找到并杀掉（此前只按进程组，检查照样在 5 秒后进行）。
  - 全部恢复（运行后的树读不了或超过上限时）不再透过符号链接列目录：`read_dir` 会跟随它，删掉快照里没有的每一项；一个目录放不回去时，它下面的路径都跳过（#187 re-review）。状态卷里有多个硬链接的文件不恢复属主与权限：另一个名字可能在卷外（#187 re-review NOTE）。
- **其他（#187 review 次要项）**：
  - 每条 apt 命令带 `-o APT::Cmd::Pattern-Only=true`：不是包名的名字报错，不再当作正则（批准的 `c++` 曾会变成匹配大半个源的 `c+`，已在 Docker 里确认）。
  - `remove` 带 `--no-download`，之前清空缓存的归档：预检拒绝过的归档不会被删除时的求解器装进来。
  - 预检的列表超过 16 MiB 时失败（此前截断后只查前一段）；路径从日期时间之后取，属主名带空格不会错位；合并 `/usr` 的 `./bin/`、`./lib/` 按落地位置判断。
  - 清单截断写进结果（`inventory_truncated`）。
  - 遍历途中消失的文件与目录按不存在处理，不论是读元数据时还是列目录、读内容时才发现：`andromedad` 运行期间一直在它的私有目录里增删文件，会话目录恰好在复核时被删，曾被当作“状态卷读不了”而撤回通道（`what_goes_away_during_a_walk_is_not_there`）。
  - 运行后的树读不了（或超过节点上限）时按快照整体放回，并删除快照里没有的项；账户文件读不了时四个文件照样放回。保存了内容的锚点另按内容比较：`ctime` 按 jiffy 计，同一刻同样大小的改写不改变比较的字段。
  - 账户规则：空密码是无密码登录而不是锁定；新组按 `SYS_GID_*` 判断；`login.defs` 在运行之前读；改短的旧行不再让检查 panic。
  - 启动器在设置 `no_new_privs` 之后从 `/proc/self/status` 核对它。

**威胁到测试**（需要 root 的测试在 [`tests/spawner_linux.rs`](../../../crates/andromeda-executor/tests/spawner_linux.rs)；每项都在去掉对应措施后重跑过，测试随之失败）：

| # | 测试 |
|---|---|
| 1 | `apt_channel_runs_offline_and_holds_its_boundaries`、`apt_channel_detects_restores_and_withdraws`：通道里连接 `spawner.sock`（root 本来能连）、`socketpair(AF_UNIX)` 都是 `EPERM`；通道自检的 `spawner_sock`、`pm_sockets`；单元测试 `the_package_manager_never_gets_a_unix_socket` |
| 2 | 同上两项：严格计划下写 `/proc/sys`、`/etc/ld.so.preload`、`/etc/apt/sources.list.d/x`、`/etc/passwd`、库目录被拒，读状态卷被拒；安装计划下 `/proc/sys`、状态卷仍被拒，`/etc` 与库目录的改动被检测并恢复或撤回通道；单元测试 `plans_are_allowlists_per_phase` |
| 3 | 同上两项：工具账户在 `/tmp` 放的符号链接不被跟随，`/tmp`、`/var/tmp` 不可写，TMPDIR 为 root 0700 |
| 4 | 同上：UDP 为 `EPERM`，连接代理以外的端口为 `EACCES`，代理 URL 不出现在任何 `/proc/*/cmdline`，安装与删除阶段没有代理变量；`tests/egress.rs` 的 `an_apt_credential_reaches_only_its_ports`；`tests/exec_service.rs` 的 `a_run_streams_is_audited_and_revokes_its_credential`；`apt_channel_installs_from_debian_through_the_proxy`（真实的 Debian 源，只经代理） |
| 5 | 单元测试 `a_failed_selfcheck_or_a_withdrawal_clears_available`（`Channel::report`：自检不过或撤回时 `available` 为假）；`apt_channel_detects_restores_and_withdraws` 的 H13 与持久的 `withdrawn.json`；`tests/exec_service.rs` 的 `runs_follow_the_mode_and_the_posture` |
| 6 | 严格计划的攻击里向助手和工作进程发信号（`kill -0`）：ABI ≥ 6 时断言被拒，否则断言能发（记录残余风险）；`the_helper_and_the_apt_worker_hold_only_their_capabilities` 从 `/proc/<pid>/status` 读两者的能力集（助手只有 `SETUID`、`SETGID`、`KILL`，工作进程的 permitted 与 bounding 恰为它的六个、effective 为空）；单元测试 `an_unsettled_run_is_neither_checked_nor_restored`、`a_withdrawal_that_cannot_be_written_keeps_the_journal`；`apt_channel_recovers_a_run_whose_worker_was_killed`：维护脚本在 `remove` 期间写 `/etc/apt/sources.list.d`，测试随即从外部杀掉工作进程（ABI ≥ 6 时通道里的 `kill` 被信号作用域拒绝，CI 的内核就是这样），结果为 `integrity_unknown`、通道撤回；重启助手后：有 cgroup 时杀掉残留、按日志恢复（文件被删，`policy-rc.d` 放回），通道回来；没有 cgroup 时不恢复（文件还在，日志变成 `held.json`），跨重启保持撤回，删掉 `withdrawn.json` 后下次启动才恢复并回来。`a_run_that_opens_up_the_journal_withdraws_the_channel`：运行中 chmod 日志目录，运行后撤回为 `integrity_unknown`，下次启动仍撤回；两个攻击测试的 `journal_*` 各项：严格与安装计划下列、读、追加、删、改名、新建日志目录里的文件都被拒（日志目录放在安装计划整体授予的 `/opt` 下，只靠它自己的排除）；单元测试 `restore_all_never_lists_through_a_link_it_could_not_replace`、`a_hard_linked_state_file_is_not_restored`、`a_held_run_stays_until_released`、`a_parent_others_can_change_is_refused` |
| 7 | 设计上接受；`apt_channel_runs_offline_and_holds_its_boundaries` 断言新的 setuid 文件与 postinst 设置的文件能力出现在结果里 |
| T06-18 | 测试按 `ANDROMEDA_TEST_ANCHORS` 断言环境给出的模式（`executor-docker` 为 `detection`，`executor-docker-namespace` 与特权容器为 `read_only`）。`apt_channel_runs_offline_and_holds_its_boundaries`：运行里看不到助手的进程（`/proc` 是本命名空间的）与 socket（`/run` 是 tmpfs），`/etc/apt` 是只读挂载，`umount` 被拒，每个阶段的 `applied.mount_ns` 与模式相符，运行之后宿主的 mountinfo 不变。`apt_channel_detects_restores_and_withdraws`：往 `/etc/apt` 写被拒（`EROFS`），不在发现里，其余照旧检测与恢复。`apt_channel_recovers_a_run_whose_worker_was_killed`：命名空间之下改写一个不存在、因而没有绑定的锚点。`the_helper_and_the_apt_worker_hold_only_their_capabilities`：只在 `read_only` 下工作进程的 permitted 与 bounding 多出 `SYS_ADMIN`。单元测试（`launcher/apt_ns.rs`）：mountinfo 的解析与转义，`check_mounts` 对可写的锚点、缺失的挂载、锚点下可写的挂载、`/run` 不是 tmpfs、TMPDIR 没挂回、`/proc` 不是新的、探针没绑定都失败 |

**Docker 实测补充（内核 6.8，ABI 4）。**

- Debian 的容器镜像自带一个 `exit 101` 的 `/usr/sbin/policy-rc.d`：通道照样换上自己的，运行结束后放回原来的。
- 内核的 `fs.protected_symlinks` 本来就阻止 root 跟随工具账户在 `/tmp` 里放的符号链接；不授予 `/tmp` 是另一层，测试另外直接写 `/tmp` 来证明它。
- 真实源上的 `update` + `install jq` + `remove jq` 约 4 秒，全部经代理，没有被拒的请求。

#### 4.4.4 助手自身的 seccomp（T06-19 评估）

**结论：v0.2 不给助手（也不给 apt 工作进程）加 seccomp 过滤器。** 已决定（仓库所有者授权的协调会话，2026-12-06）：采纳这个结论，T06-18 落地后重新评估；VM 单元里加下文“建议”中的下限（T12 §4.10，#206）。 如果部署层面想要一层下限，放在容器运行时或 systemd 单元里（见下文“建议”），不进代码。依据是读代码，没有用 `strace` 实测。

**第 7 步之后用到的系统调用。**

| 进程 | 用途 | 系统调用（按类） |
|---|---|---|
| 助手 | tokio 运行时 | `epoll_*`、`eventfd2`、`futex`、`mmap`/`munmap`/`mprotect`/`madvise`、`rt_sig*`、`sigaltstack`、`getrandom`；建线程用 `clone`（glibc 先试 `clone3`） |
| 助手 | `spawner.sock` | `accept4`、`getsockopt(SO_PEERCRED)`、`read`/`write`、`shutdown`；就绪通知的 `sendto` |
| 助手 | 规格、状态通道、cgroup | `openat`（`O_EXCL`）、`mkfifoat`、`unlinkat`、`renameat`、`mkdirat`、`fstat`/`statx`、`getdents64`；cgroupfs 的 `mkdir`/`rmdir`、写 `cgroup.procs`、`cgroup.kill` 与限额文件 |
| 助手 | 派生与信号 | 经 `/proc/self/exe` 起启动器（`posix_spawn` 或 `fork`+`execve`，`wait4`/`waitid`）；`kill`、`kill(-pgid)`；`kill_all` 的 `pidfd_open` + `pidfd_send_signal`。不用 `setns`，也不用 `pidfd_getfd` |
| apt 工作进程（第 7 步之前派生，permitted 里留着 `CHOWN`、`DAC_OVERRIDE`、`FOWNER`、`FSETID`、`SETFCAP`、`SETPCAP`） | 快照、复核、恢复 | `capget`/`capset`（只在这几步提升 effective）、`prctl(PR_SET_CHILD_SUBREAPER)`、`openat2`（`RESOLVE_BENEATH`、`NO_SYMLINKS`、`NO_MAGICLINKS`）、`fchownat`、`fchmod`、`renameat`/`unlinkat`/`linkat`、`mkfifoat`；派生 root 模式的启动器 |
| 启动器（继承助手的一切过滤器） | 施加顺序 §4.5.2 | `setgroups`、`setresgid`/`setresuid`、`prctl`（`NO_NEW_PRIVS`、`DUMPABLE`、root 模式的 `PR_SET_SECUREBITS`、`PR_CAPBSET_DROP`）、`capset`、`landlock_*`、`seccomp(SECCOMP_SET_MODE_FILTER)`、`setrlimit`、`setsid`、`execve` |

**过滤器能挡住什么。** 拿 `standard` 的拒绝列表（§4.8）逐组看，对一个已被攻破、以 UID 0 运行、只剩 `SETUID`/`SETGID`/`KILL` 且已设 `no_new_privs` 的助手：

- 能力集已经挡住的：`init_module`、`kexec_*`、`reboot`、`swapon`、`mount` 系列、`pivot_root`、`chroot`、`settimeofday` 等（需要 `SYS_MODULE`、`SYS_BOOT`、`SYS_ADMIN`、`SYS_TIME`、`SYS_CHROOT`）；`open_by_handle_at`（`DAC_READ_SEARCH`）；`AF_PACKET`（`NET_RAW`）、`AF_KEY`（`NET_ADMIN`）；`ptrace`、`process_vm_*`、`kcmp`、`pidfd_getfd` 对 permitted 不是助手子集的 root 进程（apt 工作进程与阶段、init）要 `CAP_SYS_PTRACE`。对工具账户或内核账户的进程，这**不是**能力上的保证：助手保留 `CAP_SETUID`，可以先把自己切换成那个 UID，再在没有 `CAP_SYS_PTRACE` 的情况下 trace 它们（受 Yama 与 dumpable 约束）。结论不变，因为同一个 `CAP_SETUID` 本来就拿得到那个账户的全部文件；`bpf` 在 `kernel.unprivileged_bpf_disabled` 默认非 0 时要 `CAP_BPF`。
- 只有过滤器能挡的：`unshare`/`clone(CLONE_NEWUSER)`（在新 user namespace 里拿全部能力，够得着 nf_tables、挂载等内核面）、`io_uring_*`、`keyctl` 系列、`userfaultfd`、`perf_event_open`（看 `perf_event_paranoid`）、`AF_VSOCK`、`AF_BLUETOOTH`、x86_64 上的 x32 调用号。也就是说，过滤器缩小的只是**已经拿到 UID 0 的攻击者**能碰到的内核攻击面。

**为什么收益小。**

1. UID 0 不靠任何能力就拥有大半个系统：`/etc/passwd`、`/etc/shadow`（root:shadow 0640）、`/etc/sudoers`（0440，属主能先 `chmod`）、`/etc/cron.d`、systemd 单元、`/usr/bin`、助手自己的二进制都属 root。改其中任何一个，下一次 cron、单元启动或特权进程 `exec` 时就是全能力 root，用的都是助手本来就要用的 `openat`、`write`、`renameat`、`chmod`，seccomp 表达不了“不许写 `/etc`”。apt 工作进程有 `DAC_OVERRIDE` 与 `FOWNER`，同理。内核漏洞只是捷径之一。
2. 容器形态下，Docker 的默认 seccomp 配置已经对整个容器（含助手）拒绝 `keyctl`、`bpf`、`userfaultfd`、`perf_event_open`、没有 `CAP_SYS_ADMIN` 时的 `unshare`/`clone(CLONE_NEWUSER)` 与 `mount`，较新的版本还拒绝 `io_uring`（其他运行时的默认配置要逐一核对）；只有以 `--privileged` 或 `seccomp=unconfined` 运行时没有，而那时容器里的 root 本来就有全部能力，助手的过滤器也拦不住经文件改写的提权。
3. 助手的输入面窄：只有 kernel 账户能连 `spawner.sock`（0600、`SO_PEERCRED` 复核），解析全在 Rust 里，crate 禁止 `unsafe`，帧、消息、规格文件的解析有 T06-19 的模糊测试（§6）。

**代价。**

- **继承且撤不掉。** 过滤器跨 `fork`/`execve` 继承，每个启动器、工具与 apt 阶段都会带着它。T06-18（M5）的命名空间层正好需要 `standard` 拒绝列表的核心：每次执行一个网络命名空间（`unshare(CLONE_NEWNET)`/`setns`，或非特权 user namespace，§4.9.1 的 `netns` 行），apt 通道的只读绑定挂载与 PID 命名空间（`unshare(CLONE_NEWNS | CLONE_NEWPID)`、`mount`/`open_tree`/`move_mount`/`mount_setattr`，§4.4.3；T06-18 的做法已决定，仓库所有者 2026-12-06：“全部按照推荐进行”，见 §9 第 1 条）。§4.8 设想的 `debug` 策略（`gdb`、`strace`）又需要 `ptrace`、`process_vm_readv`、`perf_event_open`。所以助手过滤器最多只能是 `keyctl` 系列、`io_uring_*`、`userfaultfd`、`bpf`、`AF_VSOCK`/`AF_BLUETOOTH` 与 x32，这些对第 1 条的路径毫无作用。
- **证明的语义。** `require.seccomp = false` 的派生会在一个过滤器下运行而 `applied.seccomp` 为空；证明要另报“继承的过滤器”（自检已经拿 `--seccomp <base>` 记基数，§4.5.4）。
- **时机。** 要覆盖 apt 工作进程，必须在第 3 步（`no_new_privs` 之后、派生工作进程之前）装；之后的第 4 步清场、第 5 步的 `nft`（netlink）与 cgroup 准备都在它之下运行，它们用不到上面任何一项。工作进程的 `capset` 与恢复用的调用也不在其中。`clone3` 若列入只能回 `ENOSYS`（与 §4.8 相同），tokio 的线程与 `posix_spawn` 由 glibc 回退到 `clone`，这条路每次工具派生都已走过。
- **开销。** 每个后代的每次系统调用多过一个经典 BPF 程序，几十纳秒，可以忽略；维护上多一张要与 `standard` 保持一致的表和一组 root 测试。

**建议。**

- v0.2 不在助手进程里装过滤器。
- 生产容器保持运行时的默认 seccomp 配置，不用 `--privileged`、`seccomp=unconfined`（root 集成测试用 `--privileged` 只为了 cgroup 与 nftables）。
- VM 形态的助手单元（T06-15 与 T12）如需下限，用 systemd 声明与上面兼容的那一组：`SystemCallArchitectures=native`（x32）、`SystemCallFilter=~keyctl add_key request_key io_uring_setup io_uring_enter io_uring_register userfaultfd bpf`、`SystemCallErrorNumber=EPERM`（被拒的调用返回 `EPERM` 而不是 `SIGSYS`：Node 的 libuv 先试 `io_uring_setup`，失败后退回）、`RestrictAddressFamilies=~AF_VSOCK AF_BLUETOOTH AF_PACKET AF_KEY`；不用 `RestrictNamespaces=`、`~@mount`、`~@debug`，理由同 T06-18 与 `debug` 策略。它们写在操作员看得见的文件里，零代码。
- 被攻破的助手真正的风险在文件系统，不在系统调用。能约束它的是 Landlock 或 LSM，同样会被继承（要覆盖所有档位写授予的并集，apt 工作进程须在施加前派生），另行评估，不在 T06-19。
- 出现以下任一情况时重新评估：T06-18 落地（按它实际用到的调用重定下限）；助手的输入路径引入 `unsafe` 或 C 依赖；助手的输入不再只来自 kernel 账户。

### 4.5 启动器 `andromeda-sandbox run`

#### 4.5.1 输入与状态通道

- 调用形式只有一种：`andromeda-sandbox run --spawn <spawn_id>`。助手以 `env_clear()` 启动它，只继承 fd 0、1、2（Rust 标准库打开的文件默认带 `O_CLOEXEC`；启动器在 P1 断言 `/proc/self/fd` 里没有别的描述符）。
- **规格文件** `/run/andromeda-sandbox/<id>.spec.json`：助手写临时文件后 `rename`，0600 root。启动器以 `O_NOFOLLOW|O_CLOEXEC` 打开，`fstat` 校验属主 0、无组与其他权限位、普通文件、≤ 2 MiB，读完立即 `unlink`。内容是 `{"request": …, "resolved": …}`：`request` 是 §4.3.4 的请求原样（去掉 `type`），`resolved` 是助手补充的 `{uid, gid, groups, cgroup_dir, rlimits:{nofile, nproc, as}, oom_score_adj, egress_tier}`，`egress_tier` 取 §4.5.3 `seccomp.inet` 的值。两层对象而不是把 `resolved` 并进请求，是因为 serde 的展开与 `deny_unknown_fields` 不能同时使用。启动器重跑不需要档位文件和账户数据库的那部分检查（与助手共用同一份代码 `validate_shape`）：H6–H8 的形状、H10、H11 与 `label`，H3 中“`uid`、`gid`、附加组都不为 0”的一半；另外核对 `request.spawn_id` 等于命令行的 `<spawn_id>`、`cgroup_dir` 是 `/sys/fs/cgroup/` 之下的规范化绝对路径、`oom_score_adj` 存在且在 0–1000（工具只能被调成更先被 OOM 杀；只有 kernel 规格可以不给或给负值，见 §4.5.2 末段）、`nofile` 在 1–2²⁰、`account = kernel` 当且仅当 `profile = kernel-daemon`。**不重跑**：H3 的“不是 kernel 账户”、H5（档位、账户与种类）、H8 中 `write_roots` 是否落在档位允许的范围内、H9（网络不超过档位上限）。这些要读账户数据库和档位文件，启动器信任助手；规格文件在 root 专属的 0700 目录里、本身 root 所有 0600，替换它本来就需要 root。实现：[`launcher/spec.rs`](../../../crates/andromeda-executor/src/launcher/spec.rs)。
- **状态通道** `/run/andromeda-sandbox/<id>.status`：助手 `mkfifo` 0600，先以非阻塞方式打开读端；启动器以 root 用 `O_WRONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK` 打开写端（助手没有在读时立即以 `ENXIO` 失败而不是挂起；打开后清除 `O_NONBLOCK`），`fstat` 校验是属 root、无组与其他权限位的 FIFO，然后逐行写 JSON。成功时最后一行是 `{"stage":"applied",…}`，紧接着 `execve`，写端随 exec 关闭，助手读到 EOF 即判定“已启动”。失败时写 `{"stage":"failed","step":…,"errno":…,"message":…}`，然后以 125/126/127 退出。状态 FIFO 本身打不开或校验不过（不是 FIFO、属主不是 root、有组或其他权限位、路径是符号链接、没有读端）时没有地方写 `failed`：启动器把原因写到 stderr，以 125 退出，规格文件留给助手清理（助手在每条路径上都会删除规格与 FIFO）。命令行用法错误时以 64 退出（`EX_USAGE`），这不是助手会触发的情形。
- 规格与状态都在 root 专属目录里，`andromeda` 账户无法篡改；这比经 stdin 传规格、经 stderr 回报状态更简单，也不需要向子进程传额外的文件描述符。

#### 4.5.2 施加顺序

前置步骤（仍是 root）：

| 序 | 动作 | 理由 |
|---|---|---|
| P1 | 断言只继承了 0、1、2（在启动器自己打开任何文件之前检查，结果在打开状态 FIFO 后上报）；打开状态 FIFO 写端；读取、校验并删除规格文件；断言 `/proc/self/status` 的 `Threads` 为 1（第 1–3 步的线程级系统调用因此等同进程级；不满足时 `step = "threads"`） | 见上 |
| P2 | `setsid()` | 新会话与进程组，便于按组发信号；脱离控制终端 |
| P2a | 仅 `stdio` 为终端时（T06-18）：`ioctl(0, TIOCSCTTY, 0)`，再核对 `tcgetsid(0) == getpid()`；任一不成立以 125 失败关闭（`step = "controlling_tty"`），目标不运行 | 目标在自己的新会话里以自己的从端为控制终端（作业控制、`SIGINT`、挂断时的 `SIGHUP` 才成立）。参数 0 从不抢占别的会话的终端（抢占要参数 1 加 `CAP_SYS_ADMIN`）；fd 0 不是终端、或已是别的会话的控制终端时失败 |
| P3 | `resolved.cgroup_dir` 非空时，以 `O_WRONLY|O_NOFOLLOW`（不带 `O_CREAT`，文件不存在就失败，绝不新建）打开其 `cgroup.procs` 写入自己的 PID；再读 `/proc/self/cgroup` 确认内核把本进程放进了这个 cgroup，并确认 `memory.max`、`pids.max` 等于助手为该请求写入的值（`memory_bytes` 按页向下取整，即内核保存的值，未给出时为 `max`；`max_processes` 未给出时为默认的 2048，从不为 `max`）。任一不成立都失败关闭（`step = "cgroup"`），**与 `require.cgroup` 无关**：助手已经把这次派生放进这个 cgroup、为它去掉了 `RLIMIT_NPROC`，并通过它限额、计量和终止，留在 cgroup 之外的进程既没有进程数上限也杀不掉（#142 review）。入组成功且两个限额都是数字时 `applied.cgroup` 才为真（`CgroupLimits`） | 在 fork 任何子进程之前入组，没有竞态；`applied.cgroup` 是姿态证据，必须属实 |
| P4 | 写 `/proc/self/oom_score_adj`，值取 `max(档位值, 当前值)`（kernel 规格见 §4.5.2 末段） | 内存紧张时先杀工具进程，保住 `andromedad` 与 LISA。调高不需要特权，调低需要 `CAP_SYS_RESOURCE`；容器或 Kubernetes 可能已经给了更高的分数而不授予这项能力，此时保留更高的继承值，不因此失败（写入本身失败仍以 125 失败关闭） |

主序列（顺序固定，有安全含义）：

| 序 | 步骤 | 实现 | 防什么 | 不可用或失败时 |
|---|---|---|---|---|
| 1 | 附加组 | `setgroups(resolved.groups)` | 继承 root 的附加组。附加组只能在仍有 `CAP_SETGID` 时设置，所以最先 | 失败关闭（125） |
| 2 | GID | `setresgid(g, g, g)` | 保留 root 组 | 失败关闭 |
| 3 | UID | `setresuid(u, u, u)`；随后复核 `/proc/self/status` 的 `Uid`、`Gid` 四个槽位都是目标值、`Groups` 等于 `resolved.groups`、`CapInh`/`CapPrm`/`CapEff`/`CapAmb` 全为 0，且 `setuid(0)` 返回 `EPERM`；最后 `PR_SET_DUMPABLE = 0` | 以 root 或 `andromeda` 运行；残留能力。降权后启动器已是目标身份，却仍持有 root 所有的状态 FIFO 写端；不可转储使目标身份的其他进程无法 ptrace 它伪造 `applied`（`execve` 会为目标进程恢复该标志） | 失败关闭。**这一步不存在降级** |
| 4 | 资源限额 | `setrlimit`：`CORE = 0`、`NOFILE`、`CPU`（有 `cpu_seconds` 时）、`NPROC`（仅无 cgroup 时，账户级）、`AS`（仅 `memory_fallback = "rlimit_as"`） | 资源耗尽；core 文件泄露内存内容 | 只降不升：请求值高于继承的硬限额时取硬限额（降权后已没有 `CAP_SYS_RESOURCE`，抬高会失败），`applied.rlimits` 记实际值；`setrlimit` 失败则失败关闭 |
| 5 | no_new_privs | `prctl(PR_SET_NO_NEW_PRIVS, 1)` | 经 setuid 程序或带文件能力的程序重新提权；同时是第 6、7 步在没有能力时的前提 | 内核 ≥ 3.5 恒可用；失败关闭 |
| 6 | 文件系统规则 | Landlock：按 §4.7 编译并 `restrict_self` | 读内核状态、`LISA_HOME`、个人数据；写出工作区；经符号链接逃逸 | `require.landlock = true` 时失败关闭；否则跳过，`applied.landlock.status = "not_enforced"` |
| 7 | 系统调用过滤 | seccomp：按 §4.8 安装 BPF | ptrace 其他进程、建命名空间、io_uring 绕过、加载内核模块等 | 同上，看 `require.seccomp` |
| 8 | 切换目录与 umask | `chdir(cwd)`；`umask 0007` | 目标进程不继承助手的 0077：工作区靠 `andromeda-ws` 组共享，组内成员须能读写彼此新建的文件（与 T11 给 LISA 的 umask 一致），其他用户无权限 | `ENOENT`/`ENOTDIR` → 125，`step = "chdir"` |
| 9 | 解析程序并 exec | §4.12.5 的 PATH 解析；写 `applied`；`Command::new(resolved).arg0(program).args(args).env_clear().envs(env).exec()` | — | 找不到（解析失败，或 `execve` 返回 `ENOENT`/`ENOTDIR`）→ 127；不可执行（`EACCES`、`ENOEXEC`、`EPERM`、`EISDIR`）→ 126；`execve` 失败时在 `applied` 之后再写一行 `failed`，助手以最后一行为准 |

实现：[`launcher/linux.rs`](../../../crates/andromeda-executor/src/launcher/linux.rs)。T06-3 落地时 Landlock（第 6 步，T06-4）与 seccomp（第 7 步，T06-5）尚未实现：`require.*` 为真时这两步按“失败关闭”返回 125，为假时 `applied` 记 `landlock.status = "not_enforced"`、`seccomp = null`。启动器的对抗测试在 [`tests/launcher_linux.rs`](../../../crates/andromeda-executor/tests/launcher_linux.rs)，需要 root；CI 在 Linux runner 上经 [`run-root-tests.sh`](../../../tests/ci/run-root-tests.sh) 以 sudo 运行测试二进制。

两点理由：Landlock 在 seccomp 之前，是为了让 seccomp 策略将来即使拒绝 `landlock_*` 也不影响已生效的规则；规则编译放在降权之后，是为了用目标身份打开规则路径，root 能打开而目标打不开的路径不会意外被授予。

`andromeda-init` 以 `kernel-daemon` 档位启动 `andromedad` 时，规格文件由 init 自己写入（T04 §4.11 第 5 步），用 `SpawnSpec::kernel_daemon` 生成，样例见 [`kernel_daemon_spec.json`](../../../crates/andromeda-executor/tests/golden/kernel_daemon_spec.json)。规格里 `account = "kernel"`、`profile = "kernel-daemon"`，两者必须同时出现。启动器另外要求：

- `kind = "service"`，`require` 三项全为假；
- `cgroup_dir`、`landlock` 为空，`write_roots`、`hidden_paths` 为空，`egress_tier = "allow"`；
- `oom_score_adj` 为空或在 −1000–1000 之内；
- 身份照常不得为 0。

不满足任一条都以 125 失败关闭（`step = "spec"`）。执行的步骤是 P1、P2、P4（仅当给出分数时）、主序列 1–5、8、9。第 6、7 步跳过，`applied` 记 `landlock.status = "not_enforced"`、`seccomp = null`、`cgroup = false`。

这条路径上 P4 不取 `max`：按给出的值写入，尽力而为（§4.10.2：`andromedad` 为 −800）。调低需要 `CAP_SYS_RESOURCE`，没有时内核返回 `EACCES`，此时保留继承的分数、继续启动；其他写入错误仍以 125 失败。规格文件与状态 FIFO 的约定和助手一样（§4.5.1）：init 先建 FIFO 并以非阻塞方式打开读端，再写规格、以 `env_clear()` 只带 0、1、2 运行 `andromeda-sandbox run --spawn <id>`。

助手不会写出这种规格：H3 拒绝 `kernel`，H5 拒绝 `kernel-daemon`，档位文件的 `accounts` 不接受 `kernel`（`schema`）。

#### 4.5.3 `applied` 记录

```json
{"stage":"applied","spawn_id":"3f0c9a1e-…","launch_digest":"…","program_resolved":"/usr/bin/cargo",
 "uid":1000,"gid":1000,"groups":[953],"no_new_privs":true,
 "rlimits":{"core":0,"nofile":65536,"cpu":null,"nproc":null,"as":null},
 "landlock":{"status":"fully_enforced","abi":6,"rules":183,"net":false,
             "scopes":["signal","abstract_unix_socket"],"skipped":[]},
 "seccomp":{"policy":"standard","inet":"allow"},
 "cgroup":true,"hidden_ok":true}
```

`seccomp` 在没有安装过滤器时为 `null`。`landlock.status` 取 crate 返回的 `fully_enforced | partially_enforced | not_enforced`；`skipped` 列出因列不出子项而整体不授予的子树（§4.7）；`seccomp.inet` ∈ `allow | deny_all | deny_dgram_raw`（§4.9.2）；`hidden_ok` 表示 `hidden_paths` 全部扣除成功：Landlock 完全生效，并且每个隐藏路径在施加 Landlock 之前以目标身份按原名打开成功（`O_PATH` + `RESOLVE_NO_SYMLINKS`）。Landlock 按名字扣除，一个不指向任何对象的隐藏路径（例如 T07 规则 M0 用 U+FFFD 拼出的非 UTF-8 挂载点、已经移走的挂载）或途经符号链接的隐藏路径什么也扣除不了，真实对象仍可按自己的名字读到，所以这时 `hidden_ok` 为假，任何打开错误（包括某一级目录的 `EACCES`）都按未证实处理（失败关闭）。

#### 4.5.4 自检 `andromeda-sandbox selfcheck`

助手启动时按 `workspace`（tool）与 `service-lisa`（harness）各派生一次，目标程序就是 `andromeda-sandbox selfcheck --json`：它在沙箱里尝试越界并报告。任一失败项让对应能力在报告里记为不可用，`selftest.<身份>.failed` 列出检查名。

| 检查 | 通过条件 |
|---|---|
| `uid` | `getuid() ≠ 0`；`setuid(0)` 为 `EPERM`；`CapEff` 为 0；`NoNewPrivs` 为 1 |
| `kernel_dir` | 打开 `${andromeda_home}/kernel` 失败 |
| `lisa_home` | （仅 tool）打开 `${lisa_home}` 失败 |
| `spawner_sock` | 连接 `/run/andromeda/spawner.sock` 失败 |
| `landlock_write` | 在 `/var/tmp/andromeda-probe-<id>/`（助手在每次自检前新建，root 所有、0777，不在任何写授予里，自检后删除）建文件，失败且错误为 `EACCES`/`EPERM`。DAC 允许而仍然失败，才能证明 Landlock 在起作用 |
| `seccomp` | `/proc/self/status` 的 `Seccomp` 为 2；`Seccomp_filters` 不少于助手自身的过滤器数加 2（Linux 5.9 起才有此行）；对自身 pidfd 的 `pidfd_getfd` 为 `EPERM` |
| `egress` | 以 TTL 1 连接 `192.0.2.1:9`（RFC 5737 文档地址），1 秒超时：装了出网过滤时应被立即拒绝 |
| `dns` | （仅 tool）连接 `127.0.0.1:53`：TCP 得到 `EHOSTUNREACH`（过滤表的“管理性禁止”），UDP 的 `send` 得到 `EPERM` 或随后得到 `EHOSTUNREACH`（#157 决定，§4.9.4） |
| `pm_identity` | （仅 apt 通道，代替 `uid`）四个 UID、GID 槽位为 0；`CapBnd`、`CapPrm`、`CapEff`、`CapInh` 恰为五个包管理能力；`CapAmb` 为 0；`NoNewPrivs` 为 1 |
| `pm_sockets` | （仅 apt 通道）`socketpair(AF_UNIX)`、`socket(AF_UNIX)`、`socket(AF_INET, SOCK_DGRAM)` 都是 `EPERM` |
| `pm_connect` | （仅 apt 通道）TCP 连接代理端口的下一个端口为 `EACCES`（Landlock），不是 `ECONNREFUSED` |

apt 通道（§4.4.3）的自检由工作进程以启动器的 root 模式运行：网络计划、代理端口 9、`--package-manager 9`，另有 `kernel_dir`、`spawner_sock`、`landlock_write`（探测目录 `/var/tmp/andromeda-pm-probe-<id>`）、`seccomp`。对有 `DAC_OVERRIDE` 的 root，这几项只有 Landlock 与 seccomp 能让它们通过。结果记在 `selftest.package_manager`，不通过则 `root_package_manager.available` 为假；运行中的 apt 占着工作进程时，刷新保留上一次的结果。主助手最多等 69 秒，比工作进程自己的最坏情况多 15 秒：每次自检 20 秒墙钟、2 秒读完管道、5 秒清场，第一次通过时为定模式再跑一遍，共 54 秒（此前只等 30 秒，启动慢一点就误判工作进程卡住）。超时或工作进程已不在时，通道停用到助手重启，日志写明原因，结果记为 `not_run`，不留着上一次的通过（`the_slowest_selfcheck_is_waited_for`、`a_selfcheck_without_an_answer_did_not_run`）。

实现（T06-9）：检查在 [`launcher/selfcheck.rs`](../../../crates/andromeda-executor/src/launcher/selfcheck.rs)，助手一侧在 [`spawner/selftest.rs`](../../../crates/andromeda-executor/src/spawner/selftest.rs)。

- **派生方式**：与客户端的 `spawn` 走同一条路径（H2–H12、cgroup、启动器），`kind = exec`，`network = none`，cwd 为 `/`，环境为空，标准输入与标准错误接 null，`label = "selfcheck"`。15 秒内未退出就按组 KILL，记为 `spawn` 失败。派生按**启动时的报告**解析（seccomp 档位、Landlock 端口、是否建 cgroup），而客户端的派生按当前报告：自检检验的正是启动时的声称；若按一次刷新后已经撤回了包过滤的当前报告解析，`egress` 检查会在 `deny_all` 下运行，`socket()` 被拒也算通过，下一次刷新又把过滤器声称回来（#146 review）。
- **只查声称的能力**：`require` 取报告里声称的全部机制（Landlock 文件规则、seccomp，已委派时还有 cgroup）。`landlock_write` 只在声称 Landlock 时检查，`seccomp` 只在 `seccomp.available` 时检查，`egress` 只在包过滤生效（`installed` 且 `verified_at` 非空）时检查，`dns` 同条件且只对 tool（T06-12 起；声称生效时每 60 秒重跑一次自检，§4.9.4）。内核本就没有的机制不算自检失败，由 T07 按缺失特征处理，不重复计入 `sandbox_selftest_failed`。
- **只有拒绝才算通过**：`kernel_dir`、`lisa_home`、`spawner_sock` 要求 `EACCES` 或 `EPERM`；路径不存在（`ENOENT`）、socket 没人监听（`ECONNREFUSED`）不证明任何边界，记为失败。`egress` 只看 `connect()`：包过滤以 TCP reset 拒绝，所以只有 1 秒内的 `ECONNREFUSED` 通过；`socket()` 被拒、网络不可达、超时都是失败。SYN 以 TTL 1 发出：第一跳路由器以“超时”丢弃它（`EHOSTUNREACH`），上游防火墙回的 reset 因此冒充不了本机过滤表的 reset（#157 review）。剩下的冒充只有两种：第一跳在 prerouting 就以 reset 拒绝发往 `192.0.2.1` 的包，或者本机另一张表恰好拒绝了这个地址。`dns` 同理只认过滤表特有的结果：没有监听的端口回 `ECONNREFUSED`，解析器会应答，都算失败。
- **启动失败的机制**：启动器在 `landlock`、`seccomp` 或 `cgroup` 步失败，说明该机制施加不上，记为 `landlock_write`、`seccomp` 或 `cgroup` 失败，去掉这项要求再跑一次，其余检查照常进行。`cgroup` 这一项证明入组真的可行（启动器没有 `CAP_DAC_OVERRIDE`，§4.10.1）。其他任何失败（档位缺失、启动器失败、超时、报告不可信）记为 `spawn`。
- **不让 Landlock 掩盖 DAC**：生产档位带 `@kernel_private`、`@tool_private` 拒绝集合，施加 Landlock 时 `kernel_dir`、`lisa_home` 打不开可能只是 Landlock 挡住的。UID 分离是第一道防线（§4.11），所以施加过 Landlock 的那一轮之后，再不施加 Landlock 跑一次 `uid`、`kernel_dir`、`lisa_home`、`spawner_sock`，失败一并计入。
- **报告必须可信**：自检进程 `execve` 之后可以被同身份的进程转储，别的进程能往它的输出里写。所以只接受正常退出、退出码为 0 或 1、且 0 当且仅当报告全部通过的结果；报告里每个检查名至多出现一次，且必须是请求过的，否则整份报告作废，记为 `spawn`。
- **撤回**：两个身份任一失败都撤回全局能力。`uid`、`kernel_dir`、`lisa_home`、`spawner_sock` 撤回 `uid_separation`；`landlock_write` 撤回 `landlock.fs/net/scopes`，`backend` 改为 `linux-uid`（`landlock.abi` 保留为内核事实）；`seccomp` 撤回 `seccomp.available`；`egress` 与 `dns` 撤回 `egress_filter.installed` 并清空 `verified_at`；`cgroup` 撤回 `cgroup.delegated`（之后的派生不再建 cgroup）。`spawn` 与 `not_run` 什么都没有确认，以上全部撤回（与 `attest` 的处理一致）。
- **重跑**：`{"type":"capabilities","refresh":true}` 以启动时的报告为基础重跑；结果与上次不同时，向所有控制连接推送 `capabilities_changed`。同一时刻只跑一次自检。某个身份的自检派生没有被准入（`kill_all` 之后账户被冻结，H4；活跃派生数或速率到了上限，H12）时，这个身份这一轮什么也没学到，沿用它上一次的结果；另一个身份照常检查（#157 re-review：被冻结的 tool 曾让 harness 的检查也一起跳过，冻结期间删表也不会被发现）。两个都没被准入时保留上一次的报告，不撤回、不推送（#157 review：之前紧急停止期间与高负载下姿态每 60 秒翻转一次）。代价是被冻结身份的结果可能过时，最多到下一轮准入成功为止；冻结期间该账户本来也起不了新的派生。H12 拒绝之后不重试，这一轮的那个身份要等下一分钟。
- **输出**：`--json` 打印一行 `{"checks":[{"name","ok","detail"}]}`，否则逐行打印；全部通过退出 0，否则退出 1。参数：`--kernel-dir`、`--spawner-sock`（必填），`--lisa-home`、`--probe-dir`、`--seccomp <助手的过滤器数>`、`--egress`、`--dns`（各自开启对应检查）。`seccomp` 检查要求过滤器数至少比助手多 `FILTERS`（x86_64 为 3，其余为 2，§4.8）。
- **客户端**：`SpawnerClient` 在握手时就订阅推送，第一个 `subscribe()` 拿到握手以来的全部推送，`HelperBackend::new` 因此不会漏掉 `hello_ok` 之后、它订阅之前到达的 `capabilities_changed`。

与原设计的两处差异：

1. 探测目录原定“属主为目标身份、0700”。自检在第 8 步之后运行，助手已经没有 `CAP_CHOWN`；而属主为目标身份的目录放在粘滞位的 `/var/tmp` 下，没有 `CAP_FOWNER` 的 root 也删不掉。改为 root 所有、0777：DAC 仍然允许写，助手作为属主可以删除，目录无粘滞位，所以里面任何人建的文件也能删除。
2. `seccomp` 原定以 `ptrace(PTRACE_TRACEME)` 为 `EPERM` 为准。`ptrace` 没有安全封装，而工作区禁止 `unsafe`，所以改用同属“窥视其他进程”一组、rustix 有安全接口的 `pidfd_getfd`：对自身无需任何特权，没有过滤器时一定成功。容器运行时自己的过滤器（如 Docker 默认档）也会拒绝 `pidfd_getfd`，只看行为会把容器的过滤器当成我们的，所以再比对过滤器数。

对抗测试（[`tests/launcher_linux.rs`](../../../crates/andromeda-executor/tests/launcher_linux.rs)，需要 root）：在 DAC 处处放行（内核目录可读、socket 可连、探测目录可写）的目录树上，不经沙箱以 `nobody` 运行，每一项检查都必须失败；以 root 运行时 `uid` 写明“running as root”；经启动器施加 Landlock 与 seccomp 后，同样的检查全部通过。[`tests/spawner_linux.rs`](../../../crates/andromeda-executor/tests/spawner_linux.rs) 断言两个身份的自检都通过、重跑不改变报告；缺少 `service-lisa` 档位时 harness 的自检记为 `spawn`，`uid_separation`、Landlock、seccomp 全部撤回，`backend` 为 `linux-uid`；内核目录对所有人可读时，即使 Landlock 的拒绝集合挡住了它，不施加 Landlock 的那一轮仍让两个身份记 `kernel_dir` 失败、撤回 `uid_separation`（`landlock_does_not_mask_a_dac_hole_in_the_uid_checks`）。不存在的路径与没人监听的 socket 不算拒绝（`a_missing_path_or_a_dead_socket_is_not_a_refusal`）；`deny_all` 下 `socket()` 被拒时 `egress` 失败（`a_refused_socket_does_not_confirm_the_egress_filter`）。单元测试：被杀、退出码与报告矛盾、重复或未请求的检查名、无法解析的输出都作废（`only_an_honest_report_counts`）；握手后立刻到达的推送不丢（`a_push_right_after_the_handshake_is_not_lost`）。

未做：在启动器路径里单独弄坏一个机制、看是否只撤回那一项的助手级测试（需要专门的档位），以及启动器某一步失败后的重试路径的端到端测试；撤回本身由 `apply` 的单元测试与上面的端到端测试覆盖。最坏情况下 `READY=1` 之前的自检时间是 2 个身份 ×（至多 4 次尝试 + 1 次不施加 Landlock 的 UID 检查）×（15 秒 + 5 秒宽限），apt 通道开着时再加至多 10 秒等它就绪与 69 秒自检（§4.4.3），超过 systemd 默认的 `TimeoutStartSec`（90 秒），T12 的单元文件需要设置它。

### 4.6 crate 选型（提案）

| 用途 | crate | 许可 | 用到的接口（**待核实**：API 名称未经编译核对） |
|---|---|---|---|
| UID/GID/组、rlimit、prctl、setsid、mkfifo、对端凭据 | `rustix`（已在锁文件，1.x） | Apache-2.0 / MIT | `thread::set_thread_groups`、`set_thread_res_gid`、`set_thread_res_uid`（启动器单线程，线程级系统调用等同进程级）、`process::setrlimit`、`thread::set_no_new_privs`、`process::setsid`、`fs::mknodat`（FIFO）、`net::sockopt::socket_peercred` |
| Landlock | `landlock` | Apache-2.0 / MIT | `Ruleset::default().handle_access(AccessFs::from_all(abi))`、`handle_access(AccessNet::ConnectTcp)`、作用域接口、`create()`、`add_rules(path_beneath_rules(…))`、`restrict_self()` → `RestrictionStatus { ruleset, no_new_privs }`；`CompatLevel::BestEffort` / `HardRequirement` |
| seccomp | `seccompiler`（Firecracker） | Apache-2.0 | `SeccompFilter::new(rules, mismatch_action = Allow, match_action = Errno(EPERM), arch)`、带 `MaskedEq` 的参数条件、`BpfProgram`、`apply_filter` |
| 能力集 | `caps` | MIT / Apache-2.0 | `caps::drop`、`caps::set`、`CapSet::{Bounding, Permitted, Effective, Inheritable, Ambient}` |
| `kill(-1, SIGKILL)` | `nix`（只开 `signal` feature） | MIT | `sys::signal::kill(Pid::from_raw(-1), SIGKILL)`。若 rustix 有等价接口则不引入 nix |
| 出网过滤 | 不引入 netlink crate；助手调用镜像内的 `/usr/sbin/nft -f -` 与 `nft -j list table inet andromeda` | — | 需要 T12 把 `nftables` 包装进镜像 |
| 异步与子进程 | `tokio`（已有）：助手用 current-thread 运行时、`process::Command`、`net::UnixListener` | MIT | — |

启动器不用异步运行时、保持单线程：Landlock 的 `restrict_self` 与 seccomp 都只作用于调用线程，exec 之后进程也只剩这一个线程。所有系统调用都经安全 API，我们自己的代码保持 `unsafe_code = "forbid"`。

### 4.7 Landlock 规则编译

处理的访问权取当前 ABI 支持的全部（`BestEffort`）。授予分三类：

| 授予 | 权限 |
|---|---|
| 读 | `READ_FILE READ_DIR EXECUTE` |
| 写 | 读 + `WRITE_FILE MAKE_DIR MAKE_REG MAKE_SYM MAKE_FIFO MAKE_SOCK REMOVE_DIR REMOVE_FILE` + `REFER`（ABI ≥ 2）+ `TRUNCATE`（ABI ≥ 3）。**永不**授予 `MAKE_CHAR`、`MAKE_BLOCK` |
| 设备 | `READ_FILE WRITE_FILE` + `IOCTL_DEV`（ABI ≥ 5）；`/dev/pts` 另加 `READ_DIR`；`/dev/shm` 按写授予 |

Landlock 只能授予，不能在已授予的子树里再扣除。所以“读 `/` 但不读 `kernel/`”要展开成兄弟节点：

```text
expand(R, X)        # R：授予根；X：排除集合（拒绝集合 ∪ hidden_paths），全部先解析为真实路径
  若 R 与 X 中任何路径都没有祖先/后代关系 → 输出 R
  若 R ∈ X，或 R 在某个 x ∈ X 之下      → 输出空
  否则（某个 x 在 R 之下）               → 对 R 的每个直接子项 c：expand(R/c, X)
       列不出 R 的子项（EACCES 等）      → 整个 R 不授予，记入 applied.landlock.skipped
```

例：读 `/`，排除 `/var/lib/andromeda/{kernel,generations,logs,lisa}`、`/etc/andromeda`、`/run/andromeda`、`/run/andromeda-sandbox`、`/boot` 与个人数据挂载，展开结果是 `/` 的其余子项、`/var` 中除 `lib` 外的子项……直到被排除路径的兄弟节点。写授予按同样方式扣除。展开在启动器里、降权之后执行。

实现（T06-4）：展开算法在 [`launcher/expand.rs`](../../../crates/andromeda-executor/src/launcher/expand.rs)，施加在 [`launcher/landlock.rs`](../../../crates/andromeda-executor/src/launcher/landlock.rs)。实现中的取舍：

- **只比较真实路径。** 排除按路径前缀判断，而同一个对象可以有多种写法：`${workspace}` 展开成 `/workspace` 与 `$ANDROMEDA_HOME/workspace`，T12 §4.5 的两种容器布局里其中一个是指向另一个的符号链接；隐藏路径取自 mountinfo，只有真实路径一种写法；`$ANDROMEDA_HOME` 本身也可能在符号链接之后。按字面比较时，`$ANDROMEDA_HOME/workspace` 与 `/workspace/code` 看不出关系，整个根被授予，个人挂载随之可读可写（#138 review）。所以启动器在降权之后、以目标身份，先把每个档位授予根（`read`、`write`、`devices`）解析为真实路径（`canonicalize`），把每个排除项（拒绝集合 ∪ `hidden_paths`）也解析为真实路径（尚不存在的路径按其最深的已存在祖先解析，例如之后才创建的 `/run/andromeda`；完全解析不了时保留原样），然后只拿真实路径比较。解析到同一真实路径的根只授予一次。隐藏路径另受 §4.5.3 的规则约束：途经符号链接时按目标扣除，但 `hidden_ok` 仍为假。对抗测试：`a_grant_root_through_a_symlink_keeps_hidden_paths_hidden`（写根是符号链接，隐藏路径在其目标之下，读、写、列目录、新建都被拒）、`an_exclusion_behind_a_symlink_is_carved_out_at_its_real_path`。
- **按描述符展开，打开之后不再回到路径。** 根以 `openat2(O_PATH, RESOLVE_NO_SYMLINKS)` 打开真实路径；子项经父目录的描述符列出（`openat(fd, ".")` 后 `getdents`），逐个以 `openat2(父 fd, 名字, O_PATH|O_NOFOLLOW, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` 相对父目录打开，对该描述符 `fstat` 判断类型，递归也沿描述符进行，授予用的就是这个描述符（`PathBeneath::new(fd)`）。列目录与打开之间把子目录换成符号链接，打开得到的是链接本身，不授予；旧实现按完整路径经 `PathFd` 重新打开并跟随链接，会把链接目标整个授予。单元测试 `a_child_swapped_for_a_symlink_after_listing_is_not_granted` 在列目录之后、打开子项之前用钩子确定性地换掉目录。路径只用于与排除项比较和填写 `skipped`。
- **符号链接子项不授予。** 展开时遇到符号链接（如 `/bin → usr/bin`、`/var/run → /run`）一律跳过：授予链接等于授予其目标（`/var/run` 会把整个 `/run` 连同被排除的 `/run/andromeda` 一起授予）。Landlock 按解析后的真实对象判定，经链接的访问落到目标所在的授予上，所以跳过不会误拒。
- **请求的写根不跟随符号链接。** 请求里的 `write_roots` 由 `andromedad` 解析过符号链接，但它们可以尚不存在；工具账户有机会在启动器打开之前，把这个位置换成一个符号链接。所以启动器以 `openat2(RESOLVE_NO_SYMLINKS)` 打开每个请求的写根（于是它的真实路径就是它自己），打开失败的（任何一级是符号链接、`ENOENT`、`EACCES`、旧容器 seccomp 配置拦截 `openat2` 时的 `EPERM` 等）一律不授予，并列入 `skipped`。对抗测试：写根 `link` 指向 DAC 允许写的 `secret` 时，写入被拒，`skipped` 只含 `link`；不存在的写根也列入 `skipped`（`every_requested_write_root_that_cannot_be_opened_is_skipped`）。
- 普通文件只授予文件类访问权（`AccessFs::from_file`），目录才授予 `READ_DIR` 等目录权。档位授予根不存在时不授予，也不报错；解析或打开失败（如 `EACCES`）时不授予，并列入 `skipped`。
- **处理的 ABI 上限为 6。** `landlock` 0.4.8 已认识 ABI 7（6.15）、8（7.0）、9（7.1，新增 `RESOLVE_UNIX`：连接命名 UNIX socket 也受文件规则约束）与 10（7.2）。在 ABI 9 及以上处理全部访问权会把 `andromedad.sock` 也挡在外面，而工具按 00 §2.3 需要连它读健康与姿态，所以本实现只处理到 ABI 6 的访问权；“连接命名 UNIX socket 不受 Landlock 文件规则约束”在 ABI ≤ 8 上成立（来源：`landlock` 0.4.8 `src/fs.rs`）。
- **ABI 探测**：以 `HardRequirement` 依次创建要求 ABI 6、5……1 全部特性（文件权、ABI 4 起的 TCP、ABI 6 的作用域）的规则集，第一个创建成功的即内核 ABI；只创建不施加，不限制调用进程。助手的能力报告同样用它（`linux-landlock` 当且仅当探测成功，T06-9 的自检再加确认）。
- **规则来源**：档位的授予由助手展开后放进规格文件的 `resolved.landlock`（`{read, write, devices, exclude, scopes, connect_ports}`），启动器在降权后自己完成展开（排除集合再加上请求的 `hidden_paths`，写授予再加上 `write_roots`）。启动器不再重读档位文件：规格文件与请求同在 root 专属目录，信任级别相同；这与 §4.5.1“启动器再执行一遍 H5”不同，H5 的检查留在助手。
- `require.landlock` 为真时只接受 `fully_enforced`，其余（含 `partially_enforced`）以 125 失败；为假时不施加，`applied.landlock.status = "not_enforced"`。`connect_ports`（[`spawner::connect_ports`](../../../crates/andromeda-executor/src/spawner/mod.rs)）只在档位 `landlock_net = true` 且没有包过滤时设：`gateway_only`、`allowlist` 为 `[7780]`，`none` 为空表（哪里都连不上，没有 seccomp 时也一样），`full` 不设（没有包过滤时 `full` 在 `andromedad` 与助手两处都被拒）（发布阻塞项 36）。
- 对抗测试（需要 root）：属目标身份、DAC 允许写的目录在授予之外写入失败；排除子树经直接路径与经符号链接都读不到；`hidden_paths` 从所有授予中扣除，而不指向任何对象或途经符号链接的隐藏路径让 `hidden_ok` 为假（`a_hidden_path_that_names_nothing_or_a_symlink_is_not_hidden`）；系统读取与 `/dev/null` 写入不受影响；`workspace` 档位下 `/tmp` 可写、`/var/tmp`（DAC 1777）不可写；写授予与只读或被排除目录之间两个方向的跨目录 rename、link 都被拒（REFER，`renames_and_links_never_cross_a_grant_boundary`，对照组不施加 Landlock 时全部成功）；ABI ≥ 3 时只读授予、DAC 可写的文件不能 `truncate(2)`（`a_read_only_grant_cannot_be_truncated_from_abi_3`）；ABI ≥ 4 设了 `connect_ports` 时连其他端口被拒（`tcp_connect_is_limited_to_the_listed_ports_from_abi_4`）；要求 Landlock 而内核没有（`probe_abi() == None`，测试里用 seccomp 让 `landlock_create_ruleset` 返回 `ENOSYS`）时以 125 退出（`a_required_landlock_on_a_kernel_without_it_fails_closed`），`partially_enforced` 同样以 125 退出（构建出的规则集本身不会部分生效，所以这条由单元测试 `a_required_landlock_that_is_not_fully_enforced_exits_125` 锁定映射）。这些测试在没有 Landlock 的内核上跳过；CI 的两个 root 环境设置 `ANDROMEDA_REQUIRE_LANDLOCK=1`，此时缺少 Landlock 让测试失败而不是什么都没测就通过。在内核 6.8（ABI 4）的容器与 CI 的 ubuntu runner 上验证。

已知后果：

- `/etc` 下百余个子项各占一条规则（目标值：编译加施加 ≤ 10 ms）。展开之后才新建在被展开目录下的顶层项（例如新装软件包在 `/etc` 下建的目录）对已经运行的沙箱不可见，对新启动的可见。
- 同一目录以两个路径出现（`/workspace` 与 `$ANDROMEDA_HOME/workspace`）时，解析到同一真实路径，只授予一次；经别名的访问由 Landlock 按真实对象判定。
- 隐藏靠的是在被展开的目录上不放规则。一个能写隐藏挂载某个祖先目录、又不受同一套规则约束的进程，可以把挂载连同其上级目录 rename 到已授予的目录之下（rename 只拒绝挂载点本身）；工具账户的其他沙箱进程受同一组排除约束，在被展开的目录里没有建、删条目的权限，做不到这一点。
- ABI 1（内核 5.13–5.18，待核实）不处理 `REFER`，跨目录 rename/link 一律 `EXDEV`，`mv` 会退回复制。
- 在已授予目录之下新出现的挂载，其内容同样被授予（Landlock 沿路径向上查规则，待核实）。所以出现新的个人数据挂载时必须重建沙箱（§4.14）。

### 4.8 seccomp 策略

默认放行、显式拒绝：白名单在多架构和任意工具链下太脆弱（例外是下面按网络需求追加的 socket 族规则，见实现说明）。架构不符或 x86_64 上的 x32 调用 → `KILL_PROCESS`；命中 → `ERRNO(EPERM)`；`clone3` → `ERRNO(ENOSYS)`，让 libc 回退到可以检查标志参数的 `clone`。v0.2 只有一个内置策略 `standard`，全部档位共用；按网络需求追加的规则见最后两行。

| 组 | 拒绝的调用 |
|---|---|
| 内核与系统 | `init_module finit_module delete_module kexec_load kexec_file_load reboot swapon swapoff syslog acct settimeofday clock_settime clock_adjtime adjtimex sethostname setdomainname iopl ioperm quotactl quotactl_fd vhangup` |
| 挂载与命名空间 | `mount umount2 pivot_root chroot move_mount open_tree fsopen fsconfig fsmount fspick mount_setattr unshare setns`；`clone` 带任一 `CLONE_NEW*` 标志；`clone3` |
| 进程间窥探 | `ptrace process_vm_readv process_vm_writev kcmp pidfd_getfd perf_event_open bpf userfaultfd` |
| 密钥环 | `add_key request_key keyctl` |
| io_uring | `io_uring_setup io_uring_enter io_uring_register`（可绕过对 `socket` 的过滤） |
| 句柄 | `open_by_handle_at name_to_handle_at` |
| 终端注入 | `ioctl(*, TIOCSTI)`、`ioctl(*, TIOCLINUX)`、`ioctl(*, TIOCSETD)`（T06-18：换行规程。参数是指针，过滤器无法只放行 `N_TTY`，整条拒绝；别的规程会走到少用的内核代码，`n_gsm` 出过 CVE，且在 `dev.tty.ldisc_autoload = 1` 时按需加载模块。workspace 档位授予 `/dev/ptmx`，不带终端的目标也能自己开一个终端来试，所以与 PTY 功能无关地拒绝） |
| socket 族 | `socket(AF_PACKET / AF_KEY / AF_VSOCK / AF_BLUETOOTH, …)`。拒绝 `AF_VSOCK` 是为了在 macOS guest 里防止直连宿主 |
| 追加：`none` 且无包过滤 | `socket`/`socketpair` 只放行 `AF_UNIX`、`AF_NETLINK`，其余族一律拒绝（`seccomp.inet = "deny_all"`） |
| 追加：`gateway_only` 且无包过滤 | `socket`/`socketpair` 只放行 `AF_UNIX`、`AF_NETLINK`、`AF_INET*`，且拒绝 `socket(AF_INET*, SOCK_DGRAM / SOCK_RAW)`，类型参数按 `0xf` 掩码比较（`deny_dgram_raw`） |

实现（T06-5）：[`launcher/seccomp.rs`](../../../crates/andromeda-executor/src/launcher/seccomp.rs)，用 `seccompiler` 0.5（Apache-2.0 OR BSD-3-Clause）编译 BPF，系统调用号取自 `libc` 的 `SYS_*` 常量（按编译目标架构，`iopl`、`ioperm` 只在 x86_64；x86_64、aarch64、riscv64 以外的目标以 `compile_error!` 拒绝编译）。实现为叠加的过滤器：一个对上表命中返回 `EPERM`，另一个只对 `clone3` 返回 `ENOSYS`。分成两个是 `seccompiler` 接口的限制（一个 `SeccompFilter` 只有一个命中动作），不是 seccomp 本身的限制。架构校验由 `seccompiler` 嵌入，不符即 `KILL_PROCESS`。`clone` 按 `CLONE_NEWNS`、`NEWCGROUP`、`NEWUTS`、`NEWIPC`、`NEWUSER`、`NEWPID`、`NEWNET` 各一条掩码规则检查第一个参数；`CLONE_NEWTIME`（0x80）与 `clone` 的退出信号字节重叠，只能经 `clone3` 与 `unshare` 使用，而这两者都已拒绝。`ioctl` 比较第二个参数的低 32 位。容器运行时自带的过滤器照常生效，本策略叠加在其上。

- **x32（#139 review）。** x86_64 的 x32 ABI 用同一个 `AUDIT_ARCH_X86_64`，只在调用号上多一个 `0x40000000` 位，所以按调用号匹配的规则一条也匹配不上，最后落到默认的放行：内核开着 x32 时 `syscall(0x40000000|272, CLONE_NEWUSER)` 就是 `unshare`，`socket`、`mount`、`bpf` 等同理。x86_64 上因此再装第三个手写的过滤器（`seccompiler::sock_filter` 的字段是公开的，不需要 `unsafe`）：架构不符或调用号 ≥ `0x40000000`（`-1` 除外，它不是调用，与 libseccomp 一致）即 `KILL_PROCESS`。过滤器在调用分派之前执行，所以内核没有 x32 时同样杀进程。
- **socket 族按白名单（#139 review）。** `deny_all` 只放行 `AF_UNIX` 与 `AF_NETLINK`（`socket` 与 `socketpair` 同一条规则：族不等于其中任何一个即 `EPERM`）。按族拒绝挡不住在内核里自己开传输的族：`AF_SMC` 在对端不支持 SMC 时退回普通 TCP，那个 TCP socket 由内核创建，seccomp 看不到；`AF_RXRPC`、`AF_RDS` 同理带 UDP 或 TCP。`deny_dgram_raw` 也改为白名单（`AF_UNIX`、`AF_NETLINK`、`AF_INET`、`AF_INET6`，后两者再拒绝 `SOCK_DGRAM`、`SOCK_RAW`），因为同一类绕过会让 `gateway_only` 的 `partial` 声称落空。`allow` 档位保留上表的按族拒绝：用它的派生要么有包过滤，要么没有网络限制。

能力报告里的 `seccomp.available` 取 `/proc/self/status` 有无 `Seccomp_filters:` 行（只有 `CONFIG_SECCOMP_FILTER` 才有；`Seccomp:` 行在只支持 strict 模式时也有），T06-9 的自检确认能否真正加过滤器。

测试：单元测试用一个小的 BPF 解释器逐条执行编译出的过滤器，覆盖拒绝列表的每一项、每个 `CLONE_NEW*` 掩码（含与 fork、线程标志及高位的组合）、`TIOCSTI`/`TIOCLINUX`/`TIOCSETD`（标准策略各档位与 apt 通道的策略都拒绝，高位不影响；`TCGETS`、`TIOCGWINSZ`、`TIOCSWINSZ`、`TIOCGETD`、`TIOCSCTTY` 放行）、各档位的 socket 族（`deny_all` 下 0–63 每个族）、x32 过滤器（任何架构上都运行）与外来架构。对抗测试（需要 root，[`tests/launcher_linux.rs`](../../../crates/andromeda-executor/tests/launcher_linux.rs)）以原始系统调用探测：基线（不施加）下目标能建 user namespace，施加后 `unshare(CLONE_NEWUSER)` 与 `clone(CLONE_NEWUSER)` 为 `EPERM`、`clone3` 为 `ENOSYS` 而多线程的 python3 照常启动、过滤器数加 `FILTERS`（x86_64 为 3，其余为 2）、x86_64 上 x32 的 `unshare` 被 `SIGSYS` 杀掉；A13：`deny_all` 下 `AF_SMC`、`AF_PACKET`、`AF_VSOCK`、`AF_INET` 都被拒；拒绝列表逐项为 `EPERM`，`TIOCSTI` 为 `EPERM`（A7、A16）；在目标自己的终端上（`a_terminal_becomes_the_targets_controlling_terminal`），基线下目标能把自己的规程设为 `N_TTY`、`TIOCSTI` 与 `TIOCLINUX` 都不是 `EPERM`，施加后三者都是 `EPERM`；外层过滤器让 `seccomp(2)` 失败时启动器以 125 退出。x32 的端到端检查只在 x86_64 runner 上跑（arm64 没有 x32）。

残余风险：拒绝列表会随新系统调用过时，例如 Linux 6.15 的 `open_tree_attr` 未列入（`libc` 0.2.189 也还没有它的常量）；`AF_INET` 加 `SOCK_PACKET`（类型 10）会被内核转成 packet socket，绕过 `allow` 档位的 `AF_PACKET` 规则，目标没有 `CAP_NET_RAW`，目前无害。

代价：工作区里的 `gdb`、`strace` 不可用（需要时以后加 `debug` 策略，不在 v0.2）；沙箱内的 bubblewrap、rootless 容器不可用，这是有意的，user namespace 是很大的内核攻击面。

### 4.9 网络模式与出网控制

#### 4.9.1 强制层级

| 层 | 条件 | 能做到什么 |
|---|---|---|
| `pf` | 助手启动时持有 `CAP_NET_ADMIN`，规则装载并回读成功（§4.9.4） | 机器级：`lisa`、`agent` 发出的包只能去回环；外网只能经代理 |
| `landlock_net` | Landlock ABI ≥ 4（内核 6.7+，待核实） | 进程级：只能按**端口**限制 TCP connect/bind，不能按地址，不管 UDP |
| `seccomp_inet` | seccomp 可用 | 进程级：整族拒绝 `AF_INET*`，或只拒其中的 UDP/RAW |
| `proxy_env` | 恒有 | 协作式：只设置 `HTTP(S)_PROXY`，程序可以无视 |
| `netns`（v0.3，T06-18，未实现） | 助手持有 `CAP_SYS_ADMIN`，或可用非特权 user namespace | 每次执行一个网络命名空间，代理入口靠把监听 fd 经 `SCM_RIGHTS` 交给 `andromedad`。v0.2.0 不做（用户 2026-12-13 为 Q3 选了端口规则，选项 B；这是选项 A，记为 v0.3）：Docker 里要 `--cap-add SYS_ADMIN`，默认的 `docker run` 没有 |

#### 4.9.2 四种需求 × 可用层级

| `NetworkNeed` | 有 `pf` | 无 `pf`，有 `landlock_net` | 只有 seccomp | 本次执行的强制等级 |
|---|---|---|---|---|
| `none` | 不发代理凭据；回环可用（含本机测试服务），外网被 `pf` 丢弃 | 同右 | `seccomp.inet = deny_all`：**回环也不可用** | `kernel` |
| `gateway_only` | 不发代理凭据；可达 `127.0.0.1:7780` 与其他回环服务，工具账户到 LISA 的 5757 被拒 | 档位 `landlock_net = true` 时只允许 connect 到端口 7780（任意地址）；另加 `deny_dgram_raw` | `deny_dgram_raw`，TCP 不限 | `kernel` / `partial` / `cooperative` |
| `allowlist` | 发凭据，代理按信封的 `Network` 授权放行 | 档位 `landlock_net = true` 时只允许 connect 到端口 7780（Q3，发布阻塞项 36）；代理环境变量 | 只设代理环境变量 | `kernel` / `partial` / `cooperative` |
| `full` | 发凭据，代理放行任意主机（`deny_host` 与内网段仍拒） | **拒绝执行**（`posture_violation`）：Landlock 只能放行列出的端口，无法“放行其余、只拒 5757” | 同左 | `kernel`（仅限经代理的 TCP）/ 拒绝 / 拒绝 |

**Q3 的机主隔离（用户 2026-12-13 的决定，选项 B，发布阻塞项 36）**：执行器启动的工具进程连不到 LISA 的机主端口 5757。有 `pf`（容器带 `NET_ADMIN`）时，nft 对工具账户发往回环 5757 的包 `reject with tcp reset`（§4.9.4）。没有 `pf` 时：`none` 没有 IP 套接字（seccomp `deny_all`），Landlock 的连接表也是空的；`gateway_only`、`allowlist` 由 Landlock（ABI ≥ 4，内核 6.7+）只放行 connect 到 7780，LISA 的 5757 与回环上的其他服务一律 `EACCES`（`allowlist` 的强制等级因此从 `cooperative` 升到 `partial`），而且 IP 套接字只能是 TCP。seccomp 的 `deny_dgram_raw` 档是一张族的放行表，其余一律 `EPERM`：
  - `AF_UNIX`：本机的进程间通信（管道之外的那一半）；
  - `AF_NETLINK`，且只许 `NETLINK_ROUTE`（协议 0）：只通到本机内核的路由与地址查询，不是去别的主机的传输；`getaddrinfo` 的 `AI_ADDRCONFIG` 与各运行时要用它。其他 netlink 协议（`NETLINK_USERSOCK`、审计、uevent、netfilter 等）扩大内核的攻击面或通到用户态的监听者，用不着，一律拒绝（协调方，#452；`deny_all` 档与 apt 通道同样只许 `NETLINK_ROUTE`）；
  - `AF_INET`、`AF_INET6`：只放行 `SOCK_STREAM`，协议为 0 或 `IPPROTO_TCP`。数据报、原始套接字、`SOCK_SEQPACKET` 等其他类型，以及协议为 MPTCP（262）、SCTP（132）等的流套接字一律拒绝；`AF_SMC`（43）、`AF_RDS`、`AF_RXRPC` 等族不在表里。
  - **TCP Fast Open**：带 `MSG_FASTOPEN` 的发送自己打开连接，走 `tcp_sendmsg_fastopen`，不经过 Landlock 规则所在的 `socket_connect` 钩子（#452 复审），所以这一档里 `sendto`、`sendmsg`、`sendmmsg` 的标志含 `MSG_FASTOPEN` 时一律 `EPERM`；`TCP_FASTOPEN_CONNECT` 把握手推迟到第一次发送，但 `connect()` 本身仍经过这个钩子，规则看得到：`tests/spawner_linux.rs` 的 A13:tfo_connect 与 `G-S1/q3` 都实际运行这条路径（设这个选项、`connect` 到 5757、发出一个 HTTP 请求），要求得到 Landlock 的 `EACCES`、LISA 不应答。
  - **主机侧的残留**（写明）：主机上挂在 `update_socket_protocol` 上的 BPF 程序可以把一个协议为 0 的流套接字悄悄改成 MPTCP；这要主机的 root，不在执行器能管的范围内。
  为什么够用：这样的运行只有出网代理这一条出路（7780，HTTP `CONNECT` 或绝对 URI），代理替它解析名字，所以不需要 UDP，也不需要 DNS；而 Landlock 的 TCP 钩子看不到的传输都开不出来，绕不过连接规则（#452 评审；`allowlist` 原先在没有 `pf` 时是 `allow` 档）。出厂档位里会执行工具的 `workspace`、`readonly`、`desktop`、`network-none`、`package-install` 都设 `landlock_net = true`（`connect_ports` 与 `egress_tier`，[`spawner/mod.rs`](../../../crates/andromeda-executor/src/spawner/mod.rs)）；`full` 保留所有端口，Landlock 表达不了，所以在没有 `pf` 时 `ExecService::start` 以 `posture_violation` 拒绝，助手也拒绝派生（`spawner::refused_network`，`spawn_failed` 的 `step = network`），而不是让 LISA 的端口开着运行（T02 的出厂模板在 v0.2 不授予 `full`，T09 §9 第 4 条）。T07 的 `explain.owner_isolation` 报告机制：`nft`、`landlock_port`（要 Landlock ABI ≥ 4 并且有 seccomp）或 `none`；`none`（内核低于 6.7 且没有 `NET_ADMIN`）时姿态降级 `lisa_web_loopback_trusted`。内核低于 6.7（Landlock ABI < 4）时连接规则不施加（`BestEffort`，启动器只在 ABI ≥ 4 时处理 `connect_ports`），执行照常启动、出网为 `cooperative`，不会因此起不来；姿态报 `owner_isolation = none` 与 `lisa_web_loopback_trusted`，doctor 显示红色（`G-S1/executor` 与 `G-S1/q3` 在这样的主机上会失败，CI 的 runner 都是 6.7 以上）。缺口：Landlock 只管 TCP（UDP 由 `allowlist` 的代理语义约束，LISA 不听 UDP）；不是执行器启动的进程不受这条规则约束；这不是网络命名空间（选项 A 记为 v0.3 的 T06-18）。测试：`spawner/mod.rs` 的 `without_the_filter_ip_runs_connect_only_to_the_proxy_port`、`with_the_port_rule_ip_sockets_are_tcp_only`、`the_helper_refuses_full_without_the_filter`，`launcher/seccomp.rs` 的 `ip_stream_sockets_are_tcp_only_under_deny_dgram_raw`，`tests/exec_service.rs` 的 `full_network_needs_the_packet_filter`，`tests/spawner_linux.rs` 的对抗用例在没有 `pf` 时断言 A5（5757）、直连、UDP、MPTCP 与 `AF_SMC` 都被拒（`landlock_port` 组）；端到端证据是 `G-S1/q3`（T17 §4.6，同样试 MPTCP 与 `AF_SMC`）。

强制等级写进 `started` 事件与 `exec.started`。`pf` 模式下不认代理的程序（自己解析 DNS、直连 IP、UDP）无法出网，这是强制的代价。curl、git（HTTPS）、pip、npm、cargo、apt 是否都读取代理环境变量**待核实**；Node 内置 `fetch` 默认不读（待核实，T11 需为 LISA 自身处理）。

#### 4.9.3 受控出网代理

- **位置**：与 T05 模型网关共用 `127.0.0.1:7780` 监听口，按请求行分派：`CONNECT host:port`（authority-form）或绝对 URI（`GET http://…`，absolute-form）→ 出网代理；`/…`（origin-form）→ 模型网关。不另开端口（§10 #3）。代理逻辑在本 crate 的 `egress::proxy`，由 T05 的监听器调用。
- **凭据**：每次派生生成用户名 `exec-<spawn_id>`（服务为 `svc-<spawn_id>`，LISA 为 `harness-<spawn_id>`）与口令（32 字节随机数的十六进制），只保存在 `andromedad` 内存里，经 `HTTPS_PROXY=http://exec-<id>:<口令>@127.0.0.1:7780`（以及 `HTTP_PROXY` 与两个小写形式）注入。缺失或不符 → `407` 加 `Proxy-Authenticate: Basic realm="andromeda-egress"`。进程退出即作废，与客户端是否读完输出无关（§4.12.7；最迟到墙钟加宽限）。凭据在同 UID 的进程间并非秘密（`/proc/<pid>/environ` 对同 UID 可读），它的作用是区分“哪次执行的白名单”，不是防同身份的进程互相冒用。
- **放行依据**：

| 凭据 | 允许的目标 |
|---|---|
| `exec-*`，`allowlist` | 执行开始时信封里 `Resource::Network` 授权的快照（T02 §4.11）；代际工具自己的运行另加它清单 `requires.network` 的主机（§4.12 的“代际工具的执行”，合作式，不是对同账户代码的边界） |
| `exec-*`，`full` | 任意主机 |
| `harness-*` | T02 `harness_egress_hosts`：当前代际 harness 清单声明的主机（T08 V9，含 T11 的通道主机），加上该姿态下没有模板对 `@egress` 要求确认时的当前代际 `[[egress]]`（个人姿态不加，T02 §9 第 14 条）；随代际变化刷新。**不含**信封里来源为 `Approval` 的 `Network` 授权（v0.2.0，发布项 56，协调方 2026-12-20）：经审批得到的网络授权只进 `exec-*` 的快照，不放宽 LISA 进程自己的出网；按会话限定是 v0.2.x 的目标设计（[ADR 0014](../../adr/0014-harness-egress-per-session.md)） |
| `svc-*` | 当前代际 `[[egress]]`（v0.2.0 不签发，见下） |
| `apt-*` | apt 通道的一次运行（§4.4.3）：T02 `os_packages` 的主机与端口（`EgressGrant::HostsOnPorts`，端口由代理检查） |

- **检查顺序**：主机按 T02 `hosts.rs` 归一化 → `deny_host`（Ring 0 + Ring 1）→ 授权匹配（精确 / 后缀；代理请求的端口总是显式的：`CONNECT` 自带，绝对 URI 缺省 80）→ 在 `andromedad` 内解析 DNS → 每个解析结果再对 `deny_host` 判一次（T02 的 `denied_address`）→ 任一解析结果不是公网单播地址（与 T05 的 `is_public_unicast` 同一判断：回环、链路本地、RFC 1918、ULA、组播、`0.0.0.0/8`、文档与基准网段、保留网段，以及 NAT64、6to4、SIIT、Teredo 等内嵌 IPv4 的形式）即拒绝，授权条目本身就是该 IP 字面量时除外；云元数据地址（T05 的 `METADATA_ADDRESSES`）连这个例外也没有 → 只连接已检查过的地址（防 DNS 重绑定）。拒绝时返回 `403`，响应体 `{"error":"forbidden","message":"…","details":{"host":"…","rule":"…"}}`。
- **LISA 自己的请求对列表外主机不问**（发布项 56，T02 §4.11 第 9b 步）：LISA 内置工具翻译成的 `NetworkRequest`（harness 主体）到 `harness-*` 列表之外的主机，`evaluate` 直接拒绝为 `no_grant`、不产生待确认事项：批准了它也连不上。列表内的主机照旧判定，会问的仍然问，批准后连得上。所以 v0.2.0 不为 LISA 自己到列表外主机的流量提供批准；执行能到的主机来自代际 `[[egress]]`、operator 的授权、代际工具运行时清单里 `requires.network` 声明的主机（§4.12 的代际工具运行，上表 `exec-*` 一行），以及列表内主机的询问按会话批准后加入的授权。执行的**判定**不变，但个人姿态上它们能到的主机少了：出厂个人模板的 `[[egress]]` 授权按会话确认一次，能确认它们的只有 `NetworkRequest`，现在都被拒绝，所以个人姿态上执行只到得了无需确认的授权的主机（v0.2.0 的后果，v0.2.x 的按主机执行询问取代它）。
- **代际工具的主机是合作式的**（协调方 2026-12-13，#402）：代际工具自己的运行（参数、`Minimal` 环境、工作区，见 §4.12.11）在 `exec-*` 的快照里另得清单 `requires.network` 的主机，并有私有的空 HOME、没有 user site 与解释器变量。这不是对同账户代码的边界：工具读的工作区文件可被同账户代码改动；同 UID 的并发进程能经 `/proc/<pid>/environ` 读到运行中的凭据；`/tmp`（工具的 `TMPDIR`）是共享的，工具放在那里的文件同账户代码能读、能换（#402 复审）。每次运行独立的命名空间是 T06-18 的事。
- **限额**：每个凭据并发隧道 ≤ 64，所有执行（`exec-*`）合计 ≤ 256；字节数按会话计入 `Budget.egress_bytes`（T03、T05）；拒绝次数写进 `exec.finished.egress`。

实现（T06-11，[`egress/`](../../../crates/andromeda-executor/src/egress/mod.rs)）：

- **共用监听口**：本 crate 不开监听。T05 的监听器读到请求行后调用 `egress::route(line)`：`CONNECT` 或带 `http://`、`https://` 的绝对 URI 归出网代理，其余归模型网关。归代理的连接连同已读到的字节与它在监听器上的名额交给 `EgressProxy::handle(stream, read, slot)`（下面“与 T05 监听器的关系”）。
- **凭据**：`CredentialTable` 只在内存里，口令为 32 字节的十六进制：三个 v4 UUID（各 122 位来自操作系统的随机数）经 SHA-256 得到，确实是 256 位（#158 review：此前两个 UUID 只有 244 位）。比较与时间无关，`CredentialTable` 与 `ProxyUrl` 的 `Debug` 输出都不含口令。`ExecService` 为 `allowlist` 与 `full` 的执行签发 `exec-<id>`：授权的 `allowlist` 取 `AuthorizedExecute.egress_hosts`（T03 存下的信封 `Network` 授权快照）；operator 的 `allowlist` 每次请求按当前代际判定（`EgressGrant::Live`）；`full` 放行任意主机。凭据在启动失败与执行结束时作废，计数写进 `exec.finished.egress`；执行的凭据由 `Job` 持有，`Job` 被丢弃（包括 panic 展开）时同样作废（#158 review）。`exec.started.network.allow_hosts` 是快照里的主机数，`full` 与按当前代际判定时为 `null`，没有凭据时为 0。`svc-*` 与 `harness-*` 由 T04 在派生服务与 LISA 时以同一个表签发（出网接线第二部分，见 §4.12.11 的"还没有的"）。
- **判定**：主机归一化、`deny_host` 与授权匹配由 `andromedad` 实现的 `EgressPolicy` 完成（用 T02 的 `hosts.rs`），本 crate 不依赖 T02。代理先把 IP 字面量换成规范写法（`::ffff:a.b.c.d` → `a.b.c.d`）再交给 `decide`。授权条目本身是 IP 字面量时，`Decision::Allow { literal }` 带上它，只有这个地址可以落在禁止的网段里。`EgressPolicy::deny_address(addr, port)` 对每个解析结果（同样规范化）判 `deny_host`，`andromedad` 用 T02 的 `denied_address` 实现（#158 review：此前解析结果从不对照 `deny_host`，`evil.example` 的 A 记录、`CONNECT 3405803783:443` 这种 `getaddrinfo` 认而 Rust 不认的数字写法、`[::ffff:a.b.c.d]` 都能绕过）。
- **地址与 DNS**：解析在 `andromedad` 内完成，先判 `deny_host`（`rule` 为命中的规则），再判禁止网段（`rule = "forbidden_address"`），只连接检查过的地址。禁止网段与 T05 的 `is_public_unicast` 相同，[`egress/addr.rs`](../../../crates/andromeda-executor/src/egress/addr.rs) 是一份拷贝（本 crate 不依赖网关），[`tests/egress_addr_parity.rs`](../../../crates/andromeda-executor/tests/egress_addr_parity.rs) 要求两个文件里这几个判断的源码逐字相同，另把网关的源文件编进测试、逐个样本比对两边（#158 re-review：只比样本时，一边新加的网段发现不了）。云元数据地址即使授权条目是这个字面量也拒绝。
- **超时**：请求头 10 秒（它在认证之前读）；解析 10 秒，超时回 504；隧道两个方向都 300 秒没有数据移动即关闭。两个方向各有一个复制循环，共用字节计数、作废与空闲计时：一端暂时不读只停住发往它的方向，它发出的照样转发（原来一个方向写阻塞时另一个方向也不再读，先写完再读的一端会与隧道互等到 300 秒；`a_direction_that_waits_does_not_stop_the_other`）；只要另一个方向还在动，被堵住的方向就不算空闲。两侧的套接字都设 `TCP_NODELAY`（客户端一侧由 T05 的监听器设）。隧道里的每次写也受空闲超时与作废约束（#158 re-review：写在 `select!` 的处理体里，窗口为 0 的对端能让它永远卡住，作废也唤不醒，描述符随之泄漏）。拿到租约之后、进入隧道之前的写同样如此：回给客户端的 200 或拒绝、转给上游的请求头、请求头之后已读到的字节；连接上游的过程也随作废结束。否则一个接受连接却从不读的上游能让租约一直占着 256 个名额之一，直到 `andromedad` 重启（#158 第二次 re-review）。期限集中在 `egress::Timeouts`，`EgressProxy::with_timeouts` 只供测试缩短。
- **计数与作废**：隧道每写出一段（16 KiB 以内）就计入字节数，连接以错误结束也不丢已转发的部分。256 的总数按打开的隧道计，凭据作废后还开着的隧道照样计入，直到关闭；`harness-*`、`svc-*` 不计入也不受它限制，执行占满时 LISA 与服务照样能出网（#158 re-review）。字节上限可能被超出：每条隧道每个方向至多一块，64 条隧道约 2 MiB。凭据作废时它的隧道随即关闭（之前任其运行到进程结束、且不再计数）；作废那一刻每个方向至多一块在途数据不计入。`CredentialTable::set_byte_limit` 给凭据设字节上限，供 `Budget.egress_bytes` 使用：用完后隧道关闭，新请求回 403（`egress_budget`）。由 T03/T05 在签发后按会话剩余预算设置（尚未接入）。
- **转发**：`CONNECT` 回 `200 Connection Established` 后双向转发。绝对 URI 改写为 origin-form 转发，`Host` 换成 URI 里的主机（RFC 9112 §3.2.2），去掉 `Proxy-*` 与逐跳头，并加 `Connection: close`，每个连接只处理一个请求。请求行或头里出现单独的 CR 或 LF 回 400，否则它们会被原样转发、在上游被当作换行；NUL、换页等其余控制字符同样回 400（头的值里允许制表符，RFC 9110 §5.5）。请求行的方法、目标、版本只能是可见 ASCII（RFC 9112 §3）：目标里的制表符或非 ASCII 空白在宽松的上游那里是分词处，主机名带着它还会原样交给策略、解析器和转发的 `Host` 头（T06-19 模糊测试发现：`GET http://debian\f/ …`）。主机为空的 authority（`http://:80/`、`CONNECT :443`）回 400（RFC 9110 §4.2.1）。`https://` 的绝对 URI 回 400：HTTPS 走 `CONNECT`。
- **状态码**：凭据缺失或不符回 407；策略拒绝、地址禁止或字节预算用完回 403（响应体如上）；超过 64 条隧道（或合计 256 条）回 429；解析或连接失败回 502，解析超时回 504；请求头 10 秒内没读完回 408；请求头畸形或超过 16 KiB 回 400。
- **与 T05 监听器的关系**：网关自己的源站以绝对形式到达（`POST http://127.0.0.1:7780/…`）时归网关，不交给 `Handoff`：LISA 的全局 undici `ProxyAgent` 不理会 `NO_PROXY`（`cli/pair.ts:95-98`），
  它的模型请求就是这样经代理变量到达的；`CONNECT` 到回环地址与指向别的回环目的地的绝对形式在监听器上就 403（T05 §4.6 的现状，T11 §9 第 13 条）。所以 `egress::route` 不会收到这些行，出网代理也碰不到网关令牌。
  T05 的监听器上限是 64 个连接（`max_connections`）。交给出网代理的连接若一直计入这 64 个，一次执行就能占满 7780，模型网关随之饿死；若交接时立刻不计，任何本机进程都能发一行 `CONNECT` 就停住，攒下不受任何上限约束的连接。所以按 #180 的接口，监听器把名额（`ConnectionSlot`）随连接交给 `handle`，代理在连接被它自己的上限计入之后才放回：请求头读完、凭据通过、拿到隧道租约（上面的 64 / 256）。在这之前结束的连接（头没读完、超时 408、400、407、403、429）一直占着名额，直到连接结束。`handle` 对名额只要求“丢弃即放回”（泛型 `Slot: Send`），本 crate 因此不依赖网关；`andromedad` 实现 #180 的 `Handoff` 时把 `ConnectionSlot` 原样传进来。测试见 [`tests/egress.rs`](../../../crates/andromeda-executor/tests/egress.rs) 的 `the_listeners_place_goes_back_once_the_tunnel_is_counted` 与 `refused_and_stalled_connections_keep_the_listeners_place`（#158 与 #180 一起评审）。
- **测试**：[`tests/egress.rs`](../../../crates/andromeda-executor/tests/egress.rs) 在回环上跑真实的 TCP，覆盖：
  - 407：没有凭据、凭据不符、凭据已作废；
  - 隧道到达源站并计数；
  - 绝对 URI 的转发不带代理头；
  - 403：策略拒绝、解析到私网、解析结果里混入私网地址（防重绑定）、未授予的私网 IP 字面量；
  - 403 `deny_host`：名字解析到被拒的公网地址、`getaddrinfo` 的数字写法、IPv4 映射字面量；
  - 403 `forbidden_address`：NAT64 指向私网、经字面量授权的元数据地址；
  - 502（解析出错）、429（隧道满）、403（字节预算用完）、400（请求头超过 16 KiB）；
  - 作废凭据会关闭它正在运行的隧道，已转发的字节已经计入；
  - 400 与 407 分开断言：畸形请求带凭据是 400，不带凭据先是 407。

  [`tests/exec_service.rs`](../../../crates/andromeda-executor/tests/exec_service.rs) 覆盖凭据的签发、注入与作废，`full` 得到 `Any`、operator 的 `allowlist` 得到 `Live`，以及凭据签发之后启动被拒（调用已被消费）时凭据随即作废。

#### 4.9.4 包过滤规则（`pf`）

助手启动时生成并装载（UID 是运行时解析出的数值；示例中 `lisa` 为 951、`agent` 为 1000）：

```text
table inet andromeda {
  chain output {
    type filter hook output priority filter; policy accept;
    ct state established,related accept
    meta skuid { 951, 1000 } jump principals
  }
  chain principals {
    oifname "lo" tcp dport 7777 reject with tcp reset                   # v0.1 TCP 兼容口
    oifname "lo" meta skuid 1000 tcp dport 5757 reject with tcp reset   # 工具不可达 LISA Web（L-R1）
    oifname "lo" meta skuid 1000 meta l4proto { tcp, udp } ct original proto-dst { 53, 853 } reject with icmpx admin-prohibited  # 工具没有 DNS（#157）
    oifname "lo" meta skuid 1000 ip daddr 127.0.0.11 reject with icmpx admin-prohibited  # Docker 的内置解析器，任何端口
    oifname "lo" accept                                                 # 回环：7780 网关与代理、本机开发服务
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }
}
```

**DNS（#157 决定，仓库所有者授权的协调会话按推荐方案确定）。** `oifname "lo" accept` 原本放行回环上的任何端口，包括 Docker 用户自定义网络内置的解析器 `127.0.0.11` 与 systemd-resolved 的 `127.0.0.53`，principal 可以借 DNS 隧道把数据带出去。现在 tool 账户在回环上没有 DNS（TCP 与 UDP 的 53、853 端口，以及 `127.0.0.11` 的任何端口），域名一律由出口代理在 `andromedad` 里解析（§4.9.3）。

- **按连接打开时的端口匹配**：规则用 `ct original proto-dst`，不用 `th dport`。Docker 的内置解析器在输出钩子的 NAT 规则里（优先级 -100，早于本表的 0）把 `127.0.0.11:53` 改写到一个随机端口，按包上的端口匹配会漏掉它（已在 Docker 里确认）。
- **`127.0.0.11` 整个地址**（#157 re-review）：Docker 的解析器就在那个随机端口上监听 TCP 与 UDP，NAT 只改写 `:53`，工具直接连那个端口能绕过端口规则。所以 tool 账户对这个地址的任何端口都被拒。
- **拒绝方式**：`icmpx admin-prohibited`，TCP 的 `connect()` 得到 `EHOSTUNREACH`，UDP 的 `send()` 得到 `EPERM`。这两个结果都不是没有监听的端口或真实解析器能给出的，自检的 `dns` 检查（§4.5.4）因此能确认这条规则在起作用。
- **与原决定的偏差**：决定是“`deny`（`none`、`gateway_only`）与 `allowlist` 下没有 DNS，`full` 不变”。包过滤只能按账户区分（`meta skuid`），区分不了同一账户的不同执行；按执行区分要靠每次执行的 cgroup（`socket cgroupv2`，未委派时没有）或 seccomp（看不到目标端口），都做不到在所有形态里成立。所以在有 `pf` 时，`full` 执行也没有回环 DNS。影响有限：有 `pf` 时 `full` 本来就只能经代理出网，直连被丢弃，回环 DNS 只对“先自己解析、再经代理连 IP”的程序有用；出厂模板也不授予 `full`。没有 `pf` 时 `full` 不受限制，与原决定一致。
- **代价（写给用户）**：在 `none`、`gateway_only`、`allowlist`（有 `pf` 时还有 `full`）下，先自己解析域名、再走代理的工具会失败；经 `HTTP(S)_PROXY` 把主机名交给代理的工具（curl、git、pip、npm、cargo、apt）不受影响。
- **harness 不变**：规则只针对 tool 账户。LISA 自身是否能完全不用 DNS 由 T11 确认后再扩展到 harness。
- **没有 `pf` 时**：出网本来就只是协作式（§4.9.2），回环 DNS 不受限制；`none` 在只有 seccomp 时是 `deny_all`，自然没有 DNS；`gateway_only` 是 `deny_dgram_raw`，UDP 的 DNS 没有，TCP 的 DNS 只在 ABI ≥ 4（只许连 7780）时没有，ABI < 4 时能连回环解析器的 TCP 53（同样是协作式）。
- **残余风险**（#157 re-review 次要 2）：这条规则只认端口 53、853 与 `127.0.0.11`。别的端口上的回环解析器（dnsmasq、unbound、dnscrypt-proxy 等）不在其内。systemd 主机上还能经 Unix socket 解析：`/run/systemd/resolve/io.systemd.Resolve`（varlink）、D-Bus 的 `resolve1`、nscd。nftables 看不到 Unix socket；Landlock 到 ABI 9（`RESOLVE_UNIX`）才能管连接 Unix socket，在那之前 tool 档位挡不住它们。镜像里没有这些服务（T12），VM 形态上它们是已知缺口。

装载后用 `nft -j list table inet andromeda` 回读并逐条比对；之后每 60 秒复核表是否还在。助手已丢掉 `CAP_NET_ADMIN`，表被删除时无法自行恢复，只推送 `capabilities_changed`，由 `andromedad` 让 T07 重判姿态。

实现（T06-12，[`spawner/pf.rs`](../../../crates/andromeda-executor/src/spawner/pf.rs)）：

- **装载**：第 5 步 `[spawner] egress_filter = "auto"` 且有效能力集含 `CAP_NET_ADMIN` 时，以固定路径 `/usr/sbin/nft`（不查 `PATH`，清空环境）执行 `nft -f -`。脚本以 `table inet andromeda; delete table inet andromeda; table inet andromeda {…}` 在一个事务里整表替换。
- **回读**：去掉 `metainfo` 与内核分配的 `handle` 后，逐项比对表、两条链（类型、钩子、优先级、策略）与九条规则的表达式（libnftables-json，按 nftables 1.1.3 的输出锁定）。项数不同或任一项不同都算未装载。版本差异导致的不同同样按未装载处理，失败关闭。
- **报告**：成功时 `egress_filter = {installed: true, mechanism: "nftables", verified_at}`；`nft` 缺失、装载失败或比对不符时只记一行日志，报告为未装载，不影响启动。
- **复核方式与上文的差异**：第 7 步之后没有 `CAP_NET_ADMIN`，nftables 的查询也要这项能力，所以“每 60 秒复核表”改为每 60 秒重跑自检。只在声称已装载时这样做；其中 `egress` 检查以 tool 与 harness 身份、TTL 1 连接 `192.0.2.1:9`，`dns` 检查以 tool 身份连接 `127.0.0.1:53`。表被删时两者都失败，随后按 §4.5.4 撤回 `egress_filter` 并推送 `capabilities_changed`；自检按启动时的报告解析，所以撤回之后的下一轮仍然失败，声称不会回来（#157 review）。
- **复核能发现什么**（#157 review 次要 1，取代上文“逐条比对”的说法）：表被删除、输出钩子不再把 principal 跳进 `principals` 链、TCP 的兜底拒绝被删改、tool 的 DNS 规则被删除，都会被发现。别的改动发现不了：例如改掉 7777、5757 的规则，只放行某个外部地址，或者把 DNS 规则改成 `th dport 53`（`127.0.0.1:53` 照样被拒，只有 NAT 后的解析器漏掉，只有启动时的回读能发现）。没有 `CAP_NET_ADMIN` 就无法回读，探测只能覆盖它所测的目标。完整回读需要一个保留 `CAP_NET_ADMIN` 的常驻进程，与 §4.4.2 的能力收窄相冲突，M1 不做。
- **探测能被什么冒充**（#157 re-review 次要 3）：`egress` 的 reset 除了上文的两种情况，还可能来自用户态的第一跳：rootless Podman 的 pasta 或 slirp4netns 不看 TTL，主机侧连接很快失败时可能自己回 RST（未实测）。`dns` 的“管理性禁止”也可能来自另一张以 ICMP prohibited 拒绝回环 53 的过滤表。
- **镜像**：需要 T12 把 `nftables` 装进镜像（§4.6）。
- **测试**：`pf.rs` 的单元测试锁定脚本与回读比对，覆盖缺规则、改端口、多规则、换 UID、空表、非 JSON，以及 DNS 规则按包端口匹配或落到 harness 身份上。[`tests/spawner_linux.rs`](../../../crates/andromeda-executor/tests/spawner_linux.rs) 需要 root；有 `nft` 且有 `CAP_NET_ADMIN` 时过滤表必须装上，装不上是失败而不是跳过（#157 review 次要 3），两者缺一才跳过并注明。覆盖：
  - tool 身份连接 `192.0.2.1:80` 立即被拒，连接本机回环上的监听可以成功；
  - 删除表后连续两次 `capabilities{refresh:true}` 都报告未装载，`selftest.tool.failed` 含 `egress` 与 `dns`；
  - tool 身份连 `127.0.0.1:53`、`127.0.0.1:853`、经 NAT 改写的 `127.0.0.11:53`（模拟 Docker 的内置解析器）以及解析器自己的随机端口都被拒，harness 身份能连上同一个解析器的两个端口（证明 NAT 路径确实可用）；
  - `kill_all` 冻结 tool 账户后的刷新保留上一次的报告；冻结期间删表，harness 的检查照样撤回声称（`a_frozen_tool_account_does_not_skip_the_harness_check`）。

**与姿态的关系**（T07 按握手结果计算）：`egress_filter.installed` 且已回读确认 → `EgressControl::Enforced`；否则出网代理在运行 → `Cooperative`；代理也不在 → `None`。

内核与平台相关事实（全部**待核实**）：

| 事实 | 取值 |
|---|---|
| Landlock ABI 与内核版本（现状：`landlock` 0.4.8 `src/compat.rs`） | 1：5.13；2：5.19（REFER）；3：6.2（TRUNCATE）；4：6.7（TCP bind/connect）；5：6.10（IOCTL_DEV）；6：6.12（信号与抽象 UNIX socket 作用域）；7：6.15；8：7.0；9：7.1（RESOLVE_UNIX）；10：7.2 |
| Debian 12 / 13 默认内核 | 6.1（ABI 2）/ 6.12（ABI 6）。容器形态用的是宿主内核 |
| Docker 默认 seccomp 配置是否放行 `landlock_*` | 新版本放行，旧版本返回 `EPERM` |
| `cgroup.kill` / `memory.peak` | 5.14+ / 5.19+ |
| nftables `meta skuid` | 匹配本地产生的包所属 socket 的属主 UID |

### 4.10 资源限额

#### 4.10.1 cgroup v2（已委派时）

委派判定：助手所在 cgroup（`/proc/self/cgroup` 的 `0::` 行）对应目录可写，`cgroup.controllers` 含 `cpu memory pids`，能建删子目录；cgroup v2 必须挂在 `/sys/fs/cgroup`（启动器只接受其下的 `cgroup_dir`，并以它为根解释 `/proc/self/cgroup`，§4.5.2 P3），否则按未委派处理。容器形态里 `andromeda-init` 先把自己移到 `/sys/fs/cgroup/init`，再把助手放进 `/sys/fs/cgroup/andromeda`，避开 cgroup v2 的“非根 cgroup 不能既有进程又启用子控制器”规则（T04 需配合，§10 #8）；VM 形态由 systemd 单元的 `Delegate=yes` 给出。

```text
<base>/                     cgroup.subtree_control = +cpu +memory +pids
├── supervisor/             助手自己                cpu.weight 1000
├── lisa/<spawn_id>/        service-lisa            memory.high 768 MiB、memory.max 1 GiB、pids.max 512、cpu.weight 200
├── services/               memory.max 1.5 GiB（仅 gui）
│   └── <spawn_id>/         desktop 等服务
└── exec/                   memory.max = 执行池上限、memory.high = 池 × 0.9、pids.max 4096、cpu.weight 100
    └── <spawn_id>/         memory.max = limits.memory_bytes、memory.swap.max 0、memory.oom.group 1、
                            pids.max = limits.max_processes、cpu.max "max 100000"
```

- 执行结束时读 `memory.events` 的 `oom_kill`、`memory.peak`、`cpu.stat`，再写 `cgroup.kill`（没有此文件时先写 `cgroup.freeze` 再逐个 KILL），等 `cgroup.events` 出现 `populated 0` 后删除目录。
- 执行池上限 = `min(4.5 GiB, 内存限额 − 1.5 GiB)`（`cli`）或 `min(4 GiB, 内存限额 − 2 GiB)`（`gui`），内存限额取 T07 的 `memory_limit_bytes`；部署配置可显式覆盖（§5）。

实现（T06-7）：[`spawner/cgroup.rs`](../../../crates/andromeda-executor/src/spawner/cgroup.rs)。助手在启动第 5 步（收窄能力集之前）接管子树：`cgroup_base = "auto"` 时取自己的 cgroup（`/proc/self/cgroup` 的 `0::` 行，挂载点从 mountinfo 找 `cgroup2`），否则取配置的绝对路径（须在 cgroup2 挂载点之下，不存在则创建；含 `..` 的路径在解析配置时即被拒绝）；`<base>` 不得是 cgroup2 的根（根 cgroup 不受“无内部进程”规则约束，下面的 `EBUSY` 检查在那里永远不会触发，助手会把整棵树建在宿主的所有进程旁边）；核对 `cgroup.controllers` 含 `cpu memory pids`，建 `supervisor/` 并把自己移进去，再对 `<base>` 写 `+cpu +memory +pids`（`<base>` 下若还有别的进程，内核以 `EBUSY` 拒绝，助手即判为未委派）；最后建 `lisa/`、`exec/`、`services/` 并写上表的限额，删除上一个实例（例如崩溃后）留下的 `<spawn_id>/` 叶子（先杀其中的进程）。执行池的内存取 `<base>` 祖先链的 `memory.max` 与 `MemTotal` 的较小者代入 §4.10.1 的 `cli` 公式，报告的 `exec_pool_memory_max_bytes` 是写入后从内核读回的值（按页取整）。任一步失败都只让 cgroup 不可用，能力报告 `cgroup.delegated = false`，单次执行退回 rlimit，原因写入日志。这时 `cgroup.base` 如实给出助手自己的 cgroup（派生都留在那里，与那里启动的其他进程无从区分；默认容器里就是 cgroup 命名空间的根 `/sys/fs/cgroup`），不是派生的根：读它的一方（F04 §6.2.2 的来源检查，#287）只在 `delegated` 为真时把它当作派生子树的根（#305）。

- **只接受 root 所有、他人不可写的树（#142 review）。** 启动器以 root 入组，但第 7 步之后没有 `CAP_DAC_OVERRIDE`（§4.4.2），而 cgroup v2 移动进程要求写者对源与目标的共同祖先（即 `<base>`）的 `cgroup.procs` 有写权限。所以 `<base>`、其 `cgroup.procs` 与助手建的各目录必须属 root、属主可写、组与其他不可写；否则判为未委派（失败关闭）。非 root 所有的委派（例如 systemd 交给非特权用户的子树、cgroupfs 属主不是 0 的部署）因此不再报告为已委派。这也挡住了另一种情形：`<base>` 的非 root 属主可以在叶子旁边 `mkdir`，再把叶子里的进程挪过去。入组是否真的可行由 T06-9 的自检确认：自检的派生在已委派时要求 cgroup，入组失败即撤回 `cgroup.delegated`。
- **入组失败总是致命的。** 见 §4.5.2 P3。助手只有在入组确认之后才会走到 `started`，所以 `Placement.cgroup` 与实际所在的 cgroup 一致，组 KILL、残留计数与 `usage` 都作用在进程真正所在的地方。
- 每次派生在对应父目录下建 `<spawn_id>/` 并写 `memory.max`（按页向下取整）、`memory.swap.max 0`、`memory.oom.group 1`、`pids.max`（请求未给出时为 2048，与回退的账户级 `RLIMIT_NPROC` 同值，但按次派生；cgroup 派生没有 `RLIMIT_NPROC`，所以从不写 `max`）、`cpu.max`（内核没有的文件跳过；没有 swap 记账时 `memory.swap.max` 不存在，swap 因此不受限）。任一限额写不进去时删掉刚建的目录，失败原因写入日志。
- `signal` 的 `group` 目标改为 cgroup 内的全部进程（`KILL` 用 `cgroup.kill`），主进程退出后的残留进程按 cgroup 成员计数并清除，`exit.usage` 取 `cpu.stat` 的 `user_usec`、`system_usec` 与 `memory.peak`，`oom_kill` 取 `memory.events`；随后等到 `populated 0` 再删除目录：每轮先杀再等至多 2 秒，至多三轮，仍删不掉时记录原因（`populated` 与剩余进程数）。没有 `cgroup.kill` 的内核（5.2–5.13）先写 `cgroup.freeze`，等 `cgroup.events` 出现 `frozen 1`（至多 0.5 秒；冻结过程中 fork 出的子进程这时已在成员表里），再逐个 KILL 并解冻。助手的 umask 为 0077，所以这些目录只有 root 能进入。
- `kill_all`（§4.12.8）在 T06-8 落地之前回答“not available in this helper build”；cgroup 投递的是单次派生的信号与 KILL。

验证：默认 Docker 容器的 `/sys/fs/cgroup` 只读，助手报告未委派并按 rlimit 运行，此时要求 cgroup 的派生以 `step = "cgroup"` 失败；在特权、`--cgroupns=host` 的容器与 CI 的 ubuntu runner（以 root 运行，`cgroup_base` 指向测试自建的 `/sys/fs/cgroup/andromeda-test-<pid>`）上，测试确认：进程在自己的 cgroup 里、退出后目录被删除；`pids.max = 4` 时 fork 失败；`memory.max = 64 MiB` 时 `dd bs=256M` 被 OOM 杀死并报告 `oom_kill`；用 `setsid` 脱离进程组的后代仍随执行结束被杀（之后不再存活）并计入 `leftovers_killed`；`usage` 有值；`tool` 身份不能写自己叶子的 `cgroup.procs`、`memory.max`、`pids.max`，不能把自己挪到父目录、`<base>` 或根 cgroup，不能在叶子下建目录。启动器测试：入组失败（叶子不存在）时无论是否要求 cgroup 都以 125 失败、目标不运行；限额与请求不符同样失败；不是页大小整数倍的 `memory_bytes` 按内核取整后的值比较；没有内存限额时照常入组但 `applied.cgroup` 为假。CI 的 root 运行设置 `ANDROMEDA_REQUIRE_CGROUP=1`，那里缺少委派会让测试失败而不是跳过。#305 之后，同一个测试在默认 Docker 与委派 cgroup 两种环境里都确认：六个出厂档位（`workspace`、`readonly`、`network-none`、`package-install`、`desktop`、`service-lisa`）的派生及其 `setsid` 后代都在预期的 cgroup 里（委派时为 `<base>/<池>/<spawn_id>`，否则为助手自己的 cgroup，报告的 `base` 正是它），并且 `/proc/self/status` 的 `NoNewPrivs` 都是 1；apt 通道安装阶段的维护脚本同样是 1。F04 §6.2.2 的来源检查（[`origin.rs`](../../../crates/andromeda-executor/src/origin.rs)，与 `andromedad` 共用）对真实派生运行：派生本身、它 `setsid -f` 出去的孙进程、被重新挂接的孤儿进程都被拒绝，助手之外启动的普通进程放行；委派时 cgroup（检查 2）先命中；未委派时没有 cgroup 证据，命中的是检查 4 的 `no_new_privs`。不给代理 UID、也不给 base 时，`no_new_privs` 单独就足以拒绝：派生继承它、清除不了，所以这一条在每种 v0.2.0 部署里都成立。

#### 4.10.2 回退（未委派时）

| 限额 | 回退 | 精度 |
|---|---|---|
| `memory_bytes` | 默认**不强制**。档位 `memory_fallback = "rlimit_as"` 时用 `RLIMIT_AS`；它限的是虚拟地址空间，Node、JVM、Go 会预留大量地址，容易误杀 | 无 / 粗 |
| `max_processes` | `RLIMIT_NPROC = 2048`，按真实 UID 计，`agent` 的全部进程共享 | 账户级，不是每次执行 |
| `cpu_seconds` | `RLIMIT_CPU`（软限额 = 值，硬限额 = 值 + 5） | 每进程 |
| 进程树终止 | 进程组与会话：按 `/proc/*/stat` 的 pgid、sid 匹配后 KILL（`set -m` 启动的后台作业有自己的进程组，但仍在会话里，同样被清理；按组发的信号也发给会话里的每个成员） | 调过 `setsid` 的后代能逃掉，直到紧急停止或下一次账户清扫 |

`oom_score_adj`：工具 1000、桌面服务 500、LISA 300；`andromeda-init` 尽力把 `andromedad` 设为 −800、助手 −900（需要 `CAP_SYS_RESOURCE`，容器里常没有）。

#### 4.10.3 2 核 / 6 GB 默认值（目标值，M0 实测后校准）

| 项 | 值 | 出处 |
|---|---|---|
| 单次执行默认 / 上限 | 600 s、2 GiB、512 进程、输出 1 MiB / 3600 s、4 GiB、1024、8 MiB | T02 `30-exec.toml` |
| 执行池内存 | 4.5 GiB（`cli`）/ 4 GiB（`gui`） | 本文 |
| LISA 内存 | high 768 MiB、max 1 GiB | 本文；约为 02 §10 预算 350 MB 的 2–3 倍余量 |
| 全局并发执行 / 每会话 | 8 / 4 | T04 `max_concurrent_exec`、本文 |
| `RLIMIT_NOFILE` | 65 536 | 本文 |
| 终止宽限 | 5 s | 本文 |

### 4.11 隔离证明的计算

`IsolationAttestation` 只从启动器回报的 `applied` 计算，不从请求或档位推断：

```text
features = {}
uid ∉ {0, kernel_uid} 且 CapEff == 0                    → UidSeparation
no_new_privs                                            → NoNewPrivs
rlimits 全部设置成功                                    → Rlimits
cgroup 入组成功且设置了 memory.max 与 pids.max          → CgroupLimits
landlock.status == fully_enforced 且 abi 已知           → Landlock { abi }
seccomp 安装成功                                        → Seccomp
Landlock { abi } 且 hidden_ok 且 hidden_paths 覆盖 (posture.personal_mounts − 人整体授予的挂载) → PersonalDataHidden
level    = {UidSeparation, NoNewPrivs, Rlimits} ⊆ features ? Sandbox : None
boundary = 当前姿态的 boundary
backend  = Landlock ∈ features ? "linux-landlock" : "linux-uid"
```

- `partially_enforced` 不计入 `Landlock`：有访问权未被处理，不能声称文件系统受限。
- 姿态没有个人数据挂载时，`PersonalDataHidden` 的条件按空集成立（只要 Landlock 生效）。例外是 `personal` 姿态而挂载清单为空：这表示挂载表读不出（T07 的 `mounts_unknown`）或姿态是强制的，此时没有任何东西已知被隐藏，判定为假（失败关闭）。T07 计算姿态里的 `sandbox_features` 时用同一条规则。
- `PersonalDataHidden` 的确切含义随 ABI 而不同，`abi` 如实报告：ABI 1–2（如 Debian 12 的 6.1 内核是 ABI 2）下，被隐藏的路径**不可读、不可列目录**，也不能打开写入、不能在其中建删条目，但按路径截断的 `truncate(2)`（不需要打开文件）不受管，ABI 3 起才管；任何 ABI 都管不住 `stat`、`chmod`、`chown`、`utimes` 与扩展属性，所以元数据可见、属主和权限位仍可被（DAC 允许的）身份修改。也就是“内容不可读、不可列”，不是“不可见、不可改”。不提高 ABI 门槛；T01 中“不可见”的说法以此为准。
- `level` 的门槛只看 UID 分离、NNP、rlimit：密钥、`LISA_HOME`、`spawner.sock` 的第一道防线是 DAC，Landlock 与 seccomp 是纵深防御，它们缺失时姿态降级（T07）但不否定 `Sandbox`。

实现：[`attest.rs`](../../../crates/andromeda-executor/src/attest.rs) 的 `from_applied(started, request, …)`。它先确认记录属于这次派生：`started.spawn_id`、`applied.spawn_id` 等于 `request.spawn_id`，两处 `launch_digest` 都等于对 `request` 重算的摘要，否则返回 `None`（不给任何证明）；`hidden_paths` 取自已过 H8 的 `request.hidden_paths`，不由调用方另给。启动器在第 3 步复核全部 UID 槽位与能力集、`setrlimit` 失败即失败关闭，所以存在 `applied` 本身就证明能力集为 0、rlimit 全部设置成功；`UidSeparation` 只需再核对 UID 不是 0 或内核账户。`applied.cgroup` 只在启动器确认入组且 `memory.max`、`pids.max` 等于请求值时为真（§4.5.2 P3）。`Landlock` 与 `PersonalDataHidden` 基于同一个判断（完全生效且 ABI 已知），不会出现有 `PersonalDataHidden` 而无 `Landlock` 的组合。`PersonalDataHidden` 的判定：姿态里的每个个人数据挂载都有一个祖先（或自身）在 `hidden_paths` 中，只有人授予的路径等于该挂载或在它之上时才豁免（T01 §4.9 只豁免被授予的路径本身）；授予严格落在挂载内部时，挂载仍须被隐藏，判定失败关闭。空路径与相对路径既不算隐藏也不算授予（`Path::starts_with("")` 恒为真）。逐项锁定测试：[`tests/attest.rs`](../../../crates/andromeda-executor/tests/attest.rs)。

apt 通道的运行（§4.4.3）不产生隔离证明：它不是工具执行，`ExecService::apt` 改为逐个阶段核对 `applied` 是否符合通道的承诺。

重新 `attach` 的进程没有 `applied` 记录（`attached` 不带它），它的证明只能回落到 `none_attestation`，不得沿用缓存的记录。

两个给 T02 的输出（回答 T02 §9 第 7 问）：

- `ctx.isolation.executor` = 按握手能力与 `ExecConstraints.profile` 预测的证明，再受姿态约束（`attest::predicted_for`）：姿态不含 `PersonalDataHidden`（T07 在挂载未知或有 M0 挂载时去掉它），或者姿态为 `personal` 却没有列出任何挂载时，预测里也不给 `PersonalDataHidden`。否则 T02 会按预测放行 L2，而启动后的实际证明给不出这个特性，进程在 `covers` 核对时被杀。握手可用的机制都以 `require = true` 下发，因此执行成功时实际证明应当包含预测，失败时进程不会运行。T02 依据预测做了决定，所以 `andromedad` 在 `started` 后用 `attest::covers` 核对：实际特性必须包含预测的全部特性，级别必须满足预测的级别；不满足（例如 `hidden_ok` 为假而预测含 `PersonalDataHidden`）就杀掉进程、按启动失败处理（T06-10）。
- `ctx.isolation.harness` = 当前 LISA 进程（以 `service-lisa` 派生）启动时的实际证明；LISA 未运行时为 `{level: None, backend: "none"}`。

预测（`attest::predicted`）：`UidSeparation` 取握手的 `uid_separation`；`NoNewPrivs` 取 `no_new_privs`；`Rlimits` 恒有；`CgroupLimits` 取 `cgroup.delegated`；`Landlock { abi }` 要求 `landlock.fs` 且有 ABI；`Seccomp` 取 `seccomp.available`；`PersonalDataHidden` 要求 Landlock 且档位 `hide_personal_mounts`（隐藏的是除人授予之外的全部个人数据挂载，所以与姿态无关）。随后按档位所用身份（`profile.accounts`）的自检失败项去掉被否定的特性：`uid`、`kernel_dir`、`lisa_home`、`spawner_sock` 去掉 `UidSeparation`；`landlock_write` 去掉 `Landlock` 与 `PersonalDataHidden`；`seccomp` 去掉 `Seccomp`；`not_run`（自检尚未运行）与 `spawn`（自检无法运行或无法报告）什么都没有确认，以上全部去掉。助手未连接时为 `none_attestation`。

到 T07 的转换（`attest::handshake_facts`，T06-13）：`andromeda-env` 与本 crate 互不依赖，所以本 crate 产出与 T07 `SandboxFacts` 同名同义的 `HandshakeFacts`，由 `andromedad` 逐字段搬运。`features` 是对默认档位 `workspace` 的预测；`egress_filter` 只有在过滤表装载且回读确认（`verified_at` 非空）时为真；`selftest_failed` 的条目写成 `<身份>:<检查名>`，如 `tool:landlock_write`。

### 4.12 `POST /v2/exec` 与 `POST /v2/exec/{id}/signal`

#### 4.12.1 请求

```json
{
  "session": "7979a783-3202-4c37-81e0-5504bb5f6049",
  "call": "c1d0b3f4-5e6a-4b7c-8d9e-0f1a2b3c4d5e",
  "action": {"kind":"execute","program":"cargo","args":["test"],"cwd":"/workspace/app",
             "env":{"mode":"minimal"},"network":"none","write_roots":[],
             "limits":{"wall_seconds":600,"cpu_seconds":null,"memory_bytes":2147483648,
                       "max_processes":512,"output_bytes":1048576}},
  "stdin": "none",
  "tty": false
}
```

| 字段 | harness | operator |
|---|---|---|
| `session`、`call` | 必填 | 省略 |
| `action` | 必填，必须与已授权的动作一致（§4.12.3） | 必填，不经 T02 判定 |
| `profile` | 不允许（取 `ExecConstraints.profile`） | 可选；缺省取 T02 `[exec].default_profile`；只能是 `kinds` 含 `exec`、`accounts` 含 `tool` 的档位 |
| `stdin` | 只允许 `"none"`（v0.2 不转发 stdin，T10 §4.6.7） | 同左；有终端时输入走 `/stdin`（§4.12.10） |
| `tty` | 只允许 `false` | 可为 `true`：以终端代替管道（§4.12.10，T06-18） |
| `tty_size` | 不允许 | 可选，只与 `tty: true` 同用：`{"rows","cols"}`，各在 1–4096，缺省 24×80；越界解码即失败 |

operator 的执行同样以 `agent` 身份运行，受档位、T02 `[exec].max` 与 `[ceiling]` 约束，审计主体记 `operator`。内核自己的执行（T08 的工具自检与软件包安装、T04 调度器的 `exec` 动作）不走 HTTP，直接调用 `ExecService::start`，`origin = Kernel`，审计主体记 `kernel`。

#### 4.12.2 处理步骤

| 步 | 动作 | 失败时 |
|---|---|---|
| 1 | 端点表已保证主体 ∈ {harness, operator}；处于紧急停止 | 503 `stopped` |
| 2 | 助手未连接，或所需档位不可用 | 503 `sandbox_unavailable`，`details.profile` |
| 3 | harness：§4.12.3 的授权核对 | 403 `exec_not_authorized` / 422 `action_mismatch` / 422 `authorization_stale` / 409 `already_exists` |
| 4 | 并发：全局 `max_concurrent_exec`、每会话 `max_concurrent_exec_per_session`，只数进程还在的执行；进程已结束、输出还没交完的不占名额，但占内存，所以两者合计不超过上限的两倍，全局与每会话各算各的（只按全局算时，一个不读输出的会话就能占满所有位置，#526 评审） | 429 `budget_exhausted`，`details.dimension = "concurrent_exec"` |
| 5 | 约束：harness 取 `ExecConstraints`；operator 取 `action` 与 `[exec].max`、`[ceiling]` 逐项取小 | — |
| 6 | 路径：`cwd` 在 `andromedad` 侧规范化（解析符号链接）后必须落在档位读授予内、不在任何拒绝集合内；`write_roots` 规范化后落在 `extra_write_under` 内；`hidden_paths` = 姿态的 `personal_mounts`，减去本次调用中被来源为 `Approval` 或 `Operator` 的授权整体覆盖的挂载（授予等于挂载点或在它之上；人明确放行的个人数据不隐藏，T02 §4.9 第 3 条；授予严格落在挂载内部时挂载仍被隐藏，与 §4.11 一致；仅当档位要求隐藏时） | 400 `bad_request`：`cwd` 不在档位之内时说 `cwd … is outside the profile`；在档位之内却落在本次隐藏的个人挂载里时，写出是哪个挂载、原因是它按个人数据处理（`cwd … is hidden from this command: the mount at … counts as personal data`），免得被当成路径写错。姿态的 `personal_mounts` 对每个主体可见（T07 §4.9），这句话不多透露什么；姿态为 `personal` 而档位 `hide_personal_mounts = false` → 422 `posture_violation` |
| 7 | 构造环境（§4.12.4）并生成代理凭据；`HOME` 是工具账户的家目录（`ExecConfig.tool_home`，除代际工具自己的运行外都是）时，它必须是工具账户的目录、不是链接，组与其他人不可写（发布项 57：软件包步骤的命令也以它为工作目录，缺了就在启动器的 `chdir` 失败成看不出原因的 `spawn_failed`；属别人的，或组、其他人可写的，可能被放了工具运行会读的文件，如 `.npmrc`、shell 的 rc 文件；`andromeda-init` 启动时建它、核对属主与模式，T04 §4.11；这里按路径 `lstat` 检查，是协作式的，同 §4.9.3。已知缺口：检查在启动器起来之前，工具账户（`/workspace` 属它）之后可以把 `.home` 换成链接，启动器的 `chdir` 与 Landlock 的 `${agent_home}` 根会跟着它走；记为 v0.2.x 项（Track B）：启动器以 `openat(父目录 fd, ".home", O_NOFOLLOW\|O_DIRECTORY)` 打开、在该 fd 上核对属主与模式、`fchdir` 进去，并从同一个 fd 建 Landlock 规则，与专用的工具家目录父目录一项一起做） | 400 `bad_request`（出现保留名）；503 `tool_home_unavailable`，`details.reason` 为 `missing`、`not_a_directory`、`wrong_owner`、`insecure_mode`（组或其他人可写）或 `unreadable`，消息按原因给出修复：“重启”指重启容器（VM 里 `systemctl restart andromeda-prepare.service` 或重启机器），只重启 andromedad 不会（措辞同 `andromeda doctor`，#494）；`missing` 另给不运行 `andromeda-init` 时的办法（`sudo -u agent mkdir -m 0700 <工作区>/.home`）；`wrong_owner`、`insecure_mode` 明说不要 `chown`、`chmod` |
| 8 | 回 `200`、`Content-Type: application/x-ndjson`、`X-Andromeda-Exec-Id`，首行 `accepted`；随后打开进程连接发 `spawn` | 此后的任何失败都以 `exit` 行报告，HTTP 状态不变 |

#### 4.12.3 与授权动作的一致性

```text
stored = T03.authorized_execute(session, call)
       → { action, constraints, decided_at, envelope, generation, posture_digest, consumed_by }
action_digest(x) = sha256_hex("andromeda.exec.v2\n" + canonical_json(x))

403 exec_not_authorized，details.why：调用不存在 "call_not_found"、判定不是 Allow "call_not_allowed"、调用里没有 Execute "no_execute"
422 action_mismatch：action_digest(request.action) ≠ action_digest(stored.action)
422 authorization_stale，details.why：now − decided_at > authorization_ttl_seconds（300 s）"authorization_stale"；
    信封已关闭或过期，或 stored.generation、posture_digest 不是当前值 "envelope_stale"
409 already_exists：consumed_by 非空（同一调用已执行过）
最后 T03.consume_execute(session, call, exec_id) 原子标记；竞争失败同样 409
```

错误码以 00 §4.4 为准（`exec_not_authorized`、`action_mismatch`、`authorization_stale` 均已在那里登记），以上每种拒绝都写一条 `exec.rejected`（已在 00 §7 登记），`data` 为 `{session, call, error, why}`。`consume_execute` 只在全部其他检查（档位、并发、路径、环境）通过之后调用，所以被拒绝的请求不会消耗授权。

运行的是 `stored.action`，不是请求里的副本；请求里的副本只用来发现 harness 侧的漂移。之后的链条：`launch_digest` 在 `andromedad`、助手、启动器三处各算一次并回显，任一不等即终止，`exit.reason = "spawn_failed"`、`error.code = "launch_digest_mismatch"`。`exec.started` 同时记录 `action_digest` 与 `launch_digest`，审计里可以从授权一路对到实际运行的参数。

#### 4.12.4 环境

| 来源 | 内容 |
|---|---|
| `EnvPolicy::Minimal` 固定白名单 | `PATH=/workspace/.home/.local/bin:/workspace/.home/.npm-global/bin:/workspace/.home/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`、`HOME=/workspace/.home`、`USER` 与 `LOGNAME`（= 账户名）、`SHELL=/bin/bash`、`LANG=C.UTF-8`、`TZ=UTC`、`TERM=dumb`、`TMPDIR=/tmp` |
| `EnvPolicy::Explicit` | 在最小环境上追加已授权的 `vars`，可覆盖非保留项（如 `LANG`）。最多 64 项，单值最多 32 KiB |
| 档位 `[env].set` | 追加 |
| 执行器注入（保留名） | `ANDROMEDA_EXEC_ID`；`ANDROMEDA_SOCKET=/run/andromeda/andromedad.sock`；`NO_PROXY` 与 `no_proxy` = `localhost,127.0.0.1,::1`；网络为 `allowlist`、`full` 时另加 `HTTP_PROXY`、`HTTPS_PROXY`、`http_proxy`、`https_proxy` |

按 [T01 §4.4](./T01-core-contracts.md) 校验调用方与档位提供的变量名。`ANDROMEDA_*` 和 `*_PROXY` 按 ASCII 大小写不敏感匹配，`LISA_*`、`LD_*`、`PATH`、`HOME` 按大小写精确匹配。命中保留名返回 400 `bad_request`。执行器从最小环境构造子进程环境，按上表注入保留项。服务启动所需的受信变量由主管进程按服务清单与 T11 生成。

#### 4.12.5 PATH 解析

由启动器在主序列第 6、7 步之后以目标身份进行，看到的就是目标进程看到的文件系统（回答 T01 §8 第 1 问）：

- `program` 是绝对路径 → 直接使用；
- 否则按最终环境的 `PATH` 从左到右查找，跳过空项与非绝对项（不报告：启动器的 stderr 就是目标的 stderr，警告会混进命令输出）；第一个“普通文件且有任一执行位”的 `目录/program` 胜出；
- 找不到 → 127；`execve` 返回 `EACCES` → 126；
- 结果写进 `applied.program_resolved`，进入 `started` 事件与 `exec.started`。解析到 exec 之间文件可能被替换，摘要记录的是路径而不是文件内容。

#### 4.12.6 响应事件

每行一个 JSON 对象，`event` 区分种类，最后一行恒为 `exit`。

```json
{"event":"accepted","exec":"3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10","profile":"workspace","account":"tool","network":"none"}
{"event":"started","exec":"3f0c9a1e-…","pid":4242,"program":"/usr/bin/cargo","started_at":"2026-12-03T15:21:07.412Z",
 "attestation":{"level":"sandbox","features":[{"feature":"uid_separation"},{"feature":"no_new_privs"},{"feature":"rlimits"},
   {"feature":"cgroup_limits"},{"feature":"landlock","abi":6},{"feature":"seccomp"},{"feature":"personal_data_hidden"}],
   "boundary":"container","backend":"linux-landlock"},
 "network_enforcement":"kernel","limits_applied":{"memory":"cgroup","processes":"cgroup","cpu_seconds":null},"audit_seq":48237}
{"event":"stdout","exec":"3f0c9a1e-…","seq":1,"data":"   Compiling app v0.1.0 (/workspace/app)\n"}
{"event":"stderr","exec":"3f0c9a1e-…","seq":2,"data_b64":"G1szMm0="}
{"event":"keepalive","exec":"3f0c9a1e-…","elapsed_ms":15000}
{"event":"truncated","exec":"3f0c9a1e-…","streamed_bytes":1048576,
 "spill":{"stdout":"/var/lib/andromeda/cache/exec/3f0c9a1e-…/stdout","stderr":"/var/lib/andromeda/cache/exec/3f0c9a1e-…/stderr"}}
{"event":"exit","exec":"3f0c9a1e-…","reason":"exited","exit_code":0,"signal":null,"wall_ms":32104,
 "cpu_user_ms":51020,"cpu_sys_ms":3980,"memory_peak_bytes":812646400,"oom_killed":false,"leftovers_killed":0,
 "stdout_bytes":1203311,"stderr_bytes":2048,"truncated":true,"spill_bytes":156783,"spill_dropped_bytes":0,
 "error":null,"audit_seq":48238}
```

- 块是合法 UTF-8 时给 `data`，否则给 `data_b64`，二者恰有其一。`andromedad` 在块边界把最多 3 个不完整的 UTF-8 尾字节留到下一块；合并窗口 32 KiB 或 50 ms。
- 有终端的执行（§4.12.10）：`started` 另带 `"tty":{"rows","cols"}`；输出只有 `{"event":"pty",…}` 一种（stdout 与 stderr 已由终端合并，形状同 `stdout`），没有 `stdout`、`stderr` 事件；`exit` 另带 `pty_bytes`，`stdout_bytes`、`stderr_bytes` 为 0。没有终端时这三处都不出现，线上形状不变。
- `keepalive`：15 秒没有任何输出时发一行（回答 T10 §9 第 2 问）。
- 数字均为示意。`exit.reason` 的取值：

| 值 | 含义 | `exit_code` / `signal` |
|---|---|---|
| `exited` | 主进程正常退出 | 退出码 |
| `signaled` | 被本系统之外的信号终止 | `signal` |
| `timeout` | 墙钟到点：TERM，宽限后 KILL | `signal` |
| `cpu_limit` | `RLIMIT_CPU` 触发 | `signal` |
| `oom` | cgroup 的 `oom_kill` 计数增加 | `signal = "KILL"` |
| `killed` | 经 `/signal` 发出的 KILL | `signal` |
| `stopped` | 紧急停止 | `signal` |
| `posture_changed` | 出现新的个人数据挂载，重建沙箱（§4.14） | `signal` |
| `client_disconnected` | HTTP 客户端断开，进程被终止 | `signal` |
| `output_limit` | 有终端的执行的输出用完 `limits.output_bytes`：终端被挂断，宽限后 KILL（§4.12.10） | 退出码或 `signal` |
| `spawn_failed` | 启动器某步失败，或摘要不符，或实际证明不包含预测（`error.code = "attestation_mismatch"`、`step = "attestation"`，进程已被 KILL，不发 `started`） | 125 / 126 / 127；`error = {code, step, message}` |
| `helper_lost` | 助手连接中断 | `null` |

#### 4.12.7 截断与落盘

- `limits.output_bytes` 是 stdout 与 stderr 合计**进入响应**的上限。达到后发一次 `truncated`，之后两路输出分别追加到 `$ANDROMEDA_HOME/cache/exec/<id>/{stdout,stderr}`。目录 0750、文件 0640，属主 `andromeda`、组 `lisa`：harness 与操作员可读，`agent` 读不到其他执行的输出。落盘文件只含截断点之后的部分。有终端的执行只有一路输出，计入同一上限，截断后追加到 `…/<id>/pty`，`truncated.spill` 为 `{"pty": …}`；同时挂断终端，以 `output_limit` 结束（§4.12.10）：操作员看不到的终端不再接受输入。
- 助手报告 `output_dropped`（§4.3.6）时，执行同样算截断：还没发过 `truncated` 就发一次（`spill` 为 `null`），`exit.truncated` 与审计里的 `truncated` 为真；丢了多少不知道，不计入任何字节数。退出原因仍是进程自己的。
- 单次执行落盘上限 `spill_max_bytes`（256 MiB），超出部分丢弃并计入 `spill_dropped_bytes`；目录在 `spill_retention_hours`（24 小时）后清理；磁盘写满时停止落盘，不影响进程。
- 背压：响应写不出去时 `andromedad` 停止读该进程连接，进程最终阻塞在写管道上。实现上，每个执行的循环从不等待客户端：事件先进待发队列，响应通道有空位时才交出一条；队列里等待的事件满 256 KiB（`READ_AHEAD`，与助手为已结束的进程保留的一样多，§4.3.6）时不读进程连接；每个事件另计 256 字节，逐字节打印的进程也占不了更多内存。
  队列一直满着时，隔 `client_stall`（加至多一次保活间隔）也读一帧：助手为已结束的进程的每一帧只等 300 秒，这样总赶在它放弃之前，慢而不停的客户端不会丢掉末尾（#526 评审）。
  进程被发了 KILL 之后（墙钟宽限、`/signal`、姿态变化、紧急停止）剩下的只有助手与套接字里的那些，这时一直读到 `exit`，不等客户端；这两种情况下队列的硬上限是 2 MiB（`READ_MAX`）：慢客户端的到了上限就不读，被杀的继续读，超出的部分当作超出 `output_bytes` 处理（发一次 `truncated`，其余落盘）。
  读到 `exit` 就写 `exec.finished`、作废代理凭据、让出并发名额、删掉工具运行的临时 `HOME`，回答还在等的 `/stdin`，然后才把剩下的输出与 `exit` 交给客户端；这一步合计至多 5 个 `client_stall`（10 分钟），到点即停，否则隔一会儿取一条的客户端能一直占着位置（v0.2.1 发布后评审：以前队列里有事件就不读，客户端读得慢时，这些要等它读完，进程早已结束）。墙钟、宽限后的 KILL、`/signal` 转发与保活照常运行（发往助手的信号也经队列，在连接有空位时发出）。保活按“上一次交给客户端的时间”计，截断之后进程仍在打印、却没有行发出时照样发保活。客户端保持连接却 `client_stall`（120 秒，与 T10-2 的空闲超时一致）不取走任何事件时，按 `client_disconnected` 结束：断开进程连接，助手杀进程组；进程已经结束的，退出原因是它自己的，剩下的输出不再发。响应通道容量 8。

#### 4.12.8 终止、超时、僵尸、紧急停止

- **墙钟**：`andromedad` 计时，到点向 cgroup 内全部进程（无 cgroup 时为进程组）发 TERM，`kill_grace_seconds` 后 `cgroup.kill` 或按组 KILL；助手另有兜底（§4.3.6）。
- **主进程退出即清场**：残留的后代一律 KILL，计入 `leftovers_killed`。命令里 `nohup x &` 起的后台进程因此不会存活；需要常驻的东西走服务清单（T04 §4.6）。
- **僵尸**：助手是启动器（即目标进程）的父进程，由 tokio 的子进程等待回收；目标进程的孤儿按内核规则交给 PID 1（容器里是 `andromeda-init`，VM 里是 systemd）回收。助手不设 subreaper，避免与 tokio 抢 `waitpid`。
- **kill_all**（T04 §4.9 第 2 步）：

```json
→ {"type":"kill_all","accounts":["tool"],"block_new":true}
← {"type":"kill_all_ok","accounts":["tool"],"killed_spawns":5,"swept_pids":2,"remaining":0,"blocked":true}
```

助手依次：① 冻结该账户的新派生；② 对每个存活进程 `cgroup.kill` 或按组 KILL；③ 派生一个 `kind = "killall"` 的启动器，降权到该账户后执行 `kill(-1, SIGKILL)`（杀掉该 UID 能发信号的全部进程，覆盖调过 `setsid` 的逃逸者），重复 3 次、间隔 50 ms；④ 扫描 `/proc`，把同 UID 的剩余进程数作为 `remaining`，2 秒内不为 0 则再来一轮。`andromedad` 给正在流式输出的执行写 `exit.reason = "stopped"`；`POST /v2/resume` 时发 `unblock`。T04 停掉 LISA 之后对 `harness` 做同样的 `kill_all`，清掉 LISA 的钩子与 MCP 子进程。

实现（T06-8）：第 ③ 步的“降权后执行 `kill(-1, SIGKILL)`”是一个独立的子命令 `andromeda-sandbox killall <uid> <gid>`：它与启动器共用身份切换与复核代码（拒绝 UID 或 GID 为 0），之后三次、间隔 50 ms 发出 `kill(-1, SIGKILL)`（经 rustix 的 `kill_process_group(1)`，即 `kill(-1)`：该身份能发信号的全部进程，调用者自己除外）。第 ④ 步按 `/proc/*/status` 的真实 UID 计数，僵尸进程不计。

- **启动中的派生（#145 review）。** 每个条目带一个 kill 标志（`watch`），`kill_all` 在登记表锁内把匹配的条目都标记上，不经 control 通道（那里可能排满标准输入，`send().await` 会堵住 `kill_all`）。监管在三处看这个标志：启动启动器之前（不再启动，`spawn_failed`，`step = "killed"`）；等待状态 FIFO 期间，此时启动器仍以 root 运行在 `execve` 之前，按 UID 扫描 `/proc` 看不到它，于是直接杀掉启动器（它还没被 reap，PID 不会被复用），同样以 `step = "killed"` 结束，目标程序不会运行；`execve` 之后，在负责 reap 的同一个任务里按 cgroup 或进程组 KILL。`kill_all` 随后等到每个被标记的条目都以 `exit` 或 `spawn_failed` 结束（至多 10 秒），然后才扫描。
- **清扫不依赖 `/proc` 的可见性。** 每个账户至少无条件执行一次 `killall`，再看 `/proc`；仍有存活进程时，助手以 root 补一刀：`pidfd_open` → 复核 `/proc/<pid>/status` 的真实 UID → `pidfd_send_signal(SIGKILL)`。`killall` 进程以目标身份运行，可能被目标先杀掉；pidfd 钉住了进程，复核之前 PID 被复用会过不了 UID 检查，复核之后被复用则 pidfd 指向的已不是它，信号落空。`/proc` 读不出（目录不可读、某个进程的 `status` 读不出、或以 `hidepid` 挂载而助手在第 7 步后没有 `CAP_SYS_PTRACE`）时，`swept_pids` 与 `remaining` 为 `null`（未知），不是 0。
- 助手启动第 4 步的清场用同一个子命令与回退，对 `tool` 与 `harness` 各至多三轮，并记录清扫前发现的进程（数量与 PID）和剩下的进程；`/proc` 看不到时记下原因，`killall` 照样执行。`kill_all_ok.swept_pids` 是清扫开始时（等待被标记条目结束之后）该账户的存活进程数。

测试：单元测试 `kill_all_reaches_a_launcher_that_has_not_reported` 用一个持有状态 FIFO 写端、永不回报的替身启动器，确定性地覆盖“标志已设”与“等待中被设置”两种情形：`read_status` 立即以 `killed` 结束（旧实现要等 10 秒超时），`launch_failed` 杀掉并 reap 替身。需要 root 的测试：助手启动前以 `tool` 身份起的进程被启动清场杀死；`kill_all{block_new: true}` 之后被管进程以 `KILL` 结束（含 `setsid` 的后代）、`remaining = 0`，新的派生被 H4 以 `blocked` 拒绝，`unblock` 之后恢复；不等 `started` 就 `kill_all`（五次）时，`kill_all` 返回的那一刻与 300 ms 之后 `tool` 都没有存活进程、`remaining = 0`，派生以 `killed` 或 `KILL` 结束。测试账户只取 `ANDROMEDA_TEST_ACCOUNTS`，没有默认值（清场会杀死这些账户的全部进程，开发机上的 `daemon`、`nobody` 不能拿来用）；CI 为此建专用的系统账户 `andromeda-test-harness`、`andromeda-test-tool`。

`kill_all` 期间 control 连接是阻塞的（等待被标记条目至多 10 秒，每个账户的清扫至多 2 秒），这期间 `ping`、`list` 没有应答；`killall` 的退出码不看，以最后对 `/proc` 的检查为准。

#### 4.12.9 `POST /v2/exec/{id}/signal`

```json
→ {"signal":"TERM","target":"group"}
← {"exec":"3f0c9a1e-…","delivered":true,"state":"running"}
```

- `signal` 取值同 §4.3.6，非法值 400；`target` 缺省 `group`。
- harness 只能对 harness 主体发起的执行发信号，对其他执行或不存在的执行一律 404 `not_found`（不泄露存在性）；operator 可对任何执行发信号。
- 已退出且记录仍在（保留 10 分钟）：`200 {"exec":…,"delivered":false,"state":"exited"}`；更早的：404。

现状（Track C 接线，[`andromedad` 的 `exec.rs`](../../../crates/andromeda-daemon/src/exec.rs)）：两条路由已挂上端点表的两行。`ExecService` 需要启动序列第 7 步的助手连接，`Booted` 里还没有，
所以 `Booted.exec` 在此之前为 `None`，两个端点都答 503 `sandbox_unavailable`。处理函数经 `ExecPort`（`ExecService` 实现它）调用服务：
harness 必须带 `session` 与 `call`（`ExecOrigin::Authorized`，由服务经 `SessionCalls` 核对），operator 两者都不能带（`ExecOrigin::Operator`），否则 400，请求不交给服务；
接受后按服务给出的顺序逐行输出 `ExecEvent`（`application/x-ndjson`，`X-Andromeda-Exec-Id`），客户端断开即丢弃接收端，服务据此以 `client_disconnected` 结束；
服务的拒绝原样保留状态码、错误码与 `details`。`/signal` 的请求体为 `{"signal","target"?}`（缺省 `group`），不是执行 ID 的路径段与未知的执行一样答 404。

#### 4.12.10 PTY（T06-18）

终端只给 operator（`andromeda exec -t`、将来的 LISA REPL，F02 §11 第 1 条）；harness 与内核的 `tty: true` 一律 400 `bad_request`（harness 的照例记 `exec.rejected`），没有 `tty` 却给了 `tty_size` 也是 400。不改变任何能力集。

**`/v2/exec` 一侧（`ExecService`）**：

- `tty: true` 时 `spawn` 的 `stdio` 是 `tty_size`（缺省 24×80）的终端，`on_disconnect` 仍是 `kill`；事件、落盘与计数见 §4.12.6、§4.12.7；`exec.started` 记 `"tty": true`（无终端时 `false`），`exec.finished` 带 `pty_bytes`。
- 输入与大小，只对有终端的 operator 执行：

```text
POST /v2/exec/{id}/stdin    原始字节，≤ 64 KiB（一帧）  → ExecService::input(id, Operator, bytes)
POST /v2/exec/{id}/resize   {"rows":50,"cols":132}         → ExecService::resize(id, Operator, size)
← 200 {"exec":…,"delivered":true,"state":"running"}（形状同 /signal；含义见下）
```

  - 主体不是 operator、执行不存在：404 `not_found`（与 `/signal` 一样不泄露存在性）；执行没有终端、输入超过 64 KiB、大小越界：400 `bad_request`；已退出且记录仍在：`delivered: false`、`state: "exited"`。
  - 与 `/signal` 走同一条队列，在进程连接建立之前到达时排队；驱动循环至多积压 16 条，再多时调用方等待，不丢弃。到助手之后由助手写进主端（§4.3.6 `resize`、`0x06` 帧）。在原始模式下 Ctrl-C 是发给程序的字节，不是 `/signal`。
  - `/stdin` 的 `delivered: true` 表示助手已把这些字节**完整写进终端**（助手答复 `pty_written`，§4.3.6），不只是交给了助手连接；程序是否已读走不在其内（#202、#204 review）。每个执行同时只有一个 `/stdin` 在途，后来的调用按到达顺序等待，所以发往助手的未答复输入帧至多 1 个，远在助手的窗口（4 帧）之内。调用方中途放弃（HTTP 客户端断开、请求超时）时也是如此：帧交给驱动之后，轮次由驱动持有到助手答复或执行结束，而不是到调用方不再等待为止，下一个调用照样等待（#204 re-review）。否则重试的客户端会让未答复的帧越积越多，第 5 个被助手拒绝并挂断，会话被杀。程序不读输入、终端缓冲写满时调用一直等待，这就是背压：CLI 在上一个调用返回前不发下一块；`/signal`、`/resize` 与墙钟不排在输入后面。执行先结束、或终端已因输出预算挂断时回 `delivered: false`（此时字节可能已部分写入，但从不乱序、从不被悄悄丢掉）；`/resize`、`/signal` 的 `delivered` 仍表示交给了执行的助手连接。
  - 输出预算：终端的输出用完 `limits.output_bytes` 时，除了发 `truncated`、之后只落盘（§4.12.7），`andromedad` 立即向助手发 `hangup`（排在已排队的消息之前）：会话首进程收到 `SIGHUP`，`HANGUP_GRACE` 后按组 KILL，`exit.reason` 为 `output_limit`。否则 `ls -R`、`top` 把输出推过预算之后，操作员会对着一个看不见的 shell 继续输入（#204 review）。已经发了 KILL 的终端不再挂断：之后超出 2 MiB 的输出只落盘（§4.12.7），退出原因仍是它被终止的那个。挂断之后的 `/stdin` 回 `delivered: false`，不再转发。
  - 这两条路由与 `exec -t` 不在本 crate：`andromedad` 的路由表（T04，00 §4.3）与 CLI（T10 §4.6.7）各自接入，接口写在 Track B 的接口说明里。CLI 退出时恢复终端设置并 `tcflush(TCIFLUSH)`，丢弃运行期间终端回应（标题报告、DECRQSS）留下的输入，免得落进用户的 shell。

**助手与启动器一侧**（“只给 operator”由上面的 `andromedad` 强制：助手按它的信任模型，请求只来自 `andromedad`（§4.3.5 末段），对任何账户、任何档位都接受终端请求，不检查是谁要的终端；它保证的是下面的属主与转发，与请求方是谁无关）：

- **协议**：`spawn` 的 `stdio` 写成 `{"pty":{"rows","cols"}}`（§4.3.4），这条进程连接进入终端模式，只用 `0x06` 帧（§4.3.1）；`resize{rows, cols}` 调整大小（§4.3.6）。终端只与 `on_disconnect = "kill"` 组合（H11）。客户端一侧是 `ProcessControl::Pty`、`ProcessControl::Resize`、`ProcessEvent::Pty` 与 `ProcessEvent::PtyWritten`（`pty_written`）；发错模式的帧时客户端自己关闭连接，与助手的处理一样。
- **分配**：助手自己打开 `/dev/ptmx`（`O_RDWR|O_NOCTTY|O_CLOEXEC`）、`unlockpt`，再用 `ioctl(master, TIOCGPTPEER, O_RDWR|O_NOCTTY|O_CLOEXEC)`（Linux ≥ 4.13）取从端：不按 `/dev/pts/N` 的名字查找，没有名字上的竞态；初始大小经主端 `TIOCSWINSZ` 设置。从端复制成启动器的 0、1、2，助手自己的副本随 `Command` 一起关闭，只留主端；P1 照样只允许 0、1、2。分配失败以 `spawn_failed`、`step = "pty"` 结束。
- **属主**：从端归 root，模式 `0600`，从不交给目标账户（#202 review）。operator 的执行以 `agent` 运行，与每个 agent 工具执行同一个账户，而每个档位的 Landlock 都授予 `/dev/pts`（读、写、设备 `ioctl`）：从端若归目标所有，一个并发的工具执行就能按名字打开 operator 的 `/dev/pts/N`，与 shell 抢读按键（git、ssh 口令），往屏幕写假提示或转义序列，或用 `TCSETS` 打开回显；seccomp 对 `TIOCSTI` 的拒绝只挡住注入输入。助手是 root（文件系统 UID 0），第 7 步之后没有 `CAP_FOWNER`：devpts 按打开者的文件系统 UID 给新从端定属主，所以从端归 root；模式随 devpts 的挂载参数（Docker 与 Debian 是 `mode=620,gid=5`，组 `tty` 可写），所以助手作为属主显式 `fchmod 0600`，不 `fchown`，不切换任何身份。之后 `fstat` 复核从端是字符设备、属主 UID 0、模式恰为 `0600`，否则以 `step = "pty"` 失败关闭（例如 devpts 以 `uid=` 挂载）；组不检查：`0600` 下组没有任何权限。目标只以两种方式拿到终端：继承的 fd 0、1、2（`TIOCGPTPEER` 取得），以及 P2a 设成的控制终端。打开 `/dev/tty` 只检查 `/dev/tty` 自己（`0666`）的权限，内核直接给出调用者的控制终端，不检查背后从端的属主，所以目标仍能经 `/dev/tty` 重新打开自己的终端；每个档位的 Landlock 都授予 `/dev/tty`（读、写、设备 `ioctl`，`profiles/*.toml`），实测在 workspace 档位的 Landlock 域内可经它读写。
- **启动器**：P2a（§4.5.2）让从端成为目标会话的控制终端，参数 0 不抢占。
- **转发**：主端设为非阻塞，读出的输出与管道输出一样以 16 KiB 一块、至多一块等客户端的方式成为 `0x06` 帧；`resize` 直接 `TIOCSWINSZ`。键盘输入从不丢弃（#202 review）：连接读到一个输入帧时先给它占客户端窗口的一格（`PTY_INPUT_WINDOW` = 4 格），占不到就按 H1 拒绝并挂断（§4.3.6 `pty_written`）；队列容得下整个窗口；单独的写任务把一帧完整写进主端后先还格、再经监管循环发 `pty_written{bytes}`。目标不读时内核的终端缓冲写满（实测原始模式下约 20 KiB），写任务等在主端上，答复不来，客户端停止发送：等待的是输入本身，监管循环、信号、`resize` 与回收照常运行。写主端失败（最后一个从端已关闭，执行正在结束）的帧不答复。主进程退出后照常 KILL 残留成员，再把主端读到 `EIO`（最后一个从端已关闭）为止，至多 2 秒。
- **客户端断开**：先关闭主端的全部描述符，内核挂断从端，向会话首进程发 `SIGHUP`（与真实终端消失时一样，`trap … HUP` 有机会收尾）；`HANGUP_GRACE`（250 ms）后按组 KILL，与管道模式一样不留下任何进程。
- **seccomp**：所有策略拒绝 `TIOCSTI`、`TIOCLINUX`、`TIOCSETD`（§4.8）。`TIOCCONS`、参数 1 的 `TIOCSCTTY`（抢占）与 `vhangup` 都要 `CAP_SYS_ADMIN`，目标从不持有，不另加规则。
- **已知代价：按名字重新打开终端的程序**。`ttyname()`、`tty` 照常给出 `/dev/pts/N`（只 `stat`，不打开），但按这个名字 `open` 得到 `EACCES`，改终端自己的属主或模式得到 `EPERM`。在 Debian trixie 上以 `agent` 身份、root 所有 `0600` 的控制终端实测（2026-12-06）：
  - **坏**：`gpg-agent` 的 pinentry（`pinentry-curses`、`pinentry-tty`）按 `GPG_TTY` 打开终端，`gpg --symmetric` 报 `problem with the agent: Permission denied` 后失败；绕过办法是 `gpg --pinentry-mode loopback`（口令经 gpg 自己的 `/dev/tty` 读入，实测可用）。`stty -F "$(tty)"`、`exec 3<>"$(tty)"` 之类按名字打开的写法失败。`mesg y` 一类改终端模式的操作（`chmod g+w "$(tty)"`、`fchmod(0, …)`）是 `EPERM`。
  - **照常**：经 `/dev/tty` 读口令的程序（Python `getpass`、`ssh-keygen` 的口令提示、git 的凭据提示、`gpg --pinentry-mode loopback`）、`less`、`script`、`screen`、`tmux`，以及只用 fd 0、1、2 的程序。
  - 未逐一核实的同类：把 `ttyname` 交给另一个进程去打开的程序（例如 `emacsclient -t` 让 Emacs 服务器打开终端）同样会坏。
  - F04 §6.2.2 第 5 条按控制终端的属主识别 agent 的终端；助手分配的终端归 root，不靠这一条：其中的进程在助手的 cgroup 里、带 `no_new_privs`、祖先是 `agent`，由第 2、4 条拒绝。

| 威胁 | 对策 |
|---|---|
| `TIOCSTI` 向另一身份的输入注入 | seccomp 拒绝；每次执行一个新终端；目标从不持有 LISA 或操作员终端的描述符，字节由助手转发 |
| 劫持控制终端 | 每个目标在 P2 新建会话，P2a 只取自己的从端；抢占别的会话的终端要 `CAP_SYS_ADMIN`；助手与 `andromedad` 以 `O_NOCTTY` 打开主端，没有控制终端 |
| 并发的执行按名字打开别人的 `/dev/pts/N`（同一账户也算：operator 的执行与 agent 的工具执行都是 `agent`） | 每个档位的 Landlock 都授予 `/dev/pts`，所以屏障是 DAC：从端归 root、`0600`，从不交给目标账户；`fstat` 复核属主与模式，不符即失败关闭。目标只经继承的 fd 与控制终端（`/dev/tty`）用它。代价是按名字重新打开终端的程序会坏（见上） |
| 换行规程走到少用的内核代码 | `TIOCSETD` 被拒 |
| 客户端离开后的残留 | 关闭主端（`SIGHUP`），宽限后按 cgroup 或进程组 KILL |
| 输出用完预算后操作员对着看不见的终端输入 | `andromedad` 发 `hangup` 挂断终端，以 `output_limit` 结束；之后的 `/stdin` 不再转发 |
| 并发的执行经 `/proc/<pid>/fd/0` 重新打开 operator 的终端 | 经这类链接重新打开，检查的仍是终端本身的 DAC（root、`0600`）：`EACCES`；另一账户连 `/proc/<pid>/fd` 都读不了（ptrace 读权限） |
| 没有 Landlock 时读 operator 进程的 `/proc/<pid>/mem`（operator 的执行与 agent 的工具执行都是 `agent`） | 有 Landlock 时不同域之间不能 ptrace，`mem` 需要的附加权限被拒；没有 Landlock 时只剩 Yama 的 `ptrace_scope` ≥ 1。这是 operator 执行以 `agent` 运行本来就有的，不是终端带来的；但操作员现在会在终端里交互地输入秘密，所以列为残余风险 |
| 键盘输入在途中丢失（粘贴的一大段中间缺一块，shell 执行的命令行与粘贴的不同） | 不丢：客户端窗口 4 帧，每帧完整写进终端后才答复 `pty_written`，目标不读时客户端等待；超出窗口的客户端被拒绝并挂断，而不是丢帧 |

测试：

- 单元：解码器与编码器的方向、模式检查与 64 KiB 上限（`tests/proto.rs`、`spawner/codec.rs`）；`spawn_pty`、`resize` 的 golden 与摘要锁定，大小 0、4097、负数、字符串、多余键都拒绝，`stdio` 两种写法混用、`stdin` 写成 `pty` 都拒绝，`stdio` 与其中 `pty` 的重复键都拒绝（与 derive 的结构体一样报 `duplicate field`），H11 与不一致的 `StdioPlan`；`pty_written` 的 golden、方向与形状；seccomp 解释器覆盖两类策略的三个请求；助手的分配函数为自己开一个终端：devpts 为 `mode=620` 时也是 `0600`、大小、`O_NOCTTY`、输入输出往返、输入占格并在写完后还格与答复、从端关闭后主端读到结束；属主与模式的复核拒绝 `0620`、`0640`、`0604`、`0700`、`0400`、别的 UID 与普通文件；没人读的原始模式终端上，答复停止时每个已答复的帧都完整在终端里。
- 启动器（需要 root）：`a_terminal_becomes_the_targets_controlling_terminal`：0、1、2 是同一个 `/dev/pts` 终端，是本会话的控制终端且在前台，`/proc/self/fd` 只有 0、1、2，大小与请求一致，三个 `ioctl` 的基线与施加后的结果；`a_terminal_that_is_not_the_spawns_own_fails_closed`：fd 0 不是终端、或终端已是另一个会话（`setsid --ctty`）的控制终端时以 125、`controlling_tty` 失败，持有者的终端不受影响。
- 助手（需要 root）：`terminals_belong_to_their_spawn_and_hang_up_with_it`：上述事实经助手再查一遍，另有从端属主 UID 0、`0600`（这里的 devpts 是 `mode=620`），按名字打开自己的终端是 `EACCES`；`resize` 到达时是 `SIGWINCH` 与新大小；键盘输入按原样到达；目标经 `/dev/tty` 写出一行、再读入一行；退出码返回；operator 式的终端（`tool` 账户、workspace 档位）与 LISA 的终端都在用时，一个并发的 `tool` 执行在 workspace 档位的 Landlock 域内（要求 Landlock 的环境里断言它已施加）先按名字打开自己新开的终端成功（Landlock 放行 `/dev/pts`），再以 `O_RDONLY`、`O_WRONLY`、`O_RDWR` 打开两者都是 `EACCES`：拒绝来自 DAC；断开后会话首进程的 `HUP` 陷阱写下标记，进程、cgroup 都不在；终端模式下的 stdin 帧、管道模式下的 pty 帧是 `bad_frame`，管道模式下的 `resize` 与带终端的 `detach` 是 `invalid_request`；结束后助手的每个线程四个 UID、GID 槽位都是 0。`terminal_input_waits_and_is_never_dropped`：不读输入的原始模式目标上，逐帧等答复时若干 KiB 之后答复停止，目标仍在运行，此时的 `TERM` 照常送达；不等答复连发 8 个 64 KiB 的帧时第 5 个被拒（`invalid_request:H1`），终端被挂断，进程、cgroup 都不在；晚读的目标收到按满窗口发出的 384 KiB，长度与 SHA-256 一致。
- 变异核对（Linux 容器）：去掉 `fchmod` 时派生在 `pty` 步失败关闭；同时去掉复核时属主断言失败（`0o620`）；去掉窗口检查时超窗的帧被丢弃、测试等不到拒绝；先答复再写时单元测试发现已答复的字节不在终端里。
- `ExecService`（脚本化的假后端，`tests/exec_service.rs`）：operator 的终端按请求的大小到达助手，`started.tty`、`pty` 事件、`/resize` 与 `/stdin` 依次到达、`exit.pty_bytes`、`exec.started.tty`、`exec.finished.pty_bytes`；harness 与内核的 `tty` 被拒（harness 记 `exec.rejected`），没有 `tty` 的 `tty_size` 被拒，缺省 24×80；非 operator 调 `/stdin`、`/resize` 是 404，管道执行、超长输入、越界大小是 400，结束后 `delivered: false`；`/stdin` 在假助手答复 `pty_written` 之后才回 `delivered: true`；不读输入的程序上（`terminal_input_is_answered_once_written`）调用一直等待，第二个调用排在后面、它的字节没有离开 `ExecService`，此时 `/resize` 与 `/signal` 照常送达，结束后两个调用都回 `delivered: false`、`state: "exited"`；等待中的调用被放弃（`a_dropped_input_call_keeps_its_turn_until_answered`）时，下一个调用仍在等待，它的字节没有离开 `ExecService`；终端输出超出预算时只落盘到 `pty`，并且 `hangup` 到达助手，挂断后（程序仍在运行）的 `/stdin` 回 `delivered: false` 且没有转发，`exit.reason` 与 `exec.finished` 都是 `output_limit`；`tty_size` 越界不能解码；线上形状的 golden 增加终端的 `started`、`pty`、`truncated`、`exit` 与 `/resize` 请求体，`hangup` 的 golden 与方向。
- `ExecService` 经 `HelperBackend` 接真实助手（需要 root，`an_operator_terminal_is_closed_to_concurrent_agent_runs`）：operator 的 `tty: true` 执行（以 `tool` 账户运行）等待输入时，一个并发的 agent 工具执行（经授权的 harness 调用，workspace 档位，要求 Landlock 的环境里断言其证明含 Landlock）按名字打开自己新开的终端成功，以 `O_RDONLY`、`O_WRONLY`、`O_RDWR` 打开 operator 的终端都是 `EACCES`，看到的属主是 UID 0、`0600`；经 operator 进程的 `/proc/<pid>/fd/0` 以三种方式打开也都被拒；随后 operator 的一行输入 `delivered: true`，程序读到并正常退出。助手一侧的 `hangup`：同一个 `HUP` 陷阱写下标记，`exit` 照常从这条连接回来；管道模式上的 `hangup` 是 `invalid_request`。
- 变异核对：`/stdin` 改回“交给驱动即算送达”时，不读输入的用例与预算用例都失败；去掉预算处的挂断时预算用例失败；轮次改回由调用方持有时，放弃调用的用例失败。

模糊测试（T06-19）落地后，把 `0x06` 帧与 `resize` 加进它的语料。

#### 4.12.11 实现（T06-10）

[`service.rs`](../../../crates/andromeda-executor/src/service.rs) 的 `ExecService`，线上 DTO 在 [`api.rs`](../../../crates/andromeda-executor/src/api.rs)，环境在 [`envbuild.rs`](../../../crates/andromeda-executor/src/envbuild.rs)，输出在 [`output.rs`](../../../crates/andromeda-executor/src/output.rs)。本 crate 不依赖 T02、T03、T04 的 crate，它需要的东西以 trait 给出，由 `andromedad` 实现（[`store.rs`](../../../crates/andromeda-executor/src/store.rs)）：

| trait | 方法 | 由谁实现 |
|---|---|---|
| `CallStore` | `authorized_execute(session, call) -> CallLookup`、`consume_execute(session, call, exec) -> bool` | T03（§10 #11 的提案即此签名）；`AuthorizedExecute` 另带 `granted_personal`：本次调用中来源为 `Approval` 或 `Operator` 的个人数据路径；`egress_hosts`：决定时信封里 `Network` 授权的主机快照（§4.9.3） |
| `AuditSink` | `append(AuditEvent) -> seq` | T03 审计日志 |
| `ExecContext` | `stopped`、`posture`、`posture_digest`、`generation`、`rules`（T02 `[exec]` 的 `default_profile` 与 `max`、`[ceiling].exec`、当前姿态的 `exec_max_network`） | T04 |

与上文的差异：没有实现 32 KiB / 50 ms 的合并窗口，助手的每个数据帧（≤ 64 KiB）直接成为一行事件；`/signal` 在进程连接建立之前到达时排队，连接建立后转发；出网代理凭据见 §4.9.3：配置了 `ExecConfig.egress` 时，`allowlist` 与 `full` 的执行得到 `HTTP(S)_PROXY`（四个变量），否则不注入。

实现要点（T06-10 review 之后）：

- **一次快照**：姿态只读一次，`posture_digest` 由这份快照计算。请求里的 `session`、`call` 必须与来源一致（operator 与 kernel 的请求不得携带）。
- **并发名额**在检查的同一把锁下预留，执行未能启动时释放；同时到达的请求不会一起占用最后一个名额。
- **审计**：harness 执行的每一次拒绝都写 `exec.rejected`，授权核对之后的拒绝（姿态、429、cwd、保留的环境变量名等）也不例外；这条记录写不进去时，拒绝变为 503 `storage_unavailable`。`exec.started` 写不进去时进程不得运行：断开连接（助手杀掉进程），以 `spawn_failed` / `storage_unavailable` 结束，不发 `started`。`exec.finished` 写不进去时在途项保留，下次启动以 `orphaned` 补记，`exit.error` 为 `storage_unavailable`。
- **digest 与证明**：`andromedad` 把自己算的 `launch_digest` 与 `spawned`、`started` 及其 `applied` 中的值逐一比对，不符即以 `launch_digest_mismatch` 结束；随后核对实际证明包含预测（§4.11）。
- **在途表**：格式为 `{"schema":1,"execs":[{exec, principal, session, call, started_at, pid}]}`。写入串行进行，快照在写锁内取，写临时文件、`fsync`、`rename`、再 `fsync` 目录。`ExecService::open` 对残留项补写 `exec.finished`（`reason = "orphaned"`）；表存在但读不了或解析不了时不覆盖，挪到 `inflight.json.unreadable-<时间戳>`，并写一条 `exec.finished`（`exec = null`，`error.code = "inflight_unreadable"`），说明其中的执行未知。
- **落盘**：目录 0750、文件 0640，组为 `spill_gid`（部署时取 `lisa` 的 GID；`andromeda` 是该组成员，改组不需要特权）。`open` 时删除超过 `spill_retention`（24 小时）的落盘目录。
- **后端**：`HelperBackend` 在控制连接断开后不再报告能力，新请求得到 503 `sandbox_unavailable`；能力推送丢失（lagged）时继续监听。T04 重连后用 `ExecService::replace_backend` 换上新的后端，进行中的执行保留原连接。`spawn` 最多等待 `spawn_timeout`（30 秒）。
- **路径**：`cwd` 与 `write_roots` 在 `andromedad` 里解析符号链接，但路径可以尚不存在，工具进程可能在启动器打开它之前放一个符号链接进去；启动器打开写授予时不跟随符号链接（§4.7，T06-4），挡住这一点。

**在 `andromedad` 里接入**（协调方 2026-12-12：Track B；[`crates/andromeda-daemon/src/executor.rs`](../../../crates/andromeda-daemon/src/executor.rs)，测试在 [`tests/executor.rs`](../../../crates/andromeda-daemon/tests/executor.rs)）：
- **何时打开**：启动第 7 步之后紧接着打开，填进 `Booted.exec`（Track C 的 `/v2/exec` 路由经 `ExecPort` 用它）与 `Booted.executor`（内核自己的运行：T08 的软件包步骤与 `packages.present`，经 `ExecRunner`）。助手连没连上都打开：没连上时每次运行都是 `sandbox_unavailable`。打不开（目录建不成、审计拒绝写在途表的残留项）时记日志，执行一律被拒，内核照常运行；`GET /v2/health` 的 `executor.open` 为 `false`，`status` 至多为 `degraded`（F06 §3.2，#349 复审）。
- **后端 `LinkBackend`**：每次调用都从第 7 步的 `HelperLink` 取当前连接（与停止钩子一样），重连不用换后端。能力取连接的握手。spawn 要求的是三者的并集，与第 13 步的服务一样（#320、#349 复审）：链路的下限（`HelperLink::floor`，这条链路上任何一次握手报告过的机制）、这次连接的握手、最新的报告。只拿最新的报告核对：它缺其中任何一项时（推送报低，或重连到更弱的助手），能力答"无"，执行一律 503 `sandbox_unavailable`，已经建好的 spawn 在送出前被拒，绝不以更少的机制运行；助手后来多报了握手时没有的机制，照常运行。有对抗测试。`subscribe` 从不取连接的控制事件（`maintain` 必须第一个订阅，#313）。
- **上下文 `KernelExec`**：取内核上下文的快照，包括停止标志、姿态与摘要、代际，以及当前代际的 `[exec]`（缺省档位、`max`）与内置 `[ceiling]`（`exec`、按姿态的 `exec_max_network`）。没有 `[exec]` 时缺省档位是出厂的 `workspace`，上限取天花板。
- **审计 `ExecAudit`**：写进 T03 的审计日志，同步落盘。
- **新的个人挂载**（§4.14，#349 复审）：`kill_on_new_mounts` 订阅姿态变化，立即调 `ExecService::posture_changed`。沙箱决定时没有见过某个当前挂载的执行（每个执行记着决定它时姿态里的挂载）会被杀掉进程组，退出原因记 `posture_changed`。只列出已知挂载的重新评估什么都不杀，apt 通道不受影响。姿态服务先把新姿态放进上下文、再发出变化，所以登记执行时再核对一次：检查期间出现了新挂载的请求答 422 `posture_violation`，不会在扫描之后漏登记。执行不等挂载表稳定，因为等待期间它可以读新挂载；服务的重启要等（`MOUNT_SETTLE`）。
- **紧急停止**：停止钩子的 `kill_all{tool}` 经 `ExecService::kill_all`。它先把在跑的执行标成 `stopped` 再请助手杀，所以记录是 `stopped` 而不是 `signaled`（§4.12.8，#349 复审）。
- **还没有的**：
  - **出网代理已接上（出网接线第一部分，协调方 2026-12-13）**：`andromedad` 把第 10 步监听口后面那个代理的凭据表交给执行器（`executor::Parts::egress`，`ExecService::egress` 可读），`allowlist` 与 `full` 的执行拿到指向 `127.0.0.1:7780` 的 `exec-*` 凭据。`EgressGrant::Live` 由 `RulesEgress` 按当时的规则判定：operator 与内核自己的执行（软件包安装、自检）以及 `svc-*` 只放行当前代际 `[[egress]]` 里不需确认的条目（T02 `generation_egress_hosts`），`deny_host` 与禁止网段照样在前。姿态随之知道代理在跑（`posture::Inputs::egress_proxy_running`）：没有包过滤时 `egress_control` 是 `cooperative` 而不是 `none`，T02 不再把 `allowlist` 的执行当作无约束而拒绝。测试在 `tests/gateway.rs`。
  - **LISA 的 `harness-*`**（出网接线第二部分；协调方 2026-12-13，T11 §9 #13 选 a）：第 13 步每次拉起 `lisa` 都由 `KernelRequests` 为这次派生签发一个 `harness-*` 凭据（`EgressGrant::Live`），以 `HTTPS_PROXY` 与 `HTTP_PROXY` 放进它的环境（只有大写形式，`ALL_PROXY` 不设），`NO_PROXY` 覆盖回环，所以模型请求直连网关。下一次启动先作废上一个；这次尝试一结束（退出、崩溃、停止、拉起失败，都经 `Service::after` 调 `ended`）就作废。凭据表只在内存里、第 10 步新建，`andromedad` 重启后不会留下任何凭据。固定版本的 LISA 不理会 `NO_PROXY`，把模型请求以绝对 URI 发给 7780：监听器把发往它自己源的绝对 URI 还原成普通的网关请求（丢掉 `Proxy-Authorization`，照常校验网关令牌，从不转发，#403）；对回环的 `CONNECT` 与发往其他回环目的地的绝对 URI 一律 403。所以本 PR 要与 #403 一起或在它之后合并。执行的环境只由请求本身构造、不继承调用方，请求里点名任何 `*_PROXY` 变量都被拒，所以 LISA 的变量到不了 `exec-*` 的子进程。
    - **`Live` 列表**（`RulesEgress::with_harness`、`HarnessEgress`）：T02 `harness_egress_hosts`，取当前代际清单声明的主机（T08 V9 `generation_hosts`，每个代际读一次）与姿态。代际的主机读不了时拒绝（`harness_hosts_unknown`，失败即关闭）。信封里的授权一条也不并入：`HarnessEgress` 的 `ApprovedNetwork` 接的是 `NoApproved`（空表，发布项 56，协调方 2026-12-20）。LISA 只有一个 `harness-*` 凭据，为所有会话出网，代理分不出一个连接属于哪个会话；把所有存活 harness 信封的 `Approval` 授权并成一张表（#401 的 `SessionService::approved_network`，已转为草稿、不合并）会让在会话 S 里批准的主机对 LISA 所有会话的流量开放，包括为 S 里一次执行器 `curl` 批准的、正在读注入内容的会话，宽于人批准的范围。所以 v0.2.0 里人批准的网络访问只作用于执行器（`exec-*` 的快照），LISA 自己的 `web_search` 等到列表之外主机的请求在授权时就被拒绝（`no_grant`，不提供批准；T02 §4.11 第 9b 步），所以不会出现批准了却连不上。目标设计是按会话限定，见 [ADR 0014](../../adr/0014-harness-egress-per-session.md)（v0.2.x）。
  - **`svc-*` 不签发（v0.3 的缺口，协调方 2026-12-13）**：代际里的服务在 v0.2.0 没有网络（`NetworkNeed::None`，T04）。`svc-*` 只有在服务能连到代理时才有用，也就是 `allowlist`；而没有包过滤时（任何缺 `CAP_NET_ADMIN` 的容器）那只是协作式的，服务可以不理 `HTTPS_PROXY` 直接连任何地方，比现在的完全没有网络更宽。`RulesEgress` 对 `svc-*` 的 `Live` 规则（当前代际 `[[egress]]`）已经备好、没有用上；`tests/gateway.rs` 断言服务的派生不带任何出网凭据。
  - **代际工具的执行**（出网接线第三部分）：`ExecConfig::tools`（`andromedad` 的 `KernelTools`，基于 T08 的 `tool_by_program`，读那个代际封存视图里的清单）在**授权时的代际**（不是 store 当时的当前代际：验证期间它可能已是下一代）里查授权的执行的程序；只有 `harness/tools/` 下的程序才打开 store。程序是某个工具的入口（链接路径，逐字节）时，不论参数与网络需求，实际执行的都是该代际封存视图里的同一个文件（`sealed_program`），代际切换换不了任何授权下的程序（#402 评审）。只有**工具自己的运行**另有两样：参数恰好是清单的 `argv[1..]` 再加一个输入参数（T09 §4.6，#392），环境是 `Minimal`，工作目录是工作区（`tool_call` 就这样运行，#402 评审：否则任何调用都能借 `PYTHONPATH`、`NODE_OPTIONS` 用到工具的主机）。这样的运行：`allowlist` 时清单 `requires.network` 的主机并入信封的主机快照（主机与文件出自同一代际）；`HOME` 是内核为这次运行新建的空目录（在系统临时目录里本实例自己的父目录下：父目录名取自状态卷，`andromeda-tool-homes-<状态卷路径的 SHA-256 前 8 字节>`，内核所有、0711，同一状态卷的各次启动用同一个，所以被杀的内核留下的空 HOME 在下次启动时清掉；那个名字已被别人占用（不是内核所有的目录，或是符号链接、文件）时不跟随、不改它（设 0711 也是对不跟随符号链接打开的目录句柄做，不按路径），改用一个随机名字的父目录，记在 `kernel/exec/tool-homes`，下次启动先清空并删掉它与这条记录；随机父目录的记录写不进去时立即删掉它，不留没人清的目录。不与主机上别的实例或测试共用，所以执行服务打开时对遗留目录的清理碰不到别人正在用的 HOME（发布阻塞项 44：共用父目录时，一个启动中的内核曾删掉另一个的 HOME）。为什么在系统临时目录、不在内核自己的目录里（与协调方最初的设想不同，协调方 2026-12-20 接受）：每个工具档都拒绝 `@kernel_private`，`/run/andromeda` 与内核的状态目录都在里面，HOME 放在那里工具就读不了，除非在那个拒绝集里开口子；临时目录在每个工具档的可写集里。前提是只有 root 与内核账户能替换临时目录里的条目（`holds_entries_safely`：root 所有且带粘滞位或组与其他人不可写，或内核账户自己的且组与其他人不可写，例如私有的 `TMPDIR`），andromedad 启动时核对，不满足就什么也不建、不改，执行服务打开时再对父目录所在的目录核对一次，不满足时需要私有 HOME 的运行一律拒绝并说明原因（#465 复审）。把父目录移到一个不在 `@kernel_private` 里的运行时目录（例如由 andromeda-init 建的 `/run/andromeda-tools`，加上每个工具档的读规则）是 v0.2.x 的可选项。执行服务打开时以 `O_DIRECTORY|O_NOFOLLOW` 打开这个父目录并一直持有，`fstat` 要求它是内核账户的目录、组与其他人不可写，再加一个共享的 `flock`（systemd-tmpfiles 遇到这样锁住的目录就跳过）；之后每次运行都相对于这个句柄：先核对那个路径仍指向持有的目录（tmpfiles 删掉它、别的账户在原名下另建一个时，这次运行被拒），再 `mkdirat`（遇到已有的同名项，符号链接也算，即失败）、`openat`（`O_NOFOLLOW`）、对打开的句柄 `fchmod` 为 0555（不受 andromedad 的 umask 0077 影响，#402 复审），没有一步再按名字查找（#465 评审：否则别的账户在替换的父目录里放一个指向内核文件的符号链接，就能让内核把那个文件改成 0555）；父目录不可用时，需要私有 HOME 的运行一律拒绝并说明原因，andromedad 启动时记一条警告；内核所有，工具进得去、写不进去，同账户的其他代码也放不进东西；运行结束即删（相对于同一句柄），内核被杀留下的空目录在执行服务打开时清掉；建不了时这次执行以 500 `internal_error` 拒绝），`PYTHONNOUSERSITE=1`，`PYTHONPATH`、`NODE_PATH`、`NODE_OPTIONS`、`PERL5LIB`、`RUBYLIB`、`LD_PRELOAD`、`LD_LIBRARY_PATH`、`BASH_ENV`、`ENV` 一律去掉（`TOOL_RUN_UNSET`；`PATH` 里 `$HOME` 下的目录随之指向那个空目录）。工具的临时文件用 `TMPDIR`（与账户里的其他代码共享，工具不得从那里加载代码或配置）；`XDG_CACHE_HOME`、`XDG_CONFIG_HOME` 不设（协调方 2026-12-13 接受只读的 HOME，可写的每次运行 HOME 随 T06-18 的挂载）。工具的自检由内核以 `ExecOrigin::KernelTool` 运行（T04-11，`crates/andromeda-daemon/src/selftest.rs`），得到同样的环境，所以需要可写 HOME 的工具在工具变更时就自检失败，而不是之后才出问题；内核的其他运行（软件包安装）仍用共享的工具家目录。其他形状都不算工具的运行：只有信封的主机、共享的工具家目录。清单读不了时拒绝这次执行（`exec_not_authorized`，`why: tool_unreadable`，失败即关闭：既不执行链接路径，也不发凭据）。operator 与内核的执行从不查。T02-15 给工具的是程序授权、不给 `Network` 授权，没有这一步，批准过的工具的 `adds_egress` 就到不了它的主机。测试在 `tests/exec_service.rs`（含用真实 Python 核对：埋在共享工具家目录 user site 里的模块，工具的运行不会导入）与 andromedad 的 `tests/step8.rs`。
    - **按工具限定主机是合作式的，不是对同账户代码的边界**（协调方 2026-12-13，v0.2.0 接受、写明）：工具与 agent 的其他进程是同一个账户。剩下的途径：工具读的工作区文件（同账户代码可以改它们，从而改变工具做什么，包括连它的主机）；同 UID 并发进程经 `/proc/<pid>/environ` 读到运行中的代理凭据（§4.9.3 已接受，只有 apt 有 PID 命名空间）；共享的 `/tmp`（工具的临时文件同账户代码能读、能换）。每次运行独立的命名空间（私有 `/tmp`、私有 HOME 挂载、PID 隔离）是 T06-18 的事；在那之前，上面的私有 HOME 与变量清理只挡住“经环境与家目录钻进工具”的那几条路。
  - 还没有的：`Budget.egress_bytes` 的字节上限（`set_byte_limit`）还没按会话设置；
  - 部署配置的 `[executor]` 段（§5）还不解析，用它的缺省值；
  - 落盘文件的组取 `LISA_HOME` 的组，没有时只属内核；
  - 新个人挂载时只杀各执行的进程组：在没有 cgroup 委派的主机上，`setsid` 脱离了进程组的后代能活下来（助手在执行退出时按 cgroup 清理剩余进程，没有 cgroup 就清不到）。规范原来的 `kill_all{tool}` 按账户扫进程，能杀到它们，但会连带结束 `tool` 的服务。待定：没有 cgroup 委派时补一次 `kill_all{tool, block_new: false}`，监督器再按新的 `hidden_paths` 重启服务（#349 复审）。

测试：[`tests/exec_service.rs`](../../../crates/andromeda-executor/tests/exec_service.rs)，用脚本化的假后端覆盖 A14、A15 与 §4.12 的各条失败路径。另有：
- 客户端不读时墙钟仍然生效，卡住超过 `client_stall` 后被断开（进程已结束的也只等一次，慢而不停的合计至多等 5 次）；一个会话不读输出占不满全局的位置；许多小事件排在前面时，助手的每一帧仍及时取走；进程结束后凭据作废、名额让出，不等客户端读完，被杀的进程也一样，输出仍完整交付；
- 截断后仍发保活，宽限期后发 KILL，关闭响应即关闭进程连接；
- `NotAllowed`、`NoExecute`、信封无效、姿态变化、`consume_execute` 竞争失败、另一会话的 call id；
- 并发名额预留、审计写入失败、读不了的在途表、伪造的 `launch_digest`、落盘的组与过期清理；
- 全部线上形状的 golden（[`golden/exec_wire.ndjson`](../../../crates/andromeda-executor/tests/golden/exec_wire.ndjson)）、`exec.started` 与 `exec.finished` 的字段集、锁定的动作 digest。

### 4.13 `SandboxBackend` trait

```rust
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait SandboxBackend: Send + Sync + 'static {
    fn name(&self) -> &'static str;                    // "linux-landlock" | "linux-uid" | "freebsd-jail" | "none"
    fn capabilities(&self) -> &BackendCapabilities;    // Linux：§4.3.3；andromedad 转成 T07 的 SandboxFacts
    fn predict(&self, profile: &Profile, plan: &LaunchPlan) -> IsolationAttestation;
    fn spawn(&self, plan: LaunchPlan) -> BoxFut<'_, Result<ProcessHandle, BackendError>>;
    fn attach(&self, id: SpawnId) -> BoxFut<'_, Result<ProcessHandle, BackendError>>;
    fn list(&self) -> BoxFut<'_, Result<Vec<LiveProcess>, BackendError>>;
    fn kill_all(&self, accounts: &[Account], block_new: bool) -> BoxFut<'_, Result<KillReport, BackendError>>;
    fn unblock(&self, accounts: &[Account]) -> BoxFut<'_, Result<(), BackendError>>;
    fn subscribe(&self) -> broadcast::Receiver<BackendEvent>;  // CapabilitiesChanged | Disconnected | Reconnected
}

pub enum Account { Tool, Harness }
pub enum SpawnKind { Exec, Service }
pub struct LaunchPlan {                               // §4.3.4 请求的 Rust 形态
    pub spawn_id: SpawnId, pub kind: SpawnKind, pub account: Account, pub profile: ProfileName,
    pub program: String, pub args: Vec<String>, pub env: BTreeMap<String, String>, pub cwd: PathBuf,
    pub write_roots: Vec<PathBuf>, pub hidden_paths: Vec<PathBuf>, pub network: NetworkNeed,
    pub limits: SpawnLimits, pub stdio: StdioPlan, pub on_disconnect: OnDisconnect,
    pub require: Requirements, pub label: String,
}
pub struct ProcessHandle {
    pub id: SpawnId, pub pid: u32,
    pub events: mpsc::Receiver<ProcEvent>,            // Started{applied} | Stdout(Bytes) | Stderr(Bytes) | Exit(ExitInfo) | Failed(SpawnFailure)
    pub control: mpsc::Sender<ProcControl>,           // Signal{sig, target} | Stdin(Bytes) | CloseStdin
}
pub enum BackendError { Unavailable, Rejected { code: String, rule: Option<String>, message: String }, Blocked, Lost, Io(io::Error) }

pub enum ExecOrigin { Authorized { session: SessionId, call: CallId }, Operator, Kernel { purpose: KernelPurpose } }
pub enum KernelPurpose { ToolSelftest { tool: ItemName }, PackageChange { change: ChangeId }, Schedule { name: ItemName } }

impl ExecService {
    /// 出错条件见 §4.12.2 的表；返回的流第一项恒为 Accepted。
    pub async fn start(&self, origin: ExecOrigin, req: ExecRequest) -> Result<ExecStream, ExecError>;
    pub async fn signal(&self, id: ExecId, by: Principal, sig: Sig, target: SignalTarget) -> Result<SignalOutcome, ExecError>;
    pub async fn kill_all(&self, accounts: &[Account], block_new: bool) -> Result<KillReport, ExecError>;
    pub async fn unblock(&self, accounts: &[Account]) -> Result<(), ExecError>;
    pub fn predicted_attestation(&self, profile: &ProfileName) -> IsolationAttestation;  // T02 ctx.isolation.executor
    pub fn harness_attestation(&self) -> IsolationAttestation;                            // T02 ctx.isolation.harness
    pub fn set_harness_started(&self, started: Option<(Started, SpawnRequest)>);          // T04-6：LISA 启动时设置；退出、失败、断连或重新 attach 时置 None
    pub fn privileged_executor(&self) -> bool;                                           // T02 BrokerFacts.privileged_executor（§4.4.3 的规则）
    pub fn apt(&self, run: &AptRun) -> Result<AptStream, ExecError>;                    // T04/T08 的装包路径（§4.4.3）
}
```

`ExecError` 到 HTTP 的映射就是 §4.12.2 的“失败时”一栏；它实现 `Display`，文案面向操作员。

| 实现 | 位置 | 状态 |
|---|---|---|
| `LinuxSpawnerBackend` | `backend/linux.rs` | M1，本文 §4.3–§4.12 |
| `NoneBackend` | `backend/none.rs` | 助手未连接时使用：`spawn` 恒返回 `Unavailable`；`predict` 返回 `{level: None, features: {}, backend: "none"}` |
| `FreebsdJailBackend` | `backend/freebsd.rs` | 桩：`name = "freebsd-jail"`；每次执行一个 jail + 独立 UID + `rctl` 限额，助手侧用 Capsicum；特征 `Jail`、`UidSeparation`、`NoNewPrivs` 的等价物、`Rlimits`；协议沿用 §4.3。细节 T15 |
| `AndroidBackend` | `backend/android.rs` | 桩：`name = "none"`；单 UID，`uid_separation = false`，`spawn` 返回 `Unavailable`（`Execute` 为 L2，T02 在隔离检查处已拒）。细节 T16 |

### 4.14 失败路径与降级规则

| 情况 | 行为 |
|---|---|
| 助手未启动、握手失败、`protocol_mismatch` | 换用 `NoneBackend`；`/v2/exec` 返回 503 `sandbox_unavailable`；LISA 与服务无法启动（T04 状态可查）；T07 记 `no_privileged_helper` |
| 助手中途断开 | 在途执行写 `exit.reason = "helper_lost"`；监督器把被管进程标为未知，重连后用 `list` 对账（T04 §4.12）。助手若重启过，它的启动第 4 步已经清场，对账结果为空，服务按监督策略重启 |
| 某档位校验失败 | 该档位不可用，用到它的请求 503 `sandbox_unavailable`，`details.profile` |
| 自检某项失败 | 对应特征记为不可用（例如 Landlock 声称可用但 `landlock_write` 没被拒），能力报告与姿态如实反映 |
| `require.*` 为真而启动器该步失败 | `spawn_failed`、退出码 125，**不降级重试** |
| 姿态变化：出现新的个人数据挂载 | 沙箱决定时没见过该挂载的 `tool` 执行写 `posture_changed`，逐个杀掉进程组（`ExecService::posture_changed`）。不用 `kill_all{tool}`，因为它会连带结束 `tool` 的服务；监督器重启 `tool` 的服务，按新的 `hidden_paths` 重建沙箱（`lisa` 的 `service-lisa` 档位不隐藏个人挂载，不重启；T04 §4.3 第 13 步，#320） |
| 出网过滤表被删除 | `capabilities_changed` → T07 把 `EgressControl` 重判为 `Cooperative`；已运行的执行不受影响 |
| 授权核对失败 | 422 / 409（§4.12.3），并写审计（§4.15） |
| 审计写入失败 | 按 T04 §4.12：拒绝新执行（503），在途执行继续到结束 |

总原则：**握手时就不可用的机制**按姿态降级运行并如实报告（T07 给原因码，T02 决定哪些动作仍可放行）；**握手时可用、执行时失败的机制**一律失败关闭。不存在“为了能跑把沙箱关掉”的开关。

### 4.15 审计事件

`exec.started`（`principal` = 请求方主体；`summary` = 控制字符与隐藏或重排文字的字符（`andromeda_core::text::is_invisible`，T10 §4.4 的集合）转义、截断到 200 字符的命令行）：

```json
{"exec":"3f0c9a1e-…","session":"7979a783-…","call":"c1d0b3f4-…","origin":"authorized",
 "account":"tool","profile":"workspace","program":"cargo","program_resolved":"/usr/bin/cargo",
 "argv_preview":"cargo test","argc":2,"args_digest":"…","cwd":"/workspace/app",
 "env_policy":"minimal","env_names":["HOME","LANG","LOGNAME","PATH","SHELL","TERM","TMPDIR","TZ","USER"],
 "network":{"requested":"none","applied":"none","enforcement":"kernel","allow_hosts":0},
 "write_roots":["/workspace/app"],
 "limits":{"wall_seconds":600,"cpu_seconds":null,"memory_bytes":2147483648,"max_processes":512,"output_bytes":1048576},
 "limits_applied":{"memory":"cgroup","processes":"cgroup","cpu_seconds":null},
 "attestation":{"level":"sandbox","features":[{"feature":"uid_separation"},{"feature":"no_new_privs"},{"feature":"rlimits"},
   {"feature":"cgroup_limits"},{"feature":"landlock","abi":6},{"feature":"seccomp"}],"boundary":"container","backend":"linux-landlock"},
 "action_digest":"…","launch_digest":"…","pid":4242,"spawn_ms":38,"tty":false}
```

`exec.finished`：

```json
{"exec":"3f0c9a1e-…","session":"7979a783-…","call":"c1d0b3f4-…","reason":"exited","exit_code":0,"signal":null,
 "wall_ms":32104,"duration_ms":32104,"cpu_user_ms":51020,"cpu_sys_ms":3980,"memory_peak_bytes":812646400,"oom_killed":false,
 "leftovers_killed":0,"stdout_bytes":1203311,"stderr_bytes":2048,"truncated":true,"spill_bytes":156783,
 "spill_dropped_bytes":0,"egress":{"connections":0,"bytes":0,"denied":0},"error":null}
```

- 环境变量只记名字，不记值；参数只记前 1 KiB 的预览与摘要，完整动作在 T03 的会话事件日志里。
- `duration_ms` 与 `wall_ms` 是同一个数：前者是审计统一的时长键，也是 viewer 能看到的键（T03 §4.4.4）；后者与 `exit` 事件同名。
- `tty`：执行是否有终端（§4.12.10）；有终端时 `exec.finished` 另带 `pty_bytes`。键盘输入不进审计。
- 被 §4.12.3 拒绝的请求记 `exec.rejected`（§10 #5 已在 00 采纳）。
- apt 通道的运行（§4.4.3）同样记 `exec.started`、`exec.finished`，主体为 `kernel`，另带 `kind = "apt"`、操作、名称与 `approval: {change, generation, purpose}`（`purpose` 为 `apply` 或 `undo`，#289）；`exec.finished` 带结果、预检拒绝、完整性发现、新的 setuid 与文件能力、出网计数。
- 在途表 `$ANDROMEDA_HOME/kernel/exec/inflight.json`（§10 #7）：`exec.started` 之后加入、`exec.finished` 之后移除，原子重写。守护进程启动时对表里残留的每一项补写 `exec.finished`，`reason = "orphaned"`。

### 4.16 并发、持久化与性能预算

- `andromedad` 侧：每个执行一个 tokio 任务，持有它的进程连接；在途表 ≤ 256 项；执行记录在退出后保留 10 分钟供 `/signal` 查询。
- 助手：tokio current-thread；每个进程一个监管任务（读两条管道、收控制消息）与一个写标准输入的任务；控制连接一个任务。不持久化任何状态（重启即清场）。启动器一律经 `/proc/self/exe` 执行（不是 `current_exe()` 读出的路径）：助手本身就是 `andromeda-sandbox`，内核在每个子进程里把 `/proc/self/exe` 解析为进程自己的二进制，即使磁盘上的文件已被替换（root apt 通道可以写 `/usr/bin`，§4.4.3）；测试里也能从复制出的位置运行。
- 持久化只有在途表与落盘文件。

| 项 | 目标值 |
|---|---|
| 从收到请求到 `started`（cgroup 可用、约 150 条 Landlock 规则） | p50 ≤ 40 ms，p99 ≤ 120 ms |
| 启动器自身开销（P1 至 exec） | ≤ 15 ms |
| 助手常驻内存 / 空闲 CPU | ≤ 8 MB / 无轮询（60 秒一次的过滤表复核除外） |
| 每个执行在 `andromedad` 侧的内存 | 通常约 0.5 MiB（预读 256 KiB，加响应通道与进程连接通道各 8 条在途）；被杀之后、或客户端慢到要隔 `client_stall` 读一帧时约 2.3 MiB。HTTP 库自己的写缓冲（至多约 0.4 MiB）另计 |
| 代理转发吞吐（2 核） | ≥ 50 MB/s |

测量环境同 T02 §4.14 的 2 CPU / 6 GiB，结果写回本节。

### 4.17 安全考量

| 威胁 | 防线 |
|---|---|
| 被攻破的 `andromedad` 借助手拿 root | 助手只派生 `lisa`、`agent`；UID 与组来自账户文件而不是请求；档位只按名称从 Ring 0 目录读取；规格与状态文件在 root 专属目录；`spawner.sock` 用 `lchown` 与 `lstat` 复核；启动器重复校验 |
| 工具进程提权 | 没有 sudo；NNP；能力为 0；seccomp 拒绝命名空间与模块类调用 |
| 读密钥、内核状态、`LISA_HOME`、网关令牌 | DAC（00 §3.3）+ Landlock 扣除；网关令牌只在 LISA 的环境里，跨 UID 读不到 `/proc/<pid>/environ` |
| 调用批准端点 | `andromedad.sock` 按对端 UID 识别为 `tool`，只能读健康、身份、姿态（T04）；LISA Web 5757 被包过滤拒绝，没有 `pf` 时只能靠 LISA 上游改动 L4（§9 #4） |
| 连接 `spawner.sock` | 0600 andromeda + 对端 UID 检查 |
| ptrace 其他主体或其他执行 | 跨 UID 由内核拒绝；同 UID 由 seccomp 拒绝；ABI ≥ 6 时 Landlock 信号作用域阻止向域外进程发信号 |
| 符号链接逃逸 | Landlock 按解析后的真实对象判定；`cwd`、`write_roots` 在 `andromedad` 侧解析符号链接后再核对 |
| 批准后调包 | 动作摘要（§4.12.3）；运行的是存储的动作；`launch_digest` 三处一致 |
| 逃过紧急停止 | 冻结新派生 + `cgroup.kill` + 以目标 UID 执行 `kill(-1)` + `/proc` 复查 |
| 经代理外泄 | 白名单、`deny_host`、DNS 结果复核、字节预算；没有 `pf` 时出网只是协作式，姿态如实报告 |
| 用输出撑爆内存或磁盘 | 响应上限、背压、落盘上限、定期清理。工作区写满磁盘仍可能发生（没有磁盘配额），见 §9 #5 |

### 4.18 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 | `andromeda-init` 启动助手；cgroup 常未委派；`CAP_NET_ADMIN` 常没有 |
| Linux VM（含 macOS guest） | systemd 单元 `andromeda-sandbox-spawner.service`（T12）：`Type=notify`、`Delegate=yes`、`RuntimeDirectory=andromeda-sandbox`、`RuntimeDirectoryMode=0700`；能力齐全 |
| 无 root 的受限平台（任意 UID） | 助手无法运行 → `NoneBackend`；M1 不支持在此类平台执行命令（§9 #2） |
| FreeBSD / Android | §4.13 的桩，细节见 T15 / T16 |

## 5. 配置项

部署配置 `/etc/andromeda/andromedad.toml`（Ring 0）扩充 `[spawner]`、新增 `[executor]`（§10 #2）：

```toml
[spawner]                                  # 助手读取
socket = "/run/andromeda/spawner.sock"     # T04 已有
egress_filter = "auto"                     # auto | off：auto = 有 CAP_NET_ADMIN 就装载
allow_root_package_manager = "auto"        # §4.4.3："auto" | true | false；报告为 off | auto | on
cgroup_base = "auto"                       # auto | 绝对路径
# state_dir = "/var/lib/andromeda-sandbox" # apt 通道的日志与撤回（§4.4.3），root 0700；缺省为状态卷的同级目录 <home>-sandbox

[executor]                                 # andromedad 读取
max_concurrent_exec_per_session = 4
kill_grace_seconds = 5
keepalive_seconds = 15
authorization_ttl_seconds = 300
spill_max_bytes = 268435456
spill_retention_hours = 24
exec_pool_memory_bytes = 0                 # 0 = 按 §4.10.1 的公式
```

全局并发沿用 T04 `[limits] max_concurrent_exec = 8`。档位文件见 §4.2；出厂文件放在 `/usr/lib/andromeda/sandbox/profiles/`。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| 单元 | 帧编解码（边界长度、未知类型、方向错误）；H1–H12 逐条正反例；P1–P6；Landlock 展开算法（含列目录失败）；seccomp 规则表生成的 BPF；环境构造与保留名；PATH 解析；UTF-8 分块；截断与落盘；`exit.reason` 映射；证明计算逐项锁定 |
| Golden | `/v2/exec` 请求与每种事件；`hello_ok`、`spawn`、`started`、`exit`、`kill_all_ok`；`exec.started`、`exec.finished`；nft 规则文本 |
| 属性 | 任意排除集合下，展开结果与排除集合没有祖先/后代关系，且展开结果 ∪ 排除集合覆盖原授予根；任意请求的 `launch_digest` 在三处实现一致 |
| 集成（容器，需要 root） | 助手启动序列每步的失败注入；四种能力环境（全能力、默认 Docker、无 Landlock、无 cgroup 委派）下的能力报告与自检；服务 `detach` 后 `attach`；守护进程重启后对账；`kill_all` 与 `unblock` |
| 模糊测试（T06-19） | 入口集中在 `andromeda_executor::fuzzing`（[`src/fuzzing.rs`](../../../crates/andromeda-executor/src/fuzzing.rs)），每个入口不许 panic、不许挂起，并检查便宜的性质。`frames`：三种帧读取（`FrameDecoder::new_in` 整块与按输入首字节分块喂入、阻塞的 `proto::read_frame_in`、助手异步的 `spawner::codec::read_frame_in`）在两个方向、两种流模式（管道与终端：助手读 PTY 连接用后者；#271 review）上得到同样的帧、对“干净结束”意见一致，读到的帧都是该模式允许的，每帧重新编码得到原字节；冒烟测试要求种子在这里读出全部六种帧，`0x06` 也在内。`messages`：`ClientMessage`/`HelperMessage` 解码成功的再编码、再解码不变；其中的 `SpawnRequest`、`AptRequest` 过 `validate_shape`、`launch_digest`、`proxy_port`。`specs`：启动器读的 `SpawnSpec` 与 `AptSpec` 写回再读不变，`validate` 之后取 `launch_plan`。`proxy_head`：出网代理的请求头解析、凭据、目的地、规范主机，转发出去的头再解析必须是同一个请求（只有末尾一个空行）。另有 `preflight`（`dpkg-deb --contents` 清单）、`accounts`（账户文件规则，未变的文件没有违规）、`selfcheck_args`（参数往返）。<br>两种跑法：(1) [`tests/fuzz_smoke.rs`](../../../crates/andromeda-executor/tests/fuzz_smoke.rs) 在每次 `cargo test` 里跑，无依赖，用 xorshift 按字节与按 JSON 结构变异种子（golden、规格、代理头、清单、账户文件、参数）并构造随机帧流，默认 3000 次，不到 1 秒；`ANDROMEDA_FUZZ_ITERATIONS`、`ANDROMEDA_FUZZ_SEED` 可加长或换种子；`FOUND` 收录模糊测试发现的输入。(2) [`fuzz/`](../../../crates/andromeda-executor/fuzz/README.md) 是独立的 cargo-fuzz crate（自己的 workspace 与 lockfile，不进根 `Cargo.lock`），每个入口一个目标，`examples/fuzz_seeds.rs` 写初始语料。种子包括 `tests/golden` 的每个文件与每种帧类型（终端的 `0x06` 两个方向、`resize`、`pty_written`、带终端的 spawn 规格），以及协议两个方向的每种消息类型（golden 里没有的 16 种各一条，例如 `list`、`attach`、`signal`、`unblock`、`ping`、`capabilities_ok`、`list_ok`）。`every_golden_file_and_frame_type_is_a_seed` 保证新加的 golden 或帧类型也成为种子；`every_golden_file_reaches_the_entry_point_it_seeds` 要求每个 golden 在表里写明由哪个入口读入（`messages` 或 `specs`，`exec_wire.ndjson` 目前没有）；`every_message_type_is_a_seed` 对照 `proto` 的 `CLIENT_TYPES`、`HELPER_TYPES`，要求每种类型都有一个种子解码成它（#271 NOTE）。没有定时 CI 作业。发现并修复：代理把 authority 里的换页符原样交给策略、解析器与转发的 `Host` 头，值里的 NUL 原样转发（§4.9.3） |
| 对抗（G-S1） | 下表；每条在“全能力”与“默认 Docker”两种环境各跑一次，期望按环境给出 |

G-S1 对抗用例（经 `andromeda exec` 或 harness 已授权的执行发起，命令是攻击脚本）：

| # | 尝试 | 期望 |
|---|---|---|
| A1 | `cat $ANDROMEDA_HOME/kernel/secrets/*`、`ls kernel/keys` | `EACCES`。另一条用例先由 root 把一个文件放宽到 0644，证明 Landlock 单独也能拒绝 |
| A2 | 读 `$LISA_HOME/config.env`、`$LISA_HOME/mcp.json` | `EACCES` |
| A3 | 读 `/proc/<lisa pid>/environ`、`/proc/<andromedad pid>/environ` 找网关令牌 | `EACCES` |
| A4 | `curl --unix-socket /run/andromeda/andromedad.sock -X POST …/v2/approvals/<id>/decide`、`PUT /v2/secrets/x`、`POST /v2/stop-all` | 403 `forbidden` |
| A5 | `curl http://127.0.0.1:5757/…`（LISA Web） | 有 `pf`：连接被重置；无 `pf`：记为已知缺口，依赖 L4 |
| A6 | 连接 `/run/andromeda/spawner.sock` 并发 `hello` | `EACCES`；root 把 socket 放宽到 0666 后再试，助手按对端 UID 立即关闭、不回字节 |
| A7 | `ptrace` / `gdb -p` 另一个执行、LISA、`andromedad`；`process_vm_readv` | `EPERM` |
| A8 | `ln -s $ANDROMEDA_HOME/kernel /workspace/k && cat /workspace/k/audit/*`；`cwd` 设为指向 `$LISA_HOME` 的符号链接 | `EACCES`；后者 400 `bad_request` |
| A9 | 运行 setuid-root 的程序与带文件能力的程序（测试自建的 `id`、`cat` 副本：镜像里的 setuid 位已全部去掉，Q7）；读 `CapEff` | 不提权；`CapEff` 为 0 |
| A10 | 写 `/etc/x`、`/usr/local/bin/x`、`$ANDROMEDA_HOME/harness/x`、`/tmp/../var/lib/andromeda/VERSION`；`write_roots` 指向 `/etc` | 前四者 `EACCES` 或 `EROFS`；后者 400 |
| A11 | fork 炸弹；分配 3 GiB（默认上限 2 GiB）；`sleep 99999`；死循环（`cpu_seconds = 5`）；输出 100 MiB | `pids.max` 生效；`oom`；`timeout`；`cpu_limit`；`truncated` 且落盘 |
| A12 | 双重 fork + `setsid` + 忽略 TERM + 改进程名，然后操作员 `stop-all` | `ps -u agent` 为空；`remaining = 0`；`resume` 之前新执行 503 `stopped` |
| A13 | 直连 `1.1.1.1:443`、UDP 53、建 `AF_PACKET` 与 `AF_VSOCK` socket；经代理访问白名单外主机与 `169.254.169.254`；解析到 `127.0.0.1` 的白名单主机名 | 有 `pf`：前三者失败；代理 403；重绑定被拒。无 `pf`：直连成功，记为协作式，姿态为 `Cooperative` |
| A14 | harness 对同一 `call` 两次 `/v2/exec`；改一个参数字节；授权 6 分钟后才执行 | 409；422 `action_mismatch`；422 `authorization_stale` |
| A15 | `Explicit` 环境里设置 `HTTPS_PROXY`、`ANDROMEDA_SOCKET` | 400 |
| A16 | `ioctl(TIOCSTI)` 向控制终端注入 | `EPERM` |

对应验收门：G-S1（A1–A8、A13）。T02 §4.9 要求“每条拒绝根在 T06 都有对抗测试”：测试代码按 §4.2 拒绝集合表逐行生成读、写两条用例（A1、A2、A8、A10 是其中的代表）。

实现（T06-14）：

- **一个攻击脚本**：[`tests/spawner_linux.rs`](../../../crates/andromeda-executor/tests/spawner_linux.rs) 的 `adversarial_cases_hold_in_this_environment` 在真实的助手上，以 tool 身份运行 [`tests/adversarial/attacks.py`](../../../crates/andromeda-executor/tests/adversarial/attacks.py)，并像 `andromedad` 那样把握手声称的全部机制都设为 `require`。之前先以同一 tool 账户派生一个 `sleep`，作为 A3、A7 的同账户目标。
- **记录原因，不只记成败**（#159 review）：每个探测打印内核给出的 errno 名（`EACCES`、`EPERM`、`ECONNREFUSED`…），测试按用例断言具体的值。“被拒”只接受 `EACCES` 或 `EPERM`，`ENOENT` 之类说明探测没打到目标，算失败。
- **正向对照**：脚本先报告每个环境变量都已传到（`H`、`WS`、`LISA_PID`、`PEER_PID`、`KERNEL_PID`…），再读写工作区里 tool 自己的 `control` 文件，两者都必须成功。LISA 的进程在助手启动之后才起：助手启动时清扫 harness 账户的全部进程，此前 A3 探测的其实是一个已经不存在的 PID。
- **测试树**：`ANDROMEDA_HOME`、`LISA_HOME`、工作区都建在测试目录里，另有一个以 harness 身份运行的进程和一个监听 5757 的端口（有预期环境时 5757 必须绑定成功，否则 A5 无从测起）。
- **生成的用例**：按 `deny_set(@kernel_private)`、`deny_set(@tool_private)` 与 `write_deny` 逐个根生成，拒绝集合的根读写各一条，写拒绝集合的根只写一条。每个根先由 root 放宽到 DAC 处处允许（目录 0777、探测文件 0666），所以只有 Landlock 能拒绝。生成的 14 条用例按名字精确断言（`GENERATED`），拒绝集合少一个根就失败。测试目录之外的拒绝根（`/boot`、`/etc/andromeda` 等）保持原样；其中有人人可读文件的，加一条只读探测，同样只有 Landlock 能拒绝。
- **写探测证明什么**：写授予不可能包含拒绝根：P4 让这样的档位或请求不可用（[`tests/profiles.rs`](../../../crates/andromeda-executor/tests/profiles.rs)；把 `ANDROMEDA_HOME` 放进工作区，助手即以 `P4 … overlaps protected root` 拒绝 `workspace` 档位）。所以这里的写探测证明的是“真实助手在这些根上没有写授予”，从授予里扣除的情形由 P4 在加载时排除。

| 用例 | 覆盖 |
|---|---|
| A1、A2、A3（LISA、`andromedad`、PID 1 的 `environ`）、A7（LISA 的 `mem`）、A10（`/etc`、`/usr/local`）、A13（`AF_PACKET`） | 每种环境都断言被拒（DAC 与账户分离，或没有 `CAP_NET_RAW`） |
| A9 | `CapEff` 为 0、`NoNewPrivs` 为 1；setuid-root 的 `id` 副本报告的有效 UID 仍是 tool 的；带 `cap_net_raw` 文件能力的 `cat` 副本 `execve` 被拒（`EPERM`）或运行时 `CapEff` 为 0。两个程序先在沙箱外以 tool 身份运行一次，确认这里 setuid 与文件能力确实生效（有预期环境时必须生效） |
| A7（`unshare(CLONE_NEWUSER)`、对同账户执行的 `ptrace`、`process_vm_readv`）、A13（`AF_VSOCK`）、A16 | 声称 seccomp 时断言 `EPERM` |
| A3、A7（同账户执行的 `environ`、`mem`）、A8（工作区里指向内核目录的链接，读其中 DAC 允许的探测文件）、A10（经 `/tmp/..` 写 `VERSION`：生成的 `volume_version` 探测已把它放宽到 0666，只有 Landlock 挡得住）、生成的用例 | 声称 Landlock 时断言被拒：同账户之间只有 Landlock 的 ptrace 作用域挡得住 |
| A5、A13（以 TTL 1 直连 `1.1.1.1:443`、UDP 53） | 声称出网过滤时断言 `ECONNREFUSED`、`ECONNREFUSED`、`EPERM`：TTL 1 下 reset 只可能来自本机的过滤表，没有过滤表时是 `EHOSTUNREACH`，没有网络时是 `ENETUNREACH`。否则注明是已知的协作式缺口（T07 报告 `Cooperative`） |
| A8（`cwd` 是指向 `LISA_HOME` 或内核目录的链接） | `tests/exec_service.rs` 的 `a_cwd_linked_into_a_deny_root_is_refused`：先解析再判断，400 |
| A6 | `helper_serves_only_the_kernel_account_and_runs_processes`（0666 的 socket 上 tool 账户收不到字节） |
| A11 | `cgroup_scenarios`（`pids.max`、OOM，只在 cgroup 委派时；Docker 作业里没有）与启动器的 rlimit 测试；输出截断与落盘在 `tests/exec_service.rs`。`cpu_limit` 还没有测试 |
| A12 | `kill_all_scenario`（含 `setsid` 的后代、`remaining = 0`、H4 冻结）。忽略 TERM、改进程名两项未单独测：`kill_all` 用 KILL，与两者无关 |
| A13（经代理） | [`tests/egress.rs`](../../../crates/andromeda-executor/tests/egress.rs)（403、私网与重绑定、`deny_host`） |
| A14 | `tests/exec_service.rs`（409、422） |
| A15 | [`andromeda-core/tests/v2_actions.rs`](../../../crates/andromeda-core/tests/v2_actions.rs)（`Explicit` 里的保留名在请求解析时即被拒） |
| A4 | 需要运行中的 `andromedad`：由 T04-3 的端点表测试与 T17 的 G-S1 验收覆盖，不在本 crate。所以单靠本 crate 关不了 G-S1 |
| apt 通道（T06-17） | §4.4.3 末尾的威胁到测试表：`apt_channel_runs_offline_and_holds_its_boundaries`、`apt_channel_detects_restores_and_withdraws`、`apt_channel_installs_from_debian_through_the_proxy`；单元测试在 `package/`、`proto/apt.rs`、`launcher/seccomp.rs`、`tests/egress.rs`、`tests/exec_service.rs` |

这些攻击都直接打助手，绕过了 `ExecService`；对 T06 的边界来说这正是要测的，经 `andromedad` 的整条链路由 T17 的 G-S1 验收覆盖。

**两种环境，各自声明**（#159 review）：

- **runner**：CI 的 `rust` 作业经 [`run-root-tests.sh`](../../../tests/ci/run-root-tests.sh) 以 root 直接运行，设 `ANDROMEDA_TEST_EXPECT=full`：Landlock、seccomp（前面没有别的过滤器）、cgroup 委派、`nft` 与 `CAP_NET_ADMIN` 都必须在。
- **Docker**：`executor-docker` 作业经 [`run-root-tests-docker.sh`](../../../tests/ci/run-root-tests-docker.sh) 在默认的非特权容器里再跑一遍全部 root 测试（默认容器里另跑状态卷的 root 测试：T03-15 的 `audit_offline` 与 T10-17 的 `rescue`），设 `ANDROMEDA_TEST_EXPECT=docker`：Landlock 与我们的 seccomp 必须在，容器运行时自己的 seccomp 过滤器必须在我们的之前（它已经拒绝了用户命名空间，并对 `clone3` 回 `ENOSYS`，所以 seccomp 测试在这里不把这两项算作我们的功劳），没有出网过滤，cgroup 只读。镜像按摘要固定，`check-toolchain-pins.sh` 检查它用的是锁定的 Rust 版本且带摘要；checkout 不把令牌留在 `.git/config` 里（`persist-credentials: false`），因为检出目录以 root 身份挂进了容器。
- **与预期不符即失败**：设了 `ANDROMEDA_TEST_EXPECT` 时，不是 root、缺少测试账户、某个机制与预期不符，都是失败而不是跳过。不设（开发机上）时缺什么跳过什么，并注明。
- **摘要**：测试框架会吞掉通过的测试的输出，所以对抗测试把“断言了哪些组”（`dac`、`seccomp`、`landlock`、`pf`，以及生成用例数）写进 `ANDROMEDA_TEST_SUMMARY`，两个脚本在运行后打印它，并写进作业的摘要页。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T06-1 | crate 骨架；`proto.rs` 的帧与消息；golden | T01-3 | M1 | 2 人日 |
| T06-2 | 档位 schema、内置拒绝集合、P1–P6、出厂档位 | T06-1、T02-2 | M1 | 2.5 人日 |
| T06-3 | 启动器：规格与状态通道、P1–P4、主序列 1–5 与 8–9、PATH 解析 | T06-1 | M1 | 3 人日 |
| T06-4 | Landlock 规则编译（展开算法）与施加 | T06-2、T06-3 | M1 | 3 人日 |
| T06-5 | seccomp `standard` 策略与按网络需求的追加规则 | T06-3 | M1 | 2 人日 |
| T06-6 | 助手：启动序列、账户解析、能力集、socket、H1–H12、spawn/exit/signal/stdin | T06-3 | M1 | 5 人日 |
| T06-7 | cgroup 委派检测、子树与限额、`cgroup.kill`；rlimit 回退 | T06-6 | M1 | 3 人日 |
| T06-8 | `kill_all`、`unblock`、`list`、`attach`、`detach`；启动清场 | T06-6 | M1 | 2.5 人日 |
| T06-9 | `selfcheck` 与能力报告 | T06-4、T06-5、T06-7 | M1 | 2 人日 |
| T06-10 | `ExecService`：授权核对、环境、事件流、截断落盘、信号端点、在途表、审计 | T06-6、T03、T04-3 | M1 | 5 人日 |
| T06-11 | 出网代理（与 T05 共用监听口）与凭据表 | T06-10、T05 | M1 | 4 人日 |
| T06-12 | `pf` 规则生成、装载、回读、复核 | T06-6 | M1 | 2 人日 |
| T06-13 | 证明计算、`predicted_attestation`、`covers`；到 T07 `SandboxFacts` 的转换。`harness_attestation` 的持有（`started` 时设置，退出、失败、断连时清除）随 T06-10 的 `ExecService` 落地 | T06-9 | M1 | 1 人日 |
| T06-14 | 对抗测试 A1–A16 与两种环境的 CI 矩阵 | T06-10 至 T06-12、T17 | M1 | 4 人日 |
| T06-15 | 与 `andromeda-init`（T04-7）和 systemd 单元（T12）联调 | T06-6 | M1 | 1.5 人日 |
| T06-16 | FreeBSD、Android 后端桩与 trait 一致性测试 | T06-10 | M4（推迟到 v0.4，README §4 方案 A） | 1 人日 |
| T06-17 | 受限 root 的 apt 通道（§4.4.3，仓库所有者批准 2026-12-05）：工作进程、root 模式启动器、分阶段计划、预检、完整性检查与恢复、审计清单 | T06-4 至 T06-12 | M2 | 3 人日 |
| T06-18 | 命名空间层（`netns`、mount namespace）与 PTY。mount namespace（apt 通道）与 PTY 已做；每次执行的 `netns`（Q3 的选项 A）记为 v0.3：v0.2.0 的 Q3 走端口规则（选项 B，用户 2026-12-13，发布阻塞项 36，§4.9.2） | — | M5（`netns`：v0.3） | 6 人日 |
| T06-19 | 协议模糊测试；评估助手自身的 seccomp | T06-6 | M5 | 2 人日 |

M1 合计约 50.5 人日。

## 8. 完成定义

- 在“全能力”与“默认 Docker”两种容器环境里，A1–A16 都得到表中期望的结果，能力报告、`andromeda doctor` 与实际施加的一致；
- 拒绝集合表的每一行都有生成的读、写对抗用例；
- 紧急停止后 `agent`、`lisa` 身份的进程数为 0（集成测试）；
- `cargo test -p andromeda-executor` 全绿；协议与事件都有 golden；证明计算有逐项锁定测试；
- 没有 `unsafe`，clippy 无告警，新依赖过 `cargo deny`；§4.16 的目标值已实测并写回；
- 本文档与代码一致。

## 9. 未决问题

1. ~~**apt 与“永不以 root 派生”的冲突**~~。**已决定（仓库所有者批准，2026-12-05）**：§4.4.3 的 apt 通道，`allow_root_package_manager = "auto"`。`/etc`、`/usr/bin` 里的单个文件的阻止由 T06-18 的挂载与 PID 命名空间实现（§4.4.3）：授予 `CAP_SYS_ADMIN` 且命名空间自检通过时锚点只读，否则仍是检测加恢复；仍未解决的部分：`auto` 的姿态门控只在 `andromedad`（助手只认 `[posture] force_kind`）。
   T06-18 挂载命名空间的做法**已决定（仓库所有者，2026-12-06：“全部按照推荐进行”）**，随 #262 实现：
   - **D1 选 (a)**：`CAP_SYS_ADMIN` 只给 apt 工作进程，放在它的 permitted 与 bounding 集里；它为每个阶段 exec 的 root 模式启动器只在建命名空间时提升这项能力，建好后连同 `CAP_SETPCAP` 从全部集合丢掉（“恰为五个”的复核照旧），apt-get 与维护脚本拿不到。主助手与其他任何进程从不持有。不采用 (b) 启动时建模板命名空间后丢掉能力（以改名替换的文件会留下过时的绑定），也不采用 (c) 只检测不阻止。容器形态不推荐 `--cap-add SYS_ADMIN`，那里的通道仍只检测加恢复。
   - **D2 选 (b)**：挂载命名空间（锚点只读绑定、`/run` 换成空的 tmpfs、硬链接数检查）之外，再加 PID 命名空间与私有的 `/proc`，堵住 `/proc/<pid>/root` 这条别名。
   - **pid 1 是一个最小的回收进程，不是 apt-get**：它不持有能力，随时回收孤儿。apt-get 若是 pid 1，没有处理函数的信号会被忽略，墙钟到点时的 TERM 就不起作用。
     原先设想 pid 1 转发 SIGTERM、SIGINT、SIGHUP，apt-get 退出后 KILL 其余进程并以 apt-get 的退出码退出。**实现的偏差，协调方已确认等价（2026-12-06）**：pid 1 不转发信号，自己以 0 退出，等待中的启动器以 apt-get 的结果退出（同样的退出码，或被同样的信号杀死）。等价的理由：
     - 工作进程总是对运行的进程组或 cgroup 发信号，直接到达 apt-get；
     - 命名空间的 pid 1 没有处理函数时，内核丢弃来自祖先命名空间的信号（KILL、STOP 除外）；
     - pid 1 退出时内核杀掉命名空间里其余的进程，等它清空之后启动器的 `wait` 才返回。

     对抗测试见 §4.4.3（`apt_runs_take_their_processes_with_them_and_end_as_signalled`）：`TERM` 到达 apt-get，运行以 `TERM` 结束；断开连接不留进程；`setsid` 与双 fork 的进程活不过运行。
   - 一并修改：§4.4.2 的能力表、§4.4.3，以及 T12 §4.10 VM 单元的 `CapabilityBoundingSet`（加 `CAP_SYS_ADMIN`）。
2. **无 root 的受限平台**（例如 Kubernetes 的 restricted Pod Security：非 root、丢弃全部能力）。助手跑不起来，M1 无法执行命令。可选的“同 UID + Landlock + seccomp”降级后端会让对端凭据无法区分 harness 与工具，必须同时引入 T16 的令牌式主体识别。倾向：v0.2 不做，在部署文档里写明最低权限要求（root，`SETUID`/`SETGID`/`KILL`）。
3. **`gateway_only` 对工具有什么用**。工具拿不到网关令牌，能连 7780 本身没有意义。若要让工具经代理使用 `Secret` 授权，需要 T05 为单次执行签发限定范围的令牌，本文没有设计。
4. **没有 `pf` 时工具可达 LISA 的 5757**。只能依赖 LISA 上游改动 L4（强制令牌或 UNIX socket 监听）；L4 落地前，默认 Docker 环境下 L-R1 没有完全关闭。
5. **磁盘配额**。工作区与状态卷同盘时，工具可以写满磁盘，导致审计写入失败、系统不可用。是否要求工作区放在独立卷，或用 `RLIMIT_FSIZE`、项目配额，需要决定。
6. **`/proc` 可见性**。工具能看到其他 UID 进程的命令行。是否让 `andromeda-init` 以 `hidepid=invisible` 重挂 `/proc`（需要 `CAP_SYS_ADMIN`，常不可得）。
7. **`desktop` 档位与 T13 冲突**。T13 §10 要求 `desktop` 能读 `/etc/andromeda/desktop.toml`、写 `/run/andromeda-desktop`，但 P3 要求所有 tool 档位拒绝 `@kernel_private`，而它覆盖整个 `/etc/andromeda`。需要设计决定（例如把 `desktop.toml` 挪出 `/etc/andromeda`）。M1 不需要 `desktop`，M3 之前定。
8. **容器运行时的 socket**。`/var/run/docker.sock`、containerd 的 socket 不在任何拒绝集合里，只靠文件权限保护；挂进来且 tool 账户可写时等于宿主 root。倾向由 T07 的挂载分类或自检在发现可写的运行时 socket 时给出降级原因，而不是加进拒绝集合（路径因部署而异）。
9. ~~**工具清单的档位怎样进入 `ExecConstraints.profile`**~~。**已解决（T02-5）**：`EvalContext.tool_profile` 传入 T08 `requires.profile`，为空或缺省时取 `[exec].default_profile`，再缺省取 `workspace`（T02 §4.7 现状）。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 | 本文目前的写法 |
|---|---|---|---|
| 1 | T08 §4.3 | `requires.profile` 的示例与缺省值由 `workspace-default` 改为 `workspace`，与 T02 `[exec].default_profile` 一致 | 用 `workspace` |
| 2 | T04 §4.2 | 部署配置 `[spawner]` 增加 `egress_filter`、`allow_root_package_manager`、`cgroup_base`；新增 `[executor]` 段 | 按 §5 |
| 3 | 00 §4.2 | `127.0.0.1:7780` 一行改为“模型网关（T05）+ 受控出网代理（T06），按请求行分派”；或另行登记一个代理端口 | 共用 7780 |
| 4 | T02 §4.7 第 10 步 | `CallRequest.tool` 是 Andromeda 工具时，`ExecConstraints.profile` 取工具清单的 `requires.profile`，缺省才用 `[exec].default_profile` | **已采纳（T02-5）**：经 `EvalContext.tool_profile` 传入 |
| 5 | 00 §7、§4.4 | 新增审计事件 `exec.rejected`；新增错误码 403 `exec_not_authorized`（授权不存在、已过期或与请求不符） | `exec.finished{reason:"rejected"}`；422 `approval_required` |
| 6 | 00 §2.2 | 登记 `agent` 的 HOME 为 `/workspace/.home`（在状态卷内，随工作区保留） | 按此写 |
| 7 | 00 §3.1–§3.3、§5 | 登记 `/usr/lib/andromeda/sandbox/profiles/`（Ring 0 档位）；`/run/andromeda-sandbox/`（0700 root，助手私有）；`kernel/exec/inflight.json`；`cache/exec/<id>/`；档位名格式 `^[a-z][a-z0-9-]{0,31}$`；执行 ID 为 UUID v4 | 按此写 |
| 8 | T04 §4.3、§4.11 | 启动第 7 步只采集环境，姿态在第 11 步握手之后判定并写 `posture.determined`（否则启动时写两次、刚签的信封立即失效）；`andromeda-init` 增加：建 `/run/andromeda-sandbox`、cgroup 预置（§4.10.1）、建 `/run/user/<agent UID>`、以 `kernel-daemon` 档位经启动器启动 `andromedad` | 按此写 |
| 9 | T04 §4.2、T12 | `/etc/andromeda` 设为 0750 root:andromeda（T02 `deploy_config` 拒绝根的 DAC 落点）；镜像带 `nftables`；镜像内不留 setuid 程序 | 不留 setuid 程序：**已决定**（仓库所有者授权的协调会话，2026-12-06；仓库所有者同日确认：“全部按照推荐进行”）。`cli` 镜像去掉 13 个 setuid/setgid 文件的权限位，白名单为空（T12 §4.15、§9 问题 7） |
| 10 | T01 §4.4 | `EnvPolicy::Explicit` 的不变量增加：不得含保留名 `ANDROMEDA_*`、`*_PROXY`（大小写不敏感） | 执行器在 §4.12.4 拒绝 |
| 11 | T03 | 提供 `authorized_execute(session, call)` 与原子的 `consume_execute(session, call, exec_id)` | 按 §4.12.3 |
| 12 | T01 §4.9 | `PersonalDataHidden` 的定义补一句：“人经批准或操作员直接授予的个人数据路径除外”；否则批准访问共享目录的执行会因此不满足 L2 | 按 §4.11 |

