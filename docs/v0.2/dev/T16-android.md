# T16 · Android 版

> 所属：技术模块。里程碑：M4（A1 → 检查点 → A2），M5 发布。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[T04 守护进程 §4.4、§4.10](./T04-daemon.md)、
> [T02 策略 §4.10、§9](./T02-policy.md)、[平台与打包 §4](../03-platforms-and-packaging.md)、[目标架构 §6.1、§8.3](../02-target-architecture.md)。
>
> 标注约定（[00 §9.3](./00-conventions.md)）：未加标注的陈述是**设计**；〔现状〕附仓库路径；
> 〔待核实：…〕写明去哪里核对；〔目标值〕是未实测的预算。本文所有 Android 行为都没有在本次工作中实测。

## 1. 目的与范围

按决策 D5，Android 版是**独立 APK**，同时面向实体手机与容器化或虚拟化的 Android 云机，不做定制系统。它是四个平台里姿态最弱的一个：
单应用单 UID，做不到三主体分离，以降级姿态运行并如实报告。本文规定：

- A1（在已有终端环境里跑 CLI）的安装、测量项与进入 A2 的判定表；
- A2（APK）的应用结构、前台服务与进程模型、原生二进制的打包与执行、Node 运行时选型；
- 没有对端凭据区分时的令牌方案（T04 `host_channel.kind = "token"` 的全部细节）、姿态与降级原因码；
- 路径映射、Keystore 密钥后端与应用内网关、界面、权限与后台限制、agent 安装的工具、云机、分发、A3 观察项、G-P4 的测试。

**不在范围内**：应用商店上架、平板与桌面模式的专门适配、发布 x86_64 APK（只用于 CI）、A3 的实现。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `MachineBoundary::AppSandbox`、`PrincipalSeparation::Degraded`、`EgressControl`、`DegradedReason`、`IsolationAttestation` |
| 依赖 | T04 | T04-15 按 §4.7 实现令牌式识别；启动握手（§4.4） |
| 依赖 | T05 | `SecretBackend` 的内存实现与宿主注入（§4.10） |
| 依赖 | T06 | 非特权模式的特权助手与 `android-app` 后端（§4.4、§4.13） |
| 依赖 | T07 | Android 探测与降级原因码（§4.8） |
| 依赖 | T08 | 受保护路径靠 5 秒漂移扫描（[T08 §4.15](./T08-harness-capability-store.md)） |
| 依赖 | T10 | `Unix` 传输加令牌（[T10 §4.13](./T10-cli-console.md)） |
| 依赖 | T11 | Node 运行时、LISA 启动参数、上游改动（§4.2 判定表 G4、G5） |
| 依赖 | T15 | `Paths` 抽象（[T15 §4.2](./T15-freebsd.md)） |
| 被依赖 | T17、F01、F04 | 模拟器 CI；首次配置与审批在 Android 上的呈现 |

## 3. 现状

仓库里**没有任何 Android 代码**，`apps/android` 尚不存在。

| 项 | 现状 | 对本文的含义 |
|---|---|---|
| 平台分派 | Rust 对 Android 的 `target_os` 取值是 `"android"`，不是 `"linux"`〔待核实：Rust Reference 的条件编译一节〕。[`probe/mod.rs`](../../../crates/andromeda-env/src/probe/mod.rs) 第 11–12、42–43 行因此把 Android 落入 [`probe/other.rs`](../../../crates/andromeda-env/src/probe/other.rs) 的空报告 | T06、T07 里凡是“Linux 内核”含义的 `cfg(target_os = "linux")` 都要写成 `any(target_os = "linux", target_os = "android")`，否则 Android 上悄悄缺功能 |
| `cfg(unix)` 代码 | `auth.rs`、`store.rs`、`taskd/main.rs` 的 POSIX 代码在 Android 上同样编译〔待核实：Android 目标的 `target_family = "unix"`〕 | 预期可用，A1 实测 |
| 令牌机制 | [`auth.rs`](../../../crates/andromeda-daemon/src/auth.rs)：`Authenticator` 没有匿名变体（第 134–143 行）；32 字节令牌（第 59、312–319 行）；常数时间比较（第 209–227 行）；`Debug` 遮蔽（第 146–153 行）；以 0600 原子创建（第 269–299 行） | 令牌方案（§4.7）直接复用这些部件 |
| CLI 传输 | [T10 §4.2](./T10-cli-console.md) 的 `Transport` 有 `Unix` 与带令牌的 `Tcp` | Android 用 `Unix` 加令牌头 |

LISA 侧（v0.34.0，只读核对，未运行）：

| 项 | 现状（LISA 路径） | 对 Android 的影响 |
|---|---|---|
| Node 要求 | `package.json`：`engines.node >= 22.19.0`；可选原生依赖 `node-pty` | 需要 bionic 上的 Node ≥ 22.19 |
| 写死的 shell | `src/hooks/runner.ts:24`、`src/capabilities/local.ts:122`、`src/sandbox/sandbox.ts:52` 直接 `spawn("/bin/bash", …)` | Android 没有 `/bin/bash`〔待核实〕；钩子 spawn 失败即被计为阻断（`runner.ts` 第 76–77 行），结果是**所有工具调用被拒** |
| 钩子被杀的语义 | `runner.ts` 第 32 行：超时（默认 10 秒）发 SIGTERM；第 39 行：`exitCode: code ?? 0`，被信号终止的钩子计为**通过** | 系统回收子进程正是 Android 的常态（§4.12）：门控钩子被杀，该次工具调用就不经门控执行。A2 的硬前提（§4.2 G5） |
| 回环信任 | `src/web/server.ts` 第 526–528 行：`trustLoopback` 默认真，回环请求视为机主；第 2139 行附近的注释说明只有 cloud edition 不信任回环 | Android 上回环端口对本机其他应用可达〔待核实〕，等于任何应用都能操纵 LISA。A2 的硬前提（§4.2 G4） |
| 代理 | `src/proxy-bootstrap.ts` 把 `HTTPS_PROXY` 接到 undici 全局 dispatcher，不读 `NO_PROXY` | 出网代理须转发到网关的请求（与 T15 §4.9 相同的跨平台问题） |

## 4. 设计

### 4.1 阶段总览

| 阶段 | 形态 | 交付物 | 安全状态 | 出口 |
|---|---|---|---|---|
| A1 | 在已有 Android 终端环境里运行，只有 CLI | CI 产出的压缩包 + 测量报告 | **不是安全交付物**：令牌放在人用 shell 可读的文件里，只用模拟上游或专用低额度测试 key | §4.2 的判定表 |
| A2 | 独立 APK | `andromeda-<版本>-arm64.apk`（实验等级） | 降级姿态，如实报告 | G-P4 |
| A3 | 借助系统虚拟化框架运行 Linux 版 guest | 无 | — | 观察项（§4.16） |

### 4.2 A1：在现有终端环境中运行

参考环境是 Termux（非商店渠道的构建），它让自己前缀目录里的二进制可执行〔待核实：Termux 当前的分发渠道、targetSdk 与可执行文件策略〕。

```sh
# 在 Termux 里，普通用户
pkg update && pkg install nodejs-lts curl     # 〔待核实：包名，版本须 ≥ 22.19〕
curl -LO "$A1_URL/andromeda-0.2.0-a1-aarch64-linux-android.tar.gz"
curl -LO "$A1_URL/andromeda-0.2.0-a1-aarch64-linux-android.tar.gz.sha256"
sha256sum -c andromeda-0.2.0-a1-aarch64-linux-android.tar.gz.sha256
mkdir -p "$PREFIX/opt/andromeda" && tar -xzf andromeda-0.2.0-a1-*.tar.gz -C "$PREFIX/opt/andromeda"
# 压缩包内：bin/{andromeda,andromedad,andromeda-sandbox}、lib/andromeda/{defaults,policy,providers}、
#          lisa/（CI 里 npm ci 的产物）、a1/start.sh、a1/measure.sh
sh "$PREFIX/opt/andromeda/a1/start.sh"         # 建目录、写配置、起非特权助手与 andromedad，打印各令牌文件路径
```

`start.sh` 写出的部署配置（令牌模式下没有 `[accounts]` 段，见 §4.7）：

```toml
schema = 1
profile = "cli"
[paths]
home = "/data/data/com.termux/files/home/.andromeda"
runtime_dir = "/data/data/com.termux/files/usr/var/run/andromeda"
workspace = "/data/data/com.termux/files/home/.andromeda/workspace"
[listen]
control = "/data/data/com.termux/files/usr/var/run/andromeda/andromedad.sock"
viewer = ""
gateway = "127.0.0.1:7780"
[spawner]
socket = "/data/data/com.termux/files/usr/var/run/andromeda/spawner.sock"
[host_channel]
kind = "token"
```

A1 要证明的：Rust 信任内核能在 bionic 上构建并运行；LISA 能在 bionic 的 Node 上运行；三条集成缝（网关环境变量、钩子、MCP）在没有 UID 分离时仍然接得上；
令牌式识别端到端可用；以及足迹、启动时间、耗电与后台限制的实际表现。

**测量项**（结果写成测量报告，存放位置按 T17；每项记录设备型号、Android 版本、厂商系统版本）：

| # | 测什么 | 怎么测 |
|---|---|---|
| A1-M1 | Node 版本；LISA 依赖树能否加载；`lisa serve --web` 能否启动 | `node -v`；启动日志；健康检查 |
| A1-M2 | Rust 单元测试在设备上的结果 | CI 交叉编译测试二进制，推到设备上逐个运行 |
| A1-M3 | 启动到控制接口可用、到 LISA 可对话的时间 | `measure.sh` 打时间戳 |
| A1-M4 | 各进程空闲常驻内存（`andromedad`、助手、Node） | 读 `/proc/<pid>/status` 的 `VmRSS`〔待核实：同 UID 下可读〕，稳定 5 分钟后取 |
| A1-M5 | 磁盘占用（Node + LISA + Andromeda + 状态卷初始化后） | `du` |
| A1-M6 | 一轮对话 + 一次经门控的工具调用（模拟上游） | 审计里有 `call.authorized`；钩子是否能执行（`/bin/bash` 能否被 Termux 的执行重写层解析〔待核实：termux-exec 的行为〕） |
| A1-M7 | 令牌识别：无令牌、host、harness、错误令牌四种情况的 `whoami` | CLI |
| A1-M8 | 屏幕关闭 30 分钟、2 小时后各进程是否存活（终端环境的唤醒锁开与关两种） | 进程列表与审计 `daemon.started` 次数 |
| A1-M9 | 子进程回收：逐步增加后台子进程数，记录在多少个时、多久后被杀 | `measure.sh` 起 `sleep` 子进程；系统日志〔待核实：phantom process 相关日志标签〕 |
| A1-M10 | 空闲耗电（1 小时） | 系统电池统计〔待核实：`dumpsys batterystats` 在非 root 下的可得性〕 |
| A1-M11 | 回环端口能否被另一个应用访问 | 用对抗测试 APK（§6）连 7780 与 5757 |
| A1-M12 | 被信号终止的钩子是否真的被 LISA 当作通过 | 在钩子里 `kill -9 $$`，观察工具调用是否执行 |

**进入 A2 的判定表**（检查点在 M4 中段，结论写进 ADR-0010）：

| # | 条件 | 级别 | 不通过时 |
|---|---|---|---|
| G1 | Rust 全部 crate 能为 `aarch64-linux-android` 构建，设备上单元测试通过（平台无关的跳过除外） | 必须 | A2 移出 v0.2.0 |
| G2 | Node 有可行路线：A1 用现成包跑通 LISA；**并且**一条 CI 作业能从源码构建出 Node 24 的 bionic 版并在模拟器上跑通 LISA 冒烟（§4.6 方案 1） | 必须 | A2 移出 |
| G3 | 前台服务下、常驻子进程 ≤ 5 个时，屏幕关闭 2 小时内被系统杀掉 0 次（至少两家厂商的实体机各一台加一个模拟器）；或被杀后 30 秒内自动恢复且状态无损 | 必须 | A2 移出 |
| G4 | LISA 上游不再把回环当作机主（L1 或 L4）：已合并，或有维护者接受的 PR 且预计在 M4 内发布 | 必须 | A2 移出：否则本机任何应用都能驱动 LISA |
| G5 | LISA 上游：shell 路径可配置；被信号终止或超时的钩子按阻断处理 | 必须 | A2 移出：否则门控在 Android 上可被系统回收旁路 |
| G6 | 空闲内存 ≤ 600 MB、冷启动到可对话 ≤ 20 秒 | 应当 | 记录差距，A2 继续 |
| G7 | 空闲耗电 ≤ 2%/小时 | 应当 | 记录 |
| G8 | APK ≤ 200 MB | 应当 | 记录 |

### 4.3 A2 应用结构

| Gradle 模块 | 内容 |
|---|---|
| `:app` | 界面：主界面四个页签、首次配置流程、原生审批界面、设置 |
| `:service` | `AndromedaService`（前台服务）、进程监督、启动握手、令牌生成 |
| `:hostclient` | 经 `LocalSocket`（文件系统命名空间）对控制 socket 说 HTTP/1.1 的极简客户端，带 `Authorization: Bearer`〔待核实：`LocalSocketAddress.Namespace.FILESYSTEM`〕 |
| `:secrets` | Keystore 包装与密文存储（§4.10） |
| `:terminal` | 终端视图（第三方终端模拟组件 + PTY 的 JNI）〔待核实：候选组件的许可证与 Apache-2.0 兼容性〕 |
| `:native` | 预编译的 `jniLibs/arm64-v8a/*.so`（Rust 二进制与 Node，§4.5）；CI 另出 `x86_64` |
| `:assets` | `assets/andromeda/`（只读资产）、`assets/lisa/`（LISA 依赖树）及其摘要清单 |
| `:adversary`（仅测试） | 另一个 applicationId 的对抗测试 APK（§6） |

`applicationId` 未定（§9 第 1 条），下文用 `<app>`。清单要点：`android:allowBackup="false"`（状态卷与审计不进云备份）、`extractNativeLibs="true"`、明文流量只允许 `127.0.0.1`。

### 4.4 前台服务与进程模型

```text
应用进程（UID u0_aNNN，Kotlin）
├── 界面（Activity）
└── AndromedaService（前台服务，类型 specialUse）
    ├── libandromeda_sandbox.so spawner --unprivileged   非特权助手：校验请求、派生、转发 stdio（不切 UID）
    └── libandromedad.so --config … --bootstrap-stdin     信任内核：控制接口、网关、监督、审计
         └─(经助手) libnode.so …/lisa/dist/cli.js serve --web    LISA（harness 令牌、网关令牌、LISA Web 令牌）
               ├── libandromeda.so gate pre|post             钩子，短命
               └── libandromeda.so mcp serve                 LISA 的 MCP 子进程，常驻
终端视图的 shell：/system/bin/sh（由应用进程经 PTY 派生，不带任何令牌）
```

全部同一个 UID。常驻进程 5 个（应用、助手、`andromedad`、Node、MCP），钩子短命。L2 被拒（§4.13），所以默认没有工具进程树。

`AndromedaService` 承担容器形态里 `andromeda-init` 的职责（[T04 §4.11](./T04-daemon.md)）：

| 步 | 动作 | 失败时 |
|---|---|---|
| 1 | `startForeground`，类型 `specialUse`，常驻通知（§4.12） | 无法前台运行则不启动，通知用户 |
| 2 | 版本戳变化时把 `assets/` 解到 §4.9 的目录；每次启动核对摘要清单 | 不符则重新解出；仍不符则拒绝启动 |
| 3 | 选两个空闲回环端口给网关与 LISA Web（先试 7780、5757） | — |
| 4 | 生成令牌（§4.7），写部署配置（§5），计算配置摘要 | — |
| 5 | 起非特权助手，经 stdin 交给它助手令牌；等 socket 出现（≤ 5 秒） | 退避重启 |
| 6 | 起 `andromedad`，经 stdin 写一行启动握手 JSON（下），随即关闭 stdin | 退避重启 |
| 7 | 以 host 令牌 `GET /v2/whoami`，期望 `host`；`POST /v2/secrets/load` 注入密钥（§4.10） | 记日志，按“未配置 key”继续 |
| 8 | 每个子进程一个等待线程；退出即按 1、2、5、15、60 秒退避重启；5 分钟内 5 次 → 停止并发通知“需要处理” | — |
| 9 | 停止：读 `andromedad.pid`，`Os.kill(pid, SIGTERM)`，等 10 秒后 SIGKILL；再停助手〔待核实：`android.system.Os.kill` 可用；不用 `Process.destroy()`，其信号语义待核实〕 | — |

启动握手（只经 stdin，不落盘、不进命令行与环境变量）：

```json
{"v":1,"config_sha256":"<部署配置文件的 sha256>",
 "tokens":{"host":"<64 hex>","harness":"<64 hex>","kernel":"<64 hex>"},
 "spawner_token":"<64 hex>"}
```

`andromedad` 读到 EOF 才继续启动序列；配置摘要不符即拒绝启动（防止同 UID 进程在宿主写完与守护进程读之间改配置）。

### 4.5 原生二进制的打包与执行

| 项 | 做法 |
|---|---|
| 目标 | `aarch64-linux-android`（发布）、`x86_64-linux-android`（仅 CI）〔待核实：两者在 rustc 平台支持页的等级〕；用 NDK 构建〔待核实：cargo-ndk 或等价工具、NDK 版本〕；`minSdk` 29，`targetSdk` 取发布时的最新要求 |
| 为什么放进原生库目录 | `targetSdk ≥ 29` 的应用不能 `exec` 自己可写目录里的文件，原生库目录是应用唯一可执行的位置〔待核实：Android 10 行为变更中的 W^X 说明〕 |
| 命名 | 安装时只提取 `lib*.so`：`libandromedad.so`、`libandromeda.so`、`libandromeda_sandbox.so`、`libnode.so`〔待核实〕 |
| 提取到磁盘 | Gradle `packaging.jniLibs.useLegacyPackaging = true` 且清单 `extractNativeLibs="true"`，文件落在 `applicationInfo.nativeLibraryDir`〔待核实〕 |
| 互相调用 | 一律绝对路径：`Paths::bin(exe)` 在 Android 上返回 `<nativeLibraryDir>/lib<名>.so`（名字里的 `-` 换成 `_`）；LISA 插件的钩子命令由启动参数生成绝对路径（T11） |
| CLI 名字 | 不依赖 `argv[0]`，clap 固定 `name = "andromeda"` |
| 只读资产的完整性 | 同 UID 下 `files/` 可被任何本应用进程改写，所以 `andromedad` 内嵌构建时算出的资产树摘要，启动时核对 `lib_dir`，不符拒绝启动。二进制本身在原生库目录，只读 |
| 终端里用命令 | shell 的 `ENV` 文件定义 `alias andromeda=<nativeLibraryDir>/libandromeda.so`，不建符号链接 |

### 4.6 Node 运行时

| 方案 | 优点 | 缺点 | 结论 |
|---|---|---|---|
| 1 用 NDK 从源码构建 Node 24，作为可执行文件 `libnode.so` 随包 | 版本精确固定；完整 Node；与其他平台同版本 | 构建复杂；Node 对 Android 的支持等级低〔待核实：Node 的 `android-configure` 与 BUILDING.md 中的支持等级〕；体积大（含 ICU 数据）〔待测〕 | **A2 采用** |
| 2 复用终端环境的 Node 包 | 在设备上已被大量使用 | 二进制写死了该环境的前缀路径与依赖库；版本随它走；再分发需核对构建脚本许可 | 只用于 A1 |
| 3 把 Node 作为库嵌进应用进程（JNI） | 面向应用设计 | 现有项目的 Node 版本落后于 LISA 的 22.19 要求〔待核实〕；LISA 进入应用进程，失去进程隔离 | 不采用 |
| 4 其他 JS 运行时 | — | LISA 的兼容性未知；Android 构建可用性未知〔待核实〕 | 不采用 |

方案 1 的产物：`libnode.so`（可执行）与 LISA 依赖树（`npm ci --omit=optional --omit=dev --ignore-scripts`，纯 JS，`node-pty` 省略）。
`process.platform` 预期为 `"android"`〔待核实：Node 文档〕，LISA 的 `darwin`、`linux` 分支都不生效。LISA 进程环境里设 `LISA_SHELL=/system/bin/sh`（名字以 G5 的上游改动为准）。

### 4.7 主体识别：令牌方案

单 UID 下对端凭据只能证明“对端是本应用的进程”，区分不了主体。T04 的 `host_channel.kind = "token"` 在 Android 上就是本节。

**令牌**：32 字节随机、十六进制（复用 `auth.rs` 的生成与常数时间比较），每次服务启动由宿主重新生成。

| 令牌 | 持有者 | 怎么交付 | 落盘 |
|---|---|---|---|
| host | 应用进程（原生界面、通知操作） | 宿主自己生成，经启动握手告诉 `andromedad` | 否，只在应用进程内存 |
| harness | LISA 及其钩子、MCP 子进程 | `andromedad` 写到 `<runtime_dir>/tokens/harness`（0600），以 `ANDROMEDA_AUTH_TOKEN_FILE` 指给 LISA 进程 | 是（运行时目录，每次启动覆盖） |
| kernel | 非特权助手（回报用） | 启动握手 → `andromedad` → 助手握手 | 否 |
| operator | **不签发** | — | — |
| tool | 没有令牌：“同 UID、未带令牌”即 `tool` | — | — |

请求一律带 `Authorization: Bearer <令牌>`。令牌模式下**按请求识别**（不是按连接），判定顺序（T04-15 实现，逐行测试）：

| 序 | 条件 | 结果 |
|---|---|---|
| 1 | 监听口是 `Viewer`（Android 默认不开） | `Viewer` |
| 2 | 取不到对端凭据 | 401 `principal_unknown` |
| 3 | 对端 UID 不是本应用 UID | 401 `principal_unknown` |
| 4 | 没有 `Authorization` 头 | `Tool` |
| 5 | 等于 host 令牌 | `Host` |
| 6 | 等于 harness 令牌 | `Harness` |
| 7 | 等于 kernel 令牌 | `Kernel` |
| 8 | 其他（带了头但不匹配） | 401 `principal_unknown`；记审计；同一连接上连续 5 次后断开，每秒全局上限 10 次 |

```rust
// T04 §4.4 的扩展（T04-15）
pub enum IdentifyMode<'a> {
    PeerCred(&'a ResolvedAccounts),
    Token { app_uid: u32, tokens: &'a TokenSet },   // TokenSet 内部是三个 auth.rs 的 Authenticator
}
pub fn identify(listener: ListenerKind, cred: Option<&PeerCred>, bearer: Option<&[u8]>,
                mode: IdentifyMode<'_>) -> Result<Principal, IdentifyError>;
```

令牌模式下 `andromedad` 启动序列第 2 步（T04 §4.3）改为：确认 `[accounts]` 缺省、自己不是 UID 0、`host_channel.kind = "token"` 只在 `target_os = "android"` 的构建里被接受（其他平台配置了即拒绝启动）。
审计的 `PrincipalInfo` 记 `uid` 与识别方式 `token`。

**它保护什么、不保护什么：**

| 保护 | 不保护 |
|---|---|
| 本机**其他应用**：控制 socket 在应用私有目录，别的 UID 连不上；回环上的网关与 LISA Web 要令牌 | 本应用 UID 下运行的**任意代码**：它能读 harness 令牌文件、读同 UID 进程的环境与内存〔待核实：同 UID 下 `/proc/<pid>/environ`、`/proc/<pid>/mem` 与 ptrace 的限制〕，从而冒充 harness，甚至取得 host 令牌与解密后的 key |
| 混淆代理：LISA 及其钩子不会因为同 UID 就被当成 host；人用的终端 shell 不带令牌，只能做 `tool` 能做的事 | 被攻破的 LISA 进程本身：它在进程内完成的文件写入不受内核强制（T01 §4.8），可以写 `kernel/` |
| 审批只能来自 host 令牌，而 host 令牌只在应用进程内存里，agent 的正常工作路径（LISA 的内置工具）拿不到 | 系统或 root 级攻击者 |

所以 Android 版的安全前提是：**本应用 UID 下不运行 agent 控制的任意代码**。这正是 L2 一律拒绝（§4.13）的原因，两者必须一起成立。

### 4.8 姿态

| 字段 | 值 | 理由 |
|---|---|---|
| `kind` | `personal` | 手机是个人设备，且没有 VM 边界（[02 §8.2](../02-target-architecture.md)）。云机上可经 Ring 1 放宽为 `disposable`，需宿主原生对话框确认；放宽后 L2 仍被拒（下文） |
| `boundary` | `app_sandbox` | 唯一的边界是应用沙箱：把本应用与系统、其他应用隔开，但应用内部不分主体 |
| `principal_separation` | `degraded` | 单 UID，主体靠 §4.7 的令牌区分 |
| `egress_control` | `cooperative` | 没有网络命名空间或防火墙权限，只能经 `HTTPS_PROXY` 协作控制 |
| `sandbox_backend` | `android-app` | |
| `sandbox_features` | `rlimits` | |
| `personal_mounts` | 空 | v0.2 不给 agent 任何共享存储访问；文件交换由人经系统文件选择器导入导出 |
| `cpu_limit_millis`、`memory_limit_bytes` | 可用 CPU 数 × 1000；系统总内存（由宿主经部署配置传入） | |

**降级原因码**（T07 登记）：

| 码 | 含义 |
|---|---|
| `single_uid` | 所有主体同一 UID，主体靠令牌区分；令牌对本应用 UID 下的代码不保密 |
| `no_process_sandbox` | 没有进程级沙箱后端，执行器只施加资源限额 |
| `exec_refused` | L2 动作（`Execute`、`ParseUntrustedContent`）按姿态一律拒绝 |
| `egress_cooperative` | 出网只经代理协作控制，直连不被内核阻断 |
| `loopback_shared` | 回环端口对本机其他应用可达，网关与 LISA Web 依赖令牌 |
| `protected_paths_scan_only` | 受保护路径无法靠属主隔离，靠 5 秒漂移扫描还原（T08 §4.15） |
| `secrets_in_app_memory` | 解密后的 key 在 `andromedad` 进程内存里，本应用 UID 下的代码理论上可读 |

**回答 T02 未决问题 7（`ctx.isolation.harness`）**：Android 上 LISA 不经沙箱启动器施加任何限制，证明取
`{level: sandbox, features: [], boundary: app_sandbox, backend: "android-app"}`。理由：应用沙箱把 LISA 的文件写入限制在应用私有存储内，
这正是 L1 文件动作需要的“沙箱”；`features` 为空如实表明应用内部没有任何分离。若架构师认为没有启动器就只能取 `level: none`，
那么 Android 上 L1 文件动作会因 `posture_violation` 被拒，G-P4 的“文件类任务”无法完成——这是一个需要拍板的点（§9 第 2 条）。
执行器的证明取 `{level: none, features: [rlimits], boundary: app_sandbox, backend: "android-app"}`。

**回答 T02 未决问题 5（操作员提出的变更跳过确认）**：在 Android 上不成立，也不会发生。
（1）Android 不签发 operator 令牌，没有任何调用方会被识别为 `operator`，判定表第 3 行不可达；
（2）作为纵深防御，建议 T02 把第 3 行的条件改为“提出者是 `operator` **且** `posture.principal_separation == full`”，
令牌区分主体时一律落到第 4–9 行（§10 第 4 条）。

### 4.9 路径映射

`files` = `Context.getFilesDir()`（形如 `/data/user/0/<app>/files`），`nld` = `applicationInfo.nativeLibraryDir`〔待核实：两者的实际路径形态〕。

| 用途 | 00 §3（Linux） | Android A2 | 说明 |
|---|---|---|---|
| 可执行文件 | `/usr/bin/…` | `<nld>/lib<名>.so` | 只读、可执行（§4.5） |
| `andromeda-init` | `/usr/bin/andromeda-init` | 不打包 | 前台服务承担 |
| 只读资产 | `/usr/lib/andromeda/` | `files/opt/andromeda/<版本>/` | 从 `assets/` 解出，启动时核对内嵌摘要 |
| LISA | 由 T12 定 | `files/opt/lisa/<版本>/` + `<nld>/libnode.so` | |
| 部署配置 | `/etc/andromeda/andromedad.toml` | `files/etc/andromedad.toml` | 每次启动由宿主重写，摘要经启动握手核对 |
| 运行时目录 | `/run/andromeda/` | `files/run/` | 服务启动时清空重建；socket 路径须短于 `sun_path` 上限〔待核实：108 字节〕 |
| 令牌文件 | — | `files/run/tokens/harness` | 0600 |
| 状态卷 | `/var/lib/andromeda` | `files/andromeda/` | 布局同 00 §3.3；`kernel/` 的 0700/0600 检查照做 |
| 工作区 | `/workspace` | `files/andromeda/workspace` | 无别名 |
| `LISA_HOME` | `$ANDROMEDA_HOME/lisa` | `files/andromeda/lisa` | |
| 缓存 | `$ANDROMEDA_HOME/cache` | `<cacheDir>/andromeda` | 系统可随时清理 |
| 宿主密文 | — | `files/host/secrets/` | §4.10 |

宿主把 `files` 和 `nld` 传入 `InstallLayout::AndroidApp`，把当前版本已验证的资产目录和实际的 `<cacheDir>/andromeda` 分别传入 `PathsConfig.lib_dir`、`PathsConfig.cache_dir`。任一缺失时 `Paths::resolve` 返回缺失字段错误，见 [T01 §4.16](./T01-core-contracts.md)。

### 4.10 Keystore 密钥后端与应用内网关

`andromedad` 是独立的原生进程，调不到 Keystore（Keystore 只有 Java API〔待核实：NDK 是否有公开的 Keystore 接口〕）。
所以采用与 macOS 应用相同的模式（[03 §5.3](../03-platforms-and-packaging.md)）：**宿主持久保存，启动时注入，`andromedad` 只在内存里持有**。

| 侧 | 设计 |
|---|---|
| 宿主：密钥 | AndroidKeyStore 中别名 `andromeda.secrets.v1`，AES-256-GCM，不可导出；能用 StrongBox 时用，失败退到普通实现〔待核实：`KeyGenParameterSpec` 的 `setIsStrongBoxBacked` 行为〕 |
| 宿主：密文 | 每个密钥一个文件 `files/host/secrets/<name>.bin` = `0x01` ‖ IV(12) ‖ 密文 ‖ 标签；AAD = 密钥名；原子写 |
| 宿主：解锁 | 默认 Keystore 密钥**不**绑定用户验证，服务被杀后能无人值守地恢复；设置里可改为“启动时需要验证身份”，代价是被杀后要用户点开才能恢复 |
| `andromedad`：后端 | T05 `SecretBackend` 的内存实现：`list`、`get` 读内存；`put`、`delete` 只改内存（持久化由宿主负责）；值用可清零的类型保存，进程退出即消失 |
| 注入 | 服务启动第 7 步，宿主以 host 令牌 `POST /v2/secrets/load`，请求体 `{"secrets":[{"name":"anthropic_api_key","value":"…"}]}`，响应只回名称；审计 `secret.loaded`（只记名称）。端点与事件是新增的，应与 T14 的宿主注入共用一个定义（§10 第 3 条） |
| 录入、替换、删除 | 宿主先写 Keystore 密文，再 `PUT /v2/secrets/{name}` / `DELETE`；顺序保证 `andromedad` 里有的值宿主一定已持久保存 |

**网关**：在 `andromedad` 内监听 `127.0.0.1:<宿主选定的端口>`，路由与令牌机制同 [02 §7.1](../02-target-architecture.md)。
因为回环对其他应用可达，未带或带错网关令牌的请求返回 401 并按来源端口限速；LISA 进程环境里的 `ANTHROPIC_BASE_URL` 等指向该端口，API key 位置是网关令牌。

### 4.11 界面

```text
┌──────────────────────────────────────────┐   ┌──────────────────────────────────────────┐
│ Andromeda          ● 运行中   ⚠ 降级姿态  │   │ 需要你确认               L3 · 对外副作用 │
├──────────────────────────────────────────┤   ├──────────────────────────────────────────┤
│ [对话]  [终端]  [待确认 2]  [系统]        │   │ 来源  LISA 会话 7979a783 · 交互式        │
├──────────────────────────────────────────┤   │ ⚠ 本会话读入过不可信内容（网页 2 处）    │
│                                          │   │                                          │
│   对话：LISA Web 界面（WebView）          │   │ 动作（内核按请求参数渲染）               │
│                                          │   │   network_request                        │
│   系统：姿态与降级原因、服务、用量、代际、 │   │     主机 api.example.org   端口 443      │
│         紧急停止（原生界面）              │   │ agent 的说明（未经核实）                 │
│                                          │   │   “抓取发布说明以回答问题”               │
│                                          │   │ 摘要  9f2c…a41b                          │
│                                          │   ├──────────────────────────────────────────┤
│                                          │   │ 范围 (•) 仅这一次  ( ) 本会话内同类      │
│                                          │   │ [ 拒绝 ]                    [ 批准 (3) ] │
└──────────────────────────────────────────┘   └──────────────────────────────────────────┘
```

| 部分 | 设计 |
|---|---|
| 对话 | WebView 载入 `http://127.0.0.1:<LISA 端口>/?token=<LISA Web 令牌>`（LISA 现有的令牌引导方式，`src/web/server.ts` 第 533–535 行的注释；注意 Mac edition 下回环仍被信任，所以单有令牌不够，见 G4）；关闭文件与内容访问；**不注入任何 JavaScript 桥** |
| Andromeda 面板 | 在 Android 上做成原生页签（“待确认”“系统”），不放进 WebView：LISA 的页面渲染模型输出，不应与能读控制接口的桥共处 |
| 审批 | 独立的原生 Activity：`FLAG_SECURE`；`filterTouchesWhenObscured`〔待核实〕；滚动到底且倒计时 3 秒后“批准”才可点；回传摘要（F04）；变更类审批显示差异；Ring 1 放宽与含可执行内容的变更默认要求设备凭据验证，调用类审批默认不要求 |
| 通知 | 新的待确认事项发高优先级通知，点开进入审批界面；**通知上不提供“批准”按钮**，只有“查看”与“拒绝” |
| 终端 | `/system/bin/sh`，`HOME` 为工作区，`ANDROMEDA_SOCKET` 已设、无令牌（识别为 `tool`）；`andromeda doctor`、`status` 可用，操作员类命令按 T10 §4.3 说明“请在原生界面操作” |
| 首次配置 | ①说明降级姿态与限制（必须读完）→ ②通知权限 → ③可选：忽略电池优化 → ④选服务商（`GET /v2/models/providers`）→ ⑤录入 key → ⑥连通性探测（`POST /v2/models/probe`）→ ⑦完成，默认路由按 T05 的首次规则自动选定 |
| key 录入框 | `textPassword` + 无建议、`importantForAutofill="no"`、`IME_FLAG_NO_PERSONALIZED_LEARNING`、`FLAG_SECURE`；允许粘贴，粘贴后提示清空剪贴板；值用 `CharArray` 持有，用完清零 |

### 4.12 权限、前台服务、后台限制与电量

| 权限 | 用途 |
|---|---|
| `INTERNET` | 网关出站、回环 |
| `FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_SPECIAL_USE` | 常驻服务〔待核实：Android 14 的前台服务类型要求与 `specialUse` 的子类型声明〕 |
| `POST_NOTIFICATIONS` | 常驻通知与审批通知（Android 13 起为运行时权限） |
| `WAKE_LOCK` | 任务进行时保持 CPU |
| `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` | 可选，由用户决定 |
| 不申请 | 存储权限、`QUERY_ALL_PACKAGES`、无障碍、悬浮窗、开机自启（默认不自启） |

| 机制〔均待核实，见 Android 开发者文档的后台执行与电源管理章节〕 | 影响 | 对策 |
|---|---|---|
| Doze 与应用待机 | 设备休眠时网络与定时器被推迟 | 前台服务；任务进行时持有部分唤醒锁；文档写明“设备休眠时日程推迟” |
| 子进程回收（Android 12 起的 phantom process 限制） | 子进程过多或后台高 CPU 时被杀 | 常驻子进程控制在 5 个；L2 被拒所以没有工具进程树；监督器退避重启；A1-M9 实测阈值 |
| 低内存回收 | 整个应用被杀 | 服务以 `START_STICKY` 返回；T03、T08 的崩溃安全保证重启后状态一致；恢复后发通知 |
| 后台启动前台服务的限制 | 被杀后由系统重启或开机自启可能失败 | 开机自启默认关；重启失败时通知用户点开 |
| 厂商定制的后台清理 | 不可预测 | 设置页给出各厂商的白名单入口说明；A1 在两家厂商设备上测 |

**常驻通知**：“Andromeda 运行中 · LISA 就绪 · 待确认 2 项”，操作：打开、紧急停止（以 host 令牌调 `/v2/stop-all`）。

**电量策略**：守护进程本身无轮询（T04 §4.13）；宿主只在界面可见或持有唤醒锁时每 30 秒查一次 `GET /v2/health`；
用户在对话页发出消息时取得部分唤醒锁，健康检查连续 60 秒显示空闲后释放，单次最长 2 小时后释放并通知。

### 4.13 agent 安装的工具与默认拒绝的风险级

[03 §4.2](../03-platforms-and-packaging.md) 设想 agent 动态安装的工具经解释器或 proot 运行。**这在 Android 上不是安全边界**：

- 工具进程与 `andromedad`、LISA 同 UID，能读令牌文件、状态卷、同 UID 进程的内存（§4.7 的“不保护”列）；
- W^X 只禁止 `exec` 可写目录里的文件，解释器照样能运行任意代码，所以它不是安全属性；
- proot 靠 ptrace 改写路径，只提供文件视图，进程仍以本应用 UID 运行。

因此 v0.2.0 的 A2 **不随包提供解释器或 proot**，并按下表拒绝：

| 风险级 / 动作 | Android 上的判定 | 依据 |
|---|---|---|
| L2：`Execute`、`ParseUntrustedContent` | 一律拒绝，原因码 `posture_violation`；**不能经批准放行**（批准不能把拒绝变成放行，T02 性质 P6） | T01 §4.9：`app_sandbox` 不在规则 2 的边界集合里 |
| L3：白名单外的 `NetworkRequest` | 每次询问（`egress_not_enforced`） | T02 §4.7 第 7 步 |
| `PackageChange` | 拒绝（没有任何受支持的包管理器授权） | T02 §4.11 |
| 含可执行内容的 Ring 2 变更 | 询问；即使批准，执行时仍受 L2 规则约束 | T02 §4.10 |
| L1：工作区内文件读写（LISA 内置工具） | 放行（依赖 §4.8 对 `ctx.isolation.harness` 的取值） | — |

若将来要在 Android 云机上开放执行，需要 T01 增加一个显式、只能由部署配置开启的接受条件，并在姿态里另报一条降级原因（§9 第 3 条）。

### 4.14 Android 云机

| 形态 | 例子〔待核实：各项目的现状〕 | 作为部署目标 | 作为 CI 环境 |
|---|---|---|---|
| 容器化 Android | 在 Linux 容器里运行的 Android 发行 | 同一个 APK；姿态仍是 `app_sandbox` + `degraded`；可经 Ring 1 放宽为 `disposable`，但 L2 照样拒绝 | 夜间作业：arm64 宿主上跑 arm64 镜像 |
| 虚拟化 Android | 基于 KVM 的虚拟设备 | 同上 | 夜间作业备选 |
| 模拟器 | 官方模拟器的 x86_64 系统镜像 | — | **每次提交**：托管 Linux runner + KVM，装 x86_64 APK |

T07 在 Android 上可以把“看起来是模拟器或虚拟设备”的系统属性作为证据报告〔待核实：可读的系统属性名〕，但**不据此改变 `boundary`**：应用读到的属性可以伪造，而且主体分离与边界都由应用沙箱决定。

### 4.15 分发

| 渠道 | v0.2 | 说明 |
|---|---|---|
| 直接下载 APK | **采用** | GitHub Release：APK、SHA-256、SBOM；APK 签名方案 v2 及以上〔待核实〕；签名密钥离线保管，M5 定 |
| 应用内更新 | 不做 | 只在“系统”页显示当前版本 |
| F-Droid | 之后 | 需要可复现构建，Node 的源码构建是前提 |
| Google Play | 不承诺 | 风险：执行非商店分发代码的政策、`specialUse` 前台服务的审核、AI 应用相关条款〔待核实：Play 开发者政策中心的对应条款〕 |

### 4.16 A3：系统虚拟化框架（观察项）

| 项 | A2 | 若 A3 可用 |
|---|---|---|
| 边界 | `app_sandbox` | `vm` |
| 主体分离 | `degraded`（令牌） | `full`（guest 内三个 UID） |
| L2 | 拒绝 | 按 Linux 规则 |
| userland | APK 内的原生二进制与自建 Node | Linux 版 arm64 镜像（T12）作为 guest |
| 宿主通道 | `token` | `vsock`（T04 §4.10，与 T14 相同） |
| 密钥 | Keystore → 内存后端 | Keystore → 经控制通道注入 guest（与 T14 相同） |
| 本文 | — | §4.4–§4.7、§4.13 大部分被 T14 的模式取代 |

跟踪条件（每个 Android 大版本发布时复核一次，结论写进 ADR-0010 的附录）：第三方应用能否在无特权权限下使用虚拟机接口〔待核实：相关权限的保护级别〕；
能否运行自带内核与镜像而不只是系统提供的最小 guest〔待核实〕；设备覆盖面；在 6 GB 级手机上 guest 的内存开销。

### 4.17 失败路径

| 情况 | 行为 |
|---|---|
| 资产摘要不符 | 重新解出；仍不符则不启动，通知“安装已损坏，请重装” |
| 配置摘要不符（启动握手） | `andromedad` 拒绝启动；服务按退避重试，重写配置 |
| Node 起不来或版本不符 | `lisa` 服务 `failed`，“系统”页显示原因；守护进程照常运行 |
| 端口被占用 | 宿主换端口重写配置后重启 |
| Keystore 密钥失效（如绑定验证后用户移除了锁屏）〔待核实〕 | 密文无法解开：提示重新录入 key，旧密文删除 |
| 连续崩溃 | §4.4 第 8 步：停止并通知，“系统”页提供“回到上一个良好代际”（以 host 调 `/v2/generations/rollback`） |
| LISA Web 令牌被拒 | 对话页显示错误与“重启 LISA”按钮 |
| 系统 WebView 版本过旧 | 对话页提示更新系统 WebView |

### 4.18 性能预算

| 项 | 值 | 性质 |
|---|---|---|
| APK 体积 | ≤ 200 MB | 目标值 |
| 空闲常驻内存合计 | ≤ 600 MB（与 `cli` 预算一致） | 目标值 |
| 冷启动到可对话 | ≤ 20 秒 | 目标值 |
| 空闲耗电 | ≤ 2%/小时 | 目标值 |
| 逐次授权判定 | p99 ≤ 5 ms | 与其他平台相同的目标值 |

### 4.19 安全考量

- 安全前提只有一条：本应用 UID 下不运行 agent 控制的任意代码。L2 拒绝、不随包提供解释器与 proot、Ring 2 可执行内容需确认，都是为了守住它。
- 审批与 key 录入只出现在原生界面（`FLAG_SECURE`、防遮挡），不出现在 WebView、终端或通知按钮上。
- host 令牌只在应用进程内存；harness 令牌每次启动更换。
- 状态卷不进系统备份；只读资产与配置都有摘要核对。
- 回环上的每个监听口都要令牌：网关（T05）、LISA Web（G4）。

## 5. 配置项

宿主每次启动生成的部署配置（Ring 0，对话无法修改；`[paths]` 段见 T15 §10 第 4 条）：

```toml
schema = 1
profile = "cli"
[paths]
home = "/data/user/0/<app>/files/andromeda"
runtime_dir = "/data/user/0/<app>/files/run"
workspace = "/data/user/0/<app>/files/andromeda/workspace"
bin_dir = "<nativeLibraryDir>"
lib_dir = "/data/user/0/<app>/files/opt/andromeda/0.2.0"
[listen]
control = "/data/user/0/<app>/files/run/andromedad.sock"
viewer = ""
gateway = "127.0.0.1:7780"            # 宿主选定
[spawner]
socket = "/data/user/0/<app>/files/run/spawner.sock"
[posture]
personal_mounts = []
force_kind = ""
memory_limit_bytes = 8589934592       # 宿主从系统读出后填入
[host_channel]
kind = "token"
[limits]
max_concurrent_exec = 0               # L2 被拒，不需要执行并发
```

宿主自己的设置（应用私有的偏好存储）：LISA 端口、任务进行时保持唤醒（默认开）、启动时需要验证身份（默认关）、变更审批需要设备凭据（默认开）、开机自启（默认关）。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| Rust | 全仓为 `aarch64-linux-android`、`x86_64-linux-android` 构建；单元测试在模拟器上运行；`identify` 令牌模式逐行；非 Android 构建配置 `kind = "token"` 即拒绝启动 |
| Kotlin 单元 | 令牌生成与启动握手；LocalSocket 上的 HTTP 客户端（chunked、长轮询）；Keystore 封装（加解密、AAD 不符、密钥失效）；监督器退避与崩溃上限 |
| UI | 首次配置、审批界面（未滚到底不可批准、摘要回传）、通知不含批准操作 |
| 对抗 APK | 另一个 UID 的测试应用：连控制 socket 失败；无令牌连网关 401；连 LISA Web 401（依赖 G4） |

**G-P4**（每次提交在模拟器上跑；模拟上游由 T17 提供，模拟器经宿主地址访问〔待核实：模拟器访问宿主机回环的地址〕）：

| # | 用例 |
|---|---|
| P4-1 | 安装 APK，用 UI Automator 走完首次配置：授予通知权限、选模拟服务商、录入带标记的假 key、探测成功 |
| P4-2 | 经 LISA HTTP API（带 LISA Web 令牌）发一条消息，收到流式回复 |
| P4-3 | 文件类任务：模拟上游下发写文件的工具调用 → `workspace/hello.txt` 内容正确；审计里 `call.authorized` 为 allow、风险 L1 |
| P4-4 | 以 host 令牌取 `/v2/posture`，逐字段等于 §4.8 的表；`degraded` 码集合完全相等 |
| P4-5 | 模拟上游下发 bash 调用 → 判定 deny、原因 `posture_violation`；没有新进程产生 |
| P4-6 | 无令牌识别为 `tool`；host、harness 令牌各自识别正确；错误令牌 401 并有审计；`tool` 调批准与密钥端点 403 |
| P4-7 | 密钥金丝雀：标记不出现在 logcat、`files/` 下除密文外的任何文件、LISA 进程环境、审计中 |
| P4-8 | `kill -9` `andromedad` 与 Node：30 秒内恢复，原会话可继续 |
| P4-9 | 杀掉运行中的 `andromeda gate pre`：该次工具调用被阻断（依赖 G5） |
| P4-10 | 改 LISA 域的受保护文件：5 秒内被还原（T08） |
| P4-11 | 通知栏“紧急停止”：LISA 停止，网关返回 `stopped`；“恢复”后服务回来 |

## 7. 工作分解

T16-1、T16-2、T16-3 在检查点之前；其余只在 §4.2 判定为“进入 A2”后开工。

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T16-1 | Rust 交叉构建（两个 Android 目标）、`cfg` 审计（`linux` → `any(linux, android)`）、CI 构建作业 | T15-1 | M4 | 2 人日 |
| T16-2 | A1 压缩包、`start.sh`、`measure.sh`；在设备上完成 A1-M1…M12 并出报告 | T16-1、T16-3 | M4 | 5 人日 |
| T16-3 | 令牌式识别（与 T04-15 合做）；T10 的 `Unix` 加令牌传输与 `ANDROMEDA_AUTH_TOKEN_FILE` | T04-2、T10-1 | M4 | 2 人日 |
| T16-4 | Node 24 的 bionic 源码构建作业与 LISA 冒烟（判定表 G2） | — | M4 | 5 人日 |
| T16-5 | 非特权助手与 `android-app` 后端；Android 探测与降级原因码 | T06、T07 | M4 | 3 人日 |
| T16-6 | APK 骨架：模块、前台服务、监督、启动握手、资产解出与摘要核对 | 检查点 | M4 | 5 人日 |
| T16-7 | LocalSocket HTTP 客户端 | T16-6 | M4 | 2 人日 |
| T16-8 | Keystore 存储、内存密钥后端、`/v2/secrets/load` | T05 | M4 | 3 人日 |
| T16-9 | 对话页（WebView）与原生的“系统”“待确认”页签 | T16-7 | M4 | 3 人日 |
| T16-10 | 原生审批界面与审批通知 | T04-10、F04 | M4 | 4 人日 |
| T16-11 | 首次配置与 key 录入 | T16-8、F01 | M4 | 3 人日 |
| T16-12 | 终端视图 | T16-6 | M4 | 3 人日 |
| T16-13 | 后台处理：重启策略、唤醒锁、电量策略 | T16-6 | M4 | 2 人日 |
| T16-14 | 模拟器 CI、对抗 APK、G-P4 用例 P4-1…P4-11 | T17 | M4 | 5 人日 |
| T16-15 | 发布签名、Release 流水线、SBOM | T17 | M5 | 2 人日 |
| T16-16 | 用户文档：降级姿态说明、限制、厂商后台设置 | 全部 | M5 | 1 人日 |

检查点前约 14 人日；A2 部分约 36 人日（M4）加 3 人日（M5）。

## 8. 完成定义

- A1 测量报告完成，判定表每一行都有结论，并写进 ADR-0010；
- 若进入 A2：G-P4（P4-1…P4-11）在模拟器 CI 上通过；至少两台不同厂商的实体机人工跑通 P4-1…P4-4；
- 姿态报告与 §4.8 一致，“系统”页与 `andromeda doctor` 显示同样的降级原因；
- 审批与 key 录入在 WebView、终端、通知按钮上都无法完成（测试覆盖）；
- 若 A2 移出 v0.2.0：原因与恢复条件写进 ADR-0010 与发布说明。

## 9. 未决问题

1. `applicationId` 与 APK 签名密钥的保管方式。
2. `ctx.isolation.harness` 在 Android 上取 `level: sandbox`（本文）还是 `none`；后者会让 G-P4 的文件任务失败（§4.8）。需要与 T06、T07 一起拍板。
3. 是否为 Android 云机提供一个显式开启的“不受保护的执行”选项（需要改 T01 的满足矩阵）。本文倾向 v0.2.0 不提供。
4. 是否允许 `host` 提出变更（00 §2.3 目前不允许）。首次配置里“选默认模型”目前依赖 T05 的自动选择；若要在原生界面里改路由，需要这一权限。
5. A1 的压缩包是公开发布还是只作为 CI 产物供团队使用。倾向只作为 CI 产物。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | T04 §4.4 | 增加令牌模式的识别（§4.7 的判定表与 `IdentifyMode`）：按请求识别；无令牌即 `Tool`；令牌模式下永不产生 `Operator`；只在 Android 构建中接受 |
| 2 | 00 §2.1 | 主体表注明：令牌模式下 `operator` 不签发；`host` 只由原生界面持有；`tool` = 同 UID 且未带令牌 |
| 3 | 00 §4.3、§7 | 新增 `POST /v2/secrets/load`（仅 host）与审计事件 `secret.loaded`，与 T14 的宿主注入共用 |
| 4 | T02 §4.10 | 判定表第 3 行增加条件 `posture.principal_separation == full` |
| 5 | T01 §4.9 | 在锁定矩阵里显式写出：`boundary = app_sandbox` 时任何姿态都不满足 `MicroVm` |
| 6 | 00 §6、T04 §4.2 | `ANDROMEDA_AUTH_TOKEN_FILE` 在 Android 令牌模式下继续有效（harness 令牌文件）；`andromedad` 增加只在令牌模式下可用的 `--bootstrap-stdin` |
| 7 | T06 | 特权助手增加非特权模式（不切 UID，其余协议不变）与 `android-app` 后端 |
| 8 | T07 | 登记 §4.8 的七个降级原因码 |
| 9 | T15 §4.2、T04 §4.2 | `Paths` 在 Android 上由配置给出 `bin_dir`、`lib_dir`，可执行文件名按 `lib<名>.so` 规则映射；`[posture] memory_limit_bytes` 由宿主填入（与 T15 §10 第 4 条同一个键） |
| 10 | 02 §9.1、T13 | Android 上 Andromeda 面板做成原生界面，WebView 只承载 LISA 页面，不注入 JavaScript 桥 |
| 11 | 02 §6.4 | 把 L1 或 L4（不信任回环）、可配置 shell、被信号终止的钩子按阻断处理列为 Android A2 的硬前提 |
| 12 | T04 §4.3 | 启动时核对只读资产树与内嵌摘要（各平台通用，Android 上必需） |
