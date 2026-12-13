# 01 · 现有设计与技术方案评审

> 评审对象：`main` @ `937f3d8`（2026-08-14），workspace 版本 0.1.0
> 评审标尺：v0.2 新定位 A–F、三个平台版本、macOS DMG（见 [README](./README.md)）
> 日期：2026-12-03

本文回答两个问题：**现有设计和技术方案本身质量如何**，以及**它离新定位有多远、哪些能留**。
目标架构见 [02](./02-target-architecture.md)，平台见 [03](./03-platforms-and-packaging.md)，
路线见 [04](./04-roadmap.md)。

## 0. 方法与证据边界

| 做了什么 | 结果 |
|---|---|
| 通读 `README.md`、`docs/` 下产品计划、架构调研、威胁模型、任务控制面文档、全部既有评审 | 作为设计意图的依据 |
| 读 `crates/` 各 crate 的公开接口与关键实现、`os/Containerfile`、E2E 脚本、CI 工作流 | 作为现状事实的依据 |
| 本机运行 `cargo test --workspace --locked`（macOS arm64，Rust 1.85.0） | **287 通过，0 失败** |
| 本机 release 构建 `andromeda`、`andromeda-taskd`，测体积，并启动 taskd 测空闲内存与鉴权行为 | 见 §1 表格 |
| 调研 `oratis/LISA` v0.34.0（`f45c07c`），并亲自复核其中 6 处关键代码 | 见 §6 |
| 阅读 harness 文章（2026-11-30 发布）。前约四分之三读的是原文，OpenClaw 后半部分与总结读的是摘要 | 见 §7 |

**没有做的**：没有构建或启动 OS 镜像（需要 x86-64 Linux + 特权 Podman），没有运行 LISA，
没有在 2 核 6 GB 约束下做任何实测。因此本文与后续文档里所有“内存/体积预算”都是**目标值**，
不是测量值；把它们变成测量值是 [路线图 M0](./04-roadmap.md) 的第一项工作。

文中标注约定：**事实** = 可在仓库中定位的代码或文档；**推断** = 由事实推出的工程判断；
**调研结论** = 来自 LISA 仓库调研、我未逐行复核的内容，实施前需再核对。

## 1. 现状快照（事实）

| 维度 | 现状 | 出处 |
|---|---|---|
| 产品定义 | “面向 PC 与 Mac 硬件的 AI 原生桌面操作系统”，要保留 Windows 的游戏、Office、文件兼容，达到 macOS 的可靠性 | [`README.md`](../../README.md)、[产品开发计划](../legacy/desktop-v0.1/product-development-plan.md) §1 |
| 系统基座 | Fedora bootc 44 + KDE Plasma 6 + SDDM；镜像内含 LibreOffice、Firefox、Flatpak/Discover、打印扫描、蓝牙、全套 GPU/无线固件、游戏基础包（gamescope、mangohud、i686 图形库）、中文输入法 | [`os/Containerfile`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/Containerfile) |
| 交付形态 | 仅 x86-64 UEFI 离线安装 ISO（记录的 ISO 约 3.8 GiB）；没有容器形态，没有 arm64 | [`README.md`](../../README.md) “Verified evidence”、[`release-beta.yml`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/.github/workflows/release-beta.yml) |
| 验收用规格 | 安装验收 VM 为 4 vCPU / 8 GiB 内存 / 64 GiB 磁盘；示例 HCM 要求内存 ≥ 8 GiB | [`os/scripts/test-install.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/test-install.sh) 第 131、149–150 行；[`examples/hcm/developer-x86_64-pc.json`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/examples/hcm/developer-x86_64-pc.json) |
| Rust 代码 | 7 个 crate，共 16,461 行（含测试）：core 2,047、policy 1,119、runtime 2,856、taskd 2,969、cli 2,698、hardware 3,838、migration 934 | `crates/` |
| 控制面二进制 | release 构建（macOS arm64）：`andromeda` 2.8 MB，`andromeda-taskd` 4.9 MB；taskd 启动并响应数次请求后常驻内存约 7.7 MB；未带令牌访问 `/healthz` 返回 401，带令牌返回 200 | 本次实测，见下方注 |
| AI 能力 | **零**。`crates/` 与 `os/` 中没有任何模型调用、provider、MCP、agent loop 代码；没有工具执行器（`Command::new` 只出现在硬件探测与一个测试里） | 全仓 grep |
| 界面 | GUI 是原样的 KDE Plasma，没有任何 Andromeda 自有界面；CLI 是开发者 CLI（task / hardware / migration 三组子命令） | [`crates/andromeda-cli/src/main.rs`](../../crates/andromeda-cli/src/main.rs) |
| 控制面服务 | `andromeda-taskd`：回环 HTTP `127.0.0.1:7777`，单一共享 bearer 令牌，systemd `DynamicUser` 单元 | [`crates/andromeda-taskd`](https://github.com/oratis/Andromeda/tree/desktop-v0.1-final/crates/andromeda-taskd)、[`andromeda-taskd.service`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/files/usr/lib/systemd/system/andromeda-taskd.service) |
| 活跃度 | 212 次提交，集中在 2026-07-26 至 2026-08-14；此后约 3.5 个月无提交 | `git log` |

> 注：二进制体积与内存是在 macOS arm64 上测的，只说明量级；Linux 上的数字要在 M0 重测。

## 2. 现有设计本身的质量

先说结论：**控制面的设计和实现质量高，产品范围失控，AI 面没有兑现。** 这与仓库自己的评审
（[`reviews/ai-native-goals-review.md`](../reviews/ai-native-goals-review.md) §0：“三个目标目前大约九成是
文档与契约，一成是可运行能力”）一致，我复核后同意。

### 2.1 做得好的地方

- **“模型不持有系统权限”落到了类型和状态机上。** 风险下限由 `ActionKind` 决定、模型只能往高了报
  （[`action.rs`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/crates/andromeda-core/src/action.rs)）；`IsolationLevel::satisfies` 用非线性矩阵而不是
  `Ord`（[`capability.rs`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/crates/andromeda-core/src/capability.rs)）；`Running → Succeeded` 必须经过
  带证据的 `Verifying`。
- **把约定变成机制。** 匿名监听在类型上不可表示（`Authenticator` 没有“关闭”变体）；非回环绑定在启动时
  拒绝；CLI 没有默认 store，避免读错数据。
- **存储层崩溃安全。** 临时文件 → fsync → 原子 rename → 目录 sync，写序保证指针不悬空。
- **文档对“未实现”异常诚实。** README 的 “What does not hold yet” 一节逐条列出了缺口。
- **测试密度高。** 287 个测试里有大量对抗性用例和 wire 契约 golden 测试。

### 2.2 结构性问题（与定位无关，换不换赛道都存在）

| # | 问题 | 依据 |
|---|---|---|
| S1 | **没有执行器。** 控制面只做决策，没有任何组件消费决策去执行动作，所有安全属性都没有被真实负载检验过 | README “The task API does not execute actions proposed by a model” |
| S2 | **capability 自签发。** 验签机制有了，但没有签发方，镜像运行在 `unsigned_allowed` | README “capabilities are still self-issued” |
| S3 | **隔离与确认都是调用方自报。** `--isolation` 是策略模拟；L3 确认只证明“有人断言确认过” | [任务控制面](../development/task-control-plane.md) “L3 确认的 v0 边界” |
| S4 | **没有主体身份。** 单一共享令牌，无法区分调用方，不能作为策略的 `subject` | 同上，“明确未实现” |
| S5 | **范围过宽。** 一份计划同时覆盖游戏、Office、Windows 虚拟机、双平台迁移、实体硬件认证、Mac 裸机、AI 运行时，列了 17 份待写规格，只交付了 4 份 | [实施缺口审计](../legacy/desktop-v0.1/development/implementation-gap-review-2026-08-05.md) |
| S6 | **停滞与供应链老化。** 3.5 个月无提交；CI 没有 `cargo audit` / `cargo deny`；`fedora-bootc:44` 是未按 digest 固定的滚动标签，Renovate 是否安装仓库自己都无法证明 | `.github/workflows/`、[`os/Containerfile`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/Containerfile) 注释 |

S1–S4 是既有评审反复指出、且明确留给“executor 落地前”的问题。v0.2 要引入真实执行（LISA 的 bash、
写文件、出网），**这四项从“以后再说”变成第一批必须做的工作**。

## 3. 新定位逐条对照

| 定位 | 现状 | 差距判断 |
|---|---|---|
| **A 轻量**：最低 2 核 6 GB，可作为 agent 边缘容器上的云机 | 完整桌面发行版；验收规格 4 vCPU / 8 GiB / 64 GiB；只有 ISO，没有容器形态 | **不满足，基座要换。** 不是裁剪能解决的：Plasma、SDDM、LibreOffice、Firefox、固件全家桶本身就是旧定位的交付物 |
| **B AI native**：按 harness 文章引入基础库脚手架，用户通过与 Lisa 对话修改系统所有能力 | 有决策控制面；没有 agent loop、工具、记忆、技能、子代理、会话 | **设计有地基，交付为零。** harness 的全部部件都要从外部引入（LISA）或新建 |
| **C dynamic**：用户可在 harness 基底上……（原文未写完） | 设计方向相反：不可变镜像、编译期固定的 `ActionKind` 枚举、没有运行时能力注册 | **不满足，且有理念冲突**，见 §4.3 |
| **D 自备模型 key**，支持 Anthropic / OpenAI / xAI / Gemini / Kimi / OpenRouter 等 | 没有任何 provider 或密钥代码。原则已具备：capability 不存秘密、凭据由 broker 代用 | **未开始，原则可直接沿用** |
| **E 融合 LISA** 作为内置助手 | 两个仓库互不引用（LISA 全仓 grep “Andromeda” 零命中） | **未开始** |
| **F 基础 Unix 图形界面 + 完全 CLI 版** | GUI = KDE Plasma（重）；CLI 只面向开发者 | **GUI 要换；CLI 可演进** |
| **Linux 版** | x86-64 bootc ISO | 部分具备，需要换基座、加容器与 arm64 |
| **Unix 版** | 无。Rust 代码用 `cfg(unix)` 写得较干净，硬件探测有 `other.rs` 兜底 | 未开始，移植成本可控 |
| **Android 版** | 无 | 未开始，风险最高 |
| **macOS DMG** | 只有 CLI 能在 macOS 上编译运行（CI 覆盖 `macos-latest`，发布 `aarch64-apple-darwin`） | 未开始 |

旧定位的五条“第一性目标”里，**第 1 条（游戏/Office/文件兼容）、第 4 条（广泛硬件探测与认证）、
第 5 条（Windows/macOS 迁移）与新定位无关**；第 2 条（可恢复）和第 3 条（模型不持权）保留。
这是换赛道，不是迭代，产品定义需要重写而不是修订。

## 4. 新定位下暴露的设计问题

### 4.1 威胁模型整体反转

v0 威胁模型（[`andromeda-threat-model.md`](../andromeda-threat-model.md)）保护的是“用户的个人电脑”：
用户的文件、凭据、桌面会话要防着 agent。新定位下机器本来就是给 agent 用的：

| | 旧（个人桌面） | 新（agent 边缘机） |
|---|---|---|
| 机器归属 | 用户的日用电脑 | agent 的工作机，可丢弃可重建 |
| 首要资产 | 用户文件、桌面会话、系统完整性 | **模型 key 与其他凭据、出网、花费、控制面完整性、自修改历史** |
| 文件读写 | 默认危险，要逐路径授权 | 工作区内默认放行 |
| 运行未知代码 | L2，必须 microVM | 日常操作（克隆陌生仓库、`npm install`） |
| 隔离边界 | 机器内部的沙箱 | 机器本身（容器/VM）+ 机器内部的主体分离 |

现有 L0–L3 分级的**形状**还能用，但每一级的含义和默认决策要重定，见 [02 §8](./02-target-architecture.md)。
macOS App 和 Android 是例外：宿主是用户的个人设备，旧模型对“宿主”依然成立。

### 4.2 控制面是“先计划后执行”，harness 是“边推理边行动”

- `ActionPlan` 在创建任务时一次性提交完整的动作 DAG，之后没有追加动作的接口（HTTP API 只有
  create / grant / outcomes / evaluate / transition）。
- harness 的核心是 ReAct 循环：每一步的工具调用由上一步的观察决定，事先不存在完整计划。
- `ActionKind` 里**没有“执行命令”这一类**。对 agent 工作机来说 `bash` 是最核心的工具，现有契约无法表达它。

**推断**：控制面需要第二种授权形态——给一个会话签发“信封”（一组 capability 加预算），
然后对信封内的每次工具调用做快速判定。任务 DAG 形态保留给可预先规划的批处理。

### 4.3 “不可变、模型不持权” 与 “对话可改所有能力” 的张力

这是本次改版最需要想清楚的地方。现有设计的全部安全叙事建立在“模型输出永远是不可信输入”上；
新定位 B、C 要求用户通过与 LISA 对话就能改系统的所有能力。两者直接相加的结果是：
**一次成功的提示注入可以让 agent 给自己装上持久化的恶意技能或钩子，并且下次启动仍然生效。**

两者可以共存，前提是把“系统”分层，并让修改本身成为受控事务（方案见 [02 §3、§5](./02-target-architecture.md)）：

- 修改是**提案**，不是直接写入；提案经过确定性校验、策略判定，必要时人工确认；
- 每次修改产生一个**可回滚的代际**；
- 执行策略的**机制本身**不在可对话修改的范围内。

“所有能力”在字面上是否包含策略执行机制，是需要你确认的决策（README 决策表 D7）。

### 4.4 逐调用门控会压垮现有存储

每次 `evaluate`、每次 outcome 都会追加事件并**重写整条任务记录**（一个内嵌全部事件的 JSON 文件）
再 fsync。任务控制面文档自己给出的数据是：1000 条事件时单条记录约 224 KB。
一个 agent 会话动辄几百上千次工具调用，按现有路径就是 O(n²) 的磁盘写入，在 2 核小机器上不可接受。

**推断**：热路径需要追加式事件日志（JSONL 或 SQLite），任务记录降为周期性检查点。
崩溃安全的写序设计可以原样迁移过去。

### 4.5 需要至少三个可区分的主体

新架构里同一台机器上有三类调用方：人（操作员）、harness（LISA 进程）、被 agent 驱动的工具进程。
三者权限必须不同：工具进程不能批准自己的请求，不能读模型 key，不能改 LISA 的配置。
现有的单一共享令牌做不到这点。

现有的“0700 目录 + 0600 令牌文件”模型本身是对的，只要三类主体跑在不同的 UID 下，它就自然成立；
缺的是按主体发放令牌或按对端凭据识别身份。

### 4.6 隔离等级是为桌面定的

`IsolationLevel` 的 `MicroVm` 在边缘容器里通常拿不到（没有 KVM）；连 bubblewrap 依赖的非特权
user namespace 在很多容器平台上也被禁用。现有规则是“L2 不可用就禁用相应任务”，按这个规则
边缘机连陌生仓库都不能构建。

**推断**：隔离不应再由调用方声明，而应由可信的执行器根据**环境探测结果**证明自己实际施加了什么，
并把“这台机器本身是可丢弃边界”作为一种可证明的姿态纳入策略输入。

### 4.7 没有资源与花费预算

产品计划里的 `usage_budget`、`egress_policy` 字段没有进入代码；`single_use` 字段存在但从未被强制。
在 2 核 6 GB、用户自付模型费用的场景里，token、花费、CPU、内存、磁盘、出网流量都必须是一等的可限额资源。

### 4.8 策略引擎将出现两套

LISA 自带确定性策略管线 Warden（类别：read / self / draft / write / exec / network / send / publish /
purchase / delete / credential）。Andromeda 有自己的 L0–L3 策略。两套并存会漂移，
必须明确谁是不可绕过的外层、谁是负责对话体验的内层，并用同一张映射表做一致性测试。

## 5. 技术方案层面的问题

| # | 问题 | 影响 |
|---|---|---|
| T1 | **基座过重**（§1、§3-A） | 直接违反定位 A |
| T2 | **只有 x86-64** | 边缘云大量使用 arm64；Apple Silicon 上的 Mac App 和 Android 都必须 arm64。arm64 要成为一等架构 |
| T3 | **强依赖 systemd** | 服务加固全部写在 systemd 单元里（`DynamicUser`、`IPAddressDeny`、`ProtectSystem` 等）。容器里通常没有 systemd，BSD 和 Android 根本没有。需要一个可移植的监督层 |
| T4 | **硬件探测面向实体机** | Linux 探测读 `/proc/meminfo`（[`probe/linux.rs`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/crates/andromeda-hardware/src/probe/linux.rs) 第 62 行），在容器里读到的是宿主内存而不是 cgroup 限额。边缘机需要的是“环境探测”：容器还是 VM、CPU 与内存限额、是否有 KVM / user namespace / Landlock / seccomp |
| T5 | **E2E 流水线绑定桌面** | `os-e2e` 验收的是 Plasma 会话、LibreOffice 转换、Firefox 启动、bootc 更新回滚。新定位需要的是足迹门和 agent 任务验收 |
| T6 | **发布目标不匹配** | 现在发布 Linux x86-64、macOS arm64、Windows x86-64 三个 CLI 加一个 x86-64 ISO。新定位需要多架构容器镜像、VM 镜像、DMG、FreeBSD 包、APK |
| T7 | **HTTP 客户端与 TLS 缺位** | workspace 刻意不引入 HTTP 客户端 crate。模型网关必须对外发起 TLS 请求，这个约束要在守护进程侧解除（CLI 侧可保持） |

## 6. LISA 作为内置助手的评审

LISA 是 TypeScript 项目，运行在 Node ≥ 22.19 上，MIT 许可，npm 包 `@oratis/lisa`，
约 12.9 万行非测试代码（调研结论）。

### 6.1 有利条件

- **harness 部件齐全**（§7 对照表），定位 B 所需的 loop、工具、记忆、技能、子代理、任务、通道、
  心跳基本都有现成实现。
- **定位 D 已基本覆盖**：原生支持 Anthropic、OpenAI、Gemini，OpenAI 兼容预设表含 xAI、Moonshot/Kimi、
  DeepSeek 等十余家，另有通用 `LISA_BASE_URL` 兜底（OpenRouter、Ollama 等走这条路）。
- **已有无头 Linux 运行形态**：官方 Cloud 镜像基于 `node:22-slim` 运行 `lisa serve --web`。
- **有稳定的集成面**：HTTP + SSE，OpenAPI 契约（112 条路径，`X-Lisa-API-Version: 1`）；MCP 客户端与服务端；
  插件可打包技能、钩子、MCP 服务器。
- **已有自修改雏形**：Improve LISA（ChangeSet、摘要、版本比较并交换、应用、回滚）。
- **与 Andromeda 理念一致**：Warden 是确定性、不含模型的策略管线。
- 两个仓库同属 `oratis`，需要的改动可以走上游，不必 fork。

### 6.2 集成风险

以下前六项与 L-R13 我在 LISA 代码里亲自复核过，其余为调研结论。L-R13 是在编写开发文档时发现的。

| # | 风险 | 依据 | 对 Andromeda 的含义 |
|---|---|---|---|
| L-R1 | **回环请求被当作机主** | `src/web/server.ts` `isRequestAuthorized`：`trustLoopback` 为真时回环地址直接放行；注释写明仅 Mac edition 开启 | agent 的 `bash` 工具与 LISA 同机，可以 `curl` LISA 的回环 API 冒充机主，包括批准自己的请求。必须关掉回环信任，并让工具进程在网络或 UID 上够不到这个接口 |
| L-R2 | **沙箱默认关闭** | `src/sandbox/mode.ts`：默认 `danger-full-access`；有界模式下若 Seatbelt/bubblewrap 不可用则以 `SANDBOX_UNAVAILABLE` 失败 | 不能依赖 LISA 自带沙箱。bubblewrap 在不少容器平台上不可用，需要 Andromeda 提供执行器 |
| L-R3 | **只有 `mac` 和 `cloud` 两个 edition** | `src/edition.ts`；cloud edition 禁用 exec | 两个都不适用：`mac` 信任回环且假设个人电脑，`cloud` 不能执行命令。需要第三个 edition |
| L-R4 | **预设 provider 的 base URL 写死** | `src/providers/registry.ts`：xAI 为 `https://api.x.ai/v1`，Moonshot 为 `https://api.moonshot.cn/v1`；只有 Anthropic、OpenAI、Gemini 和通用兜底可用环境变量覆盖 | 要让所有模型流量经过 Andromeda 的密钥网关，预设也需要可覆盖 |
| L-R5 | **钩子可阻断工具调用** | `src/hooks/runner.ts`：PreToolUse 钩子退出码为 2 时阻断 | 这是好消息：不改 LISA 就能接入 Andromeda 的策略门 |
| L-R6 | **密钥是明文环境文件** | `src/env.ts`：写入 `~/.lisa/config.env`，权限 0600 | 0600 只防其他用户，与 LISA 同 UID 的工具进程可以直接读走 key。key 必须移出 LISA |
| L-R7 | **可执行技能在进程内运行，无隔离** | `src/skills/executable.ts`，文件内自述隔离“有意未实现”（调研结论） | 对话创建的可执行能力不能走这条路，要走 Andromeda 执行器 |
| L-R8 | **资源足迹未知** | `docs/FOOTPRINT.md` 的实测表仍是 pending（调研结论） | 定位 A 的预算里 LISA 是最大的未知数，必须先测 |
| L-R9 | **发行包 59 MB 中 54 MB 是美术与音乐资源** | `docs/FOOTPRINT.md`（调研结论） | 边缘机需要精简包 |
| L-R10 | **没有 Android 与 BSD 的任何痕迹**；约 24 个文件按 `process.platform` 分支，macOS 专属能力多 | 调研结论 | Unix 版与 Android 版要在 LISA 侧补 CI 验证 |
| L-R11 | **Improve 已应用的能力可能尚未被消费** | 调研时未找到 `improvements/active/` 的读取方（推断） | 在依赖它之前要先确认并补齐 |
| L-R12 | **没有机器可读的 CLI 对话模式，也不是库** | `package.json` 无 `main`/`exports`（调研结论） | 集成只能走 HTTP/SSE 契约、MCP、插件，这三条路足够 |
| L-R13 | **钩子失败时放行（fail-open）** | `src/hooks/runner.ts`：钩子经 `/bin/bash -lc` 运行（第 24 行）；默认 10 秒超时后发 SIGTERM（第 32 行）；被信号杀死时退出码按 0 处理（第 39 行）；PreToolUse **只有退出码恰好为 2 才阻断**（第 71 行） | 策略门钩子一旦超时、崩溃或以 2 以外的码退出，工具调用就绕过门控执行。不改 LISA 的缓解办法见 [T11](./dev/T11-lisa-integration.md)（`exec` 加绝对路径、捕获 SIGTERM 后以 2 退出、调大钩子超时、登录配置文件只读）；SIGKILL 无法捕获，彻底解决要靠上游改为 fail-closed |

另外，Node 22 的 LTS 在 2027 年 4 月结束支持，LISA 的 `engines` 写的是 `>=22.19.0`，
Andromeda 打包时应直接跟 Node 24 LTS。

## 7. 对照 harness 文章

文章把“模型”与“harness”分开：模型无状态，harness 负责组提示、执行工具、存会话、施加护栏；
同一个模型放进不同 harness 就是不同的 agent。它按 TinyAgent → pi → OpenCode → Hermes → OpenClaw
的顺序逐层引入部件。下面按它的部件对照现状。

| 文章中的部件 | LISA v0.34（调研结论） | Andromeda 现状 |
|---|---|---|
| Agent 循环（ReAct，明确的完成信号） | 有：`src/agent.ts` | 无 |
| 基础工具（read / write / edit / bash） | 有，另有 apply_patch、grep、ls | 无；契约里没有 exec 类 |
| 上下文压缩 | 有：滑动窗口 + 可选的 provider 侧压缩 | 无 |
| 会话持久化与恢复 | 有：`sessions/` | 无（只有任务记录） |
| 工具输出截断落盘 | 未核实 | 无 |
| 运行中干预（steer / follow-up） | 未核实 | 无 |
| 客户端–服务端、多客户端共享会话 | 有：`serve --web`，Web、Mac、iOS 共用 API | 仅任务 API |
| Code Mode（脚本串联多次工具调用） | 未见 | 无 |
| 以权限实现计划模式 | 近似：审批模式 auto / ask / ask-mutating / warden，只读工具集 | 策略引擎可表达 |
| 子代理（隔离上下文、只回摘要） | 有：`src/subagent.ts`，另可派发到外部编码 CLI | 无 |
| agent 自维护的记忆（`USER.md` / `MEMORY.md`） | 有，另有 git 版本化的 SOUL | 无 |
| 技能与渐进披露 | 有：`SKILL.md` 格式 | 仓库里有工程 skill，但不是运行时能力 |
| 技能自学习 | 部分：Rêve 反思、Improve | 无 |
| 多通道网关 | 有：Telegram、Discord、Slack、飞书、iMessage、webhook | 无 |
| 心跳与定时唤醒 | 有：`src/heartbeat/` | 无 |
| 记忆整理（“dreaming”） | 有：Rêve | 无 |
| 审批判定与沙箱后端 | 有：Warden；沙箱默认关 | **有，且比文章覆盖的更深**：capability、风险下限、证据门控、审计 |

结论：**harness 就是 LISA，不需要在 Andromeda 里再造一个。** Andromeda 要提供的是文章没有展开、
而自家调研（[`research/reliability-update-ai-agent.md`](../research/reliability-update-ai-agent.md) §10）
早已列为“必须由 OS 提供、不能留给 agent 框架”的那部分：身份、capability 签发、隔离执行、
凭据代理、检查点与回滚、审计、预算、终止开关。定位 B 所说的“基础库脚手架”应当是这两者之间的
**稳定契约和目录约定**，而不是第二套 agent 循环。

## 8. 现有资产去留

| 资产 | 规模 | 处置 | 说明 |
|---|---|---|---|
| `andromeda-core` | 2,047 行 / 49 测试 | **保留并扩展** | 加入 exec 类动作、会话信封、预算、类型化载荷（借 schema v2 一并做） |
| `andromeda-policy` | 1,119 行 / 26 测试 | **保留并扩展** | 加入出网、花费、自修改、姿态相关规则 |
| `andromeda-runtime` | 2,856 行 / 48 测试 | **保留，重做热路径** | 追加式事件日志；保留原子写与乐观并发 |
| `andromeda-taskd` | 2,969 行 / 44 测试 | **演进为守护进程 `andromedad`** | UNIX socket、多主体、进程监督、模型网关 |
| `andromeda-cli` | 2,698 行 / 40 测试 | **保留并扩展** | 加入 setup、keys、gen、console 等子命令 |
| `andromeda-hardware` | 3,838 行 / 68 测试 | **拆分** | 探测部分改造成环境探测；HCM 分级与认证归档；ed25519 签名与规范化 JSON 复用于能力包签名 |
| `andromeda-migration` | 934 行 / 10 测试 | **归档** | 与新定位无关 |
| `os/` 桌面镜像、Anaconda 安装器、桌面验收 | 约 5,900 行 | **归档**，复用部分脚本 | `lib/qemu.sh`、`lib/markers.sh`、`lib/assert.sh`、pin 新鲜度检查、层预算与超时预算测试与基座无关，可直接复用 |
| `schemas/`、`examples/hcm/` | — | 归档 | — |
| `docs/research/` 五篇专题 | 约 3,900 行 | 归档；**保留 AI agent 专题 §5–§10** 作为理论基础 | 游戏、Office、硬件驱动、桌面平台四篇不再适用 |
| 威胁模型 v0 | 452 行 | **重写为 v1** | §4.1 |
| 产品开发计划 | 1,008 行 | **被本目录取代** | — |
| `skills/andromeda-os-engineering` | — | 重写 | 边界、门禁、已知故障防线都变了 |
| `ci.yml` | — | 保留 | 去掉 Windows 与桌面相关步骤 |
| `os-e2e.yml` | — | 替换 | 改为足迹门与 agent 任务验收 |

按 Rust 代码行数算，保留并演进的五个控制面 crate 占 71%（11,689 行），归档或拆分的两个占 29%（4,772 行）。

## 9. 评审结论

| 维度 | 评级 | 一句话 |
|---|---|---|
| 控制面契约与实现 | **A−** | 是全仓最值得保留的资产，也正好是新定位需要的信任内核的种子 |
| 旧产品定位的可延续性 | **不延续** | 五条第一性目标只有两条存活，产品定义需重写 |
| 对定位 A（轻量） | **不满足** | 基座与交付形态都要换 |
| 对定位 B、C（AI 原生、动态） | **地基有，楼没盖** | harness 由 LISA 提供；Andromeda 要补执行器、身份、密钥、可回滚的自修改 |
| 对定位 D、E（模型 key、LISA） | **可行，路径清楚** | LISA 已覆盖 provider；关键是把 key 从 LISA 里拿出来 |
| 对定位 F 与四个平台 | **工作量大，风险递增** | Linux < macOS App < Unix < Android |
| 最大设计风险 | — | “对话改一切”与“模型不持权”的调和（§4.3），以及提示注入导致的持久化自修改 |
| 最大执行风险 | — | 四个平台加 DMG 同时铺开。必须严格分期，Linux CLI 版先行 |
