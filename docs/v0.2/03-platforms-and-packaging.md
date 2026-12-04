# 03 · 平台版本与打包

> 状态：提案。涉及决策 D3–D6、D8（见 [README](./README.md#需要你确认的决策)）。
> 架构见 [02](./02-target-architecture.md)，分期见 [04](./04-roadmap.md)。
>
> 本文里关于第三方平台行为的陈述（macOS 虚拟化 API、Android 的执行与后台限制、各 BSD 的软件包情况）
> 来自我已有的知识，没有在本次工作中逐项实测，实施前需按当时的官方文档核对。

## 1. 一个 userland，四种封装

所有版本共用同一个 **Andromeda Base**：信任内核（Rust）、LISA（Node）、脚手架与能力仓、CLI 与 Console。
差异只在平台适配层：谁启动它、用什么做沙箱、密钥放哪、图形怎么显示。

| | Linux 版 | Unix 版 | Android 版 | macOS App |
|---|---|---|---|---|
| 定位 | **主力**：agent 边缘机 | 类 Unix 宿主上的可移植 userland | 手机与 Android 云机 | 在 Mac 上运行 Linux 版的宿主应用 |
| 是否带内核 | 容器形态不带；VM 形态带 | 不带，用宿主的 | 不带 | guest 带（即 Linux 版 VM 镜像） |
| 交付物 | OCI 镜像、VM 磁盘镜像 | 软件包、jail 模板、VM 镜像 | APK | DMG |
| 谁启动 andromedad | 容器入口进程或 systemd | rc.d | 应用的前台服务 | 应用启动 guest，guest 内同 Linux |
| 进程级沙箱 | UID + Landlock + seccomp（+ namespace） | UID + jail（+ Capsicum） | 仅应用沙箱 | guest 内同 Linux |
| VM 边界 | 外层容器或 VM | 可选 bhyve | 无 | 有（Virtualization.framework） |
| 三主体分离 | 有 | 有 | **无**（单 UID，降级姿态） | 有 |
| 密钥存储 | 状态卷内受限文件 | 同左 | Android Keystore | 宿主 Keychain |
| GUI | Desktop Lite，远程查看 | Desktop Lite 或 X11 备选 | 原生应用内的终端与 Console | guest 的 Desktop Lite 显示在独立桌面 |
| 纯 CLI | 有 | 有 | 有（终端视图） | 有（无窗口模式 + 命令行） |
| v0.2.0 等级 | 主力 | 实验，目标升到支持 | 实验 | 支持（Apple Silicon） |
| 架构 | amd64、arm64 | amd64（arm64 实验） | arm64 | arm64（Intel 实验） |

等级含义：**主力** = 全部验收门在 CI 里强制；**支持** = 核心验收门强制，发布物有签名；
**实验** = 能构建、能跑通基本流程，隔离姿态如实报告，不承诺稳定。

## 2. Linux 版

### 2.1 三种形态

| 形态 | 用途 | v0.2 |
|---|---|---|
| **OCI 容器镜像** | 定位 A 的主场景：放进 agent 平台的边缘容器、Kubernetes、各类按需容器服务 | 主力 |
| **VM 磁盘镜像**（raw、qcow2，另出适合 microVM 的 内核 + rootfs） | 云主机、microVM 平台、macOS App 的 guest | 支持 |
| 裸机安装 ISO | 实体机 | **不做**（v0.1 的 ISO 流水线归档） |

容器形态和 VM 形态用**同一份 rootfs 内容**构建，区别只是 VM 形态多了内核和 init。

### 2.2 基座选型（D6）

选型标准按新定位重排：agent 工具链兼容性第一，体积与内存第二，现有资产复用第三。

| 候选 | agent 工具链兼容 | 体积与内存 | 容器形态 | arm64 | 现有资产复用 | 结论 |
|---|---|---|---|---|---|---|
| **Debian 稳定版（最小化）** | 最好：glibc + apt 是 agent 沙箱的事实标准，模型默认就会写 `apt-get install`；LISA 自己的云镜像就基于 Debian 系的 `node:22-slim` | 小 | 自然 | 一等 | 只能复用测试脚手架，bootc 流水线用不上 | **推荐** |
| Fedora / CentOS Stream bootc 最小化（现基座去掉桌面） | 好：glibc，但包管理是 dnf | 偏大 | 别扭：bootc 镜像是“宿主镜像”，不是应用容器 | 有 | 最高：安装、更新、回滚验收可延续 | 保守备选 |
| Alpine | **差**：musl 对预编译的 Node 原生模块、Python wheel、浏览器自动化支持不完整 | 最小 | 自然 | 一等 | 低 | 不选 |
| Ubuntu 最小化 | 好 | 小 | 自然 | 一等 | 低 | 不选：再分发修改版镜像有商标与政策负担，Debian 更干净 |
| NixOS | 中：非标准目录布局会让预编译二进制和 agent 的安装习惯频繁失败 | 偏大 | 可 | 有 | 低 | 观察：它的“代际”理念已被能力仓吸收 |

推荐 Debian 的代价是放弃 bootc 的原地原子更新。这个代价在新定位下可以接受：
边缘机是可丢弃的，更新就是换镜像、保留状态卷（§2.5）；用户在意的“改了能退”由能力仓的代际提供，
它管的是能力而不是操作系统软件包。

### 2.3 镜像内容

| 层 | `cli` 镜像 | `gui` 镜像额外增加 |
|---|---|---|
| 基础 | 最小化 Debian、CA 证书、git、常用构建与网络工具 | — |
| 运行时 | Node 24 LTS（官方构建，固定校验和）；LISA 精简包（固定版本） | — |
| Andromeda | `andromedad`、`andromeda` CLI、LISA 插件、默认脚手架 | Console 应用 |
| 显示 | 无 | 合成器、远程查看服务、终端、面板、文件管理、字体 |
| 不预装 | 浏览器、办公、语言工具链等，由 agent 按需安装 | 同左 |

账户与目录：三个系统账户 `andromeda`、`lisa`、`agent`；状态卷挂在 `/var/lib/andromeda`
（含 `ANDROMEDA_HOME` 与 `LISA_HOME`）；工作区 `/workspace` 属 `agent`。
**镜像本身无状态**，所有需要保留的东西都在状态卷。

容器入口是一个极小的 init：回收僵尸进程、转发信号、准备账户与目录、启动 `andromedad`，
之后的进程监督全部由 `andromedad` 负责。VM 形态里由 systemd 启动 `andromedad`（沿用 v0.1 那份加固过的单元），
但被监督的子进程模型与容器里完全一致。这样监督逻辑只有一套，也能原样搬到 BSD 和 Android。

### 2.4 显示栈选型：M0 要测的对比项

[02 §9.3](./02-target-architecture.md) 推荐 wlroots 系合成器，备选 X11 虚拟显示。两者都要在 2 核 6 GB 环境里实测后定案：

| 对比项 | 候选 A：wlroots 合成器 + 配套 VNC（候选实现：labwc、wayvnc） | 候选 B：X11 虚拟显示服务 + 极简窗口管理器 |
|---|---|---|
| 空闲内存、远程查看时的 CPU | 待测 | 待测 |
| 在受限容器内启动（无 seat、无 DRM） | 需验证无头后端 | 一个进程即可，最简单 |
| 在 VM 的虚拟显卡上运行（含 macOS App 的 guest） | KMS 后端 + 软件渲染 | 需要完整 X 服务器 |
| FreeBSD 上的软件包可用性 | 需核对 | 普遍可用 |
| agent 的截图与输入注入 | 经合成器协议 | 工具最成熟 |
| 长期方向 | 主流方向 | 维护模式 |

据公开资料，候选 A 这类合成器已有在低配 ARM 设备上作为默认桌面的先例，这是推荐它的原因之一；
但在本项目的约束下是否更优，以实测为准。

### 2.5 更新模型

| 对象 | 机制 |
|---|---|
| 操作系统与 Andromeda 版本 | **换镜像，保留状态卷。** 容器：拉新镜像重启。VM：换系统盘，状态盘不动。启动时信任内核检查状态卷的 schema 版本并迁移，失败则拒绝启动并保留原状 |
| 能力（工具、技能、配置等） | 能力仓代际，可在线回滚 |
| LISA 版本 | 随镜像固定；升级 LISA 等于升级镜像 |
| agent 自己装的软件包 | 记在 `packages.toml`，换镜像后由信任内核按声明重装 |

VM 形态的原地 A/B 更新不在 v0.2 范围内，留作后续。

### 2.6 架构

amd64 与 arm64 同等对待，所有镜像都出多架构清单。arm64 在 v0.1 是缺口（[01 §5](./01-design-and-tech-review.md) T2），
在 v0.2 是前提：macOS App 和 Android 都只能用 arm64。

## 3. Unix 版（D4）

### 3.1 定义

“Unix 版”有两种可能的含义，我按第一种设计：

- **推荐：可移植的 POSIX userland。** Andromeda Base 作为软件包安装到已有的类 Unix 宿主上，不带内核，
  以 **FreeBSD 为参考平台**。交付物是软件包，外加一个预装好的 jail 模板和 VM 镜像方便试用。
- 备选：基于 FreeBSD 的完整系统镜像，作为与 Linux 版并列的另一个“OS”。工作量更大，
  而且多出来的部分（一份 FreeBSD 发行定制）与 Andromeda 的差异化无关。

### 3.2 FreeBSD 适配要点

| 部件 | 做法 |
|---|---|
| 启动 | rc.d 脚本启动 `andromedad`，其余由它监督 |
| 进程级沙箱 | 每个工具沙箱一个 jail，加独立 UID 与资源限额；内核自己的辅助进程用 Capsicum 降权 |
| VM 边界 | 宿主支持时可用 bhyve，作为 L2 的满足方式 |
| 出网控制 | jail 的网络栈隔离加防火墙规则 |
| 环境探测 | 是否在 jail 或 VM 内、资源限额、可用的隔离手段 |
| LISA | 使用 ports 里的 Node；LISA 需要在 FreeBSD 上过一遍 CI（上游改动 L7） |
| GUI | 与 Linux 版同一选型；若候选 A 的软件包不可用，退到候选 B |
| Rust | 以 amd64 为主；arm64 标为实验 |

### 3.3 其他类 Unix

- **OpenBSD、NetBSD、illumos**：社区等级。代码不故意阻碍，但不进 CI，不出发布物。
  OpenBSD 的 `pledge` / `unveil` 很适合做执行器后端，可以作为后续方向。
- **macOS 作为 Unix 宿主**（不经 VM 直接安装 userland）：v0.2 不提供。那样 agent 会直接在用户的 Mac 上运行，
  属于 `personal` 姿态且没有 VM 边界，与 [02 §8.2](./02-target-architecture.md) 的规则冲突。Mac 用户走 §5 的应用。

## 4. Android 版（D5）

### 4.1 形态

| 阶段 | 形态 | 目的 |
|---|---|---|
| **A1** | 在已有的 Android 终端环境里安装运行（Rust 二进制面向 bionic 构建，Node 用该环境的现成包），仅 CLI | 最快验证“LISA + 信任内核能否在 Android 上跑起来”，并摸清限制 |
| **A2** | 独立 APK：原生外壳（终端视图、Console 的 WebView、原生审批对话框、Keystore 密钥录入）+ 随包的 userland | v0.2.0 的交付物 |
| A3 | 借助 Android 虚拟化框架直接运行 Linux 版 arm64 VM 镜像 | **观察项**：能带来真正的 VM 边界，但第三方应用能否使用取决于设备与系统版本 |

不做基于 AOSP 的定制系统。A2 的同一个 APK 既面向实体手机，也面向容器化或虚拟化的 Android 云机，
CI 也用后者来跑。

### 4.2 平台约束与对策

| 约束 | 影响 | 对策 |
|---|---|---|
| 新版 Android 不允许执行应用可写目录里的二进制 | 不能下载工具后直接运行 | 自带的二进制随安装包放进原生库目录；agent 动态安装的工具通过解释器或 proot 运行 |
| 后台执行限制，以及系统会回收应用派生的过多子进程 | 长任务、多子进程任务被杀 | 前台服务加常驻通知；限制并发子进程数；在文档中写明 |
| 一个应用一个 UID | 做不到三主体分离 | 以**降级姿态**运行并如实报告：key 存 Keystore，只由应用进程内的网关使用；默认拒绝 L2；审批只走原生对话框 |
| 没有非特权 user namespace | 没有进程级强沙箱 | proot 只提供文件视图，不当作安全边界 |
| 应用商店对“执行下载代码”类应用的政策 | 上架受限 | 先直接分发 APK，不承诺商店上架 |
| LISA 需要 Node ≥ 22.19 的 bionic 构建 | 运行时来源不确定 | A1 用现成包验证；A2 自行构建并固定版本；纳入 LISA 上游 CI |

Android 是四个平台里约束最多、姿态最弱的一个，因此排在最后、标为实验。
A1 的结论决定 A2 是否值得在 v0.2.0 内交付，这是一个明确的检查点（见 [04](./04-roadmap.md) M4）。

## 5. macOS App 与 DMG（D8）

### 5.1 形态

`Andromeda.app` 是一个原生宿主应用，用 Apple 的 Virtualization.framework 启动一台 **Linux 版 arm64 guest**，
默认规格 2 vCPU、6 GB 内存，与边缘机的最低规格一致。

选择 VM 而不是把 userland 直接装在 macOS 上，原因有三：

1. **安全**：VM 是 agent 与用户 Mac 之间的硬边界，agent 碰不到宿主文件系统，除非用户显式共享目录。
2. **一致**：Mac 上运行的就是边缘机的同一个镜像，本地调好的东西到云上行为一致。
3. **省事**：不需要为 macOS 再做一套沙箱后端、软件包和图形外壳。

### 5.2 “启动后自动使用一个新的桌面来承载”

实现方式：应用启动后把主窗口切到 **macOS 原生全屏**。系统会为全屏窗口创建一个独立的 Space，
Andromeda 的桌面占满它，用户用触控板手势或 Mission Control 在 macOS 与 Andromeda 之间切换。
观感上就是多了一个专属桌面。

需要说明的限制：macOS **没有公开 API** 可以创建一个普通的桌面 Space，或把窗口指定到某个 Space。
原生全屏是唯一受支持、可签名公证、不会因系统升级失效的做法；不使用私有的 Spaces 接口。

| 行为 | 设计 |
|---|---|
| 启动 | 默认进入全屏独立桌面；可在设置里改为窗口模式 |
| 分辨率 | 随窗口与显示器变化自动调整 guest 分辨率 |
| 键盘 | 全屏时把系统快捷键交给 guest，保留一个固定的退出组合键 |
| 无窗口模式 | 只在菜单栏驻留，不显示桌面；通过随应用安装的 `andromeda` 命令行使用（定位 F 的纯 CLI 形态） |
| 退出全屏 | 回到普通窗口，guest 继续运行 |

### 5.3 宿主与 guest 的边界

| 通道 | 用途 | 说明 |
|---|---|---|
| 虚拟显卡 | 显示 guest 的 Desktop Lite | guest 侧软件渲染，不依赖 3D 加速 |
| 控制通道（虚拟套接字） | 审批请求、密钥注入、健康检查、紧急停止 | 不经过网络 |
| 共享目录 | 用户显式选择的宿主目录 | 每个共享目录对应一条 capability；一旦有共享目录，姿态变为 `personal` |
| 网络 | NAT | guest 内的出网控制照常生效 |
| 剪贴板 | 可选 | 默认关闭 |
| x86-64 二进制兼容 | 可选，经 Rosetta | 默认关闭 |

**审批和密钥录入用宿主的原生界面**，在 VM 之外。agent 能操作 guest 里的整个桌面，
但碰不到宿主的对话框，这正好满足 [02 §8.4](./02-target-architecture.md) 的带外确认要求。
模型 key 存在宿主 Keychain，启动 guest 时经控制通道交给 guest 内的密钥代理，不写入 guest 磁盘。

### 5.4 磁盘布局与更新

| 盘 | 内容 | 更新时 |
|---|---|---|
| 系统盘（只读基础镜像，随应用分发） | Linux 版 `gui` 镜像 | 随应用版本整体替换 |
| 状态盘（稀疏文件，位于用户的应用支持目录） | 状态卷与工作区 | 保留 |

应用自身的更新走常规的应用内更新机制；新版本带新的系统盘，状态盘原样挂上。

### 5.5 构建、签名、公证、DMG

```text
构建 guest 镜像（arm64）─► 构建 Andromeda.app ─► 签名（Developer ID、hardened runtime、虚拟化 entitlement）
        ─► 制作 DMG（应用 + “应用程序”文件夹快捷方式）─► 公证并装订 ─► 发布 Andromeda-<版本>-arm64.dmg
```

- 虚拟化能力需要带 `com.apple.security.virtualization` entitlement 的签名。
- **对外分发需要 Apple Developer 账号**（Developer ID 证书与公证凭据）。没有的话只能出未公证的 DMG，
  用户需要手动绕过 Gatekeeper。这是只有你能提供的前置条件。
- LISA 已经有 Mac 应用的构建与 DMG 脚本（`packaging/mac-client/`），签名与打包流程可以借鉴。
- 托管的 macOS CI 机器通常不支持嵌套虚拟化，所以“启动 guest”的端到端测试需要自托管 Mac 或发布前手工执行；
  托管 CI 负责构建、签名、公证。
- 体积目标：DMG ≤ 1 GB（目标值，取决于 `gui` 镜像的实测体积）。

### 5.6 系统要求

- Apple Silicon 为支持等级；Intel Mac 可用 amd64 guest，标为实验。
- 最低 macOS 版本暂定 14，实施时按所用虚拟化 API 的可用版本核定。

## 6. 发布物与等级

| 发布物 | 命名 | 架构 | 等级 |
|---|---|---|---|
| 容器镜像（CLI） | `andromeda:<版本>-cli` | amd64、arm64 | 主力 |
| 容器镜像（GUI） | `andromeda:<版本>-gui` | amd64、arm64 | 主力 |
| VM 镜像 | `andromeda-<版本>-<架构>.qcow2`、`.raw`，以及内核 + rootfs | amd64、arm64 | 支持 |
| macOS App | `Andromeda-<版本>-arm64.dmg` | arm64 | 支持 |
| FreeBSD 软件包、jail 模板、VM 镜像 | `andromeda-<版本>.pkg` 等 | amd64 | 实验 |
| Android | `andromeda-<版本>-arm64.apk` | arm64 | 实验 |
| CLI 单独的二进制 | 沿用现有发布流水线 | Linux amd64/arm64、macOS arm64 | 支持 |

每个发布物附带校验和、SBOM 与签名。镜像里包含 GPL 等许可的第三方组件时，按各自许可履行源码提供义务；
Andromeda 自身保持 Apache-2.0，LISA 为 MIT，两者兼容。

**Windows**：v0.1 发布过 Windows 版 CLI，用途是迁移扫描和硬件探测，这两项都已归档。
v0.2 不再发布 Windows 二进制；Windows 用户通过 WSL2 或容器使用 Linux 版。

## 7. CI 矩阵

| 平台 | 构建 | 自动验收 | 备注 |
|---|---|---|---|
| Linux amd64、arm64 | 托管 runner | 全部验收门，含 2 CPU / 6 GiB 约束下的足迹门与 agent 任务 | 模型调用用本地模拟的上游，不依赖真实 key |
| Linux VM 形态 | 托管 runner | 用 QEMU 启动并跑同一套验收 | 复用 v0.1 的 `lib/qemu.sh`、marker 校验 |
| macOS App | 托管 runner | 构建、签名、公证 | guest 启动测试需自托管 Mac 或手工 |
| FreeBSD | 在 Linux runner 里起 FreeBSD VM | CLI 验收子集 | — |
| Android | 托管 runner 上的模拟器或容器化 Android | A1、A2 的基本流程 | — |

真实服务商的联通性测试（每家一次流式对话加一次工具调用）不放在每次提交的 CI 里，
而是作为手动触发或定时的工作流，使用仓库机密里的测试 key。
