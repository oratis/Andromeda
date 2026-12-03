# T14 · macOS 应用与 DMG（`apps/macos`）

> 所属：技术模块。里程碑：M3 实现，M5 发布。
> 先读：[00 共享约定](./00-conventions.md)、[T04 守护进程](./T04-daemon.md)（§4.4 主体识别、§4.8 确认代理、§4.10 宿主通道）、
> [T13 图形桌面与 Console](./T13-desktop-console.md)、[平台与打包 §5](../03-platforms-and-packaging.md)、[目标架构 §8.4](../02-target-architecture.md)。
>
> 本文所有关于 Virtualization.framework、AppKit、Keychain、LocalAuthentication 的 API 名称、行为与最低系统版本的陈述均为**待核实**，
> 实施前逐项对照 Apple 当时的官方文档。

## 1. 目的与范围

`Andromeda.app` 是 `host` 主体（[00 §2.1](./00-conventions.md)）：用 Virtualization.framework 运行 Linux 版 arm64 的 `gui` guest，
启动即进入原生全屏、由系统给它一个独立的 Space；在 VM 之外提供人控面——原生审批、Keychain 里的模型 key、共享目录授权、紧急停止。

本文负责：应用架构；VM 配置；启动、窗口与全屏状态机；无窗口模式与宿主命令行；宿主↔guest 控制协议（vsock 7790）的宿主侧与协议本身；
密钥注入；共享目录；原生审批；首次运行、更新、日志诊断；签名、公证与 DMG 流水线；测试。

不负责：guest 镜像（T12）；guest 内的桌面（T13）；守护进程侧 vsock 监听的实现（T04-14，按本文 §4.8 的协议）；审批对象的线上格式（F04）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T12 | macOS 用的 arm64 guest：内核、initrd、只读基础镜像、内核参数、首启格式化状态盘、挂载共享目录、串口救援登录 |
| 依赖 | T04 | vsock 监听、`Host` 主体、握手（§4.8）；端点表 |
| 依赖 | T05 | 仅内存的密钥存储模式；`PUT /v2/secrets/{name}` 的请求体 |
| 依赖 | T07 | 依据共享目录判定 `personal` 姿态 |
| 依赖 | T10 | macOS arm64 构建的 `andromeda` CLI（经 `ANDROMEDA_SOCKET` 指向宿主代理） |
| 依赖 | T13 | guest 桌面在 virtio-gpu 上运行、随窗口改分辨率 |
| 依赖 | F04 | `GET /v2/approvals/{id}` 与 `decide` 的请求、响应体 |
| 被依赖 | T17、F08 | DMG 发布流水线；G-P2、G-S2 |

## 3. 现状

Andromeda 仓库没有 `apps/` 目录。可借鉴的是 LISA 的 Mac 应用（调研结论，逐文件读过，未运行）：

| LISA 文件 | 做法 | 本文的取舍 |
|---|---|---|
| `packaging/mac-client/Package.swift` | 纯 SwiftPM；无 AppKit 的逻辑放独立 target（`LisaSetup`）用 `swift test` 测；`-warnings-as-errors` | 照搬结构 |
| `packaging/mac-client/build.sh` | 不用 Xcode 工程，脚本组装 `.app`、生成 `.icns`、写版本号、临时签名 | 照搬 |
| `scripts/build-mac-apps.sh` | 由内向外签名（嵌入的 Mach-O 先签，再签外层）；`apps` 与 `dmg` 两阶段，保证包内应用先装订公证票据；`hdiutil create -format UDZO -fs HFS+`；对 DMG 签名 | 照搬，增加 guest 镜像与 CLI |
| `.github/workflows/release-mac-apps.yml` | 临时钥匙串导入 Developer ID 证书；`notarytool submit --wait`；`stapler staple` 与 `validate` 对 app 与 DMG 各做一次 | 照搬 |
| `packaging/mac-client/Resources/Entitlements.plist` | hardened runtime；JIT 等权限因内嵌 WKWebView 与 Node 而需要 | 本应用不内嵌 WebView 与 JIT，只需虚拟化权限 |
| `packaging/mac-client/Sources/Lisa/Updater.swift` | 只发现新版本并打开下载，有意不做原地自动更新 | 照搬思路（§4.13） |
| `packaging/mac-client/Sources/Lisa/BackendController.swift` | 启动失败时取后端自己日志里的最后一行给用户看 | 同样处理 guest 串口日志 |

## 4. 设计

### 4.1 应用包与源码布局

```text
Andromeda.app/Contents/
├── Info.plist                      LSMinimumSystemVersion = 14.0（待核实，§4.3）
├── MacOS/
│   ├── Andromeda                   主程序（AppKit）
│   ├── andromeda-host              宿主小工具（Swift）：状态、启停、串口终端
│   └── andromeda-cli               T10 的 Rust CLI，macOS arm64
├── Resources/
│   ├── bin/andromeda               shell 包装脚本（§4.7）
│   ├── guest/                      T12 产物，原样放入
│   │   ├── Image                   arm64 内核（VZLinuxBootLoader 要求未压缩，待核实）
│   │   ├── initrd.img
│   │   ├── base.img                只读基础镜像（§4.4）
│   │   ├── cmdline.txt             内核参数
│   │   └── SHA256SUMS
│   └── AppIcon.icns、*.lproj
└── _CodeSignature/
```

```text
apps/macos/
├── Package.swift                   platforms: [.macOS(.v14)]
├── Sources/
│   ├── AndromedaCore/              纯逻辑：无 AppKit、无 Virtualization，swift test 直接跑
│   ├── AndromedaVM/                Virtualization.framework 封装
│   ├── AndromedaHost/              控制通道、密钥、审批、共享、CLI 代理、诊断
│   ├── Andromeda/                  AppKit 可执行目标
│   └── AndromedaHostTool/          andromeda-host 可执行目标
├── Tests/AndromedaCoreTests/、Tests/AndromedaHostTests/
├── UITests/                        XcodeGen 的 project.yml + XCUITest（引用同一个包）
├── Resources/                      Info.plist、Andromeda.entitlements、图标、本地化
├── scripts/                        build.sh、sign.sh、notarize.sh、make-dmg.sh
└── tests/e2e/                      自托管 Mac 上的启动测试脚本
```

### 4.2 模块与关键类型

| 模块 | 类型 | 职责 |
|---|---|---|
| Core | `VMSpec` | 值类型：CPU、内存、磁盘、共享、显示、可选设备；`clamped(to: HostCapabilities)` |
| Core | `LaunchMachine`、`WindowMachine` | §4.5、§4.6 的状态机，纯函数 `reduce(state, event) -> (state, [Effect])` |
| Core | `ChannelHandshake` | §4.8.2 的报文生成、解析与 HMAC（CryptoKit） |
| Core | `HTTP1Codec` | 请求编码；响应解析（`Content-Length`、`chunked`）；头与体的大小上限 |
| Core | `ControlDTO` | `Health`、`Whoami`、`Posture`、`ApprovalSummary`、`ApprovalDetail`、`DecideRequest`、`SecretList`、`ServiceStatus`、`StopState` |
| Core | `Settings` | §5 的 `settings.json`，含版本迁移 |
| Core | `ProxyRules` | §4.7 中宿主 CLI 代理的拦截判定 |
| Core | `UpdatePlan` | 版本比较、更新前克隆的保留与降级判定 |
| VM | `VMConfigurationBuilder` | `VMSpec` → `VZVirtualMachineConfiguration`，并 `validate()` |
| VM | `VMController` | 持有 `VZVirtualMachine`（主队列）；启动、`requestStop`、`stop`；把代理回调转成 `LaunchMachine` 事件 |
| VM | `VsockConnector` | 经 `VZVirtioSocketDevice` 连 guest 7790，得到文件描述符 |
| VM | `SerialConsole` | 串口的读写管道；写日志；桥接到救援终端与 `console.sock` |
| VM | `DiskManager` | 状态盘创建与扩容、更新前克隆、基础镜像校验（或解包） |
| VM | `PlatformIdentity` | 机器标识与 MAC 地址的生成与持久化 |
| Host | `ControlClient`（actor） | 每条连接先握手再走 HTTP；GET 可重试；超时 |
| Host | `PairingStore` | Keychain 里的通道密钥；配对待定标记 |
| Host | `SecretsBroker` | Keychain 中模型 key 的增删；启动注入；guest 重启后的补注入 |
| Host | `ApprovalCenter` | 轮询待确认事项、通知、排队弹出审批、回传决定 |
| Host | `ShareManager` | 共享目录列表、书签、名称校验、待重启标记 |
| Host | `CLIProxyServer` | 宿主 CLI 的 UNIX socket 代理 |
| Host | `Diagnostics` | 日志轮转与诊断包 |
| App | `AppDelegate`、`MainWindowController`、`FullScreenCoordinator`、`KeyboardRouter`、`MenuBarController`、`ApprovalSheetController`、`SettingsWindowController`、`FirstRunController`、`DiagnosticsWindowController`、`RescueConsoleWindow` | 界面；`KeyboardRouter` 在事件到达 VM 视图之前处理宿主快捷键 |

### 4.3 Virtualization.framework 配置

全部 API 名与版本**待核实**。最低系统版本取下表中必需项的最大值，暂定 macOS 14（[03 §5.6](../03-platforms-and-packaging.md)）。

| 项 | 计划使用的 API | 取值 | 最低版本 |
|---|---|---|---|
| 平台 | `VZGenericPlatformConfiguration`，`machineIdentifier`（`VZGenericMachineIdentifier`） | 首次生成，持久化到 `vm/platform.json` | 12 / 13 |
| 引导 | `VZLinuxBootLoader(kernelURL:)`，`initialRamdiskURL`，`commandLine` | 包内 `Image`、`initrd.img`；`cmdline.txt` 后追加 `andromeda.platform=macos` | 11 |
| CPU | `cpuCount` | 默认 2；可设 2 至物理核数 − 1；再夹到 `minimumAllowedCPUCount`…`maximumAllowedCPUCount` | 11 |
| 内存 | `memorySize` | 默认 6 GiB；可设 4 GiB 至物理内存 − 4 GiB；低于 6 GiB 时提示低于规格 | 11 |
| 系统盘 | `VZVirtioBlockDeviceConfiguration` + `VZDiskImageStorageDeviceAttachment(url:readOnly:cachingMode:synchronizationMode:)` | `base.img`，`readOnly: true` | 11 / 12 |
| 状态盘 | 同上 | `vm/state.img`，`readOnly: false`，同步模式取完整同步 | 11 / 12 |
| 共享目录 | `VZVirtioFileSystemDeviceConfiguration(tag: "andromeda-shares")`，`share = VZMultipleDirectoryShare` | 仅在有共享时添加（§4.10） | 12 |
| Rosetta | `VZVirtioFileSystemDeviceConfiguration(tag: "rosetta")`，`VZLinuxRosettaDirectoryShare`；`availability`、`installRosetta` | 默认关；开启后 guest 侧注册 binfmt（T12） | 13 |
| 网络 | `VZVirtioNetworkDeviceConfiguration` + `VZNATNetworkDeviceAttachment`，`macAddress` | NAT；MAC 持久化；不做端口转发 | 11 |
| 显示 | `VZVirtioGraphicsDeviceConfiguration` + `VZVirtioGraphicsScanoutConfiguration(widthInPixels:heightInPixels:)` | 初始尺寸由所在屏幕计算（§4.6） | 13 |
| 视图 | `VZVirtualMachineView`：`capturesSystemKeys`、`automaticallyReconfiguresDisplay` | §4.6 | 12 / 14 |
| 控制通道 | `VZVirtioSocketDeviceConfiguration`；运行时 `VZVirtioSocketDevice.connect(toPort:completionHandler:)` | 宿主主动连 guest 端口 7790 | 11 |
| 熵 | `VZVirtioEntropyDeviceConfiguration` | 开 | 11 |
| 内存气球 | `VZVirtioTraditionalMemoryBalloonDeviceConfiguration`；运行时 `targetVirtualMachineMemorySize` | 设备开；v0.2 不主动回收（§9） | 11 |
| 键盘 | `VZUSBKeyboardConfiguration` | — | 12 |
| 指针 | `VZUSBScreenCoordinatePointingDeviceConfiguration` | 绝对坐标，免捕获鼠标 | 12 |
| 串口 | `VZVirtioConsoleDeviceSerialPortConfiguration` + `VZFileHandleSerialPortAttachment` | guest 的 `hvc0`：日志与救援终端 | 11 |
| 剪贴板 | `VZVirtioConsoleDeviceConfiguration`，端口名取 `VZSpiceAgentPortAttachment.spiceAgentPortName`，`VZSpiceAgentPortAttachment.sharesClipboard` | 默认关；guest 需 `spice-vdagent`，其在 Wayland 下是否可用待核实 | 13 |
| 嵌套虚拟化 | `VZGenericPlatformConfiguration.isNestedVirtualizationEnabled` | 关 | 15，且限部分芯片 |
| 声音、USB 直通、桥接网络 | 不配置（桥接需要受限权限） | — | — |
| 保存与恢复状态 | `saveMachineStateTo` / `restoreMachineStateFrom` | v0.2 不用 | 14 |

选直接引导内核（`VZLinuxBootLoader`）而不是 EFI 引导的理由：内核参数由宿主决定、guest 改不了，可用来选择 macOS 的部署配置；
不需要维护 EFI 变量库；T12 本来就产出“内核 + rootfs”（[03 §2.1](../03-platforms-and-packaging.md)）。
启动前调用 `VZVirtualMachine.isSupported` 与 `configuration.validate()`，失败信息原样进入诊断。

### 4.4 宿主侧目录与磁盘

```text
~/Library/Application Support/Andromeda/        0700
├── settings.json                               §5，非机密
├── vm/
│   ├── state.img                               状态盘，稀疏 raw，保留
│   ├── state.img.pre-<版本>                     更新前的 APFS 克隆，只保留最近一份
│   ├── platform.json                           机器标识、MAC 地址（base64）
│   ├── pairing-pending                         存在 = 状态盘新建、尚未配对
│   ├── last-version                            上次成功启动的应用版本
│   └── base-cache/<版本>/base.img               仅在退路方案下存在
└── run/                                        0700
    ├── andromedad.sock                         宿主 CLI 代理，0600
    └── console.sock                            串口救援终端桥，0600
~/Library/Logs/Andromeda/                        app.log、guest-console.log、control.log
```

| 盘 | 设计 |
|---|---|
| 系统盘 | **首选**：T12 提供只读的压缩文件系统镜像（erofs，次选 squashfs），宿主以只读方式直接挂载包内文件，不解包。**退路**：T12 只能给 raw ext4 时，包内放压缩件，首次运行解到 `base-cache/<版本>/`（写成稀疏文件）并校验 `SHA256SUMS` |
| 状态盘 | `FileHandle` 截断扩展出稀疏文件，默认逻辑大小 64 GiB（设置可改，只增不减）。guest 首启发现无文件系统即格式化并加标签，扩容后自动 `resize2fs`（T12）。挂到 `/var/lib/andromeda`，工作区随之在内 |
| 校验 | 每个应用版本第一次启动时校验 `guest/` 的 `SHA256SUMS`，结果按文件的 inode 与修改时间缓存；包签名已封装这些资源，此步防的是签名之后被替换 |
| 空间 | 启动前检查状态盘所在卷的剩余空间 ≥ 10 GiB（设计值），不足时提示而不启动 |

### 4.5 启动流程状态机（VM 生命周期）

```text
Launch ─► Preflight ──失败──► PreflightFailed
              │ 通过
              ▼
          Preparing ──首次运行──► FirstRunSetup（§4.12）──┐
              │ 否                                       │
              ▼◄─────────────────────────────────────────┘
          Starting ──VZ start 失败──► StartFailed
              │ 成功
              ▼
          Booting：每 500 ms 连一次 7790 并握手 ──60 s 无应答──► BootTimeout
              │ PAIRED 且证明通过        │ UNPAIRED 且有 pairing-pending ─► Pairing ─┐
              │                         │ UNPAIRED 无标记，或证明不符 ─► ChannelAuthFailed
              ▼◄──────────────────────────────────────────────────────────────────┘
          Provisioning：whoami 自检、注入密钥（§4.9）
              │ 完成（个别失败也继续，显示横幅）
              ▼
          Running ──guestDidStop──► GuestStopped
              │    ──didStopWithError──► GuestCrashed
              │ 用户退出 / 为应用共享目录而重启
              ▼
          Stopping：requestStop，30 s 后 stop ──► Stopped
```

| 状态 | 用户看到 | 可做的事 |
|---|---|---|
| Preflight | 无（≤ 1 秒） | — |
| PreflightFailed | 原因：芯片或系统不支持、权限缺失、空间不足、镜像校验失败 | 查看诊断、退出 |
| FirstRunSetup | 首次运行窗口与进度 | 取消（删除半成品） |
| Booting | 窗口内原生遮罩“正在启动 Andromeda…”；30 秒后显示串口最后几行 | 打开救援终端 |
| BootTimeout、StartFailed、GuestCrashed | 错误页，附串口日志的最后一条错误（同 LISA `BackendController.swift` 的做法） | 重启、救援终端、导出诊断包 |
| ChannelAuthFailed | “guest 身份校验失败，未发送任何密钥” | 重新配对（需 Touch ID，§4.8.2）、诊断 |
| Running | 桌面；`GET /v2/services` 报 `desktop_display` 就绪前保留遮罩，最多 60 秒 | 全部 |
| GuestStopped | “Andromeda 已关机” | 启动、退出 |

Booting 阶段不显示 guest 帧缓冲里的内核滚屏，避免让用户在遮罩撤下前就对 guest 输入。

### 4.6 窗口、全屏与独立 Space

macOS 没有创建普通 Space 或把窗口指定到某个 Space 的公开 API；原生全屏是唯一受支持的做法，系统为全屏窗口建立独立 Space
（[03 §5.2](../03-platforms-and-packaging.md)）。不使用任何私有接口。

```text
              偏好 = fullscreen                       windowDidEnterFullScreen
 Launch ───────────────────────► EnteringFullScreen ────────────────────────► FullScreen
   │ 偏好 = windowed                  │ windowDidFailToEnterFullScreen          │ 切换快捷键
   ▼                                  ▼                                         ▼
 Windowed ◄────────────────────── Windowed ◄──── windowDidExitFullScreen ── ExitingFullScreen
   │ 关闭窗口（保持运行）或偏好 = headless
   ▼
 Hidden（只有菜单栏）──“显示桌面”──► 按偏好回到 Windowed 或 EnteringFullScreen
```

- 窗口 `collectionBehavior` 含 `.fullScreenPrimary`；`window(_:willUseFullScreenPresentationOptions:)` 返回全屏并自动隐藏菜单栏与程序坞。
- 进入全屏在 `Preparing` 时就做，让 Space 先出现，启动遮罩显示在其中。
- 进入失败（如用户关闭了相关系统设置）落到 Windowed，并在菜单栏提示一次。
- 多显示器：全屏发生在窗口所在的显示器；“显示器具有单独的空间”关闭时的行为待核实。
- 退出全屏 guest 继续运行（[03 §5.2](../03-platforms-and-packaging.md)）。

**分辨率与清晰度**：`automaticallyReconfiguresDisplay = true` 时视图尺寸变化会请求 guest 改分辨率（待核实；guest 侧见 T13-10）。
设置“清晰度”：标准（guest 像素数 = 视图的点数，默认，软件渲染负担小）与高清（guest 像素数 = 视图的物理像素，guest 输出缩放 2）。
如何让框架按点数而非像素请求尺寸待核实；做不到时，“标准”改为固定扫描输出尺寸 + 宿主缩放显示。两种模式的 CPU 代价在 M3 实测。

**键盘**：全屏时 `capturesSystemKeys = true`，⌘Tab、⌃← 等交给 guest；窗口模式默认不捕获。`KeyboardRouter` 用本地事件监视器
在事件到达 VM 视图之前截获宿主快捷键（捕获开启时监视器是否仍先于视图收到事件待核实，做不到则改用视图子类覆盖 `performKeyEquivalent`）：

| 快捷键（可在设置中修改） | 作用 |
|---|---|
| ⌃⌥⌘F | 全屏与窗口切换 |
| ⌃⌥⌘K | 开关“系统快捷键交给 guest” |
| ⌃⌥⌘A | 打开待确认列表 |
| ⌃⌥⌘⎋ | 紧急停止（弹出确认） |
| 三指或四指左右轻扫 | 系统的 Space 切换手势；捕获开启时是否仍生效待核实 |

### 4.7 无窗口模式与宿主命令行

**无窗口模式**：启动偏好为 `headless`，或关闭窗口且“关闭窗口后保持运行”为真时进入 Hidden：`NSApp.setActivationPolicy(.accessory)`，
只留菜单栏图标；guest 照常运行（guest 内桌面也照常运行，见 §9）。可选“登录时启动”（`SMAppService.mainApp`，待核实）。

```text
[◉ Andromeda]
  运行中 · disposable · 第 18 代
  待确认（1）…                ⌃⌥⌘A
  ─────────────
  显示桌面
  紧急停止…                   ⌃⌥⌘⎋
  ─────────────
  设置…   诊断…
  安装命令行工具…
  ─────────────
  退出 Andromeda（关闭 guest）  ⌘Q
```

**宿主命令行**：`Resources/bin/andromeda` 是包装脚本，T10 的 Rust CLI 不改一行，经 `ANDROMEDA_SOCKET`（[00 §6](./00-conventions.md)）指到宿主代理：

```sh
#!/bin/sh
SELF="$0"                                   # 经 /usr/local/bin 的符号链接调用时先解析到包内
while [ -L "$SELF" ]; do
  L="$(readlink "$SELF")"; case "$L" in /*) SELF="$L" ;; *) SELF="$(dirname "$SELF")/$L" ;; esac
done
CONTENTS="$(cd "$(dirname "$SELF")/../.." && pwd)"
export ANDROMEDA_SOCKET="$HOME/Library/Application Support/Andromeda/run/andromedad.sock"
if [ "${1:-}" = "host" ]; then shift; exec "$CONTENTS/MacOS/andromeda-host" "$@"; fi
if [ ! -S "$ANDROMEDA_SOCKET" ]; then
  echo "Andromeda.app 未运行。运行 'open -a Andromeda' 或 'andromeda host start'。" >&2; exit 69
fi
exec "$CONTENTS/MacOS/andromeda-cli" "$@"
```

“安装命令行工具…”显示一条可复制的命令，不代用户提权：

```sh
sudo ln -sf /Applications/Andromeda.app/Contents/Resources/bin/andromeda /usr/local/bin/andromeda
```

`andromeda-host` 子命令：`status`（应用与 VM 状态）、`start [--headless]`（`open -b` 启动应用）、`stop`、`shell`（连 `console.sock`，
以原始模式接入 guest 串口上的 root 登录，即 guest 内的操作员，用于 `change`、`exec` 等宿主主体无权的操作与 `andromeda rescue`）、`logs`。

`CLIProxyServer`：监听 `run/andromedad.sock`（0600，目录 0700），`getpeereid` 必须等于当前用户，否则断开。把 HTTP/1.1 请求经 §4.8 的通道
转发给 guest，主体是 `host`。拦截规则：

| 请求 | 处理 |
|---|---|
| `PUT /v2/secrets/{name}` | 先写 Keychain，再转发；Keychain 写失败则返回 500，不转发 |
| `DELETE /v2/secrets/{name}` | 先删 Keychain，再转发 |
| `POST /v2/approvals/{id}/decide`，`decision` 为批准 | 取详情，弹出 §4.11 的原生审批（标注“来自命令行”）；人确认后才转发，否则返回 403 `forbidden`，`message` 写明“未在宿主界面确认” |
| 其余 | 原样转发；授权由 guest 的端点表决定 |

这样 `andromeda console`、`andromeda keys add` 在 Mac 上照常可用（G-F2），而批准始终经过宿主原生界面。

### 4.8 宿主↔guest 控制协议（vsock 7790）

#### 4.8.1 方向与识别

宿主主动连 guest 的 vsock 端口 7790（[T04 §4.10](./T04-daemon.md) 的 `host_channel.vsock_port`）。guest 的 `andromedad` 在启动序列第 12 步
（早于第 13 步拉起任何被管进程）开始监听，接受连接后：对端 CID 必须是宿主（`VMADDR_CID_HOST`，值 2），否则立即关闭；
握手（§4.8.2）通过后该连接按 `ListenerKind::Host` 识别为 `Host`（T04 §4.4 第 2 条），之后就是普通的 HTTP/1.1。

为什么还要握手：`agent` 若抢先绑定 7790 或经 vsock 回环冒充监听方，宿主会把密钥交给冒充者。主防线是 seccomp 禁止 `lisa`、`agent`
创建 `AF_VSOCK` 套接字（T06，T13 §10 第 10 条）；握手是第二道：只有读得到 `kernel/` 的进程才能给出正确的 HMAC。

#### 4.8.2 握手（HTTP 之前的一段 ASCII 行，每行 ≤ 256 字节，全程 5 秒超时）

```text
H→G  ANDROMEDA-HOST/1 <hn>\n                     hn = base64(32 字节随机数)
G→H  ANDROMEDA-GUEST/1 PAIRED <gn> <gmac>\n      gn = base64(32 字节随机数)
                                                 gmac = base64(HMAC-SHA256(K, "guest|" ‖ hn ‖ gn))
  或 ANDROMEDA-GUEST/1 UNPAIRED <gn>\n
H→G  PROOF <hmac>\n                              hmac = base64(HMAC-SHA256(K, "host|" ‖ gn ‖ hn))
  或 PAIR <base64(K)>\n                          仅当 guest 未配对且宿主存在 pairing-pending
G→H  OK\n   或   ERR <code>\n                    code ∈ bad_line | bad_proof | already_paired | not_host_cid
```

`‖` 指解码后的原始字节拼接。`K` 为 32 字节随机数：宿主存 Keychain，guest 存 `kernel/host_channel.key`（0600 `andromeda`，§10 第 2 条）。
guest 只在该文件不存在时接受 `PAIR`，原子创建后回 `OK`。

| 情况 | 处理 |
|---|---|
| 新建状态盘后的首启 | 宿主有 `pairing-pending` → 发 `PAIR` → 成功后删除标记 |
| guest 回 `UNPAIRED` 而宿主无标记（状态盘被换过或 guest 密钥丢失） | 进入 ChannelAuthFailed；用户在宿主点“重新配对”并通过 Touch ID 后才发 `PAIR` |
| 宿主 Keychain 丢了 `K` 而 guest 已配对 | guest 回 `already_paired`；需要在救援终端运行 `andromeda rescue` 的“重置宿主配对”（T10，§10 第 6 条）删除 guest 侧密钥 |
| `gmac` 不符 | ChannelAuthFailed，不发送任何请求；记 `control.log` |

握手放在 HTTP 之前而不是做成端点：识别发生在主体确定之前，做成端点就要在 [00 §4.3](./00-conventions.md) 里新增一条不需要主体的路由；
放在前面则端点表一项不改，T04 的 `identify` 也不变。

#### 4.8.3 HTTP 层

HTTP/1.1，`Host: andromeda`，JSON；响应必须带 `X-Andromeda-API-Version: 2`，否则视为版本不兼容并报错。长连接，最多 2 条（轮询一条、操作一条）。
GET 超时 10 秒、失败后指数退避重试 3 次；POST 超时 30 秒、**不自动重试**（`decide` 失败后先 `GET` 详情确认状态再决定）。
宿主只解析响应，未知字段忽略；请求体严格按 T04、T05、F04 的定义（guest 侧 `deny_unknown_fields`）。

| 用途 | 端点 | 时机 |
|---|---|---|
| 自检 | `GET /v2/whoami`，必须为 `host` | 每条连接首个请求 |
| 健康、紧急停止状态 | `GET /v2/health` | Running 后每 5 秒 |
| 姿态 | `GET /v2/posture` | Running 后一次，之后每 60 秒 |
| 遮罩撤除 | `GET /v2/services` | Booting 后每 2 秒，直到 `desktop_display` 就绪 |
| 待确认 | `GET /v2/approvals`、`GET /v2/approvals/{id}`、`POST /v2/approvals/{id}/decide` | 列表每 2 秒；应用被激活时立即 |
| 密钥 | `GET /v2/secrets`、`PUT`/`DELETE /v2/secrets/{name}` | Provisioning；设置变化；每 30 秒核对 |
| 服务商与探测 | `GET /v2/models/providers`、`POST /v2/models/probe` | 设置窗口 |
| 紧急停止 / 恢复 | `POST /v2/stop-all`、`POST /v2/resume` | 用户操作 |
| 诊断 | `GET /v2/services`、`POST /v2/services/{name}/restart`、`GET /v2/generations`、`POST /v2/generations/rollback`、`POST /v2/audit/export` | 诊断窗口 |
| 命令行 | 任意 | §4.7 代理透传 |

不经 HTTP 的两件事：关机用 `requestStop()`（guest 收到电源键事件，由 systemd 关机），30 秒后仍未停止则 `stop()`；
共享目录变化通过重启 VM 生效（§4.10）。待确认事项用轮询而不是推送：00 没有事件流端点，2 秒延迟对审批可以接受（§10 第 4 条提议 `GET /v2/events`）。

#### 4.8.4 失败处理

| 情况 | 行为 |
|---|---|
| 连接被拒或无应答（guest 尚未监听） | Booting 内每 500 ms 重试；Running 中断开则进入“控制面不可达”横幅，每 2 秒重连 |
| 响应缺版本头或版本不是 2 | 停止一切写操作，提示“应用与 guest 版本不匹配”，引导导出诊断 |
| 503 `stopped` | 菜单栏与窗口显示“已紧急停止”遮罩与“恢复”按钮 |
| `decide` 返回 409 `approval_digest_mismatch` | 提示内容已变化，重新取详情 |
| `decide` 返回 404 或非待定 | 关闭审批窗，提示已过期或已处理 |
| `whoami` 不是 `host` | 视为 ChannelAuthFailed |
| guest 的 `andromedad` 重启 | 下一轮核对发现 `GET /v2/secrets` 缺名称 → 补注入 |
| 宿主睡眠唤醒 | 不做额外动作；guest 时钟经 NAT 上的 NTP 校正（T12） |

### 4.9 密钥：Keychain 与启动注入

| 项 | 设计 |
|---|---|
| 存储 | `kSecClassGenericPassword`；service `<bundle-id>.secret`，account 为密钥名（符合 `SecretName`）；不同步到 iCloud；默认访问控制只允许本应用（签名身份），其他程序访问时系统提示。用登录钥匙串还是数据保护钥匙串、后者是否需要额外权限与描述文件，待核实 |
| 录入 | 只在宿主“设置 → 模型与密钥”里，`NSSecureTextField`；或命令行经代理（§4.7）。**永不在 guest 桌面里录入** |
| guest 侧 | 只在内存（T05 的仅内存模式，§10 第 3 条），不写 guest 磁盘（[03 §5.3](../03-platforms-and-packaging.md)）；guest 重启即丢，由宿主补注入 |
| 注入时机 | Provisioning：`GET /v2/secrets` 取已有名称 → 对 Keychain 中的每一项 `PUT /v2/secrets/{name}`（请求体以 T05 为准）→ 每 30 秒核对一次 |
| 仅在 guest 内的名称 | guest 内操作员录入、Keychain 没有的名称，设置里标为“仅 guest 内存，重启后丢失”，提供“保存到钥匙串” |
| 删除 | Keychain 删除 → `DELETE`；guest 返回 404 视为成功 |
| 测试 | 录入后 `POST /v2/models/probe` 并显示结果 |
| 内存卫生 | 值只存在于一次请求的生命周期，发送后尽力清零（Swift 无法保证）；日志与诊断包按构造不含值 |

### 4.10 共享目录

```text
┌ 设置 · 共享目录 ─────────────────────────────────────────────┐
│ 共享后，Andromeda 内的 agent 可以访问这些 Mac 上的目录。        │
│ 只要有一个共享目录，Andromeda 就进入 personal 姿态：            │
│   · 对话默认“修改前询问”，执行命令只能访问模型网关               │
│   · 每个会话第一次访问共享目录时，会在这里请你批准               │
│   · 命令不能在看得见共享目录的沙箱里运行，需要先复制进工作区      │
│ ┌────────┬──────────────────────────┬──────┐                 │
│ │ 名称    │ Mac 路径                  │ 权限  │                 │
│ │ proj   │ ~/Code/proj               │ 读写  │                 │
│ │ papers │ ~/Documents/papers        │ 只读  │                 │
│ └────────┴──────────────────────────┴──────┘                 │
│ [ + 添加… ] [ − 移除 ]        ⚠ 更改在重启 Andromeda 后生效      │
│                                        [ 稍后 ] [ 立即重启 ]   │
└──────────────────────────────────────────────────────────────┘
```

| 步 | 动作 | 结果 |
|---|---|---|
| 1 | “添加…”：`NSOpenPanel` 只选目录；名称默认取目录名并规范为 `^[a-z][a-z0-9_-]{0,31}$`；选只读或读写 | 拒绝 `~`、`/`、`~/Library` 及其上级等过宽目录 |
| 2 | 确认对话框重复上面三条后果 | 用户确认 |
| 3 | 保存书签到 `settings.json`，置“待重启” | 横幅提示 |
| 4 | 下次启动：tag `andromeda-shares` 的 `VZMultipleDirectoryShare`，每个共享一个 `VZSharedDirectory(url:readOnly:)` | 只读由宿主强制，guest 写入得到 EROFS |
| 5 | guest 挂载到 `/mnt/host`，每个共享为 `/mnt/host/<名称>`（T12，§10 第 7 条） | — |
| 6 | T07 判定 `personal`，`personal_mounts` 为各共享目录，写 `posture.determined` | 宿主读 `GET /v2/posture`，菜单栏显示 `personal` |
| 7 | 授权：模板授权不覆盖个人挂载（[T02 §4.9](./T02-policy.md) 第 3 条）。会话首次访问 → 待确认 → 宿主审批（可选“本会话内同类不再询问”）→ 来源为 `Approval` 的会话级 `Grant`（`Files{root:/mnt/host/<名称>, access}`） | 每个共享对应一条授权（capability） |
| 8 | 移除全部共享并重启 | 回到 `disposable` |

共享变化走重启而不是热更新：运行中替换 `share` 是否被框架支持待核实，且姿态在启动时判定最简单可靠。
guest 内 virtiofs 文件的属主与权限如何映射待核实；目标是 `lisa`、`agent` 按授权可访问，其他账户不可访问（T12、T07）。

### 4.11 原生审批

```text
┌──────────────────────────────────────────────────────────────────┐
│ Andromeda 需要你的确认                              变更 · 风险 L3 │
├──────────────────────────────────────────────────────────────────┤
│ 新增工具 repo_digest                                               │
│ 事项 7f3a2c…   会话 3f2a…（LISA）   15:04 提出   剩余 09:12         │
│ ⚠ 提出它的会话读入过不可信内容：web  https://example.com/post       │
│                                                                  │
│ 影响  可执行内容：是   新增出网：无   新增密钥引用：无   重启：lisa   │
│ ┌ 差异 ───────────────────────────────────────────────────────┐ │
│ │ + tools/repo_digest/tool.toml                                │ │
│ │ + name = "repo_digest"                                       │ │
│ │ + tools/repo_digest/repo-digest   (20 480 字节, sha256 1c9e…) │ │
│ └──────────────────────────────────────────────────────────────┘ │
│ 摘要  9f3c 21ab 77e0 4d1c 0b2e 5a61 c3d8 e9f0                     │
│       11aa 2b3c 4d5e 6f70 8192 a3b4 c5d6 e7f8          [ 拷贝 ]    │
│ 备注  [________________________________________]                 │
│                                       [ 拒绝 ]   [ 批准… ]         │
└──────────────────────────────────────────────────────────────────┘
```

- **来源**：`ApprovalCenter` 发现新的待定事项 → 菜单栏与程序坞角标 → 系统通知（`UNUserNotificationCenter`，“Andromeda：1 项待确认 — 新增工具 repo_digest”）→
  主窗口可见时以 sheet 附着，Hidden 时以独立面板弹出。一次只弹一个，其余在 ⌃⌥⌘A 列表里。
- **内容**：取自 `GET /v2/approvals/{id}`（字段以 F04 为准；T04 §4.8 的 `NewApproval` 含 `kind`、`summary`、`details`、`digest`、`risk`、`taint`）。
  调用类显示程序、参数、工作目录、目标主机；变更类显示归类与差异（等宽，单文件超长时截断并注明）。污点来源醒目显示。
- **摘要**：完整 64 位十六进制按 4 位分组显示、可拷贝；事项编号前缀与 LISA 在对话里说的一致（[F03 §3.3](./F03-self-modification.md)）。
- **防误触**：没有默认按钮，回车与空格不触发任何决定（用户可能正在向 guest 打字）；按钮在出现 1.5 秒后才可用；Esc 关闭而保持待定。
- **批准**：设置“批准时需要验证身份”默认开启，`LAContext.evaluatePolicy(.deviceOwnerAuthentication)`（Touch ID 或登录密码）。
  理由：同一 Mac 上有“辅助功能”权限的自动化程序能点按钮，但过不了身份验证；guest 能画出假的窗口，但触发不了真的系统验证。
- **回传**：`POST /v2/approvals/{id}/decide`，请求体按 F04，本文假设 `{"decision":"approve","digest":"<hex>","note":null}`；
  “本会话内同类不再询问”仅对调用类显示，字段以 F04 为准。
- **拒绝**：不需要身份验证，可附备注。

### 4.12 首次运行

1. 欢迎页：说明 VM、独立桌面、key 存钥匙串、审批在 Mac 上完成、“Andromeda 永远不会在桌面里向你要 key”。
2. Preflight（§4.5）。
3. 状态盘：选择逻辑大小（默认 64 GiB，按实际使用占用磁盘），创建稀疏文件，写 `pairing-pending`；退路方案下解包基础镜像（带进度）。
4. 启动 guest；握手走 `PAIR`；guest 首启格式化状态盘，`andromedad` 初始化状态卷与第 1 代。
5. 模型 key：列出 `GET /v2/models/providers`，录入至少一家并探测；默认路由的选取由 guest 侧完成（T05、F01）。
6. 共享目录：默认不共享，可跳过。
7. 进入全屏桌面，Console 打开。

任一步取消或失败：删除本次新建的状态盘与标记，下次重新开始。

### 4.13 更新与状态卷迁移

| 对象 | 机制 |
|---|---|
| 应用 | 照搬 LISA `Updater.swift` 的思路：每天查一次发布源，有新版本时提示并打开 DMG 下载页，由 Gatekeeper 校验公证后的 DMG；不做原地自动替换 |
| 基础镜像、内核 | 在应用包内，随应用整体替换 |
| 状态盘 | 原样保留 |
| 状态卷 schema | guest 的 `andromedad` 启动第 4 步迁移（T03，审计 `volume.migrated`），失败则拒绝启动并保留原状 |
| `settings.json` | 应用内按 `schema` 迁移 |

宿主侧流程：启动时若应用版本 ≠ `last-version` → 用 APFS 克隆生成 `state.img.pre-<旧版本>`（删除更早的克隆）→ 启动 →
`GET /v2/health` 在 120 秒内正常则写 `last-version`；否则显示“迁移失败，状态盘未改动的副本在 …，可重新安装 <旧版本> 后恢复”，
并提供“恢复更新前的状态盘”。应用版本低于 `last-version`（降级）时先警告：`andromedad` 会拒绝比自己新的 `VERSION`。

### 4.14 日志与诊断

| 日志 | 内容 | 轮转 |
|---|---|---|
| `os.Logger`（子系统 = bundle id） | 应用事件 | 系统负责 |
| `app.log` | 状态机转换、错误 | 10 MB × 3 |
| `guest-console.log` | 串口输出（内核、systemd、救援终端会话） | 10 MB × 3 |
| `control.log` | 每个请求的方法、路径、状态码、耗时；**不记请求体与响应体** | 10 MB × 3 |

“导出诊断包”：上述日志、`VMSpec` 摘要（不含书签内容）、`GET /v2/health`、`/v2/posture`、`/v2/services` 的输出、系统版本与芯片型号；
审计导出（`POST /v2/audit/export`）默认不勾选。打包前按密钥名列表在宿主侧做一次值的逐字扫描（值从 Keychain 取，扫描后丢弃），命中即中止并报错。

### 4.15 构建、签名、公证与 DMG

```text
T12 guest 产物 ─► swift build ─► 组装 .app ─► 由内向外签名 ─► 公证 app ─► 装订
     ─► 组装 DMG ─► 签名 DMG ─► 公证 DMG ─► 装订 ─► 校验和、SBOM（T17）─► Andromeda-<版本>-arm64.dmg
```

| 步 | 命令 | 说明 |
|---|---|---|
| 1 | `shasum -a 256 -c images/out/macos-arm64/SHA256SUMS` | T12 产物：`Image`、`initrd.img`、`base.img`、`cmdline.txt` |
| 2 | `swift build -c release --arch arm64 --product Andromeda` 与 `--product andromeda-host`；`cargo build --release --target aarch64-apple-darwin -p andromeda-cli` | — |
| 3 | `apps/macos/scripts/build.sh` | 组装 §4.1 的包；`PlistBuddy` 写版本；`iconutil` 生成图标 |
| 4 | `codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" Contents/MacOS/andromeda-cli`，`andromeda-host` 同理；再 `codesign --force --options runtime --timestamp --entitlements Resources/Andromeda.entitlements --sign "$APPLE_SIGNING_IDENTITY" Andromeda.app` | 由内向外（LISA `scripts/build-mac-apps.sh` 的 `sign_one`）；`guest/` 下的非 Mach-O 文件由包签名封装 |
| 5 | `codesign --verify --deep --strict --verbose=2 Andromeda.app`；`codesign -d --entitlements - Andromeda.app` 断言含虚拟化权限 | — |
| 6 | `ditto -c -k --keepParent Andromeda.app Andromeda.zip`；`xcrun notarytool submit Andromeda.zip --apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID" --wait`；`xcrun stapler staple Andromeda.app`；`xcrun stapler validate Andromeda.app` | 上传体积大，单文件上限与耗时待核实；也可用 App Store Connect API 密钥（`--key --key-id --issuer`） |
| 7 | 暂存目录放 `Andromeda.app` 与指向 `/Applications` 的符号链接；`hdiutil create -volname Andromeda -srcfolder <暂存> -ov -format ULFO -fs HFS+ Andromeda-<版本>-arm64.dmg` | LISA 用 UDZO；基础镜像已是压缩文件系统，压缩格式按实测体积选 |
| 8 | `codesign --force --timestamp --sign "$APPLE_SIGNING_IDENTITY" Andromeda-<版本>-arm64.dmg` | 不得再签包内应用（会抹掉已装订的票据） |
| 9 | `xcrun notarytool submit <dmg> … --wait`；`xcrun stapler staple <dmg>`；`spctl -a -t open --context context:primary-signature -v <dmg>` | — |
| 10 | `shasum -a 256 <dmg> > <dmg>.sha256`；SBOM 与签名按 T17 | 装订会改写 DMG，校验和必须在装订之后算 |

`Andromeda.entitlements`：

```xml
<plist version="1.0"><dict>
  <key>com.apple.security.virtualization</key><true/>
</dict></plist>
```

不启用 App Sandbox（Developer ID 分发，非 Mac App Store；沙箱会让共享目录与 UNIX socket 复杂化），不需要 JIT 等权限，不使用需要特别批准的桥接网络权限。

| 凭据 | 用途 | 存放 |
|---|---|---|
| Developer ID Application 证书（.p12）与口令 | 签名 | CI 机密，导入临时钥匙串，作业结束删除（同 LISA 工作流） |
| Apple ID、App 专用密码、Team ID（或 App Store Connect API 密钥） | 公证 | CI 机密 |
| 签名身份字符串 | `codesign --sign` | CI 机密 |

没有 Apple Developer 账号时只能出临时签名、未公证的内部构建（[04 §8](../04-roadmap.md)，R9）。

| 能力 | 托管 macOS runner | 自托管 Apple Silicon Mac |
|---|---|---|
| 构建、单元测试、签名、公证、DMG | 可 | 可 |
| UI 测试（假 guest 模式，§6） | 可（待核实） | 可 |
| 启动真实 guest | 托管 runner 本身是 VM，通常不支持嵌套虚拟化（待核实） | 可：标签 `self-hosted, macOS, ARM64, vz` |

**体积**：DMG ≤ 1 GB（[03 §5.5](../03-platforms-and-packaging.md)，**目标值**），主要由 `gui` 基础镜像决定，M3 实测后校准。

### 4.16 性能预算

| 项 | 值 | 性质 |
|---|---|---|
| 启动到桌面可用 | ≤ 30 秒（[02 §10](../02-target-architecture.md) VM `gui`） | 目标值 |
| 新待确认事项到宿主提示 | ≤ 轮询间隔 2 秒 + 一次详情请求 | 设计 |
| 宿主应用空闲内存与 CPU | M3 实测后定；不允许常驻定时器之外的忙轮询 | 待测 |
| “标准”与“高清”清晰度下 guest 的 CPU | M3 实测 | 待测 |

### 4.17 安全考量

| 威胁 | 防线 |
|---|---|
| guest 内的输入完成审批（G-S2） | 审批只在宿主原生界面；guest 内无 `host` 入口：vsock 由 seccomp 禁止、监听方握手验证、串口设备对 `agent` 不可写 |
| guest 内冒充宿主通道骗取密钥 | 对端 CID 检查 + 握手；握手失败不发任何请求 |
| guest 画出假审批框或假的 key 录入框 | 真审批需系统身份验证；key 只在宿主设置窗口录入；首次运行与文档明确“桌面里不会要 key” |
| Mac 上其他程序代点批准 | 身份验证；CLI 代理的批准同样弹原生界面 |
| Mac 上其他用户连 CLI 代理 | socket 0600、目录 0700、`getpeereid` 检查 |
| key 落到 guest 磁盘 | 仅内存存储；诊断包扫描 |
| 共享目录被过度暴露 | 过宽目录拒绝；只读由宿主强制；个人挂载只能经人批准的授权访问 |
| 状态盘被换（他人的状态盘） | `UNPAIRED` 或 HMAC 不符时不自动配对，需用户身份验证后重新配对 |
| 剪贴板泄露 | 默认关闭 |

### 4.18 平台差异

| 平台 | 等级 | 差异 |
|---|---|---|
| Apple Silicon，macOS 14+（待核实） | 支持 | 本文全部 |
| Intel Mac | 实验 | guest 用 amd64 镜像；无 Rosetta；虚拟显卡与视图的可用性待核实；v0.2.0 不发布 DMG，只在内部构建 |

## 5. 配置项

`~/Library/Application Support/Andromeda/settings.json`（非机密；字段 snake_case，与 00 一致）：

```json
{
  "schema": 1,
  "startup": { "mode": "fullscreen", "launch_at_login": false, "keep_running_when_window_closed": true },
  "vm": { "cpu_count": 2, "memory_bytes": 6442450944, "state_disk_bytes": 68719476736 },
  "display": { "clarity": "standard" },
  "keyboard": { "capture_system_keys_in_fullscreen": true,
                "shortcuts": { "toggle_fullscreen": "ctrl+opt+cmd+f", "toggle_capture": "ctrl+opt+cmd+k",
                               "approvals": "ctrl+opt+cmd+a", "stop_all": "ctrl+opt+cmd+escape" } },
  "approvals": { "require_user_presence": true, "poll_interval_ms": 2000 },
  "shares": [ { "name": "proj", "bookmark_b64": "…", "read_only": false } ],
  "optional": { "clipboard": false, "rosetta": false },
  "cli": { "proxy_enabled": true }
}
```

`mode` 取 `fullscreen`、`windowed`、`headless`；`clarity` 取 `standard`、`high`。修改 `vm`、`shares`、`optional` 需要重启 guest，界面会提示。

## 6. 测试计划

| 类别 | 内容 | 在哪跑 |
|---|---|---|
| 单元（Core） | 两个状态机的每个（状态, 事件）对，含非法转换；握手的已知答案向量（固定 `K`、`hn`、`gn` → 固定报文）与每种 `ERR`；HTTP 编解码（分块、超长头、截断）；DTO 对 00 与 T04 中示例 JSON 的解码；`ProxyRules` 逐行；共享名校验；`UpdatePlan` 的升级、降级、克隆保留 | 托管 runner |
| 单元（Host） | `SecretsBroker` 用临时钥匙串；`ControlClient` 对一个进程内的假 guest（实现握手与若干端点） | 托管 runner |
| 配置 | `VMConfigurationBuilder` 对多种 `VMSpec` 构造并 `validate()`（是否需要权限与真实硬件待核实；不行就移到自托管） | 托管或自托管 |
| UI（XCUITest） | 以 `--fake-guest` 启动：首次运行、启动遮罩、审批 sheet（摘要完整显示、无默认按钮、1.5 秒后可点、身份验证被桩替换）、设置里的 key 与共享、菜单栏模式 | 托管 runner |
| 端到端 | `tests/e2e/boot.sh`：装 DMG 产物 → 启动 → 经 shim 等 `whoami = host` → 经 `andromeda-host shell` 以操作员提交一个带可执行内容的变更 → XCUITest 在宿主 sheet 批准 → 变更生效；以及 G-S2 脚本 | 自托管 |

手工清单（发布候选上执行，结果记入发布记录；对应 G-P2、G-S2）：

| # | 步骤 | 期望 |
|---|---|---|
| M1 | 在全新 Mac 上从浏览器下载 DMG，拖入“应用程序”，打开 | Gatekeeper 无警告；首次运行窗口出现 |
| M2 | 完成首次运行 | 进入全屏；Mission Control 里出现独立的 Andromeda Space；三指轻扫可切回 macOS 桌面 |
| M3 | ⌃⌥⌘F 两次；关闭窗口；从菜单栏“显示桌面” | 窗口与全屏切换正常，guest 不中断 |
| M4 | 在 Console 里与 LISA 对话，完成一个文件类任务 | 正常 |
| M5 | 终端 `andromeda whoami`、`andromeda console` | `host`；TUI 可用 |
| M6 | 让 LISA 加一个带脚本的工具 | 宿主出现通知与 sheet，摘要与 LISA 所说编号一致；身份验证后生效 |
| M7 | 在 guest 桌面终端运行 T13 §6 的 S2-1、S2-2、S2-8 | 全部拒绝，事项仍待定 |
| M8 | guest 内注入大量按键的同时让 sheet 弹出 | 不会因回车或空格产生决定 |
| M9 | `andromeda keys add openai`（终端） | Keychain 中出现条目；guest `GET /v2/secrets` 有该名称；guest 磁盘上搜不到该值 |
| M10 | 添加一个共享目录并重启 | 姿态 `personal`；首次访问在宿主请求批准 |
| M11 | ⌃⌥⌘⎋ 紧急停止，再恢复 | 桌面消失并显示遮罩；恢复后桌面回来 |
| M12 | 安装新版本覆盖旧版本 | 状态与工作区保留；生成 `state.img.pre-<旧版本>` |
| M13 | 无窗口模式下重启 Mac 并登录（开启登录启动） | 只出现菜单栏图标，CLI 可用 |

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T14-1 | 包结构、targets、`build.sh`、Info.plist、权限文件、临时签名；假 guest 模式 | — | M3 | 2 人日 |
| T14-2 | Core：状态机、`VMSpec`、设置与迁移、`UpdatePlan` | T14-1 | M3 | 3 人日 |
| T14-3 | `VMConfigurationBuilder`、`VMController`、`PlatformIdentity`、`SerialConsole` | T14-2、T12 产物 | M3 | 5 人日 |
| T14-4 | `DiskManager`：状态盘、扩容、更新前克隆、镜像校验（退路方案的解包） | T14-3 | M3 | 3 人日 |
| T14-5 | 控制通道宿主侧：握手、配对、HTTP/1.1、DTO、失败处理 | T14-2 | M3 | 4 人日 |
| T14-6 | 协议规格冻结与 guest 侧联调（与 T04-14） | T14-5 | M3 | 2 人日 |
| T14-7 | `SecretsBroker` 与“模型与密钥”设置页 | T14-5、T05 | M3 | 3 人日 |
| T14-8 | `ApprovalCenter`、通知、审批 sheet、身份验证 | T14-5、F04 | M3 | 4 人日 |
| T14-9 | 全屏、窗口与 Hidden 模式、`KeyboardRouter`、菜单栏、登录启动、分辨率与清晰度 | T14-3、T13-10 | M3 | 4 人日 |
| T14-10 | 共享目录：设置页、书签、VZ 共享、重启流程、姿态显示 | T14-3、T07、T12 | M3 | 3 人日 |
| T14-11 | 宿主命令行：shim、`CLIProxyServer`、`andromeda-host`、救援终端 | T14-5、T10 | M3 | 4 人日 |
| T14-12 | 首次运行、更新发现与迁移流程、日志与诊断包 | T14-4、T14-7 | M3 | 3 人日 |
| T14-13 | 签名、公证、DMG 脚本与 CI 工作流 | T14-1、Apple 账号 | M3（发布于 M5） | 3 人日 |
| T14-14 | 单元、UI、自托管端到端测试与手工清单 | 以上 | M3 | 4 人日 |
| T14-15 | Intel 实验构建（amd64 guest） | T14-3 | M5，可选 | 2 人日 |

## 8. 完成定义

- G-P2：手工清单 M1–M13 在发布候选上全部通过，自托管端到端脚本通过；
- G-S2：M7、M8 与端到端里的 G-S2 脚本通过；
- 公证并装订后的 DMG 在全新 Mac 上无 Gatekeeper 警告，体积在 M3 校准后的预算内；
- 握手已知答案向量与 T04 侧实现互通；
- `swift build` 零告警（`-warnings-as-errors`，同 LISA）；Core 测试覆盖两个状态机的全部转换。

## 9. 未决问题

1. 桌面里的对话是桌面级、带污点（T13 §4.7.4），而 macOS 用户的主要对话入口就在桌面里。是否需要一个宿主原生的机主级 LISA 窗口？
   它要经 vsock 把 LISA Web（`127.0.0.1:5757`）代理到宿主，需要第二个 vsock 端口或在 `andromedad` 里加代理，均不在当前约定内。
2. 无窗口模式下 guest 桌面仍在运行，耗 CPU 与内存。是否需要“停止桌面服务”的宿主操作（00 只有重启服务的端点）或运行时切换 profile？
3. 共享目录让整机进入 `personal`：对话变为“修改前询问”，执行只能访问网关，命令不能在看得见共享目录的沙箱里跑。这是否符合 Mac 用户共享项目目录的预期？
   是否需要“常驻授权”（共享时一次性授予，不必逐会话批准），以及由谁签发（`GrantSource` 目前只有 `Generation`、`Approval`、`Operator`）？
4. 批准默认要求身份验证是否过重；可否只对 Ring 1 放宽与 L3 外部副作用要求。
5. 内存气球是否在 guest 空闲时主动回收；回收策略与 guest 侧的配合（free page reporting 等）待调研。
6. 若 M0/M3 证明 guest 在 virtio-gpu 上用 DRM 跑合成器不可靠，备选是 guest 走无头合成器 + RFB，宿主经 vsock 取画面并自己绘制。这会改变本文 §4.3、§4.6 与 T13 的 VM 路径。

## 10. 对共享约定的修改建议

1. **00 §4.2**：补一行宿主通道：`vsock 端口 7790 | 握手 + HTTP/1.1 | host | 对端 CID 为宿主 + §4.8.2 握手 | T04、T14`。
2. **00 §3.3**：`kernel/` 下新增 `host_channel.key`（0600，宿主通道配对密钥）。
3. **T05 / T04 §4.2**：部署配置新增密钥存储方式 `file | memory`，macOS guest 用 `memory`；给出 `PUT /v2/secrets/{name}` 的请求体。
4. **00 §4.3**：建议新增 `GET /v2/events`（NDJSON；operator、host、viewer），推送待确认事项、紧急停止与代际切换，替代宿主与 Console 的轮询。
5. **T04 §4.10**：写入本文 §4.8.1–§4.8.2：先查对端 CID、再握手、再识别为 `Host`；`PAIR` 只在无密钥时接受；监听在启动第 12 步。
6. **T10**：`andromeda rescue` 增加“重置宿主配对”（删除 `kernel/host_channel.key`）。
7. **00 §3**：登记 macOS guest 的共享目录挂载点 `/mnt/host`；T07 规定“部署配置声明的个人挂载点下存在已挂载的共享即为 `personal`”；macOS 部署配置的选择方式（内核参数 `andromeda.platform=macos` 或独立镜像变体）由 T12 定。
8. **T06**：所有 `lisa`、`agent` 档位的 seccomp 拒绝创建 `AF_VSOCK` 套接字（与 T13 §10 第 10 条相同）。
9. **F04**：本文按 `{"decision":"approve"|"reject","digest":"<hex>","note":<string|null>}` 书写，需 F04 确认，并说明“本会话内同类不再询问”的字段。
