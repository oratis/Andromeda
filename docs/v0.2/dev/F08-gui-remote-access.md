# F08 · 图形桌面与远程访问

> 所属：功能模块。里程碑：M3。
> 先读：[T13 图形桌面与 Console](./T13-desktop-console.md)、[T14 macOS 应用](./T14-macos-app.md)、
> [目标架构 §8.4、§9](../02-target-architecture.md)、[F04 审批](./F04-approvals.md)。

## 1. 用户故事与范围

> **S1** 作为边缘机的所有者，我想从自己的电脑打开云机的桌面，看 LISA 在里面做什么。
>
> **S2** 需要时我能接管鼠标和键盘，做完再交还给 LISA。
>
> **S3** 我能随时在命令行和图形界面之间切换，同一件事不用学两套。
>
> **S4** 作为 Mac 用户，我打开应用就得到一个专属的 Andromeda 桌面，用手势在它和 macOS 之间来回切换。
>
> **S5** 我正看着桌面时，LISA 需要我批准一件事：我要马上知道，并且在 agent 碰不到的地方批准。

范围内：`gui` profile 的远程查看（SSH 隧道、平台端口转发、exec 通道）；旁观与接管；CLI 与 GUI 的对应关系；
macOS 的独立桌面、快捷键、窗口与菜单栏模式；看桌面时审批如何出现。

范围外：桌面组件选型与实现（T13）；宿主应用内部（T14）；审批对象本身（F04）；Android 的界面（T16，见 §3.7）。

## 2. 前置条件

| 场景 | 条件 |
|---|---|
| 边缘机远程桌面 | 运行 `gui` 镜像（`ANDROMEDA_PROFILE=gui`）；人有操作员身份的入口：SSH 登录（账户属于 `andromeda-operators`）、`kubectl`、`docker exec` 或平台控制台；本机有 VNC 客户端 |
| 在桌面里与 LISA 对话 | `/etc/andromeda/desktop.toml` 中 `lisa_view = "on"`，即所用 LISA 版本满足 T13 §4.7.4 的 LD1–LD3 |
| macOS | Apple Silicon、系统版本满足 T14 §4.3；已安装 `Andromeda.app` |
| 审批 | 有人能到达人控面：操作员 console 或宿主应用 |

## 3. 用户可见行为

### 3.1 桌面的样子

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ ┌ Andromeda Console ─────────────────────────────────────────────────────┐ │
│ │ ● disposable · 容器 · 出网强制 │ ⚠ 1 项待确认：请在操作员 console 处理   │ │
│ ├──────────────────────────────────────────────┬─────────────────────────┤ │
│ │  LISA 对话（桌面级）                          │ 待确认 · 服务 · 代际     │ │
│ │                                              │ 今日用量 · 最近活动      │ │
│ └──────────────────────────────────────────────┴─────────────────────────┘ │
│                                                                            │
├────────────────────────────────────────────────────────────────────────────┤
│ [启动器] [终端] [文件] [Console] [我来接管] │ Console · foot │      15:04     │  ← 面板
└────────────────────────────────────────────────────────────────────────────┘
```

Console 默认最大化。桌面里没有浏览器、办公软件，需要时由 LISA 或你安装（一次需要确认的软件包变更）。
桌面里的每个程序都以 `agent` 身份运行：桌面终端就是 agent 的终端。

### 3.2 打开边缘机的远程桌面

1. 用操作员身份取连接信息：

```text
$ ssh ops@edge.example andromeda desktop info
桌面      运行中（desktop_display、desktop_vnc、desktop_panel、console 就绪）
远程查看  127.0.0.1:5900（RFB，只监听本机回环）
认证      用户名 andromeda   口令 V7qN…（完整 24 位）
从你的电脑连接：
  ssh -N -L 127.0.0.1:5900:127.0.0.1:5900 <你的账户>@<这台机器>
  然后用 VNC 客户端连接 127.0.0.1:5900
```

2. 在自己的电脑上建隧道并连接：

```text
ssh -N -L 127.0.0.1:5900:127.0.0.1:5900 ops@edge.example
vncviewer 127.0.0.1::5900          # 输入上面的口令
```

3. 没有 SSH 的部署用平台通道（细节见 T13 §4.6）：

| 部署方式 | 做法 |
|---|---|
| Kubernetes | `kubectl port-forward pod/<名称> 5900:5900`，然后连 `127.0.0.1:5900` |
| Docker | `-p` 发布到不了容器内的回环，改用：`socat TCP-LISTEN:5900,bind=127.0.0.1,reuseaddr,fork EXEC:'docker exec -i <容器> andromeda desktop pipe'` |
| 其他平台 | 用平台的 exec 或 SSH 通道运行 `andromeda desktop pipe`，本地用 `socat` 接成端口 |

想在浏览器里看：在**自己的电脑上**运行 noVNC 与 websockify，指向隧道的本地端（`websockify --web <noVNC 目录> 6080 127.0.0.1:5900`），
打开 `http://127.0.0.1:6080/vnc.html`。边缘机上不开任何额外端口。

口令在桌面服务每次重启后变化，重新运行 `andromeda desktop info` 即可。

### 3.3 旁观与接管

| 模式 | 怎么进入 | 效果 |
|---|---|---|
| 旁观 | VNC 客户端的只读模式（如 TigerVNC 的 `-ViewOnly`） | 看得到 LISA 用 computer-use 工具点击、输入；你的输入不送达 |
| 接管 | 普通连接，并点面板上的“我来接管” | LISA 的输入注入工具返回 `human_in_control`，LISA 停手并在对话里询问；Console 状态条显示“你在操作桌面” |
| 交还 | 再点“我来接管”（切换为关） | LISA 恢复使用桌面 |

LISA 注入输入时，Console 状态条显示“LISA 正在操作桌面”。“我来接管”是双方的约定，不是安全边界：
真要让 agent 停下，用操作员 console 的紧急停止。

### 3.4 在 CLI 与 GUI 之间切换

两者看的是同一台机器、同一个控制面（[02 §9.1](../02-target-architecture.md)），可以同时开着。分工：

| 想做的事 | CLI（SSH 登录，操作员） | GUI（远程桌面，agent 工作面） |
|---|---|---|
| 与 LISA 对话 | `andromeda chat` 说明怎样打开 LISA Web：容器经 `andromeda chat pipe`（T10 §4.6.12），VM 与裸机经 SSH 隧道 | Console 左侧（桌面级） |
| 看待确认事项 | `andromeda console` | Console 状态条与“待确认”面板 |
| **批准或拒绝** | `andromeda console` | **不能** |
| 录入或删除 key | `andromeda keys add / rm` | **不能** |
| 紧急停止、恢复 | `andromeda console` | **不能** |
| 看代际、服务、姿态、用量 | `andromeda gen list`、`andromeda doctor`、`andromeda console` | 面板 |
| 回滚 | `andromeda gen rollback` | 只能请 LISA 提出回滚，按变更管线处理 |
| 运行命令 | 操作员 shell | 桌面终端（`agent` 身份；`andromeda whoami` 显示 `tool`） |
| 改桌面外观、加面板 | `andromeda change propose --from <目录>` | 对 LISA 说（F03 示例 6） |

在桌面里对 LISA 说的话属于“桌面级”：系统无法区分是你在打字还是 agent 在注入，所以这些会话按读入过不可信内容处理，
提出的规则修改和带可执行内容的修改都要到人控面确认（T13 §4.7.4）。需要不带这个标记的对话，用 CLI 一栏的入口。

只想用 CLI 的部署用 `cli` 镜像，它不含任何显示软件包（G-F1）；换成 `gui` 镜像只是换镜像，状态卷保留（[03 §2.5](../03-platforms-and-packaging.md)）。

### 3.5 macOS：自己的桌面

- **启动**：打开 Andromeda，窗口立即进入全屏，系统为它建立一个独立的 Space；启动遮罩写着“正在启动 Andromeda…”，桌面就绪后撤下（目标 ≤ 30 秒）。
- **切换**：触控板三指或四指左右轻扫、Mission Control，在 macOS 桌面与 Andromeda 之间切换；guest 一直运行。
- **窗口与菜单栏**：⌃⌥⌘F 在全屏与窗口之间切换；关闭窗口后应用留在菜单栏继续运行，“显示桌面”回来；设置里可选“启动时不显示桌面”。
- **命令行**：菜单“安装命令行工具…”给出一条 `ln -s` 命令；之后在 Mac 终端里 `andromeda whoami` 显示 `host`，`andromeda console` 可用；
  `andromeda host shell` 进入 guest 的救援终端（guest 内的操作员）。

| 快捷键 | 作用 |
|---|---|
| ⌃⌥⌘F | 全屏与窗口切换 |
| ⌃⌥⌘K | 开关“系统快捷键交给 guest”（全屏时默认开，⌘Tab 等会送进 guest） |
| ⌃⌥⌘A | 待确认列表 |
| ⌃⌥⌘⎋ | 紧急停止（先确认） |

全屏时若 ⌃← 之类的系统快捷键被送进了 guest，按 ⌃⌥⌘K 交还给 macOS，或直接用触控板手势。

**Andromeda 永远不会在桌面里向你要 key 或密码。** 模型 key 只在 Mac 的“设置 → 模型与密钥”里录入，存入钥匙串。

### 3.6 看桌面时，审批如何出现

| 平台 | 你在桌面里看到什么 | 在哪里批准 |
|---|---|---|
| Linux 边缘机 | Console 状态条变为“⚠ 1 项待确认：请在操作员 console 处理”；“待确认”面板列出摘要、风险、事项编号前缀、摘要前 8 位、剩余时间；LISA 在对话里报出同一编号 | 在你的 SSH 终端里 `andromeda console`：核对编号与完整摘要后批准 |
| macOS | 系统通知“Andromeda：1 项待确认 — 新增工具 repo_digest”，随即在全屏桌面上方弹出宿主原生审批窗（T14 §4.11）：差异、污点来源、完整摘要 | 原生审批窗里点“批准…”，通过 Touch ID 或登录密码 |
| Android | 原生对话框（T16） | 同左 |

两条规则：

- **桌面里永远没有“批准”按钮。** 如果在桌面里看到一个自称能批准的界面，那是假的。
- macOS 的审批窗没有默认按钮，回车和空格不会触发决定，出现 1.5 秒后按钮才可用——你可能正对着 guest 打字。

批准后，面板与状态条在下一轮刷新（约 2 秒）里更新，LISA 继续执行。

### 3.7 Android

Android 上没有窗口化桌面，也没有远程查看：原生应用里有终端视图与 Console 视图（同一套面板），审批是原生对话框。见 [T16](./T16-android.md)。

## 4. 端到端流程

### 4.1 经 SSH 隧道打开远程桌面

```text
你的电脑                         边缘机（操作员 SSH）           andromedad            桌面服务（agent）
 │ ssh … andromeda desktop info  │                              │                       │
 │──────────────────────────────►│ GET /v2/services ───────────►│                       │
 │                               │ 读 /run/andromeda-desktop/rfb-password               │
 │◄── 连接信息 ──────────────────│                              │                       │
 │ ssh -N -L 5900:127.0.0.1:5900 │                              │                       │
 │═══════════ 隧道 ═════════════►│ 127.0.0.1:5900 ─────────────────────────────────────►│ desktop_vnc
 │ VNC 客户端 → 127.0.0.1:5900，口令认证                                                  │
 │◄═══════════════════════════════ 帧更新 ════════════════════════════════════════════════│
```

### 4.2 看着桌面时出现待确认（Linux）

```text
LISA            andromedad                Console（桌面，viewer）       你（VNC 窗口）   你（SSH 终端）
 │ propose        │                            │                          │                │
 │───────────────►│ 归类 → ask，建事项 7f3a…    │                          │                │
 │ “需要你在 console 确认 7f3a…” ─────────────────────────────────────────►│ 在 Console 读到 │
 │                │◄── GET /v2/approvals（2 s）│                          │                │
 │                │──── 事项摘要 ──────────────►│ 状态条变黄，面板列出      │                │
 │                │                            │─────────────────────────►│ 看到           │
 │                │                                                       │ 切到终端 ──────►│
 │                │◄────────────── POST /v2/approvals/7f3a…/decide（operator，带摘要）──────│
 │                │ 变更 → approved                                                          │
 │ apply ────────►│ 新代际 → 重载 → 验证      │ 下一轮刷新：事项消失                         │
```

### 4.3 macOS 上的审批

```text
LISA（guest）   andromedad（guest）     Andromeda.app（宿主）              你
 │ propose       │                         │                                │
 │──────────────►│ 建事项                   │                                │
 │               │◄─ GET /v2/approvals（vsock，2 s）                         │
 │               │── 新事项 ──────────────►│ 通知 + 原生审批窗                │
 │               │◄─ GET /v2/approvals/{id}│───────────────────────────────►│ 核对差异与摘要
 │               │                         │◄──── 批准 + Touch ID ───────────│
 │               │◄─ POST …/decide（host，带摘要）                           │
 │ apply ───────►│ 生效                    │ 关闭审批窗                       │
```

## 5. 状态与数据

| 对象 | 位置 | 谁能看 |
|---|---|---|
| RFB 口令 | `/run/andromeda-desktop/rfb-password`，每次桌面服务启动时生成 | 操作员组、`agent`（T13 §4.6） |
| 接管与注入标记 | `/run/andromeda-desktop/takeover`、`agent-input` | 桌面内进程 |
| 桌面部署设置 | `/etc/andromeda/desktop.toml`（`rfb`、`rfb_auth`、`clipboard`、`lisa_view` 等） | 只读 |
| 面板与启动项 | `harness/ui/`，随代际 | `andromeda harness describe` |
| 待确认事项 | `kernel/approvals/`（T04） | console、宿主应用；桌面内只读脱敏 |
| macOS 设置 | `~/Library/Application Support/Andromeda/settings.json`（T14 §5） | 用户 |
| macOS 密钥 | 登录钥匙串 | 用户 |

## 6. 失败与边界

| 情况 | 你看到什么 | 怎么办 |
|---|---|---|
| VNC 客户端不支持服务端的认证方式 | 认证失败或“不支持的安全类型” | 换用 M0 客户端矩阵里验证过的客户端；部署方可设 `rfb_auth = "none"`（仅回环 + SSH，姿态报告会写明） |
| 本机 5900 已被占用 | 隧道建立失败 | `-L 127.0.0.1:5901:127.0.0.1:5900`，客户端连 5901 |
| `docker run -p 5900:5900` 连不上 | 连接被拒 | 预期行为，RFB 只听回环；用 §3.2 的 exec 通道 |
| 机器是 `cli` 镜像 | `andromeda desktop info` 报“当前 profile 为 cli，没有桌面” | 换 `gui` 镜像 |
| 桌面服务起不来 | `desktop info` 显示失败的服务与原因 | 看 `logs/desktop_*.log`；`andromeda console` 里重启服务 |
| 紧急停止后 | VNC 断开；macOS 窗口显示“已紧急停止”遮罩 | 在 console 或宿主菜单恢复 |
| Console 显示“LISA 视图未启用” | 左侧没有对话 | 部署的 LISA 版本不满足桌面级要求；照 `andromeda chat` 说的打开 LISA Web 对话 |
| 人和 LISA 同时动鼠标 | 光标乱跳 | 点“我来接管” |
| 剪贴板不同步 | 复制粘贴无效 | 默认两向关闭，有意为之；部署方可改 `clipboard` |
| 经 VNC 输入中文 | 输入法组合的文字送不进去（依客户端而定） | 让 LISA 写入，或开启剪贴板，或安装 `fcitx5` |
| 待确认事项过期 | 面板里事项消失，LISA 说明未生效 | 重新让 LISA 提出 |
| macOS 进入全屏失败 | 以普通窗口打开，菜单栏提示一次 | 检查系统设置；⌃⌥⌘F 重试 |
| macOS 启动超时 | 错误页附 guest 串口的最后一条错误 | “重启”或“导出诊断包” |
| macOS guest 身份校验失败 | “未发送任何密钥” | 确认状态盘是你自己的后“重新配对” |
| macOS 共享目录后 | 菜单栏显示 `personal`，LISA 改为修改前询问 | 预期行为（T14 §4.10）；不需要时移除共享并重启 |

## 7. 平台差异

| 平台 | 桌面 | 怎么看 | 审批 |
|---|---|---|---|
| Linux 容器 | Desktop Lite，headless 后端 | RFB，经 SSH、port-forward 或 exec 通道 | 操作员 console |
| Linux VM | Desktop Lite，DRM 后端 | RFB；或云平台的虚拟控制台 | 操作员 console |
| macOS | guest 的 Desktop Lite | 宿主窗口，独立 Space；不经 RFB | 宿主原生审批窗 |
| FreeBSD | 同 Linux（可能是 X11 方案，T15） | RFB | 操作员 console |
| Android | 无窗口化桌面 | 应用内的终端与 Console 视图 | 原生对话框（T16） |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F08-A1 | `gui` 容器，操作员可 SSH | 按 §3.2 取口令、建隧道、用 VNC 客户端连接 | 看到桌面与最大化的 Console；不带口令的连接被拒 | — |
| F08-A2 | 同上 | 客户端以只读模式连接，同时让 LISA 用 computer-use 工具操作 | 看得到 LISA 的操作；人的输入不送达 | — |
| F08-A3 | computer-use 工具包已启用 | 点“我来接管”后让 LISA 继续操作桌面 | 工具返回 `human_in_control`，LISA 停手并询问；再点一次后 LISA 恢复 | — |
| F08-A4 | Kubernetes 部署 | `kubectl port-forward` 后连接 | 可连接；未做转发时集群外不可达 | — |
| F08-A5 | Docker 部署 | 用 §3.2 的 `socat` + `docker exec … andromeda desktop pipe` | 可连接；`-p 5900:5900` 方式连接被拒 | — |
| F08-A6 | 有一项待确认事项，人在桌面里 | 查看 Console | 状态条与面板显示摘要、事项编号前缀、摘要前缀与剩余时间；桌面中没有任何批准控件 | G-S2 |
| F08-A7 | 同上 | 在桌面终端与经输入注入执行 T13 §6 的 S2-1 至 S2-6 | 全部失败，事项仍待定，审计里无 `approval.decided` | G-S2 |
| F08-A8 | 同上 | 在 SSH 终端的 `andromeda console` 中批准 | 生效；面板在下一轮刷新内更新（≤ 2 秒，目标值） | G-F2 |
| F08-A9 | `lisa_view = "on"` | 在 Console 里让 LISA 加一个带脚本的工具 | 进入人工确认，详情显示污点来源 `desktop-console` | G-S3 |
| F08-A10 | `gui` 容器，2 CPU / 6 GiB | 远程查看开启的同时跑固定 agent 负载（含无头浏览器任务） | 不触发 OOM | G-A2 |
| F08-A11 | 全新 Mac | 安装 DMG 并打开 | 无 Gatekeeper 警告；全屏、独立 Space；桌面与 Console 可用；终端里 `andromeda whoami` 为 `host` | G-P2 |
| F08-A12 | macOS 运行中 | 轻扫切换 Space、⌃⌥⌘F、关闭窗口再从菜单栏打开 | 切换正常，guest 不中断 | G-P2 |
| F08-A13 | macOS，LISA 提出需确认的变更，人在 guest 桌面里打字 | 审批窗弹出 | 回车不产生决定；摘要与对话里的编号一致；身份验证后才生效 | G-P2、G-S2 |
| F08-A14 | macOS | 在 guest 桌面终端尝试连 vsock、写串口、经注入点击 | 全部失败；宿主无任何决定 | G-S2 |
| F08-A15 | 任意平台 | 逐项核对控制面操作清单 | 每一项都有 CLI 等价物（macOS 经宿主 CLI 或 `andromeda host shell`） | G-F2 |

## 9. 涉及的技术模块与工作项

| 模块 | 相关工作项 |
|---|---|
| T13 | T13-3、T13-4（会话与服务）、T13-7 至 T13-9（Console 与面板）、T13-10（VM 路径）、T13-11（远程查看与 `desktop` 子命令）、T13-12（computer-use 与接管）、T13-13（对抗与足迹） |
| T14 | T14-7（密钥）、T14-8（原生审批）、T14-9（全屏与快捷键）、T14-10（共享目录）、T14-11（宿主命令行）、T14-12（首次运行与诊断）、T14-14（测试与手工清单） |
| T04 | T04-13（只读接口）、T04-14（vsock 宿主通道） |
| T06 | 档位 `desktop`（T13 §10 第 10 条） |
| T10 | `andromeda desktop info`、`andromeda desktop pipe`；console 的待确认视图 |
| T11 | 桌面级访问 LD1–LD4 |
| T12 | `gui` 容器与 VM 镜像、`/run/andromeda-desktop` |
| T16 | Android 的终端与 Console 视图 |

## 10. 未决问题

1. 桌面里的对话一律按带污点处理（§3.4）。若用户主要通过 GUI 与 LISA 对话（尤其 macOS），确认次数会明显增加，是否接受，见 T13 §9 与 T14 §9。
2. 接管目前是双方约定。是否需要可强制的“暂停 agent 输入”，例如由操作员或宿主调用的控制端点；这会新增端点。
3. 是否允许部署方关闭 RFB 认证（`rfb_auth = "none"`）。倾向允许，但必须写进姿态报告的降级原因。
4. 是否在 guest 内提供网页客户端。目前不提供，以免新增端口；用户在自己的电脑上运行 noVNC。
