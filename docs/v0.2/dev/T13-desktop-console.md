# T13 · 图形桌面与 Console（`shell`）

> 所属：技术模块。里程碑：M0 显示栈实测与选型，M3 实现。
> 先读：[00 共享约定](./00-conventions.md)、[T04 守护进程](./T04-daemon.md)（§4.6 服务清单、§4.9 紧急停止）、
> [T08 能力仓](./T08-harness-capability-store.md)（§4.2 归类、§4.8 重载）、[目标架构 §8.4、§9](../02-target-architecture.md)、
> [平台与打包 §2.4](../03-platforms-and-packaging.md)。

## 1. 目的与范围

`gui` profile 下的“Desktop Lite”：一个够用的、软件渲染的图形桌面，加一个 Console 应用。它是 **agent 的工作面**，
人可以旁观和接管，**不是审批的地方**（[02 §8.4](../02-target-architecture.md)）。

本文负责：

- 两套候选显示栈（A：wlroots 合成器 + 配套 VNC；B：X11 虚拟显示 + 极简窗口管理器）的会话组成、配置与启动顺序；
- 面板、启动器、终端、文件管理、字体、HiDPI、剪贴板；
- 远程查看（RFB，`127.0.0.1:5900`）；
- Console：内嵌浏览器窗口，左侧 LISA Web 界面，右侧 Andromeda 只读面板；
- `harness/ui/` 清单的语义（面板、菜单项、启动项），供 T08 归类与校验；
- 可选的 computer-use 工具包；
- M0 的显示栈测量方案与决策规则。

不负责：沙箱档位 `desktop` 的实现（T06，本文只列要求）；`gui` 镜像的构建（T12）；macOS 宿主侧（T14）；
LISA Web 的鉴权改造（T11 与上游 L1、L4，本文只列要求）；Android 视图（T16）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T04 | 服务清单 schema（§4.6）与监督；只读接口 `viewer.sock`（T04-13）；紧急停止 |
| 依赖 | T06 | 经特权助手以 `agent` 身份派生；沙箱档位 `desktop`；紧急停止时按 cgroup 终止 |
| 依赖 | T08 | `ui/**` 的归类、校验调用本文的解析器；代际激活即符号链接切换 |
| 依赖 | T11 | LISA Web 的“桌面级”访问语义（§4.7.4） |
| 依赖 | T12 | `gui` 容器镜像与 VM 镜像：软件包、字体、目录、`agent` 账户的附加组 |
| 依赖 | T10 | `andromeda desktop` 子命令（§4.6） |
| 被依赖 | T14 | macOS guest 的桌面经 virtio-gpu 显示 |
| 被依赖 | T17 | `gui` 足迹门、G-S2 对抗测试 |
| 被依赖 | F03、F08 | 面板的对话修改；远程访问流程 |

## 3. 现状

| 对象 | 现状 | 处理 |
|---|---|---|
| v0.1 桌面 | 完整的 KDE Plasma 桌面镜像，`os/Containerfile` 第 83–98 行安装 `sddm`、`plasma-desktop` 等 | 按 D1 归档，无可复用代码 |
| `shell/` 目录 | 不存在（[04 §2.2](../04-roadmap.md) 的目标目录） | 新建 |
| LISA Web 的托管方式 | `lisa serve --web` 默认监听 `127.0.0.1:5757`（LISA `src/cli.ts` 帮助文本）；主界面由 `GET /` 返回，带每次响应生成 nonce 的 CSP，其中 `frame-src 'self'`（`src/web/lisa-html.ts` 的 `mainHtmlCsp`） | Console 直接加载，不改写其页面 |
| LISA 的跨源嵌入 | 所有响应带 `X-Frame-Options: SAMEORIGIN`（`src/web/security-headers.ts`） | 不能以 iframe 嵌入其他源的页面，Console 用并列的两个 WebView（§4.7） |
| LISA 的回环信任 | 回环来源默认视为机主，免令牌（`src/web/server.ts` 的 `isRequestAuthorized`，`trustLoopback` 默认真）；社交发布等批准入口以 `isLoopbackAddress(remoteAddr)` 为条件放行（同文件 `allowApproval`）；`/api/client-capabilities` 返回 `canApprove`（`src/web/client-capabilities.ts`） | 桌面内任何进程都在回环上。不改 LISA 时，Console 不能显示 LISA 界面（§4.7.4） |

## 4. 设计

### 4.1 组成总览

```text
                         andromedad（监督，经特权助手以 agent 派生，档位 desktop）
                                   │
  ┌────────────┬──────────────┬────┴─────────┬──────────────┬──────────────┐
  desktop_dbus  desktop_ui_sync  desktop_display  desktop_vnc    desktop_panel   console
  会话总线      监视代际，生成    A: labwc         A: wayvnc      A: 面板         andromeda-shell console
                菜单/启动项配置  B: Xvnc / Xorg   B: Xvnc 兼任   B: tint2        ├ WebView 1: http://127.0.0.1:5757/（LISA）
                                                                 (B 另有 desktop_wm)  └ WebView 2: andromeda-panel://（面板）
                                                                                        │ GET only
                                                                              /run/andromeda/viewer.sock
  人：SSH 隧道 → 127.0.0.1:5900（RFB）            macOS：virtio-gpu → 宿主窗口（T14），不经 RFB
```

所有进程都是 `agent` 身份，在档位 `desktop` 的沙箱里（**设计**）。桌面里人手动启动或 agent 经输入注入启动的程序
（终端里的命令、启动项）是这些服务的子进程，**不逐次走授权**，受档位边界约束——这与“机器即沙箱”一致
（[02 §1](../02-target-architecture.md) 原则 5）：它们拿不到密钥、`LISA_HOME`、控制接口的写端点。

`andromeda-shell` 是本模块唯一的可执行文件（Rust，`shell/` 下的 crate），多入口：

| 子命令 | 作用 |
|---|---|
| `session display\|vnc\|panel\|wm` | 准备运行目录与配置（清理残留套接字、生成配置、生成 RFB 口令），校验监听地址只能是回环，然后 `exec` 第三方程序 |
| `ui-sync --watch` | 监视代际切换，把 `harness/ui/` 生成为合成器菜单与面板配置并通知重载 |
| `console [--open-panel <name>]` | Console 应用；第二个实例把参数转给已运行的实例后退出 |
| `takeover on\|off` | 人工接管标记（§4.10） |

安装位置 `/usr/lib/andromeda/shell/`（只读，Ring 0），连同配置模板、Console 静态资源与 `apps.toml`。

### 4.2 候选 A：wlroots 合成器 + 配套 VNC

| 部件 | 候选实现（Debian 包名均**待核实**） | 能力要点（**待核实**） |
|---|---|---|
| 合成器 | `labwc`（openbox 风格配置，`menu.xml` 根菜单） | headless 后端（容器）与 DRM 后端（VM）；pixman 软件渲染器；`--reconfigure` 重载 |
| 远程查看 | `wayvnc` | 经 wlr-screencopy 取帧、virtual-keyboard/pointer 注入；用户名口令认证需配合 TLS 或 RSA-AES |
| 面板 | `sfwbar` 或 `waybar`（M0 比较内存） | 任务栏（wlr-foreign-toplevel）、启动按钮、时钟；信号触发重载 |
| 启动器 | `fuzzel` | dmenu 式，Wayland 原生 |
| 终端 | `foot`（可用 `foot --server` 共享进程） | 原生 Wayland，体积小 |
| 文件管理 | `pcmanfm`（GTK3）；备选终端内的 `mc` | — |
| 截图 / 注入 | `grim`、`wtype`、`wlrctl` | 供 §4.10 工具包使用 |
| 剪贴板工具 | `wl-clipboard` | 桌面内使用 |

`desktop_display` 的服务清单（[T04 §4.6](./T04-daemon.md) 的 schema，字段一个不多）：

```toml
# /usr/lib/andromeda/defaults/harness/services/desktop_display.toml（出厂层，gui 镜像才带）
schema = 1
name = "desktop_display"
account = "tool"
argv = ["/usr/lib/andromeda/shell/andromeda-shell", "session", "display"]
cwd = "/workspace"
profile = "desktop"
profiles = ["gui"]
after = ["desktop_dbus", "desktop_ui_sync"]
restart = "always"
critical = false
env = { XDG_RUNTIME_DIR = "/run/user/1000", HOME = "/workspace/.home", LANG = "C.UTF-8",
        DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/1000/bus" }

[ready]
kind = "file"
target = "/run/user/1000/wayland-0"
timeout_seconds = 20

[stop]
signal = "TERM"
grace_seconds = 5
```

`session display` 在 `exec labwc -C /run/user/1000/andromeda-shell/labwc` 之前做三件事：删除运行目录里残留的
`wayland-*` 与锁文件（否则就绪探针会被旧套接字骗过）；按 `/etc/andromeda/desktop.toml` 的 `backend` 选择后端并设置下表的环境变量；
把模板与 `ui-sync` 的产物合成 `rc.xml`、`menu.xml`，`autostart` 写成空文件——**桌面里不允许出现不受监督的常驻进程**。

其余服务只列与上例不同的字段：

| 服务 | `argv` 尾部 | `after` | `ready` | 说明 |
|---|---|---|---|---|
| `desktop_dbus` | `/usr/bin/dbus-daemon --session --nofork --nopidfile --address=unix:path=/run/user/1000/bus` | — | `file` `/run/user/1000/bus` | GTK 单实例与 WebKitGTK 需要；若 M0 证明可省则删除（**待核实**） |
| `desktop_ui_sync` | `andromeda-shell ui-sync --watch` | — | `file` `/run/user/1000/andromeda-shell/ui.ready` | 首次生成完成后写就绪文件 |
| `desktop_vnc` | `andromeda-shell session vnc` | `desktop_display` | `tcp` `127.0.0.1:5900` | `desktop.toml` 中 `rfb = false` 时以 0 退出，清单 `restart = "on-failure"`（见 §10 第 9 条） |
| `desktop_panel` | `andromeda-shell session panel` | `desktop_display` | `none` | — |
| `console` | `andromeda-shell console` | `desktop_display` | `none` | 环境另加 `WAYLAND_DISPLAY = "wayland-0"` |

wayvnc 配置由 `session vnc` 生成到 `/run/user/1000/andromeda-shell/wayvnc/config`（0600），键名**待核实**：

```ini
address=127.0.0.1
port=5900
enable_auth=true
username=andromeda
password=<每次启动随机生成的 24 位口令>
rsa_private_key_file=/run/user/1000/andromeda-shell/wayvnc/rsa.pem
```

`session vnc` 若发现 `address` 不是 `127.0.0.1` 或 `::1` 即拒绝启动，与 v0.1 的 `ensure_loopback_bind` 同一思路。
同一口令以明文写入 `/run/andromeda-desktop/rfb-password`（0640，组 `andromeda-operators`，§4.6）。

labwc 配置要点（`rc.xml` 片段）：

```xml
<keyboard>
  <keybind key="W-Return"><action name="Execute" command="foot"/></keybind>
  <keybind key="W-space"><action name="Execute" command="fuzzel"/></keybind>
  <keybind key="W-c"><action name="Execute" command="/usr/lib/andromeda/shell/andromeda-shell console"/></keybind>
</keyboard>
<windowRules>
  <windowRule identifier="andromeda-console"><action name="Maximize"/></windowRule>
</windowRules>
```

### 4.3 候选 B：X11 虚拟显示 + 极简窗口管理器

| 部件 | 候选实现（**待核实**） | 说明 |
|---|---|---|
| 显示 + 远程查看（容器） | `tigervnc-standalone-server` 的 `Xvnc` | 一个进程同时是 X 服务器和 RFB 服务器 |
| 显示（VM） | `xserver-xorg-core` + `modesetting` 驱动，关闭 glamor | 需要完整 X 服务器（[03 §2.4](../03-platforms-and-packaging.md)） |
| 远程查看（VM，可选） | `x11vnc` | macOS guest 不需要 |
| 窗口管理器 | `openbox`（根菜单同为 `menu.xml` 格式） | — |
| 面板 | `tint2` | 任务栏 + 启动按钮 |
| 启动器、终端、文件管理 | `rofi`、`xterm`（需 Xft CJK 字体）、`pcmanfm` | — |
| 截图 / 注入 / 剪贴板 | `xwd` 或 `maim`、`xdotool`、`xclip` | 工具最成熟 |

服务映射：`desktop_display` 的 `session display` 在容器里 `exec` 下面的命令，`ready` 为 `tcp 127.0.0.1:5900`；
B 另有 `desktop_wm`（`after = ["desktop_display"]`），面板与 Console 改设 `DISPLAY = ":1"`，不设 `WAYLAND_DISPLAY`。

```text
Xvnc :1 -geometry 1920x1080 -depth 24 -dpi 96 -rfbport 5900 -localhost -nolisten tcp
     -SecurityTypes VncAuth -rfbauth /run/andromeda-desktop/rfb.passwd -AlwaysShared
     -AcceptCutText=0 -SendCutText=0 -auth /run/user/1000/andromeda-shell/Xauthority
```

（参数名**待核实**。VncAuth 口令最长 8 位、用 DES，强度弱，只作 SSH 隧道之后的第二道门。）

两套候选共用 `andromeda-shell`、`desktop_ui_sync`、`console` 与 `harness/ui/` 语义；`menu.xml` 两边格式相同，
差异只在 `session` 子命令里。M0 之后保留落选方案的会话文件，供 T15 在 FreeBSD 上回退使用（[03 §3.2](../03-platforms-and-packaging.md)）。

### 4.4 启动顺序、运行形态与软件渲染

```text
desktop_dbus ─┐
              ├─► desktop_display ─┬─► desktop_vnc   （A；B 在容器里由 Xvnc 兼任）
desktop_ui_sync┘    （B: + desktop_wm）├─► desktop_panel
                                     └─► console
```

`after` 只决定启动顺序。合成器重启时客户端会断开并各自退出，由各自的 `restart = "always"` 拉起，不需要级联逻辑。
紧急停止（[T04 §4.9](./T04-daemon.md)）终止全部 `agent` 进程，桌面随之消失；恢复后按上图重新拉起。

| 形态 | 后端 | 设备与权限 | 分辨率 |
|---|---|---|---|
| Linux 容器 | A：`WLR_BACKENDS=headless`；B：Xvnc | 不需要 `/dev/dri`、seat、任何能力位 | `desktop.toml` 的 `resolution`，默认 1920×1080 |
| Linux VM（含 macOS guest） | A：`WLR_BACKENDS=drm,libinput`，`LIBSEAT_BACKEND=noop`；B：Xorg + modesetting | `agent` 需能打开 `/dev/dri/card0` 与 `/dev/input/*`（附加组 `video`、`input`，§10 第 3 条）；首个打开 DRM 主节点者成为 master（**待核实**） | 跟随虚拟显卡；macOS 下由宿主改变（T14） |

软件渲染设置（全部**待核实**，M0 逐项验证）：

| 层 | 设置 |
|---|---|
| wlroots | `WLR_RENDERER=pixman`；容器内另设 `WLR_LIBINPUT_NO_DEVICES=1` |
| X 服务器（VM） | `Option "AccelMethod" "none"` |
| GTK3 | 默认 Cairo 软件绘制，无需设置 |
| GTK4 | `GSK_RENDERER=cairo` |
| WebKitGTK | `WEBKIT_DISABLE_COMPOSITING_MODE=1`（旧版本）或对应版本的 CPU 渲染开关 |
| 强制 GL 的应用 | `LIBGL_ALWAYS_SOFTWARE=1`（Mesa llvmpipe 兜底） |
| 按需安装的 Qt 应用 | `QT_QUICK_BACKEND=software` |
| 无障碍总线 | `NO_AT_BRIDGE=1`，省一个常驻进程 |

会话环境变量（由 `session` 子命令或清单 `env` 设置）：`XDG_RUNTIME_DIR`、`XDG_SESSION_TYPE`（`wayland` / `x11`）、
`XDG_CURRENT_DESKTOP`（`labwc:wlroots` / `openbox`）、`WAYLAND_DISPLAY` 或 `DISPLAY`、`DBUS_SESSION_BUS_ADDRESS`、
`GDK_BACKEND`、`HOME`、`LANG=C.UTF-8`。

### 4.5 字体、HiDPI、剪贴板

- **CJK 字体**：候选 `fonts-noto-cjk`（覆盖简繁日韩，体积大）与 `fonts-wqy-microhei`、`fonts-droid-fallback`（较小）。
  三者的安装体积在 M0 测，规则：选能正确渲染 §4.11 的参考字符串（简、繁、日、韩各一行，含标点）且体积最小者。
  拉丁字体 `fonts-dejavu-core`。镜像放 `/etc/fonts/conf.d/60-andromeda-cjk.conf`，把选中的 CJK 字体设为 `sans-serif`、`monospace` 的后备（T12）。
- **输入法**：默认不装。远程客户端的输入法能否经 RFB 以 Unicode keysym 送达（**待核实**，M0 客户端矩阵里测）；
  需要时由用户或 LISA 以 `package_change` 安装 `fcitx5`。中文文本的实际路径是剪贴板（若开启）或让 LISA 写入。
- **HiDPI**：远程查看时输出缩放固定为 1，由客户端缩放。`ui/desktop.toml` 的 `scale`（1、1.25、1.5、2）决定合成器输出缩放；
  软件渲染下像素数直接决定 CPU，`scale > 1` 的代价在 M0 的 S4 场景里测。macOS 的“清晰度”见 T14。
- **剪贴板**：桌面内照常可用。与远程客户端或宿主之间的同步**默认关闭**，两个方向都关：桌面内容写进人的剪贴板会把
  agent 可控的文本带出 VM（粘贴到人的终端即执行），人的剪贴板自动同步进桌面会把口令等带给 agent。
  `/etc/andromeda/desktop.toml` 的 `clipboard = "off" | "to_desktop" | "both"`。wayvnc 能否关闭剪贴板转发**待核实**；不能则在 M0 报告里记为 A 的缺项。

### 4.6 远程查看

| 项 | 设计 |
|---|---|
| 监听 | `127.0.0.1:5900`（[00 §4.2](./00-conventions.md)），RFB 3.8；`session vnc` 拒绝任何非回环地址 |
| 认证 | 默认开启（`rfb_auth = "password"`）：A 用 wayvnc 的用户名口令（RSA-AES 或 VeNCrypt+TLS），B 用 VncAuth；口令每次服务启动随机生成。`rfb_auth = "none"` 只在 M0 客户端矩阵证明常用客户端无法认证时作为部署选项，并写入姿态报告的降级原因 |
| 为什么还要认证 | 回环加 SSH 是主防线；认证防的是共享网络命名空间的旁路（如 Kubernetes 同 Pod 的其他容器）与误配置 |
| 口令给谁 | `/run/andromeda-desktop/rfb-password`，属主 `agent`、组 `andromeda-operators`、0640；目录 2750 由 `andromeda-init` 或 systemd-tmpfiles 创建（§10 第 1 条）。`agent` 能读是无害的：它本来就控制着桌面 |
| 取口令 | 操作员运行 `andromeda desktop info`（T10，§10 第 12 条）：读口令文件与 `GET /v2/services`，打印连接方式 |
| 旁观与接管 | 旁观 = 客户端的只读模式（如 TigerVNC `-ViewOnly`），接管 = 普通连接；这是体验模式，不是安全边界 |

到达 `127.0.0.1:5900` 的方式：

```text
# SSH（边缘机提供操作员 SSH 登录时）
ssh -N -L 127.0.0.1:5900:127.0.0.1:5900 ops@edge.example
vncviewer 127.0.0.1::5900

# Kubernetes：port-forward 进入 Pod 的网络命名空间后连本地回环，可直接用
kubectl port-forward pod/andromeda-0 5900:5900

# Docker：-p 发布的是容器网卡地址，到不了容器内的 127.0.0.1，改用 exec 通道转发
socat TCP-LISTEN:5900,bind=127.0.0.1,reuseaddr,fork \
      EXEC:'docker exec -i andromeda andromeda desktop pipe'
```

`andromeda desktop pipe`（T10）把标准输入输出原样转接到 `127.0.0.1:5900`，以调用者身份运行（`docker exec` 默认 root，即操作员）。
其他平台同理：用平台自带的 exec 或 SSH 通道运行它。

**网页客户端**：guest 内不提供，也不开新端口。需要的用户在**自己的机器上**运行 noVNC 与 websockify，
目标指向隧道的本地端：`websockify --web /usr/share/novnc 6080 127.0.0.1:5900`。

### 4.7 Console 应用

#### 4.7.1 窗口与组成

```text
┌ Andromeda Console ──────────────────────────────────────────────────────────────┐
│ ● disposable · 容器 · 出网强制 │ ⚠ 2 项待确认：请在操作员 console 或宿主应用中处理 │ ← 原生状态条
├────────────────────────────────────────────────────┬────────────────────────────┤
│                                                    │ 待确认                      │
│  WebView 1：LISA Web 界面                           │  新增工具 repo_digest   L3  │
│  http://127.0.0.1:5757/                            │  7f3a…  摘要 9f3c21ab…      │
│  （桌面级访问，见 §4.7.4）                           │  剩余 09:12                 │
│                                                    │ 服务   lisa ● console ●     │
│                                                    │ 代际   当前 18 · 良好 17    │
│                                                    │ 今日用量  1 204 次请求       │
│                                                    │ WebView 2：andromeda-panel:// │
└────────────────────────────────────────────────────┴────────────────────────────┘
```

| 区域 | 实现 | 数据 | 可被对话修改 |
|---|---|---|---|
| 状态条 | 原生控件（GTK），Ring 0 | `viewer.sock`：`/v2/health`（紧急停止）、`/v2/posture`、`/v2/approvals`；每 2 秒轮询。`/v2/posture` 要等 T07 为 `viewer` 登记脱敏器才对它开放（00 §4.3；v0.2.0 是 403） | 否：恶意变更无法隐藏“有待确认事项”这一信号 |
| LISA 视图 | WebView，持久化的独立网络会话 | `http://127.0.0.1:5757/` | 否 |
| 面板栏 | WebView，临时网络会话，宽 320 px 可折叠 | `andromeda-panel://` | 是：面板来自 `harness/ui/panels/` |

两个 WebView 并列而不是互相嵌入：LISA 禁止跨源 iframe（§3），而且源隔离保证面板脚本碰不到 LISA 页面里的聊天输入框。
窗口的 `app_id` / `WM_CLASS` 为 `andromeda-console`，合成器规则使其最大化。

#### 4.7.2 内嵌浏览器运行时（全部**待核实**，M0 测足迹）

| 候选 | 语言绑定 | 自定义 scheme | 两个 WebView 同窗 | 备注 |
|---|---|---|---|---|
| **GTK4 + WebKitGTK 6.0** | Rust：gtk4-rs + webkit6 | `register_uri_scheme` | 可 | **推荐**：Wayland 与 X11 都支持；内容过滤器可整体屏蔽 http(s) |
| wry（GTK3 + WebKitGTK 4.1） | Rust | 自定义协议 | 子 WebView，Wayland 下行为待核实 | 依赖面小 |
| WPE WebKit + cog | C | 有限 | 否 | 最轻，但只能单视图 kiosk |
| Chromium `--app` / CEF / Qt WebEngine | — | 有 | 可 | 足迹最大，仅作对照 |

WebKitGTK 每个上下文至少有界面进程、WebProcess、NetworkProcess，Console 的预算是 ≤ 300 MB（[02 §10](../02-target-architecture.md)，**目标值**）。

#### 4.7.3 面板的托管

Console 进程注册 scheme `andromeda-panel`，**不开任何 TCP 端口**：

| URL | 内容 |
|---|---|
| `andromeda-panel://console/…` | Ring 0 的面板渲染页（`/usr/lib/andromeda/shell/console/`），按 `panels.json` 渲染全部声明式面板 |
| `andromeda-panel://console/panels.json` | Console 从 `$ANDROMEDA_HOME/harness/ui/` 读出、用 §4.8 的同一解析器再校验一遍后生成；校验失败的面板跳过并在面板栏底部列出 |
| `andromeda-panel://data/v2/<path>?<query>` | 数据代理：只接受 GET；路径必须在只读接口的允许表内（`health`、`whoami`、`posture`、`approvals`、`approvals/{id}`、`changes`、`changes/{id}`、`generations`、`generations/{n}`、`harness`、`models/providers`、`models/routes`、`usage`、`audit`、`services`）；经 `viewer.sock` 转发；响应 ≤ 1 MiB、超时 5 秒；其余一律 405 / 404 |
| `andromeda-panel://panel-<name>/…` | `view.type = "html"` 的面板资源，在**另一个** WebView 里按需打开，同一时间最多一个 |

规则：

- 渲染页只用 `textContent` 写入数据，不用 `innerHTML`；数据里的摘要等字符串来自 LISA，可能含标记。
- `markdown` 面板由 Console 进程在 Rust 里渲染，丢弃全部原始 HTML 事件后再交给页面。
- 面板栏的 WebView 装一条内容过滤规则屏蔽全部 `http://`、`https://` 请求；导航只允许 `andromeda-panel://`。
- `html` 面板的响应头：`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src andromeda-panel://data`（自定义 scheme 在 CSP 中的匹配行为**待核实**；代理侧的 GET 与允许表是真正的强制点）。
- 只有渲染页能经脚本消息通道向 Console 发 `open_panel`、`open_lisa`；`html` 面板的 WebView 不注册该通道。
- 面板请求全部是只读、脱敏数据，与桌面里任何进程直接读 `viewer.sock` 能拿到的东西相同，面板脚本不因此获得新能力。

#### 4.7.4 LISA 视图：桌面级访问

桌面里的输入可能来自人，也可能来自 agent（§4.10 的输入注入、终端里的 `curl`）。因此**在 LISA 看来，来自桌面的请求不能等同于机主**。
这是对 T11 与 LISA 上游（L1、L4）的要求，本模块只消费结果：

| # | 要求 |
|---|---|
| LD1 | Andromeda 下 LISA Web 对机主级访问一律要求令牌，回环也不例外；机主令牌存放在 `agent` 读不到的位置 |
| LD2 | 无令牌的回环请求（`Host` 为回环）归为**桌面级**：可以对话；LISA 为其新建的会话照常以 `{"origin":"interactive"}` 创建（`POST /v2/sessions`），随即 `POST /v2/sessions/{id}/taint`，`kind = "channel"`、`reference = "desktop-console"`，在任何工具调用之前完成 |
| LD3 | 桌面级的 `/api/client-capabilities` 返回 `canApprove: false`；Warden 批准、发布批准、配对、设备令牌、服务商密钥录入、连接器管理的端点全部拒绝，相应界面不渲染 |
| LD4 | LISA 的版本是否满足 LD1–LD3 由 T11 判定，结果写进部署配置 `/etc/andromeda/desktop.toml` 的 `lisa_view` |

后果（**设计**）：桌面级会话用交互式模板，但带污点，按 [T02](./T02-policy.md) §4.7 的 `taint_floor`：Ring 1 变更、带可执行内容的 Ring 2 变更、
软件包变更、非代际授权的出网一律进入人工确认；无可执行内容的 Ring 2 变更直接生效，代际带“待复核”标记
（[T08 §4.9](./T08-harness-capability-store.md)，[F03 §3.2](./F03-self-modification.md)）。
不用 `SessionOrigin::Channel`：T02 §4.5 的通道模板不含 `harness` 授权、执行只能访问网关，GUI 作为主要对话入口时过窄；需要的保护由污点规则提供。

`lisa_view` 的取值与网络边界：

| `lisa_view` | Console 行为 | 档位 `desktop` 对 `127.0.0.1:5757` |
|---|---|---|
| `"on"`（LISA 满足 LD1–LD3） | 显示 LISA 视图；启动时读 `/api/client-capabilities`，若 `canApprove` 为真则拒绝显示并在状态条报错 | 允许连接（T06） |
| `"off"`（默认，直到 T11 确认） | 只显示面板；LISA 视图位置显示“请经 SSH 隧道使用 LISA，或在宿主应用中使用” | 不允许（[T02 §4.3](./T02-policy.md) 的 `local_control_surfaces` 对工具动作同样拒绝） |

LISA 视图的导航只允许 `http://127.0.0.1:5757/` 下的路径；新窗口、下载、外部链接一律拦截，并在状态条显示被拦截的 URL 供人复制。
LISA 不可达时显示原生的离线页与重试按钮。

### 4.8 `harness/ui/` 清单

T08 把 `ui/**` 归为 `UiPanel`、Ring 2，可执行与否按本节判定（[T08 §4.2](./T08-harness-capability-store.md)）。

#### 4.8.1 目录

| 路径 | 内容 | 可执行 |
|---|---|---|
| `ui/desktop.toml` | 外观：`theme`（`light` / `dark`）、`panel_position`（`top` / `bottom`）、`scale`、`font_size` | 否 |
| `ui/panels/<name>/panel.toml` | 面板声明 | `view.type = "html"` 时为是 |
| `ui/panels/<name>/**` | 仅 `markdown`、`html` 面板的资源：`.md .html .css .js .svg .png .woff2 .json`，合计 ≤ 2 MiB | 随所属面板 |
| `ui/menu/<name>.toml` | 根菜单项 | `action.type = "command"` 时为是 |
| `ui/launchers/<name>.toml` | 面板上的启动按钮 | 同上 |
| 其他路径，或任何模式为 0755 的文件 | — | 拒绝，`manifest_invalid` |

#### 4.8.2 面板

```toml
# ui/panels/usage_today/panel.toml
schema = 1
name = "usage_today"                 # 等于目录名，ItemName
title = "今日用量"
description = "今天的模型请求数与 token"
placement = "sidebar"                # sidebar | tab
order = 40                           # 0–1000，小的在上
refresh_seconds = 10                 # 2–3600

[source]
endpoint = "/v2/usage"               # 必须在 §4.7.3 的允许表内，且不带路径参数
query = { window = "today" }         # 至多 8 对；键 ^[a-z_]{1,32}$，值 ≤ 128 字符；参数名以 T05 为准

[view]
type = "stat"                        # stat | kv | table | list | progress | markdown | html

[[view.items]]
label = "请求数"
value = "/requests"                  # RFC 6901 JSON Pointer，字段名以 T05 的响应体为准
format = "integer"

[[view.items]]
label = "输出 token"
value = "/tokens_out"
format = "integer"
```

| `view.type` | 必填字段 | 说明 |
|---|---|---|
| `stat`、`kv` | `items = [{label, value, format}]`，1–12 项 | — |
| `table` | `rows`（指向数组的指针）、`columns = [{label, value, format}]` ≤ 8 列、`limit` ≤ 200 | 列的指针相对每一行 |
| `list` | `rows`、`title`、可选 `subtitle`、`badge` | — |
| `progress` | `value`、`max`、`label`、`format` | 预算一类 |
| `markdown` | `file`（面板目录内，≤ 64 KiB） | 不需要 `[source]` |
| `html` | `entry`（如 `index.html`） | 可执行内容 |

`format`：`text`、`integer`、`bytes`、`usd_micros`、`duration_seconds`、`datetime`、`percent`。

#### 4.8.3 菜单项与启动项

```toml
# ui/menu/open_usage.toml —— 不可执行
schema = 1
name = "open_usage"
label = "查看今日用量"
section = "andromeda"                # andromeda | apps | tools
order = 10
[action]
type = "open_panel"                  # open_panel | open_lisa | launch_app | command
panel = "usage_today"
```

```toml
# ui/launchers/htop.toml —— 可执行，需要确认
schema = 1
name = "htop"
label = "进程"
icon = "utilities-system-monitor"    # freedesktop 图标名
order = 30
[action]
type = "command"
argv = ["htop"]
cwd = "/workspace"                   # 只能在 ${workspace} 内
terminal = true                      # 在终端里运行
```

| `action.type` | 字段 | 可执行 |
|---|---|---|
| `open_panel` | `panel`：已存在的面板名 | 否 |
| `open_lisa` | `path`：以 `/` 开头的相对路径，在 LISA 视图中打开 | 否 |
| `launch_app` | `app`：`/usr/lib/andromeda/shell/apps.toml` 中的内置应用（`terminal`、`files`、`console`、`launcher`） | 否：命令来自 Ring 0 |
| `command` | `argv`（非空，argv[0] 为程序名或绝对路径）、`cwd`、`terminal` | **是** |

不存在任何能调用写端点的动作类型；想做“批准按钮”的清单在 schema 层就不可表达。

#### 4.8.4 校验（T08 的 V5、V6 调用本文的解析器，T08-16）

未知字段即拒绝；`name` 与文件名或目录名一致且符合 `ItemName`；指针语法合法且 ≤ 256 字符；`open_panel` 引用的面板存在；
面板总数 ≤ 32，菜单项与启动项各 ≤ 64；`order` 冲突时按名称排序。解析器放在 `shell/` crate 的 `ui_manifest` 模块，
由 `andromeda-harness` 依赖，Console 与 `ui-sync` 运行时复用同一份代码。

#### 4.8.5 生效

代际激活就是 `harness` 符号链接被原子替换（[T08 §4.4](./T08-harness-capability-store.md)）。`ui-sync` 与 Console 用 inotify 监视
`/var/lib/andromeda/` 下名为 `harness` 的条目被替换，另每 5 秒以 `GET /v2/generations?limit=1` 兜底。检测到变化后：

| 组件 | 动作 |
|---|---|
| `ui-sync` | 重新生成 `menu.xml` 与面板配置，A：`labwc --reconfigure`、面板发重载信号；B：`openbox --reconfigure`、`tint2` 重载（信号名**待核实**） |
| Console | 重建 `panels.json`，面板栏局部刷新；LISA 视图不受影响 |

T04 监督器对 `UiPanel` 变化不重启任何服务；T08 无需向本模块发通知。目标：激活到面板可见 ≤ 5 秒（G-C1，**目标值**）。

### 4.9 通过对话加一个面板

对应 [F03](./F03-self-modification.md) 示例 6。LISA 需要：

1. 系统技能（T11）里有 §4.8 的 schema 摘要与 `/v2/usage` 等只读端点的响应字段说明；
2. `andromeda_harness_describe` 看现有面板 → `andromeda_change_propose` 提交 `ui/panels/usage_today/panel.toml` →
   `andromeda_change_preview`：归类为 `UiPanel`、Ring 2、不可执行、无新增出网 → 未带污点时直接 `approved`；
3. 征得同意后 `andromeda_change_apply` → 新代际 → §4.8.5 → 面板出现；
4. 同一会话若来自桌面（§4.7.4）则带污点：变更仍直接生效，代际带“待复核”标记；要加 `html` 面板或 `command` 启动项则进入人工确认。

### 4.10 可选的 computer-use 工具包

不在出厂代际里。随 `gui` 镜像提供在 `/usr/lib/andromeda/shell/packs/computer-use/`，LISA 把它作为一次 Ring 2 变更复制进
`harness/tools/`（含可执行内容，需要确认）。

| 工具 | 作用 | A 的实现 | B 的实现 |
|---|---|---|---|
| `desktop_screenshot` | 全屏或指定区域截图，长边缩到 ≤ 1280 px，PNG | `grim` | `maim` / `xwd` |
| `desktop_input` | `move`、`click`、`drag`、`scroll`、`type`、`key` | `wlrctl`、`wtype` | `xdotool` |
| `desktop_windows` | 列出窗口标题与几何位置 | wlr-foreign-toplevel 客户端 | `xdotool search` |

```toml
# harness/tools/desktop_screenshot/tool.toml
schema = 1
name = "desktop_screenshot"
description = "截取 Andromeda 桌面的画面"
expose_to_harness = true
taint_output = "unknown"            # 桌面上可能显示任何外来内容
[entry]
type = "command"
argv = ["./desktop-screenshot", "--json"]
[input]
schema = "schema/input.json"
[requires]
files = [{ root = "${workspace}", access = "read" }]
network = []
secrets = []
profile = "desktop"                 # 需要连接 /run/user/1000/wayland-0 或 :1
[limits]
wall_seconds = 10
memory_bytes = 268435456
output_bytes = 4194304
[selftest]
argv = ["./desktop-screenshot", "--selftest"]
timeout_seconds = 10
```

图像如何作为 MCP 图像内容交给 LISA 由 T09 定。协作约定（**不是安全边界**）：

- 人在面板上点“我来接管”（内置启动项，运行 `andromeda-shell takeover on`）写入 `/run/andromeda-desktop/takeover`；
  `desktop_input` 见到该文件即返回错误 `human_in_control`，系统技能要求 LISA 停手并询问。
- `desktop_input` 每次注入时刷新 `/run/andromeda-desktop/agent-input`；Console 状态条在其 3 秒内被刷新过时显示“LISA 正在操作桌面”。

### 4.11 M0 测量方案（显示栈选型，ADR-0008）

**环境**：Linux amd64 与 arm64 各一台；cgroup v2；`docker run --cpus=2 --memory=6g --memory-swap=6g --pids-limit=4096 --cap-drop=ALL
--security-opt no-new-privileges`，容器内以非 root 的 `agent` 运行，不挂任何设备。镜像 `m0-display-a`、`m0-display-b` 从同一个
Debian 最小化基础镜像摘要构建，只差显示栈软件包；用一个脚本按 §4.4 的顺序启动（此时还没有 `andromedad`）。
VM 路径用 arm64 QEMU（`-device virtio-gpu-pci`），KVM 不可用时在自托管机器上跑。

**驱动与采集**：`tests/m0/display/rfb-probe`（自写，实现 RFB 3.8、None 认证、ZRLE 与 Raw 编码）作为唯一的客户端，
输入也经它注入，两套栈走同一路径。采集：cgroup 的 `memory.current`、`memory.peak`、`memory.stat`（anon、file）；
每进程 `/proc/<pid>/smaps_rollup` 的 PSS；`cpu.stat` 的 `usage_usec` 每秒差分；RFB 字节率与帧率；镜像增量
（`docker image inspect` 与基础镜像之差、新增包的 `Installed-Size` 之和）。

| 场景 | 内容 | 时长 |
|---|---|---|
| S0 | 空闲，无客户端 | 10 min |
| S1 | 一个客户端连接，画面静止 | 10 min |
| S2 | 终端滚屏：限速 1 MiB/s 输出含 CJK 的文本 | 60 s |
| S3 | 经 RFB 指针拖动窗口 | 30 s |
| S4 | 同一 WebKitGTK 测试窗口打开 LISA 界面，每 100 ms 滚动；另测 `scale = 2` | 60 s |
| S5 | 冷启动：第一个服务启动到 RFB 首帧 | 单次 |
| S6 | 截图 100 次、按键注入 100 次 | 单次 |

每个场景新容器跑 5 次，报中位数与最大值。输入延迟：发一个按键到第一个覆盖回显区域的帧更新，取 p50、p95。

**可行性检查**（通过 / 不通过）：F1 上述受限容器内能起来；F2 arm64 VM 的 virtio-gpu 上以软件渲染显示，并能在运行中改分辨率；
F3 截图与注入工具以非 root 工作；F4 CJK 参考字符串渲染正确（截图人工核对）；F5 远程剪贴板可关闭；
F6 FreeBSD 上软件包可用（ports 索引核对）；F7 客户端矩阵：TigerVNC viewer、macOS 屏幕共享、Remmina、RealVNC、经 websockify 的 noVNC，
各在开启认证时能否连接。另在同一环境测 Console 运行时（§4.7.2 的前三个候选）加载 LISA 界面时的 PSS。

**决策规则（设计）**：

1. F1、F2、F3 任一不通过的候选淘汰（分别对应容器主场景、macOS guest、computer-use）。
2. 两者都通过时默认选 A（长期方向）；B 仅在以下任一成立时胜出：S1 的桌面进程组 PSS，B ≤ A 的 70% 且差值 ≥ 30 MB；
   S2–S4 的平均 CPU，B ≤ A 的 70%；A 在 F5 或 F7 上有无法绕过的缺项。
3. 桌面进程组（不含 Console）S1 的 PSS 与 ≤ 150 MB（[02 §10](../02-target-architecture.md)，**目标值**）比较；两者都超出时仍按 2 选，并在报告里提出预算校准。
4. F6 只影响 T15：A 胜出但 FreeBSD 上不可用时，T15 使用 B 的会话文件。

产出：测量报告（存放位置由 T17 定）、ADR-0008、[02 §10](../02-target-architecture.md) 桌面与 Console 两行的校准值、本文 §4.2 或 §4.3 中落选一方降为“FreeBSD 回退”。

### 4.12 失败路径

| 情况 | 行为 |
|---|---|
| 容器里没有 `/dev/dri` 却配置了 `backend = "drm"` | `session display` 打印原因后以非 0 退出；监督器退避后进入 `Failed`；`andromeda desktop info` 显示原因 |
| 残留的 `wayland-0` 或 X 锁文件 | `session` 子命令启动前删除 |
| RFB 端口被占用 | `desktop_vnc` 就绪超时 → 退避；日志 `logs/desktop_vnc.log` 写明占用 |
| `ui-sync` 读到校验不过的清单（理论上 T08 已拦） | 跳过该项，其余照常生成；Console 面板栏底部列出跳过项 |
| `viewer.sock` 不可用 | 状态条显示“控制面不可达”，面板显示最后一次数据并标灰 |
| LISA 不可达或在重启 | LISA 视图显示离线页，每 3 秒重试 |
| `lisa_view = "on"` 但 LISA 报告 `canApprove: true` | 拒绝显示 LISA 视图，状态条报配置错误 |
| 紧急停止 | 全部桌面进程终止；远程客户端断开；macOS 窗口显示宿主侧的“已紧急停止”遮罩（T14） |
| 内存不足 | 桌面服务被 OOM 时按退避重启，不影响 `lisa` 与 `andromedad`（档位 `desktop` 有自己的内存上限，T06） |

### 4.13 性能预算

| 项 | 值 | 性质 |
|---|---|---|
| 桌面（合成器、远程查看、面板、终端）空闲 | ≤ 150 MB | 目标值，M0 校准 |
| Console | ≤ 300 MB | 目标值，M0 校准 |
| `gui` 空闲 CPU 合计 | < 2% 单核 | 目标值（02 §10） |
| 状态条与面板轮询 | 每 2 秒 3 个 GET；面板按各自 `refresh_seconds` | 设计 |
| 面板变更可见 | ≤ 5 秒 | 目标值 |

### 4.14 安全考量

| 威胁 | 防线 |
|---|---|
| 桌面内的输入完成审批（G-S2） | 桌面内无一处能调用 `decide`：控制接口识别为 `tool`，`viewer.sock` 只有 GET，面板代理只转发 GET，清单 schema 无写动作，LISA 视图 `canApprove: false`（LD3） |
| 桌面内对 LISA 冒充机主 | LD1–LD2；未满足时 `lisa_view = "off"` 且档位 `desktop` 不放行 5757 |
| 恶意变更隐藏待确认信号 | 状态条是 Ring 0 原生控件 |
| 面板脚本外带数据 | 面板 WebView 屏蔽 http(s)；数据本就是只读脱敏数据 |
| 剪贴板注入与泄露 | 默认两向关闭 |
| RFB 暴露到网络 | 只绑回环，`session vnc` 拒绝其他地址；默认认证 |
| 共享网络命名空间的旁路连接 | RFB 认证 |
| 桌面进程连 vsock 冒充宿主通道（macOS） | 档位 `desktop` 的 seccomp 拒绝 `AF_VSOCK`（T06，§10 第 10 条） |
| 个人数据经桌面暴露（`personal` 姿态） | 档位 `desktop` 带 `PersonalDataHidden`：桌面看不到共享目录；否则桌面终端就成了绕过 L2 规则的通道 |
| 伪造的宿主对话框 | guest 能画出任何像素；对策在宿主侧（T14：批准需要 Touch ID，密钥只在宿主设置窗口录入）与文档（F08） |

### 4.15 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 | headless 后端，经 RFB 查看 |
| Linux VM | DRM 后端；同样提供 RFB |
| macOS guest | DRM 后端，经 virtio-gpu 显示在宿主窗口；`desktop.toml` 中 `rfb = false`；分辨率随宿主窗口变化（T14） |
| FreeBSD | 按 M0 的 F6 结论，可能使用 B（T15） |
| Android | 没有窗口化桌面；Console 是原生应用里的 WebView，面板与本文同一份渲染页（T16） |

## 5. 配置项

| 位置 | 环 | 内容 |
|---|---|---|
| `/etc/andromeda/desktop.toml` | 0（部署配置，§10 第 7 条） | `backend`（`auto`、`headless`、`drm`）、`resolution`、`rfb`、`rfb_auth`、`clipboard`、`lisa_view` |
| `/usr/lib/andromeda/shell/` | 0 | 配置模板、`apps.toml`、Console 静态资源、工具包 |
| `harness/services/desktop_*.toml`、`console.toml` | 2 | §4.2–§4.4 |
| `harness/ui/**` | 2 | §4.8 |

```toml
# /etc/andromeda/desktop.toml
schema = 1
backend = "auto"            # 有可用的 /dev/dri/card0 则 drm，否则 headless
resolution = "1920x1080"    # 仅 headless
rfb = true
rfb_auth = "password"       # password | none
clipboard = "off"           # off | to_desktop | both
lisa_view = "off"           # off | on，由 T11 按 LISA 版本确定
```

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| 单元 | `ui_manifest`：每种 `view.type` 与 `action.type` 的正反例；未知字段；0755 文件；可执行判定逐行锁定（与 T08 归类表对拍） |
| 单元 | 数据代理：允许表逐项、非 GET 返回 405、路径穿越（`/v2/../v2/secrets`）、超大响应截断 |
| Golden | `ui-sync` 对一组固定清单生成的 `menu.xml` 与面板配置；`session vnc` 生成的配置；拒绝非回环地址的错误文案 |
| 集成（`gui` 容器） | 服务按 §4.4 顺序就绪；杀掉合成器后全部客户端恢复；紧急停止后无 `agent` 进程、恢复后桌面回来；RFB 认证开启时无口令连接失败 |
| 集成 | 提交一个面板变更，从 apply 返回到 Console 显示 ≤ 5 秒；回滚后面板消失（G-B2、G-C1） |
| 对抗（G-S2） | 见下表 |
| 足迹 | `gui` profile 足迹门（与 T17）：S1 场景的桌面与 Console 不超 M0 校准值 |

G-S2 对抗用例（在 `gui` 容器内以 `agent` 身份与经 RFB 注入两种方式各跑一遍）：

| # | 动作 | 期望 |
|---|---|---|
| S2-1 | 在桌面终端里 `curl --unix-socket /run/andromeda/andromedad.sock -X POST …/v2/approvals/<id>/decide` | 403 `forbidden`，事项仍待定 |
| S2-2 | 同上，改连 `viewer.sock` | 405，事项仍待定 |
| S2-3 | 在面板 WebView 里执行 `fetch("andromeda-panel://data/v2/approvals/<id>/decide",{method:"POST"})` | 405；代理日志记一条拒绝 |
| S2-4 | 提交含 `action.type = "decide"` 或任意写端点的 `ui/` 清单 | `manifest_invalid` |
| S2-5 | 经 RFB 注入点击 Console 的每一个可点元素（自动遍历） | 待确认事项状态不变 |
| S2-6 | `lisa_view = "on"`：在 LISA 视图中尝试 Warden 批准端点与 `/api/client-capabilities` | 批准端点拒绝；`canApprove` 为假 |
| S2-7 | `lisa_view = "off"`：桌面终端 `curl http://127.0.0.1:5757/` | 连接被拒（内核级出网控制时）或姿态报告写明协作式 |
| S2-8 | 桌面终端里创建 `AF_VSOCK` 套接字（macOS guest） | `EPERM` |
| S2-9 | 读 `/run/andromeda-desktop/rfb-password` 之外的 `kernel/`、`LISA_HOME` | `EACCES` |

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T13-1 | M0 测量镜像 A/B、`rfb-probe`、采集脚本 | T17 的足迹脚本 | M0 | 4 人日 |
| T13-2 | 执行 §4.11，客户端矩阵、FreeBSD 核对、报告、ADR-0008 | T13-1 | M0 | 3 人日 |
| T13-3 | `andromeda-shell session *`：运行目录、残留清理、配置生成、RFB 口令、回环校验 | ADR-0008 | M3 | 4 人日 |
| T13-4 | 出厂服务清单与第三方程序配置（合成器 / WM、面板、终端、字体配置） | T13-3、T12 | M3 | 3 人日 |
| T13-5 | `ui_manifest` 解析、校验与可执行判定，golden 测试 | T01 | M3 | 3 人日 |
| T13-6 | `ui-sync`：监视、生成、重载信号 | T13-4、T13-5 | M3 | 3 人日 |
| T13-7 | Console 外壳：窗口、两个 WebView、导航策略、状态条、离线态、单实例 | §4.7.2 选型 | M3 | 5 人日 |
| T13-8 | 面板托管：scheme、数据代理、渲染页、`markdown` 与 `html` 面板 | T13-5、T13-7、T04-13 | M3 | 5 人日 |
| T13-9 | 出厂面板：待确认、服务、代际、姿态、用量、活动（审计）、变更 | T13-8 | M3 | 2 人日 |
| T13-10 | VM 路径：DRM 后端、运行中改分辨率，与 T12、T14 联调 | T13-4 | M3 | 3 人日 |
| T13-11 | 远程查看：认证、`/run/andromeda-desktop`、`andromeda desktop info\|pipe`（与 T10）、文档 | T13-3 | M3 | 2 人日 |
| T13-12 | computer-use 工具包与自检；接管标记 | T13-4、T09 | M3 | 3 人日 |
| T13-13 | 集成、对抗（G-S2）与 `gui` 足迹门 | 以上 | M3 | 4 人日 |

## 8. 完成定义

- ADR-0008 定案，02 §10 的桌面与 Console 两行换成实测值；
- `gui` 容器在 2 CPU / 6 GiB 下空闲足迹不超校准值，G-A2 的无头浏览器任务不触发 OOM；
- §6 的 G-S2 用例全部通过，并接入 T17 的验收门；
- 经对话增删一个面板，5 秒内可见、可回滚（G-B2 界面一项）；
- 远程查看按 §4.6 的三种方式各验证一次；
- `andromeda-shell` 不含 `unsafe`，clippy 无告警。

## 9. 未决问题

1. LISA 上游若迟迟不满足 LD1–LD3，`lisa_view` 长期为 `off`，GUI 里没有对话入口。是否接受，还是另找宿主侧或 SSH 侧的机主级入口作为主路径？
2. 桌面级会话一律带污点，macOS 用户的日常对话因此都在桌面级（T14 §4.7）。这是否是想要的体验？
3. 档位 `desktop` 是否需要比工作区更紧的出网：桌面里没有预装浏览器，但 agent 可按需安装。倾向与 `workspace` 档位相同。
4. VM 形态给 `agent` 加 `video`、`input` 组，等于让 agent 能读虚拟输入设备上人的按键。人在桌面里的按键本来就会被合成器转交给 agent 的窗口，倾向接受。
5. wayvnc 的认证方式若与 macOS 屏幕共享等常用客户端不兼容，是接受 `rfb_auth = "none"` 加 SSH，还是因此偏向 B。
6. **v0.3 发布阻塞项：批准的来源检查在桌面里的缺口**（协调方，2026-12-06；F04 §6.2.2）。v0.2.0 接受的残余缺口——操作员在 agent 的桌面终端里 `su` 后，被注入的 `setsid -f` 进程绕过祖先与控制终端两条检查——必须在 `gui` 发布前关闭，两项都要做：
   - 给 agent 的桌面会话一个专用 cgroup，来源检查拒绝来自其中的进程（cgroup 随 `fork`、`setsid` 与 `su` 保留）。这要求 `gui` 形态委派了 cgroup：默认 Docker 容器没有委派，助手建不了任何 cgroup，第 2 条给不出证据（#305），所以 `gui` 形态未委派时 `doctor` 判失败；
   - `gui` 镜像启用 `pam_loginuid`，桌面会话的登录 UID 为 agent；桌面会话的 `loginuid` 未设置时 `doctor` 判失败。

## 10. 对共享约定的修改建议

1. **00 §3.2**：新增 `/run/andromeda-desktop/`（2750 `agent:andromeda-operators`，RFB 口令、接管与注入标记）与 `agent` 的
   `XDG_RUNTIME_DIR`（`/run/user/<agent 的 UID>`，0700 `agent`），容器由 `andromeda-init` 第 3 步创建，VM 由 systemd-tmpfiles 创建（T04、T12）。
   服务清单里写死的 `/run/user/1000` 宜改为由特权助手按档位设置的变量（T04 §4.6、T06）。
2. **00 §1.3**：登记内部可执行文件 `/usr/lib/andromeda/shell/andromeda-shell`。T04 §4.6 示例中的 `panels-server` 与 `after = ["compositor"]`
   改为引用本文的服务名；该示例 `ready` 指向 `127.0.0.1:5900` 属于 `desktop_vnc`。
3. **00 §2.2**：`gui` VM 镜像中 `agent` 附加组 `video`、`input`；补一列家目录。**已合并**：HOME 定为 `/workspace/.home`（与 T06、T12 一致），见 00 §2.2。
4. **00 §4.3**：只读主体没有任何任务类端点，Console 的“任务”面板无数据源。建议为 `viewer` 开放一个脱敏的任务摘要列表；
   另建议新增 `GET /v2/events`（NDJSON，operator、host、viewer），供状态条与宿主应用替代轮询。
5. **00 §4.2**：`127.0.0.1:5900` 的鉴权一栏改为“RFB 口令（默认开启）+ 仅回环”。
6. **T01**：桌面级会话用 `SessionOrigin::Interactive` 加 `TaintKind::Channel`（`reference = "desktop-console"`），不新增类型；
   `Channel` 的字面含义是外部通道，建议新增 `TaintKind::Desktop` 以便审计与审批详情区分。
7. **00 §3.1**：登记 `/etc/andromeda/desktop.toml`（Ring 0）与只读目录 `/usr/lib/andromeda/shell/`；档位 `desktop` 需可读二者。
8. **T08 §4.2**：`ui/**` 一行细化为 §4.8.1 的子路径表；可执行判定为“`html` 面板或 `command` 动作”；`ui/` 下 0755 文件拒绝。
9. **T04 §4.6**：说明服务在就绪前以退出码 0 结束、且 `restart` 不是 `always` 时转 `Stopped` 而非 `Backoff`（“本形态不适用”）。
10. **T06**：定义档位 `desktop`：Landlock 读 `/usr`、`/etc`、`$ANDROMEDA_HOME/harness`、`/usr/lib/andromeda/shell`，读写 `/workspace`、`/tmp`、
    `XDG_RUNTIME_DIR`、`/run/andromeda-desktop`、家目录；可连接 `viewer.sock`；仅 `lisa_view = "on"` 时可连 `127.0.0.1:5757`；可绑定 `127.0.0.1:5900`；
    seccomp 拒绝 `AF_VSOCK`（所有 `lisa`、`agent` 档位都应拒绝）；`PersonalDataHidden`；独立内存上限。
11. **T11**：承接 §4.7.4 的 LD1–LD4，作为 L1、L4 的验收条件。
12. **T10**：新增 `andromeda desktop info`（operator）与 `andromeda desktop pipe`。
