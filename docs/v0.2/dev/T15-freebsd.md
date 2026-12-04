# T15 · Unix 版（FreeBSD）

> 所属：技术模块。里程碑：M4 实现，M5 发布；其中 `Paths` 抽象（T15-1）提前到 M1，随 T04-1 落地。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[T04 守护进程](./T04-daemon.md)、
> [平台与打包 §3](../03-platforms-and-packaging.md)、[目标架构 §6.1、§8](../02-target-architecture.md)。
>
> 标注约定（[00 §9.3](./00-conventions.md)）：未加标注的陈述是**设计**；〔现状〕附仓库路径；
> 〔待核实：…〕写明去哪里核对；〔目标值〕是未实测的预算。本文所有 FreeBSD 行为都没有在本次工作中实测。

## 1. 目的与范围

按决策 D4，Unix 版是**装在已有类 Unix 宿主上的可移植 userland**，不带内核，以 FreeBSD 为参考平台。本文规定：

- 各模块在 FreeBSD 上哪些代码共用、哪些要写平台后端、哪些不支持；
- 路径映射与 `Paths` 抽象（任何模块不得写死路径）；
- rc.d 启动、软件包里的账户创建、对端凭据识别主体；
- T06 的 jail 沙箱后端、内核辅助进程的 Capsicum 降权、T07 的环境探测、出网控制；
- Node 与 LISA 在 FreeBSD 上的来源与需上游验证的项（[02 §6.4](../02-target-architecture.md) L7）；
- 软件包、port 骨架、jail 模板、VM 镜像、GUI 选项；CI 与 G-P3 的验收子集；
- OpenBSD、NetBSD、illumos 的社区等级要求。

**不在范围内**：bhyve 执行器后端（§4.6.10 只做预留）、FreeBSD 上的 `gui` profile 交付、FreeBSD 上的 OCI 容器形态。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `MachineBoundary::Jail`、`SandboxFeature::{Jail, Capsicum}`、`IsolationAttestation`、`Posture` |
| 依赖 | T04 | 部署配置、启动序列、`identify`；本文给出 FreeBSD 侧的 rc.d 与对端凭据细节 |
| 依赖 | T06 | `SandboxBackend` trait 与特权助手协议；本文定义 `freebsd-jail` 后端需要的扩展（§4.6.7） |
| 依赖 | T07 | 平台探测 trait；本文给出 FreeBSD 的证据与判定（§4.8） |
| 依赖 | T05、T08、T10、T11、T13 | 仅路径、TLS 信任根、祖先链检查、Node 来源、显示栈软件包 |
| 被依赖 | T17 | FreeBSD CI 与 G-P3 |

## 3. 现状

仓库里**没有任何 FreeBSD 专用代码，也没有 FreeBSD 构建或 CI**。

| 项 | 现状 | 对本文的含义 |
|---|---|---|
| 硬件探测的平台分派 | [`probe/mod.rs`](../../../crates/andromeda-hardware/src/probe/mod.rs) 第 7–16、36–43 行按 `linux`、`macos`、`windows` 分派，其余落入 [`probe/other.rs`](../../../crates/andromeda-hardware/src/probe/other.rs)：`OsFamily::Other`、内存 `None`、虚拟化 `None`，并附一条“没有详细探测后端”的警告 | FreeBSD 目前得到的就是这个空报告。T07 的 FreeBSD 探测器是新代码 |
| 只对 Linux 生效的代码 | 全仓 `cfg(target_os = "linux")` 只出现在上面的探测分派里；`sysfs.rs` 只在 Linux 或 `all(test, unix)` 下编译 | 控制面 crate 本身不依赖 Linux |
| `cfg(unix)` 的用法 | [`auth.rs`](../../../crates/andromeda-taskd/src/auth.rs) 第 245–258、289–295 行：令牌文件与目录的权限位检查、以 0600 创建；[`store.rs`](../../../crates/andromeda-runtime/src/store.rs) 第 258、384、390 行：rename 后对目录 fsync；[`main.rs`](../../../crates/andromeda-taskd/src/main.rs) 第 179–192 行：tokio 的 SIGTERM | 都是 POSIX 通用接口，预期在 FreeBSD 上原样可用〔待核实：在 FreeBSD 上跑 `cargo test --workspace`，重点看对只读打开的目录 fsync 与 `fs4` 文件锁〕 |
| 其余平台条件代码 | `policy/src/lib.rs` 的 macOS、Windows 大小写测试；`core/src/capability.rs` 的 Windows 测试路径；`cli/src/main.rs` 第 710 行的 `cfg!(target_os = "windows")` | 与 FreeBSD 无关 |
| 写死的 Linux 路径 | `auth.rs` 第 82 行 `SYSTEM_TOKEN_PATH = "/run/andromeda-taskd/token"`；systemd 单元 [`andromeda-taskd.service`](../../../images/linux/vm/rootfs/usr/lib/systemd/system/andromeda-taskd.service) | 这类字面量正是 §4.2 要消灭的 |
| CI | [`ci.yml`](../../../.github/workflows/ci.yml) 的平台矩阵只有 ubuntu、macos、windows；`release-beta.yml` 只出 Linux、macOS、Windows 三个 CLI | 需要新增 FreeBSD 作业 |
| 可复用的 VM 脚手架 | [`os/scripts/lib/qemu.sh`](../../../tests/lib/qemu.sh) 的 `select_qemu_acceleration`（KVM 与 TCG 的判定）、`stop_child_process`；`lib/markers.sh` 的串口标记归一化 | §6.2 的 FreeBSD VM 作业直接复用 |
| 工具链 | `rust-toolchain.toml` 固定 1.85.0；`Cargo.toml` 全仓 `unsafe_code = "forbid"` | 系统调用只能经提供安全封装的 crate 或调用基本系统工具 |

LISA 侧（v0.34.0，只读核对，未运行）：

| 项 | 现状（LISA 路径） | 影响 |
|---|---|---|
| Node 要求 | `package.json` 的 `engines.node` 为 `>=22.19.0`；唯一的可选原生依赖是 `node-pty` | Node 版本取决于 FreeBSD ports |
| 平台分支 | `src/` 下 24 个非测试文件用 `process.platform` 分支，几乎都是 `darwin` 专属能力或 `linux` 专属路径 | 在 FreeBSD 上这些分支都走“其他”路径 |
| 自带沙箱 | `src/sandbox/sandbox.ts` 只认 `darwin`（seatbelt）与装了 bwrap 的 `linux`，其余平台在受限模式下抛 `SANDBOX_UNAVAILABLE` | 不影响本设计：隔离由执行器负责，不用 LISA 自带沙箱（T11） |
| 写死的 shell | `src/capabilities/local.ts:122`、`src/sandbox/sandbox.ts:52`、`src/hooks/runner.ts:24` 都直接 `spawn("/bin/bash", …)` | FreeBSD 基本系统没有 `/bin/bash`〔待核实：hier(7)、ports 的 shells/bash 安装位置〕，见 §4.10 |
| 钩子失败语义 | `src/hooks/runner.ts` 第 76–77 行：spawn 失败计为阻断；第 32、39 行：超时发 SIGTERM，被信号终止时 `code ?? 0` 计为通过 | 缺 shell 时是“全部阻断”而不是放行；被杀时是放行（T11 风险，§4.16） |
| 代理 | `src/proxy-bootstrap.ts` 把 `HTTPS_PROXY` 接到 undici 的全局 dispatcher，**不读 `NO_PROXY`** | 发往本机网关的请求也会进代理，§4.9 |

## 4. 设计

### 4.1 模块适配总表

| 模块 | 共用代码 | 需要 FreeBSD 后端（实现归各模块，需求见本文） | 不支持 / 不适用 |
|---|---|---|---|
| T04 守护进程 | 端点表、监督器、调度器、确认代理、紧急停止、部署配置解析 | rc.d 启动（§4.4）；对端凭据 `pid` 为空、操作员组查询（§4.5）；路径经 `Paths` | `andromeda-init`（不构建、不打包）；`NOTIFY_SOCKET` 就绪通知；vsock 宿主通道（`host_channel.kind = "none"`） |
| T05 网关与密钥 | 网关、预算、计量、文件密钥后端（[02 §7.3](../02-target-architecture.md)） | TLS 信任根的查找路径（§4.12） | — |
| T06 执行器 | 约束计算、输出截断、出网代理、`/v2/exec` 流式 | `freebsd-jail` 后端（§4.6）；特权助手的 jail、挂载、pf、rctl 操作；降级后端 `freebsd-uid` | Landlock、seccomp、各类 namespace、cgroup |
| T07 环境与姿态 | 从“证据”到 `Posture` 的判定纯函数 | FreeBSD 探测器（§4.8） | `/proc`、`/sys`、cgroup 文件 |
| T08 能力仓 | 全部 | 只换路径前缀（与 [T08 §4.15](./T08-harness-capability-store.md) 一致）；Capsicum 辅助进程（§4.7） | — |
| T10 CLI | 全部命令、UNIX socket 传输 | 祖先链检查改用 sysctl（§4.5）；`doctor` 的二进制路径检查改用 `Paths` | — |
| T11 LISA 集成 | 插件、钩子、MCP 注册 | Node 来源、LISA 依赖树的构建、`/bin/bash` 问题（§4.10） | LISA 自带沙箱 |
| T13 图形桌面 | 会话清单、Console 面板 | 显示栈软件包（§4.11.5） | v0.2.0 不交付 FreeBSD 的 `gui` profile |
| T02、T03 | 引擎、存储 | FreeBSD 版内置规则文件（§4.6.8）；目录 fsync 与文件锁的平台测试 | — |

### 4.2 路径映射与 `Paths` 抽象

[00 §3](./00-conventions.md) 的路径是 Linux 默认值。FreeBSD 的第三方软件惯例装在 `/usr/local` 下〔待核实：hier(7)、Porter's Handbook 的 PREFIX 一节〕。

| 用途 | Linux（00 §3） | FreeBSD | 说明 |
|---|---|---|---|
| CLI | `/usr/bin/andromeda` | `/usr/local/bin/andromeda` | |
| 守护进程 | `/usr/bin/andromedad` | `/usr/local/sbin/andromedad` | 系统服务放 sbin |
| 特权助手与沙箱启动器 | `/usr/bin/andromeda-sandbox` | `/usr/local/sbin/andromeda-sandbox` | 同一个二进制的 `spawner` 与 `run` 子命令 |
| 容器 PID 1 | `/usr/bin/andromeda-init` | 不安装 | FreeBSD 版没有容器形态 |
| 只读资产 | `/usr/lib/andromeda/` | `/usr/local/lib/andromeda/` | 只换前缀，`defaults/`、`policy/`、`providers/` 结构不变 |
| LISA 依赖树 | 由 T12 定 | `/usr/local/lib/andromeda/lisa/` | §4.10 |
| 部署配置 | `/etc/andromeda/andromedad.toml` | `/usr/local/etc/andromeda/andromedad.toml` | 属主 root:wheel，0644 |
| 运行时目录 | `/run/andromeda/` | `/var/run/andromeda/` | FreeBSD 没有 `/run`〔待核实：hier(7)〕；内容（三个 socket、pid 文件）与权限不变 |
| 特权助手私有目录 | — | `/var/run/andromeda-sandbox/`，0700 root:wheel | jail 挂载点与助手自己的 pid 文件；新增，见 §10 第 3 条 |
| 状态卷 `ANDROMEDA_HOME` | `/var/lib/andromeda` | `/var/db/andromeda` | 惯例上服务状态放 `/var/db`〔待核实：hier(7)〕；内部布局与 00 §3.3 完全相同 |
| 工作区 | `/workspace`（别名）与 `$HOME/workspace` | 规范路径 `/var/db/andromeda/workspace`；**软件包不在根目录建 `/workspace`**；jail 模板与 VM 镜像建 `/workspace` 符号链接并登记为别名 | 宿主安装时不往用户的根目录里加东西 |
| rc.d 脚本 | — | `/usr/local/etc/rc.d/andromeda_spawner`、`andromedad` | §4.4 |
| 补全脚本 | T10-19 | `/usr/local/share/zsh/site-functions/`、`/usr/local/share/bash-completion/completions/` | |

建议把状态卷放在独立的 ZFS 数据集上（`zfs create -o mountpoint=/var/db/andromeda <pool>/andromeda`），便于快照与迁移；软件包不替管理员建数据集，只在 pkg-message 里给出命令。

**`Paths` 抽象。** 路径计算是纯函数，放在 `andromeda-core`（不做 I/O，符合 [T01 §1](./T01-core-contracts.md)；见 §10 第 1 条）：

```rust
// crates/andromeda-core/src/paths.rs
pub struct InstallLayout {                 // 只读部分，编译期按 target_os 取默认
    pub bin_dir: &'static str,             // "/usr/bin" | "/usr/local/bin"
    pub sbin_dir: &'static str,            // "/usr/bin" | "/usr/local/sbin"
    pub lib_dir: &'static str,             // "/usr/lib/andromeda" | "/usr/local/lib/andromeda"
    pub config_file: &'static str,         // "/etc/andromeda/andromedad.toml" | "/usr/local/etc/…"
    pub runtime_dir: &'static str,         // "/run/andromeda" | "/var/run/andromeda"
    pub home: &'static str,                // "/var/lib/andromeda" | "/var/db/andromeda"
}
pub const fn install_layout() -> Option<InstallLayout>;   // Android 返回 None：一切由部署配置给出（T16）

pub struct PathsConfig {                   // 来自部署配置；缺省项取 install_layout()
    pub home: Option<PathBuf>, pub runtime_dir: Option<PathBuf>,
    pub workspace: Option<PathBuf>, pub workspace_aliases: Vec<PathBuf>,
    pub bin_dir: Option<PathBuf>, pub lib_dir: Option<PathBuf>,   // 只有 Android 需要给出（T16 §4.5）
}
pub struct Paths { /* 私有字段，全部为已归一化的绝对路径 */ }
impl Paths {
    /// 出错条件：任一路径不是绝对路径或不能通过 normalized_absolute；平台没有默认值且配置未给出。
    pub fn resolve(layout: Option<InstallLayout>, cfg: &PathsConfig) -> Result<Self, PathsError>;
    pub fn bin(&self, exe: Executable) -> PathBuf;          // Andromeda | Andromedad | Sandbox | Init
    pub fn config_file(&self) -> &Path;    pub fn lib_dir(&self) -> &Path;
    pub fn control_socket(&self) -> PathBuf;  pub fn viewer_socket(&self) -> PathBuf;
    pub fn spawner_socket(&self) -> PathBuf;  pub fn pid_file(&self) -> PathBuf;
    pub fn home(&self) -> &Path;           // 以下按 00 §3.3 拼接
    pub fn kernel_dir(&self) -> PathBuf;   pub fn generations_dir(&self) -> PathBuf;
    pub fn harness_view(&self) -> PathBuf; pub fn lisa_home(&self) -> PathBuf;
    pub fn logs_dir(&self) -> PathBuf;     pub fn cache_dir(&self) -> PathBuf;
    pub fn workspace(&self) -> &Path;      pub fn workspace_aliases(&self) -> &[PathBuf];
    pub fn builtin_policy(&self) -> PathBuf;  pub fn defaults_harness(&self) -> PathBuf;
}
```

规则：

- `ANDROMEDA_HOME`、`ANDROMEDA_SOCKET`、`ANDROMEDA_CONFIG` 的默认值改为“`install_layout()` 推出的值”，不再是 00 §6 表里的 Linux 字面量（§10 第 2 条）。
- T02 的 `PathVars` 由 `Paths` 构造：`andromeda_home`、`workspace`、`lisa_home` 与别名表。
- CI 守卫：除 `paths.rs`、测试与文档外，任何源文件出现 `/etc/andromeda`、`/run/andromeda`、`/var/lib/andromeda`、`/usr/lib/andromeda`、`/usr/bin/andromeda` 字面量即失败（T15-1 的一部分）。

### 4.3 账户与软件包脚本

账户名与组成员关系照抄 [00 §2.2](./00-conventions.md)；代码只按名称查。差异：

| 项 | FreeBSD |
|---|---|
| 创建工具 | `pw groupadd`、`pw useradd`〔待核实：pw(8)〕 |
| 数值 ID | 先试 00 的默认值；被占用时在 950–999（`agent` 在 1000–1099）里取下一个空闲值。FreeBSD 宿主上 1000 附近常被第一个交互用户占用〔待核实：adduser(8) 的默认起始 UID〕 |
| 同名但不是我们建的账户 | 以 GECOS 里的标记 `Andromeda <name>` 判断；没有标记即**中止安装**，不复用别人的账户 |
| `agent` 的登录 shell | `/usr/local/bin/bash`（软件包依赖 bash）；00 写的 `/bin/bash` 在 FreeBSD 不存在 |
| 卸载 | 不删账户、不删状态卷；pkg-message 给出手工清理命令（FreeBSD 惯例） |

```sh
#!/bin/sh
# pkg 的 pre-install 脚本（以 root 运行）。幂等。
set -eu
MARK="Andromeda"
mkgroup() { # name wanted_gid
  pw groupshow "$1" >/dev/null 2>&1 && return 0
  gid=$2; while pw groupshow -g "$gid" >/dev/null 2>&1; do gid=$((gid + 1)); done
  pw groupadd "$1" -g "$gid"
}
mkuser() { # name wanted_uid primary supplementary shell home
  if pw usershow "$1" >/dev/null 2>&1; then
    pw usershow "$1" | cut -d: -f8 | grep -q "^${MARK} " || { echo "账户 $1 已存在且不是 Andromeda 创建的，中止" >&2; exit 1; }
    pw usermod "$1" -G "$4"; return 0
  fi
  uid=$2; while pw usershow -u "$uid" >/dev/null 2>&1; do uid=$((uid + 1)); done
  pw useradd "$1" -u "$uid" -g "$3" -G "$4" -s "$5" -d "$6" -c "${MARK} $1" -h -
}
mkgroup andromeda 950; mkgroup lisa 951; mkgroup agent 1000
mkgroup andromeda-operators 952; mkgroup andromeda-ws 953
mkuser andromeda 950  andromeda lisa,andromeda-ws /usr/sbin/nologin   /nonexistent
mkuser lisa      951  lisa      andromeda-ws      /usr/sbin/nologin   /nonexistent
mkuser agent     1000 agent     andromeda-ws      /usr/local/bin/bash /var/db/andromeda/workspace
```

`agent` 的主目录取工作区，与 T12 对 Linux 的取值不同时以 T12 为准。`andromedad` 的启动序列第 2 步（[T04 §4.3](./T04-daemon.md)）照常检查“`lisa`、`agent` 不在操作员组”。

### 4.4 启动：rc.d

两个服务，顺序靠 rcorder 的 `REQUIRE` 保证：先特权助手，后 `andromedad`；关机时逆序。两者都用 daemon(8) 托管并在退出后重启
〔待核实：daemon(8) 的 `-r`、`-R`、`-P`、`-S`、`-T` 参数，以及 rc.subr(8) 在 `command=/usr/sbin/daemon` 时的 `procname` 写法〕。

```sh
#!/bin/sh
# /usr/local/etc/rc.d/andromeda_spawner
# PROVIDE: andromeda_spawner
# REQUIRE: FILESYSTEMS NETWORKING pf
# BEFORE: andromedad
# KEYWORD: shutdown
. /etc/rc.subr
name="andromeda_spawner"
rcvar="andromeda_spawner_enable"
load_rc_config "$name"
: ${andromeda_spawner_enable:="NO"}
: ${andromeda_spawner_config:="%%PREFIX%%/etc/andromeda/andromedad.toml"}
pidfile="/var/run/andromeda-sandbox/daemon.pid"
procname="/usr/sbin/daemon"
command="/usr/sbin/daemon"
command_args="-r -R 2 -P ${pidfile} -S -T andromeda-spawner \
  %%PREFIX%%/sbin/andromeda-sandbox spawner --config ${andromeda_spawner_config}"
start_precmd="andromeda_spawner_prestart"
stop_postcmd="andromeda_spawner_cleanup"
andromeda_spawner_prestart() {
	install -d -o root -g wheel -m 0700 /var/run/andromeda-sandbox
	install -d -o andromeda -g andromeda -m 0755 /var/run/andromeda
	andromeda_spawner_cleanup
}
andromeda_spawner_cleanup() {
	# 幂等：移除残留的 andromeda-t-* jail、卸载私有目录下的挂载、清空 pf 锚点 andromeda/*
	%%PREFIX%%/sbin/andromeda-sandbox spawner --cleanup --config ${andromeda_spawner_config}
}
run_rc_command "$1"
```

```sh
#!/bin/sh
# /usr/local/etc/rc.d/andromedad
# PROVIDE: andromedad
# REQUIRE: andromeda_spawner LOGIN
# KEYWORD: shutdown
. /etc/rc.subr
name="andromedad"
rcvar="andromedad_enable"
load_rc_config "$name"
: ${andromedad_enable:="NO"}
: ${andromedad_config:="%%PREFIX%%/etc/andromeda/andromedad.toml"}
pidfile="/var/run/andromedad.daemon.pid"          # root 所有，andromeda 账户改不了
procname="/usr/sbin/daemon"
command="/usr/sbin/daemon"
_launch="%%PREFIX%%/sbin/andromeda-sandbox run --account kernel --"   # 参数形状以 T06 为准
command_args="-r -R 10 -P ${pidfile} -S -T andromedad \
  ${_launch} %%PREFIX%%/sbin/andromedad --config ${andromedad_config}"
extra_commands="check"
check_cmd="andromedad_check"
start_precmd="andromedad_check"
start_postcmd="andromedad_wait_ready"
andromedad_check() {
	${_launch} %%PREFIX%%/sbin/andromedad --config ${andromedad_config} --check
}
andromedad_wait_ready() {
	i=0
	while [ $i -lt 10 ]; do
		[ -S /var/run/andromeda/andromedad.sock ] && return 0
		sleep 1; i=$((i + 1))
	done
	warn "andromedad 10 秒内未就绪；查看 /var/db/andromeda/logs/andromedad.log"
}
run_rc_command "$1"
```

- 降权沿用 [T04 §4.11](./T04-daemon.md) 第 5 步的做法：由 `andromeda-sandbox run` 完成附加组、GID、UID 的切换，不依赖 daemon(8) 的 `-u`。
- `andromedad` 自己写 `logs/andromedad.log`（T04）；daemon(8) 只把漏到 stderr 的内容送 syslog。
- 与 `andromeda-init` 第 7 步不同，daemon(8) 不会在连续失败后停手，只按 `-R` 间隔重启；`daemon.started` 会在审计里成串出现，`andromeda doctor` 据此提示崩溃循环。
- rc.conf 变量：`andromeda_spawner_enable`、`andromeda_spawner_config`、`andromedad_enable`、`andromedad_config`。

### 4.5 主体识别（对端凭据）

[T04 §4.4](./T04-daemon.md) 的判定表不变，只是取凭据的底层不同：

| 项 | FreeBSD |
|---|---|
| 接口 | tokio `UnixStream::peer_cred()`，底层是 `getpeereid(2)`〔待核实：tokio `net/unix/ucred.rs` 的 FreeBSD 实现〕 |
| 返回 | `uid`、`gid` 为对端 `connect(2)` 时的有效 ID；`pid` 为 `None`〔待核实：同上；`LOCAL_PEERCRED` 的 `struct xucred` 在较新版本里带 `cr_pid`，见 unix(4)〕 |
| 操作员组 | 按 `getgrouplist` 语义查账户库并缓存 60 秒；用安全封装的 crate，不能用时退到解析 `id -G <name>` 的输出〔待核实：候选 crate 对 FreeBSD 的支持与 `cargo deny` 结果〕 |
| socket 文件权限 | `andromedad.sock` 0666、`spawner.sock` 0600 与 Linux 相同；安全性来自对端凭据，不依赖 FreeBSD 是否检查 socket 文件的写权限〔待核实：unix(4)〕 |

**T10 的祖先链检查**（[T10 §4.7](./T10-cli-console.md)，Linux 读 `/proc/<pid>/status`）：FreeBSD 默认不挂 procfs〔待核实：procfs(5)〕，
改为逐级读 `sysctl kern.proc.pid.<pid>` 得到 `ki_ppid` 与 `ki_uid`；没有安全封装可用时退到 `ps -o ppid=,uid= -p <pid>`。
如果 F04 的内核侧检查需要对端 pid，FreeBSD 上要换成能取 `cr_pid` 的接口，否则该检查在 FreeBSD 上只能依赖环境变量判断，并在 `doctor` 里注明。

### 4.6 jail 沙箱后端（T06：`freebsd-jail`）

#### 4.6.1 选型

| 方案 | 每次执行的开销 | 杀掉整棵进程树 | 每次执行的限额 | 网络档位 | 结论 |
|---|---|---|---|---|---|
| A 每次执行建一个完整 jail（挂载、网络都现建） | 高：约 8 次挂载 + jail + 网络接口 | `jail -r` | rctl 以 jail 为主体，精确 | 任意 | 开销不可接受 |
| B 按网络档位常驻 jail，执行直接进入 | 低 | 需要 reaper（`procctl(PROC_REAP_KILL)`），安全封装待找 | rctl 只能按档位总量 | 档位固定 | 备选 |
| **C 档位 jail 常驻（挂载与网络建一次）+ 每次执行一个子 jail** | 低：一次 jail 创建，**不挂载** | `jail -r <子 jail>` | rctl 以子 jail 为主体 | 子 jail 继承档位 jail 的网络 | **采用** |

方案 C 依赖层级 jail、子 jail 继承父 jail 的网络栈、对子 jail 施加 rctl〔待核实：jail(8) 的 `children.max` 与层级命名、`vnet` 参数的继承语义、rctl(8) 对层级 jail 的支持〕。
任一项不成立就退到方案 B。开销以 §4.13 的测量为准。

#### 4.6.2 档位 jail 的根视图

根视图是**宿主文件系统的只读视图加白名单**，不是全新的基本系统：agent 可以直接用宿主装好的编译器和软件包，`PackageChange` 也照常装在宿主上（经特权通道，需确认）。

| 挂载（`R = /var/run/andromeda-sandbox/jails/<档位>/root`） | 选项 | 目的 |
|---|---|---|
| `mount -t nullfs /  $R` | `ro,nosuid` | 根文件系统只读 |
| 白名单内的其他文件系统（默认：`Paths` 的 `bin_dir`、`sbin_dir`、`lib_dir` 所在文件系统，以及配置的 `extra_ro_filesystems`） | `ro,nosuid` | nullfs 不跨挂载点，宿主上单独的数据集（如 `/usr/home`）**默认就不出现**〔待核实：nullfs(5)〕 |
| 空的只读 tmpfs 盖住：`/root`、`/usr/home`、`$HOME/kernel`、`$HOME/generations`、`$HOME/lisa`、`$HOME/logs`、`/usr/local/etc/andromeda`、`/var/run/andromeda`、`/var/run/andromeda-sandbox`，以及姿态里的 `personal_mounts` | `ro` | 纵深防御：这些目录本来就有属主保护（00 §3.3），盖住后个人数据对沙箱不可见 |
| `mount -t nullfs <workspace> $R<workspace>` | `rw,nosuid` | **同路径映射**：沙箱内外工作区路径一致，命令参数里的绝对路径不需要改写 |
| `mount -t tmpfs tmpfs $R/tmp` | `rw,nosuid,mode=1777,size=<tmp_bytes>` | 每个档位私有的 `/tmp` |
| `mount -t devfs devfs $R/dev` 并套规则集 | — | §4.6.4 |

白名单之外的挂载点一律不出现在 jail 里；这比“列黑名单”安全，宿主新增的挂载不会意外暴露。
盖住个人数据目录、且白名单不含任何 `personal_mounts` 时，证明里带 `PersonalDataHidden`。

#### 4.6.3 jail 参数

〔待核实：以下参数名与取值均以 jail(8) 为准〕

| 参数 | 档位 jail | 子 jail（每次执行） |
|---|---|---|
| 名称 | `andromeda-t-<档位>` | `andromeda-t-<档位>.<执行序号>` |
| `path` | `$R` | 同父 |
| `persist` | 是 | 是（执行结束由特权助手移除） |
| `vnet` | 是（§4.6.5） | 继承父 jail |
| `children.max` | 每档位并发上限（= `max_concurrent_exec`） | 0 |
| `enforce_statfs` | 2 | 2 |
| `allow.raw_sockets`、`allow.mount*`、`allow.chflags`、`allow.set_hostname` | 否 | 否 |
| `allow.sysvipc` | 否（需要时作为 Ring 1 放宽另开档位） | 继承 |
| `securelevel` | 3 | 继承 |
| `devfs_ruleset` | §4.6.4 | 继承 |
| `host.hostname` | `andromeda-tools` | 继承 |

#### 4.6.4 设备规则

用基本系统自带的 jail 规则集：非 VNET 用 `devfsrules_jail`，VNET 用 `devfsrules_jail_vnet`〔待核实：`/etc/defaults/devfs.rules` 里的名称、编号与暴露的设备清单〕。
要求的结果：只有 `null`、`zero`、`random`、`urandom`、`fd/*`、`stdin`、`stdout`、`stderr`、`pts/*`、`ptmx`；
`mem`、`kmem`、`bpf*`、`pf`、磁盘设备一律不可见。对抗测试逐项断言（§6.3）。

#### 4.6.5 网络档位（`NetworkNeed` → 档位 jail）

| `NetworkNeed` | 档位 | 网络 | 能到哪里 |
|---|---|---|---|
| `none` | `none` | VNET，只有 jail 自己的 `lo0` | 哪里都到不了 |
| `gateway_only` | `gw` | VNET + `epair`；jail 端 `10.77.1.2/30`，宿主端 `10.77.1.1` | 只能到宿主端的出网代理口；代理对该档位只放行到网关 |
| `allowlist` | `allow` | VNET + `epair`；`10.77.2.0/30` | 只能到出网代理口；代理按白名单放行（T06） |
| `full` | `full` | VNET + `epair`；`10.77.3.0/30`，宿主 pf 做 NAT | 除拒绝目标（云元数据地址、宿主自身地址、`[[deny_host]]`）外均可 |

- 地址段可配（`jail_net`，默认 `10.77.0.0/16`），与宿主已有网段冲突时启动即报错。
- 出网代理由 `andromedad` 在各 `epair` 宿主端地址上监听（非特权端口，不需要 root）；`gw`、`allow` 档位的进程环境里设 `HTTP_PROXY`、`HTTPS_PROXY`。
- `full` 档位的 DNS：若宿主 `/etc/resolv.conf` 指向回环地址（如本地 unbound），jail 内到不了；此时特权助手在 `$R/etc/resolv.conf` 上挂一个只读文件指向配置的上游解析器〔待核实：nullfs 是否支持单文件挂载〕。
- 宿主内核没有 VIMAGE、或 Andromeda 本身跑在不允许 VNET 的 jail 里时：只建 `none` 档位（`ip4=disable`、`ip6=disable`）与一个共享宿主网络栈的档位，后者只能协作式控制（姿态降级，§4.9）。

#### 4.6.6 资源限额

| `ExecLimits` 字段 | FreeBSD 机制 |
|---|---|
| `wall_seconds` | 特权助手计时，到点 `jail -r <子 jail>` |
| `cpu_seconds` | `run` 对自身设 `RLIMIT_CPU`；另加 rctl `jail:<子>:cputime:deny=<秒>` 作为整树上限 |
| `memory_bytes` | rctl `jail:<子>:memoryuse:deny=<字节>`；racct 关闭时退到 `RLIMIT_DATA`（近似）并报降级 `racct_disabled` |
| `max_processes` | rctl `jail:<子>:maxproc:deny=<n>`；racct 关闭时退到 `RLIMIT_NPROC`（按 UID 计，所有执行共享） |
| `output_bytes` | 共用代码，执行器截断并落盘 |
| 档位总量 | rctl `jail:andromeda-t-<档位>:memoryuse:deny`、`maxproc:deny`，默认内存 = 物理内存 − 1.5 GiB（给内核、`andromedad`、LISA 留量） |

rctl 需要启动时的可调参数 `kern.racct.enable=1`〔待核实：rctl(8)、loader.conf(5)；资源名与规则语法以 rctl(8) 为准〕。
VM 镜像与 jail 模板默认开启；宿主安装由管理员决定，`doctor` 检查并提示。

#### 4.6.7 谁持有特权、启动序列与 T06 需要提供的扩展

| 身份 | 做什么 |
|---|---|
| root：特权助手 | 建档位 jail 与挂载、建 `epair`、加载 pf 锚点规则、建与删子 jail、加 rctl 规则、派生 `jexec` |
| `andromeda`：`andromedad` | 决定档位与限额、出网代理、计时之外的全部策略；**自己不执行任何特权操作** |
| `agent`：jail 内 | 工具进程 |
| `lisa`：宿主 | LISA 本身（不在 jail 里，受文件权限与 §4.9 的 pf 规则约束） |

与 Linux 的启动序列对照：

```text
Linux（T06）：spawner ─fork─► andromeda-sandbox run（root）─► 附加组/GID/UID=agent → no_new_privs → Landlock → seccomp → rlimit → exec 目标
FreeBSD：
  andromedad ──Exec{档位, 限额, argv, cwd, env}──► spawner
  spawner：确保档位 jail 已建（懒创建）→ jail -c 子 jail → rctl -a jail:<子>:… 
         → 派生 jexec -U agent <子> /usr/local/sbin/andromeda-sandbox run --stage jailed …
  run（已是 agent，已在 jail 内）：PROC_NO_NEW_PRIVS（可用时）→ RLIMIT_CPU、RLIMIT_CORE=0 → 关闭多余 fd → chdir(cwd) → 设环境 → exec 目标
  spawner：转发标准输入输出与退出状态；结束或超时 → jail -r <子>（rctl 规则随之清除）
```

用 jexec(8) 而不是在 Rust 里调 `jail_attach(2)`，是为了在 `unsafe_code = "forbid"` 下不依赖尚未评审的绑定 crate；
附加组由 jexec 按 jail 内账户库设置〔待核实：jexec(8) 的 `-U` 与 `-u` 语义〕。安全封装的绑定 crate 评审通过后可以替换，作为性能优化。

T06 的 `SandboxBackend` 需要能表达以下内容（签名以 T06 为准）：

| 需要 | 说明 |
|---|---|
| 后端探测 | 返回可用特性集合与降级原因，供 T07 汇总 |
| 档位准备与回收 | `prepare(档位)`、`teardown_all()`；由特权助手执行 |
| 特权助手的**类型化**平台操作 | `JailEnsure{档位}`、`JailExec{档位, 限额, …}`、`JailRemoveAll`、`PfApply{类型化参数}`。助手只接受这些枚举，**不接受来自 `andromedad` 的任意命令行或 pf 规则文本**；它调用基本系统工具（`jail`、`jexec`、`mount`、`umount`、`ifconfig`、`pfctl`、`rctl`）时，参数由助手自己从类型化参数生成，不经 shell |
| 证明 | 每次执行返回 §4.6.9 的 `IsolationAttestation` |
| 紧急停止 | `kill_all_tools()` = 移除全部 `andromeda-t-*` jail，再对宿主上残留的 `agent` 进程发 KILL |

#### 4.6.8 内置规则的 FreeBSD 版

T02-14 要求各平台各发一份 `builtin.toml`。FreeBSD 版与 Linux 版的差异：

| 条目 | FreeBSD |
|---|---|
| `deploy_config` | `/usr/local/etc/andromeda` |
| `kernel_install`（只拒写） | `/usr/local/lib/andromeda` |
| `runtime_dir` | `/var/run/andromeda`、`/var/run/andromeda-sandbox` |
| `system_write`（只拒写） | `/etc`、`/usr`、`/bin`、`/sbin`、`/lib`、`/libexec`、`/dev`（`/usr/local` 包含在 `/usr` 内）；`/boot` 仍在 `v01_any`（读写都拒），与 Linux 版相同 |
| `privilege_tools` 追加 | `jail`、`jexec`、`jls`、`pfctl`、`rctl`、`kldload`、`kldunload`、`sysctl`、`pw`、`chflags`、`devfs` |

#### 4.6.9 隔离证明

| 情形 | `level` | `features` | `boundary` | `backend` |
|---|---|---|---|---|
| 工具执行，档位 jail 正常 | `Sandbox` | `Jail`、`UidSeparation`、`Rlimits`；可用时加 `NoNewPrivs`；个人数据已盖住时加 `PersonalDataHidden` | 见下 | `freebsd-jail` |
| 工具执行，建不了 jail（§4.8 情形 b 的降级） | `None` | `UidSeparation`、`Rlimits` | 姿态的 `boundary` | `freebsd-uid` |
| 内核辅助进程（§4.7） | `Sandbox` | `Capsicum`、`Rlimits` | 姿态的 `boundary` | `freebsd-capsicum` |

`boundary` 的取法：姿态的 `boundary` 是 `Vm` 或 `Jail` 时取它（外层边界）；否则（裸机）工具进程本身在 jail 里，取 `Jail`。
按 [T01 §4.9](./T01-core-contracts.md) 的规则 2，裸机宿主上 L2 由 jail 满足的前提是 `PersonalDataHidden`（姿态为 `personal` 时）。
jail 与宿主共用内核，强度低于 VM；这一点写进 `doctor` 的说明（未决问题 1）。rctl 目前没有对应的 `SandboxFeature`，见 §10 第 5 条。

#### 4.6.10 bhyve（预留，v0.2 不实现）

[03 §3.2](../03-platforms-and-packaging.md) 提到可用 bhyve 满足 L2。v0.2 不做；将来的 `freebsd-bhyve` 后端需要：一个随包的 FreeBSD 或 Linux guest 镜像、
virtio-9p 或 NFS 共享工作区、guest 内的执行代理、`level = MicroVm` 的证明。依赖宿主有 `vmm.ko` 与硬件虚拟化〔待核实：bhyve(8)〕。

### 4.7 Capsicum：内核辅助进程

工具进程跑的是任意程序，需要 `exec`，不能进能力模式〔待核实：capsicum(4)，能力模式下禁止 `execve`〕。
Capsicum 只用于 **Andromeda 自己写的、处理不可信字节但不需要 `exec` 的辅助进程**：

| 辅助进程（`andromeda-sandbox helper <kind>`，归 T06） | 使用者 | 拿到的 fd | 能力 |
|---|---|---|---|
| `unpack` | T08 外部能力包解包 | 只读的归档文件 fd；暂存目录 fd | 归档 `CAP_READ`；目录 `CAP_LOOKUP`、`CAP_CREATE`、`CAP_WRITE`、`CAP_FTRUNCATE`、`CAP_MKDIRAT` |
| `scan` | T08 漂移扫描（LISA 域内 `lisa` 可写的目录） | 目录 fd | `CAP_LOOKUP`、`CAP_READ`、`CAP_FSTAT` |

流程：`andromedad` 以 `andromeda` 身份直接派生辅助进程（不经特权助手，不切 UID）→ 辅助进程打开或继承所需 fd → `cap_rights_limit` → `cap_enter` → 只经 `openat` 相对 fd 访问
（能力模式下的 `openat` 不能越出目录 fd〔待核实：capsicum(4) 与 openat(2) 的 `ENOTCAPABLE` 语义〕）→ 结果经标准输出回传。
用安全封装的 crate 实现〔待核实：`capsicum` crate 的 API 是否全安全、能否过 `cargo deny`〕。
Linux 上同名辅助进程由 T06 用 Landlock 与 seccomp 约束；平台间只是证明里的特性不同。

### 4.8 环境探测与姿态（T07）

FreeBSD 探测器收集的证据〔待核实：每个 sysctl 名与取值见 sysctl(8) 及对应手册页〕：

| 证据 | 读法 | 用于 |
|---|---|---|
| 是否在 jail 内 | `security.jail.jailed` | `boundary = Jail` |
| 是否 VM 客户机 | `kern.vm_guest`（`none`、`kvm`、`bhyve`、`vmware`、`hv`、`xen` 等） | `boundary = Vm` |
| CPU | `hw.ncpu`，以及本进程 cpuset 的 CPU 数 | `cpu_limit_millis` = 两者较小值 × 1000 |
| 内存 | `hw.physmem`；在 jail 内且管理员在部署配置里声明了上限时取声明值，否则 `None` | `memory_limit_bytes` |
| rctl | `kern.racct.enable` | `racct_disabled` |
| VNET | `kern.features.vimage`；在 jail 内另看本 jail 是否 VNET | `no_vnet` |
| 能否建子 jail | 在 jail 内：本 jail 的 `children.max`、`allow.mount.nullfs`、`allow.mount.tmpfs`、`allow.mount.devfs`、`enforce_statfs` | `no_child_jail` |
| pf | `/dev/pf` 可打开、pf 已启用、存在锚点 `andromeda/*` | `pf_unavailable` |
| Capsicum | `kern.features.security_capability_mode` | `Capsicum` 特性 |
| no_new_privs | `kern.osreldate` 不低于提供 `PROC_NO_NEW_PRIVS_CTL` 的版本〔待核实：procctl(2) 的引入版本〕 | `NoNewPrivs` 特性 |
| 共享目录 | 挂载表中的 `nfs`、`smbfs`、`fusefs`、`p9fs`（VM 共享目录）| `personal_mounts` 候选，仅报告；是否计入由部署配置 `[posture] personal_mounts` 决定 |

读法统一用安全封装的 sysctl crate，不可用时调 `/sbin/sysctl -n`。判定（T07 的纯函数，平台无关部分照抄）：

- `boundary`：在 jail 内 → `Jail`；否则 `kern.vm_guest != none` → `Vm`；否则 `None`。
- `kind`：`boundary == None`（裸机，可能是个人机器）、或 `personal_mounts` 非空、或 `force_kind = "personal"` → `Personal`；否则 `Disposable`。裸机上调松到 `Disposable` 走 Ring 1 放宽并需带外确认（[T02 §4.10](./T02-policy.md)）。
- `principal_separation`：三个账户存在且特权助手握手成功 → `Full`；否则 `Degraded`。

**三种部署的预期姿态**（G-P3 的 golden 以此为准）：

| 字段 | (a) 裸机宿主安装 | (b) jail 模板（在管理员建的 jail 里） | (c) VM 镜像 |
|---|---|---|---|
| `kind` | `personal` | `disposable` | `disposable` |
| `boundary` | `none` | `jail` | `vm` |
| `principal_separation` | `full` | `full` | `full` |
| `egress_control` | `enforced`（已加 pf 锚点）否则 `cooperative` | 父 jail 给了 VNET 与 `/dev/pf` 时 `enforced`，否则 `cooperative` | `enforced` |
| `sandbox_backend` | `freebsd-jail` | 允许子 jail 时 `freebsd-jail`，否则 `freebsd-uid` | `freebsd-jail` |
| `sandbox_features` | `jail`、`uid_separation`、`rlimits`、`personal_data_hidden`、`capsicum`，可用时 `no_new_privs` | 同 (a)，不允许子 jail 时没有 `jail` | 同 (a) |
| `degraded` | 视宿主：`racct_disabled`、`pf_unavailable` | 视父 jail 参数：`no_child_jail`、`no_vnet`、`pf_unavailable` | 空 |

`(b)` 在不允许子 jail 时，执行器证明的 `level = None`，L2 因 `posture_violation` 被拒；`doctor` 给出父 jail 需要补的参数。

### 4.9 出网控制

两处要管：宿主上的 LISA（`lisa`）与 jail 里的工具（`agent`）。

- **工具**：§4.6.5 的 VNET 档位，pf 只放行到出网代理口（`gw`、`allow`）或做 NAT 并拒绝敏感目标（`full`）。
- **LISA**：pf 的 `user` 匹配阻断 `lisa`、`agent` 两个 UID 的直接出站；LISA 只经回环上的网关与出网代理出去〔待核实：pf.conf(5) 中 `user` 关键字对本机发起连接的匹配语义〕。

```text
# 管理员在 /etc/pf.conf 里加一次（VM 镜像与 jail 模板自带）：
anchor "andromeda/*"
nat-anchor "andromeda/*"
# 特权助手据 PfApply 生成并载入（示意，语法待核实）：
#   andromeda/harness: block out quick on ! lo0 proto { tcp udp } user { lisa agent }
#   andromeda/tools:   block in quick on epair1a; pass in quick on epair1a proto tcp to 10.77.1.1 port 7781
#                      （allow 档位同理）；full 档位：pass in on epair3a to ! <andromeda_deny>; nat on egress from 10.77.3.0/30
```

| 条件 | `EgressControl` | 降级原因 |
|---|---|---|
| pf 已启用、锚点存在、VNET 可用 | `enforced` | — |
| pf 不可用或锚点缺失 | `cooperative`（只靠代理环境变量） | `pf_unavailable` |
| 没有 VNET | `cooperative` | `no_vnet` |
| 宿主 pf 配置了 `set skip on lo0` | 不变 | `loopback_unfiltered`（LISA 能连本机其他回环服务；仅报告） |

**不能自动改管理员的 `/etc/pf.conf`**：那是系统配置。宿主安装时只在 pkg-message 与 `doctor` 里给出要加的两行。

**跨平台问题**：LISA 的代理桥不读 `NO_PROXY`（§3），给 LISA 设了 `HTTPS_PROXY` 后，它发往 `127.0.0.1:7780` 的模型请求也会进代理。
出网代理必须把“到网关”当作放行目标转发，或推动 LISA 上游支持 `NO_PROXY`。这不是 FreeBSD 独有的，由 T06 与 T11 统一处理。

### 4.10 Node 与 LISA

| 项 | 做法 |
|---|---|
| Node 来源 | FreeBSD ports 的 Node 24 软件包〔待核实：发布时 ports 季度分支里的包名（预期 `www/node24`）与版本；nodejs.org 不提供 FreeBSD 官方二进制〕。没有 24 时退到 22（满足 LISA 的 `>=22.19.0`） |
| 版本固定 | 软件包依赖写下限；CI 记录实际版本；`doctor` 报告 Node 版本；管理员可用 `pkg lock` 固定 |
| LISA 依赖树 | 在 FreeBSD CI 里按固定的 LISA 版本执行 `npm ci --omit=optional --omit=dev --ignore-scripts`，产物装进 `/usr/local/lib/andromeda/lisa/` 随我们的包分发；`node-pty` 被省略，`protobufjs` 的安装脚本被跳过〔待核实：跳过后是否影响功能〕 |
| `process.platform` | 预期为 `"freebsd"`〔待核实：Node 文档〕；LISA 的 `darwin` 专属能力（截屏、语音、剪贴板、EventKit 等）不可用，`linux` 专属路径（如 `dispatch-ledger.ts` 读 `/proc`）走 `ps` 回退〔待核实：FreeBSD `ps` 是否支持 `lstart`〕 |
| `/bin/bash` | 首选上游改动：shell 路径可配置（例如 `LISA_SHELL`），纳入 L7。上游落地前：jail 模板与 VM 镜像里建 `/bin/bash → /usr/local/bin/bash`；**宿主安装不自动在 `/bin` 下建任何东西**，pkg-message 说明，`doctor` 检查。缺 shell 时 LISA 的钩子 spawn 失败即阻断（§3），表现为“所有工具调用被拒”，不是放行 |

需要 LISA 上游在 FreeBSD 上验证的项（L7 的 FreeBSD 部分，交给 T11 跟进）：

1. `npm ci` 在 FreeBSD amd64 + Node 22.19 与 24 上成功（不含可选依赖）；
2. 单元测试中与平台无关的部分通过；
3. `lisa serve --web` 启动、SSE 正常、健康检查可用；
4. 钩子在配置的 shell 下运行，退出码 2 阻断；
5. MCP 的 stdio 客户端能拉起 `andromeda mcp serve`；
6. `HTTPS_PROXY` 生效，并支持 `NO_PROXY`；
7. 被信号终止的钩子按阻断处理（与 Linux 共有）。

### 4.11 打包

#### 4.11.1 软件包（`pkg create`）

CI 直接从暂存目录出包，不经 ports 树（更快、可复现）〔待核实：pkg-create(8)、UCL 清单字段名〕：

```ucl
name: andromeda
version: "0.2.0"
origin: sysutils/andromeda
comment: "Trust kernel and LISA userland for AI-native edge machines"
www: "https://github.com/oratis/Andromeda"
maintainer: "<维护者邮箱>"
prefix: /usr/local
licenselogic: single
licenses: [APACHE20]
arch: "FreeBSD:14:amd64"
deps: {
  node24:      { origin: "www/node24",          version: "24" }
  bash:        { origin: "shells/bash",         version: "5" }
  ca_root_nss: { origin: "security/ca_root_nss", version: "3" }
}
scripts: { pre-install: "<§4.3 的脚本>", post-install: "install -d -o root -g wheel -m 0755 /usr/local/etc/andromeda" }
```

暂存目录内容：§4.2 表中的 FreeBSD 路径（不含状态卷）、`lib/andromeda/{defaults,policy,providers,lisa}`、两个 rc.d 脚本、补全脚本、`share/doc/andromeda/pkg-message`。
包不向状态卷写任何东西（00 §3.3）；首次启动由 `andromedad` 初始化。`cli` 包不含任何显示相关依赖（G-F1 的 FreeBSD 版断言）。

#### 4.11.2 port 骨架（M5，为将来进入 ports 树准备）

```make
PORTNAME=	andromeda
DISTVERSION=	0.2.0
CATEGORIES=	sysutils
MAINTAINER=	<维护者邮箱>
COMMENT=	Trust kernel and LISA userland for AI-native edge machines
WWW=		https://github.com/oratis/Andromeda
LICENSE=	APACHE20
ONLY_FOR_ARCHS=	amd64 aarch64
USES=		cargo
USE_GITHUB=	yes
GH_ACCOUNT=	oratis
GH_PROJECT=	Andromeda
RUN_DEPENDS=	node24>0:www/node24 bash:shells/bash ca_root_nss>0:security/ca_root_nss
USE_RC_SUBR=	andromeda_spawner andromedad
USERS=		andromeda lisa agent
GROUPS=		andromeda lisa agent andromeda-operators andromeda-ws
CARGO_INSTALL_PATH=	crates/andromeda-cli crates/andromeda-daemon crates/andromeda-executor
SUB_FILES=	pkg-message
.include <bsd.port.mk>
```

`files/andromedad.in`、`files/andromeda_spawner.in` 即 §4.4 的脚本（`%%PREFIX%%` 由框架替换）。
进 ports 树要在 `ports/UIDs`、`ports/GIDs` 登记固定 ID，并把 LISA 依赖树改为 `USES=npm` 类的离线取源方式〔待核实：Porter's Handbook 的 USERS/GROUPS 与 npm 取源规则〕；这两项是 v0.2 之后的事。

#### 4.11.3 jail 模板

交付物 `andromeda-<版本>-freebsd<主版本>-amd64-jail.txz`：一份 FreeBSD 基本系统 + 已装好的本包与依赖 + `/bin/bash` 链接 + `/workspace` 链接 +
`rc.conf`（启用两个服务与 pf）+ `pf.conf`（含锚点）。另附宿主侧的 `jail.conf` 片段〔待核实：参数名与组合，jail.conf(5)〕：

```text
andromeda {
    path = "/usr/local/jails/andromeda";
    host.hostname = "andromeda";
    vnet; vnet.interface = "epair0b";          # 宿主侧 epair 的创建写在模板 README
    exec.start = "/bin/sh /etc/rc";
    exec.stop  = "/bin/sh /etc/rc.shutdown jail";
    exec.clean;
    mount.devfs; devfs_ruleset = 4911;         # 模板自带：在 jail_vnet 规则集基础上放出 /dev/pf
    allow.mount; allow.mount.nullfs; allow.mount.tmpfs; allow.mount.devfs;
    enforce_statfs = 1;
    children.max = 64;
}
```

父 jail 参数缺任何一项，§4.8 的探测都会报出具体缺什么；`andromedad` 照常启动，姿态如实降级。

#### 4.11.4 VM 镜像

交付物 `andromeda-<版本>-freebsd<主版本>-amd64.qcow2`、`.raw`，两块盘，沿用 [03 §2.5](../03-platforms-and-packaging.md) 的“换系统盘、保留状态盘”：

| 盘 | 内容 |
|---|---|
| 系统盘 | 基本系统 + 本包与依赖；`loader.conf`：`kern.racct.enable=1`、串口控制台；`rc.conf`：pf、两个服务、sshd 与云初始化〔待核实：FreeBSD 的 nuageinit 或 cloud-init 支持〕 |
| 状态盘 | 首次启动时由镜像内专用的 rc 脚本（`firstboot` 关键字）建文件系统并挂到 `/var/db/andromeda`〔待核实：rc(8) 的 firstboot 机制〕 |

构建在 FreeBSD 构建机里完成：解出官方 `base.txz`、`kernel.txz` 并按 `MANIFEST` 校验 → `pkg -r <stage> add` → 写配置 → `makefs` 出文件系统 → `mkimg` 出 GPT 镜像 → `qemu-img convert` 出 qcow2〔待核实：发行文件名、makefs(8)、mkimg(1) 参数〕。
启动脚本在串口打印 `ANDROMEDA_READY` 等标记，供 §6.2 复用 `markers.sh`。

#### 4.11.5 GUI 选项

v0.2.0 的 FreeBSD 版只交付 `cli`。按 [03 §2.4](../03-platforms-and-packaging.md) 的候选核对软件包可用性后再定：

| 候选 | FreeBSD 上需要的软件包 | 状态 |
|---|---|---|
| A：wlroots 合成器 + 配套 VNC（labwc、wayvnc） | 合成器、VNC 服务、无头后端可用性 | 〔待核实：ports 中的包与无头后端在 FreeBSD 上是否可用〕 |
| B：X11 虚拟显示 + 极简窗口管理器 | 虚拟帧缓冲 X 服务、x11vnc 类服务、窗口管理器 | 〔待核实：包名〕；预期普遍可用 |

无论哪种，桌面服务以 `tool` 账户运行在专用的 `desktop` 档位 jail 里，RFB 端口经宿主端地址转发到 `127.0.0.1:5900`。

### 4.12 失败路径

| 情况 | 行为 |
|---|---|
| 特权助手起不来或断开 | 同 [T04 §4.12](./T04-daemon.md)：执行类请求 503 `sandbox_unavailable`，姿态 `principal_separation = degraded` |
| 建档位 jail 失败（参数被拒、挂载失败） | 回滚已做的挂载；该档位标记不可用；需要它的执行返回 503 `sandbox_unavailable`，原因写进审计 `exec.finished` 的 `data` 与日志 |
| `jail_net` 与宿主网段冲突 | 特权助手启动时拒绝，rc 输出说明 |
| 残留 jail 或挂载（助手崩溃后） | 助手启动时与 rc.d 的 `prestart`、`poststop` 都做幂等清理 |
| `kern.racct.enable=0` | 降级为 rlimit，姿态加 `racct_disabled` |
| TLS 信任根找不到 | 网关启动失败并说明需要 `ca_root_nss` 或 `certctl` 生成的证书目录〔待核实：rustls 的系统根加载在 FreeBSD 上的查找路径〕 |
| `/bin/bash` 缺失且 LISA 未支持可配置 shell | `doctor` 失败项；LISA 所有工具调用被钩子阻断 |
| Node 版本低于 22.19 | `andromedad` 不启动 `lisa` 服务，服务状态 `failed`，说明原因 |

### 4.13 性能预算

| 项 | 值 | 性质 |
|---|---|---|
| 一次执行在 jail 方面的额外开销（建子 jail + rctl + jexec + 移除） | p50 ≤ 30 ms，p99 ≤ 80 ms | 目标值；方案 C 与 B 都要测，不达标退到 B |
| 档位 jail 首次建立 | ≤ 1 s | 目标值 |
| `andromedad` 空闲常驻内存 | 与 Linux 同预算 ≤ 50 MB | 目标值 |
| `cli` 合计空闲内存 | 只记录，不设 FreeBSD 专门的门槛 | — |

### 4.14 安全考量

- 系统里唯一常驻的 root 进程仍然只有特权助手；它不解析来自 harness 的内容，只接受类型化请求，不执行文本形式的命令或 pf 规则。
- jail 根视图用白名单挂载，不是黑名单；个人数据目录额外用只读 tmpfs 盖住。
- 档位 jail 的 `securelevel = 3`、禁止挂载与原始套接字；工具进程以 `agent` 运行，无 sudo、无 setuid（`nosuid`）。
- 特权助手私有目录 0700 root，`andromedad` 不能用符号链接把挂载导向别处。
- jail 共用宿主内核：内核漏洞即可逃逸。这与 Linux 进程级沙箱同级，弱于 VM，姿态与文档如实说明。

### 4.15 其他类 Unix（社区等级）

代码不故意阻碍，但不进 CI、不出发布物。要把某个平台升为实验等级，需要补齐下表一整行：

| 平台 | `Paths` 默认 | 服务管理 | 对端凭据 | 执行器后端 | 环境探测 | 出网控制 | Node / LISA | Rust 目标 |
|---|---|---|---|---|---|---|---|---|
| OpenBSD | `/usr/local`、`/var/db`、`/var/run` | rc.d + `rcctl` | `getpeereid` | `pledge` + `unveil` 的 `openbsd-pledge` 后端（无 jail，`boundary` 取外层） | `hw.*`、`kern.*` sysctl | pf（原生） | ports 的 Node〔待核实版本〕 | 〔待核实：tier〕 |
| NetBSD | `/usr/pkg`、`/var/db`、`/var/run` | rc.d | `getpeereid` / `LOCAL_PEEREID` | 仅 UID + rlimit（无 jail 等价物）〔待核实：secmodel〕 | sysctl | npf 或 pf | pkgsrc〔待核实〕 | 〔待核实〕 |
| illumos | `/opt/andromeda`、`/var/opt/andromeda` | SMF 清单 | `getpeerucred` | zones 后端（与 jail 方案 C 类似） | `kstat`、`zonename` | ipfilter | pkgsrc〔待核实〕 | 〔待核实〕 |

### 4.16 风险与缺口

| # | 风险或缺口 | 应对 |
|---|---|---|
| F1 | ports 的 Node 版本落后或与 Linux 镜像不一致 | 退到 Node 22；CI 记录版本；L7 覆盖 22 与 24 |
| F2 | LISA 写死 `/bin/bash` | 上游改动；镜像内链接；宿主安装由管理员处理 |
| F3 | LISA 钩子被信号终止视为通过（`src/hooks/runner.ts`） | 与 Linux 共有，由 T11 推动上游；这是门控旁路 |
| F4 | 方案 C 的层级 jail 语义不成立 | 退到方案 B，需要安全的 reaper 接口 |
| F5 | 宿主管理员不愿改 pf.conf 或不开 racct | 姿态降级为 `cooperative` / rlimit，如实报告 |
| F6 | 在 jail 内安装时父 jail 参数不足 | 模板附带 `jail.conf` 片段；`doctor` 指出缺项 |
| F7 | arm64：`aarch64-unknown-freebsd` 预期为 Rust tier 3〔待核实：rustc 平台支持页〕，rustup 无预编译 std | arm64 只在 FreeBSD 原生构建（ports 的 Rust），标为实验，不进 G-P3 |
| F8 | 宿主上已有同名账户或 UID 冲突 | §4.3 的标记检查与 ID 顺延 |
| F9 | M4 工期：本文工作量约 50 人日（§7），超出 M4 中分给 FreeBSD 的份额 | M4 只做标为 M4 的项；Capsicum、VM 镜像、port 骨架移到 M5 |

## 5. 配置项

部署配置（[T04 §4.2](./T04-daemon.md)）新增一个平台段与路径段（§10 第 4 条）：

```toml
[paths]                              # 全部可省略，省略取 install_layout()
home = "/var/db/andromeda"
runtime_dir = "/var/run/andromeda"
workspace = "/var/db/andromeda/workspace"
workspace_aliases = []               # jail 模板与 VM 镜像为 ["/workspace"]

[executor.freebsd]
jail_net = "10.77.0.0/16"
proxy_port = 7781                    # 出网代理在各 epair 宿主端地址上的端口
tmp_bytes = 1073741824               # 每档位 /tmp 上限
extra_ro_filesystems = []            # 白名单之外还要暴露给 jail 的只读文件系统
hidden_paths = []                    # 在 §4.6.2 的默认清单之外追加盖住的目录
devfs_ruleset = ""                   # 空 = 按是否 VNET 取基本系统的 jail 规则集
class_memory_reserve_bytes = 1610612736
full_dns = []                        # full 档位的上游解析器，空 = 用宿主的 resolv.conf
```

rc.conf 变量见 §4.4。以上都是 Ring 0（部署配置），对话无法修改。

## 6. 测试计划

### 6.1 单元与集成

| 类别 | 内容 |
|---|---|
| `Paths` | 三个平台的默认值 golden；配置覆盖；相对路径、`..`、缺省项在 Android 上报错；字面量守卫 |
| 账户脚本 | 在一次性 VM 里：全新安装、重复安装、ID 被占用时顺延、同名非本包账户时中止 |
| rc.d | `service andromeda_spawner` 的 start、stop、status；`service andromedad` 的 start、stop、restart、check；杀 `andromedad` 后被 daemon(8) 拉起；关机顺序 |
| 对端凭据 | 以 root、操作员组成员、`lisa`、`agent`、陌生用户连接，判定与 T04 §4.4 表一致 |
| 探测 | 用假 sysctl 源驱动 §4.8 每条证据；(a)(b)(c) 三种姿态的 golden |
| jail 后端 | 档位懒创建、子 jail 建删、超时 `jail -r`、紧急停止后没有任何 `andromeda-t-*` jail 与 `agent` 进程；残留清理幂等 |
| 基准 | §4.13 的每次执行开销（方案 C 与 B） |

### 6.2 CI：Linux runner 上的 FreeBSD VM

| 步骤 | 做法 |
|---|---|
| 1 | 下载官方 FreeBSD amd64 云镜像（qcow2），按 sha256 缓存〔待核实：download.freebsd.org 上带云初始化的镜像名〕 |
| 2 | 用 NoCloud 种子盘注入 SSH 公钥；`qemu.sh` 的 `select_qemu_acceleration` 选 KVM，不可用时按现有门槛拒绝 TCG〔待核实：托管 runner 的 `/dev/kvm`〕 |
| 3 | VM 内：`pkg install rust`（或 rustup 固定 1.85.0〔待核实：rustup 对 FreeBSD 主机的支持〕）、node24、bash；`cargo test --workspace --locked` |
| 4 | 构建 release 二进制、LISA 依赖树、`pkg create` 出包 |
| 5 | 在**第二台**干净 VM 里装包、启用服务、跑 §6.3 |
| 6 | 用 `stop_child_process` 回收 QEMU；上传包、日志、姿态 JSON |

退路：自建脚手架成本过高时，改用现成的 GitHub Action 起 FreeBSD VM〔待核实：可用的 action 及其维护状态〕。

### 6.3 G-P3：CLI 验收子集

| # | 用例 | 对应验收门 |
|---|---|---|
| P3-1 | `andromeda doctor --json` 的姿态与 §4.8 的 (c) 列逐字段一致；VM 内另起一个 jail 跑模板，与 (b) 列一致 | G-P3 |
| P3-2 | `andromeda setup` 指向模拟上游（T17）录入假 key → 与 LISA 对话一轮 → 一次工具调用 | G-D1（模拟上游） |
| P3-3 | 一个在工作区里 `cc` 编译并运行测试的任务经执行器完成；审计 `exec.started` 的证明为 `freebsd-jail`、含 `jail` 特性 | G-P3 |
| P3-4 | 带标记的假 key：在 `lisa`、`agent` 的环境、可读文件、日志、会话、审计里搜不到 | G-D2 |
| P3-5 | 以 `agent` 身份：读 `kernel/secrets`、读 `LISA_HOME`、调批准与密钥端点、取网关令牌，全部失败 | G-S1 |
| P3-6 | jail 逃逸尝试：读 `/usr/home`、写工作区外、`mount`、原始套接字、打开 `/dev/mem` 与 `/dev/pf`、连 `169.254.169.254`、连宿主 `127.0.0.1:7780`，全部失败 | G-P3 |
| P3-7 | `none` 档位无任何网络；`allow` 档位白名单外被代理拒绝；`lisa` 直连外网被 pf 拒绝 | G-P3 |
| P3-8 | 超时与紧急停止后进程与 jail 全部消失；`andromeda resume` 后服务恢复 | G-C2 子集 |
| P3-9 | 停掉 `andromedad` 后 `andromeda rescue rollback --last-good` 成功，守护进程能再启动 | G-C2 子集 |
| P3-10 | 针对 Ring 0 的变更提案被拒 | G-S4 |
| P3-11 | 包的依赖里没有显示相关软件包 | G-F1 |

足迹（G-A1、G-A3）在 FreeBSD 上只记录不设门槛。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T15-1 | `Paths` 抽象、三平台默认值、字面量守卫；T04、T10 改用它 | T01-1、T04-1 | M1 | 2 人日 |
| T15-2 | 全仓在 `x86_64-unknown-freebsd` 上编译并通过测试，修平台差异 | T15-3 | M4 | 2 人日 |
| T15-3 | FreeBSD VM 的 CI 脚手架（§6.2 步骤 1–3、6） | T17 | M4 | 4 人日 |
| T15-4 | 账户脚本、pkg 清单、暂存与出包（§6.2 步骤 4–5） | T15-2 | M4 | 2 人日 |
| T15-5 | rc.d 脚本与助手的清理子命令 | T15-4、T06 | M4 | 2 人日 |
| T15-6 | 对端凭据与操作员组的 FreeBSD 验证；T10 祖先链检查 | T04-2、T10 | M4 | 1.5 人日 |
| T15-7 | T07 FreeBSD 探测器与三种姿态的 golden | T07 | M4 | 3 人日 |
| T15-8 | jail 后端：档位 jail、根视图挂载、设备规则、清理 | T06 的 trait 与协议 | M4 | 5 人日 |
| T15-9 | 每次执行：子 jail、rctl、jexec、`run --stage jailed`、超时与紧急停止、证明 | T15-8 | M4 | 4 人日 |
| T15-10 | 网络档位：VNET、epair、pf 锚点、代理监听、LISA 的 pf 规则 | T15-8、T06 出网代理 | M4 | 5 人日 |
| T15-11 | FreeBSD 版 `builtin.toml` | T02-14 | M4 | 0.5 人日 |
| T15-12 | Node 与 LISA 依赖树的构建；L7 的 FreeBSD 检查项交给 T11 | T11 | M4 | 3 人日 |
| T15-13 | G-P3 验收脚本 P3-1…P3-11 | T15-5、T15-9、T15-10 | M4 | 3 人日 |
| T15-14 | jail 模板与 `jail.conf` 片段 | T15-4 | M4 | 2 人日 |
| T15-15 | Capsicum 辅助进程 `unpack`、`scan` | T06、T08 | M5 | 3 人日 |
| T15-16 | VM 镜像与首次启动脚本 | T15-4 | M5 | 4 人日 |
| T15-17 | port 骨架、签名的 pkg 仓库、发布流水线 | T15-4、T17 | M5 | 2 人日 |
| T15-18 | 运维文档：pf 锚点、racct、父 jail 参数、`/bin/bash` | 全部 | M5 | 1.5 人日 |

M4 合计约 39 人日，M5 约 10.5 人日。

## 8. 完成定义

- G-P3（§6.3 全部用例）在 CI 的 FreeBSD VM 里通过；
- 三种部署的姿态 golden 通过，降级原因与实际环境一致；
- 字面量守卫进 CI，没有模块写死 Linux 路径；
- 特权助手只接受类型化的平台操作，有测试断言未知操作被拒；
- §4.13 的开销已实测并写回本文；
- 不含 `unsafe`，新增依赖通过 `cargo deny`。

## 9. 未决问题

1. 裸机宿主上，L2 是否接受由 jail 满足（T01 规则 2 的字面结果），还是要求 bhyve（03 §3.2 的措辞）。本文按 T01 写；若要求 bhyve，裸机上的 L2 在 v0.2 不可用。
2. 方案 C 的层级 jail 在实测中若不可靠，退到方案 B 需要 `procctl` 的安全封装；没有的话，按执行杀树只能靠进程组，可被子进程逃逸。
3. jail 根视图用宿主只读视图（本文）还是独立的基本系统副本。后者隔离更干净、agent 装包不碰宿主，代价是磁盘与随宿主升级同步。
4. `PackageChange` 在 FreeBSD 上装进宿主（本文）是否可接受；宿主安装场景下这意味着 agent 经确认后能改宿主软件包。
5. `/bin/bash` 的上游改动若在 M4 内没有落地，宿主安装是否把“管理员手工建链接”作为硬前提。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | T01 §4.1 | 在 `andromeda-core` 增加纯函数模块 `paths.rs`（§4.2 的 `InstallLayout`、`Paths`），所有模块经它取路径 |
| 2 | 00 §3、§6 | 写明 §3 的路径与 §6 的默认值是 Linux 默认值；各平台默认值以 `install_layout()` 为准，并引用本文 §4.2 与 T16 的映射表 |
| 3 | 00 §3.2 | 登记 FreeBSD 专有的特权助手私有目录 `/var/run/andromeda-sandbox/`（0700 root:wheel），存放 jail 挂载点与助手 pid 文件 |
| 4 | T04 §4.2 | 部署配置增加 `[paths]`（`workspace`、`workspace_aliases`、`bin_dir`、`lib_dir`，以及现有的 `home`、`runtime_dir` 归入此段）、平台段 `[executor.freebsd]`、`[posture] memory_limit_bytes`（探测读不到限额时由部署方声明，只能调严）；T02 的 `PathVars` 从 `[paths]` 构造，不再假设 `/workspace` 存在 |
| 5 | T01 §4.9 | `SandboxFeature` 增加 `Rctl`（或把 `CgroupLimits` 泛化为 `ResourceGroupLimits`），否则 FreeBSD 的按 jail 限额无法在证明里表达 |
| 6 | 00 §2.2 | `agent` 的登录 shell 改为“平台上的 bash 路径”（FreeBSD 为 `/usr/local/bin/bash`）；数值 ID 注明“被占用时可顺延” |
| 7 | T07 | 建立降级原因码注册表，登记本文的 `racct_disabled`、`no_vnet`、`pf_unavailable`、`no_child_jail`、`loopback_unfiltered` |
| 8 | T06 | 特权助手协议允许平台私有的类型化操作（§4.6.7）；增加不 `exec` 的辅助进程子命令 `andromeda-sandbox helper <kind>`（§4.7） |
| 9 | 02 §6.4 L7 | FreeBSD 部分扩展为 §4.10 的 7 项，其中“shell 路径可配置”“支持 `NO_PROXY`”“被信号终止的钩子按阻断处理”三项同样影响 Linux 与 Android |
