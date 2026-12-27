# T07 · 环境探测与姿态（`andromeda-env`）

> 所属：技术模块。里程碑：M1 Linux；M3 macOS guest 的宿主事实接入（与 T14）；M4 FreeBSD、Android（实现见 T15、T16）。
> 先读：[00 共享约定](./00-conventions.md)、[T01](./T01-core-contracts.md) §4.9–§4.10、[T06](./T06-executor.md) §4.3.3、§4.9、§4.11、[T04](./T04-daemon.md) §4.2–§4.3、[目标架构 §8.2–§8.3](../02-target-architecture.md)。
>
> 陈述分级按 [00 §9.3](./00-conventions.md)：带路径的是**现状**；标“待核实”的是没有在本仓库核对过的第三方或内核行为；标“目标值”的是没有实测的预算；其余都是**设计**。每个探测信号另标可靠度（高 / 中 / 低），这是设计判断，不是测量结果。

## 1. 目的与范围

本模块回答“这台机器处于什么边界内、实际能施加哪些隔离”，产出 T01 的 `Posture`，供 T02 判定（`isolation_satisfied`、模板选择）、T03 信封签发（`posture_digest`）、T06 执行（个人数据挂载的隐藏）与 `andromeda doctor` 使用。范围：

- 由 `andromeda-hardware` 演进：留什么、搬什么、弃什么；
- Linux 上逐个信号的探测矩阵及其可靠度；
- `EnvReport` 类型与纯函数的姿态判定算法；`DegradedReason.code` 的稳定注册表；
- 操作员覆盖（调严免费、调松走 Ring 1 放宽）；
- 何时重新评估、`posture.determined` 审计、姿态变化如何让信封失效；
- `GET /v2/posture` 与 `andromeda doctor` 的姿态部分；
- 平台 trait：Linux 实现，FreeBSD、Android、macOS guest 为桩。

不负责：施加隔离（T06）、策略如何使用姿态（T02）、`doctor` 的渲染与非姿态类检查（T10、F06）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `Posture`、`PostureKind`、`MachineBoundary`、`PrincipalSeparation`、`EgressControl`、`SandboxFeature`、`DegradedReason`、`Posture::digest` |
| 依赖 | T06 | 握手能力报告（T06 §4.3.3），由 `andromedad` 转成本模块的 `SandboxFacts`；本 crate **不依赖** `andromeda-executor` |
| 依赖 | T04 | 部署配置 `[posture]`（Ring 0）；启动序列 |
| 依赖 | T08 | `harness.toml` 的 `[posture]` 段（Ring 1，§4.7） |
| 被依赖 | T02、T03、T04、T06、T10、F06 | 姿态的使用方 |

外部依赖：`serde`、`serde_json`、`chrono`、`thiserror`（已有）。原计划引入 `landlock` 只为查询 ABI 版本，核对后不可行：`landlock` 0.4.8 有意不公开版本查询（`LandlockStatus::current()` 是私有的，只在 `restrict_self` 之后经 `RestrictionStatus.landlock` 给出），而 `andromedad` 不能为了查询去限制自己。所以本 crate 不引入它（现状见 [`hostfs.rs`](../../../crates/andromeda-env/src/hostfs.rs) 的 `landlock_abi_from_files`）。本 crate 不依赖 tokio：变化监听由 `andromedad` 驱动（§4.8）。

## 3. 现状

现状依据 `crates/andromeda-hardware`。v0.1 的探测面向实体机认证，v0.2 只保留其中与“边界与限额”有关的部分。

| 现有内容 | 位置 | v0.2 处理 |
|---|---|---|
| 隐私规则：不采集序列号与稳定设备标识 | [`lib.rs`](../../../crates/andromeda-env/src/lib.rs) 3–5 行 | **保留**，扩展为 §4.12 的隐私规则 |
| 按 `cfg(target_os)` 分派的 `probe_host` | [`probe/mod.rs`](../../../crates/andromeda-env/src/probe/mod.rs) 35–44 行 | **演进**为 `EnvProbe` trait（§4.11） |
| `logical_cores` 用 `available_parallelism` | `probe/mod.rs` 46–48 行 | **保留**为交叉校验项 |
| 读 DMI 的 `sys_vendor`、`product_name`、`board_name`、`bios_version` | [`probe/linux.rs`](../../../crates/andromeda-env/src/probe/linux.rs) 28–31 行 | **搬**：`sys_vendor`、`product_name`、`bios_vendor`（新增）用于判断 VM；`board_name`、`bios_version` 弃用 |
| 内存取 `/proc/meminfo` 的 `MemTotal` | `probe/linux.rs` 61–66 行 | **修正**：容器里读到的是宿主内存而不是 cgroup 限额（[01 §5](../01-design-and-tech-review.md) T4）。改为 cgroup 链上限与 `MemTotal` 取小（§4.3.2） |
| `/dev/kvm` 是否存在 | `probe/linux.rs` 45 行 | **保留**，只表示“存在”，不表示“可用” |
| UEFI、Secure Boot、TPM 2.0 | `probe/linux.rs` 42–44、68–88 行 | **弃用**：HCM 认证专用，与姿态无关 |
| PCI、USB 设备清单 | `probe/linux.rs` 16–22 行；[`probe/sysfs.rs`](../../../crates/andromeda-env/src/probe/sysfs.rs) 33–116 行 | **弃用**：姿态不需要设备清单，少采集即少暴露 |
| 可注入根路径的读取与 `read_trimmed` | `probe/sysfs.rs` 1–5、16–19 行（`read_trimmed` 已改为调用 `hostfs.rs` 的有上限版本） | **复用**思路：所有读取经 `HostFs`，测试用夹具目录（§4.1） |
| 夹具式测试：临时目录里造出 sysfs 布局再断言 | `probe/sysfs.rs` 123–264 行 | **复用**为本模块的夹具测试（§6） |
| macOS 主机探测（`sysctl`） | [`probe/macos.rs`](../../../crates/andromeda-env/src/probe/macos.rs) 50–60 行 | **弃用**：v0.2 不在 macOS 主机上直接运行 userland（[03 §3.3](../03-platforms-and-packaging.md)）；macOS guest 是 Linux |
| 未知平台报告“未知”而不是“否” | [`probe/other.rs`](../../../crates/andromeda-env/src/probe/other.rs) 24–31 行；`BootInfo` 的三态注释（[`hardware.rs`](../../../crates/andromeda-env/src/hardware.rs) 33–37 行） | **保留原则**：探测不到即 `None`，不折算成 `false` |
| `HardwareReport`、`SupportTier`、HCM 匹配、签名、诊断 | `hardware.rs` 69–86 行起；`matcher.rs`、`signing.rs`、`verify.rs`、`diagnosis.rs` | **归档**（[路线图 §2.1](../04-roadmap.md)、T18）。CLI 的 `hardware probe` 由 `doctor --probe` 取代（T10 §4.6.10） |

## 4. 设计

### 4.1 源码布局与只读文件系统抽象

```text
crates/andromeda-env/src/
├── lib.rs            EnvProbe、determine、re-export
├── report.rs         EnvReport 及子结构（wire 与 golden）
├── hostfs.rs         HostFs、RealFs、FixtureFs；SysQuery、RealSys、FixtureSys
├── linux/{boundary,cgroup,kernel,mounts}.rs
├── decide.rs         determine()：边界裁决、姿态判定、降级原因
├── registry.rs       DegradedReason 码表与锁定测试
├── overrides.rs      部署配置与 harness.toml 的 [posture]
└── platform/{freebsd,android,macos_guest}.rs   桩
```

```rust
pub trait HostFs: Send + Sync {
    fn read_bytes(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>>;   // 有上限，防异常大文件
    fn read(&self, path: &Path, max_bytes: usize) -> io::Result<String>;          // read_bytes + UTF-8 校验（默认实现）
    fn exists(&self, path: &Path) -> bool;
    fn list(&self, path: &Path) -> io::Result<Vec<String>>;
    fn kind(&self, path: &Path) -> Option<FileKind>;   // Regular | Dir | Symlink | CharDev{major, minor} | Other
    fn owner_uid(&self, path: &Path) -> Option<u32>;
}
pub trait SysQuery: Send + Sync {
    fn landlock_abi(&self) -> Option<u8>;              // 见下：由文件推断，助手报告优先
    fn euid(&self) -> Option<u32>;                     // 读不到为 None，不用哨兵值
    fn available_parallelism(&self) -> Option<u32>;
}
pub struct RealFs;  pub struct RealSys;
pub struct FixtureFs { root: PathBuf }                 // 绝对路径 /x 映射到 root/x，不出 root；字符设备由 fixture.toml 声明
pub struct FixtureSys { /* 由 fixture.toml 填入 */ }
```

`RealSys::landlock_abi` 不做系统调用：`/sys/kernel/security/lsm` 列出 `landlock` 时，按 `/proc/sys/kernel/osrelease` 的主次版本查 T06 §4.9.4 的版本表（6.12+ → 6、6.10 → 5、6.7 → 4、6.2 → 3、5.19 → 2、5.13 → 1；待核实）；没有 securityfs（多数容器）或未启用时为 `None`。发行版向旧内核回移植的 ABI 会被低估，这正是 §4.3.3 规定“助手的报告优先”的原因：助手的值来自真正施加过规则的进程。

`RealSys::euid` 取 `/proc/self/status` 中 `Uid:` 的第二个字段，读不到或解析不了为 `None`。不用 `u32::MAX` 之类的哨兵值：哨兵恰好能通过 §4.5 “三个 UID 两两不同且非 0”的检查，把“未知”变成“安全”（[ADR 0007](../../adr/0007-posture-evidence.md)：缺失的观测必须显式表示）。

`read` 有字节上限（默认 64 KiB），超出即报错而不是截断；上限为 `usize::MAX` 时不溢出。`read` 先 stat，只打开普通文件（procfs、sysfs 的属性都是普通文件），FIFO、设备、目录一律报错：打开 FIFO 会一直阻塞，打开某些设备节点有副作用；打开后对句柄再检查一次类型。`kind` 按 glibc 的掩码拆 Linux 的 `dev_t`（主设备号 ≥ 4096 时次设备号不混入高位），macOS 按其 8 + 24 位编码，其他平台的字符设备报告为 `Other`。

`FixtureFs` 不会读到夹具根目录之外：路径必须是绝对路径且不含 `.`、`..`，解析符号链接后（`exists`、`kind`、`owner_uid` 不跟随最后一段）结果必须仍在根目录之下，所以从真实主机 `cp -a` 进来的绝对符号链接读不到主机文件。它把每个被访问的路径记下来，声明的字符设备也记，供 §6 的隐私测试检查。夹具文件默认报告为属 root，`with_owner_at` 可按路径指定属主，供“非 root 属主的文件不算信号”这类对抗测试使用。

**所有探测只读**：不 fork、不联网、不写任何文件、不需要特权。信号只取自 root 拥有的路径（`owner_uid == 0`，伪文件系统除外），工具进程能写的位置（工作区、`/tmp`）从不作为信号来源。

### 4.2 `EnvReport`

```rust
pub struct EnvReport {
    pub schema: u32,                         // 1
    pub collected_at: DateTime<Utc>,
    pub platform: Platform,                  // linux | freebsd | android
    pub os: OsInfo,
    pub boundary: BoundaryFinding,
    pub resources: ResourceFinding,
    pub kernel: KernelFinding,
    pub sandbox: Option<SandboxFacts>,       // None = 特权助手未连接
    pub harness_attestation: Option<IsolationAttestation>,   // T06 harness_attestation()
    pub egress_proxy_running: bool,
    pub mounts: Option<Vec<MountFinding>>,   // None = 挂载表读不到（不是“没有挂载”）
    pub declared_unhideable: Vec<PathBuf>,   // T06 隐藏不了的声明路径（§4.3.5）；为空时不序列化
    pub identity: IdentityFinding,
    pub notes: Vec<String>,                  // 读取失败、交叉校验不一致等，面向操作员
}
pub struct OsInfo { pub kernel_release: Option<String>, pub arch: String,
                    pub distro: Option<String>, pub pid1_comm: Option<String> }
pub enum Reliability { High, Medium, Low }
pub enum Suggests { Container, Vm, BareMetal }
pub struct Signal { pub id: String, pub observed: String /* ≤ 128 字符 */, pub suggests: Suggests, pub reliability: Reliability }
pub struct BoundaryFinding { pub detected: MachineBoundary, pub signals: Vec<Signal> }
pub enum LimitSource { CgroupV2, CgroupV1, Cpuset, Meminfo, OnlineCpus, Unknown }
pub struct ResourceFinding {
    pub cpu_online: Option<u32>, pub cpu_limit_millis: Option<u32>, pub cpu_source: LimitSource,
    pub memory_total_bytes: Option<u64>, pub memory_limit_bytes: Option<u64>, pub memory_source: LimitSource,
    pub cgroup: CgroupFinding,
}
pub struct CgroupFinding { pub version: CgroupVersion /* V2 | V1 | Hybrid | None */, pub path: Option<String>,
                           pub chain: Vec<CgroupLevel> /* {path, memory_max, cpu_max, cpuset_cpus} */ }
pub struct KernelFinding {
    pub landlock_abi: Option<u8>, pub seccomp_mode: Option<u8>, pub seccomp_filters: Option<u32>,
    pub no_new_privs: Option<bool>, pub yama_ptrace_scope: Option<u8>,
    pub userns: UsernsFinding,               // max_user_namespaces、unprivileged_userns_clone、apparmor_restrict
    pub kvm_present: Option<bool>,           // None = 没有探测（平台桩）；Linux 采集器总会探测
}
pub struct SandboxFacts {                    // andromedad 由 T06 的 HelperCapabilities 转换
    pub backend: String, pub uid_separation: bool, pub features: BTreeSet<SandboxFeature>,
    pub landlock_abi: Option<u8>, pub cgroup_delegated: bool, pub egress_filter: bool,
    pub caps: Vec<String>, pub selftest_failed: Vec<String>, pub namespaces: NamespaceFacts,
    pub package_channel: Option<PackageChannelFacts>,   // T06 §4.4.3；未报告时缺省，序列化时省略
}
pub enum PackageChannelMode { Off, Auto, On }           // `[spawner] allow_root_package_manager`
pub struct PackageChannelFacts { pub mode: PackageChannelMode, pub available: bool,
                                 pub withdrawn: Option<PackageChannelWithdrawn> /* 未撤回时省略 */ }
pub enum PackageChannelWithdrawn { Integrity, IntegrityUnknown }   // T06 的 `ChannelWithdrawn`
pub enum MountClass { Personal, Ours, System, Other }
pub struct MountFinding { pub mount_point: PathBuf, pub fstype: String, pub root: String,
                          pub class: MountClass, pub rule: String, pub reliability: Option<Reliability> /* M7 为 None */ }
pub struct IdentityFinding { pub kernel_uid: Option<u32>, pub harness_uid: Option<u32>, pub tool_uid: Option<u32> }   // None = 未知
```

`SandboxFacts.features` 是 T06 对默认档位 `workspace` 预测的特征集合（T06 §4.11），已含 `PersonalDataHidden` 的判断。`andromedad` 把 T06 的 `HandshakeFacts`（`andromeda-executor` 的 `attest.rs`，T06-13）逐字段搬进 `SandboxFacts`，两者字段同名同义。

`package_channel` 例外，依赖 T06-17（#187）：`HandshakeFacts` 必须带 `root_package_manager`（`PackageManagerReport`，`{mode, available, withdrawn, anchors}`），`andromedad` 取其中的 `mode`、`available`、`withdrawn` 与 `anchors`（T06-18：`read_only` 或 `detection`，缺省为 `detection`）填 `SandboxFacts.package_channel`（`withdrawn` 与 #187 一致，见下面的 `package_channel_withdrawn`）。通道配置为关闭时报告为 `{mode: off}`，所以带这个字段的助手总能给出值。
`None` 只表示**没有报告**（#187 之前的助手）：无法判断 `package_channel_detection_only`，T07 不报这个原因，但缺失必须可见（ADR 0007）。doctor 的 `posture.package_channel` 行此时是 warn `unknown`，不是通过（§4.10）。

实现：[`report.rs`](../../../crates/andromeda-env/src/report.rs)，golden 为 [`tests/golden/env_report.json`](../../../crates/andromeda-env/tests/golden/env_report.json)。`CgroupLevel` 的 `memory_max`、`cpu_max`、`cpuset_cpus` 保存读到的原始文本，解析结果只出现在 `ResourceFinding`，便于操作员核对；`UsernsFinding` 为 `{max_user_namespaces, unprivileged_userns_clone, apparmor_restrict}`，各项读不到为 `null`。每层对象都拒绝未知字段。“未知”一律是 `null`，不折算成某个值：`kernel_uid` 读不到为 `null`，§4.5 不会把它算进“三个 UID 两两不同且非 0”；`kvm_present` 为 `null` 表示没有探测；M7 只报告不下结论，`reliability` 为 `null`。`EnvReport::digest()` 是去掉 `collected_at` 后规范化 JSON 的 sha256（小写十六进制），用于 §4.8 的 `report_digest`；与 `Posture::digest` 去掉 `determined_at` 同理，golden 的摘要值在测试里锁定。v0.1 的 `HardwareReport` 移到 `hardware.rs`；T10 已用 `doctor --probe`（`GET /v2/posture` 的 `report`）取代 `hardware probe`，CLI 不再调用它，可以删除。

### 4.3 Linux 探测矩阵

#### 4.3.1 边界信号

| id | 读什么 | 指向 | 可靠度 | 说明 |
|---|---|---|---|---|
| `pid1_andromeda_init` | `/proc/1/comm` == `andromeda-init` | 容器 | 高 | 本项目的封装约定：`andromeda-init` 只用于容器形态（T04 §4.11） |
| `dockerenv` | `/.dockerenv` 存在且属 root | 容器 | 高 | 仅 Docker |
| `containerenv` | `/run/.containerenv` 存在且属 root | 容器 | 高 | Podman |
| `k8s_serviceaccount` | `/var/run/secrets/kubernetes.io/serviceaccount` 是目录 | 容器 | 高 | 关闭了自动挂载的 Pod 上没有 |
| `userns_mapped` | `/proc/self/uid_map` 不是 `0 0 4294967295` | 容器 | 中 | 也可能是裸机上的 user namespace 沙箱 |
| `overlay_root` | `/proc/self/mountinfo` 中 `/` 的文件系统类型为 `overlay` 或 `fuse.fuse-overlayfs`（mountinfo 把 FUSE 写作 `fuse.<子类型>`，rootless Podman 的 fuse-overlayfs 即此） | 容器 | 中 | Live 系统也用 overlay 根 |
| `cgroupns_root` | `/proc/self/cgroup` 为 `0::/` 且 PID 1 不是 `systemd`/`init` | 容器 | 低 | 只作佐证 |
| `host_channel_vsock` | 部署配置 `host_channel.kind = "vsock"`，且 `/sys/bus/virtio/devices` 非空 | VM | 高 | 封装声明：macOS guest（T04 §4.10）。配置只是声明，必须有 virtio 设备佐证（vsock 本身就是 virtio 设备），否则不计并记 `notes`：Ring 0 配置只能收紧，不能凭空放宽边界 |
| `dmi_vm_vendor` | `/sys/class/dmi/id/{sys_vendor,product_name,bios_vendor}` 匹配 VM 名单：`QEMU`、`KVM`、`VMware`、`VirtualBox`/`innotek`、`Xen`、`Microsoft Corporation`+`Virtual Machine`、`Amazon EC2`、`Google Compute Engine`、`SeaBIOS`、`EFI Development Kit II / OVMF`、`Apple Virtualization`（待核实） | VM | 高 | arm64 上常没有 DMI |
| `xen_hypervisor` | `/sys/hypervisor/type` 存在，且不是 Xen dom0 | VM | 高 | dom0 是跑在硬件上的控制域（XCP-ng、Qubes），也有这个文件。类型为 `xen` 时按 `systemd-detect-virt` 的做法排除 dom0：`/sys/hypervisor/properties/features` 的 `XENFEAT_dom0` 位（第 11 位，待核实）或 `/proc/xen/capabilities` 含 `control_d`，任一成立即为 dom0；两者都读不到时分不清，不计并记 `notes`；只有特征位读到了，capabilities 不存在才算 domU |
| `virtio_bus` | `/sys/bus/virtio/devices` 非空 | VM | 中 | microVM 也有 |
| `dt_virt` | `/proc/device-tree/compatible` 含 `linux,dummy-virt` 一项，或存在 `/proc/device-tree/hypervisor`（Xen dom0 除外） | VM | 中 | arm64。经 `hypervisor` 节点命中时 `observed` 为该节点的 `compatible` |
| `cpuinfo_hypervisor` | x86 上 `/proc/cpuinfo` 的 `flags` 含 `hypervisor` | VM | 中 | 跑在 VM 上的容器同样为真，所以只在没有容器信号时采用 |
| `dmi_physical` | x86_64 上 DMI 存在、不在 VM 名单、没有 `hypervisor` 标志与 virtio，且没有任何容器信号 | 裸机 | 中 | 每项输入都必须真正读到：三个 DMI 字段都读到或不存在、`/proc/cpuinfo` 读到、virtio 目录列出成功或不存在；任一读取失败都保持 `unknown`（`assume_boundary` 只能覆盖 `unknown`）。容器看到的是宿主的 DMI，所以有任一容器信号（包括只有 `userns_mapped` 的非特权 LXC）时不产生 |

每个信号把 `observed` 记成原始值（截断到 128 字符），便于操作员判断。

实现：[`linux/boundary.rs`](../../../crates/andromeda-env/src/linux/boundary.rs)，mountinfo 解析在 [`linux/mountinfo.rs`](../../../crates/andromeda-env/src/linux/mountinfo.rs)（按字节读取：内核只转义空格、制表符、换行与反斜杠，FUSE 或可移动介质的挂载点名可以含任意字节，一个非 UTF-8 字节不能让整张表读不了；解码 `\040` 等八进制转义，跳过并计数格式错误的行；读取上限 4 MiB，远大于一般探测文件的 64 KiB：overlay 行带着每一层的路径，跑着很多容器的主机会列出它们全部的挂载）。实现中的取舍：`/.dockerenv`、`/run/.containerenv`、ServiceAccount 目录必须属 root（测试用按路径的属主证明：用户放下的标记不算，同时存在的 root 标记照算；物理 x86 上用户放下的 `/.dockerenv` 不改变裸机的结论），`/proc`、`/sys` 下的伪文件不查属主；`overlay_root` 取 mountinfo 中挂载点为 `/` 的最后一条；`cpuinfo_hypervisor` 只在 x86 与 x86_64 上读，在已有任一容器信号时不产生；`dmi_physical` 的条件见上表。`signals(fs, ctx, notes)`：文件不存在不是证据；存在却读不了（权限、超限、非 UTF-8、不是普通文件）同样不是证据，并在 `notes` 记一条，不当作“不存在”（§4.12）。隐私测试在 `tests/boundary.rs`：对 `FixtureFs` 的访问记录断言从不打开 `*_serial`、`product_uuid`、`machine-id`、主机名（§6）。Hyper-V 按 `sys_vendor` 含 `Microsoft Corporation` 且 `product_name` 含 `Virtual Machine` 判定，同一厂商的物理机（如 Surface）落到 `dmi_physical`。

#### 4.3.2 CPU 与内存限额（v0.1 `/proc/meminfo` 问题的修正）

```text
读 /proc/self/cgroup：
  只有一行 "0::<p>"              → v2
  有 "0::<p>" 也有其他层级行      → hybrid：memory、cpu、cpuset 各自看，有一行 v1 列出该控制器就按 v1 读，否则按 v2 的 <p> 读
  没有 "0::"                      → v1；文件不存在 → None（记 notes）
定位：p 的每一段都必须是普通名字（"/../../x" 说明进程在 cgroup namespace 的根之外）→ 否则未知
      mount = mountinfo 里对应的 cgroup 挂载（v2：fstype cgroup2；v1：fstype cgroup 且超级块选项含该控制器），
              同一挂载点有多条时只看最后一条（之前的被它盖住），再取 root 字段是 p 的前缀者中 root 最深的一个（同深度取后出现的）
      dir   = mount 挂载点 + (p 去掉 mount.root 前缀)；p 等于 root 时就是挂载点本身
      找不到挂载、p 在 root 之外、root 含 ".."、dir 不是目录、mountinfo 读不了 → 该层级的限额未知（记 notes）
v2：从 dir 逐级向上到挂载点：
      memory.max   "max" = 无限；数值取最小
      cpu.max      "<quota> [period]"；"max" = 无限；quota × 1000 / period 取最小
    cpuset.cpus.effective：从 dir 向上取最近一个有该文件的层级 → CPU 个数
v1：memory：dir 的 memory.limit_in_bytes 与 memory.stat 的 hierarchical_memory_limit 取小（≥ 2^62 视为无限）
    cpu：从 dir 逐级向上到挂载点，cpu.cfs_quota_us 与 cpu.cfs_period_us 取最小；只有 -1 表示无限
memory_limit_bytes = min(cgroup 链上限, MemTotal)          来源记为取到最小值的那一项；任一项未知 → null
cpu_limit_millis   = min(cpu 链, cpuset 个数 × 1000, 在线 CPU × 1000)
在线 CPU：/sys/devices/system/cpu/online 的区间（如 "0-1" → 2）
```

- 在 cgroup namespace 里 `p` 通常是 `/`，`dir` 就是容器自己的 cgroup，限额正好在这一级。没有 cgroup namespace 时，容器看到的 cgroup 挂载往往只是自己的子树：cgroup v1 宿主上的 Docker、Kubernetes 默认如此（`/proc/self/cgroup` 写 `N:memory:/docker/<id>`，而 `/sys/fs/cgroup/memory` 的 mountinfo root 就是 `/docker/<id>`），runc 在用户命名空间里没有 cgroup namespace 时对 cgroup2 也是绑定子树。所以 `dir` 必须去掉挂载的 root，不能直接拼 `挂载点 + p`。
- hybrid 按控制器分开读：`/proc/self/cgroup` 列出宿主上挂载的全部 v1 层级，容器里也一样。v2 宿主只要为旧容器挂了 `name=systemd`、或为 VPN 分流挂了 `net_cls`，v2 容器就会有 v1 行，但这些行都不涉及 memory 与 cpu，真正的上限在 v2。所以只有某行 v1 列出了该控制器才按 v1 读；systemd 自己的 hybrid 模式下三者都在 v1，不读 v2，行为不变。
- 挂载的选择：被同一挂载点上后来的挂载盖住的挂载看不到，先去掉。剩下的里 root 最深者要拼接的子路径最短，最少依赖挂载点以下的目录；root 较浅的挂载定位到的是同一个叶子，叶子的上限相同，只是能多看到几级祖先（祖先的上限同样生效）。同一 cgroup 层级在一个挂载命名空间里挂两次很少见，此时可能漏掉更高层级的上限，按已知局限处理。
- 实现：[`linux/cgroup.rs`](../../../crates/andromeda-env/src/linux/cgroup.rs)。v1 与 hybrid 同样经 mountinfo 定位（超级块选项列出控制器，如 `rw,cpu,cpuacct`），不再假定惯用挂载点。v1 的内存只读叶子与 `hierarchical_memory_limit`：后者已是整条链上最紧的上限（含容器看不到的层级），而 v1 的父级内存上限只在 `use_hierarchy` 下才约束子级，逐级取小反而会错；CPU 的 CFS 配额总是分层生效，所以逐级向上取最小，挂载之上的层级看不到。CPU 限额的 `cpu_source` 取三者中最小者的来源（`cgroup_v2`/`cgroup_v1`、`cpuset`、`online_cpus`），内存同理（cgroup 或 `meminfo`）；相等时 cgroup 优先。数值只接受十进制数字（不接受 `+`、多余的字段）；`quota × 1000 / period` 用 128 位计算，结果超出 `u32` 时取 `u32::MAX`。
- 读取规则：只有“文件不存在”表示这一层没有上限；文件读不了（权限、超限、非 UTF-8、不是普通文件）或给出非法值（v2 的 period 为 0、v1 的 quota 为 0 或小于 -1、有 quota 没有 period 文件、超出 `u64` 的数）时，该项限额为**未知**：`memory_limit_bytes` 或 `cpu_limit_millis` 为 `null`、来源为 `unknown`，并记一条 `notes`，绝不回落成宿主的 `MemTotal` 或在线 CPU 数（那正是 v0.1 的问题）。`/proc/self/cgroup`、`/proc/meminfo`、`/sys/devices/system/cpu/online` 缺失或解析不了也各记一条；内存限额来自 `MemTotal`、CPU 限额来自在线 CPU 数时各记一条。
- 交叉校验：`std::thread::available_parallelism()` 也考虑了 cgroup 配额与 CPU 亲和性，并把小数配额向下取整、至少为 1（据 Rust 标准库源码，待核实）；与 `max(1, floor(cpu_limit_millis / 1000))` 不一致时写一条 `notes`，以本模块的结果为准。
- 可靠度：v2 高；v1 中（hybrid 布局多样）；只有 `MemTotal` 时在容器里**不可信**，记 `memory_source = meminfo` 并加 `notes`。

#### 4.3.3 内核特性

| 字段 | 读什么 | 可靠度 |
|---|---|---|
| `landlock_abi` | `SysQuery::landlock_abi()`：**推测**，不是查询。`andromedad` 不调用 `landlock_create_ruleset`（`landlock` crate 不公开版本查询，§2；`unsafe_code = forbid` 排除直接发系统调用），而是在 `/sys/kernel/security/lsm` 列出 `landlock` 时按内核版本查表（§4.1）。可能少报（发行版回移植），也可能多报：securityfs 可见，而 `andromedad` 自身的 seccomp 过滤（systemd 的 `SystemCallFilter=`、较老的容器配置，待核实）挡住 `landlock_*` 时，文件显示 ABI 为 N，实际调用以 `EPERM` 失败。助手的报告优先：那是在实际派生的进程里施加并自检过的结果 | 中 |
| `seccomp_mode`、`seccomp_filters`、`no_new_privs` | `/proc/self/status` 的 `Seccomp`（0–2）、`Seccomp_filters`、`NoNewPrivs`（0/1） | 高（只说明本进程的当前状态：`seccomp_mode = 0` 只说明本进程没有过滤器，不说明 seccomp 不可用；`Seccomp_filters` 这一行存在只说明内核编译了过滤器支持；能否再装过滤器以助手自检为准） |
| `yama_ptrace_scope` | `/proc/sys/kernel/yama/ptrace_scope`（0–3） | 高 |
| `userns` | `/proc/sys/user/max_user_namespaces`（0 = 禁用）、`/proc/sys/kernel/unprivileged_userns_clone`（Debian 补丁）、`/proc/sys/kernel/apparmor_restrict_unprivileged_userns`（Ubuntu） | 中：容器的 seccomp 配置还可能拦 `unshare`；以助手的 `namespaces.user` 为准 |
| `kvm_present` | `/dev/kvm` 是字符设备 10:232 | 低：只说明存在，不说明可用（嵌套虚拟化、组权限）；`false` 表示“未观测到”（不存在、是别的文件或 lstat 失败），不是“确认没有” |
| `kernel_release`、`distro` | `/proc/sys/kernel/osrelease`、os-release(5) 的 `PRETTY_NAME` | 高；只作展示 |

实现：[`linux/kernel.rs`](../../../crates/andromeda-env/src/linux/kernel.rs)，同一文件给出 `OsInfo`（`osrelease`、架构、`PRETTY_NAME`、`/proc/1/comm`）。`kernel(fs, sys, notes)`、`os_info(fs, arch, notes)`：读不到或取值不认识的项一律为 `null`，不折算成 `false`。数值只接受十进制数字，并检查范围（开关 0/1、`seccomp_mode` 0–2、`yama_ptrace_scope` 0–3），超出范围与解析不了都记一条 `notes`，让操作员分清“不存在”与“垃圾值”；`/proc/self/status` 读不了也记一条；只在部分内核或发行版上存在的 sysctl（Yama、Debian 的 `unprivileged_userns_clone`、Ubuntu 的 `apparmor_restrict_unprivileged_userns`、没有 user namespace 时的 `max_user_namespaces`）缺失时不记。`/proc/self/status` 的字段按“名字 + 冒号”匹配，`Seccomp_filters` 不会被当成 `Seccomp`。`/dev/kvm` 必须是字符设备 10:232，同名的普通文件或别的设备号都不算；Linux 采集器总会探测，所以 `kvm_present` 总是 `true` 或 `false`，`null` 只留给不探测的平台桩。`PRETTY_NAME` 按 os-release(5)：先读 `/etc/os-release`，只有它不存在时才读 `/usr/lib/os-release`（读不了记 `notes`，不换另一个文件）；按 shell 语义取最后一次赋值；只去掉一对匹配的引号，双引号与不加引号时解码 `\"`、`\\`、`\$`、`` \` ``，单引号内不解码；引号不成对或闭引号后还有内容按格式错误处理（`null` 并记 `notes`）；去掉控制字符并截到 128 字符（`MAX_OBSERVED_CHARS`），因为它会进入 `EnvReport` 与 `doctor`。

本节的内核特性只用于展示与 `notes`，§4.5 的判定从不读 `KernelFinding`：沙箱特征（`Landlock`、`Seccomp` 等）只来自助手（§4.3.4）。尤其不能由推测的 `landlock_abi` 得出 `SandboxFeature::Landlock`，也不能由 `seccomp_mode = 0` 得出或否定 `Seccomp`；T07-7 用锁定测试证明改动 `KernelFinding` 永远不改变 `Posture`。

#### 4.3.4 助手事实

来自 T06 握手（§4.3.3），由 `andromedad` 转成 `SandboxFacts`：`uid_separation`、`features`、`landlock.abi`、`cgroup.delegated`、`egress_filter`（`installed` 且 `verified_at` 非空，即装载并回读确认）、`caps.effective`、`selftest.*.failed`、`namespaces`。这是“实际能施加什么”的唯一权威来源：本模块自己读到的内核特性只用于助手缺席时的展示与 `notes`。

#### 4.3.5 挂载与个人数据

逐行解析 `/proc/self/mountinfo`（挂载点、文件系统类型、root 字段），按下表**自上而下取第一条命中**。“整盘”指 root 字段为 `/`，即挂载的是整个文件系统，而不是从中绑定出来的子目录。路径与前缀一律按路径分量匹配：`/home` 匹配 `/home/alice`，不匹配 `/homework`。

| # | 条件 | 归类 | 可靠度 |
|---|---|---|---|
| M0 | 挂载点含非 UTF-8 字节 | `Personal`（无法隐藏） | 中 |
| M1 | 挂载点等于或位于部署配置 `[posture] personal_mounts` 中某项之下 | `Personal`（声明） | 高 |
| M2 | 文件系统类型属于共享目录、网络或可移动介质类：`virtiofs`、`9p`、`vboxsf`、`vmhgfs`、`fuse.vmhgfs-fuse`、`prl_fs`、`fakeowner`、`fuse.grpcfuse`、`fuse.sshfs`、`nfs`、`nfs4`、`cifs`、`smb3`、`smbfs`、`ceph`、`glusterfs`、`afs`、`lustre`、`beegfs`、`gpfs`、`fuseblk`、`vfat`、`exfat`、`ntfs`、`ntfs3`；或其他任何 FUSE 类型（`fuse`、`fuse.*`，如 rclone、s3fs、gcsfuse、`fuse.osxfs`）。例外：系统 FUSE（`fuse.lxcfs`、`fusectl`、`fuse.fuse-overlayfs`）与挂在 `/proc`、`/sys` 之下的 FUSE；挂在 `/boot`、`/efi` 之下的 `vfat`（EFI 系统分区） | `Personal`（共享、网络或可移动） | 高 |
| M3 | root 字段以 `/home/`、`/Users/`、`/root/` 开头，或匹配 `^/mnt/[a-z]/Users/`（WSL）；rootless 命名卷与 Docker 数据根里的命名卷除外（见下） | `Personal`（宿主家目录绑定） | 高 |
| M3b | 整盘，且挂载点等于或位于 `/home`、`/Users`、`/root`、`/host`、`/hostfs`、`/rootfs`、`/run/host`、`/media`、`/run/media`、`/mnt` 之下 | `Personal`（宿主数据目录） | 中 |
| M4 | 以下任一：挂载点为 `/`（root 不限：btrfs 子卷、ostree 部署）；挂载点等于或位于 `/proc`、`/sys` 之下；伪文件系统 `proc sysfs devtmpfs devpts mqueue cgroup cgroup2 securityfs debugfs tracefs bpf hugetlbfs nsfs fusectl fuse.lxcfs`（root 不限）；整盘且挂载点为 `/dev`、`/run`、`/tmp`；整盘且类型为能装数据的 `tmpfs overlay fuse.fuse-overlayfs autofs`；挂载点等于或位于运行时绑定 `/etc/hosts`、`/etc/hostname`、`/etc/resolv.conf`、`/run/.containerenv`、`/run/secrets`、`/var/run/secrets/kubernetes.io/serviceaccount` 之下 | `System` | 高 |
| M5 | 挂载点是 `ANDROMEDA_HOME` 或工作区，且不满足 M6（整盘或容器卷） | `Ours` | 高 |
| M5h | 挂载点等于或位于工作区之下、按 M3、M5、M6 或 M7 归类，且里面看起来是家目录、一组家目录或宿主根目录（见下） | `Personal`（工作区里是家目录或宿主根） | 中（由 M3、M6 改判时保留原来的高或中） |
| M6 | 绑定挂载（root ≠ `/`），且 root 不是容器卷：不以 `/var/lib/docker/volumes/`、`/var/lib/containers/storage/volumes/`、`/var/lib/kubelet/` 开头，不是 rootless 命名卷，也不是挂载表自己指明的 Docker 数据根里的命名卷（见下）；root 含 `..` 时不算容器卷 | `Personal`（未知来源的绑定） | 中 |
| M7 | 其他（如挂在别处的整盘、PVC、容器卷） | `Other`，只报告 | — |

- M3 排在 M5 之前：`-v ~/code:/workspace` 这样把宿主家目录绑成工作区，结果是 `Personal`，这是有意的。
- M5 不替来源担保：挂载点是我们的路径，说明不了挂进来的是什么。所以只有整盘（如 PVC）或容器卷才是 `Ours`，其他绑定先按 M6 判成个人数据。M3 认不出的家目录绑定因此仍是 `Personal`（M6，中）：宿主 `/home` 是独立分区（root 为 `/alice/code`）、Ubuntu btrfs 的 `@home` 子卷（`/@home/alice/code`）、root 用户的 `-v ~:/workspace`（root 为 `/root`）、`-v /home:/workspace`（root 为 `/home`）。同一个 `/workspace`，root 是命名卷时才是 `Ours`。
- M5h 补上 mountinfo 分不出来的情况：整个文件系统挂在工作区上时 root 也是 `/`，专用卷（VM 的工作区盘、Kubernetes PVC）与整块绑进来的宿主数据看起来一样。例如宿主 `/home` 是独立分区时的 `-v /home:/workspace`、home 自成文件系统时（systemd-homed、zsys 的每用户 ZFS dataset）的 `-v ~:/workspace`、`-v /:/workspace`。所以 M5 或 M7 归类之后，`mounts()` 经 `HostFs` 看一眼工作区里的每个这类挂载（工作区本身与其下的整盘，如 `/workspace/old-laptop`；`ANDROMEDA_HOME` 不看，LISA 的家目录在里面；工作区挂载里作为目录的 agent 账户家目录 `/workspace/.home`（00 §2）也不看，工具跑过 `ssh`、`gpg` 之后那里就有 `.ssh/known_hosts`、`.gnupg`，按 `MountContext.tool_home` 的每种写法、按完整路径跳过，`.homex`、`alice/.home` 照看；单独挂在 `/workspace/.home` 上的挂载照常看，见下面的局限）。M3、M6 的工作区挂载本来就是个人数据，也看一眼，命中时改判为 M5h，好让原因与“改挂项目目录”的提示出现：`/home` 是独立分区时的 `-v ~:/workspace` 是 root 为 `/alice` 的 M6 绑定；`-v ~/code:/workspace` 里没有标志，仍是 M3。看的是：
  - 顶层有家目录才有的东西（`mounts::HOME_MARKERS`）：凭据 `.ssh`、`.gnupg`、`.password-store`、`.netrc`、`.git-credentials`、`.aws/credentials`、`.aws/config`、`.azure/azureProfile.json`、`.config/gcloud`、`.kube/config`、`.docker/config.json`，以及 shell 历史 `.bash_history`、`.zsh_history`、钥匙环 `.local/share/keyrings`、浏览器配置 `.mozilla`。名字本身说明问题的看目录，否则看文件本身：项目里放构建文件的 `.docker/`、`azd` 的 `.azure/` 不算。
  - 顶层有 `etc/passwd`（宿主根目录）。
  - 下一层的某个目录里有上面的凭据（一组家目录）。
  - 工作区本身或顶层某个目录列不出来：别的账户的家目录通常是 0700 或 0750，`andromedad` 读不了；查不了的不算无害。`lost+found` 跳过（ext4 的每个文件系统根都有），不存在的不算。
  - 只看到下一层；顶层条目是符号链接时不看进去，但通往标志的路径中间的符号链接（`.aws -> 别处`）会被跟随，这只可能多一次命中。最多看前 1024 个顶层条目，超过时也算命中。
  - **这是启发式**（#127 re-review）：一个没有上面任何标志、`andromedad` 又能列出来的家目录（只有 `Documents/`、几张照片）不会被发现，仍是 `Ours`/高，也没有 `notes`。真正的保证仍是部署要求（下一条）与 M3、M6 能认出的绑定。
  - **agent 家目录自成挂载**（#127 re-review）：只有 `.home` 是工作区挂载里的目录时才跳过。单独挂在 `/workspace/.home` 上的挂载照常查看（`~` 自成文件系统时的 `-v ~:/workspace/.home`、`/home` 是独立分区时的 `-v /home:/workspace/.home`），命中即 M5h。T12 的部署没有这种挂载；真给 agent 家目录配了一块专用盘的 operator，可以只豁免 `/workspace/.home`：豁免按挂载点匹配，不会连带覆盖 `/workspace`。
  - **VM 的 `workspace.mount`**（T12 §4.5、§4.10）：它把状态盘（如 `/dev/vdb`）上的 `/var/lib/andromeda/workspace` 绑到 `/workspace`（root `/workspace`，M6），现在也会被查看；`.home` 跳过后什么都找不到，所以仍是 M6 personal，和以前一样。把这个绑定认作我们的卷是后续项。
  命中时归为 M5h，记一条 `notes`，列出命中的标志（不写目录名，避免带出用户名），并提示改为挂载项目目录。M5h 可以用 Ring 1 的 `not_personal` 豁免（误判时，例如工作区里克隆了带 `.ssh/` 的 dotfiles 仓库）。§4.5 据此把姿态判为 `personal`，并报 `workspace_looks_like_home`（§4.6）。工作区照常可用：与 `-v ~/code:/workspace`（M3）一样，执行时由授权覆盖的个人挂载不隐藏（T06 §4.11）。
- **部署要求**：工作区应当挂载项目目录或专用卷，不要挂整个家目录、整个 `/home` 或宿主根目录。挂了的话，M3、M6 或 M5h 会把它判为个人数据，姿态因此是 `personal`。
- M4 对能装数据的文件系统只认整盘。从 tmpfs 的 `$XDG_RUNTIME_DIR` 或 `/tmp` 绑定出来的东西（`-v $SSH_AUTH_SOCK:/ssh-agent`、`-v /run/user/1000/gnupg:…`、tmpfs `/tmp` 上的 `-v /tmp/data:/data`）与 ext4 上同样的绑定一样落到 M6。固定挂载点 `/dev`、`/run`、`/tmp` 同样只认整盘，绑到 `/tmp` 的宿主目录也落到 M6。运行时自己注入的东西另有覆盖：podman 从 `/run` 的 tmpfs 绑进来的 `/run/.containerenv`、`/etc/hosts` 等属于运行时绑定；运行时用 `/dev/null` 或空 tmpfs 遮住的 `/proc/kcore`、`/sys/firmware` 等位于 `/proc`、`/sys` 之下（runc 不允许把别的目录绑进 `/proc`）。
- M2 与 M3b 同样是失败关闭。FUSE（rclone、s3fs、gcsfuse 等）可以挂任何东西，U 盘类与网络文件系统装的多是用户数据，都按个人数据处理。整盘挂在宿主存放用户数据的位置也是：`-v /home:/home` 且宿主 `/home` 是独立分区，`-v /:/host`，监控代理惯用的 `-v /:/hostfs`（Metricbeat）与 `-v /:/rootfs`（cAdvisor），toolbox 与 distrobox 的 `/run/host`，可移动磁盘。代价是噪声，例如 Azure VM 挂在 `/mnt` 的临时盘、Kubernetes 的 CephFS 卷也算个人数据，操作员用 Ring 1 的 `not_personal` 放宽（§4.7）。
- rootless podman 与 rootless Docker 的命名卷在用户家目录下。root 恰为 `/home/<用户>/.local/share/containers/storage/volumes/<卷名>/_data` 或 `/home/<用户>/.local/share/docker/volumes/<卷名>/_data`（`/root/…` 同理，其后可以再跟卷内路径）时按容器卷处理，既不是 M3 也不是 M6；家目录下的其他路径，包括形状不符或含 `..` 的，仍是 M3。
- **Docker 数据根不在默认位置时的命名卷**。root 字段是挂载源在它所在文件系统里的路径，不是宿主上的路径。Docker 的数据根不在宿主根文件系统上时，命名卷的 root 就不以 `/var/lib/docker/volumes/` 开头：Colima 把数据盘上的 `docker` 目录绑到 `/var/lib/docker`，root 是 `/docker/volumes/<卷名>/_data`（`/var/lib` 是独立分区时也是）；`/var` 是独立分区时是 `/lib/docker/volumes/…`；`/var/lib/docker` 自成文件系统时是 `/volumes/…`；btrfs 子卷、`daemon.json` 的 `data-root`、`userns-remap` 的 `<uid>.<gid>` 目录同理。只按写法认，这些卷都落到 M6，`/workspace` 与 `ANDROMEDA_HOME` 成了对工具隐藏的个人数据，快速开始的 `andromeda exec --cwd /workspace` 被拒绝（v0.2.2 在 Colima 上就是这样）。直接把 `/docker/volumes/` 加进前缀表不行：宿主上任何一个恰好叫这个名字的目录都会被当成卷。所以不看写法，看 Docker 自己留下的证据（`mounts::docker_data_root`）：
  - Docker 给每个容器绑定三个文件：`/etc/hostname`、`/etc/hosts`、`/etc/resolv.conf`，来源是 `<数据根>/containers/<容器 ID>/` 下的同名文件（`hostname`、`hosts`、`resolv.conf`；`--network host` 时是拷贝，`--network container:<别的容器>` 时是那个容器的文件，数据根相同）。挂载点恰为这三者之一、root 恰为 `<X>/containers/<64 位小写十六进制>/<对应文件名>` 的挂载，给出数据根在其文件系统里的路径 `X`（可以是 `/`）和所在文件系统的设备号（mountinfo 的 `major:minor`，`MountEntry.device`）。
  - 这样的挂载必须全部一致（同一设备号、同一 `X`），有一处不同就当作不知道数据根。形状不符的不算证据也不算反证：操作员自己 `-v` 覆盖了其中一两个文件时，剩下的照常作数；三个都覆盖了，或者运行时不是 Docker（Podman 的在 `…/overlay-containers/<id>/userdata/`，containerd 的在 `…/sandboxes/<id>/`，nerdctl 的在 `…/containers/<命名空间>/<id>/`，形状都不符），就没有数据根，只剩按写法认。
  - 知道数据根之后，设备号相同、root 恰为 `<X>/volumes/<卷名>/_data`（其后可以再跟卷内路径）的挂载是命名卷：既不是 M6，也不是 M3（数据根设在某个家目录下时）。root 含 `..` 时不算。
  - **为什么宿主绑定混不进来**：能通过的只有 Docker 守护进程自己的卷目录里的东西。设备号不同的同名路径（宿主根文件系统上碰巧有 `/docker/volumes/x/_data`）、数据盘上的其他目录（`/srv/data`、`/docker`、`/docker/volumes/x`、`/dockerx/volumes/x/_data`、`/backup/docker/volumes/x/_data`）都仍是 M6。把某个命名卷在宿主上的目录按路径绑进来（`-v /var/lib/docker/volumes/x/_data:/workspace`）会通过，那本来就是这个卷的数据，按写法认时也一样。`local` 驱动加 `o=bind,device=/home/alice` 的“卷”不会通过：它的 root 是被绑目录自己的路径，照旧是 M3 或 M6。
  - 只靠数据根（而不是写法）认出的卷记一条 `notes`，写明挂载点、数据根、设备号与依据。认出来的卷照常归 M5 或 M7，工作区上的照常被 M5h 查看。
  - **一次实测**（2026-12-26，Colima 0.10.3，Docker 29.5.2，Ubuntu 24.04 的虚拟机，arm64）：把 `mounts::mounts` 编成静态的探针，放进用快速开始的两个命名卷启动的容器里运行，读的是容器自己的 `/proc/self/mountinfo`。两个卷都是 M5，`personal_mounts` 为空，`notes` 写明数据根是 253:17 上的 `/docker`。把工作区换成虚拟机里的宿主目录，路径都以 `/docker/volumes/x/_data` 结尾，试了三次：一次就在 Docker 的数据盘上（设备号同为 253:17，root 是 `/andromeda-probe-fake/docker/volumes/x/_data`），两次在虚拟机的根盘上。三次工作区都是 M6，状态卷不受影响。跑的是归类这一段代码，不是整个 `andromedad`：`main` 构建的镜像还没有在 Colima 上跑过。
  - 局限：只对 Docker 有效。Podman 的运行时文件在 `/run` 的 tmpfs 上，和卷不在同一个文件系统，推不出存储目录；rootful Podman 的 `/var/lib/containers`、kubelet 的 `/var/lib/kubelet` 不在宿主根文件系统上时，卷仍落到 M6，用 Ring 1 的 `not_personal` 放宽，或者把整个文件系统挂到工作区（`--tmpfs`、PVC）。
- M6 是“证明不了就从严”：来历不明的宿主绑定按个人数据处理，操作员可以用 Ring 1 的 `not_personal` 放宽（§4.7）。
- 局限：M3 只认 root 的写法，宿主 `/home` 是独立分区或 btrfs 子卷时认不出，落到 M6（中，仍是个人数据）。最可靠的方式始终是在部署配置里声明。
- `personal_mounts` = 归类为 `Personal` 的挂载点，去掉 Ring 1 `not_personal` 覆盖的可豁免项，再并上部署配置声明的全部路径，按路径排序去重。可豁免的只有检测项 M2、M3、M3b、M5h、M6（`mounts::WAIVABLE_RULES`，是白名单）；M0、M1 与以后新增的规则（如 §4.11 macOS guest 的 `host_declared`）都不可豁免。声明的路径总是计入，不论它是不是挂载点、是否位于某个被豁免的挂载之内、挂载表是否读得到：声明 `/data/personal` 而挂载的是 `/data`（M6）时，即使 `not_personal = ["/data"]`，`personal_mounts` 仍含 `/data/personal`。没有任何挂载点等于或位于其下的声明路径各记一条 `notes`。
- 声明的路径先规范化（`mounts::normalized_declared`，用 `andromeda_core::normalized_absolute`）：T04 接受 `/srv/photos/`、`/./srv`，而 T06 只接受规范写法（`check_path`），原样交给执行器会让每个隐藏个人数据的执行都得到 400。`collect` 再经 `HostFs` 逐级检查每个规范化后的路径（`mounts::declared_unhideable`）：路径必须存在，途中任何一级都不能是符号链接，查不了的一级按不存在处理。T06 的启动器以 `RESOLVE_NO_SYMLINKS` 打开每个隐藏路径，打不开就不算隐藏（T06 §4.11 的 `hidden_paths_resolve`），典型例子是 Fedora Silverblue 的 `/home -> var/home` 而声明了 `/home/alice/Photos`。不满足的路径记一条 `notes`，列入 `EnvReport.declared_unhideable`，§4.5 据此像 M0 一样去掉 `PersonalDataHidden`：T02 一开始就拒绝 L2，而不是执行器启动时因证明不符把它杀掉。路径本身仍计入 `personal_mounts`。
- M0 是失败关闭：报告里的路径用 U+FFFD 替换了非法字节，与真实路径对不上，按这个路径既证明不了无害，也隐藏不了它。所以不论文件系统类型，一律按个人数据处理、不可用 `not_personal` 放宽，并让姿态拿不到 `PersonalDataHidden`（§4.5）。
- 实现：[`linux/mounts.rs`](../../../crates/andromeda-env/src/linux/mounts.rs)。规则码与理由是该文件的常量，`RULES` 列出全部，`MountFinding.rule` 取其一；golden 里出现的每个 `rule` 都由测试核对在 `RULES` 之内。M1 与 `not_personal` 都按“挂载点等于或位于该路径之下”匹配；运行时绑定按前缀匹配（`/run/secrets/…` 下的单个文件也算，`/run/secretsX`、`/etc/hostsx` 不算）；M5 的 `ours` 包括 `ANDROMEDA_HOME` 与工作区的每个拼写，M5h 的 `workspace` 只含工作区的每个拼写（`MountContext`）。同一挂载点出现多次时逐条归类，只要有一条是 `Personal` 就算个人数据（从严）。M7 只报告，`reliability` 为 `null`。`/proc/self/mountinfo` 读不到、不是普通文件、超过 4 MiB（`mountinfo::MAX_BYTES`，§4.3.1）、有解析不了的行或一条挂载都没有时，`EnvReport.mounts` 为 `null` 并记一条 `notes`，绝不当作空表或部分表：空表等于断言“没有个人数据”，跳过的行里可能正是个人数据，而这些情况只说明“不知道”，§4.5 按可能有个人数据处理。挂载表按字节读取（`HostFs::read_bytes`），含非 UTF-8 字节的挂载点不会让整张表变成未知，也不会让采集失败：解析时挂载点保留原字节，归类为 M0；`MountFinding.mount_point` 把非法字节显示为 U+FFFD（`root` 等其余字段同样），报告因此总能序列化；每个这样的挂载点记一条 `notes`，写明它不是 UTF-8、按无法隐藏的个人数据处理。

### 4.4 边界裁决

```text
C_high = 容器类高可靠信号个数；C_med = 容器类中可靠信号个数；V_high、V_med 同理
if C_high ≥ 1 or C_med ≥ 2           → Container        # 容器信号优先：VM 上的容器，边界是容器
elif V_high ≥ 1 or V_med ≥ 2         → Vm
elif 有 dmi_physical 且 arch == x86_64    → None           # 裸机：没有外层边界（该信号也只在 x86_64 上产生）
else                                  → Unknown
```

Ring 1 的 `assume_boundary` 只在结果为 `Unknown` 时生效（§4.7）。`Jail`、`AppSandbox` 只由 FreeBSD、Android 的实现产生。

### 4.5 姿态判定

```rust
/// 纯函数：相同输入相同输出；不读时钟（now 由调用方给）、不做 I/O。
pub fn determine(report: &EnvReport, cfg: &PostureConfig, now: DateTime<Utc>) -> PostureDecision;

pub struct PostureConfig {
    pub deploy: DeployPosture,     // personal_mounts: Vec<PathBuf>, force_personal: bool   （Ring 0，T04 §4.2）
    pub harness: HarnessPosture,   // force_personal: bool, not_personal: Vec<PathBuf>, assume_boundary: Option<MachineBoundary>（Ring 1）
    pub profile: DeployProfile,    // cli | gui；预留，v0.2.0 的 determine 不读
}
pub struct PostureDecision { pub posture: Posture, pub explain: Explain }
pub struct Explain { pub kind_reasons: Vec<String>, pub boundary_signals: Vec<Signal>, pub overrides_applied: Vec<String>,
                    pub owner_isolation: OwnerIsolation }   // nft | landlock_port | none（Q3，发布阻塞项 36）
```

算法：

```text
boundary = report.boundary.detected
if boundary == Unknown and cfg.harness.assume_boundary ∈ {Container, Vm}:
    boundary = assume_boundary；overrides_applied += "assume_boundary"
personal = §4.3.5 的 personal_mounts：可豁免的检测项去掉 not_personal 覆盖的，
           再并上 cfg.deploy.personal_mounts（总是计入；report.mounts 为 null 时就是这些声明）

kind:
  cfg.deploy.force_personal or cfg.harness.force_personal   → Personal（kind_reasons: forced_personal）
  boundary ∉ {Container, Vm, Jail}                          → Personal（kind_reasons: no_provable_boundary）
  personal 非空                                             → Personal（kind_reasons: personal_mounts_present）
  report.mounts 为 null（挂载表读不到）                     → Personal（kind_reasons: mounts_unknown）
  否则                                                      → Disposable

s = report.sandbox
principal_separation = Full  当且仅当  s 存在 且 s.uid_separation 且 s.features 含 UidSeparation
                                       且 identity 中三个 UID 都已知（非 null）、两两不同且都非 0
                                       且平台不是单 UID 平台（Android）
                       否则 Degraded
egress_control = Enforced    若 s 存在 且 s.egress_filter
               = Cooperative 若 report.egress_proxy_running
               = None        其他
（andromedad 里 egress_proxy_running 为真：第 10 步的监听口后面总有 T06 的出网代理，执行从它拿凭据。所以没有包过滤的容器是 cooperative，出网接线第一部分起）
sandbox_backend  = s 存在 ? s.backend : "none"
sandbox_features = s 存在 ? s.features : {}；report.mounts 为 null、含 M0 挂载，
                   或 kind = Personal 而 personal 为空时，去掉 PersonalDataHidden
cpu_limit_millis、memory_limit_bytes = report.resources 的对应值
degraded = §4.6 的规则逐条求值，按码排序
determined_at = now
```

实现：[`decide.rs`](../../../crates/andromeda-env/src/decide.rs)。`Explain.owner_isolation`（Q3，用户 2026-12-13 的决定，发布阻塞项 36）说明执行器启动的工具进程靠什么连不到 LISA 的机主端口：有 `pf` 时 `nft`；没有 `pf` 但预测的 `workspace` 特征里 Landlock ABI ≥ 4 时 `landlock_port`（T06 §4.9.2 的连接规则只放行 7780）；否则 `none`，此时报 `lisa_web_loopback_trusted`。旧的报告里没有这个字段时按 `none` 读。`Explain.kind_reasons` 是码的列表（`forced_personal`、`no_provable_boundary`、`personal_mounts_present`、`mounts_unknown`），`boundary_signals` 是支持裁决结果的信号对象（`suggests` 与最终边界一致的那些），`overrides_applied` 列出实际起了作用的覆盖（`assume_boundary`、`not_personal`、`force_personal`；部署配置的 `force_personal` 不是覆盖，不列）。`PostureConfig.profile` 是预留字段：v0.2.0 的姿态规则对 `cli` 与 `gui` 相同，`determine` 不读它。`resources_below_minimum` 在限额已知且低于门槛时产生，限额未知（`null`，例如探测到 cgroup 却读不到其上限，§4.3.2）时也产生，`message` 的括号里写明哪一项未知：未知的限额可能是任何值，不能跳过这项检查；5.5 GiB 按 5.5 × 2³⁰ 字节计。`determine` 从不读 `report.kernel` 与 `report.os`：锁定测试（`tests/determine.rs` 的 `kernel_facts_never_change_the_posture`）对多组 `KernelFinding`（Landlock ABI 0–7、`seccomp_mode` 0–2、各开关取真假与 `null`）证明它们永远不改变 `Posture`，所以推测的 `landlock_abi` 不会得出 `Landlock`，`seccomp_mode = 0` 也不会得出或否定 `Seccomp`（§4.3.3）。

五点说明：

- `kind` 只能被调严。`not_personal` 与 `assume_boundary` 改变的是**输入**（哪些挂载算个人数据、边界是什么），不能直接把 `kind` 设成 `Disposable`；部署配置里声明的个人数据与 `force_personal` 不受它们影响。
- 没有外层边界（裸机）或无法证明边界时一律 `Personal`。此时 T01 `isolation_satisfied` 的第 2 条也不成立，`Execute`（L2）会被拒绝，`doctor` 把它报为失败项（§4.10）。
- 读不到的观测不按“安全”算。挂载表读不到（§4.3.5）时 `kind = Personal`，`personal_mounts` 只含部署配置声明的路径（检测项无从得知），`sandbox_features` 去掉 `PersonalDataHidden`：它的含义是“姿态列出的个人数据挂载都已隐藏”，挂载未知时无从证明，于是 `personal_data_unhidden` 成立、L2 不满足；`not_personal` 与 `assume_boundary` 都改变不了这一点。`personal` 姿态而 `personal_mounts` 为空时同理（强制为 `personal` 而没有声明，或证明不了边界）：个人数据在没列出的地方，没有任何东西已知被隐藏，所以去掉 `PersonalDataHidden`，`personal_data_unhidden` 成立。T06 §4.11 判定与预测 `PersonalDataHidden` 时用同一条规则。挂载点不是 UTF-8（M0，§4.3.5）时同理：它出现在 `personal_mounts` 里，但那是替换过字符的路径，隐藏不了真实挂载，所以 `sandbox_features` 同样去掉 `PersonalDataHidden`，任何覆盖都改变不了。T06 的启动器以 `RESOLVE_NO_SYMLINKS` 打开每个隐藏路径，不存在或途中有符号链接的不算隐藏成功（T06 §4.11 的 `hidden_paths_resolve`，#138），所以替换过字符的路径不会被自身“覆盖”。同样的道理，`EnvReport.declared_unhideable` 非空（声明的路径不存在、查不了或途中有符号链接，§4.3.5）时也去掉 `PersonalDataHidden`，任何覆盖都改变不了。任一 UID 未知时 `principal_separation = Degraded`。
- 工作区里是家目录、一组家目录或宿主根目录（M5h，§4.3.5）且未被豁免时，它作为个人挂载使 `kind = Personal`，并附 `workspace_looks_like_home`（`message` 的括号里是挂载点）。`PersonalDataHidden` 不因此去掉：与 M3 的家目录绑定一样，覆盖整个工作区的授权让它在执行时不隐藏（T06 §4.11），工作区照常可用。
- `Full` 同时要求 `uid_separation` 与特征 `UidSeparation`：`uid_separation` 取自助手自检之前的能力，而自检的 `uid` 等检查失败、`not_run` 或 `spawn` 时，T06 的预测只从特征集合里去掉 `UidSeparation`（T06 §4.11），握手里的 `uid_separation` 不变。没有确认过的事实不能得出更宽松的 `Full`。单 UID 平台（Android）一律 `Degraded` 并附 `single_uid_platform`；只有 UID 条件本身不满足时才附 `uid_separation_unavailable`。

### 4.6 `DegradedReason` 注册表

实现：[`registry.rs`](../../../crates/andromeda-env/src/registry.rs) 的 `REGISTRY`，按码排序，逐项（码与级别）锁定测试在 [`tests/determine.rs`](../../../crates/andromeda-env/tests/determine.rs)。`message` 是英文的一句说明，带细节时以括号追加（如自检失败的检查名、Landlock 的 ABI）。

码是稳定字符串，改名即破坏性变更；`message` 面向人、可本地化。新增码要改这张表与 `registry.rs` 的锁定测试。“级别”决定 `doctor` 的呈现（§4.10），不进 T01 的结构。

| 码 | 级别 | 条件 | 影响 |
|---|---|---|---|
| `no_privileged_helper` | 安全 | 特权助手未连接或握手失败 | `principal_separation = degraded`；`sandbox_backend = none`；执行类请求 503 `sandbox_unavailable` |
| `uid_separation_unavailable` | 安全 | 助手在线但 `uid_separation = false` 或特征集合里没有 `UidSeparation`，或三个 UID 不满足都已知、两两不同且非 0 | `principal_separation = degraded` |
| `sandbox_selftest_failed` | 安全 | 助手自检有失败项 | 对应特征缺失；`message` 列出检查名 |
| `package_channel_detection_only` | 安全 | `kind = personal`，且 root 包管理通道被强制开启（`package_channel.mode = on`）并且可用，且 `package_channel.anchors = detection` | 只是提示：没有 T06-18 的挂载命名空间时，`/etc/sudoers.d`、`/etc/apt` 等锚点只能检测并恢复，不能阻止（T06 §4.4.3）。命名空间之下（`anchors = read_only`）不报：仍只检测的账户文件与新名字在运行返回之前已恢复，不是策略锚点；`auto` 在 personal 姿态下本来就关闭 |
| `package_channel_withdrawn` | 安全 | `package_channel.withdrawn` 有值，任何姿态 | `message` 是注册表的说明后接撤回原因，`(integrity)`（一次运行改了受保护的文件，没能恢复）或 `(integrity_unknown)`（不知道运行做了什么：工作进程中途死掉而残留进程可能还在，或 journal 不可信；什么都没有恢复）；同一原因也在 `report.sandbox.package_channel.withdrawn` 里。通道在操作员检查系统、删除 `withdrawn.json` 并重启助手之前不可用（T06 §4.4.3） |
| `landlock_unavailable` | 安全 | 助手在线而特征集合里没有 `Landlock` | 没有文件系统纵深防御；也没有 `PersonalDataHidden` |
| `seccomp_unavailable` | 安全 | 助手在线而特征集合里没有 `Seccomp` | 没有系统调用过滤 |
| `personal_data_unhidden` | 安全 | `kind = personal`，且特征集合里没有 `PersonalDataHidden`（挂载表读不到、有 M0 挂载或 `personal_mounts` 为空时 §4.5 已去掉它） | 个人数据对工具可见；T01 规则下 L2 不满足 |
| `workspace_looks_like_home` | 安全 | 有未被豁免的 M5h 挂载（工作区里是家目录、一组家目录或宿主根目录，§4.3.5） | `kind = personal`；`message` 提示改为挂载项目目录 |
| `egress_not_enforced` | 安全 | `egress_control = cooperative` | 出网只是协作式；T02 第 7 步对白名单外出网逐次确认 |
| `egress_uncontrolled` | 安全 | `egress_control = none` | 没有任何出网控制 |
| `lisa_web_loopback_trusted` | 安全 | `explain.owner_isolation = none`（既没有 `pf` 的拒绝，也没有 Landlock ABI ≥ 4 的连接规则，即内核低于 6.7 且没有 `NET_ADMIN`），且固定的 LISA 把回环上的任何客户端当作机主（`LISA_TRUSTS_LOOPBACK`，v0.34.0 为真，T11 §4.11、F15） | 执行器启动的工具进程可能连到 `127.0.0.1:5757` 批准自己的 Warden 询问；`doctor` 标红。L1 或 L4 落地的版本没有此项（用户 2026-12-13 的 Q3 决定，发布阻塞项 36） |
| `no_machine_boundary` | 安全 | 边界为 `none` | `kind = personal`；L2 不满足 |
| `boundary_unknown` | 安全 | 边界为 `unknown` 且未被 `assume_boundary` 覆盖 | 同上 |
| `harness_unsandboxed` | 安全 | `report.harness_attestation` 存在且 `level = none` | T02 对 harness 进程内 L1 动作的隔离检查不满足 |
| `single_uid_platform` | 安全 | 平台只能单 UID（Android，T16） | `principal_separation = degraded` |
| `cgroup_not_delegated` | 资源 | 助手在线而 `cgroup_delegated = false` | 单次执行的内存与进程数退化为 rlimit（T06 §4.10.2） |
| `resources_below_minimum` | 资源 | `cpu_limit_millis < 2000` 或 `memory_limit_bytes < 5.5 GiB`，或其中任一为 `null`（未知，`message` 写明哪一项） | 只提示；5.5 GiB 是为了容纳“6 GB”的十进制写法与 VM 内核保留内存 |
| `landlock_abi_limited` | 提示 | Landlock 可用但 ABI < 6（没有信号与抽象 socket 作用域；< 4 时也没有网络规则） | 只提示 |

### 4.7 操作员覆盖

| 层 | 位置 | 键 | 方向 | 生效 |
|---|---|---|---|---|
| Ring 0 | `/etc/andromeda/andromedad.toml` `[posture]`（T04 §4.2） | `personal_mounts`（追加声明）、`force_kind = "personal"` | 只能调严 | root 修改后重启 `andromedad` |
| Ring 1 | `harness.toml` `[posture]`（§10 #2） | `force_kind = "personal"` | 调严 | 变更管线自动放行（T02 §4.10 第 6 行） |
| Ring 1 | 同上 | `not_personal`（把检测到的 M2/M3/M3b/M5h/M6 挂载声明为非个人数据） | 放宽 | Ring 1 `loosen`：经人控面带外确认（T02 §4.10 第 4、5 行） |
| Ring 1 | 同上 | `assume_boundary = "container" \| "vm"`（仅当检测为 `unknown` 时生效） | 放宽 | 同上 |

```toml
# harness.toml
[posture]
force_kind = ""            # "" | "personal"
not_personal = []          # 绝对路径；只能覆盖检测项，不能覆盖部署配置里的声明
assume_boundary = ""       # "" | "container" | "vm"
```

方向判定（供 T08 计算 `ChangeClassification.direction`）：`force_kind` 由 `""` 改为 `"personal"` = 收紧，反之 = 放宽；`not_personal` 增加条目 = 放宽，删除 = 收紧；`assume_boundary` 由空改为有值 = 放宽，反之 = 收紧。与 T02 §4.10 “姿态覆盖 `disposable` → `personal` = 收紧，反向 = 放宽”一致。

实现（T07-8）：[`overrides.rs`](../../../crates/andromeda-env/src/overrides.rs) 的 `DeployPosture::from_config(personal_mounts, force_kind)` 与 `HarnessPosture::from_manifest(force_kind, not_personal, assume_boundary)` 把两张 `[posture]` 表变成 `determine` 的输入：`force_kind` 只能是 `""` 或 `"personal"`，路径必须是绝对路径，`assume_boundary` 只能是 `""`、`"container"` 或 `"vm"`，其余一律报错（`OverrideError`），不悄悄当作缺省。只接受普通值，`andromeda-env` 不依赖守护进程或 harness 的类型；守护进程在第 7 步与代际激活时调用它们（T07-9 的接线）。

`principal_separation`、`egress_control`、`sandbox_features`、限额是事实，**没有任何覆盖入口**。T10 §9 第 4 问（`setup` 里“选姿态”）的答案：`setup` 以 operator 身份提交一个把 `harness.toml` 的 `force_kind` 设为 `"personal"` 的变更，属于 Ring 1 收紧，自动生效，不需要新端点。

### 4.8 重新评估、审计与信封失效

| 触发 | 来源 | `trigger` |
|---|---|---|
| 启动：T04 第 7 步采集 `EnvReport`，第 11 步握手之后判定并写审计（§10 #1） | T04 | `startup` |
| 助手连上、断开、推送 `capabilities_changed` | T06 | `helper_connected` / `helper_lost` / `helper_changed` |
| 挂载表变化：对 `/proc/self/mountinfo` 做 `poll` 等 `POLLPRI`（待核实）；不支持时每 60 秒比对一次 | 本模块 | `mounts_changed` |
| 周期复查 cgroup 限额（例如 Kubernetes 原地调整资源） | 每 300 秒 | `periodic` |
| 代际激活且 `harness.toml` 的 `[posture]` 有变化 | T08 | `generation_activated` |
| 宿主通道推送共享目录变化 | T14 | `host_shares_changed` |
| LISA 重启（`harness_attestation` 可能变化） | T04 | `harness_restarted` |

流程：`collect` → `determine` → 计算并比较 `Posture::digest()`。挂载点含非 UTF-8 字节时采集照常完成：报告与姿态里该路径的非法字节显示为 U+FFFD，它按 M0 归为个人数据（§4.3.5），姿态不含 `PersonalDataHidden`（§4.5），于是 `personal_data_unhidden` 成立、L2 不满足。替换过字符的路径只是给人看的标签，不能当作要隐藏的路径：T06 照它设 `hidden_paths` 时打不开这个路径，按 `hidden_paths_resolve`（#138）不算隐藏成功，实际证明里也没有 `PersonalDataHidden`，与预测一致。摘要不变：只更新内存里的 `EnvReport`，不写审计（`startup` 例外，总是写）。摘要变化：

1. 原子替换 `Arc<Posture>`，写 `posture.determined`；
2. T03：既有信封的 `posture_digest` 不再等于当前值，T02 第 0 步对它们给出 `envelope_stale`；T03 在下次载入会话时按新姿态与新模板重签（`kind` 变化时模板也会变，授权可能变窄）；
3. 待确认事项：T02 §4.12 的确认摘要包含 `posture_digest`，旧批准对重新提交的调用不再适用（`approval_stale`），需要重新批准；
4. T06：若 `personal_mounts` 新增了路径，按 T06 §4.14 终止全部工具执行并重启服务以重建沙箱；其他变化不影响正在运行的进程。

`posture.determined` 的 `data`（`summary` 形如 `disposable · container · full · enforced`）：

```json
{"trigger":"mounts_changed","digest":"5b9e…","previous_digest":"0c47…",
 "changed":["kind","personal_mounts","degraded"],
 "posture":{ "…": "T01 Posture 的完整序列化，见 §4.9" },
 "kind_reasons":["personal_mounts_present"],
 "boundary_signals":["host_channel_vsock","virtio_bus"],
 "overrides_applied":[],
 "report_digest":"e1d2…"}
```

审计里不放 `EnvReport` 全文（它含挂载的 root 字段，可能出现宿主用户名），只放其规范化 JSON 的摘要；全文通过 `GET /v2/posture` 向 operator、host 提供。`report_digest` 不含 `collected_at`（§4.2），所以姿态摘要不变时周期性重新采集只更新内存里的报告，只要事实没变，`GET /v2/posture` 返回的报告与审计里的 `report_digest` 仍对得上。姿态摘要不变而报告里别的事实变了（例如多了一个 `Other` 类挂载、`notes` 多了一条）时，不写审计，内存里的报告就不再对应审计里的 `report_digest`：审计只证明“判定当时依据的是哪份报告”。

实现（T07-9 的库部分）：[`evaluate.rs`](../../../crates/andromeda-env/src/evaluate.rs)。`Evaluator::evaluate(trigger, report, cfg, now)` 判定并比较摘要：相同时只换掉内存里的报告与 `explain`（`explain` 不进摘要，可能单独变化；姿态保留原来的 `determined_at`），返回 `Unchanged`，`startup` 例外；不同时返回 `Determined`：`record` 即上面 `posture.determined` 的 `data`（`PostureDetermined`，`deny_unknown_fields`；`changed` 是与上一份姿态不同的字段，按字母排序（显式排序，不依赖 serde_json 的键序），不含 `determined_at`，启动时为全部字段；`boundary_signals` 只记信号的 `id`；golden 为 [`tests/golden/posture_determined.json`](../../../crates/andromeda-env/tests/golden/posture_determined.json)），`summary` 形如 `disposable · container · full · enforced`（线上的名字），`new_personal_mounts` 是新增的个人数据挂载，交给 T06 重建沙箱。`MountWatch::changed(fs)` 比较两次读到的 `/proc/self/mountinfo`（上限与采集相同），变了才返回真；读不了算一次变化，恢复可读时再算一次。`MountWatch::new` 要在启动采集之前建，这样两者之间新加的挂载会在下一次比对时被发现，而不是进了基线、等 300 秒的复查。`Trigger` 是上表的 `trigger`。守护进程一侧在 [`andromeda-daemon/src/posture.rs`](../../../crates/andromeda-daemon/src/posture.rs)：
- 启动在会话服务起来之后做第 7 步（它要放进会话服务判定所用的内核上下文）：
  - 先连特权助手取握手（5 秒内连不上就当作没有沙箱，`exec` 仍是 `sandbox_unavailable`），把握手按字段搬进 `SandboxFacts`；
  - `MountWatch` 先于第一次采集建立；
  - 采集报告，按部署配置与当前代际 `harness.toml` 的 `[posture]` 判定（`harness.toml` 读不了、解析不了或取值被拒时按最严处理，即 `force_kind = "personal"`，原因写进报告的 `notes`）；
  - 写 `posture.determined`；
  - 把姿态、摘要和按默认档位预测的执行器证明整体换进内核上下文。审计写不进去时启动失败。
- 运行中 60 秒比一次挂载表，变了按 `mounts_changed` 重判；每 300 秒按 `periodic` 重判；助手推送新能力时为 `helper_changed`，断开时为 `helper_lost`，重新连上时为 `helper_connected`。摘要变了才写审计、换上下文。
  - 先记录、后发布：重连的 client、调低的 `reported()` 都在它带来的姿态记录下来之后才发布；断开时先撤下 client 再记录。
  - 审计拒绝的记录在之后每次查看（挂载间隔与周期）时带着它的助手输入重试，直到写进去；更新的助手输入替换它（#313 re-review）。否则断开或降级会被忘掉，姿态一直声称原来的保护。
  - 握手里没有能力的 helper 不发布（fail closed：无从预测，spawn 照旧被拒），按挂载间隔重连。
- 还没接的：
  - 新增个人数据挂载时结束工具执行、重启服务（T06 §4.14），等执行器服务在本进程里接入；
  - 旧摘要下待批事项的取消，等 `ApprovalBroker::cancel_stale`（#298）；
  - 旧摘要下信封的重新签发，等 T03（#308）；在那之前旧信封以 `envelope_stale` 被拒；
  - `generation_activated`、`host_shares_changed`、`harness_restarted` 三个触发，分别等 T08-7、T14、T11。

### 4.9 `GET /v2/posture`

允许 `operator`、`host`、`harness`、`tool`、`kernel`（00 §4.3）；`viewer` 在登记脱敏器之前是 403（00 §4.3 表前的说明）。`report` 字段只对 `operator`、`host` 返回，其他主体省略。

```json
{
  "posture": {
    "kind": "disposable",
    "boundary": "container",
    "principal_separation": "full",
    "egress_control": "enforced",
    "sandbox_backend": "linux-landlock",
    "sandbox_features": [{"feature":"uid_separation"},{"feature":"no_new_privs"},{"feature":"rlimits"},
                         {"feature":"cgroup_limits"},{"feature":"landlock","abi":6},{"feature":"seccomp"},
                         {"feature":"personal_data_hidden"}],
    "personal_mounts": [],
    "cpu_limit_millis": 2000,
    "memory_limit_bytes": 6442450944,
    "degraded": [],
    "determined_at": "2026-12-03T15:00:02Z"
  },
  "digest": "5b9e0d4c…",
  "explain": {
    "kind_reasons": [],
    "boundary_signals": [
      {"id":"pid1_andromeda_init","observed":"andromeda-init","suggests":"container","reliability":"high"},
      {"id":"dockerenv","observed":"/.dockerenv","suggests":"container","reliability":"high"},
      {"id":"overlay_root","observed":"overlay","suggests":"container","reliability":"medium"}],
    "overrides_applied": []
  },
  "report": { "schema": 1, "platform": "linux", "os": {"kernel_release":"6.12.48-amd64","arch":"x86_64","distro":"Debian GNU/Linux 13 (trixie)","pid1_comm":"andromeda-init"}, "…": "EnvReport 其余字段" }
}
```

响应 DTO 有 golden 测试；`posture` 部分逐字节等于 T01 `Posture` 的序列化。示例数字只是示意。

实现（T07-10 的库部分）：`evaluate::view(evaluated, principal)` 给出 `PostureView`（`deny_unknown_fields`）；`report` 只对 `operator`、`host` 给出，其他主体的响应里没有这个键。golden 为 [`tests/golden/posture_views.json`](../../../crates/andromeda-env/tests/golden/posture_views.json)：六种主体各自的响应体（由测试报告的 golden 判定而来）。路由（`endpoints.rs` 里已登记为全部主体可读）由 `posture::get` 处理，按调用方的主体给出视图。

### 4.10 `andromeda doctor` 的姿态部分

T10 §4.6.2 负责渲染与非姿态检查；本节规定姿态块的行与 `posture.*` 检查。人读姿态块固定 6 行：

| 行 | 内容 |
|---|---|
| `姿态` | `kind · 边界 boundary · 主体分离 principal_separation · 出网控制 egress_control` |
| `边界依据` | 采信的信号（`id` 的中文说明 + 可靠度），最多 3 个；有覆盖时注明 |
| `沙箱` | `sandbox_backend：特征列表` |
| `限额` | `CPU <millis>m（来源）· 内存 <GiB>（来源；宿主 MemTotal 与之不同时附上）` |
| `个人数据` | `personal_mounts` 或“无”；有时注明是否已对工具隐藏 |
| `降级` | `degraded` 的码，或“无” |

检查项（`name` 稳定，进入 `doctor --json` 的 `checks`）：

| 检查 | 通过 | 警告 | 失败 |
|---|---|---|---|
| `posture.boundary` | `container`、`vm`、`jail` | — | `none`、`unknown`（命令执行会被拒绝） |
| `posture.principal_separation` | `full` | — | `degraded` |
| `posture.sandbox` | 有 `Landlock` 与 `Seccomp` | 只有 UID 分离、NNP、rlimit | `sandbox_backend = none` |
| `posture.egress` | `enforced` | `cooperative` | `none` |
| `posture.limits` | cgroup 已委派 | 未委派（rlimit 回退；单次执行的 cgroup 限额与批准来源检查第 2 条（F04 §6.2.2）都不可用，说明默认的 Docker 容器无法委派，提示改用 VM 单元（`Delegate=yes`），或把 `[spawner] cgroup_base` 设为属 root、cpu/memory/pids 控制器可用的子树——T06 §4.10 验证过的两种做法；`--cgroupns=private` 不行：`auto` 下助手的基是 cgroup2 的根，`Cgroups::prepare` 拒绝它，#317 评审） | — |
| `posture.resources` | CPU ≥ 2000m 且内存 ≥ 5.5 GiB | 低于，或限额未知 | — |
| `posture.personal_data` | 没有 `personal_data_unhidden`（`disposable`，或列出的个人数据都已隐藏） | 都已隐藏，但 `personal_mounts` 里有按 M6（来历不明的绑定）判成个人数据的挂载：列出这些挂载点，说明命令不能在被隐藏的目录里运行，里面没有个人数据就改挂 Docker 命名卷或整个文件系统（如 tmpfs）。规则在 `report.mounts` 里，只有 operator 与 host 的视图带它，别的主体不警告 | `personal_data_unhidden` |
| `posture.harness` | LISA 的证明为 `sandbox` | LISA 未运行 | `harness_unsandboxed` |
| `posture.lisa_web` | — | 没有 `lisa_web_loopback_trusted` 时为 skip（“尚未报告”）：在 T07 报告这个码之前（T11-10），它不出现证明不了什么 | `lisa_web_loopback_trusted`：工具进程能连到 LISA 回环上的 Web 服务，而固定的 LISA 把回环客户端当作机主（T11 §4.11，T11-10） |
| `posture.package_channel` | 有通道报告，且没有 `package_channel_detection_only` 与 `package_channel_withdrawn` | `package_channel_detection_only`（个人姿态下强制开启了 root 包管理通道，且没有 T06-18 的命名空间，受保护文件只靠检测与恢复）；或没有通道报告（`package_channel` 为 `null`，`unknown`，§4.2） | `package_channel_withdrawn`：通道已撤回。doctor 先看 `report.sandbox.package_channel.withdrawn`（operator、host 看得到），否则看 `message` 末尾的 `(integrity)` 或 `(integrity_unknown)`，显示为“integrity”或“integrity unknown”（其余一律按 unknown），并给出 `withdrawn.json` 的位置 |

现状（T10-6，#245 评审后；T11-10 加上 `posture.lisa_web`）：十项 `posture.*` 检查已由 `andromeda doctor` 按上表判定（[`cmd/doctor.rs`](../../../crates/andromeda-cli/src/cmd/doctor.rs) 的 `posture`），名称与状态进入 `doctor --json` 的 `checks`；`posture.limits` 以助手握手报告的 `report.sandbox.cgroup_delegated` 为准，看不到 `report` 时看特性里有没有 `cgroup_limits`，降级里有 `cgroup_not_delegated` 一律算未委派；未委派（默认 Docker：助手的基是 cgroup 根）只告警、从不失败（协调方，2026-12-06），两种状态都有测试（`undelegated_cgroups_warn_with_the_fix`），`posture.harness` 与 `posture.package_channel` 的“通过”要看 `report`（只给 operator、host），看不到时为 `warn`。人读输出在标题行之后、检查之前打印上面的 6 行姿态块（T07-11，[`cmd/doctor.rs`](../../../crates/andromeda-cli/src/cmd/doctor.rs) 的 `posture_block`，中英文各一套文字，下面示例 (a)(b)(c) 的 6 行逐字对上）：边界依据取可靠度最高的 3 个信号（可靠度相同时保持守护进程给的顺序），按信号 `id` 给出说法（`host_channel_vsock` 注明“部署配置声明”）；限额的来源与宿主 `MemTotal` 来自 `report`，只有 operator、host 看得到，其余主体只显示数值；守护进程给的文字一律经 `sanitize_line`。没有姿态时只打印一行“姿态 未知（见下面的检查）”，原因由下面的检查说明（daemon 回答了时是 `posture` 检查，否则是 `daemon`、`api_version` 或 `identity`）。body 缺少某个值或列表，或列表里有读不了的条目时，那一处显示“未知”而不是“无”（ADR 0007，#296 评审）；`report` 给出的来源为 `unknown` 时显示“来源未知”。#245 复审后：姿态里没有 `degraded` 列表时，读它的 `posture.personal_data` 与 `posture.lisa_web` 一律失败（失败关闭），不当作“没有降级”。

**(a) 能力完整的容器**（有 `CAP_NET_ADMIN`、cgroup 已委派、宿主内核 6.12）：

```console
姿态       disposable · 边界 container · 主体分离 full · 出网控制 enforced
边界依据   PID 1 为 andromeda-init（高）· /.dockerenv（高）· overlay 根（中）
沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、cgroup_limits、landlock(abi 6)、seccomp、personal_data_hidden
限额       CPU 2000m（cgroup v2）· 内存 6.0 GiB（cgroup v2；宿主 MemTotal 31.3 GiB）
个人数据   无
降级       无
姿态检查 9 项：9 通过
```

**(b) 受限的容器平台**（Docker 默认能力：有 `SETUID`/`SETGID`/`KILL`，没有 `NET_ADMIN`；cgroup 只读；宿主内核 6.1）：

```console
姿态       disposable · 边界 container · 主体分离 full · 出网控制 cooperative
边界依据   PID 1 为 andromeda-init（高）· /.dockerenv（高）
沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、landlock(abi 2)、seccomp、personal_data_hidden
限额       CPU 2000m（cgroup v2）· 内存 6.0 GiB（cgroup v2；宿主 MemTotal 15.6 GiB）
个人数据   无
降级       egress_not_enforced、cgroup_not_delegated、landlock_abi_limited
姿态检查 9 项：7 通过，2 警告
  ! posture.egress：出网只是协作式。给容器加 CAP_NET_ADMIN 后重启可改为内核级强制
  ! posture.limits：cgroup 未委派，单次执行的内存上限不生效（只有进程数的账户级上限）
```

对应 `doctor --json` 中的姿态检查：

```json
"checks":[
  {"name":"posture.boundary","status":"pass","message":"container"},
  {"name":"posture.principal_separation","status":"pass","message":"full"},
  {"name":"posture.sandbox","status":"pass","message":"linux-landlock"},
  {"name":"posture.egress","status":"warn","message":"egress_not_enforced"},
  {"name":"posture.limits","status":"warn","message":"cgroup_not_delegated"},
  {"name":"posture.resources","status":"pass","message":"2000m / 6.0 GiB"},
  {"name":"posture.personal_data","status":"pass","message":"none"},
  {"name":"posture.harness","status":"pass","message":"sandbox"},
  {"name":"posture.package_channel","status":"pass","message":"auto"}]
```

**(c) macOS guest，用户共享了一个目录**（Virtualization.framework VM、systemd、virtiofs 共享挂在 `/mnt/host/Projects`；挂载点约定待 T14 确定）：

```console
姿态       personal · 边界 vm · 主体分离 full · 出网控制 enforced
边界依据   宿主通道 vsock（高，部署配置声明）· virtio 总线（中）
沙箱       linux-landlock：uid_separation、no_new_privs、rlimits、cgroup_limits、landlock(abi 6)、seccomp、personal_data_hidden
限额       CPU 2000m（在线 CPU）· 内存 5.8 GiB（MemTotal）
个人数据   /mnt/host/Projects（已对工具隐藏）
降级       无
姿态检查 9 项：9 通过
```

(c) 里 `kind = personal` 不是降级而是事实，原因在 `explain.kind_reasons = ["personal_mounts_present"]`。工具执行因 `PersonalDataHidden` 仍满足 L2（T01 §4.9 规则 2）；要让 agent 访问共享目录，需要人批准或操作员直接授予（T02 §4.9 第 3 条）。

### 4.11 平台 trait

```rust
pub trait EnvProbe: Send + Sync {
    fn platform(&self) -> Platform;
    /// 永不失败：读不到的字段为 None，原因写进 notes。
    fn collect(&self, ctx: &ProbeContext<'_>) -> EnvReport;
}
pub struct ProbeContext<'a> {
    pub fs: &'a dyn HostFs,
    pub sys: &'a dyn SysQuery,
    pub sandbox: Option<&'a SandboxFacts>,            // T06 握手转换而来
    pub harness_attestation: Option<&'a IsolationAttestation>,
    pub egress_proxy_running: bool,
    pub host: Option<&'a HostFacts>,                  // macOS guest：宿主通道给出的共享目录（T14）
    pub deploy: &'a DeployPosture,
    pub accounts: &'a ResolvedAccounts,               // T04 启动第 2 步的结果
    pub ours: Vec<PathBuf>,                           // ANDROMEDA_HOME 与工作区的每个拼写（M5）
    pub workspace: Vec<PathBuf>,                      // 工作区的每个拼写（M5h）
    pub now: DateTime<Utc>,
}
pub fn probe_for_current_platform() -> Box<dyn EnvProbe>;
```

| 实现 | 状态 | 要点 |
|---|---|---|
| `LinuxProbe` | M1，本文 §4.3 | — |
| `MacosGuestProbe` | 桩，M3 与 T14 | = `LinuxProbe` + `HostFacts`：宿主声明的共享目录（`{guest_path, host_label}`）按 M1 并入个人数据，`rule = "host_declared"`；`host_channel_vsock` 信号恒为高 |
| `FreebsdProbe` | 桩，M4，T15 | 边界：`security.jail.jailed = 1` → `Jail`，`kern.vm_guest` ≠ `none` → `Vm`；限额：`rctl` 与 `hw.ncpu`、`hw.physmem`；沙箱事实来自 jail 后端 |
| `AndroidProbe` | 桩，M4，T16 | 边界恒为 `AppSandbox`；`principal_separation = degraded`，附 `single_uid_platform`；出网至多 `cooperative` |

`determine` 对所有平台相同；平台差异只在 `collect`。

实现（T07-7）：[`collect.rs`](../../../crates/andromeda-env/src/collect.rs)。`ProbeContext` 按实现收敛为：`fs`、`sys`、`sandbox`、`harness_attestation`、`egress_proxy_running`、`host_channel_vsock`（部署配置声明的边界信号）、`deploy`（M1 声明）、`identity`（T04 启动第 2 步解析出的三个 UID，即 `IdentityFinding`；报告里的 `kernel_uid` 只在 `SysQuery::euid()` 读到且等于它时保留，否则为 `null` 并记一条 `notes`）、`ours`（M5 的路径）、`workspace`（M5h 要看进去的工作区拼写，也都在 `ours` 里；`collect` 由它得出 agent 账户的家目录 `<工作区>/.home`（00 §2）的每种写法，作为 `MountContext.tool_home`，M5h 不看进去）、`arch`、`now`。`HostFacts` 随 T07-13（M3）加入。v0.2.0 只有 `LinuxProbe`，`probe_for_current_platform()` 在任何构建上都返回它，读不到的项按“未知”报告。`collect` 在助手报告的 Landlock ABI 与从文件推断的不同时记一条 `notes`，以助手为准。

### 4.12 失败路径、性能、安全与隐私

| 情况 | 行为 |
|---|---|
| 某个文件读不到、格式不认识 | 对应字段为 `None`，`notes` 记一条；不 panic，不中止采集 |
| cgroup 文件读不了或给出非法值；cgroup 目录定位不到 | 该项限额为 `null`、来源 `unknown`，并记 `notes`（§4.3.2）；不回落到宿主的 `MemTotal` 或在线 CPU 数；§4.6 对未知的限额给出 `resources_below_minimum` |
| 助手未连接 | `sandbox = None` → `no_privileged_helper`；其余照常判定 |
| `determine` | 全函数，任何输入都有结果 |

- **性能（目标值）**：一次 `collect` ≤ 20 ms、读约 30 个小文件；`determine` ≤ 100 µs。空闲时没有轮询（挂载表用 `poll` 事件，cgroup 复查 300 秒一次）。
- **安全**：探测不对抗操作员（root 可以伪造任何信号）；它要防的是工具进程影响结果，所以信号只来自 root 拥有的路径与伪文件系统，工具能写的位置从不参与判定。证明不了的一律从严：边界不明 → `personal`；来历不明的绑定 → 个人数据。
- **隐私**：沿用 v0.1 的规则，不读 DMI 的 `product_serial`、`product_uuid`、`board_serial`、`chassis_serial`，不读 MAC 地址、主机名、机器 ID。`EnvReport` 只给 operator 与 host；审计只记摘要（§4.8）。

## 5. 配置项

| 项 | 位置 | 默认 |
|---|---|---|
| `personal_mounts`、`force_kind` | 部署配置 `[posture]`（T04 §4.2） | `[]`、`""` |
| `host_channel.kind` | 部署配置（T04 §4.2），作为边界信号 | `none` |
| `force_kind`、`not_personal`、`assume_boundary` | `harness.toml` `[posture]`（§4.7） | `""`、`[]`、`""` |

检测名单（VM 厂商、共享目录文件系统类型、容器卷目录前缀）与阈值（2000m、5.5 GiB、复查周期）是编译期常量，不可配置。

## 6. 测试计划

夹具目录 `crates/andromeda-env/tests/fixtures/<名称>/`：

```text
<名称>/
├── fixture.toml              非文件事实与期望结果（见下）
├── proc/self/{cgroup,mountinfo,status,uid_map}  proc/1/comm  proc/meminfo  proc/cpuinfo
├── proc/sys/kernel/{osrelease,yama/ptrace_scope}  proc/sys/user/max_user_namespaces
├── sys/fs/cgroup/{memory.max,cpu.max,cpuset.cpus.effective}  sys/devices/system/cpu/online
├── sys/class/dmi/id/{sys_vendor,product_name,bios_vendor}  sys/bus/virtio/devices/…
├── etc/os-release
└── .dockerenv | run/.containerenv | var/run/secrets/kubernetes.io/serviceaccount/   （按需）
```

夹具里还放了探测绝不能打开的文件（DMI 的 `*_serial` 与 `product_uuid`、`/etc/machine-id`、`/etc/hostname`），隐私检查因此能区分“没打开”与“不存在”。`base` 指向另一个夹具时，先放入它（及它的 `base`）的文件，再用本夹具的文件覆盖；`fixture.toml` 本身不继承，每个夹具的事实与期望都写全。

```toml
# fixture.toml（docker-default）
base = "docker-capable"                 # 可选：在哪个夹具的文件之上
arch = "x86_64"                         # 默认 x86_64
landlock_abi = 2                        # 内核提供的 ABI（SysQuery）；省略 = 无
euid = 950                              # 省略 = 读不到
available_parallelism = 2               # 可选
identity = { kernel = 950, harness = 951, tool = 1000 }   # 默认即此值
ours = ["/var/lib/andromeda", "/workspace"]               # 默认即此值（M5）
char_devices = []                       # 例如 [{ path = "/dev/kvm", major = 10, minor = 232 }]
egress_proxy_running = true
harness_attestation_level = "sandbox"   # 省略 = LISA 未运行；证明里的边界取 [expect] boundary
host_channel = "none"                   # "none" | "vsock"
[helper]                                # 省略 = 助手未连接；Landlock 写作 "landlock:<abi>"
backend = "linux-landlock"
uid_separation = true
features = ["uid_separation", "no_new_privs", "rlimits", "landlock:2", "seccomp", "personal_data_hidden"]
cgroup_delegated = false
egress_filter = false
selftest_failed = []
[deploy]
personal_mounts = []
force_kind = ""
[harness]
force_kind = ""
not_personal = []
assume_boundary = ""
[expect]
boundary = "container"
kind = "disposable"
principal_separation = "full"
egress_control = "cooperative"
sandbox_backend = "linux-landlock"
degraded = ["cgroup_not_delegated", "egress_not_enforced", "landlock_abi_limited"]
cpu_limit_millis = 2000                 # 省略 = 期望未知（null）
memory_limit_bytes = 6442450944
personal_mounts = []                    # 默认 []
memory_source = "cgroup_v2"             # 可选
notes = []                              # 可选：某条 notes 须包含的文字
```

测试（[`tests/fixtures.rs`](../../../crates/andromeda-env/tests/fixtures.rs)）对每个夹具运行 `LinuxProbe::collect` + `determine`，断言 `[expect]` 的每一项，断言探测没有打开下面隐私一行列出的文件，并把 `EnvReport` 与 `Posture` 的序列化（字段按类型的声明顺序）和 `tests/golden/fixtures/<名称>/{env_report,posture}.json` 逐字节比对；有意的变化用 `UPDATE_GOLDEN=1` 重新生成后审阅差异。它还解析下表，断言每一行的边界、姿态、主体分离、出网与降级码都与夹具的 `[expect]` 相同，目录里的夹具与表中的行一一对应。期望结果表：

| 夹具 | 关键输入 | 边界 | 姿态 | 主体分离 | 出网 | 降级（码） |
|---|---|---|---|---|---|---|
| `docker-capable` | `.dockerenv`、overlay 根、cgroup v2 6 GiB / 2 核、助手：委派 + `pf` + ABI 6 | container | disposable | full | enforced | — |
| `docker-default` | 同上，但助手：未委派、无 `pf`、ABI 2 | container | disposable | full | cooperative | `cgroup_not_delegated`、`egress_not_enforced`、`landlock_abi_limited`、`lisa_web_loopback_trusted` |
| `docker-no-landlock` | 助手特征无 `landlock` | container | disposable | full | cooperative | `cgroup_not_delegated`、`egress_not_enforced`、`landlock_unavailable`、`lisa_web_loopback_trusted` |
| `k8s-nonroot` | serviceaccount 目录；无助手 | container | disposable | degraded | cooperative | `egress_not_enforced`、`lisa_web_loopback_trusted`、`no_privileged_helper` |
| `podman-rootless` | `.containerenv`、`uid_map` 映射、命名卷在用户家目录下（rootless 卷，§4.3.5）；助手无 `pf`，Landlock ABI ≥ 4（`owner_isolation = landlock_port`，Q3） | container | disposable | full | cooperative | `cgroup_not_delegated`、`egress_not_enforced` |
| `docker-data-disk` | Colima 的真实挂载表：Docker 数据根是数据盘上的 `/docker`，两个命名卷的 root 为 `/docker/volumes/<卷名>/_data`，由 Docker 自己的 `/etc/hostname` 等绑定指明数据根（§4.3.5），记 `notes` | container | disposable | full | enforced | — |
| `docker-bind-home` | `/workspace` 的 root 为 `/home/alice/code` | container | personal | full | enforced | — |
| `docker-workspace-home` | `/workspace` 是整盘（root 为 `/`），里面是一组家目录（`alice/.ssh`）：宿主 `/home` 是独立分区时的 `-v /home:/workspace` | container | personal | full | enforced | `workspace_looks_like_home` |
| `docker-workspace-home-direct` | `/workspace` 是 root 为 `/alice` 的绑定（M6），顶层有 `.ssh`：宿主 `/home` 是独立分区时的 `-v ~:/workspace` | container | personal | full | enforced | `workspace_looks_like_home` |
| `docker-bind-unknown` | `/data` 的 root 为 `/srv/data` | container | personal | full | enforced | — |
| `docker-bind-unknown-waived` | 同上 + `not_personal = ["/data"]` | container | disposable | full | enforced | — |
| `kvm-vm` | DMI `QEMU`、virtio、PID 1 systemd、`/boot/efi`（vfat）与状态盘；助手全能力 | vm | disposable | full | enforced | — |
| `macos-guest-share` | `host_channel = vsock`、virtio、`/mnt/host/Projects` 为 virtiofs | vm | personal | full | enforced | — |
| `macos-guest-share-no-landlock` | 同上，助手特征无 `landlock`、无 `personal_data_hidden` | vm | personal | full | enforced | `landlock_unavailable`、`personal_data_unhidden` |
| `container-on-vm` | `.dockerenv` + `hypervisor` 标志 + DMI `KVM` | container | disposable | full | enforced | — |
| `bare-metal-x86` | DMI 物理厂商、无 `hypervisor`、无容器信号、没有个人数据挂载 | none | personal | full | enforced | `no_machine_boundary`、`personal_data_unhidden` |
| `unknown-arm64` | 无 DMI、无设备树提示（树莓派）、无容器信号、没有个人数据挂载 | unknown | personal | full | enforced | `boundary_unknown`、`personal_data_unhidden` |
| `unknown-arm64-assumed` | 同上 + `assume_boundary = "vm"` | vm | disposable | full | enforced | — |
| `forced-personal` | `docker-capable` + 部署配置 `force_kind = "personal"`，没有声明路径 | container | personal | full | enforced | `personal_data_unhidden` |
| `cgroup-v1` | v1 层级，`memory.limit_in_bytes` 4 GiB；助手未委派（T06 只在 v2 上委派） | container | disposable | full | enforced | `cgroup_not_delegated`、`resources_below_minimum` |
| `meminfo-only` | 不设上限的容器：cgroup v2 的 `memory.max`、`cpu.max` 为 `max`，`MemTotal`（宿主的）64 GiB；助手未委派 | container | disposable | full | enforced | `cgroup_not_delegated`（`memory_source = meminfo`，有 `notes`） |
| `harness-unsandboxed` | `docker-capable` + `harness_attestation_level = "none"` | container | disposable | full | enforced | `harness_unsandboxed` |

另有：

| 类别 | 内容 |
|---|---|
| 单元 | 每个边界信号的正反例；cgroup `cpu.max` 与 `memory.max` 的解析（`max`、非法值、多级取小）；`/sys/devices/system/cpu/online` 区间解析；挂载归类 M0–M7 逐行；覆盖的方向判定 |
| 锁定 | `DegradedReason` 码表逐项锁定（做法同 T02 原因码）；`determine` 的属性测试：加任何个人数据挂载或 `force_personal` 都不会让 `kind` 变宽；`not_personal` 不能去掉部署配置声明的挂载或路径（包括位于被豁免挂载之内的声明路径） |
| Golden | `GET /v2/posture` 的三种主体视图；`posture.determined` 的 `data`；`doctor` 姿态块的 (a)(b)(c) 三个示例 |
| 真实环境（T17 CI） | 在默认 Docker、加了 `NET_ADMIN` 的 Docker、QEMU VM 里运行 `andromeda doctor --json`，断言边界、主体分离、出网控制与预期一致 |
| 隐私 | 断言探测代码不打开任何 `*_serial`、`product_uuid`、`/etc/machine-id` 路径与主机名（对 `HostFs` 的调用记录做检查）：`tests/boundary.rs` 只查边界探测，`tests/determine.rs` 查一次完整采集，`tests/fixtures.rs` 对全部 22 个夹具查完整采集 |

与最初的表相比：`bare-metal-x86`、`unknown-arm64` 与 `forced-personal` 多了 `personal_data_unhidden`，因为 `personal` 姿态而 `personal_mounts` 为空时不给 `PersonalDataHidden`（§4.5，与 T06 §4.11 同一条规则）；`podman-rootless` 的 `disposable` 要靠 rootless 命名卷不算 M3（§4.3.5）才成立；`docker-data-disk` 的 `disposable` 要靠从 Docker 自己的绑定认出数据根（§4.3.5）才成立，否则两个卷都是 M6、姿态是 `personal`；`meminfo-only` 的输入写成了实际情形（容器不设上限，内存只剩 `MemTotal` 可用），期望不变：它与 T07-4 一致，内存来源为 `meminfo` 并记 `notes`，`resources_below_minimum` 不触发，因为宿主的 64 GiB 高于门槛（容器里把宿主总量当上限的问题见 §4.3.2 的可靠度一条）。

“真实环境”一行尚未实现：它需要可启动的 cli 镜像（T12、T04-7）与 `andromeda doctor --json`（T10-6、T07-11），再由 T17 的 CI 在默认 Docker、加了 `NET_ADMIN` 的 Docker 与 QEMU VM 里运行。“Golden”一行分属 T07-10（`GET /v2/posture`）、T07-9（`posture.determined`）与 T07-11（`doctor` 姿态块）。

对应验收门：G-P3、G-P4（平台的姿态报告正确）的 Linux 部分，以及 G-S1 的前提（姿态如实反映隔离）。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T07-1 | crate 骨架；`HostFs`、`SysQuery`、`FixtureFs`；从 `andromeda-hardware` 迁出 `read_trimmed` 与夹具模式，其余随 T18 归档 | T18 | M1 | 1.5 人日 |
| T07-2 | `EnvReport` 类型与 golden | T01-7 | M1 | 1 人日 |
| T07-3 | 边界信号与裁决 | T07-1 | M1 | 2 人日 |
| T07-4 | cgroup v2 / v1 限额 | T07-1 | M1 | 2 人日 |
| T07-5 | 内核特性（Landlock ABI、seccomp 状态、userns、kvm、yama） | T07-1 | M1 | 1 人日 |
| T07-6 | 挂载归类 M0–M7 | T07-1 | M1 | 1.5 人日 |
| T07-7 | `determine`、`DegradedReason` 注册表与锁定测试 | T07-3 至 T07-6、T06-13 | M1 | 2 人日 |
| T07-8 | 覆盖：部署配置与 `harness.toml` `[posture]`；方向判定交给 T08 | T07-7、T08-2 | M1（Ring 0）、M2（Ring 1） | 1 人日 |
| T07-9 | 重新评估循环、挂载表监听、`posture.determined`、通知 T03 与 T06 | T07-7、T04-4 | M1 | 2 人日 |
| T07-10 | `GET /v2/posture` 与主体视图 | T07-7、T04-3 | M1 | 1 人日 |
| T07-11 | `doctor` 姿态块与 `posture.*` 检查（与 T10-6 联调） | T07-10 | M1 | 1 人日 |
| T07-12 | 22 个夹具、期望表测试、真实环境 CI 检查（后者待 cli 镜像与 `doctor --json`，见 §6） | T07-7、T17 | M1 | 3 人日 |
| T07-13 | macOS guest（`HostFacts`）、FreeBSD、Android 桩 | T07-7 | M3、M4（推迟到 v0.3、v0.4，README §4 方案 A） | 1 人日 |

合计约 20 人日。

## 8. 完成定义

- §6 期望表的每个夹具通过；`DegradedReason` 码表与 `determine` 的属性测试进 CI；
- 在默认 Docker 与 QEMU VM 中，`andromeda doctor` 的姿态块与实际一致（真实环境 CI）；
- 姿态变化时只写一次 `posture.determined`，信封按 T02 第 0 步失效、T03 重签；新增个人数据挂载会触发 T06 重建沙箱；
- 不采集序列号类信息（隐私测试）；`andromeda-hardware` 的 HCM 部分已随 T18 归档；
- 没有 `unsafe`，clippy 无告警；本文档与代码一致。

## 9. 未决问题

1. **裸机与边界不明一律判为失败**。按本文，Linux 裸机部署永远不能执行命令（T01 规则 2 要求外层边界）；`assume_boundary` 只覆盖 `unknown`，不覆盖有证据的 `none`。若要支持裸机，需要放宽 T01 的规则或允许 Ring 0 声明，需架构师决定。
2. **M6（来历不明的绑定挂载按个人数据）是否过严**。它让很多 Kubernetes `hostPath` 与 Docker 绑定挂载默认变成 `personal`，需要操作员显式放宽；反之则可能漏掉宿主个人目录。倾向保持从严。
3. **`/proc/self/mountinfo` 的 `POLLPRI` 通知**与 tokio 的结合方式待核实；不可用时退回 60 秒轮询。
4. **macOS guest 共享目录的挂载点约定**与 `HostFacts` 的消息格式由 T14 确定；在那之前 M2（virtiofs）已能识别，只是缺少宿主侧标签。
5. **“6 GB”的门槛**按 5.5 GiB 判定是否合适，待 M0 在 6 GB VM 里实测 `MemTotal` 后校准。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 | 本文目前的写法 |
|---|---|---|---|
| 1 | T04 §4.3 | 启动第 7 步只采集 `EnvReport`；第 11 步握手后再 `determine` 并写 `posture.determined`，避免启动时写两次、信封立即失效（与 T06 §10 #8 同一条） | 按此写 |
| 2 | T08 §4.3 | `harness.toml` 增加 `[posture]` 段（`force_kind`、`not_personal`、`assume_boundary`），归类为 `HarnessParam`，方向按 §4.7 | 按 §4.7 |
| 3 | T02 §4.10 | 方向表里“姿态覆盖”一行细化为 §4.7 的三条（`not_personal` 增加、`assume_boundary` 设值均为放宽） | 按 §4.7 |
| 4 | T01 §4.10 | 注明 `DegradedReason.code` 的注册表在 T07 §4.6；`MachineBoundary::None` 的含义是“无外层边界（裸机）” | — |
| 5 | 00 §4.3 | `GET /v2/posture` 的说明补一句：`report` 字段只对 operator、host 返回 | 按 §4.9 |
| 6 | T10 §4.6.2 | `doctor` 姿态块按 §4.10 的 6 行（在现有“姿态、沙箱、限额”三行之外增加“边界依据、个人数据、降级”），检查名用 `posture.*` | 按 §4.10 |
| 7 | T01 §4.9 | `PersonalDataHidden` 的定义排除人明确授予的路径（与 T06 §10 #12 同一条） | 按 T06 §4.11 |

