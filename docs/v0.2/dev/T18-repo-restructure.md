# T18 · 仓库改造（全仓）

> 所属：技术模块。里程碑：M0。
> 先读：[00 共享约定](./00-conventions.md)（§1.1、§1.3）、[路线图 §2](../04-roadmap.md)、[评审 §8 资产去留](../01-design-and-tech-review.md)、
> [T10 §4.6.10](./T10-cli-console.md)、[T04 §3](./T04-daemon.md)。
>
> 陈述分级按 [00 §9.3](./00-conventions.md)。文件清单取自 `git ls-files`（分支 `docs/v0.2-repositioning-plan` @ `9ac30bd`，
> 共 133 个受跟踪文件；`main` @ `937f3d8`）。行号是该提交下的值。

## 1. 目的与范围

把仓库从 v0.1 桌面路线切到 v0.2（决策 D1）：打 tag 归档、移动文档、删除桌面镜像与安装器、拆分 `andromeda-hardware`、
删除 `andromeda-migration`、把 `andromeda-taskd` 改名为 `andromeda-daemon`（二进制 `andromedad`）、停止 Windows 构建、
重写入口文档与仓库内的工程 skill。

原则：

- **只移动、删除、改名，不改保留代码的行为。** `/v1/tasks` 的 wire golden 测试一个字节都不变。
- **每个 PR 小、可单独 `git revert`，合入后 CI 全绿。** 04 §2.1 写的是“单独一个 PR”；按本文拆成八个，理由是
  每一步的审阅对象不同（文档、镜像、crate、文案），混在一起无法逐项核对（见 §10）。
- 归档内容不在主线保留副本：tag 与 `legacy/desktop` 分支就是副本。

不负责：新功能（T01–T11）；CI 的重新设计（T17；本文只做为保持 CI 绿所必需的最小删改）；威胁模型 v1；面向用户的安装文档（F-docs）。

## 2. 依赖关系

| 方向 | 对象 | 关系 |
|---|---|---|
| 前置 | 决策 D1、ADR-0001 | 未确认则不执行 |
| 前置 | `docs/v0.2/` 合入 `main` | 链接修正以它为准 |
| 被依赖 | T04-1 | 在 PR-6 改名后的 crate 上开工 |
| 被依赖 | T07 | 在 PR-4 建立的 `crates/andromeda-env` 种子上开工；T07-1 按 T07 §3 的去留表裁剪它 |
| 被依赖 | T10-9 | 在 PR-4、PR-5 之后只剩“`task` 默认目标”和“`hardware probe` 换成 `doctor --probe`” |
| 被依赖 | T12-2、T17-1、T17-3 | 在 PR-2 之后的目录结构上开工 |

## 3. 现状

| 项 | 现状 | 出处 |
|---|---|---|
| workspace 成员 | 7 个 crate | [`Cargo.toml`](../../../Cargo.toml) 2–10 行 |
| crate 间依赖 | CLI 正常依赖 `andromeda-hardware`、`andromeda-migration`；测试依赖 `andromeda-taskd` | [`andromeda-cli/Cargo.toml`](../../../crates/andromeda-cli/Cargo.toml) 16、17、36 行 |
| 代码读取仓库里的其他文件 | taskd 的测试读 `os/files/…/andromeda-taskd.service`；hardware 的测试 `include_str!` 了 `examples/hcm/…` 与 `schemas/hardware-…`；migration 的测试 `include_str!` 了 `schemas/migration-…` | `andromeda-taskd/src/lib.rs` 1429–1430；`andromeda-hardware/src/matcher.rs` 1075、1548、1596；`andromeda-migration/src/lib.rs` 910 |
| 规范化 JSON 与十六进制 | 已在 core | [`encoding.rs`](../../../crates/andromeda-core/src/encoding.rs) |
| ed25519 签名、密钥环 | 已在 core（capability 签名）；hardware 另有一份针对 HCM 清单的实现，复用 core 的 `encoding` | [`capability_signing.rs`](../../../crates/andromeda-core/src/capability_signing.rs)；`andromeda-hardware/src/signing.rs` |
| hardware 的测试 | 68 个：`matcher` 36、`signing` 12、`diagnosis` 10、`verify` 4、`sysfs` 4、`model` 2（`model` 的两个测的是 HCM 选择器的 ID 匹配） | `#[test]` 计数 |
| Windows 专用代码 | `probe/windows.rs`；core、policy、cli 里有 `cfg(windows)` 分支（路径大小写等） | `git grep` |
| CI 中引用 `os/` 的步骤 | `ci.yml` 49、56–58、66、67、100 行；`platform` 矩阵含 `windows-latest`（112 行）并运行 `hardware probe`（122 行） | [`ci.yml`](../../../.github/workflows/ci.yml) |
| 发布 | `release-beta.yml`：Windows CLI（112–113 行）、`iso` job（159–202 行） | [`release-beta.yml`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/.github/workflows/release-beta.yml) |
| 入口文档 | `README.md` 995 行、`README.zh-CN.md` 913 行，大量链接指向将移动的文档与 `os/` 脚本（如 `README.md` 102–103、300、728–784、828–831、924–950 行） | — |

## 4. 设计

### 4.1 前置动作（不是 PR）

```sh
git fetch origin
git tag -a desktop-v0.1-final origin/main -m "Andromeda v0.1 desktop line: final state before the v0.2 restructuring"
git branch legacy/desktop origin/main
git push origin desktop-v0.1-final legacy/desktop
```

在 GitHub 上给 `legacy/desktop` 设分支保护：禁止强推与删除。归档分支不会自动跑夜间任务（`schedule` 只在默认分支触发）。
之后合入本目录（`docs/v0.2/`），再开始 PR-1。

### 4.2 PR 序列

| PR | 标题 | 合入后必须保持绿的检查 |
|---|---|---|
| PR-1 | 把 v0.1 文档移到 `docs/legacy/desktop-v0.1/`，加入链接检查 | 原 `ci.yml` 全部 job；新增的链接检查 |
| PR-2 | 删除桌面镜像、安装器与 `os-e2e`；迁出可复用的脚本库 | `fmt`、`clippy`、`test`（含改了路径的单元文件测试）；对迁出脚本的 shellcheck；链接检查；`platform` |
| PR-3 | 停止 Windows 构建 | 同上（`platform` 只剩 Linux 与 macOS） |
| PR-4 | 拆分 `andromeda-hardware`：探测部分成为 `andromeda-env`，HCM 归档 | 同上；`hardware probe` 输出的 golden 不变 |
| PR-5 | 删除 `andromeda-migration` | 同上 |
| PR-6 | `andromeda-taskd` 改名 `andromeda-daemon`，二进制 `andromedad` | 同上；wire golden 不变；测试数不变 |
| PR-7 | 重写 `README.md`、`README.zh-CN.md`、`SECURITY.md`、`CONTRIBUTING.md` 与文档索引 | 链接检查 |
| PR-8 | 重写仓库内的工程 skill | skill 自带的两个脚本在新仓库上运行无误 |

每个删除测试的 PR 都附上测试清单的前后对比，证明删掉的恰好是归档的那些：

```sh
cargo test --workspace --locked -- --list --format terse 2>/dev/null | sort > /tmp/tests-before.txt   # 改动前
cargo test --workspace --locked -- --list --format terse 2>/dev/null | sort > /tmp/tests-after.txt    # 改动后
comm -23 /tmp/tests-before.txt /tmp/tests-after.txt    # 只允许出现归档清单里的测试（改名的按新旧路径成对出现）
```

依赖顺序：PR-1 → PR-2 必须按序（PR-2 删的脚本在 PR-1 的文档里有链接）；PR-3、PR-4、PR-5 互不依赖但都改 `Cargo.toml` 或 CLI，
按序合入以免冲突；PR-6 在 PR-4、PR-5 之后（减少 CLI 冲突）；PR-7、PR-8 最后。回退永远按逆序进行，逆序回退总是安全的。

**合入窗口**：PR-4 到 PR-6 期间冻结对 `crates/andromeda-cli`、`crates/andromeda-taskd` 的其他改动；T01–T11 的新 crate
从 PR-6 合入后的 `main` 起步。

#### PR-1 文档

- `git mv` 下表的文档，**保持相对目录结构**（`research/`、`development/` 在 legacy 下原样重现），这样被移动文档之间的相对链接不用改；
- 新建 `docs/legacy/desktop-v0.1/README.md`：一段说明（桌面路线已于何时归档、代码在 `desktop-v0.1-final` 与 `legacy/desktop`）
  加文件清单与“旧路径 → 新路径”对照表；
- 被移动文档里指向**未移动**文档的链接、以及所有指向被移动文档的链接按 §4.5 修正（含 `README.md`、`README.zh-CN.md` 的机械替换；
  这两个文件在 PR-7 整体重写）；
- `docs/reviews/README.md` 顶部加一句：这些评审针对 v0.1，其中 OS 镜像、安装器、硬件相关的结论随桌面路线归档；
- 新增 `tests/docs/check_links.py`（Python 标准库）：扫描全部受跟踪的 `.md`，跳过代码块，检查每个相对链接指向的文件存在、
  指向本仓库 Markdown 标题的锚点存在；在 `ci.yml` 的 `quality` job 里加一步 `python3 tests/docs/check_links.py`。

#### PR-2 桌面镜像

- 删除与迁移见 §4.3 的 PR-2 表；
- `andromeda-taskd/src/lib.rs` 1429–1430 行的单元文件路径改为 `../../images/linux/vm/rootfs/usr/lib/systemd/system/andromeda-taskd.service`；
- `tests/lib/*.sh` 里的 `# shellcheck source=` 指令改成新路径；`qemu.sh` 头注释里“两个调用方”的说明改为“历史调用方见 tag，
  新调用方是 `tests/images/test-vm-boot.sh`（T12）”；
- `tests/ci/check-pin-freshness.sh`：`SCAN_FILES` 改为 `images/linux/Containerfile`，删除对 `os/scripts/build-iso.sh` 的说明。
  主线此时**没有任何镜像引用**，脚本按设计会以退出码 2（“扫描到 0 个引用”）失败，所以本 PR 同时**移除 `ci.yml` 的 `supply-chain` job
  与夜间 `schedule`**，由 T17-4 在 T12-2 引入新 Containerfile 时恢复。这段时间主线没有需要监视的 pin；
- `ci.yml`：删除 49、66、67 行三个步骤；shellcheck 改为 `shellcheck tests/lib/*.sh tests/ci/*.sh`；
- `release-beta.yml`：删除 `build_iso` 输入、`iso` job 与 `publish` 对它的依赖及 ISO 相关的说明文字；
- `.github/renovate.json`：删除 `customManagers` 中针对 `build-iso.sh` 的条目，更新顶部 `description`；
- `docs/development/supply-chain.md`：状态表删去 fedora-bootc、image-builder-cli、dnf 三行，文首加一句“v0.2 的供应链见 T17 §4.9”
  （全文重写是 T17-16）；
- `skills/github-beta-release/SKILL.md`：删去 ISO 相关的步骤与不变量第 2 条，使其与 `release-beta.yml` 一致。

#### PR-3 Windows

- 删除 `crates/andromeda-hardware/src/probe/windows.rs`；`probe/mod.rs` 的 `cfg` 改为“非 Linux、非 macOS 一律走 `other.rs`”；
- `ci.yml` 的 `platform` 矩阵去掉 `windows-latest`；`release-beta.yml` 的 CLI 矩阵去掉 `x86_64-pc-windows-msvc` 与打 zip 的分支；
- `docs/development/getting-started.md` 的环境列表去掉 Windows；
- core、policy、cli 里的 `cfg(windows)` 分支**保留**：它们在支持的平台上不参与编译，删掉不改变行为，由 T01、T02、T10 在各自重构时清理。

#### PR-4 拆分 `andromeda-hardware`

1. 第一个提交：在现有 crate 里加一条 golden 测试，锁定一个固定 `HardwareReport` 的完整 JSON 序列化结果；
2. 新建 `crates/andromeda-env`，搬入探测部分（§4.3 的 PR-4 表）；`model.rs` 里的 `OsFamily`、`HardwareIdentity`、`CpuInfo`、
   `MemoryInfo`、`BootInfo`、`DeviceInfo`、`HardwareReport`（6–96 行）原样移到 `src/report.rs`；golden 测试随之移动且不改期望值；
3. `src/lib.rs` 只导出 `probe_host`、`ProbeError` 与上述类型。`Cargo.toml` 只依赖 `chrono`、`serde`、`serde_json`、`thiserror`。
   这是**行为不变的种子**，目的是让 `hardware probe` 在 T10-9 之前继续可用、`platform` job 继续有冒烟测试；
   T07 §3 已决定弃用其中的 `HardwareReport`、PCI/USB 设备清单与 macOS 探测，保留 `read_trimmed`、夹具测试模式与隐私规则，
   这些删改由 T07-1 与 T10-9 在 M1 同一批 PR 里完成，不在本模块；
4. 其余文件删除（归档在 tag 里）。**签名与规范化 JSON 的去向**：规范化 JSON 与十六进制本来就在 `andromeda-core/src/encoding.rs`，
   ed25519 的签名、验签与密钥环本来就在 `andromeda-core/src/capability_signing.rs`，两者都留在 core，由 T01-8 泛化为 `signing.rs`。
   hardware 的 `signing.rs` 是针对 HCM 清单的第二份实现，随 HCM 归档，不搬；它的“去掉 `signature` 字段后再规范化签名”的做法与
   12 个测试是 T01-8 的参考材料（`git show desktop-v0.1-final:crates/andromeda-hardware/src/signing.rs`）；
5. CLI：依赖换成 `andromeda-env`；`hardware probe` 改调 `andromeda_env::probe_host`，输出不变；`diagnose`、`check`、`keygen`、`sign`
   改为隐藏占位（§4.6），删除相应的 CLI 测试，加一条占位测试；
6. `examples/hcm/developer-x86_64-pc.json`、`schemas/hardware-compatibility-manifest.schema.json` 删除。

#### PR-5 删除 `andromeda-migration`

删除 crate 与 `schemas/migration-manifest.schema.json`（`schemas/` 目录随之消失；`schemas/v2/` 由 T01-12 新建）；CLI 去掉依赖，
`migration scan` 改为隐藏占位；删除 `main.rs` 1149、1187 行起的两个迁移测试，加一条占位测试。

#### PR-6 改名

| 改 | 不改（M1 由 T04 处理） |
|---|---|
| 目录 `crates/andromeda-taskd` → `crates/andromeda-daemon`；包名 `andromeda-daemon`；库名 `andromeda_daemon` | 路由 `/healthz`、`/v1/tasks…` 与全部 wire DTO |
| 显式 `[[bin]] name = "andromedad"`、`path = "src/main.rs"`（不写的话二进制会随包名变成 `andromeda-daemon`） | 默认监听 `127.0.0.1:7777` 与 `ensure_loopback_bind` |
| clap 的 `#[command(name = "andromedad")]`；帮助与报错文案里的进程名 | 环境变量 `ANDROMEDA_LISTEN`、`ANDROMEDA_STATE_DIR`、`ANDROMEDA_AUTH_TOKEN_FILE`、`ANDROMEDA_CAPABILITY_KEYRING`、`ANDROMEDA_ALLOW_NON_LOOPBACK` |
| CLI 的测试依赖与 `andromeda_taskd::` 引用；提示语 `systemctl status andromedad`、`cargo run --bin andromedad` | `auth.rs` 的 `RUNTIME_DIRECTORY_NAME = "andromeda-taskd"`、`SYSTEM_TOKEN_PATH = "/run/andromeda-taskd/token"`，、兼容已有客户端的 `/healthz` 响应中的 `service` 值，以及 CLI 里与之相等的常量（改它们会改变运行时路径，属于行为变化） |
| 单元文件 `andromeda-taskd.service` → `andromedad.service`，`ExecStart=/usr/bin/andromedad`，`Description`；单元文件测试的路径 | 单元里的 `DynamicUser`、`RuntimeDirectory=andromeda-taskd` 等全部加固项（T12-11 重写） |
| workspace 成员与 `[workspace.dependencies]` 的键 | CLI 的 `src/taskd.rs` 文件名（T10-1 把它移入 `client/`） |

#### PR-7 入口文档

| 文件 | 新结构 |
|---|---|
| `README.md` | 一段定位（v0.2：轻量 AI 原生边缘机 + LISA，开发中）；**现在能用的**（控制面 crate、`/v1/tasks`、CLI 的 `task` 命令、环境探测）与**还没有的**（网关、执行器、LISA 集成、镜像，链到路线图）；仓库布局；构建与测试命令；文档索引（`docs/v0.2/README.md`、`docs/v0.2/dev/00-conventions.md`、`docs/legacy/desktop-v0.1/`）；“历史”一节说明 tag 与归档分支；安全与许可。目标 150–250 行 |
| `README.zh-CN.md` | 与英文版逐节对应 |
| `SECURITY.md` | 成熟度：v0.2 开发中，只受理 `main`；v0.1 桌面线不再支持。报告渠道不变（GitHub Security Advisories）。威胁模型：v0 仍是现行文档，v1 在写（M0）。删除 `hardware check` 那一段；“当前安全不变量”删去硬件相关条目，taskd 的条目改称 `andromedad` |
| `CONTRIBUTING.md` | 本地检查删去 `hardware probe`；PR 规则把“硬件支持等级”换成“姿态与安全声明”；新增“模块文档与工作项”一节，指向 00 §9；Rust 一节引用 00 §8；许可一节加 `cargo deny`（T17-1） |
| `docs/README.md` | v0.2 在前，legacy 在后 |
| `docs/development/getting-started.md` | 删去“运行硬件预检”一节 |

#### PR-8 工程 skill

`git mv skills/andromeda-os-engineering skills/andromeda-engineering`，然后：

| 文件 | 处理 |
|---|---|
| `SKILL.md` | 重写：frontmatter 的 `name: andromeda-engineering`，描述改为 v0.2（信任内核 + LISA 的边缘机，Rust 控制面、镜像、验收门）；工作流程保留“先读现状、区分已实现 / 已验证 / 计划中”的纪律；入口文档改为 `docs/v0.2/dev/00-conventions.md` |
| `references/project-map.md` | 重写为 00 §1.1 的模块表加当前 crate 与目录 |
| `references/research-and-product.md` | 删除；新增 `references/architecture-v0.2.md`（三环、主体、验收门的一页摘要，链到 02 与 04） |
| `references/testing-and-release.md` | 按 T17 重写（门注册表、工作流、预算文件） |
| `references/incidents-and-guardrails.md` | 保留仍然成立的条目：pin 烂掉、超时嵌套、串口 marker 假阴性、令牌不进 argv；删去 Anaconda、bootc、硬件矩阵专属条目；新增：不经对话改 Ring 0、改共享约定必须改 00 |
| `scripts/audit_repository.py` | 路径换成新布局（不再检查 `os/`，检查 `docs/v0.2/dev/` 与 crate 列表） |
| `scripts/check_merge_gates.py` | `matches_os_e2e` 换成 `matches_images`（`images/**`、`crates/**`、`Cargo.*`、`integrations/**`）；必需检查从 `os-e2e` 换成 `images`、`acceptance` 工作流 |
| `agents/openai.yaml` | 显示名与描述随之更新 |

### 4.3 文件移动表

未列出的受跟踪文件保持原位不动：`.gitignore`、`LICENSE`、`rust-toolchain.toml`、`Cargo.lock`（随 workspace 变化重新生成）、
`crates/andromeda-core/**`、`crates/andromeda-policy/**`、`crates/andromeda-runtime/**`、`crates/andromeda-cli/src/taskd.rs`（PR-6 只改引用）、
`docs/adr/**`、`docs/andromeda-threat-model.md`（威胁模型 v1 定稿后由该项工作移入 legacy）、`docs/research/reliability-update-ai-agent.md`、
`docs/development/task-control-plane.md`、`docs/reviews/**`、`docs/v0.2/**`。

**PR-1**（目标前缀 `L = docs/legacy/desktop-v0.1`）：

| 从 | 到 |
|---|---|
| `docs/product-development-plan.md` | `L/product-development-plan.md` |
| `docs/os-landscape-and-andromeda-architecture.md` | `L/os-landscape-and-andromeda-architecture.md` |
| `docs/research/windows-gaming-office-formats.md` | `L/research/windows-gaming-office-formats.md` |
| `docs/research/hardware-drivers-and-migration.md` | `L/research/hardware-drivers-and-migration.md` |
| `docs/research/desktop-platform-and-distribution.md` | `L/research/desktop-platform-and-distribution.md` |
| `docs/research/open-source-adoption-matrix.md` | `L/research/open-source-adoption-matrix.md` |
| `docs/development/hardware-certification-test-plan.md` | `L/development/hardware-certification-test-plan.md` |
| `docs/development/hardware-compatibility.md` | `L/development/hardware-compatibility.md` |
| `docs/development/hardware-enablement.md` | `L/development/hardware-enablement.md` |
| `docs/development/migration-manifest.md` | `L/development/migration-manifest.md` |
| `docs/development/installable-preview.md` | `L/development/installable-preview.md` |
| `docs/development/daily-driver-e2e.md` | `L/development/daily-driver-e2e.md` |
| `docs/development/hyper-v-deployment.md` | `L/development/hyper-v-deployment.md` |
| `docs/development/implementation-gap-review-2026-08-05.md` | `L/development/implementation-gap-review-2026-08-05.md` |
| （新建） | `L/README.md`、`tests/docs/check_links.py` |
| 修改 | `docs/README.md`、`docs/research/README.md`、`docs/reviews/README.md`、`README.md`、`README.zh-CN.md`、`docs/v0.2/01-design-and-tech-review.md`、`.github/workflows/ci.yml` |

**PR-2**：

| 从 | 到 |
|---|---|
| `os/scripts/lib/assert.sh`、`lib/markers.sh`、`lib/qemu.sh` | `tests/lib/assert.sh`、`markers.sh`、`qemu.sh` |
| `os/scripts/check-pin-freshness.sh` | `tests/ci/check-pin-freshness.sh` |
| `os/files/usr/lib/systemd/system/andromeda-taskd.service` | `images/linux/vm/rootfs/usr/lib/systemd/system/andromeda-taskd.service` |
| `os/Containerfile`、`os/README.md`、`os/signing/policy.json.example` | 删除 |
| `os/files/usr/lib/bootc/install/50-andromeda.toml`、`os/files/usr/lib/systemd/journald.conf.d/10-andromeda.conf` | 删除 |
| `os/files/usr/lib/systemd/system/andromeda-ci-verify.service`、`andromeda-first-boot-labels.service`、`andromeda-hardware-report.service` | 删除（`ci-verify` 的模式由 T12 §6.3 重做） |
| `os/files/usr/libexec/andromeda-ci-verify`、`andromeda-daily-driver-verify`、`andromeda-first-boot-labels`、`andromeda-hardware-report` | 删除 |
| `os/installer/andromeda-ci.ks`、`check-platform-compatibility.sh`、`collect-anaconda-diagnostics.sh`、`install-uefi-fallback.sh`、`installer-preflight.sh`、`interactive-defaults.ks`、`iso.yaml` | 删除 |
| `os/scripts/build-iso.sh`、`gcp-run-e2e.sh`、`payload-cache-key.sh`、`test-gcp-nested.sh`、`test-hardware-matrix.sh`、`test-install.sh`、`test-installer-platform-guard.sh` | 删除 |
| `os/scripts/test-ci-timeout-budget.sh`、`test-containerfile-layer-budget.sh` | 删除（由 T17 §4.7 的 `check_timeout_budget.py`、T12 §4.8 的 `test-layer-budget.sh` 取代） |
| `.github/workflows/os-e2e.yml` | 删除 |
| 修改 | `crates/andromeda-taskd/src/lib.rs`、`.github/workflows/ci.yml`、`.github/workflows/release-beta.yml`、`.github/renovate.json`、`docs/development/supply-chain.md`、`skills/github-beta-release/SKILL.md`、`docs/v0.2/**`（链接） |

**PR-3**：删除 `crates/andromeda-hardware/src/probe/windows.rs`；修改 `probe/mod.rs`、`ci.yml`、`release-beta.yml`、`docs/development/getting-started.md`。

**PR-4**：

| 从 | 到 |
|---|---|
| `crates/andromeda-hardware/src/probe/mod.rs`、`linux.rs`、`macos.rs`、`other.rs`、`sysfs.rs` | `crates/andromeda-env/src/probe/` 下同名文件 |
| `crates/andromeda-hardware/src/model.rs` 6–96 行 | `crates/andromeda-env/src/report.rs`；其余部分删除 |
| `crates/andromeda-hardware/src/lib.rs`、`Cargo.toml` | 重写为 `crates/andromeda-env/src/lib.rs`、`Cargo.toml` |
| `crates/andromeda-hardware/src/diagnosis.rs`、`matcher.rs`、`signing.rs`、`verify.rs` | 删除（归档） |
| `examples/hcm/developer-x86_64-pc.json`、`schemas/hardware-compatibility-manifest.schema.json` | 删除 |
| 修改 | `Cargo.toml`、`Cargo.lock`、`crates/andromeda-cli/Cargo.toml`、`crates/andromeda-cli/src/main.rs`、`docs/v0.2/01-design-and-tech-review.md`（链接） |

**PR-5**：删除 `crates/andromeda-migration/Cargo.toml`、`src/lib.rs`、`schemas/migration-manifest.schema.json`；修改 `Cargo.toml`、`Cargo.lock`、
`crates/andromeda-cli/Cargo.toml`、`crates/andromeda-cli/src/main.rs`。

**PR-6**：`crates/andromeda-taskd/{Cargo.toml, src/auth.rs, src/lib.rs, src/main.rs, src/wire.rs}` → `crates/andromeda-daemon/` 下同名；
`images/linux/vm/rootfs/usr/lib/systemd/system/andromeda-taskd.service` → 同目录 `andromedad.service`；修改 `Cargo.toml`、`Cargo.lock`、
`crates/andromeda-cli/Cargo.toml`、`crates/andromeda-cli/src/main.rs`、`crates/andromeda-cli/src/taskd.rs`、`docs/v0.2/**`（链接）。

**PR-7**：修改 `README.md`、`README.zh-CN.md`、`SECURITY.md`、`CONTRIBUTING.md`、`docs/README.md`、`docs/development/getting-started.md`。

**PR-8**：`skills/andromeda-os-engineering/**`（8 个文件）→ `skills/andromeda-engineering/**`，按 §4.2 的表重写或删除。

### 4.4 Cargo workspace

| | 现状 | PR-4 后 | PR-5 后 | PR-6 后 |
|---|---|---|---|---|
| `members` | cli、core、hardware、migration、policy、runtime、taskd | hardware → env | 去掉 migration | taskd → daemon |
| `[workspace.dependencies]` 内部键 | core、hardware、migration、policy、runtime、taskd | hardware → env | 去掉 migration | taskd → daemon |

PR-6 之后的成员：`andromeda-cli`、`andromeda-core`、`andromeda-daemon`、`andromeda-env`、`andromeda-policy`、`andromeda-runtime`。
gateway、executor、harness、mcp 四个新 crate 由各自模块在 M1、M2 加入，不在本模块。

`Cargo.lock`：用 `cargo metadata --format-version 1 > /dev/null` 让 cargo 删去不再使用的条目，**不得**运行 `cargo update`。
审阅时 `git diff Cargo.lock` 只允许出现删除与内部包改名；`ed25519-dalek` 仍被 core 使用，应当保留。

### 4.5 文档链接的修正规则

| 文档类别 | 指向**移动**的文档 | 指向**删除或改名**的代码与文件 |
|---|---|---|
| 评审快照：`docs/v0.2/01`、`docs/reviews/**`、`docs/legacy/**` | 改为新相对路径 | 改为 tag 永久链接 `https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/<路径>`：它们描述的就是那个提交的状态 |
| 设计文档：`docs/v0.2/02–04`、`docs/v0.2/dev/**` | 改为新相对路径 | 有新位置的改为新路径；只是引用现状的改为 tag 永久链接 |
| 入口文档 | PR-1 机械替换，PR-7 重写 | 同左 |

`docs/v0.2/` 里已知要改的链接（由 `tests/docs/check_links.py` 兜底，不靠人工）：

| 位置 | 现链接 | PR | 改为 |
|---|---|---|---|
| 01 第 33 行 | `../product-development-plan.md` | PR-1 | `../legacy/desktop-v0.1/product-development-plan.md` |
| 01 第 72 行 | `../development/implementation-gap-review-2026-08-05.md` | PR-1 | `../legacy/desktop-v0.1/development/implementation-gap-review-2026-08-05.md` |
| 01 第 34、73 行；第 36 行（两处）；第 41 行的单元文件 | `os/Containerfile`、`os/scripts/test-install.sh`、`examples/hcm/…`、`os/files/…/andromeda-taskd.service` | PR-2、PR-4 | tag 永久链接 |
| 01 第 41 行；第 184 行 | `crates/andromeda-taskd`；`crates/andromeda-hardware/src/probe/linux.rs` | PR-6；PR-4 | tag 永久链接 |
| 01 第 35 行 | `.github/workflows/release-beta.yml` | T17-14 删除它时 | tag 永久链接 |
| T04 第 41、42、44、47 行 | `crates/andromeda-taskd/src/{lib,auth,wire,main}.rs` | PR-6 | `crates/andromeda-daemon/src/…` |
| T04 第 46 行 | `os/files/…/andromeda-taskd.service` | PR-2、PR-6 | `images/linux/vm/rootfs/usr/lib/systemd/system/andromedad.service` |
| T12 §3、§4.10，T17 §3 | `os/…` 与 `crates/andromeda-taskd/…` | PR-2、PR-6 | tag 永久链接（描述 v0.1 现状） |

不需要改的：01 指向 `reviews/`、`andromeda-threat-model.md`、`research/reliability-update-ai-agent.md`、`development/task-control-plane.md` 的链接；
T01、T02、T08 指向 `reviews/`、威胁模型、AI 专题研究的链接；04 指向 ADR 模板的链接。

### 4.6 消失的 CLI 子命令

与 [T10 §4.6.10](./T10-cli-console.md) 一致：

| 命令 | 在哪个 PR | 之后的行为 |
|---|---|---|
| `hardware probe` | 保留到 T10-6 的 `doctor --probe`（#327） | PR-4 后经 `andromeda-env` 实现，输出不变；`doctor --probe` 接替后它成了指向它的隐藏占位（退出 2，`replaced`） |
| `hardware diagnose`、`check`、`keygen`、`sign` | PR-4 | 隐藏占位 |
| `migration scan` | PR-5 | 隐藏占位 |

占位的实现：clap 子命令设 `hide = true`，接收任意尾随参数（`trailing_var_arg = true`、`allow_hyphen_values = true`），
保证旧脚本带着旧参数调用时看到的是归档说明而不是用法错误。stderr 输出一行
`andromeda <命令> was archived with the v0.1 desktop line; see the legacy/desktop branch.`，退出码 2。
中文文案在 T10-4 引入消息目录时加入。v0.3 删除占位（T10）。

### 4.7 风险与回退

| 风险 | 应对 |
|---|---|
| 外部链接指向被移动的文档（GitHub 不做重定向） | `L/README.md` 的旧新路径对照表；`docs/README.md` 保留一个版本周期的“已移动”小节 |
| 删除 `os/` 让 taskd 的单元文件测试失败 | PR-2 同时移动单元文件与改测试路径 |
| `check-pin-freshness.sh` 在没有镜像引用时失败 | PR-2 移除 `supply-chain` job；T17-4 恢复，作为 T17 的完成条件之一跟踪 |
| `Cargo.lock` 被顺带升级 | 禁止 `cargo update`；审阅 diff 只允许删除 |
| 测试被误删 | `cargo test -- --list` 前后对比（§4.2） |
| 改名打断外部脚本里的 `andromeda-taskd` | v0.1 只通过 ISO 交付，用户随桌面线归档；发布说明写明；运行时路径常量在 PR-6 不变 |
| 与 T01–T11 的开发并行冲突 | §4.2 的合入窗口；T18 在 M0 第一周内完成 PR-1 至 PR-6 |
| 归档后需要旧代码 | `git show desktop-v0.1-final:<路径>`；`legacy/desktop` 分支 |

回退：每个 PR 是一个 merge commit，`git revert -m 1 <merge>` 即可；按逆序回退总是安全的。PR-2 回退会同时恢复 `os-e2e.yml`，
它的夜间任务会重新开始运行（并可能因 fedora-bootc 的 tag 漂移失败），回退时一并在 Actions 里禁用该工作流。

## 5. 配置项

无。本模块只改仓库内容；唯一的仓库设置是 §4.1 的分支保护。

## 6. 测试计划

| 检查 | 何时 |
|---|---|
| `cargo fmt --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked` | 每个 PR |
| 测试清单前后对比，差集等于归档清单 | PR-2（单元测试路径变化不影响测试名）、PR-4、PR-5、PR-6 |
| `HardwareReport` golden 不变 | PR-4 |
| `/v1/tasks` 的 wire golden（`wire.rs` 的 6 个测试）不变 | PR-6 |
| `cargo run --locked --bin andromeda -- hardware probe` 在 Linux、macOS 上成功 | PR-3、PR-4（`ci.yml` 的 `platform`） |
| 占位命令：带旧参数调用时退出码 2 且 stderr 含 `legacy/desktop` | PR-4、PR-5 |
| `python3 tests/docs/check_links.py` | PR-1 起每个 PR |
| `shellcheck tests/lib/*.sh tests/ci/*.sh` | PR-2 起 |
| `python3 skills/andromeda-engineering/scripts/audit_repository.py .` 运行无误 | PR-8 |

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T18-1 | tag、归档分支、分支保护 | D1 | M0 | 0.5 人日 |
| T18-2 | PR-1：文档移动、`L/README.md`、链接修正、`check_links.py` | T18-1 | M0 | 2 人日 |
| T18-3 | PR-2：删除桌面镜像与 `os-e2e`，迁出脚本库与单元文件，CI 与发布的最小改动 | T18-2 | M0 | 1.5 人日 |
| T18-4 | PR-3：停止 Windows 构建 | T18-3 | M0 | 0.5 人日 |
| T18-5 | PR-4：`andromeda-env`、HCM 归档、CLI 占位 | T18-4 | M0 | 2 人日 |
| T18-6 | PR-5：删除 `andromeda-migration` | T18-5 | M0 | 0.5 人日 |
| T18-7 | PR-6：`andromeda-daemon` / `andromedad` 改名 | T18-6 | M0 | 1.5 人日 |
| T18-8 | PR-7：入口文档重写 | T18-7 | M0 | 2.5 人日 |
| T18-9 | PR-8：工程 skill 重写 | T18-7 | M0 | 1.5 人日 |

合计约 12.5 人日。

## 8. 完成定义（核对清单）

- [ ] D1 已确认，ADR-0001 已合入；`desktop-v0.1-final` 与 `legacy/desktop` 已推送，分支受保护；
- [ ] PR-1 至 PR-8 全部合入，每个合入后 CI 全绿，测试清单对比附在 PR 描述里；
- [ ] 主线不再有 `os/`、`schemas/`、`examples/`、`.github/workflows/os-e2e.yml`（指 T18 交接时；之后 T01-12 新建了 `schemas/v2/`，见 §4 的 PR 表）；
- [ ] 在 T18 交接提交上，workspace 成员恰为 §4.4 的六个；T18 的迁移没有升级第三方依赖。后续 T17 的测试工具和依赖升级单独核对；
- [ ] 核查 `git grep -nE 'andromeda-taskd|andromeda_taskd'`：线上保留 v1 state、runtime、token 路径及 systemd 目录、v1 健康响应的服务标识，以及锁定、说明这些值的测试和文档。当前构建目标、服务命令与现场示例使用新名；
- [ ] 核查 `git grep -nE 'andromeda-(hardware|migration)|os/scripts|os-e2e'`：当前依赖、CI 调用、操作步骤与源码说明不引用退役组件。保留的引用应能逐条对应归档链接、v0.1 已有评审或事故记录、威胁模型和供应链历史，或 v0.2 方案中标明迁移前状态、路径对照和测试依据的段落。不能仅按所在文档目录豁免当前操作步骤；
- [ ] 链接检查在 CI 中运行且通过；
- [ ] 四份入口文档按新定位描述，“能用 / 不能用”的陈述与代码一致；
- [ ] 新 skill 的两个脚本在新仓库上运行无误；
- [ ] `supply-chain` job 的恢复已登记为 T17-4 的完成条件。

## 9. 未决问题

1. **`docs/reviews/` 是否也移入 legacy。** 本文留在原处：其中架构、安全、代码质量三篇评审的对象（控制面 crate）仍在主线，
   且 v0.2 文档与保留脚本的注释多处引用它们。代价是目录里混有已归档主题的评审（OS 镜像、E2E 流水线）。
2. **v0.1 威胁模型何时移入 legacy。** 本文交给威胁模型 v1 的工作在定稿时处理。
3. **`release-beta.yml` 在 T17-14 之前是否还要能发 beta。** 本文保留它（只剩 Linux 与 macOS 的 CLI），以便 M0–M4 期间仍可发 CLI 预览。
4. **占位命令的退出码 2 与 clap 的用法错误相同。** T10 已这样规定；若希望脚本能区分，需改 T10。
5. **PR-4 是否干脆不建 `andromeda-env` 种子**，而是把 `hardware probe` 也立即变成占位、整个 hardware crate 归档，由 T07-1 从零建 crate（只从 tag 里取 `read_trimmed` 与夹具模式）。好处是主线不带要被删的代码；代价是 M0 到 M1 之间没有任何探测命令，`platform` job 失去冒烟测试。本文取前者。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 | 本文目前按什么写 |
|---|---|---|---|
| 1 | 04 §2.1 | “这一步只移动和删除……单独一个 PR”改为“一组可单独回退的 PR，见 T18” | §4.2 的八个 PR |
| 2 | 04 §2.1 第 3 条 | 移入 legacy 的清单补上 `installable-preview`、`daily-driver-e2e`、`hyper-v-deployment`、`implementation-gap-review-2026-08-05` 四篇，并写明 `docs/reviews/` 留在原处 | §4.3 PR-1 |
| 3 | 01 §8 | “ed25519 签名与规范化 JSON 复用于能力包签名”补一句：两者已在 `andromeda-core`，hardware 的 `signing.rs` 随 HCM 归档 | §4.2 PR-4 第 4 步 |
| 4 | T10-9 | 范围收窄为“`task` 默认目标改为 socket；`hardware probe` 换成 `doctor --probe` 并变占位”。删除 hardware、migration 子命令与其余占位已在 T18 的 PR-4、PR-5 完成 | §4.6 |
| 5 | T07 §7（T07-1） | “其余随 T18 归档”改为：HCM 部分在 T18 的 PR-4 归档；探测部分整体作为 `andromeda-env` 的种子搬入，T07-1 再按 T07 §3 的去留表删掉 `HardwareReport`、设备清单与 macOS 探测（与 T10-9 同步） | §4.2 PR-4 |
| 6 | T04 §3 | 写明 PR-6 有意保留的运行时路径常量（`/run/andromeda-taskd/token` 等）由 T04-1 替换 | §4.2 PR-6 |
| 7 | 00 §10 | T17 在 M0 的“CI 卫生”与 T18 的 PR-2 有先后关系：`supply-chain` job 在 PR-2 移除、T17-4 恢复 | §4.2 PR-2 |
