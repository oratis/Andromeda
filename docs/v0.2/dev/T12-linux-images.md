# T12 · Linux 镜像（`images/linux`）

> 所属：技术模块。里程碑：M0 测量镜像，M1 `cli` 容器镜像，M3 `gui` 容器镜像与 VM 镜像，M5 发布。
> 先读：[00 共享约定](./00-conventions.md)（§2.2、§3、§4.2、§6）、[03 §2](../03-platforms-and-packaging.md)、
> [T04 §4.2、§4.3、§4.11](./T04-daemon.md)、[T06 §4.2、§4.4](./T06-executor.md)、[T11 §4.1、§4.2](./T11-lisa-integration.md)。
> 相关：[T08](./T08-harness-capability-store.md)（出厂层）、[T13](./T13-desktop-console.md)（`gui` 的软件包与 `desktop.toml`）、
> [T14](./T14-macos-app.md)（macOS guest）、[F06](./F06-audit-observability.md)、[F07](./F07-recovery-update.md)、[T17](./T17-tests-ci-release.md)（流水线与预算文件）。
>
> 陈述分级按 [00 §9.3](./00-conventions.md)：带路径的是**现状**；标“待核实”“目标值”的照字面理解；其余是**设计**。
> 除 §4.8 记录的一次本地构建实测外，本文没有镜像体积或启动时间的实测值，其余这类数字都是目标值。

T12-1 使用 `images/linux/build.sh --target measure-lisa --arch arm64`（或 `amd64`）。构建从上游正式标签源码安装，并校验 [LISA 与 Node 锁文件](../../../integrations/lisa/lisa.lock.toml)。此镜像仅供 M0 测量。

## 1. 目的与范围

本模块产出 Linux 版的全部镜像，它们共用同一份 rootfs 内容（[03 §2.1](../03-platforms-and-packaging.md)）：

| 产物 | 形态 | 里程碑 |
|---|---|---|
| `measure-lisa` | 只供 M0 测量：最小化 Debian + Node + 未改动的 LISA，没有 Andromeda | M0 |
| `andromeda:<版本>-cli` | OCI 镜像，amd64 + arm64 多架构清单 | M1 |
| `andromeda:<版本>-gui` | 同上，加显示栈与 Console | M3 |
| VM 镜像 `cli`、`gui` | raw、qcow2；直接引导用的内核 + initrd + rootfs（microVM 与 macOS guest 共用） | M3 |

本文负责：Containerfile 与构建脚本、软件包清单、账户与目录、卷的部署方式、入口与健康检查、多架构构建、
体积与层预算、VM 磁盘构建、VM 形态的 systemd 单元、首次启动、跨镜像升级时软件包的保留、SBOM 与许可义务、镜像级测试。

不负责：`andromeda-init` 与 `andromedad` 的行为（T04）；特权助手与沙箱（T06）；LISA 的版本固定、构建检查与启动参数（T11）；
`gui` 的具体软件包与 `desktop.toml` 的字段（T13）；流水线编排与预算文件的通用格式（T17）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T04 | `andromedad`、`andromeda-init`；部署配置格式（T04 §4.2）；就绪通知（T04 §4.3 第 14 步）；启动失败的退出码（F07 §3.5） |
| 依赖 | T06 | `andromeda-sandbox`；特权助手的启动序列、能力集与就绪通知（T06 §4.4.1、§4.4.2）；出网过滤调用 `/usr/sbin/nft`；`agent` 的 HOME 与 `[[apt]]` 的启动时应用（T06 §4.4.3） |
| 依赖 | T11 | `integrations/lisa/lisa.lock.toml`（LISA 与 Node 的固定值）；两阶段构建与 G-E1 检查（T11-2）；插件与垫片 |
| 依赖 | T02、T05、T08 | 装进 `/usr/lib/andromeda/` 的内置规则、内置服务商、出厂脚手架 |
| 依赖 | T10、T13、F06 | `completions`（T10-19）；`gui` 包清单、`shell/`、`desktop.toml`；`budgets.toml` 进镜像（F06 §3.10） |
| 被依赖 | T14 | macOS guest 用 `vm-gui` 的 arm64 直接引导产物 |
| 被依赖 | T15 | 复用 `stage-andromeda.sh` 的安装布局 |
| 被依赖 | T17 | 工作流调用 `build.sh` 与 `tests/images/*` |

## 3. 现状

| 现有内容 | 位置 | v0.2 的处理 |
|---|---|---|
| Fedora bootc 44 基座，23 个 `dnf install` 层（KDE、固件、办公、游戏等） | [`os/Containerfile`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/Containerfile) 39–316 行 | 随桌面路线归档（T18），一个包都不沿用 |
| Rust 构建阶段按 digest 固定（`rust:1.85-bookworm@sha256:…`） | 同上 15–21 行 | 做法沿用，换成 trixie 与 T17 更新后的版本 |
| `fedora-bootc:44` 刻意不按 digest 固定，注释记录了 pin 烂掉的事故（run 30702410393） | 同上 23–39 行；[`supply-chain.md`](../../development/supply-chain.md) | 教训沿用：**先有刷新自动化，再 pin**。Docker Hub 保留历史 digest，风险是“旧”而不是“失效” |
| `io.andromeda.platform.*` 标签与 `/usr/lib/andromeda/platform.json` | 同上 46–49、324–333 行 | 换成 OCI 标准标签与 `image.json`（§4.6） |
| `andromeda-taskd.service`：`DynamicUser`、`IPAddressDeny=any`、`ProtectSystem=strict` 等加固 | [`andromeda-taskd.service`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/files/usr/lib/systemd/system/andromeda-taskd.service) | VM 形态改造为 `andromedad.service`（§4.10） |
| `andromeda-ci-verify.service`：`ConditionKernelCommandLine=andromeda.ci=1`、`TimeoutStartSec=12min`、向串口输出 marker | `os/files/usr/lib/systemd/system/andromeda-ci-verify.service` | 模式沿用到 VM 验收（§6.3） |
| 层预算测试：dnf 层数下限 20、单层上限 2 GiB，目的是防 Anaconda 的 `/var/tmp` 溢出 | [`test-containerfile-layer-budget.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/test-containerfile-layer-budget.sh) | 约束对象不存在了；改写为体积与层数上限（§4.8） |
| 缓存按 ISO 周轮换，防止缓存冻结安全更新 | [`payload-cache-key.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/payload-cache-key.sh) | 思路沿用：apt 层缓存随 `DEBIAN_SNAPSHOT` 失效（§4.7） |
| KVM/TCG 门、OVMF pflash 接线、子进程回收；串口日志规范化；断言库 | [`lib/qemu.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/lib/qemu.sh)、[`lib/markers.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/lib/markers.sh)、[`lib/assert.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/lib/assert.sh) | T18 移到 `tests/lib/`；`qemu.sh` 增加 arm64 固件（§6.3） |
| 安装验收 VM 规格 4 vCPU / 8 GiB | [`test-install.sh`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/scripts/test-install.sh) 149–150 行 | 改为 2 vCPU / 6 GiB |

LISA 侧（只读核对了 LISA 仓库的这些文件，未运行）：

| 事实 | 出处 | 对本模块的含义 |
|---|---|---|
| 官方云镜像基于 `node:22-slim`，两阶段：构建阶段 `npm ci && npm run build`，运行阶段拷 `dist/`、`node_modules/`、`package.json`、`src/web/assets/`；入口 `serve --web --port $PORT --host 0.0.0.0`，首次启动执行 `birth` | `deploy/Dockerfile`、`deploy/entrypoint.sh` | 两阶段的做法由 T11 §4.2.1 沿用；本模块不在入口里 `birth`，监听与 edition 由 T11 定 |
| `engines.node >= 22.19.0`；`bin.lisa = dist/cli.js`；`optionalDependencies` 只有 `node-pty`；有一个 `postinstall` 脚本 | `package.json` | 运行阶段 `--omit=optional --ignore-scripts`（T11） |
| 解包 58.9 MB，其中 54.2 MB 是 web 资源；运行足迹实测表为 pending | `docs/FOOTPRINT.md`（LISA 自测，v0.24 之后） | 镜像里**不删** LISA 的文件（T11：精简只经上游 L6）；`measure-lisa` 就是为补这张表 |
| `src/` 中直接调用 `git`、`ps`、`bash`、`sh`、`npm`、`gh`，以及 macOS 专属的 `osascript` 等 | LISA `src/`（grep 结果） | `cli` 包清单里的 `git`、`procps`；`/usr/bin/npm` 必须存在（T11 的垫片会 `exec` 它） |

## 4. 设计

### 4.1 目录布局

```text
images/linux/
├── Containerfile                 # §4.2；构建上下文是仓库根
├── build.sh                      # buildx 包装（§4.7）
├── packages/
│   ├── cli.txt                   # 一行一个包，行尾注释写理由（内容即 §4.3 的表）
│   ├── gui.txt                   # 由 T13 维护
│   └── vm.txt                    # VM 层（§4.9）
├── config/
│   ├── andromedad.cli.toml       # T04 §4.2 的部署配置，profile = "cli"
│   ├── andromedad.gui.toml       # profile = "gui"
│   ├── andromedad.macos.toml     # profile = "gui"，host_channel.kind = "vsock"（§4.16）
│   ├── desktop.gui.toml          # T13 的 /etc/andromeda/desktop.toml；lisa_view 由构建填入
│   ├── desktop.macos.toml        # backend = "drm"、rfb = false
│   └── lisa.sh                   # /usr/bin/lisa：只有 --version 与 --help
├── scripts/
│   ├── read-lock.py              # 读 integrations/lisa/lisa.lock.toml，输出 build.sh 用的构建参数
│   ├── apt-sources.sh            # 在“快照源”与“滚动源”之间切换
│   ├── fetch-node.sh             # 下载 Node 官方构建并按固定校验和校验
│   ├── stage-andromeda.sh        # 按 00 §3.1 把二进制与数据文件放进 DESTDIR（T15 复用）
│   └── update-pins.sh            # 刷新 Node 版本与校验和、Debian 快照日期（T17 的 pins.yml 调用）
└── vm/
    ├── rootfs/                   # 只进 VM 形态的文件：systemd 单元、生成器、fstab、networkd、sshd、cloud-init
    ├── install-vm-layer.sh
    ├── repart.d/                 # systemd-repart 分区定义
    └── build-disk.sh             # rootfs tar → raw / qcow2 / 直接引导产物
```

仓库根加 `.dockerignore`，排除 `target/`、`output/`、`images/out/`、`.git/`、`docs/`。

**现状（T12-2）**：[`.dockerignore`](../../../.dockerignore) 写成白名单，只放进 Containerfile 读取的路径（工作区清单与 `rust-toolchain.toml`、`crates/`、
`integrations/lisa/`、`tests/mock-upstream/`、`tests/tools/`、`tests/injection/`、`tests/footprint/budgets.toml`、`images/linux/`、`LICENSE`），再排除任何层级的 `target/`、`node_modules/`。
上面列出的目录因此都不进上下文，本地的 `.claude/` 工作树也不会。BuildKit 优先读 Containerfile 旁边的 `Containerfile.dockerignore`，
T12-1 留下的那份（内容为 `**`，当时 `measure-lisa` 不读上下文）会让根目录的文件失效，已删除。

### 4.2 Containerfile（注释草图）

分层按变化频率排列：`os-cli`、`os-gui`（apt 包、账户、Node、LISA，每周随快照变化）不含任何 Andromeda 文件；
Andromeda 的全部文件先在 `payload-*` 里按 00 §3.1 布局暂存，最终目标只用一个 `COPY` 叠上去。
于是每次提交只重建最后一层，`os-gui` 的 apt 层不会被代码改动连带失效。`vm-*` 目标只用 `--output type=tar` 导出。

LISA 与 Node 的固定值只在 `integrations/lisa/lisa.lock.toml`（T11 §4.2.1）；`build.sh` 经 `read-lock.py` 把它们作为构建参数传入，
Containerfile 里这些参数没有默认值，漏传即失败。

```dockerfile
# syntax=docker/dockerfile:1.7
# images/linux/Containerfile —— 构建上下文为仓库根，经 images/linux/build.sh 调用。
#
# 固定策略（docs/development/supply-chain.md）：两个 FROM 按 digest 固定，由 Renovate 或 pins.yml 刷新，
# tests/ci/check-pin-freshness.sh 兜底。Docker Hub 保留历史 digest，不会重演 fedora-bootc 的
# “manifest unknown”；这里的风险是“旧”（漏掉安全更新），所以刷新自动化必须先于本文件生效。不要手改 digest。

ARG DEBIAN_SNAPSHOT=20261201T000000Z      # Tier B，scripts/update-pins.sh 每周推进
ARG NODE_VERSION                            # 以下七个来自 lisa.lock.toml（经 read-lock.py），无默认值
ARG NODE_SHA256_AMD64
ARG NODE_SHA256_ARM64
ARG LISA_REPO
ARG LISA_TAG                                # 例如 v0.34.0
ARG LISA_COMMIT
ARG LISA_VERSION                            # 去掉 v 的 tag，例如 0.34.0（Dockerfile 不做字符串裁剪）
ARG ANDROMEDA_VERSION=0.2.0-dev
ARG GIT_SHA=unknown
ARG BUILD_ID=unknown                        # build.sh 计算，见 §4.6
ARG SOURCE_DATE_EPOCH=0

FROM docker.io/library/debian:trixie-slim@sha256:<64hex> AS debian-base
ARG DEBIAN_SNAPSHOT
SHELL ["/bin/bash", "-o", "errexit", "-o", "nounset", "-o", "pipefail", "-c"]
ENV LANG=C.UTF-8
COPY --chmod=0755 images/linux/scripts/apt-sources.sh /usr/local/sbin/andromeda-apt-sources
# 构建期 apt 指向 snapshot.debian.org（http 即可，完整性由 Release 签名保证；快照的 Release
# 已过 Valid-Until，所以关闭该检查）。最终阶段换回滚动源。
RUN andromeda-apt-sources snapshot "${DEBIAN_SNAPSHOT}"

FROM docker.io/library/rust:1.100.1-trixie@sha256:<64hex> AS rust-builder
ARG TARGETARCH
RUN --mount=type=cache,id=andromeda-cargo-registry,target=/usr/local/cargo/registry \
    cargo install --locked cargo-auditable@0.7.8      # 在拷源码之前，代码改动不使它重装
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY integrations/lisa ./integrations/lisa          # workspace 成员（andromeda-lisa），且 CLI include_str! 其中的文件
COPY tests/mock-upstream ./tests/mock-upstream   # workspace 成员必须存在才能解析（T17）
COPY tests/tools ./tests/tools
COPY tests/injection ./tests/injection         # 同上（T17-10）
# 基础镜像只带 rust-toolchain.toml 指定的那个工具链；先断言二者一致，再用 RUSTUP_TOOLCHAIN 固定它，
# 免得 rustup 为文件里列的 clippy、rustfmt 组件联网下载。andromeda-init 在 workspace 里有这个二进制时才构建（T04-7）。
RUN --mount=type=cache,id=andromeda-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=andromeda-target-${TARGETARCH},target=/src/target,sharing=locked \
    channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) \
 && test "$channel" = "$RUST_VERSION" && export RUSTUP_TOOLCHAIN="$channel" \
 && bins=(andromeda andromedad andromeda-sandbox) \
 && metadata=$(cargo metadata --no-deps --format-version 1 --locked) \
 && if grep -q '"kind":\["bin"\],"crate_types":\["bin"\],"name":"andromeda-init"' <<<"$metadata"; then \
      bins+=(andromeda-init); fi \
 && cargo auditable build --release --locked "${bins[@]/#/--bin=}" \
 && install -d -m 0755 /out \
 && for bin in "${bins[@]}"; do install -m 0755 "target/release/$bin" /out/; done   # 平铺，即 stage-andromeda.sh 的 --stage

FROM debian-base AS node
ARG NODE_VERSION NODE_SHA256_AMD64 NODE_SHA256_ARM64 TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils git \
 && rm -rf /var/lib/apt/lists/*
# 只信任 lock 里固定的校验和；不在构建时信任在线的 SHASUMS256.txt。只在构建时用的脚本经绑定挂载读入，不留层
RUN --mount=type=bind,source=images/linux/scripts/fetch-node.sh,target=/tmp/fetch-node.sh \
    sh /tmp/fetch-node.sh "${NODE_VERSION}" "${TARGETARCH}" \
      "${NODE_SHA256_AMD64}" "${NODE_SHA256_ARM64}" /opt/node   # 内含 node --version 校验

FROM node AS lisa                           # T11 §4.2.1：装 npm 发布包，不从源码构建
WORKDIR /opt/lisa
COPY integrations/lisa/runtime/package.json integrations/lisa/runtime/package-lock.json ./
COPY images/linux/lisa-prune.txt /tmp/lisa-prune.txt
RUN npm ci --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund --cache /tmp/npm-cache \
 && …按 lisa-prune.txt 删除… \
 && …从 npm 的内容寻址缓存按锁文件的 integrity 取出发布 tarball，放到 /pristine/lisa.tgz…   # 留在本阶段，供 verify-lisa.py

FROM debian-base AS os-cli
RUN --mount=type=bind,source=images/linux/packages/cli.txt,target=/tmp/cli.txt \
    apt-get update \
 && sed -e 's/#.*//' -e '/^[[:space:]]*$/d' /tmp/cli.txt | xargs apt-get install -y --no-install-recommends \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
# 账户：00 §2.2。数值可经构建参数改，代码只按名称查。三个账户都没有口令（useradd 建成锁定状态）。
# HOME：andromeda 为 /nonexistent，lisa 为 $LISA_HOME/.home，agent 为 ${agent_home}（T06 §10 #6）
ARG UID_ANDROMEDA=950 UID_LISA=951 GID_OPERATORS=952 GID_WS=953 UID_AGENT=1000
RUN groupadd --system --gid "${UID_ANDROMEDA}" andromeda \
 && groupadd --system --gid "${UID_LISA}" lisa \
 && groupadd --system --gid "${GID_OPERATORS}" andromeda-operators \
 && groupadd --system --gid "${GID_WS}" andromeda-ws \
 && groupadd --gid "${UID_AGENT}" agent \
 && useradd --system --no-log-init --uid "${UID_ANDROMEDA}" --gid andromeda --groups lisa,andromeda-ws \
      --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin andromeda \
 && useradd --system --no-log-init --uid "${UID_LISA}" --gid lisa --groups andromeda-ws \
      --home-dir /var/lib/andromeda/lisa/.home --no-create-home --shell /usr/sbin/nologin lisa \
 && useradd --no-log-init --uid "${UID_AGENT}" --gid agent --groups andromeda-ws \
      --home-dir /workspace/.home --no-create-home --shell /bin/bash agent \
 && install -d -m 0755 -o root -g root /usr/lib/andromeda \
 && install -d -m 0750 -o root -g andromeda /etc/andromeda \
 && install -d -m 0755 -o andromeda -g andromeda /var/lib/andromeda \
 && install -d -m 2775 -o agent -g andromeda-ws /workspace
# 两个挂载点在镜像里是空目录：镜像不向状态卷写任何东西（00 §3.3）
ARG LISA_VERSION                            # 在 apt 层之后声明，LISA 升级不连带 apt 层失效
COPY --from=node /opt/node /usr/lib/andromeda/node
COPY --from=lisa /opt/lisa /usr/lib/andromeda/lisa
COPY --chmod=0755 images/linux/config/lisa.sh /usr/bin/lisa
RUN test "$(/usr/lib/andromeda/node/bin/node -p 'require("/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/package.json").version')" = "$LISA_VERSION" \
 && python3 /tmp/verify-lisa.py /usr/lib/andromeda/lisa …/package-lock.json /tmp/pristine/lisa.tgz /tmp/lisa-prune.txt \   # G-E1
 && ln -s /usr/lib/andromeda/node/bin/node /usr/bin/node \
 && ln -s /usr/lib/andromeda/node/bin/npm  /usr/bin/npm \
 && ln -s /usr/lib/andromeda/node/bin/npx  /usr/bin/npx

FROM os-cli AS os-gui
COPY images/linux/packages/gui.txt /tmp/pkgs
RUN apt-get update \
 && sed -e 's/#.*//' -e '/^[[:space:]]*$/d' /tmp/pkgs | xargs apt-get install -y --no-install-recommends \
 && apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/pkgs

FROM debian-base AS payload-cli
ARG ANDROMEDA_VERSION GIT_SHA BUILD_ID SOURCE_DATE_EPOCH DEBIAN_SNAPSHOT NODE_VERSION LISA_TAG TARGETARCH
COPY --from=rust-builder /out/ /stage/
# 经 .dockerignore 过滤的上下文整体只读挂到 /src，即 --src 是仓库根，数据文件按仓库内的相对路径读取（源位置见 §4.4 的表与 §10 第 2 条）。
# --strict：缺任何一个二进制、子命令或数据文件都让构建失败，由脚本按名报告
RUN --mount=type=bind,target=/src \
    sh /src/images/linux/scripts/stage-andromeda.sh --profile cli --arch "${TARGETARCH}" \
      --stage /stage --src /src --dest /out --strict

FROM payload-cli AS payload-gui
RUN --mount=type=bind,target=/src \
    sh /src/images/linux/scripts/stage-andromeda.sh --profile gui --arch "${TARGETARCH}" \
      --stage /stage --src /src --dest /out

FROM os-cli AS cli
ARG ANDROMEDA_VERSION GIT_SHA BUILD_ID DEBIAN_SNAPSHOT NODE_VERSION LISA_TAG
COPY --from=payload-cli /out/ /
# payload 阶段没有账户，配置目录的属组在这里补上（00 §3.1：0750 root:andromeda）
RUN chown root:andromeda /etc/andromeda && chmod 0750 /etc/andromeda \
 && /usr/bin/andromedad --check --config /etc/andromeda/andromedad.toml \
 && andromeda-apt-sources rolling && rm /usr/local/sbin/andromeda-apt-sources
LABEL org.opencontainers.image.title="Andromeda (cli)" \
      org.opencontainers.image.version="${ANDROMEDA_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.source="https://github.com/oratis/Andromeda" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.base.name="docker.io/library/debian:trixie-slim" \
      io.andromeda.profile="cli" io.andromeda.build-id="${BUILD_ID}" \
      io.andromeda.debian-snapshot="${DEBIAN_SNAPSHOT}" io.andromeda.node-version="${NODE_VERSION}" \
      io.andromeda.lisa-version="${LISA_TAG}" \
      io.andromeda.state-volume="/var/lib/andromeda" io.andromeda.workspace-volume="/workspace"
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["/usr/bin/andromeda", "--quiet", "whoami"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/andromeda-init"]

FROM os-gui AS gui
# 与 cli 相同，只是 COPY --from=payload-gui，io.andromeda.profile="gui"

FROM os-cli AS vm-cli
COPY images/linux/packages/vm.txt images/linux/vm/install-vm-layer.sh /tmp/
RUN /tmp/install-vm-layer.sh /tmp/vm.txt     # 内核、systemd、sshd、cloud-init；删 host key；清空 machine-id
COPY --from=payload-cli /out/ /
COPY images/linux/vm/rootfs/ /
RUN systemctl enable andromeda-state-setup.service andromeda-prepare.service workspace.mount \
      andromeda-apt-apply.service andromeda-sandbox-spawner.service andromedad.service \
      andromeda-ssh-hostkeys.service andromeda-ci-verify.service systemd-networkd.service \
      systemd-resolved.service systemd-timesyncd.service ssh.service \
 && andromeda-apt-sources rolling && rm /usr/local/sbin/andromeda-apt-sources

FROM os-gui AS vm-gui
# 与 vm-cli 相同，只是 COPY --from=payload-gui；另外 usermod -aG video,input agent（T13 §4.4，DRM 后端）

# M0 测量用的最小基座（T12-1）：只有 ca-certificates、lisa 账户、Node 与 LISA。不基于 os-cli，
# 让 budgets.toml 里的 M0 校准值在 os-cli 加包之后仍可比
FROM debian-base AS measure-base
FROM measure-base AS measure-lisa
USER lisa
ENV HOME=/var/lib/lisa LISA_HOME=/var/lib/lisa NODE_ENV=production
ENTRYPOINT ["/usr/lib/andromeda/node/bin/node", "--max-old-space-size=256", "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js"]
CMD ["serve", "--web", "--host", "127.0.0.1", "--port", "5757", "--no-idle"]   # 与 T11 §4.2.2 的参数一致
```

**现状（T11-2 之后，协调方 2026-12-13 指派给 Track B）**：镜像改为安装 [`integrations/lisa/runtime/`](../../../integrations/lisa/runtime/package.json)：`lisa` 阶段对它 `npm ci --omit=dev --omit=optional --ignore-scripts`，装到 `/usr/lib/andromeda/lisa`，LISA 在 `node_modules/@oratis/lisa`，正是 `launch.rs` 的 `lisa_package` 读的位置（此前的 `lisa/<版本>` 布局让启动第 13 步的预检 P1 读不到 `package.json`，`lisa` 从未启动，#391 的 footprint 因此缺 `harness` 组）。
不再从源码构建，`lisa-build` 阶段与它的 `git` 依赖去掉；`LISA_REPO`、`LISA_COMMIT` 只作记录。
- **裁剪**：[`lisa-prune.txt`](../../../images/linux/lisa-prune.txt) 删除 `packaging/`（macOS 专用的 Swift 源码，`dist/` 不加载）和 Web 房间的六首背景音乐（约 20 MiB，`manifest.json` 与 `CREDITS.md` 保留）。`dist/sandbox/macos.js` 被 `sandbox.js` 等静态导入，不能删。删除后 Web 界面是否正常由 T11-1 确认。
- **校验**（G-E1，`os-cli` 层）：[`verify-lisa.py`](../../../images/linux/scripts/verify-lisa.py) 核对三件事：装出的包正好是锁文件里非开发、非可选的各项（路径与版本，不多不少）；发布 tarball 的 sha512 等于锁文件对 `@oratis/lisa` 的 integrity（从 npm 的内容寻址缓存取出，不再下载）；LISA 包与 tarball 逐文件一致，只少裁剪清单所列，清单每一行都必须匹配到东西。锁文件用仓库里的那份（bind 挂载），不读装进镜像的副本。之后加载一次 LISA（`dist/cli.js --version` 必须等于 `LISA_VERSION`），裁剪删坏了 LISA 时构建失败。
- **回归检查**（`tests/ci/test_linux_image.py` 的 `LisaInstallTests`）：从 `launch.rs` 的 `lisa_package` 读出路径，断言 Containerfile、`/usr/bin/lisa` 与启动测试都用 `/usr/lib/andromeda/` 加这个路径，哪里都不再有 `lisa/current`；`lisa` 阶段只有 `npm ci`，带 `--omit=dev --omit=optional --ignore-scripts`，不用 `git`。
- 本地按镜像的命令装过一遍（2026-12-13，Node 26 / npm 11，只下载锁文件固定的 tarball）：锁文件没被改写，`verify-lisa.py` 通过，裁剪后 `dist/cli.js --version` 输出 `0.34.0`，LISA 包从约 86 MiB 降到 66 MiB。

**现状（T12-2）**：[`Containerfile`](../../../images/linux/Containerfile) 已有 `debian-base`、`rust-builder`、`node`、`lisa`（#413 起不再有 `lisa-build`）、
`measure-base`、`measure-lisa`、`os-cli`、`payload-cli`、`cli`。与上面草图的出入：

- 不写 `# syntax=` 指令：它会让 BuildKit 拉取一个未按 digest 固定的前端镜像；所用的 `RUN --mount`、`COPY --chmod` 内置前端都支持。
- [`apt-sources.sh`](../../../images/linux/scripts/apt-sources.sh) 两种模式都写基础镜像自带的 deb822 文件 `debian.sources`，套件同为
  `trixie`、`trixie-updates`、`trixie-security`：快照模式对应 `snapshot.debian.org/archive/debian/<时间>` 与 `archive/debian-security/<时间>`，
  并写 `Acquire::Retries "3"`（§4.14）；滚动模式还原为 `deb.debian.org/debian` 与 `deb.debian.org/debian-security`（Debian 默认值，即 security 源的 CDN 名）。
- `rust-builder`：`cargo-auditable` 在拷源码之前安装（0.7.8），代码改动不会使它重装；按上面草图拷入 `integrations/lisa`；
  二进制平铺在 `/out/`，由 `payload-cli` 交给 `stage-andromeda.sh --stage`。
- [`fetch-node.sh`](../../../images/linux/scripts/fetch-node.sh) 解包时用 `--no-same-owner` 并去掉组与其他用户的写权限：官方 tarball 记录的是构建机的 UID，
  在本镜像里 UID 1000 是 `agent`，原样保留会让 `agent` 能改写 root 与 `lisa` 运行的 Node。
- `measure-lisa` 基于 `measure-base`（即 T12-1 的最小 `os-cli`，内容未变），不基于完整的 `os-cli`，理由见草图注释。

`/usr/bin/lisa`（[`config/lisa.sh`](../../../images/linux/config/lisa.sh)）只回答 `lisa --version` 与 `lisa --help`（及 `-v`、`-h`，恰好一个参数），路径写死，不依赖 `PATH`；
其余参数，以及不带参数，都说明原因、给出能用的命令，退出 2，什么都不启动。

它早先把所有参数原样交给 LISA。那样 `docker exec -it <容器> lisa` 会以调用者（通常是 root）的身份、用调用者自己的 `LISA_HOME` 另起一个 LISA：没有网关令牌，所以向人要真实的 key 并写进自己的 `config.env`；
没有接入 `gate`，所以工具调用不经策略门；命令直接以调用者的身份运行，不经执行器。机器上的 LISA 只由 `andromedad` 启动和监督（T11 §4.2.2，直接运行 `node … cli.js`，不经这个脚本），构建中的版本检查也直接运行 `cli.js`，所以没有内部流程依赖它。
与 LISA 对话用 `andromeda chat`（T10 §4.6.12）。不要为了交互式终端放开这个脚本：缺的是只有 `andromedad` 能给的环境（网关令牌、钩子、沙箱垫片），加一个参数给不了。

测试：[`tests/lisa_wrapper.rs`](../../../crates/andromeda-cli/tests/lisa_wrapper.rs) 运行镜像里的这份脚本，把库目录换成替身：十四种参数都不启动 LISA、不写调用者的家目录；四个允许的参数原样且单独传给 `cli.js`；路径等于 `andromeda_lisa::launch` 的；说明里提到的每条命令 CLI 都有。

### 4.3 `cli` 软件包清单

基础来自 `debian:trixie-slim`（Debian 13）。下表即 `packages/cli.txt` 的内容；标“待核实”的在 trixie 中的名称或拆分需按当时的包索引确认。

| 包 | 理由 |
|---|---|
| `ca-certificates` | 网关对外 TLS 使用系统信任根（00 §8）；git、npm、apt 的 HTTPS |
| `git` | LISA 直接调用 `git`（SOUL 带 git 历史）；agent 克隆仓库；T11 的 `git` 垫片 `exec /usr/bin/git` |
| `openssh-client` | git 的 ssh 远端 |
| `curl` | agent 最常用的网络工具；排查 |
| `procps` | LISA 调用 `ps`（`src/integrations/dispatch-ledger.ts`）；排查 |
| `nftables` | 特权助手的出网过滤调用 `/usr/sbin/nft`（T06 §4.9） |
| `xz-utils`、`unzip` | agent 解压常见归档 |
| `less` | 操作员在容器里翻看日志 |
| `python3`、`python3-venv` | node-gyp 需要 Python；agent 常用；venv 让 agent 不需要 root 就能装 Python 包 |
| `gcc`、`g++`、`make`、`libc6-dev` | npm 原生模块与 Python sdist 的编译。体积影响最大的一组，M0 实测后决定是否保留（§9 问题 1） |
| `pkgconf`（trixie 的 `pkg-config` 1.8.1-4 只是依赖它的过渡包；它提供 `/usr/bin/pkg-config`） | 原生模块查找系统库 |

**现状（T12-3）**：表中各包名已按快照 `20261201T000000Z` 的 trixie 索引核对存在，[`packages/cli.txt`](../../../images/linux/packages/cli.txt) 即此表；
`tests/ci/test_linux_image.py` 检查每个包都带理由注释、没有重复、不含下段明确不装的包。

明确不装：`sudo`（`agent` 没有 sudo，00 §2.2；测试断言 `command -v sudo` 失败）；`bubblewrap`（T11：以免与 `bwrap` 垫片混淆）；
`openssh-server` 与 `systemd`（只在 VM 层）；任何显示相关的包（G-F1）。

### 4.4 账户、目录与只读文件

账户见 §4.2 的 `os-cli` 阶段，逐项对应 00 §2.2：`andromeda`（950，附加组 `lisa`、`andromeda-ws`）、`lisa`（951，附加组 `andromeda-ws`）、
`agent`（1000，附加组 `andromeda-ws`，shell `/bin/bash`，HOME `/workspace/.home`，按 T06 的 `${agent_home}`）、组 `andromeda-operators`（952）、
`andromeda-ws`（953）。各用户的主组与用户同名同号。VM 的 `gui` 形态另给 `agent` 加 `video`、`input`（T13）。

`stage-andromeda.sh` 产出的只读部分，属主一律 `root:root`：

| 路径 | 模式 | 来源 |
|---|---|---|
| `/usr/bin/andromeda`、`andromedad`、`andromeda-init`、`andromeda-sandbox` | 0755 | `rust-builder` |
| `/usr/lib/andromeda/policy/builtin.toml` | 0644 | T02（Linux 版） |
| `/usr/lib/andromeda/providers/builtin.toml` | 0644 | T05 |
| `/usr/lib/andromeda/defaults/harness/**` | 目录 0755，文件 0644，可执行内容 0755 | T08-1；含 T02 的五个出厂策略文件 |
| `/usr/lib/andromeda/defaults/lisa-plugin/**` | 同上 | `integrations/lisa/plugin/`（T11 §4.1） |
| `/usr/lib/andromeda/defaults/lisa-plugin/system-skills/andromeda-*/**` | 同上 | `integrations/lisa/skills/`（T11 §4.4.5）。二进制按同一份文件把它们写进 `LISA_HOME`（P3），漂移扫描（T08-13）只把这里有的 `skills/andromeda-*` 算作出厂内容；少了它，扫描会删掉 P3 刚写的系统技能。只收 `andromeda-*` 目录，别的名字中止暂存 |
| `/usr/lib/andromeda/lisa-shim/bin/{bwrap,git,gh,npm,npx,pnpm,yarn}` | 0755 | 按 T11 §4.8.1 生成：`#!/bin/sh` + `exec /usr/bin/andromeda lisa-shim <名> -- "$@"` |
| `/usr/lib/andromeda/node/`、`/usr/lib/andromeda/lisa/`（`runtime/` 的 `npm ci` 结果，LISA 在 `node_modules/@oratis/lisa`） | 目录 0755，文件保持上游模式 | §4.2 |
| `/usr/lib/andromeda/image.json` | 0644 | §4.6 |
| `/usr/lib/andromeda/footprint/budgets.toml` | 0644 | `tests/footprint/budgets.toml` 原样复制（F06 §3.10） |
| `/etc/andromeda/andromedad.toml` | 0644 | `config/andromedad.<profile>.toml`；T04 要求属主 root 且组与其他用户不可写 |
| `/etc/andromeda/desktop.toml`（仅 `gui`） | 0644 | `config/desktop.gui.toml`；`lisa_view` 取 `lisa.lock.toml` 的 `[capabilities] desktop_view`（T11、T13） |
| `/etc/fonts/conf.d/60-andromeda-cjk.conf`（仅 `gui`） | 0644 | T13 |
| `/usr/share/doc/andromeda/LICENSE`、`third-party/**` | 0644 | §4.13 |
| `/etc/ld.so.preload`（空） | 0644 | `os-cli` 阶段建账户的那一层。ld.so 为每个程序读它；apt 通道的只读锚点只绑定已存在的路径（T06 §4.4.3，T06-18），所以镜像自带一个空的，从第一次运行起就被绑定。2026-12-06 对同一基础镜像加 `cli.txt` 的包核对过：锚点（`/etc/apt`、`/etc/pam.d`、`/usr/sbin/policy-rc.d`）里没有符号链接，也没有硬链接 |
| 各 shell 的补全文件 | 0644 | `andromeda completions bash|zsh|fish`（T10-19）：`/usr/share/bash-completion/completions/andromeda`、`/usr/share/zsh/vendor-completions/_andromeda`、`/usr/share/fish/vendor_completions.d/andromeda.fish`（Debian 的目录），由 `stage-andromeda.sh` 生成 |

`/usr/lib/andromeda/**` 整体属于 Ring 0（T08 §4.2），Node 与 LISA 的升级只能换镜像，与 03 §2.5 一致。
内置 Node 的全局配置 `/usr/lib/andromeda/node/etc/npmrc`（来自 `config/npmrc`）把全局前缀设为 `${HOME}/.npm-global`，
所以 `agent` 的 `npm i -g` 落在 `${agent_home}/.npm-global`，不再去写只读的 `/usr/lib/andromeda/node`（#167 review：此前没有任何地方设置前缀，
`npm i -g` 以 `EACCES` 失败）。agent 的用户级 npm、pip、cargo 安装都落在 `${agent_home}` 下（T06 §4.2 的 `package-install` 档位、§4.12.4 的 `PATH`）。v0.2 的 `cli` 镜像只带 npm（随 Node）；pip 与 cargo 不在镜像里，用前先经一次 apt 变更装上 `python3-pip` 或 `cargo`，在那之前写了它们的变更在校验时以 `manager_unavailable` 拒绝（T08 §4.7 V11，协调方 2026-12-06）。
Debian 的 `/etc/profile` 会为非 root 的登录 shell 重置 `PATH`，而复合命令以 `bash -lc` 运行（T11 §4.8.1）；
`/etc/profile.d/andromeda-user-bin.sh`（来自 `config/andromeda-user-bin.sh`）把 `~/.local/bin`、`~/.npm-global/bin`、`~/.cargo/bin`
按 T06 最小环境的顺序放回 `PATH` 前面。两者由 `test_linux_image.py` 检查：安装位置、前缀，以及以非 root 身份执行片段后的 `PATH` 与执行器的一致。

**现状（T12-3）**：[`stage-andromeda.sh`](../../../images/linux/scripts/stage-andromeda.sh) 的参数为
`--profile cli --arch amd64|arm64 --stage <二进制目录> --src <仓库根> --dest <DESTDIR> [--form container|vm] [--strict]`：
`--stage` 是平铺的二进制目录（T15 可直接传 `target/release`），`--src` 是仓库根（或保留相对路径的副本），数据文件按仓库内路径读取，
不再像 §4.2 早先的草图那样逐个 `COPY` 到 `/src/<名>`。`image.json` 的字段取自环境变量 `ANDROMEDA_VERSION`、`GIT_SHA`、`BUILD_ID`、`SOURCE_DATE_EPOCH`
（必需）与 `DEBIAN_SNAPSHOT`、`NODE_VERSION`、`LISA_TAG`（没有则写 `null`），值都先按格式校验。所有路径由脚本开头的前缀块（`/usr`、`/etc`）拼出，
与 `andromeda_core::Paths` 的 Linux 布局一致，T15 只需改这一处。与上表的出入：

- 另装 `/usr/lib/andromeda/sandbox/profiles/*.toml`（0644，来自 `crates/andromeda-executor/profiles/`，T06 §4.2；00 §3.1 已登记该目录）。
- `/etc/andromeda` 为 `0750 root:andromeda`（00 §3.1、T06 §10 第 9 条），不是 §4.2 早先草图的 `0755 root:root`；payload 阶段没有账户，属组由 `cli` 的最后一个 `RUN` 设置。
- 账户的 HOME 按 00 §2.2：`andromeda` 为 `/nonexistent`，`lisa` 为 `$LISA_HOME/.home`（早先草图分别写成状态卷根与 `LISA_HOME`）；三个账户都以 `--no-log-init` 建、口令锁定。镜像不建 `agent` 的家目录 `/workspace/.home`（它在工作区卷里，构建时不存在）：由 `andromeda-init` 第 3 步建（T04 §4.11，发布项 57）。
- 垫片由脚本按 T11 §4.8.1 生成，名单（`bwrap git gh npm npx pnpm yarn`）写在脚本里：`integrations/lisa/` 还没有单独的名单文件。
- 缺少的部分按名报告；带 `--strict` 时以 1 退出，`cli` 镜像的构建带着它（见 §7 后的说明）。脚本也运行暂存的 `andromeda`，探测它有没有 `lisa-shim` 与 `completions` 子命令。
- `/usr/bin/lisa` 的源文件 [`config/lisa.sh`](../../../images/linux/config/lisa.sh) 按 §4.2 写死 Linux 路径，因此与 Containerfile 一样列入 `tests/ci/check_layout_paths.py` 的豁免。
- 部署配置 [`config/andromedad.cli.toml`](../../../images/linux/config/andromedad.cli.toml) 不写任何路径键，路径全部取平台布局；构建中的 `andromedad --check` 对它报告“配置有效、状态卷没有 `kernel/`，首次启动时初始化”并以 0 退出。

运行时目录不由镜像创建：容器里 `/run/andromeda` 由 `andromeda-init` 建（T04 §4.11 第 3 步），`/run/andromeda-sandbox` 由特权助手建（T06 §4.4.1），
`/run/andromeda-desktop` 由 `andromeda-init` 建（T13 §10 第 1 条）；VM 里前一个与第三个由 `andromeda-prepare.service` 建（§4.10）。

### 4.5 卷：状态卷与工作区

规范路径是 `/workspace`（T02 的别名表与 T06 的路径变量都以它为准）。00 §3.3 要求工作区“同时出现在” `$ANDROMEDA_HOME/workspace`：

| 场景 | `/workspace` | `$ANDROMEDA_HOME/workspace` | 谁来建 |
|---|---|---|---|
| 容器，挂了两个卷（推荐） | 独立卷的挂载点（真实目录） | 指向 `/workspace` 的符号链接 | `andromeda-init` |
| 容器，只挂了状态卷 | 指向 `$ANDROMEDA_HOME/workspace` 的符号链接（init 删掉镜像里的空目录后建） | 状态卷里的真实目录 | `andromeda-init` |
| 容器，一个卷都没挂 | 同上；状态随容器删除而丢失 | 同上 | `andromeda-init`，姿态报告给出警告 |
| VM（含 macOS guest） | 对 `$ANDROMEDA_HOME/workspace` 的绑定挂载（`workspace.mount`） | 状态盘里的真实目录 | `andromeda-prepare.service` |

推荐两个卷：工作区是用户数据、体积不可预期，可以用不同的存储类与配额；`state export` 默认不含工作区（T10 §4.6.9）；
真实目录下 `realpath` 仍是 `/workspace`，LISA 与工具看到的路径与策略的规范路径一致。`agent` 的 HOME 在工作区内，随之保留。

卷根本身的处理（00 与 T04 尚未规定，列入 §10）：卷根为空且属主不对（典型：新建的 bind mount 属于 root）时，init 把
`/var/lib/andromeda` 改为 `0755 andromeda:andromeda`、`/workspace` 改为 `2775 agent:andromeda-ws`；非空且属主不对时拒绝启动并说明修复方法。
镜像不声明 `VOLUME`：编排平台不认它，Docker 又会因此悄悄建匿名卷。

### 4.6 入口、健康检查、标签与运行参数

- **入口**：`ENTRYPOINT ["/usr/bin/andromeda-init"]`，无 `CMD`。镜像以 root 启动，`andromeda-init` 自己降权启动 `andromedad`（T04 §4.11）。
- **停止**：`andromeda-init` 收到 TERM 后最多等 30 秒，所以要求 `docker run --stop-timeout 45`、Kubernetes `terminationGracePeriodSeconds: 45`（F07 的运行手册同此）。
- **健康检查**：`andromeda --quiet whoami`，只证明控制接口在服务。不用 `doctor`：它会探测服务商，产生出网与花费；也不把紧急停止当成不健康，
  否则编排平台会反复重启一个被操作员有意停下的系统（停止状态跨重启保持，T04 §4.9）。OCI 格式的镜像配置是否保留 `HEALTHCHECK`
  取决于构建工具与媒体类型（**待核实**；T12-3 实测 `buildx --load` 产出的 Docker 媒体类型镜像保留了它，OCI 媒体类型仍未核实）；Kubernetes 本来就不读它，用下文的探针。
- **不 `EXPOSE` 任何端口**：00 §4.2 的 TCP 监听全部在回环上，远程查看经端口转发或隧道（T13），与 LISA 对话经 `andromeda chat pipe`（T10 §4.6.12）。
- **`image.json`**（F06 的 `image` 字段与 F07 §4.4 的镜像变化判定读它；姿态由 T07 探测，不读它）。`build_id` = sha256（`GIT_SHA`、
  全部固定值、profile、arch）的前 16 位十六进制，输入相同即相同：

```json
{"schema":1,"version":"0.2.0","commit":"<git sha>","build_id":"<16 hex>","profile":"cli","arch":"amd64",
 "form":"container","debian_snapshot":"20261201T000000Z","node_version":"24.x.y","lisa_tag":"v0.34.0",
 "built_at":"<由 SOURCE_DATE_EPOCH 得出>"}
```

推荐的运行参数（已写进[安装与首次使用](../../development/install-and-first-use.md)）：

```sh
docker volume create andromeda-state && docker volume create andromeda-ws
docker run -d --name andromeda --cpus 2 --memory 6g --memory-swap 6g --stop-timeout 45 \
  --tmpfs /run:rw,nosuid,nodev,mode=0755,size=16m \
  -v andromeda-state:/var/lib/andromeda -v andromeda-ws:/workspace \
  ghcr.io/oratis/andromeda:0.2.0-cli
# 可选 --cap-add NET_ADMIN：特权助手据此装载出网过滤（T06 §4.9.4）；不加则姿态如实报告为协作式
docker exec -it andromeda andromeda setup
```

不要把 `/tmp` 挂成 tmpfs：tmpfs 计入容器的内存限额，agent 往 `/tmp` 写大文件会直接触发 OOM。

Kubernetes 的要点：`terminationGracePeriodSeconds: 45`；`runAsUser: 0`（`andromeda-init` 必须是 root）；
**不要设 `fsGroup`**（它会递归改写状态卷的属主，破坏 `kernel/` 的 0700）；`readOnlyRootFilesystem: false`（§4.12 的 apt 包在启动时装进根文件系统）；
`allowPrivilegeEscalation: false` 可以用（no_new_privs 不妨碍 root 向下降权，与 T06 是否冲突待核实），但设了它时 `kubectl exec` 进来的进程也带 `no_new_privs`，从那里来的批准一律被来源检查拒绝（F04 §6.2.2 第 4 条 (a)）；存活探针 `exec: ["/usr/bin/andromeda", "--quiet", "whoami"]`；镜像按 digest 引用。

### 4.7 多架构构建

| 做法 | 评价 |
|---|---|
| **每个架构在原生 runner 上构建单架构镜像，按 digest 推送，再合并成多架构清单** | **采用**。Rust 编译与 apt 都是原生速度；两个架构互不阻塞 |
| 在 amd64 上用 QEMU 用户态模拟构建 arm64 | 不采用：`cargo build` 与 LISA 的 `npm run build` 在模拟下慢一个数量级以上，超时预算不可控 |
| Rust 交叉编译（`FROM --platform=$BUILDPLATFORM`）+ 模拟器只跑 apt 与 npm | 退路：arm64 托管 runner 不可用时启用 |

GitHub 托管的 `ubuntu-24.04-arm` runner 对本仓库是否可用、是否计费，**待核实**（T17 §9）。
可用性已有一次证据：`m0-footprint.yml` 在该 runner 上跑过 arm64 测量（`budgets.toml` 里 `source = "hosted"` 的 arm64 校准记录）；费用仍待核实。
`images.yml`（T17-5）因此按原生 runner 构建两个架构，没有启用交叉编译退路。

```text
images/linux/build.sh --target cli|gui|vm-cli|vm-gui|measure-lisa --arch amd64|arm64
                      [--output load | oci:<file> | tar:<file> | push-digest:<repo>]
                      [--cache registry | local:<dir> | none]
```

`build.sh` 负责：从 `cargo metadata` 取 `ANDROMEDA_VERSION`；`GIT_SHA`；`SOURCE_DATE_EPOCH` 取最后一次提交时间；运行 `read-lock.py`
取得 Node 与 LISA 的七个参数；计算 `BUILD_ID`；调用 `docker buildx build --platform linux/<arch> --build-arg …`；`push-digest`
时打印推送后的 digest。合并：`docker buildx imagetools create -t ghcr.io/oratis/andromeda:<tag>-cli <amd64 digest> <arm64 digest>`。

**现状（T12-2）**：[`build.sh`](../../../images/linux/build.sh) 支持 `--target cli|measure-lisa`、`--arch`、`--tag`（默认 `andromeda:<target>-<arch>`）、
`--output load|oci:<file>|tar:<file>`、`--dry-run`（逐行打印将要执行的命令，供测试用）与 `-- <buildx 参数>`；`push-digest` 与 `--cache` 见下文 T12-4。
与上文的出入：`ANDROMEDA_VERSION` 用 `python3` 的 `tomllib` 读根 `Cargo.toml` 的 `[workspace.package] version`（每个 crate 都继承它，
即 `cargo metadata` 会报告的值），构建机因此不需要 Rust 工具链；工作树有未提交的改动时 `GIT_SHA` 带 `-dirty` 后缀，
`git diff HEAD` 的哈希也计入 `BUILD_ID`，避免同一提交、不同内容得到相同的 id。`BUILD_ID` 的输入是：提交、上述差异哈希、profile（即目标名）、架构、
`read-lock.py` 输出的七个参数、Containerfile 里带 digest 的 `FROM` 行与 `ARG DEBIAN_SNAPSHOT=` 行。`read-lock.py` 需要 Python ≥ 3.11，
`python3` 更旧时用 `PYTHON` 环境变量指定解释器。

**缓存与安全更新**：沿用 `payload-cache-key.sh` 的教训（永不失效的缓存会冻结安全更新）。apt 层位于 `DEBIAN_SNAPSHOT` 之后，
快照日期每周推进，缓存随之整体失效，不需要另做周戳。Node 与 LISA 层只随 `lisa.lock.toml` 变化。

**现状（T12-4）**：

- `--output push-digest:<仓库>` 按 digest 推送、不打标签，用的是 `type=image,name=<仓库>,push-by-digest=true,name-canonical=true,push=true`。
  它与 `--tag` 互斥，并且必须同时给 `--digest-file <文件>`。buildx 的构建元数据写到 `<文件>.buildx.json`；`build.sh` 从中取出
  `containerimage.digest`，确认是 `sha256:` 加 64 位十六进制后写入 `<文件>`，并打印 `ANDROMEDA_IMAGE_DIGEST target=… arch=… ref=<仓库>@sha256:…`。
  合并步骤（T17 §4.8.2 的 `merge`）读取两个架构的 digest 文件。仓库名只接受小写、不带标签或 digest 的形式。
- `--cache registry` 从 `ghcr.io/oratis/andromeda-cache:<arch>-<target>` 导入层缓存，默认只读。加上 `--cache-write` 才写回，
  参数是 `mode=max,ignore-error=true`：导出失败不会让已经成功的构建失败。`--cache local:<目录>` 的用法相同，供本地使用。
  默认是 `none`；`--cache-write` 不能与 `none` 同用。
- 选 `mode=max`，是为了缓存不进入最终镜像的阶段，即 `cargo-auditable` 的安装与 LISA 的构建。`--mount=type=cache` 挂载的
  cargo registry 与 target 不随 registry 缓存导出，所以 CI 上任何 crate 改动都会让 workspace 从头编译。
- 每次构建都显式传 `--provenance=false --sbom=false`（#175 review）。交给 buildx 的默认值时，`docker-container` builder 会附加 provenance，推上去的是一个 image index 加一个 attestation manifest：`containerimage.digest` 成了 index 的 digest，形状随 buildx 版本变化，还会碰到 §4.6 里 OCI media type 是否保留 `HEALTHCHECK` 的未决问题。SBOM 由 syft 另行生成（T17-12），签名的 attestation 等发布流程（T17 §4.10）。
- `--` 之后的参数原样交给 buildx，仍可加 `--tag`、`--push` 或 `--cache-to`，绕过按 digest 推送与只读缓存的规则。这些参数只由调用方控制。
- CI 用 `docker-container` 驱动的 builder（`docker buildx create --use`）做缓存导入导出与 `push-digest`。默认的 `docker` 驱动只有在启用 containerd 镜像存储时才支持 registry 与 local 缓存。
- 请求的架构与 Docker 引擎的架构不同时（例如在 arm64 的 Mac 上构建 amd64），`build.sh` 照常构建，但会在 stderr 提示这是模拟构建，CI 在各自的原生 runner 上构建。
- 新选项都由 [`test_linux_image.py`](../../../tests/ci/test_linux_image.py) 经 `--dry-run` 检查。digest 的读取与写入用一个替身 `docker` 检查，不需要 Docker。

### 4.8 体积与层预算

全部是**目标值**，来自 02 §10；M0 实测后在 T17 的 `tests/footprint/budgets.toml` 校准，本表不单独维护数字。

**一次实测（T12-3，仅供参考）**：2026-12-05 在 macOS arm64 主机的 colima（Linux arm64）里由 `build.sh --target cli --arch arm64 --output load` 构建，
按 `tests/footprint/image_size.py` 的口径（`docker image save` 后对未压缩的层做 gzip-6）：压缩后 328,378,772 字节（约 313 MiB，`budgets.toml` 的
`[image.cli]` 为 350 MiB），解压后 918,142,464 字节，11 层，Andromeda 层（`COPY --from=payload-cli`）压缩后 4.8 MB。最大的三层是 apt 层
（压缩 140.7 MB）、LISA（92.5 MB）与 Node（60.1 MB）；§9 问题 1 的编译工具在 apt 层里。amd64 与 CI 上的值由 T12-5 的 `image` 模式记录。

| 项 | `cli` | `gui` | 依据 |
|---|---|---|---|
| 压缩后总体积（单架构） | ≤ 350 MB | ≤ 900 MB | 02 §10 |
| 解压后总体积 | ≤ 1.2 GB | ≤ 2.6 GB | D3：6 GB 磁盘装下镜像后仍留 ≥ 4.5 GB 给 agent（cli） |
| 层数 | ≤ 20 | ≤ 22 | 拉取并发与 overlay 层数 |
| Andromeda 层（最后一个 `COPY`，压缩后） | ≤ 30 MB | ≤ 40 MB | 只改代码的升级只需拉这一层 |
| VM 系统盘虚拟大小 | 3 GiB | 5 GiB | 为启动时装的 apt 包（§4.12）预留空间 |

现有层预算测试的约束对象（Anaconda 的 `/var/tmp` 溢出）在新基座下不存在，“dnf 层数下限”删除；保留它两个好的做法：
**构建前的静态检查**与**构建后的实测检查**分开，且**无论通过与否都打印实测值**。新脚本 `tests/images/test-layer-budget.sh`：

| 模式 | 何时运行 | 检查 |
|---|---|---|
| `static` | 每个 PR，不需要镜像 | 每个 `apt-get install` 带 `--no-install-recommends` 且同层清理 `/var/lib/apt/lists`；没有 `apt-get upgrade`；两个 `FROM` 都带 `@sha256:`；`packages/*.txt` 每个非空行都有理由注释 |
| `image` | 镜像构建后 | 用 `docker image inspect` 与 `docker buildx imagetools inspect --raw` 取每层大小，对照 `budgets.toml` 的 `[image.<profile>]`。缺少镜像时**失败而不是跳过**（沿用旧脚本 `size` 模式的规则） |

输出：`ANDROMEDA_IMAGE_SIZE_OBSERVED profile=cli arch=amd64 compressed_bytes=… uncompressed_bytes=… layers=… andromeda_layer_bytes=…`，
超预算时另列最大的五层及其来源指令。

**现状（T12-5）**：[`test-layer-budget.sh`](../../../tests/images/test-layer-budget.sh) 按上表实现两种模式，与上文有两处出入：

- `static` 不另写一份检查，而是运行 T12-2 的 `ContainerfileTests` 与 `PackageListTests`（[`test_linux_image.py`](../../../tests/ci/test_linux_image.py)），
  它们检查的正是上表的四条。`ci.yml` 的 guards 已经经 `unittest discover` 运行这些测试，所以没有再加一步。
- `image <镜像> [--profile] [--arch] [--report <文件>]` 不读 `imagetools inspect --raw`，只用 `docker image save`，
  每层按 `tests/footprint/image_size.py` 的口径计量（该文件因此拆出逐层的 `layer_sizes`）：有 gzip blob 就取 blob 大小，否则对未压缩的层做 gzip-6。
  这样 PR（`--load`）、main（推送后 `docker pull`）与足迹门的数字口径相同，也不需要访问镜像仓库。
  层与镜像配置 `history` 里产生层的条目逐一对应（数目不符时报错）；Andromeda 层取最后一个 `COPY`。
- 四个上限读自 `budgets.toml` 的 `[image.<profile>]`：`compressed_bytes`、`uncompressed_bytes`、`max_layers`、`andromeda_layer_bytes`。
  T12-5 按 T17 §4.5 补上了后三项。缺任何一项都报错，不当作通过。

T12-5 在本地的一次实测（2026-12-05，colima arm64）：用 `docker-container` builder 构建，`--output push-digest` 推到本地仓库后 `docker pull`。
结果是压缩后 328,382,434 字节（313.2 MiB，上限 350 MiB），解压后 918,142,464 字节（875.6 MiB，上限 1.2 GiB），11 层（上限 20），
Andromeda 层压缩后 4,774,160 字节（4.6 MiB，上限 30 MiB）。四项都通过。与 T12-3 的数字相差不到 4 KB，这次计入的是 containerd 镜像存储里的 gzip blob。

### 4.9 VM 镜像

**构建工具对比**（各工具能力的陈述均为**待核实**）：

| 方案 | 输入 | 构建机要求 | 与“同一份 rootfs”的契合 | 结论 |
|---|---|---|---|---|
| Containerfile 的 `vm-*` 目标导出 rootfs tar，再用 `systemd-repart` 离线生成磁盘 | 容器构建结果 | 较新的 systemd-repart（离线模式、`CopyFiles=`、`Format=`）、`qemu-img`；不需要 loop 设备与嵌套虚拟化 | 最高：VM rootfs 就是容器 rootfs 加 VM 层 | **采用** |
| 同上，但用 `sfdisk` + `mkfs.ext4 -d` + `mkfs.vfat` + `mcopy` 拼装 | 同上 | e2fsprogs、dosfstools、mtools、util-linux | 同上 | runner 上的 systemd-repart 版本不够时的退路 |
| mkosi | 自己的包清单；可接受基础树（`BaseTrees=`） | 新版 systemd 工具链 | 中：不用基础树就等于第二份包清单 | 备选 |
| debos、vmdb2 | YAML 配方，从 debootstrap 开始 | debos 要 fakemachine（KVM 或很慢的后端），vmdb2 要 root 与 loop 设备 | 低：另装一遍 | 不选 |
| bootc-image-builder | bootc 镜像 | 特权 podman | 不适用：Debian 镜像不是 bootc | 不选 |

**VM 层**（`packages/vm.txt`）：`linux-image-amd64` / `linux-image-arm64`、`systemd`、`systemd-sysv`、`udev`、`dbus`、`systemd-resolved`、
`systemd-timesyncd`（TLS 依赖正确的时间；macOS guest 经 NAT 上的 NTP 校时，T14）、`systemd-boot-efi`（只取 EFI 二进制，不在构建中执行 `bootctl`；包拆分待核实）、
`initramfs-tools`、`e2fsprogs`、`openssh-server`、`cloud-init`。`install-vm-layer.sh` 在安装后删除 `/etc/ssh/ssh_host_*`，
把 `/etc/machine-id` 清空为零字节文件。

**磁盘布局**（GPT，用于 raw 与 qcow2）：

| 分区 | 类型 | 大小 | 文件系统 | 内容 |
|---|---|---|---|---|
| 1 | ESP | 256 MiB | vfat | `EFI/BOOT/BOOTX64.EFI` 或 `BOOTAA64.EFI`（systemd-boot）、`loader/loader.conf`（`timeout 0`）、`loader/entries/andromeda.conf`、`andromeda/vmlinuz`、`andromeda/initrd.img` |
| 2 | 按架构的 Linux root 类型 | 其余 | ext4，卷标 `andromeda-root` | rootfs |

```text
# loader/entries/andromeda.conf（arm64 把 ttyS0 换成 ttyAMA0）
title   Andromeda
linux   /andromeda/vmlinuz
initrd  /andromeda/initrd.img
options root=LABEL=andromeda-root rw console=tty0 console=ttyS0,115200 quiet
```

不做 Secure Boot（需要 shim 与签名的引导链，v0.2 不在范围内）。状态盘是另一块盘，卷标 `andromeda-state`（§4.11）。

**`build-disk.sh`**：

```text
images/linux/vm/build-disk.sh --arch amd64|arm64 --profile cli|gui --rootfs <rootfs.tar> --out <目录>
                              --format disk|direct|macos [--version <v>]
```

1. 以 root 把 tar 解到暂存目录（保留数字属主）；取出 `/boot/vmlinuz-*`、`/boot/initrd.img-*`；
2. `--format disk`：组装 ESP 暂存目录，`systemd-repart --empty=create --size=<3G|5G> --definitions=images/linux/vm/repart.d --root=<暂存> --seed=<固定值> <out>.raw`，
   再 `qemu-img convert -f raw -O qcow2 -c` 得到 `andromeda-<v>-<profile>-<arch>.qcow2`；raw 压成 `.raw.zst`（发布资产单文件上限 2 GiB，见 [T17 §4.8.5](./T17-tests-ci-release.md#485-releaseyml)）；
3. `--format direct`（microVM 平台）：`…-rootfs.ext4`（`mkfs.ext4 -L andromeda-root -d <暂存>`，稀疏）、`…-vmlinuz`、`…-initrd.img`、
   `…-cmdline.txt`（`console=ttyS0 root=LABEL=andromeda-root rw`，arm64 用 `ttyAMA0`）；amd64 另出未压缩 ELF `…-vmlinux`，供只接受 ELF 的 VMM（如 Firecracker，待核实）；
4. `--format macos`（只用于 `gui` arm64，T14 的直接引导）：输出到 `images/out/macos-arm64/`：`Image`（arm64 未压缩内核）、`initrd.img`、
   `base.img`（与 `direct` 相同的 ext4 rootfs，稀疏）、`cmdline.txt`（`console=hvc0 root=LABEL=andromeda-root rw`，T14 再追加 `andromeda.platform=macos`）、`SHA256SUMS`；
5. 每种格式都输出 `SHA256SUMS` 与 SBOM（§4.13）。

T14 首选只读的压缩文件系统（erofs）做系统盘。本模块只提供可写的 ext4：guest 需要可写根才能装 `[[apt]]` 包（§4.12）、写 journald 与 machine-id；
只读根需要 initramfs 里的 overlay 方案，且 overlay 的上层不能放在 `andromeda` 可改的目录里（否则 `andromeda` 能替换 root 运行的二进制），
v0.2 不做。这与 T14 的“退路”一致：宿主每个应用版本保留一份可写副本（见 §10）。

### 4.10 VM 形态的 systemd 单元

启动顺序：`andromeda-state-setup` → `var-lib-andromeda.mount` → `andromeda-prepare` → `workspace.mount` → `andromeda-apt-apply` →
`andromeda-sandbox-spawner` → `andromedad`。

**`andromedad.service`**（由 [`andromeda-taskd.service`](https://github.com/oratis/Andromeda/blob/desktop-v0.1-final/os/files/usr/lib/systemd/system/andromeda-taskd.service) 改造）：

```ini
[Unit]
Description=Andromeda trust kernel (andromedad)
After=network.target andromeda-prepare.service andromeda-sandbox-spawner.service
Wants=andromeda-sandbox-spawner.service
Requires=andromeda-prepare.service
RequiresMountsFor=/var/lib/andromeda
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=notify
NotifyAccess=main
User=andromeda
Group=andromeda
ExecStart=/usr/bin/andromedad --config /etc/andromeda/andromedad.toml
Restart=on-failure
RestartSec=2s
RestartPreventExitStatus=65 78
TimeoutStopSec=30
LimitNOFILE=8192
UMask=0022
ReadWritePaths=/var/lib/andromeda /run/andromeda
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHome=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=default
ProtectSystem=strict
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
```

| 旧指令 | 新 | 原因 |
|---|---|---|
| `DynamicUser=yes` | `User=andromeda`、`Group=andromeda` | 账户是固定的（00 §2.2），状态卷里的属主要跨重启、跨镜像稳定；附加组由 systemd 按账户数据库设置 |
| `StateDirectory=andromeda-taskd`、`StateDirectoryMode=0700` | 删除；改 `ReadWritePaths=` 与 `RequiresMountsFor=` | 状态卷是独立挂载且含 `lisa`、`agent` 的目录；systemd 会改写 `StateDirectory` 的属主，破坏这些目录 |
| `RuntimeDirectory=andromeda-taskd` | 删除；`/run/andromeda` 由 prepare 建 | 服务停止时 systemd 会删掉 `RuntimeDirectory`，连带删掉特权助手的 `spawner.sock` |
| `Environment=ANDROMEDA_LISTEN/STATE_DIR/AUTH_TOKEN_FILE` | 删除；`--config` | T04 §3：命令行只留 `--config` 与 `--check` |
| `Type=simple` | `Type=notify` | T04 §4.3 第 14 步就绪后通知；依赖它的单元与 VM 验收据此计时 |
| `IPAddressAllow=localhost`、`IPAddressDeny=any` | 删除 | 模型网关要对外发起 TLS 连接；这两条按 IP 无法表达“只到服务商” |
| `ProtectProc=invisible` | `ProtectProc=default` | T07 与 F04 §6.2 需要读其他 UID 进程的 `/proc` 条目（PID 1 判定、批准端的祖先链）。若两者确认不需要，改回 `invisible` |
| `UMask=0077` | `UMask=0022` | `andromedad` 要写出其他主体可读的内容（`harness.d/`、LISA 域文件）；`kernel/` 下的权限由代码显式设置并在启动时检查（00 §3.3）；与容器形态的继承值一致 |
| `Restart=on-failure` | 加 `RestartPreventExitStatus=65 78` | 配置与数据错误重试无用（F07 §3.5），与 `andromeda-init` 的行为一致 |
| — | `CapabilityBoundingSet=`、`AmbientCapabilities=` | 显式零能力：特权操作全部交给特权助手 |
| — | `Wants=`/`After=` 特权助手，**不用** `BindsTo=` | T04 §4.12：助手断开时守护进程继续运行并重连对账，不应被连带停止 |
| `NoNewPrivileges`、`MemoryDenyWriteExecute`、`ProtectSystem=strict`、`PrivateTmp`、`PrivateDevices`、`RestrictNamespaces`、`SystemCallFilter=@system-service` 等 | 保留 | 守护进程仍然不需要它们放开的能力 |

macOS guest 下由生成器加一个 drop-in，把 `AF_VSOCK` 加进 `RestrictAddressFamilies` 并改用 `andromedad.macos.toml`（§4.16）。
原有的单元文件测试（[`andromeda-taskd/src/lib.rs`](../../../crates/andromeda-daemon/src/lib.rs) 1427 行起）改写为 `crates/andromeda-daemon/tests/unit_file.rs`：
断言 `User=` 与部署配置的 `accounts.kernel` 一致、不存在 `DynamicUser`/`StateDirectory`/`RuntimeDirectory`、`Type=notify`、`CapabilityBoundingSet=` 为空、
`ReadWritePaths` 恰为 `home` 与 `runtime_dir`、`RestartPreventExitStatus` 含 65 与 78。

**`andromeda-sandbox-spawner.service`**（特权助手，00 §1.3；启动序列与能力集见 T06 §4.4.1、§4.4.2）：

```ini
[Unit]
Description=Andromeda privileged spawner
After=andromeda-prepare.service andromeda-apt-apply.service
Requires=andromeda-prepare.service
Before=andromedad.service

[Service]
Type=notify                                  # T06 §4.4.1 第 9 步：VM 形态向 NOTIFY_SOCKET 发 READY=1
ExecStart=/usr/bin/andromeda-sandbox spawner
User=root
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL CAP_CHOWN CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_SETPCAP CAP_FOWNER CAP_FSETID CAP_SETFCAP CAP_SYS_ADMIN   # SYS_ADMIN：只给 apt 工作进程的挂载命名空间（T06-18，T06 §4.4.3）
Delegate=yes                                 # cgroup 子树，用于逐进程限额与整组终止（T06 §4.10.1）
KillMode=control-group                       # 助手停止时它派生的全部进程一并终止
Restart=on-failure
RestartSec=1s
# 助手与它派生的全部进程共同的系统调用下限（见下文；T06-19 的评估）
SystemCallArchitectures=native
SystemCallFilter=~keyctl add_key request_key io_uring_setup io_uring_enter io_uring_register userfaultfd bpf
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=~AF_VSOCK AF_BLUETOOTH AF_PACKET AF_KEY

[Install]
WantedBy=multi-user.target
```

能力集取 T06 §4.4.2 列出的“常驻”“仅启动期”与“apt 工作进程”三组的并集，助手启动后自行丢掉后两组；`CAP_SETPCAP` 用于收窄自身的能力集。
`CAP_FOWNER`、`CAP_FSETID`、`CAP_SETFCAP` 只给 apt 工作进程（T06 §4.4.3）：它在助手丢掉能力之前派生，缺了这三个就起不来，apt 通道随之不可用。主助手在第 7 步之后不再持有它们（`/proc/<pid>/status` 的检查见 T06 §4.4.2）。
它的子进程就是 LISA 与全部 agent 负载，systemd 的文件系统隔离会被子进程继承，所以这里**刻意不加** `ProtectSystem`、`PrivateTmp`、
`PrivateDevices` 一类指令：子进程的限制由沙箱启动器逐个施加，不能在单元层面一刀切（否则 `/workspace` 不可写、桌面打不开 `/dev/dri`）。

**系统调用与地址族的下限。** 依据：T06-19 的评估（#199），由仓库所有者授权的协调会话决定（2026-12-06）。助手与 apt 工作进程本身不加进程内的 seccomp 过滤，T06-18 落地后再评估。
这个单元里另加一个便宜的下限，它对助手及其派生的一切都生效（LISA、agent 负载、apt 通道），因为系统调用过滤会被继承：
- **`SystemCallArchitectures=native`**：拒绝本机 ABI 以外的系统调用（x86-64 上的 x32 与 32 位兼容层）。启动器对工具的过滤本来就这样做。
- **`SystemCallFilter=~…`**：拒绝内核密钥环（`keyctl`、`add_key`、`request_key`）、`io_uring_*`、`userfaultfd` 与 `bpf`。
  - systemd 不接受通配符，所以三个 `io_uring_*` 分别列出。
  - 这些都是常见的内核漏洞入口，沙箱里的工具与助手都不需要。
- **`SystemCallErrorNumber=EPERM`**：被拒的调用返回 `EPERM`，而不是用缺省的 `SIGSYS` 杀掉进程。Node（libuv）与 liburing 会先试 `io_uring_setup`，失败后退回普通读写；用 `SIGSYS` 时 LISA 会崩溃。
- **`RestrictAddressFamilies=~AF_VSOCK AF_BLUETOOTH AF_PACKET AF_KEY`**：工具与助手都不需要这些地址族，启动器对工具也已经拒绝 `AF_PACKET` 与 `AF_VSOCK`（T06 的 A13）。
  macOS guest 的 vsock 通道走 `andromedad.service`，由它的 drop-in 加上 `AF_VSOCK`，不受这个单元影响。
- **刻意不加 `RestrictNamespaces`、`~@mount` 与 `~@debug`**：系统调用过滤会被继承，这个单元之下要用到的都会被挡住：
  - T06-18 的 apt 挂载命名空间（已决定，仓库所有者 2026-12-06：“全部按照推荐进行”；见 T06 §9 第 1 条）要调 `unshare(CLONE_NEWNS | CLONE_NEWPID)` 与 `mount`，落地时这个单元的 `CapabilityBoundingSet` 还要加 `CAP_SYS_ADMIN`（只给 apt 工作进程）；
  - 每次执行的网络或用户命名空间（T06 §4.9.1，备选）；
  - 将来的 `debug` 策略（`ptrace`）。
- **只管 VM**：这些指令只在 VM 的 systemd 单元里。容器形态的下限由运行时的 seccomp 配置决定（Docker 的默认配置已覆盖其中大部分），不在 T12 的范围。
- **报告**：`require.seccomp = false` 的派生（启动器不装过滤器）在 VM 上仍在这个继承来的过滤器之下运行，而结果里的 `applied.seccomp` 是空的。报告的是启动器装了什么，不是进程实际受到的全部限制。
- **测试**（单元文件落地时，T12-10 与 T12-12）：以工具身份探测证明不了什么，启动器的 `standard` 过滤器本来就对这些调用返回 `EPERM`、拒绝这些地址族，单元的下限缺了也照样通过。所以要测下限本身：
  - **单元文件测试**（T12-10）：
    - 断言四条指令的取值；
    - 跑 `systemd-analyze verify`，并要求没有警告。systemd 遇到不认识的系统调用名只警告、跳过，一个拼写错误就会让下限悄悄变薄。
  - **`ci-verify`**（§6.3，T12-12），在启动后的 VM 里：
    - `systemctl show andromeda-sandbox-spawner.service -p SystemCallArchitectures -p SystemCallFilter -p SystemCallErrorNumber -p RestrictAddressFamilies` 与上面的取值一致；
    - 助手进程（它自己不装过滤器）的 `/proc/<pid>/status` 是 `Seccomp: 2`，`Seccomp_filters` 至少为 1，这个过滤器只能来自单元；
    - 一个 `require.seccomp = false` 的派生，那里只有单元的下限：`io_uring_setup`、`keyctl` 返回 `EPERM`，`socket(AF_PACKET)`、`socket(AF_VSOCK)` 返回 `EAFNOSUPPORT`；
    - LISA 照常启动。没有 `SystemCallErrorNumber=EPERM` 时，下限的 `SIGSYS` 先于启动器的 `EPERM` 生效，会杀掉 LISA（libuv 先试 `io_uring_setup`）；
    - 在这个单元之下跑一次 apt 通道安装和一次带终端的派生。VM 没有别的 CI 会走到它们。
    - 以上都通过才输出 `ANDROMEDA_SPAWNER_FLOOR_OK phase=first-boot`。

**其余单元与文件**：

| 文件 | 内容 |
|---|---|
| `andromeda-state-setup.service` | oneshot，`DefaultDependencies=no`，`Before=local-fs.target`；运行 `/usr/libexec/andromeda/state-setup`（§4.11） |
| `/etc/fstab` | `LABEL=andromeda-state /var/lib/andromeda ext4 defaults,nofail,x-systemd.device-timeout=15s 0 2` |
| `andromeda-prepare.service` | oneshot，`RequiresMountsFor=/var/lib/andromeda`；`ExecStart=/usr/bin/andromeda-init --prepare`（建 `/run/andromeda`、`/run/andromeda-desktop` 与状态卷顶层目录，规则同 T04 §4.11 第 2–3 步；该参数是对 T04 的提议，见 §10） |
| `workspace.mount` | `What=/var/lib/andromeda/workspace`、`Where=/workspace`、`Options=bind`，`After=`/`Requires=andromeda-prepare.service`，`WantedBy=local-fs.target` |
| `andromeda-apt-apply.service` | oneshot，`After=workspace.mount network-online.target`，`Wants=network-online.target`，`TimeoutStartSec=15min`；`ExecStart=-/usr/bin/andromeda-init --apply-apt`（§4.12；前缀 `-` 使失败不阻止后续单元） |
| `andromeda-ssh-hostkeys.service` | oneshot，`ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key`，`ExecStart=/usr/bin/ssh-keygen -A`，`Before=ssh.service` |
| `/usr/lib/systemd/system-generators/andromeda-platform` | 读 `/proc/cmdline`：含 `andromeda.platform=macos` 时生成 §4.16 的 drop-in，并 mask `cloud-init*`、`ssh.service` |
| `/etc/ssh/sshd_config.d/10-andromeda.conf` | `PermitRootLogin prohibit-password`、`PasswordAuthentication no`、`KbdInteractiveAuthentication no`、`DenyUsers andromeda lisa agent`、`AllowTcpForwarding local` |
| `/etc/systemd/network/20-wired.network` | `[Match] Type=ether`、`[Network] DHCP=yes` |
| `andromeda-ci-verify.service` | 见 §6.3，只在 CI 下触发 |

### 4.11 首次启动与 cloud-init

**状态盘**：`state-setup` 按顺序：

1. 等待块设备出现（最多 15 秒）；存在卷标为 `andromeda-state` 的文件系统 → 若块设备比文件系统大，`resize2fs` 扩展（T14：宿主可扩大状态盘），然后结束；
2. 否则，若恰好有一块“空白”的附加盘（不是根文件系统所在的盘；`blkid -p` 查不到任何签名；前 1 MiB 全为零）→ `mkfs.ext4 -L andromeda-state` 格式化它；
3. 否则不建任何东西。此时 `/var/lib/andromeda` 落在系统盘上，换系统盘即丢失状态；
4. 结果写入 `/run/andromeda-state-setup.json`（`{"label_found":…,"formatted":…,"resized":…,"device":…,"ephemeral":…}`），供 T07 的姿态与 `doctor` 警告。

只在“恰好一块、完全空白”时自动格式化：多块空白盘或盘上有任何签名都不碰，宁可没有持久化也不误删数据。

**其他首次启动行为**：`machine-id` 由 systemd 首次启动生成；SSH host key 由 `andromeda-ssh-hostkeys.service` 生成，镜像里不带任何 host key；
`andromedad` 按 00 §3.3 初始化状态卷、由出厂层建第 1 代（T08 §4.1）、生成内核签名密钥（T04 §4.3 第 5 步）。

**cloud-init**（`/etc/cloud/cloud.cfg.d/90-andromeda.cfg`，macOS guest 下由生成器 mask）：

```yaml
datasource_list: [NoCloud, ConfigDrive, Ec2, GCE, Azure, OpenStack, None]   # 没有数据源时由 ds-identify 停用（待核实）
users: []                      # 不建发行版默认用户（它通常带免密 sudo）
disable_root: false            # root 可用公钥登录：root 即操作员（00 §2.1），rescue 需要 root
ssh_pwauth: false
cloud_init_modules: [seed_random, set_hostname, update_hostname, users_groups, ssh]
cloud_config_modules: []       # 不跑 runcmd、write_files、bootcmd、packages
cloud_final_modules: []
```

规则（写进安装指南）：

- **永远不要把模型 key 或任何凭据放进 user-data。** 云平台的 user-data 与元数据通常能被机内任何进程经元数据服务读到；T02 的内置规则
  拒绝 `169.254.169.254` 等地址，但那是判定，强制取决于 T06 的出网过滤。key 只经 SSH 登录后的 `andromeda keys add`（或 T05 定义的导入路径）录入。
- user-data 只用于主机名与操作员的 SSH 公钥。需要非 root 的操作员账户时，用 `users:` 建一个属于 `andromeda-operators`、不带 sudo 的账户。
- 关掉 `runcmd`、`write_files` 等模块是有意的：它们以 root 在管线之外改系统，绕过代际与审计。

### 4.12 跨镜像升级保留 agent 安装的软件包

按 T06 §4.4.3，助手不提供 root 通道，两类软件包分开处理：

| 类别 | 落在哪 | 换镜像后 |
|---|---|---|
| npm、pip、cargo 的用户级安装（`package-install` 档位，以 `agent` 运行） | `${agent_home}` = `/workspace/.home` | 工作区卷保留，**自然保留**，不需要重放 |
| `packages.toml` 的 `[[apt]]` | 根文件系统（容器的可写层或 VM 系统盘） | 丢失；每次启动由 root 按清单补装 |

**apt 的启动时应用**（容器由 `andromeda-init`，VM 由 `andromeda-apt-apply.service` 调用同一实现 `andromeda-init --apply-apt`，见 §10）：

1. 在 `andromedad` 启动之前运行；读当前代际物化后的 `$ANDROMEDA_HOME/harness/packages.toml`（对其他主体只读，00 §3.3）；
2. 与 `dpkg-query -W` 的结果比较，算出缺少的包；没有缺少的就结束（多数启动是这条路，不联网）；
3. 有缺少的：`apt-get update`，再 `apt-get install -y --no-install-recommends <缺少的包>`，总时限 15 分钟；
4. 结果写 `/run/andromeda/packages-apply.json`（`{"build_id":…,"installed":[…],"failed":[{"name":…,"error":…}]}`），
   由 `andromedad` 启动后读入并写审计（事件名提议 `packages.replayed`，见 §10），`doctor` 报告失败项；**失败不阻止启动**。

镜像侧为此提供：运行期 apt 源（最终阶段换回 `deb.debian.org` 与 `security.debian.org`）、可写的根文件系统（不支持 `readOnlyRootFilesystem`，
只读根下 `[[apt]]` 非空时第 3 步失败并由姿态说明）、`image.json` 的 `build_id`（F07 §4.4 据此识别“换了镜像”）。
镜像变化后首次启动要补装全部 apt 包，这段时间不计入 02 §10 的启动时间预算。

现状（T12-8）：镜像侧条件都已满足：最终阶段换回滚动源（`apt-sources.sh rolling`）、根文件系统可写、`image.json` 带 `build_id`；`andromeda-init --apply-apt` 已由 T04 实现。容器测试第 11 项（§6.2）在 `test-container-boot.sh` 里，是硬检查：变更管线与生产 `Applier`（T08-7，#378）、软件包步骤（T08-10，#380）与激活（T04-4 第 3 部分，#274）都已进 main（不经 `/v2/approvals`：`DOCTOR` 要求完全主体分离，这时操作员自己的变更直接允许），见下文“第 11 项的现状”。

### 4.13 SBOM 与许可义务

**SBOM**：每个镜像、每个架构一份 SPDX JSON，由 syft 扫描最终镜像生成（流水线见 T17）。`tests/images/test-sbom.sh` 断言其包含：全部 dpkg 包（名称与版本）、
Node 版本、LISA（`lisa.lock.toml` 的 tag）与全部 npm 依赖、四个二进制里的 Rust crate（二进制用 `cargo auditable` 构建并嵌入依赖清单，syft 能否读出**待核实**；
读不出时由 `Cargo.lock` 另行生成并合并）。VM 产物对暂存目录做同样的扫描。

**现状（T12-6）**：许可说明随镜像构建生成，内容断言由 [`test-sbom.sh`](../../../tests/images/test-sbom.sh) 完成。SBOM 本身由 T17-12 在 `images.yml` 里生成。

- **Rust**：[`rust-licenses.py`](../../../images/linux/scripts/rust-licenses.py) 在 `rust-builder` 阶段紧接构建、单独一步运行，改说明不会触发重新编译。
  它按 `cargo metadata` 找到每个二进制所属的 package，对每个 package 跑一次 `cargo about generate --format json --fail`（cargo-about 0.9.3，`--target` 取主机三元组），
  合并后写出 `/usr/share/doc/andromeda/third-party/rust.html`。本仓库自己的 crate 由 `LICENSE` 覆盖，不列入。
  配置 [`about.toml`](../../../images/linux/scripts/about.toml) 只列 workspace 实际用到的许可：Apache-2.0、MIT、BSD-3-Clause、ISC、Unicode-3.0，
  都在 `deny.toml` 允许范围内；构建依赖与开发依赖不列入。
- **核实结果，cargo auditable 多报**：syft 能读出 cargo auditable 的数据，arm64 的 SBOM 里有三个二进制的全部 crate。但 cargo auditable 0.7.8（目前最新）照抄 `cargo metadata` 的 resolve，
  其中包括没有任何 package 启用的特性所带的可选依赖：toml 的 display 与 preserve_order、ed25519 的 pkcs8、regex-automata 的 perf-literal。
  因此 SBOM 多列了 10 个没有编进二进制的 crate：`aho-corasick`、`base64ct`、`const-oid`、`der`、`equivalent`、`hashbrown` 0.17、`indexmap`、`pkcs8`、`spki`、`toml_writer`。
  二进制里找不到它们的源码路径字符串；cargo-about 按特性解析后也不列它们。
  `rust-licenses.py` 读取二进制里嵌入的清单（[`auditable.py`](../../../images/linux/scripts/auditable.py)，镜像构建与测试共用），把这些 crate 列在说明末尾的“列入 SBOM、未编入”一节，
  使 SBOM 里的每个 crate 在说明里都有着落。反过来，cargo-about 列出、但二进制完全没记录的 crate 会让构建失败。cargo-about 额外列出的过程宏（二进制把它们记为构建期依赖）保留在说明里。
  **“未编入”只限审过的 crate**（#183 review）：此前二进制记录了、cargo-about 没列的任何 crate 都会被放进这一节，没有证据表明它真的没编进去；
  一次依赖更新让 cargo-about 漏掉一个确实链接进来的 crate，许可就会被省略，构建与检查照样通过。现在审过的集合提交在
  [`rust-unlinked.txt`](../../../images/linux/scripts/rust-unlinked.txt)：每行一个 crate、一个版本系列（主版本号，1.0 以下为 `0.<次版本>`）和理由。
  集合之外的 crate 让 `rust-licenses.py` 构建失败，`test-sbom.sh` 的“Rust notice”也只承认集合内的“未编入”。加入新条目前先用
  `cargo tree -e normal --target <主机> -i <crate>` 确认没有启用的特性引入它。
- **Node 与 npm**：在装 Node 与 LISA 的那一层（`os-cli`）里，`third-party/node/LICENSE` 复制自 Node 官方包；该文件也涵盖随 Node 附带的 npm、OpenSSL、ICU、V8 等。
  [`npm-licenses.py`](../../../images/linux/scripts/npm-licenses.py) 写出 `third-party/npm.txt`，以 tab 分隔，每行是 LISA 及其每个已装 npm 包的名称、版本、许可与相对路径。
  未声明许可的写 `UNKNOWN`；LISA 0.34.0 目前没有这种包。`test-sbom.sh` 把 `UNKNOWN` 当作没有许可（#183 review），LISA 新加一个不声明许可的依赖会让检查失败。
- **`test-sbom.sh <镜像> <sbom.spdx.json>`** 读取 `docker export`（容器只创建、不启动）与 SBOM。它检查 SBOM 含有：
  每个已安装 dpkg 包及其版本；lock 版本的 Node（`pkg:generic/node`）；lock 版本的 LISA；LISA 下的每个 npm 包；每个二进制嵌入的全部运行期 crate。
  `andromeda`、`andromedad`、`andromeda-sandbox` 三个二进制都必须在（`andromeda-init` 在 T04-7 之前可缺），少一个，它的 crate 就无从检查。
  它还检查镜像里有：`LICENSE`；`rust.html` 为上述每个第三方 crate 给出许可或列入“未编入”一节；`node/LICENSE` 与 Node 自带的 `LICENSE` 相同；
  `npm.txt` 为每个 npm 包写了许可；每个已安装 dpkg 包都有 `/usr/share/doc/<包>/copyright`（跟随符号链接）。`debian:trixie-slim` 保留了这些 copyright 文件，上述“待核实”已有答案：190 个包全部有。
- **实测**（2026-12-05，colima arm64）：SBOM 共 758 项，其中 190 个 deb、332 个 npm（含 Node 自带 npm 的包）、234 个按二进制计的 cargo 条目（112 个不同 crate）、1 个 Node。
  `test-sbom.sh` 十项检查全部通过。`rust.html` 217 KB，列 106 个 crate、41 段许可文本，另有 10 个“未编入”。`npm.txt` 178 个包。
  镜像压缩后 328,419,446 字节（增加 37 KB），Andromeda 层 4,785,802 字节。

**许可义务**：

| 组件 | 许可（概括） | 镜像内的做法 |
|---|---|---|
| Andromeda | Apache-2.0 | `/usr/share/doc/andromeda/LICENSE` |
| Rust 依赖 | 以 MIT、Apache-2.0 为主，由 `deny.toml` 限定（T17） | `cargo about` 生成 `/usr/share/doc/andromeda/third-party/rust.html` |
| Node 运行时 | MIT，内含 OpenSSL、ICU、libuv、V8 等各自的许可 | 保留官方包里的 `LICENSE`，复制到 `third-party/node/LICENSE` |
| LISA 与 npm 依赖 | LISA 为 MIT；依赖各异 | `node_modules` 内各包的许可文件原样保留；`third-party/npm.txt` 列出包名、版本、许可 |
| LISA 的美术与音乐资源 | 音乐自述为 CC0；其余资源的许可**待核实** | 随 LISA 原样分发（不删文件，T11）；许可以 LISA 仓库的说明为准，不明确时提给 LISA 上游 |
| Debian 软件包（含 GPL、LGPL） | 各异 | 保留每个包的 `/usr/share/doc/<包>/copyright`（`debian:*-slim` 是否保留该文件**待核实**，测试断言其存在） |
| Linux 内核（VM） | GPL-2.0 | 同下 |

GPL 类组件的源码提供（§9 问题 5，已决定；以下做法是设计，T12-14 实现）。这是对义务的工程化理解，不是法律意见。

**收集。**
- 源码包名与版本取自镜像里的 dpkg 数据库：`dpkg-query -W -f '${source:Package} ${source:Version}\n'`。重新构建过的二进制（`+bN`）版本与源码版本不同，所以不用二进制的版本。
- 按这个精确版本从 snapshot.debian.org 取：`/mr/package/<源码包>/<版本>/srcfiles` 列出文件，按其中的 SHA-1 逐个下载并核对，或者用 `debsnap`。
- 不用按快照日期的 `apt-get source`，它不能复现，原因有二：
  - `apt-sources.sh` 只写了 `Types: deb`，没有 `deb-src`；
  - Containerfile 不升级基础镜像，基础镜像带来的包可能比 `DEBIAN_SNAPSHOT` 旧，不在那一天的 Sources 索引里。
- 源码包与架构无关：同一次提交的两个架构、两个 profile 合并去重后，打成一个 tar。

**清单。** tar 附一份清单，列出：
- 每个源码包的名称、版本与 `.dsc` 的 SHA-256；
- 每个源码包对应哪些镜像与架构；
- 由它构建的每个镜像的 digest，按 profile × 架构列出。

同样的 digest 也写进制品的 OCI 注解：`org.opencontainers.image.revision` 为提交号，另一个注解列出镜像 digest。

**OCI 制品（主渠道）。** 用 `oras push` 推到镜像所在的仓库 `ghcr.io/oratis/andromeda`，artifactType 提议为 `application/vnd.oratis.andromeda.sources.v1+tar`。标签与镜像的标签一一对应：

| 镜像的标签 | 源码的标签 | 何时推送 |
|---|---|---|
| `:sha-<7 位提交号>-<profile>`（`images.yml`，每次推送 main，T17 §4.8.2） | `:sha-<7 位提交号>-sources` | 同一次运行 |
| `:<版本>-<profile>`（`release.yml`，T17 §4.8.5） | `:<版本>-sources` | 发布 |
| — | `:edge-sources` | 移动标签，指向 main 上最新一次推送的源码，只为方便查找 |

- **先源码，后镜像。** `images.yml`：单独的 `sources` job 推源码，给镜像打标签的 `merge` 依赖它（#198 re-review：按 profile 的 `merge` 各推一次会互相竞争）；`release.yml`：同一个 `release` job 先按 digest 推源码，再推镜像，打标签时也先源码后镜像（#267 review）。源码推不出去，后面的步骤都不运行，所以不会出现带标签、却没有对应源码的镜像，发布时连按 digest 可拉取的镜像也不会有。
- **保留。** 只要由它构建的镜像还能拉取，对应的源码制品就不删。ghcr 是公开的，发布说明公开了 digest，没有标签的镜像版本仍能按 digest 拉取，所以“标签不在了”不够（#267 review）。
  清理任务（将来有的话）先删镜像，再删源码，删源码之前核对：清单与注解里列出的每个按架构的 manifest，以及由它们组成的多架构 index，在仓库里按 digest 取都是 404。
  任一个还取得到就不删。（#198 re-review 指出过另一种永远通过的检查：只查按架构的 digest 有没有标签，而标签从来打在 index 上。）
  同一个仓库并不自动给出相同的保留期：清理无标签的版本时，必须照这条规则来。现在没有清理任务，这条规则也就没有测试；写清理任务的 PR 要带上它的测试。
- **关联镜像与源码。**
  - 现在：靠标签的对应，以及源码清单和注解里的镜像 digest。
  - 计划中（Q9）：镜像的 SBOM 证明记下源码制品的 digest。`images.yml` 不做 SBOM 证明，发布时的证明是 T17 §4.10 的 cosign 步骤（Q9 已决定，仓库所有者 2026-12-06：“全部按照推荐进行”；随 T17-14 实现）。
  - OCI 1.1 的 referrers 不适用：它的 `subject` 只能指向一个 digest，而一个源码制品覆盖 2 个 profile × 2 个架构。ghcr 是否支持 referrers 也**待核实**。

**后备：发布资产。** 只用于发布。OCI 制品推不出去时（推送失败，或某次发布没有镜像），同一个 tar 作为 GitHub Release 资产上传：
- 单个资产上限 2 GiB，超出时按源码包分卷。
- 发布说明写明源码在哪里、怎样取回（`oras pull` 命令或资产名）。
- 私有的包同样接受推送，包是否公开不是推送失败的理由；公开与否是仓库所有者的操作。已决定两个包都公开（仓库所有者 2026-12-06：“全部按照推荐进行”，T17 §4.8.2）。

**VM 产物。** VM 只随发布出现：发布资产、`andromeda-vm` 仓库（T17 §4.8.5）、DMG。所以它的源码：
- 覆盖 VM rootfs 的整个 dpkg 数据库，包括内核、`systemd-boot`，以及 initramfs 里的 busybox、klibc 等只在 VM 里的包；
- 随发布推到 `andromeda-vm` 仓库的 `<版本>-sources`，并作为发布资产。
上面"同一个仓库"的论证对 VM 不适用。

**不在范围内的组件，以及原因：**
- **Rust crate**：`deny.toml` 的许可允许列表里没有 GPL 或 LGPL，CI 跑 `cargo deny check licenses`。
- **Node 运行时**：MIT。
- **npm 包**：随源码分发（`node_modules` 原样保留，见上面的许可表）。另加一项检查（T12-14）：`third-party/npm.txt` 里不得有带预编译原生二进制（`.node` 文件）的 GPL 或 LGPL 条目，有就失败。

**不采用书面提供**（GPLv2 §3b）：那样项目要在三年内按请求提供源码，构建也得足够可复现才能兑现。

**分工。**
- T12-14：收集、清单、注解，以及 `images.yml` 里每次提交的 `:sha-<短号>-sources` 和 `:edge-sources`。
- T17-14（Q9 发布签名已决定，仓库所有者 2026-12-06：“全部按照推荐进行”）：发布流程里的 `release.yml` `sources` job、`:<版本>-sources`、VM 的源码、发布资产后备与签名。

**现状（T12-14）。** 收集、清单、注解、`images.yml` 与 `release.yml` 的接入、npm 检查都已实现；VM 的源码随 VM 产物（T12-10 至 T12-13），发布资产后备没有做（见下）。
- [`sources.py`](../../../images/linux/scripts/sources.py)（只用标准库）直接读镜像的 `/var/lib/dpkg/status`（容器只创建、不启动），
  取每个已安装包的 `Source:`（带版本的用其版本，否则用包的版本）。`not-installed` 与 `config-files` 的包没有文件在镜像里，跳过；
  其他任何未完成的状态（`half-installed`、`unpacked`、`half-configured`、`triggers-*`）文件在镜像里，所以失败，而不是悄悄跳过（#267 review）。
  包名与版本先按 Debian 的语法核对（policy 5.6.1、5.6.12），再拼成路径。对 `rust:1.100.1-trixie` 实测，结果与 `dpkg-query -W -f '${source:Package} ${source:Version}'` 逐行相同：
  195 个源码包，其中 72 个的 `Source:` 带版本。
- **文件名以 `.dsc` 为准**：snapshot.debian.org 的 `srcfiles?fileinfo=1` 会把同一个文件列在多个名字下。
  例如 `less` 668-1 的上游 tarball 也叫 `less_710+really668.orig.tar.gz`，因为后来的版本复用了它。所以先按 `<源码包>_<去掉 epoch 的版本>.dsc` 找到唯一的 `.dsc`，
  按 SHA-1 下载并核对；再按 `.dsc` 的 `Checksums-Sha256` 列出的名字逐个下载，同时核对 snapshot 的 SHA-1 与 `.dsc` 给的 SHA-256 和大小。
  任何一项不符、文件名不安全（`/`、`..`）、或所有来源都取不到，整次运行失败。已在目录里且核对通过的文件不再下载，所以 CI 缓存只省流量、不改结果；清单没有列出的文件与目录在收集结束时删除（符号链接只删链接本身），所以按前缀恢复的缓存存回去时只有本次的源码包，不会一直增长（#267 review）。
- **文件先从归档本身取**：snapshot.debian.org 前面的 CDN 没缓存的文件来得很慢（实测一个 1.8 MB 的 tarball 用了约 90 秒，缓存过的 94 MB 文件 40 MB/s）。
  所以每个文件先按 snapshot 给的池路径从 deb.debian.org（`debian`、`debian-security`）取，那里 404 或连续失败两次再按 SHA-1 从 snapshot 取。
  核对与来源无关：镜像给的字节不符就失败，不再去 snapshot 重试。池路径只接受 `/pool/…` 且不含 `..`。
- **实测**（#267 的第一次 CI，2026-12-06，没有缓存）：两个 `cli` 镜像（amd64、arm64）共 108 个源码包，`sources.tar` 602,603,520 字节（575 MiB），
  GitHub 托管 runner 上取完用了 17 秒。对照：本地只从 snapshot.debian.org 取 `rust:1.100.1-trixie` 的 195 个源码包，用了 25 分钟以上，多数时间在等 CDN 没缓存的文件。
  `sources` job 的 60 分钟上限因此宽裕；第一次推送 main 时再看一次推送 575 MiB 到 ghcr 的时间。
- 产出：`files/<源码包>_<版本>/`（目录名不含 epoch，与 `dpkg-source` 一致）、`manifest.json`（提交号；按 `<profile>/<架构>` 的镜像 digest；
  每个源码包的名称、版本、`.dsc` 的 SHA-256、各文件的名称、SHA-1、SHA-256、大小，以及带着它的镜像）、`sources.tar`
  （只有清单列出的文件，恢复的缓存里别的包不会混进来；按名称排序，属主 0:0，权限 0644/0755，mtime 固定为 0）。
  `manifest.json` 不进 tar，它是制品的第二层：tar 里没有提交号、提交时间与镜像 digest，源码包不变时 tar 的字节也不变，registry 能复用同一个 blob，不必每个提交多存约 575 MiB（#267 review）。
  实测：两次运行的 `sources.tar` 字节相同，`dpkg-source -x` 能在 trixie 里解开每个包。
  读到一半断掉（`IncompleteRead`）或 TLS 读错，与连接被拒一样重试。
- `sources.py annotations` 写出 `oras push --annotation-file`：`org.opencontainers.image.revision`、`org.opencontainers.image.created`（提交时间，只用在这里，不进 tar，
  所以同样的输入推出同样的 manifest digest）、`io.andromeda.images`（镜像 digest 的 JSON）、源码包个数。清单的提交号不符、或给了 `--image` 而 digest 不完全相同，都失败。
  artifactType 为 `application/vnd.oratis.andromeda.sources.v1+tar`，两层分别是 `sources.tar` 与 `manifest.json`。用固定版本的 oras 1.4.0 对本地 registry 实测：
  本地 OCI 布局与直接推送得到同一个 digest，`oras cp` 按 digest 推送不带标签，`oras pull` 取回的文件逐字节相同。
- `images.yml`：每次运行都收集（PR 上就能发现取不到源码的包），只有 push main 推送，`merge` 等 `sources` 完成才打镜像标签（T17 §4.8.2）。
  推送前，清单里的镜像 digest 要与 `merge` 用来打标签的 `digest-*` 完全一致（`annotations --image`，#267 review）。
- `release.yml`：只读的 `sources` job 收集；`release` 在任何推送之前核对清单与镜像、提交的对应，先按 digest 推源码再推镜像、签名，说明的验证命令里有它，打标签时先源码后镜像（T17 §4.8.5）。
- **发布资产后备没有做**（这是分给 T17-14 的部分）：现在 `release` 推不出源码就失败，可以重跑失败的 job。它仍记在 T17 §4.8.5“尚未构建”的表里，没有取消。
- npm：[`npm-licenses.py`](../../../images/linux/scripts/npm-licenses.py) 在写 `npm.txt` 的同时检查：只能按 GPL 或 LGPL 使用的包（`MIT OR GPL-2.0` 这样有非 GPL 选项的不算）
  在自己的目录里（不含嵌套的 `node_modules`）有 `.node` 文件，就让镜像构建失败。
- 测试：[`test_sources.py`](../../../tests/ci/test_sources.py) 用假的 snapshot.debian.org 覆盖上面每一条，工作流的顺序与权限在 `test_release_workflow.py`；25 个变异全部被测试抓到。

### 4.14 失败路径

| 情况 | 行为 |
|---|---|
| Node 校验和不符 | `fetch-node.sh` 失败，构建中止，打印期望值与实际值 |
| 某个 tarball 的 integrity 与 `runtime/package-lock.json` 不符；装出的树与锁文件不一致；LISA 包与发布 tarball 除 `lisa-prune.txt` 所列外有任何不同；裁剪清单有一行什么也没匹配到 | `lisa` 阶段（`npm ci`）或 `os-cli` 层（`verify-lisa.py`）失败（G-E1） |
| 固定的 Debian digest 被上游删除 | 构建中止于 `FROM`；`check-pin-freshness.sh` 应在此之前报 UNRESOLVABLE。恢复同 supply-chain.md：等刷新 PR，或手工换成脚本打印的引用 |
| 快照服务不可用或限流 | `apt-get update` 重试三次后失败。不自动退回滚动源，避免同一提交产出不同内容（§9 问题 4） |
| `andromedad --check` 在构建时失败 | 构建中止：部署配置写错了 |
| 容器以非 root 启动（任意 UID 的平台） | T04 §4.11 第 1 步报错退出；降级运行的提议见 §10 |
| VM 没有状态盘 | 以系统盘上的目录运行，姿态与 `doctor` 警告“状态未持久化” |
| VM 的特权助手起不来 | `andromedad` 仍启动，执行类请求返回 `sandbox_unavailable`（T04 §4.3 第 11 步） |
| 启动时补装 apt 包失败 | 继续启动；`packages-apply.json` 记失败项，`doctor` 报告 |

### 4.15 安全考量

- `tests/images` 列出全部 setuid/setgid 文件并与白名单比对，新增即失败。白名单是空的：镜像里不留任何 setuid/setgid 程序（§9 问题 7，仓库所有者 2026-12-06 决定：“全部按照推荐进行”）。
  现状（T12-3，arm64 实测）：基础镜像自带的 `su`、`mount`、`umount`、`passwd`、`chfn`、`chsh`、`gpasswd`、`newgrp`（setuid root）与
  `chage`、`expiry`、`unix_chkpwd`（setgid `shadow`），加上 `openssh-client` 的 `/usr/lib/openssh/ssh-keysign`（setuid root）与 `ssh-agent`（setgid `_ssh`）。
  没有 Andromeda 的文件。这 13 个文件在 `cli` 的 `os-cli` 阶段、装包的同一层里去掉 setuid/setgid 位；不新增层，文件本身都保留。
  **现状（已实现，Q7）**：装包的同一个 `RUN` 先列出全部 setuid/setgid 文件，与 Containerfile 里写明的这 13 个路径比对。多出任何一个（例如 `cli.txt` 新加的包带来的 `fusermount3`）构建即失败，并报出它的路径；它不会悄悄丢掉自己的位，保不保留要先经过决定（见下）。13 个里少了某个不算错。
  比对通过后，`find / -xdev -type f -perm /6000 -print -exec chmod u-s,g-s {} +` 去掉这些位，并在构建日志里逐个列出；随后再查一遍，有残留即构建失败。
  `tests/ci/test_images.py` 的 `StripSetuidStepTests` 在临时目录树上直接运行 Containerfile 里的这一步：13 个都去掉位；多一个 setuid 或 setgid 文件时失败，且什么都不改。
  13 个里有 11 个来自 Debian 的基础层。chmod 只是在 `os-cli` 层写了不带位的副本，基础层里的原件仍带着位，但容器只看到合并后的文件系统，运行时没有影响。
  这条规则只管构建出来的镜像：启动时补装的 `[[apt]]` 包与运行时经 apt 通道装的包都可能带回 setuid 文件；后者由 apt 通道的审计清单记下（T06 §4.4.3），不拒绝。
  **现状（T12-5）**：[`test-setuid.sh`](../../../tests/images/test-setuid.sh) 把镜像里的 setuid/setgid 文件与白名单 [`setuid.allow`](../../../tests/images/setuid.allow) 比对；
  白名单为空，所以任何 setuid/setgid 文件都算失败。以后要加一行，需要同样经过决定，并写明模式、属主、属组与来源包。
  setgid 目录（`/workspace`、`/var/mail`）不是程序，不在范围内。
  **文件能力同样算数**（#176 review）：`cap_setuid+ep` 之类的文件能力在 Docker 默认的边界集下能让 UID 1000 变成 root，作用与 setuid 相同。
  `docker export` 把它写成 PAX 记录 `SCHILY.xattr.security.capability`（已用真实的 `docker export` 确认），扫描对每个这样的文件解码出能力名，
  与 [`capabilities.allow`](../../../tests/images/capabilities.allow) 比对。白名单是空的：镜像里不应有任何文件能力。
- 不装 `sudo`；`agent` 没有口令、没有 sudo；VM 的 sshd 拒绝 `andromeda`、`lisa`、`agent` 登录。
- 镜像内没有任何密钥、令牌、SSH host key；`machine-id` 为空。测试对镜像文件系统做一次密钥特征扫描（私钥头、常见 key 前缀）。
  **现状（T12-5）**：[`test-secrets.sh`](../../../tests/images/test-secrets.sh) 读取 `docker image save` 的结果，逐层扫描（#176 review）。
  合并后的文件系统不够：某一层写入、后面的层删掉的凭据仍随镜像发布（Containerfile 里就有这种模式：最后一个 `RUN` 删掉的
  `/usr/local/sbin/andromeda-apt-sources` 仍在下面的层里）。所以扫描每个层 tar 里的每个文件，被后面的层删掉的也在内；
  whiteout 标记本身不是文件。镜像配置也用同一组内容规则扫描：`Env`、`Labels` 和带着 build-arg 值的 `history[].created_by`。
  配置里的命中没有路径，不能写进例外。
  规则完整列在 [`image_checks.py`](../../../tests/images/image_checks.py) 的 `CONTENT_RULES` 与 `path_findings`：
  - 按内容，对每个普通文件：
    - PEM、OpenSSH、PGP 私钥，要求头部之后确有密钥数据，所以只写出头部字符串的解析代码不算；
    - 按公开前缀识别的令牌：GitHub、AWS access key ID、Anthropic、OpenAI、Google API key、Slack、GitLab、npm；
    - 验收测试的假 key 标记 `ANDROMEDA-CANARY-…`（T17 §4.4）；
    - 名为 `.npmrc` 或 `npmrc` 的文件里的 `_authToken`、`_auth`、`_password`。
  - 按路径：`.git`、`/etc/ssh/ssh_host_*`、`id_rsa` 等私钥文件名、`.git-credentials`、`.netrc`、`.pypirc`、`.docker/config.json`、`.aws/credentials`、
    `gh` 的 `hosts.yml`、`.kube/config`、非空的 shell 历史，以及非空的 `/etc/machine-id` 与 `/var/lib/dbus/machine-id`。
  - 报告里只写命中内容的 sha256 前缀，不打印命中内容本身。例外写在 [`secrets.allow`](../../../tests/images/secrets.allow)，每条要写理由；
    没有用到的例外会被报告。目前只有一条：`libgnutls` 内置的算法自检密钥（1 个 RSA、1 个 DSA、5 个 EC、5 个 PKCS#8），每份该库都相同。
  - **下限**：两种扫描都要求输入里有 `/etc/passwd`，且普通文件不少于 1000 个（`--min-files`）。否则一个空的或被截断的 tar 也会以 `files=0` 通过。
- `/etc/andromeda`、`/usr/lib/andromeda`、`/etc/profile*` 属 root 且其他用户不可写（T11 依赖后者防止登录脚本遮蔽钩子）；`andromedad` 启动时也检查前两者（T04 §4.14）。
- 构建输入全部固定：两个基础镜像 digest、apt 快照、Node 校验和、LISA 的 tag 与 commit 及其锁文件、`Cargo.lock`。
- CI 专用的验证单元随镜像发布但默认不触发（§6.3）；触发条件来自内核命令行或固件配置，二者都由宿主控制，宿主本来就可信。

### 4.16 平台差异

| 形态 | 差异 |
|---|---|
| 容器 `cli` / `gui` | PID 1 为 `andromeda-init`；没有 systemd、sshd、内核 |
| VM（通用） | systemd 启动特权助手与 `andromedad`；有 sshd、cloud-init；状态盘按 §4.11；串口 getty 不自动登录（root 没有口令，排障经 SSH） |
| macOS guest（`vm-gui` arm64，`--format macos`） | 同一份 rootfs，不另建镜像变体。内核参数 `andromeda.platform=macos`（T14 追加）触发生成器：`andromedad.service` 改用 `/etc/andromeda/andromedad.macos.toml`（`host_channel.kind = "vsock"`、`vsock_port = 7790`）并允许 `AF_VSOCK`；`/etc/andromeda/desktop.toml` 换成 `desktop.macos.toml`；mask cloud-init 与 sshd；`serial-getty@hvc0` 以 root 自动登录（宿主的救援终端，宿主即操作员，T14）；共享目录经 virtiofs 标签 `andromeda-shares` 挂到 `/mnt/host`（T14 §4.10），开启 Rosetta 时注册 binfmt（T14），二者的单元以对应的 virtiofs 标签存在为条件 |
| amd64 / arm64 | 内核包名、EFI 文件名、串口设备名（`ttyS0` / `ttyAMA0`）不同；其余一致 |

## 5. 配置项

构建参数（固定值只由 `update-pins.sh`、Renovate 或 `lisa.lock.toml` 的人工修改改写）：

| 参数 | 来源 | 说明 |
|---|---|---|
| `DEBIAN_SNAPSHOT` | Containerfile 默认值 | snapshot.debian.org 时间戳，每周推进 |
| `NODE_VERSION`、`NODE_SHA256_AMD64`、`NODE_SHA256_ARM64` | `lisa.lock.toml` `[node]` | Node 24 LTS 的最新补丁版本 |
| `LISA_REPO`、`LISA_TAG`、`LISA_COMMIT`、`LISA_VERSION` | `lisa.lock.toml` `[lisa]`（`LISA_VERSION` 由 tag 去掉 `v` 得到） | T11 §4.2.1 |
| `UID_ANDROMEDA`、`UID_LISA`、`GID_OPERATORS`、`GID_WS`、`UID_AGENT` | 默认 950、951、952、953、1000 | 00 §2.2 |
| `ANDROMEDA_VERSION`、`GIT_SHA`、`BUILD_ID`、`SOURCE_DATE_EPOCH` | `build.sh` 计算 | — |

实现说明（T12-7）：`update-pins.sh` 是 [`update_pins.py`](../../../images/linux/scripts/update_pins.py) 的包装，需要 Python 3.11 及以上（`tomllib`），用 `PYTHON` 指定解释器。它有三个开关，可以组合使用：

- `--node`：
  - 从 `nodejs.org/dist/index.json` 取锁文件当前大版本（24）的最新补丁版本。
  - 下载 `SHASUMS256.txt.asc`（明文签名），用 gpg 在临时目录里校验。公钥按 [`node-release-keys.txt`](../../../images/linux/scripts/node-release-keys.txt) 里的完整指纹从 keys.openpgp.org 取，取不到时退到 keyserver.ubuntu.com。指纹抄自 Node README 的“Release keys”一节，只收当前的发布者。
  - 签名有效还不够：`VALIDSIG` 的主钥指纹必须是表里的一个。
  - 两个架构的 sha256 只从校验通过的正文里读，然后只改写 `[node]` 表。
- `--snapshot`：把 `ARG DEBIAN_SNAPSHOT` 推进到当天 00:00 UTC。写入前确认该快照能提供 trixie 的 `InRelease`，并且只前进不后退。
- `--digests`：对每条 `FROM docker.io/…:标签@sha256:…` 向 Docker Hub 查询该标签当前的 digest（多架构索引）并改写。阶段别名不受影响。

任何一步失败都不写文件并以 1 退出。`--dry-run` 只报告不改写，`--summary <文件>` 写出一份 Markdown 列表，供刷新 PR 的正文使用。测试在 `tests/ci/test_update_pins.py`，不联网：其中 gpg 部分用临时生成的密钥覆盖三种情况，即表内签名者通过、表外签名者与篡改过的正文都失败。

运行期的配置是 `/etc/andromeda/andromedad.toml`（T04 §4.2）与 `gui` 的 `/etc/andromeda/desktop.toml`（T13），按 profile 与平台各一份；
`andromedad.toml` 各份之间只有 `profile`、`[host_channel]` 与 `listen.viewer` 不同：`cli` 设 `viewer = ""`，不开只读 viewer socket。
它是 0666、无认证的（00 §4.2），`agent` 在上面被当作 `viewer`，能读到它作为 `tool` 在控制 socket 上被拒绝的东西：脱敏后的审计与待确认事项（00 §2.3）；
它唯一的使用者是 Console 面板，`cli` 镜像里没有（T12-3 评审后）。
v0.2.0 的 `andromedad` 本身也默认不开它（协调方决定，2026-12-06，T04 §4.2）：省略或为空都不开，`cli` 的 `viewer = ""` 只是写明；`gui` 要给 Console 面板用，须在自己那份里写上套接字路径（T13）。
开着时 viewer 也只拿得到登记了脱敏器的行：`/v2/health`、`/v2/whoami`，审计按 F06 的白名单，待确认事项按 F04 §5.4；其余行对 viewer 一律 403（T04 §4.5）。

## 6. 测试计划

脚本放在 `tests/images/`（目录约定见 T17），共用 `tests/lib/assert.sh`、`markers.sh`、`qemu.sh`。

### 6.1 静态与构建期

| 测试 | 内容 |
|---|---|
| `test-layer-budget.sh static` | §4.8 |
| G-E1 | `lisa` 阶段的 `npm ci`（逐个 tarball 按锁文件的 sha512 校验）与 `os-cli` 层的 [`verify-lisa.py`](../../../images/linux/scripts/verify-lisa.py)（树等于锁文件；发布 tarball 是锁定的那个；LISA 包与它逐文件一致，只少 [`lisa-prune.txt`](../../../images/linux/lisa-prune.txt) 所列）；测试 `tests/ci/test_verify_lisa.py` |
| `andromedad --check` | 在构建中执行 |
| 单元文件测试 | `crates/andromeda-daemon/tests/unit_file.rs`（§4.10） |
| shellcheck | `images/linux/**/*.sh`、`vm/rootfs/usr/libexec/andromeda/*`、生成器脚本 |

### 6.2 容器启动（`tests/images/test-container-boot.sh <镜像引用>`）

以 `--cpus=2 --memory=6g --memory-swap=6g --stop-timeout 45`、两个新建的命名卷启动，逐项断言并输出 `ANDROMEDA_TEST_<项>_OK`；
失败时打印 `docker logs` 尾部与 `andromeda doctor --json`：

| 序 | 断言 |
|---|---|
| 1 | 60 秒内 `andromeda --quiet whoami` 返回 0；记录 `ANDROMEDA_STARTUP_OBSERVED form=container seconds=…`，对照 `budgets.toml`（G-A3） |
| 2 | PID 1 是 `andromeda-init`；`andromedad` 以 UID 950 运行（init 第 5 步落地之前是 pending，见下文现状）；除 init 之外的 root 常驻进程只有特权助手及其 apt 工作进程（T06 §4.4.3，后者必须是助手的子进程），在助手的启动自检结束后判定；从 `/proc/<pid>/status` 看，助手的 `CapEff`、`CapPrm`、`CapBnd` 都是 KILL、SETGID、SETUID（`0xe0`），`CapInh`、`CapAmb` 为 0，`NoNewPrivs` 为 1；apt 工作进程的 `CapEff` 为 0，`CapBnd` 是 CHOWN、DAC_OVERRIDE、FOWNER、FSETID、SETPCAP、SETFCAP（`0x8000011b`） |
| 3 | `getent` 得到的账户、组、ID、HOME 与 00 §2.2、T06 一致；`agent` 不在 `andromeda-operators`；`sudo`、`bwrap` 不存在 |
| 4 | 状态卷内目录的属主与模式与 00 §3.3 逐项一致；`/run/andromeda` 下各 socket 的模式与 00 §3.2 一致；特权助手的状态目录 `/var/lib/andromeda-sandbox` 在运行时仍是 root 所有、0700（T06 §4.4.3） |
| 5 | 两卷场景：`$ANDROMEDA_HOME/workspace` 是指向 `/workspace` 的符号链接；另跑一次单卷场景：`/workspace` 是符号链接 |
| 6 | G-F1：`dpkg-query -W -f '${Package}\n'` 与 `tests/images/display-packages.deny` 无交集 |
| 7 | 无状态：同一镜像、全新的卷再起一个容器，首次初始化成功；助手的启动自检结束后，`docker diff` 的改动只落在 `/run`、`/tmp` 与两个卷 |
| 8 | setuid 白名单；镜像内密钥特征扫描为空；`/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/package.json` 的版本等于 lock |
| 9 | `docker restart` 后当前代际不变；`andromeda audit verify`（M2 起）通过 |
| 10 | `docker stop` 在 45 秒内结束，退出码 0，审计里有 `daemon.stopping`。第 5 步已由 T04-7 落地，所以要求 0。`DAEMON` 等待期间 `andromedad` 从没运行，`andromeda-init` 以 128 + TERM 即 143 退出（T04 §4.11），那时要求 143、把退出码 0 记为 pending（`STOP_EXIT`） |
| 11 | （M2）`packages.toml` 含一个 `[[apt]]` 包：重启容器后已安装；换成 `BUILD_ID` 不同的镜像、挂同一组卷再启动后仍已安装 |
| 12 | 直接运行 `lisa` 不启动任何东西（退出 2，指向 `andromeda chat`，不生成 `/root/.lisa`），`lisa --version` 仍可用（`LISA_DIRECT`）；宿主经 `docker exec -i … andromeda chat pipe` 取回 LISA 的首页，外来 `Host` 回 403，断开后不留进程，`agent` 与 `lisa` 退出 4（`CHAT`，T10 §4.6.12） |

足迹（G-A1、G-A2）由 T17 的足迹门负责，本脚本不测。

**现状（T12-5）**：`tests/images/` 已有以下脚本。每个脚本都接受一个镜像引用，并用 [`tests/lib/assert.sh`](../../../tests/lib/assert.sh)
与新增的 [`tests/lib/image.sh`](../../../tests/lib/image.sh)：后者负责检查镜像是否存在（缺少就失败，不跳过）、创建只创建不启动的容器，以及退出时清理。
容器与卷按 `${ANDROMEDA_TEST_PREFIX}-<用途>-<pid>` 命名。各脚本与上表的对应关系如下：

| 脚本 | 对应 | 说明 |
|---|---|---|
| [`test-layer-budget.sh`](../../../tests/images/test-layer-budget.sh) | §4.8、G-A3 | 见 §4.8 的现状 |
| [`test-display-packages.sh`](../../../tests/images/test-display-packages.sh) + [`display-packages.deny`](../../../tests/images/display-packages.deny) | 第 6 项、G-F1 | 读镜像的 `/var/lib/dpkg/status`（`docker cp`），范围与 `dpkg-query -W` 相同（除 not-installed 以外的全部包）；拒绝表的每行是包名或 shell 通配，并带理由 |
| [`test-setuid.sh`](../../../tests/images/test-setuid.sh) + [`setuid.allow`](../../../tests/images/setuid.allow) | 第 8 项 | 见 §4.15 |
| [`test-secrets.sh`](../../../tests/images/test-secrets.sh) + [`secrets.allow`](../../../tests/images/secrets.allow) | 第 8 项 | 见 §4.15 |
| [`test-container-boot.sh`](../../../tests/images/test-container-boot.sh) | 第 1–5、7、9–12 项与第 8 项的 LISA 版本，另加 `HEALTHCHECK`、`INIT`（init 第 1–4 步：特权助手的 socket 出现）与 `DOCTOR`；第 2 项里除 init 外允许的 root 常驻进程是特权助手及其 apt 工作进程（T06 §4.4.3，且必须是助手的子进程、程序是 `andromeda-sandbox` 或 `/proc/self/exe`、参数以 `apt-worker` 开头），两者的能力集从 `/proc/<pid>/status` 断言；`DAEMON` 另从 `andromedad` 的 `/proc/<pid>/status` 与 `/proc/<pid>/limits` 断言它没有任何能力（`CapInh`、`CapPrm`、`CapEff`、`CapAmb` 为 0）、`NoNewPrivs` 为 1、附加组恰为内核账户的组（`id -G` 去掉主组）、core 为 0、nofile 为 65536（#278 评审）；第 4 项另查 `/var/lib/andromeda-sandbox` | 镜像里没有 `/usr/bin/andromeda-init`（T04-7）时输出 `ANDROMEDA_TEST_CONTAINER_BOOT_PENDING`，以 **77** 退出；文件在但没有执行位是失败。脚本里的 `WAITING_*` 列出镜像还做不到的启动步骤及落地它的任务：现在没有条目：第 11 项的 `PACKAGE_STEP`（T08-10，#378 的生产 `Applier` 与 #380 的软件包步骤）已清空；原来的 `APPROVALS`（T04-10，`/v2/approvals`）已删掉而不是清空：`DOCTOR` 要求完全主体分离，这时操作员自己的变更直接允许（T02 §4.10 第 3 行），本测试走不到批准，也就判断不了这一步（#389 评审 M1），见下面第 11 项的现状。`GENERATION`（`andromedad` 第 8 步激活当前代际、把 `$ANDROMEDA_HOME/harness` 指向它的视图）随 T04-4 第三部分（#274）清空，`harness` 链接成为硬检查；等待期间它报为待定 `STATE_LAYOUT_HARNESS`，而且不得存在、出现即失败，这一绊线改在恢复了该条目的脚本副本上测（`run_with_waiting`）。`DAEMON`（init 第 5 步）随 T04-7 后续（#278，init 经 T06-15 的启动器启动 `andromedad`）清空，第 5 步的各项已是硬检查，`DOCTOR` 也随之走在线分支。现状（T10-6）：`DOCTOR` 已是硬检查：`andromedad` 未启动时要求 `doctor` 走离线分支（退出 3、JSON 报告里 `daemon` 失败并带 `offline`，socket 不存在、`andromedad --check` 以 0 退出、没有 `startup_failure`）；启动后要求退出 0 或 8，`daemon`、`api_version`、`identity` 通过，`providers` 必须失败（`GET /v2/models/providers` 已挂上，#453；新容器还没有 key，doctor 报 `ProvidersNoKey`），此外没有失败项，`skip` 只允许脚本里 `PENDING_SKIPS` 列出、并写明落地任务的检查（`posture` T07-10，`sandbox` 与 `services` T04-6，`approvals`、`disk` T04-3；`providers` 随 T05-13（#453）成为硬检查；`generation` 随 T04-16 的 health `generation` 对象成为硬检查），每项经 `pending_item` 报为 `DOCTOR_<名称>` 待定，所以还有这样的检查时整次运行是 `…_PARTIAL`，不会是 `…_OK`；`operator_tty`（`docker exec` 下没有终端）是允许的 skip，不是待定步骤；列着的检查不再 skip 时测试失败，条目不会比步骤活得更久。依赖这些步骤的检查输出 `ANDROMEDA_TEST_<项>_PENDING reason=<任务>:<原因>`，不算通过，最后一行是 `…_PARTIAL` 而不是 `…_OK`；`images.yml` 为每一项发一条 `::warning`，并在 step summary 里列出（退出 77 时只有整次运行的那一条 notice）。落地某一步的 PR 清掉对应条目，这些检查随之变成硬检查。条目不会比步骤活得更久，也不会掩盖别的失败（#242 review）：`DAEMON` 列着时，每次启动（含 restart）init 记录的第 5 步结果都必须是它为该任务给出的拒绝（#214 的 `StartFailed("andromedad", "… needs T06-15 …")`；`Started` 或别的 `StartFailed` 立即失败），首次启动后与 `docker stop` 之前都不能有 `andromedad` 进程或 `andromedad.sock`。`DAEMON` 列着时 `G-A3/container-start` 不能是 enforced（`tests/ci/test_images.py`，见 T17 §4.8.2）；它清空后这一部分已改为 enforced，等待机制改在恢复了 `WAITING_DAEMON` 的脚本副本上测（`run_waiting`） |
| [`test-sbom.sh`](../../../tests/images/test-sbom.sh) | §4.13（T12-6） | 参数是镜像与它的 SPDX JSON SBOM；检查 SBOM 的内容与镜像里的许可说明，见 §4.13 的现状 |
| [`test-upgrade.sh`](../../../tests/images/test-upgrade.sh) + [`upgrade.py`](../../../tests/images/upgrade.py) | F07 §3.7 | 用已发布的上一版镜像（按 digest 固定在脚本里）启动，录入一把假 key、应用一个变更、在沙箱里写一个文件；同一组卷换成被测镜像，再换回上一版。每次启动后：代际不倒退、变更仍生效、key 仍在、文件仍在且沙箱能续写、审计链完整并且变长、`doctor` 没有新的失败项；被测镜像上 `andromeda chat` 可用。总时限 600 秒。每次发布之后把脚本里的 digest 换成新版本的 |

**第 11 项的现状（T12-8）**：在第 10 项之后、`andromedad` 运行时才做（`DAEMON` 等待时报为待定）。变更经控制 socket 由镜像里的 Python 提出。CLI 的 `andromeda change`（T10-13，#303）已在 main 上，但不能直接替换：`change propose --from DIR` 把整个域目录按当前代际的有效内容算成 put 与 delete，只加一个文件就得在这里重建整个 andromeda 域（出厂层加覆盖层）；直接走 socket 只 put `packages.toml` 一个文件，并在同一个进程里以 JSON 读到记录的状态、决定、校验与 `result`（#389 评审 M5）。
- 以 `$ANDROMEDA_HOME/generations/current` 为基础代际，在当前的 `packages.toml` 末尾加一个 `[[apt]]`（GNU `hello`：小，只依赖 libc，镜像里没有；改之前已安装即失败）。
- 批准：`DOCTOR` 的硬检查要求 `posture.principal_separation` 为 `full`，这时操作员自己的变更按 T02 §4.10 第 3 行直接允许：提出时就是 `approved`，不经过 `/v2/approvals`（CI 日志里也没有批准）。提出后还在等批准（`awaiting_approval`）就失败：那不是这个姿态该有的结果；T02 若改成询问，第 11 项要先批准再应用（#389 评审 M1）。
- `apply` 先看变更的状态，再看应用器：`awaiting_approval` 的变更在看软件包步骤之前就答 422 `approval_required`（`changes.rs` 的 `apply`）；只有 `approved` 的变更才可能答 503 `apply_unavailable`（`not_wired`，没有应用器或没有软件包部分，T08-7 #378）。要求 200 `applied`；记录的 `result` 写着 `verified: false`（代际成了当前却没通过验证，`verification_unrecovered`）是失败，报出 `code` 与 `message`，不算通过（#389 评审 M2、M3）。
- 包装在哪儿，看通道：软件包通道可用时（CI 里出网代理在跑），软件包步骤在 `apply` 时就装，`packages.present` 验证过；通道不可用时变更留到下次启动由 `andromeda-init` 装（校验结果 `package_next_start`）。脚本按 `apply` 之后包在不在区分两种情况，`OK` 行写 `installed_at=apply|restart`；它必须与校验结果一致：没有 `package_next_start` 就得是 `apply`，有就得是 `restart`，不一致即失败并写明两者（唯一正当的情形是通道在提出与应用之间变了）。`docker restart` 之后都要求已安装，但证明的东西不同：`apply` 时装的，重启只证明根文件系统熬过了 `docker restart`，这次启动 init 的 `packages-apply.json` 必须是本镜像的 `build_id`、没有失败、也没有装这个包；留到下次启动的，这次启动的报告必须装了它。这次启动与下面那次的就绪时限是 `APT_READY_SECONDS`（300 秒），因为 init 在特权助手之前先跑 `apt-get update` 与安装（#389 评审 M4）。
- 证明 init 会补装的是换镜像那一步：以 `--network none` 构建一个只改了 `image.json` 的 `build_id` 与标签的镜像（先确认它本身没有这个包），停下原容器，用它挂同一组卷再启动：已安装，而且 init 这次启动的 `packages-apply.json` 写的是新的 `build_id`、装了这个包、没有失败。
- 等待条目：没有软件包步骤（`not_wired`）在 `PACKAGE_STEP` 列着时报待定，否则失败；条目不会比步骤活得更久：变更应用了而 `PACKAGE_STEP` 还列着就失败并提示清掉条目。条目已清空（#378、#380 已进 main），第 11 项是硬检查；待定与绊线改在恢复了条目的脚本副本上测（`run_with_waiting`，每个条目必须恰好替换一次）。
- 整次运行的时限 `BOOT_DEADLINE_SECONDS` 从 600 秒放宽到 900 秒（`tests/ci/timeout-chains.toml` 仍在两条链的预算之内）。
- 单元测试（`tests/ci/test_images.py`）：假 docker 默认按真实运行的样子回答（`applied 2 -`：直接允许、`apply` 时就装），另覆盖留到下次启动的情形、待定（退出 0、最后一行 `…_PARTIAL`）、条目的绊线、清掉条目后的失败、等批准的变更失败、未验证的 `applied` 失败，以及对抗情形（改之前已装、重启后没装、重启那次 init 的报告不对、新镜像本身已有、新镜像的容器里没装、init 的报告过期或有失败或缺失、构建失败）；`AptChangeTests` 用一个按 main 的顺序回答 `apply` 的假控制 socket 跑容器里那段 Python。

与上表的出入：

- 第 6 项与第 8 项的两种扫描不需要运行中的容器，所以作为独立脚本，`images.yml` 每次构建都运行它们。启动测试不重复这几项。
  这样在 `andromeda-init` 落地之前，G-F1、setuid 与密钥扫描就已经生效。三个静态脚本都不在镜像里运行任何程序，因此能检查任一架构的镜像。
- 启动测试需要三个之后里程碑的 CLI 命令：第 9 项的 `gen list`、`audit verify`，第 10 项的 `audit query --kind daemon.stopping`。
  镜像里的 CLI 还没有某个命令时（`andromeda <命令> --help` 以 clap 的 "unrecognized subcommand" 用法错误、状态 2 退出），对应的检查输出
  `ANDROMEDA_TEST_<项>_PENDING`，其余检查照常判定。CLI 的其他失败（崩溃之类）是失败，不是 pending（#176 review）。
- **健康检查**：启动测试断言镜像配置里有 `HEALTHCHECK`，并且 Docker 在 60 秒启动期内（留 5 秒余量）把容器报告为 `healthy`；
  报告为 `unhealthy` 立即失败。这一项也覆盖 §4.6 里 OCI media type 是否保留 `HEALTHCHECK` 的问题。
- `docker diff` 的输出先存进变量，它失败时 STATELESS 失败，而不是读到空输出照样通过。
  第 10 项判定的是 `daemon.stopping` 记录数比停止前多。
- **助手的启动自检**（#242 review）：助手的 socket 在启动自检之前就已出现（T06 §4.4.1）。自检期间，助手下面有 root 身份的启动器（`andromeda-sandbox run …`）
  与 apt 通道以 root 运行的 `selfcheck`，`/var/tmp` 下也有它的探测目录，结束后都会消失。所以第 2 项与第 7 项的 `docker diff` 都在自检结束后才取：
  反复取进程表，直到连续两次相同、且助手下面（任意深度）没有 `run` 或 `selfcheck` 进程为止，以 60 秒为限。
- 整个运行由 `BOOT_DEADLINE_SECONDS=600` 限时，`check_timeout_budget.py` 从 `images.yml#container` 的超时链读取它。
- 启动测试至今没有在真实镜像上跑通过，因为还没有 `andromeda-init`。它的判定逻辑由 [`test_images.py`](../../../tests/ci/test_images.py) 用一个替身 `docker` 演练。
  那个替身按 00 §2.2、§3.2、§3.3 应答，并演练了 77、通过、各种失败（含没有执行位的 `andromeda-init`、CLI 崩溃、`docker diff` 失败、
  没有 `HEALTHCHECK`、`unhealthy`）与清理。各列表与 `image_checks.py` 也在同一文件里用合成的归档测试，包括“第 1 层加入、第 2 层删除”的密钥和带文件能力的文件。
- 镜像的权限性质另由 [`test_linux_image.py`](../../../tests/ci/test_linux_image.py) 静态检查（#167 review 转来的后续项）：三个账户的 ID、HOME、shell、组，
  四个 `install -d` 的模式与属主，`cli` 及其基础阶段没有 `VOLUME`、`EXPOSE`、`CMD`、`USER`，`ENTRYPOINT` 是 `andromeda-init`；
  `stage-andromeda.sh` 对一个替身二进制目录运行，检查 shim 的内容、没有组或其他人可写的文件、复制目录树时拒绝符号链接、`image.json` 的校验。

### 6.3 VM 启动（`tests/images/test-vm-boot.sh <system.qcow2> <arch>`）

- QEMU：`-smp 2 -m 6144`；系统盘用一次性 overlay，另附一块全新的 8 GiB 空白 qcow2 作状态盘；`-netdev user`；`-serial file:serial.log`；
  `-fw_cfg name=opt/andromeda/ci,string=1`。amd64 用 `q35` + OVMF，arm64 用 `virt` + AAVMF。加速器沿用 `select_qemu_acceleration`
  （没有 KVM 默认拒绝，`ANDROMEDA_ALLOW_TCG=1` 才走 TCG，TCG 下不判启动时间）。
- 固件：`tests/lib/qemu.sh` 增加按架构选择，arm64 默认 `/usr/share/AAVMF/AAVMF_CODE.fd` 与 `AAVMF_VARS.fd`（包 `qemu-efi-aarch64`，待核实）。
- 客体侧：`andromeda-ci-verify.service`（`Type=oneshot`，`TimeoutStartSec=5min`，`ConditionKernelCommandLine=|andromeda.ci=1`、
  `ConditionPathExists=|/sys/firmware/qemu_fw_cfg/by_name/opt/andromeda/ci/raw`，`qemu_fw_cfg` 模块由 `modules-load.d` 加载），
  运行 `/usr/libexec/andromeda/ci-verify`，向第一个存在的串口设备（`ttyS0`、`ttyAMA0`、`hvc0`）输出 marker；阶段记录在系统盘的
  `/var/lib/andromeda-ci/phase`；数值放在单独的 `ANDROMEDA_METRIC …` 行，marker 本身是固定字符串。
- 宿主侧沿用 `test-install.sh` 的轮询：读规范化后的日志，见到 `ANDROMEDA_.*_FAILED` 即失败，见到 `ANDROMEDA_VM_E2E_OK` 后用
  `require_marker_sequence` 断言下列 marker **各出现一次且按序**：

```text
ANDROMEDA_VM_BOOT_OK phase=first-boot
ANDROMEDA_STATE_VOLUME_OK phase=first-boot formatted=yes
ANDROMEDA_DAEMON_READY_OK phase=first-boot
ANDROMEDA_POSTURE_OK phase=first-boot boundary=vm
ANDROMEDA_SPAWNER_FLOOR_OK phase=first-boot
ANDROMEDA_GENERATION_OK phase=first-boot current=1
ANDROMEDA_VM_BOOT_OK phase=reboot
ANDROMEDA_STATE_VOLUME_OK phase=reboot formatted=no
ANDROMEDA_DAEMON_READY_OK phase=reboot
ANDROMEDA_GENERATION_OK phase=reboot current=1
ANDROMEDA_VM_E2E_OK
```

- 超时嵌套由 T17 的 `check_timeout_budget.py` 解析：单元 5 分钟 + 约 2 分钟启动开销 = 每次启动 7 分钟；两次 14 分钟 < 脚本的
  `BOOT_DEADLINE_SECONDS=1080`（18 分钟）< 工作流 job 的 `timeout-minutes`。
- 直接引导用例：`-kernel …-vmlinuz -initrd …-initrd.img -append "$(cat …-cmdline.txt) andromeda.ci=1"`，`rootfs.ext4` 作第一块 virtio 盘，
  只断言第一阶段的六个 marker。另以 `andromeda.platform=macos` 追加参数跑一次 arm64 用例，断言生成器生效（`andromedad` 以 macOS 配置启动、cloud-init 被 mask）。
- （M5）升级用例：版本 N 的系统盘完成首次启动后换成 N+1 的系统盘、保留状态盘再启动，断言 `ANDROMEDA_UPGRADE_OK`、代际与审计链连续、
  `[[apt]]` 包被补装。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T12-1 | `measure-lisa` 目标：`debian-base`、`node`、`lisa`（#413 前还有 `lisa-build`）与最小 `os-cli`；`read-lock.py`；供 T17 足迹脚本使用 | T11 的 `lisa.lock.toml` | M0 | 2 人日 |
| T12-2 | `images/linux` 骨架、`build.sh`、`.dockerignore`；`rust-builder`、`payload-cli`、`cli` 目标；`apt-sources.sh`、`fetch-node.sh` | T04-1、T06 的二进制、T18 | M1 | 3 人日 |
| T12-3 | `cli.txt`、账户、目录、只读文件布局、垫片、`stage-andromeda.sh`、`image.json`、标签、入口、健康检查 | T12-2、T11 | M1 | 2.5 人日 |
| T12-4 | 多架构：原生 runner 构建、按 digest 推送、合并清单；缓存配置 | T12-2、T17-5 | M1 | 2 人日 |
| T12-5 | `tests/images/`：`test-container-boot.sh`、`display-packages.deny`、`test-layer-budget.sh`、setuid 与密钥扫描 | T12-3 | M1 | 4 人日 |
| T12-6 | SBOM 内容断言；`cargo about`、Node 与 npm 许可收集；copyright 文件断言 | T12-3、T17-12 | M1 | 3 人日 |
| T12-7 | `update-pins.sh`（改写 `lisa.lock.toml` 的 `[node]` 与 Containerfile 的快照日期）；`check-pin-freshness.sh` 扫描新 Containerfile | T12-2、T17-4 | M1 | 2 人日 |
| T12-8 | `[[apt]]` 启动时应用的镜像侧条件与容器测试第 11 项 | T04 的 `--apply-apt`、T08-10 | M2 | 1.5 人日 |
| T12-9 | `os-gui`、`payload-gui`、`gui` 目标；`andromedad.gui.toml`、`desktop.gui.toml`、字体配置 | T13 的包清单 | M3 | 2 人日 |
| T12-10 | VM 层与全部单元、`state-setup`、cloud-init、sshd 配置；单元文件测试（含助手单元的四条下限与 `systemd-analyze verify`，§4.10） | T04、T06 | M3 | 4 人日 |
| T12-11 | `build-disk.sh`（`disk`、`direct`、`macos` 三种格式）与 `repart.d`；两个架构 | T12-10 | M3 | 5 人日 |
| T12-12 | `test-vm-boot.sh`、`ci-verify`（含助手单元下限的探测、单元下的 apt 安装与终端派生，§4.10）、`qemu.sh` 的 arm64 支持；直接引导用例 | T12-11 | M3 | 4 人日 |
| T12-13 | macOS guest：平台生成器、`andromedad.macos.toml`、`desktop.macos.toml`、`hvc0` 救援登录、`/mnt/host` 与 Rosetta 单元 | T14、T04-14 | M3 | 2.5 人日 |
| T12-14 | GPL 源码包收集（snapshot.debian.org 上的精确源码版本）、清单与注解，`images.yml` 每次提交的 `:sha-<短号>-sources` 与 `:edge-sources`（先源码后镜像），npm 原生二进制检查；VM 升级用例；发布集成（`:<版本>-sources`、VM 源码、发布资产后备，随 T17-14） | T17-14（仅发布集成） | M5 | 3 人日 |

合计约 41 人日。

**现状（`cli` 目标没有缺口）**：T04-7 的 `andromeda-init`、T11-9 的 `lisa-shim` 与 T10-19 的 `completions` 都已落地，`build.sh --target cli` 构建的镜像能启动，由[启动测试](../../../tests/images/test-container-boot.sh)在两个架构上核对（§6.2 的现状）。
`payload-cli` 因此以 `--strict` 运行 `stage-andromeda.sh`：四个二进制（`andromeda`、`andromedad`、`andromeda-sandbox`、`andromeda-init`）、上面两个子命令、`crates/andromeda-harness/defaults` 与 `third-party/rust.html` 缺任何一项，脚本都按名报告并以 1 退出，构建失败。
早先不带它，缺了 `andromeda-init` 或特权助手也能构建出镜像，要等启动测试才发现，而那项测试把没有 `andromeda-init` 的镜像当作 pending（77），不是失败。

- 没有调用者依赖宽松模式：仓库里只有 `payload-cli` 调用这个脚本（`measure-lisa` 不经过它），`main` 上 2026-12-22 的 [`images.yml` 运行 50968494460](https://github.com/oratis/Andromeda/actions/runs/50968494460) 里两个架构都暂存了 46 个文件、没有报告缺口。
- `test_linux_image.py` 的 `StageScriptTests` 用替身二进制，不带 `--strict`。宽松模式留给还没做完的 profile 与平台（T12-9 的 `gui`、T15）。

不在本批范围、也未装入的：`gui` 与 VM 目标（T12-9 起）。

## 8. 完成定义

- `cli`、`gui` 两个镜像在 amd64、arm64 上都能由 `build.sh` 一条命令构建，并以多架构清单发布；
- §6.2 全部断言在两个架构上通过；G-F1、G-E1 在每次构建中执行；
- VM 的 raw、qcow2、直接引导与 macOS 产物在两个架构上由 §6.3 验证，marker 序列通过；
- 层与体积预算由 `test-layer-budget.sh` 强制，实测值进入 `budgets.toml` 的校准记录；
- 每个发布物都有 SBOM，覆盖 dpkg、Node、npm、Rust 四类组件；GPL 源码包作为 OCI 制品与镜像并列提供，推送不了时作为发布资产提供；
- 两个基础镜像 digest、快照日期、Node 校验和都有自动刷新路径，且至少一次刷新 PR 已被实际提出（supply-chain.md 的验收信号）。

## 9. 未决问题

1. **`cli` 是否预装编译工具**（gcc、g++、make、libc6-dev）。它们是 `cli` 包清单中体积最大的一组；不装则 agent 遇到原生模块要先装 `[[apt]]` 包，而 apt 包要到下次启动才生效（T06）。M0 实测体积后定。
2. **通用 VM 是否预装 cloud-init。** 它带一批 Python 依赖并可能拉长启动时间；不装则云主机上只能靠预置的 SSH 公钥登录。倾向：装。
3. **arm64 托管 runner 的可用性与费用**，决定 §4.7 用原生构建还是交叉编译退路。
4. **快照服务不可用时的策略。** 目前是失败而不退回滚动源；若在 CI 中频繁限流，改为“滚动源 + 记录完整的 dpkg 清单”（Tier C）。
5. **GPL 源码提供方式：已决定，OCI 制品与镜像并列，发布资产为后备**（仓库所有者授权的协调会话，2026-12-06；仓库所有者同日确认：“全部按照推荐进行”，ghcr 的包随之公开，见 T17 §4.8.2）。不采用书面提供。
   **正式发布要等 T12-14，预发布不等（协调方，2026-12-06）**：`release.yml` 拒绝没有已发布源码制品的正式版标签；`-rc`、`-beta` 预发布可以先发，说明里写明 Debian 快照日期与 snapshot.debian.org 上对应源码的位置（T17 §4.8.5）。T12-14 因此提前。
   T12-14 已实现（§4.13 的现状）：此后每个标签都带 `:<版本>-sources`，预发布也一样。
   理由：源码按提交与发布打标签，与镜像一一对应，清单里记着镜像的摘要；同一个仓库，可见性与镜像相同，保留按 §4.13 的规则（有带标签的镜像就不删源码）。每次推送 main 的 `:sha-<短号>-sources`、`:edge-sources` 已确认（2026-12-06）。做法见 §4.13。发布那部分（`release.yml` 的 `sources` job、发布资产、签名）随 T17-14；Q9 已于 2026-12-06 决定（T17 §4.10）。
6. `andromedad.service` 的 `ProtectProc` 取值取决于 T07、F04 是否读其他进程的 `/proc`。
7. **镜像里的 setuid 程序：已决定，一个都不留**（仓库所有者授权的协调会话，2026-12-06，选项 A；仓库所有者同日确认：“全部按照推荐进行”）。已在 T12-5（#176）实现。T06 §10 第 9 条与本文 §4.15 由此一致。
   `cli` 的 `os-cli` 阶段在装包的同一层里对这 13 个文件 `chmod u-s,g-s`（不删文件、不新增层），构建时再查一遍；[`setuid.allow`](../../../tests/images/setuid.allow) 清空，`test-setuid.sh` 对任何 setuid/setgid 文件都失败。
   代价：`su`、`passwd`、`chsh`、用户挂载等在容器里不能再由非 root 使用；`ssh-keysign` 的基于主机的认证不再可用；`ssh-agent` 不再以 setgid 防 ptrace。
   `agent` 本来没有口令，也不需要 `su`；沙箱启动器对工具进程设置了 `no_new_privs`（T06 §4.5.2 第 5 步），对它们来说 setuid 位本来就不生效。去掉这些位，让沙箱之外的进程也没有这条提权路径。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 | 本文目前按什么写 |
|---|---|---|---|
| 1 | 00 §3.1 | 登记 `/usr/lib/andromeda/image.json`、`/usr/lib/andromeda/footprint/budgets.toml`（同 F06 §11 第 2 条）、`/usr/share/doc/andromeda/`；LISA 相关路径按 T11 §12 第 2 条 | §4.4 |
| 2 | 00 §3.1 | 登记数据文件在仓库里的源位置：`crates/andromeda-policy/builtin/<平台>.toml`、`crates/andromeda-gateway/builtin/providers.toml`、`crates/andromeda-harness/defaults/`；`integrations/lisa/` 下的已由 T11 §4.1 给出 | §4.2 按这些路径写，以各模块定稿为准 |
| 3 | 00 §3.3 | 写明 `/workspace` 是规范路径；`$ANDROMEDA_HOME/workspace` 可以是指向它的符号链接，或反过来（与 T02 §10 第 7 条一致） | §4.5 |
| 4 | 00 §3.3、T04 §4.11 | 规定两个卷根本身的处理：空且属主不对则修正，非空且不对则拒绝 | §4.5 |
| 5 | 00 §1.3、T04 §4.11、§4.15 | `andromeda-init` 增加两个非 PID 1 模式：`--prepare`（第 2–3 步加建 `/run/andromeda`、`/run/andromeda-desktop`）与 `--apply-apt`（§4.12），供 VM 的两个单元调用，容器与 VM 共用一份实现；T04 §4.15 “Linux VM 不使用 `andromeda-init`”相应改为“只以这两个模式使用” | §4.10、§4.12 |
| 6 | F07 §4.4 | 镜像变化后的软件包处理改为按 T06 §4.4.3：`[[apt]]` 由 root 在启动时补装（本文 §4.12），用户级 npm 包在 `${agent_home}` 里自然保留；“经执行器 `package-install` 档位重放 apt”与 T06 冲突，`kernel/packages/state.json` 不再需要 | §4.12 |
| 7 | 00 §7 | 登记事件名 `packages.replayed`（`andromedad` 读 `/run/andromeda/packages-apply.json` 后写入） | §4.12 |
| 8 | T04 §4.11 第 1 步 | 任意 UID 的容器平台上不是 root 时，按 02 §6.1 进入降级姿态（单 UID，类似 Android），而不是报错退出 | 报错退出 |
| 9 | T04 §4.2 | 规定 `andromedad --check` 在没有状态卷时（镜像构建期）的退出码，或增加 `--config-only` | §4.2 在构建中调用 `--check` |
| 10 | 03 §6 | VM 发布物命名带上 profile：`andromeda-<版本>-<profile>-<架构>.{raw.zst,qcow2}`，直接引导产物加 `-vmlinuz`、`-initrd.img`、`-rootfs.ext4`、`-cmdline.txt` 后缀 | §4.9 |
| 11 | T14 §4.4 | 系统盘采用“退路”方案的可写 ext4（每个应用版本一份可写副本），不用只读 erofs：guest 需要可写根装 `[[apt]]` 包、写 journald 与 machine-id；只读根的 overlay 上层若放在 `andromeda` 可改的目录里，会让 `andromeda` 能替换 root 运行的二进制 | §4.9 |
| 12 | T14 §10 第 7 条 | macOS 部署配置的选择方式定为内核参数 `andromeda.platform=macos` 加 systemd 生成器，不另建镜像变体 | §4.16 |
| 13 | T07 | 姿态读取 `/run/andromeda-state-setup.json`，VM 没有独立状态盘时警告；容器里 `/var/lib/andromeda` 不是挂载点时同样警告 | §4.11 |
| 14 | T04 | 写明 `andromedad` 的 umask 与需要共享的文件的显式权限，使容器与 VM 两种形态一致 | `UMask=0022` |
