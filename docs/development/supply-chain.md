# 供应链分级与输入稳定性

本文说明 Andromeda v0.2 的构建输入怎样固定、谁来刷新、刷新失败时怎么办。
权威的输入表在 [T17 §4.9](../v0.2/dev/T17-tests-ci-release.md#49-供应链)，本文是它的运维说明：分级的理由、
每个输入现在的状态、自动化各部分的位置，以及 pin 失效时的处理步骤。v0.1（Fedora bootc）时期的调查结论在文末“历史”一节，细节见 git 历史。

## 为什么需要分级：一次真实故障

v0.1 曾把 `quay.io/fedora/fedora-bootc:44` 按 `@sha256` 固定。Fedora 几天内就会从 quay.io 回收被取代的 digest，
于是这个 pin 变成 `manifest unknown`，**所有构建同时失败**（Actions run 30702410393），最后只能先解绑止血（`d27cefa`）。

教训不是“不要 pin”，而是：

> **先有刷新自动化，再 pin。** 没有刷新机制的 digest pin 是定时炸弹，不是防线。

不同输入的风险类别不同，手段也应该不同：把几百个系统包逐个固定版本，和把一个基础镜像固定 digest，成本与收益不在一个量级。

## 分级定义

| 级别 | 手段 | 适用条件 | 失败模式 |
|---|---|---|---|
| **A** | 固定（digest、校验和、版本）**加自动刷新** | 少量、单点的引用 | 不刷新则老化，漏掉安全修复；上游回收则构建中断 |
| **B** | 快照（而非逐项固定） | 数量大、逐项固定无法维护的包集合 | 同一 commit 今天和明天构建出不同产物 |
| **C** | 记录（而非固定） | 宿主工具链，不由本仓库控制 | 行为静默漂移，事后无法归因 |
| **D** | 签名 | 会被真实用户拉取的发布物 | 仓库或 tag 被攻陷，就会分发被篡改的产物 |

A 级的顺序是硬约束：① 接入刷新自动化 → ② 证明它确实能开出 PR → ③ 固定 → ④ 用新鲜度检查兜底。跳过 ①② 直接 ③，就是上面那次故障。

## 输入清单（v0.2）

| 输入 | 位置 | 级别 | 固定方式 | 刷新 | 状态 |
|---|---|---|---|---|---|
| `debian:trixie-slim`、`rust:<版本>-trixie` | [`images/linux/Containerfile`](../../images/linux/Containerfile) 的 `FROM` | A | digest | [`pins.yml`](../../.github/workflows/pins.yml) 的 `--digests`（Renovate 生效前），之后由 Renovate 的 dockerfile manager 接手 | 已固定；Docker Hub 保留历史 digest，风险是变旧而不是失效 |
| Rust 工具链 | `rust-toolchain.toml`、Containerfile 标签、workflow 注释 | A | 版本号 | 手动 PR，三处一起改 | [`check-toolchain-pins.sh`](../../tests/ci/check-toolchain-pins.sh) 在 `supply-chain` 作业里核对三处一致 |
| Debian 软件包 | Containerfile 的 `ARG DEBIAN_SNAPSHOT` | B | snapshot.debian.org 时间戳 | `pins.yml` 每周推进（`--snapshot`） | 已固定 |
| Node 运行时 | [`integrations/lisa/lisa.lock.toml`](../../integrations/lisa/lisa.lock.toml) 的 `[node]` | A | 版本 + 每架构 sha256 | `pins.yml` 每周（`--node`）：只有 `SHASUMS256.txt.asc` 经固定的发布者公钥校验通过才写入 | 已固定；构建时 `fetch-node.sh` 只信锁文件里的校验和 |
| LISA 与其 npm 依赖 | `lisa.lock.toml` 的 `[lisa]`（tag + 完整 commit）；依赖由 LISA 的 `package-lock.json` 固定，[`integrations/lisa/runtime/package-lock.json`](../../integrations/lisa/runtime/package-lock.json) 取它在该 commit 上的非开发项加 `@oratis/lisa` 一项（来源 `https://raw.githubusercontent.com/oratis/LISA/016c44cfbb052d82f49e8f15c3247ad26446549a/package-lock.json`，T11 §4.2.1） | A | tag、commit、integrity | **手动**，按 T11 的升级流程：升级 LISA 是有意为之 | 已固定 |
| Rust crate | `Cargo.lock` | A | 锁文件 | Dependabot 每周；Renovate 装上后由它的 cargo manager 接手（每周一组，不自动合并） | 变更都经过 `cargo audit` 与 `cargo deny`（见下） |
| GitHub Actions | `.github/workflows/*` | A | 第三方按 SHA、一方按主版本 | Dependabot 每周 | 已固定 |
| CI 工具（cargo-audit、cargo-deny、syft；发布用的 cosign、oras） | workflow 里的版本字符串；syft 在 `tests/ci/install-syft.sh`，cosign 与 oras 在 `tests/ci/install-release-tools.sh`，各带每平台的 sha256 | A | 精确版本 + 校验和 | Renovate 的 regex manager（装上后）；校验和随版本手工更新，不一致时脚本在下载之前停下 | 已固定 |
| 镜像构建工具（cargo-auditable；T12-6 起还有 cargo-about） | `images/linux/Containerfile` 里 `cargo install --locked <名>@x.y.z` 的版本 | A | 精确版本，`--locked` 用工具自带的 lock | Renovate 的同一个 regex manager（装上后，#185） | 已固定 |
| runner 上的 qemu、ovmf、systemd-repart | VM 任务的 `apt-get install` | C | 记录 | 每次 VM 任务把版本写进证据 | M3 随 `images.yml` 的 `vm` 任务实现 |
| 镜像里 Debian 包的源码包（T12-14） | 构建时从镜像的 dpkg 数据库读出的精确版本 | B | 精确版本；每个文件核对 snapshot.debian.org 列出的 SHA-1 与 `.dsc` 的 SHA-256、大小 | 随镜像：`images.yml` 每次运行、`release.yml` 每个标签 | 文件先从 deb.debian.org 的池取，再退回 snapshot.debian.org；信任根是 TLS 下 snapshot 给出的 SHA-1（`.dsc`）与 `.dsc` 里的 SHA-256（其余文件）。产物是 OCI 制品 `:sha-<短号>-sources`、`:<版本>-sources`（发布时签名），见 T12 §4.13 |
| 发布物 | ghcr、GitHub Releases | D | 签名 | T17 §4.10 | Sigstore 无密钥签名（Q9，仓库所有者 2026-12-06），证书身份固定为 `release.yml` 的 `v*` 标签：`release.yml`（T17-14）签镜像、`SHA256SUMS` 并生成构建来源证明，发布说明给出验证命令，打标签之前在 job 里跑一遍 |

## 刷新自动化

**`pins.yml`**（每周一 02:00 UTC，也可手动触发）：

1. 运行 [`images/linux/scripts/update-pins.sh`](../../images/linux/scripts/update-pins.sh) 的 `--node --snapshot`；仓库变量 `RENOVATE_ACTIVE` 不为 `true` 时再加 `--digests`。脚本的行为见 [T12 §5](../v0.2/dev/T12-linux-images.md#5-配置项)，要点：
   - Node 的校验和只取自经 gpg 校验的 `SHASUMS256.txt.asc`，签名者必须是 [`node-release-keys.txt`](../../images/linux/scripts/node-release-keys.txt) 里按完整指纹固定的发布者。
   - 快照只前进不后退。
   - 任何一步失败都不写文件。
2. [`tests/ci/open-pins-pr.sh`](../../tests/ci/open-pins-pr.sh) 用机器人 App 的令牌（`ANDROMEDA_BOT_APP_ID`、`ANDROMEDA_BOT_PRIVATE_KEY`）把变化提交到 `pins/refresh` 分支，并开出或更新唯一的刷新 PR。
   - 不用 `GITHUB_TOKEN`：它开的 PR 不会触发 CI。
   - 没有 App 时，把 diff 写进任务摘要，任务失败。这是有意的：缺 App 要看得见，刷新不能悄悄丢掉。

**Renovate**（[`.github/renovate.json`](../../.github/renovate.json)）：配置覆盖 dockerfile、cargo 与 CI 工具版本，但 **Renovate App 安装之前它完全不起作用**。安装时要在同一个改动里做两件事：

- 设置仓库变量 `RENOVATE_ACTIVE=true`，`pins.yml` 随之不再刷新 digest；
- 删除 [`dependabot.yml`](../../.github/dependabot.yml) 里的 cargo 一项，否则两个机器人会对 `Cargo.lock` 各开一份 PR。

`lisa.lock.toml` 不交给 Renovate：它不认这种格式，Node 校验和也必须先经 GPG 校验。

**尚未证明的部分**（A 级顺序的第 ②步）：机器人 App 还没有配置，`pins.yml` 还没有实际开出过刷新 PR，Renovate 也没有安装。
在第一份刷新 PR 真正开出来之前，Debian 快照与 Node 只能靠手动运行脚本更新。T12 §8 把“至少一次刷新 PR 已被实际提出”列为完成条件之一。

## Pin 新鲜度检查

[`tests/ci/check-pin-freshness.sh`](../../tests/ci/check-pin-freshness.sh) 扫描 Containerfile 的 `FROM`，对每个引用回答两个问题：digest 还能取到吗？镜像有多旧？结果分四类：

| 分类 | 含义 |
|---|---|
| UNRESOLVABLE | registry 明确表示 digest 已不存在（404/410、`manifest unknown`），pin 现在就坏了 |
| STALE | 还能取到，但超过年龄预算（默认 90 天，`--max-age-days`） |
| INDETERMINATE | registry 没有给出干净的是或否：限流、故障、鉴权问题、超时，或没有构建时间 |
| OK | 能取到，且在预算之内 |

**为什么在 CI 里只报告不阻断。** 它报告的是仓库之外的世界：上游此刻还提供不提供某个 digest。这个答案可以在没有任何提交的情况下变化，
把它做成合并门禁，会让一个无关的 PR 因作者既没造成、也无法在该 PR 里修复的问题变红，这正是 run 30702410393 的体验。所以：

- **`ci.yml`**：`supply-chain` 作业以咨询模式运行（不加 `--fail-on`，有发现也退出 0），而且没有叠加 `continue-on-error`。咨询模式下退出 2 只表示检查本身坏了，例如用法错误、一个引用都没扫到、没有可用的 registry 客户端，这种情况应当变红。
- **夜间**：`ci.yml` 03:30 UTC 的调度只跑 `supply-chain` 与 `audit` 两个作业（`guards`、`rust` 带 `if: github.event_name != 'schedule'`），所以“快要过期”的提醒不必等下一个 PR 出现。
- **需要门禁的调用方**显式加 `--fail-on unresolvable`，例如 `release.yml` 的 `precheck`（T17 §4.8.5）和下面手册的第 4 步。

## Pin 失效时的处理

**基础镜像 digest 报 UNRESOLVABLE，或构建停在 `FROM`：**

1. 若已有打开的刷新 PR，先合并它。
2. 否则在本地运行 `images/linux/scripts/update-pins.sh --digests`，或者照 `check-pin-freshness.sh` 打印的“resolves now to”引用手工替换。
3. 开 PR，CI 绿后合并。
4. 合并后运行 `tests/ci/check-pin-freshness.sh --fail-on unresolvable` 确认。

**Debian 快照出问题**（某个包在快照里缺失，或快照服务不可用）：把 `ARG DEBIAN_SNAPSHOT` 改到一个可用的时间戳（`update-pins.sh --snapshot` 只前进；回退须手工改）。
apt 层的缓存随这个值失效，不需要另做周期性的缓存失效。

**Node 校验和不符**（`fetch-node.sh` 报 checksum mismatch）：不要改校验和让构建通过。运行 `update-pins.sh --node`，需要 gpg 与能访问 keyserver 的网络；
只有经发布者签名校验的值才会写入。校验失败时，先查 Node 的发布公告与 README 的发布者公钥列表是否有变化，再更新 `node-release-keys.txt`，并在 PR 里写明来源。

## 残余风险

下面两项是本文档记录的已知残余风险，都还没有解决。改动其中任一处的 PR 要同时更新这里。

**Debian 快照走明文 http，构建时又关掉了 `Acquire::Check-Valid-Until`**（[`apt-sources.sh`](../../images/linux/scripts/apt-sources.sh) 的 `snapshot` 模式）。

- 快照里的 `Release` 早已过了 `Valid-Until`，不关掉这项检查 apt 就拒绝使用快照。代价是 apt 不再能识别过时的元数据。
- 构建时能篡改网络的攻击者因此可以重放任何一份以前签过名的 `Release`：降级到含已知漏洞的旧包，或者把包集合冻结在某个旧时间点。
- 签名校验仍然生效，所以攻击者注入不了 Debian 没签过的代码。
- 计划中的缓解办法（二选一，都未实现）：
  - 先从快照装 `ca-certificates`，再把快照改成 https；
  - 或者核对 `InRelease` 的 `Date:` 不晚于 `ARG DEBIAN_SNAPSHOT` 的时间，且早不超过约 24 小时，超出这个范围就让构建失败。
    快照给出的是那个时间之前最后发布的 `Release`，所以 `Date:` 总是更早一些，不会正好相等。
- 只有镜像运行时的 apt（`rolling` 模式）不关这项检查，不受影响。镜像里预装的包是构建时经同一条可被重放的路径装进去的，同样受这项风险影响。

**`lisa-build` 阶段的 `npm ci` 会运行依赖的安装脚本，包括 dev 依赖**（[`Containerfile`](../../images/linux/Containerfile) 的 `lisa-build`）。

- 从源码构建 LISA 需要 dev 依赖和它们的安装脚本。运行阶段 `lisa` 用的是 `npm ci --omit=dev --omit=optional --ignore-scripts`，不运行任何安装脚本。
- 这是本文档记录的已知残余风险，构建阶段的写法见 [T12 §4.2](../v0.2/dev/T12-linux-images.md#42-containerfile注释草图) 的 `lisa-build`。依赖由 LISA 的 `package-lock.json` 按 integrity 固定，被攻陷的依赖仍可能在构建容器里执行任意代码。
- 后续二选一：在构建阶段也加 `--ignore-scripts`（要先让 LISA 的构建不再依赖安装脚本），或者由 owner 明确接受这项风险。
- 影响范围：最终镜像只从构建阶段拷 `package.json`、`package-lock.json`（决定运行阶段的 `npm ci` 装什么）和 `dist`、`contracts`、`src/web/assets`。安装脚本能改这些文件，但碰不到别的阶段；Containerfile 没有任何 secret 挂载，脚本也拿不到 secret。
- G-E1 只能发现意外的改动，挡不住有意规避的安装脚本。
  - **它是什么**：同一个 `RUN` 末尾的 `git diff --exit-code HEAD`，只在那一刻把工作区与 `HEAD` 比较。
  - **能发现的**：`npm ci` 和构建留下的、对受跟踪文件（包括 `package.json`、`package-lock.json`）的普通改动。
  - **挡不住的**：安装脚本和检查在同一个容器里运行，`.git` 也可写，所以脚本可以：
    - 先改、后复原；
    - 改完再改写 `HEAD`（`git rev-parse HEAD` 与 `LISA_COMMIT` 的核对只在 `npm ci` 之前做一次）；
    - 留下后台进程，在检查之后再改。
  - **发现不了的**：新增的未跟踪文件，以及对 `dist` 的改动（`dist` 不受跟踪）。
  - 所以对一个被攻陷的依赖，它不是防线，上面的残余风险仍然存在。在检查之后再核对一次 `HEAD`，能挡住改写 `HEAD` 那一种，但挡不住另外两种。

**信任根的变更需要专门审查。** [`node-release-keys.txt`](../../images/linux/scripts/node-release-keys.txt)（Node 发布者公钥指纹）、`apt-sources.sh` 写入的 `Signed-By` keyring 路径、`lisa.lock.toml` 的 commit，以及 [`integrations/lisa/runtime/package-lock.json`](../../integrations/lisa/runtime/package-lock.json)（每个 npm 包的 integrity），决定了哪些上游产物会被信任。
改动它们的 PR 要在描述里写明来源，并由维护者单独审查，不能随刷新 PR 一起顺带合并。仓库目前没有 CODEOWNERS；以后加上时，这些路径应列入。

## Rust 依赖审计

`ci.yml` 的 `audit` 作业（T17-1）运行 `cargo deny check bans licenses sources` 与 [`run-audit.sh`](../../tests/ci/run-audit.sh)。

- **`cargo audit` 何时阻断**：PR 只有改了 `Cargo.lock`、`Cargo.toml` 或 `deny.toml` 时，`cargo audit` 失败才阻断，否则只写任务摘要；夜间运行与发布预检一律阻断。理由同上：新公布的漏洞会在没有任何提交的情况下出现。
- **忽略清单**：`deny.toml` 与 `.cargo/audit.toml` 的忽略清单必须一致，由 [`check-advisory-ignores.sh`](../../tests/ci/check-advisory-ignores.sh) 核对。每条忽略都写明理由与复查日期。
- **CLI 依赖**：“CLI 不引入 HTTP 客户端”由 `check-cli-deps.sh` 守住（T17 §4.9）。

## 历史（v0.1）

- **fedora-bootc**：见开头的故障。v0.2 换成 Debian 基础镜像，Docker Hub 保留历史 digest，不会重演；即便如此，刷新路径仍是上面的硬约束。
- **ghcr 保留策略**：当时的调查结论是 GitHub Packages 不会自动回收 digest（只有用户主动删除，30 天内可恢复），而且被固定的 `image-builder-cli` digest 一直带着 `sha-<commit>` tag。v0.2 已不再使用该镜像。
- **dnf 快照评估**：Fedora 没有可靠的公共快照源，当时的结论是不做逐包固定。v0.2 的 Debian 有 snapshot.debian.org，于是改为 B 级快照。
- **未签名的 `ghcr.io/oratis/andromeda:edge`**（v0.1 的安全评审发现 #4）：v0.2 的发布签名见 T17 §4.10，方式已由 Q9 决定（cosign 无密钥签名）。只有 `release.yml` 在 `v*` 标签上签名；每次提交的 `sha-` 标签不签名，验证要用发布版本的标签。
