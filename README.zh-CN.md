# Andromeda

[English](./README.md)

Andromeda 正在开发内置 LISA 的 Linux CLI 边缘机。LISA 承担 agent harness，Rust 控制面记录任务、评估能力策略并提供本地 API。当前可以单独运行控制面，模型网关、执行器与 LISA 的产品集成属于后续里程碑。

## 运行控制面

开发环境支持 Linux 和 macOS。安装 Git 以及 `rust-toolchain.toml` 指定的 Rust 工具链，在仓库根目录运行：

```sh
cargo build --workspace --locked
cargo run --locked --bin andromeda -- --help
```

### 使用本地任务存储

任务包含计划、修订号和事件历史。以下命令为当前目录创建只读检查计划，然后列出同一存储中的任务。

```sh
cargo run --locked --bin andromeda -- --state-dir .andromeda/state \
  task create-inspection . --requested-by local-user
cargo run --locked --bin andromeda -- --state-dir .andromeda/state task list
```

第一条命令记录任务和文件能力，不执行工具或扫描目录内容。返回的任务 ID 可用于 `task show`、`task evaluate`、`task transition` 和 `task record-outcome`。状态转换时提供预期修订号，发生并发更新后可重新读取记录再重试。

### 连接守护进程

在单独的终端启动守护进程。以下开发示例将状态和令牌放在私有目录内。

```sh
mkdir -p .andromeda
chmod 700 .andromeda
cargo run --locked --bin andromedad
```

开发模式默认监听 `127.0.0.1:7777`，任务存储在 `.andromeda/state`，本地访问令牌写入 `.andromeda/taskd-token`。在第二个终端进入同一仓库后运行：

```sh
cargo run --locked --bin andromeda -- \
  --connect http://127.0.0.1:7777 \
  --auth-token-file .andromeda/taskd-token task list
```

任务命令每次选择一个目标。`--connect` 连接 HTTP 服务，`--state-dir` 直接打开文件存储。连接模式下列表返回摘要，`task show` 返回单条记录及有限事件历史，可通过 `--events` 扩大窗口。[任务接口与存储](./docs/development/task-control-plane.md)

### 探测环境

```sh
cargo run --locked --bin andromeda -- doctor --probe
```

andromedad 运行并提供 `GET /v2/posture` 时（随启动第 7 步接入），`doctor --probe` 输出它采集的环境报告（只给 operator 与 host）：边界、挂载、cgroup 限额、内核事实，以及特权助手报告的沙箱事实。缺失的观测值显式为 null，报告省略序列号与稳定的设备标识。不带 `--probe` 的 `andromeda doctor` 运行各项检查。`hardware probe` 现在指向这里；v0.1 的硬件认证与资料迁移工具可在桌面归档中查阅。

## 实现状态

| 主线组件 | 当前行为 |
|---|---|
| 任务契约 | 校验动作计划、风险下限和携带证据的结果 |
| 策略评估 | 按能力和拒绝规则评估拟执行动作 |
| 任务运行时 | 持久化修订号并串行化并发写入 |
| 本地 API | 使用 bearer 令牌保护健康与任务端点，含 `/v1/tasks` |
| 开发者 CLI | 直接操作任务存储或连接守护进程 |
| 宿主探测 | 在 Linux 和 macOS 上读取平台信息 |

M1 Linux CLI 里程碑将交付模型网关、密钥保管、工具执行、环境姿态、LISA 产品集成和可分发的 Linux 镜像。当前传给策略引擎的隔离级别是调用方断言。创建任务和评估策略本身不会运行工具。[里程碑与验收门](./docs/v0.2/04-roadmap.md)

## 仓库布局

| 路径 | 内容 |
|---|---|
| `crates/andromeda-core` | 动作、能力和任务契约 |
| `crates/andromeda-policy` | 确定性策略评估 |
| `crates/andromeda-runtime` | 任务服务和文件存储 |
| `crates/andromeda-daemon` | 本地 HTTP 服务与 `andromedad` |
| `crates/andromeda-cli` | CLI 与回环客户端 |
| `crates/andromeda-env` | 宿主探测与报告类型 |
| `images/linux/` | Linux 镜像输入 |
| `tests/` | 文档检查、shell 辅助库和 CI 脚本 |
| `docs/adr/` | 架构决策 |

## 验证工作区

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tests/docs/check_links.py
```

固定 JSON 样本用于验证探测报告兼容性。守护进程的协议测试覆盖任务与摘要序列化以及事件读取窗口。[贡献指南](./CONTRIBUTING.md)

## 文档

- [开发者入门](./docs/development/getting-started.md)
- [v0.2 产品范围与决策](./docs/v0.2/README.md)
- [目标架构](./docs/v0.2/02-target-architecture.md)
- [共享约定与接口总表](./docs/v0.2/dev/00-conventions.md)
- [模块设计与工作项](./docs/v0.2/dev/README.md)
- [架构决策记录](./docs/adr/README.md)

## 历史

v0.1 桌面预览版采用 Fedora bootc 和 KDE。`desktop-v0.1-final` 标签保留最终桌面基线，受保护的 `legacy/desktop` 分支包含安装器、迁移工具、硬件清单及测试。[归档文档与路径对照](./docs/legacy/desktop-v0.1/README.md)

## 安全与许可

守护进程要求本地令牌，策略引擎依据提供给它的信息作出判定。部署开发版本前请阅读当前信任边界，通过 GitHub Security Advisories 私下报告漏洞。[安全策略](./SECURITY.md)

Andromeda 使用 [Apache License 2.0](./LICENSE)。
