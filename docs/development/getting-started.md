# Andromeda 开发者入门

## 1. 环境

- 安装 Rustup，按仓库的 `rust-toolchain.toml` 使用 Rust 1.100.1；
- Git；
- Linux 或 macOS。

仓库通过 `rust-toolchain.toml` 固定工具链，CI 在 Linux 和 macOS 上运行测试。

## 2. 验证工作区

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## 3. 先选定操作哪一份任务

`andromeda task` 默认经控制 socket 连接 `andromedad`，这是发布镜像里的用法。开发时可以改选另外两个目标，两个不能同时给：

```bash
# 默认：andromedad 的控制 socket，按对端 UID 识别调用者
--socket /run/andromeda/andromedad.sock   # 或 ANDROMEDA_SOCKET；通常不用写

# 本地 store：在本进程内直接打开，适合开发
--state-dir .andromeda/state          # 或 ANDROMEDA_STATE_DIR

# v0.1 的 HTTP 任务 API（第 6 节）；发布镜像默认不开这个监听
--connect http://127.0.0.1:7777       # 或 ANDROMEDA_TASKD_URL
```

本地 store 必须显式指定。这是有意为之：旧版默认打开 cwd 下的
`.andromeda/state`，而 v0.1 装机后 `taskd` 的 state 在 `/var/lib/andromeda-taskd/state`（systemd
`DynamicUser`、`0700`），于是 `andromeda task list` 打开的是另一个空 store，还读不到 taskd 那
一份——症状只有一个空列表，和"确实没有任务"无法区分。

每条 task 命令都会先在 stderr 打印目标（stdout 仍只有 JSON，`| jq` 照用）：

```text
andromeda task: reading the local task store at /home/you/project/.andromeda/state (in process;
this is NOT andromedad's store — drop --state-dir (and ANDROMEDA_STATE_DIR) for the daemon's tasks)
```

## 4. 创建任务

```bash
cargo run --locked --bin andromeda -- \
  --state-dir .andromeda/state \
  task create-inspection . --requested-by local-user
```

该命令：

1. canonicalize 目标目录；
2. 创建只读文件 capability；
3. 创建 L1 inspection action；
4. 校验 schema、风险、依赖 DAG 和 capability subject；
5. 原子写入任务记录。

它不会遍历或修改目录。`andromeda task` 只管理任务记录，不运行工具；运行命令的是 `andromedad` 的执行器，入口是 `andromeda exec`（仅 Linux）。

## 5. 评估与转换

从创建结果取得 `plan.task_id` 后：

```bash
cargo run --locked --bin andromeda -- \
  --state-dir .andromeda/state \
  task evaluate TASK_ID --isolation sandbox

cargo run --locked --bin andromeda -- \
  --state-dir .andromeda/state \
  task transition TASK_ID --to running \
  --expected-revision 0 --actor local-runner
```

`--isolation` 是策略输入模拟，不证明进程真的运行在 sandbox。执行器不取这个参数，它依据 `andromedad` 实测的姿态判断隔离是否够用（`andromeda doctor` 可查看）。

## 6. 启动 v0.1 任务 API

不带 `--config`（也没有设置 `ANDROMEDA_CONFIG`）时，`andromedad` 启动的是 v0.1 任务 API，供开发使用。发布镜像带配置启动 v2
控制面，配置里的 `legacy_tasks_tcp` 为空，不开这个 TCP 监听。

```bash
RUST_LOG=info cargo run --locked --bin andromedad
```

默认地址是 `127.0.0.1:7777`，状态目录是 `.andromeda/state`，令牌文件是
`.andromeda/taskd-token`（首次启动时自动生成，权限 `0600`）。

**每个请求都必须带本地令牌**，`/healthz` 也不例外：

```bash
TOKEN=$(cat .andromeda/taskd-token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7777/healthz
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7777/v1/tasks
```

不带令牌一律 401 `unauthorized`。令牌无法关闭：`andromeda_daemon::app` 必须传入
`Authenticator`，而该类型没有"匿名"变体，因此**匿名监听在类型上不可表示**。

令牌所在目录必须对 group/other 完全不可访问（`0700`），否则 taskd 拒绝启动并说明原因。

`/healthz` 的 `capability_admission` 字段报告当前 capability 准入模式：默认
`unsigned_allowed`（调用方仍可自铸 capability）；传 `--capability-keyring`
（`ANDROMEDA_CAPABILITY_KEYRING`，JSON `{"key_id": "<64 位十六进制>"}`）后变为
`require_signed`，未签名/未知密钥/被篡改的 capability 一律拒绝。

当前 API 仍无**远程**认证与用户身份，本地令牌只区分"本机同一账号/root"与"其他本地用户"，
不得改为公网监听。

## 7. 用 CLI 连接这个守护进程

同一个 `andromeda` 二进制既能开本地 store，也能当 taskd 的 HTTP 客户端：

```bash
cargo run --locked --bin andromeda -- \
  --connect http://127.0.0.1:7777 \
  --auth-token-file .andromeda/taskd-token \
  task list
```

`--auth-token-file`（`ANDROMEDA_AUTH_TOKEN_FILE`）不给时，按顺序查找
`/run/andromeda-taskd/token`（v0.1 系统服务的路径）与 `.andromeda/taskd-token`（手工启动的默认值），
所以上例在守护进程的工作目录里可以省略它。**没有接受令牌值本身的开关**：`argv` 能被本机任意
进程通过 `/proc` 读到。发布镜像里不需要令牌，直接运行 `andromeda task list`，它走控制 socket。

连接模式如实反映 API 的形状，不假装拿到了完整历史：

```console
$ andromeda --connect http://127.0.0.1:7777 task list
andromeda task: reading andromedad at http://127.0.0.1:7777 (token .andromeda/taskd-token)
{ "tasks": [ ... ], "warnings": [] }
andromeda task: taskd lists summaries only — no plan and no events. Read one task with
`task show <TASK_ID>` for its history.

$ andromeda --connect http://127.0.0.1:7777 task show TASK_ID
andromeda task: reading andromedad at http://127.0.0.1:7777 (token .andromeda/taskd-token)
{ ... }
andromeda task: showing 50 of 137 events; pass --events 137 for the rest (taskd's ceiling is 1000)
```

`--events` 只在连接守护进程时有效（本地读是完整记录，没有窗口可设）；`--connect` 只接受回环地址，指向
外部主机会在发出任何字节之前被拒绝，因为那等于把本地令牌交给对方。
