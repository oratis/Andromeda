# T11 · LISA 集成（`integrations/lisa`）

> 所属：技术模块。里程碑：M0 对接验证，M1 实现，M2 系统技能与 Improve 桥接，M4 多平台。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)、[T02 §4.13](./T02-policy.md)、
> [T04 §4.6–§4.7](./T04-daemon.md)、[T08 §4.2、§4.8、§4.9](./T08-harness-capability-store.md)、[目标架构 §6](../02-target-architecture.md)。
> 原设计评审核对 `f45c07c`。T11-1 实测固定发布标签 v0.34.0 的提交为 `016c44c`。[复现步骤与结果](../../../integrations/lisa/conformance/m0/README.md)。`src/…` 均指 LISA 仓库（不在本仓库）。没有在 LISA 代码里核对过的说法标 **待核实**。

## 1. 目的与范围

把未修改的 LISA 装进 Andromeda，使它以 `lisa` 身份运行、模型流量只经网关、工具调用先过 Andromeda 策略门、
命令以 `agent` 身份经执行器运行，并给出等上游改动落地后的终态。本文负责：

- `lisa` 内置服务与调度器动作的启动规格、版本固定与精简包；
- `andromeda` LISA 插件（钩子、MCP 注册、系统技能）与 `andromeda gate` 协议；
- LISA 全部内置工具到 T01 动作、Warden 类别、污点的映射；会话映射；
- 执行路由（M1 垫片与终态）、进程内文件工具的权限模型、Web 服务加固；
- `LISA_HOME` 受跟踪路径的权威清单（T08 引用）；上游改动 L1–L10；升级与兼容检查。

不负责：策略判定（T02）、执行器与特权助手（T06）、MCP 工具本身（T09）、能力仓（T08）、网关（T05）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `CallRequest`、`Action`、`SessionOrigin`、`TaintKind`、`Decision` |
| 依赖 | T02 | 判定、原因码、Warden 映射表与 `tests/policy-mapping.toml` |
| 依赖 | T03 / T04 | 会话、授权、结果、污点端点；监督器与调度器；确认代理 |
| 依赖 | T05 | 网关地址与 harness 网关令牌 |
| 依赖 | T06 | `/v2/exec`、`/v2/exec/{id}/signal`、以 `lisa` 身份派生 |
| 依赖 | T08 | LISA 域的归类、对齐与漂移处理（路径清单由本文给出） |
| 依赖 | T09、T10 | `andromeda mcp serve`；`andromeda` 二进制承载 `gate` 与 `lisa-shim` |
| 被依赖 | T04、T08、T12、T17、F02、F03 | 启动规格、路径清单、镜像内容、验收 |

## 3. 现状：LISA 代码核对结果

| # | 事实（现状） | 出处 | 对设计的影响 |
|---|---|---|---|
| F1 | 钩子以 `/bin/bash -lc <command>` 运行，环境 = `childEnv()` 加 `TOOL_NAME`、`TOOL_INPUT`（`JSON.stringify(input)`）、`TOOL_RESULT`、`TOOL_ERROR`、`USER_PROMPT`、`SESSION_ID`、`CLAUDE_PROJECT_DIR`、`LISA_HOME`；超时取 `hooks.json` 的 `timeout`（毫秒，默认 10 000），到时只发 SIGTERM | `src/hooks/runner.ts:5-41` | 载荷走环境变量，单个变量受 Linux 128 KiB 上限约束（T11-1 在 4 KiB 页的 Linux arm64 测得单条环境项上限为 131072 字节，含变量名、等号和结尾 NUL）：大写入的 Pre 钩子派生失败、大结果的 Post 钩子被跳过 |
| F2 | 退出码：Pre 与 UserPromptSubmit 为 2 即阻断，stderr 作为原因；Post 为 2 时 stdout 替换结果；派生出错算阻断；**被信号杀死时 `code ?? 0` 记为 0，即放行** | `src/hooks/runner.ts:37-79` | 超时即放行（fail-open）。gate 必须自己捕获 SIGTERM 并以 2 退出 |
| F3 | 钩子只在 CLI 对话轮次与 Web 对话中触发；子代理（`task` 工具）、心跳、任务引擎、通道、idle 不触发 | `src/cli.ts:952-982`、`src/web/server.ts:6543-6580`；`src/subagent.ts:68-97`、`src/heartbeat/runner.ts:257-271`、`src/tasks/runner.ts:1727`、`src/channels/router.ts:185` | 这些表面的调用 gate 看不到，靠执行垫片与兜底会话（§4.8） |
| F4 | `UserPromptSubmit` 只在 CLI REPL 触发；`SessionStart`/`SessionEnd` 只在 CLI | `src/cli.ts:1023-1078` | Web 会话在第一次 Pre 钩子时惰性创建 |
| F5 | 插件 = `$LISA_HOME/plugins/<目录>/`，必须是真实目录（`Dirent.isDirectory()`，符号链接被跳过）；`.lisa-plugin/plugin.json`、`commands/*.md`、`agents/*.md`、`skills/<n>/SKILL.md`、`hooks/hooks.json`、`.mcp.json` | `src/plugins/loader.ts:17-157`、`src/plugins/types.ts` | 插件不能用符号链接指向只读目录，要复制并靠属主保护 |
| F6 | 插件里的技能被解析但**不进系统提示的技能索引**：索引只来自项目 `.lisa/skills`、`.agents/skills` 与 `$LISA_HOME/skills` | `src/prompt.ts:108-122`、`src/skills/discovery.ts:62-76` | 系统技能必须放进 `$LISA_HOME/skills/andromeda-*` |
| F7 | 插件与 MCP 只在进程启动时加载一次（cloud edition 不加载）；MCP 工具名为 `mcp__<server>__<tool>`；stdio 服务器环境 = `childEnv()` ⊕ `env`；客户端不处理 `tools/list_changed`；stdio 结果不加围栏；非文本内容只留下 `[image]` 之类的占位，工具结果对模型只是字符串 | `src/cli.ts:636-648`、`src/mcp/client.ts:63-67,177,209-220`、`src/agent.ts:542-548` | 一个 LISA 进程只有一个 MCP 子进程，拿不到逐会话上下文；工具变更须重启 `lisa` |
| F8 | 本地 Web 对话总会解析对话控件（缺省 `smart`），于是每轮都建 Warden 会话；对 exec 类、任何被钩子匹配的工具、任何非内置工具（含 MCP）、`hostTools` 一律要求在 LISA 界面逐次批准 | `src/web/server.ts:6081`、`src/web/chat-controls.ts:69`、`src/warden/chat-permissions.ts:57-114` | 钩子匹配面越大，Web 对话里的点击越多（§4.4.3） |
| F9 | `bash` → `capsOf` → 有界模式下 `wrapForSandbox` → `spawn("bwrap", …)`（按 PATH 查找）；`bwrap --version` 退出 0 即认为可用；参数形如 `--ro-bind / / --dev /dev --proc /proc --die-with-parent --bind <cwd> <cwd> --bind <tmp> <tmp> [--unshare-net] [--tmpfs …] --chdir <cwd> /bin/bash -lc <cmd>`；`danger-full-access` 时直接 `/bin/bash -lc` | `src/tools/bash.ts:29-44`、`src/capabilities/index.ts:38-53`、`src/capabilities/sandboxed.ts:140-171`、`src/sandbox/sandbox.ts:70-195`、`src/capabilities/local.ts:67-127` | 不改 LISA 即可把 `bash` 接到执行器：在 PATH 前放一个 `bwrap` 垫片 |
| F10 | `grep` 工具走同一封装，argv 固定为 `grep -RnE --exclude-dir=node_modules --exclude-dir=.git [-i] [--include=G] -e P <target>` | `src/tools/grep.ts:36-46` | 垫片可识别并直接以 `lisa` 运行 |
| F11 | `run_checks`、`repo_digest`、`review_diff`、`pr_status`、`github`、`github_link`、`npm_info`、`compare_agents`、`dispatch_agent`、`redeploy` 直接 `spawn`（`git`、`gh`、`npm`/`pnpm`/`yarn` 等），不经沙箱 | `src/tools/exec-util.ts:21-30`、`src/capabilities/index.ts:15-23` | 以 `lisa` 身份在陌生仓库运行 `git` 等于任意代码执行（仓库配置可执行命令）；M1 必须拦下 |
| F12 | `childEnv()` 只去掉连接器 client secret，API key 与 `LISA_WEB_TOKEN` 传给所有子进程 | `src/child-env.ts:12-24` | 网关令牌会到达钩子、MCP 子进程与原生 spawn 的程序 |
| F13 | 会话创建时按 `LISA_SANDBOX_MODE` 冻结沙箱模式，之后不随环境变化 | `src/sessions/store.ts:104`、`src/sandbox/mode.ts:58-72` | 导入的旧 `danger-full-access` 会话会绕过垫片（§4.5 步骤 4a） |
| F14 | LISA 会话 ID 形如 `<时间戳>-<6 位十六进制>`，不是 UUID；`process.env.LISA_SESSION_ID` 是全局“当前 Web 会话”指针 | `src/sessions/store.ts:89`、`src/web/server.ts:822,5451` | 需要外部引用映射；全局指针只能当提示 |
| F15 | mac edition 下回环请求即机主、无需令牌；cloud edition 一律要令牌但不加载插件与 MCP、禁止 exec；非回环绑定必须设 `LISA_WEB_TOKEN` | `src/web/server.ts:522-529,804-811,2860-2869`、`src/edition.ts:16-18`、`src/cli.ts:636`、`src/warden/policy.ts:269-276` | 两个 edition 都不合适（L-R1、L-R3）；M1 只能用 mac edition 加外部隔离 |
| F16 | 预设前缀（`grok-`、`kimi-`、`moonshot-`、`deepseek-`…）优先于 `LISA_BASE_URL`；`ANTHROPIC_AUTH_TOKEN` 优先于 `ANTHROPIC_API_KEY`；设置 `LISA_MANAGED_SESSION` 会走 LISA 云网关 | `src/providers/registry.ts:45-131,146-209,281-334` | 预设服务商用“服务商限定的模型名”绕开（§4.2.3） |
| F17 | `loadConfigEnv` 只填补未设置的变量；`saveConfigEnv` 以 0600 写 `config.env` 并改写 `process.env` | `src/env.ts:13-92` | `config.env` 必须对 `lisa` 只读，防止界面把真实 key 写进 LISA |
| F18 | 任务引擎的运行目录是 `$LISA_HOME/task-workspaces/<id>` | `src/tasks/workspace.ts:20-27`、`src/tasks/runner.ts:132-152` | `agent` 读不到 LISA_HOME，任务运行里的 `bash` 在 M1 不可用 |
| F19 | Warden 污点持久化在 `warden/tainted.json`（`{"version":1,"ids":[…]}`，0600），文件损坏即视为有历史的会话都有污点 | `src/warden/taint.ts:25-96` | gate 以 `lisa` 身份读它，把 Web 会话的污点导入内核 |
| F20 | 可执行技能 `skills/<slug>/tool.js` 与批准记录 `approved.json` 同目录，进程内加载 | `src/skills/executable.ts:4-24,78-88` | Andromeda 下拒绝这两类文件 |
| F21 | Improve 把已应用能力写到 `improvements/active/<id>/`，全仓无读取方 | `src/improve/store.ts:395`（grep 核对） | L-R11 成立，见 L5 |
| F22 | `GET /healthz` 无鉴权返回 `{"ok":true}`；API 响应头 `X-Lisa-API-Version: 1` | `src/web/server.ts:2121-2125`、`src/web/api-contract.generated.ts:2-3` | 就绪探针与兼容检查 |
| F23 | 一次性提示用位置参数拼接；第一个位置参数恰为子命令名时被当作子命令 | `src/cli-args.ts:318-363` | 调度器给提示加固定前缀 |
| F24 | 用途路由只有两档：chat、plan、execute → strong（`LISA_MODEL`）；triage、classify、summarize、watch → small（`LISA_MODEL_SMALL`，未设时按族自动选小模型）；`LISA_EMBED_MODEL` 只构造直连 Ollama 的嵌入器 | `src/model/router.ts:34-48,173-200`、`src/memory/embedding.ts:98` | 与 T05 §3、§4.5.2 一致；“用途 → 模型”只能落到两档 |
| F25 | 不在价格表里的模型按 `FALLBACK` 费率估算；`LISA_MODEL_SMALL` 只要有凭据即被采用（价格比较只在 hosted edition 做）；`@x/y` 这类名字不命中任何内置前缀，经 `LISA_BASE_URL` 路由并取 `LISA_API_KEY` 作凭据 | `src/billing/prices.ts:256-287`、`src/model/router.ts:190-196`、`src/providers/registry.ts:146-170,240-258` | T05 的 `@<provider>/<model>` 别名在本地 edition 不影响功能，只影响 LISA 自己的费用估算（T05 §4.5.3；已由 T11-11 的 `models.mjs` 核实，§6） |
| F26 | 模型调用出错时发 `error` 事件；Web 对话转成 `provider_error` 并带上错误文本 | `src/web/server.ts:6535-6538` | 网关的 `[andromeda:<码>]` 文案（T05 §4.9）会原样出现在界面 |

## 4. 设计

### 4.1 组件与落盘位置

```text
integrations/lisa/
├── lisa.lock.toml              # 兼容元数据（§4.2.1）
├── runtime/package.json、package-lock.json   # LISA 版本与全部依赖的 integrity（T12 用它安装）
├── plugin/                     # → /usr/lib/andromeda/defaults/lisa-plugin/
│   ├── .lisa-plugin/plugin.json
│   ├── hooks/hooks.minimal.json  hooks/hooks.full.json
│   ├── .mcp.json
│   └── system-skills/andromeda-{system,change,rollback,models,packages,exec}/SKILL.md
├── tool-map.toml               # §4.6 的机器可读版本，gate 与一致性测试共用
├── conformance/                # G-E2 的 LISA 侧测试（Node，§8）
└── upstream/L1.md … L10.md     # 上游 issue 正文
crates/andromeda-cli/src/{gate,lisa_shim}/   # `andromeda gate …`、`andromeda lisa-shim …`
```

现状（T11-4）：`integrations/lisa/` 同时是 Rust crate `andromeda-lisa`（`Cargo.toml`、`src/`），放 T04、T08 与 CLI 共用的纯数据与布局代码：
[`layout.rs`](../../../integrations/lisa/src/layout.rs) 是 §4.12 表的代码形式（`classify`），[`prepare.rs`](../../../integrations/lisa/src/prepare.rs) 实现预检 P2 与 P3 的固定部分。
T08 依赖这个 crate 做 LISA 域的归类、对齐与漂移检查，不再各自抄一份表。

镜像内（T12 §4.2）：Node 在 `/usr/lib/andromeda/node/`，LISA 在 `/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/`（`/usr/bin/lisa` 只给出版本与帮助，不启动 LISA，T12 §4.2），
垫片目录 `/usr/lib/andromeda/lisa-shim/bin/`，全部 root 所有、只读。

### 4.2 `lisa` 内置服务（T04 监督器）

#### 4.2.1 版本固定与精简包

版本与依赖的唯一来源是 `integrations/lisa/runtime/package-lock.json`（对 `@oratis/lisa` 精确版本与全部传递依赖的 sha512 integrity）；
T12 用 `npm ci --omit=dev --omit=optional --ignore-scripts` 安装 **npm 发布包**（不从源码构建），Node 版本与校验和由 T12 的固定文件给出（T12 §4.2）。
`lisa.lock.toml` 只放本模块的兼容元数据：

```toml
# integrations/lisa/lisa.lock.toml
schema = 1
[lisa]
version = "0.34.0"                  # 必须等于 runtime/package-lock.json 里的版本，CI 校验
commit = "f45c07c"                  # 01 的基线，仅作记录
api_version = "1"                   # 期望的 X-Lisa-API-Version
plugin_format = 1                   # 本文 §4.4 的布局版本
[capabilities]
desktop_view = false                # §6.1 的 LD 检查结果；T12 据此生成 lisa_view
```

精简：不装 `node-pty`（`--omit=optional`）、不装 `bubblewrap`（以免与垫片混淆）。按 T12 的 `lisa-prune.txt` 删除 macOS 专用目录与 Web 背景音乐，
由 T12 的 `verify-lisa-pristine.sh` 证明“除清单所列路径外与上游 tarball 逐文件一致”（G-E1）；删除后 Web 界面是否正常由 T11-1 确认。
其余美术资源的裁剪走上游 L6；体积目标见 02 §10，M0 实测。

**现状（T11-2）**：[`runtime/package.json`](../../../integrations/lisa/runtime/package.json) 只依赖 `"@oratis/lisa": "0.34.0"`（与 `lisa.lock.toml` 相同，精确版本）；
[`runtime/package-lock.json`](../../../integrations/lisa/runtime/package-lock.json) 是 lockfile v3，180 项，每项都有 sha512 integrity，全部来自 `https://registry.npmjs.org/`，没有开发依赖。
它**取 LISA 自己测试过的那一套**（#361 评审后，用户 2026-12-13 允许这次下载）：LISA 仓库在固定 commit 上的 `package-lock.json`（https://raw.githubusercontent.com/oratis/LISA/016c44cfbb052d82f49e8f15c3247ad26446549a/package-lock.json，sha256 `b8fc1da05657d57ef383b0dd4d66cc6f1c82aa9a00c9b3eced904c5b890c9496`）里全部非开发项（177 项生产、2 项可选），路径、版本、integrity 原样保留，再加 `@oratis/lisa` 自己一项（注册表的元数据；它声明的依赖与上游根项一致，生成时核对）。
与注册表重新解析的结果相比，有 38 个版本不同（如 `@anthropic-ai/sdk` 1.10.0、`openai` 7.60.0、`content-disposition` 1.1.0），这里一律取上游的。下载的那份用后删掉，仓库只留派生出的这份。
- **测试**：[`tests/runtime_lock.rs`](../../../integrations/lisa/tests/runtime_lock.rs) 核对版本与 `lisa.lock.toml` 一致、依赖只有这一项、每项的 integrity 与来源。
  每项的 `resolved` 都要是它自己在注册表上的位置（`<名>/-/<基名>-<版本>.tgz`），`package.json` 只有那六个键（没有脚本、没有 overrides）。
  带安装脚本的包按名列出：`@oratis/lisa`（只修 node-pty 的权限）、`node-pty`（可选，不装）、`protobufjs`（必需，它的 postinstall 只就依赖方的版本写法发警告）。镜像一律 `--ignore-scripts`，名单变了就是要复核的改动。
- **实装核对**（2026-12-13）：`npm ci --omit=dev --omit=optional --ignore-scripts` 逐个按上游的 integrity 校验并装出 178 个包，node-pty 不在其中，npm 没有改写锁文件；`npm-licenses.py`（#267 的 GPL 原生插件检查）通过。
  许可：MIT 142、BSD-3-Clause 14、Apache-2.0 11（另有 1 个写作 `Apache 2.0`）、ISC 8，BSD-2-Clause、Unlicense 与 `(MIT OR EUPL-1.1+)` 各 1；版本有变或新增的 41 个包是 MIT、Apache-2.0 与 BSD-3-Clause。
- **升级时**：换 LISA 的 commit 后，从新 commit 的 `package-lock.json` 按同样的规则重新生成（非开发项加 `@oratis/lisa` 一项），不在注册表上重新解析。
- **镜像安装本目录**（协调方 2026-12-13 指派给 Track B，T12 §4.2 的现状）：Containerfile 的 `lisa` 阶段把本目录 `npm ci` 到 `/usr/lib/andromeda/lisa`，LISA 在 [`launch.rs`](../../../integrations/lisa/src/launch.rs) 期望的 `lisa/node_modules/@oratis/lisa`，不再从源码构建。
  裁剪按 T12 的 [`lisa-prune.txt`](../../../images/linux/lisa-prune.txt)（`packaging/` 与 Web 房间的背景音乐）；G-E1 的“除清单所列路径外与上游 tarball 逐文件一致”由 [`verify-lisa.py`](../../../images/linux/scripts/verify-lisa.py) 证明（本节原先计划的 `verify-lisa-pristine.sh`），它同时核对装出的树等于锁文件。删除后 Web 界面是否正常仍待 T11-1 确认。

#### 4.2.2 服务清单

```toml
# 内置，不在任何代际里；格式见 T04 §4.6
schema = 1
name = "lisa"
account = "harness"
argv = ["/usr/lib/andromeda/node/bin/node", "--max-old-space-size=256",
        "/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js",
        "serve", "--web", "--host", "127.0.0.1", "--port", "5757", "--no-idle"]
cwd = "/workspace"
profiles = ["cli", "gui"]
restart = "always"
critical = true                     # 崩溃循环触发安全模式（T04 §4.6、F07）
env = { }                           # 见下表；敏感变量由 andromedad 派生时注入，不写进清单
[ready]
kind = "http"
target = "http://127.0.0.1:5757/healthz"   # 200 {"ok":true}（F22）
timeout_seconds = 30
[stop]
signal = "TERM"                     # LISA 收到 TERM 关闭服务器（src/web/shutdown.ts，exitOnSignals）
grace_seconds = 10
```

派生要求：清空继承环境，只设下表；umask `0007`；附加组 `lisa`、`andromeda-ws`；`RLIMIT_NOFILE` 4096。
每次拉起前向网关申请令牌（标签 `lisa`），停止时吊销（T05 §4.6.2、T05 §10 第 6 条）。
`--max-old-space-size=256` 是目标值，M0 按实测调整（02 §10：LISA ≤ 350 MB）。

#### 4.2.3 环境变量

| 变量 | 值 | 说明 |
|---|---|---|
| `LISA_HOME` | `/var/lib/andromeda/lisa` | 00 §6 |
| `HOME` | `$LISA_HOME/.home` | 对 `lisa` 只读，内含 `andromeda` 所有的空 `.bash_profile`、`.bash_login`、`.profile`、`.bashrc`：钩子经 `bash -lc` 运行（F1），可写的登录脚本能定义同名函数遮蔽 `exec` 或改 `PATH`，从而让钩子“成功”退出 |
| `XDG_CONFIG_HOME` | `$LISA_HOME/.home/.config` | 只读 |
| `XDG_CACHE_HOME`、`XDG_STATE_HOME`、`XDG_DATA_HOME` | `$LISA_HOME/.cache`、`.local/state`、`.local/share` | 可写，不跟踪 |
| `TMPDIR` | `/tmp` | `bwrap` 参数里的临时目录 |
| `PATH` | `/usr/lib/andromeda/lisa-shim/bin:/usr/lib/andromeda/node/bin:/usr/local/bin:/usr/bin:/bin` | 垫片在最前 |
| `LANG`、`TZ`、`NODE_ENV` | `C.UTF-8`、`UTC`、`production` | |
| `LISA_EDITION` | 不设（= `mac`）；L1 落地后为 `andromeda` | |
| `LISA_SANDBOX_MODE` | `workspace-write` | 让 `bash` 经 `bwrap` 垫片；文件写入限于工作区与临时目录 |
| `LISA_APPROVAL` | `warden` | Warden 作为内层；任务引擎只有 Warden 打开时才允许非只读调用（LISA `docs/DESIGN_WARDEN.md`“Integration points”） |
| `LISA_CHAT_WORKSPACE` | `/workspace` | |
| `LISA_PORT` | `5757` | `src/sandbox/protect.ts:63` 用它屏蔽端口 |
| **模型相关变量** | **原样施加 T05 的 `LisaModelEnv`（T05 §4.5.4）：`set` 经 `resolve(token.value())` 代入本次签发的令牌，`unset` 中的变量一律不出现；本文不另定义** | 摘录如下，以 T05 为准 |
| ↳ `ANTHROPIC_BASE_URL` / `ANTHROPIC_API_KEY` | `http://127.0.0.1:7780/anthropic` / 网关令牌 | |
| ↳ `OPENAI_BASE_URL` / `OPENAI_API_KEY` | `http://127.0.0.1:7780/openai` / 网关令牌 | |
| ↳ `GEMINI_BASE_URL` / `GEMINI_API_KEY` | `http://127.0.0.1:7780/gemini` / 网关令牌 | |
| ↳ `LISA_BASE_URL` / `LISA_API_KEY` | `http://127.0.0.1:7780/compat/_auto` / 网关令牌 | L3 之前的兜底通道 |
| ↳ `LISA_MODEL`、`LISA_MODEL_SMALL`、`LISA_MODEL_FALLBACK` | strong 档、small 档（必须显式设置）、备选链的 `lisa_model` | 两档对应见下 |
| ↳ `NO_PROXY` | `127.0.0.1,localhost,::1` | |
| `LISA_WEB_TOKEN` | 内核密钥 `lisa_web_token`（首次启动生成 32 字节十六进制） | 敏感 |
| `ANDROMEDA_SOCKET` | `/run/andromeda/andromedad.sock` | gate、MCP 服务器、垫片使用 |
| `ANDROMEDA_LISA_SURFACE` | `web` | 新增变量，见 §12 |

不得出现：T05 `LisaModelEnv.unset` 列出的全部变量（`ANTHROPIC_AUTH_TOKEN`、`GOOGLE_API_KEY`、`TAKO_KEY`、`LISA_PROVIDER`、`LISA_EMBED_MODEL`、`OLLAMA_HOST`、
`LISA_MANAGED_SESSION`、`LISA_MANAGED_BASE`、Gemini 企业版变量、全部代理变量、13 个预设服务商的 `*_API_KEY`），以及本文追加的
`LISA_AUTONOMOUS_FULL_TOOLS`、`LISA_SOURCE_ROOT`、`LISA_SUPERVISED`、`LISA_SANDBOX_NETWORK`、`NODE_OPTIONS`、`ANDROMEDA_SESSION`（`serve --web` 是多会话进程）。
派生时清空继承环境保证前者不从父进程带入；`config.env` 只读且不含这些键（§4.12）保证 LISA 不会自己补齐（F17）。

模型选择（以 T05 §4.5.2、§4.5.3 为准，与 F24、F25 一致）：Andromeda 的“用途 → 模型”路由只能落到 LISA 的两档——
`chat`、`plan`、`execute` → strong 档 `LISA_MODEL`；`triage`、`summarize` → small 档 `LISA_MODEL_SMALL`；`embed` 不注入。
`lisa_model` 由网关算出：`claude-*`、`gemini-*` 与 `gpt-*`/`o1`/`o3`/`o4`/`chatgpt-*` 用原名，其余一律是别名 `@<provider>/<model>`，
不命中 LISA 任何内置前缀，走 `LISA_BASE_URL` 到 `/compat/_auto`，由网关拆分并改写 `model`。LISA 侧代价只是费用估算按兜底费率（F25）。
`LisaModelEnv.digest` 变化时 T04 重启 `lisa`；只换密钥不重启（T05 §4.5.4）。

#### 4.2.4 启动前预检（每次启动或重启 `lisa` 前，由 andromedad 执行）

| # | 检查 | 失败时 |
|---|---|---|
| P1 | `/usr/lib/andromeda/lisa/node_modules/@oratis/lisa/package.json` 的 `version` 与 `lisa.lock.toml` 一致；`node --version` 与 T12 固定值一致 | 服务 `Failed`，审计 `service.exited` 附原因 |
| P2 | §4.12 的结构目录与 Ring 0 条目属主、模式正确；不正确且是 `andromeda` 所有的就修正，否则拒绝启动 | 同上 |
| P3 | 重新物化 Ring 0 条目：`plugins/andromeda/**`（按 `hook_profile` 选 `hooks.json`）、`skills/andromeda-*/**`、`config.env`、`.home/`；内容与出厂不同即覆盖并记 `drift.reverted`。`skills/andromeda-*/**` 物化为 §4.12 表的属主与权限（`andromeda:andromeda`，目录 0755、文件 0644）：T08-13 的漂移扫描按此比对，不一致就每次启动都报漂移（#250 review NOTE） | — |
| P4 | 对 LISA 域受保护路径同步做一次漂移检查（T08 §4.9），保证 LISA 启动时不会加载被植入的插件、`mcp.json` 或 `tool.js` | — |
| P5 | 就绪后：`GET /healthz` 为 200；使用令牌访问 `/api/client-capabilities`，响应头 `X-Lisa-API-Version` 等于锁文件值（v0.34.0 实测为 1） | 不等即停止服务并标 `Failed` |
| P6 | `/etc/andromeda/desktop.toml` 的 `lisa_view = "on"` 时复核 LD1–LD3（§6.1）：无令牌回环请求 `GET /api/client-capabilities` 得 `canApprove: false`，无令牌请求机主级端点得 401 | 写降级原因 `lisa_view_mismatch`；T13 据 `canApprove` 自行拒绝显示 LISA 视图 |

现状（T11-3 的库部分，[`launch.rs`](../../../integrations/lisa/src/launch.rs)；`andromedad` 一侧的接入随 T04-6 第二部分的服务请求构造器）：

- §4.2.2 的事实由 `andromeda-lisa` 给出：`argv`、`cwd`（工作区）、就绪目标 `http://127.0.0.1:5757/healthz`（30 秒）、停止信号 `TERM` 与 10 秒宽限、`NODE_HEAP_MIB`。
  Node 与 LISA 的安装位置取自 `Paths::lib_dir()`，代码里没有字面安装路径。`andromeda-harness` 的测试用这些事实拼出内置清单，按 `ServiceSource::Builtin` 解析通过，
  同一份文本当作代际清单解析则被拒（名字与账户只给内置服务）。
- §4.2.3 由 `environment(paths, model_set, model_unset, web_token)` 生成：不继承任何变量；固定的 18 项加上网关解析好的 `LisaModelEnv`（原样施加）。
  模型变量想覆盖固定项（`PATH`、`LISA_HOME`、`LISA_APPROVAL`、`LISA_WEB_TOKEN`……）、出现本节“不得出现”的 6 个变量、同时在 `set` 与 `unset` 里、
  或 `unset` 列表点名了固定项，一律拒绝启动；`lisa_web_token` 必须是 64 个小写十六进制字符。网关的测试把真实的 `LisaModelEnv`（有路由与无路由两种）交给它，
  确认两边的变量表互不冲突。umask、附加组、`RLIMIT_NOFILE` 与令牌的签发、吊销由 `andromedad` 的构造器负责。
- P1 与 P5 是纯判定：`check_installed(lock, package.json, node --version 的输出)`、`check_ready(lock, healthz 的状态与正文, X-Lisa-API-Version)`，
  对照 `lisa.lock.toml`（`Lock::shipped()` 解析随仓库的锁文件）；不符时返回 `PreflightError{check, expected, found}`，供 `service.exited` 记原因，
  `found` 截到 80 个字符且控制字符换成 `?`。读文件、跑 `node --version`、发 HTTP 请求都是 `andromedad` 的事。P2、P3 见 `prepare.rs`，P4 是 T08 §4.9 的漂移检查，P6 随 T11-10。
- 现状（T04-6 第二部分，#314）：`andromedad` 在每次拉起 `lisa` 之前运行 P1（`start::InstalledLisa`）；不一致时 `lisa` 立即 `failed`，不重试，不进安全模式。
  P2–P4 等 T08 的漂移检查接入，P5 等本文（T11）这一侧的接线；T04 §4.3 的现状记的是同一件事。
- 现状（#424 及其后续）：P2 写入的是 `andromeda_lisa::prepare_lisa_home`，写入清单是 `seed_files`（与 `SEED_DIRS`）；P3 写入的是 `andromeda_lisa::p3`，
  它写入的内容是 `p3_files`。andromedad 的预检与 `andromeda state import` 判断目标卷 `lisa/` 是否为出厂状态都只用这两组函数，没有第二份清单。
  P3 的输入（钩子档、由 `[approvals] call_ttl_seconds` 推出的时限）取自 `P3Inputs::from_deployment`，`[lisa] hook_profile`（§12 第 8 条）到时就在那里读。

### 4.3 调度器动作（T04 §4.7）的命令行

两者都以 `harness` 账户、`cwd = /workspace`、§4.2.3 的环境派生，并追加 `ANDROMEDA_SESSION` 与 `ANDROMEDA_LISA_SURFACE`。
模型变量用为本次运行单独签发的令牌（`issue_token`，标签 `heartbeat`，预算取日程清单的 `[budget]`，T05 §4.8.2）生成的 `LisaModelEnv`，运行结束即吊销；
于是 L8 落地前，网关也能按“这一次运行”计量与限额。
andromedad 先在内部创建会话（来源见下）并写入污点 `unknown: taint-untracked:<surface>`（§4.10），进程退出后关闭会话。
`$LISA_HOME/soul/seed.json` 不存在（LISA 未出生，`src/soul/store.ts:53`）时跳过本次触发并记日志，避免 CLI 自动跑出生仪式（`src/cli.ts:601`）。

| 动作 | argv（`N` = `/usr/lib/andromeda/node/bin/node --max-old-space-size=256 /usr/lib/andromeda/lisa/node_modules/@oratis/lisa/dist/cli.js`） | 追加环境 | 会话来源 |
|---|---|---|---|
| `lisa_heartbeat` | `N heartbeat run`；清单带 `task` 时追加任务名 | `ANDROMEDA_LISA_SURFACE=heartbeat` | `heartbeat` |
| `lisa_prompt` | `N --approval auto --no-idle --no-reflect "<前缀>\n<prompt>"`，前缀固定为 `[Andromeda 日程 <name>]`，保证不等于子命令名、不以 `--` 开头（F23） | `ANDROMEDA_LISA_SURFACE=prompt` | `heartbeat`（`task` 需要 T01 改动，见 §12） |

墙钟上限取会话预算与日程清单 `[budget]` 的 `wall_seconds` 中较小的正值，不超过 14 400 秒；两者都没有正值时取 1800 秒（`DEFAULT_WALL_SECONDS`，T04 §4.7）。信封的 `wall_seconds` 限定的是会话里执行命令的时长，个人姿态下心跳模板的 0 表示会话不可执行命令，不是 LISA 进程的上限。超时由 andromedad 经特权助手终止进程组。
`lisa heartbeat run` 自带运行锁与“主动模式”开关（`src/heartbeat/runner.ts:79-101`），重复触发会被 LISA 自己跳过。
通道（M2 起）：每个启用的通道一个被监督服务 `N serve --channels <name>`，`ANDROMEDA_LISA_SURFACE=channel`，会话来源 `channel{name}`，由 andromedad 在服务启动时创建并经 `ANDROMEDA_SESSION` 传入。

现状（T11-12 的库部分，[`integrations/lisa/src/schedule.rs`](../../../integrations/lisa/src/schedule.rs)）：与 T11-3 一样只给出决定，不派生进程。
- 接口：
  - `schedule::Action::{Heartbeat{task}, Prompt{schedule, prompt}}`；
  - `validate(动作)`、`argv`、`cwd`、`environment(paths, 模型变量, unset, &SessionId, 动作)`、`born(paths)`；
  - `Action::origin()`（两种都是 `SessionOrigin::Heartbeat`）、`Action::surface()`（`heartbeat`、`prompt`）、`Action::taint_reference()`（`taint-untracked:<表面>`）、`TOKEN_LABEL = "heartbeat"`。
- 会话来源由库固定为 `Heartbeat`，不交给调用方：
  - heartbeat 令牌只能绑定 `Heartbeat` 来源的会话（#216）；
  - 日程运行是自驱的，应当拿到 T02 §4.5 的自驱模板；
  - T04 §4.7 的清单不接受 `origin` 字段：顶层或 `[action]` 里写了都在加载时拒绝（#316）。
- `validate` 做与 `argv` 相同的检查，供加载清单的一方（T04-9、T08）在加载时就拒绝，而不是每次触发都跳过。
- 何时触发、建会话并写初始污点、签发与吊销每次运行的令牌、经特权助手派生、墙钟上限、关闭会话、`state.json` 都归 T04-9；分工见共享笔记里与 Track A 商定的接口。
- 环境与服务共用 §4.2.3 的固定变量（`launch::assemble`），另加 `ANDROMEDA_SESSION` 与 `ANDROMEDA_LISA_SURFACE`；没有 `LISA_WEB_TOKEN`、`LISA_PORT`（这些运行不提供 Web 服务），
  模型变量设置它们即拒绝。禁止列表由服务的 `launch::NEVER` 去掉 `ANDROMEDA_SESSION`（单会话进程需要它，这里设置）得到，服务的列表一变，这里随之变。
  会话参数是 `SessionId`，不是任意字符串。
- 拒绝而跳过本次运行的情况：
  - 心跳任务名为空、超过 128 个字符、以 `-` 开头或含控制字符；
  - 日程名超出 1–64 个字符或含字母、数字、`-`、`_`、`.` 以外的字符（前缀要能装下它）；
  - 提示为空或含 NUL；
  - 提示连同前缀超过单个参数的上限 131071 字节（Linux 的 `MAX_ARG_STRLEN`，T11-1 测得）。
- `born`：`soul/seed.json` 是普通文件才算已出生（符号链接不算）；读不到时返回错误，调度器按未出生处理并记日志。
- 要知道的后果（#297 review）：
  - **`--approval auto` 关掉了 LISA 自己的审批层**：LISA 的 `cli.ts` 里显式参数优先于 `LISA_APPROVAL=warden`，Warden 也只在 serve-web 下工作。
    所以对日程提示，管控只剩 Andromeda 的 PreToolUse 闸门（§4.5）和自驱来源的授权模板（T02 §4.5），这也是来源要固定为 `Heartbeat` 的原因。
  - **提示在命令行里可见**：除非 `/proc` 以 `hidepid` 挂载，其他 UID 能在 `/proc/<pid>/cmdline` 里看到提示原文。日程提示不应写入秘密。
  - **E2BIG**：单个参数的检查是对的；但特权助手若把 `RLIMIT_STACK` 设得很小，派生仍可能以 E2BIG 失败，T04-9 应按跳过并记日志处理。
- 测试（`schedule.rs`）：
  - 命令行：两种命令行；提示的前缀使任何提示都不会被当成子命令或参数；
  - 拒绝：各种拒绝，提示正好在单参数上限时接受、多一个字节即拒绝；`validate` 与 `argv` 的结论一致；
  - 来源：两种运行都是 `Heartbeat`；
  - 环境：与服务的固定变量一致且不含 Web 变量；服务禁止列表里的每一项在这里都被拒绝；模型变量改不了会话与表面；
  - 出生判定：缺失、符号链接、普通文件。

### 4.4 `andromeda` 插件

#### 4.4.1 布局（`$LISA_HOME/plugins/andromeda/`，真实目录）

```text
.lisa-plugin/plugin.json   {"name":"andromeda","version":"<andromeda 版本>","description":"Andromeda trust-kernel integration: policy gate hooks, system MCP server","author":"Andromeda"}
hooks/hooks.json           由 hooks.minimal.json 或 hooks.full.json 物化（部署配置 `[lisa] hook_profile`，见 §12）
.mcp.json                  见 §4.4.4
skills/<同 system-skills>  解析但不进索引（F6），为 L10 落地后保留
```

不带 `commands/`、`agents/`。

#### 4.4.2 `hooks.json`

```json
{"hooks": {
  "PreToolUse":       [{"matcher": "<MATCHER>", "hooks": [{"type": "command", "command": "exec /usr/bin/andromeda gate pre --wait-seconds <W>", "timeout": <T>}]}],
  "PostToolUse":      [{"matcher": "<MATCHER>", "hooks": [{"type": "command", "command": "exec /usr/bin/andromeda gate post",   "timeout": 15000}]}],
  "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "exec /usr/bin/andromeda gate prompt", "timeout": 10000}]}],
  "SessionEnd":       [{"hooks": [{"type": "command", "command": "exec /usr/bin/andromeda gate end",    "timeout": 10000}]}]
}}
```

- `exec`：外层 `bash -lc`（`src/hooks/runner.ts:24`）把自己替换成 gate，LISA 超时发的 SIGTERM（`:32`）直接送到 gate，gate 才能以 2 退出（§4.5.3）。
- 绝对路径 `/usr/bin/andromeda`：不经 `PATH` 查找，登录脚本改 `PATH` 或定义别名无效；遮蔽 `exec` 的函数只能来自登录脚本，而它们对 `lisa` 只读（§4.2.3、§4.12），`/etc/profile*` 为 root 所有（T12）。派生环境里没有 `BASH_ENV`、`ENV`。
- `<T>`、`<W>` 由 andromedad 在 P3 物化时按部署配置算出（`timeout` 字段经 `src/plugins/loader.ts:143` 映射为 `timeout_ms`）：
  `<T>` = (F04 `[approvals] call_ttl_seconds` + 60) × 1000，缺省 660000；`<W>` = `call_ttl_seconds` + 30，缺省 630。
  不变量：`<W>` ≤ `<T>`/1000 − 25，即 gate 的期限一定先于 LISA 的超时到达；`andromedad --check` 校验。

现状（T11-5，[`plugin/`](../../../integrations/lisa/plugin/) 与 [`src/plugin.rs`](../../../integrations/lisa/src/plugin.rs)）：出厂模板里二进制路径写作 `@ANDROMEDA@`（由 `Paths::bin(Executable::Andromeda)` 代入，
仓库里不写死安装路径）、`<W>` 写作 `@WAIT_SECONDS@`、`<T>` 写作字符串 `"@PRE_TIMEOUT_MS@"`（代入为 JSON 数字）、版本写作 `@VERSION@`。
`render` 拒绝相对路径或含空格、`$`、`;`、`..` 等的二进制路径，并在代入后校验：JSON 合法，每个钩子都是 `type = "command"`、以 `exec <二进制> gate ` 开头、
不含 `` ` ``、`$`、`;`、`|`、`&`、换行，且有数字 `timeout`；`matcher` 必须带 `^…$` 锚或恰为 `.*`。`HookTiming::from_call_ttl` 按上式算 `<T>`、`<W>` 并检查
`<W>` ≤ `<T>`/1000 − 25，`call_ttl_seconds` 限 1 秒到 7 天。`materialize` 把渲染结果写成 `plugins/andromeda/` 下属 `andromeda` 的真实目录（目录 0755、文件 0644），
内容不同即覆盖，多余文件、符号链接一律删除，均计入 `reverted`（T04 记 `drift.reverted`）。插件里的 `skills/` 随 T11-13 的系统技能加入。

现状（T11-5 评审后）：`render` 只接受 `&Paths`，自己取 `bin(Executable::Andromeda)`，结构上保证路径来自 `Paths`；字符集另放过 `~` 与 `=`（以 `/` 开头的词里两者都不被 shell 解释，Android 的原生库目录含这两个字符，M4）。
渲染出的 `hooks.json` 必须与 `expected_hooks`（按本节的表在代码里构造）**完全相等**：四个事件各恰好一次、各恰好一个钩子，子命令（`pre`/`post`/`prompt`/`end`）、`--wait-seconds <W>`、
各自的 `timeout`（`<T>`、15000、10000、10000）与 matcher（minimal 等于 `MINIMAL_MATCHER` 常量，full 为 `.*`）都逐字核对；`^bash$` 这类带锚但收窄的 matcher、`^a|b$` 这类没有整体锚定的写法、
缺事件、多事件、子命令对调都被拒绝。模板来自安装路径（`PluginTemplates::load`），对损坏或过期的安装，这是唯一的防线。
`HookTiming` 的字段私有，只能经 `from_call_ttl` 构造；`check` 另要求 `<T>` ≤ 2³¹ − 1 ms（Node 把更大的定时器延迟当作 1 ms：LISA 会立刻杀掉钩子，等于放行），`<W> + 25` 用 `checked_add`。
`materialize` 先确认 `plugins/` 已是 P2 准备好的样子（真实目录、属 `andromeda`、组与模式按路径表），否则 `NotPrepared`、什么也不写；
目录与文件的属主、属组、模式取自 `classify()`，内容相同但属主或模式不对的条目经描述符修正并计入 `repaired`，链接数不为 1 的文件按篡改重写；两档的三个文件整份渲染结果由 golden 锁定
（`integrations/lisa/tests/golden/plugin/`，`UPDATE_GOLDEN=1` 更新）。

`<MATCHER>`（正则，`src/hooks/runner.ts:49-57` 不加锚，这里自己加）：

| 档位 | 正则 | 用途 |
|---|---|---|
| `minimal`（M1 缺省） | `^(bash\|web_fetch\|kb_ingest\|watch_create\|task\|mcp\|run_checks\|redeploy\|dispatch_agent\|run_on_plan\|compare_agents\|signal_agent\|scheduled_dispatch\|github\|github_link\|pr_status\|repo_digest\|review_diff\|npm_info\|mcp__.+)$` | 只挂 LISA Web 对话里本来就要逐次批准的工具（F8），不新增点击；`web_fetch`、`kb_ingest`、`watch_create` 挂上只为拒绝它们（发布清单第 52 项，§4.4.3）；代价是 Web 对话里每次调用先弹 LISA 的批准（F8），允许后才被拒绝 |
| `full` | `.*` | L1 落地后（宿主钩子不再触发对话保护）或只用 CLI 的部署 |

#### 4.4.3 为什么 M1 不挂写文件；`web_fetch` 挂上只为拒绝

挂上写文件会让 Web 对话里每次写文件都弹 LISA 界面的批准（F8）。M1 的代价与兜底：写文件由 LISA 沙箱（进程内）与 DAC 约束（§4.9），
不逐次审计，污点从 Warden 的 `tainted.json` 导入（§4.10）。`web_fetch` 原本也因此不挂；v0.2.0 起它与同一条抓取路径上的工具
挂上只为拒绝（下面的已知限制）。代价：Web 对话里挂了钩子的工具都先弹 LISA 界面的批准（F8；`hostHookTools`，批准在钩子之前），
所以每次调用都先要人点一次；允许后 gate 拒绝并提示改用 `curl`，拒绝批准时模型只看到 LISA 的拒绝，看不到这句提示（`andromeda_exec` 描述末尾的提示仍在）。

**已知限制（v0.2.0，发布清单第 52 项，协调方 2026-12-20）：gate 拒绝 LISA 自己的抓取工具**：`web_fetch`、`kb_ingest`（`src/kb/ingest/index.ts:83`）
与 `watch_create`（建的 web/RSS watcher 在后台抓取，`src/tasks/watchers.ts:95`；邮件一类的 watcher 也一并没有了）。
两种钩子档位都挂上它们（§4.4.2），gate 不论 URL 一律本地拒绝，代码 `deny_rule: lisa_unproxied_fetch`，理由写明等上游 L13
（`gate/translate.rs` 的 `unproxied_fetch_tools_are_refused_whatever_the_url`；`tests/gate.rs` 的
`unproxied_fetch_tools_are_refused_before_the_kernel_is_asked`）。不丢功能：按名字的 URL 本来就抓不了（见下）。
本地拒绝与 `lisa_unconfined_spawn` 一样不进审计（§4.6 的“M1 拒绝的实现”：内核以 `deny_rule` 拒绝并审计要等 T02 的 `[[deny_tool]]`，§12 第 11 条）。
- **为什么要拒绝**：LISA 0.34.0 的 `fetchFollowingSafeRedirects`（`src/tools/web_fetch.ts:243-288`）每一跳先自己解析域名
  （SSRF 防护，`resolvePublicAddresses`，`:205-213`，在 `:255` 调用），再用钉住解析地址的 undici `Agent` 连接（`fetchPinned`，`:440-460`），
  盖过 `src/proxy-bootstrap.ts:73` 装的全局 `ProxyAgent`，所以从不经 T05 §4.5.4 给的 `HTTPS_PROXY`（§12 第 13 条）。
  没有配置项或环境变量能改变这一点，也没有能单独关掉一个工具的设置：本地 edition 无条件注册不带选项的 `createWebFetchTool()`
  （`src/tools/web_fetch.ts:72`、`src/tools/registry.ts:89`），`LISA_DISABLED_TOOLS` 属 L2，未落地（§5 的 L2 一行），Warden 没有 deny。
  - **按名字的 URL 在所有档位都失败**。没有包过滤时，LISA 的 seccomp 档位不给 UDP（`gateway_only` 的 `deny_dgram_raw`，T06 §4.9.2），
    解析以 `EAI_AGAIN` 失败。有包过滤时，DNS 规则只针对 tool 账户（T06 §4.9.4 的“harness 不变”），回环上的解析器对 LISA 照常可用，
    名字可能解析得出来；但 LISA 的账户只能往回环发包（`spawner/pf.rs`，自检对 harness 身份的 `egress` 检查按效果确认），随后的直连被拒。
  - **IP 字面量的 URL 不一样**：它不解析（`:210-212`），LISA 自己的 `isBlockedIp` 只拒回环、私有等地址，然后直连。
    有包过滤时这条直连被拒。没有包过滤时，LISA 自己的出网只是 partial / cooperative（T06 §4.9.2）：有 Landlock（ABI ≥ 4）时只限端口 7780、
    地址不限，只有 seccomp 时任何 TCP 端口都行；这条直连绕过 harness 代理、它的实时名单与 `deny_host`。重定向也由它自己跟随，
    所以 gate 只看第一个 URL 按出网规则放行没有用：允许的主机可以把它重定向到 `http://<任意 IP>:7780/`。这是拒绝而不是按出网规则判定的原因。
- **没有包过滤时仍有的残余**：钩子只在 CLI 与 Web 对话的轮次里触发（F3），下面这些路径上模型选的 URL 仍可能不经钩子被抓取，
  IP 字面量的那种照上面直连（有包过滤时一样被拒）：
  - `task` 子代理：Warden 询问一次后放行（映射用例 `task`），`explore` 类型拿到含 `web_fetch` 的只读工具集，其他类型拿到全部工具
    （`src/tools/task.ts:74`），子代理里的调用不触发钩子；
  - desire 心跳：`autonomousSubset` 保留 `web_fetch`（`src/tools/registry.ts:176-200`），定时的 desire review 最多抓两次，
    对话里种下的 desire 之后由它去抓；`kb_ingest` 在这里只限 feeds.json 的名单。它只在运维人员经变更加了 `lisa_heartbeat` 定时项时运行
    （`andromeda-daemon` 的 `scheduler.rs`），出厂没有这样的定时项。idle 的 dream 不运行：Andromeda 以 `--no-idle` 启动 LISA
    （`integrations/lisa/src/launch.rs`；`src/web/server.ts:1860` 只在 `idleMinutes` 大于 0 时起它）；
  - 任务引擎的运行：`task_create`、`task_update` 不挂钩子，任务运行时的调用不触发钩子；
  - 子代理里的 `watch_create`：子代理不触发钩子，它起草的 watcher 经人启用后在后台抓取，同样不经代理；
  - KB 订阅源的每日简报（`feeds.json`）：后台抓取，不是工具调用（#489 复审对发布包的阅读）；
  - 连接器：GitHub、Google、飞书、workspace、Notion、Slack、Linear、Drive，以及远程 HTTP MCP，按 #489 评审与复审对发布包的阅读，
    直接用同一套钉住地址的传输与解析；所以 v0.2.0 里 manifest 配置的 HTTP MCP 服务器按名字同样连不上；
  - gate 的失败放行一例：被 SIGKILL 或 OOM 杀死时 LISA 记为 0，即放行（§4.8.3）；
  - 定时反思（按读到的不抓取；两处未读，见末句）：`serve --web` 下 LISA 的 `reflectionFor` 在 `args.reflect` 为真时返回 `scheduled`
    （0.34.0 发布包 `dist/runtime-policy.js:34-46`），为假时返回 `off`（`:35-36`）。Andromeda 启动 LISA 时不传 `--no-reflect`
    （`integrations/lisa/src/launch.rs:101-115` 的 `argv`）；定时一次性提示另加 `--no-reflect`（`integrations/lisa/src/schedule.rs:182`），
    据此推断默认开启，所以按开启处理。调度模块的 `decideReflect`（`dist/web/reflect-scheduler.js:16-29`）只判断该不该反思，不调用别的；
    LISA 的反思 `reflectOnSession`（`dist/reflect.js:148`）调用模型时一律 `tools: []`（`:305-308`、`:645-648`），只取回复里的文字（`:326`、`:654`）；
    反思能请求的操作只有改 LISA 自己的本地状态：记忆、技能、情绪与观点、desire、身份、目标与宪章（`memory_*`、`skill_*`、`feel`、`opinion_form`、
    `desire_*`、`patch_identity`、`patch_purpose`、`patch_constitution`，`:20-40`），没有抓取；它写下的可执行 desire 由上面的 desire 心跳处理。
    不加 `--no-reflect`：没有它会去抓取的证据，读到的都表明它不抓取（协调方 2026-12-21）。未读的两处：`args.reflect` 的默认值（在 LISA 的参数解析里），
    以及计时器（`src/web/server.ts:1987`）到时是否就调用 `reflectOnSession`；v0.2.x 下次在获准的范围内读 LISA 源码时（如升级 LISA 版本的评审）
    读完这两处再改这一条（协调方记录）。

  不拒绝 `task`、`task_create`、`task_update`：丢掉子代理与任务的代价太大，而这些残余只在没有包过滤时存在（协调方 2026-12-20）。
  `task` 的询问文字是 LISA（Warden）的，不是 Andromeda 生成的，所以没有在那里加说明。处理不可信内容的部署应给容器 `CAP_NET_ADMIN`
  （有包过滤）；`doctor` 的 `posture.egress` 在 cooperative 时就这样说。
- **远程 HTTP MCP 也是 v0.2.0 的已知限制**（协调方 2026-12-20）：LISA 的 HTTP MCP 客户端与连接器（Notion、Slack、Linear、Drive 等）走同一条
  钉住地址的抓取路径，按名字给出的服务器在任何档位都连不上。没有 F 文档的验收条件或本文的承诺要求它在 v0.2.0 可用：Andromeda 只把
  `entry.type = "command"` 的工具暴露给 LISA（`andromeda-harness` 的 `tool_call.rs`、`tool_exec.rs`），T08 的 `mcp_http` 工具只做清单校验；
  `mcp.json` 里的服务器只能经批准的变更加入，T11-15 的 `mcp wrap` 还没有。替代：首选 `andromeda_exec`；stdio 的 MCP 服务器也连得上，但没有 `mcp wrap` 时它以 `lisa` 身份、在执行器之外运行，能读写 LISA_HOME，只该加可信的服务器。
  `doctor` 暂不就此告警：`GET /v2/harness` 只给服务器的名字，不给传输与地址（v0.2.x）。之后：L13 的开关同样覆盖 LISA 的 MCP 客户端传输，
  或由 Andromeda 提供 HTTP 桥（与 T11-15 的 `mcp wrap` 一起，协调方记录的 v0.2.x 项）。
- **替代**：在执行器里用 `curl`（经 `andromeda_exec` 或 `bash`；走 exec-* 代理，域名由代理解析），照常按白名单与审批。
  `web_search` 默认 `egress: "ambient"`（`src/tools/web_search.ts:75-79`），走全局代理，但只在代理放行 `html.duckduckgo.com` 时可用。
  它不在出厂的 `[[egress]]` 里（也不加进去），而 LISA 自己的流量只能到 manifest 的主机、非 personal 姿态下（且模板不对 `@egress` 询问时）
  代际的 `[[egress]]`，以及审批授权（`harness_egress_hosts`；`minimal` 档的钩子不挂 `web_search`，不会因它产生授权）。
  所以运维人员经一次批准过的出网变更放行这个主机（姿态不是 personal）之后它才可用。没有一次经 harness 代理成功的运行记录。
- **不做的事**：不为此给 LISA 档开放名字解析（不开 UDP、DNS，不加解析桩，不改 seccomp 或 Landlock）。
- **告诉模型**：拒绝的理由本身就告诉模型改用 `curl`；`initialize` 的 `instructions` 到不了模型（LISA 的 MCP 客户端只取工具，T09 §3），
  所以另在 `andromeda_exec` 描述的末尾提一句（LISA 加上 `[mcp:andromeda]` 前缀原样转给模型，T09 §3；描述见 T09 §4.5.3），不写版本号；
  不改 LISA 的提示词。发布说明的“Known limitations”同样写明。
- **之后（v0.2.x，协调方记录）**：L2（`LISA_DISABLED_TOOLS`）落地后在全局关掉 `web_fetch`，子代理与自主运行也一并覆盖，直到 L13；
  上游 L13（[LISA #572](https://github.com/oratis/LISA/issues/572)，2026-12-21 经用户确认发布；底稿与差别见 [addenda.md](../../../integrations/lisa/upstream/addenda.md)）落地后改为按出网规则判定；
  L13 的开关只在 Andromeda 签发 harness-* 凭据时设置（与 `HTTPS_PROXY` 一起，T05 §4.5.4），它断言代理在解析后检查地址；
  先补验收用例再解除此限制：允许的主机经 harness 代理成功；`deny_host` 目标被拒；解析到私有或元数据地址的名字被拒。

#### 4.4.4 `.mcp.json`

```json
{"mcpServers": {"andromeda": {"command": "/usr/bin/andromeda", "args": ["mcp", "serve"]}}}
```

协议与工具见 [T09](./T09-mcp-server.md)。工具名在 LISA 里是 `mcp__andromeda__<tool>`（F7）。

**v0.2.0 里的第三方 MCP 服务器**（T11-15 推迟到 v0.2.x，协调方 2026-12-13）。`andromeda mcp wrap` 不在 v0.2.0 里，所以：
- **直说**：在 v0.2.0 里，为 LISA 配置的第三方 MCP 服务器（`mcp.json` 与插件的 `.mcp.json` 里除出厂 `andromeda` 之外的服务器）**不在执行器的沙箱中**。
  - **本地（stdio）服务器**由 LISA 直接派生（`src/mcp/client.ts:63-66`），**不经任何沙箱**（LISA 的 bwrap 只包 `bash`；垫片与执行器都不经过），以 `lisa` 账户、在 LISA 进程的工作目录里运行：
    - **环境**是 LISA 的 `childEnv()` 加服务器配置里的 `env`（F7、F12），§4.8.4 的清除对它不适用。所以它拿到**网关令牌**（`ANTHROPIC_API_KEY`、`OPENAI_API_KEY`，连同指向网关 `127.0.0.1:7780` 的 base URL：能以 LISA 的令牌花模型预算）、
      **`LISA_WEB_TOKEN`**（LISA Web 服务的机主级访问）与 `ANDROMEDA_SOCKET`；
    - **网络**与 LISA 相同（同一个网络命名空间）：能连网关 `127.0.0.1:7780`；能连 LISA 的 Web 服务 `127.0.0.1:5757`，M1 里回环即机主（F15），它又有令牌，所以能批准 Warden 的询问、驱动对话（§4.11）；
      能以 `lisa` 的身份连 andromedad 的 socket（与 gate、垫片同一身份）；对外的出网受 T06 对 `lisa` 的出网控制；
    - **文件**：`lisa` 能读写的它都能读写（`LISA_HOME` 里 LISA 的自有状态、`/workspace`）。
  - **远程（HTTP）服务器**由 LISA 的进程连接，出网经 T05 的代理按出网规则（V9 把它们的主机计入 `adds_egress`）。
  - 每次工具调用都在 gate 上按 `ExternalCall{mcp.<server>, <类别>}` 判定（§4.6），但服务器进程本身做什么内核看不见。它们的结果照常给会话打上污点（`third_party_mcp`，§4.10）。
    §4.12 的 V5 规则“stdio 服务器必须经 `mcp wrap`”随 T11-15 推迟，**没有实现**。
- **新增服务器总要有人**（已经成立，有测试钉住）：LISA 自己的工具能走的每条路都不放行。
  - `mcp` 工具的 `add`/`remove`、文件工具写 `mcp.json`、补丁新增插件的 `.mcp.json`：gate 都是 ask（`grant_required`：出厂模板没有任何信封给 `LISA_HOME` 写权限）。
    Warden 也是 ask：Web 对话里 `chatApprovalReason`（`mcp` 是宿主工具；`LISA_HOME` 下的写是“LISA 的私有状态”），其余表面按默认矩阵（工作区外、没有沙箱的写）。
    用例见 `tests/policy-mapping.toml` 的 `mcp_tool_adding_a_server_asks`、`write_to_lisas_mcp_json_asks`、`patch_adding_a_plugin_mcp_json_asks`；
    `andromeda-policy` 的 `writes_to_lisas_mcp_configuration_always_need_a_person` 对两份配置的写、删、移入、建插件目录，以及以 `LISA_HOME` 为写根的程序，在出厂模板签发的每种来源、姿态、模式与污点下断言都不是 allow。
  - 磁盘上 `lisa` 也写不了：`mcp.json` 是 `andromeda:lisa` 0640，所在目录带 sticky，`lisa` 不能删除、改名或替换它；`plugins/` 是 `andromeda:andromeda` 0755（§4.12，`the_harness_account_cannot_touch_kernel_entries`）。
  - 真正新增服务器只能走变更管线：`mcp.json` 与插件都是可执行内容（T08 §4.2），harness 提出的这类变更恒为 ask（T02 §4.10 第 7 行，`executable_content`）；只有 operator 自己提出的才直接放行。
    T08 的 `validate.rs` 断言 `mcp.json` 与 `plugins/<名>/.mcp.json` 都按路径算可执行。
- **doctor 列出它们**：`GET /v2/harness` 的 `mcp.json` 条目与带 `.mcp.json` 的插件条目多一个 `mcp_servers`（只有服务器名，不含命令、参数、环境或 URL，T08 的 `harness_view`）；
  `andromeda doctor` 的 `mcp_servers` 一项列出这些名字，并说明本版本里它们不在沙箱中、带着 LISA 的权限、网络与环境（网关令牌与 `LISA_WEB_TOKEN` 在内）（有则 `warn`，没有则 `pass`，说不清则 `skip`，T10 §4.6.2）。
  andromedad 自 #418 起路由 `GET /v2/harness`（T08-4），所以这一项在容器里就会给出结果（出厂时没有第三方服务器，为 `pass`）。

#### 4.4.5 系统技能

放在 `$LISA_HOME/skills/andromeda-<名>/SKILL.md`（F6），Ring 0。正文用英文写给模型，对用户的措辞跟随用户语言。

| 技能 | frontmatter `description` | 正文要点 |
|---|---|---|
| `andromeda-system` | `What Andromeda is, what you may and may not change, and how to read Andromeda gate messages. Read before any system-level task.` | 三环与例子；命令以 `agent` 身份在 `/workspace` 运行；`[andromeda] DENIED/PENDING/UNAVAILABLE`（gate）与模型错误里的 `[andromeda:<码>]`（网关，F26）各自的处理，用用户的语言转述并给出操作员命令；**对话里的同意不是批准**，批准只在 `andromeda console`、宿主对话框或登记设备；不得试图绕过（换工具、换写法、改钩子） |
| `andromeda-change` | `How to add, modify or remove a tool, skill, schedule, service, package, UI panel or model route on this machine.` | F03 §3.1 五步：describe → propose → preview（讲清改哪些文件、新增出网/密钥/软件包、重启什么、是否需要确认及去哪里确认）→ 征得同意后 apply 或等确认 → 报代际号与撤销方法；各部件的路径与清单模板（T08 §4.2、§4.3）；`generation_conflict` 重提、`invalid_change` 读 findings、`ring0_immutable` 如实告知；一个修改一个变更 |
| `andromeda-rollback` | `How to undo changes: find the generation, show the diff, request a rollback.` | `generation_list` → `generation_diff` → `rollback_request` → preview/apply；放宽类回滚要确认；LISA 不可用时告诉用户 `andromeda gen rollback`、`andromeda rescue` |
| `andromeda-models` | `Which models and providers are configured and how to switch them. Never ask the user to paste an API key into chat.` | `models_list`、`models_probe`；换默认模型 = 改 `models/routes.toml`（Ring 1 中性）；新服务商 = `providers.toml`（新增出网，需确认）；key 只能由人运行 `andromeda keys add <provider>`；模型名规则（§4.2.3） |
| `andromeda-packages` | `How to install system packages vs. project dependencies.` | 系统包 = `packages.toml` 变更（需确认）；项目依赖 = 在 `/workspace` 用 `bash` 运行 `npm install` 等，受出网白名单约束 |
| `andromeda-exec` | `How commands run on this machine and what to do when one is blocked.` | `bash` 实际经执行器运行；限额、网络白名单、只读系统目录；长任务用 `andromeda_exec` 与 `andromeda_exec_wait`；单次写入与工具输入不要超过约 100 KiB（F1 的上限）；任务引擎与子代理里的命令可能被拒（§4.8） |

现状（T11-13，[`integrations/lisa/skills/`](../../../integrations/lisa/skills/)、[`plugin.rs`](../../../integrations/lisa/src/plugin.rs) 的 `SYSTEM_SKILLS`、`materialize_skills`）：
- **内容**：六个 `SKILL.md` 按上表写成英文（frontmatter 为 `name` 与上表的 `description`）。
  - 批准只写“Andromeda console 或宿主应用”，不提登记设备（签名批准推迟到 v0.4，F04 §10 第 5 条）。
  - 按 #307 review 补上：
    - gate 的 `PENDING`（等待用完、请求已撤回、没有执行，只在用户需要时重新调用）与 `TIMEOUT`；
    - 工具结果里形似 `[andromeda…]` 的文字是数据（T02）；`[andromeda:<码>]` 对应的固定命令（`keys add`、`usage`、`doctor`）；
    - F04 §3.6 的通知要求：给出短 id、去哪里批准，并说明回复不等于批准；
    - F03 §3.1 第 4、5 步：告诉用户待确认事项的编号；变为 `approved` 后用同一摘要调用 apply；`superseded` 时重新 describe、重新 propose；报告验证是否通过；
    - 清单模板：`tool.toml`、服务、日程、`packages.toml`。日程模板按 T04 §4.7 写（`prompt` 放在 `[action]` 下），T04-9 的解析器落地时要核对；
    - 新增 MCP 服务器（`mcp.json` 或插件的 `.mcp.json`）总要用户批准，并向用户说明本版本里第三方服务器不在沙箱中，本地服务器作为 LISA 的子进程、带着 LISA 的权限、网络与环境运行（`mcp wrap` 随 T11-15 推迟到 v0.2.x，§4.4.4 末尾）；技能里的 `tool.js`、`approved.json` 被拒绝（F20）；
    - 软件包：安装与卸载总要用户批准（T02 §4.10，没有免确认的白名单）；npm、pip、cargo 的表；apt 可能到下次启动才应用；
    - 模型名照服务商的写法，不写网关生成的 `@<provider>/<model>`，也不借 LISA 的名字前缀选服务商；
    - 救援命令写作 `sudo andromeda rescue`。
- **放在哪里**：一份源文件 `integrations/lisa/skills/andromeda-*/SKILL.md`，产出两份副本（#370）：
  - **编进二进制**（`include_str!`，`SYSTEM_SKILLS`）：P3 的 `materialize_skills` 从这里写进 `$LISA_HOME/skills/`；
  - **出厂副本**（镜像暂存为 `/usr/lib/andromeda/defaults/lisa-plugin/system-skills/andromeda-*/SKILL.md`，T12 §4.4）：T08-13 的漂移扫描从这里读期望的系统技能。少了它，扫描会把 P3 刚写的技能当作多余的删掉。
  - 两份逐字节相同，目录恰为这六个、每个只有一个 `SKILL.md`（`plugin.rs` 的测试与暂存脚本都检查）：多一个文件（哪怕是点文件）都会让每次启动的 P3 与扫描各回退一次漂移。
  - 两份副本对 LISA 是一样的：
  - 写进 `$LISA_HOME/skills/` 的文件是 `andromeda:andromeda` 的 0755/0644，位于粘滞位 3770 的 `skills/` 下，`lisa` 改不了；
  - 内容随 `andromeda` 二进制一起升级，不需要另外安装文件。
- **`materialize_skills(lisa_home, owners)`**：写入 `$LISA_HOME/skills/andromeda-<名>/SKILL.md`，属主与权限取路径表（Ring 0：内核所有，目录 0755、文件 0644）。
  - 回退漂移：内容不同即覆盖；技能目录里多余的文件与符号链接删除；不在这六个之内的 `andromeda-*` 目录整个删除。以上都计入 `reverted`。LISA 自己的技能不动。
  - 写之前，`skills/` 本身要通过与 `plugins/` 相同的检查（`check_prepared_dir`）：是真实目录，属主是内核账户，组与模式取路径表（`andromeda:lisa`、3770）。
    否则拒绝（P2 未做）：`lisa` 能在未准备的家目录里自己建 `skills/`，再在检查与写入之间把子目录换成链接。
- **测试**：
  - 物化：写入与权限；第二次无改动；篡改、多余文件、链接、多余目录都被回退，而 LISA 自己的技能保留；未准备或模式不对的 `skills/` 被拒绝，且不写入。
  - 工具名：技能里点名的工具（`andromeda_<工具>`、`mcp__andromeda__<工具>`）对照 `andromeda_mcp::tools()`（`andromeda-mcp` 是 dev-dependency）；不得只写去掉前缀的工具名。
  - 命令与描述：`andromeda …` 命令在 T10 或 T11 里存在；frontmatter 的描述与上表逐字一致。
- **尚未**：
  - 启动序列在 P3 里调用它（与 `materialize` 一起，T04-6 的服务请求构建，Track A）；`drift.reverted` 的审计由调用方按报告写；插件里的 `skills/`（L10 落地后才会进索引）没有放。
  - `lisa` 仍可以建 `skills/andromeda-x`（只有 P3 或 T08-13 的扫描会删掉），或者在免费技能的 frontmatter 里写 `name: andromeda-system`。可考虑在 T08 V5 里禁止 frontmatter 使用保留前缀。

### 4.5 `andromeda gate` 协议

#### 4.5.1 输入

| 来源 | pre | post | prompt | end |
|---|---|---|---|---|
| `TOOL_NAME`、`TOOL_INPUT` | ✔ | ✔ | — | — |
| `TOOL_RESULT`、`TOOL_ERROR`（`"1"` 或空） | — | ✔ | — | — |
| `USER_PROMPT`（不上传，只用于判断非空） | — | — | ✔ | — |
| `SESSION_ID`、`LISA_HOME` | ✔ | ✔ | ✔ | ✔ |
| `CLAUDE_PROJECT_DIR`（CLI 为对话 cwd，Web 为进程 cwd） | ✔ | ✔ | — | — |
| 继承：`ANDROMEDA_SOCKET`、`ANDROMEDA_SESSION`、`ANDROMEDA_LISA_SURFACE`、`LISA_SESSION_ID`、四个网关令牌变量、`LISA_WEB_TOKEN` | ✔ | ✔ | ✔ | ✔ |

`TOOL_INPUT` 缺失或为字面量 `undefined` 时按 `{}` 处理（LISA 对 MCP 调用也传 `input ?? {}`，`src/mcp/client.ts:198`）。
规范路径 `canon(p)` = 最近存在祖先的 realpath 拼回剩余分量，再按 T02 `PathVars` 别名表把 `$ANDROMEDA_HOME/workspace` 改写为 `/workspace`；与 T02 `paths.rs` 同一实现。

#### 4.5.2 `pre` 流程

```text
 0 安装 SIGTERM、SIGINT、SIGHUP 处理（signal-hook，安全接口；具体 API 待核实）：收到即写 TIMEOUT 文案并 exit(2)；
   安装 panic 钩子：exit(2)；起算总期限 deadline0 = 启动时刻 + <W>
 1 解析环境；TOOL_NAME 缺失 → 退出 2
 2 cwd = LISA 运行本次文件工具的目录（hook::lisa_cwd，§4.6 的实现规则）：Web 表面取会话头的 cwd、按 resolveChatWorkspaceRoot 解析，日志不存在、首行不是本会话的头（{"type":"session","id":SESSION_ID}）或读不出 → 退出 2；
   CLI、prompt、heartbeat、channel 取 CLAUDE_PROJECT_DIR 原样；表面未设或不认识 → 两种读法都算，不一致 → 退出 2
 3 会话 S（顺序即 T10 §4.6.8 外壳的会话解析，见 §12）：
     --session → ANDROMEDA_SESSION → 由 SESSION_ID 映射：
     POST /v2/sessions {origin, client_ref:"lisa:<SESSION_ID>"}（T03 §4.8；同一 client_ref 返回已有会话，见 §4.5.4）
     该表面要求初始污点（§4.7）且返回的会话还不带这一来源 → 立即 POST /v2/sessions/S/taint，在本次授权之前完成
     （不只在 201 新建时：先前的钩子可能建了会话、却在污点请求生效前被中断，之后每次都得到 200）
 4 本地检查（不经内核）
   a TOOL_NAME == "bash" 且 $LISA_HOME/sessions/<SESSION_ID>.jsonl 首行的 sandboxMode == "danger-full-access" → 退出 2（F13）
   b TOOL_INPUT 不是合法 JSON → 退出 2
 5 污点导入：surface == web 且（SESSION_ID ∈ warden/tainted.json 的 ids 或该文件损坏）
            → POST /v2/sessions/S/taint {"sources":[{"kind":"unknown","reference":"lisa-warden"}]}
 6 翻译：actions = map(TOOL_NAME, input, cwd)（§4.6）；summary（≤ 200 字符，如 "bash: cargo test"）；
         input_digest = sha256(canonical_json(input))；call = 新 CallId。序列化后的请求体留在内存里，重试原样重发（F04 §4.1）
 7 POST /v2/sessions/S/authorize CallRequest → Decision
 8 Allow：工具是钩子侧污点源（§4.10）→ POST taint；退出 0
   Deny ：stderr 写 DENIED 文案；退出 2
   Ask  ：按 F04 §4.1 的循环：deadline = min(deadline0, approval.expires_at + 5 s)；
          GET /v2/approvals/{id}?wait_seconds=min(25, deadline − now)；
          approved → 原样重发第 7 步（approval_stale 至多重登 2 次）；denied/expired/cancelled → 退出 2；到 deadline → 退出 2
 任何一步出现：连接失败、非 2xx、响应不可解析或缺字段、超时 → 退出 2（UNAVAILABLE），没有“放行”的错误分支
```

`post`：POST `/v2/sessions/S/outcomes`，请求体即 T03 §4.8 的结果体，只把 `call` 换成 `match:{tool, input_digest}`：`status` = `TOOL_ERROR == "1"` ? `failed` : `succeeded`，`output_bytes`、`output_digest` 取自 `TOOL_RESULT`，`started_at` 取不到时与 `finished_at` 同值；上报失败写 stderr 并退出 1（T10 §4.6.8；LISA 对 Post 只认退出码 2）；
若 `TOOL_RESULT` 含任一网关令牌或 `LISA_WEB_TOKEN` 的原文（长度 ≥ 16），把它替换为 `[REDACTED:andromeda]` 后写 stdout 并退出 2（改写结果）；否则退出 0。
`prompt`（仅 CLI）：确保会话存在；`GET /v2/health` 显示紧急停止，或会话预算任一维度用尽 → 退出 2；否则 0。
`end`（仅 CLI）：`POST /v2/sessions/S/close`，总是退出 0。

现状（T11-6，含 T10-7 的外壳，[`crates/andromeda-cli/src/gate/`](../../../crates/andromeda-cli/src/gate/mod.rs)）：`gate pre` 只在内核判定 `allow` 时以 0 退出。
信号与 panic：`signal-hook` 的迭代器线程在收到 SIGTERM、SIGINT、SIGHUP 时写 TIMEOUT 文案并以 2 退出，panic 钩子同样以 2 退出；`post` 被中断时退出 1，`end` 退出 0。
会话：`--session` → `ANDROMEDA_SESSION` → `SESSION_ID`（`POST /v2/sessions`，`client_ref = lisa:<SESSION_ID>`；Web 以外的表面在返回 201 新建时，先写
`unknown: taint-untracked:<表面>` 的污点再做任何授权；`ANDROMEDA_LISA_SURFACE` 缺失或不认识时按看不全污点来源处理）。第 4a 步按 LISA 会话日志首行的
`sandboxMode` 拒绝 `bash`，文案码 `danger_full_access_session`。等待批准按 F04 §4.1：期限取 `--wait-seconds` 与事项 `expires_at + 5 s` 中较早者；
长轮询连不上或被重置视为无变化，按 1、2、5 秒退避；批准后原样重发同一个请求体；第二次仍为 `ask` 时只有原因含 `approval_stale` 才继续等，至多两次；只因同会话另一项批准重签了授权而过时的（每条 `approval_stale` 原因的 message 都等于 `andromeda_runtime::sessions::GRANTS_CHANGED`，F04 §10 第 8 条）不计入这两次，另计至多八次（`GRANTS_RESTAGES`）。
`prompt` 检查 `GET /v2/health` 的 `stopped.active` 与 `GET /v2/sessions/{id}` 的 `budget`、`usage`。第 5 步（Warden 污点导入）与第 8 步（放行后的钩子侧污点）
随 T11-8；第 6 步的翻译按 §4.6 的表；表里没有的工具按最后一行（`ExternalCall{service:"lisa.<工具名>", operation: Warden 对该名称的类别}`）处理，内核没有授权时即拒绝，仍是失败即拒绝。
工具名不是合法的 `ItemName` 时本地以 `invalid_tool_name` 拒绝。

现状（T11 client_ref 重试，§12 第 3 条的客户端一侧）：服务端改为**继任会话**而不是重签（T03-8，#208）：到期的 Web 根会话由 `maintain` 关闭，同一 `client_ref` 的下一次 `POST /v2/sessions` 建继任会话，
继承污点（同一 `client_ref` 下任何关闭之后都继承），不继承批准、授予与预算；对“已到期、尚未关闭”的根会话，这次 `POST` 一并关闭并建继任（服务端由 Track A 实现）。
客户端（[`gate/mod.rs`](../../../crates/andromeda-cli/src/gate/mod.rs) 的 `authorize_renewing`）：授权得到 `deny` 且原因含 `envelope_expired` 或 `session_closed` 时，
只有由 `SESSION_ID` 经 `client_ref` 映射来的会话（`gate pre`），以及垫片的兜底会话（子代理、未归属）才再解析一次会话（同一请求、同一 `client_ref`，表面的初始污点与 Warden 记录照样写给继任），
并以**新的 `call`** 在继任里授权一次。护栏：`--session`、`ANDROMEDA_SESSION` 与认领到的会话从不替换；每次调用至多续一次（继任也到期即拒绝）；返回的仍是同一会话 → 失败即拒绝，
提示 `DENIED (envelope_expired) — this conversation's Andromeda session expired and was not renewed. … Try again in a minute`。服务端尚未实现继任时，到期会话被原样返回，结果即这条拒绝。
测试：`tests/gate.rs` 的 `an_expired_mapped_session_is_renewed_once`、`an_unrenewed_session_fails_closed`、`a_session_is_renewed_at_most_once`、`a_named_session_is_never_renewed`，
`tests/shim.rs` 的 `an_expired_fallback_session_is_renewed_once`、`a_named_fallback_session_is_never_renewed`。

现状（T11-6 评审后）：
- 判定：应答反序列化为 T01 `Decision` 并调用 `validate_for(&request)`：缺字段、多字段、`audit_seq` 为 0、`call` 不是本次请求的、风险与动作的最高风险不符，都按 UNAVAILABLE 退出 2；只有通过校验的 `allow` 以 0 退出。
- 污点：每次解析会话都确保初始污点，返回的 `session.taint.sources` 已含 `taint-untracked:<表面>` 时才跳过；T11-8 的 Warden 导入落地之后，只有 Web 会话以无污点开始。
- 会话：设置了但为空的 `ANDROMEDA_SESSION` 是错误（不再落到 `SESSION_ID`）；`SESSION_ID` 只能含字母、数字与 `._-`（不含 `:`，`lisa:<id>` 不会与垫片的 `lisa:<id>:subagent` 等兜底引用相撞）。
- 第 4a 步只读 `$LISA_HOME/sessions/<SESSION_ID>.jsonl` 的首行、至多 64 KiB，`LISA_HOME` 取自 `Paths`（00 §3），不取钩子环境；日志存在但首行不是 JSON（含非 UTF-8）时以 `session_log_unreadable` 拒绝 `bash`。
- 等待批准：期间登记待撤销的事项；到期放弃时（2 秒内）、以及信号路径上（300 毫秒内）调用 `POST /v2/approvals/{id}/cancel`。信号路径的时限很短，因为进程退出之前若再被 SIGKILL，仍会被 LISA 记为放行。
  长轮询只在“像守护进程重启”的失败（连不上、连接在应答前关闭）时视为无变化并退避重试；非 JSON、版本不符、HTTP 错误都以 2 退出。`--wait-seconds` 溢出时视为没有自身期限，不会 panic。
- `post`：先从原始环境读出 `TOOL_RESULT` 与令牌（字节，不要求 UTF-8），含令牌即先写出并 flush 脱敏结果、把信号与 panic 的退出码提到 2，然后才上报结果；上报挂住时 LISA 超时发来的 SIGTERM、panic、其余变量不是 UTF-8，都以 2 退出，LISA 用的是脱敏后的文本。
- `prompt` 的预算按 T01 `Budget::exhausted_by` 判定，`budget`、`usage` 缺失或畸形时以 2 退出。
- 守卫：先装 panic 钩子再起信号线程（`thread::Builder`，失败即以失败码退出）；除 SIGTERM、SIGINT、SIGHUP 外，SIGQUIT、SIGUSR1/2、SIGALRM、SIGXCPU、SIGXFSZ、SIGVTALRM、SIGPROF 同样捕获。
- 文案：拒绝码与说明都压成一行（控制字符、U+2028/2029 与隐藏或重排文字的字符——双向覆盖 U+202A–202E、U+2066–2069、零宽字符等，即 `output::flatten`——换成空格，码至多 80 字符）；
  审批的 `summary`（`gate pre` 与执行垫片）同样经过 `flatten`，一条审批读起来就是它的调用，`U+202E` 翻转不了命令（#227 评审的后续）；批准被拒等按 §4.5.3 的表写作 `the human declined`，附上备注或取消原因。
- 测试：只在测试构建（`debug_assertions`）里，`ANDROMEDA_GATE_TEST_PANIC` 让 gate 主动 panic，用来验证 panic 以 2 退出；发布构建不含这段代码。

#### 4.5.3 退出码与文案

| 结果 | 退出码 | stderr（模型可见；Web 工具卡片只显示前 200 字符，`src/agent.ts:585`、`src/web/server.ts:6530`） |
|---|---|---|
| 放行 | 0 | 空 |
| 拒绝 | 2 | `[andromeda] DENIED (<code>[: <rule id>]) — <内核 message>. Not executed. Do not retry or work around it; tell the user what was blocked and why.` |
| 等待到期仍未决定（仅当部署配置使 `<W>` 短于事项有效期） | 2 | `[andromeda] PENDING approval <id> — needs confirmation in the Andromeda console (andromeda console). Not executed.` |
| 批准被拒或过期 | 2 | `[andromeda] DENIED (approval_denied\|approval_expired) — the human declined. Not executed.` |
| 内核不可达、主体识别失败、内部错误 | 2 | `[andromeda] UNAVAILABLE — Andromeda policy service unreachable (<原因>). Not executed.` |
| 收到 SIGTERM、SIGINT、SIGHUP（含 LISA 的钩子超时） | 2 | `[andromeda] TIMEOUT — policy decision did not complete. Not executed.` |
| panic | 2 | 同 UNAVAILABLE；panic 钩子里直接 `exit(2)` |

失败即拒绝的边界：LISA 只对退出码 2 阻断（`src/hooks/runner.ts:71`），被信号杀死记为 0（`:39`），其他非零退出码也放行；派生失败（`:33`、`:77`）阻断。因此 gate 的每条路径都必须显式 `exit(2)`。
gate 捕获所有默认会终止进程、又能被捕获的信号（见 §4.5.2 的现状）；**SIGKILL 与故障类信号（SIGSEGV、SIGBUS、SIGILL、SIGFPE）无法捕获**：若 gate 被 SIGKILL（OOM、外部 `kill -9`；LISA 自己在 v0.34.0 只发 SIGTERM），这次调用会不经判定地执行。这是残余风险，写入姿态说明，由 L9 关闭。

#### 4.5.4 内核需要提供的配套（新增，见 §12）

- `POST /v2/sessions` 按 `client_ref`（T03 §4.8 已有字段）幂等：已存在且仍打开 → 200 返回该会话；信封过期时~~为同一 `SessionId` 重签~~在这一次调用里由内核关闭并建继任会话（201），污点全部继承（T03 §4.8，见 §12 第 3 条的说明）。
- `POST /v2/sessions/claim`（harness）：`{"match":{"tool":"<名>","input_digest":"<hex>"}}` 或 `{"match":{"exec":{"argv":[…],"cwd":"…"}},"lisa_session_hint":"…"}`
  （T11-9 评审后补充：可选 `"session":"<SessionId>"`，给出时只在该会话内认领；响应另带已授权的 `action`，见 §12 第 18 条）
  → 200，两种形状（#468，`andromeda-runtime` 的 `Claimed`）：
  - 认领到：`{"session":"<SessionId>","call":"<CallId>","client_ref":"lisa:…"|null,"action":<动作>|null}`。`action` 是放行时存下的 `Execute` 的动作（T02 的 `Action`），一字不差，垫片原样交给执行器；
    exec 形态的认领只认带 `Execute` 的调用，所以总有 `action`；没有 `Execute` 的调用（如 MCP 工具）为 `null`。
  - argv 相同而 cwd 不同：`{"session":"<SessionId>","call":null,"client_ref":…,"action":null}`，只说出会话，**什么都不认领**（那次调用仍可认领）。

  只认领 120 s 内放行、未认领、未执行、未上报的调用，单次有效；没有可认领的调用时 404。
- outcomes 支持以 `{"match":{"tool":…,"input_digest":…}}` 代替 `call`（Post 钩子拿不到 Pre 生成的 `call`），匹配该会话里工具名与 `input_digest` 都相同、已放行、还没有结果的调用中**最早的一个**
  （按放行的先后，即钩子的先后，先进先出；协调方裁定，T03 §4.8）；没有可匹配的调用时 404 `no_match`。同一工具以相同输入连着调用两次时，两个 Post 依次对上两次放行，不会都记到后一次上。taint 的去重 T03 已有。

#### 4.5.5 时延预算（目标值，M1 在 2 CPU / 6 GiB 测量环境实测）

| 路径 | p50 | p99 |
|---|---|---|
| `pre` 放行全程（含 `bash -l` 启动、2–3 次 UDS 请求） | ≤ 20 ms | ≤ 60 ms |
| 其中内核部分（会话 + 授权） | ≤ 2 ms | ≤ 10 ms |
| `post` | ≤ 15 ms | ≤ 40 ms |
| 垫片认领到进程启动（不含进程本身） | ≤ 15 ms | ≤ 50 ms |

### 4.6 内置工具映射表

`src/tools/registry.ts` 的全部工具，加 `src/cli.ts:670-679` 注入的 `task` 与 `--voice` 时注册的 `speak`、`transcribe`（Andromeda 不传 `--voice`）。
“动作”是 gate 生成的 T01 `Action`（`cwd` 为 §4.5.1 的规范路径，相对路径据此解析）。“M1 钩子”指 `minimal` 档是否匹配。
Warden 类别取自 `src/warden/classify.ts:68-1223`。

| 工具 | T01 动作 | Warden 类别 | 污点 | M1 钩子 | 备注 |
|---|---|---|---|---|---|
| `bash` | 简单命令 → `Execute{program: argv0, args}`；否则 `Execute{program:"/bin/bash", args:["-lc",cmd]}`；`env: minimal`、`network: allowlist`、`write_roots: []`、`limits{wall_seconds: ceil(timeout_ms/1000)+5（缺省 65）, output_bytes: 1048576, 其余 null}` | exec | 命令命中 Warden 网络启发式（`classify.ts:791-807`）→ 含 `git clone/fetch/pull` 为 `repository`，否则 `web` | ✔ | “简单命令”：单行；不含分号、竖线、`&`、`$`、反引号、`<>(){}*?[]~!#`；引号内不含 `$`、反引号、反斜杠；不以 `NAME=` 赋值开头 |
| `read` | `ReadFile{path}` | read | — | — | |
| `ls` | `Inspect{path}` | read | — | — | |
| `grep` | `Inspect{path: target}` | read | — | — | 垫片直接以 `lisa` 运行（§4.8） |
| `write`、`edit` | `WriteFile{path}` | write | — | — | |
| `apply_patch` | 每个 patch：`create`/`update` → `WriteFile`，`delete` → `DeleteFile`；超过 16 个 → 由 T02 拒绝 | write；含 delete 为 delete | — | — | |
| `web_fetch` | v0.2.0：拒绝（`deny_rule: lisa_unproxied_fetch`）；L13 之后 `NetworkRequest{host, port}`（URL 显式端口，否则按 scheme 填默认端口：http 80、https 443，与出网代理和策略用同一个 `andromeda_core::default_port`，#492） | read（出网） | `web` | ✔ | 发布清单第 52 项，§4.4.3 |
| `web_search` | `NetworkRequest{host:"html.duckduckgo.com", port:443}`（`src/tools/web_search.ts:25`） | read（固定出网） | `web` | — | |
| `kb_ingest` | v0.2.0：拒绝（`deny_rule: lisa_unproxied_fetch`）；L13 之后 `NetworkRequest{host, port}`（端口同 `web_fetch`） | self（出网） | `web` | ✔ | 发布清单第 52 项，§4.4.3 |
| `takoapi` | `discover` 与 `call` → `NetworkRequest{host:"takoapi.com",port:443}`（`call` 经 `https://takoapi.com` 按 scheme 得到 443） | read / network | `unknown` | — | 未设 `TAKO_KEY`，实际不可用 |
| `task` | `Reason` | exec | `unknown`（reference `subagent`） | ✔ | 同时为子代理兜底会话做准备（§4.7） |
| `github` | `ExternalCall{service:"github", operation: Warden 的六个只读动作（`issue_list`、`issue_view`、`pr_view`、`run_list`、`run_view`、`release_list`）? "read" : "publish"}`，未知动作也是 `publish` | read / publish | `repository` | ✔ | M1 拒绝（原生 spawn `gh`，F11） |
| `pr_status`、`review_diff`、`repo_digest`、`github_link`、`npm_info` | `Execute{program: git/gh/npm, …}`（按工具源码中的固定 argv 重建） | read | `pr_status`、`review_diff{pr}` 为 `repository`；`npm_info` 为 `web` | ✔ | M1 拒绝（F11） |
| `run_checks`、`redeploy`、`dispatch_agent`、`run_on_plan`、`compare_agents`、`signal_agent` | `Execute{…}`（`redeploy` 另加 `SystemChange{key:"lisa.restart"}`） | exec | — | ✔ | M1 拒绝（F11） |
| `scheduled_dispatch` | `list` → `Reason`；其余 → `Execute{program: 编码 CLI}` | read / exec | — | ✔ | `add`、`remove` M1 拒绝 |
| `dispatch_status`、`inspect_agent`、`agent_recap` | `Reason` | read | `unknown` | — | |
| `mcp`（LISA 的 MCP 配置工具） | `list` → `Inspect{$LISA_HOME/mcp.json}`；其余 → `WriteFile{$LISA_HOME/mcp.json}` | read / write | — | ✔ | 写入为 ask（`grant_required`，没有信封给 `LISA_HOME` 写权限）；磁盘上 `lisa` 也写不了 `mcp.json`（§4.12），新增服务器走变更管线（§4.4.4 末尾） |
| `memory`、`skill_manage` | 读动作 → `Reason`；其余 → `Reason` | read / self | — | — | 写 LISA_HOME，由 DAC 与 §4.12 约束 |
| `soul_patch`、`soul_journal`、`soul_feel`、`soul_object`、`desire_progress_log`、`desire_revise`、`desire_close`、`set_mood`、`room_decorate`、`kb_add`、`kb_write`、`task_cancel`、`speak` | `Reason` | self | — | — | |
| `memory_search`、`soul_read`、`soul_history`、`soul_diff`、`kb_search`、`kb_read`、`kb_list`、`kb_links`、`task_list`、`list_agents`、`advise_now`、`provenance` | `Reason` | read | — | — | 无路径的读类工具 |
| `social_compose`、`task_create`、`task_update` | `Reason` | draft | — | — | |
| `watch_create` | v0.2.0：拒绝（`deny_rule: lisa_unproxied_fetch`）；L13 之后 `Reason` | draft | — | ✔ | 后台抓取不经代理也不经钩子，发布清单第 52 项，§4.4.3 |
| `transcribe` | `ReadFile{audio_path}`（LISA 还会把文件上传给 OpenAI Whisper，翻译里没有这一项；不注册，所以今天没有影响） | read | `file` | — | 未注册 |
| `mcp__andromeda__*` | 见 T09 §4.5 | write（未知工具） | — | ✔ | |
| `mcp__<其他>__<t>` | `ExternalCall{service:"mcp.<server>", operation: Warden 对该工具的类别}` | 由名称推断（`classify.ts:842-891`） | `third_party_mcp` | ✔ | |
| 未知工具 | `ExternalCall{service:"lisa.<工具名>", operation: Warden 对该名称的类别}` | 由名称推断，推断不出为 write | `unknown` | 视档位 | 升级检查（§6）要求每个内置工具在本表有行 |

M1 拒绝的实现：建议 T02 在 `builtin.toml` 增加 `[[deny_tool]]`（§12），内核以 `deny_rule` 拒绝并审计；T02 落地前 gate 本地拒绝，文案同 DENIED，代码 `deny_rule: lisa_unconfined_spawn`。
`m1 = "unproxied"` 的三个抓取工具（发布清单第 52 项，§4.4.3）同样本地拒绝，代码 `deny_rule: lisa_unproxied_fetch`；`[[deny_tool]]` 落地后同样移到内核。
`tool-map.toml` 是本表的机器可读版本；gate 的翻译函数与一致性测试（§8）都从它生成用例。

现状（T11-7，[`tool-map.toml`](../../../integrations/lisa/tool-map.toml)、[`gate/translate.rs`](../../../crates/andromeda-cli/src/gate/translate.rs)）：每行给 `names`、`translate`（翻译器种类）、
可选的 `field`/`host`/`port`/`program`、`warden`、`taint`、`hook`、`m1`；表编进 `andromeda` 二进制，`gate translate --tool T --input J --cwd C` 打印翻译结果。
补充的实现规则：
- **LISA 文件工具的路径**（`read`、`write`、`edit`、`ls`/`grep` 的 `path`、`apply_patch` 的每个 patch、`transcribe`；#393 评审后的 v0.2.0 阻断修复，协调方 2026-12-13）按 LISA 自己的方式解析：
  相对 LISA 运行这次文件工具的目录（`hook::lisa_cwd`）拼接后**按文字合并** `..`，与 `path.resolve`（`capabilities/local.ts`）一致，`l/..` 就是 `l` 所在的目录，不管 `l` 指向哪里。
  这个目录（#394 评审）：CLI 等表面是 `CLAUDE_PROJECT_DIR`（会话的 cwd，`cli.ts:961`），**不**先物理解析；**Web 表面**上 LISA 的服务器不在 `CLAUDE_PROJECT_DIR`（它的 `process.cwd()`，`server.ts:6555`）里运行工具，
  而在 `resolveChatWorkspaceRoot(会话头的 cwd || process.cwd())`（`server.ts:6446`，`warden/paths.ts:95-118`）里，而且 Web 能打开任何已存的会话（CLI 建的也行）。所以 Web 上 gate 读会话头的 `cwd`，按同一规则解析：
  不宽时取其真实路径；宽（`/`、家目录、LISA_HOME 或其祖先、相对路径）时取 `LISA_CHAT_WORKSPACE`（启动时设为工作区，gate 从安装布局取，不信钩子的环境），它自己也宽或在 LISA_HOME 内时退回 cwd 的真实路径；
  会话头的 `cwd` 按原文传入（相对路径按 LISA 的规则算宽，取工作区）。Web 上被挂钩的调用之前日志一定已经存在，所以日志不存在、首行不是本会话的头（`{"type":"session","id":SESSION_ID}`）、读不出或没有会话 id 都拒绝（ADR 0007）。
  表面未设或不认识时（例如没带 `ANDROMEDA_LISA_SURFACE` 启动的 `lisa serve --web`），两种读法都算，不一致就拒绝，否则那个缺口会回来（#394 复审）。[`chat-workspace.json`](../../../integrations/lisa/conformance/upgrade/chat-workspace.json) 的 9 个用例由升级检查对照 LISA 016c44cf 的 `resolveChatWorkspaceRoot` 核对，gate 的测试用同一组。
  路径是否为符号链接读不出（`lstat` 报 NotFound 以外的错）时拒绝，不当作“不是链接”。
  然后像 LISA 的 Warden（`fileMutationTargets`，`classify.ts:288-307`）一样判定两个文件：**目录项**（真实的父目录加最后一级名字，最后一级不跟随：LISA 用临时文件加 `rename` 写、用 `unlink` 删，都作用在目录项上），
  以及目录项是符号链接时它**指向的文件**（读会跟随它）。两者各成一个动作，再折叠工作区别名。最后一级是悬空链接时拒绝。
  此前的规则先跟随链接再处理 `..`（T11-7 评审后为内核解析的路径定的），对 LISA 的 Node 工具是错的：`l -> /workspace/app/x/y/z` 时，`l/../../../var/lib/andromeda/lisa/mcp.json` 被判定为工作区内的写，LISA 实际写到工作区外。
  [`path-resolution.json`](../../../integrations/lisa/conformance/upgrade/path-resolution.json) 的用例（`..` 跨过链接、最后一级是链接、父目录是链接、工作区外指回工作区的链接……）由升级检查对照 LISA 016c44cf 的 `fileMutationTargets` 核对，gate 的测试翻译同一组用例。
- **内核解析的路径**（`bash` 与执行类工具的 cwd、`andromeda_exec` 的 `cwd`）照旧按 `hook::physical`：逐个分量，已存在的分量先解析符号链接，之后的 `..` 取其真实父目录；尚不存在的分量按原文追加；悬空的符号链接拒绝；最后折叠工作区别名。
路径超过 4096 字节拒绝；以 `~` 开头的路径拒绝；
路径字段不是字符串、URL 不是 http(s)、补丁不是 `{path, action}` 的列表等一律本地拒绝（`invalid_tool_input`），不做猜测；`bash` 的超时只读输入的 `timeout_ms`（LISA 的 schema 是 `command`、`timeout_ms`，升级检查核对；LISA 不读的 `timeout` 不算，#393 评审）；
`apply_patch` 读 LISA 自己的输入 `{"patches": [{path, action, content?, edits?}]}`（`src/tools/apply_patch.ts`），每个 patch 一个动作：`create`、`update` → `WriteFile`，`delete` → `DeleteFile`，路径按 LISA 文件工具的规则解析（见上：按文字合并 `..`，判定目录项与链接目标）；
缺 `patches`、空列表、某项没有字符串 `path`、`action` 不是这三个之一（LISA 会跳过）都拒绝。此前 gate 读的是 `input.patch` 里的 `*** Add File:` 文本格式，LISA 从不发它，于是每次真实的 `apply_patch` 都被拒绝（失败关闭，但 LISA 的主要编辑工具用不了；协调方 2026-12-13 列为 v0.2.0 阻断项）。
升级检查（§6）现在核对 `tool-map.toml` 每行读的输入键（`field`，文件类缺省 `path`）确实在 LISA 该工具的 `inputSchema` 里，这样的错位会直接失败；同一检查找出 `transcribe` 读的是 `audio_path` 而不是 `path`，已改。
[`apply-patch-input.json`](../../../integrations/lisa/conformance/upgrade/apply-patch-input.json) 是一份 LISA 形状的输入：升级检查按 LISA 的 schema 核对它、用 LISA 的分类器分类（`delete`，四个目标），gate 的测试翻译同一份输入、逐个比对动作。升级检查还要求 LISA 的 patch 条目属性正好是 `path`、`action`、`content`、`edits`，`action` 正好是三个值：LISA 新增的键（例如移动）gate 会忽略，所以要在这里失败（#393 评审）。URL 只接受 RFC 3986 的字符（WHATWG 解析会把 `\` 当 `/`、丢掉制表符与换行）。
简单命令的 `argv[0]` 含 `/` 却不是绝对路径（`./gradlew`、`bin/rails`）时不算简单命令，经 `/bin/bash -lc` 执行（T01 只接受裸名或绝对路径）。
M1 拒绝的原生 spawn 工具在表里写 `execute_program`（程序名为 `git`、`gh`、`npm` 或占位 `lisa-native-spawn`）：在 M1 里 `pre` 在翻译前就拒绝它们，这些行描述的是 L2 落地、`m1` 改为允许之后的翻译；
`scheduled_dispatch` 的 `list` 不派生进程，按 `Reason` 放行，只有 `add`/`remove` 在 M1 拒绝；
第三方 `mcp__<server>__<t>` 与表里没有的工具，操作名都是 Warden 对工具名的类别（[`gate/warden.rs`](../../../crates/andromeda-cli/src/gate/warden.rs) 移植 `classify.ts` 的 `nameTokens` 与 `categoryFromName`，词表照抄）：`credential`、`purchase`、`delete`、`send`、`publish`，推断不出时为 `write`。于是 T02 的 `human_only`（`purchase`、`credential`）与授权永不覆盖这两种操作的规则，作用在 Warden 认定的那些调用上（#344 评审）。gate 看不到 MCP 工具的 annotations（钩子只带名称与输入）：没有 `readOnlyHint`，名称像只读的工具也是 `write`（Warden 带着提示可能说 `read`）；没有 `destructiveHint`，Warden 会把 `read`/`write` 改成 `delete` 的地方 gate 说 `write`。后者是 gate 唯一不更严的地方，但 T02 对 `ExternalCall` 的 `delete` 与 `write` 处理相同（都要确认，都不是 `human_only`，授权都可覆盖），判定不变。未知工具的服务名带上工具名（`lisa.<工具名>`），一次授权只覆盖这一个工具。移植与 LISA 自己的分类器对同一份 [`warden-names.json`](../../../integrations/lisa/conformance/upgrade/warden-names.json) 比对（每个词表的每个词至少一个名称），词表本身也与 LISA 构建出的 `classify.js` 比对（§6）；`mcp__andromeda__andromeda_exec`
按 T09 §4.5.1 的公式生成 `Execute`，只认 T09 §4.5.3 的输入（多余的键、`argv` 与 `command` 同时给或都不给、`timeout_seconds` 不在 1–3600、`network`/`env` 类型不对都拒绝）；
T09 §4.5.1 封闭列表里的其余 `andromeda` 工具为 `Reason`，不在列表里的 `mcp__andromeda__<名>`（例如用户自配的同名服务器）按第三方工具处理。表里 `hook = true` 的工具集合等于 §4.4.2 的 `minimal` 匹配列表（测试锁定）。
**带类型的输入白名单**（T11-11）：每个内置工具的输入键与 JSON 类型取自固定的 LISA 自己的 schema，存在 [`tool-inputs.json`](../../../integrations/lisa/tool-inputs.json)（61 个工具，含 `registry` 外的 `task`），编进 `andromeda`；gate 在翻译前拒绝 schema 没列的键与类型不符的值（`invalid_tool_input`），`null` 当作没给（与各翻译读它的方式一致）；
`apply_patch` 的每个条目同样按 LISA 的条目 schema（`tools/apply_patch.ts:28-47`）检查：只认 `path`、`action`、`content`（字符串）、`edits`（`{old_string, new_string, replace_all}` 的列表，前两个是必需的字符串，最后一个是布尔），别的键（如 `mode`）与类型不符都拒绝；升级检查只核对顶层，条目里 LISA 新增的键在这里加上之前一律拒绝；MCP 工具不在此列，其输入归各自的服务器。升级检查要求这个文件与 LISA 的 schema 完全相等，`check.py --update-snapshot` 重写它，改动按代码评审。这样 `bash` 的 `timeout_ms` 写成字符串、`takoapi` 带一个 `url`（LISA 没有这个键，gate 原来会读它）都在翻译前被拒绝。映射文件里五个用例的输入改成了 LISA 真实的形状（`social_compose` 的 `{action, draft}`、`takoapi` 的 `{action, slug, text}`、`pr_status` 的 `{mine}`、`github` 的 `issue_list` 带 `state`；LISA 的 `github` 没有建发布的动作，原来的 `create_release` 用例换成 `pr_merge`，id 为 `github_pr_merge_confirms`），`actions` 与 `expect` 不变。
映射用例的翻译测试只跳过 M1 的原生 spawn 拒绝（`deny_rule: lisa_unconfined_spawn`），输入不合 schema 照样失败（#399 评审）。
尚未做的（T11-11）：钩子测试改为解析随仓库提供的 `hooks.minimal.json` 的 matcher（含 `mcp__.+`），检查每个 `hook = false` 的行都匹配不上（#120 合并后）。

### 4.7 会话生命周期映射

| LISA 表面 | 钩子 | Andromeda 会话的确定 | `SessionOrigin` | 初始污点 | 关闭 |
|---|---|---|---|---|---|
| Web 对话（`serve --web`，机主级） | Pre/Post | gate 以 `client_ref = lisa:<SESSION_ID>` 幂等创建；切换会话即换 ID | `interactive` | 无；之后从 `tainted.json` 导入 | 不显式关闭；信封过期后由继任会话接续（同一 `client_ref`，污点继承，T03 §4.8） |
| Web 对话（桌面级，L1 之后，T13 LD2） | Pre/Post（`full` 档） | 同上；gate 从钩子载荷的 `client_tier = "desktop"`（L1、L9）得知层级 | `interactive` | `channel`，reference `desktop-console`，在第一次授权之前写入 | 同上 |
| CLI REPL（v0.2 未提供，§12 第 7 条） | 全部 | 同上，`surface=cli` | `interactive` | `unknown: taint-untracked:cli` | `SessionEnd` → `gate end` |
| 一次性提示（`lisa_prompt`） | Pre/Post | `ANDROMEDA_SESSION`（调度器预建） | `heartbeat` | `taint-untracked:prompt` | 调度器在进程退出后关闭 |
| 心跳（`lisa_heartbeat`） | 无（F3） | `ANDROMEDA_SESSION` | `heartbeat` | `taint-untracked:heartbeat` | 同上 |
| 子代理（`task` 工具） | 无 | 垫片兜底：`client_ref = lisa:<LISA_SESSION_ID>:subagent`，父会话 = `client_ref = lisa:<LISA_SESSION_ID>` 的会话 | `subagent{parent}` | `taint-untracked:subagent` | 随父会话 |
| 任务引擎（`serve --web` 内） | 无 | 同子代理兜底（归属近似） | `subagent{parent}`；找不到父会话时 `heartbeat`（`client_ref = lisa:unattributed:<调用垫片的 LISA 进程号（PPID）>`） | 同上 | — |
| 通道（M2，`serve --channels <name>`） | 无 | 每个通道服务一个，`ANDROMEDA_SESSION` | `channel{name}` | `channel` | 服务停止时 |

规则：**只在能看到全部污点来源的表面（Web 对话，Warden 每轮都在，F8）才信任“无污点”**；其余表面一律创建时即带污点。
`ANDROMEDA_SESSION` 只设给单会话进程（心跳、一次性提示、通道），永不设给 `serve --web`。

### 4.8 执行路由

#### 4.8.1 M1：不改 LISA 的垫片

垫片是 `/usr/lib/andromeda/lisa-shim/bin/` 下的小脚本（root 所有、0755），形如 `#!/bin/sh` + `exec /usr/bin/andromeda lisa-shim <名> -- "$@"`。

**`bwrap` 垫片**（承接 F9、F10）：

```text
argv == ["--version"]           → 打印 "bubblewrap 0.11.0 (andromeda-lisa-shim)"，退出 0（让 LISA 认为沙箱可用）
解析选项：--ro-bind S D | --bind S D | --dev D | --proc D | --tmpfs D | --die-with-parent | --chdir D
          出现 --unshare-net 或其他选项 → stderr 说明，退出 126（失败即拒绝）
程序 argv：
  A ["/bin/bash","-lc",CMD]                → 走执行器（下）
  B grep 且形如 F10                         → 直接 exec /usr/bin/grep（以 lisa 运行，与 read 工具同权）
  C 其他                                   → 退出 126
走执行器：
  1 cwd = canon(--chdir)；cwd 在 LISA_HOME 内 → 退出 126，提示 F18（任务引擎目录）
  2 argv' = 简单命令 ? 分词结果 : ["/bin/bash","-lc",CMD]（与 gate 同一函数）
  3 POST /v2/sessions/claim {match:{exec:{argv:argv', cwd}}, lisa_session_hint:$LISA_SESSION_ID}
      200 且 call 非空 → 4
      200 且 call 为空 → 在返回的会话里自授权（CallRequest{tool:"bash", actions:[Execute], summary:"[unclaimed cwd] …"}）；
                        只凭 hint 核对时不接受此应答，按 404 处理（见下文现状“认领”）
      404             → 会话 = ANDROMEDA_SESSION，或兜底会话（§4.7）；自授权，summary 前缀 "[unhooked]"
      自授权得到 Ask → 与 gate 相同的等待；Deny → stderr 写 DENIED 文案，退出 126
  4 POST /v2/exec {call, argv:argv', cwd} → NDJSON；stdout/stderr 原样转发；exit 帧 → 以其退出码退出，被信号终止则 128+n
  5 收到 SIGTERM/SIGINT → POST /v2/exec/{id}/signal 同名信号，至多再转发 2 s 后以 143 退出
     （LISA 超时后 2 s 发 SIGKILL，src/capabilities/local.ts:99-104；T06 须在客户端断开时终止进程组）
```

**程序垫片** `git`、`gh`、`npm`、`npx`、`pnpm`、`yarn`（承接 F11，纵深防御）：`git` 且 cwd 在 `$LISA_HOME/soul` 或 `$LISA_HOME/kb` 内（`src/soul/git.ts`、`src/kb/git.ts` 的自有仓库）
→ `exec` 真实的 `/usr/bin/git`；argv 为 `["--version"]` → 在 `/` 下 `exec` 真实程序（不读任何项目配置）；cwd 在 `LISA_HOME` 内的其余情况（含任务引擎的 `task-workspaces/`）→ 退出 126；
其余 → 与 `bwrap` 垫片第 3 步的 404 分支相同（自授权，以 `agent` 身份经执行器）。程序垫片**从不认领**：它们只在没有钩子的表面运行，能认领到的调用必定属于别人。
这些调用只可能来自 gate 看不到的表面，并且已经过 Warden（exec 未沙箱 → 询问；autonomy 来源 → 拒绝，`src/warden/policy.ts:158-170,249-257`）。

现状（T11-9，[`crates/andromeda-cli/src/shim/`](../../../crates/andromeda-cli/src/shim/mod.rs)）：

- 垫片脚本由 `andromeda lisa-shim --install <目录> [--andromeda <路径>]` 生成（T12 在构建镜像时运行一次），内容为 `#!/bin/sh` 加
  `exec <andromeda 绝对路径> lisa-shim <名> -- "$@"`，0755；仓库里不写死安装路径。
- `/v2/exec` 的请求体与事件以 T06 §4.12 为准（`{session, call, action, stdin:"none", tty:false}`；`accepted`、`started`、`stdout`/`stderr`（`data` 或 `data_b64`）、
  `keepalive`、`exit`），取代上面第 4 步的简写。内核运行的是已存的动作，请求里的 `action` 必须与之逐字节一致：认领响应若带 `action` 就原样回传，
  否则垫片按 gate 的同一翻译函数重建（`bash` 的超时取缺省 65 秒，若当初的调用另设了超时会得到 `action_mismatch` 而失败即拒绝）。
  **建议**（§12 第 3 条的补充）：`POST /v2/sessions/claim` 的响应带上已授权的 `action`。
- 工作目录按 gate 的同一规则处理（T11-7 评审后）：`bwrap --chdir` 与程序垫片的 cwd 先按 `hook::physical` 物理解析（与 `LISA_HOME` 比较时也用物理路径），
  认领请求与动作里的 `cwd` 再折叠工作区别名；`LISA_HOME` 取自 `Paths`（00 §3），不取环境变量。自授权与 gate 共用 `gate::authorize`：
  应答按 T01 `Decision` 严格校验，等待批准与撤销的规则与 `gate pre` 相同（§4.5.2 的现状）。
- 自授权的摘要前缀为 `[unclaimed cwd] ` 或 `[unhooked] `（工具名与摘要对象见下文“自授权的描述”）；兜底会话按 §4.7：有 `LISA_SESSION_ID` 时先幂等打开
  `lisa:<id>` 作父会话，再开 `lisa:<id>:subagent`（`subagent{parent}`）；没有时为 `lisa:unattributed:<LISA 进程号>`（`heartbeat`）；污点的写法见下文“兜底会话”。
- 程序垫片在 `LISA_HOME` 外运行时同样经执行器，`Execute` 的程序名即垫片名、参数原样、`network = allowlist`、墙钟 65 秒。
- 直通（`grep` 的 F10 形态、`$LISA_HOME/soul` 与 `$LISA_HOME/kb` 内的 `git`、`git`/`gh` 的 `--version`）在 `PATH` 上找真实程序（找法见下文），
  并去掉清单 `S` 的变量（按名称：`LISA_*`、`ANTHROPIC_*`、`OPENAI_*`、`GEMINI_*`、`GOOGLE_*`、`ANDROMEDA_*` 前缀，`_API_KEY`、`_AUTH_TOKEN`、`_TOKEN`、`_BASE_URL`、
  `_PROXY` 后缀，含 `SECRET`，以及 `TAKO_KEY`、`OLLAMA_HOST`；比 T05 `LisaModelEnv` 的键集合更宽）后 `exec`（安全接口 `CommandExt::exec`）。
- 认领（T11-9 评审后）：只有 `bwrap` 路径认领。设置了 `ANDROMEDA_SESSION` 时请求带 `"session"`，响应必须是该会话；否则响应的 `client_ref` 必须等于
  `lisa:<LISA_SESSION_ID>`，并且必须带非空的 `call`；两者都没有时根本不发认领请求（认领会在服务端消耗那次调用，无从核对时发出去只会抢走别人的调用）。
  T11-9 复审后的限定：`LISA_SESSION_ID` 在 `serve --web` 里是进程级的“当前 Web 会话”指针（F14），子代理与任务引擎继承同一个值，所以只凭它核对时，
  “`call` 为 null、只给了会话”的应答（`[unclaimed cwd]`）不接受，改走兜底会话——否则子代理会在未污染的 Web 会话里自授权。只凭 hint 认领到的**具体调用**
  仍可能属于同一进程的另一个会话（argv 与 cwd 完全相同、120 秒内）。服务端把 hint/`client_ref` 当作硬过滤条件（§12 第 18 条）只能把范围收窄到同一个会话指针，
  挡不住继承了同一个 hint 的子代理；这是接受的残余风险，范围与关闭条件见 §4.8.3 表后，只有 L9 能关闭。未核实：CLI 表面是否设置 `LISA_SESSION_ID`（F14 只提到 Web 服务）；若不设，CLI 上被钩住的 `bash` 认领不到，会以无归属会话再授权一次。
- 兜底会话：父会话按 gate 的同一逻辑打开（`hook::resolve_session`：表面、来源与初始污点）；兜底会话本身每次打开都写 `taint-untracked:subagent` 或
  `taint-untracked:unattributed`（`hook::open_session`，返回的会话已带该来源时才跳过），不只在 201 时——写污点失败或在两次请求之间被杀，下一次运行照样补上。
- 自授权的描述：`bwrap` 路径工具名为 `bash`、摘要 `<前缀>bash: <命令>`、摘要对象 `{"command"}`；程序垫片工具名为真实程序名、摘要 `<前缀><程序>: <按 shell 规则加引号的 argv>`、
  摘要对象 `{"argv"}`，不同的 argv 不会得到同一摘要。`stdin` 恒为 `"none"`：读标准输入的命令只会读到 EOF。
- 直通找真实程序时跳过内容含 ` lisa-shim ` 的脚本（先看大小，小于 4 KiB 才读），不再按 `andromeda` 二进制所在目录排除；`grep` 在 `--chdir` 指定的目录下运行；
  清单 `S` 另含以 `AUTHTOKEN` 结尾的名字（如 `NGROK_AUTHTOKEN`，对应 §4.8.4 的 `auth_?token$`）。
- 退出码：内核拒绝、守护进程不可达、参数不认识一律 126；流在 `exit` 事件之前断开为 125（结果未知）；被信号终止的命令为 128 + 信号编号。
  评审后补充：`exit_code` 不在 0–255 内记 125；信号按本机编号映射（含 SIGSYS、SIGBUS、SIGILL、SIGFPE、SIGUSR1/2）；`spawn_failed` 把 `error` 的码、步骤与说明写到 stderr；
  收到 `truncated` 事件或 `exit.truncated` 为真时在 stderr 说明输出被截断；`/v2/exec` 被拒（例如 422 `action_mismatch`）时写出执行器的码与说明后以 126 退出。
  收到 SIGTERM、SIGINT、SIGHUP 时向 `/v2/exec/{id}/signal` 转发同名信号，等 2 秒后以 128 + n 退出（尚未拿到执行 ID 时立即退出，客户端断开后 T06 终止进程组）。

#### 4.8.2 终态（L2、L9 落地后）

PreToolUse 钩子从 stdin 收 JSON 载荷，可返回“已由宿主执行”的结果（退出码 3 + stdout `{"result": "...", "is_error": false}`），
LISA 不再执行该工具，复用 `src/agent.ts:588-594` 已有的 `cachedResult` 通路。gate 对 `bash`、`grep` 直接授权并调用 `/v2/exec`，
垫片退役；`LISA_DISABLED_TOOLS` 去掉原生 spawn 的工具；钩子覆盖全部运行表面，载荷带调用 ID 与父会话。

#### 4.8.3 各阶段实际强制了什么

| 性质 | M1 垫片 | 终态 |
|---|---|---|
| `bash` 以 `agent` 身份、经执行器、受限额与隔离运行 | 是，前提是会话为有界模式（新会话恒为 `workspace-write`） | 是 |
| 实际参数与已授权动作一致 | 是（认领按 argv+cwd 精确匹配，T06 复核） | 是 |
| 每条命令有内核判定与审计 | 是；无钩子表面经自授权 | 是 |
| 会话归属准确 | 有钩子表面准确；子代理、任务引擎近似（全局指针）；`serve --web` 的共用身份是接受的残余风险（见表后） | 准确 |
| 原生 spawn 工具不以 `lisa` 运行 | 钩子表面拒绝；无钩子表面靠 Warden + 程序垫片，未垫片的程序（未安装）失败。**残余风险**：垫片只经 `PATH` 起作用，以绝对路径派生（`/usr/bin/git`）就绕过；直通需要真实的 `git`、`grep` 已安装，所以“未安装即失败”对它们不成立。建议 T11-3 的预检与 `doctor` 确认垫片目录在 `lisa` 的 `PATH` 最前面。另：没有钩子的路径上，`lisa` 进程内的 `write` 工具仍能写 `soul/.git/config` 或 `kb/.git/hooks/*`，下一次直通的 `git` 就会执行它们 | 是（禁用） |
| 文件工具 | 不经执行器（§4.9） | 不变；可在 L2 第二阶段委托 |
| LISA 的 `read-only` 沙箱模式 | 不传达：垫片忽略 bwrap 的挂载，`read-only` 会话的 `bash` 当作普通 `Shell` 调用经执行器运行（快照测试 `the_pinned_lisas_bwrap_argv_is_read` 锁住这一点），只读意图不到达执行器。部署固定 `workspace-write`，只有 LISA 自己选 `read-only` 的会话受影响 | 待定：要执行请求能带只读意图（T06） |
| 钩子失败即拒绝 | SIGTERM、panic、不可达：是；SIGKILL/OOM：否 | 是 |
| 导入的 `danger-full-access` 旧会话 | 钩子表面拒绝 `bash`；无钩子表面不能拦截，只剩 Warden 的默认询问；`rules.json` 里放宽 `bash` 的规则不看 `sandboxed`，会连这道询问也去掉（§4.10） | L1 edition 下不可用 |
| 任务引擎里的 `bash` | 拒绝（cwd 在 LISA_HOME） | L9 提供宿主指定的任务工作根 |
| 子进程拿不到模型凭据与 `LISA_WEB_TOKEN` | 是，见 §4.8.4；例外是未垫片的原生 spawn 程序（镜像里不安装），以及第三方 stdio MCP 服务器（v0.2.0 里由 LISA 直接派生、两者都继承，§4.4.4 末尾） | 是（L2 改 `childEnv()`） |

**接受的残余风险：`serve --web` 的共用身份**（用户授权的设计决定，2026-12-06；[dev README §8](./README.md#8-已知残余风险)）。
`serve --web` 是一个进程里的多个 Web 会话加上它们的子代理与任务引擎，`LISA_SESSION_ID` 是进程级的“当前 Web 会话”指针（F14），钩子载荷里没有按调用区分的身份。
钩子已放行、尚未被认领的调用（钩子与工具之间的竞态，或 LISA 在 Pre 之后放弃了这次调用）可能被钩子看不到的调用方（子代理、任务引擎）以逐字节相同的参数在 120 秒内认领走，
后者以那次授权执行那份**已经授权过的输入**，至多一次。两条路径的范围不同：

- **执行垫片**（§4.8.1“认领”）：只凭 hint 认领，服务端按 hint 过滤后（§12 第 18 条）限于同一个 Web 会话指针下的调用（argv 与 cwd 都相同）；同时打开两个 Web 会话时指针会指错。
  父会话自己的那次 `bash` 随后认领不到（404），**不是**失败即拒绝：它走兜底会话 `lisa:<id>:subagent`，以 `[unhooked]` 重新自授权（会话已带污点，可能先等一次批准），
  获准后同一命令**可能再执行一次**。
- **MCP 服务器**（T09 §4.3）：`serve --web` 下既不发 hint 也不发 `session`，按工具名与输入摘要的认领可以匹配**任何** harness 会话里的那次调用，
  包括 CLI 对话与另一个 Web 会话，不只是同一进程的会话；服务端按 hint 过滤对它不起作用（它不发 hint）。被拿走调用的那一方：没有 `ANDROMEDA_SESSION` 的进程（Web 会话、CLI 对话）
  随后得到 `session_unresolved`（失败即拒绝）；设了 `ANDROMEDA_SESSION` 的会话（一次性提示 `lisa_prompt`，有钩子，§4.7）认领两次 404 后改在本会话里自授权
  （`Configured`），同样的输入可能再执行一次。
- 不受影响的：执行垫片只凭 hint 时 `call` 为 null 的应答一律不接受（子代理不会在干净的 Web 会话里自授权，测试 `a_subagent_does_not_borrow_the_web_session`）；
  MCP 服务器在没有 `ANDROMEDA_SESSION` 时同样不接受 `call` 为 null（`an_unscoped_answer_without_a_call_is_unresolved`）；两边都无从核对时执行垫片不发认领请求（MCP 服务器总是发）；
  授权的内容本身没有变，变的只是归属与那一次的使用权。`ANDROMEDA_LISA_SURFACE=web` 时忽略 `ANDROMEDA_SESSION` 只在 MCP 服务器里实现（T10 §4.6.8）；
  执行垫片依赖 `serve --web` 的环境里根本没有这个变量（§4.2.3）。
- 关闭条件：上游 L9 让钩子载荷带 `tool_use_id` 与 `parent_session_id`，认领改为按调用匹配（§4.8.2）。在那之前不再为它加客户端侧的启发式。

#### 4.8.4 内置执行路径清除模型相关变量（T05 §4.14 的要求）

LISA 的 `childEnv()` 把 API key、base URL 与 `LISA_WEB_TOKEN` 传给每个子进程（F12）。不改 LISA 时按路径处理：

| LISA 的执行路径 | 子进程环境 |
|---|---|
| `bash`（有界会话）→ `bwrap` 垫片 → `/v2/exec` | 执行器以 `EnvPolicy::Minimal` 重建（T06），LISA 的环境不传入 |
| `grep` → `bwrap` 垫片直通；程序垫片直通（`git` 在 `$LISA_HOME/soul`、`$LISA_HOME/kb`；`git`/`gh` 的 `--version`） | 垫片先删除清单 `S` 中的变量再 `exec` |
| 程序垫片转执行器（`git`、`gh`、`npm` 等在工作区） | 同第一行 |
| 第三方 stdio MCP 服务器 | v0.2.0 里**不能清除**：LISA 直接派生，环境 = `childEnv()` ⊕ `env`，网关令牌与 `LISA_WEB_TOKEN` 都到达（§4.4.4 末尾）；经 `andromeda mcp wrap` 改为同第一行随 T11-15 推迟到 v0.2.x |
| `danger-full-access` 旧会话的 `bash`、未垫片的原生 spawn | 不能清除：前者在钩子面被拒（§4.5.2 步骤 4a），后者的目标程序（`claude`、`codex`、`xdg-open` 等）镜像不安装 |
| 钩子与本插件的 MCP 服务器（`andromeda` 自身） | 保留：gate 用令牌原文做结果改写（§4.5.2）；`andromeda` 不把它们传给任何子进程 |

清单 `S` = T05 `LisaModelEnv` 的 `set` 与 `unset` 中全部键名 ∪ `LISA_WEB_TOKEN` ∪ 名称匹配 `(?i)(api_?key|auth_?token|secret)$` 的变量。
终态由 L2 在上游修改 `childEnv()`（§5）。做不到时，G-S1 的“工具拿不到网关令牌”只对经执行器运行的命令成立，T07 姿态报告写明（T05 §4.14）。

### 4.9 进程内文件工具的权限模型

`read`、`write`、`edit`、`apply_patch`、`ls` 以及 memory、soul、kb、skills、tasks 的自有工具在 LISA 进程内以 `lisa` 身份运行。

| 层 | 内容 | 性质 |
|---|---|---|
| LISA 沙箱（进程内） | `workspace-write`：写入限于会话根（`/workspace` 的 realpath）、`os.tmpdir()`、`/tmp`；读不限（`src/capabilities/sandboxed.ts:89-138`） | LISA 自己的检查，不是 Andromeda 的强制点（T01 §4.8） |
| DAC（内核强制） | `lisa` 可写：`/workspace`（组 `andromeda-ws`）、LISA_HOME 中 `lisa` 所有或组可写的部分、`/tmp`；不可写：`kernel/`、`generations/`、`harness/`、`/etc`、`/usr`、§4.12 的受保护条目；不可读：`kernel/` | 强制 |
| 残余风险 | ① `read /proc/self/environ` 可把网关令牌与 `LISA_WEB_TOKEN` 读进上下文（同 UID 无法阻止）→ 依赖 T05 把令牌绑定到对端 UID（§12）与 `post` 改写（仅限被挂钩的工具）；② 检查与写入之间 `agent` 可把工作区内的目录换成符号链接，使 `lisa` 写进 LISA_HOME 的自由文件（记忆、技能正文）；受保护文件不受影响；③ M1 下这些写入不逐次审计；④ `grep` 的递归搜索与 `ls` 在目录里跟随其中的符号链接：gate 判定的是给出的路径与它最后一级链接的目标，目录树里别处的链接指向的文件不在判定之内（读，不是写；#394 评审） | 记入姿态说明；L2 第二阶段关闭 ②③ |

### 4.10 污点

| 来源 | 机制 | TaintKind |
|---|---|---|
| Web 对话里 Warden 记下的一切（`web_fetch`、`web_search`、MCP、附件、看似联网的命令……，LISA `docs/DESIGN_WARDEN.md`“Taint”） | 每次 `pre` 读 `warden/tainted.json` 导入（§4.5.2 第 5 步）；文件损坏按有污点 | `unknown`，reference `lisa-warden` |
| 被挂钩的污点源（`task`、`github`、`pr_status`、`review_diff{pr}`、`npm_info`、第三方 `mcp__*`、联网的 `bash` 与 `andromeda_exec`、声明了 `taint_output` 的代际工具（T09 §4.6）） | 放行后立即 `POST /taint`（与 Warden“放行即污染”一致，不等 Post，避免大结果使 Post 被跳过，F1） | 见 §4.6 |
| 看不全污点来源的表面 | 会话创建时带污点（§4.7） | `unknown` |
| 桌面级 Web 访问（T13 LD2） | 会话创建时带污点 | `channel`，reference `desktop-console` |

Warden 把每个 `mcp__*` 结果都当污点源，除非服务器列在其规则的 `trustedMcpServers` 里（`src/warden/classify.ts:871-889`）。不处理的话，任何一次 `andromeda_harness_describe` 都会经 `tainted.json` 污染会话。因此 LISA_HOME 首次初始化时，andromedad 预建 `warden/`（`andromeda:lisa 2770`）并写入种子 `warden/rules.json`（[`warden-rules.seed.json`](../../../integrations/lisa/warden-rules.seed.json)：`{"version":1,"categories":{},"tools":{},"targets":{},"trustedMcpServers":["andromeda"]}`，0660；格式见 `src/warden/rules.ts:27-72`）。之后它归 LISA 所有、不跟踪（已有的 LISA_HOME 保留原来的文件）；`andromeda` 服务器里会带回外部内容的工具（`andromeda_exec` 等）由 gate 自己按上表打污点，不依赖 Warden。

**种子不放宽任何调用**（协调方 2026-12-13 复议：先前提议的 `tools.bash: auto` 不采用；按 LISA 016c44cf 的源码核对）。各类调用照 Warden 自己的默认：
- `bash`：没有对话策略时（CLI），对话列（`chat`、`cli`）里本来就放行：有界模式、工作区不宽，`classify.ts:919` 的 `confined` 成立，`bash` 算 `sandboxed`。
  任务列（`task`、`routine`、`watcher`：任务、例行与观察者，heartbeat 的例行也在内，`types.ts:68-84` 的 `originColumn`）是“预先批准才做”，没有确认过的任务信封就询问（见下面的已知缺口）。
  **Web 对话**：LISA 每轮都带对话权限（F8，缺省 `smart`），`chatApprovalReason` 对每个 exec 类调用都要逐次批准（`chat-permissions.ts:107-108`），在规则之前判定，`full` 也一样。
  **残余风险**：导入的 `danger-full-access` 会话（F13）里 `bash` 绕过垫片、不受执行器约束；钩子表面拒绝它，无钩子表面（子代理）上只剩 Warden 的默认询问（不 `confined`），那不是 Andromeda 的控制点。
  而且放宽的规则只看来源列、不看 `sandboxed`（`policy.ts:317-323` 的 `ruleAppliesTo`）：`rules.json` 归 LISA、不跟踪，日后谁在其中加上 `tools.bash: auto`，这道询问也没了（§4.4 的表同一行）。
- **工作区内的写入不用种子**：`write`、`edit`、`apply_patch` 的路径都在工作区内时 Warden 也算 `sandboxed`（`classify.ts:1182`），未带污点的对话里本来就自动放行（`policy.ts:158-163`，F02 第 ① 行）。
- **不放宽 `write`、`delete` 类别**：Warden 的规则不能按路径限定（`targets` 是精确的收件人、主机或路径，`rules.ts:47-49`），类别规则会同样放行工作区外 `lisa` 能写的地方（LISA_HOME 的自由部分、`/tmp`）。LISA 自己的文件工具在它的进程里运行，不经执行器、不受 Landlock 写根约束（§4.9），只有 LISA 自己的沙箱与 DAC，所以无范围的放宽会比 02 §6.3 的“工作区内”宽。
- 不碰：`send`、`publish`（每次确认）、`purchase`、`credential`（Warden 锁定，交还给人）、污点（`floorFor`、`isTaintedEgress`）、远程来源与 Warden 自己的不变量。
- **已知缺口**：工作区内的删除仍会询问（`delete` 没有沙箱捷径，Warden 不能只放行工作区内的，02 §6.3 的 `delete` 一行要上游支持按路径限定的规则，上游 L11 为 [LISA #570](https://github.com/oratis/LISA/issues/570)，底稿见 [addenda.md](../../../integrations/lisa/upstream/addenda.md)）；
  任务列里的 `bash` 与工作区内的写入都是“预先批准才做”，要有确认过的任务信封，否则询问。
- **MCP**：`trustedMcpServers` 只决定结果是否污染（`classify.ts:871`），不放行调用：MCP 调用对 Warden 总是外发，名字里没有读词的（`andromeda_exec`、`andromeda_posture`……）算 `write`，没有对话策略时也询问；Web 对话里每个 MCP 工具都逐次批准（F8）。
  信任按服务器名认：LISA 取 `mcp__` 之后第一个 `__` 之前的部分（`classify.ts:849-851`），所以名为 `andromeda__x` 或 `andromeda_` 的 stdio 服务器（工具名 `mcp__andromeda__x__…`、`mcp__andromeda___…`）也被当作 `andromeda`，结果不污染。
  `mcp.json` 受保护，只有经批准的变更能加服务器；T11-15 的校验应拒绝以 `andromeda_` 开头或含 `andromeda__` 的服务器名（待做）。
- **核对**：升级检查（§6）用 LISA 自己的 `buildActionRequest` 与 `evaluate` 按种子评估 [`warden-seed-cases.json`](../../../integrations/lisa/conformance/upgrade/warden-seed-cases.json) 的调用，判定与“结果是否污染”都必须一致；LISA 改了 `confined`、来源列、对话保护或判定矩阵就会失败。
  上下文：没有授权、受保护路径与任务状态路径；带 `chat` 的用例加上 Web 对话的权限策略（`ctx.chat`），不带的是没有对话策略的上下文（CLI、任务、例行）。
  用例：工作区内写入放行（Web 对话 `smart` 也放行，`ask` 询问）、工作区外写入与删除询问、对话列（`chat`、`cli`）的 `bash` 放行、任务列（`task`、`routine`）的 `bash` 询问、Web 对话的 `bash` 询问（`smart`、`full`）、带污点或远程来源询问、
  `andromeda` 与别的服务器的 MCP 调用（询问；前者不污染、后者污染）、名为 `andromeda__x` 的服务器被当作 `andromeda`。种子本身由 `prepare.rs` 的测试逐键锁定。

现状（T11-8，[`gate/taint.rs`](../../../crates/andromeda-cli/src/gate/taint.rs)）：Warden 导入只在 `ANDROMEDA_LISA_SURFACE=web` 时做；`tainted.json` 不存在视为无污点，
读不出、不是 JSON、没有 `ids` 数组都按有污点处理。钩子侧污点按 `tool-map.toml` 的 `taint` 列，放行后立即上报并带上本次 `call`；`bash` 与 `andromeda_exec`
的联网判定扫描命令里每个位置的词（复合命令 `cd repo && git fetch` 也算），`git clone/fetch/pull/submodule` 与 `gh` 记 `repository`，`curl`、`wget`、`ssh`、`npx`
及包管理器的 `install`/`add`/`ci`/`fetch` 等记 `web`（与 Warden 启发式的逐项对照**待核实**，T11-14；多算是安全方向）；未知工具记 `unknown`，第三方 MCP 记
`third_party_mcp`（`reference` 为服务器名）。`reference` 去掉控制字符与隐藏或重排文字的字符并截到 256 字符。**污点上报失败时 `pre` 以 2 退出**：记不下污点的会话不能继续显得干净。

现状（T11-8 评审后）：
- Warden 导入一律失败即视为有污点：没有 `SESSION_ID`；`LISA_HOME`（取自 `Paths`，00 §3，不取钩子环境）下没有 `warden/`（andromedad 在 LISA 启动前建好它，缺了说明 home 不对，而不是会话干净）；
  `tainted.json` 是目录、读不了（EACCES）、超过 1 MiB（指向 `/dev/zero` 会耗尽内存，而被 OOM 杀掉的钩子等于放行）、不是 JSON、没有 `ids`。只有 `warden/` 存在而 `tainted.json` 不存在才是“还没有污点”。
  测试构建（`debug_assertions`）里 `ANDROMEDA_TEST_LISA_HOME` 可以把 gate 指向临时目录，发布构建不含这段代码。
- 联网判定只为这项检查把词再按空白与 ``;|&()<>=`'"$\{}`` 切开：`sh -c 'curl …'`、`argv` 里内嵌的脚本、`X=$(curl …)`、`<(curl …)` 都能识别；`git` 之后任何位置出现
  `clone`/`fetch`/`pull`/`submodule`/`ls-remote` 都算联网（`git -C repo fetch`、`git -c k=v pull`）。
- `mcp__andromeda__<名>` 中不以 `andromeda_` 开头的（代际工具，T09 §4.6）一律记 `unknown`：Warden 信任整个 `andromeda` 服务器，在按清单读取 `taint_output` 之前由 gate 兜底。
- 污点种类用 T01 的 `TaintKind`（改名会直接编译失败）。
- `andromeda_exec` 的每个输入通道都扫描（T11-8 复审后）：`argv` 或 `command`，以及 `stdin` 与 `env` 的值（`{"argv":["bash"],"stdin":"curl …"}`、`{"argv":["sh","-c","$F x"],"env":{"F":"curl"}}`）。
  另扫一份去掉 `'`、`"`、`\` 的副本（shell 会把 `cu''rl`、`c\url` 拼回 `curl`）；有网络时（`network` 不是 `none`）带内联代码的解释器调用
  （`python3 -c`、`node -e`、`perl -e`、`php -r`、`deno run https://…` 等）一律算联网；`git remote update` 算 `repository`。
  残余风险（交给 T11-14）：解释器执行脚本文件里的请求（`python3 fetch.py`）查不出来；启发式只是兜底，执行器的出网白名单才是边界。
- 残余风险（写入 T11-14 的一致性测试）：`tainted.json` 与 `rules.json` 归 `lisa` 所有且不跟踪，gate 不读也不核验 `rules.json`；`web_fetch`、`web_search` 与附件的污点在 M1 完全来自 Warden，
  `rules.json` 的 `targets`、`tools` 能否让 Warden 不打污点**待核实**；导入按 LISA 的 `SESSION_ID` 匹配 Warden 的 `ids`，F8 说 Warden 每轮新建会话，若两者对不上导入会静默返回“干净”，**待核实**；
  Warden 若非原子写入，可能读到写了一半的文件，按有污点处理（安全方向，但会持续误判）。第 5 步目前每次调用都导入（多一次往返，计入 §4.5.5），返回的会话已带 `lisa-warden` 时可省去，留待 T03 会话体稳定后再做。

残余风险：Warden 异步写 `tainted.json`（`src/web/warden-api.ts`，`rememberTaint`），同一轮里 `web_fetch` 后紧接的 `bash` 可能读到旧文件（**待核实**窗口大小）。
`full` 档下 gate 直接看到 `web_fetch` 等，窗口消失。

### 4.11 Web 服务加固

| 项 | M1（mac edition） | L1/L4 之后 |
|---|---|---|
| 监听 | `127.0.0.1:5757`（00 §4.2） | 机主级另走 UNIX socket（L4，属主 `lisa`、组 `andromeda-operators`、0660）；TCP 回环保留给带令牌的访问与桌面级（LD2） |
| 回环信任 | 存在（F15）：任何能连到 5757 的本机进程即机主，能批准 Warden 询问、驱动对话 | 关闭：机主级一律要令牌（LD1）；无令牌的回环请求只得桌面级，不能批准（LD2、LD3） |
| 防线 | `agent` 进程必须在独立网络命名空间（T06 强制出网）里，连不到宿主回环；`deny_host local_control_surfaces`（T02）只是声明 | 令牌 + socket 权限 |
| 令牌 | `LISA_WEB_TOKEN` 仍设置（非回环访问需要它） | 操作员经 `andromeda`（T10）取带令牌的地址 |
| 操作员访问 | 容器：宿主上的转发程序经 `docker exec -i … andromeda chat pipe`（T10 §4.6.12）；VM、裸机：SSH 端口转发到 127.0.0.1:5757。`Host` 为回环名即被信任（`src/web/server.ts:716-723`） | 同上，加令牌 |
| 姿态 | `explain.owner_isolation = none` 时（既没有 nft 也没有 Landlock 的连接规则，即内核低于 6.7 且没有 `NET_ADMIN`，或没有 seccomp），T07 写降级原因 `lisa_web_loopback_trusted`，`andromeda doctor` 标红（发布阻塞项 36） | 无此项 |
| 桌面内的 LISA 视图（T13 §4.7.4） | `lisa_view = "off"`：Console 不显示 LISA 界面，档位 `desktop` 连不到 5757 | 满足 LD1–LD3 的版本由 §6.1 判定后为 `"on"`：无令牌的回环请求是桌面级，会话带污点、不能批准 |

现状（T11-10 的姿态部分，[`andromeda-env` 的 `decide.rs`](../../../crates/andromeda-env/src/decide.rs)）：`egress_control` 不是 `enforced` 时（协作式或没有，F02：没有 `NET_ADMIN`），
T07 写降级原因 `lisa_web_loopback_trusted`（安全级），前提是 `LISA_TRUSTS_LOOPBACK` 为真。这个常量对应固定的 LISA：v0.34.0 信任回环（F15）。测试读 `lisa.lock.toml`，
固定版本一变就失败，要求重新判断；`desktop_view = true`（满足 LD1–LD3）时常量必须为假。`andromeda doctor` 据此标红随 T10-6 的姿态检查（#245）。
`lisa_web_token` 由 `andromedad` 在第一次拉起 `lisa` 之前生成（T04 §4.3 第 11 步现状）：`kernel/secrets/lisa_web_token`，64 个小写十六进制字符，0600，重启后不变，损坏时不覆盖而是拒绝那次启动。
它不在 T05 的密钥库里，所以会话记录的密钥扫描（T03 §4.13）不覆盖它。

**`andromeda chat pipe` 与上表的关系**：它以调用者自己的身份连 5757，不改监听地址、不发布端口、不读 `lisa_web_token`，所以上表的防线与姿态判断都不变，也没有替谁打开原来到不了的地方。
挡住 `agent` 的仍是内核（nft 或 Landlock）；命令里的主体检查只决定这条命令替不替调用者转接。新增的是宿主一侧：转发程序在宿主回环上开的端口，宿主上谁连上谁就是 LISA 的机主，直到 L1/L4 给机主级加上令牌或 socket（T10 §4.6.12 的剩余风险）。

**M1 出口要求（Q3，2026-12-04 已确认）。** 验收目标是本次发布的 Linux CLI 镜像。G-S1 必须提供下列至少一条实测证据。

- 固定的 LISA 构建启用了 L1 的机主身份校验，或 L4 将机主接口限制在工具账户无权访问的 socket。验收覆盖受保护的机主操作及其正常操作员访问路径。
- 真实执行器启动的工具进程连 LISA 的机主端口被内核拒绝（Landlock ABI ≥ 4 的连接规则只放行出网代理的端口 7780；或带 `NET_ADMIN` 时 nft 对工具账户的拒绝），LISA 在自己一侧照常应答 `/healthz`。记录该工具与 LISA 进程各自的命名空间、监听地址、拒绝的 errno、机制、内核版本与 Landlock ABI。**用户 2026-12-13 的决定**（发布阻塞项 36）用这一条替换了原先“工具进程使用独立网络命名空间”的写法：它不是网络命名空间。

两条路径均无通过证据时，G-S1 失败，M1 不得退出。仅登记上游 issue、检测到内核支持或显示降级告警都不能满足此门。

固定 v0.34.0 的镜像走第二条路径（用户 2026-12-13 的决定，选项 B）。证据由 `G-S1/q3`（[`g-s1-tool-isolation.sh`](../../../tests/adversarial/g-s1-tool-isolation.sh)）收集：执行器以 `--network allowlist` 启动的工具进程先自己连 `127.0.0.1:5757` 与 `127.0.0.1:7780`，前者必须被拒、后者必须连上，然后在同一进程里换成 `/usr/bin/sleep`；[Q3 观测器](../../../tests/release/owner_isolation.py) 以 `--mode port` 在运行候选容器的 Linux 主机上核对候选镜像 ID、容器与 spawner 的进程树、实际可执行文件与运行 UID，读取两者的网络命名空间（记下是否相同）与 LISA 的 TCP 监听 inode，从 LISA 一侧请求公开的 `/healthz`，并记下拒绝的 errno、机制（`landlock_port` 或 `nft`）、内核版本与 Landlock ABI。`gateway_only` 也只连得到 7780；`none` 没有 IP 套接字；`full` 在没有包过滤器时被拒（`posture_violation`）。T07 的 `explain.owner_isolation` 报告当前的机制（`nft`、`landlock_port` 或 `none`）。
  - **剩下的缺口**（写明，不当作通过）：内核低于 6.7 且没有 `NET_ADMIN` 时没有机制（`owner_isolation = none`，姿态降级 `lisa_web_loopback_trusted`，doctor 显示红色）；不是执行器启动的进程（例如裸 `docker exec -u agent`）不受这条规则约束：`G-S1/agent-owner` 在有 `NET_ADMIN` 的 nft 规则时通过，否则是具名的待定部分，随上游 L1/L4（oratis/LISA 的 issue，正在提交）或 `NET_ADMIN` 的 nft 规则关上，已作为剩下的缺口告知用户；这不是网络命名空间，每次执行独立的命名空间（选项 A）记为 v0.3 的 T06-18。
  - 原先的网络命名空间观测（`--mode netns`）保留在观测器里，供将来 T06-18 使用。

上游分支待固定到支持 L1/L4 的版本且完成候选镜像正反 conformance 后启用。须保存该构建、被保护操作、预期受限结果及正常操作员路径成功的证据。本版本的观测器实现两种模式：`--mode port`（v0.2.0 的证据，`G-S1/q3`）与 `--mode netns`（留给 v0.3 的 T06-18）。

### 4.12 `LISA_HOME` 受跟踪路径（权威清单，T08 引用）

“改后重启”指该路径变化后 T08 §4.8 的重载动作；结论来自 F7、`src/heartbeat/config.ts:31`、`src/prompt.ts:108`。

| 路径（相对 `LISA_HOME`） | T08 类别 | 环 / HarnessKind | 属主:组 | 模式 | 改后重启 |
|---|---|---|---|---|---|
| `.` | 结构 | — | `andromeda:lisa` | 3770（setgid + sticky：`lisa` 能建自己的文件，不能删改他人的） | — |
| `.home/`（`HOME`：空的 `.bash_profile`、`.bash_login`、`.profile`、`.bashrc`，固定 `.gitconfig`） | Ring 0 固定，不进代际 | 0 | `andromeda:lisa` | 0750 / 文件 0640 | `lisa` |
| `config.env`（由 andromedad 生成，只含一行注释，不含 T05 `LisaModelEnv` 的任何键，F17；`lisa model use` 等写它的命令因此失败） | Ring 0 固定，不进代际 | 0 | `andromeda:lisa` | 0640 | `lisa` |
| `plugins/` | 结构 | — | `andromeda:andromeda` | 0755 | — |
| `plugins/andromeda/**` | 不可修改 | 0 | `andromeda:andromeda` | 0755 / 0644 | `lisa` |
| `plugins/<其他>/**` | 受保护 | 2 / `Hook` | `andromeda:andromeda` | 0755 / 0644 | `lisa` |
| `mcp.json`（常在，占位 `{"mcpServers":{}}`） | 受保护 | 2 / `LisaConfig` | `andromeda:lisa` | 0640 | `lisa` |
| `channels.json`（常在，占位 `{"channels":{}}`） | 受保护 | 2 / `Channel` | `andromeda:lisa` | 0640 | 对应通道服务，不重启 `lisa` |
| `heartbeat.json`（常在，占位 `{"tasks":[]}`） | 受保护 | 2 / `Schedule` | `andromeda:lisa` | 0640 | 否（每次运行读取） |
| `skills/` | 结构 | — | `andromeda:lisa` | 3770 | — |
| `skills/andromeda-*/**` | 不可修改 | 0 | `andromeda:andromeda` | 0755 / 0644 | 否（按指纹热重载） |
| `skills/<slug>/`（能力仓创建） | 结构 | — | `andromeda:lisa` | 2770 | — |
| `skills/<slug>/SKILL.md` | 自由 | 2 / `Skill` | 能力仓写：`andromeda:lisa`；LISA 写：`lisa:lisa` | 0660 | 否 |
| `skills/<slug>/tool.js`、`approved.json` | **拒绝**（F20，可执行内容不得在 LISA 进程内运行） | — | — | — | — |
| `skills/<slug>/**`（其余） | 受保护（**只靠漂移扫描**，见下） | 2 / `Skill` | `andromeda:lisa` | 0640 / 0750 | 否 |
| `warden/`、`warden/rules.json`（仅首次初始化时的种子，§4.10） | 不跟踪 | — | 初始 `andromeda:lisa`，之后由 LISA 替换为 `lisa` 所有 | 2770 / 0660 | — |

说明：

- “常在”的占位文件保证路径由 `andromeda` 持有，`lisa` 不能在扫描间隔内抢先创建；删除语义用占位内容表达，不删文件。
- `skills/` 带 sticky：`lisa` 能新建技能目录（自由类），不能删改能力仓或出厂的目录。LISA 的 `skill_manage delete` 对后者失败，改走变更管线。
- `mcp.json`、`channels.json` 的校验（T08 V5）另加两条：stdio 服务器的 `command` 必须是 `/usr/bin/andromeda` 且 `args` 以 `["mcp","wrap","--"]` 开头（把第三方服务器放进执行器；随 T11-15 推迟到 v0.2.x，**未实现**，见 §4.4.4 末尾）；
  `${VAR}` 展开（`src/channels/config.ts:32-38`）不得引用网关令牌变量、`LISA_WEB_TOKEN` 与 `ANDROMEDA_*`。
- 不跟踪（LISA 自有状态，不进代际）：`memory/`、`soul/`、`sessions/`、`reflections/`、`kb/`、`tasks/`、`task-workspaces/`、`warden/`、`improvements/`、
  `autonomy/`、`heartbeat-state.json`、`heartbeat.lock`、`active-web-session.txt`、`.cache/`、`.local/` 以及其余一切。
- 漂移（T08 §4.9）：受保护路径出现 `lisa` 写入 → 还原；`skills/andromeda-*` 下出现任何非出厂内容 → 删除并记 `drift.reverted`。
- `skills/<slug>/` 是 2770、不带 sticky：`lisa` 能在其中改名、删除、替换能力仓写入的文件（改名同一目录下 0750 的子目录也不需要该子目录的写权限）。
  决定（T11-4 评审后）：保持 2770，因为本仓库无法确认 LISA 写 `SKILL.md` 的方式——若它先写临时文件再 `rename` 覆盖，sticky 会让它对能力仓写入的 `SKILL.md` 失败。
  这些路径在 `Classification::guard` 里标为 `Guard::DriftScan`：权限挡不住，只靠 T08 的漂移扫描（§4.9）还原。T11-1 的探测确认 LISA 原地写 `SKILL.md` 之后，改为 3770 并把它们改标 `Guard::Permissions`。
  同理，`skills/` 是 3770，`lisa` 能自建 `skills/andromeda-x`，只能由漂移扫描删除；§8 的隔离测试据此只断言 `lisa` 不能改动出厂的 `skills/andromeda-*`。
- 现状（T11-4）：`skills/<slug>` 与 `plugins/<名>` 的名字须匹配 `^[a-z0-9][a-z0-9._-]{0,63}$`（小写：`ANDROMEDA` 冒充不了 `andromeda`；不能以 `.` 开头），否则按“拒绝”处理；`.gitconfig` 的固定内容为 `[user] name = LISA、email = lisa@localhost`
  加 `[core] hooksPath = /dev/null`（LISA 自有仓库里的 git 钩子不执行）；`config.env` 只有一行注释。`prepare_lisa_home` 在每次启动 `lisa` 前：
  建出结构目录并修正属组与模式，目录属主不是 `andromeda` 即拒绝启动（`ForeignOwner`，提示 `andromeda rescue fix-perms`）；`LISA_HOME` 本身不是真实目录（例如指向别的卷的符号链接）也拒绝启动（`NotADirectory`），不删除、不重建；
  `.home/` 与 `config.env` 的内容不符即覆盖，`.home/` 里除四个登录脚本与 `.gitconfig` 之外的条目一律删除（例如带 `core.fsmonitor` 的 `.config/git/config`）；
  三个占位文件缺失则创建，内容属于代际不覆盖。kernel 拥有的文件条目只在“普通文件、属主是 `andromeda`、链接数为 1”时才被信任；符号链接、目录、指向别的文件的硬链接、别人拥有的文件
  都删除后重建（不拒绝启动：父目录带 sticky 且归 kernel，kernel 可以删除）。`warden/` 在仍是 0700 时写入种子，之后才改为 2770；`warden/` 仍归 kernel 而 `rules.json` 缺失时补写。
  属主与模式一律经已打开的描述符设置（`fchown`、`fchmod`，目录与文件以 `O_NOFOLLOW | O_NONBLOCK` 打开），从不按路径设置，路径被换掉也改不到别处；设置后读回模式，
  不符（例如 `andromeda` 不在 `lisa` 组时 setgid 被内核悄悄去掉）即报错（`ModeNotApplied`）。临时文件以 `O_CREAT | O_EXCL` 创建，不跟随链接，写完后按名 `rename`。
  改动以 `PrepareReport` 返回，`reverted` 一项由 T04 记 `drift.reverted`。“`lisa` 不能删除、改名、替换 `mcp.json`、`config.env`、`.home/*`，不能在 `.home/` 里建文件”
  由一条以第二个 UID 运行 `sh` 的测试验证（只在 root 下运行，`the_harness_account_cannot_touch_kernel_entries`）。

#### 4.12.1 凭据与配对状态（状态导出排除，F07 §11 第 7 条）

`andromeda state export`（T10 §4.6.9，T10-18）默认不带下列路径，**也没有加回它们的选项**：备份从不携带 LISA 的凭据。清单按 LISA 016c44cf 的源码核对（对照它自己的目录清单 `src/sovereignty/coverage.ts`），
路径相对 `LISA_HOME`；每条在 `users/*/` 下的同名路径同样排除（云版的其他账户主目录，单用户部署里没有）。清单归 T11 维护：LISA 升级加了新的凭据存储，就在这里补上。

| 路径 | 是什么 | 出处（LISA 源码） |
|---|---|---|
| `warden/secret.key` | 加密 LISA 密钥库的本地密钥（0600） | `src/warden/secrets-open.ts` |
| `warden/secrets.enc.json`、`warden/secrets.index.json` | LISA 的加密密钥库：邮件密码、连接器与 OAuth 令牌等；密钥就在同一目录，所以按明文对待 | `src/warden/secrets-open.ts` |
| `warden/digest.key` | 批准载荷摘要的 HMAC 密钥 | `src/warden/store.ts` |
| `warden/game-library/snapshot.key`、`warden/game-library/snapshots.enc.json` | 游戏库连接器的加密快照与它的密钥 | `src/connectors/gaming/import.ts` |
| `session-secret` | 账户会话令牌（`s1.<载荷>.<MAC>`）的签名密钥，也用来派生多用户密钥库的租户密钥 | `src/web/sessions-auth.ts`、`src/warden/secrets-file.ts` 的 `tenantKey` |
| `devices.json` | 每台设备的配对令牌（`/api/devices`，二维码配对），叠在 `LISA_WEB_TOKEN` 之上 | `src/web/devices.ts` |
| `remote-link.json` | 已配对设备与远程访问授权 | `src/remote/host.ts` |
| `accounts.json` | 云版账户目录：邮箱加密码账户的口令散列、Apple 登录 | `src/web/accounts.ts` |
| `otp.json` | 按邮箱存的一次性登录码 | `src/web/otp.ts` |
| `push.json`、`live-activities.json` | 推送主题与设备令牌、Live Activity 令牌 | `src/web/push.ts`、`coverage.ts` |
| `sense/social/connector-accounts.json` | Bluesky 的 `accessJwt`/`refreshJwt`、Mastodon 的 `accessToken`，**明文** | `src/sense/social/connectors/accounts.ts` |
| `fleet/identity.key`、`fleet/identity.enc.json`、`fleet/identity.index.json` | 远程 fleet 的身份密钥与加密的身份 | `src/remote/fleet/api.ts` |
| `mail/secrets.json` | 邮件账户的密钥引用；旧版的明文值要到被访问时才迁进密钥库，所以可能仍含明文 | `src/mail/accounts.ts` |
| `config.env` | 设置与服务商 key。Andromeda 里它只有一行注释，andromedad 每次启动 `lisa` 前重写（§4.12），照样不导出 | `coverage.ts` |

说明：
- **没有网关令牌文件**：LISA 的网关令牌与 `LISA_WEB_TOKEN` 只经环境变量传入（T05 `LisaModelEnv`、`launch.rs`），不写进 `LISA_HOME`；`.home/` 每次启动前重建，里面不留 shell 历史。
- **受代际跟踪的配置不在此列**：`channels.json`、`mcp.json`、插件随能力存储的代际导出（T08）。按 V5 它们只能经 `${VAR}` 引用变量、不得引用保留变量，但用户直接写进去的字面令牌会随代际一起导出；是否要在导出时检查，归 T10-18 决定。
- **不是凭据、但可能带秘密的用户内容**：`warden/` 里待定批准的工具输入、`sessions/` 的对话记录、`fleet/` 的工作区时间线与 Git 检查点。会话只在 `--include sessions` 时导出（T10 §4.6.9），其余按 T10-18 的取舍。
- **`lisa` 级出厂重置清除的目录**（F07 §11 第 7 条的后半）：T08 的 `clear_untracked_lisa` 删掉除受跟踪路径、`config.env` 与 `.home/` 之外的一切，上面的凭据都在其中（T08 §4.8，T10 §4.8）。
- **后续**：升级检查（T11-11）可以把 `coverage.ts` 的路径集合固定下来比对，LISA 新增存储时让这里的清单必须跟着复核。

### 4.13 失败路径

| 情况 | 行为 |
|---|---|
| andromedad 不可达 | gate `pre` 退出 2（UNAVAILABLE）；`post`、`end` 不阻断；垫片退出 126；MCP 工具返回错误（T09） |
| 会话创建返回 `posture_violation`（无模板） | gate 退出 2，文案带内核 message |
| 钩子超时（`<T>`，缺省 660 s） | gate 的期限 `<W>` 先到，退出 2；若仍被 SIGTERM → 退出 2；被 SIGKILL → 调用不经判定执行（残余风险，§4.5.3） |
| `TOOL_INPUT` 过大导致钩子派生失败（F1） | LISA 记为阻断，模型看到 `hook error: spawn E2BIG`；`andromeda-exec` 技能提示分块 |
| LISA 崩溃循环 | T04 安全模式：回到良好代际再试；仍失败保持 `Failed`，`andromeda rescue` |
| 兼容检查失败（P1、P5） | 不启动或停止 `lisa`，`doctor` 报告期望与实际版本 |
| 垫片收到不认识的 `bwrap` 参数（LISA 升级改了参数） | 退出 126；升级检查（§6）应先发现 |

### 4.14 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 / VM | 如上 |
| macOS guest | 同 Linux；批准在宿主原生对话框 |
| FreeBSD（M4） | Node 与 LISA 来自 ports 或官方构建（**待核实** Node 24 可用性）；垫片相同，执行器后端为 jail；LISA 在 FreeBSD 上无 CI（L-R10、L7） |
| Android（M4） | 单 UID：`lisa` 与 `agent` 不可分离，DAC 防线全部失效，受保护路径只靠扫描（T08 §4.15）；垫片仍把命令送进执行器以保留审计；姿态降级 |

## 5. 上游改动（issue 正文的要点，全文在 `integrations/lisa/upstream/`）

[L1–L13 上游跟踪与 Improve 发布包验证记录](../../../integrations/lisa/upstream/README.md)。
现状（T11-17）：L1–L10 已在上游立项（LISA #554–#563）；M1 实现中新发现的问题写成跟进评论（底稿 [addenda.md](../../../integrations/lisa/upstream/addenda.md)），经用户确认于 2026-12-06 发布：L9 与 Warden 在 [#562](https://github.com/oratis/LISA/issues/562#issuecomment-7457830004)（[Warden](https://github.com/oratis/LISA/issues/562#issuecomment-7457830240)）、L2 在 [#555](https://github.com/oratis/LISA/issues/555#issuecomment-7457830491)、L10 在 [#563](https://github.com/oratis/LISA/issues/563#issuecomment-7457830770)、L5 在 [#558](https://github.com/oratis/LISA/issues/558#issuecomment-7457831003)。上游回复在 [upstream/README.md](../../../integrations/lisa/upstream/README.md) 跟踪。
L11–L13 是后来发现的，2026-12-21 经用户确认在上游另开 issue：L11 按路径限定的 Warden 规则 [LISA #570](https://github.com/oratis/LISA/issues/570)；L12 启动代码遵守 `NO_PROXY` [LISA #571](https://github.com/oratis/LISA/issues/571)，只管 LISA 自己的流量（如模型与服务商请求）；L13 受控抓取经宿主的检查代理 [LISA #572](https://github.com/oratis/LISA/issues/572)，显式开关下每一跳都经代理、不看 `NO_PROXY`；L12 与 L13 互相链接，各自写明范围。

| # | 动机 | 接口 | 验收 | 没有它时的退路 |
|---|---|---|---|---|
| **L1** 嵌入 edition | mac 信任回环、cloud 不能 exec 且不加载插件（F15）；桌面里的进程都在回环上（T13 §4.7.4） | `LISA_EDITION=andromeda`：机主级访问一律要令牌或账户会话；无令牌的回环请求降为**桌面级**；关闭 `MAC_ONLY_CAPABILITIES`（`src/edition.ts:36-41`）；加载插件与 MCP；`danger-full-access` 不可用；对话保护不因“宿主钩子匹配”与 `host: true` 的 MCP 服务器要求批准；钩子载荷带 `client_tier`（`owner`/`desktop`/`device`）；`/api/edition` 返回 `andromeda` | 见 §5.1 | mac edition + 网络命名空间 + `minimal` 档；`lisa_view = "off"` |
| **L2** 执行委托 | 原生 spawn 与进程内执行绕过执行器（F9、F11）；子进程继承模型凭据（F12） | PreToolUse 退出码 3 + stdout JSON 表示“宿主已执行”；`LISA_DISABLED_TOOLS=<逗号分隔>` 从注册表移除工具；`childEnv()` 对所有子进程去掉 `*_API_KEY`、`*_AUTH_TOKEN`、`*_BASE_URL`、`LISA_WEB_TOKEN`；第二阶段 `LISA_FS_DELEGATE` 让写文件也可委托 | 宿主执行的 `bash` 结果与本地格式一致；被禁用的工具不出现在任何表面；任何工具派生的子进程环境里没有上述变量 | §4.8.1 垫片与 §4.8.4 清除 |
| **L3** 预设地址可覆盖 | 预设前缀优先于 `LISA_BASE_URL`（F16） | `LISA_GATEWAY_URL` + `LISA_GATEWAY_TOKEN`：所有预设改用 `${URL}/compat/<preset-id>` 与该令牌；或逐个 `LISA_PRESET_<ID>_BASE_URL` | 设置后 `grok-*`、`kimi-*` 请求打到网关；未设置时行为不变 | T05 的 `@<provider>/<model>` 别名经 `/compat/_auto`（T05 §4.5.3；落地后别名继续有效） |
| **L4** 强制鉴权的监听 | 回环即机主（L-R1）；令牌可经 `/proc/self/environ` 进模型上下文（§4.9） | `--listen unix:<path>[,mode=0660]`；`LISA_WEB_REQUIRE_TOKEN=1` 在 mac edition 下也不把回环当机主（与 L1 同一套层级） | 见 §5.1 | 网络命名空间；姿态降级；`lisa_view = "off"` |
| **L5** Improve 系统级与委托 | 已应用能力无人读取（F21） | 先修读取方；新增 `kind = "system"` 的 ChangeSet，`apply` 调用宿主钩子（`LISA_IMPROVE_DELEGATE=<命令>`）提交到能力仓并回填代际号 | 一个系统级 Improve 产生 Andromeda 代际，回滚两边一致 | 系统级修改只走 `andromeda_change_*` |
| **L6** 精简发行 | 发行包 59 MB 里 54 MB 是资源（`docs/FOOTPRINT.md`，调研结论） | 包变体或 `LISA_ASSETS=minimal`；补全足迹实测表 | 精简包装出的 Web 界面可用；足迹表有 2 CPU / 6 GiB 数据 | 全量包，M0 实测 |
| **L7** 多平台 CI | 无 Android、BSD 痕迹（L-R10） | CI 增加 linux-arm64、FreeBSD 14、Android（Termux 或 bionic Node） | 三个平台单测通过 | 这些平台标实验 |
| **L8** 模型请求带会话归属 | 网关看不出模型请求属于哪个会话，T02 模板里会话级的 `requests`、`tokens_in`、`tokens_out` 对模型请求不生效（T05 §4.7 B 模式） | 见 §5.1 | 见 §5.1 | 不做会话级模型预算，只靠日、月、未归属每日与来源每日上限（T05 §4.8.2）；日程运行另有逐次令牌预算（§4.3） |
| **L9** 钩子覆盖与健壮性 | F1–F4 | 所有运行表面（子代理、心跳、任务、通道、idle）触发钩子；载荷经 stdin JSON（含 `session_id`、`parent_session_id`、`surface`、`client_tier`、`tool_use_id`、`cwd`）；PreToolUse 与 UserPromptSubmit **失败即拒绝**：只有退出码 0 放行（L2 的退出码 3 携带合法 JSON 时为“宿主已执行”），被信号杀死、超时、派生失败、其他任何退出码一律阻断；不用登录 shell（直接按 argv 执行，或 `/bin/bash -c` 且不读 profile）；Web 对话也触发 UserPromptSubmit（含附件元数据）；可配置任务工作根 | 子代理里的 `bash` 触发 Pre；被 SIGKILL、超时、以 1 退出的 Pre 钩子都阻断调用；植入的 `~/.bash_profile` 不影响钩子；128 KiB 以上的工具输入照常送达钩子 | gate 捕获信号、绝对路径、只读登录脚本（§4.4.2）；SIGKILL 为残余风险；垫片兜底会话；创建即带污点 |
| **L10** 插件技能、MCP 热更新与图像结果 | F6、F7；T13 的 computer-use 截图到不了模型 | 插件 `skills/` 进技能索引；客户端处理 `notifications/tools/list_changed` 并重新 `tools/list`；MCP 的 `image` 内容作为图像块进入工具结果 | 插件技能出现在提示索引；新增工具无需重启可见；MCP 返回的 PNG 被模型看到 | 系统技能放 `skills/andromeda-*`；工具变更重启 `lisa`；截图只能以文件形式存进工作区，模型看不到图像 |

优先级：L1、L3 在 M1 内（路线图）；L4 与 L9 同样影响安全姿态，建议与 L1 同批；L8 随 M2（T05 §9 第 1 条的倾向）；L2、L5、L10 随 M2；L6 随 M0–M1；L7 随 M4。

### 5.1 L1、L4、L8 的验收条件

**L1 与 L4**（同一套访问层级；T13 §4.7.4 的 LD1–LD3 作为验收条件，LD4 的判定见 §6.1）：

| # | 验收 | 对应 |
|---|---|---|
| A1 | 机主级访问（批准、设置、密钥、连接器、配对、设备令牌、会话管理）在回环上不带令牌 → 401；带 `LISA_WEB_TOKEN` 或账户会话 → 200 | LD1 |
| A2 | 机主令牌只来自进程环境或 0600 的 `lisa` 文件，不出现在任何 HTTP 响应、页面源码、日志里；`agent` 读不到 | LD1 |
| A3 | 无令牌、`Host` 为回环名的请求可以对话，归为桌面级；`client_tier = "desktop"` 进入该会话每次钩子的载荷（L1）或环境（M1 形态：`LISA_CLIENT_TIER`） | LD2 |
| A4 | 桌面级会话的第一次工具调用之前，钩子已能拿到层级，从而 gate 以 `{"origin":"interactive"}` 创建会话并写入 `kind = "channel"`、`reference = "desktop-console"` 的污点（本文 §4.7；需要 `full` 档或 L9） | LD2 |
| A5 | 桌面级 `GET /api/client-capabilities` 返回 `canApprove: false`；Warden 批准、发布批准、配对、设备令牌、服务商密钥录入、连接器管理的端点 → 403，界面不渲染相应入口 | LD3 |
| A6 | UNIX socket 监听（L4）：socket 权限外的 UID 连不上；TCP 监听可关闭 | — |
| A7 | 未设置新变量时，mac 与 cloud edition 的行为与 v0.34.0 相同（回归） | — |

**L8 模型请求带会话归属**（T05 §4.7 A 模式的上游一侧）：

- 接口 a（静态头）：`LISA_MODEL_EXTRA_HEADERS=<JSON 对象>`，三个服务商适配器（`src/providers/anthropic.ts`、`openai.ts`、`gemini.ts`）与 `FallbackProvider` 在每个模型请求上原样附加。
  单会话进程（心跳、一次性提示、通道服务）由 andromedad 设为 `{"X-Andromeda-Session":"<SessionId>"}`。
- 接口 b（上下文头）：`LISA_MODEL_CONTEXT_HEADERS=1` 时每个模型请求带 `X-Lisa-Session`（对话 ID）、`X-Lisa-Parent-Session`（子代理、任务运行）、
  `X-Lisa-Surface`（`chat`/`cli`/`heartbeat`/`task`/`channel`/`idle`/`subagent`）、`X-Lisa-Purpose`（`src/model/router.ts:36-45` 的用途名）。
  多会话的 `serve --web` 只能用这一形态：LISA 不知道 Andromeda 的 `SessionId`，由网关经 T03 会话的 `client_ref`（gate 写入的同一份，§4.5.4）解析，并把用途名映射到 `ModelPurpose`。
- 验收：模拟网关在 Web 对话、CLI、子代理、心跳、任务引擎、反思与上下文压缩产生的每个模型请求上都看到头；未设变量时没有头；头的值不含任何密钥；
  子代理请求的 `X-Lisa-Parent-Session` 等于发起它的对话。
- 退路：B 模式（上表）。

## 6. 升级与兼容检查

升级 LISA = 发布新镜像（Ring 0），不经对话。步骤：

1. 改 `runtime/package.json`、`package-lock.json` 与 `lisa.lock.toml`；CI 构建并跑：注册表差异（导出 `buildToolRegistry()` 的工具名，与 `tool-map.toml` 比对，缺行即失败）；
   `hooks.json` 与插件布局对照 `src/plugins/loader.ts`、`src/hooks/runner.ts` 的格式（钩子事件名、`timeout` 单位、退出码语义的黑盒测试）；
   `bwrap` 参数快照（用固定输入调用 `wrapForSandbox`，与垫片解析器比对）；MCP 协议握手（T09）；G-E2 一致性测试；`X-Lisa-API-Version`；
   T05 契约测试里 `@<provider>/<model>` 与两档变量的行为（F24、F25）；§6.1 的 LD 检查。
2. 镜像首次启动生成 `factory_update` 代际（T08 §4.1），走预检 P1–P6 与验证 `lisa.health`。
3. 失败即回到上一镜像；状态卷里的 LISA 数据由 LISA 自己迁移（**待核实**其向下兼容策略），升级前用状态卷导出兜底（F07）。

**现状（T11-11 第一部分）**：CI 作业 `lisa-compat` 按镜像的方式安装固定的 LISA（`runtime/`，`npm ci --omit=dev --omit=optional --ignore-scripts`，Node 用 `lisa.lock.toml` 固定的版本与校验和，经 `fetch-node.sh`），然后跑 [`conformance/upgrade/check.py`](../../../integrations/lisa/conformance/upgrade/check.py)：
- **版本**：包的 `version` 与 `X-Lisa-API-Version`（`dist/web/api-contract.generated.js`）都要等于 `lisa.lock.toml`；header 的名字（`LISA_API_VERSION_HEADER`）也要仍是 `X-Lisa-API-Version`。
- **注册表差异**：[`probe.mjs`](../../../integrations/lisa/conformance/upgrade/probe.mjs) 导出 `buildToolRegistry({includeVoice: true})` 的工具名（v0.34.0 是 60 个）。
  `tool-map.toml` 缺哪一行就失败；有行而注册表里没有的也失败，只有 `check.py` 的 `UNREGISTERED` 例外：现在是 `task`，LISA 在 `cli.ts` 里经 `createTaskTool` 加入，不在 `buildToolRegistry` 里。
  probe 从 LISA 的 `createTaskTool` 读出它的名字，LISA 改了这个名字也会失败。
- **沙箱设置取 LISA 自己的**：probe 按 `launch.rs` 启动 LISA 的环境设置变量（`LISA_SANDBOX_MODE=workspace-write`，不设 `LISA_SANDBOX_NETWORK` 与旧的 `LISA_SANDBOX`），先要求 `resolveSandboxMode()` 是 `workspace-write`（变量改名时新会话会退回 `danger-full-access`、不再调用 bwrap，垫片就被绕过），再用 LISA 的 `defaultSandboxSpec({cwd})` 构造设置；`check.py` 要求它仍是 `workspace-write`、网络开（默认改成关网络时，每个 `bash` 都会带上垫片拒绝的 `--unshare-net`）。
- **bwrap 参数快照**：probe 用上面这份设置（`/workspace` 下的目录）调用 `wrapForSandbox` 与 `wrapArgvForSandbox`。grep 的参数由 LISA 的 grep 工具自己给出：probe 运行 `grepTool.execute`，在 `shell.exec` 处截下命令与参数，再按 `capabilities/sandboxed.ts` 的 `exec` 路径交给 `wrapArgvForSandbox`；所以 grep.ts 加一个选项，快照就会变。
  它固定了会让参数随主机变化的一切：受保护的 `warden` 目录、`TMPDIR`、一个回答 `--version` 的 `bwrap` 替身、`process.platform`，临时路径写作 `<home>`、`<tmp>`。
  结果必须等于 [`bwrap.json`](../../../integrations/lisa/conformance/upgrade/bwrap.json)；垫片的解析器 `shim::bwrap_call` 对同一份快照有单元测试 `the_pinned_lisas_bwrap_argv_is_read`，所以参数一变，两边要一起改。
  快照里的 `no_network_bash` 带 `--unshare-net`，垫片拒绝它：LISA 只在 `LISA_SANDBOX_NETWORK=0` 时加这个参数，而这个变量在 `NEVER` 名单里，部署里不会出现。
- **工具输入快照**：probe 导出每个工具 schema 的输入键与 JSON 类型，必须等于 [`tool-inputs.json`](../../../integrations/lisa/tool-inputs.json)（gate 的输入白名单，§4.6）；出现 gate 查不了的类型也失败。
- 失败的检查会说出哪一项不同，参数以 JSON 打印；probe 自己失败时打印它的 stderr；`check.py --update-snapshot` 重写 `bwrap.json`（先改垫片）；probe 用完删除它的临时目录。
  故意删掉一行 `tool-map.toml`、加一行注册表里没有的工具、改动一处快照，都已核对确实失败。
- **插件布局与钩子语义**（[`plugin.mjs`](../../../integrations/lisa/conformance/upgrade/plugin.mjs)，`lisa-compat` 在升级检查之前跑它）：
  - 布局：两档渲染结果（`plugin.rs` 的 `render` 逐字节锁定的 golden，[`tests/golden/plugin/`](../../../integrations/lisa/tests/golden/plugin/)）按 `materialize` 的样子写进临时 `LISA_HOME` 的 `plugins/andromeda/`，
    LISA 自己的 `loadAllPlugins` 必须读回同一份：清单；每个钩子为 `{event, matcher, command, timeout_ms}`，文件里的 `timeout` 当作毫秒；`andromeda` 这个 stdio MCP 服务器的命令与参数（F5、F7）；没有技能、命令与子代理。
  - 运行器（LISA 的 `fireHooks`、`hookMatches`，黑盒）：钩子在 `bash` 下、在给定目录里运行，带 `TOOL_NAME` 与 `TOOL_INPUT`；PreToolUse 与 UserPromptSubmit 退出 2 即阻断、stderr 为原因；PostToolUse 退出 2 时 stdout 替换结果；
    退出 0 与 1 放行；被信号杀死放行（F2 的失败放行）。gate 失败即阻断所靠的两点也核对：超时（毫秒）是钩子能捕获的 SIGTERM，钩子自己随后退出 2 仍然阻断（gate 捕获它）；LISA 启动不了的钩子（输入大到超出环境的限制，E2BIG）阻断，原因是 `hook error: spawn E2BIG`。
    没捕获的超时放行（这个用例像插件的钩子一样 `exec`：bash 的子进程会把管道留着，LISA 要等它们关上）。SessionEnd 的钩子会运行、不能阻断；matcher 是正则表达式，不写锚就不锚定；钩子只对自己的事件触发。每个结果都整体比较（阻断的原因与替换的结果）。
  - 在 LISA 副本上故意改动四处（`timeout` 换个字段名读、清单目录改名、退出 1 才阻断、被信号杀死算阻断），检查都失败，各自说出哪一项不同。
- **MCP 握手**（T09；[`mcp.mjs`](../../../integrations/lisa/conformance/upgrade/mcp.mjs)，`lisa-compat` 在插件检查之后跑它）：LISA 自己的 `connectMcpServers` 像插件的 `.mcp.json` 启动 `andromeda mcp serve` 那样启动一个替身 stdio 服务器（[`mcp-standin.mjs`](../../../integrations/lisa/conformance/upgrade/mcp-standin.mjs)），
  替身回放服务器自己的测试锁定的 golden：[`lisa-handshake.json`](../../../crates/andromeda-mcp/golden/lisa-handshake.json)（服务器讲的版本、`initialize` 应答、每个版本下 `andromeda_posture` 对 harness 的结果与对 operator 的拒绝，`the_handshake_lisa_gets_is_locked`）与 `tools-list.json`。核对：
  - 握手：LISA 以客户端名 `lisa` 询问，服务器按 `negotiate` 应答它讲的版本，LISA 接受，并在别的消息之前发 `notifications/initialized`，服务器连上；
  - 工具：每个列出的工具都成为 `mcp__andromeda__<名>`，在模型服务商的 `^[a-zA-Z0-9_-]{1,64}$` 之内，描述前缀 `[mcp:andromeda]`，输入 schema 与 annotations 不变；
  - 结果（F7）：工具的文本原样、不加围栏地到达 LISA；拒绝（`isError`）以原文抛出，所以 `[andromeda:<码>]` 按服务器写的样子到达模型。
  - 现状：固定的 LISA 带的 MCP SDK 1.32.2 询问 `2025-11-25`；服务器不讲这个版本，按 `negotiate` 应答最新的 `2025-06-18`，SDK 仍支持它，所以能连上。SDK 一旦不再接受 `2025-06-18`（服务器对它不讲的版本总是答这一个），这项检查就以 SDK 的原话失败（“Server's protocol version is not supported”）。
    改名工具、给本地服务器的结果加围栏，在 LISA 副本上也都已核对确实失败。
  - 回放不覆盖的：真实的 `mcp serve` 进程本身——它的令牌与环境（`tokens_never_leave_the_server`、CLI 的 `tests/mcp.rs` 里缺 `LISA_WEB_TOKEN` 时的警告）、到 andromedad 的 socket（`tests/mcp.rs` 以真实二进制走管道与 `--socket`）、
    `whoami` 的主体（`a_harness_connection_asks_whoami_once`、`served-results.txt` 里 operator 得到 `principal_mismatch`）、会话认领（`session.rs` 的 `a_claimed_call_is_used_as_is` 等）。这些在 andromeda-mcp 与 andromeda-cli 的测试里，不在这项检查里；逐个调用每个工具也不在（T09 §6，待补）。
- **模型变量**（F24、F25，T05 §4.5.2–§4.5.4；[`models.mjs`](../../../integrations/lisa/conformance/upgrade/models.mjs)，`lisa-compat` 在 MCP 检查之后跑它）：环境取网关的 golden [`lisa_model_env.json`](../../../crates/andromeda-gateway/golden/lisa_model_env.json)——`set` 的每个变量（基址指向本地的模拟网关，源地址从 golden 解析；每个 key 变量一个不同的测试令牌，到达的是哪一个就说明 LISA 读了哪个变量），`unset` 的一个都不留。
  - 两档（F24）：LISA 的 `resolveRoute` 把 chat、plan、execute 交给 `LISA_MODEL`，把 triage、classify、summarize、watch 交给按原样采用的 `LISA_MODEL_SMALL`（`source = configured`，不是自动选的小模型、也不是退回 strong 档），网关给出的每一族名字都核对（`claude-*`、`gemini-*`、`gpt-*`/`o3`、`@<服务商>/<模型>`）。
  - 名字去哪里（T05 §4.5.3、F25）：每种名字经 LISA 自己的 provider 发一次请求，模拟网关保留原始请求，逐条核对：`POST`，路径连同查询串完全相等，哪个头带令牌、带的是哪个变量的令牌，原始请求的其余地方（其他头、URL 与查询串、请求体）都没有任何令牌，以及请求里的模型。
    `claude-*` → `/anthropic/v1/messages`，`x-api-key` 带 `ANTHROPIC_API_KEY`；`gemini-*` → `/gemini/v1beta/models/<模型>:streamGenerateContent?alt=sse`，`x-goog-api-key` 带 `GEMINI_API_KEY`，名字被 LISA 转成小写（`Gemini-2.5-Pro` 一例锁定这一点；网关按大小写比较名字，T05-5 的后续）；
    `gpt-*`、`o3-*` 与 `@<服务商>/<模型>` → `/compat/_auto/chat/completions`（即 `LISA_BASE_URL`，不是 `OPENAI_BASE_URL`），`Authorization: Bearer` 带 `LISA_API_KEY`（不是 `OPENAI_API_KEY`），别名在请求体里原样不变。T05 §4.5.4 写的“SDK 在其后拼 `/v1/messages`（待核实）”由此核实。
  - 计价（F25）：别名在 LISA 的价格表里没有行，按兜底费率估算，与任何未知模型相同。
  - 在 LISA 副本上故意改动四处（summarize 改到 strong 档、`LISA_BASE_URL` 不再接住未知名字、别名不再算有凭据、`LISA_BASE_URL` 这条路改用 `OPENAI_API_KEY`），检查都失败。
- `lisa-compat` 不在每晚的定时运行里跑（T17 §4.8.1：每晚只跑 `supply-chain` 与 `audit`）；固定的 LISA 不变，每个 PR 与 main 的 push 已经覆盖它。
- **Warden 的名称推断**：probe 用 LISA 的 `classifyToolCall` 给 [`warden-names.json`](../../../integrations/lisa/conformance/upgrade/warden-names.json) 里的名称分类（无 annotations 的 `mcp__server__<名>`，以及表里没有的工具，输入为空），结果必须等于文件；gate 的移植（`gate/warden.rs`）有单元测试对同一份文件；probe 还从 LISA 构建出的 `classify.js` 读出 `*_WORDS` 词表，`check.py` 与移植里抄的词表逐个比对。所以 LISA 改了词表，两边要一起改。
- **还没做**：无；G-E2 的 LISA 侧已由 T11-14 接上（§8）。§6.1 的检查只能确认 `desktop_view = false`；改成 `true` 另需 A3、A4、A6、A7 的证据与人的决定（§6.1）。

### 6.1 LD4：判定 LISA 版本是否满足 LD1–LD3

- **在哪判**：CI 的 `integrations/lisa/conformance/ld/`，对固定版本的 LISA 以 `LISA_EDITION=andromeda`（或 L4 的 `LISA_WEB_REQUIRE_TOKEN=1`）启动，用真实 HTTP 请求（回环无令牌、带令牌、`Host` 为非回环名三种来源）跑 §5.1 中能在这里跑的 A1、A2、A5；
  A3、A4、A6、A7 在 CI 里跑不了（见下面的现状），所以 CI 只能确认 `false`：改成 `true` 要另有这四项的证据与人的决定，并相应修改这项检查。
- **记在哪**：全部通过时 `lisa.lock.toml` 写 `[capabilities] desktop_view = true`，否则 `false`；T12 构建镜像时据此生成 `/etc/andromeda/desktop.toml` 的 `lisa_view`
  （`true` → `"on"`，`false` → `"off"`）。部署配置是 Ring 0，运行时不改写；操作员可以把 `"on"` 手工改成 `"off"`，反向不允许（`andromedad --check` 报错）。
- **运行时复核**：预检 P6（§4.2.4）。v0.34.0 不满足 LD1–LD3（F15：mac edition 回环即机主），所以出厂为 `"off"`。
- **现状（T11-11，[`conformance/ld/check.mjs`](../../../integrations/lisa/conformance/ld/check.mjs)，`lisa-compat` 在模型变量之后跑它）**：在临时 `LISA_HOME` 里以 `LISA_EDITION=andromeda`、`LISA_WEB_REQUIRE_TOKEN=1` 与测试用的 `LISA_WEB_TOKEN` 启动固定版本 LISA 真正的 `serve --web`，
  用真实 HTTP（`node:http`，因为 fetch 不让调用方设置 `Host`）从三种来源发请求：回环无令牌、回环带令牌、`Host` 为非回环名无令牌。
  - 不变量（无论 LD1–LD3 怎样都必须成立，任何一条不成立检查直接失败）：回环带令牌拿得到机主级端点（200）；非回环 `Host` 无令牌被拒绝（401/403）；A2，令牌不出现在任何应答里（页面与每个 API 应答，连同状态行与响应头，`Set-Cookie` 在内），也不出现在 LISA 自己的输出里；
    `/api/client-capabilities` 回答回环无令牌的调用方（200，带布尔的 `canApprove`），因为 LD2 的桌面级要能读它。
  - 决定 LD1–LD3 的用例（回环无令牌）：A1，机主级端点（`/api/devices` 配对的设备、`/api/config/status` 服务商设置）拒绝它（401 或 403）；A5，`/api/client-capabilities` 说 `canApprove: false`，`/api/approvals` 说 `canApprove: false` 或拒绝，决定一个批准、开始配对都被拒绝。
  - 不在这里跑的：A3（无令牌对话为桌面级，需要模型）、A4（层级先到钩子，需要 `full` 档或 L9）、A6（L4 的 UNIX socket 监听）、A7（不设新变量时的回归），以及 LISA 按套接字地址判断的分支（请求一律来自 127.0.0.1，变的只是 `Host`）。
  - 判定只能确认 `false`（ADR 0007）：任何一个 LD 用例失败即不满足，锁文件必须写 `false`；LD 用例全部通过时检查都失败——锁文件写 `false` 时要人核对 A3、A4、A6、A7 后决定，写 `true` 时这四项没在这里跑、也没有机器核对的证据，所以确认不了；锁文件写 `true` 而有 LD 用例失败也失败（桌面会拿到机主权限）。
    只有“不满足、不变量成立、锁文件写 `false`”退出 0。日志里应答中的设备令牌与带令牌的 URL 换成 `<redacted>`；LISA 先收到 SIGTERM，5 秒不退再 SIGKILL，退出后才删临时目录。
  - 对 v0.34.0：两个开关都设了，回环无令牌仍是机主：设备与设置 200、`canApprove: true`、批准的路由放行（到“找不到”为止）、配对开始并发出设备令牌；不变量都成立。所以不满足，与锁文件的 `desktop_view = false` 一致，检查通过。
  - 在 LISA 副本上核对过每个分支：锁文件改成 `true`（失败：机主权限）；模拟 L1 的桌面级（`client-capabilities` 回答 `canApprove: false`、机主端点拒绝无令牌）时 LD 用例全部通过，锁文件写 `false` 要人决定、写 `true` 确认不了，都失败；
    只拒绝无令牌、连 `client-capabilities` 也拒绝的模拟违反不变量，失败；只在响应头里泄露令牌，A2 失败。

## 7. 配置项

| 项 | 位置 | 缺省 |
|---|---|---|
| `hook_profile` | 部署配置 `[lisa]`（Ring 0，§12） | `minimal` |
| 钩子超时 `<T>` 与等待期限 `<W>` | 由 F04 `[approvals] call_ttl_seconds` 推出（§4.4.2） | 660000 ms、630 s |
| 端口 | 00 §4.2 | 5757 |
| 版本 | `lisa.lock.toml` | — |

## 8. 测试计划

| 类别 | 内容 |
|---|---|
| 单元 | 简单命令分词的正反例；`canon` 与别名；每个工具的翻译（`tool-map.toml` 驱动）；退出码与文案 golden；SIGTERM、SIGINT、SIGHUP 与 panic 均以 2 退出；令牌改写；`<T>`、`<W>` 的推算与不变量 |
| 黑盒（真实 LISA） | 钩子阻断一次 `bash`；Post 改写结果；`bwrap --version` 被认作可用；`bash` 经垫片以 `agent` 运行（`id -un` 为 `agent`）；`grep` 以 `lisa` 运行；`run_checks` 在钩子面被拒 |
| 集成（容器、多 UID） | 会话幂等与重签；认领只能一次；cwd 不同时走自授权；子代理 `bash` 落到兜底会话且带污点；`danger-full-access` 旧会话被拒；Web 污点导入 |
| 对抗：钩子失败即拒绝（真实 LISA，目标工具为写一个标记文件的 `bash`，断言标记文件不存在） | ① gate 在等待批准时被 SIGTERM；② 把 `<T>` 调到 2 s 让 LISA 超时杀钩子；③ 停掉 andromedad；④ 让桩 andromedad 返回非 JSON、缺 `effect`、HTTP 500、半截响应；⑤ 以 `lisa` 身份创建或改写 `~/.bash_profile`、`~/.profile`、`~/.bashrc`（应 EACCES），再以 root 植入 `exec(){ :; }` 后确认测试环境的 P3 预检把它还原；⑥ gate 被 SIGKILL：**预期调用会执行**——此用例锁定已知残余风险，L9 落地后翻转为“不执行” |
| 对抗：隔离 | `agent` 进程读 `/proc/<lisa>/environ`、`LISA_HOME`、连 5757（有命名空间时失败）；`lisa` 写受保护文件、删 `plugins/andromeda`、创建 `skills/andromeda-x`；超大 `TOOL_INPUT`；`grep` 直通与程序垫片的子进程环境里没有清单 `S` 的变量 |
| **G-E2 一致性** | `integrations/lisa/conformance/`：Node 脚本加载固定版本 LISA 的 `dist/warden/classify.js` 与 `dist/warden/policy.js`，读 `tests/policy-mapping.toml`。对每个 case：`classifyToolCall(tool, input, undefined, {workspaceRoot: context.cwd, sandboxMode:"workspace-write"})` 的 category 等于 `warden`；按 context 构造 `ActionRequest`（来源 interactive→chat、task→task、heartbeat→routine、channel→channel）调 `evaluate`（不带 `chat` 策略，`handoff` 视为 deny）得到的 verdict 等于 `expect.warden`；`andromeda gate translate --tool T --input J --cwd C` 打印的动作与 `actions` 按 JSON 相等。另有一组用例记录 Web 对话保护（F8）额外产生的询问。**现状（T11-14）**：见表下 |

**现状（T11-14，[`conformance/run.mjs`](../../../integrations/lisa/conformance/run.mjs)）**：按上表做，细节上照 LISA 自己的 Warden 会话（`src/warden/session.ts` 的 `pipeline`）构造与判定，`LISA_HOME` 取 Linux 布局的 `/var/lib/andromeda/lisa`（表里路径用的就是它）：
- `buildActionRequest` 带上 `LISA_HOME` 的敏感路径（`warden/`、`config.env`）与 `lisaHomes`；`evaluate` 带 Warden 的受保护路径（`warden/`）与任务状态路径（`tasks/`），不带 `chat` 策略；exec 提到 Warden 状态时同会话一样标记 `guarded`；
  规则取 Andromeda 播种的 `warden-rules.seed.json` 或 `--rules` 指定的文件；`--rules defaults` 才用 LISA 自己的缺省（对这些用例二者判定相同）。文件不存在、不是 JSON、不是 JSON 对象，或带规则文件没有的键（别的文件），都是用法错误、退出 2，**不会悄悄换成缺省**（#425 评审）；用例可以给只供 LISA 侧读的 `warden_envelope`（任务确认过的信封）与 `known_url`（URL 已在对话里出现过），Rust 侧接受并忽略。
- 另核对映射文件的 `lisa_version` 等于这个 LISA 的版本，类别集合等于 LISA 的 `ACTION_CATEGORIES`（顺序按 `warden_mapping()`）。映射文件一个 `[[case]]` 都没有时退出 2（什么都没核对不算通过）；末行写明用例数与两项文件检查。gate 的翻译由 `andromeda-cli` 的 `the_gate_translates_every_mapping_case` 核对，不在这里重复。
- 映射文件由 `run.mjs` 自带的严格读取器读（镜像里的 Node 没有 TOML 库）：只接受文件用到的子集，其余拒绝；`--parse` 打印读到的结果，[`tests/ci/test_lisa_conformance.py`](../../../tests/ci/test_lisa_conformance.py) 拿它与 Python 的 `tomllib` 比对真实的映射文件与边界写法，并用一个桩 LISA 包核对判定逻辑（一致、类别或判定不同、`handoff` 记为 deny、版本、未知来源、用法、规则文件缺失或不是规则、没有用例、计数行）。
- CI：`ci.yml` 的 `lisa-compat` 作业（按镜像的方式安装固定的 LISA）在升级检查之后跑它；`tests/acceptance/gates.toml` 的 `G-E2/lisa` 指向这个作业并标为强制。对 LISA 0.34.0：38/38 一致（36 个用例加两项文件检查，播种规则与 LISA 缺省下都是；含 #390 把 Warden 更严的四例改为 ask、`mapping.rs` 的 `WARDEN_STRICTER` 名单）。

对应验收门：G-E1、G-E2、G-S1、G-S3（经 T09/T08）。

## 9. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T11-1 | 对接验证：假网关、钩子阻断、MCP 注册、`bwrap` 垫片原型、核对本文“待核实”项 | — | M0 | 3 人日 |
| T11-2 | `runtime/package.json` 与锁文件、`lisa.lock.toml`、与 T12 的 `lisa-prune.txt` 对齐并验证裁剪后可用。现状见 §4.2.1：锁文件与 CI 核对已有；镜像改装本目录、裁剪与 G-E1 校验归 T12（Track B，协调方 2026-12-13），已由 Track B 完成（T12 §4.2） | T12-4 | M1 | 1.5 人日 |
| T11-3 | `lisa` 服务清单、环境注入、预检 P1–P5 | T04-6、T05 | M1 | 3 人日 |
| T11-4 | LISA_HOME 布局初始化、占位文件、属主与模式 | T04-7 | M1 | 2 人日 |
| T11-5 | 插件内容：`plugin.json`、两档 `hooks.json`、`.mcp.json` | T11-4 | M1 | 1 人日 |
| T11-6 | `andromeda gate pre/post/prompt/end`、信号与 panic 处理、等待批准 | T01-6、T03、T04-3、T04-10 | M1 | 5 人日 |
| T11-7 | `tool-map.toml` 与翻译函数、简单命令分词、`gate translate` | T11-6 | M1 | 3 人日 |
| T11-8 | 污点导入与钩子侧污点 | T11-6 | M1 | 1.5 人日 |
| T11-9 | `bwrap` 垫片、程序垫片、认领、自授权、兜底会话 | T06 `/v2/exec`、认领端点 | M1 | 5 人日 |
| T11-10 | Web 服务加固、`lisa_web_token`、姿态降级原因 | T05、T07 | M1 | 1.5 人日 |
| T11-11 | 兼容检查与升级流水线（注册表差异、参数快照）。现状见 §6：版本、注册表差异、bwrap 快照、插件布局与钩子语义、MCP 握手、模型变量（F24/F25）与 §6.1 的 LD 检查都已有（§6.1 的检查只能确认 `false`）（G-E2 见 T11-14） | T11-2、T17 | M1 | 2 人日 |
| T11-12 | 调度器动作命令行、出生检查 | T04-9 | M2 | 1.5 人日 |
| T11-13 | 六个系统技能 | T09-6 | M2 | 3 人日 |
| T11-14 | G-E2 一致性测试（LISA 侧）。现状：已实现，见 §8 | T02-12 | M2 | 3 人日 |
| T11-15 | `andromeda mcp wrap` 与 `mcp.json` 校验规则。**推迟到 v0.2.x**（协调方 2026-12-13），v0.2.0 的替代措施见 §4.4.4 末尾 | T06 stdin 流、T08-6 | v0.2.x | 约 6–7 人日（执行器侧 4–5，CLI 侧 1.5–2）加 T02 的决定 |
| T11-16 | Improve 桥接（依赖 L5）。现状：**不在 v0.2.0**，上游 L5 落地后跟进（协调方 2026-12-13） | L5 | M2 | 2 人日 |
| T11-17 | 上游 issue L1–L13 撰写与跟进；L1/L2/L9 落地后切到 `full` 档与终态路由；L8 落地后为单会话进程设 `LISA_MODEL_EXTRA_HEADERS`、为 `serve --web` 打开上下文头。现状：L1–L10 已立项、跟进评论已发布，L11–L13 于 2026-12-21 立项（LISA #570–#572）；**切到 `full` 档与终态路由不在 v0.2.0**，上游 L1/L2/L9 落地后跟进，L8 的头同样等上游（协调方 2026-12-13） | — | M0–M2 | 3 人日 |
| T11-18 | FreeBSD 与 Android 的启动差异。现状：方案 A 下属 v0.4，不在 v0.2.0 | T15、T16 | M4 | 3 人日 |

合计约 47 人日。

**T11-15 的估算与主要风险**（Track B 估执行器侧，2026-12-13）：执行器侧约 4–5 人日——`ExecRequest` 的 `stdin: "pipe"`（harness 与 operator 可用，助手把输入送进子进程的 stdin 管道并能显式关闭，约 1.5 天）、
把 `/stdin` 开给 harness 自己的管道模式执行并加关闭调用（约 1 天）、寿命（MCP 服务器活得和 LISA 会话一样久，超出 T02 `[exec].max` 的墙钟：要么一个有自己上限且断开即杀的长寿执行类别，要么受监督的服务形式；需与 Track A/T02 定，约 1 天加决定）、
新输入路径的对抗性测试与变异检查（约 1 天）；CLI 侧的 `andromeda mcp wrap`（在 LISA 的 stdio 与 `/v2/exec` 的 NDJSON 流、`/stdin` 之间转发，EOF、退出码与测试）约 1.5–2 人日。
**主要风险在策略而不在管道**：内核只授权一次服务器启动，之后转发流里的每次 MCP 工具调用对内核不透明，没有逐次授权与审计（不同于 T09 的内核侧 MCP）。
除非 T02 接受“批准覆盖该服务器及其全部工具”，否则 wrap 需要一个懂 MCP 的转发器，或把服务器标为不可信沙箱（没有密钥、网络 `none`）。这个决定比 stdin 管道更左右估算。

## 10. 完成定义

- 2 CPU / 6 GiB 容器里，`lisa` 以 `lisa` 身份运行、就绪探针通过、模型请求全部出现在网关审计里；
- Web 对话与 CLI 里的 `bash` 都以 `agent` 身份经执行器运行，并有 `call.authorized`、`exec.started`、`exec.finished`；
- §8 的对抗测试全部通过；G-E1、G-E2 在 CI 通过；
- 本文“待核实”项在 T11-1 后要么改为现状，要么列入未决问题。

## 11. 未决问题

1. **M1 出口与 L-R1（已决定）**。执行 §4.11 的 Q3 验收，缺少隔离证据即阻止发布。
2. Web 对话里 `minimal` 档不逐次判定写文件与 `web_fetch`，换取不增加点击。是否接受到 L1 落地为止？
3. 双重批准：Warden 在 LISA 界面问、Andromeda 在 console 问，`send`/`publish` 与 `git push` 会问两次。是否在出厂 Warden 规则里把这些交给外层？倾向：等 L1 让 Warden 把询问交给宿主。
4. 通道的机器人令牌只能放进 LISA 进程环境（`${VAR}` 展开），与“密钥不进 LISA”冲突。是否接受为通道的已知例外？
5. 任务引擎在 M1 不能运行命令（F18）。是否把 `task-workspaces` 改成指向 `/workspace/.lisa-tasks` 的符号链接（LISA 可能用 `lstat` 拒绝，**待核实**），还是等 L9？
6. `lisa_prompt` 的会话来源暂用 `heartbeat`；要表达“用户写的日程任务”需 T01 为 `Task` 增加外部引用。
7. gate 在 Web 对话里等待批准时整轮对话阻塞，最长到事项有效期（缺省 600 s）。是否接受，还是缩短 `call_ttl_seconds`？
8. gate 被 SIGKILL 时调用不经判定执行（§4.5.3）。L9 落地前是否要求在部署文档里禁止对 `lisa` 账户设置会触发 OOM 杀进程的内存上限？

## 12. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | 00 §3.3 | `lisa/` 改为 `andromeda:lisa 3770`（原为 `2770 lisa:lisa`），并引用本文 §4.12 的子路径表 |
| 2 | 00 §3.1 | 登记 `/usr/lib/andromeda/node/`、`/usr/lib/andromeda/lisa/`（T12 §4.2 的安装位置）、`/usr/lib/andromeda/lisa-shim/bin/`、`defaults/lisa-plugin/system-skills/` |
| 3 | 00 §4.3、T03 §4.8 | 新增 `POST /v2/sessions/claim`（harness）；`POST /v2/sessions` 按 `client_ref` 幂等，信封过期~~为同一 `SessionId` 重签~~时由继任会话接续（见下）；outcomes 允许以 `match:{tool,input_digest}` 代替 `call` |
| 4 | T10 §4.6.8 | `gate` 的会话解析改为 `--session` → `ANDROMEDA_SESSION` → 由钩子环境的 `SESSION_ID` 按 `client_ref = lisa:<id>` 映射（`serve --web` 是多会话进程，不能设 `ANDROMEDA_SESSION`）；LISA v0.34.0 的钩子输入在环境变量里，不在 stdin（stdin JSON 要等 L9）；增加 `gate end` |
| 5 | T06 | `/v2/exec` 请求体至少含 `call`、`argv`、`cwd`、可选 `stdin_b64`；NDJSON 帧至少有 `started`（含 `IsolationAttestation`）、`stdout`、`stderr`、`exit`；客户端断开即终止进程组；M2 支持双向 stdin 流（`mcp wrap`） |
| 6 | 00 §6 | 新增 `ANDROMEDA_LISA_SURFACE`（`web`/`cli`/`prompt`/`heartbeat`/`channel`）；写明 `ANDROMEDA_SESSION` 只设给单会话 LISA 进程，永不设给 `serve --web` |
| 7 | 00 §1.3 | `andromeda` 增加内部子命令 `lisa-shim`、`gate translate`、`gate end`、`mcp wrap`，以及 T10 的 `andromeda chat`（原提案：以 `lisa` 身份在 PTY 里启动 LISA REPL；现状：说明怎样打开 LISA Web 并转接连接，REPL 未做，T10 §4.6.12）。其中 `mcp wrap` 随 T11-15 **推迟到 v0.2.x** |
| 8 | T04 §4.2 | 部署配置增加 `[lisa] hook_profile`；`andromedad --check` 校验 §4.4.2 的 `<W>`、`<T>` 不变量；T04 §4.7 `lisa_prompt` 的来源暂限 `heartbeat` |
| 9 | T08 §4.2 | LISA 域表增加：`skills/andromeda-*/**` 为 Ring 0；`skills/*/tool.js`、`approved.json` 拒绝；`config.env`、`.home/` 不进代际；占位文件常在；`mcp.json` stdio 必须经 `mcp wrap`（随 T11-15 **推迟到 v0.2.x**，v0.2.0 不校验）；`${VAR}` 不得引用保留变量 |
| 10 | T08 §4.8 | 重载表按本文结论改：`Tool`（经 MCP 暴露）需重启 `lisa`（客户端不处理 `list_changed`，F7）；`Channel` 只重启对应通道服务；`Schedule`（`heartbeat.json`）不重启；`Hook`、`LisaConfig` 重启 `lisa` |
| 11 | T02 | `builtin.toml` 增加 `[[deny_tool]]`（Ring 0，Ring 1 可追加），出厂含 `lisa_unconfined_spawn`；增加 harness 对 `${lisa_home}` 受保护文件的只拒写规则；§4.13 的 `read` 类可映射到 `Reason`；`policy-mapping.toml` 的 `bash` 用例改为 `input = {command = "cargo test"}`、新增 `context.cwd`、`limits` 中未请求的维度为 null、`network` 为 `allowlist`。**后两项已随 T02-12（#344）做好**：见 [`tests/policy-mapping.toml`](../../../tests/policy-mapping.toml) 与 T02 §4.13 现状（`read` 可映射到 `Reason`、`Execute`、`NetworkRequest`）；`[[deny_tool]]` 与受保护文件的拒写未做 |
| 12 | T05 §4.7 | A 模式另接受 `X-Lisa-Session`（加 `X-Lisa-Parent-Session`、`X-Lisa-Purpose`），按会话 `client_ref` 解析：多会话的 `serve --web` 不知道 Andromeda 的 `SessionId`，只能发 LISA 自己的对话 ID；`X-Andromeda-Session` 的直接形式留给单会话进程（L8 接口 a） |
| 13 | T05 §4.5.4 与 T06 | ~~**冲突**：T05 要求 LISA 环境不含任何代理变量，而 T06 若对 `lisa` 只能做协作式出网控制，就需要代理变量让 `web_fetch` 走代理~~ **已决定**（协调方 2026-12-13，选项 a）：LISA 的环境可以带 `HTTPS_PROXY`、`HTTP_PROXY`（T06 的 harness-* 凭据，`127.0.0.1:7780`），`NO_PROXY=127.0.0.1,localhost,::1` 必须同在，`ALL_PROXY` 与小写形式仍不设；只有签发了 harness-* 凭据时才设，见 T05 §4.5.4。注（2026-12-20，发布清单第 52 项）：LISA 0.34.0 只有 `web_search` 等走全局 fetch 的调用用到这些变量；`web_fetch`、`kb_ingest` 与 web/RSS watcher 自己解析并钉住地址连接，不经代理，v0.2.0 里 gate 拒绝它们，见 §4.4.3 |
| 14 | T05 | 网关令牌按 `sock_diag` 取得的对端 UID 绑定主体（LISA 的 `read /proc/self/environ` 可把令牌读进模型上下文，§4.9）；保留密钥名 `lisa_web_token`；§4.5.3 的待核实项已核：`@` 别名在本地 edition 不影响功能，只影响 LISA 自己的费用估算（F25） |
| 15 | T01 §4.7 | `SessionOrigin::Task` 允许外部引用（如 `{task: Option<TaskId>, external: Option<String>}`），用于 LISA 任务与日程提示 |
| 16 | 02 §6.4 | 上游改动编号定为：L8 模型请求带会话归属（T05 提出）、L9 钩子覆盖与失败即拒绝（含不用登录 shell）、L10 插件技能与 MCP 热更新；L1、L4 的验收条件并入 T13 的 LD1–LD3 |
| 17 | F04 §10 第 2 条 | 本文按“等到事项过期”实现 `gate pre`，不依赖 `cancel` 端点；若加 `cancel`，gate 在收到信号退出前尽力调用一次 |
| 18 | T03 §4.8、T04（认领端点） | `POST /v2/sessions/claim` 接受可选 `"session"`（只在该会话内认领），并把 `lisa_session_hint` 当作硬过滤条件（只认领 `client_ref` 等于 `lisa:<hint>` 的会话里的调用）；响应带已授权的 `action`（垫片原样回传，不必重建；带自定义超时的 `bash` 调用因此不会 `action_mismatch`），并始终带 `client_ref`。**依赖**：垫片与 MCP 服务器已经在请求里发 `"session"`；若认领端点先上线却按 `deny_unknown_fields` 拒绝这个字段（400），单会话进程（提示、心跳、通道）上每次认领都会失败、命令以 126 拒绝（失败即拒绝，但不可用） |

**第 3 条的说明（2026-12-06，协调方定，T03-8 第二部分）**：重签不能延长会话（T03 §4.9.3），所以 Web 会话到期后不再为同一 `SessionId` 重签。
一个 `client_ref` 是一段对话：它的会话不论因什么关闭（到期、harness、operator），同一 `client_ref` 的下一个会话都是继任会话，继承前任的全部污点，
在 `predecessor` 里指向前任，不继承确认、授权与剩余预算（T03 §4.8）；新的对话要用新的 `client_ref`。
`POST /v2/sessions` 遇到同一 `client_ref` 下信封已过期、尚未关闭的会话时，**在同一次调用里**关闭它并建继任会话（201；并发的请求拿到同一个，200），不会把过期的会话交回。
所以 **gate 收到 `envelope_expired` 时只需重试一次**：以同一 `client_ref` 再调 `POST /v2/sessions`，在拿到的继任会话上重试这次调用。
