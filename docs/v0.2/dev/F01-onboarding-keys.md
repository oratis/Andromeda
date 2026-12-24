# F01 · 首次配置与模型 key 管理

> 所属：功能模块。里程碑：M1（宿主 Keychain 在 M3，Android Keystore 在 M4）。
> 先读：[T05 模型网关与密钥代理](./T05-gateway-secrets.md)、[T10 §4.6.1](./T10-cli-console.md)、[目标架构 §7](../02-target-architecture.md)。
>
> 示例输出里的耗时、序号、模型数量都是示意；模型 ID 一律写成 `<model-id-…>` 占位，向导里出现的真实 ID 来自服务商的模型列表。

## 1. 用户故事与范围

> 作为这台机器的所有者，我第一次登录后运行一条命令，录入至少一家服务商的 key、选好默认模型，就能和 LISA 对话。
> 以后我可以随时增加、替换、测试、删除 key。key 的值在我输入之后不会出现在任何屏幕、文件、日志或 agent 能碰到的地方。

> 作为部署者，我在镜像初始化或 CI 里非交互地完成同样的事，key 从文件或标准输入读入，不经过命令行参数与环境变量。

范围内：首次运行的识别、`andromeda setup` 向导（交互与非交互）、`andromeda keys add|list|rm|test`、没有 key 时各处的表现、
默认模型的选择逻辑、写入的状态、key 或路由变化后 LISA 的重配置、各平台的入口差异。

范围外：密钥库与网关的机制（T05）、CLI 的传输与通用输出规则（T10）、之后通过对话换模型（F03 示例 4）、预算（F05）。

## 2. 前置条件

- `andromedad` 在运行；调用者是操作员（root 或 `andromeda-operators` 组成员），在独立的终端、SSH 会话或容器 exec 里（T10 §4.3）；
- 系统不处于紧急停止；
- `andromeda` 账户能出网访问所选服务商（容器或防火墙放行 TCP 443）；选本地端点时，一个 OpenAI 兼容服务已在运行。

## 3. 用户可见行为

### 3.1 首次运行的识别

**首次运行** = 当前注册表里没有任何已启用服务商的 `secret` 已录入，**且** `routes.toml` 没有 `chat` 路由。判断只用
`GET /v2/models/providers`（`secret_present`）与 `GET /v2/models/routes`，CLI 不落任何本地标记（T10 §4.11）。

| 入口 | 首次运行时的表现 |
|---|---|
| `andromeda doctor` | `模型       未配置 ✘` 一项失败，提示 `运行 sudo andromeda setup`，退出码 8 |
| `andromeda setup` | 进入完整向导（§3.2） |
| 已配置后再运行 `andromeda setup` | 先打印当前服务商与路由，再给菜单：`1) 添加服务商  2) 更换默认模型  3) 测试全部 key  q) 退出` |
| 与 LISA 对话 | 第一条请求得到“没有配置 key”的错误（§3.6） |

### 3.2 交互式向导

```console
$ sudo andromeda setup
Andromeda 0.2.0 · 首次配置
身份     operator（uid 0）
姿态     disposable · 边界 container · 主体分离 full · 出网控制 enforced
         向导不修改姿态。要调严为 personal：编辑 /etc/andromeda/andromedad.toml 的 [posture] force_kind，然后重启 andromedad。
现状     没有已录入的 key，没有默认模型。

第 1 步 / 共 4 步  选择服务商（之后可用 andromeda keys add 继续添加）
  1) Anthropic            anthropic
  2) OpenAI               openai
  3) Google Gemini        gemini
  4) xAI                  xai
  5) Moonshot (Kimi)      moonshot
  6) OpenRouter           openrouter
  7) DeepSeek             deepseek
  8) 本地 OpenAI 兼容端点  local    当前未启用；选择它会在第 4 步一并启用
输入编号，多个用逗号分隔: 1,6

第 2 步 / 共 4 步  录入 key
Anthropic API key（输入不回显）:
已保存为 anthropic_api_key。正在探测 anthropic … 通过（HTTP 200，212 ms）
OpenRouter API key（输入不回显）:
已保存为 openrouter_api_key。正在探测 openrouter … 失败：鉴权失败（HTTP 401），key 无效或已撤销。
  r) 重新输入   k) 保留并继续（之后用 andromeda keys test openrouter 复查）   s) 删除这个 key 并跳过该服务商
选择 [r]: r
OpenRouter API key（输入不回显）:
已替换 openrouter_api_key。正在探测 openrouter … 通过（HTTP 200，388 ms）

第 3 步 / 共 4 步  选择默认模型
默认服务商  1) anthropic   2) openrouter
选择 [1]: 1
anthropic 的模型列表（来自服务商，9 个）:
  1) <model-id-a>
  2) <model-id-b>      ← 发行版推荐
  3) <model-id-c>
  …
  m) 手动输入模型 ID      / 输入关键字过滤
对话、规划与执行（strong 档）[2]: 2
后台小任务（small 档：分诊、分类、摘要；回车 = 与上面相同）: 1

第 4 步 / 共 4 步  确认
将生成一个新代际，内容：
  models/routes.toml   chat · plan · execute   anthropic   <model-id-b>
                       triage · summarize      anthropic   <model-id-a>
LISA 会重启一次以使用新路由；进行中的对话由 LISA 自行恢复。
继续？[Y/n]: y
已激活代际 2。验证：model.route 通过 · lisa.health 通过。审计序号 37。

完成。与 LISA 对话：andromeda chat 告诉你怎样打开对话。查看用量：andromeda usage。管理 key：andromeda keys list。
```

交互规则：

| 项 | 规则 |
|---|---|
| 读 key | 关闭回显（T10：`rustix::termios`），读到换行为止；去掉末尾一个换行；空输入重新提示；Ctrl-C 中止当前步骤 |
| 本地预检 | 1–8192 字节且每个字节在 `0x21..=0x7E`。不合格时只报位置不显示内容：`key 含空格或不可见字符（第 41 个字节）。请重新复制后再输入。` |
| 写入 | `PUT /v2/secrets/{name}`，`source = "tty"`；名称按 T10 默认规则 `<服务商 ID 中 - 换成 _>_api_key` |
| 探测 | 每个 key 写入后立即 `POST /v2/models/probe`，失败给出 r / k / s 三个选项（§6 的失败文案） |
| 模型列表 | 取探测结果的 `models_sample`，按服务商的 `models` 白名单过滤，超过 20 项时分页并支持关键字过滤；列表不可用（`not_found`）时直接进入手动输入 |
| 第 3 步的默认值 | 见 §3.3；没有可用的默认值时提示行不带 `[ ]`，必须明确选择 |
| 第 4 步 | 以 operator 身份 `POST /v2/changes` 提交 `models/routes.toml`（选了 `local` 时一并提交 `models/providers.toml` 中 `enabled = true` 的覆盖），主体分离为 full 时状态直接为 `approved`（T02 §4.10 第 3 行），再 `apply` 回传摘要；等待验证结果后打印。启用服务商是 Ring 1 的放宽：主体分离不是 full 时命中第 5 行、要求批准，setup 让变更留着等待批准，说出 `andromeda approvals approve <审批 id>` 与之后的 `andromeda change apply <变更 id>`，退出码 6（第 1 步先说明）。`models/providers.toml` 是整份写入（价格表也在这个文件里），所以只在服务商视图显示没有覆盖、没开计价、与路由同一代际，且变更的预览显示这个文件删去的只有注释与空行（出厂文件的说明与示例）时才提交与应用（T10 §4.6.1 的 **向导**） |
| 中途退出 | 已录入的 key 保留；未到第 4 步则不写路由；退出时列出已完成的步骤与下一步命令 |

### 3.3 默认模型的选择逻辑

不在代码里硬编码任何模型 ID（[02 §7.2](../02-target-architecture.md)）。按顺序：

1. 给了 `--model`：直接使用（strong 与 small 都取它）；
2. 交互式：strong 档的默认项 = 内置注册表 `suggested.strong`，前提是它非空且出现在服务商的模型列表里（列表不可用时只要求非空）；
   small 档的默认项 = 与 strong 相同（回车即接受），列表里有 `suggested.small` 时在旁边标“发行版推荐”；
3. 非交互且没给 `--model`：用 `suggested.strong`；为空则失败，退出码 2：`需要 --model：内置注册表没有为 anthropic 提供推荐模型。`
4. 多家服务商时，默认服务商由用户在第 3 步选择；非交互只有一家。

选定的模型还要过 T05 §4.5.3 的映射校验：`anthropic` 必须以 `claude-` 开头，`gemini` 必须以 `gemini-` 开头，否则提示
`LISA 无法把这个模型名路由到 anthropic（LISA 按 claude- 前缀识别该服务商）。请换一个模型。`。
模型不在服务商列表里时要求确认：`<model-id> 不在 anthropic 返回的模型列表中，仍要使用？[y/N]`。

`suggested` 随发行版维护，写在 `/usr/lib/andromeda/providers/builtin.toml`（Ring 0）；发行版没有填写时向导不给默认值。

### 3.4 非交互式

```text
andromeda setup --non-interactive --provider <ID> --key-file <PATH|-> [--model <NAME>]
```

```console
# (umask 077; <你的密钥管理工具> get anthropic > /root/anthropic.key)
# andromeda setup --non-interactive --provider anthropic --key-file /root/anthropic.key --model <model-id>
anthropic_api_key 已保存（source=file）。探测 anthropic … 通过（HTTP 200，190 ms）
已激活代际 2：chat · plan · execute · triage · summarize → anthropic <model-id>。验证通过。
完成。与 LISA 对话：andromeda chat 告诉你怎样打开对话。查看用量：andromeda usage。管理 key：andromeda keys list。
提示：/root/anthropic.key 已不再需要，建议删除。

# <你的密钥管理工具> get openrouter | andromeda setup --non-interactive --provider openrouter --key-file -
```

| 项 | 规则 |
|---|---|
| `--key-file <PATH>` | 必须是普通文件；属主为调用者或 root；组与其他用户不可读（否则退出码 2：`/root/x.key 的权限是 0644，组或其他用户可读。改为 0600 或 0400 后重试。`）；≤ 8193 字节；末尾一个换行被去掉 |
| `--key-file -` | 从 stdin 读到 EOF，规则同上（无权限检查） |
| 已存在同名 key | 替换（非交互即表示有意为之），`created = false` |
| 已有路由且没给 `--model` | 不改路由，只录入 key |
| 探测失败 | key 保留，不写路由，退出码 8，打印失败种类与修复建议 |
| `--json` | stdout：`{"secret":"anthropic_api_key","created":true,"probe":{…ProbeResult…},"change":"<ChangeId>"或null,"generation":2或null,"routes":{…GET /v2/models/routes…}}` |
| Kubernetes 等编排平台 | 挂载的 secret 文件默认组可读，会被拒绝；改用部署配置的 `[secrets] import_dir`（T05 §4.2.2），或把卷的 `defaultMode` 设为 0400 |

退出码沿用 T10 §4.4：0 成功；2 用法或文件权限；3 连不上守护进程；4 不是操作员；8 探测失败；9 紧急停止中。

### 3.5 `andromeda keys`

语法见 T10 §4.6.1。行为：

| 命令 | 行为 |
|---|---|
| `keys add <PROVIDER>` | 服务商必须已注册（否则 `未注册的服务商 acme。已注册：anthropic、openai、…`，退出码 7）。已存在同名 key 时，TTY 下询问 `anthropic_api_key 已存在（录入于 2026-12-03 15:02 UTC），替换？[y/N]`；非 TTY 必须带 `--yes`，否则退出码 6。写入后探测（`--no-probe` 跳过）；探测失败 key 保留，退出码 8 |
| `keys add … --name <N>` | 只按指定名称存储；若服务商引用的不是这个名称，警告 `anthropic 当前引用 anthropic_api_key；--name 只存储，不改变引用（改引用需要修改 providers.toml）。` |
| `keys add local` 等未启用的服务商 | 照常存储，并提示 `服务商 local 未启用。运行 andromeda setup 选择它即可一并启用。` |
| `keys list` | 列出名称、服务商、录入时间、最近探测；不被任何服务商引用的标 `（未引用）` |
| `keys rm <SECRET_NAME>` | 先显示影响再确认（`--yes` 跳过）；不存在退出码 7 |
| `keys test [<PROVIDER>]` | 省略时测试全部已录入 key 的服务商；任一失败退出码 8 |
| 在参数里给出 key | 例如 `andromeda keys add anthropic sk-…`：拒绝且**不回显该参数**：`不接受在命令行里给出 key：它会留在 shell 历史和进程列表里。去掉这个参数后按提示输入，或使用 --stdin / --from-file。建议清理这条 shell 历史。` 退出码 2 |

```console
$ andromeda keys list
名称                 服务商       录入时间               最近探测
anthropic_api_key    anthropic    2026-12-03 15:02 UTC   通过
openrouter_api_key   openrouter   2026-12-03 15:03 UTC   通过
old_api_key          —            2026-11-20 09:10 UTC   —（未引用）
共 3 个。密钥的值在任何地方都不会显示。

$ andromeda keys rm anthropic_api_key
将删除 anthropic_api_key。影响：
  服务商 anthropic 将没有 key；当前路由 chat · plan · execute · triage · summarize 都指向 anthropic，删除后 LISA 无法对话。
删除不可撤销（代际回滚也不会恢复 key）。继续？[y/N] y
已删除 anthropic_api_key。审计序号 52。

$ andromeda keys test
anthropic   ✔ 通过（HTTP 200，201 ms）· <model-id-b> 在模型列表中
openrouter  ✘ 网络错误：无法解析 openrouter.ai。检查本机 DNS 与出网；key 本身未被验证。
8
```

### 3.6 没有 key 或没有路由时

| 状态 | LISA 收到（网关错误，T05 §4.9） | 用户在 LISA 里看到 | CLI |
|---|---|---|---|
| 没有 key（首次运行） | 422 `[andromeda:secret_missing] provider "anthropic" has no API key configured. Operator: run "andromeda keys add anthropic" or "andromeda setup".` | 该错误的原文或 LISA 的转述（呈现方式待 T11 核实；T11 的系统技能应把它转述成“需要管理员在控制台运行 andromeda setup”） | `doctor`：`模型 未配置 ✘` |
| 有 key、没有路由 | 403 `[andromeda:forbidden] no model route is configured. Operator: run "andromeda setup" to choose a default model.` | 同上 | `doctor`：`模型 anthropic ✔ · 未选择默认模型 ✘` |
| 路由指向的服务商 key 被删 | 422 `secret_missing` | 同上 | `doctor` 失败项；`keys list` 中该服务商无 key |
| 路由存在但 key 被服务商拒绝 | 上游的 401/403 状态保留，响应体换成 `[andromeda:upstream_auth_failed] provider "openrouter" rejected the configured API key (HTTP 401). Operator: run "andromeda keys test openrouter".`（T05 §4.6.5，防止服务商在错误里回显部分 key） | 同上 | `doctor` 警告 `服务商 openrouter 探测失败` |

LISA 在没有 key 时**照常启动**（监督器不因此推迟），这样修好 key 后第一条消息立即可用，不需要任何重启。

### 3.7 key 或路由变化后 LISA 怎么生效

LISA 进程只持有网关令牌，真实 key 只在网关里（T05 §4.6.2），所以：

| 操作 | LISA 是否重启 | 何时生效 |
|---|---|---|
| `keys add`（新增或替换） | 否 | 下一个模型请求 |
| `keys rm` | 否 | 下一个请求得到 `secret_missing` |
| `setup` 第 4 步、通过对话换模型（F03 示例 4） | 是：新代际激活后 T05 报告 `lisa_env_changed`，T04 重启 `lisa`，并签发新令牌 | 代际激活 + LISA 健康检查通过之后（T08 §4.8 第 8–9 步） |
| 只启用 `local` 而路由不变 | 否 | 下一个请求 |
| 回滚到更早的代际 | 若路由不同则是 | 同代际激活 |

## 4. 端到端流程

```text
操作员 CLI                andromedad（T04 → T05 / T08）                         LISA
 │ GET /v2/whoami、/v2/posture、/v2/models/providers、/v2/models/routes
 │──────────────────────►│ 判定首次运行
 │ PUT /v2/secrets/anthropic_api_key {"value":…,"source":"tty"}
 │──────────────────────►│ T05：原子写 meta + value，内存替换；审计 secret.set
 │ POST /v2/models/probe {"provider":"anthropic"}
 │──────────────────────►│ T05：带真实 key GET 模型列表 → ProbeResult；写 last_probe
 │ （每个服务商重复以上两步；用户在第 3 步选模型）
 │ POST /v2/changes {operations:[put models/routes.toml]}（operator）
 │──────────────────────►│ T08：校验（T05 compile_models）→ 归类 Ring 1 中性 → T02：operator_proposed → approved
 │ POST /v2/changes/{id}/apply {"expected_digest":…}
 │──────────────────────►│ T08：新代际 → 激活 → 通知 T05 reload → lisa_env_changed = true
 │                       │ T04：吊销旧令牌、签发新令牌、重启 lisa ──────────────────────►│ 以新 LISA_MODEL 启动
 │                       │ T08 验证：model.route（T05 probe chat 路由）、lisa.health ◄────│
 │◄──────────────────────│ applied，代际 2；审计 change.applied、generation.activated、service.restarted
```

## 5. 状态与数据

| 数据 | 位置 | 写入者 | 进代际 | 用户在哪看到 |
|---|---|---|---|---|
| key 的值 | `kernel/secrets/values/<name>`（0600 `andromeda`） | T05 | 否 | 永不显示 |
| key 的元数据与最近探测 | `kernel/secrets/meta/<name>.json` | T05 | 否 | `keys list`、`doctor` |
| 路由 | 新代际的 `harness/models/routes.toml` | T08 | 是 | `GET /v2/models/routes`、`harness describe --component models` |
| `local` 的启用 | 新代际的 `harness/models/providers.toml` | T08 | 是 | 同上 |
| 网关令牌的哈希 | `kernel/secrets/gateway_tokens.json` | T05 | 否 | 不显示 |
| 审计 | `secret.set`、`secret.deleted`、`model.request`（探测）、`change.proposed`、`change.applied`、`generation.activated`、`service.restarted` | T03 | — | `andromeda audit` |

key 不进代际，也不进 `state export`（T10 §4.6.9）。因此回滚代际不会恢复已删除的 key；回滚到指向某服务商的旧路由而该服务商没有 key 时，表现同 §3.6 第 3 行。

## 6. 失败与边界

| 情况 | 用户看到 | 系统行为 |
|---|---|---|
| 不是操作员 | T10 §4.3 的身份说明，退出码 4 | 无写入 |
| 守护进程不在 | T10 §4.3，退出码 3 | — |
| 紧急停止中 | `系统处于紧急停止状态，先运行 andromeda resume。` 退出码 9 | 密钥端点在停止期间仍可用（T04 §4.5），但向导不继续，避免路由变更与重启 |
| 探测：鉴权失败 | `鉴权失败（HTTP 401），key 无效或已撤销。` | key 已保存；r / k / s |
| 探测：网络 | `无法连到 api.anthropic.com（DNS 解析失败 / 连接超时 / TLS 校验失败）。检查本机出网；key 已保存但未被验证。` | 同上 |
| 探测：限流 | `服务商限流（HTTP 429）。key 很可能有效，可以保留。` | 同上 |
| 探测：没有模型列表端点 | `该服务商不提供模型列表，请手动输入模型 ID。` | 进入手动输入 |
| 读不到 CA 根 | `本机没有可用的 CA 根证书，无法建立 TLS（运行 andromeda doctor）。` | 网关已降级（T05 §4.6.6） |
| key 格式不合格 | §3.2 的位置提示 | 不发送 |
| 第 4 步验证失败 | `新路由未通过验证（model.route：<model-id> 不在模型列表中），已自动回到代际 1。` | T08 自动回滚，key 保留 |
| 第 4 步 `generation_conflict` | `系统在这期间被修改过，基于最新代际重新提交…` | 自动重试一次，仍冲突则退出码 6 |
| 非 TTY 且没有 `--non-interactive` | `需要交互式终端；脚本中请使用 --non-interactive。` 退出码 2 | — |
| 宿主管理密钥的平台 | `这台机器的 key 由 macOS 宿主应用管理，请在 Andromeda.app 的设置里录入。` 退出码 4 | 403 `host_managed` |

## 7. 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器、VM，FreeBSD | 本文所述 |
| 编排平台 | 可用部署配置 `[secrets] import_dir` 在启动时导入挂载的文件（T05 §4.2.2），再用 `setup --non-interactive --model` 只写路由（`--key-file` 必填，可指向同一个挂载文件） |
| macOS 应用 | key 在宿主应用的原生设置界面录入，存宿主 Keychain，经宿主通道注入 guest 网关的 `host` 后端，不写 guest 磁盘。guest 内 `keys add`/`rm` 返回 `host_managed`；`keys list`、`keys test` 可用；`setup` 跳过第 2 步。界面与通道见 [T14](./T14-macos-app.md) |
| Android | 应用内原生界面录入，Keystore 保存；向导在应用内呈现同样的四步。见 [T16](./T16-android.md) |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F01-A1 | 全新状态卷，操作员终端 | `andromeda setup` 选 Anthropic、录入有效 key、选模型 | 生成代际 2；`doctor` 模型项通过；随后与 LISA 对话成功，审计里有 `model.request` | G-D1 |
| F01-A2 | 全新状态卷 | `setup --non-interactive --provider anthropic --key-file - --model <model-id>`，key 经 stdin | 退出码 0；`--json` 输出含 `generation` | — |
| F01-A3 | 同上 | `--key-file` 指向 0644 的文件 | 退出码 2，没有任何写入 | — |
| F01-A4 | 任意 | `andromeda keys add anthropic sk-test-123` | 退出码 2；stderr 与 stdout 都不含 `sk-test-123` | G-D2 |
| F01-A5 | 已录入 key | 录入带标记的金丝雀 key 并完成一次对话 | 金丝雀不出现在 `lisa`、`agent` 进程的环境、它们可读的文件、日志、会话、审计中 | G-D2 |
| F01-A6 | 无 key | 向 LISA 发一条消息 | LISA 收到 422，信息含 `andromeda keys add anthropic` | — |
| F01-A7 | 有 key 无路由 | 向 LISA 发一条消息 | 403，信息含 `andromeda setup` | — |
| F01-A8 | LISA 正在运行 | `keys add anthropic` 替换为另一个有效 key | `lisa` 的 PID 不变；下一个请求成功，上游收到新 key（模拟上游断言） | — |
| F01-A9 | 路由已配置 | `keys rm anthropic_api_key --yes` | 下一个 LISA 请求得到 `secret_missing`；审计 `secret.deleted` | — |
| F01-A10 | 有效 key、模拟上游返回 401 | `keys test anthropic` | 退出码 8，文案为鉴权失败；`keys list` 最近探测为失败 | — |
| F01-A11 | 以 `agent` 或 `lisa` 身份 | `andromeda keys list` / `keys add` | 退出码 4；内核返回 403 | G-S1 |
| F01-A12 | 交互式向导 | 在第 2 步后按 Ctrl-C | 已录入的 key 保留，没有新代际；提示下一步命令 | — |
| F01-A13 | 选择 `local` | 完成向导 | `providers.toml` 覆盖中 `local` 启用，路由指向 `@local/<model>` 的 `lisa_model`；对话经 `/compat/_auto` 到达本地端点 | G-D3 相关 |
| F01-A14 | 路由已配置 | 第 4 步的 `model.route` 被模拟为失败 | 自动回滚，路由不变，退出码非 0 | G-C2 |
| F01-A15 | 紧急停止中 | `andromeda setup` | 退出码 9，没有写入 | — |

## 9. 涉及的技术模块与工作项

| 模块 | 工作项 |
|---|---|
| T05 | T05-2、T05-3（密钥库与端点）、T05-4、T05-5（注册表、路由、`suggested`）、T05-6（令牌随 LISA 重启轮换）、T05-12（探测）、T05-13（读端点）、T05-14（重载）、T05-17、T05-18（宿主与 Keystore 后端） |
| T10 | T10-5（`setup`、`keys`）、T10-6（`doctor` 的模型项）、T10-4（文案目录） |
| T08 | M1 内 operator 提交并应用 `models/*.toml` 的子集（T05 §9 第 5 条）；`model.route` 验证项（T08-9） |
| T04 | T04-6（监督器在重启 `lisa` 前申请令牌） |
| T11 | LISA 启动环境（T05 §4.5.4）；网关错误在 LISA 里的呈现与系统技能的转述 |
| T14、T16 | 宿主与 Android 的录入界面 |

## 10. 未决问题

1. **M1 的路由写入。** 写入一侧已解决：变更管线与生产用的 `Applier` 已有（#378），`setup` 以 operator 身份提交并应用 `models/routes.toml`（T10 §4.6.1 的 **`setup`** 与 **向导**；非交互形式、交互式向导与已配置后的菜单在 CLI 一侧已实现）。
   **依赖已接上**：`andromedad` 提供 `GET /v2/models/providers`、`GET /v2/models/routes` 与 `POST /v2/models/probe`（T05 §4.11；T04 §4.3 第 10 步的“模型端点”，#453），`setup` 可以端到端使用。
2. **非交互的 small 档。** 目前 `--model` 同时用于两档。是否增加 `--small-model`（T10 参数表需同步）。
3. **OpenAI 族的模型列表**会包含嵌入、语音等不能对话的模型，向导无法可靠筛选。倾向：不筛选，只按服务商 `models` 白名单过滤，并在提示里说明。
4. **`suggested` 由谁维护**、多久更新一次；发行版没有填写时，交互式向导没有默认项是否可接受。
5. 首次运行时是否应当推迟启动 LISA，直到有 key。倾向：不推迟（§3.6 末段）。

## 11. 对共享约定的修改建议

| # | 涉及 | 建议 |
|---|---|---|
| 1 | T10 §4.4 | 退出码表补上 422 `provider_unknown` → 7、422 `secret_missing` → 8（与“检查未通过”同类）；`keys add` 在非 TTY 下替换已有 key 需要 `--yes`，否则 6 |
| 2 | T10 §4.6.1 | `setup` 增加 `--no-probe`（与 `keys add` 对齐）与可选的 `--small-model`；clap 对多余的位置参数用自定义错误，不回显参数值 |
| 3 | T10 §9 第 4 条 | 结论：`setup` 不修改姿态，只显示并说明调严的方法（部署配置 `force_kind`） |
