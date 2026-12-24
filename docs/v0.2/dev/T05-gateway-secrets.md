# T05 · 模型网关与密钥代理（`andromeda-gateway`）

> 所属：技术模块。里程碑：M1 实现（密钥库、服务商注册表、路由、网关、计量、探测），M2 会话归属与代际重载，
> M3 宿主注入后端（macOS），M4 Android Keystore 后端。
> 先读：[00 共享约定](./00-conventions.md)、[T01 核心契约](./T01-core-contracts.md)（§4.5 `Resource::Model`/`Resource::Secret`、§4.6 `Budget`/`Usage`）、
> [T02 策略](./T02-policy.md)（§4.4 `@models`、§4.11 `ModelCall`）、[目标架构 §7](../02-target-architecture.md)。
>
> 陈述分级按 [00 §9.3](./00-conventions.md)：带路径的是**现状**；关于服务商 API 与 LISA 未核对行为的标**待核实**；
> 数值预算标**目标值**；其余是**设计**。文中 “LISA 现状” 指 LISA v0.34.0 @ `f45c07c`（[README 基线](../README.md)）里逐行读过的代码。
> 模型 ID 一律写成 `<model-id>` 占位，除非它出现在 LISA 代码里。

## 1. 目的与范围

本模块让“真实模型 key 只存在于信任内核”成为机制：LISA 只拿到一个只在本机回环有效的网关令牌，
所有模型流量经 `127.0.0.1:7780` 上的凭据注入反向代理转发，网关在途中做准入、预算、计量与审计。范围：

- 密钥库：落盘格式、`SecretBackend` 抽象、`/v2/secrets` 三个端点；
- 服务商注册表 `providers.toml` 与路由 `routes.toml` 的语义（T08 把这两个 Ring 1 文件的语义交给本文）；
- 路由注入 LISA 的环境变量（T11 的启动规格中与模型相关的部分以本文为准）；
- 网关 HTTP：路径方案、令牌、请求校验、头改写、上游 TLS、流式透传、超时、SSRF 防护；
- 会话归属、用量抽取、预算预检与事后记账、价格表；
- 网关生成的、按服务商形状返回的错误；`model.request`、`secret.*`、`budget.exceeded` 审计；
- `/v2/models/providers`、`/v2/models/routes`、`/v2/models/probe`、`/v2/usage`。

**不做**：协议翻译、托管推理、内置任何 key（[02 §7.1](../02-target-architecture.md)）；策略判定本身（T02）；
用量账本的存储实现（T03，本文定义接口）；预算的产品语义与配置示例（[F05](./F05-budgets-usage.md)）；向导交互（[F01](./F01-onboarding-keys.md)）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `SecretName`、`ProviderId`、`ModelPurpose`、`Budget`、`Usage`、`Resource::Model`、`Action::ModelCall`、`AuditRecord` |
| 依赖 | T02 | 会话请求调用 `evaluate_model_call`；`envelope_spec` 需要本文提供的 `model_routes` |
| 依赖 | T03 | 实现本文 §4.8.4 的 `UsageLedger`；提供会话信封与会话用量（`SessionLookup`）；审计写入 |
| 依赖 | T04 | 宿主进程：启动序列第 10 步、端点注册、紧急停止、监督器在拉起 LISA 前向本模块申请令牌 |
| 依赖 | T06 | 内核级出网规则需放行 `andromeda` 账户访问服务商；`agent` 不可达 7780 |
| 被依赖 | T08 | 校验 `models/*.toml`（V5）、上游主机差异（V9）、嵌入密钥扫描（V7）、`model.route` 验证项 |
| 被依赖 | T10、F01、F05 | `keys`、`setup`、`usage` 的服务端 |
| 被依赖 | T11 | LISA 启动环境里的模型变量；上游改动 L3、L8 的接口约定 |
| 被依赖 | T14、T16 | 宿主注入与 Keystore 后端的接入点 |

## 3. 现状

Andromeda 里没有网关或密钥库代码。可复用的做法与已有依赖：

| 项 | 现状 | 本模块的处理 |
|---|---|---|
| 令牌文件与比较 | [`andromeda-taskd/src/auth.rs`](../../../crates/andromeda-daemon/src/auth.rs)：目录 0700、文件 0600 启动时断言；`create_new` + 创建时设权限 + 临时文件 `rename` 原子写；常量时间比较；令牌用 `uuid` v4 字节生成以免引入第三个 `getrandom` 版本；`Debug` 遮蔽 | 密钥库与网关令牌原样沿用这几条 |
| HTTP 栈 | `Cargo.lock` 已有 `hyper` 1.11、`hyper-util` 0.1.20、`http`、`http-body-util`、`tower`、`bytes`、`subtle`、`zeroize`、`memchr`；没有任何 TLS crate | 服务端与客户端都用 `hyper`；新增 `rustls` 一族（§4.13） |
| 只接受回环 | `ensure_loopback_bind`（[`andromeda-taskd/src/lib.rs`](../../../crates/andromeda-daemon/src/lib.rs)） | 用于 7780 |

LISA 侧与本文相关的事实（LISA 现状，均为逐行读过的代码）：

| 事实 | 位置 |
|---|---|
| 按模型名前缀选 provider：`claude-` → Anthropic，`gemini-` → Gemini，`gpt-`/`o1`/`o3`/`o4`/`chatgpt-` → OpenAI，命中预设表前缀 → OpenAI 兼容预设，否则若设了 `LISA_BASE_URL` → OpenAI 兼容兜底 | `src/providers/registry.ts` `detectProvider` |
| 设了 `LISA_BASE_URL` 时，非预设的 OpenAI 族模型（含 `gpt-*`）也走它，`OPENAI_BASE_URL` 被忽略；key 取 `LISA_API_KEY ?? TAKO_KEY ?? OPENAI_API_KEY` | `registry.ts` `exactModelRoute` |
| 预设表 13 家的 `baseURL` 写死（xAI `https://api.x.ai/v1`、Moonshot `https://api.moonshot.cn/v1`、DeepSeek `https://api.deepseek.com/v1` 等），各自读 `XAI_API_KEY`、`MOONSHOT_API_KEY` 等 | `registry.ts` `OPENAI_COMPAT_PRESETS` |
| Anthropic：`ANTHROPIC_AUTH_TOKEN`（发 `Authorization: Bearer`）优先于 `ANTHROPIC_API_KEY`；后者以 `X-Api-Key` 发送并显式清掉 `Authorization`；`ANTHROPIC_BASE_URL` 覆盖默认 `https://api.anthropic.com` | `registry.ts` `resolveAnthropicAuth`、`src/providers/anthropic.ts` 构造函数 |
| OpenAI：`chat.completions.create`，`stream: true`、`stream_options: { include_usage: true }` | `src/providers/openai.ts` |
| Gemini：`@google/genai`，`GEMINI_API_KEY ?? GOOGLE_API_KEY`，`GEMINI_BASE_URL` 经 `httpOptions.baseUrl`，`apiVersion` 固定 `v1beta`，key 走 `x-goog-api-key` 头（代码注释原话） | `src/providers/gemini.ts` |
| 用途路由只有两档：`LISA_MODEL`（chat、plan、execute）与 `LISA_MODEL_SMALL`（triage、classify、summarize、watch）；后者未设时自动选同族小模型（如 `claude-haiku-4-5`）；`local://` 引用直连本地运行时 | `src/model/router.ts`、`src/model/local.ts` |
| `LISA_MODEL_FALLBACK` 逗号分隔的备用模型链 | `registry.ts` `providerForModel` |
| 默认模型 `claude-sonnet-4-6` | `src/llm.ts` |
| 启动时从 `$LISA_HOME/config.env` 补齐**未设置或为空**的环境变量 | `src/env.ts` `loadConfigEnv`、`src/paths.ts` |
| 托管推理：设了 `LISA_MANAGED_SESSION` 时，缺 key 的模型改走 LISA 云网关 | `registry.ts` `managedConfig` |
| `LISA_EMBED_MODEL` 只构造直连 Ollama 的嵌入器 | `src/memory/embedding.ts` |
| Anthropic、OpenAI SDK 会对连接错误、408/409/429/5xx 自行重试（默认两次） | LISA `docs/PROVIDERS.md`（文档陈述，SDK 行为本身待核实） |

## 4. 设计

### 4.1 源码布局与对外接口

```text
crates/andromeda-gateway/src/
├── lib.rs           start()、GatewayHandle
├── config.rs        部署配置的 [secrets]、[gateway] 两段（§5）与网关监听地址校验
├── secrets/         mod.rs（SecretStore、SecretValue）、backend.rs（trait）、file.rs、host.rs、import.rs
├── registry/        providers.rs、routes.rs、pricing.rs、direction.rs、lisa_env.rs
├── token.rs         网关令牌
├── proxy/           server.rs、family.rs、request.rs、upstream.rs、resolver.rs、tap.rs、errors.rs
├── meter.rs         归属、预检、记账
├── probe.rs
├── api.rs           控制接口处理函数（由 T04 注册进端点表）
└── wire.rs          线上 DTO 与 golden 测试
```

```rust
pub async fn start(deploy: &GatewayDeploy, secrets: SecretStore, models: CompiledModels,
                   budget: BudgetConfig, deps: GatewayDeps) -> Result<GatewayHandle, GatewayError>;

pub struct GatewayDeps {
    pub ledger: Arc<dyn UsageLedger>,          // T03 实现，§4.8.4
    pub sessions: Arc<dyn SessionLookup>,      // T03 实现，§4.7
    pub audit: Arc<dyn AuditSink>,             // T03
    pub rules: Arc<RwLock<Arc<RuleSet>>>,      // T02，代际切换时由 T04 替换
}

impl GatewayHandle {
    pub fn reload(&self, models: CompiledModels, budget: BudgetConfig) -> ReloadOutcome; // { lisa_env_changed: bool }
    pub fn set_stopped(&self, stopped: bool) -> Result<(), SecretError>;        // 置真即中止全部在途请求并吊销令牌，§4.9；吊销写不了时报错，停止照样生效
    pub fn issue_token(&self, label: TokenLabel, uid: Option<u32>, ttl: Option<Duration>, budget: Option<Budget>)
        -> Result<IssuedToken, GatewayError>;                                   // budget：令牌预算，§4.8.2；heartbeat 必须带 ttl
    pub fn revoke(&self, id: Uuid) -> Result<(), GatewayError>;                 // 心跳运行结束
    pub fn revoke_label(&self, label: TokenLabel) -> Result<(), GatewayError>;  // 写盘失败时内存里已吊销，调用方重试
    pub fn revoke_all(&self) -> Result<(), GatewayError>;
    pub fn lisa_env(&self) -> LisaModelEnv;   // §4.5.4：先 build，派生时再 lisa_env().resolve(token.value())
    pub fn model_routes(&self) -> Vec<(ProviderId, Vec<String>)>;               // 给 T02 EnvelopeRequest.model_routes
    pub async fn probe(&self, provider: &ProviderId, model: Option<&str>) -> Result<ProbeResult, GatewayError>;
    pub async fn shutdown(self, grace: Duration);
}

// 以下是纯函数，T08 在校验变更时直接调用，不需要运行中的网关
pub fn compile_models(builtin: &str, overlay: Option<&str>, routes: Option<&str>,
                      secrets: &SecretIndex) -> Result<(CompiledModels, Vec<Finding>), ModelsError>;
pub fn upstream_hosts(models: &CompiledModels) -> BTreeSet<String>;                     // 给 T08 V9
pub fn models_direction(old: &CompiledModels, new: &CompiledModels) -> DirectionReport;  // 给 T08 V12，§4.4.4
```

`SecretValue`、`IssuedToken.value` 都不实现 `Serialize`、`Display`；`Debug` 输出 `<redacted>`。

### 4.2 密钥库

#### 4.2.1 落盘布局（文件后端）

```text
$ANDROMEDA_HOME/kernel/secrets/          0700 andromeda
├── meta/                                0700
│   └── anthropic_api_key.json           0600  元数据，不含值
├── values/                              0700
│   └── anthropic_api_key                0600  值的原始字节，无换行
└── gateway_tokens.json                  0600  网关令牌的 sha256 列表（§4.6.2），不含令牌本身
```

元数据与值分两个文件，是为了让列表、探测、审计这些路径**从不打开值文件**。`meta/<name>.json`：

```json
{"schema":1,"name":"anthropic_api_key","created_at":"2026-12-03T15:02:11Z","updated_at":"2026-12-03T15:02:11Z",
 "set_by":"operator","source":"tty",
 "last_probe":{"at":"2026-12-03T15:02:12Z","provider":"anthropic","ok":true,"http_status":200,"latency_ms":212,"error":null}}
```

`source` 取值 `tty`、`stdin`、`file`、`import`、`host`，由调用方声明，仅作记录。不记录值的长度、前缀、摘要。

**值的约束**：1–8192 字节，每个字节在 `0x21..=0x7E`（可见 ASCII，无空格、无 CR/LF）。这条同时防止头注入：
值会被拼进上游请求头。CLI 在发送前去掉 stdin 末尾的一个换行（T10）。

**写入**（`put`）：`values/.tmp-<uuid>` 以 `create_new` + 0600 创建 → 写 → `fsync` → `rename` 为 `values/<name>` → `fsync` 目录；
再以同样方式写 `meta/<name>.json`。**元数据存在即密钥存在。** 删除先删元数据再删值。
**启动恢复**：有值无元数据（写到一半崩溃）→ 删除值；有元数据无值 → 删除元数据并在日志里说明；`.tmp-*` 一律删除。
权限检查沿用 00 §3.3：任一项宽于 0700/0600 拒绝启动。

**替换**：若旧元数据记有 `last_probe`，先写一份清掉 `last_probe` 的旧元数据，再写值，最后写新元数据，于是两次 `rename` 之间崩溃也不会让旧 key 的探测结果挂在新 key 上。
替换在写元数据时出错（不必崩溃，例如 I/O 错误）时，内存保持旧值，并把旧值写回磁盘（尽力而为），重启不会静默换成写失败的那个 key。
**一个损坏的元数据或值文件会阻止 `andromedad` 启动**（§4.12）；错误文案让操作员删掉 `values/<name>` 与 `meta/<name>.json`，启动后重新录入。

现状（T05-2，[`secrets/file.rs`](../../../crates/andromeda-gateway/src/secrets/file.rs)）：`kernel/` 须已存在，`secrets/`、`meta/`、`values/` 不存在时以 0700 创建（并 fsync 父目录）；
树里出现符号链接或其他特殊文件也拒绝启动（不跟随链接）；含 setuid/setgid/sticky 位视同过宽。恢复的结果以 `RecoveryReport` 交给 T04 记日志，
文件名不是 `SecretName` 的条目不载入、不删除，只列在报告里。替换密钥时保留 `created_at`，清空描述旧值的 `last_probe`。

**内存**：启动时把全部值读入 `BTreeMap<SecretName, Arc<SecretValue>>`，`SecretValue(Zeroizing<Vec<u8>>)`；替换或删除后，旧值在最后一个持有者（如在途请求）释放时清零，
而不是在替换的那一刻。读值的唯一入口是 crate 内可见的 `expose()`，调用点：文件后端写值文件、启动导入比较挂载文件与已存值、拼上游鉴权头（§4.6.5）、嵌入密钥扫描（下）。
`andromedad` 启动时设置 `PR_SET_DUMPABLE=0` 与 `RLIMIT_CORE=0`（见 §10），避免核心转储与同 UID 的 ptrace 拿到内存中的值
（用锁文件里已有的 `rustix` 的安全封装；具体函数是否为安全接口待核实，否则交给沙箱启动器在 `exec` 前设置）。

**给 T08 的扫描接口**：`SecretStore::scan(&self, haystack: &[u8]) -> Vec<SecretName>`，对每个长度 ≥ 8 的值做逐字子串查找（`memchr::memmem`），
另查其标准 base64 与小写十六进制编码。T08 拿到的只是命中的名称，永远拿不到值。
现状（T05-3，[`store.rs`](../../../crates/andromeda-gateway/src/secrets/store.rs)）：`SecretStore::scan` 按上面实现，另查大写十六进制；base64 在值可能落在更长编码里的
三种字节偏移上各查一次（`base64("user:" + key)`、`base64("Bearer " + key)` 都能找到），去掉混入前后字节的字符；值少于 8 字节的不查。比较用的编码放在会清零的缓冲区里，
扫描时不持有存储的读锁（先复制值的句柄），长时间扫描不挡密钥轮换。

#### 4.2.2 后端抽象

```rust
pub trait SecretBackend: Send + Sync {
    fn kind(&self) -> BackendKind;                           // File | Host | AndroidKeystore
    fn writable_by(&self, p: Principal) -> bool;             // Host 后端只接受 Principal::Host 写入
    fn load_all(&self) -> Result<Vec<(SecretMeta, SecretValue)>, SecretError>;
    fn put(&self, meta: &SecretMeta, value: &SecretValue) -> Result<(), SecretError>;
    fn update_meta(&self, meta: &SecretMeta) -> Result<(), SecretError>;  // 记探测结果
    fn delete(&self, name: &SecretName) -> Result<bool, SecretError>;
}
```

| 后端 | 用于 | 行为 |
|---|---|---|
| `file` | Linux、FreeBSD、macOS guest 的回退 | §4.2.1 |
| `host` | macOS guest（[T14](./T14-macos-app.md)） | 只在内存；值由宿主应用在 guest 启动、key 变更时经宿主通道以 `host` 主体 `PUT /v2/secrets/{name}` 注入，从不写 guest 磁盘。guest 内 operator 的写入返回 403 `host_managed`（独立的错误码，00 §4.4、F01） |
| `android_keystore` | Android（[T16](./T16-android.md)） | 值以 Keystore 持有的密钥加密后存应用私有目录；解密经应用的 JNI 桥。接口在 M4 由 T16 定稿 |

后端由部署配置 `[secrets] backend` 选择（Ring 0，§5），对话无法更改。

**编排平台注入**：部署配置 `[secrets] import_dir`（默认空 = 不导入）。启动时对目录下每个文件名合法（`SecretName`）的普通文件或指向目录内的符号链接
（兼容 Kubernetes 的 `..data` 布局）：值不同或不存在则导入，`source = "import"`，写 `secret.set`。
现状（T05-2，[`secrets/import.rs`](../../../crates/andromeda-gateway/src/secrets/import.rs)）：挂载文件通常以换行结尾而值不能含换行，导入时去掉**一个**结尾的 `\n` 或 `\r\n`；
其余不合规的值、目录、指向目录外的链接都跳过，`ImportReport.skipped` 只记路径与原因，不记值；导入的 `set_by` 记为 `kernel`；
先审计后存值（#315 评审）：本库的 `plan_import` 只给出要存的条目（`Pending`：名称、是否新建）与跳过的条目，什么都不存；
T04 逐条先写 `secret.set` 并同步，再 `Pending::store`。记录写不进去时那一条与之后的都不存、拒绝启动；记录写了却存不进去时也拒绝启动，下次启动重新导入。
不经审计的 `import_dir` 只留给本库的测试。大于 8194 字节的文件不读入、直接跳过。`host` 后端落地时（T05-17）须拒绝或忽略导入。
**不支持环境变量注入**：edition 2024 下 `std::env::remove_var` 是 unsafe，`andromedad` 无法把读过的变量从自己的环境里清掉，
而值留在 `/proc/<pid>/environ` 里违背本模块的前提。这与 [02 §7.3](../02-target-architecture.md) 的说法不同，见 §10。

### 4.3 密钥端点

主体按 [00 §4.3](./00-conventions.md)：operator、host。T04 为这三个端点使用 `BodyLimit::Secret`（16 KiB），且**任何层都不记录请求体**。

`GET /v2/secrets` → 200

```json
{"backend":"file",
 "secrets":[{"name":"anthropic_api_key","providers":["anthropic"],"created_at":"2026-12-03T15:02:11Z",
             "updated_at":"2026-12-03T15:02:11Z","set_by":"operator","source":"tty",
             "last_probe":{"at":"2026-12-03T15:02:12Z","provider":"anthropic","ok":true,"http_status":200,"latency_ms":212,"error":null}}],
 "unreferenced":[]}
```

`providers` 是当前生效的注册表里 `secret` 等于该名称的服务商；`unreferenced` 列出没有任何服务商引用的密钥名（不报错，只提示）。

`PUT /v2/secrets/{name}`，请求体（`deny_unknown_fields`）：

```json
{"value":"<密钥值>","source":"tty"}
```

| 结果 | 响应 |
|---|---|
| 新建 | 201 `{"secret":{…同上的单项…},"created":true}` |
| 替换 | 200 `{"secret":{…},"created":false}` |
| 名称不合 `SecretName`、值越界或含非法字节、未知字段 | 400 `bad_request`，`details.field` 指明字段；**错误信息不回显值** |
| `host` 后端且调用方不是 host | 403 `host_managed`（独立的错误码，与 00 §4.4、F01、T10 一致；2026-12-06 用户授权的决定），在读正文之前判定 |
| 其他后端上无写权限的主体（端点表本应先拦下） | 403 `forbidden`（`SecretError::NotPermitted`，不用 `host_managed`） |

写入后内存立即替换，**下一个网关请求即用新值，LISA 不需要重启**（LISA 只持有网关令牌）。
审计 `secret.set`：`{"name":"anthropic_api_key","created":true,"source":"tty","backend":"file","set_by":"operator"}`。

`DELETE /v2/secrets/{name}` → 200 `{"deleted":"anthropic_api_key","providers_affected":["anthropic"]}`；不存在 → 404 `not_found`。
已在途的请求不受影响（鉴权头已拼好）；之后引用它的请求得到 `secret_missing`。审计 `secret.deleted`：`{"name":…,"providers_affected":[…]}`。

现状（T05-3，[`secrets/api.rs`](../../../crates/andromeda-gateway/src/secrets/api.rs)）：三个端点的逻辑不依赖 web 框架。`api::list` 只接收注册表（谁能调用由
`andromedad` 的端点表决定：operator 与 host）；`api::put`、`api::delete` 接收调用方主体、原始请求（名称、正文字节）与一个审计回调，返回状态码与正文（`wire` 里的 DTO），
或 00 §4.4 形状的 `ApiError`。`andromedad`（T04）按端点表的三行（`HUMAN`、`BodyLimit::Secret`）把它们接到路由上；本库不记录正文。
- **先审计**（T05-3 评审后）：审计记录（上面的 `secret.set`、`secret.deleted`）在改动**之前**写：`SecretStore::put_audited`、`delete_audited` 在写锁下先调用回调，
  回调失败就什么都不改（T04 §4.12“宁可不可用，不可无审计”，T03 §4.10 的顺序）。回调写成功之后存储写失败，最多留下一条多余的审计记录，永远不会有没记录的改动。
  `andromedad` 的回调把记录交给 T03 的审计写入器并等它落盘；写不进去时返回 503 `storage_unavailable`，原样返回给客户端。删除一个不存在的名称不写审计。
- **先判权限**：`host` 后端上非 host 调用方 403 `host_managed`，其他无写权限的主体 403 `forbidden`；都在解析正文之前，所以格式错的请求同样得到 403，值也不会被解析。
- 正文解析错误只给字段名（`details.field` 为 `name`、`value`、`source` 或 `body`），从不回显收到的内容——包括把密钥误放进 `source` 或未知字段名时；`source`、`value` 缺失也按字段报 400。
- 状态卷写失败（`SecretError::Io`，如磁盘满、只读）为 503 `storage_unavailable`（00 §4.4）；其余存储错误 500 `internal_error`。错误里只有路径与原因，没有值。
  `providers` 与 `providers_affected` 取调用方传入的当前代际注册表。

### 4.4 服务商注册表

#### 4.4.1 来源与合并

| 层 | 位置 | 环 | 内容 |
|---|---|---|---|
| 内置 | `/usr/lib/andromeda/providers/builtin.toml` | 0 | 随版本发布的服务商定义 |
| 覆盖 | 当前代际 `$ANDROMEDA_HOME/harness/models/providers.toml`（出厂内容在 `/usr/lib/andromeda/defaults/harness/models/providers.toml`，只有 `schema = 1`） | 1 | 新增服务商；修改内置服务商的部分字段；价格表 |

合并：覆盖层 `[[provider]]` 的 `id` 与内置相同 → 逐字段覆盖，**只允许**覆盖 `display_name`、`base_url`、`secret`、`models`、`enabled`、
`extra_headers`、`limits`、`probe`、`require_stream_usage`；改 `family`、`network`、`auth` 是编译错误。`id` 不同 → 新服务商，必填项必须齐全。

#### 4.4.2 条目 schema

| 键 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `id` | `ProviderId` | ✔ | — | `anthropic`、`openai`、`gemini` 三个 ID 只能由内置层定义 |
| `display_name` | 字符串 | | `id` | ≤ 64 字符 |
| `family` | `anthropic`/`openai`/`gemini` | ✔ | — | 协议族。非内置三家的服务商只能是 `openai`（LISA 的兜底通道只说 OpenAI 协议，§4.5.3） |
| `base_url` | URL | ✔ | — | 上游 API 根。`openai` 族包含版本段（如 `/v1`），其余族不含 |
| `network` | `public`/`local` | | `public` | `public` 必须 `https`，解析出的地址必须是公网单播；`local` 允许 `http`，地址必须是回环或私网（§4.6.6） |
| `secret` | `SecretName` | `public` 时 ✔ | — | 默认命名 `<id 中 - 换成 _>_api_key`（与 T10 一致） |
| `auth` | `{ header, value }` | 有 `secret` 时 ✔ | — | `header` 匹配 `^[a-z][a-z0-9-]{0,63}$` 且不在禁用表（`host`、`content-length`、`transfer-encoding`、`connection`、`cookie`、`te`、`upgrade`、`proxy-*`）；`value` 恰含一个 `{secret}`，其余为可见 ASCII |
| `models` | 字符串数组 | | `["*"]` | 服务商级模型白名单，条目精确或尾部 `*` |
| `paths` | 字符串数组 | | 族的全集 | 只能收窄 §4.6.4 的族白名单 |
| `extra_headers` | 表 | | `{}` | 固定的非敏感头，值为可见 ASCII |
| `require_stream_usage` | 布尔 | | `public` 为 `true`，`local` 为 `false` | 仅 `openai` 族：流式请求必须带 `stream_options.include_usage = true` |
| `enabled` | 布尔 | | `true` | |
| `probe` | `{ kind = "models" }` 或 `{ kind = "chat", model }` | | `models` | §4.11.3 |
| `limits` | `{ max_concurrency, total_timeout_seconds }` | | `8`、取部署配置 | |
| `suggested` | `{ strong, small }` | | 空 | 仅内置层；F01 选默认模型时参考。值随版本维护，本文不写具体 ID |

网关路径由 `id` 推出，不可配置：`anthropic`、`openai`、`gemini` → `/<id>`；其余 → `/compat/<id>`（§4.6.1）。

#### 4.4.3 内置文件（完整）

上游地址与鉴权头格式中，标注“LISA 现状”的取自 LISA 代码；标“待核实”的没有在任何代码里核对过，发布前按服务商文档确认。

```toml
# /usr/lib/andromeda/providers/builtin.toml —— Ring 0
schema = 1

[[provider]]
id = "anthropic"
display_name = "Anthropic"
family = "anthropic"
base_url = "https://api.anthropic.com"          # LISA 现状：registry.ts 默认地址
secret = "anthropic_api_key"
auth = { header = "x-api-key", value = "{secret}" }   # LISA 现状：anthropic.ts 以 X-Api-Key 发送
models = ["claude-*"]
suggested = { strong = "", small = "" }

[[provider]]
id = "openai"
display_name = "OpenAI"
family = "openai"
base_url = "https://api.openai.com/v1"          # LISA 现状：src/remote/fleet/codex.ts 的默认值
secret = "openai_api_key"
auth = { header = "authorization", value = "Bearer {secret}" }   # OpenAI SDK 的发送方式：待核实

[[provider]]
id = "gemini"
display_name = "Google Gemini"
family = "gemini"
base_url = "https://generativelanguage.googleapis.com"   # LISA 现状：registry.ts 默认地址
secret = "gemini_api_key"
auth = { header = "x-goog-api-key", value = "{secret}" } # LISA 现状：gemini.ts 注释
models = ["gemini-*"]

[[provider]]
id = "xai"
display_name = "xAI"
family = "openai"
base_url = "https://api.x.ai/v1"                # LISA 现状：OPENAI_COMPAT_PRESETS
secret = "xai_api_key"
auth = { header = "authorization", value = "Bearer {secret}" }   # 服务商接受 Bearer：待核实

[[provider]]
id = "moonshot"
display_name = "Moonshot (Kimi)"
family = "openai"
base_url = "https://api.moonshot.cn/v1"         # LISA 现状；国际站地址待核实
secret = "moonshot_api_key"
auth = { header = "authorization", value = "Bearer {secret}" }

[[provider]]
id = "openrouter"
display_name = "OpenRouter"
family = "openai"
base_url = "https://openrouter.ai/api/v1"       # LISA 现状：docs/PROVIDERS.md
secret = "openrouter_api_key"
auth = { header = "authorization", value = "Bearer {secret}" }
extra_headers = {}                              # 是否需要归属头（HTTP-Referer、X-Title）：待核实

[[provider]]
id = "deepseek"
display_name = "DeepSeek"
family = "openai"
base_url = "https://api.deepseek.com/v1"        # LISA 现状：OPENAI_COMPAT_PRESETS
secret = "deepseek_api_key"
auth = { header = "authorization", value = "Bearer {secret}" }

[[provider]]
id = "local"
display_name = "Local OpenAI-compatible endpoint"
family = "openai"
base_url = "http://127.0.0.1:11434/v1"          # LISA 现状：local.ts 的 Ollama 默认端口
network = "local"
enabled = false                                 # 启用是一次 Ring 1 放宽
require_stream_usage = false
```

`/models` 端点在 xAI、Moonshot、OpenRouter、DeepSeek、Ollama 上是否存在、返回什么：待核实；不存在的改用 `probe = { kind = "chat", model = … }`。

现状（T05-4）：上表即仓库里的 [`builtin/providers.toml`](../../../crates/andromeda-gateway/builtin/providers.toml)，由 T12 安装到 `Paths::builtin_providers()`；
编译函数在 [`registry/providers.rs`](../../../crates/andromeda-gateway/src/registry/providers.rs)。实现时补充的规则：
覆盖层不得改内置服务商的 `paths`、`suggested`（与 `family`、`network`、`auth` 一样报编译错误，`paths` 的收窄只对新增服务商开放）；
`anthropic`、`openai`、`gemini` 三个 ID 的 `family` 必须与 ID 同名；`suggested` 的空串表示未设置；
`require_stream_usage` 只能写在 `openai` 族上，缺省为“`openai` 族且 `public`”；`models` 不得为空（关闭服务商用 `enabled = false`），条目字符限 `[A-Za-z0-9._:/@+-]`，`*` 只能在末尾；
`paths` 的条目写成 §4.6.4 的 `"<方法> <路径模板>"`，如 `"POST /chat/completions"`；`auth.value` 与 `extra_headers` 的值允许空格，其余为可见 ASCII；
`extra_headers` 另不得设 `authorization`、`x-api-key`、`x-goog-api-key`、`accept-encoding`、`forwarded`、`via`、`expect`、`set-cookie`、
`openai-organization`、`openai-project`（决定费用记到哪个组织或项目，入站时也被剥掉）、`x-http-method-override`、`x-http-method`、`x-method-override`（会绕过路由白名单的方法限制）、
`x-andromeda-*`、`x-forwarded-*` 与本服务商的鉴权头；
`base_url` 不得含用户信息、查询、片段、百分号转义与空、`.`、`..` 段，路径只能用 RFC 3986 的路径字符；主机名按 WHATWG 的“以数字结尾”规则拒绝
（最后一个标签全是数字或为 `0x` 十六进制，例如 `0x7f000001`、`0x7f.0.0.1`、`2130706433`，解析器会把它们当 IPv4）；
`public` 服务商的主机不得是 `localhost`，IP 字面量必须是公网单播；`local` 服务商的 IP 字面量必须是回环、RFC 1918 或 ULA，且不是云元数据地址
（[`addr.rs`](../../../crates/andromeda-gateway/src/registry/addr.rs) 的 `METADATA_ADDRESSES`：AWS、Azure、GCP 的 `169.254.169.254`，AWS ECS `169.254.170.2`，阿里云 `100.100.100.200`，
AWS IPv6 `fd00:ec2::254`，GCP IPv6 `fd20:ce::254`），端口不得是 7780、5757、7777、5900；`local` 服务商配了 `secret` 而主机不是回环地址时必须用 `https`，
key 不在网络上明文传输。主机名的地址在连接时由解析器过滤（T05-8）。非公网的 IPv6 范围另含 `64:ff9b:1::/48`、`::ffff:0:0/96`、`100::/64`、`3fff::/20`。
`upstream_hosts` 返回 `scheme://host[:port]`，从 https 改成 http 也算出网差异。`probe = { kind = "models" }` 拒绝未知字段。

#### 4.4.4 价格表与方向

价格表（默认不启用，产品语义见 F05）放在同一个覆盖文件里，因为它与服务商一起决定花费的计算：

```toml
[pricing]
enabled = false
unpriced = "deny"        # 设有 cost_usd_micros 上限时，没有价格行的模型：deny | allow

[[price]]                # 费率单位：每百万 token 的百万分之一美元（整数）。下列数值是示意，不是任何服务商的价格
provider = "anthropic"
models = ["claude-example-*"]           # 示意，不是任何真实模型 ID
input_usd_micros_per_mtok = 1000000
output_usd_micros_per_mtok = 5000000
cache_read_usd_micros_per_mtok = 100000
cache_write_usd_micros_per_mtok = 1250000
```

价格行的 `cache_read_usd_micros_per_mtok`、`cache_write_usd_micros_per_mtok` 可省略：读缺省取输入费率，写缺省取输入费率的 **2 倍**，都只会高估。
写不能也取输入费率：Anthropic 的缓存写入比输入贵，5 分钟缓存是输入价的 1.25 倍、1 小时缓存是 2 倍（读是 0.025–0.1 倍；[官方价格页](https://platform.claude.com/docs/en/about-claude/pricing) 的 “Prompt caching”，2026-12-22 核对），
而网关读到的用量不分是哪一种，所以取较贵的；其他族不上报缓存写入。想要准确的估算就把两项都写出来。`provider` 必须已注册；
同一模型命中多行时取文件中的第一行；四类费用的乘积相加时饱和，不会回绕成少计。内置层不得含价格表（现状，[`registry/pricing.rs`](../../../crates/andromeda-gateway/src/registry/pricing.rs)）。

`models_direction(old, new)` 给出 Ring 1 方向（T08 V12 调用；原则同 T02 §4.10：证明不了不更宽的按放宽）：

| 改动 | 方向 |
|---|---|
| 新增服务商；改 `base_url`；`enabled` false → true；`models`、`paths` 变宽；`require_stream_usage` true → false；`limits` 变大 | 放宽 |
| 改 `secret`（包括改成另一个服务商也在用的密钥名，例如让 `xai` 用 `anthropic_api_key`：不新增主机，V9 拦不住，key 却会发往别的服务商） | 放宽 |
| 删除服务商；`enabled` true → false；上述各项反向 | 收紧 |
| 降低、删除、新增或调换价格行；`pricing.enabled` true → false；`unpriced` deny → allow | 放宽（金额上限更晚触发；新增的行可能给 `deny` 拒绝的模型定价，或插在更宽的行前面降低费率） |
| `pricing.enabled` false → true | `unpriced = "allow"` 时收紧（开始计费）；`deny` 时放宽（关着时有金额上限就拒绝一切，开了有价格的模型就放行） |
| 提高保留下来的价格行的费率；`unpriced` allow → deny | 收紧 |
| `display_name`、`extra_headers`、`probe` | 中性 |
| `routes.toml` 的任何改动，只要指向已启用的服务商 | 中性（T02 §4.10） |

**现状（T05-14，[`registry/direction.rs`](../../../crates/andromeda-gateway/src/registry/direction.rs)）**：`models_direction(old, new)` 返回 `DirectionReport { direction, reasons }`。
`reasons` 列出每一处有方向的改动（服务商、字段、方向），中性的不列；整体方向是 `ChangeDirection::combine` 的合成，有放宽即为放宽。上表之外补充的判定：

- **一律放宽的改动**：`auth`、`family`、`network` 的任何改动，因为 key 可能换一种方式或发往别处。`network` 的两类允许的地址集合互不相交（`upstream/resolve.rs::allowed`），
  改成 `public` 后同一个主机名可以解析到任何公网地址，V9 却看不到新的 origin，所以两个方向都放宽（#213 评审后改；原先“改成 public 收紧”是错的）。
- **字段穷尽**：`provider_changes` 解构 `Provider` 与 `ProviderLimits` 的每个字段，新增字段时编译不过，必须先定方向，不会默认成中性（#213 评审后）。中性的有 `display_name`、`extra_headers`、`probe`、`suggested`、`source`、`overridden`。
- **`models` 收紧**，只当新的每个模式都被旧的某个模式覆盖：模式只有精确名与尾部 `*` 前缀两种，覆盖关系可以精确判定。
- **`paths`**：省略即全族白名单，所以省略 → 列出为收紧，列出 → 省略为放宽。
- **`limits.total_timeout_seconds`**：只有两个显式值之间变小才算收紧，涉及缺省值的改动证明不了更短，按放宽。
- **价格行**：降低、删除或新增放宽，只有保留下来的行提高费率才收紧（#213 评审后：新增原先算收紧，但它可能给 `deny` 拒绝的模型定价，或插在更宽的行前面，例如 `[claude-* @3]` → `[claude-opus-x @1, claude-* @3]`
  让 claude-opus-x 几乎免费）；两行按 provider 与 models 认作同一行，改了这两项的行视作删一行加一行。行的顺序变了也算放宽，因为同一模型取第一条命中的行。
  `pricing.enabled` 打开只在 `unpriced = "allow"` 时收紧。

**现状（T05-14，[`reload.rs`](../../../crates/andromeda-gateway/src/reload.rs)）**：`reload(gateway, metering, deploy, running_digest, models, budgets) -> ReloadOutcome { lisa_env, lisa_env_changed }` 代替 §4.1 的 `Gateway::reload` 方法，因为监听器与 `Metering` 是两个对象。
- 内核接线（T04-11 的 `reload.gateway` 与 `model.route`，[`andromeda-daemon/src/gateway.rs`](../../../crates/andromeda-daemon/src/gateway.rs) 的 `GatewayPorts`）：激活时编译新代际的 `models/` 与 `[budget]` 后调用 `reload`，`running_digest` 是 `LisaTokens` 记下的上一次给 LISA 启动的环境摘要；
  LISA 与每次运行的环境按网关当前的注册表（`Gateway::models()`）构造。`model.route` 用 `Prober` 以 `Principal::Kernel` 探测缺省路由（测试 `reload_gateway_installs_the_next_generations_models`、`model_route_probes_the_default_route`）；
  没有缺省路由时内核的端口报 `no_default_route`，检查不跑而记为跳过（发布项 46，测试 `a_generation_without_a_default_route_verifies_with_model_route_skipped`；此前 #383 让它失败）。
- 新请求立即用上新的注册表、路由与预算，在途请求在它开始时的代际上完成（端到端测试 `a_reload_applies_to_new_requests_only`）。
- `lisa_env_changed` 按 `LisaModelEnv` 的摘要比较，T04 只在它为真时重启 `lisa`。
- 探测缓存不用清：缓存键里有结果所用的那一代注册表（条目持有它的 `Arc`），新代际查不到旧代际的结果，跨重载仍在运行的探测写入的也只是旧代际的键（#213 评审后，去掉了 `Prober::forget()`）；
  旧上限下的服务商许可自然耗尽（§4.8.4 现状）。新预算对下一个请求立即生效，在途请求照样计入（`new_budgets_apply_at_once_and_in_flight_requests_still_count`）；
  重载测试等到上游真正收到流式请求再重载，不再靠固定的等待。`reload()` 先换注册表再换预算，两把锁之间到达的请求可能用新注册表配旧预算，至多一个请求，接受。

### 4.5 路由 `routes.toml` 与注入 LISA

#### 4.5.1 schema

```toml
# harness/models/routes.toml —— Ring 1
schema = 1

[routes]                                   # 键取 T01 ModelPurpose 的 snake_case
chat      = { provider = "anthropic", model = "<model-id>" }
triage    = { provider = "anthropic", model = "<small-model-id>" }
# plan、execute 缺省继承 chat；summarize 缺省继承 triage；triage 缺省继承 chat

[fallback]                                 # 可选，注入 LISA_MODEL_FALLBACK
strong = [{ provider = "openrouter", model = "<vendor/model-id>" }]

[[allow]]                                  # 可选：路由之外允许 LISA 使用的模型（如用户在 LISA 里手动切换）
provider = "anthropic"
models = ["claude-*"]
```

出厂内容（`/usr/lib/andromeda/defaults/harness/models/routes.toml`）只有 `schema = 1` 与空的 `[routes]`：首次配置由 F01 写入。

#### 4.5.2 与 LISA 两档路由的对应

| T01 `ModelPurpose` | LISA 用途 | LISA 档位 | 注入 |
|---|---|---|---|
| `chat`、`plan`、`execute` | chat、plan、execute | strong | `LISA_MODEL` |
| `triage`、`summarize` | triage、classify、summarize、watch | small | `LISA_MODEL_SMALL` |
| `embed` | LISA 的嵌入器只直连 Ollama | — | 不注入（LISA 用默认 TF-IDF），给警告 |
| `other` | — | — | 不注入；只扩充模型白名单 |

**校验**（编译错误，T08 V5 报 `manifest_invalid`）：`plan`、`execute` 若写出必须与 `chat` 相同，`summarize` 若写出必须与 `triage` 相同
（LISA 只有两档，见 §10 对 F03 示例 4 的说明）；`provider` 已注册且启用；`model` 匹配该服务商的 `models`；`model` 能按下表映射成 LISA 可路由的名字。
**警告**（不阻止）：服务商的密钥未录入（`secret_missing`）。

现状（T05-5，[`registry/routes.rs`](../../../crates/andromeda-gateway/src/registry/routes.rs)）：写了任何路由或非空的 `[fallback].strong` 就必须写 `chat`（它是 strong 档，没有它 LISA 会用自带的默认模型，必被白名单拒绝）；
`[fallback]` 的条目与路由同样校验；`[[allow]]` 的服务商必须已注册且启用、`models` 非空；`embed` 路由给 `embed_not_routed` 警告；路由、fallback 或 allow 里的预设（`@preset/`）给 `preset_refused` 警告，网关会拒绝它的每个请求（§4.6，G7）；
`secret_missing` 对路由、fallback 与 allow 涉及的每个服务商各报一次，文案为 `provider <id> has no key; run "andromeda keys add <id>"`；
`[[allow]]` 的模式与该服务商的 `models` 没有交集时报 `allow_ineffective`（网关 G11 本来就取交集，这样的条目不会扩大权限，只是不起作用）。
`inherited` 只在该用途没写在文件里时为真。没有 `triage` 时 `summarize` 继承 `chat`，写了不同的模型时报错指向 `routes.chat`。
`gemini` 的模型名还须只含 `[A-Za-z0-9._-]` 且不超过 128 字节（网关从 URL 路径取 Gemini 的模型，§4.6.4），否则编译错误。`model_grants` 按服务商 ID 排序，组内按“路由（用途顺序）→ fallback → allow”首次出现的顺序去重。

#### 4.5.3 LISA 看到的模型名

LISA 按模型名前缀决定走哪个环境变量（§3）。网关因此为每条路由算出 `lisa_model`：

| 服务商 | 条件 | `lisa_model` | LISA 内部走向 |
|---|---|---|---|
| `anthropic` | `model` 以 `claude-` 开头（否则编译错误） | `model` | `ANTHROPIC_BASE_URL` → `/anthropic` |
| `gemini` | `model` 以 `gemini-` 开头（否则编译错误） | `model` | `GEMINI_BASE_URL` → `/gemini` |
| `openai` | 匹配 `^(gpt-\|o1\|o3\|o4\|chatgpt-)` | `model` | `LISA_BASE_URL` → `/compat/_auto`，无前缀按 OpenAI 分发 |
| `openai` | 其余 | `@openai/<model>` | 同上，按前缀分发 |
| 其他（`/compat/<id>`） | — | `@<id>/<model>` | 同上 |

`@<provider>/<model>` 是网关的**模型别名**：`@` 不命中 LISA 任何内置前缀，于是落到 `LISA_BASE_URL` 兜底；网关在 `/compat/_auto`
上按第一个 `/` 拆出服务商与上游模型名，并改写请求体的 `model` 字段（§4.6.4）。这就是 [02 §6.4](../02-target-architecture.md) L3 的退路，
也让 xAI、Moonshot、DeepSeek 这些写死地址的预设**不需要等 L3**。LISA 对含 `@` 的模型名的表现已由 T11-11 的 `models.mjs` 核实：
按兜底费率估算（价格表里没有行），经 `LISA_BASE_URL` 以 `LISA_API_KEY` 发到 `/compat/_auto`，请求体里的名字原样不变，`LISA_MODEL_SMALL` 设成别名时照样采用。
同一检查还锁定：LISA 发送 Gemini 名字之前把它转成小写（`normalizeModelId`），而网关按大小写比较模型名，所以路由里的 `gemini-*` 名字应写小写（校验或比较时按小写处理，T05-5 的后续）。L3 落地后本约定继续有效，不必迁移。

#### 4.5.4 注入 LISA 的模型相关环境（T11 启动规格的一部分）

`GatewayHandle::lisa_env(token)` 返回 `LisaModelEnv { set, unset, digest }`。T11 必须原样施加，且 `unset` 中的变量在 LISA 的环境里**不得出现**。

| 变量 | 值 | 依据 |
|---|---|---|
| `ANTHROPIC_BASE_URL` | `http://127.0.0.1:7780/anthropic` | SDK 在其后拼 `/v1/messages`（T11-11 的 `models.mjs` 对固定的 LISA 核实并锁定） |
| `ANTHROPIC_API_KEY` | 网关令牌 | 以 `X-Api-Key` 发出（LISA 现状） |
| `OPENAI_BASE_URL` | `http://127.0.0.1:7780/openai` | 供直接读它的代码路径（如 `codex.ts`）；SDK 在其后拼 `/chat/completions` |
| `OPENAI_API_KEY` | 网关令牌 | `Authorization: Bearer` |
| `GEMINI_BASE_URL` | `http://127.0.0.1:7780/gemini` | SDK 拼 `/v1beta/models/<model>:…` |
| `GEMINI_API_KEY` | 网关令牌 | `x-goog-api-key` |
| `LISA_BASE_URL` | `http://127.0.0.1:7780/compat/_auto` | 兜底通道 |
| `LISA_API_KEY` | 网关令牌 | 优先于 `TAKO_KEY`、`OPENAI_API_KEY` |
| `LISA_MODEL` | strong 档的 `lisa_model` | 无路由时不设 |
| `LISA_MODEL_SMALL` | small 档的 `lisa_model`；没有 small 路由时等于 `LISA_MODEL` | **必须显式设置**，否则 LISA 自动选小模型，会被白名单拒绝 |
| `LISA_MODEL_FALLBACK` | `[fallback].strong` 各项的 `lisa_model`，逗号分隔 | 没有时不设 |
| `NO_PROXY` | `127.0.0.1,localhost,::1` | 总是设置：网关的回环基址必须直连，不经代理 |
| `HTTPS_PROXY`、`HTTP_PROXY` | T06 签发给 LISA 的 harness-* 出网凭据（`http://harness-<id>:<口令>@127.0.0.1:7780`） | **只在签发了这个凭据时设置**（T11 §9 第 13 条，协调方 2026-12-13，选项 a）：LISA 的 `web_search` 等走全局 fetch 的流量经 T06 的出网代理，按信封与姿态放行（`web_fetch` 自己解析并钉住地址连接，不经代理，v0.2.0 里 gate 拒绝它，已知限制，T11 §4.4.3）。由 andromedad 在派生 `lisa` 时加入（`KernelRequests`，每次派生一个凭据），不在网关的 `set` 里、不进摘要；也不在 `unset` 里（`config.env` 由 andromedad 生成，不含它们） |

**为什么代理变量不会把令牌带出去**（选项 a 的依据）：令牌只发往回环基址 `127.0.0.1:7780`，`NO_PROXY` 让守规矩的客户端直连。固定版本的 LISA（016c44cf）不理会 `NO_PROXY`：它的全局 `ProxyAgent` 把模型请求以绝对 URI 形式（`POST http://127.0.0.1:7780/anthropic/v1/messages`，带 `Proxy-Authorization`）发给代理口。7780 的监听器把发往它自己源（`http://<监听地址>:<端口>`）的绝对 URI 请求还原成普通的网关请求，丢掉 `Proxy-Authorization`、照常校验网关令牌，从不转发（#403，协调方 2026-12-13 的第 1 种办法）；对其他回环目的地的 `CONNECT` 与绝对 URI 一律 403（`deny_host` 与禁止的地址段，T06 §4.9）。令牌因此到不了本机之外。`ALL_PROXY` 仍不设：它还会被 SOCKS 等别的协议采用，不在这次决定之内。

`unset`：`ANTHROPIC_AUTH_TOKEN`（会盖过 `ANTHROPIC_API_KEY`）、`GOOGLE_API_KEY`、`TAKO_KEY`、`LISA_PROVIDER`、`LISA_EMBED_MODEL`、`OLLAMA_HOST`、
`LISA_MANAGED_SESSION`、`LISA_MANAGED_BASE`、`GOOGLE_GENAI_USE_ENTERPRISE`、`GOOGLE_GENAI_USE_VERTEXAI`、`GOOGLE_GEMINI_BASE_URL`、`GOOGLE_VERTEX_BASE_URL`、
`ALL_PROXY`、`http_proxy`、`https_proxy`、`all_proxy`，以及 LISA 预设表里的全部 key 变量：`DEEPSEEK_API_KEY`、`MISTRAL_API_KEY`、`PERPLEXITY_API_KEY`、
`XAI_API_KEY`、`ARK_API_KEY`、`DASHSCOPE_API_KEY`、`MOONSHOT_API_KEY`、`ZHIPU_API_KEY`、`STEPFUN_API_KEY`、`LINGYI_API_KEY`、`BAICHUAN_API_KEY`、
`MINIMAX_API_KEY`、`HUNYUAN_API_KEY`。**这些预设变量绝不能填令牌**：填了 LISA 就会把令牌发到写死的公网地址。

因为 LISA 会用 `$LISA_HOME/config.env` 补齐未设置的变量（§3），`unset` 只在 `config.env` 也不含这些键时才成立。
**对 T11 的要求**：`config.env` 由 `andromeda` 拥有、对 `lisa` 只读，内容由 `andromedad` 生成且不含上述任何键；`lisa model use` 之类写它的命令因此失败而不是生效。

`digest` = 对 `set` 中除令牌外的键值与 `unset` 列表做规范化 JSON 的 sha256。

现状（T05-5，[`registry/lisa_env.rs`](../../../crates/andromeda-gateway/src/registry/lisa_env.rs)）：`LisaModelEnv::build(models, &GatewayDeploy)` 不需要令牌，
只接受已校验的部署（其监听地址只能是回环，令牌经明文 HTTP 发送，基址因此只能指向本机）；`resolve` 返回的 `ResolvedEnv` 的 `Debug` 不显示令牌
（其中的副本是普通字符串，“drop 时清零”只对 `IssuedToken` 成立）；
`set` 里令牌位置是 `EnvValue::GatewayToken`，`resolve(token)` 才代入，因此环境可以先构造、比较和计算摘要。摘要的规范化 JSON 为
`{"set":{<非令牌键>:<值>},"token":[<放令牌的键>],"unset":[…]}`。`LISA_MODEL`、`LISA_MODEL_SMALL`、`LISA_MODEL_FALLBACK` 没有设置时列入 `unset`
（同样防止 `config.env` 补齐）。`controlled_names()` 给出 `set` 与 `unset` 的全部键名，即 T11 §4.8.4 清单 `S` 中来自本模块的部分。完整形状由
[golden](../../../crates/andromeda-gateway/golden/lisa_model_env.json) 锁定。`reload` 后若 `digest` 变化，`ReloadOutcome.lisa_env_changed = true`，
T04 据此重启 `lisa`（T08 §4.8 重载通知表）。**只改密钥不会改变 `digest`**，所以录入、替换 key 不重启 LISA。

### 4.6 网关 HTTP

#### 4.6.1 路径方案

| 前缀 | 服务商 | 族 |
|---|---|---|
| `/anthropic/…` | `anthropic` | anthropic |
| `/openai/…` | `openai` | openai |
| `/gemini/…` | `gemini` | gemini |
| `/compat/<provider-id>/…` | 该 ID | openai |
| `/compat/_auto/…` | 按请求体 `model` 分发：`@<id>/<m>` → `<id>`，模型改写为 `<m>`；无 `@` → `openai` | openai |

`_auto` 不匹配 `ProviderId` 的正则，不会与服务商 ID 冲突。路径必须是规范的 ASCII：含 `..`、`//`、`\`、`%2f`、`%2e`（不分大小写）或非 ASCII 即 400。
其他任何路径 → 404 `not_found`（00 的通用错误形状）。只监听 `127.0.0.1:7780`（`ensure_loopback_bind`），只说 HTTP/1.1。

**与出网代理共用监听口（T06 §4.9.3，计划，T05-7）**：同一个 `127.0.0.1:7780` 也是 T06 的受控出网代理。监听器先读请求行（上限 8 KiB，超出 400），
调用 T06 的 `egress::route(请求行)`：`CONNECT`（authority-form）与绝对 URI（absolute-form）属于出网代理，连同已经读出的字节交给 T06 的 `EgressProxy::handle`；
origin-form（`/…`）才进入本节的路径方案。为了不让 `andromeda-gateway` 依赖 `andromeda-executor`，网关的服务入口接收一个注入的分派钩子
（`trait Handoff { fn claims(&self, request_line: &[u8]) -> bool; fn handle(&self, stream, already_read: Vec<u8>, slot: ConnectionSlot); }`）。
**`andromedad` 的适配器实现 `Handoff`**：`claims` 调 T06 的 `egress::route`，`handle` 把连接、已读字节和 `ConnectionSlot` 原样传进 `EgressProxy::handle(stream, read, slot)`；
代理拿到隧道租约（`lease()` 成功）之后丢弃 `slot`，名额随之放回（§4.6.3 现状“出网隧道不占网关的连接名额”；T06 §4.9.3“与 T05 监听器的关系”）。
`EgressProxy::handle` 对 `slot` 只要求“丢弃即放回”（泛型 `Slot: Send`），所以 `andromeda-executor` 也不依赖网关。未注入时非 origin-form 一律 400。
代理请求不经网关令牌校验（T06 用自己的 `Proxy-Authorization` 凭据），也不计入模型用量。

#### 4.6.2 网关令牌

- **格式**：`agw_` + 64 个小写十六进制字符（32 字节，生成方式同 `auth.rs`）。固定前缀便于金丝雀测试与日志扫描发现它。
- **持久化**：只存 sha256。`gateway_tokens.json`：`{"schema":1,"tokens":[{"id":"<uuid>","sha256":"<hex>","label":"lisa","issued_at":"…","expires_at":null}]}`，
  原子写。明文令牌只出现在申请方拿到的 `IssuedToken` 与 LISA 进程的环境里。
- **签发与轮换**：

| 时机 | 动作 |
|---|---|
| 监督器每次（重新）拉起 `lisa` 前 | `revoke_label(Lisa)` → `issue_token(Lisa, None, None)`，令牌经派生请求进入 LISA 环境（T06 的派生协议不得记录环境值） |
| 调度器运行 `lisa heartbeat run` | `issue_token(Heartbeat, Some(运行时限), 日程清单的 [budget])`，进程退出即吊销 |
| 紧急停止 | `revoke_all()`；恢复后 LISA 重启拿新令牌 |
| 怀疑泄露 | 操作员 `andromeda services restart lisa` |

  令牌在 LISA 进程的整个生命周期内不变（进程环境无法热更新），轮换的粒度就是 LISA 重启。
- **校验**：取出候选值 → 长度必须 68 且以 `agw_` 开头（否则直接拒绝，泄露长度无害）→ 对 sha256 与每条未过期记录用 `subtle::ConstantTimeEq` 比较。
- **绑定调用方 UID**：每条记录带 `uid`（签发时给定，`lisa` 与 `heartbeat` 两种标签都是 `harness` 账户的 UID）。网关在 G4（T05-7）取得这条 TCP 回环连接的对端 UID
  （Linux 上经 `sock_diag` 按四元组查询），与记录的 `uid` 不同即 401，于是从 LISA 环境或 `/proc/<pid>/environ` 里读到令牌的其他账户（`agent`）也用不了它。
  取不到对端 UID 的平台跳过这一项，姿态报告写明降级。
- 现状（T05-6，[`token.rs`](../../../crates/andromeda-gateway/src/token.rs)）：`TokenStore::open(&FileBackend, now)` 只接受已打开的密钥库，于是令牌文件必然经过同一套
  0700/0600、不跟随符号链接、拒绝特殊文件的检查；原子写也与密钥库相同。随机数来自 `uuid` v4（操作系统 CSPRNG），32 字节里有 244 位随机（版本位与变体位固定），
  直接以十六进制写进会清零的缓冲区。与上面的 JSON 相比，每条记录多两个可选字段：`uid`（见上）与 `budget`（令牌预算，随令牌写进文件；用量只在内存里。T04-4 起 `andromedad` 每次启动都作废全部 LISA 与心跳令牌，
  所以它实际只在一次运行之内有效）。`heartbeat` 令牌必须带 TTL；TTL 大到无法表示时签发返回错误而不是 panic。启动时读回文件会去掉已过期记录并重写；文件不可解析或哈希不合法时
  按空表处理（`TokensLoad::Corrupt`，由 T04 告警），并立即以空表重写。吊销先在内存里生效再写盘：写盘失败时返回错误、内存里仍已吊销；文件里的旧记录在重启后会被读回，
  所以 T04 收到错误要重试，仍失败则写日志与审计（启动 LISA 前的那一次除外，见下），并且不得认为吊销已持久。T04-4 的启动在接受连接之前作废全部令牌，于是没写进盘的吊销也活不过重启。`verify` 读内存快照，签发、吊销写盘时不阻塞它；哈希在载入时解码一次。
- **吊销没写进盘的记录 `token.revoke_failed`**（[`gateway.rs`](../../../crates/andromeda-daemon/src/gateway.rs) 的 `revoke_persisted`）：三次尝试（间隔 0、100、500 ms）都没写进盘时，
  写一次日志，并经网关的审计管道记一条，主体 `kernel`，`data`：
  - `what`：哪一次吊销。`start` 是第 10 步启动时作废全部 LISA 与心跳令牌（`revoke_at_start`）；`lisa` 是 LISA 的令牌（LISA 结束时、停止到来时刚签发的那个、计划关机时）；
    `heartbeat` 是一次日程运行的令牌（运行结束时、停止到来时刚签发的那个）；`all` 是紧急停止作废全部令牌（包括停止期间启动时的再次作废）；
  - `id`：只吊销一个令牌时，它的记录 id（`gateway_tokens.json` 的 `id`）；按标签或全部吊销时没有这个字段；
  - `error`：最后一次尝试的错误，截到 256 字节，截断时加一个“…”（`clip`，所以至多约 259 字节）。

  这条记录与网关的其他审计走同一条管道：它写不进去时，网关同样从此关闭（503 `storage_unavailable`，§4.10）。
  **例外**：启动 LISA 之前作废它上一个令牌（`for_next_start` 的 `revoke_label`）写不进去时，不重试、不记这条：这次启动被拒绝
  （`LisaEnvError`），按启动失败处理（T04 §4.3 第 10 步）。

  含义：吊销在内存里已经生效，下一次启动的 `revoke_at_start` 会再作废每个 LISA 与心跳令牌。记录只排进审计管道、不等待写完，所以吊销不会卡在审计日志上；
  管道在第 10 步作废令牌之前启动，启动时那次失败也会立即写入。没写进审计日志的（`andromedad` 在写完之前崩溃）只剩日志。
  `IssuedToken` 没有 `Serialize`、`Display`（编译期断言），`Debug` 遮蔽，明文只经 `value()` 交给派生请求，随 drop 清零；调用方复制出去的副本（如派生请求的环境）不在此列。

各 SDK 把令牌放在哪里、网关从哪里取：

| 族 | 网关接受的位置 | 依据 |
|---|---|---|
| anthropic | `x-api-key`，或 `authorization: Bearer` | LISA 现状：`X-Api-Key`；`ANTHROPIC_AUTH_TOKEN` 路径用 Bearer |
| openai | `authorization: Bearer` | OpenAI SDK 默认（待核实） |
| gemini | `x-goog-api-key`；查询参数 `key`（取出后从转发 URL 中删除） | LISA 现状注释为头；SDK 是否也用查询参数待核实 |

同一请求里出现两个位置且值不同 → 401。失败的鉴权按来源端口无关地全局限流：每分钟超过 20 次后，每次失败延迟 1 秒再响应。

#### 4.6.3 请求处理管线

```text
LISA ─► accept ─► G1..G13 ─► 上游 ─► 流式回传（G15 抽用量）─► G16 记账与审计
```

| 步 | 内容 | 失败 |
|---|---|---|
| G1 | 连接数 ≤ `max_connections`；请求头 10 秒内读完 | 关闭连接 |
| G2 | 路径解析为（服务商, 族, 后缀） | 404 `not_found` / 422 `provider_unknown` |
| G3 | 紧急停止 | 503 `stopped` |
| G4 | 令牌（§4.6.2） | 401 `principal_unknown` |
| G5 | 方法与后缀在族白名单与 `provider.paths` 内；查询参数在白名单内（§4.6.4） | 404 `not_found`；方法不符 400 |
| G6 | POST 必须 `content-type: application/json`；有 `content-length` 时须 ≤ `request_body_bytes`，按长度申请正文内存配额后读入；分块上传时按上限申请配额、边读边计数 | 400 `bad_request`（`details.reason = "body_too_large"`） |
| G7 | 解析 JSON 顶层对象（**重复键、与网关要读的键只差大小写的键都拒绝**，防止网关与上游取到不同的 `model`）；**能让别的模型作答的字段与工具都拒绝**（`other_models`）；取模型；`_auto` 分发并改写；读 `stream`；`openai` 族检查 `include_usage` | 400 `bad_request` |
| G8 | 服务商存在且启用 | 422 `provider_unknown` |
| G9 | 密钥已录入（`network = local` 且无 `secret` 的跳过） | 422 `secret_missing` |
| G10 | 归属（§4.7） | 403 `forbidden` |
| G11 | 模型准入：`provider.models` ∩（会话请求：T02 `evaluate_model_call`；未归属：路由白名单） | 403 `forbidden` / 429 / 503 |
| G12 | 网关级预算预检（§4.8.3） | 429 `budget_exhausted` |
| G13 | 并发许可（全局、按服务商），排队不超过 `queue_timeout_seconds` | 503 `gateway_busy` |
| G14 | 构造并发送上游请求（§4.6.5、§4.6.6） | 502 `upstream_unavailable` / 504 `upstream_timeout` |
| G15 | 流式回传，旁路抽取用量（§4.8.1） | 中途失败见 §4.9 |
| G16 | 记账（§4.8.4）、审计 `model.request`、释放许可与内存配额 | — |

G9 在 G11 之前是有意的：首次启动既没 key 也没路由时，LISA 用它的默认模型发出的第一条请求得到的是“没有配置 key”，
这比“模型不在白名单”更能指向正确的修复动作（F01）。正文超过 256 KiB 时，G7 的解析放进阻塞线程池，不占用 2 个工作线程。

现状（T05-7，[`proxy/`](../../../crates/andromeda-gateway/src/proxy/mod.rs)）：监听器与 G1–G9 已实现，G10–G16 是 `andromedad` 注入的 `Forward`（T05-8、T05-10 实现），网关本身不连上游。
- 监听器：超过 `max_connections` 的新连接立即关闭；先在 10 秒内读出请求行（上限 8 KiB，按行本身计，与它是否和后续字节一起到达无关，超出回 400），
  注入的 `Handoff` 认领的（`CONNECT`、绝对 URI）连同已读字节与连接名额（`ConnectionSlot`）交给它；其余非 origin-form 回 400；origin-form 交给 hyper（HTTP/1.1，头部同样 10 秒超时），
  已读字节经 `Rewind` 重放。同一连接上之后的请求若不是 origin-form，同样 400。
- G2 与 G5 一起做（`route::parse_target`），在 G3、G4 之前：路由白名单是公开的，而 Gemini 的令牌位置（查询参数 `key`）要先解析查询串。
  非规范路径（`..`、`//`、`\`、`%2f`、`%2e`、`%5c`、非 ASCII、控制字符）→ 400 `bad_request`（`reason = "path"`）；未知前缀与白名单外的路由 → 404；
  路由存在但方法不符、方法不是 GET/POST → 400；`/compat/<id>/` 的服务商不存在 → 422 `provider_unknown`，不是 OpenAI 族 → 404。
  查询参数：白名单外或重复 → 400（`reason = "query"`，上表“查询参数”一列；重复也拒绝，免得网关与上游读到不同的值）；Gemini 的 `key` 取出后不转发。
- G4（`auth`）：按族读令牌位置；同一请求里两个位置的值不同、同一个头出现两次、`authorization` 不是 Bearer → 401。令牌绑定的 UID 与对端 UID 不同 → 401；
  需要检查却查不到对端 UID 也 → 401（失败即拒绝）。对端 UID 在 Linux 上读 `/proc/net/tcp`（客户端那一端的行：本地地址为对端、远端地址为网关，`uid` 列），
  与 `sock_diag` 查的是同一张内核表，但不需要 netlink 代码或 `unsafe`；不支持的平台不注入 `PeerUid`，跳过这一项。全局失败计数每分钟超过 20 次后，每次失败延迟 1 秒再回应。
- G6：POST 的 `content-type` 本体须为 `application/json`（允许 `charset` 等参数）；`content-length` 超限直接 400 `body_too_large`；
  正文内存配额以 KiB 为单位的信号量实现，有长度按长度申请、分块按上限申请，`queue_timeout_seconds` 内申请不到回 503 `gateway_busy`；读入时按上限截断计数。
  配额许可随 `Admitted` 交给转发方，G16 结束时释放。
- G7（`body::prepare`）：顶层按有序的原始成员读取，重复键 → 400（`reason = "duplicate_key"`），`stream_options` 里也查；
  与网关要读的键（`model`、`stream`、`stream_options`、`max_tokens`、`max_completion_tokens`、`n`、`generationConfig`、`messages`、`tools`，及 `stream_options`、`generationConfig`、工具（`type`）、Anthropic 的消息（`content`）与内容块（`type`、`tool`、`tool_changes`、`definition`）里读的键）大小写折叠后相同而拼写不同的键，不论原键在不在都 → 400（`reason = "key_case"`）：
  不分大小写的解析器（如 Go 的 `encoding/json`）会把 `MODEL` 当成 `model`，绕过路由与计价；折叠含 `ſ`（U+017F）与 `K`（U+212A）。网关不读的键不管；
  `model` 须为字符串，`stream` 须为布尔或 null；
  **只有 `model` 可以作答**（v0.2.1 发布后评审）：G11 只准入一个模型、G16 只按一个模型计价，而有些服务商允许请求再点名别的模型。所以不分族、不分大小写，顶层出现下列键且不是 `null` → 400（`reason = "other_models"`）：
  `models`（OpenRouter：`model` 出错时依次改用，按实际作答的模型收费）、`fallbacks`（Anthropic 的服务端回退，OpenRouter 也认）、`plugins`（OpenRouter：自动路由、融合等）、`preset`（OpenRouter：预设可以换模型）。预设的另一种写法，`model` 里带 `@preset/`（`openai/gpt-5@preset/x`，会命中 `openai/*` 这样的白名单条目），同样拒绝，写进路由也不行（编译时给 `preset_refused` 警告）。
  由服务商运行、会调用另一个模型的工具同样拒绝（也是 `other_models`）。OpenAI 族的对话接口只有几种工具，所以只放行认识的 `type`：`function`、`custom`、`builtin_function`（Moonshot）与 `web_search*`，其余拒绝；
  OpenRouter 自己运行的工具（`openrouter:advisor` 等）还有不带前缀的写法，列不全。Anthropic 族每个工具版本换一个 `type`，所以反过来，拒绝以 `advisor`（模型写在工具定义里）、`openrouter:`、`fusion`、`subagent`、`image_generation` 开头的。没有 `type` 的是调用方自己的工具，放行。
  Anthropic 的对话里追加的工具定义（beta `inline-tools`：`messages[].content[]` 里的 `tool.definition`，以及 `compaction` 块的 `tool_changes[]` 里的）也查。
  读不准时 → 400（`reason = "tools"`）：`tools` 不是列表，工具不是对象，`type` 不是字符串，或者工具、消息、内容块、块里的 `tool` 有重复键。Gemini 没有这类工具，不查 `tools`。
  代价：OpenRouter 的预设、`plugins` 与 `openrouter:*` 工具整类不可用，包括只做网页搜索或解析文件的；OpenAI 兼容的服务商自己定义的其他工具类型，要先加进这张表才能用；备用模型用路由的 `[fallback]`（§4.5），每次改用都经过准入与计价。
  **没有覆盖的**：服务商自己运行、不换模型但另外收费的工具与选项（Anthropic `web_search_*` 与 `speed: "fast"`、OpenAI `web_search_options`、Moonshot `builtin_function` 等）照常放行，它们的费用不在价格表里，用量因此偏低；
  服务商以后新增的同类字段要靠更新这张表。`model` 自己写成路由器（`openrouter/auto`）时由白名单决定：命中它的条目（含 `*` 与 `openrouter/*`）就是允许了它。
  `_auto`：`@<id>/<m>` 发往 `<id>`、模型改为 `<m>`，没有 `@` 发往 `openai`，只能到 OpenAI 族服务商；改写只替换 `model` 的值，其余成员的字节与顺序不变，模型不变时正文原样。
  OpenAI 族流式请求在 `require_stream_usage` 的服务商上须带 `stream_options.include_usage: true`（`reason = "include_usage"`）。GET 不得带正文。
  T05-9 起 G7 还读出输出上限与回答数（`Prepared.limits`），读不出时 400（`reason = "output_limit"`，§4.8.1 现状）。
- G9：服务商声明了 `secret` 而密钥库里没有 → 422 `secret_missing`，消息里给出 `andromeda keys add <服务商>`。
- 网关自己的拒绝：路径前缀认出族之后用该族的错误形状（T05-11，§4.9 现状），认不出族的用 00 的通用形状（`{"error","message","details":{"reason"}}`）。
- T05-7 评审后：
  - **G8 查启用**：服务商存在但 `enabled = false` 一律 422 `provider_unknown`（固定前缀、`/compat/<id>`、`_auto` 三处），即使 key 仍在库里；内置 `local` 默认关闭且没有 key，也因此到不了转发器。
  - **令牌不出 G4**：认证通过后立即删掉 `authorization`、`x-api-key`、`x-goog-api-key` 与 Gemini 的 `key`，转发器与之后的任何日志都拿不到令牌；`Admitted`、`Target` 的 `Debug`
    手写，只印头名与正文长度，`query_key` 印为 `<redacted>`。
  - **UID 绑定不开放失败**：检查对端 UID 的平台上，记录里没有 `uid` 的令牌也 401。所有令牌失败（未知、过期、别的账户、查不到对端）用同一句话，不泄露令牌是否有效。
    对端 UID 每条连接在接受后查一次（阻塞线程池里），不在每个请求上读 `/proc`；IPv4 读 `/proc/net/tcp`，IPv6 读 `/proc/net/tcp6`，所以 `[::1]:7780` 也能用。
    监听 IPv4 映射地址（`[::ffff:127.0.0.1]`，部署配置接受）时，IPv4 客户端的套接字是 IPv4 的，先按规范化后的 IPv4 地址读 `tcp`，找不到再读 `tcp6`；`serve` 的回环检查同样先规范化。
    被禁用的服务商与未注册的给出完全相同的回答（G8 在 G4 之前，区别会把配置泄露给没有令牌的调用方）。
    `GatewayParts.peer` 为 `None` 时用平台自己的查法（Linux 为 procfs），没有查法的平台不绑定。
  - **正文配额按实际占用**：长度已知（hyper 的 `size_hint`，GET 为 0）按长度申请，分块按上限申请、读完后缩到实际字节数；整个正文须在 60 秒内收完（`reason = "body_timeout"`）。
    非 identity 的 `content-encoding` 与重复的 `content-type` 一律 400。
  - **出网隧道不占网关的连接名额**：名额在接受连接时取；请求行判定为出网代理的请求后，名额随连接以 `ConnectionSlot` 交给 `Handoff::handle`，
    代理在自己计数之后（读完请求头、核对凭据、拿到隧道租约）释放它，此后隧道的数量由 T06 按凭据限制，一次并行的 `npm install` 占不满 `max_connections`。
    没走到那一步的连接（只有一行 `CONNECT`、请求头停住）一直占着名额直到结束，否则任何本地进程都能开出不受两边限制的连接（T05-7 复审）。
    分工同 §4.6.1：`andromedad` 的适配器实现 `Handoff`，把 `ConnectionSlot` 原样传进 T06 的 `EgressProxy::handle(stream, read, slot)`，代理拿到隧道租约之后丢弃它（#158）。
  - **网关自己的源站以绝对形式到达时归网关**（T11 §9 第 13 条，协调方 2026-12-13，[`proxy/own_origin.rs`](../../../crates/andromeda-gateway/src/proxy/own_origin.rs)）：
    LISA 设了 `HTTPS_PROXY` 后，它的启动代码装上全局的 undici `ProxyAgent`，**不理会 `NO_PROXY`**（`src/proxy-bootstrap.ts`，`cli/pair.ts:95-98` 自己也这么写），
    所以它对网关的模型请求以绝对形式（`POST http://127.0.0.1:7780/…`）、带着出网凭据的 `Proxy-Authorization` 到达这个监听口。
    请求行的目标是 `http` 且主机与端口正好是本监听口（`<绑定地址>:<端口>` 或 `localhost:<端口>`，端口须写明，不带用户信息）时，按 RFC 9112 §3.2.2 当作普通的网关请求：
    目标化为 origin 形式，丢掉 `Proxy-Authorization`，不问凭据表，照常由网关令牌认证；不经任何转发代码。同一连接上 hyper 解析的后续请求也一样（`admit`）。
    `CONNECT` 到任何回环或未指定地址（含本监听口、`localhost`），以及绝对形式指向别的回环端口、`localhost` 的别的端口或未绑定的 `[::1]`，一律在这里 403，不交给代理，什么都绕不回本机的服务。
    其余照旧：别的绝对 URI 与 `CONNECT` 归出网代理。测试：`own_origin` 的单元测试；`tests/proxy.rs` 的 `lisas_proxied_model_call_is_the_gateways`（发 [`lisa-proxy-call.json`](../../../integrations/lisa/conformance/upgrade/lisa-proxy-call.json) 的请求行，
    升级检查用 LISA 016c44cf 的 `configureProxyFromEnv` 与 `proxyAwareFetch` 核对这一行）与 `loopback_destinations_never_reach_the_proxy`；把本源站交给代理的变异会失败。
    上游修好之前一直需要（LISA 的启动代码遵守 `NO_PROXY`，上游 L12 为 [LISA #571](https://github.com/oratis/LISA/issues/571)，底稿见 [addenda.md](../../../integrations/lisa/upstream/addenda.md)）。
  - **监听地址**：`Gateway::serve` 自己再查一次，不是回环地址就返回错误。
  - **头部时限**：请求行 10 秒，其余头部由 hyper 再计 10 秒，所以最坏约 20 秒（G1 表里的 10 秒指每一段）。
  - **审计归 T05-10**：§4.10 的两项——未认证请求每 60 秒聚合一条 `unauthenticated` 记录，以及在 G6–G9 被拒、到不了转发器的已认证请求的 `model.request`——由 T05-10 实现：
    它给 `GatewayParts` 加一个审计接收端，监听器在拒绝处调用；本模块现在不写审计。
- 测试：`proxy::route`、`proxy::body`、`proxy::auth`、`proxy::handoff` 的单元测试，以及 [`tests/proxy.rs`](../../../crates/andromeda-gateway/tests/proxy.rs) 在真实回环监听上的端到端测试
  （令牌与对端 UID、紧急停止、缺 key、正文上限与分块、`_auto` 改写、出网代理的交接与长连接上的绝对 URI）。

#### 4.6.4 各族的校验

路径相对网关前缀。`{model}` 只允许 `[A-Za-z0-9._-]`，长度 ≤ 128。

| 族 | 允许的方法与路径 | 模型取自 | 流式 | 查询参数 |
|---|---|---|---|---|
| anthropic | `POST /v1/messages`、`POST /v1/messages/count_tokens`、`GET /v1/models`、`GET /v1/models/{model}` | 正文 `model` | 正文 `stream` | 仅 `beta=true`（beta 接口的形式待核实） |
| openai | `POST /chat/completions`、`GET /models`、`GET /models/{model}` | 正文 `model` | 正文 `stream`；为真且 `require_stream_usage` 时 `stream_options.include_usage` 必须为 `true` | 无 |
| gemini | `POST /v1beta/models/{model}:generateContent`、`:streamGenerateContent`、`:countTokens`；`GET /v1beta/models`、`GET /v1beta/models/{model}` | 路径 `{model}` | 方法名为 `streamGenerateContent` | 仅 `alt=sse`；`key` 取出后删除 |

`count_tokens`、`countTokens` 与 `GET` 列表类请求是**辅助请求**：走完 G1–G11 与审计，但不计入 `requests` 与 token 预算。
上游 API 的其余一切（文件、批处理、微调、管理接口）都不可达：key 只能被用来调模型。

`_auto` 的改写：顶层解析为 `Vec<(String, Box<RawValue>)>`，只替换 `model` 的值后按原顺序重新序列化，其余值的字节原样保留。

#### 4.6.5 头改写

| 方向 | 规则 |
|---|---|
| 请求：转发 | 白名单：`content-type`、`accept`、`user-agent`、`anthropic-version`、`anthropic-beta`、`x-stainless-*`、`x-goog-api-client` |
| 请求：删除 | 其余全部，特别是 `authorization`、`x-api-key`、`x-goog-api-key`、`cookie`、`x-andromeda-*`、`forwarded`、`x-forwarded-*`、`via`、`expect`、`openai-organization`、`openai-project` |
| 请求：设置 | `host` = `base_url` 的主机；`accept-encoding: identity`（便于抽用量）；`content-length` 重算；按 `auth` 模板注入真实凭据；`extra_headers` |
| 响应：删除 | 逐跳头、`set-cookie`、`alt-svc`、`strict-transport-security`、`location` |
| 响应：设置 | `x-andromeda-request-id: <uuid>` |

上游 3xx 一律转成 502 `upstream_unavailable`（`details.reason = "upstream_redirect"`），不跟随、不透传 `Location`：
否则 LISA 的 fetch 可能带着 `x-api-key`（令牌）跟随到别处。上游 401/403 保留状态码，响应体替换为网关生成的
`upstream_auth_failed` 错误（§4.9），防止服务商在错误信息里回显部分 key；其余非 2xx 响应体（≤ 64 KiB 部分）先用 `SecretStore::scan` 检查，命中即替换。

#### 4.6.6 上游连接、TLS 与 SSRF

- **客户端**：`hyper-util` 连接池，HTTP/1.1，每主机最多 4 个空闲连接，空闲 90 秒关闭。不使用 HTTP 代理（§9）。
- **TLS**：`rustls`（协议栈纯 Rust，密码学后端 `ring`），TLS 1.2/1.3，SNI 为主机名，ALPN `http/1.1`，证书校验恒开，没有“跳过校验”的开关。
  信任根用 `rustls-native-certs` 在启动时读系统根；部署配置 `ca_bundle` 可指定另一个 PEM 文件（测试用的模拟上游、企业根）。读不到任何根时网关照常启动，
  对 `public` 服务商一律返回 502（`details.reason = "no_ca_roots"`），`doctor` 报失败。
- **主机固定**：上游 URL = `base_url` + 后缀，后缀已过白名单；主机、端口、协议只来自注册表，请求里的任何内容都改不了它们。
- **地址过滤**（自定义解析器包住 `GaiResolver`，过滤后的地址才用于连接，所以 DNS 重绑定也被拦住）：

| `network` | 允许 | 拒绝 |
|---|---|---|
| `public` | 公网单播 | 回环、RFC 1918、链路本地（`169.254/16`、`fe80::/10`）、ULA `fc00::/7`、CGNAT `100.64/10`、`0/8`、组播、广播、文档与基准测试段、以及上述地址的 IPv4 映射 IPv6 形式 |
| `local` | 回环、RFC 1918、ULA | `169.254.169.254` 等云元数据地址；端口 7780、5757、7777、5900（与 T02 内置 `local_control_surfaces` 一致） |

- **超时**（部署配置可调）：连接含 TLS 握手 10 秒；首字节 300 秒；流式相邻两次数据间隔 120 秒；总时长 1800 秒（`limits.total_timeout_seconds` 可单独收紧）。
- **出网放行**：内核级出网控制（T06）需允许 `andromeda` 账户访问公网 TCP 443；主机级的约束由本节在代码里施加。

#### 4.6.7 流式透传

响应体是对上游帧的直通流：每帧先交给 `UsageTap::observe(&[u8])`（§4.8.1），再立即写给 LISA，不聚合、不重排。
背压沿用 hyper 的自然背压，网关在途只保留一帧。LISA 断开 → 上游连接随之丢弃，按已观察到的用量记账，`outcome = client_aborted`。

现状（T05-8，[`upstream/`](../../../crates/andromeda-gateway/src/upstream/mod.rs)）：`Upstream` 实现 G14、G15。
T05-10 起，监听器的 `Forward` 是包在它外面的 `meter::Metering`（G10–G13、G16，§4.8.4 现状），经 `TappedForward::forward_tapped` 交给它一个自己的用量旁路；
不经计量直接把 `Upstream` 当 `Forward` 用的只有测试。
- **信任根**：部署配置给了 `ca_bundle` 就只读它；否则按顺序读平台 PEM 文件 `/etc/ssl/certs/ca-certificates.crt`（Debian/Ubuntu）、`/etc/pki/tls/certs/ca-bundle.crt`、
  `/etc/ssl/cert.pem`、`/usr/local/share/certs/ca-root-nss.crt`，取第一个能读出证书的。`rustls-native-certs` 在 Linux 与 FreeBSD 上读的就是这些文件，所以不引入它与它的平台依赖。
  读不到时网关照常启动，`https` 服务商回 502（`reason = "no_ca_roots"`），`Roots.problem` 给 `doctor`。TLS 1.2/1.3、`ring`、ALPN `http/1.1`、SNI 为注册表里的主机名；
  `ring` 的提供者显式指定，不取进程默认值（rustls 0.23.48 因 ring 没有后量子密钥交换而把 `ring::default_provider` 标为弃用，`aws-lc-rs` 有意不用）。
- **地址**：主机、端口、协议只来自注册表；名字经解析器（生产为系统 `getaddrinfo`，测试可注入）解析后，按类别过滤每个地址，只连接留下的地址：`public` 只留公网单播，
  `local` 只留回环、RFC 1918、ULA，并去掉元数据地址与本地控制端口。全部被滤掉 → 502（`reason = "address_not_allowed"`）；解析失败 → 502（`reason = "dns"`）；
  每个地址都连不上（含 TLS 失败、证书不受信任）→ 502（`reason = "connect_failed"`）。连接含握手受 `connect_timeout_seconds` 限制，逐个地址尝试；
  解析名字算在第一个地址的时限里，解析不出来（也不报错）的解析器因此在同一时限回 502（`reason = "dns"`），不会拖到首字节时限。
- **连接池**：按（协议, 主机, 端口, 类别）各至多 4 条空闲连接，空闲 90 秒丢弃；响应体读完后连接才回池，中途放弃的连接关闭。池里的连接已经断开、而请求**还没写出**
  （hyper 的 `try_send_request` 把请求交还）时换一条新连接重发一次；请求可能已写出时从不重发。
- **头**（T05-8 评审后补充：上游 `connection` 头点名的头也删；值里出现已存密钥的响应头整条删掉）：按 §4.6.5 的白名单转发；`host` 设为注册表里的主机（非默认端口时带端口）；`accept-encoding: identity`；`extra_headers`；按 `auth` 模板注入真实凭据，
  模板拼出的值必须全是可见 ASCII（否则 502 `reason = "bad_header"`，不会出现 CR/LF 注入），头值标为敏感。响应删去逐跳头、`set-cookie`、`alt-svc`、`strict-transport-security`、`location`，
  并加 `x-andromeda-request-id`。
- **状态码**：3xx → 502（`reason = "upstream_redirect"`），不跟随、不透传；401/403 保留状态码，正文换成网关的 `upstream_auth_failed`（提示 `andromeda keys test <p>`）；
  其余非 2xx 只读前 64 KiB（更长的截断，不丢弃；读取同样受帧间与总时限约束，超时为 504），其中出现任何已存密钥值（8 字节以上）、或正文被压缩（`content-encoding`
  不是 identity，无法检查）就换成网关的 `upstream_error`，否则原样转回。
- **启用检查的第二道**：转发器自己再查一次 `enabled`，被禁用的服务商即使绕过了 G8，key 也不会发出。
- **超时**：首字节按 `first_byte_timeout_seconds` 计（504 `upstream_timeout`）；之后相邻两帧间隔按 `idle_timeout_seconds`，整个响应按 `total_timeout_seconds`
  （服务商 `limits.total_timeout_seconds` 只能更紧）。帧间或总时长超时时流以错误结束，客户端看到被截断的响应。
- **用量旁路**：每帧先交给 `Tap::observe`；收到响应头时 `Tap::status`；每个请求恰好一次 `Tap::finish(Outcome)`，任何路径都不例外：
  `Complete`（上游的整个回答已转回，不论状态码；长度已知的正文在最后一帧时就算完成，因为 hyper 不会再来取）、`NotSent`（发出之前被拒、连不上，或者解析、TCP、TLS 期间就结束）、
  `ClientAborted`（请求可能已发出后客户端离开）、`UpstreamError`、`TimedOut`。T05-9 提供抽取用量的 `Tap`；工厂只拿到 `TapRequest`（服务商、路由、模型、是否流式、令牌记录，
  T05-9 起还有估算要用的 `RequestFacts`，§4.8.1 现状），拿不到请求头与正文。请求正文从 `Admitted` 里移出（不复制），内存配额在请求写出后（拿到响应头时）归还。
- **什么时候算可能已发出**：请求交给一条连接的那一刻起（`Client::send` 的 `written`），新连接在握手完成之后，池里的空闲连接立即算；空闲连接把没写出的请求交还时又退回“没发出”。
  在那之前客户端离开、急停（503 `stopped`）或首字节超时（504）都按 `NotSent` 结束，不计费；之后分别是 `ClientAborted`、`Stopped`、`TimedOut`，没有用量时按估算计费。
- **已知局限**：帧间与总时限都只在 hyper 取下一帧时检查，也就是客户端在读的时候；客户端停止读取（不断开）时，上游连接可能一直开着，直到客户端断开。
- T05-8 复审后：请求可能已经写出、却没等到响应头就断了的失败是 `UpstreamError`（502 `reason = "upstream_reset"`，服务商可能已经计费），只有发出之前的失败才是 `NotSent`；
  空正文的 2xx（204、`content-length: 0`）在 hyper 来取之前就已结束，记 `Complete`；错误正文读取时上游出错记 `UpstreamError`。
  错误正文多读“最长的已存 key 减一”字节，整段扫描之后才截到 64 KiB，所以跨在截断处的 key 连开头也不会转出。
- 测试：[`tests/upstream.rs`](../../../crates/andromeda-gateway/tests/upstream.rs) 经真实监听器与 TLS 打到模拟上游（`tests/mock-upstream`），由模拟上游核对收到的是注入的 key、
  没有网关令牌与客户端凭据；另有重定向与 401/403、公网类别解析到回环被拒、没有信任根与证书不受信任、首字节超时、流中途停止被切断、连接复用、用量旁路的用例；
  评审后补充：每条路径恰好一次 `finish`（非流式、重定向、401、超时、客户端中途离开、发出前被拒）、回显 key 的 500 被替换、超长错误正文截断到 64 KiB、
  Gemini 的 `?key=` 不到上游、转发器拒绝被禁用的服务商；
  `upstream::resolve`、`upstream::headers` 与密钥扫描各有单元测试。

### 4.7 会话归属

网关需要知道一个请求属于哪个会话，才能用该会话的信封做准入、记到会话预算上。LISA 的模型 SDK 调用里没有任何会话信息（§3），
一个 LISA 进程同时承载交互、子代理与后台调用，而进程环境里只有一个令牌。所以：

| 模式 | 机制 | 条件 |
|---|---|---|
| A 声明式 | LISA 在每个模型请求上带 `X-Andromeda-Session: <SessionId>`（可选 `X-Andromeda-Purpose: <ModelPurpose>`）。网关经 `SessionLookup` 取该会话的信封、污点与用量，调 T02 `evaluate_model_call` | 需要 LISA 上游改动（建议编为 L8，见 §10；规格归 T11） |
| B 未归属 | 无头的请求记为 `Unattributed { label }`：模型白名单取路由导出的允许表（与 T02 `@models` 同源：路由 ∪ `fallback` ∪ `allow`）；预算看日、月、未归属每日，心跳令牌的请求另看 `heartbeat` 来源日与令牌预算（F05） | 现在即可用 |

```rust
pub enum Attribution { Session { session: SessionId, origin: Option<String>, grants: Vec<CapabilityId> }, Unattributed { label: TokenLabel } }
/// 点名会话的令牌（#216 评审后）：andromedad 据此拒绝这个令牌无权点名的会话。
pub struct NamedBy { pub label: TokenLabel, pub token: Uuid }
pub trait SessionLookup: Send + Sync {
    /// T02 对该会话这次模型调用的判决。会话不存在、已关闭、不属于 harness 或 `by` 无权点名 → Refused；
    /// andromedad 答不出（存储不可用）→ Unavailable。信封姿态摘要过期时由 T03 先重签再判决。
    fn model_call(&self, session: SessionId, by: NamedBy, provider: &ProviderId, model: Option<&str>,
                  purpose: Option<ModelPurpose>, now: DateTime<Utc>) -> Result<SessionVerdict, LookupError>;
}
pub enum SessionVerdict { Allow { origin: Option<String>, grants: Vec<CapabilityId> },
                          Deny { code: String, message: String, details: Option<Map<String, Value>> } }
pub enum LookupError { Refused(String), Unavailable(String) }
```

规则：头存在但会话无效 → 403 `forbidden`（`details.reason = "session_invalid"`），**不回退到 B**，否则一个写错的头就能绕过会话预算。
部署配置 `require_session = true`（L8 落地后打开）时无头请求 → 403 `forbidden`（`session_required`）。来自心跳令牌的请求在 B 模式下按来源 `heartbeat` 计入来源日预算。

**局限，必须如实写进文档与 `doctor`**：

1. A 模式的会话号是 harness 的**声明**，与 `CallRequest` 一样不是事实（T01 §4.8）：同一个 LISA 进程可以把请求挂到另一个会话上。它让会话级计量与准入在 LISA 守约时成立；
   硬上限始终是日、月预算，它们不依赖归属。
2. B 模式下 T02 模板里的会话级 `requests`、`tokens_in`、`tokens_out` **对模型请求不生效**，`usage --by session` 没有模型用量；`/v2/usage` 的 `attribution` 字段如实报告当前模式。
3. 不做“最近活跃会话”之类的猜测：猜错比不归属更糟，会把后台调用记到交互会话上并提前耗尽它。

**现状（T05-16，只有网关一侧；工作项未完成）**：`Metering::with_sessions(Arc<dyn SessionLookup>)` 打开 A 模式。LISA 一侧发送这个头要等 L8。
**`andromedad` 一侧的适配器还没有写**，所以 A 模式实际还开不起来；按 #201 的约定，T05-16 在下列各项完成前保持未完成（#216 评审后写明）：

| 剩余工作 | 验收 |
|---|---|
| `andromedad` 实现 `SessionLookup`：取会话（T03），已关闭或过期 → `Refused`；按信封、污点、会话与授权用量调 T02 `evaluate_model_call`；读不到污点或用量时失败即关闭（`Unavailable`，503） | 对抗测试：已关闭、已过期、被污染、授权用尽的会话各自被拒；存储不可用时 503，绝不放行 |
| 令牌与会话的绑定：`NamedBy` 的 `label`、`token` 与会话的创建者核对（心跳令牌只能点名它那次运行的会话） | 对抗测试：别的令牌点名同一会话被拒 |
| 启动序列用 `with_sessions` 接上适配器；查询不阻塞运行时（内存查询，或 `spawn_blocking`） | 端到端：带头的请求按会话计费 |
| `/v2/usage` 让 harness 用 `by=session` 看自己的会话（§4.11.4 的“随 T05-16 到来”） | harness 只看到自己会话的行 |
| 会话预算计在途数（T03 的先预留后结算；Q14(b) 子会话的并发不能超出配额） | 并发请求不超出会话的 `requests` 上限 |

与上文的出入：

- **接口**：`SessionLookup::model_call(session, by, provider, model, purpose, now) -> Result<SessionVerdict, LookupError>`，直接返回 T02 的判决（`Allow { origin, grants }` 或 `Deny { code, message, details }`），不返回旧设计里的上下文结构。
  `evaluate_model_call` 还要规则集、姿态、隔离与代理事实，这些都在 `andromedad` 手里，所以由 `andromedad` 的适配器调用 T02；网关不依赖 `andromeda-policy`。
  `by`（`NamedBy`：令牌的 label 与 id）让适配器拒绝令牌无权点名的会话（#216 评审后）。`LookupError::Unavailable` 回 503 `storage_unavailable`（`reason = "session_lookup"`），不当作会话无效。
- **心跳令牌**（#216 评审后）：带自己来源的令牌（心跳）只能点名同一来源的会话，判决的来源不同或没有时 403 `session_invalid`，所以 `heartbeat` 来源日预算总是适用（对抗测试 `a_heartbeat_token_keeps_its_origin_whatever_session_it_names`）。
- **G10**：
  - 没有头时，`require_session = true` 回 403 `session_required`，否则走 B 模式。
  - 头读不出会话号、会话不存在或已关闭，或网关没有 `SessionLookup`，一律 403 `session_invalid`，绝不回退到 B（对抗测试 `a_wrong_session_header_is_refused_never_dropped`）。
  - `X-Andromeda-Purpose` 读不出为 400（`reason = "purpose"`）。
- **G11**：
  - 先查服务商自己的白名单，不在其中回 403 `model_not_allowed`，不去问 T02；再问 T02，路由白名单不参与。
  - T02 的 `budget_exhausted` 成为 429，其余原因码为 403；原因码进 `details.reason`，T02 给的 `details` 原样带上。
  - 会话与授权预算的 `budget.exceeded` 同样只写第一次，记录带会话号；去重键含会话号，T02 不带 `details` 的用尽也是每个会话各写一次（#216 评审后，`each_sessions_used_up_budget_is_audited`）。
- **预算**：日、月预算照常，来源日预算按会话的来源；未归属日预算不适用。
  会话自己的预算由 T02 按会话已用量判定，不计在途数（T03 的“先预留、后结算”还没接），所以并发请求可能让会话预算超出，连 `requests` 也不精确；Q14(b) 的子会话可以靠并发超出配额。这是上表的剩余工作。
- **记录**：
  - 账本记录的 `attribution` 为 `Session { session, origin, grants }`，`origin` 为会话的来源；
  - 审计 `model.request` 带 `attribution: "session"`、`session` 与 `purpose`，`AuditEntry.session` 给 T03 的 `AuditEvent.session`；
  - 只有 `andromedad` 认过的会话（允许，或 T02 给了判决的拒绝）才写进 `AuditEntry.session` 与 `attribution: "session"`；`session_invalid` 等之前的拒绝只在 `data.claimed_session` 里记下头的原文，
    任何令牌都不能往别人会话的记录里写被拒事件（#216 评审后，`only_a_confirmed_session_is_audited_as_one`）。
    认过的会话之后又被网关自己拒绝（G12 的日、月、来源预算或 `unpriced_model`，G13 的 `gateway_busy`）或客户端在排队时离开，记录仍归这个会话，`budget.exceeded` 也带它（#216 复审后）。`purpose` 只记 T02 认得的名字。
  - `/v2/usage` 的 `attribution` 按当前模式给出：有 `SessionLookup` 时为 `session`，否则 `unattributed`（局限第 2 条）。
- **探测**（T05-12）不属于任何会话，不受 `require_session` 约束。

### 4.8 计量与预算

#### 4.8.1 用量抽取

字段名是 LISA 代码读取的字段（LISA 现状）；服务商 API 本身的字段与语义**待核实**，由契约测试锁定。

| 族 | 流式 | 非流式 | 归一化 |
|---|---|---|---|
| anthropic | `event: message_start` 的 `message.usage.{input_tokens, cache_read_input_tokens, cache_creation_input_tokens}`；`event: message_delta` 的 `usage.output_tokens`，取最后一次（按累计值处理，待核实） | `usage` 同名字段 | `input` = `input_tokens`；`cache_read`；`cache_write` = `cache_creation_input_tokens`；`output` = `output_tokens` |
| openai | 最后一个带非空 `usage` 的 chunk：`prompt_tokens`、`completion_tokens`、`prompt_tokens_details.cached_tokens` | `usage` | `cache_read` = min(cached, prompt)；`input` = prompt − cache_read；`output` = completion（同 LISA `usage.ts`） |
| gemini | 各 chunk 的 `usageMetadata`，取最后一个：`promptTokenCount`、`candidatesTokenCount`、`thoughtsTokenCount`、`cachedContentTokenCount` | `usageMetadata` | `cache_read` = cached；`input` = prompt − cached；`output` = candidates + thoughts（同 LISA `gemini.ts`） |

`UsageTap` 是增量 SSE 解析器：按行切分，单个事件缓冲上限 1 MiB，超过即跳过该事件（照常转发）；只对可能含用量的事件做 JSON 解析
（anthropic 看 `event:` 行；openai、gemini 先用 `memchr` 找 `"usage"` / `usageMetadata`）。非流式响应在转发的同时累积至多 16 MiB 供解析。

**抽不到用量时**（上游没给、解析失败、超出缓冲、中途断开且没有用量事件）按保守估计记账，`source = "estimated"`：
`tokens_in` = ⌈请求正文字节 / 3⌉（与 LISA 估算口径一致，LISA `docs/PROVIDERS.md`），`tokens_out` = 请求里的 `max_tokens` / `max_completion_tokens` /
`maxOutputTokens`，都没有则取 4096。

映射到 T01 `Usage`：`requests = 1`（辅助请求为 0）；`tokens_in = input + cache_read + cache_write`；`tokens_out = output`；
`cost_usd_micros` 仅在 `pricing.enabled` 且有价格行时计算：⌈Σ 各类 token × 对应费率 / 1 000 000⌉（u128 运算）。其余维度为 0。明细（四类 token 与 `source`）另存。

**现状（T05-9）**：`andromeda-gateway` 的 `usage` 模块。`UsageTap` 实现 T05-8 的 `Tap`，由 `UsageTap::for_request(&TapRequest, &Pricing, sink)` 创建。
转发器在 G14 之前把 `RequestFacts` 放进 `TapRequest.facts`：族、是否辅助请求、发出的正文字节数，以及 G7 读出的输出上限与回答数。
响应结束时（无论怎样结束）它把一个 `Metered { usage, tokens, source, outcome, status }` 交给 `sink`，恰好一次；T05-10 再把它写进账本与审计。
`Extractor` 是解析器本身。与上文的出入：

- **形状**：流式还是整体，看响应正文第一个非空白字节：`{` 或 `[` 是整体 JSON，否则按 SSE 读。所以 Gemini 不带 `alt=sse` 的 `streamGenerateContent`（一个 JSON 数组）按整体读，取最后一个带 `usageMetadata` 的元素，`source = Body`。
- **内存与 CPU（#196 复审）**：
  - 每行、每个事件最多保留 32 KiB（不是 1 MiB），超出即跳过该事件，照常转发。
  - 整体响应不缓存：一个只跟踪嵌套层次的扫描器只保留顶层（数组则为每个元素的顶层）`usage` / `usageMetadata` 的值，最多 32 KiB，最后只解析这一小段。
    所以每路响应的解析内存约 64 KiB，与正文大小无关，不再有 16 MiB 的缓冲与整体解析。
    正文里嵌套的 `usage`（工具参数里的、文本里的）不会被当成用量（对抗测试 `whole_bodies_count_only_their_top_level_usage`）。
    正文没有完整结束，或结束后还有别的内容时，按估算。
  - 请求一侧的输出上限由 G7 从它已经拆好的顶层成员里读（大正文本来就在阻塞池里），不再整体解析一遍正文。
  - 找 `"usage"` / `usageMetadata` 用普通字节搜索，没有引入 `memchr`。
- **计数必须读得出（#196 复审）**：计数是 ≥ 0 的整数（`64000.0` 这样的整数浮点也算；超出 `u64` 的取 `u64::MAX`）；`null` 与缺失都算“没给”。
  负数、小数、字符串等读不出的值让整份用量作废，按估算记，绝不当 0（对抗测试 `unreadable_counts_are_never_zero`）。
  Anthropic 的 `input_tokens` 与 `output_tokens`、OpenAI 的 `prompt_tokens` 与 `completion_tokens` 必须给出；Gemini 省略为 0 的字段，缺失按 0。
  Gemini 的 `toolUsePromptTokenCount` 计入输入（上表没有它）。Anthropic 的 `message_delta` 若带输入侧计数也照读，`null` 不覆盖 `message_start` 的值。
- **流在最终用量之前断开时**（客户端挂断、上游出错、超时），已读到的计数只是一部分。只有读到收尾事件，用量才算完整：
  - Anthropic：给出 `output_tokens` 的 `message_delta`，并且之前的 `message_start` 给出了 `input_tokens`；
  - OpenAI：带 `usage` 的 chunk，并且其中每个 choice 都有 `finish_reason`（`choices` 为空也算）。所以每块都带累计用量的服务商（vLLM 的 `continuous_usage_stats`），只有最后一块才算完整；
  - Gemini：要求的每个回答（按 `index`）都出现过 `finishReason`，之后再来的用量块照样采纳。

  不完整时，输入侧按服务商报的数记（一个都没报则用估算），输出取 max(已报, 估算)，`source = "estimated"`（对抗测试 `a_stream_cut_before_its_final_usage_pays_the_estimated_output`、`a_stream_is_final_only_when_every_answer_is`）。
  估算对输出是不是上界，取决于请求有没有写输出上限，界限见 §4.8.3。
- **估算的输出上限（#196 复审）**：
  - OpenAI 取 `max_completion_tokens` 与 `max_tokens` 中较大的一个，因为兼容服务商可能只认其中一个；
  - 乘以请求要的回答数：OpenAI 的 `n`、Gemini 的 `generationConfig.candidateCount`，缺省或 0 按 1 算；
  - Gemini 的字段两种拼法都读（`generationConfig.maxOutputTokens` 与 `generation_config.max_output_tokens`，`candidateCount` 与 `candidate_count`），因为 Google 的 JSON 解析两种都收；同一字段两种拼法都给了时拒绝，免得网关与上游各取一个；
  - 上限写成负数、小数、字符串，或 `generationConfig` 不是对象、有重复键时，G7 以 400 `bad_request`（`reason = "output_limit"`）拒绝，不让请求换个写法就落到默认的 4096。
- **上游返回错误状态（≥ 300）**时记 `requests = 1`、token 为 0，`source = "error_status"`，不按“抽不到用量”去估算。
  错误响应不会生成输出；如果按估算记，一个 429 就要扣掉 `max_tokens` 那么多，SDK 重试还会翻倍。这与 §4.8.3“发出后失败的请求记 `requests = 1` 与已知 token”一致。
  200 的流里，第一个事件就是错误时（Anthropic 的 `event: error`，如 `overloaded_error`；OpenAI、Gemini 的 `{"error":…}`），同样处理，`source = "error_event"`。
  在别的事件之后才出错的（vLLM、OpenRouter 会在输出了内容之后发 `{"error":…}`），按上面“断开”处理，按估算记，不是 0（#196 复审）。
- 什么都没发出（`Outcome::NotSent`，例如 G14 之前密钥被删）时 `source = "not_sent"`，`Metered::chargeable()` 为 false，账本不记。
- 辅助请求的 `usage` 全为 0（明细照样读出）。估算的用量同样按价格行计费。

#### 4.8.2 预算的作用域

| 作用域 | 来源 | 谁检查 |
|---|---|---|
| 会话 | 信封的 `budget`（T02 模板） | T02 `evaluate_model_call`（仅 A 模式） |
| 授权 | `Grant.budget` | 同上 |
| 每日、每月（UTC） | `harness.toml` `[budget.daily]`、`[budget.monthly]`（F05） | 网关 G12 |
| 未归属每日 | `[budget.unattributed_daily]` | 网关 G12（B 模式） |
| 来源每日 | `[budget.origin_daily.<origin>]` | 网关 G12（需要知道来源：A 模式取会话来源；B 模式只能从心跳令牌认出 `heartbeat`） |
| 令牌 | `issue_token` 的 `budget`，即日程清单的 `[budget]`（T04 §4.7），作用于这一次运行 | 网关 G12；用量只在内存里随令牌存在 |

#### 4.8.3 预检与事后记账

预检：对本请求适用的每个作用域取 `used`（账本内存快照）+ 在途请求数（网关内存计数，只加 `requests`），
`Budget::exhausted_by` 非空即拒绝，`details = {"scope":"day","key":"2026-12-03","dimension":"tokens_out","limit":…,"used":…,"resets_at":"2026-12-04T00:00:00Z"}`。
设有 `cost_usd_micros` 上限、模型没有价格行且 `unpriced = "deny"` → 同样 429，`details.reason = "unpriced_model"`。
`unpriced` 两种取值的含义（发布项 48，只在这里说）：`deny`（缺省）时网关作用域（日、月、未归属日、来源日）的金额上限对没有价格的模型失败即关闭，价格表关着时这些作用域里的一切调用都被拒绝；
会话自己的金额预算（模式 A，T05-16 接上之后由 T02 计入）不在此列：没有价格的请求在那里按 0 计入，挡不住它的花费（#480 审查，已报协调方）；`allow` 时放行，**这个模型的花费不受金额维度约束**，只受 token 与请求数约束，
它的请求按 0 记花费，并计入用量里的 `unpriced_requests`（§4.11.4），显示为“花费未知”而不是 $0。从 `deny` 改为 `allow` 是放宽（§4.4.4 的方向表），T02 照放宽处理。

token 与金额是事后计量（T02 §4.11）。代价是可能超支，界限：**并发在途请求数 × 单次请求的最大输出**，加上估算误差。
`requests` 维度因计入在途数而是精确的。被拦截的请求、在 G14 之前失败的请求不记账；发出后失败的请求记 `requests = 1` 与已知 token。

**估算的界（现状，#196 复审）**：网关只在客户端读取时才从上游取帧。所以客户端读到最后一个内容块就关闭连接时，网关拿不到之后的用量块，按估算记账（§4.8.1 现状）。
写了输出上限的请求（Anthropic 的 `max_tokens` 是必填的），估算就是这个上限乘以回答数，是真实输出的上界。
没写上限的 OpenAI、Gemini 请求，估算是每个回答 4096，而真实输出可以到模型自己的上限，所以这种请求每次最多可能少计 n ×（模型输出上限 − 4096）个输出 token，n 是请求要的回答数（`n`、`candidateCount`）。
这个差额由日、月预算的余量兜底。若要消除它，可以在路由或服务商上设一个默认的输出上限，由 G7 写进请求，留给以后的工作项。

#### 4.8.4 账本接口（T03 实现）

`kernel/usage/` 的存储格式归 T03；本文只规定接口与语义。

```rust
pub struct ModelUsageRecord {
    pub at: DateTime<Utc>,                 // 完成时间，决定落入的小时、日、月
    pub request_id: Uuid,
    pub provider: ProviderId,
    pub model: String,                     // 上游模型名（别名已解开）
    pub attribution: Attribution,
    pub charges: Vec<Charge>,              // T02 Verdict.charges（A 模式），B 模式为空
    pub usage: Usage,                      // §4.8.1 的映射结果
    pub detail: TokenDetail,               // { input, output, cache_read, cache_write, source: Stream|Body|Estimated|ErrorStatus|ErrorEvent }
    pub outcome: Outcome,                  // Ok | UpstreamError | ClientAborted | Timeout | Stopped
}
pub enum LedgerKey { Day(NaiveDate), Month { year: i32, month: u32 }, UnattributedDay(NaiveDate), OriginDay(OriginKind, NaiveDate) }

pub trait UsageLedger: Send + Sync {
    /// 内存计数立即生效；落盘批量提交，间隔 ≤ 1 秒或每 64 条。崩溃最多丢最后一批（计量偏少，界限写进 F05）。
    fn record_model(&self, rec: ModelUsageRecord) -> Result<(), LedgerError>;
    /// 热路径：只读内存，不做 I/O。
    fn totals(&self, keys: &[LedgerKey]) -> Vec<Usage>;
    /// GET /v2/usage：按小时桶（provider × model × origin）聚合；会话维度取 T03 会话记录。
    /// 现状（T05-13）：`fn query(&self, q: &UsageQuery) -> Result<Vec<UsageRow>, LedgerError>`，见 §4.11.4 现状。
    fn query(&self, q: &UsageQuery) -> Result<UsageReport, LedgerError>;
}
```

账本写入失败时（磁盘满）网关拒绝新请求并返回 500 `internal_error`（`details.reason = "ledger_unavailable"`），与 T04 §4.12 “宁可不可用，不可无审计”同一原则。

**T03 的实现（T03-9，见 T03 §4.5 现状）**：`record_model` 对应 `UsageStore::record(charge, at)`，是 async（经存储写者，`Sync` 落盘（T03 §4.11，#363），内存立即生效且写失败不撤回）；
`totals(&[LedgerKey])` 同名同义；`query` 的按小时桶（来源类型 × 服务商 × 模型 × 来源）由 `UsageStore::day(d).hours` 提供，折叠后仍保留在 `aggregates.json` 里。
`TokenDetail` 与 `Outcome` 不进账本，写进 `model.request` 审计事件。A 模式下 T03 另有“先预留、后结算”的路径（`reserve_if` 与 `UsageTicket`），会话预算据此不少计。

**现状（T05-10，[`meter/`](../../../crates/andromeda-gateway/src/meter/mod.rs)）**：`Metering` 是监听器的 `Forward`，负责 G10–G13 与 G16；G14、G15 交给它包着的 `TappedForward`（即 `Upstream`）。
它给每个请求一个自己的 `UsageTap`（T05-9），响应结束时依次：放回上游许可，把 token 用量记到令牌自己的预算上，写账本，等账本收下后才把这个请求移出在途计数。
这样一个请求在任何时刻都至少在一处被计入，不会出现两处都不算的窗口（对抗测试 `requests_in_flight_count_until_the_ledger_has_them`）。
旁路在响应体的 `poll_frame` 或 `Drop` 里结束，那里不能阻塞，也不能 spawn，所以它只把记录放进一个无界通道。
第一个请求启动一个结算任务，由它从通道取出记录，每条记录交给账本时各开一个任务，批量写盘的账本不会拖住后面的请求。
与上文的出入：

- **接口**：
  - `UsageLedger::record_model` 返回 future，因为 T03 的 `UsageStore::record` 是 async。约定是 future 完成时这条记录已经计入 `totals`。
  - `LedgerKey` 在网关这边另有一份同形的定义，`andromedad` 的适配器一对一映射到 T03 的 `LedgerKey`：网关不依赖 `andromeda-runtime`。
  - `query` 归 T05-13。
  - `ModelUsageRecord` 的字段：
    - 没有 `charges`，那是 A 模式的；
    - `model` 是 `Option`（列模型之类的请求没有模型）；
    - 多一个 `origin`：心跳令牌的请求是 `"heartbeat"`，供 T03 的 `OriginDay`；
    - 明细直接用 T05-9 的 `tokens` 与 `source`；
    - `outcome` 用 T05-8 的 `Outcome`。`Stopped` 随紧急停止对接一起加（T05-11）。
- **账本失败**：写账本失败或一次写入超过 10 秒（`audit::WRITE_TIMEOUT`，卡住的账本与出错的同样处理）后，`Metering` 一直拒绝新请求（503 `storage_unavailable`，`details.reason = "ledger_unavailable"`，与 T04 §4.12 的 503 一致；00 的约定里 `internal_error` 配 500），直到 `andromedad` 重启；不会自己恢复。
- **关闭时排空**：计划中的关闭由 `andromedad` 调 `Metering::drain(上限)`，等还在路上的记录进账本；崩溃时丢失通道里与正在写的记录，界限是那一刻在途的请求数。
- **不记账的请求**：辅助请求、没发出的请求（`Outcome::NotSent`）不写账本。辅助请求也不进预检：用完的预算不拦它们（§4.6.4）。
- **令牌预算**：用量只在 `Metering` 的内存里，令牌吊销时由 `andromedad` 调 `forget_token` 清掉；超出时的 `details.key` 是令牌记录的 ID（不是令牌本身）。
- **G12 的细节**：
  - 一个请求适用的所有作用域都计入在途数，包括当时不限额的作用域，这样代际重载加上限额后，在途请求照样被算上。
  - 检查与计入在同一把锁下完成，所以并发请求不会一起越过 `requests` 上限（对抗测试同上）。
  - 拒绝时带 `details.{scope, key, dimension, limit, used}`。按时间窗的作用域另带 `resets_at` 与 `retry-after`；令牌预算两者都不带。
  - 设有 `cost_usd_micros` 上限，而价格表关闭（`[pricing] enabled = false`）或没有这个模型的价格行时，`unpriced = "deny"` 照样拒绝，因为金额无从计算。
- **G13**：先取服务商的许可，再取全局许可，合计等待不超过 `queue_timeout_seconds`，超时回 503 `gateway_busy`。服务商在上限时，等待中的请求不占全局许可。
- **A 模式（会话归属）与 `evaluate_model_call` 移到 T05-16**（已在 T05-16 实现网关一侧，§4.7 现状）：只有读 `X-Andromeda-Session` 才会有带会话的请求。在那之前，带这个头的请求一律 403 `forbidden`（`session_invalid`），不当作未归属处理（对抗测试 `a_session_header_is_refused_not_ignored`）。
- **审计在 T05-10 的第二个 PR**：`model.request`、未认证请求的 60 秒聚合、`budget.exceeded` 去重、G6–G9 被拒的已认证请求都在那里。这个 PR 不写审计。
  审计 PR 合并之前 T05-10 不算完成，`andromedad` 也不得接入 `Metering`（§4.12）。
- **跨窗口的在途计数（#201 复审）**：在途数按作用域的种类计（日、月、未归属日、来源日、令牌），不按日期。账本按完成时间记账，所以一个请求在途时，计入它准入时的窗口，以及其间检查到的每个后续窗口。
  23:59:50 准入、00:00:20 结束的流，在新一天的检查里也算在途，`requests` 跨午夜、跨月照样精确（对抗测试 `in_flight_requests_count_across_midnight_and_the_month`）。
- **账本少返回合计时不放行（#201 复审）**：`totals` 返回的条数少于所问的，就回 500 `internal_error`（`reason = "ledger_totals"`），绝不当作没用过（对抗测试 `a_ledger_that_answers_short_fails_closed`）。
- **取消与许可的对抗测试（#201 复审）**：
  - 在 G13 排队时离开的客户端，交回在途计数，不带走许可（`a_client_that_leaves_while_queued_gives_its_place_back`）；
  - 流到一半被丢弃的，两个许可都还回，按 `ClientAborted` 记账，输出按估算（`a_stream_dropped_midway_gives_its_permits_back_and_is_charged`）；
  - 服务商在上限时，等待中的请求不占全局许可（`a_provider_at_its_limit_holds_no_global_permit_while_it_waits`）。
- **其余**：
  - 服务商信号量按（服务商, 上限）各一个，重载期间新旧代际交替到达时不会一再发出整套新许可；
  - 账本失败的第一条错误文本由 `Metering::ledger_failure()` 给 `doctor`；
  - 令牌在途时被 `forget_token`，结算会给它留下一个很小的用量条目，不影响别的令牌，接受；
  - 预算拒绝的措辞与 F05 §3.5 对齐、加 `Operator:` 提示，随 T05-11 的服务商形状错误体一起做。

### 4.9 网关生成的错误

网关自己产生的错误用**服务商的错误形状**返回，让 LISA 的 SDK 按原生错误处理；`message` 以 `[andromeda:<码>]` 开头，另附 00 形状的 `andromeda` 字段。

| 族 | 响应体 |
|---|---|
| anthropic | `{"type":"error","error":{"type":"<A>","message":"[andromeda:<码>] <说明>"},"andromeda":{"error":"<码>","message":"…","details":{…}}}` |
| openai | `{"error":{"message":"[andromeda:<码>] <说明>","type":"<O>","param":null,"code":"<码>"},"andromeda":{…}}` |
| gemini | `{"error":{"code":<HTTP>,"message":"[andromeda:<码>] <说明>","status":"<G>"},"andromeda":{…}}` |

| 码 | HTTP | `<A>` | `<O>` | `<G>` | `x-should-retry` |
|---|---|---|---|---|---|
| `budget_exhausted` | 429 | `rate_limit_error` | `insufficient_quota` | `RESOURCE_EXHAUSTED` | `false`；另带 `retry-after`（到窗口重置的秒数） |
| `stopped` | 503 | `api_error` | `server_error` | `UNAVAILABLE` | `false` |
| `secret_missing` | 422 | `invalid_request_error` | `invalid_request_error` | `FAILED_PRECONDITION` | `false` |
| `principal_unknown` | 401 | `authentication_error` | `invalid_request_error` | `UNAUTHENTICATED` | `false` |
| `forbidden` | 403 | `permission_error` | `invalid_request_error` | `PERMISSION_DENIED` | `false` |
| `bad_request` | 400 | `invalid_request_error` | `invalid_request_error` | `INVALID_ARGUMENT` | `false` |
| `not_found`、`provider_unknown` | 404、422 | `not_found_error` | `invalid_request_error` | `NOT_FOUND` | `false` |
| `gateway_busy` | 503 | `overloaded_error` | `server_error` | `UNAVAILABLE` | 不设（允许 SDK 退避重试） |
| `upstream_unavailable`、`upstream_timeout` | 502、504 | `api_error` | `server_error` | `UNAVAILABLE`、`DEADLINE_EXCEEDED` | 不设 |
| `upstream_auth_failed` | 上游的 401 或 403 | `authentication_error` / `permission_error` | `invalid_request_error` | `UNAUTHENTICATED` / `PERMISSION_DENIED` | `false` |
| `internal_error` | 500 | `api_error` | `server_error` | `INTERNAL` | `false` |
| `storage_unavailable`（审计或账本写不了、卡住，§4.12，00 §4.4） | 503 | `api_error` | `server_error` | `UNAVAILABLE` | `false`（重启 `andromedad` 之前重试无用） |
| `upstream_error`（服务商自己的错误状态，错误体因命中密钥扫描或被压缩而扣下，§4.6.5） | 服务商的状态 | 按状态：429 `rate_limit_error`，503/529 `overloaded_error`，其余 4xx `invalid_request_error`，5xx `api_error` | 429 `rate_limit_exceeded`，其余同左按类 | 429 `RESOURCE_EXHAUSTED`，503/529 `UNAVAILABLE`，4xx `INVALID_ARGUMENT`，5xx `INTERNAL` | 不设；服务商的 `retry-after` 照传 |

错误类型名与 SDK 对 `x-should-retry`、`retry-after` 的处理都是**待核实**，由契约测试锁定；即使 SDK 不认这个头，重试也只会再被拒一次，不产生花费。
每个响应另带 `x-andromeda-error: <码>`。说明文字给出修复动作，例如 secret_missing：
`[andromeda:secret_missing] provider "anthropic" has no API key configured. Operator: run "andromeda keys add anthropic" or "andromeda setup".`
没有任何路由（`details.reason = "no_routes"`）：`[andromeda:forbidden] no model route is configured. Operator: run "andromeda setup" to choose a default model.`；
模型不在白名单（`model_not_routed`）：`[andromeda:forbidden] model "<m>" is not allowed for provider "<p>" by the current routes.`
LISA 如何把这些错误呈现给用户待 T11 核实；T11 可以按 `[andromeda:` 前缀做专门提示。

**流式中途出错**（上游断开、间隔超时、紧急停止）：状态码已发出，无法再改。anthropic 族追加一个
`event: error` / `data: {"type":"error","error":{"type":"api_error","message":"[andromeda:<码>] …"}}` 后关闭；openai、gemini 族直接关闭连接（SDK 报流中断）。

**紧急停止**（T04 §4.9 第 4 步）：`set_stopped(true)` 后 G3 对新请求返回 503 `stopped`；在途请求经各自的 `watch` 通道立即中止，按上面的中途规则结束，
已观察到的用量照常记账（`outcome = stopped`）；同时 `revoke_all()`。`set_stopped(false)` 只清标志，令牌由 LISA 重启时重新签发。

**现状（T05-11）**：
- **错误形状**：`refusal_response(refusal, family)` 按上表给出三族的错误形状，`Refusal::body_for`。只要路由解析出了族就用它的形状，在 G4 之前也是，因为路径本来就是公开的；连族都认不出的请求（未知路径）保持 00 的通用形状。
  每个回复都带 `x-andromeda-error`。`x-should-retry: false` 不发给 `gateway_busy`、`upstream_unavailable`、`upstream_timeout`，也不发给 `upstream_error`（服务商自己的错误，只是错误体被扣下了，§4.6.5），这些按服务商的状态码由 SDK 决定是否重试。
  `upstream_error` 的错误类型按它的状态码取：429 为限流，其余 4xx 为请求错误，5xx 为服务端错误。
- **文案**：`secret_missing` 用上面的原文；预算用 F05 §3.5 的原文（`daily tokens_out budget exhausted (N / L); resets at …` 加 `Operator:` 一行）。日、月、未归属日、来源日分别写作 `daily`、`monthly`、`daily unattributed`、`daily <来源>`，令牌预算写作 `this run's`，令牌预算没有重置时间。
- **紧急停止**：`StopSwitch`（watch 通道）由 `GatewayParts.stop` 与 `Upstream::with_stop` 共用。
  - `Gateway::set_stopped(true)` 设开关，G3 据此拒绝新请求，并 `revoke_all()` 撤销所有令牌；吊销写不了时返回错误，但停止照样生效。
  - 在途的流立即结束，`Outcome::Stopped`，审计记 `outcome: "stopped"`，用量按“断开”的规则估算（§4.8.1 现状）。
  - 还在等响应头的请求立即得到 503 `stopped`，同样记 `Stopped`。
- **流式中途出错**（停止、上游断开、帧间或总时限超时）：Anthropic 的事件流在末尾追加一个 `event: error`，正常结束，SDK 照常报错；OpenAI 与 Gemini 的流直接断开，SDK 报流中断。整体（非流式）响应不追加。
- **#207 复审之后**：
  - **事件中途截断**：上游的帧是任意字节块，最后转发的一帧可能停在事件中间。追加的 `event: error` 前面总先加一个空行，先结束那个半截事件（没有待处理内容时空行不派发任何东西），否则错误会拼进半截的事件名，被 SDK 当作未知事件忽略，流看似正常结束。
  - **消息只存一份、有上限**：族形状里的消息只在该族的 `error.message`，`andromeda` 成员只留码与 `details`；消息最多 1 KiB（`MESSAGE_BYTES`），回显客户端模型名的消息另截到 256 字节。
  - **族在路径前缀就定下**：方法、路由白名单、查询参数、未知的 `/compat/<id>` 这些在前缀之后的拒绝也用该族的形状（`/compat/` 属 OpenAI）。
  - **停止时尚未发出的请求不计费**：在 G13 排队、停止之后才到转发器的请求，回 503 `stopped`，按 `NotSent` 结束；请求已交给一条连接之后才停止的仍记 `Stopped`，因为它可能已到服务商；还在解析、建连接时停止的也是 `NotSent`（§4.6.6）。
  - **接线**：`Upstream::new` 必须带 `StopSwitch`，不再有可漏掉的 `with_stop`。
  - 服务商的 503/529 映射为过载，扣下的 429 保留服务商的 `retry-after`；`Refusal` 的码集中在 `proxy::refusal::CODES`，测试检查每个码都有表中一行，且 crate 不用表外的码。
- **测试**：
  - golden 文件 `golden/refusals.json`：每个码（含 `upstream_error` 的各类状态）× 三族与通用形状的响应体和头；`every_code_is_in_the_table_and_no_other_is_used`、`a_message_is_bounded_and_stored_once`、`refusal_headers_tell_the_sdk_whether_to_retry`；
  - `a_stream_cut_mid_event_still_ends_with_an_error_the_sdk_sees`（按 SSE 规则解析，截在 `event:` 行、`data:` 行、事件之间，以及停止时）与 `other_streams_cut_mid_event_end_in_an_error`；去掉空行这一修复，前一个测试就失败；
  - `a_request_stopped_before_it_is_sent_is_not_charged`；
  - `refusals_take_the_shape_of_the_route_asked_for`：G4 之前的 401 也用 Gemini、Anthropic 的形状；
  - `the_emergency_stop_ends_a_stream_in_flight`：流中途停止时追加 `event: error`，记 `Stopped`；客户端读到第一个事件才停止，服务商把其余事件扣一分钟，所以流只能被停止结束；
  - `the_emergency_stop_answers_a_request_waiting_for_its_head`：等待头的请求得到服务商形状的 503，记 `Stopped`；请求到了服务商（模拟服务商的 `arrived` 计数）才停止，服务商把头扣一分钟；
  - `a_broken_anthropic_stream_ends_with_an_error_event`；
  - 停止之后旧令牌失效。

### 4.10 审计

网关自己的记录 `principal = harness`（探测为调用方主体），A 模式下 `session` 填会话号；`andromedad` 经同一条管道记的 `token.revoke_failed`（§4.6.2）主体是 `kernel`。**不记录任何请求或响应内容、提示词、工具参数、密钥或令牌。**

`model.request`（每个通过 G4 的请求一条；未通过 G4 的按 60 秒聚合成一条，`outcome = "unauthenticated"`、带 `count`）：

```json
{"kind":"model.request","summary":"anthropic <model-id> 200 in=48210 out=912",
 "data":{"request_id":"3c4e…","provider":"anthropic","model":"<model-id>","family":"anthropic","path":"/v1/messages",
         "aux":false,"stream":true,"attribution":"session","token_label":"lisa","purpose":"chat",
         "status":200,"outcome":"ok","error":null,"reason":null,
         "usage":{"input":1210,"cache_read":46000,"cache_write":1000,"output":912,"source":"stream"},
         "cost_usd_micros":null,"request_bytes":186233,"response_bytes":5120,
         "latency_ms":{"first_byte":840,"total":9312},"upstream_request_id":"<服务商返回的请求 ID>"}}
```

`budget.exceeded`：同一（作用域, 键, 维度）在一个窗口内只记第一次拦截，之后的拦截只体现在 `model.request` 的 `error` 里：
`{"scope":"day","key":"2026-12-03","dimension":"tokens_out","limit":1000000,"used":1000412,"provider":"anthropic","model":"<model-id>","session":null}`。
会话与授权预算的拦截由 T02 原因码 `budget_exhausted` 表达，网关同样只在第一次时写 `budget.exceeded`（`scope` 为 `session` 或 `grant`）。

`secret.set`、`secret.deleted` 见 §4.3。

**现状（T05-10 审计，[`audit.rs`](../../../crates/andromeda-gateway/src/audit.rs)）**：
- **接口**：`andromedad` 用 T03 的 `AuditLog::append` 实现 `GatewayAudit::record(AuditEntry { kind, principal, summary, data })`，交给网关一个 `AuditPipe`。
  `Gateway`（`GatewayParts.audit`）与 `Metering` 共用这个 `AuditPipe`。
- **不阻塞**：`AuditPipe::send` 不阻塞、不 spawn，用量旁路可以在响应体的 `Drop` 里调用它。写入任务在第 10 步建网关之前就启动（`AuditPipe::start`，先于启动时的作废，所以一次没写进盘的启动作废也能立即记下；之后 `serve` 与第一个计量请求再调用也只启动一次），每条记录各开一个任务写。
- **写入失败**：写入出错或超过 10 秒（`WRITE_TIMEOUT`）后，`Metering` 从此回 503 `storage_unavailable`（`reason = "audit_unavailable"`，T04 §4.12 的 503），直到 `andromedad` 重启；第一条错误文本由 `AuditPipe::failure()` 给 `doctor`。
- **必有审计**：`GatewayParts.audit` 是必填的 `Arc<AuditPipe>`，与 `Metering` 共用同一个，类型上就不能漏接。
- **关闭时排空**：计划中的关闭由 `andromedad` 调 `AuditPipe::drain(上限)`，它先写出当前分钟的未认证聚合，再等排队的记录写完；崩溃时丢失排队与正在写的记录（以及不足一分钟的计数）。
- **离开的客户端（#203 复审）**：在 G4 之后、请求被回答之前离开的客户端，也各有一条 `outcome: "client_aborted"` 的 `model.request`，`usage` 为 `null`。
  监听器在 G5–G9（读正文、等内存配额）期间、`Metering` 在 G10–G13（排队等许可）期间，各有一个 drop guard 负责（`a_client_that_leaves_while_queued_is_audited`、`a_request_dropped_after_g4_is_audited`）。
- **G1 的丢弃**（连接数超限、请求行过长、非 origin-form）也计入每分钟的未认证计数。
- **客户端给的文本**：模型名与路径在记录里最多保留 256 字节，超出截断并加 `…`，一条审计行保持很小，也夹带不了任意文本。
- **字段补充**：`model.request` 另有顶层 `tokens_in`、`tokens_out`，T03 §4.4.4 的 viewer 白名单保留这两个字段。
- **`budget.exceeded`**：去重键含来源；`unpriced_model` 的拒绝不写 `budget.exceeded`（那不是预算用尽，也不能占掉当天真正用尽时的那一条）。
- **顺序**：同一请求的账本记录与审计记录各自写入，互不等待，谁先落盘不确定；审计不以账本为前提，反之亦然。
- **`model.request` 由三处写**：
  - 监听器在 G4 之后、G5–G9 的拒绝。这时还没有转发，监听器自己生成 `x-andromeda-request-id` 写进响应与记录；
  - `Metering` 在 G10–G13 的拒绝；
  - 走到上游一侧的每个请求，在响应结束时由用量旁路写。
- **G4 之前的拒绝**（包括 G2、G3）只计数，每 60 秒合成一条 `{"outcome":"unauthenticated","count":…,"window_seconds":60}`；`andromedad` 退出时最后不足一分钟的计数会丢失。
- **字段**：
  - `outcome` 取 `ok`、`client_aborted`、`upstream_error`、`timeout`、`not_sent`、`refused`、`unauthenticated`。上游答了但网关改用自己的错误回复的（`upstream_auth_failed`、`upstream_redirect`）记 `refused`，`error` 与 `reason` 是网关的码；
  - `usage.source` 取 `stream`、`body`、`estimated`、`error_status`、`error_event`。没发出的请求 `usage` 为 `null`；
  - 没有价格时 `cost_usd_micros` 为 `null`；
  - `latency_ms.first_byte` 从发出前一刻算到响应头；
  - `upstream_request_id` 取上游的 `request-id` 或 `x-request-id`，只收可见 ASCII，不超过 128 字节；
  - mode B 下 `attribution` 恒为 `"unattributed"`，`purpose` 为 `null`。

  为此 T05-8 的 `Tap` 多了两个默认空实现的方法：`headers`（上游响应头）与 `refused`（网关的状态与码，在 `finish` 之前调用）。
- **`budget.exceeded`**：同一（作用域, 键, 维度）只写第一次；每一次拒绝仍各有一条 `model.request`。键里带窗口，换窗口自然再写一次。
  记过的键超过 4096 个时整体清空，所以极少情况下同一窗口会再写一次，宁可重复，不可漏记。
- **对抗测试**：记录里没有提示词、回答、密钥或令牌（`every_request_is_audited_once_without_content`、`refusals_are_audited_after_the_token_and_counted_before_it`，以及 `tests/upstream.rs` 里经过真实转发的一遍）。
- **未覆盖**：上游的错误体因命中密钥扫描而被换掉时（§4.6.5），记录照上游的状态码写，没有网关的码；预算拒绝的措辞与 F05 对齐，随 T05-11 一起做。

### 4.11 其余控制端点

#### 4.11.1 `GET /v2/models/providers`（harness、operator、host、viewer）

```json
{"generation":17,"pricing_enabled":false,
 "providers":[{"id":"anthropic","display_name":"Anthropic","family":"anthropic","source":"builtin","overridden":[],
               "enabled":true,"gateway_path":"/anthropic","base_url":"https://api.anthropic.com","network":"public",
               "secret":"anthropic_api_key","secret_present":true,"models":["claude-*"],
               "suggested":{"strong":null,"small":null},"last_probe":{"at":"…","ok":true,"http_status":200,"latency_ms":212,"error":null}}],
 "degraded":null}
```

`source` 为 `builtin` 或 `overlay`；`overridden` 列出被覆盖层改过的字段；`degraded` 在覆盖层编译失败、只用内置层运行时给出原因（§4.12）。

#### 4.11.2 `GET /v2/models/routes`（同上）

```json
{"generation":17,
 "routes":[{"purpose":"chat","provider":"anthropic","model":"<model-id>","lisa_model":"<model-id>","tier":"strong","inherited":false},
           {"purpose":"plan","provider":"anthropic","model":"<model-id>","lisa_model":"<model-id>","tier":"strong","inherited":true}],
 "fallback":[],"allow":[{"provider":"anthropic","models":["claude-*"]}],
 "model_grants":[{"provider":"anthropic","models":["<model-id>","<small-model-id>","claude-*"]}],
 "lisa_env":{"LISA_MODEL":"<model-id>","LISA_MODEL_SMALL":"<small-model-id>"},
 "lisa_env_digest":"<sha256>","warnings":[{"code":"secret_missing","message":"provider openrouter has no key; run \"andromeda keys add openrouter\""}]}
```

`lisa_env` 只列模型名类变量，永不含令牌；`model_grants` 就是交给 T02 的 `model_routes`。

#### 4.11.3 `POST /v2/models/probe`（harness、operator、host）

请求：`{"provider":"anthropic","model":"<model-id>"}`（`model` 可省略）。按服务商的 `probe` 设置：`models` → 带真实凭据 `GET` 模型列表端点，不花 token；
`chat` → 发一个 `max_tokens = 1` 的请求，作为普通请求记入未归属作用域（花费极少但不为零）。探测经过与普通请求相同的上游路径（TLS、地址过滤、超时 15 秒）。

```json
{"provider":"anthropic","ok":true,"http_status":200,"latency_ms":212,"checked_at":"2026-12-03T15:02:12Z",
 "model":"<model-id>","model_listed":true,"models_sample":["<model-id>","<model-id>"],"error":null}
```

失败时 `ok = false`，`error = {"kind":"<种类>","message":"…"}`，种类：`secret_missing`、`auth_failed`（401/403）、`not_found`、`rate_limited`、
`upstream_error`（5xx）、`network`（DNS、连接、TLS）、`timeout`、`disabled`。**探测结果是数据，HTTP 恒为 200**；未注册的服务商 → 422 `provider_unknown`；请求体错误 → 400。
`models_sample` 至多 50 项，只在 operator、host 调用时返回。每个服务商 5 秒内的重复探测返回缓存结果。结果写入该密钥元数据的 `last_probe`；写入时核对元数据的 `updated_at` 与探测开始时读到的相同（`record_probe` 的 `expected_updated_at`），
探测期间 key 被替换则丢弃结果。
T08 的 `model.route` 验证项即对 `chat` 路由调用 `probe(provider, Some(model))`，要求 `ok && model_listed != Some(false)`。
没有 `chat` 路由的代际（出厂状态在设置路由之前就是这样）上它**不适用**，不是失败：不探测，验证结果里记为 `skipped: "no_default_route"`（发布项 46，T08 §4.8；`ModelGateway::routes_a_default_model`）。
变更去掉基础代际已有的默认路由时，校验给警告 `removes_default_route`（T08 V5，接缝的 `ModelFacts::default_route`）；有默认路由而探测不成功仍然失败。

**现状（T05-12，[`probe/`](../../../crates/andromeda-gateway/src/probe/mod.rs)）**：`Prober::handle(models, body, caller, now)` 实现本端点，`handle` 本身不检查角色；`andromedad` 按端点表（harness、operator、host，紧急停止时 503）路由它，与 `model.route` 共用一个 `Prober`（T04 §4.3 第 10 步的“模型端点”）。
`Prober::probe(models, provider, model, caller, now)` 供进程内调用（T08 的 `model.route` 验证项以 `Principal::Kernel` 调用），判定用 `ProbeResult::route_ok()`。与上文的出入与补充（#210 评审后）：

- **经 `Metering` 走普通请求的路径**：探测是一个由网关自己构造的请求，经 `Metering::probe` 发出，走同样的 TLS、地址过滤与上游许可，并照常写 `model.request` 审计（`token_label: "probe"`）。
  - `models` 探测是辅助请求，不进预算也不记账；`chat` 探测按未归属请求计入日、月与未归属日预算并写账本，与上文一致。
  - **审计主体是调用方**：`model.request` 的主体取探测的调用方（operator、host、harness 或进程内的 kernel），不再一律写 harness。
  - **G11（路由准入）只对 operator、host 与 kernel 跳过**：`keys add`（operator）与 T08 的验证项探测的正是还没有路由的模型；harness 发起的探测与它的请求一样经过路由准入（不在路由与 `allow` 里的模型回 403 `model_not_routed`，什么都不发）。
    #210 复审后写成白名单（`meter::probe_admits_as_route`）：tool、viewer 等其他调用者同样要过路由准入；5 秒缓存的键用同一个判断，跳过准入的结果不会给要过准入的调用者。
    `models` 探测的列表请求本身不带模型，所以对要过路由准入的调用者，列表请求带上被探测的模型（`prepared.model`），G11 照对 `chat` 探测那样判定：不在路由里的回 403 `model_not_routed`，什么都不发，记在调用者名下，结果里没有 `model_listed`，也不写 key 的 `last_probe`。
    在这之前列表探测绕过了 G11，harness 问任何模型名都会得到 `model_listed`（协调方转来的 a7 发现，测试 `a_harness_list_probe_is_route_admitted_by_its_model`；去掉列表请求里的模型或让 harness 共用一份列表缓存时它失败）。
  - 它的标签是新增的 `TokenLabel::Probe`。`TokenStore::issue` 拒绝签发这个标签的令牌（对抗测试 `no_token_is_issued_as_a_probe`），所以没有客户端能把自己的请求冒充成探测。
- **时限 15 秒**涵盖整个探测，包括在 G13 排队。
- **缓存**：键是（编译出的注册表、服务商、模型、key 的 `updated_at`、是否经过路由准入）：换 key 或换代际都是新的探测。`models` 探测的键里不含模型：一次列表供所有模型判定 `model_listed`；只对跳过路由准入的调用者如此，要过准入的调用者按模型分开缓存，为一个模型取到的列表不会回答另一个模型。
  过期条目在插入时清掉，至多 64 条，满了淘汰最旧的；模型名至多 256 字节（否则 400）。没有 single-flight：同时到达的两个相同探测各发一次。
- **列表不全时不下结论**：Anthropic 与 OpenAI 族的 `has_more: true`、Gemini 的非空 `nextPageToken`、读不全的正文（超过 4 MiB 或中途断开）、不是列表的正文，`model_listed` 都为 `null`，`models_sample` 为 `null`；
  `ok` 仍按服务商的状态。所以模型不在第一页时不会被判成“未列出”，T08 的路由检查不会因此误判。
- **错误种类**：先看网关自己的码，再看服务商的状态。
  - `secret_missing` → `secret_missing`；`provider_unknown`（被禁用）→ `disabled`；`upstream_auth_failed` → `auth_failed`；`upstream_unavailable` → `network`；`upstream_timeout` → `timeout`；`budget_exhausted`、`gateway_busy` → `rate_limited`；
  - 服务商的 401/403 → `auth_failed`，404 → `not_found`，429 → `rate_limited`，其余 → `upstream_error`；
  - 被禁用与没有 key 的服务商不发任何请求。
- **`last_probe`**：只在 key 没被替换时写入（测试：探测中途替换 key，结果不写入；对照组不替换时写入）。写入失败时保留旧的 `last_probe`，本次结果照样返回给调用方。写入（等另一个写者、落盘）在阻塞池里做，不占异步线程（`a_probe_result_is_written_off_the_async_threads`）。
  #210 复审后：只有真正问过服务商的探测才写入。网关自己拒绝的（应答带不是 `upstream_*` 的错误码，例如 G11 的 403）或请求根本没构造出来的不写入，否则 harness 能让一个好 key 在 `keys list` 里显示为失败；超时仍写入（请求已发出）。
  缓存条目持有它那一代注册表的 `Arc`，所以缓存键里的注册表地址在条目存在期间不会被新的代际复用。
- **线上格式**：`ProbeResult` 有 golden（`golden/probe_results.json`）。探测的内存许可是本地临时造的，每次至多 4 MiB 的列表缓冲不计入网关 48 MiB 的正文预算（已知局限）。

#### 4.11.4 `GET /v2/usage`（harness、operator、host、viewer）

查询参数：`by=provider|model|session|day`（默认 `provider`）、`since`、`until`（RFC 3339；按小时向下取整，实际窗口在响应里给出）、`session=<id>`。
harness 只能看全局预算与自己的会话；viewer 不能用 `by=session`（403）。

```json
{"generated_at":"2026-12-03T15:21:44Z","window":{"since":"2026-12-03T00:00:00Z","until":"2026-12-03T16:00:00Z"},
 "by":"provider","attribution":"unattributed","pricing_enabled":false,
 "budgets":[
   {"scope":"day","key":"2026-12-03","limit":{"requests":2000,"tokens_in":10000000,"tokens_out":1000000},
    "used":{"requests":212,"tokens_in":1840000,"tokens_out":96000,"cost_usd_micros":0},
    "exhausted":null,"resets_at":"2026-12-04T00:00:00Z"},
   {"scope":"session","key":"7979a783-3202-4c37-81e0-5504bb5f6049","limit":{"requests":5000,"tokens_in":100000000,"tokens_out":5000000},
    "used":{"requests":41,"tokens_in":402000,"tokens_out":18000,"cost_usd_micros":0},"exhausted":null,"resets_at":null}],
 "rows":[{"key":{"provider":"anthropic"},"requests":198,"failed":0,"tokens_in":1800000,"tokens_out":92000,
          "cache_read_tokens":1500000,"cache_write_tokens":40000,"estimated_requests":0,"cost_usd_micros":null,
          "unpriced_requests":198,"partial":true}],
 "totals":{"requests":212,"failed":14,"tokens_in":1840000,"tokens_out":96000,"cost_usd_micros":null,
           "unpriced_requests":212,"partial":true}}
```

`limit` 只列有限的维度；`exhausted` 为第一个用尽的维度名或 `null`。

**花费与未定价的请求**（发布项 48，ADR 0007）：没有价格的请求（没有 `[[price]]` 行，或价格表关着）记账时花费为 0，那是“不知道”，不是“没花钱”，所以行与 `totals` 各带：
- `unpriced_requests`：其中没有价格的请求数（全部有价格时为 0；账本不记录这一项时为 `null`）；
- `cost_usd_micros`：价格表关着，或所有请求都没有价格时为 `null`，否则是有价格的那些请求的花费之和；
- `partial`：花费没有覆盖全部请求时为 `true`，即 `unpriced_requests > 0`（`cost_usd_micros` 是数字时它只是下限，为 `null` 时一个也没覆盖），或账本不记录 `unpriced_requests`（无法确认）；只在 `unpriced_requests` 为 0 时为 `false`。
`budgets[].used` 不变。`unpriced = "allow"` 的含义见 §4.8.3。

**现状（T05-13，[`views/`](../../../crates/andromeda-gateway/src/views/mod.rs)）**：三个只读端点的 JSON 由 `views::providers`、`views::routes`、`views::usage` 生成，形状是 `views` 里的线上 DTO（`ProvidersView`、`RoutesView`、`UsageView`，00 §8），各有 golden（`golden/view_*.json`）。
`andromedad` 路由了前两个（T04 §4.3 第 10 步的“模型端点”：注册表、路由与 `Finding` 是网关最后装上的，代际号是内核上下文的生效代际，每次激活结算都前进；`degraded` 恒为 `null`，`viewer` 因没有脱敏器得到 403）。
`andromedad` 也路由了 `/v2/usage`（发布项 41，T04 §4.3 第 10 步）：响应体就是 `views::usage` 的，`viewer` 因没有脱敏器得到 403；**v0.2.0 不记录按会话的用量历史**：内核的账本适配器（`KernelLedger`）只有按服务商、模型的小时桶，没有会话。
operator、host 按会话问（`by=session` 或 `session=`）答 400 `bad_request`，`details.reason` 为 `per_session_usage_not_recorded`（不是 503：账本没坏，只是没记；ADR 0007，协调方 2026-12-14）；harness 照旧先得到 403。
由账本自己说：`UsageLedger::records_sessions`（没有默认，每个账本都要说明，#471 复审），`KernelLedger` 为 `false`，`views::usage` 据此直接回答、不去问账本。
在账本里记下按会话的用量是 v0.2.x 的工作项。
与上文的出入与补充（#212 评审后）：

- **`/v2/models/providers`**：`last_probe` 取自密钥元数据（T05-12 写入），只在记录里的 `provider` 就是本服务商时显示（注册表不要求 secret 名唯一，别的服务商的探测不算）；不需要 key 的服务商 `secret_present` 为 `null`；`degraded` 由 `andromedad` 传入。
- **`/v2/models/routes`**：
  - `warnings` 用代际编译时的 `Finding`；其中的 `secret_missing` 按此刻存着的 key 重新算，因为编译之后录入或删除了 key，旧结论就不对了。
  - `lisa_env` 是 `LisaModelEnv::model_vars()`，只有模型名类变量。
- **`/v2/usage`**：
  - 未定价的请求（发布项 48）：网关在 `ModelUsageRecord::unpriced` 里告诉账本（`exchange.priced` 为假时），内核的 `KernelLedger` 把它写进 T03 账本记录的 `unpriced`，T03 按小时桶计数（`DayTotals::unpriced`），
    `usage_rows` 给出每行的 `unpriced_requests`；`views::usage` 按上面的规则给出 `cost_usd_micros` 与 `partial`。测试：`views::tests` 的 `the_usage_view_reports_rows_totals_and_budgets`（全部有价、全部无价、合计为下限、账本不记录）、
    `meter::tests` 的 `unpriced_models_are_refused_under_a_cost_budget`（有价的记录不带、`allow` 的带）、守护进程 `tests/gateway.rs` 的 `the_generations_budgets_and_t03s_ledger_meter_the_gateway`（两次中一次未定价）。
  - 行由 `Metering::usage_rows`（即 `UsageLedger::query`，§4.8.4，T03 的按小时桶，`andromedad` 的适配器负责）给出；`Metering` 只暴露读这一面。`UsageRow` 的 `failed`、`estimated_requests` 与缓存 token 是 `Option`：账本不记的为 `null`，不写成 0（T03 的小时桶只存 `Usage`）。合计（`totals.failed`）只要有一行为 `null` 就为 `null`（ADR 0007，#212 复审后）：只加有值的行，读起来会像是全部请求里的失败数；没有行时为 0。
  - `budgets` 来自 `Metering::budget_report`：日、月、未归属日，以及部署配置里每个来源的日预算，只列有上限的作用域；`used` 含在途请求，列出 `Usage` 的全部维度（`exhausted` 指的维度一定在其中）。来源日预算的在途数只算网关认得出的 `heartbeat`。
    先锁在途计数再读账本总数（与 `precheck` 相同），刚结算的请求不会两边都漏掉；账本给的总数少于所问时 500 `internal_error`，`details.reason = "ledger_totals"`（#201 的失败即关闭，不说成“没用过”）。
  - 窗口：`until` 缺省为现在，向上取整到小时；`since` 缺省为 `until` 当天的 00:00Z（所以只给一个更早的 `until` 也有意义），向下取整到小时；`since` 不早于 `until` 时 400。查询参数按 `%XX` 解码，字面的 `+` 原样保留：偏移写 `+01:00` 或 `%2B01:00` 都可以。
  - 未知、重复或读不了的参数一律 400；账本读不了时 503 `storage_unavailable`。
  - **会话类查询只给 operator 与 host**（白名单，#212 评审后；tool、kernel、viewer、harness 问 `by=session` 或 `session=` 都是 403）。harness 查看自己会话的部分随 T05-16 到来；在那之前 harness 拿到的是全局行（mode B 下用量都未归属），
    T09-4 的 `this_session_only` 会在 `session=` 上得到 403，并如实说明没有按会话过滤（#220）。

### 4.12 失败路径

| 情况 | 行为 |
|---|---|
| `kernel/secrets/` 权限过宽 | 拒绝启动（T04 第 10 步），说明修法 |
| 密钥库里有损坏的元数据或值文件、符号链接、子目录或特殊文件 | 拒绝启动，文案指明要删除的文件 |
| 7780 被占用 | 拒绝启动 |
| 覆盖层或路由编译失败（只可能因镜像升级改了内置层，因为代际在应用前已校验） | 以内置层 + 空路由运行，`/v2/models/providers` 的 `degraded` 与 `doctor` 报告；LISA 收到 `forbidden` 并提示运行 `andromeda rescue reset-routes` |
| 读不到 CA 根 | 见 §4.6.6 |
| 上游 DNS 失败、连接失败、TLS 失败 | 502 `upstream_unavailable`，`details.reason` 为 `dns`、`connect`、`tls`、`address_filtered` |
| 上游超时 | 头之前 504 `upstream_timeout`；流式中途见 §4.9 |
| 上游 4xx/5xx | 原样透传状态码与响应体；401/403 换成 `upstream_auth_failed`，命中密钥扫描的换成网关错误体（§4.6.5） |
| 账本或审计写入失败或卡住超过 10 秒 | 503 `storage_unavailable`（`reason` 为 `ledger_unavailable` 或 `audit_unavailable`，与 T04 §4.12 一致），拒绝新请求直到 `andromedad` 重启 |
| 令牌文件损坏 | 视为空列表并告警；LISA 下次重启拿新令牌，期间其请求 401 |
| `andromedad` 重启 | 读回 `gateway_tokens.json` 的哈希，随即作废全部 LISA 与心跳令牌（现状，T04-4：被管进程随特权助手的连接一起被杀，LISA 与定时运行都活不过重启；作废在内存里立即生效，写盘失败也不会让旧令牌复活，#315 评审）；LISA 下次启动拿新令牌 |
| 账本少返回了合计（适配器的缺陷） | 500 `internal_error`（`details.reason = "ledger_totals"`），不把那个预算当作没用过（§4.8.4 现状） |

**接入前提（T05-10 拆分时由 coordinator 确认）**：T05-10 的审计 PR（`model.request`、未认证请求的聚合、`budget.exceeded`、G6–G9 的拒绝记录，§4.10 现状）合并之前，
`andromedad` 不得把 `meter::Metering` 接进运行中的网关——宁可不可用，不可无审计。在那之前 T05-10 保持未完成。
接入时 `Metering` 与 `GatewayParts.audit` 必须是同一个 `AuditPipe`，`GatewayParts.audit` 不得为 `None`。
现状（T04-4 第四部分，启动序列第 10–11 步，T04 §4.3）：`andromedad` 按此接入。`Metering` 与监听器共用一个 `AuditPipe`，它写进 T03 审计日志；
账本是 T03 的 `UsageStore`，预算取当前代际 `harness.toml` 的 `[budget]`；计划中的关闭先 `Metering::drain`、再 `AuditPipe::drain`（各 2 秒），然后写 `daemon.stopping`。
A 模式（`with_sessions`，T05-16）还没有接，所以请求都记为无归属。

### 4.13 并发、持久化、性能预算与依赖

- 网关与控制接口共用 `andromedad` 的 tokio 运行时（2 个工作线程，T04 §4.1）。CPU 重的只有大正文 JSON 解析，已移入阻塞池。
- 设计默认值（部署配置可调）：最大连接 64；全局上游并发 16，每服务商 8；排队上限 30 秒；单请求正文 16 MiB；所有在途正文合计 48 MiB（字节信号量）。
  2 核 6 GB 的机器上 LISA 的并行子代理通常只有几路，这些值留有余量。
- 持久化：密钥（§4.2）、令牌哈希（§4.6.2）、用量经 T03 账本。配置只读自代际与内置文件，热替换用 `RwLock<Arc<CompiledModels>>`，在途请求持有旧快照。

| 项 | 值 | 性质 |
|---|---|---|
| 网关增加的首字节延迟（不含上游，正文 ≤ 1 MiB） | p99 ≤ 2 ms | 目标值 |
| `evaluate_model_call` + 预检 | p99 ≤ 200 µs | 目标值（T02 给出 100 µs） |
| 网关空闲常驻内存 | ≤ 5 MB（计入 `andromedad` 的 ≤ 50 MB） | 目标值 |
| 每路在途流式请求的额外内存（不含正文） | ≤ 64 KiB | 目标值 |

依赖选型（提案，均需过 `cargo deny`）：

| crate | 用途 | 状态 |
|---|---|---|
| `hyper`、`hyper-util`、`http-body-util`、`bytes` | 服务端与客户端 | 锁文件已有 |
| `rustls` 0.23（关闭默认特性，启用 `ring`、`tls12`、`std`） | TLS | 新增。不用默认的 `aws-lc-rs`：它需要 C 工具链与 cmake |
| `tokio-rustls`、`rustls-native-certs` | 连接器、系统根 | 现状（T05-8）：`rustls`、`tokio-rustls` 与 `tests/mock-upstream` 同版本同特性，锁文件已有；`rustls-native-certs` 不引入（系统根直接读平台 PEM 文件，§4.6.6 现状）；hyper 的 `client` 特性新增 `want`、`try-lock` 两个小 crate（MIT，hyper 作者维护）。镜像里的二进制还都不链接网关，所以这两个列在 `images/linux/scripts/rust-unlinked.txt`（cargo auditable 记了、cargo-about 不列）；`andromedad` 链接网关后删掉这两行 |
| `subtle`、`zeroize`、`memchr`、`sha2` | 常量时间比较、清零、子串查找、摘要 | 已有 |
| `toml` | 解析注册表与路由 | 新增（T02 同样引入） |

不用 `reqwest`：默认跟随重定向、依赖更多，而网关需要的流式直通与地址过滤用 hyper 更直接。不启用 HTTP/2（省去 `h2`）。
二进制体积增量估计 1.5–3 MB，**未实测**，T05-15 在 release 构建上测量并写回本节。

### 4.14 安全考量与威胁分析

**谁能连到 7780**：同一网络命名空间里的任何进程。

| 调用方 | 能否连上 | 能否用 |
|---|---|---|
| `lisa`（LISA 及其钩子、MCP 子进程） | 能 | 能，持有令牌 |
| `agent`（工具进程） | 出网控制为 `enforced` 时不能（T06 的网络命名空间或防火墙；T02 内置 `local_control_surfaces` 同时在策略层拒绝）；`cooperative` 时能 | 不能：没有令牌，`/proc/<lisa pid>/environ` 只有 `lisa` 与 root 可读 |
| 操作员的登录 shell、同 Pod 的其他容器 | 能 | 不能：没有令牌 |
| 远端 | 不能：只绑定回环 | — |

| 威胁 | 防线 |
|---|---|
| 工具进程或注入内容读走真实 key | key 只在 `andromeda` 账户的内存与 `kernel/secrets/`（0700）；不进任何环境、参数、日志、审计、响应；上游回显被替换（§4.6.5） |
| 令牌泄露后被滥用 | 令牌只在本机回环有效；只能调白名单里的模型端点；受预算约束；LISA 重启即轮换 |
| LISA 自己执行的命令继承令牌（上游改动 L2 落地前，LISA 进程内的 bash 以 `lisa` 身份运行并继承环境） | **对 T11 的要求**：LISA 的内置执行路径必须清掉 `*_API_KEY`、`*_BASE_URL` 再派生子进程，或禁用内置执行改走执行器（T06 以最小环境运行）。做不到时，G-S1 中“工具拿不到网关令牌”只对经执行器运行的命令成立，姿态报告要写明 |
| 令牌被发往公网 | 预设 key 变量一律不设（§4.5.4）；不跟随重定向；代理变量只指向 T06 的出网代理，`NO_PROXY` 让守规矩的客户端直连回环基址；不理会它的客户端（LISA 016c44cf）把请求以绝对 URI 发到 7780，7780 把指向自身来源的请求当作网关请求处理（#403），其他回环目的地（含回环 `CONNECT`）一律拒绝，令牌不离开本机（§4.5.4，T11 §9 第 13 条） |
| 借网关做 SSRF | 主机来自注册表、路径白名单、地址过滤与 DNS 重绑定防护（§4.6.6）；改注册表是 Ring 1 放宽，需人确认 |
| 用 key 调非模型接口（文件、微调、账单） | 路径白名单（§4.6.4） |
| 解析差异绕过模型白名单 | 拒绝重复键，以及与所读的键只差大小写的键；Gemini 只认路径里的模型；`_auto` 改写后上游看到的就是网关校验过的值 |
| 逃避计量 | 用量取自上游响应而非 LISA；`require_stream_usage`；抽不到时按保守估计记账 |
| 头注入、请求走私 | 密钥字节限定为可见 ASCII；鉴权模板编译期校验；上游请求由网关重建，长度重算；hyper 严格解析 |
| 对网关的拒绝服务 | 连接、并发、正文内存上限；请求头读超时；鉴权失败限流 |
| 本机 root 或宿主被攻破 | 不在防御范围内（[02 §11](../02-target-architecture.md)） |

### 4.15 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器、VM | 基准：`file` 后端 |
| FreeBSD | 同 Linux；系统根读 `/usr/local/share/certs/ca-root-nss.crt`（`ca_root_nss` 包，§4.6.6 现状；待在 T15 上核实） |
| macOS guest | `host` 后端：值来自宿主 Keychain，经 vsock 宿主通道注入（[T14](./T14-macos-app.md)、[03 §5](../03-platforms-and-packaging.md)） |
| Android | 单 UID：任何同 UID 进程都能读 LISA 的环境，令牌无法与工具隔离，姿态报告为降级；`android_keystore` 后端（[T16](./T16-android.md)） |

## 5. 配置项

部署配置 `/etc/andromeda/andromedad.toml`（Ring 0，T04 §4.2）新增两段，监听地址沿用 `[listen].gateway`：

```toml
[secrets]
backend = "file"                    # file | host | android_keystore
import_dir = ""                     # 留空 = 不导入

[gateway]
max_connections = 64
max_upstream_concurrency = 16
request_body_bytes = 16777216
body_memory_bytes = 50331648
queue_timeout_seconds = 30
connect_timeout_seconds = 10
first_byte_timeout_seconds = 300
idle_timeout_seconds = 120
total_timeout_seconds = 1800
require_session = false             # L8 落地后打开
ca_bundle = ""                      # 留空 = 系统根
```

两段的键、缺省值与校验只在 [`config.rs`](../../../crates/andromeda-gateway/src/config.rs) 定义（现状，T05-1）：`andromedad` 解析部署配置时直接嵌入
`SecretsConfig`、`GatewayConfig`，再以 `GatewayDeploy::new` 组合 `[listen].gateway`。缺省的段与键取上表的值；未知键是错误；
`import_dir`、`ca_bundle` 为空串表示不设置，否则必须是不含 `..` 的绝对路径；计数、大小与超时不得为 0，`request_body_bytes` 不得大于
`body_memory_bytes`，连接、首字节与间隔超时不得长于 `total_timeout_seconds`；`[listen].gateway` 只接受回环地址，没有放宽开关；
`host` 与 `android_keystore` 后端在 T05-17、T05-18 落地前一律拒绝启动。

Ring 1：`harness/models/providers.toml`（§4.4）、`harness/models/routes.toml`（§4.5）、`harness.toml` 的 `[budget]`（F05）。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| 单元 | 路径解析与规范化逐行表；令牌格式、常量时间比较、过期；头改写的白名单与删除表；地址过滤对每个特殊网段及其 IPv4 映射形式；重复键拒绝；点名其他模型的字段与工具拒绝；`_auto` 拆分与改写（含 OpenRouter 形式的 `@openrouter/vendor/model:free`）；价格计算与溢出；`lisa_model` 映射表逐行；路由继承与两档校验；覆盖层字段限制；`models_direction` 每行 |
| 属性测试 | SSE 解析：同一响应在任意字节边界切分后抽到的用量相同；`_auto` 改写只改变 `model` 的值 |
| 密钥库 | 原子写与每一步后崩溃的恢复；权限过宽拒绝启动；`Debug` 不含值；错误信息不含值；`scan` 命中明文、base64、十六进制 |
| Golden | 每个端点的响应体；三族 × 每个错误码的错误体；`model.request`、`budget.exceeded`、`secret.*` 的 `data`；`LisaModelEnv` |
| 模拟上游 | `tests/mock-upstream/`：一个 hyper + rustls 测试服务器（测试 CA 经 `ca_bundle` 注入），实现三族端点，可编排：带用量的流式与非流式响应、慢响应、中途断开、3xx、在错误体里回显收到的鉴权头、超大响应、缺用量；并记录收到的请求供断言（入站鉴权头已删、真实凭据已注入、模型已改写、未出现令牌） |
| 契约（G-D1） | 用 LISA 固定版本的真实 SDK 代码路径，按 §4.5.4 的环境对 Anthropic、OpenAI、xAI、Gemini、Kimi、OpenRouter 各跑一次流式对话加一次工具调用：每次提交对模拟上游跑；手动或定时对真实上游跑（key 与模型 ID 来自 CI 机密，不写进仓库）。断言 LISA 拿到完整回复、用量入账、审计各一条 |
| 金丝雀（G-D2） | 录入 `sk-andromeda-canary-<uuid>`，跑完整会话，包括模拟上游回显鉴权头的 401；随后以 `lisa`、`agent` 身份遍历全部可读文件、各自进程的 `/proc/*/environ`，并搜索 `logs/`、`LISA_HOME`、会话、审计、LISA 收到的全部响应：明文、base64、十六进制都不得出现 |
| 新增服务商（G-D3） | 提交只改 `providers.toml` 的变更（`id = "acme"`、`family = "openai"`、`base_url` 指向模拟上游），录入 key，把 `chat` 路由到它，LISA 对话成功；断言二进制与内置文件的哈希未变 |
| 对抗 | `agent` 身份无令牌访问 → 401；`/openai/files` → 404；上游 3xx → 502 且无 `Location`；正文超限 → 400；`base_url` 指向 `169.254.169.254` → 编译错误；`public` 服务商被解析到 `127.0.0.1`（桩解析器）→ 502 `address_filtered`；缺 `include_usage` → 400；预算用尽 → 429 且 `x-should-retry: false`；紧急停止时在途流被中止且记账；`X-Andromeda-Session` 指向已关闭会话 → 403 且不回退 |
| 基准 | 对模拟上游测网关增加的延迟 p50/p99 与每路流的内存，在 M0 搭的 2 CPU / 6 GiB 环境里跑，结果写回 §4.13 |

现状（T05-15 第一部分，[`tests/acceptance.rs`](../../../crates/andromeda-gateway/tests/acceptance.rs)）：三道门在网关 crate 一层先落地，每次 `cargo test` 都跑，经真实的监听器、`Metering`、`Upstream` 与 TLS，
对模拟上游（T17）。服务商注册表用**出厂的** `builtin/providers.toml`，只改模拟上游逼着改的两处：每个 `base_url` 加上模拟上游的端口，每个服务商加 `network = "local"`
（公网类的服务商不许解析到回环）；族、路径、鉴权模板都按出厂。`local` 类默认不要求流式用量，所以 OpenAI 族的各家另写 `require_stream_usage = true`，与出厂的公网设置一致，
  G-D1 照样经过 `include_usage` 的 400 检查（#246 评审后）。
- **G-D1**：Anthropic、OpenAI、xAI、Gemini、Kimi（`moonshot`）、OpenRouter 与 G-D3 的 `acme` 各跑一次 `g_d1_stream_and_tool` 的两轮对话（流式一句话加 `bash` 调用，再回答工具结果）：
  拼出的流式文本逐字相符、用量按服务商报告的入账（120/24、180/9，`Source::Stream`）、每次交换一条 `outcome = "ok"` 的 `model.request`、上游收到的是该服务商自己的 key 与鉴权头。
  LISA 固定版本 SDK 的代码路径在镜像一层（T17-8 的 `g-d1-providers-mock.sh`）。
- **G-D2**：每个服务商一把 `sk-andromeda-canary-<uuid>`，跑完整对话与 `upstream_auth_echo`（401）、`upstream_forbidden`（403）、回显 key 的 500、`fault_error_event`；
  LISA 收到的全部响应头与正文、全部审计条目、全部用量记录里都搜不到任何一把 key 的明文、base64（标准与 URL 安全、有无填充）、十六进制（大小写）或 uuid 尾段，网关令牌也搜不到。
  #246 评审后：base64 另按 key 在更大编码块里的三种对齐各搜一遍（去掉两端与相邻字节共用的字符，如 `Basic base64(user:key)`）；每个服务商的每个场景都断言上游确实收到了它的有效 key，搜索不会是空转。
  网关 crate 自己不写日志；`andromedad` 的日志、`/proc/*/environ` 与文件系统的搜索在镜像一层（T17-8 的 `g-d2-key-canary.sh`）。
- **G-D3**：`acme` 只在注册表文本里出现（`family = "openai"`、自带 `x-acme-key` 鉴权头），参与上面的 G-D1 与 G-D2，`chat` 能路由到它（#246 评审后补的断言）；上游记录显示用的是 `x-acme-key`；它的网关路径是 `/compat/acme`（非原生服务商一律在 `/compat/` 下）。
  “二进制与内置文件的哈希不变”在镜像一层判定。
- **未做**（T05-15 余下部分）：基准（网关增加的延迟 p50/p99、每路流内存）与二进制体积实测都要等 `andromedad` 接入网关（Track A）之后在 release 构建上测；对抗项已由 `tests/proxy.rs`、`tests/upstream.rs` 覆盖。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T05-1 | crate 骨架、部署配置段、wire DTO 与 golden 框架 | T01-2、T04-1 | M1 | 1.5 人日 |
| T05-2 | `SecretValue`、`SecretBackend`、文件后端（原子写、恢复、权限检查）、`import_dir` | T05-1 | M1 | 3 人日 |
| T05-3 | 密钥三端点、`secret.*` 审计、`scan` 接口 | T05-2、T04-3、T03 审计 | M1 | 2 人日 |
| T05-4 | `providers.toml` schema、内置文件、合并与编译、`upstream_hosts`、价格表 | T05-1 | M1 | 3 人日 |
| T05-5 | `routes.toml`、`lisa_model` 映射、`LisaModelEnv`、`model_routes` | T05-4 | M1 | 2.5 人日 |
| T05-6 | 网关令牌：签发、吊销、哈希持久化、校验 | T05-2 | M1 | 1.5 人日 |
| T05-7 | 服务端：路径、鉴权、族白名单、正文上限与内存配额、顶层 JSON 解析、`_auto`；按请求行把 `CONNECT`/绝对 URI 交给 T06 出网代理的分派钩子（§4.6.1） | T05-5、T05-6、T06-11 | M1 | 4 人日 |
| T05-8 | 上游：rustls 与系统根、地址过滤解析器、头改写、超时、禁止重定向、流式直通 | T05-7 | M1 | 4 人日 |
| T05-9 | 三族用量抽取（SSE 旁路）、估算、金额计算 | T05-8 | M1 | 3 人日 |
| T05-10 | 归属（B 模式）、预检与在途计数、上游并发许可、`UsageLedger` 接入；`model.request` 审计、`budget.exceeded` 去重、监听器的审计接收端（未认证请求的 60 秒聚合记录、G6–G9 被拒的已认证请求的 `model.request`，§4.6.3 现状）。分两个 PR，计量在前、审计在后（§4.8.4 现状），审计 PR 合并之前本项不算完成，`andromedad` 也不得接入 `Metering`（§4.12），审计 PR 排在 T05-11 之前；`evaluate_model_call` 接入移到 T05-16 | T05-9、T03 账本 | M1 | 3 人日 |
| T05-11 | 服务商形状的错误、紧急停止对接、上游鉴权错误体替换 | T05-8、T04-8 | M1 | 1.5 人日 |
| T05-12 | 探测端点、`last_probe`、`model.route` 验证钩子 | T05-8 | M1 | 1.5 人日 |
| T05-13 | `/v2/models/providers`、`/v2/models/routes`、`/v2/usage` | T05-10 | M1 | 1.5 人日 |
| T05-14 | 代际重载、`lisa_env` 摘要、`models_direction` | T05-5、T08-9 | M2 | 2 人日 |
| T05-15 | 模拟上游、契约测试（G-D1）、金丝雀（G-D2）、新增服务商（G-D3）、对抗与基准、体积实测 | T05-1 至 T05-13、T11 启动规格 | M1 | 5 人日 |
| T05-16 | A 模式：`X-Andromeda-Session`、`SessionLookup`、`evaluate_model_call` 接入（从 T05-10 移来）、`require_session`。现状：网关一侧已有（#216）；**守护进程一侧的适配器不在 v0.2.0**，上游 L8 落地后跟进（协调方 2026-12-13），在那之前 A 模式保持关闭（§4.7） | T05-10、T02-6、T11 的 L8 | M2 | 1.5 人日 |
| T05-17 | `host` 后端。现状：方案 A 下属 v0.3（macOS 应用），不在 v0.2.0 | T04-14、T14 | M3 | 2 人日 |
| T05-18 | `android_keystore` 后端。现状：方案 A 下属 v0.4（Android），不在 v0.2.0 | T16 | M4 | 2 人日 |

合计约 45 人日。

## 8. 完成定义

- G-D1（模拟上游部分）、G-D2、G-D3 在 CI 里通过；真实上游的契约测试至少手动跑通一次并记录结果；
- 每个端点、每个错误形状、每个审计 `data` 有 golden 测试；§4.6.4、§4.6.6、§4.9 的表逐行有测试；
- `SecretValue` 与令牌没有任何序列化或显示路径（编译期保证）且有对应测试；
- §4.13 的基准与二进制体积已实测并写回；不含 `unsafe`，`clippy -D warnings` 无告警，新依赖通过 `cargo deny`；
- 本文与代码一致。

## 9. 未决问题

1. **会话归属依赖 LISA 上游改动（L8）。** 在它落地前接受 B 模式（会话级 token 预算对模型请求不生效），还是把 L8 列为 M1 的硬前置。倾向：接受 B 模式，L8 进 M2。
2. **上游 HTTP 代理。** 一些部署只能经企业代理或地区代理出网。v0.2 是否支持在部署配置里指定 CONNECT 代理（需要额外代码与一条信任链的说明）。目前不支持。
3. **单次请求的输出上限。** 是否对 `max_tokens` 设硬上限或按剩余预算拒绝，以收紧 §4.8.3 的超支界限。倾向：不做预留，只提供可选的 `max_output_tokens` 硬上限。
4. **价格表的位置。** 放在 `providers.toml` 是为了不改 T08 的路径表；若希望单独成文件（`models/prices.toml`），需要 T08 增加一行。
5. **M1 的路由写入路径。** F01 的 `setup` 需要在 M1 写 `routes.toml`，而 T08 的完整变更管线在 M2。需要 T08 在 M1 先提供“operator 提交并应用 `models/*.toml`”的子集。
6. **`local` 服务商默认关闭** 是否过严：本地模型用户首次配置要多一次 Ring 1 放宽（operator 提交时自动放行，见 T02 §4.10 第 3 行）。
7. **用量的保留期。** 小时桶保留多久（倾向 400 天，覆盖跨年的月度视图）由 T03 与 F05 共同确定。
8. **`lisa_web_token` 不进密钥库。已决定：文件，并登记到扫描（协调方，2026-12-12）。** T04-4 把它放在 `kernel/secrets/lisa_web_token`（0600，原子写入，损坏不覆盖），
   而不是本库的一个值：库里的值只在网关 crate 内经 `expose()` 读出，守护进程要读就得多一条读出路径；库的端点还会列出它、允许 operator `PUT`/`DELETE` 它
   （T11 §12 第 14 行的“保留名”尚未实现）。协调方的四个条件与落实（#315）：
   1. **登记到会话记录的密钥扫描**（T03 §4.13）：`gateway::KernelValues` 在第 10 步载入它、或首次使用（删掉之后）创建它时登记；会话服务的 `StoredSecrets` 同时扫本库与它，
      写法与本库相同（`secrets::appears_in`：字面、十六进制、base64）。测试 `the_web_token_is_scanned_like_a_stored_secret`（字面与 base64 的 `client_ref` 都以 400 拒绝，创建它的那次启动与下次启动都如此）。
   2. **失败关闭的载入检查**：第 10 步经描述符读它：`kernel/secrets` 不跟随链接打开，属内核账户、0700 或更严；文件不跟随链接打开，是普通文件、属内核账户、0600 或更严、没有别的名字（硬链接）、
      内容是 64 个小写十六进制字符。任一不符即按 F07 §3.5 的形状拒绝启动（`secrets_unavailable`，65）；属主、链接与权限第 3 步（`kernel_permissions`）已先拦下，与 `kernel/` 下每个文件一样。
      每次拉起 `lisa` 时读它也走同样的检查（不符为 `Broken`）。测试 `a_web_token_that_is_not_the_kernels_refuses_the_start`、`step_11_issues_a_new_lisa_token_for_every_start`。
   3. **备份、还原与 rescue 与 `kernel/secrets/` 下的其他文件一样**：`state export` 永不包含 `kernel/secrets/`（F07 §5.3 的表）；`rescue fix-perms` 遍历整个 `kernel/`，
      它的属主与权限随之修复；`rescue factory-reset --level all` 清空 `kernel/` 除 `audit/` 与 `.lock` 外的一切，它在其中；`restore-backup` 只动迁移碰过的文件；rescue 从不读取或显示它（与其他密钥一样）。
   4. 本条即记录。
   **v0.2 之后**：把它移进本库需要三件事一起做：实现保留名（T11 §12 第 14 行，端点不列出、不允许 `PUT`/`DELETE`）、给守护进程一条只读的读出路径、迁移现有文件。v0.2 不做。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 | 目前按什么写 |
|---|---|---|---|
| 1 | 00 §4.4 | 新增错误码：503 `gateway_busy`、502 `upstream_unavailable`、504 `upstream_timeout`、`upstream_auth_failed`（沿用上游的 401/403）、`upstream_error`（上游错误正文里出现已存密钥时的替换，沿用上游状态码，T05-8）。它们只出现在 7780 上，不出现在控制接口 | §4.9 |
| 2 | 00 §4.3 末段 | 登记网关保留路径 `/compat/_auto/…` 与模型别名约定 `@<provider>/<model>` | §4.5.3、§4.6.1 |
| 3 | 00 §3.3 | `kernel/usage/` 的模块改为“T03 实现，接口见 T05 §4.8.4”；`kernel/secrets/` 注明内部布局（`meta/`、`values/`、`gateway_tokens.json`） | §4.2.1、§4.8.4 |
| 4 | T04 §4.2 | 部署配置增加 `[secrets]`、`[gateway]` 两段（§5）；`BodyLimit::Secret` 定为 16 KiB 且不记录请求体 | §4.3、§5 |
| 5 | T04 §4.3 | 第 10 步展开为：检查 `kernel/secrets/` 权限 → 恢复与载入 → 导入 → 编译注册表与路由 → 载入令牌哈希 → 绑定 7780；启动早期设置 `PR_SET_DUMPABLE=0`、`RLIMIT_CORE=0` | §4.2.1、§4.12 |
| 6 | T04 §4.6 | 监督器每次拉起 `lisa` 前向网关申请令牌并在停止时吊销；`lisa_env_changed` 触发重启 | §4.5.4、§4.6.2 |
| 7 | 02 §6.4、T11 | 新增上游改动 **L8**：LISA 在每个模型请求上带 `X-Andromeda-Session`（可选 `X-Andromeda-Purpose`）；T11 规定 LISA 会话与 Andromeda 会话的对应。另：`$LISA_HOME/config.env` 设为受保护、对 `lisa` 只读；LISA 内置执行路径须清除模型相关变量 | §4.7、§4.5.4、§4.14 |
| 8 | T01 §4.4、F03 示例 4 | LISA 只有 strong、small 两档：`chat` 与 `plan`、`execute` 无法分开路由；`ModelPurpose` 也没有 LISA 的 `classify`、`watch`（本文并入 small 档）。F03 示例 4 应改为“换 strong 档或 small 档的模型”，或另提 LISA 上游改动支持逐用途路由 | §4.5.2 |
| 9 | T02 §4.10 | `ModelProvider` 的方向判定改为引用本文 `models_direction`（新增了价格行、`require_stream_usage`、`network`、`limits` 的方向） | §4.4.4 |
| 10 | T08 §4.7、§4.8 | V7 调用 `SecretStore::scan`；V9 用 `upstream_hosts`；V12 用 `models_direction`；M1 提供 operator 提交并应用 `models/*.toml` 的子集（§9 第 5 条） | §4.1 |
| 11 | 02 §7.3 | 编排平台注入只支持挂载文件，不支持环境变量（理由见 §4.2.2） | §4.2.2 |
