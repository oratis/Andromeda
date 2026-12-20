# T01 · 核心契约（`andromeda-core` schema v2）

> 所属：技术模块。里程碑：M0 设计评审，M1 实现，M2 扩展变更相关类型。
> 先读：[00 共享约定](./00-conventions.md)、[目标架构 §8](../02-target-architecture.md)。

[M0 契约评审与待决项](../../reviews/m0-schema-v2.md)

## 1. 目的与范围

`andromeda-core` 是全系统共享的词汇表：不做 I/O，不依赖其他内部 crate，只定义类型、不变量和纯函数。
v0.2 要让它能表达 v0.1 表达不了的东西：

- 运行命令、调用模型、安装软件包、修改 harness 这四类动作；
- 会话信封与逐次调用的授权请求和判定；
- 预算与用量；
- 主体；
- 执行器对隔离的证明、机器的姿态；
- 会话污点；
- 变更的环与归类；
- 审计记录。

**不在范围内**：策略判定逻辑（T02）、持久化（T03）、任何系统调用。

## 2. 依赖关系

- 依赖：无内部依赖。外部依赖沿用现有的 `serde`、`serde_json`、`chrono`、`uuid`、`thiserror`、`ed25519-dalek`。
- 被依赖：所有其他 crate。**这里的类型一旦被 T03 持久化或被 T04 放上线，改动就是破坏性变更**，
  所以本模块要先于其他模块评审定稿。

## 3. 现状

| 文件 | 内容 | v0.2 的处理 |
|---|---|---|
| [`action.rs`](../../../crates/andromeda-core/src/v1/action.rs) | `ActionKind`（11 种，无执行命令）、`ActionSpec`（字符串 `target` 加 `arguments` 映射）、`RiskLevel`、`RecoverySemantics`、`ActionPlan`（schema 1，Kahn 拓扑校验）、`Evidence`、`ActionOutcome` | 保留为 v1；新增带类型的 `Action` |
| [`capability.rs`](../../../crates/andromeda-core/src/v1/capability.rs) | `CapabilityResource`（4 种）、`Capability`（`issued_to` 是字符串，`single_use` 未被强制）、`IsolationLevel::satisfies`、`normalized_absolute` | 保留为 v1；新增 `Resource` 与 `Grant` |
| [`capability_signing.rs`](../../../crates/andromeda-core/src/capability_signing.rs) | ed25519 分离签名、密钥环、规范化 JSON 签名字节 | 泛化为对任意契约类型签名 |
| [`encoding.rs`](../../../crates/andromeda-core/src/encoding.rs) | 十六进制、规范化 JSON | 原样复用 |
| [`task.rs`](../../../crates/andromeda-core/src/v1/task.rs) | `TaskId`、`Intent`、`TaskState` 状态机 | 原样保留 |

既有评审早就建议在下次 schema 升版时把字符串化的 `target` 和魔法参数键换成带类型的载荷
（[`reviews/engagement-summary.md`](../../reviews/engagement-summary.md) P2 第 11 条），这次一并做。

## 4. 设计

### 4.1 源码布局

```text
crates/andromeda-core/src/
├── lib.rs
├── v1/                 # 现有 action.rs、capability.rs、task.rs 原样移入，crate 根继续 re-export
├── ids.rs              # 新增的 ID 与名称类型
├── principal.rs
├── action.rs           # v2 的 Action
├── grant.rs            # Resource、Grant、ConfirmationPolicy
├── budget.rs           # Budget、Usage
├── envelope.rs         # Envelope、PermissionMode、SessionOrigin
├── call.rs             # CallRequest、Decision、Effect、ExecConstraints
├── isolation.rs        # IsolationAttestation、SandboxFeature、MachineBoundary
├── posture.rs
├── taint.rs
├── change.rs           # Ring、ChangeClassification、HarnessKind
├── audit.rs            # AuditRecord
├── signing.rs          # 由 capability_signing.rs 泛化
└── encoding.rs
```

### 4.2 标识符

新增的五种 UUID 类型通过 `Default` 生成 UUID v4，`Display` 输出小写带连字符的形式。`FromStr` 和 JSON 反序列化均校验 [00 §5](./00-conventions.md) 规定的版本与文本格式。
v1 的 `ActionId` 使用 `Uuid::parse_str`，serde 透明包装也沿用原有 UUID 解析行为。已有 v1 计划和任务继续通过原有类型读取。

```rust
pub struct SessionId(Uuid);
pub struct CallId(Uuid);
pub struct EnvelopeId(Uuid);
pub struct ChangeId(Uuid);
pub struct ApprovalId(Uuid);

/// 从 1 开始单调递增。0 不可表示。
pub struct GenerationId(NonZeroU64);

/// `^[a-z][a-z0-9_]{0,63}$`，构造时校验，反序列化时同样校验。
pub struct SecretName(String);
/// `^[a-z][a-z0-9-]{0,31}$`
pub struct ProviderId(String);
/// `^[a-z][a-z0-9_]{0,63}$`，用于工具、技能、服务名
pub struct ItemName(String);
```

名称类型的构造函数是唯一入口，非法字符串无法变成这些类型的值。

### 4.3 主体

```rust
#[serde(rename_all = "snake_case")]
pub enum Principal { Operator, Host, Harness, Tool, Kernel, Viewer }
```

**没有 `Unknown` 变体。** 识别失败是错误而不是一个值，调用方拿不到“未知主体”去继续走流程
（沿用 v0.1 “匿名监听不可表示”的做法）。审计里另用 `PrincipalInfo { principal, uid: Option<u32> }` 记录细节。

### 4.4 动作

```rust
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Reason,
    Inspect { path: PathBuf },
    ReadFile { path: PathBuf },
    WriteFile { path: PathBuf },
    CreateDirectory { path: PathBuf },
    MoveFile { source: PathBuf, destination: PathBuf },
    DeleteFile { path: PathBuf },
    ParseUntrustedContent { path: PathBuf },
    Execute {
        program: String,          // 绝对路径，或交给 PATH 解析的名字
        args: Vec<String>,
        cwd: PathBuf,
        env: EnvPolicy,
        network: NetworkNeed,
        write_roots: Vec<PathBuf>,// 需要可写的目录；空表示只有工作区
        limits: ExecLimits,
    },
    NetworkRequest { host: String, port: Option<u16> },
    ModelCall { provider: ProviderId, model: String, purpose: ModelPurpose },
    SystemChange { key: String },
    PackageChange { manager: PackageManager, operation: PackageOp, packages: Vec<String> },
    HarnessChange {
        change: ChangeId,
        content_digest: String,        // 变更摘要（T08 §4.5），确认摘要靠它绑定变更内容
        classification: ChangeClassification,
    },
    ExternalCall { service: String, operation: String },
}

#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EnvPolicy {
    /// 只有 PATH、HOME、LANG、TERM 等固定白名单
    Minimal,
    /// 白名单之外再加这些变量
    Explicit { vars: BTreeMap<String, String> },
}

#[serde(rename_all = "snake_case")]
pub enum NetworkNeed { None, GatewayOnly, Allowlist, Full }

pub struct ExecLimits {
    pub wall_seconds: u32,
    pub cpu_seconds: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub output_bytes: u64,        // 超出部分落盘，不进响应
}

#[serde(rename_all = "snake_case")]
pub enum ModelPurpose { Chat, Plan, Execute, Triage, Summarize, Embed, Other }
#[serde(rename_all = "snake_case")]
pub enum PackageManager { Apt, Pkg, Npm, Pip, Cargo, Other }
#[serde(rename_all = "snake_case")]
pub enum PackageOp { Install, Remove, Upgrade }
```

标签字段叫 `kind`，与 v1 的 `ActionSpec.kind` 同名，便于迁移。
结构体变体而不是“新类型变体包一个结构体”，是因为现有的 `CapabilityResource` 已经证明
`tag` 加 `deny_unknown_fields` 在结构体变体上按预期工作；每个变体都要有一条“多一个未知字段即拒绝”的测试。

**不变量**（构造或校验时检查，违反即拒绝）：

- 所有路径字段必须是绝对路径，并且能通过现有的 `normalized_absolute`；
- `Execute.program` 不为空，含目录分隔符时必须是合法绝对路径。程序名与各参数均不得含 NUL，按 UTF-8 字节计并计入每项结尾的一个 NUL，总计最多 128 KiB（与 T06 §4.3 的 H6 共用该上限）；
- `NetworkRequest.host` 不含端口、不含路径、不为空（v0.1 里 `host:port` 的字符串拆分由类型字段取代）；
- `PackageChange.packages` 非空，每个名称匹配 `^[A-Za-z0-9@][A-Za-z0-9+._/@-]{0,127}$`；
- `ExternalCall.service` 不含 `:`（沿用 v1）；
- `EnvPolicy::Explicit.vars` 不得包含保留名：`ANDROMEDA_*`、`LISA_*`、`*_PROXY` 与 `*_proxy`、`LD_*`、`PATH`、`HOME`
  （这些由执行器按档位设定，T06）。

#### 风险下限

下限只由动作种类决定，与姿态无关；姿态影响的是“什么隔离能满足这个等级”（§4.9）。

| 动作 | 风险下限 | 说明 |
|---|---|---|
| `Reason` | L0 | |
| `Inspect`、`ReadFile`、`WriteFile`、`CreateDirectory`、`MoveFile`、`DeleteFile` | L1 | 与 v1 相同 |
| `ParseUntrustedContent` | L2 | 与 v1 相同 |
| `Execute` | **L2** | 运行代码属于 v0.1 定义的“可执行输入” |
| `NetworkRequest`、`SystemChange`、`ExternalCall` | L3 | 与 v1 相同 |
| `ModelCall` | L3 | 对外副作用加花费，经网关代理 |
| `PackageChange` | L3 | 改变系统状态 |
| `HarnessChange` | 见下 | 由归类决定 |

`HarnessChange` 的下限：`ring2` 且 `executable == false` 且不新增出网、不新增密钥引用、不含软件包 → L1；
`ring0` → 不产生风险等级，策略直接拒绝（`ring0_immutable`）；其余 → L3。

函数签名：`impl Action { pub fn minimum_risk(&self) -> Option<RiskLevel> }`，`None` 仅出现在 `ring0` 的 `HarnessChange`。
这张表要有一条逐项锁定的测试（做法同现有的 `risk_level_declaration_order_is_locked`）。

### 4.5 授权：`Resource` 与 `Grant`

v0.2 里 capability 由信任内核签发，调用方不再自带。为避免和 v1 的 `Capability` 混淆，新类型叫 `Grant`。

```rust
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Resource {
    Files { root: PathBuf, access: FileAccess },
    Exec {
        programs: ProgramSelector,     // any | list{programs}
        cwd_roots: Vec<PathBuf>,
        network: NetworkNeed,          // 允许的最大网络需求
    },
    Network { host: HostPattern, port: Option<u16> },
    Model { provider: ProviderId, models: Vec<String> },   // 条目可用尾部通配，如 "claude-*"
    Secret { name: SecretName },       // 授予“经代理使用”的权利，永远拿不到值
    SystemSetting { key: String },
    Package { manager: PackageManager, names: Vec<String>, operations: PackageOperations }, // ["*"] 表示任意
    Harness { max_ring: Ring, kinds: Vec<HarnessKind>, allow_executable: bool },
    ExternalService { service: String, operation: String },
}

#[serde(tag = "match", rename_all = "snake_case")]
pub enum HostPattern {
    Exact { host: String },            // 与 v1 相同：大小写不敏感，忽略尾部的点，不含子域
    Suffix { suffix: String },         // 必须以 "." 开头，如 ".example.com"，只匹配子域
}

#[serde(rename_all = "snake_case")]
pub enum ConfirmationPolicy { Never, OncePerSession, Always }

#[serde(tag = "from", rename_all = "snake_case")]
pub enum GrantSource {
    Generation { generation: GenerationId },   // 来自当前代际的策略与清单
    Approval { approval: ApprovalId },         // 人批准后追加
    Operator,                                  // 操作员直接授予
}

#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: CapabilityId,
    pub resource: Resource,
    pub issued_to: Principal,
    pub session: Option<SessionId>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub confirmation: ConfirmationPolicy,
    pub budget: Option<Box<Budget>>,           // 装箱：多数授权没有，信封每条省 120 B（T03-17）
    pub source: GrantSource,
    pub signature: CapabilitySignature,        // 必填：v2 里不存在未签名的授权
}
```

T01-4 的网络选择器已实现于 [grant.rs](../../../crates/andromeda-core/src/grant.rs)。构造和反序列化共享校验；精确 IP 按地址值比较，后缀只匹配子域，有端口的授权要求请求显式携带相同端口。后缀的最小范围按 T02 §4.11 校验，公共后缀表仍待 §8 决定。

软件包授权签入管理器、包名范围和必填的非空 `operations` 集合。每次变更须同时匹配管理器、全部包名和所请求的操作。安装授权只允许 `install`，升级、卸载分别需要 `upgrade`、`remove`。参见 [ADR 0012](../../adr/0012-package-operation-scope.md)。
`Grant::covers` 针对一个覆盖单元做纯范围判断；签名验证、主体与会话绑定、有效期、预算和确认由调用方另行检查。列出的裸程序名要求执行器提供其受信 PATH 解析结果，缺少结果时该条目不匹配。签名字段沿用 `{key_id, sig}`，具体签发和验签接口归 T01-8。

与 v1 的差别及原因：

| 差别 | 原因 |
|---|---|
| `signature` 必填 | v1 设为可选是因为没有签发方；现在信任内核就是签发方，未签名的授权不应可表示 |
| `issued_to` 是 `Principal` | v1 是调用方自选的字符串，不可信 |
| `single_use` 换成 `budget.uses` | v1 的字段从未被强制；统一进预算 |
| `confirmation` | v0.1 的 L3 一律要求最终确认；v0.2 由授权说明是否需要，这样白名单内的出网和预算内的模型调用可以预先放行 |
| `Network` 支持后缀匹配 | v1 只支持精确主机；后缀匹配是显式的另一种变体，不改变精确匹配的语义 |

**永不可授予的资源**：没有任何 `Resource` 变体能表达“读取密钥的值”或“代替人完成购买”。
这两类动作只能交还给人（与 LISA Warden 的不变量一致）。

覆盖判定函数（纯函数，供 T02 调用）：`impl Grant { pub fn covers(&self, action: &Action) -> Coverage }`，
其中 `Coverage` 为 `Covered`、`NotApplicable`、`Insufficient { reason }`。

一个动作可能需要多条授权分别覆盖它的不同部分，所以覆盖以**单元**为粒度：

```rust
impl Action {
    /// MoveFile → [DeleteFile{source}, WriteFile{destination}]；
    /// Execute → [自身] + 每个 write_roots 条目一个 WriteFile；其余 → [自身]。每个单元都必须被覆盖（T02 §4.7）。
    pub fn coverage_units(&self) -> Vec<Action>;
}
```

`ProgramSelector` 的线上形态：`"any"`，或 `{"list": ["/usr/bin/git", "cargo"]}`（绝对路径精确匹配，裸名按 PATH 解析后的结果匹配）。

严格度比较一律用显式函数，不依赖派生的 `Ord`（派生顺序没有安全含义）：

```rust
impl ConfirmationPolicy { pub fn stricter(a: Self, b: Self) -> Self; }   // Never < OncePerSession < Always
impl PermissionMode     { pub fn stricter(a: Self, b: Self) -> Self; }   // Auto < AskMutating < ReadOnly
impl NetworkNeed        { pub fn narrower(a: Self, b: Self) -> Self; }   // None < GatewayOnly < Allowlist < Full
```

### 4.6 预算与用量

```rust
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub uses: Option<u64>,
    pub requests: Option<u64>,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub cost_usd_micros: Option<u64>,
    pub wall_seconds: Option<u64>,
    pub cpu_seconds: Option<u64>,
    pub egress_bytes: Option<u64>,
}

pub struct Usage {
    pub uses: u64, pub requests: u64, pub tokens_in: u64, pub tokens_out: u64,
    pub cost_usd_micros: u64, pub wall_seconds: u64, pub cpu_seconds: u64, pub egress_bytes: u64,
}

impl Budget {
    /// 返回第一个已用尽的维度；全部有余量则 `None`。`None` 字段表示该维度不限。
    pub fn exhausted_by(&self, used: &Usage) -> Option<BudgetDimension>;
    /// 两个预算取逐维度较小值，用于“会话预算 ∩ 授权预算”。
    pub fn intersect(&self, other: &Budget) -> Budget;
}
```

计数用饱和加法（`Usage::saturating_add`），溢出即视为用尽。

`BudgetDimension` 的线上名与 `Budget` 的字段名一致：`uses`、`requests`、`tokens_in`、`tokens_out`、
`cost_usd_micros`、`wall_seconds`、`cpu_seconds`、`egress_bytes`。

### 4.7 会话信封

```rust
#[serde(rename_all = "snake_case")]
pub enum PermissionMode { ReadOnly, AskMutating, Auto }

#[serde(tag = "origin", rename_all = "snake_case")]
pub enum SessionOrigin {
    Interactive,                       // 人在终端或界面里对话
    Channel { name: ItemName },        // 来自外部通道
    Heartbeat,                         // 定时自驱
    Task {                             // 持久任务；两个字段至少有一个
        task: Option<TaskId>,          // v1 任务
        external_ref: Option<String>,  // LISA 任务引擎里的任务 ID 等外部引用，≤ 128 字符
    },
    Subagent { parent: SessionId },    // 继承父会话的污点，授权不超过父会话
}

#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub id: EnvelopeId,
    pub session: SessionId,
    pub issued_to: Principal,          // 恒为 Harness
    pub generation: GenerationId,      // 签发时的当前代际
    pub mode: PermissionMode,
    pub origin: SessionOrigin,
    pub grants: Vec<Grant>,
    pub budget: Budget,
    pub posture_digest: String,        // 签发时姿态的 sha256，姿态变化后信封须重签
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signature: CapabilitySignature,
}
```

信封的内容不由调用方决定：harness 只提交 `origin` 与期望的 `mode`，
信任内核按当前代际里的模板（T02、T08）填入授权和预算。`mode` 只能被调用方调严，不能调松。

### 4.8 调用请求与判定

```rust
#[serde(deny_unknown_fields)]
pub struct CallRequest {
    pub call: CallId,
    pub tool: String,                  // harness 侧的工具名，如 "bash"、"write"、"web_fetch"
    pub actions: Vec<Action>,          // 这次调用会产生的动作，1 到 16 个
    pub summary: String,               // 给人看的一行摘要，≤ 200 字符
    pub input_digest: String,          // 工具入参规范化 JSON 的 sha256
}

#[serde(rename_all = "snake_case")]
pub enum Effect { Allow, Deny, Ask }

pub struct Reason { pub code: String, pub message: String }

pub struct ExecConstraints {
    pub profile: String,               // 执行器的沙箱档位名
    pub limits: ExecLimits,            // 请求值与策略上限取较小
    pub network: NetworkNeed,
    pub write_roots: Vec<PathBuf>,
}

pub struct Decision {
    pub call: CallId,
    pub effect: Effect,
    pub risk: Option<RiskLevel>,       // 已评级动作的最高等级；未评级的拒绝显式写 null
    pub reasons: Vec<Reason>,          // 拒绝或需确认时必填；放行时可空
    pub approval: Option<ApprovalId>,  // 仅 effect = Ask
    pub constraints: Option<ExecConstraints>, // 仅 effect = Allow 且含 Execute
    pub audit_seq: u64,
}
```

多动作的合成规则：任一动作 `Deny` 则整体 `Deny`；否则任一 `Ask` 则整体 `Ask`；否则 `Allow`。
原因码是稳定的字符串，**注册表以 [T02 §4.8](./T02-policy.md) 为准**（含会话类的 `session_closed`、
确认类的 `too_many_pending` 等由 T03、T04 提出、登记在那里的码）。

`CallRequest` 的验证与不变量：

- 请求解码时检查字段、类型、枚举、工具名、摘要和摘要散列。按 [T03 §4.8](./T03-runtime-storage.md)，未知字段或错误 JSON 形状返回 400。授权入口随后调用 `CallRequest::validate_actions()`，以结构化拒绝记录动作数量或动作值的不变量错误。单独解码 `Action` 时仍即时检查其全部不变量。
- 一次调用至多含一个 `Execute`（`Decision.constraints` 因此是单值）；违反时 T02 以 `unsupported_call_shape` 拒绝。
- 动作由哪条通道执行（harness 进程内、执行器、模型网关、能力仓、确认代理）**不由请求声明**，
  而是按动作种类推断，推断表见 [T02 §4.7](./T02-policy.md) 的 `channel_attestation`。

`risk` 是必填 JSON 字段。Allow、Ask 以及已评级的 Deny 写实际等级。遇到 Ring 0 的调用（含混合动作），或在评级前拒绝的空调用等形状错误，整个 Deny 写 `"risk": null`。持久化、重放、审计及界面均保留该值。见 [ADR 0013](../../adr/0013-unrated-denials.md)。

`CallRequest` 是 harness 的**声明**，不是事实。对会经过执行器的动作，执行器在真正运行前要核对实际参数与
已授权的 `Action` 一致（T06）；对 harness 进程内完成的动作（如 LISA 自己写文件），内核无法强制，
只能靠文件权限兜底，这一点要在姿态报告和文档里如实写明。

### 4.9 隔离证明

`IsolationLevel` 及其非线性的 `satisfies` 矩阵**保持不变**。新增的是“由谁说了算”：

```rust
#[serde(rename_all = "snake_case")]
pub enum MachineBoundary { Container, Vm, Jail, AppSandbox, None, Unknown }

#[serde(tag = "feature", rename_all = "snake_case")]
pub enum SandboxFeature {
    UidSeparation, NoNewPrivs, Rlimits, CgroupLimits,
    Landlock { abi: u8 }, Seccomp,
    UserNamespace, MountNamespace, NetworkNamespace,
    Jail, Capsicum, Rctl,   // 后三项为 FreeBSD（T15）
    PersonalDataHidden,     // 姿态里列出的个人数据挂载对该沙箱不可见；人明确授予的路径除外（T06）
}

pub struct IsolationAttestation {
    pub level: IsolationLevel,         // 执行器实际达到的等级
    pub features: BTreeSet<SandboxFeature>,
    pub boundary: MachineBoundary,
    pub backend: String,               // 如 "linux-landlock"、"freebsd-jail"、"none"
}
```

带姿态的满足判定（纯函数，T02 使用）：

```rust
pub fn isolation_satisfied(
    required: IsolationLevel,
    provided: &IsolationAttestation,
    posture: &Posture,
) -> bool
```

规则：

1. 先按现有矩阵判断 `provided.level.satisfies(required)`，成立即满足。
2. 否则，仅当 `required == MicroVm` 且 `provided.level == Sandbox` 且 `provided.boundary` 属于
   `Container`、`Vm`、`Jail` 时，再看姿态：
   - `Disposable`：满足；
   - `Personal`：仅当 `provided.features` 含 `PersonalDataHidden` 时满足。
3. 其余情况不满足。

也就是说，“机器本身是可丢弃边界”可以替代 microVM，但前提是确有外层边界，并且个人数据要么不存在、要么对该沙箱不可见。
`AppSandbox`（Android）与 `None`、`Unknown` 一样**永远不能替代 microVM**，所以 Android 上 L2 动作默认被拒（T16）。
`Brokered` 的语义不变：只有经代理的通道（模型网关、执行器的受控出网、确认代理）才满足 L3。

这张矩阵要逐项锁定测试，做法同现有的 `the_transition_matrix_is_pinned`。

### 4.10 姿态

```rust
#[serde(rename_all = "snake_case")]
pub enum PostureKind { Disposable, Personal }
#[serde(rename_all = "snake_case")]
pub enum EgressControl { Enforced, Cooperative, None }
#[serde(rename_all = "snake_case")]
pub enum PrincipalSeparation { Full, Degraded }

pub struct DegradedReason { pub code: String, pub message: String }

pub struct Posture {
    pub kind: PostureKind,
    pub boundary: MachineBoundary,
    pub principal_separation: PrincipalSeparation,
    pub egress_control: EgressControl,
    pub sandbox_backend: String,
    pub sandbox_features: BTreeSet<SandboxFeature>,
    pub personal_mounts: Vec<PathBuf>,
    pub cpu_limit_millis: Option<u32>,   // 2 核为 2000
    pub memory_limit_bytes: Option<u64>,
    pub degraded: Vec<DegradedReason>,
    pub determined_at: DateTime<Utc>,
}

impl Posture { pub fn digest(&self) -> Result<String, serde_json::Error>; }   // 规范化 JSON 的 sha256，不含 determined_at
```

姿态由 T07 判定。摘要覆盖除 `determined_at` 外的全部线上字段，输出小写十六进制。主机挂载路径含非 UTF-8 字节时，JSON 编码和摘要计算返回错误，T07 将本次采集标记为失败。

### 4.11 污点

```rust
#[serde(rename_all = "snake_case")]
pub enum TaintKind { Web, Mail, Repository, ThirdPartyMcp, Channel, Desktop, File, Unknown }
// Desktop：来自 agent 图形桌面内的对话入口（T13 的桌面级 LISA 访问）

pub struct TaintSource {
    pub kind: TaintKind,
    pub reference: String,             // URL、仓库地址、服务器名等，≤ 256 字符
    pub call: Option<CallId>,
    pub at: DateTime<Utc>,
}

pub struct TaintState {
    pub sources: Vec<TaintSource>,     // 最多保留 64 条
    pub dropped: u64,                  // 超出上限后只计数
}

impl TaintState { pub fn is_tainted(&self) -> bool; }
```

不变量：**污点只增不减**，没有清除接口；子代理会话创建时继承父会话的污点。
`TaintSource.at` 由信任内核在收到标记时填写，不采信调用方给的时间。

### 4.12 变更归类

```rust
#[serde(rename_all = "snake_case")]
pub enum Ring { Ring0, Ring1, Ring2 }

#[serde(rename_all = "snake_case")]
pub enum ChangeDirection { Tighten, Loosen, Neutral }

#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Tool, Skill, Agent, Hook, Memory, Schedule, Channel, UiPanel, Service, Package,
    ModelProvider, ModelRoute, PolicyRule, HarnessParam, LisaConfig,
}

#[serde(deny_unknown_fields)]
pub struct ChangeClassification {
    pub ring: Ring,                        // 所有操作里最靠内的环
    pub direction: ChangeDirection,        // 任一操作为 Loosen 则整体 Loosen
    pub kinds: BTreeSet<HarnessKind>,
    pub executable: bool,                  // 是否新增或修改了可执行内容
    pub adds_egress: Vec<String>,          // 新增的出网目标
    pub adds_secret_refs: Vec<SecretName>, // 新增引用的密钥
    pub packages: Vec<String>,
}
```

归类由 T08 的确定性代码计算，**不采信提案方自报的归类**。`Ring` 的派生顺序没有安全含义，
比较“更靠内”要用显式函数 `Ring::innermost(a, b)`。

**现状（T01-10）**：[`change.rs`](../../../crates/andromeda-core/src/change.rs) 补齐 M2 部分。

- `Ring::innermost(a, b)`；`ChangeDirection::combine(a, b)`（任一放宽即放宽，否则任一收紧即收紧）；`HarnessKind::ring()`：`HarnessParam`、`ModelProvider`、`ModelRoute`、`PolicyRule` 为 Ring 1，其余为 Ring 2（02 §3、T08 §4.2），逐项锁定测试。
- `ChangeClassification::validate()`：`kinds` 非空；`ring` 等于各 `kinds` 的最内环（`ring0` 作为形状接受，由策略拒绝）；列出 `packages` 时必须含 `package` 类且包名合法；`adds_egress` 的每项是主机名或 `.后缀`。
  `Action::validate()` 对 `HarnessChange` 调用它，不一致时返回新增的 `InvalidAction::Classification`，所以单独解码 `Action` 会拒绝，授权入口按 `invalid_action` 拒绝。
  这条规则让“自报 Ring 2、实际触及 Ring 1 类”的归类连形状都过不了（T02 §6 的对抗用例），T02-10 的 `ChangeFacts` 核对仍然是内容层面的防线。

### 4.13 审计记录

```rust
pub struct AuditRecord {
    pub v: u8,                             // 记录格式版本，当前为 1
    pub seq: u64,
    pub ts: DateTime<Utc>,
    pub prev: String,                      // 上一行去掉结尾 LF 后的原始字节的 sha256；全链首条为 64 个 0
    pub kind: String,                      // 事件名，取值见 00 §7
    pub principal: Principal,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub generation: Option<GenerationId>,
    pub summary: String,                   // ≤ 200 字符，不含密钥与模型内容
    pub data: serde_json::Value,           // 各事件自己的结构，定义在所属模块
}
```

审计链跨分段连续。计算 `prev` 时对磁盘上上一行去掉结尾 LF 的原始字节直接取摘要，行内空白、键序和 UTF-8 编码均参与计算。见 [T03 §4.3.1](./T03-runtime-storage.md)。

`kind` 用字符串而不是枚举，是为了让旧版本能读新版本写的日志；合法取值由 [00 §7](./00-conventions.md) 的注册表约束，
并有一条测试断言代码里出现的事件名都在注册表中。

### 4.14 签名

把 `capability_signing.rs` 泛化为：

```rust
pub trait Signable: Serialize {
    /// 签名域分隔串，防止一种类型的签名被当作另一种类型的签名。
    const DOMAIN: &'static str;        // "andromeda.grant.v2"、"andromeda.envelope.v2" 等
}

pub fn signing_bytes<T: Signable>(value: &T) -> Result<Vec<u8>, SignatureError>;
// = DOMAIN + "\n" + canonical_json(去掉 signature 字段后的 value)

pub fn sign<T: Signable>(key: &SigningKey, value: &T) -> Result<CapabilitySignature, SignatureError>;
pub fn verify<T: Signable>(ring: &Keyring, value: &T, sig: &CapabilitySignature)
    -> SignatureStatus;
```

`CapabilitySignature { key_id: String, sig: SignatureHex }`（T03-17：会话的信封每条授权一个签名）。**内存里的形式不改变线上的任何字节，大写也一样**：
旧的 `sig` 是普通 `String`，收任何 JSON 字符串；新的收同样的字符串，在线上、`Display` 与 `Debug` 里原样交回。签名产生的规范形式（128 个小写十六进制字符）在内存里存成 64 字节，
其他文本（大写、首尾空白、长度不对、不是十六进制）原样存着。
**验签只认规范形式（协调方 2026-12-13，严格）**：`verify` 与 v1 的 `verify_capability_signature`（都经 `verify_detached`）对规范形式以外的任何文本答 `Malformed`，
包括同一个签名的大写或带空白的写法；读取照旧宽松，这些文本原样读回、原样写出，只是永远验不过。理由：签名的可塑性（同一个签名不该有第二种被接受的文本），且信封只由我们自己的签发器产生。
**这是行为变化**：旧的 `String` 字段经 `hex::decode` 验签，接受大写、忽略首尾空白，所以从前大写或带空白的签名也能验过。每个签发器都产生规范的小写形式：
`sign` 与 v1 的签名都经 `sign_message`（`SignatureHex::from_bytes`），desktop-v0.1 的签名器用 `{:02x}`，`v0.1.0-beta.1` 还没有能力签名，没有别的语言的签名器，所以没有现存的签名受影响。
**受影响的是 v1 的任务准入**：`require_signed` 模式下的 `CapabilityAdmission`（[`tasks/admission.rs`](../../../crates/andromeda-runtime/src/tasks/admission.rs)）验的是外部签发方（持私钥的一方，不是我们的签发器）的 capability 签名；
这样的签发方若写出大写或带空白的十六进制，现在会被拒（`Malformed`），从前能过。仓库里没有 v1 的签发组件，文档也没有描述任何签发方（[`task-control-plane.md`](../../development/task-control-plane.md)：仓库中尚无 capability 签发组件，镜像不配置 keyring，默认 `unsigned_allowed` 不验签），
所以仓库与文档里没有能写出非规范文本的签发方；外部签发方须写出 128 个小写十六进制字符。
同一个签名的非规范文本仍会让含它的授权或信封的 JSON（以及签名字节、摘要）不同，但那样的授权或信封验不过，不会被当作有效。
测试：`tests/v2_signing.rs` 的 `a_noncanonical_signature_reads_back_byte_identical_and_never_verifies`（大写的信封签名与授权签名原样读回、签名字节就是收到的文本的；
大写、前置空白、尾随换行的写法都是 `Malformed`，小写验过），`capability_signing.rs` 的 `a_noncanonical_text_of_a_valid_signature_is_malformed`（v1 的同一规则），
`v1/capability.rs` 的 `signature_hex_reads_back_exactly`。

- v1 的 [`canonical_signing_bytes`](../../../crates/andromeda-core/src/capability_signing.rs) 已使用固定域前缀 `b"andromeda-capability-v1\n"`（末字节为 LF）。前缀后直接拼接类型化 `Capability` 移除顶层 `signature` 后的规范 JSON 字节。签发和验签都保留该字节序列，历史签名继续可验。
- 信任内核的签名密钥种子由 T04 在首次启动时生成并存入 `kernel/keys/`。本 crate 的签名接口使用调用方传入的密钥。
- 密钥 ID 取公钥 sha256 的前 16 个十六进制字符。

这关闭了 v0.1 遗留的“capability 自签发”：签发方是信任内核，私钥在 `kernel/` 下，harness 与工具进程读不到。

### 4.15 与 v1 的兼容

- `ActionPlan` 的 `schema_version` 为 1 时按现有类型解析，行为不变。
- `schema_version` 为 2 时，动作用 `ActionSpecV2 { id, name, action: Action, depends_on, risk, recovery }`；
  不再有 `required_capabilities`（授权由内核按信封匹配）。
- 提供 `impl TryFrom<&ActionSpec> for Action`，把 v1 的 `target` 与 `arguments` 转成带类型的字段；
  转不了的（例如 `host:port` 里端口不可解析）返回错误而不是猜测。
- 公共 JSON 读取入口为 `plan::ActionPlan`（crate 根别名 `VersionedActionPlan`）。它从对象的 `schema_version` 选择解析器，保留原版本，拒绝未知版本。显式调用 `ActionPlanV2::try_from(&v1_plan)` 得到独立的 v2 计划。crate 根原有 `ActionPlan` 继续表示 v1 类型，保持原有调用兼容。
- v1 路径动作使用 `target`。移动还需要 `arguments.destination`。外部服务目标以第一个冒号拆开服务名与操作名。网络端口须为十进制 u16，IPv6 地址须有方括号才能无歧义转换。额外参数、缺失目标、无对应字段的非空推理目标均返回转换错误。v2 计划检查风险下限及依赖图。
- v1 的 `Capability` 仍可用于 `/v1/tasks`，不能出现在信封里。转换计划只迁移动作与依赖，授权由 v2 内核通过信封单独匹配。磁盘上的 v1 任务按原协议读取。

### 4.16 路径布局 `Paths`

[00 §3](./00-conventions.md) 的路径是 Linux 默认值，FreeBSD、Android 各有映射（T15、T16）。为了让任何模块都不写死路径，
本 crate 提供一个纯数据的布局类型（不做 I/O，不探测平台）：

```rust
pub enum InstallLayout { LinuxFhs, FreeBsdLocal, AndroidApp { files_dir: PathBuf, native_lib_dir: PathBuf } }

impl Paths {
    pub fn for_layout(layout: &InstallLayout) -> Result<Self, PathsError>;
    pub fn resolve(layout: &InstallLayout, cfg: &PathsConfig) -> Result<Self, PathsError>;
    pub fn with_home(self, home: impl AsRef<Path>) -> Result<Self, PathsError>;
    pub fn home(&self) -> &Path;
    pub fn workspace(&self) -> PathBuf;
    pub fn bin(&self, exe: Executable) -> Option<PathBuf>;
    pub fn control_socket(&self) -> PathBuf;
    pub fn kernel_dir(&self) -> PathBuf;
}
```

调用方用 `install_layout()` 取得 Linux 或 FreeBSD 编译目标的系统布局，Android 由应用传入 `AndroidApp`。Linux 和 FreeBSD 的 `for_layout` 可直接返回默认路径。部署配置覆盖通过 `PathsConfig` 传给 `resolve`。输入路径必须绝对，不得含 NUL 或 `..` 分量。Android 还需明确给出版本化资产目录 `lib_dir` 与应用使用的 `cache_dir`，缺项报错。各状态子目录随 `with_home` 重新派生，单独指定的工作区或缓存目录继续使用配置值。完整清单见 [paths.rs](../../../crates/andromeda-core/src/paths.rs)。

[CI 检查](../../../tests/ci/check_layout_paths.py) 在源文件和配置中查找 Linux、FreeBSD 安装路径。文档、测试（含 LISA conformance）、路径定义模块，以及实际安装这些绝对路径的 Linux Containerfile 与 systemd 单元可保留字面量。v1 已安装服务和开发环境的目录由同一模块的 `paths::v1` 定义，CLI 与守护进程共用。服务单元测试核对部署值。

### 4.17 失败路径

本 crate 的错误类型都用 `thiserror`，每种校验失败对应一个变体，文案面向操作员而不是开发者
（沿用 v0.1 “把启动失败打印得可读”的做法）。任何解析失败都不得降级为默认值。

## 5. 测试计划

| 类别 | 内容 |
|---|---|
| Golden | 每个新类型一份手写的完整 JSON，锁定序列化结果；改 wire 格式必须同时改 golden 与文档 |
| 拒绝未知字段 | `Action`、`Resource` 的每个变体、`Grant`、`Envelope`、`CallRequest`、`Budget` 各一条 |
| 不变量 | 相对路径、越过根的 `..`、空程序名、含 NUL 的参数、带端口的主机名、非法名称 |
| 锁定表 | 风险下限表；带姿态的隔离满足矩阵（`required` × `level` × `boundary` × 姿态 × 是否隐藏个人数据的全组合） |
| 覆盖判定 | `Grant::covers` 对每种资源的正反例；后缀匹配不得匹配裸域名本身 |
| 预算 | 逐维度用尽、交集、饱和加法 |
| 签名 | 篡改任一字段后验签失败；域分隔串不同则验签失败；v1 签名字节与升级前一致 |
| 兼容 | v1 → v2 动作转换的正反例；v1 的任务记录仍能解析 |
| 属性测试 | 路径归一化、主机匹配（既有评审建议的 property test 目标） |
| 事件名 | 代码中出现的审计事件名都在注册表里 |
| Schema 漂移 | `schemas/v2/` 的 JSON Schema 与 Rust 类型逐项比对（T01-12，见 §6 现状） |

对应验收门：间接支撑 G-S1、G-S3、G-S4（类型层面让违规状态不可表示）。

## 6. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T01-1 | 现有文件移入 `v1/`，crate 根 re-export 不变，全部既有测试通过 | — | M1 | 0.5 人日 |
| T01-2 | ID、名称类型、`Principal` | T01-1 | M1 | 1 人日 |
| T01-3 | `Action` 及不变量、风险下限表 | T01-2 | M1 | 2 人日 |
| T01-4 | `Resource`、`Grant`、`covers` | T01-3 | M1 | 3 人日 |
| T01-5 | `Budget`、`Usage` | T01-2 | M1 | 1 人日 |
| T01-6 | `Envelope`、`CallRequest`、`Decision` | T01-4、T01-5 | M1 | 2 人日 |
| T01-7 | `IsolationAttestation`、`Posture`、带姿态的满足判定 | T01-2 | M1 | 2 人日 |
| T01-8 | 签名泛化，保持 v1 字节兼容 | T01-4 | M1 | 2 人日 |
| T01-9 | `TaintState`、`AuditRecord` | T01-2 | M1 | 1 人日 |
| T01-10 | `Ring`、`ChangeClassification`、`HarnessKind`、`HarnessChange` 的风险下限 | T01-3 | M2 | 1.5 人日 |
| T01-11 | v1 → v2 转换与 `ActionPlan` schema 2 | T01-3 | M1 | 1.5 人日 |
| T01-12 | `schemas/v2/` 下的 JSON Schema 与漂移测试 | T01-6、T01-10 | M2 | 2 人日 |
| T01-13 | `Paths` 与 `InstallLayout`；硬编码路径的 CI 检查 | T01-1 | M1 | 1.5 人日 |
| T01-14 | `coverage_units`、严格度比较函数、`ProgramSelector`、保留环境变量名校验 | T01-3、T01-4 | M1 | 1.5 人日 |

**现状（T01-12）**：[`schemas/v2/`](../../../schemas/v2/README.md) 下 15 个 JSON Schema（2020-12）文件。14 个对应 §4 的线上类型：`Action`、`ChangeClassification`、`Resource`、`Grant`、`Budget`、`Usage`、`Envelope`、`CallRequest`、`Decision`、`IsolationAttestation`、`Posture`、`TaintSource`、`TaintState`、`AuditRecord`；
`common.schema.json` 只放共用定义（00 §5 的标识与名称、整数宽度、时间、绝对路径、`Principal`、签名）。文件之间用相对 `$ref` 引用。

漂移测试在 [`tests/v2_schemas.rs`](../../../crates/andromeda-core/tests/v2_schemas.rs)，沿用 v0.1 对 HCM schema 的做法，只加一个开发依赖 `regex`（`Cargo.lock` 里已有）。测试自带一个校验器，只实现这些文件用到的关键字，遇到其他关键字直接报错。对每个类型取 golden 的完整与最小样例，检查：

- 样例通过 schema 且能反序列化；Rust 再序列化的结果须带齐 schema 声明的每个属性，也不能多出字段；
- 每层对象加一个未知键，serde 与 schema 都拒绝（`vars`、`data` 这类开放映射除外）；逐个删键，serde 接受当且仅当 schema 接受，以此锁定必填与可选，含 schema 能表达的跨字段规则（任务来源至少有 `task` 或 `external_ref`，`ask` 判定必带 `approval`，审计 `seq` 为 1 时 `prev` 全为 0）；
- 测试列出的边界两侧两边结论一致：整数宽度（`u8`、`u16`、`u32`、`u64`），`summary`、污点 `reference`、`external_ref` 的长度，授权、污点来源、软件包操作的数量；
- 标识的 `pattern` 与长度边界逐值对照 Rust 解码器（#322 评审）：`secret_name`、`item_name`、`provider_id`、`uuid_v4`、包名、主机后缀，取边界上、内、外的值和模式允许或拒绝的字符；
- 解码器也接受位置数组的类型正好是测试里 `ARRAY_FORMS` 列出的那些（见下）；
- 字符串枚举与联合标签的取值表等于 Rust 的变体，靠穷尽 `match` 保证新增变体在测试和 schema 列入之前编译不过。

`pattern` 用 `regex` 求值（这些模式在它与 ECMA-262 里含义相同）；`format` 只是注记（`date-time` 另有 `pattern`）。路径归一化、保留环境变量名、主机与后缀的标签语法（后缀以点开头、至少两个标签已写进 schema）、环与类的一致、`expires_at` 晚于 `issued_at`、未评级拒绝的原因码、签名等由解码器检查，schema 不表达。
schema 比解码器更严的有四处，前三处是有意的：`CallRequest` 的动作按提议解码，数量与动作不变量由 `validate_actions` 判为拒绝（§4.8）；`ChangeClassification` 按解码 `Action` 时 `validate()` 的要求写（`kinds` 非空、包名合法、出网条目非空），单独解码归类不调用 `validate()`；时间戳须以 `Z` 结尾（00 §4.1）。
第四处是已知的宽松：schema 都写 `type: object`，而 serde 为结构体与内部标签枚举派生的解码也接受按字段顺序排列的数组。
`Action`、`CapabilitySignature`、`ChangeClassification`、`EnvPolicy`、`ExecLimits`、`Grant`、`GrantSource`、`HostPattern`、`Resource`、`SandboxFeature`、`SessionOrigin` 这 11 个类型如此，单独解码或嵌套时都是；只有三处嵌套字段经 `encoding::object` 读、在那里拒绝数组：`Action::Execute.limits` 与 `ExecConstraints.limits`（`ExecLimits`），以及 `Envelope.signature`（`CapabilitySignature`）。
两种写法过同样的检查，摘要按 Rust 再序列化的对象计算，所以结论不变；这不是契约，客户端须发送对象。测试的 `ARRAY_FORMS` 锁定这张表，但它只探测顶层类型；
嵌套的三处例外由 `tests/v2_sessions.rs` 的 `request_and_decision_require_named_json_objects`（`Action::Execute.limits`、`Envelope.signature`）与 `exec_constraints_limits_refuse_the_array_form`（`ExecConstraints.limits`）锁定。

## 7. 完成定义

- `cargo test -p andromeda-core` 全绿，既有 49 个测试一个不少；
- 每个对外类型都有 golden 测试和拒绝未知字段测试；
- 风险下限表与隔离满足矩阵有逐项锁定测试；
- `cargo clippy -p andromeda-core --all-targets -- -D warnings` 无告警，不含 `unsafe`；
- 本文档与代码一致，改了类型就改了文档。

## 8. 未决问题

1. `Execute.program` 允许非绝对路径时，由谁做 PATH 解析、解析结果是否写回审计。倾向：执行器解析，并把解析后的绝对路径写入 `exec.started`。
2. `ModelCall` 是否需要带预估 token 数以便事前预算检查，还是只做事后计量加硬上限。倾向：事后计量，网关侧对单次请求的 `max_tokens` 做上限。
3. `HostPattern::Suffix` 是否需要公共后缀表防止 `.com` 这类过宽的后缀。倾向：需要，至少拒绝不含第二个点的后缀。
4. `Envelope` 的默认有效期。倾向：交互式 12 小时，自驱类 1 小时，可在 `harness.toml` 调整。
