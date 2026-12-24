# T03 · 运行时与存储（`andromeda-runtime`）

> 所属：技术模块。里程碑：M1 实现（状态卷与迁移、会话存储、审计、用量、逐调用授权接口），M2 补离线接口、导出与按会话追加授权。
> 先读：[00 共享约定](./00-conventions.md)（§3.3、§4.3、§4.4、§7）、[T01 核心契约](./T01-core-contracts.md)（§4.6–§4.8、§4.11、§4.13）、
> [T02 策略](./T02-policy.md)（§4.6、§4.7、§4.12）、[T04 守护进程](./T04-daemon.md)（§4.3、§4.8）、[目标架构 §8.1](../02-target-architecture.md)。

## 1. 目的与范围

本 crate 是信任内核的持久化层，也是逐调用授权的落盘点。范围：

- 状态卷 `kernel/` 下本模块拥有的目录、`VERSION` 文件与只进不退的迁移框架；
- 会话存储：信封与追加式事件日志、组提交与 fsync 策略、检查点、崩溃恢复、内存索引、信封重签、过期与清理；
- `SessionService`：把 T02 的 `Verdict` 落盘并组装成 T01 的 `Decision`，对接 T04 的确认代理；
- 审计日志：分段、轮转、哈希链、校验、保留、导出、按主体脱敏；
- 用量计数的持久化（T05 网关与 F05 预算使用）；
- 继续服务 `/v1/tasks` 的 v0.1 `FileTaskStore`；
- 上述端点的 wire DTO 与 golden 测试（处理函数与路由在 T04）。

**不在范围内**：判定逻辑（T02）、信封签名密钥与签发（T04 持有密钥，经本文 §4.7 的 `EnvelopeIssuer` 调用）、待确认事项的存储（T04 的 `kernel/approvals/`）、
代际与变更暂存（T08 的 `generations/`、`kernel/changes/`，不在本模块的存储里）、价格表与网关计量语义（T05）。

## 2. 依赖关系

| 方向 | 模块 | 关系 |
|---|---|---|
| 依赖 | T01 | `SessionId`、`CallId`、`Envelope`、`CallRequest`、`Decision`、`Effect`、`Budget`、`Usage`、`TaintState`、`TaintSource`、`AuditRecord`、`Posture`、v1 的 `OutcomeStatus`、`Evidence` |
| 依赖 | T02 | `evaluate`、`evaluate_model_call`、`RuleSet`、`EvalContext`、`Verdict`、`ApprovalSubject`、`ApprovalFacts` |
| 依赖（经 trait 反转） | T04 | 信封签发与验签（`EnvelopeIssuer`）、确认代理（`ApprovalPort`）、当前上下文（`KernelContext`）。trait 定义在本 crate，T04 实现，避免 crate 环 |
| 依赖（经 trait） | T05 | 已存密钥值的逐字匹配器（`SecretMatcher`），用于落盘前清洗来自 harness 的文本 |
| 被依赖 | T04 | 启动第 4、6 步；挂载本文 §4.8 的端点；全部模块的审计写入经 T04 传入的 `AuditLog` 句柄 |
| 被依赖 | T05、T06 | `SessionService::model_call`、`exec_started` 与 `UsageTicket`（预算判定与用量预留） |
| 被依赖 | T08、T10 | 审计写入；T10 rescue 与 `state export` 链接离线接口（§4.7.4） |

外部依赖：沿用 `fs4`、`sha2`、`serde_json`、`chrono`、`uuid`、`thiserror`；新增 `tokio`（仅 `sync` 特性，用于应答的 oneshot）；dev 依赖 `proptest`、`criterion`。

## 3. 现状

| 项 | 位置 | 事实 | v0.2 处理 |
|---|---|---|---|
| 任务存储 | [`store.rs`](../../../crates/andromeda-runtime/src/tasks/store.rs) | 每个 revision 一个完整 JSON；`commit`（206–213 行）= 写 revision 文件（`sync_all` + rename + 目录 fsync）→ 写 `.latest` 指针（同样两次 fsync）→ 压实；跨进程锁 `.lock`（fs4）；打开时清理 `.tmp` 孤儿；5 个测试 | 原样保留给 `/v1/tasks`（§4.6） |
| 任务服务 | [`service.rs`](../../../crates/andromeda-runtime/src/tasks/service.rs) | `evaluate`（434–479 行）读整条记录、追加事件、整条重写；事件内嵌在记录里只增不减。v0.1 文档记录了实测：1000 条事件时单条记录 224 390 B（[task-control-plane.md](../../development/task-control-plane.md) “读取形状与事件上界”） | 每次写入的代价随历史线性增长，不能用于逐调用授权的热路径；这就是 [02 §8.1](../02-target-architecture.md) “事件改为追加式日志” 的原因 |
| 准入 | [`admission.rs`](../../../crates/andromeda-runtime/src/tasks/admission.rs) | `CapabilityAdmission` 无 `Default`；`admit`（98–118 行）先查长度上界再验签 | 思路沿用：载入信封时先确认授权数 ≤ 256 再逐条验签 |
| wire 层 | [`andromeda-taskd/src/wire.rs`](../../../crates/andromeda-daemon/src/wire.rs) | 处理函数只序列化 DTO；`task_json_shape_is_locked`（585 行）用手写完整 JSON 锁定 | 本文全部端点照此办理（§6） |
| 阻塞调用 | [`andromeda-taskd/src/lib.rs`](../../../crates/andromeda-daemon/src/lib.rs) 229 行 | 存储调用都进 `spawn_blocking` | v1 路径沿用；v2 热路径改为专用写者线程（§4.11） |
| 审计 | — | 仓库里没有审计日志、哈希链、导出；v0.1 文档明确写着 “正式 audit ledger 需要……哈希链……独立导出” 未实现 | 本文新增 |

## 4. 设计

### 4.1 源码布局

```text
crates/andromeda-runtime/src/
├── lib.rs              # 继续 re-export v0.1 的全部公开项
├── tasks/              # v0.1 的 service.rs、store.rs、admission.rs 原样移入
├── volume.rs           # VERSION、目录初始化、迁移框架
├── chain.rs            # ChainedLog：带 seq 与 prev 哈希链的 JSONL 追加文件，含尾部修复
├── writer.rs           # 单写者线程、组提交、持久性等级、故障注入点
├── audit/{mod,segment,query,export,redact}.rs
├── session/{mod,record,state,checkpoint,cache,service}.rs
├── usage.rs            # 用量账本、聚合、UsageTicket
└── wire.rs             # 本文 §4.8 的 DTO 与 golden 测试（不依赖 axum）
```

### 4.2 状态卷布局、`VERSION` 与迁移

本模块在 [00 §3.3](./00-conventions.md) 的 `kernel/` 下拥有以下内容（目录 0700、文件 0600，属主 `andromeda`，**文件一律以 `mode(0o600)` 显式创建**，不依赖 umask）：

```text
$ANDROMEDA_HOME/VERSION                   0644  十进制整数加换行，如 "1\n"；原子替换
$ANDROMEDA_HOME/kernel/
├── migrations/journal.json               进行中或待补审计的迁移；work/<to>/、backup/<from>/ 为迁移暂存
├── sessions/open/<session-id>/           events.jsonl（权威）、checkpoint.json（可重建）
├── sessions/closed/<session-id>/         关闭后整目录 rename 过来；保留期满删除
├── sessions/links/<sha256(client_ref)>.json  Web 引用的链接（占用者、前任与污点，§4.8）；不随保留期删除
├── audit/<first_seq:020>.jsonl           审计分段，文件名是该段首条记录的序号（20 位补零）
├── audit/head.json                       最近一次落定的链尾 {seq, hash, segment, offset}，仅用于加速启动校验
├── audit/anchors.jsonl                   清理锚点 {pruned_through_seq, last_hash, ts}；隔离与全量校验的标记行（§4.4.2）
├── audit/quarantine/<ts>/                链中段断裂时被隔离的分段（§4.4.3）
├── tasks/                                v0.1 FileTaskStore 根目录（格式不变）
└── usage/ledger/<YYYY-MM-DD>.jsonl       用量账本（UTC 日切分）；usage/aggregates.json 为折叠快照
```

`kernel/approvals/` 属于 T04，`kernel/changes/` 属于 T08，本模块不读写。

**迁移框架**：

```rust
pub const CURRENT_VOLUME_VERSION: u32 = 1;           // v0.2.0 的状态卷 schema
pub struct Migration {
    pub from: u32,                                    // to 恒为 from + 1
    pub name: &'static str,
    pub touches: &'static [&'static str],             // 本级读写的路径（相对 $ANDROMEDA_HOME），空间预检按其大小计
    pub prepare: fn(&MigrationCtx) -> Result<Prepared, String>, // 只写 work/<to>/，不改可见内容；可重复执行
}
pub struct Prepared { pub remove: Vec<PathBuf> }     // 提交时只移走、不替换的原文件
pub static MIGRATIONS: &[Migration] = &[];           // v0.2.0 不带任何迁移；第一条将是 1 → 2
/// T04 启动第 4 步。调用方已持有 kernel/.lock。路径全部取自 `Paths`（00 §3）。
pub fn ensure_volume(paths: &Paths, now: DateTime<Utc>) -> Result<VolumeStatus, MigrationError>;
pub enum VolumeStatus { Initialized { version: u32 }, Current { version: u32 },
                        Migrated { from: u32, to: u32, steps: Vec<StepReport> } }
pub fn pending_audit(paths: &Paths) -> Result<Option<Journal>, MigrationError>;      // 第 6 步：补写 volume.migrated
pub fn clear_pending_audit(paths: &Paths) -> Result<(), MigrationError>;
pub fn note_successful_start(paths: &Paths, now: DateTime<Utc>) -> Result<Vec<u32>, MigrationError>; // 第 14 步
pub fn list_backups(paths: &Paths) -> Result<Vec<Manifest>, MigrationError>;         // rescue restore-backup 第 1 步
pub fn restore_backup(paths: &Paths, target: u32, now: DateTime<Utc>) -> Result<Restored, MigrationError>;
```

`prepare` 把每个新文件写到 `work/<to>/<相对路径>`，即它提交后的位置。提交由框架完成，不由迁移自己写：框架先按 `work/<to>/` 里的文件与 `Prepared.remove`
先同步暂存的每个文件，再生成 `backup/<from>/manifest.json`（F07 §5.2，含被移走文件的 sha256 与提交要新建的目录），再逐个 `rename`：原文件 → `backup/<from>/<相对路径>`（仅当备份里还没有它，且它的 sha256 仍与清单相同，
否则说明准备之后有人改过它，该级以 `migration_failed` 停下），暂存文件 → 原位。每个 `rename` 在源不存在时跳过，所以提交天然幂等，清单也不会漏记被替换的文件。
迁移**只能改 `kernel/`**（`lisa/`、`workspace/` 等对别的主体可写，F07 §4.5 也规定迁移不碰 LISA 域），且不得暂存或移走 `VERSION`、`kernel/.lock`、`kernel/audit/`、`kernel/migrations/`，
不得用 `..`、绝对路径、符号链接或非普通文件；在准备、提交与撤销时，从 `$ANDROMEDA_HOME` 到每个文件的每一级目录都必须是真实目录而不是符号链接。违反时该级以 `migration_failed` 失败、卷不变。
新建的目录与写下的文件都显式设 mode（不受 umask 影响：`VERSION` 0644，其余文件 0600、目录 0700，卷根 0755），新建目录后同步其父目录。

| 情形 | 行为 |
|---|---|
| `VERSION` 不存在且 `kernel/` 下本模块的目录里没有任何文件 | 首次初始化：建 §4.2 的目录，最后写 `VERSION = CURRENT`。只有空目录说明上次初始化中途崩溃，照常继续 |
| `VERSION` 不存在但目录已有内容 | 拒绝启动（`MigrationError::Unversioned`），不猜版本 |
| `VERSION` 不是一个十进制正整数（可带一个换行） | 拒绝启动（`volume_version_invalid`） |
| `VERSION == CURRENT` | 检查 `journal.json`：若有“已完成待补审计”的记录，交给第 6 步补写 `volume.migrated`；缺失的自有目录补建 |
| journal 为 `commit`、`from == VERSION` 而 `to > CURRENT` | 拒绝启动（`CommitUnfinished`，`migration_failed`）：卷的一部分可能已是新格式，本版本不认识那一级迁移。只有开始它的版本能完成它，或用 `rescue restore-backup` 撤销。v0.2.0 是以后每个版本的“旧镜像”，所以从现在起就必须这样 |
| `VERSION < CURRENT` | 按 `MIGRATIONS` 逐级执行。每级：写 journal `{from,to,phase:"prepare"}` → 清空 `work/<to>/` → `prepare` → 写清单 → journal 改 `commit` → 提交 → 清单记 `committed_at` → 原子写 `VERSION = to` → journal 改 `done_pending_audit`。上一次未补审计的级数并入本次的 journal，审计一次写全 |
| `VERSION > CURRENT` | 拒绝启动（`VersionTooNew`），卷内不改任何文件：不支持降级镜像。7 天内可用 `rescue restore-backup` 撤销迁移，之后用升级前的 `state export`（F07 §3.6） |
| `$ANDROMEDA_HOME/.import-*` 存在 | 拒绝启动（`ImportPending`，`import_pending`）：`state import` 的暂存目录与 journal 还在，导入进行中、被中断或刚完成未清理；只有重跑 `state import` 能完成或撤销它（T10-18，`volume::import_pending`，先于读 `VERSION` 检查） |
| 崩溃恢复 | journal 为 `prepare`：清空 `work/<to>/` 重做；为 `commit`：重跑提交（幂等）；为 `commit` 而 `VERSION` 已是 `to`：提交已完成，只补 journal。`VERSION` 只在提交成功后才改，所以它永远是“旧值或新值” |
| 撤销进行中 | journal 为 `undo`：拒绝启动（`migration_failed`），提示重跑 `rescue restore-backup` |
| journal 的阶段本版本不认识 | 拒绝启动（`JournalUnknown`，`migration_failed`）。journal 与清单都宽松读取（忽略未知字段），格式由 golden 测试冻结，供旧版本的 `rescue` 读新版本写下的记录 |
| 失败 | 保留 `VERSION` 与 journal（含错误），拒绝启动（T04 第 4 步）。预检：可用空间 < 2 × `touches` 的数据量时直接失败（`insufficient_space`），不写 journal |

迁移链必须连续（测试断言 `MIGRATIONS[i].from == i + 1` 且最后一级到 `CURRENT`；启动时同样检查）。`backup/<from>/` 保存被移走的原文件，
在新版本第一次成功启动（第 14 步调 `note_successful_start`，清单记 `first_started_at`）满 7 天后删除。同一调用还删掉中断留下、没有 journal 指向的东西：
没有已提交清单的 `backup/<from>/`、`work/<to>/`，以及超过 7 天的 `undone/` 条目（其中可能有密钥的旧副本）。
迁移永不改写已有审计记录（见上），所以撤销迁移不会破坏哈希链；`volume.migrated` 仍不在第 4 步写，而在第 6 步审计打开后、`daemon.started` 之前补写：
`data = {"from":1,"to":2,"steps":[{"name":"…","ms":120,"files":3}],"backup":"kernel/migrations/backup/1"}`（多级时 `backup` 指第一级，每级各有 `backup/<from>/`）。
v0.1 的 taskd 状态在 `/var/lib/andromeda-taskd`，不在状态卷内，不做自动迁移；`FileTaskStore` 格式未变，需要时可手工拷入 `kernel/tasks/`。

**撤销**（F07 §4.5 的 `rescue restore-backup`，调用方持有锁并已审计 `rescue.invoked`）：先处理未完成的迁移——停在 `prepare` 的直接丢弃（可见内容没变）；
停在 `commit` 的按清单撤销已做的部分，`VERSION` 不变（目标等于当前 `VERSION` 时到此为止）：还没被移走的原文件留在原位不验摘要（提交正是因为它在准备之后被改过才停下的，撤销不碰它）；
清单缺失而备份目录里有文件时拒绝（`BackupMissing`），不删可能唯一的原件副本；同一轮里此前已完成、尚未补审计的级数改记为 `done_pending_audit`，下次启动照样补写 `volume.migrated`。
目标为 0 或高于当前 `VERSION` 时在动任何东西之前就拒绝。再校验从当前 `VERSION` 到目标的每一级都有已提交的清单、
清单路径合法、被移走的每个文件在备份里是普通文件且 sha256 相符，任何一项不符都不改任何东西（`restore_refused`）；然后从高到低逐级：journal 记 `undo` →
迁移新建的文件与被替换后的新文件移到 `kernel/migrations/undone/<to>-<UTC 时间>/` → 原文件从备份 `rename` 回原位 → 删除提交新建且已空的目录 → 原子写 `VERSION = from` → 删除 `backup/<from>/`。
中断后重跑同一命令即可完成：journal 记着进度与 `undone` 目录，每个 `rename` 在源不存在时跳过。

**现状（T03-2）**：[`volume.rs`](../../../crates/andromeda-runtime/src/volume.rs) 按上文实现，[`tests/volume.rs`](../../../crates/andromeda-runtime/tests/volume.rs) 覆盖：
首次初始化与中途崩溃后继续、`VERSION` 的各种非法写法、F07-A9（卷较新时拒绝且所有文件的内容、权限与 mtime 不变）、F07-A10（`prepare` 失败后
`kernel/migrations/` 以外逐字节不变，下次从空的 `work/` 重做）、两级迁移的结果、备份与清单、提交中每一个 `rename` 之前崩溃后重启结果都与不中断相同、
`VERSION` 写后崩溃、准备中崩溃（暂存之后、写第一份清单的临时文件时）、迁移试图暂存或移走审计记录、`VERSION`、journal、`kernel/` 以外的路径、`..`、绝对路径与符号链接均被拒绝、
准备、提交、撤销三个阶段父目录是符号链接时都拒绝且链接指向的目录不变、原位是符号链接时不跟随、准备之后被改过的文件不被替换、空间预检、
旧版本在提交到一半的卷上拒绝启动且 `restore-backup` 把半个提交撤销到逐字节相同、撤销的完整往返（撤销后卷与迁移前逐字节相同，含提交新建的目录，再启动会重新迁移）、
撤销的各种拒绝（篡改的备份、越界的清单或 journal 路径、缺一级备份）、撤销中每一个 `rename` 之前崩溃后重跑、7 天保留期与残留清理，以及 journal、清单与 `volume.migrated` 数据的 golden。
崩溃点由 `Faults`（`crash_in_prepare`、`crash_writing_manifest`、`crash_after_renames`、`crash_before_version`、`crash_after_version`）注入，§6 的 M1–M4 由此覆盖；
`Faults`、`Options`、`ensure_volume_with` 与 `restore_backup_with` 只在 `fault-injection` 特性下公开，生产构建只有 `ensure_volume` 与 `restore_backup`（T03-12，§6 现状）。与设计稿的差异：设计稿让每级迁移自己提供幂等的 `commit`，现改为框架统一提交，
理由是清单（F07 §5.2）必须与实际移动的文件一致、受保护路径只能在一处强制，而且由各迁移手写的 `commit` 很难对每个崩溃点都幂等；`MigrationStats` 因此不再需要。
接入 T04 启动第 4、6、14 步随 T04-4，`rescue restore-backup` 的命令行随 T10。

### 4.3 会话存储

#### 4.3.1 通用的链式 JSONL

会话日志、审计分段、用量账本共用一个原语 `ChainedLog`：一行一条记录，以 `\n` 结尾，`seq` 从 1 连续递增，
`prev` = 上一行原始字节（不含换行）的 sha256 十六进制，首条为 64 个 `0`（与 T01 `AuditRecord.prev` 相同规则；审计跨分段连续）。
会话日志与账本的行形如 `{"v":1,"seq":…,"ts":"…","prev":"…","rec":{"type":"…",…}}`：`rec` 是带 `type` 标签的枚举，
每个变体 `deny_unknown_fields`（不用 `flatten`，因为 serde 的 `flatten` 与 `deny_unknown_fields` 不能同用）。

**现状（T03-3）**：[`chain.rs`](../../../crates/andromeda-runtime/src/chain.rs) 的 `ChainedLog`。每行必须是以 `{` 开头、带 `"v": 1`、`seq`、`prev` 的 JSON 对象，单行不超过 1 MiB；
记录其余部分由所属模块的 `accept` 函数检查，**追加时与打开时都执行**。新文件以 `create_new` 加 `mode(0o600)` 创建，从不覆盖已有文件，创建后同步所在目录；目录同步失败时删掉刚建的空文件再报错，下一次创建（审计轮转、账本换日）因而不会一直被 `File exists` 挡住。

按行分类：完整（以 `\n` 结尾）且以任何 JSON 值开头的行都是“整行写下的”，因为记录的任何严格前缀都不是合法 JSON；其中恰好是一个 v1 链记录对象的是**记录**，
其余（数组、`v ≠ 1`、缺字段、一个记录后面还跟着字节，即被删掉了换行）是**异物**。不完整的行、全是零的块、零块后面接着某条记录的结尾（脏页乱序落盘）、超长行都是**残渣**。

| 第一处不合格是 | 其后还有记录或异物 | 结果 |
|---|---|---|
| 残渣 | 没有 | 尾部撕裂：`open` 截到它的起点并 `fsync`，报告丢弃的字节数 |
| 残渣 | 有 | 中段断裂（`ChainError::Broken`），不改文件 |
| 接不上链（`seq`、`prev`）或不过所属模块检查的记录，或异物 | 不论 | 中段断裂 |

第三行比 §4.4.3 第 4a 步更严：崩溃留不下一条完整的 JSON 行，所以即使它是最后一行也不截断。§4.4.3 第 3 步的 `v ≤ 1` 实现为 `v = 1`（版本 0 从未定义）。

- **`open` 会修复文件，调用方必须持有 `kernel/.lock`**（守护进程，或守护进程停止时的离线工具）；只读的 `chain::verify` 走同样的分类但从不改文件，供 `audit verify` 与 rescue 在守护进程运行时使用。
- **毒化**：写入、同步或截断出任何 I/O 错误后，该句柄拒绝一切后续调用（`ChainError::Poisoned`），直到调用方丢弃它并用 `reopen`/`open_from` 从最后一条已提交记录重新打开。
  写入失败时尽力截掉半条记录；同步失败后不再信任重试的同步结果（Linux 上重试可能“成功”而数据并未落盘）。
- **打开时已有的内容不算已落盘**：写它的进程可能在同步之前就死了，读回来的是页缓存，断电仍会丢。所以 `open`、`open_from` 之后 `is_durable` 为假（截过残尾的除外，截断本身同步了文件），
  直到第一次 `sync` 真的执行 `sync_data`；`Writer::start`、`add_log` 接手日志时的同步因此有效，之后失败才有一个可信的截回点。会话恢复在写检查点、移入 `closed/` 之前同样先同步日志（§4.9.1）。
- **保存的链尾**：`open_from` 与 `truncate_to` 先核对给定的 `head` 确实落在一行末尾，且该行的 `seq` 与哈希相符，否则返回 `StaleHead`，调用方退回全量遍历（§4.4.3 第 2 步）。
- 测试：在**每个字节偏移**截断后重开；在每个截断点后补零块；翻转最后一条之前任一字节**都被发现**（§6 P3）；删掉最后两条之间的换行被发现；零块加记录结尾判为撕裂；
  数组、`v: 2`、缺字段、裸数字等完整行不被当作残尾；超长尾不整读进内存；注入半写后句柄毒化、重开后续写；`verify` 不改文件；所属模块检查在追加时生效；过期的链尾被拒。

#### 4.3.2 会话日志的记录

信封没有单独的文件：完整的 T01 `Envelope` JSON 嵌在 `opened` 与 `resigned` 记录里，日志是唯一权威，检查点只是缓存。
这样重签是一次追加，而不是“写文件 + 写日志”两步，崩溃时不存在两者不一致的窗口。

| `type` | 何时写 | 字段（全部必填，可空的写 `null`） | 持久性 |
|---|---|---|---|
| `opened` | 创建 | `session`、`origin`、`requested_mode`、`parent`、`created_by`、`client_ref`、`rules_digest`、`inherited_taint`、`envelope`、`audit_seq`；接续已关闭 Web 会话（任何关闭原因）的另有 `predecessor` 与 `inherited_dropped`（§4.8，没有时省略）；`call_key`（32 个十六进制字符，创建时随机，窗口外调用的过滤器的密钥，§4.7.2；T03-17 之前写的日志没有） | 同步 |
| `call` | 每次授权判定 | `tool`、`request_digest`、`input_digest`、`durability`、`charges[{grant,usage}]`、`newly_confirmed[{origin,kind,target}]`（T02 `ConfirmKey`，§9 第 12 条）、`decision`（完整 T01 `Decision`，含 `audit_seq`）、`execute`（放行且含 `Execute` 时为 `{action, egress_hosts, granted_personal}`，否则 `null`）；经批准放行时另有 `used_approval`（所用的批准）与 `session_grants`（按会话批准时追加的资源，§4.9.2 第 ⑨ 步，T03-16），没有时省略 | 见 §4.11 |
| `outcome` | 结果上报 | `call`、`status`、`authorized`、`started_at`、`finished_at`、`exec`、`exit_code`、`output_bytes`、`output_digest`、`evidence[]`（v1 `Evidence`，清洗后）、`error`、`audit_seq` | 见 §4.11 |
| `tainted` | 标记污点 | `sources[]`（T01 `TaintSource`）、`via_child`、`dropped_total`、`audit_seq`；由已关闭前任（或其子代理）的迟到污点转来的另有 `via_predecessor`（§4.8，没有时省略） | 同步 |
| `resigned` | 重签 | `reason`（`generation` / `posture` / `approval_grants`）、`envelope`、`usage_carry[{from,to}]`（本内核写空表：同一资源的授权沿用原 ID，§4.9.3）、`kept_rules[]`（确认键保留的规则，T02 `kept_confirm_rules`）、`audit_seq` | 同步 |
| `closed` | 关闭 | `reason`（`harness` / `operator` / `expired` / `parent_closed` / `resign_failed` / `idle`（子代理闲置，§4.5）；`corrupt` 只出现在审计里，见 §4.3.4）、`by`、`message`、`cascade[]`、`audit_seq` | 同步 |
| `executed` | 执行器开始运行放行的 `Execute`（`consume_execute`） | `call`、`exec`；没有自己的审计记录（执行器写 `exec.started`），恢复按审计截断时视为 0 | 同步 |

`request_digest = sha256_hex("andromeda.call.v2\n" + canonical_json(CallRequest))`，用于幂等重放（§4.9.2）。
每条 `call` 记录与对应的 `call.authorized` 审计行均保留 T01 的显式 `risk`。未评级的拒绝写 `null`，按 call ID 重放时返回同一值。

`charges` 只记 `Verdict.charges` 里的调用计数（`uses`、`requests`）；资源类用量（token、墙钟、出网字节）记在用量账本（§4.5）。
证据是 harness 的自述，只存在会话日志里（有界，§4.8）；进 `call.outcome` 审计的只有条数。

```json
{"v":1,"seq":812,"ts":"2026-12-03T15:21:07.104Z","prev":"9c1e…","rec":{"type":"call","tool":"bash",
 "request_digest":"5f2a…","input_digest":"e3b0…","durability":"batched",
 "charges":[{"grant":"4d0f…","usage":{"uses":1}},{"grant":null,"usage":{"uses":1}}],"newly_confirmed":[],
 "decision":{"call":"7979a783-…","effect":"allow","risk":"l2_strong_isolation","reasons":[],"approval":null,
   "constraints":{"profile":"workspace","limits":{"wall_seconds":600,"cpu_seconds":null,"memory_bytes":2147483648,
   "max_processes":512,"output_bytes":1048576},"network":"allowlist","write_roots":["/workspace"]},"audit_seq":48236}}}
```

#### 4.3.3 内存状态与检查点

```rust
pub struct SessionState {
    pub id: SessionId, pub created_at: DateTime<Utc>, pub created_by: Principal,   // Harness 或 Kernel
    pub origin: SessionOrigin, pub parent: Option<SessionId>, pub children: BTreeSet<SessionId>,
    pub closed: Option<ClosedInfo>,
    pub envelope: Arc<Envelope>,
    pub taint: TaintState,
    pub usage: Usage,                                   // 调用计数 + 账本里本会话的资源用量
    pub grant_usage: BTreeMap<CapabilityId, Usage>,
    pub confirmed: BTreeSet<ConfirmKey>,                // once_per_session 已确认的 (来源, 动作种类, 目标)
    pub recent: RecentCalls,                            // 最近 1024 次调用：CallId → CallEntry{request_digest, decision, outcome}
    pub calls_total: u64,
    pub seq: u64,                                       // 已折叠的最后一条记录的 seq
}
```

`checkpoint.json` = `{"v":1,"session":…,"through_seq":N,"through_offset":…,"through_hash":…,"state":<SessionState 的序列化>}`。
会话服务在每 1000 条记录、关闭时、正常停机时、逐出缓存时写检查点（各用一个独立的临时文件 → `sync_all` → rename → 目录 fsync），不阻塞任何应答。
它在会话锁内取状态与写者给出的该日志 head，`state.seq ≠ head.seq` 时拒绝写入，所以检查点里的状态与 head 指的是同一条记录（原设计让写者线程写，改为这种绑定，写者不必理解会话状态）。
只有 `v = 1`、`session` 与 `state.id` 都是本会话、`state.seq = through_seq`、`through_*` 指向日志里以该 seq 与哈希结尾的那一行时才从检查点续放；之后每行必须是下一个 seq 且能折叠进去。
任何一条不满足（损坏、过时、状态落后或超前、续放出错），都丢弃检查点从头重放。
检查点与日志不符只是缓存未命中，不是损坏的证据：日志最后一条记录被改，检查点的 `through_hash` 不再对上，载入就丢掉检查点、从头重放，而链看不出这一条
（后面没有记录给它作哈希）。所以改最后一条记录发现不了，与每个读者、与 `verify_session_logs` 一样（#364 评审）。关闭会话的日志在读取时总是从创世起整条验链（§4.9.1）。

**每种读取验了什么**（发布项 18 起）：
- **启动恢复**：每个打开会话的日志从创世起整条验链并折叠（T03-6），坏的按 §4.3.4 搁置。
- **完整读取**：关闭会话的载入与 `GET`、`GET ?calls=` 超出窗口（`find_newest`）、冷路径的整条扫描回退，都从创世起整条验链；坏的搁置。
- **载入打开的会话**：从检查点续放，检查点之前的字节已由本次启动恢复从创世起验过。
- **冷路径经调用索引的查找**（§4.4.6）：只读点名该调用的块与未封口的尾部，每一行都对内核持有的哈希核对（块首之前与块末的哈希、尾部末尾为写者最后确认的记录）；
  答案依赖的每个字节都验过，被改动就搁置、`Corrupt`，不会给出错的答案。它**不检查**没读的块。
  **这是取舍**：查找因此只要几毫秒，代价是没读的块里的改动，要等到下一次完整读取（上一条）或下一次重启的启动恢复才会被发现；
  一个打开的会话若一直没有完整读取、内核也不重启，这段时间里没读的块就一直没验过。答案不受影响（它只用验过的字节），受影响的是发现改动的时间。
- 整条校验会话日志的入口就是上面这些；`audit verify`（F06 §3.5）只校验内核审计日志，按需校验会话日志另行跟进。

#### 4.3.4 会话状态机

```text
            create（写 opened）
  (无) ───────────────────────► open ──close / 过期 / 父会话关闭 / 重签失败──► closed ──保留期满──► (删除)
                                │  ▲
             代际或姿态摘要变化 │  │ 下一次 authorize 时重签（写 resigned）
                                ▼  │
                         envelope_current = false（计算出的标志，不落盘）
```

载入会话（启动或缓存未命中）时：先确认 `envelope.grants.len() ≤ 256`，再用 `EnvelopeIssuer::verify_envelope` 验信封与每条授权的签名（T02 §4.6：信封签名由 T03 在载入时验一次）。
验签失败或日志中段断裂 → 不再向坏日志追加：原日志改名为 `events.corrupt.jsonl` 保留作证据，目录移到 `closed/`，写 `session.closed{reason:"corrupt"}`。
目录里只有 `events.corrupt.jsonl` 即表示“因损坏而关闭”：`GET` 返回 `state = "closed"`、`closed.reason = "corrupt"` 的最小视图，authorize 按已关闭处理（§4.8）。

**现状（T03-6）**：[`sessions/`](../../../crates/andromeda-runtime/src/sessions/mod.rs)，测试在 [`tests/sessions.rs`](../../../crates/andromeda-runtime/tests/sessions.rs)。

- **记录**（`record.rs`）：六种记录各是一个 `deny_unknown_fields` 的结构，`rec` 以 `type` 区分；`SessionRec::audit_seq()` 给出同一事务里审计记录的序号（`call` 取 `decision.audit_seq`）。
  日志的 `accept` 解析整行，追加与打开时都检查。`op(id, rec, ts)` 生成写者步骤，供 T03-7 与审计记录放进同一事务；写者里的日志名是 `session/<id>`。
- **状态**（`state.rs`）：`SessionState` 由 `opened` 起逐条折叠：`call` 记调用次数（`grant = null` 记会话，否则记授权）、`newly_confirmed`、最近调用；`outcome` 挂到对应调用上；
  `tainted` 并入污点；`resigned` 换信封，按 `usage_carry` 把授权用量与 `Grant` 来源的确认键搬到新授权，`Rule` 来源的键只留 `kept_rules` 里的。`closed` 之后只接受 `tainted` 与 `outcome`（§4.8：已关闭的会话也接受污点，
  关闭前放行的调用可能稍后才上报结果），其他记录、第二条 `opened`、属于别的会话的信封都视为日志不一致；每行的 seq 必须紧接上一行，第一行必须是 seq 1 的 `opened`。
  最近调用最多 1024 条，同一调用再次判定（先 `Ask` 后放行）移到最新。`children` 不在日志里，由索引（`children_of`）填。资源用量在账本里，由 T03-7 合并。
- **存储**（`store.rs`）：`SessionDirs` 取 `Paths::open_sessions()`、`closed_sessions()`；新会话目录 0700、日志 0600。日志逐行流式读取，任何时候都不把整份日志放进内存；从创世起的读取是两遍：链校验（每行解析约三次：JSON、`accept`、哈希）与折叠（每行一次）。
  `load` 按上文规则从检查点续放或整条重放；它会修复撕裂尾，所以只用于写者不持有的日志（缓存未命中）。`read_open` 只校验、不修复（从创世起验链，只读已验证的完整记录），
  写者持有并追加时也可用（§4.9.2 的 epoch 重载）。`write_checkpoint` 原子替换（0600）。`move_to_closed`、`mark_corrupt`（日志改名 `events.corrupt.jsonl`、删检查点、移到 `closed/`）、
  `is_corrupt`、`load_closed`（只读、先验链）。会话目录移到 `closed/` 之后到达的 `tainted` 与 `outcome`：`reopen_closed` 把 `closed/` 下的日志交给写者追加，写完释放。
- **启动恢复**（`recover(audit_tail)`，§4.9.1）：逐个打开 `open/` 下的会话，**从创世起**验链并修尾部撕裂，再从头一遍流式折叠（检查点未经认证，不能用来建索引）；
  第一条 `audit_seq > 审计 tail` 的记录及其后的全部截掉（会话行落盘而审计行没有）；有 `closed` 的移到 `closed/`；仍打开的在已验证的 head 处留一个检查点，第一次载入就不必重放。
  从未对任何人存在过的会话（没有 `events.jsonl`、日志为空、只有撕裂的 `opened`、`opened` 的审计记录不在）整个删掉，按 ID 列在 `ghosts`；每个会话截掉的字节数列在 `trimmed`。
  链断裂、行解析失败或记录接不上按损坏处理（`mark_corrupt`，启动继续）；I/O 错误（含 `Poisoned`）让启动失败，不会把一个暂时读不了的会话判成损坏。
  `mark_corrupt` 改名后、移动前崩溃的会话在下次启动时补完移动。“存在”只按 `NotFound` 判断，其他 stat 错误是 I/O 错误；目录里有 `checkpoint.json` 却没有日志的会话按损坏处理（检查点只在有记录之后才写），不当作幽灵删除。
  `closed/` 下的日志也检查（`reopen_closed` 会往里追加迟到的 `tainted` 与 `outcome`）：从关闭时写下的检查点（没有则从创世）起验链、修尾部撕裂，
  第一条 `audit_seq > 审计 tail` 的记录及其后的全部截掉（列在 `closed_trimmed`），检查点之后的记录必须能折叠在已关闭的状态上，不能的就地按损坏留作证据（改名 `events.corrupt.jsonl`）。`audit_tail` 是审计日志接续的 head：隔离之后传恢复后的 head（`resume_seq - 1`），不是断裂前最后一条好记录。
  写检查点或移动目录之前先同步日志（`closed/` 下的只在检查点之后还有记录时），检查点已指向日志末尾的不重复同步（`startup_syncs_a_log_before_its_checkpoint_names_it`）。
  启动开销因此与打开会话的日志总量成正比（§4.9.1 原写“从检查点头部建索引”，为了 §6 P3 改为从头校验），T03-13 的基准会量 64 个会话的启动时间（M0：0.34 / 0.43 s，amd64 / arm64，§4.12 现状）。
  返回仍打开会话的索引（ID、创建者、父会话、到期时间、`client_ref`、最后一条记录的时刻 `active_at`）与 `RecoveryReport`（`daemon.started.data.recovered` 用）。
- **缓存**：`SessionCache` 记每个会话最后一次使用的时刻，`to_evict` 先选闲置满 `idle` 的，再按最久未用选到不超过上限；逐出时写检查点、释放写者日志由 T03-7 做。
  内存上限暂按会话个数计，按字节估算留给 T03-13 的基准（M0：64 个会话、信封各 256 条授权、每会话约 130 次调用时整体约 23.5 MiB，即每个会话约 0.37 MiB；这不是上界：1 024 条的调用窗口远未满，且 VmRSS 含代码页。超出 §4.12 的目标；T03-17 第二步削减之后见 §4.12）。
- **留给 T03-7**：载入会话时验信封签名与 `grants.len() ≤ 256`（§4.3.4）；恢复只比较 `audit_seq` 与审计 tail，核对该 seq 上的审计记录确是对应的调用或会话事件由 T03-7 做；
  污点的 `dropped` 由折叠时逐条 `record` 重新算出（`TaintedRec.dropped_total` 只作记录），所以 T03-7 写 `tainted` 时要写入全部提交的来源（含超过 64 条而被丢弃的），折叠才能还原同一个计数。

#### 4.3.5 按需校验全部会话日志（T03-19，发布项 21）

`andromeda_runtime::sessions::verify_session_logs(&paths, &keyring) -> Result<SessionsVerifyReport, SessionStoreError>`，供 `sudo andromeda rescue audit-verify --sessions`（CLI 由 Track C 加）。
**v0.2.0 只在 rescue 里**（协调方裁定）：以内核账户运行，守护进程起着或停着都行，没有端点；在线的 `audit verify` 只校验 `kernel/audit/`，因为 operator 读不了 `kernel/`（0700）。
会话日志因此由三处校验：启动恢复（每个打开的会话从创世起，T03-6）、每次完整读取（§4.3.3），以及这个按需的入口。
与 `audit::verify_all` 一样直接读卷：只读，andromedad 写着时也安全。它把卷上每个会话的日志（`open/` 与 `closed/`）从头到尾查一遍：
链从创世起按启动恢复与每次完整读取用的同一个检查走（`chain::verify_open` 加 `valid_line`），再像完整读取那样把校验过的记录折叠成会话状态；`closed/` 下的日志必须有 `closed` 记录；
每个信封（`opened` 与每条 `resigned` 的）与它的每条授权都要带内核的签名（`keyring` 由 `andromeda_runtime::sessions::kernel_keyring(&paths)` 给出：`kernel/keys/` 里只有私钥种子 `signing.key`（T04 启动第 5 步），没有公钥文件；它以内核账户运行时（rescue 正是如此）读这个文件，`keys/` 与文件都不跟随链接打开（`O_NOFOLLOW`，文件按已打开目录的描述符打开），文件必须是普通文件，只推出并返回验证用的公钥，种子不记日志、不返回，用完清零（尽力而为）；守护进程自己签名要用私钥，仍按原来的方式读，只共用文件名 `SIGNING_KEY_FILE`），与载入会话时（`ready`）的检查相同。
已关闭的会话不会再载入，所以伪造的信封加重算的链只有这里能发现（#408 评审）。

- **报告**：`{"sessions": N, "records": N, "intact": bool, "broken": [{"session": "<id>", "code": "<code>"}]}`，按会话 ID 排序；只有 ID、计数与代码，没有路径，也没有记录内容。
  另有 `"torn_tails": ["<id>", …]`：日志在最后一条完整记录之后还有半条的会话（写到一半，或崩溃留下的撕裂尾部，启动恢复会截掉）；不算坏，也不校验（还不是记录），列出来是为了不悄悄丢掉。
  `records` 是校验通过的记录数（坏日志里算到出问题之前）。另有附属文件的两项（见下“调用索引的附属文件”）：`"sidecars_missing": N` 与
  `"index_mismatches": [{"session": "<id>", "code": "index_mismatch", "block": n, "expected": n, "found": n | null}, …]`。代码是稳定的：

| 代码 | 意思 |
|---|---|
| `chain_break` | 某条记录的 `prev` 不是上一条的哈希（前面某条的内容被改过） |
| `seq_gap` | 某条记录的 `seq` 不是下一个（记录缺了、重复或换了顺序） |
| `invalid_record` | 一行接得上链却不是会话记录，或是一个根本不是链记录的 JSON 对象 |
| `unreadable_line` | 一行不是 JSON，后面还有记录（所以不是还在写的那一行） |
| `fold_error` | 记录接得上链却折叠不成会话（第二条 `opened`、`closed` 之后出现 `tainted`、`outcome` 以外的记录等），或 `closed/` 下的日志没有 `closed` 记录 |
| `missing_log` | 检查点在，日志不在 |
| `set_aside` | 之前已按损坏搁置（启动时或读取时），只留 `events.corrupt.jsonl` 作证据，不再读 |
| `unreadable` | 日志读不了（I/O 错误，如权限） |
| `signature_invalid` | 某个信封（`opened` 或 `resigned` 的）或它的某条授权没有内核的签名：载入会话时拒绝的那种（§4.3.4）；授权超过 256 条的信封读不成记录，报 `invalid_record` |

- **写着的日志不算坏**：每个日志只走到开始走时的最后一条完整记录，写到一半的那一行算撕裂的尾部（列进 `torn_tails`），与每个读者一样（`chain::verify` 现在只读开始时文件里已有的字节，
  走的途中追加的记录不读：此前文件在走的途中变长会让头部越过开始时的长度，计算撕裂尾部的长度时下溢，`audit::verify_all` 校验活动分段时同样可能遇到）。
- **每个日志只打开一次**：链、折叠与断点的分类都用同一个文件句柄，不再按路径重开；所以正常的关闭（会话目录改名进 `closed/`）或保留期删除在走的途中发生，读的仍是打开时那份，不会报坏（#408 评审）。
  打开时先试 `open/` 再试 `closed/`，所以在列目录与打开之间移走的在新位置读；打开之前目录已消失（被保留期删除）的不再存在，不计；还没有日志的目录（正在创建）算完好、0 条。
- **什么都不悄悄跳过**：已搁置的会话报 `set_aside`，丢了日志的报 `missing_log`，读不了的报 `unreadable`，不中止整次校验；只有列不出 `open/` 或 `closed/` 本身时返回错误。
- **它证明不了什么**：与审计链一样，链挡不住能重写整条日志的人（00 §7）；最后一条记录被改了链看不出（后面没有记录给它作哈希），与每个读者一样。
  **截掉尾部**也证明不了：截到一个合法前缀的日志验链、折叠都通过，没有内核持有的链头就分不出（运行中的内核有，§4.4.6）；检查点（`checkpoint.json`）不拿来比，
  它本身就可以合法地落后或作废（§4.3.3 载入时丢弃不符的检查点），比出不同也不能当作损坏。
- **调用索引的附属文件**（`calls/<块号>.idx`，§4.4.6）：离线没有内存里的锚点，所以以校验过的日志为准：同一次走链时按块（1 024 条）算出每个封口块的调用 ID 表（`callindex::Builder`，
  与启动恢复建索引用的同一份），再逐块与附属文件逐字节比（`Builder::compare`，只读）。只对完好的日志比。
  - 缺失的不算问题，只计数 `sidecars_missing`；无害的原因：块封口与它的文件之间崩溃。一个 `calls/` 都没有的会话（在调用索引之前就关闭的，发布项 18）从来没有附属文件，不计。
  - 内容不同（改了 ID、少了 ID）、被截断、不是整数个 ID、超过一块的上限、不是普通文件（链接、FIFO），或是一个没有对应封口块的块文件，都报 `index_mismatch`，写明会话与块号，只给计数：
    日志给出的 ID 数 `expected`（多出来的块文件为 0）与文件里的 ID 数 `found`；数不出时 `found` 为 `null`（不是整数个 16 字节的 ID、超过一块的上限、不是普通文件或读不了），不列 ID。
    无害的原因：块封口后同步失败（写者撤回了文件里点到的记录），以及启动恢复截掉了记录。
  - **只供参考**：附属文件不可信、从不作决定，所以日志仍算完好（`intact` 不变，不进 `broken`）。**谁重写它**：打开的会话在下一次启动时、或某次查找回退到整条扫描时重写缺失与不符的文件；
    已关闭的会话从不重写；没有对应封口块的块文件从不删除。rescue 的输出照这样说（#454 评审）。
  - 多出来的块文件只在日志自这次走链以来没有变长时才判，长度在列完 `calls/` 之后取（`fstat` 等于走到的位置）：andromedad 写着时可能刚封口一块、写下了它的附属文件，那不是不符；
    封口发生在列目录之前的，这时已看得到变长（#454 评审）。走链途中会话被关闭（目录移到 `closed/`）时，到 `closed/` 下比。
  - 附属文件不跟随链接、以非阻塞方式打开，只读普通文件（种在那里的 FIFO 不会让校验挂住）。临时文件（崩溃留下的 `.tmp`）与其他名字不是附属文件，不看。
  - 测试 `tests/cold_index.rs`：`the_verifier_compares_each_sidecar_with_its_block`（正确的无发现；改一个 ID、少一个 ID、截断、一个 FIFO、多一个块文件各报 `index_mismatch` 且日志仍完好；缺失只计数；
    没有 `calls/` 的会话不计）与 `a_log_that_grew_has_its_extra_block_files_unjudged`（两遍之间日志变长并种下一个块文件：不判）；均做过变异检验。
- 测试（`tests/sessions.rs`）：`verifying_an_intact_volume_counts_every_session_and_record`（打开的与已关闭的会话都计入，条数正确，`intact` 为真；空卷同样完好）、
  `verifying_names_each_broken_log_with_its_code`（打开的日志改了内容、删了一条、插了非 JSON 行、插了非链对象，已搁置、丢了日志、读不了、折叠不成，以及已关闭的日志改了内容，
  逐个报会话与代码；报告只有 ID、计数与代码，没有路径或内容）、`a_log_being_written_is_not_reported_broken`（写到一半的记录不算坏、列进 `torn_tails`；写者一路追加时每次报告都完好、计数只增）、
  `a_forged_envelope_with_a_recomputed_chain_is_signature_invalid`（打开的与已关闭的会话信封被改、链重算：`signature_invalid`；换一把钥匙校验，签名正确的也是）、
  `unsigned_grants_and_too_many_grants_are_reported`（授权没签名：`signature_invalid`；257 条授权：`invalid_record`）、
  `a_log_moved_or_deleted_mid_walk_is_not_damage`（两遍之间把会话移进 `closed/`、或删掉：都完好）、`a_forged_resigned_envelope_is_signature_invalid`（重签的信封被改、链重算）、
  `the_kernel_keyring_comes_from_the_seed_without_following_links`（推出的公钥验得过内核签的信封；种子文件或 `keys/` 是符号链接、内容不是小写十六进制种子都拒绝，错误里没有种子）、
  `a_closed_session_being_deleted_is_not_a_lost_log`（删到一半时校验仍完好；崩溃留下的 `.deleting-*` 由保留期清理删掉）。以上每条都做过变异检验。

### 4.4 审计日志

#### 4.4.1 记录与写入

记录格式即 T01 `AuditRecord` / [00 §7](./00-conventions.md)。其他模块经 `AuditLog::append` 写入，序号由写者线程分配，因此全局单调且与写入顺序一致。
`summary` 由内核从动作渲染（如 `execute: cargo test --workspace`、`write_file: /workspace/a.rs`），≤ 200 字符；**harness 写的 `CallRequest.summary` 不进审计**
（它是 agent 的自由文本，T02 也不让它进摘要；它只出现在确认请求里，界面标为“来自 agent 的说明”）。渲染在 [`andromeda-core` 的 `describe`](../../../crates/andromeda-core/src/describe.rs)，
`approval.requested`（F04 §5.7）用同一份：第一个动作的种类与主要目标，至多 120 字符，截断处写 `…`，控制字符与隐形、改序字符转义，其余动作计数为 `(+N more)`。本模块负责的事件的 `data`：

| 事件 | `data` |
|---|---|
| `session.created` | `origin`（种类名）、`parent`、`mode`、`envelope`（信封 ID）、`grants`（条数）、`expires_at`、`rules_digest`、`posture_digest`、`client_ref`、`inherited_taint`（条数）、`allocation`（子代理从父会话划走的量，Q14 (b)） |
| `session.tainted` | `sources[]`、`via_child`、`total_sources`、`dropped` |
| `session.closed` | `reason`、`by`、`cascade[]` |
| `session.resigned` | `reason`、`old_envelope`、`new_envelope`、`grants`（条数）；另加重签时的 `generation` 与 `posture_digest` |
| `session.index_rebuilt` | `session`、`count`（启动以来该会话第几次）、`reason`（`sidecar_mismatch`）、`blocks`（重写的附属块数）；`summary` 为 `index sidecar mismatch #<count>: rebuilt from the verified log`（§4.4.6） |
| `call.authorized` | `effect`、`risk`、`reason_codes[]`、`tool`、`action_kinds[]`（按出现顺序、各一次）、`envelope`（判定时的信封；会话已关闭或信封未能重签时是它最后的信封）、`input_digest`、`request_digest`（§4.3.2）、`approval`、`durability` |
| `call.outcome` | `status`、`authorized`、`duration_ms`、`exit_code`、`evidence_count`、`output_bytes`；以 `match` 上报却没有匹配到调用的（§4.8 outcomes）没有 `call`、不落会话日志，`data` 为 `status`、`matched: false`、`tool`（≤ 256 字符，已去掉密钥值）、`input_digest`、`duration_ms`、`exit_code`、`evidence_count`，同步写入。`duration_ms` 是 harness 自报的 `finished_at − started_at`，缺任一个为 `null` |
| `volume.migrated` | 见 §4.2 |
| `audit.pruned`、`audit.exported`（待注册，§10） | `through_seq`、`last_hash`、`segments[]`、`bytes`；导出为 `format`、`filters`、`by` |

v0.2.0 及之前写的键名与这张表不一致：`call.authorized` 写 `reasons`，`call.outcome` 写 `evidence` 且没有时长，`exec.finished` 只有 `wall_ms`，所以 §4.4.4 的 viewer 白名单对真实记录漏掉原因与时长。
现在写表里的名字，旧键（`reasons`、`evidence`）暂时并写，供按旧名读的脚本过渡（v0.2.1 的说明写的是只并写一个版本；v0.2.2 紧随其后、只含修复，所以仍然并写）；读历史记录时两个名字都要认。

#### 4.4.2 分段与轮转

活动分段是序号最大的文件。满足任一条件即轮转：大小 ≥ 64 MiB；已打开 24 小时。轮转 = 对旧段 `sync_data` → 以下一个序号创建新段（新段首条的 `prev` 是旧段末条的哈希，链跨段连续）。
`head.json` 每 10 000 条与正常停机时更新（原子替换），只用于缩短启动校验，丢失或过旧不影响正确性。它只取已同步的链尾（先取链尾再 flush），
所以永远不会指到文件之外：启动时若它指向不存在的分段或超出活动段的链尾，说明记录被删掉了，按中段断裂处理。

**保留**：已封口的分段在早于 90 天或审计总量超过 1 GiB 时，从最旧的开始删除。每个待删分段必须接续上一个锚点（或前一段）并整段验链通过，否则不删、报 `ChainBroken`。
先写 `audit.pruned`（同步；`data = {through_seq, last_hash, segments, bytes}`），再向 `anchors.jsonl` 追加
`{"pruned_through_seq":N,"last_hash":H,"ts":…}` 并 fsync，最后逐个删文件、每删一个 fsync 目录。先写记录是为了让每个锚点都有链上的 `audit.pruned` 作证：
全量校验要求最新的清理锚点能找到对应记录，否则“追加伪造锚点再删最旧分段”就查不出来。记录写了而锚点没写时崩溃无害（什么都没删，下次重来）；
锚点写了而文件没删完时崩溃，下次启动删掉被最新锚点覆盖的分段（前提是其中最后一段的末条正是锚点记的那条，且不是最后一个分段），补删数记入 `OpenedAudit.pruned_leftovers`。
校验时最旧剩余分段首条的 `prev` 必须等于最后一个锚点的 `last_hash`。

**锚点的其他两种行**（带 `type`，清理锚点保持上面的无 `type` 格式）：隔离 `{"type":"quarantined","first_bad_seq","after_seq","after_hash","resume_seq","dir","segments","ts"}`
（`dir`、`segments` 相对 `audit/`，`resume_seq` 必须大于 `after_seq + 1` 才算跳号接续）；全量校验通过 `{"type":"verified","through_seq","ts"}`。
`anchors.jsonl` 末尾的残行（追加时崩溃）启动时截掉；其他坏行拒绝启动。

#### 4.4.3 校验（T04 启动第 6 步）

```text
1 列出分段，按首序号排序；检查相邻分段首序号 = 上一段末序号 + 1（缺段即“中段断裂”）
2 起点：head.json 有效时从 head.segment 的 head.offset 开始，否则从最后一个分段开头（其 prev 与上一段末条对比）
3 逐行：以 \n 结尾、可解析为 AuditRecord、v ≤ 1、seq 连续、prev = sha256(上一行字节)
4 第一处不合格：
  a 它之后没有任何以 \n 结尾的合格行（含末尾全是 NUL 的情形）→ 尾部撕裂：ftruncate 到该行起点并 fsync，继续
  b 否则 → 中段断裂：按部署配置 audit.on_broken_chain 处理（下）
5 记下 tail = {seq, hash, offset}，启动写者线程
```

| `on_broken_chain` | 行为 |
|---|---|
| `refuse`（默认） | 拒绝启动。stderr 说明首个坏记录的分段与序号，以及修复入口：离线运行 `andromeda rescue audit-verify`（只读定位），确认后用隔离选项（§10 建议 T10 增加）执行下一行的隔离 |
| `quarantine` | 先追加隔离锚点（意图），删 `head.json`，再把从坏记录所在分段起的全部分段移到 `audit/quarantine/<ts>/`（目录 0700），最后建新段：以最后一条合格记录为 `prev`，序号取已见最大序号与被隔离分段名的最大值 + 1（不复用，序号用尽时拒绝启动）。任何一步后崩溃，下次启动按最新的隔离锚点补完，不会再隔离一次；`daemon.started.data.audit_chain = {"status":"broken","first_bad_seq":…,"last_good_seq":…,"quarantined":[…]}`；姿态增加降级原因 `audit_chain_broken`，每次启动都报告，直到操作员完成一次全量校验（`verify_all` 通过后 `mark_verified` 追加 `verified` 锚点） |

尾部修复与会话、账本的恢复统计写进 `daemon.started.data.recovered`（§4.9.1），不另设事件。全量校验（`andromeda audit verify`）从最旧锚点开始逐段走完上述第 3 步，并比对内存中的链尾。
哈希链能发现截断与非 root 篡改，**不防拥有 root 或 `andromeda` 账户的人**（00 §7）。

#### 4.4.4 查询索引与脱敏

内存稀疏索引：每段 `(first_seq, last_seq, first_ts, last_ts, bytes)`，段内每 1000 条记一个 `(seq, offset)`。查询先按序号与时间裁剪分段，再顺序扫描过滤；
单次请求最多扫描 50 000 条或 64 MiB，未填满 `limit` 也返回，并给出续查游标。读者只读到写者已公布的偏移（`AtomicU64`），不会读到半行。

| 调用方 | 可见范围 | 字段处理 |
|---|---|---|
| `operator`、`host` | 全部 | 原样 |
| `harness` | 请求必须带 `session=<id>`，且该会话 `created_by == harness`；否则 403 `forbidden` | 原样，但 `data` 中去掉 `uid`、`peer_pid` 两个键 |
| `viewer`（`viewer.sock`） | 全部 | `summary` 置 `null`；去掉 `prev`；`data` 只保留下表白名单内的键，其余事件 `data = {}`；附 `"redacted": true` |

| viewer 白名单 | 保留的 `data` 键 |
|---|---|
| `call.authorized` | `effect`、`risk`、`reason_codes`、`tool` |
| `call.outcome` | `status`、`duration_ms` |
| `session.*` | `origin`、`mode`、`reason` |
| `model.request` | `provider`、`model`、`status`、`tokens_in`、`tokens_out` |
| `exec.*` | `exit_code`、`duration_ms`、`profile` |
| `approval.*`、`change.*`、`generation.*` | `kind`、`decision`、`generation`、`ring`、`direction` |
| `change.refused` | `data` 的键只有 `code`、`ring`、`tainted`、`paths_count`（不是上面 `change.*` 那一行的键；`data` 里的 `paths`、`session`、`proposer` 从不给）；记录顶层的 `session` 与主体和每条记录一样照给 |
| `generation.activated` | 同上一行，另加 `source`、`overlay`（`kept` / `dropped`）、出厂层升级冲突项的两个数 `conflicts`、`conflicts_unlisted` 与 `conflicts_exact`（是否确切）、`rederived`（之后的启动按元数据补写的记录为 `true`）；`conflict_paths` 是路径、`overlay_dropped` 是原因，都不给（T08 发布项 30） |
| `generation.pinned` | `generation`、`pinned`（只有这两个；不是上面 `generation.*` 那一行的键） |
| `secret.*` | `name` |

白名单是“默认拒绝”：新事件不登记就什么都不给 viewer。它满足 T04 §4.14 的“只读接口不含命令全文、不含文件内容”。
白名单的键必须是写入方真正写的键，测试用真实的 `authorize`、`outcomes` 记录比对（`a_viewer_sees_the_whitelisted_keys_of_real_records`），执行器一侧见 T06 §4.14。

#### 4.4.5 现状（T03-5）

实现在 [`audit.rs`](../../../crates/andromeda-runtime/src/audit.rs)，测试在 [`tests/audit.rs`](../../../crates/andromeda-runtime/tests/audit.rs)。

- **写入**：`AuditLog::op` 生成一条写者步骤（可与会话记录同在一个事务里），`append` 写一条并返回序号。事件名必须在 `EVENT_KINDS` 里，它与 00 §7 的注册表由测试逐项比对；
  每行都必须能解析为通过 `AuditRecord::validate` 的记录（`ChainedLog` 的 `accept`，追加与打开时都检查）。`summary` 截到 200 字符。
  `append` 写完后才做轮转与 `head.json`，这两步失败只记日志、不让已写入的记录报错。
- **轮转**：每次写入后检查活动段大小（≥ `segment_max_bytes`）与已开时长（≥ `segment_max_age`），满足即经写者的 `replace_log` 在写者线程里同步旧段、按其链尾创建新段，中间不会插进别的写入。
  检查按写者应答里审计日志的结尾偏移（`Assigned.offset`）、活动段打开的时刻与距上次 `head.json` 的写入数，不取锁、不问写者（`after_ack`，T03-18）：
  没有越过任何阈值的写入就此返回，并发的写入因而一起到达写者、共用一次 `fdatasync`；越过时才取那把锁、读写者的链尾重查（之前每次写入都这样，并发的 `Sync` 写入因此一条接一条，每次 `fdatasync` 只有一条）。
  应答在这之前已经发出（`Sync` 已落盘），轮转与 `head.json` 不属于应答，启动时两者都能恢复，所以 §4.11 的保证不变。没有应答在手的调用方用 `after_append`，照旧每次都取锁全查。
  轮转、清理与查询开头共用一把异步锁，并发越过阈值的写入只轮转一次、只存一次 `head.json`，查询拿到的活动段与链尾偏移一致。时长从活动段首条记录的时间算起（`OpenedAudit.active_opened_at`），不随每次启动重置。
- **启动校验**（§4.4.3）：先补完中断的隔离与清理（§4.4.2），再按封口分段的首、末记录检查分段首序号与 `prev` 是否接续（首段对最后一个清理锚点或创世值）；活动段完整走一遍，`head.json` 指向活动段且核对通过时从它续走，否则从段首走；尾部撕裂按 T03-3 修复。
  首行最多读一条记录的长度，非 UTF-8 或不是记录都按断裂处理。封口分段的内部只由全量校验检查，与 §4.4.3 第 2 步一致。
- **隔离**（`on_broken_chain = "quarantine"`）：断在活动段内时从该段起隔离；断在两个分段的交界时，**交界两侧都不可信，从前一段起隔离**；`head.json` 指向已不存在的记录时什么都不移，只跳号。顺序与恢复见 §4.4.3 的表。
  默认 `refuse` 时不改任何文件，返回 `ChainBroken`。未被 `verified` 锚点清除的隔离每次启动都以 `ChainStatus::Quarantined` 报告（`this_start` 区分是否本次发生）。
- **全量校验**：`verify_all(dir)` 只读，从最新清理锚点起逐段 `chain::verify`，按隔离锚点跨过跳号，封口段有残尾即断裂，并要求最新清理锚点有对应的 `audit.pruned` 记录（`AnchorUnconfirmed`）；
  `mark_verified` 追加 `verified` 锚点。T10 的 `rescue audit-verify` 与在线 `audit verify` 由此实现。
- **锚点格式**见 §4.4.2；文件名常量 `ANCHORS`、`QUARANTINE` 与 `Paths::audit_anchors()`、`audit_quarantine()` 由测试比对。
- **保留**：见 §4.4.2。
- **查询**：按分段名跳过整段，只读到写者公布的链尾偏移，按 `after_seq`、事件名、会话过滤，单次最多扫描 `query_scan_max_records` 条，未完时给出续查游标 `next_after_seq`。
  每 1000 条一个偏移点的段内稀疏索引尚未实现（按段名跳段已足够 M1 的规模，留给 T03-13 的基准决定；T03-13 只量了全量验链，没有量查询，此项仍待定）；按主体的范围与长轮询是 T03-11，viewer 脱敏是 T03-14。
- **与 §4.7.1 的差异**：`append` 由调用方给出持久性（§4.7.1 默认同步），返回序号而不是 `Ack`；`prune`、`query`、`settle` 是 async（要经写者），内部做阻塞 I/O，调用方应放到阻塞池或维护任务里；
  `verify`、`tail` 由 `verify_all` 与写者的 `heads()` 提供。
- **测试**：跨轮转的链与重开、8 路并发写入下的轮转、时长轮转不随启动重置、`head.json` 过旧回退、尾部撕裂、默认拒绝；对抗：篡改封口段交界、截断中间段、调换段序、删除活动段、首行非 UTF-8、缺中间段（均拒绝且不改文件）、
  伪造清理锚点（启动通过、全量校验发现）、锚点哈希不符、往回跳的隔离锚点、序号溢出；崩溃点：清理在锚点后中断（P1）、隔离在移动前或建新段前中断、隔离后新段为空时重启；`head.json` 与三种锚点的 golden；
  清理不删验链不过的分段、清理与隔离后的全量校验。

#### 4.4.6 会话日志的调用索引（发布项 18）

找一个已挤出内存窗口（§4.7.2）的调用，原来要从创世起验链并折叠整条会话日志（2 万条时 M0 0.29 / 0.34 s）。现在每个打开的会话带一份调用索引，
实现在 [`sessions/callindex.rs`](../../../crates/andromeda-runtime/src/sessions/callindex.rs)，测试在 [`tests/cold_index.rs`](../../../crates/andromeda-runtime/tests/cold_index.rs)。

- **块**：日志按 1 024 条记录分块（`CALL_BLOCK`）。这与 §4.4.4 审计分段内每 1 000 条一个偏移点的查询索引是两回事：那个按序号与时间裁剪审计分段，这个在一份不分段的会话日志里按调用 ID 找记录；
  调用 ID 是随机的，只有序号到偏移的映射找不到它，所以每块另记它点名的调用 ID。
- **锚点，只在内存里**（`CallIndex`，在 `SessionState` 里，不进检查点、从不从磁盘读）：每个封口块的首序号、起止偏移、块首之前与块末那一行的哈希、块首时生效的信封（ID、代际、姿态摘要，`CallEntry` 只要这三样），
  以及该块调用 ID 表的哈希。它们只来自内核自己确立的哈希：启动恢复那遍从创世起验过的折叠（`recover_one` 本来就逐条折叠，索引在同一遍里建，不多读一遍）、
  写者对每条记录的确认（封口用确认的哈希，不读回）、或一次从创世起验过的整条扫描。每块 128 B（2 万条约 2.6 KB / 会话，64 个会话约 0.17 MiB，§4.12）。
- **附属文件（不可信的缓存）**：每块的调用 ID 表（排序的 16 字节 UUID）写在会话目录的 `calls/<块号>.idx`，块封口时在会话锁内写入：临时文件、`fsync`、改名、`fsync` 目录；
  崩溃只会让它缺失，不会写一半。权限与日志相同（目录 0700、文件 0600，内核账户）。封口时把刚封的块从日志读回，在块首之前的哈希与写者确认的末行哈希之间逐行核对，再从中取 ID。
- **查找**：先读附属文件（只读到一块的表最多能有的字节数：每条记录至多点名一个调用，即块大小 × 16 字节；更大的文件不读完，按不符处理），每块的表只有哈希与内核持有的一致才用；有缺失或不符的，索引**不作答**（尤其不会答“没有这个调用”），改走从创世起验过的整条扫描并给出它的答案。
  否则只读表里点名该调用的块与未封口的尾部，逐行核对：序号接续、每行的 `prev` 是上一行的哈希，块首对上内核持有的块首之前的哈希，块末对上内核持有的末行哈希；
  尾部一直读到文件末尾，末行必须是写者最后确认的那条记录。核对不过就按载入时的损坏处理（§4.3.4：写者放开日志、会话被搁置，本次答 `NotFound`，`GET` 答 `Corrupt`）。
- **整条扫描回退**：它同时重建索引，新的锚点必须与内核持有的完全一致、且结束于会话的最后一条记录，否则说明日志被按自身哈希改写过，同样搁置；一致时重写缺失或不符的附属文件，会话照常服务。
  附属文件不符（不是缺失）记一条 `session.index_rebuilt`（§4.4.1）：`count` 是该会话自本次启动以来的第几次，存在会话服务内存里（不进健康检查），所以该会话最新一条的 `count` 就是累计次数；
  doctor 经 `GET /v2/audit?kind=session.index_rebuilt` 只数 `started_at` 之后的记录，`count >= 2` 时可以提醒。缺失只静默重建（崩溃可能留下）。
  启动恢复建索引时也重写缺失或不符的附属文件；有不符的，会话服务启动时同样记一条 `session.index_rebuilt`（同一 kind、同一计数，所以是该会话的第 1 次，`blocks` 为重写的块数）。
- **取舍**：查找只验它读的块（§4.3.3）。没读的块要到下一次完整读取或重启才验，在那之前那里的改动不会被发现；答案不受影响。
- **空闲逐出**（§4.7 维护第 5 步）：锚点不随槽位丢掉，而是像启动恢复建的一样停在会话的 `IndexEntry` 里，下一次载入取回（只在它结束于写者释放日志时的末尾时）；
  所以重新载入的会话照样经锚点查找，不退回整条扫描，也不会只凭序号接受一份重建的索引。
- **何时没有索引**：写者失败后从磁盘重读的会话（确认过的记录可能已丢）不带索引，下一次查找走整条扫描并建好；即使带着，下一条记录的序号接不上索引的末尾，索引也会丢掉自己。
  封口失败时同样丢掉索引。关闭的会话不建索引，照旧整条扫描（关闭后很少查，§4.11）。
- **保留期**：附属文件在会话目录里，随关闭移到 `closed/`，保留期的字节数把 `calls/` 算进去，删会话时一起删掉（§4.7 维护第 3 步）。
- 测试（每条都做过变异检验）：经索引的答案与整条扫描相同（查得到的、从未有过的）；附属文件缺失时静默重建、不符时不作答、走回退、记 `count` 递增的审计；读到的块被改动或按自身哈希改写都是 `Corrupt`；
  尾部末行被改由“写者最后确认的记录”抓住；没读的块被改，这次查找不管（答案仍对），完整读取与启动恢复抓住；重启后用启动恢复建的锚点；整条日志按自身哈希改写到末尾，回退扫描对照内核的锚点抓住；
  空闲逐出后整条日志被按自身哈希改写，重新载入的会话仍以停放的锚点抓住（`Corrupt`）；`resigned` 落在块中间、块的最后一条、下一块的第一条，经索引的代际与姿态（`authorized_execute`）与整条扫描相同；
  `Batched` 记录在一块封口后被写者失败回滚，之后的查找照常作答；启动恢复遇到不符的附属文件记审计；超长的附属文件按不符处理；保留期计入并删掉 `calls/`。
- **离线校验**：`verify_session_logs`（§4.3.5）以校验过的日志为准逐块比对附属文件，缺失的计数、不符的报 `index_mismatch`，都不算日志损坏。

### 4.5 用量计数

调用计数（`uses`、`requests`）随 `call` 记录原子落盘；**资源用量**（token、金额、墙钟、CPU、出网字节）由 T05、T06 产生，写入 `kernel/usage/ledger/`。
两者各走一次落盘，热路径上的授权只需写会话日志与审计。账本记录：

```json
{"v":1,"seq":9001,"ts":"…","prev":"…","rec":{"type":"reserve","id":"<UUID>","reservation":{"session":"<SessionId|null>","grant":"<CapabilityId|null>",
 "principal":"harness","source":"model","origin":"interactive","provider":"anthropic","model":"claude-sonnet-x","usage":{"uses":0,"requests":1,"tokens_in":98304,"tokens_out":8192,…}}}}
{"v":1,"seq":9002,"ts":"…","prev":"…","rec":{"type":"settle","id":"<同上>","by":"gateway","usage":{"uses":0,"requests":1,"tokens_in":24311,"tokens_out":812,…},"exceeded_reservation":false}}
{"v":1,"seq":9003,"ts":"…","prev":"…","rec":{"type":"record","charge":{"session":null,…,"usage":{…}}}}
```

`usage` 总是写出 T01 `Usage` 的全部八个维度。`record` 是不经预留、事后计量的用量（T05 §4.8.3 的模型请求按此记账）。用量计入**完成时刻**（结算或记录行的 `ts`）所在的 UTC 小时与日，
与 T05 §4.8.4 一致；未结算的预留按预留时刻计入。没有会话的用量另计为“未归属”（F05 `unattributed_daily`）。

**不少计的做法：先预留、后结算。** 副作用发生前写 `reserve`（同步落盘，写不进去就拒绝该请求），结束后写 `settle`（批量落盘）。

| 来源 | 预留量（上界） | 结算 |
|---|---|---|
| 模型请求（T05，A 模式经会话服务预留；B 模式与网关的事后计量用 `record`） | `requests = 1`；`tokens_out` = 网关强制的单次 `max_tokens`；`tokens_in` = 请求体字节数（**待核实**：字节级 BPE 下 token 数 ≤ 字节数，各服务商是否都成立由 T05 核对，不成立的服务商需另给上界）；`cost_usd_micros` 按价格表对预留 token 计算（无价格表则为 0） | 响应结束时按实际值 |
| 执行（T06） | `wall_seconds` = `ExecConstraints.limits.wall_seconds`；`cpu_seconds` = 其值或 `wall_seconds × ⌈cpu_limit_millis / 1000⌉` | `exec.finished` 时 |
| 出网字节（T06 出网代理） | 每放行 1 MiB 先预留下一块 | 连接关闭时按实际值 |

崩溃后，没有对应 `settle` 的 `reserve` 按预留量计入，并补写一条 `"by":"recovery"` 的 `settle`。因此**可能多计、不会少计**，前提是预留量确为上界。
一次 `settle` 若大于预留量（上界失效），按实际值记并在该 `settle` 记录里置 `"exceeded_reservation": true`，由 T05 告警。

**子会话的划拨（Q14，仓库所有者决定（2026-12-05）：(b)）。** 子会话的有限预算从父会话与父授权划拨（T02 §4.5），账本记 `allocate`：

```json
{"v":1,"seq":9004,"ts":"…","prev":"…","rec":{"type":"allocate","id":"<UUID>","allocation":{"child":"<SessionId>","from":{"session":"<父 SessionId>"},"usage":{…}}}}
{"v":1,"seq":9005,"ts":"…","prev":"…","rec":{"type":"allocate","id":"<UUID>","allocation":{"child":"<SessionId>","from":{"grant":{"parent":"<父授权 ID>","child":"<子授权 ID>"}},"usage":{…}}}}
{"v":1,"seq":9006,"ts":"…","prev":"…","rec":{"type":"settle","id":"<9004 的 id>","by":"released","usage":{…},"exceeded_reservation":false}}
```

划拨不是用量：它只计入被划拨的父会话或父授权的合计，不进按日、来源、未归属与按小时的合计（子会话自己的用量照常计入那里）。
子会话关闭时用 `settle`（`by` = `released`）按子会话的实际用量结算：父方继续承担子会话用掉的部分，未用部分退回。
所以父会话的合计 = 自己的用量 + 打开的子会话占着的划拨 + 已关闭的子会话的实际用量；孙会话同样从子会话的预算里划拨。
子会话（或子授权）的实际用量 = 会话日志里的调用计数加账本里该会话（或该授权）的合计。

签发顺序：T04 签好子信封（子授权 ID 由此确定）→ `allocate_if` 在账本锁内检查父方此刻仍够、把全部划拨一起计入，并在一个同步事务里落盘，写不进去就全部撤回 → 写子会话日志。
崩溃落在后两步之间时，划拨对应的子会话不存在。启动时（`recover()` 之后）对 `allocations()` 里子会话已不打开的每条划拨补写 `settle`（`by` = `reconciled`）：
子会话已关闭的按其实际用量，从未建成的按 0，日志损坏的按划拨量（不退回，宁可多计）。`recover()` 不碰划拨。
对账从最深的子会话开始：先结算其子会话本身不是任何剩余划拨之出借方的划拨，再处理它们的父会话，所以孙会话的退款先回到子会话，子会话的实际用量里不再含孙会话的整笔划拨。
同一规则也用于级联关闭（§4.8）。

结算一笔划拨时，`exceeded_reservation` 只比较划拨里不为 0 的维度：父会话不限额的维度不被划拨（为 0），子会话在那里的花费不是超支。
重签沿用原划拨、不写新的 `allocate`（T02 §4.5）；同一资源的授权重签后沿用原 ID（§4.9.3），划拨行里的授权 ID 因此一直有效，不需要映射。

划拨的生命周期（T11 §4.7 的兜底子会话依赖这些，Track C 2026-12-06 的要求）：

- **一个 `client_ref` 只划拨一次**：`POST /v2/sessions` 按 `client_ref` 幂等（§4.8），同时到达的多个请求只建一个子会话、只划拨一次，其余拿到同一会话（200）。
- **重签不重新划拨**：重签（§4.9.3，T03-8）沿用原划拨，不写新的 `allocate`，也不结算；子授权与父授权都沿用原 ID，结算照旧按划拨行里的 ID 取实际用量。
- **闲置关闭**：`origin = subagent` 的会话超过 `[sessions] subagent_idle_close_seconds`（默认 900，0 为关闭此功能）没有任何新记录（调用、结果、执行、污点、重签）时，
  由 kernel 以 `idle` 关闭并按实际用量结算，未用部分退回父方。还有打开的子会话、有进行中的工作（已开始执行却还没上报结果的调用——只算到该调用自己的墙钟上限
  `constraints.limits.wall_seconds` 再加 60 秒为止，被杀的垫片或崩溃的 harness 永远不报结果，不能占着份额直到信封过期；或未结的预留：模型请求、执行的上界），
  或在锁内复查时已有新记录的不关；从深到浅处理，所以整棵闲置的子树一次关完。按 `client_ref` 查到会话（200）也算一次活动（只在内存里），调用方因此有完整的一个窗口去用它。
  “活动”只看会话记录：模型请求结算预留不写会话记录，所以只发模型请求、15 分钟里没有调用或污点的子代理会在两次请求之间被关掉（下一次请求以 `NotFound` 失败，按 `client_ref` 重开）。
  按引用查询的内存刷新在写者失败后的重读里会丢掉。关闭失败、仍留在内存里的已关闭子代理也由闲置扫描完成关闭并结算。
  关闭后 `client_ref` 空出来，下一次同样的请求建新的子会话，从父方此刻剩下的预算里重新划拨，并继承父会话此刻的污点。不是子代理的会话不按闲置关闭。
- **父会话关闭先关子会话**：§4.8 的关闭先把父会话记为“正在关闭”（此后它下面不能再建子会话），再按深度从深到浅关闭打开的子孙，每个只在没有打开的子会话时关闭并按实际用量结算，
  最后关闭父会话本身（T03-7，§4.7.2）。

`aggregates.json`（原子替换）折叠到某个 `(seq, hash)` 为止：按 UTC 日的总计、未归属、按来源，以及按小时 × 来源类型 × 服务商 × 模型 × 来源的桶（每桶另记其中没有价格的请求数，见下），外加折叠点上仍未结算的预留表；
快照只由上一份快照与被折叠的记录本身构建，与内存状态无关，所以在后面的文件里才结算的预留重放时照样找得到。会话与授权的合计不进快照（见下）。
启动时载入快照、删掉快照已覆盖却还没删的文件（折叠在换快照与删文件之间中断），再重放之后的账本。原始账本保留 14 天，日聚合保留 400 天。会话预算所需的“本会话资源用量”在内存里按会话维护，
会话存续期 ≤ 24 小时（T02 `ceiling.envelope_ttl_seconds`），远小于账本保留期，所以重建总能找到全部记录。

**现状（T03-9）**：[`usage.rs`](../../../crates/andromeda-runtime/src/usage.rs) 的 `UsageStore` 与 `UsageTicket`，测试在 [`tests/usage.rs`](../../../crates/andromeda-runtime/tests/usage.rs)。

- 每个 UTC 日一个 `usage/ledger/<YYYY-MM-DD>.jsonl`，用 `ChainedLog` 跨日接续（新的一天经写者的 `replace_log` 在写者线程里开新文件，并发的调用方经一把异步锁只换一次）。
  行的形状见上；预留的各字段放在嵌套的 `reservation` 里（serde 的 `flatten` 与 `deny_unknown_fields` 不能同用）。
- `reserve_if(what, now, check)`：在账本锁内对已含全部先前预留的合计运行 `check`（`LedgerView` 给出会话、授权与 `totals(&[LedgerKey])`），通过即先计入内存再同步落盘，
  写不进去就撤回，所以并发的调用方不会同时通过一个只够一份的上限；`reserve` 是不带检查的版本。写入在独立任务里完成，调用方中途放弃也不会让内存与文件不一致。
  `record(charge, at)` 记事后计量的用量：立即计入内存，写入为 `Sync`（#363 评审：没有预留兜底，断电丢了就少计）；写入失败也不撤回（用量已经发生）。
- 结算：`UsageTicket::settle(self, actual, by, now) -> Result<(), UsageError>`（比上文接口多了结算方与时间），在独立任务里完成；同一预留同时只能有一个结算在写（`settling` 集合），
  第二个得到 `NotOpen`。实际值超过预留量照实记录并置 `exceeded_reservation`，同时记一条告警日志。票据未结算就被丢弃时，在有 tokio 运行时的情况下补写 `"by":"dropped"`。
- 合计以 `u128` 累加，对外饱和到 `u64`：一个按 `u64::MAX` 预留、按 0 结算的请求不会抹掉同一天的其他花费。窗口：`totals(&[LedgerKey])`（`Day`、`Month`、`UnattributedDay`、`OriginDay`，T05 §4.8.4），
  `between(from, to)`、`session`、`grant`、`day`（`DayTotals`：总计、未归属、按服务商/模型、按来源、按来源类型、按小时的桶）。
- 启动：载入快照（其中未结算的预留重新计入会话与授权），删掉快照已覆盖的残留文件（`compaction_leftovers`），校验全部保留的日文件（只有最后一个文件可以有撕裂尾并被修复），重放出合计。
  `recover()` 只结算启动时就未结算的预留（按预留量写 `"by":"recovery"`），不碰此后发出的票据。
- 只读校验（T10-18）：`verify_ledger(dir)` 做 `open_ledger` 的全部检查（快照、跨日的链、只有最后一个文件可以有撕裂尾、以本版本的类型重放全部记录）而不修复、不删文件，
  给出每个日文件已验证的长度；`state export` 只带到这个长度（撕裂的半条不带，已折进快照的日文件不带），`state import` 用它校验暂存的账本且不接受撕裂尾。
- 折叠：`compact(now, raw_retain_days, aggregate_retain_days)` 要求 `raw_retain_days ≥ 2` 且聚合保留期不短于原始保留期；把早于原始保留期、早于当前文件的日文件按上述规则折进 `aggregates.json`，
  先原子替换快照，再逐个删文件并同步目录。删不掉的文件下一轮还在，其中快照已覆盖的记录（`seq ≤ through_seq`）不再折叠，否则用量会算两遍（v0.2.1 发布后评审）。会话与授权合计只由原始文件重建：会话存续 ≤ 24 小时，远小于原始保留期。`compact` 是阻塞 I/O，`maintain`（T03-8）在阻塞池里调用。
- 子会话划拨（Q14 (b)）：`allocate_if(parts, now, check) -> Option<Vec<String>>`（全部或全无）、`release(id, actual, by, now)`、`allocations()`；
  `Allocation { child, from: AllocatedFrom::{Session(父会话), Grant { parent, child }}, usage }`，`SettledBy` 增加 `released` 与 `reconciled`。
  `release` 只结算划拨，不结算预留，同一划拨只能结算一次。快照的 `held` 带着折叠点上仍未结算的划拨（为空时省略，旧快照照常读入），启动时重新计入父方。
  签发、关闭与启动对账的接线随 T03-7。
- 会话服务的 `model_call`、`exec_started` 包装（在会话锁内判定并经 `reserve_if` 预留）随 T03-7；`maintain` 里定时调用 `compact` 随 T03-8。
- 与 T05 §4.8.4 的对应：`record_model` 对应 `record`（异步，经写者；`at` 取完成时间）；`totals` 同名；`query` 的按小时桶由 `day().hours` 提供，按会话的部分取会话记录。
- **没有价格的请求**（发布项 48，T05 §4.11.4）：`Reservation` 末尾加 `unpriced`（`true` 表示这次模型请求记账时没有价格，花费 0 是“不知道”），为假时不写出，所以已有的记录、golden 与卷不变，旧记录读作有价格（00 §8，不需要迁移）。
  每个按小时桶在 `DayAcc::unpriced` 里按 `requests` 计这些请求（预留与结算的替换同其他维度），只记有的桶；`aggregates.json` 里没有时不写出，旧快照读作全部有价格。`DayTotals::unpriced` 给出各桶的数目。
  测试 `tests/usage.rs` 的 `unpriced_requests_are_counted_per_hour`（事后记录与预留后结算都计入、有价格的记录行不变、重启重放与折叠后从 `aggregates.json` 读回的数目相同）。
  四类 token 明细与 `outcome` 不进账本，记在 `model.request` 审计事件里（T05 G16）。
- 测试：预留与结算的替换、三种行的 golden、日/月/来源/未归属窗口与按小时桶、按完成时刻计入、跨午夜结算后折叠再重启、折叠时仍未结算的预留、折叠在删文件前中断、
  折叠参数检查、16 路并发的有上限预留只放行 3 个、写入失败的预留被撤回、午夜 16 路并发只开一个新文件、`recover` 不碰活票据、接近 `u64::MAX` 的合计、崩溃与丢弃票据、跨日文件、篡改；
  划拨计入父方而不进日合计、结算后父方只承担实际用量、重启后仍在且 `recover` 不碰、16 路并发的子会话划拨只放行 3 个、写入失败全部撤回、检查拒绝时什么都不写、
  折叠后仍在、`release` 不结算预留也不结算两次、两种划拨行与 `reconciled` 结算行的 golden。

### 4.6 v0.1 `FileTaskStore`

| 不变 | 变化 |
|---|---|
| 磁盘格式（revision 文件、`.latest` 指针、`.lock`、压实）与写序 | 根目录固定为 `kernel/tasks/`（原 `--state-dir`） |
| `/v1/tasks…` 的 wire 形状与 golden 测试（`task_json_shape_is_locked` 等）不改一个字节 | 新建文件显式 `mode(0o600)`（T04 对 `kernel/` 下宽于 0600 的文件拒绝启动；现有代码依赖 umask） |
| `MAX_PLAN_ACTIONS`、`MAX_TASK_CAPABILITIES`、乐观并发、门控转换 | `TaskService` 的 `PolicyEngine` 用 T02 `RuleSet::to_v1_policy_set()` 构造，代际激活时 T04 换一个新实例（`TaskService` 可廉价克隆） |
| `spawn_blocking` 调用方式 | 请求体里的 `actor` 由 T04 改写为 `"<主体>/<原值>"`，形状不变、取值带上了真实主体 |
| 准入模式仍是 `unsigned_for_development`：v0.2 里**没有任何执行路径以 v1 任务状态为授权依据**（执行只走 `/v2/exec` + 逐调用授权），由一条依赖测试守住：`andromeda-executor` 不依赖 `TaskService` | v1 任务的变化不写审计链（见 §9 未决 3） |

**现状（T03-1）**：`service.rs`、`store.rs`、`admission.rs` 原样移入 [`src/tasks/`](../../../crates/andromeda-runtime/src/tasks)，crate 根的 re-export 不变，v0.1 的全部测试原样通过。
`FileTaskStore` 以 0700 建根目录、以 0600 建锁文件、修订文件与 `.latest` 指针的临时文件（显式 mode，不依赖 umask）。`TaskService::with_rules(&RuleSet)` 返回共享同一存储、
策略换成 `to_v1_policy_set()` 的克隆，T04 在启动与每次代际激活时调用；T04-5 已把它接到守护进程（`Booted.tasks`，`kernel/tasks/`，端点表上的 `/v1/tasks…`）。测试在 [`tests/tasks.rs`](../../../crates/andromeda-runtime/tests/tasks.rs)：
新建文件全为 0600、应用规则后 v1 默认放行的 `kernel/` 读取被拒绝、`andromeda-executor` 的清单里没有 `andromeda-runtime` 依赖。

### 4.7 crate 接口

#### 4.7.1 存储与审计

```rust
pub struct Storage { pub audit: AuditLog, pub usage: UsageStore, /* sessions、writer 私有 */ }
impl Storage {
    /// T04 启动第 6 步：校验审计链并修复尾部、重放账本、修复各会话日志尾部，然后启动写者线程。
    /// 出错：分段不可读；中段断裂且 on_broken_chain = refuse；kernel/ 下权限过宽；写者线程起不来。
    pub fn open(home: &Path, cfg: &StorageConfig, now: DateTime<Utc>) -> Result<(Storage, RecoveryReport), StoreError>;
    /// 排空队列、fdatasync、写 head.json 与各会话检查点。T04 关闭序列在写 daemon.stopping 之后调用。
    pub async fn shutdown(self) -> Result<(), StoreError>;
}

#[derive(Clone)] pub struct AuditLog { /* 写者句柄 + 只读索引 */ }
pub struct AuditEvent {
    pub kind: &'static str,            // 必须在 00 §7 注册表里（测试断言）
    pub principal: Principal, pub session: Option<SessionId>, pub call: Option<CallId>,
    pub change: Option<ChangeId>, pub generation: Option<GenerationId>,
    pub summary: String, pub data: serde_json::Value,
}
pub enum Durability { Sync, Batched }
pub struct Ack { pub audit_seq: Option<u64>, pub durable: bool }
impl AuditLog {
    pub async fn append(&self, ev: AuditEvent) -> Result<u64, StoreError>;                 // 持久性取 §4.11 的默认表
    pub async fn append_with(&self, ev: AuditEvent, d: Durability) -> Result<Ack, StoreError>;
    pub fn query(&self, q: &AuditQuery, scope: &AuditScope) -> Result<AuditPage, StoreError>; // 阻塞，调用方放进 spawn_blocking
    pub fn export(&self, req: &ExportRequest, out: &mut dyn Write) -> Result<ExportSummary, StoreError>;
    pub fn verify(&self, range: VerifyRange) -> Result<VerifyReport, StoreError>;
    pub fn tail(&self) -> AuditHead;                                                       // {seq, hash, segments}
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("I/O error on {path}: {source}")] Io { path: PathBuf, source: io::Error },
    #[error("{path} is corrupt at byte {offset}: {reason}")] Corrupt { path: PathBuf, offset: u64, reason: String },
    #[error("audit chain broken at seq {first_bad_seq}")] ChainBroken { first_bad_seq: u64, segment: PathBuf },
    #[error("{path} has mode {mode:o}, wider than allowed")] Permissions { path: PathBuf, mode: u32 },
    #[error("storage writer has failed and is refusing writes: {0}")] WriterFailed(String), // 写者的 WriterError::Failed
    #[error("writer queue full")] Backpressure,
    #[error("the writer has stopped")] Stopped,
}
```

#### 4.7.2 会话服务

```rust
pub trait EnvelopeIssuer: Send + Sync + 'static {            // T04 实现：调 T02 envelope_spec，补 ID、时间、source，签名
    fn issue(&self, req: &IssueRequest<'_>) -> Result<Envelope, IssueError>;
    fn sign_grants(&self, session: SessionId, approval: ApprovalId, resources: &[Resource],
                   now: DateTime<Utc>) -> Result<Vec<Grant>, IssueError>;
    fn verify_envelope(&self, env: &Envelope) -> SignatureStatus;   // 信封与其中每条授权
}
pub struct IssueRequest<'a> {
    pub ctx: &'a ContextSnapshot, pub session: SessionId, pub origin: &'a SessionOrigin,
    pub requested_mode: Option<PermissionMode>,
    pub parent: Option<(&'a Envelope, &'a Usage, &'a BTreeMap<CapabilityId, Usage>)>, // 子代理：父信封、父会话与父授权已用量（含子会话占着的划拨，§4.5）
    pub created_at: DateTime<Utc>, pub not_after: Option<DateTime<Utc>>, // 重签时不得晚于原到期时间
    pub carry_grants: &'a [Grant],                             // 重签时保留的 Approval / Operator 来源授权
    pub now: DateTime<Utc>,
}
pub trait ApprovalPort: Send + Sync + 'static {               // T04 确认代理的适配器
    fn request(&self, req: ApprovalRequest) -> Result<ApprovalId, ApprovalPortError>;  // 映射为 T04 的 NewApproval{kind: Call, …}
    fn view(&self, id: ApprovalId) -> Option<ApprovalView>;    // {facts: T02 ApprovalFacts, scope: Option<Once|Session>, offered_grants, used}
    fn consume(&self, id: ApprovalId) -> Result<(), ApprovalPortError>;                // 幂等
}
pub trait KernelContext: Send + Sync + 'static { fn snapshot(&self) -> Arc<ContextSnapshot>; }
pub struct ContextSnapshot {                                   // T04 用 ArcSwap 维护，代际激活与姿态变化时替换
    pub rules: Arc<RuleSet>, pub generation: GenerationId, pub posture: Arc<Posture>, pub posture_digest: String,
    pub executor: Arc<IsolationAttestation>, pub harness: Arc<IsolationAttestation>, pub brokers: BrokerFacts,
    pub stopped: bool, pub model_routes: Arc<Vec<(ProviderId, Vec<String>)>>,
}

impl SessionService {
    /// T04 在启动第 9 步之后构造；对账：日志里带 `approved` 的放行逐个调 consume（幂等）。
    pub fn new(storage: &Storage, cfg: SessionConfig, issuer: Arc<dyn EnvelopeIssuer>,
               approvals: Arc<dyn ApprovalPort>, ctx: Arc<dyn KernelContext>,
               secrets: Arc<dyn SecretMatcher>) -> Result<Self, StoreError>;
    pub async fn create(&self, by: Principal, req: CreateSession) -> Result<SessionView, SessionError>;
    pub async fn get(&self, by: Principal, id: SessionId, calls: usize) -> Result<SessionView, SessionError>;
    pub async fn authorize(&self, by: Principal, id: SessionId, req: CallRequest) -> Result<Decision, SessionError>;
    pub async fn record_outcome(&self, by: Principal, id: SessionId, req: OutcomeReport) -> Result<OutcomeAck, SessionError>;
    pub async fn taint(&self, by: Principal, id: SessionId, sources: Vec<TaintInput>) -> Result<TaintAck, SessionError>;
    pub async fn close(&self, by: Principal, id: SessionId, message: Option<String>) -> Result<CloseAck, SessionError>;
    /// T05：在会话锁内调 evaluate_model_call，放行则同步写预留后返回票据。
    pub async fn model_call(&self, id: SessionId, provider: &ProviderId, model: &str, reserve: Usage)
        -> Result<ModelCallGrant, SessionError>;          // enum { Allowed { verdict, ticket }, Denied(Verdict) }
    pub async fn exec_started(&self, id: SessionId, call: CallId, reserve: Usage) -> Result<UsageTicket, SessionError>; // T06
    /// T04 每 60 秒调用：关闭过期会话、搬移与删除已关闭会话、审计与账本的清理与折叠。
    pub async fn maintain(&self, now: DateTime<Utc>) -> Result<MaintainReport, SessionError>;
}
/// 模型与执行共用。未调用 settle 就被 drop 时，按预留量写 settle（by = "dropped"），保证不少计。
impl UsageTicket { pub async fn settle(self, actual: Usage, by: SettledBy, now: DateTime<Utc>) -> Result<(), UsageError>; } // 现状见 §4.5

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("session {0} not found")] NotFound(SessionId),
    #[error("call {0} not found in this session")] CallNotFound(CallId),
    #[error("forbidden")] Forbidden,
    #[error("bad request: {0}")] BadRequest(String),
    #[error("call {0} was already allowed with different content")] CallConflict(CallId),
    #[error("outcome for call {0} already recorded with different content")] OutcomeConflict(CallId),
    #[error("open session limit {0} reached")] TooManySessions(usize),
    #[error("subagent depth exceeds {0}")] TooDeep(u8),
    #[error("parent session {0} is closed or not found")] ParentUnavailable(SessionId),
    #[error("no envelope template for this origin and posture")] NoTemplate,
    #[error(transparent)] Store(#[from] StoreError),
    #[error("approval broker: {0}")] Approval(String),
    #[error("envelope issuer: {0}")] Issue(String),
}
```

`ApprovalRequest` 的字段与 T04 `NewApproval` 一一对应：`session`、`call`、`summary`（harness 的原文，界面标为“来自 agent 的说明”）、`details = {subject, actions_rendered}`、
`digest`（T02 `Verdict.approval` 的摘要）、`risk`、`taint`、`ttl_seconds`（默认 900，§5）。

**现状（T03-7 第一部分）**：[`sessions/service.rs`](../../../crates/andromeda-runtime/src/sessions/service.rs) 与 [`sessions/ports.rs`](../../../crates/andromeda-runtime/src/sessions/ports.rs)，
测试在 [`tests/session_service.rs`](../../../crates/andromeda-runtime/tests/session_service.rs)（真实的卷、写者、审计与账本，签发器走 T02 `envelope_spec`）。
`authorize`、`record_outcome`、`model_call`、`exec_started` 与执行器的 `CallStore` 适配随第二部分。与上文接口的差别：

- `EnvelopeIssuer::issue` 返回 `Issued { envelope, allocation, lendings }`：子代理从父会话与各父授权划走的量（Q14 (b)）。`lendings` 把 T02 的 `GrantSpec.allocated_from` 对上签发器分配的子授权 ID，
  只有签发器知道这个对应。`IssueRequest.parent` 为 `ParentUsage { envelope, usage, grant_usage, depth }`（父方用量含打开的子会话占着的划拨）。`verify_envelope` 返回 `bool`；`sign_grants` 见 T03-16 的现状（§4.9.2）。
- `SessionService::start(dirs, writer, audit, usage, issuer, ctx, cfg, index, now)` 取代 `new(storage, …)`，在 `SessionDirs::recover` 与 `UsageStore::recover` 之后调用，
  并按 §4.5 对账：子会话已不打开的划拨，已关闭的按其实际用量、损坏的按划拨量、从未存在的按账本里的量结算（`reconciled`）。各方法多一个 `now` 参数，便于测试。
- **创建子代理**：父会话必须打开且由 harness 创建，请求方也必须是 harness；父会话在签发与划拨之间一直锁着，所以父方用量在两者之间不会变。
  `allocate_if` 的检查再确认一次父会话与各父授权此刻仍够（调用计数 + 账本），不够返回 `ParentBudget`（429 `budget_exhausted`，`dimension = "parent_budget"`）。
  划拨成功后才建目录、写 `opened`；写入失败时立即按 0 退回划拨（退不成的由下次启动对账）。子会话继承父会话的污点来源。会话上限把正在创建的会话也算进去。
  父会话在某个它以正数限额的维度上剩不到 2（一半向下取整为 0，子会话在那里会拿到 0）时，签发前就返回 `ParentBudget`，不建零预算的子会话（Track C 的要求 (e)）；
  父会话模板本身限为 0 的维度（如 `wall_seconds = 0`）不算。父会话或它的任一祖先正在级联关闭时返回 `ParentUnavailable`（在父会话锁内检查）。
- **关闭**：开始时先把本会话记为“正在关闭”，此后它下面不能再建子会话；然后按深度从深到浅关闭全部打开的子孙（`parent_closed`，由 kernel 关闭），
  每个会话只在**没有打开的子会话**时才关闭（在它的锁内检查；子会话在父会话锁内建成并登记），否则留到下一轮，直到没有子孙为止，最后关闭本会话。
  所以关闭开始前刚建成的子会话也先于它的父会话关闭并结算，父方不会替孙会话的划拨付账。每个子代理关闭后按实际用量结算它的划拨，父方只承担用掉的部分。
  关闭后立即写检查点、释放写者日志并把目录移到 `closed/`（§4.9.4 第 2 步只剩处理崩溃留下的目录）；之后到达的 `tainted` 经 `reopen_closed` 追加。
  重复关闭返回原关闭信息（`cascade` 记在 `ClosedInfo` 里），`audit_seq` 为空；等在锁上时会话已被另一次关闭关掉的，同样得到原关闭信息，而不是 503。
- **启动对账**的顺序：从最深的子会话开始（§4.5），先结算子会话本身不再出借的划拨。
- **请求跑完为止**：`create`、`close`、`taint` 在自己的任务里运行，调用方（HTTP 连接）中途离开也不会停在写入与内存更新之间。
- **污点**：写入全部提交的来源（同步），已关闭的会话也接受；向上追加到每个仍打开的祖先（`via_child`），中间已关闭的祖先跳过、继续向上。
  对 `closed/` 下日志的迟到追加按会话加锁（从载入已关闭的状态到释放日志），两个并发的迟到追加不会从同一个 head 写。
  `reference` 与关闭的 `message` 落盘前去掉控制字符，并按已存密钥脱敏（§4.13，T04-5）。
  本会话与全部打开的祖先在**一个**同步事务里写（T03-12）：写或同步失败时哪个都不变。事务里先写最高的祖先、最后写本会话，写者又按首次写入的顺序同步各日志，
  所以进程在任一写入之后被杀，留下的都是这一顺序的前缀：一个会话保留了这条污点，它的祖先就都保留了（只留审计行而没有会话行的，启动时按 §4.9.1 丢掉会话行，那一侧本来就没有）。
  锁自下而上取（本会话、父会话、……），与重签相同；遇到已关闭的祖先跳过，继续向上。
  对已关闭会话的迟到污点也一样：它在 `closed/` 下的日志与打开的祖先在同一个事务里写，它的记录在最后（#310 评审：原先先单独写已关闭的日志、再写祖先，两次事务之间被杀或祖先的事务失败，
  已关闭的子代理留下来源而仍在活动的父会话没有；测试 `a_late_taint_of_a_closed_session_reaches_its_ancestors_or_none`）；持该会话的已关闭日志锁时向上取祖先的会话锁，不会死锁：没有路径持会话锁去等已关闭日志锁。
  之前一次迟到追加因写者失败而没能把已关闭的日志从写者里移回时，下一次追加先移回再从磁盘重新加入，不再一直被拒（迟到的结果同样）。
  读祖先遇到 I/O 错误时整次报告 503、什么都不写，本会话自己的污点也不写（同一事务），由 harness 重试；这个错误一直存在时，本会话也一直没有这条污点。
  残余：断电（而非进程被杀）时前缀性质不保证：内核可能在父会话的 `fdatasync` 之前就把子会话日志的未同步页写回磁盘，即使同一批里没有别的事务先写过那个日志。
  审计 `session.tainted.data` 为 `sources[]`（`kind`、`reference`、`call`）、`via_child`、`total_sources`、`dropped`；`session.created.data` 按 §4.4.1，另加 `allocation`。
- **载入**：首次使用或写者 epoch 变化后载入；epoch 变化时写者仍持有日志，用只校验的 `read_open` 重读。信封验签失败或授权超过 256 条时写 `session.closed{reason:"corrupt"}`、
  `mark_corrupt`，之后 `GET` 返回 `SessionView::Corrupt { id }`。`children` 取自打开会话的索引，已关闭的子会话不列出。
- **T03-8 第三部分**：重签时同一资源的授权沿用原 ID（§4.9.3 现状），子代理的划拨不需要接到新 ID 上。`maintain` 的过期关闭与按保留期删除见下面 T03-8 第一部分的现状，
  Web 会话关闭后的接续见 §4.8（第二部分）。

**现状（T03-7 第二部分）**：同一文件，测试同上。

- **端口**：`SessionService::start` 的协作者合成 `Ports { issuer, approvals, ctx }`。`ApprovalPort` 为异步的 `request(ApprovalRequest) -> Requested`（`Asked(id)`，或 `Refused{code, message}`：确认代理不问而直接拒绝，会话服务把它变成带该原因码的拒绝判定，T04-10）、`view(id) -> Option<ApprovalFacts>`、
  `consume(id)`（幂等，异步：broker 持写锁）、`session_closed(id)`（T04-10 第二部分 b：关闭落盘后调用，取消会话的事项；必需方法，没有默认实现）；`ApprovalRequest` 带 `session`、`call`、`summary`、T02 `ApprovalSubject` 与摘要、`risk`、`tainted`、`ttl_seconds`（`[sessions] call_approval_ttl_seconds`），
  `confirms`（批准后本会话不再询问的 T02 确认键，经 `ConfirmKey::describe` 写成文字，即 F04 §3.3 的 `details.confirms_for_session`；只会再询问时为空），
  以及内核的说明 `CallDetails`（原因及文本、保留的污点来源与 `taint_dropped`、会话来源、信封模式；F04 §5.1）。
- **`authorize`**（§4.9.2）：只接受 harness；`summary` ≤ 200 字符、`input_digest` 为 64 位小写十六进制，否则 400。`request_digest` 按 §4.3.2 计算。
  ① 同一 `call` 已放行且摘要相同返回存下的 `Decision`（不写、不计费），摘要不同 409；上次为 `Ask` 时取其批准的现状。④ `evaluate` 的上下文全部来自内核：
  调用计数加账本用量、已确认的授权、污点、当前代际与姿态；T08 的变更事实与 T06 的程序解析尚未接入，所以 `HarnessChange` 按分类不符拒绝、裸程序名不解析（fail closed）。
  ⑤ `Ask` 时若上次的批准仍待定且摘要相同就沿用，否则新建一项（摘要变了 T02 给出 `approval_stale`）。批准后的放行按 T01 不在 `Decision.approval` 里写批准 ID，
  所用的批准记在 `call.authorized` 审计的 `data.approval` 与 `call` 记录的 `used_approval`，判定落盘后 `consume`（失败只告警，下次启动对账，T03-16）。⑥ 持久性按 §4.11。
  放行且含 `Execute` 的调用在 `call` 记录里存下 `execute`：放行的动作本身、`allowlist` 执行的 `egress_hosts` 快照（T02 §4.11，按批准这次调用的同一上下文）、
  所用授权里来源为 `Approval` 或 `Operator` 的文件根（`granted_personal`）。已关闭的会话：200 `Deny envelope_expired`，只写审计，不写进已关闭的日志。
  ② 的重签见 §4.9.3 的现状（T03-8 第三部分）。
- **`record_outcome`**（§4.8）：同一调用只收一条结果，内容相同返回同一应答，不同 409；未放行的调用照收、`authorized = false`、同步写入；已关闭的会话经 `reopen_closed` 照收，
  在该会话的迟到追加锁内进行，并且一律同步写入（关闭后的日志写完即释放，审计行必须先落盘）。
  证据 ≤ 16 条，`kind` ≤ 64、`summary` ≤ 200 字符，属性 ≤ 16 对、键 ≤ 64、值 ≤ 256 字符；`exec`、`output_digest` ≤ 128 字符；`error` ≤ 2000 字符、落盘截到 512。
  `error` 与证据的各文本落盘前去掉控制字符并按已存密钥脱敏（§4.13，T04-5）。更早的调用走冷路径（下一条）。
- **冷路径（T03-12）与窗口（T03-17）**：内存里每个会话留最近 `RECENT_CALLS = 32` 次调用的完整条目（不少于 `GET` 默认的 20 条），
  另留至多 `PINNED_CALLS = 8` 条更早而仍要用的（`CallEntry::pin`）：已开始、未上报、未过其墙钟上限加宽限的执行（闲置关闭据此不关子代理），会话批准给的、信封还没有的授权（T03-16 的欠账）。
  **超过 8 条时（#398 评审）**：先留执行、再留欠账，各自从新到旧，其余照常离开窗口进 `older`，不报错、不写记录。被挤出的执行不再让闲置关闭跳过它的子代理（子代理可能在执行还在跑时被闲置关闭，
  执行的结果仍按 §4.8 收进已关闭的会话），它的结果与查询走冷路径，照样正确；被挤出的欠账不再在下次重签时补上，那次批准给的会话级授权就此丢了，下次同样的调用再询问一次（失败时更严）。
  执行优先，因为丢掉它会关掉正在进行的工作，丢掉欠账只是多问一次。要挤出，得有 9 条以上同时仍要用、且每条之后又来了 32 次调用。
  测试：`past_eight_pinned_calls_an_execution_in_flight_stays_before_owed_grants`（最早的执行加 8 条欠账，全部挤出窗口后最早的欠账离开、执行留下，从日志重放也一样）、
  `the_ninth_execution_in_flight_past_the_window_leaves`（9 个执行，最早的离开，它的结果仍从冷路径收下）。
  每条记录折叠之后修剪一次（`RecentCalls::trim`，按该记录的时刻判断；内存与重放走同一条路径，检查点照存）。条目里的 `outcome`、`execute` 装箱，条目本身也装箱（B 树节点不论用满与否都占 11 格），
  `CallEntry` 由 776 B 降到 384 B，每条连同字符串约 0.6 KB（第一步测得每条 1.28 KB）。挤出窗口的调用记在 `RecentCalls` 的 `older` 里：一个大小固定的布隆过滤器（`OlderCalls`），
  按出厂模板 `uses` 的最大预算 2 万次（`OLDER_CAPACITY`）、误报 0.1% 设计：287 552 位（35.1 KiB）、10 个哈希，第一次有调用挤出时分配，之后调用再多也不长；超过 2 万次仍不漏报，只是误报变多。
  哈希是 SHA-256，以会话自己的密钥打头（`opened` 记录的 `call_key`，创建时随机，只在内核的日志里；没有它的旧日志由会话 ID 推出），harness 选不出在其中相撞的 ID。
  检查点必带 `older`（密钥、计数、位图）：#367 的 ID 集合与更早的检查点不再能解析，按坏检查点忽略，会话从日志重放。
  按调用查找时（authorize 第 ① 步的重放、冲突与已有结果的判断，`record_outcome`，执行器的 `authorized_execute`，`exec_started`，`consume_execute`，启动时的 `settle_approvals`）：
  在窗口里照旧取内存；`older` 说可能有才读盘：打开的会话经调用索引只读点名它的块与尾部，对内核持有的哈希逐行核对（§4.4.6，发布项 18）；
  没有索引、或附属文件缺失与不符时，`SessionDirs::find_call` 只读该会话自己的日志（`open/` 下，否则 `closed/` 下），像其他读取一样从创世起验链，
  逐条折叠并跟着这个调用走（`CallTrail`：最后一条 `call` 记录，其后的 `outcome` 与 `executed`），得到窗口不限长时内存里会有的那一项，此后按在内存里一样作答。
  **头部核对（#367、#398 评审）**：`find_call` 与 `find_newest`（`GET ?calls=` 窗口以外）走到的链尾必须正是会话状态的 `seq`（打开的取内存里的，关闭的取在其 closed 日志锁下读出的），否则按损坏处理：
  日志被截到一个合法的前缀（例如截在某个调用的 `call` 记录与它的 `executed` 之间）照样能验过，没有这条核对，过滤器说“也许”、日志说“没有”就会被当作新调用，那个调用会再跑一次。
  `older` 说没有的 ID 是会话从未有过的调用（过滤器不漏报），不读盘：新调用的热路径不变（每次未命中都扫盘会让长会话的每次授权都扫一遍）；误报的 ID 读一次盘，日志读到会话自己的 `seq` 而没有就答不知道（重算了链的改写：运行中的内核持有调用索引的锚点，冷路径对照它们发现并搁置（§4.4.6）；内核停机期间的改写任何读者都发现不了，重启后与误报分不出，§4.3.3）。冷路径在会话锁内读（关闭的会话在其 closed 日志锁内），没有并发追加。
  本文未对冷路径另设界限（如信封有效期内或会话打开时），只限于该会话自己的日志：已关闭的会话照样能查（执行器另按 T06 §4.12.3 的 300 秒判过时）。
  冷路径上验链失败按载入时的损坏处理（§4.3.4）：写者放开日志、会话移出内存并被搁置（审计 `session.closed{reason:"corrupt"}`、Web 链接加 `unknown` 来源），
  本次请求答 `NotFound`，`GET` 答 `Corrupt` 视图；关闭的会话按 §4.9.1 的读取时搁置。没有 503。
  **上限（T03-17 第二步）**：`older` 每个会话至多 35.1 KiB，64 个会话至多 2.2 MiB，与调用多少无关（#367 按集合存 ID，`uses = 20000` 时 64 个会话约 37 MiB）。
  查找仍精确：很久前挤出的调用照样从日志查到；从未有过的 ID 答不知道，过滤器误报的也一样（日志里没有）。2 万次调用时 10 万个从未发过的 ID 测得误报 0.09%–0.11%。
  代价在时间：窗口外的查找与误报的新调用各读一次盘。整条扫描与日志长度成正比，2 万次调用的会话一次 0.29 / 0.34 s（M0，amd64 / arm64），超出 §4.11 的目标；
  经调用索引（发布项 18，§4.4.6）只读一两个块与尾部，同样的会话一次 4.6–4.8 / 3.7 ms（M0，§4.11 的现状）。过滤器说没有的 ID 不读盘（M0 一次结果上报 0.03–0.24 ms）。
  `GET ?calls=n` 在 n 大于窗口且已有调用挤出时，从日志按窗口为 n 折叠一遍取最新的 n 条（`SessionDirs::find_newest`，同样在会话锁内读，验链失败同样搁置），与窗口不限长时内存里的相同；默认的 20 条走内存。
  **它的代价（#398 评审）**：`?calls=33..200` 每次都验链并折叠整条日志，2 万次调用时约 0.3 s（与上面一次冷路径查找相同），期间持有该会话的锁，同一会话的其他请求（authorize、结果、执行器查询）等它；
  别的会话的按 ID 查找不受影响：冷路径的读在阻塞线程池里跑（`SessionService::read_log`），不占运行时的工作线程；经调用索引的查找另有自己的许可（`INDEX_READS`，见下），不在它后面排队；
  别的会话的整条读（`?calls=` 超出窗口、关闭的会话、索引的回退、harness 的归属检查、污点经过的已关闭祖先）与它共用 `COLD_READS`，要等它读完。许可先来先得：一个反复 `GET ?calls=200` 的调用方每次让排在它后面的那次读多等一次整条读，
  2 万次调用时约 0.3 s（M0 整条扫描的查找 0.29 / 0.34 s，amd64 / arm64，§4.12）；关闭的会话的一次查找是两次整条读（`load_closed` 折叠，再 `find_call`），各取一次许可，M0 合计 0.46 / 0.37 s；
  N 次整条读同时排队时，最后一次要等前面的 N−1 次。没有挪到锁外：那要在锁内取写者给出的链头、
  在锁外只验到那个链头为止（`chain::verify` 现在验到文件末尾，锁外有新的追加就会对不上而误判为损坏），验出损坏时再取锁、确认会话还是那个状态之后搁置；
  误判会把一个好好的会话当作损坏关掉，所以这一步留给冷路径的修法一并做（§4.11 的现状，发布项 18）。#406 的索引让按 ID 查找变便宜，取最新 n 条仍要折叠，所以这笔代价两种情况下都在。
  **两个许可，各自同一时刻至多一次（#398、#406 评审）**：冷路径的读跨会话排队，信号量的许可读完才放。
  - **整条读**（`COLD_READS = 1`）：`find_newest`（`?calls=` 超出窗口）、`find_call`（关闭的会话）、`find_call_building`（调用索引的回退：没有索引或附属文件不符，它同样经共享的链头检查，日志必须结束于会话的 `seq`），
    以及关闭的日志的每次整条折叠（`load_closed`，见下面“整条读只留答案要的东西”一条的末尾）。
    每次读的工作集在 #406 评审后续之后很小（只留答案要的，见下）：M0 上整条读的各阶段在 64 个会话到上限之上各自只再加 +0.13–0.16 MiB（[run 49153708857](https://github.com/oratis/Andromeda/actions/runs/49153708857)，§4.12；此前一次约 1 MiB）；
    分配器留住用过的最高点，不设上限时 N 次同时进行的整条读就留住 N 份（§4.12）；代价是一次整条读要等排在它前面的读完（见上一段）。
  - **经调用索引的查找**（`INDEX_READS = 1`，发布项 18，§4.4.6）：只读一两个块与尾部，几毫秒（M0 4.6–4.8 / 3.7 ms），工作集小；有自己的许可，所以一次整条读（例如反复的 `?calls=200`）不会让别的会话的按 ID 查找等它。
  - 内存的上限因此是一次整条读加一次索引查找，两者的工作集都小（下一条）；§4.12 的基准有一次整条读的阶段。
  - **整条读只留答案要的东西**（#406 评审后续）：`find_call` 与 `find_call_building`（索引的回退）不再折叠会话状态（信封就有 256 条授权），只跟着生效的信封（ID、代际、姿态摘要，来自 `opened` 与每条 `resigned`）与那一个调用，
    与经索引的查找一样；`find_newest` 只留最新的 n 个调用，且每个只留 `GET` 显示的字段（`RecentCallView`），重新判定的调用像窗口那样移到最后。验链与链头检查不变；
    不以 `opened` 开头、或有第二条 `opened` 的日志在这里照样是损坏（测试 `whole_log_lookups_still_refuse_a_log_that_is_no_session`）。
    折叠的其余拒绝（例如 `closed` 之后只许 `tainted` 与 `outcome`、重签的信封属于别的会话）这三个读不再检查，靠启动恢复：打开的日志在启动时已从创世起验链并从头整条折叠过（§4.9.1），关闭的会话在查找之前先经 `load_closed` 整条折叠。
    关闭的日志的每次整条折叠（`load_closed`）都走 `read_log`，在阻塞线程池上持一个 `COLD_READS` 许可：读关闭的会话（`read_closed`）；harness 的归属检查（`harness_owns`，`GET /v2/audit?session=` 与 harness 的 `/v2/approvals` 列表经它，
    异步，不在运行时的工作线程上读，列表里每个会话每次请求只查一次，一个接一个）；污点向上传播时经过的已关闭祖先（只留它的 Web 引用与父会话）。
    后两者此前绕过许可（前者还同步地在审计接口的工作线程上读），N 个并行请求点名同一个 2 万条的关闭会话就是 N 次同时的整条折叠（#441 评审）；
    测试 `ownership_and_taint_walk_reads_wait_for_the_cold_read_permit`、`the_harness_audit_scope_reads_a_closed_log_off_the_async_thread`、`a_harness_listing_reads_closed_logs_under_the_cold_read_permit`（`andromeda-daemon`）。
  - **按行读而不建 JSON 树**：链的检查（`chain::classify`）原来把每一行读成一棵 `serde_json::Value`，只为知道它是不是一个 JSON 对象；会话的 `opened` 行就是整个 256 条授权的信封，
    每次验链（启动恢复、冷路径的每次整条读、`audit verify`、调用索引封口时的读回）都建这棵树，分配器留住它：本地测得这就是一个线程第一次整条读后留下的约 1.1 MiB（折叠与信封都不是，跳过信封不变）。
    现在用 `Shape` 读：与 `Value` 走同样的 `deserialize_any`（字符串按 `&str` 读，UTF-8 与转义照样检查；数字、深度与语法由同一个解析器），只留“是不是对象”一位；
    与按 `Value` 分类的旧实现（留在单元测试里作对照）在真实的行、截断、字节改动（非法 UTF-8、NUL、控制字符）、孤立代理项与错误转义、深度极限、越界数字、多个值上逐条一致（`classify_with_a_shape_is_classify_with_a_value`）。
  - **会话行直接读进记录**：`SessionRec` 是带 `type` 标签的枚举，serde 先把整条记录复制成一棵通用的树再读成变体；`parse_line` 对 `type` 在第一个字段的行（本 crate 写的每一行）直接读进变体，
    其余（`type` 不在第一位、缺失、重复、未知，或任何错误）交给派生的 `Deserialize` 决定，所以两者接受与拒绝的行完全相同、错误也相同（差分测试 `the_direct_line_parse_is_the_derived_one`，派生的实现留作对照）。
    `valid_line`（也是写者的属主检查）、`each_line` 与调用索引读块都用它。这一项本身对内存几乎没有影响，省的是解析的时间。
  - **许可归阻塞线程上的读，不归调用方的 future**：调用方被取消（future 被丢掉）时，读照样跑完，许可一直占到读完才放，不会让第二次读在它旁边开始（#406 评审）。
    会话锁仍在调用方的 future 里：取消后同一会话的下一个请求可以在读跑完之前进来，那次读的结果没人用。
  测试 `cold_reads_run_one_at_a_time`（8 个会话同时查各自很久以前的调用，经索引各自拿回原判定，同时进行的索引查找从未超过一次、没有整条读；8 个会话同时读 `?calls=200`，同时进行的整条读从未超过一次；去掉上限时测得 8 次同时）、
  `a_cancelled_cold_read_keeps_its_permit_until_it_ends`（整条读进行中取消调用方，第二次整条读等到它读完才开始）、`a_whole_log_read_does_not_hold_up_an_index_lookup`（一次整条读进行中，别的会话的索引查找照样作答）。
  **关闭的会话的链头检查不证明什么**：它的 `seq` 是从同一份 closed 日志读出来的（`load_closed` 从创世起验链并折叠），日志与自己比当然结束于自己的 `seq`；截到前缀的关闭日志照样通过，这是已知的缺口（#398 评审，a7）。
  已知限制：执行在其调用挤出窗口之后才开始的（`executed` 落在窗口外的调用上），折叠不把它放回内存，闲置关闭看不到它；#367 起即如此，窗口从 1 024 变成 32 之后更容易遇到。窗口外的 `executed` 记录不在内存里校验，由冷路径（`CallTrail`）校验，`consume_execute` 先经冷路径确认未执行过。
  测试：`tests/session_service.rs` 的 `an_outcome_past_the_window_is_recorded_once`（窗口以前的调用的结果收一次、重启后同一应答、内容不同 409；执行器查得到、只能开始一次）、
  `a_call_that_never_was_is_not_found_without_reading_the_log`（从未有过的调用 `CallNotFound`、执行器 `NotFound`，日志被就地改过一个字节也不察觉，即没读盘；
  窗口外的调用读盘时发现而搁置）、`a_replay_past_the_window_returns_its_decision_without_charging`（P5 的规则：原判定、不写不计费，重启后同样；内容不同 409）；
  `tests/sessions.rs` 的窗口记账。T03-17：`get_reads_calls_past_the_window_back_exactly`（`?calls=` 20、32、33、100、200、500 与窗口不限长时一致，重启后、关闭后同样）、
  `an_execution_in_flight_past_the_window_still_holds_a_subagent` 与 `grants_owed_past_the_window_are_still_added`（钉住的两种，重启后同样）、
  `at_the_uses_budget_an_old_call_is_found_and_a_stranger_stays_unknown`（`uses = 20000`：2 万次以前的调用查得到、得到原判定、结果收下；新 ID 与过滤器误报的 ID 都 `CallNotFound`），
  `tests/sessions.rs` 的 `the_older_filter_never_misses_a_call_at_the_uses_budget`（2 万个挤出的调用一个不漏，10 万个陌生 ID 误报低于 0.2%，再多 1 000 次大小不变，检查点原样读回）、
  #367、#398 评审：`a_log_cut_between_an_old_call_and_its_execution_is_corrupt`（截到 `call` 与 `executed` 之间，执行器不能再开始一次，日志被搁置）、
  `get_past_the_window_refuses_a_log_cut_to_a_prefix`（`?calls=200` 读到截短的日志时搁置，不答一个更短的列表）、
  `an_old_call_missing_from_a_rewritten_log_is_never_decided`（改写成另一个调用并重算链：运行中的内核对照锚点搁置该会话；停机期间改写的，重启后答 `CallNotFound`；都不判定、不执行）、
  `the_cold_path_reads_closed_sessions`（关闭的会话上：窗口外调用的结果收一次、执行器查得到、从未有过的调用 `NotFound`；关闭检查点以前被改的日志在冷路径读到时搁置）。
- **已有结果的调用不再判定**：同一 `call` 已有 outcome（例如先 `Ask`、harness 照样执行并上报了 `authorized = false`），再次 authorize 返回 409，不会再发确认请求、也不会变成放行。
- **已关闭但仍在内存里的会话**（关闭在 `closed` 落盘之后失败，会话留在打开的表里）：authorize 与已关闭的会话一样以 `envelope_expired` 拒绝（只写审计），
  `model_call`、`exec_started` 返回 `NotFound`，`consume_execute` 返回 `false`，所以 `closed` 之后不会写出 `call` 记录；再次关闭即可完成。
- **`model_call`**：在会话锁内调 `evaluate_model_call`，放行则以 `reserve_if` 同步写预留（`grant` 取判定里的模型授权）后返回票据；返回 `ModelCallGrant::{Allowed, Denied}`。
  预留在账本锁内检查会话预算（调用计数 + 账本，含其他未结的预留）与所计授权的预算仍能容下整个上界，容不下返回 `OverBudget`（429 `budget_exhausted`，`dimension = "session"`），什么都不占。
  **`exec_started`**：调用必须是放行的执行，按给出的上界（墙钟、CPU）为会话预留，同样检查预算。
- **请求跑完为止**：`authorize`、`record_outcome`、`model_call`、`exec_started`、`consume_execute` 也在自己的任务里运行（同 `create`、`close`、`taint`）。
- **测试的推迟**：§4.9.2 被写者失败截掉的 batched 放行必须重新判定的故障注入测试随 T03-12（§7）。
  已有：批准请求被拒（503、不写判定）、跨会话的执行器查找、`authorized = false` 的 outcome 的审计记录、`executed` 记录的 golden，
  以及 `call` 记录非空 `execute` 字段的字面 golden（随 T03-10 交付：[`session_endpoints.ndjson`](../../../crates/andromeda-runtime/tests/golden/session_endpoints.ndjson) 的 `session log: call record` 行，§4.7.3）。
- **执行器的查找**：`authorized_execute(session, call, now) -> ExecLookup::{NotFound, NotAllowed, NoExecute, Found(AuthorizedCall)}`，`AuthorizedCall` 带放行的动作、`constraints`、
  判定时刻、判定时信封的代际与姿态摘要、`consumed_by`、`granted_personal`、`egress_hosts`，`envelope_valid` 要求会话打开且信封此刻有效（已关闭的会话照样能查到，但 `envelope_valid = false`）。
  `consume_execute(session, call, exec, now) -> bool` 在会话锁内写一条同步的 `executed` 记录，同一调用只能成功一次，重启后仍然有效。
  `andromedad` 的 [`calls.rs`](../../../crates/andromeda-daemon/src/calls.rs) 用它们实现执行器的 `CallStore`（T06 §4.12.3）；执行器的 `AuthorizedExecute` 加上 `egress_hosts`（T06 #158）后由适配器一并传过去。
  信封里的 `Network` 授权（经审批加进来的也一样）只经 `egress_hosts` 进 `exec-*` 的快照；LISA 进程自己的出网（`harness-*`）在 v0.2.0 不读任何会话的信封（发布项 56，T06 §4.9.3；按会话限定是 v0.2.x 的目标，[ADR 0014](../../adr/0014-harness-egress-per-session.md)）。

**变更的判定（T08-7 第二部分 a）**：`SessionService::judge_change(session, &ChangeFacts, now) -> ChangeJudgement { verdict, tainted, taint_sources }`。
以提出变更的会话的信封、模式、授权与污点，带上 T08 给的变更事实（从不取请求自报的），调用 T02 `evaluate` 判定 `HarnessChange`。
不发起确认、不在会话里记任何东西：变更管线经 `change` 类事项问人，并有自己的记录。不是 harness 自己的会话、已关闭（无论已移出内存，还是关闭写下 `closed` 后失败、仍在内存里）或不存在，一律 `NotFound`。
仍打开但信封已过期的会话不是 `NotFound`，而是得到 Deny 判定（`envelope_expired`）；紧急停止期间同样是 Deny（`stopped`）。两者都失败关闭，只是形式不同（#277 评审 NOTE）。
测试 `a_change_is_judged_through_the_proposing_session`（可执行内容询问、干净的 Ring 1 收紧放行、基础代际不同则拒、污点询问、不问人不记录）、
`a_change_is_not_judged_through_an_expired_stopped_or_closed_session`（#277 评审次要 2：过期、紧急停止、关闭后移出内存、关闭失败仍在内存四种情形）。

**现状（T03-7 后续：`client_ref` 与闲置关闭）**：同一文件，测试同上。

- **`create` 按 `client_ref` 幂等**（§4.8，T11 §12 第 3 条）：返回 `Created { view, new }`（`new = false` 时 T04 答 200）。打开会话的 `client_ref` 记在内存表里，启动时由索引（`IndexEntry.client_ref`）重建；
  同一引用的并发请求排在第一个后面，第一个建好后其余拿到同一会话；创建失败时引用空出来，排队的请求接着自己创建（创建在自己的任务里跑完，不会因调用方离开而中断）。
  已有会话的 `origin` 或 `requested_mode` 与请求不同 → `ClientRefInUse`（409）。会话关闭（含损坏）后引用即空出；引用指向的会话已关闭（包括关闭失败、仍留在内存里的）或已不在时，
  该引用被删掉、请求接着建新的会话，不会反复查到同一个会话。信封已过期的会话**不再返回**：内核在这次调用里关闭它，再按 §4.8 建继任会话并继承污点（T03-8 第二部分）。
  两个打开的会话带同一引用只会出现在“创建写入之后、登记之前”崩溃时，启动重建引用时取最近活动的那个。
- **`close_idle(now)`**：按 §4.5 关闭闲置的子代理会话，返回各自的 `CloseAck`。`SessionState.active_at` 是最后一条记录的时刻（检查点里也有），
  `IndexEntry.active_at` 由启动恢复填入、之后每次追加记录时更新，所以选候选不必载入会话；真正关闭前在会话锁内复查（新记录、进行中的工作、打开的子会话）。
  进行中的工作取自内存里的最近调用（`executed` 而无结果）与账本里该会话未结的预留（`UsageStore::has_open_reservation`）。
  `maintain` 第 1a 步调用它（T03-8 第一部分）；`maintain` 由 T04 每 60 秒调用：T04-10 第二部分 b 起 `andromedad` 在服务期间每分钟跑一次 `Booted::maintain`（会话的 `maintain`，再是确认事项的过期与保留），
  Track C 的要求 (c) 随之在运行时生效。
  部署配置 `[sessions] subagent_idle_close_seconds`（0 关闭）已加进 `andromedad` 的配置解析。

**现状（T03-8 第一部分：`maintain`）**：[`sessions/service.rs`](../../../crates/andromeda-runtime/src/sessions/service.rs)、
[`sessions/store.rs`](../../../crates/andromeda-runtime/src/sessions/store.rs)，测试同上（`maintain_*`）。

- **`maintain(now) -> MaintainReport`** 按 §4.9.4 的顺序执行，在自己的任务里跑完。**各步、步内的各会话互不牵连**（#205 评审）：失败记进 `failed[{step, session, error}]`
  并打警告日志，其余照做（写者失败、磁盘满时保留期照样删）；只有服务已停时整个调用返回错误。`MaintainReport` 列出 `expired`、`idle_closed`、`finished`、`deleted_closed`、`evicted` 的会话与 `audit_segments_pruned`、`ledger_files_folded` 的个数，供 T04 写日志。
- **到期的 Web 会话**（带 `client_ref`、没有父会话）与其他会话一样关闭（原因 `expired`），先写它的引用的链接，污点由接续它的会话继承（§4.8，T03-8 第二部分）。
  #205 曾作为过渡把它留着不关（`expired_kept`），会让对话卡死，也会让过期的 Web 会话占满会话上限（429），已由协调方定为上述做法。
- **完成留在内存里的关闭**（第 2 步）：先在会话锁内按写者 epoch 重读（§4.11），只依据日志里真有的 `closed` 记录完成关闭（结算划拨、写检查点、移到 `closed/`），
  `closed` 没有落盘的会话保持打开；完成的列进 `finished`。崩溃留在 `open/` 下的已关闭目录由启动恢复移走（§4.9.1）。
- **逐出**（第 5 步）：`IndexEntry.active_at` 早于 `now - idle_evict_seconds` 且没有请求持锁的会话，取得锁后由写者释放日志、写检查点（写不成只是下次载入多重放一些），把调用索引的锚点停到 `IndexEntry`（§4.4.6），清空槽位；
  会话仍在打开表里，下一次请求重新载入（§4.7.2 的“载入”）。正在用的（锁被占）这一轮跳过。按 `cache_bytes` 的总量逐出尚未实现，只按闲置时间。
- **保留期**（第 3 步）：`SessionDirs::closed_inventory()` 列出 `closed/` 下每个会话的关闭时刻（取检查点里的 `closed.at`，没有检查点时取目录的修改时间）与字节数（日志、检查点与调用索引的附属文件 `calls/`，§4.4.6），按时间排序；
  先删关闭超过 `retain_closed_days` 的，再从最旧的删起直到总量不超过 `retain_closed_max_bytes`。每删一个先 `try_lock` 它的迟到追加锁，正被追加的这一轮跳过；
  写者仍持有其日志的（迟到追加后释放失败，按 `Writer::heads()`）或仍在内存表里的也跳过，目录绝不在打开的日志下面被删（#205 评审）；
  `delete_closed` 先把目录一步改名成不是会话 ID 的 `.deleting-<id>`（同一父目录），再整个删掉并同步 `closed/`：`remove_dir_all` 一个文件一个文件地删，删到一半（日志没了、检查点还在）会让列目录与 `verify_session_logs` 当作丢了日志（#408 复审）；改名后的目录不是会话，列目录时跳过，崩溃留下的由下一次保留期清理先删掉（`remove_stale_deletions`）。删掉的会话 `GET` 返回 404；审计里的记录不受影响。
- **审计与账本**（第 4 步）：`AuditLog::prune(now)`；`UsageStore::compact(now, raw_retain_days, aggregate_retain_days)`。
- **每 60 秒一次，所以先判断、后读取**：没有到期的账本文件时 `compact` 只列目录，不读 `aggregates.json`（`a_compaction_with_nothing_due_does_not_read_the_snapshot`）；
  关闭时刻缓存在内存里（`ClosedTimes`），检查点的修改时间与大小没变就不再解析（`maintain_reads_a_closed_checkpoint_once`），字节数每轮仍按文件元数据统计。
  第 3、4 步的读、校验与删除，以及第 5 步的检查点，都在阻塞池里做，删除期间那把迟到追加锁、清理审计期间那把轮转锁由阻塞任务自己持有
  （`maintain_deletes_without_holding_an_async_thread`、`retention_leaves_the_async_threads_free`）。第 1、1a、2 步的关闭走 `close` 的路径，它的检查点与改名仍在调用它的任务里同步执行。
- **配置**：`SessionConfig` 新增 `idle_evict_seconds`、`retain_closed_days`、`retain_closed_max_bytes`、`raw_retain_days`、`aggregate_retain_days`，默认值同 §5；
  `andromedad` 的配置校验另外要求 `raw_retain_days ≥ 2` 且 `aggregate_retain_days ≥ raw_retain_days`（`compact` 拒绝这样的值，否则 `maintain` 每轮都在第 4 步失败）。

#### 4.7.3 错误到 HTTP 的映射

| 错误 | HTTP | 码 |
|---|---|---|
| `BadRequest`、反序列化失败、未知字段、非法 ID | 400 | `bad_request` |
| `Forbidden`（主体对、但资源不属于它） | 403 | `forbidden` |
| `NotFound`、`CallNotFound`、`ParentUnavailable` | 404 | `not_found`，`details.reason` 为 `session`、`call`、`parent_unavailable` |
| `NoMatch`（以 `match` 上报的结果、或认领，没有匹配的调用，§4.8） | 404 | `not_found`，`details.reason = "no_match"`（MCP 服务器按 `not_found` 重试一次认领，垫片按 404 走自授权） |
| `CallConflict`、`OutcomeConflict` | 409 | `already_exists`，`details.reason` 为 `call_conflict`、`outcome_conflict` |
| `ClientRefInUse`（同一 `client_ref` 的打开会话 `origin` 或模式不同） | 409 | `already_exists`（`details.reason = "client_ref_in_use"`） |
| `Approval`（确认代理拒收请求） | 503 | `storage_unavailable`，`details.reason = "approval_broker"`（确认事项写不进去时调用不能放行，按存储不可用处理） |
| `OverBudget`（预留容不下上界） | 429 | `budget_exhausted`，`details.dimension = "session"`（放不下的也可能是所计授权的预算；`model_call` 在策略已看到预算用完时返回 `Denied`，T05 两种都按预算用完处理） |
| `NoTemplate` | 422 | `posture_violation`（T02 §4.14 的约定） |
| `TooManySessions`、`TooDeep` | 429 | `limit_exceeded`（00 §4.4 已为数量上限登记），`details = {"dimension":"sessions","limit":64}` 或 `{"dimension":"subagent_depth"}` |
| `ParentBudget` | 429 | `budget_exhausted`，`details.dimension = "parent_budget"` |
| `Store(WriterFailed / Io / Backpressure / Stopped)` | 503 | `storage_unavailable`（00 §4.4 已登记；T04 §4.12），`details.reason` 为 `writer`、`session_log`、`ledger`、`audit` |
| `Issue`（签发器内部错误） | 500 | `internal_error`，文案固定，不带签发器的原文 |

**现状（T03-10 第一部分）**：[`sessions/wire.rs`](../../../crates/andromeda-runtime/src/sessions/wire.rs) 给出六个会话端点的请求类型（`CreateBody`、`SessionQuery`、`OutcomeBody`、`TaintBody`、
`CloseBody`；发布项 42 第二部分加上 `ClaimBody` 与列表的 `SessionList`，`OutcomeBody` 收 `match`；每一层都拒绝未知字段：v1 `Evidence` 本身收未知字段，所以 `OutcomeBody.evidence` 用本层严格的 `EvidenceBody` 再转成它；污点来源没有 `at` 字段，送来即未知字段）、
`parse`（请求体解析不了——JSON 不合法、缺字段、任何一层的未知字段、非法 ID——一律 400 `bad_request`）、
响应类型（`SessionResponse`、`CloseResponse`；`TaintAck`、`OutcomeAck` 与 T01 `Decision` 原样序列化）
与上表的映射（`WireError::from(&SessionError)`，`body()` 为 00 §4.4 的形状，`details` 为空时省略）。T04 的处理函数只做解析、调用与这两种序列化（发布项 42：andromedad 的 `session_routes.rs`，经路由的测试 `tests/session_routes.rs`，T04 §4.3 第 12 步）。
与初稿的差异：`TooManySessions`、`TooDeep` 用 00 §4.4 已登记的 `limit_exceeded`（初稿暂用 `budget_exhausted`，见 §10 第 2 条）；父会话不可用只有一个原因
`parent_unavailable`，不区分“已关闭”与“不存在”，否则调用方能借此得知别人的会话是否存在。
**golden** 与检入的文件逐字节比对，每行 `{"shape":…,"body":…}`，`body` 是类型本身的 `serde_json::to_string`（不经 `Value`，所以字段顺序也锁定）；
只有运行时随机产生的 ID、链哈希与 T01 信封换成 `"<名字>"`（信封的形状归 T01 的测试；它在响应体里的字节必须与它自己的序列化完全相同才会被替换）：
[`session_endpoints.ndjson`](../../../crates/andromeda-runtime/tests/golden/session_endpoints.ndjson) 是真实运行下的每个响应——创建（201，同一 `client_ref` 的 200 与之逐字节相同）、子代理、
放行与需确认的 `Decision`、结果、经子代理向上传播的污点、带完整 `recent_calls` 的 GET、两次关闭、已关闭与按损坏关闭的 GET——以及放行的 `Execute` 在会话日志里的 `call` 记录原文；
驱动它的请求体是手写的完整 JSON，经 `parse` 解析并与期望值整体比较。[`session_errors.ndjson`](../../../crates/andromeda-runtime/tests/golden/session_errors.ndjson) 是上表每种错误的状态码与完整响应体（含 `message`）。
有意改动时以 `UPDATE_GOLDEN=1` 重新生成、审阅差异并同步本节与 §4.8。测试（`tests/session_service.rs`）：`the_session_endpoints_answer_in_their_golden_shapes`、
`session_errors_map_to_their_wire_codes`、`the_session_requests_parse_strictly`（每种请求在顶层与嵌套层多一个字段都是 400）。
两个审计端点（`GET /v2/audit` 的全部过滤参数、长轮询，`POST /v2/audit/export`）的 DTO 随 T03-10 第二部分与 T03-11。

#### 4.7.4 离线接口（T10）

`AuditLog::open_offline(home)`、`OfflineAudit::append(ev)`（每条同步 fsync）、`verify`、`quarantine_from(seq)`；`SessionStore::list_offline(home)`。
`open_offline` 以非阻塞方式取 `kernel/.lock`，取不到（守护进程在运行）即返回 `StoreError::Io`（`WouldBlock`）。T10 rescue 写 `rescue.invoked` 用的就是 `OfflineAudit::append`，链保持连续。

**现状（T03-15，含 #302 评审的修改）**：[`audit_offline.rs`](../../../crates/andromeda-runtime/src/audit_offline.rs)。与上文的出入：锁是单独的守卫 `VolumeLock`，日志在它之下打开：`OfflineAudit::open(&lock, settings, now)`（`Paths` 也从守卫来）；
取锁失败是 `LockError`（`Held` 带持锁者写下的 PID，`Missing`，`Io`），不是 `StoreError::Io`；会话清单是函数 `audit_offline::list_sessions(paths)`，不是 `SessionStore` 的方法。
- **锁**：`VolumeLock::take(paths)` 只取一次，持有到守卫释放（T10 §4.8 直接模式持锁直到退出）。rescue 在判断模式时取到它，之后把同一个守卫交给 `OfflineAudit::open`，不再为日志另开一次 `flock`（同一进程里第二次 `flock` 会被自己挡住）。
  与守护进程启动第 3 步同一把锁（fs4 的 `flock`，非阻塞）：先不跟随链接地打开 `kernel/`，再在这个目录里不跟随链接地打开 `.lock`，必须是普通文件。被占用返回 `Held`，消息说是 andromedad 或另一个 rescue、`state export` 在运行；
  不存在返回 `Missing`，从不创建（以 root 运行的工具会把它建成 root 的 0600 文件，内核账户的守护进程下次启动第 3 步就打不开，#319）。取到后像守护进程一样写入本进程的 PID（只写进内核账户自己、只有一个名字的文件），守护进程或下一个工具报出的就是真正的持有者，不是上一个守护进程留下、可能已被复用的 PID。
- **以内核账户操作**：`kernel/` 下的目录都由内核账户控制（00 §3.3），root 在里面按路径操作，就会被它换上的链接引到别处（截断 root 的文件、往 root 的目录里移文件、把 root 的文件交给它）。所以对卷的一切操作都以 `kernel/` 的属主进行，不再事后按路径 `lchown`：
  `VolumeLock::as_owner(f)` 在调用线程已是该账户时直接运行 `f`；调用线程是 root（rescue）时，在新线程上先降到该账户（setgroups、setresgid、setresuid，只改这一个线程，仅 Linux）再运行 `f`，调用线程仍是 root。
  `OfflineAudit` 的每次调用都检查当前线程的有效 uid 是 `kernel/` 的属主，否则返回 `PermissionDenied`、不碰任何文件；`kernel/` 属于 root 时（守护进程从不以 root 运行）一律拒绝，先 `rescue fix-perms`。写出的文件因此本来就属于内核账户。rescue 的其他直接模式步骤同样应在 `as_owner` 里做（T10，Track C）。
  要写 LISA 域文件的步骤（T08-11 的回滚、`reset-routes`、harness/lisa 的出厂重置，#339）用 `as_owner_with_groups(groups, f)`：
  调用方只传配置的 harness 账户的组。只给内核账户所属的组：它自己的组，或 `/etc/group` 里列出它的组（00 §2.2 的 `lisa`、`andromeda-ws`；#343 评审）。
  root 的新线程恰好设成这些附加组再降权（降权之后没有能力、回不到 root）；调用线程已是内核账户时不能改组，所列的组它必须已经有。不满足时 `PermissionDenied`、`f` 不运行。
  组 0 一律不给；`kernel/` 的属组是 0 时 `as_owner` 与它都拒绝（降权后的线程会留着组 0），先 `rescue fix-perms`。
- **打开**：按启动第 6 步打开审计：先截掉 `anchors.jsonl` 不完整的末行、补完中断的隔离或清理、修复残尾，再按 `settings.on_broken_chain` 处理断裂。修复的结果由 `recovery()`（截掉的残尾，对应 `daemon.started.data.recovered.audit_truncated_bytes`）与 `pruned_leftovers()` 给出：下次启动看到的已是干净的日志，由调用方记下（rescue 记进 `rescue.invoked` 的 `data`）。
  默认 `refuse` 下链断裂返回 `ChainBroken`，断裂处的字节不动；但上面的崩溃修复这时可能已经做了，不是“不改任何文件”。只读定位用 `audit::verify_all`（不取锁，守护进程运行时也安全），`rescue audit-verify` 用的是它，不是 `open`。
- **追加**：`append(event, ts)` 与在线写同一份记录（共用 `record_line`），每条同步 fsync，链保持连续；首次追加前删掉 `head.json`，下次启动走到真正的链尾。守护进程之后的启动照常续号。
- **校验**：`verify()` 即 `verify_all`（只读）。
- **隔离**：怎么隔离取决于谁能发现断裂（§4.4.3）。
  - 打开就能发现的（当前段里 `head.json` 之后的部分，没有 `head.json` 时是整段；段交界；`head.json` 记得的记录已不在）：`refuse` 下拿不到句柄。以 `on_broken_chain = "quarantine"` 打开即隔离，隔离锚点先于任何移动写进 `anchors.jsonl`，状态为 `Quarantined { this_start: true }`。
    断链没有可信的链尾，`rescue.invoked` 写不到隔离之前：按 T10 §4.8 属于“审计写不进去”，要 `--without-audit`（先写 `logs/rescue.log`），隔离后再把 `rescue.invoked` 作为新段的第一条追加。
  - 只有全量校验发现的（已封存分段内部，当前段里 `head.json` 之前的部分）：`refuse` 下能打开，先追加 `rescue.invoked`，再以 `verify` 报出的 `first_bad_seq` 调 `quarantine_from`。当前段总在被移走之列，刚写的 `rescue.invoked` 随它进 `quarantine/<ts>/`（仍在盘上），隔离后再追加一条记下结果。
  - `quarantine_from(seq)`（`rescue audit-verify --quarantine`，§10 第 8 条）：从坏记录所在分段起隔离；`seq` 恰是某段首条时连前一段一起（交界两侧都不可信）；
    写隔离锚点、移入 `audit/quarantine/<ts>/`、在最后一条合格记录之后以不复用的序号开新段，与 `on_broken_chain = "quarantine"` 走同一段代码。`seq` 不在日志里时拒绝、什么都不移。
  - 两种做法之后，守护进程下次启动都报 `Quarantined { this_start: false }`，姿态带 `audit_chain_broken`，直到全量校验通过。
- **会话清单**：`list_sessions(paths)` 只读目录名，给出每个会话是打开、关闭还是已作为损坏隔开。
  测试：`tests/audit_offline.rs`（锁只取一次、日志在它之下打开，被占用时报出持有者写下的 PID，取到后写入自己的 PID；锁文件不存在时拒绝且不创建；`.lock` 或 `kernel/` 是链接、`.lock` 不是普通文件时拒绝；离线追加接续链、守护进程随后启动链完整并续号；
  残尾修复并报出；打开就能发现的断裂在 `refuse` 下报错且字节不变、以 `quarantine` 打开即隔离；已封存分段内部的断裂先写 `rescue.invoked` 再隔离、跨隔离验链、守护进程随后报 `Quarantined { this_start: false }`；段内与交界处的隔离、不复用序号；会话清单）。
  以 root 运行时（Linux 容器）所有测试都按 rescue 的方式走：卷属于内核账户（4242:4343），root 取锁，在降权的线程上操作。CI 经 `tests/ci/run-root-tests.sh` 以 root 跑这组测试（#302 评审）。只在 root 下跑的四个：写出的一切归内核账户；root 自己打开日志被拒且不改任何东西，`kernel/` 属于 root 时谁都被拒；当前段换成指向 root 文件的链接时什么都碰不到；`quarantine/` 换成指向 root 目录的链接时什么都移不进去、属主不变。

### 4.8 HTTP 接口

主体与路径以 [00 §4.3](./00-conventions.md) 为准；中间件（识别主体、403、紧急停止 503、请求体 1 MiB 上限）在 T04。下面只写请求体、响应体和本模块产生的错误。

#### `POST /v2/sessions`（harness）

```json
{"origin":{"origin":"interactive"},"requested_mode":"auto","client_ref":"lisa:sess_8f2a"}
```

`origin` 为 T01 `SessionOrigin`（子代理写 `{"origin":"subagent","parent":"<SessionId>"}`）；`requested_mode` 可省略；`client_ref` 可省略，`^[A-Za-z0-9._:-]{1,128}$`，用于与 LISA 侧会话对应。
**按 `client_ref` 幂等**（T11 §12 第 3 条）：已有打开的会话带同一 `client_ref` 时返回 200 与该会话，不签发、不划拨；并发的同一引用只建一个会话。
该会话的 `origin` 或 `requested_mode` 与请求不同 → 409 `already_exists`（`details.reason = "client_ref_in_use"`）。已关闭的会话不再占用它的 `client_ref`（子代理闲置关闭后，同一引用建新的子会话，§4.5）。
引用指向的会话信封已过期，或已关闭但仍在内存里时，**不返回它**：先由内核把它关掉（`expired`，级联子会话；或完成那次关闭），再按下文创建或找到接续的会话。

**Web 会话的接续**（T03-8 第二部分，协调方定，含评审与 Track C 的补充）。Web 会话指带 `client_ref`、没有父会话的会话（T11 的 `lisa:<SESSION_ID>`）。
一个 `client_ref` 就是一段对话：它的会话不论因什么关闭（到期、harness、operator、损坏），同一引用的下一个会话都继承它的全部污点；新的对话用新的 `client_ref`，干净开始。
重签不能延长会话（§4.9.3），到期后对话靠继任会话继续：

- **链接**：`kernel/sessions/links/<sha256(client_ref)>.json` 为 `{v, client_ref, predecessor, closed_at, taint, successor}`，`taint` 是 T01 `TaintState`（全部来源与 `dropped`）。
  `successor` 是此刻占用该引用的会话：**在它的第一条记录之前**写入（该引用下的第一个会话也写，这时 `predecessor`、`closed_at` 为 `null`、污点为空）；
  创建失败（第一条记录没写成）时把链接恢复原样，恢复不了则下一个会话带 `unknown` 开始（只会更严）。
  Web 会话关闭时（任何原因），**在写 `closed` 之前**把它的污点并入链接（与已有链接取并集，链接里的污点只增不减），
  临时文件 + fsync + rename + 目录 fsync。所以引用空出之前链接一定已落盘；写不成则关闭失败（503），会话仍占着引用，下次重试。链接不随 `closed/` 的保留期删除。
- **接续**：在该引用的链接锁内创建。有链接 → 新会话（继任）的 `opened` 带 `predecessor` 与链接里的全部污点（`inherited_taint`、`inherited_dropped`），
  `session.created.data` 带 `predecessor` 与继承的来源数；链接的 `successor` 在 `opened` 之前已写成它（见上）。
  **链接读不出**（I/O 错误、内容不合法）→ 503，不建会话，绝不建干净的。没有链接（该引用下从没建过会话，或操作员删除了链接，见“增长与恢复”）→ 新的对话，干净开始。
- **不继承**：确认与授权（重新询问）、会话预算（按模板重新签发，日、月上限照旧约束）、子会话（到期关闭时先级联关闭子代理，继任者没有子会话）。
- **迟到的污点**：已关闭前任的日志照收 `tainted`；若链接存在，同时在链接锁内并入链接，再追加给此刻占用该引用的会话（`via_predecessor` 为前任，计入 `propagated_to`）。
  每个 Web 引用自它的第一个会话创建起就有链接（占用标记），每次关闭也写链接，所以已关闭的 Web 会话的引用总有链接；
  只有操作员删除了链接（等于让这段对话干净重来）时才不传递，也不重建链接。继任者在链接锁内读链接并登记，所以迟到的污点要么被它读到，要么在它登记之后追加给它。
- **harness 关闭再建不洗污点**（评审）：harness 或 operator 关闭也写链接，链接从不删除；所以“关闭后以同一引用新建”得到的是继任会话。
- **日志损坏**：Web 会话的日志或信封未通过检查而按损坏关闭时，先在链接里并入一条 `unknown` 来源（`andromeda:session/<id>: log unusable`），下一个会话带着它开始，不会是干净的。
- **审计**：前任的 `session.closed.data` 带关闭原因（到期为 `expired`）与 `client_ref`；继任者的 `session.created.data.predecessor` 指向前任；`GET` 前任时，链接仍指向它就显示 `successor`，
  继任者显示 `predecessor`。审计记录只追加，前任的关闭记录写在继任者出现之前，所以继任关系记在继任者的创建记录与链接里。
- **迟到污点经子代理**（#208 评审阻塞 1）：已关闭 Web 根的子代理收到的迟到污点，在向上传播时遇到已关闭的 Web 根也按上一条传给链接与继任者。
- **启动或载入时丢失的 Web 会话**（#208 评审阻塞 2）：启动恢复发现日志链断裂或日志丢失（检查点还在）、要把 Web 会话移到一边时，先从日志第一行、读不出则从检查点读出它的 `client_ref`，
  在链接里并入 `unknown` 来源，再移开（已关闭的同样处理，它关闭后的迟到污点可能读不到了）；运行中载入时发现目录既不在 `open/` 也不在 `closed/`，同样先写 `unknown` 再放开引用。
  **什么都没留下的**（目录整个没了，或日志第一行与检查点都读不出）由占用标记兜底：引用空着而链接的 `successor` 不是 `predecessor`（它从没正常关闭），
  说明它丢了；创建下一个会话前先为它并入 `unknown`，新会话以它为前任。
  并入 `unknown` 时，**打开着的**会话是该引用下最新的，链接改为以它为 `predecessor`、`successor` 置空；**已关闭的**比链接里的 `predecessor` 旧（或就是它），
  链接保留原来的 `predecessor` 与 `successor`，只并入污点，谱系不被改写。来源按会话 ID 去重，重启不会重复添加。
- **增长与恢复**：链接从不删除，也不计入 `closed/` 的保留上限，每个建过会话的 Web 引用一个（自它的第一个会话创建时的占用标记起；几百字节到几十 KiB，取决于来源数），随引用数无界增长；
  崩溃留下的 `.link.*.tmp` 在启动恢复时删除。**读不出的链接**挡住该引用下的创建（503）与关闭（关闭也要先写链接），`maintain` 每轮报错：
  操作员检查 `kernel/sessions/links/<sha256(client_ref)>.json`，能修就修；删除它等于让这段对话干净重来，只应在确认对话可以丢弃污点时做；
  改写为只含一条 `unknown` 来源的链接是不丢污点的做法。
- **并发**：同一引用的并发创建与 `maintain` 的到期关闭按 #190 的规则排队：找到过期会话的请求先把它关掉，再争用该引用的创建权，只有一个请求建继任者，其余拿到它（200）。
子代理：父会话必须打开且 `created_by == harness`，污点与父会话相同（T01 §4.11），信封按 T02 §4.5 收窄，父会话的 `children` 追加本会话。响应 201：

```json
{"session":{"id":"7c3e…","state":"open","created_by":"harness","origin":{"origin":"interactive"},"parent":null,"children":[],
 "client_ref":"lisa:sess_8f2a","predecessor":null,"successor":null,"mode":"auto","created_at":"2026-12-03T15:04:05Z","expires_at":"2026-12-04T03:04:05Z",
 "closed":null,"envelope_current":true,"envelope":{ "…T01 Envelope 全文…":"" },"taint":{"sources":[],"dropped":0},
 "usage":{"uses":0,"requests":0,"tokens_in":0,"tokens_out":0,"cost_usd_micros":0,"wall_seconds":0,"cpu_seconds":0,"egress_bytes":0},
 "budget":{"uses":20000,"requests":5000,"tokens_in":100000000,"tokens_out":5000000,"cost_usd_micros":null,
           "wall_seconds":28800,"cpu_seconds":null,"egress_bytes":2147483648},
 "calls_total":0,"recent_calls":[]}}
```

错误：400（`client_ref` 非法、未知字段）；404 `not_found`（`details.reason = "parent_unavailable"`，已关闭与不存在不区分，§4.7.3）；422 `posture_violation`（无模板）；
409 `already_exists`（`client_ref` 被另一种会话占用）；429 `limit_exceeded`（打开的会话达到 T04 `limits.max_sessions = 64`，`details = {"dimension":"sessions","limit":64}`；
子代理深度超过 `ceiling.subagent_depth`，`details = {"dimension":"subagent_depth"}`）；429 `budget_exhausted`（父会话剩下的预算不够划拨，`details.dimension = "parent_budget"`，§4.5）；映射见 §4.7.3。

#### `GET /v2/sessions/{id}?calls=<n>`（harness 仅自己创建的；operator、host 全部）

响应 200，形状同上；`calls` 默认 20、上限 200（与 v0.1 `?events=` 同一思路：超出钳制，`calls_total` 给出真实总数）。`recent_calls` 的元素：
`{"call":"…","at":"…","tool":"bash","effect":"allow","risk":"l2_strong_isolation","approval":null,"audit_seq":48236,"outcome":"succeeded"}`。
`closed` 非空时为 `{"reason":"harness","by":"harness","at":"…","message":"…","cascade":[…]}`。按损坏关闭的会话为 `{"session":{"id":"…","state":"corrupt"}}`。
错误：400（`calls` 不是整数、未知参数）；403 `forbidden`（harness 读不是它建的会话，如内核建的心跳会话：`may_see`）；404。

#### `POST /v2/sessions/{id}/authorize`（harness）

请求体就是 T01 `CallRequest`（`deny_unknown_fields`）：

```json
{"call":"7979a783-3202-4c37-81e0-5504bb5f6049","tool":"bash","summary":"运行测试",
 "input_digest":"e3b0c442…","actions":[{"kind":"execute","program":"cargo","args":["test"],"cwd":"/workspace/app",
 "env":{"mode":"minimal"},"network":"none","write_roots":[],
 "limits":{"wall_seconds":600,"cpu_seconds":null,"memory_bytes":2147483648,"max_processes":512,"output_bytes":1048576}}]}
```

响应 200，即 T01 `Decision`。放行（含 `constraints`）见 §4.3.2 示例中的 `decision`；需确认：

```json
{"call":"…","effect":"ask","risk":"l3_external_side_effect","reasons":[{"code":"grant_required","message":"no grant covers this action"}],
 "approval":"a1f0…","constraints":null,"audit_seq":48250}
```

拒绝同样是 200（00 §4.4）。错误：400（JSON 不合法、未知字段、`summary` 超过 200 字符、`input_digest` 不是 64 位十六进制；动作个数与动作不变量由 T02 判为 `Deny`，不返回 400）；
404（会话不存在或不属于调用方）；409 `already_exists`（同一 `call` 已被放行，而这次的 `request_digest` 不同）。
会话已关闭时返回 200 `Deny`，原因码暂用 `envelope_expired`（§10 建议 `session_closed`）。

#### `POST /v2/sessions/{id}/outcomes`（harness）

```json
{"call":"7979a783-…","status":"succeeded","started_at":"2026-12-03T15:21:07Z","finished_at":"2026-12-03T15:21:39Z",
 "exec":"5be1…","exit_code":0,"output_bytes":5120,"output_digest":"9f86…","error":null,
 "evidence":[{"kind":"test_report","summary":"212 passed","attributes":{"runner":"cargo"}}]}
```

`status` 取 T01 v1 的 `OutcomeStatus`；`evidence` 为 v1 `Evidence`，≤ 16 条，`summary` ≤ 200 字符，`attributes` ≤ 16 对、值 ≤ 256 字符；`error` ≤ 2000 字符（落盘截到 512）。
每个调用至多一条结果：内容相同的重复上报返回同样的响应，不同则 409 `already_exists`。**对未放行的调用上报结果不报错**：照样落盘，`authorized = false`、同步写入，
`call.outcome` 审计带上该标志——harness 执行了未被放行的调用，这是要留证的安全信号。响应 200：`{"call":"…","recorded":true,"authorized":true,"audit_seq":48239}`。

**按 `match` 上报**（T11 §4.5.4；发布项 42 第二部分，协调方定）：gate 的 `PostToolUse` 钩子拿不到 `PreToolUse` 发的 `call`，所以请求体**恰好带 `call` 与 `match` 之一**，
`match` 为 `{"tool":"<钩子的工具名>","input_digest":"<64 位小写十六进制>"}`（两者都带或都不带为 400，`input_digest` 不合法为 400）：

```json
{"match":{"tool":"bash","input_digest":"e3b0c442…"},"status":"succeeded","started_at":"…","finished_at":"…",
 "output_bytes":12,"output_digest":"9f86…","error":null,"evidence":[]}
```

匹配到的是该会话里工具名与 `input_digest` 都相同、**已放行、还没有结果的调用中最早的一个**（按放行的先后，即钩子的先后，先进先出），之后与按 `call` 上报相同；
响应里的 `call` 是匹配到的调用。只在内存里的调用中找（最近 32 个调用加钉住的，§4.7.2；授权时把 `input_digest` 的 32 字节记在每个调用的内存状态里，检查点里是十六进制），不读日志：
钩子在工具结束后立即上报，离开窗口的调用实际不会还等着结果。**没有匹配**：404 `not_found`（`details.reason = "no_match"`），会话里什么都不记，
另写一条没有 `call` 的 `call.outcome` 审计、带 `matched: false`（§4.4.1，同步）。本版之前写的检查点里的调用没有记 `input_digest`，从检查点恢复的这些调用匹配不到。
错误：400（`finished_at < started_at`、超限、`call` 与 `match` 不是恰好一个）；404（会话或调用不存在、会话不属于调用方，或 `match` 没有匹配）；409。

#### `POST /v2/sessions/{id}/taint`（harness）

```json
{"sources":[{"kind":"web","reference":"https://example.com/post/1","call":"7979a783-…"}]}
```

1–16 条；`reference` ≤ 256 字符；`at` 由内核填写，不收调用方的时间。`(kind, reference)` 已存在的不重复追加；超过 64 条后只增加 `dropped`。
**向上传播**：若本会话是子代理，同样的来源同步追加到每个仍打开的祖先会话（记录带 `via_child`），因为子代理的输出会回流进父会话的上下文。
对已关闭的会话也接受并落盘。响应 200：`{"session":"…","tainted":true,"sources":3,"dropped":0,"propagated_to":["0b6c…"],"audit_seq":48251}`。
错误：400；403 `forbidden`（harness 对不是它建的会话写污点：`may_see`）；404。

#### `POST /v2/sessions/{id}/close`（harness 仅自己的；operator 全部）

请求体 `{"message":"用户结束对话"}`，`message` 可省略、≤ 200 字符。级联关闭全部仍打开的子孙会话（子代理不得晚于父会话，T02 §4.5），
每个关闭的子代理按实际用量结算它从父方拿到的划拨（§4.5）。
幂等：已关闭的会话返回原关闭信息。响应 200：
`{"session":"…","state":"closed","closed_at":"…","closed_by":"harness","reason":"harness","cascade":["9d21…"],"audit_seq":48260}`（重复关闭时 `audit_seq` 为 `null`）。
错误：403 `forbidden`（harness 关闭不是它建的会话：`may_see`）；404。

`GET`、`taint`、`close` 对别的主体建的会话答 403，`authorize` 与 `outcomes` 答 404（“会话不存在或不属于调用方”）：前三者先按 `may_see` 判可见性，后两者只认 harness 建的会话。
测试 `sessions_another_principal_created_are_not_the_harnesss`（经路由，内核建的心跳会话）。

#### `POST /v2/sessions/claim`（harness）

T11 §4.5.4 与 §12 第 18 条的语义（发布项 42 第二部分，协调方定）。被钩住的工具（垫片的 `bwrap` 路径、MCP 服务器）认领 gate 的 `PreToolUse` 刚放行的那次调用，不再自授权一次。请求体二选一：

```json
{"match":{"exec":{"argv":["cargo","test"],"cwd":"/workspace/app"}},"lisa_session_hint":"sess_8f2a","session":"7c3e…"}
{"match":{"tool":"mcp__andromeda__andromeda_exec","input_digest":"e3b0c442…"},"session":"7c3e…"}
```

`lisa_session_hint` 与 `session` 都可省略；`match` 恰好是两种形态之一（混用、都没有、`argv` 为空、`input_digest` 不合法、任何一层的未知字段都是 400）。
可认领的是**最近 120 秒内放行、没被认领过、执行器没启动过、也没有结果的调用**：

- 内核在每次放行时把调用登记进内存里的认领表（只存会话、调用、时间与匹配用的摘要：工具名与 `input_digest`，`Execute` 动作的 argv 即 `program` 加 `args`，与 `cwd`，`cwd` 按路径组成部分比较）；
  `exec` 形态只认领垫片的工具（LISA 的 `bash`，`SHIM_TOOL`）的调用：为别的工具放行的 `Execute`（如 MCP 服务器的 `andromeda_exec`）只能由那个工具自己的形态认领（#468 评审）；
  表有上限（`CLAIMABLE_CALLS = 256`，跨会话，满了先丢最早的）、按时间淘汰（`CLAIM_WINDOW_SECONDS = 120`，到 120 秒即不可认领），会话关闭（任何原因）时它的调用全部移出；重启后表是空的，垫片与 MCP 服务器照常自授权。
- `session` 只认领该会话里的调用；`lisa_session_hint` 是硬过滤条件，只认领 `client_ref` 等于 `lisa:<hint>` 的会话里的调用。
- 匹配到的调用中取最早放行的一个，**单次有效**：先移出表，再在会话锁内核对它仍可认领（会话打开、已放行、`exec` 形态时带 `Execute`、未启动、无结果），不可认领就丢掉、试下一个。
- `exec` 形态：argv 相同而 `cwd` 不同（且没有 `cwd` 也相同的）时返回该会话、`call: null`，什么都不认领（垫片据此在该会话里以 `[unclaimed cwd]` 自授权）。

响应 200：`{"session":"7c3e…","call":"7979a783-…","client_ref":"lisa:sess_8f2a","action":{ "…放行的 Execute 动作全文…":"" }}`。`client_ref` 总在（会话没有时为 `null`）；
`action` 是执行器要运行的那个已放行的 `Execute`（逐字节，垫片原样回传给 `/v2/exec`），调用没有 `Execute` 时为 `null`；`call: null` 的应答 `action` 也是 `null`。
错误：400；403（非 harness，端点表）；404 `not_found`（`details.reason = "no_match"`：没有可认领的调用）。
测试：`the_shims_claim_takes_the_allowed_execute_once`（垫片的请求体、`action` 与 `client_ref`、另一目录、单次有效、两种过滤）、
`the_mcp_servers_claim_takes_its_call_once`（MCP 服务器的请求体、单次有效、`session` 过滤、已上报的不可认领、关闭后清空、坏请求体）、
`the_claim_table_is_bounded`（经路由放行 257 次，最早的一个认领不到）、运行时的 `a_claim_takes_only_calls_allowed_within_its_window`（119 秒可认领、120 秒不可；执行器启动过的跳过；非 harness 403），
以及 `sessions::claims` 的单元测试（上限、窗口、另一目录与单次有效、关闭与过滤）。均做过变异检验。

#### `GET /v2/sessions`（operator、host）

打开的会话（已关闭的不列），按创建时间先后，不分页（打开的会话至多 `limits.max_sessions = 64` 个）；viewer 403（端点表），会话服务本身也只认 operator 与 host。
列表取自内存里的会话索引（每条记录之后更新，启动恢复时从日志算出），**不载入任何会话**：被逐出内存的会话照样列出，也仍在内存之外（#468 评审）。响应 200：

```json
{"sessions":[{"id":"7c3e…","origin":{"origin":"interactive"},"created_at":"…","mode":"auto","tainted":false,"parent":null,"generation":17,"expires_at":"…"}]}
```

`origin` 为 T01 `SessionOrigin`（形状同 `GET /v2/sessions/{id}`），`tainted` 为污点非空（有来源或 `dropped > 0`），`generation` 是信封的代际。没有查询参数（带了为 400）。
测试 `the_list_shows_the_open_sessions`（operator 与 host 得到同一列表；关闭的不在；内核建的也在；八个键；先后顺序）、
运行时的 `the_list_reads_the_index_and_loads_nothing`（逐出的会话列出且仍未载入、带逐出前的污点；重启后未载入任何会话时列表相同；关闭的不列；harness、kernel、viewer 为 `Forbidden`）。
认领的两种应答、按 `match` 上报的请求体与应答、列表的形状锁在 `session_endpoints.ndjson`（`the_session_endpoints_answer_in_their_golden_shapes`）。见 §10 第 4 条。

#### `GET /v2/audit`（operator、host、harness 仅自己的会话、viewer 脱敏）

| 参数 | 含义 |
|---|---|
| `since`、`until` | RFC 3339，按 `ts` 过滤（`since` 含、`until` 不含） |
| `kind` | 可重复；精确名或以 `.*` 结尾的前缀，如 `call.*` |
| `principal`、`session`、`call`、`change`、`generation` | 精确匹配；harness 必须带 `session` |
| `after_seq` / `before_seq` | 游标，二者互斥；`after_seq` 为升序，`before_seq` 为降序；都不给时为降序（最新在前） |
| `limit` | 默认 100，上限 1000 |
| `wait_seconds` | 0–30，仅与 `after_seq` 同用：没有新记录时长轮询（T10 console 的跟随模式用它；§10 请求登记） |

```json
{"records":[{"v":1,"seq":48236,"ts":"2026-12-03T15:21:07.104Z","prev":"9c1e…","kind":"call.authorized","principal":"harness",
  "session":"7c3e…","call":"7979a783-…","change":null,"generation":17,"summary":"execute: cargo test",
  "data":{"effect":"allow","risk":"l2_strong_isolation","reason_codes":[],"tool":"bash","action_kinds":["execute"],
          "envelope":"e41d…","input_digest":"e3b0…","approval":null,"durability":"batched"}}],
 "next":{"after_seq":48236},"scanned_limit_hit":false,"tail_seq":48260}
```

`next` 为空表示没有更多；`scanned_limit_hit = true` 表示因扫描上限提前返回，应带 `next` 续查。错误：400（未知参数、`since > until`、`limit` 为 0 或超过 1000、`kind` 超过 32 个、游标互斥、`wait_seconds` 越界）；
403 `forbidden`（harness 未带或带了不属于它的 `session`）。

**现状（T03-11 与 T03-10 第二部分）**：[`audit_wire.rs`](../../../crates/andromeda-runtime/src/audit_wire.rs) 的 `query(by, raw_query, &AuditLog, &SessionService)` 给出整个响应体；
T04 只传原始查询串与主体。`AuditParams::parse` 自己解析查询串（`kind` 可重复，其余键至多一次，百分号解码），上表的每个 400 都带 `details.reason`
（`unknown_parameter`、`repeated_parameter`、`invalid_value`、`invalid_encoding`、`since_after_until`、`invalid_limit`、`cursors_exclusive`、`invalid_wait`）；
`kind` 只收小写的事件名或 `前缀.*`，前缀只匹配以 `前缀.` 开头的名字（`call.*` 不含 `callback.sent`）。
`AuditQuery` 增加 `before_seq`、`principal`、`call`、`change`、`generation`、`since`、`until`；`AuditPage` 另带 `next_before_seq` 与 `tail_seq`（写者已确认的链尾）。
扫描在阻塞线程池里执行，不占异步线程（#226 评审）。
- **新→旧的页**：从最新的分段往回读。序号是连续的，所以每段只考虑 `before` 以下、扫描上限还允许的那些最新记录，更旧的行只读序号就跳过；扫描上限在段内同样生效。
  因上限停下时，游标是考虑过的最小序号。所以即使这一页一条也没有匹配，也给出 `next`，接着翻就能翻到更旧的匹配，不会走进死胡同（#226 评审阻塞 1）。
- **升序的页**：读到末尾时 `next` 给出读过的最后一条（匹配与否都算），带过滤条件的跟随者因此不会反复读同一批不匹配的记录（#226 评审阻塞 2）。
- **新→旧的游标超过链尾**：`before_seq` 封顶到链尾 + 1，从链尾开始分页；不封顶时扫描窗口落在所有记录之上，整段被当作已扫过而悄悄跳过（#226 复审次要 1）。
- **范围**：harness 必须带 `session`，且该会话由 harness 创建并且可读（`SessionService::harness_owns`，异步：关闭的会话的日志在阻塞线程池上持 `COLD_READS` 读，§4.7.2）。会话服务只有这一步要用：`query` 接受 `Option<&SessionService>`，
  会话服务还没启动时 harness 得到 503 `storage_unavailable`，其余主体照常作答（`andromedad` 在第 10 步末尾建好会话服务后传入，见下面路由一段）。
  别人的、不存在的、损坏的、读不出的都是同一个 403，不透露会话是否存在（#226 评审次要 3：此前对损坏的会话不经归属检查就放行）；`data` 去掉 `uid`、`peer_pid`。
- viewer 按 §4.4.4 的白名单（默认拒绝）脱敏。GET 这一半随本项落地，导出与其 CSV 仍随 T03-14。
- **长轮询**：`AuditLog::wait_after(seq, deadline)` 等到链尾越过 `seq` 或到时，不轮询：写者每写完一批记录就递增一个 `watch` 计数（`Writer::written`），
  等待方被它唤醒后再看链尾。别的事务里写的审计记录（`AuditLog::op`，与会话记录同一事务）也会唤醒。有新记录就从上次的游标 `after_seq` 继续查，最长 `wait_seconds`：游标之前的整段跳过，活动段仍从头读，但游标之前的行只读出 `seq` 就跳过、不完整解析（#226 复审次要 2）。
  扫描上限截断的页立即返回游标，不等待。同时等待的长轮询至多 16 个，超出时按 `wait_seconds = 0` 立即作答。
测试：`queries_filter_by_every_field_and_page_newest_first`（`tests/audit.rs`）与 `tests/session_service.rs` 的 `the_audit_answers_each_principal_in_its_scope`、
`the_audit_follows_with_after_seq_and_a_long_poll`、`the_audit_query_string_is_strict`。

#### `POST /v2/audit/export`（operator、host；紧急停止期间仍可用）

```json
{"format":"ndjson","since":"2026-12-01T00:00:00Z","until":null,"kinds":[],"from_seq":null,"to_seq":null}
```

`format` 为 `ndjson` 或 `csv`。先同步写一条 `audit.exported`，再流式返回（`application/x-ndjson` 或 `text/csv`）。NDJSON：首行
`{"export":{"v":1,"generated_at":"…","filters":{…},"first_seq":…,"anchor_prev":"<首条记录的 prev>","chain_verifiable":true}}`，
中间是**原始记录行逐字节照抄**（未按 `kinds` 过滤时可离线验链），末行 `{"export_end":{"records":N,"last_seq":…,"last_hash":…,"sha256":"<前面所有行的 sha256>"}}`。
按 `kinds` 过滤时 `chain_verifiable = false`。CSV 列：`seq,ts,kind,principal,session,call,change,generation,summary,data_json`，
末行是 `kind = export_end` 的结束行（`seq` 为空，`data_json` 与 NDJSON 的 `export_end` 相同；#272 评审次要 2）。两种格式都是没有结束行即不完整。错误：400。

**现状（T03-14）**：[`audit_export.rs`](../../../crates/andromeda-runtime/src/audit_export.rs) 的 `export(by, body, &AuditLog, now)` 返回内容类型与按块的流（`mpsc` 接收端）；T04 只把它接成响应体（随 `/v2/audit` 的接线）。
- **请求与范围**：只有 operator、host（其余 403）。请求体逐层拒绝未知字段；`kinds` 与 `GET` 同一规则、至多 32 个；`since > until`、`from_seq > to_seq` 为 400。
- **先审计**：`audit.exported`（`data` 为 `format`、`filters`、`by`）同步写成之后才开始读；写不成返回 503，不导出（不会有未记录的导出）。导出包含这条记录本身。
- **读取**：读写者已发布的部分，在阻塞线程池里逐行读，按 64 KiB 一块经通道送出，接收端走掉就停。中途读错时先送出已读的部分，再送出错误，不写结束行：没有 `export_end` 的导出是不完整的（CSV 同样，见下）。
- **读不出的行不跳过**（#272 评审次要 1）：范围内的每一行要么导出，要么让导出失败。不是合法记录（解析不出 `seq`，或解析、校验不过 `AuditRecord`）、没有 LF、或超过 `MAX_RECORD_BYTES` 的行
  （只读到这个长度为止）都按 `ChainBroken`（序号、分段）结束导出，`kinds`、`since` 也遮不住它。`Published::each_record` 不验链：能读出的记录逐字节照抄，断链留给 `audit verify`（F06 §3.5）去报。
  代价：一行损坏后，它之后的记录不能经在线导出取得，只能离线读（`rescue audit-verify` 或直接复制段文件）。
- **时间范围是连续的一段**：从第一条 `ts >= since` 的记录起，到第一条 `ts >= until` 的记录为止（不含），中间时钟回拨的记录也在内，所以只按时间筛选仍可验链；`from_seq`、`to_seq` 同样截出连续的一段。
  反过来，一条时钟被调快的记录会让 `until` 在它那里提前结束。
- **NDJSON**：记录行逐字节照抄存储的行；`last_hash` 是最后一行的哈希（下一条记录的 `prev` 应有的值）；`sha256` 覆盖末行之前的全部字节。没有选中任何记录时只有首末两行，`first_seq`、`anchor_prev` 为 `null`。
  范围可能跨过隔离（§4.4.3，在首条记录之后、`to_seq` 之内有隔离的 `resume_seq`）时 `chain_verifiable = false`：那里序号跳过，在线 `audit verify` 会把它当成断链。带 `until` 时不预先知道会不会停在它之前，按跨过算。
- **CSV**：RFC 4180 引号规则，CRLF 换行。以 `=`、`+`、`-`、`@`、制表符或回车开头的单元格前加 `'`，防止电子表格把单元格当公式执行：`summary` 虽由内核渲染，
  内容却来自动作，命令与路径都是 harness 选的（§4.4.1）。最后一行是结束行：`seq` 为空，`ts` 为导出时间，`kind` 为 `export_end`，`data_json` 为与 NDJSON 末行相同的
  `{"records","last_seq","last_hash","sha256"}`（`sha256` 覆盖结束行之前的全部字节）。截断的 CSV 没有这一行（#272 评审次要 2：此前 CSV 没有末行，截断后看起来是完整的）。
- 测试（`tests/audit.rs`）：`an_ndjson_export_copies_the_chain_and_verifies_offline`（逐字节与段文件一致、离线验链、`sha256`）、`export_filters_select_runs_and_kinds`、
  `a_csv_export_quotes_and_defuses_formulas`（含结束行及其 `sha256`）、`only_operators_export_and_never_unrecorded`（审计写不成时 503、没有 `audit.exported`）、
  `an_unreadable_line_ends_the_export_without_its_end_line`（已封存段末行换成非 JSON、只有 `seq`、校验不过、缺 LF、超长五种情形，NDJSON、CSV、带 `kinds` 都以错误结束、没有结束行）、
  `an_export_across_a_quarantine_does_not_claim_to_verify`；`audit_export.rs` 单元测试 `every_formula_lead_is_defused`（六种前导字符）、`the_reading_stops_when_the_receiver_goes`。
  并发导出的个数与客户端不读时的超时尚未设上限（只有 operator、host 能导出），留给 T04 的响应体接线。

**现状（`andromedad` 接线，Track C，[`audit_api.rs`](../../../crates/andromeda-daemon/src/audit_api.rs)）**：两条路由已挂上端点表的两行，分别把调用者的主体与原始查询串、请求体交给上面的
`audit_wire::query` 与 `audit_export::export`，按 `WireError` 的状态码、错误码、说明与 `details` 回答。导出按块流式输出，某块出错就在那里结束响应体（没有末行，客户端知道导出不完整）。
查询把 `Booted.session_service.as_ref()` 交给 `audit_wire::query`：会话服务在第 10 步末尾建好，harness 只能读自己创建的会话（别的会话与不带 `session=` 都是同一个 403，测试 `operators_query_and_the_harness_reads_only_its_sessions`）；没有会话服务的内核里只有 harness 被拒（503 `storage_unavailable`），operator、host 与 viewer 照常得到应答。导出不需要会话服务。

### 4.9 关键流程

#### 4.9.1 启动（T04 第 4、6、9 步）

```text
第 4 步  ensure_volume ──► Initialized | Current | Migrated（报告留在内存，journal 标 done_pending_audit）
第 6 步  Storage::open
          ├─ 审计：§4.4.3 校验 → 尾部修复 / 中段断裂处理 → tail
          ├─ 账本：载入 aggregates.json，重放其后的记录；孤儿预留记入待补 settle 列表
          ├─ 会话：遍历 sessions/open/*：从创世起验链 → 尾部修复 → 从头折叠
          │        → 丢弃 audit_seq > 审计 tail 的尾部记录 → 发现 closed 记录则补做 rename 到 closed/
          │        遍历 sessions/closed/*：从关闭时的检查点起验链 → 尾部修复 → 丢弃 audit_seq > 审计 tail 的迟到记录
          └─ 启动写者线程；补写孤儿预留的 settle
        T04 写 volume.migrated（若迁移过）→ daemon.started{data.recovered:{audit_truncated_bytes, sessions_recovered,
          sessions_corrupt[], session_records_dropped, ledger_reserves_settled}}
第 9 步后 SessionService::new：对带 approved 的放行记录逐个 ApprovalPort::consume（幂等）；
          对子会话已不打开的划拨补写 settle（by = reconciled，§4.5）
```

会话在启动时只建索引（ID、`expires_at`、`created_by`、父子关系，来自从创世起校验并折叠的日志，见 §4.3.4 现状），完整状态在第一次被访问时才从启动时留下的检查点载入并验签。

**关闭的日志在读取时损坏（T03-12 加固）**：启动只从关闭时的检查点起验 `closed/` 下的日志，检查点之前的记录被改动要等读取时才发现（`load_closed` 从创世起验链）。
读取发现中段断裂时按打开会话的损坏处理（§4.3.4，载入时的 `set_aside`）：先同步写 `session.closed{reason:"corrupt", by:"kernel", cascade:[], detail}`，Web 会话的链接加一个指名该会话的 `unknown` 来源（`holder = false`，与启动恢复相同），
再就地改名为 `events.corrupt.jsonl`、删检查点。此后它与启动时被搁置的日志一样：`GET` 返回 `Corrupt` 视图，authorize、关闭、迟到的污点与结果、执行器查询都按不存在处理，
不再每次读取都答 503 `storage_unavailable`。读取在该会话的 closed 日志锁下进行，两个并发读取只搁置、只审计一次。实现为 `sessions/service.rs` 的 `read_closed`（`get`、关闭已关闭的会话、
`deny_closed`、迟到的污点与结果、`authorized_execute`、启动时的划拨对账都经它读），`SessionDirs::set_aside_closed` 与 `closed_web_ref`；`harness_owns`（只答是否）与向上传播污点时跳过的已关闭祖先照旧只读、不搁置（两者都在阻塞线程池上持 `COLD_READS` 读，§4.7.2，#441 评审），
读不了即视为不属于 harness、或传播到此为止。测试：`tests/session_service.rs` 的 `a_closed_log_that_fails_its_chain_when_read_is_set_aside`，
`other_reads_of_a_changed_closed_log_find_it_corrupt`（#364 评审：对已关闭会话的结果上报、执行器查询与启动时的划拨对账各自读到被改的日志时就地搁置，前两者按不存在作答，对账按整个划拨计入，而不是按被改的日志算出的用量），
§6 P3 的卷级测试对关闭的日志断言每次读取都是 `Corrupt`。

#### 4.9.2 一次授权

```text
LISA 钩子            T04 api            SessionService                    T02 / T04 确认代理          写者线程
 POST /authorize ──► 识别 harness ──► authorize(sid, req)
                                       取会话（缓存或磁盘载入+验签），加会话锁
                                       ① 查 recent[call]：已 Allow 且 request_digest 相同 → 返回存下的 Decision（不写、不计费）
                                          已 Allow 但摘要不同 → 409；Deny / Ask / 无记录 → 继续
                                       ② snap = ctx.snapshot()；信封代际或姿态摘要与 snap 不符 → 重签（§4.9.3）
                                       ③ 上次为 Ask：facts = approvals.view(上次的 approval)
                                       ④ verdict = evaluate(snap.rules, env, req, EvalContext{…usage, grant_usage, confirmed, facts})
                                       ⑤ Ask 且（无 facts 或 approval_stale）→ approvals.request(…) ─► ApprovalId（T04 先落盘事项）
                                       ⑥ 组装 Decision；按 §4.11 定持久性；入队 {审计 call.authorized, 会话 call 记录} ──► 分配 seq、写审计行、写会话行
                                       ⑦ 内存生效：charges、recent、confirmed；解会话锁
                                       ⑧ 等应答：Batched 等“已写入”，Sync 等“已 fdatasync” ◄──────────────────────── ack{audit_seq}
                                       ⑨ 若因批准而放行：scope = Session 且有 offered_grants → sign_grants + 重签（reason approval_grants）；
                                          然后 approvals.consume(id)
 ◄────────────── 200 Decision ◄──────────
```

**现状（T03-16）**：第 ⑨ 步在 [`sessions/service.rs`](../../../crates/andromeda-runtime/src/sessions/service.rs) 的 `finish_approval`，测试在 [`tests/session_service.rs`](../../../crates/andromeda-runtime/tests/session_service.rs)。与上文接口的差别：

- **按会话批准**：`ApprovalPort` 不返回 `ApprovalView`，只多一个 `for_session(id)`（批准人选了 `session` 范围）。追加的资源不取确认代理存的主体，而由内核在同一上下文里不带批准再判定一次、取 T02 主体的 `offered_grants`，且只在其摘要正是被批准的摘要时才取。
  它们与所用的批准一起写进 `call` 记录（`used_approval`、`session_grants`），所以先落盘的是判定，追加在后。
- **追加**：`EnvelopeIssuer::sign_grants` 把这些资源签成 `source = Approval` 的授权（发给 harness、确认 `never`、无自己的预算、随信封到期），再以 `approval_grants` 重签（§4.9.3 的同一路径，经 `carry_grants` 带入）；
  信封里已有该批准的授权时不再追加。之后同一资源上的调用不再询问，代际变化后的重签照样带着它们。
  只往在当前上下文里签发的信封上追加（有效，代际与姿态摘要都是当前的；第 ⑨ 步总是如此，第 ② 步已重签），`approval_grants` 重签因此从不夹带代际或姿态变化。
  没加上的授权由 `call` 记录欠着（`used_approval`、`session_grants`，信封里还没有该批准的授权）：该会话下一次调用在第 ② 步之后、判定之前补上（`add_owed`）。
  重签被拒时批准照样标为已用（它放行过调用），授权仍欠着，不丢；签名或存储失败时不标已用，留给启动对账（#309 评审：原先被拒就丢掉授权，只留一行日志）。
- **启动对账**：确认代理列出已批准、未标已用的调用类事项（`approved_unused`），`SessionService::settle_approvals` 逐个核对：`call` 记录的 `used_approval` 正是它、且该调用已放行的，按第 ⑨ 步补完（追加授权、标已用），其余不动（可能还会被用，或到期）。
  T04 启动时在事项的过期与 `cancel_stale` **之前**做（[`boot.rs`](../../../crates/andromeda-daemon/src/boot.rs)）：用过的批准不会被当作过期，也不会因重启后姿态不同被取消为 `posture_changed`。
  这时上下文还是姿态占位（第 7 步之前，T04 `pending_posture`）：信封不是在它之下签发的，就只标已用、不追加，授权留给该会话下一次调用、在那时的姿态下补上。
  否则按占位姿态重签会永久收窄会话的模式（之后的重签从不放宽），还会把姿态变化并进 `approval_grants`（#309 评审）。
- **已知限制：按会话批准会让同一会话里其他的批准过时**（#309 评审）。追加授权的重签换了信封 ID，而审批摘要包含信封 ID（F04 §5.3），
  所以此后同一会话里这些事项得到 `approval_stale`，以 `replaced` 取消并重新询问：
  - 仍待定的另一项事项；
  - 已批准、尚未使用的另一项事项（批准人批过了，还要再批一次）；
  - 重启后欠着的授权在该会话第一次调用时补上（`add_owed`，同样是 `approval_grants` 重签），重启前询问的事项也就过时了。
  代际变化的重签本来也会这样，但很少见；这个在交互中每用一次会话范围就可能发生，与 F04 §3.4（审批疲劳的缓解）相违。
  **v0.2.0 接受（协调方，2026-12-06，2026-12-12 确认）**。理由：
  - 批准之后摘要变了，安全上必须当作新的请求：批准的是那个信封下的调用，不能静默转到另一个信封上；
  - 窗口很短：只在同一会话里有事项未决或批准未用时、又有一项按会话批准（或欠着的授权补上）时出现；
  - 失败是安全的：结果是多问一次，从不多放行。
  摘要绑定的内容（F04 §5.3、T02）不变，锁定它的测试保留。条件：重新询问的事项说明原因（下一条）；这样重登的 `gate pre` 不计入它的重登额度（F04 §4.1，T11，Track C 跟进）。
  v0.2 之后（F04 §10 第 8 条）：重签只追加了 `source = Approval` 的授权时，把待定与已批准未用的事项重新绑定到新信封，而不是取消重问；
  或者摘要不再绑定信封 ID，只绑定与本次调用相关的授权。
- **重新询问时说明原因**（上一条的条件）：调用没变（`request_digest` 与上次判定时相同），而上次判定时的信封此后只被 `approval_grants` 重签替换过时，
  `approval_stale` 的说明是“another approval in this session changed the session's grants”，判定与新事项的 `details.reasons`（F04 §5.1）都带它；
  这句说明是导出的常量 `andromeda_runtime::sessions::GRANTS_CHANGED`，是稳定的：`gate pre`（T11）按它精确匹配，这样的重登不计入额度，改它是契约变更；
  原因码不变，`gate pre` 仍据它重登（F04 §4.1）。调用变了、或其间有代际或姿态重签（它们本身也让批准过时）时，仍是 T02 的“the call changed since it was approved”。
  为此 `CallEntry` 另记判定时的信封 ID，会话状态另记上次代际或姿态重签以来被 `approval_grants` 重签替换掉的信封（`replaced_for_grants`，代际或姿态重签时清空）。
  两者都由日志折叠得出（日志记录不变），存进检查点；旧检查点里没有，缺省为空，只少了这句说明。
- **测试**：`an_approval_for_the_session_adds_its_grants`、`an_approval_used_before_a_stop_is_settled_at_start`；#309 评审补了
  `grants_owed_at_start_are_added_under_the_sessions_own_posture`（启动时姿态不同、授权还没加上）、`grants_a_refused_reissue_did_not_add_stay_owed`、
  `a_session_approval_makes_the_sessions_other_approvals_stale`（锁定上面的已知限制）、`a_web_sessions_successor_has_none_of_its_grants`（#205：继任会话只继承污点，不继承授权）；
  说明原因的 `an_approval_a_session_approval_made_stale_is_asked_again_saying_why`（已批准与仍待定的两种，判定与新事项的 `details`）与
  `an_approval_stale_for_another_reason_says_the_call_changed`（调用变了；授权之后又有代际重签）。

第 ⑦ 步在落盘应答之前更新内存是安全的：写者按入队顺序写，同一会话的后续请求看到的状态，崩溃时会与之一起丢失或一起保留。
写入失败时写者进入失败态、拒绝全部后续写入（§4.10），并把失败事务连同排在它后面已应答的 `Batched` 记录一起截掉；探测成功后写者会在进程内恢复，
所以内存里可能留着磁盘上已经没有的状态（例如 `recent[call] = Allow`，重试会直接返回缓存而不再写审计）。为此写者暴露 `Writer::epoch()`，
每进入一次失败态加 1：第 ⑦ 步记下当时的 epoch，之后发现 epoch 变了就丢弃该会话的内存状态并从磁盘重新载入（T03-6、T03-7）。

#### 4.9.3 信封重签

触发：authorize 第 ② 步发现 `env.generation != snap.generation` 或 `env.posture_digest != snap.posture_digest`；或 §4.9.2 第 ⑨ 步追加批准的授权。
`GET` 不触发，只显示 `envelope_current = false`。步骤：

1. `issuer.issue(IssueRequest{ requested_mode: 当前生效模式, not_after: 旧 expires_at, carry_grants: 旧信封里 source 为 Approval / Operator 且未过期的授权 })`。
   新信封的模式不宽于旧信封，到期时间不晚于旧信封——重签不能延长会话或放宽模式。到期的 Web 会话由继任会话接续（§4.8），不靠重签。
2. **用量随授权迁移**：对每条新的 `Generation` 来源授权，若旧信封里有 `resource` 规范化 JSON 相同的授权，则把其 `grant_usage` 与 `Grant` 来源的确认键转过去；
   `Rule` 来源的键只保留 `kept_confirm_rules(旧规则, 新规则)` 列出的规则（模式的键，与编译后定义不变的 `once_per_session` 确认规则），记入 `kept_rules`；授权 ID 的对应记入 `usage_carry`。否则一次自动生效的 Ring 2 变更就能触发重签、清零按授权计的预算。
   **实现与此不同（T03-8 第三部分）**：新授权直接沿用旧授权的 ID（T02 `GrantSpec.continues`，签发器重新签名），用量、确认、账本行与划拨都留在原 ID 上，`usage_carry` 写空表。
   “相同”放宽为“相同或更窄”：先配 `resource` 相同的旧授权，再配被姿态或路由收窄的（exec 授权的网络上限变窄、模型授权的选择器变少，其余字段相同），
   否则姿态 kind 变化收窄 `exec_max_network`、或代际去掉一条模型路由，都会让该授权换新 ID、用量清零。更宽的资源换新 ID：旧的确认不覆盖它（#308 评审）。
   这样运行中的预留（模型调用、执行的上界）结算到同一 ID，划拨的退款也不需要沿映射链合计。
   `kept_rules`：同一代际里的重签（姿态、批准授权）规则没变，取 `kept_confirm_rules(当前规则, 当前规则)`；跨代际的重签发生在会话下一次调用时，旧代际的规则已不在内存，
   只保留模式的键（`mode_ask_mutating`），`[[confirm]]` 规则的确认再问一次（偏严；精确比对需要内核留着旧代际的规则）。
3. 追加 `resigned`（同步），写 `session.resigned`。
4. `issue` 返回 `NoTemplate`（如姿态变为 `personal` 而该来源没有模板）→ 以 `resign_failed` 关闭会话，本次判定为 `Deny envelope_stale`。
5. **子代理的预算与划拨**（Q14 (b)，T02 §4.5）：子代理重签时新信封的会话预算与各复制授权的预算取原信封的值，不取 `envelope_spec` 重新算出的划拨量；
   不写新的 `allocate`，也不结算原划拨。子会话与父会话的授权都沿用原 ID（第 2 步），划拨结算不需要映射。
   沿用的值再与子代理模板此刻的值取较小者（收紧生效）；重签时才出现、旧子信封里没有对应项的有限预算复制授权不复制。账本的退款记在 `allocate` 行里的原父授权 ID 上，
   父授权的用量要沿 `usage_carry` 链把原 ID 的账本合计并进来（或给账本加 ID 映射），不能只在重签时拷快照（T02 §4.5）；ID 沿用后两者都不需要。

**现状（T03-8 第三部分）**：[`sessions/service.rs`](../../../crates/andromeda-runtime/src/sessions/service.rs) 的 `resign`，T02 的部分在 [`template.rs`](../../../crates/andromeda-policy/src/template.rs)，
测试在 [`tests/session_service.rs`](../../../crates/andromeda-runtime/tests/session_service.rs) 与 [`andromeda-policy/tests/templates.rs`](../../../crates/andromeda-policy/tests/templates.rs)。

- **触发**：`authorize` 第 ② 步，以及 `model_call`（与上文不同：否则只做模型调用的会话在代际变化后每次都被拒 `envelope_stale`，直到下一次工具调用）。此刻无效的信封（未生效或已过期）不重签，T02 照旧判 `envelope_expired`。
- **签发**：`IssueRequest.replaces` 为旧信封，`requested_mode` 为旧信封的模式，`not_after` 为旧的到期时间，`carry_grants` 为旧信封里来源为 `Approval` / `Operator` 且未过期的授权。
  T02 `EnvelopeRequest.replaces` 让 `envelope_spec` 为每条授权标出它接续的旧 `Generation` 授权（`GrantSpec.continues`，同一资源或被姿态、路由收窄的资源，每条旧授权至多接续一次），签发器沿用其 ID。
- **子代理**：先把父会话（必要时连同更上层）重签为当前，再签子代理，所以 T02 对父信封“须为当前代际与姿态”的检查照常成立。锁只向上取：持子会话的锁再取父会话的锁，没有任何路径持父锁再等子锁。
  T02 对重签的子代理：会话预算取旧信封的值与父模板此刻的值的较小者；旧子信封里有限的复制授权保留旧预算，并与父授权此刻的预算取较小者；旧子信封里没有或不限额、此刻有限的复制授权不复制；
  `allocation` 为零、`allocated_from` 为空，不写新的 `allocate`。
- **不延长（T03-12 加固）**：签发器返回的信封若晚于旧信封到期（T04 的签发器没有遵守 `not_after`），`resign` 拒绝它：不写 `resigned`、不写审计、旧信封留在原处，
  本次调用（或 `model_call`）答 `Issue`（500 `internal_error`），不判定；签发器恢复正常后下一次调用照常重签。测试 `a_reissue_that_would_end_later_is_refused`（签发器忽略 `not_after`）。
- **不放宽模式（#364 评审）**：重签请求的是旧信封的模式，签发器只能让它更严（姿态可以）；返回的模式比旧的宽（`PermissionMode::stricter` 判断，签发器没有遵守 `requested_mode`）时同样拒绝、答 `Issue`，
  什么都不写、旧信封留在原处。测试 `a_reissue_that_would_loosen_the_mode_is_refused`（`ask_mutating` 的会话、忽略 `requested_mode` 的签发器给回模板的 `auto`）。
- **失败**：`NoTemplate`、`TooDeep` → 本次 `Deny envelope_stale`（只写审计），会话连同子孙以 `resign_failed` 关闭（`model_call` 同样关闭并拒绝）；
  子代理先调用、而父会话（或更上层）自己的重签被拒时，关闭的是被拒的那个祖先（`resign_failed`），在放开全部会话锁之后关闭，级联到发起调用的子代理（#308 评审：
  原先只拒绝子代理，祖先要等它自己的下一次调用、闲置关闭或到期才关闭，子代理在此之前每次调用都被拒）；
  父会话已不打开或此刻无效（`InvalidParent`，例如正在关闭或已到期）→ 只拒绝，不关闭（父会话的关闭会级联）；签名失败 → 503。
- **记录**：`resigned` 同步写入，审计 `session.resigned`（§4.4.1）。`GET` 仍不触发重签，只显示 `envelope_current`。
  重签可能让信封更早到期（代际缩短了模板的 TTL），内存索引里 `maintain` 读的到期时间随之更新，会话在新的到期时间被关闭（#308 评审）。
- **已放行的调用不受重签影响**：① 的重放在 ② 之前返回存下的 Allow；执行器查询已放行的 `Execute` 时也不看信封是否已重签，只拿到判定时的 `generation` 与 `posture_digest`。
  所以姿态收紧拦不住已放行、还没开始的 `Execute`（重签之前即如此）。
- **测试**：除上文的测试外，#308 评审补了对抗性测试：子代理先调用而根会话不能重签（`a_subagent_calling_first_closes_the_root_that_cannot_be_reissued`）；
  收紧生效（模板去掉授权、预算变小、姿态 kind 由 disposable 变为 personal，`a_reissue_takes_what_the_generation_or_posture_tightens`）；
  污点保留、旧信封下批准的审批过时（`a_reissue_keeps_the_taint_and_an_earlier_approval_goes_stale`）；重启后重签的信封验签通过、确认仍有效
  （`a_reissued_envelope_loads_after_a_restart_with_its_confirmations`）；到期时间提前后按新时间关闭（`maintain_expires_a_session_at_its_reissued_end`）；
  T02 的收窄沿用（`templates.rs` 的 `a_reissue_continues_a_grant_the_posture_or_the_routes_narrowed`）。G1 的崩溃测试已做（T03-12 第二部分），性质测试 P7 已做（T03-12 第三部分）；两者见 §6 现状。

#### 4.9.4 过期与清理（`maintain`，每 60 秒）

| 步 | 动作 |
|---|---|
| 1 | `expires_at ≤ now` 的打开会话：写 `closed{reason:"expired", by:"kernel"}` 与 `session.closed`；级联子孙。Web 会话先写它的引用的链接（§4.8） |
| 1a | 闲置超过 `subagent_idle_close_seconds` 的子代理会话：`close_idle`，写 `closed{reason:"idle", by:"kernel"}`，按实际用量结算划拨（§4.5） |
| 2 | 已有 `closed` 记录（按日志重读确认）、关闭在落盘之后失败的（仍在内存里，或已按 §4.10 清出内存）：完成关闭（结算划拨、写检查点、整目录 rename 到 `closed/`）；崩溃留下的由启动恢复处理 |
| 3 | `closed/` 下关闭超过 7 天的、或总量超过 512 MiB 时最旧的：删除目录（审计里的 `call.*` 记录不受影响） |
| 4 | 审计按 §4.4.2 清理；账本折叠早于 14 天的原始文件进日聚合后删除 |
| 5 | 闲置超过 600 秒的会话状态从缓存逐出（先写检查点） |

### 4.10 失败路径

| 情况 | 行为 |
|---|---|
| `write` 或 `fdatasync` 返回错误（含 ENOSPC） | 写者进入失败态：尚未应答的事务（出错的那个与等待同步的 `Sync` 事务）全部以 `Failed` 失败，各日志截回其中最早一个开始之前；出错的日志还要截回它最后一次成功同步的位置，因为 `fdatasync` 失败后其后的字节即使读得回来也不可信（随之丢掉的已应答 `Batched` 记录与断电丢失同性质，`Writer::epoch()` 加 1）。截断当场用新句柄完成；健康的日志立即同步保留下来的记录。**审计日志丢了记录时**（为失败事务截回，或因损坏截回上次同步），在它丢掉的第一条之后写下的、在自己的事务里跟在审计记录后面的记录（会话记录带着那条审计记录的序号）连同其日志里之后的内容一起截掉，已应答的 `Batched` 也一样（T03-12）：
否则这样的会话记录会指向一个随后被新审计记录重用的序号（§6 的 I3）。没有审计记录的事务（如只写账本的）不受影响。失败处理先处理审计日志，按它实际停下的位置（截回之后同步成功；或这时同步也失败，截回上次同步）决定其余日志截掉什么（#310 评审：原先在处理各日志之前就判断，审计日志在失败处理里才同步失败时，跟在丢失审计记录后面的会话记录会留下；测试见 `tests/writer.rs` 的 `an_audit_record_lost_to_a_second_fault_takes_what_followed_it`，另一触发条件——等待同步的事务失败把健康的审计日志截回——见 `a_waiting_transaction_cut_back_takes_a_batched_record_that_followed_it`）。之后一切写入被拒（HTTP 503 `storage_unavailable`，§4.7.3），GET 照常；已入队的请求同样失败，第一次探测在一个完整的 `probe_every`（5 秒）之后。探测：可用空间 ≥ 64 MiB 且当场没能截断的日志都已重新打开，才恢复写入；某个日志始终打不开时保持失败态直到重启（fail closed）。符合 T04 §4.12 “宁可不可用，不可无审计” |
| Batched 放行已应答但未 fdatasync 时断电 | 丢失最多 `group_commit_max_delay_ms`（10 ms）内的 L0–L2 放行与普通结果记录；这些调用的 `uses` 少计。这是有意的取舍（§9 未决 2） |
| 审计行已写、会话行未写时崩溃 | 审计里多一条 `call.authorized`，会话里没有：该调用视为“判定过但未生效”，harness 重试时重新判定 |
| 会话行写到磁盘而审计行没有（跨文件页缓存落盘顺序无保证） | 恢复时丢弃 `audit_seq` > 审计 tail 的会话尾部记录（§4.9.1） |
| 会话日志尾部撕裂 | 截断到最后一个完整行；记入 `daemon.started.data.recovered` |
| 会话日志中段断裂或信封验签失败 | 按 §4.3.4 以 `corrupt` 关闭并保留原日志；之后的 authorize 按已关闭处理 |
| 检查点损坏 | 丢弃，从头重放 |
| 关闭时写者已放开日志，随后检查点写不进去或目录移不动 | 这次关闭返回错误，会话清出内存（写者手里已没有它的日志，内存里的状态不能再用）；`closed` 记录已落盘。下一次用到它时从磁盘重新载入、日志重新交给写者，关闭由任何一次重试完成：再次 `close`、按同一 `client_ref` 新建、关闭父会话、`maintain` 第 2 步 |
| 审计中段断裂 | §4.4.3 |
| 写者队列满（1024） | 调用方最多等待 1 秒，仍满则 `Backpressure`（503 `storage_unavailable`）。T04 的按 UID 限速先挡住洪水 |
| `ApprovalPort::request` 失败（如 T04 的 `too_many_pending`） | 不写判定，返回 `SessionError::Approval`（503 `storage_unavailable`，§4.7.3）；harness 稍后重试。原设计的“改判 `Deny too_many_pending`”不采用：确认代理暂时拒收不是策略拒绝，记成 Deny 会让重放返回一个永久的拒绝 |
| 时钟回拨 | `ts` 照实记录，`seq` 单调；过期按调用方给的墙钟时刻判断，回拨会让信封晚过期（原设计用 T04 提供的单调时钟换算，尚未实现，见 T04 §4.12） |

### 4.11 并发与持久化

**单写者**：一个专用操作系统线程拥有全部可写文件句柄（审计活动段、各会话日志、账本），从有界通道（容量 1024）取请求，
保证全局顺序：审计序号、会话内序号、账本序号都在这里分配。请求方拿 `tokio::sync::oneshot` 等应答，不占 tokio 工作线程。
T02 的 `evaluate` 是纯 CPU 计算，在请求所在的工作线程内联执行；热路径上没有 `spawn_blocking`。冷路径（载入会话、查询、导出、校验）进阻塞池。

**持久性等级**（`Sync` 应答前 fdatasync；`Batched` 写入后即应答）：

| 等级 | 记录 |
|---|---|
| `Sync` | `Deny`、`Ask`；风险为 L3 或含 `HarnessChange` 的放行；因批准而放行；`opened`、`tainted`、`resigned`、`closed`；L3、变更类或 `authorized = false` 的结果；账本 `reserve`；账本中超出预留的 `settle`（`exceeded_reservation`）与 `record`（事后计量、没有预留的用量）；其他模块的审计事件默认全部同步 |
| `Batched` | 风险 ≤ L2 且无批准的放行；其余结果；账本中不超出预留的 `settle`；审计事件 `exec.started`、`exec.finished`、`model.request` |

账本的结算分两种（#363 评审，T03 负责人决定）：不超出预留的结算断电丢了也无妨，恢复按整个上界计入，不会少于实际用量；超出预留的结算丢了，恢复会按上界计入、低于实际用量，
而账本绝不能少计，所以它与 `record` 一样同步写入，确认之前已落盘。超出预留的结算少见；`record` 却是每个计费的模型请求一次
（网关的 `KernelLedger::record_model`，[`meter/mod.rs`](../../../crates/andromeda-gateway/src/meter/mod.rs) 对每个计费请求调用）。它同步写入，事后计量的用量因此不会丢，丢了就少计；
代价是每个计费的模型请求一次账本 `fdatasync`，在响应之后、在网关 10 秒的写入时限之内完成，相对于模型请求本身的延迟很小。

**组提交**：写者每轮取一批（≤ 64 条或 256 KiB），按序写入各文件；批内有 `Sync` 项、或最早一条未落盘的 `Batched` 记录已等待 10 ms、或未落盘条数 ≥ 64 时，
对本批涉及的文件并发执行 `sync_data`（两个辅助线程；同一文件系统日志常把并发的 fdatasync 合成一次提交，**待实测**），然后应答全部 `Sync` 项。
fdatasync 覆盖文件里此前的全部写入，所以 `Sync` 记录同时让排在它前面的 `Batched` 记录落盘，文件内的先后顺序得到保持。
写入顺序固定为“审计行 → 会话行 → 账本行”，与 §4.10 的恢复规则配套。

**读者**：会话状态在内存里，`GET` 在会话锁内克隆一份视图（锁不跨 `await`）；审计查询读文件但不越过写者公布的偏移。

**现状（T03-4）**：[`writer.rs`](../../../crates/andromeda-runtime/src/writer.rs) 的 `Writer`。

- 请求是**事务**（`Txn`）：按顺序写入一组记录，每条由一个构造闭包生成，闭包拿到本条的 `seq`、`prev`，以及同一事务里此前已放下的记录（`earlier`），
  所以会话行可以带上紧挨着写下的审计行的序号。任一条构造失败、被 `ChainedLog` 拒绝或日志不存在，整个事务撤回（各日志截回事务开始处），其他事务照常。
- 其余命令：`add_log`（会话日志、账本日切分）、`replace_log`（分段轮转：在写者线程里先同步旧段，再用工厂按旧段链尾创建新段，中间不会插进别的写入）、`remove_log`、`flush`、`heads`；`shutdown` 发停止命令，排在它后面的请求得到 `Stopped`，线程退出前同步全部日志。
- 组提交按本节规则：一批最多 `max_records`（64）条记录或 `max_batch_bytes`（256 KiB，按实际写入字节计）；批内有 `Sync` 事务、最早一条未落盘记录已等 `max_delay`（10 ms）、
  或未落盘记录达 64 条或 256 KiB 时同步全部脏日志，然后应答等待中的 `Sync` 事务；`Batched` 写完即应答（`durable = false`）。一个事务最多 `max_txn_appends`（256）条记录，队列内存因此有界。
  同步按日志在本轮第一次被写入的先后进行（事务里审计行在前，所以审计先落盘），目前在写者线程里**顺序**执行，没有用两个辅助线程并发 `fdatasync`；是否需要并发留给 T03-13 的基准决定（M0：`Sync` 的 `authorize` p99 0.57 / 1.02 ms、写者 `Sync` 吞吐 9 080 / 5 290 条/秒，都在目标内，暂不改并发）。
- 队列是容量 `writer_queue`（1024）的有界通道；满时提交方最多等 1 秒，仍满返回 `Backpressure`。
- 失败态按 §4.10：写者为每个日志记着最后一次成功同步时的链尾，失败时按上表截断（毒化的日志用 `ChainedLog::recover_to` 以新句柄在该处重新打开，这也清掉毒化状态），
  未截成的留给探测。探测每 `probe_every`（5 秒）一次，第一次在进入失败态一个完整间隔之后。`Writer::epoch()` 统计进入失败态的次数（§4.9.2）。
- 构造闭包、日志 `accept` 检查或轮转工厂 panic：按 `Rejected` 处理并撤回该事务，写者照常；写者线程本身 panic 时由退出守卫置为失败态，`failure()` 报告它，之后的请求得到 `Failed`。
  `Writer::start` 拒绝重复的日志名，并先同步每个日志；`shutdown` 阻塞到线程结束，以失败态结束时返回 `Failed`。
- 故障注入点（`Faults`）走 `ChainedLog` 自己的钩子，与真实 I/O 错误一样毒化日志：第 n 次写入只写一半后失败、下一次同步失败；另有探测时报告磁盘满、暂停写者线程、让写者线程 panic，
  以及 `kill_after_writes`（T03-12）：第 n 条记录写完后写者线程像进程被杀一样停下，不再写、不同步、不截断、不应答；写入不在进程内缓冲，所以文件里正是被杀的内核留下的内容，新的写者在其上按重启恢复。
  它们连同 `Writer::faults()` 与 `ChainedLog` 的两个钩子只在 `fault-injection` 特性下编译（T03-12，§6 现状）；写者里另有 §6 的命名崩溃点 W1–W4、A1、A2。计数器（`Stats`）：批次、同步、记录数。
- 等待队列空位的提交方每 1 ms 重试一次，不严格按到达顺序被服务。
- 测试覆盖事务内引用、8 路并发下每个日志的全局顺序与完整性、撤回、组提交只同步一次、按实际字节分批与触发同步、事务记录数上限、写失败与同步失败后的拒绝与恢复
  （同一日志内的事务、跨日志的事务、同步失败后只保留已同步的记录、健康日志保留并立即同步已应答的记录、失败前已入队的请求同样失败）、各种 panic、背压、轮转与停机。

**内存上限**（目标值）：

| 项 | 上限 | 手段 |
|---|---|---|
| 会话缓存 | 16 MiB | 每会话最近调用 32 条（另至多 8 条钉住的，§4.7.2）；闲置 600 秒逐出；超过上限按最久未用逐出（先写检查点） |
| 更早调用的查找（重放、结果上报、`GET ?calls=`） | 每会话 35.1 KiB，固定 | 挤出窗口的调用记在布隆过滤器 `older` 里，命中才扫描该会话日志（冷路径，目标 ≤ 50 ms / 2 万条，§4.7.2）；其他 ID 不读盘 |
| 审计索引 | 2 MiB | 每 1000 条一个偏移点 |
| 用量聚合 | 2 MiB | 按日 × 服务商/模型；会话维度只保留存续中的会话 |
| 写者队列 | 1024 条 | 有界通道 |

**现状（发布项 18）**：冷路径经会话的调用索引（§4.4.6）只读点名该调用的块（每块 1 024 条）与尾部。2 万次调用（20 032 条）的会话上一次查找，
M0 测得 **4.6–4.8 ms / 3.7 ms**（amd64 / arm64，[run 49111430020](https://github.com/oratis/Andromeda/actions/runs/49111430020)，`memory.rs` 的 `older_at_bound.found_ms`，两种分配器设置各两个会话），
≤ 50 ms / 2 万条的目标达成；此前 0.29 / 0.34 s（[run 49104276719](https://github.com/oratis/Andromeda/actions/runs/49104276719)）。过滤器说没有的 ID 一次 0.04 / 0.03 ms。
关闭的会话不建索引，查找照旧整条扫描（关闭后很少查）。

### 4.12 性能预算与磁盘增长

| 指标 | 值 | 性质 |
|---|---|---|
| `authorize` p99（`Batched`，含 `write(2)`；2 vCPU；64 个打开会话；信封 256 条授权） | ≤ 5 ms（解析 ≤ 0.3、查会话 ≤ 0.05、`evaluate` ≤ 1、摘要 ≤ 0.1、入队与写入 ≤ 0.5、响应 ≤ 0.2） | 目标值（[02 §10](../02-target-architecture.md)） |
| `authorize` p99（`Sync`） | ≤ 5 ms + 该卷 `fdatasync` 的 p99 | 目标值；M0 测量卷上 `fdatasync` p99 为 0.35 / 0.97 ms（amd64 / arm64），即 ≈ 5.4 / 6.0 ms；部署卷按它自己的分布计 |
| 写者持续吞吐 | ≥ 5 000 条/秒 | 目标值 |
| 启动恢复（64 个会话有检查点；审计自 head 起 ≤ 1 万条） | ≤ 1 秒 | 目标值 |
| 全量验链 | ≥ 50 MB/s（单核 sha256） | 目标值，arm64 无 SHA 扩展时待实测 |
| T03 常驻内存合计 | ≤ 20 MiB（在 `andromedad` 的 50 MB 之内） | 目标值 |

**现状（T03-13）**：基准在 [`benches/runtime.rs`](../../../crates/andromeda-runtime/benches/runtime.rs)（`cargo bench -p andromeda-runtime`），每项在 stdout 打一行 `BENCH {json}`。
测量环境是 [`m0-footprint.yml`](../../../.github/workflows/m0-footprint.yml) 的 `bench` 作业（手动触发，输入 `benchmarks`）：[`run-bench.sh`](../../../tests/footprint/run-bench.sh) 在托管 runner 上，
以与足迹测量相同的限制（`budgets.toml` 的 `[limits]`）运行本基准与 T02 的基准，并在 cgroup 里核对限制，卷是 runner 的 `$RUNNER_TEMP`。
第一次运行：[run 49086965654](https://github.com/oratis/Andromeda/actions/runs/49086965654)，2026-12-13，提交 `a94b37bb`；amd64 为 Intel Xeon 6975P-C（Linux 7.0.0-1018-aws），arm64 为 Neoverse-N2（Linux 7.0.0-1020-azure），各 4 vCPU，
限制为 `cpu.max = 200000 100000`、`memory.max = 6442450944`、`memory.swap.max = 0`；卷是 ext4（`nobarrier`、`data=writeback`、`journal_async_commit`）。
原始报告：[amd64](../evidence/m0-footprint/2026-12-13-hosted-bench-amd64.txt)、[arm64](../evidence/m0-footprint/2026-12-13-hosted-bench-arm64.txt)。

| 指标（条件） | 目标 | amd64 | arm64 | 结论 |
|---|---|---|---|---|
| `fdatasync` p50 / p99（4 KiB 追加，2 000 次） | — | 0.18 / 0.35 ms ※ | 0.27 / 0.97 ms ※ | 定出上表第二行 |
| `authorize` p50 / p99（`Batched`：放行的文件写入；64 个打开会话，信封 256 条授权，6 400 次） | ≤ 5 ms | 0.16 / 1.55 ms ※ | 0.19 / 3.05 ms ※ | 达标（※ 取决于卷） |
| `authorize` p50 / p99（`Sync`：放行的 L3 调用，1 920 次） | ≤ 5 ms + `fdatasync` p99 | 0.32 / 0.57 ms ※ | 0.55 / 1.02 ms ※ | 达标（※ 卷不刷写缓存） |
| 写者吞吐（16 个并发提交方，`Batched` / `Sync`） | ≥ 5 000 条/秒 | 31 800 / 9 080 ※ | 29 970 / 5 290 ※ | 达标（`Sync` 见 ※） |
| 启动恢复（64 个有检查点的会话，会话日志 29.7 MB，8 384 条审计） | ≤ 1 秒 | 0.34 s | 0.43 s | 达标 |
| 全量验链（40 000 条，10.7 MB） | ≥ 50 MB/s | 96 MB/s | 82 MB/s | 达标 |
| 常驻内存（装好 64 个会话、每会话约 130 次调用后减去之前） | ≤ 20 MiB | 23.7 MiB | 23.3 MiB | 本次未达标；T03-17 第二步之后 14.7 / 14.4 MiB，达标（run 49104276719，见下） |

- ※ 这些卷以 `nobarrier` 挂载，`fdatasync` 不刷盘的写缓存，标 ※ 的数偏乐观：部署卷上的 `fdatasync` 与 `Sync` 调用会更慢，上表第二行按部署卷自己的分布计。
- `Batched` 的 p99 是 p50 的 10–15 倍（p99.9 5.8 / 8.9 ms，最大 6.2 / 10.8 ms），比 `Sync` 的尾部高：写者每轮对约 33 个脏日志**顺序** `sync_all`（§4.11），`Batched` 的应答排在这一轮后面。
  所以这一行取决于卷（※）：在真正刷盘的部署卷上 p99 可能超过 5 ms。是否改为并发同步仍待定（§9 第 2 条），不在本项决定。
- 常驻内存之差包含编译后的规则、64 只 256 条授权的信封、8 320 次调用后的最近调用窗口、写者与分配器保留的内存。**这不是上界**：只在每会话约 130 次调用时量得，1 024 条的窗口远未满；
  VmRSS 含代码页（这次没有分开 `RssAnon` / `RssFile`）。去向与满窗口的稳态见 T03-17。
  T03-17 第一步的测量在 [`benches/memory.rs`](../../../crates/andromeda-runtime/benches/memory.rs)（逐阶段的常驻内存与 PSS：规则、写者与日志、空的会话服务、64 个会话、8 320 次调用、
  窗口填满到每会话 1 024 条、全部停下之后；再加各结构的序列化大小与 `size_of`，以及一个调用 ID 放进 `BTreeSet` 的实测代价）和
  [`andromeda-daemon/benches/daemon_memory.rs`](../../../crates/andromeda-daemon/benches/daemon_memory.rs)（按 `boot::boot` 启动 v2 控制面后，整个进程在 64 个会话、8 320 次调用前后的常驻内存与 PSS，
  对照 `budgets.toml` 的 50 MiB）。M0 足迹里的守护进程测量（`measure-daemon.py`）启动的是 v0.1 任务接口，不含 v2 控制面。`malloc_trim` 要 `unsafe`，工作区禁止，
  分配器保留的部分改用两个量：全部停下后仍常驻的内存，以及让 glibc 立即归还内存（`GLIBC_TUNABLES`）再跑一遍的对比。

**T03-17 第一步（测量）**：[run 49094725385](https://github.com/oratis/Andromeda/actions/runs/49094725385)，2026-12-13，提交 `01a820bf`；amd64 为 AMD EPYC 7763，arm64 为 Neoverse-V3（都是 Linux 7.0.0-1020-azure、glibc 2.39），限制同上。
原始报告：[amd64](../evidence/m0-footprint/2026-12-13-hosted-memory-amd64.txt)、[arm64](../evidence/m0-footprint/2026-12-13-hosted-memory-arm64.txt)。常驻内存（`VmRSS`）逐阶段的增长，默认分配器（PSS 的增长与之相差不到 0.2 MiB）：

| 阶段 | amd64 | arm64 |
|---|---|---|
| 编译后的规则 | +1.1 MiB | +1.1 MiB |
| 写者、日志与恢复 | +0.7 MiB | +0.7 MiB |
| 空的会话服务 | +0.2 MiB | +0.3 MiB |
| 64 个会话（信封各 256 条授权） | +14.9 MiB | +14.7 MiB |
| 8 320 次调用（每会话 130 条） | +6.8 MiB | +6.9 MiB |
| **小计：§4.12 的测量条件** | **23.7 MiB** | **23.7 MiB** |
| 窗口填满（每会话 1 024 条，共 65 536 条） | +70.1 MiB | +69.8 MiB |
| **合计：窗口全满的稳态** | **93.8 MiB** | **93.5 MiB** |
| 全部停下之后 | +0.1 MiB | +0.1 MiB |

- **每会话 130 条调用时**（上面的测量条件），T03 是 23.7 / 23.7 MiB（#377 那次是 23.7 / 23.3 MiB），超出 20 MiB：64 个 256 条授权的会话约 15 MiB（每个约 0.23 MiB，信封的 JSON 138 KB），调用约 7 MiB，固定部分约 2 MiB。
- **每个窗口都填满的稳态下**（上限每会话 1 024 条），只算运行时就约 94 MiB（进程常驻 97.9 / 96.3 MiB），既超出 T03 的 20 MiB，也超出整个守护进程 50 MiB 的预算。
  其中把窗口从 130 条填到 1 024 条多出 70.1 / 69.8 MiB，即每多一条约 1.28 KB（`CallEntry` 的 `size_of` 是 712 B，序列化约 529 B）。
- **停下之后不降**：会话服务的状态在停下时确已释放（`service_state_freed_before_stopped` 为真，没有别的引用；标记随 T03-17 加入，在本地核对，测量路径不变），
  常驻不降是分配器的保留与碎片，不是泄漏。让 glibc 立即归还内存（`trim_threshold=0`、单个 arena）也不降，而且更高：会话 +11.5 / +11.3 MiB，调用 +11.0 / +11.2 MiB，窗口填满 +94.4 / +91.7 MiB。
- **`older` 的 ID**（#367，不在 main）：测得每个 11.5 / 11.4 B，但这个集合是在服务停下之后建的，重用了服务释放的内存（让 glibc 立即归还的那次测得约 0），所以偏低；
  按 B 树节点的布局估算约 30 B 一个（叶节点放 11 个 16 字节的键，约 200 B，随机插入时平均约七成满）。这次负载每会话不到 1 024 条，`older` 本就为空。
- **整个守护进程**（`daemon_memory`，PSS，对照 50 MiB）：启动后 11.9 / 9.9 MiB，64 个会话后 13.9 / 12.0 MiB，8 320 次调用后 25.8 / 23.8 MiB。
  这次用的是出厂模板的信封（每只 20 条授权），调用全部被拒（测试夹具没有沙箱），窗口也远未填满，所以低估了稳态。
- 段内稀疏索引（§4.4）这次没有量（只量了验链，没有量查询），仍待定。
- **以上结论都来自单次运行**（全量验链取 3 次里最好的一次）：例如 arm64 的 `Sync` 5 290 条/秒来自约 1.5 秒的一次突发，与 5 000 的目标只差 6%。托管机器的磁盘波动很大，单次不足以判定，按 T03-17 的 5 次中位数方法重看。
- `authorize` 的计时直接调会话服务，不含 HTTP 往返；`cpu.stat` 的限流计数这次没有记录，以后的运行应记下。
- **这次没有量的**（列为后续）：冷路径查找（窗口外按 ID 查调用，T03-12 的冷路径之后才有）、各组件的内存上限、§6 设想的 tmpfs 加磁盘两种卷与 hdrhistogram 分布。

**T03-17 第二步（削减）**：[run 49104276719](https://github.com/oratis/Andromeda/actions/runs/49104276719)，2026-12-13，提交 `46147b7a`（#398）；amd64 为 Intel Xeon 6975P-C（Linux 7.0.0-1018-aws），
arm64 为 Neoverse-N2（Linux 7.0.0-1020-azure），glibc 2.39，限制同上。原始报告：[amd64](../evidence/m0-footprint/2026-12-13-hosted-memory-cut-amd64.txt)、[arm64](../evidence/m0-footprint/2026-12-13-hosted-memory-cut-arm64.txt)。
- **第一步问的“每个会话 0.23 MiB 去哪了”**（本地用 dhat 量）：64 个会话的活堆是 6.1 MiB（每个 95 KB），几乎全是授权：`Grant` 数组 51 KB（256 × 200 B，`Budget` 已装箱时），
  签名与密钥 ID 的字符串 37 KB，主机名 5 KB；没有原始 JSON 常驻。常驻（约 12.5 MiB）比活堆多出的一倍是分配器：多个 arena（只开一个 arena 时少约 3 MiB）与碎片。
- **削减**：窗口 1 024 → 32 条，另至多 8 条钉住的，条目装箱（§4.7.2）；`older` 是固定 35.1 KiB 的布隆过滤器（§4.7.2）；
  信封里 `Grant.budget` 装箱（`Option<Box<Budget>>`：大多数授权没有预算，每条省 120 B），`CapabilitySignature.sig` 改为 `SignatureHex`（签名产生的规范形式在内存里存 64 字节，
  代替 128 字节的堆字符串，线上与读回不变，T01），`Grant` 320 → 248 B、每条少一次堆分配（T01 核心类型的变更，经架构评审，附条件，见 #398）；创建会话时信封移进状态，不再多拷一份。

| 阶段（`VmRSS` 的增长，默认分配器） | 第一步 amd64 / arm64 | 第二步 amd64 / arm64 |
|---|---|---|
| 固定部分（规则、写者与日志、空的会话服务） | 2.0 / 2.1 MiB | 2.2 / 2.0 MiB |
| 64 个会话（信封各 256 条授权） | +14.9 / +14.7 MiB | +11.1 / +11.1 MiB |
| 8 320 次调用（每会话 130 条；第二步时每个窗口已满、64 个过滤器都已分配，即稳态） | +6.8 / +6.9 MiB | +1.4 / +1.5 MiB |
| **稳态小计（§4.12 的测量条件）** | 23.7 / 23.7 MiB | **14.8 / 14.6 MiB** |
| 其中 2 个会话再各到 20 032 次调用（`older` 到上限，2 万次以前的调用查得到、陌生 ID 不知道） | — | +0.9 / +0.9 MiB |
| **合计** | 93.8 / 93.5 MiB（窗口填满到 1 024 条） | **15.7 / 15.5 MiB** |
| 全部停下之后 | +0.1 / +0.1 MiB | −0.9 / −1.0 MiB |
| 让 glibc 立即归还内存（`trim_threshold=0`、单个 arena）：会话 / 合计 | +11.5 / +11.3 MiB / — | +7.9 / +7.9 MiB / 13.9 / 13.6 MiB |

- **“到上限”一行的 +0.9 MiB 去哪了（#398 评审）**：本地 arm64 容器（colima，2 CPU，glibc 2.41；设计测量，不是 M0 的数）把这一段拆开，每个会话的调用与查找各记一次（`bound_<n>_calls`、`bound_<n>_lookups`）：
  它来自**第一次冷路径读取**，不随会话、不随调用：第一次读（显式的查找，或接近上限时过滤器误报引起的那次）+1.25–1.29 MiB，之后每个会话再到 20 032 次调用、再查一次只多 0.00–0.05 MiB。
  一次冷路径读取验链并折叠整条日志（解析 256 条授权的信封、折叠的状态），工作集约 1 MiB，分配器留住用过的最高点；让 glibc 立即归还也只少一点（+1.16–1.24 MiB），停下时随服务释放（默认分配器 −1.2 至 −1.8 MiB）。
  它随**同时进行的冷路径读取**增长：4 个会话同时查一次，不设上限时 +3.8 MiB（单个 arena 也 +3.4 MiB），每个读一份。所以冷路径的读改为跨会话同一时刻至多一次（`COLD_READS = 1`，§4.7.2），
  同样 4 个同时查只多 0.05 MiB。64 个会话全部到上限（`ANDROMEDA_BENCH_BOUND_SESSIONS=64`，本地一次）：比稳态多 1 个 1.29、2 个 1.34、4 个 1.39、8 个 1.50、16 个 1.58、32 个 1.64、64 个 1.70 MiB，
  第 2 到第 64 个会话一共 0.40 MiB（每个约 6.5 KiB，越来越少），64 个会话同时查（排队一次一个）再 0.48 MiB。
- **对照目标的算术**（20 MiB 留 15%，即 ≤ 17 MiB；64 个会话，每个都到 `uses = 20000` 的上限）：稳态 14.8 / 14.6 MiB（M0，64 个窗口全满、64 个过滤器都已分配，过滤器大小与调用多少无关），
  第一次冷路径读取 0.9 / 0.9 MiB（M0 的“到上限”一行），另 63 个会话到上限 0.4 MiB 与 64 个同时查 0.5 MiB（本地的增量），钉住的条目按最坏每会话 8 条、每条约 0.6 KB 另 0.3 MiB：
  合计约 **16.9 / 16.7 MiB ≤ 17 MiB**，只余 0.1–0.3 MiB（上一版的 16.0 / 15.8 没有算后两项）。本地这次 64 个会话到上限是 16.6 MiB（基线以上，含同时查），本地的稳态 14.4 MiB。
  这几项有一半是本地的增量，余量又小，所以由 M0 的一次运行确认：`m0-footprint.yml` 派发时 `benchmarks = true`、`memory_bound_sessions = 64`（基准默认 4 个会话）。
- **M0 的确认**（64 个会话都到 `uses = 20000` 的上限，`memory_bound_sessions = 64`，默认分配器，基线以上，amd64 / arm64）：
  - **#398 单独**（[run 49124717067](https://github.com/oratis/Andromeda/actions/runs/49124717067)）：16.9 / 16.4 MiB；加最坏的钉住条目 0.3 MiB，amd64 约 **17.2 MiB，超出 17 MiB**（arm64 约 16.7）。
  - **连同 T03-20**（#406 的调用索引，§4.4.6；[run 49127740932](https://github.com/oratis/Andromeda/actions/runs/49127740932)，提交 `f633be5b`）：**16.2 / 15.7 MiB**；第一个到上限的会话的冷路径读取只再加 0.09 / 0.23 MiB（#398 单独时 1.25 / 1.29），
    索引去掉了一次冷路径读取留住的工作集；加最坏的钉住条目约 **16.5 / 16.0 MiB ≤ 17 MiB**，两个架构都达标。
  - 同一次运行让 glibc 立即归还内存（trim 参数）是 13.98 / 13.26 MiB，只作记录，结论按默认分配器。
  - **所以 §4.12 的内存目标按 #398 与 #406 一起算**：两者配对合并，#406 紧随 #398（协调方的配对规则）；#398 单独合并时 amd64 的最坏情况超出约 0.2 MiB。
  - **不经 `COLD_READS` 的整条读**（#441 评审）：`ready()` 重载开着的会话日志时，检查点放不下就从头重放，写者失败后从头重读，都不取冷路径许可。两者都罕见，重建的是会话的活状态（稳态一行已计入），不是查找留下的工作集，所以不改上面的结论。
- **发布项 18 之后**（调用索引，§4.4.6）：查找只读点名该调用的块与尾部，不再折叠整条日志。M0（[run 49111430020](https://github.com/oratis/Andromeda/actions/runs/49111430020)，默认分配器，在 `COLD_READS` 之前）：
  稳态 14.8 / 14.6 MiB 不变；“到上限”一行（2 个会话各到 20 032 次调用、各查一次）只再加 +0.3 / +0.3 MiB（此前 +0.9），合计 **15.2 / 15.0 MiB**。调用索引每个封口块 128 B，2 万条约 19 块，每会话约 2.6 KB，64 个会话都到 2 万条约 0.17 MiB。
  64 个会话都到上限的结果见上一条（[run 49127740932](https://github.com/oratis/Andromeda/actions/runs/49127740932)）：16.2 / 15.7 MiB，最坏约 16.5 / 16.0 MiB ≤ 17 MiB；它取代了此前按整条扫描下的本地增量估算的 16.5 / 16.3 MiB。
  本地 arm64 容器（colima，2 CPU，glibc 2.41）对发布项 18 的设计测量是 14.5 / 15.4 MiB（稳态 / 合计），与 M0 相差不到 0.3 MiB。
- **加上整条读**（#406 评审后续）：基准在到上限的会话之后另有两个阶段，`whole_log_newest`（一个 20 032 次调用的会话上 `GET ?calls=200` 超出窗口，`find_newest` 读并折叠整条日志，答案丢掉后再记）与 `closed_cold_lookup`
  （它的兄弟会话关闭后查它的第一个调用：关闭的会话的冷路径，整条折叠再查找），所以内存的结论覆盖真正的最坏情形。整条读与索引查找各有一个许可（`COLD_READS`、`INDEX_READS`，§4.7.2），同一时刻至多各一次。
  本地 arm64 容器（colima，2 CPU，glibc 2.41，默认分配器；设计测量，不是 M0 的数），基线以上：
  - 改之前（只有冷路径许可的改动）：4 个会话到上限，`whole_log_newest` +1.00 MiB，`closed_cold_lookup` +1.22 MiB，最后 17.93 MiB；
  - 改之后（整条读只留答案要的、按行读不建 JSON 树、会话行直接读）：稳态 14.78 → 13.65 MiB（链的检查不再建树，启动恢复与写入也省）；4 个会话到上限，`whole_log_newest` +0.20、`closed_cold_lookup` +0.13 MiB，最后 14.88 MiB；
    **64 个会话都到上限**：一起查之后 15.21 MiB，整条读 +0.12、关闭 +0.20、关闭的会话的冷路径查找 +0.17，最后 **15.71 MiB**，加上最坏的钉住条目 0.3 约 16.0 MiB ≤ 17 MiB；
  - 同一份代码让 glibc 立即归还内存（单 arena、`trim_threshold=0`）：整条读的几个阶段各不超过 0.02 MiB。
  **M0**（[run 49153708857](https://github.com/oratis/Andromeda/actions/runs/49153708857)，默认分配器，64 个会话都到上限）基线以上：一起查之后 15.85 / 15.10 MiB，`whole_log_newest` +0.16 / +0.16、关闭 +0.13 / +0.16、`closed_cold_lookup` +0.13 / +0.13，
  最高 **16.27 / 15.55 MiB**（在 `closed_cold_lookup`），加上最坏的钉住条目 0.3 约 **16.6 / 15.9 MiB ≤ 17 MiB**，两个架构都达标（发布项 13）；同一次运行 trim 参数下 14.49 / 13.82 MiB，只作记录。
- **停下之后**：基准断言会话服务的状态在停下时已释放（`service_state_freed_before_stopped`，否则失败），常驻不降的部分是分配器的保留，不是泄漏。
- **查找的时间**：2 万次以前的调用一次 0.29 / 0.34 s（验链加折叠整条日志），超出 §4.11 的 ≤ 50 ms / 2 万条；发布项 18 的调用索引之后 M0 4.6–4.8 / 3.7 ms（[run 49111430020](https://github.com/oratis/Andromeda/actions/runs/49111430020)，§4.11 的现状）；
  关闭的会话仍整条扫描（§4.7.2）：M0 一次 0.46 / 0.37 s（[run 49153708857](https://github.com/oratis/Andromeda/actions/runs/49153708857)）；
  过滤器说没有的 ID 一次结果上报 0.03–0.24 ms；10 万个从未发过的 ID 误报 91–110 个（0.09%–0.11%）。
- **整个守护进程**（`daemon_memory`，PSS，对照 50 MiB）：启动后 11.8 / 10.1 MiB，64 个会话后 13.6 / 11.8 MiB，8 320 次调用后 17.3 / 15.6 MiB（第一步 25.8 / 23.8 MiB）。
- **同次运行的其余各项**（`runtime.rs`，对照上表 run 49086965654）：T03-13 的常驻内存一行 14.7 / 14.4 MiB（上表 23.7 / 23.3）；`Sync` 的 `authorize` p99 0.51 / 1.01 ms；
  启动恢复 0.37 / 0.45 s；验链 94 / 82 MB/s。写者吞吐与 `Batched` 的尾部见下一段。

**写者目标的判法（协调方 2026-12-13，目标不变；2026-12-14 起按机型，T03-18）**：T03 的写者目标（`Sync` 写者吞吐 ≥ 5 000 条/秒、`Batched` 的 `authorize` p99 ≤ 5 ms）**按机型**判：
- 每个作业记下机型：`run-bench.sh` 打出 CPU 型号、块设备与磁盘型号、VM 规格的 `ENV` 行，以及一行 `MACHINE {json}`（`cpu`、`dev`、`disk`、`model`、`vm`）。机型按（CPU，卷）分。
- 每个机型取它那些运行的中位数；**每个至少有 3 次运行的机型都达标**，目标才算达到。见到的机型不足 3 次的再派发（`m0-footprint.yml` 的 `repeats`，一次派发每个架构各跑 1、3 或 5 次，产物 `m0-bench-<arch>-<n>`），否则报“不足：n 次”。判定旁边附按机型的表。
- **arm64 同样按机型**：Neoverse-N2 的盘可以慢到让旧代码不达标，“硬件一致”不再是只取总中位数的理由。
- **同一窗口的基线也按同样的机型拆开**，按机型比较：两边抽到的机型不同（一边有、另一边没有的机型），按总数比会被读成回归或改进。
- 仍记下分布：最小、最大，以及每次的 `fdatasync` p99.9。托管的 amd64 是一组 `fdatasync` 延迟差到 4 倍的机型，同样的代码按抽到的机型在 2 600–9 700 条/秒之间（T03-18 的调查，2026-12-13）；
  只取一个架构 5 次的总中位数，同一代码在同一窗口里得过 4 532 与 9 239。以下的运行是按旧判法（每个架构 5 次的总中位数）记下的。
单次未达标而同窗口的基线也未达标，是 runner 的波动，不是回归。原因：托管 runner 共用宿主，两项都排在写者线程的 `fdatasync` 后面（§4.11），而 `fdatasync` p99.9 在几次运行之间从 1.5 ms 摆到 33 ms（arm64）。
2026-12-13 的几次（amd64 / arm64；`Sync` 为写者吞吐，`Batched` 为 `authorize` p99）：

| 运行 | 分支 | runner（amd64 / arm64） | `Sync` 条/秒 | `Batched` p99 | `fdatasync` p99.9 |
|---|---|---|---|---|---|
| [49086965654](https://github.com/oratis/Andromeda/actions/runs/49086965654) | T03-13（上表） | Xeon 6975P-C / Neoverse-N2 | 9 080 / 5 290 | 1.55 / 3.05 ms | 0.85 / 1.7 ms |
| [49104276719](https://github.com/oratis/Andromeda/actions/runs/49104276719) | #398 | Xeon 6975P-C / Neoverse-N2 | 9 066 / 4 028 | 1.56 / 4.61 ms | 0.38 / 33.0 ms |
| [49106736662](https://github.com/oratis/Andromeda/actions/runs/49106736662) | #398（重跑） | EPYC 9V45 / Neoverse-N2 | 4 577 / 2 585 | 3.46 / 8.40 ms | 0.67 / 1.51 ms |
| [49107344629](https://github.com/oratis/Andromeda/actions/runs/49107344629) | 基线 `v0.2/T03-13-bench`（#377，不含 #398），同窗口 | — | 4 853 / 2 519 | 2.74 / 6.39 ms | 5.7 / 1.5 ms |
| [49107347369](https://github.com/oratis/Andromeda/actions/runs/49107347369) | #398，同窗口 | — | 9 332 / 2 711 | 1.53 / 5.48 ms | 0.5 / 27.8 ms |

结论，问题在此了结：#398 不改写者（`writer.rs`、`chain.rs`、`benches/runtime.rs` 与 `benches/support` 自 #367 起的差异为空，这个基准只经审计写者写 `AuditEvent`）；
同一窗口里没有 #398 的基线同样下滑，那一次 arm64 上连基线也低于 `Sync` ≥ 5 000 与 `Batched` p99 ≤ 5 ms，早先的达标是磁盘好的那几次。
专用或自托管 runner 是一个选项，要用户自己搭，不是 v0.2.0 的依赖（T17 §4.5）。

**按判法的 5 次运行（同窗口）**：基线 [run 49110563051](https://github.com/oratis/Andromeda/actions/runs/49110563051)（#377 的基准加上 `repeats` 那一个提交，临时分支 `tmp/T03-bench-baseline-repeats`，
分支随后删除，运行的链接仍然有效），#398 [run 49110565156](https://github.com/oratis/Andromeda/actions/runs/49110565156)；另有 #398 的第一次 5 次运行 [run 49109850059](https://github.com/oratis/Andromeda/actions/runs/49109850059)。
中位数（括号里为最小–最大），amd64 / arm64：

| 项 | 基线 | #398 |
|---|---|---|
| `Sync` 写者吞吐，条/秒 | 4 341（2 646–9 785）/ 5 170（4 810–5 379） | 4 145（2 681–9 191）/ 5 122（4 567–5 518） |
| `Batched` 的 `authorize` p99 | 3.24 / 3.53 ms | 3.61 / 3.62 ms |
| `Sync` 的 `authorize` p99 | 1.07 / 1.04 ms | 1.13 / 1.04 ms |
| `fdatasync` p99.9 | 1.08 / 1.24 ms | 1.02 / 1.11 ms |

- **按中位数，#398 与基线一致，没有回归**（协调方 2026-12-13 定论）。
- **托管 amd64 上 `Sync` ≥ 5 000 条/秒在中位数上未达标，基线也一样**（4 341 / 4 145 条/秒，分布 2 646–9 785）；arm64 达标。慢的几次多数 `fdatasync` p99.9 并不高，所以这不只是磁盘的尾部。
  `Batched` p99 ≤ 5 ms 两个架构都达标。提高托管 amd64 上的 `Sync` 吞吐记为 §7 的 T03-18。
- **`Sync` 的判定**：协调方 2026-12-13：不阻塞 v0.2.0；托管 amd64 的中位数未达标与 #398 无关（同窗口基线同样未达标），另开 T03 工作项放到 v0.2.x，须保持 §4.11 的持久性保证。
  2026-12-14：调查找到原因在写者之上（`after_append` 让并发写入排队，见 §7 的 T03-18），协调方把它定为发布项 38、进 v0.2.0。

**发布项 38 的复测（按机型的判法，2026-12-14，同一窗口）**：本分支（提交 `95e9757d`）[run 49225373877](https://github.com/oratis/Andromeda/actions/runs/49225373877)、
[run 49225376946](https://github.com/oratis/Andromeda/actions/runs/49225376946)；基线 main `1d9e5987` [run 49225379671](https://github.com/oratis/Andromeda/actions/runs/49225379671)、
[run 49225383201](https://github.com/oratis/Andromeda/actions/runs/49225383201)；每次 `repeats = 5`，共 40 个作业。机型按（CPU，卷）分，本分支取 `MACHINE` 行，基线（main 还没有这一行）取 `ENV` 的 `cpu` 与 `volume`。
`Sync` 为写者吞吐（16 个并发提交方），中位数（括号里为最小），条/秒：

| 机型（架构 · CPU · 卷） | 本分支 n | 本分支 `Sync` | 基线 n | 基线 `Sync` | `fdatasync` p50（本分支 / 基线） |
|---|---|---|---|---|---|
| amd64 · Intel Xeon 6975P-C · /dev/mapper/cow-root | 6 | **61 799**（50 718） | 5 | 9 154（8 675） | 170 / 151 µs |
| amd64 · AMD EPYC 7763 · /dev/sda1 | 2 | 33 056（32 991） | 2 | 4 343（4 070） | 284 / 241 µs |
| amd64 · AMD EPYC 9V74 · /dev/nvme0n1p1 | 1 | 28 589 | 0 | — | 189 µs / — |
| amd64 · Intel Xeon Platinum 8370C · /dev/sda1 | 1 | 45 629 | 0 | — | 183 µs / — |
| amd64 · AMD EPYC 9V45 · /dev/nvme0n1p1 | 0 | — | 2 | 4 560（4 531） | — / 251 µs |
| amd64 · Intel Xeon Platinum 8573C · /dev/sda1 | 0 | — | 1 | 3 049 | — / 345 µs |
| arm64 · Neoverse-N2 · /dev/sda1 | 9 | **34 628**（22 319） | 9 | 4 574（2 199） | 260 / 237 µs |
| arm64 · Neoverse-V3 · /dev/nvme0n1p1 | 1 | 45 814 | 0 | — | 211 µs / — |
| arm64 · Neoverse-V3 · /dev/nvme1n1p1 | 0 | — | 1 | 5 228 | — / 205 µs |

- **判定：两个架构都达标。** 本分支至少有 3 次运行的机型是 Xeon 6975P-C（6 次，61 799）与 Neoverse-N2（9 次，34 628），都 ≥ 5 000；
  其余机型只有 1–2 次，按判法是“不足：n 次”，但本分支 20 个作业里最慢的一个也有 22 319 条/秒（Neoverse-N2），是目标的 4.5 倍，所以没有再派发。
- **同窗口的基线按同样的机型拆开**：Xeon 6975P-C 9 154（达标），Neoverse-N2 4 574（9 次，未达标）。同一机型上本分支是基线的 6.8 倍（6975P-C）、7.6 倍（EPYC 7763、Neoverse-N2），
  而两边的 `fdatasync` p50 相近：提高来自代码，不是抽到的盘。
- 每次 `fdatasync` 的条数这个基准不报（T03-18 的探针报过：旧代码在所有托管机型上 1.00–1.01）；`concurrent_sync_appends_share_fsyncs` 在写者被扣住时断言 16 条一次同步、不问写者链尾。
- 按旧判法（每个架构的总中位数）只作参照：本分支 51 370 / 35 036，基线 6 645 / 4 591（amd64 / arm64）。

**每 1000 次工具调用的磁盘增长（估算）**。单条大小是按本文记录格式构造的样例的紧凑 JSON 长度（含换行；ID、哈希取完整长度，摘要取典型长度）：
会话 `call` 649 B（文件类）/ 843 B（执行类）、`outcome` 600 B（一条证据）；审计 `call.authorized` 627 B、`call.outcome` 446 B、`exec.started` 493 B、`exec.finished` 约 500 B、`model.request` 445 B；
账本模型 `reserve` 437 B + `settle` 266 B，执行 `reserve` 405 B + `settle` 254 B。假设：一半调用是执行类、每次工具调用伴随一次模型请求、每次调用都有结果上报。

| 文件 | 每次调用 | 每 1000 次 |
|---|---|---|
| 会话日志 | (649 + 843)/2 + 600 ≈ 1 346 B | ≈ 1.35 MB |
| 审计 | 627 + 446 + (493 + 500)/2 + 445 ≈ 2 015 B | ≈ 2.0 MB |
| 用量账本 | 437 + 266 + (405 + 254)/2 ≈ 1 033 B | ≈ 1.0 MB |
| **合计** | ≈ 4.4 KB | **≈ 4.4 MB**（检查点是覆盖写，不累计） |

按每天 1 万次调用（假设）：审计每天约 20 MB，约 53 天触及 1 GiB 上限；会话日志在 7 天保留期内约 100 MB；原始账本 14 天约 145 MB。
6 GB 磁盘的部署应调小 `audit.retain_max_bytes`（§5）。

### 4.13 安全考量

- **落盘前清洗来自 harness 的文本**（`reference`、`error`、证据摘要；`client_ref` 等必须原样存下的输入见下文，命中即拒绝）：去掉控制字符、截断到上限，并用 T05 提供的已存密钥值匹配器把命中替换为 `[REDACTED:<密钥名>]`。
  这是 G-D2（假 key 不得出现在会话与审计中）的纵深防线；主防线仍是 LISA 拿不到 key。
  **现状（T04-5）**：会话服务的端口 `Ports.secrets: Arc<dyn SecretScan>`（`secrets_in(text) -> 名称`，`NoSecrets` 为空实现），对应 T05 `SecretStore::scan`
  （字面、base64、十六进制，8 字节以上的值）。去掉控制字符后有命中时**整段**换成 `[REDACTED:<名,…>]`（超过 64 字符时为 `[REDACTED]`，因而不超过任何字段的上限），
  不做局部替换：编码后的值的边界不可靠，宁可丢掉整段。覆盖污点 `reference`、调用的 `summary`（只进确认请求）与内核从动作渲染的摘要（`call.authorized` 审计）、结果的 `error` 与证据的每段文本、关闭的 `message`。
  测试 `stored_secrets_never_reach_the_logs_or_the_audit` 走遍卷上的每个文件断言值不出现。
  **必须原样存下的输入不做替换而是拒绝**（评审 #218）：调用的动作（`program`、`args`、`env` 的值……整条存进调用记录）与 `tool`、`client_ref`（查找用的键）、
  来源里的名称（任务的 `external_ref`、通道名）、结果的 `exec`（执行的 ID）——其中出现已存密钥时请求以 400 拒绝，什么都不写，错误只点名密钥、不含值。
  替换会改掉记录里“请求的是什么”或弄坏查找键；拒绝之后由 LISA 改用按引用传密钥。测试 `stored_secrets_in_actions_and_identifiers_are_refused`
  逐项试过并走遍卷上的文件。
  **局限**：整段替换只认得 T05 扫描器认得的写法，密钥被拆进两个字段或做了 URL 编码时发现不了（T05 扫描器的局限）。v1 `/v1/tasks` 已存的任务记录（计划里的动作与 `env`）
  不在本项范围内，既不脱敏也不迁移。**生产中已生效**（T04-4 第二部分）：`andromedad` 把 `SecretStore::scan` 的适配器 `StoredSecrets`
  （[`kernel.rs`](../../../crates/andromeda-daemon/src/kernel.rs)）交给会话服务，扫的是 `/v2/secrets` 端点写的同一个实时密钥库，另加内核放在库外的密钥值（`lisa_web_token`，T05 §9 第 8 条，同样的写法）；`NoSecrets` 只用于测试。
  andromeda-daemon 的测试 `the_session_service_scans_with_the_stored_secrets` 锁定这一点（评审 #273）：经端点存下的密钥出现在 `client_ref` 里时创建以 400 拒绝、什么都不写，
  下次启动照旧；生产退回 `NoSecrets` 时它失败。
- 每条记录一行：serde_json 会转义换行，测试断言序列化结果不含裸 `\n`，杜绝日志注入伪造记录。
- 哈希链不防 root 与 `andromeda` 账户；导出带 `anchor_prev` 与末行 sha256，可在机外存档比对（v0.2 不做远程锚定）。
- 其余已在正文：输入上界（§4.8）、验签前查条数（§4.3.4）、文件权限（§4.2）、默认拒绝的脱敏（§4.4.4）、重签不放宽（§4.9.3）、未放行调用的结果照样留证（§4.8）。

### 4.14 平台差异

| 平台 | 差异 |
|---|---|
| Linux | `sync_data` 即 `fdatasync`；目录 fsync 照做 |
| FreeBSD | 同 Linux（有 `fdatasync`）；路径前缀见 T15 |
| macOS（仅开发） | `fsync` 不刷盘缓存（不用 `F_FULLFSYNC`），崩溃测试结论不代表生产 |
| Android | 应用私有目录；单 UID 下 harness 与内核同 UID，`kernel/` 的权限隔离不成立，只剩哈希链发现篡改，姿态报告为降级（T16） |

## 5. 配置项

全部在部署配置（Ring 0，T04 §4.2）的新段落里，对话无法修改；缩短审计保留属于放宽，不应出现在任何代际里。

| 段 | 键 = 默认 |
|---|---|
| `[storage]` | `group_commit_max_delay_ms = 10`（`Batched` 最长未落盘时间）、`group_commit_max_records = 64`、`writer_queue = 1024` |
| `[sessions]` | `checkpoint_every_records = 1000`、`cache_bytes = 16777216`、`idle_evict_seconds = 600`、`retain_closed_days = 7`、`retain_closed_max_bytes = 536870912`、`call_approval_ttl_seconds = 900`（F04 定稿后以其为准）、`subagent_idle_close_seconds = 900`（0 为不按闲置关闭） |
| `[audit]` | `segment_max_bytes = 67108864`、`segment_max_age_hours = 24`、`head_every_records = 10000`、`retain_days = 90`、`retain_max_bytes = 1073741824`、`on_broken_chain = "refuse"`（或 `"quarantine"`）、`query_scan_max_records = 50000` |
| `[usage]` | `raw_retain_days = 14`（≥ 2）、`aggregate_retain_days = 400`（≥ `raw_retain_days`）、`egress_reserve_chunk_bytes = 1048576` |

其中 `checkpoint_every_records`、`cache_bytes` 与 `egress_reserve_chunk_bytes` 目前只校验、没有代码读它们；改成非默认值时启动与 `--check` 都会提示（T04 §4.2 现状）。

## 6. 测试计划

| 类别 | 内容 |
|---|---|
| Golden | §4.8 每个端点的请求与响应 DTO 各一份手写完整 JSON（含 viewer 脱敏视图、导出首末行）；会话日志六种记录、账本两种记录、检查点、`head.json`；沿用 `wire.rs` 的做法，改 wire 必须同时改文档 |
| 拒绝未知字段 | 每个请求 DTO、每个 `rec` 变体 |
| 崩溃注入（kill） | `fault-injection` 特性下的注入点，子进程在点上 `abort()`，父进程重启并检查不变量。注入点：W1 审计行写后会话行写前；W2 两行写后 fdatasync 前；W3 审计已 fdatasync、会话未；W4 全部落盘、应答前；C1 检查点临时文件写后 rename 前；C2 rename 后目录 fsync 前；S1 `closed` 写后 rename 到 `closed/` 前；A1 轮转：旧段已 sync、新段未建；A2 新段已建、首条未写；H1 写入使 `head.json` 到期、已应答，`head.json` 未存；H2 `head.json` 已存、到期的轮转未开始；R1 写入使分段到期轮转、已应答，轮转未开始；R2 轮转已完成、审计日志自己的状态未更新（H1–R2 为 T03-18 所加）；P1 锚点已写、分段未删；U1 `reserve` 写后未 sync；U2 `settle` 前；G1 重签记录写前；M1–M4 迁移的 prepare 中、commit 中、`VERSION` 写前、写后补审计前 |
| 崩溃注入（断电近似） | 对有效文件在最后 N 条记录的每个字节偏移截断、末尾追加 NUL、翻转一个字节，恢复结果必须是某个前缀或被判为中段断裂，且不 panic |
| 恢复后的不变量 | I1 收到 `Sync` 应答的判定在两份日志里都在；I2 审计链从锚点验到链尾；I3 每条会话记录的 `audit_seq` 在审计中存在且 `call` 一致；I4 会话用量 ≥ 已应答 `Sync` 判定的计费之和；I5 账本总量 ≥ 已完成请求的实际用量；I6 `kernel/` 下无宽于 0600/0700 的项；I7 `VERSION` 为旧值或新值且卷在该版本下可读 |
| 属性测试 | P1 任意操作序列后 `fold(日志) == 内存状态`；P2 任意截断都恢复为前缀；P3 改动任一非尾部记录的任一字节必被发现；P4 viewer 视图对任意 `data` 只含白名单键且 `summary` 为空；P5 同一 `CallRequest` 重放得到相同 `Decision`、只计费一次；P6 随机的预留、结算、崩溃序列下恢复总量 ≥ 真实用量；P7 重签前后按授权的用量与已确认集合不丢失、到期时间不延后 |
| 并发 | 同一会话 8 个并发请求压 `uses = N` 的信封：恰好 N 次放行；64 个会话并发压测下序号无空洞、无重复；写者失败态下所有写请求失败且 GET 正常 |
| 对抗 | 同一 `call` 放行后换动作重放 → 409；子代理会话读网页后父会话带污点；未放行调用的结果被记录且 `authorized = false`；harness 查询别人的会话 → 403；`summary` 内嵌换行无法伪造记录；已存密钥值出现在 `reference` 中被替换 |
| 兼容 | v0.1 的全部 runtime 与 taskd 测试原样通过；在 `kernel/tasks/` 新建的文件为 0600 |
| 基准 | `criterion`：`authorize` 两种持久性等级在 tmpfs 与真实磁盘上；集成基准用 hdrhistogram 记 p50/p99/p999；`fdatasync` 分布；结果写回 §4.12 |

**现状（T03-12 第二部分）**：故障注入走 `andromeda-runtime` 的 `fault-injection` 特性，默认关闭：写者的 `Faults` 与 `Writer::faults()`、`ChainedLog` 的部分写入与同步失败钩子、
卷的 `Faults`/`Options`/`ensure_volume_with`/`restore_backup_with`，以及 [`fault.rs`](../../../crates/andromeda-runtime/src/fault.rs) 的命名崩溃点，生产构建一个都不编译（`crash_point!` 连条件一起展开为空）。
本 crate 以开启该特性的 dev-dependency 依赖自身，andromeda-daemon 与 andromeda-cli 的测试同样以 dev-dependency 开启（CLI 的 `tests/rescue.rs` 用卷的这些钩子），所以 CI 的 `cargo test --workspace` 与 `cargo clippy --all-targets` 照常编译并运行这些测试；
CI 另对不带该特性的库跑一遍 `cargo clippy -p andromeda-runtime --lib -- -D warnings`，生产构建的那份也得过 lint。
[`tests/crash.rs`](../../../crates/andromeda-runtime/tests/crash.rs) 对“崩溃注入（kill）”一行的每个点各有测试：W1–W4、C1、C2、S1、A1、A2、P1、U1、U2、G1 按本表做法由子进程（测试二进制自身，只跑 `child_process`）
建卷、跑一段工作负载（根会话与子代理各有 `Batched` 放行与 `Sync` 询问，根会话另有一次计费的 `Sync` 放行（列表内主机的 L3 请求，让 I4 的计费一半有东西可查），污点上传、一次预留并结算的模型请求）、`fault::arm` 后在点上 `abort()`，父进程确认它死于 SIGABRT 且停在该点，
再在留下的文件上按 `andromedad` 的启动第 4、6 步重启：崩溃后的第一个内核就检查 I1–I7（W1、W2–W4、G1 先在它上面做各自的断言），停下再干净地重启、判定一次调用并再查一遍；U1 是账本 `reserve` 事务里的 W2。
崩溃点名的对应是对 `CrashPoint` 的穷尽匹配（没有 `_`），新增的点不给名字就编译不过。M1–M4 用卷自己的崩溃点（原地停下、不做任何收尾），
在进程内跑：先以模式 1 使用卷，再由带 1 → 2 迁移的版本启动并停在 prepare 中（暂存后、写首份清单时）、commit 的每次改名前、`VERSION` 写前、`VERSION` 写后与启动补审计 `volume.migrated` 之前，
断言 `VERSION` 为 1 或 2，同一版本再启动完成迁移、I1–I7 成立、迁移的文件可读且 `volume.migrated` 恰好一条。I1–I7 写成可复用的检查
[`tests/support/invariants.rs`](../../../crates/andromeda-runtime/tests/support/invariants.rs)（`check`、`violations`，第三部分的属性测试沿用），工作负载在崩溃前记下的 `Expect`（已应答的 `Sync` 判定、已知实际用量的请求、`VERSION` 可取的值）由子进程写进文件：
I1 两份日志都有该判定（审计里被保留期删掉的除外），I2 `verify_all`，I3 每条会话记录的 `audit_seq` 指向种类、会话与 `call` 都相符的审计记录（锚点以前的除外；只有 `executed` 没有自己的审计记录，`audit_seq` 为 0，其他记录为 0 即违反，
`i3_catches_a_record_that_names_no_audit_record` 把一条记录改成 0 后重启，I3 报出），I4 会话用量覆盖已应答 `Sync` 判定的会话计费且 `calls_total` 不少于其条数，
I5 账本按日总量与按会话用量（减去为子代理持有的划拨）覆盖已完成请求的实际用量，I6 `kernel/` 下无宽于 0600/0700 的项，I7 `VERSION` 为允许值。各点另有自己的断言：W1 只留审计行，W2–W4 写下的判定两边都在，
C1 临时文件被清掉、C2 后状态与日志一致，S1 关闭被完成（目录移到 `closed/`、划拨归还），A1/A2 链在旧段或空的新段上继续，P1 锚点覆盖的段被删掉，U1/U2 未结算的预留按整个上界计入，G1 重启后仍是旧信封、下一次调用重签且用量不变。
新增的注入点：W1–W4（写者）、C1/C2（`write_checkpoint`）、S1（`close_one` 移目录前）、A1/A2（写者 `replace`）、P1（`prune` 写锚点后）、U2（`settle_id` 写结算前）、G1（`resign` 写记录前），以及卷的 `crash_before_version`（M3）。
T03-18 加了 H1、H2、R1、R2（审计日志按阈值存 `head.json` 与轮转的前后，A1/A2 在轮转之中）：`h1_h2_r1_r2_a_head_save_or_rotation_cut_short_loses_nothing` 让每次审计写入都越过两个阈值（分段 1 字节、`head_every_records = 1`），
在越过阈值的那次写入应答之后杀掉；重启后 I1–I7 成立、那条已应答的记录恰好一条、跨段验链通过，之后的写入照常轮转。
**限制**：以 `abort()` 杀进程看不到同步的先后：未同步的写入仍在内核的页缓存里，杀掉的进程在 W2、W3、W4 留下的文件逐字节相同，
三个点只证明“写下的都不丢”，分不出哪份日志已落盘；要分开它们得模拟断电（把每个日志截回写者最后同步的头部）：W2 上有了（`fault::arm_power_loss`，见下面第三部分的 U3），W3、W4 没有。
“崩溃注入（断电近似）”一行在 `ChainedLog` 层由 T03-3 的截断、补零与翻转测试覆盖，第三部分的 P2、P3 再以随机记录与卷上的日志覆盖。内存窗口（最近 32 次）以前的调用的冷路径扫盘见 §4.7.2。

**现状（T03-12 第三部分）**：属性测试 P1–P7 在 [`tests/properties.rs`](../../../crates/andromeda-runtime/tests/properties.rs)，用 `proptest`（dev-dependency）。每条性质默认 48–256 个用例、固定种子、不写失败文件，
所以 CI 的 `cargo test --workspace --locked` 照常运行且失败原样重现；`PROPTEST_CASES=<n> PROPTEST_RNG_SEED=<n>` 跑更多、别的用例。P1 与 P2、P3 的卷级测试共用一个随机操作序列：
建根会话（可为 `ask_mutating`）与子代理，放行、询问、拒绝的调用，重放，批准后重发，结果，污点，预留并结算的模型请求，关闭，过几分钟（或 13 小时）后 `maintain`，新代际，姿态变化，重启。
- **P1** `p1_the_fold_of_every_log_is_the_state_in_memory`（根会话可挂在两个 Web 对话之一的 `client_ref` 下：引用被占时拒绝，否则成为该引用下最后关闭的会话的继任，带它的污点）：每一步之后，每个会话日志从创世的折叠等于服务持有的状态（内存里的；被逐出或重启后未载入的取载入结果，即检查点加其后的记录；关闭的取 `load_closed`），
  折叠与逐条读记录的结果一致（seq、信封、调用数与计费、每个调用的最后判定与其后有无结果、污点来源、关闭原因、确认键及重签保留的键），每个应答都在日志里（放行与询问的判定、污点及其传到的祖先、关闭及级联、记下的结果）。
  内存状态由 `fault-injection` 下的测试钩子 `SessionService::state_in_memory` 读出（不载入、不写）。
- **P2** `p2_a_chained_log_cut_anywhere_reopens_to_its_prefix`：随机记录的 `ChainedLog` 在任一字节截断，其后可有补零或半条正在写的记录，打开后恰为截断点之前的完整记录、文件截到那里、能继续追加；
  `p2_a_session_log_cut_anywhere_restarts_to_a_prefix`：随机操作后把一个打开会话的日志在任一字节截断（有子代理的不截进 `opened`：建子会话之前它已同步），重启后状态等于该前缀的折叠，
  再判定一次调用并重启，前缀不变、日志可读，I2、I3、I6、I7 成立。审计在 `head.json` 记下的序号以下被截断时按 §4.4.3 判为断裂（已同步的记录不见了），不在本性质内；审计与账本未同步的尾部由 `ChainedLog` 层覆盖，账本另见 P6。
- **P3** `p3_a_changed_byte_in_a_chained_log_is_detected`：改动任一非尾部记录（含其换行）的任一字节，改为任意值，或把一位十六进制数字换成另一位（ID、摘要、数字仍可读，只有链能发现），
  `verify` 与 `open` 都报中段断裂、文件不被修复；`p3_a_changed_byte_in_a_kernel_log_is_detected`：随机操作后先重启一次（每个打开会话在链头留下检查点），再改审计分段（`verify_all` 报错）、
  账本（`open_ledger` 报错）、打开会话的日志（重启时判为损坏）或关闭会话的日志（重启时只从关闭时的检查点验链，读取时从创世验链、发现断裂即搁置，两种情形下每次读取都是 `Corrupt`，§4.9.1）。
- **P4** `p4_a_viewer_sees_only_whitelisted_keys_and_no_summary`：`EVENT_KINDS` 中任一事件、任意 `data`（白名单键、与之相近的键、viewer 不可见的键、嵌套与非对象）经 `GET /v2/audit` 给 viewer：
  `summary` 为 `null`、无 `prev`、`redacted: true`、只有记录本身的字段；`data` 只含 §4.4.4 白名单的键（测试按本文的表另写一份，不取被测代码的）且值不变，白名单内的键也不被藏掉。
- **P5** `p5_a_replayed_call_gets_its_decision_and_is_charged_once`：一个会话上随机的调用在批准、逐出、重启、新代际之间重发：已放行的拿回原判定，审计与账本的链头、会话日志与状态都不动；
  其余重新判定，只有此刻放行才计费，且恰为其 `call` 记录的计费；最后每个调用至多一条放行记录，会话用量等于这些记录的计费之和。
  **限制**：每个用例至多 20 步，重放是一次一个地顺序发出，没有并发的重放（同一调用同时发两次由会话锁串行，本性质不覆盖）。
- **P6** `p6_recovered_usage_covers_what_was_used`：两个会话上随机的预留（上界与真实用量，真实用量为上界的 0–150%，超过 100% 即超出预留）、结算与崩溃（不结算、不 flush；一部分再丢掉账本最后一次同步之后的任意一段，近似断电；
  每次预留与每次超出预留的结算都同步，所以截断不越过它们），每次重启后 I5 成立（账本按会话、按日覆盖真实用量），没有留下未结算的预留，计入的不超过每个请求的上界（超出的按真实用量）之和。
  超出上界却在崩溃前没结算的请求只能按上界计入（账本从没得知更多，即 U2），P6 对它只要求上界。
- **P7** `p7_a_reissue_keeps_usage_and_confirmations_and_never_extends`：personal 姿态的会话与子代理确认并计费授权（出网授权的每会话一次确认、写文件的模式确认），其间新代际与姿态变化触发重签。
  跨任一操作，授权的用量（会话里与账本里）不减；重签保留旧信封里每条未过期授权的 ID、授权来源的确认键、同一代际内的规则键与跨代际的模式键，模式不放宽，到期时间不延后；没有重签时确认只增不减；
  重签失败（会话以 `resign_failed` 关闭）不再被跳过，而是判为失败。**限制**：每次重签用的是同一套规则，姿态只在 personal 之内变（CPU 上限），没有触发 `approval_grants` 重签，
  所以 P7 生成的重签从不放宽什么，“不放宽”一半只在不放宽的输入上成立；放宽的规则变化、跨种类的姿态变化与按会话批准的重签由 T02 与 `session_service.rs` 的定向测试覆盖。
- **变异检查**（改坏代码、见到最小反例、从备份恢复）：折叠跳过 `tainted`（P1）；检查点丢掉 `grant_usage`（P1）；撕裂的尾部不截掉（两条 P2）；启动恢复把尾部撕裂的会话当作不存在（P2 卷级）；
  扫描不查 `prev`（两条 P3）；启动时打开会话的日志只从检查点验链（P3 卷级）；`load_closed` 不验链（P3 卷级）；viewer 白名单按前缀匹配（P4）；已放行的重放重新判定（P5）；
  恢复按 0 结算遗留的预留（P6）；重签不带旧的到期时间、不带 `replaces`（授权换新 ID）、丢掉授权来源的确认键（P7）。
- **U3**（#363 评审）`u3_a_settlement_past_its_bound_survives_a_power_cut`（`tests/crash.rs`）：超出预留的结算之后断电：`fault::arm_power_loss(W2)` 让写者在下一次（`Batched`）写入的 W2 先把每个日志截回最后一次同步的头部、再中止，
  于是没同步的写入都没了，断电的近似（`Boot.lazy_sync` 让 `Batched` 记录只随 `Sync` 记录同步）。重启后账本按真实用量计入，不按低于它的上界；把这条结算改回 `Batched` 时它被截掉，I5 报出。
  这个断电方式目前只在 W2 上有（§6 现状第二部分的限制：W2–W4 只以杀进程测，分不出同步先后）。
- **U4**（#363 复审）`u4_usage_recorded_after_the_fact_survives_a_power_cut`：同样的断电，在一次 `record()`（事后计量的用量，网关每个计费请求都写）之后：重启后账本含这 700 个 token；
  把 `record()` 改回 `Batched` 时它被截掉，I5 报出账本少于实际用量。
- **P3 与 P7 找到的两处**：关闭会话的日志在关闭检查点以前被改，启动只从那个检查点验链而放过，读取时每次都答 503；重签信任签发器遵守 `not_after`。
  两处都在 #364（`v0.2/T03-12-hardening`）修了：读取时按损坏搁置（§4.9.1），重签检查到期时间（§4.9.3），P3 的卷级测试在那里收紧为每次读取都答 `Corrupt`。

对应验收门：G-C2（崩溃与故障下可恢复、每次变更有审计）、G-D2（会话与审计中无密钥）、G-S1 间接（审计可见工具越权），以及 02 §10 的授权延迟预算。

## 7. 工作分解

| 编号 | 内容 | 依赖 | 里程碑 | 估时 |
|---|---|---|---|---|
| T03-1 | v0.1 代码移入 `tasks/`，re-export 不变；新建文件 0600；`to_v1_policy_set` 接入 | T01-1、T02-14 | M1 | 1 人日 |
| T03-2 | `volume.rs`：`VERSION`、目录初始化、迁移框架与 journal、补审计 | — | M1 | 2 人日 |
| T03-3 | `ChainedLog`：追加、哈希链、尾部撕裂修复、截断模糊测试 | T01-9 | M1 | 3 人日 |
| T03-4 | 写者线程：通道、组提交、持久性等级、失败态与探测、故障注入点 | T03-3 | M1 | 4 人日 |
| T03-5 | 审计：分段、轮转、`head.json`、校验与隔离、锚点与清理、查询索引 | T03-4 | M1 | 4 人日 |
| T03-6 | 会话存储：六种记录、折叠、检查点、`open/`↔`closed/`、恢复、缓存与逐出 | T03-4、T01-6 | M1 | 5 人日 |
| T03-7 | `SessionService`：create/get/authorize/outcome/taint/close、幂等重放、三个 trait、污点向上传播；Track C 回退会话的要求 (a) 按 `client_ref` 只建一个子会话只划拨一次、(c) 闲置关闭并退款、(e) 父会话剩余不够划拨时 429 `parent_budget` | T03-6、T02-5、T02-7 | M1 | 5 人日 |
| T03-8 | 信封重签、用量迁移（含子代理沿用原划拨，§4.9.3 第 5 步；实现为同一资源的授权沿用原 ID，不需要 `usage_carry` 映射）、过期与清理（`maintain`，含 Track C 回退会话的闲置关闭） | T03-7、T02-3 | M1 | 2 人日 |
| T03-9 | 用量账本：预留与结算、恢复、聚合、`model_call`、`exec_started`、`UsageTicket` | T03-4、T01-5 | M1 | 3 人日 |
| T03-10 | wire DTO 与 golden 测试（8 个端点）；错误映射 | T03-7、T03-5 | M1 | 3 人日 |
| T03-11 | 审计查询的主体范围（harness 仅自己的会话）、长轮询 | T03-5 | M1 | 1.5 人日 |
| T03-12 | 崩溃注入套件、属性测试、并发压测；污点向祖先的传播改为一个多日志事务（现为每个会话一个事务，中途崩溃会让较高的祖先缺这条污点，§4.7.2）并测崩溃点；§4.9.2 被写者失败截掉的 batched 放行必须重新判定的故障注入测试。第一部分已做：污点的单一事务与其写失败、被杀两类测试，批量放行重新判定（随之修正写者：审计记录丢失时跟在它后面的会话记录一起截掉），§6 并发三项。第二部分已做：`fault-injection` 特性，§6 的每个崩溃注入点（W1–W4、C1、C2、S1、A1、A2、P1、U1、U2、G1 为子进程 `abort()`，M1–M4 为卷的崩溃点）在重启后检查 I1–I7（§6 现状）。第三部分已做：属性测试 P1–P7 进 CI（§6 现状）。加固：读取时验链失败的已关闭日志按损坏搁置、重签不得晚于原到期时间（§4.9.1、§4.9.3）。冷路径已做：窗口外的调用读盘查找（§4.7.2） | T03-4 至 T03-9 | M1 | 4 人日 |
| T03-13 | 基准：在 M0 测量环境跑并写回 §4.12（**已运行并写回**：§4.12 现状，[run 49086965654](https://github.com/oratis/Andromeda/actions/runs/49086965654)，单次运行；常驻内存未达标，见 T03-17；冷路径查找、各组件内存上限、§6 的 tmpfs 与磁盘两种卷及 hdrhistogram 没有量，列为后续） | T03-7、T17 的测量环境 | M1 | 1.5 人日 |
| T03-14 | 导出（NDJSON、CSV）与 viewer 脱敏 | T03-5 | M2 | 2 人日 |
| T03-15 | 离线接口（T10 rescue、`state export`）：离线追加、验链、隔离 | T03-5 | M2 | 1.5 人日 |
| T03-16 | 按会话追加批准的授权、启动时的 consume 对账（已做，§4.9.2 现状） | T03-8、T04-10 | M2 | 1.5 人日 |
| T03-17 | 常驻内存超出 §4.12（M0：64 个会话 23.7 / 23.3 MiB > 20 MiB）：先量清去向（256 条授权的信封、最近调用窗口、`older` 的 ID 等），再削减，或附理由修订目标（由仓库所有者决定）。**第一步（测量）已完成**：§4.12 现状，[run 49094725385](https://github.com/oratis/Andromeda/actions/runs/49094725385)；稳态（窗口全满）约 94 MiB，其中窗口约 70 MiB。协调方 2026-12-13 决定削减、不修订目标（第二步）。**第二步（削减）已做**：窗口 32 条加至多 8 条钉住的、条目装箱，`older` 为固定 35.1 KiB 的布隆过滤器，
信封里预算装箱、签名存字节（T01 核心类型，经架构评审，附条件，见 #398）；M0（[run 49104276719](https://github.com/oratis/Andromeda/actions/runs/49104276719)）稳态 14.8 / 14.6 MiB、`older` 到上限后 15.7 / 15.5 MiB，
M0 上 64 个会话都到 `uses = 20000` 的上限（默认分配器）：连同 T03-20（#406）16.2 / 15.7 MiB、算上最坏的钉住条目约 16.5 / 16.0 MiB ≤ 17 MiB（[run 49127740932](https://github.com/oratis/Andromeda/actions/runs/49127740932)）；#398 单独 16.9 / 16.4 MiB、最坏约 17.2 MiB（amd64，超出；[run 49124717067](https://github.com/oratis/Andromeda/actions/runs/49124717067)），所以 #398 与 #406 一起合并（§4.12 现状，§4.7.2；trim 参数下的 13.98 / 13.26 只作记录）。加上整条读的两个阶段（#406 评审后续）：最高 16.27 / 15.55 MiB、最坏约 16.6 / 15.9 MiB ≤ 17 MiB（[run 49153708857](https://github.com/oratis/Andromeda/actions/runs/49153708857)）。冷路径一次查找在 2 万次调用时 0.29 / 0.34 s，超出 §4.11 的 50 ms（#367 起即如此），由 T03-20 处理（发布项 18 的调用索引，M0 4.6–4.8 / 3.7 ms） | T03-13 | M1 | 1 人日 |
| T03-18 | 发布项 38（协调方 2026-12-14 批准进 v0.2.0）：`Sync` 写者吞吐。原因（调查，2026-12-13）：`AuditLog::append` 每次写入后的 `after_append` 取审计日志共用的轮转锁并问写者链尾，并发的 `Sync` 写入一条接一条，
每次 `fdatasync` 只有 1.00–1.01 条，所有托管机型都如此；直接经写者写则每次 16 条、吞吐 6–11 倍。做法（方案一）：`after_ack` 按应答里的结尾偏移判阈值，只有越过时才取锁问写者（§4.4.2）；
§4.11 的保证不变（应答在这之前，轮转与 `head.json` 不属于应答），崩溃点 H1、H2、R1、R2 与并发测试（写者被扣住时 16 个提交方一次同步、不问写者链尾，`Stats::heads` 为 0；与卷的同步快慢无关）为证。
不采用 `Sync` 组提交窗口（会改 §4.11 的文字与单条延迟）与并发 `fdatasync`（削弱 W3 的保证）。判法改为按机型（§4.12）。
**已做**：M0 同窗口复测按机型两个架构都达标（Xeon 6975P-C 6 次 61 799、Neoverse-N2 9 次 34 628 条/秒；基线 9 154 / 4 574；runs 49225373877、49225376946，基线 49225379671、49225383201，§4.12） | T03-4、T03-13 | v0.2.0 | 2 人日 |
| T03-19 | 发布项 21：按需校验全部会话日志（`verify_session_logs`，§4.3.5），供 `sudo andromeda rescue audit-verify --sessions`（v0.2.0 只在 rescue 里，CLI 由 Track C 加）；链、折叠与信封签名，每个日志一个句柄，报告撕裂尾部；发布项 18 让窗口外查找不再顺带发现坏日志，这是按需发现的途径。**已做**（§4.3.5） | T03-3、T03-12 | v0.2.0 | 1 人日 |
| T03-20 | 发布项 18：会话日志的调用索引，冷路径不再从创世起折叠整条日志（**已做**，§4.4.6；锚点只在内存、附属文件不可信；新审计事件 `session.index_rebuilt` 经架构评审，协调方 2026-12-13 批准）；M0（[run 49111430020](https://github.com/oratis/Andromeda/actions/runs/49111430020)）4.6–4.8 / 3.7 ms / 2 万条，常驻 15.2 / 15.0 MiB（§4.11、§4.12 现状）；64 个会话都到 `uses = 20000` 的上限（默认分配器）16.2 / 15.7 MiB、算上最坏的钉住条目约 16.5 / 16.0 MiB ≤ 17 MiB（[run 49127740932](https://github.com/oratis/Andromeda/actions/runs/49127740932)，提交 `f633be5b`；trim 参数下的 13.98 / 13.26 只作记录）；#398 单独最坏约 17.2 MiB（amd64，超出），所以与 #398 一起合并、紧随其后 | T03-12、T03-17 | M1 | 2 人日 |

合计约 50 人日。

## 8. 完成定义

- `cargo test -p andromeda-runtime` 全绿，v0.1 的既有测试一个不少；clippy `-D warnings` 无告警，不含 `unsafe`；
- §6 的每个崩溃注入点都有测试，恢复后 I1–I7 成立；属性测试 P1–P7 进 CI；
- 8 个端点都有 golden 测试，错误映射逐行有测试；
- 代码里出现的审计事件名都在 00 §7 注册表中（含 §10 申请登记的三个）；
- 基准结果写回 §4.12；`Batched` 的 p99 超过 5 ms 时给出原因与处理；
- 本文档与代码一致。

## 9. 未决问题

1. 审计链中段断裂时默认拒绝启动（`refuse`）还是隔离后继续（`quarantine`）。无人值守的边缘机上 `refuse` 会让整台机器停在启动失败，`quarantine` 则保留证据、继续审计并以降级姿态报告。本文默认 `refuse`，与 T04 “任一步失败都拒绝启动” 一致，需架构师定夺。
2. `Batched` 等级允许断电时丢失最多 10 ms 的 L0–L2 放行记录（其 `uses` 少计）。若要求零丢失，每次授权都要等 fdatasync，p99 ≤ 5 ms 在网络块存储上很可能达不到（待实测）。
3. v1 任务的变化是否也进审计链（需要新增 `task.*` 事件名）。本文不进，理由是 v0.2 没有执行路径依赖 v1 任务。
4. 子代理污点向上传播到全部祖先是本文的从严选择；T01 只规定了创建时向下继承。
5. 模型请求输入 token 的上界取请求体字节数，是否对全部服务商成立待 T05 核实；不成立时“不少计”要换别的上界。
6. 关闭会话的日志保留 7 天：日志里只有摘要与元数据，不含内容，但仍可还原工具使用的时间线。是否需要更短或可配置为 0。
7. **v0.2 之后的后续项：导出跨越隔离点**（协调者，2026-12-06，#281）。现在跨越隔离的 NDJSON 导出首行只说 `chain_verifiable: false`，
   客户端（T10-14）只能校验到跳号处为止，并提示分别用 `--to-seq` 与 `--from-seq` 校验两侧。后续在首行列出隔离恢复点
   `{after_seq, after_hash, resume_seq}`，客户端就能像 F06 §3.5 的直接模式那样跨过这些跳号。这样做时，
   verify 必须要求每个跳号都有导出链里的隔离锚点记录支撑，不能只凭首行（首行与链一样可以被改写）。
   已知限制（#281 re-review）：最早保留的记录恰好是隔离的恢复点时（第一个分段被隔离，after_seq 为 0；或隔离正好落在清理边界上；或 `--from-seq` 落在隔离的空隙里），
   #272 按 `r > first.seq` 判断，首行会说可以校验；客户端见起点大于 1，就去找一条不存在的 `audit.pruned`，报 `anchor_unconfirmed`，而服务端的 `verify_all` 接受这种跨越。
   很少见；上面的恢复点落地时一并解决。
8. `restore_backup` 没有只校验、不改动的入口，T10 的 `rescue restore-backup` 因此只能在确认与 `rescue.invoked` 之后校验（F07 §4.5 的现状偏差，#326）。
   建议加 `check_restore(paths, target) -> Result<Plan, MigrationError>`，与 `restore_backup` 做同样的检查。

## 10. 对共享约定的修改建议

| # | 涉及 | 建议 | 本文暂行做法 |
|---|---|---|---|
| 1 | 00 §7 | 登记事件 `session.resigned`、`audit.pruned`、`audit.exported`（模块 T03） | 代码按这三个名字写，登记前注册表测试会失败，作为 M1 的阻塞项 |
| 2 | 00 §4.4 | 新增 429 `limit_exceeded`（硬上限：打开会话数、子代理深度、待确认事项数、T08 的待定变更数）；503 `storage_unavailable` 已登记 | **已登记（00 §4.4）**：打开会话数与子代理深度为 429 `limit_exceeded`（`details.dimension` 为 `sessions`（带 `limit`）或 `subagent_depth`，§4.7.3）；写者失败、背压与停止用 503 `storage_unavailable` |
| 3 | 00 §3.3 | `usage/` 标为“T03 存储，T05 语义”；登记 `kernel/migrations/`、`sessions/open/` 与 `sessions/closed/`、`audit/anchors.jsonl`、`audit/quarantine/`；`VERSION` 标 T03 | 按本文 §4.2 |
| 4 | 00 §4.3 | `GET /v2/audit` 注明支持 `wait_seconds`（与 T10 §10 第 1 条相同）；T10 提出的 `GET /v2/sessions` 列表端点~~若登记，响应元素用本文 `SessionView` 去掉 `envelope` 与 `recent_calls`~~ | 已实现 `wait_seconds`；列表端点已登记（00 §4.3，operator、host），发布项 42 第二部分起提供（协调方定）：只列打开的会话，元素为 `{id, origin, created_at, mode, tainted, parent, generation, expires_at}`，不分页（§4.8） |
| 5 | T02 §4.8 | 新增原因码 `session_closed`（Deny）与 `too_many_pending`（Deny，T04 §4.8 已在用） | 分别暂用 `envelope_expired`、直接透传 `too_many_pending` |
| 6 | T04 §4.8 | `ApprovalBroker` 增加 `view(id)`（返回 T02 `ApprovalFacts`、批准范围、`offered_grants`、是否已用）与 `consume(id)`；批准后的授权按 T02 §4.12 处理：“仅此一次”不生成授权，靠摘要重算放行，“本会话”由 T03 签入信封——T04 §4.8 “生成 `budget.uses = 1` 的授权”与 T02 的模型不一致 | 本文按 T02 实现，经 `ApprovalPort` 调用 |
| 7 | T04 §4.2 | 部署配置增加本文 §5 的 `[storage]`、`[sessions]`、`[audit]`、`[usage]` 段 | 按 §5 的默认值 |
| 8 | T10 §4.6.5、§4.9 | `rescue audit-verify` 增加 `--quarantine` 执行离线隔离（调 §4.7.4 的 `quarantine_from`）；审计的过滤项、校验算法、导出格式、脱敏规则以本文 §4.4、§4.8 为准（T10 现引用尚未成文的 F06） | — |
| 9 | T01 §4.6 | 补 `Usage::saturating_add(&self, &Usage) -> Usage` 与 `BudgetDimension` 的线上名（预算 `message` 与 `details.dimension` 要用） | 本 crate 内部实现 |
| 10 | T01 §4.11 | 写明 `TaintSource.at` 由内核填写，线上输入不含该字段 | wire DTO `TaintInput` 不含 `at` |
| 11 | T01 §4.7、T04 §4.7 | T04 的 `exec` 日程“以 `kernel` 主体创建一次性会话”，但 T01 规定 `Envelope.issued_to` 恒为 `Harness`，T02 第 0 步会以 `principal_mismatch` 拒绝。建议 T01 允许 `issued_to ∈ {Harness, Kernel}`，或 T04 改为不经会话的内核执行路径 | 本文存储层支持 `created_by = kernel`，判定结果以 T01、T02 定稿为准 |
