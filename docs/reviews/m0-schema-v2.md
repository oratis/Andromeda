# M0 · 核心契约 schema v2 设计评审

2026-12-04。范围是 Linux CLI 的 T01，以及其在 F01–F07、T02 和 T03 中的读写方。核对基线为 v0.1 `937f3d8` 的 Rust 代码与开发交接文档。本文给出实现前的勘误与待决 wire 形态，供架构评审。M1 可先执行 T01-1 的模块迁移，并用原有测试验证兼容性；发行前仍需按 T01 §5 运行序列化、签名、策略和存储测试。

## 签名与持久化的架构评审

| 项目 | 冲突与影响 | 已确认的实现和验收 |
|---|---|---|
| Ring 0 拒绝的风险字段 | T01 §4.4 将 Ring 0 的风险下限定义为 None。§4.8 和 T02 §4.6 的 Decision/Verdict 又要求实值 RiskLevel。T02 §4.7 的纯 Ring 0 调用应以 ring0_immutable 拒绝，T03 §4.3.2 要原样保存 Decision，F06 §3.4 要能读取审计。现有四个风险等级都无法表示“策略禁止评级”。 | 已于 2026-12-04 确认（[ADR 0013](../adr/0013-unrated-denials.md)）。未进入评级的拒绝采用显式 JSON null，成功与询问始终带正常级别。多动作调用如果包含不可评级的 Ring 0 变更，整体拒绝且 risk=null。将提早拒绝的空动作等形状错误一并定义。由 T01、T02、T03、F06 共用 golden，以免 UI 或重放层补成 L0。 |
| 软件包授权包含哪些操作 | T01 §4.5 签名的 Resource::Package 只有 manager、names。T02 §4.3 和 §4.11 按 operations 区分 install、upgrade、remove，基础模板只允许前两种；§4.10 明确增加 operations 属于放宽。单凭现有资源无法表达“允许安装和升级”。 | 已于 2026-12-04 确认（[ADR 0012](../adr/0012-package-operation-scope.md)）。签名资源包含必填、非空且唯一的 operations 集合；Grant::covers 同时匹配管理器、全部包名和操作。固定 install 可覆盖、remove 不覆盖的同名包用例。显式校验未知及缺失操作，确认摘要、Grant 签名与策略表使用同一规范顺序。 |

仓库所有者已确认以上两项公共契约。签发、策略计算、落盘、重放和审计按同一组固定样例验收。

## 代码可以直接裁定的勘误

- **v1 签名字节。** T01 §4.14 的“不加域分隔”与现有实现冲突。保留 `andromeda-capability-v1\n` 原始前缀，再拼接仅剔除顶层 signature 的规范 JSON。固定的 v1 seed、签名、输入字节及验签结果应在迁移前后相同。v2 的 Grant 与 Envelope 各有自己的域，Envelope 覆盖嵌套的已签名 Grant。见 [现有实现](https://github.com/oratis/Andromeda/blob/937f3d8/crates/andromeda-core/src/capability_signing.rs) 的 DOMAIN、canonical_signing_bytes 及 canonical_bytes_are_domain_separated。
- **UUID。** 00 §5 要求 UUID v4、小写、带连字符。v1 ActionId::from_str 使用 Uuid::parse_str，serde 透明包装也没有版本检查。T01-2 为新增 ID 复用相同的输出格式，按 00 对输入检查版本及规范拼写。v1 的旧记录继续交给既有解析器。见 [v1 ActionId](https://github.com/oratis/Andromeda/blob/937f3d8/crates/andromeda-core/src/action.rs)。
- **审批与会话授权。** 开发总览 §6 A2 已经决定由操作员批准摘要、harness 重试授权并在放行后记消费。F05 §3.2 对“批准生成一条 uses=1 的授权”的描述需按 A2 更新。F04 的 session 范围还须满足 T02/T04 为该事项提供的 scopes。重试同一个 call 应重放同一判定、仅计费一次。
- **审计链输入。** T01 §4.13 的“原始字节”在 T03 §4.3.1 和 F06 §3.5 具体为上一行 UTF-8 原始字节，排除结尾 LF，跨文件分段连续。用带空格、非 ASCII 和 JSON 键序差异的固定行验链，防止实现先反序列化再哈希。
- **M1 与 M2 的类型依赖。** T01-3 的 Action::HarnessChange 使用 ChangeClassification，T01-4 的 Resource::Harness 使用 Ring/HarnessKind，这些类型列在 M2 的 T01-10。先在 M1 定义已评审的最小类型与序列化形态，归类引擎及变更管线按 M2 实现。M1 已上线的类型应以手写 golden 固定，T01-12 再补全 JSON Schema 漂移测试。

## 功能调用方交叉检查

| 功能 | 输入、输出与边界 | 进入实现时的验收点 |
|---|---|---|
| F01 首次配置 | SecretName 进入密钥代理，ChangeId 与 GenerationId 只在成功生成时返回 | 允许响应中的 change、generation 为 null；审计不得含密钥值 |
| F02 对话执行 | 一个 CallRequest 含 1–16 个动作，最多一个 Execute；Allow 的约束交给 T06 | argv、cwd、入参摘要和 CallId 贯穿授权、执行及结果；执行器负责实际程序解析 |
| F03 变更与回滚 | HarnessChange 带 change、content_digest、classification；T08 计算真实归类 | 内容变化时旧批准失效；回滚产生新代际；Ring 0 拒绝按上表序列化 |
| F04 人工批准 | 固定 ApprovalSubject 签入有序 actions、session、call、generation、posture_digest，另有变更摘要 | 切换代际、改变操作或内容后重新判断；重试不多次消耗一次性同意 |
| F05 预算 | 8 个维度用整数，金额使用美元微单位；缺失限额、0 限额、实际用量分别表示 | 逐维度相交、饱和计数、会话与授权消耗分开；无会话归属的模型请求按该模式对应的预算记账 |
| F06 审计 | seq 从 1 开始，prev 使用未经重编码的上一行字节；会话可缺省 | 完整导出可验链，筛选结果明确标明链不可验证；viewer 的脱敏视图单独标明 |
| F07 恢复更新 | GenerationId 从 1 开始，恢复复制历史状态并分配新代际；v1 任务与审计版本独立 | 明确未知版本失败路径；用升级前真实格式固定签名、恢复指针和审计链的回归输入 |

T01 §8 中程序解析位置已在 T06 §4.12.5 指定，模型预检及事后用量在 T02 §4.11、T05 与 F05 中有对应流程。信封到期按 T02 §4.5 的来源表处理，任务和交互默认 12 小时，通道和心跳 1 小时，子代理不晚于父会话。后缀授权仍应由架构评审选择是否维护公共后缀表；当前 T02 仅规定至少两个标签，该规则不能识别多标签公共后缀。
