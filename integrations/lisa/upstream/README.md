# LISA 上游接口跟踪

2026-12-04。按 Andromeda v0.2 的 D9 与 T11-17 跟踪。GitHub 的最新正式版为 v0.34.0，npm 的 gitHead 与该 tag 都是 `016c44cfbb052d82f49e8f15c3247ad26446549a`。上游 main 的 `f45c07c` 仅比 tag 多一项 iOS 工程修改。下列 issue 均为接口提案，切换集成路径前须用实际发布版本复验。[上游发布记录](https://github.com/oratis/LISA/releases/tag/v0.34.0) · [T11 开发设计](../../../docs/v0.2/dev/T11-lisa-integration.md)

| 工作项 | 上游跟踪 | 当前集成路径与验收点 |
|---|---|---|
| L1 | [LISA #554](https://github.com/oratis/LISA/issues/554) | v0.34.0 提供 mac/cloud edition。M1 使用固定 edition 和已验证的部署隔离，桌面视图默认关闭。待嵌入模式可按机主与聊天层级分别授权后复验。 |
| L2 | [LISA #555](https://github.com/oratis/LISA/issues/555) | M1 使用受限执行垫片。上游执行委托、工具禁用与子进程环境清单落地后复验全部运行入口。 |
| L3 | [LISA #556](https://github.com/oratis/LISA/issues/556) | M0 的兼容网关已验证服务商限定的模型别名。对原生预设的网关覆盖需单独验证。 |
| L4 | [LISA #557](https://github.com/oratis/LISA/issues/557) | M1 结合 Q3 检查有效网络隔离。验收 Unix 监听、所属用户及显式机主鉴权后再改变部署假设。 |
| L5 | [LISA #558](https://github.com/oratis/LISA/issues/558) | 当前走 Andromeda 变更端点；M2 核对上游 active 技能加载、系统变更委托、代际回执和回滚。 |
| L6 | [LISA #559](https://github.com/oratis/LISA/issues/559) | M0 使用完整资源实测。拿到上游精简变体后复跑 Web 必需资源与足迹测试。 |
| L7 | [LISA #560](https://github.com/oratis/LISA/issues/560) | Linux arm64 由本项目测量并验收。后续 FreeBSD/Android 依各自版本范围跟进上游平台 CI。 |
| L8 | [LISA #561](https://github.com/oratis/LISA/issues/561) | 多会话服务使用未归属预算。上游提供请求级归属后，以并发会话、子代理、压缩与反思流量核对计量。 |
| L9 | [LISA #562](https://github.com/oratis/LISA/issues/562) | M1 使用宿主侧执行与策略控制。上游对正常调用面提供同一明确的钩子契约后，复核接口覆盖范围及失败语义。 |
| L10 | [LISA #563](https://github.com/oratis/LISA/issues/563) | 系统技能按已支持的技能目录部署；工具集修改后重启服务。待上游提供动态刷新及类型化图像结果后切换。 |
| L11 | [LISA #570](https://github.com/oratis/LISA/issues/570) | Warden 种子不放宽 `write`、`delete`，工作区内的删除仍询问（T11 §4.10 的已知缺口，02 §6.3 的 `delete` 一行）。上游支持按路径限定的规则后，按工作区根放行，并复验污点与远程来源的下限。 |
| L12 | [LISA #571](https://github.com/oratis/LISA/issues/571) | 7780 监听器把发往本源站的绝对 URI 请求当作普通网关请求（T05 §4.5.4）。上游的启动代码遵守 `NO_PROXY` 后复验，再决定这一处理是否保留；同时考虑 L13：其开关下抓取的每一跳都经代理、不看 `NO_PROXY`，发往本源站的绝对 URI 请求仍会到监听器。 |
| L13 | [LISA #572](https://github.com/oratis/LISA/issues/572) | v0.2.0 的 gate 拒绝 `web_fetch`、`kb_ingest`、`watch_create`（发布清单第 52 项，T11 §4.4.3）。固定含 L13 的 LISA 后改为按出网规则判定，先补三条验收用例再解除。 |

L11–L13 于 2026-12-21 经用户确认发布为新 issue，L12 与 L13 互相链接、各自写明范围；底稿与发布版的差别见 [addenda.md](./addenda.md)。

## 跟进评论（2026-12-06 已发布）

M1 实现（T11-4 至 T11-9）中发现、需要上游回答或补进接口的几点，写成英文评论（底稿：[addenda.md](./addenda.md)），经用户确认后于 2026-12-06 发布在上游：

| 内容 | 评论 |
|---|---|
| L9：被信号杀死的钩子、matcher 的大小写与锚定、`tool_use_id`、不用登录 shell | [LISA #562 评论](https://github.com/oratis/LISA/issues/562#issuecomment-7457830004) |
| Warden：`tainted.json` 的会话 ID、`rules.json` 能否压掉污点、原子写入（作为 #562 的第二条评论，没有另开 issue） | [LISA #562 评论](https://github.com/oratis/LISA/issues/562#issuecomment-7457830240) |
| L2：绝对路径派生、`SKILL.md` 的写入方式、子进程变量清单、stdin | [LISA #555 评论](https://github.com/oratis/LISA/issues/555#issuecomment-7457830491) |
| L10：插件技能、热更新、图像结果 | [LISA #563 评论](https://github.com/oratis/LISA/issues/563#issuecomment-7457830770) |
| L5：Improve 的系统变更 | [LISA #558 评论](https://github.com/oratis/LISA/issues/558#issuecomment-7457831003) |

发布版与底稿的小差别：每条开头写明“checked against v0.34.0 (016c44c)”；“M1 shims”改为“the host's command shims”；“F8 suggests…”改为直接陈述事实，并附 `src/web/server.ts:6081` 与 `chat-controls.ts:69` 的出处。
上游的回复在这里跟踪：回复改变了集成路径或验收点时，更新上表对应行与 T11。

## Improve 的运行时核对

用未改动的 `@oratis/lisa@0.34.0` 发布包，在临时的新 LISA_HOME 里创建仅含 Markdown 的 `m0-welcome` 技能。依次执行 create、preview、apply，并用发布包的 `discoverSkills(null)` 检查正常技能索引。结果如下。

| 观测点 | 结果 |
|---|---|
| apply 结果 | 成功，active 包中存在 SKILL.md |
| 只存在于 active 包时 | 正常索引没有该技能 |
| 将同一文件放入临时 home 的常规技能目录 | 正常索引发现该技能 |
| 原 Improve 事项执行 rollback | 状态为 rolled_back |

上游已实现个人能力的生命周期和 UI。技能索引的目录集合与 active 包目录独立。这次实测覆盖技能发现，系统级委托仍按 L5 跟踪。[Improve 生命周期](https://github.com/oratis/LISA/pull/548) · [写入 active 包](https://github.com/oratis/LISA/blob/v0.34.0/src/improve/store.ts#L471-L485) · [技能来源](https://github.com/oratis/LISA/blob/v0.34.0/src/skills/discovery.ts#L62-L76)

LISA 现有 Warden 多入口策略、客户端能力查询与 MCP 服务端各有单独交付范围。升级时分别核对宿主钩子、嵌入 edition 和作为 MCP 客户端的能力。[Warden](https://github.com/oratis/LISA/pull/545) · [客户端能力](https://github.com/oratis/LISA/pull/546) · [MCP 服务端](https://github.com/oratis/LISA/pull/547)
