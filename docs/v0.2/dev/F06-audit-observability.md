# F06 · 审计、姿态与可观测

> 所属：功能模块。里程碑：M1（`health`、`services`、`doctor`、审计查询与跟随、日志布局），M2（`audit verify`、`audit export`、足迹自检），M3（只读接口的脱敏视图）。
> 先读：[00 共享约定 §4、§7](./00-conventions.md)、[T01 §4.10、§4.13](./T01-core-contracts.md)、[T03 §4.4、§4.8](./T03-runtime-storage.md)、[T04 §4.5、§4.6](./T04-daemon.md)、
> [T10 §4.6.2、§4.6.5](./T10-cli-console.md)、[T17 §4.5](./T17-tests-ci-release.md)、[目标架构 §10](../02-target-architecture.md)。
> 相关：[T07](./T07-env-posture.md)（姿态内容）、[T05](./T05-gateway-secrets.md)、[T06](./T06-executor.md)、[T12](./T12-linux-images.md)、[F04](./F04-approvals.md)、[F07](./F07-recovery-update.md)。
>
> 陈述分级：带仓库路径的是**现状**；标“待核实”“目标值”的按 [00 §9.3](./00-conventions.md)；其余都是**设计**。示例输出里的数字都是示意，不是测量结果。
> 审计的存储、线上格式与脱敏规则的权威定义在 T03 §4.4、§4.8；本文 §3.4–§3.7 与之逐项一致，另补用户侧的用法、校验算法与 CLI 映射。

## 1. 用户故事与范围

> 作为操作员：一条命令就知道这台机器健不健康、实际施加了哪些隔离；能查到 agent 做了什么、哪次调用为什么被拦；
> 能证明审计没有被截断或改过；能导出给别人看；知道内存花在了谁身上；出问题时有一张表告诉我先跑什么、看到什么说明什么。

范围内：`GET /v2/health` 与 `GET /v2/services` 的响应体（T04 §4.5 留给本文）；`andromeda doctor` 的检查项；审计查询、跟随、校验、导出的用法；
按主体的脱敏；按主体组的资源与延迟指标及其暴露位置；`$ANDROMEDA_HOME/logs` 的布局与轮转；对照 [02 §10](../02-target-architecture.md) 的足迹自检；排查手册。

范围外：审计存储、分段与保留（T03）；姿态判定与报告字段（T07）；用量与预算（F05）；待确认事项（F04）；CI 足迹门（T17）。

## 2. 前置条件

- `andromedad` 运行（M1）。连不上时 `doctor` 与 `rescue status` 仍给出本地能查到的内容（§4）。
- 资源统计按主体组划分，组的定义与 T17 §4.5 相同（`kernel`、`harness`、`base`、`tool`，`gui` 另有 `desktop`、`console`），分组与计算代码放在 `andromeda-env`（T07），
  `doctor --footprint` 与 T17 的测量工具共用一份实现（T17 §10 第 3 条）。
- 查看日志需要操作员组成员身份（`logs/` 为 `0750 andromeda:andromeda-operators`，00 §3.3）。

## 3. 用户可见行为

### 3.1 `andromeda doctor` 是排查入口

命令形态与人读输出见 T10 §4.6.2；姿态一段的内容由 T07 定义。每个检查项产生 `{"name","status","message"}`，`status` 为 `pass`、`warn`、`fail`、`skip`。

| 名称 | 数据来源 | pass | warn | fail |
|---|---|---|---|---|
| `daemon` | socket、`GET /v2/health` | 有应答 | — | 连不上（退出码 3，走离线分支） |
| `api_version` | 响应头 `X-Andromeda-API-Version` | `2` | — | 不符 |
| `cli_path` | 本地 `PATH` 解析 | `/usr/bin/andromeda` | 其他路径（T10 §4.12） | — |
| `identity` | `GET /v2/whoami` | `operator` | 其他主体：后续内容按主体缩减 | — |
| `posture` | `GET /v2/posture`（T07） | `degraded` 为空 | 有降级原因，逐条列出 | — |
| `sandbox` | `GET /v2/services` 的 `spawner` | `ready` | — | 不可用：执行类请求会得到 `sandbox_unavailable` |
| `services` | `GET /v2/services` | 全部 `ready` | 非关键服务 `backoff`、`failed` | 关键服务 `failed`，或处于安全模式 |
| `providers` | `GET /v2/models/providers` 的 `last_probe`（T05） | 全部 `ok` | 部分失败 | 没有任何 `ok` 的服务商 |
| `mcp_servers` | `GET /v2/harness` 条目的 `mcp_servers`（T08） | 没有第三方 MCP 服务器 | 列出它们：v0.2.0 里不在执行器的沙箱中（T11-15 推迟到 v0.2.x，T11 §4.4.4） | — |
| `generation` | `health.generation` | 当前代际已标记良好，`current_verified` 为 `true` 或 `null`（`null` 不附注：第 1 代、离线 `rescue rollback`、启动回退与漂移收编产生的代际从不验证，在线回滚经 settle 验证；启动时还在验证由 `drift.adoption` 报出） | 未标记良好，或带“待复核”；`current_verified` 没报告或既不是布尔也不是 `null`：守护进程没报告验证状态（可能较旧），不当作通过（ADR 0007，协调方 2026-12-20） | `current_verified` 为 `false`（任何来源，含被漂移收编盖住的失败，§3.2）：需要人处理，见 T04 §4.3 第 8 步；说明不猜来源，指向 `andromeda gen show N` 与标出失败代际的 `andromeda gen list`，并分别给出变更或回滚的代际与出厂层更新失败时的出路（后者回滚没用，`sudo andromeda rescue factory-reset --level harness`，F07 §4.1） |
| `approvals` | `health.approvals` | 没有超过有效期一半的待定事项 | 有（F04 §6.1） | — |
| `stopped` | `health.stopped` | 未停止 | 紧急停止中 | — |
| `audit` | `health.audit.writable` | 可写 | — | 不可写 |
| `disk` | `health.disk` | 剩余 ≥ 2 GiB | < 2 GiB | < 256 MiB |
| `drift` | `health.drift`（T08 §4.9） | 最近一次扫描在两个扫描周期之内 | `escalated` 但没有还原不了的（`unreverted` 为 0 或没报告，例如只是扫描停下；列出开始时间与处数，个数没报告时写“未知”）；`checked_at` 为 `null`（启动以来还没完成过扫描），或没报告、读不出；没报告 `interval_seconds`（判断不了是否够新，不当作通过，ADR 0007）；或比 2 × `interval_seconds` 更旧 | `escalated` 且 `unreverted` > 0：受保护的内容改了又还原不了，需要人，与 `current_verified` 为 `false` 同类（协调方 2026-12-20，把 #372 对空值与过期扫描的裁决延伸到升级）。说明列出审计里最近记录到的失败（`drift.reverted` 带 `failed` 的路径或扫描的错误码，从开始时间往前一个扫描周期查起，多于 5 个时只列 5 个和余数，应答被截断时注明可能还有更多；读不到审计时只给个数）、查看它们的命令 `andromeda audit query --kind drift.reverted --since <起点>`，以及两条出路：手工改回去（内核走不了的目录用 `sudo andromeda rescue fix-perms`），下一次扫描即解除；或经 `andromeda change propose --from <DIR> --title <TEXT>` 把改动作为变更收编、经批准 |
| `tool_home` | `health.executor.open`、`executor.tool_home`（发布清单第 57 项） | 执行器打开且 `tool_home` 为 `null`（证明是目录、属 agent、同组与其他账户不可写；不报告权限位） | 不认识的值；执行器没打开（`open: false`，没有运行能开始）；没有这个对象或字段、`open` 不是布尔（早于第 57 项的守护进程，不当作就绪，ADR 0007） | `missing`、`not_a_directory`、`unreadable`、`wrong_owner`、`insecure_mode`：守护进程拒绝执行器的每次运行（503 `tool_home_unavailable`）。说明按原因给出与 `andromeda-init` 一致的出路：“重启”指重启容器（VM 里重启 `andromeda-prepare.service` 或机器），只重启 andromedad 不会建；缺失重启（工作区挂上后以 agent、0700 创建；不运行 `andromeda-init` 时 `sudo -u agent mkdir -m 0700`，不用 root）；不是目录删掉或改名后重启；读不了查工作区卷的权限与挂载；属别的账户（协调方 2026-12-20）或同组、其他账户可写（`insecure_mode`，#495 评审）先检查，再挪开或删掉后重启，不要 chown 或 chmod |
| `drift.adoption` | `health.drift.adoption_held`、`adoption_held_since`（T04 §4.6，发布项 37） | 没有扣住，或 `verify_pending` 不到 10 分钟 | `verify_pending` 超过 10 分钟（一直扣住，指向 rescue 回滚）、`current_unverified`、不认识的码 | — |
| `factory_update` | `GET /v2/audit` 里最近一次镜像更新的 `generation.activated`（`source: factory_update`，T08 发布项 30；没有健康字段） | 覆盖没有压住新出厂层改过的文件，或没有镜像更新 | 有文件保留着覆盖的内容（`conflicts`；operator 另列出 `conflict_paths`），或覆盖因通不过检查被丢弃（`overlay: dropped`） | — |
| `approval_provenance` | 本地读 `/proc/self/status` 与 `/proc` 的挂载选项 | `/proc` 可读 | — | `hidepid` 使批准的来源检查不可用（F04 §6.2.2） |
| `approval_no_new_privs` | 本地读 `/proc/self/status` 的 `NoNewPrivs` | 为 0 | 为 1 或没有这一行：从这个 shell 做出的每个批准决定都会被拒（F04 §6.2.2 第 4(a) 条），说明常见原因（`--security-opt no-new-privileges` 的容器、带 `NoNewPrivileges=` 的 systemd 单元）并请换一个 shell | — |
| `operator_tty` | 本地 `fstat` 当前终端 | 组不可写 | 组可写（`mesg y`），建议 `mesg n` | — |

退出码沿用 T10：只有 `pass`、`warn` 为 0，有 `fail` 为 8，`--strict` 把 `warn` 也算失败；连不上为 3。`--footprint` 追加 §3.10 的各项。

### 3.2 `GET /v2/health`

全部主体可调，响应体对所有主体相同，只含不敏感的汇总。处理时除一次 `statvfs` 外不做 I/O；守护进程只要在应答就返回 200，状态写在 `status` 里。

```json
{
  "status": "ok",
  "version": "0.2.0", "api_version": 2,
  "build": {"commit": "1a2b3c4d", "target": "aarch64-unknown-linux-gnu"},
  "image": {"version": "0.2.0", "build_id": "3f9a0c51d2e8b7a4", "form": "container", "profile": "cli"},
  "volume_schema": 1,
  "started_at": "2026-12-03T13:08:02Z", "uptime_seconds": 7980,
  "stopped": {"active": false, "since": null, "by": null},
  "safe_mode": {"active": false, "since": null, "service": null, "needs_person": null},
  "generation": {"current": 17, "good": 15, "current_tainted": true, "current_verified": true},
  "approvals": {"pending": 2, "oldest_pending_age_seconds": 79},
  "posture": {"kind": "disposable", "boundary": "container", "principal_separation": "full",
              "egress_control": "enforced", "degraded_count": 0, "digest": "a03c…"},
  "executor": {"open": true, "tool_home": null},
  "drift": {"escalated": false, "since": null, "unreverted": 0, "truncated": 0,
            "checked_at": "2026-12-03T15:20:41Z", "interval_seconds": 30,
            "adoption_held": null, "adoption_held_since": null},
  "audit": {"tail_seq": 48239, "tail_hash": "c1d9…", "writable": true},
  "disk": {"home_free_bytes": 44236001280, "home_total_bytes": 64424509440}
}
```

- `image` 取自 `/usr/lib/andromeda/image.json`（T12 §4.6），启动时读一次；文件不存在（开发环境）时为 `null`。
- `executor.tool_home`：执行器打开时，工具账户的家目录为什么不能用（`missing`、`not_a_directory`、`wrong_owner`、`insecure_mode`（组或其他人可写）、`unreadable`；发布项 57），能用或执行器没打开时为 `null`。这时要用它的运行都以 503 `tool_home_unavailable` 拒绝（T06 §4.12.2），`andromeda doctor` 的 `tool_home` 检查失败。
  修复按原因（“重启”指重启容器，VM 里 `systemctl restart andromeda-prepare.service` 或重启机器；只重启 andromedad 不会）：`missing` 重启，`andromeda-init` 在工作区挂上后以 agent、0700 建它，不运行 `andromeda-init` 时以工具账户 `sudo -u agent mkdir -m 0700 <工作区>/.home`；`not_a_directory` 删掉或改名那个路径上的东西再重启；`wrong_owner` 与 `insecure_mode` 检查后把它移开或删掉再重启，init 另建一个新的；`unreadable` 查工作区卷的权限与挂载（只重启没用）。从不 `chown`、`chmod`，消息对这两种明说不要（T04 §4.11，与 `andromeda doctor` 的 `tool_home` 一致）。它不改变 `status`。
- `status` 取第一个成立的：`stopped`（紧急停止）→ `audit_unwritable`（T03 写者处于失败态）→ `safe_mode`（F07 §5.1 的标记存在）→
  `degraded`（姿态有降级原因、特权助手断开、执行器服务没有打开（`executor.open = false`，T06-10）、漂移升级（`drift.escalated`：还原失败、扫描截断等，T08 §4.9、T04 §4.6）、当前代际的验证失败（`generation.current_verified == false`）、或任一非关键服务 `failed`）→ `ok`。
- `generation`：`current` 是当前代际，`good` 是 `good` 指向的代际（没有时为 `null`），`current_tainted` 是当前代际的待复核标记（T08 §4.9），`current_verified` 是当前代际记录的验证结果，不论它的来源（变更、回滚、出厂更新）（`true`、`false`，还没记录时为 `null`；在验证失败的代际（任何来源）上面做的漂移收编不验证，被盖住的失败仍生效，报 `false`）；只有代际编号与标志，没有变更内容与失败详情，所以 viewer 与 tool 得到同一个对象（§3.7）。存储读不了时为 `null`。
  `current_verified == false` 让 `status` 为 `degraded`，另一个代际成为当前代际时随之消失（同一个代际上后来记下的验证结果至多 2 秒后显示）；`null`（激活之后、验证记录之前的正常状态）不降级。
  这是守护进程运行中的“要人处理”状态（T04-16）：不写安全模式标记，也不自动回滚（T04 §4.6），由人回滚或批准修正。
- `drift` 只含标志、计数、时间戳、配置的扫描间隔与收编扣住的码（`escalated`、`since`、`unreverted` 与 `truncated` 两个计数、`checked_at`、`interval_seconds`、`adoption_held`、`adoption_held_since`），不含路径、技能名或摘要：health 可读的范围比审计更广，哪些路径还原失败、扫描停在哪里只记在审计（`drift.reverted`）。
  `escalated` 在还原或删除失败、视图修不好、扫描截断、出厂的系统技能缺失（`system_skills_missing`）时置位（`lisa` 启动前的 P4 遇到 `lisa_tree_unsafe` 也置位），`since` 是这一段升级里第一次的时间，之后失败的扫描不改它；
  **只有**一次看到全部、什么都没失败的扫描（定时扫描或 P4）清除它，待定的还原变更被批准、拒绝或撤回都不影响它（那是还原找到的内容的去留，不是树的状态）。
  扫描因其他原因跑不了（存储读不了、有未确认的应用日志）既不置位也不清除。所以原因还在就一直是 `degraded`，原因消失后下一次扫描（每 `[drift] scan_interval_seconds`）就清除，不会卡住，也不会在同一原因下来回跳。
  `checked_at` 是最近一次**跑完**的扫描（干净与否）的时间，被可重试的错误打断的不算：`escalated: false` 加零计数只表示截至 `checked_at` 是干净的，`checked_at: null` 表示还没核实过（ADR 0007）。
  `interval_seconds` 是这个守护进程实际用的 `drift.scan_interval_seconds`（T08 §4.9，默认 30，Android 5）。扫描过期不是 `degraded` 的触发条件；doctor 在 `checked_at` 为空或早于两个周期时告警（T10）。
  `adoption_held` 是技能正文现在不被收编的原因码（`verify_pending`：生效的代际还在等启动时的验证；`current_unverified`：验证失败的代际在生效），没有扣住时为 `null`；`adoption_held_since` 是这次扣住开始的时间（换码算新的一次）。
  取自漂移处理上一次的决定，不是每次请求重新判断，只在内存里，重启后为 `null`，直到下一次扣住（T04 §4.6 的“收编的闸门”，发布项 37）。扣住不让 `status` 降级；`verify_pending` 一直不结束时 doctor 告警（T10）。
- 现状（T04-12，#336 review）：`safe_mode` 多一个 `needs_person`：安全模式要人回滚时（F07 §4.3，T08-11 的 `NeedsPerson`）为
  `{"generation": 17, "to": 15, "why": "…"}`（从哪一代回到哪一代、T08-11 给人的说明），否则为 `null`。`why` 是自由文本，可能带路径，viewer 与 tool 得到 `null`（§3.7；按白名单逐字段构造，不是去掉字段）；`to` 已是当前代际时（`rescue rollback` 之后还没 `clear-safe-mode`）不再报这一项，安全模式本身保留，
  这是"响应体对所有主体相同"唯一的例外。doctor 的 `services` 一项据此给出要执行的命令（T10）。
- `audit.tail_seq`、`audit.tail_hash` 是内存中的链尾（T03 `AuditLog::tail`），供在线校验对比（§3.5）。

### 3.3 `GET /v2/services`

operator、host、viewer 可调（00 §4.3），三者看到的内容相同。

```json
{
  "sampled_at": "2026-12-03T15:21:44Z", "cpu_interval_ms": 9980,
  "services": [
    {"name": "lisa", "account": "harness", "source": "builtin", "critical": true, "state": "ready", "pid": 412,
     "started_at": "2026-12-03T13:08:03Z", "ready_at": "2026-12-03T13:08:06Z", "uptime_seconds": 7978,
     "restarts_in_window": 0, "window_seconds": 300, "next_restart_in_ms": null,
     "last_exit": {"at": "2026-12-03T13:07:58Z", "code": 1, "signal": null},
     "memory_bytes": 222298112, "memory_source": "cgroup", "cpu_seconds": 312.4, "cpu_millis": 6, "log": "logs/lisa.log"}],
  "components": [{"name": "gateway", "state": "ready", "listen": "127.0.0.1:7780"},
                 {"name": "spawner", "state": "ready", "backend": "linux-landlock"},
                 {"name": "scheduler", "state": "ready", "next": {"schedule": "heartbeat", "at": "2026-12-03T15:30:00Z"}}],
  "groups": [
    {"group": "kernel",  "processes": 1, "memory_bytes": 38797312,  "cpu_seconds": 21.7,   "cpu_millis": 2, "source": "rss"},
    {"group": "harness", "processes": 3, "memory_bytes": 241172480, "cpu_seconds": 330.1,  "cpu_millis": 6, "source": "cgroup"},
    {"group": "base",    "processes": 2, "memory_bytes": 4194304,   "cpu_seconds": 0.9,    "cpu_millis": 0, "source": "rss"},
    {"group": "tool",    "processes": 0, "memory_bytes": 0,         "cpu_seconds": 1204.3, "cpu_millis": 0, "source": "cgroup"}],
  "limits": {"memory_limit_bytes": 6442450944, "cpu_limit_millis": 2000, "working_set_bytes": 301989888},
  "latency": {
    "window_seconds": 300,
    "authorize":        {"count": 1203, "p50_ms": 0.41, "p90_ms": 0.92, "p99_ms": 2.70, "max_ms": 11.2},
    "evaluate":         {"count": 1203, "p50_ms": 0.05, "p90_ms": 0.09, "p99_ms": 0.21, "max_ms": 0.9},
    "gateway_overhead": {"count": 212,  "p50_ms": 0.30, "p90_ms": 0.55, "p99_ms": 1.10, "max_ms": 4.0},
    "since_start": {"authorize": {"count": 9822, "p50_ms": 0.40, "p90_ms": 0.95, "p99_ms": 3.10, "max_ms": 40.2}}}
}
```

| 字段 | 说明 |
|---|---|
| `state` | T04 §4.6 状态机：`stopped`、`starting`、`ready`、`backoff`、`exited`、`failed`、`stopping`；特权助手断开期间为 `unknown`（T04 §4.12） |
| `detail` | 监督器给出的一行说明（字符串或 `null`），状态本身说不清时才有：在等哪个依赖、退避或崩溃循环的原因、启动被拒的原因、被紧急停止挡住、审计写不进而停下等。来自监督器与特权助手，不是服务自己的输出；三种调用者看到的相同（#266 评审后补入） |
| `source` | `builtin`（`lisa`）或 `generation`（代际里的 `services/*.toml`） |
| `groups` | 成员按 UID 划分，同 T17 §4.5：`kernel` = `andromeda`，`harness` = `lisa`，`base` = `root`（`andromeda-init`、特权助手），`tool` = `agent`；`gui` 另按 T13 的进程名清单从 `agent` 中分出 `desktop`、`console` |
| `memory_bytes`、`source` | 守护进程以 `andromeda` 身份运行，读不到别的 UID 的 `smaps_rollup`，所以这里不是 PSS：该组或该服务有独立 cgroup（T06 §4.10.1）时取工作集（`memory.current − inactive_file`，`source = "cgroup"`），否则取 `/proc/<pid>/status` 的 `VmRSS` 之和（`source = "rss"`，共享页会重复计）。精确的 PSS 由 `doctor --footprint` 以 root 计算（§3.10） |
| `limits.working_set_bytes` | 整个容器或机器的工作集：容器取其 cgroup，VM 取 `MemTotal − MemAvailable` |
| `cpu_millis` | 与上一次请求之间的平均占用，1000 = 一个核；距上一次超过 60 秒时为 `null`（守护进程不做后台采样，T04 §4.13） |

### 3.4 审计查询：过滤与参数

`GET /v2/audit`（operator、host；harness 仅自己的会话；viewer 脱敏）。参数与响应即 T03 §4.8，T10 的 `audit tail|query` 与 console 审计屏都映射到它。

| 参数 | 取值 | 说明 |
|---|---|---|
| `since`、`until` | RFC 3339 | 按 `ts` 过滤，`since` 含、`until` 不含。CLI 把 `15m`、`2h`、`3d` 换算后再发 |
| `kind` | 可重复 | 精确名，或以 `.*` 结尾的前缀（`call.*`）；多个之间为“或” |
| `principal`、`session`、`call`、`change`、`generation` | 精确匹配 | harness 必须带 `session`，且该会话 `created_by == harness`，否则 403 |
| `after_seq` | 非负整数 | 升序，只返回 `seq > after_seq` |
| `before_seq` | 正整数 | 降序，只返回 `seq < before_seq` |
| （两个游标都不给） | — | 降序，最新在前 |
| `limit` | 1–1000 | 默认 100 |
| `wait_seconds` | 0–25 | 只与 `after_seq` 同用：没有匹配的新记录时长轮询，有一条即返回。上限 25 而不是 T03 写的 30（§11 第 4 条） |

不同参数之间为“与”；两个游标同时出现返回 400。单次请求最多扫描 50 000 条或 64 MiB（T03 `[audit] query_scan_max_records`），到限时提前返回并给出续查游标：

```json
{"records": [{"v":1,"seq":48236,"ts":"2026-12-03T15:21:07.104Z","prev":"9c1e…","kind":"call.authorized","principal":"harness",
   "session":"7c3e…","call":"7979a783-…","change":null,"generation":17,"summary":"execute: cargo test",
   "data":{"effect":"allow","risk":"l2_strong_isolation","reason_codes":[],"tool":"bash","action_kinds":["execute"],
           "envelope":"e41d…","input_digest":"e3b0…","approval":null,"durability":"batched"}}],
 "next": {"after_seq": 48236}, "scanned_limit_hit": false, "tail_seq": 48260}
```

`next` 为 `null` 表示没有更多；`scanned_limit_hit = true` 时应带 `next` 续查。`records` 是解析后的对象；需要原始字节（校验）时用导出（§3.6）。

| T10 命令 | 请求 |
|---|---|
| `audit tail -n 20` | 不带游标、`limit=20`（降序），CLI 倒过来打印 |
| `audit tail -f` | 先同上取尾部，`n = tail_seq`；再循环 `after_seq=n&wait_seconds=25`，`n = next.after_seq` |
| `audit query …` | 不带游标（降序）；`--after-seq N` → `after_seq=N`（升序）；`--reverse` → `after_seq=0`（从最旧开始升序） |
| console 审计屏跟随 | 同 `tail -f`，带当前过滤（T10 §4.7） |

连接中断或守护进程重启时当作无变化，按 1、2、5、10 秒退避重连（T10 §4.10），`after_seq` 不变所以不会漏记录。新记录唤醒长轮询的延迟目标 ≤ 100 ms（目标值）。

### 3.5 `audit verify`：按哈希链校验

`audit verify` 只校验内核审计日志（`kernel/audit/`）。会话日志在启动恢复与每次完整读取时从创世起整条校验（关闭会话的载入或 `GET`、`find_newest`、冷路径的整条扫描回退），见 T03 §4.3.3；按需校验全部会话日志是 `sudo andromeda rescue audit-verify --sessions`，见本节末。

依据（T03 §4.3.1、§4.4）：分段 `kernel/audit/<首序号,20 位补零>.jsonl` 按首序号排列，链跨分段连续；每条的 `prev` 是上一行**不含结尾换行符的原始字节**的 sha256，首条为 64 个 `0`；
清理早期分段时先写 `audit.pruned`，再向 `audit/anchors.jsonl` 追加 `{"pruned_through_seq","last_hash","ts"}`，再删文件。
`anchors.jsonl` 里另有带 `type` 的行：`quarantined`（隔离后跳号接续，T03 §4.4.3）与 `verified`（全量校验通过），清理锚点没有 `type`。算法：

```text
起点：有清理锚点 → expected_seq = 最后一个清理锚点的 pruned_through_seq + 1，expected_prev = 它的 last_hash；
               并且其后的链上必须有一条 audit.pruned，data.through_seq、data.last_hash 与它相同，否则问题 anchor_unconfirmed
      无清理锚点 → expected_seq = 1，expected_prev = "0" × 64
相邻分段：后一段的首序号必须等于前一段末序号 + 1；或者有一条 quarantined 锚点的 after_seq、after_hash 等于前一段的末条、
      resume_seq 等于后一段首序号且大于 after_seq + 1（隔离跳号），此时 expected_seq 跳到 resume_seq；否则问题 segment_gap
for 每一行 L（去掉结尾 \n 的字节）:
    最后一段的最后一行没有 \n          → 警告 torn_tail（崩溃中途写入的残行；守护进程启动第 6 步会截掉它，T03 §4.4.3）
    不是合法 JSON 或不符合 AuditRecord v1 → 问题 parse_error；仍以 sha256(L) 继续串链
    r.seq < expected_seq                → 问题 seq_duplicate
    r.seq > expected_seq                → 问题 seq_gap
    r.prev != expected_prev             → 问题 chain_broken（记期望值与实际值）
    r.ts 早于上一条                      → 警告 ts_regression（只计数：时钟回拨照实记录，T04 §4.12）
    r.kind 不在 00 §7 注册表             → 警告 unknown_kind（较新版本写的事件，不算错误）
    expected_prev = sha256_hex(L)；expected_seq = r.seq + 1
```

| 模式 | 命令 | 读什么 | 尾部核对 |
|---|---|---|---|
| 在线 | `andromeda audit verify [--from-seq N] [--to-seq M]` | 对 `POST /v2/audit/export` 以 `ndjson`、不带 `kinds` 流式读取，边读边算，不落盘 | 见下 |
| 直接 | `sudo andromeda rescue audit-verify [--sessions]` | 经 T03 的离线接口（`AuditLog::open_offline`、`verify`）直接读 `kernel/audit/`；`--sessions` 另校验全部会话日志（本节末） | 无（守护进程不在，或在写也安全） |
| 文件 | `andromeda audit verify --file <PATH>` | 一份导出的 NDJSON | 用首行的 `anchor_prev` 与末行的 `last_hash`、`sha256` |

在线模式的额外检查：导出首行 `chain_verifiable` 必须为真（范围可能跨过隔离时为假，§3.6：隔离点两侧分开校验，或用认得隔离桥接的直接模式）；首条记录的 `prev` 等于首行的 `anchor_prev`；末行的 `records`、`last_seq`、`last_hash` 与读到的一致，`sha256` 等于此前全部行的 sha256；
最后用 `GET /v2/audit?after_seq=<last_seq>&limit=1` 取下一条：若有，它的 `prev` 必须等于 `last_hash`；若没有，`GET /v2/health` 的 `audit.tail_seq`、`tail_hash` 必须等于 `last_seq`、`last_hash`。
不等记问题 `tail_mismatch`。`--from-seq N` 时导出从 `N-1` 起，用第 `N-1` 条的哈希作 `expected_prev`，不校验它自己的 `prev`。JSON 输出：

```json
{"ok": false, "records": 48239, "first_seq": 1, "last_seq": 48239, "segments": 3, "anchored": true,
 "checks": {"seq_continuous": true, "chain_intact": false, "tail_matches_daemon": true},
 "problems": [{"code": "chain_broken", "seq": 31877, "segment": "00000000000000000001.jsonl", "line": 31877,
               "expected": "4e0a…", "actual": "77c2…"}],
 "warnings": [{"code": "ts_regression", "count": 2}]}
```

有任何 `problems` 即失败，退出码 8（T10 §4.4）。守护进程启动时的中段断裂处理（拒绝启动或隔离）见 T03 §4.4.3 与 F07 §3.5。
在线的 `audit verify` 只校验 `kernel/audit/`（审计日志）：operator 读不了 `kernel/`（0700），会话日志不在它的范围里。
会话日志由三处校验：启动恢复（每个打开的会话从创世起）、每次完整读取，以及按需的 `sudo andromeda rescue audit-verify --sessions`（v0.2.0 只在 rescue 里，守护进程起着或停着都行，没有端点；协调方裁定）。
后者把每个会话日志（打开的与已关闭的）从头到尾校验一遍（T03 §4.3.5 的 `verify_session_logs`：链、折叠，以及每个信封与授权的签名，只读，守护进程写着时也安全），
`--json` 在链的字段之外给 `sessions`：`{"sessions","records","intact","broken":[{"session","code"}],"torn_tails":[…],"sidecars_missing","index_mismatches":[{"session","code","block","expected","found"}]}`，`intact` 为假即失败（退出 8）
（调用索引的附属文件只供参考：缺失只计数，不符报 `index_mismatch`，都不影响 `intact`，T03 §4.3.5）；日常查找不会顺带校验整条会话日志，所以要知道有没有坏的，就跑它。
链先报告、先判定：链断时退出 8、报链的错误，不论会话日志如何；读不了内核密钥或列不出会话目录时 `sessions` 为 `{"intact": false, "error"}`，链完整则退出 1，链断则作为原因附在链的错误后（T10 §4.8）。
**它证明不了什么**：拥有 root 或 `andromeda` 账户的人可以重写整条链（00 §7）；守护进程停止期间从尾部整条删除记录，离线校验发现不了。
对后者的缓解是把在线校验输出的链尾（`last_seq` 与 `last_hash`）存到机器之外，下次核对它仍在链上。

### 3.6 导出格式

`POST /v2/audit/export`（operator、host；紧急停止期间放行，T04 §4.5），格式即 T03 §4.8：

```json
{"format": "ndjson", "since": null, "until": null, "kinds": [], "from_seq": null, "to_seq": null}
```

守护进程先同步写一条 `audit.exported`（T03 申请登记），再分块流式返回，不在内存里攒整份。

| 格式 | `Content-Type` | 内容 | 可校验 |
|---|---|---|---|
| `ndjson` | `application/x-ndjson` | 首行 `{"export":{"v":1,"generated_at","filters","first_seq","anchor_prev","chain_verifiable"}}`；中间是**原始记录行逐字节照抄**；末行 `{"export_end":{"records","last_seq","last_hash","sha256"}}` | 不带 `kinds` 时可以；带 `kinds` 或范围可能跨过隔离（序号跳过）时 `chain_verifiable = false`，只能逐条看 |
| `csv` | `text/csv` | 列 `seq,ts,kind,principal,session,call,change,generation,summary,data_json`；末行是结束行：`seq` 为空，`kind` 为 `export_end`，`data_json` 与 NDJSON 末行的对象相同 | 否 |

两种格式都是**没有结束行即不完整**：读取中途出错时守护进程送出已读的部分后中止，不写结束行；范围内读不出的记录行不会被跳过，而是让导出这样中止（T03 §4.8）。
`since`、`until` 截出的是连续的一段：从第一条 `ts >= since` 的记录到第一条 `ts >= until` 的记录（不含）。因此一条时钟被调快的记录会让 `until` 在它那里提前结束，之后时间更早的记录不在导出里；要按序号截取，用 `from_seq`、`to_seq`。
CSV 会被电子表格打开：以 `=`、`+`、`-`、`@`、制表符、回车开头的单元格前加一个 `'`，防止公式注入（§11 第 4 条请 T03 写进导出实现）。
审计本身不含密钥值与模型内容（00 §7；T03 把已存密钥值从 `reference` 等字段里替换掉），所以导出也不含。

### 3.7 脱敏：harness 与 viewer 看到什么

规则以 T03 §4.4.4 为准，这里摘录：

| 调用方 | 可见范围 | 字段处理 |
|---|---|---|
| operator、host | 全部 | 原样 |
| harness | 必须带 `session`，且该会话由 harness 创建 | 原样，但 `data` 去掉 `uid`、`peer_pid` |
| viewer（`viewer.sock`） | 全部 | `summary` 置 `null`；去掉 `prev`；`data` 只保留下表的键，其余事件 `data = {}`；附 `"redacted": true` |

| viewer 白名单 | 保留的 `data` 键 |
|---|---|
| `call.authorized` | `effect`、`risk`、`reason_codes`、`tool`。未评级拒绝保留 `risk: null`，展示为“未评级” |
| `call.outcome` | `status`、`duration_ms` |
| `session.*` | `origin`、`mode`、`reason` |
| `model.request` | `provider`、`model`、`status`、`tokens_in`、`tokens_out` |
| `exec.*` | `exit_code`、`duration_ms`、`profile` |
| `approval.*`、`change.*`、`generation.*` | `kind`、`decision`、`generation`、`ring`、`direction` |
| `change.refused` | `data` 的键只有 `code`、`ring`、`tainted`、`paths_count`（不是上面 `change.*` 那一行的键；`data` 里的 `paths`、`session`、`proposer` 从不给）；记录顶层的 `session` 与主体和每条记录一样照给 |
| `generation.activated` | 同上一行，另加 `source`、`overlay`（`kept` / `dropped`）、出厂层升级冲突项的两个数 `conflicts`、`conflicts_unlisted` 与 `conflicts_exact`（是否确切）、`rederived`（之后的启动按元数据补写的记录为 `true`）；`conflict_paths` 是路径、`overlay_dropped` 是原因，都不给（T08 发布项 30） |
| `generation.pinned` | `generation`、`pinned`（只有这两个；不是上面 `generation.*` 那一行的键） |
| `secret.*` | `name` |

原则：viewer 是图形桌面里的面板，`agent` 也读得到，所以没有命令行、路径、主机、URL、备注、标题、理由与污点来源；白名单默认拒绝，新事件不登记就什么都不给。
viewer 不能导出（`POST` 在只读接口上不存在）。

### 3.8 资源与延迟指标

| 指标 | 量的是什么 | 采集 | 暴露在 |
|---|---|---|---|
| 主体组与服务的内存、CPU | §3.3 | 请求到来时读 cgroup 或 `/proc`，不做后台采样 | `GET /v2/services`、console 第 6 屏 |
| 主体组 PSS、容器工作集、空闲 CPU | 与 T17 §4.5 相同 | `andromeda-env` 的共享实现，以 root 读 `smaps_rollup` 与 cgroup | `doctor --footprint`（§3.10） |
| `authorize` | `/v2/sessions/{id}/authorize` 处理函数从读完请求体到写完响应，**含**审计与会话日志的落盘等待（T03 §4.9.2 第 ⑧ 步） | 内存直方图 | `GET /v2/services` 的 `latency` |
| `evaluate` | T02 `evaluate` 本身 | 同上 | 同上 |
| `gateway_overhead` | 网关自己增加的时间：收到请求到向上游发出请求头，加上收到上游首字节到向下游写出首字节（T05 埋点） | 同上 | 同上 |

直方图为 64 个对数分布的桶，覆盖 10 µs 到 60 s；保留“最近 5 分钟”（5 个一分钟桶轮转）与“自启动以来”两份，只在内存里，重启清零。
`authorize` 的 p99 对照 02 §10 的 5 ms（目标值）；它与 `evaluate` 的差主要是落盘等待，T03 的 `Batched` 持久性就是为这个预算设的。v0.2 不提供 Prometheus 等外部格式（§10 第 1 条）。

### 3.9 日志布局与轮转

```text
$ANDROMEDA_HOME/logs/                 0750 andromeda:andromeda-operators
├── andromedad.log  .1 … .5           守护进程的诊断日志；同时写到 stderr（容器里进入平台日志，VM 里进入 journald）
├── <服务名>.log    .1 … .5           被监督进程的 stdout 与 stderr（T04 §4.6），如 lisa.log
├── startup-failure.json              最近一次启动失败的说明（F07 §3.5）；成功启动后删除
└── rescue.log      .1 … .2           rescue 在审计写不进去时的镜像记录（T10 §4.8）
```

| 项 | 规定 |
|---|---|
| 权限 | 文件 0640，属主 `andromeda`，组 `andromeda-operators`；`lisa`、`agent` 读不到 |
| 轮转 | 写入者自己做，不依赖 logrotate：超过 10 MiB 时 `.4 → .5`、…、当前 → `.1`，重新打开；`rescue.log` 为 1 MiB × 3 |
| 上限 | 每个日志最多 60 MiB；`cli` profile（守护进程 + `lisa`）约 120 MiB，`gui` profile 每多一个服务加 60 MiB |
| 格式 | `andromedad.log` 沿用 [`andromeda-taskd/src/main.rs`](../../../crates/andromeda-daemon/src/main.rs) 的 `tracing` 文本格式：`2026-12-03T15:04:05.123Z INFO andromeda_daemon::supervisor: service lisa ready pid=412`，级别由 `ANDROMEDA_LOG` 控制。服务日志每行前加时间与流标记：`2026-12-03T15:04:05.123Z E <原文>`；超过 16 KiB 的行切开 |
| 内容禁区 | 守护进程不记录密钥值、网关令牌、模型请求与响应的正文；验收门 G-D2 的标记搜索覆盖整个 `logs/` |

日志不是审计：没有哈希链，轮转会丢弃旧内容。回答“发生了什么”用审计，“为什么出错”看日志。

### 3.10 足迹自检

`andromeda doctor --footprint` 用与 CI 足迹门（T17 §4.5）相同的分组、指标与预算，在机器内部给出同样的判定；VM 形态的足迹门本来就靠它输出 marker 行（T17 §4.5）。

- **预算**：T17 的 `tests/footprint/budgets.toml` 是唯一来源（02 §10 的 MB 按 MiB 解释，`calibrated = false` 时都是目标值）。
  镜像构建时由 T12 原样复制到 `/usr/lib/andromeda/footprint/budgets.toml`，`doctor` 读这一份（§11 第 2 条）。
- **以 root 运行时**：调用 `andromeda-env` 的共享实现，读每个进程的 `/proc/<pid>/status`（UID）与 `smaps_rollup`（PSS）、容器 cgroup 的 `memory.current`、`memory.stat`、`cpu.stat`，
  得到各组 PSS、整机工作集与空闲 CPU；VM 的 `base` 组 =（`MemTotal − MemAvailable`）− 其余各组 PSS 之和（T17 §4.5）。
- **非 root**：读不到别的 UID 的 PSS，退回 `GET /v2/services` 的数值，PSS 各项记 `skip` 并注明“需要 root”，工作集与 CPU 照常判定。

步骤：

1. 判断是否空闲：`tool` 组没有进程、最近 60 秒没有 `model.request`、没有正在应用的变更。不空闲时依赖空闲的各项记 `skip`，并提示“当前不空闲，结果仅供参考”。
2. 按 `budgets.toml` 的 `[idle.<profile>]`，每 `interval_seconds` 采样一次，共 `window_seconds`（缺省 5 秒 × 24 次）；各组取窗口内 PSS 的最大值，CPU 取平均值，与 T17 的判定方式一致。
3. 逐项比较：各组 `pss_bytes`、`working_set_bytes`、`cpu_percent_of_one_core`；余量 = 内存限额 − 工作集；授权 p99 取 `GET /v2/services` 的 `latency.since_start.authorize`，
   样本少于 100 次记 `skip`；启动时间 = `lisa` 的首次 `ready_at` − 守护进程 `started_at`（不含容器运行时与内核启动），对照 `[startup]`。镜像体积只在 CI 判定，`doctor` 不报。

```console
$ sudo andromeda doctor --footprint
…（doctor 的常规输出）…
足迹自检 · profile cli · 限额 2000m / 6.0 GiB · 空闲 ✔ · 窗口 120 s · 预算未校准（目标值，02 §10）
项               实测          预算          结果
kernel PSS       36.2 MiB      ≤ 50 MiB      ✔
harness PSS      231.0 MiB     ≤ 350 MiB     ✔
base PSS         3.1 MiB       ≤ 200 MiB     ✔
tool PSS         0             = 0           ✔
工作集           288.0 MiB     ≤ 600 MiB     ✔（余量 5.72 GiB）
空闲 CPU         0.8%          ≤ 1.0%        ✔
授权判定 p99     3.1 ms        ≤ 5 ms        ✔（9,822 次）
启动到可对话     3.4 s         ≤ 5 s         ✔（不含容器运行时）
```

`--json` 时在 T10 给出的形状上增加 `"footprint": {"profile","form","idle","window_seconds","calibrated","items":[{"name","measured","budget","unit","status","note"}]}`；
超预算的项同时以 `footprint.<名称>` 出现在 `checks` 里（`fail`），退出码因此为 8。

## 4. 端到端流程

```text
andromeda doctor
 ├─ 本地：版本、UID 与组、PATH 解析、/proc 可读性、终端权限
 ├─ GET /v2/health ── 失败 ──► 离线分支：socket 是否存在、pid 文件、$ANDROMEDA_HOME/VERSION、
 │                              logs/startup-failure.json（可读时）；若为 root 再运行 /usr/bin/andromedad --check 并转述；退出码 3
 ├─ GET /v2/whoami、/v2/posture、/v2/services、/v2/models/providers（按主体可用者）
 └─ --footprint：§3.10 → 汇总 checks → 人读或 --json

andromeda audit verify（在线）
 └─ POST /v2/audit/export {"format":"ndjson"} → 首行 → 逐行执行 §3.5（内存只留上一条的哈希）→ 末行核对 → 下一条的 prev 或 health 的链尾
```

## 5. 状态与数据

| 数据 | 位置 | 持久 | 所属 |
|---|---|---|---|
| 审计分段、`head.json`、`anchors.jsonl`、`quarantine/` | `kernel/audit/` | 是；默认保留 90 天或 1 GiB（T03 §5） | T03 |
| 健康汇总、上一次的资源采样、延迟直方图 | 守护进程内存 | 否，重启清零 | T04、T05 |
| 诊断日志 | `logs/` | 是，按大小轮转 | T04、T10 |
| 足迹预算 | `tests/footprint/budgets.toml` → 镜像内 `/usr/lib/andromeda/footprint/budgets.toml` | 随镜像 | T17、T12 |
| 镜像身份 | `/usr/lib/andromeda/image.json` | 随镜像 | T12 |

## 6. 失败与边界

### 6.1 失败路径

| 情况 | 行为 |
|---|---|
| 审计写不进去（磁盘满） | T03 写者进入失败态：一切写入被拒，GET 与导出仍可用；`health.status = audit_unwritable`。状态码 T04 §4.12 写 503、T03 §4.7.3 暂用 500，待 00 §4.4 统一（T03 §10 第 2 条） |
| 查询扫描到限 | `scanned_limit_hit = true`，按 `next` 续查；不返回错误 |
| 校验中途分段不可读 | 记 `parse_error`（带分段名），继续下一段；结论为失败 |
| 读不到 cgroup | 用 `/proc` 的 RSS，`source = "rss"`；连 `/proc` 也读不到时 `memory_bytes = null`，`doctor` 记 `skip` |
| 日志写失败 | 只在 stderr 报一次，不影响服务，不拒绝请求（日志不是审计） |
| 长轮询期间守护进程重启 | 客户端重连；游标不变，不漏记录 |

### 6.2 排查手册

| 症状 | 先运行 | 输出说明什么 | 下一步 |
|---|---|---|---|
| 任何命令都报“找不到控制接口” | `andromeda doctor` | 离线分支：socket 不存在、`startup-failure.json` 写明第几步失败 | 按 F07 §3.5 的对应条目修；容器里看 `docker logs <容器>`，VM 里看 `journalctl -u andromedad` |
| 报 401 `principal_unknown` | `andromeda whoami`、`id` | 当前 UID 不是 root、也不在 `andromeda-operators` | `usermod -aG andromeda-operators <用户>` 后重新登录 |
| LISA 不回话 | `andromeda services list` | `lisa` 为 `backoff` 或 `failed`；`health.status = safe_mode` | `tail -n 100 /var/lib/andromeda/logs/lisa.log`；F07 §4.6 运行手册 A |
| LISA 回话但每次都说模型出错 | `andromeda keys test` | 某服务商 401、404 或连不上 | 401：`andromeda keys add <服务商>`；路由坏了：F07 运行手册 B |
| 模型请求被拦 429 | `andromeda usage` | 某维度用尽 | 调预算（Ring 1 放宽，需确认）或等下一周期（F05） |
| 工具调用一直被拒 | `andromeda audit query --kind call.authorized --session <ID> --limit 5` | `data.reason_codes` | `deny_rule`：看拒绝原因里的规则 id；`posture_violation`：`andromeda doctor`；`budget_exhausted`：`andromeda usage`；`no_grant`：该来源的会话不可询问；或 LISA 自己的出网到它的列表外主机（T02 §4.11 第 9b 步），按原因消息里的补救做（个人姿态下只到得了清单主机；条目或模板要求确认；其余经变更把主机加进 `[[egress]]`） |
| 工具调用一直卡住 | `andromeda approvals list` | 有待定事项 | 在 console 处理；无人处理时它按时过期并被拒（F04 §3.5） |
| `sandbox_unavailable` | `andromeda services list` | `spawner` 不是 `ready` | 容器：看 `andromeda-init` 的输出；VM：`systemctl status andromeda-sandbox`；降级原因见 `andromeda doctor` |
| `doctor` 报姿态降级 | `andromeda doctor --probe` | T07 的原始探测：缺哪项内核能力或权限 | 按 T07 的平台说明补权限，或接受降级 |
| `health.status = audit_unwritable` | `df -h /var/lib/andromeda` | 状态卷满 | 清 `cache/`；导出旧审计后按 T03 的保留策略处理；不要手工删 `kernel/audit/` |
| `audit verify` 失败 | `andromeda audit verify --json` | `problems` 给出序号与分段 | 先 `andromeda audit export /safe/place.ndjson` 保全；`torn_tail` 只是崩溃残行；`chain_broken` 按安全事件处理，隔离见 T03 §4.4.3 |
| 改了能力之后行为不对 | `andromeda gen list`、`andromeda gen diff <旧> <新>` | 当前代际的来源与差异 | `andromeda gen rollback --previous` |
| 内存吃紧或 OOM | `sudo andromeda doctor --footprint`、`andromeda services list` | 哪个组、哪个服务超预算 | `tool` 组：agent 负载本身，调执行限额；`harness` 组超预算：记录并报告（路线图 R1） |
| 授权变慢 | `andromeda doctor --footprint` | `authorize` p99 超 5 ms 而 `evaluate` 正常 | 多为落盘慢：查磁盘；`tool` 组在刷请求时 T04 的限速会生效 |
| 紧急停止中 | `andromeda doctor` | `stopped` 一项为警告 | 确认原因后 `andromeda resume`（F07 §3.9） |
| 守护进程起不来 | `sudo andromeda rescue status` | 状态卷、版本、权限、最近故障 | F07 §3.5 与运行手册 C |

## 7. 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 | cgroup v2 可读时用 cgroup；`andromedad.log` 同时进入容器日志；CI 的足迹从宿主侧测（T17），`doctor` 在内部测，两者分组一致 |
| Linux VM | `andromedad` 的 stderr 进 journald；`base` 组含内核与 systemd（T17 §4.5） |
| FreeBSD | 没有 cgroup：按 UID 汇总，用 `sysctl kern.proc` 等价接口；`rctl` 的累计值是否可用待核实（T15） |
| macOS 应用 | guest 内同 Linux；宿主应用经宿主通道读 `health` 与 `services` 在菜单栏显示状态（T14） |
| Android | 单 UID，没有主体组可分：`groups` 只有一个 `app` 组，`doctor` 如实标注降级（T16） |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F06-A1 | 守护进程运行 | 分别以 operator、`lisa`、`agent` 调 `GET /v2/health` | 都是 200，响应体相同且符合 §3.2 | — |
| F06-A2 | 同上 | 以 `agent` 调 `GET /v2/services`、`GET /v2/audit` | 都是 403 | G-S1 |
| F06-A3 | 一个 harness 会话产生了 10 条记录 | harness 不带 `session` 查询；带别的会话；带自己的会话 | 前两次 403；第三次只返回该会话的记录，`data` 不含 `uid`、`peer_pid` | — |
| F06-A4 | viewer 可用 | 查询含 `execute` 与 `network_request` 的记录 | `summary` 为 `null`，`data` 只含白名单键；输出里搜不到命令行与主机名 | G-S2 |
| F06-A5 | `audit tail -f` 在跟随 | 产生一条新记录 | 1 秒内打印出来（目标值 100 ms） | — |
| F06-A6 | 一份完整的审计 | 改中间某条的一个字节；删中间一条；删掉一个中间分段；守护进程运行中截掉最后一条后在线校验 | 依次报 `chain_broken`、`seq_gap`、`segment_gap`、`tail_mismatch`；退出码 8 | G-C2 |
| F06-A7 | 同上 | 不做修改地在线、直接、文件三种模式校验 | 都通过；三者的条数一致 | G-C2 |
| F06-A8 | 某条 `summary` 以 `=HYPERLINK(` 开头 | 导出 CSV | 该单元格以 `'` 开头 | — |
| F06-A9 | — | 导出 NDJSON，去掉首末行后与分段文件逐行比较；用 `--file` 校验 | 逐字节相同；校验通过 | — |
| F06-A10 | 录入带标记的假 key，跑一轮对话与工具调用 | 在 `logs/` 与导出的审计里搜标记 | 搜不到 | G-D2 |
| F06-A11 | `lisa` 持续输出日志 | 写满 10 MiB | 轮转为 `.1`，最多保留到 `.5`，权限 0640 | — |
| F06-A12 | 2 CPU / 6 GiB 的 VM，空闲 | `sudo andromeda doctor --footprint --json` | 各组与 T17 宿主侧测量的分组一致；人为调低镜像内 `budgets.toml` 的一项后该项 `fail`、退出码 8 | G-A1 |
| F06-A13 | `andromedad` 停止 | `andromeda doctor` | 退出码 3；输出 socket 状态、`VERSION`、最近一次启动失败的步骤 | G-C2 |
| F06-A14 | 1000 次授权后 | `GET /v2/services` | `latency.authorize.count ≥ 1000`，p50 ≤ p90 ≤ p99 ≤ max | G-A1 |

## 9. 涉及的技术模块与工作项

| 模块 | 工作项 | 本文追加的内容 |
|---|---|---|
| T03 | T03-5、T03-11、T03-14、T03-15 | 无新增接口；CSV 公式注入转义；`wait_seconds` 上限 25 |
| T04 | T04-3、T04-6、T04-13 | `health`、`services` 响应体；延迟直方图；日志写入与轮转；`startup-failure.json`；`ready_at` |
| T05 | 网关 | `gateway_overhead` 埋点 |
| T06 | 执行器 | 为各主体组与被监督服务建可识别的 cgroup 并公开路径 |
| T07 | 姿态、`andromeda-env` | `posture` 一段与 `--probe`；与 T17 共用的足迹分组与计算 |
| T10 | T10-6、T10-11、T10-14 | `doctor` 检查项与 `--footprint`；`audit tail|query|verify|export` 的映射 |
| T12、T17 | 镜像、CI | 把 `budgets.toml` 复制进镜像；VM 足迹门调用 `doctor --footprint --json` |

## 10. 未决问题

1. 是否提供 Prometheus 文本格式的 `GET /v2/metrics`。v0.2 默认不开 TCP 控制监听，外部采集器要经 socket 或 sidecar，需求不明确。倾向：v0.2 不做。
2. `authorize` 的落盘等待：T03 的 `Batched` 允许断电丢最多 10 ms 的 L0–L2 放行记录（T03 §9 第 2 条）。若最终要求每次 fdatasync，5 ms 的 p99 在网络块存储上很可能达不到，需 M0 实测后与 T03 一起定。
3. 离线截尾无法发现（§3.5）。是否要求守护进程定期把链尾摘要写到状态卷之外（宿主应用、远端），留给威胁模型 v1。
4. 审计默认保留 90 天或 1 GiB（T03 §5）在 `cli` 镜像的磁盘预算里是否合适，需要 M1 用真实会话测每天的记录量。

## 11. 对共享约定的修改建议

| # | 涉及 | 建议 | 目前按什么写 |
|---|---|---|---|
| 1 | 00 §4.3 | `GET /v2/audit` 注明 `after_seq` + `wait_seconds` 长轮询（同 T10 §10 第 1 条、T03 §10 第 4 条）；`/v2/health` 的说明改为“存活、版本、镜像、紧急停止、安全模式、代际、待确认数、审计链尾、磁盘” | §3.2、§3.4 |
| 2 | 00 §3.1、T12、T17 | 镜像内登记 `/usr/lib/andromeda/footprint/budgets.toml`，构建时从 `tests/footprint/budgets.toml` 原样复制，供 `doctor --footprint` 使用 | §3.10 |
| 3 | 00 §3.3 | `logs/` 下的文件清单：`andromedad.log`、`<服务名>.log`、`startup-failure.json`、`rescue.log` 及轮转规则 | §3.9 |
| 4 | T03 §4.8 | `wait_seconds` 上限从 30 改为 25（T10 §4.2：守护进程单连接读超时 30 秒，长轮询要留余量）；CSV 导出对以 `= + - @`、制表符、回车开头的单元格加 `'` | §3.4、§3.6 |
| 5 | T06 | 为 `kernel`、`harness`、`tool` 三组以及每个被监督服务建立 cgroup 并公开路径（与 F04 §11 第 13 条同一件事） | §3.3 |
| 6 | T10 §4.6.2 | `doctor --json` 的形状增加 `footprint` 键（§3.10）；`doctor --footprint` 需要 root 才能给出 PSS | §3.10 |
| 7 | T04 §4.6 | 被管进程记录 `ready_at`（最近一次进入 `Ready` 的时间），供启动时间统计 | §3.3 |
