# F07 · 恢复、救援与更新

> 所属：功能模块。里程碑：M2（自动回滚、安全模式、启动计数、`rescue`、`state export|import`、迁移框架），M3（VM 与 macOS 应用的升级路径），M5（发布候选上的升级与降级演练）。
> 先读：[00 共享约定 §3.3](./00-conventions.md)、[T04 §4.3、§4.6、§4.9、§4.11](./T04-daemon.md)、[T08 §4.8–§4.10](./T08-harness-capability-store.md)、
> [T10 §4.6.6、§4.6.9、§4.8](./T10-cli-console.md)、[目标架构 §3、§5.2](../02-target-architecture.md)、[平台 §2.5、§5.4](../03-platforms-and-packaging.md)。
> 相关：[T03](./T03-runtime-storage.md)（迁移与审计的离线接口）、[F03](./F03-self-modification.md)、[F06](./F06-audit-observability.md)（排查手册）。
>
> 陈述分级：带仓库路径的是**现状**；标“待核实”“目标值”的按 [00 §9.3](./00-conventions.md)；其余都是**设计**。示例输出里的数字、ID、时间是示意。

## 1. 用户故事与范围

> 作为操作员：一次糟糕的修改、一次镜像升级或一次崩溃之后，我不需要 LISA、也不需要懂内部格式，就能用几条命令把机器带回能用的状态，
> 并且清楚知道丢了什么、没丢什么。

范围内：故障分类与各自的恢复；坏代际与已知良好代际；安全模式；启动计数；没有可达模型；`andromedad` 起不来时的说明；状态卷迁移；
容器、VM、macOS 应用的镜像升级；状态导出与导入；从迁移前备份还原；出厂重置；紧急停止；运行手册。对应验收门 G-C2。

范围外：代际与变更管线的内部机制（T08）；`rescue` 与 `state` 命令的实现与菜单（T10 §4.8、§4.6.9）；审计存储（T03）；镜像构建（T12、T14、T16）。

## 2. 前置条件

- 在线恢复：操作员身份（F04 §2）。直接模式（`rescue` 的大部分步骤、`state`）：root，且守护进程没在运行（能拿到 `kernel/.lock`，T10 §4.8）。
- 容器形态：`andromedad` 连续失败后 `andromeda-init` 让容器保持存活（T04 §4.11），所以 `docker exec` 总能进去。
- 迁移与还原需要状态卷有余量（§3.6）。

## 3. 用户可见行为

### 3.1 故障分类与恢复总表

| # | 故障 | 如何发现 | 自动恢复 | 人工恢复 |
|---|---|---|---|---|
| 1 | 变更生效后验证失败 | T08 §4.8 第 9 步 | 回到第 N 代，变更 `rolled_back` | 无需 |
| 2 | 变更生效后关键服务崩溃循环 | 监督器（T04 §4.6） | 进入安全模式；当前代际未标记良好时回滚到已知良好代际并重试（§3.3） | 运行手册 A |
| 3 | 某个代际让 `andromedad` 自己启动失败或崩溃 | 启动计数（§4.1） | 同一代际连续 3 次启动失败后改用已知良好代际 | `rescue rollback` |
| 4 | LISA 与代际无关的崩溃循环（磁盘满、镜像缺陷） | 同 2 | 进入安全模式；回滚无效后停在安全模式 | 运行手册 A、D |
| 5 | 没有可达模型 | `doctor` 的 `providers` 项、`model.request` 的失败状态 | 无：不静默换服务商（02 §7.1） | 运行手册 B |
| 6 | `andromedad` 起不来（配置、账户、权限、版本、迁移、审计、端口） | stderr 与 `logs/startup-failure.json`（§3.5） | 无：拒绝启动是设计 | 运行手册 C、D |
| 7 | 特权助手缺失 | 启动第 11 步 | 守护进程照常启动，姿态降级，执行类请求 `sandbox_unavailable` | F06 §6.2 |
| 8 | 磁盘满、审计写不进去 | `health.status = audit_unwritable` | 拒绝产生审计的操作（T04 §4.12） | 清理空间；F06 §6.2 |
| 9 | 迁移失败 | 启动第 4 步 | 无需：`prepare` 只写暂存区，可见内容与 `VERSION` 不变；拒绝启动（T03 §4.2） | 报告缺陷；换回旧镜像 |
| 10 | 升级后想回到旧版本 | 旧镜像报 `volume_too_new` | 无 | 7 天内 `rescue restore-backup`（运行手册 D）；之后用升级前的 `state export` |
| 11 | 怀疑被入侵或行为异常 | 人 | 无 | 紧急停止，运行手册 E |
| 12 | 误删了想要的能力、或“待复核”代际 | `gen list` | 无 | `gen rollback`、`gen mark-good` |
| 13 | 换机器、重建状态卷 | — | — | 运行手册 F |

### 3.2 坏代际与已知良好代际

- 验证失败即回滚，不需要人（T08 §4.8）。回滚本身验证也失败时停在回滚后的代际并标为未验证，关键服务不可用则进入安全模式（T08 §4.12）。
- “已知良好”指 `generations/good` 指向的代际：观察期（`harness.toml` 的 `auto_mark_good_after_minutes`，默认 30）内每个关键服务一直报告 `Ready`、其间没有重启即自动标记，或操作员 `gen mark-good`。
  自动标记由 `andromedad` 做（发布项 50）：当前代际已验证、健康状态为 `ok`、没有未完成的日志、服务已起来且每个关键服务都报告 `Ready`、其间没有重启（两次查看之间的重启也算），按单调时钟连续满观察期（当前代际 `harness.toml` 里的长度）才标记，守护进程重启后重新计时；审计 `generation.marked_good` 记 `by: "system"`。漂移收编的代际不会被自动标记（T08 §4.10）。
- 回滚生成新代际，代际号不回退（T08 §4.10）；回滚用的是**当前镜像**的出厂层（T08 §4.1）。
- 第 1 代（出厂）永不被清理，`factory-reset --level harness` 就是回滚到它（§3.8、§11 第 6 条）。

### 3.3 LISA 崩溃循环与安全模式

`lisa` 是唯一内置的关键服务（代际里的服务也可声明 `critical = true`，T04 §4.6）。关键服务在 `crash_loop_window_seconds`（默认 300）内重启 `crash_loop_max_restarts`（默认 5）次即进入 `Failed`，
系统进入**安全模式**：若当前代际未标记良好，先自动回滚到已知良好代际再试一次；仍不行就停下来等人（流程见 §4.3）。停下来时用户看到的是：
该服务 `failed` 且不再自动重启；调度器暂停；模型网关、控制接口、非关键服务照常；`health.status = safe_mode`；`doctor` 报失败项；console 顶栏常亮提示。
标记跨重启保留。退出安全模式有三种方式：

| 方式 | 命令 | 标记何时删除 |
|---|---|---|
| 在线重试 | `andromeda services restart lisa` | 内核收到请求即删除并拉起；再次崩溃循环会重新写入 |
| 在线回滚 | `andromeda gen rollback --last-good` 或 `andromeda gen rollback <N>` | 新代际验证通过（`lisa.health`）后删除 |
| 直接模式 | `sudo andromeda rescue clear-safe-mode`（菜单第 7 项） | 立即删除文件；下次守护进程启动时正常拉起 |

`rescue clear-safe-mode` 只删除 `kernel/safe-mode` 这一个文件，不改代际、不动启动计数（T10 §4.8 的表）。

### 3.4 没有可达模型

LISA 连不上任何模型时无法经对话自修复（02 §3）。原因与恢复：

| 原因 | `andromeda keys test` / `doctor` 显示 | 恢复 |
|---|---|---|
| key 无效或被撤销 | `✘ 鉴权失败（HTTP 401）` | `andromeda keys add <服务商>` |
| 默认路由指向没有 key 的服务商 | `secret_missing` | 录入该 key，或 `andromeda rescue reset-routes` |
| 一次 Ring 1 变更改坏了 `providers.toml` 或 `routes.toml` | 连接被拒、404、TLS 错误 | `andromeda gen rollback --previous`；或 `andromeda rescue reset-routes` |
| 出网被挡 | 超时 | 查网络与姿态（`doctor --probe`）；出网控制属 T06 |
| 预算用尽 | 429 `budget_exhausted` | F05 |
| 紧急停止中 | 503 `stopped` | `andromeda resume` |

`rescue reset-routes`：生成一个新代际，去掉 `models/providers.toml` 与 `models/routes.toml` 两个文件的覆盖，使其等于出厂层；**密钥不动**。
在线模式下是操作员提交并应用的等价变更（T10 §4.8；T02 要求批准时变更留着等待批准、什么都还不应用，说出要批准的审批项与之后的 `andromeda change apply`，也指出停掉守护进程后的直接模式）：两个文件中与出厂层不同的 `put` 出厂层的字节，出厂层没有的 `delete`，都已相等时什么都不提交；验证项 `model.route` 立即探测默认路由。
**两种模式的差别**：变更只能写入或删除，在线完成后两个文件**留着覆盖**，内容等于今天的出厂层；之后镜像更新若改了它们，覆盖优先、仍是这份内容，只在该代际的冲突项里列出（T08-14），输出会说明这一点。
直接模式（T08 的 `reset_routes`）去掉覆盖条目，此后跟随出厂层。要跟随以后的出厂更新，就停掉守护进程再运行一次；在线去掉条目的 `revert` 操作留到 v0.2.0 之后（T08、T10 §4.8）。
直接模式下不跑验证，留待下次启动（T10 §4.8）。之后若出厂路由用到的服务商没有 key，`doctor` 会指明该录入哪一个。

### 3.5 `andromedad` 起不来

T04 §4.3 规定任一步失败都拒绝启动并给出说明。本文定说明的形状：stderr 两行（守护进程文案为英文，T10 §4.9），同时尽力写 `logs/startup-failure.json`，
退出码按 sysexits 分三类，供 `andromeda-init`、systemd 与 `rescue status` 区分“重试无用”与“可以重试”。
`startup-failure.json` 只由取得 `kernel/.lock` 的启动写（T04 §4.3 现状）：第 1、2 步与锁被占用的失败只有 stderr。

```text
andromedad: startup failed at step 3 (state volume): /var/lib/andromeda/kernel/secrets/anthropic_api_key is mode 0644, must be 0600 or stricter (and 2 more)
  fix: sudo andromeda rescue fix-perms
```

```json
{"v":1,"at":"2026-12-03T15:40:11Z","step":3,"code":"kernel_permissions","exit_code":65,"andromedad_version":"0.2.0",
 "message":"/var/lib/andromeda/kernel/secrets/anthropic_api_key is mode 0644, must be 0600 or stricter (and 2 more)",
 "fix":"sudo andromeda rescue fix-perms"}
```

| 步 | `code` | 退出码 | 第一行的说明（`startup failed at step N (…): ` 之后） | `fix` |
|---|---|---|---|---|
| 1 | `config_unreadable` | 78 | `cannot read /etc/andromeda/andromedad.toml: <系统错误>` | 检查文件与 `ANDROMEDA_CONFIG` |
| 1 | `config_permissions` | 78 | `/etc/andromeda/andromedad.toml must be owned by root and not writable by group or others (found 0664 uid 0 gid 950)`；上层目录不合格时以 `directory ` 开头。第 1 步时账户库尚未载入，所以写数值 ID | `chmod 0644 …`（属主不对时前面加 `chown`） |
| 1 | `config_invalid` | 78 | `/etc/andromeda/andromedad.toml line 12: unknown field "foo" in [listen]` | 改正该行 |
| 1 | `core_dumps_on` | 78 | `cannot mark the process non-dumpable: <系统错误>`（或 `cannot set the core size limit to 0: …`） | 去掉对 `prctl`、`setrlimit` 的 seccomp 或 rlimit 限制后再启动 |
| 2 | `account_missing` | 78 | `account "lisa" (accounts.harness) does not exist` | 镜像缺陷（T12） |
| 2 | `running_as_root` | 78 | `refusing to run as root; start andromedad as account "andromeda"` | 经 `andromeda-init` 或 systemd 启动 |
| 2 | `tool_is_operator` | 78 | `account "agent" (accounts.tool) is a member of "andromeda-operators"; kernel, tool and harness accounts must never be operators`（UID 为 0 时写 `has uid 0`） | `gpasswd -d agent andromeda-operators` |
| 2 | `account_collision` | 78 | `accounts "lisa" and "agent" share uid 951; kernel, harness and tool must be separate users`（两个组同 GID 时写 `groups … share gid …`） | 镜像缺陷（T12） |
| 2 | `wrong_account` | 78 | `running as uid 1000; start andromedad as account "andromeda" (uid 950)` | 经 `andromeda-init` 或 systemd 启动 |
| 3 | `instance_running` | 75 | `another process holds /var/lib/andromeda/kernel/.lock (pid 812)` | 停掉它；`rescue` 此时也不能进直接模式 |
| 3 | `volume_owner` | 65 | `/var/lib/andromeda/kernel is owned by uid 1001, expected "andromeda" (uid 950)` | `sudo andromeda rescue fix-perms` |
| 3 | `kernel_permissions` | 65 | `/var/lib/andromeda/kernel/secrets/anthropic_api_key is mode 0644, must be 0600 or stricter (and 2 more)` | 同上 |
| 4 | `volume_version_invalid` | 65 | `/var/lib/andromeda/VERSION is not a single integer` | `rescue status` 后人工判断 |
| 4 | `volume_unversioned` | 65 | `/var/lib/andromeda/VERSION is missing but kernel/ is not empty; refusing to guess the schema` | 同上（T03 `MigrationError::Unversioned`） |
| 4 | `import_pending` | 65 | ``/var/lib/andromeda/.import-5e0c… holds an import in progress or interrupted; run `sudo andromeda state import --resume` to finish or roll it back`` | 停机后 `sudo andromeda state import --resume`（T10-18：完成或撤销那次导入，不读导出包） |
| 4 | `volume_too_new` | 65 | `state volume schema 2 is newer than this andromedad supports (up to 1); refusing to start so the volume is not damaged` | 换回较新的镜像，或运行手册 D |
| 4 | `insufficient_space` | 65 | `migration 1→2 needs 2 × 412 MiB free; 310 MiB available` | 腾出空间（T03 的预检） |
| 4 | `migration_failed` | 65 | `migration 1→2 ("<名称>") failed in phase prepare: <错误>; the volume is unchanged (VERSION 1); details in kernel/migrations/journal.json` | 报告缺陷；换回旧镜像 |
| 4 | `migration_failed` | 65 | ``migration 1→2 ("<名称>") failed in phase commit: <错误>; VERSION is still 1; start this release again to finish the commit, or undo it with `rescue restore-backup`; details in …`` | 修好原因（如磁盘）后再启动同一镜像；或在一次性容器里 `rescue restore-backup` 撤销后换回旧镜像。**不要直接换回旧镜像**：卷可能已有一半是新格式 |
| 4 | `migration_failed` | 65 | ``migration 1→2 stopped in the middle of its commit; start the release that began it to finish it, or run `rescue restore-backup` to undo it``（旧镜像遇到提交到一半的卷） | 同上 |
| 4 | `migration_failed` | 65 | ``an interrupted `rescue restore-backup` (2→1) is in progress; run it again before starting``（journal 处于 `undo`） | 在一次性容器里重跑 `rescue restore-backup` |
| 5 | `signing_key_invalid` | 65 | `/var/lib/andromeda/kernel/keys/signing.key is not a 32-byte seed in lowercase hex`（读不了时 `cannot use …: <系统错误>`；已在用的卷上 `keys/` 还在而文件不见了时 `… is missing on a volume that is already in use; …`）；文件不会被覆盖或重新生成 | 从备份恢复 `kernel/keys/`，或 `rescue factory-reset --level all` 重新开始 |
| 6 | `audit_unwritable` | 65 | `cannot append to the audit log: No space left on device` | 腾出空间 |
| 6 | `audit_chain_broken` | 65 | `audit chain broken at seq 31877 (segment kernel/audit/00000000000000000001.jsonl)` | `sudo andromeda rescue audit-verify` 定位；隔离按 T03 §4.4.3（`[audit] on_broken_chain = "quarantine"` 时不会失败，而是隔离后以降级姿态继续） |
| 6 | `storage_unreadable` | 65 | `cannot open the session logs: <错误>`（或 `the usage ledger`、`the migration journal`、`the storage writer`） | `andromeda rescue status`；腾出空间或修好权限后再启动 |
| 7 | `posture_config_invalid` | 78 | `[posture] force_kind: only "" or "personal" (an override can only tighten the kind), found "disposable"`（第 1 步的配置校验已拒绝这种值，这里只是兜底） | 改部署配置的 `[posture]` |
| 7 | `posture_unrecordable` | 65 | `cannot record the posture: the audit log refused posture.determined: <错误>`（或环境报告收集不了、摘要算不出）。第 7 步在会话服务之后执行（T04 §4.3） | 腾出空间；`andromeda doctor` 看姿态 |
| 8 | `no_usable_generation` | 65 | `no usable generation: current 17 is corrupt (object 77ab… missing) and good 15 cannot be materialized` | `rescue factory-reset --level harness` 或 `restore-backup`（回退到 `good` 接上之前，`good` 不是当前代际时 `good` 没有试过，提示的是 `rescue rollback --last-good`，T04 §4.3 现状） |
| 8 | `boot_count_unwritable` | 65 | `cannot write /var/lib/andromeda/kernel/boot.json: <系统错误>`：启动记不下自己，崩溃循环就会无人察觉（#345 评审） | 检查 `kernel/` 的属主与剩余空间，`sudo andromeda rescue fix-perms` |
| 9 | `builtin_policy_invalid` | 65 | `built-in policy /usr/lib/andromeda/policy/builtin.toml does not compile: <错误>` | 镜像缺陷 |
| 9 | `generation_policy_invalid` | 65 | `generation 17 (current): its policy does not compile with the built-in rules: <文件与错误>`（内置规则单独能编译，加上当前代际的 `policy/*.toml` 才失败；读不了这个目录也是）。T04 §4.3 要求此时按第 8 步回退，回退接上之前拒绝启动 | `good` 不是当前代际时：`rescue rollback --last-good`；否则出厂默认有误是镜像缺陷，overlay 有误用 `rescue factory-reset --level harness` |
| 10 | `gateway_bind` | 69 | `cannot listen on 127.0.0.1:7780: address in use` | 找出占用端口的进程 |
| 10 | `secrets_config_invalid` | 78 | `[secrets]: <错误>`，或 `[secrets] backend = "host" is not available in this build` | 改正部署配置的 `[secrets]` 段 |
| 10 | `secrets_unavailable` | 65 | `cannot open the secret store /var/lib/andromeda/kernel/secrets: <错误>` | `sudo andromeda rescue fix-perms`；文件损坏时从备份恢复 `kernel/secrets/` |
| 10 | `secrets_unavailable` | 65 | `/var/lib/andromeda/kernel/secrets/lisa_web_token is not 64 lowercase hex characters; remove it and a new one is created`，或 `… has other names (hard links)`、`… is a symbolic link`、`… is not a regular file`（T05 §9 第 8 条） | 删除 `kernel/secrets/lisa_web_token`（有硬链接时连同它的其他名字），LISA 下次启动时重新生成；属主或权限不对（第 3 步通常已先拦下）时 `sudo andromeda rescue fix-perms` |
| 10 | `builtin_providers_invalid` | 65 | `/usr/lib/andromeda/providers/builtin.toml does not compile: <错误>` | 镜像缺陷（T12） |
| 10 | `sessions_unavailable` | 65 | `cannot start the session service: <错误>`（或 `the approval broker`、`the kernel context`、`the change service`）。会话服务在第 10 步打开密钥库之后启动（它的密钥扫描要用密钥库，T04 §4.3 现状） | `andromeda rescue status`；腾出空间或修好 `kernel/approvals/`、`kernel/sessions/` 的权限后再启动 |
| 12 | `socket_in_use` | 75 | `/run/andromeda/andromedad.sock is in use by another process` | 同 `instance_running` |

退出码 78（配置）与 65（数据）表示重试无用：`andromeda-init` 遇到它们不再按退避重启，直接保持容器存活等操作员；VM 的 systemd 单元以 `RestartPreventExitStatus=65 78` 达到同样效果（§11 第 3 条）。
75、69 与崩溃（信号、panic）照 T04 §4.11 退避重启。成功启动（第 14 步）后删除 `startup-failure.json`。

### 3.6 状态卷迁移

机制由 T03 §4.2 定义（v0.2.0 的 `CURRENT_VOLUME_VERSION = 1`，还没有任何迁移；第一条将是 1 → 2）。操作员看到的规则：

- **只向前**：守护进程只把卷从低版本迁到自己的 `CURRENT`，从不降级；卷比程序新时拒绝启动（`volume_too_new`）。
- **迁移不会把卷弄成半截**：每一级先 `prepare`（只写 `kernel/migrations/work/<to>/`），再 `commit`（一组幂等的 `rename`，被替换的原文件移进
  `kernel/migrations/backup/<from>/`），最后原子写 `VERSION`。`prepare` 失败时可见内容与 `VERSION` 都没变，守护进程带着 `journal.json` 里的错误拒绝启动；
  `commit` 中途崩溃则同一镜像下次启动重跑 `commit`，而不认识这一级迁移的旧镜像拒绝启动，只能用 `rescue restore-backup` 撤销半个提交。所以没有“迁移失败后自动还原”这一步，也不需要。
- **迁移只改 `kernel/`**：不碰 LISA 域、工作区与审计记录，路径上不跟随符号链接（T03 §4.2）。
- **空间预检**：可用空间小于待迁移数据量的 2 倍时直接失败（`insufficient_space`）。
- **可撤销的窗口**：`backup/<from>/` 在新版本第一次成功启动后保留 7 天（T03），这段时间内 `rescue restore-backup` 可以撤销迁移（§4.5）；之后只能用升级前做的 `state export`。
  因此**每次换镜像之前先做一次 `state export`**（运行手册 F 的前半段）。
- **审计**：`volume.migrated` 在启动第 6 步审计打开后补写（T03 §4.2）。本文要求迁移永不改写已有审计记录，否则撤销迁移会破坏哈希链（§11 第 8 条）。

### 3.7 镜像升级

原则是“换镜像，保留状态卷”（03 §2.5）。新镜像第一次启动时会自动迁移（如需）、生成 `factory_update` 代际、重放 agent 装过的系统软件包（§4.4）。
容器这一行由 [`tests/images/test-upgrade.sh`](../../../tests/images/test-upgrade.sh) 在每次镜像检查与发布里从上一个正式版本实际走一遍，升级与退回各一次（T12 §6）。`state export` 与 `restore-backup` 不在其中。

| 形态 | 升级 | 回到旧版本 |
|---|---|---|
| 容器 | 先 `state export`（守护进程停止时）→ `docker pull` 新标签 → `docker stop -t 45`（`andromeda-init` 最多等 30 秒，T12 §4.6 建议 45）→ 用同一组卷 `docker run` 新镜像 → `docker exec … andromeda doctor` | 没迁移过：直接用旧镜像 `docker run`；迁移过：运行手册 D |
| VM | `systemctl stop andromedad andromeda-sandbox` → 关机 → 换系统盘镜像，状态盘不动 → 开机 | 换回旧系统盘；迁移过则先在新系统盘上 `systemctl mask andromedad`，做完 `rescue restore-backup` 再换盘 |
| macOS 应用 | 应用自身的更新机制替换应用（内含新系统盘），状态盘原样挂上（03 §5.4）。宿主应用在新系统盘第一次启动 guest **之前**、VM 停止状态下，用 APFS 克隆给状态盘做一份写时复制副本，只保留最近一份（待核实：对稀疏磁盘镜像的克隆行为与空间占用，T14） | 装回旧版本应用，在宿主应用里选择“使用升级前的状态盘” |
| Android | 更新 APK；userland 在应用私有目录，逻辑同容器（T16） | 不支持降级安装；只能导出、重装、导入 |

### 3.8 出厂重置级别

`andromeda rescue factory-reset --level harness|lisa|all [--keep-workspace]`（T10 §4.8）。

| 级别 | 清掉什么 | 保留什么 | 运行方式 | 确认 |
|---|---|---|---|---|
| `harness` | 全部能力覆盖：生成一个内容等于第 1 代（出厂层、覆盖为空）的新代际，LISA 域的受跟踪文件随之对齐 | 密钥、审计、代际历史、LISA 的记忆、SOUL 与会话、工作区 | 在线（`POST /v2/generations/rollback {"to": 1}`）或直接模式 | `[y/N]` |
| `lisa` | `lisa/` 下除受跟踪配置外的一切：记忆、SOUL、会话、任务、LISA 自己的 Warden 状态；下次启动时按当前代际重新对齐受跟踪文件 | 密钥、审计、代际、Andromeda 域、工作区 | 只限直接模式 | 输入 `lisa` |
| `all` | `generations/`、`harness.d/`、`harness`、`lisa/`、`cache/`、`logs/`（`logs/rescue.log` 除外）；`kernel/` 下除 `audit/` 与 `.lock` 外的全部（密钥、内核签名密钥、已登记设备、会话、任务、待确认事项、变更、日程状态、用量、软件包重放记录、迁移暂存与备份、停止标志、安全模式标记、启动计数）；`workspace/`，除非 `--keep-workspace` | 审计（`rescue` 从不删除审计）、`VERSION`、`logs/rescue.log`（审计拒绝写入时 rescue 自己的记录） | 只限直接模式 | 输入 `factory-reset` |

`--keep-workspace` 只对 `all` 有意义，与其他级别同用时忽略并提示。每个级别开始前追加 `rescue.invoked`（`data.args` 列出将删除的顶层路径）；删除都是幂等的，中断后重跑同一命令即可完成。
`all` 之后的第一次启动等同首次启动：生成新的内核签名密钥、第 1 代、空的 `lisa/`，审计链在原链之后继续。

### 3.9 紧急停止与恢复

语义沿用 T04 §4.9，本节是面向操作员的完整说明。

| | 紧急停止会 | 紧急停止不会 |
|---|---|---|
| 进程 | 经特权助手终止全部 `agent` 身份的进程（进行中的 `exec` 以信号结束，记 `exec.finished`）；停止 `lisa` 与全部代际声明的服务（TERM，宽限之后 KILL：`lisa` 是部署配置的 `stop_grace_seconds`，其余是各自清单的 `grace_seconds`） | 停止 `andromedad` 自己与特权助手 |
| 网络 | 模型网关拒绝一切请求，进行中的流被切断 | 撤销已经发出的外部请求 |
| 计划 | 调度器暂停，错过的触发不补跑 | — |
| 数据 | 写 `kernel/stopped` | 删除任何数据、回滚代际、关闭会话、作废信封 |

停止期间仍可用的端点（T04 §4.5）：全部 GET、`/v2/stop-all`（再次停止，返回当前状态，补上前一次没完成的部分）、`/v2/resume`、`/v2/secrets` 的全部方法、`/v2/generations/rollback`、`/v2/approvals/{id}/decide`（只能拒绝）、`/v2/audit/export`；其余返回 503 `stopped`。
待确认事项照常计时，到期即拒绝。停止状态跨重启保持（启动序列跳过第 13、14 步）。重复的 `stop` 返回当前状态，不再写审计。

- 入口：`andromeda stop [--reason <TEXT>]`（不提问，立即生效）；console 第 7 屏按两次 `S`；macOS 菜单栏与 Android 通知上的“紧急停止”（host）。守护进程本身无响应时的最后手段：
  容器 `docker stop`，macOS 应用的“强制停止虚拟机”（T14）。
- 恢复：`andromeda resume`（输入确认码，T10 §4.6.6）→ 删除标志，重新执行启动序列第 13、14 步，审计 `resume`；响应体与停止相同的形状，`{"stopped":false,"since":null,"by":null}`。
  恢复不会自动关闭会话：怀疑会话被注入时先按运行手册 E 处理，再恢复。直接模式下 `rescue clear-stop` 删除标志文件。
- 目标值：从 `stop` 返回到全部 `agent` 进程消失 ≤ 2 秒。

## 4. 端到端流程

### 4.1 启动时的恢复决策

启动序列第 8 步（T04 §4.3）展开为：

```text
有未完成的 apply.journal          → 按日志把 LISA 域还原到 current（T08 §4.8 崩溃恢复）
读 kernel/boot.json {generation, attempts}
  generation == current 且 attempts ≥ 3 且 current ≠ good → 激活 good（新代际，来源 rollback），审计 generation.rolled_back
  否则 attempts += 1（generation = current），fsync
有 kernel/safe-mode               → 按 §4.3 第 2 步的条件决定是否回滚；不回滚则标记第 13 步跳过该关键服务
current 不可物化（对象缺失、摘要不符） → 回退到 good；good 也不行 → no_usable_generation
……第 9–14 步……
第 14 步完成且 60 秒内没有关键服务 Failed → attempts = 0
因表中已知原因干净退出（§3.5 的各个 code） → 退出前 attempts -= 1：这些失败与代际无关，不应促成回滚
```

于是只有崩溃（panic、信号）和代际相关的失败会累计启动次数，端口被占之类的问题不会让系统莫名回滚。

现状（T08，Track B，#345 评审后）：andromedad 第 8 步按上面的顺序实现（[`start_recovery.rs`](../../../crates/andromeda-daemon/src/start_recovery.rs)，细节见 T04 §4.3 第 8 步的现状）。与上文的差别：
- **回退的方式**：`attempts ≥ 3` 且当前代际不是 `good` 时，这次内核自己的崩溃循环进入安全模式（服务名 `andromedad`），由 §4.3 第 2 步的决定经同一个回滚端口回退到 `good`。这样每个代际只试一次，要人时有待处理项。
- **计数读不了时**：挪开并按已达阈值计；计数或标记写不进去时拒绝启动（`boot_count_unwritable`）。进入安全模式的那次启动把计数清零；稳定后（60 秒内标记没有新增服务）计数清零，`andromedad` 也从标记里放开，这次循环的安全模式结束。
- **清零的起点**：第 14 步还没有，所以从第 12 步开始服务算起（第 13 步紧随其后），60 秒内没有关键服务失败（标记没有新增服务）即清零。
- **退回计数**：在清零之前优雅停止（TERM），或第 12 步绑不上套接字，也退回本次计数。前者既不是崩溃也与代际无关，后者是 F07-A6。
  启动途中收到的 TERM 也算：信号处理在进程开始时就装好，早于第 8 步的计数（以前到第 12 步才装，那之前的 TERM 直接结束进程，算一次启动失败，连续三次会进入安全模式）。
  启动再走至多 10 秒（`boot::STOPPED_START_GRACE`），走完就写 `daemon.stopping` 并以 0 退出，走不完就截断，同样以 0 退出；两种情况都退回计数，什么都不提供服务。
- **被打断的激活**：保持 `current`，补写记录，没有验证结果的不回滚（不经 #244 的门槛）。验证记录为失败的变更由 `system` 回滚（T08 §4.8 第 9 步）。
- **当前代际不可物化**：启动拒绝（`no_usable_generation`），提示回滚到 `good`（`rescue rollback --last-good`，CLI 入口随 #373 落地）；这次回滚不读损坏的当前代际，底层函数有测试证明能走通（T08 §4.10，协调方 2026-12-13）。**留到 v0.3 的**：不经人自动回退到 `good`，它要经 #244 的门（生产是 `AskFirst`），而回退之前也没有可用的视图让启动继续。
- **启动时的验证**：当前代际没有验证结果、来源是变更或出厂层更新时，内核开始服务之后验证它（T04 §4.3 第 8 步）。变更的代际失败就回滚；出厂层更新失败不回滚（回滚用当前镜像的出厂层，只会做出相同的内容），失败记录是给人的待处理项（健康检查里看得到要等 #385）。人能做的：覆盖出问题时，在当前代际上提交修正的变更并经人批准（今天就能做）；或 `rescue factory-reset --level harness`（随 #373 落地）回到只有出厂层的代际，再把修正作为变更重新应用，不要回滚到带覆盖的那一代（会把失败的覆盖不经验证带回来）；`rescue rollback --last-good` 在这里没用；镜像本身有问题时按 §5 与运行手册 D 换回上一个镜像（手工）。

### 4.2 迁移

T03 §4.2 的 `ensure_volume`，从操作员角度展开：

```text
v = VERSION
v 不存在：kernel/ 下 T03 的目录里没有文件 → 首次初始化；有 → volume_unversioned
journal 处于 commit、from == v 且 to > CURRENT → migration_failed（旧镜像不在提交到一半的卷上运行）
v == CURRENT → 若 journal 有 done_pending_audit，交第 6 步补写 volume.migrated
v >  CURRENT → volume_too_new
v <  CURRENT → 预检：可用空间 ≥ 2 × 待迁移数据量，否则 insufficient_space
               for 每一级 from → to = from + 1：
                 journal {from,to,phase:"prepare"} → prepare（只写 migrations/work/<to>/；同时写 backup/<from>/manifest.json，§5.2）
                 journal phase:"commit" → commit（rename：原文件 → migrations/backup/<from>/，新文件 → 原位）→ 原子写 VERSION = to
                 journal phase:"done_pending_audit"
               prepare 失败 → 保留 journal（含错误）与 VERSION，migration_failed；下次启动清空 work/<to>/ 重做
               commit 中途崩溃 → 下次启动重跑 commit（幂等）
新版本第一次成功启动满 7 天 → 删除 migrations/backup/<from>/
```

### 4.3 安全模式的进入与退出

```text
关键服务进入 Failed
 1  写 kernel/safe-mode（§5.1），审计 service.exited（data.safe_mode = true）
 2  current 未标记良好 且 good 存在且 ≠ current 且 marker.auto_rollback.attempted_for ≠ current
      → 回滚到 good（T08 §4.10 的启动时回退路径，来源 rollback），跑验证
        lisa.health 通过 → 删除标记，审计 generation.rolled_back；结束
        失败          → marker.auto_rollback.result = failed，落到第 3 步
 3  停在安全模式：该服务保持 Failed；调度器暂停；health.status = safe_mode
守护进程启动时发现标记 → 按第 2 步的条件决定是否回滚；不回滚则第 13 步不拉起该服务
退出：services restart <名> → 删除标记并拉起 │ 回滚后的代际验证通过 → 删除标记 │ rescue clear-safe-mode → 删除文件
```

现状（T04-12 第一、二部分，T04 §4.6）：标记、进入、启动时的决定与回滚、退出与健康状态已实现；标记读不了时按处于安全模式处理，所有关键服务都不拉起，只有关键服务的重启能清除它。
关键服务的崩溃循环要等启动序列第 13 步运行监督器后才会触发进入。与上面流程的差别与补充（#311 review）：

- **第 1 步**在失败服务自己的任务里做（监督器的 `OnCritical`）：先写标记，再审计这条 `service.exited{safe_mode: true}`，不经可能丢消息的通道。标记写不进去时内存里照样处于安全模式（`health.status = safe_mode`）。
  第二个关键服务失败时加入同一个标记（§5.1 的 `services`），不覆盖前一个；`services restart <名>` 只放开它自己，最后一个放开时删除标记。
- **第 2 步的条件**另加一条：`current` 本身就是回滚到 `good` 的代际（来源 `rollback`、`to = good`）时不回滚。否则 LISA 因与代际无关的原因（磁盘满）崩溃时，每次 `lisa.health` 通过、标记删除后又会回滚一次，每次生成一个新代际。
- **回滚**是 T08-11 的 `fallback_at_start`（#244），经 T04-12 第二部分的适配器（`FallbackToGood`），**只在启动时做**（第 9 步之前）。
  运行中的内核不回滚，也不记为尝试过，留给下一次启动：T04-11 第二部分的重载端口之前，它接不住新代际的规则、服务与日程，回滚到它底下只会让它继续执行刚离开的那一代。它自己的条件（T08 §4.10）：
  - 只在不需要人时回退：要撤销的每一代都由 harness 或 system 提出，且回到 `good` 的变更是 T02 允许 `system` 不经询问就做的。否则什么都不改，回答 `NeedsPerson {good, why}`：
    停在安全模式，标记记下 `result = needs_person` 与 `why`，这就是给人的待处理项。它在 `GET /v2/health` 的 `safe_mode.needs_person`（`{generation, to, why}`，viewer 看不到 `why`；F06 §3.2 的现状）。
    `doctor` 的显示随 Track C（T10），控制台的待处理列表随控制台；在它们接上之前，看得到它的只有 `/v2/health` 与 0600 的标记文件。
  - **偏差：生产中的闸门从不放行**（`AskFirst`）。"T02 允许"要对回到 `good` 的变更跑 V5–V12 再问 T02，两样在守护进程里都还没接上（T08-7 第二部分），除了直接允许都算否；
    所以生产中 T08-11 本会做的回退都回答 `NeedsPerson`（`why` 是它的原话），由人回滚（`rescue rollback --last-good`）。协调方已接受 v0.2.0 以此过渡（2026-12-12），条件见 T04 §4.6 的 T04-12 现状。
    这次 `NeedsPerson` 也记下 `attempted_for`，可 T02 没被问过：升级到有真正闸门的构建后，留下的标记仍挡住对该代际的回退（fail safe），要人处理。
    换掉 `AskFirst` 的前提：启动时的应用日志恢复已接上（T04 §4.3 第 8 步的待办），闸门跑 V5–V12 并问 T02，审计失败与中途崩溃的路径有测试（T04 §4.6）。
  - 问 T08-11 之前，先按第 8–10 步检查启动能否接受叠在现装出厂层上的 `good`（规则、`harness.toml`、模型文件）；不能就不回退（记为 `failed`，说明原因），免得之后每次启动都在第 9 步失败。
  - 不再回退（`AlreadyFellBack`）：已为 `current` 回退过、上一次回退失败，或 `current` 本身就是回退到 `good` 的结果。回退不动软件包。
  - 返回 `drift_pending`（LISA 写了扫描还没处理的受跟踪内容）时先跑漂移扫描：LISA 的技能正文按 T08-13 收编（带污点），再问一次；其他漂移不在这里还原，挡在路上就不回退（记为 `failed`），由启动时的 P4 或人处理。
  - 做成后先审计 `generation.rolled_back`，再确认应用日志（`acknowledge`）。
- **这次尝试**在回滚之前写进标记（`result = started`），中途崩溃也只算一次；交给 #244 的却是写入之前的 `auto_rollback`（`attempted_for`、`result == failed`），否则它会对这次尝试本身回答 `AlreadyFellBack`。
- **启动时的回滚**在第 9 步之前：规则是回滚后代际的。此时 LISA 还没运行，`lisa.health` 不可能通过，所以回滚做成后标记保留（`result = rolled_back`），不拉住任何服务，
  第 13 步在 `lisa` 就绪后调用 `SafeMode::lisa_ready` 才删除标记；LISA 先崩溃循环则记为 `failed`，按第 3 步停住。运行中的回滚（随 T04-11 第二部分），验证里有 `lisa.health` 通过就直接删除。
- **进入与退出串行**：回滚期间到来的 `services restart` 等回滚结束再清除，回滚的最后一次写入不会把标记写回来。
- **退出由人的重启触发**：`POST /v2/services/{name}/restart` 先放开服务（删除标记），再拉起它；放不开（标记或审计写不了）时答 503，服务不拉起，安全模式保持。内核自己的重启（重载、恢复）不清除标记。

### 4.4 镜像升级后的首次启动

```text
第 4 步   VERSION < CURRENT → 迁移（§4.2）
第 8 步   出厂层摘要与当前代际记录的 factory_digest 不同 → 生成 factory_update 代际并验证（T08 §4.1；冲突处理见 T08 §4.12）
第 13 步之前（拉起 lisa 之前）：比较 /usr/lib/andromeda/image.json 的 build_id 与 kernel/packages/state.json 记下的值（T12 §4.12）
            相同 → 照常
            不同，或没有记录而 packages.toml 非空 → 按清单顺序重放：apt 包经特权助手的 apt 通道以 root 安装
                   （T06 §4.4.3；通道关闭时由 andromeda-init --apply-apt 在启动阶段安装，T04 §4.11）；
                   npm、pip、cargo 包经执行器 package-install 档位以 agent 安装
                   已批准过的包不再询问；装不上的记审计、doctor 告警，不阻止启动，也不回滚代际
                   （回到上一代际也不会让新根文件系统里多出这些包）→ 写回 state.json
```

### 4.5 从迁移前备份还原

`sudo andromeda rescue restore-backup [<NAME>]`，只在直接模式（T10 §4.8）。它做的是**撤销已提交的迁移**，依据是 T03 留下的
`kernel/migrations/backup/<from>/` 与本文要求随之写下的 `manifest.json`（§5.2）。`NAME` 是目标 schema（即某个 `<from>`），缺省为当前 `VERSION − 1`。

| 步 | 动作 | 失败时 |
|---|---|---|
| 1 | 列出 `migrations/backup/*/manifest.json`：`from → to`、提交时间、创建它的版本、文件数；`journal.json` 若处于 `prepare` 或 `commit`，说明“有一次未完成的迁移”，并说明撤销会先把它还原（停在 `prepare` 的直接丢弃，停在 `commit` 的按清单撤销已做的部分，`VERSION` 不变） | 没有可撤销的迁移也没有未完成的迁移：说明“已超过 7 天或从未迁移，只能用升级前的 `state export`”，退出 4 |
| 2 | 校验：从当前 `VERSION` 到 `NAME` 的每一级都有清单；清单里每个被移走的文件都在 `backup/<from>/` 中、是普通文件且 sha256 相符；路径都在 `kernel/` 内且父目录不是符号链接；`NAME` 不低于本程序能读的最低版本 | 拒绝，不改任何东西（T03 的码为 `restore_refused`，T10 据此给出退出码） |
| 3 | 要求输入 `restore` 确认；追加审计 `rescue.invoked`（`action = "restore_backup"`，带当前 `VERSION` 与 `NAME`） | 审计写不进去：不执行（`--without-audit` 见 T10） |
| 4 | 从高到低逐级撤销：journal 记 `{from,to,phase:"undo"}` → 清单里迁移新建的文件移到 `migrations/undone/<to>-<UTC 时间>/` → 被替换的原文件从 `backup/<from>/` `rename` 回原位 → 原子写 `VERSION = from` | 中断后重跑同一命令：journal 记着进度，每个 `rename` 都幂等 |
| 5 | 打印下一步：应当用支持该 schema 的镜像启动；“用更新的镜像启动会再次迁移” | — |

现状偏差（T10-17，#326）：T03 的 `restore_backup` 在一次调用里先校验再撤销，没有只校验的入口，所以 v0.2 的 `rescue restore-backup` 在第 3 步（确认与 `rescue.invoked`）之后才做第 2 步的校验；
被拒时什么都不改，但审计里已有一条 `rescue.invoked`。T03 提供只校验的入口后改回上表的顺序（T03 §9 第 7 条）。

审计与 `lisa/` 不参与撤销：迁移不改写审计（§3.6），也不碰 LISA 域。局限要写清楚：迁移之后由新版本**新写入**、旧版本不认识的数据（例如新格式的会话记录）不在清单里，
撤销后由旧版本按各模块的损坏规则处理（T03 §4.3.4：会话日志损坏即关闭并保留证据）。所以撤销应在发现问题后尽快做。

### 4.6 运行手册

**A · LISA 起不来，系统在安全模式**

```console
$ andromeda doctor
服务       lisa failed · gateway ready · spawner ready
代际       18（rollback → 15，未标记良好）· 最近已知良好 15
紧急停止   未启用 · 安全模式 是（15:40:11Z 起：lisa 在 300 秒内退出 5 次，exit 1；已自动回滚到 15，仍失败）
检查 13 项：10 通过，1 警告，2 失败
$ tail -n 20 /var/lib/andromeda/logs/lisa.log
2026-12-03T15:40:10.871Z E Error: ENOSPC: no space left on device, open '/var/lib/andromeda/lisa/sessions/…'
```

日志指向变更（模块缺失、配置解析失败）→ `andromeda gen rollback <更早的良好代际>`；指向磁盘、内存等环境问题 → 先修环境；指向镜像本身 → 运行手册 D 换回旧镜像。修好后：

```console
$ andromeda services restart lisa
已清除安全模式标记，lisa 正在启动。
$ andromeda services list            # 期望 lisa 为 ready、窗口内重启 0
```

守护进程也起不来时用直接模式：`sudo andromeda rescue` → 菜单 2（回滚到最近已知良好代际）→ 菜单 7（清除安全模式标记）→ `q`，再按提示重启容器或 `systemctl start andromedad`。

**B · 没有可达模型**

```console
$ andromeda keys test
anthropic   ✘ 鉴权失败（HTTP 401）：key 无效或已撤销。重新录入：andromeda keys add anthropic
$ andromeda keys add anthropic
Anthropic API key（输入不回显）:
已保存为 anthropic_api_key。正在探测 anthropic … 通过（HTTP 200，212 ms）
```

key 没问题而路由坏了：

```console
$ sudo andromeda rescue reset-routes
在线模式。将以 operator 身份提交并应用变更：models/providers.toml、models/routes.toml 恢复为出厂内容，密钥不变。继续？[y/N] y
代际 21 已激活（变更 …）：模型路由回到出厂的内容，代际通过了验证。
```

出厂层在用户设置路由之前没有默认（`chat`）路由，所以这一代的 `model.route` 不适用：验证结果里记为跳过（`skipped: "no_default_route"`，T08 §4.8，发布项 46），而不是失败；
变更本身带 `removes_default_route` 警告（T08 V5）。重置之后 LISA 没有默认模型，重新运行 `andromeda setup` 选一个（它的探测会核对这条路由）。
（协调方 2026-12-14 的裁定：去掉基础代际默认路由的变更要求批准，发布项 47，#472）。这时在线形式按 T10 §4.8 让变更留着等批准：`andromeda approvals approve` 之后 `andromeda change apply`，退出 6；或改用直接模式。

**C · `andromedad` 起不来（容器）**

```console
$ docker logs andromeda --tail 4
andromedad: startup failed at step 3 (state volume): /var/lib/andromeda/kernel/secrets/anthropic_api_key is mode 0644, must be 0600 or stricter (and 2 more)
  fix: sudo andromeda rescue fix-perms
andromeda-init: andromedad exited with status 65 (permanent); not restarting, container stays up for rescue
$ docker exec -it andromeda andromeda rescue fix-perms --dry-run
将修改 3 项：
  chown -R andromeda:andromeda /var/lib/andromeda/kernel/secrets      （当前 1001:1001）
  chmod 0600 /var/lib/andromeda/kernel/secrets/anthropic_api_key      （当前 0644）
  chmod 0600 /var/lib/andromeda/kernel/secrets/openrouter_api_key     （当前 0644）
$ docker exec -it andromeda andromeda rescue fix-perms
已写入审计 rescue.invoked（seq 48323）。已修改 3 项。
$ docker restart andromeda && docker exec andromeda andromeda doctor; echo $?
…
0
```

状态卷被别的工具复制或由别的 UID 映射创建时最常见这一类。若 `kernel/` 目录本身权限过宽，`andromeda-init` 在它自己的第 3 步就会退出（T04 §4.11），
容器不会保持运行；此时停掉容器，像运行手册 D 那样用一次性容器运行 `andromeda rescue fix-perms`。

**D · 升级时迁移过状态卷，换回旧镜像后它拒绝启动**

```console
$ docker logs andromeda --tail 2
andromedad: startup failed at step 4 (state volume): state volume schema 2 is newer than this andromedad supports (up to 1); refusing to start so the volume is not damaged
  fix: run a newer andromeda, or undo the migration: andromeda rescue restore-backup
$ docker stop andromeda
$ docker run --rm -it -v andromeda-state:/var/lib/andromeda --entrypoint /usr/bin/andromeda andromeda:0.2.1-cli rescue restore-backup
可撤销的迁移：
  1 → 2   "<迁移名>"   提交于 2026-12-10 09:01 UTC   由 andromedad 0.3.0   替换 14 个文件、新建 3 个
将撤销到 schema 1。审计不变；迁移新建的文件移到 kernel/migrations/undone/2-20261211T100002Z。输入 restore 确认: restore
已撤销，VERSION = 1。请用支持 schema 1 的版本（0.2.x）启动；用 0.3.x 启动会再次迁移。
$ docker start andromeda
```

要点：守护进程所在的容器必须先停，否则 `andromeda-init` 会在撤销完成、释放锁之后立刻拉起；撤销放在一次性容器里做。
旧镜像的 `rescue` 能撤销新镜像做的迁移，前提是 `manifest.json` 的格式跨版本稳定（§11 第 8 条）。超过 7 天时改用升级前的导出：用一个新的空状态卷 `state import`（运行手册 F），再用旧镜像启动。

**E · 怀疑被入侵**

```console
$ andromeda stop --reason "可疑的外发请求"
$ andromeda audit query --since 2h --kind 'call.*' --kind 'exec.*' --kind 'change.*' --kind 'generation.*' --kind 'approval.*'
$ andromeda audit export /root/incident-20261203.ndjson && andromeda audit verify
$ andromeda gen list                       # 找“待复核”的代际与可疑来源
$ andromeda gen rollback 15                # 停止期间允许
$ andromeda keys add anthropic             # 轮换：先在服务商处撤销旧 key
$ andromeda resume
$ andromeda session close <ID>             # 关闭可疑会话（见 §11 第 4 条）
```

不确定 LISA 的记忆是否被污染时，停止守护进程后 `sudo andromeda rescue factory-reset --level lisa`。

**F · 换机器**

```console
# andromeda state export /backup/andromeda-2026-12-03.tar          （旧机器，守护进程已停；输出见 T10 §4.6.9）
# andromeda state import /backup/andromeda-2026-12-03.tar          （新机器：新状态卷，或刚做过 factory-reset --level all）
校验通过：格式 1 · schema 1 · 代际 17 · 审计 48,240 条（作为归档导入）· 树摘要一致
已导入。当前代际 17 已标为“待复核”。需要重新录入的密钥：anthropic_api_key、openrouter_api_key
下一步：启动 andromedad，然后 andromeda keys add anthropic、andromeda keys add openrouter
```

## 5. 状态与数据

### 5.1 安全模式标记

`kernel/safe-mode`（0600 `andromeda`，JSON）。`rescue clear-safe-mode` 删除的就是这个文件，只删它。

```json
{"v":1,"entered_at":"2026-12-03T15:40:11Z","service":"lisa","reason":"crash_loop",
 "restarts":5,"window_seconds":300,"last_exit":{"code":1,"signal":null},
 "generation":17,"good":15,
 "auto_rollback":{"attempted_for":17,"to":15,"generation":18,"result":"failed","failed_checks":["lisa.health"]}}
```

`auto_rollback` 为 `null` 表示没有尝试（当前已是良好代际，或没有 `good`）；`result` 取 `recovered`、`failed`。`attempted_for` 防止对同一代际重复回滚。

现状（T04-12，#311 review）：格式由 `crates/andromeda-daemon/tests/golden/safe_mode.json` 锁定，比上面多两个字段，上面的写法仍能读：

- `services`：标记拉住的全部关键服务，按失败先后，第一个就是 `service`（`service` 及其后各字段描述进入安全模式的那次失败）。没有这个字段时只拉住 `service`。
- `auto_rollback.why`：`result = needs_person` 时给人的说明（T08-11 的 `NeedsPerson.why`，原样）。
- `result` 取 `started`（回滚前写入；启动时发现它说明回滚中途停了，记为 `failed`、`failed_checks = ["interrupted"]`）、`rolled_back`（已回滚，等 `lisa.health`）、`failed`、`needs_person`。
  没有 `recovered`：`lisa.health` 通过时标记即被删除。回滚后、`lisa.health` 通过前又有关键服务崩溃循环，记为 `failed`，`failed_checks` 为 `<服务>.crash_loop`。
- 未知字段使标记读不了：按处于安全模式处理，拉住所有关键服务（fail closed）。
`rescue status` 的“最近一次故障”一行（T10 §4.8）由它与 `logs/startup-failure.json` 生成。

### 5.2 启动计数、软件包重放记录与迁移清单

| 文件 | 所属 | 内容 |
|---|---|---|
| `kernel/boot.json` | 本文、T04 | `{"v":1,"generation":17,"attempts":1,"last_attempt_at":"…"}`（§4.1）。回退的尝试记在安全模式的标记里，不在这里 |
| `kernel/packages/state.json` | T12 §4.12 提议、T08 | 上一次重放时的 `build_id` 与结果（§4.4） |
| `kernel/migrations/journal.json`、`work/<to>/`、`backup/<from>/` | T03 §4.2 | 迁移进度、暂存与被替换的原文件 |
| `kernel/migrations/backup/<from>/manifest.json` | 本文向 T03 提议 | 撤销迁移所需的清单，见下 |

```json
{"format_version":1,"from":1,"to":2,"migration":"<名称>","prepared_at":"2026-12-10T09:01:10Z","committed_at":"2026-12-10T09:01:12Z",
 "first_started_at":"2026-12-10T09:01:15Z","created_by":"andromedad 0.3.0",
 "moved":[{"path":"kernel/sessions/open/7c3e…/checkpoint.json","sha256":"…","mode":"0600"}],
 "created":["kernel/usage/v2/aggregates.json"],"created_dirs":["kernel/usage/v2"]}
```

`moved` 是 `commit` 移进 `backup/<from>/` 的原文件（相对 `$ANDROMEDA_HOME`，只会在 `kernel/` 内），`created` 是迁移新建、原先不存在的路径，`created_dirs` 是提交为它们新建的目录（撤销时删掉已空的）。清单在 `prepare` 阶段写好，格式跨版本稳定，
这样旧版本的 `rescue` 才能撤销新版本做的迁移：读取时忽略不认识的字段，不兼容的改动必须升 `format_version`。`committed_at` 在提交后、`first_started_at`
在新版本第一次成功启动时填上（此前为 `null`），7 天保留期从后者算起。`backup/<from>/` 里可能有密钥文件的旧版本，所以它只在 `kernel/` 之下，**永不进入导出包**。

导出包（§5.3）的树摘要 = 对包内每个普通文件按路径排序后逐行 `"<sha256>  <mode>  <size>  <相对路径>\n"` 取 sha256（不含 `EXPORT.json` 自身）。

### 5.3 状态导出与导入格式

`andromeda state export <PATH|-> [--include workspace] [--include sessions] [--no-audit]`、`andromeda state import <PATH|->`，都离线运行，要求 root 并持有 `kernel/.lock`（T10 §4.6.9）。
格式：不压缩的 POSIX tar（pax），单个顶层目录 `andromeda-state/`，第一个条目是 `EXPORT.json`。需要压缩或加密时由操作员用管道接自己的工具。

| 内容 | 默认 | 说明 |
|---|---|---|
| `VERSION`、`generations/`（全部代际、对象、`current`、`good`、`pinned.json`、`allocated`，不含 `.lock` 与中断写入留下的 `.<n>.tmp`、`.<n>.pruned`） | 包含 | — |
| `kernel/audit/` | 包含 | `--no-audit` 排除 |
| `kernel/usage/`、`kernel/tasks/` | 包含 | 预算计数延续；v0.1 任务记录。账本只到已验证的链头（末尾撕裂的半条不带），已折进快照的日文件不带 |
| `lisa/` | 包含 | 去掉 `sessions/` 与 T11 §4.12.1 列出的凭据与配对文件（下一行） |
| `lisa/` 与每个 `lisa/users/*/` 下的凭据与配对文件（T11 §4.12.1：`warden/` 的密钥库、`session-secret`、`devices.json`、`remote-link.json`、`accounts.json`、`otp.json`、`push.json`、`live-activities.json`、`sense/social/connector-accounts.json`、`mail/secrets.json`、`fleet/` 的身份、`config.env`） | **永不** | 没有包含它们的选项；按路径匹配、不跟随链接；输出只给每类的个数，不列路径 |
| `lisa/sessions/` 与每个 `lisa/users/*/sessions/` | 排除 | `--include sessions` 时包含（对话记录） |
| `workspace/` | 排除 | `--include workspace` 时包含 |
| `kernel/secrets/`、`kernel/keys/`、`kernel/migrations/`、`kernel/approvers.json` | **永不** | 密钥、内核签名密钥、可能含密钥旧版本的迁移备份、设备信任关系 |
| `kernel/sessions/`、`approvals/`、`changes/`、`scheduler/`、`packages/`、`stopped`、`safe-mode`、`boot.json`；`audit/quarantine/`；`harness.d/`、`harness`、`logs/`、`cache/` | 永不 | 运行态，或可重建 |

```json
{"format":"andromeda-state-export","format_version":1,"export_id":"5e0c…","created_at":"2026-12-03T16:00:00Z",
 "andromeda_version":"0.2.0","volume_schema":1,"includes":["generations","audit","usage","tasks","lisa"],
 "generations":{"count":17,"current":17,"good":15},
 "audit":{"records":48240,"first_seq":1,"last_seq":48240,"tail_sha256":"c1d9…"},
 "usage":{"records":5120,"last_seq":5120},"posture":{"posture":{"kind":"disposable",…},"digest":"…"},
 "secret_names":["anthropic_api_key","openrouter_api_key"],"excluded":{"lisa_secret_store":6,"lisa_sessions":31},
 "files":2210,"bytes":88213504,"tree_sha256":"…"}
```

`secret_names` 只有名称，导入后用来提示该重新录入哪些 key。`posture` 是源机器最后一条 `posture.determined` 记下的姿态，只作记录、输出里打印，导入时不比对（下次启动在目标机器上重新判定；导入的当前代际置“待复核”）。
`excluded` 是略去的文件按类计数（凭据只给个数）。代际内容原样导出：`channels.json`、`mcp.json` 里的字面密钥由变更流程的密钥扫描挡在仓外（T08 校验，`secret.rs`），那是启发式的，不是保证。
导出开始前追加审计 `state.exported`（§11 第 2 条），读到导出包里的任何内容之前同步写成；`data` 为导出 ID、包含的内容、各项计数与它自己的 seq，不含树摘要、大小与链尾（这条记录本身就在导出包里，§5.2 的摘要算不进它自己）。
写不成时拒绝，`--without-audit` 时改写到 `logs/rescue.log`（与 `rescue` 同一规则）。
一致性：离线、持有 `kernel/.lock`；迁移进行中（journal 不在 `done_pending_audit`）或有未完成的导入时拒绝；审计按启动第 6 步的方式打开（修复撕裂尾，链断裂时拒绝）；读代际仓期间持有它的锁。

**导入**的顺序与规则：

导入全程持有 `kernel/.lock`，守护进程因此不能在导入中途启动。从未启动过的卷没有锁：导入先建好 `kernel/` 与 `.lock`，属主为内核账户（取自部署配置）。

1. 目标卷必须是空的，或只有出厂状态：`generations/`、`kernel/usage/`、`kernel/tasks/` 各自不存在，或只是一次首次启动留下的（只有第 1 代即出厂代际、它是当前与 `good`、没有固定的；
   账本没有记录也没有快照；没有任务记录），并且 **`lisa/` 里只有出厂重置或一次全新启动留下的内容**：重置会删的（`andromeda_harness::apply::untracked_lisa`，
   与 `clear_untracked_lisa` 同一份保留清单与同一种遍历，空跑不删），减去守护进程启动时写入的（`DriftGuard::before_lisa` 的顺序，都用它自己的代码）：
   P2 是 `prepare_lisa_home` 写入时用的同一份清单 `andromeda_lisa::seed_files` 与 `SEED_DIRS`（每次启动前都会重写的固定文件 `config.env` 与 `.home/` 里的那些，内容不论；
   Warden 规则种子 `warden/rules.json` 须与写入的逐字节相同；占位文件 `mcp.json`、`channels.json`、`heartbeat.json` 有代际仓之后算受跟踪的，内容归代际，
   没有代际仓时须与写入的逐字节相同）；P3 是 `andromeda_lisa::p3_files`，与守护进程 P3 用的 `andromeda_lisa::p3` 同一份渲染（同样的已安装模板、T11 默认的钩子档、
   `[approvals] call_ttl_seconds` 推出的时限、路径与本程序版本），`plugins/andromeda/` 下的插件与 `skills/` 下的系统技能须逐字节相同，`plugins/andromeda/` 整棵不存在也可以
   （重置会删掉它），多一个、少一个或内容不同都算用户状态（`plugins` 类）；插件清单的 `version` 不是本程序版本时另说明卷升级时没有重置（同样提示 `factory-reset --level lisa`，#424 评审）；
   没有代际仓（从未启动）时 `plugins/andromeda/` 必须不存在。P3 的输入（钩子档与时限）取自 `andromeda_lisa::P3Inputs`，守护进程与导入同一处；
   `call_ttl_seconds` 按守护进程的检查读，不合格的拒绝、不拿默认值顶替。
   什么都不剩才合格（协调方对 #424 的裁定：与 `generations/`、`usage/`、`tasks/` 一样，启动留下的算出厂状态）。这几份清单都不在导入里另写一遍。否则拒绝，提示先做 `all` 级重置。
   `lisa/` 不合格时的拒绝按类给出个数（配对、设备、Warden 存储、Warden 规则、账户、记忆、会话、其他凭据、改过的设置、插件、其他文件），不列文件名，提示 `sudo andromeda rescue factory-reset --level lisa`，`--yes` 也越不过；
   能命名的几类在取锁之前就查（卷上什么都不变，连锁里的 pid 都不写），其余在锁内对照当前代际的跟踪路径再查一遍。
   这三处、`lisa/` 与 `VERSION` 整体替换，审计日志保留。
2. 暂存之前先看卷上的空间（导出包的字节数加 64 MiB 余量，按非特权写者可用的 `f_bavail`；以及足够的 inode，按 `f_favail`，`f_files` 为 0 的文件系统不计 inode）；读的过程中文件数、字节数一超过 `EXPORT.json` 所说就拒绝，目录数不超过文件数的两倍加 65536。
   先完整读一遍：`format_version` 受支持；`andromeda_version` 不比本程序新；`volume_schema` 不高于本程序的 `CURRENT`（较低则下次启动时按 §3.6 迁移）；条目只能是普通文件与目录、路径都落在上表允许的前缀内、
   没有 `..`、绝对路径、符号链接、硬链接与设备文件，导出包不该有的（凭据、草稿、未包含的部分）一律拒绝；树摘要与文件数、字节数一致；对象文件的 sha256 等于文件名。
   解到暂存目录之后再以本程序的类型全部读一遍：代际仓能像守护进程那样打开（每代的元数据、清单与对象，指针都指向存在的代际），审计归档的链完整，账本的链完整且没有撕裂尾，任务记录都读得了，
   与 `EXPORT.json` 的计数一致。任一不符即拒绝，删掉暂存目录，目标卷不变。
3. 解到 `$ANDROMEDA_HOME/.import-<export_id>/`，属主与权限按 00 §3.3 设置（导出包按角色记属主，导入映射到部署配置的账户；工作区的组必须解析得到，不拿内核账户的组顶替；
   工作区里任何条目都不能让其他人可写，导出时去掉这一位，导入时有这一位的拒绝）。
   校验通过后、记录导入之前，先查完一切能事先知道的（#424 评审）：暂存目录里没有的部分（例如导出包没有 `kernel/`）就不移动；导出包含工作区时目标的工作区必须为空；
   要挪开的现有目录都不能是挂载点（`rename` 会 EBUSY）；每个目标目录都要能从暂存目录 `rename` 进去再挪回来（用一个探测文件试，另一个文件系统或挂载点会 EXDEV）。任一不符即拒绝，不写记录，删掉暂存目录。
   然后 journal 转为“记录中”，追加导入记录 `state.imported`（每次导入只写一次：重跑时按导入 ID 在链尾找它），journal 转为“放置中”，再逐个 `rename` 到位：
   被替换的旧内容（包括旧的 `lisa/`）先移进暂存目录的 `old/`，导入完成之后才随暂存目录删掉；`VERSION` 取导出包的 `volume_schema`，最后一个到位。
   某一步移动失败时逐步撤回（journal 转为“撤回中”，并记下失败原因）：已放好的移回暂存目录，旧内容从 `old/` 放回原处，目标卷回到导入之前，再追加一条 `state.imported`，
   `data` 为 `export_id`、`outcome: "rolled_back"`、`imported_seq`（指向前一条导入记录）与 `error`（那一步为什么失败），删掉暂存目录并报告失败。
   中途断电或出错时运行 `sudo andromeda state import --resume`（不读导出包）：“暂存中”的撤销，“记录中”的找到记录就接着放置、找不到就撤销，“放置中”的接着完成，
   “撤回中”的接着撤回并写那条撤回记录（每次导入只写一次：按导入 ID 在整条链里找这次导入最近的那条 `state.imported`，已是撤回记录时不再写；“记录中”找导入记录也是这样）；
   journal 读不了时拒绝并保留暂存目录（ADR 0007：读不了的东西不删），由人查看后处理。
   有中断的导入时，带导出包运行 `state import` 在取锁之前就拒绝并提示先 `--resume`，不查 `lisa/`（那时的 `lisa/` 可能已是导出包的）；`rescue factory-reset` 也拒绝并给出同样的提示，
   免得清掉导入已放好的内容；查不出有没有中断的导入时同样拒绝，不当作没有。暂存目录存在期间守护进程拒绝启动（§3.5 `import_pending`）。
   删除暂存目录时不进入挂载点（另一个文件系统的东西）：遇到就停下报错。全部到位、暂存目录已改名 `….done` 之后才删不掉的，只是残留：如实报告导入已完成、
   残留在哪里，清掉原因后 `--resume` 再删，不撤回。改名之后目录同步失败的也不撤回：如实报告导入已到位、最后一步可能经不起崩溃，提示检查磁盘后 `--resume`
   （崩溃后无论暂存目录是哪个名字，`--resume` 都能完成；在那之前守护进程拒绝启动）。
4. 审计不并入现有链：放到 `kernel/audit/imported/<export_id>/`（与 T03 的 `quarantine/` 一样不参与链校验），可用 `andromeda audit verify --file` 单独校验；
   空卷上没有现有链时，导入记录 `state.imported` 就是新链的第一条；已有链时继续追加（§11 第 2 条）。
5. 当前代际的元数据置 `tainted = true`（待复核）：这些能力是在另一台机器上批准的。
6. 打印需要重新录入的密钥名。下次启动生成新的内核签名密钥。

## 6. 失败与边界

| 情况 | 行为 |
|---|---|
| `rescue` 时守护进程在跑但不应答 | 拿不到锁，打印 PID，不提供强行继续（T10 §4.8） |
| 撤销迁移或出厂重置中途断电 | 重跑同一命令：撤销按 `migrations/journal.json` 的 `undo` 进度继续，重置的删除是幂等的；`VERSION` 与 `current` 始终原子写 |
| 导出包被篡改 | 树摘要或对象摘要不符，导入拒绝；摘要被一并重算的，由代际仓、审计归档、账本的校验与 `EXPORT.json` 计数的比对拒绝 |
| 导入中途断电 | 暂存目录与 journal 留着，守护进程以 `import_pending` 拒绝启动；`sudo andromeda state import --resume`：尚未记录的撤销，已记录或已在放置的接着完成，撤回中的接着撤回，审计记录不重复写 |
| 导入放置时某一步移动失败 | 逐步撤回，目标卷回到导入之前（旧的 `lisa/` 也放回），记一条 `outcome: "rolled_back"` 的 `state.imported`，报告失败；事先能查的（工作区非空、挂载点、跨文件系统）在记录之前就拒绝 |
| 导出到状态卷本身所在的文件系统且空间不足 | 写失败，删除半成品，退出 1 |
| 镜像升级后出厂层与覆盖冲突、覆盖无法解析 | 按 T08 §4.12：停在“上一代覆盖 + 新出厂层”，仍失败则只用新出厂层并提示 |
| 安全模式下操作员提交变更 | 允许（操作员变更不经 LISA）；变更会重启 `lisa` 时（T08 §4.8 的重载表），验证里的 `lisa.health` 通过即退出安全模式，否则安全模式保持 |
| 紧急停止与安全模式同时存在 | 先恢复（`resume`）不会拉起处于安全模式的关键服务；两个标志各自清除 |

## 7. 平台差异

| 平台 | 差异 |
|---|---|
| Linux 容器 | `andromeda-init` 对 65、78 不重启；一次性容器做还原（运行手册 D） |
| Linux VM | systemd 单元 `RestartPreventExitStatus=65 78`；`systemctl mask andromedad` 用于在还原期间挡住自动启动 |
| FreeBSD | rc.d 无法按退出码阻止重启时，由 rc 脚本读 `startup-failure.json` 判断（T15） |
| macOS 应用 | 升级前克隆状态盘（§3.7）；“强制停止虚拟机”是紧急停止的最后手段；rescue 在 guest 内运行，宿主应用提供进入 guest 控制台的入口（T14） |
| Android | 没有 root：`rescue` 的直接模式由应用内入口替代（T10 §4.13、T16）；只能导出、重装、导入，不支持降级 |

## 8. 验收用例

| 编号 | Given | When | Then | 验收门 |
|---|---|---|---|---|
| F07-A1 | 一个自检必然失败的工具变更 | 批准并应用 | 自动回到原代际；`generation.rolled_back` 与 `change` 的 `rolled_back` 状态都在审计里 | G-C2 |
| F07-A2 | 一个让 `lisa` 启动即退出的 Ring 2 变更，当前代际未标记良好 | 应用后等待 | 5 次重启后进入安全模式 → 自动回滚到良好代际 → `lisa` ready → 标记被删除 | G-C2 |
| F07-A3 | 在良好代际上人为让 `lisa` 崩溃（删掉其入口文件） | 等待 | 停在安全模式，不回滚；`health.status = safe_mode`；修复后 `services restart lisa` 恢复 | G-C2 |
| F07-A4 | LISA 不可用、守护进程停止 | `sudo andromeda rescue rollback --last-good`，再启动守护进程 | 启动成功；`audit verify` 通过；审计里有 `rescue.invoked` | G-C2 |
| F07-A5 | 某代际让 `andromedad` 在第 13 步之前 panic | 连续启动 3 次 | 第 4 次改用良好代际并正常启动 | G-C2 |
| F07-A6 | 端口 7780 被占用 | 连续启动 5 次 | 每次以 69 退出，`boot.json` 的 `attempts` 不增加，不发生回滚 | — |
| F07-A7 | 默认路由指向一个不存在的端点 | `rescue reset-routes` | 新代际生效并通过验证（出厂层没有默认路由时 `model.route` 记为跳过 `no_default_route`，变更带 `removes_default_route` 警告，重新运行 `andromeda setup` 之前没有默认模型），密钥列表不变；那时 T02 因 `removes_default_route` 要求批准（#472）：变更留着等批准（`andromeda approvals approve` 之后 `andromeda change apply`，在线方式退出 6），或改用直接模式 | G-C2 |
| F07-A8 | `kernel/secrets/` 下的文件被改成别的属主与 0644 | 启动 | 以 65 退出，stderr 与 `startup-failure.json` 符合 §3.5，容器保持运行；`fix-perms` 后正常启动 | G-C2 |
| F07-A9 | `VERSION` 写成比程序 `CURRENT` 大 1 | 启动 | `volume_too_new`；卷内任何文件的 mtime 不变 | — |
| F07-A10 | 测试构建里注入一条在 `prepare` 中失败的迁移 | 启动 | `migration_failed`；`VERSION` 不变，`work/` 以外的文件内容逐字节不变 | G-C2 |
| F07-A11 | 测试构建做过一次 1 → 2 迁移 | 用旧版本在一次性容器里 `rescue restore-backup`，再用旧版本启动 | `VERSION = 1`；旧版本正常启动；审计记录数只增不减且链校验通过 | — |
| F07-A12 | `build_id` 与出厂层都不同的新镜像 | 用同一组卷启动 | 生成 `factory_update` 代际并验证；`packages.toml` 里的包被重放；`kernel/packages/state.json` 更新；一个装不上的包只产生告警 | — |
| F07-A13 | 录入带标记的假 key | `state export` 并在包内搜标记、搜 `kernel/keys` 的内容 | 都搜不到；`EXPORT.json` 只有密钥名 | G-D2 |
| F07-A14 | 一份导出包 | 改其中一个字节后导入；原样导入到非空卷；原样导入到空卷 | 前两次拒绝且目标卷不变；第三次成功，当前代际“待复核”，导入的审计归档可单独校验 | — |
| F07-A15 | 三个级别分别做出厂重置 | 运行后启动 | 保留与清除的内容与 §3.8 一致；审计链连续 | G-C2 |
| F07-A16 | 运行中的 `exec` 与流式模型请求 | `andromeda stop` | 2 秒内 `agent` 进程全部消失（目标值）；网关返回 `stopped`；批准返回 503、拒绝成功；重启后仍处于停止 | — |
| F07-A17 | 守护进程正在运行 | `sudo andromeda rescue rollback --last-good` | 走在线模式；若守护进程挂起不应答，则拒绝进入直接模式 | — |
| F07-A18 | 以上每个会改状态的用例 | 结束后 `andromeda audit verify` | 全部通过 | G-C2 |

## 9. 涉及的技术模块与工作项

| 模块 | 工作项 | 本文追加的内容 |
|---|---|---|
| T03 | T03-2、T03-15 | 迁移清单 `manifest.json` 与撤销（`undo` 阶段）；审计的离线追加；导入审计归档目录不参与链校验 |
| T04 | T04-4、T04-7、T04-8、T04-12 | 启动失败的 `code`、文案、退出码与 `startup-failure.json`；启动计数；`andromeda-init` 对 65、78 不重启；`resume` 的响应体 |
| T08 | T08-10、T08-11、T08-14 | 第 1 代不清理；镜像变化后的软件包重放（T12 §4.12）且失败不回滚；导入后置待复核 |
| T10 | T10-17、T10-18 | `rescue` 各步骤与本文运行手册的输出一致；`state export|import` 的校验与导入规则 |
| T11 | LISA 集成 | LISA 域敏感文件清单；`lisa` 级重置要清哪些目录 |
| T12、T14、T16 | 镜像、macOS 应用、Android | systemd `RestartPreventExitStatus`；`image.json` 的 `build_id`；状态盘克隆；应用内 rescue 入口 |
| T17 | 验收脚本 | G-C2 的故障注入（F07-A1–A5、A7、A8、A10、A15、A18） |

## 10. 未决问题

1. 安全模式下是否要停掉 `after` 依赖关键服务的非关键服务。倾向：不停，它们自己会因依赖不可用而退避。
2. 启动计数的阈值 3 与“稳定 60 秒”的定义需要在 M2 用故障注入校准。
3. 若将来某次迁移必须改 LISA 域，T03 的 `commit` 与本文的撤销清单都要覆盖 `lisa/` 的受影响部分；7 天的撤销窗口对无人值守的边缘机是否足够，也需要确认。
4. 紧急停止是否应当提供 `--close-sessions`，在一条命令里同时作废所有信封。目前恢复后需要逐个关闭。
5. 导出包含审计与 LISA 记忆，属于敏感个人数据（虽然没有密钥）。是否在 v0.2 内置加密（例如以操作员提供的公钥加密），还是只建议外接工具。倾向：外接。
6. macOS 状态盘的 APFS 克隆在 VM 停止时做是否足够快、对稀疏文件是否保持稀疏，待核实（T14）。
7. 导入的审计作为归档而不是并入现有链。若需要“一条链看到底”，要在 T03 里设计跨链的锚定记录。

## 11. 对共享约定的修改建议

| # | 涉及 | 建议 | 目前按什么写 |
|---|---|---|---|
| 1 | 00 §3.3 | `kernel/` 清单补上：`.lock`（同 T10 §10 第 4 条）、`safe-mode`、`boot.json`、`packages/`（T12 §10 第 9 条）、`migrations/`（T03 §10 第 3 条）、`audit/imported/`；`logs/startup-failure.json` 见 F06 §11 第 3 条 | §5.1、§5.2 |
| 2 | 00 §7 | 登记 `safe_mode.entered`、`safe_mode.cleared`、`state.exported`、`state.imported`；`packages.replayed` 同 T12 §10 第 9 条 | 安全模式记为 `service.exited`（`data.safe_mode`）；导出导入记为 `rescue.invoked`（`data.action` 为 `state_export`、`state_import`） |
| 3 | T04 §4.3、§4.11 | 启动失败的 `code`、两行文案与退出码（78 配置、75 已有实例、69 端口、65 数据）；`logs/startup-failure.json`；`andromeda-init` 对 65、78 不重启；第 8 步的启动计数 | §3.5、§4.1 |
| 4 | T04 §4.5 | 紧急停止期间放行 `POST /v2/sessions/{id}/close`（它只会收紧） | 运行手册 E 里在恢复后关闭 |
| 5 | T04 §4.9 | `POST /v2/resume` 的响应体为 `{"stopped":false,"since":null,"by":null}`；重复的 `stop` 幂等且不写审计 | §3.9 |
| 6 | T08 §4.10 | 第 1 代（出厂）与当前、`good`、固定代际一样不参与清理；按 T12 §4.12 增加镜像变化后的软件包重放，失败不触发回滚；导入的当前代际置 `tainted` | §3.2、§4.4、§5.3 |
| 7 | T11 | 给出 LISA 域敏感文件清单（如 LISA 的 Warden 摘要密钥、网关令牌文件），供导出排除；并列出 `lisa` 级重置清除的目录。**已给出**：[T11 §4.12.1](./T11-lisa-integration.md#4121-凭据与配对状态状态导出排除f07-11-第-7-条)（没有网关令牌文件） | §5.3 |
| 8 | T03 §4.2（清单、撤销与“迁移不改写审计”已在 T03-2 采纳；`audit/imported/` 随 T03-15） | 每级迁移在 `prepare` 时写 `backup/<from>/manifest.json`（§5.2，格式跨版本稳定），并提供撤销（journal 的 `undo` 阶段，供 `rescue restore-backup`）；迁移永不改写已有审计记录（T03 现在写“审计在迁移时可能也在被迁移”）；`audit/imported/` 与 `quarantine/` 一样不参与链校验；T03 §4.2 “回退要用 state export 的备份”改为“7 天内撤销迁移，之后用 state export” | §3.6、§4.2、§4.5 |
