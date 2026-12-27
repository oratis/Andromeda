//! 中文目录（T10 §4.9）。`--lang zh`，或 `LC_ALL`/`LC_MESSAGES`/`LANG` 以 `zh` 开头时使用。
//! 命令名、参数名、错误码与守护进程的原文不翻译。

use std::fmt::Write as _;

use super::{
    ApprovalsMsg, AuditMsg, BasisSignal, ChainProblem, ChangeMsg, ChatMsg, Code, ConsoleMsg,
    ConsoleState, DoctorMsg, ExecEnd, ExecMsg, FootprintItem, FootprintNote, GenMsg, GenSource,
    KeysMsg, Membership, Msg, OpsMsg, RescueMsg, RescueTarget, SessionMsg, StateMsg, StateResumed,
    Step, ViewMsg, Who, bytes, grouped,
};

fn who(who: &Who) -> String {
    match (who.uid, &who.user) {
        (Some(uid), Some(user)) => format!("uid={uid}({user})"),
        (Some(uid), None) => format!("uid={uid}"),
        (None, _) => "未知的 uid".to_owned(),
    }
}

fn principal_unknown(identity: &Who, membership: Membership) -> String {
    let head = format!("andromedad 不认识当前身份 {}", who(identity));
    match (membership, &identity.user) {
        (Membership::Active, _) => format!(
            "{head}，虽然本进程已在 andromeda-operators 组里。andromedad 会把组成员关系缓存 60 秒：\
             一分钟后再试。仍然不行的话，说明 andromedad 用的账户数据库不是本机的文件，请找管理员。"
        ),
        (Membership::NeedsRelogin, _) => format!(
            "{head}。该账户已在 andromeda-operators 组里，但本次登录早于加组：重新登录\
             （或用 `newgrp andromeda-operators` 开一个新会话），或者用 sudo 运行本命令。"
        ),
        (Membership::NotMember, Some(user)) => format!(
            "{head}：它不是 root，也不在 andromeda-operators 组里。请管理员运行 \
             `usermod -aG andromeda-operators {user}` 后重新登录，或者用 sudo 运行本命令。"
        ),
        (Membership::NotMember, None) => format!(
            "{head}：它不是 root，也不在 andromeda-operators 组里。这个 uid 在 /etc/passwd 里没有条目\
             （目录服务账户？）：请管理员把它加进 andromeda-operators 组后重新登录；或者用 sudo 运行本命令。"
        ),
    }
}

fn stopped(since: Option<&str>, by: Option<&str>) -> String {
    let when = match (since, by) {
        (Some(since), Some(by)) => format!("（自 {since} 起，由 {by} 触发）"),
        (Some(since), None) => format!("（自 {since} 起）"),
        (None, Some(by)) => format!("（由 {by} 触发）"),
        (None, None) => String::new(),
    };
    format!("系统处于紧急停止状态{when}。恢复：`andromeda resume`")
}

fn whoami_line(principal: &str, uid: Option<u32>, listener: Option<&str>) -> String {
    let mut line = principal.to_owned();
    let mut details = Vec::new();
    if let Some(uid) = uid {
        details.push(format!("uid {uid}"));
    }
    if let Some(listener) = listener {
        details.push(format!("监听 {listener}"));
    }
    if !details.is_empty() {
        let _ = write!(line, "（{}）", details.join("，"));
    }
    line
}

fn code(code: Code) -> &'static str {
    match code {
        Code::BadRequest => "andromedad 认为请求格式不对，拒绝了它。",
        Code::ExecNotAuthorized => "这次执行没有放行判定：先为该调用取得授权。",
        Code::HostManaged => {
            "本平台的密钥由宿主应用管理：请在宿主应用里添加或删除，不能在 guest 内操作。"
        }
        Code::NotFound => "对象不存在：请核对 ID。",
        Code::GenerationUnknown => "没有这个代际：它不存在，或已被清理。什么都没有改。",
        Code::AlreadyExists => "已经存在。",
        Code::RevisionConflict => "对象在此期间已被修改（或已不在待定状态）：重新获取后再试。",
        Code::GenerationConflict => "系统在此期间已切换到别的代际：先查看当前代际，再重新提议。",
        Code::ApprovalDigestMismatch => {
            "该事项在你查看之后已被修改或替换：请重新打开，按它现在的内容确认。"
        }
        Code::NothingToRollBack => "没有可回滚的：目标代际就是当前代际，或内容相同。",
        Code::DriftPending => {
            "有管线之外的修改尚未收编：andromedad 会先收编或还原它们。等漂移扫描跑过、或启动时的验证结束后再试；参见 `andromeda doctor`。"
        }
        Code::RecoveryPending => {
            "另一次生效正在结算，或上一次生效中断了：稍后再试。一直如此时，andromedad 下次启动时会恢复它。"
        }
        Code::InvalidTask => "任务不合法。",
        Code::InvalidChange => "变更未通过校验。",
        Code::ApprovalRequired => {
            "该操作需要先获批准：用 `andromeda approvals list` 找到它，作出决定后再试。"
        }
        Code::SecretMissing => "所需的密钥没有录入：用 `andromeda keys add <服务商>` 添加。",
        Code::ProviderUnknown => "没有注册这个服务商。",
        Code::PostureViolation => "当前的隔离姿态不允许该操作：参见 `andromeda doctor`。",
        Code::ActionMismatch => "实际要执行的内容与已授权的不一致，所以没有执行。",
        Code::AuthorizationStale => "放行判定已超过执行时限：请重新授权该调用。",
        Code::BudgetExhausted => "预算已用尽：参见 `andromeda usage`。",
        Code::LimitExceeded => "达到了数量上限（会话数、待定事项数等）：先结束或关闭一些。",
        Code::PackageFailed => {
            "软件包步骤失败，没有生效；消息里写明是哪一步。参见 `andromeda doctor`。"
        }
        Code::SandboxUnavailable => "没有可用的沙箱后端，且不允许降级：参见 `andromeda doctor`。",
        Code::ToolHomeUnavailable => {
            "工具账户的家目录（<workspace>/.home）不可用，执行器的运行都无法开始：`andromeda doctor` 会说明原因与修法。"
        }
        Code::ApplyUnavailable => "已批准的变更暂时无法生效，变更保持已批准。",
        Code::StorageUnavailable => {
            "状态卷不可写（磁盘满？），所有需要审计的操作都无法进行：腾出空间后参见 `andromeda doctor`。"
        }
        Code::InternalError => "andromedad 内部出错：查看它的日志，或运行 `andromeda doctor`。",
    }
}

fn step(step: Step) -> &'static str {
    match step {
        Step::Connect => "连接",
        Step::Configure => "配置连接",
        Step::Send => "发送请求",
        Step::Read => "读取应答",
        Step::ReceiveWhole => "接收完整应答",
        Step::Resolve => "解析地址",
        Step::Other(action) => action,
    }
}

/// “为 N”，或没有版本头时的说明。
fn version_found(found: Option<&str>) -> String {
    found.map_or_else(
        || "未知（应答没有版本头）".to_owned(),
        |found| format!("为 {found}"),
    )
}

fn http_failed(request: &str, status: u16, code: Option<&str>) -> String {
    let code = code.map(|code| format!(" {code}")).unwrap_or_default();
    format!("andromedad 拒绝了 {request}：HTTP {status}{code}。")
}

// One arm per message: the length is the catalog itself.
#[allow(clippy::too_many_lines)]
pub(super) fn render(message: &Msg) -> String {
    match message {
        Msg::PrincipalUnknown {
            who: identity,
            membership,
        } => principal_unknown(identity, *membership),
        Msg::NeedsOperatorTool { who: identity } => format!(
            "本命令需要操作员。当前进程被识别为 tool（{}）——智能体的工作身份，按设计不能批准、录入密钥、\
             回滚或停止系统。请以操作员身份在另一个终端、SSH 会话或容器 exec 里运行。",
            who(identity)
        ),
        Msg::NeedsOperatorHarness { who: identity } => format!(
            "本命令需要操作员。当前进程被识别为 harness（{}）。LISA 及其子进程可以提议变更、\
             读取自己会话的记录，但不能做决定。",
            who(identity)
        ),
        Msg::OperatorNotAllowed => {
            "操作员不能调用这个端点：它属于别的主体（harness 或宿主应用）。".to_owned()
        }
        Msg::Refused { reason, evidence } => {
            let mut text = if reason == "agent_surface" {
                "andromedad 拒绝了来自智能体自己的桌面或终端的请求：操作员的决定必须来自另一个终端、\
                 SSH 会话、容器 exec 或宿主应用。"
                    .to_owned()
            } else {
                format!("andromedad 拒绝了这个请求（原因：{reason}）。")
            };
            if let Some(evidence) = evidence {
                let _ = write!(text, "依据：{evidence}。");
            }
            text
        }
        // `not_wired` 带 part：只有那一部分还不能生效，不是整个版本。
        Msg::ApplyUnavailable {
            reason: Some(reason),
            part: Some(part),
        } if reason == "not_wired" => {
            format!("这个版本还不能应用对 {part} 的变更；变更保持已批准。")
        }
        Msg::ApplyUnavailable { reason, part } => {
            let base = match reason.as_deref() {
                Some("not_wired") => "这个版本的 andromedad 还不能应用变更：变更保持已批准。\
                                  在装上能应用变更的版本之前，再次应用也没有用。"
                    .to_owned(),
                Some("components_not_ready") => {
                    "内核的部件还没有就绪：变更保持已批准。稍后再应用一次；\
                                             参见 `andromeda doctor`。"
                        .to_owned()
                }
                Some(other) => {
                    format!("已批准的变更暂时无法生效（原因：{other}），变更保持已批准。")
                }
                None => "已批准的变更暂时无法生效，变更保持已批准。".to_owned(),
            };
            match part {
                Some(part) => format!("{base}不能生效的部分：{part}。"),
                None => base,
            }
        }
        Msg::NeedsOperatorOther {
            principal,
            who: identity,
        } => format!(
            "{principal} 主体（{}）不能使用本命令。请以操作员身份运行。",
            who(identity)
        ),
        Msg::Ring0Immutable => {
            "这项变更触及信任内核本身，不能走变更流水线；它只随版本发布更新。".to_owned()
        }
        Msg::Stopped { since, by } => stopped(since.as_deref(), by.as_deref()),
        Msg::DaemonSaid { message } => format!("andromedad 原文：{message}"),
        Msg::WhoamiLine {
            principal,
            uid,
            listener,
        } => whoami_line(principal, *uid, listener.as_deref()),
        Msg::VersionCli {
            version,
            commit,
            target,
        } => format!("andromeda {version}（提交 {commit}，{target}）"),
        Msg::VersionDaemon { version } => format!("andromedad {version}"),
        Msg::VersionDaemonUnreachable => "andromedad：连不上".to_owned(),
        Msg::VersionDaemonMismatch { found } => format!(
            "andromedad：应答的控制接口版本{}，本 CLI 使用版本 {}；请安装相互匹配的版本",
            version_found(found.as_deref()),
            crate::client::API_VERSION
        ),
        Msg::VersionDaemonRefused { status } => {
            format!("andromedad：连得上，但拒绝告知版本（HTTP {status}）")
        }
        Msg::VersionDaemonFailed => "andromedad：连得上，但应答里没有版本".to_owned(),
        Msg::Code { code: which } => code(*which).to_owned(),
        Msg::HttpFailed {
            request,
            status,
            code,
        } => http_failed(request, *status, code.as_deref()),
        Msg::SocketMissing { path } => format!(
            "找不到控制接口 {path}：andromedad 没有运行，或 ANDROMEDA_SOCKET 指错了位置。\
             先运行 `andromeda doctor`；守护进程起不来时用 `sudo andromeda rescue`"
        ),
        Msg::NotListening { path } => format!(
            "socket 文件 {path} 存在，但没有进程在监听：andromedad 已退出。\
             查看 andromedad 的日志，或运行 `sudo andromeda rescue`"
        ),
        Msg::ConnectFailed { target, error } => {
            format!("无法连接 {target} 上的 andromedad：{error}")
        }
        Msg::TimedOut {
            target,
            step: which,
        } => format!(
            "等待 {target} 上的 andromedad 超时（步骤：{}）；守护进程可能过载或卡住了。运行 `andromeda doctor`",
            step(*which)
        ),
        Msg::TransportFailed {
            target,
            step: which,
            error,
        } => format!(
            "与 {target} 上的 andromedad 通信失败（步骤：{}）：{error}",
            step(*which)
        ),
        Msg::ClosedWithoutAnswer { target } => format!(
            "{target} 上的 andromedad 没有应答就关闭了连接，可能刚刚重启。请重试，或运行 `andromeda doctor`"
        ),
        Msg::StreamInterrupted { target, reason } => format!(
            "来自 {target} 上 andromedad 的流中断了（{reason}）；操作的结果未知，请查审计日志"
        ),
        Msg::ApiVersionMismatch { target, found } => format!(
            "CLI 与 andromedad 不匹配：本 CLI（{}）使用控制接口 v{}，而 {target} 应答的接口版本{}。\
             请安装相互匹配的 andromeda 与 andromedad",
            env!("CARGO_PKG_VERSION"),
            crate::client::API_VERSION,
            version_found(found.as_deref())
        ),
        Msg::UnreadableResponse { detail } => format!("andromedad 的应答无法读取：{detail}"),
        Msg::InvalidRequest { detail } => format!("请求无法构造：{detail}"),
        Msg::Keys(message) => keys(message),
        Msg::Gen(message) => generation(message),
        Msg::Change(message) => change(message),
        Msg::Session(message) => session(message),
        Msg::Console(message) => console(message),
        Msg::Ops(message) => ops(message),
        Msg::Approvals(message) => approvals(message),
        Msg::Audit(message) => audit(message),
        Msg::View(message) => view(message),
        Msg::Chat(message) => chat(message),
        Msg::Exec(message) => exec(message),
        Msg::Doctor(message) => doctor(message),
        Msg::Rescue(message) => rescue(message),
        Msg::State(message) => state(message),
    }
}

fn http(status: Option<u16>) -> String {
    status
        .map(|status| format!("（HTTP {status}）"))
        .unwrap_or_default()
}

fn probe_failed(provider: &str, kind: &str, status: Option<u16>, message: &str) -> String {
    let http = http(status);
    match kind {
        "auth_failed" => format!(
            "{provider} ✘ 鉴权失败{http}：key 无效或已撤销。重新录入：`andromeda keys add {provider}`"
        ),
        "network" => {
            format!("{provider} ✘ 网络错误：{message}。检查本机 DNS 与出网；key 本身未被验证。")
        }
        "timeout" => format!("{provider} ✘ 未在时限内应答：{message}。key 本身未被验证。"),
        "rate_limited" => {
            format!("{provider} ✘ 被限流{http}：服务商接受了 key，但目前在限制它的请求。")
        }
        "not_found" => format!("{provider} ✘ 服务商找不到探测请求的对象{http}：{message}"),
        "secret_missing" => format!("{provider} ✘ 还没有为它录入 key。"),
        "disabled" => format!("{provider} ✘ 该服务商未启用；运行 `andromeda setup` 选择它。"),
        _ => format!("{provider} ✘ 服务商返回错误{http}：{message}"),
    }
}

fn chat(message: &ChatMsg) -> String {
    match message {
        ChatMsg::Ready { address } => {
            format!("LISA 已就绪。它只在这台机器内部监听 {address}。")
        }
        ChatMsg::Forward => {
            "要与它对话，在运行容器的那台电脑上执行（需要 socat；把 <container> 换成容器名）：".to_owned()
        }
        ChatMsg::Browse => {
            "运行期间，在那台电脑的浏览器里打开 http://127.0.0.1:5757/ 。按 Ctrl-C 结束。".to_owned()
        }
        ChatMsg::Exposure => "只要它还开着，那台电脑上的每个用户和程序都能以你的身份与 LISA 对话：用完就停，不要改为监听 127.0.0.1 以外的地址。".to_owned(),
        ChatMsg::Approvals => {
            "Andromeda 要你确认的事在 `andromeda console` 里处理，不在对话里。".to_owned()
        }
        ChatMsg::PipeTerminal => "chat pipe 转接的是浏览器的连接，不是终端：请由转发程序用 `docker exec -i`（不是 `-it`）运行它。`andromeda chat` 会告诉你怎么做。".to_owned(),
        ChatMsg::NotReady { state, detail } => format!(
            "LISA 还没就绪（现在是 {state}{}）。`andromeda services list` 看它何时就绪，`andromeda doctor` 看哪里不对。",
            detail
                .as_ref()
                .map(|detail| format!("：{detail}"))
                .unwrap_or_default()
        ),
        ChatMsg::NotLisa { address } => format!(
            "andromedad 说 LISA 已就绪，但无法确认 {address} 是 LISA 自己的端口，所以没有向它发送任何内容。过几秒再试；一直如此时看 `andromeda doctor`。"
        ),
        ChatMsg::ConnectFailed { address, error } => {
            format!("连不上 {address} 的 LISA：{error}")
        }
        ChatMsg::Broken { error } => format!("与 LISA 的连接中断：{error}"),
    }
}

fn exec(message: &ExecMsg) -> String {
    let look_up = |exec: &Option<String>| match exec {
        Some(id) => format!("可在审计日志里按 exec {id} 查找。"),
        None => String::new(),
    };
    match message {
        ExecMsg::NotRun => "命令没有运行。".to_owned(),
        ExecMsg::Invalid { detail } => format!("命令无法交给执行器：{detail}"),
        ExecMsg::Forwarded { signal } => {
            format!("已向命令发送 SIG{signal}；再按一次 Ctrl-C 将其杀掉")
        }
        ExecMsg::KillSent => {
            "已向命令发送 SIGKILL；再按一次 Ctrl-C 断开连接（执行器随即杀掉剩下的进程）".to_owned()
        }
        ExecMsg::SignalFailed { signal, detail } => {
            format!("无法向命令发送 SIG{signal}：{detail}")
        }
        ExecMsg::Truncated {
            streamed_bytes,
            stdout,
            stderr,
        } => {
            let mut text = "输出已截断".to_owned();
            if let Some(bytes) = streamed_bytes {
                let _ = write!(text, "（已输出 {bytes} 字节）");
            }
            match (stdout, stderr) {
                (Some(stdout), Some(stderr)) => {
                    let _ = write!(text, "；其余部分由执行器保存在 {stdout} 与 {stderr}");
                }
                _ => text.push_str("；其余部分由执行器保存"),
            }
            text
        }
        ExecMsg::SpillDropped { bytes } => {
            format!("超出执行器落盘上限的 {bytes} 字节输出已丢弃")
        }
        ExecMsg::SpawnFailed {
            code,
            step,
            message,
        } => format!("命令未能启动（{code}，步骤 {step}）：{message}"),
        ExecMsg::Ended { end, signal } => {
            let what = match end {
                ExecEnd::Signaled => "命令被信号终止".to_owned(),
                ExecEnd::Timeout => "命令到达时间上限，已被终止".to_owned(),
                ExecEnd::CpuLimit => "命令到达 CPU 时间上限".to_owned(),
                ExecEnd::Oom => "命令内存耗尽，已被杀掉".to_owned(),
                ExecEnd::Killed => "命令已按请求杀掉".to_owned(),
                ExecEnd::Stopped => "命令因紧急停止而结束".to_owned(),
                ExecEnd::PostureChanged => {
                    "出现了新的个人数据挂载，沙箱随之重建，命令已被终止".to_owned()
                }
                ExecEnd::ClientDisconnected => {
                    "本客户端长时间没有读取，执行器已终止命令".to_owned()
                }
                ExecEnd::HelperLost => "执行器与沙箱助手失去连接，命令的结果未知".to_owned(),
                ExecEnd::Other(reason) => format!("命令已结束：{reason}"),
            };
            match signal {
                Some(signal) => format!("{what}（SIG{signal}）"),
                None => what,
            }
        }
        ExecMsg::Interrupted { exec, detail } => format!(
            "exec 的输出流中断（{detail}），命令的结果未知。{}",
            look_up(exec)
        ),
        ExecMsg::NoExit { exec } => format!(
            "exec 的输出流结束时没有 exit 事件，命令的结果未知。{}",
            look_up(exec)
        ),
        ExecMsg::Undecodable { exec } => format!(
            "执行器发来的输出无法解码，CLI 已停止读取，命令的结果未知。{}",
            look_up(exec)
        ),
    }
}

fn list(items: &[String]) -> String {
    items.join("、")
}

/// 姿态块里边界信号的说法（T07 §4.3.1）。
fn signal(signal: &BasisSignal) -> String {
    let observed = &signal.observed;
    let what = match signal.id.as_str() {
        "pid1_andromeda_init" => "PID 1 为 andromeda-init".to_owned(),
        "dockerenv" | "containerenv" => observed.clone(),
        "k8s_serviceaccount" => "Kubernetes 服务账户".to_owned(),
        "userns_mapped" => "user namespace 映射".to_owned(),
        "overlay_root" => format!("{observed} 根"),
        "cgroupns_root" => "cgroup 命名空间的根".to_owned(),
        // 部署配置声明、有 virtio 设备佐证（T07 §4.3.1）。
        "host_channel_vsock" => "宿主通道 vsock".to_owned(),
        "dmi_vm_vendor" | "dmi_physical" => format!("DMI：{observed}"),
        "xen_hypervisor" => format!("hypervisor {observed}"),
        "virtio_bus" => "virtio 总线".to_owned(),
        "dt_virt" => format!("设备树：{observed}"),
        "cpuinfo_hypervisor" => "CPU 标志 hypervisor".to_owned(),
        other => other.to_owned(),
    };
    let reliability = match signal.reliability.as_str() {
        "high" => "高",
        "medium" => "中",
        "low" => "低",
        other => other,
    };
    if signal.id == "host_channel_vsock" {
        return format!("{what}（{reliability}，部署配置声明）");
    }
    format!("{what}（{reliability}）")
}

/// 姿态块里限额的来源。
fn source(source: &str) -> String {
    match source {
        "cgroup_v2" => "cgroup v2".to_owned(),
        "cgroup_v1" => "cgroup v1".to_owned(),
        "meminfo" => "MemTotal".to_owned(),
        "online_cpus" => "在线 CPU".to_owned(),
        "unknown" => "来源未知".to_owned(),
        other => other.to_owned(),
    }
}

/// 姿态块里的列表：缺失或读不了为“未知”，空为“无”。
fn list_or_none(items: Option<&[String]>) -> String {
    match items {
        None => "未知".to_owned(),
        Some([]) => "无".to_owned(),
        Some(items) => items.join("、"),
    }
}

/// 出厂更新没有之前的清单时，对计数的说明。
fn inexact(exact: bool) -> &'static str {
    if exact {
        ""
    } else {
        "（这次更新没有之前的出厂清单，所以可能把它没改动的文件也算进去）"
    }
}

/// 当前已是更新之后的代际时：说的是当时的情形。
fn later(since: Option<u64>) -> String {
    since.map_or_else(String::new, |now| {
        format!("；那是当时的情形：现在的当前代际是 {now}，它们是否仍不同没有核对")
    })
}

/// A number, or "未知".
fn known(value: Option<u64>) -> String {
    value.map_or_else(|| "未知".to_owned(), |v| v.to_string())
}

fn or_unknown(value: Option<&str>) -> &str {
    value.unwrap_or("未知")
}

// 每条消息一个分支。
#[allow(clippy::too_many_lines)]
fn keys(message: &KeysMsg) -> String {
    match message {
        KeysMsg::OnCommandLine => "不接受在命令行里给出 key：它会留在 shell 历史和进程列表里。\
                                   去掉这个参数后按提示输入，或使用 --stdin / --from-file。\
                                   建议清理这条 shell 历史。"
            .to_owned(),
        KeysMsg::NeedsInput => {
            "没有可以输入 key 的终端：请用 --stdin 或 --from-file <PATH> 提供。".to_owned()
        }
        KeysMsg::Prompt {
            provider: Some(provider),
        } => format!("{provider} API key（输入不回显）: "),
        KeysMsg::Prompt { provider: None } => "API key（输入不回显）: ".to_owned(),
        KeysMsg::Empty => "key 为空。".to_owned(),
        KeysMsg::TooLong => "key 超过 8192 字节。".to_owned(),
        KeysMsg::BadByte { position } => {
            format!("key 含空格或不可见字符（第 {position} 个字节）。请重新复制后再输入。")
        }
        KeysMsg::FileExposed => {
            "key 文件的属组或其他用户可读：请改为只有属主可读（chmod 600）后重试。".to_owned()
        }
        KeysMsg::FileUnreadable { error } => format!("无法读取 key 文件：{error}"),
        KeysMsg::DeleteFile => "key 已保存；key 文件不再需要，请现在删除。".to_owned(),
        KeysMsg::BadProvider => "服务商参数不是服务商 ID（小写字母、数字与 -，以字母开头，至多 32 个字符）。\
                                 如果你把 key 写在了这里：它没有被发送或显示，请清理这条 shell 历史。"
            .to_owned(),
        KeysMsg::BadName => "名称不是 key 名称（小写字母、数字与 _，以字母开头，至多 64 个字符）。\
                             如果你把 key 写在了这里：它没有被发送或显示，请清理这条 shell 历史。"
            .to_owned(),
        KeysMsg::ProviderUnverified => "andromedad 还不能列出服务商，而这不是 Andromeda 出厂的服务商：\
                                        要照样存储，请用 --name 给出 key 的名称。"
            .to_owned(),
        KeysMsg::StdinIsTerminal => "--stdin 读取经管道或重定向给出的 key；在终端上会显示你输入的内容。\
                                     去掉 --stdin，按提示无回显输入。"
            .to_owned(),
        KeysMsg::ProviderNotRegistered { registered } => {
            if registered.is_empty() {
                "这个服务商未注册。目前没有已注册的服务商。".to_owned()
            } else {
                format!("这个服务商未注册。已注册：{}。", registered.join("、"))
            }
        }
        KeysMsg::ProvidersUnchecked {
            provider: Some(provider),
        } => format!("andromedad 还不能列出服务商，因此没有核对 {provider} 是否已注册。"),
        KeysMsg::ProvidersUnchecked { provider: None } => {
            "andromedad 还不能列出服务商，因此没有核对这个服务商是否已注册。".to_owned()
        }
        KeysMsg::ProviderDisabled { provider } => {
            format!("服务商 {provider} 未启用。运行 `andromeda setup` 选择它即可一并启用。")
        }
        KeysMsg::NameNotReferenced {
            provider,
            referenced,
        } => format!(
            "{provider} 当前引用 {referenced}；--name 只按给出的名称存储，不改变引用（改引用需要修改 providers.toml）。"
        ),
        KeysMsg::ProbeSkipped {
            provider: Some(provider),
        } => format!("未探测：探测 {provider} 检验的是它引用的 key，不是刚存入的这个。"),
        KeysMsg::ProbeSkipped { provider: None } => {
            "未探测：探测服务商检验的是它引用的 key，不是刚存入的这个。".to_owned()
        }
        KeysMsg::ReplacePrompt { name, set_at } => match set_at {
            Some(at) => format!("{name} 已存在（录入于 {at}），替换？[y/N] "),
            None => format!("{name} 已存在，替换？[y/N] "),
        },
        KeysMsg::ExistsNeedsYes { name } => {
            format!("{name} 已存在。没有可以确认的终端时，替换需要带 --yes。")
        }
        KeysMsg::Cancelled => "已取消，没有任何改动。".to_owned(),
        KeysMsg::Stored {
            name: Some(name),
            created: true,
        } => format!("已保存为 {name}。"),
        KeysMsg::Stored {
            name: Some(name),
            created: false,
        } => format!("已替换 {name}。"),
        KeysMsg::Stored {
            name: None,
            created: true,
        } => "已按 --name 给出的名称保存。".to_owned(),
        KeysMsg::Stored {
            name: None,
            created: false,
        } => "已替换 --name 给出的名称下的 key。".to_owned(),
        KeysMsg::ProbePassed {
            provider,
            status,
            latency_ms,
        } => {
            let mut details = Vec::new();
            if let Some(status) = status {
                details.push(format!("HTTP {status}"));
            }
            if let Some(latency) = latency_ms {
                details.push(format!("{latency} ms"));
            }
            if details.is_empty() {
                format!("正在探测 {provider} … 通过")
            } else {
                format!("正在探测 {provider} … 通过（{}）", details.join("，"))
            }
        }
        KeysMsg::ProbeFailed {
            provider,
            kind,
            status,
            message,
        } => probe_failed(provider, kind, *status, message),
        KeysMsg::ProbeUnavailable { provider } => {
            format!("andromedad 还不能探测服务商：{provider} 的 key 已保存，但没有验证。")
        }
        KeysMsg::Header => "名称\t服务商\t录入时间\t最近探测".to_owned(),
        KeysMsg::CellPassed => "通过".to_owned(),
        KeysMsg::CellFailed { status, kind } => match status {
            Some(status) => format!("失败：HTTP {status}"),
            None => format!("失败：{kind}"),
        },
        KeysMsg::CellNotProbed => "未探测".to_owned(),
        KeysMsg::CellUnreferenced => "—（未引用）".to_owned(),
        KeysMsg::Footer { count } => format!("共 {count} 个。密钥的值在任何地方都不会显示。"),
        KeysMsg::NotFound { stored } => {
            if stored.is_empty() {
                "没有这个名称的 key；目前没有存储任何 key。".to_owned()
            } else {
                format!("没有这个名称的 key。已存储：{}。", stored.join("、"))
            }
        }
        KeysMsg::RemoveImpact { name, providers } => {
            if providers.is_empty() {
                format!("将删除 {name}。没有服务商引用它。")
            } else {
                format!(
                    "将删除 {name}。影响：服务商 {} 将没有 key，对它们的请求会得到 secret_missing。",
                    providers.join("、")
                )
            }
        }
        KeysMsg::RemovePrompt => "删除不可撤销（代际回滚也不会恢复 key）。继续？[y/N] ".to_owned(),
        KeysMsg::RemoveNeedsYes { name } => {
            format!("删除 {name} 需要确认：没有可以确认的终端时请带 --yes。")
        }
        KeysMsg::Removed { name } => format!("已删除 {name}。"),
        KeysMsg::FileNotOwned => "key 文件属于别的用户：必须属于你或 root。".to_owned(),
        KeysMsg::SetupNeedsFlags => "setup --non-interactive 需要 --provider 与 --key-file。".to_owned(),
        KeysMsg::SetupStopped => {
            "Andromeda 处于紧急停止：没有写入任何东西。请先恢复（`andromeda resume`）。".to_owned()
        }
        KeysMsg::SetupNotServed { what, stored } => {
            if *stored {
                format!("这个 andromedad 还不提供 {what}：key 已保存，路由不变。")
            } else {
                format!("这个 andromedad 还不提供 {what}：没有写入任何东西。")
            }
        }
        KeysMsg::SetupNotEnabled { provider } => format!(
            "服务商 {provider} 未启用：setup --non-interactive 不启用服务商（交互式向导会）。没有写入任何东西。"
        ),
        KeysMsg::SetupNeedsModel { provider } => {
            format!("需要 --model：内置注册表没有为 {provider} 提供推荐模型。没有写入任何东西。")
        }
        KeysMsg::SetupUnroutable { provider, prefix } => format!(
            "LISA 无法把这个模型名路由到 {provider}（LISA 按 {prefix} 前缀识别该服务商）。请换一个模型。没有写入任何东西。"
        ),
        KeysMsg::SetupModelNotListed { provider, model } => format!(
            "{model} 不在 {provider} 返回的模型列表中：key 已保存，路由不变（激活时的 model.route 验证会失败）。"
        ),
        KeysMsg::SetupRoutesKept => {
            "已有路由，没给 --model：只录入了 key，路由不变。".to_owned()
        }
        KeysMsg::SetupActivated {
            generation,
            provider,
            model,
            change,
        } => format!(
            "已激活代际 {}（变更 {change}）：chat · plan · execute · triage · summarize → {provider} {model}。验证通过。",
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string())
        ),
        KeysMsg::SetupNeedsApproval {
            change,
            reasons,
            approval,
            again,
            stored,
            enabling,
        } => {
            let earlier = if *again {
                "之前一次运行提交的同样变更已在等待批准，这次的副本已撤回。"
            } else {
                ""
            };
            let approve = approval.as_ref().map_or_else(
                || "批准该变更的审批项（`andromeda approvals list` 可以看到）".to_owned(),
                |approval| format!("用 `andromeda approvals approve {approval}` 批准它"),
            );
            let why = enabling.as_ref().map_or_else(String::new, |provider| {
                format!("启用 {provider} 是 Ring 1 的放宽，只有主体分离为 full 时 T02 才不问就允许。")
            });
            let kept = if *stored {
                "key 已保存；变更应用之后路由才改变。"
            } else {
                "变更应用之后路由才改变。"
            };
            format!(
                "andromedad 要求批准变更 {change}（{reasons}）；变更留着等待批准。{earlier}{why}请{approve}，再用 `andromeda change apply {change}` 应用它。{kept}"
            )
        }
        KeysMsg::SetupRefused {
            change,
            reasons,
            stored,
        } => {
            let kept = if *stored { "key 已保存，路由不变。" } else { "路由不变。" };
            format!("andromedad 拒绝了变更 {change}（{reasons}）：{kept}")
        }
        KeysMsg::SetupRolledBack {
            change,
            reason,
            stored,
        } => {
            let kept = if *stored {
                "key 已保存，路由保持原样。"
            } else {
                "路由保持原样。"
            };
            format!("变更 {change} 已回滚：新代际没有通过验证（{reason}）。{kept}")
        }
        KeysMsg::SetupProvidersNotFactory {
            change,
            withdrawn,
            stored,
        } => {
            let state = if *withdrawn {
                "已撤回该变更".to_owned()
            } else {
                format!(
                    "没能撤回该变更：它仍是已批准、未应用（POST /v2/changes/{change}/withdraw 可撤回）"
                )
            };
            let kept = if *stored { "key 已保存。" } else { "" };
            format!(
                "启用服务商会替换整个 models/providers.toml，而变更 {change} 的预览显示会删去其中的设置，而不只是注释（或读不到预览）：setup 不替换一个不只有出厂内容的文件。{state}，什么都没有应用。{kept}要启用该服务商，请用 `andromeda change propose` 修改 models/providers.toml。"
            )
        }
        KeysMsg::SetupSuperseded { change } => {
            format!("变更 {change} 等待期间有别的代际生效：它没有被应用。请再运行一次。")
        }
        KeysMsg::SetupUnverified {
            generation,
            change,
            code,
        } => format!(
            "代际 {}（变更 {change}）已应用，但没有通过验证，也没能回滚（{code}）：当前代际需要人来处理。`andromeda doctor` 显示哪里不通过；`sudo andromeda rescue rollback --last-good` 回到最近一个良好的代际。",
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string())
        ),
        KeysMsg::SetupUnknown { change, why } => format!(
            "变更 {change} 已提交，但结果不知道（{why}）：`andromeda doctor` 显示当前代际。"
        ),
        KeysMsg::SetupNeedsTerminal => "setup 需要在终端上提问；脚本里请用 setup --non-interactive。".to_owned(),
        KeysMsg::WizardTitle { version, first } => if *first { format!("Andromeda {version} · 首次配置") } else { format!("Andromeda {version} · 配置") },
        KeysMsg::WizardIdentity { principal, uid } => match uid { Some(uid) => format!("身份     {principal}（uid {uid}）"), None => format!("身份     {principal}") },
        KeysMsg::WizardPostureNote { config } => format!("         向导不修改姿态。要调严为 personal：编辑 {config} 的 [posture] force_kind，然后重启 andromedad。"),
        KeysMsg::WizardState { keys, routed } => format!("现状     {}，{}。", if *keys == 0 { "没有已录入的 key".to_owned() } else { format!("{keys} 个服务商已录入 key") }, if *routed { "已有默认模型" } else { "没有默认模型" }),
        KeysMsg::WizardStep { step, total } => format!("第 {step} 步 / 共 {total} 步  {}", match step { 1 => "选择服务商（之后可用 andromeda keys add 继续添加）", 2 => "录入 key", 3 => "选择默认模型", _ => "确认" }),
        KeysMsg::WizardProviderRow {
            index,
            display,
            id,
            enabled,
            menu,
        } => {
            let hint = match (enabled, menu) {
                (true, _) => "",
                (false, false) => "   当前未启用；在第 3 步设为默认服务商时，第 4 步一并启用",
                (false, true) => "   当前未启用；录入 key 不会启用它（菜单 2 设为默认时一并启用）",
            };
            format!("  {index}) {display:<24} {id}{hint}")
        }
        KeysMsg::WizardEnableNeedsApproval { separation } => format!(
            "主体分离为 {separation} 时，启用服务商需要批准：setup 让这个变更留着等待批准，并说明如何批准与应用（退出码 6）。"
        ),
        KeysMsg::WizardKeepsKey { name } => format!("{name} 保持不变。"),
        KeysMsg::WizardKeyNotDeleted { name } => {
            format!("andromedad 没有删除 {name}：它仍然保存着。")
        }
        KeysMsg::WizardChooseProviders => "输入编号，多个用逗号分隔: ".to_owned(),
        KeysMsg::WizardBadChoice => "不是可选的一项，请重新输入。".to_owned(),
        KeysMsg::WizardNoKeyNeeded { provider } => format!("{provider} 不需要 key。"),
        KeysMsg::WizardRetryOptions { provider } => format!(
            "  r) 重新输入   k) 保留并继续（之后用 andromeda keys test {provider} 复查）   s) 删除这个 key 并跳过该服务商"
        ),
        KeysMsg::WizardRetryPrompt => "选择 [r]: ".to_owned(),
        KeysMsg::WizardNoKeyedProvider => "选中的服务商都没有 key：没有可选的默认模型。".to_owned(),
        KeysMsg::WizardDefaultProvider { names } => format!(
            "默认服务商  {}",
            names
                .iter()
                .enumerate()
                .map(|(i, n)| format!("{}) {n}", i + 1))
                .collect::<Vec<_>>()
                .join("   ")
        ),
        KeysMsg::WizardDefaultPrompt => "选择 [1]: ".to_owned(),
        KeysMsg::WizardModelListTitle { provider, count, page, pages } => if *pages > 1 { format!("{provider} 的模型列表（来自服务商，{count} 个），第 {page}/{pages} 页（n 下一页，p 上一页）:") } else { format!("{provider} 的模型列表（来自服务商，{count} 个）:") },
        KeysMsg::WizardModelRow { index, model, recommended } => format!("  {index}) {model}{}", if *recommended { "      ← 发行版推荐" } else { "" }),
        KeysMsg::WizardModelHint => "  m) 手动输入模型 ID      / 输入关键字过滤".to_owned(),
        KeysMsg::WizardModelListUnavailable { provider } => format!("{provider} 没有给出模型列表：请手动输入模型 ID。"),
        KeysMsg::WizardStrongPrompt { default } => match default { Some(d) => format!("对话、规划与执行（strong 档）[{d}]: "), None => "对话、规划与执行（strong 档）: ".to_owned() },
        KeysMsg::WizardSmallPrompt => "后台小任务（small 档：分诊、分类、摘要；回车 = 与上面相同）: ".to_owned(),
        KeysMsg::WizardManualPrompt => "模型 ID: ".to_owned(),
        KeysMsg::WizardUnroutable { provider, prefix } => format!("LISA 无法把这个模型名路由到 {provider}（LISA 按 {prefix} 前缀识别该服务商）。请换一个模型。"),
        KeysMsg::WizardNotListed { provider, model } => format!("{model} 不在 {provider} 返回的模型列表中，仍要使用？[y/N]: "),
        KeysMsg::WizardPlanTitle => "将生成一个新代际，内容：".to_owned(),
        KeysMsg::WizardPlanStrong { provider, model } => {
            format!("  models/routes.toml   chat · plan · execute（对话、规划、执行）   {provider}   {model}")
        }
        KeysMsg::WizardPlanSmall { provider, model } => {
            format!("                       triage · summarize（分诊、摘要）      {provider}   {model}")
        }
        KeysMsg::WizardPlanEnable { provider } => {
            format!("  models/providers.toml   启用 {provider}（替换整个文件；它现在只有出厂内容）")
        }
        KeysMsg::WizardPlanRestart => {
            "LISA 会重启一次以使用新路由；进行中的对话由 LISA 自行恢复。".to_owned()
        }
        KeysMsg::WizardConfirm => "继续？[Y/n]: ".to_owned(),
        KeysMsg::WizardActivated { generation, change } => format!("已激活代际 {}（变更 {change}），验证通过。", generation.map_or_else(|| "?".to_owned(), |g| g.to_string())),
        KeysMsg::WizardDone => "完成。与 LISA 对话：andromeda chat 告诉你怎样打开对话。查看用量：andromeda usage。管理 key：andromeda keys list。".to_owned(),
        KeysMsg::WizardEnded { stored } => if stored.is_empty() { "已中止：什么都没有录入，也没有写路由。再运行 andromeda setup 继续。".to_owned() } else { format!("已中止：已录入的 key 保留（{}）；没有写路由。再运行 andromeda setup 选择默认模型。", stored.join("、")) },
        KeysMsg::WizardCannotEnablePriced { provider } => format!(
            "无法在这里启用 {provider}：models/providers.toml 开启了计价（[pricing]），setup 会替换整个文件。请改用对 models/providers.toml 的变更来启用它（`andromeda change propose`）。"
        ),
        KeysMsg::WizardViewsDiffer { providers, routes } => format!(
            "andromedad 的服务商（代际 {providers}）与路由（代际 {routes}）来自不同的代际：请再运行 andromeda setup。"
        ),
        KeysMsg::WizardCannotEnable { provider } => format!("无法在这里启用 {provider}：models/providers.toml 已有别的覆盖，向导不改写它们。请改用对 models/providers.toml 的变更来启用它（`andromeda change propose`）。"),
        KeysMsg::WizardMenuPrompt => "选择: ".to_owned(),
        KeysMsg::WizardMenu => "1) 添加服务商  2) 更换默认模型  3) 测试全部 key  q) 退出".to_owned(),
        KeysMsg::WizardCurrentProvider { id, key, enabled } => format!("  {id:<12} {}{}", if *key { "已录入 key" } else { "没有 key" }, if *enabled { "" } else { " · 未启用" }),
        KeysMsg::WizardCurrentRoute { purpose, provider, model } => format!("  路由 {purpose:<10} → {provider} {model}"),
        KeysMsg::SetupUnclear {
            field,
            change,
            stored,
        } => match (change, stored) {
            (Some(change), _) => format!(
                "andromedad 关于变更 {change} 的应答里没有 {field}：key 已保存，什么都没有应用。"
            ),
            (None, true) => format!(
                "andromedad 对变更的应答里没有 {field}：key 已保存，不知道变更是否已提交，什么都没有应用。"
            ),
            (None, false) => format!("andromedad 的应答里没有 {field}：没有写入任何东西。"),
        },
        KeysMsg::KeyWorks {
            provider,
            status,
            latency_ms,
            model,
            listed,
        } => {
            let details: Vec<String> = status
                .map(|status| format!("HTTP {status}"))
                .into_iter()
                .chain(latency_ms.map(|latency| format!("{latency} ms")))
                .collect();
            let details = if details.is_empty() {
                String::new()
            } else {
                format!("（{}）", details.join("，"))
            };
            let passed = format!("通过{details}");
            match (model, listed) {
                (Some(model), Some(false)) => format!(
                    "{provider} ✘ key 可用{details}，但路由使用的 {model} 不在服务商的模型列表中。\
                     运行 `andromeda setup` 换一个模型。"
                ),
                // A full-width bracket already ends `passed`.
                (Some(model), Some(true)) if details.is_empty() => {
                    format!("{provider} ✔ {passed} · {model} 在模型列表中")
                }
                (Some(model), Some(true)) => format!("{provider} ✔ {passed}· {model} 在模型列表中"),
                _ => format!("{provider} ✔ {passed}"),
            }
        }
        KeysMsg::NothingToTest => {
            "没有已录入 key 的服务商。先运行 `andromeda keys add <服务商>`。".to_owned()
        }
        KeysMsg::TestUnavailable => "andromedad 还不能探测服务商，没有测试任何 key。".to_owned(),
        KeysMsg::ProbeRefused { provider, detail } => {
            format!("{provider} ✘ andromedad 拒绝了探测：{detail}")
        }
        KeysMsg::NotEnabled { provider } => format!("{provider} – 未启用，没有测试它的 key"),
        KeysMsg::TestFailed { failed, total } => {
            format!("{total} 个服务商中有 {failed} 个未通过。")
        }
    }
}

fn ops(message: &OpsMsg) -> String {
    match message {
        OpsMsg::ServicesHeader => "名称\t账户\t状态\tPID\t已运行\t窗口内重启\t内存".to_owned(),
        OpsMsg::ServicesFooter { count, components } => {
            format!("共 {count} 个被管进程。内部组件：{components}")
        }
        OpsMsg::Restarting { service, state } => format!("正在重启 {service}（{state}）"),
        OpsMsg::StopOn { since, by } => {
            let mut text = "紧急停止已启用".to_owned();
            match (since, by) {
                (Some(since), Some(by)) => {
                    let _ = write!(text, "（自 {since}，由 {by} 触发）");
                }
                (Some(since), None) => {
                    let _ = write!(text, "（自 {since}）");
                }
                (None, Some(by)) => {
                    let _ = write!(text, "（由 {by} 触发）");
                }
                (None, None) => {}
            }
            text.push_str(
                "。agent 身份的进程已终止，lisa 与常驻服务已停止，模型网关拒绝一切请求。",
            );
            text
        }
        OpsMsg::StopEffects => "待确认事项在停止期间只能拒绝。恢复：`andromeda resume`".to_owned(),
        OpsMsg::ReasonDropped { too_long: true } => {
            "理由超过 256 个字符，没有记录；停止已照常生效".to_owned()
        }
        OpsMsg::ReasonDropped { too_long: false } => {
            "andromedad 没有接受理由；停止已照常生效，理由未记录".to_owned()
        }
        OpsMsg::NotStopped => "系统不在紧急停止状态，也没有未做完的恢复。".to_owned(),
        OpsMsg::ResumePrompt { code } => format!("输入确认码 {code} 解除紧急停止，直接回车取消: "),
        OpsMsg::ResumeCancelled => "未恢复，紧急停止仍然有效。".to_owned(),
        OpsMsg::ResumeNeedsYes => {
            "恢复需要在终端里输入确认码；没有终端时运行 `andromeda resume --yes`".to_owned()
        }
        OpsMsg::Resumed => "紧急停止已解除：lisa 与常驻服务重新启动。".to_owned(),
        OpsMsg::StopIncomplete {
            since,
            by,
            failures,
            detail,
        } => {
            let mut text = format!(
                "紧急停止已生效{}，但有步骤没有完成",
                stop_since(since.as_ref(), by.as_ref())
            );
            if failures.is_empty() {
                if let Some(detail) = detail {
                    let _ = write!(text, "：{detail}");
                }
            } else {
                let _ = write!(text, "：{}", failures.join("；"));
            }
            text.push_str("。用 `andromeda doctor` 检查；可以再运行一次 `andromeda stop`。");
            text
        }
        OpsMsg::StopNotOn { detail } => match detail {
            Some(detail) => format!("紧急停止没有生效：{detail}"),
            None => "andromedad 已应答，但说紧急停止没有生效。".to_owned(),
        },
        OpsMsg::StillStopped { since, by, detail } => {
            let mut text = format!("仍处于紧急停止{}", stop_since(since.as_ref(), by.as_ref()));
            if let Some(detail) = detail {
                let _ = write!(text, "：{detail}");
            }
            text.push('。');
            text
        }
        OpsMsg::ResumeIncomplete { detail } => {
            format!(
                "紧急停止已解除，但有步骤没有完成：{detail}。用 `andromeda services list` 检查。"
            )
        }
        OpsMsg::BadService => "这不是服务名；参见 `andromeda services list`。".to_owned(),
    }
}

fn stop_since(since: Option<&String>, by: Option<&String>) -> String {
    match (since, by) {
        (Some(since), Some(by)) => format!("（自 {since} 起，由 {by} 发起）"),
        (Some(since), None) => format!("（自 {since} 起）"),
        (None, Some(by)) => format!("（由 {by} 发起）"),
        (None, None) => String::new(),
    }
}

fn seq_text(seq: Option<u64>) -> String {
    seq.map(|seq| format!("审计序号 {seq}。"))
        .unwrap_or_default()
}

// 每条消息一个分支。
#[allow(clippy::too_many_lines)]
fn approvals(message: &ApprovalsMsg) -> String {
    match message {
        ApprovalsMsg::BadId => "需要待确认事项的 ID，或至少它的前 8 个字符。".to_owned(),
        ApprovalsMsg::NoSuchItem => "最近 200 个待确认事项里没有以此开头的 ID。".to_owned(),
        ApprovalsMsg::Ambiguous { count } => format!("有 {count} 个事项以此开头；请多给几位。"),
        ApprovalsMsg::NoneListed { state } => format!("没有待确认事项（{state}）。"),
        ApprovalsMsg::ListHeader => "ID\t种类\t风险\t污点\t剩余\t会话\t摘要".to_owned(),
        ApprovalsMsg::Yes => "是".to_owned(),
        ApprovalsMsg::No => "否".to_owned(),
        ApprovalsMsg::ListFooter { pending } => {
            format!("{pending} 项待确认。详情：andromeda approvals show <ID>")
        }
        ApprovalsMsg::WatchHeader { at } => format!("— 更新于 {at} —"),
        ApprovalsMsg::Title { id, state, left } => match left {
            Some(left) => format!("待确认事项 {id}  状态 {state} · 剩余 {left}"),
            None => format!("待确认事项 {id}  状态 {state}"),
        },
        ApprovalsMsg::Facts {
            kind,
            risk,
            session,
            origin,
            generation,
        } => {
            let mut text = format!("种类 {kind} · 风险 {risk}");
            if let Some(session) = session {
                let _ = write!(text, " · 会话 {session}");
                if let Some(origin) = origin {
                    let _ = write!(text, "（{origin}）");
                }
            }
            if let Some(generation) = generation {
                let _ = write!(text, " · 代际 {generation}");
            }
            text
        }
        ApprovalsMsg::Tainted { sources, dropped } => {
            let mut text = "污点：该会话读入过不可信内容".to_owned();
            if sources.is_empty() && *dropped == 0 {
                text.push_str("（来源未报告）");
            } else if !sources.is_empty() {
                let _ = write!(text, " —— {}", sources.join("；"));
            }
            if *dropped > 0 {
                let _ = write!(text, "（另有 {dropped} 个来源未列出）");
            }
            text
        }
        ApprovalsMsg::Untrusted { text } => format!("harness 自述（不可信）  {text}"),
        ApprovalsMsg::OperationsTitle => "变更涉及的文件：".to_owned(),
        ApprovalsMsg::ActionsTitle => "内核解析出的动作：".to_owned(),
        ApprovalsMsg::Reasons { reasons } => format!("需要确认的原因  {}", reasons.join("；")),
        ApprovalsMsg::Tool { name } => format!("工具            {name}"),
        ApprovalsMsg::SessionGrants { grants } => {
            format!("选 --scope session 时本会话内还将允许  {}", grants.join("；"))
        }
        ApprovalsMsg::ConfirmsForSession => {
            "批准同时为本会话确认下列各项（之后同样的调用不再询问）：".to_owned()
        }
        ApprovalsMsg::ConfirmsForSessionKey { key } => format!("  - {key}"),
        ApprovalsMsg::ConfirmsForSessionUnknown => {
            "批准是否还为本会话确认了别的：未知（andromedad 没有说）".to_owned()
        }
        ApprovalsMsg::Binds { text } => format!("摘要还绑定了    {text}"),
        ApprovalsMsg::Scopes { scopes } => format!("可选范围        {}", scopes.join(" | ")),
        ApprovalsMsg::Digest { short } => format!("摘要            sha256 {short}"),
        ApprovalsMsg::AskStats {
            asked,
            denied,
            minutes,
        } => format!("本会话最近 {minutes} 分钟内被询问 {asked} 次，拒绝 {denied} 次。"),
        ApprovalsMsg::NotPending { state } => {
            format!("该事项已不是待确认状态（现在是 {state}）；没有发出任何决定。")
        }
        ApprovalsMsg::NotThisDigest => "给出的摘要不是该事项的；没有发出任何决定。".to_owned(),
        ApprovalsMsg::DigestDiffers => {
            "该事项的摘要与本 CLI 按它绑定的内容算出的不符；没有发出任何决定。请报告此问题。"
                .to_owned()
        }
        ApprovalsMsg::CannotVerify { kind } => {
            format!("本 CLI 不能核对 {kind} 类的摘要，所以不批准这个事项。拒绝可以在这里做。")
        }
        ApprovalsMsg::ChangeDiffers { what } => format!(
            "andromedad 对这个变更的记录与该事项不符（{what}）；没有发出任何决定。请报告此问题。"
        ),
        ApprovalsMsg::ChangeCut { files } => format!(
            "不能批准这个变更：andromedad 对每个文件至多显示 64 KiB 的差异，这里被截断了（{}），批准就等于放行没看到的内容。没有发出任何决定。请拒绝它，并让提出者拆成读得完的几个变更。",
            files.join("、")
        ),
        ApprovalsMsg::ChangeNotAwaiting { state } => {
            format!("这个变更已不在等待批准（现在是 {state}）；没有发出任何决定。")
        }
        ApprovalsMsg::Approved { scope, seq } => format!("已批准（{scope}）。{}", seq_text(*seq)),
        ApprovalsMsg::Denied { seq } => format!("已拒绝。{}", seq_text(*seq)),
        ApprovalsMsg::Withdrawn { id } => format!(
            "已撤销 {id}：没有做出决定就撤回了它，等待它的一方被拒绝，什么都没有授予（审计为 approval.cancelled）。"
        ),
        ApprovalsMsg::Replaced => {
            "该事项在显示之后变了（andromedad 记的摘要不同）；请重新查看。".to_owned()
        }
        ApprovalsMsg::AgentSurface { evidence } => format!(
            "andromedad 拒绝了：这个终端属于 agent 的桌面（{evidence}）。请在操作员自己的终端里决定。"
        ),
        ApprovalsMsg::AgentSurfaceNoNewPrivs { evidence } => format!(
            "andromedad 拒绝了：当前 shell 带着 no_new_privs，与 agent 起的每个进程一样，所以不接受从这里\
             做出的决定（{evidence}）。常见原因：容器以 --security-opt no-new-privileges 启动（docker \
             exec 进来的 shell 会继承），或终端是从带 NoNewPrivileges= 的 systemd 单元里起的。请换一个\
             不带它的 shell 来批准。"
        ),
        ApprovalsMsg::NeedsDigest => "没有终端时，approve 与 deny 必须给出完整 ID 与 --digest\
                                      （`andromeda approvals show --json <ID>` 里都有）；--yes 不能代替。"
            .to_owned(),
        ApprovalsMsg::HarnessContext => "设置了 ANDROMEDA_SESSION 的环境里不运行 approve：那是 \
                                         harness 的上下文，andromedad 同样会拒绝。请在操作员的终端里批准。"
            .to_owned(),
        ApprovalsMsg::ScopeNotOffered { offered } => {
            format!("没有提供这个范围；该事项提供：{}。", offered.join("、"))
        }
        ApprovalsMsg::CodePrompt { code, tainted } => format!(
            "{}输入确认码 {code} 批准，直接回车取消: ",
            if *tainted {
                "该会话读入过不可信内容。"
            } else {
                ""
            }
        ),
        ApprovalsMsg::Cancelled => "没有做出任何决定。".to_owned(),
        ApprovalsMsg::ReasonTooLong => "原因超过 500 个字符。".to_owned(),
        ApprovalsMsg::DenyPrompt => "按回车拒绝，Ctrl-D 取消: ".to_owned(),
    }
}

fn audit(message: &AuditMsg) -> String {
    match message {
        AuditMsg::NoRecords => "没有匹配的审计记录".to_owned(),
        AuditMsg::More {
            after_seq: Some(seq),
            ..
        } => format!("可能还有匹配的记录；保持同样的过滤条件，用 --after-seq {seq} 继续"),
        AuditMsg::More {
            before_seq: Some(seq),
            ..
        } => format!("可能还有更早的匹配记录；保持同样的过滤条件，用 --before-seq {seq} 继续"),
        AuditMsg::More { .. } => {
            "可能还有匹配的记录；用 --since 与 --until 缩小范围，或用 --after-seq、--reverse 从旧到新翻页"
                .to_owned()
        }
        AuditMsg::ScanLimitHit => "andromedad 达到了单次扫描上限；列出的可能不是全部匹配的记录".to_owned(),
        AuditMsg::Reconnecting { seconds } => format!("andromedad 没有应答；{seconds} 秒后重试"),
        _ => audit_check(message),
    }
}

fn mark(passed: bool) -> char {
    if passed { '✔' } else { '✘' }
}

fn span(first_seq: Option<u64>, last_seq: Option<u64>) -> String {
    match (first_seq, last_seq) {
        (Some(first), Some(last)) => format!("（seq {first} → {last}）"),
        _ => String::new(),
    }
}

/// `audit verify` 与 `audit export`（T10-14）。
#[allow(clippy::too_many_lines)]
fn audit_check(message: &AuditMsg) -> String {
    match message {
        AuditMsg::VerifyRecords { records: 0, .. } => "审计链：没有记录".to_owned(),
        AuditMsg::VerifyRecords {
            records,
            first_seq,
            last_seq,
            anchored,
            confirmed_by,
        } => {
            let before = first_seq.map_or(0, |seq| seq.saturating_sub(1));
            let anchor = match (anchored, confirmed_by) {
                (false, _) => String::new(),
                (true, Some(by)) => {
                    format!(
                        "，起点在 seq {before} 之后（已清理；seq {by} 的 audit.pruned 确认了锚点）"
                    )
                }
                (true, None) => {
                    format!("，起点在 seq {before} 之后，这里没有 audit.pruned 记录确认它")
                }
            };
            format!(
                "审计链：{} 条{}{anchor}",
                grouped(*records),
                span(*first_seq, *last_seq)
            )
        }
        AuditMsg::VerifyChecks {
            seq_continuous,
            chain_intact,
            tail,
        } => {
            let tail = match tail {
                Some(matches) => format!("{} 链尾与守护进程一致", mark(*matches)),
                None => "– 未核对链尾".to_owned(),
            };
            let seq = match seq_continuous {
                Some(continuous) => format!("{} 序号连续", mark(*continuous)),
                None => "– 未检查序号".to_owned(),
            };
            let chain = match chain_intact {
                Some(intact) => format!("{} 哈希链完整", mark(*intact)),
                None => "– 未检查哈希链".to_owned(),
            };
            format!("  {seq}   {chain}   {tail}")
        }
        AuditMsg::VerifyProblem {
            problem,
            seq,
            line,
            expected,
            actual,
        } => {
            let at = match (seq, line) {
                (Some(seq), Some(line)) => format!("seq {seq}（第 {line} 行）："),
                (Some(seq), None) => format!("seq {seq}："),
                (None, Some(line)) => format!("第 {line} 行："),
                (None, None) => String::new(),
            };
            let diff = match (expected, actual) {
                (Some(expected), Some(actual)) => format!("；应为 {expected}，实为 {actual}"),
                _ => String::new(),
            };
            format!("  ✘ {at}{}{diff}", chain_problem(*problem))
        }
        AuditMsg::VerifyMore { count } => format!("  ……另有 {} 个未列出", grouped(*count)),
        AuditMsg::TimeWentBack { count } => {
            format!(
                "  ! {} 条记录的时间早于前一条（时钟被回拨）",
                grouped(*count)
            )
        }
        AuditMsg::UnknownKinds { count } => format!(
            "  ! {} 条记录的事件类型本版本不认识（较新版本写入）",
            grouped(*count)
        ),
        AuditMsg::VerifyTail { seq, hash } => format!(
            "链尾：seq {seq}，哈希 {hash}。把两者存到这台机器之外，之后可以核对它们仍在链上。"
        ),
        AuditMsg::VerifyPassed => "通过".to_owned(),
        AuditMsg::VerifyNothing => "什么都没有检查：这个范围里没有记录".to_owned(),
        AuditMsg::QuarantineHint {
            after_seq: Some(after),
            resume_seq: Some(resume),
            first_from,
        } => {
            let first = first_from.map_or_else(String::new, |from| format!("--from-seq {from} "));
            format!(
                "日志从 seq {after} 跳到 seq {resume}（导出首行说范围内有一次隔离）。请分别校验两侧：`andromeda audit verify {first}--to-seq {after}` 与 `andromeda audit verify --from-seq {}`。跨过跳号的那一步两边都不检查：两侧都通过不等于整份日志通过。",
                resume + 1
            )
        }
        AuditMsg::QuarantineHint { .. } => {
            "导出首行说范围内有一次隔离。请用 --to-seq 与 --from-seq 分别校验两侧；跨过隔离的那一步两边都不检查。".to_owned()
        }
        AuditMsg::TailMoving => {
            "核对链尾时 andromedad 的日志一直在增长，所以没有核对链尾".to_owned()
        }
        AuditMsg::VerifyFailed { problems } => {
            format!("审计链未通过校验：{} 个问题", grouped(*problems))
        }
        AuditMsg::TailUnknown => "andromedad 没有给出审计链尾，未核对链尾".to_owned(),
        AuditMsg::FromAfterTo => "--from-seq 在 --to-seq 之后".to_owned(),
        AuditMsg::FileUnreadable { error } => format!("无法读取导出文件：{error}"),
        AuditMsg::ExportedRecords {
            records: 0, path, ..
        } => format!("没有记录可导出；已写入 {path}。"),
        AuditMsg::ExportedRecords {
            records,
            first_seq,
            last_seq,
            path,
        } => format!(
            "已导出 {} 条记录{}到 {path}。",
            grouped(*records),
            span(*first_seq, *last_seq)
        ),
        AuditMsg::ExportedBytes { bytes, path } => {
            format!("已导出 CSV（{} 字节）到 {path}。", grouped(*bytes))
        }
        AuditMsg::ExportSelection => "带 --kind 的导出只是部分记录，无法校验它的链。".to_owned(),
        AuditMsg::ExportExists { path } => format!("{path} 已存在；请导出到一个新文件"),
        AuditMsg::ExportWriteFailed { error } => format!("无法写入导出：{error}"),
        AuditMsg::ExportIncomplete { problem } => {
            format!(
                "andromedad 给出的导出不完整或被改动：{}",
                chain_problem(*problem)
            )
        }
        AuditMsg::ExportToTerminal => {
            "不会把审计日志写到终端：其中有 harness 与模型的原话。请给一个文件，或者用管道。"
                .to_owned()
        }
        AuditMsg::PartialRemoved => "已删除不完整的文件。".to_owned(),
        AuditMsg::NoRecords
        | AuditMsg::More { .. }
        | AuditMsg::ScanLimitHit
        | AuditMsg::Reconnecting { .. } => audit(message),
    }
}

fn chain_problem(problem: ChainProblem) -> &'static str {
    match problem {
        ChainProblem::BadHeader => "不是审计导出（没有版本 1 的导出首行）",
        ChainProblem::NotVerifiable => "导出只含部分记录（--kind），无法校验链",
        ChainProblem::HeaderMismatch => "导出首行说的第一条记录与实际不符",
        ChainProblem::ParseError => "不是审计记录",
        ChainProblem::SeqDuplicate => "序号重复",
        ChainProblem::SeqGap => "序号有缺口",
        ChainProblem::ChainBroken => "哈希链断裂",
        ChainProblem::Incomplete => "导出在末行之前就结束了",
        ChainProblem::EndMismatch => "末行与读到的内容不符",
        ChainProblem::TrailingData => "末行之后还有内容",
        ChainProblem::TailMismatch => "链的末端与 andromedad 的日志末端不一致",
        ChainProblem::AnchorUnconfirmed => {
            "链从已清理的记录之后开始，但没有 audit.pruned 记录确认这个锚点"
        }
        ChainProblem::QuarantineCrossed => "导出跨越了一次隔离：序号在那里跳过，之后的链没有检查",
    }
}

fn view(message: &ViewMsg) -> String {
    match message {
        ViewMsg::CostUnknown { unpriced } => format!("花费未知（{unpriced} 次未定价）"),
        ViewMsg::CostAtLeast { cost, unpriced } => match unpriced {
            Some(n) => format!("≥ {cost}（{n} 次未定价）"),
            None => format!("≥ {cost}（未定价次数未记录）"),
        },
        ViewMsg::UsagePerSessionUnrecorded => {
            "这个版本的 andromedad 不记录按会话的用量历史，所以 --by session 与 --session 无法回答；请看 andromeda usage 的合计（按服务商、模型或天）".to_owned()
        }
        ViewMsg::UsageHeader {
            since,
            attribution,
            pricing,
        } => {
            let attribution = match attribution.as_str() {
                "unattributed" => "未归属（LISA 尚未声明会话）".to_owned(),
                "session" => "按会话".to_owned(),
                other => other.to_owned(),
            };
            format!(
                "用量 · {since} 起 · 会话归属：{attribution} · 价格表：{}",
                if *pricing { "已启用" } else { "未启用" }
            )
        }
        ViewMsg::BudgetsHeader => "预算\t请求\t输入 token\t输出 token\t花费".to_owned(),
        ViewMsg::BudgetToday => "今日".to_owned(),
        ViewMsg::BudgetMonth => "本月".to_owned(),
        ViewMsg::BudgetUnattributedToday => "未归属 今日".to_owned(),
        ViewMsg::BudgetOriginToday { origin } => format!("{origin} 今日"),
        ViewMsg::BudgetSession { id } => format!("会话 {id}"),
        ViewMsg::BudgetOther { scope, key } => format!("{scope} {key}（预算）"),
        ViewMsg::Exhausted { dimension } => format!("已用尽：{dimension}"),
        ViewMsg::RowsTitle { by } => match by.as_str() {
            "provider" => "按服务商".to_owned(),
            "model" => "按模型".to_owned(),
            "session" => "按会话".to_owned(),
            "day" => "按日期".to_owned(),
            other => format!("按 {other}"),
        },
        ViewMsg::RowsHeader { by } => format!(
            "{}\t请求\t失败\t输入 token\t其中缓存\t输出 token\t估算\t花费",
            match by.as_str() {
                "provider" => "服务商".to_owned(),
                "model" => "模型".to_owned(),
                "session" => "会话".to_owned(),
                "day" => "日期".to_owned(),
                other => other.to_owned(),
            }
        ),
        ViewMsg::Total => "合计".to_owned(),
        ViewMsg::NoRows => "这段时间没有模型请求".to_owned(),
        ViewMsg::Resets { list } => format!("重置：{list}"),
        ViewMsg::HarnessHeader => "部件\t名称\t环\t域\t自代际\t来源\t说明".to_owned(),
        ViewMsg::NoComponent { name, known } => {
            format!("这个代际没有部件 {name}；现有：{known}")
        }
        ViewMsg::Generation { generation } => format!("当前代际 {generation}"),
    }
}

// 每条消息一个分支。
#[allow(clippy::too_many_lines)]
fn doctor(message: &DoctorMsg) -> String {
    match message {
        DoctorMsg::PostureLine {
            kind,
            boundary,
            separation,
            egress,
        } => format!(
            "姿态       {} · 边界 {} · 主体分离 {} · 出网控制 {}",
            or_unknown(kind.as_deref()),
            or_unknown(boundary.as_deref()),
            or_unknown(separation.as_deref()),
            or_unknown(egress.as_deref())
        ),
        DoctorMsg::PostureBasis { signals, overrides } => {
            let mut line = format!(
                "边界依据   {}",
                match signals.as_deref() {
                    None => "信号未知".to_owned(),
                    Some([]) => "没有信号".to_owned(),
                    // Each ends with a full-width parenthesis: no space before `·`.
                    Some(signals) => signals.iter().map(signal).collect::<Vec<_>>().join("· "),
                }
            );
            match overrides.as_deref() {
                None => line.push_str("；覆盖未知"),
                Some([]) => {}
                Some(overrides) => {
                    let _ = write!(line, "；覆盖：{}", overrides.join("、"));
                }
            }
            line
        }
        DoctorMsg::PostureSandbox { backend, features } => format!(
            "沙箱       {}：{}",
            or_unknown(backend.as_deref()),
            list_or_none(features.as_deref())
        ),
        DoctorMsg::PostureLimits {
            cpu_millis,
            cpu_source,
            memory_bytes,
            memory_source,
            host_memory_bytes,
        } => {
            let mut line = match cpu_millis {
                Some(millis) => format!("限额       CPU {millis}m"),
                None => "限额       CPU 未知".to_owned(),
            };
            if let Some(from) = cpu_source {
                let _ = write!(line, "（{}）", source(from));
            }
            line.push_str(if line.ends_with('）') { "· " } else { " · " });
            match memory_bytes {
                Some(bytes) => {
                    let _ = write!(line, "内存 {}", gib(*bytes));
                }
                None => line.push_str("内存未知"),
            }
            let mut notes = Vec::new();
            if let Some(from) = memory_source {
                notes.push(source(from));
            }
            if let Some(host) = host_memory_bytes {
                notes.push(format!("宿主 MemTotal {}", gib(*host)));
            }
            if !notes.is_empty() {
                let _ = write!(line, "（{}）", notes.join("；"));
            }
            line
        }
        DoctorMsg::PosturePersonal { mounts, hidden } => match mounts.as_deref() {
            None | Some([]) => format!("个人数据   {}", list_or_none(mounts.as_deref())),
            Some(mounts) => format!(
                "个人数据   {}（{}）",
                mounts.join("、"),
                match hidden {
                    Some(true) => "已对工具隐藏",
                    Some(false) => "未对工具隐藏",
                    None => "是否已对工具隐藏未知",
                }
            ),
        },
        DoctorMsg::PostureDegraded { codes } => {
            format!("降级       {}", list_or_none(codes.as_deref()))
        }
        DoctorMsg::PostureUnknown => "姿态       未知（见下面的检查）".to_owned(),
        DoctorMsg::Header {
            cli,
            daemon,
            schema,
            profile,
        } => {
            let mut line = format!("Andromeda {cli}");
            match daemon {
                Some(daemon) => {
                    let _ = write!(line, " · andromedad {daemon}");
                }
                None => line.push_str(" · andromedad（未报告版本）"),
            }
            let _ = write!(line, " · API v{}", crate::client::API_VERSION);
            if let Some(schema) = schema {
                let _ = write!(line, " · 状态卷 schema {schema}");
            }
            if let Some(profile) = profile {
                let _ = write!(line, " · profile {profile}");
            }
            line
        }
        DoctorMsg::HeaderOffline { cli } => format!("Andromeda {cli} · 连不上 andromedad"),
        DoctorMsg::DaemonAnswers {
            version,
            uptime_seconds,
        } => match (version, uptime_seconds) {
            (Some(version), Some(up)) => {
                format!(
                    "andromedad {version} 有应答（已运行 {}）",
                    super::duration(*up)
                )
            }
            (Some(version), None) => format!("andromedad {version} 有应答"),
            _ => "andromedad 有应答".to_owned(),
        },
        DoctorMsg::DaemonFailed { detail } => {
            format!("andromedad 有应答，但没有给出健康状态：{detail}")
        }
        DoctorMsg::DaemonUnreachable { detail } => format!("连不上 andromedad：{detail}"),
        DoctorMsg::ApiVersion { version } => format!("控制接口 v{version}"),
        DoctorMsg::ApiVersionMismatch { found } => format!(
            "andromedad 使用控制接口版本 {}，本 CLI 使用 v{}：请安装相互匹配的版本",
            found.as_deref().unwrap_or("（无）"),
            crate::client::API_VERSION
        ),
        DoctorMsg::NotServed => "这个 andromedad 还不报告这一项".to_owned(),
        DoctorMsg::ProbeUnreachable { detail } => format!(
            "andromedad 不应答（{detail}）。环境报告由 andromedad 采集，带着特权助手的沙箱事实与部署姿态；\
             不经它能查的内容请用 `andromeda doctor`。"
        ),
        DoctorMsg::ProbeNotServed => {
            "这个 andromedad 还不提供 GET /v2/posture，没有环境报告可显示".to_owned()
        }
        DoctorMsg::ProbeHidden { principal } => format!(
            "环境报告只给 operator 与 host 看（挂载的根路径里可能有宿主的用户名）；你是 {principal} 主体"
        ),
        DoctorMsg::ProbeNotCollected => {
            "andromedad 还没有环境报告：启动第 7 步采集之前，姿态一直是待定".to_owned()
        }
        DoctorMsg::NotVisible { principal } => format!("不向 {principal} 主体显示"),
        DoctorMsg::RequestFailed { detail } => format!("无法读取：{detail}"),
        DoctorMsg::NotReported => "andromedad 没有报告这一项".to_owned(),
        DoctorMsg::Identity { principal, uid } => {
            let uid = uid.map(|uid| format!("（uid {uid}）")).unwrap_or_default();
            if principal == "operator" {
                format!("主体 operator{uid}")
            } else {
                format!("主体 {principal}{uid}：operator 能看到本报告的更多内容")
            }
        }
        DoctorMsg::PostureMissing => "andromedad 的应答里没有姿态：无法为隔离作任何担保".to_owned(),
        DoctorMsg::Boundary { boundary, kind } => {
            if matches!(boundary.as_str(), "container" | "vm" | "jail") {
                format!("{kind} · 边界 {boundary}")
            } else {
                format!("{kind} · 边界 {boundary}：没有机器边界，命令执行会被拒绝")
            }
        }
        DoctorMsg::Separation { value } => {
            if value == "full" {
                "主体分离（full）".to_owned()
            } else {
                format!("主体分离 {value}：agent 的进程没有被隔开")
            }
        }
        DoctorMsg::NoSandbox => "没有沙箱后端：命令无法被约束".to_owned(),
        DoctorMsg::Sandbox { backend, features } => {
            if features.is_empty() {
                format!("{backend}（无特性）")
            } else {
                format!("{backend}，特性：{}", list(features))
            }
        }
        DoctorMsg::Egress { value } => match value.as_str() {
            "enforced" => "出网控制 enforced".to_owned(),
            "cooperative" => "出网控制 cooperative：允许清单不由内核强制，LISA 的子代理、任务引擎运行与\
                              定时心跳可以绕过代理直连 IP 字面量的 URL（处理不可信内容之前请给容器加 \
                              CAP_NET_ADMIN）"
                .to_owned(),
            other => format!("出网控制 {other}：出站流量不受控制"),
        },
        DoctorMsg::LimitsDelegated => "cgroup 限额已委派".to_owned(),
        DoctorMsg::LimitsNotDelegated => "cgroup 未委派：每次执行的 cgroup 限额与批准来源检查第 2 条都不可用\
                                          （限额退回 rlimit）。默认的 Docker 容器无法委派；请改用 VM 单元\
                                          （Delegate=yes），或把 [spawner] cgroup_base 设为一个属 root、\
                                          cpu、memory 与 pids 控制器可用的子树"
            .to_owned(),
        DoctorMsg::Resources {
            cpu_millis,
            memory_bytes,
        } => {
            let cpu = cpu_millis.map_or_else(|| "CPU 未知".to_owned(), |cpu| format!("CPU {cpu}m"));
            let memory = memory_bytes.map_or_else(
                || "内存未知".to_owned(),
                |memory| format!("内存 {}", super::bytes(memory)),
            );
            format!("{cpu} · {memory}（建议 2000m 与 5.5 GiB）")
        }
        DoctorMsg::PersonalDataHidden => "没有对工具可见的个人数据".to_owned(),
        DoctorMsg::PersonalDataUnhidden => "个人数据对 agent 的工具可见".to_owned(),
        DoctorMsg::PersonalDataUnknownBinds { mounts } => format!(
            "没有对工具可见的个人数据，但其中只因来历不明才被隐藏的有：{}（认不出是卷的绑定挂载按个人数据处理，命令不能在被隐藏的目录里运行；里面没有个人数据的话，改挂 Docker 命名卷，或 tmpfs 这样的整个文件系统）",
            mounts.join("、")
        ),
        DoctorMsg::HarnessSandboxed => "LISA 在沙箱中运行".to_owned(),
        DoctorMsg::HarnessUnsandboxed => "LISA 没有在沙箱中运行".to_owned(),
        DoctorMsg::LisaWebReachable => {
            "工具进程能经回环连到 LISA 的 Web 服务，而 LISA 把它当作机主：工具可能批准自己的请求（给容器加 CAP_NET_ADMIN，或在 Landlock ABI 4、即 Linux 6.7 及以上的内核上运行）"
                .to_owned()
        }
        DoctorMsg::LisaWebNotReported => {
            "未报告：andromedad 没有说明是什么挡住工具进程经回环连到 LISA 的 Web 服务".to_owned()
        }
        DoctorMsg::LisaWebClosed { mechanism } => match mechanism.as_str() {
            "nft" => "工具账户（agent）连不到 LISA 的机主端口：数据包过滤（nft）拒绝它的连接".to_owned(),
            "landlock_port" => "执行器启动的工具连不到 LISA 的机主端口：由 Landlock 的连接规则挡住（执行器没有启动的进程，如 docker exec -u agent，不在其内）".to_owned(),
            other => format!("工具进程连不到 LISA 的机主端口：{other}"),
        },
        DoctorMsg::DegradedMissing => "姿态里没有降级列表，无法确认这一项".to_owned(),
        DoctorMsg::HarnessUnknown => {
            "没有报告 LISA 的隔离（未运行，或不向当前主体显示）".to_owned()
        }
        DoctorMsg::ChannelWithdrawn {
            integrity_unknown,
            path,
        } => format!(
            "包管理通道已撤回（{}）：系统文件可能被改动。检查之后删除 {path} 并重启特权助手",
            if *integrity_unknown {
                "integrity unknown"
            } else {
                "integrity"
            }
        ),
        DoctorMsg::ChannelDetectionOnly => {
            "root 包管理通道已开启，受保护文件只检测与恢复，不阻止".to_owned()
        }
        DoctorMsg::ChannelReported => "包管理通道报告正常".to_owned(),
        DoctorMsg::ChannelUnknown => "没有包管理通道的报告（未知）".to_owned(),
        DoctorMsg::ServicesUnlisted => "andromedad 没有列出任何服务，连 LISA 也没有".to_owned(),
        DoctorMsg::NotRecognized { explanation } => format!("身份未被识别：{explanation}"),
        DoctorMsg::OfflineIdentity {
            uid,
            user,
            operator_group,
        } => {
            let user = user
                .as_deref()
                .map(|user| format!("（{user}）"))
                .unwrap_or_default();
            let group = match *operator_group {
                "member" => "在 andromeda-operators 组里",
                "needs_relogin" => "已加入 andromeda-operators，需重新登录才生效",
                _ => "不在 andromeda-operators 组里",
            };
            format!("调用者   uid {uid}{user}，{group}")
        }
        DoctorMsg::SandboxReady { backend } => match backend {
            Some(backend) => format!("{backend} 就绪"),
            None => "就绪".to_owned(),
        },
        DoctorMsg::SandboxUnavailable { state } => {
            format!("沙箱未就绪（{state}）：执行类请求会得到 sandbox_unavailable")
        }
        DoctorMsg::ServicesReady { count } => format!("{count} 个服务就绪（与 LISA 对话：andromeda chat）"),
        DoctorMsg::ServicesNotReady { services } => format!("未就绪：{}", list(services)),
        DoctorMsg::ServicesFailed { services } => format!("关键服务失败：{}", list(services)),
        DoctorMsg::SafeModeNeedsPerson {
            service,
            from,
            to,
            why,
        } => {
            let number = |n: &Option<u64>| n.map_or_else(|| "?".to_owned(), |n| n.to_string());
            let held = service.as_deref().unwrap_or("它扣住的服务");
            format!(
                "处于安全模式{}：从第 {} 代回到第 {} 代需要人来决定{}。在线：`andromeda gen rollback {to}`；\
                 停掉 andromedad 时：`sudo andromeda rescue rollback --to {to}`，再 `sudo andromeda rescue clear-safe-mode`，\
                 然后启动 andromedad；要在当前代际上重试：`andromeda services restart {held}`",
                service
                    .as_deref()
                    .map_or_else(String::new, |s| format!("（因为 {s}）")),
                number(from),
                number(to),
                why.as_deref().map_or_else(String::new, |why| format!("：{why}")),
                to = number(to),
            )
        }
        DoctorMsg::SafeMode { service } => match service {
            Some(service) => format!("处于安全模式（因 {service}）"),
            None => "处于安全模式".to_owned(),
        },
        DoctorMsg::ProvidersOk { providers } => format!("最近一次探测通过：{}", list(providers)),
        DoctorMsg::ProvidersFailed { failed } => {
            format!(
                "最近一次探测失败：{}；见 `andromeda keys list`",
                list(failed)
            )
        }
        DoctorMsg::ProvidersNotProbed { providers } => {
            format!("尚未探测：{}", list(providers))
        }
        DoctorMsg::ProvidersNoKey => {
            "没有任何已启用的服务商录入了 key：用 `andromeda keys add <provider>` 添加".to_owned()
        }
        DoctorMsg::Generation {
            current,
            good,
            tainted,
        } => {
            let mut line = match good {
                Some(good) if good == current => format!("{current}（已标记良好）"),
                Some(good) => format!("{current}（最近已知良好 {good}）"),
                None => format!("{current}（还没有标记良好的代际）"),
            };
            if *tainted {
                line.push_str("，待复核");
            }
            line
        }
        DoctorMsg::McpServersNone => "LISA 没有配置第三方 MCP 服务器".to_owned(),
        DoctorMsg::McpServersUnreported { plugins } => format!(
            "andromedad 没有说 {} 是否配置了 MCP 服务器（`mcp_servers` 之前的 andromedad）",
            plugins.join("、")
        ),
        DoctorMsg::McpServersUnsandboxed {
            servers,
            unnamed,
            unreported,
        } => {
            let mut line = if servers.is_empty() {
                String::from("LISA 有第三方 MCP 配置")
            } else {
                format!(
                    "{} 个第三方 MCP 服务器：{}",
                    servers.len(),
                    servers.join("、")
                )
            };
            if !unnamed.is_empty() {
                let _ = write!(
                    line,
                    "{}{}（这里列不出服务器名）",
                    if servers.is_empty() { "，在 " } else { "；另在 " },
                    unnamed.join("、")
                );
            }
            if !unreported.is_empty() {
                let _ = write!(line, "；andromedad 没有说 {}", unreported.join("、"));
            }
            line.push_str(
                "。本版本里它们不在执行器的沙箱中：本地服务器作为 LISA 自己的子进程运行，带着 LISA 的权限、网络与环境（模型网关令牌与 LISA_WEB_TOKEN 在内），直到 `andromeda mcp wrap`（v0.2.x）；它们的结果会给会话打上污点",
            );
            line
        }
        DoctorMsg::FactoryPinned {
            generation,
            count,
            paths,
            unlisted,
            since,
            exact,
        } => {
            let more = if *unlisted == 0 {
                String::new()
            } else {
                format!(" 等，另有 {unlisted} 个")
            };
            format!(
                "镜像更新到代际 {} 时，{count} 个文件保留了覆盖的内容，没有用较新的出厂版本：{}{more}{}{}；请对照新的出厂内容检查（`andromeda rescue reset-routes` 取回出厂的模型路由）",
                known(*generation),
                paths.join("、"),
                inexact(*exact),
                later(*since)
            )
        }
        DoctorMsg::FactoryCounted {
            generation,
            count,
            since,
            exact,
        } => format!(
            "镜像更新到代际 {} 时，{count} 个文件保留了覆盖的内容，没有用较新的出厂版本{}{}；operator 的 `andromeda doctor` 会列出它们",
            known(*generation),
            inexact(*exact),
            later(*since)
        ),
        DoctorMsg::FactoryOverlayDropped {
            generation,
            previous,
            reason,
        } => {
            let why = reason.as_ref().map_or_else(String::new, |r| format!("：{r}"));
            let earlier = previous.map_or_else(|| "更早的代际".to_owned(), |p| format!("代际 {p}"));
            format!(
                "镜像更新（代际 {}）丢弃了覆盖，它在新的出厂层上没有通过检查{why}；覆盖的文件现在都是出厂的内容。覆盖仍在{earlier}里：修好失败的原因后可以回滚过去",
                known(*generation)
            )
        }
        DoctorMsg::FactoryKept { generation } => format!(
            "最近的出厂层（代际 {}）没有在它改过的文件上保留覆盖",
            known(*generation)
        ),
        DoctorMsg::FactoryNoUpdate => "没有记录到镜像更新".to_owned(),
        DoctorMsg::FactoryPruned => {
            "审计日志现存的记录里既没有镜像更新，也没有首次启动：更早的记录已被清理，镜像更新保留了什么无从知道".to_owned()
        }
        DoctorMsg::FactoryNotRecent { looked } => {
            format!("最近 {looked} 次代际激活里没有镜像更新；更早的没有读")
        }
        DoctorMsg::FactoryNotRecorded => {
            "这个 andromedad 不记录镜像更新保留了什么".to_owned()
        }
        DoctorMsg::GenerationUnverified { current } => format!(
            "代际 {current}（或它所基于的某个失败代际）没通过验证：需要人处理。`andromeda gen show {current}` 显示它的来源与没通过的检查项，`andromeda gen list` 标出哪一代没通过验证。变更或回滚产生的代际：`andromeda gen rollback --last-good`，或批准一个修好它的变更。出厂层（镜像）更新失败时回滚没用：在当前代际上批准修正，或按 F07 §4.1 处理（`sudo andromeda rescue factory-reset --level harness` 后重新应用修正，或换回上一个镜像）"
        ),
        DoctorMsg::GenerationUnreported { current } => {
            format!("代际 {current}：andromedad 没有报告它的验证状态（可能是较旧的 andromedad）")
        }
        DoctorMsg::DriftUnreverted {
            since,
            from,
            count,
            recorded,
            more,
        } => {
            let mut shown = match recorded.len() {
                0 => String::new(),
                n if n <= 5 => format!("；最近记录到的失败：{}", recorded.join("、")),
                n => format!("；最近记录到的失败：{} 等 {n} 处", recorded[..5].join("、")),
            };
            if *more && !recorded.is_empty() {
                shown.push_str("（审计里可能还有更多）");
            }
            format!(
                "漂移处理已升级{}：{count} 处受保护的内容没能还原或检查不了{shown}。需要人处理：`andromeda audit query --kind drift.reverted{}` 列出它们（带 `failed` 的记录与原因；记录的是错误码而不是路径时，是一次没能运行的扫描，需要什么见 andromedad 的日志）。手工把它们改回去（内核走不了的目录：`sudo andromeda rescue fix-perms`），下一次漂移扫描就会解除；或者经 `andromeda change propose --from <DIR> --title <TEXT>` 把这次改动作为变更收编，再经批准",
                since
                    .as_deref()
                    .map(|since| format!("（自 {since} 起）"))
                    .unwrap_or_default(),
                from.as_deref()
                    .map(|from| format!(" --since {from}"))
                    .unwrap_or_default()
            )
        }
        DoctorMsg::DriftEscalated {
            since,
            unreverted,
            truncated,
        } => {
            let count = |n: &Option<u64>| n.map_or_else(|| "数目未知的".to_owned(), |n| format!("{n} "));
            let at = |n: &Option<u64>| n.map_or_else(|| "数目未知的".to_owned(), |n| format!(" {n} "));
            format!(
                "漂移处理已升级{}：{}处没能还原或检查不了，上一次扫描在{}处停下。还原失败的路径见 drift.reverted 记录，原因见 andromedad 的日志",
                since
                    .as_deref()
                    .map(|since| format!("（自 {since} 起）"))
                    .unwrap_or_default(),
                count(unreverted),
                at(truncated)
            )
        }
        DoctorMsg::DriftNotVerified => {
            "andromedad 启动以来还没有完成过一次漂移扫描：它刚启动，或扫描一直失败（查看它的日志）".to_owned()
        }
        DoctorMsg::DriftUnreadable => {
            "andromedad 没有以本 CLI 读得懂的形式报告最近一次漂移扫描的时间".to_owned()
        }
        DoctorMsg::DriftPeriodUnknown { at } => {
            format!("最近一次扫描 {at}，但 andromedad 没有报告扫描周期，判断不了它是否够新")
        }
        DoctorMsg::DriftStale {
            since,
            interval_seconds,
        } => format!(
            "漂移扫描自 {since} 起就没有更新：超过两个扫描周期（{interval_seconds} 秒）没有完成过扫描；查看 andromedad 的日志"
        ),
        DoctorMsg::DriftChecked { at } => format!("最近一次扫描 {at}"),
        DoctorMsg::ToolHomeReady => {
            "工具账户的家目录就绪：是目录，属 agent，同组与其他账户不可写".to_owned()
        }
        DoctorMsg::ToolHomeUnusable { reason } => {
            let refused = "执行器的每次运行（agent 的命令、`andromeda exec`、软件包步骤）都会被拒绝，返回 503 tool_home_unavailable";
            let home = "工具账户的家目录（<workspace>/.home，缺省为 /workspace/.home）";
            let restart = "重启容器（VM 里 `systemctl restart andromeda-prepare.service`，或重启机器）";
            match reason.as_str() {
                "missing" => format!(
                    "{home}不存在：{refused}。要创建它，{restart}：工作区挂上之后，andromeda-init 会创建它，属 agent，权限 0700（只重启 andromedad 不会）。不运行 andromeda-init 的部署，以工具账户创建：`sudo -u agent mkdir -m 0700 <workspace>/.home`（不用 root，遇到链接会失败而不会跟过去）"
                ),
                "not_a_directory" => format!(
                    "{home}不是目录（是文件或链接）：{refused}。andromeda-init 会因它拒绝启动：删掉或改名那个路径上的文件或链接，再{restart}，andromeda-init 会创建目录"
                ),
                _ => format!(
                    "andromedad 检查不了{home}（权限或读写错误）：{refused}。只重启解决不了：检查工作区卷的权限与挂载（andromedad 的账户要能搜索工作区；错误见它的日志）"
                ),
            }
        }
        DoctorMsg::ToolHomeWrongOwner => {
            "工具账户的家目录（<workspace>/.home，缺省为 /workspace/.home）属别的账户，它可能放进工具运行时会读的文件：执行器的每次运行（agent 的命令、`andromeda exec`、软件包步骤）都会被拒绝，返回 503 tool_home_unavailable。先检查它，再把它挪到一边或删掉，然后重启容器（VM 里 `systemctl restart andromeda-prepare.service`，或重启机器）：andromeda-init 会创建一个新的（它只接管空的，有文件的会拒绝）。不要 chown：那样会留下被放进去的文件".to_owned()
        }
        DoctorMsg::ToolHomeInsecureMode => {
            "工具账户的家目录（<workspace>/.home，缺省为 /workspace/.home）同组或其他账户可写，它们可能放进工具运行时会读的文件：执行器的每次运行（agent 的命令、`andromeda exec`、软件包步骤）都会被拒绝，返回 503 tool_home_unavailable。先检查它，再把它挪到一边或删掉，然后重启容器（VM 里 `systemctl restart andromeda-prepare.service`，或重启机器）：andromeda-init 会创建一个新的，权限 0700。不要 chmod：那样会留下被放进去的文件".to_owned()
        }
        DoctorMsg::ToolHomeUnknown { code } => {
            format!("andromedad 报告工具账户的家目录为 {code}，本 CLI 不认识")
        }
        DoctorMsg::ToolHomeExecutorClosed => {
            "执行器没有打开：执行器的运行都无法开始，工具账户的家目录也没有检查（原因见 andromedad 的日志）".to_owned()
        }
        DoctorMsg::ToolHomeNotReported => {
            "andromedad 没有报告工具账户的家目录（早于发布清单第 57 项，那时家目录缺失会出错）：请更新它".to_owned()
        }
        DoctorMsg::Approvals {
            pending,
            oldest_seconds,
        } => match (pending, oldest_seconds) {
            (0, _) => "没有待确认事项".to_owned(),
            (pending, Some(age)) => {
                format!("{pending} 项待确认，最早的已等 {}", super::duration(*age))
            }
            (pending, None) => format!("{pending} 项待确认"),
        },
        DoctorMsg::NotStopped => "未处于紧急停止".to_owned(),
        DoctorMsg::Stopped { since, by } => stopped(since.as_deref(), by.as_deref()),
        DoctorMsg::AuditWritable => "审计日志可写".to_owned(),
        DoctorMsg::AuditUnwritable => "审计日志不可写：需要审计的操作都无法进行".to_owned(),
        DoctorMsg::Disk { free_bytes } => format!("剩余 {}", super::bytes(*free_bytes)),
        DoctorMsg::AdoptionNotHeld => "技能正文的漂移没有被扣住，照常收编".to_owned(),
        DoctorMsg::AdoptionVerifying { since } => {
            format!("启动时正在验证生效的代际，漂移收编暂时扣住（自 {since} 起）")
        }
        DoctorMsg::AdoptionStuck { since } => format!(
            "漂移收编自 {} 起一直扣住，等的启动时验证不会自己到来（等验证的那一代上面已有漂移代际）：停掉 andromedad，再运行 sudo andromeda rescue rollback --to <G>，G 是最近一条 held 为 \"adoption\" 的 drift.reverted 记录里的 generation（andromeda audit query --kind drift.reverted），或用 --last-good",
            since.as_deref().unwrap_or("某个不知道的时间")
        ),
        DoctorMsg::AdoptionFailedInForce => {
            "漂移收编被扣住：验证失败的代际在生效（出路见 generation 一项）".to_owned()
        }
        DoctorMsg::AdoptionUnknown { code } => {
            format!("漂移收编因这个 CLI 不认识的原因被扣住：{code}")
        }
        DoctorMsg::CliPath { path } => format!("{path}（已安装的位置）"),
        DoctorMsg::CliPathOther { path, expected } => {
            format!("{path}，不是 {expected}：请确认它是已安装的版本")
        }
        DoctorMsg::CliPathMissing => "PATH 里没有 andromeda".to_owned(),
        DoctorMsg::ProcReadable => "/proc 能看到其他进程".to_owned(),
        DoctorMsg::ProcHidden => "/proc 以 hidepid 挂载，无法核对批准来自哪里".to_owned(),
        DoctorMsg::NoProc => "这里没有 /proc".to_owned(),
        DoctorMsg::NoNewPrivsClear => "当前 shell 没有 no_new_privs".to_owned(),
        DoctorMsg::NoNewPrivsSet => "当前 shell 带着 no_new_privs，与 agent 的进程一样：andromedad \
                                     会拒绝从这里做出的每个批准决定（失败关闭）。常见原因：容器以 \
                                     --security-opt no-new-privileges 启动（docker exec 进来的 shell \
                                     会继承），或终端是从带 NoNewPrivileges= 的 systemd 单元里起的。\
                                     请换一个不带它的 shell 来批准"
            .to_owned(),
        DoctorMsg::NoNewPrivsUnknown => "读不到当前 shell 或其某个上级进程的 NoNewPrivs：andromedad 会拒绝\
                                         从这里做出的每个批准决定"
            .to_owned(),
        DoctorMsg::TerminalPrivate => "当前终端的属组不可写".to_owned(),
        DoctorMsg::TerminalGroupWritable => "其他用户可以写入当前终端：运行 `mesg n`".to_owned(),
        DoctorMsg::NoTerminal => "不是在终端里运行".to_owned(),
        DoctorMsg::Summary {
            total,
            passed,
            warned,
            failed,
            skipped,
        } => {
            format!("检查 {total} 项：{passed} 通过，{warned} 警告，{failed} 失败，{skipped} 跳过")
        }
        DoctorMsg::Unreachable => "连不上 andromedad；报告列出了本地能检查的内容".to_owned(),
        DoctorMsg::ChecksFailed => "有检查未通过，见报告".to_owned(),
        DoctorMsg::OfflineSocket { path, exists } => {
            if *exists {
                format!("socket   {path} 存在，但没有进程应答")
            } else {
                format!("socket   {path} 不存在")
            }
        }
        DoctorMsg::OfflineVolume { version, error } => match (version, error) {
            (Some(version), _) => format!("状态卷   VERSION {version}"),
            (None, Some(error)) => format!("状态卷   VERSION 无法读取：{error}"),
            (None, None) => "状态卷   VERSION 无法读取".to_owned(),
        },
        DoctorMsg::OfflineStartupFailure {
            step,
            code,
            message,
            fix,
        } => {
            let step = step
                .map(|step| format!("（第 {step} 步）"))
                .unwrap_or_default();
            let fix = fix
                .as_deref()
                .map(|fix| format!(" 处置：{fix}"))
                .unwrap_or_default();
            format!("启动     最近一次启动失败{step}：{code}：{message}。{fix}")
        }
        DoctorMsg::OfflineCheck { exit_code, output } => {
            let status =
                exit_code.map_or_else(|| "未结束".to_owned(), |code| format!("以 {code} 退出"));
            if output.is_empty() {
                format!("自检     andromedad --check {status}")
            } else {
                format!("自检     andromedad --check {status}：{output}")
            }
        }
        DoctorMsg::FootprintSampling { seconds } => format!("正在测量足迹，需要 {seconds} 秒……"),
        DoctorMsg::FootprintHeader {
            profile,
            form,
            cpus,
            memory,
            machine,
            idle,
            window_seconds,
            calibrated,
        } => {
            let machine = machine
                .as_ref()
                .map(|machine| format!(" · 本机 {machine}"))
                .unwrap_or_default();
            let idle = match idle {
                Some(true) => "空闲 ✔",
                Some(false) => "当前不空闲，结果仅供参考",
                None => "空闲 ?",
            };
            let window = if *window_seconds == 0 {
                "单次采样".to_owned()
            } else {
                format!("窗口 {window_seconds} s")
            };
            let calibrated = if *calibrated {
                "预算已校准"
            } else {
                "预算未校准（目标值，02 §10）"
            };
            format!(
                "足迹自检 · profile {profile} · {form} · 预算限额 {cpus} 核 / {memory}{machine} · {idle} · {window} · {calibrated}"
            )
        }
        DoctorMsg::FootprintColumns => "项\t实测\t预算\t结果".to_owned(),
        DoctorMsg::FootprintItemName { item } => footprint_item(item),
        DoctorMsg::FootprintNoteText { note } => footprint_note(note),
        DoctorMsg::FootprintOver {
            item,
            measured,
            budget,
        } => format!("{} 实测 {measured}，超出预算（{budget}）", footprint_item(item)),
        DoctorMsg::FootprintSkipped { item, note } => match note {
            Some(note) => format!("{} 未判定（{}）", footprint_item(item), footprint_note(note)),
            None => format!("{} 未判定", footprint_item(item)),
        },
        DoctorMsg::FootprintBudgets { error } => {
            format!("无法读取足迹预算，未做测量：{error}")
        }
    }
}

fn footprint_item(item: &FootprintItem) -> String {
    match item {
        FootprintItem::Pss(group) => format!("{group} 组 PSS"),
        FootprintItem::WorkingSet => "工作集".to_owned(),
        FootprintItem::IdleCpu => "空闲 CPU".to_owned(),
        FootprintItem::AuthorizeP99 => "授权判定 p99".to_owned(),
        FootprintItem::Startup => "启动到可对话".to_owned(),
    }
}

fn footprint_note(note: &FootprintNote) -> String {
    match note {
        FootprintNote::NeedsRoot => "需要 root".to_owned(),
        FootprintNote::VmNotMeasured => "虚拟机形态暂不测量".to_owned(),
        FootprintNote::NotIdle => "当前不空闲".to_owned(),
        FootprintNote::Settling => "启动后尚未稳定".to_owned(),
        FootprintNote::NotReported => "andromedad 没有给出".to_owned(),
        FootprintNote::NoBudget => "budgets.toml 里没有预算".to_owned(),
        FootprintNote::FewSamples { count } => format!("只有 {count} 次"),
        FootprintNote::Samples { count } => format!("{} 次", grouped(*count)),
        FootprintNote::Headroom { bytes: left } => format!("余量 {}", bytes(*left)),
        FootprintNote::ExcludesRuntime => "不含容器运行时".to_owned(),
        FootprintNote::IdleUnknown => "无法判断是否空闲".to_owned(),
        FootprintNote::Restarted => "lisa 之后重启过".to_owned(),
        FootprintNote::Unreadable { error } => format!("无法读取：{error}"),
    }
}

/// `andromeda gen`（T10-13）。
#[allow(clippy::too_many_lines)] // One arm per message.
fn generation(message: &GenMsg) -> String {
    match message {
        GenMsg::ListColumns => "\t代际\t时间\t来源\t验证\t标记".to_owned(),
        GenMsg::Source(source) => gen_source(source),
        GenMsg::Verified { ok: Some(true) } => "通过".to_owned(),
        GenMsg::Verified { ok: Some(false) } => "失败".to_owned(),
        GenMsg::Verified { ok: None } => "未验证".to_owned(),
        GenMsg::Marks {
            tainted,
            pinned,
            good,
        } => {
            let mut marks = Vec::new();
            match tainted {
                Some(true) => marks.push("待复核"),
                Some(false) => {}
                None => marks.push("待复核：?"),
            }
            if *pinned {
                marks.push("已固定");
            }
            if *good {
                marks.push("良好");
            }
            // No mark is "-", as for other empty cells: a message never
            // renders empty (`no_message_renders_empty`).
            if marks.is_empty() {
                return "-".to_owned();
            }
            marks.join("、")
        }
        GenMsg::NoGenerations => "andromedad 没有列出任何代际".to_owned(),
        GenMsg::Unreadable { key } => format!("无法读取 andromedad 的应答：其中没有 `{key}` 列表"),
        GenMsg::ShowTitle { generation, title } => match title {
            Some(title) if !title.is_empty() => format!("代际 {generation}：{title}"),
            _ => format!("代际 {generation}"),
        },
        GenMsg::ShowFacts {
            parent,
            created,
            source,
            tainted,
            good_since,
        } => {
            let parent = parent.map_or_else(|| "无".to_owned(), |parent| parent.to_string());
            let mut line = format!("上一代 {parent} · 创建于 {created} · 来源 {source}");
            match tainted {
                Some(true) => line.push_str(" · 待复核"),
                Some(false) => {}
                None => line.push_str(" · 待复核：?"),
            }
            if let Some(since) = good_since {
                let _ = write!(line, " · 自 {since} 起良好");
            }
            line
        }
        GenMsg::Classification {
            ring,
            kinds,
            executable,
            egress,
        } => {
            let executable = if *executable {
                "含可执行内容"
            } else {
                "不含可执行内容"
            };
            let kinds = if kinds.is_empty() { "无" } else { kinds };
            let egress = if egress.is_empty() { "无" } else { egress };
            format!("{ring} · {kinds} · {executable} · 新增出网：{egress}")
        }
        GenMsg::FactoryConflicts { paths } => {
            format!("出厂层在这一覆盖层之下有变化的文件：{paths}")
        }
        GenMsg::Check { name, ok, ms } => {
            let mark = if *ok { '✔' } else { '✘' };
            match ms {
                Some(ms) => format!("  {mark} {name}（{ms} 毫秒）"),
                None => format!("  {mark} {name}"),
            }
        }
        GenMsg::EntryColumns => "域\t路径\t操作\t权限\tSHA256".to_owned(),
        GenMsg::File { domain, path, op } => format!("=== {domain}/{path}（{op}）"),
        GenMsg::DiffCut => "……（差异在 64 KiB 处截断）".to_owned(),
        GenMsg::Binary { size, sha256 } => {
            let size = size.map_or_else(|| "大小未知".to_owned(), |size| format!("{size} 字节"));
            match sha256 {
                Some(sha) => format!("二进制，{size}，sha256 {sha}…"),
                None => format!("二进制，{size}"),
            }
        }
        GenMsg::BinaryDeleted => "二进制，已删除".to_owned(),
        GenMsg::NoDifference { from, to } => format!("代际 {from} 与 {to} 的内容相同"),
        GenMsg::NoCurrent => "andromedad 没有给出当前代际".to_owned(),
        GenMsg::NoPrevious => "当前代际没有上一代可以回到".to_owned(),
        GenMsg::NoGood => "没有标记为良好的代际".to_owned(),
        GenMsg::AlreadyCurrent { generation } => {
            format!("代际 {generation} 就是当前代际，无需回滚")
        }
        GenMsg::RollbackPlan { from, to, files } => {
            let files = if *files == 0 {
                "没有文件内容变化。".to_owned()
            } else {
                format!("{files} 个文件有变化：")
            };
            format!(
                "将生成一个新代际，内容等于代际 {to}；代际号不回退，历史保留。相对当前代际 {from}，{files}"
            )
        }
        GenMsg::PlanFile { domain, path, op } => format!("  {domain}/{path}（{op}）"),
        GenMsg::RollbackPackages => "packages.toml 有变化：回滚会安装或卸载软件包。".to_owned(),
        GenMsg::RollbackTarget {
            generation,
            tainted,
            verified,
        } => {
            let review = match tainted {
                Some(true) => format!("代际 {generation} 待复核，新代际也会待复核。"),
                Some(false) => format!("代际 {generation} 不在待复核状态。"),
                None => {
                    format!("andromedad 没有说明代际 {generation} 是否待复核；新代际沿用它的标记。")
                }
            };
            let verified = match verified {
                Some(true) => "它当时的验证通过。",
                Some(false) => "它当时的验证失败。",
                None => "它没有验证过。",
            };
            format!("{review}{verified}")
        }
        GenMsg::RollbackUnassessed { from, to } => {
            format!("这里不评估策略是否变宽松：确认之前请看 `andromeda gen diff {from} {to}`。")
        }
        GenMsg::CurrentMoved { was, now } => {
            format!("显示计划之后当前代际从 {was} 变成了 {now}，没有发送回滚：请重新运行")
        }
        GenMsg::Prompt => "继续？[y/N] ".to_owned(),
        GenMsg::RollbackNeedsYes => "回滚需要确认：没有终端可确认时请加 --yes".to_owned(),
        GenMsg::Cancelled => "已取消，没有任何改动".to_owned(),
        GenMsg::RolledBack {
            generation,
            to,
            verified,
        } => {
            let made = generation.map_or_else(
                || "新代际".to_owned(),
                |generation| format!("代际 {generation}"),
            );
            let verified = match verified {
                Some(true) => "验证通过。",
                Some(false) => "验证失败：见 `andromeda gen show`。",
                None => "",
            };
            format!("已激活{made}，内容等于代际 {to}。{verified}")
        }
        GenMsg::Pinned { generation } => format!("已固定代际 {generation}。"),
        GenMsg::Unpinned { generation } => format!("已取消固定代际 {generation}。"),
        GenMsg::MarkGoodTarget {
            generation,
            tainted,
        } => match tainted {
            Some(true) => format!(
                "这会把当前代际 {generation} 标记为良好，并清除它的“待复核”标记：请先看 `andromeda gen show {generation}`。"
            ),
            Some(false) => format!("这会把当前代际 {generation} 标记为良好。"),
            None => format!(
                "这会把当前代际 {generation} 标记为良好，并清除可能存在的“待复核”标记（andromedad 没有说明它是否待复核）。"
            ),
        },
        GenMsg::MarkGoodNeedsYes => {
            "把可能待复核的代际标记为良好需要确认：没有终端可确认时请加 --yes".to_owned()
        }
        GenMsg::MarkedGood { generation, good } => {
            let mut line = format!("已把代际 {generation} 标记为良好，它不再待复核。");
            if let Some(good) = good {
                let _ = write!(
                    line,
                    "良好指针仍指向代际 {good}，`rollback --last-good` 会回到那里。"
                );
            }
            line
        }
    }
}

fn gen_source(source: &GenSource) -> String {
    match source {
        GenSource::Change {
            change,
            proposer: Some(proposer),
        } => format!("变更 {change}（{proposer}）"),
        GenSource::Change { change, .. } => format!("变更 {change}"),
        GenSource::Rollback { to: Some(to) } => format!("回滚 → {to}"),
        GenSource::Rollback { to: None } => "回滚".to_owned(),
        GenSource::Factory => "出厂".to_owned(),
        GenSource::Drift => "采纳漂移".to_owned(),
        GenSource::FactoryUpdate => "出厂层更新".to_owned(),
        GenSource::Other { kind: Some(kind) } => kind.clone(),
        GenSource::Other { kind: None } => "未知".to_owned(),
    }
}

/// `andromeda change`（T10-13）。
#[allow(clippy::too_many_lines)] // One arm per message.
fn change(message: &ChangeMsg) -> String {
    // 应答没有给出的列表是未知，不是“无”。
    let or_none = |text: &Option<String>| match text.as_deref() {
        None => "?".to_owned(),
        Some("") => "无".to_owned(),
        Some(text) => text.to_owned(),
    };
    match message {
        ChangeMsg::ListColumns => "ID\t状态\t基于代际\t提出者\t标题".to_owned(),
        ChangeMsg::NoChanges => "没有匹配的变更".to_owned(),
        ChangeMsg::Head { id, state, title } => match title {
            Some(title) => format!("变更 {id} · {state} · {title}"),
            None => format!("变更 {id} · {state}"),
        },
        ChangeMsg::Facts {
            base,
            proposer,
            tainted,
            session,
        } => {
            let base = base.map_or_else(|| "?".to_owned(), |base| base.to_string());
            let proposer = proposer.as_deref().unwrap_or("?");
            let session = session
                .as_deref()
                .map(|session| format!("（会话 {session}）"))
                .unwrap_or_default();
            let taint = match tainted {
                Some(true) => " · 来自有污点的会话",
                Some(false) => "",
                None => " · 污点：?",
            };
            format!("基于代际 {base} · 提出者 {proposer}{session}{taint}")
        }
        ChangeMsg::Rationale { text } => format!("理由：{text}"),
        ChangeMsg::Classification {
            ring,
            direction,
            kinds,
            executable,
            egress,
            secrets,
            packages,
        } => {
            let direction = match direction.as_str() {
                "loosen" => "放宽",
                "tighten" => "收紧",
                "neutral" => "既不放宽也不收紧",
                other => other,
            };
            let executable = match executable {
                Some(true) => "含可执行内容",
                Some(false) => "不含可执行内容",
                None => "是否含可执行内容：?",
            };
            format!(
                "{ring} · {direction} · {} · {executable} · 新增出网：{} · 新引用的密钥：{} · 软件包：{}",
                or_none(kinds),
                or_none(egress),
                or_none(secrets),
                or_none(packages)
            )
        }
        ChangeMsg::NoClassification => "归类：andromedad 的应答里没有".to_owned(),
        ChangeMsg::Finding {
            severity,
            code,
            path,
            message,
        } => {
            let path = path
                .as_deref()
                .map(|path| format!(" {path}"))
                .unwrap_or_default();
            let message = message
                .as_deref()
                .map(|message| format!("：{message}"))
                .unwrap_or_default();
            format!("  校验 {severity} {code}{path}{message}")
        }
        ChangeMsg::Decision { effect, reasons } => {
            if reasons.is_empty() {
                format!("策略判定：{effect}")
            } else {
                format!("策略判定：{effect}（{reasons}）")
            }
        }
        ChangeMsg::Operation {
            op,
            domain,
            path,
            mode,
        } => match mode.as_deref() {
            Some("0755") => format!("  {op} {domain}/{path} 0755（可执行）"),
            Some(mode) => format!("  {op} {domain}/{path} {mode}"),
            None => format!("  {op} {domain}/{path}"),
        },
        ChangeMsg::Digest { digest } => format!("摘要 {digest}"),
        ChangeMsg::Outcome {
            generation,
            failure,
        } => match (generation, failure) {
            (Some(generation), _) => format!("结果：代际 {generation}"),
            (None, Some(failure)) => format!("结果：失败：{failure}"),
            (None, None) => "结果：无法读取".to_owned(),
        },
        ChangeMsg::Effects {
            restarts,
            egress,
            secrets,
            install,
            remove,
        } => format!(
            "影响：重启 {} · 新增出网 {} · 新引用的密钥 {} · 安装 {} · 移除 {}",
            or_none(restarts),
            or_none(egress),
            or_none(secrets),
            or_none(install),
            or_none(remove)
        ),
        ChangeMsg::Confirmation {
            needed: Some(true),
            why,
        } => {
            if why.is_empty() {
                "需要人批准后才能应用。".to_owned()
            } else {
                format!("需要人批准后才能应用：{why}")
            }
        }
        ChangeMsg::Confirmation {
            needed: Some(false),
            ..
        } => "无需批准；用 `andromeda change apply` 应用。".to_owned(),
        ChangeMsg::Confirmation { needed: None, .. } => {
            "andromedad 没有说明是否需要人批准。".to_owned()
        }
        ChangeMsg::ApplyTitle => "这会应用下面的变更；发回的摘要就是这里显示的那个。".to_owned(),
        ChangeMsg::ApplyNeedsYes => "应用变更需要确认：没有终端可确认时请加 --yes".to_owned(),
        ChangeMsg::ProposePlan { generation, count } => {
            format!("这会基于代际 {generation} 提出 {count} 个操作：")
        }
        ChangeMsg::ProposeNeedsYes => "提出变更需要确认：没有终端可确认时请加 --yes".to_owned(),
        ChangeMsg::BadEntry => {
            "无法读取 andromedad 的应答：有清单条目缺少路径、操作、摘要或权限".to_owned()
        }
        ChangeMsg::BadRationale => "理由最多 2000 个字符".to_owned(),
        ChangeMsg::Withdrawn { id } => format!("已撤回变更 {id}。"),
        ChangeMsg::Applied {
            id,
            state,
            generation,
        } => match (state, generation) {
            (_, Some(generation)) => format!("变更 {id} 已应用为代际 {generation}。"),
            (Some(state), None) => format!("变更 {id}：{state}。"),
            (None, None) => format!("变更 {id} 已提交应用。"),
        },
        ChangeMsg::NoDigest => "andromedad 没有给出这个变更的摘要，无法安全应用".to_owned(),
        ChangeMsg::NoCurrent => "andromedad 没有给出当前代际".to_owned(),
        ChangeMsg::NoDomain => "目录里既没有 andromeda/ 也没有 lisa/（脚手架的两个域）".to_owned(),
        ChangeMsg::NothingChanged => "目录内容与当前代际相同，没有可提出的变更".to_owned(),
        ChangeMsg::TooManyOperations { count } => {
            format!("共 {count} 个操作；一个变更最多 256 个")
        }
        ChangeMsg::TooLarge { bytes } => {
            format!(
                "请求体将有 {}；一个变更请求最多 8 MiB",
                super::bytes(*bytes)
            )
        }
        ChangeMsg::FileTooLarge { path } => format!("{path} 超过单个文件 2 MiB 的上限"),
        ChangeMsg::NotAFile { path } => format!("{path} 不是普通文件（不跟随符号链接）"),
        ChangeMsg::BadPath { path } => format!("{path}：路径不是 UTF-8，或长于 512 字节"),
        ChangeMsg::BadTitle => "标题须为 1–120 个字符".to_owned(),
        ChangeMsg::Unreadable { path, error } => format!("无法读取 {path}：{error}"),
    }
}

/// `andromeda session`（T10-13）。
#[allow(clippy::too_many_lines)] // One arm per message.
fn session(message: &SessionMsg) -> String {
    match message {
        SessionMsg::Head {
            id,
            state,
            created_by,
            origin,
            mode,
        } => {
            let mut line = format!("会话 {id} · {state}");
            for (label, value) in [("创建者", created_by), ("来源", origin), ("模式", mode)]
            {
                if let Some(value) = value {
                    let _ = write!(line, " · {label} {value}");
                }
            }
            line
        }
        SessionMsg::Times {
            created,
            expires,
            client_ref,
        } => {
            let mut line = format!("创建于 {created}");
            if let Some(expires) = expires {
                let _ = write!(line, " · 到期 {expires}");
            }
            if let Some(client_ref) = client_ref {
                let _ = write!(line, " · 客户端引用 {client_ref}");
            }
            line
        }
        SessionMsg::Lineage {
            parent,
            children,
            predecessor,
            successor,
        } => {
            let shown = |value: &Option<String>| match value.as_deref() {
                None => "?".to_owned(),
                Some("") => "无".to_owned(),
                Some(value) => value.to_owned(),
            };
            format!(
                "父会话 {} · 子会话 {} · 接续自 {} · 被接续为 {}",
                shown(parent),
                shown(children),
                shown(predecessor),
                shown(successor)
            )
        }
        SessionMsg::Envelope {
            current: Some(true),
        } => "信封：最新".to_owned(),
        SessionMsg::Envelope {
            current: Some(false),
        } => "信封：已过时（生成之后代际或态势有变）".to_owned(),
        SessionMsg::Envelope { current: None } => "信封：是否最新未知".to_owned(),
        SessionMsg::Taint { sources, dropped } => {
            let mut line = match sources.as_deref() {
                None => "污点：?".to_owned(),
                Some("") => "污点：无".to_owned(),
                Some(sources) => format!("污点：{sources}"),
            };
            match dropped {
                Some(0) => {}
                Some(dropped) => {
                    let _ = write!(line, "（另有 {dropped} 个来源未保留）");
                }
                None => line.push_str("（丢弃数：?）"),
            }
            line
        }
        SessionMsg::Usage { line } => format!("用量/预算：{line}"),
        SessionMsg::Closed {
            at,
            by,
            reason,
            message,
        } => match message {
            Some(message) => format!("已于 {at} 由 {by} 关闭（{reason}）：{message}"),
            None => format!("已于 {at} 由 {by} 关闭（{reason}）"),
        },
        SessionMsg::Calls {
            shown,
            total: Some(total),
        } => format!("最近 {shown} 次调用（共 {total} 次）："),
        SessionMsg::Calls { shown, total: None } => format!("最近 {shown} 次调用："),
        SessionMsg::Call {
            at,
            tool,
            effect,
            outcome,
            call,
            risk,
            approval,
        } => {
            let mut line = match outcome {
                Some(outcome) => format!("  {at}  {call}  {tool}  {effect} → {outcome}"),
                None => format!("  {at}  {call}  {tool}  {effect}"),
            };
            if let Some(risk) = risk {
                let _ = write!(line, " · 风险 {risk}");
            }
            if let Some(approval) = approval {
                let _ = write!(line, " · 批准 {approval}");
            }
            line
        }
        SessionMsg::ClosedNow {
            id,
            again: Some(true),
            at,
            by,
            reason,
            ..
        } => format!(
            "会话 {id} 之前已关闭：{} 由 {} 关闭（{}）。",
            at.as_deref().unwrap_or("?"),
            by.as_deref().unwrap_or("?"),
            reason.as_deref().unwrap_or("?")
        ),
        SessionMsg::ClosedNow {
            id, again: None, ..
        } => {
            format!("会话 {id} 已关闭；andromedad 没有说明是否由这次请求关闭。")
        }
        SessionMsg::ClosedNow { id, cascade: 0, .. } => format!("已关闭会话 {id}。"),
        SessionMsg::ClosedNow { id, cascade, .. } => {
            format!("已关闭会话 {id}，连同 {cascade} 个子代理会话。")
        }
        SessionMsg::MessageTooLong => "说明最多 200 个字符".to_owned(),
        SessionMsg::NoSession => "无法读取 andromedad 的应答：其中没有 `session` 对象".to_owned(),
        SessionMsg::ListHeader => "会话\t来源\t模式\t污点\t父会话\t代际\t创建于\t过期于".to_owned(),
        SessionMsg::NoneOpen => "没有打开的会话。".to_owned(),
        SessionMsg::NoSessionList => {
            "无法读取 andromedad 的应答：其中没有 `sessions` 列表".to_owned()
        }
        SessionMsg::TaintCell { tainted } => match tainted {
            Some(true) => "有污点",
            Some(false) => "无",
            None => "?",
        }
        .to_owned(),
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per catalog variant")]
fn rescue(message: &RescueMsg) -> String {
    let or_unknown =
        |value: Option<u64>| value.map_or_else(|| "未知".to_owned(), |v| v.to_string());
    let yes_no = |value: Option<bool>| match value {
        Some(true) => "是",
        Some(false) => "否",
        None => "未知",
    };
    match message {
        RescueMsg::NeedsRoot => {
            "除 `andromeda rescue status`（经 andromedad 读取）外，rescue 都需要 \
                                 root：请用 sudo 运行"
                .to_owned()
        }
        RescueMsg::Hung { pid } => format!(
            "andromedad（或另一个 rescue）持有状态卷{}，而 andromedad 不应答。请先停掉它（重启容器，或 \
             `systemctl stop andromedad`），再运行 rescue；rescue 从不绕过正在运行的 andromedad。",
            if pid.is_empty() {
                String::new()
            } else {
                format!("（pid {pid}）")
            }
        ),
        RescueMsg::CannotSwitch { account, error } => format!(
            "rescue 以内核账户 {account} 而不是 root 操作状态卷，但切换不到这个账户：{error}"
        ),
        RescueMsg::UnknownAccount { account } => format!(
            "内核账户 {account}（[accounts] kernel）不在 /etc/passwd 里：rescue 以这个账户而不是 root 操作状态卷"
        ),
        RescueMsg::RootAccount { account } => format!(
            "内核账户 {account}（[accounts] kernel）是 root，但 andromedad 从不以 root 运行，rescue \
             也只以这个账户而不是 root 操作状态卷：请把 [accounts] kernel 设为 andromedad 运行所用的账户"
        ),
        RescueMsg::SafeModeNoService => "安全模式开着，但 andromedad 没有说出扣住的是哪个服务（标记读不了）：\
                                         请停掉 andromedad，在直接模式下运行 `andromeda rescue clear-safe-mode`。"
            .to_owned(),
        RescueMsg::PermsOwner { path, from, to } => {
            format!("  属主  {path}：uid {from} → {to}")
        }
        RescueMsg::PermsMode { path, from, to } => {
            format!("  权限  {path}：{from:04o} → {to:04o}")
        }
        RescueMsg::PermsRefused { path, why } => {
            format!("  不动  {path}：{why}；不该在这里的请手工删除")
        }
        RescueMsg::PermsNothing => {
            "kernel/ 的属主与权限都符合 andromedad 的要求：没有要修的。".to_owned()
        }
        RescueMsg::PermsPrompt { count } => format!("做这 {count} 处改动？[y/N] "),
        RescueMsg::PermsNeedsYes => {
            "没有终端时，fix-perms 需要 --yes（或用 --dry-run 只列出改动）。".to_owned()
        }
        RescueMsg::PermsCancelled => "什么都没有改动。".to_owned(),
        RescueMsg::PermsApplied { count } => format!("已做 {count} 处改动。"),
        RescueMsg::PermsRefusedLeft { count } => format!(
            "有 {count} 项保持原样（见上）。请逐项查看，不该在的手工删除，再运行一次 fix-perms：andromedad 启动第 3 步会拒绝链接与特殊文件，而有别的名字的文件不只属于内核。"
        ),
        RescueMsg::PermsOnline => {
            "andromedad 在运行，说明 kernel/ 通过了它自己的检查：运行期间没有要修的。".to_owned()
        }
        RescueMsg::BackupListed {
            from,
            to,
            migration,
            committed,
            by,
            files,
        } => format!(
            "备份：schema {from} → {to}（{migration}），提交于 {}，由 {by} 创建，{files} 个文件",
            committed.as_deref().unwrap_or("尚未提交（未完成）")
        ),
        RescueMsg::BackupUnfinished { from, to, phase } => {
            format!("有一次未完成的迁移 {from} → {to}（停在 {phase}）：撤销会先还原它")
        }
        RescueMsg::NoBackups => "没有可撤销的迁移：从未迁移过，或备份已超过 7 天。现在只能用升级前做的 \
                                 `state export`。"
            .to_owned(),
        RescueMsg::RestorePrompt { version, target } => {
            format!("把 schema {version} 撤销回 {target}？输入 restore 继续：")
        }
        RescueMsg::RestoreNeedsYes => "没有终端时，restore-backup 需要 --yes。".to_owned(),
        RescueMsg::Restored { from, to, undone } => format!(
            "已还原：schema {from} → {to}（撤销了 {undone} 级；它们新建的文件留在 kernel/migrations/undone/）。"
        ),
        RescueMsg::RestoreNext { schema } => {
            format!("请用支持 schema {schema} 的镜像启动：用更新的镜像启动会再次迁移。")
        }
        RescueMsg::RestoreOnline => {
            "restore-backup 只在 andromedad 停止时（直接模式）可用：请先停掉它再运行。".to_owned()
        }
        RescueMsg::ResetImportPending { staging } => format!(
            "有一次导入中断了（{staging}）；现在重置可能清掉它已放好的内容：请先运行 `sudo andromeda state import --resume`"
        ),
        RescueMsg::RestoreFailed { code, error } => format!(
            "还原没有完成（{code}）：{error}。被拒绝的还原什么都没改；做到一半停下的，再运行同一条命令即从停下处继续。"
        ),
        RescueMsg::ResetEmpties { path } => format!("  清空  {path}"),
        RescueMsg::ResetKeeps { keep_workspace } => format!(
            "保留：审计、kernel/.lock、VERSION 与 logs/rescue.log{}。下次启动等同首次启动：生成新的内核签名密钥、第 1 代、空的 lisa/，审计链接着原链。",
            if *keep_workspace { "，以及工作区" } else { "" }
        ),
        RescueMsg::ResetPrompt => "输入 factory-reset 删除以上全部（输入别的即取消）：".to_owned(),
        RescueMsg::ResetHarnessPrompt => {
            "生成一个内容等于出厂（第 1 代）的新代际？密钥、审计、历史、LISA 的记忆与工作区都保留。[y/N] ".to_owned()
        }
        RescueMsg::ResetNeedsYes => "没有终端时，factory-reset 需要 --yes。".to_owned(),
        RescueMsg::ResetLeft { path, why } => format!("  留下  {path}：{why}"),
        RescueMsg::ResetDone { removed, left: 0 } => format!("出厂重置完成：删除了 {removed} 项。"),
        RescueMsg::ResetDone { removed, left } => format!(
            "出厂重置完成：删除了 {removed} 项，留下 {left} 项（见上；属于状态卷的请手工删除）。"
        ),
        RescueMsg::ResetOnlineOnlyHarness { level } => {
            format!("factory-reset --level {level} 只在 andromedad 停止时（直接模式）可用：请先停掉它再运行。")
        }
        RescueMsg::ResetHarnessDone {
            generation: Some(generation),
        } => format!("第 {generation} 代的内容等于出厂（第 1 代）；andromedad 验证后生效。"),
        RescueMsg::ResetHarnessDone { generation: None } => {
            "已生成一个内容等于出厂（第 1 代）的代际；andromedad 验证后生效。".to_owned()
        }
        RescueMsg::ResetNeedsLinux => "factory-reset --level all 只在 Linux 上以 root 运行：在别的系统上这里分不出挂载点与目录，挂进来的宿主文件可能被清空（FreeBSD 的做法由 T15 提供）".to_owned(),
        RescueMsg::ResetRollbackNotServed => {
            "这个 andromedad 还不提供 POST /v2/generations/rollback（T08-11 的路由）：什么都没改。待直接模式可用后，停掉它再运行 `factory-reset --level harness`。".to_owned()
        }
        RescueMsg::ResetKeepIgnored { level } => {
            format!("--keep-workspace 只对 --level all 有意义；与 --level {level} 同用时忽略。")
        }
        RescueMsg::SafeModeUnknown => "andromedad 的健康状态没有说是否处于安全模式，所以什么都没改：\
                                       请看 `andromeda rescue status`，或停掉 andromedad，在直接模式下运行 \
                                       `andromeda rescue clear-safe-mode`。"
            .to_owned(),
        RescueMsg::LockUnreadable { path, error } => format!("无法取得 {path}：{error}"),
        RescueMsg::Config { path, error } => format!("无法从 {path} 得知状态卷的位置：{error}"),
        RescueMsg::Header {
            direct: true,
            locked: true,
            home,
        } => format!("Andromeda rescue · 直接模式（andromedad 未运行，已持有状态卷锁）· {home}"),
        RescueMsg::Header {
            direct: true,
            locked: false,
            home,
        } => format!("Andromeda rescue · 直接模式（andromedad 从没在这里启动过：没有锁）· {home}"),
        RescueMsg::Header {
            direct: false,
            home,
            ..
        } => {
            format!("Andromeda rescue · 在线模式（andromedad 在 {home} 应答）")
        }
        RescueMsg::Volume { version, free } => format!(
            "状态卷 schema {} · 剩余空间 {}",
            version.as_deref().unwrap_or("未知"),
            free.map_or_else(|| "未知".to_owned(), super::bytes)
        ),
        RescueMsg::Generations { current, good } => format!(
            "当前代际 {} · 最近已知良好 {}",
            or_unknown(*current),
            good.map_or_else(|| "无".to_owned(), |g| g.to_string())
        ),
        RescueMsg::Stopped { active } => {
            format!("紧急停止：{}", if *active { "是" } else { "否" })
        }
        RescueMsg::SafeMode {
            active: true,
            service: Some(service),
        } => {
            format!("安全模式：是（扣住 {service}）")
        }
        RescueMsg::SafeMode { active, .. } => {
            format!("安全模式：{}", if *active { "是" } else { "否" })
        }
        RescueMsg::KernelDir { owner, mode } => format!(
            "kernel/：属主 uid {}，权限 {}",
            owner.map_or_else(|| "未知".to_owned(), |o| o.to_string()),
            mode.map_or_else(|| "未知".to_owned(), |m| format!("{m:04o}"))
        ),
        RescueMsg::StartupFailure {
            step,
            code,
            message,
        } => {
            format!(
                "最近一次启动失败：第 {} 步 {code}：{message}",
                or_unknown(*step)
            )
        }
        RescueMsg::NoStartupFailure => "没有记录启动失败".to_owned(),
        RescueMsg::AuditRecord { seq, ts, kind } => format!("  审计 #{seq} {ts} {kind}"),
        RescueMsg::AuditUnreadable { error } => format!("读不了审计日志：{error}"),
        RescueMsg::AuditIntact {
            first,
            last,
            segments,
            bridges,
        } => {
            format!("审计哈希链完整：记录 {first}–{last}，{segments} 个分段，{bridges} 处隔离桥接")
        }
        RescueMsg::AuditBroken { error } => {
            format!("审计哈希链校验不通过：{error}。什么都没有改动。")
        }
        RescueMsg::SessionsChecked {
            sessions,
            records,
            broken,
        } => {
            if *broken == 0 {
                format!("会话日志：校验了 {sessions} 个会话、{records} 条记录，完好。")
            } else {
                format!("会话日志：校验了 {sessions} 个会话、{records} 条记录；{broken} 个日志损坏：")
            }
        }
        RescueMsg::SessionBroken { session, code } => format!(
            "  会话 {session}：{}（{}）",
            super::broken_log_code(*code),
            session_code_zh(*code)
        ),
        RescueMsg::SessionsTorn { sessions } => format!(
            "{} 个日志以不完整的记录结尾（正在写入，或启动恢复会截掉的残尾；不算损坏，也不校验）：{}",
            sessions.len(),
            sessions.join("、")
        ),
        RescueMsg::SidecarsMissing { count } => format!(
            "缺少 {count} 个调用索引文件（仅供参考）：打开的会话在下次启动或查找回退到整条扫描时重写；已关闭的会话不会重写。调用索引出现之前就关闭的会话从来没有这些文件，不计在内。"
        ),
        RescueMsg::IndexMismatch {
            session,
            block,
            expected,
            found,
        } => {
            let found = found.map_or_else(
                || "文件不是整数个 ID 或读不了".to_owned(),
                |f| format!("实有 {f} 个"),
            );
            format!(
                "会话 {session} 第 {block} 块的调用索引与日志不符（应有 {expected} 个 ID，{found}）。仅供参考：日志完好。打开的会话在下次启动或查找回退到整条扫描时重写这个文件；已关闭的会话从不重写，不对应任何块的文件也从不删除。"
            )
        }
        RescueMsg::SessionsKeyUnreadable { error } => format!(
            "读不了内核的验证密钥（kernel/keys/signing.key）：{error}。没有校验任何会话日志。"
        ),
        RescueMsg::SessionsUnreadable { error } => {
            format!("列不出会话日志：{error}。没有校验任何会话日志。")
        }
        RescueMsg::SessionsNotIntact { broken, sessions } => {
            format!("{sessions} 个会话日志中有 {broken} 个校验不通过。什么都没有改动。")
        }
        RescueMsg::NothingToClear {
            target: RescueTarget::Stop,
        } => "没有需要清除的紧急停止。".to_owned(),
        RescueMsg::NothingToClear {
            target: RescueTarget::SafeMode,
        } => "没有需要清除的安全模式标记。".to_owned(),
        RescueMsg::Cleared {
            target: RescueTarget::Stop,
        } => "紧急停止已清除（删除了 kernel/stopped 与 kernel/stopped.resuming）。".to_owned(),
        RescueMsg::Cleared {
            target: RescueTarget::SafeMode,
        } => "安全模式已清除（标记已删除）。".to_owned(),
        RescueMsg::FileFailed { path, error } => format!("无法改动 {path}：{error}"),
        RescueMsg::NoLockFile { path } => format!(
            "{path} 不存在：andromedad 从没在这个状态卷上启动过。rescue 不创建它（属 root 的锁文件\
             会让 andromedad 起不来）。"
        ),
        RescueMsg::AuditRefused { error } => format!(
            "rescue.invoked 写不进审计日志（{error}），所以什么都没有改动。--without-audit 会照样继续，\
             并把这条记录写到 logs/rescue.log。"
        ),
        RescueMsg::WithoutAudit { log } => format!("没有审计：记录写到了 {log}。"),
        RescueMsg::NextStep => {
            "rescue 不负责拉起 andromedad：重启容器（或让 andromeda-init 重新拉起）；\
                                VM 上运行 `systemctl start andromedad`。"
                .to_owned()
        }
        RescueMsg::RollbackPrompt { current, to } => format!(
            "将生成一个新代际，内容等于代际 {to}（当前是 {}）。不跑软件包步骤，现在和下次启动都不验证它。继续？[y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::ResetRoutesPrompt { current } => format!(
            "将生成一个新代际，把 models/providers.toml 与 models/routes.toml 换回出厂层的内容（当前是 {}）。继续？[y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::LisaPrompt { kept } => format!(
            "LISA_HOME 下所有不受代际跟踪的内容都会被删除：LISA 的记忆、SOUL、会话与任务。受跟踪的 {kept} 个路径保留。输入 lisa 继续："
        ),
        RescueMsg::NoGood => "没有标记为良好的代际（generations/good 不存在）：用 --to <N> 指定一个。".to_owned(),
        RescueMsg::StoreRecoveryPending => {
            "之前有一次生效被中断，andromedad 下次启动时会把它做完。先启动一次 andromedad，再重新运行这一步。什么都没有改动。".to_owned()
        }
        RescueMsg::StoreRefused { code, error } => format!("能力存储拒绝了这一步（{code}）：{error}"),
        RescueMsg::DriftAdopted { generation, count } => format!(
            "LISA 改过 {count} 个技能文件：代际 {generation} 把它们收进来，并标记为有污点（是 LISA 写的）。"
        ),
        RescueMsg::DriftReverted { count } => format!("LISA 改过的 {count} 个受保护路径已还原。"),
        RescueMsg::DriftUnreverted { path, error, more } => format!(
            "{path} 没能还原（{error}）{}：回滚没有执行。",
            if *more > 0 {
                format!("，另有 {more} 个也没有")
            } else {
                String::new()
            }
        ),
        RescueMsg::NotRecorded { error } => format!(
            "它的审计记录写不进去（{error}）。已做的不会撤回；新代际的日志也留着，andromedad 下次启动时补记（标为 recovered）。"
        ),
        RescueMsg::RolledBack { generation, to } => {
            format!("代际 {generation} 已激活，内容等于代际 {to}。")
        }
        RescueMsg::StoreLeaves => {
            "没有跑软件包步骤，也没有验证新代际，下次启动也不会。andromedad 起来后用 `andromeda doctor` 检查。".to_owned()
        }
        RescueMsg::RoutesReset { generation } => format!(
            "代际 {generation} 已激活：models/providers.toml 与 models/routes.toml 已换回出厂层的内容。"
        ),
        RescueMsg::RoutesAlready => "模型路由已经是出厂层的内容：没有可重置的。".to_owned(),
        RescueMsg::RollbackAlready => "那个代际的内容已经在生效：没有可回滚的。".to_owned(),
        RescueMsg::LisaRemoved { path } => format!("已删除：{path}"),
        RescueMsg::LisaCleared { count } => {
            format!("已从 LISA_HOME 删除 {count} 个路径；受代际跟踪的保留。")
        }
        RescueMsg::RoutesOnlinePrompt { current, files } => format!(
            "andromedad 在运行：将经一次变更在新代际里把 {files} 换成出厂的内容（当前是 {}），并像对待任何一次生效那样验证；andromedad 要求批准时撤回变更，什么都不应用。继续？[y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::RoutesOnlineRefused { change, reasons } => {
            format!("andromedad 拒绝了变更 {change}（{reasons}）：模型路由没有改动。")
        }
        RescueMsg::RoutesOnlineApplied { generation, change } => format!(
            "代际 {} 已激活（变更 {change}）：模型路由回到出厂的内容，代际通过了验证。",
            or_unknown(*generation)
        ),
        RescueMsg::RoutesOnlineRolledBack { change, reason } => {
            format!("变更 {change} 已回滚：新代际没有通过验证（{reason}）。模型路由保持原样。")
        }
        RescueMsg::RoutesOnlineSuperseded { change } => {
            format!("变更 {change} 等待期间有别的代际生效：它没有被应用。请再运行一次。")
        }
        RescueMsg::RoutesOnlineUnknown { change, why } => format!(
            "变更 {change} 已提交，但结果不知道（{why}）：`andromeda rescue status` 显示当前代际。"
        ),
        RescueMsg::RoutesOnlineUnverified {
            generation,
            change,
            code,
        } => format!(
            "代际 {}（变更 {change}）已应用，但没有通过验证，也没能回滚（{code}）：当前代际需要人来处理。`andromeda doctor` 显示哪里不通过；`sudo andromeda rescue rollback --last-good` 回到最近一个良好的代际。",
            or_unknown(*generation)
        ),
        RescueMsg::RoutesOnlineNeedsApproval {
            change,
            reasons,
            approval,
            again,
        } => {
            let earlier = if *again {
                "之前一次运行提交的同样变更已在等待批准，这次的副本已撤回。"
            } else {
                ""
            };
            let approve = approval.as_ref().map_or_else(
                || "批准该变更的审批项（`andromeda approvals list` 可以看到）".to_owned(),
                |approval| format!("用 `andromeda approvals approve {approval}` 批准它"),
            );
            format!(
                "andromedad 要求批准变更 {change}（{reasons}）；变更留着等待批准，什么都还没有应用。{earlier}请{approve}，再用 `andromeda change apply {change}` 应用它。或者停掉 andromedad（重启容器，或 `systemctl stop andromedad`），再运行 `sudo andromeda rescue reset-routes`。"
            )
        }
        RescueMsg::RoutesOnlineUnclear {
            field,
            change,
            submitted,
        } => match change {
            Some(change) => format!(
                "andromedad 关于变更 {change} 的应答里没有 {field}：什么都没有应用；`andromeda rescue status` 显示当前代际。"
            ),
            None if *submitted => format!(
                "andromedad 对变更的应答里没有 {field}：不知道它是否已提交，什么都没有应用。"
            ),
            None => format!("andromedad 的应答里没有 {field}：什么都没有提交。"),
        },
        RescueMsg::RoutesOnlineMoved { view, current } => format!(
            "生效中的视图是代际 {}，andromedad 的当前代际是 {current}：有代际正在激活。什么都没有提交；请再运行一次。",
            or_unknown(*view)
        ),
        RescueMsg::RoutesPinned => "在线完成：这两个文件保留着等于今天出厂内容的覆盖，所以之后镜像更新若改了它们，仍保留这份内容（记作出厂更新的冲突项）。停掉 andromedad 后运行 `andromeda rescue reset-routes` 则会去掉覆盖。".to_owned(),
        RescueMsg::ChangesNotServed => {
            "这个 andromedad 还不提供 /v2/changes：什么都没有改动。".to_owned()
        }
        RescueMsg::RollbackOnlinePrompt { current, to } => format!(
            "将生成一个新代际，内容等于代际 {to}（当前是 {}）；andromedad 像对待任何一次生效那样验证它。继续？[y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::RollbackDone { generation } => format!(
            "代际 {} 已激活；andromedad 像对待任何一次生效那样验证它。",
            or_unknown(*generation)
        ),
        RescueMsg::GenerationUnknown { generation } => format!(
            "没有代际 {generation}（从未生成，或已被清理）：当前与良好的代际见 `andromeda rescue status`。什么都没有改动。"
        ),
        RescueMsg::DriftNotRecorded { error } => format!(
            "drift.reverted 写不进审计日志（{error}）：LISA 改过的内容已还原，但回滚没有执行。"
        ),
        RescueMsg::LisaLeft { path, why } => format!("没有删除：{path}（{why}）"),
        RescueMsg::LisaNotCleared { left } => format!(
            "LISA 的 {left} 个路径删不掉（见上）：LISA_HOME 还没有回到出厂状态。以 root 重新运行，或手工删除它们。"
        ),
        RescueMsg::SafeModeStays => {
            "安全模式仍然开着（kernel/safe-mode）：andromedad 启动后仍会扣住它点名的服务。确认这个代际是你要的之后，用 `andromeda rescue clear-safe-mode` 清除。".to_owned()
        }
        RescueMsg::RollbackNeedsTarget => {
            "rescue rollback 需要 --last-good 或 --to <N>（N 至少为 1）。".to_owned()
        }
        RescueMsg::RollbackNotServed => {
            "这个 andromedad 还不提供 POST /v2/generations/rollback：什么都没改。停掉它，在直接模式里运行 `rescue rollback`。".to_owned()
        }
        RescueMsg::Online {
            status,
            generation,
            stopped,
            safe_mode,
            tail_seq,
        } => format!(
            "andromedad {status} · 代际 {} · 紧急停止 {} · 安全模式 {} · 审计尾 {}",
            or_unknown(*generation),
            yes_no(*stopped),
            yes_no(*safe_mode),
            tail_seq.map_or_else(|| "未知".to_owned(), |seq| format!("#{seq}"))
        ),
    }
}

/// GiB with one decimal, as the posture block shows memory.
fn gib(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss, reason = "a display value, one decimal")]
    let gib = bytes as f64 / f64::from(1u32 << 30);
    format!("{gib:.1} GiB")
}

/// 导出时略去的一类文件（`EXPORT.json` 里的名字）。
fn excluded_class(class: &str) -> &str {
    match class {
        "lisa_secret_store" => "LISA 的密钥库",
        "lisa_pairing" => "LISA 的配对信息",
        "lisa_accounts" => "LISA 的账户与登录",
        "lisa_push" => "LISA 的推送登记",
        "lisa_tokens" => "LISA 连接器的令牌",
        "lisa_fleet" => "LISA 的设备群身份",
        "lisa_config" => "LISA 的 config.env",
        "lisa_sessions" => "LISA 的会话",
        "audit_quarantine" => "审计隔离区",
        "scratch" => "锁与中断的写入",
        "ledger_folded" => "已折叠的账本文件",
        "link" => "LISA 文件与工作区里的链接",
        other => other,
    }
}

fn lisa_class(class: &str) -> &str {
    match class {
        "pairing" => "配对信息",
        "devices" => "设备",
        "warden_store" => "Warden 存储",
        "accounts" => "账户",
        "memory" => "记忆",
        "sessions" => "会话",
        "other_credentials" => "其他凭据",
        "warden_rules" => "Warden 规则",
        "settings" => "设置",
        "plugins" => "andromedad 的插件与系统技能",
        "other" => "其他文件",
        other => other,
    }
}

#[allow(clippy::too_many_lines)]
fn state(message: &StateMsg) -> String {
    let count = |n: Option<u64>| n.map_or_else(|| "无".to_owned(), |n| n.to_string());
    match message {
        StateMsg::NeedsRoot => "state export 与 state import 需要 root：请用 sudo 运行".to_owned(),
        StateMsg::Held { pid } => format!(
            "kernel/.lock 被 {pid} 持有：andromedad、rescue 或另一条 state 命令正在运行；请先停掉它"
        ),
        StateMsg::NeverStarted { home } => {
            format!("andromedad 从未在 {home} 上启动过：没有可导出的状态")
        }
        StateMsg::Locked {
            home,
            created: false,
        } => {
            format!("andromedad 未运行，已取得状态卷锁（{home}）")
        }
        StateMsg::Locked {
            home,
            created: true,
        } => format!("andromedad 从未在 {home} 上启动过：已建好 kernel/ 与它的锁，属主为内核账户"),
        StateMsg::OutputExists { path } => {
            format!("{path} 已存在；请给一个新路径（导出从不覆盖文件）")
        }
        StateMsg::OutputInVolume { path } => {
            format!("{path} 在状态卷上；请把导出写到别处")
        }
        StateMsg::StdoutTerminal => {
            "拒绝把导出包的内容写到终端：请给一个路径，或把 stdout 重定向".to_owned()
        }
        StateMsg::StdoutJson => "--json 不能与 `-` 同用：导出包本身写到 stdout".to_owned(),
        StateMsg::ArchiveMissing { path } => format!("{path} 不存在"),
        StateMsg::Exported {
            generations,
            current,
            audit,
            sessions,
            workspace,
        } => format!(
            "导出：代际 {generations} 个（当前 {}）· {} · LISA 的目录{}{}",
            count(*current),
            audit.map_or_else(|| "审计日志未包含".to_owned(), |n| format!("审计 {n} 条")),
            if *sessions { "（含会话）" } else { "" },
            if *workspace { " · 工作区" } else { "" },
        ),
        StateMsg::LeftOut { workspace } => format!(
            "不含：密钥、内核签名密钥、会话、待确认事项与变更、{}日志",
            if *workspace { "" } else { "工作区、" }
        ),
        StateMsg::Excluded { counts } => format!(
            "略去：{}",
            counts
                .iter()
                .map(|(class, n)| format!("{} {n} 个", excluded_class(class)))
                .collect::<Vec<_>>()
                .join(" · ")
        ),
        StateMsg::Written {
            path,
            bytes,
            sha256,
        } => {
            format!("已写入 {path}：{bytes} 字节，sha256 {sha256}")
        }
        StateMsg::WrittenStdout { bytes, sha256 } => {
            format!("已写到 stdout：{bytes} 字节，sha256 {sha256}")
        }
        StateMsg::Posture {
            posture: Some(posture),
        } => format!("源机器的姿态是 {posture}；只作记录：导入处的姿态由 andromedad 在那里判定"),
        StateMsg::Posture { posture: None } => "源机器没有记录过姿态".to_owned(),
        StateMsg::WorkspaceNotice => "工作区原样导出：里面可能有任何东西，包括凭据".to_owned(),
        StateMsg::Unaudited { error } => format!(
            "审计记录写不进去（{error}）；因为给了 --without-audit，已改写到 logs/rescue.log"
        ),
        StateMsg::AuditRefused { error } => format!(
            "审计记录写不进去：{error}；什么都没做（--without-audit 会改写到 logs/rescue.log）"
        ),
        StateMsg::Refused { error } => format!("拒绝：{error}"),
        StateMsg::Unfinished { error } => format!("尚未完成：{error}"),
        StateMsg::Verify { error } => format!("校验未通过：{error}"),
        StateMsg::Version { error } => format!("不是本版本能导入的导出包：{error}"),
        StateMsg::Target { error } => format!("这个卷不能接受导入：{error}"),
        StateMsg::Pending { error } => format!("有未完成的操作：{error}"),
        StateMsg::Io { error } => format!("读写失败：{error}"),
        StateMsg::Resumed { what, staging } => match what {
            StateResumed::RolledBack => {
                format!("已删除一次尚未生效、被中断的导入（{staging}）")
            }
            StateResumed::Finished => format!("已完成一次被中断的导入（{staging}）"),
            StateResumed::Cleaned => format!("已清理一次完成的导入留下的文件（{staging}）"),
        },
        StateMsg::Verified {
            export_id,
            created_at,
            version,
            generations,
            current,
            audit,
        } => format!(
            "校验通过：导出 {export_id}（{created_at}，andromeda {version}）· 代际 {generations} 个（当前 {}）· 审计 {} 条",
            count(*current),
            count(*audit)
        ),
        StateMsg::Replaces {
            never_started: false,
        } => "导入会替换这个卷的代际、用量、任务与 LISA 的目录；审计日志保留".to_owned(),
        StateMsg::Replaces {
            never_started: true,
        } => "导入会给这个卷建立状态；它还没有任何状态".to_owned(),
        StateMsg::Prompt => "输入 `import` 继续：".to_owned(),
        StateMsg::NeedsYes => "导入需要确认：请在终端上运行，或加 --yes".to_owned(),
        StateMsg::NeedsYesStdin => "导出包来自 stdin 时没有终端可以确认：请加 --yes".to_owned(),
        StateMsg::Cancelled => "未导入；暂存的副本已删除".to_owned(),
        StateMsg::Imported { current } => format!(
            "已导入。当前代际 {} 已标为“待复核”：它是在另一台机器上批准的",
            count(*current)
        ),
        StateMsg::AuditArchive { path } => format!("导出包里的审计日志单独放在 {path}"),
        StateMsg::ReenterKeys { names } => {
            format!("需要重新录入的密钥：{names}（andromeda keys add）")
        }
        StateMsg::NewSigningKey => "andromedad 下次启动时生成新的签名密钥".to_owned(),
        StateMsg::LisaInUse { classes } => format!(
            "目标卷的 lisa/ 正在使用（{}）；它只能有 `sudo andromeda rescue factory-reset --level lisa` 留下的内容（--yes 不能越过这一条）",
            classes
                .iter()
                .map(|(class, n)| format!("{} {n}", lisa_class(class)))
                .collect::<Vec<_>>()
                .join(" · ")
        ),
        StateMsg::UnknownGroup { group } => {
            format!("[accounts] workspace_group 指定的 {group} 在本机不是一个组")
        }
        StateMsg::CallTtl { error } => {
            format!("部署配置被拒绝：{error}（andromedad 同样拒绝它）；什么都没有读取或改动")
        }
        StateMsg::NothingToResume => "没有中断的导入：无需继续".to_owned(),
        StateMsg::FinishedEarlier { staging } => {
            format!("之前的一次导入（{staging}）已完成，现在卷上就是它；这个导出包没有导入")
        }
        StateMsg::ResumeFirst { staging } => format!(
            "有一次导入中断了（{staging}）：请先运行 `sudo andromeda state import --resume`，它会完成或撤销那次导入"
        ),
    }
}

fn console(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::NotOperator { principal } => format!(
            "console 只给 operator 用；这个账户是 {principal} 主体（见 `andromeda whoami`）"
        ),
        ConsoleMsg::NotTerminal => "console 需要 stdin 与 stdout 都是终端".to_owned(),
        ConsoleMsg::DumbTerminal => "TERM=dumb 时 console 无法绘制".to_owned(),
        ConsoleMsg::AgentEnvironment { evidence } => {
            format!("这是 agent 的工作环境（{evidence}），不要在这里做批准")
        }
        ConsoleMsg::TopBar { .. } | ConsoleMsg::Tabs { .. } => console_frame(message),
        ConsoleMsg::ListHeader => {
            "   ID        种类    风险  污点   剩余     会话      摘要".to_owned()
        }
        ConsoleMsg::ListRow { .. } | ConsoleMsg::HandledRow { .. } => console_row(message),
        ConsoleMsg::ListEmpty => "   没有等人决定的事项。".to_owned(),
        ConsoleMsg::ListNotServed => "   这个 andromedad 还不提供 /v2/approvals。".to_owned(),
        ConsoleMsg::ListFilter { filter, shown, total } => {
            format!("   过滤“{filter}”：{total} 项中的 {shown} 项")
        }
        ConsoleMsg::ListKeys => " Enter 详情   d 拒绝   Space 标记   D 拒绝已标记   / 过滤   \
                                  h 显示已处理   r 刷新   q 退出"
            .to_owned(),
        ConsoleMsg::HandledTitle => "   最近处理".to_owned(),
        ConsoleMsg::HandledNone => "   还没有处理过的事项。".to_owned(),
        ConsoleMsg::FileHeader { name, op, mode } => format!("── {op} {name} {mode} ──"),
        ConsoleMsg::FileBinary { size, sha256 } => format!(
            "   二进制，{} 字节，sha256 {sha256}",
            size.map_or_else(|| "?".to_owned(), |s| s.to_string())
        ),
        ConsoleMsg::FileTruncated => "   （差异超过 64 KiB，在此截断）".to_owned(),
        ConsoleMsg::DetailEnd => "── 已到末尾 ──".to_owned(),
        ConsoleMsg::DetailMore { from, to, total } => {
            format!("── 第 {from}–{to} 行，共 {total} 行 · PgDn 继续 ──")
        }
        ConsoleMsg::DetailKeys {
            can_approve,
            files,
            session,
        } => format!(
            " {}   d 拒绝   x 原始 JSON{}   Esc 返回",
            match (can_approve, session) {
                (true, true) => "a 批准一次   s 本会话内允许",
                (true, false) => "a 批准一次",
                (false, _) => "（逐页翻完后才能批准）",
            },
            if *files { "   Tab 切换文件" } else { "" }
        ),
        ConsoleMsg::ApprovePrompt { .. }
        | ConsoleMsg::DenyPrompt
        | ConsoleMsg::DenyMarkedPrompt { .. }
        | ConsoleMsg::FilterPrompt { .. } => console_prompt(message),
        ConsoleMsg::Approved { scope, seq } => format!(" 已批准（{scope}）{}", audit_seq(*seq)),
        ConsoleMsg::Denied { seq } => format!(" 已拒绝{}", audit_seq(*seq)),
        ConsoleMsg::BatchDenied { denied, refused } => {
            format!(" 已拒绝 {denied} 项；{refused} 项没有拒绝")
        }
        ConsoleMsg::NothingMarked => " 先用 Space 标记事项".to_owned(),
        ConsoleMsg::ReadToTheEnd => " 先逐页翻完（PgDn）才能批准".to_owned(),
        ConsoleMsg::ScopeNotOffered { scope } => format!(" 这个事项不提供 {scope} 范围"),
        ConsoleMsg::Refused { reason } => format!(" 没有做：{reason}"),
        ConsoleMsg::Help => "   1–7 Tab：切换屏 · j k ↑ ↓ g G PgUp PgDn：移动 · Enter Esc：详情、返回 · \
                             a s d：批准一次、本会话内允许、拒绝 · Space D：标记、拒绝已标记（没有批量批准）· \
                             / 过滤 · h 已处理 · x 原始 JSON · c 取消任务 · f 跟随审计 · = 与当前代际对比 · \
                             R 回滚、重启 · p 固定 · m 标记良好 · S S 紧急停止 · U 恢复 · r 刷新 · q 退出 · 按任意键关闭"
            .to_owned(),
        // The screens' lines (T10-16): each helper answers its own and
        // leaves the rest empty; `no_message_renders_empty` holds them to it.
        _ => [console_screen, console_state, console_act]
            .iter()
            .map(|render| render(message))
            .find(|text| !text.is_empty())
            .unwrap_or_default(),
    }
}

fn audit_seq(seq: Option<u64>) -> String {
    seq.map_or_else(String::new, |s| format!("，审计 #{s}"))
}

fn console_frame(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::TopBar {
            operator,
            generation,
            posture,
            state,
            time,
        } => format!(
            " Andromeda console · operator {operator} · 代际 {} · {} · {}   {time}",
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string()),
            posture.as_deref().unwrap_or("姿态 ?"),
            match state {
                ConsoleState::Running => "● 运行中",
                ConsoleState::Stopped => "■ 已停止",
                ConsoleState::Lost => "连接中断，重试中",
            }
        ),
        ConsoleMsg::Tabs { pending, active } => {
            let pending = pending.map_or_else(|| "?".to_owned(), |n| n.to_string());
            let names = [
                format!("1 待确认 {pending}"),
                "2 任务".to_owned(),
                "3 审计".to_owned(),
                "4 预算".to_owned(),
                "5 代际".to_owned(),
                "6 服务".to_owned(),
                "7 紧急停止".to_owned(),
            ];
            format!(" {}   ? 帮助  q 退出", super::tab_row(&names, *active))
        }
        _ => String::new(),
    }
}

fn console_row(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::ListRow {
            id,
            kind,
            risk,
            tainted,
            left,
            session,
            summary,
        } => format!(
            "{id:<9} {kind:<7} {risk:<5} {:<6} {:<8} {session:<9} {summary}",
            if *tainted { "是" } else { "否" },
            left.as_deref().unwrap_or("-")
        ),
        ConsoleMsg::HandledRow {
            id,
            kind,
            risk,
            state,
            session,
            summary,
        } => {
            let state = match state.as_str() {
                "approved" => "已批准",
                "denied" => "已拒绝",
                "expired" => "已过期",
                "cancelled" => "已取消",
                other => other,
            };
            format!(
                "   {id:<9} {kind:<7} {risk:<5} {} {session:<9} {summary}",
                pad_columns(state, 10)
            )
        }
        _ => String::new(),
    }
}

/// `text` padded to `columns` terminal columns: a CJK character takes two.
fn pad_columns(text: &str, columns: usize) -> String {
    let wide = |c: char| matches!(c, '\u{2e80}'..='\u{9fff}' | '\u{ff00}'..='\u{ffef}');
    let used: usize = text.chars().map(|c| if wide(c) { 2 } else { 1 }).sum();
    format!("{text}{}", " ".repeat(columns.saturating_sub(used)))
}

fn console_prompt(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::ApprovePrompt {
            scope,
            code,
            typed,
            tainted,
        } => format!(
            " {}批准（{scope}）：输入 {code} 后回车，Esc 取消：{typed}",
            if *tainted { "会话带污点。" } else { "" }
        ),
        ConsoleMsg::DenyPrompt => " 拒绝：回车拒绝，Esc 取消".to_owned(),
        ConsoleMsg::DenyMarkedPrompt { count } => {
            format!(" 拒绝已标记的 {count} 项：回车拒绝，Esc 取消")
        }
        ConsoleMsg::FilterPrompt { typed } => format!(" 过滤（回车应用，Esc 清除）：{typed}"),
        _ => String::new(),
    }
}

fn console_screen(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::NotServedRoute { route } => format!("   这个 andromedad 还不提供 {route}。"),
        ConsoleMsg::Loading => "   正在询问 andromedad……".to_owned(),
        ConsoleMsg::RefreshKeys => " r 刷新   q 退出".to_owned(),
        ConsoleMsg::TasksHeader => {
            "   任务      状态                修订  动作  事件   更新时间 意图".to_owned()
        }
        ConsoleMsg::TaskRow {
            id,
            state,
            revision,
            actions,
            events,
            updated,
            intent,
        } => format!(
            "{id:<9} {state:<19} {revision:<5} {actions:<5} {events:<6} {updated:<8} {intent}"
        ),
        ConsoleMsg::TasksEmpty => "   没有任务。".to_owned(),
        ConsoleMsg::TasksKeys => {
            " Enter 详情（最近 50 条事件）   c 取消（转 cancelling）   r 刷新".to_owned()
        }
        ConsoleMsg::AuditHeader { follow, filter } => format!(
            " 跟随 {} · 过滤 {}",
            if *follow { "●" } else { "○" },
            filter.as_deref().unwrap_or("无")
        ),
        ConsoleMsg::AuditRow {
            seq,
            ts,
            principal,
            kind,
            session,
            summary,
        } => format!("{seq:<7} {ts:<10} {principal:<9} {kind:<20} {session:<9} {summary}"),
        ConsoleMsg::AuditEmpty => "   还没有审计记录。".to_owned(),
        ConsoleMsg::AuditKeys => " f 跟随开关   / 过滤   Enter 记录详情   g/G 首尾".to_owned(),
        ConsoleMsg::BudgetHeader => {
            "   范围               请求              输入 token             输出 token             花费"
                .to_owned()
        }
        ConsoleMsg::BudgetScope { scope, key } => match scope.as_str() {
            "day" => "今日合计".to_owned(),
            "month" => "本月合计".to_owned(),
            "session" => format!("会话 {key}"),
            "source" => format!("来源 {key}"),
            _ => format!("{scope} {key}"),
        },
        ConsoleMsg::BudgetRow {
            scope,
            requests,
            tokens_in,
            tokens_out,
            cost,
            exhausted,
        } => format!(
            "   {} {requests:<17} {tokens_in:<22} {tokens_out:<22} {cost}{}",
            pad_columns(scope, 18),
            exhausted
                .as_ref()
                .map_or_else(String::new, |d| format!("   {d} 已用尽"))
        ),
        ConsoleMsg::BudgetProviders { text } => format!("   按服务商：{text}"),
        ConsoleMsg::BudgetNone => "   没有设了上限的预算。".to_owned(),
        _ => String::new(),
    }
}

fn console_state(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::GenerationsHeader => {
            "    代际  时间         来源                            标记               标题".to_owned()
        }
        ConsoleMsg::GenerationRow { .. } => generation_row(message),
        ConsoleMsg::GenerationsEmpty => "   没有代际。".to_owned(),
        ConsoleMsg::GenerationsKeys => {
            " Enter 详情   = 与当前对比   R 回滚到此   p 固定/取消   m 标记良好".to_owned()
        }
        ConsoleMsg::ServicesHeader => {
            "   名称      账户     状态       PID     已运行   窗口内重启 内存".to_owned()
        }
        ConsoleMsg::ServiceRow {
            name,
            account,
            state,
            pid,
            uptime,
            restarts,
            memory,
        } => format!(
            "{name:<9} {account:<8} {state:<10} {pid:<7} {uptime:<8} {restarts:<10} {memory}"
        ),
        ConsoleMsg::ServicesInternal { text } => format!("   内部：{text}"),
        ConsoleMsg::ServicesEmpty => "   没有服务。".to_owned(),
        ConsoleMsg::ServicesKeys => " R 重启所选   l 查看日志尾部   r 刷新".to_owned(),
        ConsoleMsg::StopState { stopped, since, by } => match (stopped, since, by) {
            (false, ..) => " 状态：● 运行中".to_owned(),
            (true, since, by) => format!(
                " 状态：■ 已停止（{} 起，{}）",
                since.as_deref().unwrap_or("?"),
                by.as_deref().unwrap_or("?")
            ),
        },
        ConsoleMsg::StopWill => {
            " 紧急停止会：终止全部 agent 身份的进程；停止 lisa 与常驻服务；模型网关拒绝一切请求；暂停日程。"
                .to_owned()
        }
        ConsoleMsg::StopWont => {
            " 不会：删除任何数据、回滚代际、撤销已发出的外部请求。停止状态跨重启保持。".to_owned()
        }
        ConsoleMsg::StopKeys { stopped } => if *stopped {
            " U 恢复（输入确认码）"
        } else {
            " S 立即停止（再按一次 S 确认）"
        }
        .to_owned(),
        ConsoleMsg::OverlayKeys => " j/k PgUp/PgDn 移动   Esc 返回".to_owned(),
        ConsoleMsg::DiffNone => "   没有差异。".to_owned(),
        _ => String::new(),
    }
}

fn generation_row(message: &ConsoleMsg) -> String {
    let ConsoleMsg::GenerationRow {
        generation,
        current,
        good,
        pinned,
        review,
        time,
        source,
        title,
    } = message
    else {
        return String::new();
    };
    let marks: Vec<&str> = [
        (*current, "当前"),
        (*good, "良好"),
        (*pinned, "已固定"),
        (*review, "待复核"),
    ]
    .into_iter()
    .filter_map(|(on, word)| on.then_some(word))
    .collect();
    let marks = if marks.is_empty() {
        "-".to_owned()
    } else {
        marks.join("、")
    };
    let star = if *current { "*" } else { " " };
    format!(
        "{star}{generation:<5} {time:<12} {source:<31} {} {title}",
        pad_columns(&marks, 18)
    )
}

fn console_act(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::CancelPrompt { id, to } => {
            format!(" 把任务 {id} 转为 {to}：回车确认，Esc 取消")
        }
        ConsoleMsg::CannotCancel { state } => format!(" {state} 状态的任务不能取消"),
        ConsoleMsg::RollbackPrompt {
            generation,
            code,
            typed,
        } => format!(" 回滚到第 {generation} 代：输入 {code} 后回车，Esc 取消：{typed}"),
        ConsoleMsg::PinPrompt { generation, pin } => format!(
            " {}第 {generation} 代：回车确认，Esc 取消",
            if *pin { "固定" } else { "取消固定" }
        ),
        ConsoleMsg::MarkGoodPrompt { generation } => {
            format!(" 把第 {generation} 代标记为良好（并清除待复核）：回车确认，Esc 取消")
        }
        ConsoleMsg::RestartPrompt {
            service,
            code,
            typed,
        } => format!(" 重启 {service}：输入 {code} 后回车，Esc 取消：{typed}"),
        ConsoleMsg::StopPrompt => " 再按一次 S 立即全部停止，按其他键取消".to_owned(),
        ConsoleMsg::ResumePrompt { code, typed } => {
            format!(" 恢复：输入 {code} 后回车，Esc 取消：{typed}")
        }
        ConsoleMsg::AuditFilterPrompt { typed } => {
            format!(" 按种类过滤（回车应用，Esc 清除）：{typed}")
        }
        ConsoleMsg::TaskMoved { id, to } => format!(" 任务 {id} 已转为 {to}"),
        ConsoleMsg::RolledBack { generation } => {
            format!(" 已回滚：生成了内容同第 {generation} 代的新代际")
        }
        ConsoleMsg::PinDone { generation, pin } => format!(
            " 第 {generation} 代已{}",
            if *pin { "固定" } else { "取消固定" }
        ),
        ConsoleMsg::MarkedGood { generation } => format!(" 第 {generation} 代已标记为良好"),
        ConsoleMsg::Restarting { service } => format!(" 正在重启 {service}"),
        ConsoleMsg::StoppedNow => " 已停止。按 U 恢复。".to_owned(),
        ConsoleMsg::ResumedNow => " 已恢复".to_owned(),
        ConsoleMsg::AlreadyStopped => " 已经是停止状态".to_owned(),
        ConsoleMsg::NotStopped => " 没有处于停止状态".to_owned(),
        ConsoleMsg::LogsLater => " andromedad 还不提供服务日志：请看状态卷上的 logs/".to_owned(),
        ConsoleMsg::StopUnknown => {
            " 状态：不知道（andromedad 当前没有回答），S 与 U 都不起作用".to_owned()
        }
        ConsoleMsg::ScreenRefused { status, code } => format!("   andromedad 回答 {status} {code}"),
        ConsoleMsg::TasksUnreadable { count } => {
            format!("   有 {count} 条任务记录读不了（andromedad 的警告）")
        }
        ConsoleMsg::NotConfirmed => " andromedad 回答了，但回答里没有说已经完成".to_owned(),
        ConsoleMsg::ChangeBase {
            proposer,
            base_generation,
        } => format!("提出者 {proposer}，基于第 {base_generation} 代"),
        ConsoleMsg::ChangeClassification { text } => format!("归类（计入摘要）：{text}"),
        ConsoleMsg::ChangeEffects { text } => format!("影响：{text}"),
        ConsoleMsg::ChangeWarning { text } => format!("警告：{text}"),
        ConsoleMsg::DiffsByDaemon => {
            "下面的文件差异由 andromedad 绘出；摘要按 sha256 绑定每个文件的内容。".to_owned()
        }
        ConsoleMsg::PasteCancelled => " 粘贴会取消提示：请手动输入确认码".to_owned(),
        ConsoleMsg::NoCode => " 无法生成确认码：不能批准".to_owned(),
        ConsoleMsg::MesgFailed { error } => {
            format!(" 其他用户仍能向这个终端写入（mesg n 失败：{error}）")
        }
        _ => String::new(),
    }
}

pub(super) fn session_code_zh(code: andromeda_runtime::sessions::BrokenLogCode) -> &'static str {
    use andromeda_runtime::sessions::BrokenLogCode as C;
    match code {
        C::ChainBreak => "有记录的 prev 不是前一条的哈希",
        C::SeqGap => "记录缺失、重复或乱序",
        C::InvalidRecord => "有一行接在链上却不是会话记录",
        C::UnreadableLine => "有一行不是 JSON，且后面还有记录",
        C::FoldError => "这些记录拼不成一个会话",
        C::MissingLog => "有检查点却没有日志",
        C::SetAside => "之前已作为损坏放到一边（保留为 events.corrupt.jsonl）",
        C::Unreadable => "日志读不了",
        C::SignatureInvalid => "有信封或授权不带本内核的签名",
    }
}
