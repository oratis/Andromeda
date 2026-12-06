//! 中文目录（T10 §4.9）。`--lang zh`，或 `LC_ALL`/`LC_MESSAGES`/`LANG` 以 `zh` 开头时使用。
//! 命令名、参数名、错误码与守护进程的原文不翻译。

use std::fmt::Write as _;

use super::{Code, ExecEnd, ExecMsg, Membership, Msg, Step, Who};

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
        Code::AlreadyExists => "已经存在。",
        Code::RevisionConflict => "对象在此期间已被修改（或已不在待定状态）：重新获取后再试。",
        Code::GenerationConflict => "系统在此期间已切换到别的代际：先查看当前代际，再重新提议。",
        Code::ApprovalDigestMismatch => {
            "该事项在你查看之后已被修改或替换：请重新打开，按它现在的内容确认。"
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
        Code::SandboxUnavailable => "没有可用的沙箱后端，且不允许降级：参见 `andromeda doctor`。",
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
        Msg::Exec(message) => exec(message),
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
