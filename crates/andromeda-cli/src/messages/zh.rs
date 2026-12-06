//! 中文目录（T10 §4.9）。`--lang zh`，或 `LC_ALL`/`LC_MESSAGES`/`LANG` 以 `zh` 开头时使用。
//! 命令名、参数名、错误码与守护进程的原文不翻译。

use std::fmt::Write as _;

use super::{ApprovalsMsg, Code, KeysMsg, Membership, Msg, OpsMsg, Step, Who};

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
        Msg::Keys(message) => keys(message),
        Msg::Ops(message) => ops(message),
        Msg::Approvals(message) => approvals(message),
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
        OpsMsg::NotStopped => "系统不在紧急停止状态，无需恢复。".to_owned(),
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
        ApprovalsMsg::Tainted { sources } => {
            let mut text = "污点：该会话读入过不可信内容".to_owned();
            if !sources.is_empty() {
                let _ = write!(text, " —— {}", sources.join("；"));
            }
            text
        }
        ApprovalsMsg::Untrusted { text } => format!("harness 自述（不可信）  {text}"),
        ApprovalsMsg::OperationsTitle => "变更涉及的文件：".to_owned(),
        ApprovalsMsg::ActionsTitle => "内核解析出的动作：".to_owned(),
        ApprovalsMsg::Reasons { reasons } => format!("需要确认的原因  {}", reasons.join("；")),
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
            "该事项的摘要与本 CLI 按其动作算出的不符；没有发出任何决定。请报告此问题。".to_owned()
        }
        ApprovalsMsg::CannotVerify => {
            "本 CLI 还不能核对变更的摘要，所以不批准变更；请在 console 里批准。拒绝可以在这里做。"
                .to_owned()
        }
        ApprovalsMsg::Approved { scope, seq } => format!("已批准（{scope}）。{}", seq_text(*seq)),
        ApprovalsMsg::Denied { seq } => format!("已拒绝。{}", seq_text(*seq)),
        ApprovalsMsg::Replaced => {
            "该事项在显示之后变了（andromedad 记的摘要不同）；请重新查看。".to_owned()
        }
        ApprovalsMsg::AgentSurface { evidence } => format!(
            "andromedad 拒绝了：这个终端属于 agent 的桌面（{evidence}）。请在操作员自己的终端里决定。"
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
