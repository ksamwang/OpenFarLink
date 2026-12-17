//! 后台服务 `ofld` 的本地管理接口（设计文档 8.1）。
//!
//! 每个连接发送一行 JSON 请求，收到一行 JSON 回复。Windows 使用命名管道，Linux 和 macOS 使用 Unix
//! 套接字，权限均限制为管理员。**能访问该接口的人就能管理网络。**

use std::{
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

/// 单行上限。
pub const MAX_LINE: usize = 1024 * 1024;

/// 默认位置。可用环境变量 `OFL_SOCKET` 覆盖。
pub fn default_socket() -> PathBuf {
    match std::env::var_os("OFL_SOCKET") {
        Some(p) => p.into(),
        None if cfg!(windows) => r"\\.\pipe\openfarlink".into(),
        None if cfg!(target_os = "macos") => "/var/run/openfarlink/ofld.sock".into(),
        None => "/run/openfarlink/ofld.sock".into(),
    }
}

/// 网络可用名称、ID 或 ID 的开头指定，只有一个网络时可省略。设备同理。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Status,
    Create {
        name: String,
        /// 例如 `10.66.0.0/24`。省略时随机选取。
        range: Option<String>,
    },
    Phrase {
        network: Option<String>,
    },
    /// 确认已保存恢复短语，从本机删除网络密钥。
    ConfirmBackup {
        network: Option<String>,
        phrase: String,
    },
    Invite {
        network: Option<String>,
        preauthorized: bool,
        hours: Option<u64>,
        name: String,
        owner: String,
        ipv4: Option<String>,
    },
    RevokeInvite {
        network: Option<String>,
        invite: String,
    },
    Join {
        link: String,
    },
    CancelJoin {
        network: String,
    },
    /// 生成配对短码，供手边的新设备输入（设计文档 5.4）。
    PairStart {
        network: Option<String>,
    },
    /// 输入其他设备显示的配对短码。
    PairJoin {
        code: String,
    },
    PairCancel,
    Leave {
        network: String,
    },
    Approve {
        device: String,
        name: Option<String>,
    },
    Deny {
        device: String,
    },
    Remove {
        network: Option<String>,
        device: String,
    },
    /// 修改名称、归属或地址，也用于恢复已暂停、过期的设备。
    Update {
        network: Option<String>,
        device: String,
        name: Option<String>,
        owner: Option<String>,
        ipv4: Option<String>,
        /// 批准该设备发布的网段，替换原有的全部网段。空列表表示取消。
        #[serde(default)]
        subnets: Option<Vec<String>>,
    },
    AdminAdd {
        network: Option<String>,
        device: String,
        phrase: String,
    },
    AdminRevoke {
        network: Option<String>,
        device: String,
        phrase: String,
        compromised: bool,
    },
    /// `local` 为真时只对本机有效，否则写入网络策略。
    NodeAdd {
        network: Option<String>,
        node: String,
        local: bool,
    },
    NodeRemove {
        network: Option<String>,
        id: String,
        local: bool,
    },
    Policy {
        network: Option<String>,
        /// `any`、`members` 或 `none`。
        relay: Option<String>,
        own_nodes_only: Option<bool>,
        cert_days: Option<u32>,
        #[serde(default)]
        default_deny: Option<bool>,
        #[serde(default)]
        broadcast: Option<bool>,
        #[serde(default)]
        broadcast_ports: Option<Vec<u16>>,
    },
    /// 添加访问规则。设备可用名称或 ID 指定，`@标签` 表示归属标签，省略表示任意设备。
    RuleAdd {
        network: Option<String>,
        from: Option<String>,
        to: Option<String>,
        /// `tcp`、`udp`、`icmp`，省略表示任意协议。
        protocol: Option<String>,
        /// 例如 `22,8000-8100`，省略表示全部端口。
        ports: Option<String>,
    },
    /// 按 `ofl rule list` 中的序号删除，从 1 开始。
    RuleRemove {
        network: Option<String>,
        index: usize,
    },
    /// 设置本机在该网络中共享的局域网网段，空列表表示不再共享。本机是管理员时同时批准。
    Share {
        network: Option<String>,
        subnets: Vec<String>,
    },
    /// 一次修改访问模式和全部规则，供界面使用。`base` 为界面所见的策略版本，
    /// 期间有人改过策略时拒绝，以免覆盖他人的修改。
    Access {
        network: Option<String>,
        base: Option<u64>,
        default_deny: Option<bool>,
        /// 替换全部规则，省略时不变。
        rules: Option<Vec<RuleSpec>>,
    },
    /// 检查一台设备能否访问另一台设备的服务。
    Check {
        network: Option<String>,
        from: String,
        to: String,
        /// `tcp`、`udp` 或 `icmp`。
        protocol: String,
        #[serde(default)]
        port: u16,
    },
    /// 在本机 `bind:local` 上监听，连接转发到设备的 `port` 端口。
    ForwardAdd {
        network: Option<String>,
        device: String,
        port: u16,
        /// 省略时与 `port` 相同。
        local: Option<u16>,
        /// 省略时为 127.0.0.1，只有本机能使用。
        bind: Option<String>,
    },
    ForwardRemove {
        /// 本机端口，或 `地址:端口`。
        listen: String,
    },
    Settings,
    Set {
        key: String,
        value: String,
    },
    /// 用户已得知默认会为陌生人协调连接。
    Acknowledge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum Response {
    Done,
    Error {
        message: String,
    },
    Status(Box<Status>),
    Created {
        network: String,
        phrase: String,
    },
    Phrase {
        phrase: String,
    },
    Link {
        link: String,
    },
    Pair {
        /// 按 4、3、3 分组的 10 位数字。
        code: String,
        expires: u64,
    },
    Joined {
        network: String,
        waiting: bool,
        fingerprint: String,
    },
    Settings {
        settings: serde_json::Value,
    },
    Check {
        allowed: bool,
        reason: String,
        /// 供界面翻译：`open`、`rule`、`denied` 或 `inactive`。
        #[serde(default)]
        verdict: String,
        /// 放行的规则序号，从 1 开始。
        #[serde(default)]
        rule: Option<usize>,
    },
}

/// 一条规则，各项格式同 `RuleAdd`。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub from: Option<String>,
    pub to: Option<String>,
    pub protocol: Option<String>,
    pub ports: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub device: String,
    pub name: String,
    pub fingerprint: String,
    pub networks: Vec<Network>,
    pub joins: Vec<Join>,
    /// 进行中或刚结束的配对。
    #[serde(default)]
    pub pairing: Option<Pairing>,
    pub nodes: Vec<Node>,
    pub assist: Assist,
    /// 需要用户留意的事项。
    pub notices: Vec<String>,
    #[serde(default)]
    pub forwards: Vec<Forward>,
    #[serde(default)]
    pub local: Local,
}

/// 本机所在局域网的情况，用于共享局域网。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Local {
    /// 本机物理网卡所在的 IPv4 网段。
    pub subnets: Vec<String>,
    /// 本系统能否共享局域网（目前只有 Linux）。
    pub can_share: bool,
    pub subnet_routing: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Forward {
    pub listen: String,
    pub network: String,
    pub device: String,
    pub port: u16,
    /// 最近一次连接失败的原因。
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub id: String,
    pub name: String,
    pub range: String,
    pub admin: bool,
    /// 本机的成员状态。正常时为 `member`。
    pub standing: String,
    pub interface: Option<String>,
    /// 设备名的后缀，例如 `home.ofl.internal`。
    #[serde(default)]
    pub domain: Option<String>,
    pub members: Vec<Member>,
    pub requests: Vec<JoinRequest>,
    pub invites: Vec<Invite>,
    pub nodes: Vec<String>,
    pub relay: String,
    pub own_nodes_only: bool,
    #[serde(default)]
    pub default_deny: bool,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// 本机在该网络中申请共享的网段。
    #[serde(default)]
    pub shared_subnets: Vec<String>,
    /// 策略版本，修改访问规则时作为 `Access` 的 `base`。
    #[serde(default)]
    pub policy_version: u64,
    /// 恢复短语仍保存在本机、用户尚未确认备份。
    #[serde(default)]
    pub backup_pending: bool,
    #[serde(default)]
    pub broadcast: bool,
    #[serde(default)]
    pub broadcast_ports: Vec<u16>,
}

/// 访问规则的文字说明。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub from: String,
    pub to: String,
    pub protocol: String,
    pub ports: String,
    /// 可直接用于 `RuleSpec` 的写法：空表示任意设备，`@标签` 表示归属，其余为设备 ID。
    #[serde(default)]
    pub from_key: String,
    #[serde(default)]
    pub to_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub fingerprint: String,
    pub ipv4: Option<String>,
    pub ipv6: String,
    /// 完整的设备名，例如 `nas.home.ofl.internal`。
    #[serde(default)]
    pub dns_name: Option<String>,
    /// 已批准发布的网段，以及其中因重叠而未生效的。
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub inactive_subnets: Vec<String>,
    /// 该设备已开启转发、愿意共享的网段。其中未批准的即为申请。
    #[serde(default)]
    pub offered_subnets: Vec<String>,
    pub admin: bool,
    pub me: bool,
    /// `member`、`provisional`、`revoked`、`expired` 或 `suspended`。
    pub standing: String,
    /// 证书到期时间，Unix 秒。
    pub expires: u64,
    /// 当前路径的说明。`None` 表示未连接。
    pub path: Option<String>,
    pub rtt_ms: Option<f64>,
    /// 未连接或未能直连的原因。
    pub reason: Option<String>,
    /// 与 `path` 相同，供界面翻译。
    #[serde(default)]
    pub route: Option<RouteInfo>,
    /// 与 `reason` 相同的原因代码，例如 `PEER_NOT_FOUND`。
    #[serde(default)]
    pub reason_code: Option<String>,
}

/// 当前路径。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteInfo {
    /// `direct`、`member`（经同网络设备转发）、`node`（经节点转发）或 `tcp`。
    pub kind: String,
    /// 直连和 TCP 时为对方地址，转发时为转发者的名称或 ID 开头。
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub device: String,
    pub name: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Invite {
    pub id: String,
    pub preauthorized: bool,
    pub expires: u64,
    pub contested: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Join {
    pub network: String,
    pub name: String,
    /// 失败原因。`None` 表示仍在等待批准。
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Pairing {
    /// 本机是显示短码的管理员设备。
    pub host: bool,
    /// 只在管理员设备上提供。
    pub code: Option<String>,
    pub network: Option<String>,
    pub expires: u64,
    /// `waiting`、`done` 或 `failed`。
    pub state: String,
    /// 完成时，管理员设备上为对方的设备名，新设备上为网络名；失败时为原因。
    pub detail: String,
}

/// 是否像配对短码：10 位数字，其间可有空格和连字符。
pub fn is_pair_code(text: &str) -> bool {
    let text = text.trim();
    text.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
        && text.chars().filter(char::is_ascii_digit).count() == 10
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub addrs: Vec<String>,
    pub member: bool,
    pub relay: bool,
    pub connected: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Assist {
    /// 本机作为节点时的 ID 和端口。
    pub node: String,
    pub port: u16,
    pub reachable: Option<bool>,
    /// 在路由器或公网上的地址。
    pub address: Option<String>,
    pub strangers_enabled: bool,
    /// 暂停为陌生人服务的原因。
    pub paused: Option<String>,
    /// 是否需要向用户说明该项默认开启。
    pub notice_needed: bool,
    pub strangers: usize,
    pub trusted: usize,
    pub relays: usize,
    pub month_bytes: u64,
    pub relay_members: bool,
    /// 为陌生人转发。
    pub relay_strangers: bool,
    pub stranger_relays: usize,
    pub relay_month_bytes: u64,
    /// 名单中的公共节点数量。
    pub known_nodes: usize,
    /// 为陌生人转发的每月流量上限（MB），0 表示不限。
    #[serde(default)]
    pub relay_monthly_mb: u64,
    /// 参与 DHT 时路由表中的节点数和替他人保存的记录数。
    #[serde(default)]
    pub dht: Option<(usize, usize)>,
    /// 本机能否被其他设备连入（设计文档 6.12）：`unknown`、`open`、`unverified`、
    /// `introducible` 或 `closed`。
    #[serde(default)]
    pub class: String,
    /// IPv6 地址能否被连入。`None` 表示没有 IPv6 或尚未检查。
    #[serde(default)]
    pub ipv6: Option<bool>,
    /// 检测到占用默认路由的代理或 VPN（设计文档 6.13）。没有时为空。
    #[serde(default)]
    pub proxy: Option<Proxy>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Proxy {
    /// 已绕过。为假时本程序的流量也经过代理。
    pub bypassed: bool,
    /// 实际使用的网卡。
    pub interface: String,
}

/// 发送一条请求。
pub fn call(socket: &Path, request: &Request) -> io::Result<Response> {
    let stream = connect(socket)?;
    let mut line = serde_json::to_string(request)?;
    line.push('\n');
    (&stream).write_all(line.as_bytes())?;
    let mut reply = String::new();
    io::Read::take(BufReader::new(&stream), MAX_LINE as u64).read_line(&mut reply)?;
    if reply.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "后台服务没有回复"));
    }
    Ok(serde_json::from_str(&reply)?)
}

#[cfg(unix)]
fn connect(socket: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(socket)
}

#[cfg(windows)]
fn connect(socket: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const PIPE_BUSY: i32 = 231;
    // 防止有人抢先创建同名管道，冒用调用者的权限
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    for _ in 0..50 {
        let mut options = std::fs::OpenOptions::new();
        // 只申请读写数据的权限。GENERIC_WRITE 含有创建管道实例的权限，普通用户没有
        const ACCESS: u32 = 0x0001 | 0x0002 | 0x0080 | 0x0100 | 0x0010_0000;
        options.access_mode(ACCESS).security_qos_flags(SECURITY_IDENTIFICATION);
        match options.open(socket) {
            Err(e) if e.raw_os_error() == Some(PIPE_BUSY) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => return result,
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "后台服务繁忙"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_single_line_json() {
        let r = Request::Create { name: "家\n里".into(), range: None };
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains('\n') && text.contains(r#""cmd":"create""#));
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), r);
        let r = Response::Status(Box::default());
        assert_eq!(serde_json::from_str::<Response>(&serde_json::to_string(&r).unwrap()).unwrap(), r);
    }
}
