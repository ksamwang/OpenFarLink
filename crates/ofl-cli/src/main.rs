//! 命令行 `ofl`：管理本机的后台服务 `ofld`。

use std::{
    io::{self, Write},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use ofl_api::{Member, Network, Request, Response, Status};

#[derive(Parser)]
#[command(name = "ofl", version, about = "OpenFarLink 命令行")]
struct Cli {
    /// 网络的名称或 ID，只加入了一个网络时可省略
    #[arg(short, long, global = true)]
    network: Option<String>,
    /// 后台服务的管理接口
    #[arg(long, global = true, hide = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 显示网络、设备和连接情况
    Status {
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
        /// 持续刷新
        #[arg(short, long)]
        watch: bool,
    },
    /// 创建网络，本机成为管理员
    Create {
        name: String,
        /// 虚拟网段，例如 10.66.0.0/24。省略时随机选取
        #[arg(long)]
        range: Option<String>,
    },
    /// 生成邀请链接，或用 --code 生成配对短码
    Invite {
        /// 生成配对短码：新设备在手边时，输入 10 位数字即可加入，无需核对指纹
        #[arg(long, conflicts_with_all = ["preauthorized", "hours", "name", "owner", "ip"])]
        code: bool,
        /// 预先授权：对方无需批准即可加入。持有链接的人都能使用，请妥善传递
        #[arg(long)]
        preauthorized: bool,
        /// 有效小时数，默认普通邀请 24 小时，预授权 1 小时
        #[arg(long)]
        hours: Option<u64>,
        /// 为对方指定设备名
        #[arg(long, default_value = "")]
        name: String,
        /// 归属标签
        #[arg(long, default_value = "")]
        owner: String,
        /// 指定虚拟 IP
        #[arg(long)]
        ip: Option<String>,
    },
    /// 作废一个尚未使用的邀请
    RevokeInvite { invite: String },
    /// 用邀请链接或配对短码加入网络
    Join {
        /// 邀请链接，或管理员设备上显示的 10 位配对短码
        link: String,
        /// 不等待管理员批准
        #[arg(long)]
        no_wait: bool,
    },
    /// 取消尚未完成的加入申请
    CancelJoin { network: String },
    /// 取消进行中的配对
    CancelPair,
    /// 退出网络
    Leave { network: String },
    /// 批准加入申请。批准前请与对方核对指纹
    Approve {
        /// 设备名、ID 或指纹
        device: String,
        /// 为设备改名
        #[arg(long)]
        name: Option<String>,
    },
    /// 拒绝加入申请
    Deny { device: String },
    /// 管理成员设备
    #[command(subcommand)]
    Member(MemberCommand),
    /// 管理管理员，需要恢复短语
    #[command(subcommand)]
    Admin(AdminCommand),
    /// 管理协助节点
    #[command(subcommand)]
    Node(NodeCommand),
    /// 管理访问规则。默认拒绝时，只放行规则允许的访问
    #[command(subcommand)]
    Rule(RuleCommand),
    /// 把本机端口转发到其他设备，不经虚拟网卡
    #[command(subcommand)]
    Forward(ForwardCommand),
    /// 共享本机所在的局域网，例如 ofl share 192.168.1.0/24。不带网段表示不再共享。
    /// 本机是管理员时直接生效，否则等管理员批准（目前只支持 Linux）
    Share { subnets: Vec<String> },
    /// 修改网络策略
    Policy {
        /// 允许的转发：any、members（仅同网络设备）或 none
        #[arg(long)]
        relay: Option<String>,
        /// 只使用网络自己的节点：on 或 off
        #[arg(long, value_parser = parse_switch)]
        own_nodes_only: Option<bool>,
        /// 成员证书的有效天数
        #[arg(long)]
        cert_days: Option<u32>,
        /// 设备之间默认允许还是拒绝访问：allow 或 deny。拒绝时用 ofl rule add 放行
        #[arg(long, value_parser = parse_default)]
        default: Option<bool>,
        /// 转发广播和组播，用于局域网游戏和设备发现：on 或 off
        #[arg(long, value_parser = parse_switch)]
        broadcast: Option<bool>,
        /// 除 mDNS 和 SSDP 外，另外转发的 UDP 广播端口，以逗号分隔
        #[arg(long, value_delimiter = ',')]
        broadcast_ports: Option<Vec<u16>>,
    },
    /// 显示恢复短语
    Phrase,
    /// 确认已备份恢复短语，并从本机删除
    ConfirmBackup,
    /// 显示恢复短语，抄写后输入核对，确认备份并从本机删除
    Backup {
        /// 结束后等待按回车，供图形界面在新窗口中运行
        #[arg(long, hide = true)]
        pause: bool,
    },
    /// 显示本机设置
    Settings,
    /// 修改本机设置，例如 ofl set relay-members on
    Set { key: String, value: String },
}

#[derive(Subcommand)]
enum MemberCommand {
    /// 移除设备，立即断开
    Remove { device: String },
    /// 修改设备
    Set {
        device: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        ip: Option<String>,
        /// 批准该设备发布的网段，例如 192.168.1.0/24，可重复。替换原有的全部网段
        #[arg(long = "subnet")]
        subnets: Vec<String>,
        /// 取消该设备发布的全部网段
        #[arg(long, conflicts_with = "subnets")]
        no_subnets: bool,
    },
    /// 恢复证书过期或已暂停的设备
    Restore { device: String },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// 任命管理员
    Add { device: String },
    /// 撤销管理员
    Revoke {
        device: String,
        /// 对方设备已失窃或被控制，不再信任它签发过的内容
        #[arg(long)]
        compromised: bool,
    },
}

#[derive(Subcommand)]
enum NodeCommand {
    /// 添加节点，格式为 <节点 ID>@<地址:端口>，有口令时在末尾加 #<口令>
    Add {
        node: String,
        /// 只对本机有效，不写入网络策略
        #[arg(long)]
        local: bool,
    },
    /// 移除节点
    Remove {
        id: String,
        #[arg(long)]
        local: bool,
    },
}

#[derive(Subcommand)]
enum RuleCommand {
    /// 列出访问规则
    List,
    /// 添加规则，例如 ofl rule add --from @小王 --to nas --proto tcp --port 22,445
    Add {
        /// 访问方：设备名或 ID，@标签 表示该归属的所有设备，省略表示任意设备
        #[arg(long)]
        from: Option<String>,
        /// 被访问方，格式同上
        #[arg(long)]
        to: Option<String>,
        /// tcp、udp 或 icmp，省略表示任意协议
        #[arg(long)]
        proto: Option<String>,
        /// 目标端口，例如 22,8000-8100，省略表示全部端口
        #[arg(long)]
        port: Option<String>,
    },
    /// 按 ofl rule list 中的序号删除规则
    Remove { index: usize },
    /// 检查一台设备能否访问另一台设备，例如 ofl rule check 笔记本 nas --proto tcp --port 22
    Check {
        from: String,
        to: String,
        /// tcp、udp 或 icmp
        #[arg(long, default_value = "tcp")]
        proto: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum ForwardCommand {
    /// 列出端口转发
    List,
    /// 添加转发，例如 ofl forward add nas:22 --local 2222
    Add {
        /// 设备名或 ID，加上端口
        target: String,
        /// 本机端口，省略时与目标端口相同
        #[arg(long)]
        local: Option<u16>,
        /// 本机监听的地址。默认 127.0.0.1，只有本机能使用；0.0.0.0 允许局域网中的其他设备使用
        #[arg(long)]
        bind: Option<String>,
    },
    /// 删除转发，指定本机端口或 地址:端口
    Remove { listen: String },
}

fn parse_default(s: &str) -> Result<bool, String> {
    match s {
        "deny" => Ok(true),
        "allow" => Ok(false),
        _ => Err("应为 allow 或 deny".into()),
    }
}

fn parse_switch(s: &str) -> Result<bool, String> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("应为 on 或 off".into()),
    }
}

struct Client {
    socket: PathBuf,
}

impl Client {
    fn call(&self, request: &Request) -> anyhow::Result<Response> {
        let advice = |e: &io::Error| match (e.kind(), cfg!(windows)) {
            (io::ErrorKind::PermissionDenied, true) => "没有权限，请在以管理员身份运行的终端中执行",
            (io::ErrorKind::PermissionDenied, false) => "没有权限，请使用 sudo 执行",
            (io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused, _) => {
                "后台服务没有运行，首次使用请以管理员身份运行 ofld install"
            }
            _ => "与后台服务的通信出错",
        };
        let response = ofl_api::call(&self.socket, request).map_err(|e| {
            let advice = advice(&e);
            anyhow::Error::new(e).context(advice)
        })?;
        match response {
            Response::Error { message } => bail!(message),
            r => Ok(r),
        }
    }

    fn done(&self, request: Request, message: &str) -> anyhow::Result<()> {
        self.call(&request)?;
        println!("{message}");
        Ok(())
    }

    fn status(&self) -> anyhow::Result<Status> {
        match self.call(&Request::Status)? {
            Response::Status(s) => Ok(*s),
            _ => bail!("后台服务的回复不符合预期"),
        }
    }
}

/// 从标准输入读取，避免恢复短语留在命令历史中。
fn read_phrase() -> anyhow::Result<String> {
    eprint!("请输入该网络的 24 个恢复单词，以空格分隔：");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim().is_empty() {
        bail!("没有输入恢复短语");
    }
    Ok(line.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("错误：{e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let client = Client { socket: cli.socket.unwrap_or_else(ofl_api::default_socket) };
    let network = cli.network;
    match cli.command {
        Command::Status { json: true, .. } => {
            println!("{}", serde_json::to_string_pretty(&client.status()?)?);
            return Ok(());
        }
        Command::Status { watch, .. } => loop {
            let status = client.status()?;
            if watch {
                print!("\x1b[2J\x1b[H");
            }
            print_status(&status);
            if !watch {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        },
        Command::Create { name, range } => {
            let Response::Created { network, phrase } = client.call(&Request::Create { name, range })? else {
                bail!("后台服务的回复不符合预期");
            };
            println!("网络已创建，ID 为 {network}");
            print_phrase(&phrase);
        }
        Command::Invite { code: true, .. } => pair_host(&client, network)?,
        Command::Invite { code: false, preauthorized, hours, name, owner, ip } => {
            let request = Request::Invite { network, preauthorized, hours, name, owner, ipv4: ip };
            let Response::Link { link } = client.call(&request)? else {
                bail!("后台服务的回复不符合预期");
            };
            println!("{link}");
            if preauthorized {
                eprintln!("\n任何拿到此链接的人都能直接加入，请只通过可信的途径发送。只能使用一次。");
            } else {
                eprintln!("\n对方加入后，用 ofl status 查看申请，核对指纹后用 ofl approve 批准。");
            }
        }
        Command::RevokeInvite { invite } => {
            client.done(Request::RevokeInvite { network, invite }, "邀请已作废")?;
        }
        Command::Join { link, no_wait } => join(&client, link, no_wait)?,
        Command::CancelJoin { network } => client.done(Request::CancelJoin { network }, "申请已取消")?,
        Command::CancelPair => client.done(Request::PairCancel, "配对已取消")?,
        Command::Leave { network } => client.done(Request::Leave { network }, "已退出网络")?,
        Command::Approve { device, name } => {
            client.done(Request::Approve { device, name }, "已批准，对方在线时会立即加入")?;
        }
        Command::Deny { device } => client.done(Request::Deny { device }, "已拒绝")?,
        Command::Member(MemberCommand::Remove { device }) => {
            let request = Request::Remove { network, device };
            client.done(request, "已移除。在线设备会立即断开与它的连接，离线设备在上线后断开")?;
        }
        Command::Member(MemberCommand::Set { device, name, owner, ip, subnets, no_subnets }) => {
            let subnets = (no_subnets || !subnets.is_empty()).then_some(subnets);
            if name.is_none() && owner.is_none() && ip.is_none() && subnets.is_none() {
                bail!("请指定 --name、--owner、--ip 或 --subnet");
            }
            let routes = subnets.as_ref().is_some_and(|s| !s.is_empty());
            client.done(Request::Update { network, device, name, owner, ipv4: ip, subnets }, "已修改")?;
            if routes {
                println!("还需在该设备上运行 ofl set subnet-routing on，它才会为其他成员转发");
            }
        }
        Command::Member(MemberCommand::Restore { device }) => {
            let request =
                Request::Update { network, device, name: None, owner: None, ipv4: None, subnets: None };
            client.done(request, "已重新签发证书")?;
        }
        Command::Admin(AdminCommand::Add { device }) => {
            let phrase = read_phrase()?;
            client.done(Request::AdminAdd { network, device, phrase }, "已任命为管理员")?;
        }
        Command::Admin(AdminCommand::Revoke { device, compromised }) => {
            let phrase = read_phrase()?;
            client.done(Request::AdminRevoke { network, device, phrase, compromised }, "已撤销管理员")?;
            if compromised {
                println!(
                    "由它签发证书的设备已暂停，请用 ofl status 检查，并逐一运行 ofl member restore 恢复\
                     你认识的设备。\n网络策略沿用撤销前的内容，请检查其中的节点是否可信。"
                );
            }
        }
        Command::Node(NodeCommand::Add { node, local }) => {
            client.done(Request::NodeAdd { network, node, local }, "已添加节点")?;
        }
        Command::Node(NodeCommand::Remove { id, local }) => {
            client.done(Request::NodeRemove { network, id, local }, "已移除节点")?;
        }
        Command::Policy { relay, own_nodes_only, cert_days, default, broadcast, broadcast_ports } => {
            if relay.is_none()
                && own_nodes_only.is_none()
                && cert_days.is_none()
                && default.is_none()
                && broadcast.is_none()
                && broadcast_ports.is_none()
            {
                bail!("请指定要修改的项目，见 ofl policy --help");
            }
            let request = Request::Policy {
                network,
                relay,
                own_nodes_only,
                cert_days,
                default_deny: default,
                broadcast,
                broadcast_ports,
            };
            client.done(request, "网络策略已更新")?;
            if default == Some(true) {
                println!("设备之间默认不能访问，本机发起的连接不受影响。用 ofl rule add 放行需要的访问");
            }
        }
        Command::Rule(RuleCommand::List) => {
            let status = client.status()?;
            let net = pick(&status, network.as_deref())?;
            let default = if net.default_deny { "拒绝" } else { "允许" };
            println!("网络 {}：设备之间默认{default}访问", net.name);
            if net.rules.is_empty() {
                println!("  没有规则");
            }
            for (i, r) in net.rules.iter().enumerate() {
                println!("  {:>3}. {} → {}  {}  端口 {}", i + 1, r.from, r.to, r.protocol, r.ports);
            }
            if !net.default_deny && !net.rules.is_empty() {
                println!("规则只在默认拒绝时起作用，用 ofl policy --default deny 开启");
            }
        }
        Command::Rule(RuleCommand::Add { from, to, proto, port }) => {
            let request = Request::RuleAdd { network, from, to, protocol: proto, ports: port };
            client.done(request, "规则已添加")?;
        }
        Command::Forward(ForwardCommand::List) => {
            let status = client.status()?;
            if status.forwards.is_empty() {
                println!("没有端口转发");
            }
            for f in &status.forwards {
                print_forward(f);
            }
        }
        Command::Forward(ForwardCommand::Add { target, local, bind }) => {
            let (device, port) = target.rsplit_once(':').context("请写成 设备:端口，例如 nas:22")?;
            let port: u16 = port.parse().ok().filter(|p| *p != 0).context("端口无效")?;
            let device = device.into();
            client.done(Request::ForwardAdd { network, device, port, local, bind }, "端口转发已添加")?;
        }
        Command::Forward(ForwardCommand::Remove { listen }) => {
            client.done(Request::ForwardRemove { listen }, "端口转发已删除")?;
        }
        Command::Rule(RuleCommand::Remove { index }) => {
            client.done(Request::RuleRemove { network, index }, "规则已删除")?;
        }
        Command::Share { subnets } => {
            let message = if subnets.is_empty() {
                "已停止共享"
            } else {
                "已开启共享。本机不是管理员时，需等管理员批准后生效"
            };
            client.done(Request::Share { network, subnets }, message)?;
        }
        Command::Rule(RuleCommand::Check { from, to, proto, port }) => {
            let request = Request::Check { network, from, to, protocol: proto, port };
            let Response::Check { allowed, reason, .. } = client.call(&request)? else {
                bail!("后台服务的回复不符合预期");
            };
            println!("{}：{reason}", if allowed { "可以访问" } else { "不能访问" });
        }
        Command::Phrase => {
            let Response::Phrase { phrase } = client.call(&Request::Phrase { network })? else {
                bail!("后台服务的回复不符合预期");
            };
            print_phrase(&phrase);
        }
        Command::ConfirmBackup => {
            println!("请对照你抄写的内容输入，以确认备份无误。之后本机不再保存恢复短语。");
            let phrase = read_phrase()?;
            let message = "备份已确认，恢复短语已从本机删除。\n\
                           任命或撤销管理员时需要它，建议再任命一台设备为管理员，以防本机丢失";
            client.done(Request::ConfirmBackup { network, phrase }, message)?;
        }
        Command::Backup { pause } => {
            let result = backup(&client, network);
            if !pause {
                return result;
            }
            if let Err(e) = &result {
                eprintln!("错误：{e:#}");
            }
            eprint!("\n按回车关闭窗口");
            io::stderr().flush()?;
            io::stdin().read_line(&mut String::new())?;
            std::process::exit(i32::from(result.is_err()));
        }
        Command::Settings => {
            let Response::Settings { settings } = client.call(&Request::Settings)? else {
                bail!("后台服务的回复不符合预期");
            };
            for (k, v) in settings.as_object().into_iter().flatten() {
                let v = match v {
                    serde_json::Value::Bool(b) => if *b { "on" } else { "off" }.to_string(),
                    serde_json::Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                println!("{:24}{v}", k.replace('_', "-"));
            }
        }
        Command::Set { key, value } => {
            client.done(Request::Set { key: key.clone(), value }, "设置已保存")?;
            if key == "port" {
                println!("端口在服务重启后生效");
            }
        }
    }
    notify_assist(&client)
}

/// 首次使用时说明默认会为陌生人协调和转发（设计文档第 9 节）。告知之后才会开始提供。
fn notify_assist(client: &Client) -> anyhow::Result<()> {
    if !client.status()?.assist.notice_needed {
        return Ok(());
    }
    println!(
        "\n── 关于互助 ──\n\
         本机能从公网访问时，会帮助其他 OpenFarLink 用户的设备互相找到对方，并在对方无法直连时\n\
         为其转发；本机在路由器后面、但经介绍后能被连入时，只做转发。你的设备也以同样方式得到他人的帮助。\n\
           · 转发的是两台设备之间端到端加密的数据，本机无法查看，也不会成为他人上网的出口，但能看到两端的 IP\n\
           · 协调最多占用 1 Mbps、每月 1 GB；转发默认不限流量，可用 ofl set relay-monthly-mb 等设置上限\n\
           · 本机的公网 IP 和端口会出现在公共节点名单中\n\
         只关闭转发：ofl set relay-strangers off；全部关闭：ofl set assist-strangers off"
    );
    client.call(&Request::Acknowledge)?;
    Ok(())
}

fn print_forward(f: &ofl_api::Forward) {
    let error = f.error.as_ref().map(|e| format!("（{e}）")).unwrap_or_default();
    println!("  {} → {}:{}（网络 {}）{error}", f.listen, f.device, f.port, f.network);
}

/// 显示恢复短语，抄写后清屏，再让用户输入核对。
fn backup(client: &Client, network: Option<String>) -> anyhow::Result<()> {
    let request = Request::Phrase { network: network.clone() };
    let Response::Phrase { phrase } = client.call(&request)? else {
        bail!("后台服务的回复不符合预期");
    };
    println!("\n恢复短语（24 个单词）：\n");
    print_words(&phrase);
    println!(
        "\n请抄写在纸上并妥善保管，不要截图或存到网盘。\n\
         · 丢失后无法找回，也无法再任命或撤销管理员\n\
         · 拿到它的人可以控制整个网络"
    );
    eprint!("\n抄写完成后按回车，屏幕将清空，再输入一遍以核对");
    io::stderr().flush()?;
    io::stdin().read_line(&mut String::new())?;
    clear_screen();
    loop {
        let typed = read_phrase()?;
        if typed.to_lowercase() == phrase {
            break;
        }
        eprintln!("与恢复短语不一致，请对照抄写的内容检查后重新输入");
    }
    let message = "备份已确认，恢复短语已从本机删除。\n\
                   任命或撤销管理员时需要它，建议再任命一台设备为管理员，以防本机丢失";
    client.done(Request::ConfirmBackup { network, phrase }, message)
}

fn clear_screen() {
    if cfg!(windows) {
        let _ = std::process::Command::new("cmd").args(["/c", "cls"]).status();
    } else {
        print!("\x1b[2J\x1b[3J\x1b[H");
        let _ = io::stdout().flush();
    }
}

fn print_words(phrase: &str) {
    let words: Vec<_> = phrase.split(' ').collect();
    for (i, row) in words.chunks(6).enumerate() {
        let row: Vec<_> =
            row.iter().enumerate().map(|(j, w)| format!("{:2}. {w:<9}", i * 6 + j + 1)).collect();
        println!("  {}", row.join(" ").trim_end());
    }
}

fn print_phrase(phrase: &str) {
    println!("\n恢复短语（24 个单词）：\n");
    print_words(phrase);
    println!(
        "\n请抄写在纸上并妥善保管，不要截图或存到网盘。\n\
         · 丢失后无法找回，也无法再任命或撤销管理员\n\
         · 拿到它的人可以控制整个网络\n\
         抄写完成后，运行 ofl confirm-backup 核对，并从本机删除它。"
    );
}

/// 生成配对短码，等待新设备输入。
fn pair_host(client: &Client, network: Option<String>) -> anyhow::Result<()> {
    let Response::Pair { code, expires } = client.call(&Request::PairStart { network })? else {
        bail!("后台服务的回复不符合预期");
    };
    let minutes = expires.saturating_sub(unix_now()).div_ceil(60);
    println!(
        "配对短码：\n\n  {code}\n\n{minutes} 分钟内有效。在新设备上运行 ofl join {}，或在桌面程序中输入。",
        code.replace(' ', "")
    );
    println!("只用于手边的设备，请勿发给他人。可按 Ctrl+C 退出等待，短码仍然有效。");
    let detail = wait_pairing(client)?;
    println!("已添加设备“{detail}”");
    Ok(())
}

/// 等待配对结束，返回完成时的说明。
fn wait_pairing(client: &Client) -> anyhow::Result<String> {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        match client.status()?.pairing {
            Some(p) if p.state == "done" => return Ok(p.detail),
            Some(p) if p.state == "failed" => bail!("配对失败：{}", p.detail),
            Some(_) => {}
            None => bail!("配对已取消"),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn join(client: &Client, link: String, no_wait: bool) -> anyhow::Result<()> {
    if ofl_api::is_pair_code(&link) {
        client.done(Request::PairJoin { code: link }, "正在寻找显示短码的设备……")?;
        if no_wait {
            return Ok(());
        }
        let network = wait_pairing(client)?;
        println!("已加入网络“{network}”，用 ofl status 查看连接情况");
        return Ok(());
    }
    let Response::Joined { network, waiting, fingerprint } = client.call(&Request::Join { link })? else {
        bail!("后台服务的回复不符合预期");
    };
    if !waiting {
        println!("已加入网络，用 ofl status 查看连接情况");
        return Ok(());
    }
    println!("已提交申请，等待管理员批准。请把本机指纹告诉管理员核对：\n\n  {fingerprint}\n");
    if no_wait {
        return Ok(());
    }
    println!("可按 Ctrl+C 退出等待，申请不会取消。");
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let status = client.status()?;
        if status.networks.iter().any(|n| n.id == network && n.standing == "member") {
            println!("已加入网络，用 ofl status 查看连接情况");
            return Ok(());
        }
        match status.joins.iter().find(|j| j.network == network) {
            Some(j) => {
                if let Some(e) = &j.error {
                    bail!("加入失败：{e}");
                }
            }
            None => bail!("申请已取消"),
        }
    }
}

/// 与后台服务选择网络的方式一致：名称、ID 开头，或唯一的网络。
fn pick<'a>(status: &'a Status, key: Option<&str>) -> anyhow::Result<&'a Network> {
    let found: Vec<_> = match key {
        Some(k) => status.networks.iter().filter(|n| n.name == k || n.id.starts_with(k)).collect(),
        None => status.networks.iter().collect(),
    };
    match found[..] {
        [n] => Ok(n),
        [] => bail!("没有找到该网络"),
        _ => bail!("有多个网络，请用 --network 指定"),
    }
}

fn days_left(expires: u64) -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    (expires as i64 - now as i64) / 86400
}

/// 中日韩文字占两列。
fn pad(s: &str, width: usize) -> String {
    let used: usize = s.chars().map(|c| if c as u32 >= 0x1100 { 2 } else { 1 }).sum();
    format!("{s}{}", " ".repeat(width.saturating_sub(used)))
}

fn print_member(m: &Member) {
    let name = match (&m.name[..], &m.owner[..]) {
        ("", _) => m.id[..8].to_string(),
        (name, "") => name.to_string(),
        (name, owner) => format!("{name}（{owner}）"),
    };
    let state = match (m.me, &m.standing[..], &m.path) {
        (true, ..) => "本机".to_string(),
        (_, "expired", _) => "证书已过期".into(),
        (_, "suspended", _) => "已暂停，可用 ofl member restore 恢复".into(),
        (_, _, Some(path)) => match m.rtt_ms {
            Some(rtt) => format!("{path}，{rtt:.1} ms"),
            None => path.clone(),
        },
        _ => "未连接".into(),
    };
    let role = if m.admin { "管理员" } else { "" };
    let ip = m.ipv4.as_deref().unwrap_or("-");
    println!("  {} {} {} {state}", pad(&name, 20), pad(ip, 15), pad(role, 6));
    if let Some(reason) = m.reason.as_ref().filter(|_| !m.me) {
        println!("  {}└ {reason}", " ".repeat(20));
    }
    if !m.subnets.is_empty() {
        let inactive = if m.inactive_subnets.is_empty() {
            String::new()
        } else {
            format!("（{} 与其他网段重叠，未生效）", m.inactive_subnets.join("、"))
        };
        println!("  {}└ 发布网段 {}{inactive}", " ".repeat(20), m.subnets.join("、"));
    }
    if matches!(&m.standing[..], "member" | "provisional") && days_left(m.expires) < 30 {
        println!("  {}└ 证书将在 {} 天后过期", " ".repeat(20), days_left(m.expires));
    }
}

fn print_network(n: &Network) {
    let interface = n.interface.as_deref().map(|i| format!("，网卡 {i}")).unwrap_or_default();
    let domain = n.domain.as_deref().map(|d| format!("，域名 {d}")).unwrap_or_default();
    println!("\n网络 {}  {}（ID {}{interface}{domain}）", n.name, n.range, &n.id[..8]);
    n.members.iter().for_each(print_member);
    for r in &n.requests {
        println!("  待批准：{}，指纹 {}", r.name, r.fingerprint);
    }
    for i in &n.invites {
        let kind = if i.preauthorized { "预授权邀请" } else { "邀请" };
        let contested = if i.contested { "，有多台设备使用，已停用" } else { "" };
        println!("  有效的{kind} {}{contested}", &i.id[..8]);
    }
    if n.relay != "any" || n.own_nodes_only {
        let relay = match &n.relay[..] {
            "members" => "仅经同网络设备转发",
            "none" => "禁止转发",
            _ => "允许转发",
        };
        let nodes = if n.own_nodes_only { "，只使用自己的节点" } else { "" };
        println!("  策略：{relay}{nodes}");
    }
    if n.default_deny {
        println!("  访问控制：默认拒绝，{} 条规则，用 ofl rule list 查看", n.rules.len());
    }
    if n.broadcast {
        println!("  转发广播和组播");
    }
}

fn print_status(s: &Status) {
    println!("本机 {}，指纹 {}", s.name, s.fingerprint);
    if s.networks.is_empty() && s.joins.is_empty() {
        println!("\n尚未加入网络。用 ofl create <名称> 创建，或用 ofl join <邀请链接或配对短码> 加入");
    }
    s.networks.iter().for_each(print_network);
    for j in &s.joins {
        match &j.error {
            None => println!("\n正在等待管理员批准加入“{}”", j.name),
            Some(e) => println!("\n加入“{}”失败：{e}", j.name),
        }
    }
    if let Some(p) = s.pairing.as_ref().filter(|p| p.state == "waiting") {
        match &p.code {
            Some(code) => println!("\n配对短码 {code} 正在等待新设备输入"),
            None => println!("\n正在用配对短码寻找管理员设备"),
        }
    }
    println!("\n协助节点");
    if s.nodes.is_empty() {
        println!("  尚未连接任何节点");
    }
    if s.assist.known_nodes > 0 {
        println!("  已知公共节点 {} 个", s.assist.known_nodes);
    }
    for n in &s.nodes {
        let kind = if n.member { "同网络设备" } else { "节点" };
        let state = match (&n.error, n.relay) {
            (Some(e), _) => format!("不可用：{e}"),
            (None, true) => "已连接，可协调和转发".into(),
            (None, false) => "已连接，可协调".into(),
        };
        println!("  {} {}  {state}", pad(kind, 10), &n.id[..8]);
    }
    if !s.forwards.is_empty() {
        println!("\n端口转发");
        for f in &s.forwards {
            print_forward(f);
        }
    }
    let a = &s.assist;
    let reachable = match (a.class.as_str(), a.reachable) {
        ("open", _) => "可以",
        ("unverified", _) => "可以（未经第三方确认）",
        ("introducible", _) => "在路由器后面，经介绍后可以连入，只为他人转发",
        ("closed", _) => "只能主动向外连接，无法协助他人",
        (_, None) => "尚未检查",
        (_, Some(true)) => "可以",
        (_, Some(false)) => "不可以",
    };
    println!("\n本机作为节点  ID {}，UDP 端口 {}，从公网访问：{reachable}", a.node, a.port);
    match &a.proxy {
        Some(p) if p.bypassed => println!("  检测到代理，已绕过，使用网卡 {}", p.interface),
        Some(p) => println!("  经代理 {} 连接，延迟可能较高", p.interface),
        None => {}
    }
    if let Some(v6) = a.ipv6 {
        println!("  IPv6 能否连入：{}", if v6 { "可以" } else { "不可以" });
    }
    if let Some(address) = &a.address {
        println!("  公网地址 {address}");
    }
    let strangers = match (&a.paused, a.strangers_enabled) {
        (_, false) => "已关闭".to_string(),
        (Some(reason), true) => format!("已暂停（{reason}）"),
        (None, true) => {
            format!("{} 台，本月 {:.1} MB", a.strangers, a.month_bytes as f64 / 1e6)
        }
    };
    println!("  为陌生人协调：{strangers}");
    if a.strangers_enabled {
        let relay = match (&a.paused, a.relay_strangers) {
            (_, false) => "已关闭".to_string(),
            (Some(_), true) => "已暂停".to_string(),
            (None, true) => {
                format!("{} 条通道，本月 {:.1} MB", a.stranger_relays, a.relay_month_bytes as f64 / 1e6)
            }
        };
        println!("  为陌生人转发：{relay}");
    }
    if let Some((nodes, records)) = a.dht {
        println!("  参与 DHT：路由表 {nodes} 个节点，替他人保存 {records} 条记录");
    }
    if a.trusted > 0 || a.relay_members {
        let relay = if a.relay_members { "已开启" } else { "未开启" };
        println!("  为自己人协调：{} 台，转发{relay}，{} 条转发中", a.trusted, a.relays);
    }
    let backups = s
        .networks
        .iter()
        .filter(|n| n.backup_pending)
        .map(|n| format!("网络“{}”的恢复短语尚未确认备份，目前仍保存在本机。请运行 ofl backup", n.name));
    let notices: Vec<_> = backups.chain(s.notices.iter().cloned()).collect();
    if !notices.is_empty() {
        println!("\n请注意");
        notices.iter().for_each(|n| println!("  · {n}"));
    }
}
