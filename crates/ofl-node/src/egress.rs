//! 发现占用默认路由的代理或 VPN，并绕过它直接使用物理网卡（设计文档 6.13）。
//!
//! 先假定可以绕过，再实际连接节点确认。物理网卡走不通而系统路由可以时退回系统路由，
//! 之后定期重试。

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use ofl_identity::{NodeRef, PublicKey, SecretKey};
use ofl_nat::is_public;
use ofl_proto::{ALPN_NODE, is_fake};
use ofl_transport::{Egress, Exit, Route, Transport, connect_stream_on};
use tokio::task::JoinSet;

use crate::{Inner, resolve};

/// 一次连通性检查的时限。
const PROBE: Duration = Duration::from_secs(10);
/// UDP 这么久没有连上，就同时尝试 TCP。
const TCP_AFTER: Duration = Duration::from_secs(3);
/// 参与检查的节点数量，以及每个节点的地址数量。
const PROBE_NODES: usize = 6;
const PROBE_ADDRS: usize = 2;
/// 绕过代理期间，检查物理网卡是否仍然连通的间隔。节点都拒绝服务等情况下逐渐延长。
const HEALTH: Duration = Duration::from_secs(10);
const HEALTH_MAX: Duration = Duration::from_secs(300);
const RETRY_MIN: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(1800);
/// 还不知道任何节点时，隔多久再看。
const NO_NODES: Duration = Duration::from_secs(5);

/// 一块网卡。
#[derive(Debug, Clone, Default)]
struct Interface {
    index: u32,
    name: String,
    /// 显示给用户的名称。
    label: String,
    /// 代理或 VPN 的虚拟网卡。拨号上网、网桥和虚拟机的桥接网卡属于正常的上网方式，不算在内。
    tunnel: bool,
    /// 数值小的优先，同时接了网线和无线时用网线。
    metric: u32,
    /// 拨号上网，没有网关也能使用。
    dialup: bool,
    /// 全部地址，适合主动发出的排在前面。
    ips: Vec<IpAddr>,
    gateways: Vec<IpAddr>,
    dns: Vec<IpAddr>,
}

impl Interface {
    /// 某个地址族可用的出口。
    fn egress(&self, v6: bool) -> Option<Egress> {
        let usable = |ip: &&IpAddr| ip.is_ipv6() == v6 && (!v6 || is_public(**ip));
        let ip = *self.ips.iter().find(usable)?;
        let gateway = self.gateways.iter().any(|g| g.is_ipv6() == v6);
        let routed = !self.tunnel && (gateway || self.dialup);
        let ips = self.ips.iter().filter(|ip| ip.is_ipv6() == v6).copied().collect();
        routed.then(|| Egress { name: self.name.clone(), index: self.index, ip, ips })
    }
}

/// 绕过时的出口，以及物理网络的信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bypass {
    label: String,
    exits: [Exit; 2],
    gateway: Option<Ipv4Addr>,
    dns: Vec<IpAddr>,
}

impl Bypass {
    pub(crate) fn egress(&self, v6: bool) -> Option<&Egress> {
        match &self.exits[usize::from(v6)] {
            Exit::Via(e) => Some(e),
            _ => None,
        }
    }

    /// 物理网络的 IPv4 出口和路由器。
    pub(crate) fn router(&self) -> Option<(&Egress, Ipv4Addr)> {
        self.egress(false).zip(self.gateway)
    }

    /// 物理网络的 DNS 服务器。有些系统只给出全局的设置，因此也加上路由器。
    pub(crate) fn dns(&self) -> impl Iterator<Item = IpAddr> {
        let router = self.gateway.map(IpAddr::V4).filter(|g| !self.dns.contains(g));
        self.dns.iter().copied().chain(router)
    }
}

/// 占用默认路由的隧道网卡。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tunnel {
    label: String,
    ips: Vec<IpAddr>,
    bypass: Bypass,
}

#[derive(Debug, Default)]
pub(crate) struct State {
    tunnel: Option<Tunnel>,
    bypassing: bool,
}

/// 检测到的代理或 VPN。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// 已绕过。为假时流量经过代理。
    pub bypassed: bool,
    /// 实际使用的网卡。
    pub interface: String,
}

/// `used` 为系统路由发往 IPv4 和 IPv6 公网地址时使用的本机地址。
///
/// 没有其他网卡能上网时返回空：这时无从区分代理和正常的上网方式，行为与没有代理时相同。
fn judge(interfaces: &[Interface], used: [Option<IpAddr>; 2]) -> Option<Tunnel> {
    let holder = |v6: bool| {
        let ip = used[usize::from(v6)]?;
        interfaces.iter().find(|i| i.ips.contains(&ip))
    };
    let holders = [holder(false), holder(true)];
    let tunnel = |v6: bool| holders[usize::from(v6)].filter(|i| i.tunnel);
    let first = tunnel(false).or(tunnel(true))?;
    let physical = |v6: bool| {
        tunnel(v6)?;
        let mut list: Vec<_> = interfaces.iter().filter_map(|i| Some((i, i.egress(v6)?))).collect();
        list.sort_by_key(|(i, _)| (i.metric, i.index));
        list.into_iter().next()
    };
    let found = [physical(false), physical(true)];
    let (main, _) = found.iter().flatten().next()?;
    let ips = [tunnel(false), tunnel(true)].into_iter().flatten().flat_map(|i| i.ips.clone()).collect();
    let exit = |v6: bool| match &found[usize::from(v6)] {
        Some((_, e)) => Exit::Via(e.clone()),
        None if tunnel(v6).is_some() => Exit::Blocked,
        None => Exit::System,
    };
    let gateway = found[0].as_ref().and_then(|(i, _)| {
        i.gateways.iter().find_map(|g| if let IpAddr::V4(g) = g { Some(*g) } else { None })
    });
    let dns = main.dns.iter().filter(|ip| !ip.is_loopback() && !is_fake(**ip)).copied().collect();
    let bypass = Bypass { label: main.label.clone(), exits: [exit(false), exit(true)], gateway, dns };
    Some(Tunnel { label: first.label.clone(), ips, bypass })
}

/// 系统路由发往公网时使用的本机地址。对 UDP 套接字调用 `connect` 只查询路由，不发送数据。
pub(crate) fn default_sources() -> [Option<IpAddr>; 2] {
    let source = |bind: &str, to: &str| {
        let s = UdpSocket::bind(bind).ok()?;
        s.connect(to).ok()?;
        Some(s.local_addr().ok()?.ip())
    };
    [source("0.0.0.0:0", "8.8.8.8:53"), source("[::]:0", "[2001:4860:4860::8888]:53")]
}

/// Android 同一时间只允许一个 VPN，本程序运行时没有其他代理。
#[cfg(target_os = "android")]
fn interfaces() -> Vec<Interface> {
    Vec::new()
}

#[cfg(windows)]
fn interfaces() -> Vec<Interface> {
    use ipconfig::{IfType, OperStatus};
    let convert = |a: ipconfig::Adapter| {
        // Wintun 等虚拟网卡没有 MAC 地址，以此区别于同样属于其他类型的移动宽带。
        // TAP 驱动则把自己报告为以太网卡
        let tunnel = a.if_type() == IfType::Unsupported && a.physical_address().is_none()
            || a.description().starts_with("TAP-");
        Interface {
            index: a.ipv6_if_index(),
            name: a.adapter_name().into(),
            label: a.friendly_name().into(),
            tunnel,
            metric: a.ipv4_metric(),
            dialup: a.if_type() == IfType::Ppp && a.ip_addresses().iter().any(is_dialup_address),
            ips: a.ip_addresses().to_vec(),
            gateways: a.gateways().to_vec(),
            dns: a.dns_servers().to_vec(),
        }
    };
    let list = ipconfig::get_adapters().unwrap_or_default();
    let up = |a: &ipconfig::Adapter| {
        a.oper_status() == OperStatus::IfOperStatusUp && a.if_type() != IfType::SoftwareLoopback
    };
    list.into_iter().filter(up).map(convert).collect()
}

/// VPN 也可能使用拨号，它分配的是内网地址。
#[cfg(not(target_os = "android"))]
fn is_dialup_address(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if !ip.is_private() && !ip.is_link_local())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn interfaces() -> Vec<Interface> {
    let convert = |i: netdev::Interface| {
        let tunnel = is_tunnel(&i);
        let gateways = i.gateway.iter().flat_map(|g| {
            g.ipv4.iter().map(|ip| IpAddr::V4(*ip)).chain(g.ipv6.iter().map(|ip| IpAddr::V6(*ip)))
        });
        let mut v6: Vec<_> = i
            .ipv6
            .iter()
            .enumerate()
            .filter_map(|(n, net)| {
                let flags = i.ipv6_addr_flags.get(n).copied().unwrap_or_default();
                // 与系统的选择一致：不用即将失效的地址，优先使用临时地址
                (!flags.tentative && !flags.duplicated)
                    .then(|| ((flags.deprecated, !flags.temporary), IpAddr::V6(net.addr())))
            })
            .collect();
        v6.sort_by_key(|a| a.0);
        let v4 = i.ipv4.iter().map(|net| IpAddr::V4(net.addr()));
        Interface {
            index: i.index,
            label: i.friendly_name.clone().unwrap_or_else(|| i.name.clone()),
            tunnel,
            dialup: i.name.starts_with("ppp") && v4.clone().any(|ip| is_dialup_address(&ip)),
            metric: u32::from(i.if_type != netdev::interface::types::InterfaceType::Ethernet),
            ips: v4.chain(v6.into_iter().map(|a| a.1)).collect(),
            gateways: gateways.collect(),
            dns: i.dns_servers.clone(),
            name: i.name,
        }
    };
    netdev::get_interfaces().into_iter().filter(|i| i.is_up() && !i.is_loopback()).map(convert).collect()
}

#[cfg(target_os = "linux")]
fn is_tunnel(i: &netdev::Interface) -> bool {
    /// WireGuard 等没有链路层地址的网卡。
    const ARPHRD_NONE: &str = "65534";
    let dir = std::path::Path::new("/sys/class/net").join(&i.name);
    let kind = std::fs::read_to_string(dir.join("type")).unwrap_or_default();
    dir.join("tun_flags").exists() || kind.trim() == ARPHRD_NONE
}

#[cfg(target_os = "macos")]
fn is_tunnel(i: &netdev::Interface) -> bool {
    ["utun", "tun", "tap", "ipsec"].iter().any(|p| i.name.starts_with(p))
}

impl Inner {
    /// 流量是否正经过代理。此时看到的公网地址属于代理，不能公布，也不能替他人服务。
    pub(crate) fn proxied(&self) -> bool {
        let s = self.egress.lock().unwrap();
        s.tunnel.is_some() && !s.bypassing
    }

    /// 正在绕过代理时，返回物理网络的信息。
    pub(crate) fn bypass(&self) -> Option<Bypass> {
        let s = self.egress.lock().unwrap();
        s.tunnel.as_ref().filter(|_| s.bypassing).map(|t| t.bypass.clone())
    }

    /// 是否为占用默认路由的隧道网卡的地址。这种地址对他人没有意义。
    pub(crate) fn is_tunnel_address(&self, ip: IpAddr) -> bool {
        self.egress.lock().unwrap().tunnel.as_ref().is_some_and(|t| t.ips.contains(&ip))
    }

    pub(crate) fn proxy(&self) -> Option<Proxy> {
        let s = self.egress.lock().unwrap();
        let t = s.tunnel.as_ref()?;
        let interface = if s.bypassing { &t.bypass.label } else { &t.label }.clone();
        Some(Proxy { bypassed: s.bypassing, interface })
    }

    /// 重新检测，返回出口是否有变化。
    pub(crate) async fn detect_proxy(&self) -> bool {
        // 指定了监听地址时，由用户决定使用哪块网卡
        if !self.transport.mux.socket_addr(0).is_some_and(|a| a.ip().is_unspecified()) {
            return false;
        }
        let task = tokio::task::spawn_blocking(|| (interfaces(), default_sources()));
        let Ok((interfaces, used)) = task.await else { return false };
        let tunnel = judge(&interfaces, used).filter(|t| !t.ips.iter().any(|ip| self.is_virtual(*ip)));
        {
            let mut s = self.egress.lock().unwrap();
            if s.tunnel == tunnel {
                return false;
            }
            match &tunnel {
                Some(t) => tracing::info!("系统的默认路由由代理或 VPN “{}”占用", t.label),
                None => tracing::info!("系统的默认路由不再由代理或 VPN 占用"),
            }
            s.tunnel = tunnel;
        }
        self.set_bypass(true);
        true
    }

    /// 开始绕过代理，或改回由系统路由决定。
    fn set_bypass(&self, on: bool) {
        let bypass = self.egress.lock().unwrap().tunnel.as_ref().map(|t| t.bypass.clone());
        let set = |v6: bool, exit: Exit| self.transport.mux.set_exit(v6, exit);
        let mut bypassing = false;
        if let Some(b) = bypass.filter(|_| on) {
            let [v4, v6] = b.exits;
            match set(false, v4).and_then(|()| set(true, v6)) {
                Ok(()) => {
                    tracing::info!("绕过代理，直接使用网卡“{}”", b.label);
                    bypassing = true;
                }
                Err(e) => tracing::warn!("无法绕过代理：{e}"),
            }
        }
        if !bypassing {
            // 恢复系统路由只关闭套接字，不会失败
            let _ = set(false, Exit::System).and_then(|()| set(true, Exit::System));
        }
        self.egress.lock().unwrap().bypassing = bypassing;
    }

    /// 用于检查连通性的节点。`bypass` 为空时使用系统的解析结果，其中可能有代理给出的假地址。
    async fn probe_targets(&self, bypass: Option<&Bypass>) -> Targets {
        let mut nodes = self.assigned_nodes();
        if self.settings.borrow().use_public_nodes {
            nodes.extend(self.settings.borrow().seed_refs(self.config.builtin_seeds));
            let mut known = self.directory.lock().unwrap().list();
            fastrand::shuffle(&mut known);
            known.sort_by_key(|n| !n.2);
            nodes.extend(known.into_iter().map(|(id, addrs, _)| {
                NodeRef::new(id, addrs.iter().map(ToString::to_string).collect(), String::new())
            }));
        }
        let mut out = Targets::default();
        let mut seen = vec![self.node_id()];
        for n in nodes {
            let Some(id) = n.key().filter(|id| !seen.contains(id) && self.introducer(id).is_none()) else {
                continue;
            };
            let mut addrs = Vec::new();
            let mut named = false;
            for a in &n.addrs {
                named |= a.parse::<SocketAddr>().is_err();
                addrs.extend(match bypass {
                    Some(b) => resolve::real(b, a).await,
                    None => resolve::system(a).await.unwrap_or_default(),
                });
            }
            // 私有地址的节点不经公网出口，与此无关
            addrs.retain(|a| is_public(a.ip()) || bypass.is_none() && is_fake(a.ip()));
            if addrs.is_empty() && !named {
                continue;
            }
            seen.push(id);
            out.any = true;
            out.list.extend(addrs.into_iter().take(PROBE_ADDRS).map(|a| (id, a)));
            if seen.len() > PROBE_NODES {
                break;
            }
        }
        out
    }

    /// 能否经物理网卡（`Some`）或系统路由（`None`）连上任何一个节点。
    async fn reaches(&self, bypass: Option<&Bypass>, targets: &Targets) -> bool {
        let mux = &self.transport.mux;
        let mut tasks = JoinSet::new();
        let mut socks = Vec::new();
        for v6 in [false, true] {
            let egress = match bypass.map(|b| &b.exits[usize::from(v6)]) {
                Some(Exit::Via(e)) => Some(e),
                Some(Exit::Blocked) => continue,
                Some(Exit::System) | None => None,
            };
            if v6 && self.main_socket(true).is_none() {
                continue;
            }
            let Ok(sock) = mux.add_fixed_socket(v6, egress) else { continue };
            socks.push(sock);
            for (id, addr) in targets.list.iter().filter(|t| t.1.is_ipv6() == v6) {
                tasks.spawn(try_udp(self.transport.clone(), Route::Direct { sock, addr: *addr }, *id));
                tasks.spawn(try_tcp(self.transport.clone(), *addr, egress.cloned(), *id));
            }
        }
        let any = async {
            while let Some(r) = tasks.join_next().await {
                if matches!(r, Ok(true)) {
                    return true;
                }
            }
            false
        };
        let ok = tokio::time::timeout(PROBE, any).await.unwrap_or(false);
        tasks.shutdown().await;
        mux.remove_sockets(&socks.into_iter().collect());
        let exit = bypass.map_or("系统路由", |b| &b.label);
        tracing::debug!("经 {exit} 连接 {:?}：{ok}", targets.list);
        ok
    }

    /// 已连接的节点中是否有仍在回应的。
    async fn healthy(&self) -> bool {
        for h in self.helpers().iter().filter(|h| !h.is_member() && h.id != self.node_id()) {
            if h.responds(self).await {
                return true;
            }
        }
        false
    }
}

#[derive(Default)]
struct Targets {
    list: Vec<(PublicKey, SocketAddr)>,
    /// 是否有应当能连上的节点，包括域名无法解析的。
    any: bool,
}

async fn try_udp(transport: Transport, route: Route, id: PublicKey) -> bool {
    let Ok(conn) = transport.connect(&SecretKey::generate(), route, id, ALPN_NODE).await else {
        return false;
    };
    conn.close(0u32.into(), b"done");
    true
}

async fn try_tcp(transport: Transport, addr: SocketAddr, egress: Option<Egress>, id: PublicKey) -> bool {
    tokio::time::sleep(TCP_AFTER).await;
    match connect_stream_on(&transport.mux, addr, egress.as_ref()).await {
        Ok(link) => try_udp(transport, link.route, id).await,
        Err(_) => false,
    }
}

/// 确认能否绕过代理，不能时退回系统路由，并定期重试。
pub(crate) async fn run(inner: Arc<Inner>) {
    let mut env = inner.env.subscribe();
    let mut retry = RETRY_MIN;
    let mut health = HEALTH;
    let mut last: Option<Tunnel> = None;
    loop {
        env.borrow_and_update();
        let (tunnel, bypassing) = {
            let s = inner.egress.lock().unwrap();
            (s.tunnel.clone(), s.bypassing)
        };
        if tunnel != last {
            (last, retry) = (tunnel.clone(), RETRY_MIN);
        }
        let Some(bypass) = tunnel.map(|t| t.bypass) else {
            if env.changed().await.is_err() {
                return;
            }
            continue;
        };
        // 检查期间情况可能已经改变，此时结果作废
        let current = || {
            let s = inner.egress.lock().unwrap();
            s.tunnel == last && s.bypassing == bypassing
        };
        let targets = inner.probe_targets(Some(&bypass)).await;
        let wait = if !targets.any {
            NO_NODES
        } else if inner.reaches(Some(&bypass), &targets).await {
            retry = RETRY_MIN;
            if !bypassing && current() {
                tracing::info!("网卡“{}”已能直接连通", bypass.label);
                inner.set_bypass(true);
                inner.network_changed();
                env.borrow_and_update();
            }
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(health) => {
                        if !inner.healthy().await {
                            health = (health * 2).min(HEALTH_MAX);
                            break;
                        }
                        health = HEALTH;
                    }
                    _ = env.changed() => {
                        health = HEALTH;
                        break;
                    }
                }
            }
            continue;
        } else if !bypassing {
            retry = (retry * 2).min(RETRY_MAX);
            retry
        } else {
            let system = inner.probe_targets(None).await;
            // 两者都连不上时按离线处理，保持绕过
            if inner.reaches(None, &system).await && current() {
                tracing::warn!("网卡“{}”无法直接连通，改经代理", bypass.label);
                inner.set_bypass(false);
                inner.network_changed();
                env.borrow_and_update();
            }
            RETRY_MIN
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = env.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn interface(index: u32, ips: &[&str], gateways: &[&str], tunnel: bool) -> Interface {
        let list = |l: &[&str]| l.iter().map(|s| ip(s)).collect();
        let name = format!("if{index}");
        Interface {
            index,
            label: name.clone(),
            name,
            tunnel,
            metric: 2,
            ips: list(ips),
            gateways: list(gateways),
            ..Default::default()
        }
    }

    #[test]
    fn finds_the_physical_exit() {
        let wifi = interface(3, &["192.168.1.2", "fe80::1"], &["192.168.1.1"], false);
        let mut wired = interface(5, &["192.168.2.2"], &["192.168.2.1"], false);
        wired.metric = 1;
        // 虚拟机的网卡没有网关
        let vm = interface(1, &["172.20.0.1"], &[], false);
        let tun = interface(9, &["198.18.0.1", "fdfe::1"], &["198.18.0.2"], true);
        let all = [vm.clone(), wifi.clone(), tun.clone()];

        assert_eq!(judge(&all, [Some(ip("192.168.1.2")), None]), None);
        assert_eq!(judge(&all, [None, None]), None);

        let t = judge(&all, [Some(ip("198.18.0.1")), Some(ip("fdfe::1"))]).unwrap();
        let b = t.bypass;
        assert_eq!((b.label.as_str(), b.gateway), ("if3", Some("192.168.1.1".parse().unwrap())));
        assert_eq!(b.egress(false).unwrap().ip, ip("192.168.1.2"));
        // 物理网络没有 IPv6，而代理有：不经代理发送
        assert_eq!(b.exits[1], Exit::Blocked);
        // 代理只接管 IPv4
        let t = judge(&all, [Some(ip("198.18.0.1")), None]).unwrap();
        assert_eq!(t.bypass.exits[1], Exit::System);

        let t = judge(&[wifi.clone(), wired, tun.clone()], [Some(ip("198.18.0.1")), None]).unwrap();
        assert_eq!(t.bypass.label, "if5");

        // 没有其他出口
        assert_eq!(judge(&[vm, tun.clone()], [Some(ip("198.18.0.1")), None]), None);
        // 只用隧道获得 IPv6，不是代理
        assert_eq!(judge(&[wifi, tun], [Some(ip("192.168.1.2")), Some(ip("fdfe::1"))]), None);
    }
}
