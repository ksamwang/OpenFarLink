//! 向路由器申请端口映射（UPnP-IGD、NAT-PMP、PCP），使外部可以直接连入。

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};

use igd_next::{PortMappingProtocol, SearchOptions, aio::tokio::search_gateway};
use ofl_nat::is_public;
use ofl_transport::Egress;

use crate::Inner;

const RETRY: Duration = Duration::from_secs(600);
/// 自行申请的映射的有效期（秒），到三分之一时续约。
const LEASE: u32 = 3600;
const UPNP_SEARCH: Duration = Duration::from_secs(4);
/// 路由器的 NAT-PMP 端口。
const PMP_PORT: u16 = 5351;

pub async fn run(inner: Arc<Inner>) {
    let Some(port) = inner.transport.mux.socket_addr(0).and_then(|a| NonZeroU16::new(a.port())) else {
        return;
    };
    let mut settings = inner.settings.subscribe();
    let mut env = inner.env.subscribe();
    loop {
        env.borrow_and_update();
        let enabled = settings.borrow_and_update().port_mapping;
        // 网卡上就有公网 IPv4 地址时不需要映射
        let public = inner.interface_ips().iter().any(|ip| ip.is_ipv4() && is_public(*ip));
        // 经代理上网时，默认网关是代理的虚拟网卡
        if !enabled || public || inner.proxied() {
            set(&inner, None);
            tokio::select! {
                _ = settings.changed() => {}
                _ = env.changed() => {}
            }
            continue;
        }
        // `portmapper` 只认系统的默认网关，绕过代理时自行向物理网络的路由器申请
        if let Some((egress, router)) = inner.bypass().as_ref().and_then(|b| b.router()) {
            let mapping = Mapping::request(egress, router, port.get()).await;
            set(&inner, mapping.as_ref().map(|m| m.external));
            let wait = if mapping.is_some() { Duration::from_secs(LEASE.into()) / 3 } else { RETRY };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = env.changed() => tokio::time::sleep(Duration::from_secs(1)).await,
                _ = settings.changed() => {
                    let off = !settings.borrow().port_mapping;
                    if let Some(m) = mapping.filter(|_| off) {
                        m.release(egress, router).await;
                    }
                }
            }
            continue;
        }
        // 客户端在后台按租期续约，丢弃后停止
        let client = portmapper::Client::new(portmapper::Config::default());
        // 先得知路由器支持哪种协议，否则只会尝试 UPnP
        let _ = client.probe().await;
        client.update_local_port(port);
        client.procure_mapping();
        let mut external = client.watch_external_address();
        loop {
            let mapped = external.borrow_and_update().map(SocketAddr::V4);
            set(&inner, mapped);
            tokio::select! {
                r = external.changed() => if r.is_err() { break },
                // 路由器可能刚重启，或用户刚开启该功能
                _ = tokio::time::sleep(RETRY), if mapped.is_none() => break,
                _ = env.changed() => {
                    // 可能换了路由器
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
                _ = settings.changed() => {
                    if !settings.borrow_and_update().port_mapping {
                        client.deactivate();
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        break;
                    }
                }
            }
        }
    }
}

/// 自行申请的端口映射。
struct Mapping {
    external: SocketAddr,
    local: SocketAddr,
    /// 经 UPnP 申请，否则经 NAT-PMP。
    upnp: bool,
}

impl Mapping {
    async fn request(egress: &Egress, router: Ipv4Addr, port: u16) -> Option<Self> {
        let local = SocketAddr::new(egress.ip, port);
        if let Some(external) = pmp_map(egress, router, port, LEASE).await {
            return Some(Self { external, local, upnp: false });
        }
        let external = upnp_map(local).await?;
        Some(Self { external, local, upnp: true })
    }

    async fn release(&self, egress: &Egress, router: Ipv4Addr) {
        if !self.upnp {
            pmp_map(egress, router, self.local.port(), 0).await;
        } else if let Ok(gateway) = search_gateway(search_options(self.local.ip())).await {
            let _ = gateway.remove_port(PortMappingProtocol::UDP, self.external.port()).await;
        }
    }
}

/// 用 NAT-PMP（RFC 6886）映射 UDP 端口。`lease` 为 0 时删除。
async fn pmp_map(egress: &Egress, router: Ipv4Addr, port: u16, lease: u32) -> Option<SocketAddr> {
    let sock = egress.udp().ok()?;
    sock.connect((router, PMP_PORT)).await.ok()?;
    let address = pmp_ask(&sock, &[0, 0]).await?;
    let ip = Ipv4Addr::from(*address.get(8..)?.first_chunk()?);
    let mut request = vec![0, 1, 0, 0];
    request.extend(port.to_be_bytes());
    // 希望外部使用相同的端口
    request.extend(if lease == 0 { 0 } else { port }.to_be_bytes());
    request.extend(lease.to_be_bytes());
    let answer = pmp_ask(&sock, &request).await?;
    let external = u16::from_be_bytes(*answer.get(10..)?.first_chunk()?);
    (external != 0 && !ip.is_unspecified()).then(|| SocketAddr::new(ip.into(), external))
}

/// 发送请求并等待成功的答复。
async fn pmp_ask(sock: &tokio::net::UdpSocket, request: &[u8]) -> Option<Vec<u8>> {
    let mut buf = [0; 64];
    for wait in [250, 500, 1000] {
        sock.send(request).await.ok()?;
        let answer = tokio::time::timeout(Duration::from_millis(wait), sock.recv(&mut buf)).await;
        match answer {
            // 答复的操作码加 128，随后两个字节为 0 表示成功
            Ok(Ok(n)) if n >= 12 && buf[0] == 0 && buf[1] == request[1] + 128 => {
                return (buf[2..4] == [0, 0]).then(|| buf[..n].to_vec());
            }
            Ok(Ok(_)) | Err(_) => {}
            // 路由器没有开启该功能
            Ok(Err(_)) => return None,
        }
    }
    None
}

fn search_options(local: IpAddr) -> SearchOptions {
    let mut options = SearchOptions::default();
    options.bind_addr = SocketAddr::new(local, 0);
    options.timeout = Some(UPNP_SEARCH);
    options.single_search_timeout = Some(UPNP_SEARCH);
    options
}

async fn upnp_map(local: SocketAddr) -> Option<SocketAddr> {
    const NAME: &str = "OpenFarLink";
    const UDP: PortMappingProtocol = PortMappingProtocol::UDP;
    let gateway = search_gateway(search_options(local.ip())).await.ok()?;
    let ip = gateway.get_external_ip().await.ok()?;
    let port = match gateway.add_port(UDP, local.port(), local, LEASE, NAME).await {
        Ok(()) => local.port(),
        // 端口可能已被其他设备占用
        Err(_) => gateway.add_any_port(UDP, local, LEASE, NAME).await.ok()?,
    };
    Some(SocketAddr::new(ip, port))
}

fn set(inner: &Inner, mapped: Option<SocketAddr>) {
    let changed = inner.mapped.send_if_modified(|m| std::mem::replace(m, mapped) != mapped);
    if !changed {
        return;
    }
    match mapped {
        Some(a) => {
            tracing::info!("路由器已映射端口 {}", a.port());
            // 尚未直连的设备可能因此能够直连
            let peers: Vec<_> = inner.peers.lock().unwrap().values().cloned().collect();
            peers.iter().for_each(|p| p.on_reachable());
        }
        None => tracing::info!("路由器上的端口映射已失效"),
    }
}
