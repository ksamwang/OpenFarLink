//! 节点：组合传输、打洞、协助、成员管理等模块，维持与同网络设备的连接。

pub mod acl;
mod announce;
mod broadcast;
mod coordinate;
mod dht;
mod egress;
mod environment;
mod helper;
mod homes;
mod introduce;
mod join;
mod lan;
pub mod network;
pub mod pair;
mod peer;
mod portmap;
mod punch;
mod resolve;
mod session;
pub mod settings;
pub mod store;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use noq::Connection;
use ofl_assist::Assist;
use ofl_discovery::Directory;
use ofl_identity::{
    NodeRef, PublicKey, SecretKey, SignedRecord, Subnet, View, random,
    record::{Policy, RelayMode},
    state::ipv6_prefix,
};
use ofl_proto::{
    ALPN_DHT, ALPN_NODE, ALPN_PEER,
    probe::{self, SessionId},
};
use ofl_transport::{ProbeIn, SockId, SourceLimit, SourcePermit, Transport, alpn, peer_key};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::{AbortHandle, JoinSet},
};

pub use crate::announce::{Class as ReachClass, Reach};
pub use crate::dht::DhtStatus;
pub use crate::egress::Proxy;
use crate::{
    coordinate::Reply,
    helper::Helper,
    join::Join,
    network::{Issued, now_unix},
    peer::Peer,
};
pub use crate::{
    join::JoinState,
    network::{InviteOptions, JoinRequest, Networks},
    peer::{PeerStatus, Reason},
    settings::Settings,
    store::Store,
};
pub use ofl_assist::Region;

/// 来源地址未经验证的连接，同时等待握手和验证身份的上限。来源可以伪造，因此名额单独计算，
/// 用完后先要求对方证明能收到回包（QUIC Retry），不影响真实的设备。
const MAX_UNVALIDATED: usize = 32;
/// 来源地址已验证的连接，同时等待握手和验证身份的上限，以及其中来自同一来源的上限。
const MAX_UNVERIFIED: usize = 256;
const MAX_UNVERIFIED_PER_SOURCE: usize = 16;
/// 同时服务的节点协议连接上限。
const MAX_NODE_CONNS: usize = 1024;
/// 同时处理的 DHT 连接。每条连接只用于少量请求，很快关闭。
const MAX_DHT_CONNS: usize = 512;
const MAX_DHT_PER_SOURCE: usize = 32;
/// 转发失败后，隔多久再使用该转发者。
const RELAY_RETRY: Duration = Duration::from_secs(60);
const CACHE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Config {
    pub device: SecretKey,
    /// 作为节点提供服务时使用的身份，与设备密钥互不关联。
    pub node: SecretKey,
    /// 监听的 IPv4 地址。端口为 0 时随机选择。
    pub listen: SocketAddr,
    /// 同时监听相同端口的 IPv6。系统不支持时自动跳过。
    pub ipv6: bool,
    /// 保存状态的位置。`None` 表示不保存。
    pub store: Option<Store>,
    pub settings: Settings,
    /// 直连可用时，仍保留一条转发路径备用，直连中断时可更快恢复。
    pub standby_relay: bool,
    /// 允许检查私有地址的可达性。仅用于测试。
    pub allow_private: bool,
    /// 稳定运行这么久之后，才向他人公开自己是公共节点。
    pub publish_after: Duration,
    /// 网络环境变化后，等待这么久再检查可达性。
    pub settle: Duration,
    /// 使用程序预置的种子节点。测试中关闭，以免连接真实节点。
    pub builtin_seeds: bool,
    /// 设置后，只为两端都在此范围内的陌生人转发（设计文档 6.9）。
    pub relay_region: Option<Arc<ofl_assist::Region>>,
}

impl Config {
    pub fn new(device: SecretKey, node: SecretKey) -> Self {
        Self {
            device,
            node,
            listen: SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            ipv6: true,
            store: None,
            settings: Settings::default(),
            standby_relay: true,
            allow_private: false,
            publish_after: Duration::from_secs(3600),
            settle: Duration::from_secs(5),
            builtin_seeds: true,
            relay_region: None,
        }
    }
}

/// 其他设备发来的 IP 包。源地址已确认属于该设备，目标地址为本机。
#[derive(Debug)]
pub struct Incoming {
    pub network: PublicKey,
    pub from: PublicKey,
    pub packet: Bytes,
}

/// 协助节点的状况。
#[derive(Debug, Clone, PartialEq)]
pub struct HelperStatus {
    pub id: PublicKey,
    pub member: bool,
    pub connected: bool,
    pub relay: bool,
    pub addrs: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Cache {
    /// 各设备最近一次直连成功的地址。
    addresses: HashMap<String, SocketAddr>,
    /// 已知的公共节点。
    nodes: Vec<Vec<u8>>,
    usage_period: u64,
    usage_bytes: u64,
    #[serde(default)]
    usage_relay: u64,
}

type Offers = HashMap<SessionId, (PublicKey, mpsc::Sender<Reply>)>;

pub(crate) struct Inner {
    config: Config,
    device: SecretKey,
    transport: Transport,
    /// 主套接字：编号和是否为 IPv6。
    mains: Vec<(SockId, bool)>,
    networks: Networks,
    settings: watch::Sender<Settings>,
    store: Option<Store>,
    assist: Arc<Assist>,
    directory: Arc<Mutex<Directory>>,
    directory_changed: Notify,
    peers: Mutex<HashMap<PublicKey, Arc<Peer>>>,
    helpers: Mutex<HashMap<PublicKey, Arc<Helper>>>,
    helpers_changed: watch::Sender<u64>,
    node_errors: Mutex<HashMap<PublicKey, String>>,
    /// 临时连接的节点及其保留期限。
    guests: Mutex<HashMap<PublicKey, (NodeRef, Instant)>>,
    joins: Mutex<Vec<Join>>,
    joins_changed: Notify,
    /// 打洞会话收到的探测包。
    sessions: Mutex<HashMap<SessionId, mpsc::Sender<ProbeIn>>>,
    /// 地址查询的回复，以事务 ID 区分。
    observations: Mutex<HashMap<u64, mpsc::Sender<ProbeIn>>>,
    offers: Mutex<Offers>,
    seen: Mutex<HashMap<SessionId, Instant>>,
    relay_failures: Mutex<HashMap<PublicKey, Instant>>,
    addresses: Mutex<HashMap<PublicKey, SocketAddr>>,
    /// 路由器上的端口映射。
    mapped: watch::Sender<Option<SocketAddr>>,
    /// 暂停为陌生人服务的原因。
    paused: Mutex<Option<String>>,
    /// 本机能否从公网到达，决定是否作为公共节点。`None` 表示尚未检查。
    reachable: watch::Sender<Option<bool>>,
    /// 可达性检查的详细结果（设计文档 6.12）。
    reach: Mutex<announce::Reach>,
    /// 最近替他人回连的时间，用于限制次数。
    callbacks: Mutex<std::collections::VecDeque<Instant>>,
    /// 最近应介绍向他人发放行包的时间，用于限制次数。
    knocks: Mutex<std::collections::VecDeque<Instant>>,
    /// 进行中或刚结束的配对（设计文档 5.4）。
    pairing: Mutex<Option<pair::Pairing>>,
    pairing_changed: Notify,
    /// 从对方的转发方案中得知的介绍人（设计文档 6.12）。
    introducers: Mutex<HashMap<PublicKey, NodeRef>>,
    /// 占用默认路由的代理，以及是否正在绕过它。
    egress: Mutex<egress::State>,
    /// 网络环境每次变化时加一。
    env: watch::Sender<u64>,
    /// 同时只运行一个端口碰撞，避免触发路由器限制。
    collision: Arc<Semaphore>,
    /// 因其他碰撞正在进行而被跳过的设备，名额空出后重试。
    postponed: Mutex<HashSet<PublicKey>>,
    firewall: acl::Firewall,
    broadcasts: broadcast::Limiter,
    /// 修改设置时持有，使读取、修改和保存成为一个整体。
    settings_write: Mutex<()>,
    local_password: String,
    dht: dht::State,
    packets: mpsc::Sender<Incoming>,
    tasks: Mutex<JoinSet<()>>,
}

impl Inner {
    /// 启动随节点一同结束的任务。
    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) -> AbortHandle {
        let mut tasks = self.tasks.lock().unwrap();
        while tasks.try_join_next().is_some() {}
        tasks.spawn(f)
    }

    /// 启动任务并取得结果。
    fn spawn_task<T: Send + 'static>(
        &self,
        f: impl Future<Output = T> + Send + 'static,
    ) -> tokio::sync::oneshot::Receiver<T> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.spawn(async move {
            let _ = tx.send(f.await);
        });
        rx
    }

    fn node_id(&self) -> PublicKey {
        self.config.node.public()
    }

    fn main_socket(&self, v6: bool) -> Option<SockId> {
        self.mains.iter().find(|m| m.1 == v6).map(|m| m.0)
    }

    fn is_main(&self, sock: SockId) -> bool {
        self.mains.iter().any(|m| m.0 == sock)
    }

    fn peer(&self, id: PublicKey) -> Arc<Peer> {
        let me = self.networks.me();
        self.peers.lock().unwrap().entry(id).or_insert_with(|| Peer::new(id, me)).clone()
    }

    fn existing_peer(&self, id: &PublicKey) -> Option<Arc<Peer>> {
        self.peers.lock().unwrap().get(id).cloned()
    }

    fn helpers(&self) -> Vec<Arc<Helper>> {
        self.helpers.lock().unwrap().values().cloned().collect()
    }

    fn helper(&self, id: &PublicKey) -> Option<Arc<Helper>> {
        self.helpers.lock().unwrap().get(id).cloned()
    }

    fn add_helper(&self, helper: Arc<Helper>) {
        let kind = if helper.is_member() { "设备" } else { "节点" };
        tracing::info!("{kind} {:?} 可为本机协调，转发：{}", helper.id, helper.relay);
        self.node_errors.lock().unwrap().remove(&helper.id);
        self.helpers.lock().unwrap().insert(helper.id, helper);
        self.helpers_changed.send_modify(|n| *n += 1);
    }

    fn remove_helper(&self, helper: &Arc<Helper>) {
        let mut helpers = self.helpers.lock().unwrap();
        if helpers.get(&helper.id).is_some_and(|h| Arc::ptr_eq(h, helper)) {
            helpers.remove(&helper.id);
            drop(helpers);
            self.helpers_changed.send_modify(|n| *n += 1);
        }
    }

    fn refresh_helpers(&self) {
        self.helpers().iter().for_each(|h| h.refresh());
    }

    fn relay_mode(&self, peer: &PublicKey) -> RelayMode {
        self.networks.relay_mode(peer).stricter(self.settings.borrow().relay_mode.into())
    }

    fn relay_failed(&self, id: &PublicKey) -> bool {
        self.relay_failures.lock().unwrap().get(id).is_some_and(|t| t.elapsed() < RELAY_RETRY)
    }

    fn mark_relay_failed(&self, id: PublicKey) {
        self.relay_failures.lock().unwrap().insert(id, Instant::now());
    }

    fn cached_address(&self, id: &PublicKey) -> Option<SocketAddr> {
        self.addresses.lock().unwrap().get(id).copied()
    }

    fn cache_address(&self, id: PublicKey, addr: SocketAddr) {
        self.addresses.lock().unwrap().insert(id, addr);
    }

    /// 保存他人传来的记录，并转告其他已连接的成员。
    fn ingest(&self, network: &PublicKey, records: &[SignedRecord], from: Option<PublicKey>) {
        let added = self.networks.ingest(network, records);
        self.broadcast(network, &added, from);
    }

    fn broadcast(&self, network: &PublicKey, records: &[SignedRecord], except: Option<PublicKey>) {
        if records.is_empty() {
            return;
        }
        let peers: Vec<_> = self.peers.lock().unwrap().values().cloned().collect();
        for p in peers.iter().filter(|p| Some(p.id) != except) {
            if let Some(link) = p.live_link() {
                link.push(network, records);
            }
        }
    }

    /// 源地址必须属于对方，目标地址必须是本机，防止伪造和网络间串扰（设计文档 7.2）。
    /// 已批准的网段视同发布者的地址。最后按访问规则检查（设计文档 8.4）。
    fn accepts(&self, network: &PublicKey, from: &PublicKey, packet: &[u8]) -> bool {
        let Some(p) = acl::Packet::parse(packet) else { return false };
        let Some((view, routes)) = self.networks.with(network, |n| (n.view.clone(), n.routes.clone())) else {
            return false;
        };
        let me = self.networks.me();
        let routing = self.settings.borrow().subnet_routing;
        let src_ok = owner(&view, &routes, p.src) == Some(*from);
        if broadcast::is_group(&view, p.dst) {
            return src_ok
                && routes.get(&p.src) == Some(from)
                && broadcast::eligible(&view, &p)
                && self.firewall.inbound(network, &view, from, &me, &p);
        }
        let dst_ok = match routes.get(&p.dst) {
            Some(d) => *d == me,
            None => routing && owner(&view, &routes, p.dst) == Some(me),
        };
        src_ok && dst_ok && self.firewall.inbound(network, &view, from, &me, &p)
    }

    /// 是否为某个虚拟网络中的地址。
    fn is_virtual(&self, ip: IpAddr) -> bool {
        self.networks
            .each(|id, n| match ip {
                IpAddr::V4(ip) => n.view.genesis.as_ref().is_some_and(|g| {
                    let mask = u32::MAX.checked_shl(32 - g.prefix.min(32)).unwrap_or(0);
                    u32::from(ip) & mask == g.ipv4 & mask
                }),
                IpAddr::V6(ip) => ip.octets()[..8] == ipv6_prefix(id).octets()[..8],
            })
            .contains(&true)
    }

    fn configure_assist(&self) {
        let region = self.config.relay_region.clone();
        let mut config =
            self.settings.borrow().assist(&self.local_password, self.config.allow_private, region);
        config.strangers &= self.paused.lock().unwrap().is_none();
        self.assist.configure(|c| *c = config);
    }

    fn save_cache(&self) {
        let Some(store) = &self.store else { return };
        let usage = self.assist.usage();
        let addresses = self.addresses.lock().unwrap();
        let cache = Cache {
            addresses: addresses.iter().map(|(id, a)| (id.to_string(), *a)).collect(),
            nodes: self.directory.lock().unwrap().export(),
            usage_period: usage.period,
            usage_bytes: usage.bytes,
            usage_relay: usage.relay,
        };
        drop(addresses);
        if let Err(e) = store.write("cache.json", &cache) {
            tracing::warn!("{e:#}");
        }
    }
}

pub struct Node {
    inner: Arc<Inner>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.inner.tasks.lock().unwrap().abort_all();
        self.inner.networks.save();
    }
}

impl Node {
    /// 启动节点。返回的接收端给出其他设备发来的 IP 包。
    pub async fn start(config: Config) -> anyhow::Result<(Self, mpsc::Receiver<Incoming>)> {
        let accept: [(&[u8], &SecretKey); 3] =
            [(ALPN_PEER, &config.device), (ALPN_NODE, &config.node), (ALPN_DHT, &config.node)];
        let (transport, probes) = Transport::bind(&[config.listen], &accept)?;
        let mux = &transport.mux;
        let port = mux.socket_addr(0).context("读取监听端口失败")?.port();
        let mut mains = vec![(0, false)];
        if config.ipv6 {
            match mux.add_socket(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)) {
                Ok(id) => mains.push((id, true)),
                Err(e) => tracing::info!("未启用 IPv6：{e}"),
            }
        }
        // 第二个端口供其他设备判断 NAT 行为。优先使用相邻端口，便于配置防火墙
        let mut addr = config.listen;
        addr.set_port(port.wrapping_add(1));
        let observe = mux.add_socket(addr).or_else(|_| {
            addr.set_port(0);
            mux.add_socket(addr)
        });
        let observe_port = match observe {
            Ok(id) => mux.socket_addr(id).map_or(0, |a| a.port()),
            Err(_) => 0,
        };
        let tcp = tcp_listeners(&config, port).await;

        let store = config.store.clone();
        let saved = store.as_ref().map_or(Ok(Vec::new()), Store::networks)?;
        let cache: Cache = match &store {
            Some(s) => s.read("cache.json").unwrap_or_default(),
            None => Cache::default(),
        };
        let joins = match &store {
            Some(s) => s.read("joins.json").unwrap_or_default(),
            None => Vec::new(),
        };
        let mut directory = Directory::default();
        for n in &cache.nodes {
            directory.offer(n, config.node.public(), now_unix());
        }
        let directory = Arc::new(Mutex::new(directory));
        let local_password: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
        let assist_config =
            config.settings.assist(&local_password, config.allow_private, config.relay_region.clone());
        let usage = ofl_assist::Usage {
            period: cache.usage_period,
            bytes: cache.usage_bytes,
            relay: cache.usage_relay,
        };
        let assist = Assist::new(
            config.node.public(),
            transport.clone(),
            directory.clone(),
            observe_port,
            assist_config,
            usage,
        );
        tracing::info!(
            "设备 {:?} 已启动，节点 ID {}，UDP 端口 {port} 和 {observe_port}",
            config.device.public(),
            config.node.public()
        );

        let (packets, packets_rx) = mpsc::channel(4096);
        let addresses = cache.addresses.iter().filter_map(|(id, a)| Some((id.parse().ok()?, *a))).collect();
        let inner = Arc::new(Inner {
            networks: Networks::new(config.device.clone(), store.clone(), saved),
            device: config.device.clone(),
            settings: watch::Sender::new(config.settings.clone()),
            config,
            transport,
            mains,
            store,
            assist,
            directory,
            directory_changed: Notify::new(),
            peers: Mutex::default(),
            helpers: Mutex::default(),
            helpers_changed: watch::Sender::new(0),
            node_errors: Mutex::default(),
            guests: Mutex::default(),
            joins: Mutex::default(),
            joins_changed: Notify::new(),
            sessions: Mutex::default(),
            observations: Mutex::default(),
            offers: Mutex::default(),
            seen: Mutex::default(),
            relay_failures: Mutex::default(),
            addresses: Mutex::new(addresses),
            mapped: watch::Sender::new(None),
            paused: Mutex::default(),
            reachable: watch::Sender::new(None),
            reach: Mutex::default(),
            callbacks: Mutex::default(),
            knocks: Mutex::default(),
            introducers: Mutex::default(),
            pairing: Mutex::default(),
            pairing_changed: Notify::new(),
            egress: Mutex::default(),
            env: watch::Sender::new(0),
            collision: Arc::new(Semaphore::new(1)),
            postponed: Mutex::default(),
            firewall: acl::Firewall::default(),
            broadcasts: broadcast::Limiter::default(),
            settings_write: Mutex::default(),
            local_password,
            dht: dht::State::new(),
            packets,
            tasks: Mutex::default(),
        });
        inner.restore_joins(joins);
        // 先确定出口再开始联系他人
        inner.detect_proxy().await;
        inner.spawn(egress::run(inner.clone()));
        inner.spawn(dispatch_probes(inner.clone(), probes));
        inner.spawn(accept_loop(inner.clone()));
        for listener in tcp {
            inner.spawn(accept_tcp(inner.clone(), listener));
        }
        inner.spawn(homes::supervise(inner.clone()));
        inner.spawn(join::run(inner.clone()));
        inner.spawn(pair::run(inner.clone()));
        inner.spawn(announce::run(inner.clone()));
        inner.spawn(environment::run(inner.clone()));
        // 只监听回环地址时，外部无法连入
        if inner.transport.mux.socket_addr(0).is_some_and(|a| !a.ip().is_loopback()) {
            inner.spawn(portmap::run(inner.clone()));
            inner.spawn(lan::run(inner.clone()));
        }
        inner.spawn(announce::resolve_seeds(inner.clone()));
        inner.spawn(govern(inner.clone()));
        inner.spawn(publish_presence(inner.clone()));
        inner.spawn(dht::participate(inner.clone()));
        inner.spawn(dht::publish(inner.clone()));
        inner.spawn(persist(inner.clone()));
        Ok((Self { inner }, packets_rx))
    }

    pub fn id(&self) -> PublicKey {
        self.inner.networks.me()
    }

    pub fn node_id(&self) -> PublicKey {
        self.inner.node_id()
    }

    /// 参与 DHT 时的路由表大小和保存的记录数。
    pub fn dht_status(&self) -> Option<DhtStatus> {
        self.inner.dht_status()
    }

    /// 在 DHT 中查找某成员发布的驻留节点。
    pub async fn dht_homes(&self, peer: &PublicKey) -> Vec<NodeRef> {
        self.inner.dht_homes(peer).await
    }

    pub fn port(&self) -> u16 {
        self.inner.transport.mux.socket_addr(0).map_or(0, |a| a.port())
    }

    pub fn transport(&self) -> &Transport {
        &self.inner.transport
    }

    pub fn networks(&self) -> &Networks {
        &self.inner.networks
    }

    pub fn settings(&self) -> Settings {
        self.inner.settings.borrow().clone()
    }

    /// 经 QUIC 流连接某成员虚拟地址上的 TCP 端口（端口转发）。
    pub async fn open_tcp(
        &self,
        network: &PublicKey,
        device: &PublicKey,
        port: u16,
    ) -> anyhow::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> {
        let link =
            self.inner.existing_peer(device).and_then(|p| p.live_link()).ok_or_else(|| anyhow!("未连接"))?;
        let (send, recv) = link.open_forward(network, port).await?;
        Ok(tokio::io::join(recv, send))
    }

    /// 设置变化时得到通知。
    pub fn watch_settings(&self) -> watch::Receiver<Settings> {
        self.inner.settings.subscribe()
    }

    pub fn assist_stats(&self) -> ofl_assist::Stats {
        self.inner.assist.stats()
    }

    /// 检测到的代理或 VPN。没有时为空。
    pub fn proxy(&self) -> Option<Proxy> {
        self.inner.proxy()
    }

    /// 本机能否从公网到达。`None` 表示尚未确定。
    pub fn reachable(&self) -> Option<bool> {
        *self.inner.reachable.borrow()
    }

    /// 可达性检查的详细结果。
    pub fn reach(&self) -> Reach {
        *self.inner.reach.lock().unwrap()
    }

    /// 修改并保存设置，立即生效。
    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) -> anyhow::Result<()> {
        self.try_update_settings(|s| {
            change(s);
            Ok(())
        })
    }

    /// 同上。`change` 返回错误时设置不变。读取、修改和保存期间不会有其他修改插入，
    /// 因此新值应以传入的设置为基础，不要另行读取。
    pub fn try_update_settings(
        &self,
        change: impl FnOnce(&mut Settings) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let _writing = self.inner.settings_write.lock().unwrap();
        let mut settings = self.settings();
        change(&mut settings)?;
        settings.validate()?;
        if let Some(store) = &self.inner.store {
            store.write("settings.json", &settings)?;
        }
        self.inner.settings.send_replace(settings);
        self.inner.configure_assist();
        self.inner.refresh_helpers();
        Ok(())
    }

    /// 使用流量计费网络或电池时，暂停为陌生人服务。`None` 表示恢复。
    pub fn pause_public_assist(&self, reason: Option<String>) {
        if *self.inner.paused.lock().unwrap() == reason {
            return;
        }
        match &reason {
            Some(r) => tracing::info!("暂停为陌生人协调：{r}"),
            None => tracing::info!("恢复为陌生人协调"),
        }
        *self.inner.paused.lock().unwrap() = reason;
        self.inner.configure_assist();
    }

    pub fn assist_paused(&self) -> Option<String> {
        self.inner.paused.lock().unwrap().clone()
    }

    /// 本机的公网地址，仅供显示。
    pub fn public_addresses(&self) -> Vec<SocketAddr> {
        self.inner.public_addresses()
    }

    /// 已知的公共节点数量，以及其中亲自确认过的数量。
    pub fn known_nodes(&self) -> (usize, usize) {
        let list = self.inner.directory.lock().unwrap().list();
        (list.len(), list.iter().filter(|n| n.2).count())
    }

    /// 按目标地址把 IP 包发给对应的设备，包括发布了该网段的设备。未连接时返回错误，包被丢弃。
    pub fn send(&self, network: &PublicKey, packet: &[u8]) -> anyhow::Result<()> {
        let (_, to) = ofl_net::addresses(packet).context("不是 IP 包")?;
        let (view, routes) =
            self.inner.networks.with(network, |n| (n.view.clone(), n.routes.clone())).context("未知网络")?;
        if broadcast::is_group(&view, to) {
            return self.send_group(network, &view, &routes, packet);
        }
        let device = owner(&view, &routes, to).ok_or_else(|| anyhow!("没有设备使用 {to}"))?;
        if view.policy.default_deny
            && let Some(p) = acl::Packet::parse(packet)
        {
            self.inner.firewall.outbound(network, &p);
        }
        let peer = self.inner.existing_peer(&device).and_then(|p| p.live_link());
        peer.ok_or_else(|| anyhow!("未连接"))?.send_packet(network, packet)
    }

    /// 复制给同一网络中所有已连接的成员。不符合策略的报文直接丢弃。
    fn send_group(
        &self,
        network: &PublicKey,
        view: &View,
        routes: &HashMap<IpAddr, PublicKey>,
        packet: &[u8],
    ) -> anyhow::Result<()> {
        let Some(p) = acl::Packet::parse(packet) else { return Ok(()) };
        let me = self.inner.networks.me();
        // 只转发本机自己发出的
        if !broadcast::eligible(view, &p) || routes.get(&p.src) != Some(&me) || !self.inner.broadcasts.allow()
        {
            return Ok(());
        }
        for m in view.members.values().filter(|m| m.device != me) {
            if let Some(link) = self.inner.existing_peer(&m.device).and_then(|p| p.live_link()) {
                let _ = link.send_packet(network, packet);
            }
        }
        Ok(())
    }

    pub fn peer_status(&self, id: &PublicKey) -> Option<PeerStatus> {
        self.inner.existing_peer(id).map(|p| p.status())
    }

    pub fn status(&self) -> Vec<PeerStatus> {
        self.inner.peers.lock().unwrap().values().map(|p| p.status()).collect()
    }

    pub fn helper_status(&self) -> Vec<HelperStatus> {
        let me = self.node_id();
        let mut out: Vec<_> = self
            .inner
            .helpers()
            .iter()
            .filter(|h| h.id != me)
            .map(|h| HelperStatus {
                id: h.id,
                member: h.is_member(),
                connected: true,
                relay: h.relay,
                addrs: h.node.as_ref().map(|n| n.addrs.clone()).unwrap_or_default(),
                error: None,
            })
            .collect();
        for (id, e) in self.inner.node_errors.lock().unwrap().iter() {
            if !out.iter().any(|h| h.id == *id) {
                let error = Some(e.clone());
                let (member, connected, relay) = (false, false, false);
                out.push(HelperStatus { id: *id, member, connected, relay, addrs: vec![], error });
            }
        }
        out.sort_by_key(|h| (h.member, h.id));
        out
    }

    pub fn joins(&self) -> Vec<(PublicKey, String, JoinState)> {
        let joins = self.inner.joins.lock().unwrap();
        joins.iter().map(|j| (j.link.network, j.link.name.clone(), j.state.clone())).collect()
    }

    pub fn create_network(&self, name: &str, range: Option<(Ipv4Addr, u8)>) -> anyhow::Result<PublicKey> {
        let range = match range {
            Some(r) => r,
            None => self.pick_range().context("没有可自动分配的网段，请手动指定")?,
        };
        self.inner.networks.create(name, &self.settings().device_name, range)
    }

    /// 随机选取不与本机现有地址和已加入的网络重叠的网段。
    fn pick_range(&self) -> Option<(Ipv4Addr, u8)> {
        let mut used = self
            .inner
            .networks
            .each(|_, n| n.view.genesis.as_ref().map(|g| Subnet { ip: g.ipv4, prefix: g.prefix }));
        for i in if_addrs::get_if_addrs().unwrap_or_default() {
            if let if_addrs::IfAddr::V4(a) = i.addr {
                // 附近的网段也可能在用，至少避开所在的 /16
                let prefix = u32::from(a.netmask).count_ones().min(16);
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                used.push(Some(Subnet { ip: u32::from(a.ip) & mask, prefix }));
            }
        }
        let used: Vec<_> = used.into_iter().flatten().collect();
        free_range(&used, fastrand::u32(..))
    }

    fn finish(&self, network: &PublicKey, issued: Issued) {
        self.inner.networks.save();
        self.inner.broadcast(network, &issued, None);
        self.inner.refresh_helpers();
    }

    pub fn invite(&self, network: &PublicKey, o: InviteOptions) -> anyhow::Result<String> {
        let mut nodes = self.inner.networks.view(network).context("本机没有加入该网络")?.policy.nodes.clone();
        for n in self.inner.published_nodes(network) {
            if nodes.len() < 4 && !nodes.iter().any(|x| x.id == n.id) {
                nodes.push(n);
            }
        }
        if nodes.is_empty() {
            bail!("目前没有可用的节点，受邀设备无法联系本机。请先用 ofl node add 添加节点");
        }
        let (link, issued) = self.inner.networks.invite(network, o, nodes)?;
        self.finish(network, issued);
        Ok(link)
    }

    pub fn revoke_invite(&self, network: &PublicKey, invite: &PublicKey) -> anyhow::Result<()> {
        let issued = self.inner.networks.revoke_invite(network, invite)?;
        self.finish(network, issued);
        Ok(())
    }

    /// 返回网络 ID，以及是否已经加入（否则等待管理员批准）。
    pub fn join(&self, link: &str) -> anyhow::Result<(PublicKey, bool)> {
        self.inner.join(link, &self.settings().device_name)
    }

    pub fn cancel_join(&self, network: &PublicKey) -> anyhow::Result<()> {
        self.inner.cancel_join(network)
    }

    /// 生成配对短码。返回显示用的短码和过期时间（Unix 秒）。
    pub fn pair_host(&self, network: &PublicKey) -> anyhow::Result<(String, u64)> {
        self.inner.pair_host(network)
    }

    /// 输入配对短码加入网络。结果见 [`Node::pairing`]。
    pub fn pair_join(&self, code: &str) -> anyhow::Result<()> {
        self.inner.pair_join(code, &self.settings().device_name)
    }

    pub fn cancel_pairing(&self) -> anyhow::Result<()> {
        self.inner.cancel_pairing()
    }

    pub fn pairing(&self) -> Option<pair::PairStatus> {
        self.inner.pairing_status()
    }

    pub fn leave(&self, network: &PublicKey) -> anyhow::Result<()> {
        self.inner.networks.leave(network)
    }

    pub fn approve(&self, net: &PublicKey, device: &PublicKey, name: Option<String>) -> anyhow::Result<()> {
        let (r, issued) = self.inner.networks.approve(net, device, name)?;
        self.finish(net, issued);
        self.inner.respond(net, &r.invite, device, &r.box_key, true)
    }

    pub fn deny(&self, network: &PublicKey, device: &PublicKey) -> anyhow::Result<()> {
        let r = self.inner.networks.deny(network, device)?;
        self.inner.respond(network, &r.invite, device, &r.box_key, false)
    }

    pub fn remove_member(&self, network: &PublicKey, device: &PublicKey) -> anyhow::Result<()> {
        let (issued, rotated) = self.inner.networks.remove_member(network, device)?;
        self.finish(network, issued);
        rotated
    }

    pub fn update_member(
        &self,
        network: &PublicKey,
        device: &PublicKey,
        change: network::MemberChange,
    ) -> anyhow::Result<()> {
        let issued = self.inner.networks.update_member(network, device, change)?;
        self.finish(network, issued);
        Ok(())
    }

    pub fn set_policy(&self, network: &PublicKey, change: impl FnOnce(&mut Policy)) -> anyhow::Result<()> {
        self.try_set_policy(network, |p| {
            change(p);
            Ok(())
        })
    }

    /// 同上。依赖当前规则的检查应放在 `change` 中，返回错误时规则不变。
    pub fn try_set_policy(
        &self,
        network: &PublicKey,
        change: impl FnOnce(&mut Policy) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let issued = self.inner.networks.set_policy(network, change)?;
        self.finish(network, issued);
        Ok(())
    }

    pub fn grant_admin(&self, net: &PublicKey, phrase: &str, device: &PublicKey) -> anyhow::Result<()> {
        let issued = self.inner.networks.grant_admin(net, &SecretKey::from_phrase(phrase)?, device)?;
        self.finish(net, issued);
        Ok(())
    }

    pub fn revoke_admin(
        &self,
        network: &PublicKey,
        phrase: &str,
        device: &PublicKey,
        compromised: bool,
    ) -> anyhow::Result<()> {
        let root = SecretKey::from_phrase(phrase)?;
        let (issued, renewed) = self.inner.networks.revoke_admin(network, &root, device, compromised)?;
        self.finish(network, issued);
        renewed
    }

    /// 告知网络环境有变化，立即重新观测和寻找路径。
    pub fn network_changed(&self) {
        self.inner.network_changed();
    }

    pub async fn shutdown(&self) {
        self.inner.networks.save();
        self.inner.save_cache();
        self.inner.tasks.lock().unwrap().abort_all();
        self.inner.transport.close().await;
    }
}

/// 从 `start` 决定的位置起，依次查找不与 `used` 重叠的 /24。优先使用 10.16–239.x，
/// 避开 10.0.x 等常见网段；本机局域网占用整个 10.0.0.0/8 时，改用其他私有网段。
fn free_range(used: &[Subnet], start: u32) -> Option<(Ipv4Addr, u8)> {
    let pools = [([10, 16], 224 * 256), ([172, 16], 16 * 256), ([192, 168], 256)];
    pools.iter().find_map(|&([a, b], count)| {
        (0..count).map(|i| (start % count + i) % count).find_map(|i| {
            let ip = u32::from(Ipv4Addr::new(a, b, 0, 0)) + (i << 8);
            let free =
                !matches!(i % 256, 0 | 255) && !used.iter().any(|s| s.overlaps(&Subnet { ip, prefix: 24 }));
            free.then(|| (ip.into(), 24))
        })
    })
}

/// 把探测包分发给地址查询服务、地址查询的发起者或对应的打洞会话。
async fn dispatch_probes(inner: Arc<Inner>, mut probes: mpsc::Receiver<ProbeIn>) {
    while let Some(p) = probes.recv().await {
        if inner.assist.handle_probe(&p) {
            continue;
        }
        let Some((session, txn)) = probe::peek(&p.data) else { continue };
        let target = match inner.sessions.lock().unwrap().get(&session) {
            Some(tx) => Some(tx.clone()),
            None => inner.observations.lock().unwrap().get(&txn).cloned(),
        };
        if let Some(tx) = target {
            let _ = tx.try_send(p);
        }
    }
}

/// 同时连接的 TCP 通道上限。
const MAX_TCP_LINKS: usize = 1024;
const MAX_TCP_PER_SOURCE: usize = 64;

/// 在与 UDP 相同的端口上监听 TCP（设计文档 6.8）。失败不影响启动。
async fn tcp_listeners(config: &Config, port: u16) -> Vec<tokio::net::TcpListener> {
    let mut ips = vec![config.listen.ip()];
    if config.ipv6 && config.listen.ip().is_unspecified() {
        ips.push(Ipv6Addr::UNSPECIFIED.into());
    }
    let mut out = Vec::new();
    for ip in &ips {
        let addr = SocketAddr::new(*ip, port);
        let socket = match addr {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
        };
        let bound = socket.and_then(|s| {
            if addr.is_ipv6() {
                // 与 IPv4 分开监听
                socket2::SockRef::from(&s).set_only_v6(true)?;
            }
            s.bind(addr)?;
            s.listen(128)
        });
        match bound {
            Ok(l) => out.push(l),
            Err(e) => tracing::info!("未能监听 TCP {addr}，封锁 UDP 的设备无法经此连接：{e}"),
        }
    }
    out
}

async fn accept_tcp(inner: Arc<Inner>, listener: tokio::net::TcpListener) {
    let slots = Arc::new(Semaphore::new(MAX_TCP_LINKS));
    let sources = SourceLimit::new(MAX_TCP_PER_SOURCE);
    loop {
        let Ok((tcp, from)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let Some(source) = sources.acquire(from.ip()) else { continue };
        let mux = inner.transport.mux.clone();
        inner.spawn(async move {
            match ofl_transport::accept_stream(&mux, tcp, from).await {
                Ok(mut link) => link.closed().await,
                Err(e) => tracing::debug!("来自 {from} 的 TCP 连接无效：{e:#}"),
            }
            drop((slot, source));
        });
    }
}

/// 传入连接在握手和验证身份期间占用的名额。
pub(crate) type Slot = (OwnedSemaphorePermit, Option<SourcePermit>);

async fn accept_loop(inner: Arc<Inner>) {
    let unvalidated = Arc::new(Semaphore::new(MAX_UNVALIDATED));
    let unverified = Arc::new(Semaphore::new(MAX_UNVERIFIED));
    let sources = SourceLimit::new(MAX_UNVERIFIED_PER_SOURCE);
    let nodes = Arc::new(Semaphore::new(MAX_NODE_CONNS));
    let dhts = Arc::new(Semaphore::new(MAX_DHT_CONNS));
    let dht_sources = SourceLimit::new(MAX_DHT_PER_SOURCE);
    while let Some(handshake) = inner.transport.accept().await {
        let permit: Slot = if handshake.validated() {
            let Ok(permit) = unverified.clone().try_acquire_owned() else { continue };
            // 经转发连入时看不到来源 IP，由转发者限制
            let source = match handshake.source() {
                Some(ip) => match sources.acquire(ip) {
                    Some(s) => Some(s),
                    None => continue,
                },
                None => None,
            };
            (permit, source)
        } else {
            match unvalidated.clone().try_acquire_owned() {
                Ok(permit) => (permit, None),
                Err(_) => {
                    handshake.retry();
                    continue;
                }
            }
        };
        let (me, nodes, dhts, dht_sources) =
            (inner.clone(), nodes.clone(), dhts.clone(), dht_sources.clone());
        inner.spawn(async move {
            let result = async {
                let source = handshake.source();
                let conn = handshake.complete().await?;
                match alpn(&conn).as_deref() {
                    Some(ALPN_PEER) => accept_peer(&me, conn, permit).await,
                    Some(ALPN_NODE) => {
                        drop(permit);
                        let Ok(_permit) = nodes.try_acquire() else {
                            conn.close(1u32.into(), b"busy");
                            return Ok(());
                        };
                        me.assist.clone().serve(conn).await
                    }
                    Some(ALPN_DHT) => {
                        drop(permit);
                        let permit =
                            dhts.try_acquire().ok().zip(source.and_then(|ip| dht_sources.acquire(ip)));
                        let Some(_permit) = permit else {
                            conn.close(1u32.into(), b"busy");
                            return Ok(());
                        };
                        dht::serve(me, conn).await
                    }
                    _ => {
                        conn.close(3u32.into(), b"unsupported");
                        Ok(())
                    }
                }
            };
            if let Err(e) = result.await {
                tracing::debug!("传入连接结束：{e:#}");
            }
        });
    }
}

async fn accept_peer(inner: &Arc<Inner>, conn: Connection, slot: Slot) -> anyhow::Result<()> {
    let id = peer_key(&conn).context("对方没有出示公钥")?;
    if id == inner.networks.me() {
        conn.close(2u32.into(), b"same key");
        bail!("对方使用了与本机相同的设备密钥，可能是克隆的磁盘");
    }
    session::run(inner.clone(), conn, id, Some(slot)).await
}

/// 网络状态变化后调整连接，并完成管理员的日常工作。
async fn govern(inner: Arc<Inner>) {
    let mut changed = inner.networks.changed.subscribe();
    let mut settings = inner.settings.subscribe();
    let mut maintaining: HashMap<PublicKey, AbortHandle> = HashMap::new();
    let mut modes: HashMap<PublicKey, RelayMode> = HashMap::new();
    let mut last_refresh = Instant::now();
    loop {
        changed.borrow_and_update();
        settings.borrow_and_update();
        for (network, issued) in inner.networks.upkeep() {
            inner.broadcast(&network, &issued, None);
        }
        let wanted = inner.networks.peers();
        maintaining.retain(|id, task| {
            let keep = wanted.contains(id);
            if !keep {
                task.abort();
            }
            keep
        });
        for id in &wanted {
            maintaining.entry(*id).or_insert_with(|| inner.spawn(inner.peer(*id).maintain(inner.clone())));
        }
        let peers: Vec<_> = inner.peers.lock().unwrap().values().cloned().collect();
        for p in peers {
            match p.live_link() {
                Some(link) => link.recheck(&inner),
                // 已被移除且没有连接的设备
                None if !wanted.contains(&p.id) => {
                    inner.peers.lock().unwrap().remove(&p.id);
                }
                None => {}
            }
            let mode = inner.relay_mode(&p.id);
            if modes.insert(p.id, mode).is_some_and(|old| old != mode) {
                p.wake(false);
            }
        }
        inner.refresh_helpers();
        tokio::select! {
            r = changed.changed() => if r.is_err() { return },
            _ = settings.changed() => {}
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
        // 合并短时间内的多次变化
        tokio::time::sleep(Duration::from_millis(20)).await;
        if last_refresh.elapsed() > Duration::from_secs(50) {
            inner.networks.refresh();
            last_refresh = Instant::now();
        }
    }
}

/// 把本机当前驻留的节点告知其他成员。
async fn publish_presence(inner: Arc<Inner>) {
    let mut helpers = inner.helpers_changed.subscribe();
    let mut networks = inner.networks.changed.subscribe();
    let mut settings = inner.settings.subscribe();
    let me = inner.networks.me();
    loop {
        // 等连接稳定后再发布，避免频繁产生记录
        tokio::time::sleep(Duration::from_secs(3)).await;
        helpers.borrow_and_update();
        networks.borrow_and_update();
        let s = settings.borrow_and_update().clone();
        for id in inner.networks.ids() {
            let nodes = inner.published_nodes(&id);
            let current = inner.networks.with(&id, |n| {
                let approved = n.view.members.get(&me).map(|m| m.subnets.clone()).unwrap_or_default();
                let subnets = s.offered_subnets(&id, &approved);
                let p = n.view.presence.get(&me);
                let same = p.is_some_and(|p| {
                    p.relay == s.relay_members
                        && p.subnets == subnets
                        && (p.nodes == nodes || nodes.is_empty())
                });
                (same || !n.view.members.contains_key(&me), subnets)
            });
            if let Some((false, subnets)) = current {
                let issued = inner.networks.publish_presence(&id, nodes, s.relay_members, subnets);
                inner.broadcast(&id, &issued, None);
            }
        }
        tokio::select! {
            _ = helpers.changed() => {}
            _ = networks.changed() => {}
            _ = settings.changed() => {}
        }
    }
}

async fn persist(inner: Arc<Inner>) {
    let mut changed = inner.networks.changed.subscribe();
    let mut last_cache = Instant::now();
    loop {
        tokio::select! {
            _ = changed.changed() => {}
            _ = tokio::time::sleep(CACHE_INTERVAL) => {}
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        inner.networks.save();
        if last_cache.elapsed() >= CACHE_INTERVAL {
            inner.directory.lock().unwrap().expire(now_unix());
            inner.save_cache();
            last_cache = Instant::now();
        }
    }
}

/// 使用该地址的设备：虚拟地址的所有者，或发布了所在网段的设备。
fn owner(view: &View, routes: &HashMap<IpAddr, PublicKey>, ip: IpAddr) -> Option<PublicKey> {
    match (routes.get(&ip), ip) {
        (Some(d), _) => Some(*d),
        (None, IpAddr::V4(v4)) => view.subnet_owner(v4).map(|m| m.device),
        (None, IpAddr::V6(_)) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_range_always_ends() {
        let net = |s: &str| s.parse::<Subnet>().unwrap();
        let pick = |used: &[Subnet]| free_range(used, fastrand::u32(..)).map(|(ip, _)| ip.octets());
        assert!(matches!(pick(&[]), Some([10, 16..=239, 1..=254, 0])));
        assert!(matches!(pick(&[net("10.0.0.0/8")]), Some([172, 16..=31, 1..=254, 0])));
        assert!(matches!(pick(&[net("10.0.0.0/8"), net("172.16.0.0/12")]), Some([192, 168, 1..=254, 0])));
        let all = [net("10.0.0.0/8"), net("172.16.0.0/12"), net("192.168.0.0/16")];
        assert_eq!(pick(&all), None);
        // 只剩一个可用时也能找到
        let used: Vec<_> =
            (1..=254).filter(|i| *i != 77).map(|i| net(&format!("192.168.{i}.0/24"))).collect();
        assert_eq!(pick(&[&all[..2], &used].concat()), Some([192, 168, 77, 0]));
    }
}
