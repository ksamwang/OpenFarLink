//! 使用他人的协助：登记匿名标识、转交协调内容、收发信件、申请转发。
//!
//! 协助者可以是独立节点，也可以是同网络设备，两者使用相同的消息。

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, bail};
use bytes::Bytes;
use noq::{Connection, RecvStream, SendStream};
use ofl_identity::{NodeRef, PublicKey, SecretKey};
use ofl_nat::NatBehavior;
use ofl_proto::{
    ALPN_NODE,
    control::{StreamKind, StreamOpen},
    message::{
        self, Announce, Announced, CallBackDone, Event, Introduce, Knock, ListNodes, Mail, MailWatch,
        Register, RelayOpen, Request, array, event, request,
    },
    probe::{Kind, Probe, ProbeKey, SessionId},
};
use ofl_transport::{Exit, RelayPort, Route, SockId, StreamLink, recv_message, remote_route, send_message};
use tokio::sync::{mpsc, oneshot, watch};

use crate::{Inner, coordinate::Carrier, network::now_unix, session::Session};

const REGISTER_TIMEOUT: Duration = Duration::from_secs(10);
const OBSERVE_TIMEOUT: Duration = Duration::from_millis(400);
const OBSERVE_TRIES: u64 = 4;
const RELAY_TIMEOUT: Duration = Duration::from_secs(10);
/// 包含第三方回连的等待时间。
const CHECK_TIMEOUT: Duration = Duration::from_secs(50);
const KNOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// 定期更新标识和观测到的地址。
const REFRESH: Duration = Duration::from_secs(60);
/// 每隔多少轮索取一次节点名单。已知节点较少时每轮都索取。
const LIST_INTERVAL: u32 = 30;
const FEW_NODES: usize = 8;

/// 协助者看到的本机主套接字地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub target: SocketAddr,
    pub seen: SocketAddr,
    /// 观测时的网络环境，即 `Inner::env` 的值。
    pub epoch: u64,
}

/// 判断 NAT 的映射方式，只采用最近一次网络环境中的观测结果。
///
/// 同网络设备只在登记时告知一次，换网后仍是旧地址。与新地址混在一起，会误判为对称 NAT。
pub fn mapping(observed: Vec<Observation>) -> NatBehavior {
    let newest = observed.iter().map(|o| o.epoch).max();
    let current = observed.iter().filter(|o| Some(o.epoch) == newest);
    ofl_nat::classify(&current.map(|o| o.seen).collect::<Vec<_>>())
}

struct Observer {
    session: SessionId,
    key: ProbeKey,
    targets: Vec<SocketAddr>,
}

pub struct Helper {
    pub id: PublicKey,
    /// 独立节点的地址和口令。同网络设备没有。
    pub node: Option<NodeRef>,
    /// 愿意为本机转发。
    pub relay: bool,
    pub conn: Connection,
    requests: mpsc::Sender<Request>,
    relays: Arc<RelayPort>,
    tickets: Mutex<HashMap<Vec<u8>, oneshot::Sender<Option<Route>>>>,
    introductions: Mutex<HashMap<u64, SessionId>>,
    next: AtomicU64,
    observer: Option<Observer>,
    pub observed: Mutex<Vec<Observation>>,
    announced: Mutex<Option<oneshot::Sender<Announced>>>,
    knocks: Mutex<HashMap<PublicKey, oneshot::Sender<bool>>>,
    /// 需要重新登记时加一。
    refresh: watch::Sender<u64>,
}

impl Helper {
    pub fn is_member(&self) -> bool {
        self.node.is_none()
    }

    fn request(&self, kind: request::Kind) -> bool {
        self.requests.try_send(kind.into()).is_ok()
    }

    /// 请求转交协调内容。失败时通过 `Inner::on_introduce_failed` 通知。
    pub fn introduce(&self, to: Vec<Vec<u8>>, payload: Vec<u8>, session: SessionId) -> bool {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self.introductions.lock().unwrap();
            if map.len() > 1024 {
                map.clear();
            }
            map.insert(id, session);
        }
        self.request(request::Kind::Introduce(Introduce { to, reply_to: 0, payload, id }))
    }

    pub fn reply(&self, to: u64, payload: Vec<u8>) -> bool {
        self.request(request::Kind::Introduce(Introduce { to: vec![], reply_to: to, payload, id: 0 }))
    }

    pub fn put_mail(&self, address: &[u8; 32], data: Vec<u8>) -> bool {
        self.request(request::Kind::MailPut(Mail { address: address.to_vec(), data }))
    }

    pub fn refresh(&self) {
        self.refresh.send_modify(|n| *n += 1);
    }

    pub fn deliver(&self, data: Bytes) {
        self.relays.deliver(data);
    }

    /// 出示票据并等待对方。被拒绝或对方未出现时返回 `None`。
    pub async fn open_relay(&self, ticket: Vec<u8>) -> Option<Route> {
        let (tx, rx) = oneshot::channel();
        self.tickets.lock().unwrap().insert(ticket.clone(), tx);
        self.request(request::Kind::RelayOpen(RelayOpen { ticket: ticket.clone() }));
        let result = tokio::time::timeout(RELAY_TIMEOUT, rx).await;
        self.tickets.lock().unwrap().remove(&ticket);
        result.ok()?.ok()?
    }

    /// 请对方从外部检查本机是否可达。`third_party` 时另请一台本机从未联系过的设备回连。
    pub async fn announce(&self, info: Vec<u8>, publish: bool, third_party: bool) -> Option<Announced> {
        let (tx, rx) = oneshot::channel();
        *self.announced.lock().unwrap() = Some(tx);
        self.request(request::Kind::Announce(Announce { info, publish, third_party }));
        tokio::time::timeout(CHECK_TIMEOUT, rx).await.ok()?.ok()
    }

    /// 请本节点通知经它介绍的 `node`：本机要连入（设计文档 6.12）。返回是否已通知。
    pub async fn knock(&self, node: PublicKey) -> bool {
        let (tx, rx) = oneshot::channel();
        self.knocks.lock().unwrap().insert(node, tx);
        self.request(request::Kind::Knock(Knock { node: node.as_bytes().to_vec() }));
        let result = tokio::time::timeout(KNOCK_TIMEOUT, rx).await;
        self.knocks.lock().unwrap().remove(&node);
        matches!(result, Ok(Ok(true)))
    }

    /// 告诉协助者替它回连的结果。`None` 表示本机不适合，没有回连。
    pub fn callback_done(&self, id: u64, reached: Option<bool>) {
        let done = CallBackDone { id, reached: reached == Some(true), declined: reached.is_none() };
        self.request(request::Kind::CallBackDone(done));
    }

    /// 从 `sock` 查询对方看到的地址，`port` 为目标序号。
    pub async fn observe(&self, inner: &Inner, sock: SockId, port: usize) -> Option<Observation> {
        let o = self.observer.as_ref()?;
        let target = *o.targets.get(port)?;
        let epoch = *inner.env.borrow();
        let (tx, mut rx) = mpsc::channel(8);
        // 同一会话可能同时有多个查询，用事务 ID 区分
        let txn = u64::from_be_bytes(ofl_identity::random());
        inner.observations.lock().unwrap().insert(txn, tx);
        let mut seen = None;
        for _ in 0..OBSERVE_TRIES {
            let req = Probe { kind: Kind::Observe, session: o.session, txn, addr: None };
            let _ = inner.transport.mux.send_probe(sock, target, &req.encode(&o.key));
            let Ok(Some(p)) = tokio::time::timeout(OBSERVE_TIMEOUT, rx.recv()).await else { continue };
            if let Some(Probe { kind: Kind::Observed, addr: Some(addr), .. }) = Probe::decode(&p.data, &o.key)
            {
                seen = Some(Observation { target, seen: addr, epoch });
                break;
            }
        }
        inner.observations.lock().unwrap().remove(&txn);
        seen
    }

    /// 经公网是否仍能收到对方的回应。无法这样检查时以连接存在为准。
    pub async fn responds(&self, inner: &Inner) -> bool {
        let Some(o) = &self.observer else { return true };
        let Some(sock) = inner.main_socket(o.targets[0].is_ipv6()) else { return true };
        ofl_nat::is_public(o.targets[0].ip()) && self.observe(inner, sock, 0).await.is_some()
    }

    /// 用主套接字重新观测。全部没有回应时返回假。
    async fn observe_all(&self, inner: &Inner) -> bool {
        let Some(o) = &self.observer else { return true };
        let Some(sock) = inner.main_socket(o.targets[0].is_ipv6()) else { return true };
        let (a, b) = tokio::join!(self.observe(inner, sock, 0), self.observe(inner, sock, 1));
        let list: Vec<_> = [a, b].into_iter().flatten().collect();
        let any = !list.is_empty();
        if any {
            let old = std::mem::replace(&mut *self.observed.lock().unwrap(), list.clone());
            if old.iter().any(|o| list.iter().any(|n| n.target == o.target && n.seen != o.seen)) {
                // 例如宽带重新拨号，或路由器重启
                tracing::info!("节点 {:?} 看到的本机地址有变化", self.id);
                inner.network_changed();
            }
        }
        any
    }

    fn on_event(self: &Arc<Self>, inner: &Arc<Inner>, kind: event::Kind) {
        match kind {
            event::Kind::Introduced(m) => {
                inner.on_introduction(&m.payload, Carrier::Helper(self.clone(), m.from));
            }
            event::Kind::IntroduceFailed(m) => {
                if let Some(session) = self.introductions.lock().unwrap().remove(&m.id) {
                    inner.on_introduce_failed(&session);
                }
            }
            event::Kind::RelayReady(m) => {
                if let Some(tx) = self.tickets.lock().unwrap().remove(&m.ticket) {
                    // 先开通再通知，避免对方的首个包到达时通道尚未就绪
                    let _ = tx.send(Some(self.relays.open(m.channel)));
                }
            }
            event::Kind::RelayRefused(m) => {
                if let Some(tx) = self.tickets.lock().unwrap().remove(&m.ticket) {
                    let _ = tx.send(None);
                }
            }
            event::Kind::Mail(m) => {
                if let Ok(address) = array(&m.address, "address") {
                    inner.on_mail(address, &m.data);
                }
            }
            event::Kind::Announced(m) => {
                if let Some(tx) = self.announced.lock().unwrap().take() {
                    let _ = tx.send(m);
                }
            }
            event::Kind::CallBack(m) => inner.on_callback(self.clone(), m),
            event::Kind::KnockFrom(m) => inner.on_knock(&m.addr),
            event::Kind::Knocked(m) => {
                let node = PublicKey::from_slice(&m.node);
                if let Some(tx) = node.and_then(|n| self.knocks.lock().unwrap().remove(&n)) {
                    let _ = tx.send(m.ok);
                }
            }
            event::Kind::Nodes(m) => {
                let mut d = inner.directory.lock().unwrap();
                let added = m.infos.iter().take(ofl_discovery::MAX_RECOMMENDED);
                let added = added.filter(|i| d.offer(i, self.id, now_unix())).count();
                if added > 0 {
                    tracing::debug!("节点 {:?} 推荐了 {added} 个新节点", self.id);
                    drop(d);
                    inner.directory_changed.notify_one();
                }
            }
            event::Kind::Registered(_) => {}
        }
    }
}

/// 请已连接的同网络设备协助。
pub async fn run_member(inner: &Arc<Inner>, session: &Arc<Session>) -> anyhow::Result<()> {
    let (mut send, recv) = session.conn.open_bi().await?;
    send_message(&mut send, &StreamOpen { kind: StreamKind::Assist.into(), ..Default::default() }).await?;
    run(inner, session.conn.clone(), send, recv, session.peer, None).await
}

/// 任务随时可能被中止，因此在析构时清理。
struct CloseOnDrop(Connection);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"done");
    }
}

struct Active<'a> {
    inner: &'a Inner,
    helper: Arc<Helper>,
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.inner.remove_helper(&self.helper);
        self.helper.relays.close();
    }
}

/// 连接独立节点并使用其协助，直到断开。
pub async fn run_node(inner: &Arc<Inner>, node: &NodeRef) -> anyhow::Result<()> {
    let id = node.key().context("节点 ID 无效")?;
    // 在 NAT 之后的转发者，先经介绍人通知它放行本机
    if let Some(via) = inner.introducer(&id)
        && let Err(e) = inner.knock(&via, id).await
    {
        inner.directory.lock().unwrap().fail(&id);
        return Err(e);
    }
    let conn = connect(inner, id, &node.addrs).await;
    {
        let mut d = inner.directory.lock().unwrap();
        match &conn {
            Ok(_) => d.confirm(&id),
            Err(_) => d.fail(&id),
        }
    }
    // TCP 通道须在连接期间保持
    let (conn, _tcp) = conn?;
    let _close = CloseOnDrop(conn.clone());
    let (send, recv) = conn.open_bi().await?;
    let result = run(inner, conn.clone(), send, recv, id, Some(node.clone())).await;
    let reason = conn.close_reason();
    match reason {
        // 对方给出的理由比读写错误更有用
        Some(noq::ConnectionError::ApplicationClosed(c)) => {
            bail!("{}", explain(&String::from_utf8_lossy(&c.reason)))
        }
        _ => result,
    }
}

fn explain(reason: &str) -> String {
    match reason {
        "password required" => "该节点需要访问口令".into(),
        "wrong password" => "访问口令不正确".into(),
        "busy" => "该节点已达服务上限".into(),
        "too many connections" => "来自本机网络的连接过多".into(),
        r => format!("节点断开了连接（{r}）"),
    }
}

/// 依次尝试每个地址，先 UDP 后 TCP。每次使用全新的临时密钥，节点无法据此跟踪本机（设计文档 6.1）。
async fn connect(
    inner: &Inner,
    id: PublicKey,
    addrs: &[String],
) -> anyhow::Result<(Connection, Option<StreamLink>)> {
    let (conn, failed) = connect_udp(inner, id, addrs, None).await;
    let last = match conn {
        Ok(conn) => return Ok((conn, None)),
        Err(e) => e,
    };
    // UDP 不通时改用 TCP 连接相同的端口（设计文档 6.8）
    for addr in failed {
        let Ok(link) = ofl_transport::connect_stream(&inner.transport.mux, addr).await else { continue };
        match inner.transport.connect(&SecretKey::generate(), link.route, id, ALPN_NODE).await {
            Ok(conn) => {
                tracing::info!("UDP 无法连接节点 {id:?}，改经 TCP {addr}");
                return Ok((conn, Some(link)));
            }
            Err(e) => tracing::debug!("经 TCP {addr} 连接节点失败：{e:#}"),
        }
    }
    Err(last)
}

/// 返回 UDP 连接的结果，失败时一并返回尝试过的地址。`v6` 为真或假时只用该地址族。
async fn connect_udp(
    inner: &Inner,
    id: PublicKey,
    addrs: &[String],
    v6: Option<bool>,
) -> (anyhow::Result<Connection>, Vec<SocketAddr>) {
    let mut tried = Vec::new();
    let mut last = anyhow::anyhow!("没有可用的地址");
    for addr in addrs {
        let targets = match inner.resolve(addr).await {
            Ok(list) => list,
            Err(e) => {
                last = anyhow::anyhow!("无法解析 {addr}：{e}");
                continue;
            }
        };
        for addr in targets.into_iter().filter(|a| v6.is_none_or(|v6| a.is_ipv6() == v6)) {
            let Some(sock) = inner.main_socket(addr.is_ipv6()) else { continue };
            if ofl_nat::is_public(addr.ip()) && inner.transport.mux.exit(addr.is_ipv6()) == Exit::Blocked {
                continue;
            }
            let route = Route::Direct { sock, addr };
            match inner.transport.connect(&SecretKey::generate(), route, id, ALPN_NODE).await {
                Ok(conn) => return (Ok(conn), tried),
                Err(e) => last = e.context(format!("{addr}")),
            }
            tried.push(addr);
        }
    }
    (Err(last), tried)
}

async fn run(
    inner: &Arc<Inner>,
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    id: PublicKey,
    node: Option<NodeRef>,
) -> anyhow::Result<()> {
    let member = node.is_none();
    let epoch = *inner.env.borrow();
    let password = node.as_ref().map(|n| n.password.clone()).unwrap_or_default();
    let reference = node.clone();
    let register = |inner: &Inner| Register {
        version: message::VERSION,
        tokens: inner.tokens_for(&id, reference.as_ref()),
        password: password.clone(),
        callback: inner.serving_strangers(),
    };
    send_message(&mut send, &Request::from(request::Kind::Register(register(inner)))).await?;
    let first: Event = tokio::time::timeout(REGISTER_TIMEOUT, recv_message(&mut recv))
        .await
        .context("对方没有确认登记")??;
    let Some(event::Kind::Registered(info)) = first.kind else { bail!("对方没有确认登记") };
    if info.version != message::VERSION {
        bail!("对方的协议版本为 {}，本机为 {}", info.version, message::VERSION);
    }

    // 只有经主套接字直连时，对方看到的地址才有参考价值
    let direct = match remote_route(&inner.transport.mux, &conn) {
        Some(Route::Direct { sock, addr }) if inner.is_main(sock) => Some(addr),
        _ => None,
    };
    let observed =
        direct.zip(info.observed.parse().ok()).map(|(target, seen)| Observation { target, seen, epoch });
    let observer = direct.filter(|_| !member && info.observe_port != 0).and_then(|addr| {
        Some(Observer {
            session: array(&info.observe_session, "observe_session").ok()?,
            key: array(&info.observe_key, "observe_key").ok()?,
            targets: vec![addr, SocketAddr::new(addr.ip(), info.observe_port as u16)],
        })
    });
    let (requests, mut outbox) = mpsc::channel(256);
    let helper = Arc::new(Helper {
        id,
        relay: info.relay,
        relays: RelayPort::new(inner.transport.mux.clone(), conn.clone(), id, member),
        node,
        conn: conn.clone(),
        requests,
        tickets: Mutex::default(),
        introductions: Mutex::default(),
        next: AtomicU64::new(1),
        observer,
        observed: Mutex::new(observed.into_iter().collect()),
        announced: Mutex::default(),
        knocks: Mutex::default(),
        refresh: watch::Sender::new(0),
    });
    let _active = Active { inner, helper: helper.clone() };
    if !member {
        helper.observe_all(inner).await;
    }
    inner.add_helper(helper.clone());

    let writing = async {
        while let Some(req) = outbox.recv().await {
            send_message(&mut send, &req).await?;
        }
        anyhow::Ok(())
    };
    let reading = async {
        loop {
            let event: Event = recv_message(&mut recv).await?;
            if let Some(kind) = event.kind {
                helper.on_event(inner, kind);
            }
        }
    };
    let relaying = async {
        // 设备间连接的数据报由 `session` 分发
        if member {
            return std::future::pending().await;
        }
        loop {
            helper.deliver(conn.read_datagram().await?);
        }
    };
    let refreshing = refresh_loop(inner, &helper, register);
    tokio::select! {
        r = writing => r,
        r = reading => r,
        r = relaying => r,
        r = refreshing => r,
    }
}

/// 保持登记内容和观测结果为最新。
async fn refresh_loop(
    inner: &Arc<Inner>,
    helper: &Arc<Helper>,
    register: impl Fn(&Inner) -> Register,
) -> anyhow::Result<()> {
    let mut env = inner.env.subscribe();
    let mut refresh = helper.refresh.subscribe();
    let mut last: Option<(Register, HashSet<[u8; 32]>)> = None;
    let mut round = 0u32;
    let mut listed = None;
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + REFRESH, REFRESH);
    loop {
        let now = (register(inner), inner.mailboxes());
        if last.as_ref().is_none_or(|l| l.0 != now.0) {
            helper.request(request::Kind::Register(now.0.clone()));
        }
        if last.as_ref().map_or(!now.1.is_empty(), |l| l.1 != now.1) {
            let addresses = now.1.iter().map(|a| a.to_vec()).collect();
            helper.request(request::Kind::MailWatch(MailWatch { addresses }));
        }
        last = Some(now);
        let few = inner.directory.lock().unwrap().list().len() < FEW_NODES;
        if !helper.is_member() && listed != Some(round) && (few || round.is_multiple_of(LIST_INTERVAL)) {
            listed = Some(round);
            helper.request(request::Kind::ListNodes(ListNodes {}));
        }
        tokio::select! {
            // 独立计时，不因其他事件频繁发生而一再推迟
            _ = tick.tick() => {
                round += 1;
                helper.observe_all(inner).await;
            }
            _ = refresh.changed() => {}
            // 网络环境变化：重新观测，同时让节点得知本机的新地址
            _ = env.changed() => if !helper.observe_all(inner).await {
                bail!("网络变化后没有回应");
            },
        }
    }
}

/// 经 IPv6 单独连接节点，请它检查本机的 IPv6 地址能否被连入（设计文档 6.12）。
/// 平时与节点的连接多经 IPv4，节点只能回连请求者的来源 IP，因此 IPv6 需要另行检查。
/// 返回节点看到的地址和结果。没有得到结果时返回 `None`。
pub async fn check_ipv6(inner: &Inner, node: &NodeRef) -> Option<(SocketAddr, bool)> {
    let id = node.key()?;
    let (conn, _) = connect_udp(inner, id, &node.addrs, Some(true)).await;
    let conn = conn.ok()?;
    let _close = CloseOnDrop(conn.clone());
    let result = async {
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        let register =
            Register { version: message::VERSION, password: node.password.clone(), ..Default::default() };
        send_message(&mut send, &Request::from(request::Kind::Register(register))).await.ok()?;
        let first: Event = recv_message(&mut recv).await.ok()?;
        let Some(event::Kind::Registered(info)) = first.kind else { return None };
        let seen: SocketAddr = info.observed.parse().ok()?;
        if !seen.is_ipv6() || !(ofl_nat::is_public(seen.ip()) || inner.config.allow_private) {
            return None;
        }
        let signed =
            ofl_discovery::NodeInfo::new(inner.node_id(), &[seen], now_unix()).sign(&inner.config.node);
        let announce = Announce { info: signed, publish: false, third_party: false };
        send_message(&mut send, &Request::from(request::Kind::Announce(announce))).await.ok()?;
        loop {
            let event: Event = recv_message(&mut recv).await.ok()?;
            if let Some(event::Kind::Announced(m)) = event.kind {
                return (!m.skipped).then_some((seen, m.reachable));
            }
        }
    };
    tokio::time::timeout(CHECK_TIMEOUT, result).await.ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_ignores_addresses_from_before_a_network_change() {
        let see = |ip: u8, port, epoch| Observation {
            target: ([203, 0, 113, 1], port).into(),
            seen: ([198, 51, 100, ip], port).into(),
            epoch,
        };
        // 同网络设备登记时看到的旧地址，与换网后节点看到的新地址不同
        assert_eq!(mapping(vec![see(1, 7000, 0), see(2, 7000, 1), see(2, 7000, 1)]), NatBehavior::Stable);
        assert_eq!(mapping(vec![see(2, 7000, 1), see(2, 7001, 1)]), NatBehavior::Varying);
        assert_eq!(mapping(vec![see(1, 7000, 0), see(2, 7000, 1)]), NatBehavior::Unknown);
        assert_eq!(mapping(vec![]), NatBehavior::Unknown);
    }
}
