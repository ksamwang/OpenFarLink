//! 为其他设备提供的协助：转交协调消息、地址探测、信箱、转发密文、可达性检查
//! （设计文档 6.4、6.9 和第 9 节）。
//!
//! 本 crate 处理来自陌生人的数据，不接触设备私钥和网络记录。日志不记录来访者的 IP 和标识。

mod limit;
mod mailbox;
mod region;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use bytes::{Bytes, BytesMut};
use noq::{Connection, RecvStream, SendStream};
use ofl_discovery::{Directory, NodeInfo};
use ofl_identity::{PublicKey, SecretKey, random};
use ofl_proto::{
    ALPN_NODE, DATAGRAM_RELAY_IN, DATAGRAM_RELAY_OUT, is_public,
    message::{
        self, Announced, CallBack, Event, IntroduceFailed, Introduced, KnockFrom, Knocked, MAX_MAILBOXES,
        MAX_PAYLOAD, MAX_TOKENS, Mail, Nodes, Registered, RelayReady, RelayRefused, Request, ThirdParty,
        array, event, request,
    },
    probe::{self, Kind, Probe, ProbeKey, SessionId},
};
use ofl_transport::{
    MAX_RELAYED, ProbeIn, Route, Transport, recv_message, remote_route, send_message, source_ip,
};
use prost::Message as _;
use tokio::sync::{mpsc, oneshot};

use crate::{
    limit::Bucket,
    mailbox::{Address, Mailboxes},
};
pub use crate::{limit::Usage, region::Region};

type Ticket = [u8; 16];
type Token = [u8; 32];
type ClientId = u64;

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// 为陌生人协调。
    pub strangers: bool,
    /// 出示口令的设备视为自己人，不受陌生人限额约束。空表示不接受口令。
    pub password: String,
    /// 本机为自己登记时使用的口令，每次启动随机生成。
    pub local_password: String,
    /// 为自己人转发：同网络设备，以及出示口令的设备。默认关闭，需设备主人主动开启。
    pub relay: bool,
    /// 同时服务的陌生人上限，以及其中来自同一 IP 的上限。
    pub max_strangers: usize,
    pub max_per_ip: usize,
    /// 陌生人协调流量的总速率（字节每秒）和每月上限（字节）。
    pub stranger_rate: f64,
    pub stranger_monthly: u64,
    /// 为陌生人转发（设计文档 6.9）。
    pub stranger_relay: bool,
    /// 为陌生人转发的单个会话速率、总速率（字节每秒）和每月流量（字节）。0 表示不限。
    pub relay_session_rate: f64,
    pub relay_total_rate: f64,
    pub relay_monthly: u64,
    /// 设置后，只为两端都在此范围内的陌生人转发。
    pub region: Option<Arc<Region>>,
    pub max_relays: usize,
    /// 允许检查私有地址的可达性。仅用于测试。
    pub allow_private: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            strangers: false,
            password: String::new(),
            local_password: String::new(),
            relay: false,
            max_strangers: 256,
            max_per_ip: 16,
            stranger_rate: 125_000.0,
            stranger_monthly: 1_000_000_000,
            stranger_relay: false,
            relay_session_rate: 0.0,
            relay_total_rate: 0.0,
            relay_monthly: 0,
            region: None,
            max_relays: 1024,
            allow_private: false,
        }
    }
}

/// 服务对象与本机的关系。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    Member,
    Password,
    Stranger,
}

struct Client {
    events: mpsc::Sender<Event>,
    trust: Trust,
    ip: Option<IpAddr>,
    tokens: Vec<Token>,
    mailboxes: HashSet<Address>,
    requests: Bucket,
    /// 与该设备之间的协调流量，只用于陌生人，使单台设备用不完总速率。
    traffic: Bucket,
    announces: Bucket,
    knocks: Bucket,
    /// 愿意替本机回连其他设备。
    callback: bool,
}

/// 同一标识允许多个登记，请求会转交给所有登记者，防止恶意抢占。
const MAX_PER_TOKEN: usize = 4;
/// 单个设备未配对的票据数量上限。
const MAX_PENDING_TICKETS: usize = 64;
const TICKET_TTL: Duration = Duration::from_secs(30);
const EVENT_QUEUE: usize = 256;
/// 同时进行的可达性检查数量。
const MAX_CHECKS: usize = 8;
/// 等待第三方回连结果的总时间。
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(25);
/// 每次检查最多请几台设备回连。
const CALLBACK_TRIES: usize = 3;
/// 单台陌生设备同时使用的转发通道和票据数量上限。
const MAX_STRANGER_RELAYS: usize = 32;
/// 单台陌生设备最多使用总速率的几分之一，单个来源最多使用每月流量的几分之一。
const CLIENT_SHARE: f64 = 8.0;
const SOURCE_SHARE: u64 = 16;
/// 单台设备的突发流量，须大于最长的消息。
const CLIENT_BURST: f64 = 128_000.0;
/// 来源数量达到此值时，清除用量很小的来源。
const MAX_SOURCES: usize = 4096;
/// 转发通道无数据这么久后关闭。
const RELAY_IDLE: Duration = Duration::from_secs(300);

/// 一条转发通道。
struct Channel {
    ends: [Connection; 2],
    /// 至少一端是陌生人，受陌生人转发的限制。
    stranger: bool,
    rate: Option<Bucket>,
    last: Instant,
}

/// 速率为 0 表示不限。
fn bucket(rate: f64, now: Instant) -> Option<Bucket> {
    (rate > 0.0).then(|| Bucket::new(rate, (rate / 4.0).max(64_000.0), now))
}

struct Pending {
    owner: ClientId,
    conn: Connection,
    events: mpsc::Sender<Event>,
    since: Instant,
}

struct State {
    config: Config,
    clients: HashMap<ClientId, Client>,
    tokens: HashMap<Token, Vec<ClientId>>,
    observers: HashMap<SessionId, ProbeKey>,
    mail: Mailboxes,
    pending: HashMap<Ticket, Pending>,
    channels: HashMap<u32, Channel>,
    traffic: Bucket,
    /// 陌生人转发的总速率。
    relay_traffic: Option<Bucket>,
    usage: Usage,
    /// 本周期内各来源使用的协调流量，只保存在内存中。
    spent: HashMap<Option<IpAddr>, u64>,
    /// 等待中的第三方回连：编号、回连者和结果。
    /// 结果为 `None` 表示对方不适合。
    callbacks: HashMap<u64, (ClientId, oneshot::Sender<Option<bool>>)>,
    /// 经本机介绍的节点（设计文档 6.12），以及它们当前的连接。
    introduced: HashMap<PublicKey, ClientId>,
}

/// 对外显示的运行情况，只有汇总数量。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub strangers: usize,
    pub trusted: usize,
    pub relays: usize,
    /// 其中为陌生人转发的通道。
    pub stranger_relays: usize,
    pub month_bytes: u64,
    /// 本月为陌生人转发的流量。
    pub relay_month_bytes: u64,
}

pub struct Assist {
    /// 本机作为节点的公钥。
    node: PublicKey,
    transport: Transport,
    directory: Arc<Mutex<Directory>>,
    /// 第二个观测端口。0 表示没有。
    observe_port: u16,
    state: Mutex<State>,
    checks: tokio::sync::Semaphore,
}

/// 服务可能随时被中止，因此在析构时清理对方留下的内容。
struct Served<'a> {
    assist: &'a Assist,
    id: ClientId,
    session: SessionId,
    conn: Connection,
    member: bool,
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        let mut s = self.assist.state.lock().unwrap();
        // 经本机介绍的节点断开后无法再被介绍，不再推荐给他人
        let gone: Vec<PublicKey> =
            s.introduced.iter().filter(|(_, c)| **c == self.id).map(|(k, _)| *k).collect();
        if !gone.is_empty() {
            let mut d = self.assist.directory.lock().unwrap();
            gone.iter().for_each(|k| d.remove(k));
        }
        s.remove_client(self.id);
        s.observers.remove(&self.session);
        s.pending.retain(|_, p| p.conn.stable_id() != self.conn.stable_id());
        s.channels.retain(|_, c| c.ends.iter().all(|c| c.stable_id() != self.conn.stable_id()));
        drop(s);
        if !self.member {
            self.conn.close(0u32.into(), b"done");
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 比较口令，用时与内容无关。
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Assist {
    pub fn new(
        node: PublicKey,
        transport: Transport,
        directory: Arc<Mutex<Directory>>,
        observe_port: u16,
        config: Config,
        usage: Usage,
    ) -> Arc<Self> {
        let now = Instant::now();
        let state = State {
            traffic: Bucket::new(config.stranger_rate, config.stranger_rate * 4.0, now),
            relay_traffic: bucket(config.relay_total_rate, now),
            config,
            clients: HashMap::new(),
            tokens: HashMap::new(),
            observers: HashMap::new(),
            mail: Mailboxes::default(),
            pending: HashMap::new(),
            channels: HashMap::new(),
            usage,
            spent: HashMap::new(),
            callbacks: HashMap::new(),
            introduced: HashMap::new(),
        };
        Arc::new(Self {
            node,
            transport,
            directory,
            observe_port,
            state: Mutex::new(state),
            checks: tokio::sync::Semaphore::new(MAX_CHECKS),
        })
    }

    /// 运行中修改设置。关闭某项能力时，立即断开受影响的陌生人和转发通道。
    pub fn configure(&self, change: impl FnOnce(&mut Config)) {
        let mut s = self.state.lock().unwrap();
        change(&mut s.config);
        let now = Instant::now();
        s.traffic = Bucket::new(s.config.stranger_rate, s.config.stranger_rate * 4.0, now);
        s.relay_traffic = bucket(s.config.relay_total_rate, now);
        if !s.config.strangers {
            let gone: Vec<_> =
                s.clients.iter().filter(|(_, c)| c.trust == Trust::Stranger).map(|(id, _)| *id).collect();
            gone.into_iter().for_each(|id| s.remove_client(id));
        }
        let rate = s.config.relay_session_rate;
        for c in s.channels.values_mut().filter(|c| c.stranger) {
            c.rate = bucket(rate, now);
        }
        // 不再允许的通道和等待中的票据立即作废
        let ids: Vec<ClientId> = s.clients.keys().copied().collect();
        let allowed: HashSet<ClientId> = ids.into_iter().filter(|id| s.relays_for(*id)).collect();
        s.pending.retain(|_, p| allowed.contains(&p.owner));
        let (relay, stranger_relay) = (s.config.relay, s.config.stranger_relay);
        s.channels.retain(|_, c| if c.stranger { stranger_relay } else { relay });
    }

    pub fn config(&self) -> Config {
        self.state.lock().unwrap().config.clone()
    }

    pub fn usage(&self) -> Usage {
        self.state.lock().unwrap().usage
    }

    pub fn stats(&self) -> Stats {
        let s = self.state.lock().unwrap();
        let strangers = s.clients.values().filter(|c| c.trust == Trust::Stranger).count();
        Stats {
            strangers,
            trusted: s.clients.len() - strangers,
            relays: s.channels.len(),
            stranger_relays: s.channels.values().filter(|c| c.stranger).count(),
            month_bytes: s.usage.bytes,
            relay_month_bytes: s.usage.relay,
        }
    }

    /// 处理地址查询。返回是否为发给本服务的包。
    pub fn handle_probe(&self, p: &ProbeIn) -> bool {
        let Some(session) = probe::peek_session(&p.data) else { return false };
        let Some(key) = self.state.lock().unwrap().observers.get(&session).copied() else { return false };
        if let Some(req) = Probe::decode(&p.data, &key)
            && req.kind == Kind::Observe
        {
            let reply = Probe { kind: Kind::Observed, session, txn: req.txn, addr: Some(p.from) };
            let _ = self.transport.mux.send_probe(p.sock, p.from, &reply.encode(&key));
        }
        true
    }

    /// 服务一台经节点协议连接的设备，直到连接关闭。
    pub async fn serve(self: Arc<Self>, conn: Connection) -> anyhow::Result<()> {
        let streams = tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await;
        let (send, recv) = streams.context("对方没有登记")??;
        let relaying = async {
            while let Ok(data) = conn.read_datagram().await {
                self.forward(&conn, data);
            }
        };
        tokio::select! {
            r = self.serve_stream(conn.clone(), send, recv, false) => r,
            _ = relaying => Ok(()),
        }
    }

    /// 在一条流上提供服务。`member` 表示对方是已验证的同网络设备。
    /// 该连接上的转发数据报由调用方交给 [`Assist::forward`]。
    pub async fn serve_stream(
        self: &Arc<Self>,
        conn: Connection,
        mut send: SendStream,
        mut recv: RecvStream,
        member: bool,
    ) -> anyhow::Result<()> {
        let first = tokio::time::timeout(Duration::from_secs(10), recv_message::<Request>(&mut recv));
        let Some(request::Kind::Register(register)) = first.await.context("对方没有登记")??.kind else {
            bail!("首条消息必须是登记");
        };
        let route = remote_route(&self.transport.mux, &conn);
        // 经 TCP 连入时，看到的地址不是对方的 UDP 地址，不能用于打洞，但仍按来源限制连接数
        let observed = match route {
            Some(Route::Direct { addr, .. }) => Some(addr),
            _ => None,
        };
        let source = match route {
            Some(Route::Direct { addr, .. } | Route::Tcp { addr, .. }) => Some(addr.ip()),
            _ => None,
        };
        let (events, mut outbox) = mpsc::channel(EVENT_QUEUE);
        let id = match self.admit(&register, member, source, events.clone()) {
            Ok(id) => id,
            Err(reason) => {
                conn.close(1u32.into(), reason.as_bytes());
                bail!("拒绝服务：{reason}");
            }
        };
        let session: SessionId = random();
        let key: ProbeKey = random();
        let _served = Served { assist: self, id, session, conn: conn.clone(), member };
        let relay = {
            let mut s = self.state.lock().unwrap();
            s.observers.insert(session, key);
            s.relays_for(id)
        };
        let registered = Registered {
            observed: observed.map(|a| a.to_string()).unwrap_or_default(),
            observe_session: session.to_vec(),
            observe_key: key.to_vec(),
            observe_port: self.observe_port.into(),
            relay,
            version: message::VERSION,
        };
        let writing = async {
            send_message(&mut send, &Event::from(event::Kind::Registered(registered))).await?;
            // 被移出服务对象时，发送端全部消失，循环随之结束
            while let Some(event) = outbox.recv().await {
                send_message(&mut send, &event).await?;
            }
            anyhow::Ok(())
        };
        drop(events);
        let reading = async {
            loop {
                let req: Request = recv_message(&mut recv).await?;
                let size = req.encoded_len();
                if let Some(kind) = req.kind {
                    self.on_request(id, &conn, observed, kind, size)?;
                }
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        };
        let result = tokio::select! {
            r = writing => r,
            r = reading => r,
        };
        if conn.close_reason().is_some() { Ok(()) } else { result }
    }

    fn admit(
        &self,
        register: &message::Register,
        member: bool,
        ip: Option<IpAddr>,
        events: mpsc::Sender<Event>,
    ) -> Result<ClientId, &'static str> {
        let now = Instant::now();
        let mut s = self.state.lock().unwrap();
        let matches = |p: &str| !p.is_empty() && same(p, &register.password);
        let known = matches(&s.config.password) || matches(&s.config.local_password);
        let trust = match () {
            _ if member => Trust::Member,
            _ if known => Trust::Password,
            _ if s.config.strangers => Trust::Stranger,
            _ if register.password.is_empty() => return Err("password required"),
            _ => return Err("wrong password"),
        };
        if trust == Trust::Stranger {
            s.roll();
            let strangers = || s.clients.values().filter(|c| c.trust == Trust::Stranger);
            if strangers().count() >= s.config.max_strangers || s.usage.bytes >= s.config.stranger_monthly {
                return Err("busy");
            }
            let source = ip.map(source_ip);
            // 经转发连入的设备看不到来源，共用一份较宽的名额
            let max = if ip.is_some() { s.config.max_per_ip } else { s.config.max_per_ip * 4 };
            if strangers().filter(|c| c.ip.map(source_ip) == source).count() >= max {
                return Err("too many connections");
            }
            if s.overspent(ip) {
                return Err("busy");
            }
        }
        let id = loop {
            // 编号会告诉对方，因此随机生成，避免泄露设备数量
            let id = u64::from_be_bytes(random());
            if id != 0 && !s.clients.contains_key(&id) {
                break id;
            }
        };
        let client = Client {
            events,
            trust,
            ip,
            tokens: Vec::new(),
            mailboxes: HashSet::new(),
            requests: Bucket::new(20.0, 100.0, now),
            traffic: Bucket::new(s.config.stranger_rate / CLIENT_SHARE, CLIENT_BURST, now),
            announces: Bucket::new(1.0 / 60.0, 3.0, now),
            knocks: Bucket::new(1.0, 10.0, now),
            callback: register.callback,
        };
        s.clients.insert(id, client);
        s.set_tokens(id, &register.tokens);
        Ok(id)
    }

    /// 返回错误时断开该设备。
    fn on_request(
        self: &Arc<Self>,
        id: ClientId,
        conn: &Connection,
        observed: Option<SocketAddr>,
        req: request::Kind,
        size: usize,
    ) -> anyhow::Result<()> {
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap();
        let s = &mut *guard;
        let Some(client) = s.clients.get_mut(&id) else { bail!("已停止为其服务") };
        if !client.requests.take(1.0, now) {
            // 重要的请求会重发，直接丢弃即可
            return Ok(());
        }
        if client.trust == Trust::Stranger {
            let ip = client.ip;
            if !s.charge(id, size, now) {
                return Ok(());
            }
            if s.usage.bytes > s.config.stranger_monthly {
                bail!("陌生人流量已达本月上限");
            }
            if s.overspent(ip) {
                bail!("该来源的流量已达本月上限");
            }
        }
        match req {
            request::Kind::Register(m) => {
                s.set_tokens(id, &m.tokens);
                if let Some(c) = s.clients.get_mut(&id) {
                    c.callback = m.callback;
                }
            }
            request::Kind::CallBackDone(m) => {
                // 只接受被请求者本人的回答
                if s.callbacks.get(&m.id).is_some_and(|(c, _)| *c == id)
                    && let Some((_, tx)) = s.callbacks.remove(&m.id)
                {
                    let _ = tx.send((!m.declined).then_some(m.reached));
                }
            }
            request::Kind::Introduce(m) => {
                if m.payload.len() > MAX_PAYLOAD {
                    bail!("协调内容过长");
                }
                let request_id = m.id;
                if !s.introduce(id, m) {
                    s.notify(id, event::Kind::IntroduceFailed(IntroduceFailed { id: request_id }));
                }
            }
            request::Kind::RelayOpen(m) => s.open_relay(id, conn, array(&m.ticket, "ticket")?),
            request::Kind::MailPut(m) => {
                let address: Address = array(&m.address, "address")?;
                let source = s.clients.get(&id).and_then(|c| c.ip).map(source_ip);
                if s.mail.put(address, &m.data, source, now) {
                    let watching: Vec<_> = s
                        .clients
                        .iter()
                        .filter(|(_, c)| c.mailboxes.contains(&address))
                        .map(|c| *c.0)
                        .collect();
                    for w in watching {
                        s.notify(w, event::Kind::Mail(m.clone()));
                    }
                }
            }
            request::Kind::MailWatch(m) => {
                let wanted: HashSet<Address> =
                    m.addresses.iter().filter_map(|a| a[..].try_into().ok()).take(MAX_MAILBOXES).collect();
                for address in &wanted {
                    for data in s.mail.get(address, now) {
                        s.notify(id, event::Kind::Mail(Mail { address: address.to_vec(), data }));
                    }
                }
                if let Some(c) = s.clients.get_mut(&id) {
                    c.mailboxes = wanted;
                }
            }
            request::Kind::Announce(m) => {
                if s.clients.get_mut(&id).is_some_and(|c| c.announces.take(1.0, now)) {
                    let allow_private = s.config.allow_private;
                    drop(guard);
                    tokio::spawn(self.clone().check(id, observed, m, allow_private));
                }
            }
            request::Kind::Knock(m) => {
                let node = PublicKey::from_slice(&m.node);
                let allowed = s.clients.get_mut(&id).is_some_and(|c| c.knocks.take(1.0, now));
                let target = node.and_then(|n| s.introduced.get(&n)).copied().filter(|_| allowed);
                // 只通知对方本机看到的请求者地址，不能借此让对方向任意地址发包
                let ok = match (target, observed) {
                    (Some(t), Some(addr)) if t != id => {
                        s.notify(t, event::Kind::KnockFrom(KnockFrom { addr: addr.to_string() }))
                    }
                    _ => false,
                };
                s.notify(id, event::Kind::Knocked(Knocked { node: m.node, ok }));
            }
            request::Kind::ListNodes(_) => {
                let infos = self.directory.lock().unwrap().recommend(now_unix());
                s.notify(id, event::Kind::Nodes(Nodes { infos }));
            }
        }
        Ok(())
    }

    /// 从全新的端口回连，确认对方公网可达。目标只能是对方当前的来源 IP，不能用来攻击第三方。
    /// 对方要求时，另请一台对方从未联系过的设备回连（设计文档 6.12）。
    async fn check(
        self: Arc<Self>,
        id: ClientId,
        observed: Option<SocketAddr>,
        m: message::Announce,
        allow_private: bool,
    ) {
        let found = (|| {
            let from = observed?.ip().to_canonical();
            let (node, info) = NodeInfo::open(&m.info, now_unix())?;
            let target = info.addrs().into_iter().find(|a| a.ip().to_canonical() == from)?;
            (allow_private || is_public(target.ip())).then_some((node, target))
        })();
        let permit = self.checks.try_acquire().ok();
        let (Some((node, target)), Some(_permit)) = (found, permit) else {
            let skipped = Announced { skipped: true, ..Default::default() };
            self.state.lock().unwrap().notify(id, event::Kind::Announced(skipped));
            return;
        };
        let reachable = call_back(&self.transport, target, node).await;
        if reachable && m.publish {
            // 经介绍的节点只能写本机为介绍人，且须保持与本机的连接，本机才能通知它
            let via = NodeInfo::open(&m.info, now_unix()).and_then(|(_, i)| i.via.map(|v| v.key()));
            let accepted = match via {
                None => true,
                Some(v) => v == Some(self.node),
            };
            if accepted {
                let mut s = self.state.lock().unwrap();
                // 检查期间对方可能已断开，此时登记会一直留下
                if !s.clients.contains_key(&id) {
                    return;
                }
                if via.is_some() {
                    s.introduced.insert(node, id);
                }
                let mut d = self.directory.lock().unwrap();
                // 来源记为节点自己：它已由本机亲自确认
                d.offer(&m.info, node, now_unix());
                d.confirm(&node);
            }
        }
        let (third_party, third_party_ip) = match m.third_party {
            true => self.third_party(id, target, &m.info).await,
            false => (ThirdParty::None, String::new()),
        };
        let announced =
            Announced { reachable, skipped: false, third_party: third_party.into(), third_party_ip };
        self.state.lock().unwrap().notify(id, event::Kind::Announced(announced));
    }

    /// 随机选一台愿意回连、且 IP 与目标不同的设备，请它回连 `target`。对方回答不适合或没有回答时，
    /// 改请下一台，最多 [`CALLBACK_TRIES`] 台。
    ///
    /// 请求者通常连着名单中的节点，回连若来自节点的 IP 会被它作废，因此优先选普通设备。
    async fn third_party(
        &self,
        requester: ClientId,
        target: SocketAddr,
        info: &[u8],
    ) -> (ThirdParty, String) {
        let nodes: HashSet<IpAddr> = self
            .directory
            .lock()
            .unwrap()
            .list()
            .into_iter()
            .flat_map(|(_, addrs, _)| addrs)
            .map(|a| a.ip().to_canonical())
            .collect();
        let candidates = {
            let s = self.state.lock().unwrap();
            let ip = target.ip().to_canonical();
            let mut list: Vec<(ClientId, IpAddr)> = s
                .clients
                .iter()
                .filter(|(c, client)| **c != requester && client.callback)
                .filter_map(|(c, client)| Some((*c, client.ip?.to_canonical())))
                .filter(|(_, other)| *other != ip)
                .collect();
            // 编号随机生成，按编号排序即为随机顺序；普通设备排在节点之前
            list.sort_unstable_by_key(|(c, other)| (nodes.contains(other), *c));
            list
        };
        let deadline = tokio::time::Instant::now() + CALLBACK_TIMEOUT;
        let mut failed = false;
        for (c, ip) in candidates.into_iter().take(CALLBACK_TRIES) {
            let id = u64::from_be_bytes(random());
            let (tx, rx) = oneshot::channel();
            let sent = {
                let mut s = self.state.lock().unwrap();
                s.callbacks.insert(id, (c, tx));
                let request = CallBack { id, info: info.to_vec(), target: target.to_string() };
                s.notify(c, event::Kind::CallBack(request))
            };
            let result = if sent { tokio::time::timeout_at(deadline, rx).await.ok() } else { None };
            self.state.lock().unwrap().callbacks.remove(&id);
            match result {
                Some(Ok(Some(true))) => return (ThirdParty::Reached, ip.to_string()),
                // 一台设备连不上，可能是它自己的网络有问题，再请一台
                Some(Ok(Some(false))) => failed = true,
                Some(Ok(None)) => {}
                _ if tokio::time::Instant::now() >= deadline => break,
                _ => {}
            }
        }
        match failed {
            true => (ThirdParty::Failed, String::new()),
            false => (ThirdParty::None, String::new()),
        }
    }

    /// 原样转给通道的另一端。只有通道两端的设备能使用该通道。
    pub fn forward(&self, from: &Connection, data: Bytes) {
        if data.len() < 5 || data.len() > MAX_RELAYED || data[0] != DATAGRAM_RELAY_OUT {
            return;
        }
        let channel = u32::from_be_bytes(data[1..5].try_into().unwrap());
        let to = {
            let now = Instant::now();
            let mut guard = self.state.lock().unwrap();
            let s = &mut *guard;
            let Some(c) = s.channels.get_mut(&channel) else { return };
            let [a, b] = &c.ends;
            let to = match from.stable_id() {
                id if id == a.stable_id() => b.clone(),
                id if id == b.stable_id() => a.clone(),
                _ => return,
            };
            c.last = now;
            if c.stranger {
                // 超出速率的包直接丢弃，由两端的拥塞控制自行降速
                let size = data.len() as f64;
                if c.rate.as_mut().is_some_and(|b| !b.take(size, now))
                    || s.relay_traffic.as_mut().is_some_and(|b| !b.take(size, now))
                {
                    return;
                }
                s.usage.add_relay(data.len() as u64, now_unix());
                if s.relay_exhausted() {
                    tracing::info!("为陌生人转发的流量已达本月上限，停止转发");
                    s.channels.retain(|_, c| !c.stranger);
                    return;
                }
            }
            to
        };
        let mut data = data.try_into_mut().unwrap_or_else(|d| BytesMut::from(&d[..]));
        data[0] = DATAGRAM_RELAY_IN;
        let _ = to.send_datagram(data.freeze());
    }
}

/// 从全新的套接字向 `target` 发起握手，确认对方能被连入。只发起一次，不重试。
pub async fn call_back(transport: &Transport, target: SocketAddr, node: PublicKey) -> bool {
    let any: IpAddr =
        if target.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let Ok(sock) = transport.mux.add_socket(SocketAddr::new(any, 0)) else { return false };
    let route = Route::Direct { sock, addr: target };
    let result = transport.connect(&SecretKey::generate(), route, node, ALPN_NODE).await;
    if let Ok(conn) = &result {
        conn.close(0u32.into(), b"checked");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    transport.mux.remove_sockets(&HashSet::from([sock]));
    result.is_ok()
}

/// 检查协助者转来的回连请求：目标须是请求者签名的地址之一，且为公网地址。
pub fn callback_target(m: &CallBack, allow_private: bool) -> Option<(PublicKey, SocketAddr)> {
    let (node, info) = NodeInfo::open(&m.info, now_unix())?;
    let target: SocketAddr = m.target.parse().ok()?;
    let listed = info.addrs().contains(&target);
    (listed && (allow_private || is_public(target.ip()))).then_some((node, target))
}

impl State {
    fn remove_client(&mut self, id: ClientId) {
        self.set_tokens(id, &[]);
        self.introduced.retain(|_, c| *c != id);
        // 回连者断开时，请求者会等到超时
        self.callbacks.retain(|_, (c, _)| *c != id);
        self.clients.remove(&id);
    }

    fn set_tokens(&mut self, id: ClientId, tokens: &[Vec<u8>]) {
        let Some(client) = self.clients.get_mut(&id) else { return };
        for t in client.tokens.drain(..) {
            if let Some(list) = self.tokens.get_mut(&t) {
                list.retain(|c| *c != id);
                if list.is_empty() {
                    self.tokens.remove(&t);
                }
            }
        }
        for t in tokens.iter().filter_map(|t| Token::try_from(&t[..]).ok()).take(MAX_TOKENS) {
            let list = self.tokens.entry(t).or_default();
            if list.contains(&id) {
                continue;
            }
            // 已满时顶替最早的登记：真正的设备会定期重新登记
            if list.len() >= MAX_PER_TOKEN {
                list.remove(0);
            }
            list.push(id);
            client.tokens.push(t);
        }
    }

    /// 处理不过来时丢弃，由对方重试。
    fn notify(&mut self, id: ClientId, event: event::Kind) -> bool {
        let event = Event::from(event);
        let size = event.encoded_len();
        if !self.charge(id, size, Instant::now()) {
            return false;
        }
        self.clients.get(&id).is_some_and(|c| c.events.try_send(event).is_ok())
    }

    /// 计入与一台设备之间的协调流量，超出速率时返回 `false`。只限制陌生人。
    fn charge(&mut self, id: ClientId, size: usize, now: Instant) -> bool {
        self.roll();
        let Some(c) = self.clients.get_mut(&id) else { return false };
        if c.trust != Trust::Stranger {
            return true;
        }
        // 先扣个人的额度，超出的部分不占用总速率
        if !c.traffic.take(size as f64, now) || !self.traffic.take(size as f64, now) {
            return false;
        }
        self.usage.add(size as u64, now_unix());
        if self.spent.len() >= MAX_SOURCES {
            let min = self.config.stranger_monthly / SOURCE_SHARE / 100;
            self.spent.retain(|_, n| *n > min);
        }
        *self.spent.entry(c.ip.map(source_ip)).or_default() += size as u64;
        true
    }

    /// 进入新的周期时清零用量。
    fn roll(&mut self) {
        if self.usage.roll(now_unix()) {
            self.spent.clear();
        }
    }

    /// 该来源本周期的流量是否已用完自己的份额。
    fn overspent(&self, ip: Option<IpAddr>) -> bool {
        let used = self.spent.get(&ip.map(source_ip)).copied().unwrap_or(0);
        used > self.config.stranger_monthly / SOURCE_SHARE
    }

    /// 返回是否至少转交给了一台设备。
    fn introduce(&mut self, from: ClientId, m: message::Introduce) -> bool {
        let targets: Vec<ClientId> = if m.reply_to != 0 {
            vec![m.reply_to]
        } else {
            let mut t: Vec<_> =
                m.to.iter()
                    .take(MAX_TOKENS)
                    .filter_map(|t| self.tokens.get(&Token::try_from(&t[..]).ok()?))
                    .flatten()
                    .copied()
                    .filter(|id| *id != from)
                    .collect();
            t.sort_unstable();
            t.dedup();
            t
        };
        let mut delivered = false;
        for to in targets {
            let event = event::Kind::Introduced(Introduced { from, payload: m.payload.clone() });
            delivered |= self.notify(to, event);
        }
        delivered
    }

    fn relay_exhausted(&mut self) -> bool {
        self.usage.add_relay(0, now_unix());
        self.config.relay_monthly > 0 && self.usage.relay >= self.config.relay_monthly
    }

    /// 是否为该设备转发。陌生人须在本地区之内（设计文档 6.9）。
    fn relays_for(&mut self, id: ClientId) -> bool {
        let Some(c) = self.clients.get(&id) else { return false };
        match c.trust {
            Trust::Stranger => {
                let ip = c.ip;
                let in_region =
                    self.config.region.as_ref().is_none_or(|r| ip.is_some_and(|ip| r.contains(ip)));
                self.config.stranger_relay && in_region && !self.relay_exhausted()
            }
            Trust::Member | Trust::Password => self.config.relay,
        }
    }

    fn open_relay(&mut self, id: ClientId, conn: &Connection, ticket: Ticket) {
        let refuse = event::Kind::RelayRefused(RelayRefused { ticket: ticket.to_vec() });
        self.pending.retain(|_, p| p.since.elapsed() < TICKET_TTL);
        self.channels.retain(|_, c| c.last.elapsed() < RELAY_IDLE);
        if !self.relays_for(id) || self.channels.len() >= self.config.max_relays {
            self.notify(id, refuse);
            return;
        }
        let Some(client) = self.clients.get(&id) else { return };
        let (events, trust) = (client.events.clone(), client.trust);
        if trust == Trust::Stranger {
            let uses = |c: &&Channel| c.ends.iter().any(|e| e.stable_id() == conn.stable_id());
            let channels = self.channels.values().filter(uses).count();
            // 票据已由另一方出示时直接成为通道，不再占用票据名额
            let tickets = match self.pending.contains_key(&ticket) {
                true => 0,
                false => self.pending.values().filter(|p| p.owner == id).count(),
            };
            if channels + tickets >= MAX_STRANGER_RELAYS {
                self.notify(id, refuse);
                return;
            }
        }
        match self.pending.remove(&ticket) {
            // 同一设备重复出示，继续等待另一方
            Some(p) if p.owner == id => {
                self.pending.insert(ticket, p);
            }
            Some(p) => {
                // 随机编号：转发者重启后，旧编号不会指向新通道
                let channel = loop {
                    let n = u32::from_be_bytes(random());
                    if !self.channels.contains_key(&n) {
                        break n;
                    }
                };
                let other = self.clients.get(&p.owner).map(|c| c.trust);
                let stranger = trust == Trust::Stranger || other == Some(Trust::Stranger);
                let now = Instant::now();
                let rate = if stranger { bucket(self.config.relay_session_rate, now) } else { None };
                let c = Channel { ends: [p.conn, conn.clone()], stranger, rate, last: now };
                self.channels.insert(channel, c);
                tracing::debug!("开始转发，当前 {} 条通道", self.channels.len());
                let ready = event::Kind::RelayReady(RelayReady { ticket: ticket.to_vec(), channel });
                let _ = p.events.try_send(ready.clone().into());
                let _ = events.try_send(ready.into());
            }
            None if self.pending.values().filter(|p| p.owner == id).count() >= MAX_PENDING_TICKETS => {
                self.notify(id, refuse);
            }
            None => {
                let pending = Pending { owner: id, conn: conn.clone(), events, since: Instant::now() };
                self.pending.insert(ticket, pending);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_targets() {
        let key = SecretKey::generate();
        let listed: SocketAddr = "203.0.113.5:27272".parse().unwrap();
        let info = NodeInfo::new(key.public(), &[listed], now_unix()).sign(&key);
        let request = |target: &str| CallBack { id: 1, info: info.clone(), target: target.into() };
        assert_eq!(callback_target(&request("203.0.113.5:27272"), false), Some((key.public(), listed)));
        // 只能回连请求者签名的地址
        assert_eq!(callback_target(&request("198.51.100.9:27272"), false), None);
        assert_eq!(callback_target(&request("203.0.113.5:80"), false), None);
        let private: SocketAddr = "192.168.1.5:27272".parse().unwrap();
        let info = NodeInfo::new(key.public(), &[private], now_unix()).sign(&key);
        let request = CallBack { id: 1, info, target: private.to_string() };
        assert_eq!(callback_target(&request, false), None);
        assert!(callback_target(&request, true).is_some());
        assert_eq!(
            callback_target(&CallBack { id: 1, info: vec![1, 2], target: private.to_string() }, true),
            None
        );
    }
}
