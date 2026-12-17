//! 复用套接字：多个 UDP 套接字和转发通道，对 noq 呈现为一个套接字。
//!
//! noq 只按 IP 选择出口，无法表达“从第几个套接字发出”或“经某节点转发”。因此给它看到的
//! 都是虚拟 IPv6 地址，每个虚拟地址对应一条 [`Route`]，由这里翻译成真实的发送方式。

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll, Waker, ready},
    time::{Duration, Instant},
};

use bytes::Bytes;
use noq::udp::{self, RecvMeta, UdpSocketState};
use tokio::{io::Interest, net::UdpSocket, sync::mpsc};

use ofl_identity::PublicKey;
use ofl_proto::{is_public, probe};

use crate::egress::{BY_SOURCE, Egress, Exit};

pub type SockId = usize;

/// 探测包发往的 IP 记住多久。NAT 的过滤规则通常在几分钟内失效。
const CONTACT_MEMORY: Duration = Duration::from_secs(900);
const MAX_PROBED: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    Direct {
        sock: SockId,
        addr: SocketAddr,
    },
    /// `id` 由 [`Mux::add_relay`] 分配，只在本机有意义。
    Relay {
        id: u32,
        via: PublicKey,
        member: bool,
    },
    /// UDP 不通时经 TCP 连接传递 QUIC 包，`id` 由 [`Mux::add_stream`] 分配。
    Tcp {
        id: u32,
        addr: SocketAddr,
    },
}

impl Route {
    pub fn is_relay(&self) -> bool {
        matches!(self, Self::Relay { .. })
    }

    /// 优先级：直连、同网络设备转发、节点转发（设计文档 6.7）。
    pub fn rank(&self) -> u8 {
        match self {
            Self::Direct { .. } => 0,
            Self::Relay { member: true, .. } => 1,
            Self::Relay { member: false, .. } => 2,
            Self::Tcp { .. } => 3,
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct { sock, addr } => write!(f, "直连 {addr}（套接字 {sock}）"),
            Self::Relay { via, member: true, .. } => write!(f, "经同网络设备 {via:?} 转发"),
            Self::Relay { via, member: false, .. } => write!(f, "经节点 {via:?} 转发"),
            Self::Tcp { addr, .. } => write!(f, "经 TCP 连接 {addr}"),
        }
    }
}

/// 从某个套接字收到的探测包。
#[derive(Debug)]
pub struct ProbeIn {
    pub sock: SockId,
    pub from: SocketAddr,
    pub data: Bytes,
}

pub(crate) struct Phys {
    id: SockId,
    io: UdpSocket,
    state: UdpSocketState,
    /// 已绑定到某块网卡。
    bound: bool,
    /// 固定使用打开时指定的出口，不受 [`Mux::set_exit`] 影响。
    fixed: bool,
}

/// 发送一个包所用的套接字和源地址。
struct Pick {
    phys: Arc<Phys>,
    source: Option<IpAddr>,
    /// 源地址决定了网卡，不能改由系统选择，否则会进入代理。
    strict: bool,
}

impl Phys {
    fn new(id: SockId, sock: std::net::UdpSocket, bound: bool, fixed: bool) -> io::Result<Arc<Self>> {
        let state = UdpSocketState::new((&sock).into())?;
        Ok(Arc::new(Self { id, io: UdpSocket::from_std(sock)?, state, bound, fixed }))
    }
}

/// 虚拟地址数量上限。陌生来源也会占用条目，超出时回收最久未使用的部分。
const MAX_ROUTES: usize = 16_384;
const MAX_INJECTED: usize = 4096;
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

struct Entry {
    route: Route,
    /// 最近一次使用的序号。
    used: u64,
    /// 由对方先发起时，从对方所用的本机地址回应。本机可能有多个地址，
    /// 若交给系统选择，对方会因来源不符而丢弃。
    reply_from: Option<IpAddr>,
    incoming: bool,
    /// 由本机发起，或对方已完成握手。其余的来源可能是伪造的，空间不足时先回收。
    confirmed: bool,
    created: Instant,
}

#[derive(Default)]
struct RouteTable {
    ids: HashMap<Route, u64>,
    routes: HashMap<u64, Entry>,
    next: u64,
    clock: u64,
}

impl RouteTable {
    /// `received_at` 为收到该来源的包时，对方所用的本机地址。
    fn id(&mut self, route: Route, received_at: Option<IpAddr>) -> u64 {
        self.clock += 1;
        if let Some(id) = self.ids.get(&route) {
            let entry = self.routes.get_mut(id).expect("两表一致");
            entry.used = self.clock;
            if entry.incoming && received_at.is_some() {
                entry.reply_from = received_at;
            }
            return *id;
        }
        if self.routes.len() >= MAX_ROUTES {
            self.evict();
        }
        // 编号不复用，旧连接不会错误地指向新路由
        let id = self.next;
        self.next += 1;
        self.ids.insert(route, id);
        let (incoming, created) = (received_at.is_some(), Instant::now());
        let entry = Entry {
            route,
            used: self.clock,
            reply_from: received_at,
            incoming,
            confirmed: !incoming,
            created,
        };
        self.routes.insert(id, entry);
        id
    }

    /// 先回收未确认的来源，再回收最久未使用的。正在使用的连接因此不会被伪造的来源挤掉。
    fn evict(&mut self) {
        let mut ages: Vec<_> = self.routes.iter().map(|(id, e)| (e.confirmed, e.used, *id)).collect();
        ages.sort_unstable();
        for (_, _, id) in &ages[..ages.len() / 4] {
            if let Some(entry) = self.routes.remove(id) {
                self.ids.remove(&entry.route);
            }
        }
    }
}

pub struct Mux {
    /// 同一编号可能有两个套接字：端口相同，其中一个绑定到物理网卡。
    socks: RwLock<Arc<Vec<Arc<Phys>>>>,
    /// IPv4 和 IPv6 公网流量的出口。
    exits: RwLock<[Exit; 2]>,
    next_sock: Mutex<SockId>,
    routes: Mutex<RouteTable>,
    relays: RwLock<HashMap<u32, mpsc::Sender<Bytes>>>,
    next_relay: AtomicU32,
    injected: Mutex<VecDeque<(SocketAddr, Bytes)>>,
    recv_waker: Mutex<Option<Waker>>,
    probes: mpsc::Sender<ProbeIn>,
    /// 测试用：模拟链路中断。
    blocked: RwLock<HashSet<Route>>,
    /// 探测包最近发往的 IP，用于判断本机是否联系过某个 IP。
    probed: Mutex<HashMap<IpAddr, Instant>>,
    local: SocketAddr,
}

impl fmt::Debug for Mux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mux").field("local", &self.local).finish_non_exhaustive()
    }
}

/// `egress` 不为空时只从该网卡收发，`addr` 只用其中的端口。`share` 为占用同一端口的其他套接字。
pub(crate) fn bind_udp(
    mut addr: SocketAddr,
    egress: Option<&Egress>,
    share: &[Arc<Phys>],
) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, SockRef, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    // 系统默认值较小，突发流量时容易丢包。超过系统上限时按上限设置
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
    if let Some(e) = egress {
        addr = e.prepare(&SockRef::from(&s), addr.port())?;
    }
    if share.is_empty() {
        s.bind(&addr.into())?;
        return Ok(s.into());
    }
    // 只在绑定时允许共用端口，之后立即取消，以免其他程序也能占用
    let set = |on| share.iter().try_for_each(|p| reuse(&SockRef::from(&p.io), on));
    let bound = set(true).and_then(|()| reuse(&SockRef::from(&s), true)).and_then(|()| s.bind(&addr.into()));
    set(false)?;
    bound?;
    reuse(&SockRef::from(&s), false)?;
    Ok(s.into())
}

fn reuse(s: &socket2::SockRef<'_>, on: bool) -> io::Result<()> {
    // macOS 上两个套接字绑定完全相同的地址时需要 SO_REUSEPORT
    #[cfg(target_os = "macos")]
    s.set_reuse_port(on)?;
    s.set_reuse_address(on)
}

fn route_id(virt: SocketAddr) -> Option<u64> {
    let SocketAddr::V6(v6) = virt else { return None };
    Some(u128::from(*v6.ip()) as u64)
}

impl Mux {
    /// `addrs` 依次绑定为套接字 0、1……
    pub fn bind(addrs: &[SocketAddr]) -> io::Result<(Arc<Self>, mpsc::Receiver<ProbeIn>)> {
        let (probes, rx) = mpsc::channel(1024);
        let mut mux = Self {
            socks: Default::default(),
            exits: Default::default(),
            next_sock: Default::default(),
            routes: Default::default(),
            relays: Default::default(),
            next_relay: Default::default(),
            injected: Default::default(),
            recv_waker: Default::default(),
            probes,
            blocked: Default::default(),
            probed: Default::default(),
            local: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
        };
        for addr in addrs {
            mux.add_socket(*addr)?;
        }
        let port = mux.socket_addr(0).map_or(0, |a| a.port());
        // 报告为 IPv6，noq 才会接受虚拟 IPv6 地址。
        mux.local.set_port(port);
        Ok((Arc::new(mux), rx))
    }

    /// 可在运行中调用。新套接字立即参与收发，不影响已有连接。
    /// 绕过代理期间新开的套接字只用于联系公网地址，直接绑定到物理网卡。
    pub fn add_socket(&self, addr: SocketAddr) -> io::Result<SockId> {
        let exit = self.exit(addr.is_ipv6());
        match exit {
            Exit::Via(e) if !BY_SOURCE && addr.ip().is_unspecified() => self.add(addr, Some(&e), false),
            _ => self.add(addr, None, false),
        }
    }

    /// 打开固定从 `egress` 收发的套接字，为空时固定由系统路由决定，都不受当前出口的影响。
    /// 用于比较两种出口是否可用。
    pub fn add_fixed_socket(&self, v6: bool, egress: Option<&Egress>) -> io::Result<SockId> {
        let any = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        self.add(SocketAddr::new(any, 0), egress, true)
    }

    fn add(&self, addr: SocketAddr, egress: Option<&Egress>, fixed: bool) -> io::Result<SockId> {
        let sock = bind_udp(addr, egress, &[])?;
        let mut next = self.next_sock.lock().unwrap();
        let id = *next;
        *next += 1;
        let phys = Phys::new(id, sock, egress.is_some(), fixed)?;
        self.edit_sockets(|list| list.push(phys));
        Ok(id)
    }

    fn edit_sockets(&self, f: impl FnOnce(&mut Vec<Arc<Phys>>)) {
        let mut socks = self.socks.write().unwrap();
        let mut list = (**socks).clone();
        f(&mut list);
        *socks = Arc::new(list);
        drop(socks);
        self.wake();
    }

    /// 某个地址族的公网流量的出口。
    pub fn exit(&self, v6: bool) -> Exit {
        self.exits.read().unwrap()[usize::from(v6)].clone()
    }

    /// 改变公网流量的出口。已有套接字的端口不变，私有地址仍由系统路由决定。
    /// 无法绑定到网卡时返回错误，出口不变。
    pub fn set_exit(&self, v6: bool, exit: Exit) -> io::Result<()> {
        let old = self.exit(v6);
        if old == exit {
            return Ok(());
        }
        if let (Exit::Via(a), Exit::Via(b)) = (&old, &exit)
            && a.same_interface(b)
        {
            self.exits.write().unwrap()[usize::from(v6)] = exit;
            return Ok(());
        }
        let same = |p: &Phys| p.io.local_addr().is_ok_and(|a| a.is_ipv6() == v6);
        let current = self.socks.read().unwrap().clone();
        // 绕过期间单独打开的套接字没有对应的系统套接字，保留到用完为止
        let plain: Vec<_> = current.iter().filter(|p| same(p) && !p.bound && !p.fixed).cloned().collect();
        let twins = |p: &Phys| p.bound && plain.iter().any(|q| q.id == p.id);
        let mut fresh = Vec::new();
        if let Exit::Via(e) = &exit
            && !BY_SOURCE
        {
            for p in &plain {
                let share: Vec<_> = current.iter().filter(|q| q.id == p.id).cloned().collect();
                let twin = bind_udp(p.io.local_addr()?, Some(e), &share)?;
                fresh.push(Phys::new(p.id, twin, true, false)?);
            }
        }
        self.edit_sockets(|list| {
            list.retain(|p| !twins(p));
            list.extend(fresh);
        });
        self.exits.write().unwrap()[usize::from(v6)] = exit;
        Ok(())
    }

    /// 选择发往 `to` 的套接字和源地址。`reply_from` 为对方先发起时所用的本机地址。
    /// 返回 `None` 时应丢弃。
    fn pick(&self, sock: SockId, to: IpAddr, reply_from: Option<IpAddr>) -> Option<Pick> {
        let socks = self.socks.read().unwrap();
        let mut found = socks.iter().filter(|p| p.id == sock);
        let first = found.next()?;
        if first.fixed {
            return Some(Pick { phys: first.clone(), source: None, strict: false });
        }
        let public = is_public(to);
        let exits = self.exits.read().unwrap();
        let via = match &exits[usize::from(to.is_ipv6())] {
            // 从哪块网卡收到，就从哪块网卡回应
            Exit::Via(e) if reply_from.map_or(public, |ip| e.ips.contains(&ip)) => Some(e.ip),
            Exit::Blocked if public && reply_from.is_none() => return None,
            _ => None,
        };
        let phys = if first.bound == via.is_some() { first } else { found.next().unwrap_or(first) };
        let strict = BY_SOURCE && via.is_some();
        let source = reply_from.or(via.filter(|_| strict));
        Some(Pick { phys: phys.clone(), source, strict })
    }

    pub fn remove_sockets(&self, ids: &HashSet<SockId>) {
        let mut socks = self.socks.write().unwrap();
        let list = socks.iter().filter(|p| !ids.contains(&p.id)).cloned().collect();
        *socks = Arc::new(list);
    }

    pub fn socket_addr(&self, id: SockId) -> Option<SocketAddr> {
        self.phys(id)?.io.local_addr().ok()
    }

    pub fn socket_count(&self) -> usize {
        self.socks.read().unwrap().len()
    }

    fn phys(&self, id: SockId) -> Option<Arc<Phys>> {
        self.socks.read().unwrap().iter().find(|p| p.id == id).cloned()
    }

    fn wake(&self) {
        if let Some(w) = self.recv_waker.lock().unwrap().take() {
            w.wake();
        }
    }

    /// 取得某条路由的虚拟地址，供 `connect` 和 `open_path` 使用。
    pub fn virt(&self, route: Route) -> SocketAddr {
        self.virt_at(route, None)
    }

    fn virt_at(&self, route: Route, received_at: Option<IpAddr>) -> SocketAddr {
        let id = self.routes.lock().unwrap().id(route, received_at);
        let ip = Ipv6Addr::from((0xfdff_6f66_6c00_0000u128 << 64) | id as u128);
        SocketAddrV6::new(ip, 1, 0, 0).into()
    }

    /// 对方已在该地址上完成握手或路径验证，来源不是伪造的。
    pub(crate) fn confirm(&self, virt: SocketAddr) {
        let mut routes = self.routes.lock().unwrap();
        if let Some(e) = route_id(virt).and_then(|id| routes.routes.get_mut(&id)) {
            e.confirmed = true;
        }
    }

    pub fn route_of(&self, virt: SocketAddr) -> Option<Route> {
        self.routes.lock().unwrap().routes.get(&route_id(virt)?).map(|e| e.route)
    }

    /// 网络变化后，原来的本机地址可能已不适用，改由系统选择，直到再次收到对方的包。
    pub fn network_changed(&self) {
        self.routes.lock().unwrap().routes.values_mut().for_each(|e| e.reply_from = None);
    }

    /// 登记一条转发通道，发往它的包会交给 `tx`。
    pub fn add_relay(&self, via: PublicKey, member: bool, tx: mpsc::Sender<Bytes>) -> Route {
        let id = self.next_relay.fetch_add(1, Ordering::Relaxed);
        self.relays.write().unwrap().insert(id, tx);
        Route::Relay { id, via, member }
    }

    /// 登记一条 TCP 连接，发往它的包会交给 `tx`。
    pub fn add_stream(&self, addr: SocketAddr, tx: mpsc::Sender<Bytes>) -> Route {
        let id = self.next_relay.fetch_add(1, Ordering::Relaxed);
        self.relays.write().unwrap().insert(id, tx);
        Route::Tcp { id, addr }
    }

    pub fn remove_relay(&self, route: Route) {
        if let Route::Relay { id, .. } | Route::Tcp { id, .. } = route {
            self.relays.write().unwrap().remove(&id);
        }
    }

    /// 把经转发收到的 QUIC 包交给 noq。
    pub fn inject(&self, route: Route, data: Bytes) {
        if self.is_blocked(&route) {
            return;
        }
        let virt = self.virt(route);
        let mut q = self.injected.lock().unwrap();
        if q.len() < MAX_INJECTED {
            q.push_back((virt, data));
        }
        drop(q);
        self.wake();
    }

    pub fn send_probe(&self, sock: SockId, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        if self.is_blocked(&Route::Direct { sock, addr: to }) {
            return Ok(());
        }
        let Some(Pick { phys, source, .. }) = self.pick(sock, to.ip(), None) else {
            return match self.phys(sock) {
                Some(_) => Ok(()),
                None => Err(io::ErrorKind::NotFound.into()),
            };
        };
        {
            let mut probed = self.probed.lock().unwrap();
            if probed.len() >= MAX_PROBED {
                probed.retain(|_, t| t.elapsed() < CONTACT_MEMORY);
                if probed.len() >= MAX_PROBED {
                    probed.clear();
                }
            }
            probed.insert(to.ip().to_canonical(), Instant::now());
        }
        if source.is_none() {
            return phys.io.try_send_to(data, to).map(|_| ());
        }
        let out =
            udp::Transmit { destination: to, ecn: None, contents: data, segment_size: None, src_ip: source };
        phys.io.try_io(Interest::WRITABLE, || phys.state.try_send((&phys.io).into(), &out))
    }

    /// 本机在 `before` 之前是否可能向 `ip` 发过包，经此 IP 的 NAT 过滤因而可能已经放行。
    /// 无法确定时按联系过处理，因此只会多报。
    pub fn contacted(&self, ip: IpAddr, before: Instant) -> bool {
        let ip = ip.to_canonical();
        let routes = self.routes.lock().unwrap();
        // 本机发起的路由一律算作联系过；对方发起的，只算 `before` 之前建立的
        let routed = routes.routes.values().any(|e| match e.route {
            Route::Direct { addr, .. } => {
                addr.ip().to_canonical() == ip && (!e.incoming || e.created < before)
            }
            _ => false,
        });
        drop(routes);
        routed || self.probed.lock().unwrap().get(&ip).is_some_and(|t| t.elapsed() < CONTACT_MEMORY)
    }

    pub fn set_blocked(&self, route: Route, blocked: bool) {
        let mut b = self.blocked.write().unwrap();
        if blocked {
            b.insert(route);
        } else {
            b.remove(&route);
        }
    }

    fn is_blocked(&self, route: &Route) -> bool {
        self.blocked.read().unwrap().contains(route)
    }

    /// 从一批收到的数据中摘走探测包，并把来源换成虚拟地址。返回是否还有 QUIC 数据。
    fn filter(&self, sock: SockId, bufs: &mut [IoSliceMut<'_>], metas: &mut [RecvMeta]) -> bool {
        let mut any = false;
        for (buf, meta) in bufs.iter_mut().zip(metas) {
            let mut from = meta.addr;
            if let SocketAddr::V6(v6) = &mut from {
                v6.set_flowinfo(0);
            }
            let route = Route::Direct { sock, addr: from };
            let blocked = self.is_blocked(&route);
            meta.len = extract_probes(buf, meta.len, meta.stride, |p| {
                if !blocked {
                    // 队列满时丢弃，探测包会重发
                    let _ = self.probes.try_send(ProbeIn { sock, from, data: Bytes::copy_from_slice(p) });
                }
            });
            let received_at = meta.dst_ip.take();
            if blocked {
                meta.len = 0;
            } else if meta.len > 0 {
                meta.addr = self.virt_at(route, received_at);
                any = true;
            }
        }
        any
    }
}

/// 一个缓冲区可能含多个合并接收（GRO）的包，探测包也可能混在其中。
/// 摘出探测包，把其余的包前移，返回剩余长度。
fn extract_probes(buf: &mut [u8], len: usize, stride: usize, mut on_probe: impl FnMut(&[u8])) -> usize {
    let stride = stride.max(1);
    let (mut read, mut write) = (0, 0);
    while read < len {
        let n = stride.min(len - read);
        if probe::is_probe(buf[read]) {
            on_probe(&buf[read..read + n]);
        } else {
            if read != write {
                buf.copy_within(read..read + n, write);
            }
            write += n;
        }
        read += n;
    }
    write
}

/// 交给 noq 的套接字对象。
#[derive(Debug)]
pub struct MuxSocket {
    mux: Arc<Mux>,
    next: usize,
}

impl MuxSocket {
    pub fn new(mux: Arc<Mux>) -> Self {
        Self { mux, next: 0 }
    }
}

impl noq::AsyncUdpSocket for MuxSocket {
    fn create_sender(&self) -> Pin<Box<dyn noq::UdpSender>> {
        Box::pin(MuxSender { mux: self.mux.clone(), writable: None })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // 先登记唤醒再检查队列，避免遗漏刚注入的数据
        *self.mux.recv_waker.lock().unwrap() = Some(cx.waker().clone());
        {
            let mut q = self.mux.injected.lock().unwrap();
            let mut n = 0;
            while n < bufs.len().min(meta.len()) {
                let Some((virt, data)) = q.pop_front() else { break };
                if data.len() > bufs[n].len() {
                    continue;
                }
                bufs[n][..data.len()].copy_from_slice(&data);
                meta[n] = RecvMeta::default();
                (meta[n].addr, meta[n].len, meta[n].stride) = (virt, data.len(), data.len());
                n += 1;
            }
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
        }
        let socks = self.mux.socks.read().unwrap().clone();
        // 限制单次循环，防止大量探测包独占执行器
        let mut budget = 64;
        for i in 0..socks.len() {
            let idx = (self.next + i) % socks.len();
            let phys = &socks[idx];
            while let Poll::Ready(Ok(())) = phys.io.poll_recv_ready(cx) {
                if budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                budget -= 1;
                match phys.io.try_io(Interest::READABLE, || phys.state.recv((&phys.io).into(), bufs, meta)) {
                    Ok(n) => {
                        if self.mux.filter(phys.id, &mut bufs[..n], &mut meta[..n]) {
                            self.next = idx + 1;
                            return Poll::Ready(Ok(n));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    // 例如 Windows 上对端端口不可达，不应影响其他路径
                    Err(e) => tracing::debug!("套接字 {} 接收错误：{e}", phys.id),
                }
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.mux.local)
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        let socks = self.mux.socks.read().unwrap();
        socks.iter().map(|p| p.state.gro_segments()).max().unwrap_or(NonZeroUsize::MIN)
    }

    fn may_fragment(&self) -> bool {
        self.mux.socks.read().unwrap().iter().any(|p| p.state.may_fragment())
    }
}

type WritableFut = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct MuxSender {
    mux: Arc<Mux>,
    writable: Option<(Arc<Phys>, WritableFut)>,
}

impl fmt::Debug for MuxSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MuxSender")
    }
}

impl noq::UdpSender for MuxSender {
    /// 除“暂不可写”外的错误一律当作丢包，由 QUIC 处理，不能让一条坏路径关闭整个端点。
    fn poll_send(
        mut self: Pin<&mut Self>,
        t: &udp::Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let id = route_id(t.destination);
        let found = id.and_then(|id| {
            let table = self.mux.routes.lock().unwrap();
            table.routes.get(&id).map(|e| (e.route, e.reply_from))
        });
        let Some((route, reply_from)) = found else { return Poll::Ready(Ok(())) };
        if self.mux.is_blocked(&route) {
            return Poll::Ready(Ok(()));
        }
        match route {
            Route::Relay { id, .. } | Route::Tcp { id, .. } => {
                if let Some(tx) = self.mux.relays.read().unwrap().get(&id) {
                    for seg in t.contents.chunks(t.segment_size.unwrap_or(t.contents.len()).max(1)) {
                        let _ = tx.try_send(Bytes::copy_from_slice(seg));
                    }
                }
                Poll::Ready(Ok(()))
            }
            Route::Direct { sock, addr } => {
                let Some(Pick { phys, source, strict }) = self.mux.pick(sock, addr.ip(), reply_from) else {
                    return Poll::Ready(Ok(()));
                };
                let mut out = udp::Transmit {
                    destination: addr,
                    ecn: t.ecn,
                    contents: t.contents,
                    segment_size: t.segment_size,
                    src_ip: source,
                };
                loop {
                    match phys.io.try_io(Interest::WRITABLE, || phys.state.try_send((&phys.io).into(), &out))
                    {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        // 该本机地址可能刚刚消失。绕过代理时不能改由系统选择，否则会进入代理
                        Err(_) if out.src_ip.is_some() && !strict => {
                            out.src_ip = None;
                            continue;
                        }
                        Err(e) => {
                            tracing::trace!("发送到 {addr} 失败：{e}");
                            return Poll::Ready(Ok(()));
                        }
                        Ok(()) => return Poll::Ready(Ok(())),
                    }
                    if self.writable.as_ref().is_none_or(|w| !Arc::ptr_eq(&w.0, &phys)) {
                        let phys = phys.clone();
                        self.writable =
                            Some((phys.clone(), Box::pin(async move { phys.io.writable().await })));
                    }
                    let res = ready!(self.writable.as_mut().unwrap().1.as_mut().poll(cx));
                    self.writable = None;
                    if res.is_err() {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        let socks = self.mux.socks.read().unwrap();
        socks.first().map_or(NonZeroUsize::MIN, |p| p.state.max_gso_segments())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_are_removed_from_coalesced_buffers() {
        // 5 个包合并接收：QUIC、探测、QUIC、探测、较短的 QUIC
        let mut buf = vec![];
        for (first, n) in [(0xc0, 4), (0x03, 4), (0x41, 4), (0x04, 4), (0x42, 2)] {
            buf.push(first);
            buf.resize(buf.len() + n - 1, first);
        }
        let total = buf.len();
        let mut probes = vec![];
        let left = extract_probes(&mut buf, total, 4, |p| probes.push(p.to_vec()));
        assert_eq!(probes, vec![vec![0x03; 4], vec![0x04; 4]]);
        assert_eq!(&buf[..left], [[0xc0; 4].as_slice(), &[0x41; 4], &[0x42; 2]].concat());
    }

    #[tokio::test]
    async fn virtual_addresses_are_stable() {
        let (mux, _rx) = Mux::bind(&["127.0.0.1:0".parse().unwrap()]).unwrap();
        let a = Route::Direct { sock: 0, addr: "1.1.1.1:1".parse().unwrap() };
        let b = Route::Direct { sock: 1, addr: "1.1.1.1:1".parse().unwrap() };
        let (tx, _rx2) = mpsc::channel(1);
        let c = mux.add_relay(PublicKey::from_bytes([7; 32]), false, tx);
        for r in [a, b, c, a] {
            assert_eq!(mux.route_of(mux.virt(r)), Some(r));
        }
        assert_ne!(mux.virt(a), mux.virt(b));
        // 大量陌生来源不会耗尽条目，也不会影响正在使用的路由
        let old = Route::Direct { sock: 0, addr: "2.2.2.2:2".parse().unwrap() };
        let (virt_a, virt_old) = (mux.virt(a), mux.virt(old));
        for i in 0..MAX_ROUTES as u32 * 2 {
            let ip = std::net::Ipv4Addr::from(0x0300_0000 + i);
            mux.virt(Route::Direct { sock: 0, addr: (ip, 9).into() });
            mux.virt(a);
        }
        assert_eq!(mux.route_of(virt_a), Some(a));
        assert_eq!(mux.route_of(virt_old), None);
        assert!(mux.routes.lock().unwrap().routes.len() <= MAX_ROUTES);
    }

    /// 伪造来源的大量小包不能挤掉已完成握手、暂时没有收到包的连接。
    #[tokio::test]
    async fn spoofed_sources_do_not_evict_connections() {
        let (mux, _rx) = Mux::bind(&["127.0.0.1:0".parse().unwrap()]).unwrap();
        let here = Some("127.0.0.1".parse().unwrap());
        let peer = Route::Direct { sock: 0, addr: "1.1.1.1:1".parse().unwrap() };
        let virt = mux.virt_at(peer, here);
        mux.confirm(virt);
        for i in 0..MAX_ROUTES as u32 * 3 {
            let ip = std::net::Ipv4Addr::from(0x0300_0000 + i);
            mux.virt_at(Route::Direct { sock: 0, addr: (ip, 9).into() }, here);
        }
        assert_eq!(mux.route_of(virt), Some(peer));
        assert_eq!(mux.virt_at(peer, here), virt, "编号不变，连接不会中断");
        assert!(mux.routes.lock().unwrap().routes.len() <= MAX_ROUTES);
    }

    #[tokio::test]
    async fn contacted_addresses() {
        let (mux, _rx) = Mux::bind(&["127.0.0.1:0".parse().unwrap()]).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let before = Instant::now();
        // 本机发起的路由和探测包都算联系过
        mux.virt(Route::Direct { sock: 0, addr: "1.1.1.1:1".parse().unwrap() });
        let _ = mux.send_probe(0, "127.0.0.2:9".parse().unwrap(), b"x");
        assert!(mux.contacted(ip("1.1.1.1"), before));
        assert!(mux.contacted(ip("127.0.0.2"), before));
        assert!(mux.contacted(ip("::ffff:1.1.1.1"), before));
        assert!(!mux.contacted(ip("2.2.2.2"), before));
        // 对方发起的，只算检查开始之前建立的
        mux.virt_at(Route::Direct { sock: 0, addr: "3.3.3.3:3".parse().unwrap() }, Some(ip("127.0.0.1")));
        assert!(!mux.contacted(ip("3.3.3.3"), before));
        assert!(mux.contacted(ip("3.3.3.3"), Instant::now() + Duration::from_secs(1)));
    }

    /// 用回环网卡代替物理网卡：公网地址改由它发出，私有地址不变，端口始终相同。
    #[tokio::test]
    async fn public_traffic_leaves_through_the_chosen_interface() {
        let (mux, mut probes) = Mux::bind(&["0.0.0.0:0".parse().unwrap()]).unwrap();
        let port = mux.socket_addr(0).unwrap().port();
        let lo = if_addrs::get_if_addrs().unwrap().into_iter().find(|i| i.is_loopback() && i.ip().is_ipv4());
        let lo = lo.unwrap();
        let egress =
            Egress { name: lo.name.clone(), index: lo.index.unwrap(), ip: lo.ip(), ips: vec![lo.ip()] };
        let (public, private) = ("8.8.8.8".parse().unwrap(), "192.168.1.1".parse().unwrap());
        let via = |to, from| mux.pick(0, to, from).map(|p| p.phys.bound || p.strict);
        assert_eq!(via(public, None), Some(false));

        mux.set_exit(false, Exit::Via(egress.clone())).unwrap();
        assert_eq!(via(public, None), Some(true));
        assert_eq!(via(private, None), Some(false));
        // 从哪块网卡收到，就从哪块回应
        assert_eq!(via(public, Some(private)), Some(false));
        assert_eq!(via(private, Some(egress.ip)), Some(true));
        assert!(mux.socks.read().unwrap().iter().all(|p| p.io.local_addr().unwrap().port() == port));
        // 其他程序不能占用同一端口
        assert!(std::net::UdpSocket::bind(("0.0.0.0", port)).is_err());

        // 两个套接字中无论哪个收到，编号都不变
        let mut socket = MuxSocket::new(mux.clone());
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut receive = async || {
            peer.send_to(&[0x03; 40], ("127.0.0.1", port)).unwrap();
            let pump = std::future::poll_fn(|cx| {
                let mut buf = [0; 2048];
                let mut bufs = [IoSliceMut::new(&mut buf)];
                noq::AsyncUdpSocket::poll_recv(&mut socket, cx, &mut bufs, &mut [RecvMeta::default()])
            });
            let got = tokio::select! {
                p = probes.recv() => p,
                _ = pump => None,
                () = tokio::time::sleep(Duration::from_secs(5)) => None,
            };
            assert_eq!(got.map(|p| p.sock), Some(0));
        };
        receive().await;
        mux.set_exit(false, Exit::Blocked).unwrap();
        assert!(mux.pick(0, public, None).is_none());
        assert_eq!(mux.socket_count(), 1);
        receive().await;
        mux.set_exit(false, Exit::System).unwrap();
        assert_eq!(via(public, None), Some(false));
    }
}
