//! 端到端加密的协调：构造、发送和处理 `Introduction`（设计文档 6.4、6.5）。

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_identity::{NodeRef, PublicKey, Standing, random, record::RelayMode};
use ofl_nat::NatBehavior;
use ofl_proto::{
    introduction::{Introduction, MAX_CANDIDATES, MAX_RELAYS, Purpose, RelayOffer},
    probe::SessionId,
};
use tokio::sync::mpsc;

use crate::{Inner, egress, helper::Helper, network::now_unix, session::Session};

/// 协调内容的有效时间，容忍双方的时钟误差。
const FRESH: u64 = 600;
/// 记住已处理的会话 ID，须长于上面的有效时间。
const REMEMBER: Duration = Duration::from_secs(1300);
const MAX_SEEN: usize = 16_384;
/// 端口增量不超过此值，才认为有规律。
const MAX_STEP: i32 = 16;

/// 协调内容经由何处送达，回复沿原路返回。
#[derive(Clone)]
pub enum Carrier {
    Helper(Arc<Helper>, u64),
    Link(Arc<Session>),
}

impl Carrier {
    fn reply(&self, payload: Vec<u8>) -> bool {
        match self {
            Self::Helper(h, to) => h.reply(*to, payload),
            Self::Link(s) => s.introduce(payload),
        }
    }
}

/// 对协调请求的答复。
pub enum Reply {
    Answer(Box<Introduction>),
    /// 某个协助者找不到对方。
    NotFound,
}

/// 本机的 NAT 情况和候选地址。
#[derive(Debug, Clone, PartialEq)]
pub struct Local {
    pub nat: NatBehavior,
    pub candidates: Vec<SocketAddr>,
    /// 端口有规律递增时的增量，以及最近一次得到的外部地址。
    pub step: i32,
    pub last_port: Option<SocketAddr>,
}

impl Inner {
    /// 记录会话 ID，返回是否首次见到。
    fn first_seen(&self, session: SessionId) -> bool {
        let mut seen = self.seen.lock().unwrap();
        if seen.len() >= MAX_SEEN {
            seen.retain(|_, t| t.elapsed() < REMEMBER);
        }
        seen.len() < MAX_SEEN && seen.insert(session, Instant::now()).is_none_or(|t| t.elapsed() >= REMEMBER)
    }

    /// 处理发给本机的协调内容。解密、验证签名和成员身份后才会响应。
    pub fn on_introduction(self: &Arc<Self>, payload: &[u8], carrier: Carrier) {
        let me = self.networks.me();
        let Some((from, intro)) = Introduction::open(&me, self.networks.secret(), payload) else {
            tracing::debug!("忽略无法解密或签名无效的协调内容");
            return;
        };
        let Some(network) = PublicKey::from_slice(&intro.network) else { return };
        if from == me || intro.time.abs_diff(now_unix()) > FRESH {
            tracing::debug!("忽略过期的协调内容，请检查双方的系统时间");
            return;
        }
        // 对方可能刚加入，本机还没有它的证书
        self.ingest(&network, &intro.credential, None);
        let standing = self.networks.with(&network, |n| n.view.standing(&from));
        if standing != Some(Standing::Member) {
            tracing::debug!("忽略非成员 {from:?} 的协调请求：{standing:?}");
            return;
        }
        let Ok(session) = intro.session() else { return };
        if intro.purpose() == Purpose::Answer {
            let waiting = self.offers.lock().unwrap().get(&session).cloned();
            if let Some((peer, tx)) = waiting
                && peer == from
            {
                let _ = tx.try_send(Reply::Answer(Box::new(intro)));
            }
            return;
        }
        if !self.first_seen(session) {
            return;
        }
        let peer = self.peer(from);
        if peer.is_client() {
            // 服务端一侧不能新增路径，只能请本机来做（设计文档 3.3）
            peer.on_ask(intro.connected);
        } else if intro.purpose() == Purpose::Offer {
            let inner = self.clone();
            self.spawn(async move { inner.answer(from, network, intro, carrier).await });
        }
    }

    pub fn on_introduce_failed(&self, session: &SessionId) {
        if let Some((_, tx)) = self.offers.lock().unwrap().get(session) {
            let _ = tx.try_send(Reply::NotFound);
        }
    }

    /// 回复对方的请求，并配合打洞和转发。
    async fn answer(
        self: Arc<Self>,
        from: PublicKey,
        network: PublicKey,
        offer: Introduction,
        carrier: Carrier,
    ) {
        let relay_only = offer.relay_only;
        let local = self.local().await;
        let relay = self.pick_relay(&from, &offer.relays).await;
        let answer = Introduction {
            purpose: Purpose::Answer.into(),
            session: offer.session.clone(),
            relays: relay.iter().map(|r| r.0.clone()).collect(),
            ..self.introduction(&network, &local)
        };
        let Some(sealed) = self.seal(&from, &network, &answer) else { return };
        if !carrier.reply(sealed) {
            return;
        }
        let relaying = async {
            if let Some((offer, helper)) = relay {
                helper.open_relay(offer.ticket).await;
            }
        };
        let punching = async {
            if !relay_only {
                crate::punch::punch(self.clone(), from, &offer, &offer, &local).await;
            }
        };
        tokio::join!(punching, relaying);
    }

    /// 从对方提供的转发方案中选出本机也能使用的一个：同网络设备优先，其次按两端延迟之和从小到大
    /// （设计文档 6.9）。
    async fn pick_relay(
        self: &Arc<Self>,
        peer: &PublicKey,
        offers: &[RelayOffer],
    ) -> Option<(RelayOffer, Arc<Helper>)> {
        let mode = self.relay_mode(peer);
        let mut offers: Vec<_> = offers.iter().take(MAX_RELAYS).collect();
        offers.sort_by_key(|o| {
            let mine =
                o.via.as_ref().and_then(|v| v.key()).and_then(|id| self.helper(&id)).map(|h| rtt_ms(&h));
            // 本机没有驻留的节点，延迟未知，假定与对方相同
            let theirs = o.rtt_ms.max(1);
            (!o.member, theirs.saturating_add(mine.unwrap_or(theirs)))
        });
        for offer in offers {
            let Some(via) = offer.via.as_ref() else { continue };
            let allowed = match offer.member {
                true => mode <= RelayMode::Members,
                false => mode == RelayMode::Any,
            };
            let Some(id) = via.key().filter(|_| allowed && offer.ticket.len() == 16) else { continue };
            // 在 NAT 之后的转发者，连接前要先经介绍人通知它
            let limit = match offer.introducer.clone().filter(|_| !offer.member) {
                Some(introducer) => {
                    self.learn_introducer(id, introducer);
                    Duration::from_secs(8)
                }
                None => Duration::from_secs(3),
            };
            let helper = match self.helper(&id) {
                Some(h) => Some(h),
                // 本机没有驻留在该节点，临时连接
                None if !offer.member => self.guest(via, limit).await,
                None => None,
            };
            if let Some(h) = helper.filter(|h| h.relay && h.is_member() == offer.member) {
                return Some((offer.clone(), h));
            }
        }
        None
    }

    /// 本机可用的转发方案：同网络设备优先，其次是节点。
    pub fn relay_offers(&self, peer: &PublicKey) -> Vec<RelayOffer> {
        let mode = self.relay_mode(peer);
        if mode == RelayMode::Any {
            self.keep_introduced_relay();
        }
        let mut helpers: Vec<_> = self
            .helpers()
            .into_iter()
            .filter(|h| h.relay && h.id != *peer)
            .filter(|h| if h.is_member() { mode <= RelayMode::Members } else { mode == RelayMode::Any })
            .filter(|h| !self.relay_failed(&h.id))
            .collect();
        helpers.sort_by_key(|h| (!h.is_member(), rtt_ms(h)));
        let offer = |h: &Arc<Helper>| RelayOffer {
            ticket: random::<16>().to_vec(),
            via: Some(h.node.clone().unwrap_or_else(|| NodeRef::new(h.id, Vec::new(), String::new()))),
            member: h.is_member(),
            rtt_ms: rtt_ms(h),
            introducer: if h.is_member() { None } else { self.introducer(&h.id) },
        };
        helpers.iter().take(MAX_RELAYS).map(offer).collect()
    }

    pub fn introduction(&self, network: &PublicKey, local: &Local) -> Introduction {
        let me = self.networks.me();
        Introduction {
            candidates: local.candidates.iter().map(ToString::to_string).collect(),
            nat: local.nat.into(),
            port_step: local.step,
            last_port: local.last_port.map(|a| a.to_string()).unwrap_or_default(),
            time: now_unix(),
            network: network.as_bytes().to_vec(),
            credential: self.networks.with(network, |n| n.view.credential(&n.set, &me)).unwrap_or_default(),
            ..Default::default()
        }
    }

    pub fn seal(&self, to: &PublicKey, network: &PublicKey, intro: &Introduction) -> Option<Vec<u8>> {
        let box_key = self.networks.with(network, |n| n.view.members.get(to).map(|m| m.box_key))??;
        intro.seal(&self.device, to, &box_key)
    }

    /// 经所有可用途径发送，返回发出的数量。
    pub fn send_introduction(
        &self,
        to: &PublicKey,
        network: &PublicKey,
        session: SessionId,
        sealed: &[u8],
        helpers: &[Arc<Helper>],
    ) -> usize {
        let mut sent = 0;
        if let Some(link) = self.existing_peer(to).and_then(|p| p.live_link()) {
            sent += usize::from(link.introduce(sealed.to_vec()));
        }
        for h in helpers.iter().filter(|h| h.id != *to) {
            let tokens = self.tokens_of(to, network, h);
            if !tokens.is_empty() && h.introduce(tokens, sealed.to_vec(), session) {
                sent += 1;
            }
        }
        sent
    }

    pub fn expect_answer(&self, session: SessionId, from: PublicKey) -> mpsc::Receiver<Reply> {
        let (tx, rx) = mpsc::channel(16);
        self.offers.lock().unwrap().insert(session, (from, tx));
        rx
    }

    pub fn forget_offer(&self, session: &SessionId) {
        self.offers.lock().unwrap().remove(session);
    }

    /// 汇总各协助者的观测结果，判断 NAT 行为并列出候选地址。
    pub async fn local(self: &Arc<Self>) -> Local {
        let helpers = self.helpers();
        let observed: Vec<_> = helpers.iter().flat_map(|h| h.observed.lock().unwrap().clone()).collect();
        // 驻留在本机自己的节点上时，看到的是回环地址，没有参考价值
        let bound = self.transport.mux.socket_addr(0).is_some_and(|a| !a.ip().is_unspecified());
        let observed: Vec<_> =
            observed.into_iter().map(|o| o.seen).filter(|a| bound || !a.ip().is_loopback()).collect();
        // 同一局域网的设备看到的是私有地址，不能用来判断 NAT 的映射方式
        let public =
            |a: &SocketAddr| self.config.allow_private || ofl_nat::is_public(a.ip()) || a.ip().is_loopback();
        let v4: Vec<_> = observed.iter().filter(|a| a.is_ipv4() && public(a)).copied().collect();
        let nat = ofl_nat::classify(&v4);
        let mut candidates = self.local_addresses();
        candidates.extend(self.mapped.borrow().iter());
        candidates.extend(&observed);
        let mut unique = Vec::new();
        for c in candidates {
            if !unique.contains(&c) {
                unique.push(c);
            }
        }
        unique.truncate(MAX_CANDIDATES);
        let mut local = Local { nat, candidates: unique, step: 0, last_port: None };
        if nat == NatBehavior::Varying
            && let Some((step, last)) = self.port_progress(&helpers).await
        {
            (local.step, local.last_port) = (step, Some(last));
        }
        local
    }

    /// 用两个全新的套接字连续新建四个映射，观察外部端口是否有规律。
    ///
    /// 两次观测之间可能有其他流量占用端口，因此取最小的端口差作为增量。
    async fn port_progress(&self, helpers: &[Arc<Helper>]) -> Option<(i32, SocketAddr)> {
        let helper =
            helpers.iter().find(|h| h.observed.lock().unwrap().iter().any(|o| o.target.is_ipv4()))?;
        let any = "0.0.0.0:0".parse().expect("常量有效");
        let socks = [self.transport.mux.add_socket(any).ok()?, self.transport.mux.add_socket(any).ok()?];
        let mut seen = Vec::new();
        for sock in socks {
            for target in 0..2 {
                match helper.observe(self, sock, target).await {
                    Some(o) => seen.push(o.seen),
                    None => break,
                }
            }
        }
        self.transport.mux.remove_sockets(&socks.into());
        progress(&seen)
    }

    /// 本机网卡上的地址，排除虚拟网卡。
    pub fn local_addresses(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for &(sock, v6) in &self.mains {
            let Some(bound) = self.transport.mux.socket_addr(sock) else { continue };
            if !bound.ip().is_unspecified() {
                out.push(bound);
                continue;
            }
            out.extend(
                self.interface_ips()
                    .into_iter()
                    .filter(|ip| ip.is_ipv6() == v6)
                    .map(|ip| SocketAddr::new(ip, bound.port())),
            );
        }
        out
    }

    /// 可用于通信的网卡地址，默认路由使用的排在最前。
    pub fn interface_ips(&self) -> Vec<IpAddr> {
        let own = |ip: IpAddr| self.is_virtual(ip) || self.is_tunnel_address(ip);
        let mut ips: Vec<_> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter(|i| !i.is_loopback() && !i.is_link_local())
            .map(|i| i.ip())
            .filter(|ip| !own(*ip))
            .collect();
        let default = match self.bypass() {
            Some(b) => [false, true].map(|v6| b.egress(v6).map(|e| e.ip)),
            None => egress::default_sources(),
        };
        ips.sort_by_key(|ip| !default.contains(&Some(*ip)));
        ips.dedup();
        ips.truncate(8);
        ips
    }
}

/// 由连续新建的映射推断端口增量，返回增量和最后一个外部地址。
///
/// 增量取最小的端口差，其余的差须是它的 1 到 4 倍，即中间被其他流量占用了几个端口。
fn progress(seen: &[SocketAddr]) -> Option<(i32, SocketAddr)> {
    let (first, last) = (seen.first()?, *seen.last()?);
    if seen.len() < 2 || seen.iter().any(|a| a.ip() != first.ip()) {
        return None;
    }
    let diffs: Vec<i32> = seen.windows(2).map(|w| i32::from(w[1].port()) - i32::from(w[0].port())).collect();
    let step = *diffs.iter().min_by_key(|d| d.abs())?;
    let regular = step != 0
        && step.abs() <= MAX_STEP
        && diffs.iter().all(|d| d % step == 0 && (1..=4).contains(&(d / step)));
    regular.then_some((step, last))
}

/// 本机到该节点的往返时间（毫秒），至少为 1。
fn rtt_ms(h: &Helper) -> u32 {
    let rtt = h.conn.rtt(noq::PathId::ZERO).unwrap_or(std::time::Duration::from_secs(1));
    u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(list: &[u16]) -> Vec<SocketAddr> {
        list.iter().map(|p| SocketAddr::from(([198, 51, 100, 1], *p))).collect()
    }

    #[test]
    fn port_progress() {
        let last = |p| Some(SocketAddr::from(([198, 51, 100, 1], p)));
        assert_eq!(progress(&ports(&[100, 101, 103, 104])), Some((1, last(104).unwrap())));
        assert_eq!(progress(&ports(&[100, 104, 106, 108])), Some((2, last(108).unwrap())));
        assert_eq!(progress(&ports(&[500, 498, 497])), Some((-1, last(497).unwrap())));
        // 只有两次观测时照常推断
        assert_eq!(progress(&ports(&[100, 102])), Some((2, last(102).unwrap())));
        // 无规律、方向不一致或间隔过大
        assert_eq!(progress(&ports(&[100, 3000, 41000, 7])), None);
        assert_eq!(progress(&ports(&[100, 101, 100])), None);
        assert_eq!(progress(&ports(&[100, 101, 120])), None);
        assert_eq!(progress(&ports(&[100, 100])), None);
        assert_eq!(progress(&ports(&[100])), None);
        let mut other = ports(&[100, 101, 102]);
        other[1].set_ip([198, 51, 100, 2].into());
        assert_eq!(progress(&other), None);
    }
}
