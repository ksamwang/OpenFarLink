//! 一条设备间连接上的路径管理。
//!
//! 只有 QUIC 客户端能新增路径（RFC 10069），因此由客户端选路，服务端跟随客户端的选择。

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow};
use noq::{Connection, PathError, PathEvent, PathId, PathStatus, Side, WeakConnectionHandle};
use tokio::sync::watch;
use tokio_stream::StreamExt;

use crate::{Mux, Route};

const OPEN_TIMEOUT: Duration = Duration::from_secs(6);
const CID_RETRY: Duration = Duration::from_millis(50);
const CHECK_INTERVAL: Duration = Duration::from_millis(200);
/// 发出数据后这么久没有收到任何包，就开始主动探测。
const PROBE_AFTER: Duration = Duration::from_millis(400);
/// 主动探测至少持续这么久、发送这么多次仍无回应，才判定路径中断。
const PROBE_MIN: Duration = Duration::from_millis(600);
const PROBE_COUNT: u32 = 3;
/// 每隔这么多次检查，在近来没有发过包的路径上发一个 ping，约 1 秒，短于保活间隔。
const SPEAK_EVERY: u32 = 5;
/// 中断的路径恢复回应后，稳定这么久才重新参与选择，避免来回切换。
const RECOVER_AFTER: Duration = Duration::from_secs(2);

/// 单条路径的健康状况。
///
/// 收发计数只用于怀疑，不能据此判定中断：最后发出的可能是确认包，本来就不会有回应。
/// 因此要用必须回应的 ping 确认。
#[derive(Debug, Default)]
struct Health {
    sent: u64,
    received: u64,
    /// 最早一次尚未得到任何回应的发送时间。
    waiting_since: Option<Instant>,
    probing_since: Option<Instant>,
    probes: u32,
    stalled: bool,
    recovering_since: Option<Instant>,
}

impl Health {
    /// 记录最新计数，返回是否需要发送 ping。
    fn update(&mut self, sent: u64, received: u64, rtt: Duration, now: Instant) -> bool {
        if received != self.received {
            (self.waiting_since, self.probing_since, self.probes) = (None, None, 0);
            if self.stalled && now >= *self.recovering_since.get_or_insert(now) + RECOVER_AFTER {
                (self.stalled, self.recovering_since) = (false, None);
            }
        } else if sent != self.sent {
            self.waiting_since.get_or_insert(now);
        }
        (self.sent, self.received) = (sent, received);
        if self.waiting_since.is_none_or(|t| now < t + PROBE_AFTER) {
            return false;
        }
        let since = *self.probing_since.get_or_insert(now);
        if self.probes >= PROBE_COUNT && now >= since + PROBE_MIN.max(rtt * 4) {
            (self.stalled, self.recovering_since) = (true, None);
        }
        self.probes += 1;
        true
    }
}

#[derive(Debug)]
pub struct Paths {
    mux: Arc<Mux>,
    conn: WeakConnectionHandle,
    live: Mutex<BTreeSet<PathId>>,
    health: Mutex<HashMap<PathId, Health>>,
    /// 上次检查时每条路径已发出的数据报数。
    sent: Mutex<HashMap<PathId, u64>>,
    /// 上次检查时每条路径已发出的数据报数和收到的 ping 数，供 [`Self::answer`] 使用。
    pinged: Mutex<HashMap<PathId, (u64, u64)>>,
    /// 路径集合或选择每次变化时加一。
    changed: watch::Sender<u64>,
}

impl Paths {
    pub fn new(mux: Arc<Mux>, conn: &Connection) -> Arc<Self> {
        let this = Arc::new(Self {
            mux,
            conn: conn.weak_handle(),
            live: Mutex::new(BTreeSet::from([PathId::ZERO])),
            health: Mutex::default(),
            sent: Mutex::default(),
            pinged: Mutex::default(),
            changed: watch::Sender::new(0),
        });
        let mut events = conn.path_events();
        let (me, side) = (Arc::downgrade(&this), conn.side());
        tokio::spawn(async move {
            while let Some(event) = events.next().await {
                let Some(this) = me.upgrade() else { return };
                match event {
                    Ok(event) => this.on_event(event, side),
                    Err(lagged) => tracing::warn!("路径事件丢失：{lagged:?}"),
                }
            }
        });
        let me = Arc::downgrade(&this);
        tokio::spawn(async move {
            let mut ticks = 0u32;
            loop {
                tokio::time::sleep(CHECK_INTERVAL).await;
                let Some(this) = me.upgrade() else { return };
                if this.conn.upgrade().is_none_or(|c| c.close_reason().is_some()) {
                    return;
                }
                if side.is_client() {
                    this.check_health();
                } else {
                    this.answer();
                }
                ticks += 1;
                if ticks.is_multiple_of(SPEAK_EVERY) {
                    this.speak();
                }
            }
        });
        this
    }

    /// 空闲超时要数秒才能发现中断，这里更早切换。路径本身保留，恢复后仍可使用。
    fn check_health(&self) {
        let Some(conn) = self.conn.upgrade() else { return };
        let now = Instant::now();
        let mut changed = false;
        for (id, route, rtt, _) in self.list() {
            let Some(stats) = conn.path_stats(id) else { continue };
            let mut health = self.health.lock().unwrap();
            let h = health.entry(id).or_default();
            let before = h.stalled;
            if h.update(stats.udp_tx.datagrams, stats.udp_rx.datagrams, rtt, now)
                && let Some(path) = conn.path(id)
            {
                let _ = path.ping();
            }
            if h.stalled != before {
                tracing::info!("{route}：{}", if h.stalled { "没有回应" } else { "已恢复" });
                changed = true;
            }
        }
        if changed {
            self.select();
            self.changed.send_modify(|n| *n += 1);
        }
    }

    /// 服务端在收到 ping 的路径上回一个包。
    ///
    /// 确认可能经其他路径送回，而客户端只看这条路径上有没有收到包，等不到就判定中断，
    /// 用时比 [`Self::speak`] 的间隔短。只由服务端回应，双方不会互相触发。
    fn answer(&self) {
        let Some(conn) = self.conn.upgrade() else { return };
        let live = self.live.lock().unwrap().clone();
        let mut pinged = self.pinged.lock().unwrap();
        pinged.retain(|id, _| live.contains(id));
        for id in live {
            let Some(s) = conn.path_stats(id) else { continue };
            let (sent, pings) = (s.udp_tx.datagrams, s.frame_rx.ping);
            let old = pinged.insert(id, (sent, pings));
            if old.is_some_and(|o| o.0 == sent && o.1 != pings)
                && let Some(path) = conn.path(id)
            {
                let _ = path.ping();
            }
        }
    }

    /// 在本端近来没有发过包的路径上发一个 ping。
    ///
    /// QUIC 收到包时也会推迟本端的保活，对方在某条路径上发得更勤时，本端就不再在这条路径上发包，
    /// 确认又可能经其他路径送回。对方因此在这条路径上什么也收不到，会误判路径中断。
    fn speak(&self) {
        let Some(conn) = self.conn.upgrade() else { return };
        let live = self.live.lock().unwrap().clone();
        let mut sent = self.sent.lock().unwrap();
        sent.retain(|id, _| live.contains(id));
        for id in live {
            let Some(now) = conn.path_stats(id).map(|s| s.udp_tx.datagrams) else { continue };
            if sent.insert(id, now) == Some(now)
                && let Some(path) = conn.path(id)
            {
                let _ = path.ping();
            }
        }
    }

    fn stalled(&self, id: PathId) -> bool {
        self.health.lock().unwrap().get(&id).is_some_and(|h| h.stalled)
    }

    fn on_event(&self, event: PathEvent, side: Side) {
        match event {
            PathEvent::Established { id, .. } => {
                self.admit(id, side);
                let path = self.conn.upgrade().and_then(|c| c.path(id));
                if let Some(Ok(addr)) = path.map(|p| p.remote_address()) {
                    self.mux.confirm(addr);
                }
            }
            PathEvent::Abandoned { id, reason, .. } => {
                tracing::info!("路径 {id} 失效：{reason:?}");
                self.live.lock().unwrap().remove(&id);
                self.health.lock().unwrap().remove(&id);
            }
            PathEvent::RemoteStatus { id, status, .. } if side.is_server() => {
                if let Some(path) = self.conn.upgrade().and_then(|c| c.path(id)) {
                    let _ = path.set_status(status);
                }
            }
            _ => return,
        }
        if side.is_client() {
            self.select();
        }
        self.changed.send_modify(|n| *n += 1);
    }

    /// 当前所有路径：编号、路由、往返时间、是否正在使用。
    pub fn list(&self) -> Vec<(PathId, Route, Duration, bool)> {
        let Some(conn) = self.conn.upgrade() else { return Vec::new() };
        let live = self.live.lock().unwrap().clone();
        live.into_iter()
            .filter_map(|id| {
                let path = conn.path(id)?;
                let route = self.mux.route_of(path.remote_address().ok()?)?;
                Some((id, route, path.stats().rtt, path.status().ok()? == PathStatus::Available))
            })
            .collect()
    }

    /// 直连优先于转发，同类中选延迟最低的。当前路径只有在明显更差时才被替换，避免来回切换。
    fn select(&self) {
        let Some(conn) = self.conn.upgrade() else { return };
        let best = self
            .list()
            .into_iter()
            .min_by_key(|(id, route, rtt, active)| {
                (self.stalled(*id), route.rank(), if *active { rtt.mul_f32(0.8) } else { *rtt })
            })
            .map(|p| p.0);
        for (id, route, _, active) in self.list() {
            let want = Some(id) == best;
            if want != active
                && let Some(path) = conn.path(id)
            {
                let status = if want { PathStatus::Available } else { PathStatus::Backup };
                match path.set_status(status) {
                    Ok(_) if want => tracing::info!("切换到{route}"),
                    Ok(_) => {}
                    Err(e) => tracing::debug!("设置路径 {id} 状态失败：{e}"),
                }
            }
        }
    }

    pub fn active(&self) -> Option<Route> {
        self.list().into_iter().find(|p| p.3).map(|p| p.1)
    }

    /// 是否有正常工作的直连路径。
    pub fn has_direct(&self) -> bool {
        self.list().iter().any(|p| !p.1.is_relay() && !self.stalled(p.0))
    }

    pub fn has_relay(&self) -> bool {
        self.list().iter().any(|p| p.1.is_relay() && !self.stalled(p.0))
    }

    /// 仅客户端可用。先作为备用路径加入，验证通过后再参与选择。
    pub async fn add(&self, route: Route) -> anyhow::Result<()> {
        let conn = self.conn.upgrade().ok_or_else(|| anyhow!("连接已关闭"))?;
        let virt = self.mux.virt(route);
        let open = async {
            loop {
                match conn.open_path_ensure(virt, PathStatus::Backup).await {
                    // 握手刚完成时，对方的连接 ID 可能还没送达
                    Err(PathError::RemoteCidsExhausted) => tokio::time::sleep(CID_RETRY).await,
                    result => return result,
                }
            }
        };
        let path = tokio::time::timeout(OPEN_TIMEOUT, open)
            .await
            .context("新增路径超时")?
            .with_context(|| format!("新增路径失败：{route}"))?;
        // 不等事件任务处理，返回后调用方即可看到新路径
        self.admit(path.id(), Side::Client);
        self.select();
        Ok(())
    }

    /// 路径已验证，可以参与选择。
    ///
    /// noq 1.7 不会把新路径的初始状态告诉对方，对方会把备用路径当作可用，可能一直经转发发送。
    /// 状态有变化时才会发出通知，因此由客户端改动一次再改回。持有锁期间不会有人选路。
    fn admit(&self, id: PathId, side: Side) {
        let mut live = self.live.lock().unwrap();
        if live.insert(id)
            && side.is_client()
            && let Some(path) = self.conn.upgrade().and_then(|c| c.path(id))
        {
            let _ = path.set_status(PathStatus::Available);
            let _ = path.set_status(PathStatus::Backup);
        }
    }

    /// 关闭不再允许使用的路径，例如网络策略禁止转发后。
    pub fn retain(&self, allowed: impl Fn(&Route) -> bool) {
        let Some(conn) = self.conn.upgrade() else { return };
        let (keep, drop): (Vec<_>, Vec<_>) = self.list().into_iter().partition(|p| allowed(&p.1));
        if keep.is_empty() && !drop.is_empty() {
            conn.close(0u32.into(), b"path not allowed");
            return;
        }
        for (id, ..) in drop {
            if let Some(path) = conn.path(id) {
                let _ = path.close();
            }
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每 200 毫秒检查一次，`step` 给出每次的收发计数，返回判定中断所用的时间。
    fn stalls_at(h: &mut Health, rtt: u64, step: impl Fn(u64) -> (u64, u64)) -> Option<u64> {
        let start = Instant::now();
        (0..50).map(|i| i * 200).find(|&ms| {
            let (sent, received) = step(ms);
            h.update(sent, received, Duration::from_millis(rtt), start + Duration::from_millis(ms));
            h.stalled
        })
    }

    #[test]
    fn idle_path_is_healthy() {
        assert_eq!(stalls_at(&mut Health::default(), 15, |_| (9, 9)), None);
    }

    /// 最后发出的是确认包，没有回应。随后的 ping 会得到回应，不算中断。
    #[test]
    fn unanswered_ack_is_not_a_stall() {
        let step = |ms| if ms < 800 { (10, 9) } else { (11 + ms / 800, 9 + ms / 800) };
        assert_eq!(stalls_at(&mut Health::default(), 15, step), None);
    }

    #[test]
    fn detects_stall_and_recovery() {
        let mut h = Health::default();
        let dead = |ms| if ms == 0 { (9, 9) } else { (9 + ms, 9) };
        assert_eq!(stalls_at(&mut h, 15, dead), Some(1200));
        // 高延迟路径容忍更久
        assert_eq!(stalls_at(&mut Health::default(), 500, dead), Some(2600));

        // 恢复后需稳定一段时间
        let start = Instant::now() + Duration::from_secs(60);
        for (i, stalled) in [(0, true), (1, true), (2, false)] {
            h.update(20_000 + i, 10 + i, Duration::from_millis(15), start + Duration::from_secs(i));
            assert_eq!(h.stalled, stalled);
        }
    }

    /// 进程暂停后时间突然跳跃，不能只凭一次探测就判定中断。
    #[test]
    fn clock_jump_is_not_a_stall() {
        let mut h = Health::default();
        let start = Instant::now();
        for (ms, sent) in [(0, 1), (200, 2), (600, 3), (9000, 4)] {
            h.update(sent, 1, Duration::from_millis(15), start + Duration::from_millis(ms));
        }
        assert!(!h.stalled);
    }
}
