//! 确认本机能否从公网到达，并在条件满足时成为公共节点（设计文档 6.1、6.2、6.12）。

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_discovery::NodeInfo;
use ofl_identity::{NodeRef, PublicKey};
use ofl_nat::{NatBehavior, is_public};
use ofl_proto::message::{CallBack, ThirdParty};

use crate::{
    Inner,
    helper::{self, Helper},
    network::now_unix,
};

/// 定期复查和更新公开信息的间隔。
const INTERVAL: Duration = Duration::from_secs(1800);
/// 没有得到任何检查结果时的重试间隔。
const RETRY: Duration = Duration::from_secs(120);
/// 每轮最多请几个协助者检查。
const MAX_ANSWERS: usize = 4;
/// 每小时最多替他人回连几次（设计文档 6.12）。
const MAX_CALLBACKS: usize = 10;
const CALLBACK_WINDOW: Duration = Duration::from_secs(3600);
/// 没有第三方确认时的重查间隔。
const UNVERIFIED_RETRY: Duration = Duration::from_secs(600);
/// IPv6 检查最多尝试几个节点。
const IPV6_TRIES: usize = 3;

/// 本机能否被其他设备连入（设计文档 6.12）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Class {
    /// 尚未得到检查结果。
    #[default]
    Unknown,
    /// 从未联系过的 IP 也能连入。
    Open,
    /// 换新端口回连能连入，但找不到第三方确认。按可达对待。
    Unverified,
    /// 只按 IP 过滤，且端口映射与目标无关，经介绍后容易连入。
    Introducible,
    /// 只能主动向外连接。
    Closed,
}

impl Class {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Open => "open",
            Self::Unverified => "unverified",
            Self::Introducible => "introducible",
            Self::Closed => "closed",
        }
    }

    /// 能否作为公共节点。
    pub fn reachable(self) -> bool {
        matches!(self, Self::Open | Self::Unverified)
    }
}

/// 按两种回连的结果和端口映射方式分类。`lenient` 为已联系过的 IP 换新端口回连的结果，
/// `fresh` 为从未联系过的 IP 回连的结果。
fn decide(lenient: bool, fresh: Option<bool>, mapping: NatBehavior) -> Class {
    match (lenient, fresh) {
        (false, _) => Class::Closed,
        (true, Some(true)) => Class::Open,
        (true, Some(false)) if mapping != NatBehavior::Varying => Class::Introducible,
        (true, Some(false)) => Class::Closed,
        (true, None) => Class::Unverified,
    }
}

/// 可达性检查的结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reach {
    /// IPv4 主套接字的类别。
    pub class: Class,
    /// IPv6 地址能否被连入。`None` 表示没有 IPv6 或尚未检查。
    pub ipv6: Option<bool>,
}

impl Inner {
    /// 是否愿意作为公共节点。
    pub(crate) fn serving_strangers(&self) -> bool {
        let s = self.settings.borrow();
        s.assist_strangers && s.assist_notified && !self.proxied() && self.paused.lock().unwrap().is_none()
    }

    /// 本机可能的公网地址，端口映射优先。
    pub fn public_addresses(&self) -> Vec<SocketAddr> {
        // 看到的是代理的地址
        if self.proxied() {
            return Vec::new();
        }
        let me = self.node_id();
        let observed = self.helpers().into_iter().filter(|h| h.id != me);
        let observed = observed.flat_map(|h| h.observed.lock().unwrap().clone()).map(|o| o.seen);
        let mut out = Vec::new();
        for a in self.mapped.borrow().iter().copied().chain(observed) {
            let a = SocketAddr::new(a.ip().to_canonical(), a.port());
            if (is_public(a.ip()) || self.config.allow_private) && !out.contains(&a) {
                out.push(a);
            }
        }
        out
    }

    /// 能从外部检查本机的协助者：先节点，后同网络设备。同网络设备与本机在同一局域网时，
    /// 看到的是私有地址，会跳过检查。
    fn checkers(&self) -> Vec<Arc<Helper>> {
        let me = self.node_id();
        // 经介绍的转发者只为转发而连，不请它们检查
        let mut list: Vec<_> =
            self.helpers().into_iter().filter(|h| h.id != me && self.introducer(&h.id).is_none()).collect();
        list.sort_by_key(|h| h.is_member());
        list
    }

    /// 只用公网观测结果判断端口映射方式，同一局域网的设备看到的私有地址没有参考价值。
    pub(crate) fn mapping(&self) -> NatBehavior {
        let observed: Vec<_> = self
            .helpers()
            .iter()
            .flat_map(|h| h.observed.lock().unwrap().clone())
            .map(|o| o.seen)
            .filter(|a| a.is_ipv4() && (is_public(a.ip()) || self.config.allow_private))
            .collect();
        ofl_nat::classify(&observed)
    }

    /// 请协助者检查，并按结果分类。没有得到任何结果时返回 `None`。
    async fn check_reachable(&self) -> Option<Class> {
        let started = Instant::now();
        let addrs = self.public_addresses();
        let info = NodeInfo::new(self.node_id(), &addrs, now_unix()).sign(&self.config.node);
        // 协助者本人换新端口回连，以及从未联系过的 IP 回连
        let mut lenient = None;
        let mut fresh = None;
        let mut answers = 0;
        for h in self.checkers() {
            if answers >= MAX_ANSWERS {
                break;
            }
            let Some(m) = h.announce(info.clone(), false, fresh != Some(true)).await else { continue };
            if m.skipped {
                continue;
            }
            answers += 1;
            lenient = Some(lenient == Some(true) || m.reachable);
            match ThirdParty::try_from(m.third_party) {
                Ok(ThirdParty::Reached) => {
                    // 本机联系过这个 IP 时，回连成功说明不了什么
                    let ip: Option<IpAddr> = m.third_party_ip.parse().ok();
                    if ip.is_some_and(|ip| !self.transport.mux.contacted(ip, started)) {
                        fresh = Some(true);
                    }
                }
                Ok(ThirdParty::Failed) => {
                    fresh.get_or_insert(false);
                }
                _ => {}
            }
            if lenient == Some(true) && fresh == Some(true) {
                break;
            }
        }
        Some(decide(lenient?, fresh, self.mapping()))
    }

    /// 经 IPv6 单独请节点检查。
    async fn check_ipv6(&self) -> Option<bool> {
        self.main_socket(true)?;
        let nodes: Vec<NodeRef> = self.helpers().iter().filter_map(|h| h.node.clone()).collect();
        for n in nodes.iter().take(IPV6_TRIES) {
            if let Some((seen, ok)) = helper::check_ipv6(self, n).await {
                tracing::debug!("节点 {:?} 检查了本机的 IPv6 地址 {seen}", n.key());
                return Some(ok);
            }
        }
        None
    }

    async fn publish(&self) {
        let addrs = self.public_addresses();
        let info = NodeInfo::new(self.node_id(), &addrs, now_unix()).sign(&self.config.node);
        for h in self.checkers().into_iter().filter(|h| !h.is_member()) {
            if h.announce(info.clone(), true, false).await.is_some_and(|m| m.reachable) {
                tracing::debug!("节点 {:?} 已收录本机", h.id);
            }
        }
    }

    /// 协助者请本机回连另一台设备（设计文档 6.12）。只在愿意协助陌生人时进行，并限制次数。
    /// 本机与请求者有过联系时，回连成功也会被请求者作废，因此直接回答不适合，由协助者另请他人。
    pub(crate) fn on_callback(self: &Arc<Self>, helper: Arc<Helper>, m: CallBack) {
        let target = ofl_assist::callback_target(&m, self.config.allow_private);
        let Some((node, target)) = target.filter(|t| self.callback_suitable(t.0, t.1)) else {
            tracing::info!("不适合替他人回连，已告知协助者");
            helper.callback_done(m.id, None);
            return;
        };
        let inner = self.clone();
        self.spawn(async move {
            let reached = ofl_assist::call_back(&inner.transport, target, node).await;
            helper.callback_done(m.id, Some(reached));
        });
    }

    /// 本机能否替他人回连 `target`。通过时占用一次名额。
    fn callback_suitable(&self, node: PublicKey, target: SocketAddr) -> bool {
        if !self.serving_strangers() || node == self.node_id() {
            return false;
        }
        // 连着对方，或给对方的 IP 发过包，对方的 NAT 都可能已放行本机
        let connected = self.helpers().iter().any(|h| h.node.as_ref().and_then(NodeRef::key) == Some(node));
        let later = Instant::now() + Duration::from_secs(1);
        if connected || self.transport.mux.contacted(target.ip(), later) {
            return false;
        }
        self.take_callback()
    }

    fn take_callback(&self) -> bool {
        let mut list = self.callbacks.lock().unwrap();
        while list.front().is_some_and(|t| t.elapsed() >= CALLBACK_WINDOW) {
            list.pop_front();
        }
        if list.len() >= MAX_CALLBACKS {
            return false;
        }
        list.push_back(Instant::now());
        true
    }
}

pub async fn run(inner: Arc<Inner>) {
    // 稳定运行一段时间后才公开，从最近一次网络变化开始计时，避免换了网络的设备立即进入名单
    let mut since = Instant::now();
    let mut helpers = inner.helpers_changed.subscribe();
    let mut env = inner.env.subscribe();
    let mut settings = inner.settings.subscribe();
    let mut mapped = inner.mapped.subscribe();
    loop {
        // 等连接和观测结果稳定
        tokio::time::sleep(inner.config.settle).await;
        helpers.borrow_and_update();
        env.borrow_and_update();
        settings.borrow_and_update();
        mapped.borrow_and_update();
        // 经代理上网时，代理的出口可能允许任何人连入，检查结果没有意义
        let proxied = inner.proxied();
        let (class, ipv6) = match proxied {
            true => (Some(Class::Closed), None),
            false => {
                let check = async { (inner.check_reachable().await, inner.check_ipv6().await) };
                tokio::select! {
                    result = check => result,
                    // 等待回连可能要很久，网络变化后结果已经过时
                    Ok(()) = env.changed() => {
                        since = Instant::now();
                        continue;
                    }
                }
            }
        };
        {
            let mut reach = inner.reach.lock().unwrap();
            let old = *reach;
            if let Some(class) = class {
                reach.class = class;
            }
            if ipv6.is_some() || proxied {
                reach.ipv6 = ipv6;
            }
            let changed = if *reach != old { "" } else { "（未变）" };
            tracing::info!("本机可达性：IPv4 {}，IPv6 {:?}{changed}", reach.class.code(), reach.ipv6);
        }
        let result = class.map(Class::reachable);
        if result.is_some() {
            let changed = inner.reachable.send_replace(result) != result;
            if changed {
                let text = if result == Some(true) { "可以" } else { "不可以" };
                tracing::info!("本机{text}从公网访问");
            }
        }
        let left = inner.config.publish_after.saturating_sub(since.elapsed());
        let willing = result == Some(true) && inner.serving_strangers();
        // 经介绍才能连入的设备只做转发（设计文档 6.12）
        let introducible = class == Some(Class::Introducible)
            && inner.serving_strangers()
            && inner.settings.borrow().relay_strangers;
        if left.is_zero() {
            if willing {
                inner.publish().await;
            } else if introducible {
                inner.publish_introduced().await;
            }
        }
        let mut wait = match result {
            None => RETRY,
            Some(_) if (willing || introducible) && !left.is_zero() => left,
            _ => INTERVAL,
        };
        // 没找到第三方回连，可能是当时愿意协助的设备还很少，较早重查
        if class == Some(Class::Unverified) {
            wait = wait.min(UNVERIFIED_RETRY);
        }
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = helpers.changed() => {}
            _ = env.changed() => since = Instant::now(),
            _ = settings.changed() => {}
            _ = mapped.changed() => {}
        }
    }
}

/// 种子节点可以使用域名，定期解析后加入名单。
pub async fn resolve_seeds(inner: Arc<Inner>) {
    let mut settings = inner.settings.subscribe();
    let mut env = inner.env.subscribe();
    loop {
        env.borrow_and_update();
        let seeds = settings.borrow_and_update().seed_refs(inner.config.builtin_seeds);
        for seed in seeds {
            let mut addrs = Vec::new();
            for a in &seed.addrs {
                match inner.resolve(a).await {
                    Ok(list) => addrs.extend(list.iter().map(ToString::to_string)),
                    Err(e) => tracing::debug!("无法解析种子节点 {a}：{e}"),
                }
            }
            // 主备域名通常指向同一地址
            addrs.sort();
            addrs.dedup();
            if !addrs.is_empty() {
                inner.directory.lock().unwrap().add_seed(&NodeRef { addrs, ..seed });
                inner.directory_changed.notify_one();
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
            _ = settings.changed() => {}
            // 代理开启或关闭后，解析结果可能不同
            _ = env.changed() => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        use NatBehavior::*;
        assert_eq!(decide(true, Some(true), Stable), Class::Open);
        assert_eq!(decide(true, Some(true), Varying), Class::Open);
        // 只按 IP 过滤：以前误判为可达
        assert_eq!(decide(true, Some(false), Stable), Class::Introducible);
        assert_eq!(decide(true, Some(false), Unknown), Class::Introducible);
        assert_eq!(decide(true, Some(false), Varying), Class::Closed);
        assert_eq!(decide(false, None, Stable), Class::Closed);
        assert_eq!(decide(true, None, Stable), Class::Unverified);
        assert!(Class::Unverified.reachable() && !Class::Introducible.reachable());
    }
}
