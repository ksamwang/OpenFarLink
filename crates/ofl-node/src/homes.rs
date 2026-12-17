//! 选择并保持与协助节点的连接（设计文档 6.2、6.3）。

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use ofl_identity::{NodeRef, PublicKey};
use tokio::task::AbortHandle;

use crate::{Inner, helper, helper::Helper, network::now_unix};

/// 驻留节点的目标数量。
const HOMES: usize = 3;
/// 指定的节点再多，也最多同时连接这么多个。
const MAX_NODES: usize = 8;
const RETRY_MIN: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// 临时连接的保留时间。
pub(crate) const GUEST_KEEP: Duration = Duration::from_secs(300);
const CHECK: Duration = Duration::from_secs(30);

/// 合并同一节点的不同写法，保留带口令的。
fn add(list: &mut Vec<NodeRef>, node: &NodeRef) {
    if node.key().is_none() {
        return;
    }
    match list.iter_mut().find(|n| n.id == node.id) {
        None => list.push(node.clone()),
        Some(old) => {
            if old.password.is_empty() {
                old.password = node.password.clone();
            }
            for a in &node.addrs {
                if !old.addrs.contains(a) && old.addrs.len() < 8 {
                    old.addrs.push(a.clone());
                }
            }
        }
    }
}

impl Inner {
    /// 用户、管理员或邀请指定的节点。
    pub(crate) fn assigned_nodes(&self) -> Vec<NodeRef> {
        let (me, now) = (self.networks.me(), now_unix());
        let mut out = Vec::new();
        for n in self.settings.borrow().node_refs() {
            add(&mut out, &n);
        }
        for nodes in self.networks.each(|_, n| {
            let mut nodes = n.view.policy.nodes.clone();
            // 申请投递在邀请指定的节点上，管理员需要留意
            if n.view.admins.contains(&me) {
                let open = n.view.invites.values().filter(|i| now < i.grant.expires + 3600);
                nodes.extend(open.flat_map(|i| i.grant.nodes.clone()));
            }
            nodes
        }) {
            nodes.iter().for_each(|n| add(&mut out, n));
        }
        for join in self.joins.lock().unwrap().iter() {
            join.link.nodes.iter().for_each(|n| add(&mut out, n));
        }
        out
    }

    /// 本机需要为自己驻留在自己的节点上，否则别人经该节点找不到本机。
    fn self_home(&self, assigned: &[NodeRef]) -> Option<NodeRef> {
        let id = self.node_id();
        let used = assigned.iter().any(|n| n.key() == Some(id)) || *self.reachable.borrow() == Some(true);
        let addr = self.transport.mux.socket_addr(0)?;
        let ip = if addr.ip().is_unspecified() { "127.0.0.1".parse().ok()? } else { addr.ip() };
        let addr = SocketAddr::new(ip, addr.port()).to_string();
        used.then(|| NodeRef::new(id, vec![addr], self.local_password.clone()))
    }

    fn desired(&self) -> Vec<NodeRef> {
        let assigned = self.assigned_nodes();
        let me = self.node_id();
        let mut out: Vec<_> = self.self_home(&assigned).into_iter().collect();
        out.extend(assigned.into_iter().filter(|n| n.key() != Some(me)).take(MAX_NODES));
        let now = Instant::now();
        let mut guests = self.guests.lock().unwrap();
        guests.retain(|_, g| g.1 > now);
        let chosen = self.public_homes(HOMES.saturating_sub(out.len()), &out);
        chosen.iter().chain(guests.values().map(|g| &g.0)).for_each(|n| add(&mut out, n));
        out
    }

    fn public_homes(&self, count: usize, already: &[NodeRef]) -> Vec<NodeRef> {
        if count == 0 || !self.settings.borrow().use_public_nodes {
            return Vec::new();
        }
        let me = self.networks.me();
        let nodes = self.networks.each(|_, n| (n.view.policy.own_nodes_only, n.keys.first().copied()));
        // 所有网络都要求只用自己的节点时，不连接公共节点
        if !nodes.is_empty() && nodes.iter().all(|n| n.0) && self.joins.lock().unwrap().is_empty() {
            return Vec::new();
        }
        // 其他成员正在使用的公共节点，以及邀请中的节点
        let mentioned = self.networks.each(|id, n| match n.view.policy.own_nodes_only {
            true => Vec::new(),
            false => n.view.presence.values().flat_map(|p| p.nodes.clone()).map(|n| (*id, n)).collect(),
        });
        let joins: Vec<_> = {
            let joins = self.joins.lock().unwrap();
            joins.iter().flat_map(|j| j.link.nodes.iter().map(|n| (j.link.network, n.clone()))).collect()
        };
        {
            let mut d = self.directory.lock().unwrap();
            for (source, node) in mentioned.into_iter().flatten().chain(joins) {
                // 有口令的不是公共节点
                if node.password.is_empty() {
                    d.learn(&node, source, now_unix());
                }
            }
        }
        let key = nodes.iter().filter(|n| !n.0).find_map(|n| n.1);
        let exclude: HashSet<_> = already.iter().filter_map(NodeRef::key).chain([self.node_id()]).collect();
        let current: HashSet<_> = self.helpers().iter().filter(|h| !h.is_member()).map(|h| h.id).collect();
        let rank = |id: &PublicKey| key.map_or(0, |k| k.rank(&me, id));
        self.directory.lock().unwrap().choose(count, &current, &exclude, rank)
    }

    /// 是否允许在该节点上登记某网络的匿名标识。
    fn node_allowed(&self, node: &PublicKey, n: &crate::network::Net) -> bool {
        let listed = |list: &[NodeRef]| list.iter().any(|r| r.key() == Some(*node));
        let settings = self.settings.borrow();
        *node == self.node_id()
            || listed(&n.view.policy.nodes)
            || listed(&settings.node_refs())
            || settings.use_public_nodes && !n.view.policy.own_nodes_only
    }

    /// 本机在某协助者处登记的匿名标识。
    pub fn tokens_for(&self, helper: &PublicKey, node: Option<&NodeRef>) -> Vec<Vec<u8>> {
        let (me, now) = (self.networks.me(), now_unix());
        let common = self.networks.common(helper);
        let tokens = self.networks.each(|id, n| {
            let allowed = match node {
                // 不向同网络设备透露其他网络
                None => common.contains(id),
                Some(_) => self.node_allowed(helper, n),
            };
            let keys = if allowed { &n.keys[..] } else { &[] };
            keys.iter().flat_map(|k| k.node_tokens(&me, now)).map(|t| t.to_vec()).collect::<Vec<_>>()
        });
        tokens.into_iter().flatten().collect()
    }

    /// 对方在某协助者处可能登记的匿名标识。只使用一个网络，以免协助者看出网络之间的关联。
    pub fn tokens_of(&self, peer: &PublicKey, network: &PublicKey, helper: &Helper) -> Vec<Vec<u8>> {
        let now = now_unix();
        let mut networks = self.networks.common(peer);
        networks.sort_by_key(|n| n != network);
        let shared = self.networks.common(&helper.id);
        networks
            .iter()
            .filter_map(|id| {
                self.networks.with(id, |n| {
                    let allowed = match helper.is_member() {
                        true => shared.contains(id),
                        false => self.node_allowed(&helper.id, n),
                    };
                    let tokens = n.keys.iter().map(|k| k.node_token(peer, now).to_vec());
                    if allowed { tokens.collect() } else { Vec::new() }
                })
            })
            .find(|t| !t.is_empty())
            .unwrap_or_default()
    }

    /// 对方可能驻留、而本机尚未连接的节点。
    pub fn nodes_of(&self, peer: &PublicKey) -> Vec<NodeRef> {
        let mut out = Vec::new();
        let common = self.networks.common(peer);
        for id in &common {
            let nodes = self.networks.with(id, |n| {
                let presence = n.view.presence.get(peer).map(|p| p.nodes.clone()).unwrap_or_default();
                let key = n.keys.first().copied().filter(|_| !n.view.policy.own_nodes_only);
                (presence, key)
            });
            let Some((presence, key)) = nodes else { continue };
            presence.iter().take(4).for_each(|n| add(&mut out, n));
            if let Some(key) = key.filter(|_| self.settings.borrow().use_public_nodes) {
                let best = self
                    .directory
                    .lock()
                    .unwrap()
                    .choose(1, &HashSet::new(), &HashSet::new(), |id| key.rank(peer, id));
                best.iter().for_each(|n| add(&mut out, n));
            }
        }
        let me = self.node_id();
        out.retain(|n| n.key().is_some_and(|id| id != me && self.helper(&id).is_none()));
        out
    }

    /// 临时连接某节点，最多等待 `limit`。
    pub async fn guest(self: &Arc<Self>, node: &NodeRef, limit: Duration) -> Option<Arc<Helper>> {
        let id = node.key().filter(|id| *id != self.node_id())?;
        let mut changed = self.helpers_changed.subscribe();
        self.guests.lock().unwrap().insert(id, (node.clone(), Instant::now() + GUEST_KEEP));
        self.directory_changed.notify_one();
        let wait = async {
            loop {
                if let Some(h) = self.helper(&id) {
                    return Some(h);
                }
                changed.changed().await.ok()?;
            }
        };
        tokio::time::timeout(limit, wait).await.ok().flatten()
    }

    /// 可以告诉其他成员的驻留节点。
    pub fn published_nodes(&self, network: &PublicKey) -> Vec<NodeRef> {
        let guests: HashSet<_> = self.guests.lock().unwrap().keys().copied().collect();
        let me = self.node_id();
        let mut nodes: Vec<_> = self
            .helpers()
            .iter()
            .filter(|h| h.id != me && !guests.contains(&h.id))
            .filter(|h| self.networks.with(network, |n| self.node_allowed(&h.id, n)) == Some(true))
            .filter_map(|h| h.node.clone())
            .collect();
        nodes.sort_by_key(|n| n.id.clone());
        nodes.truncate(4);
        nodes
    }
}

/// 使实际连接的节点与期望一致。
pub async fn supervise(inner: Arc<Inner>) {
    let mut running: HashMap<PublicKey, (NodeRef, AbortHandle)> = HashMap::new();
    let mut networks = inner.networks.changed.subscribe();
    let mut settings = inner.settings.subscribe();
    let mut reachable = inner.reachable.subscribe();
    loop {
        networks.borrow_and_update();
        settings.borrow_and_update();
        reachable.borrow_and_update();
        let desired: HashMap<_, _> =
            inner.desired().into_iter().filter_map(|n| Some((n.key()?, n))).collect();
        running.retain(|id, (node, task)| {
            // 已连接时不因地址列表变化而重连
            let same = |n: &NodeRef| n == node || n.password == node.password && inner.helper(id).is_some();
            let keep = desired.get(id).is_some_and(same) && !task.is_finished();
            if !keep {
                task.abort();
                if let Some(h) = inner.helper(id).filter(|h| !h.is_member()) {
                    h.conn.close(0u32.into(), b"done");
                    inner.remove_helper(&h);
                }
            }
            keep
        });
        for (id, node) in desired {
            running.entry(id).or_insert_with(|| {
                let task = inner.spawn(keep(inner.clone(), node.clone()));
                (node, task)
            });
        }
        tokio::select! {
            _ = tokio::time::sleep(CHECK) => {}
            _ = networks.changed() => {}
            _ = settings.changed() => {}
            _ = reachable.changed() => {}
            _ = inner.directory_changed.notified() => {}
        }
    }
}

/// 保持与一个节点的连接，断开后自动重连。
async fn keep(inner: Arc<Inner>, node: NodeRef) {
    let id = node.key().expect("调用方已检查");
    let mut env = inner.env.subscribe();
    let mut retry = RETRY_MIN;
    let mut warned = false;
    loop {
        let started = Instant::now();
        env.borrow_and_update();
        let result = helper::run_node(&inner, &node).await;
        if started.elapsed() > Duration::from_secs(60) {
            (retry, warned) = (RETRY_MIN, false);
        }
        if let Err(e) = result {
            inner.node_errors.lock().unwrap().insert(id, format!("{e:#}"));
            if warned {
                tracing::debug!("节点 {id:?} 仍不可用：{e:#}");
            } else {
                tracing::warn!("节点 {id:?} 不可用，将自动重试：{e:#}");
            }
            warned = true;
        }
        // 名单中的其他节点可能更合适
        inner.directory_changed.notify_one();
        tokio::select! {
            _ = tokio::time::sleep(retry) => {}
            _ = env.changed() => retry = RETRY_MIN,
        }
        retry = (retry * 2).min(RETRY_MAX);
    }
}
