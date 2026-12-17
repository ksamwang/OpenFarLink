//! 汇总本机状态，供界面和命令行显示。

use std::net::Ipv4Addr;

use ofl_api as api;
use ofl_identity::{
    PortRange, Protocol, PublicKey, Rule, Selector, Standing, record::RelayMode, state::View,
};
use ofl_node::{JoinState, pair::PairState, settings::format_node};
use ofl_transport::Route;

use crate::{CAN_SHARE, Service};

fn standing_name(s: Standing) -> &'static str {
    match s {
        Standing::Member => "member",
        Standing::Revoked => "revoked",
        Standing::Expired => "expired",
        Standing::Suspended => "suspended",
        Standing::Unknown => "unknown",
    }
}

fn relay_name(mode: i32) -> &'static str {
    match RelayMode::try_from(mode).unwrap_or(RelayMode::None) {
        RelayMode::Any => "any",
        RelayMode::Members => "members",
        RelayMode::None => "none",
    }
}

fn format_ports(ports: &[PortRange]) -> String {
    let parts: Vec<_> = ports
        .iter()
        .map(|r| if r.first == r.last { r.first.to_string() } else { format!("{}-{}", r.first, r.last) })
        .collect();
    if parts.is_empty() { "全部".into() } else { parts.join(",") }
}

fn format_selector(view: &View, s: Option<&Selector>) -> String {
    match s {
        None => "*".into(),
        Some(s) if !s.owner.is_empty() => format!("@{}", s.owner),
        Some(s) => match PublicKey::from_slice(&s.device) {
            Some(d) => {
                view.members.get(&d).map_or_else(|| d.to_string()[..8].to_string(), |m| m.name.clone())
            }
            None => "?".into(),
        },
    }
}

/// 可再次解析的写法，见 `api::Rule::from_key`。
fn selector_key(s: Option<&Selector>) -> String {
    match s {
        None => String::new(),
        Some(s) if !s.owner.is_empty() => format!("@{}", s.owner),
        Some(s) => PublicKey::from_slice(&s.device).map(|d| d.to_string()).unwrap_or_default(),
    }
}

fn format_rule(view: &View, r: &Rule) -> api::Rule {
    api::Rule {
        from_key: selector_key(r.from.as_ref()),
        to_key: selector_key(r.to.as_ref()),
        from: format_selector(view, r.from.as_ref()),
        to: format_selector(view, r.to.as_ref()),
        protocol: match r.protocol() {
            Protocol::Any => "any",
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => "icmp",
        }
        .into(),
        ports: format_ports(&r.ports),
    }
}

fn route_info(view: &View, route: Route) -> api::RouteInfo {
    let (kind, detail) = match route {
        Route::Direct { addr, .. } => ("direct", addr.to_string()),
        Route::Tcp { addr, .. } => ("tcp", addr.to_string()),
        Route::Relay { via, member: true, .. } => {
            let name = view.members.get(&via).map(|m| m.name.clone()).filter(|n| !n.is_empty());
            ("member", name.unwrap_or_else(|| via.to_string()[..8].into()))
        }
        Route::Relay { via, member: false, .. } => ("node", via.to_string()[..8].into()),
    };
    api::RouteInfo { kind: kind.into(), detail }
}

impl Service {
    /// 汇总当前状态。
    pub fn status(&self) -> api::Status {
        let node = &self.node;
        let (me, settings) = (node.id(), node.settings());
        let peers = node.status();
        let mut notices = self.host.notices();
        let names = self.host.names();
        let networks: Vec<_> = node.networks().each(|id, n| {
            let v = &n.view;
            let name = v.genesis.as_ref().map(|g| g.name.clone()).unwrap_or_default();
            match v.standing(&me) {
                Standing::Member => {}
                Standing::Revoked => notices.push(format!("本机已被移出网络“{name}”")),
                s => notices.push(format!(
                    "本机在网络“{name}”中的证书{}，请让管理员运行 ofl member restore，并检查系统时间",
                    if s == Standing::Expired { "已过期" } else { "已暂停" }
                )),
            }
            if v.admins.contains(&me) {
                notices.extend(
                    n.requests().map(|r| {
                        format!("“{}”申请加入网络“{name}”，指纹 {}", r.name, r.device.fingerprint())
                    }),
                );
            }
            let member = |id: &PublicKey| peers.iter().find(|p| p.id == *id);
            let mut members: Vec<_> = v
                .members
                .values()
                .map(|m| {
                    let peer = member(&m.device);
                    let path = peer.and_then(|p| p.active);
                    let rtt = peer.and_then(|p| p.paths.iter().find(|x| Some(x.0) == p.active)).map(|x| x.1);
                    api::Member {
                        id: m.device.to_string(),
                        name: m.name.clone(),
                        owner: m.owner.clone(),
                        fingerprint: m.device.fingerprint(),
                        ipv4: m.ipv4.filter(|_| !m.ipv4_conflict).map(|ip| ip.to_string()),
                        ipv6: m.ipv6.to_string(),
                        dns_name: names.devices.get(&(*id, m.device)).cloned(),
                        subnets: m.subnets.iter().map(ToString::to_string).collect(),
                        inactive_subnets: m
                            .subnets
                            .iter()
                            .filter(|s| !m.active_subnets.contains(s))
                            .map(ToString::to_string)
                            .collect(),
                        offered_subnets: v
                            .presence
                            .get(&m.device)
                            .map(|p| p.subnets.iter().map(ToString::to_string).collect())
                            .unwrap_or_default(),
                        admin: m.admin,
                        me: m.device == me,
                        standing: match m.kind {
                            ofl_identity::MemberKind::Provisional => "provisional".into(),
                            _ => "member".into(),
                        },
                        expires: m.expires,
                        path: path.map(|r| match r {
                            Route::Direct { addr, .. } => format!("直连 {addr}"),
                            r => r.to_string(),
                        }),
                        rtt_ms: rtt.map(|d| d.as_secs_f64() * 1000.0),
                        reason: peer.and_then(|p| p.reason).map(|r| r.to_string()),
                        reason_code: peer.and_then(|p| p.reason).map(|r| r.code().into()),
                        route: path.map(|r| route_info(v, r)),
                    }
                })
                .collect();
            let others = v.expired.iter().chain(&v.suspended);
            members.extend(others.map(|d| api::Member {
                id: d.to_string(),
                fingerprint: d.fingerprint(),
                me: *d == me,
                standing: standing_name(v.standing(d)).into(),
                ..Default::default()
            }));
            let now = ofl_node::network::now_unix();
            let invites = v.invites.values().filter(|i| i.used_by.is_none() && now < i.grant.expires);
            api::Network {
                id: id.to_string(),
                range: v
                    .genesis
                    .as_ref()
                    .map(|g| format!("{}/{}", Ipv4Addr::from(g.ipv4), g.prefix))
                    .unwrap_or_default(),
                admin: v.admins.contains(&me),
                standing: standing_name(v.standing(&me)).into(),
                interface: self.host.interface(id),
                domain: names.domains.get(id).cloned(),
                members,
                requests: n
                    .requests()
                    .map(|r| api::JoinRequest {
                        device: r.device.to_string(),
                        name: r.name.clone(),
                        fingerprint: r.device.fingerprint(),
                    })
                    .collect(),
                invites: invites
                    .map(|i| api::Invite {
                        id: i.id.to_string(),
                        preauthorized: i.grant.preauthorized,
                        expires: i.grant.expires,
                        contested: i.contested,
                    })
                    .collect(),
                nodes: v.policy.nodes.iter().map(format_node).collect(),
                relay: relay_name(v.policy.relay).into(),
                own_nodes_only: v.policy.own_nodes_only,
                default_deny: v.policy.default_deny,
                policy_version: v.policy.version,
                backup_pending: n.root().is_some(),
                shared_subnets: settings.shared_subnets.get(&id.to_string()).cloned().unwrap_or_default(),
                rules: v.policy.rules.iter().map(|r| format_rule(v, r)).collect(),
                broadcast: v.policy.broadcast,
                broadcast_ports: v
                    .policy
                    .broadcast_ports
                    .iter()
                    .filter_map(|p| u16::try_from(*p).ok())
                    .collect(),
                name,
            }
        });
        let stats = node.assist_stats();
        api::Status {
            version: env!("CARGO_PKG_VERSION").into(),
            device: me.to_string(),
            name: settings.device_name.clone(),
            fingerprint: me.fingerprint(),
            networks,
            joins: node
                .joins()
                .into_iter()
                .map(|(id, name, state)| api::Join {
                    network: id.to_string(),
                    name,
                    error: match state {
                        JoinState::Waiting => None,
                        JoinState::Failed(e) => Some(e),
                    },
                })
                .collect(),
            pairing: node.pairing().map(|p| {
                let (state, detail) = match p.state {
                    PairState::Waiting => ("waiting", String::new()),
                    PairState::Done(d) => ("done", d),
                    PairState::Failed(e) => ("failed", e),
                };
                api::Pairing {
                    host: p.host,
                    code: p.code,
                    network: p.network.map(|n| n.to_string()),
                    expires: p.expires,
                    state: state.into(),
                    detail,
                }
            }),
            nodes: node
                .helper_status()
                .into_iter()
                .map(|h| api::Node {
                    id: h.id.to_string(),
                    addrs: h.addrs,
                    member: h.member,
                    relay: h.relay,
                    connected: h.connected,
                    error: h.error,
                })
                .collect(),
            assist: api::Assist {
                node: node.node_id().to_string(),
                port: node.port(),
                reachable: node.reachable(),
                class: node.reach().class.code().into(),
                ipv6: node.reach().ipv6,
                address: node.public_addresses().first().map(|a| a.to_string()),
                strangers_enabled: settings.assist_strangers,
                paused: node.assist_paused(),
                known_nodes: node.known_nodes().0,
                notice_needed: settings.assist_strangers && !settings.assist_notified,
                strangers: stats.strangers,
                trusted: stats.trusted,
                relays: stats.relays,
                month_bytes: stats.month_bytes,
                relay_members: settings.relay_members,
                relay_strangers: settings.relay_strangers,
                stranger_relays: stats.stranger_relays,
                relay_month_bytes: stats.relay_month_bytes,
                relay_monthly_mb: settings.relay_monthly_mb,
                dht: node.dht_status().map(|d| (d.nodes, d.records)),
                proxy: node.proxy().map(|p| api::Proxy { bypassed: p.bypassed, interface: p.interface }),
            },
            notices,
            local: api::Local {
                subnets: self.host.local_subnets().iter().map(ToString::to_string).collect(),
                can_share: CAN_SHARE,
                subnet_routing: settings.subnet_routing,
            },
            forwards: self
                .forwards
                .list()
                .into_iter()
                .map(|(f, error)| {
                    let (network, device) = (f.network.parse().ok(), f.device.parse().ok());
                    let view = network.and_then(|n| node.networks().view(&n));
                    let net_name = view.as_ref().and_then(|v| v.genesis.as_ref()).map(|g| g.name.clone());
                    let member = view.as_ref().zip(device).and_then(|(v, d)| v.members.get(&d));
                    let dev_name = member.map(|m| m.name.clone()).filter(|n| !n.is_empty());
                    api::Forward {
                        listen: f.listen.to_string(),
                        network: net_name.unwrap_or(f.network[..8].into()),
                        device: dev_name.unwrap_or(f.device[..8].into()),
                        port: f.port,
                        error,
                    }
                })
                .collect(),
        }
    }
}
