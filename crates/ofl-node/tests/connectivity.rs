//! 连接、切换、转发：在本机回环上运行多个节点。

mod common;

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::*;
use ofl_identity::{PublicKey, SecretKey};
use ofl_node::{Reason, settings::RelayUse};
use ofl_proto::ALPN_PEER;
use ofl_transport::{Paths, Route, Transport};

struct Net {
    _server: Device,
    a: Device,
    b: Device,
    id: PublicKey,
}

/// `blocked` 为真时，从一开始就切断两台设备之间的直连。
async fn net(relay: bool, blocked: bool) -> Net {
    let server = server(relay).await;
    let (a, b) = (device("a").await, device("b").await);
    block(&a, &b, blocked);
    let id = create(&a, "home", &server);
    invite(&a, &id, &b).await;
    Net { _server: server, a, b, id }
}

#[tokio::test(flavor = "multi_thread")]
async fn connects_directly() {
    let mut n = net(false, false).await;
    let took = connected(&n.a, &n.b, "直连", 10, direct).await;
    println!("批准后 {took:?} 建立直连");
    exchange(&mut n.a, &mut n.b, &n.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_when_direct_is_impossible() {
    let mut n = net(true, true).await;
    let node = |r| matches!(r, Route::Relay { member: false, .. });
    let took = connected(&n.a, &n.b, "转发", 15, node).await;
    println!("批准后 {took:?} 建立转发");
    exchange(&mut n.a, &mut n.b, &n.id).await;
    until("得出无法直连的原因", 10, || {
        let reasons = [&n.a, &n.b].map(|d| d.node.status()[0].reason);
        reasons.contains(&Some(Reason::ProbeTimeout))
    })
    .await;
}

/// a 所在网络封锁 UDP：经 TCP 连接节点，再经节点转发与 b 互通。
#[tokio::test(flavor = "multi_thread")]
async fn falls_back_to_tcp_when_udp_is_blocked() {
    let server = server(true).await;
    let (mut a, mut b) = (device("a").await, device("b").await);
    block(&a, &b, true);
    block(&a, &server, true);
    let id = create(&a, "home", &server);
    invite(&a, &id, &b).await;
    let node = |r| matches!(r, Route::Relay { member: false, .. });
    let took = connected(&a, &b, "转发", 40, node).await;
    println!("批准后 {took:?} 经 TCP 和节点建立转发");
    exchange(&mut a, &mut b, &id).await;
}

/// 禁止转发后，已有的转发立即关闭，并说明原因。
#[tokio::test(flavor = "multi_thread")]
async fn relaying_can_be_forbidden() {
    let n = net(true, true).await;
    connected(&n.a, &n.b, "转发", 15, |r| r.is_relay()).await;
    n.b.node.update_settings(|s| s.relay_mode = RelayUse::None).unwrap();
    n.a.node.update_settings(|s| s.relay_mode = RelayUse::None).unwrap();
    until("转发关闭", 10, || route(&n.a, &n.b).is_none()).await;
    let client = if n.a.node.id() < n.b.node.id() { &n.a } else { &n.b };
    until("说明原因", 30, || client.node.status()[0].reason == Some(Reason::RelayDisabled)).await;
    assert!(route(&n.a, &n.b).is_none());
}

/// 直连中断后改用转发，恢复后切回直连，期间始终是同一条 QUIC 连接。
#[tokio::test(flavor = "multi_thread")]
async fn fails_over_to_relay_and_back() {
    let mut n = net(true, false).await;
    connected(&n.a, &n.b, "直连", 10, direct).await;
    until("备用转发路径就绪", 10, || n.a.node.status()[0].paths.len() >= 2).await;
    exchange(&mut n.a, &mut n.b, &n.id).await;

    block(&n.a, &n.b, true);
    let (mut last, mut longest) = (Instant::now(), Duration::ZERO);
    let (mut sent, mut got) = (0, 0);
    let cut = Instant::now();
    let mut restored = None;
    while cut.elapsed() < Duration::from_secs(40) {
        // 连接若曾断开，这里会返回错误
        send(&n.a, &n.b, &n.id, 100).expect("连接不应中断");
        sent += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
        while n.b.rx.try_recv().is_ok() {
            got += 1;
            longest = longest.max(last.elapsed());
            last = Instant::now();
        }
        let active = [route(&n.a, &n.b), route(&n.b, &n.a)];
        if restored.is_none() && active.iter().all(|r| r.is_some_and(|r| r.is_relay())) {
            println!("切换到转发用时 {:?}", cut.elapsed());
            block(&n.a, &n.b, false);
            restored = Some(Instant::now());
        }
        if let Some(t) = restored
            && active.iter().all(|r| r.is_some_and(direct))
        {
            println!("恢复直连用时 {:?}", t.elapsed());
            println!("最长中断 {longest:?}，发送 {sent}，收到 {got}");
            assert!(longest < Duration::from_secs(3), "中断过长：{longest:?}");
            exchange(&mut n.a, &mut n.b, &n.id).await;
            return;
        }
    }
    panic!("未能恢复直连");
}

/// A、B 从未直接连接过。公网节点停掉后，仍能经共同连接的 C 协调建立直连。
#[tokio::test(flavor = "multi_thread")]
async fn members_coordinate_without_nodes() {
    let server = server(false).await;
    let (mut a, mut b, c) = (device("a").await, device("b").await, device("c").await);
    block(&a, &b, true);
    let id = create(&a, "home", &server);
    invite(&a, &id, &b).await;
    invite(&a, &id, &c).await;
    connected(&a, &c, "A 与 C 直连", 10, direct).await;
    connected(&b, &c, "B 与 C 直连", 10, direct).await;
    server.node.shutdown().await;
    for d in [&a, &b] {
        until("节点离线", 45, || d.node.helper_status().iter().all(|h| h.member || !h.connected)).await;
    }
    assert!(route(&a, &b).is_none());
    block(&a, &b, false);
    let took = connected(&a, &b, "经 C 协调的直连", 40, direct).await;
    println!("经 C 协调，{took:?} 后直连");
    exchange(&mut a, &mut b, &id).await;
}

/// 无法直连时经同网络设备转发，恢复后自动切回。
#[tokio::test(flavor = "multi_thread")]
async fn members_relay_for_each_other() {
    let server = server(false).await;
    let (mut a, mut b, c) = (device("a").await, device("b").await, device("c").await);
    c.node.update_settings(|s| s.relay_members = true).unwrap();
    block(&a, &b, true);
    let id = create(&a, "home", &server);
    invite(&a, &id, &b).await;
    invite(&a, &id, &c).await;
    let via_c = |r| matches!(r, Route::Relay { member: true, via, .. } if via == c.node.id());
    let took = connected(&a, &b, "经 C 转发", 40, via_c).await;
    println!("{took:?} 后经 C 转发");
    exchange(&mut a, &mut b, &id).await;
    block(&a, &b, false);
    // 使用转发期间按间隔重试直连，网络变化会立即触发
    a.node.network_changed();
    b.node.network_changed();
    let took = connected(&a, &b, "恢复直连", 30, direct).await;
    println!("{took:?} 后切回直连");
    exchange(&mut a, &mut b, &id).await;
}

/// 对方在运行中新增的套接字上发起连接，不经过主套接字。对应端口碰撞成功后的情形。
#[tokio::test(flavor = "multi_thread")]
async fn accepts_path_on_extra_socket() {
    let (ka, kb) = (SecretKey::generate(), SecretKey::generate());
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (a, _pa) = Transport::bind(&[local], &[]).unwrap();
    let (b, _pb) = Transport::bind(&[local], &[(ALPN_PEER, &kb)]).unwrap();
    let extra_a = a.mux.add_socket(local).unwrap();
    let extra_b = b.mux.add_socket(local).unwrap();
    let server = b.clone();
    let accepted = tokio::spawn(async move { server.accept().await.unwrap().complete().await.unwrap() });
    let first = Route::Direct { sock: extra_a, addr: b.mux.socket_addr(extra_b).unwrap() };

    // 对方密钥与预期不符时，握手失败
    let wrong = SecretKey::generate().public();
    let error = a.connect(&ka, first, wrong, ALPN_PEER).await.unwrap_err();
    assert!(format!("{error:#}").contains(&kb.public().to_string()), "{error:#}");
    let _ = accepted.await;

    let server = b.clone();
    let accepted = tokio::spawn(async move { server.accept().await.unwrap().complete().await.unwrap() });
    let conn = a.connect(&ka, first, kb.public(), ALPN_PEER).await.unwrap();
    let remote = accepted.await.unwrap();

    let paths = Paths::new(a.mux.clone(), &conn);
    let _remote_paths = Paths::new(b.mux.clone(), &remote);
    let second = Route::Direct { sock: 0, addr: b.mux.socket_addr(0).unwrap() };
    paths.add(second).await.unwrap();
    a.mux.set_blocked(first, true);
    until("旧路径失效", 10, || paths.list().len() == 1).await;
    assert_eq!(paths.active(), Some(second), "{:?}", paths.list());
    conn.send_datagram(Bytes::from_static(b"hi")).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), remote.read_datagram()).await.unwrap().unwrap();
    assert_eq!(&got[..], b"hi");
}

/// 双方对哪条路径在用的看法一致。备用路径从未启用过，对方也应知道它是备用的。
#[tokio::test(flavor = "multi_thread")]
async fn peer_learns_that_new_paths_are_standby() {
    let (ka, kb) = (SecretKey::generate(), SecretKey::generate());
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (a, _pa) = Transport::bind(&[local], &[]).unwrap();
    let (b, _pb) = Transport::bind(&[local], &[(ALPN_PEER, &kb)]).unwrap();
    let route = |sock| Route::Direct { sock: 0, addr: b.mux.socket_addr(sock).unwrap() };
    let server = b.clone();
    let accepted = tokio::spawn(async move { server.accept().await.unwrap().complete().await.unwrap() });
    let conn = a.connect(&ka, route(0), kb.public(), ALPN_PEER).await.unwrap();
    let remote = accepted.await.unwrap();
    let (ours, theirs) = (Paths::new(a.mux.clone(), &conn), Paths::new(b.mux.clone(), &remote));
    // 延迟相近，可能会切换一次，因此新增多条，总有一条从未启用
    for _ in 0..3 {
        ours.add(route(b.mux.add_socket(local).unwrap())).await.unwrap();
    }
    let active = |p: &Paths| p.list().into_iter().filter(|p| p.3).map(|p| p.0).collect::<Vec<_>>();
    until("双方使用同一条路径", 5, || {
        let (x, y) = (active(&ours), active(&theirs));
        theirs.list().len() == 4 && x.len() == 1 && x == y
    })
    .await;
}
