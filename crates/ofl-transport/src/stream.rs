//! TCP 备用通道（设计文档 6.8）：所在网络封锁 UDP 时，经 TCP 连接节点，QUIC 包逐个
//! 加上长度前缀放进流中。QUIC 本身已加密，这里不再加一层 TLS。
//!
//! 流的开头是 4 字节的标识，之后每个包为 2 字节长度加内容。连接断开时，对应的路由随之失效。

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufWriter},
    net::{TcpSocket, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};

use ofl_proto::is_public;

use crate::{
    Mux, Route,
    egress::{Egress, Exit},
};

const MAGIC: &[u8; 4] = b"OFLT";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// 发送队列较短，满时丢弃，由 QUIC 处理（与 UDP 的行为一致）。
const QUEUE: usize = 512;
/// 这么久没有收到包就断开。QUIC 的保活间隔远短于此，正常的连接不会触发。
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 一条在用的 TCP 通道。丢弃时断开连接并注销路由。
pub struct StreamLink {
    pub route: Route,
    mux: Arc<Mux>,
    task: JoinHandle<()>,
}

impl StreamLink {
    /// 连接断开后返回。
    pub async fn closed(&mut self) {
        let _ = (&mut self.task).await;
    }
}

impl Drop for StreamLink {
    fn drop(&mut self) {
        self.task.abort();
        self.mux.remove_relay(self.route);
    }
}

/// 连接节点的 TCP 端口，返回可交给 [`crate::Transport::connect`] 的路由。
pub async fn connect_stream(mux: &Arc<Mux>, addr: SocketAddr) -> anyhow::Result<StreamLink> {
    let exit = if is_public(addr.ip()) { mux.exit(addr.is_ipv6()) } else { Exit::System };
    match exit {
        Exit::System => connect_stream_on(mux, addr, None).await,
        Exit::Via(e) => connect_stream_on(mux, addr, Some(&e)).await,
        Exit::Blocked => bail!("本机没有可用的 IPv6 网络"),
    }
}

/// 同上，从指定的网卡连接。`None` 表示由系统路由决定。
pub async fn connect_stream_on(
    mux: &Arc<Mux>,
    addr: SocketAddr,
    egress: Option<&Egress>,
) -> anyhow::Result<StreamLink> {
    let socket = if addr.is_ipv6() { TcpSocket::new_v6() } else { TcpSocket::new_v4() }?;
    if let Some(e) = egress {
        socket.bind(e.prepare(&socket2::SockRef::from(&socket), 0)?)?;
    }
    let mut tcp =
        tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(addr)).await.context("TCP 连接超时")??;
    tcp.write_all(MAGIC).await?;
    Ok(attach(mux, tcp, addr, IDLE_TIMEOUT))
}

/// 接受一条传入的 TCP 连接。对方须先发送标识。
pub async fn accept_stream(
    mux: &Arc<Mux>,
    mut tcp: TcpStream,
    from: SocketAddr,
) -> anyhow::Result<StreamLink> {
    let mut magic = [0; 4];
    tokio::time::timeout(CONNECT_TIMEOUT, tcp.read_exact(&mut magic)).await.context("对方没有发送标识")??;
    if &magic != MAGIC {
        bail!("不是 OpenFarLink 连接");
    }
    Ok(attach(mux, tcp, from, IDLE_TIMEOUT))
}

fn attach(mux: &Arc<Mux>, tcp: TcpStream, addr: SocketAddr, idle: Duration) -> StreamLink {
    let _ = tcp.set_nodelay(true);
    let (tx, mut rx) = mpsc::channel::<Bytes>(QUEUE);
    let route = mux.add_stream(addr, tx);
    let (mut reader, writer) = tcp.into_split();
    let inbound = mux.clone();
    let task = tokio::spawn(async move {
        let reading = async {
            let mut buf = vec![0; u16::MAX as usize];
            loop {
                let packet = async {
                    let len = reader.read_u16().await? as usize;
                    reader.read_exact(&mut buf[..len]).await
                };
                let len = tokio::time::timeout(idle, packet).await??;
                inbound.inject(route, Bytes::copy_from_slice(&buf[..len]));
            }
        };
        let writing = async {
            let mut writer = BufWriter::new(writer);
            while let Some(packet) = rx.recv().await {
                let Ok(len) = u16::try_from(packet.len()) else { continue };
                writer.write_u16(len).await?;
                writer.write_all(&packet).await?;
                // 队列中没有更多的包时才真正发出，减少系统调用
                if rx.is_empty() {
                    writer.flush().await?;
                }
            }
            std::io::Result::Ok(())
        };
        let result: std::io::Result<()> = tokio::select! {
            r = reading => r,
            r = writing => r,
        };
        if let Err(e) = result {
            tracing::debug!("TCP 通道 {addr} 断开：{e}");
        }
    });
    StreamLink { route, mux: mux.clone(), task }
}

#[cfg(test)]
mod tests {
    use ofl_identity::SecretKey;

    use super::*;
    use crate::Transport;

    /// 只经 TCP 也能完成 QUIC 握手并传输数据。
    #[tokio::test]
    async fn carries_quic() {
        let (server, client) = (SecretKey::generate(), SecretKey::generate());
        let any = ["127.0.0.1:0".parse().unwrap()];
        let (listener, _p) = Transport::bind(&any, &[(b"test", &server)]).unwrap();
        let (dialer, _p) = Transport::bind(&any, &[]).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let mux = listener.mux.clone();
        let accepting = tokio::spawn(async move {
            let (s, from) = tcp.accept().await.unwrap();
            let link = accept_stream(&mux, s, from).await.unwrap();
            let conn = listener.accept().await.unwrap().complete().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let data = recv.read_to_end(1 << 20).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
            drop(link);
        });
        let link = connect_stream(&dialer.mux, addr).await.unwrap();
        assert!(matches!(link.route, Route::Tcp { .. }));
        let conn = dialer.connect(&client, link.route, server.public(), b"test").await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(1 << 20).await.unwrap(), data);
        accepting.await.unwrap();
    }

    /// 只连接而不发送内容的来源不能一直占用名额。
    #[tokio::test]
    async fn idle_link_is_closed() {
        let (mux, _p) = Mux::bind(&["127.0.0.1:0".parse().unwrap()]).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(tcp.local_addr().unwrap()).await.unwrap();
        let (s, from) = tcp.accept().await.unwrap();
        let mut link = attach(&mux, s, from, Duration::from_millis(200));
        tokio::time::timeout(Duration::from_secs(5), link.closed()).await.expect("应断开空闲的连接");
    }

    #[tokio::test]
    async fn rejects_other_protocols() {
        let (mux, _p) = Mux::bind(&["127.0.0.1:0".parse().unwrap()]).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        });
        let (s, from) = tcp.accept().await.unwrap();
        assert!(accept_stream(&mux, s, from).await.is_err());
        client.await.unwrap();
    }
}
