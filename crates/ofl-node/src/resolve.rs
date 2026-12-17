//! 解析节点的域名。代理常给出假地址，再由自己的虚拟网卡还原，绕过代理时须另行查询
//! （设计文档 6.13）。

use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use ofl_proto::is_fake;
use ofl_transport::Egress;
use tokio::task::JoinSet;

use crate::{Inner, egress::Bypass};

const MAX_ADDRS: usize = 4;
const TIMEOUT: Duration = Duration::from_secs(2);
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

impl Inner {
    /// 解析 `主机:端口`，也接受地址。经代理上网时保留假地址，此时它们是可用的。
    pub(crate) async fn resolve(&self, name: &str) -> io::Result<Vec<SocketAddr>> {
        let Some(bypass) = self.bypass() else { return system(name).await };
        match real(&bypass, name).await {
            list if list.is_empty() => Err(io::Error::other("没有得到真实的地址")),
            list => Ok(list),
        }
    }
}

pub(crate) async fn system(name: &str) -> io::Result<Vec<SocketAddr>> {
    match name.parse() {
        Ok(a) => Ok(vec![a]),
        Err(_) => Ok(tokio::net::lookup_host(name).await?.take(MAX_ADDRS).collect()),
    }
}

/// 只返回真实的地址。系统给出假地址时，改经物理网卡查询。
pub(crate) async fn real(bypass: &Bypass, name: &str) -> Vec<SocketAddr> {
    let mut list = system(name).await.unwrap_or_default();
    list.retain(|a| !is_fake(a.ip()));
    if !list.is_empty() || name.parse::<SocketAddr>().is_ok() {
        return list;
    }
    let Some((host, port)) = name.rsplit_once(':') else { return list };
    let Ok(port) = port.parse() else { return list };
    let mut tasks = JoinSet::new();
    for server in bypass.dns() {
        let Some(egress) = bypass.egress(server.is_ipv6()) else { continue };
        let (egress, host) = (egress.clone(), host.to_string());
        tasks.spawn(async move {
            let ask = |kind| query(&egress, server, &host, kind);
            let (v4, v6) = tokio::join!(ask(TYPE_A), ask(TYPE_AAAA));
            [v4.unwrap_or_default(), v6.unwrap_or_default()].concat()
        });
    }
    while let Some(r) = tasks.join_next().await {
        let found: Vec<_> = r.unwrap_or_default().into_iter().filter(|ip| !is_fake(*ip)).collect();
        if !found.is_empty() {
            return found.into_iter().take(MAX_ADDRS).map(|ip| SocketAddr::new(ip, port)).collect();
        }
    }
    list
}

async fn query(egress: &Egress, server: IpAddr, host: &str, kind: u16) -> Option<Vec<IpAddr>> {
    let id = fastrand::u16(..);
    let request = encode(id, host, kind)?;
    let sock = egress.udp().ok()?;
    sock.connect((server, 53)).await.ok()?;
    let mut buf = [0; 1500];
    for _ in 0..2 {
        sock.send(&request).await.ok()?;
        if let Ok(Ok(n)) = tokio::time::timeout(TIMEOUT, sock.recv(&mut buf)).await {
            return decode(&buf[..n], id, kind);
        }
    }
    None
}

fn encode(id: u16, host: &str, kind: u16) -> Option<Vec<u8>> {
    let mut out = id.to_be_bytes().to_vec();
    // 请求递归查询，一个问题
    out.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).ok().filter(|n| (1..64).contains(n))?);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1]);
    Some(out)
}

fn decode(data: &[u8], id: u16, kind: u16) -> Option<Vec<IpAddr>> {
    let u16_at = |at: usize| Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?));
    // 须为应答，且没有错误
    if u16_at(0)? != id || data.get(2)? & 0x80 == 0 || data.get(3)? & 0x0f != 0 {
        return None;
    }
    let skip_name = |mut at: usize| loop {
        match *data.get(at)? {
            0 => return Some(at + 1),
            n if n >= 0xc0 => return Some(at + 2),
            n => at += 1 + usize::from(n),
        }
    };
    let mut at = 12;
    for _ in 0..u16_at(4)? {
        at = skip_name(at)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..u16_at(6)? {
        at = skip_name(at)?;
        let (found, len) = (u16_at(at)?, usize::from(u16_at(at + 8)?));
        let value = data.get(at + 10..at + 10 + len)?;
        at += 10 + len;
        if found != kind {
            continue;
        }
        if let Ok(v4) = <[u8; 4]>::try_from(value) {
            out.push(v4.into());
        } else if let Ok(v6) = <[u8; 16]>::try_from(value) {
            out.push(v6.into());
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_messages() {
        assert!(encode(7, "a..b", TYPE_A).is_none());
        let mut m = encode(7, "seed.example.com", TYPE_A).unwrap();
        assert_eq!(decode(&m, 7, TYPE_A), None);
        (m[2], m[3], m[7]) = (0x81, 0x80, 2);
        // 先是别名，再是地址
        m.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]);
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 8, 8, 4, 4]);
        assert_eq!(decode(&m, 7, TYPE_A), Some(vec!["8.8.4.4".parse().unwrap()]));
        assert_eq!(decode(&m, 8, TYPE_A), None);
        for n in 0..m.len() {
            assert_eq!(decode(&m[..n], 7, TYPE_A), None);
        }
        m[3] = 0x83;
        assert_eq!(decode(&m, 7, TYPE_A), None);
    }
}
