//! 节点协议、设备间控制协议与探测协议的定义、编解码。不包含任何网络读写。

use std::net::IpAddr;

pub mod control;
pub mod dht;
pub mod introduction;
pub mod message;
pub mod probe;

/// 设备之间的连接。
pub const ALPN_PEER: &[u8] = b"ofl-peer/1";
/// 设备与协助节点之间的连接。
pub const ALPN_NODE: &[u8] = b"ofl-node/1";
/// DHT 参与者之间，以及设备向参与者查询（设计文档 6.3）。
pub const ALPN_DHT: &[u8] = b"ofl-dht/1";

/// 数据报首字节：虚拟网卡的 IP 包，后跟 1 字节网络序号。
pub const DATAGRAM_IP: u8 = 0x00;
/// 数据报首字节：请对方转发的 QUIC 包，后跟 4 字节转发通道号。
pub const DATAGRAM_RELAY_OUT: u8 = 0x01;
/// 数据报首字节：对方转发来的 QUIC 包，后跟 4 字节转发通道号。
///
/// 两台设备可以互为转发者，因此两个方向必须区分。
pub const DATAGRAM_RELAY_IN: u8 = 0x02;

/// 是否为代理常用的假解析结果：`198.18.0.0/15` 保留给性能测试，`fc00::/8` 尚未分配，
/// 都不会是真实的地址。
pub fn is_fake(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18,
        IpAddr::V6(ip) => ip.octets()[0] == 0xfc,
    }
}

/// 是否为可能经公网到达的地址。
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let cgnat = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
            !(ip.is_private()
                || is_fake(ip.into())
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || cgnat)
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        for ip in [
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "198.18.0.5",
            "198.19.255.1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "198.20.0.1", "2400:3200::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
