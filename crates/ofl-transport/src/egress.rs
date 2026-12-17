//! 指定公网流量使用的物理网卡，以绕过占用默认路由的代理（设计文档 6.13）。

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

/// 用于绕过代理的物理网卡。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    /// 系统内部的网卡名。
    pub name: String,
    pub index: u32,
    /// 主动发出时使用的本机地址。
    pub ip: IpAddr,
    /// 该网卡上的全部地址，含 `ip`。从其中任何一个收到，都从该网卡回应。
    pub ips: Vec<IpAddr>,
}

/// 某个地址族的公网流量如何发出。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Exit {
    /// 由系统路由决定。
    #[default]
    System,
    Via(Egress),
    /// 只有经代理才能到达，不发送。
    Blocked,
}

/// Windows 按源地址选择网卡，同一个套接字即可逐包指定。其他系统须把套接字绑定到网卡，
/// 为此另开一个端口相同的套接字。
pub(crate) const BY_SOURCE: bool = cfg!(windows);

impl Egress {
    pub fn same_interface(&self, other: &Self) -> bool {
        self.index == other.index && self.name == other.name
    }

    /// 打开只从该网卡收发的普通 UDP 套接字。
    pub fn udp(&self) -> io::Result<tokio::net::UdpSocket> {
        let sock = crate::mux::bind_udp(SocketAddr::new(self.ip, 0), Some(self), &[])?;
        tokio::net::UdpSocket::from_std(sock)
    }

    /// 让尚未绑定地址的套接字从该网卡收发，返回应绑定的本机地址。
    pub(crate) fn prepare(&self, s: &socket2::SockRef<'_>, port: u16) -> io::Result<SocketAddr> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        s.bind_device(Some(self.name.as_bytes()))?;
        #[cfg(target_os = "macos")]
        {
            let index = std::num::NonZeroU32::new(self.index);
            match self.ip {
                IpAddr::V4(_) => s.bind_device_by_index_v4(index)?,
                IpAddr::V6(_) => s.bind_device_by_index_v6(index)?,
            }
        }
        let _ = s;
        let any = match self.ip {
            _ if BY_SOURCE => self.ip,
            IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        Ok(SocketAddr::new(any, port))
    }
}
