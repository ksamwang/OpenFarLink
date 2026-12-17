//! NAT 行为判断与打洞状态机（设计文档 6.5、6.6）。
//!
//! 不直接读写网络和时钟：调用方传入事件和当前时间，执行返回的动作。

mod puncher;

use std::net::SocketAddr;

pub use ofl_proto::{is_public, message::NatBehavior};
pub use puncher::{Action, Path, Puncher, Role, Side, Status};

/// 根据同一套接字在不同目标处看到的外部地址判断 NAT 行为。
///
/// 只有一个观测结果时无法判断。目标只有端口不同时，`Stable` 只是暂定结论。
pub fn classify(observed: &[SocketAddr]) -> NatBehavior {
    match observed {
        [] | [_] => NatBehavior::Unknown,
        [first, rest @ ..] if rest.iter().all(|a| a == first) => NatBehavior::Stable,
        _ => NatBehavior::Varying,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        let a: SocketAddr = "1.1.1.1:1000".parse().unwrap();
        let b: SocketAddr = "1.1.1.1:1001".parse().unwrap();
        assert_eq!(classify(&[a]), NatBehavior::Unknown);
        assert_eq!(classify(&[a, a]), NatBehavior::Stable);
        assert_eq!(classify(&[a, b]), NatBehavior::Varying);
    }
}
