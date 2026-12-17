//! 传输层：复用套接字、QUIC 端点、路径管理与转发通道（设计文档第 3、6、7 节）。

mod egress;
mod endpoint;
mod frag;
mod framed;
mod mux;
mod paths;
mod relay;
mod source;
mod stream;
mod tls;

pub use egress::{Egress, Exit};
pub use endpoint::{Handshake, Transport, alpn, peer_key, remote_route};
pub use frag::{Reassembler, split};
pub use framed::{recv_message, send_message};
pub use mux::{Mux, ProbeIn, Route, SockId};
pub use paths::Paths;
pub use relay::{MAX_RELAYED, RelayPort};
pub use source::{SourceLimit, SourcePermit, source_ip};
pub use stream::{StreamLink, accept_stream, connect_stream, connect_stream_on};
