#[cfg(feature = "log")]
mod debug;
#[cfg(not(feature = "log"))]
mod debug {
    pub(crate) fn trace_ip_packet(_message: &str, _packet: &[u8]) {}
}
mod device;
mod kick;
mod log_shim;
mod packet;
mod ring_buffer;
mod stack;
mod tcp_close_state;
mod tcp_listener;
mod tcp_stream;
mod udp_socket;

pub use stack::{NetStack, Packet, StackSplitSink, StackSplitStream};
pub use tcp_listener::TcpListener;
pub use tcp_stream::TcpStream;
pub use udp_socket::{UdpPacket, UdpSocket};
