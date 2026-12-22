//! TUN devices, platform routing policies and packet forwarding.

mod device;
mod forward;
mod options;
mod routes;
#[cfg(windows)]
mod strict_route;
mod tun;

#[cfg(unix)]
pub use device::ExternalDevice;
pub use device::validate_device_id;
pub use forward::{HandlerFactory, NetworkChanges, TcpAction, TunHandler};
#[cfg(windows)]
pub use options::AdapterDns;
#[cfg(any(windows, target_os = "linux"))]
pub use options::DnsRoutes;
pub use options::TunOptions;
#[cfg(windows)]
pub use routes::windows::dns_server_v4;
#[cfg(target_os = "linux")]
pub use routes::{maybe_add_routes, maybe_routes_clean_up};
pub use tun::{Tun, TunHost};
#[cfg(target_os = "linux")]
pub use tun_rs::DeviceBuilder;
pub use watfaq_netstack::{NetStack, Packet, TcpStream, UdpPacket, UdpSocket};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("operation error: {0}")]
    Operation(String),
}
