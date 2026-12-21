//! TUN devices, platform routing policies and packet forwarding.

mod device;
mod forward;
mod options;
mod routes;
#[cfg(windows)]
mod strict_route;

pub use device::{Opened, open_device, validate_device_id};
#[cfg(windows)]
pub use device::{clear_pending_removal, mark_pending_removal, wait_until_removed};
pub use forward::{HandlerFactory, NetworkChanges, TcpAction, TunHandler, run};
#[cfg(windows)]
pub use options::AdapterDns;
#[cfg(any(windows, target_os = "linux"))]
pub use options::DnsRoutes;
pub use options::TunOptions;
#[cfg(target_os = "linux")]
pub use routes::maybe_add_routes;
pub use routes::maybe_routes_clean_up;
#[cfg(windows)]
pub use routes::windows::dns_server_v4;
#[cfg(windows)]
pub use strict_route::Policy;
pub use tun_rs::AsyncDevice;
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
