//! TUN devices and platform routing policies.

mod device;
mod options;
mod routes;
#[cfg(windows)]
mod strict_route;

pub use device::{Opened, open_device, validate_device_id};
#[cfg(windows)]
pub use device::{
    clear_pending_removal, close_device, mark_pending_removal, wait_until_removed,
};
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
#[cfg(target_os = "linux")]
pub use tun_rs::DeviceBuilder;
pub use tun_rs::{AsyncDevice, async_framed};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("operation error: {0}")]
    Operation(String),
}
