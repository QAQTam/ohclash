use ipnet::IpNet;
use tracing::warn;

use crate::TunOptions;
use network_interface::NetworkInterface;

pub fn add_route(_: &NetworkInterface, _: &IpNet) -> std::io::Result<()> {
    warn!("add_route is not implemented on {}", std::env::consts::OS);
    Ok(())
}

pub fn maybe_routes_clean_up(_: &TunOptions) -> std::io::Result<()> {
    warn!(
        "maybe_routes_clean_up is not implemented on {}",
        std::env::consts::OS
    );
    Ok(())
}
