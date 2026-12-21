use ipnet::{IpNet, Ipv4Net, Ipv6Net};
#[cfg(any(windows, target_os = "linux"))]
use std::net::IpAddr;

/// The system policies only redirect port 53. Other ports can still be
/// intercepted when ordinary routes deliver them to the stack.
#[cfg(any(windows, target_os = "linux"))]
#[derive(Clone, Debug, Default, PartialEq)]
pub enum DnsRoutes {
    #[default]
    Disabled,
    Udp53,
    Destinations(Vec<IpAddr>),
}

#[cfg(windows)]
#[derive(Clone)]
pub enum AdapterDns {
    Disabled,
    Servers(Vec<IpAddr>),
}

#[derive(Clone, Default)]
pub struct TunOptions {
    pub enable: bool,
    pub stack: Option<String>,
    pub device_id: String,
    pub route_all: bool,
    pub routes: Vec<IpNet>,
    pub gateway: Ipv4Net,
    pub gateway_v6: Option<Ipv6Net>,
    pub mtu: Option<u16>,
    #[cfg(target_os = "linux")]
    pub so_mark: Option<u32>,
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub route_table: u32,
    #[cfg(any(windows, target_os = "linux"))]
    pub dns_routes: DnsRoutes,
    #[cfg(windows)]
    pub dns_mode: Option<AdapterDns>,
    #[cfg(windows)]
    pub intercept_dns: bool,
    #[cfg(windows)]
    pub strict_route: bool,
    #[cfg(windows)]
    pub strict_route_ipv6_exclusions: Vec<Ipv6Net>,
    #[cfg(windows)]
    pub auto_route: bool,
}
