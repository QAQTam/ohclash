use crate::config::config::TunConfig;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
#[cfg(any(windows, target_os = "linux"))]
use std::net::IpAddr;

/// The system policies only redirect port 53. Other ports can still be
/// intercepted when ordinary routes deliver them to the stack.
#[cfg(any(windows, target_os = "linux"))]
#[derive(Clone, Debug, Default)]
pub(super) enum DnsRoutes {
    #[default]
    Disabled,
    Udp53,
    Destinations(Vec<IpAddr>),
}

#[cfg(windows)]
#[derive(Clone)]
pub(super) enum AdapterDns {
    Disabled,
    Servers(Vec<IpAddr>),
}

#[derive(Clone, Default)]
#[cfg_attr(
    any(
        target_os = "ios",
        target_os = "tvos",
        target_os = "android",
        target_env = "ohos"
    ),
    allow(
        dead_code,
        reason = "external fd platforms do not configure device addresses or MTU"
    )
)]
pub(super) struct TunOptions {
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
    pub(super) dns_routes: DnsRoutes,
    #[cfg(windows)]
    pub(super) dns_mode: Option<AdapterDns>,
    #[cfg(windows)]
    pub intercept_dns: bool,
    #[cfg(windows)]
    pub strict_route: bool,
    #[cfg(windows)]
    pub strict_route_ipv6_exclusions: Vec<Ipv6Net>,
    #[cfg(windows)]
    pub auto_route: bool,
}

impl From<TunConfig> for TunOptions {
    fn from(cfg: TunConfig) -> Self {
        #[cfg(any(windows, target_os = "linux"))]
        use crate::config::config::TunDnsHijack;
        Self {
            enable: cfg.enable,
            stack: cfg.stack.map(|s| format!("{s:?}")),
            device_id: cfg.device_id,
            route_all: cfg.route_all,
            routes: cfg.routes,
            gateway: cfg.gateway,
            gateway_v6: cfg.gateway_v6,
            mtu: cfg.mtu,
            #[cfg(target_os = "linux")]
            so_mark: cfg.so_mark.map(u32::from),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            route_table: cfg.route_table,
            #[cfg(any(windows, target_os = "linux"))]
            dns_routes: match &cfg.dns_interception {
                TunDnsHijack::Disabled => DnsRoutes::Disabled,
                TunDnsHijack::Udp53 => DnsRoutes::Udp53,
                TunDnsHijack::Destinations(targets) => DnsRoutes::Destinations(
                    targets
                        .iter()
                        // The netstack supplies only an IP and a port.
                        .filter(|t| {
                            t.port() == 53
                                && (t.ip().is_unspecified()
                                    || **t == std::net::SocketAddr::new(t.ip(), 53))
                        })
                        .map(|t| t.ip())
                        .collect(),
                ),
            },
            #[cfg(windows)]
            dns_mode: cfg.dns_mode.map(|mode| {
                use crate::config::{config::tun_dns_servers, def::TunDnsMode};
                match mode {
                    TunDnsMode::Disabled => AdapterDns::Disabled,
                    TunDnsMode::Auto | TunDnsMode::Hijack | TunDnsMode::Native => {
                        AdapterDns::Servers(
                            tun_dns_servers(cfg.gateway, cfg.gateway_v6).collect(),
                        )
                    }
                }
            }),
            #[cfg(windows)]
            intercept_dns: cfg.dns_interception.is_enabled(),
            #[cfg(windows)]
            strict_route: cfg.strict_route,
            #[cfg(windows)]
            strict_route_ipv6_exclusions: cfg.strict_route_ipv6_exclusions,
            #[cfg(windows)]
            auto_route: cfg.auto_route,
        }
    }
}
