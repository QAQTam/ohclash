use crate::config::config::TunConfig;
#[cfg(windows)]
use oxi_tun::AdapterDns;
#[cfg(any(windows, target_os = "linux"))]
use oxi_tun::DnsRoutes;
use oxi_tun::TunOptions;

impl From<oxi_tun::Error> for crate::Error {
    fn from(error: oxi_tun::Error) -> Self {
        match error {
            oxi_tun::Error::Io(e) => Self::Io(e),
            oxi_tun::Error::InvalidConfig(msg) => Self::InvalidConfig(msg),
            oxi_tun::Error::Operation(msg) => Self::Operation(msg),
        }
    }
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

#[cfg(all(windows, test))]
mod windows_dns {
    use oxi_tun::{TunOptions, dns_server_v4};
    use std::net::Ipv4Addr;

    #[test]
    fn adapter_dns_uses_an_intercepted_ipv4_server() -> anyhow::Result<()> {
        for (hijack, expected) in [
            ("true", Some("1.1.1.1")),
            ("['192.0.2.53:53', '1.1.1.1:53']", Some("1.1.1.1")),
            ("['any:53']", Some("1.1.1.1")),
            ("['[::]:53']", Some("1.1.1.1")),
            ("['tcp://192.0.2.53:53']", Some("192.0.2.53")),
            (
                "['192.0.2.53:5353', '198.51.100.53:53']",
                Some("198.51.100.53"),
            ),
            (
                "['127.0.0.1:53', '224.0.0.1:53', '255.255.255.255:53']",
                Some("198.18.0.2"),
            ),
            ("['198.18.0.1:53']", Some("198.18.0.2")),
            ("['[2001:db8::53]:53']", Some("198.18.0.2")),
            ("['any:5353']", Some("198.18.0.2")),
            ("[]", None),
            ("false", None),
        ] {
            let cfg: TunOptions = crate::Config::Str(format!(
                "tun: {{gateway: 198.18.0.1/24, dns-hijack: {hijack}}}"
            ))
            .try_parse_strict()?
            .tun
            .into();
            // The adapter's own DNS is a fallback for nonempty lists, only
            // when Windows would send traffic for it through this interface.
            if expected == Some("198.18.0.2") {
                assert_eq!(
                    dns_server_v4(&cfg, |ip| ip != Ipv4Addr::new(198, 18, 0, 2)),
                    None
                );
            }
            assert_eq!(
                dns_server_v4(&cfg, |_| true),
                expected.map(str::parse).transpose()?,
                "{hijack}"
            );
        }
        let cfg: TunOptions = crate::Config::Str(
            "tun: {route-address: [192.0.2.0/24], dns-hijack: ['192.0.2.53:53']}"
                .into(),
        )
        .try_parse_strict()?
        .tun
        .into();
        assert_eq!(dns_server_v4(&cfg, |_| true), None);
        Ok(())
    }

    #[test]
    fn adapter_dns_skips_servers_routed_over_another_interface() -> anyhow::Result<()>
    {
        let cfg: TunOptions = crate::Config::Str(
            "tun: {dns-hijack: ['any:53', '192.168.1.1:53', '1.1.1.1:53', \
             '9.9.9.9:53']}"
                .into(),
        )
        .try_parse_strict()?
        .tun
        .into();
        let reachable = Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(
            dns_server_v4(&cfg, |ip| ip == reachable || ip.is_unspecified()),
            Some(reachable)
        );
        assert_eq!(dns_server_v4(&cfg, |_| false), None);
        Ok(())
    }
}
