//! TUN routes. Each platform module provides the same functions:
//!
//! - `add_route`: send one destination range to the TUN;
//! - `maybe_routes_clean_up`: undo what the TUN set up.
//!
//! Linux and FreeBSD also provide `setup_policy_routing`, which sends all
//! traffic to the TUN while our own still reaches the network.

#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(any(target_os = "freebsd", test))]
mod freebsd_route_msg;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd"
)))]
mod other;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(target_os = "freebsd")]
use self::freebsd as platform;
#[cfg(target_os = "linux")]
use self::linux as platform;
#[cfg(target_os = "macos")]
use self::macos as platform;
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd"
)))]
use self::other as platform;
#[cfg(windows)]
use self::windows as platform;

#[cfg(target_os = "freebsd")]
pub use freebsd::{destroy_tun_device, ensure_tun_device};
use platform::add_route;
pub use platform::maybe_routes_clean_up;

use tracing::warn;

use crate::TunOptions;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};

fn tun_interface(tun_name: &str) -> std::io::Result<NetworkInterface> {
    NetworkInterface::show()
        .map_err(std::io::Error::other)?
        .into_iter()
        .find(|iface| iface.name == tun_name)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("tun interface {} not found", tun_name),
            )
        })
}

/// Windows: an adapter that already existed keeps its own DNS settings, so a
/// profile that manages them has to configure it without touching routes.
#[cfg(windows)]
pub(super) fn configure_existing_dns(
    cfg: &TunOptions,
    name: &str,
) -> std::io::Result<()> {
    if cfg.dns_mode.is_some() {
        let iface = tun_interface(name)?;
        if windows::existing_dns_is_reachable(cfg, |ip| {
            windows::routes_to_interface(ip, iface.index)
        }) {
            windows::configure_dns(cfg, &iface)?;
        } else {
            warn!(
                "keeping DNS on existing TUN {name}: configured DNS servers are \
                 not routed through the adapter"
            );
        }
    }
    Ok(())
}

/// Routes that send all traffic to the TUN while leaving the system's
/// default route in place: the two halves of each family.
#[cfg(any(test, not(any(target_os = "linux", target_os = "freebsd"))))]
fn all_traffic_routes(v6: bool) -> Vec<ipnet::IpNet> {
    use ipnet::{IpNet, Ipv4Net, Ipv6Net};
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut routes = vec![
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 1)),
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(128, 0, 0, 0), 1)),
    ];
    if v6 {
        routes.extend([
            IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 1)),
            IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::from_bits(1 << 127), 1)),
        ]);
    }
    routes
}

/// `routes` without 0.0.0.0/8 and ::/8, except the NAT64 prefixes (RFC 6052,
/// RFC 8215) in ::/8. macOS finds the default route for sockets bound to an
/// interface by looking up the unspecified address, which must not lead to
/// the TUN.
#[cfg(any(test, target_os = "macos"))]
fn spare_unspecified(routes: &[ipnet::IpNet]) -> Vec<ipnet::IpNet> {
    use ipnet::{IpNet, Ipv4Net, Ipv6Net};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn subtract(net: IpNet, hole: &IpNet, out: &mut Vec<IpNet>) {
        if hole.contains(&net) {
            return;
        }
        if !net.contains(hole) {
            out.push(net);
            return;
        }
        if let Ok(subnets) = net.subnets(net.prefix_len() + 1) {
            for subnet in subnets {
                subtract(subnet, hole, out);
            }
        }
    }

    let holes = [
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 8)),
        IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 8)),
    ];
    let mut spared = routes.to_vec();
    for hole in &holes {
        let mut out = Vec::new();
        for net in spared {
            subtract(net, hole, &mut out);
        }
        spared = out;
    }
    for (segment, prefix) in [(0, 96), (1, 48)] {
        let addr = Ipv6Addr::new(0x64, 0xff9b, segment, 0, 0, 0, 0, 0);
        let nat64 = IpNet::V6(Ipv6Net::new_assert(addr, prefix));
        if routes.iter().any(|r| r.contains(&nat64)) {
            spared.push(nat64);
        }
    }
    spared
}

/// Linux and FreeBSD send all traffic to the TUN by policy routing, keeping
/// our own traffic out with a socket mark or a separate FIB.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn add_routes(
    cfg: &TunOptions,
    tun_iface: &NetworkInterface,
) -> std::io::Result<()> {
    if cfg.route_all {
        return platform::setup_policy_routing(cfg, tun_iface);
    }
    #[cfg(target_os = "freebsd")]
    freebsd::check_route_table(cfg)?;
    for r in &distinct(cfg.routes.clone()) {
        add_route(tun_iface, r)?;
    }
    // FreeBSD has no socket marks: our own DIRECT traffic to the listed
    // destinations must take the bypass FIB.
    #[cfg(target_os = "freebsd")]
    freebsd::setup_partial_fib(cfg, tun_iface)?;
    Ok(())
}

/// Elsewhere all traffic goes through the two halves of each family, which
/// leaves the system's default route in place. The TUN may not list its IPv6
/// address yet, so the configuration decides.
///
/// macOS spares the unspecified address: sockets bound to the outbound
/// interface with nothing scoped to it fall back to the default route, which
/// XNU finds by looking that address up.
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn add_routes(
    cfg: &TunOptions,
    tun_iface: &NetworkInterface,
) -> std::io::Result<()> {
    let routes = if cfg.route_all {
        all_traffic_routes(cfg.gateway_v6.is_some())
    } else {
        cfg.routes.clone()
    };
    #[cfg(target_os = "macos")]
    let routes = spare_unspecified(&routes);
    for r in &distinct(routes) {
        add_route(tun_iface, r)?;
    }
    Ok(())
}

/// `routes` without repeats: adding a route twice fails.
fn distinct(mut routes: Vec<ipnet::IpNet>) -> Vec<ipnet::IpNet> {
    routes.sort();
    routes.dedup();
    routes
}

#[allow(dead_code)]
pub fn maybe_add_routes(cfg: &TunOptions, tun_name: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    let configure_dns = cfg.dns_mode.is_some();
    #[cfg(not(windows))]
    let configure_dns = false;
    if cfg.route_all || !cfg.routes.is_empty() || configure_dns {
        let tun_iface = tun_interface(tun_name)?;

        if cfg.route_all {
            warn!(
                "route_all is enabled, all traffic will be routed through the tun \
                 interface"
            );
        }
        add_routes(cfg, &tun_iface)?;

        #[cfg(windows)]
        windows::configure_dns(cfg, &tun_iface)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{all_traffic_routes, distinct, spare_unspecified};

    fn covered(routes: &[ipnet::IpNet], ip: IpAddr) -> bool {
        routes.iter().any(|r| r.contains(&ip))
    }

    #[test]
    fn repeated_routes_are_added_once() -> anyhow::Result<()> {
        let routes: Vec<ipnet::IpNet> = ["10.0.0.0/8", "192.0.2.0/24", "10.0.0.0/8"]
            .into_iter()
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        assert_eq!(distinct(routes).len(), 2);
        Ok(())
    }

    #[test]
    fn halves_cover_everything() -> anyhow::Result<()> {
        let routes = all_traffic_routes(true);
        assert_eq!(routes.len(), 4);
        for ip in ["0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "ffff::1"] {
            assert!(covered(&routes, ip.parse()?), "{ip}");
        }
        Ok(())
    }

    #[test]
    fn sparing_the_unspecified_address_covers_the_rest() -> anyhow::Result<()> {
        let routes = spare_unspecified(&all_traffic_routes(true));
        assert_eq!(routes.len(), 18);
        for ip in ["0.0.0.0", "0.255.255.255", "::", "::1", "::ffff:1.2.3.4"] {
            assert!(!covered(&routes, ip.parse()?), "{ip}");
        }
        for ip in [
            "1.0.0.0",
            "1.1.1.1",
            "127.0.0.1",
            "223.5.5.5",
            "255.255.255.255",
            "100::",
            "2001:db8::1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "fe80::1",
            "ffff::1",
        ] {
            assert!(covered(&routes, ip.parse()?), "{ip}");
        }
        // Without gaps: the IPv4 ranges add up to all but 0.0.0.0/8.
        let v4: u64 = routes
            .iter()
            .filter(|r| matches!(r, ipnet::IpNet::V4(_)))
            .map(|r| 1u64 << (32 - r.prefix_len()))
            .sum();
        assert_eq!(v4, (1u64 << 32) - (1u64 << 24));
        assert!(
            spare_unspecified(&all_traffic_routes(false))
                .iter()
                .all(|r| r.addr().is_ipv4())
        );
        Ok(())
    }

    #[test]
    fn partial_routes_spare_the_unspecified_address_too() -> anyhow::Result<()> {
        let routes: Vec<ipnet::IpNet> = [
            "0.0.0.0/5",
            "0.0.0.0/8",
            "0.1.0.0/16",
            "192.168.0.0/16",
            "::/3",
        ]
        .into_iter()
        .map(str::parse)
        .collect::<Result<_, _>>()?;
        let spared = spare_unspecified(&routes);
        for ip in ["0.0.0.0", "0.1.2.3", "::"] {
            assert!(!covered(&spared, ip.parse()?), "{ip}");
        }
        for ip in [
            "1.2.3.4",
            "7.255.255.255",
            "192.168.1.1",
            "1000::1",
            "64:ff9b::1",
        ] {
            assert!(covered(&spared, ip.parse()?), "{ip}");
        }
        // Routes clear of both ranges stay as they are.
        assert!(spared.contains(&"192.168.0.0/16".parse()?));
        // NAT64 only where a route covered it.
        let v4_only = spare_unspecified(&routes[..4]);
        assert!(!covered(&v4_only, "64:ff9b::1".parse()?));
        Ok(())
    }
}
