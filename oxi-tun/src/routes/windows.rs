use crate::{AdapterDns, DnsRoutes, TunOptions};
use ipnet::IpNet;
use network_interface::NetworkInterface;
use scopeguard::defer;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tracing::{error, info, warn};
use windows::{
    Win32::{
        Foundation::ERROR_OBJECT_ALREADY_EXISTS,
        NetworkManagement::IpHelper::{
            CreateIpForwardEntry2, DNS_INTERFACE_SETTINGS,
            DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
            DNS_SETTING_NAMESERVER, FreeInterfaceDnsSettings, GetBestRoute2,
            GetIfEntry2, GetInterfaceDnsSettings, IP_ADDRESS_PREFIX,
            InitializeIpForwardEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
            SetInterfaceDnsSettings,
        },
    },
    core::{GUID, PWSTR},
};

fn on_link_route(interface_index: u32, dest: &IpNet) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceIndex = interface_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: SocketAddr::new(dest.network(), 0).into(),
        PrefixLength: dest.prefix_len(),
    };
    let next_hop: SocketAddr = match dest {
        IpNet::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpNet::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    row.NextHop = next_hop.into();
    row.Metric = 0;
    row
}

pub fn add_route(via: &NetworkInterface, dest: &IpNet) -> io::Result<()> {
    info!("adding route to destination {} via {}", dest, via.name);
    let row = on_link_route(via.index, dest);
    let result = unsafe { CreateIpForwardEntry2(&row) };
    // Windows adds the route of the adapter's own subnet itself.
    if result == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    result
        .to_hresult()
        .ok()
        .inspect_err(|e| {
            error!(
                "failed to add route to destination {} via {}: {}",
                dest, via.name, e
            );
        })
        .map_err(io::Error::other)
}

fn get_guid(iface: &NetworkInterface) -> io::Result<GUID> {
    let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    if_row.InterfaceIndex = iface.index;

    let result = unsafe { GetIfEntry2(&mut if_row) }.to_hresult().ok();

    match result {
        Ok(_) => Ok(if_row.InterfaceGuid),
        Err(e) => {
            error!(
                "failed to get interface row with index: {} due to {}",
                iface.index, e
            );
            Err(io::Error::other(format!(
                "interface {} not found",
                iface.name
            )))
        }
    }
}

pub(super) fn configure_dns(
    cfg: &TunOptions,
    iface: &NetworkInterface,
) -> io::Result<()> {
    let Some(mode) = &cfg.dns_mode else {
        // Legacy dns-hijack: point the adapter at an address that routes into
        // the TUN so the Windows resolver's queries are intercepted.
        if let Some(server) = adapter_dns_server(cfg, iface.index)
            && let Err(e) = get_guid(iface).and_then(|guid| {
                set_dns(guid, DNS_SETTING_NAMESERVER, &server.to_string())
            })
        {
            warn!("could not configure TUN DNS: {e}");
        }
        return Ok(());
    };
    let mut v4 = String::new();
    let mut v6 = String::new();
    if let AdapterDns::Servers(servers) = mode {
        for address in servers {
            match address {
                IpAddr::V4(ip) => v4 = ip.to_string(),
                IpAddr::V6(ip) => v6 = ip.to_string(),
            }
        }
        if v4.is_empty() && v6.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN subnet has no address available for DNS",
            ));
        }
    }
    let guid = get_guid(iface)?;
    if cfg.gateway_v6.is_none() {
        return set_dns(guid, DNS_SETTING_NAMESERVER, &v4);
    }

    let previous_v4 = ipv4_dns_servers(guid)?;
    set_dual_stack_dns(&v4, &v6, &previous_v4, |flags, names| {
        set_dns(guid, flags, names)
    })
}

fn ipv4_dns_servers(guid: GUID) -> io::Result<String> {
    // Version 1 with zero flags reads the adapter's IPv4 settings.
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        ..Default::default()
    };
    unsafe { GetInterfaceDnsSettings(guid, &mut settings) }
        .to_hresult()
        .ok()
        .map_err(io::Error::other)?;
    let names = settings.NameServer;
    defer! { unsafe { FreeInterfaceDnsSettings(&mut settings) }; }
    // No static list means automatic DNS. Restore it with an empty list.
    if names.is_null() {
        Ok(String::new())
    } else {
        unsafe { names.to_string() }
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

fn set_dual_stack_dns(
    v4: &str,
    v6: &str,
    previous_v4: &str,
    mut set: impl FnMut(u32, &str) -> io::Result<()>,
) -> io::Result<()> {
    set(DNS_SETTING_NAMESERVER, v4)?;
    set(DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6, v6).inspect_err(|_| {
        if let Err(e) = set(DNS_SETTING_NAMESERVER, previous_v4) {
            error!(
                "failed to restore IPv4 adapter DNS after IPv6 DNS update failed: \
                 {e}"
            );
        }
    })
}

fn set_dns(guid: GUID, flags: u32, servers: &str) -> io::Result<()> {
    let mut names: Vec<u16> = servers.encode_utf16().chain(Some(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(flags),
        NameServer: PWSTR(names.as_mut_ptr()),
        ..Default::default()
    };
    unsafe { SetInterfaceDnsSettings(guid, &settings) }
        .to_hresult()
        .ok()
        .map_err(io::Error::other)
}

fn covers_ipv4_default(cfg: &TunOptions) -> bool {
    cfg.route_all
        || IpNet::aggregate(&cfg.routes)
            .contains(&IpNet::V4(ipnet::Ipv4Net::default()))
}

pub(super) fn adapter_dns_server(
    cfg: &TunOptions,
    tun_index: u32,
) -> Option<Ipv4Addr> {
    dns_server_v4(cfg, |ip| routes_to_interface(ip.into(), tun_index))
}

pub(super) fn routes_to_interface(ip: IpAddr, index: u32) -> bool {
    let dst = SocketAddr::new(ip, 0).into();
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = Default::default();
    // SAFETY: all input and output pointers live through the synchronous call.
    unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut route, &mut source) }.is_ok()
        && route.InterfaceIndex == index
}

pub(super) fn existing_dns_is_reachable(
    cfg: &TunOptions,
    routed_to_tun: impl Fn(IpAddr) -> bool,
) -> bool {
    match &cfg.dns_mode {
        Some(AdapterDns::Servers(servers)) => {
            servers.iter().copied().all(routed_to_tun)
        }
        _ => true,
    }
}

pub fn dns_server_v4(
    cfg: &TunOptions,
    routed_to_tun: impl Fn(Ipv4Addr) -> bool,
) -> Option<Ipv4Addr> {
    if !covers_ipv4_default(cfg) {
        return None;
    }

    let preferred = Ipv4Addr::new(1, 1, 1, 1);
    let intercepted = match &cfg.dns_routes {
        DnsRoutes::Disabled => false,
        DnsRoutes::Udp53 => true,
        DnsRoutes::Destinations(ips) => ips
            .iter()
            .any(|ip| ip.is_unspecified() || *ip == IpAddr::V4(preferred)),
    };
    if intercepted && routed_to_tun(preferred) {
        return Some(preferred);
    }

    let DnsRoutes::Destinations(targets) = &cfg.dns_routes else {
        return None;
    };
    targets.iter().find_map(|target| {
        let IpAddr::V4(ip) = *target else { return None };
        (!ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && ip != cfg.gateway.addr()
            && routed_to_tun(ip))
        .then_some(ip)
    })
}

#[cfg(test)]
#[test]
fn split_ipv4_default_triggers_dns_setup() -> anyhow::Result<()> {
    let mut cfg = TunOptions {
        routes: vec!["0.0.0.0/1".parse()?, "::/0".parse()?],
        ..Default::default()
    };
    assert!(!covers_ipv4_default(&cfg));
    cfg.routes.push("128.0.0.0/1".parse()?);
    assert!(covers_ipv4_default(&cfg));
    Ok(())
}

pub fn maybe_routes_clean_up(_: &TunOptions) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

    #[test]
    fn reused_adapter_checks_both_dns_routes_before_writing_either_family()
    -> anyhow::Result<()> {
        let routed: [IpAddr; 2] = ["198.18.0.2".parse()?, "fd00::2".parse()?];
        let mut cfg = TunOptions {
            dns_mode: Some(AdapterDns::Servers(routed.to_vec())),
            ..Default::default()
        };
        assert!(!existing_dns_is_reachable(&cfg, |ip| ip.is_ipv4()));
        assert!(!existing_dns_is_reachable(&cfg, |ip| ip.is_ipv6()));
        assert!(existing_dns_is_reachable(&cfg, |ip| routed.contains(&ip)));
        cfg.dns_mode = Some(AdapterDns::Disabled);
        assert!(existing_dns_is_reachable(&cfg, |_| false));
        Ok(())
    }

    fn ip(address: SOCKADDR_INET) -> IpAddr {
        // The address family selects the active socket address variant.
        unsafe {
            match address.si_family {
                AF_INET => IpAddr::V4(address.Ipv4.sin_addr.into()),
                AF_INET6 => IpAddr::V6(address.Ipv6.sin6_addr.into()),
                family => panic!("unexpected address family {family:?}"),
            }
        }
    }

    #[test]
    fn failed_ipv6_dns_update_restores_static_or_automatic_ipv4_dns() {
        for previous in ["192.0.2.53,192.0.2.54", ""] {
            let mut ipv4 = previous.to_owned();
            let result = set_dual_stack_dns(
                "198.18.0.2",
                "fd00::2",
                previous,
                |flags, servers| {
                    if flags == DNS_SETTING_NAMESERVER {
                        servers.clone_into(&mut ipv4);
                        return Ok(());
                    }
                    assert_eq!(flags, DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6);
                    assert_eq!(ipv4, "198.18.0.2");
                    Err(io::Error::from_raw_os_error(87))
                },
            );
            assert!(result.is_err_and(|e| e.raw_os_error() == Some(87)));
            assert_eq!(ipv4, previous);
        }
    }

    #[test]
    fn wintun_routes_use_network_prefix_and_on_link_next_hop() -> anyhow::Result<()>
    {
        for (cidr, network, next_hop) in [
            ("192.0.2.17/24", "192.0.2.0", "0.0.0.0"),
            ("2001:db8::17/64", "2001:db8::", "::"),
        ] {
            let dest: IpNet = cidr.parse()?;
            let row = on_link_route(7, &dest);
            assert_eq!(row.InterfaceIndex, 7);
            assert_eq!(row.DestinationPrefix.PrefixLength, dest.prefix_len());
            assert_eq!(ip(row.DestinationPrefix.Prefix), network.parse::<IpAddr>()?);
            assert_eq!(ip(row.NextHop), next_hop.parse::<IpAddr>()?);
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn native_dns_is_best_effort() -> anyhow::Result<()> {
    assert!(
        super::maybe_add_routes(&TunOptions::default(), "missing-test-interface")
            .is_ok()
    );
    let iface = NetworkInterface {
        index: u32::MAX,
        name: "missing-test-interface".into(),
        addr: Vec::new(),
        mac_addr: None,
        internal: false,
    };
    let mut cfg = TunOptions {
        route_all: true,
        dns_routes: DnsRoutes::Udp53,
        ..Default::default()
    };
    assert!(configure_dns(&cfg, &iface).is_ok());
    cfg.dns_mode = Some(AdapterDns::Servers(vec![IpAddr::V4(Ipv4Addr::new(
        198, 18, 0, 2,
    ))]));
    cfg.gateway = "198.18.0.1/30".parse()?;
    assert!(configure_dns(&cfg, &iface).is_err());
    Ok(())
}
