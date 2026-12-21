use oxi_tun::{DnsRoutes, TunOptions, maybe_add_routes, maybe_routes_clean_up};

fn ip(args: &[&str]) -> anyhow::Result<String> {
    let output = std::process::Command::new("ip").args(args).output()?;
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn dns_policy_only_overrides_main_for_intercepted_queries() -> anyhow::Result<()> {
    ip(&["link", "add", "uplink", "type", "dummy"])?;
    crate::defer! {
        let _ = ip(&["link", "del", "uplink"]);
    }
    ip(&["link", "set", "uplink", "up"])?;
    ip(&["addr", "add", "192.0.2.1/24", "dev", "uplink"])?;
    ip(&["route", "add", "default", "dev", "uplink"])?;
    let before = ip(&["rule", "show"])?;

    for (hijack, listed_udp, listed_tcp, unlisted_udp) in [
        ("['192.0.2.53:53', '192.0.2.54:5353']", "lo", "lo", "uplink"),
        ("['any:5353']", "uplink", "uplink", "uplink"),
        ("['any:53']", "lo", "lo", "lo"),
        ("true", "lo", "uplink", "lo"),
        ("false", "uplink", "uplink", "uplink"),
    ] {
        // Interception needs Clash's DNS.
        let cfg: TunOptions = crate::Config::Str(format!(
            "dns: {{enable: true, nameserver: [192.0.2.53]}}\ntun: {{enable: true, \
             auto-route: false, route-all: true, auto-detect-interface: false, \
             route-table: 23458, dns-hijack: {hijack}}}"
        ))
        .try_parse_strict()?
        .tun
        .into();
        assert!(cfg.so_mark.is_none());
        maybe_add_routes(&cfg, "lo")?;
        for (destination, protocol, device) in [
            ("192.0.2.53", "udp", listed_udp),
            ("192.0.2.53", "tcp", listed_tcp),
            ("192.0.2.54", "udp", unlisted_udp),
            ("203.0.113.53", "udp", unlisted_udp),
        ] {
            let route = ip(&[
                "route",
                "get",
                destination,
                "ipproto",
                protocol,
                "dport",
                "53",
            ])?;
            assert!(
                route.contains(&format!(" dev {device} ")),
                "{hijack}: {route}"
            );
        }
        maybe_routes_clean_up(&cfg)?;
        assert_eq!(ip(&["rule", "show"])?, before);
        // A real TUN device would remove this route when it closes.
        ip(&["route", "del", "default", "dev", "lo", "table", "23458"])?;
    }
    Ok(())
}

#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn marked_sockets_never_route_into_the_tun() -> anyhow::Result<()> {
    use crate::app::net::{ReceivingTun, sys::routes_into_tun};

    ip(&["link", "add", "uplink", "type", "dummy"])?;
    crate::defer! {
        let _ = ip(&["link", "del", "uplink"]);
    }
    ip(&["link", "set", "uplink", "up"])?;
    ip(&["addr", "add", "192.0.2.1/24", "dev", "uplink"])?;
    ip(&["route", "add", "default", "dev", "uplink"])?;
    // `lo` stands in for the TUN.
    let tun = crate::app::net::get_interface_by_name("lo")
        .ok_or_else(|| anyhow::anyhow!("loopback interface missing"))?;
    let _tun = ReceivingTun::register(tun.index);
    let cfg = TunOptions {
        enable: true,
        route_all: true,
        route_table: 23460,
        so_mark: Some(1234),
        ..Default::default()
    };
    let (tcp, udp) = (socket2::Protocol::TCP, socket2::Protocol::UDP);
    maybe_add_routes(&cfg, "lo")?;
    let dst = "203.0.113.7:443".parse()?;
    assert!(routes_into_tun(dst, tcp, None));
    assert!(!routes_into_tun(dst, tcp, Some(1234)));
    maybe_routes_clean_up(&cfg)?;
    ip(&["route", "del", "default", "dev", "lo", "table", "23460"])?;

    // DNS on the uplink's own subnet: only port-53 rules send it to the TUN.
    let cfg = TunOptions {
        dns_routes: DnsRoutes::Udp53,
        ..cfg
    };
    maybe_add_routes(&cfg, "lo")?;
    let dns = "192.0.2.53:53".parse()?;
    assert!(routes_into_tun(dns, udp, None));
    assert!(!routes_into_tun(dns, tcp, None));
    assert!(!routes_into_tun(dns, udp, Some(1234)));
    maybe_routes_clean_up(&cfg)?;
    ip(&["route", "del", "default", "dev", "lo", "table", "23460"])?;

    // Partial routes live in the main table: marked sockets need binding.
    ip(&["route", "add", "203.0.113.0/24", "dev", "lo"])?;
    assert!(routes_into_tun(dst, tcp, Some(1234)));
    Ok(())
}
