use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

#[cfg(all(target_os = "linux", feature = "redir"))]
use crate::proxy::redir::RedirInbound;
#[cfg(feature = "shadowsocks")]
use crate::proxy::shadowsocks::inbound::{InboundOptions, ShadowsocksInbound};
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    feature = "tproxy"
))]
use crate::proxy::tproxy::TproxyInbound;
use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::auth::ThreadSafeAuthenticator,
    config::{
        config::BindAddress,
        listener::{InboundOpts, InboundUser},
    },
    proxy::{
        anytls::inbound::{AnytlsInbound, InboundOptions as AnytlsInboundOptions},
        http::HttpInbound,
        hysteria2::inbound::{
            Hysteria2Inbound, InboundOptions as Hysteria2InboundOptions,
        },
        inbound::InboundHandlerTrait,
        mixed::MixedInbound,
        socks::inbound::SocksInbound,
        tunnel::TunnelInbound,
        utils::AllowLan,
    },
};

use crate::Dispatcher;
use futures::future::BoxFuture;
use network_interface::{Addr, NetworkInterfaceConfig};
use tracing::{Instrument, error, info, info_span, warn};

/// Builds TCP and UDP listener futures for a given handler.
fn runners_for_handler(
    handler: Arc<dyn InboundHandlerTrait>,
    name: String,
    addr: IpAddr,
    port: u16,
) -> Vec<BoxFuture<'static, Result<(), crate::Error>>> {
    let mut runners: Vec<BoxFuture<'static, Result<(), crate::Error>>> = Vec::new();

    if handler.handle_tcp() {
        let tcp_listener = handler.clone();
        let n = name.clone();
        runners.push(Box::pin(async move {
            info!("{} TCP listening at: {}:{}", n, addr, port);
            tcp_listener
                .listen_tcp()
                .await
                .inspect_err(|x| error!("handler {} tcp listen failed: {x}", n))
                .map_err(|e| e.into())
        }));
    }

    if handler.handle_udp() {
        let udp_listener = handler;
        runners.push(Box::pin(async move {
            udp_listener
                .listen_udp()
                .instrument(info_span!("udp_listener", inbound = %name))
                .await
                .inspect_err(|x| error!("handler {} udp listen failed: {x}", name))
                .map_err(|e| e.into())
        }));
    }

    runners
}

pub(crate) fn build_network_listeners(
    inbound_opts: &InboundOpts,
    allow_lan: &AllowLan,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    users_rx: Option<tokio::sync::watch::Receiver<Vec<InboundUser>>>,
    dns_resolver: Option<ThreadSafeDNSResolver>,
) -> Option<Vec<BoxFuture<'static, Result<(), crate::Error>>>> {
    let addr = inbound_opts.common_opts().listen.0;

    if cfg!(target_os = "ios") && is_ipv4_wildcard(addr) {
        return build_ios_unspecified_listeners(
            inbound_opts,
            allow_lan,
            dispatcher,
            authenticator,
            users_rx,
            dns_resolver,
        );
    }

    build_listeners_for_opts(
        inbound_opts,
        allow_lan,
        dispatcher,
        authenticator,
        users_rx,
        dns_resolver,
    )
}

fn build_listeners_for_opts(
    inbound_opts: &InboundOpts,
    allow_lan: &AllowLan,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    users_rx: Option<tokio::sync::watch::Receiver<Vec<InboundUser>>>,
    dns_resolver: Option<ThreadSafeDNSResolver>,
) -> Option<Vec<BoxFuture<'static, Result<(), crate::Error>>>> {
    let name = &inbound_opts.common_opts().name;
    let addr = inbound_opts.common_opts().listen.0;
    let port = inbound_opts.common_opts().port;
    let handler = build_handler(
        inbound_opts,
        allow_lan,
        dispatcher,
        authenticator,
        users_rx,
        dns_resolver,
    )?;
    let runners = runners_for_handler(handler, name.to_string(), addr, port);
    if runners.is_empty() {
        warn!("no listener for {}", name);
        return None;
    }
    Some(runners)
}

/// Only `0.0.0.0` is expanded per interface on iOS; `[::]` binds as is.
fn is_ipv4_wildcard(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V4(v4) if v4.is_unspecified())
}

/// Takes every usable IPv4 once, since cellular interfaces can report the
/// same one.
fn ipv4_bind_addrs(
    addrs: impl IntoIterator<Item = Ipv4Addr>,
) -> impl Iterator<Item = Ipv4Addr> {
    let mut seen = HashSet::new();
    addrs.into_iter().filter(move |ip| {
        !ip.is_unspecified()
            && !ip.is_link_local()
            && !ip.is_multicast()
            && seen.insert(*ip)
    })
}

fn build_ios_unspecified_listeners(
    inbound_opts: &InboundOpts,
    allow_lan: &AllowLan,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    users_rx: Option<tokio::sync::watch::Receiver<Vec<InboundUser>>>,
    dns_resolver: Option<ThreadSafeDNSResolver>,
) -> Option<Vec<BoxFuture<'static, Result<(), crate::Error>>>> {
    let name = &inbound_opts.common_opts().name;

    let all_ifaces = match network_interface::NetworkInterface::show() {
        Ok(ifaces) => ifaces,
        Err(e) => {
            error!("failed to get network interfaces: {e}");
            return Some(failed_listener(crate::Error::Operation(format!(
                "{name}: failed to get network interfaces: {e}"
            ))));
        }
    };

    let iface_v4s = all_ifaces
        .into_iter()
        .flat_map(|iface| iface.addr)
        .filter_map(|addr| match addr {
            Addr::V4(v4) => Some(v4.ip),
            _ => None,
        });

    let runners: Vec<_> = ipv4_bind_addrs(iface_v4s)
        .flat_map(|iface_addr| {
            let mut opts = inbound_opts.clone();
            opts.common_opts_mut().listen = BindAddress(IpAddr::V4(iface_addr));
            build_listeners_for_opts(
                &opts,
                allow_lan,
                dispatcher.clone(),
                authenticator.clone(),
                users_rx.clone(),
                dns_resolver.clone(),
            )
        })
        .flatten()
        .collect();

    if runners.is_empty() {
        warn!("no listener for {}", name);
        return Some(failed_listener(crate::Error::Operation(format!(
            "{name}: no listener on any IPv4 interface"
        ))));
    }
    Some(runners)
}

/// A runner that fails immediately, so callers record the error instead of
/// treating the inbound as started.
fn failed_listener(
    err: crate::Error,
) -> Vec<BoxFuture<'static, Result<(), crate::Error>>> {
    vec![Box::pin(async move { Err(err) })]
}

fn build_handler(
    listener: &InboundOpts,
    allow_lan: &AllowLan,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    #[allow(unused)] users_rx: Option<
        tokio::sync::watch::Receiver<Vec<InboundUser>>,
    >,
    #[allow(unused)] dns_resolver: Option<ThreadSafeDNSResolver>,
) -> Option<Arc<dyn InboundHandlerTrait>> {
    let fw_mark = listener.common_opts().fw_mark;
    let allow_lan = match listener.common_opts().allow_lan {
        Some(own) => own.into(),
        None => allow_lan.clone(),
    };
    match listener {
        InboundOpts::Http { common_opts, .. } => Some(Arc::new(HttpInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        ))),

        InboundOpts::Socks { common_opts, .. } => Some(Arc::new(SocksInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        ))),
        InboundOpts::Mixed { common_opts, .. } => Some(Arc::new(MixedInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        ))),
        #[cfg(feature = "tproxy")]
        InboundOpts::TProxy {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            common_opts,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            dns_hijack,
            ..
        } => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                Some(Arc::new(TproxyInbound::new(
                    (common_opts.listen.0, common_opts.port).into(),
                    allow_lan,
                    dispatcher,
                    fw_mark,
                    dns_resolver,
                    *dns_hijack,
                )))
            }

            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                warn!("tproxy is not supported on this platform");
                None
            }
        }
        #[cfg(feature = "redir")]
        InboundOpts::Redir {
            #[cfg(target_os = "linux")]
            common_opts,
            ..
        } => {
            #[cfg(target_os = "linux")]
            {
                Some(Arc::new(RedirInbound::new(
                    (common_opts.listen.0, common_opts.port).into(),
                    allow_lan,
                    dispatcher,
                    fw_mark,
                )))
            }
            #[cfg(not(target_os = "linux"))]
            {
                warn!("redir is not supported on this platform");
                None
            }
        }
        InboundOpts::Tunnel {
            common_opts,
            network,
            target,
            proxy,
        } => TunnelInbound::new(
            (common_opts.listen.0, common_opts.port).into(),
            dispatcher,
            network.clone(),
            target.clone(),
            fw_mark,
        )
        .inspect_err(|x| {
            warn!("tunnel inbound handler failed to create: {x}");
        })
        .map(|x| Arc::new(x.with_proxy(proxy.clone())) as _)
        .ok(),
        #[cfg(feature = "shadowsocks")]
        InboundOpts::Shadowsocks {
            common_opts,
            udp,
            cipher,
            password,
            users,
        } => {
            // Use the provided watch receiver, or create a static one for
            // non-provider (static config) inbounds whose user list never
            // changes.
            let rx = users_rx
                .unwrap_or_else(|| tokio::sync::watch::channel(users.clone()).1);
            Some(Arc::new(ShadowsocksInbound::new(InboundOptions {
                addr: (common_opts.listen.0, common_opts.port).into(),
                password: password.clone(),
                udp: *udp,
                cipher: cipher.clone(),
                allow_lan,
                dispatcher,
                authenticator,
                fw_mark: common_opts.fw_mark,
                users_rx: rx,
            })))
        }
        InboundOpts::Anytls {
            common_opts,
            password,
            certificate,
            private_key,
            fallback,
            users,
        } => {
            let rx = users_rx
                .unwrap_or_else(|| tokio::sync::watch::channel(users.clone()).1);
            match AnytlsInbound::new(AnytlsInboundOptions {
                addr: (common_opts.listen.0, common_opts.port).into(),
                password: password.clone(),
                certificate: certificate.clone(),
                private_key: private_key.clone(),
                fallback: fallback.clone(),
                allow_lan,
                dispatcher,
                fw_mark: common_opts.fw_mark,
                users_rx: rx,
            }) {
                Ok(h) => Some(Arc::new(h)),
                Err(e) => {
                    warn!("anytls inbound failed to init: {e}");
                    None
                }
            }
        }
        InboundOpts::Hysteria2 {
            common_opts,
            password,
            certificate,
            private_key,
            users,
        } => {
            let rx = users_rx
                .unwrap_or_else(|| tokio::sync::watch::channel(users.clone()).1);
            match Hysteria2Inbound::new(Hysteria2InboundOptions {
                addr: (common_opts.listen.0, common_opts.port).into(),
                password: password.clone(),
                certificate: certificate.clone(),
                private_key: private_key.clone(),
                allow_lan,
                dispatcher,
                fw_mark: common_opts.fw_mark,
                users_rx: rx,
            }) {
                Ok(h) => Some(Arc::new(h)),
                Err(e) => {
                    warn!("hysteria2 inbound failed to init: {e}");
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{failed_listener, ipv4_bind_addrs, is_ipv4_wildcard};

    fn collect(ifaces: Vec<Vec<Ipv4Addr>>) -> Vec<Ipv4Addr> {
        ipv4_bind_addrs(ifaces.into_iter().flatten()).collect()
    }

    #[tokio::test]
    async fn failed_listener_reports_error() {
        let runners =
            failed_listener(crate::Error::Operation("no listener".to_owned()));
        assert_eq!(runners.len(), 1);
        for runner in runners {
            match runner.await {
                Err(crate::Error::Operation(msg)) => assert_eq!(msg, "no listener"),
                other => panic!("unexpected result: {other:?}"),
            }
        }
    }

    #[test]
    fn only_ipv4_wildcard_is_expanded() {
        assert!(is_ipv4_wildcard(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!is_ipv4_wildcard(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!is_ipv4_wildcard(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_ipv4_wildcard(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn duplicate_addresses_bind_once() {
        let a = Ipv4Addr::new(10, 0, 0, 2);
        let b = Ipv4Addr::new(192, 168, 1, 5);
        assert_eq!(collect(vec![vec![a], vec![b], vec![a]]), vec![a, b]);
    }

    #[test]
    fn invalid_addresses_are_skipped() {
        let valid = Ipv4Addr::new(10, 0, 0, 2);
        let ifaces = vec![
            vec![Ipv4Addr::UNSPECIFIED],
            vec![Ipv4Addr::new(169, 254, 1, 1)],
            vec![Ipv4Addr::new(224, 0, 0, 1)],
            vec![],
            vec![Ipv4Addr::new(169, 254, 1, 1), valid],
        ];
        assert_eq!(collect(ifaces), vec![valid]);
    }

    #[test]
    fn loopback_is_kept() {
        assert_eq!(
            collect(vec![vec![Ipv4Addr::LOCALHOST]]),
            vec![Ipv4Addr::LOCALHOST]
        );
    }

    #[test]
    fn secondary_addresses_are_kept() {
        let first = Ipv4Addr::new(10, 0, 0, 2);
        let second = Ipv4Addr::new(10, 0, 0, 3);
        assert_eq!(collect(vec![vec![first, second]]), vec![first, second]);
    }
}
