use super::{EnhancedResolver, Policy, ResponseCacheState};
use crate::{
    app::{net::SharedOutboundInterface, profile::ThreadSafeCacheFile},
    common::{domain_name::normalize_domain, trie},
    config::{def::DNSMode, internal::proxy::PROXY_DIRECT},
    dns::{
        Config, RuleDispatch, ThreadSafeDNSClient,
        config::{NameServer, PolicyMatcher},
        dns_client::DNSNetMode,
        fakeip::{FakeDns, FileStore, InMemStore, Pool, Store},
        filters::PendingMmdb,
        helper::make_clients,
    },
};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::RwLock;
use tracing::{debug, warn};

/// Whether a nameserver of the main resolver dials through a proxy.
fn uses_proxy(cfg: &Config) -> bool {
    cfg.nameserver
        .iter()
        .chain(&cfg.fallback)
        .chain(cfg.nameserver_policy.iter().flat_map(|p| &p.nameservers))
        // DHCP clients ignore `#proxy`.
        .filter(|ns| ns.net != DNSNetMode::Dhcp)
        .any(|ns| ns.proxy.as_deref().is_some_and(|p| p != PROXY_DIRECT))
}

/// Bootstrap nameservers ignore `#proxy`, which config validation warns
/// about.
fn direct(servers: Vec<NameServer>) -> Vec<NameServer> {
    servers
        .into_iter()
        .map(|ns| NameServer { proxy: None, ..ns })
        .collect()
}

impl EnhancedResolver {
    /// Only asks `main`: no policies, cache or fake IPs.
    pub(super) fn with_main(main: Vec<ThreadSafeDNSClient>) -> Self {
        Self {
            pending_lookups: Default::default(),
            ipv6: Default::default(),
            hosts: None,
            main,
            fallback: None,
            fallback_filter: Default::default(),
            mmdb: None,
            lru_cache: None,
            policy: vec![],
            rule_sets: Default::default(),

            proxy_resolver: None,
            provider_resolver: None,
            proxy_server_domains: None,

            fake_dns: None,

            reverse_lookup_cache: None,
            bootstrap: None,
        }
    }

    /// For testing purpose
    #[cfg(test)]
    pub async fn new_default() -> Self {
        use std::net::Ipv4Addr;

        Self::with_main(
            make_clients(
                vec![NameServer {
                    net: DNSNetMode::Udp,
                    host: url::Host::Ipv4(Ipv4Addr::from_octets([8, 8, 8, 8])),
                    port: 53,
                    path: None,
                    interface: None,
                    proxy: None,
                }],
                None,
                std::sync::Arc::new(tokio::sync::RwLock::new(
                    std::collections::HashMap::new(),
                )),
                None,
                None,
                None,
                None,
            )
            .await,
        )
    }

    pub(crate) async fn new(
        cfg: Config,
        store: ThreadSafeCacheFile,
        mmdb: Option<PendingMmdb>,
        outbounds: crate::proxy::utils::OutboundHandlerRegistry,
        rule_dispatch: Option<Arc<RuleDispatch>>,
        interface: Option<SharedOutboundInterface>,
    ) -> Self {
        let edns_client_subnet = cfg.edns_client_subnet.clone();
        let main_uses_proxy = uses_proxy(&cfg);
        let hosts = cfg.hosts.map(Arc::new);

        let default_resolver = Arc::new(Self {
            hosts: hosts.clone(),
            ..Self::with_main(
                make_clients(
                    direct(cfg.default_nameserver.clone()),
                    None,
                    Arc::new(RwLock::new(std::collections::HashMap::new())),
                    edns_client_subnet.clone(),
                    cfg.fw_mark,
                    // default-nameserver is the bootstrap path used to resolve
                    // DoH/DoT hostnames: it MUST NOT go through the rules.
                    None,
                    interface.clone(),
                )
                .await,
            )
        });

        let ipv6 = Arc::new(AtomicBool::new(cfg.ipv6));
        let proxy_clients = match cfg.proxy_server_nameserver {
            Some(servers) => {
                let clients = make_clients(
                    direct(servers),
                    Some(default_resolver.clone()),
                    Arc::new(RwLock::new(std::collections::HashMap::new())),
                    edns_client_subnet.clone(),
                    cfg.fw_mark,
                    // proxy-server-nameserver resolves the proxies themselves;
                    // routing it through rules would create a bootstrap cycle.
                    None,
                    interface.clone(),
                )
                .await;
                if clients.is_empty() {
                    warn!(
                        "no usable proxy-server-nameserver clients were \
                         initialized; proxy server domain resolution will fall \
                         back to the main nameservers"
                    );
                }
                clients
            }
            None => vec![],
        };
        let provider_clients = if proxy_clients.is_empty() {
            default_resolver.main.clone()
        } else {
            proxy_clients.clone()
        };
        let proxy_resolver = (!proxy_clients.is_empty()).then(|| {
            Arc::new(Self {
                ipv6: ipv6.clone(),
                hosts: hosts.clone(),
                lru_cache: Some(std::sync::RwLock::new(ResponseCacheState::new(
                    1024,
                ))),
                ..Self::with_main(proxy_clients)
            })
        });

        // Only plain outbounds are available before the manager finishes
        // initialization.
        let plain_outbounds = outbounds.read().await;
        let proxy_server_domains = plain_outbounds
            .values()
            .filter_map(|x| x.server_name())
            .collect::<Vec<_>>();

        let proxy_server_domains_trie = if !proxy_server_domains.is_empty() {
            let mut domains = trie::StringTrie::new();
            for server in proxy_server_domains {
                domains.insert(&normalize_domain(server), Arc::new(true));
                debug!("added proxy server domain: {}", server);
            }
            Some(domains)
        } else {
            None
        };

        if mmdb.is_none() && cfg.fallback_filter.uses_geoip() {
            warn!(
                "dns.fallback-filter: GEOIP rules never match because `mmdb` is \
                 not set"
            );
        }

        let mut policy = Vec::new();
        for entry in &cfg.nameserver_policy {
            let clients = make_clients(
                entry.nameservers.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
                interface.clone(),
            )
            .await;
            match &entry.matcher {
                PolicyMatcher::RuleSets(names) => {
                    policy.push(Policy::RuleSets(names.clone(), clients));
                }
                PolicyMatcher::Domains(domains) => {
                    if !matches!(policy.last(), Some(Policy::Domains(_))) {
                        policy.push(Policy::Domains(trie::StringTrie::new()));
                    }
                    let Some(Policy::Domains(trie)) = policy.last_mut() else {
                        unreachable!()
                    };
                    let clients = Arc::new(clients);
                    for domain in domains {
                        trie.insert(domain, clients.clone());
                    }
                }
            }
        }

        // Main nameservers that dial through a proxy wait for the groups,
        // which wait for the providers.
        let provider_resolver = (main_uses_proxy && !provider_clients.is_empty())
            .then(|| {
                Arc::new(Self {
                    ipv6: ipv6.clone(),
                    hosts: hosts.clone(),
                    lru_cache: Some(std::sync::RwLock::new(
                        ResponseCacheState::new(1024),
                    )),
                    policy: policy.clone(),
                    rule_sets: cfg.rule_sets.clone(),
                    ..Self::with_main(provider_clients)
                })
            });

        Self {
            pending_lookups: Default::default(),
            ipv6,
            main: make_clients(
                cfg.nameserver.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
                interface.clone(),
            )
            .await,
            hosts,
            fallback: if !cfg.fallback.is_empty() {
                Some(
                    make_clients(
                        cfg.fallback.clone(),
                        Some(default_resolver.clone()),
                        outbounds.clone(),
                        edns_client_subnet.clone(),
                        cfg.fw_mark,
                        rule_dispatch.clone(),
                        interface.clone(),
                    )
                    .await,
                )
            } else {
                None
            },
            fallback_filter: cfg.fallback_filter,
            mmdb,
            lru_cache: Some(std::sync::RwLock::new(ResponseCacheState::new(1024))),
            policy,
            rule_sets: cfg.rule_sets.clone(),
            fake_dns: match cfg.enhance_mode {
                DNSMode::FakeIp => {
                    let build_pool = |net: ipnet::IpNet| {
                        let cache: Box<dyn Store> = if cfg.store_fake_ip {
                            Box::new(FileStore::new(
                                store.clone(),
                                net.network().is_ipv6(),
                            ))
                        } else {
                            Box::new(InMemStore::new(InMemStore::size_for(net)))
                        };
                        Pool::new(net, cache).with_reserved(&cfg.tun_reserved_ips)
                    };
                    let mut skipped = trie::StringTrie::new();
                    for host in &cfg.fake_ip_filter {
                        skipped.insert(&normalize_domain(host), Arc::new(true));
                    }
                    Some(FakeDns {
                        ipv4: cfg
                            .fake_ip_range
                            .0
                            .and_then(|net| build_pool(net.into())),
                        // The TUN may have no IPv6 address if IPv6 is only
                        // enabled at runtime.
                        ipv6: cfg
                            .fake_ip_range6
                            .0
                            .filter(|_| cfg.ipv6)
                            .and_then(|net| build_pool(net.into())),
                        skipped_hostnames: skipped,
                        skipped_rule_sets: cfg.fake_ip_filter_rule_sets,
                        rule_sets: cfg.rule_sets,
                    })
                }
                DNSMode::RedirHost => {
                    warn!(
                        "dns redir-host is not supported and will not do anything"
                    );
                    None
                }
                _ => None,
            },

            proxy_resolver,
            provider_resolver,
            proxy_server_domains: proxy_server_domains_trie,

            reverse_lookup_cache: Some(Arc::new(RwLock::new(
                lru_time_cache::LruCache::with_expiry_duration_and_capacity(
                    Duration::from_secs(3), /* should be shorter than TTL so
                                             * client won't be connecting to a
                                             * different server after the ip is
                                             * reverse mapped to hostname and
                                             * being resolved again */
                    1024,
                ),
            ))),
            bootstrap: Some(default_resolver),
        }
    }
}
