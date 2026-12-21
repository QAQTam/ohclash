use crate::{
    Error,
    app::dns::{
        config::HostValue,
        helper::{build_dns_response_message, is_server_failure},
    },
    common::{domain_name::normalize_domain, singleflight::SingleFlight, trie},
    dns::{
        ClashResolver, ResolverKind, RuleSets, ThreadSafeDNSClient,
        ThreadSafeDNSResolver,
        fakeip::FakeDns,
        filters::{Decision, FallbackFilter, PendingMmdb},
        parse_ip_literal,
    },
};
use anyhow::anyhow;
use async_trait::async_trait;
use futures::{FutureExt, StreamExt};
use hickory_proto::{op, rr};
use rand::seq::IteratorRandom;
use std::{
    net,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use tracing::{debug, error, instrument, trace, warn};

mod build;

struct ResponseCacheState {
    entries: hickory_resolver::ResponseCache,
    capacity: u64,
    generation: u64,
}

impl ResponseCacheState {
    fn new(capacity: u64) -> Self {
        Self {
            entries: hickory_resolver::ResponseCache::new(
                capacity,
                Default::default(),
            ),
            capacity,
            generation: 0,
        }
    }
}

type LookupResult =
    Result<Vec<net::IpAddr>, Arc<dyn std::error::Error + Send + Sync>>;

#[derive(Clone)]
enum Policy {
    /// Adjacent domain entries share a trie, so the most specific one applies.
    Domains(trie::StringTrie<Vec<ThreadSafeDNSClient>>),
    RuleSets(Vec<String>, Vec<ThreadSafeDNSClient>),
}

fn pick_v4(ips: &[net::IpAddr]) -> Option<net::Ipv4Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            net::IpAddr::V4(ip) => Some(*ip),
            net::IpAddr::V6(_) => None,
        })
        .choose(&mut rand::rng())
}

fn pick_v6(ips: &[net::IpAddr]) -> Option<net::Ipv6Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            net::IpAddr::V6(ip) => Some(*ip),
            net::IpAddr::V4(_) => None,
        })
        .choose(&mut rand::rng())
}

const MAX_HOSTS_CNAME_DEPTH: usize = 8;

enum ResolvedHost<'a> {
    Ips(&'a [net::IpAddr]),
    Domain(String),
}

pub struct EnhancedResolver {
    ipv6: Arc<AtomicBool>,
    /// Shared with `proxy_resolver`
    hosts: Option<Arc<trie::StringTrie<HostValue>>>,
    main: Vec<ThreadSafeDNSClient>,
    pending_lookups: SingleFlight<op::Query, LookupResult>,

    fallback: Option<Vec<ThreadSafeDNSClient>>,
    fallback_filter: FallbackFilter,
    mmdb: Option<PendingMmdb>,

    lru_cache: Option<std::sync::RwLock<ResponseCacheState>>,
    /// In config order; the first match applies.
    policy: Vec<Policy>,
    rule_sets: RuleSets,

    /// Asks `proxy-server-nameserver`.
    proxy_resolver: Option<Arc<EnhancedResolver>>,
    /// Set if a main, fallback or policy nameserver dials through a proxy:
    /// `policy` and, in place of `main` and `fallback`,
    /// `proxy-server-nameserver` or else `default-nameserver`.
    provider_resolver: Option<Arc<EnhancedResolver>>,
    /// Upstream proxy names must bypass fake-IP resolution.
    proxy_server_domains: Option<trie::StringTrie<bool>>,

    fake_dns: Option<FakeDns>,

    reverse_lookup_cache:
        Option<Arc<RwLock<lru_time_cache::LruCache<net::IpAddr, String>>>>,

    /// Resolves the hostnames of encrypted nameservers.
    bootstrap: Option<Arc<EnhancedResolver>>,
}

impl EnhancedResolver {
    #[instrument(skip(message), level = "trace")]
    pub async fn batch_exchange(
        clients: &Vec<ThreadSafeDNSClient>,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        if clients.is_empty() {
            return Err(Error::DNSError(
                "no DNS clients available for query".into(),
            )
            .into());
        }
        let mut queries: futures::stream::FuturesUnordered<_> = clients
            .iter()
            .map(|c| async move { (c, c.exchange(message).await) })
            .collect();

        // The first usable answer wins. A server-failure reply (SERVFAIL,
        // REFUSED) counts as a failure so another upstream's answer can still
        // be used; if every upstream fails, the last such reply is returned
        // (so the client sees the real rcode), else the last transport error.
        let race = async move {
            let mut failed_reply = None;
            let mut last_err = None;
            while let Some((c, res)) = queries.next().await {
                match res {
                    Ok(msg) if is_server_failure(&msg) => {
                        debug!(
                            client = c.id(),
                            rcode = ?msg.metadata.response_code,
                            "upstream returned a server failure"
                        );
                        failed_reply = Some(msg);
                    }
                    Ok(msg) => return Ok(msg),
                    Err(e) => {
                        error!(client = c.id(), err = ?e, "resolve error");
                        last_err = Some(e);
                    }
                }
            }
            match (failed_reply, last_err) {
                (Some(msg), _) => Ok(msg),
                (None, Some(e)) => Err(e),
                (None, None) => {
                    Err(Error::DNSError("no DNS response".into()).into())
                }
            }
        };

        let timeout = tokio::time::sleep(Duration::from_secs(10));

        tokio::select! {
            result = race => result,
            _ = timeout => Err(Error::DNSError("DNS query timeout".into()).into())
        }
    }

    /// guaranteed to return at least 1 IP address when Ok
    async fn lookup_ip(
        &self,
        host: &str,
        record_type: rr::RecordType,
    ) -> anyhow::Result<Vec<net::IpAddr>> {
        let mut q = op::Query::new();
        let name = rr::Name::from_str_relaxed(host)
            .map_err(|_x| anyhow!("invalid domain: {}", host))?
            .append_domain(&rr::Name::root())?; // makes it FQDN
        q.set_name(name);
        q.set_query_type(record_type);
        // Concurrent connections often need the same A or AAAA record before
        // the response cache has it. Share only resolver-generated questions:
        // requests forwarded by the DNS server can carry client-specific EDNS.
        let result = self
            .pending_lookups
            .work(q.clone(), || async move {
                let mut m = op::Message::query();
                m.add_query(q);
                m.metadata.recursion_desired = true;

                let result = self.exchange_inner(&m).await.and_then(|reply| {
                    let mut ips = Self::ip_list_of_message(&reply);
                    // An upstream may put records of the other family in the
                    // answer section; only keep the family that was asked for.
                    match record_type {
                        rr::RecordType::A => ips.retain(|ip| ip.is_ipv4()),
                        rr::RecordType::AAAA => ips.retain(|ip| ip.is_ipv6()),
                        _ => {}
                    }
                    anyhow::ensure!(
                        !ips.is_empty(),
                        "no record for hostname: {}",
                        host
                    );
                    Ok(ips)
                });
                result.map_err(|e| e.into_boxed_dyn_error().into())
            })
            .await;
        Ok(result?)
    }

    #[instrument(skip_all, level = "trace")]
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message> {
        self.exchange_with_hosts(message, true).await
    }

    async fn exchange_with_hosts(
        &self,
        message: &op::Message,
        use_cache: bool,
    ) -> anyhow::Result<op::Message> {
        let q = message
            .queries
            .first()
            .ok_or_else(|| anyhow!("invalid query"))?;

        if EnhancedResolver::is_ip_request(q)
            && let Some(domain) = EnhancedResolver::domain_name_of_message(message)
            && let Some(ResolvedHost::Domain(target)) =
                self.resolve_hosts_target(&domain)
        {
            let target_fqdn = rr::Name::from_str_relaxed(&target)
                .map_err(|_| anyhow!("invalid hosts target domain: {target}"))?
                .append_domain(&rr::Name::root())?;
            let mut target_msg = message.clone();
            if let Some(target_query) = target_msg.queries.first_mut() {
                target_query.set_name(target_fqdn.clone());
            }
            let upstream = if use_cache {
                self.exchange_inner(&target_msg).await?
            } else {
                self.exchange_no_cache(&target_msg, None).await?
            };
            let mut reply = build_dns_response_message(message, true);
            reply.metadata.response_code = upstream.metadata.response_code;
            reply.metadata.truncation = upstream.metadata.truncation;
            if !is_server_failure(&upstream) {
                reply.add_answer(rr::Record::from_rdata(
                    q.name().clone(),
                    super::super::server::DEFAULT_DNS_SERVER_TTL,
                    rr::RData::CNAME(rr::rdata::CNAME(target_fqdn)),
                ));
                reply.add_answers(upstream.answers.iter().cloned());
                reply
                    .authorities
                    .extend(upstream.authorities.iter().cloned());
            }
            return Ok(reply);
        }

        if use_cache {
            self.exchange_inner(message).await
        } else {
            self.exchange_no_cache(message, None).await
        }
    }

    async fn exchange_inner(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        let q = message
            .queries
            .first()
            .ok_or_else(|| anyhow!("invalid query"))?;

        trace!(q = q.to_string(), "start");

        let cache_generation = if let Some(lru_lock) = &self.lru_cache
            && let Ok(guard) = lru_lock.read()
        {
            if let Some(Ok(cached)) = guard.entries.get(q, Instant::now()).map(|c| {
                c.inspect_err(|x| warn!("failed to get cached message: {}", x))
            }) {
                trace!(
                    q = q.to_string(),
                    "cache hit for DNS query, returning cached response",
                );
                let mut reply = build_dns_response_message(message, true);
                reply.add_answers(cached.answers.iter().cloned());
                return Ok(reply);
            }
            Some(guard.generation)
        } else {
            None
        };

        trace!(q = q.to_string(), "querying resolver");
        let res =
            self.exchange_no_cache(message, cache_generation)
                .await
                .map(|mut r| {
                    if let Some(edns) = r.edns.as_mut() {
                        // Remove only padding options, keep everything else
                        edns.options_mut().remove(rr::rdata::opt::EdnsCode::Padding);
                    }
                    r
                });
        trace!(q = q.to_string(), "query completed");
        res
    }

    async fn exchange_no_cache(
        &self,
        message: &op::Message,
        cache_generation: Option<u64>,
    ) -> anyhow::Result<op::Message> {
        let q = message.queries.first().unwrap();

        let query = async move {
            if EnhancedResolver::is_ip_request(q) {
                return self.ip_exchange(message).await;
            }

            if let Some(matched) = self.match_policy(message) {
                return EnhancedResolver::batch_exchange(matched, message).await;
            }

            EnhancedResolver::batch_exchange(&self.main, message).await
        };

        let rv = query.await;

        if let Ok(msg) = &rv
            && let Some(generation) = cache_generation
            && let Some(lru_lock) = &self.lru_cache
            && !(q.query_type() == rr::RecordType::TXT
                && q.name().to_ascii().starts_with("_acme-challenge."))
            && msg.metadata.response_code != op::ResponseCode::NXDomain
            && !is_server_failure(msg)
            && !msg.metadata.truncation
            && {
                let ips = EnhancedResolver::ip_list_of_message(msg);
                ips.is_empty() || ips.iter().any(|ip| !ip.is_unspecified())
            }
            && let Ok(guard) = lru_lock.read()
            && guard.generation == generation
        {
            guard
                .entries
                .insert(q.clone(), Ok(msg.clone()), Instant::now());
        }

        rv
    }

    fn clear_answers(&self) {
        if let Some(lru_lock) = &self.lru_cache
            && let Ok(mut guard) = lru_lock.write()
        {
            guard.entries = hickory_resolver::ResponseCache::new(
                guard.capacity,
                Default::default(),
            );
            guard.generation = guard.generation.wrapping_add(1);
            trace!("lru_cache cleared");
        }
        self.pending_lookups.clear();
    }

    fn is_proxy_server_domain(&self, host: &str) -> bool {
        self.proxy_server_domains
            .as_ref()
            .is_some_and(|domains| domains.search(&normalize_domain(host)).is_some())
    }

    fn resolve_hosts_target<'a>(&'a self, host: &str) -> Option<ResolvedHost<'a>> {
        let hosts = self.hosts.as_ref()?;
        let mut current = normalize_domain(host);
        let first = hosts.search(&current).and_then(|n| n.get_data())?;
        let next = match first {
            HostValue::Ips(ips) => return Some(ResolvedHost::Ips(ips.as_slice())),
            HostValue::Domain(next) => normalize_domain(next),
        };

        let mut visited = std::collections::HashSet::new();
        visited.insert(current);
        if !visited.insert(next.clone()) {
            warn!(
                host = host,
                target = next,
                "detected cycle in hosts domain mapping"
            );
            return None;
        }
        current = next;

        for _ in 0..MAX_HOSTS_CNAME_DEPTH {
            let Some(entry) = hosts.search(&current).and_then(|n| n.get_data())
            else {
                return Some(ResolvedHost::Domain(current));
            };
            match entry {
                HostValue::Ips(ips) => {
                    return Some(ResolvedHost::Ips(ips.as_slice()));
                }
                HostValue::Domain(next) => {
                    let next_norm = normalize_domain(next);
                    if !visited.insert(next_norm.clone()) {
                        warn!(
                            host = host,
                            target = next_norm,
                            "detected cycle in hosts domain mapping"
                        );
                        return None;
                    }
                    current = next_norm;
                }
            }
        }
        warn!(host = host, "hosts domain mapping exceeded max depth");
        None
    }

    fn fake_dns_for(&self, host: &str) -> Option<&FakeDns> {
        self.fake_dns.as_ref().filter(|pool| {
            !self.is_proxy_server_domain(host) && !pool.should_skip(host)
        })
    }

    fn match_policy(&self, m: &op::Message) -> Option<&Vec<ThreadSafeDNSClient>> {
        if self.policy.is_empty() {
            return None;
        }
        let domain = EnhancedResolver::domain_name_of_message(m)?;
        self.policy.iter().find_map(|policy| match policy {
            Policy::Domains(trie) => trie.search(&domain)?.get_data(),
            Policy::RuleSets(names, clients) => {
                self.rule_sets.matches(names, &domain).then_some(clients)
            }
        })
    }

    #[instrument(skip_all, level = "trace")]
    async fn ip_exchange(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        if let Some(matched) = self.match_policy(message) {
            return EnhancedResolver::batch_exchange(matched, message).await;
        }

        let main_query = EnhancedResolver::batch_exchange(&self.main, message);

        let Some(fallback) = &self.fallback else {
            return main_query.await;
        };

        let domain =
            EnhancedResolver::domain_name_of_message(message).unwrap_or_default();
        match self.fallback_decision(&domain, None) {
            Decision::Nameserver => return main_query.await,
            Decision::Fallback => {
                return EnhancedResolver::batch_exchange(fallback, message).await;
            }
            Decision::NeedIp => {}
        }

        // Query main and fallback concurrently so a polluted or failed main
        // answer doesn't add a second round trip. The fallback future is
        // driven while main is pending and its result kept if it finishes
        // first; it is dropped if main's answer is accepted.
        let mut main_query = std::pin::pin!(main_query);
        let mut fallback_query =
            std::pin::pin!(EnhancedResolver::batch_exchange(fallback, message));
        let mut fallback_result = None;
        let main_result = loop {
            tokio::select! {
                r = &mut main_query => break r,
                r = &mut fallback_query, if fallback_result.is_none() => {
                    fallback_result = Some(r);
                }
            }
        };

        if let Ok(main_result) = main_result {
            let ip_list = EnhancedResolver::ip_list_of_message(&main_result);
            if let Some(ip) = ip_list.first()
                && self.fallback_decision(&domain, Some(*ip)) == Decision::Nameserver
            {
                return Ok(main_result);
            }
        }

        match fallback_result {
            Some(r) => r,
            None => fallback_query.await,
        }
    }

    fn fallback_decision(&self, domain: &str, ip: Option<net::IpAddr>) -> Decision {
        self.fallback_filter
            .decide(domain, ip, self.mmdb.as_ref(), &self.rule_sets)
    }

    // helpers
    fn is_ip_request(q: &op::Query) -> bool {
        q.query_class() == rr::DNSClass::IN
            && (q.query_type() == rr::RecordType::A
                || q.query_type() == rr::RecordType::AAAA)
    }

    fn domain_name_of_message(m: &op::Message) -> Option<String> {
        m.queries
            .first()
            .map(|x| normalize_domain(&x.name().to_ascii()))
    }

    pub(crate) fn ip_list_of_message(m: &op::Message) -> Vec<net::IpAddr> {
        // Match on the decoded RData rather than `record_type()`: a record
        // with an empty RDATA decodes as `RData::Update0(A)` and still
        // reports type A, so filtering on the type alone lets malformed
        // upstream answers through.
        m.answers
            .iter()
            .filter_map(|r| match &r.data {
                rr::RData::A(v4) => Some(net::IpAddr::V4(**v4)),
                rr::RData::AAAA(v6) => Some(net::IpAddr::V6(**v6)),
                _ => None,
            })
            .collect()
    }

    async fn save_reverse_lookup(&self, ip: net::IpAddr, domain: String) {
        if let Some(lru) = &self.reverse_lookup_cache {
            trace!("reverse lookup cache insert: {} -> {}", ip, domain);
            lru.write().await.insert(ip, domain);
        }
    }

    async fn evict_reverse_lookup(&self, ips: &[net::IpAddr]) {
        if let Some(lru) = &self.reverse_lookup_cache {
            let mut guard = lru.write().await;
            for ip in ips {
                guard.remove(ip);
            }
        }
    }
}

impl EnhancedResolver {
    fn clients(&self) -> Vec<ThreadSafeDNSClient> {
        let mut clients = self.main.clone();
        clients.extend(self.fallback.iter().flatten().cloned());
        for policy in &self.policy {
            match policy {
                Policy::Domains(trie) => trie.traverse(|_, group| {
                    clients.extend(group.iter().cloned());
                    true
                }),
                Policy::RuleSets(_, group) => {
                    clients.extend(group.iter().cloned());
                }
            }
        }
        for resolver in [&self.proxy_resolver, &self.bootstrap]
            .into_iter()
            .flatten()
        {
            clients.extend(resolver.clients());
        }
        clients
    }
}

#[async_trait]
impl ClashResolver for EnhancedResolver {
    #[instrument(skip(self), level = "trace")]
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        match self.ipv6.load(Relaxed) {
            true => {
                let fut1 = self
                    .resolve_v6(host, enhanced)
                    .map(|x| x.map(|v6| v6.map(net::IpAddr::from)));
                let fut2 = self
                    .resolve_v4(host, enhanced)
                    .map(|x| x.map(|v4| v4.map(net::IpAddr::from)));

                let futs = vec![fut1.boxed(), fut2.boxed()];
                let r = futures::future::select_ok(futs).await?;
                if r.0.is_some() || r.1.is_empty() {
                    return Ok(r.0);
                }
                let r = futures::future::select_all(r.1).await;
                r.0
            }
            false => self
                .resolve_v4(host, enhanced)
                .await
                .map(|ip| ip.map(net::IpAddr::from)),
        }
    }

    #[instrument(skip(self), level = "trace")]
    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv4Addr>> {
        if let Ok(ip) = host.parse::<net::Ipv4Addr>() {
            return Ok(Some(ip));
        }

        let lookup_host = match self.resolve_hosts_target(host) {
            Some(ResolvedHost::Ips(v)) => return Ok(pick_v4(v)),
            Some(ResolvedHost::Domain(target)) => target,
            None => {
                if enhanced && let Some(fake) = self.fake_dns_for(host) {
                    return Ok(fake.lookup_v4(host).await);
                }
                host.to_owned()
            }
        };

        match self.lookup_ip(&lookup_host, rr::RecordType::A).await {
            Ok(result) => Ok(result
                .iter()
                .filter_map(|ip| match ip {
                    net::IpAddr::V4(v4) => Some(*v4),
                    _ => None,
                })
                .choose(&mut rand::rng())),
            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self), level = "trace")]
    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv6Addr>> {
        if let Some(std::net::IpAddr::V6(ip)) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        if !self.ipv6.load(Relaxed) {
            return Err(Error::DNSError("ipv6 disabled".into()).into());
        }

        let lookup_host = match self.resolve_hosts_target(host) {
            Some(ResolvedHost::Ips(v)) => return Ok(pick_v6(v)),
            Some(ResolvedHost::Domain(target)) => target,
            None => {
                if enhanced && let Some(fake) = self.fake_dns_for(host) {
                    return Ok(fake.lookup_v6(host).await);
                }
                host.to_owned()
            }
        };

        match self.lookup_ip(&lookup_host, rr::RecordType::AAAA).await {
            Ok(result) => Ok(result
                .iter()
                .filter_map(|ip| match ip {
                    net::IpAddr::V6(v6) => Some(*v6),
                    _ => None,
                })
                .choose(&mut rand::rng())),

            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self))]
    async fn cached_for(&self, ip: net::IpAddr) -> Option<String> {
        if let Some(lru) = &self.reverse_lookup_cache
            && let Some(cached) = lru.read().await.peek(&ip)
        {
            trace!("reverse lookup cache hit: {cached} -> {ip}");
            return Some(cached.clone());
        }

        None
    }

    async fn exchange_uncached(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        self.exchange_with_hosts(message, false).await
    }

    #[instrument(skip(self), level = "trace")]
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message> {
        let rv = self.exchange(message).await?;
        let hostname = message
            .queries
            .first()
            .unwrap()
            .name()
            .to_utf8()
            .trim_end_matches('.')
            .to_owned();
        let ip_list = EnhancedResolver::ip_list_of_message(&rv);
        if !ip_list.is_empty() {
            if self.resolve_hosts_target(&hostname).is_some() {
                self.evict_reverse_lookup(&ip_list).await;
            } else {
                for ip in ip_list {
                    self.save_reverse_lookup(ip, hostname.clone()).await;
                }
            }
        }
        Ok(rv)
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(Relaxed)
    }

    fn set_ipv6(&self, enable: bool) {
        self.ipv6.store(enable, Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }

    fn proxy_server_resolver(&self) -> Option<ThreadSafeDNSResolver> {
        Some(self.proxy_resolver.clone()?)
    }

    fn provider_resolver(&self) -> Option<ThreadSafeDNSResolver> {
        Some(self.provider_resolver.clone()?)
    }

    /// Clear DNS caches under memory pressure.
    /// - reverse_lookup_cache: cleared immediately (Arc<RwLock<LruCache>>)
    /// - lru_cache: ResponseCache replaced with a clean instance.
    async fn reset_connections(&self) {
        futures::future::join_all(self.clients().iter().map(|c| c.reset())).await;
    }

    async fn clear_cache(&self) {
        if let Some(lru) = &self.reverse_lookup_cache {
            let mut guard = lru.write().await;
            guard.clear();
            trace!("reverse_lookup_cache cleared due to memory pressure");
        }
        self.clear_answers();
        for resolver in [&self.proxy_resolver, &self.provider_resolver]
            .into_iter()
            .flatten()
        {
            resolver.clear_answers();
        }
    }

    async fn rule_set_loaded(&self, name: &str) {
        if self.policy.iter().any(|policy| {
            matches!(policy, Policy::RuleSets(names, _) if names.iter().any(|x| x == name))
        }) || self.fallback_filter.uses_rule_set(name)
        {
            self.clear_answers();
            if let Some(resolver) = &self.provider_resolver {
                resolver.clear_answers();
            }
        }
    }

    async fn answers_with_fake_ip(&self, host: &str) -> bool {
        if self.resolve_hosts_target(host).is_some() {
            return false;
        }
        self.fake_dns_for(host).is_some()
    }

    fn fake_ip_enabled(&self) -> bool {
        self.fake_dns.is_some()
    }

    async fn local_response(&self, request: &op::Message) -> Option<op::Message> {
        let query = request.queries.first()?;
        let kind = query.query_type();
        let fqdn = query.name().to_ascii();
        let host = fqdn.trim_end_matches('.');
        if matches!(kind, rr::RecordType::HTTPS | rr::RecordType::SVCB) {
            let mut service_host = host;
            while service_host.starts_with('_')
                && let Some((_, parent)) = service_host.split_once('.')
            {
                service_host = parent;
            }
            if self.resolve_hosts_target(service_host).is_some() {
                return Some(build_dns_response_message(request, true));
            }
            return None;
        }
        if !matches!(kind, rr::RecordType::A | rr::RecordType::AAAA) {
            return None;
        }
        let wants_v4 = kind == rr::RecordType::A;
        let data = match self.resolve_hosts_target(host) {
            // Not saved for the reverse lookup: the dispatcher would dial the
            // name, which a remote proxy resolves without `hosts`.
            Some(ResolvedHost::Ips(ips)) if wants_v4 => {
                let picked = pick_v4(ips);
                if let Some(ip) = picked {
                    self.evict_reverse_lookup(&[net::IpAddr::V4(ip)]).await;
                }
                picked.map(rr::RData::from)
            }
            Some(ResolvedHost::Ips(ips)) if self.ipv6() => {
                let picked = pick_v6(ips);
                if let Some(ip) = picked {
                    self.evict_reverse_lookup(&[net::IpAddr::V6(ip)]).await;
                }
                picked.map(rr::RData::from)
            }
            Some(ResolvedHost::Ips(_)) => None,
            // Domain-to-domain `hosts` mappings resolve via upstream DNS in
            // `exchange()`, bypassing fake-IP (while still honoring `ipv6`).
            Some(ResolvedHost::Domain(_)) if !wants_v4 && !self.ipv6() => None,
            Some(ResolvedHost::Domain(_)) => return None,
            None => {
                let pool = self.fake_dns_for(host)?;
                if wants_v4 {
                    pool.lookup_v4(host).await.map(rr::RData::from)
                } else if self.ipv6() {
                    pool.lookup_v6(host).await.map(rr::RData::from)
                } else {
                    None
                }
            }
        };
        let mut response = build_dns_response_message(request, true);
        response.add_answers(data.map(|data| {
            rr::Record::from_rdata(
                query.name().clone(),
                super::super::server::DEFAULT_DNS_SERVER_TTL,
                data,
            )
        }));
        Some(response)
    }

    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool {
        let Some(pool) = self.fake_dns.as_ref().and_then(|fake| fake.pool(ip))
        else {
            return false;
        };
        pool.is_fake_ip(ip).await
    }

    async fn is_fake_ip_range(&self, ip: std::net::IpAddr) -> bool {
        let Some(pool) = self.fake_dns.as_ref().and_then(|fake| fake.pool(ip))
        else {
            return false;
        };
        pool.is_lease_ip(ip)
    }

    async fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        debug!("reverse lookup: {}", ip);
        let pool = self.fake_dns.as_ref()?.pool(ip)?;
        pool.reverse_lookup(ip).await
    }

    async fn flush_fakeip(&self) {
        if let Some(fake) = &self.fake_dns {
            for pool in [&fake.ipv4, &fake.ipv6].into_iter().flatten() {
                pool.flush().await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
