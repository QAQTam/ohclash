use super::{ClashResolver, Client, EdnsClientSubnet, runtime::DnsRuntimeProvider};
use crate::common::socket_mark::SocketMark;
use std::{
    fmt::{Debug, Display, Formatter},
    net::{self, IpAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;

use hickory_net::{
    BufDnsStreamHandle, DnsHandle, client,
    h2::HttpsClientStream,
    tcp::TcpClientStream,
    tls::tls_client_connect,
    udp::UdpClientStream,
    xfer::{DnsClientStream, DnsMultiplexer, FirstAnswer},
};
use hickory_proto::{
    op::{DnsRequest, DnsRequestOptions, Message},
    rr::{
        RecordType,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    sync::{OnceCell, RwLock, Semaphore},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;
use tracing::{info, instrument, warn};

use crate::{
    Error,
    app::{
        dns::{self, RuleDispatch, helper::is_server_failure},
        net::{OutboundInterface, SharedOutboundInterface},
    },
    common::tls::{self, GLOBAL_ROOT_STORE},
    dns::{ThreadSafeDNSClient, dhcp::DhcpClient},
    proxy::OutboundHandler,
};
use anyhow::anyhow;

#[derive(Clone, Debug, PartialEq)]
pub enum DNSNetMode {
    Udp,
    Tcp,
    DoT,
    DoH,
    DoQ,
    Dhcp,
}

impl Display for DNSNetMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp => write!(f, "UDP"),
            Self::Tcp => write!(f, "TCP"),
            Self::DoT => write!(f, "DoT"),
            Self::DoH => write!(f, "DoH"),
            Self::DoQ => write!(f, "DoQ"),
            Self::Dhcp => write!(f, "DHCP"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy;
    use hickory_proto::{
        op,
        rr::{Name, rdata::opt::EdnsOption},
    };
    fn client_with_ecs(ecs: Option<EdnsClientSubnet>) -> DnsClient {
        let proxy = Arc::new(proxy::direct::Handler::new("test-proxy"));
        DnsClient::with_opts(Opts {
            father: None,
            host: url::Host::Ipv4(net::Ipv4Addr::LOCALHOST),
            port: 53,
            net: DNSNetMode::Udp,
            path: None,
            iface: None,
            default_iface: None,
            proxy,
            ecs,
            fw_mark: None,
            rule_dispatch: None,
        })
    }

    fn interface(name: &str, index: u32) -> OutboundInterface {
        OutboundInterface::from(network_interface::NetworkInterface {
            name: name.to_owned(),
            addr: vec![],
            mac_addr: None,
            index,
            internal: false,
        })
    }

    #[tokio::test]
    async fn clients_follow_the_shared_interface_unless_pinned() {
        let shared: SharedOutboundInterface =
            Arc::new(RwLock::new(Some(interface("en0", 4))));
        let mut client = client_with_ecs(None);
        client.opts.default_iface = Some(shared.clone());
        assert_eq!(client.effective_iface().await.unwrap().name, "en0");

        *shared.write().await = Some(interface("en7", 9));
        assert_eq!(client.effective_iface().await.unwrap().index, 9);

        client.opts.iface = Some(interface("utun9", 30));
        assert_eq!(client.effective_iface().await.unwrap().name, "utun9");
    }

    #[tokio::test]
    async fn reset_drops_the_connection() {
        let client = client_with_ecs(None);
        let bg = tokio::spawn(std::future::pending::<()>());
        client.inner.write().await.bg_handle = Some(bg);
        client.reset().await;
        let inner = client.inner.read().await;
        assert!(inner.c.is_none() && inner.bg_handle.is_none());
    }

    #[tokio::test]
    async fn a_connection_overtaken_by_a_reset_is_not_kept() {
        let client = client_with_ecs(None);
        let generation = client.inner.read().await.generation;
        let (c, bg) = client.rebuild_with_retries().await.unwrap();
        client.reset().await;
        assert!(client.publish(generation, c, bg).await.is_none());
        assert!(client.live_client().await.is_none());

        let generation = client.inner.read().await.generation;
        let (c, bg) = client.rebuild_with_retries().await.unwrap();
        assert!(client.publish(generation, c, bg).await.is_some());
        assert!(client.live_client().await.is_some());
    }

    fn build_message(record_type: RecordType) -> Message {
        let mut msg = Message::new(
            0,
            hickory_proto::op::MessageType::Query,
            hickory_proto::op::OpCode::Query,
        );
        let mut query = op::Query::new();
        query.set_name(Name::from_ascii("example.org").expect("valid name"));
        query.set_query_type(record_type);
        msg.add_query(query);
        msg
    }

    #[tokio::test]
    async fn full_stream_batch_fits_while_old_queries_await_cleanup() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Withhold replies until both batches have reached the upstream.
            let mut replies = Vec::new();
            for _ in 0..2 * STREAM_QUERY_LIMIT {
                let len = socket.read_u16().await.unwrap();
                let mut bytes = vec![0; usize::from(len)];
                socket.read_exact(&mut bytes).await.unwrap();
                let mut msg = Message::from_vec(&bytes).unwrap();
                msg.metadata.message_type = op::MessageType::Response;
                let bytes = msg.to_vec().unwrap();
                replies.extend_from_slice(
                    &u16::try_from(bytes.len()).unwrap().to_be_bytes(),
                );
                replies.extend(bytes);
            }
            socket.write_all(&replies).await.unwrap();
        });

        let mut client = client_with_ecs(None);
        client.opts.port = addr.port();
        client.opts.net = DNSNetMode::Tcp;
        client.stream_slots = Some(Semaphore::new(STREAM_QUERY_LIMIT));
        let handle = client.connect().await.unwrap();
        let mut msg = Message::query();
        msg.add_query(op::Query::query(
            Name::from_ascii("batch.test.").unwrap(),
            RecordType::A,
        ));
        // Keep the old response streams alive to make delayed cleanup
        // deterministic, independent of how the executor schedules the server.
        let old: Vec<_> = (0..STREAM_QUERY_LIMIT)
            .map(|_| handle.send(DnsRequest::new(msg.clone(), Default::default())))
            .collect();
        let replies = futures::future::try_join_all(
            (0..STREAM_QUERY_LIMIT).map(|_| client.exchange(&msg)),
        )
        .await
        .unwrap();
        for reply in replies {
            assert_eq!(reply.queries, msg.queries);
        }
        drop(old);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn truncated_udp_replies_are_fetched_over_tcp() -> anyhow::Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, UdpSocket},
        };

        // Windows reserves port ranges per protocol, and its ephemeral TCP
        // ports are near-sequential, so pick random ports below that range.
        let mut attempts_left = 50;
        let (tcp, addr, udp) = loop {
            let addr: std::net::SocketAddr =
                ([127, 0, 0, 1], rand::random_range(20000..40000)).into();
            let bound = async {
                anyhow::Ok((
                    TcpListener::bind(addr).await?,
                    UdpSocket::bind(addr).await?,
                ))
            };
            match bound.await {
                Ok((tcp, udp)) => break (tcp, addr, udp),
                Err(_) if attempts_left > 0 => attempts_left -= 1,
                Err(e) => return Err(e),
            }
        };
        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                let mut reply = Message::from_vec(&buf[..len])?;
                reply.metadata.message_type = op::MessageType::Response;
                reply.metadata.truncation = true;
                udp.send_to(&reply.to_vec()?, peer).await?;
            }
            anyhow::Ok(())
        });

        let mut client = client_with_ecs(None);
        client.opts.port = addr.port();
        let query = build_message(RecordType::A);

        let tcp_reply = |rcode| {
            let tcp = &tcp;
            async move {
                let (mut socket, _) = tcp.accept().await?;
                let len = socket.read_u16().await?;
                let mut bytes = vec![0; usize::from(len)];
                socket.read_exact(&mut bytes).await?;
                let mut reply = Message::from_vec(&bytes)?;
                reply.metadata.message_type = op::MessageType::Response;
                reply.metadata.response_code = rcode;
                let bytes = reply.to_vec()?;
                socket.write_u16(u16::try_from(bytes.len())?).await?;
                socket.write_all(&bytes).await?;
                anyhow::Ok(())
            }
        };
        // Without a TCP answer the cut reply is still better than none.
        for (rcode, truncated) in [
            (op::ResponseCode::NoError, false),
            (op::ResponseCode::Refused, true),
        ] {
            let (reply, served) =
                tokio::join!(client.exchange(&query), tcp_reply(rcode));
            served?;
            let reply = reply?;
            assert_eq!(reply.metadata.truncation, truncated);
            assert_eq!(reply.metadata.response_code, op::ResponseCode::NoError);
        }

        drop(tcp);
        assert!(client.exchange(&query).await?.metadata.truncation);
        Ok(())
    }

    #[tokio::test]
    async fn nameserver_lookup_is_repeated_until_it_succeeds() -> anyhow::Result<()>
    {
        let mut father = dns::MockClashResolver::new();
        let mut results = vec![
            Ok(Some(IpAddr::from([192, 0, 2, 1]))),
            Err(anyhow!("no network")),
        ];
        father
            .expect_resolve()
            .times(2)
            .returning(move |_, _| results.pop().unwrap_or(Ok(None)));
        let mut client = client_with_ecs(None);
        client.opts.host = url::Host::Domain("dns.example".to_owned());
        client.opts.father = Some(Arc::new(father));

        assert!(client.server_addr().await.is_err());
        for _ in 0..2 {
            assert_eq!(client.server_addr().await?.to_string(), "192.0.2.1:53");
        }
        Ok(())
    }

    #[tokio::test]
    async fn tcp_exchange_queues_until_a_query_completes_or_is_cancelled() {
        use futures::{SinkExt, StreamExt};
        use tokio::{net::TcpListener, task::JoinSet, time::timeout};
        use tokio_util::codec::LengthDelimitedCodec;

        fn reply(bytes: &[u8]) -> bytes::Bytes {
            let mut msg = Message::from_vec(bytes).unwrap();
            msg.metadata.message_type = op::MessageType::Response;
            msg.to_vec().unwrap().into()
        }

        let check_queue = |cancel: bool| async move {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let client = DnsClient::new_client(Opts {
                host: url::Host::Ipv4(net::Ipv4Addr::LOCALHOST),
                port: listener.local_addr().unwrap().port(),
                net: DNSNetMode::Tcp,
                path: None,
                proxy: Arc::new(proxy::direct::Handler::new("test-proxy")),
                father: None,
                iface: None,
                default_iface: None,
                ecs: None,
                fw_mark: None,
                rule_dispatch: None,
            })
            .await
            .unwrap();
            let exchange = || {
                let client = client.clone();
                async move { client.exchange(&build_message(RecordType::A)).await }
            };
            let mut active = JoinSet::new();
            let to_cancel = active.spawn(exchange());
            for _ in 1..STREAM_QUERY_LIMIT {
                active.spawn(exchange());
            }

            let (socket, _) = listener.accept().await.unwrap();
            let mut wire = LengthDelimitedCodec::builder()
                .length_field_length(2)
                .new_framed(socket);
            let first = wire.next().await.unwrap().unwrap();
            for _ in 1..STREAM_QUERY_LIMIT {
                wire.next().await.unwrap().unwrap();
            }

            let mut request = Message::query();
            request.add_query(op::Query::query(
                Name::from_ascii("queued.test.").unwrap(),
                RecordType::AAAA,
            ));
            let mut queued = Box::pin(client.exchange(&request));
            tokio::select! {
                res = &mut queued => panic!("queued query finished early: {res:?}"),
                frame = timeout(Duration::from_millis(100), wire.next()) => {
                    assert!(frame.is_err(), "extra query reached a saturated upstream");
                }
            }

            if cancel {
                to_cancel.abort();
                assert!(
                    active
                        .join_next()
                        .await
                        .unwrap()
                        .unwrap_err()
                        .is_cancelled()
                );
            } else {
                wire.send(reply(&first)).await.unwrap();
                active.join_next().await.unwrap().unwrap().unwrap();
            }

            let upstream = async {
                let next = wire.next().await.unwrap().unwrap();
                assert_eq!(
                    Message::from_vec(&next).unwrap().queries,
                    request.queries
                );
                wire.send(reply(&next)).await.unwrap();
            };
            let (response, ()) = tokio::join!(queued, upstream);
            assert_eq!(response.unwrap().queries, request.queries);
        };
        for cancel in [false, true] {
            timeout(Duration::from_secs(10), check_queue(cancel))
                .await
                .expect("TCP queue did not make progress");
        }
    }

    #[test]
    fn tls_server_name_accepts_every_host() -> anyhow::Result<()> {
        for (host, expected) in [
            ("dns.example", "dns.example"),
            ("192.0.2.1", "192.0.2.1"),
            ("[2001:db8::1]", "2001:db8::1"),
        ] {
            let name = tls_server_name(&url::Host::parse(host)?)?;
            assert_eq!(name.to_str(), expected);
        }
        Ok(())
    }

    #[test]
    fn apply_edns_client_subnet_adds_ipv4_option() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: None,
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::A);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should exist");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([1, 2, 3, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 24);
            }
            _ => panic!("unexpected edns option"),
        }
    }

    #[test]
    fn apply_edns_client_subnet_prefers_ipv6_for_aaaa() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: Some("2001:db8::/48".parse().unwrap()),
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::AAAA);

        client.apply_edns_client_subnet(&mut msg);

        let _edns = msg.edns.as_ref().expect("edns should exist");
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: None,
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::A);

        let mut edns = hickory_proto::op::Edns::new();
        {
            let opts = edns.options_mut();
            opts.insert(EdnsOption::Subnet(ClientSubnet::new(
                net::IpAddr::from([9, 8, 7, 0]),
                24,
                24,
            )));
        }
        msg.set_edns(edns);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should remain");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([9, 8, 7, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 24);
            }
            _ => panic!("unexpected edns option"),
        }
    }

    #[tokio::test]
    async fn doh_sends_configured_path_and_defaults_to_dns_query()
    -> anyhow::Result<()> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use tokio::net::TcpListener;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let cert_der = CertificateDer::from_pem_slice(cert.cert.pem().as_bytes())?;
        let key_der = PrivateKeyDer::from_pem_slice(
            cert.signing_key.serialize_pem().as_bytes(),
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone())?;
        let roots = Arc::new(roots);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        for (configured, expected) in [
            (
                Some("/api-query/custom?client=1".to_owned()),
                "/api-query/custom?client=1",
            ),
            (None, "/dns-query"),
        ] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
            let addr = listener.local_addr()?;
            let acceptor = acceptor.clone();
            let (tx, rx) = tokio::sync::oneshot::channel::<String>();

            let server = AbortOnDropHandle::new(tokio::spawn(async move {
                let (tcp, _) = listener.accept().await?;
                let tls = acceptor.accept(tcp).await?;
                let mut conn = h2::server::handshake(tls).await?;
                let (req, mut respond) = match conn.accept().await {
                    Some(Ok(stream)) => stream,
                    Some(Err(e)) => return Err(e.into()),
                    None => anyhow::bail!("h2 connection closed before request"),
                };
                let seen = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or_default();
                let _ = tx.send(seen);

                let resp_msg = op::Message::new(
                    0,
                    op::MessageType::Response,
                    op::OpCode::Query,
                );
                let body = resp_msg.to_vec()?;
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/dns-message")
                    .header("content-length", body.len())
                    .body(())?;
                let mut send = respond.send_response(resp, false)?;
                send.send_data(body.into(), true)?;
                // Wait for the peer to close without failing on teardown
                // resets.
                while let Some(Ok(_)) = conn.accept().await {}
                anyhow::Ok(())
            }));

            let opts = Opts {
                father: None,
                host: url::Host::Domain("localhost".to_owned()),
                port: addr.port(),
                net: DNSNetMode::DoH,
                path: configured,
                iface: None,
                default_iface: None,
                proxy: Arc::new(proxy::direct::Handler::new("test-proxy")),
                ecs: None,
                fw_mark: None,
                rule_dispatch: None,
            };
            let runtime = DnsRuntimeProvider::new_direct(None, None);
            let (client, bg) =
                build_doh_client(&opts, addr, runtime, roots.clone()).await?;
            let _bg = AbortOnDropHandle::new(bg);

            // RFC 8484 uses query ID 0 over DoH (hickory-net sets it too).
            let mut msg =
                op::Message::new(0, op::MessageType::Query, op::OpCode::Query);
            msg.add_query(op::Query::query(
                Name::from_ascii("example.com.")?,
                RecordType::A,
            ));
            let req = DnsRequest::new(msg, DnsRequestOptions::default());
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                client.send(req).first_answer(),
            )
            .await??;
            let seen = tokio::time::timeout(Duration::from_secs(3), rx).await??;
            assert_eq!(seen, expected);
            drop(client);
            server.abort();
            let _ = server.await;
        }
        Ok(())
    }
}

impl FromStr for DNSNetMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "UDP" => Ok(Self::Udp),
            "TCP" => Ok(Self::Tcp),
            "DoH" => Ok(Self::DoH),
            "DoT" => Ok(Self::DoT),
            "DoQ" => Ok(Self::DoQ),
            "DHCP" => Ok(Self::Dhcp),
            _ => Err(Error::DNSError("unsupported protocol".into())),
        }
    }
}

#[derive(Clone)]
pub struct Opts {
    pub father: Option<Arc<dyn ClashResolver>>,
    pub host: url::Host<String>,
    pub port: u16,
    pub net: DNSNetMode,
    /// HTTP path (and optional query) for DoH upstreams; `None` defaults to
    /// `/dns-query`.
    pub path: Option<String>,
    /// Interface the nameserver config pins this client to.
    pub iface: Option<OutboundInterface>,
    /// Interface to follow when `iface` is unset; read on every reconnect.
    pub default_iface: Option<SharedOutboundInterface>,
    pub proxy: Arc<dyn OutboundHandler>,
    pub ecs: Option<EdnsClientSubnet>,
    pub fw_mark: Option<SocketMark>,
    /// When set, upstream dials consult the rule engine (see
    /// `DnsRuntimeProvider::pick_outbound`). Only populated for `nameserver`,
    /// `fallback`, and `nameserver-policy` clients when `dns.respect-rules`
    /// is true; bootstrap clients (`default-nameserver`,
    /// `proxy-server-nameserver`) leave this `None`.
    pub rule_dispatch: Option<Arc<RuleDispatch>>,
}

#[derive(Default)]
struct Inner {
    c: Option<client::Client<DnsRuntimeProvider>>,
    bg_handle: Option<JoinHandle<()>>,
    /// Bumped by `reset`: a connection set up before it may use the old
    /// interface, and is not kept.
    generation: u64,
}

const STREAM_QUERY_LIMIT: usize = 32;

/// Leaves time to pass on the truncated reply before the client gives up.
const TCP_RETRY_TIMEOUT: Duration = Duration::from_secs(3);

/// DnsClient
pub struct DnsClient {
    stream_slots: Option<Semaphore>,
    inner: Arc<RwLock<Inner>>,
    /// Serializes (re)connects so concurrent queries don't each rebuild the
    /// stream, without holding `inner` across the connect and its retries.
    rebuild_lock: tokio::sync::Mutex<()>,

    opts: Opts,
    /// The address of `opts.host`, looked up on the first connect.
    ip: OnceCell<IpAddr>,
}

impl DnsClient {
    async fn effective_iface(&self) -> Option<OutboundInterface> {
        match (&self.opts.iface, &self.opts.default_iface) {
            (Some(iface), _) => Some(iface.clone()),
            (None, Some(default)) => default.read().await.clone(),
            (None, None) => None,
        }
    }

    /// The current client handle, if its background task is still running.
    async fn live_client(&self) -> Option<client::Client<DnsRuntimeProvider>> {
        let inner = self.inner.read().await;
        match (&inner.c, &inner.bg_handle) {
            (Some(c), Some(bg)) if !bg.is_finished() => Some(c.clone()),
            _ => None,
        }
    }

    /// Connects and publishes the new client. A connection that a reset
    /// overtook may use the interface from before it: it is dropped, and
    /// the connect repeated with the current one. Run under `rebuild_lock`.
    async fn connect(&self) -> anyhow::Result<client::Client<DnsRuntimeProvider>> {
        loop {
            let generation = self.inner.read().await.generation;
            let (client, bg) = self.rebuild_with_retries().await?;
            if let Some(client) = self.publish(generation, client, bg).await {
                return Ok(client);
            }
            info!(
                "network changed while connecting, reconnecting: {}",
                self.id()
            );
        }
    }

    /// Stores the client unless a reset happened since `generation`.
    async fn publish(
        &self,
        generation: u64,
        client: client::Client<DnsRuntimeProvider>,
        bg: JoinHandle<()>,
    ) -> Option<client::Client<DnsRuntimeProvider>> {
        let mut inner = self.inner.write().await;
        if inner.generation != generation {
            bg.abort();
            return None;
        }
        inner.c = Some(client.clone());
        inner.bg_handle = Some(bg);
        Some(client)
    }

    /// Rebuild the DNS stream with retries, waiting between attempts.
    /// Observed on iOS: EADDRNOTAVAIL during network transitions can break
    /// DNS client connections; retrying gives the OS time to settle.
    async fn rebuild_with_retries(
        &self,
    ) -> anyhow::Result<(client::Client<DnsRuntimeProvider>, JoinHandle<()>)> {
        const MAX_RETRIES: u32 = 3;
        const RETRY_DELAY: Duration = Duration::from_millis(200);

        let addr = self.server_addr().await?;
        for attempt in 0..=MAX_RETRIES {
            let iface = self.effective_iface().await;
            match dns_stream_builder(&self.opts, self.opts.net.clone(), addr, iface)
                .await
            {
                Ok(result) => {
                    if attempt > 0 {
                        info!(
                            "{}: dns client rebuild succeeded on attempt {}/{}",
                            self.id(),
                            attempt + 1,
                            MAX_RETRIES + 1
                        );
                    }
                    return Ok(result);
                }
                Err(e) if attempt < MAX_RETRIES => {
                    warn!(
                        "{}: dns client rebuild attempt {}/{} failed: {e:#}, \
                         retrying in {}ms",
                        self.id(),
                        attempt + 1,
                        MAX_RETRIES + 1,
                        RETRY_DELAY.as_millis()
                    );
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                Err(e) => {
                    warn!(
                        "{}: dns client rebuild failed after {} attempts: {e:#}",
                        self.id(),
                        MAX_RETRIES + 1
                    );
                    return Err(e.into());
                }
            }
        }
        unreachable!()
    }
}

impl DnsClient {
    pub async fn new_client(opts: Opts) -> anyhow::Result<ThreadSafeDNSClient> {
        if matches!(opts.net, DNSNetMode::Dhcp) {
            let host = opts.host.to_string();
            return Ok(Arc::new(
                DhcpClient::new(&host, opts.iface, opts.default_iface, opts.fw_mark)
                    .await,
            ));
        }
        if matches!(opts.net, DNSNetMode::DoQ) {
            return Ok(Arc::new(super::doq::DoqClient::new(opts)?));
        }
        if let url::Host::Domain(domain) = &opts.host
            && opts.father.is_none()
        {
            return Err(Error::DNSError(format!(
                "unable to resolve DNS hostname {domain} without a default resolver"
            ))
            .into());
        }
        Ok(Arc::new(Self::with_opts(opts)))
    }

    fn with_opts(opts: Opts) -> Self {
        let stream_slots = matches!(opts.net, DNSNetMode::Tcp | DNSNetMode::DoT)
            .then(|| Semaphore::new(STREAM_QUERY_LIMIT));
        Self {
            stream_slots,
            inner: Default::default(),
            rebuild_lock: Default::default(),
            opts,
            ip: OnceCell::new(),
        }
    }

    /// Not looked up in advance: a failure then, such as no network at startup,
    /// must not disable the nameserver for good.
    async fn server_addr(&self) -> anyhow::Result<net::SocketAddr> {
        let lookup = || async {
            match (&self.opts.host, &self.opts.father) {
                (url::Host::Ipv4(ip), _) => Ok((*ip).into()),
                (url::Host::Ipv6(ip), _) => Ok((*ip).into()),
                (url::Host::Domain(domain), Some(father)) => father
                    .resolve(domain, false)
                    .await?
                    .ok_or_else(|| anyhow!("no address for nameserver {domain}")),
                (url::Host::Domain(domain), None) => {
                    Err(anyhow!("no resolver for nameserver {domain}"))
                }
            }
        };
        let ip = self.ip.get_or_try_init(lookup).await?;
        Ok((*ip, self.opts.port).into())
    }

    /// Repeats a query whose UDP reply was cut off.
    async fn exchange_over_tcp(&self, req: DnsRequest) -> anyhow::Result<Message> {
        let (client, bg) = dns_stream_builder(
            &self.opts,
            DNSNetMode::Tcp,
            self.server_addr().await?,
            self.effective_iface().await,
        )
        .await?;
        let _bg = AbortOnDropHandle::new(bg);
        Ok(client.send(req).first_answer().await?.into_message())
    }

    fn apply_edns_client_subnet(&self, message: &mut Message) {
        let Some(ecs) = &self.opts.ecs else {
            return;
        };

        if ecs.ipv4.is_none() && ecs.ipv6.is_none() {
            return;
        }

        if message
            .edns
            .as_ref()
            .is_some_and(|edns| edns.option(EdnsCode::Subnet).is_some())
        {
            return;
        }

        let prefer_ipv6 = matches!(
            message.queries.first().map(|q| q.query_type()),
            Some(RecordType::AAAA)
        );

        let candidate = if prefer_ipv6 {
            ecs.ipv6
                .map(|ipv6| (net::IpAddr::from(ipv6.network()), ipv6.prefix_len()))
                .or_else(|| {
                    ecs.ipv4.map(|ipv4| {
                        (net::IpAddr::from(ipv4.network()), ipv4.prefix_len())
                    })
                })
        } else {
            ecs.ipv4
                .map(|ipv4| (net::IpAddr::from(ipv4.network()), ipv4.prefix_len()))
                .or_else(|| {
                    ecs.ipv6.map(|ipv6| {
                        (net::IpAddr::from(ipv6.network()), ipv6.prefix_len())
                    })
                })
        };

        let Some((addr, prefix)) = candidate else {
            return;
        };

        let edns = message
            .edns
            .get_or_insert_with(hickory_proto::op::Edns::new);

        let options = edns.options_mut();
        options.remove(EdnsCode::Subnet);
        options.insert(EdnsOption::Subnet(ClientSubnet::new(addr, prefix, prefix)));
    }
}

impl Debug for DnsClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsClient")
            .field("host", &self.opts.host)
            .field("port", &self.opts.port)
            .field("net", &self.opts.net)
            .field("iface", &self.opts.iface)
            .field("proxy", &self.opts.proxy.name())
            .finish()
    }
}

#[async_trait]
impl Client for DnsClient {
    fn id(&self) -> String {
        format!("{}#{}:{}", self.opts.net, self.opts.host, self.opts.port)
    }

    async fn reset(&self) {
        let mut inner = self.inner.write().await;
        inner.generation += 1;
        if let Some(bg) = inner.bg_handle.take() {
            bg.abort();
        }
        inner.c = None;
    }

    #[instrument(skip(msg), level = "trace")]
    async fn exchange(&self, msg: &Message) -> anyhow::Result<Message> {
        let _permit = match &self.stream_slots {
            Some(slots) => Some(slots.acquire().await?),
            None => None,
        };
        // Neither lock is held across the upstream query: the client handle
        // is cloned out, and (re)connects run under `rebuild_lock` only.
        let client = match self.live_client().await {
            Some(client) => client,
            None => {
                let _rebuild = self.rebuild_lock.lock().await;
                // Another query may have rebuilt the stream while we waited.
                match self.live_client().await {
                    Some(client) => client,
                    None => {
                        if self.inner.read().await.bg_handle.is_some() {
                            warn!(
                                "dns client background task is finished, likely \
                                 connection closed, restarting a new one"
                            );
                        } else {
                            info!("initializing dns client: {self:?}");
                        }
                        self.connect().await?
                    }
                }
            }
        };

        let mut outbound = msg.clone();
        self.apply_edns_client_subnet(&mut outbound);
        if outbound.metadata.id == 0 {
            outbound.metadata.id = rand::random();
        }
        let req = DnsRequest::new(outbound, DnsRequestOptions::default());
        let response = client
            .send(req.clone())
            .first_answer()
            .await
            .map_err(|err| Error::DNSError(err.to_string()))?
            .into_message();
        if response.metadata.truncation && self.opts.net == DNSNetMode::Udp {
            match timeout(TCP_RETRY_TIMEOUT, self.exchange_over_tcp(req)).await {
                Ok(Ok(full)) if !is_server_failure(&full) => return Ok(full),
                Ok(Ok(full)) => warn!(
                    "{}: retry over TCP failed: {}",
                    self.id(),
                    full.metadata.response_code
                ),
                Ok(Err(e)) => warn!("{}: retry over TCP failed: {e:#}", self.id()),
                Err(_) => warn!("{}: retry over TCP timed out", self.id()),
            }
        }
        Ok(response)
    }
}

fn multiplexed_client(
    stream: impl DnsClientStream,
    sender: BufDnsStreamHandle,
) -> (client::Client<DnsRuntimeProvider>, JoinHandle<()>) {
    // Completed or cancelled queries can still occupy slots until the next
    // multiplexer poll. Leave room for a full batch of replacements.
    let mux = DnsMultiplexer::new(stream, sender)
        .with_timeout(Duration::from_secs(5))
        .with_max_active_requests(2 * STREAM_QUERY_LIMIT);
    let (client, bg) = client::Client::from_sender(mux);
    (client, tokio::spawn(bg))
}

/// `url::Host` prints an IPv6 address in brackets, which a server name can't
/// have.
fn tls_server_name(host: &url::Host<String>) -> Result<ServerName<'static>, Error> {
    match host {
        url::Host::Domain(name) => ServerName::try_from(name.clone())
            .map_err(|e| Error::DNSError(e.to_string())),
        url::Host::Ipv4(ip) => Ok(IpAddr::V4(*ip).into()),
        url::Host::Ipv6(ip) => Ok(IpAddr::V6(*ip).into()),
    }
}

async fn build_doh_client(
    opts: &Opts,
    addr: net::SocketAddr,
    runtime: DnsRuntimeProvider,
    root_store: Arc<rustls::RootCertStore>,
) -> Result<(client::Client<DnsRuntimeProvider>, JoinHandle<()>), Error> {
    let mut tls_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec!["h2".into()];

    if !matches!(opts.host, url::Host::Domain(_)) {
        tls_config
            .dangerous()
            .set_certificate_verifier(Arc::new(tls::NoHostnameTlsVerifier::new()));
    }
    let path = opts.path.as_deref().unwrap_or("/dns-query");
    let stream = HttpsClientStream::builder(Arc::new(tls_config), runtime)
        .build(addr, opts.host.to_string().into(), path.into())
        .await
        .map_err(|x| Error::DNSError(x.to_string()))?;

    let (x, y) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
    Ok((x, tokio::spawn(y)))
}

async fn dns_stream_builder(
    opts: &Opts,
    net: DNSNetMode,
    addr: net::SocketAddr,
    iface: Option<OutboundInterface>,
) -> Result<(client::Client<DnsRuntimeProvider>, JoinHandle<()>), Error> {
    let runtime = DnsRuntimeProvider::new(
        opts.proxy.clone(),
        Arc::new(dns::SystemResolver::new(false)?),
        iface,
        opts.fw_mark,
        opts.rule_dispatch.clone(),
    );
    match net {
        DNSNetMode::Udp => {
            let stream = UdpClientStream::builder(addr, runtime)
                .with_timeout(Some(Duration::from_secs(5)))
                .build();

            let (x, y) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
            Ok((x, tokio::spawn(y)))
        }
        DNSNetMode::Tcp => {
            let (stream_future, sender) = TcpClientStream::new(
                addr,
                None,
                Some(Duration::from_secs(5)),
                runtime,
            );

            let stream = stream_future
                .await
                .map_err(|x| Error::DNSError(x.to_string()))?;
            Ok(multiplexed_client(stream, sender))
        }
        DNSNetMode::DoT => {
            let mut tls_config = ClientConfig::builder()
                .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                .with_no_client_auth();
            tls_config.alpn_protocols = vec!["dot".into(), "h2".into()];

            let server_name = tls_server_name(&opts.host)?;
            let (stream_future, sender) =
                tls_client_connect(addr, server_name, Arc::new(tls_config), runtime);

            let stream = stream_future
                .await
                .map_err(|x| Error::DNSError(x.to_string()))?;
            Ok(multiplexed_client(stream, sender))
        }
        DNSNetMode::DoH => {
            build_doh_client(opts, addr, runtime, GLOBAL_ROOT_STORE.clone()).await
        }
        DNSNetMode::DoQ => {
            Err(Error::DNSError("DoQ has its own client".to_owned()))
        }
        DNSNetMode::Dhcp => {
            Err(Error::DNSError("DHCP has its own client".to_owned()))
        }
    }
}
