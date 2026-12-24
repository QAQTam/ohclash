use std::{
    fmt::{Debug, Formatter},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::anyhow;
use async_trait::async_trait;
use hickory_proto::op::Message;
use quinn::{
    ClientConfig as QuicClientConfig, Connection, Endpoint, TransportConfig,
    crypto::rustls::QuicClientConfig as RustlsQuicClientConfig,
};
use rustls::ClientConfig;
use tokio::{
    sync::{OnceCell, RwLock},
    time::timeout,
};
use tracing::{info, warn};

use super::{Client, dns_client::Opts};
use crate::{
    Error,
    app::net::OutboundInterface,
    common::tls::{self, GLOBAL_ROOT_STORE},
    proxy::utils::new_udp_socket,
};

const DOQ_ALPN: &[u8] = b"doq";
const DOQ_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DOQ_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const DOQ_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DOQ_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Inner {
    endpoint: Option<Endpoint>,
    conn: Option<Connection>,
    generation: u64,
}

/// DNS over Dedicated QUIC Connections (RFC 9250) client.
pub struct DoqClient {
    opts: Opts,
    quic_config: QuicClientConfig,
    ip: OnceCell<IpAddr>,
    inner: RwLock<Inner>,
    rebuild_lock: tokio::sync::Mutex<()>,
}

impl Debug for DoqClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoqClient")
            .field("host", &self.opts.host)
            .field("port", &self.opts.port)
            .field("iface", &self.opts.iface)
            .field("proxy", &self.opts.proxy.name())
            .finish()
    }
}

impl DoqClient {
    pub fn new(opts: Opts) -> Result<Self, Error> {
        if let url::Host::Domain(domain) = &opts.host
            && opts.father.is_none()
        {
            return Err(Error::DNSError(format!(
                "unable to resolve DNS hostname {domain} without a default resolver"
            )));
        }

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(GLOBAL_ROOT_STORE.clone())
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![DOQ_ALPN.to_vec()];
        if !matches!(opts.host, url::Host::Domain(_)) {
            tls_config
                .dangerous()
                .set_certificate_verifier(Arc::new(tls::NoHostnameTlsVerifier::new()));
        }

        let quic_crypto = RustlsQuicClientConfig::try_from(tls_config)
            .map_err(|e| Error::DNSError(format!("DoQ TLS config error: {e}")))?;
        let mut quic_config = QuicClientConfig::new(Arc::new(quic_crypto));
        let mut transport = TransportConfig::default();
        if let Ok(idle) = DOQ_MAX_IDLE_TIMEOUT.try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        transport.keep_alive_interval(Some(DOQ_KEEP_ALIVE_INTERVAL));
        quic_config.transport_config(Arc::new(transport));

        Ok(Self {
            opts,
            quic_config,
            ip: OnceCell::new(),
            inner: RwLock::new(Inner::default()),
            rebuild_lock: tokio::sync::Mutex::new(()),
        })
    }

    async fn effective_iface(&self) -> Option<OutboundInterface> {
        match (&self.opts.iface, &self.opts.default_iface) {
            (Some(iface), _) => Some(iface.clone()),
            (None, Some(default)) => default.read().await.clone(),
            (None, None) => None,
        }
    }

    async fn server_addr(&self) -> anyhow::Result<SocketAddr> {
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

    async fn live_conn(&self) -> Option<Connection> {
        let inner = self.inner.read().await;
        inner.conn.as_ref().filter(|c| c.close_reason().is_none()).cloned()
    }

    async fn get_or_connect(&self) -> anyhow::Result<Connection> {
        if let Some(conn) = self.live_conn().await {
            return Ok(conn);
        }

        let _guard = self.rebuild_lock.lock().await;
        if let Some(conn) = self.live_conn().await {
            return Ok(conn);
        }

        let addr = self.server_addr().await?;
        let server_name = self.opts.host.to_string();

        loop {
            let generation = self.inner.read().await.generation;
            let iface = self.effective_iface().await;
            let udp = new_udp_socket(None, iface.as_ref(), self.opts.fw_mark, Some(addr))
                .await
                .map_err(|e| Error::DNSError(format!("DoQ UDP bind failed: {e}")))?;
            let std_udp = udp
                .into_std()
                .map_err(|e| Error::DNSError(format!("DoQ socket conversion failed: {e}")))?;
            let endpoint = Endpoint::new(
                Default::default(),
                None,
                std_udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| Error::DNSError(format!("DoQ endpoint error: {e}")))?;

            let connecting = endpoint
                .connect_with(self.quic_config.clone(), addr, &server_name)
                .map_err(|e| Error::DNSError(format!("DoQ connect setup failed: {e}")))?;
            let conn = timeout(DOQ_CONNECT_TIMEOUT, connecting)
                .await
                .map_err(|_| Error::DNSError(format!("DoQ connect to {addr} timed out")))?
                .map_err(|e| Error::DNSError(format!("DoQ handshake to {addr} failed: {e}")))?;

            let mut inner = self.inner.write().await;
            if inner.generation != generation {
                conn.close(0u32.into(), b"reset");
                info!("network changed while DoQ connecting, reconnecting: {}", self.id());
                continue;
            }
            if let Some(old) = inner.conn.take() {
                old.close(0u32.into(), b"replaced");
            }
            inner.endpoint = Some(endpoint);
            inner.conn = Some(conn.clone());
            return Ok(conn);
        }
    }

    async fn drop_conn_if_same(&self, failed: &Connection) {
        let mut inner = self.inner.write().await;
        if inner
            .conn
            .as_ref()
            .is_some_and(|c| c.stable_id() == failed.stable_id())
        {
            inner.conn = None;
            inner.endpoint = None;
        }
    }

    async fn exchange_on_conn(
        conn: &Connection,
        query_bytes: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let (mut send, mut recv) = conn.open_bi().await?;
        let len = u16::try_from(query_bytes.len())
            .map_err(|_| Error::DNSError("DoQ query exceeds u16 length".to_owned()))?;
        send.write_all(&len.to_be_bytes()).await?;
        send.write_all(query_bytes).await?;
        send.finish()?;

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf).await?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        let mut resp_buf = vec![0u8; resp_len];
        recv.read_exact(&mut resp_buf).await?;
        Ok(resp_buf)
    }
}

#[async_trait]
impl Client for DoqClient {
    fn id(&self) -> String {
        format!("DoQ#{}:{}", self.opts.host, self.opts.port)
    }

    async fn reset(&self) {
        let mut inner = self.inner.write().await;
        inner.generation += 1;
        if let Some(conn) = inner.conn.take() {
            conn.close(0u32.into(), b"reset");
        }
        inner.endpoint = None;
    }

    async fn exchange(&self, msg: &Message) -> anyhow::Result<Message> {
        let req_id = msg.metadata.id;
        let mut outbound = msg.clone();
        // RFC 9250 Section 4.2.1: Message ID MUST be 0 on DoQ queries.
        outbound.metadata.id = 0;
        let query_bytes = outbound
            .to_vec()
            .map_err(|e| Error::DNSError(format!("DoQ encode error: {e}")))?;

        let conn = self.get_or_connect().await?;
        let res = timeout(DOQ_QUERY_TIMEOUT, Self::exchange_on_conn(&conn, &query_bytes)).await;
        let resp_bytes = match res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                warn!("{}: DoQ exchange failed: {e:#}", self.id());
                self.drop_conn_if_same(&conn).await;
                return Err(Error::DNSError(format!("DoQ exchange failed: {e}")).into());
            }
            Err(_) => {
                warn!("{}: DoQ exchange timed out", self.id());
                self.drop_conn_if_same(&conn).await;
                return Err(Error::DNSError("DoQ exchange timed out".to_owned()).into());
            }
        };

        let mut reply = Message::from_vec(&resp_bytes)
            .map_err(|e| Error::DNSError(format!("DoQ decode error: {e}")))?;
        if req_id != 0 {
            reply.metadata.id = req_id;
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, Query},
        rr::{Name, RecordType},
    };

    #[test]
    fn frame_length_roundtrip_rfc9250() {
        let mut msg = Message::query();
        msg.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        msg.metadata.id = 0;
        let payload = msg.to_vec().unwrap();
        let len = u16::try_from(payload.len()).unwrap();
        let mut wire = Vec::with_capacity(2 + payload.len());
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(&payload);

        let parsed_len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
        assert_eq!(parsed_len, payload.len());
        let decoded = Message::from_vec(&wire[2..2 + parsed_len]).unwrap();
        assert_eq!(decoded.metadata.message_type, MessageType::Query);
        assert_eq!(decoded.metadata.id, 0);
        assert_eq!(decoded.queries, msg.queries);
    }

    #[tokio::test]
    async fn doq_client_rejects_domain_without_father_resolver() {
        let proxy = Arc::new(crate::proxy::direct::Handler::new("direct"));
        let opts = Opts {
            father: None,
            host: url::Host::Domain("doq.example.com".to_owned()),
            port: 853,
            net: super::super::dns_client::DNSNetMode::DoQ,
            path: None,
            iface: None,
            default_iface: None,
            proxy,
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        };
        assert!(DoqClient::new(opts).is_err());
    }
}
