use std::{collections::HashMap, fmt, io, sync::Arc};

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    config::internal::proxy::PROXY_DIRECT,
    proxy::{
        AnyOutboundHandler, ConnectedDatagram, ConnectedStream, ConnectorType,
        DialWithConnector, OutboundHandler, OutboundType, direct,
    },
    session::Session,
};

pub type OutboundHandlerRegistry = Arc<RwLock<HashMap<String, AnyOutboundHandler>>>;

/// The handler for DIRECT, which the registry does not hold.
pub(crate) static FALLBACK_DIRECT: std::sync::LazyLock<AnyOutboundHandler> =
    std::sync::LazyLock::new(|| {
        Arc::new(direct::Handler::new(PROXY_DIRECT)) as AnyOutboundHandler
    });

/// An outbound handler that dynamically resolves to an actual handler
/// from a shared registry at connection time. This allows DNS and HTTP
/// clients to reference proxy groups and providers that are initialized
/// after the DNS resolver itself.
pub struct SharedOutboundHandler {
    name: String,
    registry: OutboundHandlerRegistry,
}

/// Construct an `OutboundHandlerRegistry` that contains only the built-in
/// DIRECT handler.  Useful for contexts (e.g. DHCP DNS probing) that always
/// connect directly and should not trigger registry-miss warnings.
pub fn direct_only_registry() -> OutboundHandlerRegistry {
    let mut map = HashMap::new();
    map.insert(PROXY_DIRECT.to_owned(), FALLBACK_DIRECT.clone());
    Arc::new(RwLock::new(map))
}

impl SharedOutboundHandler {
    pub fn new(name: String, registry: OutboundHandlerRegistry) -> Self {
        Self { name, registry }
    }

    /// DIRECT is never inserted into the registry. Any other name passed
    /// config validation, so a miss means its group is not loaded yet: fail
    /// rather than dial around it.
    async fn get_inner(&self) -> io::Result<AnyOutboundHandler> {
        if let Some(h) = self.registry.read().await.get(&self.name).cloned() {
            return Ok(h);
        }
        if self.name == PROXY_DIRECT {
            return Ok(FALLBACK_DIRECT.clone());
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("proxy {} is not loaded yet", self.name),
        ))
    }
}

impl fmt::Debug for SharedOutboundHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedOutboundHandler({})", self.name)
    }
}

#[async_trait]
impl DialWithConnector for SharedOutboundHandler {}

#[async_trait]
impl OutboundHandler for SharedOutboundHandler {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto(&self) -> OutboundType {
        // proto() is a synchronous trait method so we cannot resolve the inner
        // handler here. The trait documentation states this value is
        // informational only ("do not rely on the underlying value"),
        // so Direct is a safe placeholder.
        OutboundType::Direct
    }

    async fn support_udp(&self) -> bool {
        match self.get_inner().await {
            Ok(h) => h.support_udp().await,
            Err(_) => false,
        }
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        self.get_inner().await?.connect_stream(sess, resolver).await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        self.get_inner()
            .await?
            .connect_datagram(sess, resolver)
            .await
    }

    async fn support_connector(&self) -> ConnectorType {
        match self.get_inner().await {
            Ok(h) => h.support_connector().await,
            Err(_) => ConnectorType::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{proxy::utils::test_utils::noop::NoopResolver, session::Session};

    #[tokio::test]
    async fn an_unloaded_proxy_fails_instead_of_dialing_direct() {
        let handler =
            SharedOutboundHandler::new("auto".to_owned(), Default::default());
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let err = handler
            .connect_stream(&Session::default(), resolver)
            .await
            .err()
            .map(|e| e.kind());
        assert_eq!(err, Some(io::ErrorKind::NotConnected));
        assert!(!handler.support_udp().await);
    }
}
