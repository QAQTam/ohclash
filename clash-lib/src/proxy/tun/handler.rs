use super::{
    datagram::handle_inbound_datagram,
    dns,
    network_watch::NetworkWatch,
    runner::{TcpAction, TunHandler, TunHost, TunRunner},
    stream::handle_inbound_stream,
};
use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        net::{
            InterfaceSelection, OutboundInterface, ReceivingTun,
            SharedOutboundInterface,
        },
    },
    common::socket_mark::SocketMark,
    config::config::{TunConfig, TunDnsHijack},
    session::Network,
};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::debug;
use watfaq_netstack::{TcpStream, UdpSocket};

#[derive(Clone)]
pub(crate) struct ClashHost {
    interface: SharedOutboundInterface,
    selection: InterfaceSelection,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    hijack: TunDnsHijack,
    mark: Option<SocketMark>,
}

impl TunRunner {
    pub(crate) fn new(
        cfg: TunConfig,
        interface: SharedOutboundInterface,
        selection: InterfaceSelection,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
    ) -> Self {
        let host = ClashHost {
            interface,
            selection,
            dispatcher,
            resolver,
            hijack: cfg.dns_interception.clone(),
            mark: cfg.so_mark,
        };
        Self::with_host(cfg.into(), host)
    }
}

impl TunHost for ClashHost {
    type Handler = Arc<Generation>;
    type Registration = ReceivingTun;

    fn register(&self, index: u32) -> ReceivingTun {
        ReceivingTun::register(index)
    }

    fn bindings(&self) -> NetworkWatch {
        NetworkWatch::new(
            self.interface.clone(),
            self.dispatcher.default_interface().clone(),
            self.selection.clone(),
            self.resolver.clone(),
        )
    }

    async fn handler(&self) -> Arc<Generation> {
        Arc::new(Generation {
            dispatcher: self.dispatcher.clone(),
            interface: self.interface.read().await.clone(),
            resolver: self.resolver.clone(),
            mark: self.mark,
            hijack: self.hijack.clone(),
            tcp_dns: Arc::new(Semaphore::new(dns::MAX_TCP_SESSIONS)),
        })
    }
}

pub(crate) struct Generation {
    dispatcher: Arc<Dispatcher>,
    interface: Option<OutboundInterface>,
    resolver: ThreadSafeDNSResolver,
    mark: Option<SocketMark>,
    hijack: TunDnsHijack,
    tcp_dns: Arc<Semaphore>,
}

impl TunHandler for Arc<Generation> {
    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        if self.hijack.matches(stream.remote_addr(), Network::Tcp) {
            let Ok(permit) = self.tcp_dns.clone().try_acquire_owned() else {
                return TcpAction::Drop;
            };
            return TcpAction::Local(async move {
                let _permit = permit;
                if let Err(e) = dns::serve_tcp(stream, &self.resolver).await {
                    debug!("TUN TCP DNS session ended: {e}");
                }
            });
        }
        TcpAction::Forward(handle_inbound_stream(
            stream,
            self.dispatcher.clone(),
            self.interface.clone(),
            self.mark,
        ))
    }

    async fn run_udp(self, socket: UdpSocket) {
        handle_inbound_datagram(
            socket,
            self.dispatcher.clone(),
            self.resolver.clone(),
            self.interface.clone(),
            self.mark,
            self.hijack.clone(),
        )
        .await;
    }
}
