use super::{
    datagram::handle_inbound_datagram,
    dns,
    network_watch::{NetworkWatch, NetworkWatcher},
    runner::TunRunner,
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
use oxi_tun::{
    HandlerFactory, TcpAction, TcpStream, TunHandler, TunHost, UdpSocket,
};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::debug;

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
    type Network = NetworkWatcher;
    type Registration = ReceivingTun;

    fn register(&self, index: u32) -> ReceivingTun {
        ReceivingTun::register(index)
    }

    fn network_changes(&self) -> Self::Network {
        NetworkWatcher::start(NetworkWatch::new(
            self.interface.clone(),
            self.dispatcher.default_interface().clone(),
            self.selection.clone(),
            self.resolver.clone(),
        ))
    }
}

impl HandlerFactory for ClashHost {
    type Handler = Generation;

    async fn handler(&self) -> Generation {
        Generation {
            state: Arc::new(GenerationState {
                dispatcher: self.dispatcher.clone(),
                interface: self.interface.read().await.clone(),
                resolver: self.resolver.clone(),
                mark: self.mark,
                hijack: self.hijack.clone(),
                tcp_dns: Arc::new(Semaphore::new(dns::MAX_TCP_SESSIONS)),
            }),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Generation {
    state: Arc<GenerationState>,
}

struct GenerationState {
    dispatcher: Arc<Dispatcher>,
    interface: Option<OutboundInterface>,
    resolver: ThreadSafeDNSResolver,
    mark: Option<SocketMark>,
    hijack: TunDnsHijack,
    tcp_dns: Arc<Semaphore>,
}

impl TunHandler for Generation {
    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        if self
            .state
            .hijack
            .matches(stream.remote_addr(), Network::Tcp)
        {
            let Ok(permit) = self.state.tcp_dns.clone().try_acquire_owned() else {
                return TcpAction::Drop;
            };
            return TcpAction::Local(async move {
                let _permit = permit;
                if let Err(e) = dns::serve_tcp(stream, &self.state.resolver).await {
                    debug!("TUN TCP DNS session ended: {e}");
                }
            });
        }
        TcpAction::Forward(handle_inbound_stream(
            stream,
            self.state.dispatcher.clone(),
            self.state.interface.clone(),
            self.state.mark,
        ))
    }

    async fn run_udp(self, socket: UdpSocket) {
        handle_inbound_datagram(
            socket,
            self.state.dispatcher.clone(),
            self.state.resolver.clone(),
            self.state.interface.clone(),
            self.state.mark,
            self.state.hijack.clone(),
        )
        .await;
    }
}
