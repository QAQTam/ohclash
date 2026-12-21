//! Forwarding over one open device. Each outbound binding gets a fresh
//! stack, a handler, and a cancellation token for its TCP sessions.

use std::{
    io,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use tun_rs::async_framed::{BytesCodec, DeviceFramed};
use watfaq_netstack::{NetStack, Packet, TcpListener, TcpStream, UdpSocket};

use crate::{AsyncDevice, Error};

/// The host decides synchronously whether the stream needs a separate
/// forwarding task, a local session polled by the listener, or neither.
pub enum TcpAction<F, L> {
    Forward(F),
    Local(L),
    Drop,
}

/// One lightweight handler per stack generation. TCP admission must not
/// wait for I/O. Local futures own any permits acquired during admission.
pub trait TunHandler: Clone + Send + Sync + 'static {
    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    >;

    /// Own the socket for the generation. Returning ends forwarding.
    fn run_udp(self, socket: UdpSocket)
    -> impl Future<Output = ()> + Send + 'static;
}

/// Supplies a snapshot of the host's current outbound binding.
pub trait HandlerFactory: Send + Sync + 'static {
    type Handler: TunHandler;

    fn handler(&self) -> impl Future<Output = Self::Handler> + Send;
}

/// Resolves after a replacement binding has been published.
pub trait NetworkChanges: Send + 'static {
    fn rebound(&mut self) -> impl Future<Output = ()> + Send;
}

/// Forward until stopped or a loop exits. Rebinds reuse the open device.
pub async fn run(
    device: Arc<AsyncDevice>,
    host: impl HandlerFactory,
    network: impl NetworkChanges,
    cancellation_token: CancellationToken,
) -> Result<(), Error> {
    let res = forward(
        || DeviceFramed::new(device.clone(), BytesCodec::new()),
        host,
        network,
        cancellation_token,
    )
    .await;

    #[cfg(windows)]
    if let Err(e) = crate::device::close_device(&device).await {
        error!("failed to close TUN device: {e}");
    }

    match &res {
        Ok(()) => info!("tun runner exited"),
        Err(e) => error!("tun runner error: {}", e),
    }
    res
}

async fn forward<D>(
    mut frame: impl FnMut() -> D,
    host: impl HandlerFactory,
    mut network: impl NetworkChanges,
    cancellation_token: CancellationToken,
) -> Result<(), Error>
where
    D: Stream<Item = io::Result<BytesMut>> + Sink<Bytes, Error = io::Error> + Unpin,
{
    // The stack is rebuilt over the same device when the outbound interface
    // changes, so sessions started afterwards bind to the new one. TCP
    // sessions accepted by the old stack end with it.
    loop {
        let handler = host.handler().await;
        let generation = CancellationToken::new();
        let _close_streams = generation.clone().drop_guard();
        let (stack, tcp_listener, udp_socket) = NetStack::new();
        let (tun_sink, tun_stream) = frame().split();
        let (stack_sink, stack_stream) = stack.split();

        let res = tokio::select! {
            e = stack_to_tun(stack_stream, tun_sink) => Some(Err(e)),
            e = tun_to_stack(tun_stream, stack_sink) => Some(Err(e)),
            e = accept_tcp(tcp_listener, handler.clone(), &generation) => Some(Err(e)),
            () = handler.run_udp(udp_socket) => Some(Err(stopped("UDP handler"))),
            () = network.rebound() => None,
            () = cancellation_token.cancelled() => {
                info!("tun stop signal received");
                Some(Ok(()))
            }
        };
        match res {
            Some(res) => return res,
            None => {
                info!("restarting the TUN stack for the new outbound interface");
            }
        }
    }
}

fn stopped(what: &str) -> Error {
    Error::Operation(format!("tun stopped unexpectedly: {what} ended"))
}

/// netstack -> TUN. Runs until the stack or the device fails.
///
/// Packets already queued are written as one batch: each is handed to the
/// sink once it is ready, then the batch is flushed once. With TUN offload
/// (Linux) the flush coalesces segments of the same flow into one write, so
/// the receiving app is woken once per batch instead of once per packet;
/// otherwise it is the same packets written back to back.
async fn stack_to_tun(
    from_stack: impl Stream<Item = io::Result<Packet>> + Unpin,
    mut to_tun: impl Sink<Bytes, Error = io::Error> + Unpin,
) -> Error {
    /// Matches tun-rs's offload batch size, so a batch never forces a flush
    /// part-way through.
    const BATCH: usize = 128;

    let mut batches = from_stack.ready_chunks(BATCH);
    while let Some(batch) = batches.next().await {
        let mut stack_err = None;
        let mut res = Ok(());
        for pkt in batch {
            let pkt = match pkt {
                Ok(pkt) => pkt.into_bytes(),
                Err(e) => {
                    stack_err = Some(e);
                    break;
                }
            };
            // Nothing to write; with offload an empty packet would make the
            // coalescing step fail the whole flush.
            if pkt.is_empty() {
                continue;
            }
            // Take the packet only once the sink is ready, so a backpressure
            // error while it drains an earlier packet never costs this one.
            res = retry_on_backpressure(&mut to_tun, |s, cx| s.poll_ready_unpin(cx))
                .await
                .and_then(|()| to_tun.start_send_unpin(pkt));
            if res.is_err() {
                break;
            }
        }
        // Flush even after a stack error, so the packets already taken are
        // written; keep going past backpressure so none is left parked in
        // the sink waiting for the next batch.
        if res.is_ok() {
            res = retry_on_backpressure(&mut to_tun, |s, cx| s.poll_flush_unpin(cx))
                .await;
        }
        if let Err(e) = res {
            error!("failed to send pkt to tun: {}", e);
            break;
        }
        if let Some(e) = stack_err {
            error!("tun stack error: {}", e);
            break;
        }
    }
    stopped("netstack -> tun")
}

/// TUN -> netstack. Runs until the device or the stack fails.
async fn tun_to_stack(
    mut from_tun: impl Stream<Item = io::Result<BytesMut>> + Unpin,
    mut to_stack: impl Sink<Packet, Error = io::Error> + Unpin,
) -> Error {
    /// With offload a single read can fail on its own (a malformed or
    /// oversized packet tun-rs cannot split); the next read starts clean, so
    /// skip it. Only a run of failures means the device itself is gone.
    const MAX_CONSECUTIVE_READ_ERRORS: u32 = 64;

    let mut read_errors = 0;
    while let Some(pkt) = from_tun.next().await {
        let pkt = match pkt {
            Ok(pkt) => {
                read_errors = 0;
                pkt
            }
            Err(e) => {
                read_errors += 1;
                if read_errors >= MAX_CONSECUTIVE_READ_ERRORS {
                    error!("tun stream error: {}", e);
                    break;
                }
                warn!("tun read failed, skipping packet: {}", e);
                continue;
            }
        };
        if let Err(e) = to_stack.send(Packet::new(pkt)).await {
            error!("failed to send pkt to stack: {}", e);
            break;
        }
    }
    stopped("tun -> netstack")
}

/// Keep polling local sessions even while the listener is idle.
async fn accept_tcp(
    mut listener: TcpListener,
    handler: impl TunHandler,
    generation: &CancellationToken,
) -> Error {
    let mut local_sessions = futures::stream::FuturesUnordered::new();
    loop {
        let stream = tokio::select! {
            next = listener.next() => match next {
                Some(stream) => stream,
                None => return stopped("TCP listener"),
            },
            _ = local_sessions.next(), if !local_sessions.is_empty() => continue,
        };
        debug!(
            "new tun TCP connection: {} -> {}",
            stream.local_addr(),
            stream.remote_addr()
        );
        let session = match handler.clone().on_tcp(stream) {
            TcpAction::Drop => continue,
            TcpAction::Local(local) => {
                local_sessions.push(local);
                continue;
            }
            TcpAction::Forward(session) => session,
        };
        let generation = generation.clone();
        tokio::spawn(async move {
            // The stack that accepted the stream is gone once its generation
            // ends, so the stream could never make progress again.
            tokio::select! {
                () = session => {}
                () = generation.cancelled() => {}
            }
        });
    }
}

/// Drive a sink operation (readiness or flush) past TUN backpressure.
///
/// Only the Windows drivers (Wintun, TAP) report it: a write that found the
/// send buffer full for too long returns TimedOut after the device gave up on
/// (dropped) that packet and moved on, so every retry makes progress and the
/// loop ends once the buffered packets are drained. On Unix the async fd turns
/// a full buffer into `Pending` and this is a plain poll.
async fn retry_on_backpressure<S>(
    sink: &mut S,
    mut op: impl FnMut(&mut S, &mut Context<'_>) -> Poll<io::Result<()>>,
) -> io::Result<()> {
    loop {
        match std::future::poll_fn(|cx| op(&mut *sink, cx)).await {
            Err(e) if is_tun_backpressure(&e) => {
                warn!("tun send buffer full, dropping packet: {}", e);
            }
            res => return res,
        }
    }
}

/// TimedOut/WouldBlock from a TUN write mean the driver's send buffer stayed
/// full: the packet was dropped, the device is fine.
fn is_tun_backpressure(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests;
