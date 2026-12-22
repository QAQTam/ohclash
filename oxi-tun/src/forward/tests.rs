use super::*;
use anyhow::Context as _;
use futures::stream;
use std::{pin::Pin, time::Duration};
use tokio::sync::{Notify, mpsc};

struct MemoryTun {
    input: mpsc::UnboundedReceiver<io::Result<BytesMut>>,
    packets: Vec<Bytes>,
    flushes: Vec<usize>,
    ready_error: Option<io::ErrorKind>,
    flush_error: Option<io::ErrorKind>,
}

impl MemoryTun {
    fn new(input: mpsc::UnboundedReceiver<io::Result<BytesMut>>) -> Self {
        Self {
            input,
            packets: Vec::new(),
            flushes: Vec::new(),
            ready_error: None,
            flush_error: None,
        }
    }
}

impl Stream for MemoryTun {
    type Item = io::Result<BytesMut>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.input.poll_recv(cx)
    }
}

impl Sink<Bytes> for MemoryTun {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(self.ready_error.take().map_or(Ok(()), |e| Err(e.into())))
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Bytes) -> io::Result<()> {
        self.packets.push(packet);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(e) = self.flush_error.take() {
            return Poll::Ready(Err(e.into()));
        }
        let sent = self.packets.len();
        self.flushes.push(sent);
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[tokio::test]
async fn batches_retry_backpressure_and_flush_before_stack_error() {
    let mut device = MemoryTun::new(mpsc::unbounded_channel().1);
    device.ready_error = Some(io::ErrorKind::TimedOut);
    device.flush_error = Some(io::ErrorKind::WouldBlock);
    let packets = (0..129u8).map(|n| Ok(Packet::new(vec![n]))).chain([
        Ok(Packet::new(Bytes::new())),
        Err(io::Error::other("stack failed")),
        Ok(Packet::new(vec![255])),
    ]);
    stack_to_tun(stream::iter(packets), &mut device).await;
    assert_eq!(device.flushes, [128, 129]);
    assert!(
        device
            .packets
            .iter()
            .map(|p| p.as_ref())
            .eq((0..129u8).map(|n| [n]))
    );
}

#[tokio::test]
async fn persistent_write_failure_ends_forwarding() {
    let mut device = MemoryTun::new(mpsc::unbounded_channel().1);
    device.ready_error = Some(io::ErrorKind::BrokenPipe);
    let packets = stream::iter([Ok(Packet::new(vec![1]))]);
    stack_to_tun(packets, &mut device).await;
    assert!(device.packets.is_empty());
    assert!(device.flushes.is_empty());
}

#[tokio::test]
async fn only_consecutive_read_errors_stop_the_device() {
    let errors = |n| (0..n).map(|_| Err(io::Error::other("read failed")));
    let packet = || Ok(BytesMut::from(&b"test"[..]));
    let mut input = stream::iter(
        errors(63)
            .chain([packet()])
            .chain(errors(64))
            .chain([packet()]),
    );
    let mut received = Vec::new();
    let sink = (&mut received).sink_map_err(|never| match never {});
    tun_to_stack(&mut input, sink).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].data(), b"test");
    assert!(matches!(input.next().await, Some(Ok(_))));
}

struct Rebind(Arc<Notify>);

impl NetworkChanges for Rebind {
    async fn rebound(&mut self) {
        self.0.notified().await;
    }
}

#[derive(Clone, Default)]
struct Session {
    started: CancellationToken,
    dropped: CancellationToken,
}

impl Session {
    async fn hold(self, _stream: TcpStream) {
        let _guard = self.dropped.drop_guard();
        self.started.cancel();
        std::future::pending::<()>().await;
    }
}

#[derive(Clone, Default)]
struct Probe {
    local: Session,
    forwarded: Session,
    rejected: CancellationToken,
    udp: Session,
}

impl TunHandler for Probe {
    fn on_tcp(
        self,
        stream: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        match stream.remote_addr().port() {
            53 => TcpAction::Local(self.local.hold(stream)),
            443 => TcpAction::Forward(self.forwarded.hold(stream)),
            _ => {
                self.rejected.cancel();
                TcpAction::Drop
            }
        }
    }

    async fn run_udp(self, socket: UdpSocket) {
        assert!(!self.udp.started.is_cancelled(), "duplicate UDP socket");
        let _guard = self.udp.dropped.drop_guard();
        let (mut reader, _writer) = socket.split();
        assert!(matches!(reader.recv().await, Some(p) if p.data() == b"start"));
        self.udp.started.cancel();
        assert!(matches!(reader.recv().await, Some(p) if p.data() == b"exit"));
    }
}

struct Host(mpsc::UnboundedSender<Probe>);

impl HandlerFactory for Host {
    type Handler = Probe;

    async fn handler(&self) -> Probe {
        let probe = Probe::default();
        let _ = self.0.send(probe.clone());
        probe
    }
}

fn syn(port: u16) -> anyhow::Result<BytesMut> {
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
        .tcp(40000, port, 1, 1024)
        .syn()
        .write(&mut packet, &[])?;
    Ok(BytesMut::from(packet.as_slice()))
}

fn datagram(payload: &[u8]) -> anyhow::Result<BytesMut> {
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
        .udp(40001, 1234)
        .write(&mut packet, payload)?;
    Ok(BytesMut::from(packet.as_slice()))
}

enum Exit {
    Stop,
    ReadError,
    Udp,
}

async fn exercise_generations(exit: Exit) -> anyhow::Result<()> {
    let (handlers, mut generations) = mpsc::unbounded_channel();
    let (devices, mut inputs) = mpsc::unbounded_channel();
    let rebind = Arc::new(Notify::new());
    let stop = CancellationToken::new();
    let task = tokio::spawn(forward(
        move || {
            let (tx, rx) = mpsc::unbounded_channel();
            let _ = devices.send(tx);
            MemoryTun::new(rx)
        },
        Host(handlers),
        Rebind(rebind.clone()),
        stop.clone(),
    ));

    for first in [true, false] {
        let probe = generations.recv().await.context("missing handler")?;
        let input = inputs.recv().await.context("missing device")?;
        input.send(Ok(datagram(b"start")?))?;
        probe.udp.started.cancelled().await;
        // The local session must run without another accept, and must not
        // prevent the listener from rejecting or forwarding subsequent SYNs.
        input.send(Ok(syn(53)?))?;
        probe.local.started.cancelled().await;
        input.send(Ok(syn(80)?))?;
        probe.rejected.cancelled().await;
        input.send(Ok(syn(443)?))?;
        probe.forwarded.started.cancelled().await;
        assert!(!probe.local.dropped.is_cancelled());
        assert!(!probe.forwarded.dropped.is_cancelled());
        if first {
            rebind.notify_one();
        } else {
            match exit {
                Exit::Stop => stop.cancel(),
                Exit::ReadError => {
                    for _ in 0..64 {
                        input.send(Err(io::Error::other("device failed")))?;
                    }
                }
                Exit::Udp => input.send(Ok(datagram(b"exit")?))?,
            }
        }
        probe.local.dropped.cancelled().await;
        probe.forwarded.dropped.cancelled().await;
        probe.udp.dropped.cancelled().await;
        input.closed().await;
    }
    let result = task.await?;
    match exit {
        Exit::Stop => result?,
        Exit::ReadError => assert!(
            matches!(result, Err(Error::Operation(msg)) if msg.contains("tun -> netstack"))
        ),
        Exit::Udp => assert!(
            matches!(result, Err(Error::Operation(msg)) if msg.contains("UDP handler"))
        ),
    }
    assert!(generations.recv().await.is_none());
    Ok(())
}

#[tokio::test]
async fn rebind_and_exit_cancel_tcp_and_udp_sessions() -> anyhow::Result<()> {
    for exit in [Exit::Stop, Exit::ReadError, Exit::Udp] {
        tokio::time::timeout(Duration::from_secs(5), exercise_generations(exit))
            .await??;
    }
    Ok(())
}

#[tokio::test]
async fn stop_interrupts_pending_handler_creation() -> anyhow::Result<()> {
    struct Waiting(CancellationToken);
    impl HandlerFactory for Waiting {
        type Handler = Probe;

        async fn handler(&self) -> Probe {
            let _guard = self.0.clone().drop_guard();
            std::future::pending().await
        }
    }
    let dropped = CancellationToken::new();
    let stop = CancellationToken::new();
    let mut runner = std::pin::pin!(forward(
        || MemoryTun::new(mpsc::unbounded_channel().1),
        Waiting(dropped.clone()),
        Rebind(Arc::new(Notify::new())),
        stop.clone(),
    ));
    assert!(futures::poll!(&mut runner).is_pending());
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), runner).await??;
    assert!(dropped.is_cancelled());
    Ok(())
}
