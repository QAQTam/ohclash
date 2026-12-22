//! Bidirectional copy driver shared by the buffered and splice paths.
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

use super::CopyBidirectionalError;
use crate::app::dispatcher::Tracker;

/// Number of bytes one direction moves before it cooperatively yields back to
/// the tokio runtime.
///
/// Without this, a CPU-bound proxy stream (e.g. Shadowsocks AES-GCM on a
/// 78 BogoMIPS ARMv7 dual-core router) can keep a worker thread busy for
/// tens of milliseconds per `poll_write` call. With 16 concurrent SS flows
/// (32 directions) on only 2 worker threads, that starves short control
/// tasks (DNS resolution, API polling, SSH keepalive) which share the same
/// runtime, manifesting as "speedtest crashes the router / DNS times out".
///
/// Yielding every 256 KiB lets the runtime interleave ~60 DNS-sized tasks
/// per second per flow at 67 Mbit/s while costing only one extra schedule
/// per ~3 ms of cipher work. The threshold is deliberately a multiple of
/// the typical 64 KiB tcp-buffer so a single buffer-fill/write cycle is
/// not interrupted; we yield between cycles, not mid-write.
const YIELD_EVERY_BYTES: u64 = 256 * 1024;

/// Application-layer idle safety net, independent of TCP keepalive.
pub(super) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);

/// Upper bound on a forced close after the idle timer expired.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// `a` is the left (local) side, `b` the right (remote) side.
#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}

impl Side {
    fn err(self, e: io::Error) -> CopyBidirectionalError {
        match self {
            Side::Left => CopyBidirectionalError::LeftClosed(e),
            Side::Right => CopyBidirectionalError::RightClosed(e),
        }
    }
}

/// Moves bytes for one direction; the only part that differs between paths.
pub(super) trait Transfer<R: ?Sized, W: ?Sized> {
    /// Refills the empty buffer from `r`; `Ok(0)` means EOF.
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        r: Pin<&mut R>,
    ) -> Poll<io::Result<usize>>;

    /// Writes at most `max` buffered bytes to `w`.
    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        w: Pin<&mut W>,
        max: usize,
    ) -> Poll<io::Result<usize>>;

    fn buffered(&self) -> usize;
}

use super::{DEFAULT_BUFFER_SIZE, SMALL_BUFFER_SIZE};

/// Standard sizes are released while idle and share the spare; any other size
/// keeps its own eagerly allocated buffer.
fn is_pooled(size: usize) -> bool {
    size.is_power_of_two()
        && (SMALL_BUFFER_SIZE..=DEFAULT_BUFFER_SIZE).contains(&size)
}

/// A stalled tail at most this large moves to its own allocation, freeing at
/// least a quarter of the buffer and 4 KiB.
fn compact_max(size: usize) -> usize {
    size.saturating_sub((size / 4).max(4 * 1024))
}

/// Compared against before zeroing, so clean pages are never written.
const ZERO_BLOCK: [u8; 1024] = [0; 1024];
thread_local! {
    // A worker keeps at most one spare of any pooled size, always zeroed. A
    // pending writer always owns its bytes.
    // Already const: the lint misfires on targets without native TLS (Android).
    #[allow(clippy::missing_const_for_thread_local)]
    static SPARE: std::cell::Cell<Option<Box<[u8]>>> = const { std::cell::Cell::new(None) };
}

#[derive(Debug)]
pub(super) struct CopyBuffer {
    pos: usize,
    cap: usize,
    buf: Box<[u8]>,
    size: usize,
    pooled: bool,
}

impl CopyBuffer {
    pub(super) fn new(size: usize) -> io::Result<Self> {
        if size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty relay buffer",
            ));
        }
        let pooled = is_pooled(size);
        let buf = if pooled {
            Box::default()
        } else {
            Self::allocate(size)?
        };
        Ok(Self {
            pos: 0,
            cap: 0,
            buf,
            size,
            pooled,
        })
    }

    fn reserve(size: usize) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(size)
            .map_err(|e| io::Error::other(format!("new buffer failed: {e}")))?;
        Ok(buf)
    }

    fn allocate(size: usize) -> io::Result<Box<[u8]>> {
        let mut buf = Self::reserve(size)?;
        buf.resize(size, 0);
        Ok(buf.into_boxed_slice())
    }

    /// A spare of another size is freed first, so the slot follows the sizes
    /// this worker currently relays.
    fn acquire(size: usize) -> io::Result<Box<[u8]>> {
        if let Ok(Some(buf)) = SPARE.try_with(std::cell::Cell::take)
            && buf.len() == size
        {
            return Ok(buf);
        }
        Self::allocate(size)
    }

    /// A held pooled buffer has been exposed to a reader, so it is zeroed
    /// before it becomes the spare. An existing spare is kept.
    fn recycle(&mut self) {
        if !self.pooled || self.buf.len() != self.size {
            return;
        }
        let mut buf = std::mem::take(&mut self.buf);
        let _ = SPARE.try_with(move |spare| match spare.take() {
            Some(kept) => spare.set(Some(kept)),
            None => {
                for chunk in buf.chunks_mut(ZERO_BLOCK.len()) {
                    if *chunk != ZERO_BLOCK[..chunk.len()] {
                        chunk.fill(0);
                    }
                }
                spare.set(Some(buf));
            }
        });
    }
}

impl Drop for CopyBuffer {
    fn drop(&mut self) {
        self.recycle();
    }
}

impl<R, W> Transfer<R, W> for CopyBuffer
where
    R: AsyncRead + ?Sized,
    W: AsyncWrite + ?Sized,
{
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        r: Pin<&mut R>,
    ) -> Poll<io::Result<usize>> {
        debug_assert_eq!(self.pos, self.cap);
        self.pos = 0;
        self.cap = 0;
        if self.pooled && self.buf.len() != self.size {
            // Drops a compacted tail first; allocation fails before any byte
            // is consumed.
            self.buf = Box::default();
            self.buf = Self::acquire(self.size)?;
        }
        let mut buf = ReadBuf::new(&mut self.buf);
        let poll = r.poll_read(cx, &mut buf);
        let n = buf.filled().len();
        match poll {
            Poll::Pending => {
                self.recycle();
                Poll::Pending
            }
            Poll::Ready(result) => {
                result?;
                self.cap = n;
                if n == 0 {
                    self.recycle();
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        w: Pin<&mut W>,
        max: usize,
    ) -> Poll<io::Result<usize>> {
        let end = self.cap.min(self.pos.saturating_add(max));
        let n = match w.poll_write(cx, &self.buf[self.pos..end]) {
            Poll::Ready(result) => result?,
            Poll::Pending => {
                // Keep the entire unwritten tail, including bytes beyond this
                // poll's budget. A stalled writer is compacted at most once,
                // and only when that frees a meaningful part of the buffer.
                let left = self.cap - self.pos;
                if self.pooled
                    && self.buf.len() == self.size
                    && left <= compact_max(self.size)
                    && let Ok(mut tail) = Self::reserve(left)
                {
                    tail.extend_from_slice(&self.buf[self.pos..self.cap]);
                    let tail = tail.into_boxed_slice();
                    self.recycle();
                    self.buf = tail;
                    self.pos = 0;
                    self.cap = left;
                }
                return Poll::Pending;
            }
        };
        debug_assert!(
            n <= end - self.pos,
            "writer returned length larger than input slice"
        );
        self.pos = self.pos.saturating_add(n).min(end);
        Poll::Ready(Ok(n))
    }

    fn buffered(&self) -> usize {
        self.cap - self.pos
    }
}

/// Per-direction state; `Some` marks a forced close with its deadline, `None`
/// a close after EOF, bounded by the idle timeout.
#[derive(Clone, Copy)]
enum Dir {
    Reading,
    Writing,
    Flushing(Option<Instant>),
    ShuttingDown(Option<Instant>),
    Done,
}

struct Half<T> {
    dir: Dir,
    xfer: T,
    amt: u64,
    need_flush: bool,
    since_yield: u64,
    reader: Side,
    writer: Side,
}

impl<T> Half<T> {
    fn new(xfer: T, reader: Side, writer: Side) -> Self {
        Self {
            dir: Dir::Reading,
            xfer,
            amt: 0,
            need_flush: false,
            since_yield: 0,
            reader,
            writer,
        }
    }

    fn is_done(&self) -> bool {
        matches!(self.dir, Dir::Done)
    }

    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut r: Pin<&mut R>,
        mut w: Pin<&mut W>,
        idle: &mut Idle,
        tracker: Option<&Tracker>,
    ) -> Poll<Result<(), CopyBidirectionalError>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
        T: Transfer<R, W>,
    {
        let ws = self.writer;
        loop {
            match self.dir {
                Dir::Reading => match self.xfer.poll_fill(cx, r.as_mut()) {
                    Poll::Ready(Ok(0)) => self.dir = Dir::Flushing(None),
                    Poll::Ready(Ok(n)) => {
                        if let (Side::Right, Some(t)) = (self.reader, tracker) {
                            t.download(n);
                        }
                        idle.progress = true;
                        self.dir = Dir::Writing;
                    }
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(self.reader.err(e)));
                    }
                    Poll::Pending => {
                        // flush while the reader is idle, in case it waits on
                        // us
                        if self.need_flush {
                            ready!(w.as_mut().poll_flush(cx))
                                .map_err(|e| ws.err(e))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                },
                Dir::Writing => {
                    // only split a buffer that alone exceeds the yield budget
                    let max = if self.xfer.buffered() > YIELD_EVERY_BYTES as usize {
                        (YIELD_EVERY_BYTES - self.since_yield) as usize
                    } else {
                        usize::MAX
                    };
                    let n = ready!(self.xfer.poll_drain(cx, w.as_mut(), max))
                        .map_err(|e| ws.err(e))?;
                    if n == 0 {
                        return Poll::Ready(Err(ws.err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        ))));
                    }
                    if let (Side::Right, Some(t)) = (self.writer, tracker) {
                        t.upload(n);
                    }
                    self.amt += n as u64;
                    self.since_yield += n as u64;
                    self.need_flush = true;
                    idle.progress = true;
                    if self.xfer.buffered() == 0 {
                        self.dir = Dir::Reading;
                    }
                    if self.since_yield >= YIELD_EVERY_BYTES {
                        self.since_yield = 0;
                        ready!(w.as_mut().poll_flush(cx)).map_err(|e| ws.err(e))?;
                        self.need_flush = false;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Dir::Flushing(deadline) => {
                    ready!(w.as_mut().poll_flush(cx)).map_err(|e| ws.err(e))?;
                    self.need_flush = false;
                    self.dir = Dir::ShuttingDown(deadline);
                }
                Dir::ShuttingDown(_) => {
                    ready!(w.as_mut().poll_shutdown(cx)).map_err(|e| ws.err(e))?;
                    self.dir = Dir::Done;
                    idle.progress = true;
                    return Poll::Ready(Ok(()));
                }
                Dir::Done => return Poll::Ready(Ok(())),
            }
        }
    }

    /// `limit` is the idle limit while reading; `close` while closing, and
    /// while data waits for the writer: a reader that pauses keeps it.
    fn deadline(
        &self,
        last: Instant,
        limit: Duration,
        close: Duration,
    ) -> Option<Instant> {
        match self.dir {
            Dir::Reading => Some(last + limit),
            Dir::Writing | Dir::Flushing(None) | Dir::ShuttingDown(None) => {
                Some(last + close)
            }
            Dir::Flushing(Some(d)) | Dir::ShuttingDown(Some(d)) => Some(d),
            Dir::Done => None,
        }
    }

    /// Applies an expired deadline; returns whether the state changed.
    fn expire(
        &mut self,
        now: Instant,
        last: Instant,
        limit: Duration,
        close: Duration,
    ) -> Result<bool, CopyBidirectionalError> {
        match self.dir {
            Dir::Reading if last + limit <= now => {}
            Dir::Writing | Dir::Flushing(None) | Dir::ShuttingDown(None)
                if last + close <= now => {}
            Dir::Flushing(Some(d)) | Dir::ShuttingDown(Some(d)) if d <= now => {
                return Err(self.writer.err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out closing the write half",
                )));
            }
            _ => return Ok(false),
        }
        self.dir = Dir::ShuttingDown(Some(now + CLOSE_TIMEOUT));
        Ok(true)
    }
}

/// One timer for both directions: activity only bumps `last`, and the sleep
/// is re-armed lazily when it fires or when a deadline moves earlier.
struct Idle {
    sleep: Pin<Box<Sleep>>,
    armed: Instant,
    last: Instant,
    /// set by halves on progress; folded into `last` once per poll
    progress: bool,
}

pub(super) struct CopyBidirectional<'a, A: ?Sized, B: ?Sized, TA, TB> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: Half<TA>,
    b_to_a: Half<TB>,
    a_to_b_grace: Duration,
    b_to_a_grace: Duration,
    idle: Idle,
    tracker: Option<&'a Tracker>,
}

impl<'a, A: ?Sized, B: ?Sized, TA, TB> CopyBidirectional<'a, A, B, TA, TB> {
    pub(super) fn new(
        a: &'a mut A,
        b: &'a mut B,
        a_to_b: TA,
        b_to_a: TB,
        a_to_b_grace: Duration,
        b_to_a_grace: Duration,
        tracker: Option<&'a Tracker>,
    ) -> Self {
        let now = Instant::now();
        let armed = now + DEFAULT_IDLE_TIMEOUT;
        Self {
            a,
            b,
            a_to_b: Half::new(a_to_b, Side::Left, Side::Right),
            b_to_a: Half::new(b_to_a, Side::Right, Side::Left),
            a_to_b_grace,
            b_to_a_grace,
            idle: Idle {
                sleep: Box::pin(tokio::time::sleep_until(armed)),
                armed,
                last: now,
                progress: false,
            },
            tracker,
        }
    }

    /// Idle limit per direction; a half-closed connection uses the grace.
    fn limits(&self) -> (Duration, Duration) {
        let t = DEFAULT_IDLE_TIMEOUT;
        let ab = if self.b_to_a.is_done() {
            self.a_to_b_grace.min(t)
        } else {
            t
        };
        let ba = if self.a_to_b.is_done() {
            self.b_to_a_grace.min(t)
        } else {
            t
        };
        (ab, ba)
    }

    fn next_deadline(&self) -> Option<Instant> {
        let (ab, ba) = self.limits();
        let last = self.idle.last;
        let t = DEFAULT_IDLE_TIMEOUT;
        match (
            self.a_to_b.deadline(last, ab, t),
            self.b_to_a.deadline(last, ba, t),
        ) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        }
    }

    fn expire(&mut self, now: Instant) -> Result<bool, CopyBidirectionalError> {
        let (ab, ba) = self.limits();
        let (last, t) = (self.idle.last, DEFAULT_IDLE_TIMEOUT);
        Ok(self.a_to_b.expire(now, last, ab, t)?
            | self.b_to_a.expire(now, last, ba, t)?)
    }

    fn rearm(&mut self, deadline: Instant) {
        self.idle.armed = deadline;
        self.idle.sleep.as_mut().reset(deadline);
    }

    pub(super) fn amounts(&self) -> (u64, u64) {
        (self.a_to_b.amt, self.b_to_a.amt)
    }
}

impl<A, B, TA, TB> Future for CopyBidirectional<'_, A, B, TA, TB>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    TA: Transfer<A, B> + Unpin,
    TB: Transfer<B, A> + Unpin,
{
    type Output = Result<(u64, u64), CopyBidirectionalError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            if let Poll::Ready(Err(e)) = this.a_to_b.poll(
                cx,
                Pin::new(&mut *this.a),
                Pin::new(&mut *this.b),
                &mut this.idle,
                this.tracker,
            ) {
                return Poll::Ready(Err(e));
            }
            if let Poll::Ready(Err(e)) = this.b_to_a.poll(
                cx,
                Pin::new(&mut *this.b),
                Pin::new(&mut *this.a),
                &mut this.idle,
                this.tracker,
            ) {
                return Poll::Ready(Err(e));
            }

            if std::mem::take(&mut this.idle.progress) {
                this.idle.last = Instant::now();
            }
            let Some(next) = this.next_deadline() else {
                return Poll::Ready(Ok(this.amounts()));
            };
            if next < this.idle.armed {
                this.rearm(next);
            }

            loop {
                ready!(this.idle.sleep.as_mut().poll(cx));
                let changed = this.expire(Instant::now())?;
                match this.next_deadline() {
                    Some(next) => this.rearm(next),
                    None => return Poll::Ready(Ok(this.amounts())),
                }
                if changed {
                    break;
                }
            }
        }
    }
}

pub async fn copy_buf_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    tracker: Option<&Tracker>,
) -> Result<(u64, u64), CopyBidirectionalError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectional::new(
        a,
        b,
        CopyBuffer::new(size)?,
        CopyBuffer::new(size)?,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        tracker,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    /// The iOS default, an explicit middle size and the desktop default.
    const SIZES: [usize; 3] = [SMALL_BUFFER_SIZE, 32 * 1024, DEFAULT_BUFFER_SIZE];

    #[tokio::test]
    async fn idle_burst_returns_buffers_without_losing_pending_bytes()
    -> io::Result<()> {
        for size in SIZES {
            idle_burst(size).await?;
        }
        Ok(())
    }

    async fn idle_burst(size: usize) -> io::Result<()> {
        type Relay = CopyBuffer;
        let mut streams = Vec::new();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for _ in 0..272 {
            let (mut reader, peer) = duplex(64);
            let mut xfer = Relay::new(size)?;
            assert!(
                <Relay as Transfer<DuplexStream, DuplexStream>>::poll_fill(
                    &mut xfer,
                    &mut cx,
                    Pin::new(&mut reader)
                )
                .is_pending()
            );
            assert!(xfer.buf.is_empty());
            streams.push((reader, peer, xfer));
        }
        for (i, (reader, peer, xfer)) in streams.iter_mut().enumerate() {
            peer.write_all(&i.to_be_bytes()).await?;
            let n = std::future::poll_fn(|cx| {
                <Relay as Transfer<DuplexStream, DuplexStream>>::poll_fill(
                    xfer,
                    cx,
                    Pin::new(reader),
                )
            })
            .await?;
            assert_eq!(n, size_of::<usize>());
        }
        for (i, (reader, peer, xfer)) in streams.iter_mut().enumerate() {
            let n = std::future::poll_fn(|cx| {
                <Relay as Transfer<DuplexStream, DuplexStream>>::poll_drain(
                    xfer,
                    cx,
                    Pin::new(reader),
                    64,
                )
            })
            .await?;
            let mut bytes = [0; size_of::<usize>()];
            peer.read_exact(&mut bytes).await?;
            assert_eq!(n, bytes.len());
            assert_eq!(bytes, i.to_be_bytes());
            assert!(
                <Relay as Transfer<DuplexStream, DuplexStream>>::poll_fill(
                    xfer,
                    &mut cx,
                    Pin::new(reader)
                )
                .is_pending()
            );
            assert!(xfer.buf.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn blocked_partial_write_keeps_bytes_beyond_poll_budget() -> io::Result<()>
    {
        for size in SIZES {
            blocked_partial_write(size).await?;
        }
        Ok(())
    }

    async fn blocked_partial_write(size: usize) -> io::Result<()> {
        type T = DuplexStream;
        let (mut input, mut peer) = duplex(64);
        let (mut output, mut sink) = duplex(3);
        let mut buf = CopyBuffer::new(size)?;
        peer.write_all(b"abcdefghi").await?;
        std::future::poll_fn(|cx| {
            <CopyBuffer as Transfer<T, T>>::poll_fill(
                &mut buf,
                cx,
                Pin::new(&mut input),
            )
        })
        .await?;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut bytes = [0; 9];
        for chunk in bytes.chunks_mut(3) {
            std::future::poll_fn(|cx| {
                <CopyBuffer as Transfer<T, T>>::poll_drain(
                    &mut buf,
                    cx,
                    Pin::new(&mut output),
                    3,
                )
            })
            .await?;
            if buf.pos < buf.cap {
                assert!(
                    <CopyBuffer as Transfer<T, T>>::poll_drain(
                        &mut buf,
                        &mut cx,
                        Pin::new(&mut output),
                        1
                    )
                    .is_pending()
                );
                assert_eq!(buf.buf.len(), 6);
            }
            sink.read_exact(chunk).await?;
        }
        assert_eq!(&bytes, b"abcdefghi");
        peer.write_all(b"next").await?;
        std::future::poll_fn(|cx| {
            <CopyBuffer as Transfer<T, T>>::poll_fill(
                &mut buf,
                cx,
                Pin::new(&mut input),
            )
        })
        .await?;
        assert_eq!(buf.buf.len(), size);
        assert_eq!(&buf.buf[..buf.cap], b"next");
        Ok(())
    }

    /// Records the buffer it was offered and whether it held non-zero bytes,
    /// scribbles over everything it can reach, then stays pending.
    #[derive(Default)]
    struct Scribbler {
        saw_data: bool,
        len: usize,
    }

    impl AsyncRead for Scribbler {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let unfilled = buf.initialize_unfilled();
            self.saw_data |= unfilled.iter().any(|&b| b != 0);
            self.len = unfilled.len();
            unfilled.fill(0xAA);
            Poll::Pending
        }
    }

    struct Stalled;

    impl AsyncWrite for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Polls once with a `Scribbler` and returns it.
    fn fill_pending(xfer: &mut CopyBuffer) -> Scribbler {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut r = Scribbler::default();
        assert!(
            <CopyBuffer as Transfer<Scribbler, Stalled>>::poll_fill(
                xfer,
                &mut cx,
                Pin::new(&mut r),
            )
            .is_pending()
        );
        r
    }

    /// Address and length of the spare, and whether it is all zero.
    fn spare() -> Option<(usize, usize, bool)> {
        SPARE.with(|s| {
            let buf = s.take();
            let state = buf
                .as_ref()
                .map(|b| (b.as_ptr() as usize, b.len(), b.iter().all(|&x| x == 0)));
            s.set(buf);
            state
        })
    }

    #[test]
    fn idle_reads_reuse_one_spare_and_rezero_it() -> io::Result<()> {
        for size in SIZES {
            SPARE.set(Some(CopyBuffer::allocate(size)?));
            let before = spare();
            let mut xfer = CopyBuffer::new(size)?;
            for _ in 0..3 {
                // each read sees zeros, although the last one scribbled
                let r = fill_pending(&mut xfer);
                assert!(!r.saw_data);
                assert_eq!(r.len, size);
                assert!(xfer.buf.is_empty());
            }
            assert_eq!(spare(), before);
            assert!(matches!(before, Some((_, len, true)) if len == size));
        }
        Ok(())
    }

    #[test]
    fn exposed_buffer_is_zeroed_and_never_replaces_the_spare() -> io::Result<()> {
        for size in SIZES {
            SPARE.set(None);
            let mut xfer = CopyBuffer::new(size)?;
            xfer.buf = CopyBuffer::acquire(size)?;
            xfer.buf.fill(7);
            assert!(fill_pending(&mut xfer).saw_data);
            assert!(xfer.buf.is_empty());
            let kept = spare();
            assert!(matches!(kept, Some((_, len, true)) if len == size));

            let mut other = CopyBuffer::new(size)?;
            other.buf = CopyBuffer::allocate(size)?;
            assert!(!fill_pending(&mut other).saw_data);
            assert!(other.buf.is_empty());
            assert_eq!(spare(), kept);

            // another stream gets the spare without the first stream's bytes
            assert!(!fill_pending(&mut CopyBuffer::new(size)?).saw_data);
            assert_eq!(spare(), kept);
        }
        Ok(())
    }

    #[test]
    fn mixed_sizes_share_one_spare_and_never_get_a_wrong_size() -> io::Result<()> {
        SPARE.set(None);
        let custom = 48 * 1024;
        for size in [
            SMALL_BUFFER_SIZE,
            DEFAULT_BUFFER_SIZE,
            custom,
            32 * 1024,
            DEFAULT_BUFFER_SIZE,
            SMALL_BUFFER_SIZE,
        ] {
            let before = spare();
            let mut xfer = CopyBuffer::new(size)?;
            let r = fill_pending(&mut xfer);
            assert!(!r.saw_data);
            assert_eq!(r.len, size);
            if size == custom {
                assert_eq!(xfer.buf.len(), custom);
                assert_eq!(spare(), before);
            } else {
                assert!(xfer.buf.is_empty());
                assert!(matches!(spare(), Some((_, len, true)) if len == size));
            }
        }

        // a held buffer of another size is freed, not swapped into the slot
        let kept = spare();
        let mut big = CopyBuffer::new(DEFAULT_BUFFER_SIZE)?;
        big.buf = CopyBuffer::allocate(DEFAULT_BUFFER_SIZE)?;
        big.buf.fill(7);
        assert_eq!(fill_pending(&mut big).len, DEFAULT_BUFFER_SIZE);
        assert!(big.buf.is_empty());
        assert_eq!(spare(), kept);
        Ok(())
    }

    #[test]
    fn custom_sizes_keep_their_own_eager_buffer() -> io::Result<()> {
        SPARE.set(None);
        for size in [4 * 1024, 8 * 1024, 48 * 1024, 64 * 1024 + 1, 128 * 1024] {
            let mut xfer = CopyBuffer::new(size)?;
            assert!(!xfer.pooled);
            assert_eq!(xfer.buf.len(), size);
            for _ in 0..2 {
                assert_eq!(fill_pending(&mut xfer).len, size);
                assert_eq!(xfer.buf.len(), size);
            }
        }
        assert_eq!(spare(), None);
        assert!(CopyBuffer::new(0).is_err());
        assert!(CopyBuffer::new(usize::MAX).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn repeated_bursts_fill_in_one_read_and_survive_pending() -> io::Result<()>
    {
        for size in SIZES {
            // Manual duplex polls spend the cooperative budget, so a 64 KiB
            // run would see a spurious `Pending` with the pipe still empty.
            // The timeout turns any remaining stall into a failure.
            tokio::time::timeout(
                Duration::from_secs(5),
                tokio::task::unconstrained(repeated_bursts(size)),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("repeated_bursts({size}) timed out"),
                )
            })??;
        }
        Ok(())
    }

    async fn repeated_bursts(size: usize) -> io::Result<()> {
        type T = DuplexStream;
        let (mut input, mut peer) = duplex(2 * size);
        // a 4 KiB pipe stalls a full burst in 4 KiB steps, down to exactly
        // compact_max(size)
        let (mut output, mut sink) = duplex(4 * 1024);
        let mut xfer = CopyBuffer::new(size)?;
        let max = compact_max(size);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for (round, len) in [1200, size, 1200, size].into_iter().enumerate() {
            assert!(
                <CopyBuffer as Transfer<T, T>>::poll_fill(
                    &mut xfer,
                    &mut cx,
                    Pin::new(&mut input)
                )
                .is_pending()
            );
            assert!(xfer.buf.is_empty());

            let burst: Vec<u8> = (0..len).map(|i| (i + round) as u8).collect();
            peer.write_all(&burst).await?;
            let n = std::future::poll_fn(|cx| {
                <CopyBuffer as Transfer<T, T>>::poll_fill(
                    &mut xfer,
                    cx,
                    Pin::new(&mut input),
                )
            })
            .await?;
            assert_eq!(n, len);

            let mut got = Vec::new();
            let mut chunk = [0; 4 * 1024];
            while <CopyBuffer as Transfer<T, T>>::buffered(&xfer) > 0 {
                match <CopyBuffer as Transfer<T, T>>::poll_drain(
                    &mut xfer,
                    &mut cx,
                    Pin::new(&mut output),
                    usize::MAX,
                ) {
                    Poll::Ready(r) => {
                        r?;
                    }
                    Poll::Pending => {
                        let left = xfer.cap - xfer.pos;
                        let held = if left > max { size } else { max };
                        assert_eq!(xfer.buf.len(), held);
                        let n = sink.read(&mut chunk).await?;
                        got.extend_from_slice(&chunk[..n]);
                    }
                }
            }
            let mut rest = vec![0; len - got.len()];
            sink.read_exact(&mut rest).await?;
            got.extend_from_slice(&rest);
            assert_eq!(got, burst);
        }
        Ok(())
    }

    #[test]
    fn stalled_tail_compacts_only_when_much_smaller() -> io::Result<()> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for size in SIZES {
            let max = compact_max(size);
            assert!(size - max >= 4 * 1024);
            for (left, compacted) in [
                (size / 2, true),
                (max, true),
                (max + 1, false),
                (size - 1024, false),
            ] {
                stalled_tail(&mut cx, size, left, compacted)?;
            }
        }
        Ok(())
    }

    fn stalled_tail(
        cx: &mut Context<'_>,
        size: usize,
        left: usize,
        compacted: bool,
    ) -> io::Result<()> {
        let mut xfer = CopyBuffer::new(size)?;
        xfer.buf = CopyBuffer::allocate(size)?;
        for (i, b) in xfer.buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        xfer.pos = size - left;
        xfer.cap = size;
        // a budget of one byte must not drop the rest of the tail
        assert!(
            <CopyBuffer as Transfer<Scribbler, Stalled>>::poll_drain(
                &mut xfer,
                cx,
                Pin::new(&mut Stalled),
                1,
            )
            .is_pending()
        );
        let len = if compacted { left } else { size };
        assert_eq!(xfer.buf.len(), len);
        let expected: Vec<u8> = (size - left..size).map(|i| i as u8).collect();
        assert_eq!(&xfer.buf[xfer.pos..xfer.cap], &expected[..]);
        Ok(())
    }

    /// Duplex wrapper with injectable faults.
    struct Faulty {
        inner: DuplexStream,
        eof_is_reset: bool,
        write_err: bool,
        stuck_shutdown: bool,
        /// shutdown completes only after this sleep
        slow_shutdown: Option<Pin<Box<Sleep>>>,
        shutdown_err: bool,
    }

    impl Faulty {
        fn new(inner: DuplexStream) -> Self {
            Self {
                inner,
                eof_is_reset: false,
                write_err: false,
                stuck_shutdown: false,
                slow_shutdown: None,
                shutdown_err: false,
            }
        }
    }

    impl AsyncRead for Faulty {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if self.eof_is_reset && buf.filled().len() == before {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Faulty {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.write_err {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stuck_shutdown {
                return Poll::Pending;
            }
            if let Some(sleep) = self.slow_shutdown.as_mut() {
                ready!(sleep.as_mut().poll(cx));
            }
            if self.shutdown_err {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn driver<'a, A, B>(
        a: &'a mut A,
        b: &'a mut B,
    ) -> CopyBidirectional<'a, A, B, CopyBuffer, CopyBuffer> {
        CopyBidirectional::new(
            a,
            b,
            CopyBuffer::new(4096).unwrap(),
            CopyBuffer::new(4096).unwrap(),
            Duration::from_secs(10),
            Duration::from_secs(10),
            None,
        )
    }

    #[tokio::test]
    async fn counts_both_directions_on_error() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.eof_is_reset = true;

        let peers = tokio::spawn(async move {
            client.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 5];
            server.read_exact(&mut buf).await.unwrap();
            server.write_all(b"goodbye").await.unwrap();
            let mut buf = [0u8; 7];
            client.read_exact(&mut buf).await.unwrap();
            drop(server);
            client
        });

        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if e.kind() == io::ErrorKind::ConnectionReset));
        assert_eq!(copy.amounts(), (5, 7));
        peers.await.unwrap();
    }

    #[tokio::test]
    async fn write_error_on_remote_is_right_closed() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, _server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.write_err = true;

        client.write_all(b"hello").await.unwrap();
        let err = driver(&mut a, &mut b).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if e.kind() == io::ErrorKind::BrokenPipe));
    }

    fn is_timed_out(e: &io::Error) -> bool {
        e.kind() == io::ErrorKind::TimedOut
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_shutdown_after_idle_errors() {
        let (_client, mut a) = duplex(16 * 1024);
        let (b, _server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.stuck_shutdown = true;
        let start = Instant::now();

        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if is_timed_out(e)));
        assert_eq!(copy.amounts(), (0, 0));
        assert_eq!(start.elapsed(), DEFAULT_IDLE_TIMEOUT + CLOSE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_shutdown_after_eof_errors() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, _server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.stuck_shutdown = true;
        let start = Instant::now();

        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if is_timed_out(e)));
        assert_eq!(copy.amounts(), (2, 0));
        // a close after EOF is bounded by idle, then the forced close
        assert_eq!(start.elapsed(), DEFAULT_IDLE_TIMEOUT + CLOSE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_shutdown_on_left_is_left_closed() {
        let (a, mut client) = duplex(16 * 1024);
        let mut a = Faulty::new(a);
        a.stuck_shutdown = true;
        let (mut b, mut server) = duplex(16 * 1024);

        server.write_all(b"hi").await.unwrap();
        server.shutdown().await.unwrap();
        let peer = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            client.read_exact(&mut buf).await.unwrap();
            (client, server)
        });
        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::LeftClosed(ref e)
            if is_timed_out(e)));
        assert_eq!(copy.amounts(), (0, 2));
        drop(peer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_close_after_eof_completes() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        let slow = Duration::from_secs(300);
        b.slow_shutdown = Some(Box::pin(tokio::time::sleep(slow)));
        let start = Instant::now();

        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (2, 0));
        assert_eq!(start.elapsed(), slow);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_close_error_is_reported() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.slow_shutdown =
            Some(Box::pin(tokio::time::sleep(Duration::from_secs(300))));
        b.shutdown_err = true;

        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(copy.amounts(), (2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn grace_counts_partial_writes_as_progress() {
        let (mut client, mut a) = duplex(64 * 1024);
        // tiny pipe so one 4 KiB buffer drains in 1 KiB steps
        let (b, mut server) = duplex(1024);
        let mut b = Faulty::new(b);

        let peers = tokio::spawn(async move {
            server.shutdown().await.unwrap();
            client.write_all(&[9u8; 16 * 1024]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                // slower than one buffer per 10s grace, faster than 10s per
                // step
                tokio::time::sleep(Duration::from_secs(4)).await;
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got.len()
        });

        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (16 * 1024, 0));
        assert_eq!(peers.await.unwrap(), 16 * 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn grace_keeps_data_the_reader_has_yet_to_take() -> anyhow::Result<()> {
        // tiny pipe so the relay blocks writing to the client
        let (mut client, mut a) = duplex(1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);

        let peers = tokio::spawn(async move {
            client.write_all(b"get").await?;
            client.shutdown().await?;
            server.read_exact(&mut [0u8; 3]).await?;
            server.write_all(&[7u8; 8 * 1024]).await?;
            server.shutdown().await?;
            // the client pauses well past the 10s grace
            tokio::time::sleep(Duration::from_secs(30)).await;
            let mut got = Vec::new();
            client.read_to_end(&mut got).await?;
            io::Result::Ok(got.len())
        });

        let res = driver(&mut a, &mut b).await?;
        anyhow::ensure!(res == (3, 8 * 1024), "relayed {res:?}");
        anyhow::ensure!(peers.await?? == 8 * 1024, "client lost data");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_rearms_after_late_activity() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        let start = Instant::now();

        let peers = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1000)).await;
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.unwrap();
            (client, server)
        });

        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (4, 0));
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(1000) + DEFAULT_IDLE_TIMEOUT
        );
        drop(peers.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn grace_resets_on_progress() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);

        let peers = tokio::spawn(async move {
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0u8; 1]).await.unwrap(), 0);
            // keep streaming well past the 10s grace, one chunk per 5s
            for _ in 0..12 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                server.write_all(b"x").await.unwrap();
            }
            server.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (0, 12));
        assert_eq!(peers.await.unwrap(), vec![b'x'; 12]);
    }

    #[tokio::test]
    async fn test_copy_buf_bidirectional_small_buffer() {
        let (mut client_io, mut server_io) = duplex(64 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(64 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                2 * 1024,
                Duration::from_secs(5),
                Duration::from_secs(5),
                None,
            )
            .await
        });

        let client_msg = b"hello world";
        client_io.write_all(client_msg).await.unwrap();
        client_io.shutdown().await.unwrap();

        let mut buf = vec![0u8; client_msg.len()];
        proxy_server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, client_msg);
        proxy_server.shutdown().await.unwrap();

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, client_msg.len() as u64);
        assert_eq!(b_to_a, 0);
    }

    #[tokio::test]
    async fn test_copy_buf_bidirectional_oversized_buffer() {
        // Test buffer larger than YIELD_EVERY_BYTES (256 KiB), e.g. 512 KiB
        let (mut client_io, mut server_io) = duplex(1024 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(1024 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                512 * 1024,
                Duration::from_secs(5),
                Duration::from_secs(5),
                None,
            )
            .await
        });

        let data = vec![42u8; 600 * 1024]; // 600 KiB > 256 KiB
        let data_clone = data.clone();

        let client_task = tokio::spawn(async move {
            client_io.write_all(&data_clone).await.unwrap();
            client_io.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        proxy_server.read_to_end(&mut received).await.unwrap();
        proxy_server.shutdown().await.unwrap();

        client_task.await.unwrap();
        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, data.len() as u64);
        assert_eq!(b_to_a, 0);
        assert_eq!(received, data);
    }

    #[tokio::test(start_paused = true)]
    async fn test_copy_buf_bidirectional_survives_multi_minute_idle_pause() {
        let (mut client_io, mut server_io) = duplex(16 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(16 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                4 * 1024,
                Duration::from_secs(10),
                Duration::from_secs(10),
                None,
            )
            .await
        });

        client_io.write_all(b"POST /stream").await.unwrap();
        let mut req = [0u8; 12];
        proxy_server.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"POST /stream");

        // Simulate a 3-minute quiet pause (e.g. LLM prefill/thinking or SSH
        // idle) well beyond the old 60-second cutoff.
        tokio::time::advance(Duration::from_secs(180)).await;
        tokio::task::yield_now().await;

        proxy_server.write_all(b"data: ok\n").await.unwrap();
        let mut resp = [0u8; 9];
        client_io.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"data: ok\n");

        client_io.shutdown().await.unwrap();
        proxy_server.shutdown().await.unwrap();

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, 12);
        assert_eq!(b_to_a, 9);
    }

    #[tokio::test(start_paused = true)]
    async fn test_copy_buf_bidirectional_closes_after_idle_timeout() {
        let (mut client_io, mut server_io) = duplex(16 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(16 * 1024);
        let start = tokio::time::Instant::now();

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                4 * 1024,
                Duration::from_secs(10),
                Duration::from_secs(10),
                None,
            )
            .await
        });

        // Poll once so the spawned copy registers its idle timer at t = 0.
        tokio::task::yield_now().await;
        assert!(!copy_task.is_finished());

        tokio::time::advance(DEFAULT_IDLE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!copy_task.is_finished());

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(copy_task.is_finished());

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!((a_to_b, b_to_a), (0, 0));

        let mut buf = [0u8; 16];
        assert_eq!(client_io.read(&mut buf).await.unwrap(), 0);
        assert_eq!(proxy_server.read(&mut buf).await.unwrap(), 0);
        assert_eq!(
            start.elapsed(),
            DEFAULT_IDLE_TIMEOUT + Duration::from_secs(1)
        );
    }
}
