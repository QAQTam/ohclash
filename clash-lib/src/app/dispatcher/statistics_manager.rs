use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, OnceLock, PoisonError, Weak,
        atomic::{AtomicU8, Ordering},
    },
};

use chrono::Utc;
use memory_stats::memory_stats;
use portable_atomic::AtomicU64;
use serde::Serialize;
use tokio::{
    sync::{Mutex, RwLock, oneshot::Sender},
    task::JoinHandle,
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::warn;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    session::{ConnectStageName, ConnectStageOutcome, Session},
};

/// Memory limit mode for the manager.
/// When memory exceeds the limit, connections are closed to reduce memory
/// usage instead of crashing the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MemLimitMode {
    /// No memory limit.
    #[default]
    None,
    /// Soft limit: rejects new connections when exceeded while keeping existing
    /// ones alive.
    Soft,
    /// Hard limit: rejects new connections and evicts up to 20% of existing
    /// connections when the hard ratio is exceeded.
    Hard,
}

impl MemLimitMode {
    fn from_u8(v: u8) -> Self {
        match v {
            v if v == Self::Soft as u8 => Self::Soft,
            v if v == Self::Hard as u8 => Self::Hard,
            _ => Self::None,
        }
    }
}

/// Per-user traffic since the last drain.  Both upload and download are in
/// bytes.
#[derive(Serialize, Clone, Debug, Default)]
pub struct UserTraffic {
    pub upload: u64,
    pub download: u64,
}

#[derive(Serialize, Default)]
pub struct TrackerInfo {
    #[serde(rename = "id")]
    pub uuid: uuid::Uuid,
    #[serde(rename = "metadata")]
    pub session: HashMap<String, Box<dyn erased_serde::Serialize + Send + Sync>>,
    #[serde(rename = "upload")]
    pub upload_total: AtomicU64,
    #[serde(rename = "download")]
    pub download_total: AtomicU64,
    #[serde(rename = "start")]
    pub start_time: chrono::DateTime<Utc>,
    #[serde(rename = "chains")]
    pub proxy_chain: Vec<String>,
    #[serde(rename = "rule")]
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,

    #[serde(skip)]
    pub session_holder: Session,

    /// Per-user byte counters, separate from `upload_total`/`download_total`.
    /// Only incremented when `session_holder.inbound_user` is set.
    /// Swapped to 0 on drain — never touched by `snapshot()`.
    #[serde(skip)]
    pub user_upload: AtomicU64,
    #[serde(skip)]
    pub user_download: AtomicU64,
    #[serde(skip)]
    pub(crate) last_activity: AtomicU64,
}

impl TrackerInfo {
    fn touch(&self, mgr: &Manager) {
        if mgr.live_admission_limit.is_some() {
            let tick = mgr.activity_tick.load(Ordering::Relaxed);
            if self.last_activity.load(Ordering::Relaxed) < tick {
                self.last_activity.fetch_max(tick, Ordering::Relaxed);
            }
        }
    }

    fn eviction_key(&self, tick: u64) -> (bool, bool, u64, u64) {
        let last = self.last_activity.load(Ordering::Relaxed);
        let recent = tick.saturating_sub(last) < 5;
        let tcp = self.session_holder.network != crate::session::Network::Udp;
        let bytes = self
            .upload_total
            .load(Ordering::Relaxed)
            .saturating_add(self.download_total.load(Ordering::Relaxed));
        (recent, tcp, last, bytes)
    }

    pub fn account_download(&self, mgr: &Manager, n: usize) {
        if n == 0 {
            return;
        }
        self.touch(mgr);
        mgr.push_downloaded(n);
        self.download_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        if self.session_holder.inbound_user.is_some() {
            self.user_download
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn account_upload(&self, mgr: &Manager, n: usize) {
        if n == 0 {
            return;
        }
        self.touch(mgr);
        mgr.push_uploaded(n);
        self.upload_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        if self.session_holder.inbound_user.is_some() {
            self.user_upload
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    download_total: u64,
    upload_total: u64,
    connections: Vec<TrackerInfo>,
    memory: usize,
    recent_failures: Vec<FailedConnection>,
    recent_closed: Vec<ClosedFlowInfo>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FailedConnection {
    pub id: uuid::Uuid,
    pub recorded_at: chrono::DateTime<Utc>,
    pub host: String,
    pub inbound: String,
    pub source: String,
    pub network: String,
    #[serde(rename = "connectDurationMs")]
    pub connect_duration_ms: f64,
    #[serde(skip)]
    pub stages: Arc<[crate::session::ConnectStage]>,
    pub error: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDiagnosticDetail {
    pub id: uuid::Uuid,
    pub status: String,
    pub stages: Vec<crate::session::ConnectStage>,
    pub error: Option<String>,
}

type ConnectionMap = HashMap<uuid::Uuid, (Arc<TrackerInfo>, Option<Sender<()>>)>;

/// Lightweight record stored in the `closed_flows` ring buffer.
/// Unlike `TrackerInfo`, this does NOT hold `session_holder` (Session), the
/// biggest memory consumer per connection. This prevents the ring buffer from
/// retaining large objects after connections close, which was the root cause of
/// "memory keeps growing after speed test stops".
///
/// Fields are stored as concrete types (not trait objects) so callers can
/// access them directly without downcasting.
#[derive(Serialize, Clone)]
pub struct ClosedFlowInfo {
    #[serde(rename = "id")]
    pub uuid: uuid::Uuid,
    #[serde(rename = "upload")]
    pub upload_total: u64,
    #[serde(rename = "download")]
    pub download_total: u64,
    #[serde(rename = "start")]
    pub start_time: chrono::DateTime<Utc>,
    #[serde(rename = "closedAt")]
    pub closed_at: chrono::DateTime<Utc>,
    #[serde(rename = "connectDurationMs")]
    pub connect_duration_ms: f64,
    #[serde(rename = "chains")]
    pub proxy_chain: Vec<String>,
    #[serde(rename = "rule")]
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
    /// Pre-extracted from Session for /flows API consumption.
    pub host: String,
    pub destination_port: u16,
    pub network: String,
    pub source_ip: String,
    /// How the connection entered the core (session type: "HTTP", "TUN", ...).
    pub inbound: String,
    pub country: Option<String>,
    pub asn: Option<String>,
    /// Shared, so copying a summary doesn't copy the timeline.
    #[serde(skip)]
    pub connect_trace: Arc<[crate::session::ConnectStage]>,
}

impl ClosedFlowInfo {
    /// Create from a `TrackerInfo` by snapshotting atomic counters and
    /// extracting concrete fields from session_holder. The heavy
    /// `session_holder` is NOT carried over.
    pub fn from_tracker_info(info: &TrackerInfo) -> Self {
        let connect_trace = info.session_holder.connect_diagnostics.snapshot();
        Self {
            uuid: info.uuid,
            upload_total: info.upload_total.load(Ordering::Acquire),
            download_total: info.download_total.load(Ordering::Acquire),
            start_time: info.start_time,
            closed_at: Utc::now(),
            connect_duration_ms: connect_trace
                .last()
                .map_or(0.0, |stage| stage.offset_ms + stage.duration_ms),
            proxy_chain: info.proxy_chain.clone(),
            rule: info.rule.clone(),
            rule_payload: info.rule_payload.clone(),
            host: info.session_holder.destination.host(),
            destination_port: info.session_holder.destination.port(),
            network: match info.session_holder.network {
                crate::session::Network::Tcp => "tcp".to_string(),
                crate::session::Network::Udp => "udp".to_string(),
            },
            source_ip: info.session_holder.source.ip().to_string(),
            inbound: info.session_holder.typ.to_string(),
            country: info.session_holder.country.clone(),
            asn: info.session_holder.asn.clone(),
            connect_trace: connect_trace.into(),
        }
    }
}

enum TickerState {
    Running {
        cancel_on_drop: DropGuard,
        task: JoinHandle<()>,
    },
    // Keep the handle here if the caller drops its stop future.
    Stopping(JoinHandle<()>),
    Stopped,
}

pub struct Manager {
    connections: std::sync::Mutex<ConnectionMap>,
    /// Ring buffer of recently closed connections for the /flows API.
    /// Uses `ClosedFlowInfo` (lightweight) instead of `Arc<TrackerInfo>`
    /// to avoid retaining `Session` after close.
    closed_flows: std::sync::Mutex<ClosedFlows>,
    recent_failures: std::sync::Mutex<VecDeque<FailedConnection>>,
    diagnostic_retention_secs: AtomicU64,
    upload_temp: AtomicU64,
    download_temp: AtomicU64,
    upload_blip: AtomicU64,
    download_blip: AtomicU64,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    /// Bytes accumulated from **closed** connections, keyed by inbound_user.
    /// Drained (and reset) by [`Manager::drain_user_stats`].
    user_period_stats: std::sync::Mutex<HashMap<String, UserTraffic>>,
    /// Memory limit in bytes. 0 = unlimited.
    mem_limit_bytes: AtomicU64,
    /// Current memory limit mode.
    mem_limit_mode: AtomicU8,
    /// DNS resolver for clearing DNS caches under memory pressure.
    /// Stored as a `Weak` reference to allow the resolver graph to be dropped
    /// immediately when `RuntimeComponents` are replaced during reload.
    dns_resolver: RwLock<Option<Weak<dyn crate::app::dns::ClashResolver>>>,
    /// Hard-mode trigger ratio (e.g. 2.0 = trigger at 2x limit).
    /// Stored as the multiplier * 100 (200 = 2.0x) to fit in AtomicU64.
    /// 0 = Hard mode disabled (user prefers OOM kill over connection drop).
    mem_hard_ratio_x100: AtomicU64,
    /// Cached memory usage in bytes, periodically refreshed by the ticker.
    mem_usage_cached: AtomicU64,
    // Opt-in for extensions that reclaim caches before refusing new traffic.
    live_admission_limit: Option<u64>,
    rejected_since_sample: AtomicU64,
    activity_tick: AtomicU64,
    // Spawn after the manager has an Arc so the worker can upgrade its Weak.
    ticker: OnceLock<Mutex<TickerState>>,
}

/// Default capacity of the `closed_flows` ring buffer.
/// Can be overridden via `experimental.closed-flows-cap` in config.
pub const DEFAULT_CLOSED_FLOWS_CAP: usize = 50;

static GLOBAL_UPLOAD_BLIP: AtomicU64 = AtomicU64::new(0);
static GLOBAL_DOWNLOAD_BLIP: AtomicU64 = AtomicU64::new(0);
static GLOBAL_UPLOAD_TOTAL: AtomicU64 = AtomicU64::new(0);
static GLOBAL_DOWNLOAD_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Zero-allocation atomic snapshot of `(upload_bps, download_bps, upload_total, download_total)`.
pub fn global_traffic_stats() -> (u64, u64, u64, u64) {
    (
        GLOBAL_UPLOAD_BLIP.load(Ordering::Relaxed),
        GLOBAL_DOWNLOAD_BLIP.load(Ordering::Relaxed),
        GLOBAL_UPLOAD_TOTAL.load(Ordering::Relaxed),
        GLOBAL_DOWNLOAD_TOTAL.load(Ordering::Relaxed),
    )
}

#[cfg(unix)]
fn should_block_connection_for_fd_limit() -> bool {
    struct FdGuard {
        null_fd: i32,
        max_fd: i32,
    }
    static FD_GUARD: OnceLock<Option<FdGuard>> = OnceLock::new();
    let guard = FD_GUARD.get_or_init(|| unsafe {
        let null_fd = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
        if null_fd < 0 {
            return None;
        }
        let mut limit: libc::rlimit = std::mem::zeroed();
        let soft = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_cur > 0 {
            limit.rlim_cur.min(i32::MAX as u64) as i32
        } else {
            1024
        };
        let max_fd = (soft / 4) * 3;
        if max_fd <= 16 {
            libc::close(null_fd);
            return None;
        }
        Some(FdGuard { null_fd, max_fd })
    });
    let Some(g) = guard.as_ref() else {
        return false;
    };
    unsafe {
        let fd = libc::dup(g.null_fd);
        if fd < 0 {
            return true;
        }
        libc::close(fd);
        fd > g.max_fd
    }
}

#[cfg(not(unix))]
fn should_block_connection_for_fd_limit() -> bool {
    false
}

/// Global closed_flows capacity. Uses AtomicUsize so it can be
/// updated on config reload (unlike OnceLock which is set-once).
static CLOSED_FLOWS_CAP_CONFIG: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_CLOSED_FLOWS_CAP);

/// Set the global closed_flows capacity. Called during config loading.
pub fn set_closed_flows_cap(cap: usize) {
    CLOSED_FLOWS_CAP_CONFIG.store(cap, std::sync::atomic::Ordering::Release);
}

struct ClosedFlows {
    ring: VecDeque<ClosedFlowInfo>,
    /// `experimental.closed-flows-cap` in the config.
    cap: usize,
}

impl ClosedFlows {
    const DEFAULT_CAP: usize = 50;

    fn trim(&mut self) {
        let excess = self.ring.len().saturating_sub(self.cap);
        self.ring.drain(..excess);
    }
}

fn diagnostic_cutoff(retention_secs: u64) -> chrono::DateTime<Utc> {
    let Some(seconds) = i64::try_from(retention_secs).ok() else {
        return chrono::DateTime::<Utc>::MIN_UTC;
    };
    let Some(duration) = chrono::Duration::try_seconds(seconds) else {
        return chrono::DateTime::<Utc>::MIN_UTC;
    };
    Utc::now()
        .checked_sub_signed(duration)
        .unwrap_or(chrono::DateTime::<Utc>::MIN_UTC)
}

/// Default hard-mode trigger: 2x the soft limit.
const DEFAULT_HARD_RATIO_X100: u64 = 200;
/// When Hard mode fires, close this fraction of connections (20%).
const HARD_CLOSE_FRACTION_NUM: u64 = 20;
const HARD_CLOSE_FRACTION_DEN: u64 = 100;

fn hard_threshold(limit: u64, ratio_x100: u64) -> u64 {
    (limit as u128 * ratio_x100 as u128 / 100).min(u64::MAX as u128) as u64
}

fn rejected_sample(
    limit: u64,
    cached: u64,
    live_limit: Option<u64>,
    measure: impl FnOnce() -> u64,
) -> Option<(u64, u64)> {
    let (current, threshold) = match live_limit {
        Some(hard) => match measure() {
            0 => (cached, limit), // measurement unavailable
            current => (current, hard),
        },
        None => (cached, limit),
    };
    (current > threshold).then_some((current, threshold))
}

impl Manager {
    pub fn new() -> Arc<Self> {
        // Read memory limit from environment variable.
        // Format: CLASH_RS_MEM_LIMIT_MB=40  (soft limit, close oldest conns)
        //         CLASH_RS_MEM_LIMIT_MB=40:hard  (close all conns when
        // exceeded)
        let (limit_bytes, mode) = match std::env::var("CLASH_RS_MEM_LIMIT_MB") {
            Ok(val) => {
                let val = val.trim();
                let (num_str, mode) = if let Some(rest) = val.strip_suffix(":hard") {
                    (rest, MemLimitMode::Hard)
                } else if let Some(rest) = val.strip_suffix(":soft") {
                    (rest, MemLimitMode::Soft)
                } else {
                    (val, MemLimitMode::Soft)
                };
                match num_str.parse::<u64>() {
                    // Fix(2026-08-04): saturating to avoid u64 overflow on
                    // absurd values (mb * 1024 * 1024 overflows at mb >= 2^44).
                    Ok(mb) if mb > 0 => {
                        (mb.saturating_mul(1024).saturating_mul(1024), mode)
                    }
                    _ => (0, MemLimitMode::None),
                }
            }
            Err(_) => (0, MemLimitMode::None),
        };

        // Read optional hard-mode trigger ratio.
        // Format: CLASH_RS_MEM_HARD_RATIO=1.5  (trigger Hard at 1.5x limit)
        //         CLASH_RS_MEM_HARD_RATIO=0    (disable Hard mode entirely)
        // Default: 2.0 (Hard triggers at 2x limit)
        let hard_ratio_x100 = match std::env::var("CLASH_RS_MEM_HARD_RATIO") {
            Ok(val) => {
                let val = val.trim();
                match val.parse::<f64>() {
                    Ok(r) if r < 0.0 => DEFAULT_HARD_RATIO_X100,
                    Ok(0.0) => 0, // user explicitly disables Hard
                    // ratio < 1.0 is nonsensical: Hard mode (close existing
                    // conns) would trigger BEFORE Soft mode (reject new conns
                    // at 1x limit).  Clamp to default to avoid logic inversion.
                    Ok(r) if r < 1.0 => DEFAULT_HARD_RATIO_X100,
                    // Fix(2026-08-04): guard NaN/Inf (parse::<f64>("NaN") is
                    // Ok(NaN); (NaN*100) as u64 == 0 silently disabled Hard).
                    Ok(r) if r.is_finite() && r >= 1.0 => (r * 100.0).round() as u64,
                    Ok(_) => DEFAULT_HARD_RATIO_X100,
                    Err(_) => DEFAULT_HARD_RATIO_X100,
                }
            }
            Err(_) => DEFAULT_HARD_RATIO_X100,
        };

        // Opt-in: CLASH_RS_MEM_ADMIT_UNTIL_HARD=1 keeps admitting new
        // connections until freshly measured usage passes the Hard threshold,
        // instead of rejecting at 1x the limit. Caches are still cleared at
        // 1x. Only applies with `:hard` and a ratio above 1.
        GLOBAL_UPLOAD_BLIP.store(0, Ordering::Relaxed);
        GLOBAL_DOWNLOAD_BLIP.store(0, Ordering::Relaxed);
        GLOBAL_UPLOAD_TOTAL.store(0, Ordering::Relaxed);
        GLOBAL_DOWNLOAD_TOTAL.store(0, Ordering::Relaxed);
        let manager = Arc::new(Self {
            connections: Default::default(),
            closed_flows: std::sync::Mutex::new(ClosedFlows {
                ring: VecDeque::new(),
                cap: ClosedFlows::DEFAULT_CAP,
            }),
            recent_failures: Default::default(),
            diagnostic_retention_secs: AtomicU64::new(300),
            upload_temp: AtomicU64::new(0),
            download_temp: AtomicU64::new(0),
            upload_blip: AtomicU64::new(0),
            download_blip: AtomicU64::new(0),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            user_period_stats: Default::default(),
            mem_limit_bytes: AtomicU64::new(limit_bytes),
            mem_limit_mode: AtomicU8::new(mode as u8),
            dns_resolver: RwLock::new(None),
            mem_hard_ratio_x100: AtomicU64::new(hard_ratio_x100),
            mem_usage_cached: AtomicU64::new(0),
            live_admission_limit: (mode == MemLimitMode::Hard
                && hard_ratio_x100 > 100
                && std::env::var("CLASH_RS_MEM_ADMIT_UNTIL_HARD").as_deref()
                    == Ok("1"))
            .then(|| hard_threshold(limit_bytes, hard_ratio_x100)),
            rejected_since_sample: AtomicU64::new(0),
            activity_tick: AtomicU64::new(0),
            ticker: OnceLock::new(),
        });
        manager.ticker.get_or_init(|| {
            let manager = Arc::downgrade(&manager);
            let cancel = CancellationToken::new();
            let cancel_on_drop = cancel.clone().drop_guard();
            let task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    () = Self::sample(manager) => {}
                }
            });
            Mutex::new(TickerState::Running {
                cancel_on_drop,
                task,
            })
        });
        manager
    }

    /// Returns the configured memory limit in bytes (0 = unlimited).
    pub fn memory_limit(&self) -> u64 {
        self.mem_limit_bytes.load(Ordering::Relaxed)
    }

    /// Called when a configuration takes over. `resolver` is the one whose
    /// caches are cleared under memory pressure.
    pub async fn activate(
        &self,
        resolver: &ThreadSafeDNSResolver,
        closed_flows_cap: Option<usize>,
        diagnostic_retention_secs: Option<u64>,
    ) {
        *self.dns_resolver.write().await = Some(Arc::downgrade(resolver));
        let mut closed_flows = self.closed_flows.lock().unwrap();
        closed_flows.cap = closed_flows_cap.unwrap_or(ClosedFlows::DEFAULT_CAP);
        let retention_secs = diagnostic_retention_secs.unwrap_or(300);
        self.diagnostic_retention_secs
            .store(retention_secs, Ordering::Relaxed);
        closed_flows.trim();
    }

    pub fn track(&self, info: Arc<TrackerInfo>, close_notify: Sender<()>) {
        // FD high-water mark protection (75% of RLIMIT_NOFILE) to prevent EMFILE crashes.
        if should_block_connection_for_fd_limit() {
            let _ = close_notify.send(());
            warn!("fd pressure: exceeding 75% of RLIMIT_NOFILE, rejected new connection");
            return;
        }

        // Memory pressure check: reject NEW connections when over limit.
        // Existing connections are kept alive (network stays up, just slower).
        // When memory drops below limit, new connections are accepted again.
        let limit = self.mem_limit_bytes.load(Ordering::Relaxed);
        if limit > 0 {
            let cached = self.mem_usage_cached.load(Ordering::Relaxed);
            if let Some((current, threshold)) =
                rejected_sample(limit, cached, self.live_admission_limit, || {
                    self.memory_usage() as u64
                })
            {
                let _ = close_notify.send(());
                if self.rejected_since_sample.fetch_add(1, Ordering::Relaxed) == 0 {
                    warn!(
                        "memory pressure: {current} bytes > {threshold} limit, \
                         rejected new connection"
                    );
                }
                return;
            }
        }

        let mut connections = self.connections.lock().unwrap();
        info.touch(self);
        connections.insert(info.uuid, (info, Some(close_notify)));
    }

    /// Untrack a connection.
    /// When the connection has an inbound_user, its final byte counts are
    /// accumulated into `user_period_stats` so they survive connection close.
    pub fn untrack(&self, id: uuid::Uuid) {
        // Called in Drop, maybe while unwinding: recover poisoned locks. Hold
        // both locks across the handoff so ID lookup sees the connection in
        // either the active or closed collection.
        let mut closed_flows = self
            .closed_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        let Some((info, _)) = removed else {
            return;
        };

        let upload = info.user_upload.swap(0, Ordering::AcqRel);
        let download = info.user_download.swap(0, Ordering::AcqRel);
        if let Some(user) = &info.session_holder.inbound_user
            && (upload > 0 || download > 0)
        {
            let mut stats = self
                .user_period_stats
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = stats.entry(user.clone()).or_default();
            entry.upload += upload;
            entry.download += download;
        }

        // The ring keeps a light record: holding on to the sessions made
        // memory grow.
        let flow = ClosedFlowInfo::from_tracker_info(&info);
        closed_flows.ring.push_back(flow);
        closed_flows.trim();
    }

    /// Return `Arc<TrackerInfo>` for every currently-active connection.
    /// Unlike `snapshot()`, this preserves the full `session_holder` so
    /// callers can access destination, source, and network fields directly.
    pub fn active_connections_snapshot(&self) -> Vec<Arc<TrackerInfo>> {
        let conns = self.connections.lock().unwrap();
        conns.values().map(|(info, _)| info.clone()).collect()
    }

    /// Return a snapshot of recently closed connections.
    pub fn closed_flows_snapshot(&self) -> Vec<ClosedFlowInfo> {
        let mut closed_flows = self
            .closed_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        closed_flows.trim();
        closed_flows.ring.iter().cloned().collect()
    }

    pub fn record_failed_connection(
        &self,
        session: &Session,
        error: impl Into<String>,
    ) {
        const CAP: usize = 128;
        let error = error.into();
        session.connect_diagnostics.record_event(
            ConnectStageName::ConnectionFailed,
            ConnectStageOutcome::Failure,
            Some(error.clone()),
        );
        let mut failures = self
            .recent_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cutoff = diagnostic_cutoff(
            self.diagnostic_retention_secs.load(Ordering::Relaxed),
        );
        failures.retain(|entry| entry.recorded_at >= cutoff);
        let stages = session.connect_diagnostics.snapshot();
        failures.push_back(FailedConnection {
            id: uuid::Uuid::new_v4(),
            recorded_at: Utc::now(),
            host: session.destination.host(),
            inbound: session.typ.to_string(),
            source: session.source.to_string(),
            network: match session.network {
                crate::session::Network::Tcp => "tcp".to_owned(),
                crate::session::Network::Udp => "udp".to_owned(),
            },
            connect_duration_ms: stages
                .last()
                .map_or(0.0, |stage| stage.offset_ms + stage.duration_ms),
            stages: stages.into(),
            error,
        });
        while failures.len() > CAP {
            failures.pop_front();
        }
    }

    pub fn recent_failures_snapshot(&self) -> Vec<FailedConnection> {
        let cutoff = diagnostic_cutoff(
            self.diagnostic_retention_secs.load(Ordering::Relaxed),
        );
        let mut failures = self
            .recent_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        failures.retain(|entry| entry.recorded_at >= cutoff);
        failures.iter().cloned().collect()
    }

    pub fn connection_diagnostic(
        &self,
        id: uuid::Uuid,
    ) -> Option<ConnectionDiagnosticDetail> {
        if let Some(info) = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .map(|(info, _)| info.clone())
        {
            return Some(ConnectionDiagnosticDetail {
                id,
                status: "active".to_owned(),
                stages: info.session_holder.connect_diagnostics.snapshot(),
                error: None,
            });
        }

        let cutoff = diagnostic_cutoff(
            self.diagnostic_retention_secs.load(Ordering::Relaxed),
        );
        let closed = self
            .closed_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ring
            .iter()
            .find(|flow| flow.uuid == id && flow.closed_at >= cutoff)
            .cloned();
        if let Some(flow) = closed {
            let error = flow
                .connect_trace
                .iter()
                .find(|stage| matches!(stage.outcome, ConnectStageOutcome::Failure))
                .and_then(|stage| stage.error.clone());
            return Some(ConnectionDiagnosticDetail {
                id,
                status: "closed".to_owned(),
                stages: flow.connect_trace.to_vec(),
                error,
            });
        }

        self.recent_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|failure| failure.id == id && failure.recorded_at >= cutoff)
            .map(|failure| ConnectionDiagnosticDetail {
                id,
                status: "failed".to_owned(),
                stages: failure.stages.to_vec(),
                error: Some(failure.error.clone()),
            })
    }

    /// Return per-user traffic accumulated since the last call (for both closed
    /// and currently-active connections) and reset all counters.
    ///
    /// Called by the `/user-stats` REST endpoint so FAC can poll for deltas.
    pub fn drain_user_stats(&self) -> HashMap<String, UserTraffic> {
        // Drain the closed-connection accumulator.
        let mut result: HashMap<String, UserTraffic> = {
            let mut stats = self.user_period_stats.lock().unwrap();
            std::mem::take(&mut *stats)
        };

        // Include bytes from still-active connections by atomically swapping
        // their user counters to 0. upload_total/download_total are untouched
        // so /connections keeps seeing the correct cumulative values.
        let connections = self.connections.lock().unwrap();
        for (info, _) in connections.values() {
            if let Some(ref user) = info.session_holder.inbound_user {
                let upload = info.user_upload.swap(0, Ordering::AcqRel);
                let download = info.user_download.swap(0, Ordering::AcqRel);
                if upload > 0 || download > 0 {
                    let entry = result.entry(user.clone()).or_default();
                    entry.upload += upload;
                    entry.download += download;
                }
            }
        }

        result
    }

    pub fn close(&self, id: uuid::Uuid) {
        // Sent after unlocking: the woken connection locks this in `untrack`.
        let close_notify = self
            .connections
            .lock()
            .unwrap()
            .get_mut(&id)
            .and_then(|(_, close_notify)| close_notify.take());
        if let Some(close_notify) = close_notify {
            let _ = close_notify.send(());
        }
    }

    pub fn close_all(&self) {
        let close_notifies: Vec<_> = self
            .connections
            .lock()
            .unwrap()
            .values_mut()
            .filter_map(|(_, close_notify)| close_notify.take())
            .collect();
        for close_notify in close_notifies {
            let _ = close_notify.send(());
        }
    }

    pub fn push_uploaded(&self, n: usize) {
        self.upload_temp
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        let total = self
            .upload_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(n as u64);
        GLOBAL_UPLOAD_TOTAL.store(total, Ordering::Relaxed);
    }

    pub fn push_downloaded(&self, n: usize) {
        self.download_temp
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        let total = self
            .download_total
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(n as u64);
        GLOBAL_DOWNLOAD_TOTAL.store(total, Ordering::Relaxed);
    }

    pub fn now(&self) -> (u64, u64) {
        (
            self.upload_blip.load(std::sync::atomic::Ordering::Relaxed),
            self.download_blip
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub fn snapshot(&self) -> Snapshot {
        let cutoff = diagnostic_cutoff(
            self.diagnostic_retention_secs.load(Ordering::Relaxed),
        );
        let mut recent_closed = self.closed_flows_snapshot();
        recent_closed.retain(|flow| flow.closed_at >= cutoff);
        let keep_from = recent_closed.len().saturating_sub(100);
        recent_closed.drain(..keep_from);
        let mut connections = vec![];
        let infos: Vec<_> = {
            let conns = self.connections.lock().unwrap();
            conns.values().map(|(info, _)| info.clone()).collect()
        };
        for t in infos {
            connections.push(TrackerInfo {
                uuid: t.uuid,
                upload_total: AtomicU64::new(t.upload_total.load(Ordering::Acquire)),
                download_total: AtomicU64::new(
                    t.download_total.load(Ordering::Acquire),
                ),
                start_time: t.start_time,
                proxy_chain: t.proxy_chain.clone(),
                rule: t.rule.clone(),
                rule_payload: t.rule_payload.clone(),
                session: t.session_holder.as_map(),
                ..Default::default()
            });
        }

        Snapshot {
            download_total: self
                .download_total
                .load(std::sync::atomic::Ordering::Relaxed),
            upload_total: self
                .upload_total
                .load(std::sync::atomic::Ordering::Relaxed),
            connections,
            memory: self.memory_usage(),
            recent_failures: self.recent_failures_snapshot(),
            recent_closed,
        }
    }

    #[allow(dead_code)]
    pub fn reset_statistic(&self) {
        self.upload_temp.store(0, Ordering::Relaxed);
        self.upload_blip.store(0, Ordering::Relaxed);
        self.upload_total.store(0, Ordering::Relaxed);
        self.download_temp.store(0, Ordering::Relaxed);
        self.download_blip.store(0, Ordering::Relaxed);
        self.download_total.store(0, Ordering::Relaxed);
        GLOBAL_UPLOAD_BLIP.store(0, Ordering::Relaxed);
        GLOBAL_DOWNLOAD_BLIP.store(0, Ordering::Relaxed);
        GLOBAL_UPLOAD_TOTAL.store(0, Ordering::Relaxed);
        GLOBAL_DOWNLOAD_TOTAL.store(0, Ordering::Relaxed);
    }

    pub fn memory_usage(&self) -> usize {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            // Use phys_footprint instead of RSS. The OS enforces memory limits
            // (e.g. the iOS Network Extension 50 MB JetSam budget) based on
            // phys_footprint (dirty + compressed pages owned by this process).
            // RSS overstates usage by including shared read-only
            // framework/dylib mappings that don't count toward the JetSam
            // limit.
            use libc::{
                RUSAGE_INFO_V0, c_int, getpid, rusage_info_t, rusage_info_v0,
            };
            use std::mem::MaybeUninit;
            // libc (since 0.2.191) only declares proc_pid_rusage on macOS,
            // but libSystem exports it on iOS too.
            unsafe extern "C" {
                fn proc_pid_rusage(
                    pid: c_int,
                    flavor: c_int,
                    buffer: *mut rusage_info_t,
                ) -> c_int;
            }
            let mut info = MaybeUninit::<rusage_info_v0>::uninit();
            // SAFETY: proc_pid_rusage is safe to call with a valid pid and an
            // appropriately sized output buffer; we check the return value.
            let ret = unsafe {
                proc_pid_rusage(
                    getpid(),
                    RUSAGE_INFO_V0,
                    info.as_mut_ptr() as *mut rusage_info_t,
                )
            };
            if ret == 0 {
                // SAFETY: proc_pid_rusage succeeded (returned 0).
                return unsafe { info.assume_init() }.ri_phys_footprint as usize;
            }
            // fall through to memory_stats() if proc_pid_rusage failed
        }
        memory_stats().map(|x| x.physical_mem).unwrap_or(0)
    }

    /// Test helper: directly populate `user_period_stats` to simulate closed
    /// connections without going through the full `Tracker` machinery.
    #[cfg(test)]
    pub fn inject_closed_user_bytes(&self, user: &str, upload: u64, download: u64) {
        let mut stats = self.user_period_stats.lock().unwrap();
        let entry = stats.entry(user.to_string()).or_default();
        entry.upload += upload;
        entry.download += download;
    }

    /// Stop the background ticker, release its DNS reference and wait for exit.
    pub async fn stop(&self) {
        let Some(ticker) = self.ticker.get() else {
            return;
        };
        let mut ticker = ticker.lock().await;
        *ticker = match std::mem::replace(&mut *ticker, TickerState::Stopped) {
            TickerState::Running {
                cancel_on_drop,
                task,
            } => {
                drop(cancel_on_drop);
                TickerState::Stopping(task)
            }
            state => state,
        };

        *self.dns_resolver.write().await = None;
        if let TickerState::Stopping(task) = &mut *ticker {
            if let Err(e) = task.await {
                warn!("statistics ticker failed: {e}");
            }
            *ticker = TickerState::Stopped;
        }
    }

    async fn sample(manager: Weak<Self>) {
        // Active mode ticks every 1s; screen-off power-save relaxes to 15s.
        // The first sample fires immediately (same as upstream's interval
        // first tick) so `now()` reflects traffic accumulated before start.
        let mut first_tick = true;
        let mut mem_check_elapsed_secs: u64 = 0;
        loop {
            let sleep_secs: u64 = if crate::is_power_save_mode() { 15 } else { 1 };
            if first_tick {
                first_tick = false;
            } else {
                tokio::time::sleep(std::time::Duration::from_secs(sleep_secs))
                    .await;
            }
            let Some(manager) = manager.upgrade() else {
                return;
            };
            if manager.live_admission_limit.is_some() {
                manager.activity_tick.fetch_add(1, Ordering::Relaxed);
            }
            let up_delta = manager.upload_temp.swap(0, Ordering::Relaxed);
            let down_delta = manager.download_temp.swap(0, Ordering::Relaxed);
            let up_rate = up_delta / sleep_secs;
            let down_rate = down_delta / sleep_secs;
            manager.upload_blip.store(up_rate, Ordering::Relaxed);
            manager.download_blip.store(down_rate, Ordering::Relaxed);
            GLOBAL_UPLOAD_BLIP.store(up_rate, Ordering::Relaxed);
            GLOBAL_DOWNLOAD_BLIP.store(down_rate, Ordering::Relaxed);

            mem_check_elapsed_secs += sleep_secs;
            if mem_check_elapsed_secs >= 5 {
                mem_check_elapsed_secs = 0;
                manager.check_memory_pressure().await;
            }
        }
    }

    /// Check memory usage and take action if over the limit.
    ///
    /// Strategy (network stays up, just slower):
    /// - Live admission defers rejection until the hard threshold.
    /// - Soft mode: only reject new connections, keep all existing alive
    /// - Hard mode: also close existing connections when severely over limit
    ///   (default 2x) to prevent OOM.
    ///
    /// When memory drops below limit, all restrictions auto-clear.
    ///
    /// **Business-layer cache cleanup** (both modes, when over 1x limit):
    /// - Clear `closed_flows` ring buffer (frees TrackerInfo with Session
    ///   strings)
    /// - Clear DNS reverse_lookup_cache via injected resolver
    ///
    /// This releases references so jemalloc can reclaim pages (with short
    /// decay_ms configured in main.rs, pages return to OS within ~1
    /// second).
    async fn check_memory_pressure(&self) {
        let limit = self.mem_limit_bytes.load(Ordering::Relaxed);
        if limit == 0 {
            return;
        }

        let current = self.memory_usage();
        self.mem_usage_cached
            .store(current as u64, Ordering::Relaxed);
        // Fix(2026-08-04): keep u64 on 32-bit targets (`as usize` truncates
        // limits >= 4GiB to 0).
        let limit_u64 = limit;

        let rejected = self.rejected_since_sample.swap(0, Ordering::Relaxed);
        if rejected > 1 {
            warn!(
                "memory pressure: rejected {rejected} connections in the last \
                 sample interval (including first)"
            );
        }

        // --- Business-layer cache cleanup (both modes, when over 1x limit) ---
        // Free references so jemalloc can reclaim pages.  This is the primary
        // mechanism for RSS reduction: without freeing the objects, no amount
        // of allocator tuning will help.
        if (current as u64) > limit_u64 {
            if self.live_admission_limit.is_some() {
                let (tcp, udp) = {
                    let connections = self
                        .connections
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let udp = connections
                        .values()
                        .filter(|(info, _)| {
                            info.session_holder.network
                                == crate::session::Network::Udp
                        })
                        .count();
                    (connections.len() - udp, udp)
                };
                warn!(
                    "memory pressure: {current} bytes, active TCP {tcp}, UDP {udp}"
                );
            }
            // 1. Clear closed_flows ring buffer (biggest business-layer cache)
            {
                let ring =
                    std::mem::take(&mut self.closed_flows.lock().unwrap().ring);
                let freed = ring.len();
                if freed > 0 {
                    drop(ring);
                    warn!(
                        "memory pressure: cleared {} closed_flows entries ({} \
                         bytes > {} limit)",
                        freed, current, limit_u64
                    );
                }
            }

            // 2. Clear DNS caches (reverse_lookup_cache & lru_cache)
            // Fix(2026-08-04): upgrade Weak resolver ref before .await to avoid
            // holding the read lock across the async boundary, which can
            // deadlock activate().
            {
                let guard = self.dns_resolver.read().await;
                let resolver_opt = guard.as_ref().and_then(|w| w.upgrade());
                drop(guard);
                if let Some(r) = resolver_opt {
                    r.clear_cache().await;
                }
            }
            release_allocator_memory();
        }

        // --- Existing-connection closure (Hard mode only, at configurable
        // ratio) ---
        let mode =
            MemLimitMode::from_u8(self.mem_limit_mode.load(Ordering::Relaxed));
        let ratio_x100 = self.mem_hard_ratio_x100.load(Ordering::Relaxed);
        match mode {
            MemLimitMode::None | MemLimitMode::Soft => {
                // Soft mode: never close existing connections.
                // New connections are already rejected in track().
            }
            MemLimitMode::Hard if ratio_x100 == 0 => {
                // User explicitly disabled Hard mode
                // (CLASH_RS_MEM_HARD_RATIO=0). They prefer OOM
                // kill over forced connection drop.
            }
            MemLimitMode::Hard => {
                // Hard mode: close some existing connections when memory
                // exceeds the configured ratio (default 2x) of
                // the limit.
                //
                // Re-read memory AFTER cache cleanup above: clearing
                // closed_flows / DNS caches frees references, and while
                // jemalloc decay takes time, the dropped allocations themselves
                // are immediate.  Using the stale pre-cleanup value would risk
                // closing connections that are no longer necessary.
                let current = self.memory_usage();
                // Fix(2026-08-04): clamp u128 -> usize (32-bit safety).
                let threshold = hard_threshold(limit_u64, ratio_x100);
                if current as u64 <= threshold {
                    return;
                }

                // --- Phase 1: hold the lock only to collect candidates ---
                // We must NOT call close_notify.send() while holding the
                // connections lock: send() can block (if the receiver is slow
                // or dropped), which would stall the entire routing table and
                // freeze all new connections.  Read-decide-remove under the
                // lock, then drop the lock before signaling.
                let (count, to_close, mut pending_close) = {
                    let mut connections = self.connections.lock().unwrap();
                    let count = connections.len() as u64;
                    if count == 0 {
                        return;
                    }

                    // A new or recently used flow can have very few lifetime
                    // bytes. Rank idle connections first, before protocol and
                    // byte count.
                    let tick = self.activity_tick.load(Ordering::Relaxed);
                    let mut candidates: Vec<_> = connections
                        .iter()
                        .filter(|(_, (_, close))| close.is_some())
                        .map(|(id, (info, _))| (*id, info.eviction_key(tick)))
                        .collect();
                    candidates.sort_unstable_by_key(|(_, key)| *key);

                    // Close only the bottom 20% (not 50%) to keep network
                    // partially up — gives the system room to recover.
                    // .max(1) guarantees we always evict at least one
                    // connection when triggered (avoids the integer-division
                    // trap where 2 * 20 / 100 == 0).
                    let to_close = (count * HARD_CLOSE_FRACTION_NUM
                        / HARD_CLOSE_FRACTION_DEN)
                        .max(1) as usize;

                    // Take the close notifiers WITHOUT removing the connection
                    // entries from the map. When the connection tasks receive
                    // close_notify, they terminate and invoke `untrack(id)`
                    // naturally on drop, which finalizes their full byte counts
                    // in /flows and /user-stats after traffic has completely
                    // stopped.
                    let mut pending: Vec<Sender<()>> = Vec::with_capacity(to_close);
                    for (id, ..) in candidates {
                        if pending.len() >= to_close {
                            break;
                        }
                        if let Some((_, close_notify_opt)) = connections.get_mut(&id)
                            && let Some(close_notify) = close_notify_opt.take()
                        {
                            pending.push(close_notify);
                        }
                    }
                    (count, to_close, pending)
                };
                // --- Lock released ---

                // --- Phase 2: signal closure outside the lock ---
                let mut closed = 0u64;
                for close_notify in pending_close.drain(..) {
                    let _ = close_notify.send(());
                    closed += 1;
                }

                if closed > 0 {
                    warn!(
                        "memory pressure SEVERE: {} bytes > {} limit, \
                         smart-evicted {}/{} connections (target {}, idle then UDP \
                         first, hard mode)",
                        current, threshold, closed, count, to_close
                    );
                }
            }
        }
    }
}

/// Prompts the system allocator to return idle freed pages to the OS.
fn release_allocator_memory() {
    #[cfg(target_vendor = "apple")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: Passing NULL requests pressure relief across all default
        // malloc zones; goal = 0 releases as much free memory as possible.
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn ticker_resumes_interrupted_stop_and_stops_sampling() {
        use std::time::Duration;

        let mgr = Manager::new();
        let resolver: ThreadSafeDNSResolver =
            Arc::new(crate::app::dns::MockClashResolver::new());
        mgr.activate(&resolver, None, None).await;
        mgr.push_uploaded(4);
        mgr.push_downloaded(9);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(mgr.now(), (4, 9));

        let dns_resolver = mgr.dns_resolver.write().await;
        {
            let mut stop = std::pin::pin!(mgr.stop());
            assert!(futures::poll!(&mut stop).is_pending());
        }
        let ticker = mgr.ticker.get().unwrap();
        assert!(matches!(*ticker.lock().await, TickerState::Stopping(_)));
        drop(dns_resolver);

        tokio::join!(mgr.stop(), mgr.stop());
        assert!(matches!(*ticker.lock().await, TickerState::Stopped));
        assert!(mgr.dns_resolver.read().await.is_none());

        mgr.push_uploaded(2);
        mgr.push_downloaded(3);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(mgr.now(), (4, 9));
        let snapshot = mgr.snapshot();
        assert_eq!((snapshot.upload_total, snapshot.download_total), (6, 12));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_manager_wakes_idle_ticker() {
        let mgr = Manager::new();
        let weak = Arc::downgrade(&mgr);
        let task = match &*mgr.ticker.get().unwrap().lock().await {
            TickerState::Running { task, .. } => task.abort_handle(),
            _ => panic!("a new statistics manager must have a running ticker"),
        };
        tokio::task::yield_now().await;
        drop(mgr);

        assert!(weak.upgrade().is_none());
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        assert!(task.is_finished());
    }

    #[tokio::test]
    async fn activation_trims_closed_flows() {
        let mgr = Manager::new();
        let resolver: ThreadSafeDNSResolver =
            Arc::new(crate::app::dns::MockClashResolver::new());
        for id in 1..=3 {
            let uuid = uuid::Uuid::from_u128(id);
            let info = TrackerInfo {
                uuid,
                ..Default::default()
            };
            let (close, _closed) = tokio::sync::oneshot::channel();
            mgr.track(Arc::new(info), close);
            mgr.untrack(uuid);
        }
        assert_eq!(mgr.closed_flows_snapshot().len(), 3);

        mgr.activate(&resolver, Some(2), None).await;
        assert_eq!(mgr.closed_flows_snapshot().len(), 2);
    }

    #[tokio::test]
    async fn snapshot_drops_closed_flows_past_diagnostic_retention() {
        let mgr = Manager::new();
        let uuid = uuid::Uuid::from_u128(1);
        let (close, _closed) = tokio::sync::oneshot::channel();
        mgr.track(
            Arc::new(TrackerInfo {
                uuid,
                ..Default::default()
            }),
            close,
        );
        mgr.untrack(uuid);
        assert_eq!(mgr.snapshot().recent_closed.len(), 1);

        for flow in &mut mgr
            .closed_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ring
        {
            flow.closed_at -= chrono::Duration::seconds(301);
        }
        assert!(mgr.snapshot().recent_closed.is_empty());
        assert!(mgr.connection_diagnostic(uuid).is_none());
        assert_eq!(mgr.closed_flows_snapshot().len(), 1);
    }

    #[test]
    fn idle_heavy_flow_precedes_recent_small_flows() {
        let idle = TrackerInfo::default();
        idle.download_total.store(8 << 20, Ordering::Relaxed);
        let mut recent = TrackerInfo::default();
        recent.session_holder.network = crate::session::Network::Udp;
        recent.last_activity.store(9, Ordering::Relaxed);
        assert!(idle.eviction_key(10) < recent.eviction_key(10));
        assert!(!idle.eviction_key(5).0);
        assert!(recent.eviction_key(13).0);
    }

    #[test]
    fn admission_recovers_without_waiting_for_the_next_sample() {
        let limit = 32 << 20;
        let hard = hard_threshold(limit, 125);
        assert_eq!(hard, 40 << 20);
        let stale = 42_649_296;
        assert_eq!(
            rejected_sample(limit, stale, Some(hard), || 34_096_824),
            None
        );
        assert_eq!(
            rejected_sample(limit, 0, Some(hard), || stale),
            Some((stale, hard))
        );
        assert_eq!(
            rejected_sample(limit, stale, Some(hard), || 0),
            Some((stale, limit))
        );
        assert_eq!(
            rejected_sample(limit, stale, None, || 1),
            Some((stale, limit))
        );
        assert_eq!(hard_threshold(u64::MAX, 200), u64::MAX);
    }

    #[test]
    fn memory_limit_mode_round_trips() {
        for mode in [MemLimitMode::Hard, MemLimitMode::Soft, MemLimitMode::None] {
            assert_eq!(MemLimitMode::from_u8(mode as u8), mode);
        }
    }

    #[tokio::test]
    async fn test_drain_user_stats_empty() {
        let mgr = Manager::new();
        let stats = mgr.drain_user_stats();
        assert!(stats.is_empty(), "fresh manager should have no user stats");
    }

    #[tokio::test]
    async fn test_drain_user_stats_returns_closed_connection_bytes() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("user1", 1000, 2000);

        let stats = mgr.drain_user_stats();
        let u = stats.get("user1").expect("user1 not found");
        assert_eq!(u.upload, 1000);
        assert_eq!(u.download, 2000);
    }

    #[tokio::test]
    async fn test_drain_user_stats_resets_on_read() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("user1", 500, 750);

        let first = mgr.drain_user_stats();
        assert!(!first.is_empty());

        let second = mgr.drain_user_stats();
        assert!(
            second.is_empty(),
            "second drain should be empty after reset"
        );
    }

    #[tokio::test]
    async fn test_drain_user_stats_multiple_users() {
        let mgr = Manager::new();
        mgr.inject_closed_user_bytes("alice", 100, 200);
        mgr.inject_closed_user_bytes("bob", 300, 400);

        let stats = mgr.drain_user_stats();
        assert_eq!(stats.len(), 2);
        assert_eq!(stats["alice"].upload, 100);
        assert_eq!(stats["alice"].download, 200);
        assert_eq!(stats["bob"].upload, 300);
        assert_eq!(stats["bob"].download, 400);
    }

    #[tokio::test]
    async fn test_drain_user_stats_accumulates_across_connections() {
        let mgr = Manager::new();
        // Same user closes two separate connections before a drain.
        mgr.inject_closed_user_bytes("user1", 100, 200);
        mgr.inject_closed_user_bytes("user1", 50, 80);

        let stats = mgr.drain_user_stats();
        let u = stats.get("user1").expect("user1 not found");
        assert_eq!(u.upload, 150, "upload should be sum of both connections");
        assert_eq!(
            u.download, 280,
            "download should be sum of both connections"
        );
    }

    #[tokio::test]
    async fn check_memory_pressure_trims_closed_flows_and_updates_cache() {
        let mgr = Manager::new();
        // QEMU user mode reports every smaps Rss as 0.
        if mgr.memory_usage() == 0 {
            return;
        }
        let uuid = uuid::Uuid::from_u128(42);
        let info = TrackerInfo {
            uuid,
            ..Default::default()
        };
        let (close, _closed) = tokio::sync::oneshot::channel();
        mgr.track(Arc::new(info), close);
        mgr.untrack(uuid);
        assert_eq!(mgr.closed_flows_snapshot().len(), 1);

        // Any live test process exceeds 1 byte, exercising cleanup + trim.
        mgr.mem_limit_bytes.store(1, Ordering::Relaxed);
        mgr.check_memory_pressure().await;

        assert!(mgr.closed_flows_snapshot().is_empty());
        assert!(mgr.mem_usage_cached.load(Ordering::Relaxed) > 0);
    }
}
