//! ClashRS TUN lifecycle and configuration reload.
//!
//! A disabled runner does nothing. A stopped runner opens and configures the
//! device before spawning forwarding. Stop signals and joins the task, then
//! cleans up routes. A finished task takes the same path before restart.
//! Forwarding owns named devices. On Unix the runner retains an external fd
//! across stops and shares the device if the next profile names the same fd.

#[cfg(any(unix, test))]
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

#[cfg(windows)]
use oxi_tun::{Opened, Policy};

use super::network_watch::{NetworkWatch, NetworkWatcher};
use crate::Error;
use oxi_tun::{HandlerFactory, TunOptions, open_device};

pub(crate) trait TunHost: HandlerFactory + Clone {
    type Registration: Send + 'static;
    fn register(&self, index: u32) -> Self::Registration;
    fn bindings(&self) -> NetworkWatch;
}

struct ForwardingTask<G> {
    cancel: CancellationToken,
    /// The device was created by this process, so closing it removes it.
    created: bool,
    /// Kept until its routes are gone.
    receiving: Option<G>,
    task: tokio::task::JoinHandle<Result<(), oxi_tun::Error>>,
}

enum TunState<G> {
    Disabled,
    Stopped,
    #[cfg(windows)]
    InstallingPolicy {
        opened: Opened<G>,
        task: tokio::task::JoinHandle<std::io::Result<Policy>>,
    },
    Forwarding(ForwardingTask<G>),
    Stopping(ForwardingTask<G>),
    CleaningUp(tokio::task::JoinHandle<bool>),
}

impl<G: Send + 'static> TunState<G> {
    async fn stop(&mut self, cfg: &TunOptions) {
        #[cfg(windows)]
        if let Some((opened, policy)) = self.finish_policy().await {
            drop(policy);
            self.discard_opened(cfg, opened);
        }
        *self = match std::mem::replace(self, Self::Stopped) {
            Self::Forwarding(task) => {
                task.cancel.cancel();
                Self::Stopping(task)
            }
            state => state,
        };
        if let Self::Stopping(ForwardingTask {
            task,
            created,
            receiving,
            ..
        }) = self
        {
            let created = *created;
            if let Err(e) = task.await {
                error!("TUN task failed: {e}");
            }
            let receiving = receiving.take();
            self.begin_cleanup(cfg, created, receiving);
        }
        if let Self::CleaningUp(cleanup) = self {
            match cleanup.await {
                Ok(true) => {}
                Ok(false) => {
                    debug!("TUN device {} still pending removal", cfg.device_id);
                }
                Err(e) => error!("TUN cleanup task failed: {e}"),
            }
            *self = Self::Stopped;
        }
    }

    #[cfg(windows)]
    async fn finish_policy(
        &mut self,
    ) -> Option<(Opened<G>, std::io::Result<Policy>)> {
        let Self::InstallingPolicy { task, .. } = self else {
            return None;
        };
        // Wait without taking the task or device out of the state. A retry or
        // stop can join the same installation if this caller is cancelled.
        let policy = task
            .await
            .map_err(std::io::Error::other)
            .and_then(|result| result);
        let Self::InstallingPolicy { opened, .. } =
            std::mem::replace(self, Self::Stopped)
        else {
            unreachable!("installing policy completed while holding the state lock");
        };
        Some((opened, policy))
    }

    #[cfg(windows)]
    fn discard_opened(&mut self, cfg: &TunOptions, opened: Opened<G>) {
        // No forwarding task has started, so there are no device I/O workers.
        drop(opened.device);
        if opened.created {
            self.begin_cleanup(cfg, opened.created, opened.receiving);
        }
    }

    fn begin_cleanup(
        &mut self,
        cfg: &TunOptions,
        created: bool,
        receiving: Option<G>,
    ) {
        #[cfg(not(windows))]
        let _ = created;
        #[cfg(windows)]
        let pending = if created {
            oxi_tun::mark_pending_removal(cfg)
        } else {
            None
        };
        // Keep the task in the state so another start or stop still waits if
        // this caller is cancelled while cleanup runs.
        let cfg = cfg.clone();
        *self = Self::CleaningUp(tokio::task::spawn_blocking(move || {
            if let Err(e) = oxi_tun::maybe_routes_clean_up(&cfg) {
                error!("failed to clean up routes: {e}");
            }
            // Opening the same name before Wintun removes it would reuse the
            // dying adapter.
            #[cfg(windows)]
            let removed = !created || oxi_tun::wait_until_removed(&cfg);
            #[cfg(not(windows))]
            let removed = true;
            #[cfg(windows)]
            if removed && let Some(pending) = pending {
                oxi_tun::clear_pending_removal(&pending);
            }
            drop(receiving);
            removed
        }));
    }
}

pub(crate) type TunRunner = Tun<super::handler::ClashHost>;

pub(crate) struct Tun<H: TunHost> {
    cfg: TunOptions,
    host: H,
    state: tokio::sync::Mutex<TunState<H::Registration>>,
    #[cfg(unix)]
    retained_fd: std::sync::OnceLock<Arc<oxi_tun::AsyncDevice>>,
}

impl<H: TunHost> Tun<H> {
    pub(super) fn with_host(cfg: TunOptions, host: H) -> Self {
        let state = if cfg.enable {
            TunState::Stopped
        } else {
            TunState::Disabled
        };
        Self {
            cfg,
            host,
            state: tokio::sync::Mutex::new(state),
            #[cfg(unix)]
            retained_fd: Default::default(),
        }
    }

    pub(crate) async fn start(&self) -> Result<(), Error> {
        self.start_after(None).await
    }

    async fn start_after(&self, _previous: Option<&Self>) -> Result<(), Error> {
        let mut state = self.state.lock().await;
        match &*state {
            TunState::Disabled => return Ok(()),
            TunState::Forwarding(task) if !task.task.is_finished() => {
                return Ok(());
            }
            TunState::Forwarding(_)
            | TunState::Stopping(_)
            | TunState::CleaningUp(_) => {
                state.stop(&self.cfg).await;
            }
            #[cfg(windows)]
            TunState::InstallingPolicy { .. } => {}
            TunState::Stopped => {}
        }
        #[cfg(windows)]
        let (opened, policy) = self.prepare_windows(&mut state).await?;
        #[cfg(not(windows))]
        let opened = open_device(
            |index| self.host.register(index),
            &self.cfg,
            #[cfg(unix)]
            &self.retained_fd,
            #[cfg(unix)]
            _previous.and_then(|previous| previous.retained_fd.get()),
        )
        .await
        .map_err(Error::from)
        .inspect_err(log_init_error)?;
        if let Some(requested) = &self.cfg.stack {
            info!(
                "tun.stack={requested}: using ClashRS native Rust stack (smoltcp)"
            );
        }
        let cancel = CancellationToken::new();
        let network = NetworkWatcher::start(self.host.bindings());
        let runner =
            oxi_tun::run(opened.device, self.host.clone(), network, cancel.clone());
        #[cfg(windows)]
        let runner = async move {
            // This task owns the dynamic WFP session. Windows removes the
            // filters when forwarding exits, including on error, or when the
            // process exits. A new forwarding task installs its own policy.
            let _policy = policy;
            runner.await
        };
        let task = tokio::spawn(runner);
        *state = TunState::Forwarding(ForwardingTask {
            cancel,
            created: opened.created,
            receiving: opened.receiving,
            task,
        });
        Ok(())
    }

    #[cfg(windows)]
    async fn prepare_windows(
        &self,
        state: &mut TunState<H::Registration>,
    ) -> Result<(Opened<H::Registration>, Option<Policy>), Error> {
        if !matches!(state, TunState::InstallingPolicy { .. }) {
            let opened = open_device(|index| self.host.register(index), &self.cfg)
                .await
                .map_err(Error::from)
                .inspect_err(log_init_error)?;
            if !self.cfg.strict_route {
                return Ok((opened, None));
            }
            let cfg = self.cfg.clone();
            let index = opened
                .index
                .as_ref()
                .copied()
                .map_err(|e| std::io::Error::new(e.kind(), e.to_string()));
            let task =
                tokio::task::spawn_blocking(move || Policy::install(index?, &cfg));
            *state = TunState::InstallingPolicy { opened, task };
        }
        let Some((opened, policy)) = state.finish_policy().await else {
            unreachable!("strict routing requires a pending policy installation");
        };
        match policy {
            Ok(policy) => Ok((opened, Some(policy))),
            Err(e) => {
                state.discard_opened(&self.cfg, opened);
                state.stop(&self.cfg).await;
                Err(e.into())
            }
        }
    }

    pub(crate) async fn stop(&self) {
        self.state.lock().await.stop(&self.cfg).await;
    }
}

/// The previous TUN normally keeps forwarding through bootstrap. Disabling TUN
/// on Windows releases Wintun before DNS bootstrap. A failed activation stops
/// the replacement before restoring the previous runner.
pub(crate) enum TunReload<'a> {
    Pending(&'a TunRunner),
    Suspended(SuspendedTun<'a>),
}

impl<'a> TunReload<'a> {
    pub(crate) async fn before_bootstrap(
        previous: &'a TunRunner,
        enable_tun: bool,
    ) -> Self {
        if cfg!(windows) && !enable_tun {
            previous.stop().await;
            Self::Suspended(SuspendedTun(previous))
        } else {
            Self::Pending(previous)
        }
    }

    pub(crate) async fn bootstrap_failed(self) {
        if let Self::Suspended(previous) = self {
            previous.restore().await;
        }
    }

    pub(crate) async fn suspend(self) -> SuspendedTun<'a> {
        match self {
            Self::Pending(previous) => {
                previous.stop().await;
                SuspendedTun(previous)
            }
            Self::Suspended(previous) => previous,
        }
    }
}

pub(crate) struct SuspendedTun<'a>(&'a TunRunner);

impl SuspendedTun<'_> {
    pub(crate) async fn start_replacement(
        &self,
        next: &TunRunner,
    ) -> Result<(), Error> {
        next.start_after(Some(self.0)).await
    }

    pub(crate) async fn activation_failed(self, next: &TunRunner) {
        next.stop().await;
        self.restore().await;
    }

    async fn restore(self) {
        if let Err(e) = self.0.start().await {
            error!("failed to restore previous TUN: {e}");
        }
    }
}

fn log_init_error(e: &Error) {
    match e {
        Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => error!(
            "tun initialization failed: permission denied. Please make sure the \
             program has the necessary permissions to create and manage TUN \
             interfaces."
        ),
        Error::Io(e) => error!("tun initialization I/O error: {}", e),
        e => error!("tun initialization error: {}", e),
    }
}

#[cfg(test)]
async fn invalid_tun_components() -> crate::RuntimeComponents {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let mut cfg = crate::Config::Str(
        "port: 7890\ntun: {enable: false, device: 'invalid://test'}".into(),
    )
    .try_parse()
    .unwrap();
    // Exercise activation after profile validation has completed.
    cfg.tun.enable = true;
    crate::create_components(cwd.path().into(), "cache.db", cfg, None)
        .await
        .unwrap()
}

#[cfg(test)]
async fn start_test_controller(
    components: Arc<crate::RuntimeComponents>,
) -> anyhow::Result<(
    std::net::SocketAddr,
    reqwest::Client,
    tokio::task::JoinHandle<crate::Result<()>>,
)> {
    use std::{net::TcpListener, sync::RwLock, time::Duration};
    use tokio::sync::{broadcast, mpsc};

    let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let api = crate::app::api::ApiRunner::new(
        crate::config::config::Controller {
            external_controller: Some(addr.to_string()),
            ..Default::default()
        },
        broadcast::channel(16).0,
        Arc::new(RwLock::new(components.clone())),
        Arc::new(crate::GlobalState {
            reload_tx: mpsc::channel(1).0,
            cwd: String::new(),
            config_path: None,
        }),
        crate::app::process::ProcessControl::new(true, None),
        String::new(),
        None,
    );
    let start = tokio::spawn(async move {
        crate::start_controller_and_activate(&api, &components).await
    });
    let client = reqwest::Client::builder().no_proxy().build()?;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(reply) =
                client.get(format!("http://{addr}/version")).send().await
            {
                return reply.error_for_status();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    Ok((addr, client, start))
}

#[cfg(test)]
#[tokio::test]
async fn controller_serves_during_tun_start_and_closes_on_failure()
-> anyhow::Result<()> {
    let components = Arc::new(invalid_tun_components().await);
    // Hold activation at the state lock without opening a real device.
    let guard = components.tun_runner.state.lock().await;
    let (addr, _client, start) = start_test_controller(components.clone()).await?;
    drop(guard);
    assert!(start.await?.is_err());
    std::net::TcpListener::bind(addr)?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn cancelling_start_releases_the_controller() -> anyhow::Result<()> {
    use std::{net::TcpListener, time::Duration};
    let components = Arc::new(invalid_tun_components().await);
    let _guard = components.tun_runner.state.lock().await;
    let (addr, _client, start) = start_test_controller(components.clone()).await?;
    start.abort();
    assert!(matches!(start.await, Err(e) if e.is_cancelled()));
    tokio::time::timeout(Duration::from_secs(2), async {
        while TcpListener::bind(addr).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn listener_patches_wait_for_activation() -> anyhow::Result<()> {
    let components = Arc::new(invalid_tun_components().await);
    let guard = components.tun_runner.state.lock().await;
    let (addr, client, start) = start_test_controller(components.clone()).await?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    for body in [
        format!(r#"{{"port":{port}}}"#),
        r#"{"bind-address":"127.0.0.1"}"#.into(),
    ] {
        let reply = client
            .patch(format!("http://{addr}/configs"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await?;
        assert_eq!(reply.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    }
    let manager = &components.inbound_manager;
    assert_eq!(manager.get_ports().await.port, Some(7890));
    assert!(manager.get_listeners().await.iter().all(|l| !l.active));
    drop(guard);
    assert!(start.await?.is_err());
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn restart_is_rejected_during_activation() -> anyhow::Result<()> {
    let components = Arc::new(invalid_tun_components().await);
    let guard = components.tun_runner.state.lock().await;
    let (addr, client, start) = start_test_controller(components.clone()).await?;
    let reply = client.post(format!("http://{addr}/restart")).send().await?;
    drop(guard);
    assert!(start.await?.is_err());
    assert_eq!(reply.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn upgrade_is_rejected_during_activation() -> anyhow::Result<()> {
    let components = Arc::new(invalid_tun_components().await);
    let guard = components.tun_runner.state.lock().await;
    let (addr, client, start) = start_test_controller(components.clone()).await?;
    // An unsupported channel prevents a real download even if the guard
    // regresses.
    let reply = client
        .post(format!("http://{addr}/upgrade?channel=invalid"))
        .send()
        .await?;
    drop(guard);
    assert!(start.await?.is_err());
    assert_eq!(reply.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn finished_tun_task_is_reopened() {
    let runner = invalid_tun_components().await.tun_runner;
    let task = tokio::spawn(async { Ok(()) });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    *runner.state.lock().await = TunState::Forwarding(ForwardingTask {
        cancel: CancellationToken::new(),
        created: false,
        receiving: None,
        task,
    });
    assert!(
        runner.start().await.is_err(),
        "must attempt to open the configured device"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}

#[cfg(test)]
#[tokio::test]
async fn interrupted_tun_stop_is_completed_before_reopening() {
    let runner = invalid_tun_components().await.tun_runner;
    let cancel = CancellationToken::new();
    let (release, wait_for_release) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async {
        wait_for_release.await.unwrap();
        Ok(())
    });
    *runner.state.lock().await = TunState::Forwarding(ForwardingTask {
        cancel: cancel.clone(),
        created: false,
        receiving: None,
        task,
    });

    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
    }
    assert!(cancel.is_cancelled());
    assert!(matches!(*runner.state.lock().await, TunState::Stopping(_)));

    let mut restart = std::pin::pin!(runner.start());
    assert!(futures::poll!(&mut restart).is_pending());
    release.send(()).unwrap();
    assert!(
        restart.await.is_err(),
        "must reopen the device after joining"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}

#[cfg(test)]
#[tokio::test]
async fn interrupted_tun_cleanup_is_completed_before_reopening() {
    let runner = invalid_tun_components().await.tun_runner;
    let (release, wait_for_release) = tokio::sync::oneshot::channel();
    *runner.state.lock().await = TunState::CleaningUp(tokio::spawn(async {
        wait_for_release.await.unwrap();
        true
    }));

    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
    }
    let mut restart = std::pin::pin!(runner.start());
    assert!(futures::poll!(&mut restart).is_pending());
    release.send(()).unwrap();
    assert!(
        restart.await.is_err(),
        "must reopen the device after cleanup"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}

#[cfg(all(target_os = "linux", test))]
#[tokio::test]
#[ignore = "requires a disposable Linux network namespace with /dev/net/tun"]
async fn external_fd_survives_runner_restart() {
    use std::os::fd::IntoRawFd;
    crate::setup_default_crypto_provider();
    let fd = oxi_tun::DeviceBuilder::new()
        .name("reloadfd0")
        .build_sync()
        .unwrap()
        .into_raw_fd();
    let present = || {
        std::fs::read_to_string("/proc/self/net/dev")
            .unwrap()
            .lines()
            .any(|line| line.trim_start().starts_with("reloadfd0:"))
    };
    assert!(present());
    let cwd = tempfile::tempdir().unwrap();
    let make_runner = async || {
        let cfg = crate::Config::Str(format!(
            "tun: {{enable: true, device: 'fd://{fd}'}}"
        ))
        .try_parse()
        .unwrap();
        crate::create_components(cwd.path().into(), "cache.db", cfg, None)
            .await
            .unwrap()
            .tun_runner
    };
    let runner = make_runner().await;
    runner.start().await.unwrap();
    runner.stop().await;
    assert!(present(), "runner dropped the external TUN before restart");
    runner.start().await.unwrap();
    let next = make_runner().await;
    let reload = TunReload::before_bootstrap(&runner, true).await;
    let previous = reload.suspend().await;
    previous.start_replacement(&next).await.unwrap();
    assert!(Arc::ptr_eq(
        runner.retained_fd.get().unwrap(),
        next.retained_fd.get().unwrap(),
    ));
    drop(runner);
    assert!(present());
    next.stop().await;
    drop(next);
    assert!(!present());
}
