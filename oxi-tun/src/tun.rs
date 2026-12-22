//! One task owns the device from open through the last cleanup step.

use std::{io, sync::Arc};

use futures::FutureExt;
use tokio::{
    sync::{Mutex, oneshot},
    task::{JoinHandle, spawn_blocking},
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

#[cfg(unix)]
use crate::device::ExternalDevice;
use crate::{
    Error, HandlerFactory, NetworkChanges, TunOptions,
    device::{self, Opened},
    forward::run,
};

/// Registration stays active through route cleanup. Each forwarding task
/// subscribes to network changes once, across all stack generations.
pub trait TunHost: HandlerFactory + Clone {
    type Registration: Send + 'static;
    type Network: NetworkChanges;

    fn register(&self, index: u32) -> Self::Registration;
    fn network_changes(&self) -> Self::Network;
}

struct LifecycleTask {
    cancel: CancellationToken,
    task: JoinHandle<Result<(), Error>>,
}

impl Drop for LifecycleTask {
    fn drop(&mut self) {
        // Dropping the handle detaches the owner so it can finish rollback.
        self.cancel.cancel();
    }
}

/// One TUN instance. Call `stop` to wait for resource release.
pub struct Tun<H: TunHost> {
    cfg: TunOptions,
    host: H,
    state: Mutex<Option<LifecycleTask>>,
    #[cfg(unix)]
    retained_fd: Arc<std::sync::OnceLock<ExternalDevice>>,
}

impl<H: TunHost> Tun<H> {
    pub fn new(cfg: TunOptions, host: H) -> Self {
        Self {
            cfg,
            host,
            state: Mutex::new(None),
            #[cfg(unix)]
            retained_fd: Default::default(),
        }
    }

    pub async fn start(&self) -> Result<(), Error> {
        self.start_inner(
            #[cfg(unix)]
            None,
        )
        .await
    }

    /// A stopped instance keeps its external descriptor for restarts and
    /// handoff.
    #[cfg(unix)]
    pub fn external_device(&self) -> Option<&ExternalDevice> {
        self.retained_fd.get()
    }

    /// Reuse a suspended instance's device only if its fd matches the
    /// configuration.
    #[cfg(unix)]
    pub async fn start_with_device(
        &self,
        device: &ExternalDevice,
    ) -> Result<(), Error> {
        self.start_inner(Some(device)).await
    }

    async fn start_inner(
        &self,
        #[cfg(unix)] previous_fd: Option<&ExternalDevice>,
    ) -> Result<(), Error> {
        self.start_driver(System {
            host: self.host.clone(),
            #[cfg(unix)]
            retained_fd: self.retained_fd.clone(),
            #[cfg(unix)]
            previous_fd: previous_fd.cloned(),
        })
        .await
    }

    async fn start_driver(&self, driver: impl Driver) -> Result<(), Error> {
        if !self.cfg.enable {
            return Ok(());
        }
        let mut state = self.state.lock().await;
        if let Some(owner) = state.as_mut() {
            if !owner.cancel.is_cancelled() && !owner.task.is_finished() {
                return Ok(());
            }
            // A cancelled waiter leaves this exact handle for the next caller.
            if let Err(e) = (&mut owner.task).await {
                error!("TUN task failed: {e}");
            }
        }

        let (ready, started) = oneshot::channel();
        let cancel = CancellationToken::new();
        let rollback = cancel.clone().drop_guard();
        let owner = state.insert(LifecycleTask {
            task: tokio::spawn(lifecycle(
                driver,
                self.cfg.clone(),
                cancel.clone(),
                ready,
            )),
            cancel,
        });
        if started.await.is_err() {
            // Initialization failed. The task returns the original error after
            // rollback, even if one of the cleanup steps also failed.
            let result = (&mut owner.task).await;
            *state = None;
            return result.map_err(io::Error::other)?;
        }
        rollback.disarm();
        Ok(())
    }

    pub async fn stop(&self) {
        let mut state = self.state.lock().await;
        if let Some(owner) = state.as_mut() {
            owner.cancel.cancel();
            if let Err(e) = (&mut owner.task).await {
                error!("TUN task failed: {e}");
            }
            *state = None;
        }
    }
}

// The system driver and in-memory tests share the same ownership and ordering.
trait Driver: Send + 'static {
    type Device: Send + Sync + 'static;
    type Registration: Send + 'static;

    fn open(
        &mut self,
        cfg: &TunOptions,
    ) -> Result<Opened<Self::Registration, Self::Device>, Error>;
    fn forward(
        &mut self,
        device: &Self::Device,
        cancel: CancellationToken,
    ) -> impl Future<Output = Result<(), Error>> + Send + 'static;
    fn clean_routes(&mut self, cfg: &TunOptions) -> io::Result<()>;

    #[cfg(windows)]
    type Policy: Send + 'static;
    #[cfg(windows)]
    fn install(&mut self, cfg: &TunOptions, index: u32) -> io::Result<Self::Policy>;
    #[cfg(windows)]
    fn close(&mut self, device: &Self::Device) -> io::Result<()>;
    #[cfg(windows)]
    fn wait_until_removed(&mut self, cfg: &TunOptions) -> bool;
}

struct System<H> {
    host: H,
    #[cfg(unix)]
    retained_fd: Arc<std::sync::OnceLock<ExternalDevice>>,
    #[cfg(unix)]
    previous_fd: Option<ExternalDevice>,
}

impl<H: TunHost> Driver for System<H> {
    type Device = Arc<tun_rs::AsyncDevice>;
    #[cfg(windows)]
    type Policy = crate::strict_route::Policy;
    type Registration = H::Registration;

    fn open(&mut self, cfg: &TunOptions) -> Result<Opened<H::Registration>, Error> {
        device::open_device(
            |index| self.host.register(index),
            cfg,
            #[cfg(unix)]
            &self.retained_fd,
            #[cfg(unix)]
            self.previous_fd.take().as_ref(),
        )
    }

    fn forward(
        &mut self,
        device: &Self::Device,
        cancel: CancellationToken,
    ) -> impl Future<Output = Result<(), Error>> + Send + 'static {
        run(
            device.clone(),
            self.host.clone(),
            self.host.network_changes(),
            cancel,
        )
    }

    fn clean_routes(&mut self, cfg: &TunOptions) -> io::Result<()> {
        crate::routes::maybe_routes_clean_up(cfg)
    }

    #[cfg(windows)]
    fn install(&mut self, cfg: &TunOptions, index: u32) -> io::Result<Self::Policy> {
        Self::Policy::install(index, cfg)
    }

    #[cfg(windows)]
    fn close(&mut self, device: &Self::Device) -> io::Result<()> {
        tokio::runtime::Handle::current().block_on(device::close_device(device))
    }

    #[cfg(windows)]
    fn wait_until_removed(&mut self, cfg: &TunOptions) -> bool {
        device::wait_until_removed(cfg)
    }
}

async fn lifecycle<D: Driver>(
    mut driver: D,
    cfg: TunOptions,
    cancel: CancellationToken,
    ready: oneshot::Sender<()>,
) -> Result<(), Error> {
    // Never race a blocking operation against cancellation. An installed
    // policy and its device must be recovered together, even after
    // cancellation.
    let stopping = cancel.clone();
    let (mut driver, cfg, opened, policy) = spawn_blocking(move || {
        if stopping.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted).into());
        }
        let opened = driver.open(&cfg).inspect_err(log_init_error)?;
        #[cfg(windows)]
        let policy = if cfg.strict_route && !stopping.is_cancelled() {
            opened
                .index
                .as_ref()
                .map_err(|e| io::Error::new(e.kind(), e.to_string()))
                .and_then(|&index| driver.install(&cfg, index))
                .map(Some)
        } else {
            Ok(None)
        };
        #[cfg(not(windows))]
        let policy = Ok::<_, io::Error>(None::<()>);
        Ok::<_, Error>((driver, cfg, opened, policy))
    })
    .await
    .map_err(io::Error::other)??;

    let mut forwarding = false;
    let (policy, result) = match policy {
        Err(e) => (None, Err(e.into())),
        Ok(policy) => {
            let result = std::panic::AssertUnwindSafe(async {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                if let Some(requested) = &cfg.stack {
                    info!(
                        "tun.stack={requested}: using native Rust stack (smoltcp)"
                    );
                }
                let runner = driver.forward(&opened.device, cancel.clone());
                if ready.send(()).is_err() {
                    return Ok(());
                }
                forwarding = true;
                runner.await
            })
            .catch_unwind()
            .await;
            let result = match result {
                Ok(result) => result,
                Err(_) => Err(Error::Operation("TUN forwarding panicked".into())),
            };
            (policy, result)
        }
    };
    // Publish exit before any await: start must join us throughout cleanup.
    cancel.cancel();
    #[cfg(windows)]
    let pending = if opened.created {
        device::mark_pending_removal(&cfg)
    } else {
        None
    };
    if forwarding {
        match &result {
            Ok(()) => info!("tun runner exited"),
            Err(e) => error!("tun runner error: {e}"),
        }
    }
    let cleanup = spawn_blocking(move || {
        #[cfg(windows)]
        {
            drop(policy);
            if forwarding && let Err(e) = driver.close(&opened.device) {
                error!("failed to close TUN device: {e}");
            }
        }
        #[cfg(not(windows))]
        let _ = policy;
        drop(opened.device);
        // Neither a reused adapter nor an external fd installed routes.
        if opened.created {
            if let Err(e) = driver.clean_routes(&cfg) {
                error!("failed to clean up routes: {e}");
            }
            #[cfg(windows)]
            if driver.wait_until_removed(&cfg)
                && let Some(pending) = pending
            {
                device::clear_pending_removal(&pending);
            }
        }
        // After Tun is dropped the driver may own the last retained fd.
        drop(driver);
        drop(opened.receiving);
    })
    .await;
    if let Err(e) = cleanup {
        error!("TUN cleanup task failed: {e}");
    }
    result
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
mod tests;
