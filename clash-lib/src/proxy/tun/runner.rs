//! ClashRS TUN activation and configuration reload.

#[cfg(test)]
use std::sync::Arc;

use oxi_tun::{Tun, TunOptions};
use tracing::error;

use super::handler::ClashHost;
use crate::Error;

pub(crate) struct TunRunner {
    inner: Tun<ClashHost>,
    #[cfg(test)]
    activation: tokio::sync::Mutex<()>,
}

impl TunRunner {
    pub(super) fn with_host(cfg: TunOptions, host: ClashHost) -> Self {
        Self {
            #[cfg(test)]
            activation: tokio::sync::Mutex::new(()),
            inner: Tun::new(cfg, host),
        }
    }

    pub(crate) async fn start(&self) -> Result<(), Error> {
        #[cfg(test)]
        let _activation = self.activation.lock().await;
        self.inner.start().await.map_err(Error::from)
    }

    pub(crate) async fn stop(&self) {
        self.inner.stop().await;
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
        #[cfg(unix)]
        if let Some(device) = self.0.inner.external_device() {
            return next
                .inner
                .start_with_device(device)
                .await
                .map_err(Error::from);
        }
        next.start().await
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

#[cfg(test)]
async fn invalid_tun_components() -> anyhow::Result<crate::RuntimeComponents> {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir()?;
    let mut cfg = crate::Config::Str(
        "port: 7890\ntun: {enable: false, device: 'invalid://test'}".into(),
    )
    .try_parse()?;
    // Exercise activation after profile validation has completed.
    cfg.tun.enable = true;
    Ok(crate::create_components(cwd.path().into(), "cache.db", cfg, None).await?)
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
    let components = Arc::new(invalid_tun_components().await?);
    // Hold activation at the runner without opening a real device.
    let guard = components.tun_runner.activation.lock().await;
    let (addr, _client, start) = start_test_controller(components.clone()).await?;
    drop(guard);
    assert!(matches!(
        start.await?,
        Err(Error::InvalidConfig(msg)) if msg == "invalid device id: invalid://test"
    ));
    std::net::TcpListener::bind(addr)?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn cancelling_start_releases_the_controller() -> anyhow::Result<()> {
    use std::{net::TcpListener, time::Duration};
    let components = Arc::new(invalid_tun_components().await?);
    let _guard = components.tun_runner.activation.lock().await;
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
    let components = Arc::new(invalid_tun_components().await?);
    let guard = components.tun_runner.activation.lock().await;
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
    let components = Arc::new(invalid_tun_components().await?);
    let guard = components.tun_runner.activation.lock().await;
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
    let components = Arc::new(invalid_tun_components().await?);
    let guard = components.tun_runner.activation.lock().await;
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

#[cfg(all(target_os = "linux", test))]
#[tokio::test]
#[ignore = "requires a disposable Linux network namespace with /dev/net/tun"]
async fn external_fd_survives_runner_restart() -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::fd::IntoRawFd;
    crate::setup_default_crypto_provider();
    let fd = oxi_tun::DeviceBuilder::new()
        .name("reloadfd0")
        .build_sync()?
        .into_raw_fd();
    let present = || -> std::io::Result<bool> {
        Ok(std::fs::read_to_string("/proc/self/net/dev")?
            .lines()
            .any(|line| line.trim_start().starts_with("reloadfd0:")))
    };
    assert!(present()?);
    let cwd = tempfile::tempdir()?;
    let make_runner = async || -> anyhow::Result<TunRunner> {
        let cfg = crate::Config::Str(format!(
            "tun: {{enable: true, device: 'fd://{fd}'}}"
        ))
        .try_parse()?;
        Ok(
            crate::create_components(cwd.path().into(), "cache.db", cfg, None)
                .await?
                .tun_runner,
        )
    };
    let runner = make_runner().await?;
    runner.start().await?;
    runner.stop().await;
    assert!(present()?, "runner dropped the external TUN before restart");
    runner.start().await?;
    let next = make_runner().await?;
    let reload = TunReload::before_bootstrap(&runner, true).await;
    let previous = reload.suspend().await;
    previous.start_replacement(&next).await?;
    let device = runner
        .inner
        .external_device()
        .context("missing retained fd")?;
    assert!(next.inner.external_device() == Some(device));
    drop(runner);
    assert!(present()?);
    next.stop().await;
    drop(next);
    assert!(!present()?);
    Ok(())
}
