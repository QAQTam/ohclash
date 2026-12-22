use super::*;
use crate::{TcpAction, TcpStream, TunHandler, UdpSocket};
use anyhow::Context;
use std::{
    future::{Ready, pending},
    time::Duration,
};
use tokio::{sync::mpsc, time::timeout};

#[derive(Clone)]
struct Host;

impl TunHost for Host {
    type Network = Self;
    type Registration = ();

    fn register(&self, _: u32) {}

    fn network_changes(&self) -> Self {
        self.clone()
    }
}

impl NetworkChanges for Host {
    async fn rebound(&mut self) {
        pending().await
    }
}

impl HandlerFactory for Host {
    type Handler = Self;

    async fn handler(&self) -> Self {
        self.clone()
    }
}

impl TunHandler for Host {
    fn on_tcp(
        self,
        _: TcpStream,
    ) -> TcpAction<
        impl Future<Output = ()> + Send + 'static,
        impl Future<Output = ()> + Send + 'static,
    > {
        TcpAction::<Ready<()>, Ready<()>>::Drop
    }

    async fn run_udp(self, _: UdpSocket) {
        pending().await
    }
}

fn runner() -> Tun<Host> {
    Tun::new(
        TunOptions {
            enable: true,
            device_id: "invalid://test".into(),
            #[cfg(windows)]
            strict_route: true,
            ..Default::default()
        },
        Host,
    )
}

const LIMIT: Duration = Duration::from_secs(5);
type Events = mpsc::UnboundedSender<&'static str>;

struct Release(Events, &'static str);

impl Drop for Release {
    fn drop(&mut self) {
        let _ = self.0.send(self.1);
    }
}

struct Probe {
    events: Events,
    created: bool,
    installing: Option<oneshot::Receiver<()>>,
    exit: Option<oneshot::Receiver<()>>,
    cleanup: Option<oneshot::Receiver<()>>,
    #[cfg(windows)]
    fail_install: bool,
}

struct Log(mpsc::UnboundedReceiver<&'static str>);

impl Log {
    async fn check(&mut self, sequence: &[&str]) -> anyhow::Result<()> {
        for event in sequence {
            assert_eq!(timeout(LIMIT, self.0.recv()).await?, Some(*event));
        }
        Ok(())
    }

    async fn active(&mut self) -> anyhow::Result<()> {
        self.check(&["register", "install", "forward"]).await
    }

    async fn released(&mut self, created: bool) -> anyhow::Result<()> {
        #[cfg(windows)]
        self.check(&["policy", "close"]).await?;
        self.check(&["device"]).await?;
        if created {
            self.check(&["routes"]).await?;
            #[cfg(windows)]
            self.check(&["wait"]).await?;
        }
        self.done().await
    }

    async fn done(&mut self) -> anyhow::Result<()> {
        self.check(&["unregister"]).await?;
        assert_eq!(timeout(LIMIT, self.0.recv()).await?, None);
        Ok(())
    }
}

fn probe() -> (Probe, Log) {
    let (events, log) = mpsc::unbounded_channel();
    (
        Probe {
            events,
            created: true,
            installing: None,
            exit: None,
            cleanup: None,
            #[cfg(windows)]
            fail_install: false,
        },
        Log(log),
    )
}

impl Probe {
    fn installing(&mut self) -> io::Result<()> {
        let _ = self.events.send("install");
        if let Some(wait) = self.installing.take() {
            wait.blocking_recv().map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl Driver for Probe {
    type Device = Release;
    #[cfg(windows)]
    type Policy = Release;
    type Registration = Release;

    fn open(&mut self, _: &TunOptions) -> Result<Opened<Release, Release>, Error> {
        let _ = self.events.send("register");
        let opened = Opened {
            device: Release(self.events.clone(), "device"),
            created: self.created,
            receiving: Some(Release(self.events.clone(), "unregister")),
            #[cfg(windows)]
            index: Ok(17),
        };
        #[cfg(not(windows))]
        self.installing()?;
        Ok(opened)
    }

    #[cfg(windows)]
    fn install(&mut self, _: &TunOptions, index: u32) -> io::Result<Release> {
        assert_eq!(index, 17);
        self.installing()?;
        if self.fail_install {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "policy denied",
            ));
        }
        Ok(Release(self.events.clone(), "policy"))
    }

    fn forward(
        &mut self,
        _: &Release,
        cancel: CancellationToken,
    ) -> impl Future<Output = Result<(), Error>> + Send + 'static {
        let events = self.events.clone();
        let exit = self.exit.take();
        async move {
            let _ = events.send("forward");
            if let Some(exit) = exit {
                exit.await.map_err(io::Error::other)?;
                return Err(Error::Operation("forwarding failed".into()));
            }
            cancel.cancelled().await;
            Ok(())
        }
    }

    #[cfg(windows)]
    fn close(&mut self, _: &Release) -> io::Result<()> {
        let _ = self.events.send("close");
        Err(io::Error::other("close failed"))
    }

    fn clean_routes(&mut self, _: &TunOptions) -> io::Result<()> {
        let _ = self.events.send("routes");
        if let Some(wait) = self.cleanup.take() {
            wait.blocking_recv().map_err(io::Error::other)?;
        }
        Err(io::Error::other("cleanup failed"))
    }

    #[cfg(windows)]
    fn wait_until_removed(&mut self, _: &TunOptions) -> bool {
        let _ = self.events.send("wait");
        true
    }
}

#[tokio::test]
async fn disabled_tun_never_opens_a_device() -> anyhow::Result<()> {
    let mut runner = runner();
    runner.cfg.enable = false;
    runner.start().await?;
    runner.stop().await;
    assert!(runner.state.lock().await.is_none());
    runner.start().await?;
    Ok(())
}

async fn assert_reopens(
    runner: &Tun<Host>,
    release: Option<oneshot::Sender<()>>,
) -> anyhow::Result<()> {
    if release.is_some() {
        let task_id = async || -> anyhow::Result<_> {
            let state = runner.state.lock().await;
            Ok(state.as_ref().context("missing owner")?.task.id())
        };
        let previous = task_id().await?;
        assert!(futures::poll!(std::pin::pin!(runner.start())).is_pending());
        assert_eq!(task_id().await?, previous);
    }
    let mut restart = std::pin::pin!(runner.start());
    if let Some(release) = release {
        assert!(futures::poll!(&mut restart).is_pending());
        assert!(release.send(()).is_ok());
    }
    assert!(matches!(
        timeout(LIMIT, restart).await?,
        Err(Error::InvalidConfig(msg)) if msg == "invalid device id: invalid://test"
    ));
    assert!(runner.state.lock().await.is_none());
    Ok(())
}

#[tokio::test]
async fn finished_tun_task_is_reopened() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.exit = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    assert!(release.send(()).is_ok());
    log.released(true).await?;
    assert_reopens(&runner, None).await
}

#[tokio::test]
async fn interrupted_tun_stop_is_completed_before_reopening() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.exit = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    runner.start().await?;
    let cancel = runner
        .state
        .lock()
        .await
        .as_ref()
        .context("missing task")?
        .cancel
        .clone();
    assert!(!cancel.is_cancelled());
    assert!(futures::poll!(std::pin::pin!(runner.stop())).is_pending());
    assert!(cancel.is_cancelled());
    assert!(log.0.is_empty());
    assert_reopens(&runner, Some(release)).await?;
    log.released(true).await
}

#[tokio::test]
async fn interrupted_tun_cleanup_is_completed_before_reopening() -> anyhow::Result<()>
{
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.cleanup = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
        #[cfg(windows)]
        log.check(&["policy", "close"]).await?;
        log.check(&["device", "routes"]).await?;
        assert!(log.0.is_empty());
    }
    assert_reopens(&runner, Some(release)).await?;
    #[cfg(windows)]
    log.check(&["wait"]).await?;
    log.done().await
}

#[tokio::test]
async fn interrupted_tun_install_is_reaped_before_reopening() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.installing = Some(wait);
    {
        let mut start = std::pin::pin!(runner.start_driver(driver));
        assert!(futures::poll!(&mut start).is_pending());
        log.check(&["register", "install"]).await?;
        assert!(futures::poll!(&mut start).is_pending());
    }
    assert!(log.0.is_empty());
    assert_reopens(&runner, Some(release)).await?;
    #[cfg(windows)]
    log.check(&["policy"]).await?;
    log.check(&["device", "routes"]).await?;
    #[cfg(windows)]
    log.check(&["wait"]).await?;
    log.done().await
}

#[tokio::test]
async fn cancelling_before_owner_runs_skips_open() -> anyhow::Result<()> {
    let runner = runner();
    let (driver, mut log) = probe();
    assert!(
        futures::poll!(std::pin::pin!(runner.start_driver(driver))).is_pending()
    );
    assert!(timeout(LIMIT, log.0.recv()).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn cancelling_start_after_ready_still_stops_the_owner() -> anyhow::Result<()> {
    let runner = runner();
    let (driver, mut log) = probe();
    {
        let mut start = std::pin::pin!(runner.start_driver(driver));
        assert!(futures::poll!(&mut start).is_pending());
        // Readiness has been sent but the caller has not consumed it yet.
        log.active().await?;
    }
    log.released(true).await
}

#[tokio::test]
async fn forwarding_error_cleans_up_without_another_call() -> anyhow::Result<()> {
    let runner = runner();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.exit = Some(wait);
    runner.start_driver(driver).await?;
    log.active().await?;
    assert!(release.send(()).is_ok());
    log.released(true).await?;
    let mut state = runner.state.lock().await;
    let owner = state.as_mut().context("missing task")?;
    assert!(owner.cancel.is_cancelled());
    assert!(matches!(timeout(LIMIT, &mut owner.task).await??,
        Err(Error::Operation(msg)) if msg == "forwarding failed"));
    Ok(())
}

#[tokio::test]
async fn dropping_instance_signals_stop_and_only_cleans_owned_routes()
-> anyhow::Result<()> {
    for created in [true, false] {
        let runner = runner();
        let (mut driver, mut log) = probe();
        driver.created = created;
        runner.start_driver(driver).await?;
        log.active().await?;
        drop(runner);
        log.released(created).await?;
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn install_failure_reports_original_error_after_rollback() -> anyhow::Result<()>
{
    let runner = runner();
    let (mut driver, mut log) = probe();
    driver.fail_install = true;
    let (release, wait) = oneshot::channel();
    driver.cleanup = Some(wait);
    let mut start = std::pin::pin!(runner.start_driver(driver));
    assert!(futures::poll!(&mut start).is_pending());
    log.check(&["register", "install", "device", "routes"])
        .await?;
    assert!(futures::poll!(&mut start).is_pending());
    assert!(release.send(()).is_ok());
    assert!(matches!(timeout(LIMIT, start).await?,
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied && e.to_string() == "policy denied"));
    log.check(&["wait"]).await?;
    log.done().await
}

#[cfg(windows)]
#[tokio::test]
async fn autonomous_cleanup_guards_the_name_and_preserves_a_newer_marker()
-> anyhow::Result<()> {
    let mut runner = runner();
    runner.cfg.device_id = "dev://lifecycle-test".into();
    let (mut driver, mut log) = probe();
    let (release, wait) = oneshot::channel();
    driver.cleanup = Some(wait);
    let (fail, exit) = oneshot::channel();
    driver.exit = Some(exit);
    runner.start_driver(driver).await?;
    log.active().await?;
    assert!(fail.send(()).is_ok());
    log.check(&["policy", "close", "device", "routes"]).await?;
    // Even a spontaneous exit must stop a concurrent start from reporting
    // success before the old cleanup task has been joined.
    let (next, mut next_log) = probe();
    assert!(futures::poll!(std::pin::pin!(runner.start_driver(next))).is_pending());
    assert!(timeout(LIMIT, next_log.0.recv()).await?.is_none());
    let name = "LIFECYCLE-TEST";
    assert!(matches!(
        device::wait_for_pending_removal(name, |_| false),
        Err(e) if e.kind() == io::ErrorKind::TimedOut
    ));
    let newer =
        device::mark_pending_removal(&runner.cfg).context("missing marker")?;
    assert!(release.send(()).is_ok());
    log.check(&["wait"]).await?;
    log.done().await?;
    assert_eq!(Arc::strong_count(&newer), 2);
    device::wait_for_pending_removal(name, |_| true)?;
    assert_eq!(Arc::strong_count(&newer), 1);
    Ok(())
}
