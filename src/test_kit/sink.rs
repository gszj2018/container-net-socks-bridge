use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::common::protocol::message::{Offer, SessionKey};
use crate::sink::config::SinkConfig;
use crate::sink::daemon::Daemon;
use crate::sink::worker::engine::EngineConfig;
use crate::sink::{instance_lock, mapdns, supervisor};

pub struct TestInstanceLock(instance_lock::InstanceLock);

impl TestInstanceLock {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        instance_lock::InstanceLock::acquire(path).map(Self)
    }
}

impl AsFd for TestInstanceLock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0._file.as_fd()
    }
}

pub struct TestSupervisor(supervisor::Supervisor);

impl TestSupervisor {
    pub fn start(executable: PathBuf, shutdown: CancellationToken) -> io::Result<Self> {
        supervisor::Supervisor::start(executable, shutdown).map(Self)
    }

    pub fn start_worker(
        &self,
        id: u64,
        slot: Arc<OwnedSemaphorePermit>,
        tun: OwnedFd,
        config: String,
        deadline: Instant,
    ) -> io::Result<TestLease> {
        self.0.client.start(id, slot, tun, config, deadline).map(TestLease)
    }

    pub fn begin_shutdown(&self) {
        self.0.begin_shutdown();
    }

    pub async fn finish(&mut self) -> io::Result<()> {
        self.0.finish().await
    }
}

pub struct TestLease(supervisor::Lease);

impl TestLease {
    pub fn started(&mut self) -> &mut oneshot::Receiver<io::Result<u32>> {
        &mut self.0.started
    }

    pub fn exited(&mut self) -> &mut oneshot::Receiver<ExitStatus> {
        &mut self.0.exited
    }

    /// Consume the lease to request cancellation and keep the exit notification available.
    pub fn stop(self) -> oneshot::Receiver<ExitStatus> {
        self.0.exited
    }
}

pub fn worker_command(executable: &Path, tun: OwnedFd) -> io::Result<Command> {
    supervisor::command(executable, tun)
}

pub fn offer(config: &SinkConfig, session: SessionKey, sequence: u64) -> io::Result<Offer> {
    mapdns::offer(config, session, sequence)
}

pub fn engine_yaml(config: &SinkConfig, offer: &Offer, mtu: u32) -> io::Result<String> {
    EngineConfig::new(config, offer, mtu).yaml()
}

/// Uses the real daemon drain path, including process exit on deadline expiry.
pub async fn drain_daemon(
    daemon: &mut Daemon,
    deadline: Instant,
    cleanup: impl std::future::Future<Output = io::Result<()>>,
) -> io::Result<()> {
    daemon.drain(deadline, cleanup).await
}

pub(super) async fn exercise_drain_timeout(directory: &Path, removal_fails: bool) {
    let mut config = SinkConfig::default();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.resolv_conf_path = directory.join("resolv.conf");
    fs::write(&config.mapdns.resolv_conf_path, "old resolver\n").unwrap();
    let mut daemon = Daemon::bind(&config).unwrap();
    if removal_fails {
        fs::remove_file(&config.control.socket_path).unwrap();
        fs::create_dir(&config.control.socket_path).unwrap();
    }
    drain_daemon(
        &mut daemon,
        Instant::now() + Duration::from_millis(10),
        std::future::pending::<io::Result<()>>(),
    )
    .await
    .unwrap();
    panic!("drain timeout returned instead of terminating the process");
}
