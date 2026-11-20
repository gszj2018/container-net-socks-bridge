use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;

use crate::common::protocol::message::Offer;
use crate::sink::config::SinkConfig;
use crate::sink::daemon::Daemon;
use crate::sink::watchdog::PanicWatchdog;
use crate::sink::worker::{engine::EngineConfig, launch};
use crate::sink::{instance_lock, mapdns};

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

pub fn spawn_worker(executable: &Path, tun: OwnedFd, yaml: &str) -> io::Result<(OwnedFd, tokio::process::Child)> {
    launch::spawn(executable, tun, yaml)
}

pub fn worker_command(executable: &Path, tun: OwnedFd, yaml: &str) -> io::Result<(Command, OwnedFd)> {
    launch::command(executable, tun, yaml)
}

pub fn offer(config: &SinkConfig, interface_token: String, sequence: u64) -> io::Result<Offer> {
    mapdns::offer(config, interface_token, sequence)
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

pub(super) async fn exercise_panic_watchdog(directory: &Path, threshold: u32) {
    let mut config = SinkConfig::default();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.auto_resolv_conf_path = directory.join("resolv.conf");
    config.watchdog.task_panic_threshold = threshold;
    fs::write(&config.mapdns.auto_resolv_conf_path, "old resolver\n").unwrap();
    let _daemon = Daemon::bind(&config).unwrap();
    let watchdog = PanicWatchdog::new(config.watchdog.task_panic_threshold);
    let sessions = TaskTracker::new();

    let completed = sessions.spawn(async {});
    tokio::spawn(watchdog.clone().observe(completed))
        .await
        .expect("normal task observer failed");
    let cancelled = sessions.spawn(std::future::pending::<()>());
    cancelled.abort();
    tokio::spawn(watchdog.clone().observe(cancelled))
        .await
        .expect("cancelled task observer failed");
    for _ in 1..threshold {
        let task = sessions.spawn(async { panic!("injected session task panic") });
        tokio::spawn(watchdog.clone().observe(task))
            .await
            .expect("session panic observer failed");
    }
    let (healthy, health) = oneshot::channel();
    let task = sessions.spawn(async move {
        let _ = healthy.send(());
    });
    tokio::spawn(watchdog.clone().observe(task))
        .await
        .expect("healthy task observer failed");
    health.await.expect("healthy sibling task failed");
    fs::write(directory.join("below-threshold"), b"healthy\n").unwrap();

    let task = sessions.spawn(async { panic!("injected threshold session task panic") });
    tokio::spawn(watchdog.observe(task))
        .await
        .expect("threshold observer failed");
    panic!("panic threshold returned instead of terminating the process");
}

pub(super) async fn exercise_drain_timeout(directory: &Path, removal_fails: bool) {
    let mut config = SinkConfig::default();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.auto_resolv_conf_path = directory.join("resolv.conf");
    fs::write(&config.mapdns.auto_resolv_conf_path, "old resolver\n").unwrap();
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
