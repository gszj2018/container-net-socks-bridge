use std::fs;
use std::path::Path;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;

use crate::sink::config::SinkConfig;
use crate::sink::daemon::Daemon;
use crate::sink::watchdog::PanicWatchdog;

fn sandbox_config(directory: &Path) -> SinkConfig {
    let mut config: SinkConfig = toml::from_str(include_str!("../../configs/sink.toml")).unwrap();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    let resolver = directory.join("resolv.conf");
    fs::write(&resolver, "old resolver\n").unwrap();
    config.mapdns.auto_resolv_conf_path = Some(resolver);
    config
}

pub(super) async fn exercise_panic_watchdog(directory: &Path, threshold: u32) {
    let mut config = sandbox_config(directory);
    config.watchdog.task_panic_threshold = threshold;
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
    let config = sandbox_config(directory);
    let mut daemon = Daemon::bind(&config).unwrap();
    if removal_fails {
        fs::remove_file(&config.control.socket_path).unwrap();
        fs::create_dir(&config.control.socket_path).unwrap();
    }
    let sessions = TaskTracker::new();
    let _pending_session = sessions.token();
    daemon
        .drain(Instant::now() + Duration::from_millis(10), &sessions)
        .await;
    panic!("drain timeout returned instead of terminating the process");
}
