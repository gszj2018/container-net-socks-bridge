use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::test_kit::TestSupervisor;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use support::worker::worker_yaml;

pub mod support;

#[tokio::test]
async fn startup_result_remains_available_after_worker_exit() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("worker");
        fs::write(&executable, "#!/bin/sh\nwhile IFS= read -r line; do :; done\nexit 7\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let config = SinkConfig::default();
        let mut supervisor = TestSupervisor::start(executable, CancellationToken::new()).unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
        let (tun, writer) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
        let mut lease = supervisor
            .start_worker(
                1,
                slot,
                tun,
                worker_yaml(&config),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        // Observe exit first: it must not overwrite the independent startup result.
        assert_eq!(lease.exited().await.unwrap().code(), Some(7));
        assert!(lease.started().await.unwrap().unwrap() > 0);
        drop(slots.clone().acquire_owned().await.unwrap());
        assert_eq!(rustix::io::write(&writer, b"released"), Err(rustix::io::Errno::PIPE));
        supervisor.begin_shutdown();
        supervisor.finish().await.unwrap();
    })
    .await
    .unwrap();
}
