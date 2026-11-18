use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::sync::Arc;
use std::time::Duration;

use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::test_kit::TestSupervisor;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use support::worker::worker_yaml;

pub mod support;

#[tokio::test]
async fn cancelled_worker_start_releases_tun_and_session_reservation() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("worker");
        fs::write(&executable, "#!/bin/sh\nkill -STOP $$\nexit 0\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let config = SinkConfig::default();
        for cancel_parent in [false, true] {
            let mut supervisor = TestSupervisor::start(executable.clone(), CancellationToken::new()).unwrap();
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let (tun, writer) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
            let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
            let mut lease = supervisor
                .start_worker(slot, tun, worker_yaml(&config), Instant::now() + Duration::from_secs(2))
                .unwrap();
            if cancel_parent {
                // This child does not read stdin; startup does not wait for a reader.
                assert!(lease.started().await.unwrap().unwrap() > 0);
                supervisor.begin_shutdown();
                assert_eq!(lease.exited().await.unwrap().signal(), Some(libc::SIGKILL));
            } else {
                drop(lease);
            }
            drop(slots.clone().acquire_owned().await.unwrap());
            assert_eq!(rustix::io::write(&writer, b"released"), Err(rustix::io::Errno::PIPE));
            supervisor.begin_shutdown();
            supervisor.finish().await.unwrap();
        }
    })
    .await
    .unwrap();
}
