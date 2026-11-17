use std::fs;
use std::io;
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
async fn failed_worker_start_releases_fds_and_session_reservation() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let config = SinkConfig::default();
        let executable = directory.path().join("worker");
        let mut supervisor = TestSupervisor::start(executable.clone(), CancellationToken::new()).unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        for (id, deadline, kind) in [
            (1, Instant::now() + Duration::from_secs(2), io::ErrorKind::NotFound),
            (2, Instant::now(), io::ErrorKind::TimedOut),
        ] {
            if id == 2 {
                fs::write(&executable, "#!/bin/sh\nkill -STOP $$\nexit 0\n").unwrap();
                fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let (tun, writer) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
            let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
            let mut lease = supervisor
                .start_worker(id, slot, tun, worker_yaml(&config), deadline)
                .unwrap();
            assert_eq!(lease.started().await.unwrap().unwrap_err().kind(), kind);
            if id == 2 {
                // Keep the stop lease alive: startup failure must reap without a session stop or drain.
                assert_eq!(lease.exited().await.unwrap().signal(), Some(libc::SIGKILL));
            }
            drop(slots.clone().acquire_owned().await.unwrap());
            assert_eq!(rustix::io::write(&writer, b"released"), Err(rustix::io::Errno::PIPE));
        }
        supervisor.begin_shutdown();
        supervisor.finish().await.unwrap();
    })
    .await
    .unwrap();
}
