use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::test_kit::TestSupervisor;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use support::worker::worker_yaml;

pub mod support;

#[tokio::test]
async fn stopping_one_worker_keeps_another_worker_and_its_reservation_alive() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("worker");
        fs::write(
            &executable,
            "#!/bin/bash\nwhile IFS= read -r line; do :; done\neval \"read held <&$CNET_SBR_WORKER_TUN_FD\"\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let config = SinkConfig::default();
        let mut supervisor = TestSupervisor::start(executable, CancellationToken::new()).unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let mut leases = Vec::new();
        let mut writers = Vec::new();
        for id in 1..=2 {
            let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
            let (tun, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            let mut lease = supervisor
                .start_worker(
                    id,
                    slot,
                    tun,
                    worker_yaml(&config),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
            lease.started().await.unwrap().unwrap();
            leases.push(lease);
            writers.push(writer);
        }
        leases.remove(0).stop().await.unwrap();
        let permit = slots.clone().acquire_owned().await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        assert!(matches!(
            leases[0].exited().try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(
            rustix::io::write(&writers[0], b"released"),
            Err(rustix::io::Errno::PIPE)
        );
        assert_eq!(rustix::io::write(&writers[1], b"still alive"), Ok(11));
        supervisor.begin_shutdown();
        leases[0].exited().await.unwrap();
        assert_eq!(
            rustix::io::write(&writers[1], b"released"),
            Err(rustix::io::Errno::PIPE)
        );
        drop(permit);
        drop(slots.clone().acquire_many_owned(2).await.unwrap());
        supervisor.finish().await.unwrap();
    })
    .await
    .unwrap();
}
