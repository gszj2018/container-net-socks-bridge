use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use container_net_socks_bridge::common::protocol::message::SessionKey;
use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::sink::daemon::Daemon;
use container_net_socks_bridge::test_kit;
use tokio::time::Instant;

#[derive(Clone, Default)]
pub struct StartupLog(pub Arc<Mutex<Vec<u8>>>);

impl Write for StartupLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn worker_yaml(config: &SinkConfig) -> String {
    let offer = test_kit::offer(
        config,
        SessionKey {
            sink_epoch: [1; 16],
            session_id: 1,
        },
        0,
    )
    .unwrap();
    test_kit::engine_yaml(config, &offer, 1500).unwrap()
}

pub async fn wait_process_state(pid: u32, expected: &str) {
    loop {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        if status.lines().any(|line| line.starts_with(expected)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

pub fn identity(path: impl AsRef<Path>) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|metadata| (metadata.dev(), metadata.ino()))
}

pub async fn exercise_drain_timeout(removal_fails: bool) {
    let directory = std::env::var_os("TMPDIR").unwrap();
    let directory = Path::new(&directory);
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
    test_kit::drain_daemon(
        &mut daemon,
        Instant::now() + Duration::from_millis(10),
        std::future::pending::<io::Result<()>>(),
    )
    .await
    .unwrap();
    panic!("drain timeout returned instead of terminating the process");
}
