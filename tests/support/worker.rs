use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use container_net_socks_bridge::common::protocol::message::SessionKey;
use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::test_kit;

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
