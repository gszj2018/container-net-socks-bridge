//! File-based JSON log observation for subprocess fixtures.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use tokio::time::{Instant, sleep};

use super::time::POLL_INTERVAL;

pub(in crate::test_kit) async fn event(log: &Path, message: &str, matches: impl Fn(&Value) -> bool) -> Value {
    event_after(log, 0, message, matches).await
}

pub(in crate::test_kit) fn log_offset(log: &Path) -> usize {
    // Ignore a partial record if the child is writing concurrently.
    std::fs::read(log)
        .unwrap()
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |pos| pos + 1)
}

pub(in crate::test_kit) async fn event_after(
    log: &Path,
    offset: usize,
    message: &str,
    matches: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let records = std::fs::read(log).unwrap();
        if let Some(entry) = records[offset..]
            .split_inclusive(|byte| *byte == b'\n')
            .filter(|line| line.ends_with(b"\n"))
            .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
            .find(|entry| entry["fields"]["message"] == message && matches(&entry["fields"]))
        {
            return entry["fields"].clone();
        }
        assert!(
            Instant::now() < deadline,
            "missing event {message:?} in {}",
            log.display()
        );
        sleep(POLL_INTERVAL).await;
    }
}
