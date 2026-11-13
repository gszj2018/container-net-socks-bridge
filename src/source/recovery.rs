//! Control-failure polling, bounded full-jitter backoff and cooperative shutdown.

use std::io;
use std::time::Duration;

use rand::Rng;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until};

use super::config::SourceConfig;
use super::network::Network;

pub struct Backoff {
    initial: u64,
    maximum: u64,
    rejection: u64,
    failures: u32,
}

impl Backoff {
    pub fn new(initial: u64, maximum: u64, rejection: u64) -> Self {
        Self {
            initial,
            maximum,
            rejection,
            failures: 0,
        }
    }

    pub fn next_delay(&mut self, sample: u64, rejected: bool) -> Duration {
        let factor = 1_u64.checked_shl(self.failures).unwrap_or(u64::MAX);
        let cap = self.initial.saturating_mul(factor).min(self.maximum);
        let jitter = ((u128::from(sample) * (u128::from(cap) + 1)) >> 64) as u64;
        self.failures = self.failures.saturating_add(1);
        Duration::from_millis(jitter.saturating_add(if rejected { self.rejection } else { 0 }))
    }

    /// Only call after the control session has remained valid for stable_reset_ms.
    pub fn stable(&mut self) {
        self.failures = 0;
    }
}

pub trait Jitter {
    fn sample(&mut self) -> io::Result<u64>;
}

pub struct RandomJitter;

impl Jitter for RandomJitter {
    fn sample(&mut self) -> io::Result<u64> {
        Ok(rand::rng().next_u64())
    }
}

pub(crate) async fn stopping(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

pub(crate) async fn wait_gone<N: Network>(
    network: &mut N,
    token: &str,
    config: &SourceConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let started = Instant::now();
    let repeat = Duration::from_millis(config.monitor.warning_repeat_interval_ms);
    let mut next_warning = started + Duration::from_millis(config.monitor.tun_gone_warn_after_ms);
    let mut last_query_warning: Option<Instant> = None;
    loop {
        let deadline = Instant::now() + Duration::from_millis(config.network.configure_timeout_ms);
        let result = {
            let query = network.exists(token);
            tokio::pin!(query);
            loop {
                tokio::select! {
                    biased;
                    _ = stopping(shutdown) => return false,
                    _ = sleep_until(deadline) => break Err(io::Error::new(
                        io::ErrorKind::TimedOut, "interface query deadline expired",
                    )),
                    _ = sleep_until(next_warning) => {
                        tracing::warn!(state = "wait_tun_gone", elapsed_ms = started.elapsed().as_millis(),
                            "old interface not confirmed gone; waiting without reconnecting or deleting it");
                        next_warning = Instant::now() + repeat;
                    }
                    result = &mut query => {
                        if Instant::now() >= deadline {
                            break Err(io::Error::new(io::ErrorKind::TimedOut, "interface query deadline expired"));
                        }
                        break result;
                    }
                }
            }
        };
        match result {
            Ok(false) => {
                tracing::info!(
                    state = "tun_gone",
                    elapsed_ms = started.elapsed().as_millis(),
                    "old interface no longer exists"
                );
                return true;
            }
            Ok(true) => tracing::debug!("old interface still exists"),
            Err(error) => {
                if last_query_warning.is_none_or(|last| last.elapsed() >= repeat) {
                    tracing::warn!(%error, "interface query failed or timed out; retrying, not assuming absence");
                    last_query_warning = Some(Instant::now());
                }
            }
        }
        let delay = sleep(Duration::from_millis(config.monitor.poll_interval_ms));
        tokio::pin!(delay);
        loop {
            tokio::select! {
                biased;
                _ = stopping(shutdown) => return false,
                _ = sleep_until(next_warning) => {
                    tracing::warn!(state = "wait_tun_gone", elapsed_ms = started.elapsed().as_millis(),
                        "old interface not confirmed gone; waiting without reconnecting or deleting it");
                    next_warning = Instant::now() + repeat;
                }
                _ = &mut delay => break,
            }
        }
    }
}
