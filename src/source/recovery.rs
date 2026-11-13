//! Recovery evidence and retry timing, independent of sockets and Linux privileges.

use std::time::Duration;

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

    /// Only call after the interface and control session have both remained healthy for stable_reset_ms.
    pub fn stable(&mut self) {
        self.failures = 0;
    }
}
