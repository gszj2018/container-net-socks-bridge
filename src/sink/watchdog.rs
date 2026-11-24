use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::task::JoinHandle;

#[cfg(test)]
#[path = "../unit_tests/sink/watchdog_tests.rs"]
mod tests;

#[derive(Clone)]
pub(crate) struct PanicWatchdog {
    panics: Arc<AtomicU64>,
    threshold: u32,
}

impl PanicWatchdog {
    pub(crate) fn new(threshold: u32) -> Self {
        Self {
            panics: Arc::new(AtomicU64::new(0)),
            threshold,
        }
    }

    /// Run in a detached task, outside the business task's tracker. Shutdown may miss a final panic.
    pub(crate) async fn observe(self, task: JoinHandle<()>) {
        let Err(error) = task.await else { return };
        if !error.is_panic() {
            return;
        }
        let (count, terminating) = self.record_panic();
        tracing::error!(
            task_kind = "session",
            task_id = %error.id(),
            panic_count = count,
            panic_threshold = self.threshold,
            terminating,
            "Sink task panicked"
        );
        if terminating {
            // Do not depend on draining potentially damaged task state or running Rust destructors.
            std::process::exit(1);
        }
    }

    fn record_panic(&self) -> (u64, bool) {
        let count = self.panics.fetch_add(1, Ordering::Relaxed) + 1;
        (count, count >= u64::from(self.threshold))
    }
}
