use std::future::Future;

use tokio::time::{Instant, sleep_until};

use super::error::{Error, ErrorKind, Result};

#[cfg(test)]
#[path = "../unit_tests/common/time_tests.rs"]
mod tests;

/// Apply a cooperative soft deadline, preferring a ready timer over the operation.
pub(crate) async fn with_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = Result<T>>,
    message: &'static str,
) -> Result<T> {
    tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(Error::new(ErrorKind::DeadlineExceeded, message)),
        result = future => result,
    }
}
