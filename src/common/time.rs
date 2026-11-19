use std::future::Future;
use std::io;

use tokio::time::{Instant, sleep_until};

/// Apply a cooperative soft deadline, preferring a ready timer over the operation.
pub(crate) async fn with_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
    message: &'static str,
) -> io::Result<T> {
    tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(io::Error::new(io::ErrorKind::TimedOut, message)),
        result = future => result,
    }
}
