use std::future::Future;
use std::io;

use tokio::time::{Instant, sleep_until};

/// Apply a cooperative soft deadline, checking expiry before polling and preferring a ready timer.
pub(crate) async fn with_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
    message: &'static str,
) -> io::Result<T> {
    let expired = || io::Error::new(io::ErrorKind::TimedOut, message);
    if Instant::now() >= deadline {
        return Err(expired());
    }
    tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(expired()),
        result = future => result,
    }
}
