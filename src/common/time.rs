use std::future::Future;
use std::io;

use tokio::time::{Instant, sleep_until};

/// Apply an absolute deadline, rejecting results returned at or after it.
pub(crate) async fn with_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
    message: &'static str,
) -> io::Result<T> {
    let expired = || io::Error::new(io::ErrorKind::TimedOut, message);
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = tokio::select! {
        biased;
        _ = sleep_until(deadline) => return Err(expired()),
        result = future => result,
    };
    if Instant::now() >= deadline {
        Err(expired())
    } else {
        result
    }
}
