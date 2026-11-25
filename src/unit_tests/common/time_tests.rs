use std::cell::Cell;
use std::error::Error as _;
use std::future::{Future, pending, poll_fn};
use std::io;
use std::time::Duration;

use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};
use tokio::time::{Instant, advance, sleep_until};

use super::with_deadline;
use crate::common::error::{ErrorKind, Result};

#[derive(Debug, thiserror::Error)]
#[error("injected operation failure")]
struct InjectedFailure;

#[tokio::test(start_paused = true)]
async fn ready_results_preserve_values_errno_and_error_payloads() {
    let deadline = Instant::now() + Duration::from_secs(1);
    let calls = Cell::new(0);
    let value = with_deadline(
        deadline,
        async {
            calls.set(calls.get() + 1);
            Ok(calls.get())
        },
        "operation expired",
    )
    .await
    .unwrap();
    assert_eq!(value, 1);
    assert_eq!(calls.get(), 1);

    let errno = Errno::ACCESS;
    let error = with_deadline(deadline, async { Err::<(), _>(errno.into()) }, "operation expired")
        .await
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(errno.raw_os_error()));
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);

    let error = with_deadline(
        deadline,
        async { Err::<(), _>(io::Error::other(InjectedFailure).into()) },
        "operation expired",
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io);
    let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert!(source.get_ref().is_some_and(|error| error.is::<InjectedFailure>()));
}

#[tokio::test(start_paused = true)]
async fn expiry_wins_when_the_operation_becomes_ready_at_the_same_instant() {
    let deadline = Instant::now() + Duration::from_millis(10);
    let polls = Cell::new(0);
    let mut sleep = Box::pin(sleep_until(deadline));
    let operation = poll_fn(|context| {
        polls.set(polls.get() + 1);
        sleep.as_mut().poll(context).map(|_| Ok(()))
    });
    let mut future = Box::pin(with_deadline(deadline, operation, "operation expired"));
    assert!(futures_util::poll!(future.as_mut()).is_pending());
    let before_expiry = polls.get();
    assert_eq!(before_expiry, 1);
    advance(Duration::from_millis(10)).await;
    let error = future.await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::DeadlineExceeded);
    assert_eq!(polls.get(), before_expiry);
}

#[tokio::test(start_paused = true)]
async fn timeout_and_caller_cancellation_release_inflight_resources() {
    for cancel in [false, true] {
        let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        let deadline = Instant::now() + Duration::from_millis(10);
        let operation = async move {
            let _writer = writer;
            pending::<Result<()>>().await
        };
        let mut future = Box::pin(with_deadline(deadline, operation, "operation expired"));
        assert!(futures_util::poll!(future.as_mut()).is_pending());
        if cancel {
            drop(future);
        } else {
            advance(Duration::from_millis(10)).await;
            let error = future.await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::DeadlineExceeded);
        }
        assert_eq!(rustix::io::read(&reader, &mut [0_u8; 1]).unwrap(), 0);
    }
}
