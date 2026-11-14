#![cfg(target_os = "linux")]

use std::cell::Cell;
use std::future::{Future, pending, poll_fn};
use std::io;
use std::task::Poll;
use std::time::Duration;

use container_net_socks_bridge::common::time::with_deadline;
use rustix::pipe::{PipeFlags, pipe_with};
use tokio::time::{Instant, advance, sleep_until};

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

    let errno = rustix::io::Errno::ACCESS.raw_os_error();
    let error = with_deadline(
        deadline,
        async { Err::<(), _>(io::Error::from_raw_os_error(errno)) },
        "operation expired",
    )
    .await
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(errno));
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

    let error = with_deadline(
        deadline,
        async { Err::<(), _>(io::Error::other(InjectedFailure)) },
        "operation expired",
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(error.get_ref().is_some_and(|error| error.is::<InjectedFailure>()));
}

#[tokio::test(start_paused = true)]
async fn an_expired_deadline_rejects_ready_operations_without_polling_them() {
    for overdue in [Duration::ZERO, Duration::from_millis(1)] {
        let polls = Cell::new(0);
        let error = with_deadline(
            Instant::now() - overdue,
            async {
                polls.set(polls.get() + 1);
                Ok(())
            },
            "operation expired",
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(polls.get(), 0);
    }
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
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(polls.get(), before_expiry);
}

#[tokio::test(start_paused = true)]
async fn an_overdue_result_is_rejected_and_its_owned_descriptor_is_closed() {
    let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
    let deadline = Instant::now() + Duration::from_millis(10);
    let mut clock = Box::pin(advance(Duration::from_millis(20)));
    let mut writer = Some(writer);
    let operation = poll_fn(move |context| {
        // Advance within one poll to model work that cannot be preempted by the timer.
        let _ = clock.as_mut().poll(context);
        Poll::Ready(Ok(writer.take().expect("operation polled after completion")))
    });
    let error = with_deadline(deadline, operation, "late descriptor result")
        .await
        .unwrap_err();
    assert!(Instant::now() >= deadline);
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "late descriptor result");
    assert_eq!(rustix::io::read(&reader, &mut [0_u8; 1]).unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn timeout_and_caller_cancellation_release_inflight_resources() {
    for cancel in [false, true] {
        let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        let deadline = Instant::now() + Duration::from_millis(10);
        let operation = async move {
            let result = pending::<io::Result<()>>().await;
            drop(writer);
            result
        };
        let mut future = Box::pin(with_deadline(deadline, operation, "operation expired"));
        assert!(futures_util::poll!(future.as_mut()).is_pending());
        if cancel {
            drop(future);
        } else {
            advance(Duration::from_millis(10)).await;
            let error = future.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        assert_eq!(rustix::io::read(&reader, &mut [0_u8; 1]).unwrap(), 0);
    }
}
