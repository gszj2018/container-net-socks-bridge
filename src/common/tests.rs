use std::cell::Cell;
use std::future::{Future, pending, poll_fn};
use std::io;
use std::net::Ipv4Addr;
use std::task::Poll;
use std::time::Duration;

use rustix::pipe::{PipeFlags, pipe_with};
use tokio::time::{Instant, advance, sleep_until};

use super::mapdns::{CidrError, Ipv4Cidr};
use super::time::with_deadline;

#[test]
fn default_pool_rotates_and_wraps() {
    let pool: Ipv4Cidr = "100.64.0.0/10".parse().unwrap();
    for (generation, expected) in [
        (0, "100.64.0.0/14"),
        (1, "100.68.0.0/14"),
        (2, "100.72.0.0/14"),
        (15, "100.124.0.0/14"),
        (16, "100.64.0.0/14"),
    ] {
        let selection = pool.select_subnet(14, generation).unwrap();
        assert_eq!(selection.count, 16);
        assert_eq!(selection.slot, generation % 16);
        assert_eq!(selection.subnet.to_string(), expected);
    }
}

#[test]
fn subnets_partition_custom_pool() {
    let pool: Ipv4Cidr = "10.16.0.0/12".parse().unwrap();
    for slot in 0..16 {
        let selected = pool.select_subnet(16, slot).unwrap().subnet;
        assert!(pool.contains(selected.network()));
        assert_eq!(selected.netmask(), Ipv4Addr::new(255, 255, 0, 0));
        for other in 0..slot {
            assert_ne!(selected, pool.select_subnet(16, other).unwrap().subnet);
        }
    }
    assert!(!pool.contains(Ipv4Addr::new(10, 32, 0, 0)));
}

#[test]
fn equal_prefix_and_extreme_prefixes_are_supported() {
    let pool: Ipv4Cidr = "192.0.2.0/24".parse().unwrap();
    assert_eq!(pool.select_subnet(24, u64::MAX).unwrap().subnet, pool);
    let all: Ipv4Cidr = "0.0.0.0/0".parse().unwrap();
    let selected = all.select_subnet(32, u64::MAX).unwrap();
    assert_eq!(selected.count, 1_u64 << 32);
    assert_eq!(selected.subnet.to_string(), "255.255.255.255/32");
    assert_eq!(all.select_subnet(0, 1).unwrap().subnet, all);
}

#[test]
fn rejects_invalid_pools_and_subnet_prefixes() {
    assert_eq!("10.0.0.1/8".parse::<Ipv4Cidr>(), Err(CidrError::HostBitsSet));
    assert_eq!("10.0.0.0/33".parse::<Ipv4Cidr>(), Err(CidrError::InvalidPrefix));
    assert_eq!("10.0.0.0".parse::<Ipv4Cidr>(), Err(CidrError::InvalidCidr));
    let pool: Ipv4Cidr = "10.0.0.0/8".parse().unwrap();
    assert_eq!(pool.select_subnet(7, 0), Err(CidrError::SubnetOutsidePool));
    assert_eq!(pool.select_subnet(33, 0), Err(CidrError::InvalidPrefix));
}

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
