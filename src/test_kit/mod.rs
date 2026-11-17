//! Feature-gated production access and subprocess routines for integration tests.

use std::future::Future;
use std::time::Duration;

#[cfg(feature = "sink")]
pub use sink::{TestInstanceLock, TestLease, TestSupervisor, drain_daemon, engine_yaml, offer, worker_command};

mod network;
#[cfg(feature = "sink")]
mod sink;

pub(crate) fn run() {
    // Keep all fixture failures as panics, distinct from the daemon's expected exit(1).
    let case = std::env::var("CNET_SBR_TEST_CASE").expect("missing or invalid test case");
    let parent: u32 = std::env::var("CNET_SBR_TEST_PARENT_PID")
        .expect("missing or invalid test parent PID")
        .parse()
        .expect("invalid test parent PID");
    let stat = std::fs::read_to_string("/proc/self/stat").expect("cannot read real test parent PID");
    let actual_parent: u32 = stat
        .rsplit_once(')')
        .expect("invalid process stat")
        .1
        .split_whitespace()
        .nth(1)
        .expect("missing parent PID in process stat")
        .parse()
        .expect("invalid parent PID in process stat");
    assert_ne!(parent, 0, "test parent PID must be nonzero");
    assert_eq!(actual_parent, parent, "invalid test parent handshake");
    match case.as_str() {
        "linux_network_in_isolated_namespace" => {
            network::verify_isolation(parent);
            run_with_timeout(Duration::from_secs(30), network::exercise_network());
        }
        #[cfg(feature = "sink")]
        "drain_timeout_removes_socket_and_exits_process"
        | "drain_timeout_exits_even_when_socket_removal_fails"
        | "panic_watchdog_exits_on_first_panic"
        | "panic_watchdog_shares_threshold_across_runtimes" => {
            let directory =
                std::path::PathBuf::from(std::env::var_os("CNET_SBR_TEST_SANDBOX").expect("missing test sandbox"));
            assert!(directory.is_absolute(), "test sandbox must be absolute");
            assert!(
                std::fs::symlink_metadata(&directory)
                    .expect("cannot inspect test sandbox")
                    .is_dir(),
                "test sandbox must be an existing directory"
            );
            run_with_timeout(Duration::from_secs(15), async {
                match case.as_str() {
                    "panic_watchdog_exits_on_first_panic" => sink::exercise_panic_watchdog(&directory, 1).await,
                    "panic_watchdog_shares_threshold_across_runtimes" => {
                        sink::exercise_panic_watchdog(&directory, 3).await;
                    }
                    _ => {
                        sink::exercise_drain_timeout(
                            &directory,
                            case == "drain_timeout_exits_even_when_socket_removal_fails",
                        )
                        .await;
                    }
                }
            });
        }
        _ => panic!("unknown test case: {case}"),
    }
}

fn run_with_timeout(limit: Duration, exercise: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("cannot build test runtime")
        .block_on(async {
            tokio::time::timeout(limit, exercise)
                .await
                .expect("test routine timed out");
        });
}
