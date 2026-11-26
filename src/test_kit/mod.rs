//! Feature-gated production access and subprocess routines for integration tests.

use std::future::Future;
use std::time::Duration;

#[cfg(feature = "sink")]
pub use process::kill_on_parent_death;
#[cfg(feature = "sink")]
pub use sink::{TestInstanceLock, drain_daemon, engine_yaml, offer, spawn_worker, worker_command};

#[cfg(feature = "sink")]
mod e2e;
mod network;
#[cfg(feature = "sink")]
mod process;
#[cfg(feature = "sink")]
mod sink;

pub(crate) fn run() {
    // Keep all fixture failures as panics, distinct from the daemon's expected exit(1).
    let case = std::env::var("CNET_SBR_TEST_CASE").expect("missing or invalid test case");
    let parent: u32 = std::env::var("CNET_SBR_TEST_PARENT_PID")
        .expect("missing or invalid test parent PID")
        .parse()
        .expect("invalid test parent PID");
    assert_ne!(parent, 0, "test parent PID must be nonzero");
    assert_eq!(parent_pid(std::process::id()), parent, "invalid test parent handshake");
    match case.as_str() {
        "linux_network_in_isolated_namespace" => {
            network::verify_isolation(parent);
            run_with_timeout(Duration::from_secs(30), network::exercise_network());
        }
        #[cfg(feature = "sink")]
        "e2e_source_sink_handoff"
        | "e2e_sink"
        | "e2e_signals"
        | "e2e_faults"
        | "e2e_dataplane"
        | "e2e_recovery"
        | "e2e_sessions"
        | "e2e_session_peer"
        | "e2e_recovery_proxy"
        | "e2e_proxy_sink"
        | "e2e_hard_sink" => {
            network::verify_isolation(parent);
            process::verify_parent_death_guard();
            let directory = sandbox();
            match case.as_str() {
                "e2e_sink" => {
                    run_with_timeout(Duration::from_secs(5), e2e::verify_fresh_namespace());
                    e2e::exec_sink(&directory);
                }
                "e2e_source_sink_handoff" => {
                    run_with_timeout(Duration::from_secs(30), e2e::exercise_handoff(&directory, parent));
                }
                "e2e_proxy_sink" => run_with_timeout(Duration::from_secs(45), e2e::proxy_sink(&directory)),
                "e2e_recovery_proxy" => run_with_timeout(Duration::from_secs(220), e2e::proxy_sink(&directory)),
                "e2e_session_peer" => run_with_timeout(Duration::from_secs(70), e2e::peer(&directory)),
                "e2e_recovery" => run_with_timeout(Duration::from_secs(250), e2e::run_case(&case, &directory)),
                "e2e_hard_sink" => run_with_timeout(Duration::from_secs(25), e2e::hard_sink(&directory)),
                _ => run_with_timeout(Duration::from_secs(90), e2e::run_case(&case, &directory)),
            }
        }
        #[cfg(feature = "sink")]
        "drain_timeout_removes_socket_and_exits_process"
        | "drain_timeout_exits_even_when_socket_removal_fails"
        | "panic_watchdog_exits_on_first_panic"
        | "panic_watchdog_counts_session_panics" => {
            process::verify_parent_death_guard();
            let directory = sandbox();
            run_with_timeout(Duration::from_secs(15), async {
                match case.as_str() {
                    "panic_watchdog_exits_on_first_panic" => sink::exercise_panic_watchdog(&directory, 1).await,
                    "panic_watchdog_counts_session_panics" => {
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

fn parent_pid(pid: u32) -> u32 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("cannot read process stat");
    stat.rsplit_once(')')
        .expect("invalid process stat")
        .1
        .split_whitespace()
        .nth(1)
        .expect("missing parent PID in process stat")
        .parse()
        .expect("invalid parent PID in process stat")
}

#[cfg(feature = "sink")]
fn sandbox() -> std::path::PathBuf {
    let directory = std::path::PathBuf::from(std::env::var_os("CNET_SBR_TEST_SANDBOX").expect("missing test sandbox"));
    assert!(directory.is_absolute(), "test sandbox must be absolute");
    assert!(
        std::fs::symlink_metadata(&directory)
            .expect("cannot inspect test sandbox")
            .is_dir(),
        "test sandbox must be an existing directory"
    );
    directory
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
