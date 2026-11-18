use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::sync::Arc;
use std::time::Duration;

use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::test_kit::TestSupervisor;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, instrument::WithSubscriber};

use support::worker::{StartupLog, identity, wait_process_state, worker_yaml};

pub mod support;

#[tokio::test]
async fn supervisor_inherits_only_selected_fds_signals_reaps_and_reuses_slots() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("worker");
    let mut config = SinkConfig::default();
    config.socks5.username = Some("credential-canary".into());
    config.socks5.password = Some("secret-canary".into());
    let logs = StartupLog::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    tokio::time::timeout(
        Duration::from_secs(10),
        async {
            let mut supervisor = TestSupervisor::start(script.clone(), CancellationToken::new()).unwrap();
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let unrelated = tempfile::tempfile().unwrap();
            let unrelated_fd = unrelated.as_raw_fd();
            let unrelated_id = identity(format!("/proc/self/fd/{unrelated_fd}")).unwrap();
            for (id, stopped) in [(1, false), (2, true)] {
                // A blocking pipe stands in for the inherited TUN; the fixture never invokes an engine.
                let capture = directory.path().join(format!("config-{id}"));
                let quoted = capture.to_str().unwrap().replace('\'', "'\\''");
                let consume = format!("#!/bin/bash\nwhile :; do\n  line=\n  IFS= read -r line\n  status=$?\n  if [ $status -ne 0 ]; then printf '%s' \"$line\"; break; fi\n  printf '%s\\n' \"$line\"\ndone > '{quoted}'\n");
                let hold = if stopped { "kill -STOP $$\nexit 0\n" }
                    else { "eval \"read held <&$CNET_SBR_WORKER_TUN_FD\"\n" };
                fs::write(&script, consume + hold).unwrap();
                fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
                let (tun, _writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
                let cfg = worker_yaml(&config);
                let expected = cfg.clone();
                let tun_fd = tun.as_raw_fd();
                let tun_id = identity(format!("/proc/self/fd/{tun_fd}")).unwrap();
                let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
                let span = tracing::info_span!("sink_session", session_id = id, session_name = "shared");
                let mut lease = async {
                    supervisor.start_worker(slot, tun, cfg, Instant::now() + Duration::from_secs(5)).unwrap()
                }
                .instrument(span)
                .await;
                let pid = lease.started().await.unwrap().unwrap();
                wait_process_state(pid, if stopped { "State:\tT" } else { "State:\tS" }).await;
                assert_eq!(identity(format!("/proc/{pid}/fd/{tun_fd}")), Some(tun_id));
                let child_stdin = format!("/proc/{pid}/fd/0");
                assert!(fs::metadata(&child_stdin).unwrap().is_file());
                let config_id = identity(child_stdin).unwrap();
                assert!(!fs::read_dir("/proc/self/fd")
                    .unwrap()
                    .any(|entry| identity(entry.unwrap().path()) == Some(config_id)));
                while fs::read_to_string(&capture).ok().as_deref() != Some(expected.as_str()) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                assert_eq!(fs::read_to_string(&capture).unwrap(), expected);
                assert_ne!(identity(format!("/proc/{pid}/fd/{unrelated_fd}")), Some(unrelated_id));
                assert_ne!(identity(format!("/proc/self/fd/{tun_fd}")), Some(tun_id));
                for entry in ["cmdline", "environ"] {
                    let metadata = fs::read(format!("/proc/{pid}/{entry}")).unwrap();
                    let metadata = String::from_utf8_lossy(&metadata);
                    assert!(!metadata.contains("credential-canary"));
                    assert!(!metadata.contains("secret-canary"));
                }
                assert_eq!(slots.available_permits(), 0);
                assert_eq!(lease.stop().await.unwrap().signal(), Some(libc::SIGKILL));
                drop(slots.clone().acquire_owned().await.unwrap());
            }
            supervisor.begin_shutdown();
            supervisor.finish().await.unwrap();
        }
        .with_subscriber(subscriber),
    )
    .await
    .unwrap();
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert_eq!(output.matches("worker reaped").count(), 2);
    assert_eq!(output.matches("worker SIGKILL requested").count(), 2);
    assert_eq!(output.matches("signal=Some(9)").count(), 2);
    assert!(output.matches("session_name=\"shared\"").count() >= 2);
}
