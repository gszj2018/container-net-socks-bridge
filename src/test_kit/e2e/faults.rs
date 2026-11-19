use std::fs;
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, waitid};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

use super::scenarios::{Case, Relay, attached, gone, pidfd, source_stopping, terminated, tun_link, worker};
use super::{POLL, event, parent_pid, query_dns, tun_fd_count};
use crate::common::linux::tun;
use crate::common::protocol::message::{Attached, Message};
use crate::common::unix::listener::Listener;
use crate::sink::{config::SinkConfig, daemon::Daemon};
use crate::test_kit::{TestInstanceLock, TestSupervisor, drain_daemon, engine_yaml, offer};

pub(super) async fn wait_file(path: &Path) {
    timeout(Duration::from_secs(8), async {
        while !path.is_file() {
            sleep(POLL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing fixture marker {}", path.display()));
}

async fn check_lock(case: &Case) {
    let lock = case.directory.join("instance.lock");
    timeout(Duration::from_secs(5), async {
        loop {
            match TestInstanceLock::acquire(&lock) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => sleep(POLL).await,
                Err(error) => panic!("instance lock was not reusable: {error}"),
            }
        }
    })
    .await
    .unwrap();
}

async fn queued_right(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "queue", true, "");
    let mut sink = case.sink().await;
    let mut listener = Listener::bind(&case.relay, 4).unwrap();
    let mut source = case.source();
    let relay = Relay::negotiate(&mut listener, &case, 0).await;
    let sink_pid = sink.pid();
    sink.signal(Signal::STOP);
    timeout(Duration::from_secs(5), async {
        loop {
            let pid = Pid::from_raw(sink_pid.try_into().unwrap()).unwrap();
            if let Some(status) = waitid(WaitId::Pid(pid), WaitIdOptions::STOPPED | WaitIdOptions::NOHANG).unwrap() {
                assert!(status.stopped(), "Sink must reach a group stop before ATTACH is sent");
                break;
            }
            sleep(POLL).await;
        }
    })
    .await
    .unwrap();
    drop(relay.enqueue_attach().await);
    let index = tun_link(handle).await.header.index;
    assert_eq!(tun_fd_count(sink_pid), 0, "Sink must not have read ATTACH");
    source.stop(Signal::INT).await;
    source_stopping(&source).await;
    assert!(
        relay.source.receive_message().await.is_err(),
        "Source did not close control"
    );
    assert_eq!(
        tun_link(handle).await.header.index,
        index,
        "the unread right must retain the TUN"
    );
    assert_eq!(tun_fd_count(sink_pid), 0);
    sink.signal(Signal::KILL);
    let status = timeout(Duration::from_secs(5), sink.child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    gone(handle, index).await;
    check_lock(&case).await;
}

async fn failed_exec(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "exec", false, "");
    let (fd, _) = tun::create(super::TUN_NAME).unwrap();
    let index = tun_link(handle).await.header.index;
    let config = SinkConfig::default();
    let offer = offer(&config, "failed-exec".into(), 0).unwrap();
    let mut supervisor =
        TestSupervisor::start(case.directory.join("missing-worker"), CancellationToken::new()).unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let mut lease = supervisor
        .start_worker(
            Arc::new(slots.clone().try_acquire_owned().unwrap()),
            fd,
            engine_yaml(&config, &offer, 1400).unwrap(),
        )
        .unwrap();
    assert_eq!(
        lease.started().await.unwrap().unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(
        lease.exited().await.is_err(),
        "failed exec must not report a wait status"
    );
    drop(lease);
    let _reused = slots.acquire().await.unwrap();
    gone(handle, index).await;
    supervisor.begin_shutdown();
    supervisor.finish().await.unwrap();
}

/// Run the real drain entry with a live production worker and a deliberately pending cleanup.
/// The sealed config and worker are real; this is not the normal CLI accept/shutdown loop.
pub(in crate::test_kit) async fn hard_sink(directory: &Path) {
    super::verify_fresh_namespace().await;
    let config: SinkConfig = toml::from_str(&fs::read_to_string(directory.join("sink.toml")).unwrap()).unwrap();
    let mut daemon = Daemon::bind(&config).unwrap();
    fs::write(directory.join("hard-listening"), "").unwrap();
    let control = daemon.accept().await.unwrap();
    let (Message::Hello(hello), None) = control.receive_message().await.unwrap() else {
        panic!("missing HELLO")
    };
    config.validate_hello(&hello).unwrap();
    let offer = offer(&config, "hard-drain".into(), hello.attach_seq).unwrap();
    let yaml = engine_yaml(&config, &offer, hello.mtu).unwrap();
    control.send_message(&Message::Offer(offer), None).await.unwrap();
    let (Message::AttachTun(attach), Some(fd)) = control.receive_message().await.unwrap() else {
        panic!("missing ATTACH")
    };
    tun::validate(fd.as_fd(), &attach.interface).unwrap();
    let supervisor = TestSupervisor::start(std::env::current_exe().unwrap(), CancellationToken::new()).unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let mut lease = supervisor
        .start_worker(Arc::new(slots.try_acquire_owned().unwrap()), fd, yaml)
        .unwrap();
    let pid = lease.started().await.unwrap().unwrap();
    let temp = directory.join("hard-pid.tmp");
    fs::write(&temp, pid.to_string()).unwrap();
    fs::rename(temp, directory.join("hard-worker")).unwrap();
    control
        .send_message(&Message::Attached(Attached {}), None)
        .await
        .unwrap();
    wait_file(&directory.join("drain-now")).await;
    drain_daemon(
        &mut daemon,
        Instant::now() + Duration::from_millis(100),
        std::future::pending(),
    )
    .await
    .unwrap();
    panic!("hard drain returned instead of exiting");
}

async fn hard_drain(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "hard", false, "");
    let mut sink = case.launch_sink("e2e_hard_sink");
    wait_file(&case.directory.join("hard-listening")).await;
    let mut source = case.source();
    attached(&source, 1).await;
    query_dns("drain.invalid").await;
    let index = tun_link(handle).await.header.index;
    let pid = fs::read_to_string(case.directory.join("hard-worker"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(parent_pid(pid), sink.pid());
    assert_eq!(tun_fd_count(pid), 1);
    assert!(TestInstanceLock::acquire(&case.directory.join("instance.lock")).is_err());
    let live_worker = pidfd(pid);
    fs::write(case.directory.join("drain-now"), "").unwrap();
    sink.expect_code(1).await;
    terminated(&live_worker).await;
    assert!(!case.control.exists());
    check_lock(&case).await;
    // Wait for the Source to observe the disconnect without stopping it to cause the cleanup.
    event(&source.log, "old interface no longer exists", |_| true).await;
    gone(handle, index).await;
    source.stop(Signal::TERM).await;
}

async fn parent_death(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "killed-parent", false, "");
    let mut sink = case.sink().await;
    let mut source = case.source();
    attached(&source, 1).await;
    query_dns("parent.invalid").await;
    let index = tun_link(handle).await.header.index;
    let pid = worker(&sink).await;
    assert_eq!(parent_pid(pid), sink.pid());
    let live_worker = pidfd(pid);
    sink.signal(Signal::KILL);
    let status = timeout(Duration::from_secs(5), sink.child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    terminated(&live_worker).await;
    event(&source.log, "old interface no longer exists", |_| true).await;
    gone(handle, index).await;
    source.stop(Signal::TERM).await;
    check_lock(&case).await;
}

pub(super) async fn exercise(root: &Path, handle: &rtnetlink::Handle) {
    queued_right(root, handle).await;
    failed_exec(root, handle).await;
    parent_death(root, handle).await;
    hard_drain(root, handle).await;
}
