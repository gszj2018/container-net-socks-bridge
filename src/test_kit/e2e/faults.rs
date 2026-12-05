use std::fs;
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::time::Duration;

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, waitid};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::task::TaskTracker;

use super::scenarios::{
    Case, Relay, WorkerProcess, attached, gone, isolated_test_command, source_stopping, tun_link, worker,
};
use super::{POLL, Role, event, parent_pid, query_dns, tun_fd_count};
use crate::common::error::ErrorKind;
use crate::common::linux::tun;
use crate::common::protocol::message::{Attached, Message};
use crate::common::unix::listener::Listener;
use crate::sink::worker::{engine::EngineConfig, launch};
use crate::sink::{config::SinkConfig, daemon::Daemon, instance_lock::InstanceLock, mapdns};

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
            match InstanceLock::acquire(&lock) {
                Ok(_) => break,
                Err(error) if error.kind() == ErrorKind::InstanceBusy => sleep(POLL).await,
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
    assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
    gone(handle, index).await;
    check_lock(&case).await;
}

async fn failed_exec(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "exec", false, "");
    let (fd, _) = tun::create(super::TUN_NAME).unwrap();
    let index = tun_link(handle).await.header.index;
    let config: SinkConfig = toml::from_str(include_str!("../../../configs/sink.toml")).unwrap();
    let offer = mapdns::offer(&config, "failed-exec".into(), 0).unwrap();
    let yaml = EngineConfig::new(&config, &offer, 1400).yaml().unwrap();
    let error = launch::spawn(&case.directory.join("missing-worker"), fd, &yaml).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceNotFound);
    gone(handle, index).await;
}

/// Run the real drain entry with a live production worker and a deliberately nonempty tracker.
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
    let offer = mapdns::offer(&config, "hard-drain".into(), hello.attach_seq).unwrap();
    let yaml = EngineConfig::new(&config, &offer, hello.mtu).yaml().unwrap();
    control.send_message(&Message::Offer(offer), None).await.unwrap();
    let (Message::AttachTun(attach), Some(fd)) = control.receive_message().await.unwrap() else {
        panic!("missing ATTACH")
    };
    tun::validate(fd.as_fd(), &attach.interface).unwrap();
    let (_lifeline, child) = launch::spawn(&std::env::current_exe().unwrap(), fd, &yaml).unwrap();
    let pid = child.id().unwrap();
    let temp = directory.join("hard-pid.tmp");
    fs::write(&temp, pid.to_string()).unwrap();
    fs::rename(temp, directory.join("hard-worker")).unwrap();
    control
        .send_message(&Message::Attached(Attached {}), None)
        .await
        .unwrap();
    wait_file(&directory.join("drain-now")).await;
    let sessions = TaskTracker::new();
    let _pending_session = sessions.token();
    daemon
        .drain(Instant::now() + Duration::from_millis(100), &sessions)
        .await;
    panic!("hard drain returned instead of exiting");
}

async fn hard_drain(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "hard", false, "");
    let mut sink = Role::launch(
        isolated_test_command("e2e_hard_sink", &case.directory),
        case.directory.join("sink.log"),
    );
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
    assert!(InstanceLock::acquire(&case.directory.join("instance.lock")).is_err());
    let live_worker = WorkerProcess::new(pid, sink.pid());
    fs::write(case.directory.join("drain-now"), "").unwrap();
    sink.expect_code(1).await;
    live_worker.expect_exit().await;
    assert!(!case.control.exists());
    check_lock(&case).await;
    // Wait for the Source to observe the disconnect without stopping it to cause the cleanup.
    event(&source.log, "old interface not found", |_| true).await;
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
    let live_worker = WorkerProcess::new(pid, sink.pid());
    sink.signal(Signal::KILL);
    let status = timeout(Duration::from_secs(5), sink.child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
    live_worker.expect_exit().await;
    event(&source.log, "old interface not found", |_| true).await;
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
