//! Recovery gates and daemon/Source restarts in a private network namespace.

use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::{Handle, LinkUnspec};
use rustix::process::Signal;
use tokio::time::{sleep, timeout};

use super::scenarios::{Case, Relay, WorkerProcess, attached, gone, source_events, tun_link, worker_after};
use super::{dataplane, query_dns, tun_fd_count};
use crate::common::error::ErrorKind;
use crate::common::mapdns::Ipv4Cidr;
use crate::common::unix::{listener::Listener, seqpacket::Seqpacket};
use crate::sink::instance_lock::InstanceLock;
use crate::test_kit::support::logs::{event_after, log_offset};
use crate::test_kit::support::time::POLL_INTERVAL;

const WAITING: &str = "old interface still present; waiting for removal";
const WINDOW: Duration = Duration::from_millis(350);

fn short_backoff(case: &Case) {
    case.configure("source", |config| {
        config["recovery"]["initial_backoff_ms"] = 20.into();
        config["recovery"]["max_backoff_ms"] = 100.into();
    });
}

async fn probe(segment: &str) {
    assert!(
        segment
            .parse::<Ipv4Cidr>()
            .unwrap()
            .contains(query_dns("recovery.invalid").await)
    );
}

async fn gates(root: &Path, handle: &Handle) {
    let case = Case::new(root, "gates", true, "");
    short_backoff(&case);
    let mut sink = case.sink().await;
    let mut listener = Listener::bind(&case.relay, 4).unwrap();
    let mut source = case.source();

    // Lose the ACK after real exec. An unread SCM_RIGHTS in a test-owned socket retains the TUN.
    let relay = Relay::negotiate(&mut listener, &case, 0).await;
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let fd = relay.enqueue_attach().await;
    sender.send(b"retain", Some(fd.as_fd())).await.unwrap();
    drop(fd);
    relay.read_ack().await;
    let pid = worker_after(sink.log(), 0).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;
    let cursor = log_offset(source.log());
    let next_worker = log_offset(sink.log());
    drop(relay);
    process.expect_exit().await;
    event_after(source.log(), cursor, WAITING, |_| true).await;
    assert_eq!(tun_fd_count(source.pid()), 0);
    handle
        .link()
        .change(LinkUnspec::new_with_index(index).name("old-tun").down().build())
        .execute()
        .await
        .unwrap();
    let cursor = log_offset(source.log());
    event_after(source.log(), cursor, WAITING, |_| true).await;
    assert!(timeout(WINDOW, listener.accept()).await.is_err());
    drop(receiver);
    drop(sender);
    gone(handle, index).await;

    // A matching alias gates recovery independently of the interface name and UP flag.
    let relay = Relay::negotiate(&mut listener, &case, 1).await;
    let retained = relay.enqueue_attach().await;
    relay.acknowledge().await;
    attached(&source, 1).await;
    probe(&relay.offer().mapdns.active_cidr).await;
    let pid = worker_after(sink.log(), next_worker).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;
    let cursor = log_offset(source.log());
    drop(relay);
    process.expect_exit().await;
    event_after(source.log(), cursor, WAITING, |_| true).await;
    assert!(timeout(WINDOW, listener.accept()).await.is_err());
    // A fresh daemon must not make a retained old interface eligible for recovery.
    sink.stop(Signal::TERM).await;
    sink = case.restart_sink("gate").await;
    let cursor = log_offset(source.log());
    event_after(source.log(), cursor, WAITING, |_| true).await;
    assert!(timeout(WINDOW, listener.accept()).await.is_err());
    let next_worker = log_offset(sink.log());
    // External alias changes are an accepted limit of the token gate, not an identity check.
    handle
        .link()
        .change(LinkUnspec::new_with_index(index).alias("external-alias").build())
        .execute()
        .await
        .unwrap();
    let relay = Relay::negotiate(&mut listener, &case, 2).await;
    assert_eq!(tun_link(handle).await.header.index, index);
    // Do not deliver the new OFFER until the test's retained FD has gone away.
    drop(retained);
    gone(handle, index).await;
    drop(relay.enqueue_attach().await);
    let ack = relay.read_ack().await;
    let index = tun_link(handle).await.header.index;
    let pid = worker_after(sink.log(), next_worker).await;
    let process = WorkerProcess::new(pid, sink.pid());
    // The worker exits before Source receives ACK; its local FD still owns the interface.
    process.kill();
    process.expect_exit().await;
    assert_eq!(tun_link(handle).await.header.index, index);
    relay.source.send_message(&ack, None).await.unwrap();
    attached(&source, 2).await;
    gone(handle, index).await;
    // The Source-facing connection remains open even though the TUN and worker are gone.
    let connects = source_events(&source, "connecting");
    let ended = source_events(&source, "control_ended");
    assert!(timeout(WINDOW, listener.accept()).await.is_err());
    assert_eq!(source_events(&source, "connecting"), connects);
    assert_eq!(source_events(&source, "control_ended"), ended);
    let cursor = log_offset(source.log());
    let next_worker = log_offset(sink.log());
    drop(relay);
    event_after(source.log(), cursor, "old interface not found", |_| true).await;
    let relay = Relay::negotiate(&mut listener, &case, 3).await;
    drop(relay.enqueue_attach().await);
    relay.acknowledge().await;
    attached(&source, 3).await;
    probe(&relay.offer().mapdns.active_cidr).await;
    let pid = worker_after(sink.log(), next_worker).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;
    source.stop(Signal::TERM).await;
    drop(relay);
    process.expect_exit().await;
    gone(handle, index).await;
    sink.stop(Signal::TERM).await;
}

async fn current_token(handle: &Handle) -> String {
    tun_link(handle)
        .await
        .attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::IfAlias(alias) => Some(alias),
            _ => None,
        })
        .expect("missing current TUN token")
}

async fn restarts(root: &Path, handle: &Handle) {
    let case = Case::new(root, "restarts", false, "");
    short_backoff(&case);
    let mut sink = case.sink().await;
    let lock_path = case.directory.join("instance.lock");
    let mut competitor = case.restart_sink_attempt("competitor");
    competitor.expect_code(1).await;
    let contention = InstanceLock::acquire(&lock_path).err().unwrap();
    assert_eq!(contention.kind(), ErrorKind::InstanceBusy);
    // Exit 1 alone could also come from the namespace launcher. Require the actual lock error.
    let diagnostic = contention.to_string();
    assert!(
        std::fs::read_to_string(competitor.log())
            .unwrap()
            .lines()
            .any(|line| line == diagnostic),
        "competing Sink did not report the expected lock error"
    );
    let mut source = case.source();
    attached(&source, 1).await;
    probe("100.112.0.0/16").await;
    let mut token = current_token(handle).await;
    for (round, signal) in [Signal::TERM, Signal::KILL].into_iter().enumerate() {
        let old_pid = worker_after(sink.log(), 0).await;
        let process = WorkerProcess::new(old_pid, sink.pid());
        let old_index = tun_link(handle).await.header.index;
        if signal == Signal::TERM {
            sink.stop(signal).await;
        } else {
            sink.kill().await;
        }
        process.expect_exit().await;
        gone(handle, old_index).await;
        assert_eq!(case.control.exists(), signal == Signal::KILL);
        // Restart with the same stable lock/socket paths. The second restart changes mapdns policy.
        if round == 1 {
            case.configure("sink", |config| {
                config["mapdns"]["pool_cidr"] = "100.96.0.0/12".into();
            });
        }
        let guard = timeout(Duration::from_secs(5), async {
            loop {
                match InstanceLock::acquire(&lock_path) {
                    Ok(lock) => break lock,
                    Err(error) if error.kind() == ErrorKind::InstanceBusy => sleep(POLL_INTERVAL).await,
                    Err(error) => panic!("cannot reacquire lock: {error}"),
                }
            }
        })
        .await
        .unwrap();
        drop(guard);
        sink = case.restart_sink(&round.to_string()).await;
        attached(&source, round as u64 + 2).await;
        let next = current_token(handle).await;
        assert_ne!(next.rsplit_once(':').unwrap().0, token.rsplit_once(':').unwrap().0);
        token = next;
        let expected = ["100.113.0.0/16", "100.98.0.0/16"][round];
        probe(expected).await;
    }
    let pid = worker_after(sink.log(), 0).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;
    let next_worker = log_offset(sink.log());
    source.kill().await;
    process.expect_exit().await;
    gone(handle, index).await;
    let mut source = case.restart_source("after-kill");
    attached(&source, 1).await;
    assert_ne!(current_token(handle).await, token);
    probe("100.96.0.0/16").await;
    let pid = worker_after(sink.log(), next_worker).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;
    source.stop(Signal::TERM).await;
    process.expect_exit().await;
    gone(handle, index).await;
    sink.stop(Signal::TERM).await;
}

pub(super) async fn exercise(root: &Path, handle: &Handle) {
    gates(root, handle).await;
    restarts(root, handle).await;
    dataplane::recovery_cycle(root, handle).await;
}
