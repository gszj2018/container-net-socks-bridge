//! Independent production Sources sharing a Sink, with a separate namespace for each Source.

use std::fs;
use std::path::Path;
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::Handle;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::LinkAttribute;
use rustix::process::Signal;
use tokio::time::{sleep, timeout};
use tokio_util::task::AbortOnDropHandle;

use super::faults::wait_file;
use super::scenarios::{Case, Relay, WorkerProcess, attached, gone, isolated_test_command, tun_link, worker_after};
use super::{only_loopback, query_dns, route_snapshot, route_uses, spawn_source, tun_fd_count};
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::{
    codec,
    message::{Attached, Hello, Message},
};
use crate::common::unix::{listener::Listener, seqpacket::Seqpacket};
use crate::test_kit::network::main_route;
use crate::test_kit::support::logs::{event_after, log_offset};
use crate::test_kit::support::process::namespace;
use crate::test_kit::support::process::sink::Role;
use crate::test_kit::support::time::POLL_INTERVAL;

fn hello(sequence: u64) -> Message {
    Message::Hello(Hello {
        attach_seq: sequence,
        session_name: "unnamed".into(),
        interface: "tun0".into(),
        mtu: 1400,
        ipv4_cidr: "198.18.0.1/32".into(),
    })
}

async fn check_data(handle: &Handle, segment: &str) -> String {
    let link = tun_link(handle).await;
    let addresses: Vec<_> = handle
        .address()
        .get()
        .set_link_index_filter(link.header.index)
        .execute()
        .try_collect()
        .await
        .unwrap();
    assert!(addresses.iter().any(|address| {
        address.header.prefix_len == 32
            && address
                .attributes
                .contains(&AddressAttribute::Local("198.18.0.1".parse().unwrap()))
    }));
    assert_eq!(
        route_snapshot(handle)
            .await
            .iter()
            .filter(|r| main_route(r) && route_uses(r, link.header.index))
            .count(),
        3
    );
    assert!(
        segment
            .parse::<Ipv4Cidr>()
            .unwrap()
            .contains(query_dns("session.invalid").await)
    );
    link.attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::IfAlias(alias) => Some(alias),
            _ => None,
        })
        .expect("missing TUN token")
}

pub(in crate::test_kit) async fn peer(directory: &Path) {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let _netlink = AbortOnDropHandle::new(tokio::spawn(connection));
    only_loopback(&handle).await;
    super::verify_tun_device();
    let mut source = spawn_source(directory);
    assert_eq!(namespace(source.pid()), namespace(std::process::id()));
    attached(&source, 1).await;
    let index = tun_link(&handle).await.header.index;
    let token = check_data(&handle, "100.112.0.0/16").await;
    assert_eq!(tun_fd_count(source.pid()), 0);
    fs::write(directory.join("peer-token.tmp"), &token).unwrap();
    fs::rename(directory.join("peer-token.tmp"), directory.join("peer-token")).unwrap();
    for round in 0..3 {
        wait_file(&directory.join(format!("check-{round}"))).await;
        assert_eq!(check_data(&handle, "100.112.0.0/16").await, token);
        assert_eq!(tun_link(&handle).await.header.index, index);
        assert_eq!(super::scenarios::source_events(&source, "connecting"), 1);
        fs::write(directory.join(format!("checked-{round}")), "").unwrap();
    }
    wait_file(&directory.join("stop-peer")).await;
    source.stop(Signal::TERM).await;
    gone(&handle, index).await;
}

async fn check_peer(directory: &Path, round: u32) {
    fs::write(directory.join(format!("check-{round}")), "").unwrap();
    wait_file(&directory.join(format!("checked-{round}"))).await;
}

async fn busy(case: &Case) {
    let control = Seqpacket::connect(&case.control).await.unwrap();
    control.send_message(&hello(0), None).await.unwrap();
    assert!(matches!(control.receive_message().await.unwrap(), (Message::Error(error), None) if error.code == "BUSY"));
    assert!(control.receive_message().await.is_err());
}

// EOF is not a cross-thread semaphore barrier; allow a bounded interval for Session cleanup.
async fn available(case: &Case, sequence: u64) -> (Seqpacket, crate::common::protocol::message::Offer) {
    timeout(Duration::from_secs(5), async {
        loop {
            let control = Seqpacket::connect(&case.control).await.unwrap();
            control.send_message(&hello(sequence), None).await.unwrap();
            match control.receive_message().await.unwrap() {
                (Message::Offer(offer), None) => break (control, offer),
                (Message::Error(error), None) if error.code == "BUSY" => sleep(POLL_INTERVAL).await,
                other => panic!("unexpected admission result: {other:?}"),
            }
        }
    })
    .await
    .expect("session slot was not released")
}

pub(super) async fn exercise(root: &Path, handle: &Handle) {
    let case = Case::new(root, "sessions", true, "");
    case.configure("sink", |config| config["limits"]["max_sessions"] = 2.into());
    case.configure("source", |config| {
        config["session"]["default_name"] = "unnamed".into();
        config["recovery"]["initial_backoff_ms"] = 20.into();
        config["recovery"]["max_backoff_ms"] = 100.into();
        config["recovery"]["rejection_backoff_ms"] = 100.into();
    });
    let neighbor = Case::new(root, "neighbor", false, "");
    neighbor.configure("source", |config| {
        config["control"]["socket_path"] = case.control.to_str().unwrap().into();
        config["session"]["default_name"] = "unnamed".into();
    });
    let mut sink = case.sink().await;
    let mut listener = Listener::bind(&case.relay, 4).unwrap();
    let mut source = case.source();
    let relay = Relay::negotiate(&mut listener, &case, 0).await;
    let retained = relay.enqueue_attach().await;
    relay.acknowledge().await;
    attached(&source, 1).await;
    let first = check_data(handle, "100.112.0.0/16").await;
    let index = tun_link(handle).await.header.index;
    let pid = worker_after(sink.log(), 0).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let cursor = log_offset(sink.log());
    let mut peer = Role::launch(
        isolated_test_command("e2e_session_peer", &neighbor.directory),
        neighbor.directory.join("peer.log"),
    );
    wait_file(&neighbor.directory.join("peer-token")).await;
    assert_ne!(namespace(peer.pid()), namespace(std::process::id()));
    assert_ne!(namespace(peer.pid()), namespace(sink.pid()));
    let peer_token = fs::read_to_string(neighbor.directory.join("peer-token")).unwrap();
    assert_ne!(peer_token, first);
    let peer_pid = worker_after(sink.log(), cursor).await;
    let peer_worker = WorkerProcess::new(peer_pid, sink.pid());
    busy(&case).await;

    // Compatibility rejection on a separate connection must not disturb either active session.
    let incompatible = Seqpacket::connect(&case.control).await.unwrap();
    let mut packet = codec::encode(&hello(0)).unwrap();
    packet[4..6].copy_from_slice(&2_u16.to_be_bytes());
    incompatible.send(&packet, None).await.unwrap();
    assert!(incompatible.receive_message().await.is_err());
    assert_eq!(check_data(handle, "100.112.0.0/16").await, first);
    check_peer(&neighbor.directory, 0).await;

    let cursor = log_offset(source.log());
    process.kill();
    process.expect_exit().await;
    assert!(relay.sink.receive_message().await.is_err());
    drop(relay);
    event_after(
        source.log(),
        cursor,
        "old interface still present; waiting for removal",
        |_| true,
    )
    .await;
    // The admitted session has ended even though a test-owned copy retains its TUN.
    let (probe, offer) = available(&case, 0).await;
    assert_ne!(offer.interface_token, first);
    assert_ne!(offer.interface_token, peer_token);
    assert_eq!(offer.mapdns.active_cidr, "100.112.0.0/16");
    drop(probe);
    assert_eq!(tun_link(handle).await.header.index, index);
    check_peer(&neighbor.directory, 1).await;
    let cursor = log_offset(sink.log());
    drop(retained);
    gone(handle, index).await;
    let (relay, sequence) = Relay::negotiate_admitted(&mut listener, &case, 1).await;
    drop(relay.enqueue_attach().await);
    relay.acknowledge().await;
    attached(&source, 2).await;
    let segment = format!("100.{}.0.0/16", 112 + sequence % 16);
    assert_eq!(relay.offer().mapdns.active_cidr, segment);
    let second = check_data(handle, &segment).await;
    assert_ne!(second, first);
    let pid = worker_after(sink.log(), cursor).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;
    busy(&case).await;

    // An out-of-phase message in an established session ends only that session.
    relay
        .sink
        .send_message(&Message::Attached(Attached {}), None)
        .await
        .unwrap();
    assert!(relay.sink.receive_message().await.is_err());
    process.expect_exit().await;
    gone(handle, index).await;
    check_peer(&neighbor.directory, 2).await;
    let cursor = log_offset(sink.log());
    drop(relay);
    let (relay, sequence) = Relay::negotiate_admitted(&mut listener, &case, sequence + 1).await;
    drop(relay.enqueue_attach().await);
    relay.acknowledge().await;
    attached(&source, 3).await;
    let segment = format!("100.{}.0.0/16", 112 + sequence % 16);
    let third = check_data(handle, &segment).await;
    assert_ne!(third, second);
    let pid = worker_after(sink.log(), cursor).await;
    let process = WorkerProcess::new(pid, sink.pid());
    let index = tun_link(handle).await.header.index;

    // Stop the neighbor, then admit a lower-sequence client while the newer session remains active.
    fs::write(neighbor.directory.join("stop-peer"), "").unwrap();
    peer.expect_code(0).await;
    peer_worker.expect_exit().await;
    let (probe, offer) = available(&case, 0).await;
    assert_eq!(offer.mapdns.active_cidr, "100.112.0.0/16");
    assert_ne!(offer.interface_token, third);
    probe.send_message(&Message::Attached(Attached {}), None).await.unwrap();
    assert!(probe.receive_message().await.is_err());
    assert_eq!(check_data(handle, &segment).await, third);
    assert_eq!(tun_fd_count(pid), 1);
    assert_eq!(tun_fd_count(sink.pid()), 0);
    source.stop(Signal::TERM).await;
    drop(relay);
    process.expect_exit().await;
    gone(handle, index).await;
    sink.stop(Signal::TERM).await;
}
