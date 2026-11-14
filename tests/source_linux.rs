#![cfg(target_os = "linux")]

//! Opt-in test. All mutations run in an exec-created network namespace, never the test runner's namespace.

use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use container_net_socks_bridge::common::protocol::message::{MapDnsOffer, Offer, SessionKey};
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use container_net_socks_bridge::source::config::SourceConfig;
use container_net_socks_bridge::source::network::{LinuxNetwork, Network, routes};
use container_net_socks_bridge::source::session::interface_token;
use futures_util::TryStreamExt;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::route::{RouteAttribute, RouteMessage, RouteScope};
use rtnetlink::{LinkUnspec, RouteMessageBuilder};
use tokio::time::Instant as TokioInstant;

const LIMIT: Duration = Duration::from_secs(5);
const PARENT_NAMESPACE: &str = "CNET_SBR_P2_TEST_PARENT_NETNS";

fn namespace() -> String {
    let metadata = std::fs::metadata("/proc/self/ns/net").unwrap();
    format!("{}:{}", metadata.dev(), metadata.ino())
}

fn parent_namespace() -> String {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let parent: u32 = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let metadata = std::fs::metadata(format!("/proc/{parent}/ns/net")).unwrap();
    format!("{}:{}", metadata.dev(), metadata.ino())
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires unshare --net, /dev/net/tun and CAP_NET_ADMIN; mutates only a verified child netns"]
fn linux_network_in_isolated_namespace() {
    if let Ok(parent) = std::env::var(PARENT_NAMESPACE) {
        // An inherited environment variable alone is not proof of isolation: verify the real parent too.
        assert_eq!(parent_namespace(), parent, "invalid isolation handshake");
        assert_ne!(namespace(), parent, "isolation failed; refusing all network mutations");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(30), exercise_network())
                    .await
                    .unwrap();
            });
        return;
    }
    let mut child = ChildGuard(
        Command::new("unshare")
            .args(["--net", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "linux_network_in_isolated_namespace",
                "--ignored",
                "--nocapture",
            ])
            .env(PARENT_NAMESPACE, namespace())
            .spawn()
            .expect("unshare is required; no fallback is allowed"),
    );
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "isolated Linux test failed: {status}");
            break;
        }
        assert!(Instant::now() < deadline, "isolated Linux test exceeded its deadline");
        std::thread::sleep(Duration::from_millis(20));
    }
}

async fn route_snapshot(handle: &rtnetlink::Handle) -> Vec<RouteMessage> {
    handle
        .route()
        .get(RouteMessageBuilder::<std::net::Ipv4Addr>::new().build())
        .execute()
        .try_collect()
        .await
        .unwrap()
}

fn has_route(actual: &[RouteMessage], expected: &RouteMessage) -> bool {
    actual.iter().any(|route| {
        let table = route
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Table(table) => Some(*table),
                _ => None,
            })
            .unwrap_or(u32::from(route.header.table));
        table == 254
            && route.header.address_family == expected.header.address_family
            && route.header.destination_prefix_length == expected.header.destination_prefix_length
            && route.header.protocol == expected.header.protocol
            && route.header.scope == expected.header.scope
            && route.header.kind == expected.header.kind
            && expected
                .attributes
                .iter()
                .all(|attribute| route.attributes.contains(attribute))
    })
}

fn offer(sequence: u64) -> Offer {
    let pool: container_net_socks_bridge::common::mapdns::Ipv4Cidr = "100.64.0.0/10".parse().unwrap();
    let selection = pool.select_subnet(14, sequence).unwrap();
    Offer {
        session: SessionKey {
            sink_epoch: [1; 16],
            session_id: sequence + 1,
        },
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: pool.to_string(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: selection.slot,
            active_cidr: selection.subnet.to_string(),
        },
        heartbeat_interval_ms: 2000,
        lease_timeout_ms: 6000,
    }
}

async fn exercise_network() {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let driver = tokio::spawn(connection);
    let initial: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
    assert_eq!(initial.len(), 1, "new namespace must contain only lo");
    assert!(initial[0].attributes.contains(&LinkAttribute::IfName("lo".into())));
    let mut config = SourceConfig::default();
    config.tun.name = "tun%d".into();
    let mut network = LinuxNetwork::new().unwrap();
    assert!(
        LinuxNetwork::new().is_err(),
        "second Source must not acquire this netns lock"
    );
    network.diagnose().await;

    let cancelled = offer(77);
    let cancelled_token = interface_token(&cancelled.session);
    {
        let mut creation = Box::pin(network.create(&config, &cancelled, cancelled_token.clone()));
        // The first poll must synchronously create the TUN before awaiting a netlink response.
        assert!(futures_util::poll!(creation.as_mut()).is_pending());
        let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
        assert_eq!(links.len(), 2, "TUN must exist while configuration is pending");
    }
    assert!(!network.exists(&cancelled_token).await.unwrap());
    let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
    assert_eq!(links.len(), 1, "cancelling creation must close its local TUN FD");

    let first = offer(0);
    let deadline = TokioInstant::now() + LIMIT;
    let mut generation = tokio::time::timeout_at(
        deadline,
        network.create(&config, &first, interface_token(&first.session)),
    )
    .await
    .unwrap()
    .unwrap();
    let index = generation.index;
    let created = handle
        .link()
        .get()
        .match_name(generation.name.clone())
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        index, created.header.index,
        "creation must return the kernel interface index"
    );
    assert!(
        rustix::io::fcntl_getfd(generation.fd.as_ref().unwrap())
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    container_net_socks_bridge::common::linux::tun::validate(generation.fd.as_ref().unwrap().as_fd(), &generation.name)
        .unwrap();
    assert!(network.exists(&generation.token).await.unwrap());
    let mut occupied = SourceConfig::default();
    occupied.tun.name = generation.name.clone();
    let deadline = TokioInstant::now() + LIMIT;
    assert!(
        tokio::time::timeout_at(deadline, network.create(&occupied, &first, "occupied-name".into()))
            .await
            .unwrap()
            .is_err()
    );
    let planned = routes::plan(index, &first).unwrap();
    let actual = route_snapshot(&handle).await;
    for route in &planned {
        assert!(has_route(&actual, route), "missing route: {route:?}");
    }
    handle
        .link()
        .change(LinkUnspec::new_with_index(index).name("renamed0").down().build())
        .execute()
        .await
        .unwrap();
    assert!(network.exists(&generation.token).await.unwrap());
    let (sender, receiver) = Seqpacket::pair().unwrap();
    tokio::time::timeout(
        LIMIT,
        sender.send(b"tun", Some(generation.fd.as_ref().unwrap().as_fd())),
    )
    .await
    .unwrap()
    .unwrap();
    generation.close_local();
    assert!(
        network.exists(&generation.token).await.unwrap(),
        "queued right must retain TUN"
    );
    let (_, rights) = tokio::time::timeout(LIMIT, receiver.receive()).await.unwrap().unwrap();
    assert!(network.exists(&generation.token).await.unwrap());
    drop(rights);
    assert!(!network.exists(&generation.token).await.unwrap());
    assert!(
        !route_snapshot(&handle)
            .await
            .iter()
            .any(|route| route.attributes.contains(&RouteAttribute::Oif(index)))
    );
    let second = offer(1);
    let deadline = TokioInstant::now() + LIMIT;
    let mut next = tokio::time::timeout_at(
        deadline,
        network.create(&config, &second, interface_token(&second.session)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(network.exists(&next.token).await.unwrap());
    assert!(!network.exists(&generation.token).await.unwrap());
    let actual = route_snapshot(&handle).await;
    for route in &routes::plan(next.index, &second).unwrap() {
        assert!(has_route(&actual, route), "missing next-generation route: {route:?}");
    }
    next.close_local();
    assert!(!network.exists(&next.token).await.unwrap());
    drop(network);

    // An external unicast DNS route must not be replaced. TUN destruction must preserve it.
    let loopback = initial[0].header.index;
    handle
        .link()
        .change(LinkUnspec::new_with_index(loopback).up().build())
        .execute()
        .await
        .unwrap();
    let foreign = RouteMessageBuilder::<std::net::Ipv4Addr>::new()
        .destination_prefix("198.18.0.2".parse().unwrap(), 32)
        .output_interface(loopback)
        .scope(RouteScope::Link)
        .build();
    handle.route().add(foreign.clone()).execute().await.unwrap();
    let mut network = LinuxNetwork::new().unwrap();
    let token = interface_token(&first.session);
    let deadline = TokioInstant::now() + LIMIT;
    let result = tokio::time::timeout_at(deadline, network.create(&config, &first, token.clone()))
        .await
        .unwrap();
    let Err(conflict) = result else {
        panic!("external DNS route must cause a configuration conflict")
    };
    assert_eq!(conflict.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(!network.exists(&token).await.unwrap());
    assert!(has_route(&route_snapshot(&handle).await, &foreign));
    handle.route().del(foreign).execute().await.unwrap();
    driver.abort();
}
