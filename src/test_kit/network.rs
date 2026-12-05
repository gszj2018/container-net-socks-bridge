use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use rtnetlink::{LinkUnspec, RouteMessageBuilder};
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;

use crate::common::linux::tun;
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::message::{MapDnsOffer, Offer};
use crate::common::unix::seqpacket::Seqpacket;
use crate::source::config::SourceConfig;
use crate::source::network::{LinuxNetwork, Network};

const LIMIT: Duration = Duration::from_secs(5);

pub(super) fn verify_isolation(parent: u32) {
    let expected = std::env::var("CNET_SBR_TEST_PARENT_NETNS").expect("missing or invalid parent network namespace");
    // An environment value alone is not proof of isolation: verify the real parent too.
    assert_eq!(namespace(parent), expected, "invalid isolation handshake");
    assert_ne!(
        namespace(std::process::id()),
        expected,
        "isolation failed; refusing all network mutations"
    );
}

pub(super) fn namespace(pid: u32) -> String {
    let metadata = std::fs::metadata(format!("/proc/{pid}/ns/net")).expect("cannot inspect network namespace");
    format!("{}:{}", metadata.dev(), metadata.ino())
}

pub(super) async fn only_loopback(handle: &rtnetlink::Handle) -> u32 {
    let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
    assert_eq!(links.len(), 1, "namespace must contain only lo");
    assert!(links[0].attributes.contains(&LinkAttribute::IfName("lo".into())));
    links[0].header.index
}

pub(super) async fn route_snapshot(handle: &rtnetlink::Handle) -> Vec<RouteMessage> {
    handle
        .route()
        .get(RouteMessageBuilder::<std::net::Ipv4Addr>::new().build())
        .execute()
        .try_collect()
        .await
        .unwrap()
}

pub(super) fn main_route(route: &RouteMessage) -> bool {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(route.header.table))
        == u32::from(RouteHeader::RT_TABLE_MAIN)
}

fn has_route(actual: &[RouteMessage], expected: &RouteMessage) -> bool {
    actual.iter().any(|route| {
        main_route(route)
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

fn assert_generation_routes(actual: &[RouteMessage], index: u32, offer: &Offer) {
    let active: Ipv4Cidr = offer.mapdns.active_cidr.parse().unwrap();
    let dns: Ipv4Addr = offer.mapdns.address.parse().unwrap();
    for (destination, prefix) in [(Some(active.network()), active.prefix()), (Some(dns), 32), (None, 0)] {
        assert!(
            actual.iter().any(|route| {
                main_route(route)
                    && route.header.address_family == AddressFamily::Inet
                    && route.header.destination_prefix_length == prefix
                    && route.header.protocol == RouteProtocol::Static
                    && route.header.scope == RouteScope::Link
                    && route.header.kind == RouteType::Unicast
                    && route.attributes.contains(&RouteAttribute::Oif(index))
                    && destination.is_none_or(|address| {
                        route
                            .attributes
                            .contains(&RouteAttribute::Destination(RouteAddress::Inet(address)))
                    })
            }),
            "missing generation route: {destination:?}/{prefix} via ifindex {index}"
        );
    }
}

fn offer(sequence: u64) -> Offer {
    let pool: Ipv4Cidr = "100.64.0.0/10".parse().unwrap();
    let selection = pool.select_subnet(14, sequence).unwrap();
    Offer {
        interface_token: format!("test-network:{sequence}"),
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: pool.to_string(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: selection.slot,
            active_cidr: selection.subnet.to_string(),
        },
    }
}

pub(super) async fn exercise_network() {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let loopback = only_loopback(&handle).await;
    let mut config: SourceConfig = toml::from_str(include_str!("../../configs/source.toml")).unwrap();
    config.tun.name = "tun%d".into();
    let mut network = LinuxNetwork::new().unwrap();
    assert!(
        LinuxNetwork::new().is_err(),
        "second Source must not acquire this netns lock"
    );
    network.diagnose().await;

    let cancelled = offer(77);
    let cancelled_token = cancelled.interface_token.clone();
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
    let deadline = Instant::now() + LIMIT;
    let mut generation =
        tokio::time::timeout_at(deadline, network.create(&config, &first, first.interface_token.clone()))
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
        rustix::io::fcntl_getfd(generation.borrow_fd().unwrap())
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    tun::validate(generation.borrow_fd().unwrap(), &generation.name).unwrap();
    assert!(network.exists(&generation.token).await.unwrap());
    let mut occupied: SourceConfig = toml::from_str(include_str!("../../configs/source.toml")).unwrap();
    occupied.tun.name = generation.name.clone();
    let deadline = Instant::now() + LIMIT;
    assert!(
        tokio::time::timeout_at(deadline, network.create(&occupied, &first, "occupied-name".into()))
            .await
            .unwrap()
            .is_err()
    );
    assert_generation_routes(&route_snapshot(&handle).await, index, &first);
    handle
        .link()
        .change(LinkUnspec::new_with_index(index).name("renamed0").down().build())
        .execute()
        .await
        .unwrap();
    assert!(network.exists(&generation.token).await.unwrap());
    let (sender, receiver) = Seqpacket::pair().unwrap();
    tokio::time::timeout(LIMIT, sender.send(b"tun", Some(generation.borrow_fd().unwrap())))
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
    let deadline = Instant::now() + LIMIT;
    let mut next = tokio::time::timeout_at(
        deadline,
        network.create(&config, &second, second.interface_token.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(network.exists(&next.token).await.unwrap());
    assert!(!network.exists(&generation.token).await.unwrap());
    assert_generation_routes(&route_snapshot(&handle).await, next.index, &second);
    next.close_local();
    assert!(!network.exists(&next.token).await.unwrap());
    drop(network);

    // An external unicast DNS route must not be replaced. TUN destruction must preserve it.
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
    let token = first.interface_token.clone();
    let deadline = Instant::now() + LIMIT;
    let result = tokio::time::timeout_at(deadline, network.create(&config, &first, token.clone()))
        .await
        .unwrap();
    let Err(conflict) = result else {
        panic!("external DNS route must cause a configuration conflict")
    };
    assert_eq!(conflict.kind(), crate::common::error::ErrorKind::ResourceConflict);
    assert!(!network.exists(&token).await.unwrap());
    assert!(has_route(&route_snapshot(&handle).await, &foreign));
    handle.route().del(foreign).execute().await.unwrap();
}
