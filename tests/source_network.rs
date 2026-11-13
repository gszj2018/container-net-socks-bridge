#![cfg(target_os = "linux")]

use std::time::Duration;

use container_net_socks_bridge::common::protocol::message::{MapDnsOffer, Offer, SessionKey};
use container_net_socks_bridge::source::network::links::contains_token;
use container_net_socks_bridge::source::network::{netlink_error, routes};
use container_net_socks_bridge::source::recovery::Backoff;
use container_net_socks_bridge::source::session::{AttachSequence, PolicyBinding, interface_token};
use rtnetlink::LinkUnspec;
use rtnetlink::packet_core::ErrorMessage;
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteScope};

fn offer() -> Offer {
    Offer {
        session: SessionKey {
            sink_epoch: [7; 16],
            session_id: 1,
        },
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: "100.64.0.0/10".into(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: 0,
            active_cidr: "100.64.0.0/14".into(),
        },
        heartbeat_interval_ms: 2000,
        lease_timeout_ms: 6000,
    }
}

fn link(index: u32, name: &str, token: Option<&str>, up: bool) -> LinkMessage {
    let mut builder = LinkUnspec::new_with_index(index).name(name);
    if let Some(token) = token {
        builder = builder.alias(token);
    }
    if up {
        builder.up().build()
    } else {
        builder.down().build()
    }
}

#[test]
fn token_lookup_scans_all_interfaces_including_a_renamed_down_link() {
    let token = interface_token(&offer().session);
    let mut links = vec![
        link(1, "lo", None, true),
        link(12, "tun0", Some("other-session"), true),
        link(99, "renamed0", Some(&token), false),
    ];
    assert!(contains_token(&links, &token));
    links[2]
        .attributes
        .retain(|attribute| !matches!(attribute, LinkAttribute::IfAlias(_)));
    assert!(!contains_token(&links, &token));
    // Any interface bearing the token counts, even if it is not named like the created TUN.
    links[0].attributes.push(LinkAttribute::IfAlias(token.clone()));
    assert!(contains_token(&links, &token));
}

#[test]
fn token_lookup_requires_an_exact_current_session_match_without_a_prior_observation() {
    let old = offer().session;
    let mut current = old.clone();
    current.session_id += 1;
    let old_token = interface_token(&old);
    let token = interface_token(&current);
    let links = [
        link(12, "tun0", Some(&old_token), true),
        link(13, "other0", Some(&format!("{token}-suffix")), true),
    ];
    assert!(!contains_token(&links, &token));
    assert!(!contains_token(&[], &token));
    assert!(contains_token(&[link(100, "new0", Some(&token), true)], &token));
}

#[test]
fn netlink_errors_preserve_kernel_errno() {
    use std::io;
    use std::num::NonZeroI32;

    for (errno, kind) in [
        (rustix::io::Errno::EXIST, io::ErrorKind::AlreadyExists),
        (rustix::io::Errno::ACCESS, io::ErrorKind::PermissionDenied),
    ] {
        let mut message = ErrorMessage::default();
        message.code = NonZeroI32::new(-errno.raw_os_error());
        let error = netlink_error(rtnetlink::Error::NetlinkError(message));
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), Some(errno.raw_os_error()));
    }
}

#[test]
fn route_planning_targets_the_active_subnet_dns_and_default_via_the_tun() {
    let plan = routes::plan(12, &offer()).unwrap();
    for route in &plan {
        assert!(route.attributes.contains(&RouteAttribute::Oif(12)));
        assert_eq!(route.header.scope, RouteScope::Link);
    }
    assert_eq!(plan[0].header.destination_prefix_length, 14);
    assert!(
        plan[0]
            .attributes
            .contains(&RouteAttribute::Destination(RouteAddress::Inet(
                "100.64.0.0".parse().unwrap()
            )))
    );
    assert!(
        plan[1]
            .attributes
            .contains(&RouteAttribute::Destination(RouteAddress::Inet(
                "198.18.0.2".parse().unwrap()
            )))
    );
    assert_eq!(plan[1].header.destination_prefix_length, 32);
    assert_eq!(plan[2].header.destination_prefix_length, 0);
    let mut fallback = offer();
    fallback.mapdns.subnet_prefix_len = 10;
    fallback.mapdns.active_cidr = fallback.mapdns.pool_cidr.clone();
    let plan = routes::plan(13, &fallback).unwrap();
    assert_eq!(plan[0].header.destination_prefix_length, 10);
    assert!(routes::plan(0, &fallback).is_err());
}

#[test]
fn generation_count_consumes_connections_without_rollback_and_rejects_overflow() {
    let mut sequence = AttachSequence::default();
    assert_eq!(sequence.connected().unwrap(), 0);
    assert_eq!(sequence.connected().unwrap(), 1);
    assert_eq!(sequence.connected().unwrap(), 2);
    assert_eq!(AttachSequence::default().connected().unwrap(), 0);
    assert!(AttachSequence::from_last(u64::MAX).connected().is_err());
}

#[test]
fn bound_policy_allows_new_sessions_and_slots_but_rejects_strategy_changes() {
    let mut binding = PolicyBinding::default();
    let mut next = offer();
    binding.accept(&next).unwrap();
    next.session.session_id += 1;
    next.mapdns.slot = 1;
    next.mapdns.active_cidr = "100.68.0.0/14".into();
    next.validate().unwrap();
    binding.accept(&next).unwrap();
    next.mapdns.cache_size += 1;
    assert!(binding.accept(&next).is_err());
}

#[test]
fn retry_jitter_caps_rejection_delay_and_stable_reset_are_bounded() {
    let mut backoff = Backoff::new(200, 10000, 30000);
    assert_eq!(backoff.next_delay(0, false), Duration::ZERO);
    assert_eq!(backoff.next_delay(u64::MAX, false), Duration::from_millis(400));
    for _ in 0..100 {
        assert!(backoff.next_delay(u64::MAX, false) <= Duration::from_millis(10000));
    }
    assert_eq!(backoff.next_delay(u64::MAX, true), Duration::from_millis(40000));
    backoff.stable();
    assert_eq!(backoff.next_delay(u64::MAX, false), Duration::from_millis(200));
}
