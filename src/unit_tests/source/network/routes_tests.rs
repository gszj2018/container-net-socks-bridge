use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteScope};

use super::plan;
use crate::common::protocol::message::{MapDnsOffer, Offer};

fn offer() -> Offer {
    Offer {
        interface_token: "current-session".into(),
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: "100.64.0.0/10".into(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: 0,
            active_cidr: "100.64.0.0/14".into(),
        },
    }
}

#[test]
fn route_planning_targets_the_active_subnet_dns_and_default_via_the_tun() {
    let routes = plan(12, &offer()).unwrap();
    for route in &routes {
        assert!(route.attributes.contains(&RouteAttribute::Oif(12)));
        assert_eq!(route.header.scope, RouteScope::Link);
    }
    assert_eq!(routes[0].header.destination_prefix_length, 14);
    assert!(
        routes[0]
            .attributes
            .contains(&RouteAttribute::Destination(RouteAddress::Inet(
                "100.64.0.0".parse().unwrap()
            )))
    );
    assert!(
        routes[1]
            .attributes
            .contains(&RouteAttribute::Destination(RouteAddress::Inet(
                "198.18.0.2".parse().unwrap()
            )))
    );
    assert_eq!(routes[1].header.destination_prefix_length, 32);
    assert_eq!(routes[2].header.destination_prefix_length, 0);
    let mut fallback = offer();
    fallback.mapdns.subnet_prefix_len = 10;
    fallback.mapdns.active_cidr = fallback.mapdns.pool_cidr.clone();
    let routes = plan(13, &fallback).unwrap();
    assert_eq!(routes[0].header.destination_prefix_length, 10);
    assert!(plan(0, &fallback).is_err());
}
