//! Diagnostics only: never remove external routes or reject a non-target topology.

use std::io;

use rtnetlink::IpVersion;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteProtocol};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};

use super::{links, query};
use crate::common::protocol::message::Offer;

pub(super) async fn diagnose(offer: Option<&Offer>) -> io::Result<()> {
    let links = query::links().await?;
    let loopback = links
        .iter()
        .find(|link| links::name(link) == Some("lo"))
        .map(|link| link.header.index);
    let owned: Vec<u32> = links
        .iter()
        .filter(|link| links::token(link).is_some_and(|token| token.starts_with("cnet-sbr:")))
        .map(|link| link.header.index)
        .collect();
    for link in &links {
        if links::name(link) != Some("lo") && !owned.contains(&link.header.index) {
            tracing::warn!(?link, "unexpected interface; an alternate exit may exist");
        }
    }
    for version in [IpVersion::V4, IpVersion::V6] {
        for route in query::routes(version.clone()).await? {
            let oif = route.attributes.iter().find_map(|attribute| match attribute {
                RouteAttribute::Oif(index) => Some(*index),
                _ => None,
            });
            let via_loopback = oif.is_some() && oif == loopback;
            let via_owned = oif.is_some_and(|index| owned.contains(&index));
            let kernel_loopback = via_loopback
                && route.header.protocol == RouteProtocol::Kernel
                && route.attributes.iter().any(|attribute| {
                    if let RouteAttribute::Destination(destination) = attribute {
                        match destination {
                            RouteAddress::Inet(address) => address.is_loopback(),
                            RouteAddress::Inet6(address) => address.is_loopback(),
                            _ => false,
                        }
                    } else {
                        false
                    }
                });
            if !via_owned && !kernel_loopback {
                tracing::warn!(?route, mapdns = ?offer.map(|offer| &offer.mapdns), "external route may override DNS, mapped-subnet routing or the intended exit");
            }
        }
        for rule in query::rules(version).await? {
            if !standard_rule(&rule) {
                tracing::warn!(?rule, "external policy rule may bypass intended routes");
            }
        }
    }
    Ok(())
}

fn standard_rule(rule: &RuleMessage) -> bool {
    if rule.header.src_len != 0
        || rule.header.dst_len != 0
        || rule.header.tos != 0
        || !rule.header.flags.is_empty()
        || rule.header.action != RuleAction::ToTable
    {
        return false;
    }
    let mut priority = 0;
    let mut table = u32::from(rule.header.table);
    for attribute in &rule.attributes {
        match attribute {
            RuleAttribute::Priority(value) => priority = *value,
            RuleAttribute::Table(value) => table = *value,
            RuleAttribute::Protocol(_) => (),
            _ => return false,
        }
    }
    matches!((priority, table), (0, 255) | (32766, 254) | (32767, 253))
}
