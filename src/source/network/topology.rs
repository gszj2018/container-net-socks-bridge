//! Startup-only diagnostics: expect only loopback, but never remove external objects or reject the topology.

use rtnetlink::IpVersion;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteProtocol};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};

use super::{links, query};
use crate::common::error::Result;

pub(super) async fn diagnose() -> Result<()> {
    let links = query::links().await?;
    let loopback = links
        .iter()
        .find(|link| links::name(link) == Some("lo"))
        .map(|link| link.header.index);
    for link in &links {
        if links::name(link) != Some("lo") {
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
            if !kernel_loopback {
                tracing::warn!(
                    ?route,
                    "unexpected route; may affect intended routing or provide an alternate exit"
                );
            }
        }
        for rule in query::rules(version).await? {
            if !standard_rule(&rule) {
                tracing::warn!(?rule, "nonstandard policy rule; may affect intended routing");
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
