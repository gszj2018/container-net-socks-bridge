//! Pure planning of interface-bound routes. Non-mapped traffic policy belongs to the SOCKS5 server.

use std::net::Ipv4Addr;

use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::route::{RouteMessage, RouteScope};

use crate::common::error::{Error, ErrorKind, Result};
use crate::common::protocol::message::Offer;

#[cfg(test)]
#[path = "../../unit_tests/source/network/routes_tests.rs"]
mod tests;

pub fn plan(index: u32, offer: &Offer) -> Result<Vec<RouteMessage>> {
    if index == 0 {
        return Err(Error::new(ErrorKind::InvalidArgument, "invalid route output interface"));
    }
    let policy = offer
        .validate_for_sequence(offer.mapdns.slot)
        .map_err(|error| Error::new(ErrorKind::InvalidArgument, error))?;
    let (active, dns) = (policy.active, policy.dns);
    let base = || {
        RouteMessageBuilder::<Ipv4Addr>::new()
            .output_interface(index)
            .scope(RouteScope::Link)
    };
    Ok(vec![
        base().destination_prefix(active.network(), active.prefix()).build(),
        base().destination_prefix(dns, 32).build(),
        base().build(),
    ])
}
