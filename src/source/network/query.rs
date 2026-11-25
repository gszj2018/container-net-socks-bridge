//! On-demand queries through rtnetlink's high-level Handle API.

use std::net::{Ipv4Addr, Ipv6Addr};

use futures_util::TryStreamExt;
use rtnetlink::packet_route::link::LinkMessage;
use rtnetlink::packet_route::route::RouteMessage;
use rtnetlink::packet_route::rule::RuleMessage;
use rtnetlink::{IpVersion, RouteMessageBuilder};
use tokio_util::task::AbortOnDropHandle;

use super::netlink_error;
use crate::common::error::Result;

pub(super) async fn links() -> Result<Vec<LinkMessage>> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    handle.link().get().execute().try_collect().await.map_err(netlink_error)
}

pub(super) async fn routes(version: IpVersion) -> Result<Vec<RouteMessage>> {
    let request = match version {
        IpVersion::V4 => RouteMessageBuilder::<Ipv4Addr>::new().build(),
        IpVersion::V6 => RouteMessageBuilder::<Ipv6Addr>::new().build(),
    };
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    handle
        .route()
        .get(request)
        .execute()
        .try_collect()
        .await
        .map_err(netlink_error)
}

pub(super) async fn rules(version: IpVersion) -> Result<Vec<RuleMessage>> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    handle
        .rule()
        .get(version)
        .execute()
        .try_collect()
        .await
        .map_err(netlink_error)
}
