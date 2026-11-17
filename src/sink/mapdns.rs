use std::io;

use super::config::SinkConfig;
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::message::{MapDnsOffer, Offer, SessionKey};

pub(super) fn offer(config: &SinkConfig, session: SessionKey, sequence: u64) -> io::Result<Offer> {
    let pool: Ipv4Cidr = config
        .mapdns
        .pool_cidr
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let selected = pool
        .select_subnet(config.mapdns.subnet_prefix_len, sequence)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let offer = Offer {
        session,
        mapdns: MapDnsOffer {
            address: config.mapdns.address.clone(),
            port: config.mapdns.port,
            pool_cidr: config.mapdns.pool_cidr.clone(),
            subnet_prefix_len: config.mapdns.subnet_prefix_len,
            cache_size: config.mapdns.cache_size,
            slot: selected.slot,
            active_cidr: selected.subnet.to_string(),
        },
        heartbeat_interval_ms: config.session.heartbeat_interval_ms,
        lease_timeout_ms: config.session.lease_timeout_ms,
    };
    offer
        .validate()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    Ok(offer)
}
