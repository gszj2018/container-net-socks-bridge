use super::config::SinkConfig;
use crate::common::error::{Error, ErrorKind, Result};
use crate::common::mapdns::{CidrError, Ipv4Cidr};
use crate::common::protocol::message::{MapDnsOffer, Offer};

pub(crate) fn offer(config: &SinkConfig, interface_token: String, sequence: u64) -> Result<Offer> {
    let pool: Ipv4Cidr =
        config.mapdns.pool_cidr.parse().map_err(|error: CidrError| {
            Error::with_source(ErrorKind::InvalidConfiguration, error.to_string(), error)
        })?;
    let selected = pool
        .select_subnet(config.mapdns.subnet_prefix_len, sequence)
        .map_err(|error| Error::with_source(ErrorKind::InvalidConfiguration, error.to_string(), error))?;
    let offer = Offer {
        interface_token,
        mapdns: MapDnsOffer {
            address: config.mapdns.address.clone(),
            port: config.mapdns.port,
            pool_cidr: config.mapdns.pool_cidr.clone(),
            subnet_prefix_len: config.mapdns.subnet_prefix_len,
            cache_size: config.mapdns.cache_size,
            slot: selected.slot,
            active_cidr: selected.subnet.to_string(),
        },
    };
    offer
        .validate()
        .map_err(|message| Error::new(ErrorKind::InvalidOutgoingMessage, message))?;
    Ok(offer)
}
