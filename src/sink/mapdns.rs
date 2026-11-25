use super::config::SinkConfig;
use crate::common::error::{Error, ErrorKind, Result};
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::message::{MapDnsOffer, Offer};

pub(crate) fn offer(config: &SinkConfig, interface_token: String, sequence: u64) -> Result<Offer> {
    let pool = config
        .mapdns
        .pool_cidr
        .parse::<Ipv4Cidr>()
        .map_err(Error::map_source(ErrorKind::InvalidConfiguration))?;
    let selected = pool
        .select_subnet(config.mapdns.subnet_prefix_len, sequence)
        .map_err(Error::map_source(ErrorKind::InvalidConfiguration))?;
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
        .map_err(Error::map_message(ErrorKind::InvalidOutgoingMessage))?;
    Ok(offer)
}
