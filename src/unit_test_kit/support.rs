use serde::de::DeserializeOwned;

use crate::common::protocol::message::{MapDnsOffer, Offer};
#[cfg(feature = "sink")]
use crate::sink::{config::SinkConfig, mapdns, worker::engine::EngineConfig};

pub(crate) fn parse_fixture<T: DeserializeOwned>(example: &str, overrides: &str) -> Result<T, toml::de::Error> {
    let mut base: toml::Table = toml::from_str(example).expect("invalid example fixture");
    let patch: toml::Table = toml::from_str(overrides)?;
    for (key, value) in patch {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(existing)), toml::Value::Table(fields)) => existing.extend(fields),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
    base.try_into()
}

pub(crate) fn offer(interface_token: String) -> Offer {
    Offer {
        interface_token,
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

pub(crate) fn offered_policy() -> Offer {
    Offer {
        interface_token: "test-interface".into(),
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: "100.64.0.0/10".into(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: 1,
            active_cidr: "100.68.0.0/14".into(),
        },
    }
}

#[cfg(feature = "sink")]
pub(crate) fn parse(input: &str) -> Result<SinkConfig, toml::de::Error> {
    parse_fixture(include_str!("../../configs/sink.toml"), input)
}

#[cfg(feature = "sink")]
pub(crate) fn example_config() -> SinkConfig {
    toml::from_str(include_str!("../../configs/sink.toml")).unwrap()
}

#[cfg(feature = "sink")]
pub(crate) fn engine(config: &SinkConfig, sequence: u64, mtu: u32) -> EngineConfig {
    let offer = mapdns::offer(config, "test-worker".into(), sequence).unwrap();
    EngineConfig::new(config, &offer, mtu)
}
