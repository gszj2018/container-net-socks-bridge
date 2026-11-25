use std::net::Ipv4Addr;

use serde::Serialize;

use super::validate_config;
use crate::common::error::{Error, ErrorKind, Result};
use crate::common::mapdns::{CidrError, Ipv4Cidr};
use crate::common::protocol::message::Offer;
use crate::sink::config::{SinkConfig, validate_mapdns, validate_proxy};

#[cfg(test)]
#[path = "../../unit_tests/sink/worker/engine_tests.rs"]
mod tests;

pub(crate) struct EngineConfig {
    mtu: u32,
    proxy_address: String,
    proxy_port: u16,
    udp_mode: String,
    username: Option<String>,
    password: Option<String>,
    dns_address: String,
    dns_port: u16,
    active_cidr: String,
    cache_size: u32,
}

#[derive(Serialize)]
struct YamlConfig<'a> {
    tunnel: Tunnel,
    socks5: Proxy<'a>,
    mapdns: Dns<'a>,
    misc: Misc,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Tunnel {
    mtu: u32,
    multi_queue: bool,
    icmp: &'static str,
}

#[derive(Serialize)]
struct Proxy<'a> {
    address: &'a str,
    port: u16,
    udp: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Dns<'a> {
    address: &'a str,
    port: u16,
    network: Ipv4Addr,
    netmask: Ipv4Addr,
    cache_size: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Misc {
    log_file: &'static str,
    log_level: &'static str,
}

impl EngineConfig {
    pub(crate) fn new(config: &SinkConfig, offer: &Offer, mtu: u32) -> Self {
        Self {
            mtu,
            proxy_address: config.socks5.address.clone(),
            proxy_port: config.socks5.port,
            udp_mode: config.socks5.udp_mode.clone(),
            username: config.socks5.username.clone(),
            password: config.socks5.password.clone(),
            dns_address: offer.mapdns.address.clone(),
            dns_port: offer.mapdns.port,
            active_cidr: offer.mapdns.active_cidr.clone(),
            cache_size: offer.mapdns.cache_size,
        }
    }

    pub(crate) fn yaml(&self) -> Result<String> {
        let invalid = |error| {
            Error::with_source(
                ErrorKind::InvalidWorkerConfiguration,
                "invalid worker engine configuration",
                error,
            )
        };
        let subnet: Ipv4Cidr = self.active_cidr.parse().map_err(|error: CidrError| {
            Error::with_source(ErrorKind::InvalidWorkerConfiguration, "invalid worker subnet", error)
        })?;
        validate_proxy(
            &self.proxy_address,
            self.proxy_port,
            &self.udp_mode,
            self.username.as_deref(),
            self.password.as_deref(),
        )
        .map_err(invalid)?;
        let dns = self.dns_address.parse().map_err(|error| {
            Error::with_source(
                ErrorKind::InvalidWorkerConfiguration,
                "invalid worker engine configuration",
                error,
            )
        })?;
        validate_mapdns(dns, self.dns_port, subnet, subnet.prefix(), self.cache_size).map_err(invalid)?;
        if !(576..=65535).contains(&self.mtu) {
            return Err(Error::new(ErrorKind::InvalidWorkerConfiguration, "invalid worker MTU"));
        }
        let model = YamlConfig {
            tunnel: Tunnel {
                mtu: self.mtu,
                multi_queue: false,
                icmp: "off",
            },
            socks5: Proxy {
                address: &self.proxy_address,
                port: self.proxy_port,
                udp: &self.udp_mode,
                username: self.username.as_deref(),
                password: self.password.as_deref(),
            },
            mapdns: Dns {
                address: &self.dns_address,
                port: self.dns_port,
                network: subnet.network(),
                netmask: subnet.netmask(),
                cache_size: self.cache_size,
            },
            misc: Misc {
                log_file: "stderr",
                log_level: "warn",
            },
        };
        let yaml = yaml_serde::to_string(&model).map_err(|_| {
            Error::new(
                ErrorKind::InvalidWorkerConfiguration,
                "cannot serialize worker configuration",
            )
        })?;
        validate_config(&yaml)?;
        Ok(yaml)
    }
}
