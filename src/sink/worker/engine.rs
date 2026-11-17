use std::io;
use std::net::Ipv4Addr;

use serde::Serialize;

use super::validate_config;
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::message::Offer;
use crate::sink::config::SinkConfig;

pub(crate) struct EngineConfig {
    pub mtu: u32,
    pub proxy_address: String,
    pub proxy_port: u16,
    pub udp_mode: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub dns_address: String,
    pub dns_port: u16,
    pub active_cidr: String,
    pub cache_size: u32,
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

    pub(crate) fn yaml(&self) -> io::Result<String> {
        let mut config = SinkConfig::default();
        config.socks5.address = self.proxy_address.clone();
        config.socks5.port = self.proxy_port;
        config.socks5.udp_mode = self.udp_mode.clone();
        config.socks5.username = self.username.clone();
        config.socks5.password = self.password.clone();
        config.mapdns.address = self.dns_address.clone();
        config.mapdns.port = self.dns_port;
        config.mapdns.pool_cidr = self.active_cidr.clone();
        let subnet: Ipv4Cidr = self
            .active_cidr
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid worker subnet"))?;
        config.mapdns.subnet_prefix_len = subnet.prefix();
        config.mapdns.cache_size = self.cache_size;
        config
            .validate()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid worker engine configuration"))?;
        if !(576..=65535).contains(&self.mtu) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid worker MTU"));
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
        let yaml = yaml_serde::to_string(&model)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cannot serialize worker configuration"))?;
        validate_config(&yaml)?;
        Ok(yaml)
    }
}
