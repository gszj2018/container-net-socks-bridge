use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::str::FromStr;

use serde::Deserialize;

use crate::common::config::{ConfigError, FileConfig, is_unicast_ipv4, validate_socket_path, validate_timeout};
use crate::common::mapdns::Ipv4Cidr;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkConfig {
    pub version: u32,
    pub control: Control,
    pub instance: Instance,
    pub limits: Limits,
    pub socks5: Socks5,
    pub mapdns: MapDns,
    pub shutdown: Shutdown,
    pub watchdog: Watchdog,
    pub logging: Logging,
}

impl FileConfig for SinkConfig {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub socket_path: PathBuf,
    pub socket_mode: u32,
    pub socket_gid: Option<u32>,
    pub listen_backlog: u32,
    pub handshake_timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub lock_path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_sessions: u32,
    pub max_pending_handshakes: u32,
    pub tun_mtu_min: u32,
    pub tun_mtu_max: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5 {
    pub address: String,
    pub port: u16,
    pub udp_mode: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapDns {
    pub address: String,
    pub port: u16,
    pub auto_resolv_conf_path: Option<PathBuf>,
    pub pool_cidr: String,
    pub subnet_prefix_len: u8,
    pub cache_size: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shutdown {
    pub drain_timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watchdog {
    pub task_panic_threshold: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logging {
    pub level: String,
    pub format: String,
}

impl SinkConfig {
    /// Validate Source metadata against this sink's admission and mapdns policy before offering a session.
    pub fn validate_hello(&self, hello: &crate::common::protocol::message::Hello) -> Result<(), ConfigError> {
        hello
            .validate()
            .map_err(|message| ConfigError::Invalid(message.into()))?;
        let invalid = || ConfigError::Invalid("HELLO conflicts with sink MTU or mapdns policy".into());
        let local: Ipv4Addr = hello
            .ipv4_cidr
            .split_once('/')
            .ok_or_else(invalid)?
            .0
            .parse()
            .map_err(|_| invalid())?;
        let dns: Ipv4Addr = self.mapdns.address.parse().map_err(|_| invalid())?;
        let pool: Ipv4Cidr = self.mapdns.pool_cidr.parse().map_err(|_| invalid())?;
        if hello.mtu < self.limits.tun_mtu_min
            || hello.mtu > self.limits.tun_mtu_max
            || local == dns
            || pool.contains(local)
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |message: &str| ConfigError::Invalid(message.into());
        if self.version != 1 {
            return Err(invalid("unsupported configuration version"));
        }
        validate_socket_path(&self.control.socket_path)?;
        if !self.instance.lock_path.is_absolute() || self.instance.lock_path.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Err(invalid("invalid lock path"));
        }
        if ![0o600, 0o660].contains(&self.control.socket_mode)
            || self.control.socket_gid == Some(u32::MAX)
            || !(1..=65535).contains(&self.control.listen_backlog)
        {
            return Err(invalid("invalid socket settings"));
        }
        if !(1..=1024).contains(&self.limits.max_sessions)
            || !(1..=4096).contains(&self.limits.max_pending_handshakes)
            || self.limits.tun_mtu_min < 576
            || self.limits.tun_mtu_max > 65535
            || self.limits.tun_mtu_min > self.limits.tun_mtu_max
        {
            return Err(invalid("invalid session or MTU limits"));
        }
        if self.watchdog.task_panic_threshold == 0 {
            return Err(invalid("task panic threshold must be positive"));
        }
        for (name, value) in [
            ("handshake_timeout_ms", self.control.handshake_timeout_ms),
            ("drain_timeout_ms", self.shutdown.drain_timeout_ms),
        ] {
            validate_timeout(value, name)?;
        }
        validate_proxy(
            &self.socks5.address,
            self.socks5.port,
            &self.socks5.udp_mode,
            self.socks5.username.as_deref(),
            self.socks5.password.as_deref(),
        )?;
        let address: Ipv4Addr = self
            .mapdns
            .address
            .parse()
            .map_err(|_| invalid("invalid mapdns address"))?;
        let pool: Ipv4Cidr = self
            .mapdns
            .pool_cidr
            .parse()
            .map_err(|_| invalid("invalid mapdns pool"))?;
        if let Some(path) = &self.mapdns.auto_resolv_conf_path
            && (!path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0))
        {
            return Err(invalid("invalid mapdns.auto_resolv_conf_path"));
        }
        validate_mapdns(
            address,
            self.mapdns.port,
            pool,
            self.mapdns.subnet_prefix_len,
            self.mapdns.cache_size,
        )?;
        if !["trace", "debug", "info", "warn", "error"].contains(&self.logging.level.as_str())
            || !["text", "json"].contains(&self.logging.format.as_str())
        {
            return Err(invalid("invalid logging level or format"));
        }
        Ok(())
    }
}

pub(super) fn validate_proxy(
    address: &str,
    port: u16,
    udp_mode: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), ConfigError> {
    let invalid = |message: &str| ConfigError::Invalid(message.into());
    IpAddr::from_str(address).map_err(|_| invalid("invalid proxy address"))?;
    if port == 0 || !["udp", "tcp"].contains(&udp_mode) {
        return Err(invalid("invalid proxy port or UDP mode"));
    }
    match (username, password) {
        (None, None) => Ok(()),
        (Some(user), Some(pass))
            if [user, pass]
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 255 && !s.contains('\0')) =>
        {
            Ok(())
        }
        _ => Err(invalid("invalid proxy credentials")),
    }
}

pub(super) fn validate_mapdns(
    address: Ipv4Addr,
    port: u16,
    pool: Ipv4Cidr,
    subnet_prefix_len: u8,
    cache_size: u32,
) -> Result<(), ConfigError> {
    let invalid = |message: &str| ConfigError::Invalid(message.into());
    if !is_unicast_ipv4(address) || pool.contains(address) || port == 0 {
        return Err(invalid("invalid mapdns address or port"));
    }
    pool.select_subnet(subnet_prefix_len, 0)
        .map_err(|_| invalid("invalid mapdns subnet prefix"))?;
    let capacity = (1_u64 << (32 - subnet_prefix_len)) - 1;
    if cache_size == 0 || cache_size > i32::MAX as u32 || u64::from(cache_size) > capacity {
        return Err(invalid("invalid mapdns cache size"));
    }
    Ok(())
}
