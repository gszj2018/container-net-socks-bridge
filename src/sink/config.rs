use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::str::FromStr;

use serde::Deserialize;

use crate::common::config::{ConfigError, default_socket_path, validate_socket_path, validate_timeout};
use crate::common::mapdns::Ipv4Cidr;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SinkConfig {
    pub version: u32,
    pub control: Control,
    pub instance: Instance,
    pub limits: Limits,
    pub session: Session,
    pub worker: Worker,
    pub socks5: Socks5,
    pub mapdns: MapDns,
    pub shutdown: Shutdown,
    pub watchdog: Watchdog,
    pub logging: Logging,
}

impl Default for SinkConfig {
    fn default() -> Self {
        Self {
            version: 1,
            control: Control::default(),
            instance: Instance::default(),
            limits: Limits::default(),
            session: Session::default(),
            worker: Worker::default(),
            socks5: Socks5::default(),
            mapdns: MapDns::default(),
            shutdown: Shutdown::default(),
            watchdog: Watchdog::default(),
            logging: Logging::default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Control {
    pub socket_path: PathBuf,
    pub socket_mode: u32,
    pub socket_gid: u32,
    pub listen_backlog: u32,
    pub handshake_timeout_ms: u64,
}
impl Default for Control {
    fn default() -> Self {
        let socket_gid = rustix::process::getegid().as_raw();
        Self {
            socket_path: default_socket_path(),
            socket_mode: 0o660,
            socket_gid,
            listen_backlog: 64,
            handshake_timeout_ms: 10000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Instance {
    pub lock_path: PathBuf,
}
impl Default for Instance {
    fn default() -> Self {
        Self {
            lock_path: "/run/cnet-sbr-sink/instance.lock".into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_sessions: u32,
    pub max_pending_handshakes: u32,
    pub tun_mtu_min: u32,
    pub tun_mtu_max: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            max_pending_handshakes: 32,
            tun_mtu_min: 576,
            tun_mtu_max: 9000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Session {
    pub heartbeat_interval_ms: u64,
    pub lease_timeout_ms: u64,
}
impl Default for Session {
    fn default() -> Self {
        Self {
            heartbeat_interval_ms: 2000,
            lease_timeout_ms: 6000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Worker {
    pub startup_timeout_ms: u64,
}
impl Default for Worker {
    fn default() -> Self {
        Self {
            startup_timeout_ms: 5000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Socks5 {
    pub address: String,
    pub port: u16,
    pub udp_mode: String,
    pub username: Option<String>,
    pub password: Option<String>,
}
impl Default for Socks5 {
    fn default() -> Self {
        Self {
            address: "127.0.0.1".into(),
            port: 1080,
            udp_mode: "udp".into(),
            username: None,
            password: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MapDns {
    pub address: String,
    pub port: u16,
    pub resolv_conf_path: PathBuf,
    pub pool_cidr: String,
    pub subnet_prefix_len: u8,
    pub cache_size: u32,
}
impl Default for MapDns {
    fn default() -> Self {
        Self {
            address: "198.18.0.2".into(),
            port: 53,
            resolv_conf_path: "/etc/cnet-sbr/map-resolv.conf".into(),
            pool_cidr: "100.64.0.0/10".into(),
            subnet_prefix_len: 14,
            cache_size: 10000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Shutdown {
    pub drain_timeout_ms: u64,
}
impl Default for Shutdown {
    fn default() -> Self {
        Self {
            drain_timeout_ms: 15000,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Watchdog {
    pub task_panic_threshold: u32,
}
impl Default for Watchdog {
    fn default() -> Self {
        Self {
            task_panic_threshold: 3,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    pub level: String,
    pub format: String,
}
impl Default for Logging {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "text".into(),
        }
    }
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
            || self.control.socket_gid == u32::MAX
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
            ("heartbeat_interval_ms", self.session.heartbeat_interval_ms),
            ("lease_timeout_ms", self.session.lease_timeout_ms),
            ("startup_timeout_ms", self.worker.startup_timeout_ms),
            ("drain_timeout_ms", self.shutdown.drain_timeout_ms),
        ] {
            validate_timeout(value, name)?;
        }
        if self.session.lease_timeout_ms < self.session.heartbeat_interval_ms * 3
            || self.worker.startup_timeout_ms >= self.control.handshake_timeout_ms
        {
            return Err(invalid("invalid timeout relationship"));
        }
        IpAddr::from_str(&self.socks5.address).map_err(|_| invalid("invalid proxy address"))?;
        if self.socks5.port == 0 || !["udp", "tcp"].contains(&self.socks5.udp_mode.as_str()) {
            return Err(invalid("invalid proxy port or UDP mode"));
        }
        match (&self.socks5.username, &self.socks5.password) {
            (None, None) => (),
            (Some(user), Some(pass))
                if [user, pass]
                    .iter()
                    .all(|s| !s.is_empty() && s.len() <= 255 && !s.contains('\0')) => {}
            _ => return Err(invalid("invalid proxy credentials")),
        }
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
        if !self.mapdns.resolv_conf_path.is_absolute()
            || self.mapdns.resolv_conf_path.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Err(invalid("invalid mapdns resolv.conf path"));
        }
        if !crate::common::config::is_unicast_ipv4(address) || pool.contains(address) || self.mapdns.port == 0 {
            return Err(invalid("invalid mapdns address or port"));
        }
        pool.select_subnet(self.mapdns.subnet_prefix_len, 0)
            .map_err(|_| invalid("invalid mapdns subnet prefix"))?;
        let capacity = (1_u64 << (32 - self.mapdns.subnet_prefix_len)) - 1;
        if self.mapdns.cache_size == 0
            || self.mapdns.cache_size > i32::MAX as u32
            || u64::from(self.mapdns.cache_size) > capacity
        {
            return Err(invalid("invalid mapdns cache size"));
        }
        if !["trace", "debug", "info", "warn", "error"].contains(&self.logging.level.as_str())
            || !["text", "json"].contains(&self.logging.format.as_str())
        {
            return Err(invalid("invalid logging level or format"));
        }
        Ok(())
    }
}
