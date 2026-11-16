use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::common::config::{ConfigError, default_socket_path, validate_socket_path, validate_timeout};
use crate::common::protocol::message::validate_session_name;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourceConfig {
    pub version: u32,
    pub control: Control,
    pub session: Session,
    pub tun: Tun,
    pub network: Network,
    pub recovery: Recovery,
    pub monitor: Monitor,
    pub shutdown: Shutdown,
    pub logging: Logging,
}

impl Default for SourceConfig {
    fn default() -> Self {
        Self {
            version: 1,
            control: Control::default(),
            session: Session::default(),
            tun: Tun::default(),
            network: Network::default(),
            recovery: Recovery::default(),
            monitor: Monitor::default(),
            shutdown: Shutdown::default(),
            logging: Logging::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Control {
    pub socket_path: PathBuf,
    pub connect_timeout_ms: u64,
    pub handshake_timeout_ms: u64,
    pub pong_timeout_ms: u64,
}
impl Default for Control {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path(),
            connect_timeout_ms: 5000,
            handshake_timeout_ms: 10000,
            pong_timeout_ms: 6000,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Session {
    pub default_name: String,
}
impl Default for Session {
    fn default() -> Self {
        Self {
            default_name: "unnamed".into(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tun {
    pub name: String,
    pub ipv4_cidr: String,
    pub mtu: u32,
}
impl Default for Tun {
    fn default() -> Self {
        Self {
            name: "tun0".into(),
            ipv4_cidr: "198.18.0.1/32".into(),
            mtu: 1500,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub configure_timeout_ms: u64,
}
impl Default for Network {
    fn default() -> Self {
        Self {
            configure_timeout_ms: 5000,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Recovery {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub rejection_backoff_ms: u64,
    pub stable_reset_ms: u64,
}
impl Default for Recovery {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 200,
            max_backoff_ms: 10000,
            rejection_backoff_ms: 30000,
            stable_reset_ms: 30000,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Monitor {
    pub poll_interval_ms: u64,
}
impl Default for Monitor {
    fn default() -> Self {
        Self { poll_interval_ms: 2000 }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Shutdown {
    pub stop_timeout_ms: u64,
}
impl Default for Shutdown {
    fn default() -> Self {
        Self { stop_timeout_ms: 8000 }
    }
}

#[derive(Debug, Deserialize)]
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

impl SourceConfig {
    pub(super) fn resolve_session_name(
        &self,
        environment: impl FnOnce() -> Option<OsString>,
    ) -> Result<String, ConfigError> {
        self.validate()?;
        let name = match environment() {
            Some(value) => value
                .into_string()
                .map_err(|_| ConfigError::Invalid("CNET_SBR_SESSION_NAME must be valid UTF-8".into()))?,
            None => return Ok(self.session.default_name.clone()),
        };
        validate_session_name(&name)
            .map_err(|error| ConfigError::Invalid(format!("invalid CNET_SBR_SESSION_NAME: {error}")))?;
        Ok(name)
    }

    pub fn validate_offer(
        &self,
        offer: &crate::common::protocol::message::Offer,
        attach_seq: u64,
    ) -> Result<(), ConfigError> {
        let invalid = |message: &str| ConfigError::Invalid(message.into());
        let policy = offer.validate_for_sequence(attach_seq).map_err(invalid)?;
        let (local, _) = self
            .tun
            .ipv4_cidr
            .split_once('/')
            .ok_or_else(|| invalid("invalid local address"))?;
        let local: Ipv4Addr = local.parse().map_err(|_| invalid("invalid local address"))?;
        if policy.pool.contains(local) || policy.dns == local {
            return Err(invalid("invalid or inconsistent offered mapdns policy"));
        }
        if self.control.pong_timeout_ms < offer.heartbeat_interval_ms * 2 {
            return Err(invalid("invalid offered session or heartbeat policy"));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |message: &str| ConfigError::Invalid(message.into());
        if self.version != 1 {
            return Err(invalid("unsupported configuration version"));
        }
        validate_socket_path(&self.control.socket_path)?;
        validate_session_name(&self.session.default_name)
            .map_err(|error| invalid(&format!("invalid session.default_name: {error}")))?;
        for (name, value) in [
            ("connect_timeout_ms", self.control.connect_timeout_ms),
            ("handshake_timeout_ms", self.control.handshake_timeout_ms),
            ("pong_timeout_ms", self.control.pong_timeout_ms),
            ("configure_timeout_ms", self.network.configure_timeout_ms),
            ("initial_backoff_ms", self.recovery.initial_backoff_ms),
            ("max_backoff_ms", self.recovery.max_backoff_ms),
            ("rejection_backoff_ms", self.recovery.rejection_backoff_ms),
            ("stable_reset_ms", self.recovery.stable_reset_ms),
            ("poll_interval_ms", self.monitor.poll_interval_ms),
            ("stop_timeout_ms", self.shutdown.stop_timeout_ms),
        ] {
            validate_timeout(value, name)?;
        }
        if self.recovery.initial_backoff_ms > self.recovery.max_backoff_ms
            || self.recovery.rejection_backoff_ms < self.recovery.max_backoff_ms
        {
            return Err(invalid("invalid backoff relationship"));
        }
        let name = self.tun.name.as_str();
        if name.is_empty()
            || name.len() > 15
            || ["lo", ".", ".."].contains(&name)
            || name.chars().any(|c| c.is_whitespace() || matches!(c, '/' | ':' | '\0'))
        {
            return Err(invalid("invalid TUN interface name"));
        }
        if !(576..=65535).contains(&self.tun.mtu) {
            return Err(invalid("invalid TUN MTU"));
        }
        let (address, prefix) = self
            .tun
            .ipv4_cidr
            .split_once('/')
            .ok_or_else(|| invalid("invalid TUN IPv4 CIDR"))?;
        let address: Ipv4Addr = address.parse().map_err(|_| invalid("invalid TUN IPv4 address"))?;
        if prefix != "32" || !crate::common::config::is_unicast_ipv4(address) {
            return Err(invalid("TUN IPv4 address must be a unicast host /32"));
        }
        if !["trace", "debug", "info", "warn", "error"].contains(&self.logging.level.as_str())
            || !["text", "json"].contains(&self.logging.format.as_str())
        {
            return Err(invalid("invalid logging level or format"));
        }
        Ok(())
    }
}
