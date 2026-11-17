use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::common::mapdns::Ipv4Cidr;

/// The identity of a session is assigned by the sink and bound to one connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionKey {
    pub sink_epoch: [u8; 16],
    pub session_id: u64,
}

impl SessionKey {
    pub fn interface_token(&self) -> String {
        let epoch: String = self.sink_epoch.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("cnet-sbr:{epoch}:{:016x}", self.session_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub session_name: String,
    pub attach_seq: u64,
    pub interface: String,
    pub mtu: u32,
    pub ipv4_cidr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapDnsOffer {
    pub address: String,
    pub port: u16,
    pub pool_cidr: String,
    pub subnet_prefix_len: u8,
    pub cache_size: u32,
    pub slot: u64,
    pub active_cidr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub session: SessionKey,
    pub mapdns: MapDnsOffer,
    pub heartbeat_interval_ms: u64,
    pub lease_timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachTun {
    pub session: SessionKey,
    pub interface: String,
    pub ifindex: u32,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMessage {
    pub session: SessionKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorMessage {
    pub session: Option<SessionKey>,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    Offer(Offer),
    AttachTun(AttachTun),
    Attached(SessionMessage),
    Ping(SessionMessage),
    Pong(SessionMessage),
    Stop(SessionMessage),
    Stopped(SessionMessage),
    Error(ErrorMessage),
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !["lo", ".", ".."].contains(&name)
        && !name.chars().any(|c| c.is_whitespace() || matches!(c, '/' | ':' | '\0'))
}

pub(crate) fn validate_session_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty()
        || name.len() > 128
        || name.chars().all(char::is_whitespace)
        || name.chars().any(char::is_control)
    {
        return Err("session name must contain 1..=128 UTF-8 bytes, without control characters or only whitespace");
    }
    Ok(())
}

fn valid_session(session: &SessionKey) -> bool {
    session.session_id != 0
}

impl Hello {
    pub fn validate(&self) -> Result<(), &'static str> {
        validate_session_name(&self.session_name)?;
        let (address, prefix) = self.ipv4_cidr.split_once('/').ok_or("invalid interface address")?;
        let address: std::net::Ipv4Addr = address.parse().map_err(|_| "invalid interface address")?;
        if !valid_interface(&self.interface)
            || !(576..=65535).contains(&self.mtu)
            || prefix != "32"
            || !crate::common::config::is_unicast_ipv4(address)
        {
            return Err("invalid HELLO metadata");
        }
        Ok(())
    }
}

pub(crate) struct ValidatedMapDns {
    pub pool: Ipv4Cidr,
    pub active: Ipv4Cidr,
    pub dns: Ipv4Addr,
}

impl Offer {
    pub fn validate(&self) -> Result<(), &'static str> {
        // Every valid slot selects itself as a sequence, allowing checks without the Source's attach_seq.
        self.validate_for_sequence(self.mapdns.slot).map(|_| ())
    }

    /// Validate metadata and selection once, retaining parsed addresses for endpoint-specific checks.
    pub(crate) fn validate_for_sequence(&self, attach_seq: u64) -> Result<ValidatedMapDns, &'static str> {
        let policy = &self.mapdns;
        let pool: Ipv4Cidr = policy.pool_cidr.parse().map_err(|_| "invalid mapdns pool")?;
        let selected = pool
            .select_subnet(policy.subnet_prefix_len, attach_seq)
            .map_err(|_| "invalid subnet")?;
        let subnet: Ipv4Cidr = policy.active_cidr.parse().map_err(|_| "invalid active subnet")?;
        let dns: Ipv4Addr = policy.address.parse().map_err(|_| "invalid DNS address")?;
        let capacity = (1_u64 << (32 - policy.subnet_prefix_len)) - 1;
        if !valid_session(&self.session)
            || policy.slot != selected.slot
            || selected.subnet != subnet
            || policy.port == 0
            || policy.cache_size == 0
            || policy.cache_size > i32::MAX as u32
            || u64::from(policy.cache_size) > capacity
            || !crate::common::config::is_unicast_ipv4(dns)
            || pool.contains(dns)
            || !(1..=86_400_000).contains(&self.heartbeat_interval_ms)
            || !(1..=86_400_000).contains(&self.lease_timeout_ms)
            || self.lease_timeout_ms < self.heartbeat_interval_ms * 3
        {
            return Err("invalid OFFER metadata");
        }
        Ok(ValidatedMapDns {
            pool,
            active: selected.subnet,
            dns,
        })
    }
}

impl Message {
    /// Check stateless message constraints. Connection state and cross-endpoint policy are checked by callers.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Hello(value) => value.validate()?,
            Self::Offer(value) => value.validate()?,
            Self::AttachTun(value) => {
                if !valid_session(&value.session)
                    || !valid_interface(&value.interface)
                    || value.ifindex == 0
                    || value.token.is_empty()
                    || value.token.len() > 255
                    || value.token.contains('\0')
                {
                    return Err("invalid ATTACH_TUN metadata");
                }
            }
            Self::Attached(value)
            | Self::Ping(value)
            | Self::Pong(value)
            | Self::Stop(value)
            | Self::Stopped(value) => {
                if !valid_session(&value.session) {
                    return Err("invalid session identifier");
                }
            }
            Self::Error(value) => {
                if value.session.as_ref().is_some_and(|s| !valid_session(s))
                    || value.code.is_empty()
                    || value.code.len() > 64
                    || value.message.len() > 1024
                {
                    return Err("invalid ERROR metadata");
                }
            }
        }
        Ok(())
    }

    /// Number of SCM_RIGHTS descriptors required by this message.
    pub fn expected_fds(&self) -> usize {
        usize::from(matches!(self, Self::AttachTun(_)))
    }
}
