use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read configuration: {0}")]
    Read(#[from] std::io::Error),
    #[error("invalid TOML configuration")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T, ConfigError> {
    Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
}

pub fn validate_socket_path(path: &Path) -> Result<(), ConfigError> {
    let text = path
        .to_str()
        .ok_or_else(|| ConfigError::Invalid("socket path must be UTF-8".into()))?;
    if !path.is_absolute() || text.len() > 107 || text.as_bytes().contains(&0) {
        return Err(ConfigError::Invalid("invalid absolute Unix socket path".into()));
    }
    Ok(())
}

pub fn validate_timeout(value: u64, field: &str) -> Result<(), ConfigError> {
    if !(1..=86_400_000).contains(&value) {
        return Err(ConfigError::Invalid(format!(
            "{field} must be in 1..=86400000 milliseconds"
        )));
    }
    Ok(())
}

pub fn is_unicast_ipv4(address: std::net::Ipv4Addr) -> bool {
    let first = address.octets()[0];
    first != 0 && first != 127 && first < 224 && !address.is_broadcast()
}

pub fn default_socket_path() -> PathBuf {
    "/run/cnet-sbr/control.sock".into()
}
