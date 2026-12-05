use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::de::DeserializeOwned;
use thiserror::Error;

/// A configuration type that opts in to loading via [`load`].
///
/// If implementing `Deserialize` manually, use only static schema field names in missing-field errors.
/// `load` may display the field name from a matching error, so it must not contain input data or secrets.
pub trait FileConfig: DeserializeOwned {}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read configuration: {0}")]
    Read(#[from] std::io::Error),
    #[error("invalid TOML configuration")]
    Parse(#[from] toml::de::Error),
    #[error("missing required configuration item: {0}")]
    MissingRequiredField(String),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

impl ConfigError {
    pub(crate) fn invalid<M: Into<String>>(message: M) -> Self {
        Self::Invalid(message.into())
    }

    /// Replace an input error with a safe validation message.
    pub(crate) fn map_invalid<E>(message: &'static str) -> impl FnOnce(E) -> Self {
        move |_| Self::invalid(message)
    }

    fn from_file_parse_error(error: toml::de::Error) -> Self {
        static MISSING_FIELD: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\Amissing field `([a-z][a-z0-9_]*)`\z").expect("valid missing-field regex"));
        if let Some(captures) = MISSING_FIELD.captures(error.message()) {
            return Self::MissingRequiredField(captures[1].into());
        }
        Self::Parse(error)
    }
}

pub fn load<T: FileConfig>(path: &Path) -> Result<T, ConfigError> {
    toml::from_str(&std::fs::read_to_string(path)?).map_err(ConfigError::from_file_parse_error)
}

pub(crate) fn validate_socket_path(path: &Path) -> Result<(), ConfigError> {
    let text = path
        .to_str()
        .ok_or_else(|| ConfigError::Invalid("socket path must be UTF-8".into()))?;
    if !path.is_absolute() || text.len() > 107 || text.as_bytes().contains(&0) {
        return Err(ConfigError::Invalid("invalid absolute Unix socket path".into()));
    }
    Ok(())
}

pub(crate) fn validate_timeout(value: u64, field: &str) -> Result<(), ConfigError> {
    if !(1..=86_400_000).contains(&value) {
        return Err(ConfigError::Invalid(format!(
            "{field} must be in 1..=86400000 milliseconds"
        )));
    }
    Ok(())
}

pub(crate) fn validate_logging(level: &str, format: &str) -> Result<(), ConfigError> {
    if !["trace", "debug", "info", "warn", "error"].contains(&level) || !["text", "json"].contains(&format) {
        return Err(ConfigError::Invalid("invalid logging level or format".into()));
    }
    Ok(())
}

pub(crate) fn is_unicast_ipv4(address: std::net::Ipv4Addr) -> bool {
    let first = address.octets()[0];
    first != 0 && first != 127 && first < 224 && !address.is_broadcast()
}
