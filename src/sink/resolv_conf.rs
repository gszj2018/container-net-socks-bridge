use std::fs::{self, File};
use std::io::Write;

use super::config::MapDns;
use crate::common::error::{Error, ErrorKind, Result};

#[cfg(test)]
#[path = "../unit_tests/sink/resolv_conf_tests.rs"]
mod tests;

pub(super) fn update(config: &MapDns) -> Result<()> {
    let Some(path) = &config.auto_resolv_conf_path else {
        return Ok(());
    };
    if config.port != 53 {
        tracing::warn!(
            port = config.port,
            "mapdns uses a nonstandard DNS port; skipping controlled resolv.conf update"
        );
        return Ok(());
    }
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidPathType,
            "controlled resolv.conf path is not a regular file",
        ));
    }
    let mut file = File::options().write(true).truncate(true).open(path)?;
    let content = format!("nameserver {}\n", config.address);
    Ok(file.write_all(content.as_bytes())?)
}
