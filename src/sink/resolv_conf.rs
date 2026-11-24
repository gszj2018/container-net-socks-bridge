use std::fs::{self, File};
use std::io::{self, Write};

use super::config::MapDns;

#[cfg(test)]
#[path = "../unit_tests/sink/resolv_conf_tests.rs"]
mod tests;

pub(super) fn update(config: &MapDns) -> io::Result<()> {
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "controlled resolv.conf path is not a regular file",
        ));
    }
    let mut file = File::options().write(true).truncate(true).open(path)?;
    let content = format!("nameserver {}\n", config.address);
    file.write_all(content.as_bytes())
}
