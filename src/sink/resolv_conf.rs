use std::fs::File;
use std::io::{self, Write};

use super::config::MapDns;

pub(super) fn update(config: &MapDns) -> io::Result<()> {
    let path = &config.auto_resolv_conf_path;
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if config.port != 53 {
        tracing::warn!(
            port = config.port,
            "mapdns uses a nonstandard DNS port; skipping controlled resolv.conf update"
        );
        return Ok(());
    }
    let mut file = File::options().write(true).truncate(true).open(path)?;
    let content = format!("nameserver {}\n", config.address);
    file.write_all(content.as_bytes())
}
