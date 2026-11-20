use std::fs::File;
use std::io::{self, Write};

use super::config::MapDns;

pub(super) fn update(config: &MapDns) -> io::Result<()> {
    if config.port != 53 {
        tracing::warn!(
            port = config.port,
            "mapdns uses a nonstandard DNS port; skipping controlled resolv.conf update"
        );
        return Ok(());
    }
    let mut file = File::options()
        .write(true)
        .truncate(true)
        .open(&config.resolv_conf_path)?;
    let content = format!("nameserver {}\n", config.address);
    file.write_all(content.as_bytes())
}
