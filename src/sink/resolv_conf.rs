use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;

use super::config::MapDns;

pub(super) fn update(config: &MapDns) -> io::Result<()> {
    if config.port != 53 {
        tracing::warn!(
            port = config.port,
            "mapdns uses a nonstandard DNS port; skipping controlled resolv.conf update"
        );
        return Ok(());
    }
    // NONBLOCK prevents an unexpected FIFO from blocking before the file-type check.
    let mut file = File::options()
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&config.resolv_conf_path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "controlled resolv.conf must be a regular file",
        ));
    }
    let content = format!("nameserver {}\n", config.address);
    // A new open starts at offset zero. Truncate only after validating the file type.
    file.set_len(0)?;
    file.write_all(content.as_bytes())
}
