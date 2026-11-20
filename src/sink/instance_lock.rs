use std::fs::File;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) struct InstanceLock {
    pub(crate) _file: File,
}

impl InstanceLock {
    pub(crate) fn acquire(path: &Path) -> io::Result<Self> {
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        file.try_lock()?;
        // Never unlink, replace, or explicitly unlock this inode; only the daemon owns this descriptor.
        Ok(Self { _file: file })
    }
}
