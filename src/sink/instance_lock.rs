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
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("instance lock path is not a regular file: {}", path.display()),
            ));
        }
        file.try_lock()?;
        // Never unlink, replace, or explicitly unlock this inode; only the daemon owns this descriptor.
        Ok(Self { _file: file })
    }
}
