use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{FileType, FlockOperation, Mode, OFlags, flock, fstat, open};

pub(crate) struct InstanceLock {
    pub(crate) _fd: OwnedFd,
}

impl InstanceLock {
    pub(crate) fn acquire(path: &Path) -> io::Result<Self> {
        let fd = open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("instance lock path is not a regular file: {}", path.display()),
            ));
        }
        flock(&fd, FlockOperation::NonBlockingLockExclusive)?;
        // Never unlink, replace, or explicitly unlock this inode; only the daemon owns this descriptor.
        Ok(Self { _fd: fd })
    }
}
