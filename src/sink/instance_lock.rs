use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{FileType, FlockOperation, Mode, OFlags, flock, fstat, open};
use rustix::io::Errno;

use crate::common::error::{Error, ErrorKind, Result};

#[cfg(test)]
#[path = "../unit_tests/sink/instance_lock_tests.rs"]
mod tests;

pub struct InstanceLock {
    _fd: OwnedFd,
}

impl InstanceLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        let fd = open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::RegularFile {
            return Err(Error::new(
                ErrorKind::InvalidPathType,
                format!("instance lock path is not a regular file: {}", path.display()),
            ));
        }
        flock(&fd, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
            if error == Errno::WOULDBLOCK {
                let source = std::io::Error::from(error);
                Error::with_source(ErrorKind::InstanceBusy, source.to_string(), source)
                    .with_raw_os_error(Some(error.raw_os_error()))
            } else {
                error.into()
            }
        })?;
        // Never unlink, replace, or explicitly unlock this inode; only the daemon owns this descriptor.
        Ok(Self { _fd: fd })
    }
}
