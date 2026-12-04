use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::{FdFlags, fcntl_getfd};

use super::InstanceLock;

#[test]
fn instance_lock_has_required_fd_flags() {
    let directory = tempfile::tempdir().unwrap();
    let lock = InstanceLock::acquire(&directory.path().join("instance.lock")).unwrap();
    assert!(fcntl_getfd(&lock._fd).unwrap().contains(FdFlags::CLOEXEC));
    let flags = fcntl_getfl(&lock._fd).unwrap();
    assert_eq!(flags & OFlags::ACCMODE, OFlags::RDWR);
    assert!(flags.contains(OFlags::NONBLOCK));
}
