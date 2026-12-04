use std::fs;
use std::os::unix::fs::MetadataExt;

use container_net_socks_bridge::common::error::ErrorKind;
use container_net_socks_bridge::sink::instance_lock::InstanceLock;
use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::{FdFlags, fcntl_getfd};

#[test]
fn instance_lock_is_nonblocking_cloexec_and_keeps_its_inode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("instance.lock");
    fs::write(&path, "stable inode").unwrap();
    let before = fs::metadata(&path).unwrap();
    let lock = InstanceLock::acquire(&path).unwrap();
    assert!(fcntl_getfd(lock.borrow_fd()).unwrap().contains(FdFlags::CLOEXEC));
    let flags = fcntl_getfl(lock.borrow_fd()).unwrap();
    assert_eq!(flags & OFlags::ACCMODE, OFlags::RDWR);
    assert!(flags.contains(OFlags::NONBLOCK));
    let error = InstanceLock::acquire(&path).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::InstanceBusy);
    assert_eq!(fs::read_to_string(&path).unwrap(), "stable inode");
    drop(lock);
    let _next = InstanceLock::acquire(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), before.ino());
}
