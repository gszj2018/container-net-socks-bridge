use std::fs;
use std::os::unix::fs::MetadataExt;

use container_net_socks_bridge::common::error::ErrorKind;
use container_net_socks_bridge::sink::instance_lock::InstanceLock;

#[test]
fn instance_lock_is_exclusive_and_reusable_without_replacing_inode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("instance.lock");
    fs::write(&path, "stable inode").unwrap();
    let before = fs::metadata(&path).unwrap();
    let lock = InstanceLock::acquire(&path).unwrap();
    let error = InstanceLock::acquire(&path).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::InstanceBusy);
    assert_eq!(fs::read_to_string(&path).unwrap(), "stable inode");
    drop(lock);
    let _next = InstanceLock::acquire(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), before.ino());
}
