#![cfg(target_os = "linux")]

use std::os::fd::AsFd;

use rustix::event::{EventfdFlags, eventfd};

#[test]
fn non_tun_descriptor_is_rejected() {
    let fd = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
    let error = container_net_socks_bridge::common::linux::tun::validate(fd.as_fd(), "tun0").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(rustix::io::Errno::NOTTY.raw_os_error()));
}
