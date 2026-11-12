#![cfg(target_os = "linux")]

use std::os::fd::AsFd;

use rustix::event::{EventfdFlags, eventfd};

#[test]
fn non_tun_descriptor_is_rejected() {
    let fd = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
    assert!(container_net_socks_bridge::common::linux::tun::validate(fd.as_fd(), "tun0").is_err());
}
