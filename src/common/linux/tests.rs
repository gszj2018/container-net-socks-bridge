use std::os::fd::AsFd;

use rustix::event::{EventfdFlags, eventfd};
use rustix::io::Errno;

use super::tun::validate;

#[test]
fn non_tun_descriptor_is_rejected() {
    let fd = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
    let error = validate(fd.as_fd(), "tun0").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(Errno::NOTTY.raw_os_error()));
}
