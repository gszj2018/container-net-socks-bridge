use std::num::NonZeroI32;

use rtnetlink::packet_core::ErrorMessage;
use rustix::io::Errno;

use super::netlink_error;
use crate::common::error::ErrorKind;

#[test]
fn netlink_errors_preserve_kernel_errno() {
    for (errno, kind) in [
        (Errno::EXIST, ErrorKind::ResourceConflict),
        (Errno::ACCESS, ErrorKind::PermissionDenied),
    ] {
        let mut message = ErrorMessage::default();
        message.code = NonZeroI32::new(-errno.raw_os_error());
        let error = netlink_error(rtnetlink::Error::NetlinkError(message));
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), Some(errno.raw_os_error()));
    }
}
