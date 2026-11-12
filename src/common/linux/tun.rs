//! Narrow Linux TUN ioctl adapter used for validating transferred descriptors.

use std::ffi::CStr;
use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;

const IFF_TUN: i16 = libc::IFF_TUN as i16;
const IFF_TAP: i16 = libc::IFF_TAP as i16;
const IFF_MULTI_QUEUE: i16 = libc::IFF_MULTI_QUEUE as i16;
const IFF_NO_PI: i16 = libc::IFF_NO_PI as i16;
const IFF_VNET_HDR: i16 = libc::IFF_VNET_HDR as i16;
const IFF_PERSIST: i16 = libc::IFF_PERSIST as i16;

#[derive(Debug, PartialEq, Eq)]
pub struct TunInfo {
    pub name: String,
    pub flags: i16,
}

pub fn validate(fd: BorrowedFd<'_>, expected_name: &str) -> io::Result<TunInfo> {
    // SAFETY: zero initializes the ifreq including its union and trailing name terminator.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // SAFETY: request is a writable ifreq of the size expected by the kernel ioctl.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel filled the ifreq flags field for TUNGETIFF.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    let name = {
        let bytes = &request.ifr_name;
        if !bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated interface name",
            ));
        }
        // SAFETY: the name array is NUL-terminated as checked above.
        unsafe { CStr::from_ptr(bytes.as_ptr()) }
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "interface name is not UTF-8"))?
            .to_owned()
    };
    if name != expected_name
        || flags & (IFF_TUN | IFF_TAP) != IFF_TUN
        || flags & IFF_NO_PI == 0
        || flags & (IFF_MULTI_QUEUE | IFF_VNET_HDR | IFF_PERSIST) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported TUN interface or flags",
        ));
    }
    Ok(TunInfo { name, flags })
}
