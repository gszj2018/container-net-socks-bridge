//! Narrow Linux TUN ioctl adapter used for creation and transferred-descriptor validation.

use std::ffi::{CStr, c_void};
use std::marker::PhantomData;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::ioctl;

use crate::common::error::{Error, ErrorKind, Result};

#[cfg(test)]
#[path = "../../unit_tests/common/linux/tun_tests.rs"]
mod tests;

const IFF_TUN: i16 = libc::IFF_TUN as i16;
const IFF_TUN_EXCL: i16 = libc::IFF_TUN_EXCL as i16;
const IFF_TAP: i16 = libc::IFF_TAP as i16;
const IFF_MULTI_QUEUE: i16 = libc::IFF_MULTI_QUEUE as i16;
const IFF_NO_PI: i16 = libc::IFF_NO_PI as i16;
const IFF_VNET_HDR: i16 = libc::IFF_VNET_HDR as i16;
const IFF_PERSIST: i16 = libc::IFF_PERSIST as i16;

struct SetIff;
struct GetIff;

struct TunIoctl<Command> {
    request: libc::ifreq,
    _command: PhantomData<Command>,
}

impl<Command> TunIoctl<Command> {
    fn new() -> Self {
        Self {
            // SAFETY: zero initializes the ifreq, including its union and trailing name terminator.
            request: unsafe { std::mem::zeroed() },
            _command: PhantomData,
        }
    }

    fn name(request: &libc::ifreq) -> rustix::io::Result<String> {
        // c_char can be signed or unsigned depending on the target architecture.
        #[allow(clippy::unnecessary_cast)]
        let bytes = request.ifr_name.map(|byte| byte as u8);
        CStr::from_bytes_until_nul(&bytes)
            .map_err(|_| Errno::INVAL)?
            .to_str()
            .map(str::to_owned)
            .map_err(|_| Errno::ILSEQ)
    }
}

impl TunIoctl<SetIff> {
    fn set_iff(name: &str, flags: i16) -> Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
            return Err(Error::new(ErrorKind::InvalidArgument, "invalid TUN name"));
        }
        let mut operation = Self::new();
        for (target, byte) in operation.request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = byte as libc::c_char;
        }
        operation.request.ifr_ifru.ifru_flags = flags;
        Ok(operation)
    }
}

impl TunIoctl<GetIff> {
    fn get_iff() -> Self {
        Self::new()
    }
}

// SAFETY: TUNSETIFF uses the initialized ifreq owned by this operation; output extraction returns an owned name.
unsafe impl ioctl::Ioctl for TunIoctl<SetIff> {
    type Output = String;

    const IS_MUTATING: bool = true;

    fn opcode(&self) -> ioctl::Opcode {
        libc::TUNSETIFF as ioctl::Opcode
    }

    fn as_ptr(&mut self) -> *mut c_void {
        std::ptr::from_mut(&mut self.request).cast()
    }

    unsafe fn output_from_ptr(_: ioctl::IoctlOutput, ptr: *mut c_void) -> rustix::io::Result<Self::Output> {
        // SAFETY: rustix passes the pointer from as_ptr after success, while the operation still owns the ifreq.
        let request = unsafe { &*ptr.cast::<libc::ifreq>() };
        Self::name(request)
    }
}

// SAFETY: TUNGETIFF writes name and flags into the initialized ifreq, which stays valid through output extraction.
unsafe impl ioctl::Ioctl for TunIoctl<GetIff> {
    type Output = TunInfo;

    const IS_MUTATING: bool = true;

    fn opcode(&self) -> ioctl::Opcode {
        libc::TUNGETIFF as ioctl::Opcode
    }

    fn as_ptr(&mut self) -> *mut c_void {
        std::ptr::from_mut(&mut self.request).cast()
    }

    unsafe fn output_from_ptr(_: ioctl::IoctlOutput, ptr: *mut c_void) -> rustix::io::Result<Self::Output> {
        // SAFETY: rustix passes the pointer from as_ptr after success, while the operation still owns the ifreq.
        let request = unsafe { &*ptr.cast::<libc::ifreq>() };
        let name = Self::name(request)?;
        // SAFETY: the kernel filled the ifreq flags field for TUNGETIFF.
        let flags = unsafe { request.ifr_ifru.ifru_flags };
        Ok(TunInfo { name, flags })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct TunInfo {
    pub name: String,
    pub flags: i16,
}

/// Create a new nonpersistent, single-queue TUN, returning its FD and actual name. IFF_TUN_EXCL forbids reuse.
pub fn create(name: &str) -> Result<(OwnedFd, String)> {
    let operation = TunIoctl::set_iff(name, IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL)?;
    let fd = open("/dev/net/tun", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
    // SAFETY: fd is a live TUN device and operation owns the initialized ifreq required by TUNSETIFF.
    let name = unsafe { ioctl::ioctl(&fd, operation) }?;
    Ok((fd, name))
}

pub fn validate(fd: BorrowedFd<'_>, expected_name: &str) -> Result<TunInfo> {
    let operation = TunIoctl::get_iff();
    // SAFETY: operation owns the initialized, writable ifreq required by TUNGETIFF.
    let info = unsafe { ioctl::ioctl(fd, operation) }?;
    if info.name != expected_name
        || info.flags & (IFF_TUN | IFF_TAP) != IFF_TUN
        || info.flags & IFF_NO_PI == 0
        || info.flags & (IFF_MULTI_QUEUE | IFF_VNET_HDR | IFF_PERSIST) != 0
    {
        return Err(Error::new(
            ErrorKind::InvalidDescriptor,
            "unsupported TUN interface or flags",
        ));
    }
    Ok(info)
}
