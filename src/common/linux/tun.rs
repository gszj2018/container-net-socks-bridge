//! Narrow Linux TUN ioctl adapter used for creation and transferred-descriptor validation.

use std::ffi::{CStr, c_void};
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags, open};
use rustix::ioctl;

const IFF_TUN: i16 = libc::IFF_TUN as i16;
const IFF_TUN_EXCL: i16 = libc::IFF_TUN_EXCL as i16;
const IFF_TAP: i16 = libc::IFF_TAP as i16;
const IFF_MULTI_QUEUE: i16 = libc::IFF_MULTI_QUEUE as i16;
const IFF_NO_PI: i16 = libc::IFF_NO_PI as i16;
const IFF_VNET_HDR: i16 = libc::IFF_VNET_HDR as i16;
const IFF_PERSIST: i16 = libc::IFF_PERSIST as i16;

enum TunCommand {
    SetIff,
    GetIff,
}

struct TunIoctl {
    command: TunCommand,
    request: libc::ifreq,
}

impl TunIoctl {
    fn new(command: TunCommand) -> Self {
        Self {
            command,
            // SAFETY: zero initializes the ifreq, including its union and trailing name terminator.
            request: unsafe { std::mem::zeroed() },
        }
    }

    fn set_iff(name: &str, flags: i16) -> io::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN name"));
        }
        let mut operation = Self::new(TunCommand::SetIff);
        for (target, byte) in operation.request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = byte as libc::c_char;
        }
        operation.request.ifr_ifru.ifru_flags = flags;
        Ok(operation)
    }

    fn get_iff() -> Self {
        Self::new(TunCommand::GetIff)
    }

    fn name(&self) -> io::Result<String> {
        let bytes = &self.request.ifr_name;
        if !bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated interface name",
            ));
        }
        // SAFETY: the name array is NUL-terminated as checked above.
        unsafe { CStr::from_ptr(bytes.as_ptr()) }
            .to_str()
            .map(str::to_owned)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "interface name is not UTF-8"))
    }
}

// SAFETY: Both commands use the initialized ifreq owned by the exclusively borrowed operation.
// Results are read from that request after success rather than extracted from an uninitialized value.
unsafe impl ioctl::Ioctl for &mut TunIoctl {
    type Output = ();

    // TUNSETIFF also writes back into the request despite its write-only opcode encoding.
    const IS_MUTATING: bool = true;

    fn opcode(&self) -> ioctl::Opcode {
        // These legacy opcodes encode an integer size, but the driver actually accesses an ifreq.
        match self.command {
            TunCommand::SetIff => libc::TUNSETIFF as ioctl::Opcode,
            TunCommand::GetIff => libc::TUNGETIFF as ioctl::Opcode,
        }
    }

    fn as_ptr(&mut self) -> *mut c_void {
        std::ptr::from_mut(&mut self.request).cast()
    }

    unsafe fn output_from_ptr(_: ioctl::IoctlOutput, _: *mut c_void) -> rustix::io::Result<Self::Output> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct TunInfo {
    pub name: String,
    pub flags: i16,
}

/// Create a new nonpersistent, single-queue TUN, returning its FD and actual name. IFF_TUN_EXCL forbids reuse.
pub fn create(name: &str) -> io::Result<(OwnedFd, String)> {
    let mut operation = TunIoctl::set_iff(name, IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL)?;
    let fd = open("/dev/net/tun", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
    // SAFETY: fd is a live TUN device and operation owns the initialized, writable ifreq borrowed for this call.
    unsafe { ioctl::ioctl(&fd, &mut operation) }?;
    let name = operation.name()?;
    Ok((fd, name))
}

pub fn validate(fd: BorrowedFd<'_>, expected_name: &str) -> io::Result<TunInfo> {
    let mut operation = TunIoctl::get_iff();
    // SAFETY: operation owns the initialized, writable ifreq required by TUNGETIFF.
    unsafe { ioctl::ioctl(fd, &mut operation) }?;
    // SAFETY: the kernel filled the ifreq flags field for TUNGETIFF.
    let flags = unsafe { operation.request.ifr_ifru.ifru_flags };
    let name = operation.name()?;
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
