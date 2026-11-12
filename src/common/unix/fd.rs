//! SCM_RIGHTS transport. Rustix owns received descriptors, including unread ancillary data.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags,
};

use crate::common::protocol::codec::MAX_PACKET_SIZE;

pub(super) fn send_once(socket: BorrowedFd<'_>, packet: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let iov = [IoSlice::new(packet)];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let descriptors = fd.map(|fd| [fd]);
    if let Some(ref descriptors) = descriptors
        && !control.push(SendAncillaryMessage::ScmRights(descriptors))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ancillary buffer too small",
        ));
    }
    loop {
        match net::sendmsg(socket, &iov, &mut control, SendFlags::NOSIGNAL) {
            Ok(sent) if sent == packet.len() => return Ok(()),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short seqpacket send")),
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) fn receive_once(socket: BorrowedFd<'_>) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut packet = vec![0_u8; MAX_PACKET_SIZE];
    let mut iov = [IoSliceMut::new(&mut packet)];
    // Allow extra descriptors so protocol errors can be diagnosed. Overflow is rejected using CTRUNC.
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8), ScmCredentials(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        match net::recvmsg(socket, &mut iov, &mut control, RecvFlags::CMSG_CLOEXEC) {
            Ok(received) => break received,
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    };
    if received.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) {
        // Dropping control closes received SCM_RIGHTS; Linux closes rights omitted by truncation.
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated seqpacket"));
    }
    let mut descriptors = Vec::new();
    let mut unexpected = false;
    for message in control.drain() {
        match message {
            RecvAncillaryMessage::ScmRights(fds) => descriptors.extend(fds),
            // Reject every recognized ancillary type except SCM_RIGHTS. Types unknown to rustix
            // are silently skipped by its iterator, as permitted by the transport contract.
            _ => unexpected = true,
        }
    }
    if unexpected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected ancillary message",
        ));
    }
    if received.bytes == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "seqpacket closed"));
    }
    packet.truncate(received.bytes);
    Ok((packet, descriptors))
}
