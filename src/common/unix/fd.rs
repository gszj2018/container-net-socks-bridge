//! SCM_RIGHTS transport with owned ancillary data and bounded packets.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags,
};
use tokio::io::{Interest, unix::AsyncFd};

use crate::common::error::{Error, ErrorKind, Result};
use crate::common::protocol::codec::MAX_PACKET_SIZE;

pub(super) async fn send(socket: &AsyncFd<OwnedFd>, packet: &[u8], fd: Option<BorrowedFd<'_>>) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if let Some(ref fd) = fd
        && !control.push(SendAncillaryMessage::ScmRights(std::slice::from_ref(fd)))
    {
        return Err(Error::new(
            ErrorKind::InvalidOutgoingMessage,
            "ancillary buffer too small",
        ));
    }
    loop {
        let result = socket
            .async_io(Interest::WRITABLE, |fd| {
                net::sendmsg(
                    fd,
                    &[IoSlice::new(packet)],
                    &mut control,
                    SendFlags::NOSIGNAL | SendFlags::EOR,
                )
                .map_err(io::Error::from)
            })
            .await;
        match result {
            Ok(sent) if sent == packet.len() => return Ok(()),
            Ok(_) => return Err(Error::new(ErrorKind::IncompleteSend, "short seqpacket send")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) async fn receive(socket: &AsyncFd<OwnedFd>) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut packet = vec![0_u8; MAX_PACKET_SIZE];
    // Allow extra descriptors for protocol validation, but reject ancillary overflow.
    let mut space = [MaybeUninit::uninit(); 128];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    loop {
        let result = socket
            .async_io(Interest::READABLE, |fd| {
                net::recvmsg(
                    fd,
                    &mut [IoSliceMut::new(&mut packet)],
                    &mut control,
                    RecvFlags::CMSG_CLOEXEC,
                )
                .map_err(io::Error::from)
            })
            .await;
        let received = match result {
            Ok(received) => received,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if received.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) {
            // Dropping the buffer closes received rights; Linux closes rights omitted by truncation.
            return Err(Error::new(ErrorKind::InvalidIncomingMessage, "truncated seqpacket"));
        }
        let mut descriptors = Vec::new();
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = message {
                descriptors.extend(fds);
            }
        }
        if received.bytes == 0 {
            return Err(Error::new(
                ErrorKind::EndOfStream,
                "seqpacket receive returned zero bytes",
            ));
        }
        packet.truncate(received.bytes);
        return Ok((packet, descriptors));
    }
}
