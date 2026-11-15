//! SCM_RIGHTS transport with owned ancillary data and bounded packets.

use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

use tokio_seqpacket::UnixSeqpacket;
use tokio_seqpacket::ancillary::{AncillaryMessageWriter, OwnedAncillaryMessage};

use crate::common::protocol::codec::MAX_PACKET_SIZE;

// Keep control storage aligned for the crate's cmsghdr reader without raw pointer conversions.
#[repr(C)]
struct ControlBuffer {
    _alignment: [libc::cmsghdr; 0],
    bytes: [u8; 128],
}

impl ControlBuffer {
    fn new() -> Self {
        Self {
            _alignment: [],
            bytes: [0; 128],
        }
    }
}

pub(super) async fn send(socket: &UnixSeqpacket, packet: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let mut space = ControlBuffer::new();
    let mut control = AncillaryMessageWriter::new(&mut space.bytes);
    if let Some(fd) = fd {
        control
            .add_fds([fd])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ancillary buffer too small"))?;
    }
    loop {
        match socket.send_with_ancillary(packet, &mut control).await {
            Ok(sent) if sent == packet.len() => return Ok(()),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short seqpacket send")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

pub(super) async fn receive(socket: &UnixSeqpacket) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut packet = vec![0_u8; MAX_PACKET_SIZE];
    // Allow extra descriptors for protocol validation, but reject ancillary overflow.
    let mut space = ControlBuffer::new();
    loop {
        let (received, control) = match socket.recv_with_ancillary(&mut packet, &mut space.bytes).await {
            Ok(received) => received,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if received.truncated() || received.ancillary_truncated() {
            // Dropping the reader closes received rights; Linux closes rights omitted by truncation.
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated seqpacket"));
        }
        let mut descriptors = Vec::new();
        for message in control.into_messages() {
            match message {
                OwnedAncillaryMessage::FileDescriptors(fds) => descriptors.extend(fds),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected ancillary message",
                    ));
                }
            }
        }
        if received.bytes_read() == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "seqpacket closed"));
        }
        packet.truncate(received.bytes_read());
        return Ok((packet, descriptors));
    }
}
