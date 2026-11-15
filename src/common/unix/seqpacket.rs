//! Nonblocking seqpacket primitives with owned descriptors.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio_seqpacket::UnixSeqpacket;

use super::fd;
use crate::common::config::validate_socket_path;
use crate::common::protocol::codec::{self, MAX_PACKET_SIZE};
use crate::common::protocol::message::Message;

pub struct Seqpacket(pub(super) UnixSeqpacket);

impl AsFd for Seqpacket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

fn new_socket() -> io::Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?)
}

fn socket_address(path: &Path) -> io::Result<SocketAddrUnix> {
    validate_socket_path(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(SocketAddrUnix::new(path)?)
}

fn codec_error(error: codec::CodecError) -> io::Error {
    let kind = match &error {
        codec::CodecError::InvalidVersion(_) => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, error)
}

impl Seqpacket {
    pub async fn connect(path: &Path) -> io::Result<Self> {
        let address = socket_address(path)?;
        // Keep connect local: the crate's connect can treat AF_UNIX EAGAIN as a pending connection.
        let socket = Self(UnixSeqpacket::try_from(new_socket()?)?);
        loop {
            match net::connect(socket.as_fd(), &address) {
                Ok(()) | Err(Errno::ISCONN) => return Ok(socket),
                Err(Errno::INTR) => tokio::task::yield_now().await,
                Err(Errno::INPROGRESS) => {
                    socket.0.as_async_fd().writable().await?.retain_ready();
                    // The outer result reports getsockopt failure; the inner result is SO_ERROR.
                    net::sockopt::socket_error(socket.as_fd())??;
                    return Ok(socket);
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub async fn send_message(&self, message: &Message, fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
        message
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if message.expected_fds() != usize::from(fd.is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incorrect descriptor count",
            ));
        }
        let packet = codec::encode(message).map_err(codec_error)?;
        self.send(&packet, fd).await
    }

    pub async fn receive_message(&self) -> io::Result<(Message, Option<OwnedFd>)> {
        let (packet, mut fds) = self.receive().await?;
        let message = codec::decode(&packet).map_err(codec_error)?;
        message
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if message.expected_fds() != fds.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "incorrect descriptor count"));
        }
        Ok((message, fds.pop()))
    }

    pub fn pair() -> io::Result<(Self, Self)> {
        let (left, right) = UnixSeqpacket::pair()?;
        Ok((Self(left), Self(right)))
    }

    pub async fn send(&self, packet: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
        if packet.is_empty() || packet.len() > MAX_PACKET_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid packet size"));
        }
        fd::send(&self.0, packet, fd).await
    }

    pub async fn receive(&self) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
        fd::receive(&self.0).await
    }
}
