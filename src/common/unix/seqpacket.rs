//! Nonblocking seqpacket primitives with owned descriptors.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::io::unix::AsyncFd;

use super::fd;
use crate::common::config::validate_socket_path;
use crate::common::error::{Error, ErrorKind, Result};
use crate::common::protocol::codec::{self, MAX_PACKET_SIZE};
use crate::common::protocol::message::Message;

#[cfg(test)]
#[path = "../../unit_tests/common/unix/seqpacket_tests.rs"]
mod tests;

pub struct Seqpacket(pub(super) AsyncFd<OwnedFd>);

fn codec_error(error: codec::CodecError, kind: ErrorKind) -> Error {
    let kind = match &error {
        codec::CodecError::InvalidVersion(_) => ErrorKind::UnsupportedProtocolVersion,
        _ => kind,
    };
    Error::from_source(kind, error)
}

impl Seqpacket {
    /// Borrow the underlying socket descriptor for testing.
    pub fn borrow_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    async fn connect_impl(path: &Path) -> io::Result<Self> {
        let address = SocketAddrUnix::new(path)?;
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        loop {
            match net::connect(&fd, &address) {
                Ok(()) | Err(Errno::INPROGRESS) => break,
                Err(Errno::INTR) => tokio::task::yield_now().await,
                Err(error) => return Err(error.into()),
            }
        }
        // SAFETY: The owned socket stays open and its descriptor is never replaced while registered.
        let socket = unsafe { AsyncFd::register(fd) }?;
        socket.writable().await?.retain_ready();
        net::sockopt::socket_error(socket.get_ref())??;
        Ok(Self(socket))
    }

    pub async fn connect(path: &Path) -> Result<Self> {
        validate_socket_path(path).map_err(Error::map_source(ErrorKind::InvalidArgument))?;
        Ok(Self::connect_impl(path).await?)
    }

    pub async fn send_message(&self, message: &Message, fd: Option<BorrowedFd<'_>>) -> Result<()> {
        message
            .validate()
            .map_err(Error::map_message(ErrorKind::InvalidOutgoingMessage))?;
        if message.expected_fds() != usize::from(fd.is_some()) {
            return Err(Error::new(
                ErrorKind::InvalidOutgoingMessage,
                "incorrect descriptor count",
            ));
        }
        let packet = codec::encode(message).map_err(|error| codec_error(error, ErrorKind::InvalidOutgoingMessage))?;
        self.send(&packet, fd).await
    }

    pub async fn receive_message(&self) -> Result<(Message, Option<OwnedFd>)> {
        let (packet, mut fds) = self.receive().await?;
        let message = codec::decode(&packet).map_err(|error| codec_error(error, ErrorKind::InvalidIncomingMessage))?;
        message
            .validate()
            .map_err(Error::map_message(ErrorKind::InvalidIncomingMessage))?;
        if message.expected_fds() != fds.len() {
            return Err(Error::new(
                ErrorKind::InvalidIncomingMessage,
                "incorrect descriptor count",
            ));
        }
        Ok((message, fds.pop()))
    }

    pub fn pair() -> io::Result<(Self, Self)> {
        let (left, right) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        // SAFETY: Both owned sockets stay open and their descriptors are never replaced while registered.
        Ok(unsafe { (Self(AsyncFd::register(left)?), Self(AsyncFd::register(right)?)) })
    }

    pub async fn send(&self, packet: &[u8], fd: Option<BorrowedFd<'_>>) -> Result<()> {
        if packet.is_empty() || packet.len() > MAX_PACKET_SIZE {
            return Err(Error::new(ErrorKind::InvalidOutgoingMessage, "invalid packet size"));
        }
        fd::send(&self.0, packet, fd).await
    }

    pub async fn receive(&self) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
        fd::receive(&self.0).await
    }
}
