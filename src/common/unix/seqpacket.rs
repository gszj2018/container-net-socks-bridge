//! Nonblocking seqpacket primitives with owned descriptors.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio_seqpacket::UnixSeqpacket;

use super::fd;
use crate::common::config::validate_socket_path;
use crate::common::error::{Error, ErrorKind, Result};
use crate::common::protocol::codec::{self, MAX_PACKET_SIZE};
use crate::common::protocol::message::Message;

pub struct Seqpacket(pub(super) UnixSeqpacket);

impl AsFd for Seqpacket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

fn codec_error(error: codec::CodecError, kind: ErrorKind) -> Error {
    let kind = match &error {
        codec::CodecError::InvalidVersion(_) => ErrorKind::UnsupportedProtocolVersion,
        _ => kind,
    };
    Error::with_source(kind, error.to_string(), error)
}

trait UnixSeqpacketExt: Sized {
    /// Connects a Unix seqpacket socket without treating AF_UNIX `EAGAIN` as a pending connection.
    ///
    /// Replaces [`UnixSeqpacket::connect`] to avoid reporting a successful connection when the listen queue is full.
    async fn connect_ex<P: AsRef<Path>>(path: P) -> io::Result<Self>;
}

impl UnixSeqpacketExt for UnixSeqpacket {
    async fn connect_ex<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let address = SocketAddrUnix::new(path.as_ref())?;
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
        let socket = Self::try_from(fd)?;
        socket.as_async_fd().writable().await?.retain_ready();
        match socket.take_error()? {
            Some(e) => Err(e),
            None => Ok(socket),
        }
    }
}

impl Seqpacket {
    pub async fn connect(path: &Path) -> Result<Self> {
        validate_socket_path(path)
            .map_err(|error| Error::with_source(ErrorKind::InvalidArgument, error.to_string(), error))?;
        Ok(Self(UnixSeqpacket::connect_ex(path).await?))
    }

    pub async fn send_message(&self, message: &Message, fd: Option<BorrowedFd<'_>>) -> Result<()> {
        message
            .validate()
            .map_err(|error| Error::new(ErrorKind::InvalidOutgoingMessage, error))?;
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
            .map_err(|error| Error::new(ErrorKind::InvalidIncomingMessage, error))?;
        if message.expected_fds() != fds.len() {
            return Err(Error::new(
                ErrorKind::InvalidIncomingMessage,
                "incorrect descriptor count",
            ));
        }
        Ok((message, fds.pop()))
    }

    pub fn pair() -> io::Result<(Self, Self)> {
        let (left, right) = UnixSeqpacket::pair()?;
        Ok((Self(left), Self(right)))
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
