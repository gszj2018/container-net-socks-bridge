//! Nonblocking seqpacket primitives with owned descriptors and bounded operations.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::io::unix::AsyncFd;
use tokio::time::{sleep, timeout};

use super::fd::{receive_once, send_once};
use crate::common::config::validate_socket_path;
use crate::common::protocol::codec::{self, MAX_PACKET_SIZE};
use crate::common::protocol::message::Message;

pub struct Seqpacket(AsyncFd<OwnedFd>);

impl AsFd for Seqpacket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.get_ref().as_fd()
    }
}

pub(super) fn new_socket() -> io::Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?)
}

pub(super) fn socket_address(path: &Path) -> io::Result<SocketAddrUnix> {
    validate_socket_path(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(SocketAddrUnix::new(path)?)
}

impl Seqpacket {
    pub(super) fn from_owned(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: OwnedFd keeps the descriptor open and stable until deregistration. The AsyncFd
        // stays private to Seqpacket, which never replaces its inner descriptor or exposes mutable access.
        Ok(Self(unsafe { AsyncFd::register(fd)? }))
    }

    pub async fn connect(path: &Path, deadline: Duration) -> io::Result<Self> {
        let address = socket_address(path)?;
        timeout(deadline, async {
            let socket = Self::from_owned(new_socket()?)?;
            loop {
                match net::connect(socket.as_fd(), &address) {
                    Ok(()) | Err(Errno::ISCONN) => return Ok(socket),
                    Err(Errno::INTR) => tokio::task::yield_now().await,
                    Err(Errno::AGAIN) => {
                        // AF_UNIX reports a full listen queue as EAGAIN, not an in-progress connection.
                        // Wait before retrying connect; writable readiness and SO_ERROR=0 are not success here.
                        // This fixed queue-full yield stays within this connect deadline; Source session recovery
                        // applies its separate exponential backoff after the connection attempt ends.
                        sleep(Duration::from_millis(10)).await;
                    }
                    Err(Errno::INPROGRESS | Errno::ALREADY) => {
                        loop {
                            let mut ready = socket.0.writable().await?;
                            match ready.try_io(|inner| -> io::Result<()> {
                                // The outer result reports getsockopt failure; the inner result is SO_ERROR.
                                net::sockopt::socket_error(inner.get_ref())??;
                                match net::getpeername(inner.get_ref()) {
                                    Ok(_) => Ok(()),
                                    Err(Errno::NOTCONN) => Err(io::ErrorKind::WouldBlock.into()),
                                    Err(error) => Err(error.into()),
                                }
                            }) {
                                Ok(result) => {
                                    result?;
                                    break;
                                }
                                Err(_) => continue,
                            }
                        }
                        return Ok(socket);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect deadline expired"))?
    }

    pub async fn send_message(
        &self,
        message: &Message,
        fd: Option<BorrowedFd<'_>>,
        deadline: Duration,
    ) -> io::Result<()> {
        message
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if message.expected_fds() != usize::from(fd.is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incorrect descriptor count",
            ));
        }
        let packet = codec::encode(message).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        self.send(&packet, fd, deadline).await
    }

    pub async fn receive_message(&self, deadline: Duration) -> io::Result<(Message, Option<OwnedFd>)> {
        let (packet, mut fds) = self.receive(deadline).await?;
        let message = codec::decode(&packet).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        message
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if message.expected_fds() != fds.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "incorrect descriptor count"));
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
        Ok((Self::from_owned(left)?, Self::from_owned(right)?))
    }

    pub async fn send(&self, packet: &[u8], fd: Option<BorrowedFd<'_>>, deadline: Duration) -> io::Result<()> {
        if packet.is_empty() || packet.len() > MAX_PACKET_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid packet size"));
        }
        timeout(deadline, async {
            loop {
                let mut ready = self.0.writable().await?;
                match ready.try_io(|inner| send_once(inner.get_ref().as_fd(), packet, fd)) {
                    Ok(result) => return result,
                    Err(_) => continue,
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "send deadline expired"))?
    }

    pub async fn receive(&self, deadline: Duration) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
        timeout(deadline, async {
            loop {
                let mut ready = self.0.readable().await?;
                match ready.try_io(|inner| receive_once(inner.get_ref().as_fd())) {
                    Ok(result) => return result,
                    Err(_) => continue,
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "receive deadline expired"))?
    }
}
