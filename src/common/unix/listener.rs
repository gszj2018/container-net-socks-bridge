use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::io::{Interest, unix::AsyncFd};

use super::seqpacket::Seqpacket;
use crate::common::config::validate_socket_path;
use crate::common::error::{Error, ErrorKind, Result};

pub struct Listener(AsyncFd<OwnedFd>);

impl Listener {
    /// Binds a new pathname without unlinking any existing filesystem object.
    ///
    /// Call inside an entered Tokio runtime with its I/O driver enabled.
    ///
    /// # Panics
    ///
    /// Panics during registration if no Tokio I/O reactor is available.
    pub fn bind(path: &Path, backlog: u16) -> Result<Self> {
        if backlog == 0 {
            return Err(Error::new(ErrorKind::InvalidArgument, "zero backlog"));
        }
        validate_socket_path(path).map_err(Error::map_source(ErrorKind::InvalidArgument))?;
        let address = SocketAddrUnix::new(path)?;
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        net::bind(&fd, &address)?;
        net::listen(&fd, i32::from(backlog))?;
        // SAFETY: The owned listener stays open and its descriptor is never replaced while registered.
        let socket = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }.map_err(io::Error::from)?;
        Ok(Self(socket))
    }

    pub async fn accept(&mut self) -> io::Result<Seqpacket> {
        loop {
            let result = self
                .0
                .async_io(Interest::READABLE, |fd| {
                    net::accept_with(fd, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC).map_err(io::Error::from)
                })
                .await;
            match result {
                Ok(fd) => {
                    // SAFETY: The owned connection stays open and its descriptor is never replaced while registered.
                    let socket = unsafe { AsyncFd::register(fd) }?;
                    return Ok(Seqpacket(socket));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}
