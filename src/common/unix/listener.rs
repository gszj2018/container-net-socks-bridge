use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::{self, SocketFlags};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::time::timeout;

use super::seqpacket::{Seqpacket, new_socket, socket_address};

pub struct Listener(AsyncFd<OwnedFd>);

impl Listener {
    /// Binds a new pathname without unlinking any existing filesystem object.
    ///
    /// Call inside an entered Tokio runtime with its I/O driver enabled.
    ///
    /// # Panics
    ///
    /// Panics during registration if no Tokio I/O reactor is available.
    pub fn bind(path: &Path, backlog: u16) -> io::Result<Self> {
        if backlog == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero backlog"));
        }
        let address = socket_address(path)?;
        let fd = new_socket()?;
        net::bind(&fd, &address)?;
        net::listen(&fd, i32::from(backlog))?;
        // SAFETY: OwnedFd keeps the descriptor open and stable until deregistration. Listener owns
        // the private AsyncFd and never replaces its inner descriptor or exposes mutable access.
        Ok(Self(unsafe {
            AsyncFd::register_with_interest(fd, Interest::READABLE)?
        }))
    }

    pub async fn accept(&self, deadline: Duration) -> io::Result<Seqpacket> {
        timeout(deadline, async {
            loop {
                let mut guard = self.0.readable().await?;
                match guard.try_io(|inner| {
                    loop {
                        match net::accept_with(inner.get_ref(), SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                            Ok(fd) => return Seqpacket::from_owned(fd),
                            Err(Errno::INTR) => continue,
                            Err(error) => return Err(error.into()),
                        }
                    }
                }) {
                    Ok(result) => return result,
                    Err(_) => continue,
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "accept deadline expired"))?
    }
}
