use std::io;
use std::path::Path;

use tokio_seqpacket::UnixSeqpacketListener;

use super::seqpacket::Seqpacket;
use crate::common::config::validate_socket_path;

pub struct Listener(UnixSeqpacketListener);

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
        validate_socket_path(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Ok(Self(UnixSeqpacketListener::bind_with_backlog(
            path,
            i32::from(backlog),
        )?))
    }

    pub async fn accept(&mut self) -> io::Result<Seqpacket> {
        loop {
            match self.0.accept().await {
                Ok(socket) => return Ok(Seqpacket(socket)),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}
