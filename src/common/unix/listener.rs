use std::io;
use std::path::Path;

use tokio_seqpacket::UnixSeqpacketListener;

use super::seqpacket::Seqpacket;
use crate::common::config::validate_socket_path;
use crate::common::error::{Error, ErrorKind, Result};

pub struct Listener(UnixSeqpacketListener);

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
        validate_socket_path(path)
            .map_err(|error| Error::with_source(ErrorKind::InvalidArgument, error.to_string(), error))?;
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
