use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};

use super::config::{Control, SinkConfig};
use super::instance_lock::InstanceLock;
use super::resolv_conf;
use crate::common::unix::listener::Listener;
use crate::common::unix::seqpacket::Seqpacket;

/// A daemon-owned listener and its startup resources, without session or worker orchestration.
///
/// The socket and lock directories must be trusted and stable for the lifetime of this object.
pub struct Daemon {
    listener: Listener,
    _socket_path: SocketPath,
    _instance_lock: InstanceLock,
}

impl Daemon {
    /// Validate configuration, acquire the nonblocking instance lock, update the controlled
    /// resolver file, and only then remove an existing socket and bind inside a Tokio I/O runtime.
    ///
    /// This startup boundary alone does not implement the Sink session protocol or start workers.
    pub fn bind(config: &SinkConfig) -> io::Result<Self> {
        config
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let instance_lock = InstanceLock::acquire(&config.instance.lock_path)?;
        resolv_conf::update(&config.mapdns)?;
        remove_existing_socket(&config.control.socket_path)?;
        let listener = Listener::bind(&config.control.socket_path, config.control.listen_backlog as u16)?;
        let socket_path = SocketPath {
            path: config.control.socket_path.clone(),
        };
        configure_socket(&config.control)?;
        Ok(Self {
            listener,
            _socket_path: socket_path,
            _instance_lock: instance_lock,
        })
    }

    pub async fn accept(&mut self) -> io::Result<Seqpacket> {
        self.listener.accept().await
    }
}

fn configure_socket(config: &Control) -> io::Result<()> {
    chown(&config.socket_path, None, Some(config.socket_gid))?;
    fs::set_permissions(&config.socket_path, Permissions::from_mode(config.socket_mode))
}

fn remove_existing_socket(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control path is not a Unix socket",
        ));
    }
    fs::remove_file(path)
}

struct SocketPath {
    path: PathBuf,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(%error, path = %self.path.display(), "could not remove daemon control socket");
        }
    }
}
