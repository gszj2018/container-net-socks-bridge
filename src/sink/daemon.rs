use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::instrument::WithSubscriber;

use super::config::{Control, SinkConfig};
use super::instance_lock::InstanceLock;
use super::resolv_conf;
use super::session::{self, Context, Ids};
use super::supervisor::Supervisor;
use super::watchdog::{PanicWatchdog, TaskKind};
use crate::common::unix::listener::Listener;
use crate::common::unix::seqpacket::Seqpacket;

/// The daemon's listener, socket pathname and single-instance lock.
///
/// The socket and lock directories must be trusted and stable for the lifetime of this object.
pub struct Daemon {
    socket_path: Option<SocketPath>,
    listener: Option<Listener>,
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
            socket_path: Some(socket_path),
            listener: Some(listener),
            _instance_lock: instance_lock,
        })
    }

    pub async fn accept(&mut self) -> io::Result<Seqpacket> {
        self.listener
            .as_mut()
            .expect("daemon listener is present")
            .accept()
            .await
    }

    pub(super) async fn serve(mut self, config: SinkConfig, shutdown: CancellationToken) -> io::Result<()> {
        let config = Arc::new(config);
        let shutdown = shutdown.child_token();
        let watchdog = PanicWatchdog::new(config.watchdog.task_panic_threshold);
        let mut supervisor = Supervisor::start(std::env::current_exe()?, shutdown.clone(), watchdog.clone())?;
        let context = Arc::new(Context {
            config: config.clone(),
            slots: Arc::new(Semaphore::new(config.limits.max_sessions as usize)),
            ids: Mutex::new(Ids::new()),
            supervisor: supervisor.client.clone(),
        });
        let pending = Arc::new(Semaphore::new(config.limits.max_pending_handshakes as usize));
        let sessions = TaskTracker::new();
        let mut failure = None;
        let mut supervisor_finished = false;
        tracing::info!(path = %config.control.socket_path.display(), "Sink listening");
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                result = &mut supervisor.done => {
                    supervisor_finished = true;
                    failure = Some(match result {
                        Ok(Err(error)) => error,
                        _ => io::Error::other("worker supervisor terminated unexpectedly"),
                    });
                    break;
                }
                result = self.accept() => {
                    match result {
                        Ok(socket) => {
                            if let Ok(permit) = pending.clone().try_acquire_owned() {
                                let task = sessions.spawn(
                                    session::run(socket, permit, context.clone(), shutdown.clone())
                                        .with_current_subscriber(),
                                );
                                tokio::spawn(
                                    watchdog.clone().observe(task, TaskKind::Session).with_current_subscriber(),
                                );
                            }
                        }
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    }
                }
            }
        }
        supervisor.begin_shutdown();
        let deadline = Instant::now() + Duration::from_millis(config.shutdown.drain_timeout_ms);
        if let Err(error) = self
            .drain(deadline, async {
                sessions.close();
                sessions.wait().await;
                if !supervisor_finished {
                    supervisor.finish().await?;
                }
                Ok(())
            })
            .await
        {
            tracing::error!(%error, "Sink worker drain failed");
            failure.get_or_insert(error);
        }
        tracing::info!("Sink stopped");
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) async fn drain(
        &mut self,
        deadline: Instant,
        cleanup: impl std::future::Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        // Remove the pathname before closing the listener; retain the instance lock throughout draining.
        self.socket_path.take();
        self.listener.take();
        tokio::pin!(cleanup);
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => {
                tracing::error!("Sink drain deadline expired; terminating process");
                // exit skips Rust destructors. Keep the instance lock until the kernel closes it.
                std::process::exit(1);
            }
            result = &mut cleanup => result,
        }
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
