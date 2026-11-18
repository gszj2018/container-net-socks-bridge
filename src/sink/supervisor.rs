use std::fs::File;
use std::future::pending;
use std::io::{self, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;

use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_getfd, fcntl_setfd};
use rustix::process::Signal;
use tokio::process::Child;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;
use tracing::{Instrument, instrument::WithSubscriber};

use super::watchdog::{PanicWatchdog, TaskKind};
use super::worker::{PARENT_PID_ENV, TUN_FD_ENV, validate_config};

pub(crate) struct Lease {
    pub(crate) started: oneshot::Receiver<io::Result<u32>>,
    pub(crate) exited: oneshot::Receiver<ExitStatus>,
    _stop: DropGuard,
}

#[derive(Clone)]
pub(crate) struct Client {
    sender: mpsc::UnboundedSender<Start>,
    shutdown: CancellationToken,
}

struct Start {
    tun: Option<OwnedFd>,
    config: String,
    deadline: Instant,
    started: Option<oneshot::Sender<io::Result<u32>>>,
    exited: Option<oneshot::Sender<ExitStatus>>,
    stop: CancellationToken,
    _slot: Arc<OwnedSemaphorePermit>,
    span: tracing::Span,
    dispatch: tracing::Dispatch,
}

impl Start {
    fn complete(&mut self, result: io::Result<u32>) {
        if let Some(reply) = self.started.take() {
            let _ = reply.send(result);
        }
    }
}

pub(crate) struct Supervisor {
    pub(crate) client: Client,
    pub(crate) done: oneshot::Receiver<io::Result<()>>,
    thread: Option<JoinHandle<()>>,
    _cancel_on_drop: DropGuard,
}

impl Supervisor {
    pub(crate) fn start(executable: PathBuf, shutdown: CancellationToken, watchdog: PanicWatchdog) -> io::Result<Self> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let (finished, done) = oneshot::channel();
        let cancellation = shutdown.clone().drop_guard();
        let worker_shutdown = shutdown.clone();
        let thread = std::thread::Builder::new()
            .name("worker-supervisor".into())
            .spawn(
                move || match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => {
                        runtime.block_on(supervise(executable, receiver, worker_shutdown, finished, watchdog))
                    }
                    Err(error) => {
                        let _ = finished.send(Err(error));
                    }
                },
            )?;
        Ok(Self {
            client: Client { sender, shutdown },
            done,
            thread: Some(thread),
            _cancel_on_drop: cancellation,
        })
    }

    pub(crate) fn begin_shutdown(&self) {
        self.client.shutdown.cancel();
    }

    pub(crate) async fn finish(&mut self) -> io::Result<()> {
        let result = (&mut self.done)
            .await
            .map_err(|_| io::Error::other("worker supervisor terminated unexpectedly"))?;
        if self.thread.as_ref().is_some_and(JoinHandle::is_finished) {
            self.thread
                .take()
                .unwrap()
                .join()
                .map_err(|_| io::Error::other("worker supervisor panicked"))?;
        }
        result
    }
}

impl Client {
    pub(crate) fn start(
        &self,
        slot: Arc<OwnedSemaphorePermit>,
        tun: OwnedFd,
        config: String,
        deadline: Instant,
    ) -> io::Result<Lease> {
        validate_config(&config)?;
        let (started, startup) = oneshot::channel();
        let (exited, exit) = oneshot::channel();
        let stop = self.shutdown.child_token().drop_guard();
        // Requests remain bounded by session slots and the configuration size limit.
        self.sender
            .send(Start {
                tun: Some(tun),
                config,
                deadline,
                started: Some(started),
                exited: Some(exited),
                stop: stop.token().clone(),
                _slot: slot,
                span: tracing::Span::current(),
                dispatch: tracing::dispatcher::get_default(Clone::clone),
            })
            .map_err(|_| io::Error::other("worker supervisor is unavailable"))?;
        Ok(Lease {
            started: startup,
            exited: exit,
            _stop: stop,
        })
    }
}

pub(super) fn config_stdin(yaml: &str) -> io::Result<File> {
    let fd = memfd_create("cnet-sbr-config", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
    let mut file = File::from(fd);
    file.write_all(yaml.as_bytes())?;
    file.rewind()?;
    fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    Ok(file)
}

fn move_fd_above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() < 3 {
        fcntl_dupfd_cloexec(&fd, 3).map_err(Into::into)
    } else {
        Ok(fd)
    }
}

fn clear_cloexec(fd: &OwnedFd) -> io::Result<()> {
    let mut flags = fcntl_getfd(fd)?;
    flags.remove(FdFlags::CLOEXEC);
    fcntl_setfd(fd, flags).map_err(Into::into)
}

pub(crate) fn command(executable: &Path, tun: OwnedFd, yaml: &str) -> io::Result<Command> {
    let tun = move_fd_above_stdio(tun)?;
    let parent = rustix::process::getpid();
    let mut command = Command::new(executable);
    command
        .arg("__worker")
        .env(TUN_FD_ENV, tun.as_raw_fd().to_string())
        .env(PARENT_PID_ENV, parent.as_raw_nonzero().get().to_string())
        .stdin(Stdio::from(config_stdin(yaml)?))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // SAFETY: only async-signal-safe prctl/getppid/fcntl and raw OS-error construction run after
    // fork. The command owns the TUN through spawn; only the child's CLOEXEC flag is changed.
    unsafe {
        command.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
            if rustix::process::getppid() != Some(parent) {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            clear_cloexec(&tun)
        });
    }
    Ok(command)
}

fn spawn(executable: &Path, tun: OwnedFd, yaml: String) -> io::Result<Child> {
    let mut command = tokio::process::Command::from(command(executable, tun, &yaml)?);
    command.kill_on_drop(true);
    let child = command.spawn()?;
    // Close the daemon's TUN and memfd copies before reporting startup.
    drop(command);
    Ok(child)
}

fn report_exit(start: &mut Start, status: ExitStatus, pid: u32) {
    if let Some(reply) = start.exited.take() {
        let _ = reply.send(status);
    }
    tracing::info!(worker_pid = pid, code = ?status.code(), signal = ?status.signal(),
        success = status.success(), "worker reaped");
}

fn report_failure(start: &mut Start, error: &io::Error, pid: u32) {
    start.exited.take(); // Supervision failure is not an observed process exit.
    tracing::error!(%error, worker_pid = pid, "cannot confirm worker exit; retaining session slot");
}

async fn worker(executable: &Path, mut start: Start) {
    let mut child = match spawn(executable, start.tun.take().unwrap(), std::mem::take(&mut start.config)) {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(%error, "worker launch failed");
            start.complete(Err(error));
            return;
        }
    };
    let pid = child.id().expect("newly spawned worker must have a process ID");
    // The worker can read stdin as soon as it execs, even if startup is rejected here.
    let result = if start.stop.is_cancelled() {
        Err(io::Error::new(io::ErrorKind::Interrupted, "worker startup cancelled"))
    } else if Instant::now() >= start.deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "worker startup deadline expired",
        ))
    } else {
        Ok(pid)
    };
    match &result {
        Ok(_) => tracing::info!(
            worker_pid = pid,
            "worker exec completed with configuration on stdin; daemon descriptors closed"
        ),
        Err(error) => tracing::warn!(%error, worker_pid = pid, "worker startup failed"),
    }
    let startup_failed = result.is_err();
    start.complete(result);
    let outcome = if startup_failed {
        // Startup failure may kill before Source control closes; no stop request is needed.
        None
    } else {
        tokio::select! {
            biased;
            result = child.wait() => Some(result),
            _ = start.stop.cancelled() => None,
        }
    };
    if let Some(result) = outcome {
        match result {
            Ok(status) => {
                report_exit(&mut start, status, pid);
                return;
            }
            Err(error) => {
                report_failure(&mut start, &error, pid);
                start.stop.cancelled().await;
            }
        }
    }
    if let Err(error) = child.start_kill() {
        report_failure(&mut start, &error, pid);
    }
    tracing::debug!(worker_pid = pid, "worker SIGKILL requested");
    match child.wait().await {
        Ok(status) => report_exit(&mut start, status, pid),
        Err(error) => {
            report_failure(&mut start, &error, pid);
            // Keep ownership and quota until the daemon's process-level exit.
            pending::<()>().await;
        }
    }
}

async fn supervise(
    executable: PathBuf,
    mut receiver: mpsc::UnboundedReceiver<Start>,
    shutdown: CancellationToken,
    finished: oneshot::Sender<io::Result<()>>,
    watchdog: PanicWatchdog,
) {
    let workers = TaskTracker::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled(), if !receiver.is_closed() => receiver.close(),
            request = receiver.recv() => {
                let Some(start) = request else { break };
                let dispatch = start.dispatch.clone();
                let span = start.span.clone();
                let executable = executable.clone();
                let task = workers.spawn(async move {
                    worker(&executable, start).await;
                }.instrument(span.clone()).with_subscriber(dispatch.clone()));
                tokio::spawn(
                    watchdog.clone().observe(task, TaskKind::Worker).instrument(span).with_subscriber(dispatch),
                );
            }
        }
    }
    shutdown.cancel();
    workers.close();
    workers.wait().await;
    let _ = finished.send(Ok(()));
}
