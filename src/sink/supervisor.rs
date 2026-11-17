use std::collections::HashSet;
use std::future::pending;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;

use futures_util::stream::{FuturesUnordered, StreamExt};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::process::Signal;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{Instrument, instrument::WithSubscriber};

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
    id: u64,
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
    pub(crate) fn start(executable: PathBuf, shutdown: CancellationToken) -> io::Result<Self> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let (finished, done) = oneshot::channel();
        let cancellation = shutdown.clone().drop_guard();
        let worker_shutdown = shutdown.clone();
        let thread = std::thread::Builder::new()
            .name("worker-supervisor".into())
            .spawn(
                move || match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime.block_on(supervise(executable, receiver, worker_shutdown, finished)),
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
        id: u64,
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
                id,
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

pub(crate) fn command(executable: &Path, tun: OwnedFd) -> io::Result<Command> {
    let tun = if tun.as_raw_fd() < 3 {
        rustix::io::fcntl_dupfd_cloexec(&tun, 3)?
    } else {
        tun
    };
    let parent = rustix::process::getpid();
    let mut command = Command::new(executable);
    command
        .arg("__worker")
        .env(TUN_FD_ENV, tun.as_raw_fd().to_string())
        .env(PARENT_PID_ENV, parent.as_raw_nonzero().get().to_string())
        .stdin(Stdio::piped())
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
            let mut flags = fcntl_getfd(&tun)?;
            flags.remove(FdFlags::CLOEXEC);
            fcntl_setfd(&tun, flags)?;
            Ok(())
        });
    }
    Ok(command)
}

// Drop the child before retained stdin so kill_on_drop runs before a partial input gets EOF.
struct Process {
    child: Child,
    input: Option<ChildStdin>,
    pid: u32,
}

impl Process {
    fn spawn(executable: &Path, tun: OwnedFd) -> io::Result<Self> {
        let mut command = tokio::process::Command::from(command(executable, tun)?);
        command.kill_on_drop(true);
        let mut child = command.spawn()?;
        // Release the command's TUN owner before returning or publishing startup completion.
        drop(command);
        Ok(Self {
            pid: child.id().expect("newly spawned worker must have a process ID"),
            input: child.stdin.take(),
            child,
        })
    }
}

pub(super) async fn deliver<W: AsyncWrite + Unpin>(
    input: &mut Option<W>,
    yaml: &str,
    deadline: Instant,
    stop: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "worker startup cancelled")),
        _ = sleep_until(deadline) => return Err(io::Error::new(io::ErrorKind::TimedOut, "worker startup deadline expired")),
        result = async {
            input.as_mut().ok_or_else(|| io::Error::other("worker stdin is unavailable"))?
                .write_all(yaml.as_bytes()).await
        } => result?,
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "worker startup deadline expired",
        ));
    }
    input.take(); // EOF only after successful delivery; retain partial input on failure.
    Ok(())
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
    let mut process = match Process::spawn(executable, start.tun.take().unwrap()) {
        Ok(process) => process,
        Err(error) => {
            tracing::warn!(%error, "worker exec failed");
            start.complete(Err(error));
            return;
        }
    };
    let pid = process.pid;
    tracing::info!(worker_pid = pid, "worker exec completed; daemon TUN descriptor closed");
    let result = deliver(&mut process.input, &start.config, start.deadline, &start.stop).await;
    match &result {
        Ok(()) => tracing::info!(
            worker_pid = pid,
            "worker configuration sent; daemon TUN descriptor closed"
        ),
        Err(error) => tracing::warn!(%error, worker_pid = pid, "worker startup failed"),
    }
    let startup_failed = result.is_err();
    start.complete(result.map(|()| pid));
    let outcome = if startup_failed {
        // Startup failure may kill before Source control closes; no stop request is needed.
        None
    } else {
        tokio::select! {
            biased;
            result = process.child.wait() => Some(result),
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
    if let Err(error) = process.child.start_kill() {
        report_failure(&mut start, &error, pid);
    }
    tracing::debug!(worker_pid = pid, "worker SIGKILL requested");
    match process.child.wait().await {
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
) {
    let mut workers = FuturesUnordered::new();
    let mut ids = HashSet::new();
    let mut receiver_open = true;
    loop {
        if !receiver_open && ids.is_empty() {
            let _ = finished.send(Ok(()));
            return;
        }
        tokio::select! {
            biased;
            _ = shutdown.cancelled(), if !receiver.is_closed() => receiver.close(),
            Some(id) = workers.next(), if !workers.is_empty() => { ids.remove(&id); }
            request = receiver.recv(), if receiver_open => {
                match request {
                    Some(mut start) => {
                        if !ids.insert(start.id) {
                            start.tun.take();
                            start.complete(Err(io::Error::new(io::ErrorKind::AlreadyExists, "worker session is already supervised")));
                        } else {
                            let id = start.id;
                            let dispatch = start.dispatch.clone();
                            let span = start.span.clone();
                            let executable = executable.clone();
                            workers.push(async move {
                                worker(&executable, start).await;
                                id
                            }.instrument(span).with_subscriber(dispatch));
                        }
                    }
                    None => {
                        receiver_open = false;
                        shutdown.cancel();
                    }
                }
            }
        }
    }
}
