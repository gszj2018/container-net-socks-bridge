use std::future::Future;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::Rng;
use tokio::process::Child;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::config::SinkConfig;
use super::mapdns;
use super::worker::{engine::EngineConfig, launch};
use crate::common::error::{Error, ErrorKind, Result};
use crate::common::linux::tun;
use crate::common::protocol::message::{Attached, ErrorMessage, Message};
use crate::common::time::with_deadline;
use crate::common::unix::seqpacket::Seqpacket;

#[cfg(test)]
#[path = "../unit_tests/sink/session_tests.rs"]
mod tests;

struct SessionKey {
    sink_epoch: [u8; 16],
    session_id: u64,
}

impl SessionKey {
    fn interface_token(&self) -> String {
        let epoch: String = self.sink_epoch.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("cnet-sbr:{epoch}:{:016x}", self.session_id)
    }
}

pub(super) struct Ids {
    epoch: [u8; 16],
    next: Option<u64>,
}

impl Ids {
    pub fn new() -> Self {
        let mut epoch = [0; 16];
        rand::rng().fill_bytes(&mut epoch);
        Self { epoch, next: Some(1) }
    }

    fn allocate(&mut self) -> Result<SessionKey> {
        let session_id = self
            .next
            .ok_or_else(|| Error::new(ErrorKind::SequenceExhausted, "Sink session_id exhausted"))?;
        self.next = session_id.checked_add(1);
        Ok(SessionKey {
            sink_epoch: self.epoch,
            session_id,
        })
    }
}

pub(super) struct Context {
    pub config: Arc<SinkConfig>,
    pub slots: Arc<Semaphore>,
    pub ids: Mutex<Ids>,
    pub executable: PathBuf,
}

// Field order closes the control socket before the lifeline writer on implicit drop.
// finish() preserves that order explicitly.
struct Session {
    socket: Seqpacket,
    worker: Option<(OwnedFd, Child)>,
    slot: Option<OwnedSemaphorePermit>,
    pending: Option<OwnedSemaphorePermit>,
    span: tracing::Span,
}

enum End {
    Cancelled,
    Rejected,
    Control(Error),
    Worker(io::Result<ExitStatus>),
}

impl Session {
    fn finish(self, result: Result<End>) {
        let Self {
            socket,
            mut worker,
            span,
            ..
        } = self;
        drop(socket);
        if !matches!(&result, Ok(End::Worker(Ok(_))))
            && let Some((_, child)) = &mut worker
        {
            match child.start_kill() {
                Ok(()) => tracing::debug!(parent: &span, "worker SIGKILL requested"),
                Err(error) => tracing::warn!(parent: &span, %error, "could not request worker SIGKILL"),
            }
        }
        if worker.is_some() {
            drop(worker);
            tracing::debug!(parent: &span, "worker lifeline writer closed");
        }
        match result {
            Ok(End::Worker(Ok(status))) => tracing::warn!(parent: &span, code = ?status.code(),
                signal = ?status.signal(), success = status.success(), "worker exit observed"),
            Ok(End::Worker(Err(error))) => tracing::warn!(parent: &span, %error, "could not observe worker exit"),
            Ok(End::Control(error)) | Err(error) if error.kind() != ErrorKind::EndOfStream => {
                tracing::warn!(parent: &span, %error, "Sink control session ended");
            }
            _ => (),
        }
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::UnexpectedMessage, message)
}

pub(super) async fn run(
    socket: Seqpacket,
    pending: OwnedSemaphorePermit,
    context: Arc<Context>,
    stopping: CancellationToken,
) {
    let mut session = Session {
        socket,
        worker: None,
        slot: None,
        pending: Some(pending),
        span: tracing::Span::none(),
    };
    let result = tokio::select! {
        biased;
        _ = stopping.cancelled() => Ok(End::Cancelled),
        result = establish(&mut session, &context) => result,
    };
    session.finish(result);
}

async fn reject(socket: &Seqpacket, code: &str, deadline: Instant) -> Result<()> {
    let error = Message::Error(ErrorMessage {
        code: code.into(),
        message: "Sink cannot admit this session".into(),
    });
    with_deadline(
        deadline,
        socket.send_message(&error, None),
        "HELLO rejection deadline expired",
    )
    .await
}

async fn establish(session: &mut Session, context: &Context) -> Result<End> {
    let config = &context.config;
    let hello_deadline = Instant::now() + Duration::from_millis(config.control.handshake_timeout_ms);
    let (Message::Hello(hello), None) = with_deadline(
        hello_deadline,
        session.socket.receive_message(),
        "HELLO deadline expired",
    )
    .await?
    else {
        return Err(invalid("expected HELLO without a descriptor"));
    };
    if let Err(error) = config.validate_hello(&hello) {
        reject(&session.socket, "INVALID_HELLO", hello_deadline).await?;
        return Err(Error::with_source(
            ErrorKind::InvalidHello,
            "HELLO conflicts with Sink policy",
            error,
        ));
    }
    session.slot = match context.slots.clone().try_acquire_owned() {
        Ok(slot) => Some(slot),
        Err(_) => {
            reject(&session.socket, "BUSY", hello_deadline).await?;
            return Ok(End::Rejected);
        }
    };
    let key = context
        .ids
        .lock()
        .map_err(|_| Error::new(ErrorKind::InternalState, "session allocator poisoned"))?
        .allocate();
    let key = match key {
        Ok(key) => key,
        Err(error) => {
            tracing::error!(%error, "cannot allocate another Sink session");
            reject(&session.socket, "EXHAUSTED", hello_deadline).await?;
            return Err(error);
        }
    };
    let offer = mapdns::offer(config, key.interface_token(), hello.attach_seq)?;
    let span = tracing::info_span!("sink_session", sink_epoch = ?key.sink_epoch,
        session_id = key.session_id, session_name = %hello.session_name, attach_seq = hello.attach_seq,
        interface_token = %offer.interface_token, worker_pid = tracing::field::Empty);
    session.span = span.clone();
    async {
        tracing::info!(active_sessions = config.limits.max_sessions as usize - context.slots.available_permits(),
            slot = offer.mapdns.slot, active_cidr = %offer.mapdns.active_cidr, "session admitted");
        with_deadline(
            hello_deadline,
            session.socket.send_message(&Message::Offer(offer.clone()), None),
            "OFFER deadline expired",
        )
        .await?;
        let attach_deadline = Instant::now() + Duration::from_millis(config.control.handshake_timeout_ms);
        let (message, fd) = with_deadline(
            attach_deadline,
            session.socket.receive_message(),
            "ATTACH deadline expired",
        )
        .await?;
        let (Message::AttachTun(attach), Some(fd)) = (message, fd) else {
            return Err(invalid("expected ATTACH_TUN with a descriptor"));
        };
        if !matches_interface(&hello.interface, &attach.interface) {
            return Err(invalid("attached interface does not match HELLO"));
        }
        tun::validate(fd.as_fd(), &attach.interface)?;
        let engine = EngineConfig::new(config, &offer, hello.mtu).yaml()?;
        let (_, child) = session.worker.insert(launch::spawn(&context.executable, fd, &engine)?);
        let worker_pid = child.id().expect("newly spawned worker must have a process ID");
        tracing::Span::current().record("worker_pid", worker_pid);
        tracing::info!(
            worker_pid,
            "worker exec completed with configuration on stdin; daemon descriptors closed"
        );
        complete_handoff(
            &session.socket,
            &mut session.pending,
            attach_deadline,
            &attach.interface,
            child.wait(),
        )
        .await
    }
    .instrument(span)
    .await
}

async fn complete_handoff(
    socket: &Seqpacket,
    pending: &mut Option<OwnedSemaphorePermit>,
    attach_deadline: Instant,
    interface: &str,
    wait: impl Future<Output = io::Result<ExitStatus>>,
) -> Result<End> {
    // Keep a transport error distinct from expiry of the handshake timer.
    let sent = with_deadline(
        attach_deadline,
        async { Ok(socket.send_message(&Message::Attached(Attached {}), None).await) },
        "ATTACHED deadline expired",
    )
    .await?;
    if let Err(error) = sent {
        return Ok(End::Control(error));
    }
    pending.take();
    tracing::info!(%interface, "worker inherited TUN; daemon descriptor closed; ATTACHED sent");
    Ok(maintain(socket, wait).await)
}

fn matches_interface(requested: &str, actual: &str) -> bool {
    match requested.split_once("%d") {
        None => requested == actual,
        Some((prefix, suffix)) => actual
            .strip_prefix(prefix)
            .and_then(|name| name.strip_suffix(suffix))
            .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())),
    }
}

async fn maintain(socket: &Seqpacket, wait: impl Future<Output = io::Result<ExitStatus>>) -> End {
    tokio::select! {
        biased;
        result = wait => End::Worker(result),
        result = socket.receive_message() => End::Control(match result {
            Ok(_) => invalid("unexpected Source message after ATTACH_TUN"),
            Err(error) => error,
        }),
    }
}
