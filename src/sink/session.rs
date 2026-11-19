use std::io;
use std::os::fd::AsFd;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::Rng;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::config::SinkConfig;
use super::mapdns;
use super::supervisor::{Client, Lease};
use super::worker::engine::EngineConfig;
use crate::common::linux::tun;
use crate::common::protocol::message::{Attached, ErrorMessage, Message};
use crate::common::time::with_deadline;
use crate::common::unix::seqpacket::Seqpacket;

pub(super) struct SessionKey {
    pub(super) sink_epoch: [u8; 16],
    pub(super) session_id: u64,
}

impl SessionKey {
    pub(super) fn interface_token(&self) -> String {
        let epoch: String = self.sink_epoch.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("cnet-sbr:{epoch}:{:016x}", self.session_id)
    }
}

pub(super) struct Ids {
    pub epoch: [u8; 16],
    pub next: Option<u64>,
}

impl Ids {
    pub fn new() -> Self {
        let mut epoch = [0; 16];
        rand::rng().fill_bytes(&mut epoch);
        Self { epoch, next: Some(1) }
    }

    pub fn allocate(&mut self) -> io::Result<SessionKey> {
        let session_id = self.next.ok_or_else(|| io::Error::other("Sink session_id exhausted"))?;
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
    pub supervisor: Client,
}

// Field order closes external control before dropping the worker lease.
struct Session {
    socket: Seqpacket,
    worker: Option<Lease>,
    slot: Option<Arc<OwnedSemaphorePermit>>,
    pending: Option<OwnedSemaphorePermit>,
    span: tracing::Span,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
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
        _ = stopping.cancelled() => Ok(()),
        result = establish(&mut session, &context) => result,
    };
    let span = session.span.clone();
    drop(session);
    if let Err(error) = result
        && error.kind() != io::ErrorKind::UnexpectedEof
    {
        tracing::warn!(parent: &span, %error, "Sink control session ended");
    }
}

async fn reject(socket: &Seqpacket, code: &str, deadline: Instant) -> io::Result<()> {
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

async fn establish(session: &mut Session, context: &Context) -> io::Result<()> {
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
    if config.validate_hello(&hello).is_err() {
        reject(&session.socket, "INVALID_HELLO", hello_deadline).await?;
        return Err(invalid("HELLO conflicts with Sink policy"));
    }
    session.slot = match context.slots.clone().try_acquire_owned() {
        Ok(slot) => Some(Arc::new(slot)),
        Err(_) => return reject(&session.socket, "BUSY", hello_deadline).await,
    };
    let key = context
        .ids
        .lock()
        .map_err(|_| io::Error::other("session allocator poisoned"))?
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
        interface_token = %offer.interface_token);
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
        let startup_deadline =
            attach_deadline.min(Instant::now() + Duration::from_millis(config.worker.startup_timeout_ms));
        session.worker = Some(
            context
                .supervisor
                .start(session.slot.as_ref().unwrap().clone(), fd, engine)?,
        );
        let worker = session.worker.as_mut().unwrap();
        let startup_timeout = || io::Error::new(io::ErrorKind::TimedOut, "worker startup deadline expired");
        if Instant::now() >= startup_deadline {
            return Err(startup_timeout());
        }
        tokio::select! {
            biased;
            _ = sleep_until(startup_deadline) => Err(startup_timeout()),
            result = control_ended(&session.socket) => result,
            result = spawned(&mut worker.started) => result,
        }?;

        let attached_timeout = || io::Error::new(io::ErrorKind::TimedOut, "ATTACHED deadline expired");
        if Instant::now() >= attach_deadline {
            return Err(attached_timeout());
        }
        tokio::select! {
            biased;
            _ = sleep_until(attach_deadline) => Err(attached_timeout()),
            result = worker_finished(&mut worker.exited) => result,
            result = control_ended(&session.socket) => result,
            result = session.socket.send_message(&Message::Attached(Attached {}), None) => result,
        }?;
        session.pending.take();
        tracing::info!(interface = %attach.interface,
            "worker inherited TUN; daemon descriptor closed; ATTACHED sent");
        maintain(&session.socket, &mut worker.exited).await
    }
    .instrument(span)
    .await
}

async fn control_ended(socket: &Seqpacket) -> io::Result<()> {
    socket.receive_message().await?;
    Err(invalid("unexpected Source message after ATTACH_TUN"))
}

pub(super) fn matches_interface(requested: &str, actual: &str) -> bool {
    match requested.split_once("%d") {
        None => requested == actual,
        Some((prefix, suffix)) => actual
            .strip_prefix(prefix)
            .and_then(|name| name.strip_suffix(suffix))
            .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())),
    }
}

async fn spawned(started: &mut oneshot::Receiver<io::Result<u32>>) -> io::Result<()> {
    let pid = started
        .await
        .map_err(|_| io::Error::other("worker supervisor disconnected during startup"))??;
    tracing::trace!(worker_pid = pid, "worker startup observed");
    Ok(())
}

pub(super) async fn worker_finished(exited: &mut oneshot::Receiver<ExitStatus>) -> io::Result<()> {
    exited
        .await
        .map_err(|_| io::Error::other("worker cannot be supervised"))?;
    Err(io::Error::other("worker exited"))
}

pub(super) async fn maintain(socket: &Seqpacket, exited: &mut oneshot::Receiver<ExitStatus>) -> io::Result<()> {
    tokio::select! {
        biased;
        result = worker_finished(exited) => result,
        result = control_ended(socket) => result,
    }
}
