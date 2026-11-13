//! Source negotiation, descriptor handoff, connection-bound policy and control-only heartbeats.

use std::io;
use std::path::Path;
use std::time::Duration;

use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until};

use crate::common::protocol::codec::CodecError;
use crate::common::protocol::message::{AttachTun, Hello, MapDnsOffer, Message, Offer, SessionKey, SessionMessage};
use crate::common::unix::seqpacket::Seqpacket;
use crate::source::config::SourceConfig;
use crate::source::network::{Generation, TunCreationError};
use crate::source::recovery::Backoff;

#[derive(Default)]
pub struct AttachSequence(Option<u64>);

impl AttachSequence {
    /// Call exactly once after each successful connect and before its first HELLO.
    pub fn connected(&mut self) -> io::Result<u64> {
        let next = match self.0 {
            None => 0,
            Some(value) => value
                .checked_add(1)
                .ok_or_else(|| io::Error::other("attach_seq exhausted"))?,
        };
        self.0 = Some(next);
        Ok(next)
    }

    pub fn from_last(last: u64) -> Self {
        Self(Some(last))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Policy {
    address: String,
    port: u16,
    pool: String,
    prefix: u8,
    cache: u32,
}

impl From<&MapDnsOffer> for Policy {
    fn from(value: &MapDnsOffer) -> Self {
        Self {
            address: value.address.clone(),
            port: value.port,
            pool: value.pool_cidr.clone(),
            prefix: value.subnet_prefix_len,
            cache: value.cache_size,
        }
    }
}

#[derive(Default)]
pub struct PolicyBinding(Option<Policy>);

impl PolicyBinding {
    /// The caller must validate the OFFER before binding its first policy.
    pub fn accept(&mut self, offer: &Offer) -> io::Result<()> {
        let policy = Policy::from(&offer.mapdns);
        if self.0.as_ref().is_some_and(|current| *current != policy) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mapdns policy changed; restart Source coherently",
            ));
        }
        self.0 = Some(policy);
        Ok(())
    }
}

pub fn interface_token(session: &SessionKey) -> String {
    let epoch: String = session.sink_epoch.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("cnet-sbr:{epoch}:{:016x}", session.session_id)
}

#[allow(async_fn_in_trait)]
pub trait Connector {
    async fn connect(&mut self, path: &Path) -> io::Result<Seqpacket>;
}

pub struct UnixConnector;

impl Connector for UnixConnector {
    async fn connect(&mut self, path: &Path) -> io::Result<Seqpacket> {
        Seqpacket::connect(path).await
    }
}

pub(crate) struct Failure {
    pub error: io::Error,
    pub rejected: bool,
    pub fatal: bool,
}

impl Failure {
    pub fn retry(error: io::Error) -> Self {
        Self {
            error,
            rejected: false,
            fatal: false,
        }
    }

    pub fn rejected(error: io::Error) -> Self {
        Self {
            error,
            rejected: true,
            fatal: false,
        }
    }

    pub fn fatal(error: io::Error) -> Self {
        Self {
            error,
            rejected: false,
            fatal: true,
        }
    }

    pub fn network(error: io::Error) -> Self {
        let error = match error.downcast::<TunCreationError>() {
            Ok(TunCreationError(error)) => error,
            Err(error) => return Self::retry(error),
        };
        if matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput | io::ErrorKind::NotFound | io::ErrorKind::Unsupported
        ) || error.raw_os_error().is_some_and(|code| {
            code == rustix::io::Errno::NODEV.raw_os_error() || code == rustix::io::Errno::NXIO.raw_os_error()
        }) {
            Self::fatal(error)
        } else {
            Self::retry(error)
        }
    }

    pub fn transport(error: io::Error) -> Self {
        let version = matches!(
            error.get_ref().and_then(|inner| inner.downcast_ref::<CodecError>()),
            Some(CodecError::InvalidVersion(_))
        );
        if version || error.kind() == io::ErrorKind::PermissionDenied {
            Self::rejected(error)
        } else {
            Self::retry(error)
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) async fn receive(socket: &Seqpacket) -> io::Result<Message> {
    let (message, fd) = socket.receive_message().await?;
    if fd.is_some() {
        return Err(invalid("Source cannot receive a descriptor from Sink"));
    }
    Ok(message)
}

pub(crate) fn unexpected(message: Message, session: Option<&SessionKey>) -> Failure {
    match message {
        Message::Error(error) if error.session.as_ref() == session => Failure::rejected(io::Error::other(format!(
            "Sink rejected the session ({}): {}",
            error.code, error.message
        ))),
        _ => Failure::retry(invalid("unexpected message or mismatched session")),
    }
}

pub(crate) async fn negotiate(socket: &Seqpacket, config: &SourceConfig, sequence: u64) -> Result<Offer, Failure> {
    let deadline = Instant::now() + Duration::from_millis(config.control.handshake_timeout_ms);
    let hello = Message::Hello(Hello {
        attach_seq: sequence,
        interface: config.tun.name.clone(),
        mtu: config.tun.mtu,
        ipv4_cidr: config.tun.ipv4_cidr.clone(),
    });
    let result = tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(io::Error::new(io::ErrorKind::TimedOut, "OFFER handshake deadline expired")),
        result = async {
            socket.send_message(&hello, None).await?;
            receive(socket).await
        } => result,
    };
    if Instant::now() >= deadline {
        return Err(Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "OFFER handshake deadline expired")));
    }
    match result.map_err(Failure::transport)? {
        Message::Offer(offer) => {
            config
                .validate_offer(&offer, sequence)
                .map_err(|error| Failure::rejected(io::Error::new(io::ErrorKind::InvalidData, error)))?;
            Ok(offer)
        }
        message => Err(unexpected(message, None)),
    }
}

pub(crate) async fn attach(
    socket: &Seqpacket,
    generation: &mut Generation,
    offer: &Offer,
    config: &SourceConfig,
) -> Result<Instant, Failure> {
    use std::os::fd::AsFd;

    let deadline = Instant::now() + Duration::from_millis(config.control.handshake_timeout_ms);
    let message = Message::AttachTun(AttachTun {
        session: offer.session.clone(),
        interface: generation.name.clone(),
        ifindex: generation.index,
        token: generation.token.clone(),
    });
    let fd = generation
        .fd
        .as_ref()
        .ok_or_else(|| Failure::retry(io::Error::other("local TUN FD is closed")))?;
    let result = tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(io::Error::new(io::ErrorKind::TimedOut, "ATTACH handshake deadline expired")),
        result = async {
            socket.send_message(&message, Some(fd.as_fd())).await?;
            tracing::debug!(state = "attaching", "TUN descriptor sent; awaiting confirmation");
            receive(socket).await
        } => result,
    };
    if Instant::now() >= deadline {
        return Err(Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "ATTACH handshake deadline expired")));
    }
    match result.map_err(Failure::transport)? {
        Message::Attached(value) if value.session == offer.session => {
            let attached_at = Instant::now();
            generation.close_local();
            tracing::info!(state = "running", "TUN handoff confirmed; local descriptor closed");
            Ok(attached_at)
        }
        message => Err(unexpected(message, Some(&offer.session))),
    }
}

pub(crate) async fn maintain(
    socket: &Seqpacket,
    offer: &Offer,
    config: &SourceConfig,
    backoff: &mut Backoff,
    attached_at: Instant,
) -> Failure {
    let pong_timeout = Duration::from_millis(config.control.pong_timeout_ms);
    let heartbeat = Duration::from_millis(offer.heartbeat_interval_ms);
    let mut ticker = interval_at(attached_at + heartbeat, heartbeat);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ping = Message::Ping(SessionMessage {
        session: offer.session.clone(),
    });
    let mut pong_deadline = attached_at + pong_timeout;
    let mut ping_deadline = None;
    let stable_at = attached_at + Duration::from_millis(config.recovery.stable_reset_ms);
    let mut reset = false;
    let mut last_status_warning: Option<Instant> = None;
    loop {
        let send_deadline = ping_deadline.unwrap_or(pong_deadline);
        tokio::select! {
            biased;
            _ = sleep_until(pong_deadline) => {
                return Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "PONG deadline expired"));
            }
            _ = sleep_until(send_deadline), if ping_deadline.is_some() => {
                return Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "PING send deadline expired"));
            }
            result = socket.send_message(&ping, None), if ping_deadline.is_some() => {
                if Instant::now() >= send_deadline {
                    return Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "PING send deadline expired"));
                }
                if let Err(error) = result {
                    return Failure::transport(error);
                }
                ping_deadline = None;
                tracing::trace!("PING sent");
            }
            _ = ticker.tick(), if ping_deadline.is_none() => {
                // Keep a fixed send deadline even when incoming traffic cancels and resumes the send future.
                ping_deadline = Some(Instant::now() + pong_timeout);
            }
            _ = sleep_until(stable_at), if !reset => {
                backoff.stable();
                reset = true;
                tracing::info!("control session stable; retry backoff reset");
            }
            result = receive(socket) => {
                if Instant::now() >= pong_deadline {
                    return Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "PONG deadline expired"));
                }
                match result {
                    Ok(Message::Pong(value)) if value.session == offer.session => {
                        pong_deadline = Instant::now() + pong_timeout;
                        tracing::trace!("current-session PONG accepted");
                    }
                    Ok(Message::Status(value)) if value.session == offer.session => {
                        if !value.control_alive || !value.worker_alive {
                            return Failure::retry(io::Error::other("Sink reported an ended control or worker session"));
                        }
                        if let Some(error) = value.last_error {
                            let repeat = Duration::from_millis(config.monitor.warning_repeat_interval_ms);
                            if last_status_warning.is_none_or(|last| last.elapsed() >= repeat) {
                                tracing::warn!(%error, "Sink reported a diagnostic error; control remains active");
                                last_status_warning = Some(Instant::now());
                            }
                        }
                    }
                    Ok(Message::Stopped(value)) if value.session == offer.session => {
                        return Failure::retry(io::Error::other("Sink stopped the current session"));
                    }
                    Ok(message) => return unexpected(message, Some(&offer.session)),
                    Err(error) => return Failure::transport(error),
                }
            }
        }
    }
}

pub(crate) async fn stop(socket: &Seqpacket, offer: &Offer, config: &SourceConfig) {
    let deadline = Instant::now() + Duration::from_millis(config.shutdown.stop_timeout_ms);
    let stop = Message::Stop(SessionMessage {
        session: offer.session.clone(),
    });
    let result = tokio::select! {
        biased;
        _ = sleep_until(deadline) => Err(io::Error::new(io::ErrorKind::TimedOut, "STOP deadline expired")),
        result = socket.send_message(&stop, None) => result,
    };
    if let Err(error) = result {
        tracing::debug!(%error, "STOP could not be sent; closing control");
        return;
    }
    loop {
        let result = tokio::select! {
            biased;
            _ = sleep_until(deadline) => return,
            result = receive(socket) => result,
        };
        if Instant::now() >= deadline {
            return;
        }
        match result {
            Ok(Message::Stopped(value)) if value.session == offer.session => return,
            Ok(Message::Error(value)) if value.session.as_ref() == Some(&offer.session) => return,
            Ok(Message::Attached(value) | Message::Pong(value)) if value.session == offer.session => (),
            Ok(Message::Status(value)) if value.session == offer.session => (),
            _ => return,
        }
    }
}
