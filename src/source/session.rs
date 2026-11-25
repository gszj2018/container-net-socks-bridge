//! Source negotiation, descriptor handoff and control connection lifetime.

use std::path::Path;
use std::time::Duration;

use tokio::time::{Instant, sleep_until};

use crate::common::error::{Error, ErrorKind};
use crate::common::protocol::message::{AttachTun, Hello, Message, Offer};
use crate::common::time::with_deadline;
use crate::common::unix::seqpacket::Seqpacket;
use crate::source::config::SourceConfig;
use crate::source::network::Generation;
use crate::source::recovery::Backoff;

#[cfg(test)]
#[path = "../unit_tests/source/session_tests.rs"]
mod tests;

#[derive(Default)]
pub(super) struct AttachSequence(Option<u64>);

impl AttachSequence {
    /// Call exactly once after each successful connect and before its first HELLO.
    pub(super) fn connected(&mut self) -> crate::common::error::Result<u64> {
        let next = match self.0 {
            None => 0,
            Some(value) => value
                .checked_add(1)
                .ok_or_else(|| Error::new(ErrorKind::SequenceExhausted, "attach_seq exhausted"))?,
        };
        self.0 = Some(next);
        Ok(next)
    }
}

#[allow(async_fn_in_trait)]
pub trait Connector {
    async fn connect(&mut self, path: &Path) -> crate::common::error::Result<Seqpacket>;
}

pub struct UnixConnector;

impl Connector for UnixConnector {
    async fn connect(&mut self, path: &Path) -> crate::common::error::Result<Seqpacket> {
        Seqpacket::connect(path).await
    }
}

pub(crate) struct Failure {
    pub error: Error,
    pub rejected: bool,
    pub fatal: bool,
}

impl Failure {
    pub fn retry(error: Error) -> Self {
        Self {
            error,
            rejected: false,
            fatal: false,
        }
    }

    pub fn rejected(error: Error) -> Self {
        Self {
            error,
            rejected: true,
            fatal: false,
        }
    }

    pub fn fatal(error: Error) -> Self {
        Self {
            error,
            rejected: false,
            fatal: true,
        }
    }

    pub fn network(error: Error) -> Self {
        if matches!(
            error.kind(),
            ErrorKind::PermissionDenied
                | ErrorKind::InvalidArgument
                | ErrorKind::InvalidConfiguration
                | ErrorKind::ResourceNotFound
                | ErrorKind::UnsupportedOperation
                | ErrorKind::DeviceUnavailable
        ) {
            Self::fatal(error)
        } else {
            Self::retry(error)
        }
    }

    pub fn transport(error: Error) -> Self {
        if matches!(
            error.kind(),
            ErrorKind::PermissionDenied | ErrorKind::UnsupportedOperation | ErrorKind::UnsupportedProtocolVersion
        ) {
            Self::rejected(error)
        } else {
            Self::retry(error)
        }
    }
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::UnexpectedMessage, message)
}

pub(crate) async fn receive(socket: &Seqpacket) -> crate::common::error::Result<Message> {
    let (message, fd) = socket.receive_message().await?;
    if fd.is_some() {
        return Err(invalid("Source cannot receive a descriptor from Sink"));
    }
    Ok(message)
}

pub(crate) fn unexpected(message: Message) -> Failure {
    match message {
        Message::Error(error) => Failure::rejected(Error::new(
            ErrorKind::PeerRejected,
            format!("Sink rejected the session ({}): {}", error.code, error.message),
        )),
        _ => Failure::retry(invalid("unexpected Sink message")),
    }
}

pub(crate) async fn negotiate(
    socket: &Seqpacket,
    config: &SourceConfig,
    session_name: &str,
    sequence: u64,
) -> Result<Offer, Failure> {
    let deadline = Instant::now() + Duration::from_millis(config.control.handshake_timeout_ms);
    let hello = Message::Hello(Hello {
        session_name: session_name.into(),
        attach_seq: sequence,
        interface: config.tun.name.clone(),
        mtu: config.tun.mtu,
        ipv4_cidr: config.tun.ipv4_cidr.clone(),
    });
    let result = with_deadline(
        deadline,
        async {
            socket.send_message(&hello, None).await?;
            receive(socket).await
        },
        "OFFER handshake deadline expired",
    )
    .await;
    match result.map_err(Failure::transport)? {
        Message::Offer(offer) => {
            config.validate_offer(&offer, sequence).map_err(|error| {
                Failure::rejected(Error::with_source(ErrorKind::InvalidOffer, error.to_string(), error))
            })?;
            Ok(offer)
        }
        message => Err(unexpected(message)),
    }
}

pub(crate) async fn attach(
    socket: &Seqpacket,
    generation: &mut Generation,
    config: &SourceConfig,
) -> Result<Instant, Failure> {
    use std::os::fd::AsFd;

    let deadline = Instant::now() + Duration::from_millis(config.control.handshake_timeout_ms);
    let message = Message::AttachTun(AttachTun {
        interface: generation.name.clone(),
    });
    let fd = generation
        .fd
        .as_ref()
        .ok_or_else(|| Failure::retry(Error::new(ErrorKind::InternalState, "local TUN FD is closed")))?;
    let result = with_deadline(
        deadline,
        async {
            socket.send_message(&message, Some(fd.as_fd())).await?;
            tracing::debug!(state = "attaching", "TUN descriptor sent; awaiting confirmation");
            receive(socket).await
        },
        "ATTACH handshake deadline expired",
    )
    .await;
    match result.map_err(Failure::transport)? {
        Message::Attached(_) => {
            let attached_at = Instant::now();
            generation.close_local();
            tracing::info!(state = "running", "TUN handoff confirmed; local descriptor closed");
            Ok(attached_at)
        }
        message => Err(unexpected(message)),
    }
}

pub(super) async fn maintain(
    socket: &Seqpacket,
    config: &SourceConfig,
    backoff: &mut Backoff,
    attached_at: Instant,
) -> Failure {
    let stable_at = attached_at + Duration::from_millis(config.recovery.stable_reset_ms);
    let incoming = receive(socket);
    tokio::pin!(incoming);
    let result = tokio::select! {
        biased;
        _ = sleep_until(stable_at) => {
            backoff.stable();
            tracing::info!("control session stable; retry backoff reset");
            incoming.await
        }
        result = &mut incoming => result,
    };
    match result {
        Ok(message) => unexpected(message),
        Err(error) => Failure::transport(error),
    }
}
