//! One control connection and at most one TUN per attempt. Recovery never bypasses the old token gate.
//!
//! An absent Sink causes bounded connection retries without creating a TUN. Local configuration/device permission
//! failures are explicit errors, not topology warnings. A lingering remote or queued FD can keep recovery waiting
//! indefinitely: polling warns but never deletes the interface or starts a competing connection. A shutdown request
//! disables recovery and closes local TUN ownership and control without waiting for Sink cleanup. An open control
//! connection proves neither peer responsiveness nor data-plane health and never triggers interface polling.

use std::path::Path;
use std::time::Duration;

use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::config::SourceConfig;
use super::network::{Generation, Network};
use super::recovery::{Backoff, wait_gone};
use super::session::{self, AttachSequence, Failure};
use crate::common::error::{Error, ErrorKind};
use crate::common::protocol::message::{Offer, validate_session_name};
use crate::common::time::with_deadline;
use crate::common::unix::seqpacket::Seqpacket;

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

pub trait Jitter {
    fn sample(&mut self) -> crate::common::error::Result<u64>;
}

#[derive(Default)]
struct Attempt {
    control: Option<Seqpacket>,
    offer: Option<Offer>,
    token: Option<String>,
    generation: Option<Generation>,
    sequence: u64,
    connect_attempt: u64,
}

impl Attempt {
    fn span(&self) -> tracing::Span {
        match &self.offer {
            Some(offer) => tracing::info_span!(
                "source_session",
                interface_token = %offer.interface_token,
                attach_seq = self.sequence,
                pool = %offer.mapdns.pool_cidr,
                slot = offer.mapdns.slot,
                active_cidr = %offer.mapdns.active_cidr,
            ),
            None => tracing::Span::none(),
        }
    }

    async fn establish<N: Network, C: Connector>(
        &mut self,
        network: &mut N,
        connector: &mut C,
        config: &SourceConfig,
        session_name: &str,
        sequence: &mut AttachSequence,
    ) -> Result<Instant, Failure> {
        tracing::info!(
            state = "connecting",
            connect_attempt = self.connect_attempt,
            reconnect_attempts = self.connect_attempt.saturating_sub(1),
            "connecting to Sink"
        );
        let duration = Duration::from_millis(config.control.connect_timeout_ms);
        let deadline = Instant::now() + duration;
        let control = with_deadline(
            deadline,
            connector.connect(&config.control.socket_path),
            "connect deadline expired",
        )
        .await
        .map_err(Failure::transport)?;
        self.control = Some(control);
        self.sequence = sequence.connected().map_err(Failure::fatal)?;
        tracing::info!(
            state = "negotiating",
            attach_seq = self.sequence,
            "control connected; sending HELLO"
        );
        let control = self.control.as_ref().expect("connected control");
        let offer = session::negotiate(control, config, session_name, self.sequence).await?;
        self.token = Some(offer.interface_token.clone());
        self.offer = Some(offer);
        let span = self.span();
        let offer = self.offer.as_ref().expect("validated OFFER");
        let token = self.token.as_ref().expect("prepared token");
        let current_generation = &mut self.generation;
        async {
            tracing::info!(state = "create_configure", "OFFER validated; preparing network");
            let deadline = Instant::now() + Duration::from_millis(config.network.configure_timeout_ms);
            let generation = tokio::select! {
                biased;
                _ = sleep_until(deadline) => return Err(Failure::retry(Error::new(
                    ErrorKind::DeadlineExceeded, "network preparation deadline expired",
                ))),
                incoming = session::receive(control) => {
                    return Err(match incoming {
                        Ok(message) => session::unexpected(message),
                        Err(error) => Failure::transport(error),
                    });
                }
                result = network.create(config, offer, token.clone()) => result.map_err(Failure::network)?,
            };
            *current_generation = Some(generation);
            let generation = current_generation.as_mut().expect("configured generation");
            session::attach(control, generation, config).await
        }
        .instrument(span)
        .await
    }

    fn close(&mut self) {
        self.control.take();
        if let Some(generation) = &mut self.generation {
            generation.close_local();
        }
    }

    fn stop(&mut self) {
        tracing::info!(state = "stopping", "Source stopping; recovery disabled");
        if let Some(generation) = &mut self.generation {
            generation.close_local();
        }
        self.control.take();
    }
}

/// Run the entire Source lifecycle with injected network, connection, randomness and shutdown boundaries.
/// The caller owns the netns instance lock for at least this future's lifetime.
/// Dropping this future closes all locally owned control/TUN descriptors; no recovery task is detached.
/// Cancel the token to request local shutdown without waiting for Sink; dropping a clone does not request shutdown.
pub async fn run<N: Network, C: Connector, J: Jitter>(
    config: &SourceConfig,
    session_name: &str,
    network: &mut N,
    connector: &mut C,
    jitter: &mut J,
    shutdown: CancellationToken,
) -> crate::common::error::Result<()> {
    config
        .validate()
        .map_err(Error::map_source(ErrorKind::InvalidConfiguration))?;
    validate_session_name(session_name).map_err(Error::map_message(ErrorKind::InvalidConfiguration))?;
    tracing::info!(session_name, "Source session name selected for Sink labeling");
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => return Ok(()),
        result = timeout(Duration::from_millis(config.network.configure_timeout_ms), network.diagnose()) => {
            if result.is_err() {
                tracing::warn!("startup topology check timed out; continuing");
            }
        }
    }
    let mut sequence = AttachSequence::default();
    let mut backoff = Backoff::new(
        config.recovery.initial_backoff_ms,
        config.recovery.max_backoff_ms,
        config.recovery.rejection_backoff_ms,
    );
    let mut recovery_started: Option<Instant> = None;
    let mut connect_attempt = 0_u64;
    let mut attached_total = 0_u64;
    loop {
        connect_attempt = connect_attempt.saturating_add(1);
        let mut attempt = Attempt {
            connect_attempt,
            ..Attempt::default()
        };
        let established = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                attempt.stop();
                return Ok(());
            }
            result = attempt.establish(network, connector, config, session_name, &mut sequence) => result,
        };
        let failure = match established {
            Err(failure) => failure,
            Ok(attached_at) => {
                attached_total = attached_total.saturating_add(1);
                tracing::info!(parent: &attempt.span(), attached_total, "confirmed Source handoff count");
                if let Some(started) = recovery_started.take() {
                    tracing::info!(elapsed_ms = started.elapsed().as_millis(), "control handoff recovered");
                }
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        attempt.stop();
                        return Ok(());
                    }
                    failure = session::maintain(
                        attempt.control.as_ref().expect("attached control"), config, &mut backoff, attached_at,
                    ).instrument(attempt.span()) => failure,
                }
            }
        };
        recovery_started.get_or_insert_with(Instant::now);
        tracing::warn!(parent: &attempt.span(), error = %failure.error, fatal = failure.fatal, rejected = failure.rejected,
            state = "control_ended", "Source session attempt failed");
        attempt.close();
        if failure.fatal {
            return Err(failure.error);
        }
        if let Some(token) = &attempt.token
            && !wait_gone(network, token, config, &shutdown).await
        {
            return Ok(());
        }
        drop(attempt);
        let delay = backoff.next_delay(jitter.sample()?, failure.rejected);
        tracing::info!(
            state = "backoff",
            delay_ms = delay.as_millis(),
            "waiting before reconnecting"
        );
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            _ = sleep(delay) => (),
        }
    }
}
