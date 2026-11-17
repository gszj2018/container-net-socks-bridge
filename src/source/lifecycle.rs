//! One control connection and at most one TUN per attempt. Recovery never bypasses the old token gate.
//!
//! An absent Sink causes bounded connection retries without creating a TUN. Local configuration/device permission
//! failures are explicit errors, not topology warnings. A lingering remote or queued FD can keep recovery waiting
//! indefinitely: polling warns but never deletes the interface or starts a competing connection. A shutdown request
//! disables recovery, closes local TUN ownership and makes a bounded STOP attempt; Sink remains responsible for
//! releasing remote references. Healthy control does not prove data-plane health and never triggers interface polling.

use std::io;
use std::time::Duration;

use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::config::SourceConfig;
use super::network::{Generation, Network};
use super::recovery::{Backoff, Jitter, wait_gone};
use super::session::{self, AttachSequence, Connector, Failure, interface_token};
use crate::common::protocol::message::{Offer, validate_session_name};
use crate::common::time::with_deadline;
use crate::common::unix::seqpacket::Seqpacket;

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
                sink_epoch = ?offer.session.sink_epoch,
                session_id = offer.session.session_id,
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
            "connecting to Sink without creating a TUN"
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
        self.token = Some(interface_token(&offer.session));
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
                _ = sleep_until(deadline) => return Err(Failure::retry(io::Error::new(
                    io::ErrorKind::TimedOut, "network preparation deadline expired",
                ))),
                incoming = session::receive(control) => {
                    return Err(match incoming {
                        Ok(message) => session::unexpected(message, Some(&offer.session)),
                        Err(error) => Failure::transport(error),
                    });
                }
                result = network.create(config, offer, token.clone()) => result.map_err(Failure::network)?,
            };
            *current_generation = Some(generation);
            let generation = current_generation.as_mut().expect("configured generation");
            if Instant::now() >= deadline {
                return Err(Failure::retry(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "network preparation deadline expired",
                )));
            }
            session::attach(control, generation, offer, config).await
        }
        .instrument(span)
        .await
    }

    fn close(&mut self) {
        drop(self.control.take());
        if let Some(generation) = &mut self.generation {
            generation.close_local();
        }
    }

    async fn stop(&mut self, config: &SourceConfig) {
        tracing::info!(state = "stopping", "Source stopping; recovery disabled");
        if let Some(generation) = &mut self.generation {
            generation.close_local();
        }
        if let (Some(control), Some(offer)) = (&self.control, &self.offer) {
            session::stop(control, offer, config).instrument(self.span()).await;
        }
        self.close();
    }
}

/// Run the entire Source lifecycle with injected network, connection, randomness and shutdown boundaries.
/// The caller owns the netns instance lock for at least this future's lifetime.
/// Dropping this future closes all locally owned control/TUN descriptors; no recovery task is detached.
/// Cancel the token to request bounded shutdown; dropping a token clone does not request shutdown.
pub async fn run<N: Network, C: Connector, J: Jitter>(
    config: &SourceConfig,
    session_name: &str,
    network: &mut N,
    connector: &mut C,
    jitter: &mut J,
    shutdown: CancellationToken,
) -> io::Result<()> {
    config
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    validate_session_name(session_name).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    tracing::info!(session_name, "Source session name selected for Sink labeling");
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => return Ok(()),
        result = timeout(Duration::from_millis(config.network.configure_timeout_ms), network.diagnose()) => {
            if result.is_err() {
                tracing::warn!("startup topology diagnostic timed out; continuing without a topology guarantee");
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
                attempt.stop(config).await;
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
                    tracing::info!(
                        elapsed_ms = started.elapsed().as_millis(),
                        "control handoff recovered; data-plane reachability is not established"
                    );
                }
                let offer = attempt.offer.as_ref().expect("attached OFFER");
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        attempt.stop(config).await;
                        return Ok(());
                    }
                    failure = session::maintain(
                        attempt.control.as_ref().expect("attached control"), offer, config, &mut backoff, attached_at,
                    ).instrument(attempt.span()) => failure,
                }
            }
        };
        recovery_started.get_or_insert_with(Instant::now);
        tracing::warn!(parent: &attempt.span(), error = %failure.error, fatal = failure.fatal, rejected = failure.rejected,
            state = "control_ended", "ending control and closing local TUN before any recovery query");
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
            "waiting before a new independent connection"
        );
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            _ = sleep(delay) => (),
        }
    }
}
