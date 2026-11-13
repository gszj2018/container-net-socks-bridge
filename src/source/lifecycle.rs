//! One control connection and at most one TUN per attempt. Recovery never bypasses the old token gate.
//!
//! An absent Sink causes bounded connection retries without creating a TUN. Local configuration/device permission
//! failures are explicit errors, not topology warnings. A lingering remote or queued FD can keep recovery waiting
//! indefinitely: polling warns but never deletes the interface or starts a competing connection. A shutdown request
//! disables recovery, closes local TUN ownership and makes a bounded STOP attempt; Sink remains responsible for
//! releasing remote references. Healthy control does not prove data-plane health and never triggers interface polling.

use std::io;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tracing::Instrument;

use super::config::SourceConfig;
use super::network::{Generation, Network};
use super::recovery::{Backoff, Jitter, stopping, wait_gone};
use super::session::{self, AttachSequence, Connector, Failure, PolicyBinding, interface_token};
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::message::Offer;
use crate::common::unix::seqpacket::Seqpacket;

#[derive(Default)]
struct Attempt {
    control: Option<Seqpacket>,
    offer: Option<Offer>,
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
        sequence: &mut AttachSequence,
        policy: &mut PolicyBinding,
    ) -> Result<Instant, Failure> {
        tracing::info!(
            state = "connecting",
            connect_attempt = self.connect_attempt,
            reconnect_attempts = self.connect_attempt.saturating_sub(1),
            "connecting to Sink without creating a TUN"
        );
        let duration = Duration::from_millis(config.control.connect_timeout_ms);
        let deadline = Instant::now() + duration;
        let control = tokio::select! {
            biased;
            _ = sleep_until(deadline) => return Err(Failure::retry(io::Error::new(
                io::ErrorKind::TimedOut, "connect deadline expired",
            ))),
            result = connector.connect(&config.control.socket_path, duration) => result.map_err(Failure::transport)?,
        };
        if Instant::now() >= deadline {
            return Err(Failure::retry(io::Error::new(
                io::ErrorKind::TimedOut,
                "connect deadline expired",
            )));
        }
        self.control = Some(control);
        self.sequence = sequence.connected().map_err(Failure::fatal)?;
        tracing::info!(
            state = "negotiating",
            attach_seq = self.sequence,
            "control connected; sending HELLO"
        );
        let control = self.control.as_ref().expect("connected control");
        let offer = session::negotiate(control, config, self.sequence).await?;
        policy.accept(&offer).map_err(Failure::fatal)?;
        self.offer = Some(offer);
        let span = self.span();
        let offer = self.offer.as_ref().expect("validated OFFER");
        let current_generation = &mut self.generation;
        async {
            tracing::info!(state = "create_configure", "OFFER validated and policy bound");
            let deadline = Instant::now() + Duration::from_millis(config.network.configure_timeout_ms);
            let generation = network.create(&config.tun.name, interface_token(&offer.session)).map_err(|error| {
                if matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
                    | io::ErrorKind::NotFound | io::ErrorKind::Unsupported)
                    || error.raw_os_error().is_some_and(|code| {
                        code == rustix::io::Errno::NODEV.raw_os_error() || code == rustix::io::Errno::NXIO.raw_os_error()
                    })
                {
                    Failure::fatal(error)
                } else {
                    Failure::retry(error)
                }
            })?;
            *current_generation = Some(generation);
            let generation = current_generation.as_mut().expect("created generation");
            tracing::info!(interface = %generation.name, ifindex = generation.index, token = %generation.token,
                "nonpersistent TUN created");
            // Creation is synchronous; account for its elapsed time before allowing any asynchronous configuration.
            if Instant::now() >= deadline {
                return Err(Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "network preparation deadline expired")));
            }
            tokio::select! {
                biased;
                incoming = session::receive(control, deadline) => {
                    return Err(match incoming {
                        Ok(message) => session::unexpected(message, Some(&offer.session)),
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => Failure::retry(io::Error::new(
                            io::ErrorKind::TimedOut, "network preparation deadline expired",
                        )),
                        Err(error) => Failure::transport(error),
                    });
                }
                result = timeout_at(deadline, network.configure(generation, config, offer)) => {
                    result.map_err(|_| Failure::retry(io::Error::new(
                        io::ErrorKind::TimedOut, "network preparation deadline expired",
                    )))?.map_err(Failure::retry)?;
                }
            }
            if Instant::now() >= deadline {
                return Err(Failure::retry(io::Error::new(io::ErrorKind::TimedOut, "network preparation deadline expired")));
            }
            tokio::select! {
                biased;
                incoming = session::receive(control, deadline) => {
                    match incoming {
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                            tracing::warn!("post-configuration topology diagnostic timed out; continuing without a topology guarantee");
                        }
                        result => return Err(match result {
                            Ok(message) => session::unexpected(message, Some(&offer.session)),
                            Err(error) => Failure::transport(error),
                        }),
                    }
                }
                result = timeout_at(deadline, network.diagnose(Some(offer))) => {
                    if result.is_err() {
                        tracing::warn!("post-configuration topology diagnostic timed out; continuing without a topology guarantee");
                    }
                }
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

fn warn_rotation(offer: &Offer, sequence: u64, repeat: Duration, last: &mut Option<Instant>) {
    let Ok(pool) = offer.mapdns.pool_cidr.parse::<Ipv4Cidr>() else {
        return;
    };
    let count = 1_u64 << (offer.mapdns.subnet_prefix_len - pool.prefix());
    if count == 1 && last.is_none() {
        tracing::warn!("mapdns uses a single subnet; old-cache isolation is not provided");
        *last = Some(Instant::now());
    } else if count > 1 && sequence >= count && last.is_none_or(|at| at.elapsed() >= repeat) {
        tracing::warn!(
            attach_seq = sequence,
            count,
            "mapdns slots wrapped; old-cache isolation is not guaranteed"
        );
        *last = Some(Instant::now());
    }
}

/// Run the entire Source lifecycle with injected network, connection, randomness and shutdown boundaries.
/// The caller owns the netns instance lock for at least this future's lifetime.
/// Dropping this future closes all locally owned control/TUN descriptors; no recovery task is detached.
pub async fn run<N: Network, C: Connector, J: Jitter>(
    config: &SourceConfig,
    network: &mut N,
    connector: &mut C,
    jitter: &mut J,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    config
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    tokio::select! {
        biased;
        _ = stopping(&mut shutdown) => return Ok(()),
        result = timeout(Duration::from_millis(config.network.configure_timeout_ms), network.diagnose(None)) => {
            if result.is_err() {
                tracing::warn!("startup topology diagnostic timed out; continuing without a topology guarantee");
            }
        }
    }
    let mut sequence = AttachSequence::default();
    let mut policy = PolicyBinding::default();
    let mut backoff = Backoff::new(
        config.recovery.initial_backoff_ms,
        config.recovery.max_backoff_ms,
        config.recovery.rejection_backoff_ms,
    );
    let mut recovery_started: Option<Instant> = None;
    let mut last_wrap_warning = None;
    let mut last_failure_warning: Option<(String, Instant)> = None;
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
            _ = stopping(&mut shutdown) => {
                attempt.stop(config).await;
                return Ok(());
            }
            result = attempt.establish(network, connector, config, &mut sequence, &mut policy) => result,
        };
        let failure = match established {
            Err(failure) => failure,
            Ok(attached_at) => {
                last_failure_warning = None;
                attached_total = attached_total.saturating_add(1);
                tracing::info!(parent: &attempt.span(), attached_total, "confirmed Source handoff count");
                if let Some(started) = recovery_started.take() {
                    tracing::info!(
                        elapsed_ms = started.elapsed().as_millis(),
                        "control handoff recovered; data-plane reachability is not established"
                    );
                }
                let offer = attempt.offer.as_ref().expect("attached OFFER");
                warn_rotation(
                    offer,
                    attempt.sequence,
                    Duration::from_millis(config.monitor.warning_repeat_interval_ms),
                    &mut last_wrap_warning,
                );
                tokio::select! {
                    biased;
                    _ = stopping(&mut shutdown) => {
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
        let reason = failure.error.to_string();
        let repeat = Duration::from_millis(config.monitor.warning_repeat_interval_ms);
        if failure.fatal
            || last_failure_warning
                .as_ref()
                .is_none_or(|(previous, at)| previous != &reason || at.elapsed() >= repeat)
        {
            tracing::warn!(parent: &attempt.span(), error = %failure.error, fatal = failure.fatal, rejected = failure.rejected,
                state = "control_ended", "ending control and closing local TUN before any recovery query");
            last_failure_warning = Some((reason, Instant::now()));
        } else {
            tracing::debug!(parent: &attempt.span(), error = %failure.error, state = "control_ended",
                "repeated control failure; closing resources and retrying within the same warning interval");
        }
        attempt.close();
        if failure.fatal {
            return Err(failure.error);
        }
        if let Some(generation) = &attempt.generation
            && !wait_gone(network, &generation.token, config, &mut shutdown).await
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
            _ = stopping(&mut shutdown) => return Ok(()),
            _ = sleep(delay) => (),
        }
    }
}
