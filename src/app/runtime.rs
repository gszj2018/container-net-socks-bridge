//! Run configured workflows and coordinate graceful shutdown on process signals.

use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::common::error::Result;
use crate::source::config::SourceConfig;

#[cfg(feature = "sink")]
pub(super) async fn sink(config: crate::sink::config::SinkConfig) -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let shutdown = CancellationToken::new();
    let sink = crate::sink::run(config, shutdown.clone());
    tokio::pin!(sink);
    tokio::select! {
        biased;
        _ = terminate.recv() => {
            shutdown.cancel();
            sink.await
        }
        _ = interrupt.recv() => {
            shutdown.cancel();
            sink.await
        }
        result = &mut sink => result,
    }
}

pub(super) async fn source(config: SourceConfig) -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let shutdown = CancellationToken::new();
    let source = crate::source::run(config, shutdown.clone());
    tokio::pin!(source);
    tokio::select! {
        biased;
        _ = terminate.recv() => {
            shutdown.cancel();
            source.await
        }
        _ = interrupt.recv() => {
            shutdown.cancel();
            source.await
        }
        result = &mut source => result,
    }
}
