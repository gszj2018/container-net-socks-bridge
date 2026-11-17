//! Run configured workflows and coordinate graceful shutdown on process signals.

use std::io;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
#[cfg(feature = "sink")]
use tokio_util::sync::CancellationToken;

use crate::source::config::SourceConfig;

#[cfg(feature = "sink")]
pub(super) async fn sink(config: crate::sink::config::SinkConfig) -> io::Result<()> {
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

pub(super) async fn source(config: SourceConfig) -> io::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (shutdown, receiver) = watch::channel(false);
    let source = crate::source::run(config, receiver);
    tokio::pin!(source);
    tokio::select! {
        biased;
        _ = terminate.recv() => {
            shutdown.send_replace(true);
            source.await
        }
        _ = interrupt.recv() => {
            shutdown.send_replace(true);
            source.await
        }
        result = &mut source => result,
    }
}
