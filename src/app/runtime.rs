//! Run the Source main workflow and coordinate graceful shutdown on process signals.

use std::io;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::source::config::SourceConfig;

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
