use std::io;

use tokio_util::sync::CancellationToken;

pub mod config;
pub mod daemon;
pub(crate) mod instance_lock;
pub(crate) mod mapdns;
mod resolv_conf;
mod session;
pub(crate) mod watchdog;
pub(crate) mod worker;

#[cfg(test)]
mod tests;

/// Run the Sink daemon until shutdown or a fatal error.
///
/// Cancel the token to drain sessions and close their worker lifelines without waiting for worker exits.
/// Dropping a token clone does not request shutdown.
/// Exits the entire process with status 1 if the global drain deadline expires or observed session panics reach the
/// configured threshold, including when called as a library. Detached panic observers may miss failures at shutdown
/// or finish observing them after this future returns.
pub async fn run(config: config::SinkConfig, shutdown: CancellationToken) -> io::Result<()> {
    config
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    if shutdown.is_cancelled() {
        return Ok(());
    }
    let daemon = daemon::Daemon::bind(&config)?;
    daemon.serve(config, shutdown).await
}
