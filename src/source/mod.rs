pub mod config;
pub mod lifecycle;
pub mod network;
pub mod recovery;
pub mod session;

#[cfg(test)]
mod tests;

pub async fn run(config: config::SourceConfig, shutdown: tokio::sync::watch::Receiver<bool>) -> std::io::Result<()> {
    let session_name = config
        .resolve_session_name(|| std::env::var_os("CNET_SBR_SESSION_NAME"))
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    if *shutdown.borrow() {
        return Ok(());
    }
    let mut network = network::LinuxNetwork::new()?;
    let mut jitter = recovery::RandomJitter;
    lifecycle::run(
        &config,
        &session_name,
        &mut network,
        &mut session::UnixConnector,
        &mut jitter,
        shutdown,
    )
    .await
}
