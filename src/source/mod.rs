pub mod config;
#[cfg(target_os = "linux")]
pub mod lifecycle;
#[cfg(target_os = "linux")]
pub mod network;
#[cfg(target_os = "linux")]
pub mod recovery;
#[cfg(target_os = "linux")]
pub mod session;

#[cfg(target_os = "linux")]
pub async fn run(config: config::SourceConfig, shutdown: tokio::sync::watch::Receiver<bool>) -> std::io::Result<()> {
    config
        .validate()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    if *shutdown.borrow() {
        return Ok(());
    }
    let mut network = network::LinuxNetwork::new()?;
    let mut jitter = recovery::RandomJitter;
    lifecycle::run(
        &config,
        &mut network,
        &mut session::UnixConnector,
        &mut jitter,
        shutdown,
    )
    .await
}

#[cfg(test)]
mod tests;
