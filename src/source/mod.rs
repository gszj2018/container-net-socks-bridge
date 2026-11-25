use tokio_util::sync::CancellationToken;

use crate::common::error::{Error, ErrorKind, Result};

pub mod config;
pub mod lifecycle;
pub mod network;
pub mod recovery;
pub mod session;

/// Run the Source until cancellation or a fatal error.
///
/// Cancel the token to request bounded shutdown; dropping a token clone does not request shutdown.
pub async fn run(config: config::SourceConfig, shutdown: CancellationToken) -> Result<()> {
    let session_name = config
        .resolve_session_name(|| std::env::var_os("CNET_SBR_SESSION_NAME"))
        .map_err(|error| Error::with_source(ErrorKind::InvalidConfiguration, error.to_string(), error))?;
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
