use std::error::Error;

use crate::common::config::load;
use crate::source::config::SourceConfig;
use clap::Parser;

mod cli;
mod logging;
#[cfg(target_os = "linux")]
mod runtime;

#[cfg(test)]
mod tests;

fn execute(command: cli::Command) -> Result<(), Box<dyn Error + Send + Sync>> {
    match command {
        cli::Command::Source { config } => {
            let config = load::<SourceConfig>(&config)?;
            config.validate()?;
            logging::init(&config.logging.level, &config.logging.format)?;
            #[cfg(target_os = "linux")]
            {
                let executor = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                executor.block_on(runtime::source(config))?;
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Source requires Linux").into())
        }
        #[cfg(feature = "sink")]
        cli::Command::Sink { config } => {
            let config = load::<crate::sink::config::SinkConfig>(&config)?;
            config.validate()?;
            logging::init(&config.logging.level, &config.logging.format)?;
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Sink runtime is not implemented yet").into())
        }
    }
}

pub fn run() -> i32 {
    match execute(cli::Cli::parse().command) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}
