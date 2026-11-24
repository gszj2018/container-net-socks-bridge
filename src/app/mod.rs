use std::error::Error;

use clap::Parser;

use crate::common::config::load;
use crate::source::config::SourceConfig;

mod cli;
mod logging;
mod runtime;

#[cfg(test)]
mod tests;

fn execute(command: cli::Command) -> Result<(), Box<dyn Error + Send + Sync>> {
    match command {
        cli::Command::Source { config } => {
            let config = load::<SourceConfig>(&config)?;
            config.validate()?;
            logging::init(&config.logging.level, &config.logging.format)?;
            let executor = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            executor.block_on(runtime::source(config))?;
            Ok(())
        }
        #[cfg(feature = "sink")]
        cli::Command::Sink { config } => {
            let config = load::<crate::sink::config::SinkConfig>(&config)?;
            config.validate()?;
            logging::init(&config.logging.level, &config.logging.format)?;
            let executor = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            executor.block_on(runtime::sink(config))?;
            Ok(())
        }
        #[cfg(feature = "sink")]
        cli::Command::Worker => {
            crate::sink::worker::run()?;
            Ok(())
        }
        #[cfg(feature = "test-kit")]
        cli::Command::Test => {
            crate::test_kit::run();
            Ok(())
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
