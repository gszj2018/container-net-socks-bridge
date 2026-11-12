mod cli;
mod logging;

use crate::common::config::load;
use crate::source::config::SourceConfig;
use clap::Parser;

pub fn run() -> i32 {
    let cli = cli::Cli::parse();
    let result = match cli.command {
        cli::Command::Source { config } => load::<SourceConfig>(&config).and_then(|config| {
            config.validate()?;
            logging::init(&config.logging.level, &config.logging.format)
                .map_err(|error| crate::common::config::ConfigError::Invalid(error.to_string()))?;
            Ok(())
        }),
        #[cfg(feature = "sink")]
        cli::Command::Sink { config } => load::<crate::sink::config::SinkConfig>(&config).and_then(|config| {
            config.validate()?;
            logging::init(&config.logging.level, &config.logging.format)
                .map_err(|error| crate::common::config::ConfigError::Invalid(error.to_string()))?;
            Ok(())
        }),
    };
    if let Err(error) = result {
        eprintln!("{error}");
        return 1;
    }
    tracing::error!("runtime is not implemented yet");
    1
}
