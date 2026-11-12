// Test the parser without making the application-internal CLI a public library API.
#[path = "../src/app/cli.rs"]
mod cli;

use clap::{Parser, error::ErrorKind};
use cli::{Cli, Command};

#[test]
fn source_requires_a_config_path() {
    let error = Cli::try_parse_from(["cnet-sbr", "source"]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    let cli = Cli::try_parse_from(["cnet-sbr", "source", "--config", "/tmp/source.toml"]).unwrap();
    assert!(matches!(cli.command, Command::Source { config } if config == std::path::Path::new("/tmp/source.toml")));
}

#[cfg(feature = "sink")]
#[test]
fn sink_requires_a_config_path() {
    let error = Cli::try_parse_from(["cnet-sbr", "sink"]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    let cli = Cli::try_parse_from(["cnet-sbr", "sink", "--config", "/tmp/sink.toml"]).unwrap();
    assert!(matches!(cli.command, Command::Sink { config } if config == std::path::Path::new("/tmp/sink.toml")));
}
