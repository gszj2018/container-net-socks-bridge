use clap::{Parser, error::ErrorKind};

use super::cli::{Cli, Command};

#[test]
fn source_requires_a_config_path() {
    let error = Cli::try_parse_from(["cnet-sbr", "source"]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    let cli = Cli::try_parse_from(["cnet-sbr", "source", "--config", "/tmp/source.toml"]).unwrap();
    assert!(matches!(cli.command, Command::Source { config } if config == std::path::Path::new("/tmp/source.toml")));
}

#[test]
fn help_and_version_are_available_without_a_role_or_configuration() {
    for (argument, kind) in [
        ("--help", ErrorKind::DisplayHelp),
        ("--version", ErrorKind::DisplayVersion),
    ] {
        assert_eq!(Cli::try_parse_from(["cnet-sbr", argument]).unwrap_err().kind(), kind);
    }
}

#[cfg(not(feature = "sink"))]
#[test]
fn source_only_build_rejects_the_sink_subcommand() {
    for command in ["sink", "__worker"] {
        let error = Cli::try_parse_from(["cnet-sbr", command]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
    }
}

#[cfg(feature = "sink")]
#[test]
fn sink_requires_a_config_path() {
    let error = Cli::try_parse_from(["cnet-sbr", "sink"]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    let cli = Cli::try_parse_from(["cnet-sbr", "sink", "--config", "/tmp/sink.toml"]).unwrap();
    assert!(matches!(cli.command, Command::Sink { config } if config == std::path::Path::new("/tmp/sink.toml")));
}

#[cfg(feature = "sink")]
#[test]
fn worker_internal_role_is_parsed() {
    let cli = Cli::try_parse_from(["cnet-sbr", "__worker"]).unwrap();
    assert!(matches!(cli.command, Command::Worker));
}

#[cfg(feature = "test-kit")]
#[test]
fn test_internal_role_is_parsed() {
    let cli = Cli::try_parse_from(["cnet-sbr", "__test"]).unwrap();
    assert!(matches!(cli.command, Command::Test));
}

#[cfg(not(feature = "test-kit"))]
#[test]
fn test_internal_role_requires_the_test_kit_feature() {
    let error = Cli::try_parse_from(["cnet-sbr", "__test"]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
}
