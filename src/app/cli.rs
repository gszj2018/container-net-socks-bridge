use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[cfg(test)]
#[path = "../unit_tests/app/cli_tests.rs"]
mod tests;

#[derive(Debug, Parser)]
#[command(name = "cnet-sbr", version, about = "Container network SOCKS bridge")]
pub(super) struct Cli {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Run the container-side network source.
    Source {
        #[arg(long)]
        config: PathBuf,
    },
    /// Run the host-side sink daemon.
    #[cfg(feature = "sink")]
    Sink {
        #[arg(long)]
        config: PathBuf,
    },
    #[cfg(feature = "sink")]
    #[command(name = "__worker", hide = true)]
    Worker,
    #[cfg(feature = "test-kit")]
    #[command(name = "__test", hide = true)]
    Test,
}
