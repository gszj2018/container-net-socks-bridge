use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "cnet-sbr", version, about = "Container network SOCKS bridge")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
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
}
