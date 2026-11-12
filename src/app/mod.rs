mod cli;

use clap::Parser;

pub fn run() -> i32 {
    let cli = cli::Cli::parse();
    match cli.command {
        cli::Command::Source { config } => {
            eprintln!("source is not implemented yet (config: {})", config.display());
        }
        #[cfg(feature = "sink")]
        cli::Command::Sink { config } => {
            eprintln!("sink is not implemented yet (config: {})", config.display());
        }
    }
    1
}
