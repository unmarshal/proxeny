mod serve_v2;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(about = "Proxeny community coordinator")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    ServeV2(serve_v2::ServeV2),
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::ServeV2(args) => args.run(),
    }
}
