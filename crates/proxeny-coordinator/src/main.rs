mod serve_v2;

use std::{net::SocketAddr, path::PathBuf};

use anyhow::Result;
use clap::{Parser, Subcommand};
use proxeny_coordinator::{
    http::{self, App, Config},
    storage,
};
use proxeny_core::{
    crypto::{DeploymentId, Ed25519PubKey},
    tree::MAX_LEAVES,
};

#[derive(Parser)]
#[command(about = "Proxeny community coordinator")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        deployment: DeploymentId,
        #[arg(long)]
        client_origin: String,
        #[arg(long)]
        steward_origin: String,
        #[arg(long)]
        steward_pubkey: Ed25519PubKey,
        #[arg(long, default_value_t = MAX_LEAVES)]
        max_leaves: usize,
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
    },
    ServeV2(serve_v2::ServeV2),
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::ServeV2(args) => args.run(),
        Command::Serve {
            data_dir,
            deployment,
            client_origin,
            steward_origin,
            steward_pubkey,
            max_leaves,
            bind,
        } => {
            let config = Config {
                deployment,
                client_origin,
                steward_origin,
                steward_pubkey,
                max_leaves,
            };
            let app = App::open(&data_dir, config, storage::now)?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(http::serve(app, bind))
        }
    }
}
