use anyhow::{Context, Result, ensure};
use clap::Args;
use ed25519_dalek::SigningKey;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use proxeny_coordinator::v2::{
    OpenPolicy, ServiceError, V2GenesisDoc, V2Node, http, service, storage,
};
use proxeny_core::v2::{pow::RateLimiterConfig, types::Sha256Digest};
use proxeny_core::{
    crypto::{DeploymentId, unhex},
    v2::groth16::PreparedV2VerifyingKeys,
};
use std::num::NonZeroU64;
use std::{
    fs,
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::Semaphore, time};

#[derive(Args)]
pub struct ServeV2 {
    #[arg(long)]
    data_dir: PathBuf,
    #[arg(long)]
    origin: String,
    #[arg(long)]
    client_origin: String,
    #[arg(long, required_unless_present = "genesis_file")]
    deployment: Option<DeploymentId>,
    #[arg(long)]
    genesis_file: Option<PathBuf>,
    /// Owner-only file containing the hex-encoded 32-byte checkpoint signing seed.
    #[arg(long)]
    coord_seed_file: PathBuf,
    /// Optional local replacement key for a quorum-authorized same-host rotation.
    #[arg(long)]
    staged_coord_seed_file: Option<PathBuf>,
    /// Freeze an existing database until a witnessed reseed succeeds.
    ///
    /// Required for whole-directory restores or deleted .hwm sidecars when no
    /// witnessed floor flags are supplied, so the coordinator cannot sign a fork.
    #[arg(long)]
    restored_from_backup: bool,
    /// Size of an externally witnessed checkpoint required on reopen.
    ///
    /// Required with --witness-floor-root (or --restored-from-backup) after a
    /// whole-directory restore or missing .hwm sidecar to prevent fork signing.
    #[arg(
        long,
        requires = "witness_floor_root",
        conflicts_with = "restored_from_backup",
        value_name = "u64"
    )]
    witness_floor_size: Option<u64>,
    /// Root hash of the externally witnessed checkpoint.
    ///
    /// Required with --witness-floor-size on whole-directory restores or missing
    /// .hwm sidecars when --restored-from-backup is not used.
    #[arg(long, requires = "witness_floor_size", value_parser = Sha256Digest::from_hex, value_name="64-hex")]
    witness_floor_root: Option<Sha256Digest>,
    /// Initialize a frozen import from genesis, or reopen the migrated deployment.
    #[arg(long)]
    migration_import: bool,
    #[arg(long)]
    vkeys_dir: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8788")]
    bind: SocketAddr,
    #[command(flatten)]
    limits: RateLimits,
}

#[derive(Args)]
struct RateLimits {
    #[arg(long = "read-token-capacity", default_value_t = RateLimiterConfig::default().read_token_capacity)]
    read_token_capacity: u64,
    #[arg(long = "read-token-refill-per-sec", default_value_t = RateLimiterConfig::default().read_token_refill_per_sec)]
    read_token_refill_per_sec: u64,
    #[arg(long = "pow-capacity", default_value_t = RateLimiterConfig::default().pow_capacity)]
    pow_capacity: u64,
    #[arg(long = "pow-refill-per-sec", default_value_t = RateLimiterConfig::default().pow_refill_per_sec)]
    pow_refill_per_sec: u64,
    #[arg(long = "read-token-egress-capacity", default_value_t = RateLimiterConfig::default().read_token_egress_capacity_bytes)]
    read_token_egress_capacity_bytes: u64,
    #[arg(long = "read-token-egress-refill-bytes-per-sec", default_value_t = RateLimiterConfig::default().read_token_egress_refill_bytes_per_sec)]
    read_token_egress_refill_bytes_per_sec: u64,
    #[arg(long = "pow-egress-capacity", default_value_t = RateLimiterConfig::default().pow_egress_capacity_bytes)]
    pow_egress_capacity_bytes: u64,
    #[arg(long = "pow-egress-refill-bytes-per-sec", default_value_t = RateLimiterConfig::default().pow_egress_refill_bytes_per_sec)]
    pow_egress_refill_bytes_per_sec: u64,
    #[arg(long = "pow-escalation-threshold", default_value_t = RateLimiterConfig::default().pow_escalation_threshold)]
    pow_escalation_threshold: NonZeroU64,
}

impl From<RateLimits> for RateLimiterConfig {
    fn from(args: RateLimits) -> Self {
        Self {
            read_token_capacity: args.read_token_capacity,
            read_token_refill_per_sec: args.read_token_refill_per_sec,
            pow_capacity: args.pow_capacity,
            pow_refill_per_sec: args.pow_refill_per_sec,
            read_token_egress_capacity_bytes: args.read_token_egress_capacity_bytes,
            read_token_egress_refill_bytes_per_sec: args.read_token_egress_refill_bytes_per_sec,
            pow_egress_capacity_bytes: args.pow_egress_capacity_bytes,
            pow_egress_refill_bytes_per_sec: args.pow_egress_refill_bytes_per_sec,
            pow_escalation_threshold: args.pow_escalation_threshold,
        }
    }
}

fn clock() -> service::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ServiceError::Inconsistent("Clock before Unix epoch"))
}

impl ServeV2 {
    fn keys(&self) -> Result<Arc<PreparedV2VerifyingKeys>> {
        let load = |name| -> Result<_> {
            let path = self.vkeys_dir.join(format!("{name}_vkey.json"));
            Ok(serde_json::from_slice(
                &fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
            )?)
        };
        Ok(Arc::new(PreparedV2VerifyingKeys::from_snarkjs_values(
            &load("join_gate")?,
            &load("claim_gate")?,
            &load("ban_chunk_gate")?,
            &load("member_gate")?,
        )?))
    }

    fn node(&self) -> Result<V2Node> {
        let keys = self.keys()?;
        let signer = read_signer(&self.coord_seed_file)?;
        let policy = if self.restored_from_backup {
            OpenPolicy::RestoredFromBackup
        } else if let (Some(tree_size), Some(root_hash)) =
            (self.witness_floor_size, self.witness_floor_root)
        {
            OpenPolicy::WitnessFloor {
                tree_size,
                root_hash,
            }
        } else {
            OpenPolicy::Normal
        };
        let node = if let Some(path) = &self.genesis_file {
            let doc: V2GenesisDoc = fs::read_to_string(path)?.parse()?;
            let config = doc.config()?;
            ensure!(
                self.deployment
                    .as_ref()
                    .is_none_or(|id| id == &config.deployment_id),
                "Genesis deployment mismatch"
            );
            let db_path = storage::db_path(&self.data_dir, &config.deployment_id)?;
            if self.migration_import && db_path.try_exists()? {
                V2Node::open(
                    &self.data_dir,
                    &config.deployment_id,
                    signer,
                    policy,
                    keys,
                    clock,
                )?
            } else {
                ensure!(
                    policy == OpenPolicy::Normal,
                    "Restore options require an existing database"
                );
                ensure!(config.origin == self.origin, "Genesis origin mismatch");
                if self.migration_import {
                    V2Node::create_for_migration_import(&self.data_dir, &doc, signer, keys, clock)?
                } else {
                    V2Node::create(&self.data_dir, &doc, signer, keys, clock)?
                }
            }
        } else {
            V2Node::open(
                &self.data_dir,
                self.deployment.as_ref().context("Missing deployment")?,
                signer,
                policy,
                keys,
                clock,
            )?
        };
        ensure!(node.origin() == self.origin, "Stored origin mismatch");
        if let Some(path) = &self.staged_coord_seed_file {
            node.stage_checkpoint_key(read_signer(path)?);
        }
        Ok(node)
    }

    pub fn run(self) -> Result<()> {
        http::validate_client_origin(&self.client_origin)?;
        let node = Arc::new(self.node()?);
        node.configure_rate_limiter(self.limits.into());
        let router = http::router(Arc::clone(&node), self.client_origin)?;
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let listener = TcpListener::bind(self.bind).await?;
                tokio::spawn(tick_loop(node));
                serve(listener, router).await
            })
    }
}

fn read_signer(path: &Path) -> Result<SigningKey> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && matches!(meta.permissions().mode() & 0o777, 0o400 | 0o600),
        "Expected owner-only coordinator key file"
    );
    let mut raw = String::new();
    file.take(67).read_to_string(&mut raw)?;
    ensure!(raw.len() < 67, "Invalid coordinator key file length");
    let seed = unhex(raw.trim()).context("Expected 32-byte hex coordinator seed")?;
    Ok(SigningKey::from_bytes(&seed))
}

async fn tick_loop(node: Arc<V2Node>) {
    let mut interval = time::interval(Duration::from_secs(3));
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let node = Arc::clone(&node);
        match tokio::task::spawn_blocking(move || node.run_scheduled_tick()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("Scheduled tick failed: {e}"),
            Err(e) => eprintln!("Scheduled tick task failed: {e}"),
        }
    }
}

async fn serve(listener: TcpListener, router: axum::Router) -> Result<()> {
    println!("Coordinator ready at http://{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    let connections = Arc::new(Semaphore::new(128));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            continue;
        };
        let service = TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5));
            let connection = builder.serve_connection(TokioIo::new(stream), service);
            let _ = time::timeout(Duration::from_secs(25), connection).await;
        });
    }
}
