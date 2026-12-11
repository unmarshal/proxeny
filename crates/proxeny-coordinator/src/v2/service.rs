use super::storage::{self, AppendFreeze, V2GenesisDoc};
use ed25519_dalek::{Signer, SigningKey};
use proxeny_core::{
    Rejection,
    crypto::DeploymentId,
    v2::{
        groth16::PreparedV2VerifyingKeys,
        payloads::{canonical_json_bytes, quantize_timestamp_60s},
        pow::TenantRateLimiter,
        state::{TimeCheck, V2ProtocolState},
        state_log::{self, StateLeaf},
        types::{Ed25519SigBytes, Epoch, LogSeq, Sha256Digest},
    },
};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde_json::Value;
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

pub mod admissions;
mod ballots;
mod boot;
pub mod content;
mod enrollment;
mod error;
mod evidence;
mod gate;
pub mod intros;
mod log;
mod mutations;
mod pages;
mod reconcile;
mod registry;
mod scheduler;
pub use scheduler::{CheckpointPlan, SealPlan, TickPlan, plan_tick};
mod reseed;
mod wraps;
use error::invalid;
pub use error::{Result, ServiceError};
pub use gate::PowParams;
pub use log::{BootstrapBundle, BootstrapRecord, RetainedLeaf};
pub use registry::MultiTenantV2Registry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPolicy {
    Normal,
    RestoredFromBackup,
    WitnessFloor {
        tree_size: u64,
        root_hash: Sha256Digest,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WritePolicy {
    ActiveOnly,
    AllowWitnessSetOnly,
    AllowReadsAndCosign,
    LocalErasure,
    AllowReseedOnly,
}

pub type Clock = fn() -> Result<u64>;

pub struct V2Node {
    keys: Arc<PreparedV2VerifyingKeys>,
    db_path: PathBuf,
    runtime: Mutex<NodeRuntime>,
    _ownership: File,
}

#[derive(Clone, Copy)]
enum WalCleanup {
    Complete,
    Pending,
}

struct NodeRuntime {
    wal_cleanup: std::cell::Cell<WalCleanup>,
    hwm_path: PathBuf,
    wrap_pages: std::cell::RefCell<std::collections::BTreeMap<Epoch, wraps::PackedPages>>,
    bulk_pages: std::cell::RefCell<pages::PageCache>,
    tiles: std::collections::BTreeMap<(u8, u64), Arc<[u8]>>,
    db: Connection,
    image: NodeState,
    limiter: TenantRateLimiter,
    clock: Clock,
}

#[derive(Clone)]
struct NodeState {
    state: V2ProtocolState,
    signer: SigningKey,
    freeze: AppendFreeze,
    staged_signer: Option<SigningKey>,
    dirty_since: Option<u64>,
    last_signed_at: u64,
}

mod control;
pub(super) use control::OperatorAction;
mod freeze;
mod hwm;
pub(super) use evidence::{governance, moderation};
mod transaction;

struct Write<'a> {
    db: &'a Connection,
    image: &'a mut NodeState,
    keys: &'a PreparedV2VerifyingKeys,
    now: u64,
    signed: Option<hwm::HighWater>,
    hwm_path: &'a Path,
}

impl V2Node {
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn lock(&self) -> MutexGuard<'_, NodeRuntime> {
        // Unwinding drops SQLite's transaction and its unpublished candidate.
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write<T>(&self, op: impl FnOnce(&mut Write<'_>) -> Result<T>) -> Result<T> {
        let mut rt = self.lock();
        rt.write(WritePolicy::ActiveOnly, &self.keys, op)
    }
}

fn digest(raw: &[u8]) -> Result<Sha256Digest> {
    Ok(Sha256Digest::from_hex(&proxeny_core::crypto::digest(raw))?)
}

#[cfg(test)]
mod tests;
