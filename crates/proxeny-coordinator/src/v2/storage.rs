use super::service::{Result, ServiceError};
use proxeny_core::{
    crypto::DeploymentId,
    v2::{payloads::verify_payload_digest, state::GenesisConfig, types::Sha256Digest},
};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

mod database;
mod upgrade;
pub(super) use upgrade::{SchemaUpgrade, upgrade};
mod genesis;

pub(super) use database::{OpenMode, database};
pub use genesis::V2GenesisDoc;

pub(crate) const SCHEMA: &str = include_str!("storage/v2_schema.sql");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendFreeze {
    Active,
    BackupRestore,
    WitnessTransition,
}

impl AppendFreeze {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::BackupRestore => "backup_restore",
            Self::WitnessTransition => "witness_transition",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "backup_restore" => Ok(Self::BackupRestore),
            "witness_transition" => Ok(Self::WitnessTransition),
            _ => Err(ServiceError::Inconsistent("Invalid freeze reason")),
        }
    }
}

pub fn db_path(dir: &Path, id: &DeploymentId) -> Result<PathBuf> {
    if id.as_str().contains(['/', '\\']) {
        return Err(proxeny_core::Rejection::bad("Deployment ID contains a path separator").into());
    }
    Ok(dir.join(format!("{}.db", id.as_str())))
}

pub(crate) fn blob(db: &Connection, d: &Sha256Digest) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = db.query_row(
        "SELECT body FROM v2_blobs WHERE digest=?",
        [d.to_hex()],
        |r| r.get(0),
    )?;
    verify_payload_digest(&bytes, d)?;
    Ok(bytes)
}

pub(crate) fn put_blob(db: &Connection, d: &Sha256Digest, raw: &[u8]) -> Result<()> {
    verify_payload_digest(raw, d)?;
    let count = db.execute(
        "INSERT INTO v2_blobs VALUES (?,?) ON CONFLICT(digest) DO NOTHING",
        params![d.to_hex(), raw],
    )?;
    if count == 0 {
        blob(db, d)?;
    }
    Ok(())
}
