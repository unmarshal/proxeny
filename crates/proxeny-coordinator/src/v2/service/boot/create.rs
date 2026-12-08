use super::*;
use reseed::RestoreMode;

impl V2Node {
    pub fn create(
        dir: &Path,
        doc: &V2GenesisDoc,
        signer: SigningKey,
        keys: Arc<PreparedV2VerifyingKeys>,
        clock: Clock,
    ) -> Result<Self> {
        Self::initialize(dir, doc, signer, RestoreMode::Reseed, keys, clock)
    }

    pub fn create_for_migration_import(
        dir: &Path,
        doc: &V2GenesisDoc,
        new_local_signer: SigningKey,
        keys: Arc<PreparedV2VerifyingKeys>,
        clock: Clock,
    ) -> Result<Self> {
        Self::initialize(
            dir,
            doc,
            new_local_signer,
            RestoreMode::MigrationImport,
            keys,
            clock,
        )
    }

    fn initialize(
        dir: &Path,
        doc: &V2GenesisDoc,
        signer: SigningKey,
        mode: RestoreMode,
        keys: Arc<PreparedV2VerifyingKeys>,
        clock: Clock,
    ) -> Result<Self> {
        let config = doc.config()?;
        if config.transport_mode == proxeny_core::v2::payloads::TransportMode::Ohttp {
            return Err(mutations::gateway_disabled());
        }
        let path = storage::db_path(dir, &config.deployment_id)?;
        let mut state = V2ProtocolState::new(config)?;
        state.bind_verifying_keys(&keys)?;
        let image = NodeState {
            state,
            signer,
            freeze: match mode {
                RestoreMode::Reseed => AppendFreeze::Active,
                RestoreMode::MigrationImport => AppendFreeze::BackupRestore,
            },
            staged_signer: None,
            dirty_since: None,
            last_signed_at: clock()?,
        };
        if matches!(mode, RestoreMode::Reseed) {
            image.check_signer()?;
        }
        let (file, mut db) = storage::database(&path, OpenMode::Create)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tables: u64 = tx.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='table'",
            [],
            |r| r.get(0),
        )?;
        if tables != 0 {
            return Err(Rejection::new(409, "Database is already initialized").into());
        }
        let sidecar = path.with_extension("hwm");
        if hwm::HighWater::read(&sidecar)?.is_some() {
            return Err(ServiceError::Inconsistent(
                "Existing deployment high-water mark",
            ));
        }
        tx.execute_batch(storage::SCHEMA)?;
        let mut genesis = doc.json().clone();
        let pins = serde_json::json!(keys.digests());
        if genesis
            .get("verifying_key_digests")
            .is_some_and(|saved| saved != &pins)
        {
            return Err(invalid("Circuit keys differ from founding pins"));
        }
        genesis["verifying_key_digests"] = pins;
        tx.execute(
            "INSERT INTO v2_meta(id,deployment_id,origin,genesis_json,append_freeze_reason,restore_mode,last_seal_at,last_signed_at)
             VALUES(1,?1,?2,?3,?4,?5,?6,?7)",
            params![
                image.state.deployment_id().as_str(),
                image.state.origin(),
                genesis.to_string(),
                image.freeze.as_str(),
                mode.as_str(),
                image.last_signed_at,
                quantize_timestamp_60s(image.last_signed_at),
            ],
        )?;
        let mark = match mode {
            RestoreMode::Reseed => Some(hwm::HighWater::from_note(&log::sign_checkpoint(
                &tx,
                &image,
                image.last_signed_at,
            )?)?),
            RestoreMode::MigrationImport => None,
        };
        tx.commit()?;
        if let Some(mark) = mark {
            mark.persist(&sidecar)?;
        }
        Ok(Self::new(path, file, db, image, keys, clock))
    }

    pub(super) fn new(
        db_path: PathBuf,
        file: File,
        db: Connection,
        image: NodeState,
        keys: Arc<PreparedV2VerifyingKeys>,
        clock: Clock,
    ) -> Self {
        let hwm_path = db_path.with_extension("hwm");
        Self {
            keys,
            db_path,
            runtime: Mutex::new(NodeRuntime {
                db,
                image,
                clock,
                hwm_path,
                wal_cleanup: std::cell::Cell::new(WalCleanup::Complete),
                wrap_pages: Default::default(),
                bulk_pages: Default::default(),
                tiles: Default::default(),
                limiter: TenantRateLimiter::default(),
            }),
            _ownership: file,
        }
    }
}
