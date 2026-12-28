//! Checkpoint synchronization, deterministic handle ownership and wrap decisions.
#![warn(clippy::pedantic, clippy::nursery)]

use super::{
    crypto::{self, NameDecryption},
    payloads::{
        self, WitnessSetPayload, WrapBatchAuth, WrapBatchBlob, WrapDeletePayload, WrapperRole,
    },
    state::{
        ApplyError, AuditAlarm, StoredClaim, V2ProtocolState, V2VerifyingKeys, pk_hash,
        verify_member_proof,
    },
    state_log::{StateLeaf, TypeHead, state_leaf_hash, step_type_heads, verify_adjacent_step},
    tlog::{self, CheckpointBody, SignedNote, WitnessKey},
    types::{
        Bn254Scalar, Ed25519PubKeyBytes, Epoch, Handle, LogSeq, PersonaSlot, Sha256Digest,
        StateLeafClass,
    },
};
use crate::Rejection;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientTrustAnchor {
    pub origin: String,
    pub coord_pk: Ed25519PubKeyBytes,
    pub witnesses: WitnessSetPayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSyncPin {
    pub origin: String,
    pub coord_pk: Ed25519PubKeyBytes,
    pub tree_size: u64,
    pub root_hash: Sha256Digest,
    pub latest_audit_tree_size: u64,
    pub latest_audit_root: Sha256Digest,
    pub latest_audit_type_heads: [TypeHead; 10],
    pub witnesses: WitnessSetPayload,
}

pub struct PerTypeInclusionStep<'a> {
    pub leaf: &'a StateLeaf,
    pub inclusion: &'a [Sha256Digest],
}

/// Each requested walk starts at the audited class head and ends at genesis.
pub struct PerTypeWalk<'a> {
    pub class: StateLeafClass,
    pub steps: &'a [PerTypeInclusionStep<'a>],
}

pub struct SyncUpdate<'a> {
    /// State replayed from the client's trusted genesis through this exact candidate head.
    pub state: &'a V2ProtocolState,
    pub note: &'a SignedNote,
    /// Position of the quorum certificate already authenticated by state replay.
    pub migration: Option<LogSeq>,
    pub pinned_consistency: &'a [Sha256Digest],
    pub audit_consistency: &'a [Sha256Digest],
    pub tail: &'a [StateLeaf],
    pub now_secs: u64,
}

fn checkpoint(
    note: &SignedNote,
    origin: &str,
    key: &Ed25519PubKeyBytes,
    set: &WitnessSetPayload,
) -> Result<CheckpointBody, Rejection> {
    let keys: Vec<_> = set
        .witnesses()
        .iter()
        .map(|w| WitnessKey {
            name: &w.name,
            pub_key: w.pub_key,
        })
        .collect();
    Ok(
        tlog::verify_witnessed_checkpoint(
            note,
            origin,
            key,
            &keys,
            usize::from(set.threshold_k()),
        )?
        .body,
    )
}

fn consistency_base(
    pin: &ClientSyncPin,
    state: &V2ProtocolState,
    migration: Option<LogSeq>,
) -> Result<(u64, Sha256Digest), ApplyError> {
    Ok(if let Some(seq) = migration {
        let Some((origin, key)) = state.migrations.get(&seq) else {
            return Err(Rejection::bad("Missing replayed migration certificate").into());
        };
        if origin != &pin.origin {
            return Err(Rejection::bad("Migration does not replace pinned origin").into());
        }
        if key != &pin.coord_pk {
            return Err(Rejection::bad("Migration does not replace pinned key").into());
        }
        if seq.get() < pin.latest_audit_tree_size {
            return Err(AuditAlarm::CheckpointKeyRollbackBelowAudit {
                rollback_size: seq.get(),
                audit_size: pin.latest_audit_tree_size,
            }
            .into());
        }
        (seq.get(), state.prefix_root(seq.get())?)
    } else {
        if pin.origin != state.origin {
            return Err(Rejection::bad("Uncertified checkpoint origin change").into());
        }
        if pin.coord_pk != state.coord_checkpoint_pk {
            return Err(Rejection::bad("Uncertified checkpoint key change").into());
        }
        (pin.tree_size, pin.root_hash)
    })
}

/// Authenticates a candidate full replay and returns the pin to persist atomically.
///
/// During migration the consistency base moves to the exact quorum-endorsed
/// prefix. The previously audited root and heads must still occur in that replay.
///
/// # Errors
/// Rejects unauthenticated checkpoints and raises an alarm for continuity or freshness failures.
pub fn verify_client_sync(
    pin: &ClientSyncPin,
    update: &SyncUpdate<'_>,
) -> Result<ClientSyncPin, ApplyError> {
    let state = update.state;
    let (base_size, base_root) = consistency_base(pin, state, update.migration)?;
    let body = checkpoint(
        update.note,
        &state.origin,
        &state.coord_checkpoint_pk,
        &state.witnesses,
    )?;
    verify_witness_transition(state, pin, base_size)?;
    if state.next_header().log_seq.get() != body.tree_size {
        return Err(AuditAlarm::ContiguousTileReplayFailed {
            at_seq: body.tree_size,
        }
        .into());
    }
    let replay_root = state.prefix_root(body.tree_size)?;
    if replay_root != body.root_hash {
        return Err(AuditAlarm::AuditCheckpointMismatch {
            expected: body.root_hash,
            observed: replay_root,
        }
        .into());
    }
    tlog::verify_consistency(
        base_size,
        &base_root,
        body.tree_size,
        &body.root_hash,
        update.pinned_consistency,
    )
    .map_err(|_| AuditAlarm::ConsistencyProofFailed)?;
    let size = verify_audit_floor(state, pin)?;
    let root = state.prefix_root(size)?;
    let heads = state
        .heads_at(size)
        .ok_or(AuditAlarm::ConsistencyProofFailed)?;
    tlog::verify_consistency(
        size,
        &root,
        body.tree_size,
        &body.root_hash,
        update.audit_consistency,
    )
    .map_err(|_| AuditAlarm::ConsistencyProofFailed)?;
    verify_tail(update.tail, state, size, &heads)?;
    verify_freshness(state, update.now_secs)?;
    Ok(ClientSyncPin {
        origin: body.origin,
        coord_pk: state.coord_checkpoint_pk,
        tree_size: body.tree_size,
        root_hash: body.root_hash,
        latest_audit_tree_size: size,
        latest_audit_root: root,
        latest_audit_type_heads: heads,
        witnesses: state.witnesses.clone(),
    })
}

/// Authenticates a full replay from genesis against a trusted community anchor,
/// persisted client pin, and optional `k = 0` static bootstrap checkpoint.
///
/// # Errors
/// Rejects unauthenticated checkpoints or anchor mismatches, and raises an alarm
/// on continuity, audit-floor, bootstrap-equivocation, or deadline failures.
pub fn verify_client_sync_replay(
    pin: &ClientSyncPin,
    state: &V2ProtocolState,
    note: &SignedNote,
    anchor: &ClientTrustAnchor,
    now_secs: u64,
    bootstrap_sth: Option<&SignedNote>,
) -> Result<ClientSyncPin, ApplyError> {
    if state.origin() != anchor.origin
        || state.coord_checkpoint_pk() != anchor.coord_pk
        || state.witnesses() != &anchor.witnesses
    {
        return Err(Rejection::bad("Replay differs from trusted community anchor").into());
    }
    let body = checkpoint(
        note,
        state.origin(),
        &state.coord_checkpoint_pk(),
        state.witnesses(),
    )?;
    if state.tree_size() != body.tree_size {
        return Err(AuditAlarm::ContiguousTileReplayFailed {
            at_seq: body.tree_size,
        }
        .into());
    }
    if state.root_hash() != body.root_hash {
        return Err(AuditAlarm::AuditCheckpointMismatch {
            expected: body.root_hash,
            observed: state.root_hash(),
        }
        .into());
    }
    let base = if pin.origin != state.origin() || pin.coord_pk != state.coord_checkpoint_pk() {
        let Some((&seq, _)) = state
            .migrations()
            .iter()
            .rfind(|(_, (origin, key))| origin == &pin.origin && *key == pin.coord_pk)
        else {
            return Err(Rejection::bad("Missing migration replacing pinned checkpoint key").into());
        };
        if seq.get() < pin.latest_audit_tree_size {
            return Err(AuditAlarm::CheckpointKeyRollbackBelowAudit {
                rollback_size: seq.get(),
                audit_size: pin.latest_audit_tree_size,
            }
            .into());
        }
        if pin.tree_size <= seq.get() && state.prefix_root(pin.tree_size)? != pin.root_hash {
            return Err(AuditAlarm::ConsistencyProofFailed.into());
        }
        seq.get()
    } else {
        if pin.tree_size > state.tree_size() || state.prefix_root(pin.tree_size)? != pin.root_hash {
            return Err(AuditAlarm::ConsistencyProofFailed.into());
        }
        pin.tree_size
    };
    verify_witness_transition(state, pin, base)?;
    let size = verify_audit_floor(state, pin)?;
    let root = state.prefix_root(size)?;
    let heads = state
        .heads_at(size)
        .ok_or(AuditAlarm::ConsistencyProofFailed)?;
    let is_expired = verify_freshness(state, now_secs).is_err();
    if state.witnesses().threshold_k() == 0
        && let Some(boot) = bootstrap_sth
    {
        let published = match checkpoint(
            boot,
            state.origin(),
            &state.coord_checkpoint_pk(),
            state.witnesses(),
        ) {
            Ok(parsed) => parsed,
            Err(err) => {
                if is_expired {
                    verify_freshness(state, now_secs)?;
                }
                return Err(err.into());
            }
        };
        if published.tree_size <= state.tree_size() {
            let prefix = state.prefix_root(published.tree_size)?;
            if prefix != published.root_hash {
                return Err(AuditAlarm::AuditCheckpointMismatch {
                    expected: published.root_hash,
                    observed: prefix,
                }
                .into());
            }
        } else if !is_expired {
            return Err(
                Rejection::bad("Checkpoint predates the signed bootstrap checkpoint").into(),
            );
        }
    }
    verify_freshness(state, now_secs)?;
    Ok(ClientSyncPin {
        origin: body.origin,
        coord_pk: state.coord_checkpoint_pk(),
        tree_size: body.tree_size,
        root_hash: body.root_hash,
        latest_audit_tree_size: size,
        latest_audit_root: root,
        latest_audit_type_heads: heads,
        witnesses: state.witnesses().clone(),
    })
}

fn verify_freshness(state: &V2ProtocolState, now_secs: u64) -> Result<(), AuditAlarm> {
    if state.witnesses.threshold_k() != 0 {
        return Ok(());
    }
    let Some((&epoch, latest)) = state.epochs.last_key_value() else {
        return Ok(());
    };
    if now_secs > latest.next_open_deadline_secs {
        return Err(AuditAlarm::StaleOpenEpochDeadline {
            epoch,
            deadline_secs: latest.next_open_deadline_secs,
            now_secs,
        });
    }
    Ok(())
}

fn verify_witness_transition(
    state: &V2ProtocolState,
    pin: &ClientSyncPin,
    base_size: u64,
) -> Result<(), Rejection> {
    if state.witnesses == pin.witnesses {
        return Ok(());
    }
    if !state.witness_change_after(base_size) {
        return Err(Rejection::bad("Missing witness transition after pin"));
    }
    Ok(())
}

fn verify_audit_floor(state: &V2ProtocolState, pin: &ClientSyncPin) -> Result<u64, ApplyError> {
    // A migration may discard the OpenEpoch leaf that endorsed the persisted audit.
    let migration_preserves_floor = state.migrations.last_key_value().is_some_and(|(seq, _)| {
        if seq.get() < pin.latest_audit_tree_size {
            return false;
        }
        state
            .epochs
            .last_key_value()
            .is_none_or(|(_, e)| e.open_seq < *seq)
    });
    let size = if migration_preserves_floor {
        state
            .audit_floor()
            .unwrap_or(0)
            .max(pin.latest_audit_tree_size)
    } else {
        state.audit_floor().unwrap_or(0)
    };
    if size < pin.latest_audit_tree_size {
        return Err(AuditAlarm::NonMonotonicAuditCheckpoint {
            prev_size: pin.latest_audit_tree_size,
            next_size: size,
        }
        .into());
    }
    let old_root = state.prefix_root(pin.latest_audit_tree_size)?;
    if pin.latest_audit_root != old_root {
        return Err(AuditAlarm::AuditCheckpointMismatch {
            expected: pin.latest_audit_root,
            observed: old_root,
        }
        .into());
    }
    if state.heads_at(pin.latest_audit_tree_size) != Some(pin.latest_audit_type_heads) {
        return Err(AuditAlarm::TypeHeadsStepMismatch {
            log_seq: LogSeq::new(pin.latest_audit_tree_size),
        }
        .into());
    }
    Ok(size)
}

fn verify_tail(
    tail: &[StateLeaf],
    state: &V2ProtocolState,
    size: u64,
    heads: &[TypeHead; 10],
) -> Result<(), AuditAlarm> {
    let start = usize::try_from(size)
        .map_err(|_| AuditAlarm::ContiguousTileReplayFailed { at_seq: size })?;
    let expected = state
        .leaf_hashes()
        .get(start..)
        .ok_or(AuditAlarm::ContiguousTileReplayFailed { at_seq: size })?;
    if tail.len() != expected.len() {
        return Err(AuditAlarm::ContiguousTileReplayFailed {
            at_seq: size + tail.len().min(expected.len()) as u64,
        });
    }
    if tail
        .first()
        .is_some_and(|first| &first.header().type_heads_pre != heads)
    {
        return Err(AuditAlarm::TypeHeadsStepMismatch {
            log_seq: LogSeq::new(size),
        });
    }
    let mut previous = None;
    for (i, (leaf, hash)) in tail.iter().zip(expected).enumerate() {
        let seq = LogSeq::new(size + i as u64);
        if leaf.header().log_seq != seq {
            return Err(AuditAlarm::TypeHeadsStepMismatch { log_seq: seq });
        }
        if previous.is_some_and(|prev| verify_adjacent_step(prev, leaf).is_err()) {
            return Err(AuditAlarm::TypeHeadsStepMismatch { log_seq: seq });
        }
        previous = Some(leaf);
        if state_leaf_hash(leaf) != *hash {
            return Err(AuditAlarm::ContiguousTileReplayFailed { at_seq: seq.get() });
        }
    }
    Ok(())
}

impl Ord for StateLeafClass {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_u8().cmp(&other.as_u8())
    }
}
impl PartialOrd for StateLeafClass {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns each requested class in ascending log order under an authenticated audit pin.
///
/// # Errors
/// Raises an alarm for an incomplete, repeated or unauthenticated walk.
pub fn verify_below_checkpoint_walks(
    audit_size: u64,
    audit_root: &Sha256Digest,
    audit_heads: &[TypeHead; 10],
    walks: &[PerTypeWalk<'_>],
) -> Result<BTreeMap<StateLeafClass, Vec<StateLeaf>>, AuditAlarm> {
    let mut result = BTreeMap::new();
    for walk in walks {
        let leaves = verify_walk(walk, audit_size, audit_root, audit_heads)?;
        if result.insert(walk.class, leaves).is_some() {
            return Err(AuditAlarm::BelowCheckpointWalkFailed {
                log_seq: LogSeq::new(audit_size),
            });
        }
    }
    Ok(result)
}

fn verify_walk(
    walk: &PerTypeWalk<'_>,
    size: u64,
    root: &Sha256Digest,
    heads: &[TypeHead; 10],
) -> Result<Vec<StateLeaf>, AuditAlarm> {
    let slot = usize::from(walk.class.as_u8());
    let mut cursor = heads[slot];
    let mut upper_bound = size;
    for step in walk.steps {
        let leaf = step.leaf;
        let log_seq = leaf.header().log_seq;
        let fail = || AuditAlarm::BelowCheckpointWalkFailed { log_seq };
        if log_seq.get() >= upper_bound {
            return Err(fail());
        }
        upper_bound = log_seq.get();
        if log_seq.get() != cursor.last_seq {
            return Err(fail());
        }
        if leaf.class() != walk.class {
            return Err(fail());
        }
        tlog::verify_inclusion(
            &state_leaf_hash(leaf),
            log_seq.get(),
            size,
            root,
            step.inclusion,
        )
        .map_err(|_| fail())?;
        let pre = &leaf.header().type_heads_pre;
        if step_type_heads(pre, leaf).map_err(|_| fail())?[slot] != cursor {
            return Err(fail());
        }
        cursor = pre[slot];
    }
    if cursor != TypeHead::GENESIS {
        return Err(AuditAlarm::BelowCheckpointWalkFailed {
            log_seq: LogSeq::new(cursor.last_seq),
        });
    }
    Ok(walk
        .steps
        .iter()
        .rev()
        .map(|step| step.leaf.clone())
        .collect())
}

#[derive(Debug, PartialEq, Eq)]
pub struct ResolvedHandles {
    pub owners: BTreeMap<Handle, HandleStatus>,
    pub by_name_leaf: BTreeMap<LogSeq, NameDecryption>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleStatus {
    Active {
        owner_name_seq: LogSeq,
        owner_claim_seq: LogSeq,
        persona_pk: Ed25519PubKeyBytes,
    },
    SuspendedByBan {
        owner_name_seq: LogSeq,
        owner_claim_seq: LogSeq,
        persona_pk: Ed25519PubKeyBytes,
    },
}

/// Resolves handle owners from committed name ciphertexts filtered to `<= through_epoch`
/// by back-chaining epoch keys starting from `through_epoch`'s `board_key`.
///
/// # Errors
/// Rejects unknown epochs, missing/corrupt back-chain wraps, incomplete name coverage, or a digest mismatch.
pub fn resolve_handles_from_board_key(
    state: &V2ProtocolState,
    through_epoch: Epoch,
    board_key: &[u8; 32],
    name_ciphertexts: &BTreeMap<LogSeq, Vec<u8>>,
) -> Result<ResolvedHandles, Rejection> {
    if state.epoch(through_epoch).is_none() {
        return Err(Rejection::bad("Unknown naming epoch"));
    }
    let eligible: Vec<_> = state
        .names
        .iter()
        .filter(|(_, name)| name.claim_epoch <= through_epoch)
        .collect();
    if name_ciphertexts.len() != eligible.len() {
        return Err(Rejection::bad("Incorrect PersonaName ciphertext count"));
    }
    if eligible.is_empty() {
        return resolve_handle_entries(state, &eligible, name_ciphertexts, &BTreeMap::new());
    }
    let oldest = eligible
        .iter()
        .map(|(_, name)| name.claim_epoch.get())
        .min()
        .unwrap_or_else(|| through_epoch.get());
    let mut persona_log_keys = BTreeMap::new();
    let mut key = *board_key;
    for at in (oldest..=through_epoch.get()).rev() {
        let epoch_at = Epoch::new(at)?;
        persona_log_keys.insert(
            epoch_at,
            crypto::derive_persona_log_key(&key, state.deployment_id(), epoch_at)?,
        );
        if at == oldest {
            break;
        }
        let prev_wrap = state
            .epoch(epoch_at)
            .ok_or(Rejection::bad("Unknown naming epoch"))?
            .prev_key_wrap
            .ok_or(Rejection::bad("Missing previous key wrap"))?;
        let wrap_key = crypto::derive_backchain_wrap_key(&key, state.deployment_id(), epoch_at)?;
        key = crypto::open_prev_key_wrap(&wrap_key, &prev_wrap, state.deployment_id(), epoch_at)?;
        let prev_epoch = Epoch::new(at - 1)?;
        let expected_commit = state
            .epoch(prev_epoch)
            .ok_or(Rejection::bad("Unknown naming epoch"))?
            .epoch_key_commit;
        if payloads::epoch_key_commit_e(state.deployment_id(), prev_epoch, &key) != expected_commit
        {
            return Err(Rejection::bad("Previous key commitment mismatch"));
        }
    }
    resolve_handle_entries(state, &eligible, name_ciphertexts, &persona_log_keys)
}

/// Resolves handle owners from committed name ciphertexts filtered to `<= through_epoch`.
///
/// # Errors
/// Rejects unknown epochs, missing epoch keys, incomplete name coverage or a digest mismatch.
pub fn resolve_handles_through_epoch(
    state: &V2ProtocolState,
    through_epoch: Epoch,
    name_ciphertexts: &BTreeMap<LogSeq, Vec<u8>>,
    persona_log_keys: &BTreeMap<Epoch, [u8; 32]>,
) -> Result<ResolvedHandles, Rejection> {
    if state.epoch(through_epoch).is_none() {
        return Err(Rejection::bad("Unknown naming epoch"));
    }
    let eligible: Vec<_> = state
        .names
        .iter()
        .filter(|(_, name)| name.claim_epoch <= through_epoch)
        .collect();
    if name_ciphertexts.len() != eligible.len() {
        return Err(Rejection::bad("Incorrect PersonaName ciphertext count"));
    }
    resolve_handle_entries(state, &eligible, name_ciphertexts, persona_log_keys)
}

/// Resolves handle owners from all committed name ciphertexts in log order.
///
/// # Errors
/// Rejects missing epoch keys, incomplete name coverage or a digest mismatch.
pub fn resolve_handles(
    state: &V2ProtocolState,
    name_ciphertexts: &BTreeMap<LogSeq, Vec<u8>>,
    persona_log_keys: &BTreeMap<Epoch, [u8; 32]>,
) -> Result<ResolvedHandles, Rejection> {
    if name_ciphertexts.len() != state.names.len() {
        return Err(Rejection::bad("Incorrect PersonaName ciphertext count"));
    }
    let eligible: Vec<_> = state.names.iter().collect();
    resolve_handle_entries(state, &eligible, name_ciphertexts, persona_log_keys)
}

fn resolve_handle_entries(
    state: &V2ProtocolState,
    entries: &[(&LogSeq, &super::state::StoredPersonaName)],
    name_ciphertexts: &BTreeMap<LogSeq, Vec<u8>>,
    persona_log_keys: &BTreeMap<Epoch, [u8; 32]>,
) -> Result<ResolvedHandles, Rejection> {
    let mut owners = BTreeMap::new();
    let mut by_name_leaf = BTreeMap::new();
    for &(&owner_name_seq, name) in entries {
        let raw = name_ciphertexts
            .get(&owner_name_seq)
            .ok_or(Rejection::bad("Missing PersonaName ciphertext"))?;
        let key = persona_log_keys
            .get(&name.claim_epoch)
            .ok_or(Rejection::bad("Missing persona log key"))?;
        let owner_claim_seq = name.claim_seq;
        let persona_pk = name.persona_pk;
        let outcome = crypto::open_persona_name(
            key,
            raw,
            &name.ciphertext_digest,
            &state.deployment_id,
            name.claim_epoch,
            owner_claim_seq,
            &pk_hash(&persona_pk),
        )?;
        if let NameDecryption::Valid(handle) = &outcome {
            let claim = state
                .claim_at(owner_claim_seq)
                .ok_or(Rejection::bad("Unknown naming claim"))?;
            let status = if state.suspended(claim) {
                HandleStatus::SuspendedByBan {
                    owner_name_seq,
                    owner_claim_seq,
                    persona_pk,
                }
            } else {
                HandleStatus::Active {
                    owner_name_seq,
                    owner_claim_seq,
                    persona_pk,
                }
            };
            owners.entry(handle.clone()).or_insert(status);
        }
        by_name_leaf.insert(owner_name_seq, outcome);
    }
    Ok(ResolvedHandles {
        owners,
        by_name_leaf,
    })
}

pub enum WrapUploader<'a> {
    Admin {
        checkpoint: &'a SignedNote,
    },
    /// Anonymous member uploads authenticate strictly via `(epoch, nullifier)`
    /// (`UNIQUE((epoch, nullifier))` across `batch_slot ∈ [0, 15]`) with no
    /// operator-visible member quota key, preserving operator blindness.
    Member {
        checkpoint: &'a SignedNote,
    },
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum WrapSlotOutcome {
    Inserted,
    AdminOverwroteMember,
    AdminUpdated,
    SkippedExistingForMember,
}

enum AuthenticatedUpload {
    Admin([u8; 16]),
    Member(Bn254Scalar),
}

fn authenticate_wrap_batch(
    state: &V2ProtocolState,
    batch: &WrapBatchBlob,
    actor: WrapUploader<'_>,
    seen_wrap_nullifiers: &BTreeSet<(Epoch, Bn254Scalar)>,
    vkeys: &V2VerifyingKeys<'_>,
) -> Result<AuthenticatedUpload, Rejection> {
    let epoch = state.available_epoch(batch.epoch)?;
    let note = match &actor {
        WrapUploader::Admin { checkpoint } | WrapUploader::Member { checkpoint } => checkpoint,
    };
    let body = checkpoint(
        note,
        &state.origin,
        &state.coord_checkpoint_pk,
        &state.witnesses,
    )?;
    if body.tree_size > state.next_header().log_seq.get() {
        return Err(Rejection::bad("Wrap checkpoint exceeds replay"));
    }
    if body.root_hash != state.prefix_root(body.tree_size)? {
        return Err(Rejection::bad("Wrap checkpoint root mismatch"));
    }
    if body.tree_size <= epoch.open_seq.get() {
        return Err(Rejection::bad("Wrap checkpoint omits epoch opening"));
    }
    if batch
        .records
        .iter()
        .any(|r| r.claim_seq.get() >= body.tree_size)
    {
        return Err(Rejection::bad("Wrap checkpoint omits recipient claim"));
    }
    let digest = batch.records_digest()?;
    Ok(match (actor, &batch.auth) {
        (
            WrapUploader::Admin { .. },
            WrapBatchAuth::Admin {
                signer,
                auth_seq,
                batch_nonce,
            },
        ) => {
            if *auth_seq != state.auth_seq() {
                return Err(Rejection::bad("Stale admin wrap authority sequence"));
            }
            let admin = state
                .admin_set
                .members()
                .get(usize::from(signer.signer_index))
                .ok_or(Rejection::bad("Unknown wrap signer"))?;
            signer.signature.verify(
                &admin.signing,
                &payloads::admin_wrap_batch_sig_preimage(
                    &state.deployment_id,
                    batch.epoch,
                    *auth_seq,
                    batch_nonce,
                    &digest,
                ),
            )?;
            AuthenticatedUpload::Admin(*batch_nonce)
        }
        (
            WrapUploader::Member { .. },
            WrapBatchAuth::Member {
                batch_slot,
                merkle_root_e,
                nullifier,
                member_proof,
            },
        ) => {
            if seen_wrap_nullifiers.contains(&(batch.epoch, *nullifier)) {
                return Err(Rejection::bad("Repeated wrap batch nullifier"));
            }
            if !epoch.recent_root(*merkle_root_e) {
                return Err(Rejection::bad("Wrap outside target epoch seal window"));
            }
            let scope =
                payloads::wrap_batch_scope_scalar(&state.deployment_id, batch.epoch, *batch_slot)?;
            let message =
                payloads::wrap_batch_message_scalar(&state.deployment_id, batch.epoch, &digest);
            verify_member_proof(
                state.proof_system(),
                vkeys.member_gate,
                *merkle_root_e,
                *nullifier,
                message,
                scope,
                member_proof,
            )?;
            AuthenticatedUpload::Member(*nullifier)
        }
        _ => return Err(Rejection::bad("Incorrect wrap authentication mode")),
    })
}

/// Verifies a checkpoint covering the epoch opening and recipients, then authenticates the upload
/// before recording replay protection or changing any wrap slot.
///
/// # Errors
/// Rejects inactive epochs, unauthorized uploaders, stale roots, invalid proofs,
/// replayed nullifiers, oversized member batches and substituted recipients.
/// Rejections are atomic.
pub fn evaluate_wrap_batch(
    state: &V2ProtocolState,
    raw_batch: &[u8],
    actor: WrapUploader<'_>,
    seen_wrap_nullifiers: &mut BTreeSet<(Epoch, Bn254Scalar)>,
    seen_admin_nonces: &mut BTreeSet<(Epoch, [u8; 16])>,
    existing_wraps: &mut BTreeMap<(Epoch, LogSeq), WrapperRole>,
    vkeys: &V2VerifyingKeys<'_>,
) -> Result<Vec<WrapSlotOutcome>, Rejection> {
    let batch = WrapBatchBlob::from_canonical_bytes(raw_batch)?;
    state.check_proof_keys(vkeys)?;
    let upload = authenticate_wrap_batch(state, &batch, actor, seen_wrap_nullifiers, vkeys)?;
    for r in &batch.records {
        let claim = recipient(state, r.epoch, r.claim_seq, r.kem_pub_field)?;
        if state.is_suspended_persona(&claim.persona_pk) {
            return Err(Rejection::bad("Wrap recipient is suspended"));
        }
    }
    // All fallible record checks precede replay-table and slot writes.
    let role = match upload {
        AuthenticatedUpload::Admin(nonce) => {
            if !seen_admin_nonces.insert((batch.epoch, nonce)) {
                return Err(Rejection::bad("Repeated admin wrap batch nonce"));
            }
            WrapperRole::Admin
        }
        AuthenticatedUpload::Member(nullifier) => {
            seen_wrap_nullifiers.insert((batch.epoch, nullifier));
            WrapperRole::Member
        }
    };
    let outcomes = batch
        .records
        .iter()
        .map(|r| {
            let key = (batch.epoch, r.claim_seq);
            let outcome = match (role, existing_wraps.get(&key)) {
                (WrapperRole::Member, Some(_)) => return WrapSlotOutcome::SkippedExistingForMember,
                (WrapperRole::Admin, Some(WrapperRole::Member)) => {
                    WrapSlotOutcome::AdminOverwroteMember
                }
                (WrapperRole::Admin, Some(WrapperRole::Admin)) => WrapSlotOutcome::AdminUpdated,
                (_, None) => WrapSlotOutcome::Inserted,
            };
            existing_wraps.insert(key, role);
            outcome
        })
        .collect();
    Ok(outcomes)
}

fn recipient(
    state: &V2ProtocolState,
    epoch: Epoch,
    seq: LogSeq,
    kem: Bn254Scalar,
) -> Result<&StoredClaim, Rejection> {
    let c = state
        .claims
        .get(&seq)
        .ok_or(Rejection::bad("Unknown wrap recipient"))?;
    if c.epoch != epoch {
        return Err(Rejection::bad("Wrap recipient epoch mismatch"));
    }
    if c.slot != PersonaSlot::Primary {
        return Err(Rejection::bad("Wrap recipient is not a primary claim"));
    }
    if c.kem_pub_field != kem {
        return Err(Rejection::bad("Invalid wrap recipient binding"));
    }
    Ok(c)
}

/// # Errors
/// Rejects a stale record digest, invalid recipient reference or incorrect owner signature.
/// Supply the stored record from the same transaction that will delete it.
pub fn verify_wrap_delete(
    state: &V2ProtocolState,
    delete: &WrapDeletePayload,
    stored_wrap: &payloads::WrapRecord,
) -> Result<(), Rejection> {
    if delete.wrap_digest != payloads::wrap_record_digest(stored_wrap)? {
        return Err(Rejection::bad("Wrap deletion digest mismatch"));
    }
    if stored_wrap.epoch != delete.epoch {
        return Err(Rejection::bad("Wrap deletion epoch mismatch"));
    }
    if stored_wrap.claim_seq != delete.claim_seq {
        return Err(Rejection::bad("Wrap deletion claim mismatch"));
    }
    if stored_wrap.kem_pub_field != delete.kem_pub_field {
        return Err(Rejection::bad("Wrap deletion KEM binding mismatch"));
    }
    let claim = recipient(state, delete.epoch, delete.claim_seq, delete.kem_pub_field)?;
    let pk = claim
        .wrap_owner_pk_e
        .as_ref()
        .ok_or(Rejection::bad("Missing authenticated owner key"))?;
    delete.verify(&state.deployment_id, pk)
}

/// # Errors
/// Rejects a candidate key unless both epoch commitments match.
pub fn verify_unwrapped_board_key(
    state: &V2ProtocolState,
    epoch: Epoch,
    board_key_e: &[u8; 32],
) -> Result<(), Rejection> {
    let record = state.epoch(epoch).ok_or(Rejection::bad("Unknown epoch"))?;
    if payloads::epoch_key_commit_e(&state.deployment_id, epoch, board_key_e)
        != record.epoch_key_commit
    {
        return Err(Rejection::bad("Board key commitment mismatch"));
    }
    let token = crypto::derive_read_token(board_key_e, &state.deployment_id, epoch);
    if crypto::read_token_hash(&token) != record.read_token_hash {
        return Err(Rejection::bad("Read token hash mismatch"));
    }
    Ok(())
}

/// # Errors
/// Rejects a missing or unauthenticated wrap or a predecessor key that differs from its commitment.
pub fn verify_backchain_step(
    state: &V2ProtocolState,
    epoch: Epoch,
    board_key_e: &[u8; 32],
    prev_board_key: &[u8; 32],
) -> Result<(), Rejection> {
    let wrap = state
        .epoch(epoch)
        .and_then(|record| record.prev_key_wrap.as_ref())
        .ok_or(Rejection::bad("Missing previous epoch key wrap"))?;
    let key = crypto::derive_backchain_wrap_key(board_key_e, &state.deployment_id, epoch)?;
    let opened = crypto::open_prev_key_wrap(&key, wrap, &state.deployment_id, epoch)?;
    if opened != *prev_board_key {
        return Err(Rejection::bad("Previous board key mismatch"));
    }
    let previous_epoch = Epoch::new(epoch.get() - 1)?;
    let previous = state
        .epoch(previous_epoch)
        .ok_or(Rejection::bad("Unknown previous epoch"))?;
    if payloads::epoch_key_commit_e(&state.deployment_id, previous_epoch, &opened)
        != previous.epoch_key_commit
    {
        return Err(Rejection::bad("Previous board key commitment mismatch"));
    }
    Ok(())
}

#[must_use]
pub fn compute_wrap_bitmap(
    state: &V2ProtocolState,
    epoch: Epoch,
    wrapped_claims: &BTreeSet<LogSeq>,
) -> Vec<u8> {
    state
        .slot0_claims(epoch)
        .chunks(8)
        .map(|claims| {
            let mut byte = 0;
            for (bit, seq) in claims.iter().enumerate() {
                if wrapped_claims.contains(seq) {
                    byte |= 1 << bit;
                }
            }
            byte
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapBit {
    Stored,
    Pending,
}

#[must_use]
pub fn wrap_bitmap_bit(bitmap: &[u8], slot_index: usize) -> WrapBit {
    if bitmap
        .get(slot_index >> 3)
        .is_some_and(|b| b & (1 << (slot_index & 7)) != 0)
    {
        WrapBit::Stored
    } else {
        WrapBit::Pending
    }
}
