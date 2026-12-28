//! Deterministic replay of committed v2 leaves. Callers supply verified genesis
//! configuration and pinned circuit keys. Live appends also check the supplied clock.
#![warn(clippy::pedantic, clippy::nursery)]

use ark_bn254::{Bn254, Fr};
use ark_groth16::PreparedVerifyingKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use super::{
    audit::ClientTrustAnchor,
    crypto,
    groth16::{MemberGatePublicInputs, PreparedV2VerifyingKeys},
    payloads::{
        AdminKeyWrap, AdminMember, AdminQuorumCert, AdminSetConfig, AdmissionCertPayload,
        AuthorityGovPayload, AuthorityGovRecord, EnrollmentSealBlob, GatewayConfigPayload,
        HybridPubKey, HybridSignature, IndexedHybridSig, JoinProofRecord,
        MAX_ENROLLMENT_SEAL_BLOB_BYTES, MAX_ENROLLMENT_SEAL_RECORDS, MAX_POLL_SEAL_VOTES,
        ModerationActorRole, ModerationPayload, OpenEpochKeyWrap, PendingRecovery,
        PersonaClaimProofBlob, Policy, PollSealBlob, RecoveryCheckpoints, RecoveryClock,
        TransportMode, VerifiedPollClose, VoteRecord, WitnessSetPayload, XWingPublicKey,
        canonical_json_digest, decode_verified_json_payload, max_poll_seal_blob_bytes,
        verify_admin_quorum_cert, verify_mod_accept, verify_payload_digest,
    },
    poseidon::poseidon_hash2,
    pow::{LiveReadTokenWindow, ReadTokenEpochHash},
    state_log::{
        LeafHeader, StateLeaf, TypeHead, decode_state_leaf, state_leaf_hash, step_type_heads,
    },
    tlog::{self, CheckpointBody, IncrementalMerkleTree},
    types::{
        AuthSeq, AuthorityGovKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes, Ed25519SigBytes,
        Epoch, LogSeq, PersonaSlot, ProofBytes, ProofSystem, Sha256Digest,
    },
    wire_evidence::governance as decode_gov_auth,
};
use crate::{Rejection, crypto::DeploymentId};

/// A 12-byte nonce and 16-byte AES-256-GCM tag frame the encrypted handle.
pub const MIN_PERSONA_NAME_CIPHERTEXT_BYTES: usize = 28;
pub const MAX_PERSONA_NAME_CIPHERTEXT_BYTES: usize = 256;

macro_rules! byte_order {
    ($t:ty) => {
        impl Ord for $t {
            fn cmp(&self, other: &Self) -> Ordering {
                self.as_bytes().cmp(other.as_bytes())
            }
        }

        impl PartialOrd for $t {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }
    };
}
byte_order!(Bn254Scalar);
byte_order!(Ed25519PubKeyBytes);
byte_order!(Sha256Digest);

#[derive(Debug, PartialEq, Eq)]
pub enum AuditAlarm {
    TypeHeadsStepMismatch {
        log_seq: LogSeq,
    },
    InvalidEpochActivate {
        log_seq: LogSeq,
        epoch: Epoch,
    },
    InvalidEnrollmentSeal {
        log_seq: LogSeq,
        epoch: Epoch,
    },
    InvalidPollSeal {
        log_seq: LogSeq,
        poll_id: Sha256Digest,
        epoch: Epoch,
    },
    AuditCheckpointMismatch {
        expected: Sha256Digest,
        observed: Sha256Digest,
    },
    NonMonotonicAuditCheckpoint {
        prev_size: u64,
        next_size: u64,
    },
    ConsistencyProofFailed,
    ContiguousTileReplayFailed {
        at_seq: u64,
    },
    BelowCheckpointWalkFailed {
        log_seq: LogSeq,
    },
    CheckpointKeyRollbackBelowAudit {
        rollback_size: u64,
        audit_size: u64,
    },
    StaleOpenEpochDeadline {
        epoch: Epoch,
        deadline_secs: u64,
        now_secs: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum ApplyError {
    Rejected(Rejection),
    CompromiseAlarm(AuditAlarm),
}

impl From<Rejection> for ApplyError {
    fn from(e: Rejection) -> Self {
        Self::Rejected(e)
    }
}

impl From<AuditAlarm> for ApplyError {
    fn from(e: AuditAlarm) -> Self {
        Self::CompromiseAlarm(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeCheck {
    /// Check append-time bounds against the supplied Unix time in seconds.
    Enforce(u64),
    /// Authenticate historical leaves using only signed records and log order.
    HistoricalReplay,
}

impl TimeCheck {
    const fn now(self) -> Option<u64> {
        match self {
            Self::Enforce(now) => Some(now),
            Self::HistoricalReplay => None,
        }
    }
}

pub struct V2VerifyingKeys<'a> {
    pub proof_system: ProofSystem,
    pub join_gate: &'a PreparedVerifyingKey<Bn254>,
    pub claim_gate: &'a PreparedVerifyingKey<Bn254>,
    pub ban_chunk_gate: &'a PreparedVerifyingKey<Bn254>,
    pub member_gate: &'a PreparedVerifyingKey<Bn254>,
}

pub struct GenesisConfig {
    pub deployment_id: DeploymentId,
    pub origin: String,
    pub coord_checkpoint_pk: Ed25519PubKeyBytes,
    pub admin_set: AdminSetConfig,
    pub policy: Policy,
    pub witnesses: WitnessSetPayload,
    pub transport_mode: TransportMode,
    pub recovery_root_pk: Option<HybridPubKey>,
    /// A trusted deployment bootstrap can start at a specified epoch and roster.
    pub initial_epoch: Option<Epoch>,
    pub directory: Vec<Bn254Scalar>,
    pub bans: Vec<BanEntry>,
    pub proof_system: ProofSystem,
    pub verifying_key_digests: Option<[Sha256Digest; 4]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyMode {
    Normal,
    Emergency,
}

/// Fields of the epoch record resolved through the quorum-signed `audit_note_digest`.
pub struct EpochAuditNote {
    pub type_heads: [TypeHead; 10],
    pub r_base_root: Bn254Scalar,
    pub next_open_deadline_secs: u64,
    pub mode: EmergencyMode,
}

impl EpochAuditNote {
    /// # Errors
    /// Returns a rejection if the canonical note cannot be encoded.
    pub fn digest(&self) -> Result<Sha256Digest, Rejection> {
        let heads = self
            .type_heads
            .map(|h| json!([h.count.to_string(), h.last_seq.to_string(), h.chain_hash]));
        canonical_json_digest(&json!([
            "proxeny-epoch-audit-v2",
            heads,
            self.r_base_root,
            self.next_open_deadline_secs.to_string(),
            match self.mode {
                EmergencyMode::Normal => "normal",
                EmergencyMode::Emergency => "emergency",
            }
        ]))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EpochLifecycle {
    Opened,
    Activated,
    Superseded,
}

#[derive(Clone, Default)]
struct MembershipTree {
    peaks: Vec<Option<Fr>>,
    members: BTreeSet<Bn254Scalar>,
    ordered: Vec<Bn254Scalar>,
}

impl MembershipTree {
    fn append(&mut self, leaf: Bn254Scalar) -> Result<(), Rejection> {
        if leaf.is_zero() {
            return Err(Rejection::bad("Zero tree leaf"));
        }
        if self.members.len() >= 1 << 16 {
            return Err(Rejection::bad("Depth-16 tree full"));
        }
        if !self.members.insert(leaf) {
            return Err(Rejection::bad("Duplicate tree leaf"));
        }
        self.ordered.push(leaf);
        let mut branch = leaf.to_fr();
        for peak in &mut self.peaks {
            let Some(left) = peak.take() else {
                *peak = Some(branch);
                return Ok(());
            };
            branch = poseidon_hash2(left, branch);
        }
        self.peaks.push(Some(branch));
        Ok(())
    }

    fn root(&self) -> Bn254Scalar {
        let root = self
            .peaks
            .iter()
            .flatten()
            .copied()
            .reduce(|right, left| poseidon_hash2(left, right));
        Bn254Scalar::from_fr(root.unwrap_or_default())
    }

    fn members(&self) -> &[Bn254Scalar] {
        &self.ordered
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAdminKeyWrap {
    pub wrap: AdminKeyWrap,
    pub public_key: XWingPublicKey,
}

#[derive(Clone)]
pub struct EpochState {
    pub open_seq: LogSeq,
    pub lifecycle: EpochLifecycle,
    pub opens_at_secs: u64,
    pub epoch_key_commit: Sha256Digest,
    pub prev_key_wrap: Option<[u8; 60]>,
    pub next_open_deadline_secs: u64,
    pub r_base_root: Bn254Scalar,
    pub frozen_bans: Vec<BanEntry>,
    pub read_token_hash: Sha256Digest,
    pub admin_key_wraps: Vec<StoredAdminKeyWrap>,
    pub r_roots: BTreeSet<Bn254Scalar>,
    pub seal_roots: Vec<Bn254Scalar>,
    admissions: MembershipTree,
    enrollments: MembershipTree,
}

impl EpochState {
    #[must_use]
    pub fn recent_root(&self, root: Bn254Scalar) -> bool {
        self.seal_roots.iter().rev().take(3).any(|r| *r == root)
    }

    #[must_use]
    pub fn admission_tree_leaves(&self) -> &[Bn254Scalar] {
        self.admissions.members()
    }

    #[must_use]
    pub fn enrollment_members(&self) -> &[Bn254Scalar] {
        self.enrollments.members()
    }

    #[must_use]
    pub fn admin_key_wraps(&self) -> &[StoredAdminKeyWrap] {
        &self.admin_key_wraps
    }
}

#[derive(Clone)]
pub struct StoredClaim {
    pub epoch: Epoch,
    pub slot: PersonaSlot,
    pub persona_pk: Ed25519PubKeyBytes,
    pub kem_pub_field: Bn254Scalar,
    pub wrap_owner_pk_e: Option<Ed25519PubKeyBytes>,
    pub kem_pub_e: Option<XWingPublicKey>,
    leaf: StateLeaf,
    pub ban_entry: BanEntry,
}

#[derive(Clone, Copy)]
pub struct StoredPersonaName {
    pub claim_epoch: Epoch,
    pub persona_pk: Ed25519PubKeyBytes,
    pub claim_seq: LogSeq,
    pub ciphertext_digest: Sha256Digest,
}

#[derive(Clone)]
pub struct BoundModerator {
    pub bound_persona_pk_hash: Sha256Digest,
    pub key: HybridPubKey,
}

#[derive(Default, Clone, Copy)]
pub struct ModUsageCounters {
    pub bans: u32,
    pub hides: u32,
    pub mutes: u32,
    pub badges: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemberStatus {
    Revoked,
    Admitted,
}

#[derive(Clone)]
pub struct StoredPendingRecovery {
    pub proposal_digest: Sha256Digest,
    pub propose_seq: LogSeq,
    pub proposed_at_secs: u64,
    admins: AdminSetConfig,
    lock_secs: u64,
}

impl StoredPendingRecovery {
    #[must_use]
    pub const fn admins(&self) -> &AdminSetConfig {
        &self.admins
    }

    #[must_use]
    pub const fn lock_secs(&self) -> u64 {
        self.lock_secs
    }
}

pub struct BootstrapAuthorityRecord<'a> {
    pub leaf: &'a StateLeaf,
    pub raw_payload: &'a [u8],
    pub aux: &'a Value,
}

pub struct TransitionWindowEntry<'a> {
    pub raw_leaf: &'a [u8],
    pub raw_payload: Option<&'a [u8]>,
    pub aux: Option<&'a Value>,
}

#[derive(Clone, Copy)]
pub enum GovAuthorization<'a> {
    Quorum(&'a AdminQuorumCert),
    OpenEpoch(&'a AdminQuorumCert, &'a EpochAuditNote),
    /// The payload has no origin field. A change of origin needs a detached
    /// quorum endorsement binding the new origin to the signed record.
    Migration {
        cert: &'a AdminQuorumCert,
        origin: &'a str,
        origin_cert: &'a AdminQuorumCert,
    },
    RecoveryRoot,
    Cancel(&'a IndexedHybridSig),
    Execute,
}

#[derive(Clone, Copy)]
pub enum ModerationAuthorization<'a> {
    Admin(&'a IndexedHybridSig),
    Moderator(Ed25519PubKeyBytes, &'a HybridSignature),
    Quorum {
        actor_index: u16,
        cert: &'a AdminQuorumCert,
    },
}

/// Ballots from the independently authenticated poll history.
pub struct PollHistory<'a> {
    pub votes: &'a [VoteRecord],
}

pub enum LeafEvidence<'a> {
    Governance(&'a [u8], GovAuthorization<'a>),
    Moderation(&'a [u8], ModerationAuthorization<'a>),
    Admission(&'a [u8]),
    Enrollment(&'a [u8]),
    Claim(&'a [u8]),
    PersonaName(&'a [u8]),
    ModAccept {
        persona: Ed25519PubKeyBytes,
        keys: &'a [u8],
        signatures: &'a [u8],
    },
    Gateway(&'a [u8]),
    Poll {
        raw: &'a [u8],
        history: PollHistory<'a>,
    },
    Inline,
}

#[derive(Clone)]
pub struct V2ProtocolState {
    proof_system: ProofSystem,
    proof_keys: Option<Arc<[PreparedVerifyingKey<Bn254>; 4]>>,
    verifying_key_digests: Option<[Sha256Digest; 4]>,
    pub(super) deployment_id: DeploymentId,
    pub(super) origin: String,
    pub(super) coord_checkpoint_pk: Ed25519PubKeyBytes,
    pub(super) admin_set: AdminSetConfig,
    policy: Policy,
    pub(super) witnesses: WitnessSetPayload,
    transport_mode: TransportMode,
    relay_url: Option<String>,
    gateway_digest: Option<Sha256Digest>,
    recovery_root_pk: Option<HybridPubKey>,
    first_epoch: Epoch,
    tree: IncrementalMerkleTree,
    leaf_hashes: Arc<Vec<Sha256Digest>>,
    heads_history: Arc<Vec<[TypeHead; 10]>>,
    type_heads: [TypeHead; 10],
    auth_seq: AuthSeq,
    live_epoch: Option<Epoch>,
    live_epoch_history: Vec<Epoch>,
    closed_epoch_seal_tail: Option<Epoch>,
    pub(super) epochs: BTreeMap<Epoch, EpochState>,
    directory: Vec<Bn254Scalar>,
    global_bans: Vec<BanEntry>,
    ban_personas: BTreeMap<u64, Ed25519PubKeyBytes>,
    revoked_members: BTreeMap<Bn254Scalar, BTreeMap<Epoch, MemberStatus>>,
    seen_gov_nonces: BTreeSet<[u8; 16]>,
    seen_mod_nonces: BTreeSet<[u8; 16]>,
    seen_link_tags: BTreeSet<Bn254Scalar>,
    nullifiers: BTreeSet<(Epoch, Bn254Scalar)>,
    moderation_log: BTreeMap<LogSeq, ModerationPayload>,
    mod_rate_counts: BTreeMap<(Ed25519PubKeyBytes, Epoch), ModUsageCounters>,
    accepted_mods: BTreeMap<Sha256Digest, HybridPubKey>,
    active_mods: BTreeMap<Ed25519PubKeyBytes, BoundModerator>,
    pub(super) claims: BTreeMap<LogSeq, StoredClaim>,
    slot0_claims_by_epoch: BTreeMap<Epoch, Vec<LogSeq>>,
    pub(super) names: BTreeMap<LogSeq, StoredPersonaName>,
    named_persona_pks: BTreeSet<Ed25519PubKeyBytes>,
    used_bearer_pks: Arc<BTreeSet<Ed25519PubKeyBytes>>,
    pending_recovery: Option<StoredPendingRecovery>,
    gateway_configs: BTreeMap<LogSeq, GatewayConfigPayload>,
    sealed_polls: BTreeMap<Sha256Digest, PollSealBlob>,
    last_witness_change: Option<u64>,
    audit_size: Option<u64>,
    pub(super) migrations: BTreeMap<LogSeq, (String, Ed25519PubKeyBytes)>,
}

impl V2ProtocolState {
    /// # Errors
    /// Rejects invalid founding policy, log origin, tree or Admin threshold.
    pub fn new(g: GenesisConfig) -> Result<Self, Rejection> {
        g.policy.validate()?;
        g.admin_set.verify_bft_threshold()?;
        check_origin(&g.origin)?;
        let mut directory = MembershipTree::default();
        for &id in &g.directory {
            directory.append(id)?;
        }
        if g.bans
            .iter()
            .any(|b| b.tag_nonce.is_zero() && *b != BanEntry::tombstone())
        {
            return Err(Rejection::bad("Invalid genesis ban"));
        }
        if g.verifying_key_digests
            .is_some_and(|digests| digests.contains(&Sha256Digest::ZERO))
        {
            return Err(Rejection::bad("Zero verifying key digest"));
        }
        Ok(Self {
            proof_system: g.proof_system,
            proof_keys: None,
            verifying_key_digests: g.verifying_key_digests,
            deployment_id: g.deployment_id,
            origin: g.origin,
            coord_checkpoint_pk: g.coord_checkpoint_pk,
            admin_set: g.admin_set,
            policy: g.policy,
            witnesses: g.witnesses,
            transport_mode: g.transport_mode,
            relay_url: None,
            gateway_digest: None,
            recovery_root_pk: g.recovery_root_pk,
            first_epoch: g.initial_epoch.unwrap_or(Epoch::new(1)?),
            tree: IncrementalMerkleTree::new(),
            leaf_hashes: Arc::default(),
            heads_history: Arc::default(),
            type_heads: TypeHead::genesis_array(),
            auth_seq: AuthSeq::new(0),
            live_epoch: None,
            live_epoch_history: vec![],
            closed_epoch_seal_tail: None,
            epochs: BTreeMap::new(),
            directory: g.directory,
            global_bans: g.bans,
            ban_personas: BTreeMap::new(),
            revoked_members: BTreeMap::new(),
            seen_gov_nonces: BTreeSet::new(),
            seen_mod_nonces: BTreeSet::new(),
            seen_link_tags: BTreeSet::new(),
            nullifiers: BTreeSet::new(),
            moderation_log: BTreeMap::new(),
            mod_rate_counts: BTreeMap::new(),
            accepted_mods: BTreeMap::new(),
            active_mods: BTreeMap::new(),
            claims: BTreeMap::new(),
            slot0_claims_by_epoch: BTreeMap::new(),
            names: BTreeMap::new(),
            named_persona_pks: BTreeSet::new(),
            used_bearer_pks: Arc::new(BTreeSet::new()),
            pending_recovery: None,
            gateway_configs: BTreeMap::new(),
            sealed_polls: BTreeMap::new(),
            last_witness_change: None,
            audit_size: None,
            migrations: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    #[must_use]
    pub const fn origin(&self) -> &str {
        self.origin.as_str()
    }

    #[must_use]
    pub const fn coord_checkpoint_pk(&self) -> Ed25519PubKeyBytes {
        self.coord_checkpoint_pk
    }

    #[must_use]
    pub const fn tree_size(&self) -> u64 {
        self.tree.len()
    }

    #[must_use]
    pub const fn root_hash(&self) -> Sha256Digest {
        self.tree.root()
    }

    #[must_use]
    pub const fn type_heads(&self) -> [TypeHead; 10] {
        self.type_heads
    }

    #[must_use]
    pub const fn directory(&self) -> &[Bn254Scalar] {
        self.directory.as_slice()
    }

    #[must_use]
    pub const fn epochs(&self) -> &BTreeMap<Epoch, EpochState> {
        &self.epochs
    }

    #[must_use]
    pub const fn claims(&self) -> &BTreeMap<LogSeq, StoredClaim> {
        &self.claims
    }

    #[must_use]
    pub const fn names(&self) -> &BTreeMap<LogSeq, StoredPersonaName> {
        &self.names
    }

    #[must_use]
    pub const fn migrations(&self) -> &BTreeMap<LogSeq, (String, Ed25519PubKeyBytes)> {
        &self.migrations
    }

    #[must_use]
    pub const fn last_witness_change(&self) -> Option<u64> {
        self.last_witness_change
    }

    #[must_use]
    pub const fn first_epoch(&self) -> Epoch {
        self.first_epoch
    }

    #[must_use]
    pub fn relay_url(&self) -> Option<&str> {
        self.relay_url.as_deref()
    }

    #[must_use]
    pub const fn gateway_digest(&self) -> Option<Sha256Digest> {
        self.gateway_digest
    }

    #[must_use]
    pub const fn recovery_root_pk(&self) -> Option<&HybridPubKey> {
        self.recovery_root_pk.as_ref()
    }

    #[must_use]
    pub fn admission_roster(&self, epoch: Epoch) -> Vec<Bn254Scalar> {
        self.directory
            .iter()
            .copied()
            .filter(|&id| !self.revoked(id, epoch))
            .collect()
    }

    #[must_use]
    pub const fn accepted_moderators(&self) -> &BTreeMap<Sha256Digest, HybridPubKey> {
        &self.accepted_mods
    }

    #[must_use]
    pub const fn active_moderators(&self) -> &BTreeMap<Ed25519PubKeyBytes, BoundModerator> {
        &self.active_mods
    }

    #[must_use]
    pub const fn gateway_configs_map(&self) -> &BTreeMap<LogSeq, GatewayConfigPayload> {
        &self.gateway_configs
    }

    #[must_use]
    pub const fn sealed_polls(&self) -> &BTreeMap<Sha256Digest, PollSealBlob> {
        &self.sealed_polls
    }

    /// Computes the root after provisionally appending `raw_leaves` to a cloned frontier.
    ///
    /// # Errors
    /// Rejects tree capacity overflow.
    pub fn root_with_suffix(&self, raw_leaves: &[&[u8]]) -> Result<Sha256Digest, Rejection> {
        let mut tree = self.tree.clone();
        for raw in raw_leaves {
            tree.push(tlog::rfc6962_leaf_hash(raw))?;
        }
        Ok(tree.root())
    }

    /// Clones the compact Merkle frontier for incremental suffix root checks.
    #[must_use]
    pub fn merkle_frontier(&self) -> IncrementalMerkleTree {
        self.tree.clone()
    }

    #[must_use]
    pub const fn pending_recovery(&self) -> Option<&StoredPendingRecovery> {
        self.pending_recovery.as_ref()
    }

    #[must_use]
    pub fn has_seen_link_tag(&self, tag: Bn254Scalar) -> bool {
        self.seen_link_tags.contains(&tag)
    }

    #[must_use]
    pub fn is_suspended_persona(&self, pk: &Ed25519PubKeyBytes) -> bool {
        self.ban_personas.values().any(|banned| banned == pk)
            || self
                .claims
                .values()
                .any(|c| c.persona_pk == *pk && self.global_bans.contains(&c.ban_entry))
    }

    #[must_use]
    pub fn is_muted_persona(&self, pk: &Ed25519PubKeyBytes) -> bool {
        let mut muted = false;
        for payload in self.moderation_log.values() {
            match payload {
                ModerationPayload::MutePersona {
                    target_persona_pk, ..
                } if target_persona_pk == pk => muted = true,
                ModerationPayload::UnmutePersona {
                    target_persona_pk, ..
                } if target_persona_pk == pk => muted = false,
                _ => {}
            }
        }
        muted
    }

    #[must_use]
    pub fn is_muted_persona_hash(&self, target_hash: &Sha256Digest) -> bool {
        let mut muted = false;
        for payload in self.moderation_log.values() {
            match payload {
                ModerationPayload::MutePersona {
                    target_persona_pk, ..
                } if pk_hash(target_persona_pk) == *target_hash => muted = true,
                ModerationPayload::UnmutePersona {
                    target_persona_pk, ..
                } if pk_hash(target_persona_pk) == *target_hash => muted = false,
                _ => {}
            }
        }
        muted
    }

    /// # Errors
    /// Rejects an unknown epoch.
    pub fn current_r_root(&self, epoch: Epoch) -> Result<Bn254Scalar, Rejection> {
        let state = self.epoch(epoch).ok_or(Rejection::bad("Unknown epoch"))?;
        Ok(state.admissions.root())
    }

    #[must_use]
    pub const fn next_header(&self) -> LeafHeader {
        LeafHeader {
            log_seq: LogSeq::new(self.tree_size()),
            type_heads_pre: self.type_heads,
        }
    }

    #[must_use]
    pub fn claim_at(&self, seq: LogSeq) -> Option<&StoredClaim> {
        self.claims.get(&seq)
    }

    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    #[must_use]
    pub const fn transport_mode(&self) -> TransportMode {
        self.transport_mode
    }

    #[must_use]
    pub const fn witnesses(&self) -> &WitnessSetPayload {
        &self.witnesses
    }

    #[must_use]
    pub fn gateway_configs(&self) -> impl DoubleEndedIterator<Item = &GatewayConfigPayload> {
        self.gateway_configs.values()
    }

    #[must_use]
    pub fn sealed_poll(&self, poll_id: &Sha256Digest) -> Option<&PollSealBlob> {
        self.sealed_polls.get(poll_id)
    }

    #[must_use]
    pub const fn moderation_log(&self) -> &BTreeMap<LogSeq, ModerationPayload> {
        &self.moderation_log
    }

    #[must_use]
    pub const fn auth_seq(&self) -> AuthSeq {
        self.auth_seq
    }

    #[must_use]
    pub const fn live_epoch(&self) -> Option<Epoch> {
        self.live_epoch
    }

    #[must_use]
    pub const fn admin_set(&self) -> &AdminSetConfig {
        &self.admin_set
    }

    #[must_use]
    pub fn epoch(&self, epoch: Epoch) -> Option<&EpochState> {
        self.epochs.get(&epoch)
    }

    #[must_use]
    pub fn global_bans(&self) -> &[BanEntry] {
        &self.global_bans
    }

    #[must_use]
    pub fn leaf_hashes(&self) -> &[Sha256Digest] {
        &self.leaf_hashes
    }

    #[must_use]
    pub fn leaf_hashes_arc(&self) -> Arc<Vec<Sha256Digest>> {
        Arc::clone(&self.leaf_hashes)
    }

    #[must_use]
    pub fn slot0_claims(&self, epoch: Epoch) -> &[LogSeq] {
        self.slot0_claims_by_epoch
            .get(&epoch)
            .map_or(&[], Vec::as_slice)
    }

    /// # Errors
    /// Rejects a window before the first activation.
    pub fn live_read_token_window(&self) -> Result<LiveReadTokenWindow, Rejection> {
        let mut entries = Vec::new();
        for epoch in self.live_epoch_history.iter().rev().take(4) {
            let state = self
                .epochs
                .get(epoch)
                .ok_or(Rejection::bad("Unknown live epoch"))?;
            entries.push(ReadTokenEpochHash {
                epoch: *epoch,
                token_hash: state.read_token_hash,
            });
        }
        LiveReadTokenWindow::from_verified_state(entries)
    }

    #[must_use]
    pub const fn audit_floor(&self) -> Option<u64> {
        self.audit_size
    }

    #[must_use]
    pub const fn proof_system(&self) -> ProofSystem {
        self.proof_system
    }

    #[must_use]
    pub const fn verifying_key_digests(&self) -> Option<[Sha256Digest; 4]> {
        self.verifying_key_digests
    }

    /// Pins and binds prepared verifying keys against genesis proof system and digest pins.
    ///
    /// # Errors
    /// Rejects keys whose proof system or digests differ from genesis pins or prior bindings.
    pub fn bind_verifying_keys(&mut self, keys: &PreparedV2VerifyingKeys) -> Result<(), Rejection> {
        if keys.proof_system() != self.proof_system {
            return Err(Rejection::bad("Verifying keys proof system mismatch"));
        }
        let digests = keys.digests();
        if let Some(expected) = self.verifying_key_digests
            && expected != digests
        {
            return Err(Rejection::bad("Verifying keys differ from genesis pins"));
        }
        let shared = keys.shared_keys();
        if let Some(pinned) = &self.proof_keys
            && !Arc::ptr_eq(pinned, &shared)
            && (&pinned[0], &pinned[1], &pinned[2], &pinned[3])
                != (&shared[0], &shared[1], &shared[2], &shared[3])
        {
            return Err(Rejection::bad(
                "Verifying keys differ from authenticated replay",
            ));
        }
        self.verifying_key_digests = Some(digests);
        self.proof_keys = Some(shared);
        Ok(())
    }

    /// Binds Groth16 verifying keys for historical replay only when genesis already pinned them.
    ///
    /// # Errors
    /// Rejects unpinned genesis configurations and keys differing from genesis or prior bindings.
    pub fn bind_replay_verifying_keys(
        &mut self,
        keys: &PreparedV2VerifyingKeys,
    ) -> Result<(), Rejection> {
        if self.verifying_key_digests.is_none() {
            return Err(Rejection::bad(
                "Replay requires independently pinned verification keys",
            ));
        }
        self.bind_verifying_keys(keys)
    }

    /// Verifies that `board_key` matches both the epoch key commitment and read-token hash.
    ///
    /// # Errors
    /// Rejects unknown epochs or commitment/token mismatches.
    pub fn verify_epoch_board_key(
        &self,
        epoch: Epoch,
        board_key: &[u8; 32],
    ) -> Result<(), Rejection> {
        let Some(rec) = self.epoch(epoch) else {
            return Err(Rejection::bad("Unknown epoch"));
        };
        if super::payloads::epoch_key_commit_e(&self.deployment_id, epoch, board_key)
            != rec.epoch_key_commit
        {
            return Err(Rejection::bad("Wrong epoch key commitment"));
        }
        if crypto::read_token_hash(&crypto::derive_read_token(
            board_key,
            &self.deployment_id,
            epoch,
        )) != rec.read_token_hash
        {
            return Err(Rejection::bad("Wrong read token commitment"));
        }
        Ok(())
    }

    /// Verifies `board_key` at `through_epoch` and unwraps all chained prior epoch board keys.
    ///
    /// # Errors
    /// Rejects invalid commitments, tampered wraps, or invalid epoch records.
    pub fn unwrap_backchain_board_keys(
        &self,
        through_epoch: Epoch,
        board_key: &[u8; 32],
    ) -> Result<BTreeMap<Epoch, [u8; 32]>, Rejection> {
        self.verify_epoch_board_key(through_epoch, board_key)?;
        let mut keys = BTreeMap::new();
        let mut cur_epoch = through_epoch;
        let mut cur_key = *board_key;
        keys.insert(cur_epoch, cur_key);
        while let Some(rec) = self.epoch(cur_epoch)
            && let Some(wrap) = rec.prev_key_wrap
        {
            let prev_num = cur_epoch
                .get()
                .checked_sub(1)
                .ok_or(Rejection::bad("Invalid previous epoch"))?;
            let prev_epoch = Epoch::new(prev_num)?;
            let wrap_key =
                crypto::derive_backchain_wrap_key(&cur_key, &self.deployment_id, cur_epoch)?;
            let prev_key =
                crypto::open_prev_key_wrap(&wrap_key, &wrap, &self.deployment_id, cur_epoch)?;
            self.verify_epoch_board_key(prev_epoch, &prev_key)?;
            keys.insert(prev_epoch, prev_key);
            cur_epoch = prev_epoch;
            cur_key = prev_key;
        }
        Ok(keys)
    }

    pub(super) fn check_proof_keys(&self, keys: &V2VerifyingKeys<'_>) -> Result<(), Rejection> {
        if keys.proof_system != self.proof_system {
            return Err(Rejection::bad("Verifying keys proof system mismatch"));
        }
        if self.verifying_key_digests.is_some() && self.proof_keys.is_none() {
            return Err(Rejection::bad(
                "Genesis verifying-key pins require bound verifying keys",
            ));
        }
        if let Some(pinned) = &self.proof_keys {
            let same_ptr = std::ptr::eq(&raw const pinned[0], keys.join_gate)
                && std::ptr::eq(&raw const pinned[1], keys.claim_gate)
                && std::ptr::eq(&raw const pinned[2], keys.ban_chunk_gate)
                && std::ptr::eq(&raw const pinned[3], keys.member_gate);
            if !same_ptr
                && (&pinned[0], &pinned[1], &pinned[2], &pinned[3])
                    != (
                        keys.join_gate,
                        keys.claim_gate,
                        keys.ban_chunk_gate,
                        keys.member_gate,
                    )
            {
                return Err(Rejection::bad(
                    "Verifying keys differ from authenticated replay",
                ));
            }
        }
        Ok(())
    }
    #[must_use]
    pub fn witness_change_after(&self, size: u64) -> bool {
        self.last_witness_change.is_some_and(|seq| seq >= size)
    }
    #[must_use]
    pub fn heads_at(&self, size: u64) -> Option<[TypeHead; 10]> {
        let n = usize::try_from(size).ok()?;
        if n == self.leaf_hashes.len() {
            Some(self.type_heads)
        } else {
            self.heads_history.get(n).copied()
        }
    }
    /// # Errors
    /// Rejects a size beyond the replayed log.
    pub fn prefix_root(&self, size: u64) -> Result<Sha256Digest, Rejection> {
        if size == self.tree_size() {
            return Ok(self.root_hash());
        }
        let n = usize::try_from(size)
            .ok()
            .and_then(|s| self.leaf_hashes.get(..s))
            .ok_or(Rejection::bad("Unknown log prefix"))?;
        Ok(tlog::rfc6962_merkle_root(n))
    }

    /// # Errors
    /// Returns a protocol rejection or a fail-closed alarm. No rejected transition changes state.
    pub fn apply(
        &mut self,
        leaf: &StateLeaf,
        evidence: LeafEvidence<'_>,
        time: TimeCheck,
        keys: &V2VerifyingKeys<'_>,
    ) -> Result<(), ApplyError> {
        self.apply_with_optional_keys(leaf, evidence, time, Some(keys))
    }

    /// Applies one decoded leaf with optional Groth16 verifying keys (required only on proof leaves).
    ///
    /// # Errors
    /// Returns `Rejected` when verifying keys are missing on a proof leaf, or a protocol
    /// rejection / fail-closed alarm matching [`V2ProtocolState::apply`].
    pub fn apply_with_optional_keys(
        &mut self,
        leaf: &StateLeaf,
        evidence: LeafEvidence<'_>,
        time: TimeCheck,
        keys: Option<&V2VerifyingKeys<'_>>,
    ) -> Result<(), ApplyError> {
        let log_seq = leaf.header().log_seq;
        let mismatch = AuditAlarm::TypeHeadsStepMismatch { log_seq };
        if leaf.header() != &self.next_header() {
            return Err(mismatch.into());
        }
        let next = step_type_heads(&self.type_heads, leaf).map_err(|_| mismatch)?;
        let proof_leaf = matches!(
            leaf,
            StateLeaf::EnrollmentSeal { .. }
                | StateLeaf::PersonaClaim { .. }
                | StateLeaf::PollSeal { .. }
        );
        let bound_keys = if proof_leaf {
            let k = keys.ok_or(Rejection::bad("Missing pinned verification keys"))?;
            self.check_proof_keys(k)?;
            Some(k)
        } else {
            None
        };
        let leaf_hash = state_leaf_hash(leaf);
        let mut tree = self.tree.clone();
        tree.push(leaf_hash)?;
        let result = self.transition(leaf, evidence, time, bound_keys);
        if let Err(err) = result {
            let alarm = match leaf {
                StateLeaf::EpochActivate { epoch, .. } => AuditAlarm::InvalidEpochActivate {
                    log_seq,
                    epoch: *epoch,
                },
                StateLeaf::EnrollmentSeal { epoch, .. } => AuditAlarm::InvalidEnrollmentSeal {
                    log_seq,
                    epoch: *epoch,
                },
                StateLeaf::PollSeal { poll_id, epoch, .. } => AuditAlarm::InvalidPollSeal {
                    log_seq,
                    poll_id: Sha256Digest::from_bytes(*poll_id),
                    epoch: *epoch,
                },
                _ => return Err(err),
            };
            return Err(alarm.into());
        }
        if !matches!(
            leaf,
            StateLeaf::PollSeal { .. } | StateLeaf::EpochActivate { .. }
        ) {
            self.closed_epoch_seal_tail = None;
        }
        if let Some(k) = bound_keys
            && self.proof_keys.is_none()
        {
            self.proof_keys = Some(Arc::new([
                k.join_gate.clone(),
                k.claim_gate.clone(),
                k.ban_chunk_gate.clone(),
                k.member_gate.clone(),
            ]));
        }
        Arc::make_mut(&mut self.heads_history).push(self.type_heads);
        self.type_heads = next;
        self.tree = tree;
        Arc::make_mut(&mut self.leaf_hashes).push(leaf_hash);
        Ok(())
    }

    fn transition(
        &mut self,
        leaf: &StateLeaf,
        evidence: LeafEvidence<'_>,
        time: TimeCheck,
        keys: Option<&V2VerifyingKeys<'_>>,
    ) -> Result<(), ApplyError> {
        use LeafEvidence as E;
        match (leaf, evidence) {
            (
                StateLeaf::AuthorityGov {
                    auth_seq,
                    payload_digest,
                    ..
                },
                E::Governance(raw, auth),
            ) => {
                let record = decode_verified_json_payload(raw, payload_digest)?;
                self.governance(leaf, &record, auth, time)?;
                self.auth_seq = *auth_seq;
                self.seen_gov_nonces.insert(record.nonce);
            }
            (
                StateLeaf::Moderation {
                    epoch,
                    nonce,
                    payload_digest,
                    ..
                },
                E::Moderation(raw, auth),
            ) => {
                let action = decode_verified_json_payload(raw, payload_digest)?;
                self.moderate(leaf, *epoch, *nonce, &action, auth)?;
            }
            (
                StateLeaf::Admission {
                    directory_id,
                    cert_digest,
                    ..
                },
                E::Admission(raw),
            ) => {
                let cert = decode_verified_json_payload(raw, cert_digest)?;
                self.admit(leaf, *directory_id, &cert)?;
            }
            (StateLeaf::EnrollmentSeal { .. }, E::Enrollment(raw)) => {
                self.apply_enrollment_seal(leaf, raw, keys)?;
            }
            (
                StateLeaf::PersonaClaim {
                    claim_proof_digest, ..
                },
                E::Claim(raw),
            ) => {
                let k = keys.ok_or(Rejection::bad("Missing pinned verification keys"))?;
                let blob = decode_verified_json_payload(raw, claim_proof_digest)?;
                self.claim(leaf, &blob, k)?;
            }
            (StateLeaf::PersonaName { .. }, E::PersonaName(raw)) => self.name(leaf, raw)?,
            (
                StateLeaf::ModAccept {
                    persona_pk_hash, ..
                },
                E::ModAccept {
                    persona,
                    keys,
                    signatures,
                },
            ) => {
                self.accept_moderator(leaf, *persona_pk_hash, persona, keys, signatures)?;
            }
            (StateLeaf::GatewayConfig { .. }, E::Gateway(raw)) => self.apply_gateway(leaf, raw)?,
            (StateLeaf::PollSeal { epoch, poll_id, .. }, E::Poll { raw, history }) => {
                let k = keys.ok_or(Rejection::bad("Missing pinned verification keys"))?;
                self.seal_poll(
                    leaf,
                    *epoch,
                    Sha256Digest::from_bytes(*poll_id),
                    raw,
                    &history,
                    k,
                )?;
            }
            (
                StateLeaf::EpochActivate {
                    epoch, coord_sig, ..
                },
                E::Inline,
            ) => self.activate(leaf.header().log_seq, *epoch, coord_sig, time)?,
            _ => return Err(Rejection::bad("Incorrect leaf evidence").into()),
        }
        Ok(())
    }

    fn accept_moderator(
        &mut self,
        leaf: &StateLeaf,
        persona_hash: Sha256Digest,
        persona: Ed25519PubKeyBytes,
        keys: &[u8],
        signatures: &[u8],
    ) -> Result<(), Rejection> {
        let key = verify_mod_accept(&self.deployment_id, leaf, &persona, keys, signatures)?;
        if !self.live_primary(persona_hash) {
            return Err(Rejection::bad("Moderator lacks live primary claim"));
        }
        if self.accepted_mods.contains_key(&persona_hash) {
            return Err(Rejection::bad("Moderator persona already bound"));
        }
        if self
            .accepted_mods
            .values()
            .any(|k| k.ed25519 == key.ed25519)
        {
            return Err(Rejection::bad("Moderator signing key already bound"));
        }
        self.accepted_mods.insert(persona_hash, key);
        Ok(())
    }

    fn apply_gateway(&mut self, leaf: &StateLeaf, raw: &[u8]) -> Result<(), Rejection> {
        let StateLeaf::GatewayConfig {
            header,
            key_id,
            valid_from_seq,
            hpke_config_digest,
            coord_sig,
        } = leaf
        else {
            return Err(Rejection::bad("Expected gateway config"));
        };
        let config: GatewayConfigPayload = decode_verified_json_payload(raw, hpke_config_digest)?;
        if valid_from_seq < &header.log_seq {
            return Err(Rejection::bad("Retroactive gateway config"));
        }
        if config.key_id != *key_id {
            return Err(Rejection::bad("Gateway key ID mismatch"));
        }
        if config.valid_from_seq != *valid_from_seq {
            return Err(Rejection::bad("Gateway validity mismatch"));
        }
        let statement = crypto::gateway_config_sig_preimage(
            &self.deployment_id,
            header.log_seq,
            *key_id,
            *hpke_config_digest,
            *valid_from_seq,
        );
        verify_ed(&self.coord_checkpoint_pk, &statement, coord_sig)?;
        self.gateway_configs.insert(header.log_seq, config);
        Ok(())
    }

    fn governance(
        &mut self,
        leaf: &StateLeaf,
        record: &AuthorityGovRecord,
        auth: GovAuthorization<'_>,
        time: TimeCheck,
    ) -> Result<(), ApplyError> {
        use AuthorityGovPayload as P;
        use GovAuthorization as A;
        let value = record.signing_value(&self.deployment_id, leaf, self.auth_seq)?;
        if self.seen_gov_nonces.contains(&record.nonce) {
            return Err(Rejection::bad("Repeated governance nonce").into());
        }
        match (&record.payload, auth) {
            (
                P::RecoveryPropose {
                    proposed_admin_set,
                    proposed_at_secs,
                    ..
                },
                A::RecoveryRoot,
            ) => {
                self.pending_recovery = Some(self.verify_pending_proposal(
                    leaf,
                    record,
                    proposed_admin_set,
                    *proposed_at_secs,
                    time,
                )?);
            }
            (P::RecoveryCancel { .. }, A::Cancel(signer)) => {
                let pending = self
                    .pending_recovery
                    .as_ref()
                    .ok_or(Rejection::bad("No pending recovery"))?;
                record.verify_recovery_cancel(
                    &self.deployment_id,
                    leaf,
                    self.auth_seq,
                    pending.proposal_digest,
                    &self.admin_set,
                    signer,
                )?;
                self.pending_recovery = None;
            }
            (P::RecoveryExecute { checkpoints, .. }, A::Execute) => {
                self.execute_recovery(leaf, record, checkpoints.as_ref(), time)?;
            }
            (P::OpenEpoch { .. }, A::OpenEpoch(cert, note)) => {
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                self.open(leaf, &record.payload, note, time)?;
            }
            (
                P::SetCheckpointKey {
                    audited_prefix_size,
                    audited_prefix_root,
                    new_coord_checkpoint_pk,
                    ..
                },
                A::Migration {
                    cert,
                    origin,
                    origin_cert,
                },
            ) => {
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                verify_admin_quorum_cert(
                    origin_cert,
                    &self.admin_set,
                    &migration_origin_preimage(&value, origin),
                )?;
                self.rotate_checkpoint_key(
                    *audited_prefix_size,
                    *audited_prefix_root,
                    *new_coord_checkpoint_pk,
                    Some(origin),
                )?;
            }
            (payload, A::Quorum(cert)) => {
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                self.quorum_change(payload)?;
            }
            _ => return Err(Rejection::bad("Incorrect governance authorization").into()),
        }
        Ok(())
    }

    fn rotate_checkpoint_key(
        &mut self,
        size: u64,
        root: Sha256Digest,
        key: Ed25519PubKeyBytes,
        origin: Option<&str>,
    ) -> Result<(), ApplyError> {
        if let Some(origin) = origin {
            check_origin(origin)?;
        }
        if key == self.coord_checkpoint_pk && origin.is_none_or(|o| o == self.origin) {
            return Err(Rejection::bad("Unchanged checkpoint identity").into());
        }
        // signing_value has already bound size to this leaf's exact position.
        self.check_prefix(size, root)?;
        self.migrations.insert(
            LogSeq::new(size),
            (self.origin.clone(), self.coord_checkpoint_pk),
        );
        self.coord_checkpoint_pk = key;
        if let Some(origin) = origin {
            origin.clone_into(&mut self.origin);
        }
        Ok(())
    }

    fn verify_pending_proposal(
        &self,
        leaf: &StateLeaf,
        record: &AuthorityGovRecord,
        proposed_admin_set: &AdminSetConfig,
        proposed_at_secs: u64,
        time: TimeCheck,
    ) -> Result<StoredPendingRecovery, Rejection> {
        if self.pending_recovery.is_some() {
            return Err(Rejection::bad("Recovery already pending"));
        }
        if proposed_admin_set.threshold_m() == self.admin_set.threshold_m()
            && signing_members(proposed_admin_set) == signing_members(&self.admin_set)
        {
            return Err(Rejection::bad("Recovery proposal matches active admin set"));
        }
        proposed_admin_set.verify_bft_threshold()?;
        let root = self
            .recovery_root_pk
            .as_ref()
            .ok_or(Rejection::bad("No recovery root"))?;
        record.verify_recovery_proposal(
            &self.deployment_id,
            leaf,
            self.auth_seq,
            root,
            time.now(),
        )?;
        Ok(StoredPendingRecovery {
            proposal_digest: canonical_json_digest(record)?,
            propose_seq: leaf.header().log_seq,
            proposed_at_secs,
            admins: proposed_admin_set.clone(),
            lock_secs: self.policy.recovery_lock_secs.max(1_209_600),
        })
    }

    fn execute_recovery(
        &mut self,
        leaf: &StateLeaf,
        record: &AuthorityGovRecord,
        notes: Option<&RecoveryCheckpoints>,
        time: TimeCheck,
    ) -> Result<(), Rejection> {
        let p = self
            .pending_recovery
            .as_ref()
            .ok_or(Rejection::bad("No pending recovery"))?;
        let (start, end);
        let clock = if self.witnesses.threshold_k() == 0 {
            RecoveryClock::Coordinator
        } else {
            let notes = notes.ok_or(Rejection::bad("Missing witnessed recovery checkpoints"))?;
            let covering = tlog::parse_signed_note(&notes.covering_proposal)?;
            let size = CheckpointBody::parse_body(&covering.body)?.tree_size;
            // Both notes must be signed under the active configuration. After
            // rotation, use a covering checkpoint from the new configuration.
            if self.last_witness_change.is_some_and(|seq| size <= seq)
                || self
                    .migrations
                    .last_key_value()
                    .is_some_and(|(seq, _)| size <= seq.get())
            {
                return Err(Rejection::bad(
                    "Recovery checkpoint precedes active trust configuration",
                ));
            }
            start = CheckpointBody {
                origin: self.origin.clone(),
                tree_size: size,
                root_hash: self.prefix_root(size)?,
            };
            let size = leaf.header().log_seq.get();
            end = CheckpointBody {
                origin: self.origin.clone(),
                tree_size: size,
                root_hash: self.prefix_root(size)?,
            };
            RecoveryClock::Witnessed {
                coordinator: &self.coord_checkpoint_pk,
                witnesses: &self.witnesses,
                covering_proposal: &start,
                before_execution: &end,
            }
        };
        record.verify_recovery_execute(
            &self.deployment_id,
            leaf,
            self.auth_seq,
            &PendingRecovery {
                proposal_digest: p.proposal_digest,
                propose_seq: p.propose_seq,
                proposed_at_secs: p.proposed_at_secs,
                lock_secs: p.lock_secs,
                clock,
            },
            time.now(),
        )?;
        validate_admin_notes_rotation(&self.admin_set, &p.admins)?;
        self.admin_set.clone_from(&p.admins);
        self.pending_recovery = None;
        Ok(())
    }

    fn quorum_change(&mut self, p: &AuthorityGovPayload) -> Result<(), ApplyError> {
        use AuthorityGovPayload as P;
        match p {
            P::SetAdminSet {
                new_admin_set,
                open_epoch_key_wraps,
            } => {
                validate_admin_notes_rotation(&self.admin_set, new_admin_set)?;
                self.verify_open_epoch_key_wraps(new_admin_set, open_epoch_key_wraps)?;
                self.apply_admin_key_wrap_rotations(new_admin_set, open_epoch_key_wraps);
                self.admin_set.clone_from(new_admin_set);
            }
            P::SetModeratorRoster { moderators } => {
                let mut roster = BTreeMap::new();
                for pk in moderators {
                    let (&hash, key) = self
                        .accepted_mods
                        .iter()
                        .find(|(_, k)| k.ed25519 == *pk)
                        .ok_or(Rejection::bad("Missing moderator acceptance"))?;
                    if self.ban_personas.values().any(|p| pk_hash(p) == hash) {
                        return Err(Rejection::bad("Banned moderator").into());
                    }
                    roster.insert(
                        *pk,
                        BoundModerator {
                            bound_persona_pk_hash: hash,
                            key: key.clone(),
                        },
                    );
                }
                self.active_mods = roster;
            }
            P::SetPolicy(policy) => self.policy.clone_from(policy),
            P::SetTransport {
                mode,
                ohttp_relay_url,
                ohttp_gateway_key_digest,
            } => {
                self.transport_mode = *mode;
                self.relay_url.clone_from(ohttp_relay_url);
                self.gateway_digest = *ohttp_gateway_key_digest;
            }
            P::SetCheckpointKey {
                audited_prefix_size,
                audited_prefix_root,
                new_coord_checkpoint_pk,
                ..
            } => {
                self.rotate_checkpoint_key(
                    *audited_prefix_size,
                    *audited_prefix_root,
                    *new_coord_checkpoint_pk,
                    None,
                )?;
            }
            P::SetWitnesses {
                new_witnesses,
                freeze_tree_size,
                prev_checkpoint_root,
            } => {
                self.check_prefix(*freeze_tree_size, *prev_checkpoint_root)?;
                self.witnesses.clone_from(new_witnesses);
                self.last_witness_change = Some(*freeze_tree_size);
            }
            P::SetRecoveryRoot { recovery_root_pk } => {
                self.recovery_root_pk.clone_from(recovery_root_pk);
                self.pending_recovery = None;
            }
            P::RevokeBan { target_ban_id, .. } => {
                let entry = usize::try_from(*target_ban_id)
                    .ok()
                    .and_then(|n| self.global_bans.get_mut(n))
                    .ok_or(Rejection::bad("Unknown ban index"))?;
                if entry.tag_nonce.is_zero() {
                    return Err(Rejection::bad("Ban already revoked").into());
                }
                *entry = BanEntry::tombstone();
                self.ban_personas.remove(target_ban_id);
            }
            P::RevokeMember {
                target_directory_id_hash,
                effective_epoch,
                ..
            } => self.schedule_member(
                *target_directory_id_hash,
                *effective_epoch,
                MemberStatus::Revoked,
            )?,
            P::UnrevokeMember {
                target_directory_id_hash,
                effective_epoch,
                ..
            } => self.schedule_member(
                *target_directory_id_hash,
                *effective_epoch,
                MemberStatus::Admitted,
            )?,
            _ => return Err(Rejection::bad("Governance action requires specific evidence").into()),
        }
        Ok(())
    }

    fn verify_open_epoch_key_wraps(
        &self,
        next: &AdminSetConfig,
        wraps: &[OpenEpochKeyWrap],
    ) -> Result<(), Rejection> {
        let current = signing_members(&self.admin_set);
        let added: Vec<_> = next
            .members()
            .iter()
            .enumerate()
            .filter_map(|(index, member)| {
                let old = current.get(&member.signing.ed25519).copied();
                if old == Some(member) {
                    None
                } else {
                    Some(u16::try_from(index).expect("admin indices fit u16"))
                }
            })
            .collect();
        let mut remaining = BTreeSet::new();
        for entry in wraps {
            if !remaining.insert((entry.epoch, entry.wrap.member_index)) {
                return Err(Rejection::bad("Duplicate open epoch key wrap"));
            }
        }
        for (&epoch, state) in &self.epochs {
            if state.lifecycle == EpochLifecycle::Superseded {
                continue;
            }
            if self.live_epoch.is_some_and(|live| epoch < live) {
                continue;
            }
            for &index in &added {
                if !remaining.remove(&(epoch, index)) {
                    return Err(Rejection::bad("Missing open epoch key wrap"));
                }
            }
        }
        if !remaining.is_empty() {
            return Err(Rejection::bad("Unexpected open epoch key wrap"));
        }
        Ok(())
    }

    fn apply_admin_key_wrap_rotations(
        &mut self,
        next: &AdminSetConfig,
        wraps: &[OpenEpochKeyWrap],
    ) {
        for entry in wraps {
            if let Some(state) = self.epochs.get_mut(&entry.epoch) {
                state.admin_key_wraps.push(StoredAdminKeyWrap {
                    wrap: entry.wrap.clone(),
                    public_key: next.members()[usize::from(entry.wrap.member_index)]
                        .admin_kem_pub
                        .clone(),
                });
            }
        }
    }

    fn schedule_member(
        &mut self,
        id: Bn254Scalar,
        e: Epoch,
        status: MemberStatus,
    ) -> Result<(), Rejection> {
        // An opened epoch's admission cutoff is immutable, including in its lead window.
        let after_cutoff = self
            .epochs
            .last_key_value()
            .map_or_else(|| self.first_epoch.get(), |(last, _)| last.get() + 1);
        let earliest = self
            .live_epoch
            .map_or(after_cutoff, |live| after_cutoff.max(live.get() + 2));
        if e.get() < earliest {
            return Err(Rejection::bad(
                "Membership change precedes admission cutoff",
            ));
        }
        self.revoked_members
            .entry(id)
            .or_default()
            .insert(e, status);
        Ok(())
    }

    fn revoked(&self, id: Bn254Scalar, e: Epoch) -> bool {
        self.revoked_members
            .get(&id)
            .and_then(|schedule| schedule.range(..=e).next_back())
            .is_some_and(|(_, status)| *status == MemberStatus::Revoked)
    }

    fn check_prefix(&self, size: u64, observed: Sha256Digest) -> Result<(), ApplyError> {
        let expected = self.prefix_root(size)?;
        if expected != observed {
            return Err(AuditAlarm::AuditCheckpointMismatch { expected, observed }.into());
        }
        Ok(())
    }

    fn verify_epoch_audit(
        &self,
        seq: LogSeq,
        size: u64,
        root: Sha256Digest,
        signed_note: Sha256Digest,
        note: &EpochAuditNote,
    ) -> Result<(), ApplyError> {
        if let Some(prev) = self.audit_size
            && size <= prev
        {
            return Err(AuditAlarm::NonMonotonicAuditCheckpoint {
                prev_size: prev,
                next_size: size,
            }
            .into());
        }
        if size > seq.get() {
            return Err(Rejection::bad("Audit prefix exceeds log").into());
        }
        self.check_prefix(size, root)?;
        let digest = note.digest()?;
        if digest != signed_note {
            return Err(Rejection::bad("Epoch audit note digest mismatch").into());
        }
        if self.heads_at(size) != Some(note.type_heads) {
            return Err(AuditAlarm::TypeHeadsStepMismatch {
                log_seq: LogSeq::new(size),
            }
            .into());
        }
        Ok(())
    }

    fn open(
        &mut self,
        leaf: &StateLeaf,
        p: &AuthorityGovPayload,
        note: &EpochAuditNote,
        time: TimeCheck,
    ) -> Result<(), ApplyError> {
        let AuthorityGovPayload::OpenEpoch {
            epoch,
            opens_at_secs,
            epoch_key_commit,
            prev_key_wrap,
            admin_key_wraps,
            audit_checkpoint_size,
            audit_checkpoint_root,
            audit_note_digest,
            ban_entries,
            read_token_hash,
            ..
        } = p
        else {
            return Err(Rejection::bad("Expected OpenEpoch").into());
        };
        let highest = self.epochs.last_key_value();
        if epoch.get() != highest.map_or_else(|| self.first_epoch.get(), |(e, _)| e.get() + 1) {
            return Err(Rejection::bad("Nonsequential OpenEpoch").into());
        }
        self.verify_epoch_audit(
            leaf.header().log_seq,
            *audit_checkpoint_size,
            *audit_checkpoint_root,
            *audit_note_digest,
            note,
        )?;
        let superseded = highest.filter(|(_, s)| s.lifecycle == EpochLifecycle::Opened);
        if let Some((_, prior)) = superseded
            && opens_at_secs > &prior.opens_at_secs
        {
            return Err(Rejection::bad("Superseding epoch opens too late").into());
        }
        if let TimeCheck::Enforce(now) = time {
            verify_epoch_lead(&self.policy, note.mode, *opens_at_secs, now)?;
        }
        if prev_key_wrap.is_some() != highest.is_some() {
            return Err(Rejection::bad("Invalid previous epoch key wrap presence").into());
        }
        // signing_value has already checked wrap order and the admission cutoff.
        if admin_key_wraps.len() != self.admin_set.members().len() {
            return Err(Rejection::bad("Missing or extra admin key wraps").into());
        }
        if note.next_open_deadline_secs < *opens_at_secs {
            return Err(Rejection::bad("Deadline precedes opening").into());
        }
        if *ban_entries != self.global_bans {
            return Err(Rejection::bad("Frozen bans do not match log").into());
        }
        let mut admissions = MembershipTree::default();
        for &id in &self.directory {
            if !self.revoked(id, *epoch) {
                admissions.append(id)?;
            }
        }
        let base = admissions.root();
        if base != note.r_base_root {
            return Err(Rejection::bad("Admission base root mismatch").into());
        }
        if let Some((&prior, _)) = superseded {
            self.epochs.get_mut(&prior).expect("opened epoch").lifecycle =
                EpochLifecycle::Superseded;
        }
        let stored_wraps = admin_key_wraps
            .iter()
            .map(|wrap| StoredAdminKeyWrap {
                wrap: wrap.clone(),
                public_key: self.admin_set.members()[usize::from(wrap.member_index)]
                    .admin_kem_pub
                    .clone(),
            })
            .collect();
        self.epochs.insert(
            *epoch,
            EpochState {
                open_seq: leaf.header().log_seq,
                lifecycle: EpochLifecycle::Opened,
                opens_at_secs: *opens_at_secs,
                epoch_key_commit: *epoch_key_commit,
                prev_key_wrap: *prev_key_wrap,
                next_open_deadline_secs: note.next_open_deadline_secs,
                r_base_root: base,
                read_token_hash: *read_token_hash,
                admin_key_wraps: stored_wraps,
                frozen_bans: ban_entries.clone(),
                r_roots: BTreeSet::from([base]),
                admissions,
                enrollments: MembershipTree::default(),
                seal_roots: vec![],
            },
        );
        self.audit_size = Some(*audit_checkpoint_size);
        Ok(())
    }

    fn activate(
        &mut self,
        seq: LogSeq,
        e: Epoch,
        sig: &Ed25519SigBytes,
        time: TimeCheck,
    ) -> Result<(), Rejection> {
        let epoch = self
            .epochs
            .get(&e)
            .ok_or(Rejection::bad("Epoch never opened"))?;
        if epoch.lifecycle != EpochLifecycle::Opened {
            return Err(Rejection::bad("Epoch unavailable for activation"));
        }
        if time.now().is_some_and(|now| now < epoch.opens_at_secs) {
            return Err(Rejection::bad("Premature activation"));
        }
        if self.live_epoch.is_some_and(|live| e <= live) {
            return Err(Rejection::bad("Regressive activation"));
        }
        if self
            .epochs
            .range(..e)
            .rev()
            .take_while(|(n, _)| Some(**n) > self.live_epoch)
            .any(|(_, s)| s.lifecycle != EpochLifecycle::Superseded)
        {
            return Err(Rejection::bad("Skipped unactivated epoch"));
        }
        verify_ed(
            &self.coord_checkpoint_pk,
            &crypto::epoch_activate_sig_preimage(&self.deployment_id, seq, e),
            sig,
        )?;
        self.epochs.get_mut(&e).expect("opened epoch").lifecycle = EpochLifecycle::Activated;
        self.closed_epoch_seal_tail = self.live_epoch.replace(e);
        self.live_epoch_history.push(e);
        Ok(())
    }
    pub(super) fn available_epoch(&self, e: Epoch) -> Result<&EpochState, Rejection> {
        let state = self.epochs.get(&e).ok_or(Rejection::bad("Unknown epoch"))?;
        if state.lifecycle == EpochLifecycle::Superseded
            || self.live_epoch.is_some_and(|live| e < live)
        {
            return Err(Rejection::bad("Inactive epoch"));
        }
        Ok(state)
    }

    fn admit(
        &mut self,
        leaf: &StateLeaf,
        id: Bn254Scalar,
        cert: &AdmissionCertPayload,
    ) -> Result<(), Rejection> {
        let current = self
            .live_epoch
            .or_else(|| self.epochs.last_key_value().map(|(e, _)| *e))
            .unwrap_or(self.first_epoch);
        cert.verify_leaf(&self.deployment_id, leaf, &self.admin_set, current)?;
        if self.revoked(id, current) {
            return Err(Rejection::bad("Admission revoked"));
        }
        if id.is_zero() || self.directory.contains(&id) {
            return Err(Rejection::bad("Invalid or repeated directory ID"));
        }
        if let Some(bearer_pk) = cert.bearer_pk
            && self.used_bearer_pks.contains(&bearer_pk)
        {
            return Err(Rejection::bad("Bearer invite already redeemed"));
        }
        let mut updates = vec![];
        for (&e, state) in self.epochs.range(current..) {
            if state.lifecycle == EpochLifecycle::Superseded || self.revoked(id, e) {
                continue;
            }
            let mut tree = state.admissions.clone();
            tree.append(id)?;
            updates.push((e, tree.root(), tree));
        }
        for (e, root, tree) in updates {
            let state = self.epochs.get_mut(&e).expect("known epoch");
            state.r_roots.insert(root);
            state.admissions = tree;
        }
        if let Some(bearer_pk) = cert.bearer_pk {
            Arc::make_mut(&mut self.used_bearer_pks).insert(bearer_pk);
        }
        self.directory.push(id);
        Ok(())
    }

    /// # Errors
    /// Rejects inactive epochs, key substitution, unknown admission roots, replayed
    /// links, and proofs that do not bind the opened epoch's frozen ban list.
    pub fn validate_pending_join(
        &self,
        epoch: Epoch,
        record: &JoinProofRecord,
        keys: &V2VerifyingKeys<'_>,
    ) -> Result<(), Rejection> {
        let state = self.available_epoch(epoch)?;
        self.check_proof_keys(keys)?;
        self.check_join_record(epoch, state, record, keys)
    }

    fn check_join_record(
        &self,
        epoch: Epoch,
        state: &EpochState,
        record: &JoinProofRecord,
        keys: &V2VerifyingKeys<'_>,
    ) -> Result<(), Rejection> {
        if !state.r_roots.contains(&record.r_root) {
            return Err(Rejection::bad("Unknown admission prefix"));
        }
        if self.has_seen_link_tag(record.link_tag_l) {
            return Err(
                Rejection::bad("Repeated enrollment link tag").with_code("join_link_tag_replayed")
            );
        }
        record.verify_proofs(
            self.proof_system,
            epoch,
            &self.deployment_id,
            &state.frozen_bans,
            keys.join_gate,
            keys.ban_chunk_gate,
        )
    }

    /// # Errors
    /// Rejects unavailable epochs, empty batches, zero or duplicate leaves, and a full tree.
    pub fn compute_next_enrollment_root(
        &self,
        epoch: Epoch,
        new_commitments: &[Bn254Scalar],
    ) -> Result<Bn254Scalar, Rejection> {
        let state = self.available_epoch(epoch)?;
        if new_commitments.is_empty() {
            return Err(Rejection::bad("Empty enrollment batch"));
        }
        if new_commitments.len() > MAX_ENROLLMENT_SEAL_RECORDS {
            return Err(Rejection::bad("Enrollment batch exceeds limit"));
        }
        let mut tree = state.enrollments.clone();
        for &commitment in new_commitments {
            tree.append(commitment)?;
        }
        Ok(tree.root())
    }

    fn apply_enrollment_seal(
        &mut self,
        leaf: &StateLeaf,
        raw: &[u8],
        keys: Option<&V2VerifyingKeys<'_>>,
    ) -> Result<(), Rejection> {
        let StateLeaf::EnrollmentSeal {
            epoch,
            batch_count,
            merkle_root_e,
            batch_digest,
            ..
        } = leaf
        else {
            return Err(Rejection::bad("Expected enrollment seal"));
        };
        let k = keys.ok_or(Rejection::bad("Missing pinned verification keys"))?;
        if *batch_count == 0
            || usize::try_from(*batch_count)
                .ok()
                .is_none_or(|n| n > MAX_ENROLLMENT_SEAL_RECORDS)
        {
            return Err(Rejection::bad("Enrollment seal batch exceeds limit"));
        }
        if raw.len() > MAX_ENROLLMENT_SEAL_BLOB_BYTES {
            return Err(Rejection::bad("Enrollment seal blob exceeds byte limit"));
        }
        let blob = decode_verified_json_payload(raw, batch_digest)?;
        self.seal(leaf, *epoch, *merkle_root_e, &blob, k)
    }

    fn seal(
        &mut self,
        leaf: &StateLeaf,
        e: Epoch,
        root: Bn254Scalar,
        blob: &EnrollmentSealBlob,
        keys: &V2VerifyingKeys<'_>,
    ) -> Result<(), Rejection> {
        let epoch = self.available_epoch(e)?;
        blob.verify_leaf(&self.deployment_id, leaf, &self.coord_checkpoint_pk)?;
        let mut tree = epoch.enrollments.clone();
        let mut links = BTreeSet::new();
        for r in blob.records() {
            if !links.insert(r.link_tag_l) {
                return Err(Rejection::bad("Repeated enrollment link tag"));
            }
            self.check_join_record(e, epoch, r, keys)?;
            tree.append(r.commitment_c)?;
        }
        if tree.root() != root {
            return Err(Rejection::bad("Rebuilt enrollment root mismatch"));
        }
        let state = self.epochs.get_mut(&e).expect("known epoch");
        state.enrollments = tree;
        state.seal_roots.push(root);
        self.seen_link_tags.extend(links);
        Ok(())
    }

    fn claim(
        &mut self,
        leaf: &StateLeaf,
        blob: &PersonaClaimProofBlob,
        keys: &V2VerifyingKeys<'_>,
    ) -> Result<(), Rejection> {
        let StateLeaf::PersonaClaim {
            header,
            epoch,
            slot,
            persona_pk,
            tag_nonce,
            persona_tag,
            kem_pub_field,
            nullifier,
            link_tag_l,
            merkle_root_e,
            ..
        } = leaf
        else {
            return Err(Rejection::bad("Expected claim"));
        };
        let state = self.available_epoch(*epoch)?;
        if !state.recent_root(*merkle_root_e) {
            return Err(Rejection::bad("Claim outside seal window"));
        }
        if self.seen_link_tags.contains(link_tag_l) {
            return Err(
                Rejection::bad("Repeated claim link tag").with_code("claim_link_tag_replayed")
            );
        }
        if self.nullifiers.contains(&(*epoch, *nullifier)) {
            return Err(
                Rejection::bad("Repeated claim nullifier").with_code("claim_nullifier_spent")
            );
        }
        blob.verify_claim(
            self.proof_system,
            &self.deployment_id,
            leaf,
            &state.frozen_bans,
            keys.claim_gate,
            keys.ban_chunk_gate,
        )?;
        self.claims.insert(
            header.log_seq,
            StoredClaim {
                epoch: *epoch,
                slot: *slot,
                persona_pk: *persona_pk,
                kem_pub_field: *kem_pub_field,
                wrap_owner_pk_e: blob.wrap_owner_pk_e,
                kem_pub_e: blob.kem_pub_e.clone(),
                leaf: leaf.clone(),
                ban_entry: BanEntry {
                    tag_nonce: *tag_nonce,
                    banned_tag: *persona_tag,
                },
            },
        );
        self.seen_link_tags.insert(*link_tag_l);
        self.nullifiers.insert((*epoch, *nullifier));
        if *slot == PersonaSlot::Primary {
            self.slot0_claims_by_epoch
                .entry(*epoch)
                .or_default()
                .push(header.log_seq);
        }
        Ok(())
    }
    pub(super) fn suspended(&self, claim: &StoredClaim) -> bool {
        self.global_bans.contains(&claim.ban_entry)
            || self.ban_personas.values().any(|pk| *pk == claim.persona_pk)
    }

    fn live_primary(&self, hash: Sha256Digest) -> bool {
        self.claims.values().any(|c| {
            Some(c.epoch) == self.live_epoch
                && c.slot == PersonaSlot::Primary
                && pk_hash(&c.persona_pk) == hash
                && !self.suspended(c)
        })
    }

    fn name(&mut self, leaf: &StateLeaf, raw_ciphertext: &[u8]) -> Result<(), Rejection> {
        let StateLeaf::PersonaName {
            header,
            claim_seq,
            claim_epoch,
            persona_pk,
            ciphertext_digest,
            persona_sig,
        } = leaf
        else {
            return Err(Rejection::bad("Expected persona name"));
        };
        if !(MIN_PERSONA_NAME_CIPHERTEXT_BYTES..=MAX_PERSONA_NAME_CIPHERTEXT_BYTES)
            .contains(&raw_ciphertext.len())
        {
            return Err(Rejection::bad("Invalid PersonaName ciphertext length"));
        }
        verify_payload_digest(raw_ciphertext, ciphertext_digest)?;
        if Some(*claim_epoch) != self.live_epoch {
            return Err(Rejection::bad("Persona name outside live epoch"));
        }
        let claim = self
            .claims
            .get(claim_seq)
            .ok_or(Rejection::bad("Unknown naming claim"))?;
        if claim.slot != PersonaSlot::Primary
            || claim.epoch != *claim_epoch
            || claim.persona_pk != *persona_pk
        {
            return Err(Rejection::bad("Persona name claim mismatch"));
        }
        if self.named_persona_pks.contains(persona_pk) {
            return Err(Rejection::bad("Persona already named"));
        }
        verify_ed(
            persona_pk,
            &crypto::persona_name_sig_preimage(
                &self.deployment_id,
                pk_hash(persona_pk),
                *claim_seq,
                *claim_epoch,
                *ciphertext_digest,
            ),
            persona_sig,
        )?;
        self.named_persona_pks.insert(*persona_pk);
        self.names.insert(
            header.log_seq,
            StoredPersonaName {
                claim_epoch: *claim_epoch,
                persona_pk: *persona_pk,
                claim_seq: *claim_seq,
                ciphertext_digest: *ciphertext_digest,
            },
        );
        Ok(())
    }

    fn moderation_signer(
        &self,
        leaf: &StateLeaf,
        p: &ModerationPayload,
        auth: ModerationAuthorization<'_>,
    ) -> Result<Ed25519PubKeyBytes, Rejection> {
        use ModerationAuthorization as A;
        let live = self.live_epoch.ok_or(Rejection::bad("No live epoch"))?;
        let role = match auth {
            A::Moderator(..) => ModerationActorRole::BoundModerator,
            A::Admin(_) | A::Quorum { .. } => ModerationActorRole::Admin,
        };
        let value = p.signing_value(&self.deployment_id, leaf, live, role)?;
        Ok(match auth {
            A::Moderator(pk, sig) => {
                let bound = self
                    .active_mods
                    .get(&pk)
                    .ok_or(Rejection::bad("Inactive moderator"))?;
                if !self.live_primary(bound.bound_persona_pk_hash) {
                    return Err(Rejection::bad("Missing live moderator claim"));
                }
                if self.is_muted_persona_hash(&bound.bound_persona_pk_hash) {
                    return Err(Rejection::bad("Moderator persona muted"));
                }
                sig.verify(&bound.key, &value)?;
                pk
            }
            A::Admin(indexed) => {
                let key = self
                    .admin_set
                    .members()
                    .get(usize::from(indexed.signer_index))
                    .ok_or(Rejection::bad("Unknown Admin"))?;
                indexed.signature.verify(&key.signing, &value)?;
                key.signing.ed25519
            }
            A::Quorum { actor_index, cert } => {
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                if !cert
                    .signatures
                    .iter()
                    .any(|s| s.signer_index == actor_index)
                {
                    return Err(Rejection::bad("Ban actor outside signing quorum"));
                }
                self.admin_set
                    .members()
                    .get(usize::from(actor_index))
                    .ok_or(Rejection::bad("Unknown Admin"))?
                    .signing
                    .ed25519
            }
        })
    }

    const fn require_quorum_for_bound_mod(
        &self,
        auth: ModerationAuthorization<'_>,
        message: &'static str,
    ) -> Result<(), Rejection> {
        use ModerationAuthorization as A;
        let authorized = match auth {
            A::Quorum { .. } => true,
            A::Admin(_) => self.admin_set.threshold_m() == 1,
            A::Moderator(..) => false,
        };
        if !authorized {
            return Err(Rejection::bad(message));
        }
        Ok(())
    }

    fn moderate(
        &mut self,
        leaf: &StateLeaf,
        e: Epoch,
        nonce: [u8; 16],
        p: &ModerationPayload,
        auth: ModerationAuthorization<'_>,
    ) -> Result<(), Rejection> {
        use ModerationAuthorization as A;
        use ModerationPayload as P;
        if self.seen_mod_nonces.contains(&nonce) {
            return Err(Rejection::bad("Repeated moderation nonce"));
        }
        let actor = self.moderation_signer(leaf, p, auth)?;
        let mut usage = self
            .mod_rate_counts
            .get(&(actor, e))
            .copied()
            .unwrap_or_default();
        if matches!(auth, A::Moderator(..)) {
            match p {
                P::BanHandleTag { .. } => charge(&mut usage.bans, self.policy.mod_ban_cap)?,
                P::UnhideObject { .. } | P::HideObject { .. } => {
                    charge(&mut usage.hides, self.policy.mod_hide_cap)?;
                }
                P::UnmutePersona { .. } | P::MutePersona { .. } => {
                    charge(&mut usage.mutes, self.policy.mod_mute_cap)?;
                }
                P::SetHandleBadge { .. } => charge(&mut usage.badges, self.policy.mod_badge_cap)?,
            }
        }
        match p {
            P::BanHandleTag {
                target_claim_log_seq,
                target_persona_pk_hash,
                ..
            } => {
                // Only claims that passed the full historical proof and persona signature enter this map.
                let target = self
                    .claims
                    .get(target_claim_log_seq)
                    .ok_or(Rejection::bad("Unknown ban target"))?;
                let index = self.global_bans.len() as u64;
                p.verify_ban_target(&self.deployment_id, &target.leaf, &actor, index)?;
                if self.suspended(target) {
                    return Err(Rejection::bad("Target already banned"));
                }
                let bound = self
                    .active_mods
                    .values()
                    .find(|m| m.bound_persona_pk_hash == *target_persona_pk_hash);
                // Only Admin-appointed active moderators require quorum to ban; self-registered
                // ModAccept entries MUST NOT grant ban immunity against community moderators.
                if bound.is_some() {
                    self.require_quorum_for_bound_mod(auth, "Bound moderator ban requires quorum")?;
                }
                if let Some(pk) = bound.map(|m| m.key.ed25519) {
                    self.active_mods.remove(&pk);
                }
                self.global_bans.push(target.ban_entry);
                self.ban_personas.insert(index, target.persona_pk);
            }
            P::HideObject { .. } | P::UnhideObject { .. } => {}
            P::MutePersona {
                target_persona_pk,
                target_claim_log_seq,
                ..
            }
            | P::UnmutePersona {
                target_persona_pk,
                target_claim_log_seq,
                ..
            } => {
                let claim = self
                    .claims
                    .get(target_claim_log_seq)
                    .ok_or(Rejection::bad("Unknown mute target"))?;
                if claim.persona_pk != *target_persona_pk {
                    return Err(Rejection::bad("Mute target mismatch"));
                }
                let target_hash = pk_hash(target_persona_pk);
                let target_is_active_mod = self
                    .active_mods
                    .values()
                    .any(|m| m.bound_persona_pk_hash == target_hash);
                if target_is_active_mod {
                    self.require_quorum_for_bound_mod(
                        auth,
                        "Bound moderator mute requires quorum",
                    )?;
                }
            }
            P::SetHandleBadge {
                target_claim_log_seq,
                ..
            } => {
                if !self.claims.contains_key(target_claim_log_seq) {
                    return Err(Rejection::bad("Unknown badge target"));
                }
            }
        }
        if matches!(auth, A::Moderator(..)) {
            self.mod_rate_counts.insert((actor, e), usage);
        }
        self.seen_mod_nonces.insert(nonce);
        self.moderation_log.insert(leaf.header().log_seq, p.clone());
        Ok(())
    }

    fn seal_poll(
        &mut self,
        leaf: &StateLeaf,
        e: Epoch,
        poll: Sha256Digest,
        raw: &[u8],
        history: &PollHistory<'_>,
        keys: &V2VerifyingKeys<'_>,
    ) -> Result<(), Rejection> {
        let StateLeaf::PollSeal { vote_count, .. } = leaf else {
            return Err(Rejection::bad("Expected poll seal"));
        };
        if usize::try_from(*vote_count)
            .ok()
            .is_none_or(|n| n > MAX_POLL_SEAL_VOTES)
        {
            return Err(Rejection::bad("Poll seal vote count exceeds limit"));
        }
        if raw.len() > max_poll_seal_blob_bytes(self.proof_system) {
            return Err(Rejection::bad("Poll seal blob exceeds byte limit"));
        }
        let live = self.live_epoch.ok_or(Rejection::bad("No live epoch"))?;
        if self.closed_epoch_seal_tail != Some(e) {
            return Err(Rejection::bad("Poll seal outside epoch close boundary"));
        }
        let epoch = self
            .epochs
            .get(&e)
            .filter(|s| s.lifecycle == EpochLifecycle::Activated)
            .ok_or(Rejection::bad("Poll epoch was never live"))?;
        if self.sealed_polls.contains_key(&poll) {
            return Err(Rejection::bad("Poll already sealed"));
        }
        let close = VerifiedPollClose::from_verified_votes(poll, e, live, history.votes, |vote| {
            if !epoch.seal_roots.contains(&vote.merkle_root_e_p) {
                return Err(Rejection::bad("Unknown vote root"));
            }
            let (message, scope) = poll_vote_statement(&self.deployment_id, vote);
            verify_member_proof(
                self.proof_system,
                keys.member_gate,
                vote.merkle_root_e_p,
                vote.nullifier,
                message,
                scope,
                &vote.member_proof,
            )
        })?;
        let seal = PollSealBlob::decode_verified(
            raw,
            &self.deployment_id,
            leaf,
            &self.coord_checkpoint_pk,
            &close,
        )?;
        self.sealed_polls.insert(poll, seal);
        Ok(())
    }

    /// Evaluates public checkpoint-authority governance certificates from a bootstrap chain
    /// on a cloned state, returning `None` on `RecoveryExecute` or an `auth_seq` gap.
    ///
    /// # Errors
    /// Rejects non-governance records, out-of-order sequences, repeated nonces, or invalid signatures.
    pub fn bootstrap_checkpoint_authority(
        &self,
        records: &[BootstrapAuthorityRecord<'_>],
    ) -> Result<Option<ClientTrustAnchor>, Rejection> {
        let mut s = self.clone();
        let mut previous: Option<u64> = None;
        for record in records {
            let StateLeaf::AuthorityGov {
                header,
                auth_seq,
                kind,
                payload_digest,
                ..
            } = record.leaf
            else {
                return Err(Rejection::bad("Expected governance leaf"));
            };
            let seq = header.log_seq.get();
            if seq < self.tree_size() {
                continue;
            }
            if previous.is_some_and(|prev| seq <= prev) {
                return Err(Rejection::bad("Unordered bootstrap certificates"));
            }
            previous = Some(seq);
            if *kind == AuthorityGovKind::RecoveryExecute {
                return Ok(None);
            }
            // RecoveryPropose and RecoveryCancel do not advance auth_seq.
            if matches!(
                kind,
                AuthorityGovKind::RecoveryPropose | AuthorityGovKind::RecoveryCancel
            ) {
                continue;
            }
            let gov_record: AuthorityGovRecord =
                decode_verified_json_payload(record.raw_payload, payload_digest)?;
            if gov_record.expected_auth_seq != s.auth_seq {
                return Ok(None);
            }
            s.apply_bootstrap_authority_step(record.leaf, &gov_record, record.aux)?;
            s.auth_seq = *auth_seq;
            s.seen_gov_nonces.insert(gov_record.nonce);
        }
        Ok(Some(ClientTrustAnchor {
            origin: s.origin,
            coord_pk: s.coord_checkpoint_pk,
            witnesses: s.witnesses,
        }))
    }

    fn apply_bootstrap_authority_step(
        &mut self,
        leaf: &StateLeaf,
        gov_record: &AuthorityGovRecord,
        aux: &Value,
    ) -> Result<(), Rejection> {
        use AuthorityGovPayload as P;
        let value = gov_record.signing_value(&self.deployment_id, leaf, self.auth_seq)?;
        if self.seen_gov_nonces.contains(&gov_record.nonce) {
            return Err(Rejection::bad("Repeated governance nonce"));
        }
        let seq = leaf.header().log_seq.get();
        decode_gov_auth(aux, |auth| match (&gov_record.payload, auth) {
            (P::SetAdminSet { new_admin_set, .. }, GovAuthorization::Quorum(cert)) => {
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                validate_admin_notes_rotation(&self.admin_set, new_admin_set)?;
                self.admin_set.clone_from(new_admin_set);
                Ok(())
            }
            (
                P::SetWitnesses {
                    new_witnesses,
                    freeze_tree_size,
                    ..
                },
                GovAuthorization::Quorum(cert),
            ) => {
                if *freeze_tree_size != seq {
                    return Err(Rejection::bad("Incorrect witness prefix size"));
                }
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                self.witnesses.clone_from(new_witnesses);
                self.last_witness_change = Some(seq);
                Ok(())
            }
            (
                P::SetCheckpointKey {
                    audited_prefix_size,
                    new_coord_checkpoint_pk,
                    ..
                },
                GovAuthorization::Quorum(cert),
            ) => {
                if *audited_prefix_size != seq {
                    return Err(Rejection::bad("Incorrect migration prefix size"));
                }
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                if *new_coord_checkpoint_pk == self.coord_checkpoint_pk {
                    return Err(Rejection::bad("Unchanged checkpoint identity"));
                }
                self.coord_checkpoint_pk = *new_coord_checkpoint_pk;
                Ok(())
            }
            (
                P::SetCheckpointKey {
                    audited_prefix_size,
                    new_coord_checkpoint_pk,
                    ..
                },
                GovAuthorization::Migration {
                    cert,
                    origin,
                    origin_cert,
                },
            ) => {
                if *audited_prefix_size != seq {
                    return Err(Rejection::bad("Incorrect migration prefix size"));
                }
                check_origin(origin)?;
                verify_admin_quorum_cert(cert, &self.admin_set, &value)?;
                verify_admin_quorum_cert(
                    origin_cert,
                    &self.admin_set,
                    &migration_origin_preimage(&value, origin),
                )?;
                if *new_coord_checkpoint_pk == self.coord_checkpoint_pk && origin == self.origin {
                    return Err(Rejection::bad("Unchanged checkpoint identity"));
                }
                self.coord_checkpoint_pk = *new_coord_checkpoint_pk;
                origin.clone_into(&mut self.origin);
                Ok(())
            }
            (P::OpenEpoch { .. }, GovAuthorization::OpenEpoch(cert, _)) => {
                verify_admin_quorum_cert(cert, &self.admin_set, &value)
            }
            (
                P::SetPolicy { .. }
                | P::SetModeratorRoster { .. }
                | P::RevokeBan { .. }
                | P::RevokeMember { .. }
                | P::UnrevokeMember { .. }
                | P::SetTransport { .. }
                | P::SetRecoveryRoot { .. },
                GovAuthorization::Quorum(cert),
            ) => verify_admin_quorum_cert(cert, &self.admin_set, &value),
            _ => Err(Rejection::bad("Incorrect governance authorization")),
        })
    }

    /// Verifies public trust-change certificates across a contiguous transition window on a cloned state.
    ///
    /// # Errors
    /// Rejects noncontiguous entries, malformed governance evidence, or invalid quorum/recovery proofs.
    pub fn verify_checkpoint_transitions(
        &self,
        entries: &[TransitionWindowEntry<'_>],
    ) -> Result<ClientTrustAnchor, ApplyError> {
        let mut s = self.clone();
        for entry in entries {
            let leaf = decode_state_leaf(entry.raw_leaf)?;
            if leaf.header() != &s.next_header() {
                return Err(Rejection::bad("Noncontiguous transition window").into());
            }
            match (entry.raw_payload, entry.aux) {
                (Some(raw_payload), Some(aux)) => {
                    let StateLeaf::AuthorityGov {
                        auth_seq,
                        payload_digest,
                        ..
                    } = &leaf
                    else {
                        return Err(Rejection::bad("Expected governance leaf").into());
                    };
                    let record: AuthorityGovRecord =
                        decode_verified_json_payload(raw_payload, payload_digest)?;
                    if let AuthorityGovPayload::SetAdminSet { new_admin_set, .. } = &record.payload
                    {
                        let value = record.signing_value(&s.deployment_id, &leaf, s.auth_seq)?;
                        if s.seen_gov_nonces.contains(&record.nonce) {
                            return Err(Rejection::bad("Repeated governance nonce").into());
                        }
                        decode_gov_auth(aux, |auth| match auth {
                            GovAuthorization::Quorum(cert) => {
                                verify_admin_quorum_cert(cert, &s.admin_set, &value)
                            }
                            _ => Err(Rejection::bad("Incorrect governance authorization")),
                        })?;
                        validate_admin_notes_rotation(&s.admin_set, new_admin_set)?;
                        s.admin_set.clone_from(new_admin_set);
                    } else {
                        decode_gov_auth(aux, |auth| {
                            s.governance(&leaf, &record, auth, TimeCheck::HistoricalReplay)
                        })?;
                    }
                    s.auth_seq = *auth_seq;
                    s.seen_gov_nonces.insert(record.nonce);
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(Rejection::bad("Incomplete governance evidence").into());
                }
                (None, None) => {
                    if let StateLeaf::AuthorityGov { auth_seq, .. } = &leaf {
                        s.auth_seq = *auth_seq;
                    }
                }
            }
            let next_heads = step_type_heads(&s.type_heads, &leaf)?;
            let leaf_hash = tlog::rfc6962_leaf_hash(entry.raw_leaf);
            Arc::make_mut(&mut s.heads_history).push(s.type_heads);
            s.type_heads = next_heads;
            s.tree.push(leaf_hash)?;
            Arc::make_mut(&mut s.leaf_hashes).push(leaf_hash);
        }
        Ok(ClientTrustAnchor {
            origin: s.origin,
            coord_pk: s.coord_checkpoint_pk,
            witnesses: s.witnesses,
        })
    }
}

// Ed25519 keys are unique within each validated roster. Comparing the values
// also compares the paired ML-DSA signing key and the per-member KEM key.
fn verify_epoch_lead(
    policy: &Policy,
    mode: EmergencyMode,
    opens_at_secs: u64,
    now: u64,
) -> Result<(), Rejection> {
    let lead_secs = opens_at_secs
        .checked_sub(now)
        .ok_or(Rejection::bad("Past epoch opening"))?;
    if mode == EmergencyMode::Normal && lead_secs < policy.open_epoch_lead_secs_min {
        return Err(Rejection::bad("Insufficient epoch lead"));
    }
    if lead_secs > policy.open_epoch_lead_secs_max {
        return Err(Rejection::bad("Excessive epoch lead"));
    }
    Ok(())
}

fn signing_members(set: &AdminSetConfig) -> BTreeMap<Ed25519PubKeyBytes, &AdminMember> {
    set.members()
        .iter()
        .map(|member| (member.signing.ed25519, member))
        .collect()
}

fn validate_admin_notes_rotation(
    current: &AdminSetConfig,
    next: &AdminSetConfig,
) -> Result<(), Rejection> {
    if next.admin_notes_key_hash == current.admin_notes_key_hash {
        if next.admin_notes_key_version() != current.admin_notes_key_version() {
            return Err(Rejection::bad(
                "Admin notes key version changed without rotation",
            ));
        }
        if signing_members(next) != signing_members(current) {
            return Err(Rejection::bad(
                "Admin membership change requires notes key rotation",
            ));
        }
    } else if current.admin_notes_key_version().checked_add(1)
        != Some(next.admin_notes_key_version())
    {
        return Err(Rejection::bad("Invalid admin notes key rotation version"));
    }
    Ok(())
}

#[must_use]
pub fn migration_origin_preimage(governance_value: &Value, origin: &str) -> Value {
    json!(["proxeny-checkpoint-origin-v2", governance_value, origin])
}

#[must_use]
pub fn poll_vote_statement(d: &DeploymentId, vote: &VoteRecord) -> (Bn254Scalar, Bn254Scalar) {
    let epoch = vote.epoch.get().to_string();
    let message = crypto::signal_scalar(&json!([
        "proxeny-vote-msg-v2",
        d.as_str(),
        epoch,
        vote.poll_id,
        tlog::encode_base64(&vote.encrypted_choice)
    ]));
    let scope = crypto::signal_scalar(&json!(["proxeny-poll-v2", d.as_str(), epoch, vote.poll_id]));
    (message, scope)
}

/// Verify a hash-only `member_gate` proof against the caller's bound message and scope.
///
/// # Errors
/// Rejects a proof that does not authenticate these public inputs under `proof_system`.
pub fn verify_member_proof(
    proof_system: ProofSystem,
    vkey: &PreparedVerifyingKey<Bn254>,
    merkle_root_e: Bn254Scalar,
    nullifier: Bn254Scalar,
    message: Bn254Scalar,
    scope: Bn254Scalar,
    proof: &ProofBytes,
) -> Result<(), Rejection> {
    let inputs = MemberGatePublicInputs {
        merkle_tree_root: merkle_root_e,
        nullifier,
        message,
        scope,
    };
    if !super::groth16::verify_member_gate(proof_system, vkey, proof, &inputs) {
        return Err(Rejection::bad("Invalid membership proof"));
    }
    Ok(())
}

const fn charge(count: &mut u32, cap: u32) -> Result<(), Rejection> {
    if *count >= cap {
        return Err(Rejection::bad("Moderation cap exceeded"));
    }
    *count += 1;
    Ok(())
}

pub(super) fn pk_hash(pk: &Ed25519PubKeyBytes) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(pk.as_bytes()).into())
}

fn verify_ed(
    pk: &Ed25519PubKeyBytes,
    value: &Value,
    sig: &Ed25519SigBytes,
) -> Result<(), Rejection> {
    if !crypto::verify_ed25519_strict_value(*pk.as_bytes(), value, *sig.as_bytes()) {
        return Err(Rejection::bad("Invalid Ed25519 signature"));
    }
    Ok(())
}

fn check_origin(origin: &str) -> Result<(), Rejection> {
    let body = CheckpointBody {
        origin: origin.to_owned(),
        tree_size: 0,
        root_hash: tlog::EMPTY_TREE_ROOT,
    };
    CheckpointBody::parse_body(&body.format_body()).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_claim_fixture() -> (V2ProtocolState, StoredClaim) {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../interop/v2/vectors.json")).unwrap();
        let bytes = hex::decode(fixture["leaves"][4]["wire"].as_str().unwrap()).unwrap();
        let leaf = decode_state_leaf(&bytes).unwrap();
        let StateLeaf::PersonaClaim {
            epoch,
            slot,
            persona_pk,
            kem_pub_field,
            tag_nonce,
            persona_tag,
            ..
        } = leaf
        else {
            panic!("expected persona claim fixture");
        };
        let claim = StoredClaim {
            epoch,
            slot,
            persona_pk,
            kem_pub_field,
            wrap_owner_pk_e: serde_json::from_value(fixture["keys"]["ownerPk"].clone()).unwrap(),
            kem_pub_e: serde_json::from_value(fixture["keys"]["kemPub"].clone()).unwrap(),
            leaf,
            ban_entry: BanEntry {
                tag_nonce,
                banned_tag: persona_tag,
            },
        };
        let state = V2ProtocolState::new(GenesisConfig {
            deployment_id: "test".parse().unwrap(),
            origin: "test".into(),
            coord_checkpoint_pk: persona_pk,
            admin_set: serde_json::from_value(fixture["proposedAdminSet"].clone()).unwrap(),
            policy: Policy {
                mod_ban_cap: 0,
                mod_hide_cap: 0,
                mod_mute_cap: 0,
                pow_bits_default: 18,
                mod_badge_cap: 0,
                recovery_lock_secs: 1,
                open_epoch_lead_secs_min: 1,
                open_epoch_lead_secs_max: 2,
            },
            witnesses: WitnessSetPayload::new(vec![], 0).unwrap(),
            transport_mode: TransportMode::Tor,
            recovery_root_pk: None,
            initial_epoch: Some(epoch),
            directory: vec![],
            bans: vec![],
            proof_system: ProofSystem::Bn254Groth16,
            verifying_key_digests: None,
        })
        .unwrap();
        (state, claim)
    }

    #[test]
    fn suspension_by_persona_does_not_require_a_retained_claim() {
        let (mut state, claim) = state_with_claim_fixture();
        let pk = claim.persona_pk;
        assert!(!state.is_suspended_persona(&pk));
        state.ban_personas.insert(0, pk);
        assert!(state.is_suspended_persona(&pk));
    }

    #[test]
    fn global_ban_suspends_the_matching_claim_and_disqualifies_its_live_primary() {
        let (mut state, claim) = state_with_claim_fixture();
        let (pk, epoch, entry) = (claim.persona_pk, claim.epoch, claim.ban_entry);
        let hash = pk_hash(&pk);
        state.claims.insert(claim.leaf.header().log_seq, claim);
        assert!(!state.live_primary(hash));
        state.live_epoch = Some(epoch);
        assert!(state.live_primary(hash));
        assert!(!state.is_suspended_persona(&pk));
        state.global_bans.push(entry);
        assert!(state.is_suspended_persona(&pk));
        assert!(!state.live_primary(hash));
        assert_eq!(
            state.current_r_root(epoch),
            Err(Rejection::bad("Unknown epoch"))
        );
    }

    #[test]
    fn server_mute_tracks_latest_mute_and_unmute_per_persona() {
        let (mut state, claim) = state_with_claim_fixture();
        let pk = claim.persona_pk;
        let other_pk = Ed25519PubKeyBytes::from_bytes(
            ed25519_dalek::SigningKey::from_bytes(&[0x99; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        let seq = claim.leaf.header().log_seq;
        let epoch = claim.epoch;
        assert!(!state.is_muted_persona(&pk));
        assert!(!state.is_muted_persona(&other_pk));

        state.moderation_log.insert(
            LogSeq::new(10),
            ModerationPayload::MutePersona {
                epoch,
                target_persona_pk: pk,
                target_claim_log_seq: seq,
                reason: "mute".to_owned().try_into().unwrap(),
            },
        );
        assert!(state.is_muted_persona(&pk));
        assert!(!state.is_muted_persona(&other_pk));

        state.moderation_log.insert(
            LogSeq::new(11),
            ModerationPayload::UnmutePersona {
                epoch,
                target_persona_pk: pk,
                target_claim_log_seq: seq,
                reason: "unmute".to_owned().try_into().unwrap(),
            },
        );
        assert!(!state.is_muted_persona(&pk));

        state.moderation_log.insert(
            LogSeq::new(12),
            ModerationPayload::MutePersona {
                epoch,
                target_persona_pk: pk,
                target_claim_log_seq: seq,
                reason: "remute".to_owned().try_into().unwrap(),
            },
        );
        assert!(state.is_muted_persona(&pk));
    }
}
