//! Stateless admission checks performed before parsing a proof or opening a transaction.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, num::NonZeroU64};

use super::{
    crypto::read_token_hash,
    payloads::{decimal, fixed_hex},
    types::{Bn254Scalar, Epoch, Sha256Digest},
};
use crate::{
    Rejection,
    crypto::{DeploymentId, canonical_v2 as canonical},
};

/// Lowest challenge difficulty accepted on the wire.
pub const MIN_POW_BITS: u8 = 18;
/// Highest challenge difficulty accepted on the wire.
pub const MAX_POW_BITS: u8 = 24;
/// Number of epoch numbers in the pre-gate token interval, including the active epoch.
pub const W_TOKEN_EPOCHS: u64 = 4;
/// Body limit applied to standard pre-gated routes.
pub const STANDARD_BODY_CAP_BYTES: usize = 32 * 1024;
/// Body limit applied to wraps routes.
pub const WRAPS_BODY_CAP_BYTES: usize = 1024 * 1024;

pub const PROOF_BUCKET_SECS: u64 = 3600;
pub const WRAP_BUCKET_SECS: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetLane {
    ReadToken,
    Pow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetDecision {
    Allowed {
        current_pow_bits: u8,
    },
    /// A delay of `u64::MAX` means the request cannot fit or the bucket never refills.
    RateLimited {
        retry_after_secs: u64,
        current_pow_bits: u8,
    },
}

/// Per-tenant burst capacities and per-second refill rates.
///
/// Defaults allow bursts of 32 read-token and 8 proof-of-work verifications,
/// refilling at 4/s and 1/s. Read-token egress allows 32 MiB at 8 MiB/s,
/// and proof-of-work egress allows 8 MiB at 1 MiB/s.
/// Every 8 proof-of-work attempts adds one difficulty bit, up to 24 bits.
/// The attempt count halves at each minute boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimiterConfig {
    pub read_token_capacity: u64,
    pub read_token_refill_per_sec: u64,
    pub pow_capacity: u64,
    pub pow_refill_per_sec: u64,
    pub read_token_egress_capacity_bytes: u64,
    pub read_token_egress_refill_bytes_per_sec: u64,
    pub pow_egress_capacity_bytes: u64,
    pub pow_egress_refill_bytes_per_sec: u64,
    pub pow_escalation_threshold: NonZeroU64,
}

impl Default for RateLimiterConfig {
    fn default() -> Self {
        Self {
            read_token_capacity: 32,
            read_token_refill_per_sec: 4,
            pow_capacity: 8,
            pow_refill_per_sec: 1,
            read_token_egress_capacity_bytes: 32 * 1024 * 1024,
            read_token_egress_refill_bytes_per_sec: 8 * 1024 * 1024,
            pow_egress_capacity_bytes: 8 * 1024 * 1024,
            pow_egress_refill_bytes_per_sec: 1024 * 1024,
            pow_escalation_threshold: NonZeroU64::new(8).expect("nonzero threshold"),
        }
    }
}

#[derive(Clone, Debug)]
struct TokenBucket {
    capacity: u64,
    refill_per_sec: u64,
    available: u64,
    last_refill: u64,
}

impl TokenBucket {
    const fn new(capacity: u64, refill_per_sec: u64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            available: capacity,
            last_refill: 0,
        }
    }

    fn admit(&mut self, cost: u64, now_secs: u64, current_pow_bits: u8) -> BudgetDecision {
        let elapsed = now_secs.saturating_sub(self.last_refill);
        self.last_refill = self.last_refill.max(now_secs);
        let refill = elapsed.saturating_mul(self.refill_per_sec);
        self.available = self.capacity.min(self.available.saturating_add(refill));
        if let Some(remaining) = self.available.checked_sub(cost) {
            self.available = remaining;
            return BudgetDecision::Allowed { current_pow_bits };
        }
        let retry_after_secs = if cost > self.capacity || self.refill_per_sec == 0 {
            u64::MAX
        } else {
            (cost - self.available).div_ceil(self.refill_per_sec)
        };
        BudgetDecision::RateLimited {
            retry_after_secs,
            current_pow_bits,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TenantRateLimiter {
    read_token: TokenBucket,
    pow: TokenBucket,
    read_token_egress: TokenBucket,
    pow_egress: TokenBucket,
    threshold: NonZeroU64,
    pow_load: u64,
    load_minute: u64,
}

impl Default for TenantRateLimiter {
    fn default() -> Self {
        Self::new(RateLimiterConfig::default())
    }
}

impl TenantRateLimiter {
    #[must_use]
    pub const fn new(config: RateLimiterConfig) -> Self {
        Self {
            read_token: TokenBucket::new(
                config.read_token_capacity,
                config.read_token_refill_per_sec,
            ),
            pow: TokenBucket::new(config.pow_capacity, config.pow_refill_per_sec),
            read_token_egress: TokenBucket::new(
                config.read_token_egress_capacity_bytes,
                config.read_token_egress_refill_bytes_per_sec,
            ),
            pow_egress: TokenBucket::new(
                config.pow_egress_capacity_bytes,
                config.pow_egress_refill_bytes_per_sec,
            ),
            threshold: config.pow_escalation_threshold,
            pow_load: 0,
            load_minute: 0,
        }
    }

    const fn decayed_load(&self, now_secs: u64) -> u64 {
        let periods = (now_secs / 60).saturating_sub(self.load_minute);
        if periods >= u64::BITS as u64 {
            0
        } else {
            self.pow_load >> periods
        }
    }

    #[must_use]
    pub fn current_pow_bits(&self, now_secs: u64) -> u8 {
        let extra = self.decayed_load(now_secs) / self.threshold;
        let extra_bits = u8::try_from(extra).unwrap_or(u8::MAX);
        MIN_POW_BITS + extra_bits.min(MAX_POW_BITS - MIN_POW_BITS)
    }

    fn record_pow_attempt(&mut self, now_secs: u64) -> u8 {
        // Count refused work too, but bound the time to recover from a flood.
        let max_load = self
            .threshold
            .get()
            .saturating_mul(u64::from(MAX_POW_BITS - MIN_POW_BITS));
        self.pow_load = self.decayed_load(now_secs).saturating_add(1).min(max_load);
        self.load_minute = self.load_minute.max(now_secs / 60);
        self.current_pow_bits(now_secs)
    }

    pub fn admit_groth16(&mut self, lane: BudgetLane, now_secs: u64) -> BudgetDecision {
        match lane {
            BudgetLane::ReadToken => {
                self.read_token
                    .admit(1, now_secs, self.current_pow_bits(now_secs))
            }
            BudgetLane::Pow => {
                let bits = self.record_pow_attempt(now_secs);
                self.pow.admit(1, now_secs, bits)
            }
        }
    }

    pub fn admit_egress(&mut self, lane: BudgetLane, bytes: u64, now_secs: u64) -> BudgetDecision {
        // Clamp a single response's egress charge to the bucket capacity so valid large
        // companion blobs (e.g. EnrollmentSeal / PollSeal) drain the bucket and succeed
        // after refill rather than deadlocking permanently with `retry_after_secs == u64::MAX`.
        match lane {
            BudgetLane::ReadToken => {
                let charge = bytes.min(self.read_token_egress.capacity);
                self.read_token_egress
                    .admit(charge, now_secs, self.current_pow_bits(now_secs))
            }
            BudgetLane::Pow => {
                let bits = self.record_pow_attempt(now_secs);
                let charge = bytes.min(self.pow_egress.capacity);
                self.pow_egress.admit(charge, now_secs, bits)
            }
        }
    }
}

/// Each route family has a distinct authenticated work domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PowScope {
    ProofSubmit,
    WrapsFetch,
    MigrationWrapsFetch,
    BlobUpload,
    BlobFetch,
    ReadFetch,
}

impl PowScope {
    #[must_use]
    pub const fn target_kind(self) -> PowTargetKind {
        match self {
            Self::ProofSubmit => PowTargetKind::ProofGate,
            Self::WrapsFetch
            | Self::MigrationWrapsFetch
            | Self::BlobUpload
            | Self::BlobFetch
            | Self::ReadFetch => PowTargetKind::MinuteBucket,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProofSubmit => "proof-submit",
            Self::WrapsFetch => "wraps-fetch",
            Self::MigrationWrapsFetch => "migration-wraps-fetch",
            Self::BlobUpload => "blob-upload",
            Self::BlobFetch => "blob-fetch",
            Self::ReadFetch => "read-fetch",
        }
    }
}

/// Route-assigned request body limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteBodyClass {
    Standard,
    Wraps,
}

impl RouteBodyClass {
    #[must_use]
    pub const fn max_body_bytes(self) -> usize {
        match self {
            Self::Standard => STANDARD_BODY_CAP_BYTES,
            Self::Wraps => WRAPS_BODY_CAP_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowTargetKind {
    ProofGate,
    MinuteBucket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum PowTarget {
    ProofGate {
        #[serde(with = "decimal")]
        hour_bucket: u64,
        link_tag_l: Bn254Scalar,
    },
    WrapsFetch {
        #[serde(with = "decimal")]
        minute_bucket: u64,
        #[serde(with = "fixed_hex")]
        client_nonce: [u8; 16],
    },
}

impl PowTarget {
    const fn kind(self) -> PowTargetKind {
        match self {
            Self::ProofGate { .. } => PowTargetKind::ProofGate,
            Self::WrapsFetch { .. } => PowTargetKind::MinuteBucket,
        }
    }

    const fn bucket(self) -> u64 {
        match self {
            Self::ProofGate { hour_bucket, .. } => hour_bucket,
            Self::WrapsFetch { minute_bucket, .. } => minute_bucket,
        }
    }

    fn binding(self) -> String {
        match self {
            Self::ProofGate { link_tag_l, .. } => link_tag_l.to_decimal(),
            Self::WrapsFetch { client_nonce, .. } => hex::encode(client_nonce),
        }
    }

    fn expires_at(self, now_secs: u64) -> Result<u64, Rejection> {
        let (seconds, window) = match self {
            Self::ProofGate { .. } => (PROOF_BUCKET_SECS, 2),
            Self::WrapsFetch { .. } => (WRAP_BUCKET_SECS, 5),
        };
        let current = now_secs / seconds;
        let bucket = self.bucket();
        if bucket > current {
            return Err(Rejection::bad("Future PoW bucket"));
        }
        if bucket < current.saturating_sub(window - 1) {
            return Err(Rejection::bad("Expired PoW bucket"));
        }
        bucket
            .checked_add(window)
            .and_then(|end| end.checked_mul(seconds))
            .ok_or(Rejection::bad("PoW expiry overflow"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowSubmission {
    pub deployment_id: DeploymentId,
    pub epoch: Epoch,
    pub scope: PowScope,
    pub target: PowTarget,
    #[serde(with = "decimal")]
    pub bits: u8,
    #[serde(with = "decimal")]
    pub solution_nonce: u64,
}

impl PowSubmission {
    fn work_hash(&self) -> [u8; 32] {
        Sha256::digest(canonical(&json!([
            "proxeny-pow-v2",
            self.deployment_id.as_str(),
            self.epoch.get().to_string(),
            self.scope.as_str(),
            self.target.bucket().to_string(),
            self.target.binding(),
            self.bits.to_string(),
            self.solution_nonce.to_string()
        ])))
        .into()
    }

    fn replay_id(&self) -> Sha256Digest {
        Sha256Digest::from_bytes(
            Sha256::digest(canonical(&json!([
                "proxeny-pow-id-v2",
                self.deployment_id.as_str(),
                self.epoch.get().to_string(),
                self.scope.as_str(),
                self.target.bucket().to_string(),
                self.target.binding(),
                self.solution_nonce.to_string()
            ])))
            .into(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowBinding {
    LinkTag(Bn254Scalar),
    ClientNonce([u8; 16]),
}

/// Reserve this ID atomically before proof verification, until the exclusive expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedPow {
    pub pow_id: Sha256Digest,
    pub binding: PowBinding,
    pub scope: PowScope,
    pub bits: u8,
    pub expires_at_secs: u64,
}

fn count_leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut count = 0;
    for byte in hash {
        count += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    count
}

fn equal_hashes(left: &[u8], right: &[u8]) -> bool {
    bool::from(subtle::ConstantTimeEq::ct_eq(left, right))
}

/// Authenticates the route, bucket and target binding. For proof submissions
/// the proof verifier must compare its public link tag to this target's tag.
pub fn verify_pow_submission(
    submission: &PowSubmission,
    expected_deployment: &DeploymentId,
    expected_epoch: Epoch,
    expected_scope: PowScope,
    required_bits: u8,
    now_secs: u64,
) -> Result<VerifiedPow, Rejection> {
    if !(MIN_POW_BITS..=MAX_POW_BITS).contains(&required_bits) {
        return Err(Rejection::bad("Invalid required PoW difficulty"));
    }
    if !(MIN_POW_BITS..=MAX_POW_BITS).contains(&submission.bits) {
        return Err(Rejection::bad("Invalid submitted PoW difficulty"));
    }
    if submission.bits < required_bits {
        return Err(Rejection::bad("PoW difficulty below required minimum"));
    }
    if &submission.deployment_id != expected_deployment {
        return Err(Rejection::bad("PoW deployment mismatch"));
    }
    if submission.epoch != expected_epoch {
        return Err(Rejection::bad("PoW epoch mismatch"));
    }
    if submission.scope != expected_scope {
        return Err(Rejection::bad("PoW scope mismatch"));
    }
    if submission.target.kind() != expected_scope.target_kind() {
        return Err(Rejection::bad("PoW target mismatch"));
    }
    let expires_at_secs = submission.target.expires_at(now_secs)?;
    if count_leading_zero_bits(&submission.work_hash()) < u32::from(submission.bits) {
        return Err(Rejection::bad("Insufficient PoW"));
    }
    Ok(VerifiedPow {
        pow_id: submission.replay_id(),
        binding: match submission.target {
            PowTarget::ProofGate { link_tag_l, .. } => PowBinding::LinkTag(link_tag_l),
            PowTarget::WrapsFetch { client_nonce, .. } => PowBinding::ClientNonce(client_nonce),
        },
        scope: expected_scope,
        bits: submission.bits,
        expires_at_secs,
    })
}

/// Mines a `PoW` solution starting from `template.solution_nonce` using precomputed canonical JSON prefix bytes.
///
/// # Errors
/// Rejects out-of-range difficulty, scope/target mismatches, or nonce exhaustion.
pub fn solve_pow_submission(template: &PowSubmission) -> Result<PowSubmission, Rejection> {
    if !(MIN_POW_BITS..=MAX_POW_BITS).contains(&template.bits) {
        return Err(Rejection::bad("Invalid PoW difficulty"));
    }
    if template.target.kind() != template.scope.target_kind() {
        return Err(Rejection::bad("PoW target mismatch"));
    }
    let sentinel = canonical(&json!([
        "proxeny-pow-v2",
        template.deployment_id.as_str(),
        template.epoch.get().to_string(),
        template.scope.as_str(),
        template.target.bucket().to_string(),
        template.target.binding(),
        template.bits.to_string(),
        ""
    ]));
    // Strip trailing `""]` (`[b'"', b'"', b']']`), keep opening `"` of the solution_nonce string.
    let prefix = &sentinel[..sentinel.len() - 2];
    let target_zeros = u32::from(template.bits);
    let mut nonce = template.solution_nonce;
    let mut nonce_buf = [0_u8; 24];
    loop {
        let digits = format_decimal_u64(nonce, &mut nonce_buf);
        let mut hasher = Sha256::new();
        hasher.update(prefix);
        hasher.update(digits);
        hasher.update(b"\"]");
        let digest: [u8; 32] = hasher.finalize().into();
        if count_leading_zero_bits(&digest) >= target_zeros {
            let mut solved = template.clone();
            solved.solution_nonce = nonce;
            return Ok(solved);
        }
        nonce = nonce
            .checked_add(1)
            .ok_or(Rejection::bad("PoW nonce exhausted"))?;
    }
}

fn format_decimal_u64(mut n: u64, buf: &mut [u8; 24]) -> &[u8] {
    if n == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut pos = buf.len();
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
    }
    &buf[pos..]
}

#[cfg(test)]
pub(crate) fn solve_pow_for_test(
    mut submission: PowSubmission,
    max_attempts: u64,
) -> Option<PowSubmission> {
    if !(MIN_POW_BITS..=MAX_POW_BITS).contains(&submission.bits) {
        return None;
    }
    if submission.target.kind() != submission.scope.target_kind() {
        return None;
    }
    for _ in 0..max_attempts {
        if count_leading_zero_bits(&submission.work_hash()) >= u32::from(submission.bits) {
            return Some(submission);
        }
        submission.solution_nonce = submission.solution_nonce.checked_add(1)?;
    }
    None
}

/// Pinned read-token hash for a non-superseded live epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadTokenEpochHash {
    pub epoch: Epoch,
    pub token_hash: Sha256Digest,
}

/// Only replay knows which live epochs survived supersession.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveReadTokenWindow(Vec<ReadTokenEpochHash>);

impl LiveReadTokenWindow {
    #[must_use]
    pub fn entries(&self) -> &[ReadTokenEpochHash] {
        &self.0
    }

    pub(super) fn from_verified_state(entries: Vec<ReadTokenEpochHash>) -> Result<Self, Rejection> {
        if !u64::try_from(entries.len()).is_ok_and(|n| (1..=W_TOKEN_EPOCHS).contains(&n)) {
            return Err(Rejection::bad("Invalid read token window"));
        }
        let mut epochs = BTreeSet::new();
        for entry in &entries {
            if !epochs.insert(entry.epoch) {
                return Err(Rejection::bad("Duplicate read token epoch"));
            }
        }
        Ok(Self(entries))
    }

    #[cfg(test)]
    pub(crate) fn from_test_entries(entries: Vec<ReadTokenEpochHash>) -> Result<Self, Rejection> {
        Self::from_verified_state(entries)
    }
}

pub fn verify_read_token_in_window(
    presented_raw_token: &[u8; 32],
    window: &LiveReadTokenWindow,
) -> Result<Epoch, Rejection> {
    let hash = read_token_hash(presented_raw_token);
    // Zero is the OR identity for constant-time selection. Only a single match
    // reaches Epoch::new, so the accumulator then holds exactly that epoch.
    let mut matched_epoch = 0_u64;
    let mut match_count = 0_u32;
    for entry in &window.0 {
        let equal = equal_hashes(hash.as_bytes(), entry.token_hash.as_bytes());
        match_count += u32::from(equal);
        // Select the matched epoch without a data-dependent early exit.
        let mask = 0_u64.wrapping_sub(u64::from(equal));
        matched_epoch |= entry.epoch.get() & mask;
    }
    if match_count != 1 {
        return Err(Rejection::bad("Expected one matching read token"));
    }
    Epoch::new(matched_epoch)
}

/// Credential presented for one request.
#[derive(Clone, Copy)]
pub enum CallerCredential<'a> {
    ReadToken(&'a [u8; 32]),
    Pow(&'a PowSubmission),
}

/// Successful authorization and the information used for budgeting and replay protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreGateDecision {
    AuthorizedByReadToken { matched_epoch: Epoch },
    AuthorizedByPow(VerifiedPow),
}

/// Context containing the up-to-4 live non-superseded epoch hashes.
pub struct PreGateContext<'a> {
    pub deployment_id: &'a DeploymentId,
    pub route_epoch: Epoch,
    pub scope: PowScope,
    pub body_class: RouteBodyClass,
    pub read_token_window: Option<&'a LiveReadTokenWindow>,
    pub required_pow_bits: u8,
}

/// Applies the route cap before hashing or authenticating the request.
///
/// # Errors
/// Rejects oversized bodies and credentials that fail their respective verifier.
pub fn evaluate_pre_gate(
    context: &PreGateContext<'_>,
    credential: CallerCredential<'_>,
    body: &[u8],
    now_secs: u64,
) -> Result<PreGateDecision, Rejection> {
    if body.len() > context.body_class.max_body_bytes() {
        return Err(Rejection::bad("Request exceeds body cap"));
    }
    match credential {
        CallerCredential::ReadToken(token) => Ok(PreGateDecision::AuthorizedByReadToken {
            matched_epoch: verify_read_token_in_window(
                token,
                context
                    .read_token_window
                    .ok_or(Rejection::bad("Missing live read token window"))?,
            )?,
        }),
        CallerCredential::Pow(submission) => verify_pow_submission(
            submission,
            context.deployment_id,
            context.route_epoch,
            context.scope,
            context.required_pow_bits,
            now_secs,
        )
        .map(PreGateDecision::AuthorizedByPow),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groth16_buckets_exhaust_and_refill_independently() {
        for (first, second) in [
            (BudgetLane::ReadToken, BudgetLane::Pow),
            (BudgetLane::Pow, BudgetLane::ReadToken),
        ] {
            let mut limiter = TenantRateLimiter::new(RateLimiterConfig {
                read_token_capacity: 1,
                pow_capacity: 1,
                ..RateLimiterConfig::default()
            });
            let allowed = BudgetDecision::Allowed {
                current_pow_bits: 18,
            };
            let denied = BudgetDecision::RateLimited {
                retry_after_secs: 1,
                current_pow_bits: 18,
            };
            assert_eq!(limiter.admit_groth16(first, 10), allowed);
            assert_eq!(limiter.admit_groth16(first, 10), denied);
            assert_eq!(limiter.admit_groth16(second, 10), allowed);
            assert_eq!(limiter.admit_groth16(first, 11), allowed);
            assert_eq!(limiter.admit_groth16(first, 10), denied);
            assert_eq!(limiter.admit_groth16(first, 11), denied);
        }
    }

    #[test]
    fn pow_load_saturates_and_halves_each_minute() {
        let mut limiter = TenantRateLimiter::default();
        for _ in 0..100 {
            limiter.admit_groth16(BudgetLane::ReadToken, 60);
        }
        assert_eq!(limiter.current_pow_bits(60), 18);
        for _ in 0..100 {
            limiter.admit_groth16(BudgetLane::Pow, 60);
        }
        for (now, bits) in [(119, 24), (120, 21), (180, 19), (240, 18), (u64::MAX, 18)] {
            assert_eq!(limiter.current_pow_bits(now), bits);
        }
        assert_eq!(
            limiter.admit_groth16(BudgetLane::Pow, 240),
            BudgetDecision::Allowed {
                current_pow_bits: 18
            }
        );
    }

    #[test]
    fn pow_fetch_attempts_escalate_even_after_exhaustion_and_leave_read_egress_available() {
        let config = RateLimiterConfig::default();
        let mut limiter = TenantRateLimiter::new(config);
        assert!(matches!(
            limiter.admit_egress(BudgetLane::Pow, config.pow_egress_capacity_bytes, 0),
            BudgetDecision::Allowed {
                current_pow_bits: MIN_POW_BITS
            }
        ));
        for _ in 1..config.pow_escalation_threshold.get() {
            assert!(matches!(
                limiter.admit_egress(BudgetLane::Pow, 1, 0),
                BudgetDecision::RateLimited { .. }
            ));
        }
        assert_eq!(limiter.current_pow_bits(0), MIN_POW_BITS + 1);
        assert_eq!(
            limiter.admit_egress(
                BudgetLane::ReadToken,
                config.read_token_egress_capacity_bytes,
                0
            ),
            BudgetDecision::Allowed {
                current_pow_bits: MIN_POW_BITS + 1
            }
        );
    }

    #[test]
    fn egress_charges_bytes_and_rounds_up_retry_delay() {
        let mut limiter = TenantRateLimiter::new(RateLimiterConfig {
            read_token_egress_capacity_bytes: 10,
            read_token_egress_refill_bytes_per_sec: 3,
            ..RateLimiterConfig::default()
        });
        let allowed = BudgetDecision::Allowed {
            current_pow_bits: 18,
        };
        let denied = |retry_after_secs| BudgetDecision::RateLimited {
            retry_after_secs,
            current_pow_bits: 18,
        };
        assert_eq!(limiter.admit_egress(BudgetLane::ReadToken, 10, 1), allowed);
        assert_eq!(limiter.admit_egress(BudgetLane::ReadToken, 4, 1), denied(2));
        assert_eq!(limiter.admit_egress(BudgetLane::ReadToken, 4, 2), denied(1));
        assert_eq!(limiter.admit_groth16(BudgetLane::Pow, 2), allowed);
        assert_eq!(limiter.admit_egress(BudgetLane::ReadToken, 6, 3), allowed);
        // Oversized single-request blobs clamp cost to bucket capacity so valid
        // EnrollmentSeal / PollSeal blobs are never permanently deadlocked.
        assert_eq!(
            limiter.admit_egress(BudgetLane::ReadToken, 11, u64::MAX),
            allowed
        );
        assert_eq!(
            limiter.admit_egress(BudgetLane::ReadToken, 10, u64::MAX),
            denied(4)
        );
    }

    fn proof() -> PowSubmission {
        PowSubmission {
            deployment_id: "test".parse().unwrap(),
            epoch: Epoch::new(1).unwrap(),
            scope: PowScope::ProofSubmit,
            target: PowTarget::ProofGate {
                hour_bucket: 2,
                link_tag_l: Bn254Scalar::from_decimal("23").unwrap(),
            },
            bits: MIN_POW_BITS,
            solution_nonce: 73874,
        }
    }

    #[test]
    fn bucket_vectors_and_exclusive_expiry() {
        let proof = proof();
        let wraps = PowSubmission {
            scope: PowScope::WrapsFetch,
            target: PowTarget::WrapsFetch {
                minute_bucket: 5,
                client_nonce: [1; 16],
            },
            solution_nonce: 562985,
            ..proof.clone()
        };
        for (work, binding, first, expiry, id) in [
            (
                proof,
                PowBinding::LinkTag(Bn254Scalar::from_decimal("23").unwrap()),
                7200,
                14400,
                "145dceede62cbf9a5d50d5b79984c07744f9d2490a81e7c9faf995d7ffa71eb6",
            ),
            (
                wraps,
                PowBinding::ClientNonce([1; 16]),
                300,
                600,
                "5df7fcb1e75d8de8e049ac94038af51efe7a1cfa013de68e79d1498bbafbea65",
            ),
        ] {
            let verify = |w: &PowSubmission, bits, now| {
                verify_pow_submission(w, &work.deployment_id, work.epoch, work.scope, bits, now)
            };
            for now in [first, expiry - 1] {
                let verified = verify(&work, 18, now).unwrap();
                assert_eq!(verified.binding, binding);
                assert_eq!(verified.pow_id.to_hex(), id);
                assert_eq!(verified.expires_at_secs, expiry);
            }
            for (now, message) in [
                (first - 1, "Future PoW bucket"),
                (expiry, "Expired PoW bucket"),
            ] {
                assert_eq!(verify(&work, 18, now), Err(Rejection::bad(message)));
            }
            assert_eq!(
                verify(&work, 19, first),
                Err(Rejection::bad("PoW difficulty below required minimum"))
            );
            for bits in [0, 17, 25] {
                assert_eq!(
                    verify(&work, bits, first),
                    Err(Rejection::bad("Invalid required PoW difficulty"))
                );
            }
            let mut wrong = work.clone();
            wrong.solution_nonce -= 1;
            assert_eq!(
                verify(&wrong, 18, first),
                Err(Rejection::bad("Insufficient PoW"))
            );
            assert_eq!(solve_pow_for_test(wrong, 2), Some(work.clone()));
            for bits in [17, 25] {
                let wrong = PowSubmission {
                    bits,
                    ..work.clone()
                };
                assert_eq!(
                    verify(&wrong, 18, first),
                    Err(Rejection::bad("Invalid submitted PoW difficulty"))
                );
            }
        }
    }

    #[test]
    fn work_one_bit_short_of_the_submitted_difficulty_is_rejected() {
        let work = PowSubmission {
            solution_nonce: 503_361,
            ..proof()
        };
        assert_eq!(
            count_leading_zero_bits(&work.work_hash()),
            u32::from(work.bits) - 1
        );
        assert_eq!(
            verify_pow_submission(
                &work,
                &work.deployment_id,
                work.epoch,
                work.scope,
                work.bits,
                7200
            ),
            Err(Rejection::bad("Insufficient PoW"))
        );
    }

    #[test]
    fn rejects_wrong_route_target_and_expiry_overflow() {
        let work = proof();
        let other = "other".parse().unwrap();
        assert_eq!(
            verify_pow_submission(&work, &other, work.epoch, work.scope, 18, 7200),
            Err(Rejection::bad("PoW deployment mismatch"))
        );
        assert_eq!(
            verify_pow_submission(
                &work,
                &work.deployment_id,
                Epoch::new(2).unwrap(),
                work.scope,
                18,
                7200
            ),
            Err(Rejection::bad("PoW epoch mismatch"))
        );
        for scope in [
            PowScope::WrapsFetch,
            PowScope::MigrationWrapsFetch,
            PowScope::ReadFetch,
            PowScope::BlobUpload,
        ] {
            assert_eq!(
                verify_pow_submission(&work, &work.deployment_id, work.epoch, scope, 18, 7200),
                Err(Rejection::bad("PoW scope mismatch"))
            );
            let wrong = PowSubmission {
                scope,
                ..work.clone()
            };
            assert_eq!(
                verify_pow_submission(&wrong, &work.deployment_id, work.epoch, scope, 18, 7200),
                Err(Rejection::bad("PoW target mismatch"))
            );
        }
        let changed = PowSubmission {
            target: PowTarget::ProofGate {
                hour_bucket: 2,
                link_tag_l: Bn254Scalar::from_decimal("24").unwrap(),
            },
            ..work.clone()
        };
        assert_eq!(
            verify_pow_submission(
                &changed,
                &work.deployment_id,
                work.epoch,
                work.scope,
                18,
                7200
            ),
            Err(Rejection::bad("Insufficient PoW"))
        );
        let target = |b| PowTarget::WrapsFetch {
            minute_bucket: b,
            client_nonce: [0; 16],
        };
        assert_eq!(target(0).expires_at(0), Ok(300));
        assert_eq!(
            target(u64::MAX / 60).expires_at(u64::MAX),
            Err(Rejection::bad("PoW expiry overflow"))
        );
    }

    #[test]
    fn read_window_rejects_ambiguous_tokens_and_invalid_epoch_sets() {
        let entry = |i| ReadTokenEpochHash {
            epoch: Epoch::new(i).unwrap(),
            token_hash: read_token_hash(&[2; 32]),
        };
        let window = LiveReadTokenWindow::from_test_entries;
        assert_eq!(
            window(vec![]),
            Err(Rejection::bad("Invalid read token window"))
        );
        assert_eq!(
            window((1..=5).map(entry).collect()),
            Err(Rejection::bad("Invalid read token window"))
        );
        assert_eq!(
            window(vec![entry(3), entry(3)]),
            Err(Rejection::bad("Duplicate read token epoch"))
        );
        let ambiguous = window(vec![entry(2), entry(5)]).unwrap();
        assert_eq!(
            verify_read_token_in_window(&[2; 32], &ambiguous),
            Err(Rejection::bad("Expected one matching read token"))
        );
        let mut entries: Vec<_> = (1..=4).map(entry).collect();
        entries[2].token_hash = read_token_hash(&[7; 32]);
        let live = window(entries).unwrap();
        assert_eq!(verify_read_token_in_window(&[7; 32], &live), Epoch::new(3));
        assert_eq!(
            verify_read_token_in_window(&[1; 32], &live),
            Err(Rejection::bad("Expected one matching read token"))
        );
        let work = proof();
        let mut context = PreGateContext {
            deployment_id: &work.deployment_id,
            route_epoch: work.epoch,
            scope: work.scope,
            body_class: RouteBodyClass::Standard,
            read_token_window: Some(&live),
            required_pow_bits: 18,
        };
        for class in [RouteBodyClass::Standard, RouteBodyClass::Wraps] {
            context.body_class = class;
            assert!(
                evaluate_pre_gate(
                    &context,
                    CallerCredential::ReadToken(&[7; 32]),
                    &vec![0; class.max_body_bytes()],
                    0
                )
                .is_ok()
            );
            assert_eq!(
                evaluate_pre_gate(
                    &context,
                    CallerCredential::Pow(&work),
                    &vec![0; class.max_body_bytes() + 1],
                    7200
                ),
                Err(Rejection::bad("Request exceeds body cap"))
            );
        }
        context.read_token_window = None;
        assert_eq!(
            evaluate_pre_gate(&context, CallerCredential::ReadToken(&[7; 32]), &[], 0),
            Err(Rejection::bad("Missing live read token window"))
        );
        assert!(evaluate_pre_gate(&context, CallerCredential::Pow(&work), &[], 7200).is_ok());
    }
}
