use std::sync::Arc;

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInt, BigInteger, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey, prepare_verifying_key};
use serde_json::Value;

use super::{
    payloads::canonical_json_digest,
    state::V2VerifyingKeys,
    types::{Bn254Scalar, ProofBytes, ProofSystem, Sha256Digest},
};
use crate::{Rejection, crypto::decimal_less_than};

const BASE_FIELD: &str =
    "21888242871839275222246405745257275088696311157297823662689037894645226208583";

pub fn coordinate(value: &str) -> Option<Fq> {
    decimal_less_than(value, BASE_FIELD)
        .then(|| value.parse().ok())
        .flatten()
}

fn parse_coordinate(value: &Value) -> Result<Fq, Rejection> {
    value
        .as_str()
        .and_then(coordinate)
        .ok_or(Rejection::bad("Invalid Groth16 coordinate"))
}

fn parse_fq2(value: &Value) -> Result<[Fq; 2], Rejection> {
    let Some([c0, c1]) = value.as_array().map(Vec::as_slice) else {
        return Err(Rejection::bad("Invalid Groth16 Fq2 coordinate"));
    };
    Ok([parse_coordinate(c0)?, parse_coordinate(c1)?])
}

fn parse_g1_coordinates(value: &Value) -> Result<[Fq; 2], Rejection> {
    let Some([x, y, z]) = value.as_array().map(Vec::as_slice) else {
        return Err(Rejection::bad("Invalid Groth16 G1 encoding"));
    };
    if z.as_str() != Some("1") {
        return Err(Rejection::bad("Invalid Groth16 G1 affine marker"));
    }
    Ok([parse_coordinate(x)?, parse_coordinate(y)?])
}

fn parse_g2_coordinates(value: &Value) -> Result<[Fq; 4], Rejection> {
    let Some([x, y, z]) = value.as_array().map(Vec::as_slice) else {
        return Err(Rejection::bad("Invalid Groth16 G2 encoding"));
    };
    let Some([z0, z1]) = z.as_array().map(Vec::as_slice) else {
        return Err(Rejection::bad("Invalid Groth16 G2 affine marker"));
    };
    if z0.as_str() != Some("1") || z1.as_str() != Some("0") {
        return Err(Rejection::bad("Invalid Groth16 G2 affine marker"));
    }
    let [x0, x1] = parse_fq2(x)?;
    let [y0, y1] = parse_fq2(y)?;
    Ok([x0, x1, y0, y1])
}

const fn g1([x, y]: [Fq; 2]) -> G1Affine {
    G1Affine::new_unchecked(x, y)
}

const fn g2([x0, x1, y0, y1]: [Fq; 4]) -> G2Affine {
    // SnarkJS uses Arkworks' coefficient order. Solidity calldata swaps each pair.
    G2Affine::new_unchecked(Fq2::new(x0, x1), Fq2::new(y0, y1))
}

fn validate_g1(point: &G1Affine) -> Result<(), Rejection> {
    // BN254 G1 has cofactor one. The decoded affine point has infinity=false.
    if !point.is_on_curve() {
        return Err(Rejection::bad("Groth16 G1 point is off curve"));
    }
    Ok(())
}

fn validate_g2(point: &G2Affine) -> Result<(), Rejection> {
    if !point.is_on_curve() {
        return Err(Rejection::bad("Groth16 G2 point is off curve"));
    }
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(Rejection::bad("Groth16 G2 point is outside the subgroup"));
    }
    Ok(())
}

/// Prepared circuit keys and content addresses in join, claim, ban-chunk, member order.
/// Shared via `Arc` so cloning `V2ProtocolState` or binding keys onto new states does not
/// duplicate prepared pairing data.
#[derive(Clone)]
pub struct PreparedV2VerifyingKeys {
    proof_system: ProofSystem,
    keys: Arc<[PreparedVerifyingKey<Bn254>; 4]>,
    digests: [Sha256Digest; 4],
}

impl PreparedV2VerifyingKeys {
    /// # Errors
    /// Rejects malformed or degenerate keys and unencodable JSON.
    pub fn from_snarkjs_values(
        join: &Value,
        claim: &Value,
        ban_chunk: &Value,
        member: &Value,
    ) -> Result<Self, Rejection> {
        Ok(Self {
            proof_system: ProofSystem::Bn254Groth16,
            keys: Arc::new([
                parse_snarkjs_vkey(join)?,
                parse_snarkjs_vkey(claim)?,
                parse_snarkjs_vkey(ban_chunk)?,
                parse_snarkjs_vkey(member)?,
            ]),
            digests: [
                canonical_json_digest(join)?,
                canonical_json_digest(claim)?,
                canonical_json_digest(ban_chunk)?,
                canonical_json_digest(member)?,
            ],
        })
    }

    #[must_use]
    pub const fn proof_system(&self) -> ProofSystem {
        self.proof_system
    }

    #[must_use]
    pub fn as_v2_keys(&self) -> V2VerifyingKeys<'_> {
        V2VerifyingKeys {
            proof_system: self.proof_system,
            join_gate: &self.keys[0],
            claim_gate: &self.keys[1],
            ban_chunk_gate: &self.keys[2],
            member_gate: &self.keys[3],
        }
    }

    #[must_use]
    pub(super) fn shared_keys(&self) -> Arc<[PreparedVerifyingKey<Bn254>; 4]> {
        Arc::clone(&self.keys)
    }

    #[must_use]
    pub const fn digests(&self) -> [Sha256Digest; 4] {
        self.digests
    }
}

pub fn parse_snarkjs_vkey(value: &Value) -> Result<PreparedVerifyingKey<Bn254>, Rejection> {
    if value["protocol"].as_str() != Some("groth16") {
        return Err(Rejection::bad("Expected a Groth16 verifying key"));
    }
    if value["curve"].as_str() != Some("bn128") {
        return Err(Rejection::bad("Expected a BN254 verifying key"));
    }
    let ic = value["IC"]
        .as_array()
        .filter(|points| !points.is_empty())
        .ok_or(Rejection::bad("Missing Groth16 input commitments"))?;
    if let Some(n_public) = value.get("nPublic") {
        let declared = n_public
            .as_u64()
            .and_then(|count| usize::try_from(count).ok());
        if declared != Some(ic.len() - 1) {
            return Err(Rejection::bad("Groth16 input commitment count mismatch"));
        }
    }

    let alpha_g1 = g1(parse_g1_coordinates(&value["vk_alpha_1"])?);
    validate_g1(&alpha_g1)?;
    let beta_g2 = g2(parse_g2_coordinates(&value["vk_beta_2"])?);
    validate_g2(&beta_g2)?;
    let gamma_g2 = g2(parse_g2_coordinates(&value["vk_gamma_2"])?);
    validate_g2(&gamma_g2)?;
    let delta_g2 = g2(parse_g2_coordinates(&value["vk_delta_2"])?);
    validate_g2(&delta_g2)?;
    if delta_g2 == gamma_g2 {
        return Err(Rejection::bad(
            "Groth16 verifying key has degenerate delta == gamma",
        ));
    }
    if delta_g2 == G2Affine::generator() {
        return Err(Rejection::bad("Groth16 verifying key has generator delta"));
    }
    let gamma_abc_g1 = ic
        .iter()
        .map(|value| {
            let point = g1(parse_g1_coordinates(value)?);
            validate_g1(&point)?;
            Ok(point)
        })
        .collect::<Result<_, Rejection>>()?;
    Ok(prepare_verifying_key(&VerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        gamma_abc_g1,
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2Groth16Proof([Fq; 8]);

impl V2Groth16Proof {
    pub fn from_snarkjs_json(value: &Value) -> Result<Self, Rejection> {
        if value
            .get("protocol")
            .is_some_and(|protocol| protocol.as_str() != Some("groth16"))
        {
            return Err(Rejection::bad("Expected a Groth16 proof"));
        }
        if value
            .get("curve")
            .is_some_and(|curve| curve.as_str() != Some("bn128"))
        {
            return Err(Rejection::bad("Expected a BN254 proof"));
        }
        let [ax, ay] = parse_g1_coordinates(&value["pi_a"])?;
        let [bx0, bx1, by0, by1] = parse_g2_coordinates(&value["pi_b"])?;
        let [cx, cy] = parse_g1_coordinates(&value["pi_c"])?;
        Self::from_coordinates([ax, ay, bx0, bx1, by0, by1, cx, cy])
    }

    pub fn from_proof_bytes(proof: &ProofBytes) -> Result<Self, Rejection> {
        let exact: &[u8; 256] = proof
            .as_bytes()
            .try_into()
            .map_err(|_| Rejection::bad("Invalid BN254 Groth16 proof length"))?;
        Self::from_bytes(exact)
    }

    #[must_use]
    pub fn to_proof_bytes(&self) -> ProofBytes {
        ProofBytes::from_bytes(self.to_bytes().to_vec())
            .expect("256-byte Groth16 proof fits within wire bounds")
    }

    pub fn from_bytes(bytes: &[u8; 256]) -> Result<Self, Rejection> {
        let mut coordinates = [Fq::default(); 8];
        for (out, bytes) in coordinates.iter_mut().zip(bytes.as_chunks::<32>().0) {
            let words = bytes.as_chunks::<8>().0;
            let limbs = std::array::from_fn(|i| u64::from_be_bytes(words[3 - i]));
            *out = Fq::from_bigint(BigInt(limbs))
                .ok_or(Rejection::bad("Invalid Groth16 coordinate"))?;
        }
        Self::from_coordinates(coordinates)
    }

    fn from_coordinates(coordinates: [Fq; 8]) -> Result<Self, Rejection> {
        let proof = Self(coordinates);
        let Proof { a, b, c } = proof.as_ark_proof();
        validate_g1(&a)?;
        validate_g2(&b)?;
        validate_g1(&c)?;
        Ok(proof)
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; 256] {
        let mut bytes = [0; 256];
        for (field, out) in self.0.iter().zip(bytes.as_chunks_mut::<32>().0) {
            out.copy_from_slice(&field.into_bigint().to_bytes_be());
        }
        bytes
    }

    const fn as_ark_proof(&self) -> Proof<Bn254> {
        let [ax, ay, bx0, bx1, by0, by1, cx, cy] = self.0;
        Proof {
            a: g1([ax, ay]),
            b: g2([bx0, bx1, by0, by1]),
            c: g1([cx, cy]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinGatePublicInputs {
    pub d_hash: Bn254Scalar,
    pub epoch: Bn254Scalar,
    pub r_e: Bn254Scalar,
    pub c_e: Bn254Scalar,
    pub link_tag_l: Bn254Scalar,
    pub packed_tag_nonce: [Bn254Scalar; 16],
    pub banned_tag: [Bn254Scalar; 16],
}

impl JoinGatePublicInputs {
    #[must_use]
    pub fn to_fr_vec(&self) -> Vec<Fr> {
        public_inputs(
            &[self.d_hash, self.epoch, self.r_e, self.c_e, self.link_tag_l],
            &self.packed_tag_nonce,
            &self.banned_tag,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimGatePublicInputs {
    pub d_hash: Bn254Scalar,
    pub epoch: Bn254Scalar,
    pub slot: Bn254Scalar,
    pub merkle_root_e: Bn254Scalar,
    pub tag_nonce: Bn254Scalar,
    pub persona_tag: Bn254Scalar,
    pub persona_pk_field: Bn254Scalar,
    pub kem_pub_field: Bn254Scalar,
    pub nullifier: Bn254Scalar,
    pub link_tag_l: Bn254Scalar,
    pub packed_tag_nonce: [Bn254Scalar; 16],
    pub banned_tag: [Bn254Scalar; 16],
}

impl ClaimGatePublicInputs {
    #[must_use]
    pub fn to_fr_vec(&self) -> Vec<Fr> {
        public_inputs(
            &[
                self.d_hash,
                self.epoch,
                self.slot,
                self.merkle_root_e,
                self.tag_nonce,
                self.persona_tag,
                self.persona_pk_field,
                self.kem_pub_field,
                self.nullifier,
                self.link_tag_l,
            ],
            &self.packed_tag_nonce,
            &self.banned_tag,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanChunkPublicInputs {
    pub d_hash: Bn254Scalar,
    pub link_tag_l: Bn254Scalar,
    pub packed_tag_nonce: [Bn254Scalar; 32],
    pub banned_tag: [Bn254Scalar; 32],
}

impl BanChunkPublicInputs {
    #[must_use]
    pub fn to_fr_vec(&self) -> Vec<Fr> {
        public_inputs(
            &[self.d_hash, self.link_tag_l],
            &self.packed_tag_nonce,
            &self.banned_tag,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberGatePublicInputs {
    pub merkle_tree_root: Bn254Scalar,
    pub nullifier: Bn254Scalar,
    pub message: Bn254Scalar,
    pub scope: Bn254Scalar,
}

impl MemberGatePublicInputs {
    #[must_use]
    pub fn to_fr_vec(&self) -> Vec<Fr> {
        vec![
            self.merkle_tree_root.to_fr(),
            self.nullifier.to_fr(),
            self.message.to_fr(),
            self.scope.to_fr(),
        ]
    }
}

fn public_inputs(prefix: &[Bn254Scalar], nonces: &[Bn254Scalar], tags: &[Bn254Scalar]) -> Vec<Fr> {
    let mut inputs = Vec::with_capacity(prefix.len() + nonces.len() + tags.len());
    inputs.extend(
        prefix
            .iter()
            .chain(nonces)
            .chain(tags)
            .map(Bn254Scalar::to_fr),
    );
    inputs
}

#[must_use]
pub fn verify_v2_proof(
    vkey: &PreparedVerifyingKey<Bn254>,
    proof: &V2Groth16Proof,
    public_inputs: &[Fr],
) -> bool {
    Groth16::<Bn254>::verify_proof(vkey, &proof.as_ark_proof(), public_inputs).unwrap_or(false)
}

fn decode_proof(proof_system: ProofSystem, proof: &ProofBytes) -> Option<V2Groth16Proof> {
    match proof_system {
        ProofSystem::Bn254Groth16 => V2Groth16Proof::from_proof_bytes(proof).ok(),
    }
}

#[must_use]
pub fn verify_join_gate(
    proof_system: ProofSystem,
    vkey: &PreparedVerifyingKey<Bn254>,
    proof: &ProofBytes,
    inputs: &JoinGatePublicInputs,
) -> bool {
    if inputs.r_e.is_zero() {
        return false;
    }
    if inputs.c_e.is_zero() {
        return false;
    }
    if inputs.link_tag_l.is_zero() {
        return false;
    }
    let Some(decoded) = decode_proof(proof_system, proof) else {
        return false;
    };
    verify_v2_proof(vkey, &decoded, &inputs.to_fr_vec())
}

#[must_use]
pub fn verify_claim_gate(
    proof_system: ProofSystem,
    vkey: &PreparedVerifyingKey<Bn254>,
    proof: &ProofBytes,
    inputs: &ClaimGatePublicInputs,
) -> bool {
    if inputs.merkle_root_e.is_zero() {
        return false;
    }
    if inputs.tag_nonce.is_zero() {
        return false;
    }
    if inputs.link_tag_l.is_zero() {
        return false;
    }
    let Some(decoded) = decode_proof(proof_system, proof) else {
        return false;
    };
    verify_v2_proof(vkey, &decoded, &inputs.to_fr_vec())
}

#[must_use]
pub fn verify_ban_chunk_gate(
    proof_system: ProofSystem,
    vkey: &PreparedVerifyingKey<Bn254>,
    proof: &ProofBytes,
    inputs: &BanChunkPublicInputs,
) -> bool {
    if inputs.link_tag_l.is_zero() {
        return false;
    }
    let Some(decoded) = decode_proof(proof_system, proof) else {
        return false;
    };
    verify_v2_proof(vkey, &decoded, &inputs.to_fr_vec())
}

#[must_use]
pub fn verify_member_gate(
    proof_system: ProofSystem,
    vkey: &PreparedVerifyingKey<Bn254>,
    proof: &ProofBytes,
    inputs: &MemberGatePublicInputs,
) -> bool {
    if inputs.merkle_tree_root.is_zero() {
        return false;
    }
    if inputs.nullifier.is_zero() {
        return false;
    }
    let Some(decoded) = decode_proof(proof_system, proof) else {
        return false;
    };
    verify_v2_proof(vkey, &decoded, &inputs.to_fr_vec())
}

#[cfg(test)]
mod tests {
    use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, PrimeField};
    use serde_json::{Value, json};

    use super::{
        BanChunkPublicInputs, ClaimGatePublicInputs, JoinGatePublicInputs, MemberGatePublicInputs,
        V2Groth16Proof, parse_snarkjs_vkey, verify_ban_chunk_gate, verify_claim_gate,
        verify_join_gate, verify_member_gate, verify_v2_proof,
    };
    use crate::v2::types::{Bn254Scalar, ProofBytes, ProofSystem};

    fn g1_json(scalar: Fr) -> Value {
        let affine = (G1Affine::generator() * scalar).into_affine();
        json!([
            affine.x.into_bigint().to_string(),
            affine.y.into_bigint().to_string(),
            "1"
        ])
    }

    fn g2_json(affine: G2Affine) -> Value {
        json!([
            [
                affine.x.c0.into_bigint().to_string(),
                affine.x.c1.into_bigint().to_string()
            ],
            [
                affine.y.c0.into_bigint().to_string(),
                affine.y.c1.into_bigint().to_string()
            ],
            ["1", "0"],
        ])
    }

    fn key_and_proof(inputs: &[Fr]) -> (Value, Value) {
        let g2_mul = |scalar: u64| {
            let affine = (G2Affine::generator() * Fr::from(scalar)).into_affine();
            g2_json(affine)
        };
        let ic = (1..=inputs.len() + 1)
            .map(|i| g1_json(Fr::from(u64::try_from(i).unwrap())))
            .collect::<Vec<_>>();
        // Non-degenerate beta=2*G2, gamma=3*G2, delta=5*G2, C=1*G1, B=1*G2 -> A = (2 + 3*ic_sum + 5)*G1.
        let key = json!({
            "protocol": "groth16", "curve": "bn128", "nPublic": inputs.len(),
            "vk_alpha_1": g1_json(Fr::from(1)),
            "vk_beta_2": g2_mul(2),
            "vk_gamma_2": g2_mul(3),
            "vk_delta_2": g2_mul(5),
            "IC": ic,
        });
        let ic_sum = inputs
            .iter()
            .enumerate()
            .fold(Fr::from(1), |sum, (i, scalar)| {
                sum + Fr::from(u64::try_from(i + 2).unwrap()) * scalar
            });
        let a_scalar = Fr::from(2) + Fr::from(3) * ic_sum + Fr::from(5);
        let proof = json!({
            "protocol": "groth16", "curve": "bn128",
            "pi_a": g1_json(a_scalar), "pi_b": g2_mul(1), "pi_c": g1_json(Fr::from(1)),
        });
        (key, proof)
    }

    #[test]
    fn snarkjs_and_binary_proofs_preserve_g2_order_and_bind_inputs() {
        let inputs = [Fr::from(7), Fr::from(42)];
        let (key, proof) = key_and_proof(&inputs);
        let key = parse_snarkjs_vkey(&key).unwrap();
        let proof = V2Groth16Proof::from_snarkjs_json(&proof).unwrap();
        let wire = proof.to_bytes();
        let g2 = G2Affine::generator();
        assert_eq!(wire[64..96], g2.x.c0.into_bigint().to_bytes_be());
        assert_eq!(wire[96..128], g2.x.c1.into_bigint().to_bytes_be());
        assert_eq!(wire[128..160], g2.y.c0.into_bigint().to_bytes_be());
        assert_eq!(wire[160..192], g2.y.c1.into_bigint().to_bytes_be());
        assert_eq!(V2Groth16Proof::from_bytes(&wire).unwrap(), proof);
        assert!(verify_v2_proof(&key, &proof, &inputs));
        assert!(!verify_v2_proof(&key, &proof, &[inputs[1], inputs[0]]));
        assert!(!verify_v2_proof(&key, &proof, &inputs[..1]));

        let mut noncanonical = wire;
        noncanonical[..32].copy_from_slice(&Fq::MODULUS.to_bytes_be());
        assert!(V2Groth16Proof::from_bytes(&noncanonical).is_err());
        assert!(V2Groth16Proof::from_bytes(&[0; 256]).is_err());
        let mut swapped = wire;
        swapped[64..96].copy_from_slice(&wire[96..128]);
        swapped[96..128].copy_from_slice(&wire[64..96]);
        assert!(V2Groth16Proof::from_bytes(&swapped).is_err());
    }

    #[test]
    fn prepared_bundle_binds_each_original_key_and_rejects_degeneracy() {
        let (join, _) = key_and_proof(&[]);
        let (claim, _) = key_and_proof(&[Fr::from(1)]);
        let (chunk, _) = key_and_proof(&[Fr::from(2), Fr::from(3)]);
        let (member, _) = key_and_proof(&[Fr::from(4), Fr::from(5), Fr::from(6), Fr::from(7)]);
        let bundle =
            super::PreparedV2VerifyingKeys::from_snarkjs_values(&join, &claim, &chunk, &member)
                .unwrap();
        assert_eq!(bundle.proof_system(), ProofSystem::Bn254Groth16);
        assert_eq!(
            bundle.digests(),
            [&join, &claim, &chunk, &member].map(|k| super::canonical_json_digest(k).unwrap())
        );
        let view = bundle.as_v2_keys();
        for (prepared, source) in [
            (view.join_gate, &join),
            (view.claim_gate, &claim),
            (view.ban_chunk_gate, &chunk),
            (view.member_gate, &member),
        ] {
            assert_eq!(prepared, &parse_snarkjs_vkey(source).unwrap());
        }
        let mut bad = member;
        bad["vk_delta_2"] = bad["vk_gamma_2"].clone();
        assert!(
            super::PreparedV2VerifyingKeys::from_snarkjs_values(&join, &claim, &chunk, &bad)
                .is_err()
        );
    }

    #[test]
    fn malformed_keys_and_proofs_fail_before_pairing() {
        let (key, proof) = key_and_proof(&[]);
        for (field, value) in [
            ("protocol", json!("plonk")),
            ("curve", json!("bls12381")),
            ("nPublic", json!(1)),
            ("IC", json!([])),
            ("IC", json!([["0", "0", "1"]])),
            ("vk_alpha_1", json!(["1", "2", "0"])),
            ("vk_alpha_1", json!(["01", "2", "1"])),
            ("vk_alpha_1", json!([Fq::MODULUS.to_string(), "2", "1"])),
            ("vk_beta_2", json!([["0", "0"], ["0", "0"], ["1", "0"]])),
            ("vk_gamma_2", json!([["0", "0"], ["0", "0"], ["0", "0"]])),
        ] {
            let mut invalid = key.clone();
            invalid[field] = value;
            assert!(parse_snarkjs_vkey(&invalid).is_err(), "{field}");
        }

        let outside_subgroup = (0..100_u64)
            .filter_map(|x| {
                G2Affine::get_point_from_x_unchecked(Fq2::new(Fq::from(x), Fq::from(x + 1)), false)
            })
            .find(|point| !point.is_in_correct_subgroup_assuming_on_curve())
            .unwrap();
        assert!(outside_subgroup.is_on_curve());
        let mut invalid = key.clone();
        invalid["vk_delta_2"] = g2_json(outside_subgroup);
        assert!(parse_snarkjs_vkey(&invalid).is_err());

        let mut degenerate_eq = key.clone();
        degenerate_eq["vk_delta_2"] = degenerate_eq["vk_gamma_2"].clone();
        assert!(parse_snarkjs_vkey(&degenerate_eq).is_err());

        let mut degenerate_gen = key;
        degenerate_gen["vk_delta_2"] = g2_json(G2Affine::generator());
        assert!(parse_snarkjs_vkey(&degenerate_gen).is_err());
        for (field, value) in [
            ("pi_a", json!(["1", "2"])),
            ("pi_a", json!(["1", "2", "1", "1"])),
            ("pi_a", json!(["1", "2", "0"])),
            ("pi_a", json!([1, "2", "1"])),
            ("pi_b", g2_json(outside_subgroup)),
            ("pi_c", json!(["1", "3", "1"])),
        ] {
            let mut invalid = proof.clone();
            invalid[field] = value;
            assert!(
                V2Groth16Proof::from_snarkjs_json(&invalid).is_err(),
                "{field}"
            );
        }
        let ark_groth16::Proof { a, c, .. } = V2Groth16Proof::from_snarkjs_json(&proof)
            .unwrap()
            .as_ark_proof();
        let [ax, ay] = [a.x, a.y];
        let [cx, cy] = [c.x, c.y];
        let bad = V2Groth16Proof([
            ax,
            ay,
            outside_subgroup.x.c0,
            outside_subgroup.x.c1,
            outside_subgroup.y.c0,
            outside_subgroup.y.c1,
            cx,
            cy,
        ]);
        assert!(V2Groth16Proof::from_bytes(&bad.to_bytes()).is_err());
    }

    fn scalar(value: u64) -> Bn254Scalar {
        Bn254Scalar::from_fr(Fr::from(value))
    }

    fn scalar_array<const N: usize>(start: u64) -> [Bn254Scalar; N] {
        std::array::from_fn(|idx| scalar(start + u64::try_from(idx).unwrap()))
    }

    #[test]
    fn typed_gate_verifiers_use_circom_public_signal_order() {
        let join = JoinGatePublicInputs {
            d_hash: scalar(1),
            epoch: scalar(2),
            r_e: scalar(3),
            c_e: scalar(4),
            link_tag_l: scalar(5),
            packed_tag_nonce: scalar_array(6),
            banned_tag: scalar_array(22),
        };
        let claim = ClaimGatePublicInputs {
            d_hash: scalar(1),
            epoch: scalar(2),
            slot: scalar(3),
            merkle_root_e: scalar(4),
            tag_nonce: scalar(5),
            persona_tag: scalar(6),
            persona_pk_field: scalar(7),
            kem_pub_field: scalar(8),
            nullifier: scalar(9),
            link_tag_l: scalar(10),
            packed_tag_nonce: scalar_array(11),
            banned_tag: scalar_array(27),
        };
        let chunk = BanChunkPublicInputs {
            d_hash: scalar(1),
            link_tag_l: scalar(2),
            packed_tag_nonce: scalar_array(3),
            banned_tag: scalar_array(35),
        };

        assert_eq!(join.to_fr_vec(), (1..=37).map(Fr::from).collect::<Vec<_>>());
        assert_eq!(
            claim.to_fr_vec(),
            (1..=42).map(Fr::from).collect::<Vec<_>>()
        );
        assert_eq!(
            chunk.to_fr_vec(),
            (1..=66).map(Fr::from).collect::<Vec<_>>()
        );

        let (key, proof) = key_and_proof(&join.to_fr_vec());
        let key = parse_snarkjs_vkey(&key).unwrap();
        let proof = V2Groth16Proof::from_snarkjs_json(&proof)
            .unwrap()
            .to_proof_bytes();
        let ps = ProofSystem::Bn254Groth16;
        assert!(verify_join_gate(ps, &key, &proof, &join));
        assert!(!verify_claim_gate(ps, &key, &proof, &claim));
        assert!(!verify_ban_chunk_gate(ps, &key, &proof, &chunk));
        // Wrong ProofBytes length (255 or 257 bytes) must fail closed in BN254 backend.
        let short_proof = ProofBytes::from_bytes(proof.as_bytes()[..255].to_vec()).unwrap();
        let mut long_vec = proof.as_bytes().to_vec();
        long_vec.push(0);
        let long_proof = ProofBytes::from_bytes(long_vec).unwrap();
        assert!(!verify_join_gate(ps, &key, &short_proof, &join));
        assert!(!verify_join_gate(ps, &key, &long_proof, &join));
        assert!(!verify_join_gate(
            ps,
            &key,
            &proof,
            &JoinGatePublicInputs {
                link_tag_l: scalar(6),
                ..join
            }
        ));
        assert!(!verify_join_gate(
            ps,
            &key,
            &proof,
            &JoinGatePublicInputs {
                r_e: Bn254Scalar::ZERO,
                ..join
            }
        ));

        let (key, proof) = key_and_proof(&claim.to_fr_vec());
        let key = parse_snarkjs_vkey(&key).unwrap();
        let proof = V2Groth16Proof::from_snarkjs_json(&proof)
            .unwrap()
            .to_proof_bytes();
        assert!(verify_claim_gate(ps, &key, &proof, &claim));
        assert!(!verify_claim_gate(
            ps,
            &key,
            &proof,
            &ClaimGatePublicInputs {
                slot: scalar(0),
                ..claim
            }
        ));
        assert!(!verify_claim_gate(
            ps,
            &key,
            &proof,
            &ClaimGatePublicInputs {
                merkle_root_e: Bn254Scalar::ZERO,
                ..claim
            }
        ));

        let (key, proof) = key_and_proof(&chunk.to_fr_vec());
        let key = parse_snarkjs_vkey(&key).unwrap();
        let proof = V2Groth16Proof::from_snarkjs_json(&proof)
            .unwrap()
            .to_proof_bytes();
        assert!(verify_ban_chunk_gate(ps, &key, &proof, &chunk));
        let mut banned_tag = chunk.banned_tag;
        banned_tag.swap(0, 31);
        assert!(!verify_ban_chunk_gate(
            ps,
            &key,
            &proof,
            &BanChunkPublicInputs {
                banned_tag,
                ..chunk
            }
        ));
        assert!(!verify_ban_chunk_gate(
            ps,
            &key,
            &proof,
            &BanChunkPublicInputs {
                link_tag_l: Bn254Scalar::ZERO,
                ..chunk
            }
        ));

        let member = MemberGatePublicInputs {
            merkle_tree_root: scalar(10),
            nullifier: scalar(20),
            message: scalar(30),
            scope: scalar(40),
        };
        let (key, proof) = key_and_proof(&member.to_fr_vec());
        let key = parse_snarkjs_vkey(&key).unwrap();
        let proof = V2Groth16Proof::from_snarkjs_json(&proof)
            .unwrap()
            .to_proof_bytes();
        assert!(verify_member_gate(ps, &key, &proof, &member));
        assert!(!verify_member_gate(
            ps,
            &key,
            &proof,
            &MemberGatePublicInputs {
                merkle_tree_root: Bn254Scalar::ZERO,
                ..member
            }
        ));
        assert!(!verify_member_gate(
            ps,
            &key,
            &proof,
            &MemberGatePublicInputs {
                nullifier: Bn254Scalar::ZERO,
                ..member
            }
        ));
        assert!(!verify_member_gate(
            ps,
            &key,
            &proof,
            &MemberGatePublicInputs {
                message: scalar(31),
                ..member
            }
        ));
        assert!(!verify_member_gate(ps, &key, &short_proof, &member));
    }
}
