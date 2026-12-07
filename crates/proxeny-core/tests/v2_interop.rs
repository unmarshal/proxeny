use std::sync::LazyLock;

use ark_bn254::{Bn254, Fr};
use ark_groth16::PreparedVerifyingKey;
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::SigningKey;
use light_poseidon::{Poseidon, PoseidonHasher as _};
use proxeny_core::{
    crypto::{DeploymentId, canonical, digest, hash_value},
    groth16 as semaphore,
    protocol::validate_proof_statement,
    v2::{
        crypto as c, groth16 as g, payloads as p, pow, state, state_log as log, tlog,
        types::{
            AdmitKind, AuthSeq, AuthorityGovKind, BanEntry, Bn254Scalar, Ed25519PubKeyBytes,
            Ed25519SigBytes, Epoch, Handle, LogSeq, ModerationKind, PersonaSlot, Sha256Digest,
        },
    },
};
use serde_json::{Value, json};

static FIXTURE: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../interop/v2/vectors.json"
    )))
    .unwrap()
});

#[test]
fn client_invite_derivations() {
    let v = &FIXTURE["invite"];
    let code = string(&v["code"]);
    let d = deployment();
    let e = epoch();
    let hash = c::derive_invite_code_hash(&d, code).unwrap();
    assert_eq!(hash.as_digest().to_hex(), string(&v["hash"]));
    assert_eq!(
        c::derive_invite_wrap_key(&d, e, code).unwrap(),
        bytes(&v["wrapKey"])
    );
    assert_eq!(c::invite_wrap_aad(&d, e, hash.as_digest()), raw(&v["aad"]));
    for invalid in [code.to_uppercase(), code[1..].to_owned()] {
        assert!(c::derive_invite_code_hash(&d, &invalid).is_err());
        assert!(c::derive_invite_wrap_key(&d, e, &invalid).is_err());
    }
}

fn string(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

fn uint(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn raw(value: &Value) -> Vec<u8> {
    hex::decode(string(value)).unwrap()
}

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    raw(value).try_into().unwrap()
}

fn scalar(value: &Value) -> Bn254Scalar {
    Bn254Scalar::from_decimal(string(value)).unwrap()
}

fn hash(value: &Value) -> Sha256Digest {
    Sha256Digest::from_hex(string(value)).unwrap()
}

fn hashes(value: &Value) -> Vec<Sha256Digest> {
    list(value).iter().map(hash).collect()
}

fn deployment() -> DeploymentId {
    string(&FIXTURE["inputs"]["deployment"]).parse().unwrap()
}

fn epoch() -> Epoch {
    Epoch::new(uint(&FIXTURE["inputs"]["epoch"])).unwrap()
}

fn key(name: &str) -> SigningKey {
    SigningKey::from_bytes(&bytes(&FIXTURE["inputs"][name]))
}

fn sig(name: &str) -> Ed25519SigBytes {
    Ed25519SigBytes::from_bytes(bytes(&FIXTURE["preimages"][name]["sig"]))
}

fn lean_imt_root(leaves: &[Fr]) -> Fr {
    let mut level = leaves.to_vec();
    let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(poseidon.hash(&[pair[0], pair[1]]).unwrap());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

#[test]
fn strict_ed25519_consensus() {
    let tests = list(&FIXTURE["speccheck"]);
    assert_eq!(tests.len(), 13);
    for test in tests {
        let pubkey = bytes(&test["pubKey"]);
        let msg = raw(&test["msg"]);
        let signature = bytes(&test["sig"]);
        assert_eq!(
            c::verify_ed25519_strict_bytes(pubkey, &msg, signature),
            test["expected"].as_bool().unwrap(),
            "{}",
            test["name"]
        );
        if string(&test["name"]).starts_with("mixed_order_") {
            assert!(c::is_valid_v2_ed25519_point(pubkey));
            assert!(c::is_valid_v2_ed25519_point(
                signature[..32].try_into().unwrap()
            ));
        }
        if string(&test["name"]).starts_with("noncanonical_prime_") {
            // Confirm canonical reduction mod p is NOT small-order, so rejection proves canonical check.
            let point = CompressedEdwardsY(
                *hex::decode(format!("03{}", "00".repeat(31)))
                    .unwrap()
                    .first_chunk::<32>()
                    .unwrap(),
            )
            .decompress()
            .unwrap();
            assert!(!point.is_small_order());
            assert!(!c::is_valid_v2_ed25519_point(
                if string(&test["name"]).contains("_a_") {
                    pubkey
                } else {
                    signature[..32].try_into().unwrap()
                }
            ));
        }
    }
}

#[test]
fn hierarchy_and_board_secrets() {
    let i = &FIXTURE["inputs"];
    let k = &FIXTURE["keys"];
    let d = deployment();
    let e = epoch();
    let entropy = bytes(&i["entropy"]);
    let board = bytes(&i["boardKey"]);
    let s = c::derive_root_secret_s(&entropy, &d).unwrap();
    let dh = c::deployment_hash(&d);
    let (sk, commitment) = c::derive_epoch_commitment(dh, s, e);
    let (x, y) = c::baby_pbk(sk);
    let dir = c::derive_directory_id(dh, s);
    let dir_members: Vec<_> = list(&k["directoryMembers"])
        .iter()
        .map(|v| scalar(v).to_fr())
        .collect();
    let comm_members: Vec<_> = list(&k["commitmentMembers"])
        .iter()
        .map(|v| scalar(v).to_fr())
        .collect();
    assert_eq!(dir_members.len(), 5);
    assert_eq!(dir_members[3], dir);
    assert_eq!(comm_members.len(), 5);
    assert_eq!(comm_members[3], commitment);
    let persona_bytes = key("personaSeed").verifying_key().to_bytes();
    let persona_pk = Ed25519PubKeyBytes::from_bytes(persona_bytes).unwrap();
    let owner = c::derive_wrap_owner_seed(&entropy, &d, e).unwrap();
    let owner_bytes = SigningKey::from_bytes(&owner).verifying_key().to_bytes();
    let owner_pk = Ed25519PubKeyBytes::from_bytes(owner_bytes).unwrap();
    let epoch_kem_pub: [u8; 1216] = tlog::decode_base64(string(&k["kemPub"]))
        .unwrap()
        .try_into()
        .unwrap();
    let admin_kem_pub: [u8; 1216] = tlog::decode_base64(string(&k["adminKemPub"]))
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(bytes::<32>(&k["personaPk"]), persona_bytes);
    assert_eq!(bytes::<32>(&k["ownerPk"]), owner_bytes);
    assert_eq!(owner, bytes(&k["ownerSeed"]));
    assert_eq!(
        c::derive_epoch_kem_seed(&entropy, &d, e).unwrap(),
        bytes(&k["epochKemSeed"])
    );
    assert_eq!(
        c::derive_admin_kem_seed(&entropy, &d).unwrap(),
        bytes(&k["adminKemSeed"])
    );
    for (actual, expected) in [
        (s, &k["rootS"]),
        (dh, &k["dHash"]),
        (dir, &k["directoryId"]),
        (sk, &k["secretScalar"]),
        (c::derive_epoch_secret_scalar(dh, s, e), &k["secretScalar"]),
        (x, &k["babyPbk"][0]),
        (y, &k["babyPbk"][1]),
        (commitment, &k["commitment"]),
        (lean_imt_root(&dir_members), &k["directoryRoot"]),
        (lean_imt_root(&comm_members), &k["commitmentRoot"]),
        (c::persona_pk_field(&persona_pk), &k["personaPkField"]),
        (
            c::kem_pub_field(c::WrapTarget::Primary {
                kem_pub_e: &epoch_kem_pub,
                wrap_owner_pk_e: &owner_pk,
            }),
            &k["kemPubField"],
        ),
        (
            c::kem_pub_field(c::WrapTarget::Secondary),
            &k["secondaryKemField"],
        ),
        (
            c::derive_persona_tag(dh, s, scalar(&i["tagNonce"]).to_fr()),
            &k["tag"],
        ),
        (
            c::derive_link_tag(dh, s, scalar(&i["joinLinkNonce"]).to_fr()),
            &k["joinL"],
        ),
        (
            c::derive_link_tag(dh, s, scalar(&i["claim0LinkNonce"]).to_fr()),
            &k["claim0L"],
        ),
        (
            c::derive_link_tag(dh, s, scalar(&i["claim1LinkNonce"]).to_fr()),
            &k["claim1L"],
        ),
        (
            c::derive_claim_nullifier(dh, s, e, PersonaSlot::Primary),
            &k["nullifiers"][0],
        ),
        (
            c::derive_claim_nullifier(dh, s, e, PersonaSlot::Secondary),
            &k["nullifiers"][1],
        ),
        (c::ban_sentinel(), &k["banSentinel"]),
    ] {
        assert_eq!(Bn254Scalar::from_fr(actual), scalar(expected));
    }
    assert_ne!(scalar(&k["joinL"]), scalar(&k["claim0L"]));
    assert_ne!(scalar(&k["joinL"]), scalar(&k["claim1L"]));
    assert_ne!(scalar(&k["claim0L"]), scalar(&k["claim1L"]));
    assert_eq!(
        u64::from(c::qr_sas_6digit(
            &d,
            scalar(&k["directoryId"]),
            &admin_kem_pub,
            &bytes::<16>(&i["adminNonce"]),
        )),
        uint(&k["sas"])
    );
    let token = c::derive_read_token(&board, &d, e);
    assert_eq!(token, bytes(&k["readToken"]));
    assert_eq!(c::read_token_hash(&token), hash(&k["readTokenHash"]));
    assert_eq!(
        c::derive_persona_log_key(&board, &d, e).unwrap(),
        bytes(&k["personaLogKey"])
    );
    let wrap_key = c::derive_backchain_wrap_key(&board, &d, e).unwrap();
    assert_eq!(wrap_key, bytes(&k["backchainKey"]));
    let previous = bytes(&i["previousKey"]);
    let wrapped = bytes(&FIXTURE["prev_key_wrap"]);
    assert_eq!(
        c::seal_prev_key_wrap(&wrap_key, &previous, &d, e, bytes(&i["nonce"])).unwrap(),
        wrapped
    );
    assert_eq!(
        c::open_prev_key_wrap(&wrap_key, &wrapped, &d, e).unwrap(),
        previous
    );
    assert!(
        c::open_prev_key_wrap(&wrap_key, &wrapped, &d, Epoch::new(e.get() + 1).unwrap()).is_err()
    );
    assert!(c::open_prev_key_wrap(&wrap_key, &wrapped, &"other".parse().unwrap(), e).is_err());
}

fn ban_entry(value: &Value) -> BanEntry {
    let [nonce, tag] = list(value) else {
        panic!("Expected a ban pair")
    };
    BanEntry {
        tag_nonce: scalar(nonce),
        banned_tag: scalar(tag),
    }
}

#[test]
fn frozen_ban_lists() {
    let cases = list(&FIXTURE["bans"]);
    assert_eq!(cases.len(), 4);
    for (case, size) in cases.iter().zip([0, 16, 17, 50]) {
        let entries: Vec<_> = list(&case["entries"]).iter().map(ban_entry).collect();
        assert_eq!(entries.len(), size);
        for (j, entry) in entries.iter().enumerate() {
            if j == 15 {
                assert_eq!(*entry, BanEntry::tombstone());
            } else {
                let nonce = Fr::from(u64::try_from(j + 1).unwrap());
                assert_eq!(entry.tag_nonce.to_fr(), nonce);
                assert_eq!(
                    entry.banned_tag.to_fr(),
                    c::derive_persona_tag(c::deployment_hash(&deployment()), Fr::from(987), nonce)
                );
            }
        }
        assert_eq!(c::ban_list_digest(&entries), hash(&case["digest"]));
        let (head, tail) = c::pack_ban_chunks(&entries);
        let chunks = list(&case["chunks"]);
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            head.as_slice(),
            list(&chunks[0]).iter().map(ban_entry).collect::<Vec<_>>()
        );
        assert_eq!(tail.len(), list(&chunks[1]).len());
        for (actual, expected) in tail.iter().zip(list(&chunks[1])) {
            assert_eq!(
                actual.as_slice(),
                list(expected).iter().map(ban_entry).collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn canonical_signature_preimages() {
    let d = deployment();
    let e = epoch();
    let k = &FIXTURE["keys"];
    let pk_hash = Sha256Digest::from_hex(&digest(&bytes::<32>(&k["personaPk"]))).unwrap();
    let root = scalar(&k["commitmentRoot"]);
    let seq = LogSeq::new;
    let fill = |byte: u8| Sha256Digest::from_bytes([byte; 32]);
    let preimages = &FIXTURE["preimages"];
    assert_eq!(preimages.as_object().unwrap().len(), 8);
    for (name, signer, actual) in [
        (
            "admission",
            "coordinatorSeed",
            c::admission_cert_preimage(
                &d,
                AdmitKind::DirectQr,
                Sha256Digest::ZERO,
                scalar(&k["directoryId"]),
                e,
                2,
            ),
        ),
        (
            "claim",
            "personaSeed",
            c::persona_claim_sig_preimage(
                &d,
                e,
                PersonaSlot::Primary,
                scalar(&k["claim0L"]),
                scalar(&k["nullifiers"][0]),
                scalar(&k["tag"]),
                scalar(&FIXTURE["inputs"]["tagNonce"]),
                scalar(&k["personaPkField"]),
                scalar(&k["kemPubField"]),
                root,
            ),
        ),
        (
            "name",
            "personaSeed",
            c::persona_name_sig_preimage(&d, pk_hash, seq(4), e, fill(0xa5)),
        ),
        (
            "modAccept",
            "personaSeed",
            c::mod_accept_sig_preimage(&d, pk_hash, fill(0xa6)),
        ),
        (
            "enrollment",
            "coordinatorSeed",
            c::enrollment_seal_sig_preimage(&d, seq(3), e, 2, fill(0xa3), root),
        ),
        (
            "gateway",
            "coordinatorSeed",
            c::gateway_config_sig_preimage(&d, seq(7), [0xa7; 8], fill(0xb7), seq(8)),
        ),
        (
            "poll",
            "coordinatorSeed",
            c::poll_seal_sig_preimage(&d, seq(8), [0xa8; 32], e, 258, fill(0xb8)),
        ),
        (
            "activate",
            "coordinatorSeed",
            c::epoch_activate_sig_preimage(&d, seq(9), e),
        ),
    ] {
        let expected = &preimages[name];
        assert_eq!(actual, expected["value"]);
        assert_eq!(canonical(&actual), raw(&expected["bytes"]));
        assert!(c::verify_ed25519_strict_value(
            key(signer).verifying_key().to_bytes(),
            &actual,
            bytes(&expected["sig"])
        ));
    }
}

fn expected_leaf(class: usize, header: log::LeafHeader) -> log::StateLeaf {
    use log::StateLeaf;
    let k = &FIXTURE["keys"];
    let epoch = epoch();
    let persona_pk = Ed25519PubKeyBytes::from_bytes(bytes(&k["personaPk"])).unwrap();
    let merkle_root_e = scalar(&k["commitmentRoot"]);
    let fill = |byte| Sha256Digest::from_bytes([byte; 32]);
    match class {
        0 => StateLeaf::AuthorityGov {
            header,
            auth_seq: AuthSeq::new((1_u64 << 63) + 1),
            kind: AuthorityGovKind::SetCheckpointKey,
            payload_digest: fill(0xa0),
            nonce: [0xb0; 16],
        },
        1 => StateLeaf::Moderation {
            header,
            epoch,
            kind: ModerationKind::SetHandleBadge,
            payload_digest: fill(0xa1),
            nonce: [0xb1; 16],
        },
        2 => StateLeaf::Admission {
            header,
            admit_kind: AdmitKind::DirectQr,
            directory_id: scalar(&k["directoryId"]),
            cert_digest: Sha256Digest::from_hex(&hash_value(
                &FIXTURE["preimages"]["admission"]["value"],
            ))
            .unwrap(),
        },
        3 => StateLeaf::EnrollmentSeal {
            header,
            epoch,
            batch_count: 2,
            batch_digest: fill(0xa3),
            merkle_root_e,
            coord_sig: sig("enrollment"),
        },
        4 => StateLeaf::PersonaClaim {
            header,
            epoch,
            slot: PersonaSlot::Primary,
            persona_pk,
            tag_nonce: scalar(&FIXTURE["inputs"]["tagNonce"]),
            persona_tag: scalar(&k["tag"]),
            kem_pub_field: scalar(&k["kemPubField"]),
            nullifier: scalar(&k["nullifiers"][0]),
            link_tag_l: scalar(&k["claim0L"]),
            merkle_root_e,
            claim_proof_digest: Sha256Digest::from_hex(&digest(&raw(
                &FIXTURE["gates"][1]["compact"],
            )))
            .unwrap(),
            persona_sig: sig("claim"),
        },
        5 => StateLeaf::PersonaName {
            header,
            persona_pk,
            claim_seq: LogSeq::new(4),
            claim_epoch: epoch,
            ciphertext_digest: fill(0xa5),
            persona_sig: sig("name"),
        },
        6 => StateLeaf::ModAccept {
            header,
            persona_pk_hash: Sha256Digest::from_hex(&digest(persona_pk.as_bytes())).unwrap(),
            mod_signing_pks_digest: fill(0xa6),
            persona_sig: sig("modAccept"),
            mod_sigs_digest: fill(0xb6),
        },
        7 => StateLeaf::GatewayConfig {
            header,
            key_id: [0xa7; 8],
            hpke_config_digest: fill(0xb7),
            valid_from_seq: LogSeq::new(8),
            coord_sig: sig("gateway"),
        },
        8 => StateLeaf::PollSeal {
            header,
            poll_id: [0xa8; 32],
            epoch,
            vote_count: 258,
            sorted_votes_digest: fill(0xb8),
            coord_sig: sig("poll"),
        },
        9 => StateLeaf::EpochActivate {
            header,
            epoch,
            coord_sig: sig("activate"),
        },
        _ => panic!("Unknown leaf class"),
    }
}

#[test]
fn canonical_leaves_and_completeness_chain() {
    let records = list(&FIXTURE["leaves"]);
    assert_eq!(records.len(), 10);
    let mut heads = log::TypeHead::genesis_array();
    let mut prior = None;
    for (index, record) in records.iter().enumerate() {
        let seq = u64::try_from(index).unwrap();
        assert_eq!(uint(&record["class"]), seq);
        let leaf = expected_leaf(
            index,
            log::LeafHeader {
                log_seq: LogSeq::new(seq),
                type_heads_pre: heads,
            },
        );
        let wire = raw(&record["wire"]);
        assert_eq!(
            wire.len(),
            [546, 546, 554, 629, 818, 633, 649, 601, 629, 561][index]
        );
        assert_eq!(log::encode_state_leaf(&leaf), wire);
        assert_eq!(log::decode_state_leaf(&wire).unwrap(), leaf);
        assert_eq!(log::state_leaf_hash(&leaf), hash(&record["hash"]));
        if let Some(prev) = &prior {
            log::verify_adjacent_step(prev, &leaf).unwrap();
            let mut broken = wire;
            broken[25] ^= 1;
            let bad_leaf = log::decode_state_leaf(&broken).unwrap();
            assert!(log::verify_adjacent_step(prev, &bad_leaf).is_err());
        }
        heads = log::step_type_heads(&heads, &leaf).unwrap();
        prior = Some(leaf);
    }
    assert_eq!(list(&FIXTURE["finalHeads"]).len(), heads.len());
    for (actual, expected) in heads.iter().zip(list(&FIXTURE["finalHeads"])) {
        assert_eq!(actual.count.to_string(), string(&expected["count"]));
        assert_eq!(actual.last_seq.to_string(), string(&expected["lastSeq"]));
        assert_eq!(actual.chain_hash, hash(&expected["chainHash"]));
    }
    for bad in list(&FIXTURE["reject"]["leaves"]) {
        assert!(
            log::decode_state_leaf(&raw(&bad["wire"])).is_err(),
            "Expected leaf decode rejection for {}",
            bad["name"]
        );
    }
}

#[test]
fn merkle_prefixes_and_paths() {
    let leaves: Vec<_> = list(&FIXTURE["leaves"])
        .iter()
        .map(|l| tlog::rfc6962_leaf_hash(&raw(&l["wire"])))
        .collect();
    let roots = hashes(&FIXTURE["roots"]);
    assert_eq!(roots.len(), leaves.len() + 1);
    assert_eq!(roots[0], tlog::EMPTY_TREE_ROOT);
    assert!(tlog::verify_consistency(0, &Sha256Digest::ZERO, 10, &roots[10], &[]).is_err());
    for (size, root) in roots.iter().enumerate() {
        assert_eq!(tlog::rfc6962_merkle_root(&leaves[..size]), *root);
    }
    let inclusion = list(&FIXTURE["inclusion"]);
    assert_eq!(inclusion.len(), leaves.len());
    for (j, expected) in inclusion.iter().enumerate() {
        let index = u64::try_from(j).unwrap();
        let mut proof = hashes(expected);
        assert_eq!(tlog::prove_inclusion(&leaves, index).unwrap(), proof);
        tlog::verify_inclusion(&leaves[j], index, 10, &roots[10], &proof).unwrap();
        proof[0] = Sha256Digest::ZERO;
        assert!(tlog::verify_inclusion(&leaves[j], index, 10, &roots[10], &proof).is_err());
    }
    for case in list(&FIXTURE["consistency"]) {
        let old = uint(&case["old"]);
        let size = uint(&case["size"]);
        let m = usize::try_from(old).unwrap();
        let n = usize::try_from(size).unwrap();
        let mut proof = hashes(&case["proof"]);
        assert_eq!(tlog::prove_consistency(&leaves[..n], old).unwrap(), proof);
        tlog::verify_consistency(old, &roots[m], size, &roots[n], &proof).unwrap();
        if let Some(first) = proof.first_mut() {
            *first = Sha256Digest::ZERO;
        } else {
            proof.push(Sha256Digest::ZERO);
        }
        assert!(tlog::verify_consistency(old, &roots[m], size, &roots[n], &proof).is_err());
    }
}

#[test]
fn checkpoints_witnesses_and_tiles() {
    let c = &FIXTURE["checkpoint"];
    let note = tlog::parse_signed_note(string(&c["text"])).unwrap();
    let body = tlog::CheckpointBody::parse_body(&note.body).unwrap();
    assert_eq!(note.body, string(&c["body"]));
    assert_eq!(body.format_body(), note.body);
    assert_eq!(body.origin, deployment().as_str());
    assert_eq!(body.tree_size, 10);
    assert_eq!(body.root_hash, hash(&FIXTURE["roots"][10]));
    assert_eq!(tlog::format_signed_note(&note), string(&c["text"]));

    let coordinator = key("coordinatorSeed");
    let witness1 = key("witnessSeed");
    let witness2 = key("witness2Seed");
    let timestamps: Vec<u64> = list(&c["timestamps"])
        .iter()
        .map(|ts| string(ts).parse().unwrap())
        .collect();
    let log_sig = tlog::sign_checkpoint_ed25519(&body.origin, &coordinator, &body);
    let witness1_sig =
        tlog::sign_cosignature_v1("witness.example", &witness1, timestamps[0], &body);
    let witness2_sig =
        tlog::sign_cosignature_v1("witness2.example", &witness2, timestamps[1], &body);
    assert_eq!(note.signatures, [log_sig, witness1_sig, witness2_sig]);
    assert_eq!(list(&c["signatures"]).len(), 3);
    for (line, expected) in note.signatures.iter().zip(list(&c["signatures"])) {
        assert_eq!(line.name, string(&expected["name"]));
        assert_eq!(line.key_id, bytes(&expected["keyId"]));
        assert_eq!(line.signature, raw(&expected["signature"]));
    }

    let coord_pk = Ed25519PubKeyBytes::from_bytes(coordinator.verifying_key().to_bytes()).unwrap();
    let w1_pk = Ed25519PubKeyBytes::from_bytes(witness1.verifying_key().to_bytes()).unwrap();
    let w2_pk = Ed25519PubKeyBytes::from_bytes(witness2.verifying_key().to_bytes()).unwrap();
    let witness_keys = [
        tlog::WitnessKey {
            name: "witness.example",
            pub_key: w1_pk,
        },
        tlog::WitnessKey {
            name: "witness2.example",
            pub_key: w2_pk,
        },
    ];
    let verified = tlog::verify_witnessed_checkpoint(
        &note,
        deployment().as_str(),
        &coord_pk,
        &witness_keys,
        2,
    )
    .unwrap();
    assert_eq!(verified.cosignatures.len(), 2);
    assert!(
        tlog::verify_witnessed_checkpoint(
            &note,
            deployment().as_str(),
            &coord_pk,
            &witness_keys,
            3
        )
        .is_err()
    );

    let log_line = &note.signatures[0];
    let witness_line = &note.signatures[1];
    assert!(tlog::verify_checkpoint_ed25519(
        &body.origin,
        &coord_pk,
        &body,
        log_line
    ));
    let mut changed = body.clone();
    changed.tree_size += 1;
    assert!(!tlog::verify_checkpoint_ed25519(
        &body.origin,
        &coord_pk,
        &changed,
        log_line
    ));
    let mut changed = witness_line.clone();
    changed.signature[0] ^= 1;
    assert_eq!(
        tlog::verify_cosignature_v1("witness.example", &w1_pk, &body, &changed),
        None
    );
    for t in list(&FIXTURE["tiles"]) {
        let level = u8::try_from(uint(&t["level"])).unwrap();
        let index = string(&t["index"]).parse().unwrap();
        let width = t["width"].as_u64().map(|w| u16::try_from(w).unwrap());
        assert_eq!(
            tlog::tile_path(level, index, width).unwrap(),
            string(&t["path"])
        );
    }
    for bad in list(&FIXTURE["reject"]["notes"]) {
        assert!(
            tlog::parse_signed_note(string(&bad["text"])).is_err(),
            "Expected signed note rejection for {}",
            bad["name"]
        );
    }
}

#[test]
fn semaphore_scalar_adapter() {
    let p = &FIXTURE["semaphore"];
    let root = string(&FIXTURE["keys"]["commitmentRoot"]);
    let message = "1234567";
    let scope = "7654321";
    let statement = validate_proof_statement(p, root, scope, message).unwrap();
    assert!(semaphore::verify(
        statement.root,
        statement.nullifier,
        message,
        scope,
        statement.points
    ));
    assert!(!semaphore::verify(
        Fr::from(0),
        statement.nullifier,
        message,
        scope,
        statement.points
    ));
    assert!(!semaphore::verify(
        statement.root,
        statement.nullifier,
        "1234568",
        scope,
        statement.points
    ));
}

fn verify_gate_statement(
    index: usize,
    vk: &PreparedVerifyingKey<Bn254>,
    proof: &g::V2Groth16Proof,
) -> Vec<Fr> {
    let k = &FIXTURE["keys"];
    let d_hash = scalar(&k["dHash"]);
    let epoch = Bn254Scalar::from_fr(Fr::from(epoch().get()));
    let entries: Vec<_> = list(&FIXTURE["bans"][2]["entries"])
        .iter()
        .map(ban_entry)
        .collect();
    let (primary, tail) = c::pack_ban_chunks(&entries);
    let packed_tag_nonce = primary.map(|p| p.tag_nonce);
    let banned_tag = primary.map(|p| p.banned_tag);
    match index {
        0 => {
            let inputs = g::JoinGatePublicInputs {
                d_hash,
                epoch,
                r_e: scalar(&k["directoryRoot"]),
                c_e: scalar(&k["commitment"]),
                link_tag_l: scalar(&k["joinL"]),
                packed_tag_nonce,
                banned_tag,
            };
            assert!(g::verify_join_gate(vk, proof, &inputs));
            assert!(!g::verify_join_gate(
                vk,
                proof,
                &g::JoinGatePublicInputs {
                    r_e: Bn254Scalar::ZERO,
                    ..inputs
                }
            ));
            inputs.to_fr_vec()
        }
        1 | 2 => {
            let slot = index - 1;
            let link_tag_l = if slot == 0 {
                scalar(&k["claim0L"])
            } else {
                scalar(&k["claim1L"])
            };
            let inputs = g::ClaimGatePublicInputs {
                d_hash,
                epoch,
                slot: Bn254Scalar::from_fr(Fr::from(u64::try_from(slot).unwrap())),
                merkle_root_e: scalar(&k["commitmentRoot"]),
                tag_nonce: scalar(&FIXTURE["inputs"]["tagNonce"]),
                persona_tag: scalar(&k["tag"]),
                persona_pk_field: scalar(&k["personaPkField"]),
                kem_pub_field: if slot == 0 {
                    scalar(&k["kemPubField"])
                } else {
                    Bn254Scalar::ZERO
                },
                nullifier: scalar(&k["nullifiers"][slot]),
                link_tag_l,
                packed_tag_nonce,
                banned_tag,
            };
            assert!(g::verify_claim_gate(vk, proof, &inputs));
            assert!(!g::verify_claim_gate(
                vk,
                proof,
                &g::ClaimGatePublicInputs {
                    merkle_root_e: Bn254Scalar::ZERO,
                    ..inputs
                }
            ));
            inputs.to_fr_vec()
        }
        3 => {
            let inputs = g::BanChunkPublicInputs {
                d_hash,
                link_tag_l: scalar(&k["joinL"]),
                packed_tag_nonce: tail[0].map(|p| p.tag_nonce),
                banned_tag: tail[0].map(|p| p.banned_tag),
            };
            assert!(g::verify_ban_chunk_gate(vk, proof, &inputs));
            inputs.to_fr_vec()
        }
        _ => panic!("Unknown gate"),
    }
}

#[test]
fn gate_proofs_bind_wire_order_and_public_inputs() {
    let gates = list(&FIXTURE["gates"]);
    assert_eq!(gates.len(), 4);
    for (j, gate) in gates.iter().enumerate() {
        let name = string(&gate["name"]);
        assert_eq!(
            name,
            ["join_gate", "claim_gate", "claim_gate", "ban_chunk_gate"][j]
        );
        assert_eq!(
            p::canonical_json_digest(&FIXTURE["vkeys"][name])
                .unwrap()
                .to_hex(),
            string(&FIXTURE["vkeyDigests"][name])
        );
        let vk = g::parse_snarkjs_vkey(&FIXTURE["vkeys"][name]).unwrap();
        let proof = g::V2Groth16Proof::from_snarkjs_json(&gate["proof"]).unwrap();
        let mut compact = bytes(&gate["compact"]);
        assert_eq!(proof.to_bytes(), compact);
        assert_eq!(g::V2Groth16Proof::from_bytes(&compact).unwrap(), proof);
        let mut signals = verify_gate_statement(j, &vk, &proof);
        let expected: Vec<_> = list(&gate["publicSignals"])
            .iter()
            .map(|s| scalar(s).to_fr())
            .collect();
        assert_eq!(signals, expected);
        // Replace C with another valid G1 point. Parsing succeeds, pairing fails.
        let other = raw(&gates[(j + 1) % gates.len()]["compact"]);
        compact[192..].copy_from_slice(&other[192..]);
        let tampered = g::V2Groth16Proof::from_bytes(&compact).unwrap();
        assert!(!g::verify_v2_proof(&vk, &tampered, &signals));
        let field = if name == "claim_gate" { 7 } else { 1 };
        signals[field] += Fr::from(1);
        assert!(!g::verify_v2_proof(&vk, &proof, &signals));
    }

    for bad_vk in list(&FIXTURE["reject"]["groth16"]["degenerateVkeys"]) {
        assert!(
            g::parse_snarkjs_vkey(&bad_vk["vkey"]).is_err(),
            "Expected degenerate vkey rejection for {}",
            bad_vk["name"]
        );
    }
    let forged = &FIXTURE["reject"]["groth16"]["forgedProof"];
    let vk = g::parse_snarkjs_vkey(&FIXTURE["vkeys"][string(&forged["gate"])]).unwrap();
    let proof = g::V2Groth16Proof::from_snarkjs_json(&forged["proof"]).unwrap();
    let signals: Vec<_> = list(&forged["publicSignals"])
        .iter()
        .map(|s| scalar(s).to_fr())
        .collect();
    assert!(!g::verify_v2_proof(&vk, &proof, &signals));
}

#[test]
fn sorted_objects_and_handles() {
    let object = &FIXTURE["canonicalObject"];
    assert_eq!(
        p::canonical_json_bytes(object).unwrap(),
        br#"{"a":false,"items":[{"a":1,"z":2},"first",{"nested":{"a":4,"b":3}}],"z":"last"}"#
    );
    assert_eq!(
        p::canonical_json_digest(object).unwrap(),
        hash(&FIXTURE["canonicalObjectDigest"])
    );
    let non_bmp = &FIXTURE["canonicalNonBmpObject"];
    assert_eq!(
        p::canonical_json_bytes(non_bmp).unwrap(),
        "{\"\u{E000}\":1,\"\u{10000}\":{\"10\":10,\"2\":2}}".as_bytes()
    );
    assert_eq!(
        p::canonical_json_digest(non_bmp).unwrap(),
        hash(&FIXTURE["canonicalNonBmpDigest"])
    );
    for case in list(&FIXTURE["handles"]["valid"]) {
        assert_eq!(
            Handle::parse(string(&case["raw"])).unwrap().as_str(),
            string(&case["handle"])
        );
    }
    for case in list(&FIXTURE["handles"]["invalid"]) {
        assert!(case.as_str().and_then(|s| Handle::parse(s).ok()).is_none());
    }
}

fn persona_hash() -> Sha256Digest {
    Sha256Digest::from_hex(&digest(&raw(&FIXTURE["keys"]["personaPk"]))).unwrap()
}

#[test]
fn persona_name_aead_outcomes() {
    let n = &FIXTURE["personaNameAead"];
    let key = bytes(&n["key"]);
    assert_eq!(key, bytes(&FIXTURE["keys"]["personaLogKey"]));
    let d = deployment();
    let e = epoch();
    let seq = LogSeq::new(4);
    let pk = persona_hash();
    let handle = Handle::parse(string(&n["raw"])).unwrap();
    assert_eq!(handle.as_str(), string(&n["handle"]));
    let sealed = c::seal_persona_name(
        &key,
        &handle,
        &d,
        e,
        seq,
        &pk,
        bytes(&FIXTURE["inputs"]["nonce"]),
    )
    .unwrap();
    assert_eq!(sealed, raw(&n["ciphertext"]));
    assert_eq!(c::persona_name_aad(&d, e, seq, &pk), raw(&n["aad"]));
    let open = |key, raw: &[u8], digest| c::open_persona_name(key, raw, &digest, &d, e, seq, &pk);
    let good = hash(&n["digest"]);
    let wrong_key = bytes(&n["wrongKey"]);
    assert_eq!(
        open(&key, &sealed, good).unwrap(),
        c::NameDecryption::Valid(handle)
    );
    assert_eq!(
        open(&wrong_key, &sealed, good).unwrap(),
        c::NameDecryption::Undecryptable
    );
    let invalid = raw(&n["invalidCiphertext"]);
    assert_eq!(
        open(&key, &invalid, hash(&n["invalidDigest"])).unwrap(),
        c::NameDecryption::InvalidHandle
    );
    assert!(open(&wrong_key, &invalid, hash(&n["mismatchedDigest"])).is_err());
}

#[test]
fn proof_of_work_hashes_routes_and_expiry() {
    for (case, scope) in [
        (&FIXTURE["pow"]["proofGate"], pow::PowScope::ProofSubmit),
        (&FIXTURE["pow"]["wrapsFetch"], pow::PowScope::WrapsFetch),
        (&FIXTURE["pow"]["blobFetch"], pow::PowScope::BlobFetch),
    ] {
        let s: pow::PowSubmission = serde_json::from_value(case["submission"].clone()).unwrap();
        let (bucket, binding, seconds, window) = match s.target {
            pow::PowTarget::ProofGate {
                hour_bucket,
                link_tag_l,
            } => (
                hour_bucket,
                link_tag_l.to_decimal(),
                pow::PROOF_BUCKET_SECS,
                2,
            ),
            pow::PowTarget::WrapsFetch {
                minute_bucket,
                client_nonce,
            } => (
                minute_bucket,
                hex::encode(client_nonce),
                pow::WRAP_BUCKET_SECS,
                5,
            ),
        };
        let work = json!([
            "proxeny-pow-v2",
            deployment().as_str(),
            epoch().get().to_string(),
            scope.as_str(),
            bucket.to_string(),
            binding,
            s.bits.to_string(),
            s.solution_nonce.to_string()
        ]);
        assert_eq!(hash_value(&work), string(&case["workHash"]));
        assert_eq!(s.bits, pow::MIN_POW_BITS);
        let first = uint(&case["nowSecs"]);
        let expiry = string(&case["expiresAtSecs"]).parse::<u64>().unwrap();
        assert_eq!(first, bucket * seconds);
        assert_eq!(expiry, (bucket + window) * seconds);
        let verify = |sub: &pow::PowSubmission, bits, now| {
            pow::verify_pow_submission(sub, &deployment(), epoch(), scope, bits, now)
        };
        for now in [first, expiry - 1] {
            let verified = verify(&s, 18, now).unwrap();
            assert_eq!(verified.pow_id, hash(&case["powId"]));
            assert_eq!(verified.expires_at_secs, expiry);
            assert_eq!(verified.bits, 18);
            assert_eq!(verified.scope, scope);
        }
        assert!(verify(&s, 18, first - 1).is_err());
        assert!(verify(&s, 18, expiry).is_err());
        for bits in [17, 19, 25] {
            assert!(verify(&s, bits, first).is_err());
        }
        let previous = pow::PowSubmission {
            solution_nonce: s.solution_nonce - 1,
            ..s
        };
        assert!(verify(&previous, 18, first).is_err());
    }
}

fn verified_blob<T: p::VerifiedJsonPayload + serde::Serialize>(name: &str) -> T {
    let record = &FIXTURE["blobDigests"][name];
    let wire = p::canonical_json_bytes(&record["value"]).unwrap();
    let expected = hash(&record["digest"]);
    let blob: T = p::decode_verified_json_payload(&wire, &expected).unwrap();
    assert_eq!(p::canonical_json_digest(&blob).unwrap(), expected);
    blob
}

fn check_membership_proof(
    proof: &g::V2Groth16Proof,
    root: Bn254Scalar,
    nullifier: Bn254Scalar,
    message: &str,
    scope: &str,
) {
    state::verify_semaphore_proof(root, nullifier, message, scope, proof).unwrap();
    assert!(state::verify_semaphore_proof(root, nullifier, scope, message, proof).is_err());
}

#[test]
fn content_addressed_companions() {
    let blobs = &FIXTURE["blobDigests"];
    let _gov: p::AuthorityGovRecord = verified_blob("authorityGovRecord");
    let _moderation: p::ModerationPayload = verified_blob("moderationPayload");
    let poll: p::PollSealBlob = verified_blob("pollSeal");
    assert_eq!(poll.sorted_votes.len(), 2);
    for vote in &poll.sorted_votes {
        let (message, scope) = state::poll_vote_statement(&deployment(), vote);
        check_membership_proof(
            &vote.semaphore_proof,
            vote.merkle_root_e_p,
            vote.nullifier,
            &message,
            &scope,
        );
    }
    let vote = &poll.sorted_votes[0];
    assert_eq!(
        serde_json::to_value(vote).unwrap(),
        blobs["voteRecord"]["value"]
    );
    assert_eq!(
        p::canonical_json_digest(vote).unwrap(),
        hash(&blobs["voteRecord"]["digest"])
    );
    let batch: p::WrapBatchBlob = verified_blob("wrapBatch");
    let p::WrapBatchAuth::Member {
        batch_slot,
        merkle_root_e,
        nullifier,
        semaphore_proof,
    } = &batch.auth
    else {
        panic!("Expected member batch")
    };
    let scope = p::wrap_batch_scope_decimal(&deployment(), epoch(), *batch_slot).unwrap();
    let message =
        p::wrap_batch_message_decimal(&deployment(), epoch(), &batch.records_digest().unwrap());
    check_membership_proof(
        semaphore_proof,
        *merkle_root_e,
        *nullifier,
        &message,
        &scope,
    );
    assert_eq!(batch.records.len(), 1);
    assert_eq!(
        serde_json::to_value(&batch.records[0]).unwrap(),
        blobs["wrapRecord"]["value"]
    );
    assert_eq!(
        p::wrap_record_digest(&batch.records[0]).unwrap(),
        hash(&blobs["wrapRecord"]["digest"])
    );
    let enrollment: p::EnrollmentSealBlob = verified_blob("enrollmentSeal");
    let bans: Vec<_> = list(&FIXTURE["bans"][2]["entries"])
        .iter()
        .map(ban_entry)
        .collect();
    let vk = |name: &str| g::parse_snarkjs_vkey(&FIXTURE["vkeys"][name]).unwrap();
    let chunk_key = vk("ban_chunk_gate");
    assert_eq!(enrollment.records().len(), 1);
    enrollment.records()[0]
        .verify_proofs(epoch(), &deployment(), &bans, &vk("join_gate"), &chunk_key)
        .unwrap();
    let claim: p::PersonaClaimProofBlob = verified_blob("personaClaimProof");
    let mut leaf = log::decode_state_leaf(&raw(&FIXTURE["leaves"][4]["wire"])).unwrap();
    let log::StateLeaf::PersonaClaim {
        claim_proof_digest, ..
    } = &mut leaf
    else {
        panic!("Expected claim leaf")
    };
    *claim_proof_digest = hash(&blobs["personaClaimProof"]["digest"]);
    claim
        .verify_claim(&deployment(), &leaf, &bans, &vk("claim_gate"), &chunk_key)
        .unwrap();
}

#[test]
fn milestone_two_preimages() {
    let d = deployment();
    let e = epoch();
    let k = &FIXTURE["keys"];
    let pre = &FIXTURE["m2Preimages"];
    let blobs = &FIXTURE["blobDigests"];
    let auth = AuthSeq::new(12);
    let previous = AuthSeq::new(11);
    let nonce = bytes(&FIXTURE["inputs"]["adminNonce"]);
    let seq = LogSeq::new(4);
    let kem = scalar(&k["kemPubField"]);
    let set: p::AdminSetConfig =
        serde_json::from_value(FIXTURE["proposedAdminSet"].clone()).unwrap();
    let gov = p::authority_gov_sig_preimage(
        &d,
        AuthorityGovKind::SetCheckpointKey,
        auth,
        previous,
        hash(&blobs["authorityGovRecord"]["digest"]),
    );
    assert_eq!(gov, pre["gov"]);
    assert_eq!(
        state::migration_origin_preimage(&gov, "next.example"),
        pre["migrationOrigin"]
    );
    assert_eq!(
        p::moderation_sig_preimage(
            &d,
            e,
            ModerationKind::HideObject,
            p::ModerationActorRole::BoundModerator,
            hash(&blobs["moderationPayload"]["digest"]),
            &nonce
        ),
        pre["moderation"]
    );
    assert_eq!(
        p::ban_cert_preimage(&d, e, seq, scalar(&k["tag"]), persona_hash(), 3),
        pre["banCert"]
    );
    assert_eq!(
        p::recovery_propose_sig_preimage(&d, previous, &nonce, &set, 1_800_000_000).unwrap(),
        pre["recoveryPropose"]
    );
    let batch: p::WrapBatchBlob = verified_blob("wrapBatch");
    let records_digest = batch.records_digest().unwrap();
    assert_eq!(
        p::admin_wrap_batch_sig_preimage(&d, e, auth, &nonce, &records_digest),
        pre["adminWrapBatch"]
    );
    assert_eq!(
        p::wrap_batch_scope_decimal(&d, e, 15).unwrap(),
        string(&pre["wrapBatchScope"])
    );
    assert!(p::wrap_batch_scope_decimal(&d, e, 16).is_err());
    assert_eq!(
        p::wrap_batch_message_decimal(&d, e, &records_digest),
        string(&pre["wrapBatchMessage"])
    );
    assert_eq!(p::key_wrap_aad(&d, e, seq, kem), raw(&pre["keyWrapAad"]));
    assert_eq!(
        p::admin_key_wrap_aad(&d, e, 0, &set.members()[0].admin_kem_pub),
        raw(&pre["adminKeyWrapAad"])
    );
    assert_eq!(
        p::wrap_delete_sig_preimage(
            &d,
            e,
            seq,
            kem,
            &p::wrap_record_digest(&batch.records[0]).unwrap()
        ),
        pre["wrapDelete"]
    );
    assert_eq!(
        p::epoch_key_commit_e(&d, e, &bytes(&FIXTURE["inputs"]["boardKey"])),
        hash(&pre["epochKeyCommit"])
    );
    let note = state::EpochAuditNote {
        type_heads: std::array::from_fn(|i| {
            let h = &FIXTURE["finalHeads"][i];
            log::TypeHead {
                count: string(&h["count"]).parse().unwrap(),
                last_seq: string(&h["lastSeq"]).parse().unwrap(),
                chain_hash: hash(&h["chainHash"]),
            }
        }),
        r_base_root: scalar(&k["directoryRoot"]),
        next_open_deadline_secs: 1_800_003_600,
        mode: state::EmergencyMode::Emergency,
    };
    assert_eq!(note.digest().unwrap(), hash(&pre["epochAuditNote"]));
    let vote: p::VoteRecord = serde_json::from_value(blobs["voteRecord"]["value"].clone()).unwrap();
    assert_eq!(
        json!(state::poll_vote_statement(&d, &vote)),
        pre["pollVoteStatement"]
    );
}

#[test]
fn duplicate_claim_keeps_nullifier_and_changes_only_link_tag() {
    let extra = &FIXTURE["extraProofs"]["claim0DuplicateNullifier"];
    assert_eq!(extra["name"], "claim_gate");
    let k = &FIXTURE["keys"];
    let fresh = Bn254Scalar::from_fr(c::derive_link_tag(
        scalar(&k["dHash"]).to_fr(),
        scalar(&k["rootS"]).to_fr(),
        scalar(&extra["linkNonce"]).to_fr(),
    ));
    for key in ["claim0L", "claim1L", "joinL"] {
        assert_ne!(fresh, scalar(&k[key]));
    }
    let original: p::PersonaClaimProofBlob = verified_blob("personaClaimProof");
    let inputs = g::ClaimGatePublicInputs {
        link_tag_l: fresh,
        ..original.claim_gate_inputs
    };
    let signals: Vec<_> = list(&extra["publicSignals"])
        .iter()
        .map(|v| scalar(v).to_fr())
        .collect();
    assert_eq!(signals, inputs.to_fr_vec());
    let mut expected = FIXTURE["gates"][1]["publicSignals"].clone();
    expected[9] = json!(fresh);
    assert_eq!(extra["publicSignals"], expected);
    let proof = g::V2Groth16Proof::from_snarkjs_json(&extra["proof"]).unwrap();
    assert_eq!(proof.to_bytes(), bytes(&extra["compact"]));
    let vk = g::parse_snarkjs_vkey(&FIXTURE["vkeys"]["claim_gate"]).unwrap();
    assert!(g::verify_claim_gate(&vk, &proof, &inputs));
    let chunks: Vec<p::BanChunkBlob> = serde_json::from_value(extra["ban_chunks"].clone()).unwrap();
    assert_eq!(chunks.len(), 1);
    let tail = &original.ban_chunks[0].entries;
    let inputs = chunks[0]
        .to_ban_chunk_inputs(&deployment(), fresh, 1, tail)
        .unwrap();
    let vk = g::parse_snarkjs_vkey(&FIXTURE["vkeys"]["ban_chunk_gate"]).unwrap();
    assert!(g::verify_ban_chunk_gate(&vk, &chunks[0].proof, &inputs));
}

#[test]
fn recipient_opens_the_mint_epoch_board_key_with_the_invite_code() {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let code = string(&FIXTURE["invite"]["code"]);
    let id = deployment();
    let mint = epoch();
    let hash = c::derive_invite_code_hash(&id, code).unwrap();
    let key = c::derive_invite_wrap_key(&id, mint, code).unwrap();
    let aad = c::invite_wrap_aad(&id, mint, hash.as_digest());
    let wire: String =
        serde_json::from_str(include_str!("../fixtures/v2-invite-wrap.json")).unwrap();
    let mut bytes = hex::decode(wire).unwrap();
    let (nonce, sealed) = bytes.split_at_mut(12);
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
    let board = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).unwrap(),
            Aad::from(aad),
            sealed,
        )
        .unwrap();
    assert_eq!(hex::encode(board), string(&FIXTURE["inputs"]["boardKey"]));
}
