use super::*;
use crate::v2::service::admissions::{Handoff, Invite, migration_signing_value};
use proxeny_core::v2::pow::CallerCredential;

pub(super) fn cert(code: AdmissionCode, dir: &str) -> AdmissionCertPayload {
    let g = config();
    let epoch = Epoch::new(1).unwrap();
    let kind = match code {
        AdmissionCode::DirectQr => AdmitKind::DirectQr,
        AdmissionCode::Invite(_) => AdmitKind::InviteClaim,
    };
    let id = Bn254Scalar::from_decimal(dir).unwrap();
    let value = c::admission_cert_preimage(&g.deployment_id, kind, code.digest(), id, epoch, 2);
    AdmissionCertPayload {
        admit_kind: kind,
        code_hash_or_zero: code,
        directory_id_hash: id,
        e_mint: epoch,
        valid_epochs: 2,
        admin_pk: pk(1),
        admin_sig: sig(1, &value),
        bearer_pk: None,
        bearer_sig: None,
    }
}

fn code_hash(secret: &[u8]) -> NonZeroSha256 {
    NonZeroSha256::new(digest(secret).unwrap()).unwrap()
}

fn invite(node: &V2Node, secret: &[u8]) -> AdmissionCertPayload {
    let hash = code_hash(secret);
    let invite = Invite {
        code_hash: hash,
        e_mint: Epoch::new(1).unwrap(),
        valid_epochs: 2,
        wrapped_board_key: b"opaque invite wrap",
    };
    let signature = indexed(&invite.signing_value(&config().deployment_id).unwrap());
    node.create_invite(&invite, &signature).unwrap();
    cert(AdmissionCode::Invite(hash), "5")
}

mod concurrent;
mod handoffs;
mod migration;

#[test]
fn invite_retry_checks_certificate_and_directory_then_ack_erases_wrap() {
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let secret = b"one-time-code";
    let certificate = invite(&node, secret);
    assert!(wal_contains(&node, b"opaque invite wrap"));
    node.claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), &certificate)
        .unwrap();
    drop(node);
    let node = dir.reopen(&g.deployment_id).unwrap();
    assert_eq!(
        node.claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), &certificate)
            .unwrap()
            .wrapped_board_key,
        b"opaque invite wrap"
    );
    rejected(
        node.claim_invite_at(
            Epoch::new(1).unwrap(),
            code_hash(secret),
            &cert(certificate.code_hash_or_zero, "6"),
        ),
        409,
        "Invite already claimed",
    );
    NOW.set(135);
    assert_eq!(head(&node).tree_size, 1);
    node.ack_invite_at(
        Epoch::new(1).unwrap(),
        code_hash(secret),
        certificate.directory_id_hash,
        canonical_json_digest(&certificate).unwrap(),
    )
    .unwrap();
    assert!(!wal_contains(&node, b"opaque invite wrap"));
    assert_eq!(
        fs::metadata(node.db_path().with_extension("db-wal"))
            .unwrap()
            .len(),
        0
    );
    rejected(
        node.claim_invite_at(Epoch::new(1).unwrap(), code_hash(secret), &certificate),
        410,
        "Invite wrap expired or acknowledged",
    );
}

fn wal_contains(node: &V2Node, bytes: &[u8]) -> bool {
    fs::read(node.db_path().with_extension("db-wal"))
        .unwrap()
        .windows(bytes.len())
        .any(|w| w == bytes)
}

#[test]
fn admission_guards_bind_mint_epoch_kind_and_validity() {
    let dir = Dir::new();
    let g = config();
    let node = dir.node(&g);
    let secret = b"test invite validity";
    let certificate = invite(&node, secret);
    let hash = code_hash(secret);
    let one = Epoch::new(1).unwrap();
    let two = Epoch::new(2).unwrap();
    rejected(
        node.claim_invite_at(two, hash, &certificate),
        400,
        "Wrong admission epoch",
    );
    let mut wrong = cert(AdmissionCode::Invite(hash), "5");
    wrong.e_mint = two;
    rejected(
        node.claim_invite_at(two, hash, &wrong),
        400,
        "Admission validity differs from invite",
    );
    wrong.e_mint = one;
    wrong.valid_epochs = 1;
    rejected(
        node.claim_invite_at(one, hash, &wrong),
        400,
        "Admission validity differs from invite",
    );
    let empty = Invite {
        code_hash: hash,
        e_mint: one,
        valid_epochs: 0,
        wrapped_board_key: b"wrapped",
    };
    rejected(
        node.create_invite(
            &empty,
            &indexed(&empty.signing_value(&g.deployment_id).unwrap()),
        ),
        400,
        "Empty invite validity window",
    );
    let wrap = Handoff {
        key_hash: digest(b"direct").unwrap(),
        wrapped_board_key: b"bytes",
    };
    rejected(
        node.direct_admit(
            &certificate,
            &wrap,
            &indexed(
                &wrap
                    .direct_signing_value(&g.deployment_id, &certificate)
                    .unwrap(),
            ),
        ),
        400,
        "Expected a direct admission",
    );
    open_epoch(&node, one, Bn254Scalar::ZERO);
    let wrong_mint = Invite {
        e_mint: two,
        valid_epochs: 2,
        ..empty
    };
    rejected(
        node.create_invite(
            &wrong_mint,
            &indexed(&wrong_mint.signing_value(&g.deployment_id).unwrap()),
        ),
        400,
        "Invite mint epoch differs from live epoch",
    );
    node.claim_invite_at(one, hash, &certificate).unwrap();
}
