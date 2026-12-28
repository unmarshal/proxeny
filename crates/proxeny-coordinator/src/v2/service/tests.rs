use super::*;
use axum::http::StatusCode;
use proxeny_core::{
    crypto::{Mldsa65SigningKey, sign_value},
    v2::{
        crypto as c,
        payloads::*,
        state::{EmergencyMode, EpochAuditNote, GenesisConfig, GovAuthorization},
        tlog,
        types::*,
    },
};
use std::{cell::Cell, fs, sync::LazyLock};
mod admissions;
mod durability;
mod enrollment;

static VECTORS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../../interop/v2/vectors.json")).unwrap()
});
static KEYS: LazyLock<Arc<PreparedV2VerifyingKeys>> = LazyLock::new(|| {
    let keys = &VECTORS["vkeys"];
    Arc::new(
        PreparedV2VerifyingKeys::from_snarkjs_values(
            &keys["join_gate"],
            &keys["claim_gate"],
            &keys["ban_chunk_gate"],
            &keys["member_gate"],
        )
        .unwrap(),
    )
});
thread_local! {static NOW:Cell<u64>=const{Cell::new(120)};}
fn clock() -> Result<u64> {
    NOW.try_with(Cell::get)
        .map_err(|_| invalid("Test clock unavailable"))
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pk(n: u8) -> Ed25519PubKeyBytes {
    Ed25519PubKeyBytes::from_bytes(key(n).verifying_key().to_bytes()).unwrap()
}

fn sig(n: u8, v: &Value) -> Ed25519SigBytes {
    Ed25519SigBytes::from_hex(&sign_value(&key(n), v)).unwrap()
}

fn indexed(v: &Value) -> IndexedHybridSig {
    let pq = Mldsa65SigningKey::from_seed(&[1; 32]);
    IndexedHybridSig {
        signer_index: 0,
        signature: HybridSignature::new(sig(1, v), pq.sign_value(v, &[0; 32]).unwrap()).unwrap(),
    }
}

mod epoch;
mod genesis;

use epoch::{open_epoch, quorum};
use genesis::config;

mod directory;
use directory::Dir;

fn head(n: &V2Node) -> tlog::CheckpointBody {
    tlog::CheckpointBody::parse_body(&n.head_checkpoint().unwrap().body).unwrap()
}

fn cosign(n: &V2Node) {
    let body = head(n);
    let line = tlog::sign_cosignature_v1("witness", &key(3), clock().unwrap(), &body);
    n.ingest_witness_cosignature(body.tree_size, line).unwrap();
}

fn rejected<T>(result: Result<T>, status: u16, message: &'static str) {
    match result {
        Err(ServiceError::Rejected(r)) => assert_eq!((r.status, r.message), (status, message)),
        Err(e) => panic!("expected {status} {message}, received {e}"),
        Ok(_) => panic!("expected {status} {message}"),
    }
}
