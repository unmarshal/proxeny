// Exported from pwa/artifacts/semaphore-16.zkey and compared to proof v4.14.0.
const ALPHA_1: [&str; 2] = [
    "16428432848801857252194528405604668803277877773566238944394625302971855135431",
    "16846502678714586896801519656441059708016666274385668027902869494772365009666",
];
const BETA_2: [[&str; 2]; 2] = [
    [
        "16348171800823588416173124589066524623406261996681292662100840445103873053252",
        "3182164110458002340215786955198810119980427837186618912744689678939861918171",
    ],
    [
        "19687132236965066906216944365591810874384658708175106803089633851114028275753",
        "4920802715848186258981584729175884379674325733638798907835771393452862684714",
    ],
];
const GAMMA_2: [[&str; 2]; 2] = [
    [
        "10857046999023057135944570762232829481370756359578518086990519993285655852781",
        "11559732032986387107991004021392285783925812861821192530917403151452391805634",
    ],
    [
        "8495653923123431417604973247489272438418190587263600148770280649306958101930",
        "4082367875863433681332203403145435568316851327593401208105741076214120093531",
    ],
];
const DELTA_2: [[&str; 2]; 2] = [
    [
        "15964849500928959236136513927877106396819701524466507680781856032238559291702",
        "7548740869127800000959433269529906329291042176659702797114735805029076243809",
    ],
    [
        "20366134800430281137974350328157690756475407434441379325123050644263700762747",
        "1672355735830681474636413865943106063110582489546868908540192561642173045849",
    ],
];
const IC: [[&str; 2]; 5] = [
    [
        "3624638597990987866439043527138609399282574931839111732520349676970533524606",
        "14236936761283250778234019334558412751873709359224597955263556531824267650709",
    ],
    [
        "14717053545436829239186736789281862595706603950074015239684300665070520085988",
        "4398699996980151688448979712147333180928736671746256255845724299938993934401",
    ],
    [
        "9121951808851238882905939573459074256110209849477240867905720726269149298559",
        "15809106391454072697981815568917409495880348612385021895416683561074664132388",
    ],
    [
        "1479894981852570981319280679783645342177957675807091617539882446030285030418",
        "2066718119703195952042994511671840965753119388606016445955708783208764348174",
    ],
    [
        "19815986748593651909773648188678999554716182264453939299802477950629866047557",
        "16407092264459598098369257259699714753226103312109848688250781384407758831863",
    ],
];

use std::sync::OnceLock;

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{AdditiveGroup, BigInt, BigInteger, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey, prepare_verifying_key};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

use super::crypto::{canonical, decimal_less_than};

pub const DEPTH: i64 = 16;
pub const SCALAR_FIELD: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";
const BASE_FIELD: &str =
    "21888242871839275222246405745257275088696311157297823662689037894645226208583";
const UINT256_LIMIT: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639936";

pub fn signal(value: &Value) -> String {
    let bytes = Sha256::digest(canonical(value));
    let mut limbs = [0u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.rchunks_exact(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().expect("eight-byte limb"));
    }
    BigInt::new(limbs).to_string()
}

pub fn scalar(value: &str) -> Option<Fr> {
    decimal_less_than(value, SCALAR_FIELD)
        .then(|| value.parse().ok())
        .flatten()
}

pub fn coordinate(value: &str) -> Option<Fq> {
    decimal_less_than(value, BASE_FIELD)
        .then(|| value.parse().ok())
        .flatten()
}

pub fn signal_hash(value: &str) -> Option<Fr> {
    if !decimal_less_than(value, UINT256_LIMIT) {
        return None;
    }
    let bytes = value.parse::<BigInt<4>>().ok()?.to_bytes_be();
    let mut hash = [0; 32];
    let mut keccak = Keccak::v256();
    keccak.update(&bytes);
    keccak.finalize(&mut hash);
    // Semaphore hashes the full 32-byte big-endian integer and drops the low byte.
    Some(Fr::from_be_bytes_mod_order(&hash[..31]))
}

fn g1([x, y]: [&str; 2]) -> G1Affine {
    G1Affine::new(
        x.parse().expect("embedded VK coordinate"),
        y.parse().expect("embedded VK coordinate"),
    )
}

fn g2([x, y]: [[&str; 2]; 2]) -> G2Affine {
    let fq2 = |[real, imaginary]: [&str; 2]| {
        Fq2::new(
            real.parse().expect("embedded VK coordinate"),
            imaginary.parse().expect("embedded VK coordinate"),
        )
    };
    G2Affine::new(fq2(x), fq2(y))
}

fn key() -> &'static PreparedVerifyingKey<Bn254> {
    static KEY: OnceLock<PreparedVerifyingKey<Bn254>> = OnceLock::new();
    KEY.get_or_init(|| {
        prepare_verifying_key(&VerifyingKey {
            alpha_g1: g1(ALPHA_1),
            beta_g2: g2(BETA_2),
            gamma_g2: g2(GAMMA_2),
            delta_g2: g2(DELTA_2),
            gamma_abc_g1: IC.map(g1).to_vec(),
        })
    })
}

pub fn verify(root: Fr, nullifier: Fr, message: &str, scope: &str, points: [Fq; 8]) -> bool {
    if root == Fr::ZERO {
        return false;
    }
    let Some(message) = signal_hash(message) else {
        return false;
    };
    let Some(scope) = signal_hash(scope) else {
        return false;
    };
    let [ax, ay, bx1, bx0, by1, by0, cx, cy] = points;
    // The packed Solidity order reverses each Fq2 pair from snarkjs/arkworks order.
    let a = G1Affine::new_unchecked(ax, ay);
    let b = G2Affine::new_unchecked(Fq2::new(bx0, bx1), Fq2::new(by0, by1));
    let c = G1Affine::new_unchecked(cx, cy);
    if !a.is_on_curve() || !c.is_on_curve() || !b.is_on_curve() {
        return false;
    }
    if !b.is_in_correct_subgroup_assuming_on_curve() {
        return false;
    }
    // BN254 G1 has cofactor one. Neither affine encoding admits infinity.
    Groth16::<Bn254>::verify_proof(
        key(),
        &Proof { a, b, c },
        &[root, nullifier, message, scope],
    )
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_real_semaphore_proof_and_binds_each_signal() {
        let fixture: Value =
            serde_json::from_str(include_str!("../fixtures/semaphore-16.json")).unwrap();
        let proof = &fixture["proof"];
        let root = scalar(proof["merkleTreeRoot"].as_str().unwrap()).unwrap();
        let nullifier = scalar(proof["nullifier"].as_str().unwrap()).unwrap();
        let message = proof["message"].as_str().unwrap();
        let scope = proof["scope"].as_str().unwrap();
        let points: [Fq; 8] = proof["points"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| coordinate(item.as_str().unwrap()).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert!(verify(root, nullifier, message, scope, points));
        assert!(!verify(Fr::ZERO, nullifier, message, scope, points));
        assert!(!verify(Fr::from(1), nullifier, message, scope, points));
        assert!(!verify(root, Fr::from(1), message, scope, points));
        assert!(!verify(root, nullifier, "1", scope, points));
        assert!(!verify(root, nullifier, message, "1", points));
        let mut reversed = points;
        reversed.swap(2, 3);
        assert!(!verify(root, nullifier, message, scope, reversed));
    }

    #[test]
    fn rejects_noncanonical_fields_and_signal_overflow() {
        assert!(scalar("00").is_none());
        assert!(scalar(SCALAR_FIELD).is_none());
        assert!(coordinate(BASE_FIELD).is_none());
        assert!(coordinate(SCALAR_FIELD).is_some());
        assert!(signal_hash(UINT256_LIMIT).is_none());
        assert!(signal_hash("-1").is_none());
    }
}
