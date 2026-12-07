pragma circom 2.1.5;

include "poseidon.circom";
include "babyjub.circom";
include "bitify.circom";
include "comparators.circom";
include "@zk-kit/circuits/circom/binary-merkle-root.circom";

// Canonical domain separation tags for Proxeny epoch-derived-v2 Poseidon hashes.
function TAG_DIR_ID() { return 1; }
function TAG_TERM_SK() { return 2; }
function TAG_BAN_TAG() { return 3; }
function TAG_LINK_TAG() { return 4; }
function TAG_CLAIM_NULLIFIER() { return 5; }

/// Enforces `in != 0` in 1 R1CS constraint.
template ForceNonZero() {
    signal input in;
    signal inv;
    inv <-- in != 0 ? 1 / in : 0;
    in * inv === 1;
}

/// Enforces `a != b` in 1 R1CS constraint.
template ForceNotEqual() {
    signal input a;
    signal input b;
    signal diff <== a - b;
    ForceNonZero()(diff);
}

/// Derives the member's invariant directory anchor:
/// `directory_id = Poseidon(3)(TAG_DIR_ID, D_hash, s)`.
template DeriveDirectoryId() {
    signal input D_hash;
    signal input s;
    signal output directory_id;

    component h = Poseidon(3);
    h.inputs[0] <== TAG_DIR_ID();
    h.inputs[1] <== D_hash;
    h.inputs[2] <== s;
    directory_id <== h.out;
}

/// Derives the epoch-scoped BabyJubjub scalar `sk_e` (250 bits < BabyJubjub subOrder)
/// and Semaphore v4 identity commitment `C_e = Poseidon(2)(BabyPbk(sk_e))`.
template DeriveEpochCommitment() {
    signal input D_hash;
    signal input s;
    signal input e;
    signal output sk_e;
    signal output C_e;

    component hSk = Poseidon(4);
    hSk.inputs[0] <== TAG_TERM_SK();
    hSk.inputs[1] <== D_hash;
    hSk.inputs[2] <== s;
    hSk.inputs[3] <== e;

    // Canonical 254-bit decomposition prevents alias wrap-around mod p.
    component bits = Num2Bits_strict();
    bits.in <== hSk.out;

    // Truncate to 250 bits so `sk_e < 2^250 < BabyJubjub.subOrder` unconditionally.
    component b2n = Bits2Num(250);
    for (var i = 0; i < 250; i++) {
        b2n.in[i] <== bits.out[i];
    }
    sk_e <== b2n.out;

    component pbk = BabyPbk();
    pbk.in <== sk_e;

    component hComm = Poseidon(2);
    hComm.inputs[0] <== pbk.Ax;
    hComm.inputs[1] <== pbk.Ay;
    C_e <== hComm.out;
}

/// Derives `L = Poseidon(4)(TAG_LINK_TAG, D_hash, s, link_nonce)` with `link_nonce != 0`
/// so multi-proof submissions (`join_gate` / `claim_gate` + `ban_chunk_gate`) bind to one secret `s`.
template DeriveLinkTag() {
    signal input D_hash;
    signal input s;
    signal input link_nonce;
    signal output L;

    ForceNonZero()(link_nonce);

    component h = Poseidon(4);
    h.inputs[0] <== TAG_LINK_TAG();
    h.inputs[1] <== D_hash;
    h.inputs[2] <== s;
    h.inputs[3] <== link_nonce;
    L <== h.out;
}

/// Verifies `Poseidon(4)(TAG_BAN_TAG, D_hash, s, packed_tag_nonce[i]) != banned_tag[i]`
/// across all `N` positional slots (tombstone slots carry `(0, BAN_SENTINEL)`).
template BanChunkCheck(N) {
    signal input D_hash;
    signal input s;
    signal input packed_tag_nonce[N];
    signal input banned_tag[N];

    component hTags[N];
    component neq[N];
    for (var i = 0; i < N; i++) {
        hTags[i] = Poseidon(4);
        hTags[i].inputs[0] <== TAG_BAN_TAG();
        hTags[i].inputs[1] <== D_hash;
        hTags[i].inputs[2] <== s;
        hTags[i].inputs[3] <== packed_tag_nonce[i];

        neq[i] = ForceNotEqual();
        neq[i].a <== hTags[i].out;
        neq[i].b <== banned_tag[i];
    }
}

/// Verifies LeanIMT membership at dynamic `0 <= depth <= MAX_DEPTH`, enforces binary `index` bits,
/// and enforces `root != 0` so empty roots cannot verify.
template LeanImtInclusion(MAX_DEPTH) {
    signal input leaf;
    signal input depth;
    signal input index;
    signal input siblings[MAX_DEPTH];
    signal output root;

    // Range-check `depth` strictly within [0, MAX_DEPTH] before passing it to BinaryMerkleRoot;
    // otherwise depth > MAX_DEPTH makes BinaryMerkleRoot output 0 without failing constraints.
    component depthBits = Num2Bits(5);
    depthBits.in <== depth;

    component depthLe = LessEqThan(5);
    depthLe.in[0] <== depth;
    depthLe.in[1] <== MAX_DEPTH;
    depthLe.out === 1;

    component indexBits = Num2Bits(MAX_DEPTH);
    indexBits.in <== index;

    component merkle = BinaryMerkleRoot(MAX_DEPTH);
    merkle.leaf <== leaf;
    merkle.depth <== depth;
    for (var i = 0; i < MAX_DEPTH; i++) {
        merkle.indices[i] <== indexBits.out[i];
        merkle.siblings[i] <== siblings[i];
    }
    ForceNonZero()(merkle.out);
    root <== merkle.out;
}
