pragma circom 2.1.5;

include "./lib/proxeny_v2.circom";

/// Claims a persona slot (`slot in {0, 1}`) from an enrolled epoch commitment `C_e in merkle_root_e`,
/// binding `persona_tag`, `persona_pk_field`, slot-0 `kem_pub_field`, `nullifier`, `L`,
/// and checking `N_BANS` frozen-B slots.
template ClaimGate(MAX_DEPTH, N_BANS) {
    // Public inputs (2 * N_BANS + 10)
    signal input D_hash;
    signal input e;
    signal input slot;
    signal input merkle_root_e;
    signal input tag_nonce;
    signal input persona_tag;
    signal input persona_pk_field;
    signal input kem_pub_field;
    signal input nullifier;
    signal input L;
    signal input packed_tag_nonce[N_BANS];
    signal input banned_tag[N_BANS];

    // Private witnesses
    signal input s;
    signal input link_nonce;
    signal input c_depth;
    signal input c_index;
    signal input c_siblings[MAX_DEPTH];

    // Enforce slot in {0, 1} and slot == 1 => kem_pub_field == 0.
    slot * (slot - 1) === 0;
    slot * kem_pub_field === 0;

    // Non-trivial quadratic use prevents circom --O2 from pruning public inputs from R1CS.
    signal persona_pk_sq <== persona_pk_field * persona_pk_field;
    signal kem_pub_sq <== kem_pub_field * kem_pub_field;

    component comm = DeriveEpochCommitment();
    comm.D_hash <== D_hash;
    comm.s <== s;
    comm.e <== e;

    component inc = LeanImtInclusion(MAX_DEPTH);
    inc.leaf <== comm.C_e;
    inc.depth <== c_depth;
    inc.index <== c_index;
    for (var i = 0; i < MAX_DEPTH; i++) {
        inc.siblings[i] <== c_siblings[i];
    }
    inc.root === merkle_root_e;

    // Require nonzero random tag_nonce so tag_nonce == 0 cannot alias tombstone checks.
    ForceNonZero()(tag_nonce);

    component hTag = Poseidon(4);
    hTag.inputs[0] <== TAG_BAN_TAG();
    hTag.inputs[1] <== D_hash;
    hTag.inputs[2] <== s;
    hTag.inputs[3] <== tag_nonce;
    hTag.out === persona_tag;

    component hNull = Poseidon(5);
    hNull.inputs[0] <== TAG_CLAIM_NULLIFIER();
    hNull.inputs[1] <== D_hash;
    hNull.inputs[2] <== s;
    hNull.inputs[3] <== e;
    hNull.inputs[4] <== slot;
    hNull.out === nullifier;

    component link = DeriveLinkTag();
    link.D_hash <== D_hash;
    link.s <== s;
    link.link_nonce <== link_nonce;
    link.L === L;

    component banCheck = BanChunkCheck(N_BANS);
    banCheck.D_hash <== D_hash;
    banCheck.s <== s;
    for (var i = 0; i < N_BANS; i++) {
        banCheck.packed_tag_nonce[i] <== packed_tag_nonce[i];
        banCheck.banned_tag[i] <== banned_tag[i];
    }
}

component main {
    public [
        D_hash, e, slot, merkle_root_e, tag_nonce, persona_tag,
        persona_pk_field, kem_pub_field, nullifier, L,
        packed_tag_nonce, banned_tag
    ]
} = ClaimGate(16, 16);
