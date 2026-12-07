pragma circom 2.1.5;

include "./lib/proxeny_v2.circom";

/// Enrolls an admitted member (`directory_id in R_e`) into epoch `e`'s `merkle_root_e`
/// by committing `C_e`, binding link tag `L`, and checking `N_BANS` frozen-B slots.
template JoinGate(MAX_DEPTH, N_BANS) {
    // Public inputs (2 * N_BANS + 5)
    signal input D_hash;
    signal input e;
    signal input R_e;
    signal input C_e;
    signal input L;
    signal input packed_tag_nonce[N_BANS];
    signal input banned_tag[N_BANS];

    // Private witnesses
    signal input s;
    signal input link_nonce;
    signal input r_depth;
    signal input r_index;
    signal input r_siblings[MAX_DEPTH];

    component dir = DeriveDirectoryId();
    dir.D_hash <== D_hash;
    dir.s <== s;

    component inc = LeanImtInclusion(MAX_DEPTH);
    inc.leaf <== dir.directory_id;
    inc.depth <== r_depth;
    inc.index <== r_index;
    for (var i = 0; i < MAX_DEPTH; i++) {
        inc.siblings[i] <== r_siblings[i];
    }
    inc.root === R_e;

    component comm = DeriveEpochCommitment();
    comm.D_hash <== D_hash;
    comm.s <== s;
    comm.e <== e;
    comm.C_e === C_e;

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
    public [D_hash, e, R_e, C_e, L, packed_tag_nonce, banned_tag]
} = JoinGate(16, 16);
