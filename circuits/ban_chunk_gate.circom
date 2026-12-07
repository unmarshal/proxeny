pragma circom 2.1.5;

include "./lib/proxeny_v2.circom";

/// Verifies `N_BANS` additional positional frozen-B ban slots sharing link tag `L`
/// with a primary `join_gate` or `claim_gate` proof.
template BanChunkGate(N_BANS) {
    // Public inputs (2 * N_BANS + 2)
    signal input D_hash;
    signal input L;
    signal input packed_tag_nonce[N_BANS];
    signal input banned_tag[N_BANS];

    // Private witnesses
    signal input s;
    signal input link_nonce;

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
    public [D_hash, L, packed_tag_nonce, banned_tag]
} = BanChunkGate(32);
