pragma circom 2.1.5;

include "./lib/proxeny_v2.circom";

/// Proves anonymous epoch membership (`C_e in merkle_tree_root`) with a scoped
/// deterministic nullifier and bound message scalar using pure Poseidon hashes.
template MemberGate(MAX_DEPTH) {
    // Public inputs (exact 4-signal contract)
    signal input merkle_tree_root;
    signal input nullifier;
    signal input message;
    signal input scope;

    // Private witnesses
    signal input sk_e;
    signal input depth;
    signal input index;
    signal input siblings[MAX_DEPTH];

    component hComm = Poseidon(2);
    hComm.inputs[0] <== TAG_EPOCH_COMM();
    hComm.inputs[1] <== sk_e;

    component inc = LeanImtInclusion(MAX_DEPTH);
    inc.leaf <== hComm.out;
    inc.depth <== depth;
    inc.index <== index;
    for (var i = 0; i < MAX_DEPTH; i++) {
        inc.siblings[i] <== siblings[i];
    }
    inc.root === merkle_tree_root;

    component hNull = Poseidon(3);
    hNull.inputs[0] <== TAG_NULLIFIER();
    hNull.inputs[1] <== scope;
    hNull.inputs[2] <== sk_e;
    hNull.out === nullifier;

    // Non-trivial quadratic use prevents circom --O2 from pruning `message` from R1CS.
    signal msg_sq <== message * message;
}

component main {
    public [merkle_tree_root, nullifier, message, scope]
} = MemberGate(16);
