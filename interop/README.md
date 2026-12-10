# Proxeny v2 Interop Vectors

Cross-implementation test vectors verifying byte-for-byte parity between Rust (`proxeny-core`), WebAssembly (`proxeny-core-wasm`), and JS (`sdk/v2/`).

Run:

```sh
just interop
# or directly:
bash interop/v2/check.sh
```

Files under `interop/v2/`:
- `vectors.json` — key hierarchy (including `derive_persona_seed`), speccheck Ed25519 vectors, PoW, handles, Groth16 proofs, and AEAD fixtures.
- `wire-vectors.json` — canonical binary `state_log` leaves, tiles, checkpoints, padded pages, and full replay corpus.
- `parity-corpus.json` — Rust/WASM protocol state replay parity corpus.
