# Proxeny Roadmap

## Implemented v2 stack

- **Pure Rust core & pinned WASM verifier:** [proxeny-core](../crates/proxeny-core/) and [proxeny-core-wasm](../crates/proxeny-core-wasm/) implementing strict Ed25519, hybrid `Ed25519 + ML-DSA-65`, pure-Poseidon hash-only identities / LeanIMT, RFC 6962 / C2SP `tlog`, proof-system-agnostic wire framing (`ProofSystem` in genesis, 4 `verifying_key_digests`, variable-length base64 `ProofBytes`), Groth16 verification (`join_gate`, `claim_gate`, `ban_chunk_gate`, `member_gate`), and full `state_log` audit alarms.
- **Auditable Coordinator:** [proxeny-coordinator](../crates/proxeny-coordinator/) (`serve-v2`) with atomic SQLite transactions, `.hwm` rollback protection, scheduled epoch activation / enrollment sealing / `PollSeal`, read-token / PoW pre-gates, server-side `MutePersona` / ban suspension enforcement, and two-stage contact-exchange escrow with WAL scrubbing.
- **SW-pinned Member & Admin PWA:** [pwa/](../pwa/) and [sdk/v2/](../sdk/v2/) with guided onboarding (targeted invites, blank bearer QR cards, in-person Direct-Admit QR + 6-digit SAS), WebAuthn PRF passkey / passphrase local vaults, encrypted threaded boards (with optional `AllowAnonymous` ephemeral posting), X-Wing direct messages and double-opt-in escrowed mutual contact exchange, anonymous ZK polls, optional Blind Recruiting / `Roles` (`features.jobs`), peer & admin key-wrap delivery, `ModAccept` + `SetModeratorRoster` + server moderation (`HideObject`, `MutePersona`, `BanHandleTag`), encrypted steward abuse reporting with signed contact evidence, multi-term rollover with handle rotation, and external `--app` custom frontend builds (`@proxeny/sdk`, `@proxeny/pwa`).
- **Verification & reproducible builds:** [justfile](../justfile), [flake.nix](../flake.nix) (with per-host-platform pins in [nix/wasm-core.sha256](../nix/wasm-core.sha256)), [mutation-check.mjs](../scripts/mutation-check.mjs), TLA+ models in [specs/](../specs/), and live Chromium + `serve-v2` browser tests.

## Next follow-up slices

1. **Post-BN254 proof backend evaluation & migration:** evaluate next-generation proof backends (BLS12-381 Groth16 with multi-party ceremony, transparent Halo2/IPA, or recursive post-quantum proofs) on top of the hash-only identity and proof-system-agnostic wire format.
2. **Multi-admin quorum UI (`threshold_m > 1`) & full governance controls:** co-signing workflow for `OpenEpoch`, `SetAdminSet`, `SetPolicy`, `SetWitnesses`, `SetTransport`, and recovery/migration flows.
3. **Tiered member capabilities & external action vouchers:** scoped capability tiers and capped external posting (see [#12](https://github.com/unmarshal/proxeny/issues/12)).
4. **OHTTP & witness deployment templates:** turnkey C2SP witness (`k >= 1`) and OHTTP relay configuration templates.
5. **Full-flow Chromium UI E2E suite:** expand automated headless browser coverage beyond boot/sync replay to cover interactive onboarding, boards, messages, escrow, polls, moderation, and term rollover.

See [OPERATOR_BLIND_V2.md](../specs/OPERATOR_BLIND_V2.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for specification details and security boundaries.
