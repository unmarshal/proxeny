# Proxeny Roadmap

## Implemented v2 stack

- **Pure Rust core & pinned WASM verifier:** [proxeny-core](../crates/proxeny-core/) and [proxeny-core-wasm](../crates/proxeny-core-wasm/) implementing strict Ed25519, hybrid `Ed25519 + ML-DSA-65`, Poseidon/LeanIMT, RFC 6962 / C2SP `tlog`, Groth16 verification (`join_gate`, `claim_gate`, `ban_chunk_gate`, `semaphore-16`), and full `state_log` audit alarms.
- **Auditable Coordinator:** [proxeny-coordinator](../crates/proxeny-coordinator/) (`serve-v2`) with atomic SQLite transactions, `.hwm` rollback protection, scheduled epoch activation / enrollment sealing / `PollSeal`, and read-token / PoW pre-gates.
- **SW-pinned Member & Admin PWA:** [pwa/](../pwa/) and [sdk/v2/](../sdk/v2/) with guided onboarding (targeted invites, blank bearer QR cards, in-person Direct-Admit QR + 6-digit SAS), WebAuthn PRF passkey / passphrase local vaults, encrypted threaded boards, X-Wing private replies & direct messages, anonymous ZK polls, peer & admin key-wrap delivery, `ModAccept` + `SetModeratorRoster` + server moderation (`HideObject`, `MutePersona`, `BanHandleTag`), and multi-term rollover.
- **Verification & reproducible builds:** [justfile](../justfile), [flake.nix](../flake.nix), [mutation-check.mjs](../scripts/mutation-check.mjs), TLA+ models in [specs/](../specs/), and live Chromium + `serve-v2` browser tests.

## Next follow-up slices

1. **Multi-admin quorum UI (`threshold_m > 1`) & full governance controls:** co-signing workflow for `OpenEpoch`, `SetAdminSet`, `SetPolicy`, `SetWitnesses`, `SetTransport`, and recovery/migration flows.
2. **Double-opt-in Mutual Contact Exchange in Messages:** port v1's mutual-consent contact sealing/release flow onto v2 encrypted messaging.
3. **Handle rotation & secondary slot (`PersonaSlot.Secondary`):** member UI to retire/rotate handles within a term and optional `AllowAnonymous` posting policy.
4. **Blind Recruiting (`6 Roles`, `features.jobs`):** port v1's feature-flagged Talent Profiles & Open Roles views onto v2 encrypted content.
5. **Hosted multi-tenant CLI & OHTTP/witness deployment templates:** expose `MultiTenantV2Registry` in `serve-v2` and ship turnkey C2SP witness + OHTTP relay deployment templates.
6. **Full-flow Chromium UI E2E suite:** expand live browser automation beyond boot/sync replay to cover interactive onboarding, boards, messages, polls, moderation, and term rollover.

See [OPERATOR_BLIND_V2.md](../specs/OPERATOR_BLIND_V2.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for specification details and security boundaries.
