# Proxeny Threat Model

Proxeny (`epoch-derived-v2`) separates member devices, the Coordinator (`serve-v2`), static PWA hosting, and optional independent C2SP witnesses. These boundaries describe cryptographic protocol state; they do not by themselves hide network metadata (IP addresses, request timing) in `Direct` transport mode. See [ARCHITECTURE.md](ARCHITECTURE.md) and [OPERATOR_BLIND_V2.md](../specs/OPERATOR_BLIND_V2.md).

## Guarantees and assumptions

| Property | Mechanism and limit |
|---|---|
| Operator blindness | Coordinator never receives `board_key_e`, `@handle` plaintexts, post/comment/DM/poll plaintexts, or 12-word entropy. |
| Cryptographic ban eviction | Banned handles are committed in `OpenEpoch.frozen_bans` (`ban_list_digest`); banned keys cannot satisfy `join_gate`/`claim_gate`/`ban_chunk_gate` and receive zero future `board_key` wraps. |
| Tamper-evident `state_log` | Every leaf commits `type_heads_pre` in an RFC 6962 / C2SP Merkle tree. Clients verify checkpoints, consistency proofs, and companion blobs inside a SHA-256-pinned WASM verifier and halt fail-closed with persisted compromise alarms on any contradiction or downgrade. |
| Post-quantum confidentiality & authority | Board-key wraps, private replies, and direct messages use hybrid X-Wing (`ML-KEM-768 + X25519`); Admin and Moderator authority leaves use hybrid `Ed25519 + ML-DSA-65`. |
| Anonymous voting & ballot privacy | Polls use `semaphore-16` Groth16 membership proofs with per-poll nullifiers and encrypted choices sealed into `PollSeal` on epoch close. |
| Plain-text content & link guardrails | User-authored text renders strictly via `textContent` with `Referrer-Policy: no-referrer`, zero auto-linkification, composer link-privacy warnings, tracking-parameter stripping, and optional `links: "disallow"`. |
| Single-writer browser custody | Web Locks (`ownerEpoch`) fencing, strict IndexedDB compare-and-swap pins, local WebAuthn PRF passkey / PBKDF2 passphrase wrapping, and `RolloverSeparation` across app-opens. |

## Compromise boundaries

| Component | Exposure or authority |
|---|---|
| Passive Coordinator | Sees padded ciphertexts, `read_token_hash`, `state_log` leaves/roots, `persona_pk`, quantized timestamps, and client IPs (in `Direct` mode). Cannot read content, `@handles`, or `board_key_e`. |
| Active malicious Coordinator | Can censor or withhold requests, but cannot forge hybrid Admin/Moderator leaves, redirect bans, mint unauthorized `board_key` wraps, or alter sealed poll tallies. At `k >= 1` witnesses, split views are cryptographically detectable; at `k = 0`, `audit_checkpoint` + `next_open_deadline` bound split views to at most one epoch. |
| Member device / 12-word phrase | Reconstructs all derived keys for that member. Local passkey/passphrase wrapping protects stored entropy and vault state on disk and requires unlocking on refresh or reopen (never written to `sessionStorage`). Unprotected 12-word-only sessions keep only entropy in `sessionStorage` for same-tab reload; browser session-restore or reopen-closed-tab may preserve `sessionStorage` until explicitly locked or cleared. |
| Static PWA host | Serves executable JS/WASM on initial load and updates; cache-first SHA-256 Service Worker pinning verifies subsequent loads against the installed shell manifest. |
| Admin / Moderator keys | Admins control `AuthorityGov` quorum actions (epoch opens, moderator roster, revocations, policy). Active moderators can hide/mute/ban within policy caps (`mod_*_cap`) and cannot ban bound moderators without Admin quorum. |

## Residual risks

- **Network metadata in `Direct` mode:** Client IP addresses and coarse request timing remain visible to the Coordinator and TLS perimeter until OHTTP or Tor transport is configured.
- **Same-session timing correlation:** `RolloverSeparation` enforces separate app-opens between enrollment and persona claim; communities enabling `open_epoch_lead_secs_min = 0` allow manual zero-lead overrides with an explicit timing-correlation warning.
- **External URLs:** Copying and opening URLs posted in boards or DMs exposes IP/cookies to third-party servers; client-side link guardrails mitigate accidental leaks but cannot enforce URL bans server-side because payloads are encrypted.
- **No phrase reset:** Losing the 12-word recovery phrase permanently loses access to that membership identity; no operator or admin can reset it.
- **Contact-exchange fair-exchange boundary:** Deposits are encrypted under a depositor-private key `K` and only wrapped to the peer inside the signed `Accept`, so `Cancel` before `Accept` is cryptographically enforced even against a colluding Coordinator. Once the first party submits `Accept`, however, a Coordinator actively colluding with the peer could hand over the first party's key wrap without forcing the peer to accept; similarly, an operator-blind Coordinator cannot validate that a deposit decrypts to truthful contact details, so junk or fake deposits are addressed via moderator reporting.

## Verification evidence

- Pure Rust protocol & crypto tests in [crates/proxeny-core/](../crates/proxeny-core/) and transactional/durability/fork-prevention tests in [crates/proxeny-coordinator/](../crates/proxeny-coordinator/).
- WASM purity, golden vector parity, trap recovery, and 5,120-leaf / 65,536-vote scale tests in [tests/v2/](../tests/v2/).
- Live `serve-v2` bootstrap, Chromium Service Worker pinning, and end-to-end tests in [tests/v2_serve_bootstrap.test.mjs](../tests/v2_serve_bootstrap.test.mjs), [tests/v2_serve_browser.test.mjs](../tests/v2_serve_browser.test.mjs), and [tests/v2_sdk.test.mjs](../tests/v2_sdk.test.mjs).
- Guard mutation testing via `just mutate` ([mutation-check.mjs](../scripts/mutation-check.mjs)) and TLA+ model checking via `just models` ([specs/](../specs/)).
