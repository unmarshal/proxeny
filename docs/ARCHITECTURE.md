# Proxeny Architecture

Proxeny (`epoch-derived-v2`) eliminates the legacy Standing Directory and unifies all client-verifiable state around two core boundaries: the static [Member & Admin PWA](../pwa/) running a SHA-256-pinned Rust WebAssembly verifier ([proxeny-core-wasm](../crates/proxeny-core-wasm/)), and the [Rust Coordinator](../crates/proxeny-coordinator/) (`serve-v2`) backed by pure Rust protocol rules ([proxeny-core](../crates/proxeny-core/)). Optional independent C2SP `tlog-witness` cosigners add split-view detection.

## State boundaries

| Boundary | Holds |
|---|---|
| Member device | 12-word BIP-39 phrase entropy, derived directory/epoch/persona/KEM/moderator/admin keys, epoch board keys, local passkey/passphrase encrypted vault, IndexedDB `state_log` pins, and compromise alarms |
| Coordinator (`serve-v2`) | Unified C2SP `state_log` Merkle transparency log, content-addressed proof/payload blobs, padded wrap & content pages, scoped nullifiers, and high-watermark (`.hwm`) durability sidecar |
| Optional C2SP witnesses (`k >= 1`) | Independent Ed25519 cosignatures over `state_log` checkpoints preventing split views |

The Coordinator never holds `@handles`, post/comment/poll/DM plaintexts, epoch `board_key`s, or member 12-word entropy. Admins and active members verify `state_log` transitions locally in WASM before wrapping or decrypting epoch keys.

## Unified `state_log` and verification

Every piece of protocol state relied upon by clients or wrappers is a canonical fixed-width binary leaf (`StateLeaf`) in an RFC 6962 / C2SP `tlog` SHA-256 Merkle tree:

- **10 leaf classes:** `AuthorityGov`, `Moderation`, `Admission`, `EnrollmentSeal`, `PersonaClaim`, `PersonaName`, `ModAccept`, `GatewayConfig`, `PollSeal`, `EpochActivate`.
- **Non-circular completeness (`type_heads_pre`):** each leaf embeds the 10-slot per-type chain heads immediately preceding it, anchored across epochs by `OpenEpoch.audit_checkpoint`.
- **Origin stickiness & single-writer fencing:** once an origin persists v2 state, [runtime.mjs](../pwa/v2/runtime.mjs) and [session.mjs](../pwa/v2/session.mjs) enforce Web Locks single-active-tab fencing (`ownerEpoch`), strict IndexedDB pin compare-and-swap, and permanent fail-closed compromise alarms on downgrade or verification failure.
- **Pinned WASM & circuits:** [sw.js](../pwa/sw.js) verifies SHA-256 digests of the shell bundle, `proxeny-core-wasm`, and Groth16 circuit artifacts (`join_gate`, `claim_gate`, `ban_chunk_gate`, `semaphore-16`) before caching or execution.

## Enrollment, handles, and rollover

1. **Admission (`Admission`):** Admins admit members via targeted signed invites (`AdmitKind::InviteClaim`), blank bearer QR cards (`AdmitKind::BearerInvite`), or in-person Direct-Admit QR with 6-digit SAS verification (`AdmitKind::DirectQr`), wrapping the initial term's `board_key`.
2. **Zero-knowledge enrollment (`join_gate` → `EnrollmentSeal`):** Admitted members prove membership in the term's admission tree `R_e` and non-membership in the frozen ban list `B_e` without revealing their `directory_id`.
3. **Persona & handle binding (`claim_gate` → `PersonaClaim` → `PersonaName`):** Enrolled members claim a deterministic persistent slot-0 Ed25519 persona key plus fresh epoch X-Wing KEM keypair (`kem_pub_e`), then publish an encrypted `@handle` under `persona_log_key_e`. First-claim-wins uniqueness is verified client-side via `resolveHandles`.
4. **Term rollover & key wrapping:** `OpenEpoch` publishes a fresh `board_key_{e+1}` (with `prev_key_wrap` backchain so members decrypt archived history) wrapped to Admins. Members enroll and claim across separate app-opens (`RolloverSeparation`), and Admins or peers (`uploadMemberWrapBatch`, capped at 3 wraps per open) deliver X-Wing encrypted wraps to verified non-banned claims.

## Encrypted community activity & moderation

- **Boards, Comments, & Direct Messages:** Board posts and threaded comments are Ed25519-signed and AES-256-GCM encrypted under `board_key_e` (with optional `AllowAnonymous` ephemeral Ed25519 keys for unlinkable anonymous posting). Dual-recipient direct messages (`mailbox`) use post-quantum X-Wing (`ML-KEM-768 + X25519`) encryption with author signatures and context-bound AAD.
- **Two-Stage Escrowed Mutual Contact Exchange:** Inside any DM thread, two members can exchange real contact details via a double-opt-in escrow (`/v2/epochs/:e/intros/*`). Parties first deposit contact payloads encrypted under a fresh per-exchange key `K` (so the Coordinator cannot unilaterally release after Cancel), then wrap `K` to the peer inside the signed `Accept`; upon mutual `Ack`, the Coordinator deletes the row and scrubs the SQLite WAL.
- **Anonymous Polls (`PollSeal`) & Blind Recruiting (`Roles`):** Poll definitions are encrypted under `board_key_e`; ballots use stock `semaphore-16` Groth16 proofs with per-poll nullifiers and encrypted choices, sealed into `StateLeaf::PollSeal` automatically when the next term activates. Optional feature-flagged `Roles` (`features.jobs`) provides encrypted Talent Profiles and Open Roles with zero-leakage moderation placeholders.
- **Moderation, Governance & Encrypted Abuse Reporting:** Members opt in to moderator eligibility via hybrid-signed `ModAccept` (with unlinkable per-epoch moderator keys), Admins update the roster via `AuthorityGov::SetModeratorRoster`, and Admins or active moderators sign `HideObject`, `UnhideObject`, `MutePersona`, `UnmutePersona`, and `BanHandleTag` leaves verified by every client and enforced on Coordinator writes. Members can send padded, X-Wing encrypted abuse reports (optionally carrying non-repudiable Ed25519 signed contact evidence) exclusively to non-accused stewards.

## Implementation discipline

See [AGENTS.md](../AGENTS.md) and [OPERATOR_BLIND_V2.md](../specs/OPERATOR_BLIND_V2.md) for full invariants: pure functional core in Rust/WASM and JS domain modules, thin imperative shells, fail-closed boundary validation, and paired negative/mutation tests.
