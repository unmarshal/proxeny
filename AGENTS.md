# Coding Style & Architecture Rules

Follow these engineering standards in all code written or reviewed in this repository:

1. **Functional Core, Imperative Shell:**
   - Separate pure computation (validation, cryptography, state transitions, decision logic, planning) from side effects (SQLite, HTTP, filesystem, clocks, RNG, DOM).
   - Pure core functions take explicit state and timestamps as arguments and return values, errors, or effect plans—no hidden I/O, no `Date.now()` / `SystemTime::now()`, no hidden randomness.
   - Keep imperative shells thin: read inputs/state, invoke the pure core, apply returned effects atomically inside a transaction.

2. **Encode Invariants in the Type System (Parse, Don't Validate):**
   - Validate untrusted inputs at the boundary into strong domain types/newtypes (e.g., `DeploymentId`, `Epoch`, `Commitment`, `Ed25519PubKey`, `Sha256Hex`) so invalid states are unrepresentable inside the core.
   - **Avoid boolean blindness:** Prefer explicit domain `enum`s with exhaustive `match` over `bool` parameters or flags (e.g., `IntroRole::{Requester, Responder}`, `IntroAction::{Accept, Ack}`, `TenantStatus::{Active, Grace, Paused}`), so adding a new case forces the compiler to flag every call site.

3. **Human Readability & Auditor Clarity:**
   - Optimize for human understandability and security-audit clarity over line-count minimization.
   - Use one clear guard per check instead of golfed multi-condition one-liners or nested ternaries.
   - Keep route handlers and helper functions small, clearly named, and separated by blank lines.
   - Write concise comments explaining *why* on cryptographic, concurrency, and transactional invariants.

4. **Object vs. Person UX Separation:**
   - Keep content-targeted actions (`Reply`, `Private reply` on posts, `Edit`, `Delete`, `Hide`) on the content object (post, comment, or poll footer).
   - Keep person-targeted actions on the Board (`Direct message`, `Appoint moderator` / `Remove moderator`, `Mute` / `Unmute`) inside the person's `@handle` / author menu; keep contact exchanges inside the `Messages` tab.
   - Never expose self-targeted moderation actions (`Mute`, `Unmute`, `Appoint moderator`, `Remove moderator`) on the viewer's own handle.

5. **Fail-Closed Defaults, Guard Testing & Gate Wiring:**
   - **Never make security checks opt-in:** Require artifact SHA-256 pins, trusted anchors, persisted sync pins, SAS confirmations, and cryptographic verifications at the API boundary from day one; fail closed if omitted.
   - **Pair every guard with a negative test in the same slice:** For every rejection guard, hybrid signature half, commitment check, and compromise alarm, add a test that violates it and asserts the exact error/status/alarm type (never bare `.is_err()`, never happy-path-only first passes).
   - **Zero shared actor state in E2E tests:** Give every actor (Admin, Member, fresh cold-boot client) its own empty store, pin, and transport with no shared in-process maps or shortcuts, and scan all outgoing requests for every client secret.
   - **Wire tests and verify kills immediately:** Add every new test suite to `justfile` (`just check`/`just e2e`) and `nix/` (`nix flake check`) in the same slice that introduces it, and run a targeted guard-mutation spot-check before handing off for review.
