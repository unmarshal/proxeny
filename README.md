# Proxeny

[![CI](https://github.com/unmarshal/proxeny/actions/workflows/ci.yml/badge.svg)](https://github.com/unmarshal/proxeny/actions/workflows/ci.yml)

An operator-blind private community protocol (`epoch-derived-v2`). Members use a static, Service-Worker hash-pinned PWA backed by a pure Rust WebAssembly verifier (`proxeny-core-wasm`) and a Rust Coordinator (`proxeny-coordinator serve-v2`). A twelve-word recovery phrase derives deterministic directory, epoch, persona, moderation, and hybrid post-quantum keys on the member's device.

All protocol state lives in one RFC 6962 / C2SP `tlog` transparency log (`state_log`) with content-addressed proof/payload blobs, configurable witness cosigning, and non-circular per-type completeness chains (`type_heads_pre`). Four pure-Poseidon Groth16 circuits (`join_gate`, `claim_gate`, `ban_chunk_gate`, and `member_gate`) under a genesis-pinned `proof_system` (`"bn254-groth16"`) and length-agnostic base64 `ProofBytes` prove enrollment, non-banned standing, and anonymous activity while keeping `@handles`, board threads, replies (including optional ephemeral anonymous posts), polls, blind recruiting roles (`features.jobs`), X-Wing direct messages, two-stage escrowed mutual contact exchanges, and steward abuse reports end-to-end encrypted under keys that the Coordinator never holds.

Protocol documentation: [proxeny.net](https://proxeny.net). See the [v2 specification](specs/OPERATOR_BLIND_V2.md), [architecture](docs/ARCHITECTURE.md), and [threat model](docs/THREAT_MODEL.md) for guarantees and limits.

## Repository

| Path | Purpose |
|---|---|
| [crates/proxeny-core/](crates/proxeny-core/) | Pure Rust v2 validation, cryptography, state-log engine, and Groth16 verification |
| [crates/proxeny-core-wasm/](crates/proxeny-core-wasm/) | `wasm32-unknown-unknown` deterministic verifier core pinned per host platform in [nix/wasm-core.sha256](nix/wasm-core.sha256) |
| [crates/proxeny-coordinator/](crates/proxeny-coordinator/) | Axum/SQLite Coordinator binary (`serve-v2`) |
| [circuits/](circuits/) | Circom circuits (`join_gate`, `claim_gate`, `ban_chunk_gate`, `member_gate`) |
| [sdk/v2/](sdk/v2/) | Shared JS v2 protocol client, WASM facade, transport, sync, and prover glue |
| [pwa/](pwa/) | Static Member & Admin PWA (`pwa/v2/`) configured by `community.json` and `bootstrap.json` |
| [scripts/](scripts/) | WASM & PWA bundlers, production bootstrap CLI (`bootstrap-v2.mjs`), local dev stack (`dev.mjs`), and mutation gate |
| [tests/](tests/) | Unit, WASM parity/scale, live `serve-v2` bootstrap/browser, and E2E test suites |
| [specs/](specs/) | v2 protocol specs and TLA+ models (`OperatorBlindKeyWrap`, `AuditableCoordinator`, `ClientSession`, `Polls`, `KeyBoundBanning`, etc.) |
| [interop/v2/](interop/v2/) | Locked JS/Rust cryptographic, wire, and WASM parity vectors |
| [docs/](docs/) | Architecture, threat model, roadmap, theming, and domain glossary |
| [site/](site/) | Static protocol website |
| [nix/](nix/) | Hermetic Rust, WASM, and PWA builds, flake checks, and pinned devshell |

## Local development

```sh
nix develop
npm ci --ignore-scripts
just dev
```

`just dev` builds `proxeny-coordinator` and `proxeny-core-wasm`, starts `serve-v2` on `http://127.0.0.1:8787`, bundles and serves the SW-pinned PWA on `http://127.0.0.1:8788`, prints the bootstrapped Admin 12-word phrase, and persists state in `.demo-data/v2-dev/` across restarts (use `just dev-fresh` to reset).

1. Unlock the Member PWA with the printed Admin phrase to access **Administration**.
2. Issue blank bearer QR invitation cards, paste a member's Directory ID, or scan an in-person Direct-Admit QR with 6-digit SAS verification.
3. Open a new term from **Administration** to exercise rollover, `RolloverSeparation` privacy pause, peer/admin board-key wrapping, and `PollSeal` tallies.

## Production bootstrap & builds

```sh
# Initialize genesis.json, coord.seed, vkeys/, community.json, and admin.phrase
node scripts/bootstrap-v2.mjs init \
  --out ./deploy-out \
  --deployment my-community \
  --origin community.example/v2 \
  --name "My Community" \
  --coordinator-url https://coord.community.example

# After starting `proxeny-coordinator serve-v2`, open & activate Term 1 and write bootstrap.json
node scripts/bootstrap-v2.mjs activate --dir ./deploy-out
```

- `just wasm-build` compiles `proxeny-core-wasm` reproducibly per host platform (`aarch64-darwin`, `x86_64-linux`) and verifies its SHA-256 against that platform's entry in [nix/wasm-core.sha256](nix/wasm-core.sha256) (macOS and Linux toolchains currently emit distinct binaries, while each host reproduces its own pinned hash identically between `just wasm-build` and `nix build .#proxeny-core-wasm`).
- `just web-build` builds the static PWA bundle in `pwa/dist/` with content-addressed, SHA-256-pinned SW shell and ZK circuit artifacts. `scripts/build.mjs` also supports `--app <dir>` for custom frontends importing `@proxeny/sdk` and `@proxeny/pwa`.
- `nix build .#pwa` produces the self-contained static Member PWA in `result/`; `mkPwa { app = ...; theme = ...; communityJson = ...; v2Circuits = ...; }` supports custom frontends, themes, community configs, and pinned v2 circuit staging.

## Verification

```sh
nix develop --command just check
nix develop --command just mutate
nix develop --command just e2e
nix develop --command just models
nix flake check -L
```

- `just check` runs Rust/Nix formatting, strict Clippy (native + `wasm32`), workspace tests (`--workspace` and `proxeny-core --no-default-features`), WASM purity checks, pinned `wasm-build`, v2 interop vectors, unit + SW tests, WASM core/parity/scale tests, live `serve-v2` bootstrap and Chromium browser tests, and script lint.
- `just mutate` runs the JS/PWA security-guard mutation gate.
- `just e2e` runs the full SDK E2E suite against the real Rust `serve-v2` binary.
- `just check-nix` (`nix flake check -L`) runs hermetic Rust, WASM, PWA, interop, unit, serve-v2, and `ClientSession.tla` TLC checks.

## Documentation

- [Operator-blind v2 spec](specs/OPERATOR_BLIND_V2.md), [Architecture](docs/ARCHITECTURE.md), [Threat model](docs/THREAT_MODEL.md), [Roadmap](docs/ROADMAP.md), [Theming](docs/THEMING.md), [Domain glossary](docs/UBIQUITOUS_LANGUAGE.md).
- [Interop profile](interop/README.md).

Licensed under [Apache-2.0](LICENSE).
