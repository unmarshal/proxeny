# Run inside `nix develop` (or via direnv).
set shell := ["bash", "-euo", "pipefail", "-c"]
set positional-arguments

default:
    @just --list

fmt:
    cargo fmt --all
    nix fmt

build:
    cargo build --locked -p proxeny-coordinator

clippy:
    cargo clippy --locked --workspace --all-targets -- --deny warnings
    cargo clippy --locked --target wasm32-unknown-unknown -p proxeny-core-wasm -- --deny warnings

test *args:
    cargo test --locked --workspace "$@"

wasm-purity:
    if cargo tree --locked -p proxeny-core-wasm --target wasm32-unknown-unknown -e normal,build | grep -E '(^| )(getrandom|cc|ring|rayon|js-sys|web-sys|crossbeam(-utils|-epoch|-deque)?|tracing-subscriber) '; then \
      echo "Forbidden runtime/RNG/thread crate found in proxeny-core-wasm dependency graph" >&2; \
      exit 1; \
    fi
    if cargo tree --locked -p proxeny-core --no-default-features --target wasm32-unknown-unknown -e normal,build | grep -E '(^| )(getrandom|cc|ring|rayon|js-sys|web-sys|crossbeam(-utils|-epoch|-deque)?|tracing-subscriber|wasm-bindgen) '; then \
      echo "Forbidden runtime/RNG/thread/bindgen crate found in proxeny-core --no-default-features graph" >&2; \
      exit 1; \
    fi
    cargo check --locked -p proxeny-core --no-default-features --target wasm32-unknown-unknown

wasm-build:
    node scripts/build-wasm.mjs

web-build:
    just wasm-build
    node scripts/build.mjs

e2e:
    just build
    just wasm-build
    node tests/stewards.test.mjs
    node tests/e2e.mjs
    node tests/v2_sdk.test.mjs

models:
    bash specs/check.sh
    for spec in ThreeService Personas BoardEdits BoardComments AdminRoles ModerationRoles; do \
      tlc -workers 1 -metadir "$(mktemp -d)" "specs/$spec.tla"; \
    done

interop:
    bash interop/check.sh
    bash interop/v2/check.sh

demo *args:
    bash scripts/demo.sh "$@"

lint:
    nixfmt --check flake.nix nix/*.nix
    shellcheck specs/check.sh interop/check.sh interop/v2/check.sh scripts/demo.sh
    python3 -m py_compile specs/check_event.py specs/check_v2.py interop/check_hkdf.py interop/check_history.py

mutate *args:
    node scripts/mutation-check.mjs "$@"

mutate-rust *args:
    cargo mutants -C --locked -p proxeny-core "$@"

check:
    cargo fmt --all -- --check
    nix fmt -- --check
    just clippy
    just test
    cargo test --locked -p proxeny-core --no-default-features
    just wasm-purity
    just wasm-build
    bash interop/v2/check.sh
    timeout --kill-after=10 300 node tests/v2_sdk_unit.test.mjs
    # A hung WASM call blocks the event loop, so --test-timeout alone cannot fire;
    # the outer `timeout` kills the whole run so a hang fails the gate instead of stalling it.
    timeout --kill-after=10 600 node --test --test-timeout=120000 tests/v2/wasm_core.mjs
    timeout --kill-after=10 600 node --test --test-timeout=120000 tests/v2/wasm_parity.mjs
    timeout --kill-after=10 600 node --test --test-timeout=120000 tests/v2/wasm_scale.mjs
    just build
    timeout --kill-after=10 300 node tests/v2_serve_bootstrap.test.mjs
    timeout --kill-after=10 300 node tests/v2_serve_browser.test.mjs
    just lint

check-nix:
    nix flake check -L

site:
    python3 -m http.server 8080 --bind 127.0.0.1 --directory site
