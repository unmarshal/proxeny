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

test *args:
    cargo test --locked --workspace "$@"

web-build:
    node scripts/build.mjs

e2e:
    just build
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

check:
    cargo fmt --all -- --check
    nix fmt -- --check
    just clippy
    just test
    bash interop/v2/check.sh
    node tests/v2_sdk_unit.test.mjs
    just lint

check-nix:
    nix flake check -L

site:
    python3 -m http.server 8080 --bind 127.0.0.1 --directory site
