#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
node interop/v2/check.mjs
cargo test --locked -p proxeny-core --test v2_interop
