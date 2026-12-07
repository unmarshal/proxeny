#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 0 ]]; then
  echo "usage: specs/check_v2.sh" >&2
  exit 2
fi
if ! command -v tlc >/dev/null 2>&1; then
  if [[ "${INTRODUCER_NIX:-0}" == 1 ]] || ! command -v nix >/dev/null 2>&1; then
    echo "TLC is required. Enter nix develop." >&2
    exit 1
  fi
  exec nix develop -c env INTRODUCER_NIX=1 bash specs/check_v2.sh
fi
mkdir -p runs
run="$(mktemp -d "$PWD/runs/$(date -u +%Y%m%dT%H%M%SZ)-v2-XXXXXX")"
cp specs/*.tla specs/*.cfg specs/check_v2.py specs/check_v2.sh \
  flake.nix flake.lock "$run/"
python3 specs/check_v2.py "$run"
