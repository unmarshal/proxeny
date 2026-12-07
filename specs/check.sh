#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 0 ]]; then
  echo "usage: specs/check.sh" >&2
  exit 2
fi
if ! command -v tlc >/dev/null 2>&1; then
  if [[ "${INTRODUCER_NIX:-0}" == 1 ]] || ! command -v nix >/dev/null 2>&1; then
    echo "TLC is required. Enter nix develop." >&2
    exit 1
  fi
  exec nix develop -c env INTRODUCER_NIX=1 bash specs/check.sh
fi
mkdir -p runs
run="$(mktemp -d "$PWD/runs/$(date -u +%Y%m%dT%H%M%SZ)-event-XXXXXX")"
cp specs/*.tla specs/*.cfg specs/EVENT.md specs/check_event.py specs/check_v2.py \
  specs/check.sh specs/check_v2.sh flake.nix flake.lock "$run/"
# The TLC wrapper may use a different JVM; its actual runtime is captured by
# check_event.py from TLC's own startup header in tlc-runtime.txt.
java -version >"$run/shell-java.txt" 2>&1
command -v tlc >"$run/tlc-path.txt"
git rev-parse HEAD >"$run/git-head.txt"
git status --short >"$run/git-status.txt"
python3 specs/check_event.py "$run"
python3 specs/check_v2.py "$run"
