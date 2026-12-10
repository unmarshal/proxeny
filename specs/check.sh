#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 0 ]]; then
  echo "usage: specs/check.sh" >&2
  exit 2
fi
bash specs/check_v2.sh
python3 specs/check_client_session.py
