#!/usr/bin/env bash
# Vérifie que les SPL committées correspondent aux règles Sigma (CI, lot 8).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 convert.py --check
