#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
DIR="$PWD"; HOME_VRAC="${VRAC_HOME:-/root/VRAC}"
PY="${VRAC_PYTHON:-$HOME_VRAC/.venvs/v33/bin/python}"
BASE="${VRAC_BASE:-$HOME_VRAC/revisions/VRAC_v37}"
OLD="${SHEN_STAGE04:-$HOME_VRAC/incoming/VRAC_repro_stage04}"
OUT="$HOME_VRAC/outputs/repro_stage04b/gates_$(date -u +%Y%m%dT%H%M%SZ)_$$"
mkdir -p "$OUT" "$HOME_VRAC/exports/experiment_packages"
archive="$HOME_VRAC/exports/experiment_packages/$(basename "$OUT").zip"
trap '"$PY" -m zipfile -c "$archive" "$OUT" "$DIR/original_provenance.json" "$DIR/SHA256SUMS"; echo "Archive: $archive"' EXIT
sha256sum -c SHA256SUMS
"$PY" test_context.py
for profile in original bound; do
 PYTHONPATH="$DIR/$profile:$OLD/.deps:$BASE/src:$BASE:$BASE/.deps:${PYTHONPATH:-}" "$PY" -u replay_gate.py --profile "$profile" --out "$OUT/$profile.json" "$@" 2>&1 | tee "$OUT/$profile.log"
done
