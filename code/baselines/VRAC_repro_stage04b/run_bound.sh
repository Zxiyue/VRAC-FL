#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
DIR="$PWD"; HOME_VRAC="${VRAC_HOME:-/root/VRAC}"
PY="${VRAC_PYTHON:-$HOME_VRAC/.venvs/v33/bin/python}"
BASE="${VRAC_BASE:-$HOME_VRAC/revisions/VRAC_v37}"
OLD="${SHEN_STAGE04:-$HOME_VRAC/incoming/VRAC_repro_stage04}"
export PYTHONPATH="$DIR/bound:$OLD/.deps:$BASE/src:$BASE:$BASE/.deps:${PYTHONPATH:-}"
exec "$PY" -u bound/shen_http.py --home "$HOME_VRAC" "$@"
