#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
base="${VRAC_BASE:-$home/revisions/VRAC_v37}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
export PYTHONPATH="$PWD/.deps:$PWD/../VRAC_repro_stage05d/.deps:$PWD/../VRAC_repro_stage05e/.deps:$PWD/../VRAC_repro_stage04/.deps:$base/src:$base:$base/.deps"
export PYTHONDONTWRITEBYTECODE=1
"$py" hf_gate.py --backend "${1:-native}"
