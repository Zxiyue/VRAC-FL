#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
export VRAC_BASE="${VRAC_BASE:-$home/revisions/VRAC_v37}"
"$py" acceptance.py pilots --home "$home"
for kind in iid noniid; do
  bash run_dual.sh --kind "$kind" --rounds 50 --device "${VRAC_DEVICE:-cuda:0}" --data "${VRAC_DATA:-$home/data}"
done
