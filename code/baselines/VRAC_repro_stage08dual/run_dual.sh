#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
base="${VRAC_BASE:-$home/revisions/VRAC_v37}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
[[ -x "$py" ]] || { echo "Missing Python: $py"; exit 2; }
sha256sum --quiet -c SHA256SUMS
fixture=0
for word in "$@"; do [[ "$word" != --fixture ]] || fixture=1; done
if (( ! fixture )); then
  [[ -f "$base/assets33.py" && -f "$base/SHA256SUMS" ]] || { echo "Missing frozen v37: $base"; exit 2; }
  (cd "$base" && sha256sum --quiet -c SHA256SUMS)
fi
export VRAC_BASE="$base"
export PYTHONPATH="$base/src:$base:$base/.deps"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1
export NO_PROXY="localhost,127.0.0.1,::1" no_proxy="localhost,127.0.0.1,::1"
mkdir -p "$home/outputs/repro_stage08dual" "$home/outputs/v37"
exec 9>"$home/outputs/v37/.run.lock"
flock -n 9 || { echo "v37 experiment lock busy";exit 1; }
exec 8>"$home/outputs/repro_stage08dual/.run.lock"
flock -n 8 || { echo "stage08dual experiment lock busy";exit 1; }
log="$home/outputs/repro_stage08dual/launch_$(date -u +%Y%m%dT%H%M%S)_$$.log"
export DUAL_TRANSPORT_EVENTS="${log%.log}_transport.jsonl"
echo "Log: $log"
"$py" -u dual_net.py "$@" --home "$home" 2>&1 | tee "$log"
