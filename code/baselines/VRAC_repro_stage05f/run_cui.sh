#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
base="${VRAC_BASE:-$home/revisions/VRAC_v37}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
[[ -x "$py" && -f "$base/assets33.py" ]] || { echo "Missing v37/Python"; exit 2; }
(cd "$base" && sha256sum --quiet -c SHA256SUMS)
export PYTHONPATH="$PWD/.deps:$PWD/../VRAC_repro_stage05d/.deps:$PWD/../VRAC_repro_stage05e/.deps:$PWD/../VRAC_repro_stage04/.deps:$base/src:$base:$base/.deps"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Require fresh native gate + oracle pilot receipts before 50-round calls.
if [[ " $* " =~ [[:space:]]--rounds[[:space:]]([0-9]+)([[:space:]]|$) ]]; then
  if (( 10#${BASH_REMATCH[1]} >= 50 )); then "$py" acceptance.py pilots --home "$home"; fi
fi

export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1
export NO_PROXY="localhost,127.0.0.1,::1,${NO_PROXY:-}" no_proxy="localhost,127.0.0.1,::1,${no_proxy:-}"
mkdir -p "$home/outputs/repro_stage05f" "$home/outputs/v37"
exec 9>"$home/outputs/v37/.run.lock"
flock -n 9 || { echo "v37 experiment lock busy";exit 1; }
exec 8>"$home/outputs/repro_stage05f/.run.lock"
flock -n 8 || { echo "stage05f experiment lock busy";exit 1; }
log="$home/outputs/repro_stage05f/launch_$(date -u +%Y%m%dT%H%M%SZ)_$$.log"
echo "Log: $log"
"$py" -u cui_net.py "$@" --home "$home" 2>&1 | tee "$log"
