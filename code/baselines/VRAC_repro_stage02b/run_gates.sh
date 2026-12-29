#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
base="${VRAC_BASE:-$home/revisions/VRAC_v37}"
toolbox="${VRAC_TOOLBOX:-$home/incoming/VRAC_repro_stage01/toolbox}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
sha256sum --quiet -c SHA256SUMS
(cd "$base" && sha256sum --quiet -c SHA256SUMS)
export PYTHONPATH="$base/src:$base:$base/.deps"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1
export VRAC_ARITH=gmp_sec
export NO_PROXY="localhost,127.0.0.1,::1,${NO_PROXY:-}" no_proxy="localhost,127.0.0.1,::1,${no_proxy:-}"
mkdir -p "$home/outputs/repro_stage02b" "$home/outputs/v37" "$home/outputs/repro_stage02"
exec 9>"$home/outputs/v37/.run.lock"; flock -n 9
exec 8>"$home/outputs/repro_stage02/.run.lock"; flock -n 8
exec 7>"$home/outputs/repro_stage02b/.run.lock"; flock -n 7
"$py" test_policy.py
"$py" check_toolchain.py --base "$base" --toolbox "$toolbox" --home "$home"
if [[ $# -eq 0 || "${1:-}" == all ]]; then
  set -- A_all A_missing_upload B_all B_missing_upload B_missing_share B_below_threshold A_tamper_n B_tamper_z B_tamper_mb
fi
log="$home/outputs/repro_stage02b/gates_$(date -u +%Y%m%dT%H%M%SZ)_$$.log"
echo "Log: $log"
for case in "$@"; do
  echo "Running $case" | tee -a "$log"
  "$py" pri_active_http.py --case "$case" --home "$home" --toolbox "$toolbox" 2>&1 | tee -a "$log"
done
echo 'Selected cases completed; inspect gate archives, not a FL performance result.' | tee -a "$log"
