#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
rev="$(pwd -P)"
export VRAC_HOME="${VRAC_HOME:-/root/VRAC}"
export VRAC_BASE="${VRAC_BASE:-$VRAC_HOME/revisions/VRAC_v39_ext}"
export VRAC_DATA_ROOT="${VRAC_DATA_ROOT:-$VRAC_HOME/data}"
export VRAC_ARCHIVES="${VRAC_ARCHIVES:-$VRAC_HOME/exports/experiment_packages}"
if [[ -z "${VRAC_PYTHON:-}" ]]; then
  if [[ -x "$VRAC_HOME/.venvs/v33/bin/python" ]]; then
    VRAC_PYTHON="$VRAC_HOME/.venvs/v33/bin/python"
  elif [[ -n "${CONDA_PREFIX:-}" && -x "$CONDA_PREFIX/bin/python" ]]; then
    VRAC_PYTHON="$CONDA_PREFIX/bin/python"
  else
    echo "Set VRAC_PYTHON to the verified CUDA Python interpreter, or activate your installed conda environment." >&2;exit 2
  fi
fi
export VRAC_PYTHON
[[ -x "$VRAC_PYTHON" ]] || { echo "Missing interpreter $VRAC_PYTHON"; exit 2; }
export VRAC_DEVICE="${VRAC_DEVICE:-cuda:0}"
export PYTHONPATH="$rev:$VRAC_BASE/src:$VRAC_BASE:$VRAC_BASE/.deps"
export OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
export NO_PROXY="localhost,127.0.0.1,::1,${NO_PROXY:-}" no_proxy="localhost,127.0.0.1,::1,${no_proxy:-}"
export VRAC_ZERO_DROP_IDENTITY=on VRAC_ARITH=gmp_sec
export VRAC_V39_TRANSPORT=on VRAC_V39_SERIALIZE=on VRAC_V39_LAGRANGE=on VRAC_V39_BATCH=on VRAC_V39_FIXED_BASE=on
unset VRAC_SUITE_RECEIPT VRAC_SERVER_TRAIN VRAC_RUN_HARDHAT_E2E
sha256sum --quiet -c SHA256SUMS
if [[ "${1:-all}" == plan ]]; then exec "$VRAC_PYTHON" "$rev/suite.py" "$@"; fi
mkdir -p "$VRAC_ARCHIVES"
locks=(v39 v39_ext v37 v36 v39_followup v39_cifar100 v39_cifar_model_screen v39_scale100 v39_mnist_fedavg)
for name in "${locks[@]}"; do
  mkdir -p "$VRAC_HOME/outputs/$name"
  exec {fd}>"$VRAC_HOME/outputs/$name/.run.lock"
  flock -n "$fd" || { echo "$name busy, wait for the existing experiment to finish";exit 3; }
done
log="$VRAC_HOME/outputs/v39_mnist_fedavg/launch_$(date -u +%Y%m%dT%H%M%S%NZ)_$$.log"
echo "Launch log: $log"
"$VRAC_PYTHON" "$rev/suite.py" "$@" 2>&1 | tee -a "$log"
