#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")"
sha256sum --quiet -c AUTHOR_SHA256SUMS
export PATH="$PWD/.bin:$PATH"
home="${VRAC_HOME:-/root/VRAC}"
base="${VRAC_BASE:-$home/revisions/VRAC_v37}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
[[ -x "$py" && -f "$base/assets33.py" && -f FLBL2.compiled.json ]] || { echo "Missing frozen v37 / Python / compiled contract; run prepare.sh";exit 2; }
command -v ipfs >/dev/null || { echo "Kubo not found (ipfs)"; exit 2; }
(cd "$base" && sha256sum --quiet -c SHA256SUMS)
export PYTHONPATH="$PWD/.deps:$PWD/author:$base/src:$base:$base/.deps"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1
export NO_PROXY="localhost,127.0.0.1,::1,${NO_PROXY:-}" no_proxy="localhost,127.0.0.1,::1,${no_proxy:-}" CHOKIDAR_USEPOLLING=true HARDHAT_DISABLE_TELEMETRY_PROMPT=true
mkdir -p "$home/outputs/repro_stage07a" "$home/outputs/v37"
exec 9>"$home/outputs/v37/.run.lock"
flock -n 9 || { echo "v37 experiment lock busy";exit 1; }
log="$home/outputs/repro_stage07a/launch_$(date -u +%Y%m%dT%H%M%SZ)_$$.log"
echo "Log: $log"
"$py" -u stage07.py "$@" --home "$home" --base "$base" 2>&1 | tee "$log"
