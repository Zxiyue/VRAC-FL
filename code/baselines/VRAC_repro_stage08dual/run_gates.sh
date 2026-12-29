#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"
py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
tmp=$(mktemp);trap 'rm -f "$tmp"' EXIT
archives=()
run(){ bash run_dual.sh "$@" | tee "$tmp"; archives+=("$(sed -n 's/^PASS //p' "$tmp" | tail -1)"); [[ -f "${archives[-1]}" ]]; }
for case in honest dropout bad_aead duplicate_upload below_threshold empty_server S0_tamper S1_tamper set_mismatch replay model_mismatch; do
  rounds=1; case "$case" in honest|dropout|replay) rounds=2;; esac
  run --fixture --fixture-d 31 --case "$case" --rounds "$rounds"
done
run --fixture --fixture-d 6794 --case honest --rounds 1
"$py" acceptance.py gates --home "$home" "${archives[@]}"
