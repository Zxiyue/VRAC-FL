#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"; py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"; base="${VRAC_BASE:-$home/revisions/VRAC_v37}"
export PYTHONPATH="$PWD/.deps:$PWD/../VRAC_repro_stage05d/.deps:$PWD/../VRAC_repro_stage05e/.deps:$PWD/../VRAC_repro_stage04/.deps:$base/src:$base:$base/.deps"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$home/outputs/repro_stage05f"
receipt="$home/outputs/repro_stage05f/gate_archives.txt"
rm -f "$receipt"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
"$py" hf_gate.py --backend native
"$py" paper_math_gate.py --backend native
run_verified() {
  local archive
  bash run_cui.sh --backend native --fixture "$@" | tee "$tmp"
  archive=$(awk '/^PASS \/.*\.zip$/{print $2}' "$tmp" | tail -n 1)
  [[ -f "$archive" ]]
  "$py" verify_archive.py "$archive"
  printf '%s\n' "$archive" >> "$receipt"
}
for f in none co_dropout co_dropout_early false_qual client_dropout client_revoke dsc_repair dsc_bad_answer dsc_missing_dealer; do
  run_verified --coordinators 4 --rounds 2 --fault "$f"
done
for f in below_quorum dsc_below_threshold; do
  run_verified --coordinators 4 --rounds 1 --fault "$f"
done
for t in aggregate identity mask; do
  run_verified --coordinators 4 --rounds 1 --tamper "$t"
done
run_verified --coordinators 31 --rounds 1
run_verified --coordinators 31 --rounds 2 --fault co_dropout --drop-count 10
run_verified --coordinators 31 --rounds 2 --fault co_dropout_early --drop-count 10
run_verified --coordinators 31 --rounds 1 --fault dsc_bad_answer
"$py" acceptance.py gates --home "$home"
