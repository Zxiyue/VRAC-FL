#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
home="${VRAC_HOME:-/root/VRAC}"; py="${VRAC_PYTHON:-$home/.venvs/v33/bin/python}"
"$py" acceptance.py pilots --home "$home"
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
for kind in iid noniid; do
  bash run_cui.sh --backend native --allow-adapted-fl --coordinators 31 --kind "$kind" --rounds 50 | tee "$tmp"
  archive=$(awk '/^PASS \/.*\.zip$/{print $2}' "$tmp" | tail -n 1)
  [[ -f "$archive" ]]
  "$py" acceptance.py check_full --archive "$archive" --kind "$kind"
  printf '%s\n' "$archive" > "$home/outputs/repro_stage05f/main_$kind.txt"
done
echo 'Cui05F 50-round IID and non-IID: PASS evidence and trajectory parity'
